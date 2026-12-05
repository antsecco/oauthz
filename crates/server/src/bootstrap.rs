//! First-start initialization.

use std::io::Write;

use oauthz_authz::{ObjectRef, Tuple};
use oauthz_store::principals::{NewPat, create_pat, create_service_account};
use oauthz_store::tuples::write_tuples;
use oauthz_store::{Actor, AuditCtx, AuditedTx, Event, EventType, RequestMeta};
use oauthz_zid::TenantId;
use serde_json::json;
use sqlx::PgPool;

use crate::auth::SYSTEM_OBJECT;
use crate::config::Config;

/// Creates the default tenant if none exists. Idempotent and safe to run
/// concurrently from several nodes (guarded by the unique partial index).
pub async fn ensure_default_tenant(db: &PgPool, cfg: &Config) -> anyhow::Result<TenantId> {
    if let Some((id,)) = sqlx::query_as::<_, (String,)>("SELECT id FROM tenants WHERE is_default")
        .fetch_optional(db)
        .await?
    {
        return Ok(id.parse()?);
    }
    let id = TenantId::generate();
    let inserted = sqlx::query(
        "INSERT INTO tenants (id, slug, name, is_default) VALUES ($1, $2, $3, TRUE)
         ON CONFLICT DO NOTHING",
    )
    .bind(id.to_string())
    .bind(&cfg.default_tenant_slug)
    .bind("Default")
    .execute(db)
    .await?
    .rows_affected();
    let (id,): (String,) = sqlx::query_as("SELECT id FROM tenants WHERE is_default")
        .fetch_one(db)
        .await?;
    let tenant_id: TenantId = id.parse()?;
    if inserted == 1 {
        let ctx = AuditCtx {
            tenant_id,
            actor: Actor::system(),
            meta: RequestMeta::default(),
        };
        oauthz_store::audit::record(
            db,
            ctx,
            [Event::new(EventType::TenantCreated)
                .resource(tenant_id)
                .data(json!({"slug": cfg.default_tenant_slug, "default": true}))],
        )
        .await?;
    }
    tracing::info!(tenant_id = %tenant_id, "default tenant ready");
    Ok(tenant_id)
}

/// On first start, creates a `bootstrap-admin` service account in the default
/// tenant, makes it a super admin and writes a PAT for it to
/// `OAUTHZ_BOOTSTRAP_PAT_FILE` (mode 0600). Does nothing once any super admin
/// exists. The token is never logged.
pub async fn ensure_super_admin(
    db: &PgPool,
    cfg: &Config,
    default_tenant: TenantId,
) -> anyhow::Result<()> {
    let exists: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM relation_tuples
          WHERE tenant_id = $1 AND object_type = 'system' AND object_id = 'platform' AND relation = 'super_admin' LIMIT 1",
    )
    .bind(default_tenant.to_string())
    .fetch_optional(db)
    .await?;
    if exists.is_some() {
        return Ok(());
    }
    let path = &cfg.bootstrap_pat_file;
    if path.exists() {
        anyhow::bail!(
            "no super admin exists but {} is present; remove it (or set OAUTHZ_BOOTSTRAP_PAT_FILE) so a new bootstrap token can be written",
            path.display()
        );
    }

    let ctx = AuditCtx {
        tenant_id: default_tenant,
        actor: Actor::system(),
        meta: RequestMeta::default(),
    };
    let mut tx = AuditedTx::begin(db, ctx).await?;
    // Serialize concurrent first starts.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('oauthz.bootstrap_super_admin'))")
        .execute(tx.conn())
        .await?;
    let still_missing: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM relation_tuples WHERE tenant_id = $1 AND object_type = 'system' AND relation = 'super_admin' LIMIT 1",
    )
    .bind(default_tenant.to_string())
    .fetch_optional(tx.conn())
    .await?;
    if still_missing.is_some() {
        return Ok(());
    }

    let sa = create_service_account(
        &mut tx,
        None,
        "bootstrap-admin",
        Some("Created on first start. Rotate its token."),
    )
    .await?;
    let grant = Tuple::new(
        SYSTEM_OBJECT.parse()?,
        "super_admin",
        ObjectRef::from_zid(sa.id),
    );
    let tenant_admin = Tuple::new(
        ObjectRef::from_zid(default_tenant),
        "admin",
        ObjectRef::from_zid(sa.id),
    );
    write_tuples(
        tx.conn(),
        &default_tenant.to_string(),
        &[grant.clone(), tenant_admin.clone()],
        &[],
    )
    .await?;
    tx.record(
        Event::new(EventType::AuthzTuplesWritten).data(json!({"writes": [grant, tenant_admin]})),
    );
    let (_, secret) = create_pat(
        &mut tx,
        NewPat {
            owner: sa.id.into_principal(),
            name: "bootstrap",
            scopes: vec![],
            org_id: None,
            expires_at: None,
        },
    )
    .await?;

    // Write the token before committing; remove it if the commit fails.
    write_secret_file(path, &secret.plaintext)?;
    if let Err(e) = tx.commit().await {
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    tracing::warn!(file = %path.display(), service_account = %sa.id, "created bootstrap super admin; its token was written to the file");
    Ok(())
}

trait IntoPrincipal {
    fn into_principal(self) -> oauthz_domain::Principal;
}
impl IntoPrincipal for oauthz_zid::ServiceAccountId {
    fn into_principal(self) -> oauthz_domain::Principal {
        oauthz_domain::Principal::ServiceAccount(self)
    }
}

fn write_secret_file(path: &std::path::Path, contents: &str) -> anyhow::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    writeln!(f, "{contents}")?;
    f.sync_all()?;
    Ok(())
}
