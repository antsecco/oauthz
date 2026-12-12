//! First-start initialization.

use anyhow::Context;
use oauthz_authz::{ObjectRef, Tuple};
use oauthz_store::principals::{NewPat, create_pat};
use oauthz_store::tuples::write_tuples;
use oauthz_store::users::{NewUser, create as create_user};
use oauthz_store::{Actor, AuditCtx, AuditedTx, Event, EventType, RequestMeta};
use oauthz_zid::{TenantId, UserId};
use serde_json::json;
use sqlx::PgPool;

use crate::auth::SYSTEM_OBJECT;
use crate::config::Config;

/// Creates the default tenant if none exists. Idempotent and safe to run
/// concurrently from several nodes (guarded by the unique partial index).
pub async fn ensure_default_tenant(db: &PgPool, cfg: &Config) -> anyhow::Result<TenantId> {
    if let Some((id,)) = sqlx::query_as::<_, (String,)>("SELECT id FROM tenants WHERE is_default").fetch_optional(db).await? {
        return Ok(id.parse()?);
    }
    // The tenant and its creation event commit together: a tenant whose event
    // failed would otherwise stay unaudited, as a restart only finds it.
    let id = TenantId::generate();
    let mut tx = AuditedTx::begin(db, AuditCtx { tenant_id: id, actor: Actor::system(), meta: RequestMeta::default() }).await?;
    let inserted = sqlx::query(
        "INSERT INTO tenants (id, slug, name, is_default) VALUES ($1, $2, $3, TRUE)
         ON CONFLICT DO NOTHING",
    )
    .bind(id.to_string())
    .bind(&cfg.default_tenant_slug)
    .bind("Default")
    .execute(tx.conn())
    .await?
    .rows_affected();
    if inserted == 1 {
        tx.record(Event::new(EventType::TenantCreated).resource(id).data(json!({"slug": cfg.default_tenant_slug, "default": true})));
        tx.commit().await?;
    } else {
        // A concurrent start created it. Roll back now, so that the read below
        // can have the connection even when the pool holds only one.
        drop(tx);
    }
    let (found,): (String,) = sqlx::query_as("SELECT id FROM tenants WHERE is_default").fetch_one(db).await?;
    let tenant_id: TenantId = found.parse()?;
    tracing::info!(tenant_id = %tenant_id, "default tenant ready");
    Ok(tenant_id)
}

/// On first start, creates the configured human administrator in the default
/// tenant and grants platform super-admin and tenant-admin access. A random
/// PAT for that user is written once to `OAUTHZ_BOOTSTRAP_PAT_FILE`. Does
/// nothing once any super admin exists.
pub async fn ensure_super_admin(db: &PgPool, cfg: &Config, default_tenant: TenantId) -> anyhow::Result<()> {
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
        anyhow::bail!("no super admin exists but {} is present; remove it so a new bootstrap token can be written", path.display());
    }
    let email = cfg
        .bootstrap_admin_email
        .as_deref()
        .context("OAUTHZ_BOOTSTRAP_ADMIN_EMAIL and OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD are required when no super admin exists")?;
    let password = cfg
        .bootstrap_admin_password
        .as_deref()
        .context("OAUTHZ_BOOTSTRAP_ADMIN_EMAIL and OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD are required when no super admin exists")?;
    oauthz_authn::password::check_policy(password)?;
    // Hash outside the database transaction: Argon2 is intentionally CPU-heavy.
    let password = password.to_owned();
    let phc = tokio::task::spawn_blocking(move || oauthz_authn::password::hash(&password)).await?;

    let ctx = AuditCtx { tenant_id: default_tenant, actor: Actor::system(), meta: RequestMeta::default() };
    let mut tx = AuditedTx::begin(db, ctx).await?;
    // Serialize concurrent first starts.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('oauthz.bootstrap_super_admin'))").execute(tx.conn()).await?;
    let still_missing: Option<(i32,)> =
        sqlx::query_as("SELECT 1 FROM relation_tuples WHERE tenant_id = $1 AND object_type = 'system' AND relation = 'super_admin' LIMIT 1")
            .bind(default_tenant.to_string())
            .fetch_optional(tx.conn())
            .await?;
    if still_missing.is_some() {
        return Ok(());
    }

    let existing: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE tenant_id = $1 AND email = $2::citext")
        .bind(default_tenant.to_string())
        .bind(email)
        .fetch_optional(tx.conn())
        .await?;
    let user_id: UserId = match existing {
        Some((id,)) => {
            let user_id: UserId = id.parse()?;
            oauthz_store::users::set_password(&mut tx, user_id, &phc).await?;
            oauthz_store::users::set_verified(&mut tx, user_id, true, false).await?;
            user_id
        }
        None => create_user(&mut tx, &NewUser { email: Some(email.to_owned()), email_verified: true, ..Default::default() }, Some(&phc)).await?.id,
    };
    let grant = Tuple::new(SYSTEM_OBJECT.parse()?, "super_admin", ObjectRef::from_zid(user_id));
    let tenant_admin = Tuple::new(ObjectRef::from_zid(default_tenant), "admin", ObjectRef::from_zid(user_id));
    write_tuples(tx.conn(), &default_tenant.to_string(), &[grant.clone(), tenant_admin.clone()], &[]).await?;
    tx.record(Event::new(EventType::AuthzTuplesWritten).data(json!({"writes": [grant, tenant_admin]})));
    let (_, secret) =
        create_pat(&mut tx, NewPat { owner: user_id.into_principal(), name: "bootstrap", scopes: vec![], org_id: None, expires_at: None }).await?;
    write_secret_file(path, &secret.plaintext)?;
    if let Err(e) = tx.commit().await {
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    tracing::info!(user_id = %user_id, file = %path.display(), "created configured bootstrap super admin; its random PAT was written to the file");
    Ok(())
}

trait IntoPrincipal {
    fn into_principal(self) -> oauthz_domain::Principal;
}
impl IntoPrincipal for oauthz_zid::UserId {
    fn into_principal(self) -> oauthz_domain::Principal {
        oauthz_domain::Principal::User(self)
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
    use std::io::Write;
    writeln!(f, "{contents}")?;
    f.sync_all()?;
    Ok(())
}
