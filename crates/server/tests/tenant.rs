//! Tenant settings and delivery providers (`api/tenant.rs`): branding
//! validation, editing a redacted provider configuration, test messages,
//! removing a provider and the log provider on public deployments.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use oauthz_domain::webhook::{SIGNATURE_HEADER, verify};
use serde_json::{Value, json};

#[tokio::test]
async fn providers_keep_secrets_send_and_go() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: &'static str, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, path, Some(&tok), body).await }
    };

    let (s, e) = su(Method::PATCH, "/api/v1/tenant", Some(json!({"branding": {"logo_url": "javascript:alert(1)"}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");

    // A redacted configuration sent back keeps the stored secret.
    let key = "k".repeat(32);
    let (url, seen) = receiver(json!({})).await;
    let (s, b) =
        su(Method::PUT, "/api/v1/tenant/providers/email", Some(json!({"provider": "http", "endpoint": "http://127.0.0.1:1/x", "signing_key": key}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["config"]["signing_key"], "***");
    let (s, b) = su(Method::PUT, "/api/v1/tenant/providers/email", Some(json!({"provider": "http", "endpoint": url, "signing_key": "***"}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _) = su(Method::POST, "/api/v1/tenant/providers/email/test", Some(json!({"to": "ops@example.com"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    {
        let seen = seen.lock().unwrap();
        let (h, v) = seen.last().unwrap();
        assert_eq!(v["to"], "ops@example.com", "{v}");
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        verify(h[SIGNATURE_HEADER].to_str().unwrap(), &key, h["x-raw-body"].as_bytes(), now, 300).expect("signed with the original key");
    }

    // SMS goes the same way; other kinds cannot be tested.
    let (s, b) = su(Method::PUT, "/api/v1/tenant/providers/sms", Some(json!({"provider": "http", "endpoint": url, "signing_key": key}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _) = su(Method::POST, "/api/v1/tenant/providers/sms/test", Some(json!({"to": "+15555550100"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(seen.lock().unwrap().last().unwrap().1["to"], "+15555550100");
    let (s, _) = su(Method::POST, "/api/v1/tenant/providers/captcha/test", Some(json!({"to": "x"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = su(Method::PUT, "/api/v1/tenant/providers/sms", Some(json!({"provider": "http"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "incomplete configurations are refused");
    let (s, _) = su(Method::PUT, "/api/v1/tenant/providers/pigeon", Some(json!({"provider": "log"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The development outbox keeps the latest 100 messages.
    let (s, _) = su(Method::PUT, "/api/v1/tenant/providers/sms", Some(json!({"provider": "log"}))).await;
    assert_eq!(s, StatusCode::OK);
    for i in 0..101 {
        let (s, _) = call(&app, Method::POST, BASE, "/api/v1/tenant/providers/sms/test", Some(&super_token), Some(json!({"to": format!("+1555{i:07}")}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let (kept, oldest) = {
        let outbox = state.outbox.lock().unwrap();
        (outbox.len(), outbox.front().unwrap().to.clone())
    };
    assert_eq!(kept, 100);
    assert_eq!(oldest, "+15550000001", "the oldest message went");

    // Removing a provider works once.
    let (s, _) = su(Method::DELETE, "/api/v1/tenant/providers/sms", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = su(Method::DELETE, "/api/v1/tenant/providers/sms", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, b) = su(Method::GET, "/api/v1/tenant/providers", None).await;
    assert!(b["sms"]["config"].is_null(), "{b}");
    assert_eq!(b["email"]["config"]["signing_key"], "***", "{b}");
}

#[tokio::test]
async fn public_deployments_refuse_the_log_provider() {
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(|c| {
        c.allow_log_provider = false;
        c.email_provider = None;
        c.sms_provider = None;
    })
    .await
    else {
        return;
    };
    let (s, e) = call(&app, Method::PUT, BASE, "/api/v1/tenant/providers/email", Some(&super_token), Some(json!({"provider": "log"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("log provider"), "{e}");

    // A log provider stored earlier no longer delivers.
    let (_, t) = call(&app, Method::GET, BASE, "/api/v1/tenant", Some(&super_token), None).await;
    let tenant: oauthz_zid::TenantId = t["tenant"]["id"].as_str().unwrap().parse().unwrap();
    for kind in ["email", "sms"] {
        let sealed = state.sealer.seal(&oauthz_store::providers::seal_context(tenant, kind), br#"{"provider": "log"}"#);
        sqlx::query("INSERT INTO tenant_providers (tenant_id, kind, config_sealed) VALUES ($1, $2, $3)")
            .bind(tenant.to_string())
            .bind(kind)
            .bind(sealed)
            .execute(&state.db)
            .await
            .unwrap();
        let (s, e) =
            call(&app, Method::POST, BASE, &format!("/api/v1/tenant/providers/{kind}/test"), Some(&super_token), Some(json!({"to": "+15555550100"}))).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{e}");
    }

    // Nor does the server start with it as the deployment default.
    for sms in [false, true] {
        let mut config = state.config.as_ref().clone();
        config.public_url = "https://auth.example.com".parse().unwrap();
        if sms {
            config.sms_provider = Some(oauthz_authn::sender::SmsProvider::Log);
        } else {
            config.email_provider = Some(oauthz_authn::sender::EmailProvider::Log);
        }
        let e = oauthz_server::init(config, None).await.err().expect("refused").to_string();
        assert!(e.contains("OAUTHZ_ALLOW_LOG_PROVIDER"), "{e}");
    }
}

/// Without a deployment default, a kind with no provider cannot send; a
/// provider that cannot deliver, or whose stored configuration cannot be
/// opened, is an error, not a silent success.
#[tokio::test]
async fn providers_that_cannot_send() {
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(|c| {
        c.email_provider = None;
        c.sms_provider = None;
    })
    .await
    else {
        return;
    };
    let su = |m: Method, path: &'static str, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, path, Some(&tok), body).await }
    };
    let test = |kind: &'static str| {
        let to = if kind == "email" { "ops@example.com" } else { "+15555550100" };
        let path = if kind == "email" { "/api/v1/tenant/providers/email/test" } else { "/api/v1/tenant/providers/sms/test" };
        su(Method::POST, path, Some(json!({"to": to})))
    };

    for kind in ["email", "sms"] {
        let (s, e) = test(kind).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{kind}: {e}");
        assert!(e["detail"].as_str().unwrap_or_default().contains("provider is configured"), "{kind}: {e}");
    }

    // An endpoint that refuses connections.
    let dead = json!({"provider": "http", "endpoint": "http://127.0.0.1:1/x", "signing_key": "k".repeat(32)});
    for (kind, path) in [("email", "/api/v1/tenant/providers/email"), ("sms", "/api/v1/tenant/providers/sms")] {
        let (s, b) = su(Method::PUT, path, Some(dead.clone())).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let (s, e) = test(kind).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{kind}: {e}");
        assert!(e["type"].as_str().unwrap_or_default().ends_with("delivery_failed"), "{kind}: {e}");
    }
    // The same through SMTP and Twilio, which are not signed webhooks.
    let smtp = json!({"provider": "smtp", "host": "127.0.0.1", "port": 1, "security": "none", "from": "ops@example.com"});
    let twilio = json!({"provider": "twilio", "account_sid": "AC1", "auth_token": "t", "from": "+15555550199", "api_base": "http://127.0.0.1:1"});
    for (kind, path, body) in [("email", "/api/v1/tenant/providers/email", smtp), ("sms", "/api/v1/tenant/providers/sms", twilio)] {
        let (s, b) = su(Method::PUT, path, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let (s, e) = test(kind).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{kind}: {e}");
        assert!(e["type"].as_str().unwrap_or_default().ends_with("delivery_failed"), "{kind}: {e}");
    }

    // An email service's API that cannot be reached; its key is never shown.
    let resend = json!({"provider": "resend", "api_key": "re_secret", "from": "ops@example.com", "api_base": "http://127.0.0.1:1"});
    let (s, b) = su(Method::PUT, "/api/v1/tenant/providers/email", Some(resend)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["config"]["api_key"], "***", "{b}");
    let (s, e) = test("email").await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{e}");
    assert!(e["type"].as_str().unwrap_or_default().ends_with("delivery_failed"), "{e}");
    let (_, b) = su(Method::GET, "/api/v1/tenant/providers", None).await;
    assert_eq!((b["email"]["config"]["provider"].as_str(), b["email"]["config"]["api_key"].as_str()), (Some("resend"), Some("***")), "{b}");
    // A region or sending domain that is not a DNS name is refused on save.
    for bad in [
        json!({"provider": "ses", "region": "eu-west-1.evil/x", "access_key_id": "a", "secret_access_key": "s", "from": "ops@example.com"}),
        json!({"provider": "mailgun", "api_key": "k", "domain": "a/b", "from": "ops@example.com"}),
    ] {
        let (s, e) = su(Method::PUT, "/api/v1/tenant/providers/email", Some(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
        assert!(e["detail"].as_str().unwrap_or_default().contains("DNS name"), "{e}");
    }

    // A stored configuration that does not open, or opens to something
    // that is not a configuration.
    let tenant: String = sqlx::query_scalar("SELECT tenant_id FROM tenant_providers WHERE kind = 'email'").fetch_one(&state.db).await.unwrap();
    let context = oauthz_store::providers::seal_context(tenant.parse().unwrap(), "email");
    for sealed in [b"\x00garbage".to_vec(), state.sealer.seal(&context, b"not json")] {
        sqlx::query("UPDATE tenant_providers SET config_sealed = $1 WHERE kind = 'email'").bind(sealed).execute(&state.db).await.unwrap();
        assert_eq!(test("email").await.0, StatusCode::INTERNAL_SERVER_ERROR);
    }
}

/// Resolving the tenant: a request without a Host header is the default
/// tenant's; a custom domain whose stored org ID is corrupt is a server
/// error, not another tenant's or org's data.
#[tokio::test]
async fn tenancy_resolution_edges() {
    use tower::ServiceExt as _;
    let Some(Ctx { app, state, _guard: _g, .. }) = setup().await else { return };
    let req = axum::http::Request::get("/.well-known/openid-configuration").body(axum::body::Body::empty()).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let tenant: String = sqlx::query_scalar("SELECT id FROM tenants WHERE is_default").fetch_one(&state.db).await.unwrap();
    sqlx::query("ALTER TABLE domains DROP CONSTRAINT domains_org_id_fkey").execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO domains (id, tenant_id, org_id, hostname, status, verification_token) VALUES ('dom_x', $1, 'not-an-org', 'corrupt.example', 'verified', 't')")
        .bind(tenant)
        .execute(&state.db)
        .await
        .unwrap();
    let r = hraw(&app, Method::GET, "corrupt.example", "/.well-known/openid-configuration", &[], None).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", String::from_utf8_lossy(&r.body));
    // Nor does CORS allow any origin there.
    let r = hraw(
        &app,
        Method::OPTIONS,
        "corrupt.example",
        "/api/v1/me",
        &[("origin", "https://spa.example".into()), ("access-control-request-method", "GET".into())],
        None,
    )
    .await;
    assert!(r.headers.get("access-control-allow-origin").is_none(), "{:?}", r.headers);
}

/// First-start bootstrap run again (`bootstrap.rs`): a restart changes
/// nothing, a token file left from an earlier start blocks a new super admin,
/// a super admin granted by a concurrent start is respected, and a token file
/// written for a commit that fails is removed again.
#[tokio::test]
async fn bootstrap_on_restart_and_failure() {
    use oauthz_server::bootstrap::{ensure_default_tenant, ensure_super_admin};
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let cfg = (*state.config).clone();
    let db = &state.db;
    let tenant = ensure_default_tenant(db, &cfg).await.unwrap();
    ensure_super_admin(db, &cfg, tenant).await.unwrap();
    let (admin_id, email_verified): (String, bool) =
        sqlx::query_as("SELECT id, email_verified FROM users WHERE tenant_id = $1 AND email = 'admin@example.com'")
            .bind(tenant.to_string())
            .fetch_one(db)
            .await
            .unwrap();
    assert!(email_verified, "the configured bootstrap email is trusted for first sign-in");
    let grants: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM relation_tuples WHERE tenant_id = $1 AND object_type = 'system' AND object_id = 'platform'
         AND relation = 'super_admin' AND subject_type = 'user' AND subject_id = $2",
    )
    .bind(tenant.to_string())
    .bind(&admin_id)
    .fetch_one(db)
    .await
    .unwrap();
    assert_eq!(grants.0, 1, "the configured human user is a platform super admin");
    let tenant_admin: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM relation_tuples WHERE tenant_id = $1 AND object_type = 'tenant' AND object_id = $1
         AND relation = 'admin' AND subject_type = 'user' AND subject_id = $2",
    )
    .bind(tenant.to_string())
    .bind(&admin_id)
    .fetch_one(db)
    .await
    .unwrap();
    assert_eq!(tenant_admin.0, 1, "the configured user is also a default-tenant admin");
    let pat_owner: String = sqlx::query_scalar("SELECT owner_id FROM personal_access_tokens WHERE tenant_id = $1 AND name = 'bootstrap'")
        .bind(tenant.to_string())
        .fetch_one(db)
        .await
        .unwrap();
    assert_eq!(pat_owner, admin_id, "the one-time bootstrap PAT belongs to the human admin");
    let phc: String = sqlx::query_scalar("SELECT data->>'phc' FROM credentials WHERE tenant_id = $1 AND user_id = $2 AND kind = 'password'")
        .bind(tenant.to_string())
        .bind(&admin_id)
        .fetch_one(db)
        .await
        .unwrap();
    assert!(oauthz_authn::password::verify("test-password", Some(&phc)), "the configured password is hashed and usable");
    let tenants: (i64,) = sqlx::query_as("SELECT count(*) FROM tenants").fetch_one(db).await.unwrap();
    assert_eq!(tenants.0, 1, "a restart creates no second default tenant");
    let created: (i64,) = sqlx::query_as("SELECT count(*) FROM audit_events WHERE event_type = 'tenant.created'").fetch_one(db).await.unwrap();
    assert_eq!(created.0, 1, "and records no second creation");

    sqlx::query("DELETE FROM relation_tuples WHERE object_type = 'system'").execute(db).await.unwrap();
    let e = ensure_super_admin(db, &cfg, tenant).await.unwrap_err().to_string();
    assert!(e.contains("is present; remove it"), "{e}");

    // A missing admin credential is reported before any user is created.
    std::fs::remove_file(&cfg.bootstrap_pat_file).unwrap();
    let mut missing_email = cfg.clone();
    missing_email.bootstrap_admin_email = None;
    let e = ensure_super_admin(db, &missing_email, tenant).await.unwrap_err().to_string();
    assert!(e.contains("OAUTHZ_BOOTSTRAP_ADMIN_EMAIL and OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD are required"), "{e}");
    let mut missing_password = cfg.clone();
    missing_password.bootstrap_admin_password = None;
    let e = ensure_super_admin(db, &missing_password, tenant).await.unwrap_err().to_string();
    assert!(e.contains("OAUTHZ_BOOTSTRAP_ADMIN_EMAIL and OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD are required"), "{e}");
    let mut weak_password = cfg.clone();
    weak_password.bootstrap_admin_password = Some("tiny".into());
    let e = ensure_super_admin(db, &weak_password, tenant).await.unwrap_err().to_string();
    assert!(e.contains("at least"), "{e}");

    // If the configured human already exists, bootstrap updates their password
    // and verification state before granting the missing super-admin tuple.
    ensure_super_admin(db, &cfg, tenant).await.unwrap();
    assert!(cfg.bootstrap_pat_file.exists(), "bootstrap issues a fresh PAT for an existing configured user");

    // Another start granted a super admin between the first check and the lock.
    std::fs::remove_file(&cfg.bootstrap_pat_file).unwrap();
    sqlx::query("DELETE FROM relation_tuples WHERE object_type = 'system'").execute(db).await.unwrap();
    sqlx::query(
        "INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)
         VALUES ($1, 'system', 'elsewhere', 'super_admin', 'service_account', 'other', '')",
    )
    .bind(tenant.to_string())
    .execute(db)
    .await
    .unwrap();
    ensure_super_admin(db, &cfg, tenant).await.unwrap();
    assert!(!cfg.bootstrap_pat_file.exists(), "no token is written when a super admin appeared meanwhile");
    sqlx::query("DELETE FROM relation_tuples WHERE object_type = 'system'").execute(db).await.unwrap();

    // The commit fails after the token file was written: the file goes again.
    sqlx::raw_sql(
        "CREATE FUNCTION fail_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'commit refused'; END $$;
         CREATE CONSTRAINT TRIGGER fail_at_commit AFTER INSERT ON relation_tuples DEFERRABLE INITIALLY DEFERRED
             FOR EACH ROW EXECUTE FUNCTION fail_at_commit();",
    )
    .execute(db)
    .await
    .unwrap();
    let e = ensure_super_admin(db, &cfg, tenant).await.unwrap_err().to_string();
    assert!(e.contains("commit refused"), "{e}");
    assert!(!cfg.bootstrap_pat_file.exists(), "the token of a failed commit is removed");
}

/// The default tenant and its creation event commit together: when the
/// event cannot be recorded no tenant is left behind, and the next start
/// creates it, audited.
#[tokio::test]
async fn default_tenant_is_created_with_its_event_or_not_at_all() {
    use oauthz_server::bootstrap::ensure_default_tenant;
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let cfg = (*state.config).clone();
    let db = &state.db;
    // Retire the harness's default tenant so that a start has to create one.
    sqlx::query("UPDATE tenants SET is_default = FALSE, slug = 'retired' WHERE is_default").execute(db).await.unwrap();
    sqlx::query("ALTER TABLE audit_events RENAME TO audit_events_gone").execute(db).await.unwrap();
    ensure_default_tenant(db, &cfg).await.unwrap_err();
    sqlx::query("ALTER TABLE audit_events_gone RENAME TO audit_events").execute(db).await.unwrap();
    let defaults: (i64,) = sqlx::query_as("SELECT count(*) FROM tenants WHERE is_default").fetch_one(db).await.unwrap();
    assert_eq!(defaults.0, 0, "no unaudited tenant is left behind");

    let tenant = ensure_default_tenant(db, &cfg).await.unwrap();
    let created: (i64,) = sqlx::query_as("SELECT count(*) FROM audit_events WHERE event_type = 'tenant.created' AND tenant_id = $1")
        .bind(tenant.to_string())
        .fetch_one(db)
        .await
        .unwrap();
    assert_eq!(created.0, 1, "the tenant is created with its event");
}

/// Two first starts at once: the one that loses the race to insert the
/// default tenant records nothing and adopts the winner's tenant, even
/// with a single database connection.
#[tokio::test]
async fn a_concurrent_first_start_adopts_the_default_tenant() {
    use oauthz_server::bootstrap::ensure_default_tenant;
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let cfg = (*state.config).clone();
    let db = state.db.clone();
    sqlx::query("UPDATE tenants SET is_default = FALSE, slug = 'retired' WHERE is_default").execute(&db).await.unwrap();
    // The other start: its tenant is inserted but not yet committed, so this
    // one finds no default tenant and then waits on the unique index.
    let mut other = db.begin().await.unwrap();
    let winner = oauthz_zid::TenantId::generate().to_string();
    sqlx::query("INSERT INTO tenants (id, slug, name, is_default) VALUES ($1, 'winner', 'Winner', TRUE)").bind(&winner).execute(&mut *other).await.unwrap();
    // On a pool of one connection: the read after a lost race must not wait
    // for the connection its own rolled-back insert held.
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_with((*db.connect_options()).clone())
        .await
        .unwrap();
    let loser = tokio::spawn(async move { ensure_default_tenant(&single, &cfg).await });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let waiting: (i64,) = sqlx::query_as("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")
            .fetch_one(&db)
            .await
            .unwrap();
        if waiting.0 > 0 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the second start never waited for the first");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    other.commit().await.unwrap();
    let adopted = loser.await.unwrap().unwrap();
    assert_eq!(adopted.to_string(), winner, "the second start adopts the first one's tenant");
    let defaults: (i64,) = sqlx::query_as("SELECT count(*) FROM tenants WHERE is_default").fetch_one(&db).await.unwrap();
    assert_eq!(defaults.0, 1);
    let created: (i64,) =
        sqlx::query_as("SELECT count(*) FROM audit_events WHERE event_type = 'tenant.created' AND tenant_id = $1").bind(&winner).fetch_one(&db).await.unwrap();
    assert_eq!(created.0, 0, "the loser records no creation (the winner's own start records it)");
}
