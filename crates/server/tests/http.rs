//! HTTP integration tests. Require a Postgres server:
//!
//! ```sh
//! OAUTHZ_TEST_DATABASE_URL=postgres://postgres@localhost:5433/postgres cargo test -p oauthz-server
//! ```
//!
//! Each run creates (and drops) a throwaway database. Skipped when the
//! variable is unset.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use oauthz_zid::{OrgId, TenantId};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;

struct TestDb {
    admin_url: String,
    name: String,
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let (url, name) = (self.admin_url.clone(), self.name.clone());
        // Best-effort cleanup on a fresh runtime (we may be inside tokio's).
        let _ = std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                if let Ok(mut c) = PgConnection::connect(&url).await {
                    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
                        .execute(&mut c)
                        .await;
                }
            })
        })
        .join();
    }
}

async fn setup() -> Option<(axum::Router, sqlx::PgPool, TestDb)> {
    let admin_url = std::env::var("OAUTHZ_TEST_DATABASE_URL").ok()?;
    let name = format!("oauthz_test_{}", rand::random::<u32>());
    let mut c = PgConnection::connect(&admin_url)
        .await
        .expect("connect admin db");
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&mut c)
        .await
        .unwrap();
    let mut db_url: url::Url = admin_url.parse().unwrap();
    db_url.set_path(&name);

    let config = oauthz_server::Config {
        region: "test1".into(),
        database_url: db_url.to_string(),
        redis_url: None,
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: "https://auth.example.com".parse().unwrap(),
        default_tenant_slug: "default".into(),
    };
    let state = oauthz_server::init(config).await.unwrap();
    let db = state.db.clone();
    Some((oauthz_server::app(state), db, TestDb { admin_url, name }))
}

async fn get(app: &axum::Router, host: &str, path: &str) -> (StatusCode, Value) {
    let req = Request::get(path)
        .header("host", host)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn host_routing_discovery_and_branding() {
    let Some((app, db, _guard)) = setup().await else {
        eprintln!("OAUTHZ_TEST_DATABASE_URL not set; skipping");
        return;
    };

    // Seed: tenant "acme" with org tree acme-corp → emea, and a custom domain bound to emea.
    let tenant = TenantId::generate().to_string();
    let root = OrgId::generate().to_string();
    let emea = OrgId::generate().to_string();
    sqlx::query("INSERT INTO tenants (id, slug, name, branding) VALUES ($1, 'acme', 'Acme', $2)")
        .bind(&tenant)
        .bind(json!({"display_name": "Acme", "theme": {"primary_color": "#111", "font_family": "Inter"}}))
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO orgs (id, tenant_id, slug, name, branding) VALUES ($1, $2, 'corp', 'Acme Corp', $3)")
        .bind(&root)
        .bind(&tenant)
        .bind(json!({"logo_url": "https://cdn/acme.svg"}))
        .execute(&db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO orgs (id, tenant_id, parent_id, slug, name, ancestors, branding)
         VALUES ($1, $2, $3, 'emea', 'EMEA', ARRAY[$3], $4)",
    )
    .bind(&emea)
    .bind(&tenant)
    .bind(&root)
    .bind(json!({"theme": {"primary_color": "#e00"}}))
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO domains (id, tenant_id, org_id, hostname, status, verification_token)
         VALUES ($1, $2, $3, 'login.acme-emea.io', 'verified', 'tok')",
    )
    .bind(oauthz_zid::DomainId::generate().to_string())
    .bind(&tenant)
    .bind(&emea)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO domains (id, tenant_id, hostname, status, verification_token)
         VALUES ($1, $2, 'unverified.acme.io', 'pending', 'tok')",
    )
    .bind(oauthz_zid::DomainId::generate().to_string())
    .bind(&tenant)
    .execute(&db)
    .await
    .unwrap();

    // Base domain → default tenant, canonical issuer.
    let (s, d) = get(
        &app,
        "auth.example.com",
        "/.well-known/openid-configuration",
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d["issuer"], "https://auth.example.com");
    assert_eq!(d["token_endpoint"], "https://auth.example.com/oauth/token");

    // Tenant subdomain.
    let (_, c) = get(&app, "acme.auth.example.com", "/api/v1/context").await;
    assert_eq!(c["tenant_id"], tenant.as_str());
    assert_eq!(c["org_id"], Value::Null);
    assert_eq!(c["issuer"], "https://acme.auth.example.com");

    // Org subdomain (root orgs only).
    let (_, c) = get(&app, "corp.acme.auth.example.com:443", "/api/v1/context").await;
    assert_eq!(c["org_id"], root.as_str());

    // Custom domain bound to a nested org.
    let (_, c) = get(&app, "LOGIN.acme-emea.io", "/api/v1/context").await;
    assert_eq!(c["tenant_id"], tenant.as_str());
    assert_eq!(c["org_id"], emea.as_str());
    assert_eq!(c["issuer"], "https://login.acme-emea.io");

    // Unknown / unverified / spoofed hosts never become the issuer.
    for host in [
        "evil.com",
        "unverified.acme.io",
        "nope.auth.example.com",
        "x.y.z.auth.example.com",
    ] {
        let (_, d) = get(&app, host, "/.well-known/openid-configuration").await;
        assert_eq!(d["issuer"], "https://auth.example.com", "{host}");
    }

    // Branding inherits tenant → corp → emea.
    let (s, b) = get(&app, "login.acme-emea.io", "/api/v1/branding").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["display_name"], "Acme");
    assert_eq!(b["logo_url"], "https://cdn/acme.svg");
    assert_eq!(b["theme"]["primary_color"], "#e00");
    assert_eq!(b["theme"]["font_family"], "Inter");

    let (s, _) = get(&app, "auth.example.com", "/readyz").await;
    assert_eq!(s, StatusCode::OK);
}
