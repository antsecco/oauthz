//! HTTP integration tests. Require a Postgres server:
//!
//! ```sh
//! OAUTHZ_TEST_DATABASE_URL=postgres://postgres@localhost:5433/postgres cargo test -p oauthz-server
//! ```
//!
//! Each test creates (and drops) a throwaway database. Skipped when the
//! variable is unset.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use oauthz_server::dns::StaticResolver;
use oauthz_zid::{OrgId, TenantId};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;

const BASE: &str = "auth.example.com";

struct TestDb {
    admin_url: String,
    name: String,
    dir: std::path::PathBuf,
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let (url, name) = (self.admin_url.clone(), self.name.clone());
        let _ = std::fs::remove_dir_all(&self.dir);
        // Best-effort cleanup on a fresh runtime (we may be inside tokio's).
        let _ = std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                if let Ok(mut c) = PgConnection::connect(&url).await {
                    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")))
                        .execute(&mut c)
                        .await;
                }
            })
        })
        .join();
    }
}

struct Ctx {
    app: axum::Router,
    state: oauthz_server::AppState,
    dns: Arc<StaticResolver>,
    super_token: String,
    _guard: TestDb,
}

async fn setup() -> Option<Ctx> {
    setup_with(|_| {}).await
}

async fn setup_with(tweak: impl FnOnce(&mut oauthz_server::Config)) -> Option<Ctx> {
    let admin_url = std::env::var("OAUTHZ_TEST_DATABASE_URL").ok()?;
    let name = format!("oauthz_test_{}", rand::random::<u32>());
    let mut c = PgConnection::connect(&admin_url)
        .await
        .expect("connect admin db");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut c)
        .await
        .unwrap();
    let mut db_url: url::Url = admin_url.parse().unwrap();
    db_url.set_path(&name);
    let dir = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&dir).unwrap();

    let mut config = oauthz_server::Config::for_tests(
        db_url.as_str(),
        &oauthz_domain::crypto::Sealer::generate_key(),
        &format!("https://{BASE}"),
    );
    config.region = "test1".into();
    config.bootstrap_pat_file = dir.join("bootstrap.pat");
    config.trust_proxy_headers = true;
    config.email_provider = Some(oauthz_authn::sender::EmailProvider::Log);
    config.sms_provider = Some(oauthz_authn::sender::SmsProvider::Log);
    tweak(&mut config);
    let pat_file = config.bootstrap_pat_file.clone();
    let dns = Arc::new(StaticResolver::default());
    let state = oauthz_server::init(config, Some(dns.clone()))
        .await
        .unwrap();
    let super_token = std::fs::read_to_string(pat_file).unwrap().trim().to_owned();
    Some(Ctx {
        app: oauthz_server::app(state.clone()),
        state,
        dns,
        super_token,
        _guard: TestDb {
            admin_url,
            name,
            dir,
        },
    })
}

async fn call(
    app: &axum::Router,
    method: Method,
    host: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host)
        .header("x-forwarded-for", "203.0.113.7");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(app: &axum::Router, host: &str, path: &str) -> (StatusCode, Value) {
    call(app, Method::GET, host, path, None, None).await
}

macro_rules! skip_without_db {
    () => {
        match setup().await {
            Some(c) => c,
            None => {
                eprintln!("OAUTHZ_TEST_DATABASE_URL not set; skipping");
                return;
            }
        }
    };
}

/// A local HTTP server recording requests; replies with `reply`.
async fn receiver(reply: Value) -> (String, Arc<Mutex<Vec<(axum::http::HeaderMap, Value)>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let seen = s2.clone();
                let reply = reply.clone();
                async move {
                    // Verify against the raw body, as receivers must.
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let mut h = headers.clone();
                    h.insert(
                        "x-raw-body",
                        axum::http::HeaderValue::from_bytes(&body).unwrap(),
                    );
                    seen.lock().unwrap().push((h, v));
                    axum::Json(reply)
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/hook"), seen)
}

#[tokio::test]
async fn host_routing_discovery_and_branding() {
    let Ctx {
        app,
        state,
        _guard: _g,
        ..
    } = skip_without_db!();
    let db = state.db.clone();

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
    for (host, status, org) in [
        ("login.acme-emea.io", "verified", Some(&emea)),
        ("unverified.acme.io", "pending", None),
    ] {
        sqlx::query(
            "INSERT INTO domains (id, tenant_id, org_id, hostname, status, verification_token) VALUES ($1, $2, $3, $4, $5, 'tok')",
        )
        .bind(oauthz_zid::DomainId::generate().to_string())
        .bind(&tenant)
        .bind(org)
        .bind(host)
        .bind(status)
        .execute(&db)
        .await
        .unwrap();
    }

    let (s, d) = get(&app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d["issuer"], "https://auth.example.com");
    assert_eq!(d["token_endpoint"], "https://auth.example.com/oauth/token");

    let (_, c) = get(&app, "acme.auth.example.com", "/api/v1/context").await;
    assert_eq!(c["tenant_id"], tenant.as_str());
    assert_eq!(c["org_id"], Value::Null);
    assert_eq!(c["issuer"], "https://acme.auth.example.com");

    let (_, c) = get(&app, "corp.acme.auth.example.com:443", "/api/v1/context").await;
    assert_eq!(c["org_id"], root.as_str());

    let (_, c) = get(&app, "LOGIN.acme-emea.io", "/api/v1/context").await;
    assert_eq!(c["org_id"], emea.as_str());
    assert_eq!(c["issuer"], "https://login.acme-emea.io");

    for host in [
        "evil.com",
        "unverified.acme.io",
        "nope.auth.example.com",
        "x.y.z.auth.example.com",
    ] {
        let (_, d) = get(&app, host, "/.well-known/openid-configuration").await;
        assert_eq!(d["issuer"], "https://auth.example.com", "{host}");
    }

    let (s, b) = get(&app, "login.acme-emea.io", "/api/v1/branding").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["display_name"], "Acme");
    assert_eq!(b["logo_url"], "https://cdn/acme.svg");
    assert_eq!(b["theme"]["primary_color"], "#e00");
    assert_eq!(b["theme"]["font_family"], "Inter");
}

#[tokio::test]
async fn management_audit_and_actions() {
    let Ctx {
        app,
        state,
        dns,
        super_token,
        _guard: _g,
    } = skip_without_db!();
    let acme = "acme.auth.example.com";
    let su = Some(super_token.as_str());

    // --- Super admin creates a tenant -------------------------------------
    let (s, me) = call(&app, Method::GET, BASE, "/api/v1/me", su, None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(
        call(&app, Method::GET, BASE, "/api/v1/me", None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(
            &app,
            Method::GET,
            BASE,
            "/api/v1/me",
            Some("oaz_pat_xxx"),
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let (s, created) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/system/tenants",
        su,
        Some(json!({"slug": "acme", "name": "Acme"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    assert_eq!(created["tenant"]["url"], "https://acme.auth.example.com");
    let tenant_id = created["tenant"]["id"].as_str().unwrap().to_owned();
    let admin_token = created["admin"]["token"].as_str().unwrap().to_owned();
    let admin = Some(admin_token.as_str());
    let (s, _) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/system/tenants",
        su,
        Some(json!({"slug": "acme", "name": "Dup"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Tokens are bound to their tenant's hosts; tenant admins are not super admins.
    assert_eq!(
        call(&app, Method::GET, BASE, "/api/v1/me", admin, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&app, Method::GET, acme, "/api/v1/me", su, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (s, _) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/system/tenants",
        admin,
        Some(json!({"slug": "x", "name": "X"})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // --- Webhook on org events ----------------------------------------------
    let (hook_url, seen) = receiver(json!({})).await;
    let (s, target) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/actions/targets",
        admin,
        Some(json!({"name": "org-hook", "target_type": "webhook", "endpoint": hook_url})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{target}");
    let signing_key = target["signing_key"].as_str().unwrap().to_owned();
    let (s, e) = call(
        &app,
        Method::PUT,
        acme,
        "/api/v1/actions/executions",
        admin,
        Some(json!({"condition": "event:org.*", "target_ids": [target["id"]]})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let (s, _) = call(
        &app,
        Method::PUT,
        acme,
        "/api/v1/actions/executions",
        admin,
        Some(json!({"condition": "event:bogus", "target_ids": [target["id"]]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // --- Nested orgs with their own URLs -------------------------------------
    let (s, corp) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/orgs",
        admin,
        Some(json!({"slug": "corp", "name": "Acme Corp"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{corp}");
    assert_eq!(corp["urls"], json!(["https://corp.acme.auth.example.com"]));
    let corp_id = corp["id"].as_str().unwrap().to_owned();
    let (s, emea) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/orgs",
        admin,
        Some(json!({"slug": "emea", "name": "EMEA", "parent_id": corp_id})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{emea}");
    let emea_id = emea["id"].as_str().unwrap().to_owned();
    assert_eq!(emea["ancestors"], json!([corp_id]));

    // Org subdomain resolves to the org.
    let (_, c) = get(&app, "corp.acme.auth.example.com", "/api/v1/context").await;
    assert_eq!(c["org_id"], corp_id.as_str());

    // Custom domain for the nested org, verified by DNS TXT.
    let (s, dom) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/domains",
        admin,
        Some(json!({"hostname": "Login.Acme-EMEA.io", "org_id": emea_id})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{dom}");
    assert_eq!(dom["hostname"], "login.acme-emea.io");
    assert_eq!(dom["status"], "pending");
    assert_eq!(
        dom["verification"]["name"],
        "_oauthz-challenge.login.acme-emea.io"
    );
    let dom_id = dom["id"].as_str().unwrap().to_owned();
    let (s, _) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/domains",
        admin,
        Some(json!({"hostname": "x.auth.example.com"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let verify = format!("/api/v1/domains/{dom_id}/verify");
    let (_, v) = call(&app, Method::POST, acme, &verify, admin, None).await;
    assert_eq!(v["status"], "failed");
    // Not routed until verified.
    let (_, c) = get(&app, "login.acme-emea.io", "/api/v1/context").await;
    assert_ne!(c["org_id"], emea_id.as_str());
    dns.set(
        "_oauthz-challenge.login.acme-emea.io",
        vec![dom["verification"]["value"].as_str().unwrap().to_owned()],
    );
    let (_, v) = call(&app, Method::POST, acme, &verify, admin, None).await;
    assert_eq!(v["status"], "verified", "{v}");
    let (_, c) = get(&app, "login.acme-emea.io", "/api/v1/context").await;
    assert_eq!(c["org_id"], emea_id.as_str());
    let (_, e) = call(
        &app,
        Method::GET,
        acme,
        &format!("/api/v1/orgs/{emea_id}"),
        admin,
        None,
    )
    .await;
    assert_eq!(e["urls"], json!(["https://login.acme-emea.io"]));

    // --- Org-scoped service account ------------------------------------------
    let (s, sa) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/service-accounts",
        admin,
        Some(json!({"name": "corp-bot", "org_id": corp_id})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{sa}");
    let sa_id = sa["id"].as_str().unwrap().to_owned();
    let (s, tok) = call(
        &app,
        Method::POST,
        acme,
        &format!("/api/v1/service-accounts/{sa_id}/tokens"),
        admin,
        Some(json!({"name": "ci", "expires_in_days": 30})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    assert_eq!(
        tok["org_id"],
        corp_id.as_str(),
        "org-owned SA tokens are confined to the org"
    );
    let bot_token = tok["token"].as_str().unwrap().to_owned();
    let bot = Some(bot_token.as_str());

    let child = json!({"slug": "apac", "name": "APAC", "parent_id": corp_id});
    assert_eq!(
        call(
            &app,
            Method::POST,
            acme,
            "/api/v1/orgs",
            bot,
            Some(child.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (s, w) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/authz/tuples",
        admin,
        Some(json!({"writes": [format!("org:{corp_id}#admin@sa:{sa_id}")]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{w}");
    assert_eq!(
        call(&app, Method::POST, acme, "/api/v1/orgs", bot, Some(child))
            .await
            .0,
        StatusCode::CREATED
    );
    // Still confined: no root orgs, no tenant-wide audit.
    assert_eq!(
        call(
            &app,
            Method::POST,
            acme,
            "/api/v1/orgs",
            bot,
            Some(json!({"slug": "r", "name": "R"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, Method::GET, acme, "/api/v1/audit", bot, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, scoped) = call(
        &app,
        Method::GET,
        acme,
        &format!("/api/v1/audit?org_id={corp_id}"),
        bot,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        scoped["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["org_id"] == corp_id.as_str())
    );
    // System relationships can't be written by tenants.
    let (s, _) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/authz/tuples",
        admin,
        Some(json!({"writes": [format!("system:platform#super_admin@sa:{sa_id}")]})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, chk) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/authz/check",
        bot,
        Some(json!({"object": format!("org:{emea_id}"), "relation": "can_manage"})),
    )
    .await;
    assert_eq!(chk["allowed"], true);

    // --- Webhook deliveries ------------------------------------------------------
    let n = oauthz_server::actions_runtime::run_once(&state)
        .await
        .unwrap();
    assert_eq!(n, 3, "corp, emea and apac creation");
    let deliveries = seen.lock().unwrap().clone();
    assert_eq!(deliveries.len(), 3);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    for (h, body) in &deliveries {
        assert_eq!(body["event_type"], "org.created");
        assert_eq!(body["tenant_id"], tenant_id.as_str());
        let sig = h.get("oauthz-signature").unwrap().to_str().unwrap();
        let raw = h.get("x-raw-body").unwrap().as_bytes();
        oauthz_domain::webhook::verify(sig, &signing_key, raw, now, 300).expect("valid signature");
    }
    assert_eq!(
        oauthz_server::actions_runtime::run_once(&state)
            .await
            .unwrap(),
        0,
        "nothing left to deliver"
    );
    let (_, ds) = call(
        &app,
        Method::GET,
        acme,
        &format!(
            "/api/v1/actions/targets/{}/deliveries",
            target["id"].as_str().unwrap()
        ),
        admin,
        None,
    )
    .await;
    assert!(
        ds["deliveries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["status"] == "succeeded")
    );

    // --- Synchronous function call ----------------------------------------------
    let (call_url, _) = receiver(json!({"claims": {"plan": "enterprise"}})).await;
    let (_, ct) = call(&app, Method::POST, acme, "/api/v1/actions/targets", admin, Some(json!({"name": "claims", "target_type": "call", "endpoint": call_url, "interrupt_on_error": true}))).await;
    let (s, _) = call(
        &app,
        Method::PUT,
        acme,
        "/api/v1/actions/executions",
        admin,
        Some(json!({"condition": "function:pre_access_token", "target_ids": [target["id"]]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "functions need call targets");
    let (s, _) = call(
        &app,
        Method::PUT,
        acme,
        "/api/v1/actions/executions",
        admin,
        Some(json!({"condition": "function:pre_access_token", "target_ids": [ct["id"]]})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let out = oauthz_server::actions_runtime::invoke_sync(
        &state,
        tenant_id.parse().unwrap(),
        &["function:pre_access_token".into()],
        json!({"claims": {}}),
    )
    .await
    .unwrap();
    assert_eq!(out["claims"]["plan"], "enterprise");

    // --- Audit -------------------------------------------------------------------
    let (s, audit) = call(
        &app,
        Method::GET,
        acme,
        "/api/v1/audit?event_type=org.*",
        admin,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let evs = audit["events"].as_array().unwrap();
    assert_eq!(evs.len(), 3);
    assert!(evs.iter().all(|e| e["actor_type"] == "sa"
        && e["ip"] == "203.0.113.7/32"
        && e["request_id"].is_string()));
    let (_, all) = call(
        &app,
        Method::GET,
        acme,
        "/api/v1/audit?limit=500",
        admin,
        None,
    )
    .await;
    let types: Vec<&str> = all["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event_type"].as_str().unwrap())
        .collect();
    for t in [
        "tenant.created",
        "sa.created",
        "pat.created",
        "action.target_created",
        "action.execution_set",
        "domain.added",
        "domain.verification_failed",
        "domain.verified",
        "authz.tuples_written",
    ] {
        assert!(types.contains(&t), "missing {t} in {types:?}");
    }
    // The super admin's tenant sees the tenant creation too.
    let (_, sys) = call(
        &app,
        Method::GET,
        BASE,
        "/api/v1/audit?event_type=tenant.created",
        su,
        None,
    )
    .await;
    assert!(
        sys["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["resource_id"] == tenant_id.as_str())
    );

    // Append-only at the database level.
    assert!(
        sqlx::query("UPDATE audit_events SET event_type = 'x'")
            .execute(&state.db)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM audit_events")
            .execute(&state.db)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn mutations_without_audit_events_are_refused() {
    let Ctx {
        state, _guard: _g, ..
    } = skip_without_db!();
    let t = oauthz_store::tenants::default_tenant(&state.db)
        .await
        .unwrap();
    let ctx = oauthz_store::AuditCtx {
        tenant_id: t.id,
        actor: oauthz_store::Actor::system(),
        meta: Default::default(),
    };
    let mut tx = oauthz_store::AuditedTx::begin(&state.db, ctx)
        .await
        .unwrap();
    sqlx::query("UPDATE tenants SET name = 'sneaky' WHERE id = $1")
        .bind(t.id.to_string())
        .execute(tx.conn())
        .await
        .unwrap();
    assert!(matches!(
        tx.commit().await,
        Err(oauthz_store::StoreError::Unaudited)
    ));
    assert_eq!(
        oauthz_store::tenants::get(&state.db, t.id)
            .await
            .unwrap()
            .name,
        "Default"
    );
}

// ---------------------------------------------------------------------------
// OAuth 2.1 / OIDC end to end
// ---------------------------------------------------------------------------

struct Raw {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl Raw {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn location(&self) -> url::Url {
        let l = self.headers.get("location").expect("location header").to_str().unwrap();
        url::Url::parse(l).unwrap_or_else(|_| url::Url::parse(&format!("https://{BASE}{l}")).unwrap())
    }
    /// `name=value` pairs from Set-Cookie headers.
    fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect()
    }
}

async fn raw(app: &axum::Router, method: Method, path: &str, headers: &[(&str, String)], body: Option<String>) -> Raw {
    let mut req = Request::builder().method(method).uri(path).header("host", BASE);
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")) {
        req = req.header("x-forwarded-for", "203.0.113.7");
    }
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let res = app.clone().oneshot(req.body(body.map(Body::from).unwrap_or_else(Body::empty)).unwrap()).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    Raw { status, headers, body }
}

fn query(u: &url::Url, k: &str) -> Option<String> {
    u.query_pairs().find(|(a, _)| a == k).map(|(_, v)| v.into_owned())
}

fn basic(id: &str, secret: &str) -> (&'static str, String) {
    use base64::Engine as _;
    ("authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))))
}

const FORM: &str = "application/x-www-form-urlencoded";

fn enc(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}

async fn token_req(app: &axum::Router, auth: (&'static str, String), pairs: &[(&str, &str)]) -> Raw {
    raw(app, Method::POST, "/oauth/token", &[("content-type", FORM.into()), auth], Some(enc(pairs))).await
}

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn authorize_url(client_id: &str, org: &str, extra: &str) -> String {
    format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb\
         &scope=openid%20profile%20email%20offline_access&state=xyz&nonce=n-0S6&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&org_id={org}{extra}"
    )
}

/// Runs authorize → login (if no session cookie) and returns
/// (code, session cookie).
async fn sign_in(app: &axum::Router, client_id: &str, org: &str, user: &str, password: &str) -> (Raw, Option<String>) {
    let r = raw(app, Method::GET, &authorize_url(client_id, org, ""), &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let loc = r.location();
    assert_eq!(loc.path(), "/login");
    let flow = query(&loc, "flow").unwrap();
    let flow_cookie = r.cookies().into_iter().find(|c| c.starts_with("oauthz_flow_")).unwrap();
    let res = raw(
        app,
        Method::POST,
        &format!("/login/flows/{flow}/password"),
        &[("content-type", "application/json".into()), ("cookie", flow_cookie)],
        Some(json!({"username": user, "password": password}).to_string()),
    )
    .await;
    let session = res.cookies().into_iter().find(|c| c.starts_with("oauthz_session=") && c.len() > "oauthz_session=".len());
    (res, session)
}

fn code_from(res: &Raw) -> String {
    let to = url::Url::parse(res.json()["redirect_to"].as_str().expect("redirect_to")).unwrap();
    assert_eq!(query(&to, "state").as_deref(), Some("xyz"));
    assert_eq!(query(&to, "iss").as_deref(), Some(format!("https://{BASE}").as_str()));
    query(&to, "code").expect("code in redirect")
}

#[tokio::test]
async fn oauth_authorization_code_flow_end_to_end() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let post = |path: &'static str, body: Value| {
        let app = app.clone();
        let tok = super_token.clone();
        async move { call(&app, Method::POST, BASE, path, Some(&tok), Some(body)).await }
    };

    // Setup: org, project, confidential web app, service app, users.
    let (s, org) = post("/api/v1/orgs", json!({"slug": "acme", "name": "Acme"})).await;
    assert_eq!(s, StatusCode::CREATED, "{org}");
    let org_id = org["id"].as_str().unwrap().to_owned();
    let (s, proj) = post("/api/v1/projects", json!({"org_id": org_id, "slug": "web", "name": "Web"})).await;
    assert_eq!(s, StatusCode::CREATED, "{proj}");
    let pid = proj["id"].as_str().unwrap().to_owned();
    let (s, web) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{pid}/apps"), su, Some(json!({
        "name": "Web", "app_type": "web",
        "redirect_uris": ["https://app.example/cb"], "post_logout_redirect_uris": ["https://app.example/bye"],
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{web}");
    let client_id = web["client_id"].as_str().unwrap().to_owned();
    let secret = web["client_secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("oaz_cs_"));
    // Registration rules: http redirect URIs (non-loopback) are refused.
    let (s, _) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{pid}/apps"), su, Some(json!({
        "name": "Bad", "app_type": "spa", "redirect_uris": ["http://evil.example/cb"],
    }))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, alice) = post("/api/v1/users", json!({"username": "alice", "email": "alice@acme.test", "email_verified": true, "given_name": "Alice", "password": "correct horse battery"})).await;
    assert_eq!(s, StatusCode::CREATED, "{alice}");
    let alice_id = alice["id"].as_str().unwrap().to_owned();
    let (s, _) = post("/api/v1/users", json!({"username": "bob", "password": "bob's long password"})).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = post("/api/v1/users", json!({"username": "weak", "password": "short"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "password policy");
    let (s, b) = call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{org_id}/members"), su, Some(json!({"principal_id": alice_id}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{b}");

    // Untrusted redirect URI: error page, never a redirect.
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, "").replace("app.example%2Fcb", "evil.example%2Fcb"), &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.headers.get("location").is_none());
    // Missing PKCE: error redirect to the (valid) client.
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, "").replace("&code_challenge_method=S256", ""), &[], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("invalid_request"));
    // prompt=none without a session.
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, "&prompt=none"), &[], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("login_required"));

    // A flow cannot be driven from another browser (no binding cookie).
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, ""), &[], None).await;
    let flow = query(&r.location(), "flow").unwrap();
    let stolen = raw(&app, Method::POST, &format!("/login/flows/{flow}/password"), &[("content-type", "application/json".into())],
        Some(json!({"username": "alice", "password": "correct horse battery"}).to_string())).await;
    assert_eq!(stolen.status, StatusCode::FORBIDDEN);

    // Wrong password, then bob (valid credentials, not a member).
    let (res, _) = sign_in(&app, &client_id, &org_id, "alice", "wrong password").await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let (res, _) = sign_in(&app, &client_id, &org_id, "bob", "bob's long password").await;
    let to = url::Url::parse(res.json()["redirect_to"].as_str().unwrap()).unwrap();
    assert_eq!(query(&to, "error").as_deref(), Some("access_denied"));

    // Alice signs in.
    let (res, session) = sign_in(&app, &client_id, &org_id, "alice", "correct horse battery").await;
    assert_eq!(res.status, StatusCode::OK, "{}", String::from_utf8_lossy(&res.body));
    let session = session.expect("session cookie");
    let code = code_from(&res);

    // Wrong verifier and wrong secret are refused (the code stays usable).
    let bad = token_req(&app, basic(&client_id, &secret), &[("grant_type", "authorization_code"), ("code", &code),
        ("redirect_uri", "https://app.example/cb"), ("code_verifier", &VERIFIER.replace('d', "e"))]).await;
    assert_eq!(bad.json()["error"], "invalid_grant");
    let bad = token_req(&app, basic(&client_id, "oaz_cs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), &[("grant_type", "authorization_code"),
        ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)]).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.json()["error"], "invalid_client");

    let t1 = token_req(&app, basic(&client_id, &secret), &[("grant_type", "authorization_code"), ("code", &code),
        ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)]).await;
    assert_eq!(t1.status, StatusCode::OK, "{}", String::from_utf8_lossy(&t1.body));
    assert_eq!(t1.headers["cache-control"], "no-store");
    let t1 = t1.json();
    let (access1, rt1) = (t1["access_token"].as_str().unwrap().to_owned(), t1["refresh_token"].as_str().unwrap().to_owned());

    // ID token verifies against the published JWKS and carries the request's context.
    let jwks = raw(&app, Method::GET, "/oauth/jwks", &[], None).await.json();
    let keys = jwks["keys"].as_array().unwrap().clone();
    assert!(!keys.is_empty() && keys.iter().all(|k| k.get("d").is_none()), "no private parts");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let idt = oauthz_oidc::jwt::verify(t1["id_token"].as_str().unwrap(), &keys,
        &oauthz_oidc::jwt::Validation { issuer: &format!("https://{BASE}"), typ: None, now, leeway: 0 }).unwrap();
    assert_eq!(idt["sub"], alice_id);
    assert_eq!(idt["aud"], client_id);
    assert_eq!(idt["nonce"], "n-0S6");
    assert_eq!(idt["org_id"], org_id);
    assert_eq!(idt["email"], "alice@acme.test");
    assert_eq!(idt["amr"], json!(["pwd"]));
    assert_eq!(idt["at_hash"], oauthz_oidc::jwt::half_hash(oauthz_oidc::Alg::RS256, &access1));

    // UserInfo.
    let ui = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {access1}"))], None).await;
    assert_eq!(ui.status, StatusCode::OK);
    assert_eq!(ui.json()["given_name"], "Alice");

    // Code replay is refused and revokes what the code produced.
    let replay = token_req(&app, basic(&client_id, &secret), &[("grant_type", "authorization_code"), ("code", &code),
        ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)]).await;
    assert_eq!(replay.json()["error"], "invalid_grant");
    let ui = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {access1}"))], None).await;
    assert_eq!(ui.status, StatusCode::UNAUTHORIZED, "access token from replayed code revoked");
    let r = token_req(&app, basic(&client_id, &secret), &[("grant_type", "refresh_token"), ("refresh_token", &rt1)]).await;
    assert_eq!(r.json()["error"], "invalid_grant", "refresh family from replayed code revoked");

    // SSO: the session cookie skips the login page.
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, ""), &[("cookie", session.clone())], None).await;
    let to = r.location();
    assert_eq!(to.host_str(), Some("app.example"), "redirected straight back");
    let code2 = query(&to, "code").unwrap();
    let t2 = token_req(&app, basic(&client_id, &secret), &[("grant_type", "authorization_code"), ("code", &code2),
        ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)]).await.json();
    let rt2 = t2["refresh_token"].as_str().unwrap().to_owned();

    // Rotation, then reuse detection revokes the whole family.
    let t3 = token_req(&app, basic(&client_id, &secret), &[("grant_type", "refresh_token"), ("refresh_token", &rt2)]).await;
    assert_eq!(t3.status, StatusCode::OK, "{}", String::from_utf8_lossy(&t3.body));
    let rt3 = t3.json()["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(rt2, rt3);
    let wider = token_req(&app, basic(&client_id, &secret), &[("grant_type", "refresh_token"), ("refresh_token", &rt3), ("scope", "openid admin")]).await;
    assert_eq!(wider.json()["error"], "invalid_scope");
    let reuse = token_req(&app, basic(&client_id, &secret), &[("grant_type", "refresh_token"), ("refresh_token", &rt2)]).await;
    assert_eq!(reuse.json()["error"], "invalid_grant");
    let after = token_req(&app, basic(&client_id, &secret), &[("grant_type", "refresh_token"), ("refresh_token", &rt3)]).await;
    assert_eq!(after.json()["error"], "invalid_grant", "successor revoked with the family");

    // Introspection and revocation of an access token.
    let access2 = t2["access_token"].as_str().unwrap();
    let intro = |tok: String| {
        let app = app.clone();
        let (cid, sec) = (client_id.clone(), secret.clone());
        async move {
            raw(&app, Method::POST, "/oauth/introspect", &[("content-type", FORM.into()), basic(&cid, &sec)], Some(enc(&[("token", &tok)]))).await.json()
        }
    };
    assert_eq!(intro(access2.to_owned()).await["active"], true);
    let rv = raw(&app, Method::POST, "/oauth/revoke", &[("content-type", FORM.into()), basic(&client_id, &secret)], Some(enc(&[("token", access2)]))).await;
    assert_eq!(rv.status, StatusCode::OK);
    assert_eq!(intro(access2.to_owned()).await["active"], false);
    assert_eq!(intro("garbage".into()).await["active"], false);

    // Logout ends the session: refresh tokens die and SSO stops working.
    let code4 = query(&raw(&app, Method::GET, &authorize_url(&client_id, &org_id, ""), &[("cookie", session.clone())], None).await.location(), "code").unwrap();
    let t4 = token_req(&app, basic(&client_id, &secret), &[("grant_type", "authorization_code"), ("code", &code4),
        ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)]).await.json();
    let lo = raw(&app, Method::GET, &format!("/oauth/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fbye&state=s1"),
        &[("cookie", session.clone())], None).await;
    assert_eq!(lo.location().as_str(), "https://app.example/bye?state=s1");
    let r = token_req(&app, basic(&client_id, &secret), &[("grant_type", "refresh_token"), ("refresh_token", t4["refresh_token"].as_str().unwrap())]).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    let ui = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {}", t4["access_token"].as_str().unwrap()))], None).await;
    assert_eq!(ui.status, StatusCode::UNAUTHORIZED, "session-bound access token dies with the session");
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, "&prompt=none"), &[("cookie", session)], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("login_required"));
    let bad_logout = raw(&app, Method::GET, &format!("/oauth/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fevil.example"), &[], None).await;
    assert_eq!(bad_logout.status, StatusCode::BAD_REQUEST);

    // Client credentials for a service app.
    let (_, svc) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{pid}/apps"), su, Some(json!({
        "name": "Svc", "app_type": "service", "allowed_scopes": ["reports:read"],
    }))).await;
    let cc = raw(&app, Method::POST, "/oauth/token", &[("content-type", FORM.into())], Some(enc(&[
        ("grant_type", "client_credentials"), ("client_id", svc["client_id"].as_str().unwrap()),
        ("client_secret", svc["client_secret"].as_str().unwrap()), ("scope", "reports:read openid admin"),
    ]))).await.json();
    assert_eq!(cc["scope"], "reports:read");
    assert!(cc.get("refresh_token").is_none() && cc.get("id_token").is_none());

    // Everything above is audited.
    let (_, audit) = call(&app, Method::GET, BASE, "/api/v1/audit?limit=500", su, None).await;
    let types: Vec<&str> = audit["events"].as_array().unwrap().iter().filter_map(|e| e["event_type"].as_str()).collect();
    for t in ["session.login_succeeded", "session.login_failed", "token.issued", "token.code_replay_detected",
              "token.refresh_reuse_detected", "token.revoked", "session.logged_out", "key.created", "app.created", "member.added"] {
        assert!(types.contains(&t), "missing audit event {t}: {types:?}");
    }
    drop(state);
}

// ---------------------------------------------------------------------------
// Multi-step login, self-service and management CRUD
// ---------------------------------------------------------------------------

/// Starts a local (non-OAuth) sign-in: returns (flow id, flow cookie).
async fn local_flow(app: &axum::Router, extra: &[(&str, String)]) -> (String, String) {
    let r = raw(app, Method::GET, "/login/start?return_to=%2Fui%2Faccount", extra, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let flow = query(&r.location(), "flow").expect("flow id");
    let cookie = r.cookies().into_iter().find(|c| c.starts_with("oauthz_flow_")).expect("flow cookie");
    (flow, cookie)
}

async fn step(app: &axum::Router, flow: &str, cookie: &str, path: &str, body: Value) -> Raw {
    raw(
        app,
        Method::POST,
        &format!("/login/flows/{flow}/{path}"),
        &[("content-type", "application/json".into()), ("cookie", cookie.to_owned())],
        Some(body.to_string()),
    )
    .await
}

fn session_cookie(r: &Raw) -> String {
    r.cookies()
        .into_iter()
        .find(|c| c.starts_with("oauthz_session=") && c.len() > "oauthz_session=".len())
        .expect("session cookie")
}

/// The newest 6-digit code sent to `to` through the log provider.
fn last_code(state: &oauthz_server::AppState, to: &str) -> String {
    let outbox = state.outbox.lock().unwrap();
    let msg = outbox.iter().rev().find(|m| m.to == to).expect("message sent");
    msg.text
        .split(|c: char| !c.is_ascii_digit())
        .find(|w| w.len() == 6)
        .expect("6-digit code in message")
        .to_owned()
}

fn totp_code(secret_b32: &str) -> String {
    let t = oauthz_authn::totp::Totp {
        secret: data_encoding::BASE32_NOPAD.decode(secret_b32.as_bytes()).unwrap(),
        algorithm: oauthz_authn::totp::Algorithm::Sha1,
        digits: 6,
        period: 30,
        skew: 1,
    };
    t.code_at(time::OffsetDateTime::now_utc().unix_timestamp() as u64)
}

#[tokio::test]
async fn mfa_otp_recovery_lockout_and_session_api() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());

    // Everyone must complete MFA.
    let (s, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    assert_eq!(s, StatusCode::OK, "{settings}");
    settings["login"]["mfa"] = json!("required");
    // Without email codes a user with no second factor must enroll TOTP.
    settings["login"]["email_otp"] = json!(false);
    let (s, b) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings.clone())).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let mut bad = settings.clone();
    bad["session_ttl_secs"] = json!(1);
    let (s, _) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "settings are validated");

    let (s, carol) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({
        "username": "carol", "email": "carol@acme.test", "email_verified": true, "password": "carol's long password",
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{carol}");
    let carol_id = carol["id"].as_str().unwrap().to_owned();

    // 1. Password, then TOTP enrollment is required before completing.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "carol", "password": "carol's long password"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["status"], "continue");
    assert_eq!(r.json()["flow"]["stage"], "enroll_totp", "{}", r.json());
    // Enrollment is only offered at that stage, and only after identification.
    let r = step(&app, &flow, &fc, "totp/enroll", json!({})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let secret = r.json()["secret"].as_str().unwrap().to_owned();
    assert!(r.json()["uri"].as_str().unwrap().starts_with("otpauth://totp/"));
    let bad = step(&app, &flow, &fc, "totp", json!({"code": "000000"})).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    let r = step(&app, &flow, &fc, "totp", json!({"code": totp_code(&secret)})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["status"], "complete", "{}", r.json());
    assert_eq!(r.json()["redirect_to"], "/ui/account");
    let codes: Vec<String> = serde_json::from_value(r.json()["extra"]["recovery_codes"].clone()).expect("recovery codes shown once");
    assert!(codes.len() >= 8);
    let session = session_cookie(&r);

    // 2. The browser session authenticates the API; writes need the CSRF header.
    let r = raw(&app, Method::GET, "/api/v1/me", &[("cookie", session.clone())], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "every cookie-authenticated request carries the CSRF header");
    let me = raw(&app, Method::GET, "/api/v1/me", &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(me.status, StatusCode::OK, "{}", String::from_utf8_lossy(&me.body));
    assert_eq!(me.json()["user"]["id"], carol_id);
    assert_eq!(me.json()["mfa"]["totp"], true, "{}", me.json());
    let patch = Some(json!({"display_name": "Carol C."}).to_string());
    let no_csrf = raw(&app, Method::PATCH, "/api/v1/me", &[("cookie", session.clone()), ("content-type", "application/json".into())], patch.clone()).await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN, "cookie-authenticated writes need the CSRF header");
    let ok = raw(&app, Method::PATCH, "/api/v1/me", &[("cookie", session.clone()), ("content-type", "application/json".into()), ("x-oauthz-csrf", "1".into())], patch).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", String::from_utf8_lossy(&ok.body));
    assert_eq!(ok.json()["display_name"], "Carol C.");
    // Users cannot change admin-managed fields about themselves.
    let r = raw(&app, Method::PATCH, "/api/v1/me", &[("cookie", session.clone()), ("content-type", "application/json".into()), ("x-oauthz-csrf", "1".into())],
        Some(json!({"email_verified": true}).to_string())).await;
    assert!(r.status.is_client_error());
    // A session cannot reach tenant administration.
    let r = raw(&app, Method::GET, "/api/v1/users", &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let sessions = raw(&app, Method::GET, "/api/v1/me/sessions", &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await.json();
    assert_eq!(sessions["sessions"].as_array().map(Vec::len), Some(1), "{sessions}");

    // 3. Password + email OTP (second factor by code).
    settings["login"]["email_otp"] = json!(true);
    let (s, _) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings.clone())).await;
    assert_eq!(s, StatusCode::OK);
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "carol", "password": "carol's long password"})).await;
    let f = r.json()["flow"].clone();
    assert_eq!(f["stage"], "step_up", "{f}");
    let methods: Vec<String> = serde_json::from_value(f["methods"].clone()).unwrap();
    for m in ["totp", "email_otp", "recovery_code"] {
        assert!(methods.contains(&m.to_owned()), "{m} offered: {methods:?}");
    }
    assert!(!methods.contains(&"password".to_owned()), "a factor is not offered twice");
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let code = last_code(&state, "carol@acme.test");
    let wrong = if code == "123456" { "654321" } else { "123456" };
    assert_eq!(step(&app, &flow, &fc, "otp/verify", json!({"code": wrong})).await.status, StatusCode::UNAUTHORIZED);
    let r = step(&app, &flow, &fc, "otp/verify", json!({"code": code})).await;
    assert_eq!(r.json()["status"], "complete", "{}", r.json());

    // 4. Password + recovery code; a code works once.
    let (flow, fc) = local_flow(&app, &[]).await;
    step(&app, &flow, &fc, "password", json!({"username": "carol", "password": "carol's long password"})).await;
    let r = step(&app, &flow, &fc, "recovery", json!({"code": codes[0]})).await;
    assert_eq!(r.json()["status"], "complete", "{}", r.json());
    let (flow, fc) = local_flow(&app, &[]).await;
    step(&app, &flow, &fc, "password", json!({"username": "carol", "password": "carol's long password"})).await;
    let r = step(&app, &flow, &fc, "recovery", json!({"code": codes[0]})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "recovery codes are single use");

    // 5. An identified flow cannot switch accounts, and OTP cannot identify an
    //    unknown account (nothing is sent).
    let before = state.outbox.lock().unwrap().len();
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "nobody@acme.test"})).await;
    assert_eq!(r.status, StatusCode::OK, "no account enumeration");
    assert_eq!(state.outbox.lock().unwrap().len(), before);

    // 6. Lockout: five failures lock the account even with the right password;
    //    an admin unlock clears it.
    let (_, dave) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "dave", "password": "dave's long password"}))).await;
    let dave_id = dave["id"].as_str().unwrap().to_owned();
    for _ in 0..5 {
        let (flow, fc) = local_flow(&app, &[]).await;
        let r = step(&app, &flow, &fc, "password", json!({"username": "dave", "password": "not the password"})).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "dave", "password": "dave's long password"})).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["type"].as_str().is_some_and(|t| t.ends_with("account_locked")), "{}", r.json());
    let (s, u) = call(&app, Method::GET, BASE, &format!("/api/v1/users/{dave_id}"), su, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(u["locked_until"].is_string(), "{u}");
    let (s, _) = call(&app, Method::POST, BASE, &format!("/api/v1/users/{dave_id}/unlock"), su, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "dave", "password": "dave's long password"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["flow"]["stage"], "enroll_totp", "MFA still required");

    // 7. Admin MFA reset: carol must enroll again (email codes off again).
    settings["login"]["email_otp"] = json!(false);
    call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings.clone())).await;
    let (s, b) = call(&app, Method::DELETE, BASE, &format!("/api/v1/users/{carol_id}/mfa"), su, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "carol", "password": "carol's long password"})).await;
    assert_eq!(r.json()["flow"]["stage"], "enroll_totp");

    // 8. Disabling a user ends their sessions.
    let (s, _) = call(&app, Method::PUT, BASE, &format!("/api/v1/users/{carol_id}/state"), su, Some(json!({"state": "disabled"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let me = raw(&app, Method::GET, "/api/v1/me", &[("cookie", session), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);

    let (_, audit) = call(&app, Method::GET, BASE, "/api/v1/audit?limit=500", su, None).await;
    let types: Vec<&str> = audit["events"].as_array().unwrap().iter().filter_map(|e| e["event_type"].as_str()).collect();
    for t in ["user.credential_enrollment_started", "user.credential_added", "user.mfa_reset", "user.locked"] {
        assert!(types.contains(&t), "missing audit event {t}: {types:?}");
    }
}

#[tokio::test]
async fn consent_and_self_registration() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "acme", "name": "Acme"}))).await;
    let org_id = org["id"].as_str().unwrap().to_owned();
    let (_, proj) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org_id, "slug": "p", "name": "P"}))).await;
    let pid = proj["id"].as_str().unwrap().to_owned();
    let (s, web) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{pid}/apps"), su, Some(json!({
        "name": "Third party", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "require_consent": true,
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{web}");
    assert_eq!(web["require_consent"], true);
    let client_id = web["client_id"].as_str().unwrap().to_owned();

    // Self-registration is off by default.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "register", json!({"email": "erin@acme.test", "password": "erin's long password"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["login"]["registration"] = json!(true);
    settings["login"]["mfa"] = json!("off");
    call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await;

    // Register on the hosted page; a new address is verified by code.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "register", json!({"email": "erin@acme.test", "password": "erin's long password", "given_name": "Erin"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let mut r = r;
    if r.json()["flow"]["stage"] == "verify_email" {
        let s2 = step(&app, &flow, &fc, "otp/send", json!({"channel": "email"})).await;
        assert_eq!(s2.status, StatusCode::OK, "{}", String::from_utf8_lossy(&s2.body));
        r = step(&app, &flow, &fc, "otp/verify", json!({"code": last_code(&state, "erin@acme.test")})).await;
    }
    assert_eq!(r.json()["status"], "complete", "{}", r.json());
    let session = session_cookie(&r);
    let me = raw(&app, Method::GET, "/api/v1/me", &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await.json();
    assert_eq!(me["user"]["email_verified"], true, "{me}");
    let erin = me["user"]["id"].as_str().unwrap().to_owned();
    // Registration is not membership: the org denies until an admin adds her.
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, ""), &[("cookie", session.clone())], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("access_denied"));
    let (s, _) = call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{org_id}/members"), su, Some(json!({"principal_id": erin}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // The existing session needs consent for this client.
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, ""), &[("cookie", session.clone())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let flow = query(&r.location(), "flow").expect("consent flow");
    let fc = r.cookies().into_iter().find(|c| c.starts_with("oauthz_flow_")).unwrap();
    let f = raw(&app, Method::GET, &format!("/login/flows/{flow}"), &[("cookie", fc.clone())], None).await.json();
    assert_eq!(f["stage"], "consent", "{f}");
    assert!(f["scopes"].as_array().is_some_and(|s| s.iter().any(|x| x == "email")));
    assert_eq!(f["client"]["name"], "Third party");
    let r = step(&app, &flow, &fc, "consent", json!({"approve": true})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let _ = code_from(&r);

    // Remembered: the next authorization skips the prompt.
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, ""), &[("cookie", session.clone())], None).await;
    assert_eq!(r.location().host_str(), Some("app.example"));
    assert!(query(&r.location(), "code").is_some());
    // Revoking consent brings it back; prompt=none then fails with consent_required.
    let consents = raw(&app, Method::GET, "/api/v1/me/consents", &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await.json();
    assert_eq!(consents["consents"].as_array().map(Vec::len), Some(1), "{consents}");
    let r = raw(&app, Method::DELETE, &format!("/api/v1/me/consents/{client_id}"), &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, "&prompt=none"), &[("cookie", session)], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("consent_required"));
}

#[tokio::test]
async fn hardening_headers_cors_rate_limit_and_metrics() {
    let Some(Ctx { app, super_token, _guard: _g, .. }) = setup_with(|c| {
        c.rate_limit_per_minute = 6;
        c.metrics_token = Some("metrics-secret".into());
    })
    .await
    else {
        return;
    };
    let su = Some(super_token.as_str());

    // Security headers everywhere; CSP and HSTS on HTML.
    let r = raw(&app, Method::GET, "/healthz", &[], None).await;
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["x-frame-options"], "DENY");
    assert!(r.headers["strict-transport-security"].to_str().unwrap().contains("max-age="));
    let r = raw(&app, Method::GET, "/login?flow=nope", &[], None).await;
    if r.headers.get("content-type").is_some_and(|c| c.to_str().unwrap().starts_with("text/html")) {
        assert!(r.headers["content-security-policy"].to_str().unwrap().contains("frame-ancestors 'none'"));
    }

    // Discovery advertises back-channel logout and the API scope; public
    // metadata is readable from any origin.
    let r = raw(&app, Method::GET, "/.well-known/openid-configuration", &[("origin", "https://spa.example".into())], None).await;
    assert_eq!(r.headers["access-control-allow-origin"], "*");
    assert_eq!(r.json()["backchannel_logout_supported"], true);
    assert!(r.json()["scopes_supported"].as_array().unwrap().iter().any(|s| s == "oauthz:api"));

    // API CORS follows the tenant's allow-list, never with credentials.
    let pre = |origin: &'static str| {
        let app = app.clone();
        async move {
            raw(&app, Method::OPTIONS, "/api/v1/me", &[("origin", origin.into()), ("access-control-request-method", "GET".into())], None).await
        }
    };
    assert_eq!(pre("https://spa.example").await.status, StatusCode::FORBIDDEN);
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["cors_origins"] = json!(["https://spa.example"]);
    let (s, _) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await;
    assert_eq!(s, StatusCode::OK);
    let r = pre("https://spa.example").await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(r.headers["access-control-allow-origin"], "https://spa.example");
    assert!(r.headers.get("access-control-allow-credentials").is_none());
    assert_eq!(pre("https://evil.example").await.status, StatusCode::FORBIDDEN);

    // Metrics need the configured token.
    assert_eq!(raw(&app, Method::GET, "/metrics", &[], None).await.status, StatusCode::UNAUTHORIZED);
    let m = raw(&app, Method::GET, "/metrics", &[("authorization", "Bearer metrics-secret".into())], None).await;
    assert_eq!(m.status, StatusCode::OK);
    let text = String::from_utf8(m.body).unwrap();
    assert!(text.contains("oauthz_http_requests_total{group=\"api\",status=\"2xx\"}"), "{text}");
    assert!(text.contains("oauthz_db_pool_connections"));

    // Rate limit: the budget is per IP and per window.
    let mut limited = None;
    for i in 0..20 {
        let r = raw(&app, Method::GET, "/api/v1/context", &[("x-forwarded-for", "198.51.100.9".into())], None).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            assert!(r.headers.contains_key("retry-after"));
            limited = Some(i);
            break;
        }
    }
    let n = limited.expect("rate limited");
    assert_eq!(n, 6, "limited after {n} requests");
    // Another client is unaffected (unless the minute rolled over, which only helps).
    let r = raw(&app, Method::GET, "/api/v1/context", &[("x-forwarded-for", "198.51.100.10".into())], None).await;
    assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // Oversized bodies are refused before parsing.
    let big = "x".repeat(2 << 20);
    let r = raw(&app, Method::POST, "/api/v1/orgs", &[("x-forwarded-for", "198.51.100.11".into()), ("content-type", "application/json".into()), ("authorization", format!("Bearer {super_token}"))], Some(big)).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn management_crud_teams_and_scim() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let req = |m: Method, path: String, body: Option<Value>| {
        let app = app.clone();
        let tok = super_token.clone();
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };

    // Orgs: create, patch (with branding validation), nested delete.
    let (_, root) = req(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "acme", "name": "Acme"}))).await;
    let root_id = root["id"].as_str().unwrap().to_owned();
    let (s, child) = req(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "eu", "name": "EU", "parent_id": root_id}))).await;
    assert_eq!(s, StatusCode::CREATED, "{child}");
    let child_id = child["id"].as_str().unwrap().to_owned();
    let (s, o) = req(Method::PATCH, format!("/api/v1/orgs/{root_id}"), Some(json!({"name": "Acme Inc", "branding": {"primary_color": "#112233"}}))).await;
    assert_eq!(s, StatusCode::OK, "{o}");
    assert_eq!(o["name"], "Acme Inc");
    let (s, _) = req(Method::PATCH, format!("/api/v1/orgs/{root_id}"), Some(json!({"branding": {"logo_url": "javascript:alert(1)"}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "unsafe branding refused");

    // Projects and apps: update and delete.
    let (_, p) = req(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": child_id, "slug": "web", "name": "Web"}))).await;
    let pid = p["id"].as_str().unwrap().to_owned();
    let (s, p2) = req(Method::PATCH, format!("/api/v1/projects/{pid}"), Some(json!({"name": "Website"}))).await;
    assert_eq!((s, p2["name"].as_str()), (StatusCode::OK, Some("Website")));
    let (_, a) = req(Method::POST, format!("/api/v1/projects/{pid}/apps"), Some(json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"]}))).await;
    let aid = a["client_id"].as_str().unwrap().to_owned();
    let (s, a2) = req(Method::PATCH, format!("/api/v1/apps/{aid}"), Some(json!({
        "require_consent": true, "backchannel_logout_uri": "https://app.example/bcl", "redirect_uris": ["https://app.example/cb2"],
    }))).await;
    assert_eq!(s, StatusCode::OK, "{a2}");
    assert_eq!(a2["require_consent"], true);
    assert_eq!(a2["redirect_uris"], json!(["https://app.example/cb2"]));
    let (s, _) = req(Method::PATCH, format!("/api/v1/apps/{aid}"), Some(json!({"redirect_uris": []}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "authorization_code needs a redirect URI");
    let (s, _) = req(Method::PATCH, format!("/api/v1/apps/{aid}"), Some(json!({"backchannel_logout_uri": "http://10.0.0.1/x"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = req(Method::DELETE, format!("/api/v1/apps/{aid}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = req(Method::GET, format!("/api/v1/apps/{aid}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Teams grant access as usersets.
    let (_, u) = req(Method::POST, "/api/v1/users".into(), Some(json!({"username": "tess", "password": "tess's long password"}))).await;
    let tess = u["id"].as_str().unwrap().to_owned();
    let (s, team) = req(Method::POST, "/api/v1/teams".into(), Some(json!({"org_id": child_id, "slug": "eng", "name": "Engineering"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{team}");
    let tid = team["id"].as_str().unwrap().to_owned();
    let (s, _) = req(Method::POST, format!("/api/v1/teams/{tid}/members"), Some(json!({"principal_id": tess}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = req(Method::POST, "/api/v1/authz/tuples".into(), Some(json!({"writes": [format!("project:{pid}#editor@team:{tid}#member")]}))).await;
    assert!(s.is_success(), "tuple write {s}");
    let (_, chk) = req(Method::POST, "/api/v1/authz/check".into(), Some(json!({"object": format!("project:{pid}"), "relation": "can_edit", "subject": format!("user:{tess}")}))).await;
    assert_eq!(chk["allowed"], true, "{chk}");
    let (s, _) = req(Method::DELETE, format!("/api/v1/teams/{tid}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, chk) = req(Method::POST, "/api/v1/authz/check".into(), Some(json!({"object": format!("project:{pid}"), "relation": "can_edit", "subject": format!("user:{tess}")}))).await;
    assert_eq!(chk["allowed"], false, "team deletion removes its grants: {chk}");

    // Service accounts and PATs: list, revoke, disable.
    let (_, sa) = req(Method::POST, "/api/v1/service-accounts".into(), Some(json!({"name": "ci", "org_id": root_id}))).await;
    let sid = sa["id"].as_str().unwrap().to_owned();
    let (_, tok) = req(Method::POST, format!("/api/v1/service-accounts/{sid}/tokens"), Some(json!({"name": "t1"}))).await;
    let pat = tok["token"].as_str().unwrap().to_owned();
    let (s, _) = call(&app, Method::GET, BASE, &format!("/api/v1/orgs/{root_id}"), Some(&pat), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no grants yet");
    let (_, list) = req(Method::GET, format!("/api/v1/service-accounts/{sid}/tokens"), None).await;
    assert_eq!(list["tokens"][0]["active"], true);
    let (s, _) = req(Method::PATCH, format!("/api/v1/service-accounts/{sid}"), Some(json!({"disabled": true}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, Method::GET, BASE, "/api/v1/me", Some(&pat), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "disabled service accounts cannot authenticate");
    let pat_id = list["tokens"][0]["id"].as_str().unwrap();
    let (s, _) = req(Method::DELETE, format!("/api/v1/service-accounts/{sid}/tokens/{pat_id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = req(Method::DELETE, format!("/api/v1/service-accounts/{sid}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // SCIM, bound to the child org.
    let (s, st) = req(Method::POST, "/api/v1/scim-tokens".into(), Some(json!({"name": "okta", "org_id": child_id}))).await;
    assert_eq!(s, StatusCode::CREATED, "{st}");
    let scim = st["token"].as_str().unwrap().to_owned();
    assert!(scim.starts_with("oaz_scim_"));
    let sc = |m: Method, path: String, body: Option<Value>| {
        let app = app.clone();
        let scim = scim.clone();
        async move { call(&app, m, BASE, &path, Some(&scim), body).await }
    };
    let (s, _) = call(&app, Method::GET, BASE, "/scim/v2/Users", Some(&super_token), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "PATs are not SCIM tokens");
    let (s, created) = sc(Method::POST, "/scim/v2/Users".into(), Some(json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "uma@acme.test", "externalId": "00u1",
        "name": {"givenName": "Uma", "familyName": "Ng"}, "emails": [{"value": "uma@acme.test", "primary": true}], "active": true,
    }))).await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let uma = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["externalId"], "00u1");
    let (s, _) = sc(Method::POST, "/scim/v2/Users".into(), Some(json!({"userName": "uma@acme.test"}))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, found) = sc(Method::GET, "/scim/v2/Users?filter=userName%20eq%20%22uma%40acme.test%22".into(), None).await;
    assert_eq!(found["totalResults"], 1, "{found}");
    // Org-bound tokens see only their org's members.
    let (_, all) = sc(Method::GET, "/scim/v2/Users".into(), None).await;
    assert_eq!(all["totalResults"], 1, "tess is not a member: {all}");
    let (s, _) = sc(Method::GET, format!("/scim/v2/Users/{tess}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, members) = req(Method::GET, format!("/api/v1/orgs/{child_id}/members"), None).await;
    assert!(members["members"].as_array().unwrap().iter().any(|m| m["principal_id"] == uma && m["source"] == "scim"));
    // Groups ⇄ teams.
    let (s, g) = sc(Method::POST, "/scim/v2/Groups".into(), Some(json!({"displayName": "Sales Team", "members": [{"value": uma}]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let gid = g["id"].as_str().unwrap().to_owned();
    assert_eq!(g["members"][0]["value"], uma);
    let (s, g) = sc(Method::PATCH, format!("/scim/v2/Groups/{gid}"), Some(json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{"op": "remove", "path": format!("members[value eq \"{uma}\"]")}, {"op": "replace", "path": "displayName", "value": "Sales"}],
    }))).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["displayName"], "Sales");
    assert_eq!(g["members"], json!([]));
    // Deactivate, then delete (removes membership only for org tokens).
    let (s, u2) = sc(Method::PATCH, format!("/scim/v2/Users/{uma}"), Some(json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "value": {"active": false}}],
    }))).await;
    assert_eq!(s, StatusCode::OK, "{u2}");
    assert_eq!(u2["active"], false);
    let (s, _) = sc(Method::DELETE, format!("/scim/v2/Users/{uma}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, u3) = req(Method::GET, format!("/api/v1/users/{uma}"), None).await;
    assert_eq!((s, u3["state"].as_str()), (StatusCode::OK, Some("disabled")), "the account itself stays");
    // Revoked tokens stop working.
    let (_, toks) = req(Method::GET, format!("/api/v1/scim-tokens?org_id={child_id}"), None).await;
    let st_id = toks["scim_tokens"][0]["id"].as_str().unwrap();
    req(Method::DELETE, format!("/api/v1/scim-tokens/{st_id}"), None).await;
    assert_eq!(sc(Method::GET, "/scim/v2/Users".into(), None).await.0, StatusCode::UNAUTHORIZED);

    // Deleting the root org removes the subtree.
    let (s, _) = req(Method::DELETE, format!("/api/v1/orgs/{root_id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = req(Method::GET, format!("/api/v1/orgs/{child_id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = req(Method::GET, format!("/api/v1/projects/{pid}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let _ = su;
}

#[tokio::test]
async fn org_restrictions_key_rotation_and_membership_revocation() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let req = |m: Method, path: String, body: Option<Value>| {
        let app = app.clone();
        let tok = super_token.clone();
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let (_, a) = req(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, b) = req(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "beta", "name": "Beta"}))).await;
    let (alpha, beta) = (a["id"].as_str().unwrap().to_owned(), b["id"].as_str().unwrap().to_owned());
    let (_, p) = req(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": alpha, "slug": "p", "name": "P"}))).await;
    let pid = p["id"].as_str().unwrap().to_owned();
    // An app restricted to alpha.
    let (_, web) = req(Method::POST, format!("/api/v1/projects/{pid}/apps"), Some(json!({
        "name": "Alpha only", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "allowed_orgs": [alpha],
    }))).await;
    let (cid, secret) = (web["client_id"].as_str().unwrap().to_owned(), web["client_secret"].as_str().unwrap().to_owned());
    let (_, u) = req(Method::POST, "/api/v1/users".into(), Some(json!({"username": "gus", "password": "gus's long password"}))).await;
    let gus = u["id"].as_str().unwrap().to_owned();
    for o in [&alpha, &beta] {
        let (s, _) = req(Method::POST, format!("/api/v1/orgs/{o}/members"), Some(json!({"principal_id": gus}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }

    // 1. Org-restricted app: sign-in in beta is refused even for a member.
    let r = raw(&app, Method::GET, &authorize_url(&cid, &beta, ""), &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location().host_str(), Some("app.example"), "refused before any login");
    assert!(query(&r.location(), "error").is_some());
    // …and allowed in alpha.
    let (res, session) = sign_in(&app, &cid, &alpha, "gus", "gus's long password").await;
    assert_eq!(res.status, StatusCode::OK, "{}", String::from_utf8_lossy(&res.body));
    let _session = session.unwrap();
    let code = code_from(&res);
    let t = token_req(&app, basic(&cid, &secret), &[("grant_type", "authorization_code"), ("code", &code),
        ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)]).await.json();
    let access = t["access_token"].as_str().unwrap().to_owned();
    let rt = t["refresh_token"].as_str().unwrap().to_owned();

    // 2. Key rotation: tokens signed by the previous key stay valid during the
    //    grace period, and the old key stays in the JWKS.
    let before = raw(&app, Method::GET, "/oauth/jwks", &[], None).await.json()["keys"].as_array().unwrap().len();
    let (s, rot) = req(Method::POST, "/api/v1/keys/rotate".into(), Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{rot}");
    let after = raw(&app, Method::GET, "/oauth/jwks", &[], None).await.json()["keys"].as_array().unwrap().len();
    assert_eq!(after, before + 1, "old key still published");
    let ui = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {access}"))], None).await;
    assert_eq!(ui.status, StatusCode::OK, "pre-rotation token verifies");
    let t2 = token_req(&app, basic(&cid, &secret), &[("grant_type", "refresh_token"), ("refresh_token", &rt)]).await;
    assert_eq!(t2.status, StatusCode::OK, "{}", String::from_utf8_lossy(&t2.body));
    let t2 = t2.json();
    let new_kid = rot["kid"].as_str().or(rot["id"].as_str()).map(str::to_owned);
    let hdr: Value = {
        use base64::Engine as _;
        let h = t2["access_token"].as_str().unwrap().split('.').next().unwrap();
        serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(h).unwrap()).unwrap()
    };
    if let Some(k) = new_kid {
        assert_eq!(hdr["kid"].as_str(), Some(k.as_str()), "new tokens use the new key");
    }
    let rt2 = t2["refresh_token"].as_str().unwrap().to_owned();

    // 3. Removing the membership kills refresh in that org.
    let (s, _) = req(Method::DELETE, format!("/api/v1/orgs/{alpha}/members/{gus}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let r = token_req(&app, basic(&cid, &secret), &[("grant_type", "refresh_token"), ("refresh_token", &rt2)]).await;
    assert_eq!(r.json()["error"], "invalid_grant", "refresh after membership removal: {}", r.json());

    // 4. An org-scoped PAT reaches only its org's subtree.
    let (_, sa) = req(Method::POST, "/api/v1/service-accounts".into(), Some(json!({"name": "ops"}))).await;
    let sid = sa["id"].as_str().unwrap().to_owned();
    req(Method::POST, "/api/v1/authz/tuples".into(), Some(json!({"writes": [
        format!("org:{alpha}#admin@sa:{sid}"), format!("org:{beta}#admin@sa:{sid}"),
    ]}))).await;
    let (_, tok) = req(Method::POST, format!("/api/v1/service-accounts/{sid}/tokens"), Some(json!({"name": "alpha", "org_id": alpha}))).await;
    let pat = tok["token"].as_str().unwrap().to_owned();
    let (s, _) = call(&app, Method::GET, BASE, &format!("/api/v1/orgs/{alpha}"), Some(&pat), None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, Method::GET, BASE, &format!("/api/v1/orgs/{beta}"), Some(&pat), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "org-scoped token cannot use its beta grant");
    let (s, _) = call(&app, Method::GET, BASE, "/api/v1/users", Some(&pat), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "nor act tenant-wide");
    let _ = su;
}

#[tokio::test]
async fn hosted_ui_is_served_with_spa_fallback() {
    let dir = std::env::temp_dir().join(format!("oauthz-ui-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), "<!doctype html><div id=root></div>").unwrap();
    std::fs::write(dir.join("assets/app-1.js"), "console.log(1)").unwrap();
    let ui = dir.clone();
    let Some(Ctx { app, _guard: _g, .. }) = setup_with(move |c| c.ui_dir = Some(ui)).await else {
        return;
    };
    let r = raw(&app, Method::GET, "/", &[], None).await;
    assert_eq!(r.location().path(), "/ui/");
    for path in ["/ui/", "/ui/console/orgs/zid:x:org:1/members", "/ui/login?flow=abc"] {
        let r = raw(&app, Method::GET, path, &[], None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert!(String::from_utf8_lossy(&r.body).contains("id=root"), "{path}");
        assert_eq!(r.headers["cache-control"], "no-cache", "{path}");
    }
    let r = raw(&app, Method::GET, "/ui/assets/app-1.js", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers["cache-control"].to_str().unwrap().contains("immutable"));
    // The API is not shadowed by the UI.
    let r = raw(&app, Method::GET, "/healthz", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = raw(&app, Method::GET, "/tls/ask?domain=unknown.example.net", &[], None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(dir);
}
