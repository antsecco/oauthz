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
                    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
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
    let dir = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&dir).unwrap();

    let config = oauthz_server::Config {
        region: "test1".into(),
        database_url: db_url.to_string(),
        redis_url: None,
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: format!("https://{BASE}").parse().unwrap(),
        default_tenant_slug: "default".into(),
        master_key: oauthz_domain::crypto::Sealer::generate_key(),
        bootstrap_pat_file: dir.join("bootstrap.pat"),
        trust_proxy_headers: true,
        run_workers: false,
    };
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
