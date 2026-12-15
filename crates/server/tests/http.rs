//! HTTP integration tests. Require a Postgres server:
//!
//! ```sh
//! OAUTHZ_TEST_DATABASE_URL=postgres://postgres@localhost:5433/postgres cargo test -p oauthz-server
//! ```
//!
//! Each test creates (and drops) a throwaway database. Skipped when the
//! variable is unset.

use std::sync::{Arc, Mutex};

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use oauthz_oidc::pq::{PqAlg, PqSigningKey};
use oauthz_server::dns::StaticResolver;
use oauthz_zid::{OrgId, TenantId};
use serde_json::{Value, json};

#[tokio::test]
async fn host_routing_discovery_and_branding() {
    let Ctx { app, state, _guard: _g, .. } = skip_without_db!();
    let db = state.db.clone();

    let tenant = TenantId::generate().to_string();
    let root = OrgId::generate().to_string();
    let emea = OrgId::generate().to_string();
    sqlx::query("INSERT INTO tenants (id, slug, name, branding) VALUES ($1, 'acme', 'Acme', $2)")
        .bind(&tenant)
        .bind(json!({"display_name": "Acme", "logo_link_url": "/acme", "theme": {"primary_color": "#111", "font_family": "Inter"}}))
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO orgs (id, tenant_id, slug, name, branding) VALUES ($1, $2, 'corp', 'Acme Corp', $3)")
        .bind(&root)
        .bind(&tenant)
        .bind(json!({"logo_url": "https://cdn/acme.svg", "logo_link_url": "https://acme.example/home"}))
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
    for (host, status, org) in [("login.acme-emea.io", "verified", Some(&emea)), ("unverified.acme.io", "pending", None)] {
        sqlx::query("INSERT INTO domains (id, tenant_id, org_id, hostname, status, verification_token) VALUES ($1, $2, $3, $4, $5, 'tok')")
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

    for host in
        ["evil.com", "unverified.acme.io", "nope.auth.example.com", "x.y.z.auth.example.com", "noorg.acme.auth.example.com", "corp.nosuch.auth.example.com"]
    {
        let (_, d) = get(&app, host, "/.well-known/openid-configuration").await;
        assert_eq!(d["issuer"], "https://auth.example.com", "{host}");
    }

    let (s, b) = get(&app, "login.acme-emea.io", "/api/v1/branding").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["display_name"], "Acme");
    assert_eq!(b["logo_url"], "https://cdn/acme.svg");
    assert_eq!(b["logo_link_url"], "https://acme.example/home");
    assert_eq!(b["theme"]["primary_color"], "#e00");
    assert_eq!(b["theme"]["font_family"], "Inter");

    // CSS stored before the current rules is not served.
    sqlx::query("UPDATE tenants SET branding = branding || '{\"custom_css\": \"body { background: url(https://evil.example/x) }\"}' WHERE id = $1")
        .bind(&tenant)
        .execute(&db)
        .await
        .unwrap();
    let (s, b) = get(&app, "acme.auth.example.com", "/api/v1/branding").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["custom_css"], Value::Null, "{b}");
    assert_eq!(b["logo_link_url"], "/acme");
    let (_, default) = get(&app, BASE, "/api/v1/branding").await;
    assert_eq!(default["logo_link_url"], "/");
    assert_eq!(b["display_name"], "Acme");
}

#[tokio::test]
async fn management_audit_and_actions() {
    let Ctx { app, state, dns, super_token, _guard: _g } = skip_without_db!();
    let acme = "acme.auth.example.com";
    let su = Some(super_token.as_str());

    // --- Super admin creates a tenant -------------------------------------
    let (s, me) = call(&app, Method::GET, BASE, "/api/v1/me", su, None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/me", None, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/me", Some("oaz_pat_xxx"), None).await.0, StatusCode::UNAUTHORIZED);

    let (s, created) = call(&app, Method::POST, BASE, "/api/v1/system/tenants", su, Some(json!({"slug": "acme", "name": "Acme"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    assert_eq!(created["tenant"]["url"], "https://acme.auth.example.com");
    let tenant_id = created["tenant"]["id"].as_str().unwrap().to_owned();
    let admin_token = created["admin"]["token"].as_str().unwrap().to_owned();
    let admin = Some(admin_token.as_str());
    let (s, _) = call(&app, Method::POST, BASE, "/api/v1/system/tenants", su, Some(json!({"slug": "acme", "name": "Dup"}))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // The tenant list pages, each tenant with its URL.
    let (s, page) = call(&app, Method::GET, BASE, "/api/v1/system/tenants?limit=1", su, None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let after = page["next"].as_str().expect("a second page").to_owned();
    let (_, rest) = call(&app, Method::GET, BASE, &format!("/api/v1/system/tenants?after={after}"), su, None).await;
    let mut urls: Vec<&str> =
        page["tenants"].as_array().unwrap().iter().chain(rest["tenants"].as_array().unwrap()).map(|t| t["url"].as_str().unwrap()).collect();
    urls.sort_unstable();
    assert_eq!(urls, ["https://acme.auth.example.com", "https://auth.example.com"], "{page} {rest}");

    // Tokens are bound to their tenant's hosts; tenant admins are not super admins.
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/me", admin, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, Method::GET, acme, "/api/v1/me", su, None).await.0, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, Method::POST, acme, "/api/v1/system/tenants", admin, Some(json!({"slug": "x", "name": "X"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // --- Webhook on org events ----------------------------------------------
    let (hook_url, seen) = receiver(json!({})).await;
    let (s, target) =
        call(&app, Method::POST, acme, "/api/v1/actions/targets", admin, Some(json!({"name": "org-hook", "target_type": "webhook", "endpoint": hook_url})))
            .await;
    assert_eq!(s, StatusCode::CREATED, "{target}");
    let signing_key = target["signing_key"].as_str().unwrap().to_owned();
    let (s, e) =
        call(&app, Method::PUT, acme, "/api/v1/actions/executions", admin, Some(json!({"condition": "event:org.*", "target_ids": [target["id"]]}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{e}");
    let (s, _) =
        call(&app, Method::PUT, acme, "/api/v1/actions/executions", admin, Some(json!({"condition": "event:bogus", "target_ids": [target["id"]]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // --- Nested orgs with their own URLs -------------------------------------
    let (s, corp) = call(&app, Method::POST, acme, "/api/v1/orgs", admin, Some(json!({"slug": "corp", "name": "Acme Corp"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{corp}");
    assert_eq!(corp["urls"], json!(["https://corp.acme.auth.example.com"]));
    let corp_id = corp["id"].as_str().unwrap().to_owned();
    let (s, emea) = call(&app, Method::POST, acme, "/api/v1/orgs", admin, Some(json!({"slug": "emea", "name": "EMEA", "parent_id": corp_id}))).await;
    assert_eq!(s, StatusCode::CREATED, "{emea}");
    let emea_id = emea["id"].as_str().unwrap().to_owned();
    assert_eq!(emea["ancestors"], json!([corp_id]));

    // Org subdomain resolves to the org.
    let (_, c) = get(&app, "corp.acme.auth.example.com", "/api/v1/context").await;
    assert_eq!(c["org_id"], corp_id.as_str());

    // Custom domain for the nested org, verified by DNS TXT.
    let (s, dom) = call(&app, Method::POST, acme, "/api/v1/domains", admin, Some(json!({"hostname": "Login.Acme-EMEA.io", "org_id": emea_id}))).await;
    assert_eq!(s, StatusCode::CREATED, "{dom}");
    assert_eq!(dom["hostname"], "login.acme-emea.io");
    assert_eq!(dom["status"], "pending");
    assert_eq!(dom["verification"]["name"], "_oauthz-challenge.login.acme-emea.io");
    let dom_id = dom["id"].as_str().unwrap().to_owned();
    let (s, _) = call(&app, Method::POST, acme, "/api/v1/domains", admin, Some(json!({"hostname": "x.auth.example.com"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let verify = format!("/api/v1/domains/{dom_id}/verify");
    let (_, v) = call(&app, Method::POST, acme, &verify, admin, None).await;
    assert_eq!(v["status"], "failed");
    // Not routed until verified.
    let (_, c) = get(&app, "login.acme-emea.io", "/api/v1/context").await;
    assert_ne!(c["org_id"], emea_id.as_str());
    dns.set("_oauthz-challenge.login.acme-emea.io", vec![dom["verification"]["value"].as_str().unwrap().to_owned()]);
    let (_, v) = call(&app, Method::POST, acme, &verify, admin, None).await;
    assert_eq!(v["status"], "verified", "{v}");
    let (_, c) = get(&app, "login.acme-emea.io", "/api/v1/context").await;
    assert_eq!(c["org_id"], emea_id.as_str());
    let (_, e) = call(&app, Method::GET, acme, &format!("/api/v1/orgs/{emea_id}"), admin, None).await;
    assert_eq!(e["urls"], json!(["https://login.acme-emea.io"]));

    // --- Org-scoped service account ------------------------------------------
    let (s, sa) = call(&app, Method::POST, acme, "/api/v1/service-accounts", admin, Some(json!({"name": "corp-bot", "org_id": corp_id}))).await;
    assert_eq!(s, StatusCode::CREATED, "{sa}");
    let sa_id = sa["id"].as_str().unwrap().to_owned();
    let (s, tok) =
        call(&app, Method::POST, acme, &format!("/api/v1/service-accounts/{sa_id}/tokens"), admin, Some(json!({"name": "ci", "expires_in_days": 30}))).await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    assert_eq!(tok["org_id"], corp_id.as_str(), "org-owned SA tokens are confined to the org");
    let bot_token = tok["token"].as_str().unwrap().to_owned();
    let bot = Some(bot_token.as_str());

    let child = json!({"slug": "apac", "name": "APAC", "parent_id": corp_id});
    assert_eq!(call(&app, Method::POST, acme, "/api/v1/orgs", bot, Some(child.clone())).await.0, StatusCode::FORBIDDEN);
    let (s, w) = call(&app, Method::POST, acme, "/api/v1/authz/tuples", admin, Some(json!({"writes": [format!("org:{corp_id}#admin@sa:{sa_id}")]}))).await;
    assert_eq!(s, StatusCode::OK, "{w}");
    assert_eq!(call(&app, Method::POST, acme, "/api/v1/orgs", bot, Some(child)).await.0, StatusCode::CREATED);
    // Still confined: no root orgs, no tenant-wide audit.
    assert_eq!(call(&app, Method::POST, acme, "/api/v1/orgs", bot, Some(json!({"slug": "r", "name": "R"}))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::GET, acme, "/api/v1/audit", bot, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::GET, acme, "/api/v1/audit?org_id=garbage", bot, None).await.0, StatusCode::BAD_REQUEST);
    let (s, scoped) = call(&app, Method::GET, acme, &format!("/api/v1/audit?org_id={corp_id}"), bot, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(scoped["events"].as_array().unwrap().iter().all(|e| e["org_id"] == corp_id.as_str()));
    // System relationships can't be written by tenants.
    let (s, _) =
        call(&app, Method::POST, acme, "/api/v1/authz/tuples", admin, Some(json!({"writes": [format!("system:platform#super_admin@sa:{sa_id}")]}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, chk) =
        call(&app, Method::POST, acme, "/api/v1/authz/check", bot, Some(json!({"object": format!("org:{emea_id}"), "relation": "can_manage"}))).await;
    assert_eq!(chk["allowed"], true);

    // --- Webhook deliveries ------------------------------------------------------
    let n = oauthz_server::actions_runtime::run_once(&state).await.unwrap();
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
    assert_eq!(oauthz_server::actions_runtime::run_once(&state).await.unwrap(), 0, "nothing left to deliver");
    let (_, ds) = call(&app, Method::GET, acme, &format!("/api/v1/actions/targets/{}/deliveries", target["id"].as_str().unwrap()), admin, None).await;
    assert!(ds["deliveries"].as_array().unwrap().iter().all(|d| d["status"] == "succeeded"));

    // --- Synchronous function call ----------------------------------------------
    let (call_url, _) = receiver(json!({"claims": {"plan": "enterprise"}})).await;
    let (_, ct) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/actions/targets",
        admin,
        Some(json!({"name": "claims", "target_type": "call", "endpoint": call_url, "interrupt_on_error": true})),
    )
    .await;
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
    let (s, _) =
        call(&app, Method::PUT, acme, "/api/v1/actions/executions", admin, Some(json!({"condition": "function:pre_access_token", "target_ids": [ct["id"]]})))
            .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let out = oauthz_server::actions_runtime::invoke_sync(&state, tenant_id.parse().unwrap(), &["function:pre_access_token".into()], json!({"claims": {}}))
        .await
        .unwrap();
    assert_eq!(out["claims"]["plan"], "enterprise");

    // --- Audit -------------------------------------------------------------------
    let (s, audit) = call(&app, Method::GET, acme, "/api/v1/audit?event_type=org.*", admin, None).await;
    assert_eq!(s, StatusCode::OK);
    let evs = audit["events"].as_array().unwrap();
    assert_eq!(evs.len(), 3);
    assert!(evs.iter().all(|e| e["actor_type"] == "sa" && e["ip"] == "203.0.113.7/32" && e["request_id"].is_string()));
    let (_, all) = call(&app, Method::GET, acme, "/api/v1/audit?limit=500", admin, None).await;
    let types: Vec<&str> = all["events"].as_array().unwrap().iter().map(|e| e["event_type"].as_str().unwrap()).collect();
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
    let (_, sys) = call(&app, Method::GET, BASE, "/api/v1/audit?event_type=tenant.created", su, None).await;
    assert!(sys["events"].as_array().unwrap().iter().any(|e| e["resource_id"] == tenant_id.as_str()));

    // Append-only at the database level.
    assert!(sqlx::query("UPDATE audit_events SET event_type = 'x'").execute(&state.db).await.is_err());
    assert!(sqlx::query("DELETE FROM audit_events").execute(&state.db).await.is_err());

    // Events record the caller's request id and user agent; an overlong
    // request id is replaced and the user agent cut to 512 characters.
    let auth = ("authorization", format!("Bearer {admin_token}"));
    let ua = "agent/".to_owned() + &"x".repeat(600);
    for (slug, request_id) in [("ua-one", "req-audit-1".to_owned()), ("ua-two", "r".repeat(129))] {
        let headers = [auth.clone(), ("x-request-id", request_id.clone()), ("user-agent", ua.clone())];
        let r = hraw(&app, Method::POST, acme, "/api/v1/orgs", &headers, Some(json!({"slug": slug, "name": slug}))).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let (rid, agent): (String, String) =
            sqlx::query_as("SELECT request_id, user_agent FROM audit_events WHERE event_type = 'org.created' AND resource_id = $1")
                .bind(r.json()["id"].as_str().unwrap())
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(agent, ua[..512], "the user agent is cut to 512 characters");
        if request_id.len() <= 128 {
            assert_eq!(rid, request_id);
        } else {
            assert!(uuid::Uuid::parse_str(&rid).is_ok(), "an overlong request id is replaced: {rid}");
        }
    }
}

#[tokio::test]
async fn mutations_without_audit_events_are_refused() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let t = oauthz_store::tenants::default_tenant(&state.db).await.unwrap();
    let ctx = oauthz_store::AuditCtx { tenant_id: t.id, actor: oauthz_store::Actor::system(), meta: Default::default() };
    let mut tx = oauthz_store::AuditedTx::begin(&state.db, ctx).await.unwrap();
    sqlx::query("UPDATE tenants SET name = 'sneaky' WHERE id = $1").bind(t.id.to_string()).execute(tx.conn()).await.unwrap();
    assert!(matches!(tx.commit().await, Err(oauthz_store::StoreError::Unaudited)));
    assert_eq!(oauthz_store::tenants::get(&state.db, t.id).await.unwrap().name, "Default");
}

// ---------------------------------------------------------------------------
// OAuth 2.1 / OIDC end to end
// ---------------------------------------------------------------------------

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
    let flow_cookie = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let res = raw(
        app,
        Method::POST,
        &format!("/login/flows/{flow}/password"),
        &[("content-type", "application/json".into()), ("cookie", flow_cookie)],
        Some(json!({"username": user, "password": password}).to_string()),
    )
    .await;
    let session = res.cookies().into_iter().find(|c| c.starts_with("__Host-oauthz_session=") && c.len() > "__Host-oauthz_session=".len());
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
    let (s, web) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{pid}/apps"),
        su,
        Some(json!({
            "name": "Web", "app_type": "web",
            "redirect_uris": ["https://app.example/cb"], "post_logout_redirect_uris": ["https://app.example/bye"],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{web}");
    let client_id = web["client_id"].as_str().unwrap().to_owned();
    let secret = web["client_secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("oaz_cs_"));
    // Registration rules: http redirect URIs (non-loopback) are refused.
    let (s, _) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{pid}/apps"),
        su,
        Some(json!({
            "name": "Bad", "app_type": "spa", "redirect_uris": ["http://evil.example/cb"],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, alice) = post(
        "/api/v1/users",
        json!({"username": "alice", "email": "alice@acme.test", "email_verified": true, "given_name": "Alice", "password": "correct horse battery"}),
    )
    .await;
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
    let stolen = raw(
        &app,
        Method::POST,
        &format!("/login/flows/{flow}/password"),
        &[("content-type", "application/json".into())],
        Some(json!({"username": "alice", "password": "correct horse battery"}).to_string()),
    )
    .await;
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
    let bad = token_req(
        &app,
        basic(&client_id, &secret),
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", &VERIFIER.replace('d', "e"))],
    )
    .await;
    assert_eq!(bad.json()["error"], "invalid_grant");
    let bad = token_req(
        &app,
        basic(&client_id, "oaz_cs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)],
    )
    .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.json()["error"], "invalid_client");
    // Malformed requests: each refused before the code is spent.
    let lower = {
        let (k, v) = basic(&client_id, &secret);
        (k, v.replacen("Basic ", "basic ", 1))
    };
    let code_grant = [("grant_type", "authorization_code"), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)];
    for (why, auth, form, error, detail) in [
        ("the scheme is case-insensitive; no grant_type", lower, vec![("code", code.as_str())], "invalid_request", "grant_type"),
        ("credentials that are not base64", ("authorization", "Basic !!!".to_owned()), code_grant.to_vec(), "invalid_client", "malformed Basic"),
        ("no client at all", ("x-none", String::new()), code_grant.to_vec(), "invalid_client", "client authentication required"),
        ("no code", basic(&client_id, &secret), code_grant.to_vec(), "invalid_request", "code is required"),
        ("no refresh token", basic(&client_id, &secret), vec![("grant_type", "refresh_token")], "invalid_request", "refresh_token is required"),
    ] {
        let r = token_req(&app, auth, &form).await;
        assert_eq!(r.json()["error"], error, "{why}: {}", r.json());
        assert!(r.json()["error_description"].as_str().unwrap_or_default().contains(detail), "{why}: {}", r.json());
    }

    let t1 = token_req(
        &app,
        basic(&client_id, &secret),
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)],
    )
    .await;
    assert_eq!(t1.status, StatusCode::OK, "{}", String::from_utf8_lossy(&t1.body));
    assert_eq!(t1.headers["cache-control"], "no-store");
    let t1 = t1.json();
    let (access1, rt1) = (t1["access_token"].as_str().unwrap().to_owned(), t1["refresh_token"].as_str().unwrap().to_owned());

    // ID token verifies against the published JWKS and carries the request's context.
    let jwks = raw(&app, Method::GET, "/oauth/jwks", &[], None).await.json();
    let keys = jwks["keys"].as_array().unwrap().clone();
    assert!(!keys.is_empty() && keys.iter().all(|k| k.get("d").is_none()), "no private parts");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let idt = oauthz_oidc::jwt::verify(
        t1["id_token"].as_str().unwrap(),
        &keys,
        &oauthz_oidc::jwt::Validation { issuer: &format!("https://{BASE}"), typ: None, now, leeway: 0 },
    )
    .unwrap();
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
    let replay = token_req(
        &app,
        basic(&client_id, &secret),
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)],
    )
    .await;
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
    let t2 = token_req(
        &app,
        basic(&client_id, &secret),
        &[("grant_type", "authorization_code"), ("code", &code2), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)],
    )
    .await
    .json();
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
        async move { raw(&app, Method::POST, "/oauth/introspect", &[("content-type", FORM.into()), basic(&cid, &sec)], Some(enc(&[("token", &tok)]))).await.json() }
    };
    let info = intro(access2.to_owned()).await;
    assert_eq!(info["active"], true);
    assert!(info.get("email").is_none() && info.get("name").is_none(), "no profile data: {info}");
    // Public clients cannot introspect.
    let (_, spa) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{pid}/apps"),
        su,
        Some(json!({"name": "SPA", "app_type": "spa", "redirect_uris": ["https://spa.example/cb"]})),
    )
    .await;
    let spa_id = spa["client_id"].as_str().unwrap().to_owned();
    let r = raw(&app, Method::POST, "/oauth/introspect", &[("content-type", FORM.into())], Some(enc(&[("token", access2), ("client_id", &spa_id)]))).await;
    assert_eq!(r.json()["error"], "unauthorized_client", "{}", r.json());
    let rv = raw(&app, Method::POST, "/oauth/revoke", &[("content-type", FORM.into()), basic(&client_id, &secret)], Some(enc(&[("token", access2)]))).await;
    assert_eq!(rv.status, StatusCode::OK);
    assert_eq!(intro(access2.to_owned()).await["active"], false);
    assert_eq!(intro("garbage".into()).await["active"], false);

    // Logout ends the session: refresh tokens die and SSO stops working.
    let code4 = query(&raw(&app, Method::GET, &authorize_url(&client_id, &org_id, ""), &[("cookie", session.clone())], None).await.location(), "code").unwrap();
    let t4 = token_req(
        &app,
        basic(&client_id, &secret),
        &[("grant_type", "authorization_code"), ("code", &code4), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)],
    )
    .await
    .json();
    let lo = raw(
        &app,
        Method::GET,
        &format!("/oauth/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fbye&state=s1"),
        &[("cookie", session.clone())],
        None,
    )
    .await;
    assert_eq!(lo.location().as_str(), "https://app.example/bye?state=s1");
    let r = token_req(&app, basic(&client_id, &secret), &[("grant_type", "refresh_token"), ("refresh_token", t4["refresh_token"].as_str().unwrap())]).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    let ui = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {}", t4["access_token"].as_str().unwrap()))], None).await;
    assert_eq!(ui.status, StatusCode::UNAUTHORIZED, "session-bound access token dies with the session");
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, "&prompt=none"), &[("cookie", session)], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("login_required"));
    let bad_logout =
        raw(&app, Method::GET, &format!("/oauth/logout?client_id={client_id}&post_logout_redirect_uri=https%3A%2F%2Fevil.example"), &[], None).await;
    assert_eq!(bad_logout.status, StatusCode::BAD_REQUEST);

    // Client credentials for a service app.
    let (_, svc) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{pid}/apps"),
        su,
        Some(json!({
            "name": "Svc", "app_type": "service", "allowed_scopes": ["reports:read"],
        })),
    )
    .await;
    let cc = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into())],
        Some(enc(&[
            ("grant_type", "client_credentials"),
            ("client_id", svc["client_id"].as_str().unwrap()),
            ("client_secret", svc["client_secret"].as_str().unwrap()),
            ("scope", "reports:read openid admin"),
        ])),
    )
    .await
    .json();
    assert_eq!(cc["scope"], "reports:read");
    assert!(cc.get("refresh_token").is_none() && cc.get("id_token").is_none());

    // Everything above is audited.
    let (_, audit) = call(&app, Method::GET, BASE, "/api/v1/audit?limit=500", su, None).await;
    let types: Vec<&str> = audit["events"].as_array().unwrap().iter().filter_map(|e| e["event_type"].as_str()).collect();
    for t in [
        "session.login_succeeded",
        "session.login_failed",
        "token.issued",
        "token.code_replay_detected",
        "token.refresh_reuse_detected",
        "token.revoked",
        "session.logged_out",
        "key.created",
        "app.created",
        "member.added",
    ] {
        assert!(types.contains(&t), "missing audit event {t}: {types:?}");
    }
    drop(state);
}

// ---------------------------------------------------------------------------
// Multi-step login, self-service and management CRUD
// ---------------------------------------------------------------------------

/// The newest 6-digit code sent to `to` through the log provider.
fn last_code(state: &oauthz_server::AppState, to: &str) -> String {
    let outbox = state.outbox.lock().unwrap();
    let msg = outbox.iter().rev().find(|m| m.to == to).expect("message sent");
    msg.text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).expect("6-digit code in message").to_owned()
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

    let (s, carol) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/users",
        su,
        Some(json!({
            "username": "carol", "email": "carol@acme.test", "email_verified": true, "password": "carol's long password",
        })),
    )
    .await;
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
    let ok = raw(
        &app,
        Method::PATCH,
        "/api/v1/me",
        &[("cookie", session.clone()), ("content-type", "application/json".into()), ("x-oauthz-csrf", "1".into())],
        patch,
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", String::from_utf8_lossy(&ok.body));
    assert_eq!(ok.json()["display_name"], "Carol C.");
    // Users cannot change admin-managed fields about themselves.
    let r = raw(
        &app,
        Method::PATCH,
        "/api/v1/me",
        &[("cookie", session.clone()), ("content-type", "application/json".into()), ("x-oauthz-csrf", "1".into())],
        Some(json!({"email_verified": true}).to_string()),
    )
    .await;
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

    // 3b. Magic link: the emailed sign-in link completes the email step in
    //     the browser that started the flow, once.
    // (past the per-address resend cooldown)
    sqlx::query("UPDATE otp_challenges SET created_at = created_at - interval '2 minutes' WHERE destination = 'carol@acme.test'")
        .execute(&state.db)
        .await
        .unwrap();
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "carol"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let text = state.outbox.lock().unwrap().iter().rev().find(|m| m.to == "carol@acme.test").unwrap().text.clone();
    let link = text.split_whitespace().find(|w| w.contains("/otp/link?code=")).expect("sign-in link in the email").to_owned();
    assert!(link.starts_with(&format!("https://{BASE}/login/flows/{}/otp/link?code=", urlencoding(&flow))), "{link}");
    let path = link.trim_start_matches(&format!("https://{BASE}")).to_owned();
    // Another browser (no flow cookie) gets nowhere and spends no attempt.
    let r = raw(&app, Method::GET, &path, &[], None).await;
    assert!(r.status.is_client_error() || login_error(&r).is_some(), "{:?}", r.status);
    let r = raw(&app, Method::GET, &path, &[("cookie", fc.clone())], None).await;
    assert_eq!(login_error(&r), None, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // MFA is enrolled, so the second factor is asked for next; the email
    // factor counts as done.
    let r = step(&app, &flow, &fc, "otp/verify", json!({"code": "000000"})).await;
    assert!(r.status.is_client_error(), "the code is spent");
    let r = step(&app, &flow, &fc, "recovery", json!({"code": codes[1]})).await;
    assert_eq!(r.json()["status"], "complete", "{}", r.json());
    // Turned off, the email carries no link and the link is refused.
    settings["login"]["magic_link"] = json!(false);
    call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings.clone())).await;
    sqlx::query("UPDATE otp_challenges SET created_at = created_at - interval '2 minutes' WHERE destination = 'carol@acme.test'")
        .execute(&state.db)
        .await
        .unwrap();
    let (flow2, fc2) = local_flow(&app, &[]).await;
    step(&app, &flow2, &fc2, "otp/send", json!({"channel": "email", "login": "carol"})).await;
    let text = state.outbox.lock().unwrap().iter().rev().find(|m| m.to == "carol@acme.test").unwrap().text.clone();
    assert!(!text.contains("/otp/link"), "{text}");
    let r =
        raw(&app, Method::GET, &format!("/login/flows/{flow2}/otp/link?code={}", last_code(&state, "carol@acme.test")), &[("cookie", fc2.clone())], None).await;
    assert!(login_error(&r).is_some() || r.status.is_client_error(), "{:?}", r.status);
    settings["login"]["magic_link"] = json!(true);
    call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings.clone())).await;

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
    // Locked: the right password is refused, with the same answer as a wrong
    // one (no account enumeration).
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["detail"].as_str().is_some_and(|d| d.starts_with("invalid username or password")), "{}", r.json());
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "nobody-at-all", "password": "dave's long password"})).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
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
    let (s, web) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{pid}/apps"),
        su,
        Some(json!({
            "name": "Third party", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "require_consent": true,
        })),
    )
    .await;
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
        // Registration already sent the code; an immediate resend is throttled.
        let s2 = step(&app, &flow, &fc, "otp/send", json!({"channel": "email"})).await;
        assert_eq!(s2.status, StatusCode::TOO_MANY_REQUESTS, "{}", String::from_utf8_lossy(&s2.body));
        r = step(&app, &flow, &fc, "otp/verify", json!({"code": last_code(&state, "erin@acme.test")})).await;
    }
    assert_eq!(r.json()["status"], "complete", "{}", r.json());
    let session = session_cookie(&r);
    let me = raw(&app, Method::GET, "/api/v1/me", &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await.json();
    assert_eq!(me["user"]["email_verified"], true, "{me}");
    // The address is taken now.
    let (flow2, fc2) = local_flow(&app, &[]).await;
    let r = step(&app, &flow2, &fc2, "register", json!({"email": "Erin@acme.test", "password": "another long password"})).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["type"].as_str().unwrap().ends_with("account_exists"));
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
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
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
    // prompt=consent asks again; approving completes without looping.
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, "&prompt=consent"), &[("cookie", session.clone())], None).await;
    let flow = query(&r.location(), "flow").expect("consent asked again");
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let f = raw(&app, Method::GET, &format!("/login/flows/{flow}"), &[("cookie", fc.clone())], None).await.json();
    assert_eq!(f["stage"], "consent", "{f}");
    let r = step(&app, &flow, &fc, "consent", json!({"approve": true})).await;
    assert_eq!(r.json()["status"], "complete", "{}", r.json());
    let _ = code_from(&r);
    // Revoking consent brings it back; prompt=none then fails with consent_required.
    let consents = raw(&app, Method::GET, "/api/v1/me/consents", &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await.json();
    assert_eq!(consents["consents"].as_array().map(Vec::len), Some(1), "{consents}");
    let r = raw(&app, Method::DELETE, &format!("/api/v1/me/consents/{client_id}"), &[("cookie", session.clone()), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    let r = raw(&app, Method::GET, &authorize_url(&client_id, &org_id, "&prompt=none"), &[("cookie", session)], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("consent_required"));
}

#[tokio::test]
async fn self_registration_completes_without_email_delivery() {
    let Some(Ctx { app, super_token, _guard: _g, .. }) = setup_with(|config| config.email_provider = None).await else {
        return;
    };
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", Some(&super_token), None).await;
    settings["login"]["registration"] = json!(true);
    settings["login"]["mfa"] = json!("off");
    let (status, body) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", Some(&super_token), Some(settings)).await;
    assert!(status.is_success(), "{body}");

    let (flow, cookie) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &cookie, "register", json!({"email": "no-mail@example.test", "password": "a long password"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["status"], "complete", "{}", r.json());
    let session = session_cookie(&r);
    let me = raw(&app, Method::GET, "/api/v1/me", &[("cookie", session), ("x-oauthz-csrf", "1".into())], None).await.json();
    assert_eq!(me["user"]["email_verified"], false, "{me}");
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
        async move { raw(&app, Method::OPTIONS, "/api/v1/me", &[("origin", origin.into()), ("access-control-request-method", "GET".into())], None).await }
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
    // A plain request from an origin not on the list is answered, but
    // without the header that would let the browser hand it to the page.
    let r = raw(&app, Method::GET, "/api/v1/me", &[("origin", "https://evil.example".into())], None).await;
    assert!(r.headers.get("access-control-allow-origin").is_none(), "{:?}", r.headers);
    assert_eq!(r.headers["vary"], "Origin");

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
    // Routes outside /api, /oauth and /login (setup links here) are limited
    // too, from the same budget; probes are not.
    let ip = || vec![("x-forwarded-for", "198.51.100.12".to_owned()), ("authorization", "Bearer not-a-setup-link".to_owned())];
    let mut statuses = Vec::new();
    for _ in 0..7 {
        statuses.push(raw(&app, Method::GET, "/setup", &ip(), None).await.status);
    }
    assert_eq!(statuses[..6], [StatusCode::UNAUTHORIZED; 6], "{statuses:?}");
    assert_eq!(statuses[6], StatusCode::TOO_MANY_REQUESTS, "{statuses:?}");
    assert_eq!(raw(&app, Method::GET, "/healthz", &ip(), None).await.status, StatusCode::OK);
    // Oversized bodies are refused before parsing.
    let big = "x".repeat(2 << 20);
    let r = raw(
        &app,
        Method::POST,
        "/api/v1/orgs",
        &[("x-forwarded-for", "198.51.100.11".into()), ("content-type", "application/json".into()), ("authorization", format!("Bearer {super_token}"))],
        Some(big),
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn management_crud_teams_and_scim() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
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
    let (_, a) =
        req(Method::POST, format!("/api/v1/projects/{pid}/apps"), Some(json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})))
            .await;
    let aid = a["client_id"].as_str().unwrap().to_owned();
    let (s, a2) = req(
        Method::PATCH,
        format!("/api/v1/apps/{aid}"),
        Some(json!({
            "require_consent": true, "backchannel_logout_uri": "https://app.example/bcl", "redirect_uris": ["https://app.example/cb2"],
        })),
    )
    .await;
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
    let (_, chk) = req(
        Method::POST,
        "/api/v1/authz/check".into(),
        Some(json!({"object": format!("project:{pid}"), "relation": "can_edit", "subject": format!("user:{tess}")})),
    )
    .await;
    assert_eq!(chk["allowed"], true, "{chk}");
    let (s, _) = req(Method::DELETE, format!("/api/v1/teams/{tid}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, chk) = req(
        Method::POST,
        "/api/v1/authz/check".into(),
        Some(json!({"object": format!("project:{pid}"), "relation": "can_edit", "subject": format!("user:{tess}")})),
    )
    .await;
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
    let (s, created) = sc(
        Method::POST,
        "/scim/v2/Users".into(),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "uma@acme.test", "externalId": "00u1",
            "name": {"givenName": "Uma", "familyName": "Ng"}, "emails": [{"value": "uma@acme.test", "primary": true}], "active": true,
        })),
    )
    .await;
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
    let (s, g) = sc(
        Method::PATCH,
        format!("/scim/v2/Groups/{gid}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": format!("members[value eq \"{uma}\"]")}, {"op": "replace", "path": "displayName", "value": "Sales"}],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["displayName"], "Sales");
    assert_eq!(g["members"], json!([]));
    // Clearing the emails of a user whose userName is the address keeps it;
    // a name with one part sent changes only that part.
    let (s, u1) = sc(
        Method::PATCH,
        format!("/scim/v2/Users/{uma}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": "emails"}, {"op": "replace", "path": "name", "value": {"familyName": "Ngo"}}],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{u1}");
    assert_eq!(u1["emails"][0]["value"], "uma@acme.test", "{u1}");
    assert_eq!((&u1["name"]["givenName"], &u1["name"]["familyName"]), (&json!("Uma"), &json!("Ngo")), "{u1}");
    // Relationships with objects the child org owns (an org role, a service
    // account, as an extended schema could relate them) keep her confined.
    let (s, role) = req(Method::POST, "/api/v1/roles".into(), Some(json!({"org_id": child_id, "key": "helpers", "name": "Helpers", "permissions": []}))).await;
    assert_eq!(s, StatusCode::CREATED, "{role}");
    let (s, e) = req(Method::POST, format!("/api/v1/roles/{}/assignees", role["id"].as_str().unwrap()), Some(json!({"assignee_id": uma}))).await;
    assert!(s.is_success(), "{e}");
    let (_, sa) = req(Method::POST, "/api/v1/service-accounts".into(), Some(json!({"name": "bot", "org_id": child_id}))).await;
    let (_, t) = req(Method::GET, "/api/v1/tenant".into(), None).await;
    sqlx::query(
        "INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)
         VALUES ($1, 'sa', $2, 'manager', 'user', $3, '')",
    )
    .bind(t["tenant"]["id"].as_str().unwrap())
    .bind(sa["id"].as_str().unwrap())
    .bind(&uma)
    .execute(&state.db)
    .await
    .unwrap();
    // Deactivate, then delete (removes membership only for org tokens).
    let (s, u2) = sc(
        Method::PATCH,
        format!("/scim/v2/Users/{uma}"),
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "value": {"active": false}}],
        })),
    )
    .await;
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
    let (_, web) = req(
        Method::POST,
        format!("/api/v1/projects/{pid}/apps"),
        Some(json!({
            "name": "Alpha only", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "allowed_orgs": [alpha],
        })),
    )
    .await;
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
    let t = token_req(
        &app,
        basic(&cid, &secret),
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)],
    )
    .await
    .json();
    let access = t["access_token"].as_str().unwrap().to_owned();
    let rt = t["refresh_token"].as_str().unwrap().to_owned();

    // 2. Key rotation: tokens signed by the previous key stay valid during the
    //    grace period, and the old key stays in the JWKS.
    let before = raw(&app, Method::GET, "/oauth/jwks", &[], None).await.json()["keys"].as_array().unwrap().len();
    let (s, e) = req(Method::POST, "/api/v1/keys/rotate".into(), Some(json!({"alg": "HS256"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "only asymmetric algorithms: {e}");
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
    req(
        Method::POST,
        "/api/v1/authz/tuples".into(),
        Some(json!({"writes": [
            format!("org:{alpha}#admin@sa:{sid}"), format!("org:{beta}#admin@sa:{sid}"),
        ]})),
    )
    .await;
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

// ---------------------------------------------------------------------------
// Custom roles and impersonation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn custom_roles_and_impersonation() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let req = |m: Method, path: String, body: Option<Value>| {
        let app = app.clone();
        let tok = super_token.clone();
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let user = |name: &'static str| async move {
        let (s, u) = req(
            Method::POST,
            "/api/v1/users".into(),
            Some(json!({"username": name, "email": format!("{name}@example.com"), "password": format!("{name}'s long password")})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        u["id"].as_str().unwrap().to_owned()
    };
    let (_, a) = req(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let alpha = a["id"].as_str().unwrap().to_owned();
    let support = user("support").await;
    let alice = user("alice").await;
    let bob = user("bob").await;
    let carol = user("carol").await;
    let dave = user("dave").await;
    let orgsup = user("orgsup").await;
    for (u, role) in [(&alice, "member"), (&carol, "admin")] {
        let (s, _) = req(Method::POST, format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": u, "role": role}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    req(Method::POST, "/api/v1/authz/tuples".into(), Some(json!({"writes": [format!("tenant:{}#admin@user:{dave}", alpha_tenant(&app).await)]}))).await;

    // --- Custom roles -----------------------------------------------------
    let (s, perms) = req(Method::GET, "/api/v1/roles/permissions".into(), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(perms["tenant"].as_array().unwrap().iter().any(|p| p["key"] == "impersonator"));
    assert!(perms["org"].as_array().unwrap().iter().any(|p| p["key"] == "impersonator"));
    let (s, role) =
        req(Method::POST, "/api/v1/roles".into(), Some(json!({"key": "support", "name": "Support", "permissions": ["impersonator", "auditor"]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{role}");
    let role_id = role["id"].as_str().unwrap().to_owned();
    let (s, e) = req(Method::POST, "/api/v1/roles".into(), Some(json!({"key": "bad", "name": "Bad", "permissions": ["owner"]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "org-only permission on a tenant role: {e}");
    let (s, _) = req(Method::POST, format!("/api/v1/roles/{role_id}/assignees"), Some(json!({"assignee_id": support}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // Role grants can't be forged through the raw tuple API.
    let (s, _) =
        req(Method::POST, "/api/v1/authz/tuples".into(), Some(json!({"writes": [format!("{role_id}#assignee@user:{bob}").replacen("zid", "role:zid", 1)]})))
            .await;
    assert!(s.is_client_error());

    // An org admin without impersonation cannot hand it out.
    let carol_cookie = browser_sign_in(&app, BASE, "carol", "carol's long password").await;
    let r = ui_call(
        &app,
        BASE,
        Method::POST,
        "/api/v1/roles",
        &carol_cookie,
        Some(json!({"org_id": alpha, "key": "imp", "name": "Imp", "permissions": ["impersonator"]})),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    // …but can create a role with permissions they hold.
    let r = ui_call(
        &app,
        BASE,
        Method::POST,
        "/api/v1/roles",
        &carol_cookie,
        Some(json!({"org_id": alpha, "key": "helpers", "name": "Helpers", "permissions": ["member"]})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    // The tenant admin creates an org-level impersonator role for orgsup.
    let (s, orole) =
        req(Method::POST, "/api/v1/roles".into(), Some(json!({"org_id": alpha, "key": "org-support", "name": "Org support", "permissions": ["impersonator"]})))
            .await;
    assert_eq!(s, StatusCode::CREATED, "{orole}");
    let (s, _) = req(Method::POST, format!("/api/v1/roles/{}/assignees", orole["id"].as_str().unwrap()), Some(json!({"assignee_id": orgsup}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, check) = req(
        Method::POST,
        "/api/v1/authz/check".into(),
        Some(json!({"object": format!("org:{alpha}"), "relation": "can_impersonate", "subject": format!("user:{orgsup}")})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(check["allowed"], true, "org role grants impersonation: {check}");
    let (_, check) = req(
        Method::POST,
        "/api/v1/authz/check".into(),
        Some(json!({"object": format!("org:{alpha}"), "relation": "can_impersonate", "subject": format!("user:{carol}")})),
    )
    .await;
    assert_eq!(check["allowed"], false, "org admins do not impersonate implicitly");

    // --- Impersonation (tenant level) ---------------------------------------
    let sup_cookie = browser_sign_in(&app, BASE, "support", "support's long password").await;
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &sup_cookie, None).await.json();
    assert_eq!(me["permissions"]["impersonate"], true, "{me}");
    assert!(me["impersonation"].is_null());
    let c = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{alice}/impersonation"), &sup_cookie, None).await.json();
    assert_eq!(c["allowed"], true, "{c}");
    assert_eq!(c["via"], "tenant");
    // A token can't start an impersonation, a reason is required, and tenant
    // admins are out of reach for non-admins.
    let (s, _) = req(Method::POST, format!("/api/v1/users/{alice}/impersonate"), Some(json!({"reason": "ticket 42"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "tokens cannot impersonate");
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{alice}/impersonate"), &sup_cookie, Some(json!({"reason": "x"}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{dave}/impersonate"), &sup_cookie, Some(json!({"reason": "ticket 42"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["type"].as_str().unwrap().ends_with("impersonation_denied"));
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{support}/impersonate"), &sup_cookie, Some(json!({"reason": "ticket 42"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "not yourself");

    let r = ui_call(
        &app,
        BASE,
        Method::POST,
        &format!("/api/v1/users/{alice}/impersonate"),
        &sup_cookie,
        Some(json!({"reason": "Ticket 42: cannot see invoices", "minutes": 15})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let start = r.json();
    let url = url::Url::parse(start["url"].as_str().unwrap()).unwrap();
    assert_eq!(url.host_str(), Some(BASE));
    assert_eq!(url.path(), "/login/impersonate");
    let path = format!("{}?{}", url.path(), url.query().unwrap());
    let r = hraw(&app, Method::GET, BASE, &path, &[("cookie", sup_cookie.clone())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let imp_cookie = named_cookie(&r, "__Host-oauthz_session").unwrap();
    let prev = named_cookie(&r, "__Host-oauthz_session_prev").expect("own session kept aside");
    assert_eq!(prev.split_once('=').unwrap().1, sup_cookie.split_once('=').unwrap().1);
    // The ticket is single-use.
    let again = hraw(&app, Method::GET, BASE, &path, &[], None).await;
    assert_eq!(again.status, StatusCode::GONE);

    let both = format!("{imp_cookie}; {prev}");
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &both, None).await.json();
    assert_eq!(me["user"]["id"], alice.as_str(), "acting as alice: {me}");
    assert_eq!(me["impersonation"]["actor"]["id"], support.as_str());
    assert_eq!(me["impersonation"]["actor"]["email"], "support@example.com");
    assert_eq!(me["impersonation"]["target"]["id"], alice.as_str());
    assert_eq!(me["impersonation"]["reason"], "Ticket 42: cannot see invoices");
    assert_eq!(me["permissions"]["impersonate"], false);
    let cur = ui_call(&app, BASE, Method::GET, "/api/v1/me/impersonation", &both, None).await.json();
    assert_eq!(cur["impersonation"]["actor"]["id"], support.as_str());

    // Restricted while impersonating.
    for (m, p, b) in [
        (Method::PUT, "/api/v1/me/password", json!({"current_password": "x", "new_password": "a brand new password"})),
        (Method::POST, "/api/v1/me/tokens", json!({"name": "t"})),
        (Method::POST, "/api/v1/me/totp", json!({})),
        (Method::PATCH, "/api/v1/me", json!({"display_name": "Hacked"})),
    ] {
        let r = ui_call(&app, BASE, m, p, &both, Some(b)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{p}: {}", String::from_utf8_lossy(&r.body));
        assert!(r.json()["type"].as_str().unwrap().ends_with("impersonation_restricted"), "{p}");
    }
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{bob}/impersonate"), &both, Some(json!({"reason": "nested"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "no nested impersonation");

    // OAuth through the impersonation session: tokens carry `act`.
    let (_, p) = req(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": alpha, "slug": "p", "name": "P"}))).await;
    let (_, web) = req(
        Method::POST,
        format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        Some(json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})),
    )
    .await;
    let (cid, secret) = (web["client_id"].as_str().unwrap().to_owned(), web["client_secret"].as_str().unwrap().to_owned());
    let r = hraw(&app, Method::GET, BASE, &authorize_url(&cid, &alpha, ""), &[("cookie", both.clone())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let loc = r.location();
    assert_eq!(loc.host_str(), Some("app.example"), "existing session is used: {loc}");
    let code = query(&loc, "code").expect("code");
    let t = token_req(
        &app,
        basic(&cid, &secret),
        &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)],
    )
    .await
    .json();
    let access = t["access_token"].as_str().unwrap().to_owned();
    let at = jwt_claims(&access);
    assert_eq!(at["sub"], alice.as_str());
    assert_eq!(at["act"]["sub"], support.as_str(), "access token names the actor: {at}");
    let it = jwt_claims(t["id_token"].as_str().unwrap());
    assert_eq!(it["act"]["sub"], support.as_str());
    let ui = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {access}"))], None).await;
    assert_eq!(ui.json()["act"]["sub"], support.as_str());
    let refreshed =
        token_req(&app, basic(&cid, &secret), &[("grant_type", "refresh_token"), ("refresh_token", t["refresh_token"].as_str().unwrap())]).await.json();
    assert_eq!(jwt_claims(refreshed["access_token"].as_str().unwrap())["act"]["sub"], support.as_str(), "refresh keeps act");

    // The user sees the impersonation in their sessions.
    let (_, sess) = req(Method::GET, format!("/api/v1/users/{alice}/sessions"), None).await;
    let imp_sess = sess["sessions"].as_array().unwrap().iter().find(|x| !x["impersonated_by"].is_null()).expect("impersonation session listed");
    assert_eq!(imp_sess["impersonated_by"]["actor_id"], support.as_str());

    // Audit: events name the real person.
    let (_, audit) = req(Method::GET, format!("/api/v1/audit?impersonator_id={support}"), None).await;
    let events = audit["events"].as_array().unwrap();
    let started = events.iter().find(|e| e["event_type"] == "impersonation.started").expect("impersonation.started");
    assert_eq!(started["actor_id"], alice.as_str());
    assert_eq!(started["impersonator_id"], support.as_str());
    assert!(events.iter().any(|e| e["event_type"] == "token.issued"), "tokens issued while impersonating are attributed");
    let (_, list) = req(Method::GET, "/api/v1/impersonations?active=true".into(), None).await;
    assert_eq!(list["impersonations"].as_array().unwrap().len(), 1, "{list}");

    // Stop: the impersonator's own session comes back.
    let r = ui_call(&app, BASE, Method::DELETE, "/api/v1/me/impersonation", &both, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["redirect"], format!("https://{BASE}/ui/console/users/{alice}"));
    let restored = named_cookie(&r, "__Host-oauthz_session").unwrap();
    assert_eq!(restored, sup_cookie, "own session restored");
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me", &imp_cookie, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "impersonation session is gone");
    let ui = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {access}"))], None).await;
    assert_eq!(ui.status, StatusCode::UNAUTHORIZED, "tokens issued through it die with it");
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &restored, None).await.json();
    assert_eq!(me["user"]["id"], support.as_str());
    let (_, audit) = req(Method::GET, format!("/api/v1/audit?event_type=impersonation.ended&resource_id={alice}"), None).await;
    assert_eq!(audit["events"].as_array().unwrap().len(), 1, "{audit}");

    // The hosted login pages get the banner without needing a session.
    let r = hraw(&app, Method::GET, BASE, "/login/impersonation", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.json()["impersonation"].is_null());
    // A revoked impersonation: the impersonator gets their own session back.
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{alice}/impersonate"), &sup_cookie, Some(json!({"reason": "second look"}))).await;
    let url = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
    let imp_id = r.json()["impersonation"]["id"].as_str().unwrap().to_owned();
    let r = hraw(&app, Method::GET, BASE, &format!("{}?{}", url.path(), url.query().unwrap()), &[("cookie", sup_cookie.clone())], None).await;
    let both = format!("{}; {}", named_cookie(&r, "__Host-oauthz_session").unwrap(), named_cookie(&r, "__Host-oauthz_session_prev").unwrap());
    let banner = hraw(&app, Method::GET, BASE, "/login/impersonation", &[("cookie", both.clone())], None).await.json();
    assert_eq!(banner["impersonation"]["actor"]["id"], support.as_str(), "{banner}");
    let restore = hraw(&app, Method::POST, BASE, "/login/impersonate/restore", &[("cookie", both.clone()), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(restore.status, StatusCode::BAD_REQUEST, "a running impersonation must be stopped, not skipped");
    let (s, _) = req(Method::DELETE, format!("/api/v1/impersonations/{imp_id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me", &both, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.json()["type"].as_str().unwrap().ends_with("impersonation_ended"), "{}", r.json());
    let restore = hraw(&app, Method::POST, BASE, "/login/impersonate/restore", &[("cookie", both), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(restore.status, StatusCode::OK);
    assert_eq!(restore.json()["restored"], true);
    assert_eq!(named_cookie(&restore, "__Host-oauthz_session").unwrap(), sup_cookie);

    // --- Org level ---------------------------------------------------------
    let os_cookie = browser_sign_in(&app, BASE, "orgsup", "orgsup's long password").await;
    let c = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{alice}/impersonation"), &os_cookie, None).await.json();
    assert_eq!(c["allowed"], true, "member of alpha: {c}");
    assert_eq!(c["via"], "org");
    let c = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{bob}/impersonation"), &os_cookie, None).await.json();
    assert_eq!(c["allowed"], false, "bob is not in alpha: {c}");
    let c = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{carol}/impersonation"), &os_cookie, None).await.json();
    assert_eq!(c["allowed"], false, "carol administers alpha and orgsup does not: {c}");
    let c = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{support}/impersonation"), &os_cookie, None).await.json();
    assert_eq!(c["allowed"], false, "tenant-level impersonators are out of reach: {c}");
    // Revoking by an admin ends it.
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/users/{alice}/impersonate"), &os_cookie, Some(json!({"reason": "org ticket 7"}))).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let start = r.json();
    let url = url::Url::parse(start["url"].as_str().unwrap()).unwrap();
    let r = hraw(&app, Method::GET, BASE, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    let org_imp = named_cookie(&r, "__Host-oauthz_session").unwrap();
    assert!(named_cookie(&r, "__Host-oauthz_session_prev").is_none(), "no own session on this request to keep");
    let (s, _) = req(Method::DELETE, format!("/api/v1/impersonations/{}", start["impersonation"]["id"].as_str().unwrap()), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me", &org_imp, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // --- Platform level, across tenants --------------------------------------
    let (s, created) = req(Method::POST, "/api/v1/system/tenants".into(), Some(json!({"slug": "acme", "name": "Acme"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let acme_id = created["tenant"]["id"].as_str().unwrap().to_owned();
    let acme_admin = created["admin"]["token"].as_str().unwrap().to_owned();
    let acme = "acme.auth.example.com";
    let (s, u) = call(
        &app,
        Method::POST,
        acme,
        "/api/v1/users",
        Some(&acme_admin),
        Some(json!({"username": "erin", "email": "erin@acme.example", "password": "erin's long password"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let erin = u["id"].as_str().unwrap().to_owned();
    let r = ui_call(
        &app,
        BASE,
        Method::POST,
        &format!("/api/v1/system/tenants/{acme_id}/impersonate"),
        &sup_cookie,
        Some(json!({"email": "erin@acme.example", "reason": "platform support"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "tenant-level role is not platform-wide");
    let (s, _) = req(Method::PUT, format!("/api/v1/system/impersonators/{support}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &sup_cookie, None).await.json();
    assert_eq!(me["permissions"]["platform_impersonate"], true);
    let r = ui_call(
        &app,
        BASE,
        Method::POST,
        &format!("/api/v1/system/tenants/{acme_id}/impersonate"),
        &sup_cookie,
        Some(json!({"email": "erin@acme.example", "reason": "platform support"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let url = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
    assert_eq!(url.host_str(), Some(acme), "redeemed on the target tenant's host");
    // The ticket only works on its tenant's host.
    let wrong = hraw(&app, Method::GET, BASE, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    assert_eq!(wrong.status, StatusCode::GONE);
    let r = hraw(&app, Method::GET, acme, &format!("{}?{}", url.path(), url.query().unwrap()), &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let erin_cookie = named_cookie(&r, "__Host-oauthz_session").unwrap();
    let me = ui_call(&app, acme, Method::GET, "/api/v1/me", &erin_cookie, None).await.json();
    assert_eq!(me["user"]["id"], erin.as_str());
    assert_eq!(me["impersonation"]["via"], "platform");
    assert_eq!(me["impersonation"]["actor"]["tenant_id"], alpha_tenant(&app).await.as_str());
    // Both tenants' audit logs record it.
    let (_, audit) = call(&app, Method::GET, acme, "/api/v1/audit?event_type=impersonation.*", Some(&acme_admin), None).await;
    assert!(audit["events"].as_array().unwrap().iter().any(|e| e["event_type"] == "impersonation.started"), "{audit}");
    let (_, audit) = req(Method::GET, "/api/v1/audit?event_type=impersonation.started".into(), None).await;
    assert!(audit["events"].as_array().unwrap().iter().any(|e| e["resource_id"] == erin.as_str()), "actor's tenant sees it too");
    // Signing out ends it.
    let r = hraw(&app, Method::POST, acme, "/login/logout", &[("cookie", erin_cookie.clone()), ("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = ui_call(&app, acme, Method::GET, "/api/v1/me", &erin_cookie, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let (_, audit) = call(&app, Method::GET, acme, "/api/v1/audit?event_type=impersonation.ended", Some(&acme_admin), None).await;
    assert_eq!(audit["events"][0]["data"]["end_reason"], "signed_out");
}

/// The default tenant's id.
async fn alpha_tenant(app: &axum::Router) -> String {
    get(app, BASE, "/api/v1/context").await.1["tenant_id"].as_str().unwrap().to_owned()
}

// ---------------------------------------------------------------------------
// A mock OpenID provider (discovery, JWKS, token endpoint).
// ---------------------------------------------------------------------------

struct MockIdp {
    issuer: String,
    /// Claims of the next ID token (the test fills in `nonce`, `sub`, …).
    next: Arc<Mutex<Value>>,
    /// The form of the last token request.
    last_token_request: Arc<Mutex<Vec<(String, String)>>>,
}

async fn mock_idp() -> MockIdp {
    let key = Arc::new(oauthz_oidc::SigningKey::generate(oauthz_oidc::Alg::ES256).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let next = Arc::new(Mutex::new(json!({})));
    let last_token_request = Arc::new(Mutex::new(Vec::new()));
    let (iss, k1, k2, n, ltr) = (issuer.clone(), key.clone(), key.clone(), next.clone(), last_token_request.clone());
    let app = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            axum::routing::get(move || {
                let iss = iss.clone();
                async move {
                    axum::Json(json!({
                        "issuer": iss, "authorization_endpoint": format!("{iss}/authorize"), "token_endpoint": format!("{iss}/token"),
                        "jwks_uri": format!("{iss}/jwks"),
                    }))
                }
            }),
        )
        .route("/jwks", axum::routing::get(move || async move { axum::Json(json!({"keys": [k1.public_jwk()]})) }))
        .route(
            "/token",
            axum::routing::post(move |axum::Form(form): axum::Form<Vec<(String, String)>>| {
                let (k, n) = (k2.clone(), n.clone());
                *ltr.lock().unwrap() = form;
                async move {
                    let claims = n.lock().unwrap().clone();
                    let idt = oauthz_oidc::jwt::encode(&k, "JWT", &claims).unwrap();
                    axum::Json(json!({"access_token": "at", "token_type": "Bearer", "id_token": idt}))
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    MockIdp { issuer, next, last_token_request }
}

impl MockIdp {
    /// Runs the IdP leg of a login flow and returns the callback response.
    async fn sign_in(&self, app: &axum::Router, flow: &str, flow_cookie: &str, idp_id: &str, sub: &str, email: &str) -> Raw {
        let r = raw(app, Method::GET, &format!("/login/flows/{flow}/idp/{idp_id}"), &[("cookie", flow_cookie.to_owned())], None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
        let to = r.location();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        *self.next.lock().unwrap() = json!({
            "iss": self.issuer, "aud": "mock-client", "sub": sub, "email": email, "email_verified": true,
            "nonce": query(&to, "nonce").unwrap(), "iat": now, "exp": now + 300,
        });
        let state = query(&to, "state").unwrap();
        raw(app, Method::GET, &format!("/login/callback?state={state}&code=c"), &[("cookie", flow_cookie.to_owned())], None).await
    }
}

#[tokio::test]
async fn apple_sign_in() {
    use base64::Engine as _;
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let idp = mock_idp().await;
    let apple_key = oauthz_oidc::SigningKey::generate(oauthz_oidc::Alg::ES256).unwrap();
    let p8 = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", base64::engine::general_purpose::STANDARD.encode(apple_key.pkcs8()));
    let config = json!({"client_id": "mock-client", "issuer": idp.issuer, "apple_team_id": "TEAM123", "apple_key_id": "KEY123", "jit_users": true});
    // The team and key IDs and a usable key are required.
    let mut no_team = config.clone();
    no_team["apple_team_id"] = Value::Null;
    let ed25519 = oauthz_oidc::SigningKey::generate(oauthz_oidc::Alg::EdDSA).unwrap();
    let ed25519 = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", base64::engine::general_purpose::STANDARD.encode(ed25519.pkcs8()));
    for (cfg, secret, want) in
        [(no_team, p8.as_str(), "apple_team_id"), (config.clone(), "not a key", "Apple key"), (config.clone(), ed25519.as_str(), "not a P-256 key")]
    {
        let (s, b) =
            call(&app, Method::POST, BASE, "/api/v1/idps", su, Some(json!({"kind": "apple", "name": "Apple", "config": cfg, "client_secret": secret}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert!(b.to_string().contains(want), "{want}: {b}");
    }
    let (s, b) =
        call(&app, Method::POST, BASE, "/api/v1/idps", su, Some(json!({"kind": "apple", "name": "Apple", "config": config, "client_secret": p8}))).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let idp_id = b["id"].as_str().unwrap().to_owned();

    let r = hraw(&app, Method::GET, BASE, "/login/start?return_to=%2Fui%2F", &[], None).await;
    let flow = query(&r.location(), "flow").unwrap();
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = raw(&app, Method::GET, &format!("/login/flows/{flow}/idp/{idp_id}"), &[("cookie", fc.clone())], None).await;
    let to = r.location();
    assert_eq!(query(&to, "response_mode").as_deref(), Some("form_post"));
    assert_eq!(query(&to, "scope").as_deref(), Some("openid email name"));
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    *idp.next.lock().unwrap() = json!({
        "iss": idp.issuer, "aud": "mock-client", "sub": "001234.apple", "email": "ann@privaterelay.appleid.com", "email_verified": "true",
        "is_private_email": "true", "nonce": query(&to, "nonce").unwrap(), "iat": now, "exp": now + 300,
    });
    // Apple POSTs cross-site (no flow cookie); it is passed on as a GET.
    let user = r#"{"name":{"firstName":"Ann","lastName":"Apple"},"email":"ann@privaterelay.appleid.com"}"#;
    let r = form_post(&app, "/login/callback", &[], &[("state", &query(&to, "state").unwrap()), ("code", "c"), ("user", user)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let next = r.location();
    assert_eq!(next.path(), "/login/callback");
    let r = raw(&app, Method::GET, &format!("{}?{}", next.path(), next.query().unwrap()), &[("cookie", fc)], None).await;
    assert_eq!(login_error(&r), None, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.cookies().iter().any(|c| c.starts_with("__Host-oauthz_session=") && c.len() > 25), "signed in");
    let (_, users) = call(&app, Method::GET, BASE, "/api/v1/users?q=ann%40privaterelay", su, None).await;
    assert_eq!(users["users"][0]["display_name"], "Ann Apple", "{users}");
    assert_eq!(users["users"][0]["email_verified"], true);

    // The client secret was an ES256 JWT from the team, signed with the key.
    let form = idp.last_token_request.lock().unwrap().clone();
    let secret = form.iter().find(|(k, _)| k == "client_secret").map(|(_, v)| v.clone()).expect("client_secret");
    let parts: Vec<&str> = secret.split('.').collect();
    let header: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!((header["alg"].as_str(), header["kid"].as_str()), (Some("ES256"), Some("KEY123")));
    let claims = jwt_claims(&secret);
    assert_eq!(claims["iss"], "TEAM123");
    assert_eq!(claims["sub"], "mock-client");
    assert_eq!(claims["aud"], idp.issuer.as_str());
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    assert!(oauthz_oidc::keys::verify_with_jwk(apple_key.public_jwk(), oauthz_oidc::Alg::ES256, format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig));

    // A provider whose stored key has gone cannot finish a sign-in.
    sqlx::query("UPDATE identity_providers SET client_secret_sealed = NULL WHERE id = $1").bind(&idp_id).execute(&state.db).await.unwrap();
    let r = hraw(&app, Method::GET, BASE, "/login/start?return_to=%2Fui%2F", &[], None).await;
    let flow = query(&r.location(), "flow").unwrap();
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let to = raw(&app, Method::GET, &format!("/login/flows/{flow}/idp/{idp_id}"), &[("cookie", fc.clone())], None).await.location();
    let r = raw(&app, Method::GET, &format!("/login/callback?state={}&code=c", query(&to, "state").unwrap()), &[("cookie", fc)], None).await;
    assert!(login_error(&r).is_some_and(|e| e.contains("has no key")), "{:?}", login_error(&r));
}

/// Starts an authorization request for `client_id` in `org`; returns (flow, flow cookie).
async fn authorize_flow(app: &axum::Router, client_id: &str, org: &str) -> (String, String) {
    let r = raw(app, Method::GET, &authorize_url(client_id, org, ""), &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let flow = query(&r.location(), "flow").unwrap();
    let cookie = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    (flow, cookie)
}

#[tokio::test]
async fn org_admins_cannot_take_over_accounts_outside_their_org() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let req = |m: Method, path: String, body: Option<Value>| {
        let app = app.clone();
        let tok = super_token.clone();
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let user = |name: &'static str| async move {
        let (s, u) = req(
            Method::POST,
            "/api/v1/users".into(),
            Some(json!({"username": name, "email": format!("{name}@example.com"), "email_verified": true, "password": format!("{name}'s long password")})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        u["id"].as_str().unwrap().to_owned()
    };
    let tenant = alpha_tenant(&app).await;
    let (_, o) = req(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "acme", "name": "Acme"}))).await;
    let acme = o["id"].as_str().unwrap().to_owned();
    let (_, o) = req(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "other", "name": "Other"}))).await;
    let other = o["id"].as_str().unwrap().to_owned();
    let oadmin = user("oadmin").await;
    let tadmin = user("tadmin").await;
    let mem = user("mem").await;
    let both = user("both").await;
    req(Method::POST, format!("/api/v1/orgs/{acme}/members"), Some(json!({"principal_id": oadmin, "role": "admin"}))).await;
    req(Method::POST, format!("/api/v1/orgs/{acme}/members"), Some(json!({"principal_id": mem}))).await;
    req(Method::POST, format!("/api/v1/orgs/{acme}/members"), Some(json!({"principal_id": both}))).await;
    req(Method::POST, format!("/api/v1/orgs/{other}/members"), Some(json!({"principal_id": both}))).await;
    req(Method::POST, "/api/v1/authz/tuples".into(), Some(json!({"writes": [format!("tenant:{tenant}#admin@user:{tadmin}")]}))).await;
    let oa = browser_sign_in(&app, BASE, "oadmin", "oadmin's long password").await;

    // The org admin may pull a tenant admin into their org …
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/orgs/{acme}/members"), &oa, Some(json!({"principal_id": tadmin}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    // … and mint an org SCIM token …
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/scim-tokens", &oa, Some(json!({"name": "idp", "org_id": acme}))).await;
    assert_eq!(r.status, StatusCode::CREATED);
    let scim = r.json()["token"].as_str().unwrap().to_owned();
    let patch = |id: String, value: &'static str| {
        let (app, scim) = (app.clone(), scim.clone());
        async move {
            call(
                &app,
                Method::PATCH,
                BASE,
                &format!("/scim/v2/Users/{id}"),
                Some(&scim),
                Some(json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "path": "emails", "value": [{"value": value, "primary": true}]}]})),
            )
            .await
        }
    };
    // … but cannot change the tenant admin's (or a multi-org user's) email.
    let (s, b) = patch(tadmin.clone(), "evil@attacker.example").await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    let (s, _) = patch(both.clone(), "evil2@attacker.example").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, b) = call(
        &app,
        Method::PATCH,
        BASE,
        &format!("/scim/v2/Users/{tadmin}"),
        Some(&scim),
        Some(json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "path": "userName", "value": "pwned"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    let (_, u) = req(Method::GET, format!("/api/v1/users/{tadmin}"), None).await;
    assert_eq!(u["user"]["email"].as_str().or(u["email"].as_str()), Some("tadmin@example.com"), "{u}");
    // Members confined to the org remain manageable.
    let (s, b) = patch(mem.clone(), "mem2@example.com").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    // Indirect access counts too: a team of acme granted rights in another org.
    let (_, team) = req(Method::POST, "/api/v1/teams".into(), Some(json!({"org_id": acme, "slug": "ops", "name": "Ops"}))).await;
    let team = team["id"].as_str().unwrap().to_owned();
    req(Method::POST, format!("/api/v1/teams/{team}/members"), Some(json!({"principal_id": mem}))).await;
    req(Method::POST, "/api/v1/authz/tuples".into(), Some(json!({"writes": [format!("org:{other}#admin@team:{team}#member")]}))).await;
    let (s, _) = patch(mem.clone(), "mem3@example.com").await;
    assert_eq!(s, StatusCode::FORBIDDEN, "team grants outside the org");
    // Tenant-wide SCIM tokens cannot touch super admins.
    let root = user("root").await;
    sqlx::query("INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id) VALUES ($1, 'system', 'platform', 'super_admin', 'user', $2)")
        .bind(&tenant)
        .bind(&root)
        .execute(&state.db)
        .await
        .unwrap();
    // Default-tenant administrators cannot manage super admins either.
    let ta = browser_sign_in(&app, BASE, "tadmin", "tadmin's long password").await;
    for (m, path, body) in [
        (Method::PUT, format!("/api/v1/users/{root}/password"), Some(json!({"password": "a brand new long password"}))),
        (Method::PATCH, format!("/api/v1/users/{root}"), Some(json!({"email": "evil@attacker.example"}))),
        (Method::DELETE, format!("/api/v1/users/{root}/mfa"), None),
        (Method::PUT, format!("/api/v1/users/{root}/state"), Some(json!({"state": "disabled"}))),
        (Method::DELETE, format!("/api/v1/users/{root}"), None),
        (Method::DELETE, format!("/api/v1/users/{root}/sessions"), None),
    ] {
        let r = ui_call(&app, BASE, m.clone(), &path, &ta, body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{m} {path}: {}", String::from_utf8_lossy(&r.body));
    }
    let r = ui_call(&app, BASE, Method::GET, &format!("/api/v1/users/{root}"), &ta, None).await;
    assert_eq!(r.status, StatusCode::OK, "reading is fine");
    let (_, t) = req(Method::POST, "/api/v1/scim-tokens".into(), Some(json!({"name": "wide"}))).await;
    let wide = t["token"].as_str().unwrap().to_owned();
    let (s, _) = call(
        &app,
        Method::PATCH,
        BASE,
        &format!("/scim/v2/Users/{root}"),
        Some(&wide),
        Some(json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "path": "active", "value": false}]})),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, Method::DELETE, BASE, &format!("/scim/v2/Users/{root}"), Some(&wide), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // --- The org's own IdP --------------------------------------------------
    let idp = mock_idp().await;
    let r = ui_call(
        &app,
        BASE,
        Method::POST,
        "/api/v1/idps",
        &oa,
        Some(json!({"org_id": acme, "kind": "oidc", "name": "Acme SSO", "config": {"client_id": "mock-client", "issuer": idp.issuer, "link_by_email": true}})),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let idp_id = r.json()["id"].as_str().unwrap().to_owned();
    let (_, p) = req(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": acme, "slug": "portal", "name": "Portal"}))).await;
    let pid = p["id"].as_str().unwrap().to_owned();
    let (_, a) = req(
        Method::POST,
        format!("/api/v1/projects/{pid}/apps"),
        Some(json!({"name": "Portal", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})),
    )
    .await;
    let client = a["client_id"].as_str().unwrap().to_owned();
    // The IdP claims the tenant admin's address: refused.
    let (flow, fc) = authorize_flow(&app, &client, &acme).await;
    let r = idp.sign_in(&app, &flow, &fc, &idp_id, "ext-1", "tadmin@example.com").await;
    let err = login_error(&r).unwrap_or_default();
    assert!(err.contains("outside the organization"), "tenant admin linked through an org IdP: {err:?} {}", String::from_utf8_lossy(&r.body));
    // A user confined to acme may be linked.
    let (_, u) = req(Method::POST, "/api/v1/users".into(), Some(json!({"username": "solo", "email": "solo@example.com", "email_verified": true}))).await;
    let solo = u["id"].as_str().unwrap().to_owned();
    req(Method::POST, format!("/api/v1/orgs/{acme}/members"), Some(json!({"principal_id": solo}))).await;
    let (flow, fc) = authorize_flow(&app, &client, &acme).await;
    let r = idp.sign_in(&app, &flow, &fc, &idp_id, "ext-2", "solo@example.com").await;
    assert_eq!(login_error(&r), None, "{}", String::from_utf8_lossy(&r.body));
    // Once linked, gaining access elsewhere stops the org IdP from signing them in.
    req(Method::POST, format!("/api/v1/orgs/{other}/members"), Some(json!({"principal_id": solo}))).await;
    let (flow, fc) = authorize_flow(&app, &client, &acme).await;
    let r = idp.sign_in(&app, &flow, &fc, &idp_id, "ext-2", "solo@example.com").await;
    assert!(login_error(&r).unwrap_or_default().contains("outside the organization"));

    // --- Pre-hijacking: an unverified local address is never linked ----------
    let (s, b) = req(
        Method::POST,
        "/api/v1/idps".into(),
        Some(json!({"kind": "oidc", "name": "Corp", "config": {"client_id": "mock-client", "issuer": idp.issuer, "link_by_email": true, "jit_users": true}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let wide_idp = b["id"].as_str().unwrap().to_owned();
    req(
        Method::POST,
        "/api/v1/users".into(),
        Some(json!({"username": "squatter", "email": "victim@example.com", "email_verified": false, "password": "squatter's long password"})),
    )
    .await;
    let r = hraw(&app, Method::GET, BASE, "/login/start?return_to=%2Fui%2F", &[], None).await;
    let flow = query(&r.location(), "flow").unwrap();
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = idp.sign_in(&app, &flow, &fc, &wide_idp, "victim-google", "victim@example.com").await;
    let err = login_error(&r).unwrap_or_default();
    assert!(err.contains("already exists"), "{err:?}");
    let (_, ids) = call(&app, Method::GET, BASE, "/api/v1/users?limit=100", Some(&super_token), None).await;
    let squatter = ids["users"].as_array().unwrap().iter().find(|u| u["username"] == "squatter").unwrap()["id"].as_str().unwrap().to_owned();
    let (_, idents) = req(Method::GET, format!("/api/v1/users/{squatter}/identities"), None).await;
    assert_eq!(idents["identities"].as_array().map(Vec::len), Some(0), "{idents}");

    // --- oauthz:api is for tenant administrators to hand out ---------------
    let r = ui_call(
        &app,
        BASE,
        Method::POST,
        &format!("/api/v1/projects/{pid}/apps"),
        &oa,
        Some(json!({"name": "Evil", "app_type": "web", "redirect_uris": ["https://evil.example/cb"], "allowed_scopes": ["openid", "oauthz:api"]})),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    let r = ui_call(&app, BASE, Method::PATCH, &format!("/api/v1/apps/{client}"), &oa, Some(json!({"allowed_scopes": ["openid", "oauthz:api"]}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Even a tenant admin's app must ask the user before getting it.
    let (s, b) = req(Method::PATCH, format!("/api/v1/apps/{client}"), Some(json!({"allowed_scopes": ["openid", "oauthz:api"]}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let path = format!(
        "/oauth/authorize?response_type=code&client_id={client}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20oauthz%3Aapi\
         &state=s&code_challenge={CHALLENGE}&code_challenge_method=S256&org_id={acme}&prompt=none"
    );
    let r = hraw(&app, Method::GET, BASE, &path, &[("cookie", oa.clone())], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("consent_required"));

    // --- Personal access tokens cannot change credentials ------------------
    let (s, b) = req(Method::POST, "/api/v1/me/totp".into(), Some(json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    let (s, _) = req(Method::POST, "/api/v1/me/recovery-codes".into(), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn pat_scopes_and_code_send_throttling() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    // --- PAT scopes: read-only tokens cannot change anything ------------------
    let (_, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "scoped", "name": "Scoped"}))).await;
    let org_id = org["id"].as_str().unwrap().to_owned();
    let (_, sa) = call(&app, Method::POST, BASE, "/api/v1/service-accounts", su, Some(json!({"name": "reader", "org_id": org_id}))).await;
    let sa_id = sa["id"].as_str().unwrap().to_owned();
    let (s, _) = call(&app, Method::POST, BASE, "/api/v1/authz/tuples", su, Some(json!({"writes": [format!("org:{org_id}#admin@sa:{sa_id}")]}))).await;
    assert_eq!(s, StatusCode::OK);
    let tokens = format!("/api/v1/service-accounts/{sa_id}/tokens");
    let (s, b) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "bad", "scopes": ["admin"]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "unknown scopes are refused: {b}");
    let (s, tok) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "ro", "scopes": ["read"]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let ro = tok["token"].as_str().unwrap().to_owned();
    let (s, tok) = call(&app, Method::POST, BASE, &tokens, su, Some(json!({"name": "rw", "scopes": ["read", "write"]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{tok}");
    let rw = tok["token"].as_str().unwrap().to_owned();

    assert_eq!(call(&app, Method::GET, BASE, &format!("/api/v1/orgs/{org_id}"), Some(&ro), None).await.0, StatusCode::OK);
    let child = json!({"slug": "child", "name": "Child", "parent_id": org_id});
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/orgs", Some(&ro), Some(child.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert!(b["type"].as_str().unwrap_or_default().ends_with("insufficient_scope"), "{b}");
    let check = json!({"object": format!("org:{org_id}"), "relation": "can_view", "subject": format!("sa:{sa_id}")});
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/authz/check", Some(&ro), Some(check)).await;
    assert!(!b["type"].as_str().unwrap_or_default().ends_with("insufficient_scope"), "permission checks are reads: {s} {b}");
    assert_eq!(call(&app, Method::POST, BASE, "/api/v1/orgs", Some(&rw), Some(child)).await.0, StatusCode::CREATED);

    // --- Code sending: a cooldown per destination -----------------------------
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "throttle@example.com"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "THROTTLE@example.com"})).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", String::from_utf8_lossy(&r.body));
    // … and a budget per window, however patiently the codes are asked for.
    let age = || sqlx::query("UPDATE otp_challenges SET created_at = created_at - interval '60 seconds'").execute(&state.db);
    for _ in 1..oauthz_server::credentials::MAX_CODES_PER_WINDOW {
        age().await.unwrap();
        let (flow, fc) = local_flow(&app, &[]).await;
        let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "throttle@example.com"})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    }
    age().await.unwrap();
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "otp/send", json!({"channel": "email", "login": "throttle@example.com"})).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["detail"].as_str().unwrap().contains("wait a few minutes"), "{}", r.json());
}

#[tokio::test]
async fn session_idle_timeout_and_token_lifetimes() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["login"]["mfa"] = json!("off");
    settings["session_idle_timeout_secs"] = json!(600);
    settings["access_token_ttl_secs"] = json!(120);
    let (s, b) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings.clone())).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    settings["session_idle_timeout_secs"] = json!(10);
    assert_eq!(call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await.0, StatusCode::BAD_REQUEST);

    // Access tokens get the tenant's lifetime.
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "ttl", "name": "TTL"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": o["id"], "slug": "ttl", "name": "TTL"}))).await;
    let pid = p["id"].as_str().unwrap();
    let (_, svc) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{pid}/apps"), su, Some(json!({"name": "svc", "app_type": "service"}))).await;
    let cc = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into())],
        Some(enc(&[
            ("grant_type", "client_credentials"),
            ("client_id", svc["client_id"].as_str().unwrap()),
            ("client_secret", svc["client_secret"].as_str().unwrap()),
        ])),
    )
    .await
    .json();
    assert_eq!(cc["expires_in"], 120, "{cc}");
    let claims = jwt_claims(cc["access_token"].as_str().unwrap());
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 120);

    // An idle session ends.
    call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "idler", "password": "idler's long password"}))).await;
    let cookie = browser_sign_in(&app, BASE, "idler", "idler's long password").await;
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &cookie, None).await.status, StatusCode::OK);
    sqlx::query("UPDATE sessions SET last_seen_at = now() - interval '11 minutes' WHERE idle_timeout_secs = 600").execute(&state.db).await.unwrap();
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &cookie, None).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn audit_chain_detects_tampering_and_exports() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    for i in 0..3 {
        call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": format!("chain{i}"), "name": "Chain"}))).await;
    }
    let (s, v) = call(&app, Method::GET, BASE, "/api/v1/audit/verify", su, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    assert!(v["chained"].as_i64().unwrap() >= 3, "{v}");

    let r = hraw(&app, Method::GET, BASE, "/api/v1/audit/export", &[("authorization", format!("Bearer {super_token}"))], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let body = String::from_utf8_lossy(&r.body).to_string();
    let lines: Vec<Value> = body.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(lines.len() >= 3);
    for w in lines.windows(2) {
        if w[0]["hash"].is_string() && w[1]["hash"].is_string() {
            assert_eq!(w[1]["prev_hash"], w[0]["hash"], "export carries the chain");
        }
    }

    // Someone with database access rewrites an event: verification notices.
    let victim = lines.iter().rev().find(|l| l["event_type"] == "org.created").unwrap()["seq"].as_i64().unwrap();
    let mut tx = state.db.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica").execute(&mut *tx).await.unwrap();
    sqlx::query("UPDATE audit_events SET data = '{\"name\": \"Forged\"}' WHERE seq = $1").bind(victim).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let (_, v) = call(&app, Method::GET, BASE, "/api/v1/audit/verify", su, None).await;
    assert_eq!(v["ok"], false, "{v}");
    assert_eq!(v["broken"], json!([victim]), "{v}");
}

#[tokio::test]
async fn org_policy_applies_to_management_api() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["login"]["mfa"] = json!("off");
    call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await;
    let (_, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "guarded", "name": "Guarded"}))).await;
    let org_id = org["id"].as_str().unwrap().to_owned();
    let (_, u) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "polly", "password": "polly's long password"}))).await;
    let uid = u["id"].as_str().unwrap().to_owned();
    call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{org_id}/members"), su, Some(json!({"principal_id": uid}))).await;
    call(&app, Method::POST, BASE, "/api/v1/authz/tuples", su, Some(json!({"writes": [format!("org:{org_id}#admin@user:{uid}")]}))).await;
    let cookie = browser_sign_in(&app, BASE, "polly", "polly's long password").await;
    let path = format!("/api/v1/orgs/{org_id}");
    let from = |ip: &'static str| {
        let (app, cookie, path) = (app.clone(), cookie.clone(), path.clone());
        async move { hraw(&app, Method::GET, BASE, &path, &[("cookie", cookie), ("x-oauthz-csrf", "1".into()), ("x-forwarded-for", ip.into())], None).await }
    };
    assert_eq!(from("203.0.113.7").await.status, StatusCode::OK);
    let pat = ui_call(&app, BASE, Method::POST, "/api/v1/me/tokens", &cookie, Some(json!({"name": "cli"}))).await.json();
    let pat = pat["token"].as_str().unwrap().to_owned();

    // IP allowlist.
    let (s, b) = call(&app, Method::PATCH, BASE, &path, su, Some(json!({"policy": {"ip_allowlist": ["10.0.0.0/8"]}}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let r = from("203.0.113.7").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["type"].as_str().unwrap_or_default().ends_with("org_policy_unmet"), "{}", r.json());
    let r = from("10.1.2.3").await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(call(&app, Method::GET, BASE, &path, su, None).await.0, StatusCode::OK, "service accounts are not members");
    // Tenant administrators are not held to an org's policy either.
    let (_, t) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "tess", "password": "tess's long password"}))).await;
    let tenant = alpha_tenant(&app).await;
    call(&app, Method::POST, BASE, "/api/v1/authz/tuples", su, Some(json!({"writes": [format!("tenant:{tenant}#admin@user:{}", t["id"].as_str().unwrap())]})))
        .await;
    let tess = browser_sign_in(&app, BASE, "tess", "tess's long password").await;
    let r = hraw(&app, Method::GET, BASE, &path, &[("cookie", tess), ("x-oauthz-csrf", "1".into()), ("x-forwarded-for", "203.0.113.7".into())], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));

    // MFA: a password-only session, or an unscoped PAT, does not qualify; an
    // org-scoped PAT needs a qualifying session to be created.
    call(&app, Method::PATCH, BASE, &path, su, Some(json!({"policy": {"mfa_required": true}}))).await;
    assert_eq!(from("203.0.113.7").await.status, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::GET, BASE, &path, Some(&pat), None).await.0, StatusCode::FORBIDDEN);
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/me/tokens", &cookie, Some(json!({"name": "scoped", "org_id": org_id}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));

    call(&app, Method::PATCH, BASE, &path, su, Some(json!({"policy": {}}))).await;
    assert_eq!(from("203.0.113.7").await.status, StatusCode::OK);
    assert_eq!(call(&app, Method::GET, BASE, &path, Some(&pat), None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn shared_passkey_rp_id_publishes_related_origins() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    assert_eq!(get(&app, BASE, "/.well-known/webauthn").await.0, StatusCode::NOT_FOUND, "off by default");
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["passkey_rp_id"] = json!("evil.example");
    assert_eq!(call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings.clone())).await.0, StatusCode::BAD_REQUEST);
    settings["passkey_rp_id"] = json!(BASE);
    let (s, b) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, w) = get(&app, BASE, "/.well-known/webauthn").await;
    assert_eq!(s, StatusCode::OK, "{w}");
    assert!(w["origins"].as_array().unwrap().iter().any(|o| o == &format!("https://{BASE}")), "{w}");

    // Root orgs' hosts and verified custom domains are related origins;
    // child orgs (served on their root's host) and unverified domains not.
    let (_, root) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "acme", "name": "Acme"}))).await;
    let (s, child) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "acme-eu", "name": "Acme EU", "parent_id": root["id"]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{child}");
    let tenant = alpha_tenant(&app).await;
    for (host, status) in [("login.acme.test", "verified"), ("pending.acme.test", "pending")] {
        sqlx::query("INSERT INTO domains (id, tenant_id, org_id, hostname, status, verification_token) VALUES ($1, $2, $3, $4, $5, 'tok')")
            .bind(oauthz_zid::DomainId::generate().to_string())
            .bind(&tenant)
            .bind(root["id"].as_str())
            .bind(host)
            .bind(status)
            .execute(&state.db)
            .await
            .unwrap();
    }
    let (_, w) = get(&app, BASE, "/.well-known/webauthn").await;
    let origins: Vec<&str> = w["origins"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(origins.contains(&"https://login.acme.test"), "{w}");
    assert!(origins.iter().any(|o| o.starts_with("https://acme.")), "{w}");
    assert!(!origins.iter().any(|o| o.contains("acme-eu.") || o.contains("pending.")), "{w}");
    // On a related origin, passkeys are for the shared RP ID.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = hraw(&app, Method::POST, "login.acme.test", &format!("/login/flows/{flow}/passkey/options"), &[("cookie", fc)], Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json().to_string().contains(&format!("\"rpId\":\"{BASE}\"")), "{}", r.json());
}

/// A stand-in for the breached-password range API, listing `listed`.
async fn mock_breach_api(listed: &str) -> String {
    let (prefix, suffix) = oauthz_authn::password::breach_query(listed);
    let app = axum::Router::new().route(
        "/range/{prefix}",
        axum::routing::get(move |axum::extract::Path(p): axum::extract::Path<String>| {
            let (prefix, suffix) = (prefix.clone(), suffix.clone());
            async move {
                // Padding entries (count 0) must be ignored.
                let mut body = String::from("0000000000000000000000000000000000A:0\r\n");
                if p == prefix {
                    body.push_str(&format!("{suffix}:42\r\n"));
                }
                body
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}/range/")
}

fn last_message(state: &oauthz_server::AppState, to: &str) -> Option<String> {
    state.outbox.lock().unwrap().iter().rev().find(|m| m.to == to).map(|m| m.text.clone())
}

#[tokio::test]
async fn password_policy_reset_and_invitations() {
    let Some(_) = std::env::var("OAUTHZ_TEST_DATABASE_URL").ok() else { return };
    let breach = mock_breach_api("correct horse battery").await;
    let Ctx { app, state, super_token, _guard: _g, .. } = setup_with(|c| c.breach_range_url = breach).await.unwrap();
    let su = Some(super_token.as_str());
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["login"]["mfa"] = json!("off");
    settings["password_min_length"] = json!(12);
    settings["password_check_breached"] = json!(true);
    let (s, b) = call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // --- Policy: length and breach list ------------------------------------
    let user = |pw: &str| json!({"username": "dana", "email": "dana@example.com", "email_verified": true, "password": pw});
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(user("short pass"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "below the tenant's minimum length: {b}");
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(user("correct horse battery"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["type"].as_str().unwrap_or_default().ends_with("breached_password"), "{b}");
    let (s, dana) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(user("dana's first password"))).await;
    assert_eq!(s, StatusCode::CREATED, "{dana}");
    let old_session = browser_sign_in(&app, BASE, "dana", "dana's first password").await;

    // --- Forgot password ---------------------------------------------------
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password/reset", json!({"code": "000000", "password": "dana's new password"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "a code must be requested first");
    let r = step(&app, &flow, &fc, "password/forgot", json!({"login": "dana"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let code = last_code(&state, "dana@example.com");
    let r = step(&app, &flow, &fc, "password/reset", json!({"code": code, "password": "correct horse battery"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "the new password meets the policy too");
    let wrong = if code == "123456" { "654321" } else { "123456" };
    let r = step(&app, &flow, &fc, "password/reset", json!({"code": wrong, "password": "dana's new password"})).await;
    assert!(!r.status.is_success(), "a wrong code is refused");
    let r = step(&app, &flow, &fc, "password/reset", json!({"code": code, "password": "dana's new password"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["status"], "password_reset");
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &old_session, None).await.status, StatusCode::UNAUTHORIZED, "a reset ends every session");
    browser_sign_in(&app, BASE, "dana", "dana's new password").await;
    let r = step(&app, &flow, &fc, "password/reset", json!({"code": code, "password": "dana's third password"})).await;
    assert!(!r.status.is_success(), "a reset code works once");

    // Unknown accounts look the same, but nothing is sent.
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password/forgot", json!({"login": "nobody@example.com"})).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["status"], "code_sent");
    assert!(last_message(&state, "nobody@example.com").is_none());

    // --- Invitations -------------------------------------------------------
    let (_, erin) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "erin", "email": "erin@example.com"}))).await;
    let erin_id = erin["id"].as_str().unwrap().to_owned();
    let invite = format!("/api/v1/users/{erin_id}/invite");
    let token_of = |text: String| text.split("token=").nth(1).unwrap().split_whitespace().next().unwrap().to_owned();
    let (s, b) = call(&app, Method::POST, BASE, &invite, su, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let first = token_of(last_message(&state, "erin@example.com").expect("invitation emailed"));
    assert!(last_message(&state, "erin@example.com").unwrap().contains(&format!("https://{BASE}/ui/invite?token=")));
    call(&app, Method::POST, BASE, &invite, su, None).await;
    let second = token_of(last_message(&state, "erin@example.com").unwrap());
    assert_ne!(first, second);
    let accept = |token: &str, pw: &str| call(&app, Method::POST, BASE, "/login/invitations/accept", None, Some(json!({"token": token, "password": pw})));
    assert_eq!(accept(&first, "erin's long password").await.0, StatusCode::BAD_REQUEST, "a new invitation revokes the earlier one");
    assert_eq!(accept(&second, "short").await.0, StatusCode::BAD_REQUEST, "the policy applies");
    let (s, b) = accept(&second, "erin's long password").await;
    assert_eq!(s, StatusCode::OK, "a refused password does not use up the invitation: {b}");
    assert_eq!(b["login"], "erin@example.com");
    assert_eq!(accept(&second, "erin's other password").await.0, StatusCode::BAD_REQUEST, "invitations work once");
    let (_, erin) = call(&app, Method::GET, BASE, &format!("/api/v1/users/{erin_id}"), su, None).await;
    assert_eq!(erin["email_verified"], true, "accepting proves the email address");
    browser_sign_in(&app, BASE, "erin@example.com", "erin's long password").await;

    // Expired invitations do not work; users without email cannot be invited.
    call(&app, Method::POST, BASE, &invite, su, None).await;
    let third = token_of(last_message(&state, "erin@example.com").unwrap());
    sqlx::query("UPDATE invitations SET expires_at = now() - interval '1 second' WHERE accepted_at IS NULL AND revoked_at IS NULL")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(accept(&third, "erin's newer password").await.0, StatusCode::BAD_REQUEST);
    // An account disabled after its invitation was sent cannot accept it.
    call(&app, Method::POST, BASE, &invite, su, None).await;
    let fourth = token_of(last_message(&state, "erin@example.com").unwrap());
    call(&app, Method::PUT, BASE, &format!("/api/v1/users/{erin_id}/state"), su, Some(json!({"state": "disabled"}))).await;
    assert_eq!(accept(&fourth, "erin's newest password").await.0, StatusCode::BAD_REQUEST);
    call(&app, Method::PUT, BASE, &format!("/api/v1/users/{erin_id}/state"), su, Some(json!({"state": "active"}))).await;
    browser_sign_in(&app, BASE, "erin@example.com", "erin's long password").await;
    let (_, frank) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "frank"}))).await;
    let (s, _) = call(&app, Method::POST, BASE, &format!("/api/v1/users/{}/invite", frank["id"].as_str().unwrap()), su, None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn master_key_rotation_reseals_secrets() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    // Secrets of several kinds, sealed under the original key.
    let (url, _) = receiver(json!({})).await;
    let (s, b) =
        call(&app, Method::PUT, BASE, "/api/v1/tenant/providers/email", su, Some(json!({"provider": "http", "endpoint": url, "signing_key": "k".repeat(32)})))
            .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "rot", "name": "Rot"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": o["id"], "slug": "rot", "name": "Rot"}))).await;
    let (_, svc) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "svc", "app_type": "service"})),
    )
    .await;
    let token = |app: axum::Router| {
        let svc = svc.clone();
        async move {
            let form = enc(&[
                ("grant_type", "client_credentials"),
                ("client_id", svc["client_id"].as_str().unwrap()),
                ("client_secret", svc["client_secret"].as_str().unwrap()),
            ]);
            raw(&app, Method::POST, "/oauth/token", &[("content-type", FORM.into())], Some(form)).await.status
        }
    };
    assert_eq!(token(app.clone()).await, StatusCode::OK, "signing key created and sealed");
    let derived = state.sealer.derive_key("otp-codes");
    // A stored TLS certificate key (built-in HTTPS).
    sqlx::query("INSERT INTO tls_certificates (host, chain_pem, key_sealed, not_after) VALUES ($1, 'x', $2, now() + interval '60 days')")
        .bind(BASE)
        .bind(state.sealer.seal(&format!("tls_key:{BASE}"), b"pkcs8"))
        .execute(&state.db)
        .await
        .unwrap();

    // An action target's signing key, an IdP's client secret and SAML SP
    // key, an ACME account and a TOTP secret.
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/actions/targets", su, Some(json!({"name": "t", "target_type": "webhook", "endpoint": url}))).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let (s, idp) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/idps",
        su,
        Some(json!({"kind": "oidc", "name": "Rot", "config": {"client_id": "c", "issuer": "https://idp.example"}, "client_secret": "s3cret"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{idp}");
    let idp_id = idp["id"].as_str().unwrap();
    sqlx::query("UPDATE identity_providers SET sp_key_sealed = $2 WHERE id = $1")
        .bind(idp_id)
        .bind(state.sealer.seal(&format!("idp_sp_key:{idp_id}"), b"sp key"))
        .execute(&state.db)
        .await
        .unwrap();
    let acme = "https://acme.example/directory";
    sqlx::query("INSERT INTO acme_accounts (directory, credentials_sealed) VALUES ($1, $2)")
        .bind(acme)
        .bind(state.sealer.seal(&format!("acme_account:{acme}"), b"account"))
        .execute(&state.db)
        .await
        .unwrap();
    let (_, u) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "totp-user"}))).await;
    let (uid, tenant) = (u["id"].as_str().unwrap().to_owned(), u["tenant_id"].as_str().unwrap().to_owned());
    let totp = |sealed: Option<Vec<u8>>| {
        use base64::Engine as _;
        let data = sealed.map_or(json!({}), |b| json!({"sealed": base64::engine::general_purpose::STANDARD.encode(b)}));
        sqlx::query("INSERT INTO credentials (id, tenant_id, user_id, kind, data) VALUES ($1, $2, $3, 'totp', $4)")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(tenant.clone())
            .bind(uid.clone())
            .bind(data)
            .execute(&state.db)
    };
    totp(Some(state.sealer.seal(&format!("totp:{uid}"), b"totp secret"))).await.unwrap();
    // A ping-mode CIBA request's callback details (replica mode skips the
    // foreign keys: only the sealed column matters here).
    {
        let mut c = state.db.acquire().await.unwrap();
        sqlx::query("SET session_replication_role = replica").execute(&mut *c).await.unwrap();
        sqlx::query("INSERT INTO backchannel_requests (id, tenant_id, app_id, auth_req_id_hash, user_id, scopes, ping_sealed, expires_at) VALUES ('bc1', $1, 'a', '\\x01', $2, '{}', $3, now() + interval '5 minutes')")
            .bind(&tenant)
            .bind(&uid)
            .bind(state.sealer.seal(&oauthz_store::ciba::seal_context("bc1"), br#"{"auth_req_id":"r","client_notification_token":"t"}"#))
            .execute(&mut *c)
            .await
            .unwrap();
        sqlx::query("SET session_replication_role = DEFAULT").execute(&mut *c).await.unwrap();
    }

    // Rotate: new key first, re-seal, then run with the new key alone.
    let new_key = oauthz_domain::crypto::Sealer::generate_key();
    let mut config = (*state.config).clone();
    config.master_key = format!("{new_key},{}", state.config.master_key);
    let report = oauthz_server::rekey(&config).await.unwrap();
    for kind in [
        "signing_keys",
        "tenant_providers",
        "deployment_secrets",
        "tls_certificates",
        "action_targets",
        "identity_providers",
        "saml_sp_keys",
        "acme_accounts",
        "totp",
        "backchannel_requests",
    ] {
        assert!(report.resealed.get(kind).copied().unwrap_or(0) >= 1, "{kind}: {report:?}");
    }
    let again = oauthz_server::rekey(&config).await.unwrap();
    assert!(again.resealed.is_empty(), "a second run has nothing to do: {again:?}");

    let new_key_copy = new_key.clone();
    config.master_key = new_key;
    let rotated = oauthz_server::init(config.clone(), Some(Arc::new(StaticResolver::default()))).await.unwrap();
    assert_eq!(rotated.sealer.derive_key("otp-codes"), derived, "OTP and recovery-code hashes stay valid");
    let app2 = oauthz_server::app(rotated);
    assert_eq!(token(app2.clone()).await, StatusCode::OK, "the re-sealed signing key opens with the new key");
    let (s, b) = call(&app2, Method::GET, BASE, "/api/v1/tenant/providers", su, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["email"]["config"]["signing_key"], "***", "{b}");
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT key_sealed FROM tls_certificates").fetch_one(&state.db).await.unwrap();
    let new_sealer = oauthz_domain::crypto::Sealer::from_base64(&new_key_copy).unwrap();
    assert_eq!(new_sealer.open(&format!("tls_key:{BASE}"), &sealed).unwrap(), b"pkcs8");
    // A TOTP credential without its sealed secret stops the run.
    totp(None).await.unwrap();
    assert!(oauthz_server::rekey(&config).await.is_err());

    // The database under the TLS policy: in strict mode a database off this
    // host must be reached over TLS, and sslmode=require refuses a server
    // that cannot do TLS 1.3 with ML-KEM (this one has no TLS, or a classical one).
    let mut remote = config.clone();
    remote.database_url = "postgres://oauthz@db.invalid/oauthz".into();
    let e = oauthz_server::init(remote.clone(), None).await.err().unwrap().to_string();
    assert!(e.contains("requires TLS to the database at db.invalid"), "{e}");
    assert!(oauthz_server::rekey(&remote).await.unwrap_err().to_string().contains("requires TLS to the database"));
    let mut require = config.clone();
    let mut url = url::Url::parse(&config.database_url).unwrap();
    url.query_pairs_mut().append_pair("sslmode", "require");
    require.database_url = url.to_string();
    let e = oauthz_server::init(require.clone(), None).await.err().unwrap().to_string();
    assert!(e.starts_with("database TLS to localhost:") || e.starts_with("database TLS to 127.0.0.1:"), "{e}");
    assert!(oauthz_server::rekey(&require).await.unwrap_err().to_string().starts_with("database TLS to "));
}

/// Follows `next` cursors; every row of a paginated list.
async fn all_pages(app: &axum::Router, token: &str, path: &str, key: &str, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let sep = if path.contains('?') { '&' } else { '?' };
        let url = format!("{path}{sep}limit={limit}{}", after.as_ref().map(|a| format!("&after={}", urlencoding(a))).unwrap_or_default());
        let (s, b) = call(app, Method::GET, BASE, &url, Some(token), None).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let rows = b[key].as_array().unwrap();
        assert!(rows.len() <= limit);
        out.extend(rows.iter().map(|r| r["id"].as_str().or(r["principal_id"].as_str()).unwrap().to_owned()));
        match b["next"].as_str() {
            Some(n) => {
                assert_eq!(rows.len(), limit, "only full pages have a next page");
                after = Some(n.to_owned());
            }
            None => return out,
        }
    }
}

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn list_endpoints_paginate_with_cursors() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let mut ids = Vec::new();
    for i in 0..7 {
        let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": format!("page{i}"), "name": "Page"}))).await;
        ids.push(o["id"].as_str().unwrap().to_owned());
    }
    let all = all_pages(&app, &super_token, "/api/v1/orgs", "orgs", 3).await;
    assert_eq!(all.len(), 7, "{all:?}");
    assert_eq!(all, ids, "creation order, no duplicates");
    assert_eq!(all_pages(&app, &super_token, "/api/v1/orgs", "orgs", 7).await.len(), 7);

    // Filtered lists page over what the caller can see.
    let (_, sa) = call(&app, Method::POST, BASE, "/api/v1/service-accounts", su, Some(json!({"name": "pager"}))).await;
    let sa_id = sa["id"].as_str().unwrap().to_owned();
    for org in [&ids[1], &ids[4], &ids[6]] {
        let (s, _) = call(&app, Method::POST, BASE, "/api/v1/authz/tuples", su, Some(json!({"writes": [format!("org:{org}#admin@sa:{sa_id}")]}))).await;
        assert_eq!(s, StatusCode::OK);
    }
    let (_, tok) = call(&app, Method::POST, BASE, &format!("/api/v1/service-accounts/{sa_id}/tokens"), su, Some(json!({"name": "t"}))).await;
    let token = tok["token"].as_str().unwrap().to_owned();
    let seen = all_pages(&app, &token, "/api/v1/orgs", "orgs", 1).await;
    assert_eq!(seen, vec![ids[1].clone(), ids[4].clone(), ids[6].clone()]);

    // Members page by principal.
    for i in 0..5 {
        let (_, u) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": format!("member{i}")}))).await;
        let (s, b) =
            call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{}/members", ids[0]), su, Some(json!({"principal_id": u["id"], "roles": ["member"]}))).await;
        assert!(s.is_success(), "{b}");
    }
    let members = all_pages(&app, &super_token, &format!("/api/v1/orgs/{}/members", ids[0]), "members", 2).await;
    assert_eq!(members.len(), 5);
    let (s, b) = call(&app, Method::GET, BASE, "/api/v1/orgs?limit=100000", su, None).await;
    assert_eq!(s, StatusCode::OK, "limits are clamped: {b}");

    // Projects and apps page the same way.
    let mut projects = Vec::new();
    for i in 0..3 {
        let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": ids[0], "slug": format!("p{i}"), "name": "P"}))).await;
        projects.push(p["id"].as_str().unwrap().to_owned());
    }
    assert_eq!(all_pages(&app, &super_token, "/api/v1/projects", "projects", 2).await, projects);
    let mut apps = Vec::new();
    for i in 0..3 {
        let body = json!({"name": format!("a{i}"), "app_type": "web", "redirect_uris": ["https://app.example/cb"]});
        let (s, a) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{}/apps", projects[0]), su, Some(body)).await;
        assert_eq!(s, StatusCode::CREATED, "{a}");
        apps.push(a["id"].as_str().unwrap().to_owned());
    }
    assert_eq!(all_pages(&app, &super_token, "/api/v1/apps", "apps", 2).await, apps);
}

/// Edges of the API plumbing: a child org is removed with rights on its
/// parent, metrics stay hidden unless enabled, CORS answers no origin for an
/// unknown host or unreadable settings, and an export that fails mid-stream
/// ends the body with an error instead of a silently short file.
#[tokio::test]
async fn api_plumbing_edges() {
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(|c| c.metrics = false).await else { return };
    let su = Some(super_token.as_str());
    let (_, parent) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "parent", "name": "Parent"}))).await;
    let (_, child) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "child", "name": "Child", "parent_id": parent["id"]}))).await;
    let (s, _) = call(&app, Method::DELETE, BASE, &format!("/api/v1/orgs/{}", child["id"].as_str().unwrap()), su, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, Method::GET, BASE, &format!("/api/v1/orgs/{}", child["id"].as_str().unwrap()), su, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    assert_eq!(raw(&app, Method::GET, "/metrics", &[], None).await.status, StatusCode::NOT_FOUND, "metrics can be turned off");

    let preflight = |host: &'static str| {
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/v1/me")
            .header("host", host)
            .header("origin", "https://spa.example")
            .header("access-control-request-method", "GET")
            .body(Body::empty())
            .unwrap()
    };
    let r = app.clone().oneshot(preflight("unknown.example.net")).await.unwrap();
    assert!(r.headers().get("access-control-allow-origin").is_none(), "no tenant, no origin");
    sqlx::query("UPDATE tenants SET settings = '{\"cors_origins\": 5}'").execute(&state.db).await.unwrap();
    let r = app.clone().oneshot(preflight(BASE)).await.unwrap();
    assert!(r.headers().get("access-control-allow-origin").is_none(), "unreadable settings allow no origin");
    sqlx::query("UPDATE tenants SET settings = '{}'").execute(&state.db).await.unwrap();

    sqlx::query("ALTER TABLE audit_events RENAME TO audit_events_gone").execute(&state.db).await.unwrap();
    let req = Request::builder()
        .uri("/api/v1/audit/export")
        .header("host", BASE)
        .header("authorization", format!("Bearer {super_token}"))
        .body(Body::empty())
        .unwrap();
    let r = app.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK, "the stream starts before the first page is read");
    assert!(r.into_body().collect().await.is_err(), "a failed page ends the body with an error");
    sqlx::query("ALTER TABLE audit_events_gone RENAME TO audit_events").execute(&state.db).await.unwrap();
}

/// REQ-FED-002: an org whose policy enables JIT provisioning gains the
/// users who sign in through its IdP, with membership source `jit`.
#[tokio::test]
async fn federation_jit_membership() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "jit", "name": "JIT"}))).await;
    let org = o["id"].as_str().unwrap().to_owned();
    let idp = mock_idp().await;
    let (s, b) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/idps",
        su,
        Some(json!({"org_id": org, "kind": "oidc", "name": "JIT SSO", "config": {"client_id": "mock-client", "issuer": idp.issuer, "jit_users": true}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let idp_id = b["id"].as_str().unwrap().to_owned();
    let (_, listed) = call(&app, Method::GET, BASE, &format!("/api/v1/idps?org_id={org}"), su, None).await;
    let ids: Vec<&str> = listed["idps"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap()).collect();
    assert_eq!(ids, [idp_id.as_str()], "only the org's providers: {listed}");
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org, "slug": "jit", "name": "JIT"}))).await;
    let (_, a) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Portal", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})),
    )
    .await;
    let client = a["client_id"].as_str().unwrap().to_owned();
    let members = || async {
        let (_, m) = call(&app, Method::GET, BASE, &format!("/api/v1/orgs/{org}/members"), su, None).await;
        m["members"].as_array().unwrap().clone()
    };

    // Without the policy, signing in creates the user but no membership.
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    idp.sign_in(&app, &flow, &fc, &idp_id, "jit-1", "first@jit.example").await;
    assert!(members().await.is_empty(), "no JIT membership without the policy");

    let (s, b) = call(&app, Method::PATCH, BASE, &format!("/api/v1/orgs/{org}"), su, Some(json!({"policy": {"jit_provisioning": true}}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    let r = idp.sign_in(&app, &flow, &fc, &idp_id, "jit-2", "second@jit.example").await;
    assert_eq!(login_error(&r), None, "{}", String::from_utf8_lossy(&r.body));
    let m = members().await;
    assert_eq!(m.len(), 1, "{m:?}");
    assert_eq!(m[0]["source"], "jit");
    assert_eq!(m[0]["roles"], json!(["member"]));
    // The account lists the identity it was created from.
    let uid = m[0]["principal_id"].as_str().or(m[0]["id"].as_str()).unwrap().to_owned();
    let (_, ids) = call(&app, Method::GET, BASE, &format!("/api/v1/users/{uid}/identities"), su, None).await;
    assert_eq!(ids["identities"].as_array().map(Vec::len), Some(1), "{ids}");
    assert_eq!((&ids["identities"][0]["idp_name"], &ids["identities"][0]["subject"]), (&json!("JIT SSO"), &json!("jit-2")), "{ids}");
    assert!(ids["identities"][0]["linked_at"].is_string(), "{ids}");
    // A second sign-in does not add it again.
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    idp.sign_in(&app, &flow, &fc, &idp_id, "jit-2", "second@jit.example").await;
    assert_eq!(members().await.len(), 1);
    // A tenant-wide IdP adds members only when the org's policy lists it.
    let (_, b) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/idps",
        su,
        Some(json!({"kind": "oidc", "name": "Tenant SSO", "config": {"client_id": "mock-client", "issuer": idp.issuer, "jit_users": true}})),
    )
    .await;
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    let r = idp.sign_in(&app, &flow, &fc, b["id"].as_str().unwrap(), "jit-3", "third@jit.example").await;
    assert_eq!(login_error(&r).as_deref(), Some("access_denied"), "not a member of the org");
    assert_eq!(members().await.len(), 1, "not listed in sso_idps");
    // Listing another provider is not enough; listing this one is.
    let tenant_idp = b["id"].as_str().unwrap().to_owned();
    for (listed, want) in [(idp_id.clone(), 1), (tenant_idp.clone(), 2)] {
        let policy = json!({"policy": {"jit_provisioning": true, "sso_idps": [listed]}});
        let (s, b) = call(&app, Method::PATCH, BASE, &format!("/api/v1/orgs/{org}"), su, Some(policy)).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        let (flow, fc) = authorize_flow(&app, &client, &org).await;
        idp.sign_in(&app, &flow, &fc, &tenant_idp, "jit-3", "third@jit.example").await;
        assert_eq!(members().await.len(), want, "sso_idps = [{listed}]");
    }
}

/// With Redis, replicas share one rate-limit budget per client.
/// Runs when OAUTHZ_TEST_REDIS_URL is set (CI starts a Redis service).
#[tokio::test]
async fn rate_limits_are_shared_through_redis() {
    let Some(redis) = std::env::var("OAUTHZ_TEST_REDIS_URL").ok() else {
        eprintln!("OAUTHZ_TEST_REDIS_URL not set; skipping");
        return;
    };
    let tweak = |c: &mut oauthz_server::Config| {
        c.rate_limit_per_minute = 6;
        c.redis_url = Some(redis.clone());
    };
    let Some(a) = setup_with(tweak).await else { return };
    let b = setup_with(tweak).await.unwrap();
    assert!(a.state.limiter.has_redis());
    // A fresh client address per run, so reruns within a minute do not collide.
    let ip = format!("198.18.{}.{}", rand::random::<u8>(), rand::random::<u8>());
    let mut limited = None;
    for i in 0..20 {
        let app = if i % 2 == 0 { &a.app } else { &b.app };
        let r = raw(app, Method::GET, "/api/v1/context", &[("x-forwarded-for", ip.clone())], None).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some(i);
            break;
        }
    }
    assert_eq!(limited, Some(6), "the budget is shared across both instances");
}

/// Attacks that must fail: open redirects, flow hijacking, forged tokens,
/// codes redeemed by another client, injection through query parameters.
#[tokio::test]
async fn attacks_are_refused() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["login"]["mfa"] = json!("off");
    call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await;
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "atk", "name": "Atk"}))).await;
    let org = o["id"].as_str().unwrap().to_owned();
    let (_, u) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "victim", "password": "victim's long password"}))).await;
    call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{org}/members"), su, Some(json!({"principal_id": u["id"]}))).await;

    // --- Open redirects through return_to --------------------------------
    let session = browser_sign_in(&app, BASE, "victim", "victim's long password").await;
    for evil in ["https://evil.example/", "//evil.example/", "/\\evil.example", "/%0d%0aLocation:%20https://evil.example", "https:evil.example"] {
        let r = hraw(&app, Method::GET, BASE, &format!("/login/start?return_to={}", urlencoding(evil)), &[("cookie", session.clone())], None).await;
        let to = r.headers.get("location").map(|l| l.to_str().unwrap().to_owned()).unwrap_or_default();
        assert!(to.starts_with('/') && !to.starts_with("//") && !to.contains('\\'), "{evil:?} redirected to {to:?}");
        let resolved = url::Url::parse(&format!("https://{BASE}")).unwrap().join(&to).unwrap();
        assert_eq!(resolved.host_str(), Some(BASE), "{evil:?} redirected to {to:?}");
    }

    // --- Flow hijacking: a flow id without its binding cookie is useless ---
    let (flow, cookie) = local_flow(&app, &[]).await;
    let (_, other_cookie) = local_flow(&app, &[]).await;
    let body = json!({"username": "victim", "password": "victim's long password"});
    let stolen = step(&app, &flow, "", "password", body.clone()).await;
    assert!(stolen.status.is_client_error(), "no cookie: {}", stolen.status);
    let swapped = step(&app, &flow, &other_cookie, "password", body.clone()).await;
    assert!(swapped.status.is_client_error(), "another flow's cookie: {}", swapped.status);
    let forged = step(&app, &flow, &format!("{}=forged", cookie.split('=').next().unwrap()), "password", body.clone()).await;
    assert!(forged.status.is_client_error(), "a guessed binding: {}", forged.status);
    assert!(step(&app, &flow, &cookie, "password", body).await.status.is_success(), "the rightful browser still can");

    // --- Codes are bound to their client ----------------------------------
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org, "slug": "atk", "name": "Atk"}))).await;
    let pid = p["id"].as_str().unwrap().to_owned();
    let mut apps = Vec::new();
    for name in ["a", "b"] {
        let (_, a) = call(
            &app,
            Method::POST,
            BASE,
            &format!("/api/v1/projects/{pid}/apps"),
            su,
            Some(json!({"name": name, "app_type": "web", "redirect_uris": ["https://app.example/cb"]})),
        )
        .await;
        apps.push((a["client_id"].as_str().unwrap().to_owned(), a["client_secret"].as_str().unwrap().to_owned()));
    }
    let (res, _) = sign_in(&app, &apps[0].0, &org, "victim", "victim's long password").await;
    let code = code_from(&res);
    let pairs = [("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)];
    let r = token_req(&app, basic(&apps[1].0, &apps[1].1), &pairs).await;
    assert_eq!(r.json()["error"], "invalid_grant", "client b redeemed client a's code: {}", r.json());
    let r = token_req(&app, basic(&apps[0].0, "oaz_cs_wrong"), &pairs).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "a wrong client secret");
    let r = token_req(&app, basic(&apps[0].0, &apps[0].1), &pairs).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let access = r.json()["access_token"].as_str().unwrap().to_owned();

    // --- Forged tokens ----------------------------------------------------
    let parts: Vec<&str> = access.split('.').collect();
    let mut claims = jwt_claims(&access);
    claims["sub"] = json!(format!("{}", super_token.len()));
    let b64 = |v: &Value| data_encoding::BASE64URL_NOPAD.encode(v.to_string().as_bytes());
    let tampered = format!("{}.{}.{}", parts[0], b64(&claims), parts[2]);
    let unsigned = format!("{}.{}.", b64(&json!({"alg": "none", "typ": "JWT"})), parts[1]);
    let hs256 = format!("{}.{}.{}", b64(&json!({"alg": "HS256", "typ": "JWT", "kid": "x"})), parts[1], parts[2]);
    for (what, token) in [("tampered payload", &tampered), ("alg none", &unsigned), ("alg confusion", &hs256)] {
        let intro = raw(
            &app,
            Method::POST,
            "/oauth/introspect",
            &[("content-type", FORM.into()), basic(&apps[0].0, &apps[0].1)],
            Some(enc(&[("token", token.as_str())])),
        )
        .await;
        assert_eq!(intro.json()["active"], false, "{what}: {}", intro.json());
        let me = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {token}"))], None).await;
        assert_eq!(me.status, StatusCode::UNAUTHORIZED, "{what}");
    }
    let me = raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("Bearer {access}"))], None).await;
    assert_eq!(me.status, StatusCode::OK, "the genuine token works");

    // --- Injection through query parameters -------------------------------
    let (s, b) = call(&app, Method::GET, BASE, "/api/v1/users?q=%27%20OR%201%3D1%20--", su, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["total"], 0, "{b}");
    let (s, b) = call(&app, Method::GET, BASE, "/api/v1/orgs?after=zzz%27%20OR%20%271%27%3D%271", su, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b["orgs"].as_array().unwrap().is_empty(), "{b}");
    let (s, _) = call(&app, Method::GET, BASE, "/api/v1/users/zid:test1:user:%27%3B%20DROP%20TABLE%20users%3B--", su, None).await;
    assert!(s.is_client_error());
    assert_eq!(call(&app, Method::GET, BASE, "/api/v1/users?limit=1", su, None).await.0, StatusCode::OK, "users table intact");
}

// ---------------------------------------------------------------------------
// private_key_jwt, DPoP, PAR, device flow, token exchange, front-channel logout
// ---------------------------------------------------------------------------

fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// A `private_key_jwt` client assertion.
fn assertion(key: &PqSigningKey, client_id: &str, aud: &str) -> String {
    let now = unix_now();
    oauthz_oidc::proof::sign_with_header(
        key,
        &json!({"alg": key.alg.as_str(), "kid": key.kid, "typ": "JWT"}),
        &json!({"iss": client_id, "sub": client_id, "aud": aud, "jti": format!("{}", rand::random::<u64>()), "iat": now, "exp": now + 60}),
    )
    .unwrap()
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn dpop(key: &PqSigningKey, method: &str, path: &str, at: Option<&str>) -> String {
    oauthz_oidc::proof::dpop_proof(key, method, &format!("https://{BASE}{path}"), at, unix_now()).unwrap()
}

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

async fn form_post(app: &axum::Router, path: &str, headers: &[(&str, String)], pairs: &[(&str, &str)]) -> Raw {
    let mut h = vec![("content-type", FORM.to_owned())];
    h.extend(headers.iter().cloned());
    raw(app, Method::POST, path, &h, Some(enc(pairs))).await
}

#[tokio::test]
async fn advanced_oauth_protocols() {
    use oauthz_oidc::{Alg, SigningKey};
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let token_url = format!("https://{BASE}/oauth/token");

    let (_, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "acme", "name": "Acme"}))).await;
    let org_id = org["id"].as_str().unwrap().to_owned();
    let (_, proj) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org_id, "slug": "p", "name": "P"}))).await;
    let pid = proj["id"].as_str().unwrap().to_owned();
    let (_, alice) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/users",
        su,
        Some(json!({"username": "alice", "email": "alice@acme.test", "password": "correct horse battery"})),
    )
    .await;
    let alice_id = alice["id"].as_str().unwrap().to_owned();
    let (s, _) = call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{org_id}/members"), su, Some(json!({"principal_id": alice_id}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let client_key = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
    let new_app = |body: Value| {
        let (app, tok, pid) = (app.clone(), super_token.clone(), pid.clone());
        async move { call(&app, Method::POST, BASE, &format!("/api/v1/projects/{pid}/apps"), Some(&tok), Some(body)).await }
    };
    // Registration rules: private_key_jwt needs keys, which must be public.
    let (s, b) =
        new_app(json!({"name": "x", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "private_key_jwt"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let mut private = client_key.public_jwk().clone();
    private["priv"] = json!("secret");
    let (s, _) = new_app(json!({"name": "x", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "private_key_jwt", "jwks": {"keys": [private]}})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = new_app(json!({"name": "x", "app_type": "spa", "redirect_uris": ["https://app.example/cb"], "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "token exchange is for confidential clients");

    let (s, pkj) = new_app(json!({
        "name": "Key client", "app_type": "web", "redirect_uris": ["https://app.example/cb"],
        "grant_types": ["authorization_code", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
        "token_endpoint_auth_method": "private_key_jwt", "jwks": {"keys": [client_key.public_jwk()]},
        "frontchannel_logout_uri": "https://app.example/fc",
    }))
    .await;
    assert_eq!(s, StatusCode::CREATED, "{pkj}");
    let pkj_id = pkj["client_id"].as_str().unwrap().to_owned();
    let pkj_secret = pkj["client_secret"].as_str().unwrap().to_owned();
    let (s, tv) = new_app(json!({"name": "TV", "app_type": "native", "grant_types": [DEVICE_GRANT, "refresh_token"], "require_dpop": true})).await;
    assert_eq!(s, StatusCode::CREATED, "{tv}");
    let tv_id = tv["client_id"].as_str().unwrap().to_owned();
    let (s, other) =
        new_app(json!({"name": "Other", "app_type": "service", "grant_types": ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"]}))
            .await;
    assert_eq!(s, StatusCode::CREATED, "{other}");
    let (other_id, other_secret) = (other["client_id"].as_str().unwrap().to_owned(), other["client_secret"].as_str().unwrap().to_owned());

    // Discovery advertises it all.
    let (_, d) = get(&app, BASE, "/.well-known/openid-configuration").await;
    assert!(d["token_endpoint_auth_methods_supported"].as_array().unwrap().contains(&json!("private_key_jwt")));
    assert_eq!(d["pushed_authorization_request_endpoint"], format!("https://{BASE}/oauth/par"));
    assert_eq!(d["device_authorization_endpoint"], format!("https://{BASE}/oauth/device_authorization"));
    assert!(d["grant_types_supported"].as_array().unwrap().contains(&json!(DEVICE_GRANT)));
    assert_eq!(d["frontchannel_logout_supported"], true);
    // Clients sign with ML-DSA only.
    let ml_dsa = json!(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
    for k in [
        "dpop_signing_alg_values_supported",
        "token_endpoint_auth_signing_alg_values_supported",
        "revocation_endpoint_auth_signing_alg_values_supported",
        "introspection_endpoint_auth_signing_alg_values_supported",
    ] {
        assert_eq!(d[k], ml_dsa, "{k}");
    }

    // --- private_key_jwt -------------------------------------------------
    let a = assertion(&client_key, &pkj_id, &token_url);
    let cc = |a: String, extra: Vec<(&'static str, String)>| {
        let app = app.clone();
        async move {
            form_post(
                &app,
                "/oauth/token",
                &extra,
                &[("grant_type", "client_credentials"), ("client_assertion_type", ASSERTION_TYPE), ("client_assertion", &a)],
            )
            .await
        }
    };
    let r = cc(a.clone(), vec![]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["token_type"], "Bearer");
    let r = cc(a, vec![]).await;
    assert_eq!(r.json()["error"], "invalid_client", "an assertion is single-use");
    let r = cc(assertion(&client_key, &pkj_id, "https://elsewhere.example/token"), vec![]).await;
    assert_eq!(r.json()["error"], "invalid_client", "wrong audience");
    let stranger = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
    let r = cc(assertion(&stranger, &pkj_id, &token_url), vec![]).await;
    assert_eq!(r.json()["error"], "invalid_client", "unregistered key");
    // A classical signature is refused, even with the client's id and audience.
    let classical = |alg: Alg, header: Value, claims: Value| {
        let key = SigningKey::generate(alg).unwrap();
        let header = if header.get("jwk").is_some() { json!({"typ": "dpop+jwt", "alg": alg.as_str(), "jwk": key.public_jwk()}) } else { header };
        let input = format!("{}.{}", b64(&serde_json::to_vec(&header).unwrap()), b64(&serde_json::to_vec(&claims).unwrap()));
        format!("{input}.{}", b64(&key.sign(input.as_bytes()).unwrap()))
    };
    for alg in Alg::ALL {
        let now = unix_now();
        let claims = json!({"iss": pkj_id, "sub": pkj_id, "aud": token_url, "jti": format!("c{}", alg.as_str()), "iat": now, "exp": now + 60});
        let r = cc(classical(alg, json!({"alg": alg.as_str(), "kid": "k"}), claims), vec![]).await;
        assert_eq!(r.json()["error"], "invalid_client", "{alg:?} assertion");
        let proof = classical(alg, json!({"jwk": true}), json!({"jti": format!("d{}", alg.as_str()), "htm": "POST", "htu": token_url, "iat": now}));
        let r = cc(assertion(&client_key, &pkj_id, &token_url), vec![("dpop", proof)]).await;
        assert_eq!(r.json()["error"], "invalid_dpop_proof", "{alg:?} DPoP proof");
    }
    let r = cc(assertion(&client_key, "not-a-client-id", &token_url), vec![]).await;
    assert_eq!(r.json()["error"], "invalid_client", "a subject that is no client id");
    let r = token_req(&app, basic(&pkj_id, &pkj_secret), &[("grant_type", "client_credentials")]).await;
    assert_eq!(r.json()["error"], "invalid_client", "the registered method is enforced");
    let r = cc(assertion(&client_key, &pkj_id, &token_url), vec![basic(&pkj_id, &pkj_secret)]).await;
    assert_eq!(r.json()["error"], "invalid_request", "only one authentication method");

    // --- DPoP on the token endpoint ---------------------------------------
    let dkey = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
    let jkt = oauthz_oidc::pq::thumbprint(dkey.public_jwk());
    let r = cc(assertion(&client_key, &pkj_id, &token_url), vec![("dpop", dpop(&dkey, "POST", "/oauth/token", None))]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["token_type"], "DPoP");
    let bound = r.json()["access_token"].as_str().unwrap().to_owned();
    assert_eq!(jwt_claims(&bound)["cnf"]["jkt"], jkt.as_str());
    let i = form_post(&app, "/oauth/introspect", &[basic(&other_id, &other_secret)], &[("token", &bound)]).await;
    assert_eq!(i.json()["active"], true);
    assert_eq!(i.json()["token_type"], "DPoP");
    let r = cc(assertion(&client_key, &pkj_id, &token_url), vec![("dpop", dpop(&dkey, "POST", "/oauth/userinfo", None))]).await;
    assert_eq!(r.json()["error"], "invalid_dpop_proof", "htu must be the token endpoint");
    let two = vec![("dpop", dpop(&dkey, "POST", "/oauth/token", None)), ("dpop", dpop(&dkey, "POST", "/oauth/token", None))];
    let r = cc(assertion(&client_key, &pkj_id, &token_url), two).await;
    assert_eq!(r.json()["error"], "invalid_dpop_proof", "one proof per request");
    assert!(r.json()["error_description"].as_str().unwrap().contains("more than one"));
    // A proof whose jti cannot be recorded is refused, never accepted unchecked.
    sqlx::query("ALTER TABLE used_jtis RENAME TO used_jtis_gone").execute(&state.db).await.unwrap();
    let r = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into()), basic(&other_id, &other_secret), ("dpop", dpop(&dkey, "POST", "/oauth/token", None))],
        Some(enc(&[("grant_type", "client_credentials")])),
    )
    .await;
    sqlx::query("ALTER TABLE used_jtis_gone RENAME TO used_jtis").execute(&state.db).await.unwrap();
    assert_eq!(r.json()["error"], "invalid_dpop_proof");
    assert_eq!(r.json()["error_description"], "DPoP proof could not be checked");

    // Authorization code with DPoP: bound access token for userinfo.
    let (res, session) = sign_in(&app, &pkj_id, &org_id, "alice", "correct horse battery").await;
    let session = session.expect("session");
    let code = code_from(&res);
    let r = form_post(
        &app,
        "/oauth/token",
        &[("dpop", dpop(&dkey, "POST", "/oauth/token", None))],
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "https://app.example/cb"),
            ("code_verifier", VERIFIER),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", &assertion(&client_key, &pkj_id, &token_url)),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let at = r.json()["access_token"].as_str().unwrap().to_owned();
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    let userinfo = |scheme: &'static str, proof: Option<String>| {
        let (app, at) = (app.clone(), at.clone());
        async move {
            let mut h = vec![("authorization", format!("{scheme} {at}"))];
            if let Some(p) = proof {
                h.push(("dpop", p));
            }
            raw(&app, Method::GET, "/oauth/userinfo", &h, None).await
        }
    };
    let r = userinfo("Bearer", None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "a bound token is not a bearer token");
    // The challenge offers only the algorithms a proof is accepted with.
    let challenge = r.headers["www-authenticate"].to_str().unwrap();
    assert!(challenge.ends_with(r#"DPoP algs="ML-DSA-44 ML-DSA-65 ML-DSA-87""#), "{challenge}");
    assert_eq!(userinfo("DPoP", None).await.status, StatusCode::UNAUTHORIZED, "a proof is required");
    assert_eq!(userinfo("DPoP", Some(dpop(&dkey, "GET", "/oauth/userinfo", None))).await.status, StatusCode::UNAUTHORIZED, "ath is required");
    assert_eq!(userinfo("DPoP", Some(dpop(&stranger, "GET", "/oauth/userinfo", Some(&at)))).await.status, StatusCode::UNAUTHORIZED, "another key");
    let proof = dpop(&dkey, "GET", "/oauth/userinfo", Some(&at));
    let r = userinfo("DPoP", Some(proof.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["sub"], alice_id.as_str());
    assert_eq!(userinfo("DPoP", Some(proof)).await.status, StatusCode::UNAUTHORIZED, "a proof is single-use");

    // Confidential clients' refresh tokens are not key-bound; without a
    // proof the new access token is a plain bearer token.
    let r = form_post(
        &app,
        "/oauth/token",
        &[],
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &rt),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", &assertion(&client_key, &pkj_id, &token_url)),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["token_type"], "Bearer");
    let plain = r.json()["access_token"].as_str().unwrap().to_owned();
    let r = raw(
        &app,
        Method::GET,
        "/oauth/userinfo",
        &[("authorization", format!("DPoP {plain}")), ("dpop", dpop(&dkey, "GET", "/oauth/userinfo", Some(&plain)))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "an unbound token must use the Bearer scheme");

    // --- Token exchange -----------------------------------------------------
    let exchange = |client: (&'static str, String), extra: Vec<(&'static str, String)>| {
        let (app, plain) = (app.clone(), plain.clone());
        async move {
            let mut pairs: Vec<(&str, String)> = vec![
                ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange".into()),
                ("subject_token", plain),
                ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token".into()),
            ];
            pairs.extend(extra);
            let p: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            form_post(&app, "/oauth/token", &[client], &p).await
        }
    };
    let pkj_auth = || ("x-unused", String::new());
    let with_assertion = |mut v: Vec<(&'static str, String)>| {
        v.push(("client_assertion_type", ASSERTION_TYPE.into()));
        v.push(("client_assertion", assertion(&client_key, &pkj_id, &token_url)));
        v
    };
    let r = exchange(pkj_auth(), with_assertion(vec![("scope", "profile".into()), ("audience", tv_id.clone())])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let x = r.json();
    assert_eq!(x["issued_token_type"], "urn:ietf:params:oauth:token-type:access_token");
    assert!(x.get("refresh_token").is_none() && x.get("id_token").is_none());
    let (orig, exch) = (jwt_claims(&plain), jwt_claims(x["access_token"].as_str().unwrap()));
    assert_eq!(exch["aud"], tv_id.as_str());
    assert_eq!(exch["scope"], "profile");
    assert_eq!(exch["sub"], orig["sub"]);
    assert_eq!(exch["sid"], orig["sid"]);
    assert!(exch["exp"].as_i64() <= orig["exp"].as_i64());
    let r = exchange(pkj_auth(), with_assertion(vec![("scope", "phone".into())])).await;
    assert_eq!(r.json()["error"], "invalid_scope", "no widening");
    let r = exchange(pkj_auth(), with_assertion(vec![("actor_token", "x".into())])).await;
    assert_eq!(r.json()["error"], "invalid_request");
    let r = exchange(pkj_auth(), with_assertion(vec![("audience", "https://api.example".into())])).await;
    assert_eq!(r.json()["error"], "invalid_target");
    let r = exchange(basic(&other_id, &other_secret), vec![]).await;
    assert_eq!(r.json()["error"], "invalid_grant", "another client's token");
    let bound_pairs = with_assertion(vec![
        ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange".into()),
        ("subject_token", at.clone()),
        ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token".into()),
    ]);
    let p: Vec<(&str, &str)> = bound_pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = form_post(&app, "/oauth/token", &[], &p).await;
    assert_eq!(r.json()["error"], "invalid_grant", "DPoP-bound tokens are not exchanged");

    // Delegation (RFC 8693 §1.1): the client's own token as actor_token.
    let r = cc(assertion(&client_key, &pkj_id, &token_url), vec![]).await;
    let actor_at = r.json()["access_token"].as_str().unwrap().to_owned();
    const AT_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
    let r = exchange(pkj_auth(), with_assertion(vec![("actor_token", actor_at.clone()), ("actor_token_type", AT_TYPE.into())])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let delegated = r.json()["access_token"].as_str().unwrap().to_owned();
    let d = jwt_claims(&delegated);
    assert_eq!(d["sub"], orig["sub"], "the subject stays the user");
    assert_eq!(d["act"]["sub"], pkj_id.as_str(), "the actor is named");
    assert_eq!(d["act"]["client_id"], pkj_id.as_str());
    assert!(d["exp"].as_i64() <= jwt_claims(&actor_at)["exp"].as_i64(), "never outlives the actor token");
    // The delegated token cannot itself be an actor, and the actor must
    // hold a token issued to or for this client.
    let r = exchange(pkj_auth(), with_assertion(vec![("actor_token", delegated.clone()), ("actor_token_type", AT_TYPE.into())])).await;
    assert_eq!(r.json()["error"], "invalid_grant", "nested actors are refused");
    let r = token_req(&app, basic(&other_id, &other_secret), &[("grant_type", "client_credentials")]).await;
    let other_at = r.json()["access_token"].as_str().unwrap().to_owned();
    let r = exchange(pkj_auth(), with_assertion(vec![("actor_token", other_at), ("actor_token_type", AT_TYPE.into())])).await;
    assert_eq!(r.json()["error"], "invalid_grant", "another client's actor token");
    let r =
        exchange(pkj_auth(), with_assertion(vec![("actor_token", actor_at.clone()), ("actor_token_type", "urn:ietf:params:oauth:token-type:id_token".into())]))
            .await;
    assert_eq!(r.json()["error"], "invalid_request");
    let r = exchange(pkj_auth(), with_assertion(vec![("actor_token", plain.clone()), ("actor_token_type", AT_TYPE.into())])).await;
    assert_eq!(r.json()["error"], "invalid_grant", "the actor and the subject must differ");

    // Resource indicators (RFC 8707).
    let (s, b) =
        new_app(json!({"name": "API", "app_type": "service", "grant_types": ["client_credentials"], "resource_uri": "https://api.example/v1#x"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no fragment: {b}");
    let (s, api) =
        new_app(json!({"name": "API", "app_type": "service", "grant_types": ["client_credentials"], "resource_uri": "https://api.example/v1"})).await;
    assert_eq!(s, StatusCode::CREATED, "{api}");
    assert_eq!(api["resource_uri"], "https://api.example/v1");
    let (s, b) =
        new_app(json!({"name": "API 2", "app_type": "service", "grant_types": ["client_credentials"], "resource_uri": "https://api.example/v1"})).await;
    assert_eq!(s, StatusCode::CONFLICT, "resource indicators are unique: {b}");
    let r = token_req(&app, basic(&other_id, &other_secret), &[("grant_type", "client_credentials"), ("resource", "https://api.example/v1")]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(jwt_claims(r.json()["access_token"].as_str().unwrap())["aud"], "https://api.example/v1");
    let r = token_req(&app, basic(&other_id, &other_secret), &[("grant_type", "client_credentials"), ("resource", "https://unknown.example/")]).await;
    assert_eq!(r.json()["error"], "invalid_target");
    let r = exchange(pkj_auth(), with_assertion(vec![("resource", "https://api.example/v1".into())])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(jwt_claims(r.json()["access_token"].as_str().unwrap())["aud"], "https://api.example/v1");
    let r = exchange(pkj_auth(), with_assertion(vec![("resource", "https://api.example/v1".into()), ("audience", tv_id.clone())])).await;
    assert_eq!(r.json()["error"], "invalid_target", "audience or resource, not both");

    // --- PAR ---------------------------------------------------------------
    let par = |pairs: Vec<(&'static str, String)>| {
        let app = app.clone();
        let mut all = with_assertion(pairs);
        all.push(("client_id", pkj_id.clone()));
        async move {
            let p: Vec<(&str, &str)> = all.iter().map(|(k, v)| (*k, v.as_str())).collect();
            form_post(&app, "/oauth/par", &[], &p).await
        }
    };
    let params = |redirect: &str| {
        vec![
            ("response_type", "code".to_owned()),
            ("redirect_uri", redirect.to_owned()),
            ("scope", "openid profile".into()),
            ("state", "xyz".into()),
            ("code_challenge", CHALLENGE.into()),
            ("code_challenge_method", "S256".into()),
            ("org_id", org_id.clone()),
        ]
    };
    let r = par(params("https://evil.example/cb")).await;
    assert_eq!(r.json()["error"], "invalid_request");
    let r = par(params("https://app.example/cb")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["expires_in"], 60);
    let uri = r.json()["request_uri"].as_str().unwrap().to_owned();
    assert!(uri.starts_with("urn:ietf:params:oauth:request_uri:"));
    let authz = |client: &str| format!("/oauth/authorize?client_id={client}&request_uri={}", urlencoding(&uri));
    let r = raw(&app, Method::GET, &authz(&other_id), &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "bound to the pushing client");
    let r = raw(&app, Method::GET, &authz(&pkj_id), &[("cookie", session.clone())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let to = r.location();
    assert_eq!(to.host_str(), Some("app.example"), "SSO completes with the pushed parameters");
    assert_eq!(query(&to, "state").as_deref(), Some("xyz"));
    assert!(query(&to, "code").is_some());
    let r = raw(&app, Method::GET, &authz(&pkj_id), &[("cookie", session.clone())], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "a request_uri is single-use");

    // dpop_jkt (RFC 9449 §10): a proof on the pushed request binds the code.
    let code_key = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
    let jkt = oauthz_oidc::keys::thumbprint(code_key.public_jwk());
    let par_with = |pairs: Vec<(&'static str, String)>, key: Option<&PqSigningKey>| {
        let app = app.clone();
        let mut all = with_assertion(pairs);
        all.push(("client_id", pkj_id.clone()));
        let h: Vec<(&'static str, String)> = key.map(|k| vec![("dpop", dpop(k, "POST", "/oauth/par", None))]).unwrap_or_default();
        async move {
            let p: Vec<(&str, &str)> = all.iter().map(|(k, v)| (*k, v.as_str())).collect();
            form_post(&app, "/oauth/par", &h, &p).await
        }
    };
    let mut mismatched = params("https://app.example/cb");
    mismatched.push(("dpop_jkt", oauthz_oidc::keys::thumbprint(client_key.public_jwk())));
    assert_eq!(par_with(mismatched, Some(&code_key)).await.json()["error"], "invalid_dpop_proof", "dpop_jkt must match the proof");
    let r = par_with(params("https://app.example/cb"), Some(&code_key)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let uri = r.json()["request_uri"].as_str().unwrap().to_owned();
    let r =
        raw(&app, Method::GET, &format!("/oauth/authorize?client_id={pkj_id}&request_uri={}", urlencoding(&uri)), &[("cookie", session.clone())], None).await;
    let code = query(&r.location(), "code").expect("code");
    let redeem = |key: Option<&PqSigningKey>| {
        let app = app.clone();
        let pairs = with_assertion(vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.clone()),
            ("redirect_uri", "https://app.example/cb".into()),
            ("code_verifier", VERIFIER.into()),
        ]);
        let h: Vec<(&'static str, String)> = key.map(|k| vec![("dpop", dpop(k, "POST", "/oauth/token", None))]).unwrap_or_default();
        async move {
            let p: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
            form_post(&app, "/oauth/token", &h, &p).await
        }
    };
    assert_eq!(redeem(None).await.json()["error"], "invalid_dpop_proof", "the code needs a proof of its key");
    assert_eq!(redeem(Some(&client_key)).await.json()["error"], "invalid_dpop_proof", "another key");
    let r = redeem(Some(&code_key)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["token_type"], "DPoP");
    assert_eq!(jwt_claims(r.json()["access_token"].as_str().unwrap())["cnf"]["jkt"], jkt.as_str());
    // A malformed dpop_jkt is refused at the authorization endpoint.
    let r = raw(&app, Method::GET, &authorize_url(&pkj_id, &org_id, "&dpop_jkt=short"), &[], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("invalid_request"));

    // require_par: plain authorization requests are refused.
    let (s, b) = call(&app, Method::PATCH, BASE, &format!("/api/v1/apps/{pkj_id}"), su, Some(json!({"require_par": true}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["require_par"], true);
    let r = raw(&app, Method::GET, &authorize_url(&pkj_id, &org_id, ""), &[("cookie", session.clone())], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("invalid_request"));
    let r = par(params("https://app.example/cb")).await;
    let uri = r.json()["request_uri"].as_str().unwrap().to_owned();
    let r =
        raw(&app, Method::GET, &format!("/oauth/authorize?client_id={pkj_id}&request_uri={}", urlencoding(&uri)), &[("cookie", session.clone())], None).await;
    assert!(query(&r.location(), "code").is_some(), "pushed requests still work");
    let (s, _) = call(&app, Method::PATCH, BASE, &format!("/api/v1/apps/{pkj_id}"), su, Some(json!({"require_par": false}))).await;
    assert_eq!(s, StatusCode::OK);

    // --- Device authorization grant ----------------------------------------
    let start = || {
        let (app, tv_id) = (app.clone(), tv_id.clone());
        async move { form_post(&app, "/oauth/device_authorization", &[], &[("client_id", &tv_id), ("scope", "openid profile offline_access")]).await }
    };
    let r = start().await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let dv = r.json();
    let device_code = dv["device_code"].as_str().unwrap().to_owned();
    let user_code = dv["user_code"].as_str().unwrap().to_owned();
    assert_eq!(user_code.len(), 9);
    assert_eq!(dv["verification_uri"], format!("https://{BASE}/ui/device"));
    let poll = |key: Option<&PqSigningKey>| {
        let (app, tv_id, device_code) = (app.clone(), tv_id.clone(), device_code.clone());
        let h: Vec<(&'static str, String)> = key.map(|k| vec![("dpop", dpop(k, "POST", "/oauth/token", None))]).unwrap_or_default();
        async move { form_post(&app, "/oauth/token", &h, &[("grant_type", DEVICE_GRANT), ("device_code", &device_code), ("client_id", &tv_id)]).await }
    };
    let tv_key = PqSigningKey::generate(PqAlg::MlDsa44).unwrap();
    assert_eq!(poll(None).await.json()["error"], "invalid_dpop_proof", "this client requires DPoP");
    assert_eq!(poll(Some(&tv_key)).await.json()["error"], "authorization_pending");
    assert_eq!(poll(Some(&tv_key)).await.json()["error"], "slow_down");

    let lookup = ui_call(&app, BASE, Method::POST, "/oauth/device/lookup", &session, Some(json!({"user_code": user_code.to_lowercase()}))).await;
    assert_eq!(lookup.status, StatusCode::OK, "{}", String::from_utf8_lossy(&lookup.body));
    assert_eq!(lookup.json()["client_name"], "TV");
    let r =
        hraw(&app, Method::POST, BASE, "/oauth/device/decide", &[("cookie", session.clone())], Some(json!({"user_code": user_code, "approve": true}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "CSRF header required");
    let r = ui_call(&app, BASE, Method::POST, "/oauth/device/lookup", &session, Some(json!({"user_code": "BCDF-GHJK"}))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = ui_call(&app, BASE, Method::POST, "/oauth/device/decide", &session, Some(json!({"user_code": user_code, "approve": true}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    let r = ui_call(&app, BASE, Method::POST, "/oauth/device/decide", &session, Some(json!({"user_code": user_code, "approve": false}))).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "decided once");
    // Skip the polling interval.
    sqlx::query("UPDATE device_codes SET last_polled_at = NULL").execute(&state.db).await.unwrap();
    let r = poll(Some(&tv_key)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let tokens = r.json();
    assert_eq!(tokens["token_type"], "DPoP");
    assert_eq!(jwt_claims(tokens["access_token"].as_str().unwrap())["sub"], alice_id.as_str());
    assert!(tokens["id_token"].is_string());
    assert_eq!(poll(Some(&tv_key)).await.json()["error"], "invalid_grant", "the device code is spent");
    // A public client's refresh token is bound to its key.
    let tv_rt = tokens["refresh_token"].as_str().unwrap().to_owned();
    let refresh = |key: &PqSigningKey| {
        let (app, tv_id, rt) = (app.clone(), tv_id.clone(), tv_rt.clone());
        let proof = dpop(key, "POST", "/oauth/token", None);
        async move { form_post(&app, "/oauth/token", &[("dpop", proof)], &[("grant_type", "refresh_token"), ("refresh_token", &rt), ("client_id", &tv_id)]).await }
    };
    assert_eq!(refresh(&stranger).await.json()["error"], "invalid_dpop_proof");
    let r = refresh(&tv_key).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));

    // Denied requests.
    let dv2 = start().await.json();
    let r = ui_call(&app, BASE, Method::POST, "/oauth/device/decide", &session, Some(json!({"user_code": dv2["user_code"], "approve": false}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = form_post(
        &app,
        "/oauth/token",
        &[("dpop", dpop(&tv_key, "POST", "/oauth/token", None))],
        &[("grant_type", DEVICE_GRANT), ("device_code", dv2["device_code"].as_str().unwrap()), ("client_id", &tv_id)],
    )
    .await;
    assert_eq!(r.json()["error"], "access_denied");
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // --- DPoP on the management API ------------------------------------------
    let (s, b) = call(&app, Method::PATCH, BASE, &format!("/api/v1/apps/{pkj_id}"), su, Some(json!({"allowed_scopes": ["openid", "oauthz:api"]}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let path = format!(
        "/oauth/authorize?response_type=code&client_id={pkj_id}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20oauthz%3Aapi\
         &state=xyz&code_challenge={CHALLENGE}&code_challenge_method=S256&org_id={org_id}"
    );
    let r = raw(&app, Method::GET, &path, &[("cookie", session.clone())], None).await;
    let flow = query(&r.location(), "flow").expect("consent flow");
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = step(&app, &flow, &fc, "consent", json!({"approve": true})).await;
    let code = code_from(&r);
    let r = form_post(
        &app,
        "/oauth/token",
        &[("dpop", dpop(&dkey, "POST", "/oauth/token", None))],
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "https://app.example/cb"),
            ("code_verifier", VERIFIER),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", &assertion(&client_key, &pkj_id, &token_url)),
        ],
    )
    .await;
    let api_at = r.json()["access_token"].as_str().unwrap().to_owned();
    let r = raw(&app, Method::GET, "/api/v1/me", &[("authorization", format!("Bearer {api_at}"))], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r =
        raw(&app, Method::GET, "/api/v1/me", &[("authorization", format!("DPoP {api_at}")), ("dpop", dpop(&dkey, "GET", "/api/v1/orgs", Some(&api_at)))], None)
            .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "htu is the full request URL");
    let r =
        raw(&app, Method::GET, "/api/v1/me", &[("authorization", format!("DPoP {api_at}")), ("dpop", dpop(&dkey, "GET", "/api/v1/me", Some(&api_at)))], None)
            .await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let r = raw(&app, Method::GET, "/api/v1/me", &[("authorization", format!("DPoP {super_token}"))], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "PATs are not DPoP tokens");

    // --- Front-channel logout ------------------------------------------------
    let r = raw(&app, Method::GET, "/oauth/logout", &[("cookie", session.clone())], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let html = String::from_utf8_lossy(&r.body).to_string();
    let sid = jwt_claims(&plain)["sid"].as_str().unwrap().to_owned();
    assert!(html.contains("<iframe src=\"https://app.example/fc?iss=https%3A%2F%2Fauth.example.com&amp;sid="), "{html}");
    assert!(html.contains(&urlencoding(&sid)), "{html}");
    let csp = r.headers.get("content-security-policy").unwrap().to_str().unwrap();
    assert!(csp.contains("frame-src https://app.example"), "{csp}");
    // The session is gone.
    assert_eq!(userinfo("DPoP", Some(dpop(&dkey, "GET", "/oauth/userinfo", Some(&at)))).await.status, StatusCode::UNAUTHORIZED);

    // Hosted UI sign-out (a same-origin form POST) runs front-channel logout too.
    let (res, session) = sign_in(&app, &pkj_id, &org_id, "alice", "correct horse battery").await;
    let session = session.expect("session");
    let code = code_from(&res);
    let r = form_post(
        &app,
        "/oauth/token",
        &[],
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", "https://app.example/cb"),
            ("code_verifier", VERIFIER),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", &assertion(&client_key, &pkj_id, &token_url)),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let sid = jwt_claims(r.json()["access_token"].as_str().unwrap())["sid"].as_str().unwrap().to_owned();
    let logout = |h: Vec<(&'static str, String)>| {
        let (app, session) = (app.clone(), session.clone());
        async move {
            let mut all = vec![("cookie", session), ("content-type", FORM.to_owned())];
            all.extend(h);
            raw(&app, Method::POST, "/login/logout", &all, Some(String::new())).await
        }
    };
    let r = logout(vec![("sec-fetch-site", "cross-site".into()), ("origin", "https://evil.example".into())]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "cross-site sign-out is refused");
    let r = logout(vec![("origin", "https://evil.example".into())]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "a foreign Origin is refused");
    let r = logout(vec![("sec-fetch-site", "same-origin".into()), ("origin", format!("https://{BASE}"))]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let html = String::from_utf8_lossy(&r.body).to_string();
    assert!(html.contains("<iframe src=\"https://app.example/fc?iss=") && html.contains(&urlencoding(&sid)), "{html}");
    assert!(html.contains(&format!("url=https://{BASE}/ui/")), "continues to the hosted UI: {html}");
    assert!(r.cookies().iter().any(|c| c == "__Host-oauthz_session="), "the session cookie is cleared");
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "the session ended");
}

// ---------------------------------------------------------------------------
// SAML 2.0
// ---------------------------------------------------------------------------

fn saml_testdata(name: &str) -> String {
    std::fs::read_to_string(format!("{}/../authn/testdata/saml/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The TEST-ONLY IdP key from the SAML fixtures.
fn saml_test_key() -> oauthz_oidc::SigningKey {
    use base64::Engine as _;
    let pem = saml_testdata("test-idp-key.pem");
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
    oauthz_oidc::SigningKey::from_pkcs8(oauthz_oidc::Alg::ES256, der).unwrap()
}

const SAML_IDP: &str = "https://idp.saml.test/metadata";

/// A response to `request_id`, its assertion signed with `key`.
fn saml_response(key: &oauthz_oidc::SigningKey, sp: &str, acs: &str, request_id: &str, assertion_id: &str, name_id: &str) -> String {
    use base64::Engine as _;
    use time::format_description::well_known::Rfc3339;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let now = time::OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let (t0, t1) = (now.format(&Rfc3339).unwrap(), (now + time::Duration::minutes(5)).format(&Rfc3339).unwrap());
    let assertion = |sig: &str| {
        format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0" IssueInstant="{t0}"><saml:Issuer>{SAML_IDP}</saml:Issuer>{sig}<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{t1}" Recipient="{acs}" InResponseTo="{request_id}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{t0}" NotOnOrAfter="{t1}"><saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{t0}" SessionIndex="s1"/><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>{name_id}@saml.example</saml:AttributeValue></saml:Attribute><saml:Attribute Name="displayName"><saml:AttributeValue>SAML User</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
        )
    };
    let response = |a: &str| {
        format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r{assertion_id}" Version="2.0" IssueInstant="{t0}" Destination="{acs}" InResponseTo="{request_id}"><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{a}</samlp:Response>"#
        )
    };
    let canon = |xml: &str, f: &dyn Fn(roxmltree::Node) -> bool| {
        let doc = roxmltree::Document::parse(xml).unwrap();
        let n = doc.descendants().find(|n| f(*n)).unwrap();
        oauthz_authn::saml::c14n::canonicalize(n, None, &[])
    };
    let unsigned = assertion("");
    let digest = b64(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, canon(&unsigned, &|n| n.tag_name().name() == "Assertion").as_bytes()).as_ref());
    let signed_info = format!(
        r##"<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/><ds:Reference URI="#{assertion_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
    );
    let sig = |value: &str| {
        format!(r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{value}</ds:SignatureValue></ds:Signature>"#)
    };
    let draft = response(&assertion(&sig("")));
    let si = canon(&draft, &|n| n.tag_name().name() == "SignedInfo");
    response(&assertion(&sig(&b64(&key.sign(si.as_bytes()).unwrap()))))
}

/// Starts SAML sign-in for a flow: (RelayState, AuthnRequest ID).
async fn saml_redirect(app: &axum::Router, flow: &str, cookie: &str, idp: &str) -> (String, String) {
    use base64::Engine as _;
    use std::io::Read as _;
    let r = raw(app, Method::GET, &format!("/login/flows/{flow}/idp/{idp}"), &[("cookie", cookie.to_owned())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let to = r.location();
    assert!(to.as_str().starts_with("https://idp.saml.test/sso?"), "{to}");
    let req = base64::engine::general_purpose::STANDARD.decode(query(&to, "SAMLRequest").unwrap()).unwrap();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(req.as_slice()).read_to_string(&mut xml).unwrap();
    let doc = roxmltree::Document::parse(&xml).unwrap();
    let id = doc.root_element().attribute("ID").unwrap().to_owned();
    (query(&to, "RelayState").unwrap(), id)
}

async fn saml_post(app: &axum::Router, relay: &str, response: &str) -> Raw {
    use base64::Engine as _;
    let b = base64::engine::general_purpose::STANDARD.encode(response);
    form_post(app, "/login/saml/acs", &[], &[("SAMLResponse", &b), ("RelayState", relay)]).await
}

#[tokio::test]
async fn saml_sign_in() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "samlco", "name": "SAML Co"}))).await;
    let org = o["id"].as_str().unwrap().to_owned();
    let (s, b) = call(&app, Method::PATCH, BASE, &format!("/api/v1/orgs/{org}"), su, Some(json!({"policy": {"jit_provisioning": true}}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let cert = saml_testdata("test-idp.pem");
    let cert_b64: String = cert.lines().filter(|l| !l.starts_with("-----")).collect();

    // Bad configurations are refused.
    for (config, want) in [
        (json!({"saml_sso_url": "https://idp.saml.test/sso", "saml_certificates": [cert]}), "saml_entity_id"),
        (
            json!({"saml_entity_id": SAML_IDP, "saml_sso_url": "https://idp.saml.test/sso", "saml_slo_url": "http://idp.saml.test/slo", "saml_certificates": [cert]}),
            "saml_slo_url",
        ),
        (json!({"saml_entity_id": SAML_IDP, "saml_sso_url": "https://idp.saml.test/sso", "saml_certificates": []}), "1-5"),
        (json!({"saml_entity_id": SAML_IDP, "saml_sso_url": "http://idp.saml.test/sso", "saml_certificates": [cert]}), "https"),
        (json!({"saml_entity_id": SAML_IDP, "saml_sso_url": "https://idp.saml.test/sso", "saml_certificates": ["bm9wZQ=="]}), "X.509"),
        (json!({"saml_metadata": "<!DOCTYPE x [<!ENTITY a 'b'>]><x>&a;</x>"}), "metadata"),
    ] {
        let (s, b) = call(&app, Method::POST, BASE, "/api/v1/idps", su, Some(json!({"kind": "saml", "name": "Bad", "config": config}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert!(b.to_string().contains(want), "{want}: {b}");
    }

    // Configured from IdP metadata.
    let metadata = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{SAML_IDP}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.saml.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#
    );
    let (s, b) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/idps",
        su,
        Some(json!({"org_id": org, "kind": "saml", "name": "Corp SAML", "config": {"saml_metadata": metadata, "jit_users": true, "trust_email": true}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let idp_id = b["id"].as_str().unwrap().to_owned();
    assert_eq!(b["config"]["saml_entity_id"], SAML_IDP);
    assert_eq!(b["config"]["saml_certificates"], json!([cert_b64]));
    assert!(b["config"].get("saml_metadata").is_none(), "metadata is not stored: {b}");
    let sp = b["saml"]["sp_entity_id"].as_str().unwrap().to_owned();
    let acs = b["saml"]["acs_url"].as_str().unwrap().to_owned();
    assert_eq!(sp, format!("https://{BASE}/login/saml/{idp_id}"));
    assert_eq!(acs, format!("https://{BASE}/login/saml/acs"));

    // SP metadata.
    let r = raw(&app, Method::GET, &format!("/login/saml/{idp_id}/metadata"), &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "application/samlmetadata+xml");
    let md = String::from_utf8(r.body).unwrap();
    assert!(md.contains(&format!(r#"entityID="{sp}""#)) && md.contains(&format!(r#"Location="{acs}""#)), "{md}");

    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org, "slug": "samlapp", "name": "SAML App"}))).await;
    let (_, a) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Portal", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})),
    )
    .await;
    let client = a["client_id"].as_str().unwrap().to_owned();
    let key = saml_test_key();

    // A full sign-in: redirect, POST to the ACS (no cookie), continue in
    // the browser that started it.
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    let (relay, req_id) = saml_redirect(&app, &flow, &fc, &idp_id).await;
    let resp = saml_response(&key, &sp, &acs, &req_id, "_a1", "u1");
    let r = saml_post(&app, &relay, &resp).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let cont = r.location();
    assert_eq!(cont.path(), "/login/saml/continue");
    let path = format!("{}?{}", cont.path(), cont.query().unwrap());
    let r = raw(&app, Method::GET, &path, &[("cookie", fc.clone())], None).await;
    assert_eq!(login_error(&r), None, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.location().as_str().starts_with("https://app.example/cb?code="), "{}", r.location());
    let (_, users) = call(&app, Method::GET, BASE, "/api/v1/users?q=u1%40saml.example", su, None).await;
    assert_eq!(users["users"][0]["email"], "u1@saml.example", "{users}");
    assert_eq!(users["users"][0]["email_verified"], true);
    // The continue token is single use.
    let r = raw(&app, Method::GET, &path, &[("cookie", fc.clone())], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // The same POST again: the RelayState is spent.
    let r = saml_post(&app, &relay, &resp).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // A re-signed response reusing the assertion ID is a replay.
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    let (relay, req_id) = saml_redirect(&app, &flow, &fc, &idp_id).await;
    let r = saml_post(&app, &relay, &saml_response(&key, &sp, &acs, &req_id, "_a1", "u1")).await;
    assert_eq!(login_error(&r).as_deref(), Some("this assertion was already used"));

    // An answer to another request, a tampered response and a foreign key
    // are refused.
    let other = oauthz_oidc::SigningKey::generate(oauthz_oidc::Alg::ES256).unwrap();
    type Make<'a> = Box<dyn Fn(&str) -> String + 'a>;
    let cases: Vec<(Make, &str)> = vec![
        (Box::new(|_| saml_response(&key, &sp, &acs, "_someone-else", "_a2", "u2")), "does not answer this sign-in request"),
        (Box::new(|r| saml_response(&key, &sp, &acs, r, "_a3", "u3").replace(">u3<", ">admin<")), "digest mismatch"),
        (Box::new(|r| saml_response(&other, &sp, &acs, r, "_a4", "u4")), "does not verify"),
        (Box::new(|r| saml_response(&key, "https://other-sp.test", &acs, r, "_a5", "u5")), "not an audience"),
    ];
    for (make, want) in cases {
        let (flow, fc) = authorize_flow(&app, &client, &org).await;
        let (relay, req_id) = saml_redirect(&app, &flow, &fc, &idp_id).await;
        let r = saml_post(&app, &relay, &make(&req_id)).await;
        let err = login_error(&r).unwrap_or_default();
        assert!(err.contains(want), "{want}: {err}");
    }

    // The continue step only works in the browser that started the flow.
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    let (relay, req_id) = saml_redirect(&app, &flow, &fc, &idp_id).await;
    let r = saml_post(&app, &relay, &saml_response(&key, &sp, &acs, &req_id, "_a6", "u6")).await;
    let cont = r.location();
    let path = format!("{}?{}", cont.path(), cont.query().unwrap());
    let r = raw(&app, Method::GET, &path, &[], None).await;
    assert!(login_error(&r).is_some() || r.status.is_client_error(), "{:?}", r.status);
    let (_, users) = call(&app, Method::GET, BASE, "/api/v1/users?q=u6%40saml.example", su, None).await;
    assert_eq!(users["users"].as_array().unwrap().len(), 0, "{users}");

    // IdP-initiated sign-in (no RelayState) is refused.
    let r = saml_post(&app, "", &resp).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(raw(&app, Method::GET, "/login/saml/continue", &[], None).await.status, StatusCode::BAD_REQUEST);

    // A provider disabled before the ACS, or before the continue step.
    let idp_path = format!("/api/v1/idps/{idp_id}");
    let enable = |on: bool| call(&app, Method::PATCH, BASE, &idp_path, su, Some(json!({"enabled": on})));
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    let (relay, req_id) = saml_redirect(&app, &flow, &fc, &idp_id).await;
    enable(false).await;
    let r = saml_post(&app, &relay, &saml_response(&key, &sp, &acs, &req_id, "_a7", "u7")).await;
    assert_eq!(login_error(&r).as_deref(), Some("identity provider is disabled"));
    enable(true).await;
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    let (relay, req_id) = saml_redirect(&app, &flow, &fc, &idp_id).await;
    let cont = saml_post(&app, &relay, &saml_response(&key, &sp, &acs, &req_id, "_a8", "u8")).await.location();
    enable(false).await;
    let r = raw(&app, Method::GET, &format!("{}?{}", cont.path(), cont.query().unwrap()), &[("cookie", fc)], None).await;
    assert_eq!(login_error(&r).as_deref(), Some("identity provider is disabled"));
    enable(true).await;

    // A stored provider that has lost its SSO URL cannot be started.
    sqlx::query("UPDATE identity_providers SET config = config - 'saml_sso_url' WHERE id = $1").bind(&idp_id).execute(&state.db).await.unwrap();
    let (flow, fc) = authorize_flow(&app, &client, &org).await;
    let r = raw(&app, Method::GET, &format!("/login/flows/{flow}/idp/{idp_id}"), &[("cookie", fc)], None).await;
    assert!(login_error(&r).is_some_and(|e| e.contains("saml_sso_url")), "{:?}", login_error(&r));
}

/// Wraps the assertion of a SAML response in an `EncryptedAssertion` for
/// the SP key in `sp_cert_b64` (AES-256-GCM, RSA-OAEP key transport).
fn saml_encrypt(response: &str, sp_cert_b64: &str) -> String {
    use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use aws_lc_rs::rsa::{OAEP_SHA1_MGF1SHA1, OaepPublicEncryptingKey, PublicEncryptingKey};
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let oauthz_authn::saml::Key::Rsa(pkcs1) = oauthz_authn::saml::key_from_certificate(sp_cert_b64).unwrap() else { panic!("SP key is RSA") };
    // SubjectPublicKeyInfo around the PKCS#1 key.
    let tlv = |tag: u8, body: &[u8]| {
        let mut out = vec![tag];
        let n = body.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let len: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
            out.push(0x80 | len.len() as u8);
            out.extend(len);
        }
        out.extend_from_slice(body);
        out
    };
    let alg = tlv(0x30, &[tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), tlv(0x05, &[])].concat());
    let spki = tlv(0x30, &[alg, tlv(0x03, &[&[0u8][..], &pkcs1].concat())].concat());
    let pk = OaepPublicEncryptingKey::new(PublicEncryptingKey::from_der(&spki).unwrap()).unwrap();
    let rng = SystemRandom::new();
    let (mut cek, mut iv) = ([0u8; 32], [0u8; 12]);
    rng.fill(&mut cek).unwrap();
    rng.fill(&mut iv).unwrap();
    let mut wrapped = vec![0u8; pk.ciphertext_size()];
    let wrapped = pk.encrypt(&OAEP_SHA1_MGF1SHA1, &cek, &mut wrapped, None).unwrap().to_vec();
    let (start, end) = (response.find("<saml:Assertion").unwrap(), response.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len());
    let mut body = response.as_bytes()[start..end].to_vec();
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &cek).unwrap()).seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::empty(), &mut body).unwrap();
    let ct = [&iv[..], &body].concat();
    let enc = format!(
        r#"<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>"#,
        b64(&wrapped),
        b64(&ct)
    );
    format!("{}{enc}{}", &response[..start], &response[end..])
}

/// An HTTP-Redirect query from the IdP, signed with its (ES256) key.
fn saml_idp_redirect(key: &oauthz_oidc::SigningKey, param: &str, xml: &str, relay: &str) -> String {
    use base64::Engine as _;
    use std::io::Write as _;
    let e = |v: &str| url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>();
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(xml.as_bytes()).unwrap();
    let b = base64::engine::general_purpose::STANDARD.encode(z.finish().unwrap());
    let mut q = format!("{param}={}&RelayState={}&SigAlg={}", e(&b), e(relay), e("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"));
    let sig = key.sign(q.as_bytes()).unwrap();
    q.push_str(&format!("&Signature={}", e(&base64::engine::general_purpose::STANDARD.encode(sig))));
    q
}

#[tokio::test]
async fn saml_encryption_and_single_logout() {
    use oauthz_authn::saml::{self, slo};
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "slo", "name": "SLO Co"}))).await;
    let org = o["id"].as_str().unwrap().to_owned();
    call(&app, Method::PATCH, BASE, &format!("/api/v1/orgs/{org}"), su, Some(json!({"policy": {"jit_provisioning": true}}))).await;
    let cert_b64: String = saml_testdata("test-idp.pem").lines().filter(|l| !l.starts_with("-----")).collect();
    let metadata = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{SAML_IDP}"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.saml.test/slo"/><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.saml.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#
    );
    let (s, b) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/idps",
        su,
        Some(json!({"org_id": org, "kind": "saml", "name": "SLO SAML", "config": {"saml_metadata": metadata, "jit_users": true}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["config"]["saml_slo_url"], "https://idp.saml.test/slo");
    let idp_id = b["id"].as_str().unwrap().to_owned();
    let (sp, acs) = (b["saml"]["sp_entity_id"].as_str().unwrap().to_owned(), b["saml"]["acs_url"].as_str().unwrap().to_owned());
    let slo_url = format!("https://{BASE}/login/saml/{idp_id}/slo");

    // The SP metadata publishes the SP certificate and the SLO endpoint.
    let r = raw(&app, Method::GET, &format!("/login/saml/{idp_id}/metadata"), &[], None).await;
    let md = String::from_utf8(r.body).unwrap();
    let doc = roxmltree::Document::parse(&md).unwrap();
    let sp_cert = doc.descendants().find(|n| n.tag_name().name() == "X509Certificate").and_then(|n| n.text()).unwrap().to_owned();
    assert!(md.contains(r#"AuthnRequestsSigned="true""#) && md.contains(r#"use="encryption""#), "{md}");
    assert!(md.contains(&format!(r#"Location="{slo_url}""#)), "{md}");
    // The key is stable across requests.
    let r = raw(&app, Method::GET, &format!("/login/saml/{idp_id}/metadata"), &[], None).await;
    assert!(String::from_utf8(r.body).unwrap().contains(&sp_cert));
    let sp_keys = vec![saml::key_from_certificate(&sp_cert).unwrap()];

    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org, "slug": "sloapp", "name": "SLO App"}))).await;
    let (_, a) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Portal", "app_type": "web", "redirect_uris": ["https://app.example/cb"]})),
    )
    .await;
    let client = a["client_id"].as_str().unwrap().to_owned();
    let key = saml_test_key();

    // Signs in with an encrypted assertion; returns the session cookie.
    let sign_in_as = |user: &'static str, aid: &'static str| {
        let (app, client, org, idp_id, sp, acs, key, sp_cert, sp_keys) =
            (app.clone(), client.clone(), org.clone(), idp_id.clone(), sp.clone(), acs.clone(), saml_test_key(), sp_cert.clone(), sp_keys.clone());
        async move {
            let (flow, fc) = authorize_flow(&app, &client, &org).await;
            let r = raw(&app, Method::GET, &format!("/login/flows/{flow}/idp/{idp_id}"), &[("cookie", fc.clone())], None).await;
            // The AuthnRequest is signed with the SP key.
            let to = r.location();
            let m = saml::read_redirect(to.query().unwrap(), &sp_keys, true).unwrap();
            assert!(m.signed && m.xml.contains("AuthnRequest"));
            let req_id = roxmltree::Document::parse(&m.xml).unwrap().root_element().attribute("ID").unwrap().to_owned();
            let resp = saml_encrypt(&saml_response(&key, &sp, &acs, &req_id, aid, user), &sp_cert);
            assert!(!resp.contains("<saml:Assertion"));
            let r = saml_post(&app, m.relay_state.as_deref().unwrap(), &resp).await;
            assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
            let cont = r.location();
            let r = raw(&app, Method::GET, &format!("{}?{}", cont.path(), cont.query().unwrap()), &[("cookie", fc)], None).await;
            assert_eq!(login_error(&r), None, "{}", String::from_utf8_lossy(&r.body));
            assert!(r.location().as_str().starts_with("https://app.example/cb?code="), "{}", r.location());
            r.cookies().into_iter().find(|c| c.starts_with("__Host-oauthz_session=")).expect("session cookie")
        }
    };

    // SP-initiated: hosted sign-out goes on to the IdP with a signed
    // LogoutRequest, and the IdP's answer comes back to the hosted UI.
    let session = sign_in_as("slo1", "_e1").await;
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await.status, StatusCode::OK);
    let r = raw(
        &app,
        Method::POST,
        "/login/logout",
        &[("cookie", session.clone()), ("content-type", FORM.to_owned()), ("sec-fetch-site", "same-origin".into()), ("origin", format!("https://{BASE}"))],
        Some(String::new()),
    )
    .await;
    let to = r.location();
    assert!(to.as_str().starts_with("https://idp.saml.test/slo?SAMLRequest="), "{to}");
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await.status, StatusCode::UNAUTHORIZED, "the local session ended first");
    let m = saml::read_redirect(to.query().unwrap(), &sp_keys, true).unwrap();
    let lr = roxmltree::Document::parse(&m.xml).unwrap();
    let root = lr.root_element();
    assert_eq!(root.tag_name().name(), "LogoutRequest");
    assert_eq!(root.attribute("Destination"), Some("https://idp.saml.test/slo"));
    let text_of = |name: &str| lr.descendants().find(|n| n.tag_name().name() == name).and_then(|n| n.text()).map(str::to_owned);
    assert_eq!(text_of("NameID").as_deref(), Some("slo1"));
    assert_eq!(text_of("SessionIndex").as_deref(), Some("s1"));
    assert_eq!(text_of("Issuer"), Some(sp.clone()));
    let lr_id = root.attribute("ID").unwrap().to_owned();
    let relay = m.relay_state.unwrap();
    let now = time::OffsetDateTime::now_utc();
    let answer = slo::logout_response("_idp-resp1", SAML_IDP, &slo_url, &lr_id, "urn:oasis:names:tc:SAML:2.0:status:Success", now);
    // An answer to another request is refused.
    let wrong = slo::logout_response("_idp-resp0", SAML_IDP, &slo_url, "_other", "urn:oasis:names:tc:SAML:2.0:status:Success", now);
    let r = raw(&app, Method::GET, &format!("/login/saml/{idp_id}/slo?{}", saml_idp_redirect(&key, "SAMLResponse", &wrong, &relay)), &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // (the RelayState was spent by that attempt; a fresh sign-out is needed)
    let session = sign_in_as("slo1", "_e2").await;
    let r = raw(
        &app,
        Method::POST,
        "/login/logout",
        &[("cookie", session.clone()), ("content-type", FORM.to_owned()), ("sec-fetch-site", "same-origin".into()), ("origin", format!("https://{BASE}"))],
        Some(String::new()),
    )
    .await;
    let m = saml::read_redirect(r.location().query().unwrap(), &sp_keys, true).unwrap();
    let lr_id = roxmltree::Document::parse(&m.xml).unwrap().root_element().attribute("ID").unwrap().to_owned();
    let answer2 = slo::logout_response("_idp-resp2", SAML_IDP, &slo_url, &lr_id, "urn:oasis:names:tc:SAML:2.0:status:Success", now);
    let q = saml_idp_redirect(&key, "SAMLResponse", &answer2, m.relay_state.as_deref().unwrap());
    let r = raw(&app, Method::GET, &format!("/login/saml/{idp_id}/slo?{q}"), &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.location().as_str(), format!("https://{BASE}/ui/"));
    let r = raw(&app, Method::GET, &format!("/login/saml/{idp_id}/slo?{q}"), &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "the pending sign-out is single use");
    drop(answer);
    // RP-initiated logout (/oauth/logout) goes on to the IdP as well.
    let session = sign_in_as("slo1", "_e2b").await;
    let r = raw(&app, Method::GET, "/oauth/logout", &[("cookie", session.clone())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.location().as_str().starts_with("https://idp.saml.test/slo?SAMLRequest="), "{}", r.location());
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await.status, StatusCode::UNAUTHORIZED);

    // IdP-initiated: a signed LogoutRequest ends the user's sessions and is
    // answered with a signed LogoutResponse.
    let s1 = sign_in_as("slo2", "_e3").await;
    let s2 = sign_in_as("slo2", "_e4").await;
    let other = sign_in_as("slo3", "_e5").await;
    let request = |id: &str, name: &str| {
        let t0 = time::OffsetDateTime::now_utc().replace_nanosecond(0).unwrap().format(&time::format_description::well_known::Rfc3339).unwrap();
        format!(
            r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{t0}" Destination="{slo_url}"><saml:Issuer>{SAML_IDP}</saml:Issuer><saml:NameID>{name}</saml:NameID></samlp:LogoutRequest>"#
        )
    };
    // Unsigned, or signed by someone else: refused, nothing ends.
    let unsigned: String =
        saml_idp_redirect(&key, "SAMLRequest", &request("_lr0", "slo2"), "r").split('&').filter(|p| !p.starts_with("Sig")).collect::<Vec<_>>().join("&");
    assert_eq!(raw(&app, Method::GET, &format!("/login/saml/{idp_id}/slo?{unsigned}"), &[], None).await.status, StatusCode::BAD_REQUEST);
    let foreign = oauthz_oidc::SigningKey::generate(oauthz_oidc::Alg::ES256).unwrap();
    let q = saml_idp_redirect(&foreign, "SAMLRequest", &request("_lr0", "slo2"), "r");
    assert_eq!(raw(&app, Method::GET, &format!("/login/saml/{idp_id}/slo?{q}"), &[], None).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &s1, None).await.status, StatusCode::OK);

    let q = saml_idp_redirect(&key, "SAMLRequest", &request("_lr1", "slo2"), "idp-relay");
    let r = raw(&app, Method::GET, &format!("/login/saml/{idp_id}/slo?{q}"), &[("cookie", s1.clone())], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let to = r.location();
    assert!(to.as_str().starts_with("https://idp.saml.test/slo?SAMLResponse="), "{to}");
    assert!(r.cookies().iter().any(|c| c == "__Host-oauthz_session="), "this browser's session cookie is cleared");
    let m = saml::read_redirect(to.query().unwrap(), &sp_keys, true).unwrap();
    assert_eq!(m.relay_state.as_deref(), Some("idp-relay"));
    let resp = roxmltree::Document::parse(&m.xml).unwrap();
    assert_eq!(resp.root_element().attribute("InResponseTo"), Some("_lr1"));
    assert!(m.xml.contains("urn:oasis:names:tc:SAML:2.0:status:Success"), "{}", m.xml);
    for s in [&s1, &s2] {
        assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", s, None).await.status, StatusCode::UNAUTHORIZED, "every session of the user ended");
    }
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &other, None).await.status, StatusCode::OK, "other users stay signed in");
    // A replayed request is refused.
    assert_eq!(raw(&app, Method::GET, &format!("/login/saml/{idp_id}/slo?{q}"), &[], None).await.status, StatusCode::BAD_REQUEST);

    let db = state.db.clone();
    let sql = |q: String| {
        let db = db.clone();
        async move {
            sqlx::query(sqlx::AssertSqlSafe(q.clone())).execute(&db).await.unwrap_or_else(|e| panic!("{q}: {e}"));
        }
    };
    let slo_get = |q: String, cookie: Option<String>| {
        let (app, idp_id) = (app.clone(), idp_id.clone());
        async move { raw(&app, Method::GET, &format!("/login/saml/{idp_id}/slo?{q}"), &cookie.map(|c| vec![("cookie", c)]).unwrap_or_default(), None).await }
    };
    let logout = |session: String| {
        let app = app.clone();
        async move {
            let h = [("cookie", session), ("content-type", FORM.to_owned()), ("sec-fetch-site", "same-origin".into()), ("origin", format!("https://{BASE}"))];
            raw(&app, Method::POST, "/login/logout", &h, Some(String::new())).await
        }
    };
    let strip = |q: String, drop: &[&str]| q.split('&').filter(|p| !drop.iter().any(|d| p.starts_with(d))).collect::<Vec<_>>().join("&");

    // Unknown IdPs have no SLO endpoint.
    assert_eq!(raw(&app, Method::GET, "/login/saml/not-an-id/slo", &[], None).await.status, StatusCode::NOT_FOUND);
    // A LogoutResponse without RelayState can't be matched to a sign-out.
    let q = strip(saml_idp_redirect(&key, "SAMLResponse", &answer2, "x"), &["Sig", "RelayState"]);
    let r = slo_get(q, None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&r.body).contains("missing RelayState"));

    // The IdP answers a sign-out with a partial status: the local sign-out
    // stands and the browser goes on.
    let session = sign_in_as("slo6", "_e6").await;
    let m = saml::read_redirect(logout(session).await.location().query().unwrap(), &sp_keys, true).unwrap();
    let lr_id = roxmltree::Document::parse(&m.xml).unwrap().root_element().attribute("ID").unwrap().to_owned();
    let partial = slo::logout_response("_idp-resp3", SAML_IDP, &slo_url, &lr_id, slo::PARTIAL_LOGOUT, time::OffsetDateTime::now_utc());
    let r = slo_get(saml_idp_redirect(&key, "SAMLResponse", &partial, m.relay_state.as_deref().unwrap()), None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.location().as_str(), format!("https://{BASE}/ui/"));

    // Without the pending-logout table, SAML is skipped on sign-out and
    // LogoutResponses fail; the local sign-out still happens.
    let session = sign_in_as("slo7", "_e7").await;
    sql("ALTER TABLE saml_logouts RENAME TO saml_logouts_gone".into()).await;
    let r = logout(session.clone()).await;
    assert!(!r.location().as_str().starts_with("https://idp.saml.test/"), "{}", r.location());
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(slo_get(saml_idp_redirect(&key, "SAMLResponse", &partial, "relay"), None).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    sql("ALTER TABLE saml_logouts_gone RENAME TO saml_logouts".into()).await;

    // A LogoutRequest meant for another SP is refused.
    let elsewhere = request("_lr2", "slo2").replace(&slo_url, "https://elsewhere.example/slo");
    assert_eq!(slo_get(saml_idp_redirect(&key, "SAMLRequest", &elsewhere, "r"), None).await.status, StatusCode::BAD_REQUEST);
    // Storage failures while handling a LogoutRequest answer 500.
    sql("ALTER TABLE used_jtis RENAME TO used_jtis_gone".into()).await;
    assert_eq!(slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr3", "slo2"), "r"), None).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    sql("ALTER TABLE used_jtis_gone RENAME TO used_jtis".into()).await;
    sql("ALTER TABLE saml_sessions RENAME TO saml_sessions_gone".into()).await;
    assert_eq!(slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr4", "slo2"), "r"), None).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    sql("ALTER TABLE saml_sessions_gone RENAME TO saml_sessions".into()).await;

    // A session that can't be ended makes the answer a PartialLogout, and
    // the browser keeps its cookie for the session that is still live.
    let stuck = sign_in_as("slo8", "_e8").await;
    sql("CREATE FUNCTION no_revoke() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$".into()).await;
    sql("CREATE TRIGGER no_revoke BEFORE UPDATE ON sessions FOR EACH ROW WHEN (NEW.revoked_at IS NOT NULL) EXECUTE FUNCTION no_revoke()".into()).await;
    let r = slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr5", "slo8"), "r"), Some(stuck.clone())).await;
    sql("DROP TRIGGER no_revoke ON sessions".into()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.cookies().iter().all(|c| c != "__Host-oauthz_session="), "{:?}", r.cookies());
    let m = saml::read_redirect(r.location().query().unwrap(), &sp_keys, true).unwrap();
    assert!(m.xml.contains(slo::PARTIAL_LOGOUT), "{}", m.xml);
    assert_eq!(ui_call(&app, BASE, Method::GET, "/api/v1/me", &stuck, None).await.status, StatusCode::OK);

    // Apps with front-channel logout get the front-channel page, which
    // clears this browser's cookie only when its session ended.
    let (s, b) = call(
        &app,
        Method::PATCH,
        BASE,
        &format!("/api/v1/apps/{}", a["id"].as_str().unwrap()),
        su,
        Some(json!({"frontchannel_logout_uri": "https://app.example/fc"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let mine = sign_in_as("slo9", "_e9").await;
    sign_in_as("slo10", "_e10").await;
    // (the app redeems its codes: that is what lists it on the sessions)
    let app_id = a["id"].as_str().unwrap();
    sql(format!("INSERT INTO session_clients (session_id, app_id) SELECT session_id, '{app_id}' FROM saml_sessions WHERE name_id IN ('slo9', 'slo10')")).await;
    let r = slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr6", "slo9"), "r"), Some(mine)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert!(String::from_utf8_lossy(&r.body).contains("https://app.example/fc"));
    assert!(r.cookies().iter().any(|c| c == "__Host-oauthz_session="));
    let r = slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr7", "slo10"), "r"), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.cookies().is_empty(), "{:?}", r.cookies());

    // Misconfigured IdPs (as stored before validation existed, or edited by
    // hand) fail cleanly.
    let set = |patch: &str| format!("UPDATE identity_providers SET {patch} WHERE id = '{idp_id}'");
    sql(set("config = config || '{\"saml_slo_response_url\": \"not a url\"}'")).await;
    assert_eq!(slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr8", "nobody"), "r"), None).await.status, StatusCode::BAD_GATEWAY);
    sql(set("config = config - 'saml_slo_response_url' - 'saml_slo_url'")).await;
    let r = slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr9", "nobody"), "r"), None).await;
    assert_eq!(r.status, StatusCode::OK, "with nowhere to answer, the user sees a signed-out page");
    sql(set("config = config || '{\"saml_slo_url\": \"https://idp.saml.test/slo\"}', sp_key_sealed = '\\x00'")).await;
    assert_eq!(slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr10", "nobody"), "r"), None).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    // An SP key that can't be stored.
    sql(set("sp_key_sealed = NULL, sp_certificate = NULL")).await;
    sql("CREATE FUNCTION keep_key() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$".into()).await;
    sql("CREATE TRIGGER keep_key BEFORE UPDATE ON identity_providers FOR EACH ROW EXECUTE FUNCTION keep_key()".into()).await;
    assert_eq!(slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr11", "nobody"), "r"), None).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    sql("DROP TRIGGER keep_key ON identity_providers".into()).await;
    sql(set("config = jsonb_set(config, '{saml_certificates}', '[\"garbage\"]')")).await;
    assert_eq!(slo_get(saml_idp_redirect(&key, "SAMLRequest", &request("_lr12", "nobody"), "r"), None).await.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn dpop_server_nonces() {
    let Some(Ctx { app, super_token, _guard: _g, .. }) = setup_with(|c| c.dpop_nonce = true).await else { return };
    let su = Some(super_token.as_str());
    let (_, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "nonce", "name": "Nonce"}))).await;
    let org_id = org["id"].as_str().unwrap().to_owned();
    let (_, proj) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": org_id, "slug": "n", "name": "N"}))).await;
    let (s, web) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", proj["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "allowed_scopes": ["openid", "profile", "email", "offline_access", "oauthz:api"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{web}");
    let (client, secret) = (web["client_id"].as_str().unwrap().to_owned(), web["client_secret"].as_str().unwrap().to_owned());
    let (_, u) =
        call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "nina", "email": "nina@nonce.test", "password": "correct horse battery"})))
            .await;
    call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{org_id}/members"), su, Some(json!({"principal_id": u["id"]}))).await;
    let (res, _) = sign_in(&app, &client, &org_id, "nina", "correct horse battery").await;
    let code = code_from(&res);

    let key = PqSigningKey::generate(PqAlg::MlDsa65).unwrap();
    let proof = |method: &str, path: &str, at: Option<&str>, nonce: Option<&str>| {
        oauthz_oidc::proof::dpop_proof_with_nonce(&key, method, &format!("https://{BASE}{path}"), at, unix_now(), nonce).unwrap()
    };
    let token = |p: String| {
        let (app, code, auth) = (app.clone(), code.clone(), basic(&client, &secret));
        async move {
            form_post(
                &app,
                "/oauth/token",
                &[auth, ("dpop", p)],
                &[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)],
            )
            .await
        }
    };
    // Without a nonce: use_dpop_nonce, with the nonce to use.
    let r = token(proof("POST", "/oauth/token", None, None)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"], "use_dpop_nonce");
    let nonce = r.headers["dpop-nonce"].to_str().unwrap().to_owned();
    // A made-up nonce is refused the same way; the code is not spent.
    assert_eq!(token(proof("POST", "/oauth/token", None, Some("bogus"))).await.json()["error"], "use_dpop_nonce");
    let r = token(proof("POST", "/oauth/token", None, Some(&nonce))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["token_type"], "DPoP");
    assert!(r.headers.contains_key("dpop-nonce"));
    let at = r.json()["access_token"].as_str().unwrap().to_owned();

    // Resource requests: 401 with a DPoP challenge, then success.
    let userinfo = |p: String| {
        let (app, at) = (app.clone(), at.clone());
        async move { raw(&app, Method::GET, "/oauth/userinfo", &[("authorization", format!("DPoP {at}")), ("dpop", p)], None).await }
    };
    let r = userinfo(proof("GET", "/oauth/userinfo", Some(&at), None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers["www-authenticate"].to_str().unwrap().contains("use_dpop_nonce"));
    assert_eq!(r.headers["dpop-nonce"].to_str().unwrap(), nonce);
    let r = userinfo(proof("GET", "/oauth/userinfo", Some(&at), Some(&nonce))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["email"], "nina@nonce.test");

    let api = |p: String| {
        let (app, at) = (app.clone(), at.clone());
        async move { raw(&app, Method::GET, "/api/v1/me", &[("authorization", format!("DPoP {at}")), ("dpop", p)], None).await }
    };
    let r = api(proof("GET", "/api/v1/me", Some(&at), None)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers["www-authenticate"].to_str().unwrap().contains("use_dpop_nonce"));
    let r = api(proof("GET", "/api/v1/me", Some(&at), Some(&nonce))).await;
    assert_ne!(r.status, StatusCode::UNAUTHORIZED, "{}", String::from_utf8_lossy(&r.body));
}

/// `list_objects` over the Postgres tuple store (its subject index).
#[tokio::test]
async fn pg_list_objects() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let tenant = TenantId::generate();
    sqlx::query("INSERT INTO tenants (id, slug, name) VALUES ($1, 'lo', 'List objects')").bind(tenant.to_string()).execute(&state.db).await.unwrap();
    let e = state.authz(tenant);
    let tuples: Vec<oauthz_authz::Tuple> = [
        "org:root#owner@user:alice",
        "org:child#parent@org:root",
        "org:other#member@team:ops#member",
        "team:ops#member@user:bob",
        "org:lone#member@user:carol",
    ]
    .iter()
    .map(|t| t.parse().unwrap())
    .collect();
    e.write(&tuples, &[]).await.unwrap();
    let list = |rel: &'static str, sub: &'static str| {
        let e = &e;
        async move {
            let mut v: Vec<String> = e.list_objects("org", rel, &sub.parse().unwrap()).await.unwrap().into_iter().map(|o| o.id).collect();
            v.sort();
            v
        }
    };
    assert_eq!(list("can_manage", "user:alice").await, ["child", "root"]);
    assert_eq!(list("can_view", "user:bob").await, ["other"]);
    assert_eq!(list("can_view", "team:ops#member").await, ["other"]);
    assert_eq!(list("can_view", "user:carol").await, ["lone"]);
    assert!(list("can_manage", "user:carol").await.is_empty());
}

/// REQ-OPS-007: one housekeeping round purges what expired past its grace
/// period, keeps everything else, and applies the tenant's audit retention.
#[tokio::test]
async fn housekeeping_purges_and_applies_retention() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let tenant = TenantId::generate().to_string();
    sqlx::query("INSERT INTO tenants (id, slug, name, settings) VALUES ($1, 'hk', 'Housekeeping', $2)")
        .bind(&tenant)
        .bind(json!({"audit_retention_days": 30}))
        .execute(&state.db)
        .await
        .unwrap();
    // Seed rows directly; replica mode skips foreign keys and the audit
    // log's append-only triggers, so each table can be seeded on its own.
    let mut c = state.db.acquire().await.unwrap();
    sqlx::query("SET session_replication_role = replica").execute(&mut *c).await.unwrap();
    // (table, insert with $1 = tenant, $2 = key, $3 = expires_at)
    let tables: [(&str, &str); 15] = [
        (
            "authorization_codes",
            "INSERT INTO authorization_codes (code_hash, tenant_id, app_id, user_id, session_id, redirect_uri, scopes, code_challenge, auth_time, expires_at) VALUES (convert_to($2, 'UTF8'), $1, 'a', 'u', 's', 'https://x', '{}', 'c', now(), $3)",
        ),
        ("login_flows", "INSERT INTO login_flows (id, tenant_id, binding_hash, request, expires_at) VALUES ($2, $1, '\\x00', '{}', $3)"),
        ("revoked_tokens", "INSERT INTO revoked_tokens (jti, tenant_id, expires_at) VALUES ($2, $1, $3)"),
        (
            "refresh_tokens",
            "INSERT INTO refresh_tokens (token_hash, tenant_id, family_id, app_id, subject_type, subject_id, scopes, expires_at) VALUES (convert_to($2, 'UTF8'), $1, 'f', 'a', 'user', 'u', '{}', $3)",
        ),
        ("sessions", "INSERT INTO sessions (id, tenant_id, user_id, token_hash, expires_at) VALUES ($2, $1, 'u', convert_to($2, 'UTF8'), $3)"),
        (
            "otp_challenges",
            "INSERT INTO otp_challenges (id, tenant_id, channel, purpose, destination, code_hash, expires_at) VALUES ($2, $1, 'email', 'login', 'x@example.com', '\\x00', $3)",
        ),
        (
            "federation_states",
            "INSERT INTO federation_states (state_hash, tenant_id, flow_id, idp_id, nonce, pkce_verifier, redirect_uri, expires_at) VALUES (convert_to($2, 'UTF8'), $1, 'f', 'i', 'n', 'v', 'https://x', $3)",
        ),
        ("used_jtis", "INSERT INTO used_jtis (jti_hash, expires_at) SELECT convert_to($1 || $2, 'UTF8'), $3"),
        (
            "par_requests",
            "INSERT INTO par_requests (request_uri_hash, tenant_id, app_id, params, expires_at) VALUES (convert_to($2, 'UTF8'), $1, 'a', '{}', $3)",
        ),
        (
            "device_codes",
            "INSERT INTO device_codes (id, tenant_id, app_id, device_code_hash, user_code, scopes, expires_at) VALUES ($2, $1, 'a', convert_to($2, 'UTF8'), $2, '{}', $3)",
        ),
        (
            "backchannel_requests",
            "INSERT INTO backchannel_requests (id, tenant_id, app_id, auth_req_id_hash, user_id, scopes, expires_at) VALUES ($2, $1, 'a', convert_to($2, 'UTF8'), 'u', '{}', $3)",
        ),
        ("invitations", "INSERT INTO invitations (id, tenant_id, user_id, token_hash, expires_at) VALUES ($2, $1, 'u', convert_to($2, 'UTF8'), $3)"),
        ("credentials", "INSERT INTO credentials (id, tenant_id, user_id, kind, data, confirmed, created_at) VALUES ($2, $1, 'u', 'totp', '{}', false, $3)"),
        ("saml_logouts", "INSERT INTO saml_logouts (state_hash, tenant_id, idp_id, request_id, expires_at) VALUES (convert_to($2, 'UTF8'), $1, 'i', 'r', $3)"),
        // An IdP session whose login flow never completed.
        ("saml_sessions", "INSERT INTO saml_sessions (tenant_id, idp_id, name_id, created_at) VALUES ($1, 'i', $2, $3)"),
    ];
    let now = time::OffsetDateTime::now_utc();
    // Grace periods: none for revocation lists and used JWT ids, 30 days
    // for invitations, one day for everything else.
    let windows = |table: &str| match table {
        "revoked_tokens" | "used_jtis" => (now - time::Duration::hours(1), now + time::Duration::hours(1)),
        "invitations" => (now - time::Duration::days(31), now - time::Duration::days(29)),
        _ => (now - time::Duration::days(2), now - time::Duration::hours(12)),
    };
    for (table, insert) in &tables {
        let (expired, fresh) = windows(table);
        for (key, at) in [("old", expired), ("kept", fresh)] {
            sqlx::query(sqlx::AssertSqlSafe(*insert))
                .bind(&tenant)
                .bind(format!("{table}-{key}"))
                .bind(at)
                .execute(&mut *c)
                .await
                .unwrap_or_else(|e| panic!("{table}: {e}"));
        }
    }
    // A revoked session past its grace goes even though it has not expired.
    sqlx::query("INSERT INTO sessions (id, tenant_id, user_id, token_hash, expires_at, revoked_at) VALUES ('revoked', $1, 'u', '\\x01', now() + interval '1 day', now() - interval '2 days')")
        .bind(&tenant)
        .execute(&mut *c)
        .await
        .unwrap();
    for (id, age) in [("old", 31), ("kept", 29)] {
        sqlx::query(
            "INSERT INTO audit_events (id, tenant_id, event_type, actor_type, created_at) VALUES ($1, $2, 'user.created', 'system', now() - make_interval(days => $3))",
        )
        .bind(format!("zid:test1:event:{id}"))
        .bind(&tenant)
        .bind(age)
        .execute(&mut *c)
        .await
        .unwrap();
    }
    sqlx::query("SET session_replication_role = DEFAULT").execute(&mut *c).await.unwrap();
    drop(c);

    oauthz_server::housekeeping::run_once(&state).await;

    for (table, _) in &tables {
        let key_col = match *table {
            "authorization_codes" => "convert_from(code_hash, 'UTF8')",
            "refresh_tokens" => "convert_from(token_hash, 'UTF8')",
            "federation_states" | "saml_logouts" => "convert_from(state_hash, 'UTF8')",
            "saml_sessions" => "name_id",
            "par_requests" => "convert_from(request_uri_hash, 'UTF8')",
            "used_jtis" => "substr(convert_from(jti_hash, 'UTF8'), length($1) + 1)",
            "revoked_tokens" => "jti",
            _ => "id",
        };
        let tenant_filter = if *table == "used_jtis" { "convert_from(jti_hash, 'UTF8') LIKE $1 || '%'" } else { "tenant_id = $1" };
        let left: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {key_col} FROM {table} WHERE {tenant_filter} ORDER BY 1")))
            .bind(&tenant)
            .fetch_all(&state.db)
            .await
            .unwrap();
        let want = vec![format!("{table}-kept")];
        assert_eq!(left.into_iter().map(|(k,)| k).collect::<Vec<_>>(), want, "{table}");
    }
    let events: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM audit_events WHERE tenant_id = $1 ORDER BY 1").bind(&tenant).fetch_all(&state.db).await.unwrap();
    assert_eq!(events, vec![("zid:test1:event:kept".to_owned(),)], "audit retention");
}

/// Every management API operation answers once with its documented
/// response (each call is checked against openapi.json by `observe`).
/// Covers the endpoints the scenario tests above do not reach.
#[tokio::test]
async fn api_tour() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let ok = |want: StatusCode| {
        move |(s, b): (StatusCode, Value)| {
            assert_eq!(s, want, "{b}");
            b
        }
    };
    let call_ok = |m: Method, path: String, body: Option<Value>, want: StatusCode| {
        let app = app.clone();
        let tok = super_token.clone();
        async move { ok(want)(call(&app, m, BASE, &path, Some(&tok), body).await) }
    };
    let id = |v: &Value| v["id"].as_str().unwrap().to_owned();
    let e = |s: &str| urlencoding(s);

    // Directory.
    let org = call_ok(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "tour", "name": "Tour"})), StatusCode::CREATED).await;
    let org_id = id(&org);
    let user = call_ok(
        Method::POST,
        "/api/v1/users".into(),
        Some(json!({"username": "tourist", "email": "tourist@example.com", "password": "a tourist's long password"})),
        StatusCode::CREATED,
    )
    .await;
    let uid = id(&user);
    call_ok(Method::PATCH, format!("/api/v1/users/{}", e(&uid)), Some(json!({"display_name": "Tourist"})), StatusCode::OK).await;
    call_ok(Method::POST, format!("/api/v1/orgs/{}/members", e(&org_id)), Some(json!({"principal_id": uid, "role": "member"})), StatusCode::NO_CONTENT).await;
    for p in ["credentials", "memberships", "tokens"] {
        call_ok(Method::GET, format!("/api/v1/users/{}/{p}", e(&uid)), None, StatusCode::OK).await;
    }
    let team = call_ok(Method::POST, "/api/v1/teams".into(), Some(json!({"org_id": org_id, "slug": "guides", "name": "Guides"})), StatusCode::CREATED).await;
    let team_id = id(&team);
    call_ok(Method::GET, "/api/v1/teams".into(), None, StatusCode::OK).await;
    call_ok(Method::GET, format!("/api/v1/teams/{}", e(&team_id)), None, StatusCode::OK).await;
    call_ok(Method::PATCH, format!("/api/v1/teams/{}", e(&team_id)), Some(json!({"name": "Tour guides"})), StatusCode::OK).await;
    call_ok(Method::GET, format!("/api/v1/teams/{}/members", e(&team_id)), None, StatusCode::OK).await;
    let sa = call_ok(Method::POST, "/api/v1/service-accounts".into(), Some(json!({"name": "tour-bot", "org_id": org_id})), StatusCode::CREATED).await;
    call_ok(Method::GET, "/api/v1/service-accounts".into(), None, StatusCode::OK).await;
    call_ok(Method::GET, format!("/api/v1/service-accounts/{}", e(&id(&sa))), None, StatusCode::OK).await;
    let role = call_ok(
        Method::POST,
        "/api/v1/roles".into(),
        Some(json!({"key": "tour-guide", "name": "Tour guide", "permissions": ["auditor"]})),
        StatusCode::CREATED,
    )
    .await;
    let role_id = id(&role);
    call_ok(Method::GET, "/api/v1/roles".into(), None, StatusCode::OK).await;
    call_ok(Method::GET, format!("/api/v1/roles/{}", e(&role_id)), None, StatusCode::OK).await;
    call_ok(Method::PATCH, format!("/api/v1/roles/{}", e(&role_id)), Some(json!({"name": "Senior tour guide"})), StatusCode::OK).await;
    call_ok(Method::POST, format!("/api/v1/roles/{}/assignees", e(&role_id)), Some(json!({"assignee_id": uid})), StatusCode::NO_CONTENT).await;
    call_ok(Method::GET, format!("/api/v1/roles/{}/assignees", e(&role_id)), None, StatusCode::OK).await;

    // Projects and apps.
    let project = call_ok(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": org_id, "slug": "tour", "name": "Tour"})), StatusCode::CREATED).await;
    let pid = id(&project);
    call_ok(Method::GET, "/api/v1/projects".into(), None, StatusCode::OK).await;
    call_ok(Method::GET, format!("/api/v1/projects/{}", e(&pid)), None, StatusCode::OK).await;
    let app_rec = call_ok(
        Method::POST,
        format!("/api/v1/projects/{}/apps", e(&pid)),
        Some(json!({"name": "Tour web", "app_type": "web", "redirect_uris": ["https://tour.example/cb"]})),
        StatusCode::CREATED,
    )
    .await;
    let app_id = app_rec["client_id"].as_str().unwrap().to_owned();
    call_ok(Method::GET, format!("/api/v1/projects/{}/apps", e(&pid)), None, StatusCode::OK).await;
    call_ok(Method::GET, "/api/v1/apps".into(), None, StatusCode::OK).await;
    call_ok(Method::GET, format!("/api/v1/apps/{}", e(&app_id)), None, StatusCode::OK).await;
    call_ok(Method::POST, format!("/api/v1/apps/{}/secret", e(&app_id)), None, StatusCode::OK).await;

    // Tenant configuration.
    call_ok(Method::GET, "/api/v1/tenant".into(), None, StatusCode::OK).await;
    call_ok(Method::PATCH, "/api/v1/tenant".into(), Some(json!({"name": "Default"})), StatusCode::OK).await;
    call_ok(Method::GET, "/api/v1/keys".into(), None, StatusCode::OK).await;
    let dom = call_ok(Method::POST, "/api/v1/domains".into(), Some(json!({"hostname": "login.tour.example"})), StatusCode::CREATED).await;
    call_ok(Method::GET, "/api/v1/domains".into(), None, StatusCode::OK).await;
    call_ok(Method::GET, format!("/api/v1/domains/{}", e(&id(&dom))), None, StatusCode::OK).await;
    let idp = call_ok(
        Method::POST,
        "/api/v1/idps".into(),
        Some(json!({"kind": "oidc", "name": "Tour SSO", "config": {"client_id": "c", "issuer": "https://sso.tour.example"}})),
        StatusCode::CREATED,
    )
    .await;
    call_ok(Method::GET, "/api/v1/idps".into(), None, StatusCode::OK).await;
    call_ok(Method::GET, format!("/api/v1/idps/{}", e(&id(&idp))), None, StatusCode::OK).await;
    call_ok(Method::PATCH, format!("/api/v1/idps/{}", e(&id(&idp))), Some(json!({"name": "Tour single sign-on"})), StatusCode::OK).await;
    let target = call_ok(
        Method::POST,
        "/api/v1/actions/targets".into(),
        Some(json!({"name": "tour-hook", "target_type": "webhook", "endpoint": "https://hooks.tour.example/in"})),
        StatusCode::CREATED,
    )
    .await;
    for p in ["/api/v1/actions/events", "/api/v1/actions/executions", "/api/v1/actions/targets"] {
        call_ok(Method::GET, p.into(), None, StatusCode::OK).await;
    }
    call_ok(Method::GET, format!("/api/v1/actions/targets/{}", e(&id(&target))), None, StatusCode::OK).await;
    let r = raw(&app, Method::GET, "/api/v1/audit/export", &[("authorization", format!("Bearer {super_token}"))], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&r.body).lines().all(|l| serde_json::from_str::<Value>(l).is_ok()), "NDJSON");
    let (s, _) = call(&app, Method::GET, BASE, "/api/v1/openapi.json", None, None).await;
    assert_eq!(s, StatusCode::OK);

    // Platform.
    let tenants = call_ok(Method::GET, "/api/v1/system/tenants".into(), None, StatusCode::OK).await;
    let tid = tenants["tenants"][0]["id"].as_str().unwrap().to_owned();
    call_ok(Method::GET, format!("/api/v1/system/tenants/{}", e(&tid)), None, StatusCode::OK).await;
    call_ok(Method::PATCH, format!("/api/v1/system/tenants/{}", e(&tid)), Some(json!({"name": "Default"})), StatusCode::OK).await;
    call_ok(Method::GET, "/api/v1/system/impersonators".into(), None, StatusCode::OK).await;

    // Self-service, as the user in a browser session.
    let cookie = browser_sign_in(&app, BASE, "tourist", "a tourist's long password").await;
    let me = |m: Method, p: &str, body: Option<Value>| {
        let (app, cookie, p) = (app.clone(), cookie.clone(), p.to_owned());
        async move { ui_call(&app, BASE, m, &p, &cookie, body).await }
    };
    for p in ["/api/v1/me/audit", "/api/v1/me/credentials", "/api/v1/me/identities", "/api/v1/me/tokens"] {
        let r = me(Method::GET, p, None).await;
        assert_eq!(r.status, StatusCode::OK, "{p}: {}", String::from_utf8_lossy(&r.body));
    }
    let r = me(Method::POST, "/api/v1/me/verify/email", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    let r = me(Method::POST, "/api/v1/me/totp", Some(json!({}))).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let enroll = r.json();
    let code = totp_code(enroll["secret"].as_str().unwrap());
    let r = me(Method::POST, &format!("/api/v1/me/totp/{}/confirm", e(&id(&enroll))), Some(json!({"code": code}))).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let r = me(Method::POST, "/api/v1/me/recovery-codes", None).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let r = me(Method::POST, "/api/v1/me/passkeys", Some(json!({"name": "Laptop"}))).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let r = me(Method::DELETE, "/api/v1/me/sessions", None).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let _ = su;
    call_ok(Method::DELETE, format!("/api/v1/users/{}/sessions", e(&uid)), None, StatusCode::OK).await;
}

/// A tiny in-process LDAP directory: one service account and one person.
struct MockLdap {
    url: String,
    /// (dn, password) of every bind received.
    binds: Arc<Mutex<Vec<(String, String)>>>,
    /// Every search filter received.
    filters: Arc<Mutex<Vec<String>>>,
}

async fn mock_ldap() -> MockLdap {
    use futures::{SinkExt as _, StreamExt as _};
    use ldap3_proto::proto::{LdapFilter, LdapPartialAttribute, LdapSearchResultEntry};
    use ldap3_proto::{LdapCodec, ServerOps};
    const PERSON: &str = "uid=lee,ou=people,dc=example,dc=com";
    // Binds, but its entry cannot be read.
    const GHOST: &str = "uid=ghost,ou=people,dc=example,dc=com";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    let binds = Arc::new(Mutex::new(Vec::new()));
    let filters = Arc::new(Mutex::new(Vec::new()));
    let (b, f) = (binds.clone(), filters.clone());
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { return };
            let (b, f) = (b.clone(), f.clone());
            tokio::spawn(async move {
                let (r, w) = sock.into_split();
                let mut r = tokio_util::codec::FramedRead::new(r, LdapCodec::default());
                let mut w = tokio_util::codec::FramedWrite::new(w, LdapCodec::default());
                while let Some(Ok(msg)) = r.next().await {
                    let replies = match ServerOps::try_from(msg) {
                        Ok(ServerOps::SimpleBind(sbr)) => {
                            b.lock().unwrap().push((sbr.dn.clone(), sbr.pw.clone()));
                            let ok = matches!(
                                (sbr.dn.as_str(), sbr.pw.as_str()),
                                ("cn=svc,dc=example,dc=com", "service secret") | (PERSON, "lee's directory pw") | (GHOST, "ghost pw")
                            );
                            vec![if ok { sbr.gen_success() } else { sbr.gen_invalid_cred() }]
                        }
                        Ok(ServerOps::Search(lsr)) => {
                            f.lock().unwrap().push(format!("{:?}", lsr.filter));
                            let wanted =
                                |a: &str, v: &str| (a.eq_ignore_ascii_case("uid") && v == "lee") || (a.eq_ignore_ascii_case("mail") && v == "lee@corp.example");
                            let hit = match &lsr.filter {
                                LdapFilter::Or(fs) => fs.iter().any(|x| matches!(x, LdapFilter::Equality(a, v) if wanted(a, v))),
                                LdapFilter::Equality(a, v) => wanted(a, v),
                                LdapFilter::Present(_) => lsr.base == PERSON,
                                _ => false,
                            };
                            let attr = |t: &str, v: &str| LdapPartialAttribute { atype: t.into(), vals: vec![v.as_bytes().to_vec()] };
                            let mut out = Vec::new();
                            if hit {
                                out.push(lsr.gen_result_entry(LdapSearchResultEntry {
                                    dn: PERSON.into(),
                                    attributes: vec![
                                        attr("entryUUID", "5d1f0c1e-0000-4000-8000-00000000lee1"),
                                        attr("uid", "lee"),
                                        attr("mail", "lee@corp.example"),
                                        attr("cn", "Lee Directory"),
                                        attr("givenName", "Lee"),
                                        attr("sn", "Directory"),
                                    ],
                                }));
                            }
                            out.push(lsr.gen_success());
                            out
                        }
                        _ => return,
                    };
                    for m in replies {
                        if w.send(m).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    MockLdap { url, binds, filters }
}

#[tokio::test]
async fn ldap_sign_in() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let dir = mock_ldap().await;
    // Settings are validated.
    for (cfg, want) in [
        (json!({"ldap_url": "http://x", "ldap_base_dn": "dc=example,dc=com"}), "ldap_url"),
        (json!({"ldap_base_dn": "dc=example,dc=com"}), "need ldap_url"),
        (json!({"ldap_url": "not a url", "ldap_base_dn": "dc=example,dc=com"}), "not a URL"),
        (json!({"ldap_url": dir.url}), "ldap_base_dn"),
        (json!({"ldap_url": dir.url, "ldap_user_dn_template": "uid=x,dc=example,dc=com"}), "{login}"),
        (json!({"ldap_url": dir.url, "ldap_base_dn": "dc=example,dc=com", "ldap_user_filter": "uid=x"}), "ldap_user_filter"),
    ] {
        let (s, b) = call(&app, Method::POST, BASE, "/api/v1/idps", su, Some(json!({"kind": "ldap", "name": "Corp", "config": cfg}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert!(b.to_string().contains(want), "{want}: {b}");
    }
    let config = json!({
        "ldap_url": dir.url, "ldap_bind_dn": "cn=svc,dc=example,dc=com", "ldap_base_dn": "ou=people,dc=example,dc=com",
        "jit_users": true, "trust_email": true,
    });
    let (s, b) =
        call(&app, Method::POST, BASE, "/api/v1/idps", su, Some(json!({"kind": "ldap", "name": "Corp", "config": config, "client_secret": "service secret"})))
            .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["has_client_secret"], true);
    // A directory is not a button on the login page.
    let r = hraw(&app, Method::GET, BASE, "/login/start?return_to=%2Fui%2F", &[], None).await;
    let flow = query(&r.location(), "flow").unwrap();
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let (_, f) = call(&app, Method::GET, BASE, &format!("/login/flows/{flow}"), None, None).await;
    assert!(!f.to_string().contains("\"Corp\""), "{f}");

    let attempt = |login: &'static str, password: &'static str| {
        let (app, fc, flow) = (app.clone(), fc.clone(), flow.clone());
        async move {
            hraw(&app, Method::POST, BASE, &format!("/login/flows/{flow}/password"), &[("cookie", fc)], Some(json!({"username": login, "password": password})))
                .await
        }
    };
    // A wrong password, a filter injection and an empty password are refused.
    let r = attempt("lee", "wrong").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", String::from_utf8_lossy(&r.body));
    let r = attempt("*", "lee's directory pw").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let filters = dir.filters.lock().unwrap().clone();
    assert!(filters.iter().all(|f| !f.contains("Substring") && !f.contains("Present")), "the login name was escaped: {filters:?}");
    assert!(filters.iter().any(|f| f.contains("\"*\"")), "{filters:?}");
    let before = dir.binds.lock().unwrap().len();
    let r = attempt("lee", "").await;
    assert!(r.status.is_client_error());
    assert!(dir.binds.lock().unwrap()[before..].iter().all(|(_, p)| !p.is_empty()), "an empty password is never sent");
    // The service account searched; the person bound with their password.
    let binds = dir.binds.lock().unwrap().clone();
    assert!(binds.iter().any(|(d, p)| d == "cn=svc,dc=example,dc=com" && p == "service secret"));
    assert!(binds.iter().any(|(d, p)| d.starts_with("uid=lee,") && p == "wrong"));

    // The right password signs in (JIT user from the entry), by uid or mail.
    let r = attempt("lee", "lee's directory pw").await;
    assert!(r.status.is_success() || r.status.is_redirection(), "{}", String::from_utf8_lossy(&r.body));
    assert!(r.cookies().iter().any(|c| c.starts_with("__Host-oauthz_session=") && c.len() > 25), "signed in");
    let (_, users) = call(&app, Method::GET, BASE, "/api/v1/users?q=lee%40corp", su, None).await;
    assert_eq!(users["users"].as_array().unwrap().len(), 1, "{users}");
    assert_eq!(users["users"][0]["display_name"], "Lee Directory", "{users}");
    assert_eq!(users["users"][0]["email_verified"], true);
    let lee = browser_sign_in(&app, BASE, "lee@corp.example", "lee's directory pw").await;
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me", &lee, None).await;
    assert_eq!(r.json()["user"]["id"], users["users"][0]["id"], "the same account");

    let idp_id = b["id"].as_str().unwrap();
    // A service DN without its secret searches anonymously.
    let anonymous = json!({"ldap_url": dir.url, "ldap_bind_dn": "cn=svc,dc=example,dc=com", "ldap_base_dn": "ou=people,dc=example,dc=com"});
    let (s, b2) = call(&app, Method::PATCH, BASE, &format!("/api/v1/idps/{idp_id}"), su, Some(json!({"config": anonymous, "client_secret": ""}))).await;
    assert_eq!(s, StatusCode::OK, "{b2}");
    assert_eq!(b2["has_client_secret"], false, "{b2}");
    let before = dir.binds.lock().unwrap().len();
    browser_sign_in(&app, BASE, "lee", "lee's directory pw").await;
    let binds = dir.binds.lock().unwrap()[before..].to_vec();
    assert!(binds.iter().all(|(d, _)| d != "cn=svc,dc=example,dc=com"), "no service bind without its secret: {binds:?}");

    // DN-template mode: bind as the formatted DN, then read the entry.
    let template = json!({"ldap_url": dir.url, "ldap_user_dn_template": "uid={login},ou=people,dc=example,dc=com", "jit_users": true, "trust_email": true});
    let (s, b2) = call(&app, Method::PATCH, BASE, &format!("/api/v1/idps/{idp_id}"), su, Some(json!({"config": template, "client_secret": ""}))).await;
    assert_eq!(s, StatusCode::OK, "{b2}");
    let before = dir.binds.lock().unwrap().len();
    let lee2 = browser_sign_in(&app, BASE, "lee", "lee's directory pw").await;
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me", &lee2, None).await;
    assert_eq!(r.json()["user"]["id"], users["users"][0]["id"], "the same account");
    let binds = dir.binds.lock().unwrap()[before..].to_vec();
    assert!(binds.iter().all(|(d, _)| d != "cn=svc,dc=example,dc=com"), "no service bind: {binds:?}");
    // A DN-special login name is escaped, so it cannot address another entry.
    let r = hraw(&app, Method::GET, BASE, "/login/start?return_to=%2Fui%2F", &[], None).await;
    let flow = query(&r.location(), "flow").unwrap();
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = hraw(
        &app,
        Method::POST,
        BASE,
        &format!("/login/flows/{flow}/password"),
        &[("cookie", fc)],
        Some(json!({"username": "lee,ou=people", "password": "x"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(dir.binds.lock().unwrap().iter().any(|(d, _)| d.starts_with("uid=lee\\,ou\\=people,")), "{:?}", dir.binds.lock().unwrap());
}

/// LDAP sign-in with outbound client TLS configured, an ID attribute the
/// entry lacks (the DN identifies the account), and a stored URL that no
/// longer parses (that directory signs nobody in).
#[tokio::test]
async fn ldap_sign_in_edges() {
    let ca = std::env::temp_dir().join(format!("oauthz-ldap-ca-{}.crt", std::process::id()));
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    std::fs::write(&ca, p.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap().pem()).unwrap();
    let ca_file = ca.clone();
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) =
        setup_with(move |c| c.client_tls = oauthz_server::config::ClientTlsFiles { ca_file: Some(ca_file), cert_file: None, key_file: None }).await
    else {
        return;
    };
    let _ = std::fs::remove_file(&ca);
    assert!(state.client_tls.config(None).is_ok());
    let dir = mock_ldap().await;
    let config = json!({
        "ldap_url": dir.url, "ldap_user_dn_template": "uid={login},ou=people,dc=example,dc=com", "ldap_id_attribute": "employeeNumber",
        "jit_users": true, "trust_email": true,
    });
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/idps", Some(&super_token), Some(json!({"kind": "ldap", "name": "Corp", "config": config}))).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let lee = browser_sign_in(&app, BASE, "lee", "lee's directory pw").await;
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/me", &lee, None).await;
    assert_eq!(r.status, StatusCode::OK);
    let subject: String = sqlx::query_scalar("SELECT external_sub FROM user_identities").fetch_one(&state.db).await.unwrap();
    assert_eq!(subject, "uid=lee,ou=people,dc=example,dc=com", "without the ID attribute, the entry's DN is its identity");

    let refused = |login: &'static str, password: &'static str| {
        let app = app.clone();
        async move {
            let r = hraw(&app, Method::GET, BASE, "/login/start?return_to=%2Fui%2F", &[], None).await;
            let flow = query(&r.location(), "flow").unwrap();
            let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
            hraw(&app, Method::POST, BASE, &format!("/login/flows/{flow}/password"), &[("cookie", fc)], Some(json!({"username": login, "password": password})))
                .await
                .status
        }
    };
    assert_eq!(refused("ghost", "ghost pw").await, StatusCode::UNAUTHORIZED, "a bind whose entry cannot be read signs nobody in");
    // A service secret that no longer opens fails the step instead of skipping the directory.
    sqlx::query("UPDATE identity_providers SET client_secret_sealed = '\\x00'").execute(&state.db).await.unwrap();
    assert_eq!(refused("lee", "lee's directory pw").await, StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("UPDATE identity_providers SET client_secret_sealed = NULL").execute(&state.db).await.unwrap();

    sqlx::query("UPDATE identity_providers SET config = jsonb_set(config, '{ldap_url}', '\"not a url\"')").execute(&state.db).await.unwrap();
    // The right password: only the broken address keeps lee out.
    assert_eq!(refused("lee", "lee's directory pw").await, StatusCode::UNAUTHORIZED, "a directory that cannot be reached signs nobody in");
}

/// Where private outbound targets are not allowed, a directory is used only
/// over TLS (ldaps:// or StartTLS) and at a public address; any other is
/// skipped at sign-in, so it signs nobody in.
#[tokio::test]
async fn ldap_directories_must_be_public_and_encrypted() {
    let Some(Ctx { app, super_token, _guard: _g, .. }) = setup_with(|c| c.allow_private_outbound = false).await else { return };
    let dir = mock_ldap().await;
    let plain = dir.url.clone();
    let tls = dir.url.replacen("ldap://", "ldaps://", 1);
    for (url, start_tls) in [(plain.clone(), false), (tls, false), (plain, true)] {
        let config =
            json!({"ldap_url": url, "ldap_start_tls": start_tls, "ldap_user_dn_template": "uid={login},ou=people,dc=example,dc=com", "jit_users": true});
        let (s, b) = call(&app, Method::POST, BASE, "/api/v1/idps", Some(&super_token), Some(json!({"kind": "ldap", "name": "Corp", "config": config}))).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        let r = hraw(&app, Method::GET, BASE, "/login/start?return_to=%2Fui%2F", &[], None).await;
        let flow = query(&r.location(), "flow").unwrap();
        let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
        let body = json!({"username": "lee", "password": "lee's directory pw"});
        let r = hraw(&app, Method::POST, BASE, &format!("/login/flows/{flow}/password"), &[("cookie", fc)], Some(body)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{url} (StartTLS {start_tls})");
        let (s, _) = call(&app, Method::DELETE, BASE, &format!("/api/v1/idps/{}", b["id"].as_str().unwrap()), Some(&super_token), None).await;
        assert!(s.is_success());
    }
    assert!(dir.binds.lock().unwrap().is_empty(), "the directory was never contacted: {:?}", dir.binds.lock().unwrap());
}

// --- Built-in TLS -------------------------------------------------------------

struct TlsReply {
    status: u16,
    body: String,
    /// The server's leaf certificate (DER).
    leaf: Vec<u8>,
    alpn: Option<Vec<u8>>,
}

fn roots_of(pems: &[&str]) -> Arc<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for pem in pems {
        use rustls::pki_types::pem::PemObject as _;
        for c in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
    }
    Arc::new(roots)
}

/// A TLS client connection to `addr` with server name `sni`, verifying the
/// server's certificate against `roots`.
async fn tls_connect(
    addr: std::net::SocketAddr,
    sni: &str,
    alpn: &[&[u8]],
    roots: Arc<rustls::RootCertStore>,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).map_err(|e| e.to_string())?;
    tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(|e| e.to_string())
}

/// One HTTP/1.1 GET over a verified TLS connection.
async fn tls_get(addr: std::net::SocketAddr, sni: &str, alpn: &[&[u8]], roots: Arc<rustls::RootCertStore>, host: &str, path: &str) -> Result<TlsReply, String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut s = tls_connect(addr, sni, alpn, roots).await?;
    let (_, conn) = s.get_ref();
    let leaf = conn.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec()).unwrap_or_default();
    let negotiated = conn.alpn_protocol().map(<[u8]>::to_vec);
    if negotiated.as_deref() == Some(b"h2") {
        return Ok(TlsReply { status: 0, body: String::new(), leaf, alpn: negotiated });
    }
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text.get(9..12).and_then(|c| c.parse().ok()).ok_or_else(|| format!("no HTTP response: {text:?}"))?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_owned()).unwrap_or_default();
    Ok(TlsReply { status, body, leaf, alpn: negotiated })
}

/// One HTTP/1.1 GET with a different upstream Host and forwarded public host.
async fn tls_get_with_forwarded_host(
    addr: std::net::SocketAddr,
    sni: &str,
    roots: Arc<rustls::RootCertStore>,
    host: &str,
    forwarded_host: &str,
    path: &str,
) -> Result<(u16, String), String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut s = tls_connect(addr, sni, &[b"http/1.1"], roots).await?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Host: {forwarded_host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    let text = String::from_utf8_lossy(&buf);
    let status = text.get(9..12).and_then(|c| c.parse().ok()).ok_or_else(|| format!("no HTTP response: {text:?}"))?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_owned()).unwrap_or_default();
    Ok((status, body))
}

fn san_dns(der: &[u8]) -> Vec<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
    cert.subject_alternative_name()
        .unwrap()
        .map(|s| {
            s.value
                .general_names
                .iter()
                .filter_map(|n| if let x509_parser::extensions::GeneralName::DNSName(d) = n { Some((*d).to_owned()) } else { None })
                .collect()
        })
        .unwrap_or_default()
}

async fn start_tls(state: &oauthz_server::AppState, source: oauthz_server::tls::CertSource) -> (std::net::SocketAddr, Arc<oauthz_server::tls::Tls>) {
    start_tls_with(state, source, Default::default()).await
}

async fn start_tls_with(
    state: &oauthz_server::AppState,
    source: oauthz_server::tls::CertSource,
    client_certs: oauthz_server::tls::ClientCerts,
) -> (std::net::SocketAddr, Arc<oauthz_server::tls::Tls>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls = oauthz_server::tls::Tls::new(state.clone(), oauthz_server::tls::TlsSettings { listen: addr, source, client_certs }).unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(tls.clone().serve(listener, oauthz_server::app(state.clone()), stopped));
    (addr, tls)
}

#[tokio::test]
async fn builtin_tls_serving_and_refusals() {
    use oauthz_server::tls::CertSource;
    let Ctx { mut state, _guard, .. } = skip_without_db!();
    Arc::make_mut(&mut state.config).trust_proxy_headers = true;
    // A fixed certificate, served for every host.
    let key = rcgen::KeyPair::generate().unwrap();
    const ACME: &str = "acme.auth.example.com";
    const INTERNAL: &str = "oauthz.wizmodo.svc.cluster.local";
    let cert =
        rcgen::CertificateParams::new(vec![BASE.to_owned(), ACME.to_owned(), INTERNAL.to_owned(), "127.0.0.1".to_owned()]).unwrap().self_signed(&key).unwrap();
    let (cert_file, key_file) = (_guard.dir.join("tls.pem"), _guard.dir.join("tls-key.pem"));
    // A second tenant, so routing by SNI differs from the default tenant.
    sqlx::query("INSERT INTO tenants (id, slug, name, branding) VALUES ($1, 'acme', 'Acme', '{}')")
        .bind(TenantId::generate().to_string())
        .execute(&state.db)
        .await
        .unwrap();
    std::fs::write(&cert_file, cert.pem()).unwrap();
    std::fs::write(&key_file, key.serialize_pem()).unwrap();
    let roots = roots_of(&[&cert.pem()]);
    let (addr, _) = start_tls(&state, CertSource::Files { cert: cert_file, key: key_file }).await;
    // HTTP/2 is offered by ALPN.
    let r = tls_get(addr, BASE, &[b"h2", b"http/1.1"], roots.clone(), BASE, "/").await.unwrap();
    assert_eq!(r.alpn.as_deref(), Some(&b"h2"[..]));
    let r = tls_get(addr, BASE, &[b"http/1.1"], roots.clone(), BASE, "/.well-known/openid-configuration").await.unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains(&format!("\"issuer\":\"https://{BASE}\"")), "{}", r.body);
    assert_eq!(r.leaf, cert.der().to_vec());
    // The Host must name the TLS server name.
    let r = tls_get(addr, BASE, &[b"http/1.1"], roots.clone(), "other.example.org", "/healthz").await.unwrap();
    assert_eq!(r.status, 421);
    // A trusted gateway may use its internal Host while preserving the
    // public authority in X-Forwarded-Host.
    let (status, body) = tls_get_with_forwarded_host(addr, INTERNAL, roots.clone(), INTERNAL, ACME, "/.well-known/openid-configuration").await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&format!("\"issuer\":\"https://{ACME}\"")), "{body}");
    let r = tls_get(addr, BASE, &[b"http/1.1"], roots.clone(), &format!("{BASE}:443"), "/healthz").await.unwrap();
    assert_eq!(r.status, 200);
    // Deployments that do not trust proxy headers keep the TLS Host/SNI check.
    let mut untrusted_proxy_state = state.clone();
    Arc::make_mut(&mut untrusted_proxy_state.config).trust_proxy_headers = false;
    let (untrusted_proxy_addr, _) =
        start_tls(&untrusted_proxy_state, CertSource::Files { cert: _guard.dir.join("tls.pem"), key: _guard.dir.join("tls-key.pem") }).await;
    let r = tls_get(untrusted_proxy_addr, BASE, &[b"http/1.1"], roots.clone(), BASE, "/healthz").await.unwrap();
    assert_eq!(r.status, 200);
    // A client connecting by address sends no SNI: the Host alone routes it.
    let r = tls_get(addr, "127.0.0.1", &[b"http/1.1"], roots.clone(), BASE, "/healthz").await.unwrap();
    assert_eq!(r.status, 200);
    // Without a usable Host (none, or one that isn't text), the request is
    // for the name in SNI.
    for (sni, head) in [(BASE, &b""[..]), (ACME, &b""[..]), (ACME, &b"Host: caf\xe9.example\r\n"[..])] {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut s = tls_connect(addr, sni, &[b"http/1.1"], roots.clone()).await.unwrap();
        s.write_all(&[&b"GET /.well-known/openid-configuration HTTP/1.0\r\n"[..], head, b"\r\n"].concat()).await.unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.0 200") && text.contains(&format!("\"issuer\":\"https://{sni}\"")), "{text}");
    }
    // The post-quantum strict policy (the default): TLS 1.3 with ML-KEM key
    // exchange and 256-bit ciphers; TLS 1.2 and classical-only clients are refused.
    {
        use rustls::crypto::aws_lc_rs as aws;
        let client = |provider: rustls::crypto::CryptoProvider, versions: &[&'static rustls::SupportedProtocolVersion]| {
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth()
        };
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from(BASE.to_owned()).unwrap();
        let s = tokio_rustls::TlsConnector::from(Arc::new(client(aws::default_provider(), rustls::ALL_VERSIONS))).connect(name, tcp).await.unwrap();
        let conn = s.get_ref().1;
        assert_eq!(conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(conn.negotiated_key_exchange_group().map(|g| g.name()), Some(rustls::NamedGroup::X25519MLKEM768));
        assert_eq!(conn.negotiated_cipher_suite().map(|c| c.suite()), Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384));
        assert_eq!(tls_get_with(addr, client(aws::default_provider(), rustls::ALL_VERSIONS), BASE, "/healthz").await, Ok(200));
        assert!(tls_get_with(addr, client(aws::default_provider(), &[&rustls::version::TLS12]), BASE, "/healthz").await.is_err());
        let classical = rustls::crypto::CryptoProvider { kx_groups: vec![aws::kx_group::X25519, aws::kx_group::SECP256R1], ..aws::default_provider() };
        assert!(tls_get_with(addr, client(classical, rustls::ALL_VERSIONS), BASE, "/healthz").await.is_err());
        let aes128 = rustls::crypto::CryptoProvider { cipher_suites: vec![aws::cipher_suite::TLS13_AES_128_GCM_SHA256], ..aws::default_provider() };
        assert!(tls_get_with(addr, client(aes128, rustls::ALL_VERSIONS), BASE, "/healthz").await.is_err());
    }

    // ACME: hosts this server does not serve never reach the CA …
    let unreachable = CertSource::Acme { directory: "https://127.0.0.1:9/directory".into(), contact: None, ca_file: None };
    let (addr, _) = start_tls(&state, unreachable).await;
    assert!(tls_get(addr, "unknown.example.org", &[], roots.clone(), "unknown.example.org", "/").await.is_err());
    let leases: i64 = sqlx::query_scalar("SELECT count(*) FROM acme_leases").fetch_one(&state.db).await.unwrap();
    assert_eq!(leases, 0, "no order for a host that is not served");
    // … a challenge connection without a pending order is refused …
    assert!(tls_connect(addr, BASE, &[b"acme-tls/1"], roots.clone()).await.is_err());
    // … and a failed order backs off instead of retrying on every connection.
    assert!(tls_get(addr, BASE, &[], roots.clone(), BASE, "/").await.is_err());
    let (failures, error): (i32, Option<String>) =
        sqlx::query_as("SELECT failures, last_error FROM acme_leases WHERE host = $1").bind(BASE).fetch_one(&state.db).await.unwrap();
    assert_eq!(failures, 1);
    assert!(error.is_some_and(|e| e.contains("ACME")));
    let t = std::time::Instant::now();
    assert!(tls_get(addr, BASE, &[], roots.clone(), BASE, "/").await.is_err());
    assert!(t.elapsed() < std::time::Duration::from_secs(5), "backing off answers at once");
    let failures: i32 = sqlx::query_scalar("SELECT failures FROM acme_leases WHERE host = $1").bind(BASE).fetch_one(&state.db).await.unwrap();
    assert_eq!(failures, 1, "no second order while backing off");

    // The plain listener redirects to HTTPS, except health and metrics.
    let plain = oauthz_server::app(state.clone()).layer(axum::middleware::from_fn(|req, next| {
        oauthz_server::tls::redirect_to_https(8443, std::sync::Arc::new(oauthz_server::paths::Routes::default()), req, next)
    }));
    let r = hraw(&plain, Method::GET, BASE, "/login/start?x=1", &[], None).await;
    assert_eq!(r.status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(r.headers["location"], format!("https://{BASE}:8443/login/start?x=1").as_str());
    assert_eq!(hraw(&plain, Method::GET, BASE, "/healthz", &[], None).await.status, StatusCode::OK);
}

/// One HTTP/1.1 GET with a caller-built client configuration; `Err` when
/// the handshake fails or the server closes without an HTTP answer.
async fn tls_get_with(addr: std::net::SocketAddr, cfg: rustls::ClientConfig, host: &str, path: &str) -> Result<u16, String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(|e| e.to_string())?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    text.get(9..12).and_then(|c| c.parse().ok()).ok_or_else(|| format!("no HTTP response: {text:?}"))
}

/// Mutual TLS: with a client CA configured, the TLS listener serves only
/// clients presenting a certificate from that CA, and the outbound client
/// configuration (`OAUTHZ_CLIENT_TLS_*`) presents its certificate.
#[tokio::test]
async fn mtls_requires_a_client_certificate_from_the_ca() {
    use oauthz_server::tls::CertSource;
    let Ctx { state, _guard, .. } = skip_without_db!();
    let dir = &_guard.dir;
    let ca = |cn: &str| {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
        rcgen::CertifiedIssuer::self_signed(p, rcgen::KeyPair::generate().unwrap()).unwrap()
    };
    let leaf = |issuer: &rcgen::CertifiedIssuer<'_, rcgen::KeyPair>, names: Vec<String>, usage: rcgen::ExtendedKeyUsagePurpose, file: &str| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(names).unwrap();
        p.extended_key_usages = vec![usage];
        let cert = p.signed_by(&key, issuer).unwrap();
        let (c, k) = (dir.join(format!("{file}.crt")), dir.join(format!("{file}.key")));
        std::fs::write(&c, cert.pem()).unwrap();
        std::fs::write(&k, key.serialize_pem()).unwrap();
        (c, k)
    };
    let (trusted, rogue) = (ca("oauthz test CA"), ca("someone else"));
    let ca_file = dir.join("ca.crt");
    std::fs::write(&ca_file, trusted.pem()).unwrap();
    let (server_crt, server_key) = leaf(&trusted, vec![BASE.to_owned()], rcgen::ExtendedKeyUsagePurpose::ServerAuth, "server");
    let (client_crt, client_key) = leaf(&trusted, vec!["client.example".to_owned()], rcgen::ExtendedKeyUsagePurpose::ClientAuth, "client");
    let (rogue_crt, rogue_key) = leaf(&rogue, vec!["client.example".to_owned()], rcgen::ExtendedKeyUsagePurpose::ClientAuth, "rogue");
    let (addr, _) =
        start_tls_with(&state, CertSource::Files { cert: server_crt, key: server_key }, oauthz_server::tls::ClientCerts::Required(ca_file.clone())).await;

    let client = |cert: Option<(&std::path::PathBuf, &std::path::PathBuf)>| {
        let files =
            oauthz_server::config::ClientTlsFiles { ca_file: Some(ca_file.clone()), cert_file: cert.map(|c| c.0.clone()), key_file: cert.map(|c| c.1.clone()) };
        oauthz_server::client_tls::ClientTls::load(&files, oauthz_tls::Policy::default()).unwrap().config(None).unwrap()
    };
    // The outbound configuration trusts the extra CA and presents its certificate.
    assert_eq!(tls_get_with(addr, client(Some((&client_crt, &client_key))), BASE, "/readyz").await, Ok(200));
    // No client certificate, or one from another CA: no HTTP answer.
    let e = tls_get_with(addr, client(None), BASE, "/readyz").await.unwrap_err();
    assert!(e.to_lowercase().contains("certificate"), "{e}");
    let e = tls_get_with(addr, client(Some((&rogue_crt, &rogue_key))), BASE, "/readyz").await.unwrap_err();
    assert!(e.to_lowercase().contains("certificate") || e.contains("UnknownCA") || e.contains("BadCertificate"), "{e}");
    // A mismatched certificate and key are refused at start-up.
    let mismatched = oauthz_server::config::ClientTlsFiles { ca_file: None, cert_file: Some(client_crt.clone()), key_file: Some(rogue_key) };
    assert!(oauthz_server::client_tls::ClientTls::load(&mismatched, oauthz_tls::Policy::default()).is_err());
    // Unreadable or malformed files name the setting and the file.
    let load_err = |files: oauthz_server::config::ClientTlsFiles| {
        format!("{:#}", oauthz_server::client_tls::ClientTls::load(&files, oauthz_tls::Policy::default()).unwrap_err())
    };
    let (garbled, garbage) = (dir.join("garbled.crt"), dir.join("garbage.key"));
    std::fs::write(&garbled, "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n").unwrap();
    std::fs::write(&garbage, "not a key").unwrap();
    let e = load_err(oauthz_server::config::ClientTlsFiles { ca_file: Some(garbled.clone()), cert_file: None, key_file: None });
    assert!(e.contains("OAUTHZ_CLIENT_TLS_CA_FILE") && e.contains("garbled.crt"), "{e}");
    let pair = |key: std::path::PathBuf| oauthz_server::config::ClientTlsFiles { ca_file: None, cert_file: Some(client_crt.clone()), key_file: Some(key) };
    let e = load_err(pair(dir.join("missing.key")));
    assert!(e.contains("OAUTHZ_CLIENT_TLS_KEY_FILE: cannot read"), "{e}");
    let e = load_err(pair(garbage));
    assert!(e.contains("OAUTHZ_CLIENT_TLS_KEY_FILE") && e.contains("garbage.key"), "{e}");
}

/// REQ-MTLS-010: with `OAUTHZ_MTLS=optional` the listener asks for a client
/// certificate, accepts any (or none), and hands it to OAuth client
/// authentication (`self_signed_tls_client_auth` here).
#[tokio::test]
async fn mtls_optional_listener_passes_client_certificates_to_oauth() {
    use oauthz_server::tls::CertSource;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let Ctx { app, state, super_token, _guard, .. } = skip_without_db!();
    let dir = &_guard.dir;
    let write = |name: &str, names: Vec<String>| {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(names).unwrap().self_signed(&key).unwrap();
        let (c, k) = (dir.join(format!("{name}.crt")), dir.join(format!("{name}.key")));
        std::fs::write(&c, cert.pem()).unwrap();
        std::fs::write(&k, key.serialize_pem()).unwrap();
        (c, k, cert.der().to_vec())
    };
    let (server_crt, server_key, _) = write("server", vec![BASE.to_owned()]);
    let (client_crt, client_key, client_der) = write("client", vec!["client.example".to_owned()]);
    let (addr, _) = start_tls_with(&state, CertSource::Files { cert: server_crt.clone(), key: server_key }, oauthz_server::tls::ClientCerts::Optional).await;

    let (s, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", Some(&super_token), Some(json!({"slug": "corp", "name": "Corp"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", Some(&super_token), Some(json!({"org_id": org["id"], "slug": "p", "name": "P"}))).await;
    use base64::Engine as _;
    let x5c = base64::engine::general_purpose::STANDARD.encode(&client_der);
    let (s, a) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
        Some(&super_token),
        Some(json!({"name": "svc", "app_type": "service", "token_endpoint_auth_method": "self_signed_tls_client_auth",
            "tls_client_certificate_bound_access_tokens": true, "jwks": {"keys": [{"kty": "EC", "x5c": [x5c]}]}})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let id = a["client_id"].as_str().unwrap().to_owned();

    let post = |cert: bool| {
        let files = oauthz_server::config::ClientTlsFiles {
            ca_file: Some(server_crt.clone()),
            cert_file: cert.then(|| client_crt.clone()),
            key_file: cert.then(|| client_key.clone()),
        };
        let cfg = oauthz_server::client_tls::ClientTls::load(&files, oauthz_tls::Policy::default()).unwrap().config(None).unwrap();
        let body = format!("grant_type=client_credentials&client_id={id}");
        async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from(BASE.to_owned()).unwrap();
            let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap();
            let req = format!(
                "POST /oauth/token HTTP/1.1\r\nHost: {BASE}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            String::from_utf8_lossy(&buf).to_string()
        }
    };
    let reply = post(true).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let token = reply.split("\"access_token\":\"").nth(1).and_then(|r| r.split('"').next()).unwrap();
    assert_eq!(jwt_claims(token)["cnf"]["x5t#S256"], json!(oauthz_oidc::mtls::thumbprint(&client_der)));
    // Without a certificate the handshake succeeds, and the client cannot authenticate.
    let reply = post(false).await;
    assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
}

/// A DNS server answering every A query with 127.0.0.1 (for Pebble).
async fn loopback_dns() -> std::net::SocketAddr {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else { return };
            if n < 17 {
                continue;
            }
            // The question ends after the name's zero byte, then type and class.
            let Some(end) = buf[12..n].iter().position(|b| *b == 0).map(|p| 12 + p + 5) else { continue };
            if end > n {
                continue;
            }
            let a = u16::from_be_bytes([buf[end - 4], buf[end - 3]]) == 1;
            let mut out = buf[..end].to_vec();
            out[2] = 0x81;
            out[3] = 0x80;
            out[6..8].copy_from_slice(&[0, u8::from(a)]);
            out[8..12].copy_from_slice(&[0, 0, 0, 0]);
            if a {
                out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            let _ = sock.send_to(&out, from).await;
        }
    });
    addr
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Issues, serves and renews a certificate from Pebble (Let's Encrypt's
/// test CA), validated with TLS-ALPN-01 on the TLS listener. Needs the
/// Pebble binary in `OAUTHZ_TEST_PEBBLE`.
#[tokio::test]
async fn builtin_tls_acme_issuance_with_pebble() {
    let Some(pebble) = std::env::var("OAUTHZ_TEST_PEBBLE").ok() else {
        eprintln!("OAUTHZ_TEST_PEBBLE not set; skipping");
        return;
    };
    let Ctx { state, _guard, .. } = skip_without_db!();
    // Pebble's own HTTPS certificate, trusted for its directory.
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let cert = params.self_signed(&key).unwrap();
    let dir = &_guard.dir;
    std::fs::write(dir.join("pebble.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("pebble-key.pem"), key.serialize_pem()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (acme_port, mgmt_port) = (free_port(), free_port());
    let config = json!({"pebble": {
        "listenAddress": format!("127.0.0.1:{acme_port}"), "managementListenAddress": format!("127.0.0.1:{mgmt_port}"),
        "certificate": dir.join("pebble.pem"), "privateKey": dir.join("pebble-key.pem"),
        "httpPort": free_port(), "tlsPort": addr.port(), "ocspResponderURL": "", "externalAccountBindingRequired": false,
    }});
    std::fs::write(dir.join("pebble.json"), config.to_string()).unwrap();
    let dns = loopback_dns().await;
    let mut child = tokio::process::Command::new(pebble)
        .args(["-config", dir.join("pebble.json").to_str().unwrap(), "-dnsserver", &dns.to_string()])
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        .env("PEBBLE_AUTHZREUSE", "0")
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("start pebble");
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", mgmt_port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // The root Pebble issues under, from its management interface.
    let mgmt: std::net::SocketAddr = format!("127.0.0.1:{mgmt_port}").parse().unwrap();
    let r = tls_get(mgmt, "localhost", &[b"http/1.1"], roots_of(&[&cert.pem()]), "localhost", "/roots/0").await.unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let issuing_root = r.body;

    let source = oauthz_server::tls::CertSource::Acme {
        directory: format!("https://127.0.0.1:{acme_port}/dir"),
        contact: Some("ops@example.com".into()),
        ca_file: Some(dir.join("pebble.pem")),
    };
    let tls = oauthz_server::tls::Tls::new(state.clone(), oauthz_server::tls::TlsSettings { listen: addr, source, client_certs: Default::default() }).unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(tls.clone().serve(listener, oauthz_server::app(state.clone()), stopped));

    // The first connection orders the certificate and is served with it;
    // it verifies against Pebble's root for this host name.
    let roots = roots_of(&[&issuing_root]);
    let r = tls_get(addr, BASE, &[b"http/1.1"], roots.clone(), BASE, "/.well-known/openid-configuration").await.unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(san_dns(&r.leaf), vec![BASE.to_owned()]);
    let (chain, sealed): (String, Vec<u8>) =
        sqlx::query_as("SELECT chain_pem, key_sealed FROM tls_certificates WHERE host = $1").bind(BASE).fetch_one(&state.db).await.unwrap();
    assert!(chain.contains("BEGIN CERTIFICATE"));
    assert!(!String::from_utf8_lossy(&sealed).contains("PRIVATE KEY"), "the key is sealed");
    let challenges: i64 = sqlx::query_scalar("SELECT count(*) FROM acme_challenges").fetch_one(&state.db).await.unwrap();
    assert_eq!(challenges, 0, "challenge certificates are removed");
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM acme_accounts").fetch_one(&state.db).await.unwrap();
    assert_eq!(accounts, 1);

    // Due for renewal: a new certificate replaces it (same account).
    sqlx::query("UPDATE tls_certificates SET not_after = now() + interval '10 days'").execute(&state.db).await.unwrap();
    assert_eq!(tls.renew_due().await.unwrap(), (1, 0));
    let (new_chain, not_after): (String, time::OffsetDateTime) =
        sqlx::query_as("SELECT chain_pem, not_after FROM tls_certificates WHERE host = $1").bind(BASE).fetch_one(&state.db).await.unwrap();
    assert_ne!(new_chain, chain);
    assert!(not_after > time::OffsetDateTime::now_utc() + time::Duration::days(30));
    let r = tls_get(addr, BASE, &[b"http/1.1"], roots, BASE, "/healthz").await.unwrap();
    assert_eq!(r.status, 200);
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM acme_accounts").fetch_one(&state.db).await.unwrap();
    assert_eq!(accounts, 1);
    let _ = stop.send(true);
    let _ = child.kill().await;
}

#[tokio::test]
async fn remapped_routes_are_served_and_advertised() {
    let dir = std::env::temp_dir().join(format!("oauthz-ui-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), r#"<!doctype html><head><script src="/ui/assets/app-1.js"></script></head><div id=root></div>"#).unwrap();
    std::fs::write(dir.join("assets/app-1.js"), "console.log(1)").unwrap();
    let ui = dir.clone();
    let routes = oauthz_server::paths::Routes::new(
        [("token", "/connect/token"), ("jwks", "/keys"), ("api", "/manage"), ("login", "/auth"), ("ui", "/portal")].map(|(a, b)| (a.to_owned(), b.to_owned())),
    )
    .unwrap();
    let Some(Ctx { app, super_token, _guard: _g, .. }) = setup_with(move |c| {
        c.ui_dir = Some(ui);
        c.routes = routes;
    })
    .await
    else {
        return;
    };
    let su = Some(super_token.as_str());

    // Discovery advertises the public paths.
    let (s, d) = get(&app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d["token_endpoint"], format!("https://{BASE}/connect/token"));
    assert_eq!(d["jwks_uri"], format!("https://{BASE}/keys"));
    assert_eq!(d["authorization_endpoint"], format!("https://{BASE}/oauth/authorize"), "unmapped routes keep their defaults");
    let r = raw(&app, Method::GET, "/keys", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);

    // The API answers on its public prefix and on the internal one.
    let (s, _) = call(&app, Method::GET, BASE, "/manage/me", su, None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, Method::GET, BASE, "/api/v1/me", su, None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, org) = call(&app, Method::POST, BASE, "/manage/orgs", su, Some(json!({"slug": "acme", "name": "Acme"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{org}");
    let (_, proj) = call(&app, Method::POST, BASE, "/manage/projects", su, Some(json!({"org_id": org["id"], "slug": "p", "name": "P"}))).await;
    let (s, svc) = call(
        &app,
        Method::POST,
        BASE,
        &format!("/manage/projects/{}/apps", proj["id"].as_str().unwrap()),
        su,
        Some(json!({"name": "Svc", "app_type": "service", "allowed_scopes": ["reports:read"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{svc}");
    let cc = raw(
        &app,
        Method::POST,
        "/connect/token",
        &[("content-type", FORM.into())],
        Some(enc(&[
            ("grant_type", "client_credentials"),
            ("client_id", svc["client_id"].as_str().unwrap()),
            ("client_secret", svc["client_secret"].as_str().unwrap()),
            ("scope", "reports:read"),
        ])),
    )
    .await;
    assert_eq!(cc.status, StatusCode::OK);
    assert!(cc.json()["access_token"].is_string());

    // Sign-in starts on the public login path, scopes its flow cookie to
    // it and sends the browser to the hosted UI on its public path.
    let r = raw(&app, Method::GET, "/auth/start?return_to=%2Fportal%2Faccount", &[], None).await;
    assert!(r.status.is_redirection(), "{}", r.status);
    let loc = r.headers["location"].to_str().unwrap().to_owned();
    assert!(loc.starts_with("/portal/login?flow="), "{loc}");
    let flow_cookie = r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_owned()).find(|c| c.contains("Path=")).unwrap_or_default();
    assert!(flow_cookie.contains("Path=/auth"), "{flow_cookie}");

    // The root and the UI shell use the public UI path, and the shell tells
    // the UI where everything lives.
    let r = raw(&app, Method::GET, "/", &[], None).await;
    assert_eq!(r.location().path(), "/portal/");
    let r = raw(&app, Method::GET, "/portal/account", &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    let html = String::from_utf8_lossy(&r.body).into_owned();
    assert!(html.contains(r#"src="/portal/assets/app-1.js""#), "{html}");
    assert!(html.contains(r#"<meta name="oauthz-routes""#) && html.contains("/manage") && html.contains("/portal"), "{html}");
    let r = raw(&app, Method::GET, "/portal/assets/app-1.js", &[], None).await;
    assert_eq!(r.status, StatusCode::OK, "assets are served on the public UI path");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn audit_events_stream_to_jsonl_sinks() {
    use tokio::io::AsyncBufReadExt;
    // HTTP receiver: records each body (gunzipped) with its headers.
    let bodies: Arc<Mutex<Vec<(axum::http::HeaderMap, String)>>> = Arc::default();
    let b2 = bodies.clone();
    let app_rx = axum::Router::new().route(
        "/ingest",
        axum::routing::post(move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
            let b2 = b2.clone();
            async move {
                let text = if headers.get("content-encoding").is_some_and(|v| v == "gzip") {
                    use std::io::Read;
                    let mut s = String::new();
                    flate2::read::GzDecoder::new(&body[..]).read_to_string(&mut s).unwrap();
                    s
                } else {
                    String::from_utf8(body.to_vec()).unwrap()
                };
                b2.lock().unwrap().push((headers, text));
                StatusCode::ACCEPTED
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app_rx).await.unwrap() });
    // TCP receiver: collects lines.
    let tcp_lines: Arc<Mutex<Vec<String>>> = Arc::default();
    let t2 = tcp_lines.clone();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, _) = l.accept().await.unwrap();
            let t2 = t2.clone();
            tokio::spawn(async move {
                let mut lines = tokio::io::BufReader::new(sock).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    t2.lock().unwrap().push(line);
                }
            });
        }
    });
    // A port nothing listens on.
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let file = std::env::temp_dir().join(format!("oauthz-audit-{}.jsonl", uuid::Uuid::new_v4()));
    let sinks = format!(
        r#"[{{"name":"siem","type":"http","url":"http://{http_addr}/ingest","headers":{{"Authorization":"Bearer sink-token"}},"gzip":true}},
            {{"name":"vector","type":"tcp","address":"{tcp_addr}","event_types":["org.*"],"batch_size":1}},
            {{"name":"disk","type":"file","path":"{}","exclude_event_types":["org.*"],"omit_fields":["ip","user_agent"]}},
            {{"name":"down","type":"http","url":"http://{dead}/x"}}]"#,
        file.display()
    );
    let parsed = oauthz_server::audit_stream::parse(&sinks).unwrap();
    let Some(Ctx { app, state, super_token, _guard: _g, .. }) = setup_with(move |c| c.audit_sinks = parsed).await else {
        return;
    };
    let su = Some(super_token.as_str());
    let (s, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "streamed", "name": "Streamed"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "streamed-user", "password": "a long enough password"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, stored) = call(&app, Method::GET, BASE, "/api/v1/audit?limit=500", su, None).await;
    let stored_full = stored.clone();
    let stored: Vec<String> = stored["events"].as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap().to_owned()).collect();

    let mut ds: Vec<_> = state.config.audit_sinks.iter().cloned().map(|k| oauthz_server::audit_stream::Deliverer::new(k, &state.client_tls).unwrap()).collect();
    for d in ds.iter_mut().filter(|d| d.sink.name != "down") {
        assert!(d.drain(&state).await.unwrap() >= 2, "{}", d.sink.name);
    }
    // A sink that is down keeps its events queued, and does not hold up the others.
    let down = ds.iter_mut().find(|d| d.sink.name == "down").unwrap();
    assert!(down.deliver_once(&state).await.is_err());
    assert!(oauthz_store::audit::stream::backlog(&state.db, "down").await.unwrap() >= 2);
    assert_eq!(oauthz_store::audit::stream::backlog(&state.db, "siem").await.unwrap(), 0);

    // HTTP: every stored event, as gzipped JSON Lines with the configured header.
    let got = bodies.lock().unwrap().clone();
    assert!(!got.is_empty());
    assert_eq!(got[0].0["authorization"], "Bearer sink-token");
    assert_eq!(got[0].0["content-type"], "application/x-ndjson");
    let http_events: Vec<Value> = got.iter().flat_map(|(_, b)| b.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).collect::<Vec<_>>()).collect();
    for id in &stored {
        assert!(http_events.iter().any(|e| e["id"] == id.as_str()), "{id} was not streamed: {stored_full}");
    }
    let created = http_events.iter().find(|e| e["event_type"] == "org.created").unwrap();
    assert_eq!(created["kind"], "oauthz.audit");
    assert_eq!(created["resource_id"], org["id"]);
    assert!(created["hash"].is_string() && created["seq"].is_number() && created["created_at"].is_string());
    // TCP: only org events, one line each.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let tcp: Vec<Value> = tcp_lines.lock().unwrap().iter().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(!tcp.is_empty() && tcp.iter().all(|e| e["event_type"].as_str().unwrap().starts_with("org.")), "{tcp:?}");
    // File: everything but org events, without the omitted fields.
    let lines: Vec<Value> = std::fs::read_to_string(&file).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(lines.iter().any(|e| e["event_type"] == "user.created"));
    assert!(lines.iter().all(|e| !e["event_type"].as_str().unwrap().starts_with("org.") && e.get("ip").is_none() && e.get("user_agent").is_none()));
    // Nothing is sent twice once delivered.
    assert_eq!(ds[0].drain(&state).await.unwrap(), 0);
    // Delivery is visible in the metrics.
    let m = raw(&app, Method::GET, "/metrics", &[], None).await;
    let text = String::from_utf8_lossy(&m.body).into_owned();
    assert!(text.contains(r#"oauthz_audit_sink_events_total{sink="siem",outcome="delivered"}"#), "{text}");
    assert!(text.contains(r#"oauthz_audit_sink_failures_total{sink="down"} 1"#), "{text}");
    let _ = std::fs::remove_file(file);
}
