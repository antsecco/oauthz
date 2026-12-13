//! Impersonation edge cases (`impersonation.rs`): who may start one and on
//! whom, the platform-wide role, history and revocation rights, tickets
//! that can no longer be redeemed, restoring the impersonator's session,
//! and expiry. The main walk-through is `http::custom_roles_and_impersonation`.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

struct World {
    app: axum::Router,
    su: String,
}

impl World {
    async fn su(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.app, m, BASE, path, Some(&self.su), body).await
    }

    async fn user(&self, name: &str) -> String {
        let (s, u) =
            self.su(Method::POST, "/api/v1/users", Some(json!({"username": name, "email": format!("{name}@example.com"), "password": pw(name)}))).await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        u["id"].as_str().unwrap().to_owned()
    }

    async fn sign_in(&self, name: &str) -> String {
        browser_sign_in(&self.app, BASE, name, &pw(name)).await
    }

    async fn ui(&self, cookie: &str, m: Method, path: &str, body: Option<Value>) -> Raw {
        ui_call(&self.app, BASE, m, path, cookie, body).await
    }

    /// Starts impersonating `target` from `cookie`'s session; returns the
    /// start response.
    async fn start(&self, cookie: &str, target: &str, body: Value) -> Raw {
        self.ui(cookie, Method::POST, &format!("/api/v1/users/{target}/impersonate"), Some(body)).await
    }

    async fn redeem(&self, host: &str, start: &Value, cookie: Option<&str>) -> Raw {
        let url = url::Url::parse(start["url"].as_str().unwrap()).unwrap();
        let headers: Vec<(&str, String)> = cookie.map(|c| vec![("cookie", c.to_owned())]).unwrap_or_default();
        hraw(&self.app, Method::GET, host, &format!("{}?{}", url.path(), url.query().unwrap()), &headers, None).await
    }

    async fn set_state(&self, user: &str, state: &str) {
        let (s, b) = self.su(Method::PUT, &format!("/api/v1/users/{user}/state"), Some(json!({"state": state}))).await;
        assert!(s.is_success(), "{b}");
    }
}

fn pw(name: &str) -> String {
    format!("{name}'s long password")
}

fn denied_reason(r: &Raw) -> String {
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    r.json()["detail"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn who_may_impersonate_whom() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), su: super_token.clone() };
    let support = w.user("support").await;
    let alice = w.user("alice").await;
    let bob = w.user("bob").await;
    let boss = w.user("boss").await;
    let orgsup = w.user("orgsup").await;
    let plain = w.user("plain").await;
    let tenant = get(&app, BASE, "/api/v1/context").await.1["tenant_id"].as_str().unwrap().to_owned();
    // `boss` is a super admin (granted directly, as the bootstrap does).
    sqlx::query(
        "INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)
         VALUES ($1, 'system', 'platform', 'super_admin', 'user', $2, '')",
    )
    .bind(&tenant)
    .bind(&boss)
    .execute(&state.db)
    .await
    .unwrap();

    let (_, role) = w.su(Method::POST, "/api/v1/roles", Some(json!({"key": "support", "name": "Support", "permissions": ["impersonator"]}))).await;
    let (s, _) = w.su(Method::POST, &format!("/api/v1/roles/{}/assignees", role["id"].as_str().unwrap()), Some(json!({"assignee_id": support}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, org) = w.su(Method::POST, "/api/v1/orgs", Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let alpha = org["id"].as_str().unwrap().to_owned();
    let (s, _) = w.su(Method::POST, &format!("/api/v1/orgs/{alpha}/members"), Some(json!({"principal_id": alice, "role": "member"}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, orole) =
        w.su(Method::POST, "/api/v1/roles", Some(json!({"org_id": alpha, "key": "org-support", "name": "Org support", "permissions": ["impersonator"]}))).await;
    w.su(Method::POST, &format!("/api/v1/roles/{}/assignees", orole["id"].as_str().unwrap()), Some(json!({"assignee_id": orgsup}))).await;

    // Org-level impersonators reach members of their orgs only, and never
    // tenant-level impersonators.
    let (_, beta) = w.su(Method::POST, "/api/v1/orgs", Some(json!({"slug": "beta", "name": "Beta"}))).await;
    for (o, u) in [(alpha.as_str(), &support), (beta["id"].as_str().unwrap(), &plain)] {
        let (s, _) = w.su(Method::POST, &format!("/api/v1/orgs/{o}/members"), Some(json!({"principal_id": u, "role": "member"}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let os = w.sign_in("orgsup").await;
    let c = w.ui(&os, Method::GET, &format!("/api/v1/users/{support}/impersonation"), None).await.json();
    assert!(c["reason"].as_str().unwrap().contains("tenant-level impersonators"), "{c}");
    let c = w.ui(&os, Method::GET, &format!("/api/v1/users/{plain}/impersonation"), None).await.json();
    assert!(c["reason"].as_str().unwrap().contains("do not have the impersonator role"), "{c}");

    // The console learns about org-level grants too.
    let me = w.ui(&os, Method::GET, "/api/v1/me", None).await.json();
    assert_eq!(me["permissions"]["impersonate"], true, "org grant: {me}");
    let pl = w.sign_in("plain").await;
    let me = w.ui(&pl, Method::GET, "/api/v1/me", None).await.json();
    assert_eq!(me["permissions"]["impersonate"], false, "no grant anywhere: {me}");

    let sup = w.sign_in("support").await;
    // A person's token is not a browser session.
    let pat = w.ui(&sup, Method::POST, "/api/v1/me/tokens", Some(json!({"name": "cli"}))).await.json();
    let pat = pat["token"].as_str().unwrap().to_owned();
    let (s, e) = call(&app, Method::POST, BASE, &format!("/api/v1/users/{alice}/impersonate"), Some(&pat), Some(json!({"reason": "ticket 1"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(e["detail"].as_str().unwrap().contains("browser session"), "{e}");
    // A service account can't be asked whether it may. The bootstrap
    // credential is now a human user's PAT, so create an actual service
    // account for this principal-type check.
    let (_, bot) = w.su(Method::POST, "/api/v1/service-accounts", Some(json!({"name": "bot"}))).await;
    let (_, bot_pat) = w.su(Method::POST, &format!("/api/v1/service-accounts/{}/tokens", bot["id"].as_str().unwrap()), Some(json!({"name": "test"}))).await;
    let (s, c) = call(&app, Method::GET, BASE, &format!("/api/v1/users/{alice}/impersonation"), bot_pat["token"].as_str(), None).await;
    assert_eq!((s, c["allowed"].as_bool()), (StatusCode::OK, Some(false)), "{c}");
    let (s, e) =
        call(&app, Method::POST, BASE, &format!("/api/v1/users/{alice}/impersonate"), bot_pat["token"].as_str(), Some(json!({"reason": "ticket 1"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("only people can impersonate"), "{e}");
    // Inactive users and super admins are out of reach; unknown users are not found.
    w.set_state(&bob, "disabled").await;
    let c = w.ui(&sup, Method::GET, &format!("/api/v1/users/{bob}/impersonation"), None).await.json();
    assert!(c["reason"].as_str().unwrap().contains("active"), "{c}");
    let c = w.ui(&sup, Method::GET, &format!("/api/v1/users/{boss}/impersonation"), None).await.json();
    assert!(c["reason"].as_str().unwrap().contains("super admins"), "{c}");
    let r = w.start(&sup, &bob, json!({"reason": "ticket 2"})).await;
    assert!(denied_reason(&r).contains("active"));
    let r = w.ui(&sup, Method::GET, &format!("/api/v1/users/{}/impersonation", plain.replace(&plain[plain.len() - 4..], "zzzz")), None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", String::from_utf8_lossy(&r.body));
    // Length is bounded.
    for minutes in [0, 241] {
        let r = w.start(&sup, &alice, json!({"reason": "ticket 3", "minutes": minutes})).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{minutes}: {}", String::from_utf8_lossy(&r.body));
    }

    // A return path inside the hosted UI is kept; anything else is replaced.
    let r = w.start(&sup, &alice, json!({"reason": "ticket 4", "return_to": "/ui/console/audit"})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let start = r.json();
    assert_eq!(start["ticket_expires_in"], 120);
    // A ticket lasts no longer than its impersonation.
    let r = w.start(&sup, &alice, json!({"reason": "ticket 4b", "minutes": 1})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let short = r.json();
    assert_eq!(short["ticket_expires_in"], 60);
    // Out of the history counted below.
    sqlx::query("DELETE FROM impersonations WHERE id = $1").bind(short["impersonation"]["id"].as_str().unwrap()).execute(&state.db).await.unwrap();

    // Asking while impersonating: no.
    let r = w.redeem(BASE, &start, Some(&sup)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let imp = named_cookie(&r, "__Host-oauthz_session").unwrap();
    let c = w.ui(&imp, Method::GET, &format!("/api/v1/users/{bob}/impersonation"), None).await.json();
    assert_eq!(c["allowed"], false);
    assert!(c["reason"].as_str().unwrap().contains("already impersonating"), "{c}");
    let me = w.ui(&imp, Method::GET, "/api/v1/me", None).await.json();
    assert_eq!(me["permissions"]["impersonate"], false);

    // History: people see their own (as actor or target), auditors everything.
    let al = w.sign_in("alice").await;
    let r = w.ui(&al, Method::GET, "/api/v1/impersonations", None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = w.ui(&al, Method::GET, &format!("/api/v1/impersonations?target_user_id={alice}"), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["impersonations"].as_array().unwrap().len(), 1);
    let r = w.ui(&sup, Method::GET, &format!("/api/v1/impersonations?actor_id={support}"), None).await;
    assert_eq!(r.json()["impersonations"].as_array().unwrap().len(), 1);

    // Revoking: the target can't, the impersonator and admins can; twice is fine.
    let id = start["impersonation"]["id"].as_str().unwrap().to_owned();
    let r = w.ui(&al, Method::DELETE, &format!("/api/v1/impersonations/{id}"), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = w.ui(&sup, Method::DELETE, &format!("/api/v1/impersonations/{id}"), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    let (s, _) = w.su(Method::DELETE, &format!("/api/v1/impersonations/{id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "already ended");
    let missing = format!("{}zzzz", &id[..id.len() - 4]);
    let (s, _) = w.su(Method::DELETE, &format!("/api/v1/impersonations/{missing}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let r = w.ui(&imp, Method::GET, "/api/v1/me", None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "the session ended with it");
    // A ticket nobody redeemed can be revoked too.
    let unused = w.start(&sup, &alice, json!({"reason": "ticket 6"})).await.json();
    let (s, _) = w.su(Method::DELETE, &format!("/api/v1/impersonations/{}", unused["impersonation"]["id"].as_str().unwrap()), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let r = w.redeem(BASE, &unused, None).await;
    assert_eq!(r.status, StatusCode::GONE);

    // --- Platform-wide -------------------------------------------------------
    let (s, created) = w.su(Method::POST, "/api/v1/system/tenants", Some(json!({"slug": "acme", "name": "Acme"}))).await;
    assert_eq!(s, StatusCode::CREATED);
    let acme_id = created["tenant"]["id"].as_str().unwrap().to_owned();
    let acme_admin = created["admin"]["token"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE tenants SET settings = settings || jsonb_build_object('login',
         coalesce(settings->'login', '{}'::jsonb) || '{\"mfa\":\"enrolled\",\"email_otp\":true,\"magic_link\":true}'::jsonb)
         WHERE id = $1",
    )
    .bind(&acme_id)
    .execute(&state.db)
    .await
    .unwrap();
    let acme = "acme.auth.example.com";
    let mk = |name: &'static str| {
        let (app, tok) = (app.clone(), acme_admin.clone());
        async move {
            let (s, u) = call(
                &app,
                Method::POST,
                acme,
                "/api/v1/users",
                Some(&tok),
                Some(json!({"username": name, "email": format!("{name}@acme.example"), "password": pw(name)})),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{u}");
            u["id"].as_str().unwrap().to_owned()
        }
    };
    let erin = mk("erin").await;
    // Another tenant's administrator doesn't see this tenant's impersonations,
    // and its people are never platform impersonators.
    let (s, _) = call(&app, Method::DELETE, acme, &format!("/api/v1/impersonations/{id}"), Some(&acme_admin), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let ec = browser_sign_in(&app, acme, "erin", &pw("erin")).await;
    let me = ui_call(&app, acme, Method::GET, "/api/v1/me", &ec, None).await.json();
    assert_eq!(me["permissions"]["impersonate"], false, "{me}");
    let frank = mk("frank").await;
    let (s, _) = call(&app, Method::PUT, acme, &format!("/api/v1/users/{frank}/state"), Some(&acme_admin), Some(json!({"state": "disabled"}))).await;
    assert!(s.is_success());

    // Platform roles go to principals of the default tenant only, users or
    // service accounts.
    let (s, _) = w.su(Method::PUT, &format!("/api/v1/system/impersonators/{erin}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, sa) = w.su(Method::POST, "/api/v1/service-accounts", Some(json!({"name": "bot", "org_id": alpha}))).await;
    let sa = sa["id"].as_str().unwrap().to_owned();
    let (s, _) = w.su(Method::PUT, &format!("/api/v1/system/impersonators/{sa}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = w.su(Method::DELETE, &format!("/api/v1/system/impersonators/{sa}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = w.su(Method::PUT, &format!("/api/v1/system/impersonators/{support}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, list) = w.su(Method::GET, "/api/v1/system/impersonators", None).await;
    assert_eq!(list["impersonators"].as_array().unwrap().len(), 1, "{list}");
    let c = w.ui(&sup, Method::GET, &format!("/api/v1/users/{alice}/impersonation"), None).await.json();
    assert_eq!(c["via"], "platform", "{c}");

    let platform_path = format!("/api/v1/system/tenants/{acme_id}/impersonate");
    let platform = |body: Value| w.ui(&sup, Method::POST, &platform_path, Some(body));
    let r = platform(json!({"reason": "platform"})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "user_id or email");
    let r = platform(json!({"reason": "platform", "email": "nobody@acme.example"})).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = platform(json!({"reason": "platform", "user_id": frank})).await;
    assert!(denied_reason(&r).contains("active"));
    let r = platform(json!({"reason": "platform", "user_id": erin, "return_to": "/ui/console/tenants"})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    // Super admins and oneself, in the default tenant.
    let default_id = tenant.clone();
    let r = w.ui(&sup, Method::POST, &format!("/api/v1/system/tenants/{default_id}/impersonate"), Some(json!({"reason": "platform", "user_id": boss}))).await;
    assert!(denied_reason(&r).contains("super admins"));
    let r =
        w.ui(&sup, Method::POST, &format!("/api/v1/system/tenants/{default_id}/impersonate"), Some(json!({"reason": "platform", "user_id": support}))).await;
    assert!(denied_reason(&r).contains("yourself"));
    // Revoked again: back to tenant level.
    let (s, _) = w.su(Method::DELETE, &format!("/api/v1/system/impersonators/{support}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let c = w.ui(&sup, Method::GET, &format!("/api/v1/users/{alice}/impersonation"), None).await.json();
    assert_eq!(c["via"], "tenant", "{c}");
}

#[tokio::test]
async fn tickets_restore_and_expiry() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let w = World { app: app.clone(), su: super_token.clone() };
    let support = w.user("support").await;
    let alice = w.user("alice").await;
    let (_, role) = w.su(Method::POST, "/api/v1/roles", Some(json!({"key": "support", "name": "Support", "permissions": ["impersonator"]}))).await;
    w.su(Method::POST, &format!("/api/v1/roles/{}/assignees", role["id"].as_str().unwrap()), Some(json!({"assignee_id": support}))).await;
    let sup = w.sign_in("support").await;

    // The banner and restore without an impersonation.
    let r = hraw(&app, Method::GET, BASE, "/login/impersonation", &[("cookie", sup.clone())], None).await;
    assert!(r.json()["impersonation"].is_null());
    let r = hraw(&app, Method::POST, BASE, "/login/impersonate/restore", &[("cookie", sup.clone())], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "CSRF header required");
    let r = hraw(&app, Method::POST, BASE, "/login/impersonate/restore", &[("x-oauthz-csrf", "1".into())], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["restored"], false);
    assert_eq!(named_cookie(&r, "__Host-oauthz_session").as_deref(), Some("__Host-oauthz_session="), "cleared");

    // A ticket for a user who has since been disabled ends the impersonation.
    let start = w.start(&sup, &alice, json!({"reason": "ticket 1"})).await.json();
    w.set_state(&alice, "disabled").await;
    let r = w.redeem(BASE, &start, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    w.set_state(&alice, "active").await;
    let id = start["impersonation"]["id"].as_str().unwrap();
    let (_, list) = w.su(Method::GET, &format!("/api/v1/impersonations?target_user_id={alice}"), None).await;
    let row = list["impersonations"].as_array().unwrap().iter().find(|i| i["id"] == id).cloned().unwrap();
    assert_eq!(row["end_reason"], "target_inactive", "{row}");

    // So does one whose impersonator signed out in between.
    let other = w.sign_in("support").await;
    let start = w.start(&other, &alice, json!({"reason": "ticket 2"})).await.json();
    let r = hraw(&app, Method::POST, BASE, "/login/logout", &[("cookie", other), ("x-oauthz-csrf", "1".into())], None).await;
    assert!(r.status.is_success() || r.status.is_redirection());
    let r = w.redeem(BASE, &start, None).await;
    assert_eq!(r.status, StatusCode::GONE);

    // Revoked while its ticket was being redeemed: the revocation stands,
    // and the impersonation is not ended (or recorded) a second time.
    sqlx::raw_sql(
        "CREATE FUNCTION revoke_on_redeem() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN UPDATE impersonations SET ended_at = now(), end_reason = 'revoked' WHERE id = NEW.id; RETURN NULL; END $$;
         CREATE TRIGGER revoke_on_redeem AFTER UPDATE ON impersonations FOR EACH ROW
             WHEN (OLD.ticket_hash IS NOT NULL AND NEW.ticket_hash IS NULL AND NEW.ended_at IS NULL) EXECUTE FUNCTION revoke_on_redeem();",
    )
    .execute(&state.db)
    .await
    .unwrap();
    let start = w.start(&sup, &alice, json!({"reason": "ticket 2b"})).await.json();
    w.set_state(&alice, "disabled").await;
    let r = w.redeem(BASE, &start, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    sqlx::raw_sql("DROP TRIGGER revoke_on_redeem ON impersonations").execute(&state.db).await.unwrap();
    w.set_state(&alice, "active").await;
    let id = start["impersonation"]["id"].as_str().unwrap();
    let (_, list) = w.su(Method::GET, &format!("/api/v1/impersonations?target_user_id={alice}"), None).await;
    let row = list["impersonations"].as_array().unwrap().iter().find(|i| i["id"] == id).cloned().unwrap();
    assert_eq!(row["end_reason"], "revoked", "{row}");

    // Stopping without the impersonator's session kept aside clears the cookie.
    // A return path inside the hosted UI is kept; anything else is replaced.
    let start = w.start(&sup, &alice, json!({"reason": "ticket 3", "return_to": "https://evil.example/ui/"})).await.json();
    let r = w.redeem(BASE, &start, None).await;
    let imp = named_cookie(&r, "__Host-oauthz_session").unwrap();
    let r = w.ui(&imp, Method::DELETE, "/api/v1/me/impersonation", None).await;
    assert_eq!(r.json()["redirect"], format!("https://{BASE}/ui/console/users/{alice}"));
    let start = w.start(&sup, &alice, json!({"reason": "ticket 3", "return_to": "/ui/console/audit"})).await.json();
    let r = w.redeem(BASE, &start, None).await;
    let imp = named_cookie(&r, "__Host-oauthz_session").unwrap();
    let r = w.ui(&imp, Method::DELETE, "/api/v1/me/impersonation", None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["redirect"], format!("https://{BASE}/ui/console/audit"));
    assert_eq!(named_cookie(&r, "__Host-oauthz_session").as_deref(), Some("__Host-oauthz_session="));
    // One stored without a return address goes back to the hosted UI.
    let start = w.start(&sup, &alice, json!({"reason": "ticket 4"})).await.json();
    let r = w.redeem(BASE, &start, None).await;
    let imp = named_cookie(&r, "__Host-oauthz_session").unwrap();
    sqlx::query("UPDATE impersonations SET return_url = NULL WHERE ended_at IS NULL").execute(&state.db).await.unwrap();
    let r = w.ui(&imp, Method::DELETE, "/api/v1/me/impersonation", None).await;
    assert_eq!(r.json()["redirect"], "/ui/", "{}", String::from_utf8_lossy(&r.body));
    let r = w.ui(&sup, Method::DELETE, "/api/v1/me/impersonation", None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "not impersonating");

    // A token issued through the impersonation session can't stop it: that
    // is the browser's job (it gets the impersonator's session back).
    let (_, org) = w.su(Method::POST, "/api/v1/orgs", Some(json!({"slug": "corp", "name": "Corp"}))).await;
    let org = org["id"].as_str().unwrap().to_owned();
    w.su(Method::POST, &format!("/api/v1/orgs/{org}/members"), Some(json!({"principal_id": alice, "role": "member"}))).await;
    let (_, p) = w.su(Method::POST, "/api/v1/projects", Some(json!({"org_id": org, "slug": "p", "name": "P"}))).await;
    let (s, web) = w
        .su(
            Method::POST,
            &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()),
            Some(json!({"name": "Console", "app_type": "web", "redirect_uris": ["https://app.example/cb"], "allowed_scopes": ["openid", "oauthz:api"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{web}");
    let (cid, secret) = (web["client_id"].as_str().unwrap(), web["client_secret"].as_str().unwrap());
    let authorize = |cookie: String| {
        let (app, path) = (
            app.clone(),
            format!(
                "/oauth/authorize?response_type=code&client_id={cid}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=openid%20oauthz%3Aapi\
                 &state=s&code_challenge={CHALLENGE}&code_challenge_method=S256&org_id={org}"
            ),
        );
        async move { raw(&app, Method::GET, &path, &[("cookie", cookie)], None).await }
    };
    // `oauthz:api` always asks for consent, which only the user can give:
    // not while impersonating them …
    let start = w.start(&sup, &alice, json!({"reason": "ticket 5"})).await.json();
    let imp = named_cookie(&w.redeem(BASE, &start, None).await, "__Host-oauthz_session").unwrap();
    let r = authorize(imp.clone()).await;
    let flow = query(&r.location(), "flow").expect("consent flow");
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = step(&app, &flow, &format!("{fc}; {imp}"), "consent", json!({"approve": true})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["type"].as_str().unwrap().ends_with("impersonation_restricted"), "{}", r.json());
    // Nor may an impersonation hand out initial access tokens for dynamic
    // client registration.
    let r = w.ui(&imp, Method::POST, &format!("/api/v1/projects/{}/registration-tokens", p["id"].as_str().unwrap()), Some(json!({"name": "x"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["type"].as_str().unwrap().ends_with("impersonation_restricted"), "{}", r.json());
    // Nor setup links that hand an org's SSO and SCIM to someone else.
    let r = w.ui(&imp, Method::POST, &format!("/api/v1/orgs/{org}/setup-links"), Some(json!({"name": "x"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["type"].as_str().unwrap().ends_with("impersonation_restricted"), "{}", r.json());
    assert!(w.ui(&imp, Method::DELETE, "/api/v1/me/impersonation", None).await.status.is_success());
    // … but by the user.
    let al = w.sign_in("alice").await;
    let r = authorize(al.clone()).await;
    let flow = query(&r.location(), "flow").expect("consent flow");
    let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let r = step(&app, &flow, &format!("{fc}; {al}"), "consent", json!({"approve": true})).await;
    assert!(r.json()["redirect_to"].as_str().is_some_and(|u| u.contains("code=")), "{}", r.json());
    let start = w.start(&sup, &alice, json!({"reason": "ticket 6"})).await.json();
    let imp = named_cookie(&w.redeem(BASE, &start, None).await, "__Host-oauthz_session").unwrap();
    let r = authorize(imp.clone()).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let code = query(&r.location(), "code").unwrap_or_else(|| panic!("{}", r.location()));
    let t = raw(
        &app,
        Method::POST,
        "/oauth/token",
        &[("content-type", FORM.into()), basic(cid, secret)],
        Some(enc(&[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)])),
    )
    .await
    .json();
    let access = t["access_token"].as_str().expect("access token").to_owned();
    let (s, e) = call(&app, Method::DELETE, BASE, "/api/v1/me/impersonation", Some(&access), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("browser session"), "{e}");
    // The token stops working once its impersonation is over, even while
    // the session behind it lives on.
    let iid = jwt_claims(&access)["act"]["impersonation_id"].as_str().expect("impersonation act").to_owned();
    let set_ended = |ended: bool| {
        let (db, iid) = (state.db.clone(), iid.clone());
        async move {
            sqlx::query("UPDATE impersonations SET ended_at = CASE WHEN $2 THEN now() END WHERE id = $1").bind(iid).bind(ended).execute(&db).await.unwrap();
        }
    };
    set_ended(true).await;
    let (s, e) = call(&app, Method::GET, BASE, "/api/v1/me", Some(&access), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{e}");
    assert!(e["type"].as_str().unwrap_or_default().ends_with("impersonation_ended"), "{e}");
    // So does the browser session it was redeemed into.
    let r = w.ui(&imp, Method::GET, "/api/v1/me", None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.json()["type"].as_str().unwrap_or_default().ends_with("impersonation_ended"), "{}", r.json());
    set_ended(false).await;
    let r = w.ui(&imp, Method::DELETE, "/api/v1/me/impersonation", None).await;
    assert_eq!(r.status, StatusCode::OK);

    // Housekeeping ends impersonations that ran out of time, redeemed or not.
    let running = w.start(&sup, &alice, json!({"reason": "ticket 4"})).await.json();
    let r = w.redeem(BASE, &running, None).await;
    let imp = named_cookie(&r, "__Host-oauthz_session").unwrap();
    let unused = w.start(&sup, &alice, json!({"reason": "ticket 5"})).await.json();
    // Started, but its session was purged before housekeeping ran.
    let purged = w.start(&sup, &alice, json!({"reason": "ticket 7"})).await.json();
    w.redeem(BASE, &purged, None).await;
    sqlx::query("DELETE FROM sessions WHERE id = (SELECT session_id FROM impersonations WHERE id = $1)")
        .bind(purged["impersonation"]["id"].as_str().unwrap())
        .execute(&state.db)
        .await
        .unwrap();
    for s in [&running, &unused, &purged] {
        sqlx::query("UPDATE impersonations SET expires_at = now() - interval '1 second' WHERE id = $1")
            .bind(s["impersonation"]["id"].as_str().unwrap())
            .execute(&state.db)
            .await
            .unwrap();
    }
    assert_eq!(oauthz_server::impersonation::expire(&state).await.unwrap(), 3);
    assert_eq!(oauthz_server::impersonation::expire(&state).await.unwrap(), 0);
    let r = w.ui(&imp, Method::GET, "/api/v1/me", None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let (_, audit) = w.su(Method::GET, &format!("/api/v1/audit?event_type=impersonation.ended&resource_id={alice}"), None).await;
    let expired = audit["events"].as_array().unwrap().iter().filter(|e| e["data"]["end_reason"] == "expired").count();
    assert_eq!(expired, 2, "only the ones that started are recorded as ended: {audit}");
}
