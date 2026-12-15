//! Self-registration, self-service organizations and delegated project access.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::json;

const PASSWORD: &str = "a long enough password";

async fn enable_registration(app: &axum::Router, token: &str) {
    let (_, mut settings) = call(app, Method::GET, BASE, "/api/v1/tenant/settings", Some(token), None).await;
    settings["login"]["registration"] = json!(true);
    settings["login"]["mfa"] = json!("off");
    let (status, body) = call(app, Method::PUT, BASE, "/api/v1/tenant/settings", Some(token), Some(settings)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn register(app: &axum::Router, email: &str) -> Raw {
    let (flow, binding) = local_flow(app, &[]).await;
    step(app, &flow, &binding, "register", json!({"email": email, "password": PASSWORD})).await
}

fn last_code(state: &oauthz_server::AppState, to: &str) -> String {
    let outbox = state.outbox.lock().unwrap();
    let msg = outbox.iter().rev().find(|m| m.to == to).expect("message sent");
    msg.text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).expect("6-digit code in message").to_owned()
}

#[tokio::test]
async fn a_new_user_can_sign_in_and_own_an_organization() {
    let Some(Ctx { app, super_token, _guard, .. }) = setup_with(|config| config.email_provider = None).await else { return };
    enable_registration(&app, &super_token).await;

    let registration = register(&app, "alice@example.com").await;
    assert_eq!(registration.json()["status"], "complete");
    let (flow, binding) = local_flow(&app, &[]).await;
    let wrong = step(&app, &flow, &binding, "password", json!({"username": "alice@example.com", "password": "wrong password"})).await;
    assert!(!wrong.status.is_success());
    let session = browser_sign_in(&app, BASE, "alice@example.com", PASSWORD).await;
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await.json();
    assert_eq!(me["user"]["email_verified"], false);
    assert_eq!(me["permissions"]["tenant_admin"], false);

    let other = register(&app, "bob@example.com").await;
    let bob = session_cookie(&other);
    let bob_me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &bob, None).await.json();
    let bob_id = bob_me["user"]["id"].as_str().unwrap();

    let create_org = |slug| json!({"slug": slug, "name": slug});
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/orgs", &session, Some(create_org("alice"))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let org = r.json()["id"].as_str().unwrap().to_owned();
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await.json();
    assert_eq!(me["permissions"]["tenant_admin"], false);
    assert_eq!(me["orgs"][0]["id"], org);
    assert_eq!(me["orgs"][0]["roles"], json!(["owner"]));

    let r = ui_call(&app, BASE, Method::POST, "/api/v1/orgs", &bob, Some(json!({"slug": "child", "name": "Child", "parent_id": org}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = ui_call(&app, BASE, Method::POST, "/api/v1/orgs", &bob, Some(create_org("bob"))).await;
    assert_eq!(r.status, StatusCode::CREATED);

    let r = ui_call(&app, BASE, Method::POST, "/api/v1/projects", &session, Some(json!({"slug": "web", "name": "Web", "org_id": org}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let project = r.json()["id"].as_str().unwrap().to_owned();
    let project_path = format!("/api/v1/projects/{project}");
    let members = format!("{project_path}/members");
    let grant = format!("{members}/{bob_id}");
    let app_path = format!("{project_path}/apps");
    let client = json!({"name": "Web", "app_type": "web", "redirect_uris": ["https://example.com/callback"]});

    let r = ui_call(&app, BASE, Method::PUT, &grant, &bob, Some(json!({"role": "owner"}))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = ui_call(&app, BASE, Method::PUT, &grant, &session, Some(json!({"role": "admin"}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = ui_call(&app, BASE, Method::PUT, &grant, &session, Some(json!({"role": "viewer"}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", String::from_utf8_lossy(&r.body));
    let r = ui_call(&app, BASE, Method::GET, &members, &session, None).await;
    assert_eq!(r.json()["members"], json!([{"user_id": bob_id, "roles": ["viewer"]}]));
    let alice_id = me["user"]["id"].as_str().unwrap();
    let own_grant = format!("{members}/{alice_id}");
    let r = ui_call(&app, BASE, Method::PUT, &own_grant, &session, Some(json!({"role": "viewer"}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let page = ui_call(&app, BASE, Method::GET, &format!("{members}?limit=1"), &session, None).await.json();
    assert_eq!(page["members"][0]["user_id"], alice_id);
    assert_eq!(page["next"], alice_id);
    let page = ui_call(&app, BASE, Method::GET, &format!("{members}?limit=1&after={alice_id}"), &session, None).await.json();
    assert_eq!(page["members"][0]["user_id"], bob_id);
    assert_eq!(page["next"], serde_json::Value::Null);
    let r = ui_call(&app, BASE, Method::POST, &app_path, &bob, Some(client.clone())).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = ui_call(&app, BASE, Method::PUT, &grant, &session, Some(json!({"role": "editor"}))).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = ui_call(&app, BASE, Method::POST, &app_path, &bob, Some(client)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let r = ui_call(&app, BASE, Method::DELETE, &grant, &session, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let r = ui_call(&app, BASE, Method::GET, &project_path, &bob, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn password_sign_in_can_resume_pending_email_verification() {
    let Ctx { app, state, super_token, _guard, .. } = skip_without_db!();
    enable_registration(&app, &super_token).await;
    let email = "pending@example.com";
    assert_eq!(register(&app, email).await.json()["flow"]["stage"], "verify_email");

    // A new browser can begin the verification step even during the old code's cooldown.
    let (flow, binding) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &binding, "password", json!({"username": email, "password": PASSWORD})).await;
    assert_eq!(r.json()["flow"]["stage"], "verify_email", "{}", r.json());
    assert_eq!(r.json()["flow"]["otp_sent"], false);
    sqlx::query("UPDATE otp_challenges SET created_at = now() - interval '2 minutes' WHERE destination = $1").bind(email).execute(&state.db).await.unwrap();
    let r = step(&app, &flow, &binding, "otp/send", json!({"channel": "email"})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let r = step(&app, &flow, &binding, "otp/verify", json!({"code": last_code(&state, email)})).await;
    let session = session_cookie(&r);
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await.json();
    assert_eq!(me["user"]["email_verified"], true);
}

#[tokio::test]
async fn self_service_creation_requires_a_tenant_wide_browser_session() {
    let Ctx { app, state, super_token, _guard, .. } = skip_without_db!();
    enable_registration(&app, &super_token).await;
    let (status, user) = call(&app, Method::POST, BASE, "/api/v1/users", Some(&super_token), Some(json!({"username": "regular", "password": PASSWORD}))).await;
    assert_eq!(status, StatusCode::CREATED, "{user}");
    let session = browser_sign_in(&app, BASE, "regular", PASSWORD).await;
    let path = "/api/v1/orgs";
    let body = json!({"slug": "self-service", "name": "Self Service"});
    let token = ui_call(&app, BASE, Method::POST, "/api/v1/me/tokens", &session, Some(json!({"name": "CLI"}))).await;
    assert_eq!(token.status, StatusCode::CREATED);
    let token = token.json();
    let (status, _) = call(&app, Method::POST, BASE, path, token["token"].as_str(), Some(body.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (_, org) = call(&app, Method::POST, BASE, path, Some(&super_token), Some(json!({"slug": "sso", "name": "SSO"}))).await;
    let me = ui_call(&app, BASE, Method::GET, "/api/v1/me", &session, None).await.json();
    let idp = oauthz_zid::IdpId::generate();
    sqlx::query("INSERT INTO identity_providers (id, tenant_id, org_id, kind, name) VALUES ($1, $2, $3, 'oidc', 'SSO')")
        .bind(idp.to_string())
        .bind(me["tenant_id"].as_str())
        .bind(org["id"].as_str())
        .execute(&state.db)
        .await
        .unwrap();
    let events = [oauthz_domain::policy::AuthEvent { method: oauthz_domain::AuthMethod::Federated, idp_id: Some(idp), at: time::OffsetDateTime::now_utc() }];
    sqlx::query("UPDATE sessions SET auth_events = $2 WHERE id = $1").bind(me["session_id"].as_str()).bind(json!(events)).execute(&state.db).await.unwrap();
    let r = ui_call(&app, BASE, Method::POST, path, &session, Some(body.clone())).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.json()["detail"].as_str().unwrap_or_default().contains("tenant-wide method"), "{}", r.json());
    // When the provider cannot be looked up, creation fails closed.
    sqlx::query("ALTER TABLE identity_providers RENAME TO identity_providers_gone").execute(&state.db).await.unwrap();
    let r = ui_call(&app, BASE, Method::POST, path, &session, Some(body.clone())).await;
    sqlx::query("ALTER TABLE identity_providers_gone RENAME TO identity_providers").execute(&state.db).await.unwrap();
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.json());
    let (_, orgs) = call(&app, Method::GET, BASE, path, Some(&super_token), None).await;
    assert!(!orgs.to_string().contains("self-service"), "{orgs}");
    sqlx::query("UPDATE identity_providers SET org_id = NULL WHERE id = $1").bind(idp.to_string()).execute(&state.db).await.unwrap();
    let r = ui_call(&app, BASE, Method::POST, path, &session, Some(body)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

#[tokio::test]
async fn email_delivery_failure_leaves_verification_pending() {
    let Some(Ctx { app, super_token, _guard, .. }) = setup_with(|config| {
        config.email_provider = Some(oauthz_authn::sender::EmailProvider::Http { endpoint: "file:///invalid".into(), signing_key: "test-key".into() });
    })
    .await
    else {
        return;
    };
    enable_registration(&app, &super_token).await;
    let (flow, binding) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &binding, "register", json!({"email": "delivery@example.com", "password": PASSWORD})).await;
    assert!(!r.status.is_success());
    let r = raw(&app, Method::GET, &format!("/login/flows/{flow}"), &[("cookie", binding)], None).await;
    assert_eq!(r.json()["stage"], "verify_email", "{}", r.json());
    assert_eq!(r.json()["otp_sent"], false);
}
