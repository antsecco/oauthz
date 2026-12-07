//! Store refusals that the HTTP layer checks first, so the API cannot reach
//! them: the store still enforces them for every other caller.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use oauthz_domain::Principal;
use oauthz_store::{AuditCtx, AuditedTx, StoreError};
use serde_json::json;

async fn begin(state: &oauthz_server::AppState, tenant_id: oauthz_zid::TenantId) -> AuditedTx {
    AuditedTx::begin(&state.db, AuditCtx { tenant_id, actor: oauthz_store::Actor::system(), meta: Default::default() }).await.unwrap()
}

fn invalid<T: std::fmt::Debug>(r: Result<T, StoreError>, want: &str) {
    match r {
        Err(StoreError::Invalid(m)) => assert!(m.contains(want), "want {want:?}, got {m:?}"),
        other => panic!("want Invalid({want:?}), got {other:?}"),
    }
}

#[tokio::test]
async fn store_validation_and_missing_rows() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let t = oauthz_store::tenants::default_tenant(&state.db).await.unwrap();
    let mut tx = begin(&state, t.id).await;
    let long = "n".repeat(201);

    // Names.
    invalid(oauthz_store::tenants::update(&mut tx, t.id, Some(" "), None).await, "1-200 characters");
    invalid(oauthz_store::principals::create_service_account(&mut tx, None, "", None).await, "1-200 characters");
    invalid(oauthz_store::scim::create(&mut tx, None, &long).await, "1-200 characters");
    let org = oauthz_store::orgs::create(
        &mut tx,
        oauthz_store::orgs::NewOrg { parent_id: None, slug: "acme", name: "Acme", branding: Default::default(), policy: Default::default() },
    )
    .await
    .unwrap();
    invalid(
        oauthz_store::orgs::update(&mut tx, org.id, &oauthz_store::orgs::OrgPatch { name: Some(long.clone()), ..Default::default() }).await,
        "1-200 characters",
    );
    invalid(
        oauthz_store::teams::create(&mut tx, oauthz_store::teams::NewTeam { org_id: org.id, slug: "devs", name: "", description: None, external_id: None })
            .await,
        "1-200 characters",
    );
    let sa = oauthz_store::principals::create_service_account(&mut tx, Some(org.id), "bot", None).await.unwrap();
    invalid(
        oauthz_store::principals::update_service_account(&mut tx, sa.id, &oauthz_store::principals::SaPatch { name: Some("  ".into()), ..Default::default() })
            .await,
        "1-200 characters",
    );

    // Users and credentials.
    let new = |username: Option<&str>, email: Option<&str>, metadata| oauthz_store::users::NewUser {
        username: username.map(str::to_owned),
        email: email.map(str::to_owned),
        metadata,
        ..serde_json::from_value(json!({})).unwrap()
    };
    invalid(oauthz_store::users::create(&mut tx, &new(None, None, None), None).await, "a username or an email");
    invalid(oauthz_store::users::create(&mut tx, &new(None, Some("not-an-email"), None), None).await, "invalid email");
    invalid(oauthz_store::users::create(&mut tx, &new(Some("lee"), None, Some(json!([1]))), None).await, "metadata must be a JSON object");
    let lee = oauthz_store::users::create(&mut tx, &new(Some("lee"), None, None), None).await.unwrap();
    let cred = |user_id, kind| oauthz_store::credentials::NewCredential { user_id, kind, name: None, lookup_key: None, data: json!({}), confirmed: true };
    invalid(oauthz_store::credentials::add(&mut tx, cred(lee.id, oauthz_store::credentials::Kind::Password)).await, "users::set_password");

    // Domains and team roles.
    invalid(oauthz_store::domains::add(&mut tx, None, "localhost", "example.com").await, "fully qualified");
    let team =
        oauthz_store::teams::create(&mut tx, oauthz_store::teams::NewTeam { org_id: org.id, slug: "devs", name: "Devs", description: None, external_id: None })
            .await
            .unwrap();
    invalid(oauthz_store::teams::add_member(&mut tx, &team, Principal::User(lee.id), "owner").await, "team role must be one of");

    // Rows that are not there.
    let ghost_org = oauthz_zid::OrgId::generate();
    assert!(matches!(oauthz_store::orgs::delete(&mut tx, ghost_org).await, Err(StoreError::NotFound)));
    let ghost_user = oauthz_zid::UserId::generate();
    assert!(matches!(oauthz_store::users::set_state(&mut tx, ghost_user, oauthz_domain::UserState::Locked).await, Err(StoreError::NotFound)));
    assert!(matches!(oauthz_store::users::delete(&mut tx, ghost_user).await, Err(StoreError::NotFound)));
    let ghost_tenant = oauthz_zid::TenantId::generate();
    assert!(matches!(oauthz_store::tenants::set_settings(&mut tx, ghost_tenant, &Default::default()).await, Err(StoreError::NotFound)));
    assert!(matches!(oauthz_store::tenants::delete(&mut tx, ghost_tenant).await, Err(StoreError::NotFound)));
    invalid(oauthz_store::tenants::delete(&mut tx, t.id).await, "the default tenant cannot be deleted");

    // A state change away from active is recorded with the state's name.
    oauthz_store::users::set_state(&mut tx, lee.id, oauthz_domain::UserState::Pending).await.unwrap();
    oauthz_store::users::set_state(&mut tx, lee.id, oauthz_domain::UserState::Locked).await.unwrap();
    tx.commit().await.unwrap();
    let lee = oauthz_store::users::get(&state.db, t.id, lee.id).await.unwrap();
    assert_eq!(lee.state, oauthz_domain::UserState::Locked);

    // A reference to a row that does not exist (foreign key) is invalid input.
    let mut tx2 = begin(&state, t.id).await;
    invalid(oauthz_store::credentials::add(&mut tx2, cred(ghost_user, oauthz_store::credentials::Kind::Totp)).await, "referenced resource does not exist");
}

#[tokio::test]
async fn scim_group_replace_keeps_service_account_members() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let t = oauthz_store::tenants::default_tenant(&state.db).await.unwrap();
    let mut tx = begin(&state, t.id).await;
    let org = oauthz_store::orgs::create(
        &mut tx,
        oauthz_store::orgs::NewOrg { parent_id: None, slug: "acme", name: "Acme", branding: Default::default(), policy: Default::default() },
    )
    .await
    .unwrap();
    let team =
        oauthz_store::teams::create(&mut tx, oauthz_store::teams::NewTeam { org_id: org.id, slug: "devs", name: "Devs", description: None, external_id: None })
            .await
            .unwrap();
    let new = |u: &str| oauthz_store::users::NewUser { username: Some(u.to_owned()), ..serde_json::from_value(json!({})).unwrap() };
    let (a, b) = (oauthz_store::users::create(&mut tx, &new("a"), None).await.unwrap(), oauthz_store::users::create(&mut tx, &new("b"), None).await.unwrap());
    let sa = oauthz_store::principals::create_service_account(&mut tx, Some(org.id), "bot", None).await.unwrap();
    oauthz_store::teams::add_member(&mut tx, &team, Principal::ServiceAccount(sa.id), "maintainer").await.unwrap();
    oauthz_store::teams::add_member(&mut tx, &team, Principal::User(a.id), "member").await.unwrap();
    // a goes, b comes, the service account stays.
    oauthz_store::teams::set_members(&mut tx, &team, &[b.id, b.id]).await.unwrap();
    tx.commit().await.unwrap();
    let mut members: Vec<(String, String)> =
        oauthz_store::teams::members(&state.db, t.id, team.id).await.unwrap().into_iter().map(|m| (m.principal_id, m.role)).collect();
    members.sort();
    let mut want = vec![(b.id.to_string(), "member".to_owned()), (sa.id.to_string(), "maintainer".to_owned())];
    want.sort();
    assert_eq!(members, want);
}

#[tokio::test]
async fn listed_keys_show_their_kid() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let (s, rot) = call(&app, Method::POST, BASE, "/api/v1/keys/rotate", Some(&super_token), Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{rot}");
    let (s, b) = call(&app, Method::GET, BASE, "/api/v1/keys", Some(&super_token), None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let keys = b["keys"].as_array().unwrap();
    assert!(!keys.is_empty());
    assert!(keys.iter().all(|k| k["kid"].as_str().is_some_and(|kid| !kid.is_empty())), "{b}");
    assert!(keys.iter().any(|k| k["status"] == "active"), "{b}");
}
