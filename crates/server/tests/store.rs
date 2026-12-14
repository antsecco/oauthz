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

fn corrupt<T>(r: Result<T, StoreError>, want: &str) {
    match r {
        Err(StoreError::Corrupt(m)) => assert!(m.contains(want), "want {want:?}, got {m:?}"),
        other => panic!("want Corrupt({want:?}), got {:?}", other.map(|_| ())),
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
    invalid(oauthz_store::scim::create(&mut tx, None, &long, None).await, "1-200 characters");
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
    let c = oauthz_store::users::create(&mut tx, &new("c"), None).await.unwrap();
    oauthz_store::teams::add_member(&mut tx, &team, Principal::User(c.id), "member").await.unwrap();
    let sa = oauthz_store::principals::create_service_account(&mut tx, Some(org.id), "bot", None).await.unwrap();
    oauthz_store::teams::add_member(&mut tx, &team, Principal::ServiceAccount(sa.id), "maintainer").await.unwrap();
    oauthz_store::teams::add_member(&mut tx, &team, Principal::User(a.id), "member").await.unwrap();
    // a goes, b comes, c and the service account stay.
    oauthz_store::teams::set_members(&mut tx, &team, &[b.id, c.id, b.id]).await.unwrap();
    tx.commit().await.unwrap();
    let mut members: Vec<(String, String)> =
        oauthz_store::teams::members(&state.db, t.id, team.id).await.unwrap().into_iter().map(|m| (m.principal_id, m.role)).collect();
    members.sort();
    let mut want = vec![(b.id.to_string(), "member".to_owned()), (c.id.to_string(), "member".to_owned()), (sa.id.to_string(), "maintainer".to_owned())];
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

/// Rows the store did not write itself (a bad restore, a manual edit) are
/// reported as corrupt rather than trusted.
#[tokio::test]
async fn corrupt_rows_are_reported() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let t = oauthz_store::tenants::default_tenant(&state.db).await.unwrap();
    let mut tx = begin(&state, t.id).await;
    let org = oauthz_store::orgs::create(
        &mut tx,
        oauthz_store::orgs::NewOrg { parent_id: None, slug: "acme", name: "Acme", branding: Default::default(), policy: Default::default() },
    )
    .await
    .unwrap();
    let project = oauthz_store::projects::create(&mut tx, org.id, "web", "Web").await.unwrap();
    let new_app = |jwks| oauthz_store::apps::NewApp {
        owner: oauthz_store::apps::Owner::Project(project.id),
        name: "portal".into(),
        app_type: oauthz_domain::AppType::Web,
        redirect_uris: vec!["https://app.example/cb".into()],
        post_logout_redirect_uris: vec![],
        allowed_scopes: vec!["openid".into()],
        grant_types: None,
        allowed_orgs: vec![],
        jwks,
        token_endpoint_auth_method: None,
        tls_client_auth: None,
    };
    invalid(oauthz_store::apps::create(&mut tx, new_app(Some(json!({"not": "a set"})))).await, "jwks must be a JWK set");
    let (app_row, _) = oauthz_store::apps::create(&mut tx, new_app(None)).await.unwrap();
    let (target, _) = oauthz_store::actions::create_target(
        &mut tx,
        &state.sealer,
        &oauthz_store::actions::NewTarget {
            name: "fn".into(),
            target_type: oauthz_store::actions::TargetType::Call,
            endpoint: "https://hooks.example/fn".into(),
            timeout_ms: None,
            interrupt_on_error: false,
        },
    )
    .await
    .unwrap();
    oauthz_store::actions::set_execution(&mut tx, "function:pre_userinfo", &[target.id]).await.unwrap();
    tx.commit().await.unwrap();
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/keys/rotate", Some(&super_token), Some(json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    let exec = |sql: &'static str, arg: Vec<u8>| {
        let db = state.db.clone();
        async move { sqlx::query(sql).bind(arg).execute(&db).await.unwrap() }
    };
    let short = vec![0u8; 3];

    // A client secret hash, a login flow binding and an OTP hash of the wrong length.
    exec("UPDATE apps SET client_secret_hash = $1", short.clone()).await;
    corrupt(oauthz_store::apps::get(&state.db, t.id, app_row.id).await, "secret hash");
    let fid = oauthz_store::oauth::create_flow(
        &state.db,
        oauthz_store::oauth::NewFlow {
            tenant_id: t.id,
            kind: "authorize",
            org_id: None,
            binding_hash: &[7; 32],
            request: &json!({}),
            ttl_secs: 60,
            user_id: None,
            session_id: None,
        },
    )
    .await
    .unwrap();
    exec("UPDATE login_flows SET binding_hash = $1", short.clone()).await;
    corrupt(oauthz_store::oauth::get_flow(&state.db, t.id, fid).await, "binding hash");
    let oid = oauthz_zid::OtpId::generate();
    sqlx::query(
        "INSERT INTO otp_challenges (id, tenant_id, channel, purpose, destination, code_hash, expires_at)
         VALUES ($1, $2, 'email', 'login', 'lee@example.com', $3, now() + interval '5 minutes')",
    )
    .bind(oid.to_string())
    .bind(t.id.to_string())
    .bind(&short)
    .execute(&state.db)
    .await
    .unwrap();
    let mut conn = state.db.acquire().await.unwrap();
    corrupt(oauthz_store::otp::lock(&mut conn, t.id, oid).await, "otp hash");
    drop(conn);

    // A signing key whose public JWK lost its kid.
    sqlx::query("UPDATE signing_keys SET public_jwk = public_jwk - 'kid'").execute(&state.db).await.unwrap();
    corrupt(oauthz_store::keys::active(&state.db, &state.sealer, t.id, "RS256").await, "jwk kid");

    // Sealed secrets that open but hold the wrong thing.
    let not_utf8 = state.sealer.seal(&oauthz_store::actions::signing_key_context(target.id), &[0xff, 0xfe]);
    exec("UPDATE action_targets SET signing_key_sealed = $1", not_utf8).await;
    corrupt(oauthz_store::actions::resolve_sync(&state.db, &state.sealer, t.id, &["function:pre_userinfo".into()]).await, "not utf-8");
    let mut sealer = state.sealer.clone();
    oauthz_store::deployment::load_kdf(&state.db, &mut sealer).await.unwrap();
    exec("UPDATE deployment_secrets SET sealed = $1 WHERE name = 'kdf'", sealer.seal("deployment_secret:kdf", b"short")).await;
    corrupt(oauthz_store::deployment::load_kdf(&state.db, &mut sealer).await, "kdf secret");
}

/// Filters and optional fields that the HTTP layer does not pass through.
#[tokio::test]
async fn store_filters_and_defaults() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let t = oauthz_store::tenants::default_tenant(&state.db).await.unwrap();
    let mut tx = begin(&state, t.id).await;
    let org = |parent_id, slug| oauthz_store::orgs::NewOrg { parent_id, slug, name: "Org", branding: Default::default(), policy: Default::default() };
    let root = oauthz_store::orgs::create(&mut tx, org(None, "root")).await.unwrap();
    let child = oauthz_store::orgs::create(&mut tx, org(Some(root.id), "child")).await.unwrap();
    let grandchild = oauthz_store::orgs::create(&mut tx, org(Some(child.id), "grandchild")).await.unwrap();
    assert_eq!(grandchild.ancestors, vec![root.id, child.id]);
    invalid(oauthz_store::domains::add(&mut tx, None, "not a host", "example.com").await, "invalid hostname");

    // A PAT for an owner that is not in the tenant.
    invalid(
        oauthz_store::principals::create_pat(
            &mut tx,
            oauthz_store::principals::NewPat {
                owner: Principal::User(oauthz_zid::UserId::generate()),
                name: "ci",
                scopes: vec![],
                org_id: None,
                expires_at: None,
            },
        )
        .await,
        "token owner does not exist",
    );

    let project = oauthz_store::projects::create(&mut tx, child.id, "web", "Web").await.unwrap();
    let sa = oauthz_store::principals::create_service_account(&mut tx, Some(child.id), "bot", None).await.unwrap();
    let team = oauthz_store::teams::create(
        &mut tx,
        oauthz_store::teams::NewTeam { org_id: child.id, slug: "devs", name: "Devs", description: None, external_id: None },
    )
    .await
    .unwrap();
    let perms = ["admin".to_owned(), "member".to_owned()];
    let role = oauthz_store::roles::create(
        &mut tx,
        oauthz_store::roles::NewRole { org_id: Some(child.id), key: "ops", name: "Ops", description: None, permissions: &perms },
    )
    .await
    .unwrap();
    // Dropping a permission removes its grant.
    let patch = oauthz_store::roles::RolePatch { permissions: Some(vec!["member".into()]), ..Default::default() };
    let role = oauthz_store::roles::update(&mut tx, &role, &patch).await.unwrap();
    assert_eq!(role.permissions, vec!["member".to_owned()]);

    tx.commit().await.unwrap();

    let page = oauthz_store::Keyset { after: None, limit: 50 };
    let ids = |orgs: Vec<oauthz_domain::Org>| orgs.into_iter().map(|o| o.id).collect::<Vec<_>>();
    assert_eq!(ids(oauthz_store::orgs::list(&state.db, t.id, Some(child.id), page).await.unwrap()), vec![grandchild.id]);
    let projects = oauthz_store::projects::list(&state.db, t.id, Some(child.id), page).await.unwrap();
    assert_eq!(projects.iter().map(|p| p.id).collect::<Vec<_>>(), vec![project.id]);
    assert!(oauthz_store::projects::list(&state.db, t.id, Some(root.id), page).await.unwrap().is_empty());
    let sas = oauthz_store::principals::list_service_accounts(&state.db, t.id, Some(Some(child.id)), page).await.unwrap();
    assert_eq!(sas.iter().map(|s| s.id).collect::<Vec<_>>(), vec![sa.id]);
    let roles = oauthz_store::roles::list(&state.db, t.id, Some(child.id), false).await.unwrap();
    assert!(roles.iter().any(|r| r.id == role.id));
    let teams = oauthz_store::teams::list(&state.db, t.id, Some(child.id), Some("D%e_"), page).await.unwrap();
    assert_eq!(teams.iter().map(|t| t.id).collect::<Vec<_>>(), vec![team.id]);
    assert!(oauthz_store::teams::list(&state.db, t.id, None, Some("ops"), page).await.unwrap().is_empty());
}

/// Constraint violations raised without a constraint name (by a trigger or
/// a function) still map to a conflict or invalid input.
#[tokio::test]
async fn unnamed_constraint_violations() {
    let Ctx { state, _guard: _g, .. } = skip_without_db!();
    let raise = |sql: &'static str| {
        let db = state.db.clone();
        async move { StoreError::from(sqlx::query(sql).execute(&db).await.unwrap_err()) }
    };
    match raise("DO $$ BEGIN RAISE unique_violation USING MESSAGE = 'already taken'; END $$").await {
        StoreError::Conflict(m) => assert_eq!(m, "already taken"),
        other => panic!("{other:?}"),
    }
    invalid::<()>(Err(raise("DO $$ BEGIN RAISE foreign_key_violation USING MESSAGE = 'gone'; END $$").await), "referenced resource does not exist (fk)");
}
