//! Self-service SSO and SCIM setup: org administrators create time-limited
//! setup links, and a link's holder (a customer's IT admin without an
//! account) configures the org's identity provider and SCIM tokens through
//! `/setup`, and nothing else.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "a long enough password";

fn saml_cert_b64() -> String {
    let pem = std::fs::read_to_string(format!("{}/../authn/testdata/saml/test-idp.pem", env!("CARGO_MANIFEST_DIR"))).unwrap();
    pem.lines().filter(|l| !l.starts_with("-----")).collect()
}

fn saml_metadata() -> String {
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.acme.test/metadata"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.acme.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#,
        saml_cert_b64()
    )
}

async fn org(app: &axum::Router, su: Option<&str>, slug: &str) -> String {
    let (s, o) = call(app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": slug, "name": format!("{slug} Inc")}))).await;
    assert_eq!(s, StatusCode::CREATED, "{o}");
    o["id"].as_str().unwrap().to_owned()
}

async fn link(app: &axum::Router, su: Option<&str>, org: &str, body: Value) -> Value {
    let (s, l) = call(app, Method::POST, BASE, &format!("/api/v1/orgs/{org}/setup-links"), su, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{l}");
    l
}

async fn audit(state: &oauthz_server::AppState, like: &str) -> Vec<(String, Option<String>)> {
    sqlx::query_as("SELECT event_type, actor_cred_id FROM audit_events WHERE event_type LIKE $1 ORDER BY seq").bind(like).fetch_all(&state.db).await.unwrap()
}

#[tokio::test]
async fn org_admins_create_list_and_revoke_setup_links() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let acme = org(&app, su, "acme").await;
    let links = format!("/api/v1/orgs/{acme}/setup-links");

    // Defaults: both capabilities, seven days.
    let l = link(&app, su, &acme, json!({"name": "Acme IT"})).await;
    let token = l["token"].as_str().unwrap();
    assert!(token.starts_with("oaz_setup_"), "{l}");
    assert_eq!(l["url"], format!("https://{BASE}/ui/setup#{token}"));
    assert_eq!((l["org_id"].as_str(), l["sso"].as_bool(), l["scim"].as_bool()), (Some(acme.as_str()), Some(true), Some(true)));
    let expires = time::OffsetDateTime::parse(l["expires_at"].as_str().unwrap(), &time::format_description::well_known::Rfc3339).unwrap();
    let days = (expires - time::OffsetDateTime::now_utc()).whole_hours();
    assert!((7 * 24 - 1..=7 * 24).contains(&days), "{days}");
    assert!(l["idp_id"].as_str().unwrap().contains(":idp:"), "{l}");
    let short = link(&app, su, &acme, json!({"name": "SCIM only", "expires_in": 3600, "sso": false})).await;
    assert_eq!((short["sso"].as_bool(), short["scim"].as_bool()), (Some(false), Some(true)));

    // Listed without their tokens or URLs.
    let (s, list) = call(&app, Method::GET, BASE, &links, su, None).await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let listed = list["setup_links"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.iter().all(|x| x.get("token").is_none() && x.get("url").is_none()), "{list}");

    for (body, why) in [
        (json!({"name": " "}), "name must be"),
        (json!({"name": "x".repeat(201)}), "name must be"),
        (json!({"name": "x", "sso": false, "scim": false}), "allow sso, scim or both"),
        (json!({"name": "x", "expires_in": 3599}), "expires_in must be 3600 to 2592000"),
        (json!({"name": "x", "expires_in": 31 * 24 * 3600}), "expires_in must be"),
    ] {
        let (s, e) = call(&app, Method::POST, BASE, &links, su, Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {e}");
        assert!(e["detail"].as_str().unwrap().contains(why), "{body}: {e}");
    }
    let (s, _) = call(&app, Method::POST, BASE, &links, su, Some(json!({"name": "x", "idp": "y"}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // The store refuses an org it does not know.
    let tenant: String = sqlx::query_scalar("SELECT id FROM tenants WHERE is_default").fetch_one(&state.db).await.unwrap();
    let ctx = oauthz_store::AuditCtx { tenant_id: tenant.parse().unwrap(), actor: oauthz_store::Actor::system(), meta: Default::default() };
    let mut tx = oauthz_store::AuditedTx::begin(&state.db, ctx).await.unwrap();
    let r = oauthz_store::setup::create(&mut tx, oauthz_zid::OrgId::generate(), "x", true, true, time::OffsetDateTime::now_utc()).await;
    assert!(matches!(r, Err(oauthz_store::StoreError::NotFound)), "{r:?}");
    drop(tx);

    // The org's own admin may manage them; a plain member and another org's
    // admin may not.
    let mut cookies = Vec::new();
    for name in ["olga", "pat", "bart"] {
        let (s, u) =
            call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": name, "email": format!("{name}@example.com"), "password": PASSWORD})))
                .await;
        assert!(s.is_success(), "{u}");
        cookies.push((u["id"].as_str().unwrap().to_owned(), browser_sign_in(&app, BASE, name, PASSWORD).await));
    }
    let beta = org(&app, su, "beta").await;
    for (o, who, role) in [(&acme, 0, "admin"), (&acme, 1, "member"), (&beta, 2, "admin")] {
        let (s, b) =
            call(&app, Method::POST, BASE, &format!("/api/v1/orgs/{o}/members"), su, Some(json!({"principal_id": cookies[who].0, "role": role}))).await;
        assert!(s.is_success(), "{b}");
    }
    let r = ui_call(&app, BASE, Method::POST, &links, &cookies[0].1, Some(json!({"name": "by olga"}))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&r.body));
    let olgas = r.json()["id"].as_str().unwrap().to_owned();
    for cookie in [&cookies[1].1, &cookies[2].1] {
        for (m, path, body) in [
            (Method::GET, links.clone(), None),
            (Method::POST, links.clone(), Some(json!({"name": "x"}))),
            (Method::DELETE, format!("/api/v1/setup-links/{olgas}"), None),
        ] {
            let r = ui_call(&app, BASE, m, &path, cookie, body).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", String::from_utf8_lossy(&r.body));
        }
    }
    let r = ui_call(&app, BASE, Method::DELETE, &format!("/api/v1/setup-links/{olgas}"), &cookies[0].1, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    // Another tenant sees none of them.
    let (s, other) = call(&app, Method::POST, BASE, "/api/v1/system/tenants", su, Some(json!({"slug": "other", "name": "Other"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{other}");
    let admin = Some(other["admin"]["token"].as_str().unwrap());
    let host = "other.auth.example.com";
    let (s, _) = call(&app, Method::DELETE, host, &format!("/api/v1/setup-links/{}", l["id"].as_str().unwrap()), admin, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, Method::GET, host, "/setup", Some(token), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Revoked once, then gone; the link stops working.
    let del = format!("/api/v1/setup-links/{}", l["id"].as_str().unwrap());
    assert_eq!(call(&app, Method::GET, BASE, "/setup", Some(token), None).await.0, StatusCode::OK);
    assert_eq!(call(&app, Method::DELETE, BASE, &del, su, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, Method::DELETE, BASE, &del, su, None).await.0, StatusCode::NOT_FOUND);
    let (s, e) = call(&app, Method::GET, BASE, "/setup", Some(token), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(e["detail"].as_str().unwrap().contains("invalid, expired or revoked"), "{e}");
    let (_, list) = call(&app, Method::GET, BASE, &links, su, None).await;
    assert!(list["setup_links"].as_array().unwrap().iter().any(|x| x["id"] == l["id"] && x["revoked_at"].is_string()), "{list}");

    let events: Vec<String> = audit(&state, "setup.%").await.into_iter().map(|(e, _)| e).collect();
    assert_eq!(events, ["setup.link_created", "setup.link_created", "setup.link_created", "setup.link_revoked", "setup.link_revoked"]);
}

#[tokio::test]
async fn a_setup_link_configures_the_orgs_identity_provider() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let acme = org(&app, su, "acme").await;
    let l = link(&app, su, &acme, json!({"name": "Acme IT"})).await;
    let (tok, idp, lid) = (l["token"].as_str().unwrap(), l["idp_id"].as_str().unwrap(), l["id"].as_str().unwrap());
    let t = Some(tok);

    // Before anything is configured: the org, the values for the IdP.
    let (s, o) = call(&app, Method::GET, BASE, "/setup", t, None).await;
    assert_eq!(s, StatusCode::OK, "{o}");
    assert_eq!((o["org"]["id"].as_str(), o["org"]["name"].as_str(), o["name"].as_str()), (Some(acme.as_str()), Some("acme Inc"), Some("Acme IT")));
    assert_eq!((o["sso"].as_bool(), o["scim"].as_bool(), o["idp"].clone()), (Some(true), Some(true), Value::Null));
    assert_eq!(o["service_provider"]["saml_entity_id"], format!("https://{BASE}/login/saml/{idp}"));
    assert_eq!(o["service_provider"]["saml_acs_url"], format!("https://{BASE}/login/saml/acs"));
    assert_eq!(o["service_provider"]["saml_metadata_url"], format!("https://{BASE}/login/saml/{idp}/metadata"));
    assert!(o["service_provider"]["oidc_redirect_uri"].as_str().unwrap().ends_with("/login/callback"), "{o}");
    assert!(o["idp_kinds"].as_array().unwrap().iter().any(|k| k == "saml"), "{o}");
    assert_eq!(o["scim_base_url"], format!("https://{BASE}/scim/v2"));
    assert_eq!(o["scim_tokens"], json!([]));
    assert_eq!(o["expires_at"], l["expires_at"]);
    assert_eq!(call(&app, Method::DELETE, BASE, "/setup/idp", t, None).await.0, StatusCode::NOT_FOUND);

    // Only enterprise kinds, and the usual validation.
    let saml = json!({"kind": "saml", "name": "Acme SSO", "config": {"saml_metadata": saml_metadata()}, "email_domains": ["acme.test"]});
    for (body, why) in [
        (json!({"kind": "github", "name": "x", "config": {"client_id": "c"}}), "kind must be one of"),
        (json!({"kind": "ldap", "name": "x"}), "kind must be one of"),
        (json!({"kind": "saml", "name": " ", "config": {"saml_metadata": saml_metadata()}}), "name must be"),
        (json!({"kind": "saml", "name": "x".repeat(201), "config": {"saml_metadata": saml_metadata()}}), "name must be"),
        (json!({"kind": "saml", "name": "x"}), "saml_entity_id"),
        (json!({"kind": "oidc", "name": "x", "config": {"client_id": "c", "issuer": "http://idp.acme.test"}}), "https URL"),
        (json!({"kind": "saml", "name": "x", "config": {"saml_metadata": saml_metadata()}, "email_domains": ["not a domain"]}), "invalid email domain"),
    ] {
        let (s, e) = call(&app, Method::PUT, BASE, "/setup/idp", t, Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {e}");
        assert!(e["detail"].as_str().unwrap().contains(why), "{body}: {e}");
    }
    let (s, _) = call(&app, Method::PUT, BASE, "/setup/idp", t, Some(json!({"kind": "saml", "name": "x", "org_id": acme}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    // Created under the reserved id, owned by the org.
    let (s, i) = call(&app, Method::PUT, BASE, "/setup/idp", t, Some(saml)).await;
    assert_eq!(s, StatusCode::CREATED, "{i}");
    assert_eq!((i["id"].as_str(), i["org_id"].as_str(), i["kind"].as_str()), (Some(idp), Some(acme.as_str()), Some("saml")));
    assert_eq!(i["config"]["saml_entity_id"], "https://idp.acme.test/metadata");
    assert_eq!(i["saml"]["sp_entity_id"], format!("https://{BASE}/login/saml/{idp}"));
    assert_eq!((i["enabled"].as_bool(), i["has_client_secret"].as_bool()), (Some(true), Some(false)));
    let (s, o) = call(&app, Method::GET, BASE, "/setup", t, None).await;
    assert_eq!((s, o["idp"]["id"].as_str()), (StatusCode::OK, Some(idp)));
    // The org's administrators see it in the console; its SP metadata is served.
    let (_, list) = call(&app, Method::GET, BASE, &format!("/api/v1/idps?org_id={acme}"), su, None).await;
    assert!(list["idps"].as_array().unwrap().iter().any(|x| x["id"] == idp), "{list}");
    let r = raw(&app, Method::GET, &format!("/login/saml/{idp}/metadata"), &[], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&r.body).contains(&format!("/login/saml/{idp}")));

    // Replaced, also with another kind: a secret is kept until replaced or
    // removed with an empty string.
    let oidc = |secret: Option<&str>| {
        let mut b = json!({"kind": "okta", "name": "Acme Okta", "config": {"client_id": "acme-client", "domain": "acme.okta.com"}, "enabled": false});
        if let Some(s) = secret {
            b["client_secret"] = json!(s);
        }
        b
    };
    let sealed = || async {
        let r: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT client_secret_sealed FROM identity_providers WHERE id = $1").bind(idp).fetch_one(&state.db).await.unwrap();
        r
    };
    let (s, i) = call(&app, Method::PUT, BASE, "/setup/idp", t, Some(oidc(Some("s3cret")))).await;
    assert_eq!(s, StatusCode::OK, "{i}");
    assert_eq!((i["kind"].as_str(), i["enabled"].as_bool(), i["has_client_secret"].as_bool()), (Some("okta"), Some(false), Some(true)));
    assert!(i.get("client_secret").is_none() && !i.to_string().contains("s3cret"), "{i}");
    let first = sealed().await.unwrap();
    let (_, i) = call(&app, Method::PUT, BASE, "/setup/idp", t, Some(oidc(None))).await;
    assert_eq!(i["has_client_secret"], true);
    assert_eq!(sealed().await.unwrap(), first);
    let (_, i) = call(&app, Method::PUT, BASE, "/setup/idp", t, Some(oidc(Some("")))).await;
    assert_eq!(i["has_client_secret"], false);
    assert_eq!(sealed().await, None);

    // Deleted, then nothing to delete.
    assert_eq!(call(&app, Method::DELETE, BASE, "/setup/idp", t, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, Method::DELETE, BASE, "/setup/idp", t, None).await.0, StatusCode::NOT_FOUND);
    let (_, o) = call(&app, Method::GET, BASE, "/setup", t, None).await;
    assert_eq!(o["idp"], Value::Null);

    // Audited as the link's doing.
    let events = audit(&state, "idp.%").await;
    let kinds: Vec<&str> = events.iter().map(|(e, _)| e.as_str()).collect();
    assert_eq!(kinds, ["idp.created", "idp.updated", "idp.updated", "idp.updated", "idp.deleted"]);
    assert!(events.iter().all(|(_, cred)| cred.as_deref() == Some(lid)), "{events:?}");

    // A link without SSO cannot touch it, and shows no SSO values.
    let scim_only = link(&app, su, &acme, json!({"name": "SCIM", "sso": false})).await;
    let st = scim_only["token"].as_str();
    let (_, o) = call(&app, Method::GET, BASE, "/setup", st, None).await;
    assert!(o.get("service_provider").is_none() && o.get("idp").is_none() && o["scim_base_url"].is_string(), "{o}");
    for (m, body) in [(Method::PUT, Some(json!({"kind": "saml", "name": "x"}))), (Method::DELETE, None)] {
        let (s, e) = call(&app, m, BASE, "/setup/idp", st, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
        assert!(e["detail"].as_str().unwrap().contains("does not allow configuring single sign-on"), "{e}");
    }
}

#[tokio::test]
async fn a_setup_link_creates_the_orgs_scim_tokens() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let acme = org(&app, su, "acme").await;
    let l = link(&app, su, &acme, json!({"name": "Acme IT"})).await;
    let t = l["token"].as_str();

    let (s, e) = call(&app, Method::POST, BASE, "/setup/scim-tokens", t, Some(json!({"name": " "}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    let (s, k) = call(&app, Method::POST, BASE, "/setup/scim-tokens", t, Some(json!({"name": "Okta provisioning"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{k}");
    let secret = k["token"].as_str().unwrap();
    assert!(secret.starts_with("oaz_scim_"), "{k}");
    assert_eq!((k["org_id"].as_str(), k["base_url"].as_str()), (Some(acme.as_str()), Some(format!("https://{BASE}/scim/v2").as_str())));

    // The token provisions the org.
    let r = raw(&app, Method::GET, "/scim/v2/Users", &[("authorization", format!("Bearer {secret}"))], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", String::from_utf8_lossy(&r.body));

    // The link lists the tokens it created, not the org's others, and may
    // revoke only its own.
    let (_, theirs) = call(&app, Method::POST, BASE, "/api/v1/scim-tokens", su, Some(json!({"name": "console", "org_id": acme}))).await;
    let (_, o) = call(&app, Method::GET, BASE, "/setup", t, None).await;
    let listed = o["scim_tokens"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{o}");
    assert_eq!(listed[0]["id"], k["id"]);
    assert!(listed[0].get("token").is_none());
    let (s, _) = call(&app, Method::DELETE, BASE, &format!("/setup/scim-tokens/{}", theirs["id"].as_str().unwrap()), t, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let mine = format!("/setup/scim-tokens/{}", k["id"].as_str().unwrap());
    assert_eq!(call(&app, Method::DELETE, BASE, &mine, t, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, Method::DELETE, BASE, &mine, t, None).await.0, StatusCode::NOT_FOUND);
    let r = raw(&app, Method::GET, "/scim/v2/Users", &[("authorization", format!("Bearer {secret}"))], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let events = audit(&state, "scim.token_%").await;
    let link_events: Vec<&str> = events.iter().filter(|(_, c)| c.as_deref() == l["id"].as_str()).map(|(e, _)| e.as_str()).collect();
    assert_eq!(link_events, ["scim.token_created", "scim.token_revoked"]);

    // What a link created outlives it: revoking the link keeps a token working.
    let (_, kept) = call(&app, Method::POST, BASE, "/setup/scim-tokens", t, Some(json!({"name": "kept"}))).await;
    let kept = kept["token"].as_str().unwrap().to_owned();
    let del = format!("/api/v1/setup-links/{}", l["id"].as_str().unwrap());
    assert_eq!(call(&app, Method::DELETE, BASE, &del, su, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, Method::GET, BASE, "/setup", t, None).await.0, StatusCode::UNAUTHORIZED);
    let r = raw(&app, Method::GET, "/scim/v2/Users", &[("authorization", format!("Bearer {kept}"))], None).await;
    assert_eq!(r.status, StatusCode::OK);

    // A link without SCIM cannot, and shows no SCIM values.
    let sso_only = link(&app, su, &acme, json!({"name": "SSO", "scim": false})).await;
    let st = sso_only["token"].as_str();
    let (_, o) = call(&app, Method::GET, BASE, "/setup", st, None).await;
    assert!(o.get("scim_base_url").is_none() && o.get("scim_tokens").is_none() && o["service_provider"].is_object(), "{o}");
    for (m, path, body) in [(Method::POST, "/setup/scim-tokens".to_owned(), Some(json!({"name": "x"}))), (Method::DELETE, mine.clone(), None)] {
        let (s, e) = call(&app, m, BASE, &path, st, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{e}");
        assert!(e["detail"].as_str().unwrap().contains("does not allow creating SCIM tokens"), "{e}");
    }
}

#[tokio::test]
async fn only_live_setup_links_are_accepted() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let acme = org(&app, su, "acme").await;
    let l = link(&app, su, &acme, json!({"name": "Acme IT"})).await;
    let tok = l["token"].as_str().unwrap();

    // No bearer, another scheme, a wrong token: refused.
    for h in [vec![], vec![("authorization", format!("Basic {tok}"))], vec![("authorization", "Bearer oaz_setup_wrong".to_owned())]] {
        let r = raw(&app, Method::GET, "/setup", &h, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{h:?}");
        assert_eq!(r.headers["cache-control"], "no-store");
    }
    let r = raw(&app, Method::GET, "/setup", &[("authorization", format!("bearer {tok}"))], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["cache-control"], "no-store");

    // An expired link is refused.
    sqlx::query("UPDATE setup_links SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(l["id"].as_str().unwrap())
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(call(&app, Method::GET, BASE, "/setup", Some(tok), None).await.0, StatusCode::UNAUTHORIZED);

    // A storage failure is the server's.
    let live = link(&app, su, &acme, json!({"name": "live"})).await;
    let lt = live["token"].as_str();
    sqlx::query("ALTER TABLE identity_providers RENAME TO identity_providers_gone").execute(&state.db).await.unwrap();
    let (s, _) = call(&app, Method::GET, BASE, "/setup", lt, None).await;
    sqlx::query("ALTER TABLE identity_providers_gone RENAME TO identity_providers").execute(&state.db).await.unwrap();
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("ALTER TABLE setup_links RENAME TO setup_links_gone").execute(&state.db).await.unwrap();
    let (s, _) = call(&app, Method::GET, BASE, "/setup", lt, None).await;
    sqlx::query("ALTER TABLE setup_links_gone RENAME TO setup_links").execute(&state.db).await.unwrap();
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(call(&app, Method::GET, BASE, "/setup", lt, None).await.0, StatusCode::OK);
}
