//! App registration and updates (`store/apps.rs`): grant types and client
//! authentication that do not suit the client, JWK sets, names and
//! descriptions, every field an update can change, and secrets of public
//! clients.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

#[tokio::test]
async fn registration_and_update_rules() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = |m: Method, path: String, body: Option<Value>| {
        let (app, tok) = (app.clone(), super_token.clone());
        async move { call(&app, m, BASE, &path, Some(&tok), body).await }
    };
    let (_, o) = su(Method::POST, "/api/v1/orgs".into(), Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let alpha = o["id"].as_str().unwrap().to_owned();
    let (_, p) = su(Method::POST, "/api/v1/projects".into(), Some(json!({"org_id": alpha, "slug": "p", "name": "P"}))).await;
    let apps = format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap());
    let cb = json!(["https://app.example/cb"]);
    let key = oauthz_oidc::pq::PqSigningKey::generate(oauthz_oidc::pq::PqAlg::MlDsa65).unwrap().public_jwk().clone();
    let pkj =
        |keys: Value| json!({"name": "x", "app_type": "web", "redirect_uris": cb, "token_endpoint_auth_method": "private_key_jwt", "jwks": {"keys": keys}});
    let with = |f: &dyn Fn(&mut Value)| {
        let mut k = key.clone();
        f(&mut k);
        json!([k])
    };

    // Refused at registration.
    for (body, why) in [
        (json!({"name": "x", "app_type": "web", "redirect_uris": cb, "grant_types": ["implicit"]}), "unsupported grant type"),
        (json!({"name": "x", "app_type": "web", "redirect_uris": cb, "token_endpoint_auth_method": "magic"}), "unsupported token_endpoint_auth_method"),
        (json!({"name": "x", "app_type": "web", "redirect_uris": cb, "token_endpoint_auth_method": "none"}), "must authenticate"),
        (json!({"name": "x", "app_type": "spa", "redirect_uris": cb, "token_endpoint_auth_method": "client_secret_basic"}), "cannot authenticate"),
        (json!({"name": "x", "app_type": "web", "redirect_uris": cb, "token_endpoint_auth_method": "private_key_jwt", "jwks": {"keys": []}}), "1 to 10 keys"),
        (
            json!({"name": "x", "app_type": "web", "redirect_uris": cb, "token_endpoint_auth_method": "private_key_jwt", "jwks": {"keys": vec![key.clone(); 11]}}),
            "1 to 10 keys",
        ),
        (pkj(json!([{"kty": "AKP"}])), "needs a kid"),
        // Only public ML-DSA keys: classical keys are refused, whatever their size.
        (pkj(json!([{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "k1"}])), "only ML-DSA keys"),
        (pkj(json!([{"kty": "EC", "crv": "P-256", "x": "AQ", "y": "AQ", "kid": "k1"}])), "only ML-DSA keys"),
        (pkj(json!([{"kty": "RSA", "n": "AQ", "e": "AQAB", "kid": "k1"}])), "only ML-DSA keys"),
        (pkj(json!([{"kty": "oct", "kid": "k1"}])), "only ML-DSA keys"),
        (pkj(with(&|k| k["alg"] = json!("ES256"))), "alg must be ML-DSA"),
        (pkj(with(&|k| k["alg"] = json!("ML-DSA-87"))), "2592 bytes"),
        (pkj(with(&|k| k["priv"] = json!("AAAA"))), "private key material"),
        (json!({"name": " ", "app_type": "web", "redirect_uris": cb}), "name must be"),
        (json!({"name": "x", "app_type": "web"}), "requires at least one redirect URI"),
    ] {
        let (s, e) = su(Method::POST, apps.clone(), Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {e}");
        assert!(e["detail"].as_str().unwrap().contains(why), "{body}: {e}");
    }

    // An update can change every field, under the same rules.
    let (s, web) = su(Method::POST, apps.clone(), Some(json!({"name": "Web", "app_type": "web", "redirect_uris": cb}))).await;
    assert_eq!(s, StatusCode::CREATED, "{web}");
    let path = format!("/api/v1/apps/{}", web["id"].as_str().unwrap());
    for (body, why) in [
        (json!({"name": ""}), "name must be"),
        (json!({"description": "d".repeat(2001)}), "description is too long"),
        (json!({"grant_types": ["implicit"]}), "unsupported grant type"),
        (json!({"redirect_uris": []}), "requires at least one redirect URI"),
        (json!({"frontchannel_logout_uri": "http://app.example/fc"}), "frontchannel_logout_uri must be an https URL"),
        (json!({"backchannel_logout_uri": "not a url"}), "backchannel_logout_uri must be an absolute URL"),
        (json!({"resource_uri": format!("https://api.example/{}", "r".repeat(2000))}), "resource_uri is too long"),
        (json!({"resource_uri": "https://api.example/#frag"}), "resource_uri must be an https URL without a fragment"),
    ] {
        let (s, e) = su(Method::PATCH, path.clone(), Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {e}");
        assert!(e["detail"].as_str().unwrap().contains(why), "{body}: {e}");
    }
    let (s, a) = su(
        Method::PATCH,
        path.clone(),
        Some(json!({
            "name": "Web 2",
            "description": "the web app",
            "post_logout_redirect_uris": ["https://app.example/bye"],
            "allowed_orgs": [alpha],
            "jwks": {"keys": [key]},
            "token_endpoint_auth_method": "private_key_jwt",
            "require_par": true,
            "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(
        (&a["name"], &a["description"], &a["post_logout_redirect_uris"], &a["allowed_orgs"], &a["token_endpoint_auth_method"], &a["require_par"]),
        (&json!("Web 2"), &json!("the web app"), &json!(["https://app.example/bye"]), &json!([alpha]), &json!("private_key_jwt"), &json!(true)),
        "{a}"
    );
    assert_eq!(a["grant_types"], json!(["authorization_code", "refresh_token", "client_credentials"]));

    // Public clients have no secret to rotate.
    let (_, spa) = su(Method::POST, apps.clone(), Some(json!({"name": "SPA", "app_type": "spa", "redirect_uris": cb}))).await;
    let (s, e) = su(Method::POST, format!("/api/v1/apps/{}/secret", spa["id"].as_str().unwrap()), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("not a confidential client"), "{e}");

    // An app that already may ask for `oauthz:api` keeps it through an
    // update that lists it again.
    let api = json!({"allowed_scopes": ["openid", "oauthz:api"]});
    for _ in 0..2 {
        let (s, a) = su(Method::PATCH, path.clone(), Some(api.clone())).await;
        assert_eq!((s, &a["allowed_scopes"]), (StatusCode::OK, &api["allowed_scopes"]), "{a}");
    }

    // Listing pages through the apps; a limit must be a number.
    let (s, first) = su(Method::GET, format!("{apps}?limit=1"), None).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    assert_eq!(first["apps"].as_array().map(Vec::len), Some(1));
    let after = first["next"].as_str().expect("a next page").to_owned();
    let (_, rest) = su(Method::GET, format!("{apps}?limit=10&after={after}"), None).await;
    assert_eq!(rest["apps"].as_array().map(Vec::len), Some(1), "{rest}");
    assert!(rest["next"].is_null());
    assert_ne!(rest["apps"][0]["id"], first["apps"][0]["id"]);
    let (s, e) = su(Method::GET, format!("{apps}?limit=lots"), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
}

/// An app registered for one way of sending its secret refuses the other.
#[tokio::test]
async fn client_secret_basic_and_post_are_enforced() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "auth", "name": "Auth"}))).await;
    let (_, p) = call(&app, Method::POST, BASE, "/api/v1/projects", su, Some(json!({"org_id": o["id"], "slug": "p", "name": "P"}))).await;
    let body = json!({
        "name": "Svc", "app_type": "web", "redirect_uris": ["https://app.example/cb"],
        "grant_types": ["client_credentials"], "token_endpoint_auth_method": "client_secret_basic",
    });
    let (s, a) = call(&app, Method::POST, BASE, &format!("/api/v1/projects/{}/apps", p["id"].as_str().unwrap()), su, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    let (id, secret) = (a["client_id"].as_str().unwrap().to_owned(), a["client_secret"].as_str().unwrap().to_owned());
    let token = |via_basic: bool| {
        let (app, id, secret) = (app.clone(), id.clone(), secret.clone());
        async move {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "client_credentials");
            let mut headers = vec![("content-type", "application/x-www-form-urlencoded".to_owned())];
            if via_basic {
                headers.push(basic(&id, &secret));
            } else {
                form.append_pair("client_id", &id).append_pair("client_secret", &secret);
            }
            raw(&app, Method::POST, "/oauth/token", &headers, Some(form.finish())).await
        }
    };
    assert_eq!(token(true).await.status, StatusCode::OK);
    let r = token(false).await;
    assert_eq!((r.status, &r.json()["error"]), (StatusCode::UNAUTHORIZED, &json!("invalid_client")));

    let (s, a) = call(
        &app,
        Method::PATCH,
        BASE,
        &format!("/api/v1/apps/{}", a["id"].as_str().unwrap()),
        su,
        Some(json!({"token_endpoint_auth_method": "client_secret_post"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(token(false).await.status, StatusCode::OK);
    let r = token(true).await;
    assert_eq!((r.status, &r.json()["error"]), (StatusCode::UNAUTHORIZED, &json!("invalid_client")));
}

#[tokio::test]
async fn tenant_and_organization_clients_work_without_projects() {
    let Ctx { app, state, super_token, _guard, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["login"]["mfa"] = json!("off");
    assert_eq!(call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await.0, StatusCode::OK);
    let (_, alpha) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "alpha", "name": "Alpha"}))).await;
    let (_, beta) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "beta", "name": "Beta"}))).await;
    let alpha_id = alpha["id"].as_str().unwrap();
    let beta_id = beta["id"].as_str().unwrap();
    let password = "a long enough password";
    for username in ["alice", "bob"] {
        let (status, user) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": username, "password": password}))).await;
        assert_eq!(status, StatusCode::CREATED, "{user}");
        if username == "alice" {
            let members = format!("/api/v1/orgs/{alpha_id}/members");
            let (status, body) = call(&app, Method::POST, BASE, &members, su, Some(json!({"principal_id": user["id"], "role": "admin"}))).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        }
    }
    let alice = browser_sign_in(&app, BASE, "alice", password).await;
    let bob = browser_sign_in(&app, BASE, "bob", password).await;

    let redirect = "https://app.example/callback";
    let config = json!({"name": "Portal", "app_type": "spa", "redirect_uris": [redirect]});
    let (status, tenant) = call(&app, Method::POST, BASE, "/api/v1/apps", su, Some(config.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{tenant}");
    assert!(tenant["project_id"].is_null() && tenant["org_id"].is_null());
    assert!(!tenant["confidential"].as_bool().unwrap());
    assert!(tenant.get("client_secret").is_none());
    let tenant_id = tenant["client_id"].as_str().unwrap();

    let r = ui_call(&app, BASE, Method::POST, "/api/v1/apps", &alice, Some(config.clone())).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/orgs/{beta_id}/apps"), &alice, Some(config.clone())).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = ui_call(&app, BASE, Method::POST, &format!("/api/v1/orgs/{alpha_id}/apps"), &alice, Some(config)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let org = r.json();
    assert!(org["project_id"].is_null());
    assert_eq!(org["org_id"], alpha_id);
    let org_client = org["client_id"].as_str().unwrap();
    assert_ne!(tenant_id, org_client);

    let (status, list) = call(&app, Method::GET, BASE, "/api/v1/apps?scope=tenant", su, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["apps"].as_array().unwrap().len(), 1);
    assert_eq!(list["apps"][0]["client_id"], tenant_id);
    let r = ui_call(&app, BASE, Method::GET, &format!("/api/v1/apps?org_id={alpha_id}"), &alice, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(r.json()["apps"][0]["client_id"], org_client);
    let r = ui_call(&app, BASE, Method::PATCH, &format!("/api/v1/apps/{org_client}"), &alice, Some(json!({"name": "Alpha portal"}))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let r = ui_call(&app, BASE, Method::GET, &format!("/api/v1/apps/{tenant_id}"), &alice, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, Method::GET, BASE, &format!("/api/v1/apps?scope=tenant&org_id={alpha_id}"), su, None).await.0, StatusCode::BAD_REQUEST);

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let authorization = |id| {
        format!(
            "/oauth/authorize?{}",
            enc(&[
                ("response_type", "code"),
                ("client_id", id),
                ("redirect_uri", redirect),
                ("scope", "openid"),
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "S256")
            ]),
        )
    };
    for (id, session, org) in [(tenant_id, &bob, Value::Null), (org_client, &alice, json!(alpha_id))] {
        let r = raw(&app, Method::GET, &authorization(id), &[("cookie", session.clone())], None).await;
        let code = query(&r.location(), "code").expect("redirect to the app with a code");
        let form = enc(&[("grant_type", "authorization_code"), ("client_id", id), ("code", &code), ("redirect_uri", redirect), ("code_verifier", VERIFIER)]);
        if org.is_string() {
            use axum::body::{Body, to_bytes};
            use axum::http::Request;
            use tower::ServiceExt;
            let beta_issuer = url::Url::parse(beta["urls"][0].as_str().unwrap()).unwrap();
            let req = Request::post("/oauth/token")
                .header("host", beta_issuer.host_str().unwrap())
                .header("content-type", FORM)
                .body(Body::from(form.clone()))
                .unwrap();
            let response = app.clone().oneshot(req).await.unwrap();
            let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
            assert_eq!(body["error"], "access_denied", "{body}");
        }
        let r = raw(&app, Method::POST, "/oauth/token", &[("content-type", FORM.into())], Some(form)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let id_token = r.json();
        let claims = jwt_claims(id_token["id_token"].as_str().unwrap());
        assert_eq!(claims["aud"], id);
        assert_eq!(claims["org_id"], org);
    }
    let r = raw(&app, Method::GET, &authorization(org_client), &[("cookie", bob)], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("access_denied"));
    let r = raw(&app, Method::GET, &format!("{}&org_id={beta_id}", authorization(org_client)), &[("cookie", alice.clone())], None).await;
    assert_eq!(query(&r.location(), "error").as_deref(), Some("access_denied"));

    let invalid_redirect = authorization(tenant_id).replace("app.example", "other.example");
    let r = raw(&app, Method::GET, &invalid_redirect, &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.headers.get("location").is_none());

    let org_apps = format!("/api/v1/orgs/{alpha_id}/apps");
    let (status, service) = call(&app, Method::POST, BASE, &org_apps, su, Some(json!({"name": "Worker", "app_type": "service"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{service}");
    let credentials = basic(service["client_id"].as_str().unwrap(), service["client_secret"].as_str().unwrap());
    let r = raw(&app, Method::POST, "/oauth/token", &[credentials, ("content-type", FORM.into())], Some("grant_type=client_credentials".into())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let token = r.json();
    assert_eq!(jwt_claims(token["access_token"].as_str().unwrap())["org_id"], alpha_id);

    let (status, device) = call(
        &app,
        Method::POST,
        BASE,
        &org_apps,
        su,
        Some(json!({
            "name": "Device", "app_type": "native", "grant_types": ["urn:ietf:params:oauth:grant-type:device_code"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{device}");
    let id = device["client_id"].as_str().unwrap();
    let r =
        raw(&app, Method::POST, "/oauth/device_authorization", &[("content-type", FORM.into())], Some(enc(&[("client_id", id), ("scope", "openid")]))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let org: String = sqlx::query_scalar("SELECT org_id FROM device_codes WHERE app_id = $1").bind(id).fetch_one(&state.db).await.unwrap();
    assert_eq!(org, alpha_id);
    let r = ui_call(&app, BASE, Method::DELETE, &format!("/api/v1/apps/{id}"), &alice, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    assert_eq!(call(&app, Method::DELETE, BASE, &format!("/api/v1/orgs/{alpha_id}"), su, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, Method::GET, BASE, &format!("/api/v1/apps/{org_client}"), su, None).await.0, StatusCode::NOT_FOUND);
    let dangling: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM relation_tuples WHERE object_id = $1)").bind(org_client).fetch_one(&state.db).await.unwrap();
    assert!(!dangling);
    assert_eq!(call(&app, Method::DELETE, BASE, &format!("/api/v1/apps/{tenant_id}"), su, None).await.0, StatusCode::NO_CONTENT);
}
