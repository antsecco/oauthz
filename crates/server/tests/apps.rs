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
