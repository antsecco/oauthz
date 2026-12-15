//! Federated sign-in edge cases against a configurable mock provider:
//! ID token checks, key rotation, GitHub and generic OAuth 2.0 profiles,
//! Microsoft multi-tenant issuers, account linking policy and the errors
//! of the start and callback legs. The main flows are in `http.rs`.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode, Uri};
use oauthz_oidc::{Alg, SigningKey};
use serde_json::{Value, json};

#[derive(Default)]
struct St {
    /// `issuer` in discovery (default: the mock's base URL).
    issuer: Option<String>,
    /// Published keys, and which one signs ID tokens.
    keys: Vec<Arc<SigningKey>>,
    signer: usize,
    /// Claims of the next ID token; `null` leaves it out.
    claims: Value,
    /// Merged into the token response (a `null` member removes it).
    token_extra: Value,
    /// Answer the token request with this text instead of JSON.
    token_text: Option<String>,
    /// The userinfo document; `null` answers 500.
    userinfo: Value,
    emails: Value,
    forms: Vec<Vec<(String, String)>>,
    /// The `authorization` header of each token request.
    auths: Vec<Option<String>>,
}

#[derive(Clone)]
struct Mock {
    base: String,
    st: Arc<Mutex<St>>,
}

fn merge(into: &mut Value, extra: &Value) {
    if let (Some(o), Some(e)) = (into.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            if v.is_null() {
                o.remove(k);
            } else {
                o.insert(k.clone(), v.clone());
            }
        }
    }
}

async fn mock() -> Mock {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let st = Arc::new(Mutex::new(St { keys: vec![Arc::new(SigningKey::generate(Alg::ES256).unwrap())], ..Default::default() }));
    let m = Mock { base: base.clone(), st: st.clone() };
    let (s1, s2, s3, s4, s5) = (st.clone(), st.clone(), st.clone(), st.clone(), st.clone());
    let b = base.clone();
    // Discovery under any issuer path; `/broken` fails, `/garbage` is not
    // JSON, `/bare` names no endpoints, `/nojwks` no JWKS and `/badurl` an
    // authorization endpoint that is not a URL.
    let discovery = move |uri: Uri| {
        let (st, base) = (s1.clone(), b.clone());
        async move {
            let p = uri.path();
            if !p.ends_with("/.well-known/openid-configuration") || p.contains("/broken") {
                return (StatusCode::NOT_FOUND, axum::Json(json!({}))).into_response();
            }
            let issuer = st.lock().unwrap().issuer.clone().unwrap_or_else(|| base.clone());
            if p.contains("/bare") {
                return axum::Json(json!({"issuer": issuer})).into_response();
            }
            if p.contains("/garbage") {
                return "not json".into_response();
            }
            let mut d = json!({
                "issuer": issuer, "authorization_endpoint": format!("{base}/authorize"), "token_endpoint": format!("{base}/token"),
                "userinfo_endpoint": format!("{base}/userinfo"), "jwks_uri": format!("{base}/jwks"),
            });
            if p.contains("/nojwks") {
                d.as_object_mut().unwrap().remove("jwks_uri");
            }
            if p.contains("/badurl") {
                d["authorization_endpoint"] = json!("not a url");
            }
            axum::Json(d).into_response()
        }
    };
    use axum::response::IntoResponse;
    let app = axum::Router::new()
        .route(
            "/jwks",
            axum::routing::get(move || {
                let keys: Vec<Value> = s2.lock().unwrap().keys.iter().map(|k| k.public_jwk().clone()).collect();
                async move { axum::Json(json!({"keys": keys})) }
            }),
        )
        .route(
            "/token",
            axum::routing::post(move |h: axum::http::HeaderMap, axum::Form(form): axum::Form<Vec<(String, String)>>| {
                let mut st = s3.lock().unwrap();
                st.forms.push(form);
                st.auths.push(h.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_owned));
                let reply = if let Some(t) = st.token_text.clone() {
                    t.into_response()
                } else {
                    let mut r = json!({"access_token": "at", "token_type": "Bearer"});
                    if !st.claims.is_null() {
                        r["id_token"] = json!(oauthz_oidc::jwt::encode(&st.keys[st.signer], "JWT", &st.claims).unwrap());
                    }
                    merge(&mut r, &st.token_extra);
                    axum::Json(r).into_response()
                };
                async move { reply }
            }),
        )
        .route(
            "/userinfo",
            axum::routing::get(move || {
                let v = s4.lock().unwrap().userinfo.clone();
                // A string is sent as is: a reply that is not JSON.
                async move {
                    match v.as_str() {
                        _ if v.is_null() => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        Some(text) => text.to_owned().into_response(),
                        None => axum::Json(v).into_response(),
                    }
                }
            }),
        )
        .route(
            "/userinfo/emails",
            axum::routing::get(move || {
                let v = s5.lock().unwrap().emails.clone();
                async move { axum::Json(v) }
            }),
        )
        .fallback(axum::routing::get(discovery));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    m
}

impl Mock {
    fn set(&self, f: impl FnOnce(&mut St)) {
        f(&mut self.st.lock().unwrap());
    }
    /// ID token claims for the redirect `to`, with `extra` merged in.
    fn claims(&self, to: &url::Url, sub: &str, extra: Value) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut c = json!({"iss": self.base, "aud": "mock-client", "sub": sub, "nonce": query(to, "nonce"), "iat": now, "exp": now + 300});
        merge(&mut c, &extra);
        self.set(|s| {
            s.claims = c;
            s.token_extra = json!({});
            s.token_text = None;
        });
    }
    fn last_form(&self) -> Vec<(String, String)> {
        self.st.lock().unwrap().forms.last().cloned().unwrap_or_default()
    }
    fn last_auth(&self) -> Option<String> {
        self.st.lock().unwrap().auths.last().cloned().flatten()
    }
}

/// Starts the IdP leg of a fresh local flow: returns (flow cookie, redirect).
async fn begin(app: &axum::Router, idp: &str) -> (String, url::Url) {
    let (flow, fc) = local_flow(app, &[]).await;
    let r = begin_in(app, &flow, &fc, idp).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    (fc, r.location())
}

async fn begin_in(app: &axum::Router, flow: &str, fc: &str, idp: &str) -> Raw {
    raw(app, Method::GET, &format!("/login/flows/{flow}/idp/{idp}"), &[("cookie", fc.to_owned())], None).await
}

async fn back(app: &axum::Router, fc: &str, to: &url::Url) -> Raw {
    let state = query(to, "state").unwrap();
    raw(app, Method::GET, &format!("/login/callback?state={state}&code=c"), &[("cookie", fc.to_owned())], None).await
}

/// One whole sign-in with ID token claims `extra`; returns the login error.
async fn sign_in(app: &axum::Router, m: &Mock, idp: &str, sub: &str, extra: Value) -> Option<String> {
    let (fc, to) = begin(app, idp).await;
    m.claims(&to, sub, extra);
    login_error(&back(app, &fc, &to).await)
}

async fn create_idp(app: &axum::Router, su: Option<&str>, body: Value) -> String {
    let (s, b) = call(app, Method::POST, BASE, "/api/v1/idps", su, Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_owned()
}

async fn user_by(app: &axum::Router, su: Option<&str>, q: &str) -> Value {
    let (_, u) = call(app, Method::GET, BASE, &format!("/api/v1/users?q={q}"), su, None).await;
    u["users"][0].clone()
}

#[track_caller]
fn err_has(e: Option<String>, want: &str) {
    let e = e.unwrap_or_default();
    assert!(e.contains(want), "{want:?} in {e:?}");
}

#[tokio::test]
async fn oidc_id_token_checks() {
    // Caches on, so a key rotation has to reload the cached JWKS.
    let Some(Ctx { app, super_token, _guard: _g, .. }) = setup_with(|c| c.cache_ttl_secs = 60).await else { return };
    let su = Some(super_token.as_str());
    let m = mock().await;
    let idp = create_idp(
        &app,
        su,
        json!({"kind": "oidc", "name": "Mock", "config": {"client_id": "mock-client", "issuer": m.base, "jit_users": true}, "client_secret": "s3cret"}),
    )
    .await;

    assert_eq!(sign_in(&app, &m, &idp, "u1", json!({"email": "U1@Example.com", "email_verified": true})).await, None);
    assert!(m.last_form().contains(&("client_secret".into(), "s3cret".into())));
    assert_eq!(user_by(&app, su, "u1%40example.com").await["email_verified"], true, "addresses are lowercased");

    // The token endpoint's error, a reply without an ID token, a reply that is not JSON.
    let (fc, to) = begin(&app, &idp).await;
    m.claims(&to, "u1", json!({}));
    m.set(|s| s.token_extra = json!({"error": "invalid_grant"}));
    err_has(login_error(&back(&app, &fc, &to).await), "invalid_grant");
    let (fc, to) = begin(&app, &idp).await;
    m.set(|s| {
        s.claims = Value::Null;
        s.token_extra = json!({});
    });
    err_has(login_error(&back(&app, &fc, &to).await), "no id_token");
    let (fc, to) = begin(&app, &idp).await;
    m.set(|s| s.token_text = Some("<html>".into()));
    assert!(login_error(&back(&app, &fc, &to).await).is_some());

    // Audiences: one of several needs `azp`; anything else is refused.
    err_has(sign_in(&app, &m, &idp, "u2", json!({"aud": ["mock-client", "other"]})).await, "audience");
    err_has(sign_in(&app, &m, &idp, "u2", json!({"aud": 5})).await, "audience");
    err_has(sign_in(&app, &m, &idp, "u2", json!({"aud": "other"})).await, "audience");
    assert_eq!(sign_in(&app, &m, &idp, "u2", json!({"aud": ["mock-client", "other"], "azp": "mock-client"})).await, None);
    assert_eq!(user_by(&app, su, "oidc_u2").await["username"], "oidc_u2", "no email or username: one is derived");
    assert_eq!(sign_in(&app, &m, &idp, "u2", json!({"aud": ["mock-client"]})).await, None);

    err_has(sign_in(&app, &m, &idp, "u2", json!({"nonce": "other"})).await, "nonce");
    let past = time::OffsetDateTime::now_utc().unix_timestamp() - 3600;
    err_has(sign_in(&app, &m, &idp, "u2", json!({"exp": past})).await, "id_token");
    err_has(sign_in(&app, &m, &idp, "", json!({})).await, "subject");

    // An email kept in userinfo only is filled in, when the subject matches.
    m.set(|s| s.userinfo = json!({"sub": "u3", "email": "u3@example.com", "email_verified": true}));
    assert_eq!(sign_in(&app, &m, &idp, "u3", json!({})).await, None);
    assert_eq!(user_by(&app, su, "u3%40example.com").await["email_verified"], true);
    assert_eq!(sign_in(&app, &m, &idp, "u4", json!({})).await, None);
    assert_eq!(user_by(&app, su, "oidc_u4").await["email"], Value::Null, "another subject's userinfo is ignored");

    // The provider rotates its keys: the cached JWKS is reloaded.
    m.set(|s| {
        s.keys.push(Arc::new(SigningKey::generate(Alg::ES256).unwrap()));
        s.signer = 1;
    });
    assert_eq!(sign_in(&app, &m, &idp, "u1", json!({})).await, None);

    // A provider without a JWKS cannot sign anyone in.
    let nojwks = create_idp(
        &app,
        su,
        json!({"kind": "oidc", "name": "No keys", "config": {"client_id": "mock-client", "issuer": format!("{}/nojwks", m.base), "jit_users": true}}),
    )
    .await;
    err_has(sign_in(&app, &m, &nojwks, "u1", json!({})).await, "jwks_uri");
}

#[tokio::test]
async fn github_and_oauth2_profiles() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let m = mock().await;
    let b = &m.base;

    // GitHub Enterprise: the endpoints point at the server.
    let gh = create_idp(
        &app,
        su,
        json!({"kind": "github", "name": "GHE", "config": {
            "client_id": "mock-client", "jit_users": true, "authorization_endpoint": format!("{b}/authorize"),
            "token_endpoint": format!("{b}/token"), "userinfo_endpoint": format!("{b}/userinfo"),
        }}),
    )
    .await;
    let (fc, to) = begin(&app, &gh).await;
    assert_eq!(to.path(), "/authorize");
    assert_eq!(query(&to, "scope").as_deref(), Some("read:user user:email"));
    assert_eq!(query(&to, "nonce"), None, "no nonce without OpenID Connect");
    m.set(|s| {
        s.userinfo = json!({"id": 4242, "login": "octo", "name": "Octo Cat", "avatar_url": "https://avatars.example/octo"});
        s.emails =
            json!([{"email": "other@ghe.example", "primary": false, "verified": true}, {"email": "Octo@GHE.example", "primary": true, "verified": true}]);
    });
    assert_eq!(login_error(&back(&app, &fc, &to).await), None);
    let u = user_by(&app, su, "octo").await;
    assert_eq!((u["username"].as_str(), u["email"].as_str(), &u["email_verified"]), (Some("octo"), Some("octo@ghe.example"), &json!(true)), "{u}");
    assert_eq!(u["display_name"], "Octo Cat");
    // An unverified primary address is kept, unverified.
    let (fc, to) = begin(&app, &gh).await;
    m.set(|s| {
        s.userinfo = json!({"id": 4243, "login": "kitten"});
        s.emails = json!([{"email": "kitten@ghe.example", "primary": true, "verified": false}]);
    });
    assert_eq!(login_error(&back(&app, &fc, &to).await), None);
    let u = user_by(&app, su, "kitten").await;
    assert_eq!((u["email"].as_str(), &u["email_verified"]), (Some("kitten@ghe.example"), &json!(false)), "{u}");

    // Without endpoints, github.com.
    let dotcom = create_idp(&app, su, json!({"kind": "github", "name": "GitHub", "config": {"client_id": "c"}})).await;
    let (_, to) = begin(&app, &dotcom).await;
    assert_eq!(to.host_str(), Some("github.com"));

    // Generic OAuth 2.0 with a claim mapping, custom scopes and a secret.
    let o2 = create_idp(
        &app,
        su,
        json!({"kind": "oauth2", "name": "Legacy", "client_secret": "o2-secret", "config": {
            "client_id": "mock-client", "jit_users": true, "scopes": ["profile"], "authorization_endpoint": format!("{b}/authorize"),
            "token_endpoint": format!("{b}/token"), "userinfo_endpoint": format!("{b}/userinfo"),
            "claim_mapping": {"sub": "uid", "email": "mail", "email_verified": "mail_ok", "name": "full", "username": "handle"},
        }}),
    )
    .await;
    let (fc, to) = begin(&app, &o2).await;
    assert_eq!(query(&to, "scope").as_deref(), Some("profile"));
    m.set(|s| s.userinfo = json!({"uid": 77, "mail_ok": "true", "full": "Seventy Seven"}));
    assert_eq!(login_error(&back(&app, &fc, &to).await), None);
    assert!(m.last_form().contains(&("client_secret".into(), "o2-secret".into())));
    assert_eq!(user_by(&app, su, "oauth2_77").await["display_name"], "Seventy Seven");

    // Userinfo fails; the token reply has no access token.
    let (fc, to) = begin(&app, &o2).await;
    m.set(|s| s.userinfo = Value::Null);
    assert!(login_error(&back(&app, &fc, &to).await).is_some());
    let (fc, to) = begin(&app, &o2).await;
    m.set(|s| s.token_extra = json!({"access_token": null}));
    err_has(login_error(&back(&app, &fc, &to).await), "access_token");
    // Userinfo answers something that is not JSON.
    let (fc, to) = begin(&app, &o2).await;
    m.set(|s| {
        s.token_extra = json!({});
        s.userinfo = json!("not json");
    });
    err_has(login_error(&back(&app, &fc, &to).await), "decoding");
    // A stored configuration that has lost an endpoint is refused at the
    // start, naming it.
    for key in ["authorization_endpoint", "token_endpoint", "userinfo_endpoint"] {
        let config = |q: &'static str| sqlx::query(q).bind(&o2).bind(key);
        config("UPDATE identity_providers SET config = config - $2 WHERE id = $1").execute(&state.db).await.unwrap();
        let (flow, fc) = local_flow(&app, &[]).await;
        err_has(login_error(&begin_in(&app, &flow, &fc, &o2).await), key);
        let url = format!("{b}/{}", key.trim_end_matches("_endpoint").replace("authorization", "authorize"));
        config("UPDATE identity_providers SET config = jsonb_set(config, ARRAY[$2], to_jsonb($3::text)) WHERE id = $1")
            .bind(url)
            .execute(&state.db)
            .await
            .unwrap();
    }
    let (_, to) = begin(&app, &o2).await;
    assert_eq!(to.path(), "/authorize", "restored");

    // The token endpoint cannot be reached.
    let gone = create_idp(
        &app,
        su,
        json!({"kind": "oauth2", "name": "Gone", "config": {
            "client_id": "mock-client", "authorization_endpoint": format!("{b}/authorize"),
            "token_endpoint": "http://127.0.0.1:1/token", "userinfo_endpoint": format!("{b}/userinfo"),
        }}),
    )
    .await;
    let (fc, to) = begin(&app, &gone).await;
    assert!(login_error(&back(&app, &fc, &to).await).is_some());
}

#[tokio::test]
async fn microsoft_multi_tenant_issuer() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let m = mock().await;
    // `issuer` names the login host (a national cloud; here the mock).
    m.set(|s| s.issuer = Some(format!("{}/{{tenantid}}/v2.0", m.base)));
    let ms =
        create_idp(&app, su, json!({"kind": "microsoft", "name": "Entra", "config": {"client_id": "mock-client", "issuer": m.base, "jit_users": true}})).await;
    let iss = format!("{}/tid-1/v2.0", m.base);
    assert_eq!(sign_in(&app, &m, &ms, "ms-1", json!({"iss": iss, "tid": "tid-1", "email": "ms@entra.example", "email_verified": true})).await, None);
    err_has(sign_in(&app, &m, &ms, "ms-1", json!({"iss": iss})).await, "tid");

    // The other presets need nothing but a client id.
    for kind in ["google", "gitlab"] {
        create_idp(&app, su, json!({"kind": kind, "name": kind, "config": {"client_id": "c"}})).await;
    }
}

/// Well-known OAuth 2.0 providers, with their endpoints at the mock: each
/// preset's scopes, extra parameters, client authentication and profile
/// shape (nested claims, address lists, numeric flags).
#[tokio::test]
async fn social_presets() {
    use base64::Engine as _;
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let m = mock().await;
    let b = &m.base;
    let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("mock-client:sek"));
    // kind, scope, Basic client authentication, extra config, profile, address list,
    // then the user it makes: login, email, verified, display name.
    type Want = (&'static str, Option<&'static str>, bool, Option<&'static str>);
    let cases: Vec<(&str, &str, bool, Value, Value, Value, Want)> = vec![
        (
            "facebook",
            "email public_profile",
            false,
            json!({"trust_email": true}),
            json!({"id": "10", "name": "Fay Book", "email": "Fay@FB.example", "first_name": "Fay", "last_name": "Book", "picture": {"data": {"url": "https://fb.example/p"}}}),
            json!(null),
            ("fay@fb.example", Some("fay@fb.example"), true, Some("Fay Book")),
        ),
        (
            "x",
            "users.read tweet.read",
            true,
            json!({}),
            json!({"data": {"id": "20", "name": "Ex User", "username": "exuser", "profile_image_url": "https://x.example/p"}}),
            json!(null),
            ("exuser", None, false, Some("Ex User")),
        ),
        (
            "discord",
            "identify email",
            false,
            json!({}),
            json!({"id": "30", "username": "disco", "global_name": "Disco", "email": "disco@discord.example", "verified": true}),
            json!(null),
            ("disco", Some("disco@discord.example"), true, Some("Disco")),
        ),
        (
            "amazon",
            "profile",
            false,
            json!({}),
            json!({"user_id": "amzn1.account.A", "email": "amy@amazon.example", "name": "Amy"}),
            json!(null),
            ("amy@amazon.example", Some("amy@amazon.example"), false, Some("Amy")),
        ),
        (
            "spotify",
            "user-read-email user-read-private",
            true,
            json!({}),
            json!({"id": "spot", "email": "spot@spotify.example", "display_name": "Spot", "images": [{"url": "https://i.example/1"}]}),
            json!(null),
            ("spot@spotify.example", Some("spot@spotify.example"), false, Some("Spot")),
        ),
        (
            "bitbucket",
            "account email",
            true,
            json!({}),
            json!({"uuid": "{b1}", "display_name": "Bit", "username": "bitty", "links": {"avatar": {"href": "https://bb.example/a"}}}),
            json!({"values": [{"email": "old@bb.example", "is_primary": false, "is_confirmed": true}, {"email": "bit@bb.example", "is_primary": true, "is_confirmed": true}]}),
            ("bitty", Some("bit@bb.example"), true, Some("Bit")),
        ),
        (
            "reddit",
            "identity",
            true,
            json!({}),
            json!({"id": "t2r", "name": "redditor", "icon_img": "https://r.example/i"}),
            json!(null),
            ("redditor", None, false, None),
        ),
        (
            "zoom",
            "user:read:user",
            true,
            json!({}),
            json!({"id": "z1", "email": "zed@zoom.example", "verified": 1, "display_name": "Zed", "first_name": "Z", "last_name": "Oom"}),
            json!(null),
            ("zed@zoom.example", Some("zed@zoom.example"), true, Some("Zed")),
        ),
        (
            "paypal",
            "openid email profile",
            true,
            json!({}),
            json!({"user_id": "https://www.paypal.com/webapps/auth/identity/user/pp1", "email": "pal@paypal.example", "email_verified": true, "name": "Pay Pal"}),
            json!(null),
            ("pal@paypal.example", Some("pal@paypal.example"), true, Some("Pay Pal")),
        ),
        (
            "atlassian",
            "read:me",
            false,
            json!({}),
            json!({"account_id": "acc1", "email": "atla@atlassian.example", "email_verified": true, "name": "Atla", "nickname": "atla"}),
            json!(null),
            ("atla", Some("atla@atlassian.example"), true, Some("Atla")),
        ),
        (
            "naver",
            "",
            false,
            json!({}),
            json!({"resultcode": "00", "response": {"id": "nv1", "email": "na@naver.example", "name": "Na", "nickname": "naver1"}}),
            json!(null),
            ("naver1", Some("na@naver.example"), false, Some("Na")),
        ),
    ];
    for (kind, scope, is_basic, extra, profile, emails, (login, email, verified, name)) in cases {
        let mut config = json!({
            "client_id": "mock-client", "jit_users": true, "authorization_endpoint": format!("{b}/authorize"),
            "token_endpoint": format!("{b}/token"), "userinfo_endpoint": format!("{b}/userinfo"),
        });
        merge(&mut config, &extra);
        let idp = create_idp(&app, su, json!({"kind": kind, "name": kind, "client_secret": "sek", "config": config})).await;
        let (fc, to) = begin(&app, &idp).await;
        assert_eq!((to.path(), query(&to, "scope").as_deref()), ("/authorize", Some(scope)), "{kind}");
        assert_eq!(query(&to, "nonce"), None, "{kind}");
        m.set(|s| {
            s.userinfo = profile;
            s.emails = emails;
        });
        assert_eq!(login_error(&back(&app, &fc, &to).await), None, "{kind}");
        let secret_in_form = m.last_form().contains(&("client_secret".into(), "sek".into()));
        if is_basic {
            assert_eq!((m.last_auth(), secret_in_form), (Some(basic.clone()), false), "{kind}");
        } else {
            assert_eq!((m.last_auth(), secret_in_form), (None, true), "{kind}");
        }
        let u = user_by(&app, su, login).await;
        assert_eq!((u["email"].as_str(), &u["email_verified"], u["display_name"].as_str()), (email, &json!(verified), name), "{kind}: {u}");
        if kind == "atlassian" {
            assert_eq!((query(&to, "audience").as_deref(), query(&to, "prompt").as_deref()), (Some("api.atlassian.com"), Some("consent")));
        }
        if kind == "facebook" {
            assert_eq!(u["given_name"], "Fay", "{u}");
        }
    }

    // Without endpoints, each provider's own.
    for (kind, host, path) in [
        ("facebook", "www.facebook.com", "/v21.0/dialog/oauth"),
        ("x", "x.com", "/i/oauth2/authorize"),
        ("discord", "discord.com", "/oauth2/authorize"),
        ("amazon", "www.amazon.com", "/ap/oa"),
        ("spotify", "accounts.spotify.com", "/authorize"),
        ("bitbucket", "bitbucket.org", "/site/oauth2/authorize"),
        ("reddit", "www.reddit.com", "/api/v1/authorize"),
        ("zoom", "zoom.us", "/oauth/authorize"),
        ("paypal", "www.paypal.com", "/signin/authorize"),
        ("atlassian", "auth.atlassian.com", "/authorize"),
        ("naver", "nid.naver.com", "/oauth2.0/authorize"),
    ] {
        let idp = create_idp(&app, su, json!({"kind": kind, "name": format!("{kind} default"), "config": {"client_id": "c"}})).await;
        let (_, to) = begin(&app, &idp).await;
        assert_eq!((to.host_str(), to.path()), (Some(host), path), "{kind}");
    }

    // A Bitbucket account without a primary address, and an address list
    // that is not a list: no email.
    let bb = create_idp(
        &app,
        su,
        json!({"kind": "bitbucket", "name": "BB", "config": {
            "client_id": "mock-client", "jit_users": true, "authorization_endpoint": format!("{b}/authorize"),
            "token_endpoint": format!("{b}/token"), "userinfo_endpoint": format!("{b}/userinfo"),
        }}),
    )
    .await;
    for (sub, emails) in [("{b2}", json!({"values": [{"email": "x@bb.example", "is_primary": false}]})), ("{b3}", json!({"values": "none"}))] {
        let (fc, to) = begin(&app, &bb).await;
        m.set(|s| {
            s.userinfo = json!({"uuid": sub});
            s.emails = emails;
        });
        assert_eq!(login_error(&back(&app, &fc, &to).await), None);
        let login = format!("bitbucket_{}", sub.trim_matches(['{', '}']));
        assert!(user_by(&app, su, &login).await["email"].is_null(), "{login}");
    }

    // Twitch (OpenID Connect) asks for the address in the ID token.
    let twitch =
        create_idp(&app, su, json!({"kind": "twitch", "name": "Twitch", "config": {"client_id": "mock-client", "issuer": m.base, "jit_users": true}})).await;
    let (fc, to) = begin(&app, &twitch).await;
    assert_eq!(query(&to, "scope").as_deref(), Some("openid user:read:email"));
    assert!(query(&to, "claims").unwrap().contains("email_verified"));
    m.claims(&to, "tw-1", json!({"email": "tw@twitch.example", "email_verified": true, "preferred_username": "streamer"}));
    assert_eq!(login_error(&back(&app, &fc, &to).await), None);
    assert_eq!(user_by(&app, su, "streamer").await["email"], "tw@twitch.example");

    // Hosted identity services need their domain or issuer.
    for (body, want) in [
        (json!({"kind": "okta", "name": "O", "config": {"client_id": "c"}}), "domain"),
        (json!({"kind": "okta", "name": "O", "config": {"client_id": "c", "domain": "example.okta.com/evil"}}), "host name"),
        (json!({"kind": "auth0", "name": "A", "config": {"client_id": "c", "domain": "EXAMPLE.auth0.com"}}), "host name"),
        (json!({"kind": "keycloak", "name": "K", "config": {"client_id": "c"}}), "issuer"),
        (json!({"kind": "cognito", "name": "C", "config": {"client_id": "c"}}), "issuer"),
    ] {
        let (s, e) = call(&app, Method::POST, BASE, "/api/v1/idps", su, Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
        assert!(e.to_string().contains(want), "{want}: {e}");
    }
    let okta = create_idp(&app, su, json!({"kind": "okta", "name": "Okta", "config": {"client_id": "c", "domain": "example.okta.com"}})).await;
    let (s, i) = call(&app, Method::GET, BASE, &format!("/api/v1/idps/{okta}"), su, None).await;
    assert_eq!((s, i["config"]["domain"].as_str()), (StatusCode::OK, Some("example.okta.com")), "{i}");
    create_idp(&app, su, json!({"kind": "keycloak", "name": "KC", "config": {"client_id": "c", "issuer": "https://sso.example/realms/main"}})).await;
}

#[tokio::test]
async fn linking_policy() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let m = mock().await;
    let oidc = |name: &str, extra: Value| {
        let mut cfg = json!({"client_id": "mock-client", "issuer": m.base});
        merge(&mut cfg, &extra);
        json!({"kind": "oidc", "name": name, "config": cfg})
    };
    let jit = create_idp(&app, su, oidc("JIT", json!({"jit_users": true}))).await;

    // Only the listed email domains, verified.
    let mut body = oidc("Corp", json!({"jit_users": true}));
    body["email_domains"] = json!(["corp.example"]);
    let corp = create_idp(&app, su, body).await;
    err_has(sign_in(&app, &m, &corp, "c1", json!({"email": "c1@other.example", "email_verified": true})).await, "domain");
    assert_eq!(sign_in(&app, &m, &corp, "c1", json!({"email": "c1@corp.example", "email_verified": true})).await, None);

    // A linked account that was disabled.
    assert_eq!(sign_in(&app, &m, &jit, "d1", json!({"email": "d1@example.com", "email_verified": true})).await, None);
    let d1 = user_by(&app, su, "d1%40example.com").await["id"].as_str().unwrap().to_owned();
    call(&app, Method::PUT, BASE, &format!("/api/v1/users/{d1}/state"), su, Some(json!({"state": "disabled"}))).await;
    err_has(sign_in(&app, &m, &jit, "d1", json!({})).await, "not active");

    // JIT: a taken username falls back to an email-only account; a taken email is a conflict.
    let (s, b) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/users",
        su,
        Some(json!({"username": "bob", "email": "bob@example.com", "email_verified": true, "password": "bob's long password"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(sign_in(&app, &m, &jit, "j1", json!({"preferred_username": "bob", "email": "j1@example.com"})).await, None);
    assert_eq!(user_by(&app, su, "j1%40example.com").await["username"], Value::Null);
    err_has(sign_in(&app, &m, &jit, "j2", json!({"email": "bob@example.com"})).await, "already exists");

    // Without JIT nothing is created; link_by_email needs a verified email.
    let nojit = create_idp(&app, su, oidc("No JIT", json!({}))).await;
    err_has(sign_in(&app, &m, &nojit, "n1", json!({})).await, "no account is linked");
    let by_email = create_idp(&app, su, oidc("By email", json!({"link_by_email": true}))).await;
    err_has(sign_in(&app, &m, &by_email, "e1", json!({"email_verified": true})).await, "no account is linked");
    assert_eq!(sign_in(&app, &m, &by_email, "e1", json!({"email": "bob@example.com", "email_verified": true})).await, None);
    // Addresses match without regard to case, for linking and for sign-in,
    // and two accounts cannot hold one address in different cases.
    let by_email_upper = create_idp(&app, su, oidc("By email upper", json!({"link_by_email": true}))).await;
    assert_eq!(sign_in(&app, &m, &by_email_upper, "e2", json!({"email": "BOB@Example.com", "email_verified": true})).await, None);
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "BOB@EXAMPLE.COM", "password": "bob's long password"})).await;
    assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
    let (s, b) = call(
        &app,
        Method::POST,
        BASE,
        "/api/v1/users",
        su,
        Some(json!({"username": "bob2", "email": "Bob@example.com", "email_verified": true, "password": "bob two's long password"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");

    // A step-up after the password: the provider links to that user, and
    // an account already linked to someone else is refused.
    let (_, mut settings) = call(&app, Method::GET, BASE, "/api/v1/tenant/settings", su, None).await;
    settings["login"]["mfa"] = json!("required");
    call(&app, Method::PUT, BASE, "/api/v1/tenant/settings", su, Some(settings)).await;
    let password_then = |sub: &'static str| {
        let (app, m, nojit) = (app.clone(), m.clone(), nojit.clone());
        async move {
            let (flow, fc) = local_flow(&app, &[]).await;
            let r = step(&app, &flow, &fc, "password", json!({"username": "bob", "password": "bob's long password"})).await;
            assert!(r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));
            let r = begin_in(&app, &flow, &fc, &nojit).await;
            let to = r.location();
            assert_eq!(query(&to, "login_hint").as_deref(), Some("bob@example.com"));
            m.claims(&to, sub, json!({}));
            login_error(&back(&app, &fc, &to).await)
        }
    };
    assert_eq!(password_then("bob-at-idp").await, None);
    let (flow, fc) = local_flow(&app, &[]).await;
    step(&app, &flow, &fc, "password", json!({"username": "bob", "password": "bob's long password"})).await;
    let to = begin_in(&app, &flow, &fc, &jit).await.location();
    m.claims(&to, "j1", json!({}));
    err_has(login_error(&back(&app, &fc, &to).await), "different user");
}

#[tokio::test]
async fn start_and_callback_errors() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let m = mock().await;
    let idp = create_idp(&app, su, json!({"kind": "oidc", "name": "Mock", "config": {"client_id": "mock-client", "issuer": m.base}})).await;

    let r = raw(&app, Method::GET, "/login/callback?code=c", &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = raw(&app, Method::GET, "/login/callback?state=nope&code=c", &[], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // The provider's own error, then a missing code.
    let (fc, to) = begin(&app, &idp).await;
    let state = query(&to, "state").unwrap();
    let r = raw(&app, Method::GET, &format!("/login/callback?state={state}&error=access_denied&error_description=nope"), &[("cookie", fc)], None).await;
    err_has(login_error(&r), "access_denied");
    let (fc, to) = begin(&app, &idp).await;
    let state = query(&to, "state").unwrap();
    err_has(login_error(&raw(&app, Method::GET, &format!("/login/callback?state={state}"), &[("cookie", fc)], None).await), "missing code");

    // An OpenID Connect state is no SAML RelayState; SAML endpoints need a SAML provider.
    let (_, to) = begin(&app, &idp).await;
    let r = raw(
        &app,
        Method::POST,
        "/login/saml/acs",
        &[("content-type", FORM.into())],
        Some(enc(&[("SAMLResponse", "x"), ("RelayState", &query(&to, "state").unwrap())])),
    )
    .await;
    err_has(login_error(&r), "not started with a SAML");
    for path in [format!("/login/saml/{idp}/metadata"), "/login/saml/nope/metadata".into(), format!("/login/saml/{}/metadata", oauthz_zid::IdpId::generate())] {
        assert_eq!(raw(&app, Method::GET, &path, &[], None).await.status, StatusCode::NOT_FOUND, "{path}");
    }

    // Disabled between the redirect and the callback.
    let (fc, to) = begin(&app, &idp).await;
    let (s, b) = call(&app, Method::PATCH, BASE, &format!("/api/v1/idps/{idp}"), su, Some(json!({"enabled": false}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    err_has(login_error(&back(&app, &fc, &to).await), "disabled");

    // Not offered here: unknown, malformed, or another org's provider.
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "fed", "name": "Fed"}))).await;
    let org_idp =
        create_idp(&app, su, json!({"org_id": o["id"], "kind": "oidc", "name": "Org", "config": {"client_id": "mock-client", "issuer": m.base}})).await;
    for id in [org_idp.as_str(), idp.as_str(), "not-an-id"] {
        let (flow, fc) = local_flow(&app, &[]).await;
        assert!(login_error(&begin_in(&app, &flow, &fc, id).await).is_some(), "{id}");
    }

    // Discovery fails, or names no authorization or token endpoint.
    let c = |iss: String, extra: Value| {
        let mut cfg = json!({"client_id": "mock-client", "issuer": iss});
        merge(&mut cfg, &extra);
        json!({"kind": "oidc", "name": "Broken", "config": cfg})
    };
    for (body, want) in [
        (c(format!("{}/broken", m.base), json!({})), "404"),
        (c(format!("{}/bare", m.base), json!({})), "authorization endpoint"),
        (c(format!("{}/bare", m.base), json!({"authorization_endpoint": format!("{}/authorize", m.base)})), "token endpoint"),
        (c(format!("{}/garbage", m.base), json!({})), "decoding"),
        (c(format!("{}/badurl", m.base), json!({})), "relative URL"),
    ] {
        let id = create_idp(&app, su, body).await;
        let (flow, fc) = local_flow(&app, &[]).await;
        err_has(login_error(&begin_in(&app, &flow, &fc, &id).await), want);
    }
}

#[tokio::test]
async fn idp_api_validation() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let bad = |body: Value, want: &'static str| {
        let app = app.clone();
        async move {
            let (s, b) = call(&app, Method::POST, BASE, "/api/v1/idps", su, Some(body)).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{want}: {b}");
            assert!(b.to_string().contains(want), "{want}: {b}");
        }
    };
    let c = json!({"client_id": "c", "issuer": "https://idp.example"});
    bad(json!({"kind": "kerberos", "name": "K", "config": c}), "kind must be").await;
    bad(json!({"kind": "oidc", "name": " ", "config": c}), "name").await;
    bad(json!({"kind": "oidc", "name": "N", "config": {"issuer": "https://idp.example"}}), "client_id").await;
    bad(json!({"kind": "oidc", "name": "N", "config": {"client_id": "c"}}), "issuer").await;
    bad(json!({"kind": "oidc", "name": "N", "config": {"client_id": "c", "issuer": "http://idp.example"}}), "https").await;
    bad(json!({"kind": "oauth2", "name": "N", "config": {"client_id": "c"}}), "authorization_endpoint").await;
    bad(json!({"kind": "oidc", "name": "N", "config": c, "email_domains": ["not a domain"]}), "email domain").await;

    let id = create_idp(&app, su, json!({"kind": "oidc", "name": "N", "config": c, "email_domains": ["@Corp.Example"]})).await;
    let path = format!("/api/v1/idps/{id}");
    let (_, b) = call(&app, Method::GET, BASE, &path, su, None).await;
    assert_eq!(b["email_domains"], json!(["corp.example"]));
    let (s, b) = call(&app, Method::PATCH, BASE, &path, su, Some(json!({"name": ""}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    let (s, b) = call(&app, Method::PATCH, BASE, &path, su, Some(json!({"email_domains": ["x.example"], "client_secret": "s"}))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!((&b["email_domains"], &b["has_client_secret"]), (&json!(["x.example"]), &json!(true)));
    let (_, b) = call(&app, Method::PATCH, BASE, &path, su, Some(json!({"client_secret": ""}))).await;
    assert_eq!(b["has_client_secret"], false);
    let (s, _) = call(&app, Method::DELETE, BASE, &path, su, None).await;
    assert!(s.is_success(), "{s}");
    assert_eq!(call(&app, Method::GET, BASE, &path, su, None).await.0, StatusCode::NOT_FOUND);

    // An Apple key is checked when it is replaced.
    let p8 = {
        use base64::Engine as _;
        let k = SigningKey::generate(Alg::ES256).unwrap();
        format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", base64::engine::general_purpose::STANDARD.encode(k.pkcs8()))
    };
    let apple = create_idp(
        &app,
        su,
        json!({"kind": "apple", "name": "Apple", "client_secret": p8, "config": {"client_id": "c", "apple_team_id": "T1", "apple_key_id": "K1"}}),
    )
    .await;
    let (s, b) = call(&app, Method::PATCH, BASE, &format!("/api/v1/idps/{apple}"), su, Some(json!({"client_secret": "not a key"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");

    // An org admin lists only the providers of orgs they manage.
    let (_, o) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "idps", "name": "IdPs"}))).await;
    let (_, o2) = call(&app, Method::POST, BASE, "/api/v1/orgs", su, Some(json!({"slug": "idps2", "name": "IdPs 2"}))).await;
    let org = o["id"].as_str().unwrap();
    let mine = create_idp(&app, su, json!({"org_id": org, "kind": "oidc", "name": "Mine", "config": c})).await;
    create_idp(&app, su, json!({"org_id": o2["id"], "kind": "oidc", "name": "Theirs", "config": c})).await;
    let (_, sa) = call(&app, Method::POST, BASE, "/api/v1/service-accounts", su, Some(json!({"name": "org-ops"}))).await;
    let sid = sa["id"].as_str().unwrap();
    call(&app, Method::POST, BASE, "/api/v1/authz/tuples", su, Some(json!({"writes": [format!("org:{org}#admin@sa:{sid}")]}))).await;
    let (_, tok) = call(&app, Method::POST, BASE, &format!("/api/v1/service-accounts/{sid}/tokens"), su, Some(json!({"name": "t", "org_id": org}))).await;
    let (s, b) = call(&app, Method::GET, BASE, "/api/v1/idps", tok["token"].as_str(), None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let ids: Vec<&str> = b["idps"].as_array().unwrap().iter().filter_map(|i| i["id"].as_str()).collect();
    assert_eq!(ids, [mine.as_str()]);
}
