//! RFC 8705: mutual-TLS client authentication (`tls_client_auth`,
//! `self_signed_tls_client_auth`) and certificate-bound tokens, with the
//! client certificate forwarded by a trusted proxy (`client_cert.rs`).

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use tower::ServiceExt;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
/// The proxy's address, inside `OAUTHZ_CLIENT_CERT_PROXIES`.
const PROXY: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
const STRANGER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));
/// A proxy listed in its IPv4-mapped IPv6 form.
const MAPPED_PROXY: &str = "::ffff:192.0.2.9";

/// Client certificates: `client` and `other` from the trusted CA, `rogue`
/// with `client`'s name from another CA, `own` self-signed, `chained` with
/// `client`'s name from `intermediate`, which the trusted CA issued.
struct Certs {
    ca_pem: String,
    client: Vec<u8>,
    chained: Vec<u8>,
    intermediate: Vec<u8>,
    other: Vec<u8>,
    rogue: Vec<u8>,
    own: Vec<u8>,
}

fn certs() -> Certs {
    let ca_params = |cn: &str| {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
        p
    };
    let ca = |cn: &str| rcgen::CertifiedIssuer::self_signed(ca_params(cn), rcgen::KeyPair::generate().unwrap()).unwrap();
    let params = |dns: &str| {
        let mut p = rcgen::CertificateParams::new(vec![dns.to_owned()]).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(rcgen::DnType::OrganizationName, "Acme");
        p.distinguished_name.push(rcgen::DnType::CommonName, dns.split('.').next().unwrap());
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        p
    };
    let (trusted, untrusted) = (ca("oauthz test CA"), ca("someone else"));
    let leaf = |issuer: &rcgen::CertifiedIssuer<'_, rcgen::KeyPair>, dns: &str| {
        params(dns).signed_by(&rcgen::KeyPair::generate().unwrap(), issuer).unwrap().der().to_vec()
    };
    let intermediate = rcgen::CertifiedIssuer::signed_by(ca_params("oauthz test intermediate"), rcgen::KeyPair::generate().unwrap(), &trusted).unwrap();
    Certs {
        ca_pem: trusted.pem(),
        client: leaf(&trusted, "client.example"),
        chained: leaf(&intermediate, "client.example"),
        intermediate: intermediate.der().to_vec(),
        other: leaf(&trusted, "other.example"),
        rogue: leaf(&untrusted, "client.example"),
        own: params("own.example").self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap().der().to_vec(),
    }
}

/// The certificate as a proxy forwards it (RFC 9440).
fn forwarded(der: &[u8]) -> (&'static str, String) {
    ("client-cert", format!(":{}:", base64::engine::general_purpose::STANDARD.encode(der)))
}

fn x5c_jwks(der: &[u8]) -> Value {
    json!({"keys": [{"kty": "EC", "x5c": [base64::engine::general_purpose::STANDARD.encode(der)]}]})
}

/// A request arriving from `peer` (the harness's requests have no peer).
async fn from(app: &axum::Router, peer: Option<IpAddr>, method: Method, path: &str, headers: &[(&str, String)], body: Option<String>) -> Raw {
    let method_name = method.clone();
    let mut req = Request::builder().method(method).uri(path).header("host", BASE).header("x-forwarded-for", "203.0.113.7");
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let mut req = req.body(body.map(Body::from).unwrap_or_else(Body::empty)).unwrap();
    if let Some(ip) = peer {
        req.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((ip, 40000))));
    }
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    openapi_check::observe(method_name.as_str(), path, status.as_u16(), &body);
    Raw { status, headers, body }
}

fn oauth_error(r: &Raw) -> (StatusCode, String) {
    (r.status, r.json()["error"].as_str().unwrap_or_default().to_owned())
}

struct World {
    app: axum::Router,
    su: String,
    org: String,
    project: String,
    certs: Certs,
}

impl World {
    async fn new(ctx: &Ctx, certs: Certs) -> Self {
        let app = ctx.app.clone();
        let su = ctx.super_token.clone();
        let (s, org) = call(&app, Method::POST, BASE, "/api/v1/orgs", Some(&su), Some(json!({"slug": "corp", "name": "Corp"}))).await;
        assert!(s.is_success(), "{org}");
        let org = org["id"].as_str().unwrap().to_owned();
        let (s, p) = call(&app, Method::POST, BASE, "/api/v1/projects", Some(&su), Some(json!({"org_id": org, "slug": "p", "name": "P"}))).await;
        assert!(s.is_success(), "{p}");
        World { app, su, org, project: p["id"].as_str().unwrap().to_owned(), certs }
    }

    async fn api(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(&self.app, m, BASE, path, Some(&self.su), body).await
    }

    async fn create_app(&self, body: Value) -> (StatusCode, Value) {
        self.api(Method::POST, &format!("/api/v1/projects/{}/apps", self.project), Some(body)).await
    }

    async fn app_id(&self, body: Value) -> String {
        let (s, a) = self.create_app(body).await;
        assert_eq!(s, StatusCode::CREATED, "{a}");
        a["client_id"].as_str().unwrap().to_owned()
    }

    /// A form POST from the proxy, forwarding `cert` (if any).
    async fn post(&self, path: &str, cert: Option<&Vec<u8>>, headers: &[(&str, String)], pairs: &[(&str, &str)]) -> Raw {
        let mut h = vec![("content-type", FORM.to_owned())];
        h.extend(cert.map(|c| forwarded(c)));
        h.extend(headers.iter().cloned());
        from(&self.app, Some(PROXY), Method::POST, path, &h, Some(enc(pairs))).await
    }

    async fn member(&self, name: &str) {
        let (s, u) = self
            .api(
                Method::POST,
                "/api/v1/users",
                Some(json!({"username": name, "email": format!("{name}@example.com"), "password": format!("{name}'s long password")})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        let (s, _) = self.api(Method::POST, &format!("/api/v1/orgs/{}/members", self.org), Some(json!({"principal_id": u["id"]}))).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }

    /// Signs `name` in through an authorization request of `client`.
    async fn code(&self, client: &str, name: &str, scope: &str) -> String {
        let url = format!(
            "/oauth/authorize?response_type=code&client_id={client}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope={scope}\
             &state=s&code_challenge={CHALLENGE}&code_challenge_method=S256&org_id={}",
            self.org
        );
        let r = raw(&self.app, Method::GET, &url, &[], None).await;
        let flow = query(&r.location(), "flow").expect("flow");
        let fc = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
        let mut r = step(&self.app, &flow, &fc, "password", json!({"username": name, "password": format!("{name}'s long password")})).await;
        if r.json()["flow"]["stage"] == json!("consent") {
            r = step(&self.app, &flow, &fc, "consent", json!({"approve": true})).await;
        }
        let to = url::Url::parse(r.json()["redirect_to"].as_str().unwrap_or_else(|| panic!("{}", r.json()))).unwrap();
        query(&to, "code").expect("code")
    }
}

async fn setup_mtls(dir_ca: bool) -> Option<(Ctx, Certs)> {
    let certs = certs();
    let ca_file = std::env::temp_dir().join(format!("oauthz-mtls-ca-{}.pem", rand::random::<u32>()));
    std::fs::write(&ca_file, &certs.ca_pem).unwrap();
    let ctx = setup_with(|c| {
        c.client_certs = oauthz_server::config::ClientCertSettings {
            ca_file: dir_ca.then_some(ca_file.clone()),
            header: Some(axum::http::HeaderName::from_static("client-cert")),
            proxies: vec!["10.0.0.0/8".parse().unwrap(), format!("{MAPPED_PROXY}/128").parse().unwrap()],
        };
    })
    .await;
    let _ = std::fs::remove_file(&ca_file);
    Some((ctx?, certs))
}

macro_rules! mtls_world {
    ($ca:expr) => {
        match setup_mtls($ca).await {
            Some((ctx, certs)) => {
                let w = World::new(&ctx, certs).await;
                (ctx, w)
            }
            None => {
                eprintln!("OAUTHZ_TEST_DATABASE_URL not set; skipping");
                return;
            }
        }
    };
}

/// REQ-MTLS-001, REQ-MTLS-002, REQ-MTLS-007: `tls_client_auth` with a
/// certificate a trusted proxy forwards: the chain must reach a trusted CA
/// and the subject must be the registered one; nothing else authenticates.
#[tokio::test]
async fn tls_client_auth_needs_a_trusted_chain_and_the_registered_subject() {
    let (_ctx, w) = mtls_world!(true);
    let c = &w.certs;
    let (s, d) = get(&w.app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(s, StatusCode::OK);
    let methods = d["token_endpoint_auth_methods_supported"].as_array().unwrap();
    assert!(methods.contains(&json!("tls_client_auth")) && methods.contains(&json!("self_signed_tls_client_auth")), "{methods:?}");
    assert_eq!(d["tls_client_certificate_bound_access_tokens"], json!(true));

    let (s, created) = w
        .create_app(json!({"name": "svc", "app_type": "service", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "client.example"}))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    assert_eq!(created["tls_client_auth_san_dns"], json!("client.example"));
    assert_eq!(created["tls_client_auth_subject_dn"], Value::Null);
    let id = created["client_id"].as_str().unwrap().to_owned();
    let secret = created["client_secret"].as_str().unwrap().to_owned();
    let cc = [("grant_type", "client_credentials"), ("client_id", id.as_str())];

    let r = w.post("/oauth/token", Some(&c.client), &[], &cc).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    // Not asked for: the token is not bound.
    assert!(jwt_claims(r.json()["access_token"].as_str().unwrap()).get("cnf").is_none());

    let refused = |r: Raw, why: &str| assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()), "{why}: {}", r.json());
    refused(w.post("/oauth/token", None, &[], &cc).await, "no certificate");
    refused(w.post("/oauth/token", Some(&c.other), &[], &cc).await, "another subject");
    refused(w.post("/oauth/token", Some(&c.rogue), &[], &cc).await, "the name, from another CA");
    refused(w.post("/oauth/token", Some(&c.own), &[], &cc).await, "self-signed");
    let with_secret = [("grant_type", "client_credentials"), ("client_id", id.as_str()), ("client_secret", secret.as_str())];
    refused(w.post("/oauth/token", Some(&c.client), &[], &with_secret).await, "and a secret");
    refused(w.post("/oauth/token", Some(&c.client), &[basic(&id, &secret)], &[("grant_type", "client_credentials")]).await, "Basic instead");
    // The header is believed only from the proxies, and only as a certificate.
    let h = vec![("content-type", FORM.to_owned()), forwarded(&c.client)];
    refused(from(&w.app, Some(STRANGER), Method::POST, "/oauth/token", &h, Some(enc(&cc))).await, "from a stranger");
    refused(from(&w.app, None, Method::POST, "/oauth/token", &h, Some(enc(&cc))).await, "from an unknown peer");
    refused(w.post("/oauth/token", None, &[("client-cert", ":bm90IGEgY2VydA==:".into())], &cc).await, "not a certificate");
    refused(w.post("/oauth/token", None, &[("client-cert", "%ff".into())], &cc).await, "unreadable");
    // A peer matches a proxy listed in either address form.
    let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
    assert_eq!(from(&w.app, ip(MAPPED_PROXY), Method::POST, "/oauth/token", &h, Some(enc(&cc))).await.status, StatusCode::OK, "IPv4-mapped listing");
    assert_eq!(from(&w.app, ip("::ffff:10.1.2.3"), Method::POST, "/oauth/token", &h, Some(enc(&cc))).await.status, StatusCode::OK, "IPv4-mapped peer");
    refused(from(&w.app, ip("::ffff:203.0.113.50"), Method::POST, "/oauth/token", &h, Some(enc(&cc))).await, "a mapped stranger");
    // A leaf from an intermediate CA needs the intermediate, which RFC 9440
    // proxies send in Client-Cert-Chain (or a PEM header carries along).
    refused(w.post("/oauth/token", Some(&c.chained), &[], &cc).await, "without its intermediate");
    let chain = ("client-cert-chain", format!(":{}:", base64::engine::general_purpose::STANDARD.encode(&c.intermediate)));
    assert_eq!(w.post("/oauth/token", Some(&c.chained), std::slice::from_ref(&chain), &cc).await.status, StatusCode::OK, "with Client-Cert-Chain");
    let pem = |d: &[u8]| format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", base64::engine::general_purpose::STANDARD.encode(d));
    let pem_chain = ("client-cert", format!("{}{}", pem(&c.chained), pem(&c.intermediate)).replace('\n', " "));
    assert_eq!(w.post("/oauth/token", None, &[pem_chain], &cc).await.status, StatusCode::OK, "as a PEM chain");
    refused(w.post("/oauth/token", Some(&c.chained), &[("client-cert-chain", ":!!:".into())], &cc).await, "an unreadable chain");
    // The chain is ignored, like the certificate, from anyone else.
    let hc = vec![("content-type", FORM.to_owned()), forwarded(&c.chained), chain.clone()];
    refused(from(&w.app, Some(STRANGER), Method::POST, "/oauth/token", &hc, Some(enc(&cc))).await, "a chain from a stranger");

    // The other endpoints that authenticate clients take it too.
    let r = w.post("/oauth/introspect", Some(&c.client), &[], &[("client_id", &id), ("token", "nothing")]).await;
    assert_eq!(r.json(), json!({"active": false}));
    let r = w.post("/oauth/revoke", Some(&c.client), &[], &[("client_id", &id), ("token", "nothing")]).await;
    assert_eq!(r.status, StatusCode::OK);
    refused(w.post("/oauth/revoke", Some(&c.other), &[], &[("client_id", &id), ("token", "nothing")]).await, "revoke");

    // The subject DN, in RFC 4514 form; a change of field replaces the subject.
    let (s, a) = w.api(Method::PATCH, &format!("/api/v1/apps/{id}"), Some(json!({"tls_client_auth_subject_dn": "CN=client, O=Acme"}))).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!((a["tls_client_auth_subject_dn"].as_str(), a["tls_client_auth_san_dns"].as_str()), (Some("CN=client, O=Acme"), None));
    assert_eq!(w.post("/oauth/token", Some(&c.client), &[], &cc).await.status, StatusCode::OK);
    refused(w.post("/oauth/token", Some(&c.other), &[], &cc).await, "other DN");
    let (s, _) = w.api(Method::PATCH, &format!("/api/v1/apps/{id}"), Some(json!({"tls_client_auth_subject_dn": "CN=nobody"}))).await;
    assert_eq!(s, StatusCode::OK);
    refused(w.post("/oauth/token", Some(&c.client), &[], &cc).await, "unregistered DN");
    // Back to a secret: the subject has to go with the method.
    let (s, e) = w.api(Method::PATCH, &format!("/api/v1/apps/{id}"), Some(json!({"token_endpoint_auth_method": "client_secret_basic"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(e["detail"].as_str().unwrap().contains("tls_client_auth_subject_dn is only for"), "{e}");
    let (s, a) = w
        .api(
            Method::PATCH,
            &format!("/api/v1/apps/{id}"),
            Some(json!({"token_endpoint_auth_method": "client_secret_basic", "tls_client_auth_subject_dn": null})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["tls_client_auth_subject_dn"], Value::Null);
    assert_eq!(w.post("/oauth/token", None, &[basic(&id, &secret)], &[("grant_type", "client_credentials")]).await.status, StatusCode::OK);
}

/// REQ-MTLS-003: `self_signed_tls_client_auth`: the certificate is one the
/// client registered in its `jwks` (`x5c`), whoever issued it.
#[tokio::test]
async fn self_signed_tls_client_auth_uses_the_registered_certificate() {
    let (_ctx, w) = mtls_world!(true);
    let c = &w.certs;
    let id =
        w.app_id(json!({"name": "svc", "app_type": "service", "token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": x5c_jwks(&c.own)})).await;
    let cc = [("grant_type", "client_credentials"), ("client_id", id.as_str())];
    let r = w.post("/oauth/token", Some(&c.own), &[], &cc).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    for (cert, why) in [(&c.client, "a CA-issued certificate that is not registered"), (&c.other, "another")] {
        assert_eq!(oauth_error(&w.post("/oauth/token", Some(cert), &[], &cc).await), (StatusCode::UNAUTHORIZED, "invalid_client".into()), "{why}");
    }
    assert_eq!(w.post("/oauth/token", None, &[], &cc).await.status, StatusCode::UNAUTHORIZED);
    // PAR and device authorization authenticate the same way.
    let r = w.post("/oauth/par", Some(&c.own), &[], &[("client_id", &id), ("response_type", "code"), ("redirect_uri", "https://app.example/cb")]).await;
    assert_ne!(r.json()["error"], json!("invalid_client"), "{}", r.json());
    let r = w.post("/oauth/device_authorization", Some(&c.own), &[], &[("client_id", &id)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "unauthorized_client".into()), "authenticated, but not a device client");
    let r = w.post("/oauth/device_authorization", Some(&c.client), &[], &[("client_id", &id)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()));
}

/// REQ-MTLS-004, REQ-MTLS-005, REQ-MTLS-006: certificate-bound tokens:
/// `cnf.x5t#S256`, refused without the certificate at UserInfo and the
/// management API, reported by introspection, never exchanged; public
/// clients' refresh tokens are bound too.
#[tokio::test]
async fn certificate_bound_tokens() {
    let (_ctx, w) = mtls_world!(true);
    let c = &w.certs;
    w.member("ana").await;
    let bound = json!({"name": "bound", "app_type": "web", "redirect_uris": ["https://app.example/cb"],
        "grant_types": ["authorization_code", "refresh_token", "client_credentials"],
        "allowed_scopes": ["openid", "offline_access", "oauthz:api"], "tls_client_certificate_bound_access_tokens": true});
    let (s, a) = w.create_app(bound).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    assert_eq!(a["tls_client_certificate_bound_access_tokens"], json!(true));
    let (id, secret) = (a["client_id"].as_str().unwrap().to_owned(), a["client_secret"].as_str().unwrap().to_owned());
    let auth = [basic(&id, &secret)];
    let x5t = oauthz_oidc::mtls::thumbprint(&c.client);

    let code = w.code(&id, "ana", "openid%20offline_access%20oauthz%3Aapi").await;
    let redeem = [("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", "https://app.example/cb"), ("code_verifier", VERIFIER)];
    // Without a certificate nothing is issued (and the code stays usable).
    let r = w.post("/oauth/token", None, &auth, &redeem).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_request".into()));
    let r = w.post("/oauth/token", Some(&c.client), &auth, &redeem).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let body = r.json();
    let at = body["access_token"].as_str().unwrap().to_owned();
    let rt = body["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(body["token_type"], json!("Bearer"));
    assert_eq!(jwt_claims(&at)["cnf"], json!({"x5t#S256": x5t}));

    let bearer = ("authorization", format!("Bearer {at}"));
    for (cert, ok) in [(None, false), (Some(&c.other), false), (Some(&c.client), true)] {
        let r = from(
            &w.app,
            Some(PROXY),
            Method::GET,
            "/oauth/userinfo",
            &[bearer.clone()].into_iter().chain(cert.map(|c| forwarded(c))).collect::<Vec<_>>(),
            None,
        )
        .await;
        assert_eq!(r.status.is_success(), ok, "userinfo with {:?}: {}", cert.map(|_| "a certificate"), r.json());
        let r = from(&w.app, Some(PROXY), Method::GET, "/api/v1/me", &[bearer.clone()].into_iter().chain(cert.map(|c| forwarded(c))).collect::<Vec<_>>(), None)
            .await;
        assert_eq!(r.status.is_success(), ok, "the management API: {}", r.json());
        if !ok {
            assert!(r.json()["detail"].as_str().unwrap().contains("TLS client certificate"), "{}", r.json());
        }
    }
    let r = w.post("/oauth/introspect", None, &auth, &[("token", &at)]).await;
    assert_eq!(r.json()["cnf"], json!({"x5t#S256": x5t}), "{}", r.json());
    // A confidential client's refresh token is not bound (it authenticates),
    // but the new tokens are, so the certificate is still needed.
    let refresh = [("grant_type", "refresh_token"), ("refresh_token", rt.as_str())];
    assert_eq!(oauth_error(&w.post("/oauth/token", None, &auth, &refresh).await), (StatusCode::BAD_REQUEST, "invalid_request".into()));
    let r = w.post("/oauth/token", Some(&c.other), &auth, &refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(jwt_claims(r.json()["access_token"].as_str().unwrap())["cnf"]["x5t#S256"], json!(oauthz_oidc::mtls::thumbprint(&c.other)));

    // Token exchange refuses bound subject and actor tokens.
    let (s, p) = w
        .create_app(json!({"name": "exchanger", "app_type": "web", "redirect_uris": ["https://app.example/cb"],
            "grant_types": ["client_credentials", TOKEN_EXCHANGE], "resource_uri": "https://exchanger.example/api"}))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{p}");
    let ex_auth = [basic(p["client_id"].as_str().unwrap(), p["client_secret"].as_str().unwrap())];
    let for_exchanger =
        w.post("/oauth/token", Some(&c.client), &auth, &[("grant_type", "client_credentials"), ("resource", "https://exchanger.example/api")]).await;
    let for_exchanger = for_exchanger.json()["access_token"].as_str().unwrap().to_owned();
    let own = w.post("/oauth/token", None, &ex_auth, &[("grant_type", "client_credentials")]).await.json()["access_token"].as_str().unwrap().to_owned();
    let exchange = |subject: &str, actor: Option<&str>| {
        let mut pairs = vec![("grant_type", TOKEN_EXCHANGE.to_owned()), ("subject_token", subject.to_owned()), ("subject_token_type", ACCESS_TOKEN.to_owned())];
        if let Some(a) = actor {
            pairs.extend([("actor_token", a.to_owned()), ("actor_token_type", ACCESS_TOKEN.to_owned())]);
        }
        pairs
    };
    for (pairs, which) in [(exchange(&for_exchanger, None), "subject"), (exchange(&own, Some(&for_exchanger)), "actor")] {
        let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let r = w.post("/oauth/token", None, &ex_auth, &pairs).await;
        assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()), "{which}");
        assert!(r.json()["error_description"].as_str().unwrap().contains("certificate-bound"), "{which}: {}", r.json());
    }

    // A public client: its refresh token is bound to the certificate.
    let spa = w
        .app_id(json!({"name": "spa", "app_type": "spa", "redirect_uris": ["https://app.example/cb"], "grant_types": ["authorization_code", "refresh_token"],
            "allowed_scopes": ["openid", "offline_access"], "tls_client_certificate_bound_access_tokens": true}))
        .await;
    let code = w.code(&spa, "ana", "openid%20offline_access").await;
    let r = w
        .post(
            "/oauth/token",
            Some(&c.own),
            &[],
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &spa),
                ("code", &code),
                ("redirect_uri", "https://app.example/cb"),
                ("code_verifier", VERIFIER),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    let refresh = [("grant_type", "refresh_token"), ("client_id", spa.as_str()), ("refresh_token", rt.as_str())];
    let r = w.post("/oauth/token", Some(&c.client), &[], &refresh).await;
    assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()));
    assert!(r.json()["error_description"].as_str().unwrap().contains("different TLS client certificate"), "{}", r.json());
    let r = w.post("/oauth/token", Some(&c.own), &[], &refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());

    // Once the app stops binding tokens, a refresh token bound before still
    // needs its certificate; the one it is exchanged for is not bound.
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    let (s, a) = w.api(Method::PATCH, &format!("/api/v1/apps/{spa}"), Some(json!({"tls_client_certificate_bound_access_tokens": false}))).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    let refresh = [("grant_type", "refresh_token"), ("client_id", spa.as_str()), ("refresh_token", rt.as_str())];
    for (cert, which) in [(None, "no certificate"), (Some(&c.client), "another certificate")] {
        let r = w.post("/oauth/token", cert, &[], &refresh).await;
        assert_eq!(oauth_error(&r), (StatusCode::BAD_REQUEST, "invalid_grant".into()), "{which}: {}", r.json());
    }
    let r = w.post("/oauth/token", Some(&c.own), &[], &refresh).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert!(jwt_claims(r.json()["access_token"].as_str().unwrap()).get("cnf").is_none(), "no longer bound");
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    let r = w.post("/oauth/token", None, &[], &[("grant_type", "refresh_token"), ("client_id", spa.as_str()), ("refresh_token", rt.as_str())]).await;
    assert_eq!(r.status, StatusCode::OK, "the new refresh token is not bound: {}", r.json());
}

/// REQ-MTLS-008: registration checks: the method's settings, one subject,
/// subjects only with `tls_client_auth`, confidential clients only; the same
/// through dynamic client registration.
#[tokio::test]
async fn mtls_settings_are_checked() {
    let (_ctx, w) = mtls_world!(true);
    let c = &w.certs;
    let svc = |extra: Value| {
        let mut b = json!({"name": "svc", "app_type": "service"});
        b.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        b
    };
    for (body, why) in [
        (svc(json!({"token_endpoint_auth_method": "tls_client_auth"})), "tls_client_auth requires one of"),
        (
            svc(
                json!({"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "a.example", "tls_client_auth_san_uri": "https://a.example"}),
            ),
            "only one of",
        ),
        (svc(json!({"tls_client_auth_san_ip": "192.0.2.1"})), "tls_client_auth_san_ip is only for"),
        (svc(json!({"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_subject_dn": "not a DN"})), "tls_client_auth_subject_dn:"),
        (svc(json!({"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_email": "nobody"})), "tls_client_auth_san_email:"),
        (svc(json!({"token_endpoint_auth_method": "self_signed_tls_client_auth"})), "requires jwks with a certificate"),
        (svc(json!({"token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": {"keys": [{"x5c": ["bm90IGEgY2VydA=="]}]}})), "x5c:"),
        (svc(json!({"token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": {"keys": [{"x5c": "x"}]}})), "x5c:"),
        (
            json!({"name": "spa", "app_type": "spa", "redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": x5c_jwks(&c.own)}),
            "public clients cannot authenticate",
        ),
    ] {
        let (s, e) = w.create_app(body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{why}: {e}");
        assert!(e["detail"].as_str().unwrap().contains(why), "{why}: {e}");
    }
    // A certificate verifies no signature: what needs one needs a signing key.
    let (s, e) = w.create_app(svc(json!({"token_endpoint_auth_method": "private_key_jwt", "jwks": x5c_jwks(&c.own)}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("private_key_jwt requires jwks with a signing key"), "{e}");
    let own = w.app_id(svc(json!({"token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": x5c_jwks(&c.own)}))).await;
    let (s, e) = w.api(Method::PATCH, &format!("/api/v1/apps/{own}"), Some(json!({"require_signed_request_object": true}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert!(e["detail"].as_str().unwrap().contains("require_signed_request_object requires jwks with a signing key"), "{e}");
    // A set may hold both: a certificate and a signing key.
    let mut signing = oauthz_oidc::pq::PqSigningKey::generate(oauthz_oidc::pq::PqAlg::MlDsa65).unwrap().public_jwk().clone();
    signing["kid"] = json!("k1");
    let mut mixed = x5c_jwks(&c.own);
    mixed["keys"].as_array_mut().unwrap().push(signing);
    let (s, a) = w.api(Method::PATCH, &format!("/api/v1/apps/{own}"), Some(json!({"jwks": mixed, "require_signed_request_object": true}))).await;
    assert_eq!(s, StatusCode::OK, "{a}");
    let (s, a) = w.create_app(svc(json!({"token_endpoint_auth_method": "private_key_jwt", "jwks": mixed}))).await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    // A key with a certificate carries no private parameters.
    let mut leaky = x5c_jwks(&c.own);
    leaky["keys"][0]["d"] = json!("secret");
    let (s, e) = w.create_app(svc(json!({"token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": leaky}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    // Each subject field can be registered, and patched to another.
    let id = w.app_id(svc(json!({"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_uri": "spiffe://corp/svc"}))).await;
    for (field, value) in
        [("tls_client_auth_san_ip", "192.0.2.1"), ("tls_client_auth_san_email", "svc@client.example"), ("tls_client_auth_san_dns", "*.client.example")]
    {
        let (s, a) = w.api(Method::PATCH, &format!("/api/v1/apps/{id}"), Some(json!({ field: value }))).await;
        assert_eq!(s, StatusCode::OK, "{a}");
        assert_eq!(a[field], json!(value));
        assert_eq!(a["tls_client_auth_san_uri"], Value::Null);
    }
    let (s, e) = w.api(Method::PATCH, &format!("/api/v1/apps/{id}"), Some(json!({"tls_client_auth_san_dns": null}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "removing the subject: {e}");

    // Dynamic client registration (RFC 7591 with RFC 8705 metadata).
    let (s, iat) = w.api(Method::POST, &format!("/api/v1/projects/{}/registration-tokens", w.project), Some(json!({"name": "dcr", "max_uses": 5}))).await;
    assert_eq!(s, StatusCode::CREATED, "{iat}");
    let iat = iat["token"].as_str().unwrap().to_owned();
    let register = |body: Value| {
        let (app, iat) = (w.app.clone(), iat.clone());
        async move {
            raw(
                &app,
                Method::POST,
                "/oauth/register",
                &[("content-type", "application/json".into()), ("authorization", format!("Bearer {iat}"))],
                Some(body.to_string()),
            )
            .await
        }
    };
    let r = register(json!({"grant_types": ["client_credentials"], "token_endpoint_auth_method": "tls_client_auth",
        "tls_client_auth_san_dns": "a.example", "tls_client_auth_san_email": "a@a.example"}))
    .await;
    assert_eq!(r.json()["error"], json!("invalid_client_metadata"), "{}", r.json());
    let r = register(json!({"grant_types": ["client_credentials"], "token_endpoint_auth_method": "tls_client_auth"})).await;
    assert_eq!(r.json()["error"], json!("invalid_client_metadata"), "{}", r.json());
    let r = register(json!({"grant_types": ["client_credentials"], "token_endpoint_auth_method": "tls_client_auth",
        "tls_client_auth_san_dns": "client.example", "tls_client_certificate_bound_access_tokens": true}))
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let reg = r.json();
    assert_eq!((&reg["tls_client_auth_san_dns"], &reg["tls_client_certificate_bound_access_tokens"]), (&json!("client.example"), &json!(true)));
    let client = reg["client_id"].as_str().unwrap().to_owned();
    let r = w.post("/oauth/token", Some(&c.client), &[], &[("grant_type", "client_credentials"), ("client_id", &client)]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(jwt_claims(r.json()["access_token"].as_str().unwrap())["cnf"]["x5t#S256"], json!(oauthz_oidc::mtls::thumbprint(&c.client)));
    // An update replaces the subject; without the flag the field is left out.
    let rat = reg["registration_access_token"].as_str().unwrap();
    let r = raw(
        &w.app,
        Method::PUT,
        &format!("/oauth/register/{client}"),
        &[("content-type", "application/json".into()), ("authorization", format!("Bearer {rat}"))],
        Some(
            json!({"client_id": client, "grant_types": ["client_credentials"], "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_subject_dn": "CN=client,O=Acme"})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(r.json()["tls_client_auth_subject_dn"], json!("CN=client,O=Acme"));
    assert!(r.json().get("tls_client_auth_san_dns").is_none() && r.json().get("tls_client_certificate_bound_access_tokens").is_none(), "{}", r.json());
}

/// REQ-MTLS-009: without CAs only `self_signed_tls_client_auth` is offered
/// (and `tls_client_auth` clients cannot authenticate); without any source
/// of client certificates neither is, nor bound tokens.
#[tokio::test]
async fn discovery_offers_what_certificates_allow() {
    let (_ctx, w) = mtls_world!(false);
    let (_, d) = get(&w.app, BASE, "/.well-known/openid-configuration").await;
    let methods = d["token_endpoint_auth_methods_supported"].as_array().unwrap();
    assert!(methods.contains(&json!("self_signed_tls_client_auth")) && !methods.contains(&json!("tls_client_auth")), "{methods:?}");
    let id = w
        .app_id(json!({"name": "svc", "app_type": "service", "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "client.example"}))
        .await;
    let r = w.post("/oauth/token", Some(&w.certs.client), &[], &[("grant_type", "client_credentials"), ("client_id", &id)]).await;
    assert_eq!(oauth_error(&r), (StatusCode::UNAUTHORIZED, "invalid_client".into()));

    let Ctx { app, _guard: _plain, .. } = skip_without_db!();
    let (_, d) = get(&app, BASE, "/.well-known/openid-configuration").await;
    assert_eq!(d["token_endpoint_auth_methods_supported"], json!(["client_secret_basic", "client_secret_post", "private_key_jwt", "none"]));
    assert_eq!(d["tls_client_certificate_bound_access_tokens"], json!(false));
    // The built-in listener counts as a source unless it takes no certificates.
    for (certs, offered) in [(oauthz_server::tls::ClientCerts::Optional, true), (oauthz_server::tls::ClientCerts::None, false)] {
        let ctx = setup_with(|c| {
            c.tls = Some(oauthz_server::tls::TlsSettings {
                listen: "127.0.0.1:0".parse().unwrap(),
                source: oauthz_server::tls::CertSource::Files { cert: "/unused".into(), key: "/unused".into() },
                client_certs: certs,
            })
        })
        .await
        .unwrap();
        let (_, d) = get(&ctx.app, BASE, "/.well-known/openid-configuration").await;
        assert_eq!(d["tls_client_certificate_bound_access_tokens"], json!(offered));
    }
}
