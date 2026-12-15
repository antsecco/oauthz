//! Shared harness for the HTTP integration tests: a throwaway database per
//! test, the app, and request helpers. Included with `#[path]` (and
//! `#[macro_use]` for `skip_without_db!`) next to `support/openapi.rs`.
#![allow(dead_code, unused_imports)]

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use oauthz_server::dns::StaticResolver;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tower::ServiceExt;

use crate::openapi_check;

pub const BASE: &str = "auth.example.com";

pub struct TestDb {
    pub admin_url: String,
    pub name: String,
    pub dir: std::path::PathBuf,
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let (url, name) = (self.admin_url.clone(), self.name.clone());
        let _ = std::fs::remove_dir_all(&self.dir);
        // Best-effort cleanup on a fresh runtime (we may be inside tokio's).
        let _ = std::thread::spawn(move || {
            tokio::runtime::Runtime::new().unwrap().block_on(async {
                if let Ok(mut c) = PgConnection::connect(&url).await {
                    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))).execute(&mut c).await;
                }
            })
        })
        .join();
    }
}

pub struct Ctx {
    pub app: axum::Router,
    pub state: oauthz_server::AppState,
    pub dns: Arc<StaticResolver>,
    pub super_token: String,
    pub _guard: TestDb,
}

pub async fn setup() -> Option<Ctx> {
    setup_with(|_| {}).await
}

pub async fn setup_with(tweak: impl FnOnce(&mut oauthz_server::Config)) -> Option<Ctx> {
    let admin_url = std::env::var("OAUTHZ_TEST_DATABASE_URL").ok()?;
    let name = format!("oauthz_test_{}", rand::random::<u32>());
    let mut c = PgConnection::connect(&admin_url).await.expect("connect admin db");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut c).await.unwrap();
    let mut db_url: url::Url = admin_url.parse().unwrap();
    db_url.set_path(&name);
    let dir = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&dir).unwrap();

    let mut config = oauthz_server::Config::for_tests(db_url.as_str(), &oauthz_domain::crypto::Sealer::generate_key(), &format!("https://{BASE}"));
    config.region = "test1".into();
    config.bootstrap_pat_file = dir.join("bootstrap.pat");
    config.trust_proxy_headers = true;
    config.email_provider = Some(oauthz_authn::sender::EmailProvider::Log);
    config.sms_provider = Some(oauthz_authn::sender::SmsProvider::Log);
    // CI also runs the suite with in-process caches on.
    if let Some(ttl) = std::env::var("OAUTHZ_TEST_CACHE_TTL_SECS").ok().and_then(|v| v.parse().ok()) {
        config.cache_ttl_secs = ttl;
    }
    tweak(&mut config);
    let pat_file = config.bootstrap_pat_file.clone();
    let dns = Arc::new(StaticResolver::default());
    let state = oauthz_server::init(config, Some(dns.clone())).await.unwrap();
    let super_token = std::fs::read_to_string(pat_file).unwrap().trim().to_owned();
    let app = oauthz_server::app(state.clone());
    // Most integration tests exercise routine sign-in paths. Set their tenant
    // fixture explicitly; dedicated MFA tests turn these settings back on.
    sqlx::query(
        "UPDATE tenants SET settings = settings || jsonb_build_object('login',
         coalesce(settings->'login', '{}'::jsonb) || '{\"mfa\":\"enrolled\",\"email_otp\":true,\"magic_link\":true}'::jsonb)
         WHERE is_default",
    )
    .execute(&state.db)
    .await
    .unwrap();
    Some(Ctx { app, state, dns, super_token, _guard: TestDb { admin_url, name, dir } })
}

pub async fn call(app: &axum::Router, method: Method, host: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let method_name = method.clone();
    let mut req = Request::builder().method(method).uri(path).header("host", host).header("x-forwarded-for", "203.0.113.7");
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    openapi_check::observe(method_name.as_str(), path, status.as_u16(), &bytes);
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

pub async fn get(app: &axum::Router, host: &str, path: &str) -> (StatusCode, Value) {
    call(app, Method::GET, host, path, None, None).await
}

// Not every test binary needs it (some call `setup_with` themselves).
#[allow(unused_macros)]
macro_rules! skip_without_db {
    () => {
        match setup().await {
            Some(c) => c,
            None => {
                eprintln!("OAUTHZ_TEST_DATABASE_URL not set; skipping");
                return;
            }
        }
    };
}

/// A local HTTP server recording requests; replies with `reply`.
pub async fn receiver(reply: Value) -> (String, Arc<Mutex<Vec<(axum::http::HeaderMap, Value)>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
            let seen = s2.clone();
            let reply = reply.clone();
            async move {
                // Verify against the raw body, as receivers must.
                let v: Value = serde_json::from_slice(&body).unwrap();
                let mut h = headers.clone();
                h.insert("x-raw-body", axum::http::HeaderValue::from_bytes(&body).unwrap());
                seen.lock().unwrap().push((h, v));
                axum::Json(reply)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/hook"), seen)
}

pub struct Raw {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub body: Vec<u8>,
}

impl Raw {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn location(&self) -> url::Url {
        let l = self.headers.get("location").expect("location header").to_str().unwrap();
        url::Url::parse(l).unwrap_or_else(|_| url::Url::parse(&format!("https://{BASE}{l}")).unwrap())
    }
    /// `name=value` pairs from Set-Cookie headers.
    pub fn cookies(&self) -> Vec<String> {
        self.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned()).collect()
    }
}

pub async fn raw(app: &axum::Router, method: Method, path: &str, headers: &[(&str, String)], body: Option<String>) -> Raw {
    let method_name = method.clone();
    let mut req = Request::builder().method(method).uri(path).header("host", BASE);
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for")) {
        req = req.header("x-forwarded-for", "203.0.113.7");
    }
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let res = app.clone().oneshot(req.body(body.map(Body::from).unwrap_or_else(Body::empty)).unwrap()).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    openapi_check::observe(method_name.as_str(), path, status.as_u16(), &body);
    Raw { status, headers, body }
}

pub fn query(u: &url::Url, k: &str) -> Option<String> {
    u.query_pairs().find(|(a, _)| a == k).map(|(_, v)| v.into_owned())
}

pub fn basic(id: &str, secret: &str) -> (&'static str, String) {
    use base64::Engine as _;
    ("authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))))
}

pub const FORM: &str = "application/x-www-form-urlencoded";

pub fn enc(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}

/// Starts a local (non-OAuth) sign-in: returns (flow id, flow cookie).
pub async fn local_flow(app: &axum::Router, extra: &[(&str, String)]) -> (String, String) {
    let r = raw(app, Method::GET, "/login/start?return_to=%2Fui%2Faccount", extra, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let flow = query(&r.location(), "flow").expect("flow id");
    let cookie = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).expect("flow cookie");
    (flow, cookie)
}

pub async fn step(app: &axum::Router, flow: &str, cookie: &str, path: &str, body: Value) -> Raw {
    raw(
        app,
        Method::POST,
        &format!("/login/flows/{flow}/{path}"),
        &[("content-type", "application/json".into()), ("cookie", cookie.to_owned())],
        Some(body.to_string()),
    )
    .await
}

pub fn session_cookie(r: &Raw) -> String {
    r.cookies().into_iter().find(|c| c.starts_with("__Host-oauthz_session=") && c.len() > "__Host-oauthz_session=".len()).expect("session cookie")
}

pub fn login_error(r: &Raw) -> Option<String> {
    r.headers.get("location").and_then(|_| query(&r.location(), "error"))
}

pub async fn hraw(app: &axum::Router, method: Method, host: &str, path: &str, headers: &[(&str, String)], body: Option<Value>) -> Raw {
    let method_name = method.clone();
    let mut req = Request::builder().method(method).uri(path).header("host", host).header("x-forwarded-for", "203.0.113.9");
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let req = match body {
        Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    openapi_check::observe(method_name.as_str(), path, status.as_u16(), &body);
    Raw { status, headers, body }
}

pub fn named_cookie(r: &Raw, name: &str) -> Option<String> {
    r.cookies().into_iter().find(|c| c.starts_with(&format!("{name}=")))
}

/// Signs `user` in on `host` through a local flow; returns the session cookie.
pub async fn browser_sign_in(app: &axum::Router, host: &str, user: &str, password: &str) -> String {
    let r = hraw(app, Method::GET, host, "/login/start?return_to=%2Fui%2F", &[], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", String::from_utf8_lossy(&r.body));
    let flow = query(&r.location(), "flow").unwrap();
    let flow_cookie = r.cookies().into_iter().find(|c| c.starts_with("__Secure-oauthz_flow_")).unwrap();
    let res = hraw(
        app,
        Method::POST,
        host,
        &format!("/login/flows/{flow}/password"),
        &[("cookie", flow_cookie)],
        Some(json!({"username": user, "password": password})),
    )
    .await;
    assert!(res.status.is_success() || res.status.is_redirection(), "{}", String::from_utf8_lossy(&res.body));
    assert!(res.cookies().iter().any(|c| c.starts_with("__Host-oauthz_session=")), "sign-in did not issue a session: {}", String::from_utf8_lossy(&res.body));
    session_cookie(&res)
}

/// A cookie-authenticated API call (the hosted UI's way).
pub async fn ui_call(app: &axum::Router, host: &str, method: Method, path: &str, cookie: &str, body: Option<Value>) -> Raw {
    hraw(app, method, host, path, &[("cookie", cookie.to_owned()), ("x-oauthz-csrf", "1".into())], body).await
}

pub fn jwt_claims(token: &str) -> Value {
    use base64::Engine as _;
    let p = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p).unwrap()).unwrap()
}

/// Installs a `pre_access_token` Actions hook that runs `action` each time
/// it is called (while a grant mints its tokens, before it locks its row).
#[allow(dead_code)]
pub async fn acting_hook<F, Fut>(app: &axum::Router, su: &str, action: F)
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let hook = axum::Router::new().fallback(move || {
        let action = action.clone();
        async move {
            action().await;
            axum::Json(json!({}))
        }
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, hook).await.unwrap() });
    let target = json!({"name": format!("hook-{}", addr.port()), "target_type": "call", "endpoint": format!("http://{addr}/hook"), "interrupt_on_error": true});
    let (s, t) = call(app, Method::POST, BASE, "/api/v1/actions/targets", Some(su), Some(target)).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let exec = json!({"condition": "function:pre_access_token", "target_ids": [t["id"]]});
    let (s, b) = call(app, Method::PUT, BASE, "/api/v1/actions/executions", Some(su), Some(exec)).await;
    assert!(s.is_success(), "{b}");
}

/// Registers an Actions `pre_access_token` function that runs `sql` against
/// the test database each time it is called, while `changes` is above zero
/// (it counts down): a row that changes while a grant mints its tokens.
#[allow(dead_code)]
pub async fn changing_hook(app: &axum::Router, su: &str, db: sqlx::PgPool, sql: &'static str, changes: Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::Ordering;
    acting_hook(app, su, move || {
        let (db, changes) = (db.clone(), changes.clone());
        async move {
            // Hooks run one at a time (one token request at a time), so a
            // plain read and write is enough.
            let left = changes.load(Ordering::SeqCst);
            if left > 0 {
                changes.store(left - 1, Ordering::SeqCst);
                sqlx::raw_sql(sql).execute(&db).await.unwrap();
            }
        }
    })
    .await;
}

/// Waits until a request of this test is blocked on a row lock.
pub async fn until_waiting_on_a_lock(db: &sqlx::PgPool) {
    for _ in 0..500 {
        let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'")
            .fetch_one(db)
            .await
            .unwrap();
        if n > 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("no request waited on a lock");
}

/// Makes every row of `table` expire a second from now, and holds a lock on
/// them from before `request` runs until after that: the request reads an
/// unexpired row, waits for the lock, and gets the row unchanged but
/// expired. Returns the request's answer.
#[allow(dead_code)]
pub async fn expiring_while_locked<T, Fut>(db: &sqlx::PgPool, table: &str, request: Fut) -> T
where
    T: Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE {table} SET expires_at = clock_timestamp() + interval '1 second'"))).execute(db).await.unwrap();
    let mut tx = db.begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("SELECT 1 FROM {table} FOR UPDATE"))).execute(&mut *tx).await.unwrap();
    let pending = tokio::spawn(request);
    until_waiting_on_a_lock(db).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    tx.rollback().await.unwrap();
    pending.await.unwrap()
}
