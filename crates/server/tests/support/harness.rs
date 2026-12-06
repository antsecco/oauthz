//! Shared harness for the HTTP integration tests: a throwaway database per
//! test, the app, and request helpers. Included with `#[path]` (and
//! `#[macro_use]` for `skip_without_db!`) next to `support/openapi.rs`.
#![allow(dead_code, unused_imports)]

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use oauthz_server::dns::StaticResolver;
use serde_json::Value;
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
    Some(Ctx { app: oauthz_server::app(state.clone()), state, dns, super_token, _guard: TestDb { admin_url, name, dir } })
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
