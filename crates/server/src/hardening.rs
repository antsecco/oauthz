//! Production middleware: security headers, per-IP rate limiting (in memory,
//! or shared through Redis), Prometheus metrics, per-tenant CORS and the
//! static hosted UI.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::state::AppState;
use crate::tenancy::Tenancy;

// ---------------------------------------------------------------------------
// Security headers
// ---------------------------------------------------------------------------

/// CAPTCHA widgets load scripts and frames from their vendors.
const CAPTCHA_SOURCES: &str =
    "https://www.google.com https://www.gstatic.com https://www.recaptcha.net https://js.hcaptcha.com https://*.hcaptcha.com https://challenges.cloudflare.com";

pub async fn security_headers(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    let set = |h: &mut HeaderMap, k: header::HeaderName, v: &'static str| {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    };
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::REFERRER_POLICY, "strict-origin-when-cross-origin");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    set(h, header::HeaderName::from_static("cross-origin-opener-policy"), "same-origin");
    set(h, header::HeaderName::from_static("permissions-policy"), "camera=(), microphone=(), geolocation=(), payment=()");
    if s.config.public_url.scheme() == "https" {
        set(h, header::STRICT_TRANSPORT_SECURITY, "max-age=63072000; includeSubDomains");
    }
    let is_html = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|c| c.starts_with("text/html"));
    if is_html && !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        let csp = format!(
            "default-src 'self'; script-src 'self' {CAPTCHA_SOURCES}; frame-src {CAPTCHA_SOURCES}; \
             style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; font-src 'self' https: data:; \
             connect-src 'self'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
        );
        h.extend(HeaderValue::from_str(&csp).ok().map(|v| (header::CONTENT_SECURITY_POLICY, v)));
    }
    res
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

/// Which budget a request draws from. Credential-handling endpoints get a
/// stricter budget than reads.
fn bucket(path: &str, method: &Method) -> Option<(&'static str, u32)> {
    if path.starts_with("/login/flows/") && method == Method::POST {
        return Some(("login", 2));
    }
    // Device user codes are short: guessing them gets a tight budget.
    if path.starts_with("/oauth/device/") {
        return Some(("device", 4));
    }
    // A backchannel authentication request also sends the user a message.
    if ["/oauth/token", "/oauth/introspect", "/oauth/revoke", "/oauth/par", "/oauth/device_authorization", "/oauth/bc-authorize"].contains(&path) {
        return Some(("token", 1));
    }
    // Probes, metrics, the static UI and public metadata stay unlimited.
    // `/tls/ask` too: a TLS front end asks it per new hostname, and a limit
    // there would let a flood of made-up hostnames block real ones.
    let exempt =
        matches!(path, "/" | "/healthz" | "/readyz" | "/metrics" | "/tls/ask" | "/ui") || path.starts_with("/ui/") || path.starts_with("/.well-known/");
    // Everything else (the API, SCIM, OAuth, sign-in, setup links,
    // impersonation) draws from the general budget, so a route added later
    // is limited by default.
    (!exempt).then_some(("api", 1))
}

/// (bucket, client IP).
type WindowKey = (&'static str, IpAddr);
/// (window start in unix minutes, requests in that window).
type Window = (u64, u32);

/// Fixed one-minute windows per (bucket, client IP).
#[derive(Default)]
pub struct Limiter {
    windows: Mutex<HashMap<WindowKey, Window>>,
    redis: Option<redis::aio::ConnectionManager>,
}

impl Limiter {
    pub async fn new(redis_url: Option<&str>) -> anyhow::Result<Self> {
        let redis = match redis_url {
            Some(u) => {
                let client = redis::Client::open(u)?;
                Some(redis::aio::ConnectionManager::new(client).await?)
            }
            None => None,
        };
        Ok(Self { windows: Mutex::default(), redis })
    }

    pub fn has_redis(&self) -> bool {
        self.redis.is_some()
    }

    fn minute() -> u64 {
        (time::OffsetDateTime::now_utc().unix_timestamp() / 60) as u64
    }

    /// Counts a hit; returns the count in the current window.
    async fn hit(&self, b: &'static str, ip: IpAddr) -> u32 {
        self.hit_at(b, ip, Self::minute()).await
    }

    async fn hit_at(&self, b: &'static str, ip: IpAddr, minute: u64) -> u32 {
        if let Some(r) = &self.redis {
            let key = format!("oauthz:rl:{b}:{ip}:{minute}");
            let mut c = r.clone();
            let res: redis::RedisResult<(u32,)> = redis::pipe().atomic().incr(&key, 1u32).expire(&key, 120).ignore().query_async(&mut c).await;
            match res {
                Ok((n,)) => return n,
                // Fail open to the local limiter: Redis is an optimization.
                Err(e) => tracing::warn!(error = %e, "redis rate limiter unavailable; using local limits"),
            }
        }
        let mut w = self.windows.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.len() > 100_000 {
            w.retain(|_, (m, _)| *m == minute);
        }
        let e = w.entry((b, ip)).or_insert((minute, 0));
        if e.0 != minute {
            *e = (minute, 0);
        }
        e.1 = e.1.saturating_add(1);
        e.1
    }

    /// Drops expired windows (called by the housekeeping worker).
    pub fn sweep(&self) {
        self.sweep_at(Self::minute());
    }

    fn sweep_at(&self, minute: u64) {
        self.windows.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|_, (m, _)| *m == minute);
    }
}

pub async fn rate_limit(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let per_minute = s.config.rate_limit_per_minute;
    if per_minute == 0 {
        return next.run(req).await;
    }
    let Some((b, divisor)) = bucket(req.uri().path(), req.method()) else {
        return next.run(req).await;
    };
    let (parts, body) = req.into_parts();
    let ip = crate::auth::request_meta(&parts, &s).ip;
    let req = Request::from_parts(parts, body);
    let Some(ip) = ip else { return next.run(req).await };
    let limit = (per_minute / divisor).max(1);
    let n = s.limiter.hit(b, ip).await;
    if n > limit {
        s.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
        let secs = 60 - (time::OffsetDateTime::now_utc().unix_timestamp() % 60);
        let mut r = crate::error::ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "too many requests; slow down").into_response();
        r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(secs));
        return r;
    }
    next.run(req).await
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

const BUCKETS_MS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 10000];
const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];
const GROUPS: [&str; 7] = ["oauth", "login", "api", "scim", "ui", "wellknown", "other"];

#[derive(Default)]
pub struct Metrics {
    /// requests[group][status class]
    requests: [[AtomicU64; 5]; 7],
    /// Cumulative latency histogram per group (Prometheus `le` buckets).
    hist: [[AtomicU64; 10]; 7],
    count: [AtomicU64; 7],
    sum_us: [AtomicU64; 7],
    pub rate_limited: AtomicU64,
    started: std::sync::OnceLock<Instant>,
    audit_sinks: std::sync::Mutex<crate::audit_stream::StatsMap>,
}

fn group(path: &str) -> usize {
    if path.starts_with("/oauth/") {
        0
    } else if path.starts_with("/login") {
        1
    } else if path.starts_with("/api/") {
        2
    } else if path.starts_with("/scim/") {
        3
    } else if path.starts_with("/ui") {
        4
    } else if path.starts_with("/.well-known/") {
        5
    } else {
        6
    }
}

impl Metrics {
    fn observe(&self, g: usize, status: u16, took: Duration) {
        let class = (status / 100).clamp(1, 5) as usize - 1;
        self.requests[g][class].fetch_add(1, Ordering::Relaxed);
        let ms = took.as_millis() as u64;
        for (i, b) in BUCKETS_MS.iter().enumerate() {
            if ms <= *b {
                self.hist[g][i].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.count[g].fetch_add(1, Ordering::Relaxed);
        self.sum_us[g].fetch_add(took.as_micros() as u64, Ordering::Relaxed);
    }

    pub fn render(&self, pool: &sqlx::PgPool) -> String {
        use std::fmt::Write;
        let mut o = String::with_capacity(4096);
        let _ = writeln!(o, "# HELP oauthz_http_requests_total HTTP requests by route group and status class.");
        let _ = writeln!(o, "# TYPE oauthz_http_requests_total counter");
        for (g, gname) in GROUPS.iter().enumerate() {
            for (c, cname) in CLASSES.iter().enumerate() {
                let v = self.requests[g][c].load(Ordering::Relaxed);
                if v > 0 {
                    let _ = writeln!(o, "oauthz_http_requests_total{{group=\"{gname}\",status=\"{cname}\"}} {v}");
                }
            }
        }
        let _ = writeln!(o, "# HELP oauthz_http_request_duration_seconds Request latency by route group.");
        let _ = writeln!(o, "# TYPE oauthz_http_request_duration_seconds histogram");
        for (g, gname) in GROUPS.iter().enumerate() {
            let count = self.count[g].load(Ordering::Relaxed);
            if count == 0 {
                continue;
            }
            for (i, b) in BUCKETS_MS.iter().enumerate() {
                let _ = writeln!(
                    o,
                    "oauthz_http_request_duration_seconds_bucket{{group=\"{gname}\",le=\"{}\"}} {}",
                    *b as f64 / 1000.0,
                    self.hist[g][i].load(Ordering::Relaxed)
                );
            }
            let _ = writeln!(o, "oauthz_http_request_duration_seconds_bucket{{group=\"{gname}\",le=\"+Inf\"}} {count}");
            let _ = writeln!(o, "oauthz_http_request_duration_seconds_sum{{group=\"{gname}\"}} {}", self.sum_us[g].load(Ordering::Relaxed) as f64 / 1e6);
            let _ = writeln!(o, "oauthz_http_request_duration_seconds_count{{group=\"{gname}\"}} {count}");
        }
        let _ = writeln!(o, "# HELP oauthz_rate_limited_total Requests refused by the rate limiter.");
        let _ = writeln!(o, "# TYPE oauthz_rate_limited_total counter");
        let _ = writeln!(o, "oauthz_rate_limited_total {}", self.rate_limited.load(Ordering::Relaxed));
        let _ = writeln!(o, "# HELP oauthz_db_pool_connections Database pool connections.");
        let _ = writeln!(o, "# TYPE oauthz_db_pool_connections gauge");
        let _ = writeln!(o, "oauthz_db_pool_connections{{state=\"open\"}} {}", pool.size());
        let _ = writeln!(o, "oauthz_db_pool_connections{{state=\"idle\"}} {}", pool.num_idle());
        let _ = writeln!(o, "# HELP oauthz_uptime_seconds Seconds since the process started.");
        let _ = writeln!(o, "# TYPE oauthz_uptime_seconds gauge");
        let up = self.started.get_or_init(Instant::now).elapsed().as_secs();
        let _ = writeln!(o, "oauthz_uptime_seconds {up}");
        let sinks = self.audit_sinks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if !sinks.is_empty() {
            let _ = writeln!(o, "# HELP oauthz_audit_sink_events_total Audit events taken from a sink's queue, by outcome.");
            let _ = writeln!(o, "# TYPE oauthz_audit_sink_events_total counter");
            for (name, st) in &sinks {
                let _ = writeln!(o, "oauthz_audit_sink_events_total{{sink=\"{name}\",outcome=\"delivered\"}} {}", st.delivered);
                let _ = writeln!(o, "oauthz_audit_sink_events_total{{sink=\"{name}\",outcome=\"filtered\"}} {}", st.filtered);
            }
            let _ = writeln!(o, "# HELP oauthz_audit_sink_failures_total Failed deliveries of a batch to a sink.");
            let _ = writeln!(o, "# TYPE oauthz_audit_sink_failures_total counter");
            for (name, st) in &sinks {
                let _ = writeln!(o, "oauthz_audit_sink_failures_total{{sink=\"{name}\"}} {}", st.failures);
            }
            let _ = writeln!(o, "# HELP oauthz_audit_sink_backlog Audit events waiting for a sink (sampled).");
            let _ = writeln!(o, "# TYPE oauthz_audit_sink_backlog gauge");
            for (name, st) in &sinks {
                let _ = writeln!(o, "oauthz_audit_sink_backlog{{sink=\"{name}\"}} {}", st.backlog);
            }
        }
        let _ = writeln!(o, "# HELP oauthz_build_info Build information.");
        let _ = writeln!(o, "# TYPE oauthz_build_info gauge");
        let _ = writeln!(o, "oauthz_build_info{{version=\"{}\"}} 1", env!("CARGO_PKG_VERSION"));
        o
    }

    /// Updates the delivery counters of an audit sink.
    pub fn audit_sink(&self, name: &str, f: impl FnOnce(&mut crate::audit_stream::SinkStats)) {
        let mut m = self.audit_sinks.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f(m.entry(name.to_owned()).or_default());
    }

    pub fn start(&self) {
        self.started.get_or_init(Instant::now);
    }
}

pub async fn track(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let g = group(req.uri().path());
    let t0 = Instant::now();
    let res = next.run(req).await;
    s.metrics.observe(g, res.status().as_u16(), t0.elapsed());
    res
}

/// `GET /metrics` (when enabled). With `OAUTHZ_METRICS_TOKEN` set, a
/// matching bearer token is required.
pub async fn metrics(State(s): State<AppState>, headers: HeaderMap) -> Response {
    if !s.config.metrics {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(want) = &s.config.metrics_token {
        let got = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        let ok = got.is_some_and(|g| {
            use sha2::Digest;
            sha2::Sha256::digest(g.as_bytes()) == sha2::Sha256::digest(want.as_bytes())
        });
        if !ok {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], s.metrics.render(&s.db)).into_response()
}

// ---------------------------------------------------------------------------
// CORS
// ---------------------------------------------------------------------------

/// Endpoints browsers may call cross-origin with bearer tokens. Never with
/// cookies: credentials are not allowed, so the session cookie is unusable
/// cross-origin.
fn cors_path(path: &str) -> bool {
    path.starts_with("/api/v1/")
        || matches!(path, "/oauth/token" | "/oauth/userinfo" | "/oauth/revoke" | "/oauth/introspect" | "/oauth/jwks")
        || path == "/.well-known/openid-configuration"
}

/// The login flow API, which a tenant's custom login page on another origin
/// drives with the flow handle header (never cookies).
fn login_flow_path(path: &str) -> bool {
    path.starts_with("/login/flows/")
}

/// Public metadata is readable from any origin.
fn public_path(path: &str) -> bool {
    matches!(path, "/oauth/jwks" | "/.well-known/openid-configuration")
}

pub async fn cors(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let Some(origin) = req.headers().get(header::ORIGIN).cloned() else { return next.run(req).await };
    let login = login_flow_path(&path);
    if !cors_path(&path) && !login {
        return next.run(req).await;
    }
    let preflight = req.method() == Method::OPTIONS && req.headers().contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let (mut parts, body) = req.into_parts();
    let allowed = if public_path(&path) {
        Some(HeaderValue::from_static("*"))
    } else if login {
        // Only the origin of the tenant's custom login page.
        let page = match Tenancy::from_request_parts(&mut parts, &s).await {
            Ok(t) => crate::login::custom_login_page(&s, &t).await,
            Err(_) => None,
        };
        let page_origin = page.and_then(|p| url::Url::parse(&p).ok()).map(|u| u.origin().ascii_serialization());
        (page_origin.is_some() && origin.to_str().ok() == page_origin.as_deref()).then_some(origin)
    } else {
        let ok = match Tenancy::from_request_parts(&mut parts, &s).await {
            Ok(t) => match oauthz_store::tenants::settings(&s.db, t.tenant_id).await {
                Ok(settings) => origin.to_str().is_ok_and(|o| settings.cors_origins.iter().any(|a| a == o)),
                Err(_) => false,
            },
            Err(_) => false,
        };
        ok.then_some(origin)
    };
    if preflight {
        let Some(allow) = allowed else {
            return Response::builder().status(StatusCode::FORBIDDEN).header(header::VARY, "Origin").body(Body::empty()).unwrap_or_default();
        };
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, allow)
            .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, PUT, PATCH, DELETE")
            .header(header::ACCESS_CONTROL_ALLOW_HEADERS, if login { "content-type, x-oauthz-flow-handle" } else { "authorization, content-type, dpop" })
            .header(header::ACCESS_CONTROL_MAX_AGE, "600")
            .header(header::VARY, "Origin")
            .body(Body::empty())
            .unwrap_or_default();
    }
    let mut res = next.run(Request::from_parts(parts, body)).await;
    let h = res.headers_mut();
    h.append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(a) = allowed {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, a);
        h.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static("www-authenticate, retry-after"));
    }
    res
}

// ---------------------------------------------------------------------------
// Static UI
// ---------------------------------------------------------------------------

/// Serves the built UI under `/ui`: real files directly (long cache for
/// hashed assets), anything else falls back to `index.html` so client-side
/// routes work.
pub fn ui_service(dir: &std::path::Path, routes: &crate::paths::Routes) -> axum::Router<AppState> {
    use axum::handler::HandlerWithoutStateExt as _;
    use tower_http::services::ServeDir;
    use tower_http::set_header::SetResponseHeaderLayer;
    // The SPA shell, with the public paths it needs (see `paths`).
    let shell = std::fs::read_to_string(dir.join("index.html")).unwrap_or_default();
    // The build references `/ui/…` and `/login`; point them at the public
    // paths so a proxy that only forwards those still serves the page.
    let shell = shell
        .replace("\"/ui/", &format!("\"{}/", routes.get("ui").trim_end_matches('/')))
        .replace("href=\"/login\"", &format!("href=\"{}\"", routes.get("login")));
    let meta = format!(r#"<meta name="oauthz-routes" content="{}">"#, html_attr(&routes.for_ui().to_string()));
    let shell: std::sync::Arc<str> = match shell.find("</head>") {
        Some(i) => format!("{}{meta}{}", &shell[..i], &shell[i..]).into(),
        None => shell.into(),
    };
    let index = move || {
        let shell = shell.clone();
        async move { ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], shell.to_string()) }
    };
    let assets = axum::Router::new()
        .nest_service("/ui/assets", ServeDir::new(dir.join("assets")))
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=31536000, immutable")));
    let rest = axum::Router::new()
        // Unknown paths are client-side routes: serve the SPA shell.
        .nest_service("/ui", ServeDir::new(dir).append_index_html_on_directories(false).fallback(index.into_service()))
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-cache")));
    assets.merge(rest)
}

/// Escapes text for a double-quoted HTML attribute.
fn html_attr(v: &str) -> String {
    v.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets() {
        assert_eq!(bucket("/login/flows/x/password", &Method::POST).map(|b| b.0), Some("login"));
        assert_eq!(bucket("/oauth/token", &Method::POST).map(|b| b.0), Some("token"));
        assert_eq!(bucket("/oauth/par", &Method::POST).map(|b| b.0), Some("token"));
        assert_eq!(bucket("/oauth/bc-authorize", &Method::POST).map(|b| b.0), Some("token"));
        assert_eq!(bucket("/oauth/device/decide", &Method::POST).map(|b| b.0), Some("device"));
        assert_eq!(bucket("/api/v1/me", &Method::GET).map(|b| b.0), Some("api"));
        for limited in ["/setup", "/setup/idp", "/impersonations", "/users/u/impersonate", "/system/impersonators", "/scim/v2/Users", "/login/start"] {
            assert_eq!(bucket(limited, &Method::GET).map(|b| b.0), Some("api"), "{limited}");
        }
        for free in ["/", "/healthz", "/readyz", "/metrics", "/tls/ask", "/ui", "/ui/assets/a.js", "/.well-known/openid-configuration"] {
            assert_eq!(bucket(free, &Method::GET), None, "{free}");
        }
    }

    /// The local limiter counts per bucket and address, drops stale windows
    /// once it holds too many, and sweeps windows of past minutes. The minute
    /// is fixed so that a clock rollover mid-test cannot change the counts.
    #[tokio::test]
    async fn local_windows_are_pruned_and_swept() {
        let l = Limiter { windows: Mutex::default(), redis: None };
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        let now = 1_000;
        assert_eq!((l.hit_at("login", ip, now).await, l.hit_at("login", ip, now).await, l.hit_at("token", ip, now).await), (1, 2, 1));
        {
            let mut w = l.windows.lock().unwrap();
            for i in 0..100_001u32 {
                w.insert(("login", IpAddr::from(i.to_be_bytes())), (now - 1, 1));
            }
        }
        assert_eq!(l.hit_at("login", ip, now).await, 3, "the current window survives pruning");
        assert_eq!(l.windows.lock().unwrap().len(), 2, "windows of past minutes are dropped");
        l.windows.lock().unwrap().insert(("api", ip), (now - 1, 9));
        assert_eq!(l.hit_at("api", ip, now).await, 1, "a window from a past minute starts over");
        l.windows.lock().unwrap().insert(("api", ip), (now - 1, 9));
        l.sweep_at(now);
        assert_eq!(l.windows.lock().unwrap().len(), 2);
        // On the real clock every window above is long past.
        assert_eq!(l.hit("api", ip).await, 1);
        l.windows.lock().unwrap().insert(("token", ip), (now, 5));
        l.sweep();
        // The `api` window may be swept too if the minute just turned: assert
        // only what holds either way.
        let w = l.windows.lock().unwrap();
        assert!(!w.contains_key(&("token", ip)), "a window of a past minute is swept");
        assert!(w.len() <= 1, "only a window of the current minute can be kept");
    }

    /// Answers every RESP command with an error: the connection opens (the
    /// client ignores errors to its CLIENT SETINFO greeting) but no count
    /// can be kept.
    async fn failing_redis() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut c, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                    // Until the client hangs up (a read of 0 bytes or an error).
                    while let Ok(n @ 1..) = c.read(&mut chunk).await {
                        buf.extend_from_slice(&chunk[..n]);
                        let mut replies = Vec::new();
                        while let Some(used) = resp_frame(&buf) {
                            buf.drain(..used);
                            replies.extend_from_slice(b"-ERR fake\r\n");
                        }
                        let _ = c.write_all(&replies).await;
                    }
                });
            }
        });
        url
    }

    /// The length of the first complete `*N` array of bulk strings in `b`.
    fn resp_frame(b: &[u8]) -> Option<usize> {
        let line = |at: usize| b.get(at..)?.windows(2).position(|w| w == b"\r\n").map(|p| (std::str::from_utf8(&b[at + 1..at + p]).ok(), at + p + 2));
        let (n, mut at) = line(0)?;
        for _ in 0..n?.parse::<usize>().ok()? {
            let (len, next) = line(at)?;
            at = next + len?.parse::<usize>().ok()? + 2;
        }
        (at <= b.len()).then_some(at)
    }

    /// Redis is an optimisation: when it fails, hits are counted locally.
    #[tokio::test]
    async fn redis_failures_fall_back_to_local_counts() {
        let l = Limiter::new(Some(&failing_redis().await)).await.unwrap();
        assert!(l.has_redis());
        let ip: IpAddr = "203.0.113.2".parse().unwrap();
        assert_eq!((l.hit_at("login", ip, 7).await, l.hit_at("login", ip, 7).await), (1, 2));
        assert_eq!(l.windows.lock().unwrap().len(), 1);
    }

    /// With a working Redis, the shared count is the one used.
    #[tokio::test]
    async fn redis_keeps_the_shared_count() {
        let Ok(url) = std::env::var("OAUTHZ_TEST_REDIS_URL") else { return };
        let l = Limiter::new(Some(&url)).await.unwrap();
        let ip: IpAddr = "203.0.113.3".parse().unwrap();
        let minute = rand::random::<u32>() as u64;
        assert_eq!((l.hit_at("login", ip, minute).await, l.hit_at("login", ip, minute).await), (1, 2));
        assert!(l.windows.lock().unwrap().is_empty(), "nothing counted locally");
    }

    #[test]
    fn metrics_render() {
        let m = Metrics::default();
        m.observe(0, 200, Duration::from_millis(7));
        m.observe(0, 503, Duration::from_millis(700));
        let mut o = String::new();
        // Render without a pool: only check the counters part.
        for (c, cname) in CLASSES.iter().enumerate() {
            let v = m.requests[0][c].load(Ordering::Relaxed);
            if v > 0 {
                o.push_str(cname);
            }
        }
        assert_eq!(o, "2xx5xx");
        assert_eq!(m.hist[0][1].load(Ordering::Relaxed), 1, "7ms falls in le=0.01");
        assert_eq!(m.hist[0][9].load(Ordering::Relaxed), 2);
    }
}
