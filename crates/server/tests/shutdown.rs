//! REQ-OPS-004: the real binary, stopped with SIGTERM, stops accepting
//! connections, finishes the request in flight, stops its workers, closes
//! the pool and exits successfully.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::{Duration, Instant};

use sqlx::Connection;

fn get_ready(port: u16) -> bool {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    if s.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").is_err() {
        return false;
    }
    let mut buf = String::new();
    let _ = s.read_to_string(&mut buf);
    buf.starts_with("HTTP/1.1 200")
}

/// A running server binary on a fresh database.
struct Server {
    child: std::process::Child,
    port: u16,
    log_path: std::path::PathBuf,
    dir: std::path::PathBuf,
    name: String,
    admin: sqlx::PgConnection,
}

impl Server {
    /// Starts the binary with `extra` environment variables; None without a test database.
    async fn start(extra: &[(&str, &str)]) -> Option<Self> {
        let Ok(admin_url) = std::env::var("OAUTHZ_TEST_DATABASE_URL") else {
            eprintln!("OAUTHZ_TEST_DATABASE_URL not set; skipping");
            return None;
        };
        let name = format!("oauthz_shutdown_{}", rand::random::<u32>());
        let mut admin = sqlx::PgConnection::connect(&admin_url).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut admin).await.unwrap();
        let mut db_url: url::Url = admin_url.parse().unwrap();
        db_url.set_path(&name);
        let dir = std::env::temp_dir().join(&name);
        std::fs::create_dir_all(&dir).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let log_path = dir.join("server.log");
        let log = std::fs::File::create(&log_path).unwrap();

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_oauthz"));
        cmd.env_clear();
        // Under `cargo llvm-cov` the binary is instrumented: keep its profile
        // with the others, so the run counts towards coverage.
        if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", profile);
        }
        let mut child = cmd
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("OAUTHZ_REGION", "test1")
            .env("DATABASE_URL", db_url.as_str())
            .env("OAUTHZ_MASTER_KEY", oauthz_domain::crypto::Sealer::generate_key())
            .env("OAUTHZ_BOOTSTRAP_ADMIN_EMAIL", "admin@example.com")
            .env("OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD", "test-admin-password")
            .env("OAUTHZ_LISTEN", format!("127.0.0.1:{port}"))
            .env("OAUTHZ_PUBLIC_URL", "http://localhost:8080")
            .env("OAUTHZ_MTLS", "disabled")
            .env("OAUTHZ_BOOTSTRAP_PAT_FILE", dir.join("bootstrap.pat"))
            .env("OAUTHZ_UI_DIR", dir.join("no-ui"))
            .env("RUST_LOG", "info")
            .envs(extra.iter().copied())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();

        let started = Instant::now();
        while !get_ready(port) {
            assert!(child.try_wait().unwrap().is_none(), "server exited early: {}", std::fs::read_to_string(&log_path).unwrap_or_default());
            assert!(started.elapsed() < Duration::from_secs(60), "server did not become ready");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Some(Server { child, port, log_path, dir, name, admin })
    }

    /// Waits for the process to exit; its status and logs.
    async fn exit(&mut self) -> (std::process::ExitStatus, String) {
        let t = Instant::now();
        let exit = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            if t.elapsed() > Duration::from_secs(30) {
                let _ = self.child.kill();
                panic!("did not exit after the signal");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        (exit, std::fs::read_to_string(&self.log_path).unwrap_or_default())
    }

    fn signal(&self, sig: &str) {
        assert!(Command::new("kill").args([sig, &self.child.id().to_string()]).status().unwrap().success());
    }

    async fn cleanup(mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name))).execute(&mut self.admin).await;
    }
}

#[tokio::test]
async fn sigterm_drains_in_flight_requests_and_exits() {
    let Some(mut server) = Server::start(&[]).await else { return };
    let port = server.port;
    // A request in flight: headers and half of the body.
    let body = "grant_type=client_credentials&client_id=nobody&client_secret=nothing";
    let (first, rest) = body.split_at(20);
    let mut inflight = TcpStream::connect(("127.0.0.1", port)).unwrap();
    inflight.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        inflight,
        "POST /oauth/token HTTP/1.1\r\nHost: localhost:8080\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{first}",
        body.len()
    )
    .unwrap();
    inflight.flush().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    server.signal("-TERM");

    // New connections are refused once the listener has closed.
    let t = Instant::now();
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_err() {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "still accepting connections after SIGTERM");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(server.child.try_wait().unwrap().is_none(), "exited with a request in flight");

    // The in-flight request completes and gets its answer.
    inflight.write_all(rest.as_bytes()).unwrap();
    let mut reply = String::new();
    inflight.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 4"), "{reply}");
    assert!(reply.contains("\"error\""), "answered by the token endpoint: {reply}");

    let (exit, logs) = server.exit().await;
    assert!(exit.success(), "exit status {exit}: {logs}");
    for line in ["shutdown signal received", "draining database connections", "stopped"] {
        assert!(logs.contains(line), "missing log line {line:?}: {logs}");
    }
    assert!(!logs.contains("did not stop in time") && !logs.contains("did not close in time"), "{logs}");
    server.cleanup().await;
}

/// Ctrl-C (SIGINT) stops the server the same way, and traces exported over
/// OTLP are flushed on the way out, a collector that is down only logged.
#[tokio::test]
async fn sigint_stops_and_flushes_traces() {
    let Some(mut server) = Server::start(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")]).await else { return };
    assert!(get_ready(server.port));
    server.signal("-INT");
    let (exit, logs) = server.exit().await;
    assert!(exit.success(), "exit status {exit}: {logs}");
    for line in ["exporting traces over OTLP", "shutdown signal received", "stopped"] {
        assert!(logs.contains(line), "missing log line {line:?}: {logs}");
    }
    server.cleanup().await;
}

/// Every drain step is bounded: a worker that does not stop, a connection
/// that is never returned and a trace provider that cannot flush each give up
/// after the limit instead of holding the exit.
#[tokio::test]
async fn drain_gives_up_on_what_is_stuck() {
    use oauthz_server::shutdown::{Drained, drain};
    let Ok(admin_url) = std::env::var("OAUTHZ_TEST_DATABASE_URL") else {
        eprintln!("OAUTHZ_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let limit = Duration::from_millis(200);

    // Everything stops in time.
    let pool = sqlx::PgPool::connect(&admin_url).await.unwrap();
    let done = tokio::spawn(async {});
    let otel = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
    assert_eq!(drain(vec![done], &pool, Some(otel), limit).await, Drained { workers: true, pool: true, traces: true });
    assert!(pool.is_closed());

    // Nothing does.
    let pool = sqlx::PgPool::connect(&admin_url).await.unwrap();
    let held = pool.acquire().await.unwrap();
    let stuck = tokio::spawn(std::future::pending::<()>());
    let flushed = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
    flushed.shutdown().unwrap();
    let started = Instant::now();
    assert_eq!(drain(vec![stuck], &pool, Some(flushed), limit).await, Drained { workers: false, pool: false, traces: false });
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    drop(held);

    // Without tracing there is nothing to flush.
    let pool = sqlx::PgPool::connect(&admin_url).await.unwrap();
    assert!(drain(vec![], &pool, None, limit).await.traces);
}
