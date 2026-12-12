//! The `oauthz` binary's commands besides `serve`: `version`,
//! `bootstrap-token`, `healthcheck`, `rekey` and an unknown command.

#![cfg(unix)]

use std::process::{Command, Output};

use sqlx::Connection;

/// Runs the binary with only `env` (and the coverage profile path).
fn oauthz(args: &[&str], env: &[(&str, String)]) -> Output {
    oauthz_in(&std::env::current_dir().unwrap(), args, env)
}

/// Runs the binary with `dir` as its working directory.
fn oauthz_in(dir: &std::path::Path, args: &[&str], env: &[(&str, String)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oauthz"));
    cmd.current_dir(dir);
    cmd.env_clear().env("PATH", std::env::var("PATH").unwrap_or_default());
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.args(args).output().unwrap()
}

fn out(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// A listener answering every connection with `status_line`.
fn answering(status_line: &'static str) -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = write!(s, "{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    port
}

#[test]
fn version_and_unknown_commands() {
    for flag in ["version", "--version", "-V"] {
        let o = oauthz(&[flag], &[]);
        assert!(o.status.success());
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), format!("oauthz {}", env!("CARGO_PKG_VERSION")));
    }
    let o = oauthz(&["frobnicate"], &[]);
    assert!(!o.status.success());
    assert!(out(&o).contains("unknown command \"frobnicate\""), "{}", out(&o));
    assert_eq!(o.status.code(), Some(2), "a wrong command line");
}

/// `OAUTHZ_CONFIG_FILE` is read at start: its settings count, and one it
/// does not know stops the server before anything else happens.
#[test]
fn the_configuration_file_is_read_at_start() {
    let dir = std::env::temp_dir().join(format!("oauthz-cli-{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("oauthz.yaml");
    std::fs::write(&file, "OAUTHZ_REGION: eu1\nOAUTHZ_LISTN: 0.0.0.0:1\n").unwrap();
    let o = oauthz(&["serve"], &[("OAUTHZ_CONFIG_FILE", file.display().to_string())]);
    assert!(!o.status.success());
    assert!(out(&o).contains("OAUTHZ_LISTN is not a setting"), "{}", out(&o));
    // A known file whose settings are incomplete: the error names what is missing.
    std::fs::write(&file, "OAUTHZ_REGION: eu1\nOAUTHZ_MTLS: disabled\n").unwrap();
    let o = oauthz(&["serve"], &[("OAUTHZ_CONFIG_FILE", file.display().to_string())]);
    assert!(!o.status.success());
    assert!(out(&o).contains("DATABASE_URL is required"), "{}", out(&o));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bootstrap_token_is_printed_once_written() {
    let dir = std::env::temp_dir().join(format!("oauthz-cli-{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bootstrap.pat");
    let env = [("OAUTHZ_BOOTSTRAP_PAT_FILE", file.display().to_string())];
    let o = oauthz(&["bootstrap-token"], &env);
    assert!(!o.status.success());
    assert!(out(&o).contains("no bootstrap token at"), "{}", out(&o));
    std::fs::write(&file, "oat_example\n").unwrap();
    let o = oauthz(&["bootstrap-token"], &env);
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "oat_example\n");
    // Without the variable: the default path in the working directory (an
    // empty one, so no real token is ever read and printed here).
    let empty = dir.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let o = oauthz_in(&empty, &["bootstrap-token"], &[]);
    assert!(!o.status.success());
    assert!(out(&o).contains("./bootstrap-admin.pat"), "{}", out(&o));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn healthcheck_asks_the_local_listener() {
    let ready = answering("HTTP/1.1 200 OK");
    let o = oauthz(&["healthcheck"], &[("OAUTHZ_LISTEN", format!("127.0.0.1:{ready}"))]);
    assert!(o.status.success(), "{}", out(&o));
    // An unspecified address means this host.
    let o = oauthz(&["healthcheck"], &[("OAUTHZ_LISTEN", format!("0.0.0.0:{ready}"))]);
    assert!(o.status.success(), "{}", out(&o));
    let starting = answering("HTTP/1.1 503 Service Unavailable");
    let o = oauthz(&["healthcheck"], &[("OAUTHZ_LISTEN", format!("127.0.0.1:{starting}"))]);
    assert!(!o.status.success());
    assert!(out(&o).contains("not ready: HTTP/1.1 503"), "{}", out(&o));
    // Nothing listening (an IPv6 wildcard goes to ::1).
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    assert!(!oauthz(&["healthcheck"], &[("OAUTHZ_LISTEN", format!("[::]:{free}"))]).status.success());
    // Without OAUTHZ_LISTEN it asks the default port, 8080.
    if std::net::TcpListener::bind("127.0.0.1:8080").is_ok() {
        let o = oauthz(&["healthcheck"], &[]);
        assert!(!o.status.success(), "{}", out(&o));
    }
}

#[tokio::test]
async fn rekey_reports_what_it_resealed() {
    let Ok(admin_url) = std::env::var("OAUTHZ_TEST_DATABASE_URL") else {
        eprintln!("OAUTHZ_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let name = format!("oauthz_cli_{}", rand::random::<u32>());
    let mut admin = sqlx::PgConnection::connect(&admin_url).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut admin).await.unwrap();
    let mut db_url: url::Url = admin_url.parse().unwrap();
    db_url.set_path(&name);
    let env = [
        ("OAUTHZ_REGION", "test1".to_owned()),
        ("DATABASE_URL", db_url.to_string()),
        ("OAUTHZ_MASTER_KEY", oauthz_domain::crypto::Sealer::generate_key()),
        ("OAUTHZ_PUBLIC_URL", "http://localhost:8080".to_owned()),
        ("OAUTHZ_MTLS", "disabled".to_owned()),
    ];
    let o = oauthz(&["rekey"], &env);
    assert!(o.status.success(), "{}", out(&o));
    let report: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", out(&o)));
    assert!(report.is_object(), "{report}");
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))).execute(&mut admin).await;
}

/// `serve` with built-in TLS (a fixed certificate) and JSON logs: HTTPS on
/// its own port, the plain port redirecting to it, a clean exit on SIGTERM.
#[tokio::test]
async fn serve_with_builtin_tls() {
    serve_tls(true).await;
}

/// With `OAUTHZ_HTTP_REDIRECT=false` (allowed without mutual TLS) the plain
/// port serves the application too, for a proxy that terminates TLS itself.
#[tokio::test]
async fn serve_with_builtin_tls_and_no_redirect() {
    serve_tls(false).await;
}

async fn serve_tls(redirect: bool) {
    use std::io::{Read, Write};
    let Ok(admin_url) = std::env::var("OAUTHZ_TEST_DATABASE_URL") else {
        eprintln!("OAUTHZ_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let name = format!("oauthz_cli_{}", rand::random::<u32>());
    let mut admin = sqlx::PgConnection::connect(&admin_url).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut admin).await.unwrap();
    let mut db_url: url::Url = admin_url.parse().unwrap();
    db_url.set_path(&name);
    let dir = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(&dir).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap().self_signed(&key).unwrap();
    std::fs::write(dir.join("tls.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("tls-key.pem"), key.serialize_pem()).unwrap();
    // Both held while their ports are read, so they cannot be the same.
    let (l1, l2) = (std::net::TcpListener::bind("127.0.0.1:0").unwrap(), std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let (http, https) = (l1.local_addr().unwrap().port(), l2.local_addr().unwrap().port());
    drop((l1, l2));
    let log_path = dir.join("server.log");
    let log = std::fs::File::create(&log_path).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oauthz"));
    cmd.env_clear().env("PATH", std::env::var("PATH").unwrap_or_default());
    if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
        cmd.env("LLVM_PROFILE_FILE", profile);
    }
    // Without RUST_LOG the server logs at its default level, which still shows info.
    if redirect {
        cmd.env("RUST_LOG", "info");
    }
    let mut child = cmd
        .env("OAUTHZ_REGION", "test1")
        .env("DATABASE_URL", db_url.as_str())
        .env("OAUTHZ_MASTER_KEY", oauthz_domain::crypto::Sealer::generate_key())
        .env("OAUTHZ_BOOTSTRAP_ADMIN_EMAIL", "admin@example.com")
        .env("OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD", "test-admin-password")
        .env("OAUTHZ_LISTEN", format!("127.0.0.1:{http}"))
        .env("OAUTHZ_TLS_LISTEN", format!("127.0.0.1:{https}"))
        .env("OAUTHZ_TLS_CERT_FILE", dir.join("tls.pem"))
        .env("OAUTHZ_TLS_KEY_FILE", dir.join("tls-key.pem"))
        .env("OAUTHZ_MTLS", "disabled")
        .env("OAUTHZ_HTTP_REDIRECT", redirect.to_string())
        // Instances that only serve (workers run elsewhere) start the same way.
        .env("OAUTHZ_RUN_WORKERS", redirect.to_string())
        .env("OAUTHZ_PUBLIC_URL", format!("https://localhost:{https}"))
        .env("OAUTHZ_BOOTSTRAP_PAT_FILE", dir.join("bootstrap.pat"))
        .env("OAUTHZ_UI_DIR", dir.join("no-ui"))
        .env("OAUTHZ_LOG_FORMAT", "json")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    // Stops the server if an assertion below fails before SIGTERM does.
    struct Reap<'a>(&'a mut std::process::Child);
    impl Drop for Reap<'_> {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    let child = Reap(&mut child);
    let get = |path: &str| -> Option<String> {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", http)).ok()?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;
        write!(s, "GET {path} HTTP/1.1\r\nHost: localhost:{http}\r\nConnection: close\r\n\r\n").ok()?;
        let mut buf = String::new();
        let _ = s.read_to_string(&mut buf);
        Some(buf)
    };
    let started = std::time::Instant::now();
    while !get("/readyz").is_some_and(|r| r.starts_with("HTTP/1.1 200")) {
        assert!(child.0.try_wait().unwrap().is_none(), "server exited early: {}", std::fs::read_to_string(&log_path).unwrap_or_default());
        assert!(started.elapsed() < std::time::Duration::from_secs(60), "server did not become ready");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let r = get("/.well-known/openid-configuration").unwrap();
    if redirect {
        assert!(r.starts_with("HTTP/1.1 308"), "{r}");
        assert!(r.contains(&format!("location: https://localhost:{https}/.well-known/openid-configuration")), "{r}");
    } else {
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains(&format!("\"issuer\":\"https://localhost:{https}\"")), "the public URL stays https: {r}");
    }
    assert!(Command::new("kill").args(["-TERM", &child.0.id().to_string()]).status().unwrap().success());
    let exit = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if let Some(s) = child.0.try_wait().unwrap() {
                break s;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("exited after SIGTERM");
    let logs = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(exit.success(), "{logs}");
    assert!(logs.lines().any(|l| l.contains("\"oauthz listening for HTTPS\"")), "JSON log lines: {logs}");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))).execute(&mut admin).await;
}
