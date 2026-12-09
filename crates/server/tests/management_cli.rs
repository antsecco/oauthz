//! The management CLI (`oauthz <group> <command>`, `cli.rs`) against a
//! running server: help, the command line's refusals, requests and their
//! output, pagination, `oauthz api`, and where tokens may be sent.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::collections::HashMap;

use serde_json::{Value, json};

/// Serves `app` on a local port and returns the port.
async fn serve(app: axum::Router) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap() });
    port
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("{e}: {}{}", self.out, self.err))
    }
}

/// Runs the CLI in this process with only `env` set.
async fn cli(env: &HashMap<&str, String>, args: &[&str]) -> Run {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = oauthz_server::cli::run(&args, &|k| env.get(k).cloned(), &mut out, &mut err).await;
    Run { code, out: String::from_utf8(out).unwrap(), err: String::from_utf8(err).unwrap() }
}

/// The environment for the tenant at `port`, as the super admin.
fn env(port: u16, token: &str) -> HashMap<&'static str, String> {
    HashMap::from([("OAUTHZ_URL", format!("http://{BASE}:{port}")), ("OAUTHZ_TOKEN", token.to_owned())])
}

/// Every run names the tenant's host and connects to this machine.
const RESOLVE: [&str; 2] = ["--resolve", "auth.example.com:127.0.0.1"];

/// Runs the CLI against the tenant's host, served on this machine.
async fn at(env: &HashMap<&str, String>, args: &[&str]) -> Run {
    cli(env, &[&RESOLVE[..], args].concat()).await
}

#[tokio::test]
async fn help_and_usage_need_no_server() {
    let none = HashMap::new();
    for args in [&[][..], &["help"], &["--help"], &["-h"]] {
        let r = cli(&none, args).await;
        assert_eq!(r.code, 0, "{args:?}: {}", r.err);
        assert!(r.out.contains("Groups: actions, analytics, apps, audit, authz, discovery"), "{}", r.out);
        assert!(r.out.contains("rekey "), "the server's commands are listed too");
        assert!(r.out.contains("--cert-file PATH"), "{}", r.out);
    }
    let r = cli(&none, &["users"]).await;
    assert_eq!(r.code, 0);
    assert!(r.out.contains("Usage: oauthz users <command>") && r.out.contains("  set-state                 "), "{}", r.out);
    assert_eq!(cli(&none, &["users", "help"]).await.out, r.out);

    let r = cli(&none, &["users", "get", "--help"]).await;
    assert_eq!(r.code, 0);
    assert_eq!(r.out, "Usage: oauthz users get <id> [options]\n\nGet user (GET /api/v1/users/{id})\n");
    let r = cli(&none, &["orgs", "list", "-h"]).await;
    assert!(r.out.contains("Usage: oauthz orgs list [options]") && r.out.contains("Query options:\n  --after string\n"), "{}", r.out);
    assert!(r.out.contains("--paginate"), "{}", r.out);
    let r = cli(&none, &["users", "update", "--help"]).await;
    assert!(r.out.contains("  --email_verified boolean\n") && r.out.contains("  --metadata JSON\n") && r.out.contains("--data JSON|@file|@-"), "{}", r.out);
    assert!(!r.out.contains("--paginate"));

    assert_eq!(cli(&none, &["api", "-h"]).await.out, cli(&none, &["api", "--help"]).await.out);
    let r = cli(&none, &["api", "--help"]).await;
    assert!(r.code == 0 && r.out.starts_with("Usage: oauthz api <METHOD> <PATH>"), "{}", r.out);
    assert_eq!(cli(&none, &["api", "GET", "/api/v1/users", "-h"]).await.out, r.out);

    // A wrong command line: exit code 2 and a message on standard error.
    for (args, msg) in [
        (&["frob"][..], "oauthz: unknown command \"frob\" (run `oauthz help`)\n"),
        (&["users", "frob"], "oauthz: unknown command users \"frob\" (run `oauthz users`)\n"),
        (&["users", "get"], "oauthz: users get: expects 1 argument(s) (<id>), got 0\n"),
        (&["users", "update", "u", "--data", "[]"], "oauthz: --data must be a JSON object\n"),
        (&["api"], "oauthz: api: expects a method and a path, e.g. `oauthz api GET /api/v1/users`\n"),
        (&["api", "GET", "/x", "--data", "{}"], "oauthz: api: GET takes no body: give fields as options\n"),
        (&["api", "GET", "/x", "--q"], "oauthz: api: --q needs a value\n"),
        (&["api", "POST", "/x", "--data", "[1]"], "oauthz: --data must be a JSON object\n"),
        (&["users", "list"], "oauthz: set OAUTHZ_URL (or --url) to the tenant's URL, e.g. https://acme.auth.example.com\n"),
        (&["api", "GET", "/x"], "oauthz: set OAUTHZ_URL (or --url) to the tenant's URL, e.g. https://acme.auth.example.com\n"),
        (&["--url"], "oauthz: --url needs a value\n"),
    ] {
        let r = cli(&none, args).await;
        assert_eq!((r.code, r.err.as_str(), r.out.as_str()), (2, msg, ""), "{args:?}");
    }
    let bad = |k: &'static str, v: &str| HashMap::from([("OAUTHZ_URL", "https://a.example".to_owned()), (k, v.to_owned())]);
    let r = cli(&bad("OAUTHZ_TOKEN_FILE", "/nonexistent/token"), &["users", "list"]).await;
    assert!(r.code == 2 && r.err.starts_with("oauthz: cannot read the token file /nonexistent/token: "), "{}", r.err);
    let r = cli(&bad("OAUTHZ_CA_FILE", "/nonexistent/ca.pem"), &["users", "list"]).await;
    assert!(r.code == 2 && r.err.contains("/nonexistent/ca.pem"), "{}", r.err);
    let r = cli(&bad("OAUTHZ_PQC_MODE", "lax"), &["users", "list"]).await;
    assert!(r.code == 2 && r.err.contains("OAUTHZ_PQC_MODE must be strict or loose"), "{}", r.err);
}

#[tokio::test]
async fn commands_call_the_management_api() {
    let ctx = skip_without_db!();
    let port = serve(ctx.app.clone()).await;
    let env = env(port, &ctx.super_token);

    let r = at(&env, &["discovery", "context"]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.ends_with("}\n") && r.out.contains("\n  \""), "pretty-printed: {}", r.out);

    // Fields as options, typed by the request schema; `--data` under them.
    let r =
        at(&env, &["users", "create", "--data", r#"{"email":"ann@example.com","username":"x"}"#, "--username", "ann", "--password", "correct horse battery 9"])
            .await;
    assert_eq!(r.code, 0, "{}", r.err);
    let user = r.json();
    assert_eq!((user["email"].as_str(), user["username"].as_str()), (Some("ann@example.com"), Some("ann")));
    let id = user["id"].as_str().unwrap().to_owned();
    let id = id.as_str();
    let r = at(&env, &["users", "update", id, "--display-name", "Ann A.", "--email-verified", "true", "--metadata", r#"{"team":"blue"}"#]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!((r.json()["display_name"].clone(), r.json()["metadata"].clone()), (json!("Ann A."), json!({"team": "blue"})));
    assert_eq!(at(&env, &["users", "get", id]).await.json()["email_verified"], json!(true));
    let r = at(&env, &["users", "update", "x", "--email-verified", "maybe"]).await;
    assert_eq!((r.code, r.err.as_str()), (2, "oauthz: users update: --email-verified expects true or false, not \"maybe\"\n"));

    // The server's refusals: exit code 1, the problem on standard error.
    let r = at(&env, &["users", "get", "usr_nope"]).await;
    assert_eq!(r.code, 1);
    // Not a problem document (axum's own refusal): the status and the body.
    assert_eq!(r.err, "oauthz: 400 Invalid URL: zid must have the form zid:<region>:<type>:<id>\n");
    let mut anonymous = env.clone();
    anonymous.remove("OAUTHZ_TOKEN");
    let r = cli(&anonymous, &[&RESOLVE[..], &["users", "list"]].concat()).await;
    assert!(r.code == 1 && r.err.starts_with("oauthz: 401 Unauthorized: ") && r.err.contains("set OAUTHZ_TOKEN or OAUTHZ_TOKEN_FILE"), "{}", r.err);

    // The token from a file: OAUTHZ_TOKEN_FILE, or --token-file over it.
    let file = std::env::temp_dir().join(format!("oauthz-cli-token-{}", rand::random::<u32>()));
    std::fs::write(&file, format!("{}\n", ctx.super_token)).unwrap();
    let mut from_file = anonymous.clone();
    from_file.insert("OAUTHZ_TOKEN_FILE", file.display().to_string());
    assert_eq!(cli(&from_file, &[&RESOLVE[..], &["users", "get", id]].concat()).await.code, 0);
    let path = file.display().to_string();
    assert_eq!(cli(&anonymous, &["--token-file", &path, RESOLVE[0], RESOLVE[1], "users", "get", id]).await.code, 0);
    let _ = std::fs::remove_file(&file);

    // Pages: by cursor (orgs) and by offset (users), as one list.
    for name in ["org-a", "org-b", "org-c"] {
        let r = at(&env, &["orgs", "create", "--name", name, "--slug", name]).await;
        assert_eq!(r.code, 0, "{}", r.err);
    }
    let every = at(&env, &["orgs", "list", "--limit", "500"]).await.json();
    let first = at(&env, &["orgs", "list", "--limit", "1"]).await.json();
    assert!(first["next"].is_string() && first["orgs"].as_array().unwrap().len() == 1, "{first}");
    let paged = at(&env, &["orgs", "list", "--limit", "1", "--paginate"]).await.json();
    assert_eq!(paged["orgs"], every["orgs"]);
    assert_eq!(paged["next"], Value::Null);
    for name in ["bob", "cy"] {
        assert_eq!(at(&env, &["users", "create", "--username", name]).await.code, 0);
    }
    let total = at(&env, &["users", "list"]).await.json()["total"].as_u64().unwrap();
    assert!(total >= 3);
    let users = at(&env, &["users", "list", "--limit", "1", "--paginate"]).await.json();
    assert_eq!(users["users"].as_array().unwrap().len() as u64, total, "{users}");
    let rest = at(&env, &["users", "list", "--limit", "1", "--offset", "1", "--paginate"]).await.json();
    assert_eq!(rest["users"].as_array().unwrap().len() as u64, total - 1, "{rest}");
    // The audit log pages by sequence number (`before_seq`, `next_before_seq`).
    let events = at(&env, &["audit", "list", "--limit", "500"]).await.json();
    let n = events["events"].as_array().unwrap().len();
    assert!(n > 3, "{events}");
    let paged = at(&env, &["audit", "list", "--limit", "2", "--paginate"]).await.json();
    assert_eq!(paged["events"], events["events"]);
    assert_eq!(paged["next_before_seq"], Value::Null);
    let r = at(&env, &["users", "list", "--limit", "nope"]).await;
    assert_eq!((r.code, r.err.as_str()), (2, "oauthz: users list: --limit expects a whole number, not \"nope\"\n"));

    // Not JSON: printed as it came. Nothing on 204.
    let r = at(&env, &["audit", "export"]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.lines().count() > 3 && r.out.lines().all(|l| serde_json::from_str::<Value>(l).is_ok()), "{}", r.out);
    let r = at(&env, &["users", "delete", id]).await;
    assert_eq!((r.code, r.out.as_str()), (0, ""), "{}", r.err);
    let r = at(&env, &["users", "get", id]).await;
    assert!(r.code == 1 && r.err.starts_with("oauthz: 404 Not Found: ") && r.err.ends_with("(not_found)\n"), "{}", r.err);

    // `oauthz api`: fields in the query of a GET, in the body of a POST.
    let r = at(&env, &["api", "post", "api/v1/orgs", "--name", "Org D", "--slug", "org-d"]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.json()["name"], "Org D");
    let r = at(&env, &["api", "GET", "/api/v1/orgs?limit=1"]).await;
    assert_eq!(r.json()["orgs"].as_array().map(Vec::len), Some(1), "{}", r.err);
    let r = at(&env, &["api", "GET", "/api/v1/users", "--q", "nobody-matches-this", "--limit", "5"]).await;
    assert_eq!(r.json()["users"], json!([]), "{}", r.out);
    let r = at(&env, &["api", "GET", "//evil.example/api/v1/users"]).await;
    assert_eq!(r.code, 1, "a leading // stays on the tenant: {}", r.out);
    let r = at(&env, &["api", "GET", "/api/v1/nope"]).await;
    assert!(r.code == 1 && r.err.starts_with("oauthz: 404"), "{}", r.err);
    let r = at(&env, &["api", "G@T", "/api/v1/users"]).await;
    assert_eq!((r.code, r.err.as_str()), (2, "oauthz: \"G@T\" is not an HTTP method\n"));
}

/// Pages that fail or are not JSON stop `--paginate` with exit code 1.
#[tokio::test]
async fn broken_pages_stop_pagination() {
    use axum::extract::Query;
    use axum::routing::get;
    let app = axum::Router::new()
        .route(
            "/api/v1/orgs",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                match q.get("after").map(String::as_str) {
                    None => (axum::http::StatusCode::OK, axum::Json(json!({"orgs": [1], "next": "a"}))),
                    Some("a") => (axum::http::StatusCode::OK, axum::Json(json!({"orgs": [2], "next": "b"}))),
                    _ => (axum::http::StatusCode::BAD_GATEWAY, axum::Json(json!({"title": "Bad Gateway", "detail": "upstream"}))),
                }
            }),
        )
        .route(
            "/api/v1/projects",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                match q.get("after") {
                    None => r#"{"projects": [1], "next": "a"}"#,
                    Some(_) => "not json",
                }
            }),
        )
        .route("/api/v1/teams", get(|| async { "not json" }))
        // Points back to the cursor the command started from, then ends.
        .route(
            "/api/v1/orgs/{id}/members",
            get({
                let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                move || {
                    let first = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                    async move { axum::Json(if first { json!({"members": [1], "next": "a"}) } else { json!({"members": [2]}) }) }
                }
            }),
        )
        .route("/api/v1/service-accounts", get(|| async { axum::Json(json!([1, 2])) }))
        // A cursor that never advances, and a later page without the list.
        .route("/api/v1/system/tenants", get(|| async { axum::Json(json!({"tenants": [1], "next": "a"})) }))
        .route(
            "/api/v1/apps",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                axum::Json(if q.contains_key("after") { json!({}) } else { json!({"apps": [1], "next": "a"}) })
            }),
        );
    let port = serve(app).await;
    let env = HashMap::from([("OAUTHZ_URL", format!("http://127.0.0.1:{port}"))]);
    let r = cli(&env, &["orgs", "list", "--paginate"]).await;
    assert_eq!((r.code, r.err.as_str(), r.out.as_str()), (1, "oauthz: 502 Bad Gateway: upstream\n", ""));
    let r = cli(&env, &["projects", "list", "--paginate"]).await;
    assert!(r.code == 1 && r.err.starts_with("oauthz: the response is not JSON: "), "{}", r.err);
    let r = cli(&env, &["teams", "list", "--paginate"]).await;
    assert!(r.code == 1 && r.err.starts_with("oauthz: the response is not JSON: "), "{}", r.err);
    let r = cli(&env, &["service-accounts", "list", "--paginate"]).await;
    assert_eq!((r.code, r.err.as_str()), (1, "oauthz: the response holds no list to page through\n"));
    let r = cli(&env, &["system", "list-tenants", "--paginate"]).await;
    assert_eq!((r.code, r.err.as_str(), r.out.as_str()), (1, "oauthz: the server sent the same page again (after=a)\n", ""));
    let r = cli(&env, &["apps", "list", "--paginate"]).await;
    assert_eq!((r.code, r.err.as_str(), r.out.as_str()), (1, "oauthz: a page holds no \"apps\" list\n", ""));
    let r = cli(&env, &["orgs", "members", "zid:eu1:org:01", "--after", "a", "--paginate"]).await;
    assert_eq!((r.code, r.err.as_str(), r.out.as_str()), (1, "oauthz: the server sent the same page again (after=a)\n", ""));
}

/// A writer that refuses every write, as a closed pipe does.
struct Closed;

impl std::io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Output that cannot be written, and a response cut short, fail with exit code 1.
#[tokio::test]
async fn output_and_transfer_failures_exit_with_1() {
    use axum::routing::get;
    let app = axum::Router::new()
        .route("/api/v1/keys", get(|| async { axum::Json(json!({"keys": []})) }))
        .route("/api/v1/orgs", get(|| async { axum::Json(json!({"orgs": [1], "next": null})) }))
        .route("/api/v1/audit/export", get(|| async { "{\"seq\":1}\n" }));
    let port = serve(app).await;
    let env = HashMap::from([("OAUTHZ_URL", format!("http://127.0.0.1:{port}"))]);
    for args in [&["help"][..], &["keys", "list"], &["orgs", "list", "--paginate"], &["api", "GET", "/api/v1/keys"], &["audit", "export"]] {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let mut err = Vec::new();
        let code = oauthz_server::cli::run(&args, &|k| env.get(k).cloned(), &mut Closed, &mut err).await;
        assert_eq!((code, String::from_utf8(err).unwrap()), (1, "oauthz: broken pipe\n".to_owned()), "{args:?}");
    }

    // The connection lost between two pages.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let flaky = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        let page = br#"{"orgs":[1],"next":"a"}"#;
        if let Some(Ok(mut s)) = l.incoming().next() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", page.len());
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(page);
        }
        drop(l);
    });
    let r = cli(&HashMap::from([("OAUTHZ_URL", format!("http://127.0.0.1:{flaky}"))]), &["orgs", "list", "--paginate"]).await;
    assert!(r.code == 1 && r.err.starts_with(&format!("oauthz: http://127.0.0.1:{flaky}/api/v1/orgs?after=a: ")), "{}", r.err);

    // A body shorter than its Content-Length.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let short = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            // The audit export is NDJSON, which goes to the output as it arrives.
            let kind = if buf[..n].starts_with(b"GET /api/v1/audit/export") { "application/x-ndjson" } else { "application/json" };
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: 100\r\n\r\n{{\"keys\"").as_bytes());
        }
    });
    let r = cli(&HashMap::from([("OAUTHZ_URL", format!("http://127.0.0.1:{short}"))]), &["keys", "list"]).await;
    assert!(r.code == 1 && r.err.starts_with(&format!("oauthz: http://127.0.0.1:{short}/api/v1/keys: ")), "{}", r.err);
    let r = cli(&HashMap::from([("OAUTHZ_URL", format!("http://127.0.0.1:{short}"))]), &["audit", "export"]).await;
    assert!(r.code == 1 && r.err.starts_with(&format!("oauthz: http://127.0.0.1:{short}/api/v1/audit/export: ")), "{}", r.err);
    assert_eq!(r.out, "{\"keys\"", "what arrived before the loss is already written");
}

/// Where requests cannot go: nothing listening, or TLS to a plain server.
#[tokio::test]
async fn connection_failures_name_their_cause() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let r = cli(&HashMap::from([("OAUTHZ_URL", format!("http://127.0.0.1:{closed}"))]), &["keys", "list"]).await;
    assert!(r.code == 1 && r.err.starts_with(&format!("oauthz: http://127.0.0.1:{closed}/api/v1/keys: ")), "{}", r.err);
    let r = cli(&HashMap::from([("OAUTHZ_URL", format!("http://127.0.0.1:{closed}"))]), &["api", "GET", "/api/v1/keys"]).await;
    assert_eq!(r.code, 1, "{}", r.err);
    let plain = serve(axum::Router::new()).await;
    let r = cli(&HashMap::from([("OAUTHZ_URL", format!("https://127.0.0.1:{plain}"))]), &["keys", "list"]).await;
    assert!(r.code == 1 && r.err.starts_with(&format!("oauthz: https://127.0.0.1:{plain}/api/v1/keys: ")), "{}", r.err);
    let r = cli(&HashMap::from([("OAUTHZ_URL", "http://a.example".to_owned())]), &["keys", "list"]).await;
    assert_eq!(r.code, 2);
    assert!(r.err.starts_with("oauthz: refusing to send a token over plain http to a.example"), "{}", r.err);
}

/// A localhost name connects to this machine whatever the system resolver
/// says: this name is in no hosts file, yet the request reaches the local
/// server, over plain http and over https alike.
#[tokio::test]
async fn localhost_names_are_pinned_to_this_machine() {
    let app = axum::Router::new().route("/api/v1/keys", axum::routing::get(|| async { axum::Json(json!({ "keys": [] })) }));
    let port = serve(app).await;
    let r = cli(&HashMap::from([("OAUTHZ_URL", format!("http://oauthz-cli-pin.localhost:{port}"))]), &["keys", "list"]).await;
    assert_eq!((r.code, r.json()), (0, json!({ "keys": [] })), "{}", r.err);
    let r = cli(&HashMap::from([("OAUTHZ_URL", format!("https://oauthz-cli-pin.localhost:{port}"))]), &["keys", "list"]).await;
    // TLS to the plain local server: the handshake fails there, not in DNS.
    assert!(r.code == 1 && r.err.contains("corrupt message"), "{}", r.err);
}

/// The binary runs the CLI: help, exit codes, and a body from standard input.
#[cfg(unix)]
#[tokio::test]
async fn the_binary_runs_management_commands() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let oauthz = |args: &[&str], env: &[(&str, String)], stdin: &[u8]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_oauthz"));
        cmd.env_clear().env("PATH", std::env::var("PATH").unwrap_or_default());
        if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", profile);
        }
        let mut child =
            cmd.envs(env.iter().map(|(k, v)| (*k, v))).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        child.wait_with_output().unwrap()
    };
    let o = oauthz(&["help"], &[], b"");
    assert!(o.status.success() && String::from_utf8_lossy(&o.stdout).contains("Management API:"));
    let o = oauthz(&["users", "get"], &[], b"");
    assert_eq!(o.status.code(), Some(2));
    let o = oauthz(&["frobnicate"], &[], b"");
    assert!(String::from_utf8_lossy(&o.stderr).contains("unknown command \"frobnicate\" (run `oauthz help`)"));

    let Some(ctx) = setup().await else { return };
    let port = serve(ctx.app.clone()).await;
    let env = [("OAUTHZ_URL", format!("http://{BASE}:{port}")), ("OAUTHZ_TOKEN", ctx.super_token.clone())];
    let args = ["--resolve", "auth.example.com:127.0.0.1", "orgs", "create", "--data", "@-"];
    let o = tokio::task::spawn_blocking(move || oauthz(&args, &env, br#"{"name": "From stdin", "slug": "from-stdin"}"#)).await.unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let org: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(org["name"], "From stdin");
    let env = [("OAUTHZ_URL", format!("http://{BASE}:{port}"))];
    // Standard input that is not text.
    let o = tokio::task::spawn_blocking(move || oauthz(&args, &env, &[0xff, 0xfe])).await.unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("oauthz: --data @-: "), "{}", String::from_utf8_lossy(&o.stderr));
}
