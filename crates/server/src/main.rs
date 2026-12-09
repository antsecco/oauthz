use tracing_subscriber::EnvFilter;
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

// The static (musl) build uses mimalloc: musl's own allocator cut throughput
// to a third of the glibc build's under concurrent requests.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        None | Some("serve") => {}
        Some("healthcheck") => return healthcheck().await,
        Some("rekey") => {
            // Logs go to stderr: stdout carries only the JSON report.
            tracing_subscriber::fmt().with_env_filter(EnvFilter::new("warn")).with_writer(std::io::stderr).init();
            let config = oauthz_server::Config::from_env()?;
            config.tls_policy.install()?;
            let report = oauthz_server::rekey(&config).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }
        Some("bootstrap-token") => {
            // Prints the first-start super-admin token written on this
            // instance (containers without a shell cannot `cat` it).
            let path = std::env::var("OAUTHZ_BOOTSTRAP_PAT_FILE").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "./bootstrap-admin.pat".into());
            let token = std::fs::read_to_string(&path)
                .map_err(|e| anyhow::anyhow!("no bootstrap token at {path} ({e}): it is written once, by the instance that first started on this database"))?;
            println!("{}", token.trim());
            return Ok(());
        }
        Some("version" | "--version" | "-V") => {
            println!("oauthz {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some(first) if oauthz_server::cli::handles(first) => {
            // The management API's commands: nothing but their output on stdout.
            management_cli().await;
        }
        Some(other) => {
            // A wrong command line, as for the management commands: exit code 2.
            eprintln!("oauthz: unknown command {other:?} (run `oauthz help`)");
            std::process::exit(2)
        }
    }
    let config = oauthz_server::Config::from_env()?;
    // Before anything sets up TLS (the OTLP exporter below included).
    config.tls_policy.install()?;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn,tower_http=info".into());
    let otel = oauthz_server::telemetry::provider()?;
    let fmt = if config.log_json {
        tracing_subscriber::fmt::layer().json().flatten_event(true).with_current_span(false).boxed()
    } else {
        tracing_subscriber::fmt::layer().boxed()
    };
    tracing_subscriber::registry().with(filter).with(fmt).with(otel.as_ref().map(oauthz_server::telemetry::layer)).init();
    if otel.is_some() {
        tracing::info!("exporting traces over OTLP");
    }
    tracing::info!(policy = %config.tls_policy.describe(), "TLS policy");

    let listen = config.listen;
    let state = oauthz_server::init(config, None).await?;
    let (stop_workers, workers_stopped) = tokio::sync::watch::channel(false);
    let mut workers = Vec::new();
    if state.config.run_workers {
        workers.push(oauthz_server::actions_runtime::spawn_worker(state.clone(), workers_stopped.clone()));
        workers.extend(oauthz_server::audit_stream::spawn_workers(state.clone(), workers_stopped.clone()));
        workers.push(oauthz_server::housekeeping::spawn(state.clone(), workers_stopped));
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, public_url = %state.config.public_url, version = env!("CARGO_PKG_VERSION"), "oauthz listening");
    let db = state.db.clone();
    let (stop_serving, serving_stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop_serving.send(true);
    });
    let router = oauthz_server::app(state.clone());
    let mut tls_server = None;
    let mut plain = router.clone();
    if let Some(settings) = state.config.tls.clone() {
        let tls_listener = tokio::net::TcpListener::bind(settings.listen).await?;
        tracing::info!(listen = %settings.listen, "oauthz listening for HTTPS");
        let tls_port = settings.listen.port();
        let tls = oauthz_server::tls::Tls::new(state.clone(), settings)?;
        if state.config.run_workers {
            // Spread the first run so instances started together do not order at once.
            let first = std::time::Duration::from_secs(30 + rand::random::<u64>() % 300);
            workers.push(oauthz_server::tls::spawn_renewals(tls.clone(), serving_stopped.clone(), first));
        }
        tls_server = Some(tokio::spawn(tls.serve(tls_listener, router, serving_stopped.clone())));
        if state.config.http_redirect {
            let routes = std::sync::Arc::new(state.config.routes.clone());
            plain = plain.layer(axum::middleware::from_fn(move |req, next| oauthz_server::tls::redirect_to_https(tls_port, routes.clone(), req, next)));
        }
    }
    drop(state);
    let mut stopped = serving_stopped.clone();
    axum::serve(listener, plain.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(async move {
            let _ = stopped.wait_for(|v| *v).await;
        })
        .await?;
    if let Some(t) = tls_server {
        let _ = t.await;
    }
    let _ = stop_workers.send(true);
    oauthz_server::shutdown::drain(workers, &db, otel, std::time::Duration::from_secs(10)).await;
    tracing::info!("stopped");
    Ok(())
}

/// `oauthz <group> <command>` and `oauthz help`: exits with the command's code.
async fn management_cli() -> ! {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = oauthz_server::cli::run(&args, &|k| std::env::var(k).ok(), &mut std::io::stdout(), &mut std::io::stderr()).await;
    std::process::exit(code)
}

/// `oauthz healthcheck`: exits 0 when `/readyz` on the local listener answers
/// 200. For container health checks in images without a shell or curl.
async fn healthcheck() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listen: std::net::SocketAddr = std::env::var("OAUTHZ_LISTEN").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "0.0.0.0:8080".into()).parse()?;
    let ip = if listen.ip().is_unspecified() {
        if listen.is_ipv6() { std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST) } else { std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) }
    } else {
        listen.ip()
    };
    let check = async {
        let mut stream = tokio::net::TcpStream::connect((ip, listen.port())).await?;
        stream.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await?;
        anyhow::Ok(buf)
    };
    let buf = tokio::time::timeout(std::time::Duration::from_secs(5), check).await??;
    let status = String::from_utf8_lossy(&buf[..buf.len().min(32)]).to_string();
    if status.starts_with("HTTP/1.1 200") { Ok(()) } else { anyhow::bail!("not ready: {}", status.lines().next().unwrap_or_default()) }
}

/// Resolves on SIGINT or SIGTERM (container stop). In-flight requests then
/// finish before the process exits.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        // Without a SIGTERM handler, only SIGINT stops the server.
        let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) else { return std::future::pending().await };
        s.recv().await;
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    tracing::info!("shutdown signal received");
}
