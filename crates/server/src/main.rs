use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = oauthz_server::Config::from_env()?;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn,tower_http=info".into());
    if config.log_json {
        tracing_subscriber::fmt().json().flatten_event(true).with_current_span(false).with_env_filter(filter).init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    let listen = config.listen;
    let state = oauthz_server::init(config, None).await?;
    if state.config.run_workers {
        oauthz_server::actions_runtime::spawn_worker(state.clone());
        oauthz_server::housekeeping::spawn(state.clone());
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, public_url = %state.config.public_url, version = env!("CARGO_PKG_VERSION"), "oauthz listening");
    let db = state.db.clone();
    let app = oauthz_server::app(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
    tracing::info!("draining database connections");
    db.close().await;
    Ok(())
}

/// Resolves on SIGINT or SIGTERM (container stop). In-flight requests then
/// finish before the process exits.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    tracing::info!("shutdown signal received");
}
