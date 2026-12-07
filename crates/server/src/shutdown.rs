//! The last steps of a graceful stop, after the listeners have closed: let
//! background workers finish their round, close the database pool and flush
//! traces. Each step is bounded, so nothing stuck can hold the exit.

use std::time::Duration;

use opentelemetry_sdk::trace::SdkTracerProvider;
use sqlx::PgPool;
use tokio::task::JoinHandle;

/// What finished in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drained {
    pub workers: bool,
    pub pool: bool,
    pub traces: bool,
}

/// Waits up to `limit` for the workers (already told to stop), then up to
/// `limit` for the pool to close, then flushes traces.
pub async fn drain(workers: Vec<JoinHandle<()>>, db: &PgPool, otel: Option<SdkTracerProvider>, limit: Duration) -> Drained {
    let join = async {
        for h in workers {
            let _ = h.await;
        }
    };
    let workers = tokio::time::timeout(limit, join).await.is_ok();
    if !workers {
        tracing::warn!("background workers did not stop in time");
    }
    tracing::info!("draining database connections");
    let pool = tokio::time::timeout(limit, db.close()).await.is_ok();
    if !pool {
        tracing::warn!("database pool did not close in time");
    }
    let traces = match otel.map(|p| p.shutdown()) {
        Some(Err(e)) => {
            tracing::warn!(error = %e, "flushing traces failed");
            false
        }
        _ => true,
    };
    Drained { workers, pool, traces }
}
