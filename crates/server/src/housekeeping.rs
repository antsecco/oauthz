//! Background housekeeping: expired flows, codes, OTPs, sessions and tokens
//! are purged, expired impersonations are ended, and per-tenant audit
//! retention is applied.

use std::time::Duration;

use crate::state::AppState;

const EVERY: Duration = Duration::from_secs(300);

/// Runs housekeeping every five minutes until `shutdown` flips to true.
pub fn spawn(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Stagger replicas so they do not all purge at once.
        let mut delay = Duration::from_secs(rand::random::<u64>() % 60);
        loop {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = shutdown.changed() => {}
            }
            if *shutdown.borrow() {
                break;
            }
            run_once(&state).await;
            delay = EVERY;
        }
    })
}

pub async fn run_once(state: &AppState) {
    state.limiter.sweep();
    // Before purging: impersonations that ran out of time are ended and audited.
    match crate::impersonation::expire(state).await {
        Ok(n) if n > 0 => tracing::info!(count = n, "expired impersonations ended"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e.detail, "ending expired impersonations failed"),
    }
    match oauthz_store::oauth::purge_expired(&state.db).await {
        Ok(n) if n > 0 => tracing::info!(rows = n, "purged expired records"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "purge failed"),
    }
    let tenants = match oauthz_store::tenants::list(&state.db, oauthz_store::Keyset::ALL).await {
        Ok(t) => t,
        Err(e) => return tracing::warn!(error = %e, "listing tenants for retention failed"),
    };
    for t in tenants {
        let Ok(settings) = oauthz_store::tenants::settings(&state.db, t.id).await else { continue };
        let Some(days) = settings.audit_retention_days else { continue };
        let cutoff = time::OffsetDateTime::now_utc() - time::Duration::days(i64::from(days));
        match oauthz_store::audit::apply_retention(&state.db, t.id, cutoff).await {
            Ok(n) if n > 0 => tracing::info!(tenant = %t.id, rows = n, "audit retention applied"),
            Ok(_) => {}
            Err(e) => tracing::warn!(tenant = %t.id, error = %e, "audit retention failed"),
        }
    }
}
