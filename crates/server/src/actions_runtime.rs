//! Actions v2 runtime: the outbox delivery worker (event executions) and the
//! synchronous invoker (function / request / response executions).

use std::time::Duration;

use oauthz_domain::webhook::{SIGNATURE_HEADER, sign};
use oauthz_store::actions::{self, Delivery, ResolvedTarget, TargetType};
use oauthz_store::audit::DELIVERY_CHANNEL;
use oauthz_zid::TenantId;
use serde_json::Value;
use sqlx::postgres::PgListener;

use crate::state::AppState;

/// Sends one signed request. Returns the HTTP status on any response.
async fn send(
    state: &AppState,
    t: &ResolvedTarget,
    body: &[u8],
    kind: &str,
) -> Result<(u16, Vec<u8>), (Option<u16>, String)> {
    // Endpoints are re-checked at send time: DNS may have changed since the
    // target was registered (SSRF).
    crate::outbound::check_url(&state.config, &t.target.endpoint)
        .await
        .map_err(|e| (None, format!("endpoint refused: {}", e.detail)))?;
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let res = state
        .http
        .post(&t.target.endpoint)
        .timeout(Duration::from_millis(t.target.timeout_ms.max(100) as u64))
        .header("content-type", "application/json")
        .header("user-agent", concat!("oauthz/", env!("CARGO_PKG_VERSION")))
        .header("oauthz-kind", kind)
        .header(SIGNATURE_HEADER, sign(&t.signing_key, ts, body))
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| (None, e.to_string()))?;
    let status = res.status().as_u16();
    let bytes = res
        .bytes()
        .await
        .map_err(|e| (Some(status), e.to_string()))?;
    Ok((status, bytes.to_vec()))
}

async fn deliver(state: &AppState, d: Delivery) {
    let body = serde_json::to_vec(&d.payload).unwrap_or_default();
    let result = send(state, &d.target, &body, "event").await;
    let outcome = match result {
        // Async targets are fire-and-forget: any response counts.
        Ok((status, _)) if d.target.target.target_type == TargetType::Async => {
            actions::complete_delivery(&state.db, d.id, Some(status)).await
        }
        Ok((status, _)) if (200..300).contains(&status) => {
            actions::complete_delivery(&state.db, d.id, Some(status)).await
        }
        Ok((status, body)) => {
            let snippet = String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned();
            actions::fail_delivery(
                &state.db,
                &d,
                Some(status),
                &format!("HTTP {status}: {snippet}"),
            )
            .await
        }
        Err((status, e)) => actions::fail_delivery(&state.db, &d, status, &e).await,
    };
    if let Err(e) = outcome {
        tracing::error!(delivery = d.id, error = %e, "failed to record delivery outcome");
    }
}

/// Runs one round: claims due deliveries and sends them concurrently.
/// Returns how many were claimed.
pub async fn run_once(state: &AppState) -> anyhow::Result<usize> {
    let batch = actions::claim_due(&state.db, &state.sealer, 50, 90).await?;
    let n = batch.len();
    let mut set = tokio::task::JoinSet::new();
    for d in batch {
        let st = state.clone();
        set.spawn(async move { deliver(&st, d).await });
    }
    while set.join_next().await.is_some() {}
    Ok(n)
}

/// Background loop: woken by NOTIFY on new deliveries, and polls every few
/// seconds for retries and missed notifications.
/// Runs the delivery loop until `shutdown` flips to true. The in-flight round
/// finishes first, so no claimed delivery is abandoned mid-send.
pub fn spawn_worker(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut listener = match PgListener::connect_with(&state.db).await {
            Ok(mut l) => match l.listen(DELIVERY_CHANNEL).await {
                Ok(()) => Some(l),
                Err(e) => {
                    tracing::warn!(error = %e, "LISTEN failed; falling back to polling");
                    None
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "LISTEN connection failed; falling back to polling");
                None
            }
        };
        while !*shutdown.borrow() {
            match run_once(&state).await {
                Ok(n) if n > 0 => continue, // drain backlog
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "delivery round failed"),
            }
            let wait = Duration::from_secs(5);
            let idle = async {
                match listener.as_mut() {
                    Some(l) => {
                        let _ = tokio::time::timeout(wait, l.recv()).await;
                    }
                    None => tokio::time::sleep(wait).await,
                }
            };
            tokio::select! {
                () = idle => {}
                _ = shutdown.changed() => {}
            }
        }
        // Release the LISTEN connection so the pool can close.
        drop(listener);
        tracing::info!("delivery worker stopped");
    })
}

#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error("action target {target} failed: {reason}")]
    Interrupted { target: String, reason: String },
    #[error(transparent)]
    Store(#[from] oauthz_store::StoreError),
}

/// Runs the `call` targets of the most specific matching execution, in order.
/// Each target receives the current payload and may return a replacement
/// (a JSON body); an empty body keeps the payload. Failing targets abort the
/// chain if `interrupt_on_error`, otherwise they are skipped.
///
/// `candidates` are conditions from most to least specific, e.g.
/// `["function:pre_access_token"]` or
/// `["request:orgs.create", "request:orgs.*", "request:*"]`.
pub async fn invoke_sync(
    state: &AppState,
    tenant_id: TenantId,
    candidates: &[String],
    mut payload: Value,
) -> Result<Value, CallError> {
    let targets = actions::resolve_sync(&state.db, &state.sealer, tenant_id, candidates).await?;
    for t in targets {
        let body = serde_json::to_vec(&payload).unwrap_or_default();
        let kind = candidates
            .first()
            .and_then(|c| c.split(':').next())
            .unwrap_or("call");
        let res = send(state, &t, &body, kind).await;
        let failure = match res {
            Ok((status, body)) if (200..300).contains(&status) => {
                if t.target.target_type == TargetType::Call && !body.is_empty() {
                    match serde_json::from_slice::<Value>(&body) {
                        Ok(v) => {
                            payload = v;
                            None
                        }
                        Err(e) => Some(format!("invalid JSON response: {e}")),
                    }
                } else {
                    None
                }
            }
            Ok((status, _)) => Some(format!("HTTP {status}")),
            Err((_, e)) => Some(e),
        };
        if let Some(reason) = failure {
            tracing::warn!(target = %t.target.id, %reason, "action call failed");
            if t.target.interrupt_on_error {
                return Err(CallError::Interrupted {
                    target: t.target.id.to_string(),
                    reason,
                });
            }
        }
    }
    Ok(payload)
}
