use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use oauthz_authz::ObjectRef;
use oauthz_store::audit::{self, AuditQuery};
use oauthz_zid::OrgId;
use serde_json::{Value, json};

use crate::auth::Auth;
use crate::error::ApiError;
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route("/audit", get(list)).route("/audit/verify", get(verify)).route("/audit/export", get(export))
}

/// Tenant admins see all events; org admins may query with `org_id` for
/// their org's events.
async fn list(State(s): State<AppState>, auth: Auth, Query(q): Query<AuditQuery>) -> Result<Json<Value>, ApiError> {
    if !auth.can(&s, &ObjectRef::from_zid(auth.tenancy.tenant_id), "can_view_audit").await? {
        let org: OrgId = q
            .org_id
            .as_deref()
            .ok_or_else(|| ApiError::forbidden("missing permission can_view_audit on tenant"))?
            .parse()
            .map_err(|_| ApiError::bad_request("invalid org_id"))?;
        auth.require(&s, &ObjectRef::from_zid(org), "can_manage").await?;
    }
    let events = audit::query(&s.db, auth.tenancy.tenant_id, &q).await?;
    let next = events.last().map(|e| e.seq);
    Ok(Json(json!({"events": events, "next_before_seq": next})))
}

/// Recomputes the tenant's audit hash chain and reports tampering.
async fn verify(State(s): State<AppState>, auth: Auth) -> Result<Json<audit::ChainReport>, ApiError> {
    auth.require(&s, &ObjectRef::from_zid(auth.tenancy.tenant_id), "can_view_audit").await?;
    Ok(Json(audit::verify_chain(&s.db, auth.tenancy.tenant_id).await?))
}

#[derive(serde::Deserialize)]
struct ExportQuery {
    /// Start after this `seq` (resume a previous export).
    #[serde(default)]
    after_seq: i64,
}

/// Every event of the tenant, oldest first, as NDJSON with the chain
/// hashes, for archiving in a SIEM or WORM storage.
async fn export(State(s): State<AppState>, auth: Auth, Query(q): Query<ExportQuery>) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    auth.require(&s, &ObjectRef::from_zid(auth.tenancy.tenant_id), "can_view_audit").await?;
    let tenant = auth.tenancy.tenant_id;
    let stream = futures::stream::unfold(Some(q.after_seq), move |cursor| {
        let s = s.clone();
        async move {
            let after = cursor?;
            match audit::export_page(&s.db, tenant, after, 1000).await {
                Ok(rows) if rows.is_empty() => None,
                Ok(rows) => {
                    let next = rows.last().and_then(|r| r["seq"].as_i64());
                    let mut buf = String::new();
                    for r in &rows {
                        buf.push_str(&r.to_string());
                        buf.push('\n');
                    }
                    Some((Ok::<_, std::io::Error>(buf), next))
                }
                Err(e) => {
                    tracing::error!(error = %e, "audit export failed");
                    Some((Err(std::io::Error::other("audit export failed")), None))
                }
            }
        }
    });
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/x-ndjson"), (axum::http::header::CONTENT_DISPOSITION, "attachment; filename=\"audit.ndjson\"")],
        axum::body::Body::from_stream(stream),
    )
        .into_response())
}
