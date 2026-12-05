//! The tenant's password policy: minimum length and, optionally, refusing
//! passwords known from public breaches.

use oauthz_zid::TenantId;

use crate::error::ApiError;
use crate::state::AppState;

/// Checks a new password against the tenant's policy.
pub async fn check(s: &AppState, tenant_id: TenantId, password: &str) -> Result<(), ApiError> {
    let settings = oauthz_store::tenants::settings(&s.db, tenant_id).await?;
    oauthz_authn::password::check_length(password, settings.password_min_length as usize).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if settings.password_check_breached && breached(s, password).await {
        return Err(ApiError::new(axum::http::StatusCode::BAD_REQUEST, "breached_password", "this password appears in known data breaches; choose another"));
    }
    Ok(())
}

/// Range query; fails open (logged) when the service cannot be reached, so
/// an outage there does not stop people from setting passwords.
async fn breached(s: &AppState, password: &str) -> bool {
    let (prefix, suffix) = oauthz_authn::password::breach_query(password);
    let url = format!("{}{prefix}", s.config.breach_range_url);
    if let Err(e) = crate::outbound::check_url(&s.config, &url).await {
        tracing::warn!(error = %e.detail, "breached-password check skipped");
        return false;
    }
    let res = s.http.get(&url).header("Add-Padding", "true").timeout(std::time::Duration::from_secs(5)).send().await.and_then(|r| r.error_for_status());
    match res {
        Ok(r) => match r.text().await {
            Ok(body) => oauthz_authn::password::breach_listed(&body, &suffix),
            Err(e) => {
                tracing::warn!(error = %e, "breached-password check failed");
                false
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "breached-password check failed");
            false
        }
    }
}
