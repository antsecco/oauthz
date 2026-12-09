//! Sign-in analytics, computed from the audit log: the sign-in events
//! (`session.login_succeeded`, `session.login_failed`) are the source of
//! truth, so nothing extra is recorded and the figures cover whatever the
//! audit retention keeps.

use std::collections::BTreeMap;

use oauthz_zid::TenantId;
use serde::Serialize;
use sqlx::PgPool;

use crate::error::Result;

/// Sign-ins over the last `days` calendar days (UTC), today included.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SignInStats {
    /// First day of the window (`YYYY-MM-DD`, UTC).
    pub from: String,
    /// Last day of the window (today, UTC).
    pub to: String,
    pub totals: Totals,
    /// Successful sign-ins that used each method (RFC 8176 `amr` value);
    /// a sign-in with two factors counts once for each.
    pub methods: BTreeMap<String, i64>,
    /// Failed attempts by reason.
    pub failure_reasons: BTreeMap<String, i64>,
    /// One entry per day of the window, oldest first.
    pub daily: Vec<Day>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Totals {
    /// Completed sign-ins (step-ups of an existing session excluded).
    pub succeeded: i64,
    /// Failed attempts (wrong secret, locked account, blocked as risky, …).
    pub failed: i64,
    /// `succeeded / (succeeded + failed)`, absent without any attempt.
    pub success_rate: Option<f64>,
    /// Sign-ins that used at least two different methods.
    pub mfa_sign_ins: i64,
    /// `mfa_sign_ins / succeeded`, absent without a sign-in.
    pub mfa_rate: Option<f64>,
    /// Distinct users who signed in.
    pub users: i64,
    /// Of those, the users who used a second factor at least once.
    pub mfa_users: i64,
    /// `mfa_users / users`, absent without a sign-in.
    pub mfa_adoption: Option<f64>,
    /// Re-verifications of an existing session (not counted as sign-ins).
    pub step_ups: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Day {
    pub date: String,
    pub succeeded: i64,
    pub failed: i64,
}

/// A share, or `None` when there is nothing to divide by.
fn rate(part: i64, whole: i64) -> Option<f64> {
    (whole > 0).then(|| part as f64 / whole as f64)
}

// The window's sign-in events, with each success's distinct methods. A
// missing or malformed `methods` counts as none rather than failing.
const EVENTS: &str = "
    WITH bounds AS (
        SELECT (now() AT TIME ZONE 'UTC')::date - ($2::int - 1) AS first_day
    ), ev AS (
        SELECT e.event_type, e.resource_id, e.data, (e.created_at AT TIME ZONE 'UTC')::date AS day,
               CASE WHEN jsonb_typeof(e.data->'methods') = 'array' THEN e.data->'methods' ELSE '[]'::jsonb END AS methods,
               coalesce(e.data->>'step_up', '') = 'true' AS step_up
          FROM audit_events e, bounds b
         WHERE e.tenant_id = $1
           AND e.event_type IN ('session.login_succeeded', 'session.login_failed')
           AND e.created_at >= b.first_day::timestamp AT TIME ZONE 'UTC'
    ), ok AS (
        SELECT resource_id, day, methods,
               (SELECT count(DISTINCT m) FROM jsonb_array_elements_text(methods) m) AS factors
          FROM ev WHERE event_type = 'session.login_succeeded' AND NOT step_up
    )";

/// Sign-in figures for the tenant over the last `days` days (1 to 366).
pub async fn sign_ins(pool: &PgPool, tenant_id: TenantId, days: i32) -> Result<SignInStats> {
    let days = days.clamp(1, 366);
    let tenant = tenant_id.to_string();
    let (from, to, succeeded, failed, step_ups, users, mfa_sign_ins, mfa_users): (String, String, i64, i64, i64, i64, i64, i64) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            // Safe: EVENTS is a constant in this file, never input.
            "{EVENTS}
             SELECT (SELECT first_day FROM bounds)::text,
                    ((now() AT TIME ZONE 'UTC')::date)::text,
                    (SELECT count(*) FROM ok),
                    (SELECT count(*) FROM ev WHERE event_type = 'session.login_failed'),
                    (SELECT count(*) FROM ev WHERE event_type = 'session.login_succeeded' AND step_up),
                    (SELECT count(DISTINCT resource_id) FROM ok),
                    (SELECT count(*) FROM ok WHERE factors >= 2),
                    (SELECT count(DISTINCT resource_id) FROM ok WHERE factors >= 2)"
        )))
        .bind(&tenant)
        .bind(days)
        .fetch_one(pool)
        .await?;
    let methods: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        // Safe: EVENTS is a constant in this file, never input.
        "{EVENTS}
         SELECT m, count(*) FROM ok, LATERAL (SELECT DISTINCT jsonb_array_elements_text(ok.methods) AS m) x GROUP BY m"
    )))
    .bind(&tenant)
    .bind(days)
    .fetch_all(pool)
    .await?;
    let reasons: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        // Safe: EVENTS is a constant in this file, never input.
        "{EVENTS}
         SELECT coalesce(data->>'reason', 'unknown'), count(*) FROM ev WHERE event_type = 'session.login_failed' GROUP BY 1"
    )))
    .bind(&tenant)
    .bind(days)
    .fetch_all(pool)
    .await?;
    let daily: Vec<(String, i64, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        // Safe: EVENTS is a constant in this file, never input.
        "{EVENTS}
         SELECT d::date::text,
                (SELECT count(*) FROM ok WHERE ok.day = d::date),
                (SELECT count(*) FROM ev WHERE ev.day = d::date AND ev.event_type = 'session.login_failed')
           FROM bounds, generate_series(bounds.first_day, (now() AT TIME ZONE 'UTC')::date, interval '1 day') d
          ORDER BY d"
    )))
    .bind(&tenant)
    .bind(days)
    .fetch_all(pool)
    .await?;
    Ok(SignInStats {
        from,
        to,
        totals: Totals {
            succeeded,
            failed,
            success_rate: rate(succeeded, succeeded + failed),
            mfa_sign_ins,
            mfa_rate: rate(mfa_sign_ins, succeeded),
            users,
            mfa_users,
            mfa_adoption: rate(mfa_users, users),
            step_ups,
        },
        methods: methods.into_iter().collect(),
        failure_reasons: reasons.into_iter().collect(),
        daily: daily.into_iter().map(|(date, succeeded, failed)| Day { date, succeeded, failed }).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::rate;

    #[test]
    fn rates_need_something_to_divide_by() {
        assert_eq!(rate(1, 0), None);
        assert_eq!(rate(0, 4), Some(0.0));
        assert_eq!(rate(3, 4), Some(0.75));
    }
}
