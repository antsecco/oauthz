//! Sign-in analytics (`GET /api/v1/analytics/sign-ins`), computed from the
//! audit log's sign-in events.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "a long enough password";

/// Adds a sign-in event `days_ago` days before `base` (a UTC date, at noon so
/// the day is unambiguous), as the login flow would have recorded it.
async fn event(db: &sqlx::PgPool, base: &str, tenant: &str, kind: &str, user: &str, days_ago: i32, data: Value) {
    sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, event_type, actor_type, resource_type, resource_id, data, created_at)
         VALUES ($1, $2, $3, 'anonymous', 'user', $4, $5,
                 (($7::date - $6)::timestamp + interval '12 hours') AT TIME ZONE 'UTC')",
    )
    .bind(format!("ev_{}", rand::random::<u64>()))
    .bind(tenant)
    .bind(kind)
    .bind(user)
    .bind(data)
    .bind(days_ago)
    .bind(base)
    .execute(db)
    .await
    .unwrap();
}

#[tokio::test]
async fn sign_in_figures_come_from_the_audit_log() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = Some(super_token.as_str());
    let tenant: String = sqlx::query_scalar("SELECT id FROM tenants WHERE is_default").fetch_one(&state.db).await.unwrap();

    // An empty log: zero counts, no rates, one day per day of the window.
    let (s, empty) = call(&app, Method::GET, BASE, "/api/v1/analytics/sign-ins?days=7", su, None).await;
    assert_eq!(s, StatusCode::OK, "{empty}");
    assert_eq!(empty["totals"]["succeeded"], 0);
    assert_eq!(empty["totals"]["success_rate"], Value::Null);
    assert_eq!(empty["totals"]["mfa_rate"], Value::Null);
    assert_eq!(empty["totals"]["mfa_adoption"], Value::Null);
    assert_eq!(empty["daily"].as_array().unwrap().len(), 7);
    assert_eq!(empty["methods"], json!({}));

    // Real sign-ins: one success and one wrong password.
    let (s, b) = call(&app, Method::POST, BASE, "/api/v1/users", su, Some(json!({"username": "ada", "email": "ada@example.com", "password": PASSWORD}))).await;
    assert!(s.is_success(), "{b}");
    let cookie = browser_sign_in(&app, BASE, "ada", PASSWORD).await;
    let (flow, fc) = local_flow(&app, &[]).await;
    let r = step(&app, &flow, &fc, "password", json!({"username": "ada", "password": "not the password"})).await;
    assert!(!r.status.is_success(), "{}", String::from_utf8_lossy(&r.body));

    // The days the real sign-in and failure were recorded on: the seeded
    // events are placed relative to the first, and the expected buckets follow
    // from both, so a run that crosses UTC midnight still adds up.
    let recorded = |kind: &'static str| {
        sqlx::query_scalar::<_, String>(
            "SELECT (created_at AT TIME ZONE 'UTC')::date::text FROM audit_events WHERE event_type = $1 ORDER BY created_at DESC LIMIT 1",
        )
        .bind(kind)
        .fetch_one(&state.db)
    };
    let day = recorded("session.login_succeeded").await.unwrap();
    let fail_day = recorded("session.login_failed").await.unwrap();

    // Earlier events, and the shapes the log may hold.
    event(&state.db, &day, &tenant, "session.login_succeeded", "u_a", 0, json!({"methods": ["pwd", "otp"]})).await;
    event(&state.db, &day, &tenant, "session.login_succeeded", "u_a", 0, json!({"methods": ["pwd", "pwd"]})).await;
    event(&state.db, &day, &tenant, "session.login_succeeded", "u_b", 0, json!({"methods": ["hwk"]})).await;
    event(&state.db, &day, &tenant, "session.login_succeeded", "u_b", 0, json!({"methods": ["otp"], "step_up": true})).await;
    event(&state.db, &day, &tenant, "session.login_succeeded", "u_c", 0, json!({})).await;
    event(&state.db, &day, &tenant, "session.login_succeeded", "u_c", 0, json!({"methods": "pwd"})).await;
    event(&state.db, &day, &tenant, "session.login_failed", "u_c", 0, json!({})).await;
    // A failed step-up is no failed sign-in.
    event(&state.db, &day, &tenant, "session.login_failed", "u_b", 0, json!({"reason": "bad_password", "step_up": true})).await;
    event(&state.db, &day, &tenant, "session.login_succeeded", "u_d", 2, json!({"methods": ["fed", "otp"]})).await;
    event(&state.db, &day, &tenant, "session.login_failed", "u_d", 2, json!({"reason": "account_locked"})).await;
    // Outside a 30-day window.
    event(&state.db, &day, &tenant, "session.login_succeeded", "u_e", 40, json!({"methods": ["pwd"]})).await;
    event(&state.db, &day, &tenant, "session.login_failed", "u_e", 40, json!({"reason": "bad_password"})).await;
    // Another tenant's sign-ins never count.
    let (s, other) = call(&app, Method::POST, BASE, "/api/v1/system/tenants", su, Some(json!({"slug": "acme", "name": "Acme"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{other}");
    let other_tenant = other["tenant"]["id"].as_str().unwrap();
    event(&state.db, &day, other_tenant, "session.login_succeeded", "u_x", 0, json!({"methods": ["pwd", "otp"]})).await;
    event(&state.db, &day, other_tenant, "session.login_failed", "u_x", 0, json!({"reason": "bad_password"})).await;

    let (s, b) = call(&app, Method::GET, BASE, "/api/v1/analytics/sign-ins", su, None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let t = &b["totals"];
    // ada + a(2) + b + c(2) + d; b's step-up is counted apart.
    assert_eq!(t["succeeded"], 7, "{b}");
    assert_eq!(t["failed"], 3, "{b}");
    assert_eq!(t["step_ups"], 1);
    assert_eq!(t["success_rate"].as_f64(), Some(0.7));
    assert_eq!(t["mfa_sign_ins"], 2);
    assert_eq!(t["mfa_rate"].as_f64(), Some(2.0 / 7.0));
    assert_eq!(t["users"], 5);
    assert_eq!(t["mfa_users"], 2);
    assert_eq!(t["mfa_adoption"].as_f64(), Some(0.4));
    // Each method once per sign-in; the step-up's factor is not a sign-in.
    assert_eq!(b["methods"], json!({"pwd": 3, "otp": 2, "hwk": 1, "fed": 1}));
    assert_eq!(b["failure_reasons"], json!({"bad_password": 1, "account_locked": 1, "unknown": 1}));
    let daily = b["daily"].as_array().unwrap();
    assert_eq!(daily.len(), 30);
    assert_eq!(daily.first().unwrap()["date"], b["from"]);
    assert_eq!(daily.last().unwrap()["date"], b["to"]);
    let at = daily.iter().position(|d| d["date"] == day.as_str()).expect("the sign-in day is in the window");
    assert!(at >= 28, "the sign-in day is today or, past midnight, yesterday");
    // The real failure lands on the sign-in's day, or on the next if midnight
    // fell between the two.
    let same = fail_day == day;
    assert_eq!(daily[at], json!({"date": day, "succeeded": 6, "failed": if same { 2 } else { 1 }}));
    if !same {
        assert_eq!(daily[at + 1], json!({"date": fail_day, "succeeded": 0, "failed": 1}));
    }
    assert_eq!(daily[at - 2]["succeeded"], 1);
    assert_eq!(daily[at - 2]["failed"], 1);
    assert_eq!(daily[at - 1], json!({"date": daily[at - 1]["date"], "succeeded": 0, "failed": 0}));
    // A longer window reaches the older events; a one-day window only today.
    let (_, year) = call(&app, Method::GET, BASE, "/api/v1/analytics/sign-ins?days=366", su, None).await;
    assert_eq!(year["totals"]["succeeded"], 8);
    assert_eq!(year["totals"]["failed"], 4);
    assert_eq!(year["daily"].as_array().unwrap().len(), 366);
    let (_, today) = call(&app, Method::GET, BASE, "/api/v1/analytics/sign-ins?days=1", su, None).await;
    assert_eq!(today["totals"]["succeeded"], if today["to"] == day.as_str() { 6 } else { 0 });
    assert_eq!(today["from"], today["to"]);

    // The window is bounded.
    for bad in ["0", "367", "-1", "week"] {
        let (s, _) = call(&app, Method::GET, BASE, &format!("/api/v1/analytics/sign-ins?days={bad}"), su, None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "days={bad}");
    }

    // Only those who may read the audit log see it: not a plain user.
    let r = ui_call(&app, BASE, Method::GET, "/api/v1/analytics/sign-ins", &cookie, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&r.body));
    let (s, _) = call(&app, Method::GET, BASE, "/api/v1/analytics/sign-ins", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // The other tenant's admin sees only its own.
    let admin = other["admin"]["token"].as_str().unwrap();
    let (s, b) = call(&app, Method::GET, "acme.auth.example.com", "/api/v1/analytics/sign-ins", Some(admin), None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["totals"]["succeeded"], 1);
    assert_eq!(b["totals"]["failed"], 1);
    assert_eq!(b["totals"]["mfa_adoption"].as_f64(), Some(1.0));
}
