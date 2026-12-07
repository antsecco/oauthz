//! Background housekeeping (`housekeeping.rs`) beyond the purge walk-through
//! in `http.rs`: the timer loop, and each step failing on its own without
//! stopping the others.

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use std::time::Duration;

#[tokio::test]
async fn housekeeping_runs_on_a_timer_and_survives_failures() {
    let sinks = oauthz_server::audit_stream::parse(r#"[{"name": "out", "type": "stdout"}]"#).unwrap();
    let Some(Ctx { state, _guard: _g, .. }) = setup_with(move |c| c.audit_sinks = sinks).await else { return };
    let db = state.db.clone();
    let sql = |q: &'static str| {
        let db = db.clone();
        async move {
            sqlx::query(q).execute(&db).await.unwrap_or_else(|e| panic!("{q}: {e}"));
        }
    };
    let count = |q: &'static str| {
        let db = db.clone();
        async move { sqlx::query_scalar::<_, i64>(q).fetch_one(&db).await.unwrap() }
    };

    // The loop runs after its first delay and stops on shutdown.
    sql("INSERT INTO used_jtis (jti_hash, expires_at) VALUES ('\\x01', now() - interval '1 minute')").await;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let worker = oauthz_server::housekeeping::spawn_after(state.clone(), stopped, Duration::ZERO);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while count("SELECT count(*) FROM used_jtis").await > 0 {
        assert!(tokio::time::Instant::now() < deadline, "housekeeping did not run");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(count("SELECT count(*) FROM audit_sinks WHERE name = 'out'").await, 1, "this instance's sinks are registered");
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), worker).await.expect("the loop stops on shutdown").unwrap();

    // With nothing to do (a retention period that keeps every event), each
    // step reports nothing.
    sql("UPDATE tenants SET settings = settings || '{\"audit_retention_days\": 3650}'").await;
    let events = count("SELECT count(*) FROM audit_events").await;
    oauthz_server::housekeeping::run_once(&state).await;
    assert_eq!(count("SELECT count(*) FROM audit_events").await, events);

    // Every step fails: housekeeping logs and carries on, and the database
    // is as it was.
    for t in ["impersonations", "authorization_codes", "audit_sinks", "tenants"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE {t} RENAME TO {t}_gone"))).execute(&db).await.unwrap();
    }
    oauthz_server::housekeeping::run_once(&state).await;
    for t in ["impersonations", "authorization_codes", "audit_sinks", "tenants"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE {t}_gone RENAME TO {t}"))).execute(&db).await.unwrap();
    }
    // A tenant whose retention fails is logged and skipped.
    sql("CREATE FUNCTION no_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$").await;
    sql("CREATE TRIGGER no_delete BEFORE DELETE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION no_delete()").await;
    oauthz_server::housekeeping::run_once(&state).await;
    sql("DROP TRIGGER no_delete ON audit_events").await;
    assert_eq!(count("SELECT count(*) FROM audit_events").await, events);
}
