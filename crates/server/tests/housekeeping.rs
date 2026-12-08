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

    let rename = |from: &'static str, to: &'static str| {
        let db = db.clone();
        async move {
            sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE {from} RENAME TO {to}"))).execute(&db).await.unwrap();
        }
    };
    let tenant_events = "SELECT count(*) FROM audit_events WHERE tenant_id IS NOT NULL";

    // Each step fails on its own: housekeeping logs it and the steps after
    // it still run.
    // Ending impersonations fails; the purge still runs.
    sql("INSERT INTO used_jtis (jti_hash, expires_at) VALUES ('\\x02', now() - interval '1 minute')").await;
    rename("impersonations", "impersonations_gone").await;
    oauthz_server::housekeeping::run_once(&state).await;
    rename("impersonations_gone", "impersonations").await;
    assert_eq!(count("SELECT count(*) FROM used_jtis").await, 0, "the purge ran after impersonations failed");
    // The purge fails; this instance's sinks are still registered.
    sql("DELETE FROM audit_sinks").await;
    rename("authorization_codes", "authorization_codes_gone").await;
    oauthz_server::housekeeping::run_once(&state).await;
    rename("authorization_codes_gone", "authorization_codes").await;
    assert_eq!(count("SELECT count(*) FROM audit_sinks WHERE name = 'out'").await, 1, "sinks were registered after the purge failed");
    // A tenant whose retention fails is logged and skipped.
    sql("UPDATE tenants SET settings = settings || '{\"audit_retention_days\": 0}'").await;
    let before = count(tenant_events).await;
    assert!(before > 0, "the tenant has events to keep");
    sql("CREATE FUNCTION no_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$").await;
    sql("CREATE TRIGGER no_delete BEFORE DELETE ON audit_events FOR EACH STATEMENT EXECUTE FUNCTION no_delete()").await;
    oauthz_server::housekeeping::run_once(&state).await;
    sql("DROP TRIGGER no_delete ON audit_events").await;
    assert_eq!(count(tenant_events).await, before, "the failed retention changed nothing");
    // Registering and expiring sinks fail; retention still runs.
    rename("audit_sinks", "audit_sinks_gone").await;
    oauthz_server::housekeeping::run_once(&state).await;
    rename("audit_sinks_gone", "audit_sinks").await;
    assert_eq!(count(tenant_events).await, 0, "retention ran after the sink steps failed");
    // Listing tenants fails: the last step, logged and skipped.
    rename("tenants", "tenants_gone").await;
    oauthz_server::housekeeping::run_once(&state).await;
    rename("tenants_gone", "tenants").await;
}
