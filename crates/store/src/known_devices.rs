//! Known devices: the browsers a user has signed in from, recognised by a
//! random cookie of which only the hash is stored.

use oauthz_zid::{DeviceId, TenantId, UserId};
use serde::Serialize;
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, id};

/// A known device as the user sees it (never the cookie hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KnownDevice {
    pub id: DeviceId,
    pub network: Option<String>,
    pub user_agent: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
}

/// What the risk signals need to know about a user's devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Familiarity {
    /// The user has any known device.
    pub any: bool,
    /// This browser's cookie belongs to one of them.
    pub device: bool,
    /// One of them last signed in from this network.
    pub network: bool,
}

/// How familiar this browser and network are for the user.
pub async fn familiarity(pool: &PgPool, tenant_id: TenantId, user_id: UserId, cookie_hash: Option<&[u8; 32]>, network: Option<&str>) -> Result<Familiarity> {
    let (any, device, net): (bool, bool, bool) = sqlx::query_as(
        "SELECT count(*) > 0,
                coalesce(bool_or(cookie_hash = $3), false),
                coalesce(bool_or(network = $4), false)
           FROM known_devices WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .bind(cookie_hash.map(|h| h.as_slice()))
    .bind(network)
    .fetch_one(pool)
    .await?;
    Ok(Familiarity { any, device, network: net })
}

/// Records a sign-in from this browser: refreshes a known device, or adds
/// it (audited). Returns whether the device is new.
pub async fn remember(tx: &mut AuditedTx, user_id: UserId, cookie_hash: &[u8; 32], network: Option<&str>, user_agent: Option<&str>) -> Result<bool> {
    let tenant_id = tx.ctx().tenant_id;
    let user_agent = user_agent.map(|u| u.chars().take(256).collect::<String>());
    let new_id = DeviceId::generate();
    let (row_id, inserted): (String, bool) = sqlx::query_as(
        "INSERT INTO known_devices (id, tenant_id, user_id, cookie_hash, network, user_agent) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (user_id, cookie_hash) DO UPDATE SET network = EXCLUDED.network, user_agent = EXCLUDED.user_agent, last_seen = now()
         RETURNING id, (xmax = 0)",
    )
    .bind(new_id.to_string())
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .bind(cookie_hash.as_slice())
    .bind(network)
    .bind(user_agent.as_deref())
    .fetch_one(tx.conn())
    .await?;
    if inserted {
        let device: DeviceId = id(&row_id)?;
        tx.record(Event::new(EventType::DeviceAdded).resource(user_id).data(json!({"device_id": device, "network": network})));
    }
    Ok(inserted)
}

/// A `known_devices` row as listed: id, network, user agent, first and last seen.
type Row = (String, Option<String>, Option<String>, OffsetDateTime, OffsetDateTime);

/// The user's known devices, most recently used first.
pub async fn list(pool: &PgPool, tenant_id: TenantId, user_id: UserId) -> Result<Vec<KnownDevice>> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, network, user_agent, first_seen, last_seen FROM known_devices
          WHERE tenant_id = $1 AND user_id = $2 ORDER BY last_seen DESC, id",
    )
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|(i, network, user_agent, first_seen, last_seen)| Ok(KnownDevice { id: id(&i)?, network, user_agent, first_seen, last_seen }))
        .collect()
}

/// Removes one of the user's known devices (audited). Returns false if the
/// user has no such device.
pub async fn remove(tx: &mut AuditedTx, user_id: UserId, device: DeviceId) -> Result<bool> {
    let tenant_id = tx.ctx().tenant_id;
    let n = sqlx::query("DELETE FROM known_devices WHERE id = $1 AND tenant_id = $2 AND user_id = $3")
        .bind(device.to_string())
        .bind(tenant_id.to_string())
        .bind(user_id.to_string())
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n > 0 {
        tx.record(Event::new(EventType::DeviceRemoved).resource(user_id).data(json!({"device_id": device})));
    }
    Ok(n > 0)
}
