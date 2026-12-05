//! Email invitations: a single-use, expiring link that lets a user set
//! their password. Only the token's hash is stored.

use oauthz_zid::{InvitationId, TenantId, UserId};
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, id};

/// Records a new invitation (revoking earlier pending ones of the user).
pub async fn create(tx: &mut AuditedTx, user_id: UserId, token_hash: &[u8; 32], expires_at: OffsetDateTime) -> Result<InvitationId> {
    let tenant_id = tx.ctx().tenant_id;
    let iid = InvitationId::generate();
    sqlx::query("UPDATE invitations SET revoked_at = now() WHERE user_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL")
        .bind(user_id.to_string())
        .execute(tx.conn())
        .await?;
    sqlx::query("INSERT INTO invitations (id, tenant_id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(iid.to_string())
        .bind(tenant_id.to_string())
        .bind(user_id.to_string())
        .bind(token_hash.as_slice())
        .bind(expires_at)
        .execute(tx.conn())
        .await?;
    tx.record(Event::new(EventType::UserInvited).resource(user_id).data(json!({"invitation_id": iid, "expires_at": expires_at})));
    Ok(iid)
}

/// Consumes a live invitation; its user, or `None` if the token is unknown,
/// expired, revoked or already used.
pub async fn redeem(conn: &mut PgConnection, tenant_id: TenantId, token_hash: &[u8; 32]) -> Result<Option<(InvitationId, UserId)>> {
    let r: Option<(String, String)> = sqlx::query_as(
        "UPDATE invitations SET accepted_at = now()
          WHERE token_hash = $1 AND tenant_id = $2 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()
          RETURNING id, user_id",
    )
    .bind(token_hash.as_slice())
    .bind(tenant_id.to_string())
    .fetch_optional(conn)
    .await?;
    r.map(|(i, u)| Ok((id(&i)?, id(&u)?))).transpose()
}
