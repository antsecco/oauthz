//! Accepting an invitation: the invited user sets their password with the
//! single-use token from the emailed link. The token is 256 random bits, so
//! guessing one is infeasible; it is consumed atomically on success.

use axum::Json;
use axum::extract::State;
use oauthz_domain::UserState;
use oauthz_store::{Actor, ActorKind, AuditCtx, AuditedTx, Event, EventType};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Meta;
use crate::error::ApiError;
use crate::oauth::hash;
use crate::state::AppState;
use crate::tenancy::Tenancy;

#[derive(Deserialize)]
pub struct Accept {
    token: String,
    password: String,
}

fn invalid() -> ApiError {
    ApiError::bad_request("this invitation is invalid, expired or already used")
}

pub async fn accept(State(s): State<AppState>, t: Tenancy, Meta(meta): Meta, Json(req): Json<Accept>) -> Result<Json<Value>, ApiError> {
    crate::passwords::check(&s, t.tenant_id, &req.password).await?;
    let phc = s.hash_password(req.password).await?;
    let token_hash = hash(&req.token);
    let audit = AuditCtx { tenant_id: t.tenant_id, actor: Actor::anonymous(), meta: meta.clone() };
    let mut tx = AuditedTx::begin(&s.db, audit).await?;
    let Some((iid, user_id)) = oauthz_store::invitations::redeem(tx.conn(), t.tenant_id, &token_hash).await? else {
        return Err(invalid());
    };
    let user = oauthz_store::users::get(&s.db, t.tenant_id, user_id).await?;
    if user.state != UserState::Active {
        return Err(invalid());
    }
    tx.ctx_mut().actor = Actor { kind: ActorKind::User, id: Some(user_id.into()), cred_id: None, impersonator: None };
    oauthz_store::users::set_password(&mut tx, user_id, &phc).await?;
    oauthz_store::users::set_verified(&mut tx, user_id, true, false).await?;
    sqlx::query("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1").bind(user_id.to_string()).execute(tx.conn()).await?;
    tx.record(Event::new(EventType::InvitationAccepted).resource(user_id).data(json!({"invitation_id": iid})));
    tx.commit().await?;
    Ok(Json(json!({"status": "accepted", "login": user.email.or(user.username)})))
}
