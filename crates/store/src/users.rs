//! Human users (unique per tenant) and their password credential.

use oauthz_domain::{User, UserState};
use oauthz_zid::{CredentialId, TenantId, UserId};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::audit::{AuditedTx, Event, EventType};
use crate::error::{Result, StoreError, id};

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    tenant_id: String,
    username: Option<String>,
    email: Option<String>,
    email_verified: bool,
    phone: Option<String>,
    phone_verified: bool,
    display_name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    locale: Option<String>,
    picture: Option<String>,
    state: String,
    metadata: Value,
    created_at: OffsetDateTime,
}

fn parse_state(s: &str) -> Result<UserState> {
    Ok(match s {
        "active" => UserState::Active,
        "locked" => UserState::Locked,
        "disabled" => UserState::Disabled,
        "pending" => UserState::Pending,
        o => return Err(StoreError::Corrupt(format!("user state {o:?}"))),
    })
}

impl TryFrom<Row> for User {
    type Error = StoreError;
    fn try_from(r: Row) -> Result<Self> {
        Ok(User {
            id: id(&r.id)?,
            tenant_id: id(&r.tenant_id)?,
            username: r.username,
            email: r.email,
            email_verified: r.email_verified,
            phone: r.phone,
            phone_verified: r.phone_verified,
            display_name: r.display_name,
            given_name: r.given_name,
            family_name: r.family_name,
            locale: r.locale,
            picture: r.picture,
            state: parse_state(&r.state)?,
            metadata: r.metadata,
            created_at: r.created_at,
        })
    }
}

const COLS: &str = "id, tenant_id, username::text, email::text, email_verified, phone, phone_verified, display_name, \
                    given_name, family_name, locale, picture, state, metadata, created_at";

#[derive(Debug, Default, serde::Deserialize)]
pub struct NewUser {
    pub username: Option<String>,
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    pub phone: Option<String>,
    pub display_name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub locale: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

fn validate(n: &NewUser) -> Result<()> {
    if n.username.is_none() && n.email.is_none() {
        return Err(StoreError::Invalid("a user needs a username or an email".into()));
    }
    if let Some(u) = &n.username
        && (u.is_empty() || u.len() > 128 || u.contains('@') || u.chars().any(char::is_whitespace))
    {
        return Err(StoreError::Invalid("username: 1-128 characters, no '@' or whitespace".into()));
    }
    if let Some(e) = &n.email
        && !(e.len() <= 254 && e.split_once('@').is_some_and(|(l, d)| !l.is_empty() && d.contains('.')))
    {
        return Err(StoreError::Invalid(format!("invalid email {e:?}")));
    }
    if n.metadata.as_ref().is_some_and(|m| !m.is_object()) {
        return Err(StoreError::Invalid("metadata must be a JSON object".into()));
    }
    Ok(())
}

/// Creates a user in the context tenant, optionally with an Argon2 PHC
/// password hash (hashing is the caller's job: it is CPU-heavy).
pub async fn create(tx: &mut AuditedTx, new: &NewUser, password_hash: Option<&str>) -> Result<User> {
    validate(new)?;
    let tenant_id = tx.ctx().tenant_id;
    let uid = UserId::generate();
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO users (id, tenant_id, username, email, email_verified, phone, display_name, given_name, family_name, locale, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING {COLS}"
    )))
    .bind(uid.to_string())
    .bind(tenant_id.to_string())
    .bind(&new.username)
    .bind(&new.email)
    .bind(new.email_verified)
    .bind(&new.phone)
    .bind(&new.display_name)
    .bind(&new.given_name)
    .bind(&new.family_name)
    .bind(&new.locale)
    .bind(new.metadata.clone().unwrap_or_else(|| json!({})))
    .fetch_one(tx.conn())
    .await?;
    let user = User::try_from(row)?;
    tx.record(
        Event::new(EventType::UserCreated)
            .resource(user.id)
            .data(json!({"username": user.username, "email": user.email})),
    );
    if let Some(h) = password_hash {
        set_password(tx, user.id, h).await?;
    }
    Ok(user)
}

/// Sets (replaces) a user's password hash.
pub async fn set_password(tx: &mut AuditedTx, user_id: UserId, phc: &str) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id;
    sqlx::query(
        "INSERT INTO credentials (id, tenant_id, user_id, kind, data) VALUES ($1, $2, $3, 'password', $4)
         ON CONFLICT (user_id) WHERE kind = 'password' DO UPDATE SET data = EXCLUDED.data, created_at = now()",
    )
    .bind(CredentialId::generate().to_string())
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .bind(json!({"phc": phc}))
    .execute(tx.conn())
    .await?;
    tx.record(Event::new(EventType::CredentialAdded).resource(user_id).data(json!({"kind": "password"})));
    Ok(())
}

pub async fn get(pool: &PgPool, tenant_id: TenantId, user_id: UserId) -> Result<User> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM users WHERE id = $1 AND tenant_id = $2")))
        .bind(user_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(pool)
        .await?
        .try_into()
}

pub async fn list(pool: &PgPool, tenant_id: TenantId, limit: i64) -> Result<Vec<User>> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM users WHERE tenant_id = $1 ORDER BY created_at LIMIT $2")))
        .bind(tenant_id.to_string())
        .bind(limit.clamp(1, 1000))
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(User::try_from)
        .collect()
}

/// Finds a user by username, or by verified email, and returns it with its
/// password hash (if it has one).
pub async fn find_for_login(pool: &PgPool, tenant_id: TenantId, login: &str) -> Result<Option<(User, Option<String>)>> {
    let filter = if login.contains('@') { "email = $2 AND email_verified" } else { "username = $2" };
    let Some(row) = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM users WHERE tenant_id = $1 AND {filter}")))
        .bind(tenant_id.to_string())
        .bind(login)
        .fetch_optional(pool)
        .await?
    else {
        return Ok(None);
    };
    let user = User::try_from(row)?;
    let phc: Option<(Value,)> = sqlx::query_as("SELECT data FROM credentials WHERE user_id = $1 AND kind = 'password'")
        .bind(user.id.to_string())
        .fetch_optional(pool)
        .await?;
    let phc = phc.and_then(|(d,)| d.get("phc").and_then(Value::as_str).map(str::to_owned));
    Ok(Some((user, phc)))
}
