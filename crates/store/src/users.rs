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
    tx.record(Event::new(EventType::UserCreated).resource(user.id).data(json!({"username": user.username, "email": user.email})));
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

/// Finds a user by username, or by verified email, and returns it with its
/// password hash (if it has one).
pub async fn find_for_login(pool: &PgPool, tenant_id: TenantId, login: &str) -> Result<Option<(User, Option<String>)>> {
    find_login(pool, tenant_id, login, true).await
}

/// A password proves control of the account independently of email verification.
pub async fn find_for_password_login(pool: &PgPool, tenant_id: TenantId, login: &str) -> Result<Option<(User, Option<String>)>> {
    find_login(pool, tenant_id, login, false).await
}

async fn find_login(pool: &PgPool, tenant_id: TenantId, login: &str, verified_email_only: bool) -> Result<Option<(User, Option<String>)>> {
    // `email` is CITEXT, but a bound parameter arrives as TEXT and would turn
    // the comparison into a case-sensitive one: cast it back.
    let filter = match (login.contains('@'), verified_email_only) {
        (true, true) => "email = $2::citext AND email_verified",
        (true, false) => "email = $2::citext",
        (false, _) => "username = $2",
    };
    // `filter` is one of the constants above.
    let Some(row) = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM users WHERE tenant_id = $1 AND {filter}")))
        .bind(tenant_id.to_string())
        .bind(login)
        .fetch_optional(pool)
        .await?
    else {
        return Ok(None);
    };
    let user = User::try_from(row)?;
    let phc = password_hash(pool, user.id).await?;
    Ok(Some((user, phc)))
}

/// Partial update of a user's profile. `None` leaves a field unchanged;
/// `Some(None)` clears it.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserPatch {
    #[serde(default, deserialize_with = "crate::double_option")]
    pub username: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub email: Option<Option<String>>,
    pub email_verified: Option<bool>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub phone: Option<Option<String>>,
    pub phone_verified: Option<bool>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub given_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub family_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub locale: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    pub picture: Option<Option<String>>,
    pub metadata: Option<Value>,
}

impl UserPatch {
    /// Only the fields a user may change about themselves.
    pub fn self_service(&self) -> bool {
        self.username.is_none()
            && self.email.is_none()
            && self.email_verified.is_none()
            && self.phone.is_none()
            && self.phone_verified.is_none()
            && self.metadata.is_none()
    }
}

pub async fn update(tx: &mut AuditedTx, user_id: UserId, p: &UserPatch) -> Result<User> {
    let tenant_id = tx.ctx().tenant_id;
    let cur = get_conn(tx.conn(), tenant_id, user_id).await?;
    let pick = |patch: &Option<Option<String>>, cur: &Option<String>| match patch {
        Some(v) => v.clone().filter(|s| !s.trim().is_empty()),
        None => cur.clone(),
    };
    let metadata = p.metadata.clone().unwrap_or(cur.metadata.clone());
    let new = NewUser {
        username: pick(&p.username, &cur.username),
        email: pick(&p.email, &cur.email),
        email_verified: p.email_verified.unwrap_or(cur.email_verified),
        phone: pick(&p.phone, &cur.phone),
        display_name: pick(&p.display_name, &cur.display_name),
        given_name: pick(&p.given_name, &cur.given_name),
        family_name: pick(&p.family_name, &cur.family_name),
        locale: pick(&p.locale, &cur.locale),
        metadata: Some(metadata.clone()),
    };
    validate(&new)?;
    // Changing the address un-verifies it unless the caller says otherwise.
    let email_verified = if new.email != cur.email && p.email_verified.is_none() { false } else { new.email_verified };
    let phone_verified = match p.phone_verified {
        Some(v) => v,
        None if new.phone != cur.phone => false,
        None => cur.phone_verified,
    };
    let picture = pick(&p.picture, &cur.picture);
    let row: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE users SET username = $3, email = $4, email_verified = $5, phone = $6, phone_verified = $7,
                display_name = $8, given_name = $9, family_name = $10, locale = $11, picture = $12, metadata = $13,
                updated_at = now()
          WHERE id = $1 AND tenant_id = $2 RETURNING {COLS}"
    )))
    .bind(user_id.to_string())
    .bind(tenant_id.to_string())
    .bind(&new.username)
    .bind(&new.email)
    .bind(email_verified)
    .bind(&new.phone)
    .bind(phone_verified)
    .bind(&new.display_name)
    .bind(&new.given_name)
    .bind(&new.family_name)
    .bind(&new.locale)
    .bind(&picture)
    .bind(&metadata)
    .fetch_one(tx.conn())
    .await?;
    let user = User::try_from(row)?;
    let changed: Vec<&str> = [
        ("username", p.username.is_some()),
        ("email", p.email.is_some() || p.email_verified.is_some()),
        ("phone", p.phone.is_some() || p.phone_verified.is_some()),
        ("profile", p.display_name.is_some() || p.given_name.is_some() || p.family_name.is_some() || p.locale.is_some() || p.picture.is_some()),
        ("metadata", p.metadata.is_some()),
    ]
    .into_iter()
    .filter_map(|(k, c)| c.then_some(k))
    .collect();
    tx.record(Event::new(EventType::UserUpdated).resource(user.id).data(json!({"changed": changed})));
    Ok(user)
}

async fn get_conn(conn: &mut sqlx::PgConnection, tenant_id: TenantId, user_id: UserId) -> Result<User> {
    sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM users WHERE id = $1 AND tenant_id = $2 FOR UPDATE")))
        .bind(user_id.to_string())
        .bind(tenant_id.to_string())
        .fetch_one(conn)
        .await?
        .try_into()
}

pub fn state_str(s: UserState) -> &'static str {
    match s {
        UserState::Active => "active",
        UserState::Locked => "locked",
        UserState::Disabled => "disabled",
        UserState::Pending => "pending",
    }
}

/// Changes a user's state; leaving `active` ends all their sessions.
pub async fn set_state(tx: &mut AuditedTx, user_id: UserId, state: UserState) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id;
    let n = sqlx::query("UPDATE users SET state = $3, failed_logins = 0, locked_until = NULL, updated_at = now() WHERE id = $1 AND tenant_id = $2")
        .bind(user_id.to_string())
        .bind(tenant_id.to_string())
        .bind(state_str(state))
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    if state != UserState::Active {
        end_all_sessions(tx, user_id).await?;
    }
    let ty = if state == UserState::Locked { EventType::UserLocked } else { EventType::UserUpdated };
    tx.record(Event::new(ty).resource(user_id).data(json!({"state": state_str(state)})));
    Ok(())
}

/// Revokes every live session (and refresh token bound to one) of a user.
pub async fn end_all_sessions(tx: &mut AuditedTx, user_id: UserId) -> Result<u64> {
    let tenant_id = tx.ctx().tenant_id;
    let ids = crate::oauth::user_session_ids(tx.conn(), tenant_id, user_id).await?;
    for sid in &ids {
        crate::oauth::revoke_session(tx.conn(), tenant_id, *sid).await?;
    }
    // Also refresh tokens issued without a session (should not exist for users).
    sqlx::query("UPDATE refresh_tokens SET revoked_at = now() WHERE tenant_id = $1 AND subject_id = $2 AND revoked_at IS NULL")
        .bind(tenant_id.to_string())
        .bind(user_id.to_string())
        .execute(tx.conn())
        .await?;
    if !ids.is_empty() {
        tx.record(Event::new(EventType::LoggedOut).resource(user_id).data(json!({"sessions": ids.len(), "reason": "all_sessions_ended"})));
    }
    Ok(ids.len() as u64)
}

pub async fn delete(tx: &mut AuditedTx, user_id: UserId) -> Result<()> {
    let tenant_id = tx.ctx().tenant_id;
    let n = sqlx::query("DELETE FROM users WHERE id = $1 AND tenant_id = $2")
        .bind(user_id.to_string())
        .bind(tenant_id.to_string())
        .execute(tx.conn())
        .await?
        .rows_affected();
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    // Relationships and memberships naming the user.
    sqlx::query(
        "DELETE FROM relation_tuples WHERE tenant_id = $1 AND ((subject_type = 'user' AND subject_id = $2) OR (object_type = 'user' AND object_id = $2))",
    )
    .bind(tenant_id.to_string())
    .bind(user_id.to_string())
    .execute(tx.conn())
    .await?;
    sqlx::query("DELETE FROM memberships WHERE tenant_id = $1 AND principal_id = $2")
        .bind(tenant_id.to_string())
        .bind(user_id.to_string())
        .execute(tx.conn())
        .await?;
    sqlx::query("DELETE FROM personal_access_tokens WHERE tenant_id = $1 AND owner_id = $2")
        .bind(tenant_id.to_string())
        .bind(user_id.to_string())
        .execute(tx.conn())
        .await?;
    tx.record(Event::new(EventType::UserDeleted).resource(user_id));
    Ok(())
}

/// Lockout state for a user (failed attempts, lock deadline).
pub async fn lockout_state(pool: &PgPool, user_id: UserId) -> Result<(i32, Option<OffsetDateTime>)> {
    Ok(sqlx::query_as("SELECT failed_logins, locked_until FROM users WHERE id = $1").bind(user_id.to_string()).fetch_one(pool).await?)
}

/// Counts a failed sign-in; locks the account for `lock_secs(failures)`
/// (decided by the caller via `oauthz_logic::lockout`). Returns the new count.
pub async fn record_failure(pool: &PgPool, user_id: UserId, lock: impl Fn(i32) -> i64) -> Result<i32> {
    let mut tx = pool.begin().await?;
    let (n,): (i32,) = sqlx::query_as("UPDATE users SET failed_logins = failed_logins + 1 WHERE id = $1 RETURNING failed_logins")
        .bind(user_id.to_string())
        .fetch_one(&mut *tx)
        .await?;
    let secs = lock(n);
    if secs > 0 {
        sqlx::query("UPDATE users SET locked_until = now() + make_interval(secs => $2) WHERE id = $1")
            .bind(user_id.to_string())
            .bind(secs as f64)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(n)
}

pub async fn record_success(conn: &mut sqlx::PgConnection, user_id: UserId) -> Result<()> {
    sqlx::query("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = now() WHERE id = $1").bind(user_id.to_string()).execute(conn).await?;
    Ok(())
}

/// Does any account of the tenant hold this email, verified or not?
pub async fn email_in_use(pool: &PgPool, tenant_id: TenantId, email: &str) -> Result<bool> {
    let r: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM users WHERE tenant_id = $1 AND email = $2::citext LIMIT 1")
        .bind(tenant_id.to_string())
        .bind(email)
        .fetch_optional(pool)
        .await?;
    Ok(r.is_some())
}

/// Finds a user by login name (username or verified email), without the password.
pub async fn find_by_login(pool: &PgPool, tenant_id: TenantId, login: &str) -> Result<Option<User>> {
    Ok(find_for_login(pool, tenant_id, login).await?.map(|(u, _)| u))
}

/// The current password hash, if any.
pub async fn password_hash(pool: &PgPool, user_id: UserId) -> Result<Option<String>> {
    let r: Option<(Value,)> =
        sqlx::query_as("SELECT data FROM credentials WHERE user_id = $1 AND kind = 'password'").bind(user_id.to_string()).fetch_optional(pool).await?;
    Ok(r.and_then(|(d,)| d.get("phc").and_then(Value::as_str).map(str::to_owned)))
}

pub async fn set_verified(tx: &mut AuditedTx, user_id: UserId, email: bool, phone: bool) -> Result<()> {
    sqlx::query("UPDATE users SET email_verified = email_verified OR $2, phone_verified = phone_verified OR $3, updated_at = now() WHERE id = $1")
        .bind(user_id.to_string())
        .bind(email)
        .bind(phone)
        .execute(tx.conn())
        .await?;
    tx.record(Event::new(EventType::UserUpdated).resource(user_id).data(json!({"verified": if email {"email"} else {"phone"}})));
    Ok(())
}

/// Users of the tenant matching `q` (username, email or name), paginated.
pub async fn search(pool: &PgPool, tenant_id: TenantId, q: Option<&str>, limit: i64, offset: i64) -> Result<(Vec<User>, i64)> {
    let pat = q.map(|q| format!("%{}%", q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")));
    let filter = "tenant_id = $1 AND ($2::text IS NULL OR username::text ILIKE $2 OR email::text ILIKE $2 OR display_name ILIKE $2)";
    let (total,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM users WHERE {filter}")))
        .bind(tenant_id.to_string())
        .bind(&pat)
        .fetch_one(pool)
        .await?;
    let users = sqlx::query_as::<_, Row>(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM users WHERE {filter} ORDER BY created_at LIMIT $3 OFFSET $4")))
        .bind(tenant_id.to_string())
        .bind(&pat)
        .bind(limit.clamp(1, 500))
        .bind(offset.max(0))
        .fetch_all(pool)
        .await?;
    Ok((users.into_iter().map(User::try_from).collect::<Result<_>>()?, total))
}

/// Attributes SCIM clients filter users by (`attr eq "value"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimAttr {
    UserName,
    ExternalId,
    Email,
}

/// Users for SCIM listing: optionally only members of `org`, optionally
/// matching one equality filter; `start` is 0-based. Returns the page and
/// the total number of matches.
pub async fn scim_query(
    pool: &PgPool,
    tenant_id: TenantId,
    org: Option<oauthz_zid::OrgId>,
    filter: Option<(ScimAttr, &str)>,
    start: i64,
    count: i64,
) -> Result<(Vec<User>, i64)> {
    let cond = match filter.map(|f| f.0) {
        None => "TRUE",
        // userName is the username, or the email for users without one.
        Some(ScimAttr::UserName) => "(username = $3::citext OR (username IS NULL AND email = $3::citext))",
        Some(ScimAttr::ExternalId) => "external_id = $3",
        Some(ScimAttr::Email) => "email = $3::citext",
    };
    let base = format!(
        "FROM users WHERE tenant_id = $1
           AND ($2::text IS NULL OR id IN (SELECT principal_id FROM memberships WHERE org_id = $2))
           AND {cond}"
    );
    let value = filter.map(|f| f.1).unwrap_or("");
    let (total,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT count(*) {base}")))
        .bind(tenant_id.to_string())
        .bind(org.map(|o| o.to_string()))
        .bind(value)
        .fetch_one(pool)
        .await?;
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} {base} ORDER BY created_at, id LIMIT $4 OFFSET $5")))
        .bind(tenant_id.to_string())
        .bind(org.map(|o| o.to_string()))
        .bind(value)
        .bind(count.clamp(0, 500))
        .bind(start.max(0))
        .fetch_all(pool)
        .await?;
    Ok((rows.into_iter().map(User::try_from).collect::<Result<_>>()?, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_round_trip() {
        for st in [UserState::Active, UserState::Locked, UserState::Disabled, UserState::Pending] {
            assert_eq!(parse_state(state_str(st)).unwrap(), st);
        }
        assert!(matches!(parse_state("frozen"), Err(StoreError::Corrupt(_))));
    }
}
