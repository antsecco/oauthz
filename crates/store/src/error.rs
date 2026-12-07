#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid: {0}")]
    Invalid(String),
    /// A mutating transaction was committed without recording an audit event.
    #[error("refusing to commit a mutation without an audit event")]
    Unaudited,
    #[error("corrupt data in database: {0}")]
    Corrupt(String),
    #[error(transparent)]
    Crypto(#[from] oauthz_domain::crypto::CryptoError),
    #[error(transparent)]
    Db(sqlx::Error),
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        match &e {
            sqlx::Error::RowNotFound => StoreError::NotFound,
            sqlx::Error::Database(d) if d.code().as_deref() == Some("23505") => {
                StoreError::Conflict(d.constraint().map_or_else(|| d.message().to_owned(), |c| format!("{c} already exists")))
            }
            sqlx::Error::Database(d) if d.code().as_deref() == Some("23503") => {
                StoreError::Invalid(format!("referenced resource does not exist ({})", d.constraint().unwrap_or("fk")))
            }
            _ => StoreError::Db(e),
        }
    }
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// Converts a database error, putting a unique violation in the caller's words.
pub(crate) fn conflict_as(msg: impl FnOnce() -> String) -> impl FnOnce(sqlx::Error) -> StoreError {
    move |e| match StoreError::from(e) {
        StoreError::Conflict(_) => StoreError::Conflict(msg()),
        other => other,
    }
}

/// Parses an id read from the database.
pub(crate) fn id<T: std::str::FromStr>(s: &str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    s.parse().map_err(|e: T::Err| StoreError::Corrupt(format!("{s:?}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_as_keeps_other_errors() {
        assert!(matches!(conflict_as(|| "taken".into())(sqlx::Error::RowNotFound), StoreError::NotFound));
        assert!(matches!(conflict_as(|| "taken".into())(sqlx::Error::PoolTimedOut), StoreError::Db(_)));
    }
}
