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

    /// A unique violation as Postgres reports it.
    #[derive(Debug)]
    struct UniqueViolation;
    impl std::fmt::Display for UniqueViolation {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("duplicate key")
        }
    }
    impl std::error::Error for UniqueViolation {}
    impl sqlx::error::DatabaseError for UniqueViolation {
        fn message(&self) -> &str {
            "duplicate key"
        }
        fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
            Some("23505".into())
        }
        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::UniqueViolation
        }
    }

    #[test]
    fn conflicts_are_put_in_the_callers_words() {
        let reworded = conflict_as(String::new)(sqlx::Error::Database(Box::new(UniqueViolation)));
        assert!(matches!(reworded, StoreError::Conflict(m) if m.is_empty()));
        // The stand-in behaves as sqlx expects of a database error.
        let mut e = UniqueViolation;
        assert_eq!(e.to_string(), "duplicate key");
        assert!(matches!(sqlx::error::DatabaseError::kind(&e), sqlx::error::ErrorKind::UniqueViolation));
        assert_eq!(sqlx::error::DatabaseError::as_error(&e).to_string(), "duplicate key");
        assert_eq!(sqlx::error::DatabaseError::as_error_mut(&mut e).to_string(), "duplicate key");
        assert_eq!(sqlx::error::DatabaseError::into_error(Box::new(e)).to_string(), "duplicate key");
    }

    #[test]
    fn ids_that_do_not_parse_are_corrupt() {
        let _ = oauthz_zid::init_region("test1");
        assert!(matches!(id::<oauthz_zid::UserId>("not an id"), Err(StoreError::Corrupt(m)) if m.contains("not an id")));
    }

    #[test]
    fn conflict_as_keeps_other_errors() {
        assert!(matches!(conflict_as(String::new)(sqlx::Error::RowNotFound), StoreError::NotFound));
        assert!(matches!(conflict_as(String::new)(sqlx::Error::PoolTimedOut), StoreError::Db(_)));
    }
}
