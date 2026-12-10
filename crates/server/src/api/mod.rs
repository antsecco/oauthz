//! Management API (`/api/v1`).

mod actions;
mod analytics;
mod audit;
mod authz;
mod domains;
pub(crate) mod idps;
mod keys;
pub(crate) mod me;
mod members;
mod orgs;
mod principals;
pub(crate) mod projects;
mod registration_tokens;
mod roles;
mod scim_tokens;
mod setup_links;
mod system;
mod teams;
mod tenant;
mod users;

use axum::Router;
use serde::Deserialize as _;

use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .nest("/system", system::router())
        .merge(orgs::router())
        .merge(domains::router())
        .merge(principals::router())
        .merge(authz::router())
        .merge(audit::router())
        .merge(analytics::router())
        .merge(actions::router())
        .merge(users::router())
        .merge(projects::router())
        .merge(members::router())
        .merge(keys::router())
        .merge(me::router())
        .merge(tenant::router())
        .merge(teams::router())
        .merge(idps::router())
        .merge(scim_tokens::router())
        .merge(registration_tokens::router())
        .merge(setup_links::router())
        .merge(roles::router())
        .merge(crate::impersonation::api_router())
}

/// A principal (user or service account) from a zid.
pub(crate) fn principal_of(z: oauthz_zid::Zid) -> Result<oauthz_domain::Principal, crate::error::ApiError> {
    members::principal(z)
}

/// `?after=<id>&limit=<n>` on list endpoints. Responses carry `next`: the
/// cursor for the following page, or null at the end.
#[derive(Debug, Default, serde::Deserialize)]
pub(crate) struct Page {
    pub after: Option<String>,
    // A string in query strings: `#[serde(flatten)]` passes it on untyped.
    #[serde(default, deserialize_with = "number_or_string")]
    pub limit: Option<i64>,
}

fn number_or_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum N {
        Int(i64),
        Str(String),
    }
    match Option::<N>::deserialize(d)? {
        None => Ok(None),
        Some(N::Int(n)) => Ok(Some(n)),
        Some(N::Str(s)) if s.is_empty() => Ok(None),
        Some(N::Str(s)) => s.parse().map(Some).map_err(|_| serde::de::Error::custom("limit must be a number")),
    }
}

impl Page {
    pub const DEFAULT_LIMIT: i64 = 100;
    pub const MAX_LIMIT: i64 = 500;

    pub fn limit(&self) -> i64 {
        self.limit.unwrap_or(Self::DEFAULT_LIMIT).clamp(1, Self::MAX_LIMIT)
    }

    /// Collects one page of the rows the caller may see; see [`Pager`].
    pub fn pager<T>(&self) -> Pager<T> {
        let want = self.limit() as usize;
        Pager { want, batch: (want as i64 + 1).max(50), after: self.after.clone(), last_kept: None, out: Vec::new(), next: None, done: false }
    }

    /// A page of rows the caller may see in full: the cursor is the last
    /// row's id when the page is full.
    pub fn plain<T>(&self, mut rows: Vec<T>, id: impl Fn(&T) -> String) -> (Vec<T>, Option<String>) {
        let want = self.limit() as usize;
        if rows.len() > want {
            rows.truncate(want);
            let next = rows.last().map(&id);
            (rows, next)
        } else {
            (rows, None)
        }
    }

    /// The store query for [`Page::plain`]: one row more than a page.
    pub fn keyset(&self) -> oauthz_store::Keyset<'_> {
        oauthz_store::Keyset { after: self.after.as_deref(), limit: self.limit() + 1 }
    }
}

/// Pages through rows in id order from a cursor, keeping the visible ones,
/// until a page is full and one more visible row proves there is a next
/// page:
///
/// ```ignore
/// let mut p = page.pager();
/// while p.more() {
///     let rows = store::list(.., p.keyset()).await?;
///     let n = rows.len();
///     for r in rows {
///         let visible = check(&r).await?;
///         if !p.push(r.id.to_string(), r, visible) { break; }
///     }
///     p.fetched(n);
/// }
/// let (rows, next) = p.finish();
/// ```
pub(crate) struct Pager<T> {
    want: usize,
    batch: i64,
    after: Option<String>,
    last_kept: Option<String>,
    out: Vec<T>,
    next: Option<String>,
    done: bool,
}

impl<T> Pager<T> {
    pub fn more(&self) -> bool {
        !self.done
    }

    pub fn keyset(&self) -> oauthz_store::Keyset<'_> {
        oauthz_store::Keyset { after: self.after.as_deref(), limit: self.batch }
    }

    /// Offers the next row; false once the page is complete.
    pub fn push(&mut self, id: String, row: T, visible: bool) -> bool {
        if self.done {
            return false;
        }
        if visible {
            if self.out.len() == self.want {
                self.next = self.last_kept.take();
                self.done = true;
                return false;
            }
            self.out.push(row);
            self.last_kept = Some(id.clone());
        }
        self.after = Some(id);
        true
    }

    /// Ends a batch of `n` rows; a short batch is the end of the table.
    pub fn fetched(&mut self, n: usize) {
        if (n as i64) < self.batch {
            self.done = true;
        }
    }

    pub fn finish(self) -> (Vec<T>, Option<String>) {
        (self.out, self.next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_limits_parse_from_numbers_and_strings() {
        let page = |v: serde_json::Value| serde_json::from_value::<Page>(v);
        assert_eq!(page(serde_json::json!({"limit": 5})).unwrap().limit, Some(5));
        assert_eq!(page(serde_json::json!({"limit": "7"})).unwrap().limit, Some(7));
        assert_eq!(page(serde_json::json!({"limit": ""})).unwrap().limit, None);
        assert_eq!(page(serde_json::json!({"limit": null})).unwrap().limit, None);
        assert_eq!(page(serde_json::json!({})).unwrap().limit, None);
        assert!(page(serde_json::json!({"limit": "lots"})).unwrap_err().to_string().contains("limit must be a number"));
    }

    #[test]
    fn a_complete_page_takes_no_more_rows() {
        let mut p = Page { after: None, limit: Some(1) }.pager::<u8>();
        assert!(p.push("a".into(), 1, false), "hidden rows move the cursor only");
        assert!(p.push("b".into(), 2, true));
        assert!(!p.push("c".into(), 3, true), "the page is full");
        assert!(!p.more());
        assert!(!p.push("d".into(), 4, true), "and stays full");
        assert_eq!(p.finish(), (vec![2], Some("b".into())));

        // A full batch may have more rows behind it; a short one is the end.
        let mut p = Page { after: None, limit: Some(1) }.pager::<u8>();
        p.fetched(p.batch as usize);
        assert!(p.more());
        p.fetched(0);
        assert!(!p.more());
    }
}
