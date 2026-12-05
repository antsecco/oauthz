//! Objects, subjects and relationship tuples.
//!
//! Textual forms:
//!
//! ```text
//! object   = <type> ":" <id>                       org:zid:eu1:org:01j…
//! subject  = object | object "#" relation | <type> ":*"
//! tuple    = object "#" relation "@" subject
//! ```
//!
//! The id is everything after the first `:` (so zids, which contain colons,
//! can be used as ids directly) and must not contain `#` or `@`.

use std::fmt;
use std::str::FromStr;

use oauthz_zid::Zid;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Wildcard id: `user:*` matches every object of type `user`.
pub const WILDCARD: &str = "*";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {what} {input:?}: {reason}")]
pub struct ParseError {
    pub what: &'static str,
    pub input: String,
    pub reason: &'static str,
}

fn perr(what: &'static str, input: &str, reason: &'static str) -> ParseError {
    ParseError {
        what,
        input: input.to_owned(),
        reason,
    }
}

pub(crate) fn valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// A typed object, e.g. `org:zid:eu1:org:01j…` or `document:readme`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectRef {
    pub object_type: String,
    pub id: String,
}

impl ObjectRef {
    pub fn new(object_type: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            object_type: object_type.into(),
            id: id.into(),
        }
    }

    /// Platform objects use their zid as id and the zid kind as type.
    pub fn from_zid(z: impl Into<Zid>) -> Self {
        let z = z.into();
        Self::new(z.kind().as_str(), z.to_string())
    }

    pub fn is_wildcard(&self) -> bool {
        self.id == WILDCARD
    }

    /// Subject `self#relation`.
    pub fn userset(&self, relation: impl Into<String>) -> SubjectRef {
        SubjectRef {
            object: self.clone(),
            relation: Some(relation.into()),
        }
    }

    /// Subject `self` (a concrete subject).
    pub fn subject(&self) -> SubjectRef {
        SubjectRef {
            object: self.clone(),
            relation: None,
        }
    }
}

impl fmt::Display for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.object_type, self.id)
    }
}

impl FromStr for ObjectRef {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let (t, id) = s
            .split_once(':')
            .ok_or_else(|| perr("object", s, "missing ':'"))?;
        if !valid_ident(t) {
            return Err(perr("object", s, "bad type name"));
        }
        if id.is_empty() || id.contains(['#', '@']) {
            return Err(perr("object", s, "bad id"));
        }
        Ok(Self::new(t, id))
    }
}

/// The subject of a tuple: a concrete object (`user:alice`), a wildcard
/// (`user:*`) or a userset (`team:eng#member`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SubjectRef {
    pub object: ObjectRef,
    pub relation: Option<String>,
}

impl SubjectRef {
    pub fn is_userset(&self) -> bool {
        self.relation.is_some()
    }
}

impl From<ObjectRef> for SubjectRef {
    fn from(o: ObjectRef) -> Self {
        o.subject()
    }
}

impl fmt::Display for SubjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.relation {
            Some(r) => write!(f, "{}#{}", self.object, r),
            None => write!(f, "{}", self.object),
        }
    }
}

impl FromStr for SubjectRef {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        match s.split_once('#') {
            Some((o, r)) => {
                if !valid_ident(r) {
                    return Err(perr("subject", s, "bad relation name"));
                }
                let object: ObjectRef = o.parse()?;
                if object.is_wildcard() {
                    return Err(perr("subject", s, "wildcard cannot have a relation"));
                }
                Ok(Self {
                    object,
                    relation: Some(r.to_owned()),
                })
            }
            None => Ok(Self {
                object: s.parse()?,
                relation: None,
            }),
        }
    }
}

/// `object#relation@subject`
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tuple {
    pub object: ObjectRef,
    pub relation: String,
    pub subject: SubjectRef,
}

impl Tuple {
    pub fn new(
        object: ObjectRef,
        relation: impl Into<String>,
        subject: impl Into<SubjectRef>,
    ) -> Self {
        Self {
            object,
            relation: relation.into(),
            subject: subject.into(),
        }
    }
}

impl fmt::Display for Tuple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}@{}", self.object, self.relation, self.subject)
    }
}

impl FromStr for Tuple {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Self, ParseError> {
        let (lhs, subject) = s
            .split_once('@')
            .ok_or_else(|| perr("tuple", s, "missing '@'"))?;
        let (object, relation) = lhs
            .split_once('#')
            .ok_or_else(|| perr("tuple", s, "missing '#'"))?;
        if !valid_ident(relation) {
            return Err(perr("tuple", s, "bad relation name"));
        }
        let object: ObjectRef = object.parse()?;
        if object.is_wildcard() {
            return Err(perr("tuple", s, "object cannot be a wildcard"));
        }
        Ok(Self {
            object,
            relation: relation.to_owned(),
            subject: subject.parse()?,
        })
    }
}

macro_rules! string_serde {
    ($($t:ty),*) => {$(
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(self) }
        }
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    )*};
}
string_serde!(ObjectRef, SubjectRef, Tuple);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tuples() {
        let t: Tuple = "org:zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna#admin@team:zid:eu1:team:01jexk2q8m4w7v3h9t5r6c0bnb#member"
            .parse()
            .unwrap();
        assert_eq!(t.object.object_type, "org");
        assert_eq!(t.object.id, "zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna");
        assert_eq!(t.relation, "admin");
        assert_eq!(t.subject.relation.as_deref(), Some("member"));
        assert_eq!(t.to_string().parse::<Tuple>().unwrap(), t);

        let w: Tuple = "document:readme#viewer@user:*".parse().unwrap();
        assert!(w.subject.object.is_wildcard());

        for bad in [
            "doc:a#viewer",
            "doc:a@user:b",
            "doc#viewer@user:b",
            "doc:*#viewer@user:b",
            "doc:a#viewer@user:*#member",
            "Doc:a#v@user:b",
        ] {
            assert!(bad.parse::<Tuple>().is_err(), "{bad}");
        }
    }
}
