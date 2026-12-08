//! Authorization schema: object types, their relations and rewrite rules.
//!
//! Schemas are written in a small DSL (similar to OpenFGA's):
//!
//! ```text
//! type user
//!
//! type team
//!   relation member: [user]
//!
//! type org
//!   relation parent: [org]
//!   relation owner:  [user]
//!   relation admin:  [user, team#member] or owner or admin from parent
//!   relation member: [user, team#member] or admin or member from parent
//!   relation banned: [user]
//!   relation can_view: member but not banned
//! ```
//!
//! Expressions:
//! * `[t1, t2#rel, t3:*]` — directly assignable subjects;
//! * `rel` — computed userset (another relation on the same object);
//! * `rel from tupleset` — tuple-to-userset: follow the objects related via
//!   `tupleset` and evaluate `rel` on them (used for hierarchy inheritance);
//! * `a or b`, `a and b`, `a but not b`, parentheses.
//!   Precedence: `but not` > `and` > `or`.
//!
//! Comments start with `#` at the beginning of a line or after whitespace.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::model::valid_ident;

/// A subject type permitted for direct assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedSubject {
    pub subject_type: String,
    /// `team#member`: a userset of this relation on `subject_type`.
    pub relation: Option<String>,
    /// `user:*`: public/wildcard access.
    pub wildcard: bool,
}

impl fmt::Display for AllowedSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.subject_type)?;
        if self.wildcard {
            f.write_str(":*")?;
        }
        if let Some(r) = &self.relation {
            write!(f, "#{r}")?;
        }
        Ok(())
    }
}

/// A relation's rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Rewrite {
    Direct { allowed: Vec<AllowedSubject> },
    Computed { relation: String },
    TupleToUserset { tupleset: String, computed: String },
    Union { children: Vec<Rewrite> },
    Intersection { children: Vec<Rewrite> },
    Exclusion { base: Box<Rewrite>, subtract: Box<Rewrite> },
}

impl Rewrite {
    /// The directly-assignable subjects anywhere in this rewrite.
    pub fn direct_allowed(&self) -> Vec<&AllowedSubject> {
        let mut out = Vec::new();
        self.visit(&mut |r| {
            if let Rewrite::Direct { allowed } = r {
                out.extend(allowed.iter());
            }
        });
        out
    }

    /// Visits this rewrite and its children, skipping subtracted branches
    /// (`but not`): the nodes through which a subject can gain the relation.
    pub fn visit_positive<'a>(&'a self, f: &mut impl FnMut(&'a Rewrite)) {
        f(self);
        match self {
            Rewrite::Union { children } | Rewrite::Intersection { children } => children.iter().for_each(|c| c.visit_positive(f)),
            Rewrite::Exclusion { base, .. } => base.visit_positive(f),
            _ => {}
        }
    }

    fn visit<'a>(&'a self, f: &mut impl FnMut(&'a Rewrite)) {
        f(self);
        match self {
            Rewrite::Union { children } | Rewrite::Intersection { children } => children.iter().for_each(|c| c.visit(f)),
            Rewrite::Exclusion { base, subtract } => {
                base.visit(f);
                subtract.visit(f);
            }
            _ => {}
        }
    }
}

impl fmt::Display for Rewrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let join = |f: &mut fmt::Formatter<'_>, cs: &[Rewrite], op: &str| -> fmt::Result {
            f.write_str("(")?;
            for (i, c) in cs.iter().enumerate() {
                if i > 0 {
                    write!(f, " {op} ")?;
                }
                write!(f, "{c}")?;
            }
            f.write_str(")")
        };
        match self {
            Rewrite::Direct { allowed } => {
                f.write_str("[")?;
                for (i, a) in allowed.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{a}")?;
                }
                f.write_str("]")
            }
            Rewrite::Computed { relation } => f.write_str(relation),
            Rewrite::TupleToUserset { tupleset, computed } => {
                write!(f, "{computed} from {tupleset}")
            }
            Rewrite::Union { children } => join(f, children, "or"),
            Rewrite::Intersection { children } => join(f, children, "and"),
            Rewrite::Exclusion { base, subtract } => write!(f, "({base} but not {subtract})"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeDef {
    pub relations: BTreeMap<String, Rewrite>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schema {
    pub types: BTreeMap<String, TypeDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    #[error("line {line}: {msg}")]
    Syntax { line: usize, msg: String },
    #[error("{0}")]
    Invalid(String),
}

impl Schema {
    /// Parses and validates a schema written in the DSL.
    pub fn parse(src: &str) -> Result<Self, SchemaError> {
        let schema = parse(src)?;
        schema.validate()?;
        Ok(schema)
    }

    pub fn relation(&self, object_type: &str, relation: &str) -> Option<&Rewrite> {
        self.types.get(object_type)?.relations.get(relation)
    }

    /// Like [`relation`](Self::relation), but an unknown relation is an error.
    pub fn rewrite(&self, object_type: &str, relation: &str) -> Result<&Rewrite, crate::engine::AuthzError> {
        self.relation(object_type, relation)
            .ok_or_else(|| crate::engine::AuthzError::UnknownRelation { object_type: object_type.to_owned(), relation: relation.to_owned() })
    }

    pub fn has_type(&self, t: &str) -> bool {
        self.types.contains_key(t)
    }

    /// Merges another schema into this one. Types present in both get the
    /// union of relations; a relation defined in both is an error.
    pub fn extend(&mut self, other: Schema) -> Result<(), SchemaError> {
        for (name, td) in other.types {
            let entry = self.types.entry(name.clone()).or_default();
            for (rel, rw) in td.relations {
                if entry.relations.contains_key(&rel) {
                    return Err(SchemaError::Invalid(format!("relation {name}#{rel} defined twice")));
                }
                entry.relations.insert(rel, rw);
            }
        }
        self.validate()
    }

    /// Checks that every referenced type and relation exists and that
    /// tuplesets are directly assignable relations.
    pub fn validate(&self) -> Result<(), SchemaError> {
        let inv = |m: String| Err(SchemaError::Invalid(m));
        for (tname, td) in &self.types {
            for (rname, rw) in &td.relations {
                let ctx = format!("{tname}#{rname}");
                let mut err = None;
                rw.visit(&mut |node| {
                    if err.is_some() {
                        return;
                    }
                    match node {
                        Rewrite::Direct { allowed } => {
                            if allowed.is_empty() {
                                err = Some(format!("{ctx}: empty type restriction"));
                            }
                            for a in allowed {
                                if !self.has_type(&a.subject_type) {
                                    err = Some(format!("{ctx}: unknown type {}", a.subject_type));
                                } else if let Some(r) = &a.relation
                                    && self.relation(&a.subject_type, r).is_none()
                                {
                                    err = Some(format!("{ctx}: unknown relation {}#{r}", a.subject_type));
                                }
                            }
                        }
                        Rewrite::Computed { relation } => {
                            if !td.relations.contains_key(relation) {
                                err = Some(format!("{ctx}: unknown relation {relation}"));
                            }
                        }
                        Rewrite::TupleToUserset { tupleset, computed } => match td.relations.get(tupleset) {
                            Some(Rewrite::Direct { allowed }) => {
                                if allowed.iter().any(|a| a.relation.is_some() || a.wildcard) {
                                    err = Some(format!("{ctx}: tupleset {tupleset} must only allow concrete objects"));
                                } else if !allowed.iter().any(|a| self.relation(&a.subject_type, computed).is_some()) {
                                    err = Some(format!("{ctx}: none of the types allowed by {tupleset} define relation {computed}"));
                                }
                            }
                            Some(_) => err = Some(format!("{ctx}: tupleset {tupleset} must be a direct relation")),
                            None => err = Some(format!("{ctx}: unknown tupleset {tupleset}")),
                        },
                        _ => {}
                    }
                });
                if let Some(e) = err {
                    return inv(e);
                }
            }
        }
        Ok(())
    }
}

impl fmt::Display for Schema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (t, td)) in self.types.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            writeln!(f, "type {t}")?;
            for (r, rw) in &td.relations {
                writeln!(f, "  relation {r}: {rw}")?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    LBracket,
    RBracket,
    LParen,
    RParen,
    Comma,
    Hash,
    Colon,
    Star,
}

fn tokenize(s: &str, line: usize) -> Result<Vec<Tok>, SchemaError> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            c if c.is_whitespace() => {
                chars.next();
            }
            '[' | ']' | '(' | ')' | ',' | '#' | ':' | '*' => {
                chars.next();
                out.push(match c {
                    '[' => Tok::LBracket,
                    ']' => Tok::RBracket,
                    '(' => Tok::LParen,
                    ')' => Tok::RParen,
                    ',' => Tok::Comma,
                    '#' => Tok::Hash,
                    ':' => Tok::Colon,
                    _ => Tok::Star,
                });
            }
            c if c.is_ascii_alphanumeric() || c == '_' || c == '-' => {
                let mut id = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        id.push(c);
                        chars.next();
                    } else {
                        break;
                    }
                }
                out.push(Tok::Ident(id));
            }
            other => {
                return Err(SchemaError::Syntax { line, msg: format!("unexpected character {other:?}") });
            }
        }
    }
    Ok(out)
}

struct ExprParser {
    toks: Vec<Tok>,
    pos: usize,
    line: usize,
}

impl ExprParser {
    fn err<T>(&self, msg: impl Into<String>) -> Result<T, SchemaError> {
        Err(SchemaError::Syntax { line: self.line, msg: msg.into() })
    }
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn peek_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(s)) if s == kw)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn expect(&mut self, t: Tok) -> Result<(), SchemaError> {
        match self.next() {
            Some(ref got) if *got == t => Ok(()),
            got => self.err(format!("expected {t:?}, got {got:?}")),
        }
    }
    fn ident(&mut self) -> Result<String, SchemaError> {
        match self.next() {
            Some(Tok::Ident(s)) if valid_ident(&s) && !is_keyword(&s) => Ok(s),
            got => self.err(format!("expected identifier, got {got:?}")),
        }
    }

    fn expr(&mut self) -> Result<Rewrite, SchemaError> {
        let mut children = vec![self.and_expr()?];
        while self.peek_kw("or") {
            self.next();
            children.push(self.and_expr()?);
        }
        Ok(if children.len() == 1 { children.pop().unwrap() } else { Rewrite::Union { children } })
    }

    fn and_expr(&mut self) -> Result<Rewrite, SchemaError> {
        let mut children = vec![self.but_not()?];
        while self.peek_kw("and") {
            self.next();
            children.push(self.but_not()?);
        }
        Ok(if children.len() == 1 { children.pop().unwrap() } else { Rewrite::Intersection { children } })
    }

    fn but_not(&mut self) -> Result<Rewrite, SchemaError> {
        let base = self.primary()?;
        if self.peek_kw("but") {
            self.next();
            match self.next() {
                Some(Tok::Ident(s)) if s == "not" => {}
                _ => return self.err("expected 'not' after 'but'"),
            }
            let subtract = self.primary()?;
            return Ok(Rewrite::Exclusion { base: Box::new(base), subtract: Box::new(subtract) });
        }
        Ok(base)
    }

    fn primary(&mut self) -> Result<Rewrite, SchemaError> {
        match self.peek() {
            Some(Tok::LParen) => {
                self.next();
                let e = self.expr()?;
                self.expect(Tok::RParen)?;
                Ok(e)
            }
            Some(Tok::LBracket) => {
                self.next();
                let mut allowed = Vec::new();
                loop {
                    let subject_type = self.ident()?;
                    let mut a = AllowedSubject { subject_type, relation: None, wildcard: false };
                    if self.peek() == Some(&Tok::Colon) {
                        self.next();
                        self.expect(Tok::Star)?;
                        a.wildcard = true;
                    } else if self.peek() == Some(&Tok::Hash) {
                        self.next();
                        a.relation = Some(self.ident()?);
                    }
                    allowed.push(a);
                    match self.next() {
                        Some(Tok::Comma) => continue,
                        Some(Tok::RBracket) => break,
                        got => return self.err(format!("expected ',' or ']', got {got:?}")),
                    }
                }
                Ok(Rewrite::Direct { allowed })
            }
            _ => {
                let rel = self.ident()?;
                if self.peek_kw("from") {
                    self.next();
                    let tupleset = self.ident()?;
                    Ok(Rewrite::TupleToUserset { tupleset, computed: rel })
                } else {
                    Ok(Rewrite::Computed { relation: rel })
                }
            }
        }
    }
}

fn is_keyword(s: &str) -> bool {
    matches!(s, "or" | "and" | "but" | "not" | "from")
}

fn strip_comment(line: &str) -> &str {
    // `#` starts a comment only at line start or after whitespace, so that
    // `team#member` inside expressions is preserved.
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
    }
    line
}

fn parse(src: &str) -> Result<Schema, SchemaError> {
    let mut schema = Schema::default();
    let mut current: Option<String> = None;

    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        let syn = |msg: String| SchemaError::Syntax { line: line_no, msg };

        if let Some(rest) = line.strip_prefix("type ") {
            let name = rest.trim();
            if !valid_ident(name) || is_keyword(name) {
                return Err(syn(format!("invalid type name {name:?}")));
            }
            if schema.types.insert(name.to_owned(), TypeDef::default()).is_some() {
                return Err(syn(format!("type {name} defined twice")));
            }
            current = Some(name.to_owned());
        } else if let Some(rest) = line.strip_prefix("relation ") {
            let t = current.as_ref().ok_or_else(|| syn("relation outside of a type".into()))?;
            let (name, expr) = rest.split_once(':').ok_or_else(|| syn("expected 'relation <name>: <expr>'".into()))?;
            let name = name.trim();
            if !valid_ident(name) || is_keyword(name) {
                return Err(syn(format!("invalid relation name {name:?}")));
            }
            let mut p = ExprParser { toks: tokenize(expr, line_no)?, pos: 0, line: line_no };
            let rw = p.expr()?;
            if p.pos != p.toks.len() {
                return Err(syn(format!("unexpected trailing input {:?}", &p.toks[p.pos..])));
            }
            let td = schema.types.get_mut(t).expect("current type exists");
            if td.relations.insert(name.to_owned(), rw).is_some() {
                return Err(syn(format!("relation {t}#{name} defined twice")));
            }
        } else {
            return Err(syn(format!("expected 'type' or 'relation', got {line:?}")));
        }
    }
    Ok(schema)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = r#"
        # Example
        type user
        type team
          relation member: [user, team#member]
        type org
          relation parent: [org]
          relation owner: [user]
          relation admin: [user, team#member] or owner or admin from parent
          relation banned: [user]
          relation viewer: [user:*] or (admin and owner) but not banned
    "#;

    #[test]
    fn parses() {
        let s = Schema::parse(SRC).unwrap();
        assert_eq!(s.types.len(), 3);
        let admin = s.relation("org", "admin").unwrap();
        assert_eq!(admin.to_string(), "([user, team#member] or owner or admin from parent)");
        let viewer = s.relation("org", "viewer").unwrap();
        assert_eq!(viewer.to_string(), "([user:*] or ((admin and owner) but not banned))");
        // Display output re-parses to the same schema.
        let printed = s.to_string();
        let reparsed = Schema::parse(&printed).unwrap();
        assert_eq!(reparsed, s);
    }

    #[test]
    fn validation_errors() {
        let cases = [
            ("type a\n  relation r: [b]", "unknown type b"),
            ("type a\n  relation r: x", "unknown relation x"),
            ("type a\n  relation r: x from y", "unknown tupleset y"),
            ("type a\n  relation p: [a]\n  relation r: nope from p", "define relation nope"),
            ("type a\n  relation p: [a] or q\n  relation q: [a]\n  relation r: q from p", "must be a direct"),
            ("type u\ntype a\n  relation p: [u:*]\n  relation r: x from p", "concrete"),
            ("type a\n  relation r: [a#nope]", "unknown relation a#nope"),
            // The first problem is reported.
            ("type a\n  relation r: [b] or [c]", "unknown type b"),
        ];
        for (src, needle) in cases {
            let e = Schema::parse(src).unwrap_err().to_string();
            assert!(e.contains(needle), "{src:?}: {e}");
        }
        // The DSL cannot say `[]`, but a deserialized schema can.
        let mut s = Schema::parse("type a\n  relation r: [a]").unwrap();
        s.types.get_mut("a").unwrap().relations.insert("r".into(), Rewrite::Direct { allowed: vec![] });
        assert!(s.validate().unwrap_err().to_string().contains("empty type restriction"));
    }

    #[test]
    fn syntax_errors() {
        for src in ["relation r: [a]", "type a\n  relation r [a]", "type a\n  relation r: [a", "type a\n  relation r: a or", "type or"] {
            assert!(matches!(Schema::parse(src), Err(SchemaError::Syntax { .. })), "{src}");
        }
        let cases = [
            ("type a\n  relation r: [a] $", "unexpected character '$'"),
            ("type a\n  relation r: (r", "expected RParen"),
            ("type a\n  relation r: r but r", "expected 'not' after 'but'"),
            ("type a\ntype a", "type a defined twice"),
            ("type a\n  relation and: [a]", "invalid relation name"),
            ("type a\n  relation r: [a] [a]", "unexpected trailing input"),
            ("type a\n  relation r: [a]\n  relation r: [a]", "relation a#r defined twice"),
            ("types a", "expected 'type' or 'relation'"),
        ];
        for (src, needle) in cases {
            let e = Schema::parse(src).unwrap_err().to_string();
            assert!(e.contains(needle), "{src:?}: {e}");
        }
    }

    #[test]
    fn extends() {
        let mut s = Schema::parse("type user\ntype doc\n  relation owner: [user]").unwrap();
        let more = Schema::parse("type user\ntype doc\n  relation editor: [user]\n  relation reader: [user]").unwrap();
        s.extend(more).unwrap();
        assert!(s.relation("doc", "editor").is_some() && s.relation("doc", "owner").is_some());
        let again = Schema::parse("type user\ntype doc\n  relation owner: [user]").unwrap();
        assert!(s.extend(again).unwrap_err().to_string().contains("doc#owner defined twice"));
    }
}
