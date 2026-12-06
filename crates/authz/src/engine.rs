//! The check engine: evaluates schema rewrites against stored tuples.

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::model::{ObjectRef, SubjectRef, Tuple};
use crate::schema::{Rewrite, Schema};
use crate::store::{StoreError, TupleStore};

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Default maximum recursion depth for a single check.
pub const DEFAULT_MAX_DEPTH: u32 = 32;

/// The most `object#relation` pairs `list_objects` explores for a subject.
pub const MAX_LIST_REACH: usize = 100_000;

#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    #[error("unknown relation {object_type}#{relation}")]
    UnknownRelation { object_type: String, relation: String },
    #[error("tuple {tuple} is not allowed by the schema: {reason}")]
    InvalidTuple { tuple: String, reason: String },
    #[error("maximum check depth ({0}) exceeded")]
    DepthExceeded(u32),
    #[error("the subject reaches more than {0} relations; list_objects refused")]
    TooBroad(usize),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The evaluation path: used for cycle detection.
struct Path<'p> {
    object: &'p ObjectRef,
    relation: &'p str,
    prev: Option<&'p Path<'p>>,
}

impl Path<'_> {
    fn contains(&self, object: &ObjectRef, relation: &str) -> bool {
        let mut cur = Some(self);
        while let Some(p) = cur {
            if p.object == object && p.relation == relation {
                return true;
            }
            cur = p.prev;
        }
        false
    }
}

pub struct Engine<S> {
    schema: Arc<Schema>,
    store: S,
    max_depth: u32,
}

impl<S: TupleStore> Engine<S> {
    pub fn new(schema: Arc<Schema>, store: S) -> Self {
        Self { schema, store, max_depth: DEFAULT_MAX_DEPTH }
    }

    pub fn with_max_depth(mut self, d: u32) -> Self {
        self.max_depth = d;
        self
    }

    pub fn schema(&self) -> &Schema {
        &self.schema
    }
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Validates a tuple against the schema: the relation must exist and
    /// directly allow the subject's type (and relation / wildcard form).
    pub fn validate_tuple(&self, t: &Tuple) -> Result<(), AuthzError> {
        let invalid = |reason: String| AuthzError::InvalidTuple { tuple: t.to_string(), reason };
        let rw = self
            .schema
            .relation(&t.object.object_type, &t.relation)
            .ok_or_else(|| AuthzError::UnknownRelation { object_type: t.object.object_type.clone(), relation: t.relation.clone() })?;
        let allowed = rw.direct_allowed();
        if allowed.is_empty() {
            return Err(invalid(format!("{}#{} is not directly assignable", t.object.object_type, t.relation)));
        }
        let ok = allowed
            .iter()
            .any(|a| a.subject_type == t.subject.object.object_type && a.relation == t.subject.relation && a.wildcard == t.subject.object.is_wildcard());
        if !ok {
            let list = allowed.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
            return Err(invalid(format!("subject must be one of [{list}]")));
        }
        Ok(())
    }

    /// Validates and applies tuple writes/deletes atomically.
    pub async fn write(&self, writes: &[Tuple], deletes: &[Tuple]) -> Result<(), AuthzError> {
        for t in writes {
            self.validate_tuple(t)?;
        }
        self.store.write(writes, deletes).await?;
        Ok(())
    }

    /// Does `subject` have `relation` on `object`?
    pub async fn check(&self, object: &ObjectRef, relation: &str, subject: &SubjectRef) -> Result<bool, AuthzError> {
        self.check_inner(object, relation, subject, 0, None).await
    }

    /// All objects of `object_type` on which `subject` has `relation`.
    ///
    /// Reverse expansion: starting from the subject (and its type's
    /// wildcard), follow the subject index of the tuple store backwards
    /// through usersets, computed relations and tuple-to-userset links,
    /// collecting every `object#relation` the subject may be in. Only the
    /// candidates of the requested type and relation are then confirmed
    /// with [`check`](Self::check), which settles intersections and
    /// exclusions. The cost is proportional to what the subject can reach,
    /// not to the number of objects.
    pub async fn list_objects(&self, object_type: &str, relation: &str, subject: &SubjectRef) -> Result<Vec<ObjectRef>, AuthzError> {
        if self.schema.relation(object_type, relation).is_none() {
            return Err(AuthzError::UnknownRelation { object_type: object_type.to_owned(), relation: relation.to_owned() });
        }
        let mut reach: BTreeSet<(ObjectRef, String)> = BTreeSet::new();
        let mut queue: VecDeque<(ObjectRef, String)> = VecDeque::new();
        fn add(o: ObjectRef, r: String, reach: &mut BTreeSet<(ObjectRef, String)>, queue: &mut VecDeque<(ObjectRef, String)>) {
            if reach.insert((o.clone(), r.clone())) {
                queue.push_back((o, r));
            }
        }
        if let Some(r) = &subject.relation {
            add(subject.object.clone(), r.clone(), &mut reach, &mut queue);
        }
        let mut seeds = vec![subject.clone()];
        if subject.relation.is_none() && !subject.object.is_wildcard() {
            seeds.push(SubjectRef { object: ObjectRef::new(subject.object.object_type.clone(), "*"), relation: None });
        }
        for seed in &seeds {
            for (o, r) in self.store.read_reverse(seed).await? {
                add(o, r, &mut reach, &mut queue);
            }
        }
        while let Some((o, r)) = queue.pop_front() {
            if reach.len() > MAX_LIST_REACH {
                return Err(AuthzError::TooBroad(MAX_LIST_REACH));
            }
            // Usersets: tuples whose subject is o#r.
            for (o2, r2) in self.store.read_reverse(&o.userset(r.clone())).await? {
                add(o2, r2, &mut reach, &mut queue);
            }
            // Computed relations on the same object that include r.
            for parent in self.computed_parents(&o.object_type, &r) {
                add(o.clone(), parent, &mut reach, &mut queue);
            }
            // Tuple-to-userset: objects linked to o whose relation follows r on o.
            let ttus = self.ttu_parents(&r);
            if !ttus.is_empty() {
                for (o2, r2) in self.store.read_reverse(&o.subject()).await? {
                    for (t, p, ts) in &ttus {
                        if o2.object_type == *t && r2 == *ts {
                            add(o2.clone(), p.clone(), &mut reach, &mut queue);
                        }
                    }
                }
            }
        }
        let mut out = Vec::new();
        for (o, r) in reach {
            if o.object_type == object_type && r == relation && !o.is_wildcard() && self.check(&o, relation, subject).await? {
                out.push(o);
            }
        }
        Ok(out)
    }

    /// Relations of `object_type` whose rewrite includes `relation` as a
    /// computed userset outside any subtracted branch.
    fn computed_parents(&self, object_type: &str, relation: &str) -> Vec<String> {
        let Some(td) = self.schema.types.get(object_type) else { return Vec::new() };
        let mut out = Vec::new();
        for (name, rw) in &td.relations {
            let mut hit = false;
            rw.visit_positive(&mut |n| hit |= matches!(n, Rewrite::Computed { relation: r } if r == relation));
            if hit {
                out.push(name.clone());
            }
        }
        out
    }

    /// `(type, relation, tupleset)` for every `computed from tupleset` rule
    /// (outside subtracted branches) whose computed relation is `relation`.
    fn ttu_parents(&self, relation: &str) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        for (t, td) in &self.schema.types {
            for (name, rw) in &td.relations {
                rw.visit_positive(&mut |n| {
                    if let Rewrite::TupleToUserset { tupleset, computed } = n
                        && computed == relation
                    {
                        out.push((t.clone(), name.clone(), tupleset.clone()));
                    }
                });
            }
        }
        out
    }

    fn check_inner<'a>(
        &'a self,
        object: &'a ObjectRef,
        relation: &'a str,
        subject: &'a SubjectRef,
        depth: u32,
        path: Option<&'a Path<'a>>,
    ) -> BoxFut<'a, Result<bool, AuthzError>> {
        Box::pin(async move {
            if depth > self.max_depth {
                return Err(AuthzError::DepthExceeded(self.max_depth));
            }
            // A userset trivially contains itself: team:x#member ⊆ team:x#member.
            if subject.relation.as_deref() == Some(relation) && &subject.object == object {
                return Ok(true);
            }
            // Cycle: revisiting a node on the current path adds nothing.
            if path.is_some_and(|p| p.contains(object, relation)) {
                return Ok(false);
            }
            let rw = self
                .schema
                .relation(&object.object_type, relation)
                .ok_or_else(|| AuthzError::UnknownRelation { object_type: object.object_type.clone(), relation: relation.to_owned() })?;
            let here = Path { object, relation, prev: path };
            self.eval(rw, object, relation, subject, depth, &here).await
        })
    }

    fn eval<'a>(
        &'a self,
        rw: &'a Rewrite,
        object: &'a ObjectRef,
        relation: &'a str,
        subject: &'a SubjectRef,
        depth: u32,
        path: &'a Path<'a>,
    ) -> BoxFut<'a, Result<bool, AuthzError>> {
        Box::pin(async move {
            match rw {
                Rewrite::Direct { .. } => {
                    for s in self.store.read(object, relation).await? {
                        match &s.relation {
                            None => {
                                let type_match = s.object.object_type == subject.object.object_type;
                                if subject.relation.is_none() && type_match && (s.object.id == subject.object.id || s.object.is_wildcard()) {
                                    return Ok(true);
                                }
                            }
                            Some(r) => {
                                if self.check_inner(&s.object, r, subject, depth + 1, Some(path)).await? {
                                    return Ok(true);
                                }
                            }
                        }
                    }
                    Ok(false)
                }
                Rewrite::Computed { relation: r } => self.check_inner(object, r, subject, depth + 1, Some(path)).await,
                Rewrite::TupleToUserset { tupleset, computed } => {
                    for s in self.store.read(object, tupleset).await? {
                        // Skip related objects whose type lacks the relation
                        // (allowed by the schema when a tupleset admits
                        // several types).
                        if self.schema.relation(&s.object.object_type, computed).is_none() {
                            continue;
                        }
                        if self.check_inner(&s.object, computed, subject, depth + 1, Some(path)).await? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                Rewrite::Union { children } => {
                    for c in children {
                        if self.eval(c, object, relation, subject, depth, path).await? {
                            return Ok(true);
                        }
                    }
                    Ok(false)
                }
                Rewrite::Intersection { children } => {
                    for c in children {
                        if !self.eval(c, object, relation, subject, depth, path).await? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                Rewrite::Exclusion { base, subtract } => {
                    Ok(self.eval(base, object, relation, subject, depth, path).await? && !self.eval(subtract, object, relation, subject, depth, path).await?)
                }
            }
        })
    }
}
