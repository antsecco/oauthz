//! Tuple storage abstraction plus an in-memory implementation (tests,
//! embedded use). The Postgres implementation lives in the storage crate.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use tokio::sync::RwLock;

use crate::model::{ObjectRef, SubjectRef, Tuple};

#[derive(Debug, thiserror::Error)]
#[error("tuple store error: {0}")]
pub struct StoreError(pub String);

/// Read/write access to relationship tuples.
pub trait TupleStore: Send + Sync {
    /// All subjects `s` such that `object#relation@s` exists.
    fn read(&self, object: &ObjectRef, relation: &str) -> impl Future<Output = Result<Vec<SubjectRef>, StoreError>> + Send;

    /// All `(object, relation)` such that `object#relation@subject` exists,
    /// matching the subject exactly (type, id and relation). Used by
    /// `list_objects` to expand backwards from a subject.
    fn read_reverse(&self, subject: &SubjectRef) -> impl Future<Output = Result<Vec<(ObjectRef, String)>, StoreError>> + Send;

    /// Atomically applies writes and deletes. Writing an existing tuple and
    /// deleting a missing one are no-ops.
    fn write(&self, writes: &[Tuple], deletes: &[Tuple]) -> impl Future<Output = Result<(), StoreError>> + Send;
}

#[derive(Default)]
pub struct MemoryStore {
    inner: RwLock<BTreeMap<(ObjectRef, String), BTreeSet<SubjectRef>>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl TupleStore for MemoryStore {
    async fn read(&self, object: &ObjectRef, relation: &str) -> Result<Vec<SubjectRef>, StoreError> {
        let g = self.inner.read().await;
        Ok(g.get(&(object.clone(), relation.to_owned())).map(|s| s.iter().cloned().collect()).unwrap_or_default())
    }

    async fn read_reverse(&self, subject: &SubjectRef) -> Result<Vec<(ObjectRef, String)>, StoreError> {
        let g = self.inner.read().await;
        Ok(g.iter().filter(|(_, subjects)| subjects.contains(subject)).map(|(k, _)| k.clone()).collect())
    }

    async fn write(&self, writes: &[Tuple], deletes: &[Tuple]) -> Result<(), StoreError> {
        let mut g = self.inner.write().await;
        for t in deletes {
            let key = (t.object.clone(), t.relation.clone());
            if let Some(set) = g.get_mut(&key) {
                set.remove(&t.subject);
                if set.is_empty() {
                    g.remove(&key);
                }
            }
        }
        for t in writes {
            g.entry((t.object.clone(), t.relation.clone())).or_default().insert(t.subject.clone());
        }
        Ok(())
    }
}
