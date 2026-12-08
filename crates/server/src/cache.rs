//! Small in-process TTL caches for hot read paths: host → tenancy, a
//! tenant's published JWKS, and identity provider metadata.
//!
//! Every instance keeps its own copy, so changes made on another instance
//! become visible within the TTL. Callers that can tell a stale entry
//! (for example an unknown `kid`) reload it.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct TtlCache<K, V> {
    ttl: Duration,
    max: usize,
    map: Mutex<HashMap<K, (Instant, V)>>,
}

impl<K: Eq + Hash + Clone, V: Clone> TtlCache<K, V> {
    /// A TTL of zero disables the cache.
    pub fn new(ttl: Duration, max: usize) -> Self {
        Self { ttl, max, map: Mutex::new(HashMap::new()) }
    }

    pub fn get(&self, k: &K) -> Option<V> {
        let map = self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(k).filter(|(at, _)| at.elapsed() < self.ttl).map(|(_, v)| v.clone())
    }

    pub fn insert(&self, k: K, v: V) {
        if self.ttl.is_zero() {
            return;
        }
        let mut map = self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= self.max {
            let ttl = self.ttl;
            map.retain(|_, (at, _)| at.elapsed() < ttl);
            if map.len() >= self.max {
                map.clear();
            }
        }
        map.insert(k, (Instant::now(), v));
    }

    pub fn invalidate(&self, k: &K) {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(k);
    }

    pub fn clear(&self) {
        self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
    }
}

pub struct Caches {
    pub tenancy: TtlCache<String, crate::tenancy::Tenancy>,
    pub jwks: TtlCache<oauthz_zid::TenantId, Vec<serde_json::Value>>,
    /// IdP discovery documents and JWKS by URL.
    pub idp: TtlCache<String, serde_json::Value>,
}

impl Caches {
    /// `ttl_secs` (`OAUTHZ_CACHE_TTL_SECS`) applies to host routing; keys
    /// are kept 60 s and IdP metadata an hour. Zero disables all of them.
    pub fn new(ttl_secs: u64) -> Self {
        let secs = |s: u64| Duration::from_secs(if ttl_secs == 0 { 0 } else { s });
        Self { tenancy: TtlCache::new(secs(ttl_secs), 10_000), jwks: TtlCache::new(secs(60), 10_000), idp: TtlCache::new(secs(3600), 1_000) }
    }
}

#[cfg(test)]
mod tests {
    use super::TtlCache;
    use std::time::Duration;

    #[test]
    fn expires_and_bounds() {
        let c = TtlCache::new(Duration::from_millis(50), 2);
        c.insert(1, "a");
        assert_eq!(c.get(&1), Some("a"));
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(c.get(&1), None);
        c.insert(1, "a");
        c.insert(2, "b");
        c.insert(3, "c");
        assert!(c.map.lock().unwrap().len() <= 2);
        // A full map first drops expired entries; only live ones force a clear.
        std::thread::sleep(Duration::from_millis(60));
        c.insert(4, "d");
        c.insert(5, "e");
        assert_eq!((c.get(&4), c.get(&5)), (Some("d"), Some("e")), "the expired entry made room");
        let off = TtlCache::new(Duration::ZERO, 2);
        off.insert(1, "a");
        assert_eq!(off.get(&1), None);
    }
}
