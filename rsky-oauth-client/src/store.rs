use crate::error::OAuthClientError;
use crate::types::{Clock, PendingAuth, StoredSession, SystemClock};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

pub const DEFAULT_MAX_STATE_ENTRIES: usize = 4096;
pub const DEFAULT_NONCE_TTL_SECS: u64 = 300;
pub const DEFAULT_MAX_NONCE_ENTRIES: usize = 1024;

/// Opaque guard holding a per-session refresh lock until dropped.
pub type LockGuard = Box<dyn Send + Sync>;

/// Storage for in-flight authorization requests keyed by `state`.
#[async_trait::async_trait]
pub trait StateStore: Send + Sync {
    async fn set(
        &self,
        state: &str,
        pending: PendingAuth,
        ttl_secs: u64,
    ) -> Result<(), OAuthClientError>;

    /// Atomically retrieves and removes the pending authorization state.
    async fn take(&self, state: &str) -> Result<Option<PendingAuth>, OAuthClientError>;
}

/// Per-origin cache of server-issued `DPoP-Nonce` headers.
#[async_trait::async_trait]
pub trait DpopNonceStore: Send + Sync {
    async fn get(&self, origin: &str) -> Result<Option<String>, OAuthClientError>;
    async fn set(&self, origin: &str, nonce: &str) -> Result<(), OAuthClientError>;
}

/// Storage for active OAuth sessions keyed by account DID (`sub`).
#[async_trait::async_trait]
pub trait SessionStore: Send + Sync {
    async fn get(&self, sub: &str) -> Result<Option<StoredSession>, OAuthClientError>;
    async fn set(&self, sub: &str, session: StoredSession) -> Result<(), OAuthClientError>;
    async fn delete(&self, sub: &str) -> Result<(), OAuthClientError>;
}

/// Per-session mutual exclusion for single-use refresh token rotation.
#[async_trait::async_trait]
pub trait RefreshLock: Send + Sync {
    async fn acquire(&self, key: &str) -> Result<LockGuard, OAuthClientError>;
}

/// Bounded in-memory [`StateStore`] with TTL enforcement.
pub struct MemoryStateStore {
    clock: Arc<dyn Clock>,
    max_entries: usize,
    entries: Mutex<HashMap<String, (PendingAuth, u64)>>,
}

impl MemoryStateStore {
    pub fn new() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self::with_config(clock, DEFAULT_MAX_STATE_ENTRIES)
    }

    pub fn with_config(clock: Arc<dyn Clock>, max_entries: usize) -> Self {
        Self {
            clock,
            max_entries,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemoryStateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemoryStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .entries
            .lock()
            .expect("state store lock poisoned")
            .len();
        f.debug_struct("MemoryStateStore")
            .field("max_entries", &self.max_entries)
            .field("entries", &len)
            .finish()
    }
}

#[async_trait::async_trait]
impl StateStore for MemoryStateStore {
    async fn set(
        &self,
        state: &str,
        pending: PendingAuth,
        ttl_secs: u64,
    ) -> Result<(), OAuthClientError> {
        if self.max_entries == 0 {
            return Ok(());
        }
        let now = self.clock.now();
        let expires_at = now.saturating_add(ttl_secs);
        let mut entries = self.entries.lock().expect("state store lock poisoned");
        entries.retain(|_, (_, exp)| *exp > now);
        if !entries.contains_key(state) && entries.len() >= self.max_entries {
            if let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, (_, exp))| *exp)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest_key);
            }
        }
        entries.insert(state.to_string(), (pending, expires_at));
        Ok(())
    }

    async fn take(&self, state: &str) -> Result<Option<PendingAuth>, OAuthClientError> {
        let now = self.clock.now();
        let mut entries = self.entries.lock().expect("state store lock poisoned");
        entries.retain(|_, (_, exp)| *exp > now);
        Ok(entries.remove(state).map(|(pending, _)| pending))
    }
}

/// Bounded in-memory [`DpopNonceStore`] with TTL expiration.
pub struct MemoryDpopNonceStore {
    clock: Arc<dyn Clock>,
    ttl_secs: u64,
    max_entries: usize,
    entries: Mutex<HashMap<String, (String, u64)>>,
}

impl MemoryDpopNonceStore {
    pub fn new() -> Self {
        Self::with_config(
            Arc::new(SystemClock),
            DEFAULT_NONCE_TTL_SECS,
            DEFAULT_MAX_NONCE_ENTRIES,
        )
    }

    pub fn with_config(clock: Arc<dyn Clock>, ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            clock,
            ttl_secs,
            max_entries,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemoryDpopNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemoryDpopNonceStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .entries
            .lock()
            .expect("nonce store lock poisoned")
            .len();
        f.debug_struct("MemoryDpopNonceStore")
            .field("ttl_secs", &self.ttl_secs)
            .field("max_entries", &self.max_entries)
            .field("entries", &len)
            .finish()
    }
}

#[async_trait::async_trait]
impl DpopNonceStore for MemoryDpopNonceStore {
    async fn get(&self, origin: &str) -> Result<Option<String>, OAuthClientError> {
        let now = self.clock.now();
        let mut entries = self.entries.lock().expect("nonce store lock poisoned");
        match entries.get(origin) {
            Some((nonce, exp)) if *exp > now => Ok(Some(nonce.clone())),
            Some(_) => {
                entries.remove(origin);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    async fn set(&self, origin: &str, nonce: &str) -> Result<(), OAuthClientError> {
        if self.max_entries == 0 {
            return Ok(());
        }
        let now = self.clock.now();
        let expires_at = now.saturating_add(self.ttl_secs);
        let mut entries = self.entries.lock().expect("nonce store lock poisoned");
        entries.retain(|_, (_, exp)| *exp > now);
        if !entries.contains_key(origin) && entries.len() >= self.max_entries {
            if let Some(oldest_key) = entries
                .iter()
                .min_by_key(|(_, (_, exp))| *exp)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&oldest_key);
            }
        }
        entries.insert(origin.to_string(), (nonce.to_string(), expires_at));
        Ok(())
    }
}

/// In-memory [`SessionStore`].
#[derive(Default)]
pub struct MemorySessionStore {
    entries: Mutex<HashMap<String, StoredSession>>,
}

impl MemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for MemorySessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .entries
            .lock()
            .expect("session store lock poisoned")
            .len();
        f.debug_struct("MemorySessionStore")
            .field("entries", &len)
            .finish()
    }
}

#[async_trait::async_trait]
impl SessionStore for MemorySessionStore {
    async fn get(&self, sub: &str) -> Result<Option<StoredSession>, OAuthClientError> {
        Ok(self
            .entries
            .lock()
            .expect("session store lock poisoned")
            .get(sub)
            .cloned())
    }

    async fn set(&self, sub: &str, session: StoredSession) -> Result<(), OAuthClientError> {
        self.entries
            .lock()
            .expect("session store lock poisoned")
            .insert(sub.to_string(), session);
        Ok(())
    }

    async fn delete(&self, sub: &str) -> Result<(), OAuthClientError> {
        self.entries
            .lock()
            .expect("session store lock poisoned")
            .remove(sub);
        Ok(())
    }
}

/// In-process per-key [`RefreshLock`] backed by weak-referenced async mutexes.
#[derive(Default)]
pub struct MemoryRefreshLock {
    locks: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
}

impl MemoryRefreshLock {
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for MemoryRefreshLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active = self
            .locks
            .lock()
            .expect("refresh lock map poisoned")
            .values()
            .filter(|w| w.strong_count() > 0)
            .count();
        f.debug_struct("MemoryRefreshLock")
            .field("active_locks", &active)
            .finish()
    }
}

#[async_trait::async_trait]
impl RefreshLock for MemoryRefreshLock {
    async fn acquire(&self, key: &str) -> Result<LockGuard, OAuthClientError> {
        let mutex = {
            let mut map = self.locks.lock().expect("refresh lock map poisoned");
            map.retain(|_, weak| weak.strong_count() > 0);
            if let Some(existing) = map.get(key).and_then(Weak::upgrade) {
                existing
            } else {
                let created = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(key.to_string(), Arc::downgrade(&created));
                created
            }
        };
        let guard = mutex.lock_owned().await;
        Ok(Box::new(guard))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{test_key, TEST_DID_ALICE};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct AtomicClock(AtomicU64);

    impl Clock for AtomicClock {
        fn now(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn sample_pending(state: &str) -> PendingAuth {
        PendingAuth {
            state: state.to_string(),
            app_state: None,
            code_verifier: "verifier".to_string(),
            issuer: "https://as.example.test".to_string(),
            token_endpoint: "https://as.example.test/oauth/token".to_string(),
            revocation_endpoint: None,
            client_key_kid: "k1".to_string(),
            dpop_key: Some(test_key("dpop")),
            dpop_nonce: None,
            expected_did: Some(TEST_DID_ALICE.to_string()),
            pds_url: Some("https://pds.example.test".to_string()),
        }
    }

    fn sample_session() -> StoredSession {
        StoredSession {
            sub: TEST_DID_ALICE.to_string(),
            issuer: "https://as.example.test".to_string(),
            pds_url: "https://pds.example.test".to_string(),
            client_key_kid: "k1".to_string(),
            dpop_key: test_key("dpop"),
            access_token: "at-1".to_string(),
            token_type: "DPoP".to_string(),
            refresh_token: Some("rt-1".to_string()),
            scope: "atproto".to_string(),
            expires_at: Some(2_000),
        }
    }

    #[tokio::test]
    async fn memory_state_store_is_single_use_and_enforces_ttl_and_capacity() {
        let default_store = MemoryStateStore::default();
        assert!(format!("{default_store:?}").contains("MemoryStateStore"));

        let zero_cap = MemoryStateStore::with_config(Arc::new(SystemClock), 0);
        zero_cap.set("z", sample_pending("z"), 60).await.unwrap();
        assert_eq!(zero_cap.take("z").await.unwrap(), None);

        let clock = Arc::new(AtomicClock(AtomicU64::new(1_000)));
        let store = MemoryStateStore::with_clock(clock.clone());
        let p1 = sample_pending("s1");
        let p2 = sample_pending("s2");

        store.set("s1", p1.clone(), 60).await.unwrap();
        store.set("s2", p2, 10).await.unwrap();
        assert!(format!("{store:?}").contains("entries: 2"));

        // Consuming s1 succeeds once, then returns None.
        assert_eq!(store.take("s1").await.unwrap(), Some(p1));
        assert_eq!(store.take("s1").await.unwrap(), None);

        // Advancing clock past s2 TTL expires it.
        clock.0.store(1_010, Ordering::SeqCst);
        assert_eq!(store.take("s2").await.unwrap(), None);

        // Bounded capacity evicts the soonest-expiring state.
        let bounded = MemoryStateStore::with_config(clock.clone(), 2);
        bounded.set("a", sample_pending("a"), 10).await.unwrap();
        bounded.set("b", sample_pending("b"), 60).await.unwrap();
        bounded.set("c", sample_pending("c"), 120).await.unwrap();
        assert_eq!(bounded.take("a").await.unwrap(), None);
        assert!(bounded.take("b").await.unwrap().is_some());
        assert!(bounded.take("c").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn memory_dpop_nonce_store_enforces_ttl_and_capacity() {
        let default_store = MemoryDpopNonceStore::default();
        assert!(format!("{default_store:?}").contains("MemoryDpopNonceStore"));

        let zero_cap = MemoryDpopNonceStore::with_config(Arc::new(SystemClock), 60, 0);
        zero_cap.set("https://a.test", "n").await.unwrap();
        assert_eq!(zero_cap.get("https://a.test").await.unwrap(), None);

        let clock = Arc::new(AtomicClock(AtomicU64::new(1_000)));
        let store = MemoryDpopNonceStore::with_config(clock.clone(), 60, 2);
        assert_eq!(store.get("https://a.test").await.unwrap(), None);

        store.set("https://a.test", "na").await.unwrap();
        clock.0.store(1_010, Ordering::SeqCst);
        store.set("https://b.test", "nb").await.unwrap();
        assert_eq!(
            store.get("https://a.test").await.unwrap().as_deref(),
            Some("na")
        );

        // Inserting a third entry evicts the oldest (a.test).
        clock.0.store(1_020, Ordering::SeqCst);
        store.set("https://c.test", "nc").await.unwrap();
        assert_eq!(store.get("https://a.test").await.unwrap(), None);
        assert_eq!(
            store.get("https://b.test").await.unwrap().as_deref(),
            Some("nb")
        );
        assert_eq!(
            store.get("https://c.test").await.unwrap().as_deref(),
            Some("nc")
        );

        // Expiring b.test removes it on get.
        clock.0.store(1_075, Ordering::SeqCst);
        assert_eq!(store.get("https://b.test").await.unwrap(), None);
        assert_eq!(
            store.get("https://c.test").await.unwrap().as_deref(),
            Some("nc")
        );
    }

    #[tokio::test]
    async fn memory_session_store_crud() {
        let store = MemorySessionStore::new();
        assert!(format!("{store:?}").contains("entries: 0"));
        assert_eq!(store.get(TEST_DID_ALICE).await.unwrap(), None);

        let session = sample_session();
        store.set(TEST_DID_ALICE, session.clone()).await.unwrap();
        assert_eq!(store.get(TEST_DID_ALICE).await.unwrap(), Some(session));
        assert!(format!("{store:?}").contains("entries: 1"));

        store.delete(TEST_DID_ALICE).await.unwrap();
        assert_eq!(store.get(TEST_DID_ALICE).await.unwrap(), None);
    }

    #[tokio::test]
    async fn memory_refresh_lock_serializes_same_key_and_prunes() {
        let lock = Arc::new(MemoryRefreshLock::new());
        let g1 = lock.acquire("sub-1").await.unwrap();
        assert!(format!("{lock:?}").contains("active_locks: 1"));

        // Different key does not block.
        let g_other = lock.acquire("sub-2").await.unwrap();
        assert!(format!("{lock:?}").contains("active_locks: 2"));
        drop(g_other);

        let lock_clone = lock.clone();
        let acquired_second = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = acquired_second.clone();
        let waiter = tokio::spawn(async move {
            let _g2 = lock_clone.acquire("sub-1").await.unwrap();
            flag.store(true, Ordering::SeqCst);
        });

        tokio::task::yield_now().await;
        assert!(!acquired_second.load(Ordering::SeqCst));
        drop(g1);
        waiter.await.unwrap();
        assert!(acquired_second.load(Ordering::SeqCst));

        // After all guards drop, active_locks returns to 0 and dead entries are pruned on next acquire.
        assert!(format!("{lock:?}").contains("active_locks: 0"));
        let g3 = lock.acquire("sub-3").await.unwrap();
        assert!(format!("{lock:?}").contains("active_locks: 1"));
        drop(g3);
    }
}
