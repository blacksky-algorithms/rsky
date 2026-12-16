use crate::error::{DaemonError, ErrorDisposition};
use crate::store::SpaceStore;
use crate::sync::{SpaceSyncer, SweepReport};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

/// Backoff and parking policy for [`FailureState`].
///
/// Defaults match the production invariant: 30s → 900s exponential backoff for
/// transient failures, park after 3 consecutive permanent failures, reprobe
/// hourly (3600s), and auto-unpark on recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailurePolicy {
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub permanent_park_threshold: u32,
    pub park_reprobe_interval: Duration,
}

impl Default for FailurePolicy {
    fn default() -> Self {
        Self {
            base_backoff: Duration::from_secs(30),
            max_backoff: Duration::from_secs(900),
            permanent_park_threshold: 3,
            park_reprobe_interval: Duration::from_secs(3600),
        }
    }
}

/// Decision produced by [`FailureState::record_error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureAction {
    /// Retry after exponential backoff.
    Backoff { next_retry_at: DateTime<Utc> },
    /// Space parked after consecutive permanent failures; reprobe at `next_probe_at`.
    Parked { next_probe_at: DateTime<Utc> },
    /// Confirmed `SpaceDeleted` or a fatal abort; stop driving this space.
    Halt,
}

/// Pure deterministic failure/backoff/parking tracker for one space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureState {
    policy: FailurePolicy,
    consecutive_transient: u32,
    consecutive_permanent: u32,
    parked: bool,
    next_attempt_at: Option<DateTime<Utc>>,
}

impl FailureState {
    #[must_use]
    pub fn new(policy: FailurePolicy) -> Self {
        Self {
            policy,
            consecutive_transient: 0,
            consecutive_permanent: 0,
            parked: false,
            next_attempt_at: None,
        }
    }

    /// A state kept elsewhere as its counts of consecutive transient and
    /// permanent failures.
    #[must_use]
    pub fn restore(policy: FailurePolicy, (transient, permanent): (u32, u32)) -> Self {
        Self {
            consecutive_transient: transient,
            consecutive_permanent: permanent,
            parked: permanent >= policy.permanent_park_threshold.max(1),
            ..Self::new(policy)
        }
    }

    #[must_use]
    pub fn is_parked(&self) -> bool {
        self.parked
    }

    #[must_use]
    pub fn next_attempt_at(&self) -> Option<DateTime<Utc>> {
        self.next_attempt_at
    }

    #[must_use]
    pub fn consecutive_transient(&self) -> u32 {
        self.consecutive_transient
    }

    #[must_use]
    pub fn consecutive_permanent(&self) -> u32 {
        self.consecutive_permanent
    }

    /// Returns `true` when `now` has reached or passed any active backoff/park gate.
    #[must_use]
    pub fn can_attempt(&self, now: DateTime<Utc>) -> bool {
        self.next_attempt_at.is_none_or(|at| now >= at)
    }

    /// Reset all failure counters and auto-unpark after a successful cycle.
    pub fn record_success(&mut self) {
        self.consecutive_transient = 0;
        self.consecutive_permanent = 0;
        self.parked = false;
        self.next_attempt_at = None;
    }

    /// Record an error disposition at `now` and return the next scheduling action.
    pub fn record_error(
        &mut self,
        disposition: ErrorDisposition,
        now: DateTime<Utc>,
    ) -> FailureAction {
        match disposition {
            ErrorDisposition::SpaceDeleted | ErrorDisposition::Abort => {
                self.next_attempt_at = None;
                FailureAction::Halt
            }
            ErrorDisposition::PermanentPark => {
                self.consecutive_permanent = self.consecutive_permanent.saturating_add(1);
                if self.consecutive_permanent >= self.policy.permanent_park_threshold.max(1) {
                    self.parked = true;
                    let probe_at = now
                        + ChronoDuration::from_std(self.policy.park_reprobe_interval)
                            .unwrap_or(ChronoDuration::hours(1));
                    self.next_attempt_at = Some(probe_at);
                    return FailureAction::Parked {
                        next_probe_at: probe_at,
                    };
                }
                self.backoff_for_attempt(self.consecutive_permanent, now)
            }
            ErrorDisposition::Retryable
            | ErrorDisposition::RecoverFullRepo
            | ErrorDisposition::RefreshDidAndRetry
            | ErrorDisposition::WriterUnavailable
            | ErrorDisposition::WriterEmpty
            | ErrorDisposition::InvalidInboundRequest => {
                if self.parked {
                    let probe_at = now
                        + ChronoDuration::from_std(self.policy.park_reprobe_interval)
                            .unwrap_or(ChronoDuration::hours(1));
                    self.next_attempt_at = Some(probe_at);
                    return FailureAction::Parked {
                        next_probe_at: probe_at,
                    };
                }
                self.consecutive_permanent = 0;
                self.consecutive_transient = self.consecutive_transient.saturating_add(1);
                self.backoff_for_attempt(self.consecutive_transient, now)
            }
        }
    }

    fn backoff_for_attempt(&mut self, attempt: u32, now: DateTime<Utc>) -> FailureAction {
        let shift = attempt.saturating_sub(1).min(20);
        let mult = 1u64 << shift;
        let delay = self
            .policy
            .base_backoff
            .saturating_mul(mult.min(u32::MAX as u64) as u32)
            .min(self.policy.max_backoff);
        let next_retry_at =
            now + ChronoDuration::from_std(delay).unwrap_or(ChronoDuration::seconds(900));
        self.next_attempt_at = Some(next_retry_at);
        FailureAction::Backoff { next_retry_at }
    }
}

/// Configuration for [`SpaceDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverConfig {
    pub sweep_interval: Duration,
    pub reauth_check_interval: Duration,
    pub failure_policy: FailurePolicy,
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            sweep_interval: Duration::from_secs(60),
            reauth_check_interval: Duration::from_secs(30),
            failure_policy: FailurePolicy::default(),
        }
    }
}

/// Terminal reason returned by [`SpaceDriver::run`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverStopReason {
    Cancelled,
    SpaceDeleted,
    Aborted,
}

/// Timer, backoff, proactive credential renewal, and cancellation wrapper around
/// a single [`SpaceSyncer`].
pub struct SpaceDriver<S: SpaceStore> {
    syncer: Arc<SpaceSyncer<S>>,
    config: DriverConfig,
    cancel: CancellationToken,
    failure_state: Arc<RwLock<FailureState>>,
    ready: Arc<AtomicBool>,
}

impl<S: SpaceStore> SpaceDriver<S> {
    #[must_use]
    pub fn new(
        syncer: Arc<SpaceSyncer<S>>,
        config: DriverConfig,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            syncer,
            config,
            cancel,
            failure_state: Arc::new(RwLock::new(FailureState::new(config.failure_policy))),
            ready: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Shared readiness flag flipped to `true` after the first successful sweep
    /// and to `false` if parked or stopped due to `SpaceDeleted`.
    #[must_use]
    pub fn ready_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.ready)
    }

    pub async fn failure_state(&self) -> FailureState {
        self.failure_state.read().await.clone()
    }

    /// Execute one sweep attempt and update [`FailureState`] and readiness.
    pub async fn step_once(&self) -> Result<SweepReport, DaemonError> {
        match self.syncer.sweep().await {
            Ok(report) => {
                self.failure_state.write().await.record_success();
                self.ready.store(true, Ordering::Release);
                Ok(report)
            }
            Err(err) => {
                let disp = err.disposition();
                let now = self.syncer.config().clock.now();
                let action = self.failure_state.write().await.record_error(disp, now);
                self.syncer.resources().metrics.record_error(disp);
                if matches!(action, FailureAction::Parked { .. } | FailureAction::Halt) {
                    self.ready.store(false, Ordering::Release);
                }
                Err(err)
            }
        }
    }

    /// Proactively renew the cached credential if it has reached its 80% TTL mark.
    /// Returns `Err(DaemonError::SpaceDeleted)` if the authority confirms deletion.
    async fn maybe_proactive_reauth(&self) -> Result<(), DaemonError> {
        let Some(cred) = self.syncer.cached_credential().await else {
            return Ok(());
        };
        let now = self.syncer.config().clock.now().timestamp().max(0) as u64;
        if now < cred.renew_at() {
            return Ok(());
        }
        match self.syncer.authorize().await {
            Ok(_) => Ok(()),
            Err(err) if err.disposition() == ErrorDisposition::SpaceDeleted => {
                self.ready.store(false, Ordering::Release);
                Err(err)
            }
            Err(err) => {
                let disp = err.disposition();
                let now = self.syncer.config().clock.now();
                let action = self.failure_state.write().await.record_error(disp, now);
                self.syncer.resources().metrics.record_error(disp);
                if matches!(action, FailureAction::Parked { .. }) {
                    self.ready.store(false, Ordering::Release);
                }
                Ok(())
            }
        }
    }

    /// Drive the space until `cancel` is triggered or `SpaceDeleted` is confirmed.
    pub async fn run(&self) -> DriverStopReason {
        let deleted = self.syncer.deleted_token();
        let sweep_sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(sweep_sleep);

        let reauth_interval = self
            .config
            .reauth_check_interval
            .max(Duration::from_millis(1));
        let mut reauth_ticker = tokio::time::interval(reauth_interval);
        reauth_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so initial sweep drives first auth.
        reauth_ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    self.ready.store(false, Ordering::Release);
                    return DriverStopReason::Cancelled;
                }
                _ = deleted.cancelled() => {
                    self.ready.store(false, Ordering::Release);
                    return DriverStopReason::SpaceDeleted;
                }
                _ = &mut sweep_sleep => {
                    let next_delay = match self.step_once().await {
                        Ok(_) => self.config.sweep_interval,
                        Err(err) if err.disposition() == ErrorDisposition::SpaceDeleted => {
                            return DriverStopReason::SpaceDeleted;
                        }
                        Err(err) if err.disposition() == ErrorDisposition::Abort => {
                            return DriverStopReason::Aborted;
                        }
                        Err(_) => {
                            let now = self.syncer.config().clock.now();
                            self.failure_state
                                .read()
                                .await
                                .next_attempt_at()
                                .map_or(self.config.sweep_interval, |at| {
                                    at.signed_duration_since(now)
                                        .to_std()
                                        .unwrap_or(Duration::ZERO)
                                })
                        }
                    };
                    sweep_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + next_delay);
                }
                _ = reauth_ticker.tick() => {
                    let now = self.syncer.config().clock.now();
                    let eligible = {
                        let st = self.failure_state.read().await;
                        !st.is_parked() && st.can_attempt(now)
                    };
                    if eligible
                        && matches!(
                            self.maybe_proactive_reauth().await,
                            Err(ref e) if e.disposition() == ErrorDisposition::SpaceDeleted
                        )
                    {
                        return DriverStopReason::SpaceDeleted;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NoopAuthProvider;
    use crate::identity::{IdentityResolver, ResolvedIdentity};
    use crate::metrics::NoopMetrics;
    use crate::store::InMemoryStore;
    use crate::sync::SyncerResources;
    use crate::types::{Clock, Did, SpaceSyncerConfig};
    use async_trait::async_trait;
    use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
    use rsky_space::SpaceId;
    use serde_json::json;
    use std::sync::RwLock as StdRwLock;
    use tokio::sync::Semaphore;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct FixedClock(StdRwLock<DateTime<Utc>>);
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.read().unwrap()
        }
    }

    struct StaticResolver(Url);
    #[async_trait]
    impl IdentityResolver for StaticResolver {
        async fn resolve(
            &self,
            _did: &Did,
            _force_refresh: bool,
        ) -> Result<ResolvedIdentity, DaemonError> {
            Ok(ResolvedIdentity {
                pds_url: self.0.clone(),
                kem_key: None,
                signing_key: None,
            })
        }
    }

    fn mock_auth_responder(space: &SpaceId, iat: u64, exp: u64) -> impl wiremock::Respond {
        let space_ref = space.space_ref();
        let authority = space.authority.clone();
        move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let kid = body["credentialKey"].as_str().unwrap().to_string();
            let h = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                serde_json::to_vec(
                    &json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}),
                )
                .unwrap(),
            );
            let p = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                serde_json::to_vec(&json!({
                    "iss": authority,
                    "sub": space_ref,
                    "jti": "j1",
                    "iat": iat,
                    "exp": exp,
                    "cnf": {"kid": kid}
                }))
                .unwrap(),
            );
            ResponseTemplate::new(200).set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
        }
    }

    #[test]
    fn failure_state_exponential_backoff_parking_reprobe_and_auto_unpark() {
        let policy = FailurePolicy::default();
        let mut state = FailureState::new(policy);
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        assert!(state.can_attempt(t0));
        assert!(!state.is_parked());

        // Transient exponential backoff: 30, 60, 120, 240, 480, 900, 900.
        let expected_secs = [30, 60, 120, 240, 480, 900, 900];
        for (i, secs) in expected_secs.iter().enumerate() {
            let act = state.record_error(ErrorDisposition::Retryable, t0);
            assert_eq!(
                act,
                FailureAction::Backoff {
                    next_retry_at: t0 + ChronoDuration::seconds(*secs)
                }
            );
            assert_eq!(state.consecutive_transient(), (i + 1) as u32);
            assert!(!state.can_attempt(t0 + ChronoDuration::seconds(*secs - 1)));
            assert!(state.can_attempt(t0 + ChronoDuration::seconds(*secs)));
        }

        // Recovery resets counters.
        state.record_success();
        assert_eq!(state.consecutive_transient(), 0);
        assert_eq!(state.consecutive_permanent(), 0);
        assert!(!state.is_parked());
        assert!(state.next_attempt_at().is_none());

        // 3 consecutive PermanentPark errors -> Parked with 1h reprobe.
        assert!(matches!(
            state.record_error(ErrorDisposition::PermanentPark, t0),
            FailureAction::Backoff { .. }
        ));
        assert!(matches!(
            state.record_error(ErrorDisposition::PermanentPark, t0),
            FailureAction::Backoff { .. }
        ));
        // Interleaved Retryable resets consecutive_permanent back to 0.
        assert!(matches!(
            state.record_error(ErrorDisposition::Retryable, t0),
            FailureAction::Backoff { .. }
        ));
        assert_eq!(state.consecutive_permanent(), 0);
        assert!(!state.is_parked());

        for _ in 0..2 {
            assert!(matches!(
                state.record_error(ErrorDisposition::PermanentPark, t0),
                FailureAction::Backoff { .. }
            ));
        }
        assert!(!state.is_parked());
        assert_eq!(
            state.record_error(ErrorDisposition::PermanentPark, t0),
            FailureAction::Parked {
                next_probe_at: t0 + ChronoDuration::seconds(3600)
            }
        );
        assert!(state.is_parked());
        assert_eq!(state.consecutive_permanent(), 3);

        // Transient error while parked stays Parked on reprobe cadence.
        assert_eq!(
            state.record_error(ErrorDisposition::Retryable, t0),
            FailureAction::Parked {
                next_probe_at: t0 + ChronoDuration::seconds(3600)
            }
        );
        assert!(state.is_parked());

        // Recovery auto-unparks.
        state.record_success();
        assert!(!state.is_parked());
        assert_eq!(state.consecutive_permanent(), 0);

        // SpaceDeleted halts immediately.
        assert_eq!(
            state.record_error(ErrorDisposition::SpaceDeleted, t0),
            FailureAction::Halt
        );
        assert_eq!(
            state.record_error(ErrorDisposition::Abort, t0),
            FailureAction::Halt
        );
    }

    #[tokio::test]
    async fn driver_runs_parks_reauths_and_halts_on_space_deleted_or_cancel() {
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let clock = Arc::new(FixedClock(StdRwLock::new(
            DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
        )));

        let mut cfg = SpaceSyncerConfig::new(space.clone());
        cfg.clock = clock.clone();
        let resources = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(1)),
            blob_transfer_limiter: Arc::new(Semaphore::new(1)),
            safe_http: SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap(),
            resolver: Arc::new(StaticResolver(url)),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
        };
        let store = Arc::new(InMemoryStore::new(space.clone()));
        let syncer = Arc::new(SpaceSyncer::new(
            cfg,
            store,
            Arc::new(NoopAuthProvider),
            resources,
        ));

        // 1. 3 consecutive AppNotAuthorized -> parks and clears ready flag.
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({"error": "AppNotAuthorized", "message": "denied"})),
            )
            .mount(&server)
            .await;
        let cancel = CancellationToken::new();
        let driver = SpaceDriver::new(
            syncer.clone(),
            DriverConfig {
                sweep_interval: Duration::from_millis(15),
                reauth_check_interval: Duration::from_millis(10),
                failure_policy: FailurePolicy {
                    base_backoff: Duration::from_millis(5),
                    max_backoff: Duration::from_millis(20),
                    permanent_park_threshold: 3,
                    park_reprobe_interval: Duration::from_millis(25),
                },
            },
            cancel.clone(),
        );
        let ready = driver.ready_flag();
        assert!(!ready.load(Ordering::Acquire));
        // No cached credential yet -> proactive reauth is a no-op.
        driver.maybe_proactive_reauth().await.unwrap();
        for _ in 0..3 {
            assert!(driver.step_once().await.is_err());
        }
        assert!(driver.failure_state().await.is_parked());
        assert!(!ready.load(Ordering::Acquire));

        // 2. Host recovers -> step_once succeeds, auto-unparks, sets ready = true.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(mock_auth_responder(&space, 1_700_000_000, 1_700_000_600))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"repos": []})))
            .mount(&server)
            .await;
        driver.step_once().await.unwrap();
        assert!(!driver.failure_state().await.is_parked());
        assert!(ready.load(Ordering::Acquire));

        // 3. `run()` executes >= 2 sweeps even when reauth_check_interval < sweep_interval.
        let sweep_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sweep_hits_c = sweep_hits.clone();
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(mock_auth_responder(&space, 1_700_000_000, 1_700_000_600))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(move |_req: &wiremock::Request| {
                sweep_hits_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(json!({"repos": []}))
            })
            .mount(&server)
            .await;
        let cancel_ok = CancellationToken::new();
        let driver_ok = SpaceDriver::new(
            syncer.clone(),
            DriverConfig {
                sweep_interval: Duration::from_millis(20),
                reauth_check_interval: Duration::from_millis(5),
                failure_policy: FailurePolicy::default(),
            },
            cancel_ok.clone(),
        );
        let cancel_ok_c = cancel_ok.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(55)).await;
            cancel_ok_c.cancel();
        });
        assert_eq!(driver_ok.run().await, DriverStopReason::Cancelled);
        assert!(
            sweep_hits.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "expected >= 2 sweeps when sweep_interval > reauth_check_interval"
        );

        // 3b. Inbound SpaceDeleted (via syncer.deleted_token()) immediately halts run().
        let mut cfg_del = SpaceSyncerConfig::new(space.clone());
        cfg_del.clock = clock.clone();
        let syncer_del = Arc::new(SpaceSyncer::new(
            cfg_del,
            Arc::new(InMemoryStore::new(space.clone())),
            Arc::new(NoopAuthProvider),
            syncer.resources().clone(),
        ));
        let driver_del = SpaceDriver::new(
            syncer_del.clone(),
            DriverConfig {
                sweep_interval: Duration::from_secs(60),
                reauth_check_interval: Duration::from_secs(30),
                failure_policy: FailurePolicy::default(),
            },
            CancellationToken::new(),
        );
        let del_tok = syncer_del.deleted_token();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            del_tok.cancel();
        });
        assert_eq!(driver_del.run().await, DriverStopReason::SpaceDeleted);
        assert!(!driver_del.ready_flag().load(Ordering::Acquire));

        // 4. Proactive reauth check: before 80% TTL is a no-op; past 80% TTL renews;
        //    transient error is logged and swallowed.
        driver.maybe_proactive_reauth().await.unwrap();
        *clock.0.write().unwrap() = DateTime::from_timestamp(1_700_000_500, 0).unwrap();
        driver.maybe_proactive_reauth().await.unwrap();

        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(ResponseTemplate::new(500).set_body_string("transient"))
            .mount(&server)
            .await;
        driver.maybe_proactive_reauth().await.unwrap();

        // 3 consecutive PermanentPark errors during proactive reauth park and clear ready.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({"error": "AppNotAuthorized", "message": "denied"})),
            )
            .mount(&server)
            .await;
        for _ in 0..3 {
            driver.maybe_proactive_reauth().await.unwrap();
        }
        assert!(driver.failure_state().await.is_parked());
        assert!(!ready.load(Ordering::Acquire));

        // 5. `run()` handles backoff on transient error, then stops cleanly on CancellationToken.
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_clone.cancel();
        });
        assert_eq!(driver.run().await, DriverStopReason::Cancelled);

        // 6. `run()` halts with DriverStopReason::SpaceDeleted when authority confirms deletion.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "SpaceDeleted", "message": "gone"})),
            )
            .mount(&server)
            .await;
        let driver2 = SpaceDriver::new(
            syncer.clone(),
            DriverConfig::default(),
            CancellationToken::new(),
        );
        assert_eq!(driver2.run().await, DriverStopReason::SpaceDeleted);
        assert!(!driver2.ready_flag().load(Ordering::Acquire));

        // 7. Reauth-ticker SpaceDeleted path: sweep succeeds with short-lived cred already past 80%,
        //    then reauth ticker hits SpaceDeleted and halts.
        server.reset().await;
        let auth_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let auth_count_c = auth_count.clone();
        let sp_ref_del = space.space_ref();
        let sp_auth_del = space.authority.clone();
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(move |req: &wiremock::Request| {
                if auth_count_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                    return ResponseTemplate::new(400)
                        .set_body_json(json!({"error": "SpaceDeleted", "message": "gone"}));
                }
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let kid = body["credentialKey"].as_str().unwrap().to_string();
                let h = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(
                        &json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}),
                    )
                    .unwrap(),
                );
                let p = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(&json!({
                        "iss": sp_auth_del,
                        "sub": sp_ref_del,
                        "jti": "j1",
                        "iat": 1_700_000_000u64,
                        "exp": 1_700_000_100u64,
                        "cnf": {"kid": kid}
                    }))
                    .unwrap(),
                );
                ResponseTemplate::new(200)
                    .set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"repos": []})))
            .mount(&server)
            .await;
        let mut cfg3 = SpaceSyncerConfig::new(space.clone());
        cfg3.clock = clock.clone();
        let syncer3 = Arc::new(SpaceSyncer::new(
            cfg3,
            Arc::new(InMemoryStore::new(space)),
            Arc::new(NoopAuthProvider),
            syncer.resources().clone(),
        ));
        let driver3 = SpaceDriver::new(
            syncer3,
            DriverConfig {
                sweep_interval: Duration::from_secs(60),
                reauth_check_interval: Duration::from_millis(10),
                failure_policy: FailurePolicy::default(),
            },
            CancellationToken::new(),
        );
        assert_eq!(driver3.run().await, DriverStopReason::SpaceDeleted);
        assert!(!driver3.ready_flag().load(Ordering::Acquire));
    }
}
