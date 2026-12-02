//! Publishes each hosted account's `#atproto_kem` key in its DID document.
//!
//! A host with many accounts submits one PLC operation per account, so the
//! publisher paces itself and backs off as a whole when the directory pushes
//! back, as the reference PDS does.

use crate::actor_store::ActorStore;
use crate::apis::com::atproto::sync::list_repos::paginate_repos;
use crate::db::pagination::TimeCidKeyset;
use crate::db::sqlite::Db;
use crate::kem::{kem_did_key, KemRetry, KEM_KEY_ID};
use crate::metrics::record_kem_key;
use crate::plc::operations::{normalize_op, update_kem_key_op};
use crate::plc::types::{CompatibleOp, CompatibleOpOrTombstone, OpOrTombstone, Operation};
use crate::plc::{self, directory_status};
use crate::sequencer::Sequencer;
use anyhow::Result;
use rsky_common::env::{env_int, env_str};
use rsky_crypto::utils::encode_did_key;
use secp256k1::Keypair;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const DEFAULT_PUBLISH_INTERVAL: Duration = Duration::from_millis(4_500);
const PAGE_SIZE: i64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationState {
    /// The publisher does not run. Accounts created here still get a key in their genesis operation.
    Disabled,
    Enabled,
    /// The operator says every account's key is published, so an operation that omits it is refused.
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationConfig {
    pub state: MigrationState,
    pub publish_interval: Duration,
}

impl MigrationConfig {
    pub fn from_env() -> Self {
        Self::parse(
            env_str("PDS_SPACES_MIGRATION").as_deref(),
            env_int("PDS_SPACES_MIGRATION_PUBLISH_INTERVAL_MS"),
        )
    }

    fn parse(state: Option<&str>, publish_interval_ms: Option<usize>) -> Self {
        let state = match state {
            None | Some("disabled") => MigrationState::Disabled,
            Some("enabled") => MigrationState::Enabled,
            Some("complete") => MigrationState::Complete,
            Some(other) => panic!(
                "PDS_SPACES_MIGRATION must be one of disabled, enabled, complete, got \"{other}\""
            ),
        };
        let publish_interval = publish_interval_ms.map_or(DEFAULT_PUBLISH_INTERVAL, |ms| {
            Duration::from_millis(ms as u64)
        });
        Self {
            state,
            publish_interval,
        }
    }
}

/// Why this host cannot publish an account's key itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unpublishable {
    Tombstoned,
    RotationKeyNotHeld,
    SigningKeyNotHeld,
}

impl Unpublishable {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tombstoned => "tombstoned",
            Self::RotationKeyNotHeld => "rotation-key-not-held",
            Self::SigningKeyNotHeld => "signing-key-not-held",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Published,
    Unpublishable(Unpublishable),
    /// Not published this pass; the next pass tries again.
    Failed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassReport {
    pub published: usize,
    pub already_published: usize,
    pub unpublishable: usize,
    pub failed: usize,
    /// Accounts left alone: taken down, deactivated, not a `did:plc`, or not accepting writes here.
    pub skipped: usize,
    /// Accounts an earlier pass could not publish, whose retry time has not come.
    pub waiting: usize,
    pub backoffs: usize,
}

/// How long the publisher waits: between passes, after the directory pushes back, and before
/// it returns to an account it could not publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pacing {
    pub rescan_interval: Duration,
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
    pub retry_base: Duration,
    pub retry_cap: Duration,
}

impl Default for Pacing {
    fn default() -> Self {
        Self {
            rescan_interval: Duration::from_secs(3600),
            backoff_base: Duration::from_secs(30),
            backoff_cap: Duration::from_secs(3600),
            retry_base: Duration::from_secs(60),
            retry_cap: Duration::from_secs(24 * 3600),
        }
    }
}

fn doubling(base: Duration, attempts: u32, cap: Duration) -> Duration {
    base.saturating_mul(2u32.saturating_pow(attempts)).min(cap)
}

impl Pacing {
    fn backoff(&self, attempts: u32) -> Duration {
        doubling(self.backoff_base, attempts, self.backoff_cap)
    }

    fn retry(&self, attempts: u32) -> Duration {
        doubling(self.retry_base, attempts, self.retry_cap)
    }
}

fn now_ms() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |now| now.as_millis() as u64)
}

/// The directory is overloaded or unreachable, as opposed to refusing this one operation. An
/// answer that cannot be read is the account's failure, so it is not retried on the spot.
fn is_pushback(error: &anyhow::Error) -> bool {
    match directory_status(error) {
        Some(status) => status == 429 || status >= 500,
        None => error
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|error| !error.is_decode()),
    }
}

/// How long a publish in progress is given to finish when the server shuts down.
pub const STOP_GRACE: Duration = Duration::from_secs(3);

/// A started publisher, kept by the server so that shutdown stops it.
pub struct Running {
    stop: CancellationToken,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Running {
    /// Stops the publisher and says whether it stopped within `grace`. A publish still in
    /// progress by then is abandoned, and the next start completes it.
    pub async fn stop(&self, grace: Duration) -> bool {
        self.stop.cancel();
        let task = self.task.lock().expect("publisher task poisoned").take();
        let Some(mut task) = task else {
            return true;
        };
        let stopped = tokio::time::timeout(grace, &mut task).await.is_ok();
        if !stopped {
            tracing::warn!(?grace, "spaces migration publisher did not stop in time");
            task.abort();
        }
        stopped
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

pub struct Publisher {
    pub config: MigrationConfig,
    pub pacing: Pacing,
    pub actor_store: ActorStore,
    pub account_db: Db,
    pub sequencer: Sequencer,
    pub plc: plc::Client,
    pub rotation_key: Keypair,
    pub stop: CancellationToken,
    /// Signalled when an account may have become publishable, so the next pass starts now.
    pub wake: Arc<Notify>,
}

impl Publisher {
    pub fn spawn(self) -> Running {
        Running {
            stop: self.stop.clone(),
            task: Mutex::new(Some(tokio::spawn(self.run()))),
        }
    }

    pub async fn run(mut self) {
        loop {
            match self.pass().await {
                Ok(report) => tracing::info!(?report, "spaces migration pass complete"),
                Err(error) => tracing::error!(%error, "spaces migration pass failed"),
            }
            if !self.rest().await {
                break;
            }
        }
        tracing::info!("spaces migration publisher stopped");
    }

    /// Waits for the next pass: the rescan interval, or less when woken. False once stopped.
    async fn rest(&self) -> bool {
        tokio::select! {
            biased;
            () = self.stop.cancelled() => false,
            () = self.wake.notified() => true,
            () = tokio::time::sleep(self.pacing.rescan_interval) => true,
        }
    }

    /// Waits, unless the publisher is stopped first. False once it is stopped.
    async fn pause(&self, wait: Duration) -> bool {
        tokio::select! {
            biased;
            () = self.stop.cancelled() => false,
            () = tokio::time::sleep(wait) => true,
        }
    }

    /// Visits every hosted account once, publishing the keys that are neither recorded as
    /// published nor waiting to be retried. A stop ends the pass early.
    pub async fn pass(&mut self) -> Result<PassReport> {
        let keyset = TimeCidKeyset::new("actor.\"createdAt\"", "actor.did");
        let mut report = PassReport::default();
        let mut cursor = None;
        loop {
            let rows = paginate_repos(&self.account_db, PAGE_SIZE, cursor).await?;
            let seen: Vec<(String, String)> = rows
                .iter()
                .map(|row| (row.created_at.clone(), row.did.clone()))
                .collect();
            for row in rows {
                let inactive = row.deactivated_at.is_some() || row.takedown_ref.is_some();
                let admitted = self.actor_store.admission.admit_mutation(&row.did).is_ok();
                if inactive || !admitted || !row.did.starts_with("did:plc:") {
                    report.skipped += 1;
                } else if self.is_recorded(&row.did).await {
                    report.already_published += 1;
                } else if self.is_waiting(&row.did).await {
                    report.waiting += 1;
                } else {
                    let attempted = self.attempt(&row.did, &mut report).await;
                    if !(attempted && self.pause(self.config.publish_interval).await) {
                        return Ok(report);
                    }
                }
            }
            cursor = keyset.pack_from_result(&seen)?;
            if cursor.is_none() {
                return Ok(report);
            }
        }
    }

    async fn is_recorded(&self, did: &str) -> bool {
        let recorded = async {
            let Some(key) = self.actor_store.kem_key(did).await? else {
                return Ok(false);
            };
            let published = self.actor_store.kem_published(did).await?;
            anyhow::Ok(published == Some(kem_did_key(&key)?))
        };
        recorded.await.unwrap_or(false)
    }

    async fn is_waiting(&self, did: &str) -> bool {
        let retry = self.actor_store.kem_retry(did).await;
        retry.is_ok_and(|retry| retry.is_some_and(|retry| retry.retry_at > now_ms()))
    }

    /// Records why the account was left, so that passes skip it until its retry time: a minute
    /// after the first attempt, doubling up to a day.
    async fn defer(&self, did: &str, reason: &str) {
        let recorded = async {
            let _held = self.actor_store.hold_mutation(did).await?;
            let earlier = self.actor_store.kem_retry(did).await.ok().flatten();
            let attempts = earlier.map_or(0, |retry| retry.attempts);
            let retry = KemRetry {
                reason: reason.to_owned(),
                attempts: attempts.saturating_add(1),
                retry_at: now_ms() + self.pacing.retry(attempts).as_millis() as u64,
            };
            self.actor_store.set_kem_retry(did, &retry).await
        };
        if let Err(error) = recorded.await {
            tracing::warn!(did, %error, "could not record when to retry the KEM key");
        }
    }

    /// False when the publisher was stopped while it waited on the directory, which says
    /// nothing about the account.
    async fn attempt(&mut self, did: &str, report: &mut PassReport) -> bool {
        let mut backoffs = 0;
        let outcome = loop {
            match self.publish(did).await {
                Ok(outcome) => break outcome,
                Err(error) if is_pushback(&error) => {
                    let wait = self.pacing.backoff(backoffs);
                    tracing::warn!(did, %error, ?wait, "the plc directory pushed back");
                    record_kem_key("backoff");
                    report.backoffs += 1;
                    backoffs += 1;
                    if !self.pause(wait).await {
                        return false;
                    }
                }
                Err(error) => {
                    tracing::warn!(did, %error, "could not publish the KEM key");
                    break Outcome::Failed;
                }
            }
        };
        match outcome {
            Outcome::Published => {
                tracing::info!(did, "published the KEM key");
                record_kem_key("published");
                report.published += 1;
            }
            Outcome::Unpublishable(reason) => {
                let reason = reason.as_str();
                tracing::info!(did, reason, "the KEM key is unpublishable");
                record_kem_key(reason);
                self.defer(did, reason).await;
                report.unpublishable += 1;
            }
            Outcome::Failed => {
                record_kem_key("failed");
                self.defer(did, "failed").await;
                report.failed += 1;
            }
        }
        true
    }

    /// Every step is idempotent, so a run cut short is completed by the next: the key is on
    /// disk before it is published, and the account is recorded only after `#identity` is out.
    /// The account is held as a client mutation holds it, so a drain waits for the run to end.
    pub async fn publish(&mut self, did: &str) -> Result<Outcome> {
        let _held = self.actor_store.hold_mutation(did).await?;
        let kem_key = kem_did_key(&self.actor_store.ensure_kem_key(did).await?)?;
        let signing_key = encode_did_key(&self.actor_store.keypair(did).await?.public_key());
        let plc_did = did.to_owned();
        let last_op = match self.plc.get_last_op(&plc_did).await? {
            CompatibleOpOrTombstone::Tombstone(_) => {
                return Ok(Outcome::Unpublishable(Unpublishable::Tombstoned))
            }
            CompatibleOpOrTombstone::CreateOpV1(op) => CompatibleOp::CreateOpV1(op),
            CompatibleOpOrTombstone::Operation(op) => CompatibleOp::Operation(op),
        };
        let current = normalize_op(last_op.clone());
        if current.verification_methods.get(KEM_KEY_ID) != Some(&kem_key) {
            if let Some(reason) = self.why_unpublishable(&current, &signing_key) {
                return Ok(Outcome::Unpublishable(reason));
            }
            let signer = self.rotation_key.secret_key();
            let op = update_kem_key_op(last_op, &signer, kem_key.clone()).await?;
            let op = OpOrTombstone::Operation(op);
            self.plc.send_operation(&plc_did, &op).await?;
        }
        self.sequencer.sequence_identity_evt(plc_did, None).await?;
        self.actor_store.set_kem_published(did, &kem_key).await?;
        Ok(Outcome::Published)
    }

    fn why_unpublishable(&self, current: &Operation, signing_key: &str) -> Option<Unpublishable> {
        let rotation_key = encode_did_key(&self.rotation_key.public_key());
        if !current.rotation_keys.contains(&rotation_key) {
            return Some(Unpublishable::RotationKeyNotHeld);
        }
        // The document naming our signing key is what says this host still holds the account.
        let names_our_key = current.verification_methods.get("atproto");
        if names_our_key.map(String::as_str) != Some(signing_key) {
            return Some(Unpublishable::SigningKeyNotHeld);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_manager::AccountManager;
    use crate::admission::{Admission, NotAdmitted};
    use crate::config::ActorStoreConfig;
    use crate::crawlers::Crawlers;
    use crate::lifecycle::LifecycleStore;
    use crate::locks::LockDir;
    use crate::plc::test_support::MockPlc;
    use crate::plc::DirectoryError;
    use rusqlite::params;
    use secp256k1::{Secp256k1, SecretKey};
    use serde_json::{json, Value};
    use std::collections::BTreeMap;

    const ALICE: &str = "did:plc:alice";
    const BOB: &str = "did:plc:bob";

    fn keypair(byte: u8) -> Keypair {
        Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[byte; 32]).unwrap(),
        )
    }

    struct World {
        _dir: tempfile::TempDir,
        plc: MockPlc,
        publisher: Publisher,
    }

    impl World {
        async fn kem_key(&self, did: &str) -> String {
            let key = self.publisher.actor_store.kem_key(did).await.unwrap();
            kem_did_key(&key.unwrap()).unwrap()
        }

        async fn identity_events(&self) -> Vec<String> {
            let sql = "SELECT did FROM repo_seq WHERE \"eventType\" = 'identity' ORDER BY seq";
            self.publisher
                .sequencer
                .db
                .run(move |conn| {
                    let mut stmt = conn.prepare(sql)?;
                    let dids = stmt.query_map([], |row| row.get::<_, String>(0))?;
                    Ok(dids.collect::<Result<Vec<String>, rusqlite::Error>>()?)
                })
                .await
                .unwrap()
        }

        /// An account in the account database, with a store when `keypair` is given.
        async fn account(
            &self,
            did: &str,
            created_at: &str,
            status: (bool, bool),
            key: Option<u8>,
        ) {
            if let Some(byte) = key {
                let store = &self.publisher.actor_store;
                store.create(did, &keypair(byte)).await.unwrap();
            }
            let (did, created_at) = (did.to_owned(), created_at.to_owned());
            let (deactivated, taken_down) = status;
            self.publisher
                .account_db
                .run(move |conn| {
                    conn.execute(
                        "INSERT INTO actor (did, handle, \"createdAt\", \"deactivatedAt\", \"takedownRef\") \
                         VALUES (?1, NULL, ?2, ?3, ?4)",
                        params![
                            did,
                            created_at,
                            deactivated.then_some("2026-01-02T00:00:00.000Z"),
                            taken_down.then_some("mod"),
                        ],
                    )?;
                    conn.execute(
                        "INSERT INTO repo_root (did, cid, rev, \"indexedAt\") VALUES (?1, 'cid', 'rev', ?2)",
                        params![did, created_at],
                    )?;
                    Ok(())
                })
                .await
                .unwrap();
        }

        /// The operation the directory serves for `did`, as this host would have published it.
        fn serve(&self, did: &str, rotation_key: &Keypair, signing_key: &Keypair) {
            self.plc.set_last_op(
                did,
                json!({
                    "type": "plc_operation",
                    "rotationKeys": [encode_did_key(&rotation_key.public_key())],
                    "verificationMethods": { "atproto": encode_did_key(&signing_key.public_key()) },
                    "alsoKnownAs": [format!("at://{did}.test")],
                    "services": {
                        "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": "https://pds.test" }
                    },
                    "prev": null,
                    "sig": "c2ln"
                }),
            );
        }
    }

    async fn world() -> World {
        let dir = tempfile::tempdir().unwrap();
        let rotation_key = keypair(0x11);
        let plc = MockPlc::start(&encode_did_key(&rotation_key.public_key()), BTreeMap::new());
        let lifecycle = LifecycleStore::open(dir.path().join("rsky/lifecycle.sqlite"))
            .await
            .unwrap();
        let sequencer_db =
            crate::sequencer::db::get_migrated_db(dir.path().join("sequencer.sqlite"))
                .await
                .unwrap();
        let account_db =
            crate::account_manager::db::get_migrated_db(dir.path().join("account.sqlite"))
                .await
                .unwrap();
        let publisher = Publisher {
            config: MigrationConfig::parse(Some("enabled"), Some(0)),
            pacing: Pacing {
                rescan_interval: Duration::from_millis(5),
                backoff_base: Duration::from_millis(1),
                backoff_cap: Duration::from_millis(4),
                retry_base: Duration::from_secs(60),
                retry_cap: Duration::from_secs(24 * 3600),
            },
            actor_store: ActorStore::new(
                &ActorStoreConfig {
                    directory: dir.path().join("actors").to_str().unwrap().to_owned(),
                    cache_size: 10,
                },
                crate::background::BackgroundQueue::default(),
                lifecycle,
            ),
            account_db,
            sequencer: Sequencer::new(
                sequencer_db,
                Crawlers::new("pds.test".to_owned(), vec![]),
                None,
            ),
            plc: plc::Client::new(plc.url.clone()),
            rotation_key,
            stop: CancellationToken::new(),
            wake: Arc::default(),
        };
        World {
            _dir: dir,
            plc,
            publisher,
        }
    }

    #[test]
    fn the_migration_settings_are_parsed() {
        assert_eq!(
            MigrationConfig::parse(None, None),
            MigrationConfig {
                state: MigrationState::Disabled,
                publish_interval: DEFAULT_PUBLISH_INTERVAL,
            }
        );
        assert_eq!(
            MigrationConfig::parse(Some("disabled"), None).state,
            MigrationState::Disabled
        );
        assert_eq!(
            MigrationConfig::parse(Some("enabled"), Some(250)),
            MigrationConfig {
                state: MigrationState::Enabled,
                publish_interval: Duration::from_millis(250),
            }
        );
        assert_eq!(
            MigrationConfig::parse(Some("complete"), None).state,
            MigrationState::Complete
        );
    }

    #[test]
    #[should_panic(expected = "PDS_SPACES_MIGRATION must be one of disabled, enabled, complete")]
    fn an_unknown_migration_state_is_refused() {
        MigrationConfig::parse(Some("on"), None);
    }

    #[test]
    fn the_backoff_doubles_up_to_its_cap() {
        let pacing = Pacing::default();
        assert_eq!(pacing.rescan_interval, Duration::from_secs(3600));
        assert_eq!(pacing.backoff(0), Duration::from_secs(30));
        assert_eq!(pacing.backoff(1), Duration::from_secs(60));
        assert_eq!(pacing.backoff(6), Duration::from_secs(1920));
        assert_eq!(pacing.backoff(7), Duration::from_secs(3600));
        assert_eq!(pacing.backoff(64), Duration::from_secs(3600));
        assert_eq!(pacing.retry(0), Duration::from_secs(60));
        assert_eq!(pacing.retry(3), Duration::from_secs(480));
        assert_eq!(pacing.retry(10), Duration::from_secs(61_440));
        assert_eq!(pacing.retry(11), Duration::from_secs(86_400));
        assert_eq!(pacing.retry(64), Duration::from_secs(86_400));
    }

    #[test]
    fn only_an_overloaded_or_unreachable_directory_is_pushback() {
        let refused = |status| {
            anyhow::Error::new(DirectoryError {
                status,
                body: String::new(),
            })
        };
        assert!(is_pushback(&refused(429)));
        assert!(is_pushback(&refused(500)));
        assert!(is_pushback(&refused(503)));
        assert!(!is_pushback(&refused(400)));
        assert!(!is_pushback(&refused(412)));
        assert!(!is_pushback(&anyhow::anyhow!("no such file")));
    }

    #[tokio::test]
    async fn an_unreachable_directory_is_pushback() {
        let unreachable = plc::Client::new("http://127.0.0.1:1".to_owned());
        let error = unreachable
            .get_last_op(&ALICE.to_owned())
            .await
            .unwrap_err();
        assert!(is_pushback(&error));
    }

    #[tokio::test]
    async fn the_key_is_published_once_and_recorded() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));

        assert_eq!(
            world.publisher.publish(ALICE).await.unwrap(),
            Outcome::Published
        );

        let kem_key = world.kem_key(ALICE).await;
        let posted = world.plc.posted();
        assert_eq!(posted.len(), 1);
        assert_eq!(posted[0]["verificationMethods"]["atproto_kem"], kem_key);
        assert_eq!(
            posted[0]["verificationMethods"]["atproto"],
            encode_did_key(&keypair(0x22).public_key())
        );
        assert_eq!(
            posted[0]["alsoKnownAs"],
            json!([format!("at://{ALICE}.test")])
        );
        let prev = posted[0]["prev"].as_str().unwrap();
        assert_eq!(world.plc.if_matches(), vec![Some(format!("\"{prev}\""))]);
        assert_eq!(world.identity_events().await, vec![ALICE]);
        let store = &world.publisher.actor_store;
        assert_eq!(store.kem_published(ALICE).await.unwrap(), Some(kem_key));

        // The directory now lists the key, so a second run submits nothing.
        assert_eq!(
            world.publisher.publish(ALICE).await.unwrap(),
            Outcome::Published
        );
        assert_eq!(world.plc.posted().len(), 1);
        assert_eq!(world.identity_events().await, vec![ALICE, ALICE]);
    }

    #[tokio::test]
    async fn a_legacy_create_operation_is_updated() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world.plc.set_last_op(
            ALICE,
            json!({
                "type": "create",
                "signingKey": encode_did_key(&keypair(0x22).public_key()),
                "recoveryKey": encode_did_key(&keypair(0x11).public_key()),
                "handle": "alice.test",
                "service": "https://pds.test",
                "prev": null,
                "sig": "c2ln"
            }),
        );

        assert_eq!(
            world.publisher.publish(ALICE).await.unwrap(),
            Outcome::Published
        );
        let posted = world.plc.posted();
        assert_eq!(posted[0]["type"], "plc_operation");
        assert_eq!(
            posted[0]["verificationMethods"]["atproto_kem"],
            world.kem_key(ALICE).await
        );
    }

    #[tokio::test]
    async fn an_account_this_host_cannot_sign_for_is_left_alone() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;

        world.serve(ALICE, &keypair(0x33), &keypair(0x22));
        let outcome = world.publisher.publish(ALICE).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Unpublishable(Unpublishable::RotationKeyNotHeld)
        );

        world.serve(ALICE, &keypair(0x11), &keypair(0x44));
        let outcome = world.publisher.publish(ALICE).await.unwrap();
        assert_eq!(
            outcome,
            Outcome::Unpublishable(Unpublishable::SigningKeyNotHeld)
        );

        let tombstone = json!({ "type": "plc_tombstone", "prev": "bafyprev", "sig": "c2ln" });
        world.plc.set_last_op(ALICE, tombstone);
        let outcome = world.publisher.publish(ALICE).await.unwrap();
        assert_eq!(outcome, Outcome::Unpublishable(Unpublishable::Tombstoned));

        assert!(world.plc.posted().is_empty());
        assert!(world.identity_events().await.is_empty());
        let store = &world.publisher.actor_store;
        assert_eq!(store.kem_published(ALICE).await.unwrap(), None);
        assert_eq!(Unpublishable::Tombstoned.as_str(), "tombstoned");
        assert_eq!(
            Unpublishable::RotationKeyNotHeld.as_str(),
            "rotation-key-not-held"
        );
        assert_eq!(
            Unpublishable::SigningKeyNotHeld.as_str(),
            "signing-key-not-held"
        );
    }

    #[tokio::test]
    async fn a_pass_publishes_for_active_accounts_only() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world
            .account(BOB, "2026-01-02T00:00:00.000Z", (false, false), Some(0x23))
            .await;
        world
            .account(
                "did:plc:carol",
                "2026-01-03T00:00:00.000Z",
                (true, false),
                Some(0x24),
            )
            .await;
        world
            .account(
                "did:plc:dave",
                "2026-01-04T00:00:00.000Z",
                (false, true),
                Some(0x25),
            )
            .await;
        world
            .account(
                "did:web:erin.test",
                "2026-01-05T00:00:00.000Z",
                (false, false),
                Some(0x26),
            )
            .await;
        world
            .account(
                "did:plc:frank",
                "2026-01-06T00:00:00.000Z",
                (false, false),
                None,
            )
            .await;
        world
            .account(
                "did:plc:grace",
                "2026-01-07T00:00:00.000Z",
                (false, false),
                Some(0x27),
            )
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        world.serve(BOB, &keypair(0x11), &keypair(0x23));
        world.serve("did:plc:grace", &keypair(0x33), &keypair(0x27));

        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                published: 2,
                already_published: 0,
                unpublishable: 1,
                failed: 1,
                skipped: 3,
                waiting: 0,
                backoffs: 0,
            }
        );
        assert_eq!(world.plc.posted().len(), 2);
        assert_eq!(world.identity_events().await, vec![ALICE, BOB]);

        // The unpublishable account waits for its retry time. The one without a store has
        // nowhere to record a wait, so it is looked at again.
        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                published: 0,
                already_published: 2,
                unpublishable: 0,
                failed: 1,
                skipped: 3,
                waiting: 1,
                backoffs: 0,
            }
        );
        assert_eq!(world.plc.posted().len(), 2);
    }

    #[tokio::test]
    async fn the_publisher_backs_off_when_the_directory_pushes_back() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world
            .account(BOB, "2026-01-02T00:00:00.000Z", (false, false), Some(0x23))
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        world.serve(BOB, &keypair(0x11), &keypair(0x23));
        world.plc.refuse_next(&[429, 503, 400]);

        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                published: 1,
                already_published: 0,
                unpublishable: 0,
                failed: 1,
                skipped: 0,
                waiting: 0,
                backoffs: 2,
            }
        );
        assert_eq!(world.plc.if_matches().len(), 4);
        assert_eq!(world.identity_events().await, vec![BOB]);
    }

    async fn posted_count(plc: &MockPlc, expected: usize) -> usize {
        for _ in 0..400 {
            if plc.posted().len() >= expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        plc.posted().len()
    }

    #[tokio::test]
    async fn the_publisher_keeps_rescanning() {
        let world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        let World {
            _dir,
            plc,
            publisher,
        } = world;
        let store_directory = publisher.actor_store.directory.clone();
        let account_db = publisher.account_db.clone();
        let running = tokio::spawn(publisher.run());

        assert_eq!(posted_count(&plc, 1).await, 1);

        // An account added later is picked up by the next pass.
        let bob = keypair(0x23);
        let lifecycle = LifecycleStore::open(_dir.path().join("rsky/lifecycle.sqlite"))
            .await
            .unwrap();
        let store = ActorStore::new(
            &ActorStoreConfig {
                directory: store_directory.to_str().unwrap().to_owned(),
                cache_size: 10,
            },
            crate::background::BackgroundQueue::default(),
            lifecycle,
        );
        store.create(BOB, &bob).await.unwrap();
        let bob_op: Value = json!({
            "type": "plc_operation",
            "rotationKeys": [encode_did_key(&keypair(0x11).public_key())],
            "verificationMethods": { "atproto": encode_did_key(&bob.public_key()) },
            "alsoKnownAs": ["at://bob.test"],
            "services": {},
            "prev": null,
            "sig": "c2ln"
        });
        plc.set_last_op(BOB, bob_op);
        account_db
            .run(|conn| {
                conn.execute_batch(
                    "INSERT INTO actor (did, handle, \"createdAt\") VALUES ('did:plc:bob', NULL, '2026-01-02T00:00:00.000Z');\
                     INSERT INTO repo_root (did, cid, rev, \"indexedAt\") VALUES ('did:plc:bob', 'cid', 'rev', '2026-01-02T00:00:00.000Z');",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(posted_count(&plc, 2).await, 2);

        // A pass that cannot read the accounts is reported, and the next one still runs.
        account_db
            .run(|conn| Ok(conn.execute_batch("ALTER TABLE repo_root RENAME TO repo_root_gone")?))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!running.is_finished());
        running.abort();
        assert_eq!(plc.posted().len(), 2);
    }

    #[tokio::test]
    async fn an_account_that_was_not_published_waits_for_its_retry_time() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world
            .account(BOB, "2026-01-02T00:00:00.000Z", (false, false), Some(0x23))
            .await;
        world.serve(ALICE, &keypair(0x33), &keypair(0x22));
        world.serve(BOB, &keypair(0x11), &keypair(0x23));
        world.plc.refuse_next(&[400]);
        let store = world.publisher.actor_store.clone();

        let started = now_ms();
        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                unpublishable: 1,
                failed: 1,
                ..PassReport::default()
            }
        );
        let alice = store.kem_retry(ALICE).await.unwrap().unwrap();
        assert_eq!(alice.reason, "rotation-key-not-held");
        assert_eq!(alice.attempts, 1);
        assert!(alice.retry_at >= started + 60_000);
        let bob = store.kem_retry(BOB).await.unwrap().unwrap();
        assert_eq!((bob.reason.as_str(), bob.attempts), ("failed", 1));

        // Until then a pass asks nothing of the directory for either account.
        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                waiting: 2,
                ..PassReport::default()
            }
        );
        assert_eq!(world.plc.if_matches().len(), 1);

        // Each further failure waits twice as long.
        let due = KemRetry {
            reason: "failed".to_owned(),
            attempts: 3,
            retry_at: 0,
        };
        store.set_kem_retry(BOB, &due).await.unwrap();
        world.plc.refuse_next(&[400]);
        let started = now_ms();
        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                failed: 1,
                waiting: 1,
                ..PassReport::default()
            }
        );
        let bob = store.kem_retry(BOB).await.unwrap().unwrap();
        assert_eq!(bob.attempts, 4);
        assert!(bob.retry_at >= started + 480_000);

        // Once due, an account that can now be published is, and its wait is over.
        for did in [ALICE, BOB] {
            store.set_kem_retry(did, &due).await.unwrap();
        }
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                published: 2,
                ..PassReport::default()
            }
        );
        assert_eq!(store.kem_retry(ALICE).await.unwrap(), None);
        assert_eq!(store.kem_retry(BOB).await.unwrap(), None);
    }

    #[tokio::test]
    async fn an_answer_that_cannot_be_read_is_the_accounts_failure() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world.plc.set_last_op(ALICE, json!("not an operation"));

        let unreadable = world.publisher.plc.get_last_op(&ALICE.to_owned()).await;
        assert!(!is_pushback(&unreadable.unwrap_err()));
        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                failed: 1,
                ..PassReport::default()
            }
        );
        let store = &world.publisher.actor_store;
        let retry = store.kem_retry(ALICE).await.unwrap().unwrap();
        assert_eq!(retry.reason, "failed");
    }

    async fn submissions(plc: &MockPlc, expected: usize) -> usize {
        for _ in 0..400 {
            if plc.if_matches().len() >= expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        plc.if_matches().len()
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[tokio::test]
    async fn a_stop_ends_the_wait_between_passes() {
        let mut world = world().await;
        world.publisher.pacing.rescan_interval = HOUR;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        let World {
            _dir,
            plc,
            publisher,
        } = world;
        let running = publisher.spawn();

        assert_eq!(posted_count(&plc, 1).await, 1);
        assert!(running.stop(HOUR).await);
        assert!(running.stop(HOUR).await);
        assert_eq!(plc.posted().len(), 1);
    }

    /// A migrated-in account is deactivated until its owner activates it, which is when its
    /// key can first be published.
    #[tokio::test]
    async fn an_activation_starts_the_next_pass() {
        let mut world = world().await;
        world.publisher.pacing.rescan_interval = HOUR;
        world
            .account(ALICE, "2026-01-01T00:00:00.000Z", (true, false), Some(0x22))
            .await;
        world
            .account(BOB, "2026-01-02T00:00:00.000Z", (false, false), Some(0x23))
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        world.serve(BOB, &keypair(0x11), &keypair(0x23));
        let mut account_manager = AccountManager::new(world.publisher.account_db.clone());
        account_manager.activated = world.publisher.wake.clone();
        let World {
            _dir,
            plc,
            publisher,
        } = world;
        let running = publisher.spawn();

        // The first pass has gone by the deactivated account once the later one is published.
        assert_eq!(posted_count(&plc, 1).await, 1);
        account_manager.activate_account(ALICE).await.unwrap();
        assert_eq!(posted_count(&plc, 2).await, 2);
        assert!(running.stop(HOUR).await);
    }

    #[tokio::test]
    async fn a_stop_ends_the_wait_between_accounts() {
        let mut world = world().await;
        world.publisher.config.publish_interval = HOUR;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world
            .account(BOB, "2026-01-02T00:00:00.000Z", (false, false), Some(0x23))
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        world.serve(BOB, &keypair(0x11), &keypair(0x23));
        let World {
            _dir,
            plc,
            publisher,
        } = world;
        let running = publisher.spawn();

        assert_eq!(posted_count(&plc, 1).await, 1);
        assert!(running.stop(HOUR).await);
        assert_eq!(plc.posted().len(), 1);
    }

    #[tokio::test]
    async fn a_stop_ends_a_backoff_without_blaming_the_account() {
        let mut world = world().await;
        world.publisher.pacing.backoff_base = HOUR;
        world.publisher.pacing.backoff_cap = HOUR;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        world.plc.refuse_next(&[503]);
        let store = world.publisher.actor_store.clone();
        let World {
            _dir,
            plc,
            publisher,
        } = world;
        let running = publisher.spawn();

        assert_eq!(submissions(&plc, 1).await, 1);
        assert!(running.stop(HOUR).await);
        assert!(plc.posted().is_empty());
        assert_eq!(store.kem_retry(ALICE).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_publish_that_outlasts_the_grace_is_abandoned() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        // A directory that takes the connection and never answers.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        world.publisher.plc = plc::Client::new(format!("http://{}", silent.local_addr().unwrap()));
        let store = world.publisher.actor_store.clone();
        let running = world.publisher.spawn();

        for _ in 0..400 {
            if store.inflight_mutations(ALICE) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(store.inflight_mutations(ALICE), 1);
        assert!(!running.stop(Duration::from_millis(20)).await);
        for _ in 0..400 {
            if store.inflight_mutations(ALICE) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(store.inflight_mutations(ALICE), 0);
        assert_eq!(store.kem_retry(ALICE).await.unwrap(), None);
    }

    #[tokio::test]
    async fn only_an_actor_accepting_writes_here_is_published() {
        let mut world = world().await;
        let others = [
            (BOB, "absent"),
            ("did:plc:carol", "draining"),
            ("did:plc:dave", "maintenance"),
        ];
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        for (index, (did, _)) in others.into_iter().enumerate() {
            let created_at = format!("2026-01-0{}T00:00:00.000Z", index + 2);
            let key = 0x23 + index as u8;
            world
                .account(did, &created_at, (false, false), Some(key))
                .await;
            world.serve(did, &keypair(0x11), &keypair(key));
        }
        let allowlist = world._dir.path().join("allowlist.toml");
        let entries = format!(
            "version = 1\ndefault = \"absent\"\n\n[entries]\n\"{ALICE}\" = \"active\"\n\
             \"did:plc:carol\" = \"draining\"\n\
             \"did:plc:dave\" = {{ state = \"maintenance\", workflow_id = \"repair-7\" }}\n"
        );
        std::fs::write(&allowlist, entries).unwrap();
        world.publisher.actor_store.admission = Arc::new(Admission::from_file(&allowlist).unwrap());

        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                published: 1,
                skipped: 3,
                ..PassReport::default()
            }
        );

        for (did, state) in others {
            let refused = world.publisher.publish(did).await.unwrap_err();
            let refused = refused.downcast_ref::<NotAdmitted>().unwrap();
            assert_eq!(refused.state, state);
            let store = &world.publisher.actor_store;
            assert!(store.kem_key(did).await.unwrap().is_none());
            assert_eq!(store.inflight_mutations(did), 0);
        }
        assert_eq!(world.plc.posted().len(), 1);
        assert_eq!(world.identity_events().await, vec![ALICE]);
    }

    /// A drain holds the account's lock exclusively. A publish that arrives meanwhile is
    /// counted in flight, and does nothing once the drain has stopped the account's writes.
    #[tokio::test]
    async fn a_publish_waits_for_a_drain_and_honours_it() {
        let mut world = world().await;
        world
            .account(
                ALICE,
                "2026-01-01T00:00:00.000Z",
                (false, false),
                Some(0x22),
            )
            .await;
        world.serve(ALICE, &keypair(0x11), &keypair(0x22));
        let allowlist = world._dir.path().join("allowlist.toml");
        let entries =
            |state: &str| format!("version = 1\n\n[entries]\n\"{ALICE}\" = \"{state}\"\n");
        std::fs::write(&allowlist, entries("active")).unwrap();
        let locks = LockDir::new(world._dir.path().join("locks")).unwrap();
        let store = world
            .publisher
            .actor_store
            .clone()
            .with_admission(Arc::new(Admission::from_file(&allowlist).unwrap()))
            .with_lock_dir(locks.clone());
        world.publisher.actor_store = store.clone();
        let World {
            _dir,
            plc,
            mut publisher,
        } = world;

        let draining = locks.try_exclusive(ALICE).unwrap().unwrap();
        let queued = tokio::spawn(async move { publisher.publish(ALICE).await });
        for _ in 0..400 {
            if store.inflight_mutations(ALICE) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(store.inflight_mutations(ALICE), 1);

        std::fs::write(&allowlist, entries("draining")).unwrap();
        assert!(store.admission.reload().unwrap());
        drop(draining);
        let refused = queued.await.unwrap().unwrap_err();
        let refused = refused.downcast_ref::<NotAdmitted>().unwrap();
        assert_eq!(refused.state, "draining");
        assert_eq!(store.inflight_mutations(ALICE), 0);
        assert!(store.kem_key(ALICE).await.unwrap().is_none());
        assert!(plc.posted().is_empty());
    }

    #[tokio::test]
    async fn an_account_born_with_its_key_is_not_revisited() {
        let mut world = world().await;
        let named = p256::SecretKey::from_slice(&[0x29u8; 32]).unwrap();
        world
            .publisher
            .actor_store
            .create_with_kem_key(ALICE, &keypair(0x22), Some(&named))
            .await
            .unwrap();
        world
            .account(ALICE, "2026-01-01T00:00:00.000Z", (false, false), None)
            .await;

        // The directory serves nothing for the account, so reading it would count as a failure.
        let report = world.publisher.pass().await.unwrap();
        assert_eq!(
            report,
            PassReport {
                already_published: 1,
                ..PassReport::default()
            }
        );
        assert!(world.plc.posted().is_empty());
        assert!(world.identity_events().await.is_empty());
    }
}
