// based on https://github.com/bluesky-social/atproto/blob/main/packages/pds/src/actor-store/actor-store.ts
// per-actor sqlite storage with a reader/transactor split

use crate::account_manager::AccountManager;
use crate::actor_store::blob::{apply_write_blobs_in, BlobReader, PromotedBlob};
use crate::actor_store::blobstore::BlobStore;
use crate::actor_store::db::{get_db, get_migrated_db, ActorDb};
use crate::actor_store::preference::PreferenceReader;
use crate::actor_store::record::{delete_record_in, index_record_in, RecordReader};
use crate::actor_store::repo::sql_repo::{apply_commit_in, SqlRepoReader};
use crate::actor_store::repo::types::SyncEvtData;
use crate::actor_store::space::{
    blob_refs_in_record, ImportedRecord, SpaceCommitResult, SpaceStore, SpaceWrite,
};
use crate::admission::Admission;
use crate::background::BackgroundQueue;
use crate::config::ActorStoreConfig;
use crate::kem::KemRetry;
use crate::lifecycle::LifecycleStore;
use crate::locks::{FileLock, LockDir};
use crate::publication::{settle_pending_work, sync_account_root};
use crate::sequencer::events::{format_seq_commit, format_seq_sync_evt, sync_evt_data_from_commit};
use anyhow::{anyhow, bail, ensure, Context, Result};
use lexicon_cid::Cid;
use lru::LruCache;
use rsky_crypto::utils::encode_did_key;
use rsky_repo::repo::Repo;
use rsky_repo::storage::readable_blockstore::ReadableBlockstore;
use rsky_repo::storage::types::RepoStorage;
use rsky_repo::storage::CidAndRev;
use rsky_repo::types::{
    write_to_op, CommitAction, CommitData, CommitDataWithOps, CommitOp, PreparedCreateOrUpdate,
    PreparedWrite, RecordCreateOrUpdateOp, RecordWriteEnum, RecordWriteOp, WriteOpAction,
};
use rsky_repo::util::format_data_key;
use rsky_space::space_id::SpaceId;
use rsky_syntax::aturi::AtUri;
use rusqlite::OptionalExtension;
use secp256k1::{Keypair, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedMutexGuard, RwLock};

pub mod aws;
pub mod blob;
pub mod blobstore;
pub mod db;
pub mod disk_blobstore;
pub mod preference;
pub mod record;
pub mod repo;
pub mod space;

/// How long [`ActorStore::exclude_writers`] waits for writes in flight.
const EXCLUDE_WRITERS_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
enum FormatCommitError {
    BadRecordSwap(String),
    RecordSwapMismatch(String),
    BadCommitSwap(String),
    MissingRepoRoot(String),
}

impl fmt::Display for FormatCommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRecordSwap(record) => write!(f, "BadRecordSwapError: `{:?}`", record),
            Self::RecordSwapMismatch(record) => {
                write!(f, "BadRecordSwapError: current record is `{:?}`", record)
            }
            Self::BadCommitSwap(cid) => write!(f, "BadCommitSwapError: {}", cid),
            Self::MissingRepoRoot(did) => write!(f, "No repo root found for `{}`", did),
        }
    }
}

impl std::error::Error for FormatCommitError {}

/// This process serves reads only; nothing may be written.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("ReadOnly: this server is serving reads only")]
pub struct ReadOnlyMode;

/// The reference PDS's pre-publication size gates, applied before a commit
/// is formatted or persisted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WriteLimitError {
    #[error("Too many writes. Max: 200")]
    TooManyWrites,
    #[error("Too many writes. Max event size: 2MB")]
    EventTooLarge,
}

const MAX_WRITES_PER_COMMIT: usize = 200;
const MAX_COMMIT_EVENT_BYTES: usize = 2_000_000;

/// A publication intent, committed with the write it publishes and
/// delivered to the sequencer afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishIntent {
    pub rev: String,
    pub cid: String,
    pub event_type: String,
    pub event: Vec<u8>,
}

/// What a commit records besides its writes.
#[derive(Debug, Clone, Default)]
struct CommitOptions {
    /// An import replaces the repository; intents from before it name a
    /// root it replaced and must never be published.
    supersede_pending: bool,
    /// The repair and step this commit belongs to, recorded in the same
    /// transaction so a restart recognises it.
    repair_step: Option<(String, i64)>,
}

/// A commit a repair made, recognisable from the store after a crash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairStep {
    pub step_no: i64,
    pub rev: String,
    pub cid: String,
}

/// A publication intent as stored, with its delivery progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIntent {
    pub id: i64,
    pub rev: String,
    pub cid: String,
    pub event_type: String,
    pub event: Vec<u8>,
    pub state: String,
    pub seq_floor: Option<i64>,
    pub seq: Option<i64>,
}

/// The events a commit publishes: the commit itself and, for a repository's
/// first commit, the sync event the reference PDS sequences with it.
async fn intents_for(
    did: &str,
    commit: &CommitDataWithOps,
    with_sync: bool,
) -> Result<Vec<PublishIntent>> {
    let cid = commit.commit_data.cid.to_string();
    let rev = commit.commit_data.rev.clone();
    let mut intents = Vec::new();
    let append = format_seq_commit(did.to_owned(), commit.clone()).await?;
    intents.push(PublishIntent {
        rev: rev.clone(),
        cid: cid.clone(),
        event_type: append.event_type,
        event: append.event,
    });
    if with_sync {
        let sync = format_seq_sync_evt(
            did.to_owned(),
            sync_evt_data_from_commit(commit.clone()).await?,
        )
        .await?;
        intents.push(PublishIntent {
            rev,
            cid,
            event_type: sync.event_type,
            event: sync.event,
        });
    }
    Ok(intents)
}

fn stored_intent_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredIntent> {
    Ok(StoredIntent {
        id: row.get(0)?,
        rev: row.get(1)?,
        cid: row.get(2)?,
        event_type: row.get(3)?,
        event: row.get(4)?,
        state: row.get(5)?,
        seq_floor: row.get(6)?,
        seq: row.get(7)?,
    })
}

const SELECT_INTENT: &str = "SELECT id, rev, cid, \"eventType\", event, state, \"seqFloor\", seq \
                             FROM publish_intent";

/// Whether the store carries one of rsky's local tables. A store another
/// implementation created, or one restored from such a backup, has none
/// of them and owes nothing until its first admitted write migrates it.
pub fn local_table_exists(conn: &rusqlite::Connection, name: &str) -> Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

fn has_intent_journal(conn: &rusqlite::Connection) -> Result<bool> {
    local_table_exists(conn, "publish_intent")
}

/// The undelivered intents of a store, oldest first.
pub fn pending_intents_in(conn: &rusqlite::Connection) -> Result<Vec<StoredIntent>> {
    if !has_intent_journal(conn)? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(&format!(
        "{SELECT_INTENT} WHERE state = 'pending' ORDER BY id"
    ))?;
    let rows = stmt
        .query_map([], stored_intent_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn all_intents_in(conn: &rusqlite::Connection) -> Result<Vec<StoredIntent>> {
    if !has_intent_journal(conn)? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(&format!("{SELECT_INTENT} ORDER BY id"))?;
    let rows = stmt
        .query_map([], stored_intent_from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn check_record_swap(
    action: &WriteOpAction,
    current_record: &Option<Cid>,
    swap_cid: &Option<Cid>,
) -> Result<(), FormatCommitError> {
    let Some(swap_cid) = swap_cid else {
        return Ok(());
    };
    // There should be no current record for a create
    if matches!(action, WriteOpAction::Create) {
        return Err(FormatCommitError::BadRecordSwap(format!(
            "{current_record:?}"
        )));
    }
    match current_record {
        Some(current_record) if current_record.eq(swap_cid) => Ok(()),
        _ => Err(FormatCommitError::RecordSwapMismatch(format!(
            "{current_record:?}"
        ))),
    }
}

fn assert_safe_path_part(part: &str) -> Result<()> {
    if part.is_empty()
        || part.starts_with('.')
        || part.contains('/')
        || part.contains('\\')
        || part.contains("..")
    {
        bail!("unsafe path part: {part}")
    }
    Ok(())
}

fn import_keypair(secret_bytes: &[u8]) -> Result<Keypair> {
    let secp = Secp256k1::new();
    let secret_key = SecretKey::from_slice(secret_bytes)?;
    Ok(Keypair::from_secret_key(&secp, &secret_key))
}

async fn load_key(location: &Path) -> Result<Option<Keypair>> {
    match tokio::fs::read(location).await {
        Ok(bytes) => Ok(Some(import_keypair(&bytes)?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

async fn read_kem_key(location: &Path) -> Result<Option<p256::SecretKey>> {
    match tokio::fs::read(location).await {
        Ok(bytes) => Ok(Some(p256::SecretKey::from_slice(&bytes)?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// A truncating in-place rewrite of a key file destroys an unrecoverable
/// secret if the process dies mid-write, so stage and rename instead.
pub(crate) async fn atomic_write_key(location: &Path, bytes: &[u8]) -> Result<()> {
    let directory = location
        .parent()
        .ok_or_else(|| anyhow!("key location has no parent directory"))?;
    let file_name = location
        .file_name()
        .ok_or_else(|| anyhow!("key location has no file name"))?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(".tmp");
    let tmp_location = directory.join(tmp_name);
    {
        let mut file = tokio::fs::File::create(&tmp_location).await?;
        file.write_all(bytes).await?;
        file.sync_all().await?;
    }
    tokio::fs::rename(&tmp_location, location).await?;
    tokio::fs::File::open(directory).await?.sync_all().await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ActorLocation {
    pub directory: PathBuf,
    pub db_location: PathBuf,
    pub key_location: PathBuf,
    /// The `#atproto_kem` private key: a raw 32-byte P-256 scalar, as the reference PDS stores it.
    pub kem_key_location: PathBuf,
    /// The KEM `did:key` last confirmed in the account's DID document.
    pub kem_published_location: PathBuf,
    /// Why the KEM key is not published yet, and when publishing is tried again.
    pub kem_retry_location: PathBuf,
}

/// Service managing per-actor sqlite stores under a root directory. A clone
/// is another handle on the same stores, locks, and in-flight counts.
#[derive(Clone)]
pub struct ActorStore {
    pub directory: PathBuf,
    pub reserved_key_dir: PathBuf,
    pub background_queue: BackgroundQueue,
    pub lifecycle: LifecycleStore,
    pub admission: Arc<Admission>,
    /// Another implementation shares the stores and may still serve their
    /// objects, so nothing is deleted from object storage.
    pub coexistence: bool,
    cache: Arc<Mutex<LruCache<String, CachedDb>>>,
    locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    publish_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Cross-process locks, when a directory for them is configured.
    lock_dir: Option<LockDir>,
    /// Every store opens read-only and no write is admitted.
    read_only: bool,
    inflight: Arc<Mutex<HashMap<String, usize>>>,
    /// DIDs whose deletion is in progress; no write is admitted for them.
    tombstones: crate::lifecycle::Tombstones,
    /// Holds the account root an actor's store must match before its pending
    /// mark is cleared. Blob work run without it leaves the mark in place.
    account_manager: Option<AccountManager>,
    /// Actors whose queued blob work has not started yet.
    queued_blob_work: Arc<Mutex<HashSet<String>>>,
    /// Blobs still queued here for a scan are not deleted.
    blob_scans: Option<crate::blob_scan::queue::ScanQueue>,
}

/// What every write to an actor's store holds: its turn among this process's
/// writers, and the shared lock a drain waits on.
struct WriteLocks {
    _file_lock: Option<FileLock>,
    _guard: OwnedMutexGuard<()>,
}

/// One actor's space tables, held for a write. The guards are released with
/// it, so the actor's locks are held for exactly as long as the caller keeps
/// this.
pub struct SpaceTransaction {
    pub space: SpaceStore,
    _inflight: InflightGuard,
    _locks: WriteLocks,
}

/// What identity work holds for its actor while it runs: the in-flight count
/// a drain reads and the shared lock a drain waits on.
pub struct MutationHold {
    _inflight: InflightGuard,
    _file_lock: Option<FileLock>,
}

/// Counts a write for its actor while the transactor lives.
struct InflightGuard {
    did: String,
    inflight: Arc<Mutex<HashMap<String, usize>>>,
}

impl InflightGuard {
    fn new(did: &str, inflight: &Arc<Mutex<HashMap<String, usize>>>) -> Self {
        let count = {
            let mut inflight = inflight.lock().expect("inflight counts poisoned");
            let count = inflight.entry(did.to_owned()).or_insert(0);
            *count += 1;
            *count
        };
        crate::metrics::METRICS.set_inflight(did, count);
        crate::metrics::METRICS.write_attempts.inc();
        InflightGuard {
            did: did.to_owned(),
            inflight: inflight.clone(),
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let remaining = {
            let mut inflight = self.inflight.lock().expect("inflight counts poisoned");
            match inflight.get_mut(&self.did) {
                Some(count) if *count > 1 => {
                    *count -= 1;
                    *count
                }
                _ => {
                    inflight.remove(&self.did);
                    0
                }
            }
        };
        crate::metrics::METRICS.set_inflight(&self.did, remaining);
    }
}

/// How an actor store is being opened. Reads never modify the store's
/// schema, so a store shared with another PDS implementation stays exactly
/// as that implementation left it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    Read,
    Write,
}

#[derive(Debug, Clone)]
struct CachedDb {
    db: ActorDb,
    migrated: bool,
}

impl ActorStore {
    pub fn new(
        cfg: &ActorStoreConfig,
        background_queue: BackgroundQueue,
        lifecycle: LifecycleStore,
    ) -> Self {
        let directory = PathBuf::from(&cfg.directory);
        let reserved_key_dir = directory.join("reserved_keys");
        let cache_size = NonZeroUsize::new(cfg.cache_size.max(1)).expect("non-zero cache size");
        ActorStore {
            directory,
            reserved_key_dir,
            background_queue,
            tombstones: lifecycle.tombstones(),
            lifecycle,
            admission: Arc::new(Admission::unrestricted()),
            coexistence: false,
            cache: Arc::new(Mutex::new(LruCache::new(cache_size))),
            locks: Arc::default(),
            publish_locks: Arc::default(),
            lock_dir: None,
            read_only: false,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            account_manager: None,
            queued_blob_work: Arc::default(),
            blob_scans: None,
        }
    }
    pub fn with_blob_scans(mut self, queue: Option<crate::blob_scan::queue::ScanQueue>) -> Self {
        self.blob_scans = queue;
        self
    }
    pub fn with_account_manager(mut self, account_manager: AccountManager) -> Self {
        self.account_manager = Some(account_manager);
        self
    }
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Every actor with a directory under the store, in no particular order.
    pub async fn list_dids(&self) -> Result<Vec<String>> {
        let mut dids = Vec::new();
        let Ok(mut shards) = tokio::fs::read_dir(&self.directory).await else {
            return Ok(dids);
        };
        while let Some(shard) = shards.next_entry().await? {
            if !shard.file_type().await?.is_dir() || shard.path() == self.reserved_key_dir {
                continue;
            }
            let mut actors = tokio::fs::read_dir(shard.path()).await?;
            while let Some(actor) = actors.next_entry().await? {
                let name = actor.file_name().to_string_lossy().to_string();
                if actor.file_type().await?.is_dir() && name.starts_with("did:") {
                    dids.push(name);
                }
            }
        }
        Ok(dids)
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn with_coexistence(mut self, coexistence: bool) -> Self {
        self.coexistence = coexistence;
        self
    }

    pub fn with_admission(mut self, admission: Arc<Admission>) -> Self {
        self.admission = admission;
        self
    }

    pub fn with_lock_dir(mut self, lock_dir: LockDir) -> Self {
        self.lock_dir = Some(lock_dir);
        self
    }

    /// Records, before any of it is sent, that a read is about to serve the
    /// actor's repository at its current revision.
    pub async fn note_exposure(&self, did: &str, rev: &str) -> Result<()> {
        self.lifecycle.record_exposure(did, rev).await
    }

    /// Client writes on `did` that have started and not finished.
    pub fn inflight_mutations(&self, did: &str) -> usize {
        self.inflight
            .lock()
            .expect("inflight counts poisoned")
            .get(did)
            .copied()
            .unwrap_or(0)
    }

    /// The CIDs of every blob the store registers, from the store alone.
    pub async fn blob_cids(&self, did: &str) -> Result<Vec<String>> {
        let db = self.open_db(did, OpenMode::Read).await?;
        db.run(|conn| {
            let mut stmt = conn.prepare("SELECT cid FROM blob ORDER BY cid")?;
            let cids = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(cids)
        })
        .await
    }

    pub fn get_location(&self, did: &str) -> Result<ActorLocation> {
        assert_safe_path_part(did)?;
        let did_hash = hex::encode(Sha256::digest(did.as_bytes()));
        let directory = self.directory.join(&did_hash[0..2]).join(did);
        let db_location = directory.join("store.sqlite");
        let key_location = directory.join("key");
        let kem_key_location = directory.join("kem_key");
        let kem_published_location = directory.join("kem_published");
        let kem_retry_location = directory.join("kem_retry");
        Ok(ActorLocation {
            directory,
            db_location,
            key_location,
            kem_key_location,
            kem_published_location,
            kem_retry_location,
        })
    }

    pub async fn exists(&self, did: &str) -> Result<bool> {
        let location = self.get_location(did)?;
        Ok(tokio::fs::try_exists(&location.db_location).await?)
    }

    /// Whether `did`'s store is here and its account active. An account that
    /// moves to another host leaves its store behind, deactivated.
    pub async fn active_here(&self, did: &str) -> Result<bool> {
        if !self.exists(did).await? {
            return Ok(false);
        }
        match &self.account_manager {
            Some(accounts) => accounts.is_account_activated(did).await,
            None => Ok(true),
        }
    }

    pub async fn keypair(&self, did: &str) -> Result<Keypair> {
        let location = self.get_location(did)?;
        match load_key(&location.key_location).await? {
            Some(keypair) => Ok(keypair),
            None => bail!("Keypair not found for {did}"),
        }
    }

    pub async fn kem_key(&self, did: &str) -> Result<Option<p256::SecretKey>> {
        read_kem_key(&self.get_location(did)?.kem_key_location).await
    }

    pub async fn ensure_kem_key(&self, did: &str) -> Result<p256::SecretKey> {
        if let Some(key) = self.kem_key(did).await? {
            return Ok(key);
        }
        // Bound first: a `thread_rng` temporary held across the await would make the future `!Send`.
        let key = p256::SecretKey::random(&mut rand::thread_rng());
        self.install_kem_key(did, key).await
    }

    /// A DID document must never name a KEM key this server does not hold, so the key is
    /// hard-linked into place, which fails rather than overwrites, and the stored key is returned.
    pub async fn install_kem_key(
        &self,
        did: &str,
        key: p256::SecretKey,
    ) -> Result<p256::SecretKey> {
        let location = self.get_location(did)?;
        let mut tmp_location = location.kem_key_location.clone().into_os_string();
        tmp_location.push(format!(".{}.tmp", rsky_common::get_random_str()));
        {
            let mut file = tokio::fs::File::create(&tmp_location).await?;
            file.write_all(&key.to_bytes()).await?;
            file.sync_all().await?;
        }
        let linked = tokio::fs::hard_link(&tmp_location, &location.kem_key_location).await;
        tokio::fs::remove_file(&tmp_location).await?;
        if linked.is_ok() {
            let directory = tokio::fs::File::open(&location.directory).await?;
            directory.sync_all().await?;
        }
        let stored = read_kem_key(&location.kem_key_location).await?;
        stored.context("the KEM key could not be stored")
    }

    pub async fn kem_published(&self, did: &str) -> Result<Option<String>> {
        let location = self.get_location(did)?.kem_published_location;
        match tokio::fs::read_to_string(&location).await {
            Ok(did_key) => Ok(Some(did_key.trim().to_string())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    /// Records the key as published, which also ends any wait to retry it.
    pub async fn set_kem_published(&self, did: &str, did_key: &str) -> Result<()> {
        let location = self.get_location(did)?;
        atomic_write_key(&location.kem_published_location, did_key.as_bytes()).await?;
        match tokio::fs::remove_file(&location.kem_retry_location).await {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
            _ => Ok(()),
        }
    }

    pub async fn kem_retry(&self, did: &str) -> Result<Option<KemRetry>> {
        let location = self.get_location(did)?.kem_retry_location;
        match tokio::fs::read(&location).await {
            Ok(retry) => Ok(Some(serde_json::from_slice(&retry)?)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    pub async fn set_kem_retry(&self, did: &str, retry: &KemRetry) -> Result<()> {
        let location = self.get_location(did)?.kem_retry_location;
        atomic_write_key(&location, &serde_json::to_vec(retry)?).await
    }

    fn did_lock(&self, did: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().expect("actor store locks poisoned");
        locks
            .entry(did.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Serializes publication for one actor. Distinct from the write lock,
    /// which a handler still holds while it publishes the write it made.
    pub(crate) fn publish_lock(&self, did: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .publish_locks
            .lock()
            .expect("actor store publish locks poisoned");
        locks
            .entry(did.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// The store's write connection, for the publisher and workers.
    pub(crate) async fn write_db(&self, did: &str) -> Result<ActorDb> {
        self.open_db(did, OpenMode::Write).await
    }

    /// Keeps every writer of the actor's store waiting, in this process and
    /// in any other that shares the lock directory.
    pub async fn exclude_writers(&self, did: &str) -> Result<Option<FileLock>> {
        match &self.lock_dir {
            Some(lock_dir) => Ok(Some(
                lock_dir
                    .exclusive_within(did, EXCLUDE_WRITERS_TIMEOUT)
                    .await?,
            )),
            None => Ok(None),
        }
    }

    async fn lock_writes(&self, did: &str) -> Result<WriteLocks> {
        let guard = self.did_lock(did).lock_owned().await;
        let file_lock = match &self.lock_dir {
            Some(lock_dir) => Some(lock_dir.shared(did).await?),
            None => None,
        };
        Ok(WriteLocks {
            _file_lock: file_lock,
            _guard: guard,
        })
    }

    /// Runs the store's journaled blob work in the background and clears
    /// the actor's pending mark once nothing is outstanding. Work journaled
    /// before a queued run starts is part of that run.
    pub fn queue_blob_work(&self, did: &str, blobstore: Arc<dyn BlobStore>) {
        if let Err(refused) = self.admission.admit_worker(did) {
            tracing::warn!(%refused, "blob work not run");
            return;
        }
        if !self.queued_blob_work().insert(did.to_owned()) {
            return;
        }
        let store = self.clone();
        let did = did.to_owned();
        self.background_queue.add(async move {
            store.queued_blob_work().remove(&did);
            store.run_blob_work(&did, blobstore).await
        });
    }

    fn queued_blob_work(&self) -> MutexGuard<'_, HashSet<String>> {
        self.queued_blob_work
            .lock()
            .expect("queued blob work poisoned")
    }

    /// Takes the actor's locks for one object at a time, so that a long list
    /// does not hold up the actor's own writes.
    async fn run_blob_work(&self, did: &str, blobstore: Arc<dyn BlobStore>) -> Result<()> {
        let pending = match self.hold_for_blob_work(did, &blobstore).await? {
            Some((blob, _locks)) => blob.pending_blob_work().await?,
            None => return Ok(()),
        };
        for id in pending {
            if let Some((blob, _locks)) = self.hold_for_blob_work(did, &blobstore).await? {
                blob.run_blob_work(id).await?;
            }
        }
        let Some(account_manager) = &self.account_manager else {
            return Ok(());
        };
        if let Some((blob, _locks)) = self.hold_for_blob_work(did, &blobstore).await? {
            let _publishing = self.publish_lock(did).lock_owned().await;
            let root_current = sync_account_root(&blob.db, account_manager, did).await?;
            settle_pending_work(&self.lifecycle, &blob.db, &blob, did, root_current).await?;
        }
        Ok(())
    }

    /// The store's blobs with its writers kept out, or `None` when the actor
    /// is gone.
    async fn hold_for_blob_work(
        &self,
        did: &str,
        blobstore: &Arc<dyn BlobStore>,
    ) -> Result<Option<(BlobReader, WriteLocks)>> {
        let locks = self.lock_writes(did).await?;
        self.admission.admit_worker(did)?;
        if !self.exists(did).await? {
            return Ok(None);
        }
        let db = self.open_db(did, OpenMode::Write).await?;
        Ok(Some((self.blob_reader(blobstore.clone(), db, did), locks)))
    }

    pub(crate) fn blob_reader(
        &self,
        blobstore: Arc<dyn BlobStore>,
        db: ActorDb,
        did: &str,
    ) -> BlobReader {
        let mut blob = BlobReader::new(blobstore, db, self.coexistence);
        blob.scan_hold = self.blob_scans.clone().map(|queue| (queue, did.to_owned()));
        blob
    }

    async fn open_db(&self, did: &str, mode: OpenMode) -> Result<ActorDb> {
        if mode == OpenMode::Write && self.read_only {
            return Err(ReadOnlyMode.into());
        }
        {
            let mut cache = self.cache.lock().expect("actor store cache poisoned");
            if let Some(entry) = cache.get_mut(did) {
                if mode == OpenMode::Read || entry.migrated {
                    return Ok(entry.db.clone());
                }
            }
        }
        let location = self.get_location(did)?;
        if !tokio::fs::try_exists(&location.db_location).await? {
            bail!("Repo not found: {did}")
        }
        // A store may be shared with another PDS implementation, so reads
        // never touch its schema. Writes migrate on open rather than only on
        // create, so an account created before a local migration existed
        // still receives it before its first write needs the new table.
        let db = match mode {
            OpenMode::Read if self.read_only => {
                crate::db::sqlite::Db::open_read_only(&location.db_location)?
            }
            OpenMode::Read => get_db(&location.db_location)?,
            OpenMode::Write => get_migrated_db(&location.db_location).await?,
        };
        // ensure the db is ready (not in wal recovery mode)
        db.run(|conn| {
            let _: Option<String> = conn
                .query_row("SELECT did FROM repo_root LIMIT 1", [], |row| row.get(0))
                .optional()?;
            Ok(())
        })
        .await?;
        let mut cache = self.cache.lock().expect("actor store cache poisoned");
        cache.put(
            did.to_string(),
            CachedDb {
                db: db.clone(),
                migrated: mode == OpenMode::Write,
            },
        );
        Ok(db)
    }

    pub async fn read(
        &self,
        did: String,
        blobstore: Arc<dyn BlobStore>,
    ) -> Result<ActorStoreReader> {
        let db = self.open_db(&did, OpenMode::Read).await?;
        let key_location = self.get_location(&did)?.key_location;
        Ok(ActorStoreReader::new(
            did,
            db,
            blobstore,
            key_location,
            self.coexistence,
        ))
    }

    /// The spaces in an actor's store, for reading.
    pub async fn read_space(&self, did: &str) -> Result<SpaceStore> {
        let db = self.open_db(did, OpenMode::Read).await?;
        Ok(SpaceStore::new(did.to_string(), db).with_coexistence(self.coexistence))
    }

    pub async fn transact(
        &self,
        did: String,
        blobstore: Arc<dyn BlobStore>,
    ) -> Result<ActorStoreTransactor> {
        self.transact_admitted(did, blobstore, |admission, did| {
            admission.admit_mutation(did)
        })
        .await
    }

    /// A write by this process's own background work, admitted in every
    /// state a worker is.
    pub async fn transact_worker(
        &self,
        did: String,
        blobstore: Arc<dyn BlobStore>,
    ) -> Result<ActorStoreTransactor> {
        self.transact_admitted(did, blobstore, |admission, did| admission.admit_worker(did))
            .await
    }

    /// A write by the maintenance workflow the actor's allowlist entry
    /// names, while client writes are refused.
    pub async fn transact_maintenance(
        &self,
        did: String,
        blobstore: Arc<dyn BlobStore>,
        workflow_id: &str,
    ) -> Result<ActorStoreTransactor> {
        self.transact_admitted(did, blobstore, |admission, did| {
            admission.admit_maintenance(did, workflow_id)
        })
        .await
    }

    /// Admission is checked before and after waiting for the actor's locks:
    /// a request that waited is counted in flight the whole time, so a drain
    /// sees it, and it never commits on authority that was withdrawn while
    /// it waited.
    async fn transact_admitted(
        &self,
        did: String,
        blobstore: Arc<dyn BlobStore>,
        admit: impl Fn(&crate::admission::Admission, &str) -> Result<(), crate::admission::NotAdmitted>,
    ) -> Result<ActorStoreTransactor> {
        admit(&self.admission, &did)?;
        crate::lifecycle::assert_not_deleting(&self.tombstones, &did)?;
        let inflight = InflightGuard::new(&did, &self.inflight);
        let locks = self.lock_writes(&did).await?;
        admit(&self.admission, &did)?;
        crate::lifecycle::assert_not_deleting(&self.tombstones, &did)?;
        let db = self.open_db(&did, OpenMode::Write).await?;
        let key_location = self.get_location(&did)?.key_location;
        let reader = ActorStoreReader::new(did, db, blobstore, key_location, self.coexistence);
        let keypair = reader.keypair().await?;
        Ok(ActorStoreTransactor {
            reader,
            keypair,
            store: self.clone(),
            _inflight: inflight,
            _locks: locks,
        })
    }

    /// Holds one actor's space tables for a write, under the same admission,
    /// lifecycle and lock checks as any other write, but without opening a
    /// blobstore or loading the signing key.
    pub async fn transact_space(&self, did: &str) -> Result<SpaceTransaction> {
        self.admission.admit_mutation(did)?;
        crate::lifecycle::assert_not_deleting(&self.tombstones, did)?;
        let inflight = InflightGuard::new(did, &self.inflight);
        let locks = self.lock_writes(did).await?;
        self.admission.admit_mutation(did)?;
        crate::lifecycle::assert_not_deleting(&self.tombstones, did)?;
        let db = self.open_db(did, OpenMode::Write).await?;
        Ok(SpaceTransaction {
            space: SpaceStore::new(did.to_string(), db).with_coexistence(self.coexistence),
            _inflight: inflight,
            _locks: locks,
        })
    }

    /// Admits identity work that touches no repository data as a client
    /// mutation, checked again once the shared lock is held. The actor's
    /// write lock is left alone, so repository writes carry on meanwhile.
    pub async fn hold_mutation(&self, did: &str) -> Result<MutationHold> {
        self.admission.admit_mutation(did)?;
        crate::lifecycle::assert_not_deleting(&self.tombstones, did)?;
        let inflight = InflightGuard::new(did, &self.inflight);
        let file_lock = match &self.lock_dir {
            Some(lock_dir) => Some(lock_dir.shared(did).await?),
            None => None,
        };
        self.admission.admit_mutation(did)?;
        crate::lifecycle::assert_not_deleting(&self.tombstones, did)?;
        Ok(MutationHold {
            _inflight: inflight,
            _file_lock: file_lock,
        })
    }

    pub async fn create(&self, did: &str, keypair: &Keypair) -> Result<()> {
        if self.read_only {
            return Err(ReadOnlyMode.into());
        }
        crate::lifecycle::assert_not_deleting(&self.tombstones, did)?;
        self.admission.admit_mutation(did)?;
        let location = self.get_location(did)?;
        tokio::fs::create_dir_all(&location.directory).await?;
        if tokio::fs::try_exists(&location.db_location).await? {
            bail!("Repo already exists: {did}")
        }
        tokio::fs::write(&location.key_location, keypair.secret_bytes()).await?;
        let db = get_migrated_db(&location.db_location).await?;
        let mut cache = self.cache.lock().expect("actor store cache poisoned");
        cache.put(did.to_string(), CachedDb { db, migrated: true });
        Ok(())
    }

    /// Create an actor's store with its `#atproto_kem` key: `named` when the account's genesis
    /// operation names one, which also records it as published, otherwise a new one.
    pub async fn create_with_kem_key(
        &self,
        did: &str,
        keypair: &Keypair,
        named: Option<&p256::SecretKey>,
    ) -> Result<()> {
        self.create(did, keypair).await?;
        let stored = match named {
            Some(key) => self.install_kem_key(did, key.clone()).await?,
            None => self.ensure_kem_key(did).await?,
        };
        ensure!(
            named.is_none_or(|key| *key == stored),
            "another KEM key is already stored for {did}"
        );
        if named.is_some() {
            let published = crate::kem::kem_did_key(&stored)?;
            self.set_kem_published(did, &published).await?;
        }
        Ok(())
    }

    /// Replace an actor's signing key on disk. Holds the per-DID write lock so
    /// no commit is signed with the outgoing key part-way through the swap.
    pub async fn set_keypair(&self, did: &str, keypair: &Keypair) -> Result<()> {
        let location = self.get_location(did)?;
        let _guard = self.did_lock(did).lock_owned().await;
        tokio::fs::create_dir_all(&location.directory).await?;
        atomic_write_key(&location.key_location, &keypair.secret_bytes()).await
    }

    pub async fn destroy(&self, did: &str, blobstore: Arc<dyn BlobStore>) -> Result<()> {
        self.delete_blobs(did, blobstore).await?;
        self.unlink(did).await
    }

    /// Deletes the account's objects from blob storage; failures are logged
    /// because the store is going away regardless.
    pub async fn delete_blobs(&self, did: &str, blobstore: Arc<dyn BlobStore>) -> Result<()> {
        self.admission.admit_worker(did)?;
        let has_pending_scans = match &self.blob_scans {
            Some(scans) => scans.has_pending_for_did(did).await.unwrap_or(false),
            None => false,
        };
        if !has_pending_scans {
            if let Some(delete_all) = blobstore.delete_all() {
                if let Err(err) = delete_all.await {
                    tracing::error!(?err, did, "failed to delete blobs from blobstore");
                }
                return Ok(());
            }
        }
        if self.exists(did).await? {
            let reader = self.read(did.to_string(), blobstore.clone()).await?;
            let mut blob_cids = reader.blob.get_blob_cids().await?;
            if let Some(scans) = &self.blob_scans {
                let mut filtered = Vec::with_capacity(blob_cids.len());
                for cid in blob_cids {
                    if !scans
                        .is_pending(did, &cid.to_string())
                        .await
                        .unwrap_or(false)
                    {
                        filtered.push(cid);
                    }
                }
                blob_cids = filtered;
            }
            for chunk in blob_cids.chunks(500) {
                if let Err(err) = blobstore.delete_many(chunk.to_vec()).await {
                    tracing::error!(?err, did, "failed to delete blobs from blobstore");
                }
            }
        }
        Ok(())
    }

    /// Removes the actor directory and forgets the store, touching nothing
    /// in blob storage.
    pub async fn unlink(&self, did: &str) -> Result<()> {
        self.admission.admit_worker(did)?;
        {
            let mut cache = self.cache.lock().expect("actor store cache poisoned");
            cache.pop(did);
        }
        let location = self.get_location(did)?;
        if tokio::fs::try_exists(&location.directory).await? {
            tokio::fs::remove_dir_all(&location.directory).await?;
        }
        // Last, so that work waiting on them finds the directory gone instead of
        // taking new locks and opening the store while it is being removed.
        {
            let mut locks = self.locks.lock().expect("actor store locks poisoned");
            locks.remove(did);
        }
        {
            let mut locks = self
                .publish_locks
                .lock()
                .expect("actor store publish locks poisoned");
            locks.remove(did);
        }
        Ok(())
    }

    pub async fn reserve_keypair(&self, did: Option<&str>) -> Result<String> {
        let mut key_location: Option<PathBuf> = None;
        if let Some(did) = did {
            assert_safe_path_part(did)?;
            let loc = self.reserved_key_dir.join(did);
            if let Some(keypair) = load_key(&loc).await? {
                return Ok(encode_did_key(&keypair.public_key()));
            }
            key_location = Some(loc);
        }
        let secp = Secp256k1::new();
        let (secret_key, public_key) = secp.generate_keypair(&mut rand::thread_rng());
        let key_did = encode_did_key(&public_key);
        let key_location = key_location.unwrap_or_else(|| self.reserved_key_dir.join(&key_did));
        tokio::fs::create_dir_all(&self.reserved_key_dir).await?;
        tokio::fs::write(&key_location, secret_key.secret_bytes()).await?;
        Ok(key_did)
    }

    /// `reserveKemKey`: a P-256 key kept beside the signing-key reservations,
    /// under `{did}.kem` when a DID is given (so asking again answers the
    /// same key) or else under the key's own did:key. Answers its did:key.
    pub async fn reserve_kem_key(&self, did: Option<&str>) -> Result<String> {
        let location = match did {
            Some(did) => {
                assert_safe_path_part(did)?;
                let location = self.reserved_key_dir.join(format!("{did}.kem"));
                if let Some(key) = read_kem_key(&location).await? {
                    return crate::kem::kem_did_key(&key);
                }
                Some(location)
            }
            None => None,
        };
        // Bound first: a `thread_rng` temporary held across an await would make the future `!Send`.
        let key = p256::SecretKey::random(&mut rand::thread_rng());
        let key_did = crate::kem::kem_did_key(&key)?;
        let location = location.unwrap_or_else(|| self.reserved_key_dir.join(&key_did));
        tokio::fs::create_dir_all(&self.reserved_key_dir).await?;
        atomic_write_key(&location, &key.to_bytes()).await?;
        Ok(key_did)
    }

    pub async fn get_reserved_keypair(&self, signing_key_or_did: &str) -> Result<Option<Keypair>> {
        assert_safe_path_part(signing_key_or_did)?;
        load_key(&self.reserved_key_dir.join(signing_key_or_did)).await
    }

    pub async fn clear_reserved_keypair(&self, key_did: &str, did: Option<&str>) -> Result<()> {
        assert_safe_path_part(key_did)?;
        let key_loc = self.reserved_key_dir.join(key_did);
        if tokio::fs::try_exists(&key_loc).await? {
            tokio::fs::remove_file(&key_loc).await?;
        }
        if let Some(did) = did {
            assert_safe_path_part(did)?;
            let did_loc = self.reserved_key_dir.join(did);
            if tokio::fs::try_exists(&did_loc).await? {
                tokio::fs::remove_file(&did_loc).await?;
            }
        }
        Ok(())
    }
}

/// Read access to a single actor's store.
pub struct ActorStoreReader {
    pub did: String,
    pub storage: Arc<RwLock<SqlRepoReader>>, // get ipld blocks from db
    pub record: RecordReader,                // get lexicon records from db
    pub blob: BlobReader,                    // get blobs
    pub pref: PreferenceReader,              // get preferences
    pub space: SpaceStore,                   // permissioned repos + space definitions
    key_location: PathBuf,
}

impl ActorStoreReader {
    fn new(
        did: String,
        db: ActorDb,
        blobstore: Arc<dyn BlobStore>,
        key_location: PathBuf,
        coexistence: bool,
    ) -> Self {
        ActorStoreReader {
            storage: Arc::new(RwLock::new(SqlRepoReader::new(
                did.clone(),
                None,
                db.clone(),
            ))),
            record: RecordReader::new(did.clone(), db.clone()),
            pref: PreferenceReader::new(did.clone(), db.clone()),
            space: SpaceStore::new(did.clone(), db.clone()).with_coexistence(coexistence),
            blob: BlobReader::new(blobstore, db, coexistence),
            did,
            key_location,
        }
    }

    /// The commits a repair has made in this store, in step order.
    pub async fn repair_steps(&self, repair_id: &str) -> Result<Vec<RepairStep>> {
        let repair_id = repair_id.to_owned();
        self.record
            .db
            .run(move |conn| {
                if !local_table_exists(conn, "repair_step")? {
                    return Ok(Vec::new());
                }
                let mut stmt = conn.prepare(
                    "SELECT \"stepNo\", rev, cid FROM repair_step WHERE \"repairId\" = ?1 \
                     ORDER BY \"stepNo\"",
                )?;
                let rows = stmt
                    .query_map([&repair_id], |row| {
                        Ok(RepairStep {
                            step_no: row.get(0)?,
                            rev: row.get(1)?,
                            cid: row.get(2)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await
    }

    /// The store's undelivered publication intents, oldest first.
    pub async fn pending_intents(&self) -> Result<Vec<StoredIntent>> {
        self.record.db.run(|conn| pending_intents_in(conn)).await
    }

    pub async fn all_intents(&self) -> Result<Vec<StoredIntent>> {
        self.record.db.run(|conn| all_intents_in(conn)).await
    }

    pub async fn keypair(&self) -> Result<Keypair> {
        match load_key(&self.key_location).await? {
            Some(keypair) => Ok(keypair),
            None => bail!("Keypair not found for {}", self.did),
        }
    }

    pub async fn get_repo_root(&self) -> Option<Cid> {
        let storage_guard = self.storage.read().await;
        storage_guard.get_root().await
    }

    pub async fn get_sync_event_data(&self) -> Result<SyncEvtData> {
        let storage_guard = self.storage.read().await;
        let current_root = storage_guard.get_root_detailed().await?;
        let blocks_and_missing = storage_guard.get_blocks(vec![current_root.cid]).await?;
        Ok(SyncEvtData {
            cid: current_root.cid,
            rev: current_root.rev,
            blocks: blocks_and_missing.blocks,
        })
    }
}

/// Write access to a single actor's store. Holds the per-DID write lock
/// for its lifetime so writers for the same actor serialize.
pub struct ActorStoreTransactor {
    reader: ActorStoreReader,
    pub keypair: Keypair,
    store: ActorStore,
    _inflight: InflightGuard,
    _locks: WriteLocks,
}

impl Deref for ActorStoreTransactor {
    type Target = ActorStoreReader;

    fn deref(&self) -> &Self::Target {
        &self.reader
    }
}

impl DerefMut for ActorStoreTransactor {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.reader
    }
}

impl ActorStoreTransactor {
    /// Creates the repository. The reference PDS sequences a creation batch
    /// only for an active account, so `publish` is false for an account
    /// created deactivated, whose repository is announced by its activation.
    pub async fn create_repo(
        &self,
        writes: Vec<PreparedCreateOrUpdate>,
        publish: bool,
    ) -> Result<CommitDataWithOps> {
        let write_ops = writes
            .clone()
            .into_iter()
            .map(|prepare| {
                let at_uri: AtUri = prepare.uri.try_into()?;
                Ok(RecordCreateOrUpdateOp {
                    action: WriteOpAction::Create,
                    collection: at_uri.get_collection(),
                    rkey: at_uri.get_rkey(),
                    record: prepare.record,
                })
            })
            .collect::<Result<Vec<RecordCreateOrUpdateOp>>>()?;
        let commit = Repo::format_init_commit(
            self.storage.clone(),
            self.did.clone(),
            &self.keypair,
            Some(write_ops),
        )
        .await?;
        let write_commit_ops = writes.iter().try_fold(
            Vec::with_capacity(writes.len()),
            |mut acc, w| -> Result<Vec<CommitOp>> {
                let aturi: AtUri = w.uri.clone().try_into()?;
                acc.push(CommitOp {
                    action: CommitAction::Create,
                    path: format_data_key(aturi.get_collection(), aturi.get_rkey()),
                    cid: Some(w.cid),
                    prev: None,
                });
                Ok(acc)
            },
        )?;
        let writes = writes
            .into_iter()
            .map(PreparedWrite::Create)
            .collect::<Vec<PreparedWrite>>();
        let commit = CommitDataWithOps {
            commit_data: commit,
            ops: write_commit_ops,
            prev_data: None,
        };
        let intents = match publish {
            true => intents_for(&self.did, &commit, true).await?,
            false => vec![],
        };
        let promoted = self.blob.promote_write_blobs(&writes, false).await?;
        self.commit_write(
            &commit.commit_data,
            None,
            &writes,
            &promoted,
            &intents,
            CommitOptions::default(),
        )
        .await?;
        Ok(commit)
    }

    /// An import replaces the repository without publishing it, as the
    /// reference PDS does; a blob it references may arrive afterwards.
    pub async fn process_import_repo(
        &mut self,
        commit: CommitData,
        writes: Vec<PreparedWrite>,
    ) -> Result<()> {
        let current_root = {
            let storage_guard = self.storage.read().await;
            storage_guard.get_root().await
        };
        let promoted = self.blob.promote_write_blobs(&writes, true).await?;
        // an intent from before the import names a root the import
        // replaced; publishing it now would be a commit behind the head
        self.commit_write(
            &commit,
            current_root,
            &writes,
            &promoted,
            &[],
            CommitOptions {
                supersede_pending: true,
                repair_step: None,
            },
        )
        .await
    }

    pub async fn process_writes(
        &mut self,
        writes: Vec<PreparedWrite>,
        swap_commit_cid: Option<Cid>,
    ) -> Result<CommitDataWithOps> {
        self.process_writes_for(writes, swap_commit_cid, None).await
    }

    /// A commit made by a repair: the step is recorded in the same
    /// transaction, so a restart that finds the commit recognises it.
    pub async fn process_repair_step(
        &mut self,
        writes: Vec<PreparedWrite>,
        swap_commit_cid: Option<Cid>,
        repair_id: &str,
        step_no: i64,
    ) -> Result<CommitDataWithOps> {
        self.process_writes_for(
            writes,
            swap_commit_cid,
            Some((repair_id.to_owned(), step_no)),
        )
        .await
    }

    async fn process_writes_for(
        &mut self,
        writes: Vec<PreparedWrite>,
        swap_commit_cid: Option<Cid>,
        repair_step: Option<(String, i64)>,
    ) -> Result<CommitDataWithOps> {
        if writes.len() > MAX_WRITES_PER_COMMIT {
            return Err(WriteLimitError::TooManyWrites.into());
        }
        let (commit, current_root) = self.format_commit(writes.clone(), swap_commit_cid).await?;
        if commit.commit_data.relevant_blocks.byte_size()? > MAX_COMMIT_EVENT_BYTES {
            return Err(WriteLimitError::EventTooLarge.into());
        }
        let intents = intents_for(&self.did, &commit, false).await?;
        let promoted = self.blob.promote_write_blobs(&writes, false).await?;
        self.commit_write(
            &commit.commit_data,
            Some(current_root.cid),
            &writes,
            &promoted,
            &intents,
            CommitOptions {
                supersede_pending: false,
                repair_step,
            },
        )
        .await?;
        Ok(commit)
    }

    /// Persists a prepared commit as one transaction: the root is swapped
    /// only if it still equals `expected_root`, and the blocks, record
    /// index, blob bookkeeping, and publication intents land with it or not
    /// at all. The actor is marked in the lifecycle journal first, so a
    /// restart knows to look here for undelivered intents.
    async fn commit_write(
        &self,
        commit: &CommitData,
        expected_root: Option<Cid>,
        writes: &[PreparedWrite],
        promoted: &[PromotedBlob],
        intents: &[PublishIntent],
        options: CommitOptions,
    ) -> Result<()> {
        let CommitOptions {
            supersede_pending,
            repair_step,
        } = options;
        self.store.lifecycle.mark_pending_work(&self.did).await?;
        let did = self.did.clone();
        let now = self.storage.read().await.now.clone();
        let commit = commit.clone();
        let writes = writes.to_vec();
        let promoted = promoted.to_vec();
        let intents = intents.to_vec();
        let coexistence = self.blob.coexistence;
        let new_blocks = commit.new_blocks.clone();
        let released = self
            .record
            .db
            .tx(move |tx| {
                apply_commit_in(tx, &did, &now, &commit, expected_root.as_ref())?;
                for write in &writes {
                    match write {
                        PreparedWrite::Create(w) | PreparedWrite::Update(w) => {
                            let uri: AtUri = w.uri.clone().try_into()?;
                            index_record_in(
                                tx,
                                &uri,
                                &w.cid,
                                Some(&w.record),
                                w.action.clone(),
                                &commit.rev,
                                &now,
                            )?;
                        }
                        PreparedWrite::Delete(w) => {
                            let uri: AtUri = w.uri.clone().try_into()?;
                            delete_record_in(tx, &uri)?;
                        }
                    }
                }
                let released = apply_write_blobs_in(tx, &writes, &promoted, coexistence, &now)?;
                if supersede_pending {
                    tx.execute(
                        "UPDATE publish_intent SET state = 'superseded' WHERE state = 'pending'",
                        [],
                    )?;
                }
                if let Some((repair_id, step_no)) = &repair_step {
                    tx.execute(
                        "INSERT INTO repair_step (\"repairId\", \"stepNo\", rev, cid) \
                         VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![repair_id, step_no, commit.rev, commit.cid.to_string()],
                    )?;
                }
                let mut insert = tx.prepare_cached(
                    "INSERT INTO publish_intent (rev, cid, \"eventType\", event, \"createdAt\") \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for intent in &intents {
                    insert.execute(rusqlite::params![
                        intent.rev,
                        intent.cid,
                        intent.event_type,
                        intent.event,
                        now
                    ])?;
                }
                Ok(released)
            })
            .await?;
        self.delete_released_blobs(&released);
        let storage_guard = self.storage.read().await;
        let mut cache_guard = storage_guard.cache.write().await;
        cache_guard.add_map(new_blocks)?;
        Ok(())
    }

    /// Has the objects a write released deleted in the background, once this
    /// transactor is dropped. Under coexistence they are the collector's.
    fn delete_released_blobs(&self, released: &[String]) {
        if !released.is_empty() && !self.blob.coexistence {
            self.store
                .queue_blob_work(&self.did, self.blob.blobstore.clone());
        }
    }

    /// Makes a change that may journal blob work, and has that work run in the
    /// background once this transactor is dropped. The actor is marked first,
    /// so that work left by a process that stops is finished by the next.
    pub async fn with_blob_work<T>(
        &self,
        change: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        self.store.lifecycle.mark_pending_work(&self.did).await?;
        let changed = change.await;
        self.store
            .queue_blob_work(&self.did, self.blob.blobstore.clone());
        changed
    }

    /// Writes to the account's repo in a space. As for a public write, the
    /// blobs are promoted before the transaction that records it, so a write
    /// whose blob is missing commits nothing.
    pub async fn write_to_space(
        &self,
        space: &SpaceId,
        writes: Vec<SpaceWrite>,
        window: usize,
    ) -> Result<SpaceCommitResult> {
        let mut promoted = Vec::new();
        for write in &writes {
            if let SpaceWrite::Create { value, .. } | SpaceWrite::Update { value, .. } = write {
                for blob in blob_refs_in_record(value) {
                    promoted.extend(self.blob.promote_blob(&blob).await?);
                }
            }
        }
        let may_release_blobs = writes
            .iter()
            .any(|write| !matches!(write, SpaceWrite::Create { .. }));
        let applied = self.space.apply_writes(space, writes, promoted, window);
        if may_release_blobs {
            self.with_blob_work(applied).await
        } else {
            applied.await
        }
    }

    /// Replaces the account's repo in a space with an imported one. A blob
    /// the imported records name is often uploaded afterwards, which promotes
    /// it then (see `track_untethered_blob`).
    pub async fn import_space_repo(
        &self,
        space: &SpaceId,
        records: Vec<ImportedRecord>,
        published: Vec<SpaceWrite>,
        window: usize,
    ) -> Result<SpaceCommitResult> {
        let blobs: Vec<String> = records
            .iter()
            .flat_map(|record| record.blob_cids.iter().cloned())
            .collect();
        let promoted = self.blob.promote_uploaded(&blobs).await?;
        self.with_blob_work(
            self.space
                .replace_repo(space, records, promoted, published, window),
        )
        .await
    }

    /// Formats a commit and returns the root it was formatted against, which
    /// is the root the commit may replace.
    pub async fn format_commit(
        &mut self,
        writes: Vec<PreparedWrite>,
        swap_commit: Option<Cid>,
    ) -> Result<(CommitDataWithOps, CidAndRev)> {
        let current_root = {
            let storage_guard = self.storage.read().await;
            storage_guard.get_root_detailed().await
        };
        let Ok(current_root) = current_root else {
            return Err(FormatCommitError::MissingRepoRoot(self.did.clone()).into());
        };
        if let Some(swap_commit) = swap_commit {
            if !current_root.cid.eq(&swap_commit) {
                return Err(FormatCommitError::BadCommitSwap(current_root.cid.to_string()).into());
            }
        }
        {
            let mut storage_guard = self.storage.write().await;
            storage_guard.cache_rev(current_root.rev.clone()).await?;
        }
        let mut new_record_cids: Vec<Cid> = vec![];
        let mut delete_and_update_uris = vec![];
        let mut commit_ops = vec![];
        for write in &writes {
            let commit_action: CommitAction = write.action().into();
            match write.clone() {
                PreparedWrite::Create(c) => new_record_cids.push(c.cid),
                PreparedWrite::Update(u) => {
                    new_record_cids.push(u.cid);
                    let u_at_uri: AtUri = u.uri.try_into()?;
                    delete_and_update_uris.push(u_at_uri);
                }
                PreparedWrite::Delete(d) => {
                    let d_at_uri: AtUri = d.uri.try_into()?;
                    delete_and_update_uris.push(d_at_uri)
                }
            }
            let write_at_uri: &AtUri = &write.uri().try_into()?;
            // op.prev must be populated for every update/delete,
            // not only swap-checked writes
            let record = self
                .reader
                .record
                .get_record(write_at_uri, None, Some(true))
                .await?;
            let current_record = match record {
                Some(record) => Some(Cid::from_str(&record.cid)?),
                None => None,
            };
            let cid = match &write {
                &PreparedWrite::Delete(_) => None,
                &PreparedWrite::Create(w) | &PreparedWrite::Update(w) => Some(w.cid),
            };
            commit_ops.push(CommitOp {
                action: commit_action,
                path: format_data_key(write_at_uri.get_collection(), write_at_uri.get_rkey()),
                cid,
                prev: current_record,
            });
            check_record_swap(write.action(), &current_record, write.swap_cid())?;
        }
        let mut repo = Repo::load(self.storage.clone(), Some(current_root.cid)).await?;
        let previous_data = repo.commit.data;
        let formatted_against = CidAndRev {
            cid: current_root.cid,
            rev: current_root.rev.clone(),
        };
        let write_ops: Vec<RecordWriteOp> = writes
            .into_iter()
            .map(write_to_op)
            .collect::<Result<Vec<RecordWriteOp>>>()?;

        let floor = self.store.lifecycle.revision_floor(&self.did).await?;
        let mut commit = repo
            .format_commit_above(
                RecordWriteEnum::List(write_ops),
                &self.keypair,
                floor.as_deref(),
            )
            .await?;

        // find blocks that would be deleted but are referenced by another record
        let duplicate_record_cids = self
            .get_duplicate_record_cids(commit.removed_cids.to_list(), delete_and_update_uris)
            .await?;
        for cid in duplicate_record_cids {
            commit.removed_cids.delete(cid)
        }

        // find blocks that are relevant to ops but not included in diff
        // (for instance a record that was moved but cid stayed the same)
        let new_record_blocks = commit.relevant_blocks.get_many(new_record_cids)?;
        if !new_record_blocks.missing.is_empty() {
            let missing_blocks = {
                let storage_guard = self.storage.read().await;
                storage_guard.get_blocks(new_record_blocks.missing).await?
            };
            commit.relevant_blocks.add_map(missing_blocks.blocks)?;
        }
        Ok((
            CommitDataWithOps {
                ops: commit_ops,
                commit_data: commit,
                prev_data: Some(previous_data),
            },
            formatted_against,
        ))
    }

    pub async fn get_duplicate_record_cids(
        &self,
        cids: Vec<Cid>,
        touched_uris: Vec<AtUri>,
    ) -> Result<Vec<Cid>> {
        if touched_uris.is_empty() || cids.is_empty() {
            return Ok(vec![]);
        }
        let cid_strs: Vec<String> = cids.into_iter().map(|c| c.to_string()).collect();
        let touched_uri_strs: Vec<String> = touched_uris.iter().map(|t| t.to_string()).collect();
        let res: Vec<String> = self
            .record
            .db
            .run(move |conn| {
                let sql = format!(
                    "SELECT cid FROM record WHERE cid IN ({}) AND uri NOT IN ({})",
                    crate::actor_store::repo::sql_repo::placeholders(cid_strs.len()),
                    crate::actor_store::repo::sql_repo::placeholders(touched_uri_strs.len())
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt
                    .query_map(
                        rusqlite::params_from_iter(cid_strs.iter().chain(touched_uri_strs.iter())),
                        |row| row.get::<_, String>(0),
                    )?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await?;
        res.into_iter()
            .map(|row| Cid::from_str(&row).map_err(anyhow::Error::new))
            .collect::<Result<Vec<Cid>>>()
    }
}

#[cfg(test)]
mod blob_release_tests;
#[cfg(test)]
mod tests;
