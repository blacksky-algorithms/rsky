use crate::config::{BLOCK_SIZE, CACHE_SIZE, FSYNC_MS, MEMTABLE_SIZE, WRITE_BUFFER_SIZE};

const LIVE_SEQ_READ_CURSOR: &str = "live_seq_read";
const LIVE_LEGACY_DRAINED: &str = "live_legacy_drained";
// fjall's snapshot tracker safety gap: GC runs on every 50th closed snapshot.
const SNAPSHOT_GC_INTERVAL: usize = 50;
use crate::types::{BackfillJob, FirehoseEvent, IndexJob, WintermuteError, WriteAction};
use fjall::{Config, Keyspace, PartitionCreateOptions, PartitionHandle};
use heed::types::Bytes;
use heed::{Database as HeedDatabase, Env, EnvOpenOptions};
use rsky_syntax::aturi::AtUri;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// LMDB max map size: 4TB for `firehose_backfill` queue.
/// Tests use 1GB: repeated 4TB reservations exhaust macOS address space.
const LMDB_MAP_SIZE: usize = if cfg!(test) {
    1024 * 1024 * 1024
} else {
    4 * 1024 * 1024 * 1024 * 1024
};

pub struct Storage {
    #[allow(dead_code)] // Kept for Fjall keyspace - partitions reference it internally
    db: Arc<Keyspace>,
    firehose_events: PartitionHandle,
    repo_backfill: PartitionHandle,
    firehose_live: PartitionHandle,
    // Sequence-keyed successor to `firehose_live`: monotonic u64 keys mean the
    // read cursor only moves forward and dequeue tombstones are never
    // re-scanned. The legacy uri-keyed partition drains first, then this one.
    firehose_live_seq: PartitionHandle,
    label_live: PartitionHandle,
    cursors: PartitionHandle,
    // LMDB for firehose_backfill - eliminates L0 compaction stalls
    lmdb_env: Env,
    firehose_backfill_db: HeedDatabase<Bytes, Bytes>,
    // Sweep cursor: keys are uri-first, so intake interleaves with the dequeue
    // head and tombstones pile up there; scanning from the last dequeued key
    // (wrapping when exhausted) avoids re-walking them every batch.
    firehose_live_cursor: std::sync::Mutex<Option<Vec<u8>>>,
    firehose_live_seq_cursor: std::sync::Mutex<Option<Vec<u8>>>,
    // Held across the insert: the read cursor only moves forward, so a key
    // must never become visible after a higher one.
    live_seq_next: std::sync::Mutex<u64>,
    live_seq_cursor_at_open: Option<Vec<u8>>,
    legacy_live_drained: AtomicBool,
    live_notify: tokio::sync::Notify,
}

impl Storage {
    pub fn new(db_path: Option<PathBuf>) -> Result<Self, WintermuteError> {
        let path = db_path.unwrap_or_else(|| "backfill_cache".into());

        // Try to open, recover from corruption if needed
        match Self::open_db(&path) {
            Ok(storage) => Ok(storage),
            Err(e) if e.is_storage_corrupted() => {
                tracing::warn!(
                    "detected corrupted storage at {}, deleting and recreating: {e}",
                    path.display()
                );
                crate::metrics::STORAGE_RECOVERY_TOTAL.inc();

                // Delete corrupted database
                if let Err(rm_err) = std::fs::remove_dir_all(&path) {
                    tracing::warn!("failed to remove corrupted db directory: {rm_err}");
                }

                // Retry opening (will create fresh)
                Self::open_db(&path)
            }
            Err(e) => Err(e),
        }
    }

    fn open_db(path: &PathBuf) -> Result<Self, WintermuteError> {
        tracing::info!(
            "opening Fjall with cache={}GB, write_buffer={}GB, memtable={}MB",
            *CACHE_SIZE / (1024 * 1024 * 1024),
            *WRITE_BUFFER_SIZE / (1024 * 1024 * 1024),
            MEMTABLE_SIZE / (1024 * 1024)
        );
        let db = Config::new(path)
            .cache_size(*CACHE_SIZE)
            .max_write_buffer_size(*WRITE_BUFFER_SIZE)
            .fsync_ms(FSYNC_MS)
            .open()
            .map_err(|e| {
                let err: WintermuteError = e.into();
                if err.is_storage_corrupted() {
                    err
                } else {
                    WintermuteError::Other(format!("failed to open database: {err}"))
                }
            })?;

        let db = Arc::new(db);

        let firehose_events = db.open_partition(
            "firehose_events",
            PartitionCreateOptions::default()
                .max_memtable_size(MEMTABLE_SIZE)
                .block_size(BLOCK_SIZE),
        )?;

        let repo_backfill = db.open_partition(
            "repo_backfill",
            PartitionCreateOptions::default()
                .max_memtable_size(MEMTABLE_SIZE)
                .block_size(BLOCK_SIZE),
        )?;

        let firehose_live = db.open_partition(
            "firehose_live",
            PartitionCreateOptions::default()
                .max_memtable_size(MEMTABLE_SIZE)
                .block_size(BLOCK_SIZE),
        )?;

        let firehose_live_seq = db.open_partition(
            "firehose_live_seq",
            PartitionCreateOptions::default()
                .max_memtable_size(MEMTABLE_SIZE)
                .block_size(BLOCK_SIZE),
        )?;
        let live_seq_start = firehose_live_seq.last_key_value()?.map_or(0, |(k, _)| {
            k.as_ref()
                .try_into()
                .map_or(0, |b: [u8; 8]| u64::from_be_bytes(b).saturating_add(1))
        });

        let label_live = db.open_partition(
            "label_live",
            PartitionCreateOptions::default()
                .max_memtable_size(MEMTABLE_SIZE)
                .block_size(BLOCK_SIZE),
        )?;

        let cursors = db.open_partition("cursors", PartitionCreateOptions::default())?;

        // Open LMDB for firehose_backfill - B+ tree eliminates LSM compaction stalls
        let lmdb_path = path.join("firehose_backfill_lmdb");
        std::fs::create_dir_all(&lmdb_path)
            .map_err(|e| WintermuteError::Other(format!("failed to create LMDB directory: {e}")))?;

        tracing::info!(
            "opening LMDB for firehose_backfill at {} with map_size={}GB",
            lmdb_path.display(),
            LMDB_MAP_SIZE / (1024 * 1024 * 1024)
        );

        let lmdb_env = unsafe {
            EnvOpenOptions::new()
                .map_size(LMDB_MAP_SIZE)
                .max_dbs(1)
                .open(&lmdb_path)
                .map_err(|e| WintermuteError::Other(format!("failed to open LMDB: {e}")))?
        };

        let mut wtxn = lmdb_env
            .write_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB write txn failed: {e}")))?;
        let firehose_backfill_db: HeedDatabase<Bytes, Bytes> = lmdb_env
            .create_database(&mut wtxn, Some("firehose_backfill"))
            .map_err(|e| WintermuteError::Other(format!("LMDB create database failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| WintermuteError::Other(format!("LMDB commit failed: {e}")))?;

        // Restore the seq read cursor and legacy-drained flag so a restart
        // resumes the forward scan instead of re-walking every tombstone.
        let seq_read_cursor = cursors
            .get(LIVE_SEQ_READ_CURSOR.as_bytes())?
            .and_then(|v| <[u8; 8]>::try_from(v.as_ref()).ok());
        // New keys always sort after the read cursor, even when every key
        // behind it was removed or the partition was wiped, so the forward
        // scan never has to look behind the cursor.
        let live_seq_start = seq_read_cursor.map_or(live_seq_start, |b| {
            live_seq_start.max(u64::from_be_bytes(b).saturating_add(1))
        });
        let seq_read_cursor = seq_read_cursor.map(|b| b.to_vec());
        let legacy_drained = cursors.get(LIVE_LEGACY_DRAINED.as_bytes())?.is_some();

        Ok(Self {
            db,
            firehose_events,
            repo_backfill,
            firehose_live,
            firehose_live_seq,
            label_live,
            cursors,
            lmdb_env,
            firehose_backfill_db,
            firehose_live_cursor: std::sync::Mutex::new(None),
            firehose_live_seq_cursor: std::sync::Mutex::new(seq_read_cursor.clone()),
            live_seq_next: std::sync::Mutex::new(live_seq_start),
            live_seq_cursor_at_open: seq_read_cursor,
            legacy_live_drained: AtomicBool::new(legacy_drained),
            live_notify: tokio::sync::Notify::new(),
        })
    }

    /// Flush and fsync the journal so an immediate process exit loses nothing.
    pub fn persist(&self) -> Result<(), WintermuteError> {
        self.db.persist(fjall::PersistMode::SyncAll)?;
        Ok(())
    }

    pub fn write_firehose_event(
        &self,
        seq: i64,
        event: &FirehoseEvent,
    ) -> Result<(), WintermuteError> {
        let key = seq.to_be_bytes();
        let mut value = Vec::new();
        ciborium::into_writer(event, &mut value).map_err(|e| {
            WintermuteError::Serialization(format!("failed to serialize event: {e}"))
        })?;
        self.firehose_events.insert(key, value.as_slice())?;
        Ok(())
    }

    pub fn read_firehose_event(&self, seq: i64) -> Result<Option<FirehoseEvent>, WintermuteError> {
        let key = seq.to_be_bytes();
        let Some(value) = self.firehose_events.get(key)? else {
            return Ok(None);
        };
        let event = ciborium::from_reader(value.as_ref())
            .map_err(|e| WintermuteError::Serialization(format!("failed to deserialize: {e}")))?;
        Ok(Some(event))
    }

    /// Enqueue a backfill job with normal priority (prefix "1:")
    /// Normal priority items are processed after all priority items
    pub fn enqueue_backfill(&self, job: &BackfillJob) -> Result<(), WintermuteError> {
        // Key format: "1:{timestamp}:{did}" - "1:" prefix for normal priority
        // Timestamp first ensures FIFO ordering within priority level
        let key = format!(
            "1:{}:{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            job.did
        );
        let mut value = Vec::new();
        ciborium::into_writer(job, &mut value)
            .map_err(|e| WintermuteError::Serialization(format!("failed to serialize job: {e}")))?;
        self.repo_backfill
            .insert(key.as_bytes(), value.as_slice())?;
        crate::metrics::INGESTER_REPO_BACKFILL_LENGTH.inc();
        Ok(())
    }

    /// Enqueue a backfill job with HIGH priority (prefix "0:")
    /// Priority items are processed BEFORE all normal items
    /// Use this for manual/on-demand backfill requests
    pub fn enqueue_backfill_priority(&self, job: &BackfillJob) -> Result<(), WintermuteError> {
        // Key format: "0:{timestamp}:{did}" - "0:" prefix for high priority
        // Timestamp ensures FIFO ordering within priority level
        let key = format!(
            "0:{}:{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            job.did
        );
        let mut value = Vec::new();
        ciborium::into_writer(job, &mut value)
            .map_err(|e| WintermuteError::Serialization(format!("failed to serialize job: {e}")))?;
        self.repo_backfill
            .insert(key.as_bytes(), value.as_slice())?;
        crate::metrics::INGESTER_REPO_BACKFILL_LENGTH.inc();
        Ok(())
    }

    /// Enqueue a backfill job with IMMEDIATE priority (timestamp 0)
    /// These items are processed FIRST, before all other priority items
    pub fn enqueue_backfill_immediate(&self, job: &BackfillJob) -> Result<(), WintermuteError> {
        // Key format: "0:0:{did}" - timestamp 0 ensures it sorts first
        let key = format!("0:0:{}", job.did);
        let mut value = Vec::new();
        ciborium::into_writer(job, &mut value)
            .map_err(|e| WintermuteError::Serialization(format!("failed to serialize job: {e}")))?;
        self.repo_backfill
            .insert(key.as_bytes(), value.as_slice())?;
        crate::metrics::INGESTER_REPO_BACKFILL_LENGTH.inc();
        Ok(())
    }

    pub fn dequeue_backfill(&self) -> Result<Option<(Vec<u8>, BackfillJob)>, WintermuteError> {
        let mut iter = self.repo_backfill.iter();
        let Some(entry) = iter.next() else {
            return Ok(None);
        };
        let (key, value) = entry?;
        let key_vec = key.to_vec();
        let job = ciborium::from_reader(value.as_ref())
            .map_err(|e| WintermuteError::Serialization(format!("failed to deserialize: {e}")))?;
        // Remove immediately to prevent re-dequeue race condition
        self.repo_backfill.remove(&key_vec)?;
        crate::metrics::INGESTER_REPO_BACKFILL_LENGTH.dec();
        Ok(Some((key_vec, job)))
    }

    /// Bulk dequeue using a single Fjall iterator instead of creating one per item.
    /// With 24M+ items in the LSM tree, each `iter()` construction requires merging
    /// across all segments. This was consuming 77% of backfiller CPU.
    pub fn dequeue_backfill_batch(
        &self,
        count: usize,
    ) -> Result<Vec<(Vec<u8>, BackfillJob)>, WintermuteError> {
        let mut jobs = Vec::with_capacity(count);
        let iter = self.repo_backfill.iter();
        for entry in iter.take(count) {
            let (key, value) = entry?;
            let key_vec = key.to_vec();
            let job: BackfillJob = ciborium::from_reader(value.as_ref()).map_err(|e| {
                WintermuteError::Serialization(format!("failed to deserialize: {e}"))
            })?;
            jobs.push((key_vec, job));
        }
        // Remove all dequeued items
        for (key, _) in &jobs {
            self.repo_backfill.remove(key)?;
        }
        #[allow(clippy::cast_possible_wrap)]
        crate::metrics::INGESTER_REPO_BACKFILL_LENGTH.sub(jobs.len() as i64);
        Ok(jobs)
    }

    #[allow(clippy::missing_const_for_fn)]
    pub fn remove_backfill(&self, _key: &[u8]) -> Result<(), WintermuteError> {
        // Item already removed in dequeue - this is now a no-op for compatibility
        Ok(())
    }

    // Firehose live queue (from ingester); keys are monotonic so dequeue order
    // is arrival order and the read cursor never revisits tombstones.
    pub fn enqueue_firehose_live(&self, job: &IndexJob) -> Result<(), WintermuteError> {
        let mut value = Vec::new();
        ciborium::into_writer(job, &mut value)
            .map_err(|e| WintermuteError::Serialization(format!("failed to serialize job: {e}")))?;
        self.insert_live_seq(&value)
    }

    fn insert_live_seq(&self, value: &[u8]) -> Result<(), WintermuteError> {
        let mut next = self
            .live_seq_next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.firehose_live_seq.insert(next.to_be_bytes(), value)?;
        *next += 1;
        drop(next);
        crate::metrics::INGESTER_FIREHOSE_LIVE_LENGTH.inc();
        self.live_notify.notify_one();
        Ok(())
    }

    /// Clear every job still stored at or before the read cursor this process
    /// opened with. The forward scan never looks there, and the reader only
    /// touches keys after that cursor, so this can run beside it. A create or
    /// update found there is not applied: a later delete of the same record
    /// may already have run and would not run again, so the repository is
    /// refetched instead. Every other job moves to the tail of the queue.
    /// Returns the number of jobs cleared.
    pub fn recover_live_jobs_behind_open_cursor(&self) -> Result<usize, WintermuteError> {
        let Some(cursor) = self.live_seq_cursor_at_open.as_deref() else {
            return Ok(0);
        };
        let stranded = self
            .firehose_live_seq
            .range(..=cursor)
            .collect::<Result<Vec<_>, _>>()?;
        let mut refetched = std::collections::HashSet::new();
        for (key, value) in &stranded {
            let job = ciborium::from_reader::<IndexJob, _>(value.as_ref());
            let uri = job
                .as_ref()
                .map_or_else(|e| format!("undeserializable: {e}"), |job| job.uri.clone());
            let written_repo = job
                .ok()
                .filter(|job| matches!(job.action, WriteAction::Create | WriteAction::Update))
                .and_then(|job| AtUri::new(job.uri, None).ok())
                .map(|uri| uri.get_hostname().clone());
            if let Some(did) = written_repo {
                if refetched.insert(did.clone()) {
                    self.enqueue_backfill_priority(&BackfillJob {
                        did: did.clone(),
                        retry_count: 0,
                        priority: true,
                    })?;
                }
                tracing::warn!(%uri, "refetching {did}: write found behind the live read cursor");
            } else {
                self.insert_live_seq(value)?;
                tracing::warn!(%uri, "requeued live job found behind the read cursor");
            }
            self.firehose_live_seq.remove(key.as_ref())?;
        }
        Ok(stranded.len())
    }

    #[cfg(test)]
    pub(crate) fn insert_live_job_at(&self, seq: u64, job: &IndexJob) {
        let mut value = Vec::new();
        ciborium::into_writer(job, &mut value).unwrap();
        self.firehose_live_seq
            .insert(seq.to_be_bytes(), value.as_slice())
            .unwrap();
    }

    /// Block until an enqueue signals the live queue, or `timeout` elapses.
    /// A permit stored by a `notify_one` that raced ahead completes immediately.
    pub async fn wait_for_live_enqueue(&self, timeout: std::time::Duration) {
        drop(tokio::time::timeout(timeout, self.live_notify.notified()).await);
    }

    pub fn dequeue_firehose_live(&self) -> Result<Option<(Vec<u8>, IndexJob)>, WintermuteError> {
        let mut batch = self.dequeue_firehose_live_batch(1)?;
        if batch.is_empty() {
            Ok(None)
        } else {
            Ok(Some(batch.remove(0)))
        }
    }

    #[allow(clippy::missing_const_for_fn)]
    pub fn remove_firehose_live(&self, _key: &[u8]) -> Result<(), WintermuteError> {
        // Item already removed in dequeue - this is now a no-op for compatibility
        Ok(())
    }

    fn collect_live_entries(
        iter: impl Iterator<Item = Result<(fjall::Slice, fjall::Slice), fjall::Error>>,
        limit: usize,
        results: &mut Vec<(Vec<u8>, IndexJob)>,
        poisoned: &mut Vec<Vec<u8>>,
    ) -> Result<(), WintermuteError> {
        for entry in iter.take(limit - results.len()) {
            let (key, value) = entry?;
            match ciborium::from_reader(value.as_ref()) {
                Ok(job) => results.push((key.to_vec(), job)),
                Err(e) => {
                    tracing::error!("dropping undeserializable firehose_live entry: {e}");
                    poisoned.push(key.to_vec());
                }
            }
        }
        Ok(())
    }

    /// Dequeue up to `limit` live jobs in arrival order. The legacy uri-keyed
    /// partition drains completely first (existing entries predate the
    /// sequence keys); afterwards the forward-only sequence scan starts after
    /// the last dequeued key, so removal tombstones are never revisited.
    pub fn dequeue_firehose_live_batch(
        &self,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, IndexJob)>, WintermuteError> {
        let start = std::time::Instant::now();
        let mut legacy = false;
        let results = if self.legacy_live_drained.load(Ordering::Relaxed) {
            self.dequeue_live_seq_batch(limit)?
        } else {
            let legacy_results = self.dequeue_live_legacy_batch(limit)?;
            if legacy_results.is_empty() {
                self.legacy_live_drained.store(true, Ordering::Relaxed);
                if let Err(e) = self
                    .cursors
                    .insert(LIVE_LEGACY_DRAINED.as_bytes(), 1u8.to_be_bytes())
                {
                    tracing::warn!("failed to persist legacy-drained flag: {e}");
                }
                tracing::info!("legacy firehose_live partition drained, switching to seq keys");
                self.dequeue_live_seq_batch(limit)?
            } else {
                legacy = true;
                legacy_results
            }
        };
        let elapsed_ms = start.elapsed().as_millis();
        if elapsed_ms > 1000 {
            tracing::warn!(
                "SLOW live dequeue: {elapsed_ms}ms for {} jobs (legacy={legacy})",
                results.len()
            );
        }
        Ok(results)
    }

    /// Forward-only scan of the sequence-keyed partition.
    fn dequeue_live_seq_batch(
        &self,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, IndexJob)>, WintermuteError> {
        let cursor = self
            .firehose_live_seq_cursor
            .lock()
            .map_or(None, |c| c.clone());

        let mut results = Vec::with_capacity(limit);
        let mut poisoned: Vec<Vec<u8>> = Vec::new();
        if let Some(after) = cursor {
            let range = (Bound::Excluded(after), Bound::<Vec<u8>>::Unbounded);
            Self::collect_live_entries(
                self.firehose_live_seq.range(range),
                limit,
                &mut results,
                &mut poisoned,
            )?;
        } else {
            Self::collect_live_entries(
                self.firehose_live_seq.iter(),
                limit,
                &mut results,
                &mut poisoned,
            )?;
        }

        let last_key = results
            .last()
            .map(|(k, _)| k.clone())
            .or_else(|| poisoned.last().cloned());
        if let (Some(key), Ok(mut guard)) = (last_key, self.firehose_live_seq_cursor.lock()) {
            self.cursors
                .insert(LIVE_SEQ_READ_CURSOR.as_bytes(), key.as_slice())?;
            *guard = Some(key);
        }

        for (key, _) in &results {
            self.firehose_live_seq.remove(key.as_slice())?;
        }
        for key in &poisoned {
            self.firehose_live_seq.remove(key.as_slice())?;
        }

        #[allow(clippy::cast_possible_wrap)]
        crate::metrics::INGESTER_FIREHOSE_LIVE_LENGTH.sub((results.len() + poisoned.len()) as i64);
        Ok(results)
    }

    /// Sweep-cursor scan of the legacy uri-keyed partition: resumes after the
    /// last dequeued key and wraps to the partition start when exhausted.
    /// Undeserializable entries are removed and skipped so a poison entry
    /// cannot wedge the sweep.
    fn dequeue_live_legacy_batch(
        &self,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, IndexJob)>, WintermuteError> {
        let cursor = self.firehose_live_cursor.lock().map_or(None, |c| c.clone());

        let mut results = Vec::with_capacity(limit);
        let mut poisoned: Vec<Vec<u8>> = Vec::new();

        if let Some(after) = cursor {
            let range = (
                std::ops::Bound::Excluded(after),
                std::ops::Bound::<Vec<u8>>::Unbounded,
            );
            Self::collect_live_entries(
                self.firehose_live.range(range),
                limit,
                &mut results,
                &mut poisoned,
            )?;
        }
        if results.is_empty() && poisoned.is_empty() {
            // Wrap to the partition start to sweep keys behind the cursor
            Self::collect_live_entries(
                self.firehose_live.iter(),
                limit,
                &mut results,
                &mut poisoned,
            )?;
        }

        let last_key = results
            .last()
            .map(|(k, _)| k.clone())
            .or_else(|| poisoned.last().cloned());
        if let (Some(key), Ok(mut guard)) = (last_key, self.firehose_live_cursor.lock()) {
            *guard = Some(key);
        }

        for (key, _) in &results {
            self.firehose_live.remove(key.as_slice())?;
        }
        for key in &poisoned {
            self.firehose_live.remove(key.as_slice())?;
        }

        #[allow(clippy::cast_possible_wrap)]
        crate::metrics::INGESTER_FIREHOSE_LIVE_LENGTH.sub((results.len() + poisoned.len()) as i64);
        Ok(results)
    }

    // Firehose backfill queue (from backfiller) - uses LMDB for consistent sub-ms iteration
    // Uses key-prefix partitioning for fast parallel dequeue:
    // - Priority items: prefix "0:" (processed first by all workers)
    // - Normal items: prefix "{XX}:" where XX is random hex in range 10-ff
    // Workers claim partitions of the key space for contention-free dequeue

    /// Enqueue a firehose backfill job with normal priority (random prefix 10-ff)
    /// The random prefix enables partitioned dequeue where each worker owns a key range
    pub fn enqueue_firehose_backfill(&self, job: &IndexJob) -> Result<(), WintermuteError> {
        // Key format: "{XX}:{timestamp}:{uri}" where XX is random hex in range 10-ff
        // This distributes items across 240 buckets for parallel dequeue
        let prefix: u8 = rand::random::<u8>().saturating_add(16).max(16); // 16-255 (0x10-0xff)
        let key = format!(
            "{:02x}:{}:{}",
            prefix,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            job.uri
        );
        let mut value = Vec::new();
        ciborium::into_writer(job, &mut value)
            .map_err(|e| WintermuteError::Serialization(format!("failed to serialize job: {e}")))?;

        let mut wtxn = self
            .lmdb_env
            .write_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB write txn failed: {e}")))?;
        self.firehose_backfill_db
            .put(&mut wtxn, key.as_bytes(), &value)
            .map_err(|e| WintermuteError::Other(format!("LMDB put failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| WintermuteError::Other(format!("LMDB commit failed: {e}")))?;

        crate::metrics::INGESTER_FIREHOSE_BACKFILL_LENGTH.inc();
        Ok(())
    }

    /// Batch enqueue multiple firehose backfill jobs in a single transaction
    pub fn enqueue_firehose_backfill_batch(
        &self,
        jobs: &[IndexJob],
    ) -> Result<(), WintermuteError> {
        if jobs.is_empty() {
            return Ok(());
        }

        let mut wtxn = self
            .lmdb_env
            .write_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB write txn failed: {e}")))?;

        for job in jobs {
            let prefix: u8 = rand::random::<u8>().saturating_add(16).max(16);
            let key = format!(
                "{:02x}:{}:{}",
                prefix,
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
                job.uri
            );
            let mut value = Vec::new();
            ciborium::into_writer(job, &mut value).map_err(|e| {
                WintermuteError::Serialization(format!("failed to serialize job: {e}"))
            })?;
            self.firehose_backfill_db
                .put(&mut wtxn, key.as_bytes(), &value)
                .map_err(|e| WintermuteError::Other(format!("LMDB put failed: {e}")))?;
        }

        wtxn.commit()
            .map_err(|e| WintermuteError::Other(format!("LMDB commit failed: {e}")))?;

        #[allow(clippy::cast_possible_wrap)]
        crate::metrics::INGESTER_FIREHOSE_BACKFILL_LENGTH.add(jobs.len() as i64);
        Ok(())
    }

    /// Enqueue a firehose backfill job with HIGH priority (prefix "0:")
    /// Priority items are indexed BEFORE all normal backfill items
    pub fn enqueue_firehose_backfill_priority(
        &self,
        job: &IndexJob,
    ) -> Result<(), WintermuteError> {
        // Key format: "0:{timestamp}:{uri}" - "0:" prefix for high priority
        // "0:" sorts before "10:" so priority items are always first
        let key = format!(
            "0:{}:{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            job.uri
        );
        let mut value = Vec::new();
        ciborium::into_writer(job, &mut value)
            .map_err(|e| WintermuteError::Serialization(format!("failed to serialize job: {e}")))?;

        let mut wtxn = self
            .lmdb_env
            .write_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB write txn failed: {e}")))?;
        self.firehose_backfill_db
            .put(&mut wtxn, key.as_bytes(), &value)
            .map_err(|e| WintermuteError::Other(format!("LMDB put failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| WintermuteError::Other(format!("LMDB commit failed: {e}")))?;

        crate::metrics::INGESTER_FIREHOSE_BACKFILL_LENGTH.inc();
        Ok(())
    }

    /// Batch enqueue multiple firehose backfill jobs with HIGH priority in a single transaction
    pub fn enqueue_firehose_backfill_priority_batch(
        &self,
        jobs: &[IndexJob],
    ) -> Result<(), WintermuteError> {
        if jobs.is_empty() {
            return Ok(());
        }

        let mut wtxn = self
            .lmdb_env
            .write_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB write txn failed: {e}")))?;

        for job in jobs {
            let key = format!(
                "0:{}:{}",
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
                job.uri
            );
            let mut value = Vec::new();
            ciborium::into_writer(job, &mut value).map_err(|e| {
                WintermuteError::Serialization(format!("failed to serialize job: {e}"))
            })?;
            self.firehose_backfill_db
                .put(&mut wtxn, key.as_bytes(), &value)
                .map_err(|e| WintermuteError::Other(format!("LMDB put failed: {e}")))?;
        }

        wtxn.commit()
            .map_err(|e| WintermuteError::Other(format!("LMDB commit failed: {e}")))?;

        #[allow(clippy::cast_possible_wrap)]
        crate::metrics::INGESTER_FIREHOSE_BACKFILL_LENGTH.add(jobs.len() as i64);
        Ok(())
    }

    pub fn dequeue_firehose_backfill(
        &self,
    ) -> Result<Option<(Vec<u8>, IndexJob)>, WintermuteError> {
        let rtxn = self
            .lmdb_env
            .read_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB read txn failed: {e}")))?;

        let mut iter = self
            .firehose_backfill_db
            .iter(&rtxn)
            .map_err(|e| WintermuteError::Other(format!("LMDB iter failed: {e}")))?;

        let Some(entry) = iter.next() else {
            return Ok(None);
        };

        let (key, value) =
            entry.map_err(|e| WintermuteError::Other(format!("LMDB iter error: {e}")))?;
        let key_vec = key.to_vec();
        let job: IndexJob = ciborium::from_reader(value)
            .map_err(|e| WintermuteError::Serialization(format!("failed to deserialize: {e}")))?;

        drop(iter);
        drop(rtxn);

        // Remove the item
        let mut wtxn = self
            .lmdb_env
            .write_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB write txn failed: {e}")))?;
        self.firehose_backfill_db
            .delete(&mut wtxn, &key_vec)
            .map_err(|e| WintermuteError::Other(format!("LMDB delete failed: {e}")))?;
        wtxn.commit()
            .map_err(|e| WintermuteError::Other(format!("LMDB commit failed: {e}")))?;

        crate::metrics::INGESTER_FIREHOSE_BACKFILL_LENGTH.dec();
        Ok(Some((key_vec, job)))
    }

    /// Batch dequeue up to `limit` jobs from `firehose_backfill` in a single iteration
    /// LMDB provides consistent sub-ms latency regardless of queue size
    pub fn dequeue_firehose_backfill_batch(
        &self,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, IndexJob)>, WintermuteError> {
        let mut results = Vec::with_capacity(limit);

        let rtxn = self
            .lmdb_env
            .read_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB read txn failed: {e}")))?;

        let iter = self
            .firehose_backfill_db
            .iter(&rtxn)
            .map_err(|e| WintermuteError::Other(format!("LMDB iter failed: {e}")))?;

        for entry in iter.take(limit) {
            let (key, value) =
                entry.map_err(|e| WintermuteError::Other(format!("LMDB iter error: {e}")))?;
            let key_vec = key.to_vec();
            let job: IndexJob = ciborium::from_reader(value).map_err(|e| {
                WintermuteError::Serialization(format!("failed to deserialize: {e}"))
            })?;
            results.push((key_vec, job));
        }

        drop(rtxn);

        // Remove all dequeued items in a single transaction
        if !results.is_empty() {
            let mut wtxn = self
                .lmdb_env
                .write_txn()
                .map_err(|e| WintermuteError::Other(format!("LMDB write txn failed: {e}")))?;
            for (key, _) in &results {
                self.firehose_backfill_db
                    .delete(&mut wtxn, key)
                    .map_err(|e| WintermuteError::Other(format!("LMDB delete failed: {e}")))?;
            }
            wtxn.commit()
                .map_err(|e| WintermuteError::Other(format!("LMDB commit failed: {e}")))?;

            #[allow(clippy::cast_possible_wrap)]
            crate::metrics::INGESTER_FIREHOSE_BACKFILL_LENGTH.sub(results.len() as i64);
        }

        Ok(results)
    }

    /// Partitioned dequeue for parallel workers - each worker owns a slice of the key space
    ///
    /// Key space partitioning:
    /// - Priority items (prefix "0:") are checked first by ALL workers
    /// - Normal items (prefix "10"-"ff") are partitioned among workers
    ///
    /// With N workers, worker i owns prefixes in range [start, end) where:
    /// - start = 0x10 + (i * 240 / N)
    /// - end = 0x10 + ((i + 1) * 240 / N)
    ///
    /// This eliminates contention since each worker reads from its own partition.
    /// LMDB provides consistent sub-ms latency for all range scans.
    pub fn dequeue_firehose_backfill_partitioned(
        &self,
        worker_id: usize,
        num_workers: usize,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, IndexJob)>, WintermuteError> {
        let mut results = Vec::with_capacity(limit);

        let rtxn = self
            .lmdb_env
            .read_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB read txn failed: {e}")))?;

        // First, check for priority items (all workers can grab these)
        // Priority prefix "0:" sorts before "10:"
        let priority_start: &[u8] = b"0:";
        let priority_end: &[u8] = b"0;";
        let priority_bounds = (
            Bound::Included(priority_start),
            Bound::Excluded(priority_end),
        );
        let priority_range = self
            .firehose_backfill_db
            .range(&rtxn, &priority_bounds)
            .map_err(|e| WintermuteError::Other(format!("LMDB range failed: {e}")))?;

        for entry in priority_range {
            if results.len() >= limit {
                break;
            }
            let (key, value) =
                entry.map_err(|e| WintermuteError::Other(format!("LMDB iter error: {e}")))?;
            let key_vec = key.to_vec();
            let job: IndexJob = ciborium::from_reader(value).map_err(|e| {
                WintermuteError::Serialization(format!("failed to deserialize: {e}"))
            })?;
            results.push((key_vec, job));
        }

        // If we got enough priority items, batch remove and return early
        if results.len() >= limit {
            drop(rtxn);
            self.batch_remove_firehose_backfill(&results)?;
            return Ok(results);
        }

        // Handle legacy items with "1:" prefix (from before partitioning was added)
        let legacy_start: &[u8] = b"1:";
        let legacy_end: &[u8] = b"1;";
        let legacy_bounds = (Bound::Included(legacy_start), Bound::Excluded(legacy_end));
        let legacy_range = self
            .firehose_backfill_db
            .range(&rtxn, &legacy_bounds)
            .map_err(|e| WintermuteError::Other(format!("LMDB range failed: {e}")))?;

        for entry in legacy_range {
            if results.len() >= limit {
                break;
            }
            let (key, value) =
                entry.map_err(|e| WintermuteError::Other(format!("LMDB iter error: {e}")))?;
            let key_vec = key.to_vec();
            let job: IndexJob = ciborium::from_reader(value).map_err(|e| {
                WintermuteError::Serialization(format!("failed to deserialize: {e}"))
            })?;
            results.push((key_vec, job));
        }

        // If we got enough items from legacy queue, batch remove and return early
        if results.len() >= limit {
            drop(rtxn);
            self.batch_remove_firehose_backfill(&results)?;
            return Ok(results);
        }

        // Calculate this worker's partition range (prefixes 0x10 to 0xff = 240 values)
        let partition_size = 240 / num_workers;
        let start_prefix = 0x10 + (worker_id * partition_size);
        let end_prefix = if worker_id == num_workers - 1 {
            0x100 // Last worker gets remainder
        } else {
            0x10 + ((worker_id + 1) * partition_size)
        };

        // Build range keys
        let start_key = format!("{start_prefix:02x}:");
        let end_key_string;
        let end_key: &[u8] = if worker_id == num_workers - 1 {
            // Last worker reads to end of keyspace
            &[0xff, 0xff]
        } else {
            end_key_string = format!("{end_prefix:02x}:");
            end_key_string.as_bytes()
        };

        // Iterate over this worker's partition using LMDB range
        let partition_bounds = (
            Bound::Included(start_key.as_bytes()),
            Bound::Excluded(end_key),
        );
        let partition_range = self
            .firehose_backfill_db
            .range(&rtxn, &partition_bounds)
            .map_err(|e| WintermuteError::Other(format!("LMDB range failed: {e}")))?;

        for entry in partition_range {
            if results.len() >= limit {
                break;
            }
            let (key, value) =
                entry.map_err(|e| WintermuteError::Other(format!("LMDB iter error: {e}")))?;
            let key_vec = key.to_vec();
            let job: IndexJob = ciborium::from_reader(value).map_err(|e| {
                WintermuteError::Serialization(format!("failed to deserialize: {e}"))
            })?;
            results.push((key_vec, job));
        }

        drop(rtxn);

        // Batch remove all dequeued items
        self.batch_remove_firehose_backfill(&results)?;

        Ok(results)
    }

    /// Helper to batch remove items from `firehose_backfill` queue using LMDB
    fn batch_remove_firehose_backfill(
        &self,
        items: &[(Vec<u8>, IndexJob)],
    ) -> Result<(), WintermuteError> {
        if items.is_empty() {
            return Ok(());
        }

        let mut wtxn = self
            .lmdb_env
            .write_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB write txn failed: {e}")))?;

        for (key, _) in items {
            self.firehose_backfill_db
                .delete(&mut wtxn, key)
                .map_err(|e| WintermuteError::Other(format!("LMDB delete failed: {e}")))?;
        }

        wtxn.commit()
            .map_err(|e| WintermuteError::Other(format!("LMDB commit failed: {e}")))?;

        #[allow(clippy::cast_possible_wrap)]
        crate::metrics::INGESTER_FIREHOSE_BACKFILL_LENGTH.sub(items.len() as i64);
        Ok(())
    }

    #[allow(clippy::missing_const_for_fn)]
    pub fn remove_firehose_backfill(&self, _key: &[u8]) -> Result<(), WintermuteError> {
        // Item already removed in dequeue - this is now a no-op for compatibility
        Ok(())
    }

    // Label live queue (future implementation)
    pub fn enqueue_label_live(
        &self,
        event: &crate::types::LabelEvent,
    ) -> Result<(), WintermuteError> {
        let key = format!("{}", chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0));
        let mut value = Vec::new();
        ciborium::into_writer(event, &mut value).map_err(|e| {
            WintermuteError::Serialization(format!("failed to serialize event: {e}"))
        })?;
        self.label_live.insert(key.as_bytes(), value.as_slice())?;
        crate::metrics::INGESTER_LABEL_LIVE_LENGTH.inc();
        Ok(())
    }

    pub fn dequeue_label_live(
        &self,
    ) -> Result<Option<(Vec<u8>, crate::types::LabelEvent)>, WintermuteError> {
        let mut iter = self.label_live.iter();
        let Some(entry) = iter.next() else {
            return Ok(None);
        };
        let (key, value) = entry?;
        let key_vec = key.to_vec();
        let event = ciborium::from_reader(value.as_ref())
            .map_err(|e| WintermuteError::Serialization(format!("failed to deserialize: {e}")))?;
        // Remove immediately to prevent re-dequeue race condition
        self.label_live.remove(&key_vec)?;
        crate::metrics::INGESTER_LABEL_LIVE_LENGTH.dec();
        Ok(Some((key_vec, event)))
    }

    #[allow(clippy::missing_const_for_fn)]
    pub fn remove_label_live(&self, _key: &[u8]) -> Result<(), WintermuteError> {
        // Item already removed in dequeue - this is now a no-op for compatibility
        Ok(())
    }

    pub fn get_cursor(&self, name: &str) -> Result<Option<i64>, WintermuteError> {
        let Some(value) = self.cursors.get(name.as_bytes())? else {
            return Ok(None);
        };
        let bytes: [u8; 8] = value
            .as_ref()
            .try_into()
            .map_err(|_| WintermuteError::Other("invalid cursor format".into()))?;
        Ok(Some(i64::from_be_bytes(bytes)))
    }

    pub fn set_cursor(&self, name: &str, value: i64) -> Result<(), WintermuteError> {
        self.cursors.insert(name.as_bytes(), value.to_be_bytes())?;
        Ok(())
    }

    pub fn delete_cursor(&self, name: &str) -> Result<(), WintermuteError> {
        self.cursors.remove(name.as_bytes())?;
        Ok(())
    }

    pub fn repo_backfill_len(&self) -> Result<usize, WintermuteError> {
        Ok(self.repo_backfill.len()?)
    }

    /// Keys are gap-free and removed in order, so the unread count is the
    /// distance from the read cursor to the next sequence number; the legacy
    /// partition is only scanned until it has drained.
    pub fn firehose_live_len(&self) -> Result<usize, WintermuteError> {
        let legacy = if self.legacy_live_drained.load(Ordering::Relaxed) {
            0
        } else {
            self.firehose_live.len()?
        };
        Ok(legacy + self.live_seq_len())
    }

    fn live_seq_len(&self) -> usize {
        let unread_from = self
            .firehose_live_seq_cursor
            .lock()
            .map_or(None, |c| c.clone())
            .and_then(|k| <[u8; 8]>::try_from(k.as_slice()).ok())
            .map_or(0, |b| u64::from_be_bytes(b).saturating_add(1));
        let next = *self
            .live_seq_next
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        usize::try_from(next.saturating_sub(unread_from)).unwrap_or(usize::MAX)
    }

    /// Flush the live partitions to segments and move the sequence number
    /// past the watermark safety gap so the next compaction sees every
    /// write made so far as collectable.
    #[cfg(test)]
    pub fn flush_live_queue(&self) -> Result<(), WintermuteError> {
        self.firehose_live.rotate_memtable_and_wait()?;
        self.firehose_live_seq.rotate_memtable_and_wait()?;
        for i in 0..SNAPSHOT_GC_INTERVAL {
            self.cursors
                .insert(b"live_queue_test_scratch", (i as u64).to_be_bytes())?;
        }
        self.advance_snapshot_watermark();
        Ok(())
    }

    /// lsm-tree only discards a key's shadowed versions below the keyspace
    /// snapshot watermark, and fjall moves that watermark only on every
    /// `SNAPSHOT_GC_INTERVAL`th closed snapshot. Plain reads never open one,
    /// so without this a major compaction would drop the dequeue tombstones
    /// in the last level and resurrect every value beneath them.
    fn advance_snapshot_watermark(&self) {
        for _ in 0..2 * SNAPSHOT_GC_INTERVAL {
            drop(self.cursors.snapshot());
        }
    }

    pub fn live_queue_disk_bytes(&self) -> u64 {
        self.firehose_live.disk_space() + self.firehose_live_seq.disk_space()
    }

    /// True when nothing is left to dequeue and the on-disk live partitions
    /// hold at least `min_bytes`, which at that point is almost entirely
    /// removal tombstones.
    pub fn live_queue_needs_compaction(&self, min_bytes: u64) -> bool {
        self.firehose_live_len().unwrap_or(usize::MAX) == 0
            && self.live_queue_disk_bytes() >= min_bytes
    }

    /// Leveled compaction only discards tombstones in the last level, so a
    /// drained queue otherwise keeps every removal on disk until the lower
    /// levels overflow, and every full scan has to walk past all of them.
    pub fn compact_live_queue(&self) -> Result<(), WintermuteError> {
        self.advance_snapshot_watermark();
        for partition in [&self.firehose_live, &self.firehose_live_seq] {
            if partition.segment_count() == 0 {
                continue;
            }
            let before_bytes = partition.disk_space();
            let start = std::time::Instant::now();
            partition.major_compact()?;
            tracing::info!(
                partition = %partition.name,
                before_bytes,
                after_bytes = partition.disk_space(),
                elapsed_ms = start.elapsed().as_millis(),
                "live queue partition compacted"
            );
        }
        crate::metrics::STORAGE_LIVE_QUEUE_COMPACTIONS_TOTAL.inc();
        Ok(())
    }

    pub fn firehose_backfill_len(&self) -> Result<usize, WintermuteError> {
        let rtxn = self
            .lmdb_env
            .read_txn()
            .map_err(|e| WintermuteError::Other(format!("LMDB read txn failed: {e}")))?;
        let len = self
            .firehose_backfill_db
            .len(&rtxn)
            .map_err(|e| WintermuteError::Other(format!("LMDB len failed: {e}")))?;
        #[allow(clippy::cast_possible_truncation)]
        Ok(len as usize)
    }

    pub fn label_live_len(&self) -> Result<usize, WintermuteError> {
        Ok(self.label_live.len()?)
    }

    /// Peek at the first N items in `repo_backfill` without removing them
    pub fn peek_backfill(
        &self,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, BackfillJob)>, WintermuteError> {
        let mut results = Vec::with_capacity(limit);
        let mut iter = self.repo_backfill.iter();
        for _ in 0..limit {
            let Some(entry) = iter.next() else {
                break;
            };
            let (key, value) = entry?;
            let key_vec = key.to_vec();
            let job: BackfillJob = ciborium::from_reader(value.as_ref())
                .map_err(|e| WintermuteError::Serialization(format!("deserialize failed: {e}")))?;
            results.push((key_vec, job));
        }
        Ok(results)
    }

    /// Remove all entries for a specific DID from `repo_backfill`
    /// Returns the number of entries removed
    pub fn remove_backfill_by_did(&self, did: &str) -> Result<usize, WintermuteError> {
        let mut removed = 0;
        let mut keys_to_remove = Vec::new();

        for entry in self.repo_backfill.iter() {
            let (key, value) = entry?;
            let job: BackfillJob = ciborium::from_reader(value.as_ref())
                .map_err(|e| WintermuteError::Serialization(format!("deserialize failed: {e}")))?;
            if job.did == did {
                keys_to_remove.push(key.to_vec());
            }
        }

        for key in keys_to_remove {
            self.repo_backfill.remove(&key)?;
            crate::metrics::INGESTER_REPO_BACKFILL_LENGTH.dec();
            removed += 1;
        }

        Ok(removed)
    }

    /// Clear all items from `repo_backfill`
    pub fn clear_repo_backfill(&self) -> Result<(), WintermuteError> {
        let mut keys_to_remove = Vec::new();

        for entry in self.repo_backfill.iter() {
            let (key, _) = entry?;
            keys_to_remove.push(key.to_vec());
        }

        for key in keys_to_remove {
            self.repo_backfill.remove(&key)?;
            crate::metrics::INGESTER_REPO_BACKFILL_LENGTH.dec();
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        BackfillJob, CommitData, FirehoseEvent, IndexJob, Label, LabelEvent, WriteAction,
    };
    use tempfile::TempDir;

    fn setup_test_storage() -> (Storage, TempDir) {
        let temp_dir = TempDir::with_prefix("wintermute_test_").unwrap();
        let db_path = temp_dir.path().join("test_db");
        let storage = Storage::new(Some(db_path)).unwrap();
        (storage, temp_dir)
    }

    #[test]
    fn persist_flushes_without_error() {
        let (storage, _dir) = setup_test_storage();
        storage.persist().unwrap();
    }

    #[test]
    fn test_firehose_event_roundtrip() {
        let (storage, _dir) = setup_test_storage();

        let event = FirehoseEvent {
            seq: 12345,
            did: "did:plc:test123".to_owned(),
            time: "2025-01-01T00:00:00Z".to_owned(),
            kind: "commit".to_owned(),
            commit: Some(CommitData {
                rev: "rev123".to_owned(),
                ops: vec![],
                blocks: vec![],
                cid: None,
            }),
            identity: None,
            account: None,
        };

        storage.write_firehose_event(12345, &event).unwrap();
        let retrieved = storage.read_firehose_event(12345).unwrap();

        assert!(retrieved.is_some());
        let retrieved = retrieved.unwrap();
        assert_eq!(retrieved.seq, event.seq);
        assert_eq!(retrieved.did, event.did);
    }

    #[test]
    fn test_backfill_queue() {
        let (storage, _dir) = setup_test_storage();

        let job = BackfillJob {
            did: "did:plc:test456".to_owned(),
            retry_count: 0,
            priority: false,
        };

        storage.enqueue_backfill(&job).unwrap();
        let (key, retrieved) = storage.dequeue_backfill().unwrap().unwrap();

        assert_eq!(retrieved.did, job.did);
        assert_eq!(retrieved.retry_count, job.retry_count);

        storage.remove_backfill(&key).unwrap();
        assert!(storage.dequeue_backfill().unwrap().is_none());
    }

    #[test]
    fn test_backfill_priority_queue() {
        let (storage, _dir) = setup_test_storage();

        // First, enqueue normal priority items
        let normal1 = BackfillJob {
            did: "did:plc:normal1".to_owned(),
            retry_count: 0,
            priority: false,
        };
        let normal2 = BackfillJob {
            did: "did:plc:normal2".to_owned(),
            retry_count: 0,
            priority: false,
        };
        storage.enqueue_backfill(&normal1).unwrap();
        storage.enqueue_backfill(&normal2).unwrap();

        // Then, enqueue priority items (should come out FIRST despite being added later)
        let priority1 = BackfillJob {
            did: "did:plc:priority1".to_owned(),
            retry_count: 0,
            priority: true,
        };
        let priority2 = BackfillJob {
            did: "did:plc:priority2".to_owned(),
            retry_count: 0,
            priority: true,
        };
        storage.enqueue_backfill_priority(&priority1).unwrap();
        storage.enqueue_backfill_priority(&priority2).unwrap();

        // Dequeue should return priority items first (0: prefix sorts before 1:)
        let (_, first) = storage.dequeue_backfill().unwrap().unwrap();
        assert_eq!(
            first.did, "did:plc:priority1",
            "priority1 should come first"
        );

        let (_, second) = storage.dequeue_backfill().unwrap().unwrap();
        assert_eq!(
            second.did, "did:plc:priority2",
            "priority2 should come second"
        );

        // Then normal items
        let (_, third) = storage.dequeue_backfill().unwrap().unwrap();
        assert_eq!(third.did, "did:plc:normal1", "normal1 should come third");

        let (_, fourth) = storage.dequeue_backfill().unwrap().unwrap();
        assert_eq!(fourth.did, "did:plc:normal2", "normal2 should come fourth");

        // Queue should be empty
        assert!(storage.dequeue_backfill().unwrap().is_none());
    }

    #[test]
    fn test_firehose_live_queue() {
        let (storage, _dir) = setup_test_storage();

        let job = IndexJob {
            uri: "at://did:plc:test/app.bsky.feed.post/123".to_owned(),
            cid: "bafytest123".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({"test": "data"})),
            indexed_at: "2025-01-01T00:00:00Z".to_owned(),
            rev: "rev123".to_owned(),
            provenance: None,
        };

        storage.enqueue_firehose_live(&job).unwrap();
        let (key, retrieved) = storage.dequeue_firehose_live().unwrap().unwrap();

        assert_eq!(retrieved.uri, job.uri);
        assert_eq!(retrieved.cid, job.cid);

        storage.remove_firehose_live(&key).unwrap();
        assert!(storage.dequeue_firehose_live().unwrap().is_none());
    }

    #[test]
    fn test_firehose_backfill_queue() {
        let (storage, _dir) = setup_test_storage();

        let job = IndexJob {
            uri: "at://did:plc:test/app.bsky.feed.post/456".to_owned(),
            cid: "bafytest456".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({"test": "backfill"})),
            indexed_at: "2025-01-01T00:00:00Z".to_owned(),
            rev: "rev456".to_owned(),
            provenance: None,
        };

        storage.enqueue_firehose_backfill(&job).unwrap();
        let (key, retrieved) = storage.dequeue_firehose_backfill().unwrap().unwrap();

        assert_eq!(retrieved.uri, job.uri);
        assert_eq!(retrieved.cid, job.cid);

        storage.remove_firehose_backfill(&key).unwrap();
        assert!(storage.dequeue_firehose_backfill().unwrap().is_none());
    }

    #[test]
    fn test_firehose_backfill_priority_queue() {
        let (storage, _dir) = setup_test_storage();

        // First, enqueue normal priority items
        let normal1 = IndexJob {
            uri: "at://did:plc:normal/app.bsky.feed.post/1".to_owned(),
            cid: "bafynormal1".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({"test": "normal1"})),
            indexed_at: "2025-01-01T00:00:00Z".to_owned(),
            rev: "rev1".to_owned(),
            provenance: None,
        };
        let normal2 = IndexJob {
            uri: "at://did:plc:normal/app.bsky.feed.post/2".to_owned(),
            cid: "bafynormal2".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({"test": "normal2"})),
            indexed_at: "2025-01-01T00:00:00Z".to_owned(),
            rev: "rev2".to_owned(),
            provenance: None,
        };
        storage.enqueue_firehose_backfill(&normal1).unwrap();
        storage.enqueue_firehose_backfill(&normal2).unwrap();

        // Then, enqueue priority items (should come out FIRST despite being added later)
        let priority1 = IndexJob {
            uri: "at://did:plc:priority/app.bsky.feed.post/1".to_owned(),
            cid: "bafypriority1".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({"test": "priority1"})),
            indexed_at: "2025-01-01T00:00:00Z".to_owned(),
            rev: "rev3".to_owned(),
            provenance: None,
        };
        let priority2 = IndexJob {
            uri: "at://did:plc:priority/app.bsky.feed.post/2".to_owned(),
            cid: "bafypriority2".to_owned(),
            action: WriteAction::Create,
            record: Some(serde_json::json!({"test": "priority2"})),
            indexed_at: "2025-01-01T00:00:00Z".to_owned(),
            rev: "rev4".to_owned(),
            provenance: None,
        };
        storage
            .enqueue_firehose_backfill_priority(&priority1)
            .unwrap();
        storage
            .enqueue_firehose_backfill_priority(&priority2)
            .unwrap();

        // Dequeue should return priority items first (0: prefix sorts before 1:)
        let (_, first) = storage.dequeue_firehose_backfill().unwrap().unwrap();
        assert!(
            first.uri.contains("priority"),
            "priority item should come first, got: {}",
            first.uri
        );

        let (_, second) = storage.dequeue_firehose_backfill().unwrap().unwrap();
        assert!(
            second.uri.contains("priority"),
            "priority item should come second, got: {}",
            second.uri
        );

        // Then normal items
        let (_, third) = storage.dequeue_firehose_backfill().unwrap().unwrap();
        assert!(
            third.uri.contains("normal"),
            "normal item should come third, got: {}",
            third.uri
        );

        let (_, fourth) = storage.dequeue_firehose_backfill().unwrap().unwrap();
        assert!(
            fourth.uri.contains("normal"),
            "normal item should come fourth, got: {}",
            fourth.uri
        );

        // Queue should be empty
        assert!(storage.dequeue_firehose_backfill().unwrap().is_none());
    }

    #[test]
    fn test_firehose_backfill_batch_dequeue() {
        let (storage, _dir) = setup_test_storage();

        // Enqueue 10 jobs
        for i in 0..10 {
            let job = IndexJob {
                uri: format!("at://did:plc:test/app.bsky.feed.post/{i}"),
                cid: format!("bafytest{i}"),
                action: WriteAction::Create,
                record: Some(serde_json::json!({"index": i})),
                indexed_at: "2025-01-01T00:00:00Z".to_owned(),
                rev: format!("rev{i}"),
                provenance: None,
            };
            storage.enqueue_firehose_backfill(&job).unwrap();
        }

        // Batch dequeue 5
        let batch1 = storage.dequeue_firehose_backfill_batch(5).unwrap();
        assert_eq!(batch1.len(), 5, "should dequeue exactly 5 items");

        // Batch dequeue remaining 5
        let batch2 = storage.dequeue_firehose_backfill_batch(5).unwrap();
        assert_eq!(batch2.len(), 5, "should dequeue remaining 5 items");

        // Queue should be empty
        let batch3 = storage.dequeue_firehose_backfill_batch(5).unwrap();
        assert_eq!(batch3.len(), 0, "should return empty when queue is empty");

        // Regular dequeue should also return None
        assert!(storage.dequeue_firehose_backfill().unwrap().is_none());
    }

    #[test]
    fn test_firehose_backfill_partitioned_dequeue() {
        let (storage, _dir) = setup_test_storage();

        // Enqueue 20 jobs with random prefixes
        for i in 0..20 {
            let job = IndexJob {
                uri: format!("at://did:plc:test/app.bsky.feed.post/part{i}"),
                cid: format!("bafypart{i}"),
                action: WriteAction::Create,
                record: Some(serde_json::json!({"index": i})),
                indexed_at: "2025-01-01T00:00:00Z".to_owned(),
                rev: format!("rev{i}"),
                provenance: None,
            };
            storage.enqueue_firehose_backfill(&job).unwrap();
        }

        // Use 2 workers to partition the key space
        let num_workers = 2;

        // Worker 0 dequeues from its partition
        let worker0_batch1 = storage
            .dequeue_firehose_backfill_partitioned(0, num_workers, 10)
            .unwrap();

        // Worker 1 dequeues from its partition
        let worker1_batch1 = storage
            .dequeue_firehose_backfill_partitioned(1, num_workers, 10)
            .unwrap();

        // Both workers should get items (unless distribution is very unlucky)
        // With 20 items across 240 buckets, expect at least some items per partition
        let total_first_round = worker0_batch1.len() + worker1_batch1.len();

        // Continue dequeuing until empty
        let worker0_batch2 = storage
            .dequeue_firehose_backfill_partitioned(0, num_workers, 10)
            .unwrap();
        let worker1_batch2 = storage
            .dequeue_firehose_backfill_partitioned(1, num_workers, 10)
            .unwrap();

        let total_second_round = worker0_batch2.len() + worker1_batch2.len();

        // All 20 items should have been dequeued
        assert_eq!(
            total_first_round + total_second_round,
            20,
            "all 20 items should be dequeued across partitions"
        );

        // Queue should now be empty
        assert!(storage.dequeue_firehose_backfill().unwrap().is_none());
    }

    #[test]
    fn test_firehose_backfill_partitioned_priority() {
        let (storage, _dir) = setup_test_storage();

        // Enqueue normal items
        for i in 0..5 {
            let job = IndexJob {
                uri: format!("at://did:plc:normal/app.bsky.feed.post/{i}"),
                cid: format!("bafynorm{i}"),
                action: WriteAction::Create,
                record: Some(serde_json::json!({"type": "normal"})),
                indexed_at: "2025-01-01T00:00:00Z".to_owned(),
                rev: format!("rev{i}"),
                provenance: None,
            };
            storage.enqueue_firehose_backfill(&job).unwrap();
        }

        // Enqueue priority items
        for i in 0..3 {
            let job = IndexJob {
                uri: format!("at://did:plc:priority/app.bsky.feed.post/{i}"),
                cid: format!("bafypri{i}"),
                action: WriteAction::Create,
                record: Some(serde_json::json!({"type": "priority"})),
                indexed_at: "2025-01-01T00:00:00Z".to_owned(),
                rev: format!("rev_pri{i}"),
                provenance: None,
            };
            storage.enqueue_firehose_backfill_priority(&job).unwrap();
        }

        // Worker 0 should get priority items first
        let batch = storage
            .dequeue_firehose_backfill_partitioned(0, 2, 10)
            .unwrap();

        // Priority items should come first (they all have "priority" in the URI)
        let priority_count = batch
            .iter()
            .take(3)
            .filter(|(_, job)| job.uri.contains("priority"))
            .count();
        assert_eq!(
            priority_count, 3,
            "all 3 priority items should be at the start"
        );
    }

    #[test]
    fn test_label_live_queue() {
        let (storage, _dir) = setup_test_storage();

        let event = LabelEvent {
            seq: 789,
            labels: vec![Label {
                src: "did:plc:labeler".to_owned(),
                uri: "at://did:plc:test/app.bsky.feed.post/123".to_owned(),
                cid: None,
                val: "spam".to_owned(),
                neg: false,
                cts: "2025-01-01T00:00:00Z".to_owned(),
                exp: None,
            }],
        };

        storage.enqueue_label_live(&event).unwrap();
        let (key, retrieved) = storage.dequeue_label_live().unwrap().unwrap();

        assert_eq!(retrieved.seq, event.seq);
        assert_eq!(retrieved.labels.len(), 1);

        storage.remove_label_live(&key).unwrap();
        assert!(storage.dequeue_label_live().unwrap().is_none());
    }

    #[test]
    fn test_cursor() {
        let (storage, _dir) = setup_test_storage();

        assert!(storage.get_cursor("test").unwrap().is_none());

        storage.set_cursor("test", 42).unwrap();
        assert_eq!(storage.get_cursor("test").unwrap(), Some(42));

        storage.set_cursor("test", 100).unwrap();
        assert_eq!(storage.get_cursor("test").unwrap(), Some(100));
    }

    #[test]
    fn test_delete_cursor() {
        let (storage, _dir) = setup_test_storage();

        storage.set_cursor("test_delete", 42).unwrap();
        assert_eq!(storage.get_cursor("test_delete").unwrap(), Some(42));

        storage.delete_cursor("test_delete").unwrap();
        assert!(storage.get_cursor("test_delete").unwrap().is_none());
    }

    #[test]
    fn test_is_storage_corrupted() {
        // Test that is_storage_corrupted returns true for Storage errors with corruption indicators
        let poisoned_err: WintermuteError = fjall::Error::Poisoned.into();
        assert!(
            poisoned_err.is_storage_corrupted(),
            "Poisoned should be detected"
        );

        // Test JournalRecovery error (simulated via io error that wraps into JournalRecovery)
        let io_err = std::io::Error::other("journal issue");
        let storage_err: WintermuteError = fjall::Error::Io(io_err).into();
        // IO errors are not corruption
        assert!(
            !storage_err.is_storage_corrupted(),
            "IO errors should not be detected as corruption"
        );

        // Test non-corruption errors
        let other_err = WintermuteError::Other("some error".to_owned());
        assert!(
            !other_err.is_storage_corrupted(),
            "Other errors should not be detected as corruption"
        );

        let serial_err = WintermuteError::Serialization("bad data".to_owned());
        assert!(
            !serial_err.is_storage_corrupted(),
            "Serialization errors should not be detected as corruption"
        );
    }

    #[test]
    fn test_storage_recovery_from_corruption() {
        // Test that Storage::new successfully creates fresh storage after first open fails
        // We can't easily simulate fjall corruption, but we can test the happy path
        let temp_dir = TempDir::with_prefix("storage_recovery_test_").unwrap();
        let db_path = temp_dir.path().join("test_db");

        // First creation should succeed
        let storage = Storage::new(Some(db_path.clone())).unwrap();
        storage.set_cursor("test", 42).unwrap();
        drop(storage);

        // Second creation should also succeed (reopen)
        let storage2 = Storage::new(Some(db_path)).unwrap();
        assert_eq!(
            storage2.get_cursor("test").unwrap(),
            Some(42),
            "should preserve data on reopen"
        );
    }

    #[test]
    fn test_remove_backfill_by_did() {
        let (storage, _dir) = setup_test_storage();

        // Enqueue multiple DIDs
        let job1 = BackfillJob {
            did: "did:plc:target".to_owned(),
            retry_count: 0,
            priority: false,
        };
        let job2 = BackfillJob {
            did: "did:plc:other".to_owned(),
            retry_count: 0,
            priority: false,
        };
        let job3 = BackfillJob {
            did: "did:plc:target".to_owned(),
            retry_count: 1,
            priority: true,
        };

        storage.enqueue_backfill(&job1).unwrap();
        storage.enqueue_backfill(&job2).unwrap();
        storage.enqueue_backfill_priority(&job3).unwrap();

        assert_eq!(storage.repo_backfill_len().unwrap(), 3);

        // Remove all entries for target DID
        let removed = storage.remove_backfill_by_did("did:plc:target").unwrap();
        assert_eq!(removed, 2, "should remove both entries for target");

        // Only other DID should remain
        assert_eq!(storage.repo_backfill_len().unwrap(), 1);
        let (_, remaining) = storage.dequeue_backfill().unwrap().unwrap();
        assert_eq!(remaining.did, "did:plc:other");
    }

    #[test]
    fn test_remove_backfill_by_did_not_found() {
        let (storage, _dir) = setup_test_storage();

        let job = BackfillJob {
            did: "did:plc:existing".to_owned(),
            retry_count: 0,
            priority: false,
        };
        storage.enqueue_backfill(&job).unwrap();

        let removed = storage
            .remove_backfill_by_did("did:plc:nonexistent")
            .unwrap();
        assert_eq!(removed, 0, "should return 0 when DID not found");
        assert_eq!(storage.repo_backfill_len().unwrap(), 1);
    }

    #[test]
    fn test_clear_repo_backfill() {
        let (storage, _dir) = setup_test_storage();

        // Enqueue several items
        for i in 0..10 {
            let job = BackfillJob {
                did: format!("did:plc:test{i}"),
                retry_count: 0,
                priority: i % 2 == 0,
            };
            if i % 2 == 0 {
                storage.enqueue_backfill_priority(&job).unwrap();
            } else {
                storage.enqueue_backfill(&job).unwrap();
            }
        }

        assert_eq!(storage.repo_backfill_len().unwrap(), 10);

        storage.clear_repo_backfill().unwrap();

        assert_eq!(storage.repo_backfill_len().unwrap(), 0);
        assert!(storage.dequeue_backfill().unwrap().is_none());
    }

    #[test]
    fn test_clear_empty_repo_backfill() {
        let (storage, _dir) = setup_test_storage();

        assert_eq!(storage.repo_backfill_len().unwrap(), 0);
        storage.clear_repo_backfill().unwrap();
        assert_eq!(storage.repo_backfill_len().unwrap(), 0);
    }

    fn live_job(uri: &str) -> IndexJob {
        IndexJob {
            uri: uri.to_owned(),
            cid: "cid".to_owned(),
            action: WriteAction::Create,
            record: None,
            indexed_at: "2026-08-01T00:00:00.000Z".to_owned(),
            rev: "3a".to_owned(),
            provenance: None,
        }
    }

    #[test]
    fn concurrent_live_enqueues_are_all_dequeued() {
        const WRITERS: usize = 64;
        const PER_WRITER: usize = 4_000;

        let (storage, _dir) = setup_test_storage();
        let storage = Arc::new(storage);
        let writers_done = Arc::new(AtomicBool::new(false));

        let reader = {
            let storage = Arc::clone(&storage);
            let writers_done = Arc::clone(&writers_done);
            std::thread::spawn(move || {
                let mut dequeued = 0usize;
                loop {
                    let finished = writers_done.load(Ordering::Acquire);
                    let batch = storage.dequeue_firehose_live_batch(64).unwrap();
                    dequeued += batch.len();
                    if batch.is_empty() && finished {
                        return dequeued;
                    }
                }
            })
        };

        let writers: Vec<_> = (0..WRITERS)
            .map(|w| {
                let storage = Arc::clone(&storage);
                std::thread::spawn(move || {
                    for i in 0..PER_WRITER {
                        let uri = format!("at://did:plc:w{w}/app.bsky.feed.post/r{i}");
                        storage.enqueue_firehose_live(&live_job(&uri)).unwrap();
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        writers_done.store(true, Ordering::Release);

        assert_eq!(reader.join().unwrap(), WRITERS * PER_WRITER);
    }

    #[test]
    fn jobs_behind_the_read_cursor_are_recovered_after_reopen() {
        let dir = TempDir::with_prefix("wintermute_test_").unwrap();
        let db_path = dir.path().join("test_db");
        let storage = Storage::new(Some(db_path.clone())).unwrap();
        assert_eq!(storage.recover_live_jobs_behind_open_cursor().unwrap(), 0);
        for i in 0..7 {
            let uri = format!("at://did:plc:a/app.bsky.feed.post/r{i}");
            storage.enqueue_firehose_live(&live_job(&uri)).unwrap();
        }
        assert_eq!(storage.dequeue_firehose_live_batch(10).unwrap().len(), 7);

        let job = |uri: &str, action: WriteAction| IndexJob {
            action,
            ..live_job(uri)
        };
        storage
            .firehose_live_seq
            .insert(0u64.to_be_bytes(), b"not cbor".as_slice())
            .unwrap();
        storage.insert_live_job_at(1, &live_job("at://did:plc:a/app.bsky.feed.post/late"));
        storage.insert_live_job_at(
            2,
            &job(
                "at://did:plc:a/app.bsky.actor.profile/self",
                WriteAction::Update,
            ),
        );
        storage.insert_live_job_at(3, &live_job("at://did:plc:b/app.bsky.feed.like/late"));
        storage.insert_live_job_at(
            4,
            &job(
                "at://did:plc:a/app.bsky.feed.post/gone",
                WriteAction::Delete,
            ),
        );
        storage.insert_live_job_at(5, &job("at://did:plc:c", WriteAction::Commit));
        storage.insert_live_job_at(6, &live_job("not a uri"));
        assert!(storage.dequeue_firehose_live_batch(10).unwrap().is_empty());
        storage.persist().unwrap();
        drop(storage);

        let storage = Storage::new(Some(db_path)).unwrap();
        assert!(storage.dequeue_firehose_live_batch(10).unwrap().is_empty());
        assert_eq!(storage.recover_live_jobs_behind_open_cursor().unwrap(), 7);

        assert_eq!(storage.firehose_live_len().unwrap(), 4);
        let requeued: Vec<String> = storage
            .dequeue_firehose_live_batch(10)
            .unwrap()
            .into_iter()
            .map(|(_, job)| job.uri)
            .collect();
        assert_eq!(
            requeued,
            [
                "at://did:plc:a/app.bsky.feed.post/gone",
                "at://did:plc:c",
                "not a uri",
            ]
        );
        assert_eq!(storage.firehose_live_len().unwrap(), 0);

        let mut refetched = Vec::new();
        while let Some((_, job)) = storage.dequeue_backfill().unwrap() {
            assert!(job.priority);
            refetched.push(job.did);
        }
        refetched.sort();
        assert_eq!(refetched, ["did:plc:a", "did:plc:b"]);
        assert_eq!(storage.recover_live_jobs_behind_open_cursor().unwrap(), 0);
    }

    #[test]
    fn live_len_tracks_unread_keys_across_reopen() {
        let dir = TempDir::with_prefix("wintermute_test_").unwrap();
        let db_path = dir.path().join("test_db");
        let storage = Storage::new(Some(db_path.clone())).unwrap();
        for i in 0..5 {
            let uri = format!("at://did:plc:a/app.bsky.feed.post/r{i}");
            storage.enqueue_firehose_live(&live_job(&uri)).unwrap();
        }
        assert_eq!(storage.firehose_live_len().unwrap(), 5);
        assert_eq!(storage.dequeue_firehose_live_batch(2).unwrap().len(), 2);
        assert_eq!(storage.firehose_live_len().unwrap(), 3);
        storage.persist().unwrap();
        drop(storage);

        let storage = Storage::new(Some(db_path)).unwrap();
        assert_eq!(storage.firehose_live_len().unwrap(), 3);
        assert_eq!(storage.dequeue_firehose_live_batch(10).unwrap().len(), 3);
        assert_eq!(storage.firehose_live_len().unwrap(), 0);
        assert!(storage.dequeue_firehose_live_batch(10).unwrap().is_empty());
        assert_eq!(storage.firehose_live_len().unwrap(), 0);
    }

    #[test]
    fn compaction_drops_tombstones_only_once_drained() {
        let (storage, _dir) = setup_test_storage();
        for i in 0..50 {
            let uri = format!("at://did:plc:a/app.bsky.feed.post/r{i}");
            storage.enqueue_firehose_live(&live_job(&uri)).unwrap();
        }
        storage.flush_live_queue().unwrap();
        assert!(storage.live_queue_disk_bytes() > 0);
        assert!(!storage.live_queue_needs_compaction(1));

        assert_eq!(storage.dequeue_firehose_live_batch(100).unwrap().len(), 50);
        storage.flush_live_queue().unwrap();
        assert!(storage.live_queue_needs_compaction(1));
        assert!(!storage.live_queue_needs_compaction(u64::MAX));
        assert_eq!(storage.firehose_live.segment_count(), 0);

        storage.compact_live_queue().unwrap();
        assert_eq!(storage.firehose_live_seq.segment_count(), 0);
        assert_eq!(storage.live_queue_disk_bytes(), 0);
        assert!(!storage.live_queue_needs_compaction(1));

        storage
            .enqueue_firehose_live(&live_job("at://did:plc:a/app.bsky.feed.post/after"))
            .unwrap();
        let next = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].1.uri, "at://did:plc:a/app.bsky.feed.post/after");
    }

    #[test]
    fn live_seq_read_cursor_persists_across_reopen() {
        let dir = TempDir::with_prefix("wintermute_test_").unwrap();
        let db_path = dir.path().join("test_db");
        let storage = Storage::new(Some(db_path.clone())).unwrap();
        for i in 0..6 {
            storage
                .enqueue_firehose_live(&live_job(&format!(
                    "at://did:plc:a/app.bsky.feed.post/p{i}"
                )))
                .unwrap();
        }
        assert_eq!(storage.dequeue_firehose_live_batch(4).unwrap().len(), 4);
        drop(storage);

        let storage = Storage::new(Some(db_path)).unwrap();
        let resumed = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(
            resumed.len(),
            2,
            "reopen must resume after the persisted cursor"
        );
        assert_eq!(resumed[0].1.uri, "at://did:plc:a/app.bsky.feed.post/p4");
        assert_eq!(resumed[1].1.uri, "at://did:plc:a/app.bsky.feed.post/p5");
        drop(dir);
    }

    #[test]
    fn stale_read_cursor_resets_when_partition_restarts() {
        let dir = TempDir::with_prefix("wintermute_test_").unwrap();
        let db_path = dir.path().join("test_db");
        let storage = Storage::new(Some(db_path.clone())).unwrap();
        for i in 0..3 {
            storage
                .enqueue_firehose_live(&live_job(&format!(
                    "at://did:plc:a/app.bsky.feed.post/q{i}"
                )))
                .unwrap();
        }
        assert_eq!(storage.dequeue_firehose_live_batch(10).unwrap().len(), 3);
        // Simulate the runbook partition wipe: force a cursor far ahead of any
        // key the recreated partition would otherwise produce.
        storage
            .cursors
            .insert(LIVE_SEQ_READ_CURSOR.as_bytes(), 1_000_000u64.to_be_bytes())
            .unwrap();
        drop(storage);

        let storage = Storage::new(Some(db_path)).unwrap();
        storage
            .enqueue_firehose_live(&live_job("at://did:plc:a/app.bsky.feed.post/fresh"))
            .unwrap();
        let batch = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(
            batch.len(),
            1,
            "job behind a stale cursor must not be skipped"
        );
        assert_eq!(batch[0].0, 1_000_001u64.to_be_bytes());
        assert!(storage.dequeue_firehose_live_batch(10).unwrap().is_empty());
        drop(dir);
    }

    #[test]
    fn drained_queue_resumes_after_reopen() {
        let dir = TempDir::with_prefix("wintermute_test_").unwrap();
        let db_path = dir.path().join("test_db");
        let storage = Storage::new(Some(db_path.clone())).unwrap();
        for i in 0..3 {
            storage
                .enqueue_firehose_live(&live_job(&format!(
                    "at://did:plc:a/app.bsky.feed.post/d{i}"
                )))
                .unwrap();
        }
        assert_eq!(storage.dequeue_firehose_live_batch(10).unwrap().len(), 3);
        assert!(storage.dequeue_firehose_live_batch(10).unwrap().is_empty());
        drop(storage);

        // Every key is a tombstone, so the partition reports no last key; the
        // next seq must still continue past the persisted cursor.
        let storage = Storage::new(Some(db_path)).unwrap();
        storage
            .enqueue_firehose_live(&live_job("at://did:plc:a/app.bsky.feed.post/d3"))
            .unwrap();
        let batch = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].0, 3u64.to_be_bytes());
        assert_eq!(batch[0].1.uri, "at://did:plc:a/app.bsky.feed.post/d3");
        drop(dir);
    }

    #[test]
    fn live_queue_dequeues_in_arrival_order() {
        let (storage, _dir) = setup_test_storage();
        for i in 0..5 {
            let uri = format!("at://did:plc:a/app.bsky.feed.post/r{i}");
            storage.enqueue_firehose_live(&live_job(&uri)).unwrap();
        }
        let batch = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(batch.len(), 5);
        for (i, (key, job)) in batch.iter().enumerate() {
            assert_eq!(job.uri, format!("at://did:plc:a/app.bsky.feed.post/r{i}"));
            assert_eq!(key.len(), 8);
        }
        storage
            .enqueue_firehose_live(&live_job("at://did:plc:a/app.bsky.feed.post/r5"))
            .unwrap();
        let next = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].1.uri, "at://did:plc:a/app.bsky.feed.post/r5");
        assert!(storage.dequeue_firehose_live_batch(10).unwrap().is_empty());
    }

    #[test]
    fn live_queue_drains_legacy_partition_first() {
        let (storage, _dir) = setup_test_storage();
        for i in 0..3 {
            let job = live_job(&format!("at://did:plc:legacy/app.bsky.feed.post/l{i}"));
            let mut value = Vec::new();
            ciborium::into_writer(&job, &mut value).unwrap();
            storage
                .firehose_live
                .insert(format!("{}:{i}", job.uri).as_bytes(), value.as_slice())
                .unwrap();
        }
        storage
            .enqueue_firehose_live(&live_job("at://did:plc:new/app.bsky.feed.post/n0"))
            .unwrap();
        assert_eq!(storage.firehose_live_len().unwrap(), 4);

        let first = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(first.len(), 3);
        assert!(first.iter().all(|(_, j)| j.uri.contains("did:plc:legacy")));

        let second = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].1.uri, "at://did:plc:new/app.bsky.feed.post/n0");
        assert!(storage.legacy_live_drained.load(Ordering::Relaxed));
        assert_eq!(storage.firehose_live_len().unwrap(), 0);
    }

    #[test]
    fn live_queue_keys_stay_monotonic_across_reopen() {
        let temp_dir = TempDir::with_prefix("wintermute_test_").unwrap();
        let db_path = temp_dir.path().join("test_db");
        {
            let storage = Storage::new(Some(db_path.clone())).unwrap();
            storage
                .enqueue_firehose_live(&live_job("at://did:plc:a/app.bsky.feed.post/first"))
                .unwrap();
        }
        let storage = Storage::new(Some(db_path)).unwrap();
        storage
            .enqueue_firehose_live(&live_job("at://did:plc:a/app.bsky.feed.post/second"))
            .unwrap();
        let batch = storage.dequeue_firehose_live_batch(10).unwrap();
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[0].1.uri, "at://did:plc:a/app.bsky.feed.post/first");
        assert_eq!(batch[1].1.uri, "at://did:plc:a/app.bsky.feed.post/second");
        assert!(batch[0].0 < batch[1].0);
    }
}
