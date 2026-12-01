pub mod backfill_queue;
#[cfg(test)]
mod backfill_queue_tests;
pub mod labels;
mod tests;

use crate::SHUTDOWN;
use crate::backfiller::convert_record_to_ipld;
use crate::config::{CURSOR_SAVE_INTERVAL, DB_POOL_SIZE, FIREHOSE_PING_INTERVAL, WORKERS_INGESTER};
use crate::storage::Storage;
use crate::types::{CommitData, FirehoseEvent, IndexJob, WintermuteError, WriteAction};
use deadpool_postgres::{Config, ManagerConfig, Pool, RecyclingMethod, Runtime};
use futures::FutureExt;
use futures::SinkExt;
use futures::stream::StreamExt;
use std::sync::Arc;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::interval;
use tokio_postgres::NoTls;
use tokio_tungstenite::tungstenite::Message;

#[derive(Debug)]
enum ConnectionResult {
    Closed,
    Error(WintermuteError),
    FutureCursor,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ParseResult {
    Event(FirehoseEvent),
    Skip,
    OutdatedCursor,
    FutureCursor,
}

/// Most frames taken from the socket before their jobs are queued.
const INTAKE_BATCH_MAX: usize = 256;

/// How the stream stood when a run of ready frames ended.
#[derive(Debug)]
enum StreamEnd<E> {
    Open,
    Closed,
    Error(E),
}

/// Collects the data frames of `first` and of every message the stream
/// already has ready, up to `max`, without waiting for more.
fn drain_ready<S, E>(
    first: Option<Result<Message, E>>,
    read: &mut S,
    max: usize,
) -> (Vec<Vec<u8>>, StreamEnd<E>)
where
    S: futures::Stream<Item = Result<Message, E>> + Unpin,
{
    let mut frames = Vec::new();
    let mut next = Some(first);
    loop {
        match next {
            Some(Some(Ok(Message::Binary(data)))) => frames.push(data),
            Some(Some(Ok(_))) => {}
            Some(Some(Err(e))) => return (frames, StreamEnd::Error(e)),
            Some(None) => return (frames, StreamEnd::Closed),
            None => return (frames, StreamEnd::Open),
        }
        if frames.len() >= max {
            return (frames, StreamEnd::Open);
        }
        next = read.next().now_or_never();
    }
}

fn parsed_jobs(seq: i64, parsed: Result<Vec<IndexJob>, WintermuteError>) -> Option<Vec<IndexJob>> {
    match parsed {
        Ok(jobs) => Some(jobs),
        Err(e) => {
            tracing::warn!("failed to parse event seq={seq} to jobs: {e}");
            crate::metrics::INGESTER_ERRORS_TOTAL
                .with_label_values(&["parse_failed"])
                .inc();
            None
        }
    }
}

fn record_enqueue(result: Result<(), WintermuteError>) {
    if let Err(e) = result {
        tracing::error!("failed to enqueue firehose_live job: {e}");
        crate::metrics::INGESTER_ERRORS_TOTAL
            .with_label_values(&["enqueue_failed"])
            .inc();
    }
}

pub struct IngesterManager {
    workers: usize,
    relay_hosts: Vec<String>,
    labeler_hosts: Vec<String>,
    storage: Arc<Storage>,
    database_url: String,
}

impl IngesterManager {
    pub const fn new(
        relay_hosts: Vec<String>,
        labeler_hosts: Vec<String>,
        storage: Arc<Storage>,
        database_url: String,
    ) -> Result<Self, WintermuteError> {
        Ok(Self {
            workers: WORKERS_INGESTER,
            relay_hosts,
            labeler_hosts,
            storage,
            database_url,
        })
    }

    pub fn run(self) -> Result<(), WintermuteError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(self.workers)
            .enable_all()
            .build()
            .map_err(|e| WintermuteError::Other(format!("failed to create runtime: {e}")))?;

        rt.block_on(async {
            // Long-running tasks that should keep the ingester alive
            let mut persistent_tasks = Vec::new();

            for host in &self.relay_hosts {
                let storage = Arc::clone(&self.storage);
                let host_clone = host.clone();
                let db_url = self.database_url.clone();

                let firehose_task = tokio::spawn(async move {
                    Self::run_connection(Arc::clone(&storage), host_clone.clone(), db_url).await;
                });
                persistent_tasks.push(firehose_task);

                // Backfill enumeration is a one-shot task -- spawn it independently
                // so its completion does not affect the ingester's lifetime
                let backfill_storage = Arc::clone(&self.storage);
                let backfill_host = host.clone();
                let backfill_db_url = self.database_url.clone();
                tokio::spawn(async move {
                    if let Err(e) = backfill_queue::populate_backfill_queue(
                        backfill_storage,
                        backfill_host,
                        backfill_db_url,
                    )
                    .await
                    {
                        tracing::error!("backfill queue population failed: {e}");
                    }
                    tracing::info!("backfill queue enumeration completed");
                });
            }

            for host in &self.labeler_hosts {
                let storage = Arc::clone(&self.storage);
                let host = host.clone();
                let db_url = self.database_url.clone();

                let task = tokio::spawn(async move {
                    if let Err(e) = labels::subscribe_labels(storage, host, db_url).await {
                        tracing::error!("label subscription failed: {e}");
                    }
                });

                persistent_tasks.push(task);
            }

            // Only await persistent tasks (firehose + labels).
            // The ingester stays alive as long as any persistent task is running.
            // Backfill enumeration runs independently and its completion is harmless.
            for task in persistent_tasks {
                drop(task.await);
            }
        });

        Ok(())
    }

    async fn run_connection(storage: Arc<Storage>, hostname: String, database_url: String) {
        // Create postgres pool for cursor storage AND direct indexing
        let pool_size = *DB_POOL_SIZE;
        tracing::info!("firehose DB pool size: {pool_size}");
        let mut pg_config = Config::new();
        pg_config.url = Some(database_url);
        pg_config.manager = Some(ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        });
        pg_config.pool = Some(crate::config::pg_pool_config(pool_size));

        let pool = match pg_config.create_pool(Some(Runtime::Tokio1), NoTls) {
            Ok(p) => Arc::new(p),
            Err(e) => {
                tracing::error!("failed to create firehose pool: {e}");
                return;
            }
        };

        // One pool per relay host, so the label carries the host. This is the
        // multiplier that makes the connection ceiling config-derived rather
        // than equal to DB_POOL_SIZE.
        crate::metrics::register_pool(format!("ingester:{hostname}"), &pool);

        // Exponential backoff: 1s, 2s, 4s, 8s, 16s, 32s, 60s max
        let max_backoff_secs = 60u64;
        let mut backoff_secs = 1u64;

        loop {
            if SHUTDOWN.load(Ordering::Relaxed) {
                tracing::info!("shutdown requested for {hostname}");
                break;
            }

            let connect_start = std::time::Instant::now();
            match Self::connect_and_stream(&storage, &hostname, &pool).await {
                ConnectionResult::Closed => {
                    if SHUTDOWN.load(Ordering::Relaxed) {
                        break;
                    }
                    // Reset backoff if connection was healthy for a while
                    if connect_start.elapsed() > Duration::from_secs(30) {
                        backoff_secs = 1;
                    }
                    tracing::warn!(
                        "connection closed for {hostname}, reconnecting in {backoff_secs}s"
                    );
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(max_backoff_secs);
                }
                ConnectionResult::Error(e) => {
                    if SHUTDOWN.load(Ordering::Relaxed) {
                        break;
                    }
                    // Reset backoff if connection was healthy for a while
                    if connect_start.elapsed() > Duration::from_secs(30) {
                        backoff_secs = 1;
                    }
                    tracing::error!(
                        "connection error for {hostname}: {e}, retrying in {backoff_secs}s"
                    );
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(max_backoff_secs);
                }
                ConnectionResult::FutureCursor => {
                    // Cursor is somehow ahead of relay (wrong cursor for wrong relay, etc)
                    // Delete cursor and reconnect from 0 to let relay give us everything
                    let cursor_key = format!("firehose:{hostname}");
                    tracing::warn!(
                        "cursor in future for {hostname}, deleting cursor to restart from 0"
                    );
                    if let Err(e) = storage.delete_cursor(&cursor_key) {
                        tracing::error!("failed to delete cursor from fjall: {e}");
                    }
                    if let Err(e) = delete_cursor_from_postgres(&pool, &cursor_key).await {
                        tracing::error!("failed to delete cursor from postgres: {e}");
                    }
                    // Reset backoff since we're intentionally reconnecting with new state
                    backoff_secs = 1;
                }
            }
        }
    }

    async fn connect_and_stream(
        storage: &Storage,
        hostname: &str,
        pool: &Arc<Pool>,
    ) -> ConnectionResult {
        use crate::metrics;

        let cursor_key = format!("firehose:{hostname}");

        // Use AtomicI64 for cheap, lock-free cursor updates (like indigo/tap's lastSeq)
        let last_seq = Arc::new(AtomicI64::new(0));

        // Get cursor from postgres (survives Fjall corruption). A saved cursor resumes;
        // a fresh subscription falls back to FIREHOSE_INITIAL_CURSOR (None=live, Some(0)=oldest).
        let saved = match get_cursor_from_postgres(pool, &cursor_key).await {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("failed to get cursor from postgres: {e}");
                return ConnectionResult::Error(e);
            }
        };
        let start_cursor = resolve_start_cursor(saved, *crate::config::FIREHOSE_INITIAL_CURSOR);

        let url = match subscribe_url(hostname) {
            Ok(mut u) => {
                append_cursor_param(&mut u, start_cursor);
                u
            }
            Err(e) => {
                return ConnectionResult::Error(WintermuteError::Other(format!(
                    "invalid url: {e}"
                )));
            }
        };

        if let Some(c) = start_cursor {
            tracing::info!("connecting to {url} starting from cursor {c}");
        } else {
            tracing::info!("connecting to {url} starting from live stream");
        }

        let (ws_stream, _) = match tokio_tungstenite::connect_async(url.as_str()).await {
            Ok(s) => s,
            Err(e) => return ConnectionResult::Error(e.into()),
        };

        metrics::INGESTER_WEBSOCKET_CONNECTIONS
            .with_label_values(&["firehose"])
            .inc();
        let (mut write, mut read) = ws_stream.split();

        // Idle timeout: if no messages received in 30s, assume connection is dead.
        // The firehose sends ~1000 events/sec so 30s of silence is abnormal.
        let idle_timeout = Duration::from_secs(30);
        let mut last_message_time = std::time::Instant::now();

        let ping_task = tokio::spawn(async move {
            let mut ping_interval = interval(FIREHOSE_PING_INTERVAL);
            loop {
                ping_interval.tick().await;
                if write.send(Message::Ping(vec![])).await.is_err() {
                    break;
                }
            }
        });

        // Spawn interval-based cursor saver (like indigo/tap's RunCursorSaver)
        // This prevents Fjall poisoning from high-frequency per-event writes
        let cursor_saver_seq = Arc::clone(&last_seq);
        let cursor_saver_pool = Arc::clone(pool);
        let cursor_saver_key = cursor_key.clone();
        let cursor_saver_task = tokio::spawn(async move {
            let mut cursor_interval = interval(*CURSOR_SAVE_INTERVAL);
            let mut last_saved_seq = 0i64;
            loop {
                cursor_interval.tick().await;
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                let current_seq = cursor_saver_seq.load(Ordering::Relaxed);
                if current_seq > 0 && current_seq != last_saved_seq {
                    if let Err(e) =
                        set_cursor_in_postgres(&cursor_saver_pool, &cursor_saver_key, current_seq)
                            .await
                    {
                        tracing::error!("cursor saver failed to save to postgres: {e}");
                        metrics::INGESTER_ERRORS_TOTAL
                            .with_label_values(&["firehose_cursor"])
                            .inc();
                    } else {
                        last_saved_seq = current_seq;
                        tracing::debug!("cursor saved: {current_seq}");
                    }
                }
            }
        });

        loop {
            // Check shutdown with timeout to avoid blocking forever on websocket read
            if SHUTDOWN.load(Ordering::Relaxed) {
                tracing::info!("shutdown requested, closing firehose connection");
                // Save final cursor before shutdown
                let final_seq = last_seq.load(Ordering::Relaxed);
                if final_seq > 0 {
                    if let Err(e) = set_cursor_in_postgres(pool, &cursor_key, final_seq).await {
                        tracing::error!("failed to save cursor on shutdown: {e}");
                    }
                }
                metrics::INGESTER_WEBSOCKET_CONNECTIONS
                    .with_label_values(&["firehose"])
                    .dec();
                ping_task.abort();
                cursor_saver_task.abort();
                return ConnectionResult::Closed;
            }

            // Detect zombie connections: if no messages in idle_timeout, force reconnect
            if last_message_time.elapsed() > idle_timeout {
                tracing::warn!(
                    "no messages received in {}s for {hostname}, assuming connection dead",
                    idle_timeout.as_secs()
                );
                let final_seq = last_seq.load(Ordering::Relaxed);
                if final_seq > 0 {
                    drop(set_cursor_in_postgres(pool, &cursor_key, final_seq).await);
                }
                metrics::INGESTER_WEBSOCKET_CONNECTIONS
                    .with_label_values(&["firehose"])
                    .dec();
                ping_task.abort();
                cursor_saver_task.abort();
                return ConnectionResult::Error(WintermuteError::Other(format!(
                    "idle timeout: no messages in {}s",
                    idle_timeout.as_secs()
                )));
            }

            let first = tokio::select! {
                msg = read.next() => msg,
                () = tokio::time::sleep(Duration::from_millis(100)) => continue,
            };
            let (frames, stream_end) = drain_ready(first, &mut read, INTAKE_BATCH_MAX);

            if !frames.is_empty() {
                // Reset idle timer on data messages only (not ping/pong frames
                // which can succeed on zombie connections where no data flows)
                last_message_time = std::time::Instant::now();
            }

            if Self::ingest_frames(storage, pool, &frames, &last_seq).await {
                // Cursor is ahead of relay - delete cursor and reconnect from 0
                metrics::INGESTER_WEBSOCKET_CONNECTIONS
                    .with_label_values(&["firehose"])
                    .dec();
                ping_task.abort();
                cursor_saver_task.abort();
                return ConnectionResult::FutureCursor;
            }

            match stream_end {
                StreamEnd::Open => {}
                StreamEnd::Closed => break,
                StreamEnd::Error(e) => {
                    // Save cursor before returning on error
                    let final_seq = last_seq.load(Ordering::Relaxed);
                    if final_seq > 0 {
                        drop(set_cursor_in_postgres(pool, &cursor_key, final_seq).await);
                    }
                    metrics::INGESTER_WEBSOCKET_CONNECTIONS
                        .with_label_values(&["firehose"])
                        .dec();
                    ping_task.abort();
                    cursor_saver_task.abort();
                    return ConnectionResult::Error(e.into());
                }
            }
        }

        // Save final cursor before disconnecting
        let final_seq = last_seq.load(Ordering::Relaxed);
        if final_seq > 0 {
            if let Err(e) = set_cursor_in_postgres(pool, &cursor_key, final_seq).await {
                tracing::error!("failed to save final cursor: {e}");
            }
        }

        metrics::INGESTER_WEBSOCKET_CONNECTIONS
            .with_label_values(&["firehose"])
            .dec();
        ping_task.abort();
        cursor_saver_task.abort();
        ConnectionResult::Closed
    }

    /// Parses and routes a run of frames in arrival order. Commits are queued
    /// together after one generation read, and the cursor advances only once
    /// the whole run is queued. Returns whether the relay reported a cursor
    /// from the future.
    async fn ingest_frames(
        storage: &Storage,
        pool: &Arc<Pool>,
        frames: &[Vec<u8>],
        last_seq: &AtomicI64,
    ) -> bool {
        use crate::metrics;

        let mut commits = Vec::new();
        let mut newest_seq = None;
        let mut future_cursor = false;

        for data in frames {
            let event = match Self::parse_message(data) {
                Ok(ParseResult::Event(e)) => e,
                Ok(ParseResult::Skip) => continue,
                Ok(ParseResult::OutdatedCursor) => {
                    // Per AT Protocol spec: after OutdatedCursor info, relay continues
                    // from its oldest available position. We just continue processing.
                    tracing::warn!(
                        "cursor too old - relay will resume from oldest available position"
                    );
                    continue;
                }
                Ok(ParseResult::FutureCursor) => {
                    tracing::warn!("cursor in future - relay closed connection");
                    future_cursor = true;
                    break;
                }
                Err(e) => {
                    tracing::warn!("failed to parse message: {e}");
                    continue;
                }
            };

            metrics::INGESTER_FIREHOSE_EVENTS_TOTAL
                .with_label_values(&["firehose_live"])
                .inc();

            if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&event.time) {
                metrics::INGESTER_LAST_EVENT_TIME_SECONDS.set(t.timestamp());
            }

            newest_seq = Some(event.seq);

            // Handle identity events separately (handle changes, key rotations)
            if event.kind == "identity" {
                let pool_clone = Arc::clone(pool);
                let event_did = event.did.clone();
                let event_time = event.time.clone();
                let event_handle = event.identity.as_ref().and_then(|i| i.handle.clone());
                tokio::spawn(async move {
                    if let Err(e) = Self::process_identity_event(
                        &pool_clone,
                        &event_did,
                        &event_time,
                        event_handle.as_deref(),
                    )
                    .await
                    {
                        tracing::error!("identity event processing failed for {}: {e}", event_did);
                        metrics::INGESTER_ERRORS_TOTAL
                            .with_label_values(&["identity_failed"])
                            .inc();
                    }
                });
                continue;
            }

            // Handle account events (takedown, suspension, deletion, reactivation)
            if event.kind == "account" {
                if let Some(ref account) = event.account {
                    let pool_clone = Arc::clone(pool);
                    let event_did = event.did.clone();
                    let event_time = event.time.clone();
                    let active = account.active;
                    let status = account.status.clone();
                    tokio::spawn(async move {
                        if !active && Self::pds_says_active(&event_did).await == Some(true) {
                            tracing::info!(
                                "skipped account event for {} (active=false, status={:?}): \
                                 authoritative PDS reports active=true",
                                event_did,
                                status.as_deref()
                            );
                            metrics::INGESTER_ERRORS_TOTAL
                                .with_label_values(&["account_skipped_stale_source"])
                                .inc();
                            return;
                        }
                        if let Err(e) = Self::process_account_event(
                            &pool_clone,
                            &event_did,
                            &event_time,
                            active,
                            status.as_deref(),
                        )
                        .await
                        {
                            tracing::error!(
                                "account event processing failed for {}: {e}",
                                event_did
                            );
                            metrics::INGESTER_ERRORS_TOTAL
                                .with_label_values(&["account_failed"])
                                .inc();
                        }
                    });
                }
                continue;
            }

            // Handle sync events (repo recovery - refresh handle like identity events)
            if event.kind == "sync" {
                let pool_clone = Arc::clone(pool);
                let event_did = event.did.clone();
                let event_time = event.time.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        Self::process_identity_event(&pool_clone, &event_did, &event_time, None)
                            .await
                    {
                        tracing::error!("sync event processing failed for {}: {e}", event_did);
                        metrics::INGESTER_ERRORS_TOTAL
                            .with_label_values(&["sync_failed"])
                            .inc();
                    }
                });
                continue;
            }

            let parsed = Self::parse_event_to_jobs(&event).await;
            if let Some(jobs) = parsed_jobs(event.seq, parsed) {
                commits.push((event.did, event.seq, jobs));
            }
        }

        Self::enqueue_commits(storage, pool, commits).await;

        // The cursor_saver_task persists this to postgres on interval; it must
        // never name a frame whose jobs are not queued yet.
        if let Some(seq) = newest_seq {
            last_seq.store(seq, Ordering::Relaxed);
        }

        future_cursor
    }

    /// Queues the jobs of `commits` to Fjall so live intake never blocks on
    /// indexing speed; the `firehose_live` processor loop consumes and indexes
    /// from the queue.
    async fn enqueue_commits(
        storage: &Storage,
        pool: &Pool,
        commits: Vec<(String, i64, Vec<IndexJob>)>,
    ) {
        if commits.is_empty() {
            return;
        }
        let mut dids: Vec<&str> = commits.iter().map(|(did, _, _)| did.as_str()).collect();
        dids.sort_unstable();
        dids.dedup();
        let generations = match crate::reconcile::current_generations(pool, &dids).await {
            Ok(generations) => generations,
            Err(e) => {
                tracing::warn!("generation lookup failed for {} actors: {e}", dids.len());
                std::collections::HashMap::new()
            }
        };
        for (did, seq, jobs) in commits {
            let generation = generations.get(&did).copied();
            for mut job in jobs {
                job.provenance = Some(crate::reconcile::Provenance {
                    generation,
                    source: crate::reconcile::Source::Firehose { seq },
                });
                record_enqueue(storage.enqueue_firehose_live(&job));
            }
        }
    }

    pub fn parse_message(data: &[u8]) -> Result<ParseResult, WintermuteError> {
        // AT Protocol sends two concatenated CBOR messages:
        // 1. Header (parsed with ciborium): {t: "#commit", op: 1}
        // 2. Body (parsed with serde_ipld_dagcbor): {seq: N, repo: "...", ...}

        #[derive(serde::Deserialize)]
        struct Header {
            #[serde(rename = "t")]
            type_: String,
            // AT Protocol uses op=1 for regular messages, op=-1 for error/info.
            #[serde(rename = "op")]
            _operation: i8,
        }

        #[derive(serde::Deserialize)]
        struct InfoBody {
            name: String,
            message: Option<String>,
        }

        let mut cursor = std::io::Cursor::new(data);

        // Parse header with ciborium
        let header: Header = ciborium::from_reader(&mut cursor)
            .map_err(|e| WintermuteError::Serialization(format!("failed to parse header: {e}")))?;

        // Handle #info messages (cursor too old, etc)
        if header.type_ == "#info" {
            if let Ok(info) = serde_ipld_dagcbor::from_reader::<InfoBody, _>(&mut cursor) {
                tracing::info!(
                    "received #info: name={}, message={:?}",
                    info.name,
                    info.message
                );
                // OutdatedCursor means the cursor is too old - relay continues from oldest
                if info.name == "OutdatedCursor" {
                    return Ok(ParseResult::OutdatedCursor);
                }
            }
            return Ok(ParseResult::Skip);
        }

        // Handle #error messages (future cursor, invalid request, etc)
        if header.type_ == "#error" {
            if let Ok(error) = serde_ipld_dagcbor::from_reader::<InfoBody, _>(&mut cursor) {
                tracing::error!(
                    "received #error: name={}, message={:?}",
                    error.name,
                    error.message
                );
                // FutureCursor means cursor is ahead of relay - need to reset
                if error.name == "FutureCursor" {
                    return Ok(ParseResult::FutureCursor);
                }
            }
            return Ok(ParseResult::Skip);
        }

        // Handle #identity events (handle changes, key rotations, etc)
        if header.type_ == "#identity" {
            let body: rsky_lexicon::com::atproto::sync::SubscribeReposIdentity =
                serde_ipld_dagcbor::from_reader(&mut cursor).map_err(|e| {
                    WintermuteError::Serialization(format!("failed to parse identity body: {e}"))
                })?;

            let event = FirehoseEvent {
                seq: body.seq,
                did: body.did,
                time: body.time.to_rfc3339(),
                kind: "identity".to_owned(),
                commit: None,
                identity: Some(crate::types::IdentityData {
                    handle: body.handle,
                }),
                account: None,
            };

            return Ok(ParseResult::Event(event));
        }

        // Handle #account events (takedown, suspension, deletion, etc.)
        if header.type_ == "#account" {
            let body: rsky_lexicon::com::atproto::sync::SubscribeReposAccount =
                serde_ipld_dagcbor::from_reader(&mut cursor).map_err(|e| {
                    WintermuteError::Serialization(format!("failed to parse account body: {e}"))
                })?;

            let event = FirehoseEvent {
                seq: body.seq,
                did: body.did,
                time: body.time.to_rfc3339(),
                kind: "account".to_owned(),
                commit: None,
                identity: None,
                account: Some(crate::types::AccountData {
                    active: body.active,
                    status: body.status.map(|s| s.to_string().to_lowercase()),
                }),
            };

            return Ok(ParseResult::Event(event));
        }

        // Handle #sync events (repo state recovery/updates)
        if header.type_ == "#sync" {
            let body: rsky_lexicon::com::atproto::sync::SubscribeReposSync =
                serde_ipld_dagcbor::from_reader(&mut cursor).map_err(|e| {
                    WintermuteError::Serialization(format!("failed to parse sync body: {e}"))
                })?;

            // Treat sync like identity - refresh the handle
            let event = FirehoseEvent {
                seq: body.seq,
                did: body.did,
                time: body.time.to_rfc3339(),
                kind: "sync".to_owned(),
                commit: None,
                identity: None,
                account: None,
            };

            return Ok(ParseResult::Event(event));
        }

        // Only process #commit messages beyond this point
        if header.type_ != "#commit" {
            return Ok(ParseResult::Skip);
        }

        // Parse body with serde_ipld_dagcbor using the official SubscribeReposCommit struct
        let body: rsky_lexicon::com::atproto::sync::SubscribeReposCommit =
            serde_ipld_dagcbor::from_reader(&mut cursor).map_err(|e| {
                WintermuteError::Serialization(format!("failed to parse body: {e}"))
            })?;

        // Convert operations to our format
        let ops = body
            .ops
            .into_iter()
            .map(|op| crate::types::RepoOp {
                action: op.action,
                path: op.path,
                cid: op.cid.map(|c| c.to_string()),
            })
            .collect();

        let event = FirehoseEvent {
            seq: body.seq,
            did: body.repo,
            time: body.time.to_rfc3339(),
            kind: "commit".to_owned(),
            commit: Some(CommitData {
                rev: body.rev,
                ops,
                blocks: body.blocks,
                cid: Some(body.commit.to_string()),
            }),
            identity: None,
            account: None,
        };

        Ok(ParseResult::Event(event))
    }

    /// Parse a `FirehoseEvent` into `IndexJob`s for inline processing (skipping Fjall queue)
    pub async fn parse_event_to_jobs(
        event: &FirehoseEvent,
    ) -> Result<Vec<IndexJob>, WintermuteError> {
        use rsky_repo::parse::get_and_parse_record;

        let mut jobs = Vec::new();

        let Some(ref commit) = event.commit else {
            return Ok(jobs);
        };

        // Parse CAR blocks into a BlockMap
        let block_map = if commit.blocks.is_empty() {
            None
        } else {
            let cursor = std::io::Cursor::new(&commit.blocks);
            match iroh_car::CarReader::new(cursor).await {
                Ok(mut car_reader) => {
                    let mut block_map = rsky_repo::block_map::BlockMap::new();
                    while let Ok(Some((cid, data))) = car_reader.next_block().await {
                        block_map.set(cid, data);
                    }
                    Some(block_map)
                }
                Err(e) => {
                    tracing::warn!("failed to parse CAR blocks for seq={}: {e}", event.seq);
                    None
                }
            }
        };

        let indexed_at = chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();

        // Convert each operation to an IndexJob
        for op in &commit.ops {
            let action = match op.action.as_str() {
                "create" => WriteAction::Create,
                "update" => WriteAction::Update,
                "delete" => WriteAction::Delete,
                _ => {
                    tracing::warn!("unknown action type: {}", op.action);
                    continue;
                }
            };

            // Drop disallowed collections before they occupy the queue: junk
            // record storms otherwise create crest lag for real events even
            // though the indexer would discard them at parse.
            let collection = op.path.split('/').next().unwrap_or("");
            if !crate::config::record_collection_allowed(collection) {
                crate::metrics::INGESTER_OPS_FILTERED_TOTAL.inc();
                continue;
            }

            // Build AT-URI from repo DID + record path
            let uri = format!("at://{}/{}", event.did, op.path);

            // Use CID from operation, or empty string for deletes
            let cid_str = op.cid.clone().unwrap_or_default();

            // Extract record from CAR blocks if we have a CID and block_map
            let record = if let (Some(cid_value), Some(blocks)) = (&op.cid, &block_map) {
                match lexicon_cid::Cid::try_from(cid_value.as_str()) {
                    Ok(cid) => match get_and_parse_record(blocks, cid) {
                        Ok(parsed) => match serde_json::to_value(&parsed.record) {
                            Ok(record_json) => Some(convert_record_to_ipld(&record_json)),
                            Err(e) => {
                                tracing::warn!("failed to serialize record for {uri}: {e}");
                                None
                            }
                        },
                        Err(e) => {
                            tracing::warn!("failed to parse record for {uri}: {e}");
                            None
                        }
                    },
                    Err(e) => {
                        tracing::warn!("invalid CID {cid_value} for {uri}: {e}");
                        None
                    }
                }
            } else {
                None
            };

            jobs.push(IndexJob {
                uri,
                cid: cid_str,
                action,
                record,
                indexed_at: indexed_at.clone(),
                rev: commit.rev.clone(),
                provenance: None,
            });
        }

        // the commit itself, so progress names every commit even one that
        // changed no record
        jobs.push(IndexJob {
            uri: format!("at://{}", event.did),
            cid: commit.cid.clone().unwrap_or_default(),
            action: WriteAction::Commit,
            record: None,
            indexed_at: chrono::Utc::now()
                .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string(),
            rev: commit.rev.clone(),
            provenance: None,
        });

        Ok(jobs)
    }

    pub async fn enqueue_event_for_indexing(
        storage: &Storage,
        event: &FirehoseEvent,
    ) -> Result<(), WintermuteError> {
        use rsky_repo::parse::get_and_parse_record;

        let Some(ref commit) = event.commit else {
            return Ok(());
        };

        // Parse CAR blocks into a BlockMap
        let block_map = if commit.blocks.is_empty() {
            None
        } else {
            let cursor = std::io::Cursor::new(&commit.blocks);
            match iroh_car::CarReader::new(cursor).await {
                Ok(mut car_reader) => {
                    let mut block_map = rsky_repo::block_map::BlockMap::new();
                    while let Ok(Some((cid, data))) = car_reader.next_block().await {
                        block_map.set(cid, data);
                    }
                    Some(block_map)
                }
                Err(e) => {
                    tracing::warn!("failed to parse CAR blocks for seq={}: {e}", event.seq);
                    None
                }
            }
        };

        let indexed_at = chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();

        // Convert each operation to an IndexJob
        for op in &commit.ops {
            let action = match op.action.as_str() {
                "create" => crate::types::WriteAction::Create,
                "update" => crate::types::WriteAction::Update,
                "delete" => crate::types::WriteAction::Delete,
                _ => {
                    tracing::warn!("unknown action type: {}", op.action);
                    continue;
                }
            };

            // Drop disallowed collections before they occupy the queue: junk
            // record storms otherwise create crest lag for real events even
            // though the indexer would discard them at parse.
            let collection = op.path.split('/').next().unwrap_or("");
            if !crate::config::record_collection_allowed(collection) {
                crate::metrics::INGESTER_OPS_FILTERED_TOTAL.inc();
                continue;
            }

            // Build AT-URI from repo DID + record path
            let uri = format!("at://{}/{}", event.did, op.path);

            // Use CID from operation, or empty string for deletes
            let cid_str = op.cid.clone().unwrap_or_default();

            // Extract record from CAR blocks if we have a CID and block_map
            let record = if let (Some(cid_value), Some(blocks)) = (&op.cid, &block_map) {
                match lexicon_cid::Cid::try_from(cid_value.as_str()) {
                    Ok(cid) => match get_and_parse_record(blocks, cid) {
                        Ok(parsed) => match serde_json::to_value(&parsed.record) {
                            Ok(record_json) => Some(convert_record_to_ipld(&record_json)),
                            Err(e) => {
                                tracing::warn!("failed to serialize record for {uri}: {e}");
                                None
                            }
                        },
                        Err(e) => {
                            tracing::warn!("failed to parse record for {uri}: {e}");
                            None
                        }
                    },
                    Err(e) => {
                        tracing::warn!("invalid CID {cid_value} for {uri}: {e}");
                        None
                    }
                }
            } else {
                None
            };

            let job = crate::types::IndexJob {
                uri,
                cid: cid_str,
                action,
                record,
                indexed_at: indexed_at.clone(),
                rev: commit.rev.clone(),
                provenance: None,
            };

            storage.enqueue_firehose_live(&job)?;
        }
        storage.enqueue_firehose_live(&IndexJob {
            uri: format!("at://{}", event.did),
            cid: commit.cid.clone().unwrap_or_default(),
            action: WriteAction::Commit,
            record: None,
            indexed_at: chrono::Utc::now()
                .format("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string(),
            rev: commit.rev.clone(),
            provenance: None,
        })?;

        Ok(())
    }

    /// Process an identity event by resolving the DID and updating the actor table
    async fn process_identity_event(
        pool: &Pool,
        did: &str,
        timestamp: &str,
        handle_hint: Option<&str>,
    ) -> Result<(), WintermuteError> {
        use rsky_identity::IdResolver;
        use rsky_identity::types::IdentityResolverOpts;

        tracing::debug!("processing identity event for {}", did);

        // If the event includes the handle, we can use it directly
        // Otherwise, resolve the DID to get the current handle from the DID document
        let handle = if let Some(h) = handle_hint {
            Some(h.to_lowercase())
        } else {
            // Resolve DID to get current handle from DID document
            let mut resolver = IdResolver::new(IdentityResolverOpts {
                timeout: Some(std::time::Duration::from_secs(5)),
                plc_url: std::env::var("PLC_URL").ok(),
                did_cache: None,
                backup_nameservers: None,
            });

            match resolver.did.resolve(did.to_owned(), None).await {
                Ok(Some(doc)) => {
                    // Extract handle from alsoKnownAs (at:// URIs)
                    let handle = doc.also_known_as.as_ref().and_then(|akas| {
                        akas.iter()
                            .find(|aka| aka.starts_with("at://"))
                            .map(|aka| aka.strip_prefix("at://").unwrap_or(aka).to_lowercase())
                    });

                    if let Some(ref h) = handle {
                        // Verify handle resolves back to this DID
                        match resolver.handle.resolve(h).await {
                            Ok(Some(resolved_did)) if resolved_did == did => {
                                tracing::info!("identity event: verified handle {} for {}", h, did);
                            }
                            _ => {
                                tracing::debug!(
                                    "handle {} does not resolve back to {} - setting handle to null",
                                    h,
                                    did
                                );
                                return Ok(()); // Don't update if handle doesn't verify
                            }
                        }
                    }

                    handle
                }
                Ok(None) => {
                    tracing::warn!("DID {} not found", did);
                    return Ok(());
                }
                Err(e) => {
                    tracing::warn!("failed to resolve DID {}: {}", did, e);
                    return Ok(()); // Don't fail on resolution errors, just skip
                }
            }
        };

        // Identity events arrive before any commit for brand-new accounts,
        // so an update-only write would drop the handle the event carries.
        let mut client = pool.get().await?;
        crate::actor_handle::upsert_actor_handle(&mut client, did, handle.as_deref(), timestamp)
            .await?;

        tracing::info!(
            "upserted handle for {} to {:?}",
            did,
            handle.as_deref().unwrap_or("null")
        );

        Ok(())
    }

    /// Process an account event by writing the actor's upstream status
    async fn process_account_event(
        pool: &Pool,
        did: &str,
        time: &str,
        active: bool,
        status: Option<&str>,
    ) -> Result<(), WintermuteError> {
        tracing::debug!(
            "processing account event for {}: time={}, active={}, status={:?}",
            did,
            time,
            active,
            status
        );

        let event_at = time.parse::<chrono::DateTime<chrono::Utc>>().map_err(|e| {
            WintermuteError::Serialization(format!(
                "invalid account event time '{time}' for {did}: {e}"
            ))
        })?;

        let upstream_status: Option<&str> = if active {
            None
        } else {
            match status {
                Some(s) if ["deactivated", "suspended", "takendown", "deleted"].contains(&s) => {
                    Some(s)
                }
                Some(s) => {
                    tracing::warn!("unrecognized account status '{}' for {}", s, did);
                    Some(s)
                }
                None => {
                    tracing::warn!("inactive account {} has no status", did);
                    None
                }
            }
        };

        let client = pool.get().await?;
        // An account event can arrive before the account's first indexed
        // commit, and an update alone would drop the status it carries. A
        // deletion is the exception: a row made for an account that is gone
        // would never get a handle and never leave the resolution queue.
        if upstream_status != Some("deleted") {
            crate::indexer::IndexerManager::ensure_actor_exists(&client, did, time).await?;
        }
        let result = client
            .execute(
                "UPDATE actor
                    SET \"upstreamStatus\" = $1, \"accountEventAt\" = $2
                  WHERE did = $3
                    AND (\"accountEventAt\" IS NULL OR \"accountEventAt\" < $2)",
                &[&upstream_status, &event_at, &did],
            )
            .await?;

        if result > 0 {
            tracing::info!(
                "updated upstream_status for {} to {:?} at {}",
                did,
                upstream_status.unwrap_or("null"),
                event_at
            );
        } else {
            tracing::debug!(
                "skipped account event for {} (stale, or a deletion of an unknown account); time={}",
                did,
                event_at
            );
        }

        Ok(())
    }

    /// Resolves the actor's current PDS via PLC and queries its `getRepoStatus`.
    /// Returns `Some(true)` if the PDS reports `active: true`, `Some(false)` if `active: false`,
    /// `None` on any resolution or transport error.
    ///
    /// Used to filter out `#account active:false` events emitted by a PDS the actor has
    /// already migrated away from. The relay forwards them unaware of the migration; the
    /// PLC log is the authoritative answer.
    async fn pds_says_active(did: &str) -> Option<bool> {
        use rsky_identity::IdResolver;
        use rsky_identity::types::IdentityResolverOpts;
        let resolver = IdResolver::new(IdentityResolverOpts {
            timeout: Some(std::time::Duration::from_secs(5)),
            plc_url: std::env::var("PLC_URL").ok(),
            did_cache: None,
            backup_nameservers: None,
        });
        let Ok(Some(doc)) = resolver.did.resolve(did.to_owned(), None).await else {
            return None;
        };
        let pds_endpoint = doc.service.as_ref()?.iter().find_map(|s| {
            if s.id == "#atproto_pds" {
                Some(s.service_endpoint.clone())
            } else {
                None
            }
        })?;
        let url = crate::outbound::client()
            .ok()?
            .checked(&format!(
                "{}/xrpc/com.atproto.sync.getRepoStatus?did={}",
                pds_endpoint.trim_end_matches('/'),
                did
            ))
            .ok()?;
        let client = crate::outbound::client()
            .ok()?
            .builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .ok()?;
        let resp = client.get(url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = resp.text().await.ok()?;
        parse_active_flag(&body)
    }
}

/// Parses the `active` boolean out of a `com.atproto.sync.getRepoStatus` JSON body.
/// Returns `Some(true)`/`Some(false)` if present, `None` if missing or malformed.
fn parse_active_flag(body: &str) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("active").and_then(serde_json::Value::as_bool)
}

async fn get_cursor_from_postgres(
    pool: &Pool,
    service: &str,
) -> Result<Option<i64>, WintermuteError> {
    let client = pool.get().await?;
    let row = client
        .query_opt(
            "SELECT cursor FROM sub_state WHERE service = $1",
            &[&service],
        )
        .await?;

    Ok(row.map(|r| r.get::<_, i64>("cursor")))
}

// Resolve the start cursor for a connection: a saved cursor wins; otherwise fall back to the
// configured initial cursor (None = start live, Some(0) = oldest/full backfill window).
fn resolve_start_cursor(saved: Option<i64>, initial: Option<i64>) -> Option<i64> {
    saved.or(initial)
}

// Append the cursor query param when a start cursor is set, including cursor=0.
fn append_cursor_param(url: &mut url::Url, start_cursor: Option<i64>) {
    if let Some(c) = start_cursor {
        url.query_pairs_mut().append_pair("cursor", &c.to_string());
    }
}

async fn set_cursor_in_postgres(
    pool: &Pool,
    service: &str,
    cursor: i64,
) -> Result<(), WintermuteError> {
    let client = pool.get().await?;
    client
        .execute(
            "INSERT INTO sub_state (service, cursor)
             VALUES ($1, $2)
             ON CONFLICT (service) DO UPDATE SET cursor = EXCLUDED.cursor",
            &[&service, &cursor],
        )
        .await?;
    Ok(())
}

async fn delete_cursor_from_postgres(pool: &Pool, service: &str) -> Result<(), WintermuteError> {
    let client = pool.get().await?;
    client
        .execute("DELETE FROM sub_state WHERE service = $1", &[&service])
        .await?;
    Ok(())
}

/// The HTTP scheme and bare host of a relay host string.
///
/// A bare host is reached over TLS; a host written with a scheme keeps its
/// security (`ws`/`http` stay plain, `wss`/`https` stay TLS), so a relay on
/// a private network can be reached without a certificate.
#[must_use]
pub fn relay_http_endpoint(hostname: &str) -> (&'static str, &str) {
    let (scheme, host) = match hostname.split_once("://") {
        Some(("ws" | "http", host)) => ("http", host),
        Some((_, host)) => ("https", host),
        None => ("https", hostname),
    };
    (scheme, host.trim_end_matches('/'))
}

/// The firehose endpoint of a relay host, over the websocket form of the
/// scheme [`relay_http_endpoint`] chose.
fn subscribe_url(hostname: &str) -> Result<url::Url, url::ParseError> {
    let (scheme, host) = match relay_http_endpoint(hostname) {
        ("http", host) => ("ws", host),
        (_, host) => ("wss", host),
    };
    if host.is_empty() {
        return Err(url::ParseError::EmptyHost);
    }
    url::Url::parse(&format!(
        "{scheme}://{host}/xrpc/com.atproto.sync.subscribeRepos"
    ))
}

#[cfg(test)]
mod cursor_tests {
    use super::{append_cursor_param, resolve_start_cursor, subscribe_url};

    #[test]
    fn relay_hosts_keep_an_explicit_scheme() {
        for (given, expected) in [
            (
                "relay.example",
                "wss://relay.example/xrpc/com.atproto.sync.subscribeRepos",
            ),
            (
                "https://relay.example/",
                "wss://relay.example/xrpc/com.atproto.sync.subscribeRepos",
            ),
            (
                "wss://relay.example",
                "wss://relay.example/xrpc/com.atproto.sync.subscribeRepos",
            ),
            (
                "ws://127.0.0.1:9000",
                "ws://127.0.0.1:9000/xrpc/com.atproto.sync.subscribeRepos",
            ),
            (
                "http://127.0.0.1:9000/",
                "ws://127.0.0.1:9000/xrpc/com.atproto.sync.subscribeRepos",
            ),
        ] {
            assert_eq!(subscribe_url(given).unwrap().as_str(), expected, "{given}");
        }
        assert!(subscribe_url("ws://").is_err());
        assert_eq!(
            super::relay_http_endpoint("ws://127.0.0.1:9000/"),
            ("http", "127.0.0.1:9000")
        );
        assert_eq!(
            super::relay_http_endpoint("relay.example"),
            ("https", "relay.example")
        );
    }

    fn sample_url() -> url::Url {
        url::Url::parse("wss://relay.example/xrpc/com.atproto.sync.subscribeRepos").unwrap()
    }

    #[test]
    fn saved_cursor_takes_precedence_over_initial() {
        assert_eq!(resolve_start_cursor(Some(100), Some(0)), Some(100));
        assert_eq!(resolve_start_cursor(Some(5), None), Some(5));
    }

    #[test]
    fn fresh_subscription_uses_initial_cursor() {
        assert_eq!(resolve_start_cursor(None, Some(0)), Some(0));
        assert_eq!(resolve_start_cursor(None, Some(42)), Some(42));
        assert_eq!(resolve_start_cursor(None, None), None);
    }

    #[test]
    fn append_cursor_param_emits_zero_explicitly() {
        let mut u = sample_url();
        append_cursor_param(&mut u, Some(0));
        assert_eq!(u.query(), Some("cursor=0"));
    }

    #[test]
    fn append_cursor_param_omits_when_none() {
        let mut u = sample_url();
        append_cursor_param(&mut u, None);
        assert_eq!(u.query(), None);
    }

    #[test]
    fn append_cursor_param_sets_positive_seq() {
        let mut u = sample_url();
        append_cursor_param(&mut u, Some(12345));
        assert_eq!(u.query(), Some("cursor=12345"));
    }
}

#[cfg(test)]
mod intake_tests {
    use super::{StreamEnd, drain_ready, parsed_jobs, record_enqueue};
    use crate::types::WintermuteError;
    use futures::stream::{self, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    type Read = Result<Message, &'static str>;

    fn binary(byte: u8) -> Message {
        Message::Binary(vec![byte])
    }

    fn errors(label: &str) -> u64 {
        crate::metrics::INGESTER_ERRORS_TOTAL
            .with_label_values(&[label])
            .get()
    }

    #[test]
    fn a_closed_stream_yields_no_frames() {
        let mut rest = stream::pending::<Read>();
        let (frames, end) = drain_ready(None, &mut rest, 8);
        assert!(frames.is_empty());
        assert!(matches!(end, StreamEnd::Closed));
    }

    #[test]
    fn a_failed_read_is_reported() {
        let mut rest = stream::pending::<Read>();
        let (frames, end) = drain_ready(Some(Err("reset")), &mut rest, 8);
        assert!(frames.is_empty());
        assert!(matches!(end, StreamEnd::Error("reset")));
    }

    #[test]
    fn ready_frames_are_taken_without_waiting() {
        let ready: Vec<Read> = vec![Ok(binary(2)), Ok(Message::Ping(vec![])), Ok(binary(3))];
        let mut rest = stream::iter(ready).chain(stream::pending());
        let (frames, end) = drain_ready(Some(Ok(binary(1))), &mut rest, 8);
        assert_eq!(frames, vec![vec![1], vec![2], vec![3]]);
        assert!(matches!(end, StreamEnd::Open));
    }

    #[test]
    fn a_lone_control_message_yields_no_frames() {
        let mut rest = stream::pending::<Read>();
        let (frames, end) = drain_ready(Some(Ok(Message::Pong(vec![]))), &mut rest, 8);
        assert!(frames.is_empty());
        assert!(matches!(end, StreamEnd::Open));
    }

    #[tokio::test]
    async fn the_limit_leaves_later_frames_on_the_stream() {
        let ready: Vec<Read> = vec![Ok(binary(2)), Ok(binary(3)), Ok(binary(4)), Ok(binary(5))];
        let mut rest = stream::iter(ready);
        let (frames, end) = drain_ready(Some(Ok(binary(1))), &mut rest, 3);
        assert_eq!(frames, vec![vec![1], vec![2], vec![3]]);
        assert!(matches!(end, StreamEnd::Open));
        assert_eq!(rest.next().await, Some(Ok(binary(4))));
        assert_eq!(rest.next().await, Some(Ok(binary(5))));
        assert_eq!(rest.next().await, None);
    }

    #[test]
    fn frames_before_the_end_of_the_stream_are_kept() {
        let ready: Vec<Read> = vec![Ok(binary(2))];
        let mut rest = stream::iter(ready);
        let (frames, end) = drain_ready(Some(Ok(binary(1))), &mut rest, 8);
        assert_eq!(frames, vec![vec![1], vec![2]]);
        assert!(matches!(end, StreamEnd::Closed));
    }

    #[test]
    fn frames_before_a_failed_read_are_kept() {
        let ready: Vec<Read> = vec![Ok(binary(2)), Err("reset"), Ok(binary(3))];
        let mut rest = stream::iter(ready);
        let (frames, end) = drain_ready(Some(Ok(binary(1))), &mut rest, 8);
        assert_eq!(frames, vec![vec![1], vec![2]]);
        assert!(matches!(end, StreamEnd::Error("reset")));
    }

    #[test]
    fn parsed_jobs_counts_only_failures() {
        let before = errors("parse_failed");
        assert_eq!(
            parsed_jobs(7, Ok(Vec::new())).map(|jobs| jobs.len()),
            Some(0)
        );
        assert_eq!(errors("parse_failed"), before);
        let failed = Err(WintermuteError::Other("bad car".to_owned()));
        assert!(parsed_jobs(7, failed).is_none());
        assert_eq!(errors("parse_failed"), before + 1);
    }

    #[test]
    fn record_enqueue_counts_only_failures() {
        let before = errors("enqueue_failed");
        record_enqueue(Ok(()));
        assert_eq!(errors("enqueue_failed"), before);
        record_enqueue(Err(WintermuteError::Other("queue closed".to_owned())));
        assert_eq!(errors("enqueue_failed"), before + 1);
    }
}
