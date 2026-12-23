use std::sync::LazyLock;
use std::time::Duration;

pub const CAPACITY_FIREHOSE: usize = 1 << 16;
pub const CAPACITY_BACKFILL: usize = 1 << 14;
pub const CAPACITY_INDEX: usize = 1 << 14;

pub const WORKERS_INGESTER: usize = 4;

// Fjall storage config - tunable via environment variables
// On high-memory servers (200GB+ RAM), these should be increased significantly
// Rule of thumb: CACHE_SIZE = 20-25% of RAM, WRITE_BUFFER_SIZE = 1-2% of RAM
pub static CACHE_SIZE: LazyLock<u64> = LazyLock::new(|| {
    std::env::var("FJALL_CACHE_SIZE_GB")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(32 * 1024 * 1024 * 1024, |gb| gb * 1024 * 1024 * 1024) // Default: 32GB
});

pub static WRITE_BUFFER_SIZE: LazyLock<u64> = LazyLock::new(|| {
    std::env::var("FJALL_WRITE_BUFFER_SIZE_GB")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(2 * 1024 * 1024 * 1024, |gb| gb * 1024 * 1024 * 1024) // Default: 2GB
});

pub const FSYNC_MS: Option<u16> = Some(1000);
pub const MEMTABLE_SIZE: u32 = 256 * 1024 * 1024; // 256MB (up from 64MB)
pub const BLOCK_SIZE: u32 = 64 * 1024;

pub const FIREHOSE_PING_INTERVAL: Duration = Duration::from_secs(30);

// Cursor save interval - like indigo/tap's cursorSaveInterval
// Saves cursor to Fjall/Postgres periodically instead of every event
// This prevents Fjall poisoning from high-frequency writes
pub static CURSOR_SAVE_INTERVAL: LazyLock<Duration> = LazyLock::new(|| {
    let secs = std::env::var("CURSOR_SAVE_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5); // Default: save cursor every 5 seconds
    Duration::from_secs(secs)
});

// Fresh-subscription start cursor: unset = live; 0 = oldest (full backfill window); N = from seq N.
pub static FIREHOSE_INITIAL_CURSOR: LazyLock<Option<i64>> = LazyLock::new(|| {
    std::env::var("FIREHOSE_INITIAL_CURSOR")
        .ok()
        .and_then(|s| s.trim().parse().ok())
});

// Indexer config - tunable via environment variables
pub static WORKERS_INDEXER: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("INDEXER_WORKERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(16) // Default: 16 concurrent index workers
});

pub static INDEXER_BATCH_SIZE: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("INDEXER_BATCH_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000) // Default: 1000 records per batch
});

// Number of parallel batch processors for backfill indexing
// Each worker dequeues and processes batches independently
// Should be tuned based on DB pool size (e.g., pool_size / 2)
pub static INDEXER_BATCH_WORKERS: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("INDEXER_BATCH_WORKERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4) // Default: 4 parallel batch workers
});

// Maximum concurrent indexer tasks for backfill processing
// Higher values can increase throughput but also increase DB connection contention
// Should be tuned based on DB pool size and available resources
pub static INDEXER_MAX_CONCURRENT: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("INDEXER_MAX_CONCURRENT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(200) // Default: 200 concurrent tasks (increased from 50)
});

// Handle resolution: revalidate handles after this duration
pub const HANDLE_REINDEX_INTERVAL_VALID: Duration = Duration::from_secs(24 * 60 * 60); // 1 day
pub const HANDLE_REINDEX_INTERVAL_INVALID: Duration = Duration::from_secs(60 * 60); // 1 hour
pub const IDENTITY_RESOLVER_TIMEOUT: Duration = Duration::from_secs(3);

// Handle resolution concurrency - process multiple handles in parallel
pub static HANDLE_RESOLUTION_CONCURRENCY: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("HANDLE_RESOLUTION_CONCURRENCY")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(50) // Default: 50 concurrent handle resolutions
});

pub static HANDLE_RESOLUTION_BATCH_SIZE: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("HANDLE_RESOLUTION_BATCH_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(500) // Default: 500 actors per batch
});

// Priority window for recently-indexed actors (resolve new actors faster)
pub const HANDLE_PRIORITY_WINDOW: Duration = Duration::from_secs(6 * 60 * 60); // 6 hours

// Backfiller config - tunable via environment variables for 15B+ record backfills
pub static WORKERS_BACKFILLER: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("BACKFILLER_WORKERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(32) // Default: 32 concurrent repo fetches
});

pub static BACKFILLER_BATCH_SIZE: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("BACKFILLER_BATCH_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000) // Default: dequeue 1000 repos per batch
});

pub static BACKFILLER_OUTPUT_HIGH_WATER_MARK: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("BACKFILLER_OUTPUT_HIGH_WATER_MARK")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000) // Default: 100k records in output queue before backpressure
});

pub static BACKFILLER_TIMEOUT_SECS: LazyLock<u64> = LazyLock::new(|| {
    std::env::var("BACKFILLER_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120) // Default: 2 minutes per repo fetch
});

#[must_use]
pub fn backfiller_timeout() -> Duration {
    Duration::from_secs(*BACKFILLER_TIMEOUT_SECS)
}

// Inline processing concurrency for firehose events
// Should be proportional to DB_POOL_SIZE to avoid excessive connection contention
/// Live indexing updates aggregates inline (`post_agg`/`profile_agg`). Set `LIVE_AGGREGATES=false`
/// to defer them (e.g. while a bulk load runs and a full recompute will follow).
pub static LIVE_AGGREGATES: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("LIVE_AGGREGATES")
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true)
});

/// On-disk size of the drained `firehose_live` partitions that triggers a
/// major compaction of their tombstones.
pub static LIVE_QUEUE_COMPACT_BYTES: LazyLock<u64> = LazyLock::new(|| {
    std::env::var("LIVE_QUEUE_COMPACT_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4 * 1024 * 1024 * 1024)
});

/// Jobs drained from the `firehose_live` queue per indexing batch.
pub static FIREHOSE_LIVE_DRAIN_BATCH: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("FIREHOSE_LIVE_DRAIN_BATCH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000)
});

/// Concurrent shards a `firehose_live` batch is split into, partitioned by repo
/// DID so per-repo ordering holds. 1 = single-shard (previous behavior).
pub static FIREHOSE_LIVE_SHARDS: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("FIREHOSE_LIVE_SHARDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| *n >= 1)
        .unwrap_or(1)
});

/// Serialize live like inserts across shards (the like index is contention-prone).
/// Set `LIVE_LIKE_SERIALIZE=false` to let shards write likes concurrently.
pub static LIVE_LIKE_SERIALIZE: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("LIVE_LIKE_SERIALIZE")
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true)
});

// Database pool size, applied PER POOL -- and pools are created per relay host and per
// labeler host, not once globally. The real ceiling is therefore
//   DB_POOL_SIZE * (relay hosts + labeler hosts)          -- ingester + labels
//   + max(DB_POOL_SIZE/4, FIREHOSE_LIVE_SHARDS * 8)       -- indexer live
//   + max(DB_POOL_SIZE/2, 10) + max(DB_POOL_SIZE/4, 5)    -- indexer backfill + labels
// With 3 relays, 3 labelers, DB_POOL_SIZE=36 and 6 live shards that is 291 connections,
// which will exhaust a server running the Postgres default max_connections. Size it
// against the host lists, not against the number of components.
pub static DB_POOL_SIZE: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("DB_POOL_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(20) // Default: 20 connections per pool
});

// Pool timeouts. deadpool leaves all three unset by default, which means a caller that
// cannot get a connection waits *forever* instead of failing: an exhausted pool surfaces
// as silently stalled indexing rather than an error, and a connection the server closed
// underneath the pool is never noticed (every pool here uses RecyclingMethod::Fast, which
// runs no validation query on checkout). Bound all three so starvation is observable.
//
// Set any of these to 0 to disable that individual timeout and restore the old
// unbounded behaviour.
const DEFAULT_DB_WAIT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_DB_CREATE_TIMEOUT_SECS: u64 = 10;
const DEFAULT_DB_RECYCLE_TIMEOUT_SECS: u64 = 10;
const DEFAULT_DB_MAX_CONNECTION_AGE_SECS: u64 = 3600;
const CONNECTION_REAPER_TICK: Duration = Duration::from_secs(5);

/// Parse a timeout given in whole seconds. An absent or unparseable value falls back to
/// `default_secs`; an explicit `0` means "no timeout" and maps to [`None`].
#[must_use]
fn parse_timeout_secs(raw: Option<&str>, default_secs: u64) -> Option<Duration> {
    let secs = raw
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(default_secs);
    if secs == 0 {
        None
    } else {
        Some(Duration::from_secs(secs))
    }
}

fn timeout_from_env(var: &str, default_secs: u64) -> Option<Duration> {
    parse_timeout_secs(std::env::var(var).ok().as_deref(), default_secs)
}

/// How long to wait for a free slot before giving up.
pub static DB_WAIT_TIMEOUT: LazyLock<Option<Duration>> =
    LazyLock::new(|| timeout_from_env("DB_WAIT_TIMEOUT_SECS", DEFAULT_DB_WAIT_TIMEOUT_SECS));

/// How long to wait for a brand-new connection to be established.
pub static DB_CREATE_TIMEOUT: LazyLock<Option<Duration>> =
    LazyLock::new(|| timeout_from_env("DB_CREATE_TIMEOUT_SECS", DEFAULT_DB_CREATE_TIMEOUT_SECS));

/// How long to wait for an existing connection to be recycled for reuse.
pub static DB_RECYCLE_TIMEOUT: LazyLock<Option<Duration>> =
    LazyLock::new(|| timeout_from_env("DB_RECYCLE_TIMEOUT_SECS", DEFAULT_DB_RECYCLE_TIMEOUT_SECS));

/// How long a pooled connection may live before it is closed and replaced; `0` disables.
/// Each connection lives up to a tenth longer than this, by a spread of its own.
///
/// Every connection carries the bulk staging temp tables, and a temp table keeps the
/// `relfrozenxid` of its last write for as long as its session lives. Autovacuum cannot
/// vacuum another session's temp tables, so a connection that stops writing to them holds
/// back the whole database's `datfrozenxid` until Postgres refuses new transaction IDs.
pub static DB_MAX_CONNECTION_AGE: LazyLock<Option<Duration>> = LazyLock::new(|| {
    timeout_from_env(
        "DB_MAX_CONNECTION_AGE_SECS",
        DEFAULT_DB_MAX_CONNECTION_AGE_SECS,
    )
});

/// Build the [`Timeouts`] every pool in this crate shares.
#[must_use]
pub fn pg_pool_timeouts() -> deadpool_postgres::Timeouts {
    deadpool_postgres::Timeouts {
        wait: *DB_WAIT_TIMEOUT,
        create: *DB_CREATE_TIMEOUT,
        recycle: *DB_RECYCLE_TIMEOUT,
    }
}

/// The single place a Postgres pool is configured. Use this instead of
/// `PoolConfig::new(size)`, which leaves every timeout unset.
#[must_use]
pub fn pg_pool_config(max_size: usize) -> deadpool_postgres::PoolConfig {
    deadpool_postgres::PoolConfig {
        max_size,
        timeouts: pg_pool_timeouts(),
        ..Default::default()
    }
}

/// Session setup run once per pooled connection, before any staging DDL.
///
/// `client_min_messages=warning` is required because the bulk indexer issues
/// `CREATE TEMP TABLE IF NOT EXISTS` for its staging tables, while pools recycle with
/// `RecyclingMethod::Fast` and so never discard them. Every batch after the first
/// therefore raises a `duplicate_table` NOTICE, which tokio-postgres logs at INFO; that
/// stream dominates the journal and collapses log retention. Setting it on the session
/// means the server never generates or transmits the notice, which a client-side log
/// filter cannot achieve.
///
/// This is a `SET` rather than a libpq `options` string on purpose. `Config::options`
/// replaces whatever the connection URL carried, and the URL is where the deployment
/// supplies `-csearch_path=...`; setting it here would silently drop the schema and
/// resolve every unqualified name against `public`.
pub const SESSION_SETUP_SQL: &str = "SET client_min_messages TO warning;";

/// Build a pool whose connections are ready for `indexer::bulk`.
///
/// The staging-table DDL runs once per connection in a `post_create` hook instead of on
/// every batch. Pools that reach those functions must be built here or they fail with
/// `undefined_table`; a pool built any other way has no staging tables.
pub fn create_pg_pool(
    database_url: &str,
    pool_config: deadpool_postgres::PoolConfig,
) -> Result<deadpool_postgres::Pool, crate::types::WintermuteError> {
    aging_pg_pool(database_url, pool_config, true)
}

/// Build a pool without staging tables, for a session kept longer than the maximum connection age: a temporary table on it would hold back the database's oldest transaction ID.
pub fn create_plain_pg_pool(
    database_url: &str,
    pool_config: deadpool_postgres::PoolConfig,
) -> Result<deadpool_postgres::Pool, crate::types::WintermuteError> {
    aging_pg_pool(database_url, pool_config, false)
}

fn aging_pg_pool(
    database_url: &str,
    pool_config: deadpool_postgres::PoolConfig,
    staging: bool,
) -> Result<deadpool_postgres::Pool, crate::types::WintermuteError> {
    let max_age = *DB_MAX_CONNECTION_AGE;
    let pool = build_pg_pool(database_url, pool_config, max_age, staging)?;
    if let Some(max_age) = max_age {
        drop(spawn_connection_reaper(&pool, max_age));
    }
    Ok(pool)
}

/// Up to a tenth of `max_age`, so connections opened together do not all reconnect, and
/// rerun their session setup, in the same moment.
fn max_age_spread(seed: u64, max_age: Duration) -> Duration {
    let thousandths = u32::try_from(seed % 1000).unwrap_or_default();
    max_age / 10_000 * thousandths
}

fn past_max_age(metrics: &deadpool_postgres::Metrics, max_age: Option<Duration>) -> bool {
    use std::hash::{Hash, Hasher};

    max_age.is_some_and(|max_age| {
        let mut created = std::hash::DefaultHasher::new();
        metrics.created.hash(&mut created);
        metrics.age() >= max_age.saturating_add(max_age_spread(created.finish(), max_age))
    })
}

/// Close idle connections past `max_age`. The checkout hook only sees connections that are
/// handed out again, so a pool that goes quiet needs this sweep.
fn spawn_connection_reaper(
    pool: &deadpool_postgres::Pool,
    max_age: Duration,
) -> std::thread::JoinHandle<()> {
    let pool = pool.weak();
    let tick = max_age.min(CONNECTION_REAPER_TICK);
    std::thread::spawn(move || {
        while let Some(pool) = pool.upgrade() {
            let closed = pool
                .retain(|_, metrics| !past_max_age(&metrics, Some(max_age)))
                .removed
                .len();
            drop(pool);
            if closed > 0 {
                tracing::debug!(closed, "closed idle connections past their maximum age");
            }
            std::thread::sleep(tick);
        }
    })
}

fn build_pg_pool(
    database_url: &str,
    pool_config: deadpool_postgres::PoolConfig,
    max_age: Option<Duration>,
    staging: bool,
) -> Result<deadpool_postgres::Pool, crate::types::WintermuteError> {
    use crate::types::WintermuteError;

    let mut cfg = deadpool_postgres::Config::new();
    cfg.url = Some(database_url.to_owned());
    cfg.manager = Some(deadpool_postgres::ManagerConfig {
        recycling_method: deadpool_postgres::RecyclingMethod::Fast,
    });
    cfg.pool = Some(pool_config);

    cfg.builder(deadpool_postgres::tokio_postgres::NoTls)
        .map_err(|e| WintermuteError::Other(format!("pool config invalid: {e}")))?
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .pre_recycle(deadpool_postgres::Hook::sync_fn(move |_, metrics| {
            if past_max_age(metrics, max_age) {
                tracing::debug!("closing a pooled connection past its maximum age");
                return Err(deadpool_postgres::HookError::message(
                    "connection past its maximum age",
                ));
            }
            Ok(())
        }))
        .post_recycle(deadpool_postgres::Hook::async_fn(|client, _| {
            Box::pin(async move {
                client
                    .batch_execute("SELECT pg_advisory_unlock_all()")
                    .await
                    .map_err(|e| {
                        deadpool_postgres::HookError::message(format!(
                            "advisory unlock failed: {e}"
                        ))
                    })?;
                Ok(())
            })
        }))
        .post_create(deadpool_postgres::Hook::async_fn(move |client, _| {
            Box::pin(async move {
                let staging = if staging {
                    crate::indexer::bulk::BULK_STAGING_DDL
                } else {
                    ""
                };
                client
                    .batch_execute(&format!("{SESSION_SETUP_SQL}{staging}"))
                    .await
                    .map_err(|e| {
                        deadpool_postgres::HookError::message(format!(
                            "bulk staging DDL failed: {e}"
                        ))
                    })?;
                client
                    .batch_execute(crate::reconcile::SCHEMA_DDL)
                    .await
                    .map_err(|e| {
                        deadpool_postgres::HookError::message(format!(
                            "reconciliation schema DDL failed: {e}"
                        ))
                    })?;
                Ok(())
            })
        }))
        .build()
        .map_err(|e| WintermuteError::Other(format!("pool creation failed: {e}")))
}

// Backfiller direct write mode - bypass Fjall queue and write directly to PostgreSQL
// This eliminates the Fjall dequeue bottleneck (~3.5s per batch) for backfill operations
pub static BACKFILLER_DIRECT_WRITE: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("BACKFILLER_DIRECT_WRITE")
        .ok()
        .is_none_or(|s| s == "true" || s == "1") // Default: enabled (bypass Fjall)
});

// Backfiller DB pool size - separate from main pool for direct write mode
pub static BACKFILLER_DB_POOL_SIZE: LazyLock<usize> = LazyLock::new(|| {
    std::env::var("BACKFILLER_DB_POOL_SIZE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(32) // Default: 32 connections for backfiller (matches worker count)
});

/// Stop writing like/follow/repost/block rows to the record table once the
/// dataplane synthesizes those records from the typed tables.
pub static RECORD_SKIP_BOILERPLATE: LazyLock<bool> = LazyLock::new(|| {
    std::env::var("RECORD_SKIP_BOILERPLATE")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false)
});

#[must_use]
pub fn boilerplate_collection(collection: &str) -> bool {
    matches!(
        collection,
        "app.bsky.feed.like"
            | "app.bsky.feed.repost"
            | "app.bsky.graph.follow"
            | "app.bsky.graph.block"
    )
}

// Comma-separated NSID prefixes (e.g. "app.bsky.,chat.bsky.,site.standard.") allowed in the record store. Empty = unset.
pub static RECORD_COLLECTION_ALLOWLIST: LazyLock<Vec<String>> = LazyLock::new(|| {
    std::env::var("RECORD_COLLECTION_ALLOWLIST")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default()
});

const LEGACY_INGEST_PREFIXES: [&str; 2] = ["app.bsky.", "chat.bsky."];

fn record_allowed(allow: &[String], collection: &str) -> bool {
    allow.is_empty() || allow.iter().any(|p| collection.starts_with(p.as_str()))
}

fn ingest_allowed(allow: &[String], collection: &str) -> bool {
    if allow.is_empty() {
        LEGACY_INGEST_PREFIXES
            .iter()
            .any(|p| collection.starts_with(p))
    } else {
        allow.iter().any(|p| collection.starts_with(p.as_str()))
    }
}

// Live indexer: unset allowlist allows all collections.
#[must_use]
pub fn record_collection_allowed(collection: &str) -> bool {
    record_allowed(&RECORD_COLLECTION_ALLOWLIST, collection)
}

// Backfiller/direct-index: unset allowlist falls back to the legacy bsky/chat filter.
#[must_use]
pub fn ingest_collection_allowed(collection: &str) -> bool {
    ingest_allowed(&RECORD_COLLECTION_ALLOWLIST, collection)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefixes(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn record_allowed_empty_allows_everything() {
        let allow: Vec<String> = Vec::new();
        assert!(record_allowed(&allow, "app.bsky.feed.post"));
        assert!(record_allowed(&allow, "com.whtwnd.blog.entry"));
    }

    #[test]
    fn record_allowed_filters_by_prefix() {
        let allow = prefixes(&["app.bsky.", "chat.bsky.", "site.standard."]);
        assert!(record_allowed(&allow, "app.bsky.feed.post"));
        assert!(record_allowed(&allow, "chat.bsky.actor.declaration"));
        assert!(record_allowed(&allow, "site.standard.profile"));
        assert!(!record_allowed(&allow, "com.whtwnd.blog.entry"));
        assert!(!record_allowed(&allow, "app.popsky.feed.post"));
    }

    #[test]
    fn ingest_allowed_empty_uses_legacy_bsky_chat() {
        let allow: Vec<String> = Vec::new();
        assert!(ingest_allowed(&allow, "app.bsky.feed.post"));
        assert!(ingest_allowed(&allow, "chat.bsky.actor.declaration"));
        assert!(!ingest_allowed(&allow, "site.standard.profile"));
        assert!(!ingest_allowed(&allow, "com.whtwnd.blog.entry"));
    }

    #[test]
    fn ingest_allowed_uses_configured_allowlist_when_set() {
        let allow = prefixes(&["app.bsky.", "chat.bsky.", "site.standard."]);
        assert!(ingest_allowed(&allow, "site.standard.profile"));
        assert!(ingest_allowed(&allow, "app.bsky.feed.post"));
        assert!(!ingest_allowed(&allow, "com.whtwnd.blog.entry"));
    }

    #[test]
    fn public_wrappers_use_env_allowlist() {
        // Unset in the test process: live allows all, ingest uses legacy filter.
        assert!(record_collection_allowed("com.whtwnd.blog.entry"));
        assert!(ingest_collection_allowed("app.bsky.feed.post"));
        assert!(!ingest_collection_allowed("com.whtwnd.blog.entry"));
    }

    #[test]
    fn timeout_absent_uses_default() {
        assert_eq!(parse_timeout_secs(None, 30), Some(Duration::from_secs(30)));
    }

    #[test]
    fn timeout_parses_explicit_value() {
        assert_eq!(
            parse_timeout_secs(Some("45"), 30),
            Some(Duration::from_secs(45))
        );
    }

    #[test]
    fn timeout_zero_disables() {
        // 0 is the documented escape hatch back to deadpool's unbounded behaviour.
        assert_eq!(parse_timeout_secs(Some("0"), 30), None);
    }

    #[test]
    fn timeout_unparseable_falls_back_to_default() {
        assert_eq!(
            parse_timeout_secs(Some("banana"), 30),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            parse_timeout_secs(Some(""), 7),
            Some(Duration::from_secs(7))
        );
        // Negative values do not parse as u64, so they fall back rather than wrapping.
        assert_eq!(
            parse_timeout_secs(Some("-5"), 7),
            Some(Duration::from_secs(7))
        );
    }

    #[test]
    fn timeout_trims_surrounding_whitespace() {
        assert_eq!(
            parse_timeout_secs(Some("  12\n"), 30),
            Some(Duration::from_secs(12))
        );
    }

    #[test]
    fn timeout_default_of_zero_stays_disabled() {
        assert_eq!(parse_timeout_secs(None, 0), None);
    }

    #[test]
    fn timeout_from_env_reads_the_named_var() {
        // Unset in the test process, so this exercises the fallback path.
        assert_eq!(
            timeout_from_env("RSKY_WINTERMUTE_TIMEOUT_VAR_THAT_IS_NOT_SET", 11),
            Some(Duration::from_secs(11))
        );
    }

    #[test]
    fn pool_timeouts_bound_all_three_by_default() {
        // The whole point of the helper: none of these may be None by default, or a
        // starved pool waits forever instead of erroring.
        let t = pg_pool_timeouts();
        assert_eq!(
            t.wait,
            Some(Duration::from_secs(DEFAULT_DB_WAIT_TIMEOUT_SECS))
        );
        assert_eq!(
            t.create,
            Some(Duration::from_secs(DEFAULT_DB_CREATE_TIMEOUT_SECS))
        );
        assert_eq!(
            t.recycle,
            Some(Duration::from_secs(DEFAULT_DB_RECYCLE_TIMEOUT_SECS))
        );
    }

    #[test]
    fn pool_config_carries_size_and_timeouts() {
        let cfg = pg_pool_config(12);
        assert_eq!(cfg.max_size, 12);
        assert_eq!(cfg.timeouts.wait, pg_pool_timeouts().wait);
        assert_eq!(cfg.timeouts.create, pg_pool_timeouts().create);
        assert_eq!(cfg.timeouts.recycle, pg_pool_timeouts().recycle);
    }

    #[test]
    fn session_setup_sets_client_min_messages() {
        assert!(SESSION_SETUP_SQL.contains("client_min_messages"));
        assert!(SESSION_SETUP_SQL.trim_end().ends_with(';'));
    }

    #[test]
    fn session_setup_does_not_touch_search_path() {
        // Config::options replaces what the URL carried, and the URL is where the
        // deployment supplies -csearch_path. This must never move back there.
        assert!(!SESSION_SETUP_SQL.contains("search_path"));
    }

    const LOCAL_TEST_DATABASE_URL: &str = "postgresql://postgres:postgres@localhost:5432/bsky_test";

    fn test_database_url() -> String {
        std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_TEST_DATABASE_URL.to_owned())
    }

    fn test_pool(max_size: usize, max_age: Option<Duration>) -> deadpool_postgres::Pool {
        build_pg_pool(
            &test_database_url(),
            pg_pool_config(max_size),
            max_age,
            true,
        )
        .expect("test pool builds")
    }

    async fn temporary_tables(client: &deadpool_postgres::Client) -> i64 {
        let held = "SELECT count(*) FROM pg_class WHERE relnamespace = pg_my_temp_schema()";
        client.query_one(held, &[]).await.unwrap().get(0)
    }

    #[tokio::test]
    async fn only_a_staging_pool_gives_its_connections_temporary_tables() {
        let config = || pg_pool_config(1);
        let staging = create_pg_pool(&test_database_url(), config()).unwrap();
        assert!(temporary_tables(&staging.get().await.unwrap()).await > 0);

        let plain = create_plain_pg_pool(&test_database_url(), config()).unwrap();
        let plain = plain.get().await.unwrap();
        assert_eq!(temporary_tables(&plain).await, 0);
        // The rest of the session setup, which the schema DDL follows, still runs on it.
        let level = plain.query_one("SHOW client_min_messages", &[]);
        assert_eq!(level.await.unwrap().get::<_, String>(0), "warning");
    }

    async fn checkouts_survived(pool: &deadpool_postgres::Pool) -> usize {
        let client = pool.get().await.unwrap();
        deadpool_postgres::Client::metrics(&client).recycle_count
    }

    fn metrics_aged(age: Duration) -> deadpool_postgres::Metrics {
        deadpool_postgres::Metrics {
            created: std::time::Instant::now().checked_sub(age).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn max_connection_age_is_bounded_by_default() {
        assert_eq!(
            *DB_MAX_CONNECTION_AGE,
            Some(Duration::from_secs(DEFAULT_DB_MAX_CONNECTION_AGE_SECS))
        );
    }

    #[test]
    fn a_connection_is_past_its_maximum_age_only_once_it_has_lived_that_long() {
        let max_age = Duration::from_secs(60);
        assert!(!past_max_age(&metrics_aged(Duration::ZERO), Some(max_age)));
        assert!(!past_max_age(
            &metrics_aged(max_age - Duration::from_secs(1)),
            Some(max_age)
        ));
        assert!(past_max_age(
            &metrics_aged(max_age * 11 / 10),
            Some(max_age)
        ));
        assert!(past_max_age(&metrics_aged(max_age * 2), Some(max_age)));
    }

    #[test]
    fn the_maximum_age_spread_stays_under_a_tenth() {
        let max_age = Duration::from_secs(1000);
        assert_eq!(max_age_spread(0, max_age), Duration::ZERO);
        assert_eq!(max_age_spread(500, max_age), Duration::from_secs(50));
        assert_eq!(max_age_spread(999, max_age), Duration::from_millis(99_900));
        assert_eq!(max_age_spread(1000, max_age), Duration::ZERO);
        assert_eq!(
            max_age_spread(u64::MAX, max_age),
            Duration::from_millis(61_500)
        );
    }

    #[test]
    fn the_largest_maximum_age_never_expires_a_connection() {
        assert_eq!(
            max_age_spread(999, Duration::MAX),
            Duration::MAX / 10_000 * 999
        );
        for max_age in [Duration::MAX, Duration::from_secs(u64::MAX)] {
            assert!(!past_max_age(
                &metrics_aged(Duration::from_secs(60)),
                Some(max_age)
            ));
        }
    }

    #[tokio::test]
    async fn the_largest_maximum_age_keeps_connections() {
        let max_age = Duration::from_secs(u64::MAX);
        let pool = test_pool(1, Some(max_age));
        assert_eq!(checkouts_survived(&pool).await, 0);
        assert_eq!(checkouts_survived(&pool).await, 1);
        let swept = pool.retain(|_, metrics| !past_max_age(&metrics, Some(max_age)));
        assert!(swept.removed.is_empty());
    }

    #[test]
    fn a_connection_never_ages_out_when_the_maximum_age_is_disabled() {
        assert!(!past_max_age(&metrics_aged(Duration::from_secs(60)), None));
    }

    #[tokio::test]
    async fn a_connection_within_its_maximum_age_is_reused() {
        for max_age in [None, Some(Duration::from_secs(3600))] {
            let pool = test_pool(1, max_age);
            assert_eq!(checkouts_survived(&pool).await, 0);
            assert_eq!(checkouts_survived(&pool).await, 1);
        }
    }

    #[tokio::test]
    async fn a_connection_past_its_maximum_age_is_replaced_on_checkout() {
        let max_age = Duration::from_millis(50);
        let pool = test_pool(1, Some(max_age));
        assert_eq!(checkouts_survived(&pool).await, 0);
        tokio::time::sleep(max_age * 2).await;
        assert_eq!(checkouts_survived(&pool).await, 0);
        assert_eq!(pool.status().size, 1);
    }

    #[tokio::test]
    async fn a_replacement_connection_has_its_own_staging_tables() {
        let max_age = Duration::from_millis(50);
        let pool = test_pool(1, Some(max_age));
        drop(pool.get().await.unwrap());
        tokio::time::sleep(max_age * 2).await;
        pool.get()
            .await
            .unwrap()
            .batch_execute("TRUNCATE _bulk_actor")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_reaper_closes_idle_connections_past_their_maximum_age() {
        let max_age = Duration::from_millis(50);
        let pool = test_pool(2, Some(max_age));
        drop(pool.get().await.unwrap());
        assert_eq!(pool.status().size, 1);

        let reaper = spawn_connection_reaper(&pool, max_age);
        tokio::time::timeout(Duration::from_secs(30), async {
            while pool.status().size > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the idle connection is closed");

        drop(pool);
        tokio::task::spawn_blocking(move || reaper.join())
            .await
            .unwrap()
            .expect("the reaper stops once its pool is gone");
    }

    #[tokio::test]
    async fn the_reaper_leaves_a_checked_out_connection_alone() {
        let max_age = Duration::from_millis(50);
        let pool = test_pool(1, Some(max_age));
        let client = pool.get().await.unwrap();
        let reaper = spawn_connection_reaper(&pool, max_age);
        tokio::time::sleep(max_age * 4).await;
        client.batch_execute("SELECT 1").await.unwrap();
        assert_eq!(pool.status().size, 1);

        drop(client);
        drop(pool);
        tokio::task::spawn_blocking(move || reaper.join())
            .await
            .unwrap()
            .expect("the reaper stops once its pool is gone");
    }
}
