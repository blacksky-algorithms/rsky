//! Indexes one actor's repository straight from its host, without the queues.

use super::prune::{self, Diff, Indexed, Pruned};
use super::workflow::Export;
use super::{Provenance, Source, current_generation, progress_of};
use crate::config::{RECORD_SKIP_BOILERPLATE, ingest_collection_allowed};
use crate::indexer::IndexerManager;
use crate::types::{IndexJob, WintermuteError, WriteAction, path_uri};
use deadpool_postgres::{Client, Pool};
use rsky_identity::safe_fetch::{Redirects, SafeClient};

/// How far back an indexed record must date to be pruned: one indexed while
/// the export was on its way may be newer than it.
const PRUNE_MARGIN_SECONDS: i64 = 60;

const RECOUNT_LOCK_CLASS: i32 = 4;

#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Delete indexed records the repository no longer holds.
    pub prune: bool,
    /// Index only records missing from a table they belong in, or changed.
    pub missing_only: bool,
    /// Do nothing with an export older than what is indexed.
    pub current_only: bool,
}

/// What was known of an actor before their export was requested.
#[derive(Debug, Clone, Default)]
pub(crate) struct Known {
    pub generation: Option<i64>,
    /// The newest revision applied.
    pub rev: Option<String>,
    /// A time no record of the export was indexed before.
    pub cutoff: String,
}

impl Known {
    async fn read(pool: &Pool, did: &str) -> Result<Self, WintermuteError> {
        let cutoff =
            timestamp(chrono::Utc::now() - chrono::Duration::seconds(PRUNE_MARGIN_SECONDS));
        let generation = current_generation(pool, did).await?;
        let progress = progress_of(&pool.get().await?, did).await?;
        Ok(Self {
            generation,
            rev: progress.map(|progress| progress.max_rev),
            cutoff,
        })
    }
}

/// What indexing a repository did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub records: usize,
    pub indexed: usize,
    /// Left alone because they are already indexed.
    pub unchanged: usize,
    /// Of a kind the appview does not index.
    pub skipped: usize,
    /// Missing from the export, unreadable or not written.
    pub failed: usize,
    pub pruned: Option<Pruned>,
    /// The export is older than what is indexed, so nothing was pruned.
    pub behind: bool,
    pub rollback: Option<Rollback>,
}

impl Report {
    /// Whether what is indexed now matches the export.
    #[must_use]
    pub fn complete(&self) -> bool {
        !self.behind && self.failed == 0 && self.pruned.is_none_or(|pruned| pruned.remaining == 0)
    }
}

/// The revisions that show a host to serve a repository older than one
/// already indexed, so that only a reconciliation can tell which is right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rollback {
    pub export_rev: String,
    pub known_rev: String,
}

fn timestamp(at: chrono::DateTime<chrono::Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Fetches the repository of `did` from its host and indexes it.
pub async fn index_repo(
    pool: &Pool,
    http: &SafeClient,
    did: &str,
    options: Options,
) -> Result<Report, WintermuteError> {
    let known = Known::read(pool, did).await?;
    let host = crate::backfiller::resolve_pds(did).await?;
    let car = fetch_export(http, &host, did).await?;
    tracing::debug!("fetched {} bytes for {did} from {host}", car.len());
    index_export(pool, did, &car, &known, options).await
}

async fn fetch_export(
    http: &SafeClient,
    host: &str,
    did: &str,
) -> Result<Vec<u8>, WintermuteError> {
    let failed = |e: String| WintermuteError::Other(format!("export of {did}: {e}"));
    let url = http
        .checked(&format!("{host}/xrpc/com.atproto.sync.getRepo?did={did}"))
        .map_err(|e| failed(e.to_string()))?;
    let response = http
        .get(url, Redirects::Follow(3))
        .await
        .map_err(|e| failed(e.to_string()))?;
    if !response.status().is_success() {
        return Err(failed(response.status().to_string()));
    }
    Ok(response.bytes().await?.to_vec())
}

/// Indexes an export requested after `known` was read.
pub(crate) async fn index_export(
    pool: &Pool,
    did: &str,
    car: &[u8],
    known: &Known,
    options: Options,
) -> Result<Report, WintermuteError> {
    let skip_boilerplate = *RECORD_SKIP_BOILERPLATE;
    let export = Export::open(car, did).await?;
    let entries: Vec<(String, _)> = export
        .entries
        .iter()
        .map(|entry| (path_uri(did, &entry.key).to_string(), entry.value))
        .collect();
    let mut report = Report {
        records: entries.len(),
        // Compared with what was known beforehand, because an export is also
        // older than whatever arrived while it was on its way.
        rollback: known
            .rev
            .as_ref()
            .filter(|rev| **rev > export.rev)
            .map(|rev| Rollback {
                export_rev: export.rev.clone(),
                known_rev: rev.clone(),
            }),
        ..Report::default()
    };
    if options.prune || options.current_only {
        report.behind = prune::export_is_behind(pool, did, &export.rev).await?;
        if report.behind && options.current_only {
            return Ok(report);
        }
    }

    // One read of what is indexed, compared with the repository, decides
    // both what to delete and what to leave alone.
    let diff = if options.prune || options.missing_only {
        let listed: Vec<(String, String)> = entries
            .iter()
            .map(|(uri, cid)| (uri.clone(), cid.to_string()))
            .collect();
        Indexed::load(pool, did, listed.iter().map(|(uri, _)| uri.as_str()))
            .await?
            .diff(&listed, &known.cutoff, skip_boilerplate)
    } else {
        Diff::default()
    };

    // Pruning comes first: a stale row can hold the unique key of a record
    // the repository re-created, which only indexes once the row is gone.
    if options.prune && !report.behind {
        report.pruned = Some(
            prune::prune(
                pool,
                did,
                &diff.delete,
                &export.rev,
                &known.cutoff,
                skip_boilerplate,
            )
            .await?,
        );
    }

    let indexed_at = timestamp(chrono::Utc::now());
    for (uri, cid) in entries {
        let collection = crate::indexer::tables::uri_collection(&uri).unwrap_or_default();
        if !ingest_collection_allowed(&collection) {
            report.skipped += 1;
            continue;
        }
        if options.missing_only && !diff.write.contains(&uri) {
            report.unchanged += 1;
            continue;
        }
        let record = match export.record(cid) {
            Ok(record) => record,
            Err(e) => {
                tracing::warn!("failed to read {uri}: {e}");
                report.failed += 1;
                continue;
            }
        };
        let taken = IndexerManager::takes_record(did, &collection, &record);
        let job = IndexJob {
            uri,
            cid: cid.to_string(),
            action: WriteAction::Create,
            record: Some(record),
            indexed_at: indexed_at.clone(),
            rev: export.rev.clone(),
            provenance: Some(Provenance {
                generation: known.generation,
                source: Source::Direct,
            }),
        };
        match IndexerManager::process_job(pool, &job, skip_boilerplate).await {
            Ok(()) if taken => report.indexed += 1,
            Ok(()) => report.skipped += 1,
            Err(e) => {
                tracing::warn!("failed to index {}: {e}", job.uri);
                report.failed += 1;
            }
        }
    }
    Ok(report)
}

/// Corrects the actor's counts of posts, follows and followers.
pub async fn recount_profile(pool: &Pool, did: &str) -> Result<(), WintermuteError> {
    let mut client = pool.get().await?;
    recount_follows(&mut client, did).await?;
    client
        .execute(
            "INSERT INTO profile_agg (did, \"postsCount\") \
             SELECT $1::varchar, count(*) FROM post WHERE creator = $1::varchar \
             ON CONFLICT (did) DO UPDATE SET \"postsCount\" = EXCLUDED.\"postsCount\"",
            &[&did],
        )
        .await?;
    Ok(())
}

/// Adds what the follow counts are off by, rather than storing the count, so
/// that a follow counted meanwhile keeps its effect without anyone waiting
/// for the count. Only another recount waits, or both would add it.
async fn recount_follows(client: &mut Client, did: &str) -> Result<(), WintermuteError> {
    let txn = client.transaction().await?;
    txn.execute(
        "SELECT pg_advisory_xact_lock($1, hashtext($2))",
        &[&RECOUNT_LOCK_CLASS, &did],
    )
    .await?;
    let row = txn
        .query_one(
            "SELECT (SELECT count(*) FROM follow WHERE creator = a.did) \
                      - COALESCE(p.\"followsCount\", 0), \
                    (SELECT count(*) FROM follow WHERE \"subjectDid\" = a.did) \
                      - COALESCE(p.\"followersCount\", 0) \
             FROM (SELECT $1::varchar AS did) a LEFT JOIN profile_agg p ON p.did = a.did",
            &[&did],
        )
        .await?;
    let [follows, followers]: [i64; 2] = [row.get(0), row.get(1)];
    txn.execute(
        "INSERT INTO profile_agg AS p (did, \"followsCount\", \"followersCount\") \
         VALUES ($1, $2, $3) ON CONFLICT (did) DO UPDATE SET \
           \"followsCount\" = \
             GREATEST(COALESCE(p.\"followsCount\", 0) + EXCLUDED.\"followsCount\", 0), \
           \"followersCount\" = \
             GREATEST(COALESCE(p.\"followersCount\", 0) + EXCLUDED.\"followersCount\", 0)",
        &[&did, &follows, &followers],
    )
    .await?;
    txn.commit().await?;
    Ok(())
}
