//! Indexes one actor's repository straight from its host, without the queues.

use super::prune::{self, Diff, Indexed, Pruned};
use super::workflow::Export;
use super::{Provenance, Source, current_generation};
use crate::config::{RECORD_SKIP_BOILERPLATE, ingest_collection_allowed};
use crate::indexer::IndexerManager;
use crate::types::{IndexJob, WintermuteError, WriteAction, checked_path_uri};
use deadpool_postgres::Pool;
use rsky_identity::safe_fetch::{Redirects, SafeClient};

/// How far back an indexed record must date to be pruned: one indexed while
/// the export was on its way may be newer than it.
const PRUNE_MARGIN_SECONDS: i64 = 60;

#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Delete indexed records the repository no longer holds.
    pub prune: bool,
    /// Index only records missing from a table they belong in, or changed.
    pub missing_only: bool,
}

/// What indexing a repository did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub records: usize,
    pub indexed: usize,
    /// Left alone because they are already indexed.
    pub unchanged: usize,
    /// Not of an indexed collection, or unreadable.
    pub skipped: usize,
    pub failed: usize,
    pub pruned: Option<Pruned>,
    /// The export is older than what is indexed, so nothing was pruned.
    pub behind: bool,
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
    let cutoff = timestamp(chrono::Utc::now() - chrono::Duration::seconds(PRUNE_MARGIN_SECONDS));
    // Read before the export, as whatever supersedes it would be.
    let generation = current_generation(pool, did).await?;
    let host = crate::backfiller::resolve_pds(did).await?;
    let car = fetch_export(http, &host, did).await?;
    tracing::debug!("fetched {} bytes for {did} from {host}", car.len());
    index_export(pool, did, &car, generation, &cutoff, options).await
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

/// Indexes an export requested after `cutoff`.
pub(crate) async fn index_export(
    pool: &Pool,
    did: &str,
    car: &[u8],
    generation: Option<i64>,
    cutoff: &str,
    options: Options,
) -> Result<Report, WintermuteError> {
    let skip_boilerplate = *RECORD_SKIP_BOILERPLATE;
    let export = Export::open(car, did).await?;
    let entries: Vec<(Option<String>, _)> = export
        .entries
        .iter()
        .map(|entry| {
            let uri = checked_path_uri(did, &entry.key);
            (uri.map(|uri| uri.to_string()), entry.value)
        })
        .collect();
    let mut report = Report {
        records: entries.len(),
        ..Report::default()
    };

    // One read of what is indexed, compared with the repository, decides
    // both what to delete and what to leave alone.
    let diff = if options.prune || options.missing_only {
        let listed: Vec<(String, String)> = entries
            .iter()
            .filter_map(|(uri, cid)| Some((uri.clone()?, cid.to_string())))
            .collect();
        Indexed::load(pool, did, listed.iter().map(|(uri, _)| uri.as_str()))
            .await?
            .diff(&listed, cutoff, skip_boilerplate)
    } else {
        Diff::default()
    };

    // Pruning comes first: a stale row can hold the unique key of a record
    // the repository re-created, which only indexes once the row is gone.
    if options.prune {
        report.behind = prune::export_is_behind(pool, did, &export.rev).await?;
        if !report.behind {
            report.pruned = Some(
                prune::prune(
                    pool,
                    did,
                    &diff.delete,
                    &export.rev,
                    cutoff,
                    skip_boilerplate,
                )
                .await?,
            );
        }
    }

    let indexed_at = timestamp(chrono::Utc::now());
    for (uri, cid) in entries {
        let Some(uri) = uri else {
            report.skipped += 1;
            continue;
        };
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
                tracing::warn!("skipping {uri}: {e}");
                report.skipped += 1;
                continue;
            }
        };
        let job = IndexJob {
            uri,
            cid: cid.to_string(),
            action: WriteAction::Create,
            record: Some(record),
            indexed_at: indexed_at.clone(),
            rev: export.rev.clone(),
            provenance: Some(Provenance {
                generation,
                source: Source::Direct,
            }),
        };
        match IndexerManager::process_job(pool, &job, skip_boilerplate).await {
            Ok(()) => report.indexed += 1,
            Err(e) => {
                tracing::warn!("failed to index {}: {e}", job.uri);
                report.failed += 1;
            }
        }
    }
    Ok(report)
}

/// Counts the actor's posts, follows and followers afresh.
pub async fn recount_profile(pool: &Pool, did: &str) -> Result<(), WintermuteError> {
    let client = pool.get().await?;
    for (column, counted) in [
        ("postsCount", "post WHERE creator"),
        ("followsCount", "follow WHERE creator"),
        ("followersCount", "follow WHERE \"subjectDid\""),
    ] {
        client
            .execute(
                &format!(
                    "INSERT INTO profile_agg (did, \"{column}\") \
                     SELECT $1::varchar, COUNT(*) FROM {counted} = $1::varchar \
                     ON CONFLICT (did) DO UPDATE SET \"{column}\" = EXCLUDED.\"{column}\""
                ),
                &[&did],
            )
            .await?;
    }
    Ok(())
}
