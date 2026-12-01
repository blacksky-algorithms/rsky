//! Removes an actor's downstream records that a repository export no
//! longer holds, through the same deletes the firehose applies.

use super::{Provenance, Source, current_generation};
use crate::indexer::IndexerManager;
use crate::types::{IndexJob, WintermuteError, WriteAction};
use deadpool_postgres::Pool;
use std::collections::HashSet;
use std::hash::BuildHasher;

// A like row carrying a space is held outside the repository and is never a
// candidate; the column is read through jsonb so schemas without it match.
const DOWNSTREAM_URIS: &str = "\
SELECT uri FROM record WHERE did = $1 AND \"indexedAt\" < $2 \
UNION SELECT uri FROM \"like\" l WHERE creator = $1 AND \"indexedAt\" < $2 \
  AND to_jsonb(l) ->> 'space_uri' IS NULL \
UNION SELECT uri FROM repost WHERE creator = $1 AND \"indexedAt\" < $2 \
UNION SELECT uri FROM follow WHERE creator = $1 AND \"indexedAt\" < $2 \
UNION SELECT uri FROM actor_block WHERE creator = $1 AND \"indexedAt\" < $2 \
ORDER BY uri";

// Likes, reposts, follows and blocks are judged by their own tables: the
// record table holds them only when boilerplate is stored.
const DOWNSTREAM_RECORDS: &str = "\
SELECT uri, cid FROM record WHERE did = $1 AND split_part(uri, '/', 4) NOT IN \
  ('app.bsky.feed.like', 'app.bsky.feed.repost', 'app.bsky.graph.follow', 'app.bsky.graph.block') \
UNION ALL SELECT uri, cid FROM \"like\" WHERE creator = $1 \
UNION ALL SELECT uri, cid FROM repost WHERE creator = $1 \
UNION ALL SELECT uri, cid FROM follow WHERE creator = $1 \
UNION ALL SELECT uri, cid FROM actor_block WHERE creator = $1";

/// What a prune found and what it left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pruned {
    /// Downstream records the export lacks.
    pub absent: usize,
    /// Of those, the ones still downstream afterwards.
    pub remaining: usize,
}

/// The uris indexed for `did` before `cutoff` that `present` lacks.
pub async fn absent_uris<S: BuildHasher + Sync>(
    pool: &Pool,
    did: &str,
    present: &HashSet<String, S>,
    cutoff: &str,
) -> Result<Vec<String>, WintermuteError> {
    let client = pool.get().await?;
    let rows = client.query(DOWNSTREAM_URIS, &[&did, &cutoff]).await?;
    Ok(rows
        .into_iter()
        .map(|row| row.get::<_, String>(0))
        .filter(|uri| !present.contains(uri))
        .collect())
}

/// The `(uri, cid)` of every record indexed for `did`.
pub async fn indexed_records(
    pool: &Pool,
    did: &str,
) -> Result<HashSet<(String, String)>, WintermuteError> {
    let client = pool.get().await?;
    let rows = client.query(DOWNSTREAM_RECORDS, &[&did]).await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect())
}

/// Whether an export at `rev` is older than what is already indexed for `did`.
///
/// A host can serve an export that trails its own firehose; pruning against
/// one would delete records the firehose has since delivered.
pub async fn export_is_behind(pool: &Pool, did: &str, rev: &str) -> Result<bool, WintermuteError> {
    let client = pool.get().await?;
    let progress = super::progress_of(&client, did).await?;
    Ok(progress.is_some_and(|progress| progress.max_rev.as_str() > rev))
}

/// Deletes every record of `did` indexed before `cutoff` that `present` lacks.
///
/// `present` is the export's full record list at `rev`, and `cutoff` a time
/// before the export was requested: a record indexed later may have been
/// created after the export and is left alone.
pub async fn prune_absent<S: BuildHasher + Sync>(
    pool: &Pool,
    did: &str,
    present: &HashSet<String, S>,
    rev: &str,
    cutoff: &str,
    skip_boilerplate: bool,
) -> Result<Pruned, WintermuteError> {
    let absent = absent_uris(pool, did, present, cutoff).await?;
    if absent.is_empty() {
        return Ok(Pruned {
            absent: 0,
            remaining: 0,
        });
    }
    let provenance = Provenance {
        generation: current_generation(pool, did).await?,
        source: Source::Direct,
    };
    for uri in &absent {
        let job = IndexJob {
            uri: uri.clone(),
            cid: String::new(),
            action: WriteAction::Delete,
            record: None,
            indexed_at: cutoff.to_owned(),
            rev: rev.to_owned(),
            provenance: Some(provenance.clone()),
        };
        if let Err(e) = IndexerManager::process_job(pool, &job, skip_boilerplate).await {
            tracing::warn!("prune of {uri} failed: {e}");
        }
    }
    let remaining = absent_uris(pool, did, present, cutoff).await?.len();
    Ok(Pruned {
        absent: absent.len(),
        remaining,
    })
}
