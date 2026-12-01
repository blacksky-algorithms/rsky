//! What is indexed for an actor, read once.
//!
//! From it a prune removes the records a repository export no longer holds,
//! through the same deletes the firehose applies, and an index pass skips the
//! records that need no write.

use super::{Provenance, Source, current_generation};
use crate::indexer::IndexerManager;
use crate::types::{IndexJob, WintermuteError, WriteAction};
use deadpool_postgres::Pool;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::BuildHasher;

/// Collections indexed one row per record into a table of their own.
///
/// The calendar tables are left out: they keep one row per subject, replaced
/// by whichever record is indexed last, so a row there says nothing about a
/// single record.
pub const TYPED_TABLES: [(&str, &str); 15] = [
    ("app.bsky.actor.profile", "profile"),
    ("app.bsky.feed.generator", "feed_generator"),
    ("app.bsky.feed.like", "like"),
    ("app.bsky.feed.post", "post"),
    ("app.bsky.feed.postgate", "post_gate"),
    ("app.bsky.feed.repost", "repost"),
    ("app.bsky.feed.threadgate", "thread_gate"),
    ("app.bsky.graph.block", "actor_block"),
    ("app.bsky.graph.follow", "follow"),
    ("app.bsky.graph.list", "list"),
    ("app.bsky.graph.listblock", "list_block"),
    ("app.bsky.graph.listitem", "list_item"),
    ("app.bsky.graph.starterpack", "starter_pack"),
    ("app.bsky.graph.verification", "verification"),
    ("app.bsky.labeler.service", "labeler"),
];

fn has_typed_table(collection: &str) -> bool {
    TYPED_TABLES.iter().any(|(typed, _)| *typed == collection)
}

fn collection_of(uri: &str) -> &str {
    uri.split('/').nth(3).unwrap_or_default()
}

#[derive(Debug)]
struct Row {
    cid: String,
    indexed_at: String,
}

/// What a prune found and what it left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pruned {
    /// Indexed records the export lacks.
    pub absent: usize,
    /// Of those, the ones still indexed afterwards.
    pub remaining: usize,
}

/// Every record indexed for one actor.
#[derive(Debug, Default)]
pub struct Indexed {
    stored: HashMap<String, Row>,
    typed: HashMap<String, Row>,
    /// Rows kept outside the repository, which no export can speak for.
    held: HashSet<String>,
}

impl Indexed {
    pub async fn load(pool: &Pool, did: &str) -> Result<Self, WintermuteError> {
        // A like row carrying a space is held outside the repository; the
        // column is read through jsonb so schemas without it match.
        let mut sql =
            String::from("SELECT uri, cid, \"indexedAt\", false, false FROM record WHERE did = $1");
        for (_, table) in TYPED_TABLES {
            let held = if table == "like" {
                "to_jsonb(t) ->> 'space_uri' IS NOT NULL"
            } else {
                "false"
            };
            let _ = write!(
                sql,
                " UNION ALL SELECT uri, cid, \"indexedAt\", true, {held} \
                 FROM \"{table}\" t WHERE creator = $1"
            );
        }
        let client = pool.get().await?;
        let mut indexed = Self::default();
        for row in client.query(&sql, &[&did]).await? {
            let uri: String = row.get(0);
            let entry = Row {
                cid: row.get(1),
                indexed_at: row.get(2),
            };
            if row.get(4) {
                indexed.held.insert(uri.clone());
            }
            if row.get(3) {
                indexed.typed.insert(uri, entry);
            } else {
                indexed.stored.insert(uri, entry);
            }
        }
        Ok(indexed)
    }

    /// Whether `uri` is indexed with `cid` in every table that should hold it.
    ///
    /// A record row alone does not count for a collection with a table of
    /// its own: the two are written separately, and the typed write is the
    /// one a stale row's unique key turns away.
    #[must_use]
    pub fn holds(&self, uri: &str, cid: &str, skip_boilerplate: bool) -> bool {
        let collection = collection_of(uri);
        let same = |rows: &HashMap<String, Row>| rows.get(uri).is_some_and(|row| row.cid == cid);
        let stored = (skip_boilerplate && crate::config::boilerplate_collection(collection))
            || same(&self.stored);
        stored && (!has_typed_table(collection) || same(&self.typed))
    }

    /// The uris indexed before `cutoff` that `present` lacks, in order.
    #[must_use]
    pub fn absent<S: BuildHasher>(
        &self,
        present: &HashSet<String, S>,
        cutoff: &str,
    ) -> Vec<String> {
        let mut uris: Vec<String> = self
            .stored
            .iter()
            .chain(&self.typed)
            .filter(|(uri, row)| {
                row.indexed_at.as_str() < cutoff
                    && !present.contains(*uri)
                    && !self.held.contains(*uri)
            })
            .map(|(uri, _)| uri.clone())
            .collect();
        uris.sort_unstable();
        uris.dedup();
        uris
    }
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

/// Deletes every record in `indexed` from before `cutoff` that `present` lacks.
///
/// `present` is the export's full record list at `rev`, and `cutoff` a time
/// before the export was requested: a record indexed later may have been
/// created after the export and is left alone.
pub async fn prune_absent<S: BuildHasher + Sync>(
    pool: &Pool,
    did: &str,
    indexed: &Indexed,
    present: &HashSet<String, S>,
    rev: &str,
    cutoff: &str,
    skip_boilerplate: bool,
) -> Result<Pruned, WintermuteError> {
    let absent = indexed.absent(present, cutoff);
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
    let remaining = Indexed::load(pool, did)
        .await?
        .absent(present, cutoff)
        .len();
    Ok(Pruned {
        absent: absent.len(),
        remaining,
    })
}
