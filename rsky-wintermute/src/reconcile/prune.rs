//! What is indexed for an actor, read once and compared with a repository export.
//!
//! The comparison yields the records to write and the ones to delete; the
//! deletes go through the same path the firehose uses.

use super::{Provenance, Source, current_generation};
use crate::indexer::tables::{COLLECTIONS, has_own_row, tables_for, uri_collection};
use crate::indexer::{IndexerManager, graph};
use crate::types::{IndexJob, WintermuteError, WriteAction};
use deadpool_postgres::Pool;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

/// Collections whose own table is not read: not every deployment has the
/// calendar tables, and an RSVP row is kept per subject, not per record.
const NOT_PER_RECORD: [&str; 2] = [
    "community.lexicon.calendar.event",
    "community.lexicon.calendar.rsvp",
];

/// Tables with no index on `creator`, read by the export's own uris instead.
pub(crate) const READ_BY_URI: [&str; 4] = ["thread_gate", "post_gate", "labeler", "verification"];

pub(crate) fn own_table(collection: &str) -> Option<&'static str> {
    if NOT_PER_RECORD.contains(&collection) {
        return None;
    }
    tables_for(collection).map(|tables| tables.own.name)
}

#[derive(Debug)]
struct Stored {
    cid: String,
    indexed_at: String,
}

/// What a prune found and what it left behind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Indexed records the export lacks.
    pub absent: usize,
    /// Of those, the ones still indexed afterwards.
    pub remaining: usize,
    /// Items other accounts had put on the actor's lists.
    pub evicted: usize,
}

/// How what is indexed differs from an export.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    /// Export records missing from a table they belong in, or stored with
    /// another CID.
    pub write: HashSet<String>,
    /// Indexed records the export lacks or the actor may not have, in order.
    pub delete: Vec<String>,
}

/// The records indexed for one actor.
#[derive(Debug, Default)]
pub struct Indexed {
    stored: HashMap<String, Stored>,
    /// Rows in the collections' own tables, or stored as duplicates of one.
    typed: HashMap<String, Stored>,
    /// Rows kept outside the repository, which no export can speak for.
    held: HashSet<String>,
    /// Items of lists that are not the actor's.
    disallowed: HashSet<String>,
}

impl Indexed {
    /// Reads the actor's rows; `repo` is the export's uris, which is all
    /// that is read of the tables that cannot be listed by creator.
    pub async fn load<'a>(
        pool: &Pool,
        did: &str,
        repo: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, WintermuteError> {
        // A like row carrying a space is held outside the repository; the
        // column is read through jsonb so schemas without it match.
        let mut sql = String::from(
            "SELECT uri, cid, \"indexedAt\", false, false, false FROM record WHERE did = $1",
        );
        for tables in COLLECTIONS {
            let listed = own_table(tables.collection).filter(|table| !READ_BY_URI.contains(table));
            let Some(table) = listed else {
                continue;
            };
            let held = if tables.collection == "app.bsky.feed.like" {
                "to_jsonb(t) ->> 'space_uri' IS NOT NULL"
            } else {
                "false"
            };
            let disallowed = if table == graph::LIST_ITEM.name {
                format!("NOT {}", graph::owns_list_sql("creator", "\"listUri\""))
            } else {
                "false".to_owned()
            };
            let _ = write!(
                sql,
                " UNION ALL SELECT uri, cid, \"indexedAt\", true, {held}, {disallowed} \
                 FROM {table} t WHERE creator = $1"
            );
        }
        let _ = write!(
            sql,
            " UNION ALL SELECT uri, cid, indexed_at, true, false, COALESCE(NOT {}, false) \
             FROM wintermute.graph_duplicate \
             WHERE uri >= 'at://' || $1 || '/' AND uri < 'at://' || $1 || '0'",
            graph::owns_list_sql("creator", "list")
        );
        let client = pool.get().await?;
        let mut indexed = Self::default();
        for row in client.query(&sql, &[&did]).await? {
            let uri: String = row.get(0);
            if row.get(4) {
                indexed.held.insert(uri.clone());
            }
            if row.get(5) {
                indexed.disallowed.insert(uri.clone());
            }
            let found = Stored {
                cid: row.get(1),
                indexed_at: row.get(2),
            };
            if row.get(3) {
                indexed.typed.insert(uri, found);
            } else {
                indexed.stored.insert(uri, found);
            }
        }

        let mut by_table: BTreeMap<&'static str, Vec<&str>> = BTreeMap::new();
        for uri in repo {
            let table = uri_collection(uri).as_deref().and_then(own_table);
            if let Some(table) = table.filter(|table| READ_BY_URI.contains(table)) {
                by_table.entry(table).or_default().push(uri);
            }
        }
        for (table, uris) in by_table {
            let sql = format!("SELECT uri, cid, \"indexedAt\" FROM {table} WHERE uri = ANY($1)");
            for row in client.query(&sql, &[&uris]).await? {
                let found = Stored {
                    cid: row.get(1),
                    indexed_at: row.get(2),
                };
                indexed.typed.insert(row.get(0), found);
            }
        }
        Ok(indexed)
    }

    /// Whether `uri` is in every table that should hold it.
    ///
    /// The stored record must carry `cid`. The collection's own table is
    /// written separately, and a stale row's unique key can turn that write
    /// away, so its row must be there too. Its CID is compared only where an
    /// edit replaces the row; elsewhere the row keeps the CID of the first
    /// version indexed and writing it again would change nothing.
    fn holds(&self, uri: &str, cid: &str, skip_boilerplate: bool) -> bool {
        let collection = uri_collection(uri).unwrap_or_default();
        let stored = (skip_boilerplate && crate::config::boilerplate_collection(&collection))
            || self.stored.get(uri).is_some_and(|row| row.cid == cid);
        let rkey = uri.rsplit('/').next().unwrap_or_default();
        let Some(tables) = tables_for(&collection)
            .filter(|_| own_table(&collection).is_some() && has_own_row(&collection, rkey))
        else {
            return stored;
        };
        stored
            && self
                .typed
                .get(uri)
                .is_some_and(|row| !tables.edit_replaces_own_row || row.cid == cid)
    }

    /// Compares with an export's `(uri, cid)` list.
    ///
    /// `cutoff` is a time before the export was requested: a record indexed
    /// later may have been created after the export and is never a delete.
    #[must_use]
    pub fn diff(&self, repo: &[(String, String)], cutoff: &str, skip_boilerplate: bool) -> Diff {
        let present: HashSet<&str> = repo.iter().map(|(uri, _)| uri.as_str()).collect();
        let write = repo
            .iter()
            .filter(|(uri, cid)| !self.holds(uri, cid, skip_boilerplate))
            .map(|(uri, _)| uri.clone())
            .collect();
        let mut delete: Vec<String> = self
            .stored
            .iter()
            .chain(&self.typed)
            .filter(|(uri, row)| {
                row.indexed_at.as_str() < cutoff
                    && (!present.contains(uri.as_str()) || self.disallowed.contains(*uri))
                    && !self.held.contains(*uri)
            })
            .map(|(uri, _)| uri.clone())
            .collect();
        delete.sort_unstable();
        delete.dedup();
        Diff { write, delete }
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

async fn still_indexed(pool: &Pool, uris: &[String]) -> Result<usize, WintermuteError> {
    let mut tables: Vec<&str> = uris
        .iter()
        .filter_map(|uri| uri_collection(uri).as_deref().and_then(own_table))
        .collect();
    tables.sort_unstable();
    tables.dedup();
    let mut sql = String::from(
        "SELECT uri FROM record WHERE uri = ANY($1) \
         UNION SELECT uri FROM wintermute.graph_duplicate WHERE uri = ANY($1)",
    );
    for table in tables {
        let _ = write!(sql, " UNION SELECT uri FROM {table} WHERE uri = ANY($1)");
    }
    let client = pool.get().await?;
    Ok(client.query(&sql, &[&uris]).await?.len())
}

/// Deletes the records of `did` absent from the export at `rev`, and the items other accounts put on the actor's lists.
pub async fn prune(
    pool: &Pool,
    did: &str,
    absent: &[String],
    rev: &str,
    cutoff: &str,
    skip_boilerplate: bool,
) -> Result<Pruned, WintermuteError> {
    let evicted = graph::evict_strangers(&mut pool.get().await?, did).await?;
    if absent.is_empty() {
        return Ok(Pruned {
            evicted,
            ..Pruned::default()
        });
    }
    let provenance = Provenance {
        generation: current_generation(pool, did).await?,
        source: Source::Direct,
    };
    for uri in absent {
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
    Ok(Pruned {
        absent: absent.len(),
        remaining: still_indexed(pool, absent).await?,
        evicted,
    })
}
