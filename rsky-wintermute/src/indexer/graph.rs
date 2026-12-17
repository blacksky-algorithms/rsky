//! Writes to the tables that say who follows, blocks and lists whom.
//!
//! An edit replaces its row, and nothing older than the last edit or delete
//! of an address is applied. `wintermute.graph_revision` keeps that revision
//! for every address edited or deleted.
//!
//! Limit: a record only ever created has no revision, so where an address is
//! deleted and created again, a missed or late event can leave the wrong one.
//!
//! One record is indexed per relationship. Others that say the same are kept
//! in `wintermute.graph_duplicate`, and one takes over when the indexed
//! record is deleted or edited to say something else.
//!
//! A list holds only what its owner put on it: an item in another author's
//! repository is not indexed.

use crate::types::WintermuteError;
use deadpool_postgres::{Client, Transaction};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use tokio_postgres::Row;

const GRAPH_LOCK_CLASS: i32 = 2;

/// One of the four graph tables.
#[derive(Debug, PartialEq, Eq)]
pub struct GraphTable {
    pub collection: &'static str,
    pub name: &'static str,
    /// The column that is unique together with the subject.
    holder: &'static str,
    subject: &'static str,
    /// Columns only this table has, each with the write it is filled from.
    extra: &'static [(&'static str, &'static str)],
    /// Whether a row is a follow, which `profile_agg` counts.
    counted: bool,
}

pub const FOLLOW: GraphTable = GraphTable {
    collection: "app.bsky.graph.follow",
    name: "follow",
    holder: "creator",
    subject: "\"subjectDid\"",
    extra: &[("via", "via"), ("\"viaCid\"", "via_cid")],
    counted: true,
};

pub const BLOCK: GraphTable = GraphTable {
    collection: "app.bsky.graph.block",
    name: "actor_block",
    holder: "creator",
    subject: "\"subjectDid\"",
    extra: &[],
    counted: false,
};

pub const LIST_ITEM: GraphTable = GraphTable {
    collection: "app.bsky.graph.listitem",
    name: "list_item",
    holder: "\"listUri\"",
    subject: "\"subjectDid\"",
    extra: &[("\"listUri\"", "list")],
    counted: false,
};

pub const LIST_BLOCK: GraphTable = GraphTable {
    collection: "app.bsky.graph.listblock",
    name: "list_block",
    holder: "creator",
    subject: "\"subjectUri\"",
    extra: &[],
    counted: false,
};

pub const TABLES: [&GraphTable; 4] = [&FOLLOW, &BLOCK, &LIST_ITEM, &LIST_BLOCK];

impl GraphTable {
    /// An insert of the rows of `source`, less any whose relationship another
    /// record holds.
    fn insert_from(&self, source: &str) -> String {
        let mut columns = String::new();
        let mut values = String::new();
        for (column, value) in self.extra {
            columns = format!("{columns}, {column}");
            values = format!("{values}, s.{value}");
        }
        format!(
            "INSERT INTO {name} (uri, cid, creator, {subject}, \"createdAt\", \"indexedAt\"{columns}) \
             SELECT s.uri, s.cid, s.creator, s.subject, s.created_at, s.indexed_at{values} \
             FROM {source} ON CONFLICT DO NOTHING",
            name = self.name,
            subject = self.subject,
        )
    }
}

/// The graph table `collection` is indexed into, if it is a graph collection.
#[must_use]
pub fn graph_table(collection: &str) -> Option<&'static GraphTable> {
    TABLES
        .into_iter()
        .find(|table| table.collection == collection)
}

/// Whether `list` is in the repository of `did`.
#[must_use]
pub fn owns_list(did: &str, list: &str) -> bool {
    list.strip_prefix("at://")
        .and_then(|rest| rest.strip_prefix(did))
        .is_some_and(|rest| rest.starts_with('/'))
}

/// [`owns_list`] for two SQL expressions.
#[must_use]
pub fn owns_list_sql(did: &str, list: &str) -> String {
    format!("starts_with({list}, 'at://' || {did} || '/')")
}

/// One created or edited graph record.
#[derive(Debug, Clone, Default)]
pub struct GraphWrite {
    pub uri: String,
    pub cid: String,
    pub creator: String,
    pub subject: String,
    pub list: Option<String>,
    pub via: Option<String>,
    pub via_cid: Option<String>,
    pub created_at: String,
    pub indexed_at: String,
    pub rev: String,
    /// The write is an edit, whose revision is kept.
    pub edited: bool,
    /// The write was read from a repository export.
    pub exported: bool,
    /// The record's JSON where the `record` table also holds it.
    pub json: Option<String>,
}

/// What a table has one row for: whom or what the subject is pointed at by,
/// which is a list for its items and the author for the rest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Relationship {
    holder: String,
    subject: String,
}

impl GraphWrite {
    fn relationship(&self) -> Relationship {
        Relationship {
            holder: self.list.as_ref().unwrap_or(&self.creator).clone(),
            subject: self.subject.clone(),
        }
    }

    fn belongs(&self) -> bool {
        self.list
            .as_ref()
            .is_none_or(|list| owns_list(&self.creator, list))
    }
}

/// One deleted graph record.
#[derive(Debug, Clone)]
pub struct GraphDelete {
    pub uri: String,
    pub creator: String,
    pub rev: String,
}

/// How a batch is applied.
#[derive(Debug, Clone, Copy)]
pub struct Mode {
    /// Move follower counts with the rows.
    pub count: bool,
    /// Apply whatever the revisions say, for a reconciliation.
    pub force: bool,
}

/// What became of a batch of writes.
#[derive(Debug, Default)]
pub struct Written {
    /// Addresses whose row is new or was replaced.
    pub changed: HashSet<String>,
    /// Addresses already past the revision offered.
    pub refused: HashSet<String>,
}

/// What is stored about an address.
#[derive(Debug, Default)]
struct Stored {
    cid: Option<String>,
    /// Another record is indexed for the same relationship.
    duplicate: bool,
    /// Revision of the last edit or delete.
    remembered: Option<String>,
    /// Revision of the row in the `record` table.
    recorded: Option<String>,
    /// Revision of the newest export applied for the author.
    exported: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Refuse,
    Keep,
    Insert,
    Replace,
}

impl Stored {
    fn decide(&self, write: &GraphWrite, force: bool) -> Decision {
        let newer =
            |stored: &Option<String>| !force && stored.as_ref().is_some_and(|rev| *rev > write.rev);
        if newer(&self.remembered) || newer(&self.recorded) {
            return Decision::Refuse;
        }
        match &self.cid {
            None => Decision::Insert,
            Some(cid) if *cid == write.cid && self.duplicate => Decision::Insert,
            Some(cid) if *cid == write.cid => Decision::Keep,
            // The row has no revision of its own, but no row is newer than
            // the newest export unless an edit was remembered for it.
            Some(_)
                if self.remembered.is_none()
                    && self.recorded.is_none()
                    && newer(&self.exported) =>
            {
                Decision::Refuse
            }
            Some(_) => Decision::Replace,
        }
    }
}

/// The newest write of each address, in address order.
fn newest(writes: Vec<GraphWrite>) -> Vec<GraphWrite> {
    let mut by_uri: BTreeMap<String, GraphWrite> = BTreeMap::new();
    for mut write in writes {
        match by_uri.get_mut(&write.uri) {
            Some(held) if held.rev > write.rev => held.edited |= write.edited,
            Some(held) => {
                write.edited |= held.edited;
                *held = write;
            }
            None => {
                by_uri.insert(write.uri.clone(), write);
            }
        }
    }
    by_uri.into_values().collect()
}

fn column<T>(writes: &[&GraphWrite], field: impl Fn(&GraphWrite) -> T) -> Vec<T> {
    writes.iter().map(|write| field(write)).collect()
}

/// Makes every writer of these authors' graph records wait for this
/// transaction, so that what is read next stays true until it commits.
async fn lock_authors(txn: &Transaction<'_>, authors: &[String]) -> Result<(), WintermuteError> {
    let statement = txn
        .prepare_cached(
            "SELECT pg_advisory_xact_lock($1, key) FROM \
             (SELECT DISTINCT hashtext(did) AS key FROM unnest($2::text[]) AS a(did) \
              ORDER BY key) AS keys",
        )
        .await?;
    txn.query(&statement, &[&GRAPH_LOCK_CLASS, &authors])
        .await?;
    Ok(())
}

async fn stored(
    txn: &Transaction<'_>,
    table: &GraphTable,
    writes: &[GraphWrite],
) -> Result<Vec<Stored>, WintermuteError> {
    let all: Vec<&GraphWrite> = writes.iter().collect();
    let recorded = writes.iter().any(|write| write.json.is_some());
    let statement = txn
        .prepare_cached(&format!(
            "SELECT COALESCE(t.cid, d.cid), d.uri IS NOT NULL, g.rev, {recorded_rev}, e.rev \
             FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS s(uri, creator, position) \
             LEFT JOIN {name} t ON t.uri = s.uri \
             LEFT JOIN wintermute.graph_duplicate d ON d.uri = s.uri \
             LEFT JOIN wintermute.graph_revision g ON g.uri = s.uri \
             LEFT JOIN wintermute.graph_export e ON e.did = s.creator {recorded_join} \
             ORDER BY s.position",
            name = table.name,
            recorded_rev = if recorded { "r.rev" } else { "NULL::varchar" },
            recorded_join = if recorded {
                "LEFT JOIN record r ON r.uri = s.uri"
            } else {
                ""
            },
        ))
        .await?;
    let uris = column(&all, |write| write.uri.clone());
    let creators = column(&all, |write| write.creator.clone());
    Ok(txn
        .query(&statement, &[&uris, &creators])
        .await?
        .into_iter()
        .map(|row| Stored {
            cid: row.get(0),
            duplicate: row.get(1),
            remembered: row.get(2),
            recorded: row.get(3),
            exported: row.get(4),
        })
        .collect())
}

/// Signed changes to each account's `(followsCount, followersCount)`.
#[derive(Default)]
struct Counts(BTreeMap<String, (i64, i64)>);

impl Counts {
    fn follow(&mut self, follow: &Relationship, by: i64) {
        self.0.entry(follow.holder.clone()).or_default().0 += by;
        self.0.entry(follow.subject.clone()).or_default().1 += by;
    }

    async fn apply(mut self, txn: &Transaction<'_>) -> Result<(), WintermuteError> {
        self.0.retain(|_, by| *by != (0, 0));
        if self.0.is_empty() {
            return Ok(());
        }
        let dids: Vec<&String> = self.0.keys().collect();
        let follows: Vec<i64> = self.0.values().map(|by| by.0).collect();
        let followers: Vec<i64> = self.0.values().map(|by| by.1).collect();
        let statement = txn
            .prepare_cached(
                "INSERT INTO profile_agg (did, \"followsCount\", \"followersCount\") \
                 SELECT d.did, d.follows, d.followers \
                 FROM unnest($1::text[], $2::int8[], $3::int8[]) AS d(did, follows, followers) \
                 WHERE (d.follows >= 0 AND d.followers >= 0) \
                    OR EXISTS (SELECT 1 FROM profile_agg p WHERE p.did = d.did) \
                 ORDER BY d.did \
                 ON CONFLICT (did) DO UPDATE SET \
                   \"followsCount\" = \
                     GREATEST(COALESCE(profile_agg.\"followsCount\", 0) + EXCLUDED.\"followsCount\", 0), \
                   \"followersCount\" = \
                     GREATEST(COALESCE(profile_agg.\"followersCount\", 0) + EXCLUDED.\"followersCount\", 0)",
            )
            .await?;
        txn.execute(&statement, &[&dids, &follows, &followers])
            .await?;
        Ok(())
    }
}

/// Takedowns by the address of the record taken down.
type Takedowns = BTreeMap<String, String>;

/// Removes the rows about to be replaced, and returns the relationship each
/// was indexed for.
async fn take_replaced(
    txn: &Transaction<'_>,
    table: &GraphTable,
    uris: &[String],
    takedowns: &mut Takedowns,
) -> Result<Vec<Relationship>, WintermuteError> {
    if uris.is_empty() {
        return Ok(Vec::new());
    }
    // Read through jsonb because not every schema has the column.
    let statement = txn
        .prepare_cached(&format!(
            "DELETE FROM {name} t WHERE t.uri = ANY($1) \
             RETURNING t.uri, to_jsonb(t) ->> 'takedownRef', t.{holder}, t.{subject}",
            name = table.name,
            holder = table.holder,
            subject = table.subject,
        ))
        .await?;
    let rows = txn.query(&statement, &[&uris]).await?;
    Ok(rows
        .iter()
        .map(|row| {
            takedowns.extend(row.get::<_, Option<String>>(1).map(|by| (row.get(0), by)));
            relationship_at(row, 2)
        })
        .collect())
}

/// The relationship in the columns from `first` on.
fn relationship_at(row: &Row, first: usize) -> Relationship {
    Relationship {
        holder: row.get(first),
        subject: row.get(first + 1),
    }
}

async fn insert(
    txn: &Transaction<'_>,
    table: &GraphTable,
    writes: &[&GraphWrite],
) -> Result<HashSet<String>, WintermuteError> {
    if writes.is_empty() {
        return Ok(HashSet::new());
    }
    let statement = txn
        .prepare_cached(&format!(
            "{} RETURNING uri",
            table.insert_from(
                "unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], \
                        $7::text[], $8::text[], $9::text[]) \
                   AS s(uri, cid, creator, subject, created_at, indexed_at, list, via, via_cid)"
            )
        ))
        .await?;
    Ok(txn
        .query(
            &statement,
            &[
                &column(writes, |write| write.uri.clone()),
                &column(writes, |write| write.cid.clone()),
                &column(writes, |write| write.creator.clone()),
                &column(writes, |write| write.subject.clone()),
                &column(writes, |write| write.created_at.clone()),
                &column(writes, |write| write.indexed_at.clone()),
                &column(writes, |write| write.list.clone()),
                &column(writes, |write| write.via.clone()),
                &column(writes, |write| write.via_cid.clone()),
            ],
        )
        .await?
        .into_iter()
        .map(|row| row.get(0))
        .collect())
}

/// Forgets duplicates that are about to be written again.
async fn take_duplicates(
    txn: &Transaction<'_>,
    uris: &[&str],
    takedowns: &mut Takedowns,
) -> Result<(), WintermuteError> {
    if uris.is_empty() {
        return Ok(());
    }
    let statement = txn
        .prepare_cached(
            "DELETE FROM wintermute.graph_duplicate WHERE uri = ANY($1) \
             RETURNING uri, takedown_ref",
        )
        .await?;
    for row in txn.query(&statement, &[&uris]).await? {
        takedowns.extend(row.get::<_, Option<String>>(1).map(|by| (row.get(0), by)));
    }
    Ok(())
}

/// Remembers records whose relationship another record is indexed for.
async fn keep_duplicates(
    txn: &Transaction<'_>,
    writes: &[&GraphWrite],
    takedowns: &Takedowns,
) -> Result<(), WintermuteError> {
    if writes.is_empty() {
        return Ok(());
    }
    let statement = txn
        .prepare_cached(
            "INSERT INTO wintermute.graph_duplicate \
               (uri, cid, creator, subject, created_at, indexed_at, list, via, via_cid, takedown_ref) \
             SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], \
                                  $6::text[], $7::text[], $8::text[], $9::text[], $10::text[])",
        )
        .await?;
    txn.execute(
        &statement,
        &[
            &column(writes, |write| write.uri.clone()),
            &column(writes, |write| write.cid.clone()),
            &column(writes, |write| write.creator.clone()),
            &column(writes, |write| write.subject.clone()),
            &column(writes, |write| write.created_at.clone()),
            &column(writes, |write| write.indexed_at.clone()),
            &column(writes, |write| write.list.clone()),
            &column(writes, |write| write.via.clone()),
            &column(writes, |write| write.via_cid.clone()),
            &column(writes, |write| takedowns.get(&write.uri).cloned()),
        ],
    )
    .await?;
    Ok(())
}

/// Indexes a remembered duplicate for each relationship that lost its record,
/// and returns the relationships that had one.
async fn promote(
    txn: &Transaction<'_>,
    table: &GraphTable,
    vacated: &BTreeSet<Relationship>,
) -> Result<Vec<Relationship>, WintermuteError> {
    if vacated.is_empty() {
        return Ok(Vec::new());
    }
    let holders: Vec<&str> = vacated.iter().map(|gone| gone.holder.as_str()).collect();
    let subjects: Vec<&str> = vacated.iter().map(|gone| gone.subject.as_str()).collect();
    let statement = txn
        .prepare_cached(&format!(
            "WITH next AS ( \
                 SELECT DISTINCT ON (v.holder, v.subject) d.* \
                 FROM unnest($1::text[], $2::text[]) AS v(holder, subject) \
                 JOIN wintermute.graph_duplicate d \
                   ON d.subject = v.subject AND COALESCE(d.list, d.creator) = v.holder \
                 WHERE split_part(d.uri, '/', 4) = $3 AND (d.list IS NULL OR {owned}) \
                 ORDER BY v.holder, v.subject, d.takedown_ref IS NOT NULL, d.uri \
             ), promoted AS ( \
                 {insert} RETURNING uri, {holder} AS holder, {subject} AS subject \
             ) \
             DELETE FROM wintermute.graph_duplicate d USING promoted p WHERE d.uri = p.uri \
             RETURNING p.uri, d.takedown_ref, p.holder, p.subject",
            owned = owns_list_sql("d.creator", "d.list"),
            insert = table.insert_from("next s"),
            holder = table.holder,
            subject = table.subject,
        ))
        .await?;
    let rows = txn
        .query(&statement, &[&holders, &subjects, &table.collection])
        .await?;
    let takedowns: Takedowns = rows
        .iter()
        .filter_map(|row| Some((row.get(0), row.get::<_, Option<String>>(1)?)))
        .collect();
    restore_takedowns(txn, table, &takedowns).await?;
    Ok(rows.iter().map(|row| relationship_at(row, 2)).collect())
}

async fn restore_takedowns(
    txn: &Transaction<'_>,
    table: &GraphTable,
    takedowns: &Takedowns,
) -> Result<(), WintermuteError> {
    for (uri, takedown) in takedowns {
        let statement = txn
            .prepare_cached(&format!(
                "UPDATE {} SET \"takedownRef\" = $2 WHERE uri = $1",
                table.name
            ))
            .await?;
        txn.execute(&statement, &[uri, takedown]).await?;
    }
    Ok(())
}

async fn record(txn: &Transaction<'_>, writes: &[&GraphWrite]) -> Result<(), WintermuteError> {
    let writes: Vec<&GraphWrite> = writes
        .iter()
        .copied()
        .filter(|write| write.json.is_some())
        .collect();
    if writes.is_empty() {
        return Ok(());
    }
    let statement = txn
        .prepare_cached(
            "INSERT INTO record (uri, cid, did, json, rev, \"indexedAt\") \
             SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) \
             ON CONFLICT (uri) DO UPDATE SET \
               rev = EXCLUDED.rev, \
               cid = EXCLUDED.cid, \
               json = EXCLUDED.json, \
               \"indexedAt\" = EXCLUDED.\"indexedAt\"",
        )
        .await?;
    txn.execute(
        &statement,
        &[
            &column(&writes, |write| write.uri.clone()),
            &column(&writes, |write| write.cid.clone()),
            &column(&writes, |write| write.creator.clone()),
            &column(&writes, |write| write.json.clone()),
            &column(&writes, |write| write.rev.clone()),
            &column(&writes, |write| write.indexed_at.clone()),
        ],
    )
    .await?;
    Ok(())
}

async fn unrecord(txn: &Transaction<'_>, uris: &[&str]) -> Result<(), WintermuteError> {
    if uris.is_empty() {
        return Ok(());
    }
    let statement = txn
        .prepare_cached("DELETE FROM record WHERE uri = ANY($1)")
        .await?;
    txn.execute(&statement, &[&uris]).await?;
    Ok(())
}

async fn remember(txn: &Transaction<'_>, writes: &[&GraphWrite]) -> Result<(), WintermuteError> {
    if writes.is_empty() {
        return Ok(());
    }
    let statement = txn
        .prepare_cached(
            "INSERT INTO wintermute.graph_revision AS g (uri, rev) \
             SELECT * FROM unnest($1::text[], $2::text[]) \
             ON CONFLICT (uri) DO UPDATE SET rev = GREATEST(g.rev, EXCLUDED.rev)",
        )
        .await?;
    txn.execute(
        &statement,
        &[
            &column(writes, |write| write.uri.clone()),
            &column(writes, |write| write.rev.clone()),
        ],
    )
    .await?;
    Ok(())
}

async fn note_exports(
    txn: &Transaction<'_>,
    exports: &BTreeMap<&str, &str>,
) -> Result<(), WintermuteError> {
    if exports.is_empty() {
        return Ok(());
    }
    let dids: Vec<&str> = exports.keys().copied().collect();
    let revs: Vec<&str> = exports.values().copied().collect();
    let statement = txn
        .prepare_cached(
            "INSERT INTO wintermute.graph_export AS e (did, rev) \
             SELECT * FROM unnest($1::text[], $2::text[]) \
             ON CONFLICT (did) DO UPDATE SET rev = GREATEST(e.rev, EXCLUDED.rev)",
        )
        .await?;
    txn.execute(&statement, &[&dids, &revs]).await?;
    Ok(())
}

/// Applies created and edited records of one collection, all or none.
pub async fn write(
    client: &mut Client,
    table: &GraphTable,
    writes: Vec<GraphWrite>,
    mode: Mode,
) -> Result<Written, WintermuteError> {
    if writes.is_empty() {
        return Ok(Written::default());
    }
    let writes = newest(writes);
    let txn = client.transaction().await?;
    let authors: Vec<String> = writes.iter().map(|write| write.creator.clone()).collect();
    lock_authors(&txn, &authors).await?;

    let mut written = Written::default();
    let mut applied: Vec<&GraphWrite> = Vec::with_capacity(writes.len());
    let mut fresh: Vec<&GraphWrite> = Vec::with_capacity(writes.len());
    let mut replaced: Vec<String> = Vec::new();
    let mut duplicates: Vec<&str> = Vec::new();
    let mut remembered: Vec<&GraphWrite> = Vec::new();
    let mut unrecorded: Vec<&str> = Vec::new();
    let mut exports: BTreeMap<&str, &str> = BTreeMap::new();
    for (write, stored) in writes.iter().zip(stored(&txn, table, &writes).await?) {
        let decision = stored.decide(write, mode.force);
        if decision == Decision::Refuse {
            written.refused.insert(write.uri.clone());
            continue;
        }
        let belongs = write.belongs();
        if belongs {
            applied.push(write);
            if decision != Decision::Keep {
                fresh.push(write);
            }
        } else if stored.recorded.is_some() {
            unrecorded.push(&write.uri);
        }
        let vacates = decision == Decision::Replace || (!belongs && stored.cid.is_some());
        if stored.duplicate {
            duplicates.push(&write.uri);
        } else if vacates {
            replaced.push(write.uri.clone());
        }
        if write.edited || vacates || stored.remembered.is_some() {
            remembered.push(write);
        }
        if write.exported && stored.exported.is_none_or(|rev| rev < write.rev) {
            let newest = exports.entry(&write.creator).or_insert(&write.rev);
            *newest = (*newest).max(&write.rev);
        }
    }

    let mut takedowns = Takedowns::new();
    let replaced = take_replaced(&txn, table, &replaced, &mut takedowns).await?;
    take_duplicates(&txn, &duplicates, &mut takedowns).await?;
    written.changed = insert(&txn, table, &fresh).await?;
    let (indexed, duplicates): (Vec<&GraphWrite>, Vec<&GraphWrite>) = fresh
        .into_iter()
        .partition(|write| written.changed.contains(&write.uri));
    keep_duplicates(&txn, &duplicates, &takedowns).await?;
    takedowns.retain(|uri, _| written.changed.contains(uri));
    restore_takedowns(&txn, table, &takedowns).await?;
    record(&txn, &applied).await?;
    unrecord(&txn, &unrecorded).await?;
    remember(&txn, &remembered).await?;
    note_exports(&txn, &exports).await?;

    let indexed: Vec<Relationship> = indexed.iter().map(|write| write.relationship()).collect();
    let mut vacated: BTreeSet<Relationship> = replaced.iter().cloned().collect();
    for relationship in &indexed {
        vacated.remove(relationship);
    }
    let promoted = promote(&txn, table, &vacated).await?;
    if table.counted && mode.count {
        let mut counts = Counts::default();
        for follow in &replaced {
            counts.follow(follow, -1);
        }
        for follow in indexed.iter().chain(&promoted) {
            counts.follow(follow, 1);
        }
        counts.apply(&txn).await?;
    }
    txn.commit().await?;
    Ok(written)
}

/// Deletes records of one collection, all or none, and keeps the revision of
/// each delete whether or not there was a row.
pub async fn delete(
    client: &mut Client,
    table: &GraphTable,
    deletes: &[GraphDelete],
    mode: Mode,
) -> Result<(), WintermuteError> {
    if deletes.is_empty() {
        return Ok(());
    }
    let txn = client.transaction().await?;
    let authors: Vec<String> = deletes.iter().map(|gone| gone.creator.clone()).collect();
    lock_authors(&txn, &authors).await?;
    let statement = txn
        .prepare_cached(&format!(
            "WITH d AS ( \
                 SELECT uri, max(rev) AS rev FROM unnest($1::text[], $2::text[]) AS d(uri, rev) \
                 GROUP BY uri \
             ), remembered AS ( \
                 INSERT INTO wintermute.graph_revision AS g (uri, rev) \
                 SELECT d.uri, d.rev FROM d \
                 WHERE $3 OR NOT EXISTS \
                   (SELECT 1 FROM record r WHERE r.uri = d.uri AND r.rev > d.rev) \
                 ORDER BY d.uri \
                 ON CONFLICT (uri) DO UPDATE SET rev = GREATEST(g.rev, EXCLUDED.rev) \
                   WHERE $3 OR g.rev <= EXCLUDED.rev \
                 RETURNING uri COLLATE \"default\" AS uri \
             ), unrecorded AS ( \
                 DELETE FROM record r USING remembered m WHERE r.uri = m.uri \
             ), unduplicated AS ( \
                 DELETE FROM duplicate_record r USING remembered m WHERE r.uri = m.uri \
             ), forgotten AS ( \
                 DELETE FROM wintermute.graph_duplicate d USING remembered m WHERE d.uri = m.uri \
             ) \
             DELETE FROM {name} t USING remembered m WHERE t.uri = m.uri \
             RETURNING t.{holder}, t.{subject}, EXISTS \
               (SELECT 1 FROM wintermute.graph_duplicate d \
                WHERE d.subject = t.{subject} AND COALESCE(d.list, d.creator) = t.{holder})",
            name = table.name,
            holder = table.holder,
            subject = table.subject,
        ))
        .await?;
    let uris: Vec<&str> = deletes.iter().map(|gone| gone.uri.as_str()).collect();
    let revs: Vec<&str> = deletes.iter().map(|gone| gone.rev.as_str()).collect();
    let gone = txn.query(&statement, &[&uris, &revs, &mode.force]).await?;
    let vacated: BTreeSet<Relationship> = gone
        .iter()
        .filter(|row| row.get(2))
        .map(|row| relationship_at(row, 0))
        .collect();
    let promoted = promote(&txn, table, &vacated).await?;
    if table.counted && mode.count {
        let mut counts = Counts::default();
        for row in &gone {
            counts.follow(&relationship_at(row, 0), -1);
        }
        for follow in &promoted {
            counts.follow(follow, 1);
        }
        counts.apply(&txn).await?;
    }
    txn.commit().await?;
    Ok(())
}

/// Removes the items others put on an author's lists, for which the author's
/// own take over, and returns how many there were.
pub async fn evict_strangers(client: &mut Client, owner: &str) -> Result<usize, WintermuteError> {
    let txn = client.transaction().await?;
    lock_authors(&txn, &[owner.to_owned()]).await?;
    let rows = txn
        .query(
            "WITH evicted AS ( \
                 DELETE FROM list_item t USING list l \
                 WHERE l.creator = $1 AND t.\"listUri\" = l.uri AND t.creator <> l.creator \
                 RETURNING t.uri, t.\"listUri\", t.\"subjectDid\" \
             ), unrecorded AS ( \
                 DELETE FROM record r USING evicted e WHERE r.uri = e.uri \
             ) \
             SELECT \"listUri\", \"subjectDid\" FROM evicted",
            &[&owner],
        )
        .await?;
    let vacated = rows.iter().map(|row| relationship_at(row, 0)).collect();
    promote(&txn, &LIST_ITEM, &vacated).await?;
    txn.commit().await?;
    Ok(rows.len())
}

/// Forgets every revision kept for an author. Only a finished reconciliation
/// may: its boundary and generation refuse whatever they were kept to refuse.
pub async fn forget_revisions(client: &Client, did: &str) -> Result<(), WintermuteError> {
    client
        .execute(
            "DELETE FROM wintermute.graph_revision \
             WHERE uri >= 'at://' || $1 || '/' AND uri < 'at://' || $1 || '0'",
            &[&did],
        )
        .await?;
    client
        .execute(
            "DELETE FROM wintermute.graph_export WHERE did = $1",
            &[&did],
        )
        .await?;
    Ok(())
}
