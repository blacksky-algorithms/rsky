//! What a version before 1.0 told the destinations.

use crate::error::DaemonError;
use crate::host::outbox;
use crate::store::sqlite::db_err;
use rsky_space::{LtHash, SpaceId};
use rusqlite::{params, Connection, OpenFlags, Transaction};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

const IMPORTED: &str = "imported";

/// Names the records the index at `path` ever had, without their values. The
/// first sweep of each repo then finds every one of them changed or gone, so
/// the destinations are told of all that is there and of all that is not,
/// whatever they missed before.
pub fn import(tx: &Transaction<'_>, path: &Path) -> Result<usize, DaemonError> {
    let done: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM meta WHERE key = ?1)",
            [IMPORTED],
            |row| row.get(0),
        )
        .map_err(db_err)?;
    if done {
        return Ok(0);
    }
    let old = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| DaemonError::Store(format!("the earlier index: {error}")))?;
    // A post was also sent under the revisions of the moderators' repos.
    let mut last = old
        .prepare(
            "SELECT space_uri, MAX(rev) FROM (
             SELECT space_uri, rev FROM record UNION ALL
             SELECT space_uri, rev FROM sync_state UNION ALL
             SELECT space_uri, rev FROM projection_journal) GROUP BY space_uri",
        )
        .map_err(db_err)?;
    let last: HashMap<String, String> = last
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .and_then(Iterator::collect)
        .map_err(db_err)?;
    let mut count = 0;
    let mut name = |space: &str, repo: &str, collection: &str, rkey: &str| {
        count += 1;
        name_record(tx, space, (repo, collection, rkey), &last[space])
    };

    let mut records = old
        .prepare("SELECT space_uri, did, collection, rkey FROM record")
        .map_err(db_err)?;
    let mut records = records.query([]).map_err(db_err)?;
    while let Some(row) = records.next().map_err(db_err)? {
        let column = |at: usize| row.get::<_, String>(at).map_err(db_err);
        name(&column(0)?, &column(1)?, &column(2)?, &column(3)?)?;
    }

    let mut journal = old
        .prepare("SELECT space_uri, did, mutations FROM projection_journal")
        .map_err(db_err)?;
    let mut journal = journal.query([]).map_err(db_err)?;
    while let Some(row) = journal.next().map_err(db_err)? {
        let (space, repo): (String, String) =
            (row.get(0).map_err(db_err)?, row.get(1).map_err(db_err)?);
        let changes: Vec<u8> = row.get(2).map_err(db_err)?;
        let changes: Vec<Change> = serde_json::from_slice(&changes)
            .map_err(|error| DaemonError::Store(format!("the earlier journal: {error}")))?;
        for Change::Upsert(named) | Change::Delete(named) in changes {
            name(&space, &repo, &named.collection, &named.rkey)?;
        }
    }
    tx.execute("INSERT INTO meta (key, value) VALUES (?1, 1)", [IMPORTED])
        .map_err(db_err)?;
    Ok(count)
}

#[derive(Deserialize)]
enum Change {
    Upsert(Named),
    Delete(Named),
}

#[derive(Deserialize)]
struct Named {
    collection: String,
    rkey: String,
}

fn name_record(
    tx: &Transaction<'_>,
    space: &str,
    (repo, collection, rkey): (&str, &str, &str),
    rev: &str,
) -> Result<(), DaemonError> {
    let space = SpaceId::parse(space)?;
    tx.execute(
        "INSERT INTO spaces (space) VALUES (?1) ON CONFLICT (space) DO NOTHING",
        [space.space_ref()],
    )
    .map_err(db_err)?;
    let id: i64 = tx
        .query_row(
            "SELECT id FROM spaces WHERE space = ?1",
            [space.space_ref()],
            |row| row.get(0),
        )
        .map_err(db_err)?;
    let empty = LtHash::new();
    tx.execute(
        "INSERT INTO repo_heads (space_id, repo, data, lthash_state, status)
         VALUES (?1, ?2, ?3, ?4, 'active') ON CONFLICT (space_id, repo) DO NOTHING",
        params![
            id,
            repo,
            empty.hash().as_slice(),
            empty.state_bytes().as_slice()
        ],
    )
    .map_err(db_err)?;
    tx.execute(
        "INSERT INTO records (space_id, repo, collection, rkey, cid, cbor)
         VALUES (?1, ?2, ?3, ?4, '', x'')
         ON CONFLICT (space_id, repo, collection, rkey) DO NOTHING",
        params![id, repo, collection, rkey],
    )
    .map_err(db_err)?;
    if collection == outbox::POST {
        let uri = outbox::record_ref(&space, repo, collection, rkey);
        outbox::record_revision(tx, id, &uri, rev)?;
    }
    Ok(())
}
