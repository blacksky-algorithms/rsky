//! The one database a host keeps every space in.

use crate::error::DaemonError;
use crate::host::outbox::record_ref;
use crate::store::sqlite::db_err;
use rsky_space::space_id::RecordId;
use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS spaces (
    id INTEGER PRIMARY KEY,
    space TEXT NOT NULL UNIQUE,
    sources INTEGER NOT NULL DEFAULT 0,
    generation INTEGER NOT NULL DEFAULT 0,
    acorn_state TEXT,
    status TEXT NOT NULL DEFAULT 'wanted',
    space_rev TEXT,
    last_synced_at INTEGER,
    authority_pds TEXT,
    hot_until INTEGER NOT NULL DEFAULT 0,
    wake INTEGER NOT NULL DEFAULT 0,
    due_at INTEGER,
    retry_at INTEGER,
    transient_failures INTEGER NOT NULL DEFAULT 0,
    permanent_failures INTEGER NOT NULL DEFAULT 0,
    absent_since INTEGER
);
CREATE INDEX IF NOT EXISTS spaces_due ON spaces (due_at) WHERE due_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS repo_heads (
    space_id INTEGER NOT NULL,
    repo TEXT NOT NULL,
    rev TEXT,
    data BLOB NOT NULL,
    lthash_state BLOB NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY (space_id, repo)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS records (
    space_id INTEGER NOT NULL,
    repo TEXT NOT NULL,
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT NOT NULL,
    cbor BLOB NOT NULL,
    PRIMARY KEY (space_id, repo, collection, rkey)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS outbox (
    projector TEXT NOT NULL,
    space_id INTEGER NOT NULL,
    repo TEXT NOT NULL,
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    seq INTEGER NOT NULL,
    rev TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    awaits TEXT,
    next_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (projector, space_id, repo, collection, rkey)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS outbox_order ON outbox (projector, seq);
CREATE INDEX IF NOT EXISTS outbox_awaits ON outbox (projector, space_id, awaits)
    WHERE awaits IS NOT NULL;
CREATE TABLE IF NOT EXISTS ledger (
    space_id INTEGER NOT NULL,
    uri TEXT NOT NULL,
    rev TEXT NOT NULL,
    PRIMARY KEY (space_id, uri)
) WITHOUT ROWID;
";

const SCHEMA_VERSION: i64 = 1;

/// One connection writes and another reads, so a reader never waits for a
/// space that is being recovered.
#[derive(Clone)]
pub struct Db {
    writer: Arc<Mutex<Connection>>,
    reader: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, DaemonError> {
        let mut writer = connect(path)?;
        writer.execute_batch(SCHEMA).map_err(db_err)?;
        let version: i64 = writer
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(db_err)?;
        if version > SCHEMA_VERSION {
            return Err(DaemonError::Store(format!(
                "database version {version} is newer than this daemon's {SCHEMA_VERSION}"
            )));
        }
        writer
            .pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(db_err)?;
        migrate_ledger_uris(&mut writer)?;
        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            reader: Arc::new(Mutex::new(connect(path)?)),
        })
    }

    /// Run `work` in a transaction, committed when it succeeds.
    pub async fn write<T, F>(&self, work: F) -> Result<T, DaemonError>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T, DaemonError> + Send + 'static,
    {
        run(&self.writer, move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let done = work(&tx)?;
            tx.commit().map_err(db_err)?;
            Ok(done)
        })
        .await
    }

    /// Run `work` against one snapshot of the database.
    pub async fn read<T, F>(&self, work: F) -> Result<T, DaemonError>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T, DaemonError> + Send + 'static,
    {
        run(&self.reader, move |conn| {
            work(&conn.transaction().map_err(db_err)?)
        })
        .await
    }
}

fn migrate_ledger_uris(conn: &mut Connection) -> Result<(), DaemonError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(db_err)?;
    let rows: Vec<(i64, String, String)> = {
        let mut stmt = tx
            .prepare("SELECT space_id, uri, rev FROM ledger WHERE uri LIKE 'at://%'")
            .map_err(db_err)?;
        let iter = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(db_err)?;
        iter.collect::<Result<_, _>>().map_err(db_err)?
    };
    for (space_id, old_uri, rev) in rows {
        if let Ok(record) = RecordId::parse(&old_uri) {
            let new_uri = record_ref(
                &record.space,
                &record.author,
                &record.collection,
                &record.rkey,
            );
            tx.execute(
                "INSERT INTO ledger (space_id, uri, rev) VALUES (?1, ?2, ?3)
                 ON CONFLICT (space_id, uri) DO UPDATE SET rev = MAX(rev, excluded.rev)",
                params![space_id, new_uri, rev],
            )
            .map_err(db_err)?;
            tx.execute(
                "DELETE FROM ledger WHERE space_id = ?1 AND uri = ?2",
                params![space_id, old_uri],
            )
            .map_err(db_err)?;
        }
    }
    tx.commit().map_err(db_err)?;
    Ok(())
}

fn connect(path: &Path) -> Result<Connection, DaemonError> {
    let conn = Connection::open(path).map_err(db_err)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;",
    )
    .map_err(db_err)?;
    Ok(conn)
}

async fn run<T, F>(conn: &Arc<Mutex<Connection>>, work: F) -> Result<T, DaemonError>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T, DaemonError> + Send + 'static,
{
    let conn = conn.clone();
    tokio::task::spawn_blocking(move || {
        work(&mut conn.lock().unwrap_or_else(PoisonError::into_inner))
    })
    .await
    .map_err(|error| DaemonError::Store(error.to_string()))?
}

/// The next number of the sequence `key`, which is never given twice.
pub fn next_number(tx: &Transaction<'_>, key: &str) -> Result<i64, DaemonError> {
    tx.query_row(
        "INSERT INTO meta (key, value) VALUES (?1, 1)
         ON CONFLICT (key) DO UPDATE SET value = value + 1 RETURNING value",
        [key],
        |row| row.get(0),
    )
    .map_err(db_err)
}

/// Why a space is due. Of several reasons the one that does the most counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Wake {
    Sweep = 0,
    Reauthorize = 1,
    Deleted = 2,
}

impl Wake {
    pub fn from_number(number: i64) -> Self {
        match number {
            0 => Wake::Sweep,
            1 => Wake::Reauthorize,
            _ => Wake::Deleted,
        }
    }
}

/// Make a space due at `at`, or earlier if it already is.
pub fn wake(tx: &Transaction<'_>, id: i64, kind: Wake, at: i64) -> Result<(), DaemonError> {
    tx.execute(
        "UPDATE spaces SET due_at = MIN(COALESCE(due_at, ?3), ?3), wake = MAX(wake, ?2)
         WHERE id = ?1",
        params![id, kind as i64, at],
    )
    .map_err(db_err)?;
    Ok(())
}

/// Forget what a space held. Its ledger stays: a space made anew goes on from
/// the revisions the destinations already have.
pub fn purge(tx: &Transaction<'_>, id: i64) -> Result<(), DaemonError> {
    for table in ["records", "repo_heads", "outbox"] {
        tx.execute(&format!("DELETE FROM {table} WHERE space_id = ?1"), [id])
            .map_err(db_err)?;
    }
    tx.execute(
        "UPDATE spaces SET status = 'deleted', space_rev = NULL, last_synced_at = NULL,
         hot_until = 0, wake = 0, due_at = NULL WHERE id = ?1",
        [id],
    )
    .map_err(db_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_database_opens_again_and_keeps_its_numbers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.sqlite");
        let db = Db::open(&path).unwrap();
        let next = |db: Db| async move { db.write(|tx| next_number(tx, "outbox_seq")).await };
        assert_eq!(next(db.clone()).await.unwrap(), 1);
        assert_eq!(next(db.clone()).await.unwrap(), 2);
        let undone = db
            .write(|tx| {
                next_number(tx, "outbox_seq")?;
                Err::<(), _>(DaemonError::Store("undone".into()))
            })
            .await;
        assert!(undone.is_err());
        drop(db);
        assert_eq!(next(Db::open(&path).unwrap()).await.unwrap(), 3);

        let panicked = Db::open(&path)
            .unwrap()
            .read::<(), _>(|_| panic!("a bug"))
            .await;
        assert!(matches!(panicked, Err(DaemonError::Store(_))));
        rusqlite::Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        assert!(matches!(Db::open(&path), Err(DaemonError::Store(_))));
    }

    #[test]
    fn the_wake_that_does_most_counts() {
        for wake in [Wake::Sweep, Wake::Reauthorize, Wake::Deleted] {
            assert_eq!(Wake::from_number(wake as i64), wake);
        }
        assert!(Wake::Deleted > Wake::Reauthorize && Wake::Reauthorize > Wake::Sweep);
    }

    #[test]
    fn alpha_ledger_uris_migrate_to_beta_keeping_highest_rev() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.sqlite");
        let _db = Db::open(&path).unwrap();
        let alpha =
            "at://did:plc:a/space/community.blacksky.feed/main/did:plc:b/app.bsky.feed.post/1";
        let beta = "at:space/did:plc:a/community.blacksky.feed/main/did:plc:b/app.bsky.feed.post/1";
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO ledger (space_id, uri, rev) VALUES (1, ?1, '3kzzz')",
            [alpha],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ledger (space_id, uri, rev) VALUES (1, ?1, '3kaaa')",
            [beta],
        )
        .unwrap();
        drop(conn);
        let _db = Db::open(&path).unwrap();
        let conn = Connection::open(&path).unwrap();
        let rows: Vec<(String, String)> = conn
            .prepare("SELECT uri, rev FROM ledger WHERE space_id = 1")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(rows, vec![(beta.to_string(), "3kzzz".to_string())]);
    }
}
