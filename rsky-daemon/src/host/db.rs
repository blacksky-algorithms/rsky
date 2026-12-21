//! The one database the daemon keeps every space in.

use crate::error::DaemonError;
use crate::host::stream::log::{Cause, Log, STREAM_VERSION};
use crate::store::sqlite::db_err;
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

/// Columns added after the first schema. An older daemon neither reads nor
/// writes them.
const ADDED: [(&str, &str, &str); 3] = [
    ("spaces", "listed_from", "TEXT"),
    ("repo_heads", "host", "TEXT"),
    ("records", "kept", "INTEGER NOT NULL DEFAULT 0"),
];

/// One connection writes and another reads, so a reader never waits for a
/// space that is being recovered.
#[derive(Clone)]
pub struct Db {
    writer: Arc<Mutex<Connection>>,
    reader: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, DaemonError> {
        let writer = connect(path)?;
        writer.execute_batch(SCHEMA).map_err(db_err)?;
        for (table, column, kind) in ADDED {
            let has: bool = writer
                .prepare(&format!(
                    "SELECT 1 FROM pragma_table_info('{table}') WHERE name = '{column}'"
                ))
                .and_then(|mut found| found.exists([]))
                .map_err(db_err)?;
            if !has {
                writer
                    .execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"))
                    .map_err(db_err)?;
            }
        }
        let version: i64 = writer
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(db_err)?;
        if version > STREAM_VERSION {
            return Err(DaemonError::Store(format!(
                "database version {version} is newer than this daemon's {STREAM_VERSION}"
            )));
        }
        writer
            .pragma_update(None, "user_version", version.max(SCHEMA_VERSION))
            .map_err(db_err)?;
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
pub fn purge(
    tx: &Transaction<'_>,
    log: Option<Log<'_>>,
    id: i64,
    cause: Cause,
) -> Result<(), DaemonError> {
    if let Some(log) = log {
        log.space_gone(id, cause)?;
    }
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

    #[test]
    fn a_database_made_by_an_older_daemon_gets_its_new_columns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.sqlite");
        drop(Db::open(&path).unwrap());
        let columns = || -> i64 {
            let query = "SELECT (SELECT COUNT(*) FROM pragma_table_info('spaces')
                         WHERE name = 'listed_from') + (SELECT COUNT(*) FROM
                         pragma_table_info('repo_heads') WHERE name = 'host') + (SELECT COUNT(*)
                         FROM pragma_table_info('records') WHERE name = 'kept')";
            let database = Connection::open(&path).unwrap();
            database.query_row(query, [], |row| row.get(0)).unwrap()
        };
        let older = "ALTER TABLE spaces DROP COLUMN listed_from;
                     ALTER TABLE repo_heads DROP COLUMN host;
                     ALTER TABLE records DROP COLUMN kept;";
        Connection::open(&path)
            .unwrap()
            .execute_batch(older)
            .unwrap();
        assert_eq!(columns(), 0);
        for _ in 0..2 {
            drop(Db::open(&path).unwrap());
            assert_eq!(columns(), 3);
        }
    }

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
            .pragma_update(None, "user_version", STREAM_VERSION + 1)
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
}
