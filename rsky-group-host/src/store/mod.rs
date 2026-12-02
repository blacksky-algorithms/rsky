//! Storage behind async traits, one per domain, so handlers never see the
//! backend. SQLite ships by default; any backend implementing the four traits
//! can be injected through [`Stores`].

pub mod auth;
pub mod lifecycle;
pub mod membership;
pub mod moderation;

pub use auth::{AuthStore, SqliteAuthStore};
pub use lifecycle::{LifecycleStore, SqliteLifecycleStore};
pub use membership::{MembershipStore, SqliteMembershipStore};
pub use moderation::{ModerationStore, SqliteModerationStore};

use crate::error::{GroupHostError, Result};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// One page of a listing; `cursor` is absent on the last page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub cursor: Option<String>,
}

impl<T> Default for Page<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            cursor: None,
        }
    }
}

/// A named, append-only schema step. Names are unique across all domains and
/// prefixed with the domain (`lifecycle/0001_groups`); a step never changes
/// once released.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub name: &'static str,
    pub sql: &'static str,
}

pub fn all_migrations() -> Vec<Migration> {
    [
        lifecycle::MIGRATIONS,
        auth::MIGRATIONS,
        membership::MIGRATIONS,
        moderation::MIGRATIONS,
    ]
    .concat()
}

#[derive(Clone)]
pub struct SqliteDb {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteDb {
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate(&all_migrations())?;
        Ok(db)
    }

    /// Applies each migration not yet recorded, each in its own transaction.
    pub fn migrate(&self, migrations: &[Migration]) -> Result<()> {
        let mut conn = self.lock()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migration (
                name TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL
            )",
        )?;
        for m in migrations {
            let tx = conn.transaction()?;
            let done: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migration WHERE name = ?1)",
                [m.name],
                |r| r.get(0),
            )?;
            if !done {
                tx.execute_batch(m.sql)?;
                tx.execute(
                    "INSERT INTO schema_migration (name, applied_at) VALUES (?1, ?2)",
                    [m.name, &rsky_common::now()],
                )?;
                tracing::info!(migration = m.name, "applied migration");
            }
            tx.commit()?;
        }
        Ok(())
    }

    pub fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| GroupHostError::Storage("sqlite connection lock poisoned".into()))
    }

    /// Runs blocking SQLite work off the async runtime.
    pub async fn with_conn<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let db = self.clone();
        tokio::task::spawn_blocking(move || f(&mut *db.lock()?))
            .await
            .map_err(|e| GroupHostError::Internal(format!("sqlite task failed: {e}")))?
    }
}

/// The four domain stores as trait objects.
#[derive(Clone)]
pub struct Stores {
    pub lifecycle: Arc<dyn LifecycleStore>,
    pub auth: Arc<dyn AuthStore>,
    pub membership: Arc<dyn MembershipStore>,
    pub moderation: Arc<dyn ModerationStore>,
}

/// The SQLite implementations, sharing one database.
#[derive(Clone)]
pub struct SqliteStores {
    pub db: SqliteDb,
    pub lifecycle: Arc<SqliteLifecycleStore>,
    pub auth: Arc<SqliteAuthStore>,
    pub membership: Arc<SqliteMembershipStore>,
    pub moderation: Arc<SqliteModerationStore>,
}

impl SqliteStores {
    pub fn open_in_memory() -> Result<Self> {
        Ok(Self::from_db(SqliteDb::open_in_memory()?))
    }

    pub fn open_file(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::from_db(SqliteDb::open_file(path)?))
    }

    pub fn from_db(db: SqliteDb) -> Self {
        Self {
            lifecycle: Arc::new(SqliteLifecycleStore::new(db.clone())),
            auth: Arc::new(SqliteAuthStore::new(db.clone())),
            membership: Arc::new(SqliteMembershipStore::new(db.clone())),
            moderation: Arc::new(SqliteModerationStore::new(db.clone())),
            db,
        }
    }
}

impl From<SqliteStores> for Stores {
    fn from(s: SqliteStores) -> Self {
        Self {
            lifecycle: s.lifecycle,
            auth: s.auth,
            membership: s.membership,
            moderation: s.moderation,
        }
    }
}

#[cfg(test)]
pub(crate) fn assert_unimplemented<T: std::fmt::Debug>(r: Result<T>) {
    assert!(matches!(r, Err(GroupHostError::NotImplemented(_))), "{r:?}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pragma(db: &SqliteDb, name: &str) -> String {
        db.lock()
            .unwrap()
            .query_row(&format!("PRAGMA {name}"), [], |r| {
                r.get::<_, rusqlite::types::Value>(0)
            })
            .map(|v| match v {
                rusqlite::types::Value::Integer(i) => i.to_string(),
                rusqlite::types::Value::Text(t) => t,
                other => format!("{other:?}"),
            })
            .unwrap()
    }

    fn applied(db: &SqliteDb) -> i64 {
        db.lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM schema_migration", [], |r| r.get(0))
            .unwrap()
    }

    const TEST_MIGRATIONS: &[Migration] = &[Migration {
        name: "test/0001_widget",
        sql: "CREATE TABLE widget (id INTEGER PRIMARY KEY)",
    }];

    #[test]
    fn file_db_uses_wal_and_foreign_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("g.sqlite");
        let db = SqliteDb::open_file(&path).unwrap();
        assert_eq!(pragma(&db, "journal_mode"), "wal");
        assert_eq!(pragma(&db, "foreign_keys"), "1");
        assert_eq!(pragma(&db, "busy_timeout"), "5000");
        drop(db);
        SqliteStores::open_file(&path).unwrap();
    }

    #[test]
    fn in_memory_db_enables_foreign_keys() {
        let db = SqliteDb::open_in_memory().unwrap();
        assert_eq!(pragma(&db, "foreign_keys"), "1");
        assert_eq!(applied(&db), all_migrations().len() as i64);
    }

    #[test]
    fn migrations_are_idempotent() {
        let db = SqliteDb::open_in_memory().unwrap();
        let base = applied(&db);
        db.migrate(&all_migrations()).unwrap();
        db.migrate(TEST_MIGRATIONS).unwrap();
        db.migrate(TEST_MIGRATIONS).unwrap();
        assert_eq!(applied(&db), base + 1);
        db.lock()
            .unwrap()
            .execute("INSERT INTO widget (id) VALUES (1)", [])
            .unwrap();
    }

    #[test]
    fn failed_migration_is_not_recorded() {
        let db = SqliteDb::open_in_memory().unwrap();
        let base = applied(&db);
        let bad = [Migration {
            name: "test/0002_bad",
            sql: "CREATE TABLE ok_part (id INTEGER); NOT SQL",
        }];
        assert!(matches!(db.migrate(&bad), Err(GroupHostError::Storage(_))));
        assert_eq!(applied(&db), base);
    }

    #[test]
    fn migration_names_are_unique() {
        let names: std::collections::HashSet<_> = all_migrations().iter().map(|m| m.name).collect();
        assert_eq!(names.len(), all_migrations().len());
    }

    #[tokio::test]
    async fn with_conn_runs_off_runtime() {
        let db = SqliteDb::open_in_memory().unwrap();
        let n: i64 = db
            .with_conn(|c| Ok(c.query_row("SELECT 41 + 1", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(n, 42);
    }

    #[test]
    fn sqlite_stores_convert_to_trait_objects() {
        let stores: Stores = SqliteStores::open_in_memory().unwrap().into();
        assert_eq!(Arc::strong_count(&stores.lifecycle), 1);
    }

    #[test]
    fn page_default_is_empty() {
        let p: Page<u8> = Page::default();
        assert!(p.items.is_empty() && p.cursor.is_none());
    }
}
