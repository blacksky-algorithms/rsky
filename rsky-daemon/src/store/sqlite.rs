use crate::error::DaemonError;
use crate::store::{head_order, HeadOrder, SpaceStore};
use crate::types::{
    CanonicalRecord, Did, Nsid, RecordKey, RecordOp, RepoHead, SpaceMeta, Tid, VerifiedRepoDelta,
    VerifiedRepoSnapshot, WriterStatus,
};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use lexicon_cid::Cid;
use rsky_space::SpaceId;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::Mutex;
use url::Url;

pub(crate) fn db_err(e: rusqlite::Error) -> DaemonError {
    DaemonError::Store(e.to_string())
}

pub(crate) fn status_to_str(status: WriterStatus) -> &'static str {
    match status {
        WriterStatus::Active => "active",
        WriterStatus::Takendown => "takendown",
        WriterStatus::Deactivated => "deactivated",
        WriterStatus::Suspended => "suspended",
        WriterStatus::Missing => "missing",
        WriterStatus::Unlisted => "unlisted",
    }
}

pub(crate) fn status_from_str(s: &str) -> Result<WriterStatus, DaemonError> {
    match s {
        "active" => Ok(WriterStatus::Active),
        "takendown" => Ok(WriterStatus::Takendown),
        "deactivated" => Ok(WriterStatus::Deactivated),
        "suspended" => Ok(WriterStatus::Suspended),
        "missing" => Ok(WriterStatus::Missing),
        "unlisted" => Ok(WriterStatus::Unlisted),
        other => Err(DaemonError::Store(format!("unknown writer status {other}"))),
    }
}

/// Feature-gated WAL SQLite [`SpaceStore`] with single-transaction atomic commits.
pub struct SqliteStore {
    space: SpaceId,
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>, space: SpaceId) -> Result<Self, DaemonError> {
        let conn = Connection::open(path).map_err(db_err)?;
        Self::init(conn, space)
    }

    pub fn open_in_memory(space: SpaceId) -> Result<Self, DaemonError> {
        let conn = Connection::open_in_memory().map_err(db_err)?;
        Self::init(conn, space)
    }

    fn init(conn: Connection, space: SpaceId) -> Result<Self, DaemonError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS space_meta (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 space TEXT NOT NULL,
                 space_rev TEXT,
                 last_synced_at TEXT,
                 authority_pds TEXT,
                 purged INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS repo_heads (
                 repo TEXT PRIMARY KEY,
                 rev TEXT,
                 data BLOB NOT NULL,
                 lthash_state BLOB NOT NULL,
                 status TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS records (
                 repo TEXT NOT NULL,
                 collection TEXT NOT NULL,
                 rkey TEXT NOT NULL,
                 cid TEXT NOT NULL,
                 cbor BLOB NOT NULL,
                 PRIMARY KEY (repo, collection, rkey)
             );",
        )
        .map_err(db_err)?;
        conn.execute(
            "INSERT OR IGNORE INTO space_meta (id, space, purged) VALUES (1, ?1, 0)",
            params![space.space_ref()],
        )
        .map_err(db_err)?;
        let stored_space: String = conn
            .query_row("SELECT space FROM space_meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .map_err(db_err)?;
        if stored_space != space.space_ref() {
            return Err(DaemonError::SpaceMismatch {
                expected: space.space_ref(),
                actual: stored_space,
            });
        }
        Ok(Self {
            space,
            conn: Mutex::new(conn),
        })
    }

    fn stored_rev(conn: &Connection, repo: &Did) -> Result<Option<Tid>, DaemonError> {
        let rev: Option<Option<String>> = conn
            .query_row(
                "SELECT rev FROM repo_heads WHERE repo = ?1",
                params![repo.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        rev.flatten().map(Tid::parse).transpose()
    }

    fn ensure_not_purged(conn: &Connection) -> Result<(), DaemonError> {
        let purged: i64 = conn
            .query_row("SELECT purged FROM space_meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .map_err(db_err)?;
        if purged != 0 {
            return Err(DaemonError::SpaceDeleted);
        }
        Ok(())
    }

    pub fn get_record(
        &self,
        repo: &Did,
        collection: &Nsid,
        rkey: &RecordKey,
    ) -> Result<Option<CanonicalRecord>, DaemonError> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row: Option<(String, Vec<u8>)> = conn
            .query_row(
                "SELECT cid, cbor FROM records WHERE repo = ?1 AND collection = ?2 AND rkey = ?3",
                params![repo.as_str(), collection.as_str(), rkey.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        match row {
            None => Ok(None),
            Some((cid_str, cbor)) => {
                let cid =
                    Cid::try_from(cid_str.as_str()).map_err(|_| DaemonError::InvalidSyntax {
                        kind: "cid",
                        value: cid_str,
                    })?;
                Ok(Some(CanonicalRecord {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    cid,
                    cbor: Bytes::from(cbor),
                }))
            }
        }
    }
}

#[async_trait]
impl SpaceStore for SqliteStore {
    async fn space_meta(&self) -> Result<SpaceMeta, DaemonError> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let (space_rev, last_synced_at, authority_pds): (
            Option<String>,
            Option<String>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT space_rev, last_synced_at, authority_pds FROM space_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(db_err)?;
        Ok(SpaceMeta {
            space: self.space.clone(),
            space_rev: space_rev.map(Tid::parse).transpose()?,
            last_synced_at: last_synced_at
                .as_deref()
                .map(|s| {
                    DateTime::parse_from_rfc3339(s)
                        .map(|dt| dt.with_timezone(&Utc))
                        .map_err(|e| DaemonError::Store(e.to_string()))
                })
                .transpose()?,
            authority_pds: authority_pds
                .as_deref()
                .map(|s| Url::parse(s).map_err(|e| DaemonError::Store(e.to_string())))
                .transpose()?,
            listed_pds: None,
        })
    }

    async fn save_space_meta(&self, meta: &SpaceMeta) -> Result<(), DaemonError> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        Self::ensure_not_purged(&conn)?;
        conn.execute(
            "UPDATE space_meta SET space_rev = ?1, last_synced_at = ?2, authority_pds = ?3 WHERE id = 1",
            params![
                meta.space_rev.as_ref().map(Tid::as_str),
                meta.last_synced_at.map(|dt| dt.to_rfc3339()),
                meta.authority_pds.as_ref().map(Url::as_str),
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    async fn repo_head(&self, repo: &Did) -> Result<Option<RepoHead>, DaemonError> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let row: Option<(Option<String>, Vec<u8>, Vec<u8>, String)> = conn
            .query_row(
                "SELECT rev, data, lthash_state, status FROM repo_heads WHERE repo = ?1",
                params![repo.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(db_err)?;
        match row {
            None => Ok(None),
            Some((rev, data, state, status)) => {
                let data: [u8; 32] = data
                    .try_into()
                    .map_err(|_| DaemonError::Store("corrupt data len".into()))?;
                let lthash_state: [u8; 2048] = state
                    .try_into()
                    .map_err(|_| DaemonError::Store("corrupt lthash_state len".into()))?;
                Ok(Some(RepoHead {
                    rev: rev.map(Tid::parse).transpose()?,
                    data,
                    lthash_state,
                    status: status_from_str(&status)?,
                    host: None,
                }))
            }
        }
    }

    async fn commit_repo_delta(
        &self,
        repo: &Did,
        delta: &VerifiedRepoDelta,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        Self::ensure_not_purged(&tx)?;
        let stored = Self::stored_rev(&tx, repo)?;
        if head_order(stored.as_ref(), &delta.final_rev) == HeadOrder::Stale {
            return Ok(());
        }
        for op in &delta.ops {
            match op {
                RecordOp::Create(rec) | RecordOp::Update { record: rec, .. } => {
                    tx.execute(
                        "INSERT INTO records (repo, collection, rkey, cid, cbor) VALUES (?1, ?2, ?3, ?4, ?5)
                         ON CONFLICT(repo, collection, rkey) DO UPDATE SET cid = excluded.cid, cbor = excluded.cbor",
                        params![
                            repo.as_str(),
                            rec.collection.as_str(),
                            rec.rkey.as_str(),
                            rec.cid.to_string(),
                            rec.cbor.as_ref(),
                        ],
                    )
                    .map_err(db_err)?;
                }
                RecordOp::Superseded { .. } => {}
                RecordOp::Delete {
                    collection, rkey, ..
                } => {
                    tx.execute(
                        "DELETE FROM records WHERE repo = ?1 AND collection = ?2 AND rkey = ?3",
                        params![repo.as_str(), collection.as_str(), rkey.as_str()],
                    )
                    .map_err(db_err)?;
                }
            }
        }
        tx.execute(
            "INSERT INTO repo_heads (repo, rev, data, lthash_state, status) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(repo) DO UPDATE SET rev = excluded.rev, data = excluded.data, lthash_state = excluded.lthash_state, status = excluded.status",
            params![
                repo.as_str(),
                new_head.rev.as_ref().map(Tid::as_str),
                new_head.data.as_slice(),
                new_head.lthash_state.as_slice(),
                status_to_str(new_head.status),
            ],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    async fn replace_repo_snapshot(
        &self,
        repo: &Did,
        snapshot: &VerifiedRepoSnapshot,
        new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        Self::ensure_not_purged(&tx)?;
        if let Some(head) = Self::stored_rev(&tx, repo)? {
            if head_order(Some(&head), &snapshot.rev) == HeadOrder::Stale {
                return Err(DaemonError::StaleSnapshot {
                    snapshot: snapshot.rev.as_str().to_string(),
                    head: head.as_str().to_string(),
                });
            }
        }
        tx.execute(
            "DELETE FROM records WHERE repo = ?1",
            params![repo.as_str()],
        )
        .map_err(db_err)?;
        for rec in &snapshot.records {
            tx.execute(
                "INSERT INTO records (repo, collection, rkey, cid, cbor) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    repo.as_str(),
                    rec.collection.as_str(),
                    rec.rkey.as_str(),
                    rec.cid.to_string(),
                    rec.cbor.as_ref(),
                ],
            )
            .map_err(db_err)?;
        }
        tx.execute(
            "INSERT INTO repo_heads (repo, rev, data, lthash_state, status) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(repo) DO UPDATE SET rev = excluded.rev, data = excluded.data, lthash_state = excluded.lthash_state, status = excluded.status",
            params![
                repo.as_str(),
                new_head.rev.as_ref().map(Tid::as_str),
                new_head.data.as_slice(),
                new_head.lthash_state.as_slice(),
                status_to_str(new_head.status),
            ],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    async fn remove_repo(&self, repo: &Did, space_rev: Option<&Tid>) -> Result<(), DaemonError> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        Self::ensure_not_purged(&tx)?;
        tx.execute(
            "DELETE FROM records WHERE repo = ?1",
            params![repo.as_str()],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM repo_heads WHERE repo = ?1",
            params![repo.as_str()],
        )
        .map_err(db_err)?;
        if let Some(sr) = space_rev {
            let cur: Option<String> = tx
                .query_row("SELECT space_rev FROM space_meta WHERE id = 1", [], |r| {
                    r.get(0)
                })
                .map_err(db_err)?;
            if cur.as_deref().is_none_or(|c| sr.as_str() > c) {
                tx.execute(
                    "UPDATE space_meta SET space_rev = ?1 WHERE id = 1",
                    params![sr.as_str()],
                )
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    async fn set_writer_status(&self, repo: &Did, status: WriterStatus) -> Result<(), DaemonError> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        Self::ensure_not_purged(&conn)?;
        let updated = conn
            .execute(
                "UPDATE repo_heads SET status = ?1 WHERE repo = ?2",
                params![status_to_str(status), repo.as_str()],
            )
            .map_err(db_err)?;
        if updated == 0 {
            let empty = rsky_space::LtHash::new();
            conn.execute(
                "INSERT INTO repo_heads (repo, rev, data, lthash_state, status) VALUES (?1, NULL, ?2, ?3, ?4)",
                params![
                    repo.as_str(),
                    empty.hash().as_slice(),
                    empty.state_bytes().as_slice(),
                    status_to_str(status),
                ],
            )
            .map_err(db_err)?;
        }
        Ok(())
    }

    async fn list_repos(&self) -> Result<Vec<Did>, DaemonError> {
        let conn = self.conn.lock().expect("sqlite lock poisoned");
        let mut stmt = conn
            .prepare("SELECT repo FROM repo_heads ORDER BY repo")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(Did::parse(row.map_err(db_err)?)?);
        }
        Ok(out)
    }

    async fn purge_space(&self) -> Result<(), DaemonError> {
        let mut conn = self.conn.lock().expect("sqlite lock poisoned");
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute("DELETE FROM records", []).map_err(db_err)?;
        tx.execute("DELETE FROM repo_heads", []).map_err(db_err)?;
        tx.execute(
            "UPDATE space_meta SET space_rev = NULL, last_synced_at = NULL, authority_pds = NULL, purged = 1 WHERE id = 1",
            [],
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_space::car::cid_for_block;
    use rsky_space::star::json_to_canonical_cbor;
    use rsky_space::LtHash;

    fn make_rec(rkey: &str, text: &str) -> CanonicalRecord {
        let cbor = Bytes::from(json_to_canonical_cbor(&serde_json::json!({"text": text})).unwrap());
        let cid = cid_for_block(0x71, &cbor);
        CanonicalRecord {
            collection: Nsid::parse("com.example.post").unwrap(),
            rkey: RecordKey::parse(rkey).unwrap(),
            cid,
            cbor,
        }
    }

    #[tokio::test]
    async fn sqlite_store_atomic_lifecycle_and_purge_fence() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("space.sqlite");
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let store = SqliteStore::open(&db_path, space.clone()).unwrap();
        let mem = SqliteStore::open_in_memory(space.clone()).unwrap();
        assert!(mem.list_repos().await.unwrap().is_empty());

        let alice = Did::parse("did:plc:alice").unwrap();
        let bob = Did::parse("did:plc:bob").unwrap();
        let r1 = make_rec("3jzfcijpj2z2a", "v1");
        let r1_v2 = make_rec("3jzfcijpj2z2a", "v2");
        let r2 = make_rec("3jzfcijpj2z2b", "b");

        let lt = LtHash::new();
        let rev = Tid::parse("3jzfcijpj2z2c").unwrap();
        let head = RepoHead {
            rev: Some(rev.clone()),
            data: lt.hash(),
            lthash_state: lt.state_bytes(),
            status: WriterStatus::Active,
            host: None,
        };
        let delta = VerifiedRepoDelta {
            ops: vec![
                RecordOp::Superseded {
                    collection: r1.collection.clone(),
                    rkey: r1.rkey.clone(),
                    cid: r1.cid,
                    prev_cid: None,
                },
                RecordOp::Create(r2.clone()),
                RecordOp::Update {
                    record: r1_v2.clone(),
                    prev_cid: r1.cid,
                },
                RecordOp::Delete {
                    collection: r2.collection.clone(),
                    rkey: r2.rkey.clone(),
                    prev_cid: r2.cid,
                },
            ],
            final_rev: rev.clone(),
            final_data: head.data,
        };
        store
            .commit_repo_delta(&alice, &delta, &head)
            .await
            .unwrap();
        assert_eq!(
            store.get_record(&alice, &r1.collection, &r1.rkey).unwrap(),
            Some(r1_v2.clone())
        );
        assert!(store
            .get_record(&alice, &r2.collection, &r2.rkey)
            .unwrap()
            .is_none());

        let snap = VerifiedRepoSnapshot {
            records: vec![r1_v2],
            rev: rev.clone(),
            data: head.data,
        };
        store
            .replace_repo_snapshot(&alice, &snap, &head)
            .await
            .unwrap();
        assert_eq!(store.repo_head(&alice).await.unwrap(), Some(head.clone()));

        for status in [
            WriterStatus::Takendown,
            WriterStatus::Deactivated,
            WriterStatus::Suspended,
            WriterStatus::Active,
        ] {
            store.set_writer_status(&bob, status).await.unwrap();
            assert_eq!(store.repo_head(&bob).await.unwrap().unwrap().status, status);
        }
        assert!(status_from_str("bogus").is_err());
        assert_eq!(
            store.list_repos().await.unwrap(),
            vec![alice.clone(), bob.clone()]
        );

        let mut meta = store.space_meta().await.unwrap();
        meta.space_rev = Some(Tid::parse("3jzfcijpj2z2d").unwrap());
        meta.last_synced_at = Some(Utc::now());
        meta.authority_pds = Some(Url::parse("https://pds.example.com").unwrap());
        store.save_space_meta(&meta).await.unwrap();
        assert_eq!(store.space_meta().await.unwrap().space_rev, meta.space_rev);

        store
            .remove_repo(&bob, Some(&Tid::parse("3jzfcijpj2z2e").unwrap()))
            .await
            .unwrap();
        assert!(store.repo_head(&bob).await.unwrap().is_none());

        store.purge_space().await.unwrap();
        assert!(store.list_repos().await.unwrap().is_empty());
        assert!(matches!(
            store.save_space_meta(&meta).await,
            Err(DaemonError::SpaceDeleted)
        ));

        // Corrupt CID in DB triggers InvalidSyntax on get_record.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO records (repo, collection, rkey, cid, cbor) VALUES (?1, ?2, ?3, 'not-a-cid', X'a0')",
                params![alice.as_str(), r1.collection.as_str(), r1.rkey.as_str()],
            )
            .unwrap();
        }
        assert!(matches!(
            store.get_record(&alice, &r1.collection, &r1.rkey),
            Err(DaemonError::InvalidSyntax { kind: "cid", .. })
        ));

        // Opening an existing DB file for a different space returns SpaceMismatch.
        let other_space = SpaceId::parse("at:space/did:plc:auth/com.example.f/other").unwrap();
        assert!(matches!(
            SqliteStore::open(&db_path, other_space),
            Err(DaemonError::SpaceMismatch { .. })
        ));

        // Opening in a non-existent directory exercises db_err.
        assert!(matches!(
            SqliteStore::open("/nonexistent-rsky-daemon-dir/test.sqlite", space),
            Err(DaemonError::Store(_))
        ));
    }
}
