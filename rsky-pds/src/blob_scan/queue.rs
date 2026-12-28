//! The queue of uploaded blobs waiting to be scanned.
//!
//! It lives in a database of its own, outside every actor store, so turning
//! scanning on changes no actor's schema. A row is deleted as soon as its
//! scan is settled, which keeps the file the size of the work in flight and
//! forgets the uploader's address with it. A row the scanner refused for
//! good stays as `failed` for an operator to see.

use crate::db::migrator::{migrate_to_latest, Migration, MigrationSet};
use crate::db::sqlite::Db;
use anyhow::Result;
use chrono::{DateTime, Utc};
use rsky_common::RFC3339_VARIANT;
use rusqlite::params;
use std::path::Path;

const MIGRATIONS: &[Migration] = &[Migration {
    name: "001",
    sql: "CREATE TABLE blob_scan_job (\
            did TEXT NOT NULL, \
            cid TEXT NOT NULL, \
            temp_key TEXT, \
            mime_type TEXT NOT NULL, \
            size INTEGER NOT NULL, \
            mod_version INTEGER NOT NULL DEFAULT 0, \
            state TEXT NOT NULL, \
            attempts INTEGER NOT NULL DEFAULT 0, \
            next_attempt_at TEXT NOT NULL, \
            caller_ip TEXT, \
            last_error TEXT, \
            created_at TEXT NOT NULL, \
            updated_at TEXT NOT NULL, \
            PRIMARY KEY (did, cid)\
          );\
          CREATE INDEX blob_scan_job_due_idx ON blob_scan_job (state, next_attempt_at);",
}];

const MIGRATION_SET: MigrationSet = MigrationSet {
    shared: &[],
    local: MIGRATIONS,
    legacy: None,
};

const PENDING: &str = "pending";
const FAILED: &str = "failed";

/// One uploaded blob to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanJob {
    pub did: String,
    pub cid: String,
    /// Where the upload was first stored; it may have been promoted since.
    pub temp_key: Option<String>,
    pub mime_type: String,
    pub size: i64,
    /// The blob's moderation version when it was queued.
    pub mod_version: i64,
    pub attempts: u32,
    pub caller_ip: Option<String>,
}

/// How many jobs wait for a scan and how many were refused for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueDepth {
    pub pending: i64,
    pub failed: i64,
}

#[derive(Clone)]
pub struct ScanQueue {
    db: Db,
}

fn stamp(at: DateTime<Utc>) -> String {
    at.format(RFC3339_VARIANT).to_string()
}

impl ScanQueue {
    pub async fn open(location: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = location
            .as_ref()
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let db = Db::open(location)?;
        migrate_to_latest(&db, MIGRATION_SET).await?;
        Ok(ScanQueue { db })
    }

    /// Queues a job due at once. The same blob uploaded again takes the
    /// earlier row's place, whatever state it was left in.
    pub async fn enqueue(&self, job: ScanJob, now: DateTime<Utc>) -> Result<()> {
        let now = stamp(now);
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO blob_scan_job \
                     (did, cid, temp_key, mime_type, size, mod_version, state, attempts, \
                      next_attempt_at, caller_ip, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?8, ?8) \
                     ON CONFLICT (did, cid) DO UPDATE SET \
                     temp_key = excluded.temp_key, mime_type = excluded.mime_type, \
                     size = excluded.size, mod_version = excluded.mod_version, \
                     state = excluded.state, attempts = 0, \
                     next_attempt_at = excluded.next_attempt_at, \
                     caller_ip = excluded.caller_ip, last_error = NULL, \
                     updated_at = excluded.updated_at",
                    params![
                        job.did,
                        job.cid,
                        job.temp_key,
                        job.mime_type,
                        job.size,
                        job.mod_version,
                        PENDING,
                        now,
                        job.caller_ip
                    ],
                )?;
                Ok(())
            })
            .await
    }

    /// The pending jobs whose next attempt is due, earliest first.
    pub async fn due(&self, now: DateTime<Utc>, limit: usize) -> Result<Vec<ScanJob>> {
        let now = stamp(now);
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT did, cid, temp_key, mime_type, size, mod_version, attempts, caller_ip \
                     FROM blob_scan_job WHERE state = ?1 AND next_attempt_at <= ?2 \
                     ORDER BY next_attempt_at LIMIT ?3",
                )?;
                let jobs = stmt
                    .query_map(params![PENDING, now, limit as i64], |row| {
                        Ok(ScanJob {
                            did: row.get(0)?,
                            cid: row.get(1)?,
                            temp_key: row.get(2)?,
                            mime_type: row.get(3)?,
                            size: row.get(4)?,
                            mod_version: row.get(5)?,
                            attempts: row.get(6)?,
                            caller_ip: row.get(7)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(jobs)
            })
            .await
    }

    /// Forgets a settled job.
    pub async fn complete(&self, did: &str, cid: &str) -> Result<()> {
        let (did, cid) = (did.to_owned(), cid.to_owned());
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM blob_scan_job WHERE did = ?1 AND cid = ?2",
                    params![did, cid],
                )?;
                Ok(())
            })
            .await
    }

    /// Leaves a job for another attempt at `next_attempt_at`.
    pub async fn retry(
        &self,
        did: &str,
        cid: &str,
        next_attempt_at: DateTime<Utc>,
        error: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        self.settle(did, cid, PENDING, Some(next_attempt_at), error, now)
            .await
    }

    /// Marks a job the scanner refused for good; it is not attempted again
    /// unless the blob is uploaded again, and the uploader's address is
    /// forgotten.
    pub async fn fail(&self, did: &str, cid: &str, error: &str, now: DateTime<Utc>) -> Result<()> {
        self.settle(did, cid, FAILED, None, error, now).await
    }

    async fn settle(
        &self,
        did: &str,
        cid: &str,
        state: &'static str,
        next_attempt_at: Option<DateTime<Utc>>,
        error: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let (did, cid, error) = (did.to_owned(), cid.to_owned(), error.to_owned());
        let (next_attempt_at, now) = (next_attempt_at.map(stamp), stamp(now));
        self.db
            .run(move |conn| {
                conn.execute(
                    "UPDATE blob_scan_job SET state = ?1, attempts = attempts + 1, \
                     next_attempt_at = COALESCE(?2, next_attempt_at), last_error = ?3, \
                     updated_at = ?4, \
                     caller_ip = CASE WHEN ?1 = 'failed' THEN NULL ELSE caller_ip END \
                     WHERE did = ?5 AND cid = ?6",
                    params![state, next_attempt_at, error, now, did, cid],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn depth(&self) -> Result<QueueDepth> {
        self.db
            .run(|conn| {
                let count = |state: &str| -> Result<i64> {
                    Ok(conn.query_row(
                        "SELECT count(*) FROM blob_scan_job WHERE state = ?1",
                        [state],
                        |row| row.get(0),
                    )?)
                };
                Ok(QueueDepth {
                    pending: count(PENDING)?,
                    failed: count(FAILED)?,
                })
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000 + seconds, 0).unwrap()
    }

    fn job(cid: &str) -> ScanJob {
        ScanJob {
            did: "did:plc:alice".to_owned(),
            cid: cid.to_owned(),
            temp_key: Some(format!("temp-{cid}")),
            mime_type: "image/jpeg".to_owned(),
            size: 42,
            mod_version: 0,
            attempts: 0,
            caller_ip: Some("203.0.113.7".to_owned()),
        }
    }

    async fn queue() -> (tempfile::TempDir, ScanQueue) {
        let dir = tempfile::tempdir().unwrap();
        let queue = ScanQueue::open(dir.path().join("rsky/blob-scans.sqlite"))
            .await
            .unwrap();
        (dir, queue)
    }

    #[tokio::test]
    async fn a_job_is_due_at_once_and_forgotten_when_settled() {
        let (dir, queue) = queue().await;
        assert!(ScanQueue::open("/").await.is_err());
        queue.enqueue(job("bafy1"), at(0)).await.unwrap();
        queue.enqueue(job("bafy2"), at(1)).await.unwrap();
        assert!(queue.due(at(-1), 10).await.unwrap().is_empty());
        assert_eq!(queue.due(at(0), 10).await.unwrap(), vec![job("bafy1")]);
        let due = queue.due(at(5), 10).await.unwrap();
        assert_eq!(due, vec![job("bafy1"), job("bafy2")]);
        assert_eq!(queue.due(at(5), 1).await.unwrap(), vec![job("bafy1")]);
        assert_eq!(
            queue.depth().await.unwrap(),
            QueueDepth {
                pending: 2,
                failed: 0
            }
        );

        queue.complete("did:plc:alice", "bafy1").await.unwrap();
        queue
            .complete("did:plc:alice", "never-queued")
            .await
            .unwrap();
        assert_eq!(queue.due(at(5), 10).await.unwrap(), vec![job("bafy2")]);

        // the queue survives a restart
        drop(queue);
        let reopened = ScanQueue::open(dir.path().join("rsky/blob-scans.sqlite"))
            .await
            .unwrap();
        assert_eq!(reopened.due(at(5), 10).await.unwrap(), vec![job("bafy2")]);
    }

    #[tokio::test]
    async fn a_retried_job_waits_and_a_failed_one_is_left_alone() {
        let (_dir, queue) = queue().await;
        queue.enqueue(job("bafy1"), at(0)).await.unwrap();
        queue.enqueue(job("bafy2"), at(0)).await.unwrap();
        queue
            .retry("did:plc:alice", "bafy1", at(60), "scanner busy", at(1))
            .await
            .unwrap();
        queue
            .fail("did:plc:alice", "bafy2", "refused", at(1))
            .await
            .unwrap();
        assert!(queue.due(at(59), 10).await.unwrap().is_empty());
        let due = queue.due(at(60), 10).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].cid.as_str(), due[0].attempts), ("bafy1", 1));
        assert!(queue.due(at(100_000), 10).await.unwrap().len() == 1);
        assert_eq!(
            queue.depth().await.unwrap(),
            QueueDepth {
                pending: 1,
                failed: 1
            }
        );
        let kept: Vec<Option<String>> = queue
            .db
            .run(|conn| {
                let mut stmt = conn.prepare("SELECT caller_ip FROM blob_scan_job ORDER BY cid")?;
                let ips = stmt
                    .query_map([], |row| row.get(0))?
                    .collect::<Result<_, _>>()?;
                Ok(ips)
            })
            .await
            .unwrap();
        assert_eq!(kept, vec![Some("203.0.113.7".to_owned()), None]);

        // uploading the blob again queues a fresh attempt
        let mut again = job("bafy2");
        again.temp_key = Some("temp-again".to_owned());
        again.mod_version = 3;
        queue.enqueue(again.clone(), at(70)).await.unwrap();
        let due = queue.due(at(70), 10).await.unwrap();
        assert_eq!(due, vec![job("bafy1").with_attempts(1), again]);
    }

    impl ScanJob {
        fn with_attempts(mut self, attempts: u32) -> Self {
            self.attempts = attempts;
            self
        }
    }
}
