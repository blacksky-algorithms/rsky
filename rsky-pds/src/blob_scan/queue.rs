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
            queued_at TEXT NOT NULL, \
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanJob {
    pub did: String,
    pub cid: String,
    pub temp_key: Option<String>,
    pub mime_type: String,
    pub size: i64,
    pub mod_version: i64,
    pub attempts: u32,
    pub caller_ip: Option<String>,
    pub uploaded_at: String,
    pub queued_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueDepth {
    pub pending: i64,
    pub failed: i64,
}

#[derive(Clone)]
pub struct ScanQueue {
    db: Db,
}

pub fn stamp(at: DateTime<Utc>) -> String {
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

    /// The same blob uploaded again takes the earlier row's place, whatever
    /// state it was left in.
    pub async fn enqueue(&self, job: ScanJob) -> Result<()> {
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO blob_scan_job \
                     (did, cid, temp_key, mime_type, size, mod_version, state, attempts, \
                      next_attempt_at, caller_ip, queued_at, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?10, ?8, ?8) \
                     ON CONFLICT (did, cid) DO UPDATE SET \
                     temp_key = excluded.temp_key, mime_type = excluded.mime_type, \
                     size = excluded.size, mod_version = excluded.mod_version, \
                     state = excluded.state, attempts = 0, \
                     next_attempt_at = excluded.next_attempt_at, \
                     caller_ip = excluded.caller_ip, last_error = NULL, \
                     queued_at = excluded.queued_at, \
                     created_at = excluded.created_at, updated_at = excluded.updated_at",
                    params![
                        job.did,
                        job.cid,
                        job.temp_key,
                        job.mime_type,
                        job.size,
                        job.mod_version,
                        PENDING,
                        job.uploaded_at,
                        job.caller_ip,
                        job.queued_at
                    ],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn due(&self, now: DateTime<Utc>, limit: usize) -> Result<Vec<ScanJob>> {
        let now = stamp(now);
        self.db
            .run(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT did, cid, temp_key, mime_type, size, mod_version, attempts, \
                     caller_ip, created_at, queued_at \
                     FROM blob_scan_job WHERE state = ?1 AND next_attempt_at <= ?2 \
                     ORDER BY CASE WHEN attempts = 0 THEN 0 ELSE 1 END, next_attempt_at LIMIT ?3",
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
                            uploaded_at: row.get(8)?,
                            queued_at: row.get(9)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(jobs)
            })
            .await
    }

    /// Every change to a row names the upload it was read for, so settling
    /// one upload never touches the row a later upload of the same blob put
    /// in its place.
    async fn change(
        &self,
        job: &ScanJob,
        statement: &'static str,
        extra: Vec<Option<String>>,
    ) -> Result<()> {
        let mut values = vec![
            Some(job.did.clone()),
            Some(job.cid.clone()),
            job.temp_key.clone(),
        ];
        values.extend(extra);
        self.db
            .run(move |conn| {
                let sql = format!("{statement} WHERE did = ?1 AND cid = ?2 AND temp_key IS ?3");
                conn.execute(&sql, rusqlite::params_from_iter(values.iter()))?;
                Ok(())
            })
            .await
    }

    pub async fn complete(&self, job: &ScanJob) -> Result<()> {
        self.change(job, "DELETE FROM blob_scan_job", Vec::new())
            .await
    }

    pub async fn retry(
        &self,
        job: &ScanJob,
        next_attempt_at: DateTime<Utc>,
        error: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        self.change(
            job,
            "UPDATE blob_scan_job SET attempts = attempts + 1, next_attempt_at = ?4, \
             last_error = ?5, updated_at = ?6",
            vec![
                Some(stamp(next_attempt_at)),
                Some(error.to_owned()),
                Some(stamp(now)),
            ],
        )
        .await
    }

    /// A failed job is not attempted again unless the blob is uploaded
    /// again, and no longer holds the uploader's address.
    pub async fn fail(&self, job: &ScanJob, error: &str, now: DateTime<Utc>) -> Result<()> {
        self.change(
            job,
            "UPDATE blob_scan_job SET state = 'failed', attempts = attempts + 1, \
             caller_ip = NULL, last_error = ?4, updated_at = ?5",
            vec![Some(error.to_owned()), Some(stamp(now))],
        )
        .await
    }

    pub async fn requeue_failed(&self, now: DateTime<Utc>) -> Result<usize> {
        let now = stamp(now);
        self.db
            .run(move |conn| {
                let updated = conn.execute(
                    "UPDATE blob_scan_job SET state = ?1, attempts = 0, \
                     next_attempt_at = ?2, last_error = NULL, queued_at = ?2, updated_at = ?2 \
                     WHERE state = ?3",
                    params![PENDING, now, FAILED],
                )?;
                Ok(updated)
            })
            .await
    }

    pub async fn has_pending_for_did(&self, did: &str) -> Result<bool> {
        let did = did.to_owned();
        self.db
            .run(move |conn| {
                Ok(conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM blob_scan_job \
                     WHERE did = ?1 AND state = ?2)",
                    params![did, PENDING],
                    |row| row.get(0),
                )?)
            })
            .await
    }

    pub async fn is_pending(&self, did: &str, cid: &str) -> Result<bool> {
        let (did, cid) = (did.to_owned(), cid.to_owned());
        self.db
            .run(move |conn| {
                Ok(conn.query_row(
                    "SELECT EXISTS (SELECT 1 FROM blob_scan_job \
                     WHERE did = ?1 AND cid = ?2 AND state = ?3)",
                    params![did, cid, PENDING],
                    |row| row.get(0),
                )?)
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

    fn job(cid: &str, uploaded: i64) -> ScanJob {
        ScanJob {
            did: "did:plc:alice".to_owned(),
            cid: cid.to_owned(),
            temp_key: Some(format!("temp-{cid}")),
            mime_type: "image/jpeg".to_owned(),
            size: 42,
            mod_version: 0,
            attempts: 0,
            caller_ip: Some("203.0.113.7".to_owned()),
            uploaded_at: stamp(at(uploaded)),
            queued_at: stamp(at(uploaded)),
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
        queue.enqueue(job("bafy1", 0)).await.unwrap();
        queue.enqueue(job("bafy2", 1)).await.unwrap();
        assert!(queue.due(at(-1), 10).await.unwrap().is_empty());
        assert_eq!(queue.due(at(0), 10).await.unwrap(), vec![job("bafy1", 0)]);
        let due = queue.due(at(5), 10).await.unwrap();
        assert_eq!(due, vec![job("bafy1", 0), job("bafy2", 1)]);
        assert_eq!(queue.due(at(5), 1).await.unwrap(), vec![job("bafy1", 0)]);
        assert_eq!(
            queue.depth().await.unwrap(),
            QueueDepth {
                pending: 2,
                failed: 0
            }
        );
        assert!(queue.is_pending("did:plc:alice", "bafy1").await.unwrap());
        assert!(!queue.is_pending("did:plc:alice", "other").await.unwrap());

        queue.complete(&job("bafy1", 0)).await.unwrap();
        queue.complete(&job("never-queued", 0)).await.unwrap();
        assert!(!queue.is_pending("did:plc:alice", "bafy1").await.unwrap());
        assert_eq!(queue.due(at(5), 10).await.unwrap(), vec![job("bafy2", 1)]);

        // the queue survives a restart
        drop(queue);
        let reopened = ScanQueue::open(dir.path().join("rsky/blob-scans.sqlite"))
            .await
            .unwrap();
        assert_eq!(
            reopened.due(at(5), 10).await.unwrap(),
            vec![job("bafy2", 1)]
        );
    }

    #[tokio::test]
    async fn a_retried_job_waits_and_a_failed_one_is_left_alone() {
        let (_dir, queue) = queue().await;
        queue.enqueue(job("bafy1", 0)).await.unwrap();
        queue.enqueue(job("bafy2", 0)).await.unwrap();
        queue
            .retry(&job("bafy1", 0), at(60), "scanner busy", at(1))
            .await
            .unwrap();
        queue
            .fail(&job("bafy2", 0), "refused", at(1))
            .await
            .unwrap();
        assert!(queue.due(at(59), 10).await.unwrap().is_empty());
        let due = queue.due(at(60), 10).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].cid.as_str(), due[0].attempts), ("bafy1", 1));
        assert!(queue.due(at(100_000), 10).await.unwrap().len() == 1);
        assert!(!queue.is_pending("did:plc:alice", "bafy2").await.unwrap());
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

        // uploading the blob again queues a fresh attempt ahead of older retries
        let mut again = job("bafy2", 70);
        again.temp_key = Some("temp-again".to_owned());
        again.mod_version = 3;
        queue.enqueue(again.clone()).await.unwrap();
        let due = queue.due(at(70), 10).await.unwrap();
        let mut retried = job("bafy1", 0);
        retried.attempts = 1;
        assert_eq!(due, vec![again.clone(), retried]);

        // settling the earlier upload leaves the later one queued
        queue.complete(&job("bafy2", 0)).await.unwrap();
        queue.fail(&job("bafy2", 0), "late", at(71)).await.unwrap();
        queue
            .retry(&job("bafy2", 0), at(500), "late", at(71))
            .await
            .unwrap();
        assert_eq!(queue.due(at(70), 10).await.unwrap()[0], again);

        // requeue_failed resets failed jobs back to pending
        queue.fail(&again, "bad config", at(72)).await.unwrap();
        assert_eq!(queue.depth().await.unwrap().failed, 1);
        assert_eq!(queue.requeue_failed(at(73)).await.unwrap(), 1);
        assert_eq!(
            queue.depth().await.unwrap(),
            QueueDepth {
                pending: 2,
                failed: 0
            }
        );
    }
}
