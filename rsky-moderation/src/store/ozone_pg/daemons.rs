use super::pg_err;
use chrono::{DateTime, Utc};
use rsky_moderation_core::ModError;
use tokio_postgres::{GenericClient, Row};

pub const SQL_FETCH_PENDING_REPO_PUSH_EVENTS: &str = r#"
SELECT id, "eventType", "subjectDid", "takedownRef", attempts, "lastAttempted"
FROM public.repo_push_event
WHERE "confirmedAt" IS NULL
ORDER BY id ASC
LIMIT $1
FOR UPDATE SKIP LOCKED
"#;

pub const SQL_FETCH_PENDING_BLOB_PUSH_EVENTS: &str = r#"
SELECT id, "eventType", "subjectDid", "subjectBlobCid", "subjectUri", "takedownRef", attempts, "lastAttempted"
FROM public.blob_push_event
WHERE "confirmedAt" IS NULL
ORDER BY id ASC
LIMIT $1
FOR UPDATE SKIP LOCKED
"#;

pub const PUSH_MAX_ATTEMPTS: i32 = 10;
pub const QUEUE_ROUTER_LOOKBACK_IDS: i32 = 1000;
pub const STRIKE_EXPIRY_JOB: &str = "strike_expiry";
pub const QUEUE_ROUTER_JOB: &str = "queue_router";
pub const STATS_MATERIALIZED_VIEWS: [&str; 4] = [
    "account_events_stats",
    "record_events_stats",
    "account_record_events_stats",
    "account_record_status_stats",
];
const REASON_OTHER: &str = "com.atproto.moderation.defs#reasonOther";

const SQL_CLAIM_PENDING_REPO_PUSH_EVENTS: &str = r#"
SELECT id, "eventType", "subjectDid", "takedownRef", attempts, "lastAttempted"
FROM public.repo_push_event
WHERE "confirmedAt" IS NULL
  AND attempts < $1
  AND ("lastAttempted" IS NULL OR "lastAttempted" <= $2)
  AND id > $3
  AND "eventType" = ANY($5)
ORDER BY id ASC
LIMIT $4
"#;

const SQL_CLAIM_PENDING_BLOB_PUSH_EVENTS: &str = r#"
SELECT id, "eventType", "subjectDid", "subjectBlobCid", "subjectUri", "takedownRef", attempts, "lastAttempted"
FROM public.blob_push_event
WHERE "confirmedAt" IS NULL
  AND attempts < $1
  AND ("lastAttempted" IS NULL OR "lastAttempted" <= $2)
  AND id > $3
  AND "eventType" = ANY($5)
ORDER BY id ASC
LIMIT $4
"#;

pub async fn try_acquire_leader_lock<C: GenericClient>(
    client: &C,
    lock_key: i64,
) -> Result<bool, ModError> {
    client
        .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
        .await
        .map_err(pg_err)?
        .try_get(0)
        .map_err(pg_err)
}

pub async fn release_leader_lock<C: GenericClient>(
    client: &C,
    lock_key: i64,
) -> Result<bool, ModError> {
    client
        .query_one("SELECT pg_advisory_unlock($1)", &[&lock_key])
        .await
        .map_err(pg_err)?
        .try_get(0)
        .map_err(pg_err)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPushEventRow {
    pub id: i32,
    pub event_type: String,
    pub subject_did: String,
    pub takedown_ref: Option<String>,
    pub attempts: i32,
    pub last_attempted: Option<DateTime<Utc>>,
}

impl RepoPushEventRow {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            id: row.try_get("id").map_err(pg_err)?,
            event_type: row.try_get("eventType").map_err(pg_err)?,
            subject_did: row.try_get("subjectDid").map_err(pg_err)?,
            takedown_ref: row.try_get("takedownRef").map_err(pg_err)?,
            attempts: row.try_get("attempts").map_err(pg_err)?,
            last_attempted: row.try_get("lastAttempted").map_err(pg_err)?,
        })
    }
}

pub async fn claim_pending_repo_push_events<C: GenericClient>(
    client: &C,
    after_id: i32,
    retry_before: DateTime<Utc>,
    limit: i64,
    event_types: &[&str],
) -> Result<Vec<RepoPushEventRow>, ModError> {
    if event_types.is_empty() {
        return Ok(Vec::new());
    }
    client
        .query(
            SQL_CLAIM_PENDING_REPO_PUSH_EVENTS,
            &[
                &PUSH_MAX_ATTEMPTS,
                &retry_before,
                &after_id,
                &limit,
                &event_types,
            ],
        )
        .await
        .map_err(pg_err)?
        .iter()
        .map(RepoPushEventRow::from_row)
        .collect()
}

pub async fn mark_repo_push_confirmed<C: GenericClient>(
    client: &C,
    id: i32,
    expected_takedown_ref: Option<&str>,
    expected_attempts: i32,
    now: DateTime<Utc>,
) -> Result<bool, ModError> {
    let n = client
        .execute(
            r#"UPDATE public.repo_push_event
SET "confirmedAt" = $2
WHERE id = $1
  AND "confirmedAt" IS NULL
  AND "takedownRef" IS NOT DISTINCT FROM $3
  AND attempts = $4"#,
            &[&id, &now, &expected_takedown_ref, &expected_attempts],
        )
        .await
        .map_err(pg_err)?;
    Ok(n > 0)
}

pub async fn mark_repo_push_failed<C: GenericClient>(
    client: &C,
    id: i32,
    expected_takedown_ref: Option<&str>,
    expected_attempts: i32,
    now: DateTime<Utc>,
) -> Result<bool, ModError> {
    let n = client
        .execute(
            r#"UPDATE public.repo_push_event
SET attempts = attempts + 1, "lastAttempted" = $2
WHERE id = $1
  AND "confirmedAt" IS NULL
  AND "takedownRef" IS NOT DISTINCT FROM $3
  AND attempts = $4"#,
            &[&id, &now, &expected_takedown_ref, &expected_attempts],
        )
        .await
        .map_err(pg_err)?;
    Ok(n > 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobPushEventRow {
    pub id: i32,
    pub event_type: String,
    pub subject_did: String,
    pub subject_blob_cid: String,
    pub subject_uri: Option<String>,
    pub takedown_ref: Option<String>,
    pub attempts: i32,
    pub last_attempted: Option<DateTime<Utc>>,
}

impl BlobPushEventRow {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            id: row.try_get("id").map_err(pg_err)?,
            event_type: row.try_get("eventType").map_err(pg_err)?,
            subject_did: row.try_get("subjectDid").map_err(pg_err)?,
            subject_blob_cid: row.try_get("subjectBlobCid").map_err(pg_err)?,
            subject_uri: row.try_get("subjectUri").map_err(pg_err)?,
            takedown_ref: row.try_get("takedownRef").map_err(pg_err)?,
            attempts: row.try_get("attempts").map_err(pg_err)?,
            last_attempted: row.try_get("lastAttempted").map_err(pg_err)?,
        })
    }
}

pub async fn claim_pending_blob_push_events<C: GenericClient>(
    client: &C,
    after_id: i32,
    retry_before: DateTime<Utc>,
    limit: i64,
    event_types: &[&str],
) -> Result<Vec<BlobPushEventRow>, ModError> {
    if event_types.is_empty() {
        return Ok(Vec::new());
    }
    client
        .query(
            SQL_CLAIM_PENDING_BLOB_PUSH_EVENTS,
            &[
                &PUSH_MAX_ATTEMPTS,
                &retry_before,
                &after_id,
                &limit,
                &event_types,
            ],
        )
        .await
        .map_err(pg_err)?
        .iter()
        .map(BlobPushEventRow::from_row)
        .collect()
}

pub async fn mark_blob_push_confirmed<C: GenericClient>(
    client: &C,
    id: i32,
    expected_takedown_ref: Option<&str>,
    expected_attempts: i32,
    now: DateTime<Utc>,
) -> Result<bool, ModError> {
    let n = client
        .execute(
            r#"UPDATE public.blob_push_event
SET "confirmedAt" = $2
WHERE id = $1
  AND "confirmedAt" IS NULL
  AND "takedownRef" IS NOT DISTINCT FROM $3
  AND attempts = $4"#,
            &[&id, &now, &expected_takedown_ref, &expected_attempts],
        )
        .await
        .map_err(pg_err)?;
    Ok(n > 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExhaustedPushCounts {
    pub repo: i64,
    pub blob: i64,
}

impl ExhaustedPushCounts {
    pub const fn total(self) -> i64 {
        self.repo + self.blob
    }
}

pub async fn count_exhausted_push_events<C: GenericClient>(
    client: &C,
) -> Result<ExhaustedPushCounts, ModError> {
    let row = client
        .query_one(
            r#"SELECT
    (SELECT count(*) FROM public.repo_push_event WHERE "confirmedAt" IS NULL AND attempts >= $1) AS repo_count,
    (SELECT count(*) FROM public.blob_push_event WHERE "confirmedAt" IS NULL AND attempts >= $1) AS blob_count"#,
            &[&PUSH_MAX_ATTEMPTS],
        )
        .await
        .map_err(pg_err)?;
    Ok(ExhaustedPushCounts {
        repo: row.try_get("repo_count").map_err(pg_err)?,
        blob: row.try_get("blob_count").map_err(pg_err)?,
    })
}

pub async fn mark_blob_push_failed<C: GenericClient>(
    client: &C,
    id: i32,
    expected_takedown_ref: Option<&str>,
    expected_attempts: i32,
    now: DateTime<Utc>,
) -> Result<bool, ModError> {
    let n = client
        .execute(
            r#"UPDATE public.blob_push_event
SET attempts = attempts + 1, "lastAttempted" = $2
WHERE id = $1
  AND "confirmedAt" IS NULL
  AND "takedownRef" IS NOT DISTINCT FROM $3
  AND attempts = $4"#,
            &[&id, &now, &expected_takedown_ref, &expected_attempts],
        )
        .await
        .map_err(pg_err)?;
    Ok(n > 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredSubject {
    pub did: String,
    pub record_path: String,
    pub record_cid: Option<String>,
    pub last_reviewed_by: Option<String>,
    pub blob_cids: Vec<String>,
}

impl ExpiredSubject {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        let raw_blobs: Option<serde_json::Value> = row.try_get("blobCids").map_err(pg_err)?;
        let blob_cids = raw_blobs
            .and_then(|v| v.as_array().cloned())
            .map(|items| {
                items
                    .into_iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            did: row.try_get("did").map_err(pg_err)?,
            record_path: row.try_get("recordPath").map_err(pg_err)?,
            record_cid: row.try_get("recordCid").map_err(pg_err)?,
            last_reviewed_by: row.try_get("lastReviewedBy").map_err(pg_err)?,
            blob_cids,
        })
    }
}

async fn find_expired<C: GenericClient>(
    client: &C,
    predicate: &str,
    now_iso: &str,
    limit: i64,
) -> Result<Vec<ExpiredSubject>, ModError> {
    let sql = format!(
        r#"SELECT did, "recordPath", "recordCid", "lastReviewedBy", "blobCids"
FROM public.moderation_subject_status
WHERE {predicate} AND "convoId" = ''
ORDER BY id ASC
LIMIT $2"#
    );
    client
        .query(&sql, &[&now_iso, &limit])
        .await
        .map_err(pg_err)?
        .iter()
        .map(ExpiredSubject::from_row)
        .collect()
}

pub async fn find_expired_suspensions<C: GenericClient>(
    client: &C,
    now_iso: &str,
    limit: i64,
) -> Result<Vec<ExpiredSubject>, ModError> {
    find_expired(
        client,
        r#"takendown = true AND "suspendUntil" IS NOT NULL AND "suspendUntil" <= $1"#,
        now_iso,
        limit,
    )
    .await
}

pub async fn find_expired_mutes<C: GenericClient>(
    client: &C,
    now_iso: &str,
    limit: i64,
) -> Result<Vec<ExpiredSubject>, ModError> {
    find_expired(
        client,
        r#""muteUntil" IS NOT NULL AND "muteUntil" <= $1"#,
        now_iso,
        limit,
    )
    .await
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredTagGroup {
    pub did: String,
    pub record_path: String,
    pub record_cid: Option<String>,
    pub created_by: String,
    pub ids: Vec<i32>,
    pub tags_to_remove: Vec<String>,
}

pub async fn find_expired_tags<C: GenericClient>(
    client: &C,
    now_iso: &str,
    limit: i64,
) -> Result<Vec<ExpiredTagGroup>, ModError> {
    let rows = client
        .query(
            r#"SELECT t.did, t."recordPath", t."createdBy",
       MAX(s."recordCid") AS "recordCid",
       array_agg(t.id ORDER BY t.id) AS ids,
       COALESCE(array_agg(DISTINCT t.tag) FILTER (WHERE s.tags ? t.tag), '{}'::varchar[]) AS tags
FROM public.expiring_tag t
LEFT JOIN public.moderation_subject_status s
  ON s.did = t.did AND s."recordPath" = t."recordPath" AND s."convoId" = t."convoId"
WHERE t."expiresAt" <= $1 AND t."convoId" = ''
GROUP BY t.did, t."recordPath", t."createdBy"
ORDER BY min(t.id)
LIMIT $2"#,
            &[&now_iso, &limit],
        )
        .await
        .map_err(pg_err)?;
    rows.iter()
        .map(|r| {
            Ok(ExpiredTagGroup {
                did: r.try_get("did").map_err(pg_err)?,
                record_path: r.try_get("recordPath").map_err(pg_err)?,
                record_cid: r.try_get("recordCid").map_err(pg_err)?,
                created_by: r.try_get("createdBy").map_err(pg_err)?,
                ids: r.try_get("ids").map_err(pg_err)?,
                tags_to_remove: r.try_get("tags").map_err(pg_err)?,
            })
        })
        .collect()
}

pub async fn delete_expiring_tags<C: GenericClient>(
    client: &C,
    ids: &[i32],
) -> Result<u64, ModError> {
    client
        .execute(
            "DELETE FROM public.expiring_tag WHERE id = ANY($1)",
            &[&ids],
        )
        .await
        .map_err(pg_err)
}

async fn init_job_cursor<C: GenericClient>(client: &C, job: &str) -> Result<(), ModError> {
    client
        .execute(
            "INSERT INTO public.job_cursor (job, cursor) VALUES ($1, NULL) ON CONFLICT DO NOTHING",
            &[&job],
        )
        .await
        .map_err(pg_err)?;
    Ok(())
}

async fn lock_job_cursor<C: GenericClient>(
    client: &C,
    job: &str,
) -> Result<Option<String>, ModError> {
    init_job_cursor(client, job).await?;
    client
        .query_one(
            "SELECT cursor FROM public.job_cursor WHERE job = $1 FOR UPDATE",
            &[&job],
        )
        .await
        .map_err(pg_err)?
        .try_get(0)
        .map_err(pg_err)
}

pub(crate) async fn set_job_cursor<C: GenericClient>(
    client: &C,
    job: &str,
    cursor: &str,
) -> Result<(), ModError> {
    client
        .execute(
            "UPDATE public.job_cursor SET cursor = $2 WHERE job = $1",
            &[&job, &cursor],
        )
        .await
        .map_err(pg_err)?;
    Ok(())
}

pub async fn get_job_cursor<C: GenericClient>(
    client: &C,
    job: &str,
) -> Result<Option<String>, ModError> {
    Ok(client
        .query_opt(
            "SELECT cursor FROM public.job_cursor WHERE job = $1",
            &[&job],
        )
        .await
        .map_err(pg_err)?
        .map(|r| r.try_get::<_, Option<String>>(0))
        .transpose()
        .map_err(pg_err)?
        .flatten())
}

/// Recomputes `account_strike` for every subject whose strikes expired since the last cursor.
/// Callers must run this inside a transaction so the cursor row lock serializes instances.
pub async fn expire_strikes<C: GenericClient>(client: &C, now_iso: &str) -> Result<u64, ModError> {
    let cursor = lock_job_cursor(client, STRIKE_EXPIRY_JOB).await?;
    let updated = client
        .execute(
            r#"WITH affected AS (
    SELECT DISTINCT "subjectDid" FROM public.moderation_event
    WHERE "strikeExpiresAt" IS NOT NULL AND "strikeExpiresAt" <= $1 AND "strikeCount" <> 0
      AND ($2::varchar IS NULL OR "strikeExpiresAt" >= $2::varchar)
)
INSERT INTO public.account_strike (did, "activeStrikeCount", "totalStrikeCount", "firstStrikeAt", "lastStrikeAt")
SELECT e."subjectDid",
       COALESCE(sum(e."strikeCount") FILTER (WHERE e."strikeExpiresAt" IS NULL OR e."strikeExpiresAt" > $1), 0)::int,
       sum(e."strikeCount")::int,
       min(e."createdAt"),
       max(e."createdAt")
FROM public.moderation_event e
JOIN affected a ON a."subjectDid" = e."subjectDid"
WHERE e."strikeCount" <> 0
GROUP BY e."subjectDid"
ON CONFLICT (did) DO UPDATE SET
    "activeStrikeCount" = EXCLUDED."activeStrikeCount",
    "totalStrikeCount" = EXCLUDED."totalStrikeCount",
    "firstStrikeAt" = EXCLUDED."firstStrikeAt",
    "lastStrikeAt" = EXCLUDED."lastStrikeAt""#,
            &[&now_iso, &cursor],
        )
        .await
        .map_err(pg_err)?;
    set_job_cursor(client, STRIKE_EXPIRY_JOB, now_iso).await?;
    Ok(updated)
}

pub const MV_REFRESH_STATEMENT_TIMEOUT_MS: u64 = 600_000;
pub const MV_REFRESH_LOCK_TIMEOUT_MS: u64 = 60_000;

/// Refreshes each stats materialized view on its own discarded session with bounded
/// `statement_timeout` (10m) and `lock_timeout` (1m), matching upstream Ozone.
/// Per-view errors are logged without aborting the remaining views, and sessions are
/// taken out of the pool on exit so timeout `SET` values never leak into pooled queries.
pub async fn refresh_stats_materialized_views(
    pool: &deadpool_postgres::Pool,
) -> Result<usize, ModError> {
    let mut refreshed = 0;
    for view in STATS_MATERIALIZED_VIEWS {
        let conn = pool.get().await.map_err(crate::store::ozone_pg::pool_err)?;
        let res: Result<(), ModError> = async {
            conn.batch_execute(&format!(
                "SET statement_timeout = '{MV_REFRESH_STATEMENT_TIMEOUT_MS}'; \
                 SET lock_timeout = '{MV_REFRESH_LOCK_TIMEOUT_MS}';"
            ))
            .await
            .map_err(pg_err)?;
            let populated: bool = conn
                .query_one(
                    "SELECT ispopulated FROM pg_matviews WHERE schemaname = 'public' AND matviewname = $1",
                    &[&view],
                )
                .await
                .map_err(pg_err)?
                .try_get(0)
                .map_err(pg_err)?;
            let mode = if populated { "CONCURRENTLY " } else { "" };
            conn.batch_execute(&format!("REFRESH MATERIALIZED VIEW {mode}public.{view}"))
                .await
                .map_err(pg_err)?;
            Ok(())
        }
        .await;
        // Discard the session so its SET statement_timeout/lock_timeout cannot leak into the pool.
        let _discarded = deadpool_postgres::Object::take(conn);
        match res {
            Ok(()) => refreshed += 1,
            Err(err) => {
                tracing::error!(
                    view,
                    error = %err,
                    "failed to refresh materialized view"
                );
            }
        }
    }
    Ok(refreshed)
}

/// Materializes `report` rows for new report events and advances the `queue_router` cursor
/// past exactly the events it wrote. Queue matching is not configured here, so every report
/// lands in the unassigned queue (`-1`), matching upstream behavior when no queue matches.
/// Callers must run this inside a transaction.
pub async fn advance_queue_router_cursor<C: GenericClient>(
    client: &C,
    now_iso: &str,
    batch_size: i64,
) -> Result<u64, ModError> {
    let cursor = lock_job_cursor(client, QUEUE_ROUTER_JOB).await?;
    let after: Option<i32> = cursor
        .as_deref()
        .map(|c| {
            c.parse::<i32>()
                .map_err(|_| ModError::Internal(format!("invalid queue_router cursor: {c}")))
        })
        .transpose()?;
    let row = client
        .query_one(
            r#"WITH batch AS (
    SELECT id, "createdBy", "subjectDid", "subjectUri", meta
    FROM public.moderation_event me
    WHERE me.action = 'tools.ozone.moderation.defs#modEventReport'
      AND ($1::int IS NULL OR me.id > GREATEST(0, $1::int - $2::int))
      AND age(me.xmin) > age(((pg_snapshot_xmin(pg_current_snapshot())::text::bigint) & 4294967295)::text::xid)
      AND NOT EXISTS (SELECT 1 FROM public.report r WHERE r."eventId" = me.id)
    ORDER BY me.id ASC
    LIMIT $3
), ins AS (
    INSERT INTO public.report
        ("eventId", "reporterDid", "queueId", "queuedAt", "isMuted", status, "reportType",
         did, "recordPath", "createdAt", "updatedAt")
    SELECT id, "createdBy", -1, NULL,
           COALESCE(meta->>'isReporterMuted' = 'true' OR meta->>'isSubjectMuted' = 'true', false),
           'open', COALESCE(meta->>'reportType', $4),
           "subjectDid",
           CASE WHEN "subjectUri" IS NULL THEN ''
                ELSE split_part("subjectUri", '/', 4) || '/' || split_part("subjectUri", '/', 5) END,
           $5, $5
    FROM batch
    ON CONFLICT ("eventId") DO NOTHING
    RETURNING id
)
SELECT (SELECT max(id) FROM batch) AS max_id, (SELECT count(*) FROM ins) AS inserted"#,
            &[
                &after,
                &QUEUE_ROUTER_LOOKBACK_IDS,
                &batch_size,
                &REASON_OTHER,
                &now_iso,
            ],
        )
        .await
        .map_err(pg_err)?;
    let max_id: Option<i32> = row.try_get("max_id").map_err(pg_err)?;
    let inserted: i64 = row.try_get("inserted").map_err(pg_err)?;
    if let Some(max_id) = max_id {
        let next_cursor = after.map_or(max_id, |prev| prev.max(max_id));
        set_job_cursor(client, QUEUE_ROUTER_JOB, &next_cursor.to_string()).await?;
    }
    Ok(u64::try_from(inserted).unwrap_or(0))
}
