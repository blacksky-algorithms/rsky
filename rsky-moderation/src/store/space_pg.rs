use crate::authz::ReadScope;
use crate::store::SpaceCommitOutcome;
use deadpool_postgres::Pool;
use rsky_moderation_core::space_sm::{
    DescNullsLastKey, SpaceBanOp, SpaceStatusRecord, OUTBOX_OP_CREATE, OUTBOX_OP_DELETE,
};
use rsky_moderation_core::{ModError, ModSubject, SpaceReadFilter, SpaceWritePlan};
use serde_json::Value;
use tokio_postgres::types::ToSql;
use tokio_postgres::{GenericClient, Row};

pub const RSKY_MOD_INIT_SQL: &str = include_str!("../../schema/rsky_mod/0001_init.sql");

pub const SQL_INSERT_SPACE_EVENT: &str = r#"
INSERT INTO rsky_mod.space_moderation_event
    (tenant_did, space_did, space_type, space_uri, subject_key, subject_type, author_did,
     record_cid, action, created_by, comment, meta, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
RETURNING id
"#;

pub const SQL_UPSERT_SPACE_STATUS: &str = r#"
INSERT INTO rsky_mod.space_subject_status
    (tenant_did, space_did, space_type, space_uri, subject_key, subject_type, author_did,
     record_cid, review_state, takendown, appealed, mute_until, suspend_until,
     last_reported_at, last_reviewed_at, last_reviewed_by, report_count, priority_score,
     tags, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
        $19, $20, $21)
ON CONFLICT (tenant_did, subject_key) DO UPDATE SET
    record_cid = EXCLUDED.record_cid,
    review_state = EXCLUDED.review_state,
    takendown = EXCLUDED.takendown,
    appealed = EXCLUDED.appealed,
    mute_until = EXCLUDED.mute_until,
    suspend_until = EXCLUDED.suspend_until,
    last_reported_at = EXCLUDED.last_reported_at,
    last_reviewed_at = EXCLUDED.last_reviewed_at,
    last_reviewed_by = EXCLUDED.last_reviewed_by,
    report_count = EXCLUDED.report_count,
    priority_score = EXCLUDED.priority_score,
    tags = EXCLUDED.tags,
    updated_at = EXCLUDED.updated_at
RETURNING id
"#;

pub const SQL_INSERT_SPACE_REPORT: &str = r#"
INSERT INTO rsky_mod.space_report
    (tenant_did, space_did, space_type, space_uri, subject_key, author_did, reporter_did,
     reason_type, reason, event_id, snapshot_json, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
"#;

pub const SQL_UPSERT_SPACE_LABEL_RECORD: &str = r#"
INSERT INTO rsky_mod.space_label_record
    (tenant_did, space_uri, subject_key, val, rkey, neg, applied_by, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
ON CONFLICT (tenant_did, space_uri, subject_key, val) DO UPDATE SET
    rkey = EXCLUDED.rkey,
    neg = EXCLUDED.neg,
    applied_by = EXCLUDED.applied_by,
    updated_at = EXCLUDED.updated_at
"#;

pub const SQL_INSERT_SPACE_OUTBOX: &str = r#"
INSERT INTO rsky_mod.space_label_outbox
    (tenant_did, space_uri, subject_key, val, rkey, op, payload_json, status, next_attempt_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8)
"#;

pub const SQL_UPSERT_SPACE_BAN: &str = r#"
INSERT INTO rsky_mod.space_bans
    (tenant_did, space_uri, member_did, banned_by, reason, expires_at, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (tenant_did, space_uri, member_did) DO UPDATE SET
    banned_by = EXCLUDED.banned_by,
    reason = EXCLUDED.reason,
    expires_at = EXCLUDED.expires_at,
    created_at = EXCLUDED.created_at
"#;

pub const SQL_DELETE_SPACE_BAN: &str = r#"
DELETE FROM rsky_mod.space_bans
WHERE tenant_did = $1 AND space_uri = $2 AND member_did = $3
"#;

pub const SQL_IS_MEMBER_BANNED: &str = r#"
SELECT EXISTS (
    SELECT 1 FROM rsky_mod.space_bans
    WHERE tenant_did = $1 AND space_uri = $2 AND member_did = $3
      AND (expires_at IS NULL OR expires_at > $4)
)
"#;

pub const SQL_ACTIVE_SPACE_LABELS: &str = r#"
SELECT val, created_at
FROM rsky_mod.space_label_record
WHERE tenant_did = $1 AND space_uri = $2 AND subject_key = $3 AND neg = false
ORDER BY created_at ASC, val ASC
"#;

pub const SQL_LATEST_SPACE_SNAPSHOT: &str = r#"
SELECT snapshot_json
FROM rsky_mod.space_report
WHERE tenant_did = $1 AND subject_key = $2 AND snapshot_json IS NOT NULL
ORDER BY created_at DESC, id DESC
LIMIT 1
"#;

const STATUS_COLUMNS: &str = "s.id, s.tenant_did, s.space_did, s.space_type, s.space_uri, \
     s.subject_key, s.subject_type, s.author_did, s.record_cid, s.review_state, s.takendown, \
     s.appealed, s.mute_until, s.suspend_until, s.last_reported_at, s.last_reviewed_at, \
     s.last_reviewed_by, s.report_count, s.priority_score, s.tags, s.created_at, s.updated_at";

const EVENT_COLUMNS: &str = "s.id, s.tenant_did, s.space_did, s.space_type, s.space_uri, \
     s.subject_key, s.subject_type, s.author_did, s.record_cid, s.action, s.created_by, \
     s.comment, s.meta, s.created_at";

pub const SQL_GET_SPACE_STATUS_FOR_UPDATE: &str = r#"
SELECT s.id, s.tenant_did, s.space_did, s.space_type, s.space_uri, s.subject_key,
       s.subject_type, s.author_did, s.record_cid, s.review_state, s.takendown, s.appealed,
       s.mute_until, s.suspend_until, s.last_reported_at, s.last_reviewed_at,
       s.last_reviewed_by, s.report_count, s.priority_score, s.tags, s.created_at, s.updated_at
FROM rsky_mod.space_subject_status s
WHERE s.tenant_did = $1 AND s.subject_key = $2
FOR UPDATE
"#;

fn pg_err(e: tokio_postgres::Error) -> ModError {
    ModError::Internal(format!("postgres error: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceStatusRow {
    pub id: i64,
    pub status: SpaceStatusRecord,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SpaceEventRow {
    pub id: i64,
    pub tenant_did: String,
    pub space_did: String,
    pub space_type: String,
    pub space_uri: String,
    pub subject_key: String,
    pub subject_type: String,
    pub author_did: String,
    pub record_cid: Option<String>,
    pub action: String,
    pub created_by: String,
    pub comment: Option<String>,
    pub meta: Value,
    pub created_at: String,
}

impl SpaceStatusRow {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        let g = |e: tokio_postgres::Error| pg_err(e);
        Ok(Self {
            id: row.try_get("id").map_err(g)?,
            status: SpaceStatusRecord {
                tenant_did: row.try_get("tenant_did").map_err(g)?,
                space_did: row.try_get("space_did").map_err(g)?,
                space_type: row.try_get("space_type").map_err(g)?,
                space_uri: row.try_get("space_uri").map_err(g)?,
                subject_key: row.try_get("subject_key").map_err(g)?,
                subject_type: row.try_get("subject_type").map_err(g)?,
                author_did: row.try_get("author_did").map_err(g)?,
                record_cid: row.try_get("record_cid").map_err(g)?,
                review_state: row.try_get("review_state").map_err(g)?,
                takendown: row.try_get("takendown").map_err(g)?,
                appealed: row.try_get("appealed").map_err(g)?,
                mute_until: row.try_get("mute_until").map_err(g)?,
                suspend_until: row.try_get("suspend_until").map_err(g)?,
                last_reported_at: row.try_get("last_reported_at").map_err(g)?,
                last_reviewed_at: row.try_get("last_reviewed_at").map_err(g)?,
                last_reviewed_by: row.try_get("last_reviewed_by").map_err(g)?,
                report_count: row.try_get("report_count").map_err(g)?,
                priority_score: row.try_get("priority_score").map_err(g)?,
                tags: row.try_get("tags").map_err(g)?,
                created_at: row.try_get("created_at").map_err(g)?,
                updated_at: row.try_get("updated_at").map_err(g)?,
            },
        })
    }
}

impl SpaceEventRow {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        let g = |e: tokio_postgres::Error| pg_err(e);
        Ok(Self {
            id: row.try_get("id").map_err(g)?,
            tenant_did: row.try_get("tenant_did").map_err(g)?,
            space_did: row.try_get("space_did").map_err(g)?,
            space_type: row.try_get("space_type").map_err(g)?,
            space_uri: row.try_get("space_uri").map_err(g)?,
            subject_key: row.try_get("subject_key").map_err(g)?,
            subject_type: row.try_get("subject_type").map_err(g)?,
            author_did: row.try_get("author_did").map_err(g)?,
            record_cid: row.try_get("record_cid").map_err(g)?,
            action: row.try_get("action").map_err(g)?,
            created_by: row.try_get("created_by").map_err(g)?,
            comment: row.try_get("comment").map_err(g)?,
            meta: row.try_get("meta").map_err(g)?,
            created_at: row.try_get("created_at").map_err(g)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpaceStatusSort {
    #[default]
    LastReportedAt,
    LastReviewedAt,
}

impl SpaceStatusSort {
    fn column(self) -> &'static str {
        match self {
            Self::LastReportedAt => "s.last_reported_at",
            Self::LastReviewedAt => "s.last_reviewed_at",
        }
    }

    pub fn key(self, row: &SpaceStatusRow) -> DescNullsLastKey {
        let primary = match self {
            Self::LastReportedAt => row.status.last_reported_at.clone(),
            Self::LastReviewedAt => row.status.last_reviewed_at.clone(),
        };
        DescNullsLastKey {
            primary,
            id: row.id,
        }
    }
}

/// Keyset position: rows strictly after `(primary, id)` in
/// `primary DESC NULLS LAST, id DESC` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCursor {
    pub primary: Option<String>,
    pub id: i64,
}

#[derive(Debug, Clone, Default)]
pub struct SpaceStatusQuery {
    pub sort: SpaceStatusSort,
    pub limit: i64,
    pub cursor: Option<SpaceCursor>,
    pub subject_key: Option<String>,
    pub review_state: Option<String>,
    pub takendown: Option<bool>,
    pub appealed: Option<bool>,
    pub include_muted: bool,
    pub now_iso: Option<String>,
    pub tags: Vec<String>,
    pub exclude_tags: Vec<String>,
    pub last_reviewed_by: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SpaceEventQuery {
    pub limit: i64,
    pub cursor: Option<SpaceCursor>,
    pub subject_key: Option<String>,
    pub types: Vec<String>,
    pub created_by: Option<String>,
    pub created_after: Option<String>,
    pub created_before: Option<String>,
}

pub fn event_key(row: &SpaceEventRow) -> DescNullsLastKey {
    DescNullsLastKey {
        primary: Some(row.created_at.clone()),
        id: row.id,
    }
}

#[derive(Default)]
struct Params {
    values: Vec<Box<dyn ToSql + Sync + Send>>,
}

impl Params {
    fn bind<T: ToSql + Sync + Send + 'static>(&mut self, value: T) -> String {
        self.values.push(Box::new(value));
        format!("${}", self.values.len())
    }

    fn refs(&self) -> Vec<&(dyn ToSql + Sync)> {
        self.values
            .iter()
            .map(|v| v.as_ref() as &(dyn ToSql + Sync))
            .collect()
    }
}

/// Builds the tenant + space predicate. `None` means the scope grants no
/// space rows at all and the query must not run.
fn scope_predicate(scope: &ReadScope, params: &mut Params) -> Option<String> {
    match scope.space_access() {
        SpaceReadFilter::None => None,
        SpaceReadFilter::AllForTenant => {
            let tenant = params.bind(scope.tenant_did().to_string());
            Some(format!("s.tenant_did = {tenant}"))
        }
        SpaceReadFilter::Allow {
            allowed_authority_types,
            allowed_space_uris,
        } => {
            if allowed_authority_types.is_empty() && allowed_space_uris.is_empty() {
                return None;
            }
            let tenant = params.bind(scope.tenant_did().to_string());
            let mut ors: Vec<String> = Vec::new();
            if !allowed_authority_types.is_empty() {
                let dids: Vec<String> = allowed_authority_types
                    .iter()
                    .map(|(d, _)| d.to_string())
                    .collect();
                let types: Vec<String> = allowed_authority_types
                    .iter()
                    .map(|(_, t)| t.clone())
                    .collect();
                let d = params.bind(dids);
                let t = params.bind(types);
                ors.push(format!(
                    "EXISTS (SELECT 1 FROM unnest({d}::text[], {t}::text[]) AS g(space_did, space_type) \
                     WHERE g.space_did = s.space_did AND g.space_type = s.space_type)"
                ));
            }
            if !allowed_space_uris.is_empty() {
                let u = params.bind(allowed_space_uris.clone());
                ors.push(format!("s.space_uri = ANY({u}::text[])"));
            }
            Some(format!(
                "s.tenant_did = {tenant} AND ({})",
                ors.join(" OR ")
            ))
        }
    }
}

fn cursor_predicate(column: &str, cursor: &SpaceCursor, params: &mut Params) -> String {
    let id = params.bind(cursor.id);
    match &cursor.primary {
        Some(p) => {
            let p = params.bind(p.clone());
            format!(
                "(({column} COLLATE \"C\" < {p} COLLATE \"C\") \
                 OR ({column} = {p} AND s.id < {id}) OR {column} IS NULL)"
            )
        }
        None => format!("({column} IS NULL AND s.id < {id})"),
    }
}

fn bounded(limit: i64) -> Result<i64, ModError> {
    if !(1..=1000).contains(&limit) {
        return Err(ModError::InvalidRequest(
            "limit must be between 1 and 1000".to_owned(),
        ));
    }
    Ok(limit)
}

pub async fn load_space_status_for_update<C: GenericClient>(
    client: &C,
    tenant_did: &str,
    subject_key: &str,
) -> Result<Option<SpaceStatusRecord>, ModError> {
    let row = client
        .query_opt(
            SQL_GET_SPACE_STATUS_FOR_UPDATE,
            &[&tenant_did, &subject_key],
        )
        .await
        .map_err(pg_err)?;
    row.as_ref()
        .map(SpaceStatusRow::from_row)
        .transpose()
        .map(|r| r.map(|r| r.status))
}

pub async fn query_space_statuses_with<C: GenericClient>(
    client: &C,
    scope: &ReadScope,
    filter: &SpaceStatusQuery,
) -> Result<Vec<SpaceStatusRow>, ModError> {
    let limit = bounded(filter.limit)?;
    let mut params = Params::default();
    let Some(scope_sql) = scope_predicate(scope, &mut params) else {
        return Ok(Vec::new());
    };
    let mut wheres = vec![scope_sql];
    if let Some(k) = &filter.subject_key {
        wheres.push(format!("s.subject_key = {}", params.bind(k.clone())));
    }
    if let Some(r) = &filter.review_state {
        wheres.push(format!("s.review_state = {}", params.bind(r.clone())));
    }
    if let Some(t) = filter.takendown {
        wheres.push(format!("s.takendown = {}", params.bind(t)));
    }
    if let Some(a) = filter.appealed {
        wheres.push(format!("s.appealed = {}", params.bind(a)));
    }
    if !filter.include_muted {
        if let Some(now) = &filter.now_iso {
            let p = params.bind(now.clone());
            wheres.push(format!("(s.mute_until IS NULL OR s.mute_until <= {p})"));
        }
    }
    if !filter.tags.is_empty() {
        wheres.push(format!(
            "s.tags @> {}::text[]",
            params.bind(filter.tags.clone())
        ));
    }
    if !filter.exclude_tags.is_empty() {
        wheres.push(format!(
            "NOT (s.tags && {}::text[])",
            params.bind(filter.exclude_tags.clone())
        ));
    }
    if let Some(by) = &filter.last_reviewed_by {
        wheres.push(format!("s.last_reviewed_by = {}", params.bind(by.clone())));
    }
    let column = filter.sort.column();
    if let Some(c) = &filter.cursor {
        wheres.push(cursor_predicate(column, c, &mut params));
    }
    let lim = params.bind(limit);
    let sql = format!(
        "SELECT {STATUS_COLUMNS} FROM rsky_mod.space_subject_status s WHERE {} \
         ORDER BY {column} COLLATE \"C\" DESC NULLS LAST, s.id DESC LIMIT {lim}",
        wheres.join(" AND ")
    );
    let rows = client
        .query(sql.as_str(), &params.refs())
        .await
        .map_err(pg_err)?;
    rows.iter().map(SpaceStatusRow::from_row).collect()
}

pub async fn query_space_events_with<C: GenericClient>(
    client: &C,
    scope: &ReadScope,
    filter: &SpaceEventQuery,
) -> Result<Vec<SpaceEventRow>, ModError> {
    let limit = bounded(filter.limit)?;
    let mut params = Params::default();
    let Some(scope_sql) = scope_predicate(scope, &mut params) else {
        return Ok(Vec::new());
    };
    let mut wheres = vec![scope_sql];
    if let Some(k) = &filter.subject_key {
        wheres.push(format!("s.subject_key = {}", params.bind(k.clone())));
    }
    if !filter.types.is_empty() {
        wheres.push(format!(
            "s.action = ANY({}::text[])",
            params.bind(filter.types.clone())
        ));
    }
    if let Some(after) = &filter.created_after {
        wheres.push(format!(
            "s.created_at COLLATE \"C\" >= {}",
            params.bind(after.clone())
        ));
    }
    if let Some(before) = &filter.created_before {
        wheres.push(format!(
            "s.created_at COLLATE \"C\" <= {}",
            params.bind(before.clone())
        ));
    }
    if let Some(c) = &filter.created_by {
        wheres.push(format!("s.created_by = {}", params.bind(c.clone())));
    }
    if let Some(c) = &filter.cursor {
        wheres.push(cursor_predicate("s.created_at", c, &mut params));
    }
    let lim = params.bind(limit);
    let sql = format!(
        "SELECT {EVENT_COLUMNS} FROM rsky_mod.space_moderation_event s WHERE {} \
         ORDER BY s.created_at COLLATE \"C\" DESC NULLS LAST, s.id DESC LIMIT {lim}",
        wheres.join(" AND ")
    );
    let rows = client
        .query(sql.as_str(), &params.refs())
        .await
        .map_err(pg_err)?;
    rows.iter().map(SpaceEventRow::from_row).collect()
}

pub async fn get_space_event_with<C: GenericClient>(
    client: &C,
    scope: &ReadScope,
    id: i64,
) -> Result<Option<SpaceEventRow>, ModError> {
    if id >= 0 {
        return Ok(None);
    }
    let mut params = Params::default();
    let Some(scope_sql) = scope_predicate(scope, &mut params) else {
        return Ok(None);
    };
    let id_p = params.bind(id);
    let sql = format!(
        "SELECT {EVENT_COLUMNS} FROM rsky_mod.space_moderation_event s \
         WHERE s.id = {id_p} AND {scope_sql}"
    );
    let row = client
        .query_opt(sql.as_str(), &params.refs())
        .await
        .map_err(pg_err)?;
    row.as_ref().map(SpaceEventRow::from_row).transpose()
}

pub async fn get_space_status_with<C: GenericClient>(
    client: &C,
    scope: &ReadScope,
    subject_key: &str,
) -> Result<Option<SpaceStatusRow>, ModError> {
    let mut params = Params::default();
    let Some(scope_sql) = scope_predicate(scope, &mut params) else {
        return Ok(None);
    };
    let k = params.bind(subject_key.to_owned());
    let sql = format!(
        "SELECT {STATUS_COLUMNS} FROM rsky_mod.space_subject_status s \
         WHERE s.subject_key = {k} AND {scope_sql}"
    );
    let row = client
        .query_opt(sql.as_str(), &params.refs())
        .await
        .map_err(pg_err)?;
    row.as_ref().map(SpaceStatusRow::from_row).transpose()
}

pub async fn is_member_banned_with<C: GenericClient>(
    client: &C,
    tenant_did: &str,
    space_uri: &str,
    member_did: &str,
    now_iso: &str,
) -> Result<bool, ModError> {
    let row = client
        .query_one(
            SQL_IS_MEMBER_BANNED,
            &[&tenant_did, &space_uri, &member_did, &now_iso],
        )
        .await
        .map_err(pg_err)?;
    row.try_get(0).map_err(pg_err)
}

pub async fn apply_space_plan(
    tx: &tokio_postgres::Transaction<'_>,
    plan: &SpaceWritePlan,
) -> Result<SpaceCommitOutcome, ModError> {
    let ev = plan
        .event
        .as_ref()
        .ok_or_else(|| ModError::Internal("space plan has no event".to_owned()))?;

    let event_id: i64 = tx
        .query_one(
            SQL_INSERT_SPACE_EVENT,
            &[
                &ev.tenant_did,
                &ev.space_did,
                &ev.space_type,
                &ev.space_uri,
                &ev.subject_key,
                &ev.subject_type,
                &ev.author_did,
                &ev.record_cid,
                &ev.action,
                &ev.created_by,
                &ev.comment,
                &ev.meta,
                &ev.created_at,
            ],
        )
        .await
        .map_err(pg_err)?
        .try_get(0)
        .map_err(pg_err)?;
    if event_id >= 0 {
        return Err(ModError::Internal(
            "space event id must be negative".to_owned(),
        ));
    }

    let mut status_id = None;
    if let Some(s) = &plan.next_status {
        if s.tenant_did != ev.tenant_did || s.subject_key != ev.subject_key {
            return Err(ModError::Internal(
                "space plan status/event subject mismatch".to_owned(),
            ));
        }
        let id: i64 = tx
            .query_one(
                SQL_UPSERT_SPACE_STATUS,
                &[
                    &s.tenant_did,
                    &s.space_did,
                    &s.space_type,
                    &s.space_uri,
                    &s.subject_key,
                    &s.subject_type,
                    &s.author_did,
                    &s.record_cid,
                    &s.review_state,
                    &s.takendown,
                    &s.appealed,
                    &s.mute_until,
                    &s.suspend_until,
                    &s.last_reported_at,
                    &s.last_reviewed_at,
                    &s.last_reviewed_by,
                    &s.report_count,
                    &s.priority_score,
                    &s.tags,
                    &s.created_at,
                    &s.updated_at,
                ],
            )
            .await
            .map_err(pg_err)?
            .try_get(0)
            .map_err(pg_err)?;
        status_id = Some(id);
    }

    if let Some(r) = &plan.report {
        tx.execute(
            SQL_INSERT_SPACE_REPORT,
            &[
                &ev.tenant_did,
                &ev.space_did,
                &ev.space_type,
                &ev.space_uri,
                &ev.subject_key,
                &ev.author_did,
                &r.reporter_did,
                &r.reason_type,
                &r.reason,
                &event_id,
                &r.snapshot_json,
                &r.created_at,
            ],
        )
        .await
        .map_err(pg_err)?;
    }

    for item in &plan.outbox_items {
        let neg = match item.op.as_str() {
            OUTBOX_OP_CREATE => false,
            OUTBOX_OP_DELETE => true,
            _ => {
                return Err(ModError::Internal(
                    "unknown space outbox operation".to_owned(),
                ))
            }
        };
        if item.tenant_did != ev.tenant_did || item.subject_key != ev.subject_key {
            return Err(ModError::Internal(
                "space plan outbox/event subject mismatch".to_owned(),
            ));
        }
        tx.execute(
            SQL_UPSERT_SPACE_LABEL_RECORD,
            &[
                &item.tenant_did,
                &item.space_uri,
                &item.subject_key,
                &item.val,
                &item.rkey,
                &neg,
                &ev.created_by,
                &ev.created_at,
            ],
        )
        .await
        .map_err(pg_err)?;
        let next_attempt_at = chrono::DateTime::parse_from_rfc3339(&ev.created_at)
            .map(|dt| dt.with_timezone(&chrono::Utc))
            .map_err(|e| ModError::Internal(format!("invalid event created_at timestamp: {e}")))?;
        tx.execute(
            SQL_INSERT_SPACE_OUTBOX,
            &[
                &item.tenant_did,
                &item.space_uri,
                &item.subject_key,
                &item.val,
                &item.rkey,
                &item.op,
                &item.payload_json,
                &next_attempt_at,
            ],
        )
        .await
        .map_err(pg_err)?;
    }

    if let Some(ban_op) = &plan.ban_op {
        match ban_op {
            SpaceBanOp::Ban {
                tenant_did,
                space_uri,
                member_did,
                banned_by,
                reason,
                expires_at,
                created_at,
            } => {
                tx.execute(
                    SQL_UPSERT_SPACE_BAN,
                    &[
                        &tenant_did,
                        &space_uri,
                        &member_did,
                        &banned_by,
                        &reason,
                        &expires_at,
                        &created_at,
                    ],
                )
                .await
                .map_err(pg_err)?;
            }
            SpaceBanOp::Unban {
                tenant_did,
                space_uri,
                member_did,
            } => {
                tx.execute(
                    SQL_DELETE_SPACE_BAN,
                    &[&tenant_did, &space_uri, &member_did],
                )
                .await
                .map_err(pg_err)?;
            }
        }
    }

    Ok(SpaceCommitOutcome {
        event_id: Some(event_id),
        status_id,
    })
}

pub async fn load_space_report_snapshots_with<C: GenericClient>(
    client: &C,
    scope: &ReadScope,
    subject_key: &str,
) -> Result<Vec<Value>, ModError> {
    let mut params = Params::default();
    let Some(scope_sql) = scope_predicate(scope, &mut params) else {
        return Ok(Vec::new());
    };
    let subj = params.bind(subject_key.to_owned());
    let sql = format!(
        "SELECT r.snapshot_json \
         FROM rsky_mod.space_report r \
         JOIN rsky_mod.space_subject_status s \
           ON s.tenant_did = r.tenant_did AND s.subject_key = r.subject_key \
         WHERE {scope_sql} AND s.subject_key = {subj} AND r.snapshot_json IS NOT NULL \
         ORDER BY r.created_at DESC, r.id DESC \
         LIMIT 32"
    );
    let rows = client.query(&sql, &params.refs()).await.map_err(pg_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let snap: Value = row.try_get("snapshot_json").map_err(pg_err)?;
        out.push(snap);
    }
    Ok(out)
}

/// Not scope-filtered: callers must already be authorized for this exact subject.
pub async fn find_space_status<C: GenericClient>(
    client: &C,
    tenant_did: &str,
    subject_key: &str,
) -> Result<Option<SpaceStatusRow>, ModError> {
    let sql = format!(
        "SELECT {STATUS_COLUMNS} FROM rsky_mod.space_subject_status s \
         WHERE s.tenant_did = $1 AND s.subject_key = $2"
    );
    client
        .query_opt(&sql, &[&tenant_did, &subject_key])
        .await
        .map_err(pg_err)?
        .as_ref()
        .map(SpaceStatusRow::from_row)
        .transpose()
}

/// Not scope-filtered: callers must already be authorized for this exact subject.
pub async fn find_latest_space_snapshot<C: GenericClient>(
    client: &C,
    tenant_did: &str,
    subject_key: &str,
) -> Result<Option<Value>, ModError> {
    client
        .query_opt(SQL_LATEST_SPACE_SNAPSHOT, &[&tenant_did, &subject_key])
        .await
        .map_err(pg_err)?
        .map(|r| r.try_get(0).map_err(pg_err))
        .transpose()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSpaceLabel {
    pub val: String,
    pub created_at: String,
}

/// Not scope-filtered: callers must already be authorized for this exact subject.
pub async fn find_active_space_labels<C: GenericClient>(
    client: &C,
    tenant_did: &str,
    space_uri: &str,
    subject_key: &str,
) -> Result<Vec<ActiveSpaceLabel>, ModError> {
    client
        .query(
            SQL_ACTIVE_SPACE_LABELS,
            &[&tenant_did, &space_uri, &subject_key],
        )
        .await
        .map_err(pg_err)?
        .iter()
        .map(|r| {
            Ok(ActiveSpaceLabel {
                val: r.try_get("val").map_err(pg_err)?,
                created_at: r.try_get("created_at").map_err(pg_err)?,
            })
        })
        .collect()
}

pub struct PgSpaceModStore {
    pool: Pool,
}

impl PgSpaceModStore {
    pub fn new(pool: Pool) -> Self {
        Self { pool }
    }

    async fn client(&self) -> Result<deadpool_postgres::Object, ModError> {
        self.pool
            .get()
            .await
            .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))
    }

    pub async fn run_migrations(&self) -> Result<(), ModError> {
        run_space_migrations(&self.pool).await
    }

    pub async fn query_space_statuses(
        &self,
        scope: &ReadScope,
        filter: &SpaceStatusQuery,
    ) -> Result<Vec<SpaceStatusRow>, ModError> {
        let client = self.client().await?;
        query_space_statuses_with(&**client, scope, filter).await
    }

    pub async fn query_space_events(
        &self,
        scope: &ReadScope,
        filter: &SpaceEventQuery,
    ) -> Result<Vec<SpaceEventRow>, ModError> {
        let client = self.client().await?;
        query_space_events_with(&**client, scope, filter).await
    }

    pub async fn get_space_event(
        &self,
        scope: &ReadScope,
        id: i64,
    ) -> Result<Option<SpaceEventRow>, ModError> {
        let client = self.client().await?;
        get_space_event_with(&**client, scope, id).await
    }

    pub async fn get_space_status(
        &self,
        scope: &ReadScope,
        subject_key: &str,
    ) -> Result<Option<SpaceStatusRow>, ModError> {
        let client = self.client().await?;
        get_space_status_with(&**client, scope, subject_key).await
    }

    pub async fn is_member_banned(
        &self,
        tenant_did: &str,
        space_uri: &str,
        member_did: &str,
        now_iso: &str,
    ) -> Result<bool, ModError> {
        let client = self.client().await?;
        is_member_banned_with(&**client, tenant_did, space_uri, member_did, now_iso).await
    }
}

pub async fn run_space_migrations(pool: &Pool) -> Result<(), ModError> {
    let client = pool
        .get()
        .await
        .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))?;
    client
        .batch_execute(RSKY_MOD_INIT_SQL)
        .await
        .map_err(|e| ModError::Internal(format!("rsky_mod migration failed: {e}")))?;
    client
        .execute(
            "INSERT INTO rsky_mod.schema_migrations (version) VALUES (1) ON CONFLICT (version) DO NOTHING",
            &[],
        )
        .await
        .map_err(|e| ModError::Internal(format!("rsky_mod migration record failed: {e}")))?;
    Ok(())
}

pub async fn commit_space_transition<F>(
    pool: &Pool,
    tenant_did: &str,
    subject: &ModSubject,
    ban_guard: Option<(&str, &str, &str)>,
    build: F,
) -> Result<SpaceCommitOutcome, ModError>
where
    F: FnOnce(Option<&SpaceStatusRecord>) -> Result<SpaceWritePlan, ModError>,
{
    let subject_key = subject.canonical_key();
    let mut client = pool
        .get()
        .await
        .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))?;
    let tx = client.transaction().await.map_err(pg_err)?;
    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))",
        &[&tenant_did, &subject_key],
    )
    .await
    .map_err(pg_err)?;
    if let Some((space_uri, member_did, now_iso)) = ban_guard {
        if is_member_banned_with(&*tx, tenant_did, space_uri, member_did, now_iso).await? {
            return Err(ModError::Forbidden(
                "caller does not have access to this space".to_owned(),
            ));
        }
    }
    let current = load_space_status_for_update(&*tx, tenant_did, &subject_key).await?;
    let plan = build(current.as_ref())?;
    let outcome = apply_space_plan(&tx, &plan).await?;
    tx.commit().await.map_err(pg_err)?;
    Ok(outcome)
}
