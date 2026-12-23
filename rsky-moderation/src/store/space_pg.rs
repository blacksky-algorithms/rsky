use crate::authz::ReadScope;
use crate::store::ozone_pg::pool_err;
use crate::store::SpaceCommitOutcome;
use deadpool_postgres::Pool;
use rsky_moderation_core::cursor::SortDirection;
use rsky_moderation_core::filters::SpaceSubjectMatch;
pub use rsky_moderation_core::filters::{
    SpaceCursor, SpaceEventFilter as SpaceEventQuery, SpaceStatusFilter as SpaceStatusQuery,
    SpaceStatusSort,
};
use rsky_moderation_core::space_sm::{
    SpaceBanOp, SpaceStatusRecord, SpaceSubjectType, OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN,
    OUTBOX_OP_APPVIEW_TAKEDOWN, OUTBOX_OP_CREATE, OUTBOX_OP_DELETE, OUTBOX_OP_PUT,
};
use rsky_moderation_core::{ModError, ModSubject, SpaceReadFilter, SpaceWritePlan};
use serde_json::Value;
use tokio_postgres::types::ToSql;
use tokio_postgres::{GenericClient, Row};

pub const RSKY_MOD_INIT_SQL: &str = include_str!("../../schema/rsky_mod/0001_init.sql");
pub const RSKY_MOD_0002_SQL: &str =
    include_str!("../../schema/rsky_mod/0002_space_status_parity.sql");
pub const RSKY_MOD_MIGRATION_LOCK_KEY: i64 = 7_239_601;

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
     record_cid, review_state, takendown, appealed, last_appealed_at, comment, mute_until,
     suspend_until, last_reported_at, last_reviewed_at, last_reviewed_by, report_count,
     priority_score, tags, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
        $19, $20, $21, $22, $23)
ON CONFLICT (tenant_did, subject_key) DO UPDATE SET
    record_cid = EXCLUDED.record_cid,
    review_state = EXCLUDED.review_state,
    takendown = EXCLUDED.takendown,
    appealed = EXCLUDED.appealed,
    last_appealed_at = EXCLUDED.last_appealed_at,
    comment = EXCLUDED.comment,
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
    (tenant_did, space_uri, subject_key, val, rkey, neg, exp, applied_by, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
ON CONFLICT (tenant_did, space_uri, subject_key, val) DO UPDATE SET
    rkey = EXCLUDED.rkey,
    neg = EXCLUDED.neg,
    exp = EXCLUDED.exp,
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

const STATUS_COLUMNS: &str = "s.id, s.tenant_did, s.space_did, s.space_type, s.space_uri, \
     s.subject_key, s.subject_type, s.author_did, s.record_cid, s.review_state, s.takendown, \
     s.appealed, s.last_appealed_at, s.comment, s.mute_until, s.suspend_until, s.last_reported_at, \
     s.last_reviewed_at, s.last_reviewed_by, s.report_count, s.priority_score, s.tags, \
     s.created_at, s.updated_at";

const EVENT_COLUMNS: &str = "s.id, s.tenant_did, s.space_did, s.space_type, s.space_uri, \
     s.subject_key, s.subject_type, s.author_did, s.record_cid, s.action, s.created_by, \
     s.comment, s.meta, s.created_at";

pub const SQL_GET_SPACE_STATUS_FOR_UPDATE: &str = r#"
SELECT s.id, s.tenant_did, s.space_did, s.space_type, s.space_uri, s.subject_key,
       s.subject_type, s.author_did, s.record_cid, s.review_state, s.takendown, s.appealed,
       s.last_appealed_at, s.comment, s.mute_until, s.suspend_until, s.last_reported_at,
       s.last_reviewed_at, s.last_reviewed_by, s.report_count, s.priority_score, s.tags,
       s.created_at, s.updated_at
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
                last_appealed_at: row.try_get("last_appealed_at").map_err(g)?,
                comment: row.try_get("comment").map_err(g)?,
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

fn status_sort_column(sort: SpaceStatusSort) -> &'static str {
    match sort {
        SpaceStatusSort::LastReportedAt => "s.last_reported_at",
        SpaceStatusSort::LastReviewedAt => "s.last_reviewed_at",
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

fn sort_sql(direction: SortDirection) -> (&'static str, &'static str) {
    match direction {
        SortDirection::Asc => ("ASC", ">"),
        SortDirection::Desc => ("DESC", "<"),
    }
}

fn cursor_predicate(
    column: &str,
    direction: SortDirection,
    cursor: &SpaceCursor,
    params: &mut Params,
) -> String {
    let (_, cmp) = sort_sql(direction);
    let id = params.bind(cursor.id);
    match &cursor.primary {
        Some(p) => {
            let p = params.bind(p.clone());
            format!(
                "(({column} COLLATE \"C\" {cmp} {p} COLLATE \"C\") \
                 OR ({column} = {p} AND s.id {cmp} {id}) OR {column} IS NULL)"
            )
        }
        None => format!("({column} IS NULL AND s.id {cmp} {id})"),
    }
}

/// `created_at` is never NULL, so a cursor without a primary has nothing after it.
fn event_cursor_predicate(
    direction: SortDirection,
    cursor: &SpaceCursor,
    params: &mut Params,
) -> String {
    let Some(primary) = &cursor.primary else {
        return "FALSE".to_owned();
    };
    let (_, cmp) = sort_sql(direction);
    let p = params.bind(primary.clone());
    let id = params.bind(cursor.id);
    format!("(s.created_at COLLATE \"C\", s.id) {cmp} ({p}::text, {id}::bigint)")
}

/// Plain text columns that may be substring-matched. JSON expressions are not
/// representable here; match those with `@>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextColumn {
    Comment,
}

impl TextColumn {
    fn sql_expr(self) -> &'static str {
        match self {
            Self::Comment => "s.comment",
        }
    }
}

pub(crate) fn escape_like_literal(needle: &str) -> String {
    needle
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Case-insensitive substring match with LIKE wildcards taken literally.
fn contains_predicate(column: TextColumn, needle: &str, params: &mut Params) -> String {
    let escaped = escape_like_literal(needle);
    let p = params.bind(format!("%{escaped}%"));
    format!("{} ILIKE {p} ESCAPE '\\'", column.sql_expr())
}

fn subject_predicates(
    subject: &Option<SpaceSubjectMatch>,
    subject_type: Option<SpaceSubjectType>,
    collections: &[String],
    params: &mut Params,
) -> Vec<String> {
    let mut wheres = Vec::new();
    match subject {
        Some(SpaceSubjectMatch::Key(k)) => {
            wheres.push(format!("s.subject_key = {}", params.bind(k.clone())));
        }
        Some(SpaceSubjectMatch::Author(did)) => {
            wheres.push(format!("s.author_did = {}", params.bind(did.clone())));
        }
        None => {}
    }
    if let Some(t) = subject_type {
        wheres.push(format!("s.subject_type = {}", params.bind(t.as_str())));
    }
    if !collections.is_empty() {
        let record = params.bind(SpaceSubjectType::Record.as_str());
        let cols = params.bind(collections.to_vec());
        // Anchored on the row's own space and author so a space type that is
        // itself a collection NSID cannot match.
        wheres.push(format!(
            "s.subject_type = {record} AND EXISTS (SELECT 1 FROM unnest({cols}::text[]) AS c(nsid) \
             WHERE starts_with(s.subject_key, s.space_uri || '/' || s.author_did || '/' || c.nsid || '/'))"
        ));
    }
    wheres
}

fn bounded(limit: i64) -> Result<i64, ModError> {
    if !(1..=1000).contains(&limit) {
        return Err(ModError::InvalidRequest(
            "limit must be between 1 and 1000".to_owned(),
        ));
    }
    Ok(limit)
}

pub(crate) async fn load_space_status_for_update<C: GenericClient>(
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

/// `None` means the scope grants no space rows.
fn build_space_statuses_query(
    scope: &ReadScope,
    filter: &SpaceStatusQuery,
) -> Result<Option<(String, Params)>, ModError> {
    // Exhaustive on purpose: a new filter field must reach the SQL to compile.
    let SpaceStatusQuery {
        sort,
        sort_direction,
        limit,
        cursor,
        now_iso,
        subject,
        subject_type,
        queue,
        collections,
        ignore_dids,
        ignore_subject_keys,
        review_state,
        last_reviewed_by,
        reviewed_after,
        reviewed_before,
        reported_after,
        reported_before,
        takendown,
        appealed,
        include_muted,
        only_muted,
        tag_groups,
        exclude_tags,
    } = filter;
    let limit = bounded(*limit)?;
    let mut params = Params::default();
    let Some(scope_sql) = scope_predicate(scope, &mut params) else {
        return Ok(None);
    };
    let mut wheres = vec![scope_sql];
    wheres.extend(subject_predicates(
        subject,
        *subject_type,
        collections,
        &mut params,
    ));
    if let Some(q) = queue {
        let seed = params.bind(q.seed().to_owned());
        let count = params.bind(q.count());
        let index = params.bind(q.index());
        // Widened before ABS because ABS(int4 minimum) overflows.
        wheres.push(format!(
            "ABS(HASHTEXT({seed}::text || s.author_did)::bigint) % {count}::bigint = {index}::bigint"
        ));
    }
    if !ignore_dids.is_empty() {
        wheres.push(format!(
            "s.author_did != ALL({}::text[])",
            params.bind(ignore_dids.to_vec())
        ));
    }
    if !ignore_subject_keys.is_empty() {
        wheres.push(format!(
            "s.subject_key != ALL({}::text[])",
            params.bind(ignore_subject_keys.to_vec())
        ));
    }
    if let Some(r) = review_state {
        wheres.push(format!("s.review_state = {}", params.bind(r.clone())));
    }
    if let Some(by) = last_reviewed_by {
        wheres.push(format!("s.last_reviewed_by = {}", params.bind(by.clone())));
    }
    for (column, cmp, value) in [
        ("s.last_reviewed_at", ">", reviewed_after),
        ("s.last_reviewed_at", "<", reviewed_before),
        // Ozone 0.10.9 filters reportedAfter on lastReviewedAt; kept for wire parity.
        ("s.last_reviewed_at", ">", reported_after),
        ("s.last_reported_at", "<", reported_before),
    ] {
        if let Some(v) = value {
            wheres.push(format!(
                "{column} COLLATE \"C\" {cmp} {}",
                params.bind(v.clone())
            ));
        }
    }
    if *takendown {
        wheres.push("s.takendown".to_owned());
    }
    match appealed {
        Some(false) => wheres.push("s.appealed IS NULL".to_owned()),
        Some(true) => wheres.push("s.appealed = true".to_owned()),
        None => {}
    }
    if !*include_muted {
        let now = params.bind(now_iso.clone());
        wheres.push(format!(
            "(s.mute_until IS NULL OR s.mute_until COLLATE \"C\" < {now})"
        ));
    }
    if *only_muted {
        let now = params.bind(now_iso.clone());
        wheres.push(format!("s.mute_until COLLATE \"C\" > {now}"));
    }
    if !tag_groups.is_empty() {
        let ors: Vec<String> = tag_groups
            .iter()
            .map(|g| format!("s.tags @> {}::text[]", params.bind(g.to_vec())))
            .collect();
        wheres.push(format!("({})", ors.join(" OR ")));
    }
    if !exclude_tags.is_empty() {
        wheres.push(format!(
            "NOT (s.tags && {}::text[])",
            params.bind(exclude_tags.to_vec())
        ));
    }
    let column = status_sort_column(*sort);
    let (dir, _) = sort_sql(*sort_direction);
    if let Some(c) = cursor {
        wheres.push(cursor_predicate(column, *sort_direction, c, &mut params));
    }
    let lim = params.bind(limit);
    let sql = format!(
        "SELECT {STATUS_COLUMNS} FROM rsky_mod.space_subject_status s WHERE {} \
         ORDER BY {column} COLLATE \"C\" {dir} NULLS LAST, s.id {dir} LIMIT {lim}",
        wheres.join(" AND ")
    );
    Ok(Some((sql, params)))
}

pub async fn query_space_statuses_with<C: GenericClient>(
    client: &C,
    scope: &ReadScope,
    filter: &SpaceStatusQuery,
) -> Result<Vec<SpaceStatusRow>, ModError> {
    let Some((sql, params)) = build_space_statuses_query(scope, filter)? else {
        return Ok(Vec::new());
    };
    let rows = client
        .query(sql.as_str(), &params.refs())
        .await
        .map_err(pg_err)?;
    rows.iter().map(SpaceStatusRow::from_row).collect()
}

/// `None` means the scope grants no space rows.
fn build_space_events_query(
    scope: &ReadScope,
    filter: &SpaceEventQuery,
) -> Result<Option<(String, Params)>, ModError> {
    // Exhaustive on purpose: a new filter field must reach the SQL to compile.
    let SpaceEventQuery {
        sort_direction,
        limit,
        cursor,
        types,
        created_by,
        created_after,
        created_before,
        subject,
        subject_type,
        collections,
        has_comment,
        comment_keywords,
        added_labels,
        removed_labels,
        added_tags,
        removed_tags,
        report_types,
    } = filter;
    let limit = bounded(*limit)?;
    let mut params = Params::default();
    let Some(scope_sql) = scope_predicate(scope, &mut params) else {
        return Ok(None);
    };
    let mut wheres = vec![scope_sql];
    wheres.extend(subject_predicates(
        subject,
        *subject_type,
        collections,
        &mut params,
    ));
    if !types.is_empty() {
        wheres.push(format!(
            "s.action = ANY({}::text[])",
            params.bind(types.to_vec())
        ));
    }
    if let Some(after) = created_after {
        wheres.push(format!(
            "s.created_at COLLATE \"C\" >= {}",
            params.bind(after.clone())
        ));
    }
    if let Some(before) = created_before {
        wheres.push(format!(
            "s.created_at COLLATE \"C\" <= {}",
            params.bind(before.clone())
        ));
    }
    if let Some(c) = created_by {
        wheres.push(format!("s.created_by = {}", params.bind(c.clone())));
    }
    if *has_comment {
        wheres.push("s.comment IS NOT NULL".to_owned());
    }
    if !comment_keywords.is_empty() {
        let ors: Vec<String> = comment_keywords
            .iter()
            .map(|k| contains_predicate(TextColumn::Comment, k, &mut params))
            .collect();
        wheres.push(format!("({})", ors.join(" OR ")));
    }
    for (key, values) in [
        ("createLabelVals", added_labels),
        ("negateLabelVals", removed_labels),
        ("add", added_tags),
        ("remove", removed_tags),
    ] {
        if !values.is_empty() {
            wheres.push(format!(
                "s.meta->'{key}' @> {}::jsonb",
                params.bind(Value::from(values.to_vec()))
            ));
        }
    }
    if !report_types.is_empty() {
        wheres.push(format!(
            "s.meta->>'reportType' = ANY({}::text[])",
            params.bind(report_types.to_vec())
        ));
    }
    let (dir, _) = sort_sql(*sort_direction);
    if let Some(c) = cursor {
        wheres.push(event_cursor_predicate(*sort_direction, c, &mut params));
    }
    let lim = params.bind(limit);
    let sql = format!(
        "SELECT {EVENT_COLUMNS} FROM rsky_mod.space_moderation_event s WHERE {} \
         ORDER BY s.created_at COLLATE \"C\" {dir}, s.id {dir} LIMIT {lim}",
        wheres.join(" AND ")
    );
    Ok(Some((sql, params)))
}

pub async fn query_space_events_with<C: GenericClient>(
    client: &C,
    scope: &ReadScope,
    filter: &SpaceEventQuery,
) -> Result<Vec<SpaceEventRow>, ModError> {
    let Some((sql, params)) = build_space_events_query(scope, filter)? else {
        return Ok(Vec::new());
    };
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

pub(crate) async fn is_member_banned_with<C: GenericClient>(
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
                    &s.last_appealed_at,
                    &s.comment,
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
        let label_neg = match item.op.as_str() {
            OUTBOX_OP_PUT | OUTBOX_OP_CREATE => Some(false),
            OUTBOX_OP_DELETE => Some(true),
            OUTBOX_OP_APPVIEW_TAKEDOWN | OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN => None,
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
        if let Some(neg) = label_neg {
            tx.execute(
                SQL_UPSERT_SPACE_LABEL_RECORD,
                &[
                    &item.tenant_did,
                    &item.space_uri,
                    &item.subject_key,
                    &item.val,
                    &item.rkey,
                    &neg,
                    &item.exp,
                    &ev.created_by,
                    &ev.created_at,
                ],
            )
            .await
            .map_err(pg_err)?;
        }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSpaceLabel {
    pub val: String,
    pub created_at: String,
    pub exp: Option<String>,
}

pub async fn list_active_space_labels_with<C: GenericClient>(
    client: &C,
    scope: &ReadScope,
    subject_key: &str,
    now_iso: &str,
) -> Result<Vec<ActiveSpaceLabel>, ModError> {
    let mut params = Params::default();
    let Some(scope_sql) = scope_predicate(scope, &mut params) else {
        return Ok(Vec::new());
    };
    let subj = params.bind(subject_key.to_owned());
    let now = params.bind(now_iso.to_owned());
    let sql = format!(
        "SELECT l.val, l.created_at, l.exp \
         FROM rsky_mod.space_label_record l \
         JOIN rsky_mod.space_subject_status s \
           ON s.tenant_did = l.tenant_did AND s.space_uri = l.space_uri \
          AND s.subject_key = l.subject_key \
         WHERE {scope_sql} AND s.subject_key = {subj} AND l.neg = false \
           AND (l.exp IS NULL OR l.exp COLLATE \"C\" > {now}) \
         ORDER BY l.created_at ASC, l.val ASC"
    );
    client
        .query(&sql, &params.refs())
        .await
        .map_err(pg_err)?
        .iter()
        .map(|r| {
            Ok(ActiveSpaceLabel {
                val: r.try_get("val").map_err(pg_err)?,
                created_at: r.try_get("created_at").map_err(pg_err)?,
                exp: r.try_get("exp").map_err(pg_err)?,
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
        self.pool.get().await.map_err(pool_err)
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
    let mut client = pool.get().await.map_err(pool_err)?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| ModError::Internal(format!("rsky_mod migration tx failed: {e}")))?;
    tx.execute(
        "SELECT pg_advisory_xact_lock($1)",
        &[&RSKY_MOD_MIGRATION_LOCK_KEY],
    )
    .await
    .map_err(|e| ModError::Internal(format!("rsky_mod migration lock failed: {e}")))?;

    let has_table: bool = tx
        .query_one(
            "SELECT to_regclass('rsky_mod.schema_migrations') IS NOT NULL",
            &[],
        )
        .await
        .map_err(|e| ModError::Internal(format!("rsky_mod migration check failed: {e}")))?
        .get(0);
    let mut applied: std::collections::BTreeSet<i32> = if has_table {
        tx.query("SELECT version FROM rsky_mod.schema_migrations", &[])
            .await
            .map_err(|e| ModError::Internal(format!("rsky_mod migration read failed: {e}")))?
            .into_iter()
            .map(|r| r.get::<_, i32>(0))
            .collect()
    } else {
        std::collections::BTreeSet::new()
    };

    for (version, sql) in [(1_i32, RSKY_MOD_INIT_SQL), (2_i32, RSKY_MOD_0002_SQL)] {
        if !applied.contains(&version) {
            tx.batch_execute(sql).await.map_err(|e| {
                ModError::Internal(format!("rsky_mod migration {version} failed: {e}"))
            })?;
            tx.execute(
                "INSERT INTO rsky_mod.schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING",
                &[&version],
            )
            .await
            .map_err(|e| {
                ModError::Internal(format!("rsky_mod migration {version} record failed: {e}"))
            })?;
            applied.insert(version);
        }
    }
    tx.commit()
        .await
        .map_err(|e| ModError::Internal(format!("rsky_mod migration commit failed: {e}")))?;
    Ok(())
}

pub(crate) async fn commit_space_transition_opt<F>(
    pool: &Pool,
    tenant_did: &str,
    subject: &ModSubject,
    ban_guard: Option<(&str, &str, &str)>,
    build: F,
) -> Result<Option<SpaceCommitOutcome>, ModError>
where
    F: FnOnce(Option<&SpaceStatusRecord>) -> Result<Option<SpaceWritePlan>, ModError>,
{
    let subject_key = subject.canonical_key();
    let mut client = pool.get().await.map_err(pool_err)?;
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
    let Some(plan) = build(current.as_ref())? else {
        tx.commit().await.map_err(pg_err)?;
        return Ok(None);
    };
    let outcome = apply_space_plan(&tx, &plan).await?;
    tx.commit().await.map_err(pg_err)?;
    Ok(Some(outcome))
}

pub(crate) async fn commit_space_transition<F>(
    pool: &Pool,
    tenant_did: &str,
    subject: &ModSubject,
    ban_guard: Option<(&str, &str, &str)>,
    build: F,
) -> Result<SpaceCommitOutcome, ModError>
where
    F: FnOnce(Option<&SpaceStatusRecord>) -> Result<SpaceWritePlan, ModError>,
{
    commit_space_transition_opt(pool, tenant_did, subject, ban_guard, |current| {
        build(current).map(Some)
    })
    .await?
    .ok_or_else(|| ModError::Internal("space transition returned no plan".to_owned()))
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use crate::authz::mint_read_scope;
    use deadpool_postgres::{Config, Runtime};
    use rsky_moderation_core::filters::{parse_tag_groups, BoundedList};
    use rsky_moderation_core::Did;
    use serde_json::json;
    use tokio_postgres::NoTls;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const SPACE_DID: &str = "did:plc:filterspace";
    const AUTHOR: &str = "did:plc:filterauthor";
    const POST: &str = "app.bsky.feed.post";
    const LIKE: &str = "app.bsky.feed.like";

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| (*i).to_owned()).collect()
    }

    fn list<const MAX: usize>(items: &[&str]) -> Result<BoundedList<String, MAX>, ModError> {
        BoundedList::try_from_vec(strings(items))
    }

    fn test_pool() -> Result<Pool, Box<dyn std::error::Error>> {
        let mut cfg = Config::new();
        cfg.url = Some(crate::config::test_database_url()?);
        Ok(cfg.create_pool(Some(Runtime::Tokio1), NoTls)?)
    }

    async fn insert_event(
        tx: &tokio_postgres::Transaction<'_>,
        tenant: &str,
        comment: Option<&str>,
        meta: Value,
        created_at: &str,
    ) -> Result<i64, tokio_postgres::Error> {
        let space_uri = format!("at:space/{SPACE_DID}/{POST}/skey");
        tx.query_one(
            SQL_INSERT_SPACE_EVENT,
            &[
                &tenant,
                &SPACE_DID,
                &POST,
                &space_uri,
                &space_uri,
                &"space",
                &SPACE_DID,
                &None::<String>,
                &"action",
                &AUTHOR,
                &comment,
                &meta,
                &created_at,
            ],
        )
        .await?
        .try_get(0)
    }

    async fn event_ids(
        tx: &tokio_postgres::Transaction<'_>,
        scope: &ReadScope,
        filter: &SpaceEventQuery,
    ) -> Result<Vec<i64>, ModError> {
        let rows = query_space_events_with(tx, scope, filter).await?;
        Ok(rows.iter().map(|r| r.id).collect())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_space_event_labels_match_exact_array_elements() -> TestResult {
        let pool = test_pool()?;
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        let tenant = format!("did:plc:labeltenant{}", std::process::id());
        let scope = mint_read_scope(
            Did::parse(tenant.as_str())?,
            false,
            SpaceReadFilter::AllForTenant,
        );
        let mut ids = Vec::new();
        for meta in [
            json!({"createLabelVals": [], "negateLabelVals": []}),
            json!({"createLabelVals": ["a_b"], "negateLabelVals": []}),
            json!({"createLabelVals": [], "negateLabelVals": ["a_b"]}),
        ] {
            ids.push(insert_event(&tx, &tenant, None, meta, "2026-01-01T00:00:00.000Z").await?);
        }
        for (label, added, removed) in [
            ("[", vec![], vec![]),
            ("\"", vec![], vec![]),
            ("", vec![], vec![]),
            ("a", vec![], vec![]),
            ("a_b", vec![ids[1]], vec![ids[2]]),
        ] {
            let by_added = SpaceEventQuery {
                limit: 10,
                added_labels: list(&[label])?,
                ..Default::default()
            };
            let by_removed = SpaceEventQuery {
                limit: 10,
                removed_labels: list(&[label])?,
                ..Default::default()
            };
            assert_eq!(
                event_ids(&tx, &scope, &by_added).await?,
                added,
                "added {label:?}"
            );
            assert_eq!(
                event_ids(&tx, &scope, &by_removed).await?,
                removed,
                "removed {label:?}"
            );
        }
        Ok(())
    }

    fn plan_nodes<'a>(node: &'a Value, out: &mut Vec<&'a Value>) {
        out.push(node);
        for child in node["Plans"].as_array().into_iter().flatten() {
            plan_nodes(child, out);
        }
    }

    async fn assert_index_order(
        tx: &tokio_postgres::Transaction<'_>,
        (sql, params): (String, Params),
        index: &str,
        scan_direction: &str,
    ) -> TestResult {
        let explain = format!("EXPLAIN (FORMAT JSON) {sql}");
        let plan: Value = tx
            .query_one(explain.as_str(), &params.refs())
            .await?
            .try_get(0)?;
        let mut nodes = Vec::new();
        plan_nodes(&plan[0]["Plan"], &mut nodes);
        let sorts = nodes
            .iter()
            .filter(|n| n["Node Type"].as_str().is_some_and(|t| t.ends_with("Sort")))
            .count();
        assert_eq!(sorts, 0, "{plan:#}");
        assert!(
            nodes.iter().any(|n| n["Node Type"] == "Index Scan"
                && n["Index Name"] == index
                && n["Scan Direction"] == scan_direction),
            "expected {scan_direction} scan of {index}: {plan:#}"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_space_sorts_are_served_by_indexes() -> TestResult {
        let pool = test_pool()?;
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        let tenant = format!("did:plc:plantenant{}", std::process::id());
        let scope = mint_read_scope(
            Did::parse(tenant.as_str())?,
            false,
            SpaceReadFilter::AllForTenant,
        );
        for insert in [
            "INSERT INTO rsky_mod.space_subject_status
                (tenant_did, space_did, space_type, space_uri, subject_key, subject_type,
                 author_did, review_state, last_reported_at, last_reviewed_at, created_at,
                 updated_at)
             SELECT $1, 'd', 't', 'u', 'k' || i, 'record', 'a', 'open',
                    CASE WHEN i % 5 > 0 THEN 'r' || i END, CASE WHEN i % 7 > 0 THEN 'v' || i END,
                    'now', 'now'
             FROM generate_series(1, 2000) i",
            "INSERT INTO rsky_mod.space_moderation_event
                (tenant_did, space_did, space_type, space_uri, subject_key, subject_type,
                 author_did, action, created_by, created_at)
             SELECT $1, 'd', 't', 'u', 'k' || i, 'record', 'a', 'x', 'm', 'c' || i
             FROM generate_series(1, 2000) i",
        ] {
            tx.execute(insert, &[&tenant]).await?;
        }
        tx.batch_execute(
            "SET LOCAL enable_seqscan = off;
             ANALYZE rsky_mod.space_subject_status;
             ANALYZE rsky_mod.space_moderation_event;",
        )
        .await?;

        let cursor = |primary: &str| {
            Some(SpaceCursor {
                primary: Some(primary.to_owned()),
                id: -1,
            })
        };
        for (sort, sort_direction, index) in [
            (
                SpaceStatusSort::LastReportedAt,
                SortDirection::Desc,
                "space_status_reported_idx",
            ),
            (
                SpaceStatusSort::LastReportedAt,
                SortDirection::Asc,
                "space_status_reported_asc_idx",
            ),
            (
                SpaceStatusSort::LastReviewedAt,
                SortDirection::Desc,
                "space_status_reviewed_idx",
            ),
            (
                SpaceStatusSort::LastReviewedAt,
                SortDirection::Asc,
                "space_status_reviewed_asc_idx",
            ),
        ] {
            for cursor in [None, cursor("r5")] {
                let filter = SpaceStatusQuery {
                    sort,
                    sort_direction,
                    cursor,
                    limit: 10,
                    ..Default::default()
                };
                let query = build_space_statuses_query(&scope, &filter)?.ok_or("no query")?;
                assert_index_order(&tx, query, index, "Forward").await?;
            }
        }
        for (sort_direction, scan) in [
            (SortDirection::Desc, "Forward"),
            (SortDirection::Asc, "Backward"),
        ] {
            for cursor in [None, cursor("c5")] {
                let filter = SpaceEventQuery {
                    sort_direction,
                    cursor,
                    limit: 10,
                    ..Default::default()
                };
                let query = build_space_events_query(&scope, &filter)?.ok_or("no query")?;
                assert_index_order(&tx, query, "space_event_time_id_idx", scan).await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_space_filters_match_literally() -> TestResult {
        let pool = test_pool()?;
        let mut client = pool.get().await?;
        // Rolled back on drop, so other suites never see these rows.
        let tx = client.transaction().await?;
        let tenant = format!("did:plc:filtertenant{}", std::process::id());
        let scope = mint_read_scope(
            Did::parse(tenant.as_str())?,
            false,
            SpaceReadFilter::AllForTenant,
        );

        // The space type equals a collection NSID, so a loose `%/post/%` match
        // would wrongly select the like.
        let space_uri = format!("at:space/{SPACE_DID}/{POST}/skey");
        let mut statuses = Vec::new();
        for (collection, tags, reviewed) in [
            (POST, ["a", "b"], None),
            (LIKE, ["a", "c"], Some("2026-01-01T00:00:02.000Z")),
            (LIKE, ["d", "d"], Some("2026-01-01T00:00:01.000Z")),
            (LIKE, ["e", "e"], None),
        ] {
            let key = format!("{space_uri}/{AUTHOR}/{collection}/rkey{}", statuses.len());
            let id: i64 = tx
                .query_one(
                    "INSERT INTO rsky_mod.space_subject_status
                        (tenant_did, space_did, space_type, space_uri, subject_key, subject_type,
                         author_did, review_state, last_reviewed_at, tags, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, 'record', $6, 'open', $7, $8, 'now', 'now')
                     RETURNING id",
                    &[
                        &tenant,
                        &SPACE_DID,
                        &POST,
                        &space_uri,
                        &key,
                        &AUTHOR,
                        &reviewed,
                        &strings(&tags),
                    ],
                )
                .await?
                .get(0);
            statuses.push(id);
        }
        let base = || SpaceStatusQuery {
            limit: 10,
            include_muted: true,
            sort: SpaceStatusSort::LastReviewedAt,
            ..Default::default()
        };
        let asc = [statuses[2], statuses[1], statuses[3], statuses[0]];
        let desc = [statuses[1], statuses[2], statuses[0], statuses[3]];
        for (filter, expected) in [
            (base(), desc.to_vec()),
            (
                SpaceStatusQuery {
                    sort_direction: SortDirection::Asc,
                    ..base()
                },
                asc.to_vec(),
            ),
            (
                SpaceStatusQuery {
                    collections: list(&[POST])?,
                    ..base()
                },
                vec![statuses[0]],
            ),
            (
                SpaceStatusQuery {
                    collections: list(&["app.bsky.feed.%"])?,
                    ..base()
                },
                Vec::new(),
            ),
            (
                SpaceStatusQuery {
                    tag_groups: parse_tag_groups(strings(&["a && b", "d"]))?,
                    ..base()
                },
                vec![statuses[2], statuses[0]],
            ),
            (
                SpaceStatusQuery {
                    exclude_tags: list(&["a", "e"])?,
                    ..base()
                },
                vec![statuses[2]],
            ),
        ] {
            let ids: Vec<i64> = query_space_statuses_with(&*tx, &scope, &filter)
                .await?
                .iter()
                .map(|r| r.id)
                .collect();
            assert_eq!(ids, expected, "{filter:?}");
        }
        for (direction, expected) in [(SortDirection::Asc, asc), (SortDirection::Desc, desc)] {
            let mut cursor = None;
            for want in expected {
                let rows = query_space_statuses_with(
                    &*tx,
                    &scope,
                    &SpaceStatusQuery {
                        limit: 1,
                        sort_direction: direction,
                        cursor: cursor.take(),
                        ..base()
                    },
                )
                .await?;
                let row = rows.first().ok_or("page ended early")?;
                assert_eq!(row.id, want, "{direction:?}");
                cursor = Some(SpaceCursor {
                    primary: row.status.last_reviewed_at.clone(),
                    id: row.id,
                });
            }
        }

        let mut events = Vec::new();
        for (comment, meta) in [
            (Some("100% Sure"), json!({"createLabelVals": ["a_b"]})),
            (Some("100 sure"), json!({"createLabelVals": ["axb"]})),
            (Some("back\\slash"), json!({"add": ["x", "y"]})),
            (None, json!({"add": ["x"]})),
        ] {
            let created_at = format!("2026-01-01T00:00:0{}.000Z", events.len());
            let id = insert_event(&tx, &tenant, comment, meta, &created_at).await?;
            events.push(id);
        }
        let base = || SpaceEventQuery {
            limit: 10,
            sort_direction: SortDirection::Asc,
            ..Default::default()
        };
        for (filter, expected) in [
            (
                SpaceEventQuery {
                    comment_keywords: list(&["0% s", "K\\S"])?,
                    ..base()
                },
                vec![events[0], events[2]],
            ),
            (
                SpaceEventQuery {
                    added_labels: list(&["a_b"])?,
                    ..base()
                },
                vec![events[0]],
            ),
            (
                SpaceEventQuery {
                    added_tags: list(&["x", "y"])?,
                    ..base()
                },
                vec![events[2]],
            ),
        ] {
            assert_eq!(
                event_ids(&tx, &scope, &filter).await?,
                expected,
                "{filter:?}"
            );
        }
        let mut asc = events.clone();
        for (sort_direction, expected) in [
            (SortDirection::Asc, asc.clone()),
            (SortDirection::Desc, {
                asc.reverse();
                asc
            }),
        ] {
            let mut cursor = None;
            for want in expected {
                let filter = SpaceEventQuery {
                    limit: 1,
                    sort_direction,
                    cursor: cursor.take(),
                    ..Default::default()
                };
                let rows = query_space_events_with(&*tx, &scope, &filter).await?;
                let row = rows.first().ok_or("page ended early")?;
                assert_eq!(row.id, want, "{sort_direction:?}");
                cursor = Some(SpaceCursor {
                    primary: Some(row.created_at.clone()),
                    id: row.id,
                });
            }
            let past_end = SpaceEventQuery {
                cursor,
                sort_direction,
                ..base()
            };
            assert!(event_ids(&tx, &scope, &past_end).await?.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_concurrent_run_space_migrations_does_not_deadlock() -> TestResult {
        let pool = test_pool()?;
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let p = pool.clone();
            set.spawn(async move { run_space_migrations(&p).await });
        }
        while let Some(res) = set.join_next().await {
            res??;
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_space_appealed_filter_matches_three_state_semantics() -> TestResult {
        let pool = test_pool()?;
        run_space_migrations(&pool).await?;
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        let tenant = format!("did:plc:appealed3st{}", std::process::id());
        let scope = mint_read_scope(
            Did::parse(tenant.as_str())?,
            false,
            SpaceReadFilter::AllForTenant,
        );
        let mut ids = Vec::new();
        for (suffix, appealed) in [
            ("never", None),
            ("active", Some(true)),
            ("resolved", Some(false)),
        ] {
            let key = format!("at:space/{tenant}/app.bsky.feed.post/{suffix}");
            let id: i64 = tx
                .query_one(
                    "INSERT INTO rsky_mod.space_subject_status
                        (tenant_did, space_did, space_type, space_uri, subject_key, subject_type,
                         author_did, review_state, takendown, appealed, created_at, updated_at)
                     VALUES ($1, $1, 'app.bsky.feed.post', $2, $2, 'space', $1,
                             'tools.ozone.moderation.defs#reviewOpen', FALSE, $3,
                             '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')
                     RETURNING id",
                    &[&tenant, &key, &appealed],
                )
                .await?
                .get(0);
            ids.push(id);
        }
        let only_true = query_space_statuses_with(
            &*tx,
            &scope,
            &SpaceStatusQuery {
                appealed: Some(true),
                limit: 10,
                ..Default::default()
            },
        )
        .await?;
        assert_eq!(
            only_true.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![ids[1]]
        );

        let only_false = query_space_statuses_with(
            &*tx,
            &scope,
            &SpaceStatusQuery {
                appealed: Some(false),
                limit: 10,
                ..Default::default()
            },
        )
        .await?;
        assert_eq!(
            only_false.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![ids[0]]
        );
        Ok(())
    }
}
