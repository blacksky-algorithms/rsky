use super::labels::{self, SignedLabelRow};
use super::{pg_err, OzonePgStore, SqlParams};
use crate::authz::ozone_member;
use chrono::{DateTime, Utc};
use rsky_moderation_core::{Did, ModError, PublicLabelOp};
use serde_json::Value;
use std::time::Duration;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::{GenericClient, Row, Transaction};

pub const SQL_GET_EVENT_BY_ID: &str = r#"
SELECT id, action, "subjectType", "subjectDid", "subjectUri", "subjectCid",
       "createLabelVals", "negateLabelVals", comment, "createdAt", "createdBy",
       "durationInHours", "expiresAt", meta, "legacyRefId", "modTool"
FROM public.moderation_event
WHERE id = $1
"#;

pub const SQL_GET_SUBJECT_STATUS: &str = r#"
SELECT id, did, "recordPath", "convoId", "recordCid", "reviewState",
       takendown, appealed, "muteUntil", "suspendUntil", "lastReportedAt",
       "lastReviewedAt", "lastReviewedBy", tags, "priorityScore", "createdAt", "updatedAt"
FROM public.moderation_subject_status
WHERE did = $1 AND "recordPath" = $2 AND "convoId" = $3
"#;

pub const REVIEW_OPEN: &str = "tools.ozone.moderation.defs#reviewOpen";
pub const REVIEW_ESCALATED: &str = "tools.ozone.moderation.defs#reviewEscalated";
pub const REVIEW_CLOSED: &str = "tools.ozone.moderation.defs#reviewClosed";
pub const REVIEW_NONE: &str = "tools.ozone.moderation.defs#reviewNone";
pub const CHAT_CONVO_COLLECTION: &str = "chat.bsky.convo";

const EVENT_COLUMNS: &str = r#"id, action, "subjectType", "subjectDid", "subjectUri", "subjectCid",
comment, meta, "createdAt", "createdBy", "reversedAt", "reversedBy", "durationInHours",
"expiresAt", "reversedReason", "createLabelVals", "negateLabelVals", "legacyRefId",
"subjectBlobCids", "addedTags", "removedTags", "subjectMessageId", "modTool", "externalId",
"severityLevel", "strikeCount", "strikeExpiresAt", "subjectConvoId""#;

const STATUS_COLUMN_NAMES: &[&str] = &[
    "id",
    "did",
    "recordPath",
    "blobCids",
    "recordCid",
    "reviewState",
    "comment",
    "muteUntil",
    "lastReviewedAt",
    "lastReviewedBy",
    "lastReportedAt",
    "lastAppealedAt",
    "takendown",
    "suspendUntil",
    "appealed",
    "createdAt",
    "updatedAt",
    "tags",
    "muteReportingUntil",
    "hostingStatus",
    "hostingDeletedAt",
    "hostingUpdatedAt",
    "hostingCreatedAt",
    "hostingDeactivatedAt",
    "hostingReactivatedAt",
    "priorityScore",
    "ageAssuranceState",
    "ageAssuranceUpdatedBy",
    "convoId",
];

const MEMBER_COLUMNS: &str =
    r#"did, role, disabled, "createdAt", "updatedAt", "lastUpdatedBy", handle, "displayName""#;

pub const SQL_INSERT_EVENT: &str = r#"
INSERT INTO public.moderation_event (
    action, "subjectType", "subjectDid", "subjectUri", "subjectCid", "subjectBlobCids",
    "subjectMessageId", "subjectConvoId", comment, meta, "createdAt", "createdBy",
    "durationInHours", "expiresAt", "createLabelVals", "negateLabelVals", "addedTags",
    "removedTags", "legacyRefId", "modTool", "externalId", "severityLevel", "strikeCount",
    "strikeExpiresAt"
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19,
    $20, $21, $22, $23, $24
)
RETURNING id, action, "subjectType", "subjectDid", "subjectUri", "subjectCid",
comment, meta, "createdAt", "createdBy", "reversedAt", "reversedBy", "durationInHours",
"expiresAt", "reversedReason", "createLabelVals", "negateLabelVals", "legacyRefId",
"subjectBlobCids", "addedTags", "removedTags", "subjectMessageId", "modTool", "externalId",
"severityLevel", "strikeCount", "strikeExpiresAt", "subjectConvoId"
"#;

pub const SQL_EXTERNAL_ID_EXISTS: &str = r#"
SELECT 1 FROM public.moderation_event
WHERE action = $1 AND "externalId" = $2 AND "subjectDid" = $3
LIMIT 1
"#;

pub const SQL_UPSERT_REPO_PUSH_EVENT: &str = r#"
INSERT INTO public.repo_push_event ("eventType", "subjectDid", "takedownRef")
VALUES ($1, $2, $3)
ON CONFLICT ("subjectDid", "eventType") DO UPDATE SET
    "takedownRef" = EXCLUDED."takedownRef",
    "confirmedAt" = NULL,
    attempts = 0,
    "lastAttempted" = NULL
RETURNING id
"#;

pub const SQL_RESET_REPO_PUSH_EVENTS: &str = r#"
UPDATE public.repo_push_event
SET "takedownRef" = NULL, "confirmedAt" = NULL, attempts = 0, "lastAttempted" = NULL
WHERE "subjectDid" = $1 AND "eventType" = ANY($2)
RETURNING id
"#;

pub const SQL_UPSERT_BLOB_PUSH_EVENT: &str = r#"
INSERT INTO public.blob_push_event ("eventType", "subjectDid", "subjectBlobCid", "subjectUri", "takedownRef")
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT ("subjectDid", "subjectBlobCid", "eventType") DO UPDATE SET
    "takedownRef" = EXCLUDED."takedownRef",
    "confirmedAt" = NULL,
    attempts = 0,
    "lastAttempted" = NULL
RETURNING id
"#;

pub const SQL_RESET_BLOB_PUSH_EVENTS: &str = r#"
UPDATE public.blob_push_event
SET "takedownRef" = NULL, "confirmedAt" = NULL, attempts = 0, "lastAttempted" = NULL
WHERE "subjectDid" = $1
  AND "eventType" = ANY($2)
  AND "subjectBlobCid" = ANY($3)
RETURNING id
"#;

const DEADLOCK_RETRY_BACKOFF_MS: [u64; 3] = [10, 25, 50];

/// Transaction failure that keeps deadlocks distinguishable from every other error.
#[derive(Debug, thiserror::Error)]
pub enum TxError {
    #[error(transparent)]
    Deadlock(ModError),
    #[error(transparent)]
    Mod(#[from] ModError),
}

impl From<tokio_postgres::Error> for TxError {
    fn from(err: tokio_postgres::Error) -> Self {
        if is_deadlock_error(&err) {
            Self::Deadlock(pg_err(err))
        } else {
            Self::Mod(pg_err(err))
        }
    }
}

impl From<TxError> for ModError {
    fn from(err: TxError) -> Self {
        match err {
            TxError::Deadlock(e) | TxError::Mod(e) => e,
        }
    }
}

fn is_deadlock_error(err: &tokio_postgres::Error) -> bool {
    err.code() == Some(&SqlState::T_R_DEADLOCK_DETECTED)
}

fn deadlock_backoff(err: &TxError, attempt: usize) -> Option<Duration> {
    match err {
        TxError::Deadlock(_) => DEADLOCK_RETRY_BACKOFF_MS
            .get(attempt)
            .map(|ms| Duration::from_millis(*ms)),
        TxError::Mod(_) => None,
    }
}

fn get<'a, T: tokio_postgres::types::FromSql<'a>>(row: &'a Row, col: &str) -> Result<T, ModError> {
    row.try_get(col).map_err(pg_err)
}

#[derive(Debug, Clone, PartialEq)]
pub struct ModEventRow {
    pub id: i32,
    pub action: String,
    pub subject_type: String,
    pub subject_did: String,
    pub subject_uri: Option<String>,
    pub subject_cid: Option<String>,
    pub comment: Option<String>,
    pub meta: Option<Value>,
    pub created_at: String,
    pub created_by: String,
    pub reversed_at: Option<String>,
    pub reversed_by: Option<String>,
    pub duration_in_hours: Option<i32>,
    pub expires_at: Option<String>,
    pub reversed_reason: Option<String>,
    pub create_label_vals: Option<String>,
    pub negate_label_vals: Option<String>,
    pub legacy_ref_id: Option<i32>,
    pub subject_blob_cids: Option<Value>,
    pub added_tags: Option<Value>,
    pub removed_tags: Option<Value>,
    pub subject_message_id: Option<String>,
    pub mod_tool: Option<Value>,
    pub external_id: Option<String>,
    pub severity_level: Option<String>,
    pub strike_count: Option<i32>,
    pub strike_expires_at: Option<String>,
    pub subject_convo_id: Option<String>,
}

impl ModEventRow {
    pub fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            id: get(row, "id")?,
            action: get(row, "action")?,
            subject_type: get(row, "subjectType")?,
            subject_did: get(row, "subjectDid")?,
            subject_uri: get(row, "subjectUri")?,
            subject_cid: get(row, "subjectCid")?,
            comment: get(row, "comment")?,
            meta: get(row, "meta")?,
            created_at: get(row, "createdAt")?,
            created_by: get(row, "createdBy")?,
            reversed_at: get(row, "reversedAt")?,
            reversed_by: get(row, "reversedBy")?,
            duration_in_hours: get(row, "durationInHours")?,
            expires_at: get(row, "expiresAt")?,
            reversed_reason: get(row, "reversedReason")?,
            create_label_vals: get(row, "createLabelVals")?,
            negate_label_vals: get(row, "negateLabelVals")?,
            legacy_ref_id: get(row, "legacyRefId")?,
            subject_blob_cids: get(row, "subjectBlobCids")?,
            added_tags: get(row, "addedTags")?,
            removed_tags: get(row, "removedTags")?,
            subject_message_id: get(row, "subjectMessageId")?,
            mod_tool: get(row, "modTool")?,
            external_id: get(row, "externalId")?,
            severity_level: get(row, "severityLevel")?,
            strike_count: get(row, "strikeCount")?,
            strike_expires_at: get(row, "strikeExpiresAt")?,
            subject_convo_id: get(row, "subjectConvoId")?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct NewModEvent {
    pub action: String,
    pub subject_type: String,
    pub subject_did: String,
    pub subject_uri: Option<String>,
    pub subject_cid: Option<String>,
    pub subject_blob_cids: Option<Value>,
    pub subject_message_id: Option<String>,
    pub subject_convo_id: Option<String>,
    pub comment: Option<String>,
    pub meta: Option<Value>,
    pub created_at: String,
    pub created_by: String,
    pub duration_in_hours: Option<i32>,
    pub expires_at: Option<String>,
    pub create_label_vals: Option<String>,
    pub negate_label_vals: Option<String>,
    pub added_tags: Option<Value>,
    pub removed_tags: Option<Value>,
    pub legacy_ref_id: Option<i32>,
    pub mod_tool: Option<Value>,
    pub external_id: Option<String>,
    pub severity_level: Option<String>,
    pub strike_count: Option<i32>,
    pub strike_expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubjectStatusRow {
    pub id: i32,
    pub did: String,
    pub record_path: String,
    pub blob_cids: Option<Value>,
    pub record_cid: Option<String>,
    pub review_state: String,
    pub comment: Option<String>,
    pub mute_until: Option<String>,
    pub last_reviewed_at: Option<String>,
    pub last_reviewed_by: Option<String>,
    pub last_reported_at: Option<String>,
    pub last_appealed_at: Option<String>,
    pub takendown: bool,
    pub suspend_until: Option<String>,
    pub appealed: Option<bool>,
    pub created_at: String,
    pub updated_at: String,
    pub tags: Option<Value>,
    pub mute_reporting_until: Option<String>,
    pub hosting_status: String,
    pub hosting_deleted_at: Option<String>,
    pub hosting_updated_at: Option<String>,
    pub hosting_created_at: Option<String>,
    pub hosting_deactivated_at: Option<String>,
    pub hosting_reactivated_at: Option<String>,
    pub priority_score: i32,
    pub age_assurance_state: String,
    pub age_assurance_updated_by: Option<String>,
    pub convo_id: String,
}

impl SubjectStatusRow {
    pub fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            id: get(row, "id")?,
            did: get(row, "did")?,
            record_path: get(row, "recordPath")?,
            blob_cids: get(row, "blobCids")?,
            record_cid: get(row, "recordCid")?,
            review_state: get(row, "reviewState")?,
            comment: get(row, "comment")?,
            mute_until: get(row, "muteUntil")?,
            last_reviewed_at: get(row, "lastReviewedAt")?,
            last_reviewed_by: get(row, "lastReviewedBy")?,
            last_reported_at: get(row, "lastReportedAt")?,
            last_appealed_at: get(row, "lastAppealedAt")?,
            takendown: get(row, "takendown")?,
            suspend_until: get(row, "suspendUntil")?,
            appealed: get(row, "appealed")?,
            created_at: get(row, "createdAt")?,
            updated_at: get(row, "updatedAt")?,
            tags: get(row, "tags")?,
            mute_reporting_until: get(row, "muteReportingUntil")?,
            hosting_status: get(row, "hostingStatus")?,
            hosting_deleted_at: get(row, "hostingDeletedAt")?,
            hosting_updated_at: get(row, "hostingUpdatedAt")?,
            hosting_created_at: get(row, "hostingCreatedAt")?,
            hosting_deactivated_at: get(row, "hostingDeactivatedAt")?,
            hosting_reactivated_at: get(row, "hostingReactivatedAt")?,
            priority_score: get(row, "priorityScore")?,
            age_assurance_state: get(row, "ageAssuranceState")?,
            age_assurance_updated_by: get(row, "ageAssuranceUpdatedBy")?,
            convo_id: get(row, "convoId")?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountStats {
    pub takedown_count: Option<i64>,
    pub suspend_count: Option<i64>,
    pub escalate_count: Option<i64>,
    pub report_count: Option<i64>,
    pub appeal_count: Option<i64>,
    pub total_reports: Option<i64>,
    pub reported_count: Option<i64>,
    pub escalated_count: Option<i64>,
    pub appealed_count: Option<i64>,
    pub subject_count: Option<i64>,
    pub pending_count: Option<i64>,
    pub processed_count: Option<i64>,
    pub takendown_count: Option<i64>,
    pub strike_count: Option<i32>,
    pub total_strike_count: Option<i32>,
    pub first_strike_at: Option<String>,
    pub last_strike_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubjectStatusWithStats {
    pub status: SubjectStatusRow,
    pub stats: Option<AccountStats>,
    pub sort_count: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum StatusField {
    RecordCid(Option<String>),
    BlobCids(Option<Value>),
    ReviewState(String),
    Comment(Option<String>),
    MuteUntil(Option<String>),
    MuteReportingUntil(Option<String>),
    LastReviewedAt(Option<String>),
    LastReviewedBy(Option<String>),
    LastReportedAt(Option<String>),
    LastAppealedAt(Option<String>),
    Takendown(bool),
    SuspendUntil(Option<String>),
    Appealed(Option<bool>),
    Tags(Option<Value>),
    HostingStatus(String),
    HostingDeletedAt(Option<String>),
    HostingUpdatedAt(Option<String>),
    HostingCreatedAt(Option<String>),
    HostingDeactivatedAt(Option<String>),
    HostingReactivatedAt(Option<String>),
    PriorityScore(i32),
    AgeAssuranceState(String),
    AgeAssuranceUpdatedBy(Option<String>),
}

impl StatusField {
    pub fn column(&self) -> &'static str {
        match self {
            Self::RecordCid(_) => "recordCid",
            Self::BlobCids(_) => "blobCids",
            Self::ReviewState(_) => "reviewState",
            Self::Comment(_) => "comment",
            Self::MuteUntil(_) => "muteUntil",
            Self::MuteReportingUntil(_) => "muteReportingUntil",
            Self::LastReviewedAt(_) => "lastReviewedAt",
            Self::LastReviewedBy(_) => "lastReviewedBy",
            Self::LastReportedAt(_) => "lastReportedAt",
            Self::LastAppealedAt(_) => "lastAppealedAt",
            Self::Takendown(_) => "takendown",
            Self::SuspendUntil(_) => "suspendUntil",
            Self::Appealed(_) => "appealed",
            Self::Tags(_) => "tags",
            Self::HostingStatus(_) => "hostingStatus",
            Self::HostingDeletedAt(_) => "hostingDeletedAt",
            Self::HostingUpdatedAt(_) => "hostingUpdatedAt",
            Self::HostingCreatedAt(_) => "hostingCreatedAt",
            Self::HostingDeactivatedAt(_) => "hostingDeactivatedAt",
            Self::HostingReactivatedAt(_) => "hostingReactivatedAt",
            Self::PriorityScore(_) => "priorityScore",
            Self::AgeAssuranceState(_) => "ageAssuranceState",
            Self::AgeAssuranceUpdatedBy(_) => "ageAssuranceUpdatedBy",
        }
    }

    fn bind(self, params: &mut SqlParams) -> String {
        match self {
            Self::ReviewState(v) | Self::HostingStatus(v) | Self::AgeAssuranceState(v) => {
                params.bind(v)
            }
            Self::BlobCids(v) | Self::Tags(v) => params.bind(v),
            Self::Takendown(v) => params.bind(v),
            Self::Appealed(v) => params.bind(v),
            Self::PriorityScore(v) => params.bind(v),
            Self::RecordCid(v)
            | Self::Comment(v)
            | Self::MuteUntil(v)
            | Self::MuteReportingUntil(v)
            | Self::LastReviewedAt(v)
            | Self::LastReviewedBy(v)
            | Self::LastReportedAt(v)
            | Self::LastAppealedAt(v)
            | Self::SuspendUntil(v)
            | Self::HostingDeletedAt(v)
            | Self::HostingUpdatedAt(v)
            | Self::HostingCreatedAt(v)
            | Self::HostingDeactivatedAt(v)
            | Self::HostingReactivatedAt(v)
            | Self::AgeAssuranceUpdatedBy(v) => params.bind(v),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SubjectStatusUpsert {
    pub did: String,
    pub record_path: String,
    pub convo_id: String,
    pub id: Option<i32>,
    pub now: String,
    pub insert: Vec<StatusField>,
    pub update: Vec<StatusField>,
}

fn dedupe_fields(fields: Vec<StatusField>) -> Vec<StatusField> {
    let mut out: Vec<StatusField> = Vec::with_capacity(fields.len());
    for f in fields {
        if let Some(existing) = out.iter_mut().find(|e| e.column() == f.column()) {
            *existing = f;
        } else {
            out.push(f);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusIdentifier {
    pub did: String,
    pub record_path: String,
    pub convo_id: String,
}

pub fn status_identifier(
    subject: &str,
    convo_id: Option<&str>,
) -> Result<StatusIdentifier, ModError> {
    if let Ok(parsed) = rsky_moderation_core::AtUri::parse(subject) {
        let (did, collection, rkey) = parsed.parts();
        if collection == CHAT_CONVO_COLLECTION {
            return Ok(StatusIdentifier {
                did: did.to_owned(),
                record_path: String::new(),
                convo_id: rkey.to_owned(),
            });
        }
        return Ok(StatusIdentifier {
            did: did.to_owned(),
            record_path: format!("{collection}/{rkey}"),
            convo_id: String::new(),
        });
    }
    if Did::parse(subject).is_ok() {
        return Ok(StatusIdentifier {
            did: subject.to_owned(),
            record_path: String::new(),
            convo_id: convo_id.unwrap_or_default().to_owned(),
        });
    }
    Err(ModError::InvalidRequest(
        "Subject is neither a did nor an at-uri".to_owned(),
    ))
}

pub use rsky_moderation_core::cursor::{SortDirection, StatusSortField};
pub use rsky_moderation_core::filters::{
    QueryEventsFilter, QueryStatusesFilter, SubjectTypeFilter,
};

fn sort_dir_sql(d: SortDirection) -> &'static str {
    match d {
        SortDirection::Asc => "ASC",
        SortDirection::Desc => "DESC",
    }
}

fn sort_dir_cmp(d: SortDirection) -> &'static str {
    match d {
        SortDirection::Asc => ">",
        SortDirection::Desc => "<",
    }
}

fn status_sort_column(f: StatusSortField) -> &'static str {
    match f {
        StatusSortField::LastReportedAt => r#"mss."lastReportedAt""#,
        StatusSortField::LastReviewedAt => r#"mss."lastReviewedAt""#,
        StatusSortField::ReportedRecordsCount => r#"ares."reportedCount""#,
        StatusSortField::TakendownRecordsCount => r#"arss."takendownCount""#,
        StatusSortField::PriorityScore => r#"mss."priorityScore""#,
    }
}

fn status_sort_is_time(f: StatusSortField) -> bool {
    matches!(
        f,
        StatusSortField::LastReportedAt | StatusSortField::LastReviewedAt
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberRole {
    Admin,
    Moderator,
    Triage,
    Verifier,
}

impl MemberRole {
    pub const ADMIN: &'static str = ozone_member::ROLE_ADMIN;
    pub const MODERATOR: &'static str = ozone_member::ROLE_MODERATOR;
    pub const TRIAGE: &'static str = ozone_member::ROLE_TRIAGE;
    pub const VERIFIER: &'static str = ozone_member::ROLE_VERIFIER;

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            Self::ADMIN => Some(Self::Admin),
            Self::MODERATOR => Some(Self::Moderator),
            Self::TRIAGE => Some(Self::Triage),
            Self::VERIFIER => Some(Self::Verifier),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => Self::ADMIN,
            Self::Moderator => Self::MODERATOR,
            Self::Triage => Self::TRIAGE,
            Self::Verifier => Self::VERIFIER,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    pub did: String,
    pub role: String,
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_updated_by: String,
    pub handle: Option<String>,
    pub display_name: Option<String>,
}

impl MemberRow {
    pub fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            did: get(row, "did")?,
            role: get(row, "role")?,
            disabled: get(row, "disabled")?,
            created_at: get(row, "createdAt")?,
            updated_at: get(row, "updatedAt")?,
            last_updated_by: get(row, "lastUpdatedBy")?,
            handle: get(row, "handle")?,
            display_name: get(row, "displayName")?,
        })
    }

    pub fn parsed_role(&self) -> Option<MemberRole> {
        MemberRole::parse(&self.role)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListMembersFilter {
    pub cursor: Option<DateTime<Utc>>,
    pub limit: i64,
    pub roles: Option<Vec<String>>,
    pub disabled: Option<bool>,
    pub q: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberUpdate {
    pub role: Option<MemberRole>,
    pub disabled: Option<bool>,
    pub last_updated_by: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPushWrite {
    pub event_type: String,
    pub subject_did: String,
    pub takedown_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobPushWrite {
    pub event_type: String,
    pub subject_did: String,
    pub subject_blob_cid: String,
    pub subject_uri: Option<String>,
    pub takedown_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobPushReset {
    pub subject_did: String,
    pub blob_cids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiringTagWrite {
    pub did: String,
    pub record_path: String,
    pub convo_id: String,
    pub remove_tags: Vec<String>,
    pub add_tags: Vec<String>,
    pub expires_at: Option<String>,
    pub created_by: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EventSideEffects {
    pub status: Option<SubjectStatusUpsert>,
    pub labels: Vec<PublicLabelOp>,
    pub negate_active_takedown_labels: Option<(String, String, String)>,
    pub repo_push: Vec<RepoPushWrite>,
    pub reset_repo_push_did: Option<String>,
    pub blob_push: Vec<BlobPushWrite>,
    pub reset_blob_push: Option<BlobPushReset>,
    pub acknowledge_account_subjects: bool,
    pub purge_age_assurance_events: bool,
    pub expiring_tags: Option<ExpiringTagWrite>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EventCommit {
    pub event: ModEventRow,
    pub status: Option<SubjectStatusRow>,
    pub labels: Vec<SignedLabelRow>,
    pub repo_push_event_ids: Vec<i32>,
    pub blob_push_event_ids: Vec<i32>,
}

pub fn iso_to_millis(iso: &str) -> Result<i64, ModError> {
    rsky_moderation_core::cursor::iso_to_epoch_ms(iso)
}

pub fn millis_to_iso(millis: &str) -> Result<String, ModError> {
    rsky_moderation_core::cursor::js_epoch_ms_to_iso(millis)
}

fn split_cursor(cursor: &str, primary_required: bool) -> Result<(&str, i64), ModError> {
    let malformed = || ModError::InvalidRequest("Malformed cursor".to_owned());
    let mut parts = cursor.split("::");
    let primary = parts.next().ok_or_else(malformed)?;
    let secondary = parts.next().ok_or_else(malformed)?;
    if parts.next().is_some() || secondary.is_empty() || (primary_required && primary.is_empty()) {
        return Err(malformed());
    }
    let id = secondary.parse::<i64>().map_err(|_| malformed())?;
    Ok((primary, id))
}

fn status_select(include_stats: bool) -> String {
    let mut cols: Vec<String> = STATUS_COLUMN_NAMES
        .iter()
        .map(|c| format!(r#"mss."{c}""#))
        .collect();
    if include_stats {
        cols.extend(
            [
                r#"aes."takedownCount""#,
                r#"aes."suspendCount""#,
                r#"aes."escalateCount""#,
                r#"aes."reportCount""#,
                r#"aes."appealCount""#,
                r#"ares."totalReports""#,
                r#"ares."reportedCount""#,
                r#"ares."escalatedCount""#,
                r#"ares."appealedCount""#,
                r#"arss."subjectCount""#,
                r#"arss."pendingCount""#,
                r#"arss."processedCount""#,
                r#"arss."takendownCount" AS "recordsTakendownCount""#,
                r#"ast."activeStrikeCount" AS "strikeCount""#,
                r#"ast."totalStrikeCount""#,
                r#"ast."firstStrikeAt""#,
                r#"ast."lastStrikeAt""#,
            ]
            .map(str::to_owned),
        );
    }
    cols.join(", ")
}

fn stats_from_row(row: &Row) -> Result<AccountStats, ModError> {
    Ok(AccountStats {
        takedown_count: get(row, "takedownCount")?,
        suspend_count: get(row, "suspendCount")?,
        escalate_count: get(row, "escalateCount")?,
        report_count: get(row, "reportCount")?,
        appeal_count: get(row, "appealCount")?,
        total_reports: get(row, "totalReports")?,
        reported_count: get(row, "reportedCount")?,
        escalated_count: get(row, "escalatedCount")?,
        appealed_count: get(row, "appealedCount")?,
        subject_count: get(row, "subjectCount")?,
        pending_count: get(row, "pendingCount")?,
        processed_count: get(row, "processedCount")?,
        takendown_count: get(row, "recordsTakendownCount")?,
        strike_count: get(row, "strikeCount")?,
        total_strike_count: get(row, "totalStrikeCount")?,
        first_strike_at: get(row, "firstStrikeAt")?,
        last_strike_at: get(row, "lastStrikeAt")?,
    })
}

pub(crate) fn build_query_events(
    f: &QueryEventsFilter,
) -> Result<Option<(String, SqlParams)>, ModError> {
    let mut p = SqlParams::default();
    let mut w: Vec<String> = Vec::new();

    if let Some(subject) = f.subject.as_deref().filter(|s| !s.is_empty()) {
        let parsed = rsky_moderation_core::AtUri::parse(subject).ok();
        let at = parsed.as_ref().map(|u| u.parts());
        let did = match at {
            Some((did, _, _)) => did,
            None if Did::parse(subject).is_ok() => subject,
            None => return Ok(None),
        };
        w.push(format!(r#""subjectDid" = {}"#, p.bind(did.to_owned())));
        if !f.include_all_user_records {
            match at {
                Some((_, collection, rkey)) if collection == CHAT_CONVO_COLLECTION => {
                    w.push(format!(r#""subjectConvoId" = {}"#, p.bind(rkey.to_owned())));
                }
                Some(_) => {
                    w.push(format!(r#""subjectUri" = {}"#, p.bind(subject.to_owned())));
                }
                None => {
                    w.push(r#""subjectUri" IS NULL AND "subjectConvoId" IS NULL"#.to_owned());
                }
            }
        }
    } else {
        match f.subject_type {
            Some(SubjectTypeFilter::Account) => {
                w.push(r#""subjectUri" IS NULL AND "subjectConvoId" IS NULL"#.to_owned())
            }
            Some(SubjectTypeFilter::Record) => w.push(r#""subjectUri" IS NOT NULL"#.to_owned()),
            Some(SubjectTypeFilter::Conversation) => {
                w.push(r#""subjectConvoId" IS NOT NULL"#.to_owned())
            }
            None => {}
        }
    }

    if !f.collections.is_empty() && f.subject_type != Some(SubjectTypeFilter::Account) {
        let ors: Vec<String> = f
            .collections
            .iter()
            .map(|c| format!(r#""subjectUri" LIKE {}"#, p.bind(format!("%/{c}/%"))))
            .collect();
        w.push(format!(
            r#""subjectUri" IS NOT NULL AND ({})"#,
            ors.join(" OR ")
        ));
    }
    if !f.types.is_empty() {
        w.push(format!("action = ANY({})", p.bind(f.types.to_vec())));
    }
    if let Some(v) = &f.created_by {
        w.push(format!(r#""createdBy" = {}"#, p.bind(v.clone())));
    }
    if let Some(v) = &f.created_after {
        w.push(format!(r#""createdAt" >= {}"#, p.bind(v.clone())));
    }
    if let Some(v) = &f.created_before {
        w.push(format!(r#""createdAt" <= {}"#, p.bind(v.clone())));
    }
    if !f.comment_keywords.is_empty() {
        let ors: Vec<String> = f
            .comment_keywords
            .iter()
            .map(|k| {
                let escaped = crate::store::space_pg::escape_like_literal(k);
                format!(
                    r#"comment ILIKE {} ESCAPE '\'"#,
                    p.bind(format!("%{escaped}%"))
                )
            })
            .collect();
        w.push(format!("({})", ors.join(" OR ")));
    }
    if f.has_comment {
        w.push("comment IS NOT NULL".to_owned());
    }
    for label in f.added_labels.iter() {
        w.push(format!(
            r#""createLabelVals" ILIKE {}"#,
            p.bind(format!("%{label}%"))
        ));
    }
    for label in f.removed_labels.iter() {
        w.push(format!(
            r#""negateLabelVals" ILIKE {}"#,
            p.bind(format!("%{label}%"))
        ));
    }
    if !f.added_tags.is_empty() {
        w.push(format!(
            r#""addedTags" @> {}"#,
            p.bind(Value::from(f.added_tags.to_vec()))
        ));
    }
    if !f.removed_tags.is_empty() {
        w.push(format!(
            r#""removedTags" @> {}"#,
            p.bind(Value::from(f.removed_tags.to_vec()))
        ));
    }
    if !f.report_types.is_empty() {
        w.push(format!(
            "meta->>'reportType' = ANY({})",
            p.bind(f.report_types.to_vec())
        ));
    }
    if !f.policies.is_empty() {
        let ors: Vec<String> = f
            .policies
            .iter()
            .map(|pol| format!("meta->>'policies' ILIKE {}", p.bind(format!("%{pol}%"))))
            .collect();
        w.push(format!("({})", ors.join(" OR ")));
    }
    if !f.mod_tool.is_empty() {
        w.push(format!(
            r#""modTool" IS NOT NULL AND ("modTool" ->> 'name') = ANY({})"#,
            p.bind(f.mod_tool.to_vec())
        ));
    }
    if let Some(batch_id) = &f.batch_id {
        w.push(format!(
            r#""modTool" IS NOT NULL AND ("modTool" -> 'meta' ->> 'batchId') = {}"#,
            p.bind(batch_id.clone())
        ));
    }
    if let Some(state) = &f.age_assurance_state {
        w.push(format!(
            "action IN ('tools.ozone.moderation.defs#ageAssuranceEvent', 'tools.ozone.moderation.defs#ageAssuranceOverrideEvent') AND meta->>'status' = {}",
            p.bind(state.clone())
        ));
    }
    if f.with_strike.is_some() {
        w.push(r#""strikeCount" IS NOT NULL"#.to_owned());
    }

    if let Some(cursor) = f.cursor.as_deref().filter(|c| !c.is_empty()) {
        let (primary, id) = split_cursor(cursor, true)?;
        let created_at = millis_to_iso(primary)?;
        w.push(format!(
            r#"("createdAt", id::bigint) {} ({}, {})"#,
            sort_dir_cmp(f.sort_direction),
            p.bind(created_at),
            p.bind(id)
        ));
    }

    let dir = sort_dir_sql(f.sort_direction);
    let where_sql = if w.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", w.join(" AND "))
    };
    let limit = p.bind(f.limit);
    Ok(Some((
        format!(
            r#"SELECT {EVENT_COLUMNS} FROM public.moderation_event {where_sql} ORDER BY "createdAt" {dir}, id {dir} LIMIT {limit}"#
        ),
        p,
    )))
}

pub fn validate_review_state(state: &str) -> Result<(), ModError> {
    match state {
        REVIEW_OPEN | REVIEW_ESCALATED | REVIEW_CLOSED | REVIEW_NONE => Ok(()),
        _ => Err(ModError::InvalidRequest("Invalid review state".to_owned())),
    }
}

pub(crate) fn build_query_statuses(
    f: &QueryStatusesFilter,
) -> Result<(String, SqlParams), ModError> {
    let mut p = SqlParams::default();
    let mut w: Vec<String> = Vec::new();

    if let Some(subject) = f.subject.as_deref().filter(|s| !s.is_empty()) {
        let id = status_identifier(subject, None)?;
        w.push(format!("mss.did = {}", p.bind(id.did)));
        if !f.include_all_user_records {
            if !id.convo_id.is_empty() {
                w.push(format!(r#"mss."convoId" = {}"#, p.bind(id.convo_id)));
            } else if !id.record_path.is_empty() {
                w.push(format!(r#"mss."recordPath" = {}"#, p.bind(id.record_path)));
            } else {
                w.push(r#"mss."recordPath" = '' AND mss."convoId" = ''"#.to_owned());
            }
        }
    } else {
        match f.subject_type {
            Some(SubjectTypeFilter::Account) => {
                w.push(r#"mss."recordPath" = '' AND mss."convoId" = ''"#.to_owned())
            }
            Some(SubjectTypeFilter::Record) => w.push(r#"mss."recordPath" != ''"#.to_owned()),
            Some(SubjectTypeFilter::Conversation) => w.push(r#"mss."convoId" != ''"#.to_owned()),
            None => {}
        }
        if let (Some(count), Some(index)) = (f.queue_count, f.queue_index) {
            if count > 0 && (0..count).contains(&index) {
                // Widened before ABS because ABS(int4 minimum) overflows.
                let hashed = match f.queue_seed.as_deref().filter(|s| !s.is_empty()) {
                    Some(seed) => format!(
                        "ABS(HASHTEXT({}::text || mss.did)::bigint)",
                        p.bind(seed.to_owned())
                    ),
                    None => "ABS(HASHTEXT(mss.did)::bigint)".to_owned(),
                };
                w.push(format!(
                    "{hashed} % {}::bigint = {}::bigint",
                    p.bind(count),
                    p.bind(index)
                ));
            }
        }
    }

    if f.subject_type != Some(SubjectTypeFilter::Account) && !f.collections.is_empty() {
        let ors: Vec<String> = f
            .collections
            .iter()
            .map(|c| format!(r#"mss."recordPath" LIKE {}"#, p.bind(format!("{c}/%"))))
            .collect();
        w.push(format!(
            r#"mss."recordPath" != '' AND ({})"#,
            ors.join(" OR ")
        ));
    }

    let (ignored_dids, ignored_paths): (Vec<String>, Vec<String>) = f
        .ignore_subjects
        .iter()
        .cloned()
        .partition(|s| Did::parse(s.as_str()).is_ok());
    if !ignored_dids.is_empty() {
        w.push(format!("mss.did != ALL({})", p.bind(ignored_dids)));
    }
    if !ignored_paths.is_empty() {
        w.push(format!(
            r#"mss."recordPath" != ALL({})"#,
            p.bind(ignored_paths)
        ));
    }

    if let Some(state) = f.review_state.as_deref().filter(|s| !s.is_empty()) {
        validate_review_state(state)?;
        w.push(format!(
            r#"mss."reviewState" = {}"#,
            p.bind(state.to_owned())
        ));
    }
    for (col, op, val) in [
        ("lastReviewedBy", "=", &f.last_reviewed_by),
        ("lastReviewedAt", ">", &f.reviewed_after),
        ("lastReviewedAt", "<", &f.reviewed_before),
        ("hostingUpdatedAt", ">", &f.hosting_updated_after),
        ("hostingUpdatedAt", "<", &f.hosting_updated_before),
        ("hostingDeletedAt", ">", &f.hosting_deleted_after),
        ("hostingDeletedAt", "<", &f.hosting_deleted_before),
        // Ozone 0.10.9 filters reportedAfter on lastReviewedAt; kept for wire parity.
        ("lastReviewedAt", ">", &f.reported_after),
        ("lastReportedAt", "<", &f.reported_before),
    ] {
        if let Some(v) = val {
            w.push(format!(r#"mss."{col}" {op} {}"#, p.bind(v.clone())));
        }
    }
    if !f.hosting_statuses.is_empty() {
        w.push(format!(
            r#"mss."hostingStatus" = ANY({})"#,
            p.bind(f.hosting_statuses.to_vec())
        ));
    }
    if f.takendown {
        w.push("mss.takendown = true".to_owned());
    }
    match f.appealed {
        Some(false) => w.push("mss.appealed IS NULL".to_owned()),
        Some(true) => w.push("mss.appealed = true".to_owned()),
        None => {}
    }
    if !f.include_muted {
        w.push(format!(
            r#"(mss."muteUntil" < {} OR mss."muteUntil" IS NULL)"#,
            p.bind(f.now_iso.clone())
        ));
    }
    if f.only_muted {
        let now = p.bind(f.now_iso.clone());
        w.push(format!(
            r#"(mss."muteUntil" > {now} OR mss."muteReportingUntil" > {now})"#
        ));
    }
    if !f.tag_groups.is_empty() {
        let ors: Vec<String> = f
            .tag_groups
            .iter()
            .map(|g| {
                let ands: Vec<String> = g
                    .iter()
                    .map(|t| format!("mss.tags ? {}", p.bind(t.clone())))
                    .collect();
                format!("({})", ands.join(" AND "))
            })
            .collect();
        w.push(format!("({})", ors.join(" OR ")));
    }
    if !f.exclude_tags.is_empty() {
        w.push(format!(
            "(NOT (mss.tags ?| {}::text[]) OR mss.tags IS NULL)",
            p.bind(f.exclude_tags.to_vec())
        ));
    }

    let mut join_aes = f.include_stats;
    let mut join_ares = f.include_stats || f.sort_field == StatusSortField::ReportedRecordsCount;
    let mut join_arss = f.include_stats || f.sort_field == StatusSortField::TakendownRecordsCount;
    let mut join_ast = f.include_stats;
    if let Some(n) = f.min_account_suspend_count.filter(|n| *n > 0) {
        join_aes = true;
        w.push(format!(r#"aes."suspendCount" >= {}::bigint"#, p.bind(n)));
    }
    if let Some(n) = f.min_takendown_records_count.filter(|n| *n > 0) {
        join_arss = true;
        w.push(format!(r#"arss."takendownCount" >= {}::bigint"#, p.bind(n)));
    }
    if let Some(n) = f.min_reported_records_count.filter(|n| *n > 0) {
        join_ares = true;
        w.push(format!(r#"ares."reportedCount" >= {}::bigint"#, p.bind(n)));
    }
    if let Some(n) = f.min_priority_score.filter(|n| *n >= 0) {
        w.push(format!(r#"mss."priorityScore" >= {}::bigint"#, p.bind(n)));
    }
    if let Some(n) = f.min_strike_count.filter(|n| *n >= 0) {
        join_ast = true;
        w.push(format!(
            r#"ast."activeStrikeCount" >= {}::bigint"#,
            p.bind(n)
        ));
    }
    if let Some(state) = &f.age_assurance_state {
        w.push(format!(
            r#"mss."ageAssuranceState" = {}"#,
            p.bind(state.clone())
        ));
    }

    let primary = status_sort_column(f.sort_field);
    let cmp = sort_dir_cmp(f.sort_direction);
    if let Some(cursor) = f.cursor.as_deref().filter(|c| !c.is_empty()) {
        let (raw_primary, id) = split_cursor(cursor, false)?;
        let id_p = p.bind(id);
        if raw_primary.is_empty() {
            w.push(format!(
                "({primary} IS NULL AND mss.id::bigint {cmp} {id_p})"
            ));
        } else {
            let primary_p = if status_sort_is_time(f.sort_field) {
                format!("{}::varchar", p.bind(millis_to_iso(raw_primary)?))
            } else {
                let n = raw_primary
                    .parse::<i64>()
                    .map_err(|_| ModError::InvalidRequest("Malformed cursor".to_owned()))?;
                format!("{}::bigint", p.bind(n))
            };
            w.push(format!(
                "(({primary}, mss.id::bigint) {cmp} ({primary_p}, {id_p}) OR {primary} IS NULL)"
            ));
        }
    }

    let mut from = String::from("public.moderation_subject_status mss");
    if join_aes {
        from.push_str(
            r#" LEFT JOIN public.account_events_stats aes ON mss.did = aes."subjectDid""#,
        );
    }
    if join_ares {
        from.push_str(
            r#" LEFT JOIN public.account_record_events_stats ares ON mss.did = ares."subjectDid""#,
        );
    }
    if join_arss {
        from.push_str(
            r#" LEFT JOIN public.account_record_status_stats arss ON mss.did = arss.did"#,
        );
    }
    if join_ast {
        from.push_str(r#" LEFT JOIN public.account_strike ast ON mss.did = ast.did"#);
    }

    let dir = sort_dir_sql(f.sort_direction);
    let where_sql = if w.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", w.join(" AND "))
    };
    let limit = p.bind(f.limit);
    Ok((
        format!(
            "SELECT {}{} FROM {from} {where_sql} ORDER BY {primary} {dir} NULLS LAST, mss.id {dir} NULLS LAST LIMIT {limit}",
            status_select(f.include_stats),
            if status_sort_is_time(f.sort_field) {
                String::new()
            } else {
                format!(r#", ({primary})::bigint AS "sortCount""#)
            }
        ),
        p,
    ))
}

fn status_cursor(row: &SubjectStatusWithStats, field: StatusSortField) -> Result<String, ModError> {
    let s = &row.status;
    let primary = match field {
        StatusSortField::LastReportedAt => s
            .last_reported_at
            .as_deref()
            .map(iso_to_millis)
            .transpose()?
            .map(|m| m.to_string()),
        StatusSortField::LastReviewedAt => s
            .last_reviewed_at
            .as_deref()
            .map(iso_to_millis)
            .transpose()?
            .map(|m| m.to_string()),
        StatusSortField::PriorityScore
        | StatusSortField::ReportedRecordsCount
        | StatusSortField::TakendownRecordsCount => row.sort_count.map(|n| n.to_string()),
    };
    Ok(format!("{}::{}", primary.unwrap_or_default(), s.id))
}

pub async fn insert_moderation_event_in_tx(
    tx: &Transaction<'_>,
    e: &NewModEvent,
) -> Result<ModEventRow, TxError> {
    let row = tx
        .query_one(
            SQL_INSERT_EVENT,
            &[
                &e.action,
                &e.subject_type,
                &e.subject_did,
                &e.subject_uri,
                &e.subject_cid,
                &e.subject_blob_cids,
                &e.subject_message_id,
                &e.subject_convo_id,
                &e.comment,
                &e.meta,
                &e.created_at,
                &e.created_by,
                &e.duration_in_hours,
                &e.expires_at,
                &e.create_label_vals,
                &e.negate_label_vals,
                &e.added_tags,
                &e.removed_tags,
                &e.legacy_ref_id,
                &e.mod_tool,
                &e.external_id,
                &e.severity_level,
                &e.strike_count,
                &e.strike_expires_at,
            ],
        )
        .await?;
    Ok(ModEventRow::from_row(&row)?)
}

pub async fn get_subject_status_for_update_in_tx(
    tx: &Transaction<'_>,
    did: &str,
    record_path: &str,
    convo_id: &str,
) -> Result<Option<SubjectStatusRow>, TxError> {
    let sql = format!(
        r#"SELECT {} FROM public.moderation_subject_status mss WHERE did = $1 AND "recordPath" = $2 AND "convoId" = $3 FOR UPDATE"#,
        status_select(false)
    );
    tx.query_opt(&sql, &[&did, &record_path, &convo_id])
        .await?
        .as_ref()
        .map(SubjectStatusRow::from_row)
        .transpose()
        .map_err(TxError::from)
}

pub async fn upsert_subject_status_in_tx(
    tx: &Transaction<'_>,
    upsert: SubjectStatusUpsert,
) -> Result<SubjectStatusRow, TxError> {
    let mut p = SqlParams::default();
    let mut cols: Vec<String> = vec![
        "did".to_owned(),
        r#""recordPath""#.to_owned(),
        r#""convoId""#.to_owned(),
    ];
    let mut vals: Vec<String> = vec![
        p.bind(upsert.did),
        p.bind(upsert.record_path),
        p.bind(upsert.convo_id),
    ];
    if let Some(id) = upsert.id {
        cols.push("id".to_owned());
        vals.push(p.bind(id));
    }
    let mut insert = dedupe_fields(upsert.insert);
    if !insert
        .iter()
        .any(|f| matches!(f, StatusField::ReviewState(_)))
    {
        insert.push(StatusField::ReviewState(REVIEW_NONE.to_owned()));
    }
    for field in insert {
        cols.push(format!(r#""{}""#, field.column()));
        vals.push(field.bind(&mut p));
    }
    let now = p.bind(upsert.now);
    cols.push(r#""createdAt""#.to_owned());
    vals.push(now.clone());
    cols.push(r#""updatedAt""#.to_owned());
    vals.push(now.clone());

    let mut sets: Vec<String> = dedupe_fields(upsert.update)
        .into_iter()
        .map(|field| {
            let col = field.column();
            format!(r#""{col}" = {}"#, field.bind(&mut p))
        })
        .collect();
    sets.push(format!(r#""updatedAt" = {now}"#));

    let returning = STATUS_COLUMN_NAMES
        .iter()
        .map(|c| format!(r#""{c}""#))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "INSERT INTO public.moderation_subject_status ({}) VALUES ({}) ON CONFLICT ON CONSTRAINT moderation_status_unique_idx DO UPDATE SET {} RETURNING {returning}",
        cols.join(", "),
        vals.join(", "),
        sets.join(", ")
    );
    let row = tx.query_one(&sql, &p.refs()).await?;
    Ok(SubjectStatusRow::from_row(&row)?)
}

pub async fn insert_repo_push_event_in_tx(
    tx: &Transaction<'_>,
    event_type: &str,
    subject_did: &str,
    takedown_ref: Option<&str>,
) -> Result<i32, TxError> {
    tx.query_one(
        SQL_UPSERT_REPO_PUSH_EVENT,
        &[&event_type, &subject_did, &takedown_ref],
    )
    .await?
    .try_get(0)
    .map_err(TxError::from)
}

pub async fn reset_repo_push_events_in_tx(
    tx: &Transaction<'_>,
    subject_did: &str,
    event_types: &[String],
) -> Result<Vec<i32>, TxError> {
    tx.query(SQL_RESET_REPO_PUSH_EVENTS, &[&subject_did, &event_types])
        .await?
        .iter()
        .map(|r| r.try_get(0).map_err(TxError::from))
        .collect()
}

pub async fn insert_blob_push_event_in_tx(
    tx: &Transaction<'_>,
    push: &BlobPushWrite,
) -> Result<i32, TxError> {
    tx.query_one(
        SQL_UPSERT_BLOB_PUSH_EVENT,
        &[
            &push.event_type,
            &push.subject_did,
            &push.subject_blob_cid,
            &push.subject_uri,
            &push.takedown_ref,
        ],
    )
    .await?
    .try_get(0)
    .map_err(TxError::from)
}

pub async fn reset_blob_push_events_in_tx(
    tx: &Transaction<'_>,
    subject_did: &str,
    event_types: &[String],
    blob_cids: &[String],
) -> Result<Vec<i32>, TxError> {
    tx.query(
        SQL_RESET_BLOB_PUSH_EVENTS,
        &[&subject_did, &event_types, &blob_cids],
    )
    .await?
    .iter()
    .map(|r| r.try_get(0).map_err(TxError::from))
    .collect()
}

async fn external_id_exists_in_tx(
    tx: &Transaction<'_>,
    event: &NewModEvent,
) -> Result<bool, TxError> {
    let Some(external_id) = event.external_id.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    Ok(tx
        .query_opt(
            SQL_EXTERNAL_ID_EXISTS,
            &[&event.action, &external_id, &event.subject_did],
        )
        .await?
        .is_some())
}

async fn query_typed<C: GenericClient, T>(
    client: &C,
    sql: &str,
    params: &[&(dyn ToSql + Sync)],
    map: impl Fn(&Row) -> Result<T, ModError>,
) -> Result<Vec<T>, ModError> {
    client
        .query(sql, params)
        .await
        .map_err(pg_err)?
        .iter()
        .map(map)
        .collect()
}

impl OzonePgStore {
    pub async fn insert_event_and_update_status_tx<F>(
        &self,
        event: &NewModEvent,
        compute: F,
    ) -> Result<EventCommit, ModError>
    where
        F: FnMut(&ModEventRow, Option<&SubjectStatusRow>) -> Result<EventSideEffects, ModError>,
    {
        self.insert_event_and_update_status_tx_if(event, |_| true, compute)
            .await?
            .ok_or_else(|| ModError::Internal("unconditional event tx returned None".to_owned()))
    }

    pub async fn insert_event_and_update_status_tx_if<P, F>(
        &self,
        event: &NewModEvent,
        mut precondition: P,
        mut compute: F,
    ) -> Result<Option<EventCommit>, ModError>
    where
        P: FnMut(Option<&SubjectStatusRow>) -> bool,
        F: FnMut(&ModEventRow, Option<&SubjectStatusRow>) -> Result<EventSideEffects, ModError>,
    {
        let mut attempt = 0;
        loop {
            let err = match self
                .try_event_tx(event, &mut precondition, &mut compute)
                .await
            {
                Ok(commit) => return Ok(commit),
                Err(err) => err,
            };
            let Some(backoff) = deadlock_backoff(&err, attempt) else {
                return Err(err.into());
            };
            attempt += 1;
            tracing::warn!(
                attempt,
                max_retries = DEADLOCK_RETRY_BACKOFF_MS.len(),
                "deadlock detected in moderation event transaction; retrying"
            );
            tokio::time::sleep(backoff).await;
        }
    }

    async fn try_event_tx<P, F>(
        &self,
        event: &NewModEvent,
        precondition: &mut P,
        compute: &mut F,
    ) -> Result<Option<EventCommit>, TxError>
    where
        P: FnMut(Option<&SubjectStatusRow>) -> bool,
        F: FnMut(&ModEventRow, Option<&SubjectStatusRow>) -> Result<EventSideEffects, ModError>,
    {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;

        let subject = event
            .subject_uri
            .clone()
            .unwrap_or_else(|| event.subject_did.clone());
        let id = status_identifier(&subject, event.subject_convo_id.as_deref())?;
        // External IDs are unique per account, across records. This lock must always be taken
        // before the status lock so that writers cannot deadlock on the pair.
        if let Some(ext) = event.external_id.as_deref().filter(|s| !s.is_empty()) {
            let external_key = format!("{}:{ext}:{}", event.action, event.subject_did);
            tx.execute(
                "SELECT pg_advisory_xact_lock(hashtext('ozone_external_id'), hashtext($1))",
                &[&external_key],
            )
            .await?;
        }
        // Serialize concurrent first-inserts for the same subject where SELECT ... FOR UPDATE
        // would otherwise lock 0 rows and permit double-takedown / lost-update races.
        let lock_key = format!("{}:{}:{}", id.did, id.record_path, id.convo_id);
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext('ozone_status'), hashtext($1))",
            &[&lock_key],
        )
        .await?;

        let is_duplicate = external_id_exists_in_tx(&tx, event).await?;
        let current =
            get_subject_status_for_update_in_tx(&tx, &id.did, &id.record_path, &id.convo_id)
                .await?;
        if !precondition(current.as_ref()) {
            tx.commit().await?;
            return Ok(None);
        }
        let effective_event = if let Ok(kind) =
            rsky_moderation_core::ozone_sm::OzoneEventType::parse(&event.action)
        {
            if kind == rsky_moderation_core::ozone_sm::OzoneEventType::ReverseTakedown
                && event.subject_uri.is_some()
                && current.as_ref().is_some_and(|c| c.takendown)
            {
                let stored_blobs: Option<Vec<String>> = current
                    .as_ref()
                    .and_then(|c| c.blob_cids.as_ref())
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    });
                let requested_blobs: Vec<String> = event
                    .subject_blob_cids
                    .as_ref()
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let resolved = rsky_moderation_core::ozone_sm::resolve_event_blob_cids_from_parts(
                    kind,
                    true,
                    true,
                    stored_blobs.as_deref(),
                    &requested_blobs,
                );
                let mut cloned = event.clone();
                cloned.subject_blob_cids = if resolved.is_empty() {
                    None
                } else {
                    Some(Value::Array(
                        resolved.into_iter().map(Value::String).collect(),
                    ))
                };
                std::borrow::Cow::Owned(cloned)
            } else {
                std::borrow::Cow::Borrowed(event)
            }
        } else {
            std::borrow::Cow::Borrowed(event)
        };
        let event_row = insert_moderation_event_in_tx(&tx, &effective_event).await?;

        let effects = compute(&event_row, current.as_ref())?;
        // Upstream reports subject-state conflicts ahead of a duplicate external ID.
        if is_duplicate {
            return Err(TxError::Mod(ModError::Conflict {
                code: "DuplicateExternalId",
                msg: "An event with the same external ID already exists for the subject."
                    .to_owned(),
            }));
        }

        let status = match effects.status {
            Some(upsert) => Some(upsert_subject_status_in_tx(&tx, upsert).await?),
            None => current,
        };
        let mut label_ops = effects.labels;
        if let Some((uri, cid, cts)) = effects.negate_active_takedown_labels {
            if let Some(signer) = self.label_signer.as_ref() {
                let target_vals = vec![
                    rsky_moderation_core::ozone_sm::TAKEDOWN_LABEL.to_owned(),
                    rsky_moderation_core::ozone_sm::SUSPEND_LABEL.to_owned(),
                ];
                let active = labels::active_label_vals_for_uri(
                    &*tx,
                    &signer.src,
                    &uri,
                    &cid,
                    &target_vals,
                    &cts,
                )
                .await?;
                for val in active {
                    label_ops.push(PublicLabelOp {
                        uri: uri.clone(),
                        cid: cid.clone(),
                        val,
                        neg: true,
                        cts: cts.clone(),
                        exp: None,
                    });
                }
            }
        }
        let labels = if label_ops.is_empty() {
            Vec::new()
        } else {
            let signer = self.label_signer.as_ref().ok_or_else(|| {
                ModError::Internal("label signing key is not configured".to_owned())
            })?;
            labels::upsert_labels_in_tx(
                &tx,
                &signer.src,
                &signer.signing_key_hex,
                signer.signing_key_id,
                &label_ops,
            )
            .await?
        };
        let mut repo_push_event_ids = Vec::with_capacity(effects.repo_push.len());
        for push in &effects.repo_push {
            repo_push_event_ids.push(
                insert_repo_push_event_in_tx(
                    &tx,
                    &push.event_type,
                    &push.subject_did,
                    push.takedown_ref.as_deref(),
                )
                .await?,
            );
        }
        if let Some(did) = effects.reset_repo_push_did.as_deref() {
            let push_types = vec!["pds_takedown".to_owned(), "appview_takedown".to_owned()];
            let _ = reset_repo_push_events_in_tx(&tx, did, &push_types).await?;
        }
        let mut blob_push_event_ids = Vec::with_capacity(effects.blob_push.len());
        for push in &effects.blob_push {
            blob_push_event_ids.push(insert_blob_push_event_in_tx(&tx, push).await?);
        }
        if let Some(reset) = effects.reset_blob_push.as_ref() {
            if !reset.blob_cids.is_empty() {
                let push_types = vec!["pds_takedown".to_owned(), "appview_takedown".to_owned()];
                let _ = reset_blob_push_events_in_tx(
                    &tx,
                    &reset.subject_did,
                    &push_types,
                    &reset.blob_cids,
                )
                .await?;
            }
        }
        if event.strike_count.is_some() {
            update_subject_strike_count_in_tx(&tx, &event_row.subject_did, &event_row.created_at)
                .await?;
        }
        if let Some(ref et) = effects.expiring_tags {
            if !et.remove_tags.is_empty() {
                tx.execute(
                    r#"DELETE FROM public.expiring_tag
WHERE did = $1 AND "recordPath" = $2 AND "convoId" = $3 AND tag = ANY($4)"#,
                    &[&et.did, &et.record_path, &et.convo_id, &et.remove_tags],
                )
                .await?;
            }
            if let Some(ref expires_at) = et.expires_at {
                for tag in &et.add_tags {
                    tx.execute(
                        r#"INSERT INTO public.expiring_tag
    ("eventId", did, "recordPath", "convoId", tag, "expiresAt", "createdBy")
VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
                        &[
                            &event_row.id,
                            &et.did,
                            &et.record_path,
                            &et.convo_id,
                            tag,
                            expires_at,
                            &et.created_by,
                        ],
                    )
                    .await?;
                }
            }
        }
        if effects.purge_age_assurance_events {
            tx.execute(
                r#"DELETE FROM public.moderation_event
WHERE "subjectDid" = $1 AND action = 'tools.ozone.moderation.defs#ageAssuranceEvent'"#,
                &[&event_row.subject_did],
            )
            .await?;
        }
        if effects.acknowledge_account_subjects {
            resolve_subjects_for_account_in_tx(&tx, &event_row).await?;
        }

        tx.commit().await?;
        Ok(Some(EventCommit {
            event: event_row,
            status,
            labels,
            repo_push_event_ids,
            blob_push_event_ids,
        }))
    }
}

async fn update_subject_strike_count_in_tx(
    tx: &Transaction<'_>,
    subject_did: &str,
    now_iso: &str,
) -> Result<(), TxError> {
    tx.execute(
        r#"INSERT INTO public.account_strike (did, "activeStrikeCount", "totalStrikeCount", "firstStrikeAt", "lastStrikeAt")
SELECT e."subjectDid",
       COALESCE(sum(e."strikeCount") FILTER (WHERE e."strikeExpiresAt" IS NULL OR e."strikeExpiresAt" > $2), 0)::int,
       COALESCE(sum(e."strikeCount"), 0)::int,
       min(e."createdAt"),
       max(e."createdAt")
FROM public.moderation_event e
WHERE e."subjectDid" = $1 AND e."strikeCount" IS NOT NULL
GROUP BY e."subjectDid"
ON CONFLICT (did) DO UPDATE SET
    "activeStrikeCount" = EXCLUDED."activeStrikeCount",
    "totalStrikeCount" = EXCLUDED."totalStrikeCount",
    "firstStrikeAt" = EXCLUDED."firstStrikeAt",
    "lastStrikeAt" = EXCLUDED."lastStrikeAt""#,
        &[&subject_did, &now_iso],
    )
    .await
    ?;
    Ok(())
}

#[derive(Debug, PartialEq)]
struct AutoResolveSubject {
    subject_type: String,
    subject_uri: Option<String>,
    subject_cid: Option<String>,
    subject_convo_id: Option<String>,
    subject_blob_cids: Option<Value>,
    meta: Option<Value>,
}

fn build_auto_resolve_subject(child: &SubjectStatusRow) -> AutoResolveSubject {
    if !child.record_path.is_empty() {
        AutoResolveSubject {
            subject_type: "com.atproto.repo.strongRef".to_owned(),
            subject_uri: Some(format!("at://{}/{}", child.did, child.record_path)),
            subject_cid: child.record_cid.clone(),
            subject_convo_id: None,
            subject_blob_cids: child.blob_cids.clone(),
            meta: None,
        }
    } else {
        let meta =
            (!child.convo_id.is_empty()).then(|| serde_json::json!({ "convoId": child.convo_id }));
        AutoResolveSubject {
            subject_type: "chat.bsky.convo.defs#convoRef".to_owned(),
            subject_uri: None,
            subject_cid: None,
            subject_convo_id: Some(child.convo_id.clone()),
            subject_blob_cids: None,
            meta,
        }
    }
}

async fn resolve_subjects_for_account_in_tx(
    tx: &Transaction<'_>,
    account_event: &ModEventRow,
) -> Result<(), TxError> {
    let sql = format!(
        r#"SELECT {}
FROM public.moderation_subject_status mss
WHERE did = $1
  AND ("recordPath" != '' OR "convoId" != '')
  AND "reviewState" IN (
    'tools.ozone.moderation.defs#reviewEscalated',
    'tools.ozone.moderation.defs#reviewOpen'
  )
ORDER BY id ASC
FOR UPDATE"#,
        status_select(false)
    );
    let children = tx
        .query(&sql, &[&account_event.subject_did])
        .await?
        .iter()
        .map(SubjectStatusRow::from_row)
        .collect::<Result<Vec<_>, _>>()?;
    if children.is_empty() {
        return Ok(());
    }

    let mut account_event_info = format!("Account Event ID: {}", account_event.id);
    if let Some(c) = account_event.comment.as_deref().filter(|s| !s.is_empty()) {
        account_event_info.push_str(" | Account Event Comment: ");
        account_event_info.push_str(c);
    }

    for child in children {
        let subj = build_auto_resolve_subject(&child);

        if child.appealed == Some(true) {
            let appeal_ev = NewModEvent {
                action: "tools.ozone.moderation.defs#modEventResolveAppeal".to_owned(),
                subject_type: subj.subject_type.clone(),
                subject_did: child.did.clone(),
                subject_uri: subj.subject_uri.clone(),
                subject_cid: subj.subject_cid.clone(),
                subject_blob_cids: subj.subject_blob_cids.clone(),
                subject_message_id: None,
                subject_convo_id: subj.subject_convo_id.clone(),
                comment: Some(format!(
                    "[AUTO_RESOLVE_ON_ACCOUNT_ACTION]: Automatically resolving all appealed content due to account level action | {account_event_info}"
                )),
                meta: subj.meta.clone(),
                created_at: account_event.created_at.clone(),
                created_by: account_event.created_by.clone(),
                duration_in_hours: None,
                expires_at: None,
                create_label_vals: None,
                negate_label_vals: None,
                added_tags: None,
                removed_tags: None,
                legacy_ref_id: None,
                mod_tool: None,
                external_id: None,
                severity_level: None,
                strike_count: None,
                strike_expires_at: None,
            };
            insert_moderation_event_in_tx(tx, &appeal_ev).await?;
        }

        let ack_ev = NewModEvent {
            action: "tools.ozone.moderation.defs#modEventAcknowledge".to_owned(),
            subject_type: subj.subject_type,
            subject_did: child.did.clone(),
            subject_uri: subj.subject_uri,
            subject_cid: subj.subject_cid,
            subject_blob_cids: subj.subject_blob_cids,
            subject_message_id: None,
            subject_convo_id: subj.subject_convo_id,
            comment: Some(format!(
                "[AUTO_RESOLVE_ON_ACCOUNT_ACTION]: Automatically resolving all reported content due to account level action | {account_event_info}"
            )),
            meta: subj.meta,
            created_at: account_event.created_at.clone(),
            created_by: account_event.created_by.clone(),
            duration_in_hours: None,
            expires_at: None,
            create_label_vals: None,
            negate_label_vals: None,
            added_tags: None,
            removed_tags: None,
            legacy_ref_id: None,
            mod_tool: None,
            external_id: None,
            severity_level: None,
            strike_count: None,
            strike_expires_at: None,
        };
        insert_moderation_event_in_tx(tx, &ack_ev).await?;

        let mut fields = vec![
            StatusField::ReviewState("tools.ozone.moderation.defs#reviewClosed".to_owned()),
            StatusField::LastReviewedAt(Some(account_event.created_at.clone())),
            StatusField::LastReviewedBy(Some(account_event.created_by.clone())),
        ];
        if child.appealed == Some(true) {
            fields.push(StatusField::Appealed(Some(false)));
        }
        upsert_subject_status_in_tx(
            tx,
            SubjectStatusUpsert {
                did: child.did,
                record_path: child.record_path,
                convo_id: child.convo_id,
                id: Some(child.id),
                now: account_event.created_at.clone(),
                insert: fields.clone(),
                update: fields,
            },
        )
        .await?;
    }
    Ok(())
}

impl OzonePgStore {
    pub async fn get_event(&self, id: i32) -> Result<Option<ModEventRow>, ModError> {
        self.get_event_by_id(id).await
    }

    pub async fn get_event_by_id(&self, id: i32) -> Result<Option<ModEventRow>, ModError> {
        let client = self.client().await?;
        let sql = format!("SELECT {EVENT_COLUMNS} FROM public.moderation_event WHERE id = $1");
        client
            .query_opt(&sql, &[&id])
            .await
            .map_err(pg_err)?
            .as_ref()
            .map(ModEventRow::from_row)
            .transpose()
    }

    pub async fn get_subject_status(
        &self,
        did: &str,
        record_path: &str,
        convo_id: &str,
    ) -> Result<Option<SubjectStatusRow>, ModError> {
        let client = self.client().await?;
        let sql = format!(
            r#"SELECT {} FROM public.moderation_subject_status mss WHERE did = $1 AND "recordPath" = $2 AND "convoId" = $3"#,
            status_select(false)
        );
        client
            .query_opt(&sql, &[&did, &record_path, &convo_id])
            .await
            .map_err(pg_err)?
            .as_ref()
            .map(SubjectStatusRow::from_row)
            .transpose()
    }

    pub async fn get_repo_status(&self, did: &str) -> Result<Option<SubjectStatusRow>, ModError> {
        self.get_subject_status(did, "", "").await
    }

    pub async fn search_repos(&self, dids: &[String]) -> Result<Vec<SubjectStatusRow>, ModError> {
        if dids.is_empty() {
            return Ok(Vec::new());
        }
        let client = self.client().await?;
        let sql = format!(
            r#"SELECT {} FROM public.moderation_subject_status mss WHERE did = ANY($1) AND "recordPath" = '' AND "convoId" = ''"#,
            status_select(false)
        );
        query_typed(&**client, &sql, &[&dids], SubjectStatusRow::from_row).await
    }

    pub async fn query_events(
        &self,
        filter: &QueryEventsFilter,
    ) -> Result<(Vec<ModEventRow>, Option<String>), ModError> {
        let Some((sql, params)) = build_query_events(filter)? else {
            return Ok((Vec::new(), None));
        };
        let client = self.client().await?;
        let events = query_typed(&**client, &sql, &params.refs(), ModEventRow::from_row).await?;
        let cursor = events
            .last()
            .map(|e| iso_to_millis(&e.created_at).map(|m| format!("{m}::{}", e.id)))
            .transpose()?;
        Ok((events, cursor))
    }

    pub async fn query_statuses(
        &self,
        filter: &QueryStatusesFilter,
    ) -> Result<(Vec<SubjectStatusWithStats>, Option<String>), ModError> {
        let (sql, params) = build_query_statuses(filter)?;
        let client = self.client().await?;
        let include_stats = filter.include_stats;
        let sort_field = filter.sort_field;
        let rows = query_typed(&**client, &sql, &params.refs(), |row| {
            let status = SubjectStatusRow::from_row(row)?;
            let stats = include_stats.then(|| stats_from_row(row)).transpose()?;
            let sort_count = if status_sort_is_time(sort_field) {
                None
            } else {
                get(row, "sortCount")?
            };
            Ok(SubjectStatusWithStats {
                status,
                stats,
                sort_count,
            })
        })
        .await?;
        let cursor = rows
            .last()
            .map(|r| status_cursor(r, sort_field))
            .transpose()?;
        Ok((rows, cursor))
    }

    pub async fn list_members(
        &self,
        filter: &ListMembersFilter,
    ) -> Result<(Vec<MemberRow>, Option<String>), ModError> {
        let mut p = SqlParams::default();
        let mut w: Vec<String> = Vec::new();
        if let Some(cursor) = filter.cursor {
            w.push(format!(r#""createdAt" > {}"#, p.bind(cursor)));
        }
        if let Some(roles) = &filter.roles {
            let known: Vec<String> = roles
                .iter()
                .filter(|r| MemberRole::parse(r).is_some())
                .cloned()
                .collect();
            if known.is_empty() {
                return Ok((Vec::new(), None));
            }
            w.push(format!("role = ANY({})", p.bind(known)));
        }
        match filter.disabled {
            Some(true) => w.push("disabled IS TRUE".to_owned()),
            Some(false) => w.push("disabled IS NOT TRUE".to_owned()),
            None => {}
        }
        if let Some(q) = filter.q.as_deref().filter(|q| !q.is_empty()) {
            let pat = p.bind(format!("%{q}%"));
            w.push(format!(
                r#"(handle ILIKE {pat} OR "displayName" ILIKE {pat})"#
            ));
        }
        let where_sql = if w.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", w.join(" AND "))
        };
        let limit = p.bind(filter.limit);
        let sql = format!(
            r#"SELECT {MEMBER_COLUMNS} FROM public.member {where_sql} ORDER BY "createdAt" ASC, handle ASC LIMIT {limit}"#
        );
        let client = self.client().await?;
        let members = query_typed(&**client, &sql, &p.refs(), MemberRow::from_row).await?;
        let cursor = members
            .last()
            .map(|m| m.created_at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string());
        Ok((members, cursor))
    }

    pub async fn get_member(&self, did: &str) -> Result<Option<MemberRow>, ModError> {
        let client = self.client().await?;
        let sql = format!("SELECT {MEMBER_COLUMNS} FROM public.member WHERE did = $1");
        client
            .query_opt(&sql, &[&did])
            .await
            .map_err(pg_err)?
            .as_ref()
            .map(MemberRow::from_row)
            .transpose()
    }

    pub async fn add_member(
        &self,
        did: &str,
        role: MemberRole,
        last_updated_by: &str,
        now: DateTime<Utc>,
    ) -> Result<MemberRow, ModError> {
        let client = self.client().await?;
        let sql = format!(
            r#"INSERT INTO public.member (did, role, disabled, "createdAt", "updatedAt", "lastUpdatedBy")
VALUES ($1, $2, false, $3, $3, $4)
ON CONFLICT (did) DO NOTHING
RETURNING {MEMBER_COLUMNS}"#
        );
        match client
            .query_opt(&sql, &[&did, &role.as_str(), &now, &last_updated_by])
            .await
            .map_err(pg_err)?
        {
            Some(row) => MemberRow::from_row(&row),
            None => Err(ModError::Conflict {
                code: "MemberAlreadyExists",
                msg: format!("member already exists: {did}"),
            }),
        }
    }

    pub async fn update_member(
        &self,
        did: &str,
        update: &MemberUpdate,
    ) -> Result<MemberRow, ModError> {
        let client = self.client().await?;
        let sql = format!(
            r#"UPDATE public.member
SET role = COALESCE($2, role),
    disabled = COALESCE($3, disabled),
    "lastUpdatedBy" = $4,
    "updatedAt" = $5
WHERE did = $1
RETURNING {MEMBER_COLUMNS}"#
        );
        let role = update.role.map(MemberRole::as_str);
        match client
            .query_opt(
                &sql,
                &[
                    &did,
                    &role,
                    &update.disabled,
                    &update.last_updated_by,
                    &update.updated_at,
                ],
            )
            .await
            .map_err(pg_err)?
        {
            Some(row) => MemberRow::from_row(&row),
            None => Err(member_not_found()),
        }
    }

    pub async fn delete_member(&self, did: &str) -> Result<(), ModError> {
        let client = self.client().await?;
        let n = client
            .execute("DELETE FROM public.member WHERE did = $1", &[&did])
            .await
            .map_err(pg_err)?;
        if n == 0 {
            return Err(member_not_found());
        }
        Ok(())
    }
}

fn member_not_found() -> ModError {
    ModError::Conflict {
        code: "MemberNotFound",
        msg: "member not found".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_moderation_core::filters::{parse_comment_keywords, parse_tag_groups, FilterList};
    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn auto_resolve_subject_sets_convo_meta_only_for_convo_children() {
        let base = |record_path: &str, convo_id: &str| SubjectStatusRow {
            id: 1,
            did: "did:plc:abc".to_owned(),
            record_path: record_path.to_owned(),
            blob_cids: None,
            record_cid: Some("bafyreicid".to_owned()),
            review_state: "tools.ozone.moderation.defs#reviewOpen".to_owned(),
            comment: None,
            mute_until: None,
            last_reviewed_at: None,
            last_reviewed_by: None,
            last_reported_at: None,
            last_appealed_at: None,
            takendown: false,
            suspend_until: None,
            appealed: Some(true),
            created_at: "2026-12-18T12:00:00.000Z".to_owned(),
            updated_at: "2026-12-18T12:00:00.000Z".to_owned(),
            tags: None,
            mute_reporting_until: None,
            hosting_status: "unknown".to_owned(),
            hosting_deleted_at: None,
            hosting_updated_at: None,
            hosting_created_at: None,
            hosting_deactivated_at: None,
            hosting_reactivated_at: None,
            priority_score: 0,
            age_assurance_state: "unknown".to_owned(),
            age_assurance_updated_by: None,
            convo_id: convo_id.to_owned(),
        };

        let rec = build_auto_resolve_subject(&base("app.bsky.feed.post/3k", ""));
        assert_eq!(rec.subject_type, "com.atproto.repo.strongRef");
        assert_eq!(
            rec.subject_uri.as_deref(),
            Some("at://did:plc:abc/app.bsky.feed.post/3k")
        );
        assert_eq!(rec.subject_convo_id, None);
        assert_eq!(rec.meta, None);

        let convo = build_auto_resolve_subject(&base("", "convo-123"));
        assert_eq!(convo.subject_type, "chat.bsky.convo.defs#convoRef");
        assert_eq!(convo.subject_uri, None);
        assert_eq!(convo.subject_convo_id.as_deref(), Some("convo-123"));
        assert_eq!(
            convo.meta,
            Some(serde_json::json!({ "convoId": "convo-123" }))
        );

        let empty_convo = build_auto_resolve_subject(&base("", ""));
        assert_eq!(empty_convo.meta, None);
    }

    #[test]
    fn status_identifier_matches_ozone() -> TestResult {
        assert_eq!(
            status_identifier("did:plc:abc", None)?,
            StatusIdentifier {
                did: "did:plc:abc".into(),
                record_path: "".into(),
                convo_id: "".into()
            }
        );
        assert_eq!(
            status_identifier("at://did:plc:abc/app.bsky.feed.post/3k", None)?.record_path,
            "app.bsky.feed.post/3k"
        );
        assert_eq!(
            status_identifier("at://did:plc:abc/chat.bsky.convo/c1", None)?.convo_id,
            "c1"
        );
        assert!(status_identifier("nope", None).is_err());
        Ok(())
    }

    #[test]
    fn cursor_round_trip_and_malformed() -> TestResult {
        let ms = iso_to_millis("2026-12-18T05:17:20.905Z")?;
        assert_eq!(millis_to_iso(&ms.to_string())?, "2026-12-18T05:17:20.905Z");
        assert!(split_cursor("a::b::c", true).is_err());
        assert!(split_cursor("::5", true).is_err());
        assert_eq!(split_cursor("::5", false)?, ("", 5));
        assert!(millis_to_iso("abc").is_err());
        Ok(())
    }

    fn list(items: &[&str]) -> Result<FilterList, ModError> {
        FilterList::try_from_vec(items.iter().map(|i| (*i).to_owned()).collect())
    }

    #[test]
    fn queue_shard_hash_is_widened_before_abs() -> TestResult {
        for queue_seed in [None, Some("seed".to_owned())] {
            let (sql, _) = build_query_statuses(&QueryStatusesFilter {
                queue_count: Some(2),
                queue_index: Some(1),
                queue_seed,
                limit: 1,
                ..Default::default()
            })?;
            assert!(sql.contains("mss.did)::bigint) % "), "{sql}");
        }
        Ok(())
    }

    #[test]
    fn query_events_sql_is_parameterized() -> TestResult {
        let f = QueryEventsFilter {
            subject: Some("at://did:plc:abc/app.bsky.feed.post/3k".into()),
            types: list(&["tools.ozone.moderation.defs#modEventTakedown"])?,
            comment_keywords: parse_comment_keywords("spam||' OR 1=1 --||")?,
            added_tags: list(&["t1"])?,
            cursor: Some("1734499040905::12".into()),
            limit: 50,
            ..Default::default()
        };
        let (sql, params) = build_query_events(&f)?.ok_or("no sql")?;
        assert!(!sql.contains("OR 1=1"));
        assert!(sql.contains(r#""subjectUri" = $2"#));
        assert!(sql.contains(r#"("createdAt", id::bigint) < ("#));
        assert!(sql.contains(r#"ORDER BY "createdAt" DESC, id DESC"#));
        assert_eq!(params.refs().len(), 9);

        let bad = QueryEventsFilter {
            subject: Some("garbage".into()),
            limit: 1,
            ..Default::default()
        };
        assert!(build_query_events(&bad)?.is_none());
        Ok(())
    }

    #[test]
    fn query_statuses_joins_only_when_needed() -> TestResult {
        let base = QueryStatusesFilter {
            now_iso: "2026-12-18T00:00:00.000Z".into(),
            limit: 10,
            ..Default::default()
        };
        let (sql, _) = build_query_statuses(&base)?;
        assert!(!sql.contains("LEFT JOIN"));
        assert!(sql.contains(r#"ORDER BY mss."lastReportedAt" DESC NULLS LAST"#));

        let sorted = QueryStatusesFilter {
            sort_field: StatusSortField::ReportedRecordsCount,
            cursor: Some("3::17".into()),
            tag_groups: parse_tag_groups(vec!["a && b".into(), "c".into()])?,
            ..base.clone()
        };
        let (sql, _) = build_query_statuses(&sorted)?;
        assert!(sql.contains("account_record_events_stats"));
        assert!(!sql.contains("account_events_stats aes"));
        assert!(sql.contains("::bigint"));
        assert!(sql.contains("(mss.tags ? $"));

        let bad_state = QueryStatusesFilter {
            review_state: Some("x".into()),
            ..base
        };
        assert!(matches!(
            build_query_statuses(&bad_state),
            Err(ModError::InvalidRequest(_))
        ));
        Ok(())
    }

    #[test]
    fn deadlock_retry_is_bounded_and_ignores_other_errors() -> TestResult {
        let deadlock = TxError::Deadlock(ModError::Internal("x".to_owned()));
        let delays: Vec<u128> = (0..)
            .map_while(|n| deadlock_backoff(&deadlock, n))
            .map(|d| d.as_millis())
            .collect();
        assert_eq!(delays, vec![10, 25, 50]);
        for err in [
            ModError::Conflict {
                code: "DuplicateExternalId",
                msg: "deadlock detected".to_owned(),
            },
            ModError::Internal("deadlock detected".to_owned()),
            ModError::Unavailable("pool".to_owned()),
        ] {
            assert_eq!(deadlock_backoff(&TxError::from(err), 0), None);
        }
        Ok(())
    }

    #[test]
    fn dedupe_keeps_last() -> TestResult {
        let out = dedupe_fields(vec![
            StatusField::Takendown(true),
            StatusField::Comment(None),
            StatusField::Takendown(false),
        ]);
        assert_eq!(
            out,
            vec![StatusField::Takendown(false), StatusField::Comment(None)]
        );
        Ok(())
    }

    #[test]
    fn member_roles_parse() -> TestResult {
        for r in [
            MemberRole::Admin,
            MemberRole::Moderator,
            MemberRole::Triage,
            MemberRole::Verifier,
        ] {
            assert_eq!(MemberRole::parse(r.as_str()), Some(r));
        }
        assert_eq!(MemberRole::parse("roleAdmin"), None);
        Ok(())
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use rsky_moderation_core::filters::{parse_tag_groups, FilterList};
    type TestResult = Result<(), Box<dyn std::error::Error>>;
    use crate::store::ozone_pg::LabelSigner;
    use deadpool_postgres::{Config, Runtime};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio_postgres::NoTls;

    const SK: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn uniq(prefix: &str) -> String {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        format!("did:plc:{prefix}{n:0>4}{}", std::process::id())
    }

    async fn store() -> Result<OzonePgStore, Box<dyn std::error::Error>> {
        store_with_options(None).await
    }

    async fn store_with_options(
        options: Option<&str>,
    ) -> Result<OzonePgStore, Box<dyn std::error::Error>> {
        let mut cfg = Config::new();
        cfg.options = options.map(ToOwned::to_owned);
        cfg.url = Some(crate::config::test_database_url()?);
        let pool = cfg.create_pool(Some(Runtime::Tokio1), NoTls)?;
        let s = OzonePgStore::new(pool);
        let id = s.ensure_signing_key("did:key:test-signer").await?;
        assert_eq!(s.ensure_signing_key("did:key:test-signer").await?, id);
        Ok(s.with_label_signer(LabelSigner {
            src: "did:plc:labeler".to_owned(),
            signing_key_hex: SK.to_owned(),
            signing_key_id: id,
        }))
    }

    fn op(uri: &str, val: &str, neg: bool) -> PublicLabelOp {
        PublicLabelOp {
            uri: uri.to_owned(),
            cid: String::new(),
            val: val.to_owned(),
            neg,
            cts: "2026-12-18T00:00:00.000Z".to_owned(),
            exp: None,
        }
    }

    fn event(did: &str, action: &str, created_at: &str) -> NewModEvent {
        NewModEvent {
            action: action.to_owned(),
            subject_type: "com.atproto.admin.defs#repoRef".to_owned(),
            subject_did: did.to_owned(),
            created_at: created_at.to_owned(),
            created_by: "did:plc:mod".to_owned(),
            ..Default::default()
        }
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_labels_upsert_bumps_id_and_lazy_resign_keeps_id() -> TestResult {
        let s = store().await?;
        let signer = s.label_signer().ok_or("signer")?.clone();
        let a = uniq("lbla");
        let b = uniq("lblb");
        let mut client = s.client().await?;

        let tx = client.transaction().await?;
        let first = labels::upsert_labels_in_tx(
            &tx,
            &signer.src,
            SK,
            signer.signing_key_id,
            &[op(&a, "spam", false), op(&b, "spam", false)],
        )
        .await?;
        tx.commit().await?;
        assert!(first[0].id < first[1].id);
        assert!(first
            .iter()
            .all(|l| l.sig.as_ref().map(Vec::len) == Some(64)));

        let tx = client.transaction().await?;
        let negated = labels::upsert_labels_in_tx(
            &tx,
            &signer.src,
            SK,
            signer.signing_key_id,
            &[op(&a, "spam", true)],
        )
        .await?;
        tx.commit().await?;
        assert!(
            negated[0].id > first[1].id,
            "upsert must move label to the head of the sequence"
        );
        assert!(negated[0].neg);
        assert!(s.latest_label_id().await? >= negated[0].id);

        let (rows, cursor) = s.query_labels(&[a.clone()], &[], 10, None).await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(cursor, Some(negated[0].id.to_string()));
        assert!(matches!(
            s.query_labels(&["*".to_owned()], &[], 10, None).await,
            Err(ModError::InvalidRequest(_))
        ));

        let c = uniq("lblc");
        let unsigned_id: i64 = client
            .query_one(
                "INSERT INTO public.label (src, uri, cid, val, neg, cts) VALUES ($1, $2, '', 'rude', false, '2026-12-18T00:00:00.000Z') RETURNING id",
                &[&signer.src, &c],
            )
            .await
            ?
            .get(0);
        let (rows, _) = s.query_labels(&[c.clone()], &[], 10, None).await?;
        assert_eq!(rows[0].id, unsigned_id);
        assert!(rows[0].sig.is_some());
        let stored = client
            .query_one(
                r#"SELECT id, sig, "signingKeyId" FROM public.label WHERE uri = $1"#,
                &[&c],
            )
            .await?;
        assert_eq!(stored.get::<_, i64>(0), unsigned_id);
        assert_eq!(
            stored.get::<_, Option<Vec<u8>>>(1),
            None,
            "queryLabels must compute signature in memory without mutating public.label"
        );
        assert_eq!(stored.get::<_, Option<i32>>(2), None);

        let prefix = format!("{}*", &c[..c.len() - 2]);
        let (rows, _) = s
            .clone_with_wildcards()
            .query_labels(&[prefix], &[], 10, None)
            .await?;
        assert!(rows.iter().any(|r| r.uri == c));

        let after = s.fetch_labels_after_cursor(first[0].id, 1000).await?;
        assert!(after.windows(2).all(|w| w[0].id < w[1].id));
        assert!(after.iter().all(|l| l.id > first[0].id));
        Ok(())
    }

    impl OzonePgStore {
        fn clone_with_wildcards(&self) -> OzonePgStore {
            OzonePgStore {
                pool: self.pool().clone(),
                label_signer: self.label_signer.clone(),
                label_query_wildcards_enabled: true,
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_event_status_tx_and_queries() -> TestResult {
        let s = store().await?;
        let did = uniq("evt");
        let takedown = "tools.ozone.moderation.defs#modEventTakedown";

        let commit = s
            .insert_event_and_update_status_tx(
                &event(&did, takedown, "2026-12-18T01:00:00.000Z"),
                |ev, current| {
                    assert!(current.is_none());
                    Ok(EventSideEffects {
                        status: Some(SubjectStatusUpsert {
                            did: ev.subject_did.clone(),
                            record_path: String::new(),
                            convo_id: String::new(),
                            id: None,
                            now: ev.created_at.clone(),
                            insert: vec![
                                StatusField::Takendown(true),
                                StatusField::ReviewState(REVIEW_CLOSED.to_owned()),
                                StatusField::Tags(Some(serde_json::json!(["a", "b"]))),
                                StatusField::LastReportedAt(Some(
                                    "2026-12-18T00:30:00.000Z".to_owned(),
                                )),
                            ],
                            update: vec![StatusField::Takendown(true)],
                        }),
                        labels: vec![op(&did, "!takedown", false)],
                        repo_push: vec![RepoPushWrite {
                            event_type: "pds_takedown".to_owned(),
                            subject_did: did.clone(),
                            takedown_ref: Some(format!("BSKY-TAKEDOWN-{}", ev.id)),
                        }],
                        ..Default::default()
                    })
                },
            )
            .await?;
        let status = commit.status.clone().ok_or("status")?;
        assert!(status.takendown);
        assert_eq!(status.review_state, REVIEW_CLOSED);
        assert_eq!(commit.labels.len(), 1);
        assert_eq!(commit.repo_push_event_ids.len(), 1);
        assert_eq!(
            s.get_event(commit.event.id).await?,
            Some(commit.event.clone())
        );
        assert_eq!(s.get_repo_status(&did).await?, Some(status.clone()));

        let ack = s
            .insert_event_and_update_status_tx(
                &event(
                    &did,
                    "tools.ozone.moderation.defs#modEventAcknowledge",
                    "2026-12-18T02:00:00.000Z",
                ),
                |ev, current| {
                    assert_eq!(current.map(|c| c.id), Some(status.id));
                    Ok(EventSideEffects {
                        status: Some(SubjectStatusUpsert {
                            did: ev.subject_did.clone(),
                            record_path: String::new(),
                            convo_id: String::new(),
                            id: None,
                            now: ev.created_at.clone(),
                            insert: vec![],
                            update: vec![StatusField::Comment(Some("ok".to_owned()))],
                        }),
                        ..Default::default()
                    })
                },
            )
            .await?;
        let st = ack.status.ok_or("status")?;
        assert_eq!(st.id, status.id);
        assert_eq!(st.comment.as_deref(), Some("ok"));
        assert!(st.takendown);
        assert_eq!(st.updated_at, "2026-12-18T02:00:00.000Z");

        let failed = s
            .insert_event_and_update_status_tx(
                &event(&did, takedown, "2026-12-18T03:00:00.000Z"),
                |_, _| Err(ModError::InvalidRequest("boom".to_owned())),
            )
            .await;
        assert!(failed.is_err());

        let mut f = QueryEventsFilter {
            subject: Some(did.clone()),
            limit: 1,
            ..Default::default()
        };
        let (page1, cursor) = s.query_events(&f).await?;
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0].id, ack.event.id);
        f.cursor = cursor;
        let (page2, _) = s.query_events(&f).await?;
        assert_eq!(
            page2.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![commit.event.id]
        );
        f.cursor = None;
        f.types = FilterList::try_from_vec(vec![takedown.to_owned()])?;
        f.limit = 10;
        assert_eq!(s.query_events(&f).await?.0.len(), 1);

        let base = QueryStatusesFilter {
            now_iso: "2026-12-18T05:00:00.000Z".to_owned(),
            subject: Some(did.clone()),
            limit: 10,
            ..Default::default()
        };
        let (rows, cursor) = s.query_statuses(&base).await?;
        assert_eq!(rows.len(), 1);
        assert!(cursor
            .ok_or("cursor")?
            .ends_with(&format!("::{}", status.id)));
        let tagged = QueryStatusesFilter {
            tag_groups: parse_tag_groups(vec!["a && b".to_owned()])?,
            ..base.clone()
        };
        assert_eq!(s.query_statuses(&tagged).await?.0.len(), 1);
        let excluded = QueryStatusesFilter {
            exclude_tags: FilterList::try_from_vec(vec!["b".to_owned()])?,
            ..base.clone()
        };
        assert_eq!(s.query_statuses(&excluded).await?.0.len(), 0);

        let client = s.client().await?;
        for mv in [
            "account_events_stats",
            "record_events_stats",
            "account_record_events_stats",
            "account_record_status_stats",
        ] {
            client
                .execute(&format!("REFRESH MATERIALIZED VIEW public.{mv}"), &[])
                .await?;
        }
        let sorted = QueryStatusesFilter {
            sort_field: StatusSortField::ReportedRecordsCount,
            include_stats: true,
            ..base
        };
        let (rows, cursor) = s.query_statuses(&sorted).await?;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].stats.as_ref().and_then(|s| s.takedown_count),
            Some(1)
        );
        let next = QueryStatusesFilter { cursor, ..sorted };
        assert_eq!(s.query_statuses(&next).await?.0.len(), 0);

        assert_eq!(s.search_repos(&[did.clone()]).await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_member_crud() -> TestResult {
        let s = store().await?;
        let did = uniq("mbr");
        let now = DateTime::<Utc>::from_timestamp_millis(1_766_000_000_000).ok_or("ts")?;
        let m = s
            .add_member(&did, MemberRole::Triage, "did:plc:owner", now)
            .await?;
        assert_eq!(m.parsed_role(), Some(MemberRole::Triage));
        assert!(matches!(
            s.add_member(&did, MemberRole::Admin, "did:plc:owner", now)
                .await,
            Err(ModError::Conflict {
                code: "MemberAlreadyExists",
                ..
            })
        ));
        let upd = s
            .update_member(
                &did,
                &MemberUpdate {
                    role: Some(MemberRole::Moderator),
                    disabled: Some(true),
                    last_updated_by: "did:plc:owner".to_owned(),
                    updated_at: now,
                },
            )
            .await?;
        assert_eq!(upd.parsed_role(), Some(MemberRole::Moderator));
        assert!(upd.disabled);
        let (members, _) = s
            .list_members(&ListMembersFilter {
                limit: 100,
                roles: Some(vec![MemberRole::MODERATOR.to_owned()]),
                disabled: Some(true),
                ..Default::default()
            })
            .await?;
        assert!(members.iter().any(|x| x.did == did));
        let (none, _) = s
            .list_members(&ListMembersFilter {
                limit: 100,
                roles: Some(vec!["bogus".to_owned()]),
                ..Default::default()
            })
            .await?;
        assert!(none.is_empty());

        let authz = crate::authz::ozone_member::OzoneMemberAuthorizer::with_store(
            std::sync::Arc::new(store().await?),
        );
        let caller = rsky_moderation_core::VerifiedCaller::ServiceAuth {
            did: Did::parse(did.clone())?,
            lxm: rsky_moderation_core::Nsid::parse("tools.ozone.moderation.queryEvents")?,
        };
        let d = authz
            .authorize_emit_event(
                &caller,
                rsky_moderation_core::ozone_sm::OzoneEventType::Acknowledge,
                None,
            )
            .await?;
        assert!(
            matches!(d, rsky_moderation_core::AuthzDecision::Deny(_)),
            "disabled member must be denied"
        );

        s.delete_member(&did).await?;
        assert_eq!(s.get_member(&did).await?, None);
        assert!(matches!(
            s.delete_member(&did).await,
            Err(ModError::Conflict {
                code: "MemberNotFound",
                ..
            })
        ));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_concurrent_first_takedown_is_serialized() -> TestResult {
        use rsky_moderation_core::ozone_sm::{
            compute_transition, ReviewState, SubjectStatusRecord,
        };

        let s = std::sync::Arc::new(store().await?);
        let did = format!("did:plc:racetd{}", std::process::id());
        let now = "2026-12-18T12:00:00.000Z";
        let ev_json = serde_json::json!({
            "$type": "tools.ozone.moderation.defs#modEventTakedown",
            "comment": "concurrent first takedown",
        });

        let run_one = |store: std::sync::Arc<OzonePgStore>,
                       did: String,
                       ev_json: serde_json::Value| async move {
            let new_event = NewModEvent {
                action: "tools.ozone.moderation.defs#modEventTakedown".to_owned(),
                subject_type: "com.atproto.admin.defs#repoRef".to_owned(),
                subject_did: did.clone(),
                subject_uri: None,
                subject_cid: None,
                subject_blob_cids: None,
                subject_message_id: None,
                subject_convo_id: None,
                comment: Some("concurrent first takedown".to_owned()),
                meta: None,
                created_at: now.to_owned(),
                created_by: "did:plc:mod".to_owned(),
                duration_in_hours: None,
                expires_at: None,
                create_label_vals: None,
                negate_label_vals: None,
                added_tags: None,
                removed_tags: None,
                legacy_ref_id: None,
                mod_tool: None,
                external_id: None,
                severity_level: None,
                strike_count: None,
                strike_expires_at: None,
            };
            store
                .insert_event_and_update_status_tx(&new_event, move |_ev_row, current_row| {
                    let current_sm = current_row.map(|r| SubjectStatusRecord {
                        id: Some(i64::from(r.id)),
                        did: r.did.clone(),
                        record_path: r.record_path.clone(),
                        convo_id: r.convo_id.clone(),
                        record_cid: r.record_cid.clone(),
                        blob_cids: None,
                        review_state: ReviewState::parse(&r.review_state)
                            .unwrap_or(ReviewState::ReviewNone),
                        comment: r.comment.clone(),
                        mute_until: r.mute_until.clone(),
                        mute_reporting_until: r.mute_reporting_until.clone(),
                        last_reviewed_at: r.last_reviewed_at.clone(),
                        last_reviewed_by: r.last_reviewed_by.clone(),
                        last_reported_at: r.last_reported_at.clone(),
                        last_appealed_at: r.last_appealed_at.clone(),
                        takendown: r.takendown,
                        suspend_until: r.suspend_until.clone(),
                        appealed: r.appealed,
                        tags: None,
                        priority_score: r.priority_score,
                        hosting_status: r.hosting_status.clone(),
                        hosting_created_at: r.hosting_created_at.clone(),
                        hosting_updated_at: r.hosting_updated_at.clone(),
                        hosting_deleted_at: r.hosting_deleted_at.clone(),
                        hosting_deactivated_at: r.hosting_deactivated_at.clone(),
                        hosting_reactivated_at: r.hosting_reactivated_at.clone(),
                        age_assurance_state: r.age_assurance_state.clone(),
                        age_assurance_updated_by: r.age_assurance_updated_by.clone(),
                        created_at: r.created_at.clone(),
                        updated_at: r.updated_at.clone(),
                    });
                    let transition = compute_transition(
                        current_sm.as_ref(),
                        &did,
                        "",
                        None,
                        &ev_json,
                        "did:plc:mod",
                        now,
                    )?;
                    let fields = vec![
                        StatusField::ReviewState(
                            transition.next_status.review_state.as_str().to_owned(),
                        ),
                        StatusField::Takendown(transition.next_status.takendown),
                    ];
                    Ok(EventSideEffects {
                        status: Some(SubjectStatusUpsert {
                            did: did.clone(),
                            record_path: String::new(),
                            convo_id: String::new(),
                            id: current_row.map(|r| r.id),
                            now: now.to_owned(),
                            insert: fields.clone(),
                            update: fields,
                        }),
                        labels: transition.public_labels,
                        negate_active_takedown_labels: None,
                        repo_push: Vec::new(),
                        reset_repo_push_did: None,
                        blob_push: Vec::new(),
                        reset_blob_push: None,
                        acknowledge_account_subjects: false,
                        ..EventSideEffects::default()
                    })
                })
                .await
        };

        let (r1, r2) = tokio::join!(
            run_one(s.clone(), did.clone(), ev_json.clone()),
            run_one(s.clone(), did.clone(), ev_json.clone()),
        );
        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        let conflict_count = usize::from(matches!(r1, Err(ModError::Conflict { .. })))
            + usize::from(matches!(r2, Err(ModError::Conflict { .. })));
        assert_eq!(
            ok_count, 1,
            "exactly one concurrent first takedown must succeed: r1={r1:?} r2={r2:?}"
        );
        assert_eq!(
            conflict_count, 1,
            "second concurrent first takedown must conflict: r1={r1:?} r2={r2:?}"
        );

        let status = s
            .get_repo_status(&did)
            .await?
            .ok_or("missing subject status")?;
        assert!(status.takendown);

        let (labels, _) = s.query_labels(&[did.clone()], &[], 10, None).await?;
        let takedown_labels: Vec<_> = labels.iter().filter(|l| l.val == "!takedown").collect();
        assert_eq!(
            takedown_labels.len(),
            1,
            "must not emit duplicate !takedown label"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_acknowledge_account_subjects_and_strikes_and_chat_message() -> TestResult {
        let s = store().await?;
        let did = format!("did:plc:ackacct{}", std::process::id());
        let now = "2026-12-18T12:00:00.000Z";
        let post_uri = format!("at://{did}/app.bsky.feed.post/3k2yihcrp6f2c");

        let child_event = NewModEvent {
            action: "tools.ozone.moderation.defs#modEventReport".to_owned(),
            subject_type: "com.atproto.repo.strongRef".to_owned(),
            subject_did: did.clone(),
            subject_uri: Some(post_uri.clone()),
            subject_cid: Some("bafyreichildcid".to_owned()),
            subject_blob_cids: None,
            subject_message_id: None,
            subject_convo_id: None,
            comment: Some("child appeal".to_owned()),
            meta: Some(
                serde_json::json!({ "reportType": "com.atproto.moderation.defs#reasonAppeal" }),
            ),
            created_at: now.to_owned(),
            created_by: did.clone(),
            duration_in_hours: None,
            expires_at: None,
            create_label_vals: None,
            negate_label_vals: None,
            added_tags: None,
            removed_tags: None,
            legacy_ref_id: None,
            mod_tool: None,
            external_id: None,
            severity_level: None,
            strike_count: None,
            strike_expires_at: None,
        };
        let child_fields = vec![
            StatusField::RecordCid(Some("bafyreichildcid".to_owned())),
            StatusField::ReviewState("tools.ozone.moderation.defs#reviewEscalated".to_owned()),
            StatusField::Appealed(Some(true)),
        ];
        s.insert_event_and_update_status_tx(&child_event, |_, _| {
            Ok(EventSideEffects {
                status: Some(SubjectStatusUpsert {
                    did: did.clone(),
                    record_path: "app.bsky.feed.post/3k2yihcrp6f2c".to_owned(),
                    convo_id: String::new(),
                    id: None,
                    now: now.to_owned(),
                    insert: child_fields.clone(),
                    update: child_fields.clone(),
                }),
                ..Default::default()
            })
        })
        .await?;

        let msg_event = NewModEvent {
            action: "tools.ozone.moderation.defs#modEventReport".to_owned(),
            subject_type: "chat.bsky.convo.defs#messageRef".to_owned(),
            subject_did: did.clone(),
            subject_uri: None,
            subject_cid: None,
            subject_blob_cids: None,
            subject_message_id: Some("msg-123".to_owned()),
            subject_convo_id: Some("convo-456".to_owned()),
            comment: Some("chat report".to_owned()),
            meta: Some(serde_json::json!({
                "convoId": "convo-456",
                "reportType": "com.atproto.moderation.defs#reasonSpam"
            })),
            created_at: now.to_owned(),
            created_by: "did:plc:reporter".to_owned(),
            duration_in_hours: None,
            expires_at: None,
            create_label_vals: None,
            negate_label_vals: None,
            added_tags: None,
            removed_tags: None,
            legacy_ref_id: None,
            mod_tool: None,
            external_id: None,
            severity_level: None,
            strike_count: None,
            strike_expires_at: None,
        };
        let msg_fields = vec![
            StatusField::ReviewState("tools.ozone.moderation.defs#reviewOpen".to_owned()),
            StatusField::Appealed(Some(true)),
        ];
        let msg_commit = s
            .insert_event_and_update_status_tx(&msg_event, |_, _| {
                Ok(EventSideEffects {
                    status: Some(SubjectStatusUpsert {
                        did: did.clone(),
                        record_path: String::new(),
                        convo_id: "convo-456".to_owned(),
                        id: None,
                        now: now.to_owned(),
                        insert: msg_fields.clone(),
                        update: msg_fields.clone(),
                    }),
                    ..Default::default()
                })
            })
            .await?;
        assert_eq!(
            msg_commit.event.subject_message_id.as_deref(),
            Some("msg-123")
        );
        assert_eq!(
            msg_commit.event.subject_convo_id.as_deref(),
            Some("convo-456")
        );

        let acct_event = NewModEvent {
            action: "tools.ozone.moderation.defs#modEventTakedown".to_owned(),
            subject_type: "com.atproto.admin.defs#repoRef".to_owned(),
            subject_did: did.clone(),
            subject_uri: None,
            subject_cid: None,
            subject_blob_cids: None,
            subject_message_id: None,
            subject_convo_id: None,
            comment: Some("account takedown".to_owned()),
            meta: Some(serde_json::json!({ "acknowledgeAccountSubjects": true })),
            created_at: now.to_owned(),
            created_by: "did:plc:mod".to_owned(),
            duration_in_hours: None,
            expires_at: None,
            create_label_vals: None,
            negate_label_vals: None,
            added_tags: None,
            removed_tags: None,
            legacy_ref_id: None,
            mod_tool: None,
            external_id: None,
            severity_level: Some("sev-2".to_owned()),
            strike_count: Some(2),
            strike_expires_at: Some("2027-06-01T00:00:00.000Z".to_owned()),
        };
        let acct_fields = vec![
            StatusField::ReviewState("tools.ozone.moderation.defs#reviewClosed".to_owned()),
            StatusField::Takendown(true),
        ];
        s.insert_event_and_update_status_tx(&acct_event, |_, _| {
            Ok(EventSideEffects {
                status: Some(SubjectStatusUpsert {
                    did: did.clone(),
                    record_path: String::new(),
                    convo_id: String::new(),
                    id: None,
                    now: now.to_owned(),
                    insert: acct_fields.clone(),
                    update: acct_fields.clone(),
                }),
                acknowledge_account_subjects: true,
                ..Default::default()
            })
        })
        .await?;

        let child_st = s
            .get_subject_status(&did, "app.bsky.feed.post/3k2yihcrp6f2c", "")
            .await?
            .ok_or("missing child status")?;
        assert_eq!(
            child_st.review_state,
            "tools.ozone.moderation.defs#reviewClosed"
        );
        assert_eq!(child_st.appealed, Some(false));

        let convo_st = s
            .get_subject_status(&did, "", "convo-456")
            .await?
            .ok_or("missing convo status")?;
        assert_eq!(
            convo_st.review_state,
            "tools.ozone.moderation.defs#reviewClosed"
        );
        assert_eq!(convo_st.appealed, Some(false));

        let client = s.client().await?;
        let auto_rows = client
            .query(
                r#"SELECT action, "subjectType", "subjectConvoId", meta
FROM public.moderation_event
WHERE "subjectDid" = $1 AND comment LIKE '[AUTO_RESOLVE_ON_ACCOUNT_ACTION]%'
ORDER BY id ASC"#,
                &[&did],
            )
            .await?;
        let got: Vec<(String, String, Option<String>, Option<Value>)> = auto_rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
            .collect();
        let expected = vec![
            (
                "tools.ozone.moderation.defs#modEventResolveAppeal".to_owned(),
                "com.atproto.repo.strongRef".to_owned(),
                None,
                None,
            ),
            (
                "tools.ozone.moderation.defs#modEventAcknowledge".to_owned(),
                "com.atproto.repo.strongRef".to_owned(),
                None,
                None,
            ),
            (
                "tools.ozone.moderation.defs#modEventResolveAppeal".to_owned(),
                "chat.bsky.convo.defs#convoRef".to_owned(),
                Some("convo-456".to_owned()),
                Some(serde_json::json!({ "convoId": "convo-456" })),
            ),
            (
                "tools.ozone.moderation.defs#modEventAcknowledge".to_owned(),
                "chat.bsky.convo.defs#convoRef".to_owned(),
                Some("convo-456".to_owned()),
                Some(serde_json::json!({ "convoId": "convo-456" })),
            ),
        ];
        assert_eq!(got, expected);

        let strike_row = client
            .query_one(
                r#"SELECT "activeStrikeCount", "totalStrikeCount" FROM public.account_strike WHERE did = $1"#,
                &[&did],
            )
            .await?;
        assert_eq!(
            (strike_row.get::<_, i32>(0), strike_row.get::<_, i32>(1)),
            (2, 2)
        );
        Ok(())
    }

    const ACK: &str = "tools.ozone.moderation.defs#modEventAcknowledge";
    const CHILD_PATH: &str = "app.bsky.feed.post/3k2yihcrp6f2c";

    fn status_effects(did: &str, path: &str, state: &str) -> EventSideEffects {
        let fields = vec![StatusField::ReviewState(state.to_owned())];
        EventSideEffects {
            status: Some(SubjectStatusUpsert {
                did: did.to_owned(),
                record_path: path.to_owned(),
                convo_id: String::new(),
                id: None,
                now: "2026-12-18T01:00:00.000Z".to_owned(),
                insert: fields.clone(),
                update: fields,
            }),
            ..Default::default()
        }
    }

    fn child_event(did: &str) -> NewModEvent {
        NewModEvent {
            subject_type: "com.atproto.repo.strongRef".to_owned(),
            subject_uri: Some(format!("at://{did}/{CHILD_PATH}")),
            subject_cid: Some("bafyreichildcid".to_owned()),
            ..event(
                did,
                "tools.ozone.moderation.defs#modEventEscalate",
                "2026-12-18T01:00:00.000Z",
            )
        }
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_deadlock_is_classified_by_sqlstate() -> TestResult {
        let s = store().await?;
        let client = s.client().await?;
        for (code, expected) in [("40P01", true), ("40001", false), ("23505", false)] {
            let err = client
                .batch_execute(&format!(
                    "DO $$ BEGIN RAISE EXCEPTION 'deadlock detected' USING ERRCODE = '{code}'; END $$"
                ))
                .await
                .err()
                .ok_or("raise must fail")?;
            assert_eq!(is_deadlock_error(&err), expected, "{code}");
            assert_eq!(
                deadlock_backoff(&TxError::from(err), 0).is_some(),
                expected,
                "{code}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_event_tx_retries_after_deadlock_and_never_on_other_errors() -> TestResult {
        let s = store().await?;
        let did = uniq("dlk");
        s.insert_event_and_update_status_tx(&child_event(&did), |_, _| {
            Ok(status_effects(&did, CHILD_PATH, REVIEW_OPEN))
        })
        .await?;

        // The rival holds the child row, then waits on the account lock the event already holds.
        // The rival's deadlock timer is far longer, so the event is always the victim.
        let mut rival = s.client().await?;
        let rival_tx = rival.transaction().await?;
        rival_tx
            .batch_execute("SET LOCAL deadlock_timeout = '30s'")
            .await?;
        rival_tx
            .execute(
                r#"SELECT id FROM public.moderation_subject_status WHERE did = $1 AND "recordPath" = $2 FOR UPDATE"#,
                &[&did, &CHILD_PATH],
            )
            .await?;
        let rival_pid: i32 = rival_tx
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0);

        let mut calls = 0;
        let ack = event(&did, ACK, "2026-12-18T02:00:00.000Z");
        let event_tx = s.insert_event_and_update_status_tx(&ack, |_, _| {
            calls += 1;
            Ok(EventSideEffects {
                acknowledge_account_subjects: true,
                ..status_effects(&did, "", REVIEW_CLOSED)
            })
        });
        let close_cycle = async {
            let blocked = || async {
                let client = s.client().await?;
                let n: i64 = client
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
                        &[&rival_pid],
                    )
                    .await?
                    .get(0);
                Ok::<_, Box<dyn std::error::Error>>(n > 0)
            };
            while !blocked().await? {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            rival_tx
                .execute(
                    "SELECT pg_advisory_xact_lock(hashtext('ozone_status'), hashtext($1))",
                    &[&format!("{did}::")],
                )
                .await?;
            rival_tx.commit().await?;
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let (commit, closed) = tokio::join!(event_tx, close_cycle);
        closed?;
        let commit = commit?;
        assert_eq!(calls, 2, "the deadlocked attempt must be retried once");

        let (events, _) = s
            .query_events(&QueryEventsFilter {
                subject: Some(did.clone()),
                types: FilterList::try_from_vec(vec![ACK.to_owned()])?,
                limit: 10,
                ..Default::default()
            })
            .await?;
        assert_eq!(
            events.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![commit.event.id],
            "the rolled-back attempt must leave no event"
        );
        let child = s
            .get_subject_status(&did, CHILD_PATH, "")
            .await?
            .ok_or("child status")?;
        assert_eq!(child.review_state, REVIEW_CLOSED);

        let mut calls = 0;
        let failed = s
            .insert_event_and_update_status_tx(&ack, |_, _| {
                calls += 1;
                Err(ModError::Internal("deadlock detected".to_owned()))
            })
            .await;
        assert!(failed.is_err());
        assert_eq!(calls, 1);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_concurrent_account_and_record_events_survive_deadlocks() -> TestResult {
        let s = store_with_options(Some("-c deadlock_timeout=50ms")).await?;
        for round in 0..8 {
            let did = uniq("dls");
            s.insert_event_and_update_status_tx(&child_event(&did), |_, _| {
                Ok(status_effects(&did, CHILD_PATH, REVIEW_OPEN))
            })
            .await?;
            let account_event = NewModEvent {
                strike_count: Some(1),
                ..event(&did, ACK, "2026-12-18T02:00:00.000Z")
            };
            let record_event = NewModEvent {
                strike_count: Some(1),
                ..child_event(&did)
            };
            let record_uri = format!("at://{did}/{CHILD_PATH}");
            let (account, record) = tokio::join!(
                s.insert_event_and_update_status_tx(&account_event, |_, _| {
                    Ok(EventSideEffects {
                        labels: vec![op(&did, "spam", false)],
                        acknowledge_account_subjects: true,
                        ..status_effects(&did, "", REVIEW_CLOSED)
                    })
                }),
                s.insert_event_and_update_status_tx(&record_event, |_, _| {
                    Ok(EventSideEffects {
                        labels: vec![op(&record_uri, "spam", false)],
                        ..status_effects(&did, CHILD_PATH, REVIEW_OPEN)
                    })
                }),
            );
            assert!(account.is_ok(), "round {round}: {account:?}");
            assert!(record.is_ok(), "round {round}: {record:?}");
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_concurrent_external_id_across_records_is_deduplicated() -> TestResult {
        let s = store().await?;
        for round in 0..8 {
            let did = uniq("extid");
            let event_for = |path: &str| NewModEvent {
                subject_uri: Some(format!("at://{did}/{path}")),
                external_id: Some("ext-1".to_owned()),
                ..child_event(&did)
            };
            let (path_a, path_b) = ("app.bsky.feed.post/aaa", "app.bsky.feed.post/bbb");
            let (event_a, event_b) = (event_for(path_a), event_for(path_b));
            let (a, b) = tokio::join!(
                s.insert_event_and_update_status_tx(&event_a, |_, _| {
                    Ok(status_effects(&did, path_a, REVIEW_OPEN))
                }),
                s.insert_event_and_update_status_tx(&event_b, |_, _| {
                    Ok(status_effects(&did, path_b, REVIEW_OPEN))
                }),
            );
            let results = [a, b];
            let succeeded = results.iter().filter(|r| r.is_ok()).count();
            let duplicates = results
                .iter()
                .filter(|r| {
                    matches!(
                        r,
                        Err(ModError::Conflict {
                            code: "DuplicateExternalId",
                            ..
                        })
                    )
                })
                .count();
            assert_eq!(
                (succeeded, duplicates),
                (1, 1),
                "round {round}: {results:?}"
            );
        }
        Ok(())
    }
}
