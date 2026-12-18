// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CancelScheduledActionsInput {
    pub subjects: Vec<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CancelScheduledActionsCancellationResults {
    pub succeeded: Vec<String>,
    pub failed: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CancelScheduledActionsFailedCancellation {
    pub did: String,
    pub error: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub error_code: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventView {
    pub id: i64,
    pub event: serde_json::Value,
    pub subject: serde_json::Value,
    pub subject_blob_cids: Vec<String>,
    pub created_by: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub creator_handle: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_handle: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub mod_tool: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventViewDetail {
    pub id: i64,
    pub event: serde_json::Value,
    pub subject: serde_json::Value,
    pub subject_blobs: Vec<serde_json::Value>,
    pub created_by: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub mod_tool: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SubjectStatusView {
    pub id: i64,
    pub subject: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub hosting: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_blob_cids: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_repo_handle: std::option::Option<String>,
    pub updated_at: String,
    pub created_at: String,
    pub review_state: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub priority_score: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub mute_until: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub mute_reporting_until: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_reviewed_by: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_reviewed_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_reported_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_appealed_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub takendown: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appealed: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub suspend_until: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub account_stats: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub records_stats: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub account_strike: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub age_assurance_state: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub age_assurance_updated_by: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SubjectView {
    pub r#type: serde_json::Value,
    pub subject: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub status: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub repo: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub profile: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub record: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccountStats {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appeal_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub suspend_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub escalate_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub takedown_count: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RecordsStats {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub total_reports: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reported_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub escalated_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appealed_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub pending_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub processed_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub takendown_count: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccountStrike {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub active_strike_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub total_strike_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub first_strike_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_strike_at: std::option::Option<String>,
}

pub const REVIEWOPEN: &str = "tools.ozone.moderation.defs#reviewOpen";
pub const REVIEWESCALATED: &str = "tools.ozone.moderation.defs#reviewEscalated";
pub const REVIEWCLOSED: &str = "tools.ozone.moderation.defs#reviewClosed";
pub const REVIEWNONE: &str = "tools.ozone.moderation.defs#reviewNone";
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventTakedown {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub duration_in_hours: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub acknowledge_account_subjects: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub policies: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub severity_level: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub target_services: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strike_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strike_expires_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventReverseTakedown {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub policies: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub severity_level: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strike_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strike_expires_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventResolveAppeal {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventComment {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sticky: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventReport {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appeal_submitted_by: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appeal_action_type: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appeal_action_id: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appeal_label: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_reporter_muted: std::option::Option<bool>,
    pub report_type: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventLabel {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    pub create_label_vals: Vec<String>,
    pub negate_label_vals: Vec<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub duration_in_hours: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventPriorityScore {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    pub score: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AgeAssuranceEvent {
    pub created_at: String,
    pub attempt_id: String,
    pub status: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub access: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub country_code: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub region_code: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub init_ip: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub init_ua: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub complete_ip: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub complete_ua: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AgeAssuranceOverrideEvent {
    pub status: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub access: std::option::Option<serde_json::Value>,
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AgeAssurancePurgeEvent {
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RevokeAccountCredentialsEvent {
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventAcknowledge {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub acknowledge_account_subjects: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventEscalate {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventMute {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    pub duration_in_hours: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventUnmute {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventMuteReporter {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub duration_in_hours: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventUnmuteReporter {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventEmail {
    pub subject_line: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub content: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub policies: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub severity_level: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strike_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strike_expires_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_delivered: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventDivert {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModEventTag {
    pub add: Vec<String>,
    pub remove: Vec<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub duration_in_hours: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccountEvent {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    pub active: bool,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub status: std::option::Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct IdentityEvent {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub handle: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub pds_host: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub tombstone: std::option::Option<bool>,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RecordEvent {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    pub op: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cid: std::option::Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleTakedownEvent {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_until: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CancelScheduledTakedownEvent {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RepoView {
    pub did: String,
    pub handle: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub email: std::option::Option<String>,
    pub related_records: Vec<serde_json::Value>,
    pub indexed_at: String,
    pub moderation: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub invited_by: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub invites_disabled: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub invite_note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub deactivated_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub threat_signatures: std::option::Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RepoViewDetail {
    pub did: String,
    pub handle: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub email: std::option::Option<String>,
    pub related_records: Vec<serde_json::Value>,
    pub indexed_at: String,
    pub moderation: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub labels: std::option::Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub invited_by: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub invites: std::option::Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub invites_disabled: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub invite_note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub email_confirmed_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub deactivated_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub threat_signatures: std::option::Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RepoViewNotFound {
    pub did: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RecordView {
    pub uri: String,
    pub cid: String,
    pub value: serde_json::Value,
    pub blob_cids: Vec<String>,
    pub indexed_at: String,
    pub moderation: serde_json::Value,
    pub repo: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RecordViewDetail {
    pub uri: String,
    pub cid: String,
    pub value: serde_json::Value,
    pub blobs: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub labels: std::option::Option<Vec<serde_json::Value>>,
    pub indexed_at: String,
    pub moderation: serde_json::Value,
    pub repo: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RecordViewNotFound {
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConvoView {
    pub did: String,
    pub convo_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Moderation {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_status: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModerationDetail {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_status: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BlobView {
    pub cid: String,
    pub mime_type: String,
    pub size: i64,
    pub created_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub details: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub moderation: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ImageDetails {
    pub width: i64,
    pub height: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VideoDetails {
    pub width: i64,
    pub height: i64,
    pub length: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccountHosting {
    pub status: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub updated_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub deleted_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub deactivated_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reactivated_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RecordHosting {
    pub status: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub updated_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub deleted_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReporterStats {
    pub did: String,
    pub account_report_count: i64,
    pub record_report_count: i64,
    pub reported_account_count: i64,
    pub reported_record_count: i64,
    pub takendown_account_count: i64,
    pub takendown_record_count: i64,
    pub labeled_account_count: i64,
    pub labeled_record_count: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModTool {
    pub name: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub meta: std::option::Option<serde_json::Value>,
}

pub const TIMELINEEVENTPLCCREATE: &str = "tools.ozone.moderation.defs#timelineEventPlcCreate";
pub const TIMELINEEVENTPLCOPERATION: &str = "tools.ozone.moderation.defs#timelineEventPlcOperation";
pub const TIMELINEEVENTPLCTOMBSTONE: &str = "tools.ozone.moderation.defs#timelineEventPlcTombstone";
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScheduledActionView {
    pub id: i64,
    pub action: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub event_data: std::option::Option<serde_json::Value>,
    pub did: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_until: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub randomize_execution: std::option::Option<bool>,
    pub created_by: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub updated_at: std::option::Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_executed_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_failure_reason: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execution_event_id: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EmitEventInput {
    pub event: serde_json::Value,
    pub subject: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_blob_cids: std::option::Option<Vec<String>>,
    pub created_by: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub mod_tool: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub external_id: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_action: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EmitEventReportAction {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub ids: std::option::Option<Vec<i64>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub all: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_automated: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountPreferencesParams {
    pub did: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountPreferencesOutput {
    pub preferences: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountTimelineParams {
    pub did: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountTimelineOutput {
    pub timeline: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountTimelineTimelineItem {
    pub day: String,
    pub summary: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountTimelineTimelineItemSummary {
    pub event_subject_type: String,
    pub event_type: String,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetEventParams {
    pub id: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetRecordParams {
    pub uri: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cid: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetRecordsParams {
    pub uris: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetRecordsOutput {
    pub records: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetRepoParams {
    pub did: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReporterStatsParams {
    pub dids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReporterStatsOutput {
    pub stats: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReposParams {
    pub dids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReposOutput {
    pub repos: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetSubjectsParams {
    pub subjects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetSubjectsOutput {
    pub subjects: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListScheduledActionsInput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub starts_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub ends_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subjects: std::option::Option<Vec<String>>,
    pub statuses: Vec<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListScheduledActionsOutput {
    pub actions: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryEventsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_by: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_direction: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub collections: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_type: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub include_all_user_records: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub has_comment: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub added_labels: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub removed_labels: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub added_tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub removed_tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub policies: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub mod_tool: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub batch_id: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub age_assurance_state: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub with_strike: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryEventsOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub events: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryStatusesParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_index: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_seed: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub include_all_user_records: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reported_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reported_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reviewed_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub hosting_deleted_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub hosting_deleted_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub hosting_updated_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub hosting_updated_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub hosting_statuses: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reviewed_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub include_muted: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub only_muted: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub review_state: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub ignore_subjects: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_reviewed_by: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_field: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_direction: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub takendown: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appealed: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub exclude_tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub collections: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_type: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub min_account_suspend_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub min_reported_records_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub min_takendown_records_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub min_priority_score: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub min_strike_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub age_assurance_state: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryStatusesOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub subject_statuses: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleActionInput {
    pub action: serde_json::Value,
    pub subjects: Vec<String>,
    pub created_by: String,
    pub scheduling: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub mod_tool: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleActionTakedown {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub duration_in_hours: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub acknowledge_account_subjects: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub policies: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub severity_level: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strike_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strike_expires_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub email_content: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub email_subject: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleActionSchedulingConfig {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub execute_until: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleActionScheduledActionResults {
    pub succeeded: Vec<String>,
    pub failed: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleActionFailedScheduling {
    pub subject: String,
    pub error: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub error_code: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SearchReposParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub term: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub q: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SearchReposOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub repos: Vec<serde_json::Value>,
}
