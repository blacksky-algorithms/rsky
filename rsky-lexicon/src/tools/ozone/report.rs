// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AssignModeratorInput {
    pub report_id: i64,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_id: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_permanent: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CloseReportsInput {
    pub subject: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub include_all_owned: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub excluded_report_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub internal_note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_automated: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub meta: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CloseReportsOutput {
    pub closed_count: i64,
    pub report_ids: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CreateActivityInput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_id: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub event_id: std::option::Option<i64>,
    pub activity: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub internal_note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub public_note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_automated: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub meta: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CreateActivityOutput {
    pub activity: serde_json::Value,
}

pub const REASONAPPEAL: &str = "tools.ozone.report.defs#reasonAppeal";
pub const REASONOTHER: &str = "tools.ozone.report.defs#reasonOther";
pub const REASONVIOLENCEANIMAL: &str = "tools.ozone.report.defs#reasonViolenceAnimal";
pub const REASONVIOLENCETHREATS: &str = "tools.ozone.report.defs#reasonViolenceThreats";
pub const REASONVIOLENCEGRAPHICCONTENT: &str =
    "tools.ozone.report.defs#reasonViolenceGraphicContent";
pub const REASONVIOLENCEGLORIFICATION: &str = "tools.ozone.report.defs#reasonViolenceGlorification";
pub const REASONVIOLENCEEXTREMISTCONTENT: &str =
    "tools.ozone.report.defs#reasonViolenceExtremistContent";
pub const REASONVIOLENCETRAFFICKING: &str = "tools.ozone.report.defs#reasonViolenceTrafficking";
pub const REASONVIOLENCEOTHER: &str = "tools.ozone.report.defs#reasonViolenceOther";
pub const REASONSEXUALABUSECONTENT: &str = "tools.ozone.report.defs#reasonSexualAbuseContent";
pub const REASONSEXUALNCII: &str = "tools.ozone.report.defs#reasonSexualNCII";
pub const REASONSEXUALDEEPFAKE: &str = "tools.ozone.report.defs#reasonSexualDeepfake";
pub const REASONSEXUALANIMAL: &str = "tools.ozone.report.defs#reasonSexualAnimal";
pub const REASONSEXUALUNLABELED: &str = "tools.ozone.report.defs#reasonSexualUnlabeled";
pub const REASONSEXUALOTHER: &str = "tools.ozone.report.defs#reasonSexualOther";
pub const REASONCHILDSAFETYCSAM: &str = "tools.ozone.report.defs#reasonChildSafetyCSAM";
pub const REASONCHILDSAFETYGROOM: &str = "tools.ozone.report.defs#reasonChildSafetyGroom";
pub const REASONCHILDSAFETYPRIVACY: &str = "tools.ozone.report.defs#reasonChildSafetyPrivacy";
pub const REASONCHILDSAFETYHARASSMENT: &str = "tools.ozone.report.defs#reasonChildSafetyHarassment";
pub const REASONCHILDSAFETYOTHER: &str = "tools.ozone.report.defs#reasonChildSafetyOther";
pub const REASONHARASSMENTTROLL: &str = "tools.ozone.report.defs#reasonHarassmentTroll";
pub const REASONHARASSMENTTARGETED: &str = "tools.ozone.report.defs#reasonHarassmentTargeted";
pub const REASONHARASSMENTHATESPEECH: &str = "tools.ozone.report.defs#reasonHarassmentHateSpeech";
pub const REASONHARASSMENTDOXXING: &str = "tools.ozone.report.defs#reasonHarassmentDoxxing";
pub const REASONHARASSMENTOTHER: &str = "tools.ozone.report.defs#reasonHarassmentOther";
pub const REASONMISLEADINGBOT: &str = "tools.ozone.report.defs#reasonMisleadingBot";
pub const REASONMISLEADINGIMPERSONATION: &str =
    "tools.ozone.report.defs#reasonMisleadingImpersonation";
pub const REASONMISLEADINGSPAM: &str = "tools.ozone.report.defs#reasonMisleadingSpam";
pub const REASONMISLEADINGSCAM: &str = "tools.ozone.report.defs#reasonMisleadingScam";
pub const REASONMISLEADINGELECTIONS: &str = "tools.ozone.report.defs#reasonMisleadingElections";
pub const REASONMISLEADINGOTHER: &str = "tools.ozone.report.defs#reasonMisleadingOther";
pub const REASONRULESITESECURITY: &str = "tools.ozone.report.defs#reasonRuleSiteSecurity";
pub const REASONRULEPROHIBITEDSALES: &str = "tools.ozone.report.defs#reasonRuleProhibitedSales";
pub const REASONRULEBANEVASION: &str = "tools.ozone.report.defs#reasonRuleBanEvasion";
pub const REASONRULEOTHER: &str = "tools.ozone.report.defs#reasonRuleOther";
pub const REASONSELFHARMCONTENT: &str = "tools.ozone.report.defs#reasonSelfHarmContent";
pub const REASONSELFHARMED: &str = "tools.ozone.report.defs#reasonSelfHarmED";
pub const REASONSELFHARMSTUNTS: &str = "tools.ozone.report.defs#reasonSelfHarmStunts";
pub const REASONSELFHARMSUBSTANCES: &str = "tools.ozone.report.defs#reasonSelfHarmSubstances";
pub const REASONSELFHARMOTHER: &str = "tools.ozone.report.defs#reasonSelfHarmOther";
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReportAssignment {
    pub did: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub moderator: std::option::Option<serde_json::Value>,
    pub assigned_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReportView {
    pub id: i64,
    pub event_id: i64,
    pub status: String,
    pub subject: serde_json::Value,
    pub report_type: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub priority_level: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub priority_score: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub priority_target_minutes: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub resolution_time_sec: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub priority_target_met: std::option::Option<bool>,
    pub reported_by: String,
    pub reporter: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    pub created_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub updated_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queued_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action_event_ids: std::option::Option<Vec<i64>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub actions: std::option::Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action_note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_status: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub related_report_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub assignment: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_muted: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_automated: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueueActivity {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub previous_status: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentActivity {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub previous_status: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UnassignmentActivity {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub previous_status: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub next_status: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EscalationActivity {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub previous_status: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CloseActivity {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub previous_status: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReopenActivity {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub previous_status: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NoteActivity {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReportActivityView {
    pub id: i64,
    pub report_id: i64,
    pub activity: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub internal_note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub public_note: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub meta: std::option::Option<serde_json::Value>,
    pub is_automated: bool,
    pub created_by: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub moderator: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report: std::option::Option<serde_json::Value>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LiveStats {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub pending_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closure_target_overdue_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closure_target_met_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closure_target_missed_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closure_target_met_rate: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closed_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub actioned_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub acknowledged_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub escalated_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub inbound_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub label_action_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub tag_action_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub takedown_action_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub aht_duration_sec: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub aht_sample_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub resolution_duration_sec: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub resolution_sample_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action_rate: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub avg_handling_time_sec: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub avg_resolution_time_sec: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_updated: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HistoricalStats {
    pub date: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub computed_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub pending_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closure_target_overdue_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closure_target_met_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closure_target_missed_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closure_target_met_rate: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub closed_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub actioned_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub acknowledged_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub escalated_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub inbound_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub label_action_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub tag_action_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub takedown_action_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub aht_duration_sec: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub aht_sample_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub resolution_duration_sec: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub resolution_sample_count: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action_rate: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub avg_handling_time_sec: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub avg_resolution_time_sec: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentView {
    pub id: i64,
    pub did: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub moderator: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue: std::option::Option<serde_json::Value>,
    pub report_id: i64,
    pub start_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub end_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAssignmentsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub only_active: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_ids: std::option::Option<Vec<i64>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub dids: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAssignmentsOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub assignments: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetHistoricalStatsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_id: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub moderator_did: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub start_date: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub end_date: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetHistoricalStatsOutput {
    pub stats: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetLatestReportParams {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetLatestReportOutput {
    pub report: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetLiveStatsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_id: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub moderator_did: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_types: std::option::Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetLiveStatsOutput {
    pub stats: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReportParams {
    pub id: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListActivitiesParams {
    pub report_id: i64,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListActivitiesOutput {
    pub activities: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryActivitiesParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub activity_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_direction: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryActivitiesOutput {
    pub activities: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryReportsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_id: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_types: std::option::Option<Vec<String>>,
    pub status: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_type: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub collections: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reported_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reported_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_muted: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub assigned_to: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_field: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_direction: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryReportsOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub reports: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReassignQueueInput {
    pub report_id: i64,
    pub queue_id: i64,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReassignQueueOutput {
    pub report: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RefreshStatsInput {
    pub start_date: String,
    pub end_date: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_ids: std::option::Option<Vec<i64>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RefreshStatsOutput {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UnassignModeratorInput {
    pub report_id: i64,
}
