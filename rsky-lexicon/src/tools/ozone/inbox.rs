// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppealActionedSubjectInput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action: std::option::Option<serde_json::Value>,
    pub subject: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reason: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub mod_tool: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppealActionedSubjectActionRef {
    pub id: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppealActionedSubjectLabelRef {
    pub val: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppealActionedSubjectTakedownRef {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SubjectView {
    pub src: String,
    pub subject: serde_json::Value,
    pub enforcement: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appeal: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub available_actions: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub latest_action: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action_count: std::option::Option<i64>,
    pub created_at: String,
    pub updated_at: String,
    pub is_read: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EnforcementView {
    pub state: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub scope: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub expires_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub labels: std::option::Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppealView {
    pub state: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appealed_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub resolved_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub outcome: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appealable_until: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ActionView {
    pub id: i64,
    pub r#type: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub scope: std::option::Option<String>,
    pub created_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reversed_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub expires_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub labels: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub policies: std::option::Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PolicyView {
    pub key: String,
    pub display_name: String,
    pub link: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SubjectViewDetail {
    pub src: String,
    pub is_read: bool,
    pub subject: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub record: std::option::Option<serde_json::Value>,
    pub enforcement: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appeal: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub available_actions: std::option::Option<Vec<String>>,
    pub actions: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reports: std::option::Option<serde_json::Value>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReportsSummary {
    pub reason_types: Vec<String>,
    pub first_reported_on: String,
    pub last_reported_on: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
    pub id: i64,
    pub reason: String,
    pub target: serde_json::Value,
    pub is_read: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct NotificationPreferences {
    pub reports: bool,
    pub account: bool,
    pub labels: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReportRef {
    pub report_id: i64,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub status: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SubjectRef {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appeal_outcome: std::option::Option<String>,
    pub subject: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action_type: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action_id: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StandingRef {
    pub standing: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub previous_standing: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountStatusParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountStatusOutput {
    pub src: String,
    pub standing: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub expires_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetActionedSubjectParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
    pub subject: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetNotificationPreferencesParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetNotificationPreferencesOutput {
    pub preferences: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReportParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
    pub id: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReportOutput {
    pub report: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub resolution: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReportReportView {
    pub src: String,
    pub id: i64,
    pub reason_type: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reason: std::option::Option<String>,
    pub subject: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub record: std::option::Option<serde_json::Value>,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetReportResolutionView {
    pub outcome: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub action_taken: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub scope: std::option::Option<String>,
    pub resolved_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetUnreadCountParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub section: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetUnreadCountOutput {
    pub unread_counts: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetUnreadCountUnreadCounts {
    pub total: i64,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reports: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subjects: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub account_status: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListActionedSubjectsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub filter: std::option::Option<String>,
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
pub struct ListActionedSubjectsOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub subjects: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListNotificationsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub section: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reasons: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub unread_only: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListNotificationsOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub notifications: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListReportsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub did: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub filter: std::option::Option<String>,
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
pub struct ListReportsOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub reports: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListReportsReportView {
    pub src: String,
    pub id: i64,
    pub is_read: bool,
    pub reason_type: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reason: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub last_action_taken: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub scope: std::option::Option<String>,
    pub subject: serde_json::Value,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PutNotificationPreferencesInput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reports: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub account: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub labels: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PutNotificationPreferencesOutput {
    pub preferences: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSeenInput {
    pub sections: Vec<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub seen_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSeenOutput {
    pub seen_at: String,
}
