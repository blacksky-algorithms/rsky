// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AssignModeratorInput {
    pub queue_id: i64,
    pub did: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CreateQueueInput {
    pub name: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub collection: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reporter_tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub account_tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub description: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub recommended_policies: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub recommended_labels: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strict_access: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CreateQueueOutput {
    pub queue: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueueView {
    pub id: i64,
    pub name: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub collection: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reporter_tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub account_tags: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub description: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub recommended_policies: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub recommended_labels: std::option::Option<Vec<String>>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub deleted_at: std::option::Option<String>,
    pub stats: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strict_access: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueueStats {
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
pub struct AssignmentView {
    pub id: i64,
    pub did: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub moderator: std::option::Option<serde_json::Value>,
    pub queue: serde_json::Value,
    pub start_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub end_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteQueueInput {
    pub queue_id: i64,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub migrate_to_queue_id: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteQueueOutput {
    pub deleted: bool,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reports_migrated: std::option::Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetAssignmentsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub only_active: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub queue_ids: std::option::Option<Vec<i64>>,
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
pub struct ListQueuesParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub enabled: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_type: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub collection: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub report_types: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListQueuesOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub queues: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RouteReportsInput {
    pub start_report_id: i64,
    pub end_report_id: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RouteReportsOutput {
    pub assigned: i64,
    pub unmatched: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UnassignModeratorInput {
    pub queue_id: i64,
    pub did: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateQueueInput {
    pub queue_id: i64,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub name: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub enabled: std::option::Option<bool>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub description: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub recommended_policies: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub recommended_labels: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub strict_access: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateQueueOutput {
    pub queue: serde_json::Value,
}
