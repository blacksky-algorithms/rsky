// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AddRuleInput {
    pub url: String,
    pub pattern: serde_json::Value,
    pub action: serde_json::Value,
    pub reason: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub source: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_by: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub id: i64,
    pub event_type: serde_json::Value,
    pub url: String,
    pub pattern: serde_json::Value,
    pub action: serde_json::Value,
    pub reason: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub source: std::option::Option<String>,
    pub created_by: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UrlRule {
    pub url: String,
    pub pattern: serde_json::Value,
    pub action: serde_json::Value,
    pub reason: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub source: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryEventsInput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub urls: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub pattern_type: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_direction: std::option::Option<String>,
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
pub struct QueryRulesInput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub urls: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub pattern_type: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub actions: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub reason: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub source: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_by: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_direction: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueryRulesOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub rules: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RemoveRuleInput {
    pub url: String,
    pub pattern: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub source: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_by: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncSourceInput {
    pub source: String,
    pub rules: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncSourceOutput {
    pub added: i64,
    pub updated: i64,
    pub removed: i64,
    pub events: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncSourceSourceRule {
    pub url: String,
    pub pattern: serde_json::Value,
    pub action: serde_json::Value,
    pub reason: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateRuleInput {
    pub url: String,
    pub pattern: serde_json::Value,
    pub action: serde_json::Value,
    pub reason: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub source: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub comment: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_by: std::option::Option<String>,
}
