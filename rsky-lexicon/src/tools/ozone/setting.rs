// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Option {
    pub key: String,
    pub did: String,
    pub value: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub description: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub updated_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub manager_role: std::option::Option<String>,
    pub scope: String,
    pub created_by: String,
    pub last_updated_by: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListOptionsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub scope: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub prefix: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub keys: std::option::Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListOptionsOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub options: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RemoveOptionsInput {
    pub keys: Vec<String>,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RemoveOptionsOutput {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpsertOptionInput {
    pub key: String,
    pub scope: String,
    pub value: serde_json::Value,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub description: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub manager_role: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpsertOptionOutput {
    pub option: serde_json::Value,
}
