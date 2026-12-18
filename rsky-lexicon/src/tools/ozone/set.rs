// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AddValuesInput {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Set {
    pub name: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub description: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SetView {
    pub name: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub description: std::option::Option<String>,
    pub set_size: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteSetInput {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteSetOutput {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteValuesInput {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetValuesParams {
    pub name: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetValuesOutput {
    pub set: serde_json::Value,
    pub values: Vec<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QuerySetsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub name_prefix: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_by: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_direction: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QuerySetsOutput {
    pub sets: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
}
