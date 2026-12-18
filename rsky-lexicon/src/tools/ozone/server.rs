// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetCapabilitiesOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub notifications: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetCapabilitiesNotificationConfig {
    pub channels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetConfigOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub appview: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub pds: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub blob_divert: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub chat: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub viewer: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub verifier_did: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetConfigServiceConfig {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub url: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GetConfigViewerConfig {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub role: std::option::Option<String>,
}
