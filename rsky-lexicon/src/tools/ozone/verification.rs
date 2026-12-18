// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VerificationView {
    pub issuer: String,
    pub uri: String,
    pub subject: String,
    pub handle: String,
    pub display_name: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub revoke_reason: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub revoked_at: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub revoked_by: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_profile: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub issuer_profile: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject_repo: std::option::Option<serde_json::Value>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub issuer_repo: std::option::Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GrantVerificationsInput {
    pub verifications: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GrantVerificationsOutput {
    pub verifications: Vec<serde_json::Value>,
    pub failed_verifications: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GrantVerificationsVerificationInput {
    pub subject: String,
    pub handle: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_at: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GrantVerificationsGrantError {
    pub error: String,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListVerificationsParams {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub limit: std::option::Option<i64>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_after: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_before: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub issuers: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subjects: std::option::Option<Vec<String>>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub sort_direction: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub is_revoked: std::option::Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListVerificationsOutput {
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub cursor: std::option::Option<String>,
    pub verifications: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RevokeVerificationsInput {
    pub uris: Vec<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub revoke_reason: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RevokeVerificationsOutput {
    pub revoked_verifications: Vec<String>,
    pub failed_revocations: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RevokeVerificationsRevokeError {
    pub uri: String,
    pub error: String,
}
