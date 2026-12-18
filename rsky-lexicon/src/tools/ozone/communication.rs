// @generated from @atproto/ozone 0.10.9 lexicons (bluesky-social/atproto@57c85d5e).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CreateTemplateInput {
    pub name: String,
    pub content_markdown: String,
    pub subject: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub lang: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub created_by: std::option::Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TemplateView {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject: std::option::Option<String>,
    pub content_markdown: String,
    pub disabled: bool,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub lang: std::option::Option<String>,
    pub last_updated_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeleteTemplateInput {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ListTemplatesOutput {
    pub communication_templates: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UpdateTemplateInput {
    pub id: String,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub name: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub lang: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub content_markdown: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub subject: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub updated_by: std::option::Option<String>,
    #[serde(skip_serializing_if = "std::option::Option::is_none")]
    pub disabled: std::option::Option<bool>,
}
