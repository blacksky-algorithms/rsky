//! Moderation, report, and label DTOs for `org.atgrp.*`.

pub const STATUS_OPEN: &str = "open";
pub const STATUS_ESCALATED: &str = "escalated";
pub const STATUS_RESOLVED: &str = "resolved";

pub const REASON_APPEAL: &str = "appeal";

/// The label value that takes a subject down.
pub const TAKEDOWN_LABEL: &str = "!takedown";

pub const LABEL_COLLECTION: &str = "com.atproto.label.record";

pub const REPORT_EVENT: &str = "org.atgrp.defs#reportEvent";
pub const STATUS_EVENT: &str = "org.atgrp.defs#statusEvent";
pub const LABEL_EVENT: &str = "org.atgrp.defs#labelEvent";
pub const EJECT_EVENT: &str = "org.atgrp.defs#ejectEvent";

/// `org.atgrp.defs#modSubjectView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModSubjectView {
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<super::common::ActorView>,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
    pub report_count: u64,
}

/// `org.atgrp.defs#moderationEvent`; `event` is one of the union's members,
/// carrying its `$type`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModerationEventView {
    pub id: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creator: Option<super::common::ActorView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub event: serde_json::Value,
}

/// `org.atgrp.internal.defs#modRecordView`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModRecordView {
    pub uri: String,
    pub cid: String,
    pub value: serde_json::Value,
    pub created_at: String,
    pub taken_down: bool,
}

/// `org.atgrp.createReport` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateReportInput {
    pub group: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub reason_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

/// `org.atgrp.createReport` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateReportOutput {
    pub id: String,
    pub created_at: String,
}

/// `org.atgrp.listModSubjects` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListModSubjectsParams {
    pub group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// `org.atgrp.listModSubjects` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListModSubjectsOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub subjects: Vec<ModSubjectView>,
}

/// `org.atgrp.getModSubjectHistory` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetModSubjectHistoryParams {
    pub group: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// `org.atgrp.getModSubjectHistory` output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetModSubjectHistoryOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub events: Vec<ModerationEventView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<ModRecordView>,
}

/// `org.atgrp.resolveModSubject` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveModSubjectInput {
    pub group: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `org.atgrp.internal.getModSubjectBlob` parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetModSubjectBlobParams {
    pub group: String,
    pub subject: String,
    pub cid: String,
}

/// `com.atproto.label.defs#labelValueDefinitionStrings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelLocale {
    pub lang: String,
    pub name: String,
    pub description: String,
}

/// `com.atproto.label.defs#labelValueDefinition`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelValueDefinition {
    pub identifier: String,
    pub severity: String,
    pub blurs: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_setting: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adult_only: Option<bool>,
    pub locales: Vec<LabelLocale>,
}

/// `org.atgrp.internal.putLabelDefinition` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutLabelDefinitionInput {
    pub group: String,
    pub label: String,
    pub name: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blurs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_setting: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adult_only: Option<bool>,
}

/// `org.atgrp.internal.deleteLabelDefinition` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteLabelDefinitionInput {
    pub group: String,
    pub label: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn views_match_the_lexicon() {
        let view = ModSubjectView {
            subject: "did:plc:s".into(),
            cid: None,
            actor: None,
            status: STATUS_OPEN.into(),
            created_at: "t".into(),
            updated_at: "u".into(),
            report_count: 2,
        };
        assert_eq!(
            serde_json::to_value(&view).unwrap(),
            json!({"subject": "did:plc:s", "status": "open", "createdAt": "t",
                   "updatedAt": "u", "reportCount": 2})
        );
        let event = ModerationEventView {
            id: "1".into(),
            created_at: "t".into(),
            created_by: None,
            creator: None,
            cid: None,
            event: json!({"$type": EJECT_EVENT}),
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            json!({"id": "1", "createdAt": "t", "event": {"$type": "org.atgrp.defs#ejectEvent"}})
        );
        let input: ResolveModSubjectInput =
            serde_json::from_value(json!({"group": "g", "subject": "s", "status": "resolved"}))
                .unwrap();
        assert_eq!(input.status, STATUS_RESOLVED);
        assert_eq!(
            [
                STATUS_ESCALATED,
                REASON_APPEAL,
                TAKEDOWN_LABEL,
                LABEL_COLLECTION
            ],
            [
                "escalated",
                "appeal",
                "!takedown",
                "com.atproto.label.record"
            ]
        );
        assert_eq!([REPORT_EVENT, STATUS_EVENT, LABEL_EVENT].len(), 3);
    }
}
