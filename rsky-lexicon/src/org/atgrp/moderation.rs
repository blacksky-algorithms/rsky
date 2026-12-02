//! Moderation, report, label, and ban DTOs for `org.atgrp.*`.

pub const STATUS_OPEN: &str = "open";
pub const STATUS_ESCALATED: &str = "escalated";
pub const STATUS_RESOLVED: &str = "resolved";

pub const REASON_APPEAL: &str = "appeal";

/// The label value that takes a subject down.
pub const TAKEDOWN_LABEL: &str = "!takedown";

pub const REPORT_EVENT: &str = "org.atgrp.defs#reportEvent";
pub const STATUS_EVENT: &str = "org.atgrp.defs#statusEvent";
pub const LABEL_EVENT: &str = "org.atgrp.defs#labelEvent";
pub const EJECT_EVENT: &str = "org.atgrp.defs#ejectEvent";
pub const BAN_EVENT: &str = "org.atgrp.internal.moderationDefs#banEvent";
pub const UNBAN_EVENT: &str = "org.atgrp.internal.moderationDefs#unbanEvent";

/// `org.atgrp.defs#modSubjectView`, with this host's takedown and appeal state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModSubjectView {
    pub subject: String,
    pub subject_type: String,
    pub status: String,
    pub takedown: bool,
    pub appealed: bool,
    pub report_count: u64,
    pub created_at: String,
    pub updated_at: String,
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
    pub event: serde_json::Value,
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
    pub takedown: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appealed: Option<bool>,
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
}

/// What `resolveModSubject` does beyond setting the status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResolveAction {
    #[default]
    Acknowledge,
    Label,
    Takedown,
    Restore,
    Ban,
    AppealResolve,
}

/// `org.atgrp.resolveModSubject` input; `action` and `label` are this
/// host's extension and default to acknowledging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolveModSubjectInput {
    pub group: String,
    pub subject: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default)]
    pub action: ResolveAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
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

/// `org.atgrp.internal.listLabelDefinitions` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListLabelDefinitionsOutput {
    pub definitions: Vec<LabelValueDefinition>,
}

/// `org.atgrp.internal.moderationDefs#labelerPolicyView`: the label values an
/// external labeler may apply in the group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelerPolicyView {
    pub labeler: String,
    pub allowed_vals: Vec<String>,
    pub created_at: String,
}

/// `org.atgrp.internal.putLabelerPolicy` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutLabelerPolicyInput {
    pub group: String,
    pub labeler: String,
    pub allowed_vals: Vec<String>,
}

/// `org.atgrp.internal.deleteLabelerPolicy` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteLabelerPolicyInput {
    pub group: String,
    pub labeler: String,
}

/// `org.atgrp.internal.applyLabel` input; `appliedBy` names an external
/// labeler, and is the group itself when absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyLabelInput {
    pub group: String,
    pub subject: String,
    pub val: String,
    #[serde(default)]
    pub neg: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_by: Option<String>,
}

/// `org.atgrp.internal.moderationDefs#labelView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelView {
    pub id: String,
    pub subject: String,
    pub val: String,
    pub neg: bool,
    pub applied_by: String,
    pub created_at: String,
}

/// `org.atgrp.internal.appealModSubject` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppealModSubjectInput {
    pub group: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `org.atgrp.internal.banMember` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BanMemberInput {
    pub group: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `org.atgrp.internal.unbanMember` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnbanMemberInput {
    pub group: String,
    pub subject: String,
}

/// `org.atgrp.internal.moderationDefs#banView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BanView {
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub banned_by: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `org.atgrp.internal.listBans` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListBansOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub bans: Vec<BanView>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn resolve_action_defaults_to_acknowledge() {
        let input: ResolveModSubjectInput = serde_json::from_value(
            json!({"group": "g", "subject": "did:plc:s", "status": "resolved"}),
        )
        .unwrap();
        assert_eq!(input.action, ResolveAction::Acknowledge);
        let input: ResolveModSubjectInput = serde_json::from_value(json!({
            "group": "g", "subject": "did:plc:s", "status": "resolved",
            "action": "appealResolve"
        }))
        .unwrap();
        assert_eq!(input.action, ResolveAction::AppealResolve);
    }

    #[test]
    fn views_serialize_in_camel_case() {
        let view = ModSubjectView {
            subject: "did:plc:s".into(),
            subject_type: "account".into(),
            status: STATUS_OPEN.into(),
            takedown: false,
            appealed: true,
            report_count: 2,
            created_at: "t".into(),
            updated_at: "u".into(),
        };
        assert_eq!(
            serde_json::to_value(&view).unwrap(),
            json!({"subject": "did:plc:s", "subjectType": "account", "status": "open",
                   "takedown": false, "appealed": true, "reportCount": 2,
                   "createdAt": "t", "updatedAt": "u"})
        );
        let label: ApplyLabelInput =
            serde_json::from_value(json!({"group": "g", "subject": "s", "val": "spam"})).unwrap();
        assert!(!label.neg && label.applied_by.is_none());
        let event = ModerationEventView {
            id: "1".into(),
            created_at: "t".into(),
            created_by: None,
            event: json!({"$type": EJECT_EVENT}),
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            json!({"id": "1", "createdAt": "t", "event": {"$type": "org.atgrp.defs#ejectEvent"}})
        );
        assert_eq!(
            [
                STATUS_ESCALATED,
                STATUS_RESOLVED,
                REASON_APPEAL,
                TAKEDOWN_LABEL
            ],
            ["escalated", "resolved", "appeal", "!takedown"]
        );
    }
}
