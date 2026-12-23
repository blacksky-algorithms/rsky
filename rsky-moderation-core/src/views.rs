use crate::error::ModError;
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "$type")]
pub enum ModSubjectView {
    #[serde(rename = "com.atproto.admin.defs#repoRef")]
    RepoRef { did: String },
    #[serde(rename = "com.atproto.repo.strongRef")]
    StrongRef {
        uri: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cid: Option<String>,
    },
    #[serde(rename = "chat.bsky.convo.defs#messageRef", rename_all = "camelCase")]
    MessageRef {
        did: String,
        convo_id: String,
        message_id: String,
    },
    #[serde(rename = "chat.bsky.convo.defs#convoRef", rename_all = "camelCase")]
    ConvoRef { did: String, convo_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "$type")]
pub enum ModEventDetail {
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventTakedown",
        rename_all = "camelCase"
    )]
    Takedown {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        duration_in_hours: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        acknowledge_account_subjects: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policies: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        target_services: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        severity_level: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strike_count: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strike_expires_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        create_label_vals: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        negate_label_vals: Option<Vec<String>>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventReverseTakedown",
        rename_all = "camelCase"
    )]
    ReverseTakedown {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policies: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        severity_level: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strike_count: Option<i32>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventAcknowledge",
        rename_all = "camelCase"
    )]
    Acknowledge {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        acknowledge_account_subjects: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        create_label_vals: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        negate_label_vals: Option<Vec<String>>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventEscalate",
        rename_all = "camelCase"
    )]
    Escalate {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        create_label_vals: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        negate_label_vals: Option<Vec<String>>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventComment",
        rename_all = "camelCase"
    )]
    Comment {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sticky: Option<bool>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventLabel",
        rename_all = "camelCase"
    )]
    Label {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        duration_in_hours: Option<i32>,
        create_label_vals: Vec<String>,
        negate_label_vals: Vec<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventReport",
        rename_all = "camelCase"
    )]
    Report {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        is_reporter_muted: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        report_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        appeal_submitted_by: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        appeal_action_type: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        appeal_action_id: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        appeal_label: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventMute",
        rename_all = "camelCase"
    )]
    Mute {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        duration_in_hours: Option<i32>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventUnmute",
        rename_all = "camelCase"
    )]
    Unmute {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventMuteReporter",
        rename_all = "camelCase"
    )]
    MuteReporter {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        duration_in_hours: Option<i32>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventUnmuteReporter",
        rename_all = "camelCase"
    )]
    UnmuteReporter {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventEmail",
        rename_all = "camelCase"
    )]
    Email {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        subject_line: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        content: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        is_delivered: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policies: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        severity_level: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strike_count: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strike_expires_at: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventResolveAppeal",
        rename_all = "camelCase"
    )]
    ResolveAppeal {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventDivert",
        rename_all = "camelCase"
    )]
    Divert {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventTag",
        rename_all = "camelCase"
    )]
    Tag {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        add: Vec<String>,
        remove: Vec<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#modEventPriorityScore",
        rename_all = "camelCase"
    )]
    PriorityScore {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        score: i64,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#accountEvent",
        rename_all = "camelCase"
    )]
    Account {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        active: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        timestamp: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#identityEvent",
        rename_all = "camelCase"
    )]
    Identity {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timestamp: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        handle: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pds_host: Option<String>,
        tombstone: bool,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#recordEvent",
        rename_all = "camelCase"
    )]
    Record {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        op: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cid: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timestamp: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#ageAssuranceEvent",
        rename_all = "camelCase"
    )]
    AgeAssurance {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        access: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        created_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        attempt_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        init_ip: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        init_ua: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        complete_ip: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        complete_ua: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#ageAssuranceOverrideEvent",
        rename_all = "camelCase"
    )]
    AgeAssuranceOverride {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        access: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#ageAssurancePurgeEvent",
        rename_all = "camelCase"
    )]
    AgeAssurancePurge {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#revokeAccountCredentialsEvent",
        rename_all = "camelCase"
    )]
    RevokeAccountCredentials {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#scheduleTakedownEvent",
        rename_all = "camelCase"
    )]
    ScheduleTakedown {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        execute_at: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        execute_after: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        execute_until: Option<String>,
    },
    #[serde(
        rename = "tools.ozone.moderation.defs#cancelScheduledTakedownEvent",
        rename_all = "camelCase"
    )]
    CancelScheduledTakedown {
        #[serde(skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModTool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

/// Mirrors JavaScript's `Number.isSafeInteger`, under which `1.0` is the integer `1`.
fn safe_integer(n: &Number) -> Option<i64> {
    n.as_i64()
        .or_else(|| {
            n.as_f64()
                .filter(|f| n.is_f64() && f.fract() == 0.0 && f.abs() <= MAX_SAFE_INTEGER_F64)
                .map(|f| f as i64)
        })
        .filter(|i| (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(i))
}

fn is_lex_value(value: &Value) -> bool {
    match value {
        Value::Number(n) => safe_integer(n).is_some(),
        Value::Array(items) => items.iter().all(is_lex_value),
        Value::Object(map) => map.values().all(is_lex_value),
        Value::Null | Value::Bool(_) | Value::String(_) => true,
    }
}

fn sanitize_unsafe_integers(value: &Value) -> Value {
    match value {
        Value::Number(n) => {
            safe_integer(n).map_or_else(|| Value::String(n.to_string()), Value::from)
        }
        Value::Array(items) => items.iter().map(sanitize_unsafe_integers).collect(),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), sanitize_unsafe_integers(v)))
            .collect(),
        Value::Null | Value::Bool(_) | Value::String(_) => value.clone(),
    }
}

impl ModTool {
    pub fn parse_value(value: &Value) -> Result<Self, ModError> {
        let (name, meta) = Self::split(value)?;
        if let Some(meta) = meta {
            if !meta.is_object() {
                return Err(ModError::InvalidRequest(
                    "modTool.meta must be an object".to_owned(),
                ));
            }
            if !is_lex_value(meta) {
                return Err(ModError::InvalidRequest(
                    "modTool.meta numbers must be safe integers".to_owned(),
                ));
            }
        }
        Ok(Self {
            name,
            meta: meta.cloned(),
        })
    }

    /// Lenient counterpart of `parse_value` for rows that predate input validation.
    pub fn from_stored_value(value: &Value) -> Result<Self, ModError> {
        let (name, meta) = Self::split(value)?;
        Ok(Self {
            name,
            meta: meta.map(sanitize_unsafe_integers),
        })
    }

    fn split(value: &Value) -> Result<(String, Option<&Value>), ModError> {
        let obj = value
            .as_object()
            .ok_or_else(|| ModError::InvalidRequest("modTool must be an object".to_owned()))?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| ModError::InvalidRequest("modTool.name must be a string".to_owned()))?
            .to_owned();
        Ok((name, obj.get("meta").filter(|m| !m.is_null())))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModEventView<Id = i32> {
    pub id: Id,
    pub event: ModEventDetail,
    pub subject: ModSubjectView,
    pub subject_blob_cids: Vec<String>,
    pub created_by: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mod_tool: Option<ModTool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModEventViewDetail<E = ModEventView> {
    #[serde(flatten)]
    pub event_view: E,
    pub subject_blobs: Vec<BlobView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectStatusView {
    pub id: i64,
    pub subject: ModSubjectView,
    pub subject_blob_cids: Vec<String>,
    pub review_state: String,
    pub takendown: bool,
    pub created_at: String,
    pub updated_at: String,
    pub priority_score: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mute_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mute_reporting_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reviewed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reported_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_appealed_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspend_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appealed: Option<bool>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_assurance_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_assurance_updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_repo_handle: Option<String>,
}

pub const REPO_VIEW_DETAIL: &str = "tools.ozone.moderation.defs#repoViewDetail";
pub const RECORD_VIEW_DETAIL: &str = "tools.ozone.moderation.defs#recordViewDetail";
pub const RECORD_VIEW_NOT_FOUND: &str = "tools.ozone.moderation.defs#recordViewNotFound";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AtprotoBytesView {
    #[serde(rename = "$bytes")]
    pub bytes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LabelView {
    pub ver: i64,
    pub src: String,
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub val: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub neg: Option<bool>,
    pub cts: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig: Option<AtprotoBytesView>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoModerationView {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_status: Option<SubjectStatusView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobView {
    pub cid: String,
    pub mime_type: String,
    pub size: i64,
    pub created_at: String,
    pub moderation: RepoModerationView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoViewStub {
    pub did: String,
    pub handle: String,
    pub related_records: Vec<Value>,
    pub indexed_at: String,
    pub moderation: RepoModerationView,
}

/// `typ` is set only inside union lists, where the lexicon requires `$type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoViewDetail {
    #[serde(rename = "$type", skip_serializing_if = "Option::is_none")]
    pub typ: Option<&'static str>,
    pub did: String,
    pub handle: String,
    pub related_records: Vec<Value>,
    pub indexed_at: String,
    pub moderation: RepoModerationView,
    pub labels: Vec<LabelView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordViewDetail {
    #[serde(rename = "$type", skip_serializing_if = "Option::is_none")]
    pub typ: Option<&'static str>,
    pub uri: String,
    pub cid: String,
    pub value: Value,
    pub blobs: Vec<BlobView>,
    pub blob_cids: Vec<String>,
    pub indexed_at: String,
    pub moderation: RepoModerationView,
    pub repo: RepoViewStub,
    pub labels: Vec<LabelView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordViewNotFound {
    #[serde(rename = "$type")]
    pub typ: &'static str,
    pub uri: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn email_view_omits_is_delivered_when_none_and_serializes_when_some() {
        let none_ev = ModEventDetail::Email {
            comment: None,
            subject_line: Some("Notice".to_owned()),
            content: Some("Body".to_owned()),
            is_delivered: None,
            policies: None,
            severity_level: None,
            strike_count: None,
            strike_expires_at: None,
        };
        let v_none = serde_json::to_value(&none_ev).expect("serialize");
        assert!(v_none.get("isDelivered").is_none());

        let false_ev = ModEventDetail::Email {
            comment: None,
            subject_line: Some("Notice".to_owned()),
            content: Some("Body".to_owned()),
            is_delivered: Some(false),
            policies: None,
            severity_level: Some("sev-1".to_owned()),
            strike_count: Some(2),
            strike_expires_at: Some("2027-01-01T00:00:00.000Z".to_owned()),
        };
        let v_false = serde_json::to_value(&false_ev).expect("serialize");
        assert_eq!(v_false["isDelivered"], json!(false));
        assert_eq!(v_false["strikeCount"], json!(2));
        assert_eq!(v_false["severityLevel"], json!("sev-1"));
        assert_eq!(
            v_false["strikeExpiresAt"],
            json!("2027-01-01T00:00:00.000Z")
        );
    }

    #[test]
    fn status_view_always_serializes_tags_and_blob_cids_arrays() {
        let view = SubjectStatusView {
            id: 1,
            subject: ModSubjectView::RepoRef {
                did: "did:plc:abc".to_owned(),
            },
            subject_blob_cids: Vec::new(),
            review_state: "tools.ozone.moderation.defs#reviewOpen".to_owned(),
            takendown: false,
            created_at: "2026-01-01T00:00:00.000Z".to_owned(),
            updated_at: "2026-01-01T00:00:00.000Z".to_owned(),
            priority_score: 0,
            comment: None,
            mute_until: None,
            mute_reporting_until: None,
            last_reviewed_at: None,
            last_reviewed_by: None,
            last_reported_at: None,
            last_appealed_at: None,
            suspend_until: None,
            appealed: None,
            tags: Vec::new(),
            age_assurance_state: None,
            age_assurance_updated_by: None,
            subject_repo_handle: None,
        };
        let val = serde_json::to_value(view).expect("serialize");
        assert_eq!(val["tags"], json!([]));
        assert_eq!(val["subjectBlobCids"], json!([]));
    }

    #[test]
    fn message_ref_and_takedown_ack_serialize_to_ozone_wire_shape() {
        let view = ModEventView {
            id: 42,
            event: ModEventDetail::Takedown {
                comment: Some("bye".to_owned()),
                duration_in_hours: None,
                acknowledge_account_subjects: Some(true),
                policies: Some(vec!["spam".to_owned()]),
                target_services: None,
                severity_level: Some("high".to_owned()),
                strike_count: Some(3),
                strike_expires_at: None,
                create_label_vals: None,
                negate_label_vals: None,
            },
            subject: ModSubjectView::MessageRef {
                did: "did:plc:sender".to_owned(),
                convo_id: "convo-1".to_owned(),
                message_id: "msg-1".to_owned(),
            },
            subject_blob_cids: Vec::new(),
            created_by: "did:plc:mod".to_owned(),
            created_at: "2026-01-01T00:00:00.000Z".to_owned(),
            mod_tool: None,
        };
        let val = serde_json::to_value(&view).expect("serialize");
        assert!(val.get("modTool").is_none());
        assert_eq!(
            val["subject"]["$type"],
            json!("chat.bsky.convo.defs#messageRef")
        );
        assert_eq!(val["subject"]["convoId"], json!("convo-1"));
        assert_eq!(val["subject"]["messageId"], json!("msg-1"));
        assert_eq!(val["event"]["acknowledgeAccountSubjects"], json!(true));
        assert_eq!(val["event"]["strikeCount"], json!(3));

        let with_tool = ModEventView {
            mod_tool: Some(ModTool {
                name: "automod".to_owned(),
                meta: Some(json!({ "batchId": "b-1" })),
            }),
            ..view
        };
        let val = serde_json::to_value(&with_tool).expect("serialize");
        assert_eq!(
            val["modTool"],
            json!({ "name": "automod", "meta": { "batchId": "b-1" } })
        );
    }

    fn repo_stub() -> RepoViewStub {
        RepoViewStub {
            did: "did:plc:a".to_owned(),
            handle: "handle.invalid".to_owned(),
            related_records: Vec::new(),
            indexed_at: "2026-01-01T00:00:00.000Z".to_owned(),
            moderation: RepoModerationView::default(),
        }
    }

    #[test]
    fn detail_views_always_serialize_labels_and_gate_type() {
        let stub = repo_stub();
        let repo = RepoViewDetail {
            typ: None,
            did: stub.did.clone(),
            handle: stub.handle.clone(),
            related_records: Vec::new(),
            indexed_at: stub.indexed_at.clone(),
            moderation: RepoModerationView::default(),
            labels: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(&repo).expect("serialize"),
            json!({
                "did": "did:plc:a",
                "handle": "handle.invalid",
                "relatedRecords": [],
                "indexedAt": "2026-01-01T00:00:00.000Z",
                "moderation": {},
                "labels": [],
            })
        );
        let record = RecordViewDetail {
            typ: Some(RECORD_VIEW_DETAIL),
            uri: "at://did:plc:a/app.bsky.feed.post/1".to_owned(),
            cid: "bafy".to_owned(),
            value: json!({}),
            blobs: Vec::new(),
            blob_cids: Vec::new(),
            indexed_at: stub.indexed_at.clone(),
            moderation: RepoModerationView::default(),
            repo: stub,
            labels: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(&record).expect("serialize"),
            json!({
                "$type": "tools.ozone.moderation.defs#recordViewDetail",
                "uri": "at://did:plc:a/app.bsky.feed.post/1",
                "cid": "bafy",
                "value": {},
                "blobs": [],
                "blobCids": [],
                "indexedAt": "2026-01-01T00:00:00.000Z",
                "moderation": {},
                "repo": {
                    "did": "did:plc:a",
                    "handle": "handle.invalid",
                    "relatedRecords": [],
                    "indexedAt": "2026-01-01T00:00:00.000Z",
                    "moderation": {},
                },
                "labels": [],
            })
        );
    }

    fn assert_required_keys<T: Serialize>(view: &T, required: &[&str]) -> Value {
        let value = serde_json::to_value(view).expect("serialize");
        for key in required {
            assert!(value.get(key).is_some(), "missing required {key}: {value}");
        }
        value
    }

    #[test]
    fn minimal_views_serialize_every_lexicon_required_key() {
        let stub = repo_stub();
        assert_required_keys(
            &RepoViewDetail {
                typ: None,
                did: stub.did.clone(),
                handle: stub.handle.clone(),
                related_records: Vec::new(),
                indexed_at: stub.indexed_at.clone(),
                moderation: RepoModerationView::default(),
                labels: Vec::new(),
            },
            &["did", "handle", "relatedRecords", "indexedAt", "moderation"],
        );
        let blob = BlobView {
            cid: "bafk".to_owned(),
            mime_type: "image/png".to_owned(),
            size: 1,
            created_at: stub.indexed_at.clone(),
            moderation: RepoModerationView::default(),
        };
        assert_required_keys(&blob, &["cid", "mimeType", "size", "createdAt"]);
        let record = assert_required_keys(
            &RecordViewDetail {
                typ: None,
                uri: "at://did:plc:a/app.bsky.feed.post/1".to_owned(),
                cid: "bafy".to_owned(),
                value: json!({}),
                blobs: Vec::new(),
                blob_cids: Vec::new(),
                indexed_at: stub.indexed_at.clone(),
                moderation: RepoModerationView::default(),
                repo: stub,
                labels: Vec::new(),
            },
            &[
                "uri",
                "cid",
                "value",
                "blobs",
                "indexedAt",
                "moderation",
                "repo",
            ],
        );
        assert_eq!(record["blobs"], json!([]));
        let event_view = ModEventView {
            id: 1,
            event: ModEventDetail::CancelScheduledTakedown { comment: None },
            subject: ModSubjectView::RepoRef {
                did: "did:plc:a".to_owned(),
            },
            subject_blob_cids: Vec::new(),
            created_by: "did:plc:mod".to_owned(),
            created_at: "2026-01-01T00:00:00.000Z".to_owned(),
            mod_tool: None,
        };
        let base = ["id", "event", "subject", "createdBy", "createdAt"];
        assert_required_keys(&event_view, &base);
        assert_required_keys(&event_view, &["subjectBlobCids"]);
        let detail = ModEventViewDetail {
            event_view,
            subject_blobs: Vec::new(),
        };
        let detail = assert_required_keys(&detail, &base);
        assert_eq!(detail["subjectBlobs"], json!([]));
    }

    #[test]
    fn label_view_encodes_sig_and_omits_absent_fields() {
        let label = LabelView {
            ver: 1,
            src: "did:plc:l".to_owned(),
            uri: "did:plc:a".to_owned(),
            cid: None,
            val: "spam".to_owned(),
            neg: None,
            cts: "2026-01-01T00:00:00.000Z".to_owned(),
            exp: None,
            sig: Some(AtprotoBytesView {
                bytes: "AQID".to_owned(),
            }),
        };
        assert_eq!(
            serde_json::to_value(&label).expect("serialize"),
            json!({
                "ver": 1,
                "src": "did:plc:l",
                "uri": "did:plc:a",
                "val": "spam",
                "cts": "2026-01-01T00:00:00.000Z",
                "sig": { "$bytes": "AQID" },
            })
        );
    }

    #[test]
    fn mod_tool_parse_accepts_valid_and_normalizes_meta() {
        for raw in [
            json!({ "name": "automod" }),
            json!({ "name": "automod", "meta": null }),
        ] {
            let tool = ModTool::parse_value(&raw).expect("parse");
            assert_eq!(
                serde_json::to_value(&tool).expect("serialize"),
                json!({ "name": "automod" })
            );
        }
        let raw = json!({ "name": "automod", "meta": { "batchId": "b-1", "n": 2 } });
        let tool = ModTool::parse_value(&raw).expect("parse");
        assert_eq!(serde_json::to_value(&tool).expect("serialize"), raw);
    }

    #[test]
    fn mod_tool_parse_rejects_malformed_values() {
        for raw in [
            json!(null),
            json!("automod"),
            json!(["automod"]),
            json!({}),
            json!({ "name": null }),
            json!({ "name": 7 }),
            json!({ "name": "automod", "meta": "batch" }),
            json!({ "name": "automod", "meta": [1] }),
            json!({ "name": "automod", "meta": { "n": 1.5 } }),
            json!({ "name": "automod", "meta": { "a": [{ "n": 9_007_199_254_740_992_i64 }] } }),
            json!({ "name": "automod", "meta": { "n": -9_007_199_254_740_992_i64 } }),
            json!({ "name": "automod", "meta": { "n": u64::MAX } }),
        ] {
            assert!(
                matches!(ModTool::parse_value(&raw), Err(ModError::InvalidRequest(_))),
                "{raw} must be rejected"
            );
        }
    }

    #[test]
    fn mod_tool_parse_accepts_empty_name_and_safe_integer_bounds() {
        for raw in [
            json!({ "name": "" }),
            json!({ "name": "", "meta": {
                "max": 9_007_199_254_740_991_i64,
                "min": -9_007_199_254_740_991_i64,
                "nested": [true, null, "x", { "n": 1.0 }],
            } }),
        ] {
            let tool = ModTool::parse_value(&raw).expect("parse");
            assert_eq!(serde_json::to_value(&tool).expect("serialize"), raw);
        }
    }

    #[test]
    fn mod_tool_stored_value_sanitizes_unsafe_numbers_without_rejecting() {
        let stored = json!({ "name": "", "meta": {
            "safe": 9_007_199_254_740_991_i64,
            "over": 9_007_199_254_740_992_i64,
            "under": -9_007_199_254_740_992_i64,
            "unsigned": u64::MAX,
            "nested": [{ "float": 1.5, "integral": 2.0 }],
        } });
        let tool = ModTool::from_stored_value(&stored).expect("stored");
        assert_eq!(
            serde_json::to_value(&tool).expect("serialize"),
            json!({ "name": "", "meta": {
                "safe": 9_007_199_254_740_991_i64,
                "over": "9007199254740992",
                "under": "-9007199254740992",
                "unsigned": "18446744073709551615",
                "nested": [{ "float": "1.5", "integral": 2 }],
            } })
        );
        for meta in [json!("legacy"), json!([1, 2])] {
            let tool = ModTool::from_stored_value(&json!({ "name": "t", "meta": meta }))
                .expect("non-object meta");
            assert_eq!(tool.meta, Some(meta));
        }
        for raw in [json!("automod"), json!({}), json!({ "name": 7 })] {
            assert!(ModTool::from_stored_value(&raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn report_event_detail_serializes_optional_appeal_fields_only_when_present() {
        let bare = serde_json::to_value(ModEventDetail::Report {
            comment: None,
            is_reporter_muted: false,
            report_type: Some("com.atproto.moderation.defs#reasonSpam".to_owned()),
            appeal_submitted_by: None,
            appeal_action_type: None,
            appeal_action_id: None,
            appeal_label: None,
        })
        .expect("serialize bare");
        let obj = bare.as_object().expect("obj");
        assert!(!obj.contains_key("appealSubmittedBy"));
        assert!(!obj.contains_key("appealActionType"));
        assert!(!obj.contains_key("appealActionId"));
        assert!(!obj.contains_key("appealLabel"));

        let full = serde_json::to_value(ModEventDetail::Report {
            comment: Some("appeal".to_owned()),
            is_reporter_muted: false,
            report_type: Some("com.atproto.moderation.defs#reasonAppeal".to_owned()),
            appeal_submitted_by: Some("did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned()),
            appeal_action_type: Some("tools.ozone.moderation.defs#modEventLabel".to_owned()),
            appeal_action_id: Some(42),
            appeal_label: Some("spam".to_owned()),
        })
        .expect("serialize full");
        assert_eq!(
            full["appealSubmittedBy"],
            "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
        );
        assert_eq!(
            full["appealActionType"],
            "tools.ozone.moderation.defs#modEventLabel"
        );
        assert_eq!(full["appealActionId"], 42);
        assert_eq!(full["appealLabel"], "spam");
    }
}
