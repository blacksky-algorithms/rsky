use crate::cursor::{compare_nullable_keyset, SortDirection};
use crate::error::ModError;
use crate::plan::{OutboxItem, SpaceWritePlan};
use crate::subject::ModSubject;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::cmp::Ordering;

pub const EVT_REPORT: &str = "tools.ozone.moderation.defs#modEventReport";
pub const EVT_ESCALATE: &str = "tools.ozone.moderation.defs#modEventEscalate";
pub const EVT_ACKNOWLEDGE: &str = "tools.ozone.moderation.defs#modEventAcknowledge";
pub const EVT_COMMENT: &str = "tools.ozone.moderation.defs#modEventComment";
pub const EVT_TAG: &str = "tools.ozone.moderation.defs#modEventTag";
pub const EVT_MUTE: &str = "tools.ozone.moderation.defs#modEventMute";
pub const EVT_UNMUTE: &str = "tools.ozone.moderation.defs#modEventUnmute";
pub const EVT_RESOLVE_APPEAL: &str = "tools.ozone.moderation.defs#modEventResolveAppeal";
pub const EVT_TAKEDOWN: &str = "tools.ozone.moderation.defs#modEventTakedown";
pub const EVT_REVERSE_TAKEDOWN: &str = "tools.ozone.moderation.defs#modEventReverseTakedown";
pub const EVT_LABEL: &str = "tools.ozone.moderation.defs#modEventLabel";

pub const REVIEW_OPEN: &str = "tools.ozone.moderation.defs#reviewOpen";
pub const REVIEW_ESCALATED: &str = "tools.ozone.moderation.defs#reviewEscalated";
pub const REVIEW_CLOSED: &str = "tools.ozone.moderation.defs#reviewClosed";
pub const REVIEW_NONE: &str = "tools.ozone.moderation.defs#reviewNone";

pub const SPACE_LABEL_COLLECTION: &str = "com.atproto.label.record";
pub const TAKEDOWN_LABEL_VAL: &str = "!takedown";
pub const OUTBOX_OP_CREATE: &str = "create";
pub const OUTBOX_OP_PUT: &str = "put";
pub const OUTBOX_OP_DELETE: &str = "delete";
pub const OUTBOX_OP_APPVIEW_TAKEDOWN: &str = "appview_takedown";
pub const OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN: &str = "appview_reverse_takedown";

pub const SUBJECT_TYPE_RECORD: &str = "record";
pub const SUBJECT_TYPE_MEMBER: &str = "member";
pub const SUBJECT_TYPE_SPACE: &str = "space";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpaceSubjectType {
    Record,
    Member,
    Space,
}

impl SpaceSubjectType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Record => SUBJECT_TYPE_RECORD,
            Self::Member => SUBJECT_TYPE_MEMBER,
            Self::Space => SUBJECT_TYPE_SPACE,
        }
    }

    pub fn try_from_str(raw: &str) -> Result<Self, ModError> {
        match raw {
            SUBJECT_TYPE_RECORD => Ok(Self::Record),
            SUBJECT_TYPE_MEMBER => Ok(Self::Member),
            SUBJECT_TYPE_SPACE => Ok(Self::Space),
            other => Err(ModError::Internal(format!(
                "unknown space subject_type: {other}"
            ))),
        }
    }
}

const MAX_LABEL_VAL_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceStatusRecord {
    pub tenant_did: String,
    pub space_did: String,
    pub space_type: String,
    pub space_uri: String,
    pub subject_key: String,
    pub subject_type: String,
    pub author_did: String,
    pub record_cid: Option<String>,
    pub review_state: String,
    pub takendown: bool,
    pub appealed: Option<bool>,
    pub last_appealed_at: Option<String>,
    pub comment: Option<String>,
    pub mute_until: Option<String>,
    pub suspend_until: Option<String>,
    pub last_reported_at: Option<String>,
    pub last_reviewed_at: Option<String>,
    pub last_reviewed_by: Option<String>,
    pub report_count: i32,
    pub priority_score: i32,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceEventPlan {
    pub tenant_did: String,
    pub space_did: String,
    pub space_type: String,
    pub space_uri: String,
    pub subject_key: String,
    pub subject_type: String,
    pub author_did: String,
    pub record_cid: Option<String>,
    pub action: String,
    pub created_by: String,
    pub comment: Option<String>,
    pub meta: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceReportPlan {
    pub reporter_did: String,
    pub reason_type: String,
    pub reason: Option<String>,
    pub snapshot_json: Option<Value>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum SpaceBanOp {
    Ban {
        tenant_did: String,
        space_uri: String,
        member_did: String,
        banned_by: String,
        reason: Option<String>,
        expires_at: Option<String>,
        created_at: String,
    },
    Unban {
        tenant_did: String,
        space_uri: String,
        member_did: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceLabelRecord {
    #[serde(rename = "$type")]
    pub typ: String,
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub val: String,
    pub cts: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppViewRecordTakedownPayload {
    pub uri: String,
    pub cid: String,
    pub applied: bool,
}

struct SubjectParts {
    space_did: String,
    space_type: String,
    space_uri: String,
    subject_key: String,
    subject_type: &'static str,
    author_did: String,
    record_cid: Option<String>,
    label_uri: String,
    member_did: Option<String>,
}

fn subject_parts(subject: &ModSubject) -> Result<SubjectParts, ModError> {
    match subject {
        ModSubject::SpaceRecord {
            space,
            author,
            collection,
            rkey,
            cid,
        } => Ok(SubjectParts {
            space_did: space.space_did.clone(),
            space_type: space.space_type.clone(),
            space_uri: space.to_string(),
            subject_key: subject.canonical_key(),
            subject_type: SUBJECT_TYPE_RECORD,
            author_did: author.to_string(),
            record_cid: cid.clone(),
            label_uri: format!("{space}/{author}/{collection}/{rkey}"),
            member_did: None,
        }),
        ModSubject::SpaceMember { space, member } => Ok(SubjectParts {
            space_did: space.space_did.clone(),
            space_type: space.space_type.clone(),
            space_uri: space.to_string(),
            subject_key: subject.canonical_key(),
            subject_type: SUBJECT_TYPE_MEMBER,
            author_did: member.to_string(),
            record_cid: None,
            label_uri: member.to_string(),
            member_did: Some(member.to_string()),
        }),
        ModSubject::Space(space) => Ok(SubjectParts {
            space_did: space.space_did.clone(),
            space_type: space.space_type.clone(),
            space_uri: space.to_string(),
            subject_key: subject.canonical_key(),
            subject_type: SUBJECT_TYPE_SPACE,
            author_did: space.space_did.clone(),
            record_cid: None,
            label_uri: space.to_string(),
            member_did: None,
        }),
        ModSubject::Account(_)
        | ModSubject::PublicRecord { .. }
        | ModSubject::ChatMessage { .. } => Err(ModError::InvalidRequest(
            "space moderation requires a space subject".to_owned(),
        )),
    }
}

const BASE32_SORTABLE: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";

fn fnv1a64(parts: &[&str]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            hash ^= 0xff;
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        for byte in part.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

/// Pure, TID-shaped (13 chars, base32-sortable, top bit clear) record key so a
/// retried createRecord/deleteRecord always targets the same record.
pub fn deterministic_label_rkey(space_uri: &str, subject_key: &str, val: &str) -> String {
    let mut n = fnv1a64(&[space_uri, subject_key, val]) & 0x7fff_ffff_ffff_ffff;
    let mut out = [b'2'; 13];
    for slot in out.iter_mut().rev() {
        let idx = usize::try_from(n & 0x1f).unwrap_or(0);
        *slot = BASE32_SORTABLE.get(idx).copied().unwrap_or(b'2');
        n >>= 5;
    }
    out.iter().map(|b| char::from(*b)).collect()
}

fn parse_iso(now_iso: &str) -> Result<DateTime<Utc>, ModError> {
    DateTime::parse_from_rfc3339(now_iso)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| ModError::InvalidRequest(format!("invalid timestamp: {e}")))
}

fn iso_plus_hours(now_iso: &str, hours: i64) -> Result<String, ModError> {
    let now = parse_iso(now_iso)?;
    let delta = Duration::try_hours(hours)
        .ok_or_else(|| ModError::InvalidRequest("durationInHours out of range".to_owned()))?;
    let at = now
        .checked_add_signed(delta)
        .ok_or_else(|| ModError::InvalidRequest("durationInHours out of range".to_owned()))?;
    Ok(at.to_rfc3339_opts(SecondsFormat::Millis, true))
}

fn str_field(event: &Value, key: &str) -> Option<String> {
    event
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn duration_hours(
    event: &Value,
    required: bool,
    allow_zero: bool,
) -> Result<Option<i64>, ModError> {
    match event.get("durationInHours") {
        None | Some(Value::Null) if !required => Ok(None),
        None | Some(Value::Null) => Err(ModError::InvalidRequest(
            "durationInHours is required".to_owned(),
        )),
        Some(v) => {
            let hours = v.as_i64().ok_or_else(|| {
                ModError::InvalidRequest("durationInHours must be an integer".to_owned())
            })?;
            if hours < 0 || (!allow_zero && hours == 0) {
                return Err(ModError::InvalidRequest(
                    "durationInHours must be positive".to_owned(),
                ));
            }
            if i32::try_from(hours).is_err() {
                return Err(ModError::InvalidRequest(
                    "durationInHours out of range".to_owned(),
                ));
            }
            Ok(Some(hours))
        }
    }
}

fn string_list(event: &Value, key: &str) -> Result<Vec<String>, ModError> {
    let Some(raw) = event.get(key) else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let arr = raw
        .as_array()
        .ok_or_else(|| ModError::InvalidRequest(format!("{key} must be an array")))?;
    let mut out: Vec<String> = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| ModError::InvalidRequest(format!("{key} must contain strings")))?;
        if s.is_empty() || s.len() > MAX_LABEL_VAL_LEN {
            return Err(ModError::InvalidRequest(format!(
                "{key} contains an invalid value"
            )));
        }
        if !out.iter().any(|v| v == s) {
            out.push(s.to_owned());
        }
    }
    Ok(out)
}

fn is_appeal_reason(reason_type: &str) -> bool {
    crate::ozone_sm::is_appeal_report(Some(reason_type))
}

fn fresh_status(tenant_did: &str, parts: &SubjectParts, now_iso: &str) -> SpaceStatusRecord {
    SpaceStatusRecord {
        tenant_did: tenant_did.to_owned(),
        space_did: parts.space_did.clone(),
        space_type: parts.space_type.clone(),
        space_uri: parts.space_uri.clone(),
        subject_key: parts.subject_key.clone(),
        subject_type: parts.subject_type.to_owned(),
        author_did: parts.author_did.clone(),
        record_cid: parts.record_cid.clone(),
        review_state: REVIEW_NONE.to_owned(),
        takendown: false,
        appealed: None,
        last_appealed_at: None,
        comment: None,
        mute_until: None,
        suspend_until: None,
        last_reported_at: None,
        last_reviewed_at: None,
        last_reviewed_by: None,
        report_count: 0,
        priority_score: 0,
        tags: Vec::new(),
        created_at: now_iso.to_owned(),
        updated_at: now_iso.to_owned(),
    }
}

fn mark_reviewed(status: &mut SpaceStatusRecord, created_by: &str, now_iso: &str) {
    status.last_reviewed_at = Some(now_iso.to_owned());
    status.last_reviewed_by = Some(created_by.to_owned());
}

fn label_outbox_item(
    tenant_did: &str,
    parts: &SubjectParts,
    val: &str,
    op: &str,
    now_iso: &str,
    exp: Option<&str>,
) -> Result<OutboxItem, ModError> {
    let rkey = deterministic_label_rkey(&parts.space_uri, &parts.subject_key, val);
    let is_write = matches!(op, OUTBOX_OP_PUT | OUTBOX_OP_CREATE);
    let item_exp = if is_write {
        exp.map(ToOwned::to_owned)
    } else {
        None
    };
    let payload_json = if is_write {
        let record = serde_json::to_value(SpaceLabelRecord {
            typ: SPACE_LABEL_COLLECTION.to_owned(),
            uri: parts.label_uri.clone(),
            cid: parts.record_cid.clone().filter(|c| !c.is_empty()),
            val: val.to_owned(),
            cts: now_iso.to_owned(),
            exp: item_exp.clone(),
        })
        .map_err(|e| ModError::Internal(format!("label record encode failed: {e}")))?;
        json!({
            "space": parts.space_uri,
            "collection": SPACE_LABEL_COLLECTION,
            "rkey": rkey,
            "record": record,
        })
    } else {
        json!({
            "space": parts.space_uri,
            "collection": SPACE_LABEL_COLLECTION,
            "rkey": rkey,
        })
    };
    Ok(OutboxItem {
        tenant_did: tenant_did.to_owned(),
        space_uri: parts.space_uri.clone(),
        subject_key: parts.subject_key.clone(),
        val: val.to_owned(),
        rkey,
        op: op.to_owned(),
        payload_json,
        exp: item_exp,
    })
}

pub fn compute_space_transition(
    current: Option<&SpaceStatusRecord>,
    tenant_did: &str,
    subject: &ModSubject,
    event: &Value,
    created_by: &str,
    now_iso: &str,
) -> Result<SpaceWritePlan, ModError> {
    let parts = subject_parts(subject)?;
    parse_iso(now_iso)?;
    if let Some(cur) = current {
        if cur.tenant_did != tenant_did || cur.subject_key != parts.subject_key {
            return Err(ModError::Internal(
                "current status does not belong to this subject".to_owned(),
            ));
        }
    }
    let event_type = event
        .get("$type")
        .and_then(Value::as_str)
        .ok_or_else(|| ModError::InvalidRequest("unsupported event $type".to_owned()))?;
    let comment = str_field(event, "comment");

    let mut status = current
        .cloned()
        .unwrap_or_else(|| fresh_status(tenant_did, &parts, now_iso));
    if parts.record_cid.is_some() {
        status.record_cid.clone_from(&parts.record_cid);
    }
    status.updated_at = now_iso.to_owned();

    let mut meta = Map::new();
    let mut report: Option<SpaceReportPlan> = None;
    let mut outbox_items: Vec<OutboxItem> = Vec::new();
    let mut ban_op: Option<SpaceBanOp> = None;

    match event_type {
        EVT_REPORT => {
            let reason_type = str_field(event, "reportType")
                .ok_or_else(|| ModError::InvalidRequest("reportType is required".to_owned()))?;
            if is_appeal_reason(&reason_type) && current.is_some_and(|c| c.appealed == Some(true)) {
                return Err(ModError::ForbiddenCoded {
                    code: "AlreadyAppealed",
                    msg: "Awaiting decision on previous appeal".to_owned(),
                });
            }
            status.report_count = status.report_count.saturating_add(1);
            status.last_reported_at = Some(now_iso.to_owned());
            if is_appeal_reason(&reason_type) {
                status.appealed = Some(true);
                status.last_appealed_at = Some(now_iso.to_owned());
                status.review_state = REVIEW_ESCALATED.to_owned();
            } else if status.review_state != REVIEW_ESCALATED {
                status.review_state = REVIEW_OPEN.to_owned();
            }
            meta.insert("reportType".to_owned(), Value::String(reason_type.clone()));
            report = Some(SpaceReportPlan {
                reporter_did: created_by.to_owned(),
                reason_type,
                reason: comment.clone(),
                snapshot_json: None,
                created_at: now_iso.to_owned(),
            });
        }
        EVT_ESCALATE => {
            status.review_state = REVIEW_ESCALATED.to_owned();
            mark_reviewed(&mut status, created_by, now_iso);
        }
        EVT_ACKNOWLEDGE => {
            status.review_state = REVIEW_CLOSED.to_owned();
            mark_reviewed(&mut status, created_by, now_iso);
        }
        EVT_COMMENT => {
            mark_reviewed(&mut status, created_by, now_iso);
            let sticky = event.get("sticky").and_then(Value::as_bool);
            if let Some(s) = sticky {
                meta.insert("sticky".to_owned(), Value::Bool(s));
            }
            if sticky == Some(true) {
                status.comment.clone_from(&comment);
            }
        }
        EVT_TAG => {
            let add = string_list(event, "add")?;
            let remove = string_list(event, "remove")?;
            if add.is_empty() && remove.is_empty() {
                return Err(ModError::InvalidRequest(
                    "modEventTag requires add or remove".to_owned(),
                ));
            }
            status.tags = crate::ozone_sm::merge_tags(&status.tags, &add, &remove);
            meta.insert("add".to_owned(), json!(add));
            meta.insert("remove".to_owned(), json!(remove));
        }
        EVT_MUTE => {
            let raw_hours = duration_hours(event, true, true)?.unwrap_or(0);
            let effective_hours = if raw_hours == 0 {
                crate::ozone_sm::DEFAULT_MUTE_HOURS
            } else {
                raw_hours
            };
            status.mute_until = Some(iso_plus_hours(now_iso, effective_hours)?);
            mark_reviewed(&mut status, created_by, now_iso);
            if raw_hours > 0 {
                meta.insert("durationInHours".to_owned(), json!(raw_hours));
            }
        }
        EVT_UNMUTE => {
            status.mute_until = None;
            mark_reviewed(&mut status, created_by, now_iso);
        }
        EVT_RESOLVE_APPEAL => {
            status.appealed = Some(false);
        }
        EVT_TAKEDOWN => {
            if current.is_some_and(|c| c.takendown) {
                return Err(ModError::Conflict {
                    code: "InvalidRequest",
                    msg: "Subject is already taken down".to_owned(),
                });
            }
            let hours = duration_hours(event, false, true)?.filter(|d| *d > 0);
            if status.appealed == Some(true) {
                status.appealed = Some(false);
            }
            status.takendown = true;
            status.review_state = REVIEW_CLOSED.to_owned();
            status.suspend_until = match hours {
                Some(h) => Some(iso_plus_hours(now_iso, h)?),
                None => None,
            };
            mark_reviewed(&mut status, created_by, now_iso);
            if let Some(h) = hours {
                meta.insert("durationInHours".to_owned(), json!(h));
            }
            outbox_items.push(label_outbox_item(
                tenant_did,
                &parts,
                TAKEDOWN_LABEL_VAL,
                OUTBOX_OP_PUT,
                now_iso,
                None,
            )?);
            if let Some(member_did) = &parts.member_did {
                ban_op = Some(SpaceBanOp::Ban {
                    tenant_did: tenant_did.to_owned(),
                    space_uri: parts.space_uri.clone(),
                    member_did: member_did.clone(),
                    banned_by: created_by.to_owned(),
                    reason: comment.clone(),
                    expires_at: status.suspend_until.clone(),
                    created_at: now_iso.to_owned(),
                });
            }
        }
        EVT_REVERSE_TAKEDOWN => {
            if !current.is_some_and(|c| c.takendown) {
                return Err(ModError::Conflict {
                    code: "InvalidRequest",
                    msg: "Subject is not taken down".to_owned(),
                });
            }
            status.takendown = false;
            status.suspend_until = None;
            status.review_state = REVIEW_CLOSED.to_owned();
            mark_reviewed(&mut status, created_by, now_iso);
            outbox_items.push(label_outbox_item(
                tenant_did,
                &parts,
                TAKEDOWN_LABEL_VAL,
                OUTBOX_OP_DELETE,
                now_iso,
                None,
            )?);
            if let Some(member_did) = &parts.member_did {
                ban_op = Some(SpaceBanOp::Unban {
                    tenant_did: tenant_did.to_owned(),
                    space_uri: parts.space_uri.clone(),
                    member_did: member_did.clone(),
                });
            }
        }
        EVT_LABEL => {
            let create = string_list(event, "createLabelVals")?;
            let negate = string_list(event, "negateLabelVals")?;
            crate::ozone_sm::validate_labels(&create)?;
            crate::ozone_sm::validate_labels(&negate)?;
            if create.is_empty() && negate.is_empty() {
                return Err(ModError::InvalidRequest(
                    "modEventLabel requires createLabelVals or negateLabelVals".to_owned(),
                ));
            }
            if create.iter().any(|v| negate.contains(v)) {
                return Err(ModError::InvalidRequest(
                    "a label value cannot be both created and negated".to_owned(),
                ));
            }
            let hours = duration_hours(event, false, false)?;
            let exp = hours.map(|h| iso_plus_hours(now_iso, h)).transpose()?;
            for val in &create {
                outbox_items.push(label_outbox_item(
                    tenant_did,
                    &parts,
                    val,
                    OUTBOX_OP_PUT,
                    now_iso,
                    exp.as_deref(),
                )?);
            }
            for val in &negate {
                outbox_items.push(label_outbox_item(
                    tenant_did,
                    &parts,
                    val,
                    OUTBOX_OP_DELETE,
                    now_iso,
                    None,
                )?);
            }
            if let Some(h) = hours {
                meta.insert("durationInHours".to_owned(), json!(h));
            }
            meta.insert("createLabelVals".to_owned(), json!(create));
            meta.insert("negateLabelVals".to_owned(), json!(negate));
        }
        _ => {
            return Err(ModError::InvalidRequest(format!(
                "unsupported event $type for space subject: {event_type}"
            )))
        }
    }

    let event_plan = SpaceEventPlan {
        tenant_did: tenant_did.to_owned(),
        space_did: parts.space_did.clone(),
        space_type: parts.space_type.clone(),
        space_uri: parts.space_uri.clone(),
        subject_key: parts.subject_key.clone(),
        subject_type: parts.subject_type.to_owned(),
        author_did: parts.author_did.clone(),
        record_cid: parts.record_cid.clone(),
        action: event_type.to_owned(),
        created_by: created_by.to_owned(),
        comment,
        meta: Value::Object(meta),
        created_at: now_iso.to_owned(),
    };

    Ok(SpaceWritePlan {
        event: Some(event_plan),
        next_status: Some(status),
        report,
        outbox_items,
        ban_op,
    })
}

pub fn attach_report_snapshot(plan: &mut SpaceWritePlan, snapshot: Value) -> Result<(), ModError> {
    let Some(report) = plan.report.as_mut() else {
        return Err(ModError::Internal(
            "plan has no report to attach a snapshot to".to_owned(),
        ));
    };
    report.snapshot_json = Some(snapshot);
    Ok(())
}

pub fn appview_record_takedown_outbox_item(
    tenant_did: &str,
    subject: &ModSubject,
    fallback_cid: Option<&str>,
    applied: bool,
) -> Result<Option<OutboxItem>, ModError> {
    let ModSubject::SpaceRecord {
        space,
        author,
        collection,
        rkey,
        cid,
    } = subject
    else {
        return Ok(None);
    };
    let Some(resolved_cid) = cid
        .as_deref()
        .filter(|c| !c.is_empty())
        .or_else(|| fallback_cid.filter(|c| !c.is_empty()))
    else {
        return Ok(None);
    };
    let space_uri = space.to_string();
    let subject_key = subject.canonical_key();
    let uri = format!("{space_uri}/{author}/{collection}/{rkey}");
    let op = if applied {
        OUTBOX_OP_APPVIEW_TAKEDOWN
    } else {
        OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN
    };
    let payload_json = serde_json::to_value(AppViewRecordTakedownPayload {
        uri,
        cid: resolved_cid.to_owned(),
        applied,
    })
    .map_err(|e| ModError::Internal(format!("appview takedown payload encode failed: {e}")))?;
    Ok(Some(OutboxItem {
        tenant_did: tenant_did.to_owned(),
        space_uri: space_uri.clone(),
        subject_key: subject_key.clone(),
        val: TAKEDOWN_LABEL_VAL.to_owned(),
        rkey: deterministic_label_rkey(&space_uri, &subject_key, TAKEDOWN_LABEL_VAL),
        op: op.to_owned(),
        payload_json,
        exp: None,
    }))
}

pub fn append_appview_record_takedown(
    plan: &mut SpaceWritePlan,
    tenant_did: &str,
    subject: &ModSubject,
    event_type: &str,
) -> Result<(), ModError> {
    let applied = match event_type {
        EVT_TAKEDOWN => true,
        EVT_REVERSE_TAKEDOWN => false,
        _ => return Ok(()),
    };
    let fallback_cid = plan
        .next_status
        .as_ref()
        .and_then(|s| s.record_cid.as_deref());
    if let Some(item) =
        appview_record_takedown_outbox_item(tenant_did, subject, fallback_cid, applied)?
    {
        plan.outbox_items.push(item);
    }
    Ok(())
}

/// Sort key equivalent to SQL `ORDER BY primary <dir> NULLS LAST, id <dir>`,
/// expressed as an ascending `Ord`.
///
/// Invariant: `primary` is a canonical `YYYY-MM-DDTHH:MM:SS.sssZ` UTC
/// timestamp. That form is fixed-width with most-significant fields first, so
/// byte order is exactly chronological order and matches SQL `COLLATE "C"`.
/// Offsets or other sub-second precisions would break the merge order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NullsLastKey {
    pub direction: SortDirection,
    pub primary: Option<String>,
    pub id: i64,
}

impl Ord for NullsLastKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.direction.cmp(&other.direction).then_with(|| {
            compare_nullable_keyset(
                self.primary.as_deref(),
                self.id,
                other.primary.as_deref(),
                other.id,
                self.direction,
            )
        })
    }
}

impl PartialOrd for NullsLastKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Stateless 2-way keyset merge. Both inputs must already be sorted ascending
/// by `key` and hold at most `limit + 1` rows past the same cursor. Returns the
/// first `limit` merged rows and whether more rows exist.
pub fn merge_sorted_pages<T, K, F>(
    public_items: Vec<T>,
    space_items: Vec<T>,
    limit: usize,
    key: F,
) -> (Vec<T>, bool)
where
    K: Ord,
    F: Fn(&T) -> K,
{
    let total = public_items.len().saturating_add(space_items.len());
    let mut out: Vec<T> = Vec::with_capacity(limit.min(total));
    let mut left = public_items.into_iter().peekable();
    let mut right = space_items.into_iter().peekable();
    while out.len() < limit {
        let take_left = match (left.peek(), right.peek()) {
            (Some(a), Some(b)) => key(a) <= key(b),
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        let next = if take_left { left.next() } else { right.next() };
        match next {
            Some(item) => out.push(item),
            None => break,
        }
    }
    let has_more = left.peek().is_some() || right.peek().is_some();
    (out, has_more)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subject::{Did, Nsid, RecordKey, SpaceRef};

    const NOW: &str = "2026-12-18T12:00:00.000Z";
    const TENANT: &str = "did:plc:labelerlabelerlabeler00";

    fn space() -> SpaceRef {
        SpaceRef {
            space_did: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            space_type: "app.bsky.feed.post".to_owned(),
            skey: "skey1".to_owned(),
        }
    }

    fn record() -> ModSubject {
        ModSubject::SpaceRecord {
            space: space(),
            author: Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did"),
            collection: Nsid::parse("app.bsky.feed.post").expect("nsid"),
            rkey: RecordKey::parse("3k2yihcrp6f2c").expect("rkey"),
            cid: Some("bafyreiabc".to_owned()),
        }
    }

    fn member() -> ModSubject {
        ModSubject::SpaceMember {
            space: space(),
            member: Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did"),
        }
    }

    fn status_of(plan: &SpaceWritePlan) -> SpaceStatusRecord {
        plan.next_status.clone().expect("status")
    }

    #[test]
    fn rkey_is_deterministic_and_tid_shaped() {
        let a = deterministic_label_rkey("at:space/x/y/z", "k", "!takedown");
        let b = deterministic_label_rkey("at:space/x/y/z", "k", "!takedown");
        let c = deterministic_label_rkey("at:space/x/y/z", "k", "spam");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 13);
        let first = a.chars().next().expect("first");
        assert!("234567abcdefghij".contains(first));
        assert!(a
            .chars()
            .all(|ch| "234567abcdefghijklmnopqrstuvwxyz".contains(ch)));
        RecordKey::parse(a).expect("valid rkey");
    }

    #[test]
    fn report_then_appeal() {
        let p = compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_REPORT, "reportType": "com.atproto.moderation.defs#reasonSpam", "comment": "c"}),
            "did:plc:reporter",
            NOW,
        )
        .expect("plan");
        let s = status_of(&p);
        assert_eq!(s.review_state, REVIEW_OPEN);
        assert_eq!(s.report_count, 1);
        assert!(p.report.is_some());
        assert!(p.outbox_items.is_empty());

        let p2 = compute_space_transition(
            Some(&s),
            TENANT,
            &record(),
            &json!({"$type": EVT_REPORT, "reportType": "com.atproto.moderation.defs#reasonAppeal"}),
            "did:plc:author",
            NOW,
        )
        .expect("plan");
        let s2 = status_of(&p2);
        assert_eq!(s2.appealed, Some(true));
        assert_eq!(s2.last_appealed_at.as_deref(), Some(NOW));
        assert_eq!(s2.review_state, REVIEW_ESCALATED);
        assert_eq!(s2.report_count, 2);

        let p3 = compute_space_transition(
            Some(&s2),
            TENANT,
            &record(),
            &json!({"$type": EVT_RESOLVE_APPEAL}),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        assert_eq!(status_of(&p3).appealed, Some(false));
    }

    #[test]
    fn takedown_member_bans_and_enqueues() {
        let p = compute_space_transition(
            None,
            TENANT,
            &member(),
            &json!({"$type": EVT_TAKEDOWN, "durationInHours": 24}),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        let s = status_of(&p);
        assert!(s.takendown);
        assert_eq!(s.suspend_until.as_deref(), Some("2026-12-19T12:00:00.000Z"));
        assert_eq!(p.outbox_items.len(), 1);
        assert_eq!(p.outbox_items[0].val, TAKEDOWN_LABEL_VAL);
        assert_eq!(p.outbox_items[0].op, OUTBOX_OP_PUT);
        let ban = p.ban_op.clone().expect("ban");
        assert!(matches!(ban, SpaceBanOp::Ban { .. }));

        let r = compute_space_transition(
            Some(&s),
            TENANT,
            &member(),
            &json!({"$type": EVT_REVERSE_TAKEDOWN}),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        assert!(!status_of(&r).takendown);
        assert_eq!(r.outbox_items[0].op, OUTBOX_OP_DELETE);
        assert_eq!(r.outbox_items[0].rkey, p.outbox_items[0].rkey);
        let unban = r.ban_op.clone().expect("ban");
        assert!(matches!(unban, SpaceBanOp::Unban { .. }));
    }

    #[test]
    fn label_record_matches_lexicon_shape() {
        let with_cid = |raw: Option<&str>| {
            let mut subject = record();
            if let ModSubject::SpaceRecord { cid, .. } = &mut subject {
                *cid = raw.map(ToOwned::to_owned);
            }
            subject
        };
        for (subject, expected_cid) in [
            (with_cid(Some("bafyreiabc")), Some("bafyreiabc")),
            (with_cid(Some("")), None),
            (with_cid(None), None),
            (member(), None),
        ] {
            let plan = compute_space_transition(
                None,
                TENANT,
                &subject,
                &json!({"$type": EVT_LABEL, "createLabelVals": ["spam"]}),
                "did:plc:mod",
                NOW,
            )
            .expect("plan");
            assert_eq!(plan.outbox_items[0].op, OUTBOX_OP_PUT);
            let raw = plan.outbox_items[0].payload_json["record"].clone();
            let obj = raw.as_object().expect("record object");
            for key in ["$type", "uri", "val", "cts"] {
                assert!(obj.contains_key(key), "missing {key}: {raw}");
            }
            assert!(!obj.contains_key("subject"));
            assert_eq!(obj.contains_key("cid"), expected_cid.is_some());
            let typed: SpaceLabelRecord = serde_json::from_value(raw.clone()).expect("typed");
            assert_eq!(typed.typ, SPACE_LABEL_COLLECTION);
            assert_eq!(typed.cid.as_deref(), expected_cid);
            assert_eq!(serde_json::to_value(&typed).expect("serialize"), raw);
        }
        assert!(serde_json::from_value::<SpaceLabelRecord>(json!({
            "$type": SPACE_LABEL_COLLECTION,
            "uri": "did:plc:a",
            "val": "spam",
            "cts": NOW,
            "subject": { "uri": "did:plc:a" },
        }))
        .is_err());
    }

    #[test]
    fn label_tag_mute_events() {
        let p = compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_LABEL, "createLabelVals": ["spam"], "negateLabelVals": ["nsfw"]}),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        assert_eq!(p.outbox_items.len(), 2);
        assert!(compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_LABEL, "createLabelVals": ["x"], "negateLabelVals": ["x"]}),
            "did:plc:mod",
            NOW,
        )
        .is_err());

        let t = compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_TAG, "add": ["a", "b"], "remove": []}),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        let ts = status_of(&t);
        assert_eq!(ts.tags, vec!["a".to_owned(), "b".to_owned()]);
        let t2 = compute_space_transition(
            Some(&ts),
            TENANT,
            &record(),
            &json!({"$type": EVT_TAG, "remove": ["a"]}),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        assert_eq!(status_of(&t2).tags, vec!["b".to_owned()]);

        let m = compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_MUTE, "durationInHours": 2}),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        let ms = status_of(&m);
        assert_eq!(ms.mute_until.as_deref(), Some("2026-12-18T14:00:00.000Z"));
        let u = compute_space_transition(
            Some(&ms),
            TENANT,
            &record(),
            &json!({"$type": EVT_UNMUTE}),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        assert!(status_of(&u).mute_until.is_none());

        for ty in [EVT_ESCALATE, EVT_ACKNOWLEDGE] {
            compute_space_transition(None, TENANT, &record(), &json!({"$type": ty}), "m", NOW)
                .expect("plan");
        }
        let empty_comment = compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_COMMENT}),
            "m",
            NOW,
        )
        .expect("empty comment allowed");
        assert_eq!(
            status_of(&empty_comment).last_reviewed_by.as_deref(),
            Some("m")
        );
        assert!(compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_MUTE}),
            "m",
            NOW,
        )
        .is_err());
    }

    #[test]
    fn timed_space_label_sets_exp_and_validates_duration() {
        let p = compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({
                "$type": EVT_LABEL,
                "createLabelVals": ["nudity"],
                "negateLabelVals": ["spam"],
                "durationInHours": 24,
            }),
            "did:plc:mod",
            NOW,
        )
        .expect("plan");
        assert_eq!(p.outbox_items.len(), 2);
        let created = &p.outbox_items[0];
        let negated = &p.outbox_items[1];
        assert_eq!(created.exp.as_deref(), Some("2026-12-19T12:00:00.000Z"));
        assert_eq!(
            created.payload_json["record"]["exp"].as_str(),
            Some("2026-12-19T12:00:00.000Z")
        );
        let typed: SpaceLabelRecord =
            serde_json::from_value(created.payload_json["record"].clone()).expect("typed");
        assert_eq!(typed.exp.as_deref(), Some("2026-12-19T12:00:00.000Z"));
        assert_eq!(negated.exp, None);
        assert_eq!(
            p.event.as_ref().expect("event").meta["durationInHours"],
            json!(24)
        );

        let perm = compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_LABEL, "createLabelVals": ["spam"]}),
            "did:plc:mod",
            NOW,
        )
        .expect("perm plan");
        assert_eq!(perm.outbox_items[0].exp, None);
        assert!(perm.outbox_items[0].payload_json["record"]
            .get("exp")
            .is_none());

        for bad in [json!(0), json!(-1), json!("24"), json!(i64::MAX)] {
            assert!(
                compute_space_transition(
                    None,
                    TENANT,
                    &record(),
                    &json!({"$type": EVT_LABEL, "createLabelVals": ["spam"], "durationInHours": bad}),
                    "did:plc:mod",
                    NOW,
                )
                .is_err(),
                "expected invalid duration for {bad}"
            );
        }
    }

    #[test]
    fn appeal_detection_matches_exact_two_nsids() {
        for valid in [
            "com.atproto.moderation.defs#reasonAppeal",
            "tools.ozone.report.defs#reasonAppeal",
        ] {
            let p = compute_space_transition(
                None,
                TENANT,
                &record(),
                &json!({"$type": EVT_REPORT, "reportType": valid}),
                "did:plc:author",
                NOW,
            )
            .expect("plan");
            let s = status_of(&p);
            assert_eq!(s.appealed, Some(true), "{valid} must appeal");
            assert_eq!(s.last_appealed_at.as_deref(), Some(NOW));
            assert_eq!(s.review_state, REVIEW_ESCALATED);
        }
        let custom = compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": EVT_REPORT, "reportType": "com.anything.custom#reasonAppeal"}),
            "did:plc:author",
            NOW,
        )
        .expect("plan");
        let s = status_of(&custom);
        assert_eq!(s.appealed, None);
        assert_eq!(s.last_appealed_at, None);
        assert_eq!(s.review_state, REVIEW_OPEN);
    }

    #[test]
    fn rejects_public_subjects_and_unknown_events() {
        let acct = ModSubject::Account(Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("d"));
        assert!(compute_space_transition(
            None,
            TENANT,
            &acct,
            &json!({"$type": EVT_ESCALATE}),
            "m",
            NOW
        )
        .is_err());
        assert!(compute_space_transition(
            None,
            TENANT,
            &record(),
            &json!({"$type": "tools.ozone.moderation.defs#modEventEmail"}),
            "m",
            NOW
        )
        .is_err());
    }

    #[test]
    fn merge_matches_full_sort_across_zero_and_nulls() {
        let key = |r: &(Option<&'static str>, i64)| NullsLastKey {
            direction: SortDirection::Desc,
            primary: r.0.map(ToOwned::to_owned),
            id: r.1,
        };
        let mut public = vec![(Some("b"), 5), (Some("a"), 3), (None, 9), (None, 1)];
        let mut space = vec![(Some("b"), -1), (Some("c"), -4), (None, -2)];
        public.sort_by_key(key);
        space.sort_by_key(key);
        let mut all: Vec<_> = public.iter().chain(space.iter()).copied().collect();
        all.sort_by_key(key);
        let (page, more) = merge_sorted_pages(public.clone(), space.clone(), 4, key);
        assert_eq!(page, all[..4].to_vec());
        assert!(more);
        let (page, more) = merge_sorted_pages(public, space, 10, key);
        assert_eq!(page, all);
        assert!(!more);
    }

    #[test]
    fn nulls_last_key_orders_both_directions() {
        const T1: &str = "2026-01-01T00:00:01.000Z";
        const T2: &str = "2026-01-01T00:00:02.000Z";
        let rows = [
            (None, 7),
            (Some(T1), -2),
            (Some(T2), 4),
            (None, -5),
            (Some(T1), 3),
            (Some(T2), -9),
        ];
        let expected_asc = [
            (Some(T1), -2),
            (Some(T1), 3),
            (Some(T2), -9),
            (Some(T2), 4),
            (None, -5),
            (None, 7),
        ];
        let expected_desc = [
            (Some(T2), 4),
            (Some(T2), -9),
            (Some(T1), 3),
            (Some(T1), -2),
            (None, 7),
            (None, -5),
        ];
        for (direction, expected) in [
            (SortDirection::Asc, expected_asc),
            (SortDirection::Desc, expected_desc),
        ] {
            let key = |r: &(Option<&'static str>, i64)| NullsLastKey {
                direction,
                primary: r.0.map(ToOwned::to_owned),
                id: r.1,
            };
            let mut all = rows;
            all.sort_by_key(key);
            assert_eq!(all, expected, "{direction:?}");

            let (public, space): (Vec<_>, Vec<_>) = expected.iter().partition(|r| r.1 > 0);
            for limit in 0..=rows.len() {
                let (page, more) = merge_sorted_pages(public.clone(), space.clone(), limit, key);
                assert_eq!(page, expected[..limit], "{direction:?} limit={limit}");
                assert_eq!(more, limit < rows.len());
            }
        }
    }

    #[test]
    fn cross_machine_parity_with_ozone_sm() {
        use crate::ozone_sm::compute_transition;

        let did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
        let path = "app.bsky.feed.post/3k2yihcrp6f2c";
        let cid = Some("bafyreiabc");
        let rec = record();

        // 1. modEventLabel must not auto-close review or set last_reviewed_at
        let pub_rep = compute_transition(
            None,
            did,
            path,
            cid,
            &json!({"$type": EVT_REPORT, "reportType": "com.atproto.moderation.defs#reasonSpam"}),
            "did:plc:rep",
            NOW,
        )
        .expect("pub rep");
        let spc_rep = compute_space_transition(
            None,
            TENANT,
            &rec,
            &json!({"$type": EVT_REPORT, "reportType": "com.atproto.moderation.defs#reasonSpam"}),
            "did:plc:rep",
            NOW,
        )
        .expect("spc rep");
        let spc_rep_s = status_of(&spc_rep);

        let label_ev = json!({"$type": EVT_LABEL, "createLabelVals": ["spam"]});
        let pub_lbl = compute_transition(
            Some(&pub_rep.next_status),
            did,
            path,
            cid,
            &label_ev,
            "did:plc:mod",
            NOW,
        )
        .expect("pub lbl");
        let spc_lbl = compute_space_transition(
            Some(&spc_rep_s),
            TENANT,
            &rec,
            &label_ev,
            "did:plc:mod",
            NOW,
        )
        .expect("spc lbl");
        let spc_lbl_s = status_of(&spc_lbl);
        assert_eq!(
            spc_lbl_s.review_state,
            pub_lbl.next_status.review_state.as_str()
        );
        assert_eq!(
            spc_lbl_s.last_reviewed_at,
            pub_lbl.next_status.last_reviewed_at
        );

        // 2. modEventTag add+remove of same tag: remove wins (add before remove)
        let tag_ev = json!({"$type": EVT_TAG, "add": ["x", "y"], "remove": ["x"]});
        let pub_tag =
            compute_transition(None, did, path, cid, &tag_ev, "did:plc:mod", NOW).expect("pub tag");
        let spc_tag = compute_space_transition(None, TENANT, &rec, &tag_ev, "did:plc:mod", NOW)
            .expect("spc tag");
        assert_eq!(
            status_of(&spc_tag).tags,
            pub_tag.next_status.tags.unwrap_or_default()
        );

        // 3. modEventComment (including empty body), modEventMute, modEventUnmute mark_reviewed
        for ev in [
            json!({"$type": EVT_COMMENT}),
            json!({"$type": EVT_COMMENT, "comment": "hi", "sticky": true}),
            json!({"$type": EVT_MUTE, "durationInHours": 0}),
            json!({"$type": EVT_UNMUTE}),
        ] {
            let p_res =
                compute_transition(None, did, path, cid, &ev, "did:plc:mod", NOW).expect("pub ok");
            let s_res = compute_space_transition(None, TENANT, &rec, &ev, "did:plc:mod", NOW)
                .expect("spc ok");
            let s = status_of(&s_res);
            assert_eq!(
                s.last_reviewed_at, p_res.next_status.last_reviewed_at,
                "{ev}"
            );
            assert_eq!(
                s.last_reviewed_by, p_res.next_status.last_reviewed_by,
                "{ev}"
            );
            assert_eq!(s.mute_until, p_res.next_status.mute_until, "{ev}");
        }

        // 4. modEventResolveAppeal must NOT mark_reviewed
        let pub_app = compute_transition(
            None,
            did,
            path,
            cid,
            &json!({"$type": EVT_REPORT, "reportType": "com.atproto.moderation.defs#reasonAppeal"}),
            "did:plc:author",
            NOW,
        )
        .expect("pub appeal");
        let spc_app = compute_space_transition(
            None,
            TENANT,
            &rec,
            &json!({"$type": EVT_REPORT, "reportType": "com.atproto.moderation.defs#reasonAppeal"}),
            "did:plc:author",
            NOW,
        )
        .expect("spc appeal");
        let spc_app_s = status_of(&spc_app);
        let pub_res = compute_transition(
            Some(&pub_app.next_status),
            did,
            path,
            cid,
            &json!({"$type": EVT_RESOLVE_APPEAL}),
            "did:plc:mod",
            NOW,
        )
        .expect("pub res");
        let spc_res = compute_space_transition(
            Some(&spc_app_s),
            TENANT,
            &rec,
            &json!({"$type": EVT_RESOLVE_APPEAL}),
            "did:plc:mod",
            NOW,
        )
        .expect("spc res");
        assert_eq!(
            status_of(&spc_res).last_reviewed_at,
            pub_res.next_status.last_reviewed_at
        );

        // 5. Negative durationInHours rejected in ozone_sm
        assert!(compute_transition(
            None,
            did,
            path,
            cid,
            &json!({"$type": EVT_TAKEDOWN, "durationInHours": -5}),
            "did:plc:mod",
            NOW,
        )
        .is_err());

        // 6. Double takedown / reverse non-takedown return Conflict in space_sm,
        // and takedown clears appealed (Some(true) -> Some(false)) and maps duration 0 -> permanent
        assert!(matches!(
            compute_space_transition(
                None,
                TENANT,
                &rec,
                &json!({"$type": EVT_REVERSE_TAKEDOWN}),
                "did:plc:mod",
                NOW,
            ),
            Err(ModError::Conflict { .. })
        ));
        let pub_td = compute_transition(
            Some(&pub_app.next_status),
            did,
            path,
            cid,
            &json!({"$type": EVT_TAKEDOWN, "durationInHours": 0}),
            "did:plc:mod",
            NOW,
        )
        .expect("pub td");
        let spc_td = compute_space_transition(
            Some(&spc_app_s),
            TENANT,
            &rec,
            &json!({"$type": EVT_TAKEDOWN, "durationInHours": 0}),
            "did:plc:mod",
            NOW,
        )
        .expect("spc td");
        let spc_td_s = status_of(&spc_td);
        assert_eq!(spc_td_s.appealed, pub_td.next_status.appealed);
        assert_eq!(spc_td_s.appealed, Some(false));
        assert_eq!(
            spc_td_s.last_appealed_at,
            pub_td.next_status.last_appealed_at
        );
        assert_eq!(spc_td_s.suspend_until, pub_td.next_status.suspend_until);
        assert!(matches!(
            compute_space_transition(
                Some(&spc_td_s),
                TENANT,
                &rec,
                &json!({"$type": EVT_TAKEDOWN}),
                "did:plc:mod",
                NOW,
            ),
            Err(ModError::Conflict { .. })
        ));

        // 7. Sticky comment sets and clears status.comment identically across both machines
        let pub_sticky = compute_transition(
            None,
            did,
            path,
            cid,
            &json!({"$type": EVT_COMMENT, "comment": "pinned", "sticky": true}),
            "did:plc:mod",
            NOW,
        )
        .expect("pub sticky");
        let spc_sticky = compute_space_transition(
            None,
            TENANT,
            &rec,
            &json!({"$type": EVT_COMMENT, "comment": "pinned", "sticky": true}),
            "did:plc:mod",
            NOW,
        )
        .expect("spc sticky");
        let spc_sticky_s = status_of(&spc_sticky);
        assert_eq!(spc_sticky_s.comment, pub_sticky.next_status.comment);
        assert_eq!(spc_sticky_s.comment.as_deref(), Some("pinned"));

        let pub_clear = compute_transition(
            Some(&pub_sticky.next_status),
            did,
            path,
            cid,
            &json!({"$type": EVT_COMMENT, "comment": "", "sticky": true}),
            "did:plc:mod",
            NOW,
        )
        .expect("pub clear");
        let spc_clear = compute_space_transition(
            Some(&spc_sticky_s),
            TENANT,
            &rec,
            &json!({"$type": EVT_COMMENT, "comment": "", "sticky": true}),
            "did:plc:mod",
            NOW,
        )
        .expect("spc clear");
        assert_eq!(status_of(&spc_clear).comment, pub_clear.next_status.comment);
        assert_eq!(status_of(&spc_clear).comment, None);
    }

    #[test]
    fn space_label_event_rejects_bad_label_characters() {
        for bad in ["foo bar", "a,b", "a;b", "a'b", "a\"b"] {
            let err_create = compute_space_transition(
                None,
                TENANT,
                &record(),
                &json!({"$type": EVT_LABEL, "createLabelVals": [bad], "negateLabelVals": []}),
                "did:plc:mod",
                NOW,
            )
            .expect_err("bad create label must fail");
            assert_eq!(
                err_create,
                ModError::InvalidRequest(format!("Invalid label: {bad}"))
            );

            let err_negate = compute_space_transition(
                None,
                TENANT,
                &record(),
                &json!({"$type": EVT_LABEL, "createLabelVals": [], "negateLabelVals": [bad]}),
                "did:plc:mod",
                NOW,
            )
            .expect_err("bad negate label must fail");
            assert_eq!(
                err_negate,
                ModError::InvalidRequest(format!("Invalid label: {bad}"))
            );
        }
    }

    #[test]
    fn appview_record_takedown_outbox_item_builds_only_for_space_records_with_cid() {
        let rec = record();
        let td = appview_record_takedown_outbox_item(TENANT, &rec, None, true)
            .expect("takedown")
            .expect("some");
        assert_eq!(td.op, OUTBOX_OP_APPVIEW_TAKEDOWN);
        assert_eq!(td.tenant_did, TENANT);
        assert_eq!(td.val, TAKEDOWN_LABEL_VAL);
        assert_eq!(td.exp, None);
        let parsed: AppViewRecordTakedownPayload =
            serde_json::from_value(td.payload_json).expect("payload");
        assert_eq!(
            parsed,
            AppViewRecordTakedownPayload {
                uri: format!(
                    "{}/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
                    space()
                ),
                cid: "bafyreiabc".to_owned(),
                applied: true,
            }
        );

        let rec_no_cid = ModSubject::SpaceRecord {
            space: space(),
            author: Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").expect("did"),
            collection: Nsid::parse("app.bsky.feed.post").expect("nsid"),
            rkey: RecordKey::parse("3k2yihcrp6f2c").expect("rkey"),
            cid: None,
        };
        assert!(
            appview_record_takedown_outbox_item(TENANT, &rec_no_cid, None, false)
                .expect("ok")
                .is_none()
        );
        let rev =
            appview_record_takedown_outbox_item(TENANT, &rec_no_cid, Some("bafyreiabc"), false)
                .expect("rev")
                .expect("fallback cid");
        assert_eq!(rev.op, OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN);
        let rev_payload: AppViewRecordTakedownPayload =
            serde_json::from_value(rev.payload_json).expect("payload");
        assert!(!rev_payload.applied);
        assert_eq!(rev_payload.cid, "bafyreiabc");

        assert!(appview_record_takedown_outbox_item(
            TENANT,
            &ModSubject::Space(space()),
            None,
            true
        )
        .expect("whole space")
        .is_none());
        let member = ModSubject::SpaceMember {
            space: space(),
            member: Did::parse("did:plc:membermembermember00000").expect("did"),
        };
        assert!(
            appview_record_takedown_outbox_item(TENANT, &member, None, true)
                .expect("member")
                .is_none()
        );

        let mut plan = compute_space_transition(
            None,
            TENANT,
            &rec,
            &json!({"$type": EVT_TAKEDOWN}),
            "did:plc:mod",
            NOW,
        )
        .expect("takedown plan");
        append_appview_record_takedown(&mut plan, TENANT, &rec, EVT_TAKEDOWN).expect("append");
        assert_eq!(plan.outbox_items.len(), 2);
        assert_eq!(plan.outbox_items[0].op, OUTBOX_OP_PUT);
        assert_eq!(plan.outbox_items[1].op, OUTBOX_OP_APPVIEW_TAKEDOWN);

        let mut rev_plan = compute_space_transition(
            plan.next_status.as_ref(),
            TENANT,
            &rec_no_cid,
            &json!({"$type": EVT_REVERSE_TAKEDOWN}),
            "did:plc:mod",
            NOW,
        )
        .expect("rev plan");
        append_appview_record_takedown(&mut rev_plan, TENANT, &rec_no_cid, EVT_REVERSE_TAKEDOWN)
            .expect("append rev");
        assert_eq!(rev_plan.outbox_items.len(), 2);
        assert_eq!(rev_plan.outbox_items[0].op, OUTBOX_OP_DELETE);
        assert_eq!(
            rev_plan.outbox_items[1].op,
            OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN
        );

        let mut lbl_plan = compute_space_transition(
            None,
            TENANT,
            &rec,
            &json!({"$type": EVT_LABEL, "createLabelVals": ["spam"]}),
            "did:plc:mod",
            NOW,
        )
        .expect("label plan");
        append_appview_record_takedown(&mut lbl_plan, TENANT, &rec, EVT_LABEL)
            .expect("append noop");
        assert_eq!(lbl_plan.outbox_items.len(), 1);
    }

    #[test]
    fn space_repeat_appeal_rejected_until_resolved() {
        let rec = record();
        let appeal_event = json!({
            "$type": EVT_REPORT,
            "reportType": "com.atproto.moderation.defs#reasonAppeal",
            "comment": "please review",
        });

        let p1 = compute_space_transition(None, TENANT, &rec, &appeal_event, "did:plc:author", NOW)
            .expect("appeal 1");
        let s1 = p1.next_status.expect("s1");
        assert_eq!(s1.appealed, Some(true));

        let dup = compute_space_transition(
            Some(&s1),
            TENANT,
            &rec,
            &appeal_event,
            "did:plc:author",
            NOW,
        )
        .expect_err("repeat appeal must fail");
        assert_eq!(
            dup,
            ModError::ForbiddenCoded {
                code: "AlreadyAppealed",
                msg: "Awaiting decision on previous appeal".to_owned(),
            }
        );

        let resolved = compute_space_transition(
            Some(&s1),
            TENANT,
            &rec,
            &json!({"$type": EVT_RESOLVE_APPEAL}),
            "did:plc:mod",
            NOW,
        )
        .expect("resolve appeal");
        let s2 = resolved.next_status.expect("s2");
        assert_eq!(s2.appealed, Some(false));

        let p3 = compute_space_transition(
            Some(&s2),
            TENANT,
            &rec,
            &appeal_event,
            "did:plc:author",
            NOW,
        )
        .expect("appeal 3 after resolve");
        let s3 = p3.next_status.expect("s3");
        assert_eq!(s3.appealed, Some(true));
    }
}
