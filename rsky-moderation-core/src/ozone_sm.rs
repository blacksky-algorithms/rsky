use crate::cursor::{epoch_ms_to_iso, iso_to_epoch_ms};
use crate::error::ModError;
use crate::plan::PublicLabelOp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const TAKEDOWN_LABEL: &str = "!takedown";
pub const SUSPEND_LABEL: &str = "!suspend";
pub const DEFAULT_MUTE_HOURS: i64 = 24;
const HOUR_MS: i64 = 3_600_000;
const APPEAL_REASON_TYPES: [&str; 2] = [
    "com.atproto.moderation.defs#reasonAppeal",
    "tools.ozone.report.defs#reasonAppeal",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ReviewState {
    #[serde(rename = "tools.ozone.moderation.defs#reviewOpen")]
    ReviewOpen,
    #[serde(rename = "tools.ozone.moderation.defs#reviewEscalated")]
    ReviewEscalated,
    #[serde(rename = "tools.ozone.moderation.defs#reviewClosed")]
    ReviewClosed,
    #[default]
    #[serde(rename = "tools.ozone.moderation.defs#reviewNone")]
    ReviewNone,
}

impl ReviewState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReviewOpen => "tools.ozone.moderation.defs#reviewOpen",
            Self::ReviewEscalated => "tools.ozone.moderation.defs#reviewEscalated",
            Self::ReviewClosed => "tools.ozone.moderation.defs#reviewClosed",
            Self::ReviewNone => "tools.ozone.moderation.defs#reviewNone",
        }
    }

    pub fn parse(input: &str) -> Result<Self, ModError> {
        [
            Self::ReviewOpen,
            Self::ReviewEscalated,
            Self::ReviewClosed,
            Self::ReviewNone,
        ]
        .into_iter()
        .find(|s| s.as_str() == input)
        .ok_or_else(|| ModError::InvalidRequest(format!("unknown review state: {input}")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OzoneEventType {
    Report,
    Acknowledge,
    Escalate,
    Takedown,
    ReverseTakedown,
    Comment,
    Label,
    Tag,
    Mute,
    Unmute,
    MuteReporter,
    UnmuteReporter,
    Email,
    Divert,
    ResolveAppeal,
    PriorityScore,
    AgeAssurance,
    AgeAssuranceOverride,
    AgeAssurancePurge,
    RevokeAccountCredentials,
    Account,
    Record,
    Identity,
    ScheduleTakedown,
    CancelScheduledTakedown,
}

const EVENT_TYPES: [(OzoneEventType, &str); 25] = [
    (
        OzoneEventType::Report,
        "tools.ozone.moderation.defs#modEventReport",
    ),
    (
        OzoneEventType::Acknowledge,
        "tools.ozone.moderation.defs#modEventAcknowledge",
    ),
    (
        OzoneEventType::Escalate,
        "tools.ozone.moderation.defs#modEventEscalate",
    ),
    (
        OzoneEventType::Takedown,
        "tools.ozone.moderation.defs#modEventTakedown",
    ),
    (
        OzoneEventType::ReverseTakedown,
        "tools.ozone.moderation.defs#modEventReverseTakedown",
    ),
    (
        OzoneEventType::Comment,
        "tools.ozone.moderation.defs#modEventComment",
    ),
    (
        OzoneEventType::Label,
        "tools.ozone.moderation.defs#modEventLabel",
    ),
    (
        OzoneEventType::Tag,
        "tools.ozone.moderation.defs#modEventTag",
    ),
    (
        OzoneEventType::Mute,
        "tools.ozone.moderation.defs#modEventMute",
    ),
    (
        OzoneEventType::Unmute,
        "tools.ozone.moderation.defs#modEventUnmute",
    ),
    (
        OzoneEventType::MuteReporter,
        "tools.ozone.moderation.defs#modEventMuteReporter",
    ),
    (
        OzoneEventType::UnmuteReporter,
        "tools.ozone.moderation.defs#modEventUnmuteReporter",
    ),
    (
        OzoneEventType::Email,
        "tools.ozone.moderation.defs#modEventEmail",
    ),
    (
        OzoneEventType::Divert,
        "tools.ozone.moderation.defs#modEventDivert",
    ),
    (
        OzoneEventType::ResolveAppeal,
        "tools.ozone.moderation.defs#modEventResolveAppeal",
    ),
    (
        OzoneEventType::PriorityScore,
        "tools.ozone.moderation.defs#modEventPriorityScore",
    ),
    (
        OzoneEventType::AgeAssurance,
        "tools.ozone.moderation.defs#ageAssuranceEvent",
    ),
    (
        OzoneEventType::AgeAssuranceOverride,
        "tools.ozone.moderation.defs#ageAssuranceOverrideEvent",
    ),
    (
        OzoneEventType::AgeAssurancePurge,
        "tools.ozone.moderation.defs#ageAssurancePurgeEvent",
    ),
    (
        OzoneEventType::RevokeAccountCredentials,
        "tools.ozone.moderation.defs#revokeAccountCredentialsEvent",
    ),
    (
        OzoneEventType::Account,
        "tools.ozone.moderation.defs#accountEvent",
    ),
    (
        OzoneEventType::Record,
        "tools.ozone.moderation.defs#recordEvent",
    ),
    (
        OzoneEventType::Identity,
        "tools.ozone.moderation.defs#identityEvent",
    ),
    (
        OzoneEventType::ScheduleTakedown,
        "tools.ozone.moderation.defs#scheduleTakedownEvent",
    ),
    (
        OzoneEventType::CancelScheduledTakedown,
        "tools.ozone.moderation.defs#cancelScheduledTakedownEvent",
    ),
];

impl OzoneEventType {
    pub fn as_str(self) -> &'static str {
        EVENT_TYPES
            .iter()
            .find(|(t, _)| *t == self)
            .map(|(_, s)| *s)
            .unwrap_or_default()
    }

    pub fn parse(input: &str) -> Result<Self, ModError> {
        EVENT_TYPES
            .iter()
            .find(|(_, s)| *s == input)
            .map(|(t, _)| *t)
            .ok_or_else(|| ModError::InvalidRequest(format!("unsupported event type: {input}")))
    }

    fn carries_duration(self) -> bool {
        matches!(
            self,
            Self::Takedown | Self::Label | Self::Mute | Self::MuteReporter | Self::Tag
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectStatusRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub did: String,
    #[serde(default)]
    pub record_path: String,
    #[serde(default)]
    pub convo_id: String,
    #[serde(default)]
    pub blob_cids: Option<Vec<String>>,
    #[serde(default)]
    pub record_cid: Option<String>,
    #[serde(default)]
    pub review_state: ReviewState,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub mute_until: Option<String>,
    #[serde(default)]
    pub last_reviewed_at: Option<String>,
    #[serde(default)]
    pub last_reviewed_by: Option<String>,
    #[serde(default)]
    pub last_reported_at: Option<String>,
    #[serde(default)]
    pub last_appealed_at: Option<String>,
    #[serde(default)]
    pub takendown: bool,
    #[serde(default)]
    pub suspend_until: Option<String>,
    #[serde(default)]
    pub appealed: Option<bool>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub mute_reporting_until: Option<String>,
    #[serde(default = "unknown")]
    pub hosting_status: String,
    #[serde(default)]
    pub hosting_deleted_at: Option<String>,
    #[serde(default)]
    pub hosting_updated_at: Option<String>,
    #[serde(default)]
    pub hosting_created_at: Option<String>,
    #[serde(default)]
    pub hosting_deactivated_at: Option<String>,
    #[serde(default)]
    pub hosting_reactivated_at: Option<String>,
    #[serde(default)]
    pub priority_score: i32,
    #[serde(default = "unknown")]
    pub age_assurance_state: String,
    #[serde(default)]
    pub age_assurance_updated_by: Option<String>,
}

fn unknown() -> String {
    "unknown".to_owned()
}

impl SubjectStatusRecord {
    fn new_row(did: &str, record_path: &str, record_cid: Option<&str>, now_iso: &str) -> Self {
        Self {
            id: None,
            did: did.to_owned(),
            record_path: record_path.to_owned(),
            convo_id: String::new(),
            blob_cids: None,
            record_cid: record_cid.map(str::to_owned),
            review_state: ReviewState::ReviewNone,
            comment: None,
            mute_until: None,
            last_reviewed_at: None,
            last_reviewed_by: None,
            last_reported_at: None,
            last_appealed_at: None,
            takendown: false,
            suspend_until: None,
            appealed: None,
            created_at: now_iso.to_owned(),
            updated_at: now_iso.to_owned(),
            tags: None,
            mute_reporting_until: None,
            hosting_status: unknown(),
            hosting_deleted_at: None,
            hosting_updated_at: None,
            hosting_created_at: None,
            hosting_deactivated_at: None,
            hosting_reactivated_at: None,
            priority_score: 0,
            age_assurance_state: unknown(),
            age_assurance_updated_by: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RepoPushOp {
    Takedown {
        subject_did: String,
        subject_uri: Option<String>,
        is_suspend: bool,
        target_services: Vec<String>,
    },
    ReverseTakedown {
        subject_did: String,
        subject_uri: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventTransition {
    pub event_type: OzoneEventType,
    pub next_status: SubjectStatusRecord,
    pub persist_status: bool,
    pub public_labels: Vec<PublicLabelOp>,
    pub repo_push_op: Option<RepoPushOp>,
    pub auto_added_tags: Vec<String>,
    pub auto_removed_tags: Vec<String>,
    pub expires_at: Option<String>,
    pub comment: Option<String>,
    pub duration_in_hours: Option<i32>,
    pub acknowledge_account_subjects: bool,
}

pub fn add_hours_iso_ms(now_iso: &str, hours: i64) -> Result<String, ModError> {
    let ms = hours
        .checked_mul(HOUR_MS)
        .and_then(|delta| iso_to_epoch_ms(now_iso).ok()?.checked_add(delta))
        .ok_or_else(|| ModError::InvalidRequest(format!("invalid duration: {hours}h")))?;
    epoch_ms_to_iso(ms)
}

pub fn report_tag(reason_type: &str) -> String {
    let short = reason_type
        .replace("com.atproto.moderation.defs#reason", "")
        .replace("tools.ozone.report.defs#reason", "");
    let mut out = String::with_capacity(short.len() + 8);
    out.push_str("report:");
    let mut prev_lower = false;
    for c in short.chars() {
        if prev_lower && c.is_ascii_uppercase() {
            out.push('-');
        }
        prev_lower = c.is_ascii_lowercase();
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// Resolves the effective `subjectBlobCids` from raw status fields.
pub fn resolve_event_blob_cids_from_parts(
    kind: OzoneEventType,
    is_record: bool,
    current_takendown: bool,
    current_blob_cids: Option<&[String]>,
    requested: &[String],
) -> Vec<String> {
    if kind == OzoneEventType::ReverseTakedown && is_record && current_takendown {
        return current_blob_cids
            .map(<[String]>::to_vec)
            .unwrap_or_default();
    }
    requested.to_vec()
}

/// Resolves the effective `subjectBlobCids` for a moderation event, matching upstream
/// Ozone's `emitEvent.ts` behavior: reversing a record takedown replaces `subjectBlobCids`
/// with the status row's stored `blobCids` so all taken-down blobs are restored together.
pub fn resolve_event_blob_cids(
    kind: OzoneEventType,
    is_record: bool,
    current: Option<&SubjectStatusRecord>,
    requested: &[String],
) -> Vec<String> {
    resolve_event_blob_cids_from_parts(
        kind,
        is_record,
        current.is_some_and(|s| s.takendown),
        current.and_then(|s| s.blob_cids.as_deref()),
        requested,
    )
}

/// Applies the effective `subjectBlobCids` of an event onto `status.blob_cids`,
/// matching upstream Ozone `status.ts` (`if (blobCids?.length) status.blobCids = blobCids`).
pub fn apply_blob_cids_to_status(status: &mut SubjectStatusRecord, effective_blob_cids: &[String]) {
    if !effective_blob_cids.is_empty() {
        status.blob_cids = Some(effective_blob_cids.to_vec());
    }
}

const BAD_LABEL_CHARS: [char; 5] = [' ', ',', ';', '\'', '"'];

pub fn validate_labels(labels: &[String]) -> Result<(), ModError> {
    for label in labels {
        if label.chars().any(|c| BAD_LABEL_CHARS.contains(&c)) {
            return Err(ModError::InvalidRequest(format!("Invalid label: {label}")));
        }
    }
    Ok(())
}

pub fn is_appeal_report(reason_type: Option<&str>) -> bool {
    reason_type.is_some_and(|r| APPEAL_REASON_TYPES.contains(&r))
}

fn str_field<'a>(event: &'a Value, key: &str) -> Option<&'a str> {
    event.get(key).and_then(Value::as_str)
}

fn str_list(event: &Value, key: &str) -> Vec<String> {
    event
        .get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn label_vals(event: &Value, key: &str) -> Vec<String> {
    let joined = str_list(event, key).join(" ");
    if joined.is_empty() {
        return Vec::new();
    }
    joined.split(' ').map(str::to_owned).collect()
}

fn dedupe(tags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(tags.len());
    for t in tags {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn hosting_transition(
    kind: OzoneEventType,
    event: &Value,
    current: Option<&SubjectStatusRecord>,
    next: &mut SubjectStatusRecord,
    now_iso: &str,
) -> bool {
    let ts = str_field(event, "timestamp").unwrap_or(now_iso).to_owned();
    match kind {
        OzoneEventType::Record => match str_field(event, "op") {
            Some("delete") => {
                next.hosting_status = "deleted".to_owned();
                next.hosting_deleted_at = Some(ts);
                true
            }
            Some("update") => {
                next.hosting_status = "active".to_owned();
                next.hosting_updated_at = Some(ts);
                true
            }
            _ => false,
        },
        OzoneEventType::Account => {
            next.hosting_updated_at = Some(ts.clone());
            let status = str_field(event, "status").filter(|s| !s.is_empty());
            if let Some(s) = status {
                next.hosting_status = s.to_owned();
            }
            match status {
                Some("deleted") => next.hosting_deleted_at = Some(ts),
                Some("deactivated") => next.hosting_deactivated_at = Some(ts),
                _ => {
                    let was_deactivated =
                        current.is_some_and(|c| c.hosting_status == "deactivated");
                    let active = event.get("active").and_then(Value::as_bool) == Some(true);
                    if was_deactivated && active {
                        next.hosting_status = "active".to_owned();
                        next.hosting_reactivated_at = Some(ts);
                    }
                }
            }
            true
        }
        OzoneEventType::Identity => {
            next.hosting_updated_at = Some(ts.clone());
            if event.get("tombstone").and_then(Value::as_bool) == Some(true) {
                next.hosting_status = "tombstoned".to_owned();
                next.hosting_deleted_at = Some(ts);
            }
            true
        }
        _ => false,
    }
}

pub fn merge_tags(existing: &[String], add: &[String], remove: &[String]) -> Vec<String> {
    let mut tags = existing.to_vec();
    tags.extend(add.iter().cloned());
    tags.retain(|t| !remove.contains(t));
    dedupe(tags)
}

pub fn compute_transition(
    current: Option<&SubjectStatusRecord>,
    subject_did: &str,
    record_path: &str,
    record_cid: Option<&str>,
    event: &Value,
    created_by: &str,
    now_iso: &str,
) -> Result<EventTransition, ModError> {
    use OzoneEventType as E;
    use ReviewState as R;

    let kind = OzoneEventType::parse(
        str_field(event, "$type")
            .ok_or_else(|| ModError::InvalidRequest("event.$type is required".to_owned()))?,
    )?;
    iso_to_epoch_ms(now_iso)?;

    if kind == E::Email && !record_path.is_empty() {
        return Err(ModError::InvalidRequest(
            "Email can only be sent to a repo subject".to_owned(),
        ));
    }
    if matches!(
        kind,
        E::RevokeAccountCredentials
            | E::AgeAssurance
            | E::AgeAssuranceOverride
            | E::AgeAssurancePurge
    ) && !record_path.is_empty()
    {
        return Err(ModError::InvalidRequest("Invalid subject type".to_owned()));
    }
    if kind == E::Label {
        validate_labels(&str_list(event, "createLabelVals"))?;
        validate_labels(&str_list(event, "negateLabelVals"))?;
    }

    let comment = str_field(event, "comment")
        .filter(|c| !c.is_empty())
        .map(str::to_owned);
    let duration = if kind.carries_duration() {
        match event.get("durationInHours").and_then(Value::as_i64) {
            Some(d) if d < 0 => {
                return Err(ModError::InvalidRequest(
                    "durationInHours must be non-negative".to_owned(),
                ));
            }
            Some(d) if d > 0 => Some(d),
            _ => None,
        }
    } else {
        None
    };
    let duration_in_hours = duration
        .map(i32::try_from)
        .transpose()
        .map_err(|_| ModError::InvalidRequest("durationInHours out of range".to_owned()))?;
    let expires_at = match (kind, duration) {
        (E::Takedown | E::Mute, Some(d)) => Some(add_hours_iso_ms(now_iso, d)?),
        _ => None,
    };

    let is_takendown = current.is_some_and(|c| c.takendown);
    if kind == E::Takedown && is_takendown {
        return Err(ModError::Conflict {
            code: "InvalidRequest",
            msg: "Subject is already taken down".to_owned(),
        });
    }
    if kind == E::ReverseTakedown && !is_takendown {
        return Err(ModError::Conflict {
            code: "InvalidRequest",
            msg: "Subject is not taken down".to_owned(),
        });
    }

    let acknowledge_account_subjects = matches!(kind, E::Takedown | E::Acknowledge)
        && event
            .get("acknowledgeAccountSubjects")
            .and_then(Value::as_bool)
            == Some(true);

    let mut transition = EventTransition {
        event_type: kind,
        next_status: SubjectStatusRecord::new_row(subject_did, record_path, record_cid, now_iso),
        persist_status: true,
        public_labels: Vec::new(),
        repo_push_op: None,
        auto_added_tags: Vec::new(),
        auto_removed_tags: Vec::new(),
        expires_at,
        comment,
        duration_in_hours,
        acknowledge_account_subjects,
    };
    let next = &mut transition.next_status;
    if let Some(c) = current {
        *next = c.clone();
    }

    if matches!(kind, E::Account | E::Identity | E::Record) {
        if current.is_none() {
            next.record_cid = None;
        }
        transition.persist_status = hosting_transition(kind, event, current, next, now_iso);
        if transition.persist_status {
            next.updated_at = now_iso.to_owned();
        }
        return Ok(transition);
    }

    let report_type = str_field(event, "reportType");
    let reporter_muted =
        kind == E::Report && event.get("isReporterMuted").and_then(Value::as_bool) == Some(true);

    if reporter_muted {
        transition.persist_status = current.is_some();
    } else {
        let default_review = current.map_or(R::ReviewNone, |c| c.review_state);
        let mut review: Option<ReviewState> = None;
        let reviewed = |n: &mut SubjectStatusRecord| {
            n.last_reviewed_by = Some(created_by.to_owned());
            n.last_reviewed_at = Some(now_iso.to_owned());
        };
        match kind {
            E::Acknowledge => {
                reviewed(next);
                review = Some(R::ReviewClosed);
            }
            E::Report => {
                next.last_reported_at = Some(now_iso.to_owned());
                review = Some(R::ReviewOpen);
            }
            E::Escalate => {
                reviewed(next);
                review = Some(R::ReviewEscalated);
            }
            E::ReverseTakedown => {
                reviewed(next);
                next.takendown = false;
                next.suspend_until = None;
                review = Some(R::ReviewClosed);
            }
            E::UnmuteReporter => {
                reviewed(next);
                next.mute_reporting_until = None;
                review = Some(default_review);
            }
            E::Unmute => {
                reviewed(next);
                next.mute_until = None;
                review = Some(default_review);
            }
            E::Takedown => {
                if current.and_then(|c| c.appealed) == Some(true) {
                    next.appealed = Some(false);
                }
                reviewed(next);
                next.takendown = true;
                next.suspend_until = duration.map(|d| add_hours_iso_ms(now_iso, d)).transpose()?;
                review = Some(R::ReviewClosed);
            }
            E::MuteReporter => {
                reviewed(next);
                next.mute_reporting_until = Some(add_hours_iso_ms(
                    now_iso,
                    duration.unwrap_or(DEFAULT_MUTE_HOURS),
                )?);
                review = Some(default_review);
            }
            E::Mute => {
                reviewed(next);
                next.mute_until = Some(add_hours_iso_ms(
                    now_iso,
                    duration.unwrap_or(DEFAULT_MUTE_HOURS),
                )?);
                review = Some(default_review);
            }
            E::Comment => {
                reviewed(next);
                review = Some(default_review);
                if event.get("sticky").and_then(Value::as_bool) == Some(true) {
                    next.comment = transition.comment.clone();
                }
            }
            E::Tag => {
                let added = str_list(event, "add");
                let removed = str_list(event, "remove");
                let existing = current.and_then(|c| c.tags.as_deref()).unwrap_or(&[]);
                next.tags = Some(merge_tags(existing, &added, &removed));
                review = Some(default_review);
            }
            E::ResolveAppeal => next.appealed = Some(false),
            E::AgeAssurance | E::AgeAssuranceOverride | E::AgeAssurancePurge => {
                review = Some(default_review);
            }
            _ => {}
        }

        if current.is_some_and(|c| c.review_state == R::ReviewEscalated)
            && review != Some(R::ReviewClosed)
        {
            review = Some(R::ReviewEscalated);
        }
        if kind == E::Report && is_appeal_report(report_type) {
            next.appealed = Some(true);
            next.last_appealed_at = Some(now_iso.to_owned());
            review = Some(R::ReviewEscalated);
        }
        if let Some(r) = review {
            next.review_state = r;
        }

        if kind == E::PriorityScore {
            if let Some(score) = event.get("score").and_then(Value::as_i64) {
                next.priority_score = i32::try_from(score)
                    .map_err(|_| ModError::InvalidRequest("score out of range".to_owned()))?;
            }
        }

        let status = str_field(event, "status").map(str::to_owned);
        match kind {
            E::AgeAssurance => {
                let admin_locked = current.is_some_and(|c| {
                    c.age_assurance_updated_by.as_deref() == Some("admin")
                        && c.age_assurance_state != "reset"
                });
                if let (false, Some(s)) = (admin_locked, status) {
                    next.age_assurance_state = s;
                    next.age_assurance_updated_by = Some("user".to_owned());
                }
            }
            E::AgeAssuranceOverride => {
                if let Some(s) = status {
                    next.age_assurance_state = s;
                    next.age_assurance_updated_by = Some("admin".to_owned());
                }
            }
            E::AgeAssurancePurge => {
                next.age_assurance_state = unknown();
                next.age_assurance_updated_by = None;
            }
            _ => {}
        }
        next.updated_at = now_iso.to_owned();
    }

    if let (E::Report, Some(reason)) = (kind, report_type) {
        let tag = report_tag(reason);
        let has_tag = transition
            .next_status
            .tags
            .as_ref()
            .is_some_and(|t| t.contains(&tag));
        if !has_tag {
            transition.auto_added_tags.push(tag);
        }
    }

    let record_uri = (!record_path.is_empty()).then(|| format!("at://{subject_did}/{record_path}"));
    let label_uri = record_uri.clone().unwrap_or_else(|| subject_did.to_owned());
    let label_cid = record_cid.unwrap_or_default().to_owned();
    let label = |val: &str, neg: bool, exp: Option<String>| PublicLabelOp {
        uri: label_uri.clone(),
        cid: label_cid.clone(),
        val: val.to_owned(),
        neg,
        cts: now_iso.to_owned(),
        exp,
    };

    match kind {
        E::Label => {
            let exp = duration.map(|d| add_hours_iso_ms(now_iso, d)).transpose()?;
            for val in label_vals(event, "createLabelVals") {
                transition
                    .public_labels
                    .push(label(&val, false, exp.clone()));
            }
            for val in label_vals(event, "negateLabelVals") {
                transition.public_labels.push(label(&val, true, None));
            }
        }
        E::Takedown => {
            let is_suspend = record_uri.is_none() && duration.is_some();
            let val = if is_suspend {
                SUSPEND_LABEL
            } else {
                TAKEDOWN_LABEL
            };
            transition.public_labels.push(label(val, false, None));
            transition.repo_push_op = Some(RepoPushOp::Takedown {
                subject_did: subject_did.to_owned(),
                subject_uri: record_uri,
                is_suspend,
                target_services: str_list(event, "targetServices"),
            });
        }
        E::ReverseTakedown => {
            let was_suspended =
                record_uri.is_none() && current.is_some_and(|c| c.suspend_until.is_some());
            let val = if was_suspended {
                SUSPEND_LABEL
            } else {
                TAKEDOWN_LABEL
            };
            transition.public_labels.push(label(val, true, None));
            transition.repo_push_op = Some(RepoPushOp::ReverseTakedown {
                subject_did: subject_did.to_owned(),
                subject_uri: record_uri,
            });
        }
        _ => {}
    }

    Ok(transition)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn to_json<T: Serialize>(value: &T) -> Result<Value, ModError> {
        serde_json::to_value(value).map_err(|e| ModError::Internal(e.to_string()))
    }

    const NOW: &str = "2026-12-18T05:17:20.924Z";
    const DID: &str = "did:plc:synthsubject000000000001";
    const MOD: &str = "did:plc:synthlabeler000000000001";
    const POST: &str = "app.bsky.feed.post/3kabc";
    const CID: &str = "bafyreicid";

    fn ev(kind: &str, extra: Value) -> Value {
        let mut v = json!({ "$type": format!("tools.ozone.moderation.defs#{kind}") });
        if let (Some(obj), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
            obj.extend(extra.clone());
        }
        v
    }

    fn run(cur: Option<&SubjectStatusRecord>, e: Value) -> Result<EventTransition, ModError> {
        compute_transition(cur, DID, "", None, &e, MOD, NOW)
    }

    fn run_record(
        cur: Option<&SubjectStatusRecord>,
        e: Value,
    ) -> Result<EventTransition, ModError> {
        compute_transition(cur, DID, POST, Some(CID), &e, MOD, NOW)
    }

    fn status(review: ReviewState) -> SubjectStatusRecord {
        let mut s = SubjectStatusRecord::new_row(DID, "", None, "2026-01-01T00:00:00.000Z");
        s.id = Some(7);
        s.review_state = review;
        s
    }

    #[test]
    fn review_state_strings_roundtrip() -> Result<(), ModError> {
        for r in [
            ReviewState::ReviewOpen,
            ReviewState::ReviewEscalated,
            ReviewState::ReviewClosed,
            ReviewState::ReviewNone,
        ] {
            assert_eq!(ReviewState::parse(r.as_str())?, r);
            assert_eq!(to_json(&r)?, json!(r.as_str()));
        }
        assert!(ReviewState::parse("reviewOpen").is_err());
        Ok(())
    }

    #[test]
    fn event_type_strings_roundtrip() -> Result<(), ModError> {
        for (t, s) in EVENT_TYPES {
            assert_eq!(OzoneEventType::parse(s)?, t);
            assert_eq!(t.as_str(), s);
        }
        assert!(OzoneEventType::parse("tools.ozone.moderation.defs#modEventNope").is_err());
        assert!(run(None, json!({})).is_err());
        Ok(())
    }

    #[test]
    fn add_hours_is_pure_ms_arithmetic() -> Result<(), ModError> {
        assert_eq!(add_hours_iso_ms(NOW, 24)?, "2026-12-19T05:17:20.924Z");
        assert_eq!(add_hours_iso_ms(NOW, -1)?, "2026-12-18T04:17:20.924Z");
        assert_eq!(
            add_hours_iso_ms("2026-12-18T00:00:00+05:00", 1)?,
            "2026-12-17T20:00:00.000Z"
        );
        assert!(add_hours_iso_ms("nope", 1).is_err());
        assert!(add_hours_iso_ms(NOW, i64::MAX).is_err());
        Ok(())
    }

    #[test]
    fn report_tags_match_upstream_kebab_case() {
        assert_eq!(
            report_tag("com.atproto.moderation.defs#reasonSpam"),
            "report:spam"
        );
        assert_eq!(
            report_tag("com.atproto.moderation.defs#reasonSexual"),
            "report:sexual"
        );
        assert_eq!(
            report_tag("tools.ozone.report.defs#reasonViolenceAnimalWelfare"),
            "report:violence-animal-welfare"
        );
        assert_eq!(
            report_tag("com.atproto.moderation.defs#reasonAppeal"),
            "report:appeal"
        );
    }

    #[test]
    fn report_opens_review_and_auto_tags() -> Result<(), ModError> {
        let t = run(
            None,
            ev(
                "modEventReport",
                json!({"reportType": "com.atproto.moderation.defs#reasonSpam"}),
            ),
        )?;
        assert!(t.persist_status);
        assert_eq!(t.next_status.review_state, ReviewState::ReviewOpen);
        assert_eq!(t.next_status.last_reported_at.as_deref(), Some(NOW));
        assert_eq!(t.next_status.last_reviewed_at, None);
        assert_eq!(t.next_status.created_at, NOW);
        assert_eq!(t.auto_added_tags, vec!["report:spam"]);
        assert!(t.auto_removed_tags.is_empty());
        assert!(t.public_labels.is_empty());
        assert_eq!(t.repo_push_op, None);

        let mut tagged = status(ReviewState::ReviewClosed);
        tagged.tags = Some(vec!["report:spam".to_owned()]);
        let t = run(
            Some(&tagged),
            ev(
                "modEventReport",
                json!({"reportType": "com.atproto.moderation.defs#reasonSpam"}),
            ),
        )?;
        assert_eq!(t.next_status.review_state, ReviewState::ReviewOpen);
        assert_eq!(t.next_status.created_at, "2026-01-01T00:00:00.000Z");
        assert_eq!(t.next_status.updated_at, NOW);
        assert!(t.auto_added_tags.is_empty());
        Ok(())
    }

    #[test]
    fn report_on_escalated_stays_escalated() -> Result<(), ModError> {
        let cur = status(ReviewState::ReviewEscalated);
        let t = run(
            Some(&cur),
            ev(
                "modEventReport",
                json!({"reportType": "com.atproto.moderation.defs#reasonRude"}),
            ),
        )?;
        assert_eq!(t.next_status.review_state, ReviewState::ReviewEscalated);
        assert_eq!(t.auto_added_tags, vec!["report:rude"]);
        Ok(())
    }

    #[test]
    fn appeal_report_escalates_and_marks_appealed() -> Result<(), ModError> {
        for reason in APPEAL_REASON_TYPES {
            let cur = status(ReviewState::ReviewClosed);
            let t = run(
                Some(&cur),
                ev("modEventReport", json!({"reportType": reason})),
            )?;
            assert_eq!(t.next_status.review_state, ReviewState::ReviewEscalated);
            assert_eq!(t.next_status.appealed, Some(true));
            assert_eq!(t.next_status.last_appealed_at.as_deref(), Some(NOW));
            assert_eq!(t.next_status.last_reported_at.as_deref(), Some(NOW));
            assert_eq!(t.auto_added_tags, vec!["report:appeal"]);
        }
        Ok(())
    }

    #[test]
    fn muted_reporter_leaves_status_untouched_but_still_tags() -> Result<(), ModError> {
        let cur = status(ReviewState::ReviewClosed);
        let e = ev(
            "modEventReport",
            json!({"reportType": "com.atproto.moderation.defs#reasonSpam", "isReporterMuted": true}),
        );
        let t = run(Some(&cur), e.clone())?;
        assert_eq!(t.next_status, cur);
        assert!(t.persist_status);
        assert_eq!(t.auto_added_tags, vec!["report:spam"]);
        let t = run(None, e)?;
        assert!(!t.persist_status);
        Ok(())
    }

    #[test]
    fn escalate_and_acknowledge() -> Result<(), ModError> {
        let open = status(ReviewState::ReviewOpen);
        let t = run(
            Some(&open),
            ev("modEventEscalate", json!({"comment": "look"})),
        )?;
        assert_eq!(t.next_status.review_state, ReviewState::ReviewEscalated);
        assert_eq!(t.next_status.last_reviewed_by.as_deref(), Some(MOD));
        assert_eq!(t.next_status.last_reviewed_at.as_deref(), Some(NOW));
        assert_eq!(t.comment.as_deref(), Some("look"));

        let t = run(Some(&t.next_status), ev("modEventAcknowledge", json!({})))?;
        assert_eq!(t.next_status.review_state, ReviewState::ReviewClosed);
        assert_eq!(t.next_status.last_reviewed_at.as_deref(), Some(NOW));
        assert_eq!(t.comment, None);
        Ok(())
    }

    #[test]
    fn repo_takedown_with_duration_is_suspend() -> Result<(), ModError> {
        let mut cur = status(ReviewState::ReviewEscalated);
        cur.appealed = Some(true);
        let t = run(
            Some(&cur),
            ev(
                "modEventTakedown",
                json!({"durationInHours": 24, "targetServices": ["appview"]}),
            ),
        )?;
        let s = &t.next_status;
        assert!(s.takendown);
        assert_eq!(s.review_state, ReviewState::ReviewClosed);
        assert_eq!(s.appealed, Some(false));
        assert_eq!(s.suspend_until.as_deref(), Some("2026-12-19T05:17:20.924Z"));
        assert_eq!(t.expires_at.as_deref(), Some("2026-12-19T05:17:20.924Z"));
        assert_eq!(t.duration_in_hours, Some(24));
        assert_eq!(
            t.public_labels,
            vec![PublicLabelOp {
                uri: DID.to_owned(),
                cid: String::new(),
                val: SUSPEND_LABEL.to_owned(),
                neg: false,
                cts: NOW.to_owned(),
                exp: None,
            }]
        );
        assert_eq!(
            t.repo_push_op,
            Some(RepoPushOp::Takedown {
                subject_did: DID.to_owned(),
                subject_uri: None,
                is_suspend: true,
                target_services: vec!["appview".to_owned()],
            })
        );
        Ok(())
    }

    #[test]
    fn permanent_takedown_and_record_takedown() -> Result<(), ModError> {
        let t = run(None, ev("modEventTakedown", json!({"durationInHours": 0})))?;
        assert_eq!(t.next_status.suspend_until, None);
        assert_eq!(t.next_status.appealed, None);
        assert_eq!(t.duration_in_hours, None);
        assert_eq!(t.expires_at, None);
        assert_eq!(t.public_labels[0].val, TAKEDOWN_LABEL);

        let t = run_record(None, ev("modEventTakedown", json!({"durationInHours": 5})))?;
        assert_eq!(t.next_status.record_path, POST);
        assert_eq!(t.next_status.record_cid.as_deref(), Some(CID));
        let uri = format!("at://{DID}/{POST}");
        assert_eq!(t.public_labels[0].val, TAKEDOWN_LABEL);
        assert_eq!(t.public_labels[0].uri, uri);
        assert_eq!(t.public_labels[0].cid, CID);
        assert_eq!(
            t.repo_push_op,
            Some(RepoPushOp::Takedown {
                subject_did: DID.to_owned(),
                subject_uri: Some(uri),
                is_suspend: false,
                target_services: Vec::new(),
            })
        );
        Ok(())
    }

    #[test]
    fn takedown_conflicts() {
        let mut down = status(ReviewState::ReviewClosed);
        down.takendown = true;
        let err = run(Some(&down), ev("modEventTakedown", json!({})));
        assert_eq!(
            err.as_ref().map_err(ModError::xrpc_error_name),
            Err("InvalidRequest")
        );
        assert!(
            matches!(err, Err(ModError::Conflict { ref msg, .. }) if msg == "Subject is already taken down")
        );
        assert_eq!(err.map_err(|e| e.http_status_code()).err(), Some(400));

        let up = status(ReviewState::ReviewClosed);
        let err = run(Some(&up), ev("modEventReverseTakedown", json!({})));
        assert!(
            matches!(err, Err(ModError::Conflict { ref msg, .. }) if msg == "Subject is not taken down")
        );
        assert!(run(None, ev("modEventReverseTakedown", json!({}))).is_err());
    }

    #[test]
    fn reverse_takedown_negates_matching_label() -> Result<(), ModError> {
        let suspended = run(None, ev("modEventTakedown", json!({"durationInHours": 2})))?;
        let t = run(
            Some(&suspended.next_status),
            ev("modEventReverseTakedown", json!({})),
        )?;
        assert!(!t.next_status.takendown);
        assert_eq!(t.next_status.suspend_until, None);
        assert_eq!(t.next_status.review_state, ReviewState::ReviewClosed);
        assert_eq!(t.public_labels[0].val, SUSPEND_LABEL);
        assert!(t.public_labels[0].neg);
        assert_eq!(
            t.repo_push_op,
            Some(RepoPushOp::ReverseTakedown {
                subject_did: DID.to_owned(),
                subject_uri: None
            })
        );

        let down = run_record(None, ev("modEventTakedown", json!({})))?;
        let t = run_record(
            Some(&down.next_status),
            ev("modEventReverseTakedown", json!({})),
        )?;
        assert_eq!(t.public_labels[0].val, TAKEDOWN_LABEL);
        assert!(t.public_labels[0].neg);
        assert_eq!(t.public_labels[0].cid, CID);
        Ok(())
    }

    #[test]
    fn label_event_emits_create_and_negate_ops() -> Result<(), ModError> {
        let t = run_record(
            None,
            ev(
                "modEventLabel",
                json!({"createLabelVals": ["spam", "rude"], "negateLabelVals": ["porn"], "durationInHours": 1}),
            ),
        )?;
        let got: Vec<_> = t
            .public_labels
            .iter()
            .map(|l| (l.val.as_str(), l.neg, l.exp.as_deref()))
            .collect();
        let exp = Some("2026-12-18T06:17:20.924Z");
        assert_eq!(
            got,
            vec![
                ("spam", false, exp),
                ("rude", false, exp),
                ("porn", true, None)
            ]
        );
        assert_eq!(t.expires_at, None);
        assert_eq!(t.duration_in_hours, Some(1));
        assert_eq!(t.next_status.review_state, ReviewState::ReviewNone);
        assert!(t.persist_status);

        let t = run(
            None,
            ev(
                "modEventLabel",
                json!({"createLabelVals": [], "negateLabelVals": []}),
            ),
        )?;
        assert!(t.public_labels.is_empty());
        Ok(())
    }

    #[test]
    fn label_on_escalated_does_not_change_review() -> Result<(), ModError> {
        let cur = status(ReviewState::ReviewEscalated);
        let t = run(
            Some(&cur),
            ev(
                "modEventLabel",
                json!({"createLabelVals": ["x"], "negateLabelVals": []}),
            ),
        )?;
        assert_eq!(t.next_status.review_state, ReviewState::ReviewEscalated);
        assert_eq!(t.next_status.last_reviewed_at, None);
        Ok(())
    }

    #[test]
    fn tag_event_dedupes_preserving_order() -> Result<(), ModError> {
        let mut cur = status(ReviewState::ReviewOpen);
        cur.tags = Some(vec!["a".to_owned(), "b".to_owned()]);
        let t = run(
            Some(&cur),
            ev(
                "modEventTag",
                json!({"add": ["c", "a", "d", "c"], "remove": ["b"]}),
            ),
        )?;
        assert_eq!(
            t.next_status.tags,
            Some(vec!["a".to_owned(), "c".to_owned(), "d".to_owned()])
        );
        assert_eq!(t.next_status.review_state, ReviewState::ReviewOpen);
        assert_eq!(t.next_status.last_reviewed_at, None);

        let t = run(
            None,
            ev("modEventTag", json!({"add": ["x"], "remove": ["x"]})),
        )?;
        assert_eq!(t.next_status.tags, Some(Vec::new()));
        Ok(())
    }

    #[test]
    fn mute_and_unmute() -> Result<(), ModError> {
        let cur = status(ReviewState::ReviewOpen);
        let t = run(
            Some(&cur),
            ev("modEventMute", json!({"durationInHours": 3})),
        )?;
        assert_eq!(
            t.next_status.mute_until.as_deref(),
            Some("2026-12-18T08:17:20.924Z")
        );
        assert_eq!(t.expires_at.as_deref(), Some("2026-12-18T08:17:20.924Z"));
        assert_eq!(t.next_status.review_state, ReviewState::ReviewOpen);
        assert_eq!(t.next_status.last_reviewed_by.as_deref(), Some(MOD));

        let t = run(Some(&t.next_status), ev("modEventUnmute", json!({})))?;
        assert_eq!(t.next_status.mute_until, None);

        let t = run(None, ev("modEventMute", json!({})))?;
        assert_eq!(
            t.next_status.mute_until.as_deref(),
            Some("2026-12-19T05:17:20.924Z")
        );
        assert_eq!(t.next_status.review_state, ReviewState::ReviewNone);
        Ok(())
    }

    #[test]
    fn mute_and_unmute_reporter() -> Result<(), ModError> {
        let t = run(None, ev("modEventMuteReporter", json!({})))?;
        assert_eq!(
            t.next_status.mute_reporting_until.as_deref(),
            Some("2026-12-19T05:17:20.924Z")
        );
        assert_eq!(t.expires_at, None);
        let t = run(
            Some(&t.next_status),
            ev("modEventMuteReporter", json!({"durationInHours": 1})),
        )?;
        assert_eq!(
            t.next_status.mute_reporting_until.as_deref(),
            Some("2026-12-18T06:17:20.924Z")
        );
        let t = run(
            Some(&t.next_status),
            ev("modEventUnmuteReporter", json!({})),
        )?;
        assert_eq!(t.next_status.mute_reporting_until, None);
        Ok(())
    }

    #[test]
    fn comment_sticky_sets_status_comment() -> Result<(), ModError> {
        let cur = status(ReviewState::ReviewOpen);
        let t = run(Some(&cur), ev("modEventComment", json!({"comment": "hi"})))?;
        assert_eq!(t.next_status.comment, None);
        assert_eq!(t.next_status.last_reviewed_at.as_deref(), Some(NOW));
        let t = run(
            Some(&cur),
            ev("modEventComment", json!({"comment": "pin", "sticky": true})),
        )?;
        assert_eq!(t.next_status.comment.as_deref(), Some("pin"));
        assert_eq!(t.next_status.review_state, ReviewState::ReviewOpen);
        Ok(())
    }

    #[test]
    fn resolve_appeal_and_priority_score() -> Result<(), ModError> {
        let mut cur = status(ReviewState::ReviewEscalated);
        cur.appealed = Some(true);
        let t = run(Some(&cur), ev("modEventResolveAppeal", json!({})))?;
        assert_eq!(t.next_status.appealed, Some(false));
        assert_eq!(t.next_status.review_state, ReviewState::ReviewEscalated);
        assert_eq!(t.next_status.last_reviewed_at, None);

        let t = run(
            Some(&cur),
            ev("modEventPriorityScore", json!({"score": 42})),
        )?;
        assert_eq!(t.next_status.priority_score, 42);
        assert!(run(
            Some(&cur),
            ev("modEventPriorityScore", json!({"score": 1i64 << 40}))
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn age_assurance_rules() -> Result<(), ModError> {
        let t = run(None, ev("ageAssuranceEvent", json!({"status": "assured"})))?;
        assert_eq!(t.next_status.age_assurance_state, "assured");
        assert_eq!(
            t.next_status.age_assurance_updated_by.as_deref(),
            Some("user")
        );

        let t = run(
            Some(&t.next_status),
            ev(
                "ageAssuranceOverrideEvent",
                json!({"status": "blocked", "comment": "c"}),
            ),
        )?;
        assert_eq!(t.next_status.age_assurance_state, "blocked");
        assert_eq!(
            t.next_status.age_assurance_updated_by.as_deref(),
            Some("admin")
        );

        let locked = run(
            Some(&t.next_status),
            ev("ageAssuranceEvent", json!({"status": "assured"})),
        )?;
        assert_eq!(locked.next_status.age_assurance_state, "blocked");

        let reset = run(
            Some(&t.next_status),
            ev(
                "ageAssuranceOverrideEvent",
                json!({"status": "reset", "comment": "c"}),
            ),
        )?;
        let user = run(
            Some(&reset.next_status),
            ev("ageAssuranceEvent", json!({"status": "assured"})),
        )?;
        assert_eq!(user.next_status.age_assurance_state, "assured");

        let purged = run(
            Some(&user.next_status),
            ev("ageAssurancePurgeEvent", json!({"comment": "c"})),
        )?;
        assert_eq!(purged.next_status.age_assurance_state, "unknown");
        assert_eq!(purged.next_status.age_assurance_updated_by, None);
        Ok(())
    }

    #[test]
    fn passive_events_only_touch_row() -> Result<(), ModError> {
        let cur = status(ReviewState::ReviewOpen);
        for kind in [
            "modEventEmail",
            "modEventDivert",
            "scheduleTakedownEvent",
            "cancelScheduledTakedownEvent",
            "revokeAccountCredentialsEvent",
        ] {
            let t = run(Some(&cur), ev(kind, json!({"subjectLine": "s"})))?;
            let mut expected = cur.clone();
            expected.updated_at = NOW.to_owned();
            assert_eq!(t.next_status, expected, "{kind}");
            assert!(t.public_labels.is_empty() && t.repo_push_op.is_none());
        }
        Ok(())
    }

    #[test]
    fn hosting_events() -> Result<(), ModError> {
        let ts = "2026-12-01T00:00:00.000Z";
        let t = run_record(
            None,
            ev("recordEvent", json!({"op": "create", "timestamp": ts})),
        )?;
        assert!(!t.persist_status);
        let t = run_record(
            None,
            ev("recordEvent", json!({"op": "delete", "timestamp": ts})),
        )?;
        assert!(t.persist_status);
        assert_eq!(t.next_status.hosting_status, "deleted");
        assert_eq!(t.next_status.hosting_deleted_at.as_deref(), Some(ts));
        assert_eq!(t.next_status.record_cid, None);
        let t = run_record(
            None,
            ev("recordEvent", json!({"op": "update", "timestamp": ts})),
        )?;
        assert_eq!(t.next_status.hosting_status, "active");

        let t = run(
            None,
            ev(
                "accountEvent",
                json!({"active": false, "status": "deactivated", "timestamp": ts}),
            ),
        )?;
        assert_eq!(t.next_status.hosting_status, "deactivated");
        assert_eq!(t.next_status.hosting_deactivated_at.as_deref(), Some(ts));
        assert_eq!(t.next_status.review_state, ReviewState::ReviewNone);
        let t = run(
            Some(&t.next_status),
            ev("accountEvent", json!({"active": true, "timestamp": NOW})),
        )?;
        assert_eq!(t.next_status.hosting_status, "active");
        assert_eq!(t.next_status.hosting_reactivated_at.as_deref(), Some(NOW));
        let t = run(
            None,
            ev(
                "accountEvent",
                json!({"active": false, "status": "deleted", "timestamp": ts}),
            ),
        )?;
        assert_eq!(t.next_status.hosting_deleted_at.as_deref(), Some(ts));

        let mut escalated = status(ReviewState::ReviewEscalated);
        escalated.takendown = true;
        let t = run(
            Some(&escalated),
            ev("identityEvent", json!({"tombstone": true, "timestamp": ts})),
        )?;
        assert_eq!(t.next_status.hosting_status, "tombstoned");
        assert_eq!(t.next_status.review_state, ReviewState::ReviewEscalated);
        assert!(t.next_status.takendown);
        let t = run(None, ev("identityEvent", json!({"timestamp": ts})))?;
        assert_eq!(t.next_status.hosting_status, "unknown");
        assert_eq!(t.next_status.hosting_updated_at.as_deref(), Some(ts));
        Ok(())
    }

    #[test]
    fn rejects_bad_now() {
        assert!(run(None, ev("modEventAcknowledge", json!({}))).is_ok());
        assert!(compute_transition(
            None,
            DID,
            "",
            None,
            &ev("modEventAcknowledge", json!({})),
            MOD,
            "yesterday"
        )
        .is_err());
    }

    #[test]
    fn oracle_sequence_matches_fixture_final_status() -> Result<(), ModError> {
        let _body = |e: Value| {
            json!({
                "event": e,
                "subject": {"$type": "com.atproto.admin.defs#repoRef", "did": DID},
                "createdBy": MOD,
            })
        };
        let steps = [
            ev(
                "modEventLabel",
                json!({"createLabelVals": ["spam"], "negateLabelVals": []}),
            ),
            ev(
                "modEventLabel",
                json!({"createLabelVals": [], "negateLabelVals": ["spam"]}),
            ),
            ev("modEventEscalate", json!({"comment": "synthetic escalate"})),
            ev(
                "modEventTakedown",
                json!({"comment": "synthetic takedown", "durationInHours": 24}),
            ),
            ev(
                "modEventReverseTakedown",
                json!({"comment": "synthetic reverse"}),
            ),
        ];
        let mut cur: Option<SubjectStatusRecord> = None;
        let mut last = None;
        for step in steps {
            let t = compute_transition(cur.as_ref(), DID, "", None, &step, MOD, NOW)?;
            if t.persist_status {
                cur = Some(t.next_status.clone());
            }
            last = Some(t);
        }
        let s = cur.ok_or_else(|| ModError::Internal("missing status".to_owned()))?;
        let last = last.ok_or_else(|| ModError::Internal("missing transition".to_owned()))?;
        assert_eq!(s.review_state, ReviewState::ReviewClosed);
        assert!(!s.takendown);
        assert_eq!(s.last_reviewed_by.as_deref(), Some(MOD));
        assert_eq!(s.last_reported_at, None);
        assert_eq!(s.priority_score, 0);
        assert_eq!(s.age_assurance_state, "unknown");
        assert_eq!(s.hosting_status, "unknown");
        assert_eq!(last.public_labels[0].val, SUSPEND_LABEL);
        assert_eq!(
            last.repo_push_op,
            Some(RepoPushOp::ReverseTakedown {
                subject_did: DID.to_owned(),
                subject_uri: None,
            })
        );
        Ok(())
    }

    #[test]
    fn resolve_and_apply_blob_cids_replaces_with_stored_blobs_on_record_reverse_takedown() {
        let mut status =
            SubjectStatusRecord::new_row(DID, "app.bsky.feed.post/1", Some("bafyrec"), NOW);
        status.takendown = true;
        apply_blob_cids_to_status(
            &mut status,
            &["bafyblob1".to_owned(), "bafyblob2".to_owned()],
        );
        assert_eq!(
            status.blob_cids,
            Some(vec!["bafyblob1".to_owned(), "bafyblob2".to_owned()])
        );

        // Omitting subjectBlobCids on record reverseTakedown resolves to all stored blobCids.
        let resolved_empty =
            resolve_event_blob_cids(OzoneEventType::ReverseTakedown, true, Some(&status), &[]);
        assert_eq!(
            resolved_empty,
            vec!["bafyblob1".to_owned(), "bafyblob2".to_owned()]
        );

        // Passing a partial or different list is also replaced with all stored blobCids.
        let resolved_partial = resolve_event_blob_cids(
            OzoneEventType::ReverseTakedown,
            true,
            Some(&status),
            &["bafyother".to_owned()],
        );
        assert_eq!(
            resolved_partial,
            vec!["bafyblob1".to_owned(), "bafyblob2".to_owned()]
        );

        // Account subjects keep requested CIDs untouched.
        let account_res = resolve_event_blob_cids(
            OzoneEventType::ReverseTakedown,
            false,
            Some(&status),
            &["bafyother".to_owned()],
        );
        assert_eq!(account_res, vec!["bafyother".to_owned()]);

        // Matches upstream Ozone status.ts: non-empty effective_blob_cids replaces status.blob_cids.
        apply_blob_cids_to_status(&mut status, &resolved_empty);
        assert_eq!(
            status.blob_cids,
            Some(vec!["bafyblob1".to_owned(), "bafyblob2".to_owned()])
        );
        apply_blob_cids_to_status(&mut status, &["bafyblob1".to_owned()]);
        assert_eq!(status.blob_cids, Some(vec!["bafyblob1".to_owned()]));
    }

    #[test]
    fn email_and_revoke_credentials_require_repo_subject() {
        let email_err = run_record(
            None,
            ev(
                "modEventEmail",
                json!({ "subjectLine": "hi", "content": "body" }),
            ),
        )
        .expect_err("email on record must fail");
        assert_eq!(
            email_err,
            ModError::InvalidRequest("Email can only be sent to a repo subject".to_owned())
        );

        let revoke_err = run_record(None, ev("revokeAccountCredentialsEvent", json!({})))
            .expect_err("revoke on record must fail");
        assert_eq!(
            revoke_err,
            ModError::InvalidRequest("Invalid subject type".to_owned())
        );

        for (ev_name, payload) in [
            (
                "ageAssuranceEvent",
                json!({ "status": "assured", "attemptId": "a1", "createdAt": NOW }),
            ),
            (
                "ageAssuranceOverrideEvent",
                json!({ "status": "assured", "comment": "override" }),
            ),
            ("ageAssurancePurgeEvent", json!({ "comment": "purge pii" })),
        ] {
            let err = run_record(None, ev(ev_name, payload))
                .expect_err("ageAssurance* on record must fail");
            assert_eq!(
                err,
                ModError::InvalidRequest("Invalid subject type".to_owned()),
                "{ev_name} must reject record subjects"
            );
        }

        run(
            None,
            ev(
                "modEventEmail",
                json!({ "subjectLine": "hi", "content": "body" }),
            ),
        )
        .expect("email on repo succeeds in sm");
        run(None, ev("revokeAccountCredentialsEvent", json!({})))
            .expect("revoke on repo succeeds in sm");
    }

    #[test]
    fn label_event_rejects_bad_label_characters() {
        for bad in ["foo bar", "a,b", "a;b", "a'b", "a\"b"] {
            let err_create = run_record(
                None,
                ev(
                    "modEventLabel",
                    json!({ "createLabelVals": [bad], "negateLabelVals": [] }),
                ),
            )
            .expect_err("bad create label must fail");
            assert_eq!(
                err_create,
                ModError::InvalidRequest(format!("Invalid label: {bad}"))
            );

            let err_negate = run_record(
                None,
                ev(
                    "modEventLabel",
                    json!({ "createLabelVals": [], "negateLabelVals": [bad] }),
                ),
            )
            .expect_err("bad negate label must fail");
            assert_eq!(
                err_negate,
                ModError::InvalidRequest(format!("Invalid label: {bad}"))
            );
        }
    }
}
