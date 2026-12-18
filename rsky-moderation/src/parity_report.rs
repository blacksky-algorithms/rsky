use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

/// Fixed shape classification for JSON/SQL values — never holds raw user text or PII.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueShape {
    Missing,
    Null,
    BoolTrue,
    BoolFalse,
    Int,
    Float,
    EmptyString,
    NonEmptyString,
    EmptyArray,
    NonEmptyArray,
    EmptyObject,
    NonEmptyObject,
}

impl ValueShape {
    pub fn of_json(v: Option<&Value>) -> Self {
        match v {
            None => Self::Missing,
            Some(Value::Null) => Self::Null,
            Some(Value::Bool(true)) => Self::BoolTrue,
            Some(Value::Bool(false)) => Self::BoolFalse,
            Some(Value::Number(n)) => {
                if n.is_i64() || n.is_u64() {
                    Self::Int
                } else {
                    Self::Float
                }
            }
            Some(Value::String(s)) => {
                if s.is_empty() {
                    Self::EmptyString
                } else {
                    Self::NonEmptyString
                }
            }
            Some(Value::Array(a)) => {
                if a.is_empty() {
                    Self::EmptyArray
                } else {
                    Self::NonEmptyArray
                }
            }
            Some(Value::Object(m)) => {
                if m.is_empty() {
                    Self::EmptyObject
                } else {
                    Self::NonEmptyObject
                }
            }
        }
    }

    pub fn of_opt_str(v: Option<&str>) -> Self {
        match v {
            None => Self::Null,
            Some("") => Self::EmptyString,
            Some(_) => Self::NonEmptyString,
        }
    }

    pub fn of_opt_bool(v: Option<bool>) -> Self {
        match v {
            None => Self::Null,
            Some(true) => Self::BoolTrue,
            Some(false) => Self::BoolFalse,
        }
    }

    pub fn of_opt_i64(v: Option<i64>) -> Self {
        match v {
            None => Self::Null,
            Some(_) => Self::Int,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MismatchKind {
    MissingOnTs,
    MissingOnRs,
    ValueDiffers,
    ShapeDiffers,
    LengthDiffers,
    StatusCodeDiffers,
    ErrorCodeDiffers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CborFailureReason {
    MissingSig,
    UnknownSigningKey,
    InvalidSigningKey,
    CborEncodeError,
    InvalidSignature,
    DecodeError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skipped,
}

/// Allowlists known Ozone moderation event action names so arbitrary user strings never appear.
pub fn sanitize_action_name(raw: &str) -> &'static str {
    let short = raw.rsplit('#').next().unwrap_or(raw);
    match short {
        "modEventTakedown" => "modEventTakedown",
        "modEventReverseTakedown" => "modEventReverseTakedown",
        "modEventComment" => "modEventComment",
        "modEventReport" => "modEventReport",
        "modEventLabel" => "modEventLabel",
        "modEventAcknowledge" => "modEventAcknowledge",
        "modEventEscalate" => "modEventEscalate",
        "modEventMute" => "modEventMute",
        "modEventUnmute" => "modEventUnmute",
        "modEventMuteReporter" => "modEventMuteReporter",
        "modEventUnmuteReporter" => "modEventUnmuteReporter",
        "modEventEmail" => "modEventEmail",
        "modEventResolveAppeal" => "modEventResolveAppeal",
        "modEventDivert" => "modEventDivert",
        "modEventTag" => "modEventTag",
        "accountEvent" => "accountEvent",
        "identityEvent" => "identityEvent",
        "recordEvent" => "recordEvent",
        "modEventPriorityScore" => "modEventPriorityScore",
        "ageAssuranceEvent" => "ageAssuranceEvent",
        "ageAssuranceOverrideEvent" => "ageAssuranceOverrideEvent",
        "ageAssurancePurgeEvent" => "ageAssurancePurgeEvent",
        "revokeAccountCredentialsEvent" => "revokeAccountCredentialsEvent",
        "scheduleTakedownEvent" => "scheduleTakedownEvent",
        "cancelScheduledTakedownEvent" => "cancelScheduledTakedownEvent",
        _ => "other_action",
    }
}

/// Allowlists known XRPC error codes so arbitrary error messages never appear.
pub fn sanitize_error_code(raw: Option<&str>) -> &'static str {
    match raw {
        None => "none",
        Some("InvalidRequest") => "InvalidRequest",
        Some("AuthenticationRequired") => "AuthenticationRequired",
        Some("Forbidden") => "Forbidden",
        Some("NotFound") => "NotFound",
        Some("SubjectHasAction") => "SubjectHasAction",
        Some("DuplicateTemplateName") => "DuplicateTemplateName",
        Some("MemberNotFound") => "MemberNotFound",
        Some("MemberAlreadyExists") => "MemberAlreadyExists",
        Some("InternalServerError") => "InternalServerError",
        Some("ServiceUnavailable") => "ServiceUnavailable",
        Some(_) => "OtherError",
    }
}

/// Allowlists known JSON schema field keys so dynamic map keys containing DIDs/URIs/PII are redacted.
fn sanitize_json_key(key: &str) -> &'static str {
    match key {
        "$type" => "$type",
        "id" => "id",
        "event" => "event",
        "subject" => "subject",
        "subjectBlobCids" => "subjectBlobCids",
        "createdBy" => "createdBy",
        "createdAt" => "createdAt",
        "updatedAt" => "updatedAt",
        "creatorHandle" => "creatorHandle",
        "subjectHandle" => "subjectHandle",
        "subjectRepoHandle" => "subjectRepoHandle",
        "modTool" => "modTool",
        "comment" => "comment",
        "sticky" => "sticky",
        "durationInHours" => "durationInHours",
        "acknowledgeAccountSubjects" => "acknowledgeAccountSubjects",
        "policies" => "policies",
        "severityLevel" => "severityLevel",
        "strikeCount" => "strikeCount",
        "strikeExpiresAt" => "strikeExpiresAt",
        "targetServices" => "targetServices",
        "createLabelVals" => "createLabelVals",
        "negateLabelVals" => "negateLabelVals",
        "reportType" => "reportType",
        "isReporterMuted" => "isReporterMuted",
        "subjectLine" => "subjectLine",
        "content" => "content",
        "isDelivered" => "isDelivered",
        "add" => "add",
        "remove" => "remove",
        "score" => "score",
        "did" => "did",
        "uri" => "uri",
        "cid" => "cid",
        "reviewState" => "reviewState",
        "muteUntil" => "muteUntil",
        "muteReportingUntil" => "muteReportingUntil",
        "lastReviewedBy" => "lastReviewedBy",
        "lastReviewedAt" => "lastReviewedAt",
        "lastReportedAt" => "lastReportedAt",
        "lastAppealedAt" => "lastAppealedAt",
        "takendown" => "takendown",
        "appealed" => "appealed",
        "suspendUntil" => "suspendUntil",
        "tags" => "tags",
        "priorityScore" => "priorityScore",
        "ageAssuranceState" => "ageAssuranceState",
        "ageAssuranceUpdatedBy" => "ageAssuranceUpdatedBy",
        "hosting" => "hosting",
        "status" => "status",
        "deletedAt" => "deletedAt",
        "deactivatedAt" => "deactivatedAt",
        "reactivatedAt" => "reactivatedAt",
        "timestamp" => "timestamp",
        "active" => "active",
        "handle" => "handle",
        "op" => "op",
        "events" => "events",
        "subjectStatuses" => "subjectStatuses",
        "cursor" => "cursor",
        "name" => "name",
        "meta" => "meta",
        "accountStats" => "accountStats",
        "recordsStats" => "recordsStats",
        "accountStrike" => "accountStrike",
        _ => "<other_field>",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct StructuralDiffKey {
    pub field: String,
    pub mismatch_kind: MismatchKind,
    pub ts_shape: ValueShape,
    pub rs_shape: ValueShape,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StructuralDiffBucket {
    pub field: String,
    pub mismatch_kind: MismatchKind,
    pub ts_shape: ValueShape,
    pub rs_shape: ValueShape,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct CborFailureKey {
    pub reason: CborFailureReason,
    pub has_exp: bool,
    pub neg: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CborFailureBucket {
    pub reason: CborFailureReason,
    pub has_exp: bool,
    pub neg: bool,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ReplayHttpDiffKey {
    pub action: &'static str,
    pub ts_status: u16,
    pub rs_status: u16,
    pub ts_error_code: &'static str,
    pub rs_error_code: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplayHttpDiffBucket {
    pub action: &'static str,
    pub ts_status: u16,
    pub rs_status: u16,
    pub ts_error_code: &'static str,
    pub rs_error_code: &'static str,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ReplayDbDiffKey {
    pub table: &'static str,
    pub column: &'static str,
    pub action_context: &'static str,
    pub mismatch_kind: MismatchKind,
    pub ts_shape: ValueShape,
    pub rs_shape: ValueShape,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplayDbDiffBucket {
    pub table: &'static str,
    pub column: &'static str,
    pub action_context: &'static str,
    pub mismatch_kind: MismatchKind,
    pub ts_shape: ValueShape,
    pub rs_shape: ValueShape,
    pub count: u64,
}

#[derive(Debug, Default, Clone)]
pub struct SweepAccumulator {
    pub ts_total: u64,
    pub rs_total: u64,
    pub ts_pages: u64,
    pub rs_pages: u64,
    pub status_mismatches: u64,
    pub server_errors_ts: u64,
    pub server_errors_rs: u64,
    pub diffs: BTreeMap<StructuralDiffKey, u64>,
}

impl SweepAccumulator {
    pub fn record_diff(&mut self, key: StructuralDiffKey) {
        *self.diffs.entry(key).or_insert(0) += 1;
    }

    pub fn diff_count(&self) -> u64 {
        self.diffs.values().copied().sum()
    }

    pub fn into_report(&self) -> SweepReport {
        SweepReport {
            ts_total: self.ts_total,
            rs_total: self.rs_total,
            ts_pages: self.ts_pages,
            rs_pages: self.rs_pages,
            status_mismatches: self.status_mismatches,
            server_errors_ts: self.server_errors_ts,
            server_errors_rs: self.server_errors_rs,
            structural_diffs: self
                .diffs
                .iter()
                .map(|(k, &count)| StructuralDiffBucket {
                    field: k.field.clone(),
                    mismatch_kind: k.mismatch_kind,
                    ts_shape: k.ts_shape,
                    rs_shape: k.rs_shape,
                    count,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SweepReport {
    pub ts_total: u64,
    pub rs_total: u64,
    pub ts_pages: u64,
    pub rs_pages: u64,
    pub status_mismatches: u64,
    pub server_errors_ts: u64,
    pub server_errors_rs: u64,
    pub structural_diffs: Vec<StructuralDiffBucket>,
}

#[derive(Debug, Default, Clone)]
pub struct CborSweepAccumulator {
    pub total: u64,
    pub verified_sigs: u64,
    pub failed_sigs: u64,
    pub decode_errors: u64,
    pub signing_keys_loaded: u64,
    pub failures: BTreeMap<CborFailureKey, u64>,
}

impl CborSweepAccumulator {
    pub fn record_failure(&mut self, reason: CborFailureReason, has_exp: bool, neg: bool) {
        if reason == CborFailureReason::DecodeError {
            self.decode_errors += 1;
        } else {
            self.failed_sigs += 1;
        }
        *self
            .failures
            .entry(CborFailureKey {
                reason,
                has_exp,
                neg,
            })
            .or_insert(0) += 1;
    }

    pub fn into_report(&self) -> CborSweepReport {
        CborSweepReport {
            total: self.total,
            verified_sigs: self.verified_sigs,
            failed_sigs: self.failed_sigs,
            decode_errors: self.decode_errors,
            signing_keys_loaded: self.signing_keys_loaded,
            failure_buckets: self
                .failures
                .iter()
                .map(|(k, &count)| CborFailureBucket {
                    reason: k.reason,
                    has_exp: k.has_exp,
                    neg: k.neg,
                    count,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CborSweepReport {
    pub total: u64,
    pub verified_sigs: u64,
    pub failed_sigs: u64,
    pub decode_errors: u64,
    pub signing_keys_loaded: u64,
    pub failure_buckets: Vec<CborFailureBucket>,
}

#[derive(Debug, Default, Clone)]
pub struct TwinReplayAccumulator {
    pub sampled_subjects: u64,
    pub events_replayed: u64,
    pub events_skipped_unsupported: u64,
    pub skipped_by_action: BTreeMap<&'static str, u64>,
    pub http_diffs: BTreeMap<ReplayHttpDiffKey, u64>,
    pub db_diffs: BTreeMap<ReplayDbDiffKey, u64>,
}

impl TwinReplayAccumulator {
    pub fn record_skipped(&mut self, raw_action: &str) {
        self.events_skipped_unsupported += 1;
        *self
            .skipped_by_action
            .entry(sanitize_action_name(raw_action))
            .or_insert(0) += 1;
    }
    pub fn record_http_diff(
        &mut self,
        raw_action: &str,
        ts_status: u16,
        rs_status: u16,
        ts_error_code: Option<&str>,
        rs_error_code: Option<&str>,
    ) {
        let key = ReplayHttpDiffKey {
            action: sanitize_action_name(raw_action),
            ts_status,
            rs_status,
            ts_error_code: sanitize_error_code(ts_error_code),
            rs_error_code: sanitize_error_code(rs_error_code),
        };
        *self.http_diffs.entry(key).or_insert(0) += 1;
    }

    pub fn record_db_diff(
        &mut self,
        table: &'static str,
        column: &'static str,
        raw_action_context: &str,
        mismatch_kind: MismatchKind,
        ts_shape: ValueShape,
        rs_shape: ValueShape,
    ) {
        let key = ReplayDbDiffKey {
            table,
            column,
            action_context: sanitize_action_name(raw_action_context),
            mismatch_kind,
            ts_shape,
            rs_shape,
        };
        *self.db_diffs.entry(key).or_insert(0) += 1;
    }

    pub fn into_report(&self) -> TwinReplayReport {
        TwinReplayReport {
            sampled_subjects: self.sampled_subjects,
            events_replayed: self.events_replayed,
            events_skipped_unsupported: self.events_skipped_unsupported,
            skipped_by_action: self.skipped_by_action.clone(),
            http_status_diffs: self
                .http_diffs
                .iter()
                .map(|(k, &count)| ReplayHttpDiffBucket {
                    action: k.action,
                    ts_status: k.ts_status,
                    rs_status: k.rs_status,
                    ts_error_code: k.ts_error_code,
                    rs_error_code: k.rs_error_code,
                    count,
                })
                .collect(),
            db_table_diffs: self
                .db_diffs
                .iter()
                .map(|(k, &count)| ReplayDbDiffBucket {
                    table: k.table,
                    column: k.column,
                    action_context: k.action_context,
                    mismatch_kind: k.mismatch_kind,
                    ts_shape: k.ts_shape,
                    rs_shape: k.rs_shape,
                    count,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TwinReplayReport {
    pub sampled_subjects: u64,
    pub events_replayed: u64,
    pub events_skipped_unsupported: u64,
    pub skipped_by_action: BTreeMap<&'static str, u64>,
    pub http_status_diffs: Vec<ReplayHttpDiffBucket>,
    pub db_table_diffs: Vec<ReplayDbDiffBucket>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CutoverRehearsalReport {
    pub pre_cutover_ts: CheckStatus,
    pub rsky_cutover: CheckStatus,
    pub space_ops_on_rsky: CheckStatus,
    pub label_cursor_continuity: CheckStatus,
    pub rollback_to_ts_0_10_9: CheckStatus,
    pub rsky_peak_rss_mib: f64,
}

impl Default for CutoverRehearsalReport {
    fn default() -> Self {
        Self {
            pre_cutover_ts: CheckStatus::Skipped,
            rsky_cutover: CheckStatus::Skipped,
            space_ops_on_rsky: CheckStatus::Skipped,
            label_cursor_continuity: CheckStatus::Skipped,
            rollback_to_ts_0_10_9: CheckStatus::Skipped,
            rsky_peak_rss_mib: 0.0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedReport {
    pub overall_pass: bool,
    pub sweep_events: SweepReport,
    pub sweep_statuses: SweepReport,
    pub cbor_labels: CborSweepReport,
    pub twin_replay: TwinReplayReport,
    pub cutover_rehearsal: CutoverRehearsalReport,
}

impl RedactedReport {
    pub fn compute_overall_pass(&mut self) {
        let sweep_events_ok = self.sweep_events.ts_total == self.sweep_events.rs_total
            && self.sweep_events.status_mismatches == 0
            && self.sweep_events.server_errors_ts == 0
            && self.sweep_events.server_errors_rs == 0
            && self.sweep_events.structural_diffs.is_empty();
        let sweep_statuses_ok = self.sweep_statuses.ts_total == self.sweep_statuses.rs_total
            && self.sweep_statuses.status_mismatches == 0
            && self.sweep_statuses.server_errors_ts == 0
            && self.sweep_statuses.server_errors_rs == 0
            && self.sweep_statuses.structural_diffs.is_empty();
        let cbor_ok = self.cbor_labels.failed_sigs == 0 && self.cbor_labels.decode_errors == 0;
        let replay_ok = self.twin_replay.http_status_diffs.is_empty()
            && self.twin_replay.db_table_diffs.is_empty();
        let cutover_ok = !matches!(self.cutover_rehearsal.pre_cutover_ts, CheckStatus::Fail)
            && !matches!(self.cutover_rehearsal.rsky_cutover, CheckStatus::Fail)
            && !matches!(self.cutover_rehearsal.space_ops_on_rsky, CheckStatus::Fail)
            && !matches!(
                self.cutover_rehearsal.label_cursor_continuity,
                CheckStatus::Fail
            )
            && !matches!(
                self.cutover_rehearsal.rollback_to_ts_0_10_9,
                CheckStatus::Fail
            );
        self.overall_pass =
            sweep_events_ok && sweep_statuses_ok && cbor_ok && replay_ok && cutover_ok;
    }

    pub fn format_summary(&self) -> String {
        let mut out = String::new();
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "=== Ozone Parity Blind-Box Redacted Report (overall={}) ===\n",
                if self.overall_pass { "PASS" } else { "FAIL" }
            ),
        );
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "sweep_events: ts_total={}, rs_total={}, ts_pages={}, rs_pages={}, status_mismatches={}, server_errors=(ts:{},rs:{}), structural_diff_buckets={}\n",
                self.sweep_events.ts_total,
                self.sweep_events.rs_total,
                self.sweep_events.ts_pages,
                self.sweep_events.rs_pages,
                self.sweep_events.status_mismatches,
                self.sweep_events.server_errors_ts,
                self.sweep_events.server_errors_rs,
                self.sweep_events.structural_diffs.len(),
            ),
        );
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "sweep_statuses: ts_total={}, rs_total={}, ts_pages={}, rs_pages={}, status_mismatches={}, server_errors=(ts:{},rs:{}), structural_diff_buckets={}\n",
                self.sweep_statuses.ts_total,
                self.sweep_statuses.rs_total,
                self.sweep_statuses.ts_pages,
                self.sweep_statuses.rs_pages,
                self.sweep_statuses.status_mismatches,
                self.sweep_statuses.server_errors_ts,
                self.sweep_statuses.server_errors_rs,
                self.sweep_statuses.structural_diffs.len(),
            ),
        );
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "cbor_labels: total={}, verified_sigs={}, failed_sigs={}, decode_errors={}, signing_keys_loaded={}, failure_buckets={}\n",
                self.cbor_labels.total,
                self.cbor_labels.verified_sigs,
                self.cbor_labels.failed_sigs,
                self.cbor_labels.decode_errors,
                self.cbor_labels.signing_keys_loaded,
                self.cbor_labels.failure_buckets.len(),
            ),
        );
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "twin_replay: sampled_subjects={}, events_replayed={}, events_skipped_unsupported={}, http_status_diff_buckets={}, db_table_diff_buckets={}\n",
                self.twin_replay.sampled_subjects,
                self.twin_replay.events_replayed,
                self.twin_replay.events_skipped_unsupported,
                self.twin_replay.http_status_diffs.len(),
                self.twin_replay.db_table_diffs.len(),
            ),
        );
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "cutover_rehearsal: pre_cutover_ts={:?}, rsky_cutover={:?}, space_ops_on_rsky={:?}, label_cursor_continuity={:?}, rollback_to_ts_0_10_9={:?}, rsky_peak_rss_mib={:.2}\n",
                self.cutover_rehearsal.pre_cutover_ts,
                self.cutover_rehearsal.rsky_cutover,
                self.cutover_rehearsal.space_ops_on_rsky,
                self.cutover_rehearsal.label_cursor_continuity,
                self.cutover_rehearsal.rollback_to_ts_0_10_9,
                self.cutover_rehearsal.rsky_peak_rss_mib,
            ),
        );
        if let Ok(json) = serde_json::to_string_pretty(self) {
            out.push_str("\n--- Redacted JSON ---\n");
            out.push_str(&json);
            out.push('\n');
        }
        out
    }
}

/// Recursively compares two JSON values for exact semantic equality, emitting ONLY
/// redacted structural diff keys (sanitized schema path + shape pair, zero raw values).
pub fn compare_json_redacted(
    ts: &Value,
    rs: &Value,
    ignored_fields: &[&str],
    out: &mut Vec<StructuralDiffKey>,
) {
    compare_json_inner("", ts, rs, ignored_fields, out);
}

fn compare_json_inner(
    path: &str,
    ts: &Value,
    rs: &Value,
    ignored_fields: &[&str],
    out: &mut Vec<StructuralDiffKey>,
) {
    if ignored_fields.contains(&path) {
        return;
    }
    if ts == rs {
        return;
    }
    match (ts, rs) {
        (Value::Object(tm), Value::Object(rm)) => {
            let mut keys: Vec<&str> = tm.keys().chain(rm.keys()).map(String::as_str).collect();
            keys.sort_unstable();
            keys.dedup();
            for k in keys {
                let safe_k = sanitize_json_key(k);
                let child_path = if path.is_empty() {
                    safe_k.to_owned()
                } else {
                    format!("{path}.{safe_k}")
                };
                if ignored_fields.contains(&child_path.as_str()) {
                    continue;
                }
                match (tm.get(k), rm.get(k)) {
                    (Some(tv), Some(rv)) => {
                        compare_json_inner(&child_path, tv, rv, ignored_fields, out);
                    }
                    (Some(tv), None) => {
                        // Treat absent optional field vs null/empty-array consistently only if identical;
                        // otherwise record the structural difference.
                        out.push(StructuralDiffKey {
                            field: child_path,
                            mismatch_kind: MismatchKind::MissingOnRs,
                            ts_shape: ValueShape::of_json(Some(tv)),
                            rs_shape: ValueShape::Missing,
                        });
                    }
                    (None, Some(rv)) => {
                        out.push(StructuralDiffKey {
                            field: child_path,
                            mismatch_kind: MismatchKind::MissingOnTs,
                            ts_shape: ValueShape::Missing,
                            rs_shape: ValueShape::of_json(Some(rv)),
                        });
                    }
                    (None, None) => {}
                }
            }
        }
        (Value::Array(ta), Value::Array(ra)) => {
            let child_path = format!("{path}[]");
            if ta.len() != ra.len() {
                out.push(StructuralDiffKey {
                    field: child_path,
                    mismatch_kind: MismatchKind::LengthDiffers,
                    ts_shape: ValueShape::of_json(Some(ts)),
                    rs_shape: ValueShape::of_json(Some(rs)),
                });
                return;
            }
            for (tv, rv) in ta.iter().zip(ra.iter()) {
                compare_json_inner(&child_path, tv, rv, ignored_fields, out);
            }
        }
        _ => {
            let ts_shape = ValueShape::of_json(Some(ts));
            let rs_shape = ValueShape::of_json(Some(rs));
            let kind = if ts_shape == rs_shape {
                MismatchKind::ValueDiffers
            } else {
                MismatchKind::ShapeDiffers
            };
            out.push(StructuralDiffKey {
                field: if path.is_empty() {
                    "<root>".to_owned()
                } else {
                    path.to_owned()
                },
                mismatch_kind: kind,
                ts_shape,
                rs_shape,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parity_redactor_never_leaks_pii_canaries() {
        let canaries = [
            "did:plc:canarysecret123",
            "at://did:plc:canarysecret123/app.bsky.feed.post/xyz",
            "CANARY_COMMENT_SECRET",
            "canary@secret.example",
            "https://canary-evil.example/path",
        ];

        // 1. Feed canary PII through JSON structural diffing (including dynamic/unknown keys).
        let ts_event = json!({
            "id": 1,
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventEmail",
                "comment": "CANARY_COMMENT_SECRET",
                "subjectLine": "Notice for canary@secret.example",
                "content": "Visit https://canary-evil.example/path"
            },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": "at://did:plc:canarysecret123/app.bsky.feed.post/xyz",
                "cid": "bafycanarysecret"
            },
            "createdBy": "did:plc:canarysecret123",
            "did:plc:canarysecret123": "CANARY_COMMENT_SECRET"
        });
        let rs_event = json!({
            "id": 1,
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventEmail",
                "comment": "different",
                "subjectLine": "other",
                "content": null
            },
            "subject": {
                "$type": "com.atproto.repo.strongRef",
                "uri": "at://did:plc:other/app.bsky.feed.post/1",
                "cid": "bafyother"
            },
            "createdBy": "did:plc:other"
        });

        let mut sweep_events = SweepAccumulator::default();
        let mut diffs = Vec::new();
        compare_json_redacted(&ts_event, &rs_event, &[], &mut diffs);
        assert!(!diffs.is_empty(), "must detect actual divergences");
        for d in diffs {
            sweep_events.record_diff(d);
        }

        let mut sweep_statuses = SweepAccumulator::default();
        let mut status_diffs = Vec::new();
        compare_json_redacted(
            &json!({"comment": "CANARY_COMMENT_SECRET", "tags": ["https://canary-evil.example/path"]}),
            &json!({"comment": "other", "tags": []}),
            &[],
            &mut status_diffs,
        );
        for d in status_diffs {
            sweep_statuses.record_diff(d);
        }

        // 2. Feed canary PII through CBOR failure buckets.
        let mut cbor = CborSweepAccumulator {
            total: 2,
            ..Default::default()
        };
        cbor.record_failure(CborFailureReason::InvalidSignature, true, false);
        cbor.record_failure(CborFailureReason::DecodeError, false, true);

        // 3. Feed canary PII through Twin Replay HTTP, skipped, & DB diff paths.
        let mut replay = TwinReplayAccumulator::default();
        replay.record_skipped("did:plc:canarysecret123#CANARY_COMMENT_SECRET");
        replay.record_http_diff(
            "did:plc:canarysecret123#CANARY_COMMENT_SECRET",
            200,
            400,
            Some("canary@secret.example"),
            Some("https://canary-evil.example/path"),
        );
        replay.record_db_diff(
            "moderation_event",
            "comment",
            "at://did:plc:canarysecret123/app.bsky.feed.post/xyz",
            MismatchKind::ValueDiffers,
            ValueShape::of_opt_str(Some("CANARY_COMMENT_SECRET")),
            ValueShape::of_opt_str(Some("other")),
        );

        let mut report = RedactedReport {
            overall_pass: false,
            sweep_events: sweep_events.into_report(),
            sweep_statuses: sweep_statuses.into_report(),
            cbor_labels: cbor.into_report(),
            twin_replay: replay.into_report(),
            cutover_rehearsal: CutoverRehearsalReport::default(),
        };
        report.compute_overall_pass();
        assert!(!report.overall_pass);

        let formatted = report.format_summary();
        for canary in canaries {
            assert!(
                !formatted.contains(canary),
                "redacted report leaked canary substring: {canary}"
            );
        }
        // Also check partial substrings of the canaries.
        for fragment in ["canarysecret", "CANARY_COMMENT", "canary-evil", "canary@"] {
            assert!(
                !formatted.contains(fragment),
                "redacted report leaked canary fragment: {fragment}"
            );
        }
    }
}
