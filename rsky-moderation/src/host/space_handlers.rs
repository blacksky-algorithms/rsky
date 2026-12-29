use crate::authz::Authorized;
use crate::host::OzoneHost;
#[cfg(any(feature = "postgres", test))]
use crate::space_remote::BlobIntegrity;
use crate::space_remote::{SpaceBlob, SpaceReportGate, SpaceVideo};
use crate::store::ModerationStorage;
use rsky_moderation_core::command::{CreateReportCmd, CreateReportOutput, EmitEventCmd};
use rsky_moderation_core::{enforce_label_allowlist, ModError, ModSubject};
use serde_json::Value;

#[cfg(any(feature = "postgres", test))]
pub const MAX_SPACE_BLOB_BYTES: usize = 10 * 1024 * 1024;

#[cfg(any(feature = "postgres", test))]
const SAFE_BLOB_MIME_ALLOWLIST: &[&str] = &[
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "video/mp4",
    "video/webm",
];

pub(crate) fn space_blob_not_found() -> ModError {
    ModError::HttpNotFound {
        code: "NotFound",
        msg: "space blob not found".to_owned(),
    }
}

#[cfg(any(feature = "postgres", test))]
pub(crate) fn map_space_blob_error(err: crate::space_remote::LabelerCallError) -> ModError {
    match err {
        crate::space_remote::LabelerCallError::NotFound => space_blob_not_found(),
        crate::space_remote::LabelerCallError::TooLarge => {
            ModError::BadGateway("space blob exceeds maximum size".to_owned())
        }
        crate::space_remote::LabelerCallError::Transient(_) => {
            ModError::Unavailable("space blob fetch temporarily unavailable".to_owned())
        }
        crate::space_remote::LabelerCallError::SpaceForbidden
        | crate::space_remote::LabelerCallError::SessionInvalid => {
            ModError::Unavailable("space blob fetch unauthorized".to_owned())
        }
        crate::space_remote::LabelerCallError::AlreadyExists
        | crate::space_remote::LabelerCallError::Permanent(_) => {
            ModError::Internal("space blob fetch failed".to_owned())
        }
    }
}

#[cfg(any(feature = "postgres", test))]
pub(crate) fn validate_space_video(video: SpaceVideo) -> Result<SpaceVideo, ModError> {
    if [&video.playlist, &video.thumbnail]
        .iter()
        .all(|link| link.starts_with("https://"))
    {
        Ok(video)
    } else {
        Err(ModError::BadGateway(
            "space video link is not https".to_owned(),
        ))
    }
}

pub(crate) fn space_record_not_found() -> ModError {
    ModError::NotFound {
        code: "RecordNotFound",
        msg: "record not found".to_owned(),
    }
}

#[cfg(any(feature = "postgres", test))]
pub(crate) fn normalize_and_validate_blob_mime(raw: &str) -> Result<String, ModError> {
    let base = raw
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if SAFE_BLOB_MIME_ALLOWLIST.contains(&base.as_str()) {
        Ok(base)
    } else {
        Err(ModError::UnsupportedMediaType(
            "unsupported space blob content type".to_owned(),
        ))
    }
}

#[cfg(any(feature = "postgres", test))]
pub(crate) fn validate_space_blob(
    expected_cid: &str,
    blob: SpaceBlob,
) -> Result<SpaceBlob, ModError> {
    if blob.bytes.len() > MAX_SPACE_BLOB_BYTES {
        return Err(ModError::BadGateway(
            "space blob exceeds maximum size".to_owned(),
        ));
    }
    let content_type = normalize_and_validate_blob_mime(&blob.content_type)?;
    if blob.integrity == BlobIntegrity::RawCid
        && rsky_common::ipld::verify_raw_cid_sha256(expected_cid, &blob.bytes).is_err()
    {
        tracing::warn!(
            error_class = "cid_mismatch",
            "space blob failed CID digest verification"
        );
        return Err(ModError::BadGateway(
            "space blob failed integrity verification".to_owned(),
        ));
    }
    Ok(SpaceBlob {
        bytes: blob.bytes,
        content_type,
        integrity: blob.integrity,
    })
}

/// Unique blob CIDs in document order, from typed blobs and legacy `{ cid, mimeType }` refs.
#[cfg(any(feature = "postgres", test))]
fn extract_snapshot_blob_cids(snapshot: &Value) -> Vec<String> {
    fn blob_cid(map: &serde_json::Map<String, Value>) -> Option<&str> {
        match map.get("$type") {
            Some(t) if t.as_str() == Some("blob") => {
                let r = map.get("ref")?;
                r.get("$link").unwrap_or(r).as_str()
            }
            Some(_) => None,
            None => {
                map.get("mimeType")?.as_str()?;
                map.get("cid")?.as_str()
            }
        }
    }
    fn walk(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if let Some(cid) = blob_cid(map) {
                    if !out.iter().any(|c| c == cid) {
                        out.push(cid.to_owned());
                    }
                }
                map.values().for_each(|v| walk(v, out));
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(snapshot, &mut out);
    out
}

#[cfg(feature = "postgres")]
pub(crate) use pg::*;

fn storage_unavailable(op: &str) -> ModError {
    ModError::Unavailable(format!("moderation storage is not configured for {op}"))
}

pub(crate) async fn do_space_create_report_gated(
    host: &OzoneHost,
    authorized: Authorized<CreateReportCmd>,
    gate: Option<&SpaceReportGate>,
) -> Result<CreateReportOutput, ModError> {
    let (cmd, grant) = authorized.into_parts();
    if cmd.reason_type.trim().is_empty() {
        return Err(ModError::InvalidRequest(
            "reasonType is required".to_owned(),
        ));
    }
    let Some(reporter) = grant.actor_did.clone() else {
        return Err(ModError::Forbidden(
            "space reports require an authenticated reporter".to_owned(),
        ));
    };
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = (cmd, reporter, gate);
            Err(storage_unavailable("do_space_create_report"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
            let Some(gate) = gate else {
                return Err(ModError::Unavailable(
                    "space report gate is not configured".to_owned(),
                ));
            };
            pg::create_report(host, ozone, cmd, reporter, gate).await
        }
    }
}

pub(crate) async fn do_space_emit_event(
    host: &OzoneHost,
    authorized: Authorized<EmitEventCmd>,
) -> Result<Value, ModError> {
    let (cmd, grant) = authorized.into_parts();
    if cmd.mod_tool.is_some() || cmd.external_id.is_some() {
        return Err(ModError::InvalidRequest(
            "modTool and externalId are not supported on space subjects".to_owned(),
        ));
    }
    enforce_label_allowlist(&cmd.event, &grant)?;
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = cmd;
            Err(storage_unavailable("do_space_emit_event"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => pg::emit_event(host, ozone, cmd).await,
    }
}

pub(crate) async fn do_space_get_event_view(
    host: &OzoneHost,
    scope: &crate::authz::ReadScope,
    id: i64,
) -> Result<Value, ModError> {
    #[cfg(feature = "postgres")]
    {
        let row = pg::do_space_get_event(host, scope, id)
            .await?
            .ok_or_else(|| ModError::NotFound {
                code: "NotFound",
                msg: format!("moderation event {id} not found"),
            })?;
        crate::host::public_handlers::to_json(&rsky_moderation_core::views::ModEventViewDetail {
            event_view: pg::space_event_view(&row),
            subject_blobs: Vec::new(),
        })
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (host, scope, id);
        Err(storage_unavailable("do_space_get_event"))
    }
}

pub(crate) async fn do_space_get_blob(
    host: &OzoneHost,
    scope: &crate::authz::ReadScope,
    subject: &ModSubject,
    cid: &str,
) -> Result<SpaceBlob, ModError> {
    #[cfg(feature = "postgres")]
    {
        pg::get_space_blob(host, scope, subject, cid).await
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (host, scope, subject, cid);
        Err(storage_unavailable("do_space_get_blob"))
    }
}

pub(crate) async fn do_space_get_video(
    host: &OzoneHost,
    scope: &crate::authz::ReadScope,
    subject: &ModSubject,
    cid: &str,
) -> Result<SpaceVideo, ModError> {
    #[cfg(feature = "postgres")]
    {
        pg::get_space_video(host, scope, subject, cid).await
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (host, scope, subject, cid);
        Err(storage_unavailable("do_space_get_video"))
    }
}

#[cfg(feature = "postgres")]
mod pg {
    use crate::authz::ReadScope;
    use crate::host::OzoneHost;
    use crate::store::ozone_pg::OzonePgStore;
    use crate::store::space_pg::{
        commit_space_transition, get_space_event_with, get_space_status_with,
        is_member_banned_with, list_active_space_labels_with, load_space_report_snapshots_with,
        query_space_events_with, query_space_statuses_with, SpaceEventQuery, SpaceEventRow,
        SpaceStatusQuery, SpaceStatusRow,
    };
    use crate::store::ModerationStorage;
    use rsky_moderation_core::command::{CreateReportCmd, CreateReportOutput, EmitEventCmd};
    use rsky_moderation_core::space_sm::{
        append_appview_record_takedown, attach_report_snapshot, compute_space_transition,
        SpaceSubjectType, EVT_ACKNOWLEDGE, EVT_COMMENT, EVT_ESCALATE, EVT_LABEL, EVT_MUTE,
        EVT_REPORT, EVT_RESOLVE_APPEAL, EVT_REVERSE_TAKEDOWN, EVT_TAG, EVT_TAKEDOWN, EVT_UNMUTE,
    };
    use rsky_moderation_core::views::{
        LabelView, ModEventDetail, ModEventView, ModSubjectView, RecordViewDetail,
        RepoModerationView, RepoViewStub, SubjectStatusView,
    };
    use rsky_moderation_core::{Did, ModError, ModSubject, SpaceRef};
    use serde_json::{json, Value};

    fn space_of(subject: &ModSubject) -> Option<String> {
        match subject {
            ModSubject::SpaceRecord { space, .. }
            | ModSubject::SpaceMember { space, .. }
            | ModSubject::Space(space) => Some(space.to_string()),
            ModSubject::Account(_)
            | ModSubject::PublicRecord { .. }
            | ModSubject::ChatMessage { .. } => None,
        }
    }

    fn author_of(subject: &ModSubject) -> Option<&Did> {
        match subject {
            ModSubject::SpaceRecord { author, .. } => Some(author),
            ModSubject::SpaceMember { member, .. } => Some(member),
            _ => None,
        }
    }

    pub(super) async fn create_report(
        host: &OzoneHost,
        ozone: &OzonePgStore,
        cmd: CreateReportCmd,
        reporter: Did,
        gate: &crate::space_remote::SpaceReportGate,
    ) -> Result<CreateReportOutput, ModError> {
        let tenant_did = host.tenant().labeler_did.to_string();
        let now_iso = host.clock().now_iso_ms();
        let is_appeal = rsky_moderation_core::ozone_sm::is_appeal_report(Some(&cmd.reason_type));
        let own_appeal = is_appeal && author_of(&cmd.subject) == Some(&reporter);
        let space_uri = space_of(&cmd.subject);
        // Fast pre-check before record hydration so banned members never trigger an upstream fetch.
        if !own_appeal {
            if let Some(space_uri) = space_uri.as_deref() {
                let client = ozone.client().await?;
                if is_member_banned_with(
                    &**client,
                    &tenant_did,
                    space_uri,
                    reporter.as_str(),
                    &now_iso,
                )
                .await?
                {
                    return Err(ModError::Forbidden(
                        "caller does not have access to this space".to_owned(),
                    ));
                }
            }
        }
        let snapshot = gate
            .admit(&reporter, &cmd.subject, &cmd.reason_type)
            .await?;
        let mut event = json!({
            "$type": EVT_REPORT,
            "reportType": cmd.reason_type,
        });
        if let (Some(reason), Some(obj)) = (&cmd.reason, event.as_object_mut()) {
            obj.insert("comment".to_owned(), Value::String(reason.clone()));
        }
        // Re-check ban atomically inside the write transaction after acquiring the advisory lock.
        let ban_guard = if own_appeal {
            None
        } else {
            space_uri
                .as_deref()
                .map(|su| (su, reporter.as_str(), now_iso.as_str()))
        };
        let outcome = commit_space_transition(
            ozone.pool(),
            &tenant_did,
            &cmd.subject,
            ban_guard,
            |current| {
                let mut plan = compute_space_transition(
                    current,
                    &tenant_did,
                    &cmd.subject,
                    &event,
                    reporter.as_str(),
                    &now_iso,
                )?;
                if let Some(s) = snapshot {
                    attach_report_snapshot(&mut plan, s)?;
                }
                Ok(plan)
            },
        )
        .await?;
        let id = outcome
            .event_id
            .ok_or_else(|| ModError::Internal("space report has no event id".to_owned()))?;
        Ok(CreateReportOutput {
            id,
            reason_type: cmd.reason_type,
            reason: cmd.reason,
            subject: cmd.raw_subject,
            reported_by: reporter.to_string(),
            created_at: now_iso,
        })
    }

    pub(super) async fn emit_event(
        host: &OzoneHost,
        ozone: &OzonePgStore,
        cmd: EmitEventCmd,
    ) -> Result<Value, ModError> {
        let tenant_did = host.tenant().labeler_did.to_string();
        let now_iso = host.clock().now_iso_ms();
        let push_appview = host.tenant().has_appview_push_target();
        let event_type = cmd
            .event
            .get("$type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let outcome =
            commit_space_transition(ozone.pool(), &tenant_did, &cmd.subject, None, |current| {
                let mut plan = compute_space_transition(
                    current,
                    &tenant_did,
                    &cmd.subject,
                    &cmd.event,
                    cmd.created_by.as_str(),
                    &now_iso,
                )?;
                if push_appview {
                    append_appview_record_takedown(
                        &mut plan,
                        &tenant_did,
                        &cmd.subject,
                        &event_type,
                    )?;
                }
                Ok(plan)
            })
            .await?;
        let id = outcome
            .event_id
            .ok_or_else(|| ModError::Internal("space event has no id".to_owned()))?;
        Ok(json!({
            "id": id,
            "event": cmd.event,
            "subject": cmd.raw_subject,
            "subjectBlobCids": [],
            "createdBy": cmd.created_by.to_string(),
            "createdAt": now_iso,
        }))
    }

    fn pg_store(host: &OzoneHost) -> Result<&OzonePgStore, ModError> {
        match host.storage() {
            ModerationStorage::Postgres { ozone } => Ok(ozone),
            ModerationStorage::InMemoryStub => Err(ModError::Unavailable(
                "moderation storage is not configured".to_owned(),
            )),
        }
    }

    pub(crate) async fn do_space_query_statuses(
        host: &OzoneHost,
        scope: &ReadScope,
        filter: &SpaceStatusQuery,
    ) -> Result<Vec<SpaceStatusRow>, ModError> {
        let client = pg_store(host)?.client().await?;
        query_space_statuses_with(&**client, scope, filter).await
    }

    pub(crate) async fn do_space_query_events(
        host: &OzoneHost,
        scope: &ReadScope,
        filter: &SpaceEventQuery,
    ) -> Result<Vec<SpaceEventRow>, ModError> {
        let client = pg_store(host)?.client().await?;
        query_space_events_with(&**client, scope, filter).await
    }

    pub(crate) async fn do_space_get_event(
        host: &OzoneHost,
        scope: &ReadScope,
        id: i64,
    ) -> Result<Option<SpaceEventRow>, ModError> {
        let client = pg_store(host)?.client().await?;
        get_space_event_with(&**client, scope, id).await
    }

    pub(super) fn space_subject_view(
        subject_type: &str,
        subject_key: &str,
        author_did: &str,
        record_cid: Option<&str>,
    ) -> ModSubjectView {
        match SpaceSubjectType::try_from_str(subject_type) {
            Ok(SpaceSubjectType::Record) => ModSubjectView::StrongRef {
                uri: subject_key.to_owned(),
                cid: record_cid.filter(|c| !c.is_empty()).map(ToOwned::to_owned),
            },
            Ok(SpaceSubjectType::Member) => ModSubjectView::RepoRef {
                did: author_did.to_owned(),
            },
            // Whole-space (and any unknown) rows carry the space URI rather than bare repoRef
            // so clients never mistake a space report for a report on the owner's public account.
            Ok(SpaceSubjectType::Space) | Err(_) => ModSubjectView::StrongRef {
                uri: subject_key.to_owned(),
                cid: None,
            },
        }
    }

    pub(crate) fn space_status_view(row: &SpaceStatusRow) -> SubjectStatusView {
        let s = &row.status;
        SubjectStatusView {
            id: row.id,
            subject: space_subject_view(
                &s.subject_type,
                &s.subject_key,
                &s.author_did,
                s.record_cid.as_deref(),
            ),
            subject_blob_cids: Vec::new(),
            review_state: s.review_state.clone(),
            takendown: s.takendown,
            created_at: s.created_at.clone(),
            updated_at: s.updated_at.clone(),
            priority_score: s.priority_score,
            comment: s.comment.clone(),
            mute_until: s.mute_until.clone(),
            mute_reporting_until: None,
            last_reviewed_at: s.last_reviewed_at.clone(),
            last_reviewed_by: s.last_reviewed_by.clone(),
            last_reported_at: s.last_reported_at.clone(),
            last_appealed_at: s.last_appealed_at.clone(),
            suspend_until: s.suspend_until.clone(),
            appealed: s.appealed,
            tags: s.tags.clone(),
            age_assurance_state: None,
            age_assurance_updated_by: None,
            subject_repo_handle: None,
        }
    }

    pub(crate) async fn do_space_get_record(
        host: &OzoneHost,
        scope: Option<&ReadScope>,
        subject: &ModSubject,
        typ: Option<&'static str>,
    ) -> Result<RecordViewDetail, ModError> {
        let ModSubject::SpaceRecord {
            space, author, cid, ..
        } = subject
        else {
            return Err(ModError::InvalidRequest(
                "a space record subject is required".to_owned(),
            ));
        };
        let Some(scope) = scope.filter(|s| s.space_access().allows_space(space)) else {
            return Err(super::space_record_not_found());
        };
        let tenant_did = scope.tenant_did().as_str();
        let uri = subject.canonical_key();
        let client = pg_store(host)?.client().await?;
        let Some(status) = get_space_status_with(&**client, scope, &uri).await? else {
            return Err(super::space_record_not_found());
        };
        let snapshot = load_space_report_snapshots_with(&**client, scope, &uri)
            .await?
            .into_iter()
            .next();
        // The snapshot's own CID wins because it identifies the content returned in `value`.
        let record_cid = snapshot
            .as_ref()
            .and_then(|s| s.get("cid"))
            .and_then(Value::as_str)
            .or(status.status.record_cid.as_deref())
            .filter(|c| !c.is_empty())
            .map(ToOwned::to_owned);
        let now_iso = host.clock().now_iso_ms();
        let labels = list_active_space_labels_with(&**client, scope, &uri, &now_iso)
            .await?
            .into_iter()
            .map(|l| LabelView {
                ver: 1,
                src: tenant_did.to_owned(),
                uri: uri.clone(),
                cid: record_cid.clone(),
                val: l.val,
                neg: None,
                cts: l.created_at,
                exp: l.exp,
                sig: None,
            })
            .collect();
        let cid = record_cid.or_else(|| cid.clone()).unwrap_or_default();
        let value = snapshot.map_or_else(
            || json!({}),
            |snap| match snap.get("value") {
                Some(v @ Value::Object(_)) => v.clone(),
                _ => snap,
            },
        );
        let blob_cids = super::extract_snapshot_blob_cids(&value);
        Ok(RecordViewDetail {
            typ,
            uri,
            cid,
            value,
            blobs: Vec::new(),
            blob_cids,
            indexed_at: status.status.created_at.clone(),
            moderation: RepoModerationView {
                subject_status: Some(space_status_view(&status)),
            },
            repo: RepoViewStub {
                did: author.to_string(),
                handle: crate::host::public_handlers::INVALID_HANDLE.to_owned(),
                related_records: Vec::new(),
                indexed_at: now_iso,
                moderation: RepoModerationView::default(),
            },
            labels,
        })
    }

    fn meta_str(meta: &Value, key: &str) -> Option<String> {
        meta.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
    }

    fn meta_i32(meta: &Value, key: &str) -> Option<i32> {
        meta.get(key)
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok())
    }

    fn meta_str_vec(meta: &Value, key: &str) -> Vec<String> {
        meta.get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn space_event_view(row: &SpaceEventRow) -> ModEventView<i64> {
        let comment = row.comment.clone();
        let meta = &row.meta;
        let detail = match row.action.as_str() {
            EVT_REPORT => ModEventDetail::Report {
                comment,
                is_reporter_muted: false,
                report_type: meta_str(meta, "reportType"),
                appeal_submitted_by: None,
                appeal_action_type: None,
                appeal_action_id: None,
                appeal_label: None,
            },
            EVT_LABEL => ModEventDetail::Label {
                comment,
                duration_in_hours: meta_i32(meta, "durationInHours"),
                create_label_vals: meta_str_vec(meta, "createLabelVals"),
                negate_label_vals: meta_str_vec(meta, "negateLabelVals"),
            },
            EVT_TAG => ModEventDetail::Tag {
                comment,
                add: meta_str_vec(meta, "add"),
                remove: meta_str_vec(meta, "remove"),
            },
            EVT_MUTE => ModEventDetail::Mute {
                comment,
                duration_in_hours: meta_i32(meta, "durationInHours"),
            },
            EVT_UNMUTE => ModEventDetail::Unmute { comment },
            EVT_TAKEDOWN => ModEventDetail::Takedown {
                comment,
                duration_in_hours: meta_i32(meta, "durationInHours"),
                acknowledge_account_subjects: None,
                policies: None,
                target_services: None,
                severity_level: None,
                strike_count: None,
                strike_expires_at: None,
                create_label_vals: None,
                negate_label_vals: None,
            },
            EVT_REVERSE_TAKEDOWN => ModEventDetail::ReverseTakedown {
                comment,
                policies: None,
                severity_level: None,
                strike_count: None,
            },
            EVT_ACKNOWLEDGE => ModEventDetail::Acknowledge {
                comment,
                acknowledge_account_subjects: None,
                create_label_vals: None,
                negate_label_vals: None,
            },
            EVT_ESCALATE => ModEventDetail::Escalate {
                comment,
                create_label_vals: None,
                negate_label_vals: None,
            },
            EVT_RESOLVE_APPEAL => ModEventDetail::ResolveAppeal { comment },
            EVT_COMMENT => ModEventDetail::Comment {
                comment,
                sticky: meta.get("sticky").and_then(Value::as_bool),
            },
            _ => ModEventDetail::Comment {
                comment,
                sticky: None,
            },
        };
        let subject = space_subject_view(
            &row.subject_type,
            &row.subject_key,
            &row.author_did,
            row.record_cid.as_deref(),
        );
        ModEventView {
            id: row.id,
            event: detail,
            subject,
            subject_blob_cids: Vec::new(),
            created_by: row.created_by.clone(),
            created_at: row.created_at.clone(),
            mod_tool: None,
        }
    }

    pub(crate) fn format_space_event_view(row: &SpaceEventRow) -> Value {
        serde_json::to_value(space_event_view(row)).unwrap_or(Value::Null)
    }

    struct ReportedBlob<'a> {
        client: &'a dyn crate::space_remote::LabelerXrpcClient,
        labeler_did: &'a Did,
        space: &'a SpaceRef,
        author: &'a Did,
    }

    async fn reported_blob<'a>(
        host: &'a OzoneHost,
        scope: &ReadScope,
        subject: &'a ModSubject,
        cid: &str,
    ) -> Result<ReportedBlob<'a>, ModError> {
        let ModSubject::SpaceRecord { space, author, .. } = subject else {
            return Err(ModError::InvalidRequest(
                "space blob requires a space record subject".to_owned(),
            ));
        };
        let ozone = pg_store(host)?;
        let pg_client = ozone.client().await?;
        let snapshots =
            load_space_report_snapshots_with(&**pg_client, scope, &subject.canonical_key()).await?;
        if !snapshots.iter().any(|snap| {
            super::extract_snapshot_blob_cids(snap)
                .iter()
                .any(|c| c == cid)
        }) {
            return Err(super::space_blob_not_found());
        }
        let Some((client, labeler_did)) = host.space_client() else {
            return Err(ModError::Unavailable(
                "space blob client is not configured".to_owned(),
            ));
        };
        Ok(ReportedBlob {
            client,
            labeler_did,
            space,
            author,
        })
    }

    pub(super) async fn get_space_video(
        host: &OzoneHost,
        scope: &ReadScope,
        subject: &ModSubject,
        cid: &str,
    ) -> Result<crate::space_remote::SpaceVideo, ModError> {
        let reported = reported_blob(host, scope, subject, cid).await?;
        let req = crate::space_remote::SpaceGetVideo {
            space: reported.space.to_string(),
            repo: reported.author.to_string(),
            cid: cid.to_owned(),
            subject_uri: subject.canonical_key(),
        };
        let video = reported
            .client
            .space_get_video(reported.labeler_did, req)
            .await
            .map_err(super::map_space_blob_error)?
            .ok_or_else(super::space_blob_not_found)?;
        super::validate_space_video(video)
    }

    pub(super) async fn get_space_blob(
        host: &OzoneHost,
        scope: &ReadScope,
        subject: &ModSubject,
        cid: &str,
    ) -> Result<crate::space_remote::SpaceBlob, ModError> {
        let ReportedBlob {
            client: labeler_client,
            labeler_did,
            space,
            author,
        } = reported_blob(host, scope, subject, cid).await?;
        let req = crate::space_remote::SpaceGetBlob {
            space: space.to_string(),
            repo: author.to_string(),
            cid: cid.to_owned(),
            max_bytes: super::MAX_SPACE_BLOB_BYTES,
            subject_uri: Some(subject.canonical_key()),
        };
        let blob = labeler_client
            .space_get_blob(labeler_did, req)
            .await
            .map_err(super::map_space_blob_error)?
            .ok_or_else(super::space_blob_not_found)?;
        super::validate_space_blob(cid, blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn video_links_must_both_be_https() {
        let video = |playlist: &str, thumbnail: &str| SpaceVideo {
            playlist: playlist.to_owned(),
            thumbnail: thumbnail.to_owned(),
        };
        let secure = video(
            "https://video.example.test/playlist.m3u8",
            "https://video.example.test/thumbnail.jpg",
        );
        assert_eq!(validate_space_video(secure.clone()).ok(), Some(secure));
        for insecure in [
            video(
                "http://video.example.test/playlist.m3u8",
                "https://video.example.test/thumbnail.jpg",
            ),
            video(
                "https://video.example.test/playlist.m3u8",
                "data:image/png,",
            ),
            video("", ""),
        ] {
            let err = validate_space_video(insecure).expect_err("insecure link");
            assert_eq!(err.http_status_code(), 502);
        }
    }

    #[test]
    fn blob_mime_validation_allows_safe_media_and_rejects_unsafe() {
        for (raw, expected) in [
            ("image/jpeg", "image/jpeg"),
            ("IMAGE/PNG; charset=binary", "image/png"),
            ("image/webp", "image/webp"),
            ("image/gif", "image/gif"),
            ("video/mp4; codecs=avc1", "video/mp4"),
            ("video/webm", "video/webm"),
        ] {
            let normalized = normalize_and_validate_blob_mime(raw);
            assert_eq!(normalized.ok().as_deref(), Some(expected));
        }

        for unsafe_mime in [
            "image/svg+xml",
            "image/svg+xml; charset=utf-8",
            "text/html",
            "text/html; charset=utf-8",
            "application/javascript",
            "application/octet-stream",
            "",
        ] {
            let err = normalize_and_validate_blob_mime(unsafe_mime);
            assert!(
                matches!(err, Err(ModError::UnsupportedMediaType(_))),
                "mime `{unsafe_mime}` must be rejected with 415"
            );
        }
    }

    #[test]
    fn blob_size_cap_and_cid_integrity_validation() {
        use sha2::{Digest, Sha256};

        let exact_bytes = vec![0u8; MAX_SPACE_BLOB_BYTES];
        let exact_cid =
            rsky_common::ipld::sha256_to_cid(Sha256::digest(&exact_bytes).to_vec()).to_string();
        let exact = validate_space_blob(
            &exact_cid,
            SpaceBlob::raw(exact_bytes, "image/png".to_owned()),
        );
        assert!(exact.is_ok());

        let too_large = validate_space_blob(
            &exact_cid,
            SpaceBlob::raw(vec![0u8; MAX_SPACE_BLOB_BYTES + 1], "image/png".to_owned()),
        );
        assert!(matches!(too_large, Err(ModError::BadGateway(_))));

        let corrupted = validate_space_blob(
            &exact_cid,
            SpaceBlob::raw(b"corrupted".to_vec(), "image/png".to_owned()),
        );
        assert!(matches!(corrupted, Err(ModError::BadGateway(_))));

        let bad_cid = validate_space_blob(
            "not-a-cid",
            SpaceBlob::raw(b"hello".to_vec(), "image/png".to_owned()),
        );
        assert!(matches!(bad_cid, Err(ModError::BadGateway(_))));

        let cbor_bytes = rsky_common::struct_to_cbor(&json!({"a": 1})).expect("cbor");
        let cbor_cid = rsky_common::ipld::cid_for_cbor(&json!({"a": 1}))
            .expect("cbor cid")
            .to_string();
        let non_raw = validate_space_blob(
            &cbor_cid,
            SpaceBlob::raw(cbor_bytes, "image/png".to_owned()),
        );
        assert!(matches!(non_raw, Err(ModError::BadGateway(_))));

        // TrustedProxyTransformed skips raw SHA-256 CID verification while still enforcing
        // size caps and the MIME allowlist.
        let transformed = validate_space_blob(
            &exact_cid,
            SpaceBlob::trusted_proxy_transformed(
                b"resized-webp-bytes".to_vec(),
                "IMAGE/WEBP; charset=binary".to_owned(),
            ),
        )
        .expect("trusted proxy transformed media must be accepted");
        assert_eq!(transformed.bytes, b"resized-webp-bytes");
        assert_eq!(transformed.content_type, "image/webp");
        assert_eq!(
            transformed.integrity,
            BlobIntegrity::TrustedProxyTransformed
        );

        let transformed_too_large = validate_space_blob(
            &exact_cid,
            SpaceBlob::trusted_proxy_transformed(
                vec![0u8; MAX_SPACE_BLOB_BYTES + 1],
                "image/webp".to_owned(),
            ),
        );
        assert!(matches!(
            transformed_too_large,
            Err(ModError::BadGateway(_))
        ));

        for bad_mime in ["text/html", "image/svg+xml"] {
            let err = validate_space_blob(
                &exact_cid,
                SpaceBlob::trusted_proxy_transformed(
                    b"resized-bytes".to_vec(),
                    bad_mime.to_owned(),
                ),
            );
            assert!(
                matches!(err, Err(ModError::UnsupportedMediaType(_))),
                "trusted proxy blob with disallowed mime `{bad_mime}` must be rejected"
            );
        }

        assert!(matches!(
            map_space_blob_error(crate::space_remote::LabelerCallError::TooLarge),
            ModError::BadGateway(_)
        ));
    }

    #[test]
    fn snapshot_blob_walker_finds_typed_and_legacy_blobs_once() {
        let image =
            |r: Value| json!({ "$type": "blob", "ref": r, "mimeType": "image/png", "size": 1 });
        let snapshot = json!({
            "uri": "at:space/did:plc:auth/community/alpha/did:plc:author/app.bsky.feed.post/1",
            "cid": "bafyreirecordcidnotablob",
            "value": {
                "$type": "app.bsky.feed.post",
                "a": [image(json!({ "$link": "bafkreilinked" })), image(json!("bafkreistring"))],
                "b": { "cid": "bafkreilegacy", "mimeType": "image/jpeg" },
                "c": image(json!({ "$link": "bafkreilinked" })),
                "d": { "$type": "other", "cid": "bafkreiother", "mimeType": "image/png" },
                "e": { "cid": "bafkreinomime" },
                "f": { "$type": "blob" },
            }
        });
        assert_eq!(
            extract_snapshot_blob_cids(&snapshot),
            ["bafkreilinked", "bafkreistring", "bafkreilegacy"]
        );
    }

    #[test]
    fn space_blob_error_mapping_redacts_upstream_details_and_space_identifiers() {
        use crate::space_remote::LabelerCallError;

        let leaked = "https://internal-pds.secret.local/xrpc/com.atproto.space.getBlob failed for at:space/did:plc:secretspace00000000001/app.example.space/private/did:plc:secretauthor0000000001/app.bsky.feed.post/1";
        for err in [
            map_space_blob_error(LabelerCallError::Transient(leaked.to_owned())),
            map_space_blob_error(LabelerCallError::Permanent(leaked.to_owned())),
            map_space_blob_error(LabelerCallError::AlreadyExists),
            map_space_blob_error(LabelerCallError::SpaceForbidden),
            map_space_blob_error(LabelerCallError::SessionInvalid),
        ] {
            let client_msg = err.client_message();
            let debug_msg = format!("{err:?}");
            for rendered in [client_msg.as_str(), debug_msg.as_str()] {
                for forbidden in [
                    "at:space/",
                    "secretspace",
                    "secretauthor",
                    "internal-pds.secret.local",
                ] {
                    assert!(
                        !rendered.contains(forbidden),
                        "leaked `{forbidden}` in `{rendered}`"
                    );
                }
            }
        }
        assert_eq!(
            map_space_blob_error(LabelerCallError::Transient(leaked.to_owned())).client_message(),
            "space blob fetch temporarily unavailable"
        );
        assert!(matches!(
            map_space_blob_error(LabelerCallError::Permanent(leaked.to_owned())),
            ModError::Internal(ref m) if m == "space blob fetch failed"
        ));
    }
}

#[cfg(all(test, feature = "postgres"))]
mod pg_tests {
    use crate::authz::ModerationAuthorizer;
    use crate::clock::FakeClock;
    use crate::config::{DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig, TenantView};
    use crate::host::OzoneHost;
    use crate::store::ozone_pg::OzonePgStore;
    use crate::store::space_pg::run_space_migrations;
    use crate::store::ModerationStorage;
    use async_trait::async_trait;
    use chrono::{TimeZone, Utc};
    use deadpool_postgres::{Config, Pool, Runtime};
    use rsky_moderation_core::command::{EmitEventCmd, GetRecordCmd, GetRecordsCmd};
    use rsky_moderation_core::{
        ActionKind, AuthzDecision, DelegatedServiceKind, Did, GrantSpec, ModError, ModSubject,
        ReadDecision, SpaceReadFilter, SpaceRef, VerifiedCaller,
    };
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tokio_postgres::NoTls;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct AllowAll;

    #[async_trait]
    impl ModerationAuthorizer for AllowAll {
        async fn authorize_command(
            &self,
            _: &VerifiedCaller,
            _: &TenantView,
            _: ActionKind,
            _: Option<&ModSubject>,
        ) -> Result<AuthzDecision, ModError> {
            Ok(AuthzDecision::Allow(GrantSpec::default()))
        }

        async fn read_scope(
            &self,
            _: &VerifiedCaller,
            _: &TenantView,
            _: ActionKind,
        ) -> Result<ReadDecision, ModError> {
            Ok(ReadDecision {
                can_read_public: true,
                space_access: SpaceReadFilter::AllForTenant,
            })
        }
    }

    fn host(pool: &Pool, labeler: &Did) -> Result<OzoneHost, Box<dyn std::error::Error>> {
        Ok(OzoneHost::new(
            TenantConfig {
                labeler_did: labeler.clone(),
                public_url: "http://localhost".to_owned(),
                appview_url: None,
                appview_did: None,
                appview_push_events: false,
                pds_url: None,
                pds_did: None,
                signing_key_hex: None,
                service_tokens: ServiceTokens::default(),
                peer_mod_policy: PeerModPolicy::default(),
                daemons: DaemonConfig::default(),
            },
            Arc::new(AllowAll),
            Arc::new(FakeClock::new(
                Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0)
                    .single()
                    .ok_or("time")?,
            )),
            ModerationStorage::Postgres {
                ozone: Arc::new(OzonePgStore::new(pool.clone())),
            },
        ))
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_space_get_record_hydrates_snapshot_and_active_labels() -> TestResult {
        let mut cfg = Config::new();
        cfg.url = Some(crate::config::test_database_url()?);
        let pool = cfg.create_pool(Some(Runtime::Tokio1), NoTls)?;
        run_space_migrations(&pool).await?;
        let p = std::process::id();
        let labeler = Did::parse(format!("did:plc:spacegetlabeler{p}"))?;
        let host_a = host(&pool, &labeler)?;
        let host_b = host(&pool, &Did::parse(format!("did:plc:spacegetother{p}"))?)?;

        let author = format!("did:plc:spacegetauthor{p}");
        let space = SpaceRef {
            space_did: format!("did:plc:spacegetspace{p}"),
            space_type: "app.example.space".to_owned(),
            skey: "main".to_owned(),
        };
        let parse = |rkey: &str, cid: Option<&str>| {
            ModSubject::parse_record_uri(
                &format!("{space}/{author}/app.example.post/{rkey}"),
                cid.map(ToOwned::to_owned),
            )
        };
        let subject = parse("rec1", Some("bafyreistatuscid"))?;
        let missing = parse("missing1", None)?;
        let uri = subject.canonical_key();
        let caller = VerifiedCaller::DelegatedService {
            service: DelegatedServiceKind::ModeratorApp,
            acting_did: labeler.clone(),
        };
        let get = |host, caller, subject: &ModSubject| {
            let cmd = GetRecordCmd {
                subject: subject.clone(),
            };
            async move { OzoneHost::get_record(host, caller, cmd).await }
        };

        for (create, negate) in [
            (json!(["keep", "drop"]), json!([])),
            (json!([]), json!(["drop"])),
        ] {
            host_a
                .emit_event(
                    &caller,
                    EmitEventCmd::new(
                        json!({
                            "$type": "tools.ozone.moderation.defs#modEventLabel",
                            "createLabelVals": create,
                            "negateLabelVals": negate,
                        }),
                        subject.clone(),
                        json!({ "uri": uri }),
                        labeler.clone(),
                        Vec::new(),
                        None,
                        None,
                    )?,
                )
                .await?;
        }

        let bare = get(&host_a, &caller, &subject).await?;
        assert_eq!(bare["value"], json!({}));
        assert_eq!(bare["cid"], "bafyreistatuscid");

        let client = pool.get().await?;
        for (text, cid, created_at) in [
            ("old", "bafyreioldcid", "2026-12-18T10:00:00.000Z"),
            ("latest", "bafyreisnapcid", "2026-12-18T11:00:00.000Z"),
        ] {
            let snapshot = json!({
                "uri": uri,
                "cid": cid,
                "value": {
                    "$type": "app.example.post",
                    "text": text,
                    "image": {
                        "$type": "blob",
                        "ref": { "$link": format!("bafkrei{text}blob") },
                        "mimeType": "image/png",
                        "size": 3
                    }
                }
            });
            client
                .execute(
                    "INSERT INTO rsky_mod.space_report \
                     (tenant_did, space_did, space_type, space_uri, subject_key, author_did, \
                      reporter_did, reason_type, event_id, snapshot_json, created_at) \
                     SELECT tenant_did, space_did, space_type, space_uri, subject_key, author_did, \
                            'did:plc:reporter', 'spam', id, $3, $4 \
                     FROM rsky_mod.space_moderation_event \
                     WHERE tenant_did = $1 AND subject_key = $2 ORDER BY id DESC LIMIT 1",
                    &[&labeler.as_str(), &uri, &snapshot, &created_at],
                )
                .await?;
        }

        let view = get(&host_a, &caller, &subject).await?;
        assert!(view.get("$type").is_none());
        assert_eq!(view["uri"], json!(uri));
        assert_eq!(view["cid"], "bafyreisnapcid");
        assert_eq!(view["value"]["text"], "latest");
        assert_eq!(view["blobs"], json!([]));
        assert_eq!(view["blobCids"], json!(["bafkreilatestblob"]));
        assert_eq!(view["repo"]["did"], json!(author));
        assert_eq!(
            view["moderation"]["subjectStatus"]["subject"]["uri"],
            json!(uri)
        );
        assert!(view["moderation"]["subjectStatus"]["id"]
            .as_i64()
            .is_some_and(|id| id < 0));
        assert_eq!(
            view["labels"],
            json!([{
                "ver": 1,
                "src": labeler.as_str(),
                "uri": uri,
                "cid": "bafyreisnapcid",
                "val": "keep",
                "cts": "2026-12-18T12:00:00.000Z",
            }])
        );

        for (h, s) in [(&host_a, &missing), (&host_b, &subject)] {
            let err = get(h, &caller, s).await;
            assert!(
                matches!(
                    err,
                    Err(ModError::NotFound {
                        code: "RecordNotFound",
                        ..
                    })
                ),
                "{err:?}"
            );
        }
        assert!(matches!(
            get(&host_a, &VerifiedCaller::LegacyBasicAdmin, &subject).await,
            Err(ModError::Forbidden(_))
        ));

        let batch: Value = host_a
            .get_records(
                &caller,
                GetRecordsCmd {
                    subjects: vec![subject, missing.clone()],
                },
            )
            .await?;
        assert_eq!(
            batch["records"][0]["$type"],
            "tools.ozone.moderation.defs#recordViewDetail"
        );
        assert_eq!(batch["records"][0]["labels"], view["labels"]);
        assert_eq!(
            batch["records"][1],
            json!({
                "$type": "tools.ozone.moderation.defs#recordViewNotFound",
                "uri": missing.canonical_key(),
            })
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_timed_space_label_expires_at_boundary() -> TestResult {
        let mut cfg = Config::new();
        cfg.url = Some(crate::config::test_database_url()?);
        let pool = cfg.create_pool(Some(Runtime::Tokio1), NoTls)?;
        run_space_migrations(&pool).await?;
        let p = std::process::id();
        let labeler = Did::parse(format!("did:plc:spacetimedlbl{p}"))?;
        let author = format!("did:plc:spacetimedauth{p}");
        let space = SpaceRef {
            space_did: format!("did:plc:spacetimedspc{p}"),
            space_type: "app.example.space".to_owned(),
            skey: "main".to_owned(),
        };
        let subject = ModSubject::parse_record_uri(
            &format!("{space}/{author}/app.example.post/timed1"),
            Some("bafyreitimedcid".to_owned()),
        )?;
        let uri = subject.canonical_key();
        let caller = VerifiedCaller::DelegatedService {
            service: DelegatedServiceKind::ModeratorApp,
            acting_did: labeler.clone(),
        };
        let host_at = |hour: u32| -> Result<OzoneHost, Box<dyn std::error::Error>> {
            Ok(OzoneHost::new(
                TenantConfig {
                    labeler_did: labeler.clone(),
                    public_url: "http://localhost".to_owned(),
                    appview_url: None,
                    appview_did: None,
                    appview_push_events: false,
                    pds_url: None,
                    pds_did: None,
                    signing_key_hex: None,
                    service_tokens: ServiceTokens::default(),
                    peer_mod_policy: PeerModPolicy::default(),
                    daemons: DaemonConfig::default(),
                },
                Arc::new(AllowAll),
                Arc::new(FakeClock::new(
                    Utc.with_ymd_and_hms(2026, 12, 18, hour, 0, 0)
                        .single()
                        .ok_or("time")?,
                )),
                ModerationStorage::Postgres {
                    ozone: Arc::new(OzonePgStore::new(pool.clone())),
                },
            ))
        };

        let host_t0 = host_at(12)?;
        host_t0
            .emit_event(
                &caller,
                EmitEventCmd::new(
                    json!({
                        "$type": "tools.ozone.moderation.defs#modEventLabel",
                        "createLabelVals": ["temp-label"],
                        "durationInHours": 2,
                    }),
                    subject.clone(),
                    json!({ "uri": uri }),
                    labeler.clone(),
                    Vec::new(),
                    None,
                    None,
                )?,
            )
            .await?;

        let client = pool.get().await?;
        let exp: Option<String> = client
            .query_one(
                "SELECT exp FROM rsky_mod.space_label_record \
                 WHERE tenant_did = $1 AND subject_key = $2 AND val = 'temp-label'",
                &[&labeler.as_str(), &uri],
            )
            .await?
            .get(0);
        assert_eq!(exp.as_deref(), Some("2026-12-18T14:00:00.000Z"));
        let outbox_exp: Option<String> = client
            .query_one(
                "SELECT payload_json->'record'->>'exp' FROM rsky_mod.space_label_outbox \
                 WHERE tenant_did = $1 AND subject_key = $2 AND val = 'temp-label' \
                 ORDER BY id DESC LIMIT 1",
                &[&labeler.as_str(), &uri],
            )
            .await?
            .get(0);
        assert_eq!(outbox_exp.as_deref(), Some("2026-12-18T14:00:00.000Z"));

        let before = host_at(13)?
            .get_record(
                &caller,
                GetRecordCmd {
                    subject: subject.clone(),
                },
            )
            .await?;
        assert_eq!(before["labels"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            before["labels"][0]["exp"].as_str(),
            Some("2026-12-18T14:00:00.000Z")
        );

        let at_exp = host_at(14)?
            .get_record(&caller, GetRecordCmd { subject })
            .await?;
        assert_eq!(at_exp["labels"], json!([]));
        Ok(())
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn space_subject_view_renders_whole_space_as_strong_ref_not_repo_ref() {
        let space_uri = "at:space/did:plc:owner00000000000000000001/com.example.community/skey1";
        let record_uri =
            "at:space/did:plc:owner00000000000000000001/com.example.community/skey1/did:plc:author0000000000000000001/app.bsky.feed.post/1";
        let owner_did = "did:plc:owner00000000000000000001";
        let author_did = "did:plc:author0000000000000000001";

        let space_json = serde_json::to_value(super::pg::space_subject_view(
            rsky_moderation_core::space_sm::SUBJECT_TYPE_SPACE,
            space_uri,
            owner_did,
            Some("bafyshouldomit"),
        ))
        .expect("serialize space view");
        assert_eq!(
            space_json,
            json!({
                "$type": "com.atproto.repo.strongRef",
                "uri": space_uri,
            })
        );
        assert!(space_json.get("did").is_none());
        assert!(space_json.get("cid").is_none());

        let record_json = serde_json::to_value(super::pg::space_subject_view(
            rsky_moderation_core::space_sm::SUBJECT_TYPE_RECORD,
            record_uri,
            author_did,
            Some("bafyreipostcid"),
        ))
        .expect("serialize record view");
        assert_eq!(
            record_json,
            json!({
                "$type": "com.atproto.repo.strongRef",
                "uri": record_uri,
                "cid": "bafyreipostcid",
            })
        );

        let member_json = serde_json::to_value(super::pg::space_subject_view(
            rsky_moderation_core::space_sm::SUBJECT_TYPE_MEMBER,
            &format!("{space_uri}#{author_did}"),
            author_did,
            None,
        ))
        .expect("serialize member view");
        assert_eq!(
            member_json,
            json!({
                "$type": "com.atproto.admin.defs#repoRef",
                "did": author_did,
            })
        );
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn space_event_view_projects_meta_fields_for_every_action() {
        use crate::store::space_pg::SpaceEventRow;
        use rsky_moderation_core::space_sm::{
            EVT_LABEL, EVT_MUTE, EVT_REPORT, EVT_TAG, EVT_TAKEDOWN,
        };

        let make = |action: &str, comment: Option<&str>, meta: Value| {
            SpaceEventRow {
            id: -7,
            tenant_did: "did:plc:tenant0000000000000001".to_owned(),
            space_did: "did:plc:owner00000000000000001".to_owned(),
            space_type: "com.example.space".to_owned(),
            space_uri: "at:space/did:plc:owner00000000000000001/com.example.space/s1".to_owned(),
            subject_key: "at:space/did:plc:owner00000000000000001/com.example.space/s1/did:plc:author0000000000000001/app.bsky.feed.post/1".to_owned(),
            subject_type: rsky_moderation_core::space_sm::SUBJECT_TYPE_RECORD.to_owned(),
            author_did: "did:plc:author0000000000000001".to_owned(),
            record_cid: Some("bafyreirecord".to_owned()),
            action: action.to_owned(),
            created_by: "did:plc:mod000000000000000001".to_owned(),
            comment: comment.map(ToOwned::to_owned),
            meta,
            created_at: "2026-12-18T12:00:00.000Z".to_owned(),
        }
        };

        let report = super::pg::format_space_event_view(&make(
            EVT_REPORT,
            Some("bad"),
            json!({ "reportType": "com.atproto.moderation.defs#reasonSpam" }),
        ));
        assert_eq!(report["id"], json!(-7));
        assert_eq!(
            report["event"],
            json!({
                "$type": EVT_REPORT,
                "comment": "bad",
                "isReporterMuted": false,
                "reportType": "com.atproto.moderation.defs#reasonSpam",
            })
        );
        assert!(report.get("modTool").is_none());

        let label = super::pg::format_space_event_view(&make(
            EVT_LABEL,
            None,
            json!({
                "createLabelVals": ["spam"],
                "negateLabelVals": ["nsfw"],
                "durationInHours": 24,
            }),
        ));
        assert_eq!(
            label["event"],
            json!({
                "$type": EVT_LABEL,
                "durationInHours": 24,
                "createLabelVals": ["spam"],
                "negateLabelVals": ["nsfw"],
            })
        );

        let tag = super::pg::format_space_event_view(&make(
            EVT_TAG,
            None,
            json!({ "add": ["a"], "remove": ["b"] }),
        ));
        assert_eq!(
            tag["event"],
            json!({ "$type": EVT_TAG, "add": ["a"], "remove": ["b"] })
        );

        let mute = super::pg::format_space_event_view(&make(
            EVT_MUTE,
            None,
            json!({ "durationInHours": 6 }),
        ));
        assert_eq!(
            mute["event"],
            json!({ "$type": EVT_MUTE, "durationInHours": 6 })
        );

        let takedown = super::pg::format_space_event_view(&make(
            EVT_TAKEDOWN,
            Some("td"),
            json!({ "durationInHours": 48 }),
        ));
        assert_eq!(
            takedown["event"],
            json!({ "$type": EVT_TAKEDOWN, "comment": "td", "durationInHours": 48 })
        );
    }
}
