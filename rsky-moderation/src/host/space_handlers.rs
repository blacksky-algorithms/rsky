use crate::authz::Authorized;
use crate::host::OzoneHost;
use crate::space_remote::{SpaceBlob, SpaceReportGate};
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

#[cfg(feature = "postgres")]
fn space_record_not_found() -> ModError {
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
        Err(ModError::InvalidRequest(
            "unsupported space blob content type".to_owned(),
        ))
    }
}

#[cfg(any(feature = "postgres", test))]
pub(crate) fn validate_space_blob(blob: SpaceBlob) -> Result<SpaceBlob, ModError> {
    if blob.bytes.len() > MAX_SPACE_BLOB_BYTES {
        return Err(ModError::InvalidRequest(
            "space blob exceeds maximum size".to_owned(),
        ));
    }
    let content_type = normalize_and_validate_blob_mime(&blob.content_type)?;
    Ok(SpaceBlob {
        bytes: blob.bytes,
        content_type,
    })
}

#[cfg(any(feature = "postgres", test))]
pub(crate) fn collect_blob_cids(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if map.get("$type").and_then(Value::as_str) == Some("blob") {
                let cid = match map.get("ref") {
                    Some(Value::Object(r)) => r.get("$link").and_then(Value::as_str),
                    Some(Value::String(s)) => Some(s.as_str()),
                    _ => None,
                };
                out.extend(cid.map(ToOwned::to_owned));
            }
            for v in map.values() {
                collect_blob_cids(v, out);
            }
        }
        Value::Array(items) => {
            for v in items {
                collect_blob_cids(v, out);
            }
        }
        _ => {}
    }
}

#[cfg(any(feature = "postgres", test))]
pub(crate) fn snapshot_references_cid(snapshot: &Value, cid: &str) -> bool {
    let mut cids = Vec::new();
    collect_blob_cids(snapshot, &mut cids);
    cids.iter().any(|c| c == cid)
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
            event_view: pg::format_space_event_view(&row),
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
        attach_report_snapshot, compute_space_transition, EVT_REPORT,
    };
    use rsky_moderation_core::views::{
        LabelView, ModSubjectView, RecordViewDetail, RepoModerationView, RepoViewStub,
        SubjectStatusView,
    };
    use rsky_moderation_core::{Did, ModError, ModSubject};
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
        let is_appeal = cmd.reason_type.ends_with("#reasonAppeal");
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
        let outcome =
            commit_space_transition(ozone.pool(), &tenant_did, &cmd.subject, None, |current| {
                compute_space_transition(
                    current,
                    &tenant_did,
                    &cmd.subject,
                    &cmd.event,
                    cmd.created_by.as_str(),
                    &now_iso,
                )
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

    pub(crate) fn format_space_status_view(row: &SpaceStatusRow) -> Value {
        let s = &row.status;
        let subject = if let Some(cid) = s.record_cid.as_deref() {
            json!({
                "$type": "com.atproto.repo.strongRef",
                "uri": s.subject_key,
                "cid": cid,
            })
        } else {
            json!({
                "$type": "com.atproto.admin.defs#repoRef",
                "did": s.author_did,
                "spaceUri": s.space_uri,
            })
        };
        let mut obj = serde_json::Map::new();
        obj.insert("id".to_owned(), Value::from(row.id));
        obj.insert(
            "reviewState".to_owned(),
            Value::String(s.review_state.clone()),
        );
        obj.insert("subject".to_owned(), subject);
        obj.insert("subjectBlobCids".to_owned(), Value::Array(Vec::new()));
        obj.insert(
            "subjectRepoHandle".to_owned(),
            Value::String(s.space_uri.clone()),
        );
        obj.insert("createdAt".to_owned(), Value::String(s.created_at.clone()));
        obj.insert("updatedAt".to_owned(), Value::String(s.updated_at.clone()));
        obj.insert("takendown".to_owned(), Value::Bool(s.takendown));
        obj.insert("appealed".to_owned(), Value::Bool(s.appealed));
        obj.insert(
            "tags".to_owned(),
            Value::Array(s.tags.iter().cloned().map(Value::String).collect()),
        );
        if let Some(v) = &s.last_reported_at {
            obj.insert("lastReportedAt".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &s.last_reviewed_at {
            obj.insert("lastReviewedAt".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &s.last_reviewed_by {
            obj.insert("lastReviewedBy".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &s.mute_until {
            obj.insert("muteUntil".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &s.suspend_until {
            obj.insert("suspendUntil".to_owned(), Value::String(v.clone()));
        }
        Value::Object(obj)
    }

    fn space_record_status_view(row: &SpaceStatusRow) -> SubjectStatusView {
        let s = &row.status;
        SubjectStatusView {
            id: row.id,
            subject: ModSubjectView::StrongRef {
                uri: s.subject_key.clone(),
                cid: s.record_cid.clone(),
            },
            subject_blob_cids: Vec::new(),
            review_state: s.review_state.clone(),
            takendown: s.takendown,
            created_at: s.created_at.clone(),
            updated_at: s.updated_at.clone(),
            priority_score: s.priority_score,
            comment: None,
            mute_until: s.mute_until.clone(),
            mute_reporting_until: None,
            last_reviewed_at: s.last_reviewed_at.clone(),
            last_reviewed_by: s.last_reviewed_by.clone(),
            last_reported_at: s.last_reported_at.clone(),
            last_appealed_at: None,
            suspend_until: s.suspend_until.clone(),
            appealed: Some(s.appealed),
            tags: s.tags.clone(),
            age_assurance_state: None,
            age_assurance_updated_by: None,
            subject_repo_handle: Some(s.space_uri.clone()),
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
        let record_cid = status.status.record_cid.clone();
        let labels = list_active_space_labels_with(&**client, scope, &uri)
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
                exp: None,
                sig: None,
            })
            .collect();
        // The snapshot's own CID wins because it identifies the content returned in `value`.
        let cid = snapshot
            .as_ref()
            .and_then(|s| s.get("cid"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .or(record_cid)
            .or_else(|| cid.clone())
            .unwrap_or_default();
        let value = snapshot.map_or_else(
            || json!({}),
            |snap| match snap.get("value") {
                Some(v @ Value::Object(_)) => v.clone(),
                _ => snap,
            },
        );
        let mut blob_cids = Vec::new();
        super::collect_blob_cids(&value, &mut blob_cids);
        let now_iso = host.clock().now_iso_ms();
        Ok(RecordViewDetail {
            typ,
            uri,
            cid,
            value,
            blobs: Vec::new(),
            blob_cids,
            indexed_at: status.status.created_at.clone(),
            moderation: RepoModerationView {
                subject_status: Some(space_record_status_view(&status)),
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

    pub(crate) fn format_space_event_view(row: &SpaceEventRow) -> Value {
        let mut event = serde_json::Map::new();
        event.insert("$type".to_owned(), Value::String(row.action.clone()));
        if let Some(comment) = &row.comment {
            event.insert("comment".to_owned(), Value::String(comment.clone()));
        }
        let subject = if let Some(cid) = row.record_cid.as_deref() {
            json!({
                "$type": "com.atproto.repo.strongRef",
                "uri": row.subject_key,
                "cid": cid,
            })
        } else {
            json!({
                "$type": "com.atproto.admin.defs#repoRef",
                "did": row.author_did,
                "spaceUri": row.space_uri,
            })
        };
        json!({
            "id": row.id,
            "event": Value::Object(event),
            "subject": subject,
            "subjectBlobCids": [],
            "createdBy": row.created_by,
            "createdAt": row.created_at,
        })
    }

    pub(super) async fn get_space_blob(
        host: &OzoneHost,
        scope: &ReadScope,
        subject: &ModSubject,
        cid: &str,
    ) -> Result<crate::space_remote::SpaceBlob, ModError> {
        let ModSubject::SpaceRecord { space, author, .. } = subject else {
            return Err(ModError::InvalidRequest(
                "space blob requires a space record subject".to_owned(),
            ));
        };
        let ozone = pg_store(host)?;
        let pg_client = ozone.client().await?;
        let snapshots =
            load_space_report_snapshots_with(&**pg_client, scope, &subject.canonical_key()).await?;
        if !snapshots
            .iter()
            .any(|snap| super::snapshot_references_cid(snap, cid))
        {
            return Err(super::space_blob_not_found());
        }
        let Some((labeler_client, labeler_did)) = host.space_client() else {
            return Err(ModError::Unavailable(
                "space blob client is not configured".to_owned(),
            ));
        };
        let req = crate::space_remote::SpaceGetBlob {
            space: space.to_string(),
            repo: author.to_string(),
            cid: cid.to_owned(),
        };
        let blob = labeler_client
            .space_get_blob(labeler_did, req)
            .await
            .map_err(|e| match e {
                crate::space_remote::LabelerCallError::NotFound => super::space_blob_not_found(),
                crate::space_remote::LabelerCallError::Transient(msg) => ModError::Unavailable(msg),
                crate::space_remote::LabelerCallError::SpaceForbidden
                | crate::space_remote::LabelerCallError::SessionInvalid => {
                    ModError::Unavailable("space blob fetch unauthorized".to_owned())
                }
                other => ModError::Internal(format!("space blob fetch failed: {other}")),
            })?
            .ok_or_else(super::space_blob_not_found)?;
        super::validate_space_blob(blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
                matches!(err, Err(ModError::InvalidRequest(_))),
                "mime `{unsafe_mime}` must be rejected"
            );
        }
    }

    #[test]
    fn blob_size_cap_rejects_over_10_mib() {
        let exact = validate_space_blob(SpaceBlob {
            bytes: vec![0u8; MAX_SPACE_BLOB_BYTES],
            content_type: "image/png".to_owned(),
        });
        assert!(exact.is_ok());

        let too_large = validate_space_blob(SpaceBlob {
            bytes: vec![0u8; MAX_SPACE_BLOB_BYTES + 1],
            content_type: "image/png".to_owned(),
        });
        assert!(matches!(too_large, Err(ModError::InvalidRequest(_))));
    }

    #[test]
    fn snapshot_cid_matching_checks_blob_refs_only() {
        let snapshot = json!({
            "uri": "at:space/did:plc:auth/community/alpha/did:plc:author/app.bsky.feed.post/1",
            "cid": "bafyreirecordcidnotablob",
            "value": {
                "$type": "app.bsky.feed.post",
                "text": "attached image",
                "embed": {
                    "$type": "app.bsky.embed.images",
                    "images": [
                        {
                            "alt": "pic",
                            "image": {
                                "$type": "blob",
                                "ref": { "$link": "bafkreiattachedblob0001" },
                                "mimeType": "image/png",
                                "size": 123
                            }
                        },
                        {
                            "alt": "string-ref",
                            "image": {
                                "$type": "blob",
                                "ref": "bafkreistringrefblob002",
                                "mimeType": "image/jpeg",
                                "size": 45
                            }
                        }
                    ]
                }
            }
        });
        assert!(snapshot_references_cid(
            &snapshot,
            "bafkreiattachedblob0001"
        ));
        assert!(snapshot_references_cid(
            &snapshot,
            "bafkreistringrefblob002"
        ));
        assert!(!snapshot_references_cid(
            &snapshot,
            "bafyreirecordcidnotablob"
        ));
        assert!(!snapshot_references_cid(
            &snapshot,
            "bafkreiunreferenced999"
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
            _: Option<&str>,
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
        cfg.url = Some(std::env::var("RSKY_MOD_TEST_DATABASE_URL")?);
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
                    EmitEventCmd {
                        event: json!({
                            "$type": "tools.ozone.moderation.defs#modEventLabel",
                            "createLabelVals": create,
                            "negateLabelVals": negate,
                        }),
                        subject: subject.clone(),
                        raw_subject: json!({ "uri": uri }),
                        created_by: labeler.clone(),
                        subject_blob_cids: Vec::new(),
                        mod_tool: None,
                        external_id: None,
                    },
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
                "cid": "bafyreistatuscid",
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
}
