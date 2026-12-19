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
    ModError::NotFound {
        code: "NotFound",
        msg: "space blob not found".to_owned(),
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
pub(crate) fn snapshot_references_cid(snapshot: &Value, cid: &str) -> bool {
    match snapshot {
        Value::Object(map) => {
            if map.get("$type").and_then(Value::as_str) == Some("blob") {
                match map.get("ref") {
                    Some(Value::Object(r))
                        if r.get("$link").and_then(Value::as_str) == Some(cid) =>
                    {
                        return true;
                    }
                    Some(Value::String(s)) if s == cid => return true,
                    _ => {}
                }
            }
            map.values().any(|v| snapshot_references_cid(v, cid))
        }
        Value::Array(items) => items.iter().any(|v| snapshot_references_cid(v, cid)),
        _ => false,
    }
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
        Ok(pg::format_space_event_view(&row))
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
        commit_space_transition, get_space_event_with, is_member_banned_with,
        load_space_report_snapshots_with, query_space_events_with, query_space_statuses_with,
        SpaceEventQuery, SpaceEventRow, SpaceStatusQuery, SpaceStatusRow,
    };
    use crate::store::ModerationStorage;
    use rsky_moderation_core::command::{CreateReportCmd, CreateReportOutput, EmitEventCmd};
    use rsky_moderation_core::space_sm::{
        attach_report_snapshot, compute_space_transition, EVT_REPORT,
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
