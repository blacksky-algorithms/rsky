use crate::authz::Authorized;
use crate::host::OzoneHost;
use crate::space_remote::SpaceReportGate;
use crate::store::ModerationStorage;
use rsky_moderation_core::command::{CreateReportCmd, CreateReportOutput, EmitEventCmd};
use rsky_moderation_core::{GrantSpec, ModError};
use serde_json::Value;

#[cfg(feature = "postgres")]
pub(crate) use pg::*;

fn storage_unavailable(op: &str) -> ModError {
    ModError::Unavailable(format!("moderation storage is not configured for {op}"))
}

fn enforce_label_allowlist(event: &Value, grant: &GrantSpec) -> Result<(), ModError> {
    let Some(allowed) = grant.allowed_label_vals.as_ref() else {
        return Ok(());
    };
    for key in ["createLabelVals", "negateLabelVals"] {
        let vals = event.get(key).and_then(Value::as_array);
        for v in vals.into_iter().flatten() {
            let s = v.as_str().unwrap_or_default();
            if !allowed.contains(s) {
                return Err(ModError::Forbidden(
                    "label value not allowed by policy".to_owned(),
                ));
            }
        }
    }
    Ok(())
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
        ModerationStorage::Postgres { ozone, .. } => {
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
        ModerationStorage::Postgres { ozone, .. } => pg::emit_event(host, ozone, cmd).await,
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

#[cfg(feature = "postgres")]
mod pg {
    use crate::authz::ReadScope;
    use crate::host::OzoneHost;
    use crate::store::ozone_pg::OzonePgStore;
    use crate::store::space_pg::{
        apply_space_plan, get_space_event_with, is_member_banned_with,
        load_space_status_for_update, query_space_events_with, query_space_statuses_with,
        SpaceEventQuery, SpaceEventRow, SpaceStatusQuery, SpaceStatusRow,
    };
    use crate::store::{ModerationStorage, SpaceCommitOutcome};
    use rsky_moderation_core::command::{CreateReportCmd, CreateReportOutput, EmitEventCmd};
    use rsky_moderation_core::space_sm::{
        attach_report_snapshot, compute_space_transition, EVT_REPORT,
    };
    use rsky_moderation_core::{Did, ModError, ModSubject, SpaceWritePlan};
    use serde_json::{json, Value};

    fn tx_err(e: tokio_postgres::Error) -> ModError {
        ModError::Internal(format!("postgres tx error: {e}"))
    }

    fn space_of(subject: &ModSubject) -> Option<String> {
        match subject {
            ModSubject::SpaceRecord { space, .. }
            | ModSubject::SpaceMember { space, .. }
            | ModSubject::Space(space) => Some(space.to_string()),
            ModSubject::Account(_) | ModSubject::PublicRecord { .. } => None,
        }
    }

    fn author_of(subject: &ModSubject) -> Option<&Did> {
        match subject {
            ModSubject::SpaceRecord { author, .. } => Some(author),
            ModSubject::SpaceMember { member, .. } => Some(member),
            _ => None,
        }
    }

    async fn commit<F>(
        ozone: &OzonePgStore,
        tenant_did: &str,
        subject: &ModSubject,
        build: F,
    ) -> Result<SpaceCommitOutcome, ModError>
    where
        F: FnOnce(
            Option<&rsky_moderation_core::space_sm::SpaceStatusRecord>,
        ) -> Result<SpaceWritePlan, ModError>,
    {
        let subject_key = subject.canonical_key();
        let mut client = ozone.client().await?;
        let tx = client.transaction().await.map_err(tx_err)?;
        // Serialize concurrent first-inserts for the same (tenant_did, subject_key) where
        // SELECT ... FOR UPDATE would otherwise lock 0 rows and lose updates on UPSERT.
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))",
            &[&tenant_did, &subject_key],
        )
        .await
        .map_err(tx_err)?;
        let current = load_space_status_for_update(&*tx, tenant_did, &subject_key).await?;
        let plan = build(current.as_ref())?;
        let outcome = apply_space_plan(&tx, &plan).await?;
        tx.commit().await.map_err(tx_err)?;
        Ok(outcome)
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
        if let Some(space_uri) = space_of(&cmd.subject) {
            let client = ozone.client().await?;
            let banned = is_member_banned_with(
                &**client,
                &tenant_did,
                &space_uri,
                reporter.as_str(),
                &now_iso,
            )
            .await?;
            let own_appeal = is_appeal && author_of(&cmd.subject) == Some(&reporter);
            if banned && !own_appeal {
                return Err(ModError::Forbidden(
                    "caller does not have access to this space".to_owned(),
                ));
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
        let outcome = commit(ozone, &tenant_did, &cmd.subject, |current| {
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
        })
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
        let outcome = commit(ozone, &tenant_did, &cmd.subject, |current| {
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
            ModerationStorage::Postgres { ozone, .. } => Ok(ozone),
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
}
