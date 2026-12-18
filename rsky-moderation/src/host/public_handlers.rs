use crate::authz::{Authorized, ReadScope};
use crate::config::TenantConfig;
use crate::host::OzoneHost;
use crate::store::ModerationStorage;
use rsky_moderation_core::command::{
    CreateReportCmd, CreateReportOutput, EmitEventCmd, GetConfigCmd, GetEventCmd, GetRecordCmd,
    GetRecordsCmd, GetRepoCmd, GetReposCmd, QueryEventsCmd, QueryStatusesCmd,
};
use rsky_moderation_core::{GrantSpec, ModError};
use serde_json::{json, Map, Value};

pub const ROLE_ADMIN: &str = "tools.ozone.team.defs#roleAdmin";
pub const MAX_BATCH_LOOKUP: usize = 100;

/// Distinguishes "no Ozone database configured" from "storage present, operation not wired".
fn store_pending(host: &OzoneHost, op: &'static str) -> ModError {
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            ModError::Unavailable(format!("moderation storage is not configured for {op}"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { .. } => ModError::NotImplemented(op),
    }
}

fn reporter_did(grant: &GrantSpec, host: &OzoneHost) -> String {
    grant.actor_did.as_ref().map_or_else(
        || host.tenant().labeler_did.to_string(),
        ToString::to_string,
    )
}

pub(crate) async fn do_create_report(
    host: &OzoneHost,
    authorized: Authorized<CreateReportCmd>,
) -> Result<CreateReportOutput, ModError> {
    let (cmd, grant) = authorized.into_parts();
    if cmd.reason_type.trim().is_empty() {
        return Err(ModError::InvalidRequest(
            "reasonType is required".to_owned(),
        ));
    }
    let reported_by = reporter_did(&grant, host);
    let created_at = host.clock().now_iso_ms();
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = (reported_by, created_at);
            Err(store_pending(host, "do_create_report"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let reporter_status = ozone.get_repo_status(&reported_by).await?;
            let is_reporter_muted = reporter_status
                .as_ref()
                .and_then(|s| s.mute_reporting_until.as_deref())
                .is_some_and(|until| until > created_at.as_str());
            let mut event = json!({
                "$type": "tools.ozone.moderation.defs#modEventReport",
                "reportType": cmd.reason_type,
                "isReporterMuted": is_reporter_muted,
            });
            if let Some(reason) = &cmd.reason {
                if let Some(obj) = event.as_object_mut() {
                    obj.insert("comment".to_owned(), Value::String(reason.clone()));
                }
            }
            let (subject_did, record_path, subject_uri, subject_cid, subject_type) =
                split_public_subject(&cmd.subject)?;
            let commit = commit_public_event(
                ozone,
                PublicEventInput {
                    event: &event,
                    subject_type: &subject_type,
                    subject_did: &subject_did,
                    record_path: &record_path,
                    subject_uri: subject_uri.as_deref(),
                    subject_cid: subject_cid.as_deref(),
                    subject_blob_cids: &[],
                    created_by: &reported_by,
                    now_iso: &created_at,
                    has_pds: host.tenant().pds_url.is_some(),
                    has_appview: host.tenant().appview_url.is_some(),
                },
            )
            .await?;
            Ok(CreateReportOutput {
                id: i64::from(commit.event.id),
                reason_type: cmd.reason_type,
                reason: cmd.reason,
                subject: cmd.raw_subject,
                reported_by,
                created_at: commit.event.created_at,
            })
        }
    }
}

fn label_vals(event: &Value, key: &str) -> Vec<String> {
    event
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn enforce_label_allowlist(event: &Value, grant: &GrantSpec) -> Result<(), ModError> {
    let Some(allowed) = grant.allowed_label_vals.as_ref() else {
        return Ok(());
    };
    for key in ["createLabelVals", "negateLabelVals"] {
        if let Some(val) = label_vals(event, key)
            .into_iter()
            .find(|v| !allowed.contains(v))
        {
            return Err(ModError::Forbidden(format!(
                "label value not allowed by policy: {val}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn event_type(event: &Value) -> Result<&str, ModError> {
    let raw = event
        .get("$type")
        .and_then(Value::as_str)
        .ok_or_else(|| ModError::InvalidRequest("unsupported event $type".to_owned()))?;
    rsky_moderation_core::ozone_sm::OzoneEventType::parse(raw)?;
    Ok(raw)
}

pub(crate) async fn do_emit_event(
    host: &OzoneHost,
    authorized: Authorized<EmitEventCmd>,
) -> Result<Value, ModError> {
    let (cmd, grant) = authorized.into_parts();
    let ev_type = event_type(&cmd.event)?.to_owned();
    enforce_label_allowlist(&cmd.event, &grant)?;
    let now_iso = host.clock().now_iso_ms();
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = (now_iso, ev_type, host.email_sender());
            Err(store_pending(host, "do_emit_event"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let mut cmd = cmd;
            let (subject_did, record_path, subject_uri, subject_cid, subject_type) =
                split_public_subject(&cmd.subject)?;
            if ev_type == crate::daemons::MOD_EVENT_EMAIL {
                if let Some(sender) = host.email_sender() {
                    crate::daemons::dispatch_mod_event_email(
                        sender,
                        Some(&subject_did),
                        &mut cmd.event,
                    )
                    .await?;
                }
            }
            let commit = commit_public_event(
                ozone,
                PublicEventInput {
                    event: &cmd.event,
                    subject_type: &subject_type,
                    subject_did: &subject_did,
                    record_path: &record_path,
                    subject_uri: subject_uri.as_deref(),
                    subject_cid: subject_cid.as_deref(),
                    subject_blob_cids: &cmd.subject_blob_cids,
                    created_by: cmd.created_by.as_str(),
                    now_iso: &now_iso,
                    has_pds: host.tenant().pds_url.is_some(),
                    has_appview: host.tenant().appview_url.is_some(),
                },
            )
            .await?;
            Ok(format_event_view(&commit.event))
        }
    }
}

pub(crate) fn bounded_limit(params: &Value, default: i64, max: i64) -> Result<i64, ModError> {
    let limit = match params.get("limit") {
        None | Some(Value::Null) => default,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| ModError::InvalidRequest("limit must be an integer".to_owned()))?,
    };
    if !(1..=max).contains(&limit) {
        return Err(ModError::InvalidRequest(format!(
            "limit must be between 1 and {max}"
        )));
    }
    Ok(limit)
}

fn require_public_read(scope: &ReadScope) -> Result<(), ModError> {
    if scope.can_read_public() {
        Ok(())
    } else {
        Err(ModError::Forbidden(
            "caller has no public read scope".to_owned(),
        ))
    }
}

pub(crate) async fn do_query_statuses(
    host: &OzoneHost,
    scope: ReadScope,
    cmd: QueryStatusesCmd,
) -> Result<Value, ModError> {
    let include_spaces = !matches!(
        scope.space_access(),
        rsky_moderation_core::SpaceReadFilter::None
    );
    if !include_spaces {
        require_public_read(&scope)?;
    }
    let limit = bounded_limit(&cmd.params, 50, 100)?;
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = limit;
            Err(store_pending(host, "do_query_statuses"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let filter =
                parse_query_statuses_filter(&cmd.params, limit, host.clock().now_iso_ms())?;
            if !include_spaces {
                let (items, next_cursor) = ozone.query_statuses(&filter).await?;
                let statuses: Vec<Value> = items
                    .iter()
                    .map(|item| format_status_view(&item.status))
                    .collect();
                let mut out = Map::new();
                if let Some(c) = next_cursor {
                    out.insert("cursor".to_owned(), Value::String(c));
                }
                out.insert("subjectStatuses".to_owned(), Value::Array(statuses));
                return Ok(Value::Object(out));
            }
            use crate::host::space_handlers::{do_space_query_statuses, format_space_status_view};
            use crate::store::ozone_pg::events::StatusSortField as PgStatusSortField;
            use crate::store::space_pg::{SpaceCursor, SpaceStatusQuery, SpaceStatusSort};
            use rsky_moderation_core::cursor::{
                decode_status_cursor, encode_status_cursor, StatusCursorRow,
                StatusSortField as CoreStatusSortField,
            };
            use rsky_moderation_core::space_sm::{merge_sorted_pages, DescNullsLastKey};

            let space_sort = match filter.sort_field {
                PgStatusSortField::LastReviewedAt => SpaceStatusSort::LastReviewedAt,
                PgStatusSortField::LastReportedAt => SpaceStatusSort::LastReportedAt,
                _ => {
                    return Err(ModError::InvalidRequest(
                        "sortField is not supported for space-scoped queries".to_owned(),
                    ));
                }
            };
            if matches!(
                filter.sort_direction,
                crate::store::ozone_pg::events::SortDirection::Asc
            ) {
                return Err(ModError::InvalidRequest(
                    "sortDirection=asc is not supported for space-scoped queries".to_owned(),
                ));
            }
            if filter.only_muted
                || !filter.ignore_subjects.is_empty()
                || !filter.collections.is_empty()
                || filter.reported_after.is_some()
                || filter.reported_before.is_some()
                || filter.reviewed_after.is_some()
                || filter.reviewed_before.is_some()
                || filter.min_priority_score.is_some()
            {
                return Err(ModError::InvalidRequest(
                    "requested filter is not supported for space-scoped queries".to_owned(),
                ));
            }
            let space_cursor =
                decode_status_cursor(filter.cursor.as_deref())?.map(|decoded| SpaceCursor {
                    primary: decoded.primary,
                    id: decoded.id,
                });
            let subject_is_space = filter
                .subject
                .as_deref()
                .is_some_and(|s| s.starts_with("at:space/"));
            let public_rows = if scope.can_read_public() && !subject_is_space {
                let mut pub_filter = filter.clone();
                pub_filter.limit = limit.saturating_add(1);
                let (items, _) = ozone.query_statuses(&pub_filter).await?;
                items
                    .into_iter()
                    .map(|item| {
                        let primary = match space_sort {
                            SpaceStatusSort::LastReviewedAt => item.status.last_reviewed_at.clone(),
                            SpaceStatusSort::LastReportedAt => item.status.last_reported_at.clone(),
                        };
                        let key = DescNullsLastKey {
                            primary,
                            id: i64::from(item.status.id),
                        };
                        (key, format_status_view(&item.status))
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            let space_filter = SpaceStatusQuery {
                sort: space_sort,
                limit: limit.saturating_add(1),
                cursor: space_cursor,
                subject_key: filter.subject.clone(),
                review_state: filter.review_state.clone(),
                takendown: if filter.takendown { Some(true) } else { None },
                appealed: filter.appealed,
                include_muted: filter.include_muted,
                now_iso: Some(filter.now_iso.clone()),
                tags: filter.tags.clone(),
                exclude_tags: filter.exclude_tags.clone(),
                last_reviewed_by: filter.last_reviewed_by.clone(),
            };
            let space_rows: Vec<(DescNullsLastKey, Value)> =
                do_space_query_statuses(host, &scope, &space_filter)
                    .await?
                    .into_iter()
                    .map(|row| (space_sort.key(&row), format_space_status_view(&row)))
                    .collect();
            let page_limit = usize::try_from(limit).unwrap_or(50);
            let (merged, has_more) =
                merge_sorted_pages(public_rows, space_rows, page_limit, |(k, _)| k.clone());
            let core_sort = match space_sort {
                SpaceStatusSort::LastReviewedAt => CoreStatusSortField::LastReviewedAt,
                SpaceStatusSort::LastReportedAt => CoreStatusSortField::LastReportedAt,
            };
            let next_cursor = if has_more {
                merged
                    .last()
                    .map(|(k, _)| {
                        let row = StatusCursorRow {
                            id: k.id,
                            last_reported_at: if matches!(
                                space_sort,
                                SpaceStatusSort::LastReportedAt
                            ) {
                                k.primary.as_deref()
                            } else {
                                None
                            },
                            last_reviewed_at: if matches!(
                                space_sort,
                                SpaceStatusSort::LastReviewedAt
                            ) {
                                k.primary.as_deref()
                            } else {
                                None
                            },
                        };
                        encode_status_cursor(core_sort, &row)
                    })
                    .transpose()?
            } else {
                None
            };
            let statuses: Vec<Value> = merged.into_iter().map(|(_, v)| v).collect();
            let mut out = Map::new();
            if let Some(c) = next_cursor {
                out.insert("cursor".to_owned(), Value::String(c));
            }
            out.insert("subjectStatuses".to_owned(), Value::Array(statuses));
            Ok(Value::Object(out))
        }
    }
}

pub(crate) async fn do_query_events(
    host: &OzoneHost,
    scope: ReadScope,
    cmd: QueryEventsCmd,
) -> Result<Value, ModError> {
    let include_spaces = !matches!(
        scope.space_access(),
        rsky_moderation_core::SpaceReadFilter::None
    );
    if !include_spaces {
        require_public_read(&scope)?;
    }
    let limit = bounded_limit(&cmd.params, 50, 100)?;
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = limit;
            Err(store_pending(host, "do_query_events"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let filter = parse_query_events_filter(&cmd.params, limit)?;
            if !include_spaces {
                let (items, next_cursor) = ozone.query_events(&filter).await?;
                let events: Vec<Value> = items.iter().map(format_event_view).collect();
                let mut out = Map::new();
                if let Some(c) = next_cursor {
                    out.insert("cursor".to_owned(), Value::String(c));
                }
                out.insert("events".to_owned(), Value::Array(events));
                return Ok(Value::Object(out));
            }
            use crate::host::space_handlers::{do_space_query_events, format_space_event_view};
            use crate::store::space_pg::{SpaceCursor, SpaceEventQuery};
            use rsky_moderation_core::cursor::{
                decode_time_id_cursor, format_time_id_cursor, TimeIdKeyset,
            };
            use rsky_moderation_core::space_sm::{merge_sorted_pages, DescNullsLastKey};

            if matches!(
                filter.sort_direction,
                crate::store::ozone_pg::events::SortDirection::Asc
            ) {
                return Err(ModError::InvalidRequest(
                    "sortDirection=asc is not supported for space-scoped queries".to_owned(),
                ));
            }
            if !filter.collections.is_empty()
                || filter.has_comment
                || filter.comment.is_some()
                || !filter.added_labels.is_empty()
                || !filter.removed_labels.is_empty()
                || !filter.added_tags.is_empty()
                || !filter.removed_tags.is_empty()
                || !filter.report_types.is_empty()
                || !filter.policies.is_empty()
                || !filter.mod_tool.is_empty()
                || filter.batch_id.is_some()
                || filter.age_assurance_state.is_some()
            {
                return Err(ModError::InvalidRequest(
                    "requested filter is not supported for space-scoped queries".to_owned(),
                ));
            }
            let space_cursor =
                decode_time_id_cursor(filter.cursor.as_deref())?.map(|decoded| SpaceCursor {
                    primary: Some(decoded.primary),
                    id: decoded.id,
                });
            let subject_is_space = filter
                .subject
                .as_deref()
                .is_some_and(|s| s.starts_with("at:space/"));
            let public_rows = if scope.can_read_public() && !subject_is_space {
                let mut pub_filter = filter.clone();
                pub_filter.limit = limit.saturating_add(1);
                let (items, _) = ozone.query_events(&pub_filter).await?;
                items
                    .into_iter()
                    .map(|row| {
                        let key = DescNullsLastKey {
                            primary: Some(row.created_at.clone()),
                            id: i64::from(row.id),
                        };
                        (key, format_event_view(&row))
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            let space_filter = SpaceEventQuery {
                limit: limit.saturating_add(1),
                cursor: space_cursor,
                subject_key: filter.subject.clone(),
                types: filter.types.clone(),
                created_by: filter.created_by.clone(),
                created_after: filter.created_after.clone(),
                created_before: filter.created_before.clone(),
            };
            let space_rows: Vec<(DescNullsLastKey, Value)> =
                do_space_query_events(host, &scope, &space_filter)
                    .await?
                    .into_iter()
                    .map(|row| {
                        let key = DescNullsLastKey {
                            primary: Some(row.created_at.clone()),
                            id: row.id,
                        };
                        (key, format_space_event_view(&row))
                    })
                    .collect();
            let page_limit = usize::try_from(limit).unwrap_or(50);
            let (merged, has_more) =
                merge_sorted_pages(public_rows, space_rows, page_limit, |(k, _)| k.clone());
            let next_cursor = if has_more {
                merged
                    .last()
                    .and_then(|(k, _)| {
                        k.primary.as_deref().map(|ts| {
                            format_time_id_cursor(&TimeIdKeyset {
                                primary: ts.to_owned(),
                                id: k.id,
                            })
                        })
                    })
                    .transpose()?
            } else {
                None
            };
            let events: Vec<Value> = merged.into_iter().map(|(_, v)| v).collect();
            let mut out = Map::new();
            if let Some(c) = next_cursor {
                out.insert("cursor".to_owned(), Value::String(c));
            }
            out.insert("events".to_owned(), Value::Array(events));
            Ok(Value::Object(out))
        }
    }
}

pub(crate) async fn do_get_event(
    host: &OzoneHost,
    authorized: Authorized<GetEventCmd>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = cmd;
            Err(store_pending(host, "do_get_event"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let id = i32::try_from(cmd.id)
                .map_err(|_| ModError::InvalidRequest("invalid event id".to_owned()))?;
            let row = ozone
                .get_event(id)
                .await?
                .ok_or_else(|| ModError::NotFound {
                    code: "NotFound",
                    msg: format!("moderation event {id} not found"),
                })?;
            Ok(format_event_view(&row))
        }
    }
}

pub(crate) async fn do_get_repo(
    host: &OzoneHost,
    authorized: Authorized<GetRepoCmd>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = cmd;
            Err(store_pending(host, "do_get_repo"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let status = ozone.get_repo_status(cmd.did.as_str()).await?;
            let mut obj = Map::new();
            obj.insert("did".to_owned(), Value::String(cmd.did.to_string()));
            obj.insert(
                "handle".to_owned(),
                Value::String("handle.invalid".to_owned()),
            );
            obj.insert("relatedRecords".to_owned(), Value::Array(Vec::new()));
            obj.insert(
                "indexedAt".to_owned(),
                Value::String(
                    status
                        .as_ref()
                        .map_or_else(|| host.clock().now_iso_ms(), |s| s.created_at.clone()),
                ),
            );
            let mut mod_obj = Map::new();
            if let Some(st) = status.as_ref() {
                mod_obj.insert("subjectStatus".to_owned(), format_status_view(st));
            }
            obj.insert("moderation".to_owned(), Value::Object(mod_obj));
            Ok(Value::Object(obj))
        }
    }
}

fn check_batch_len(len: usize, name: &str) -> Result<(), ModError> {
    if len == 0 || len > MAX_BATCH_LOOKUP {
        return Err(ModError::InvalidRequest(format!(
            "{name} must contain between 1 and {MAX_BATCH_LOOKUP} items"
        )));
    }
    Ok(())
}

pub(crate) async fn do_get_repos(
    host: &OzoneHost,
    authorized: Authorized<GetReposCmd>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    check_batch_len(cmd.dids.len(), "dids")?;
    match host.storage() {
        ModerationStorage::InMemoryStub => Err(store_pending(host, "do_get_repos")),
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let did_strs: Vec<String> = cmd.dids.iter().map(ToString::to_string).collect();
            let statuses = ozone.search_repos(&did_strs).await?;
            let by_did: std::collections::HashMap<&str, _> =
                statuses.iter().map(|s| (s.did.as_str(), s)).collect();
            let repos: Vec<Value> = did_strs
                .iter()
                .map(|did| {
                    let mut mod_obj = Map::new();
                    if let Some(st) = by_did.get(did.as_str()) {
                        mod_obj.insert("subjectStatus".to_owned(), format_status_view(st));
                    }
                    json!({
                        "$type": "tools.ozone.moderation.defs#repoViewDetail",
                        "did": did,
                        "handle": "handle.invalid",
                        "relatedRecords": [],
                        "indexedAt": by_did.get(did.as_str()).map_or_else(|| host.clock().now_iso_ms(), |s| s.created_at.clone()),
                        "moderation": Value::Object(mod_obj),
                    })
                })
                .collect();
            Ok(json!({ "repos": repos }))
        }
    }
}

pub(crate) async fn do_get_record(
    host: &OzoneHost,
    authorized: Authorized<GetRecordCmd>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = cmd;
            Err(store_pending(host, "do_get_record"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let (did, record_path, uri, cid, _) = split_public_subject(&cmd.subject)?;
            let status = ozone.get_subject_status(&did, &record_path, "").await?;
            let mut mod_obj = Map::new();
            if let Some(st) = status.as_ref() {
                mod_obj.insert("subjectStatus".to_owned(), format_status_view(st));
            }
            Ok(json!({
                "uri": uri.unwrap_or_default(),
                "cid": cid.or_else(|| status.as_ref().and_then(|s| s.record_cid.clone())).unwrap_or_default(),
                "value": {},
                "blobCids": [],
                "indexedAt": status.as_ref().map_or_else(|| host.clock().now_iso_ms(), |s| s.created_at.clone()),
                "moderation": Value::Object(mod_obj),
                "repo": {
                    "did": did,
                    "handle": "handle.invalid",
                    "relatedRecords": [],
                    "indexedAt": host.clock().now_iso_ms(),
                    "moderation": {},
                }
            }))
        }
    }
}

pub(crate) async fn do_get_records(
    host: &OzoneHost,
    authorized: Authorized<GetRecordsCmd>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    check_batch_len(cmd.subjects.len(), "uris")?;
    match host.storage() {
        ModerationStorage::InMemoryStub => Err(store_pending(host, "do_get_records")),
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone, .. } => {
            let mut records = Vec::with_capacity(cmd.subjects.len());
            for subject in &cmd.subjects {
                let (did, record_path, uri, cid, _) = split_public_subject(subject)?;
                let status = ozone.get_subject_status(&did, &record_path, "").await?;
                let mut mod_obj = Map::new();
                if let Some(st) = status.as_ref() {
                    mod_obj.insert("subjectStatus".to_owned(), format_status_view(st));
                }
                records.push(json!({
                    "$type": "tools.ozone.moderation.defs#recordViewDetail",
                    "uri": uri.unwrap_or_default(),
                    "cid": cid.or_else(|| status.as_ref().and_then(|s| s.record_cid.clone())).unwrap_or_default(),
                    "value": {},
                    "blobCids": [],
                    "indexedAt": status.as_ref().map_or_else(|| host.clock().now_iso_ms(), |s| s.created_at.clone()),
                    "moderation": Value::Object(mod_obj),
                    "repo": {
                        "did": did,
                        "handle": "handle.invalid",
                        "relatedRecords": [],
                        "indexedAt": host.clock().now_iso_ms(),
                        "moderation": {},
                    }
                }));
            }
            Ok(json!({ "records": records }))
        }
    }
}

fn url_obj(url: Option<&str>) -> Value {
    let mut obj = Map::new();
    if let Some(u) = url {
        obj.insert("url".to_owned(), Value::String(u.to_owned()));
    }
    Value::Object(obj)
}

/// Mirrors @atproto/ozone 0.10.9 getConfig; absent URLs serialize as `{}` like the TS output.
pub(crate) fn build_config_view(tenant: &TenantConfig, grant: &GrantSpec) -> Value {
    let mut viewer = Map::new();
    if grant.actor_did.is_none() {
        viewer.insert("role".to_owned(), Value::String(ROLE_ADMIN.to_owned()));
    }
    json!({
        "appview": url_obj(tenant.appview_url.as_deref()),
        "blobDivert": url_obj(None),
        "pds": url_obj(tenant.pds_url.as_deref()),
        "chat": url_obj(None),
        "viewer": Value::Object(viewer),
    })
}

pub(crate) async fn do_get_config(
    host: &OzoneHost,
    authorized: Authorized<GetConfigCmd>,
) -> Result<Value, ModError> {
    let (_cmd, grant) = authorized.into_parts();
    Ok(build_config_view(host.tenant(), &grant))
}

#[cfg(feature = "http")]
pub use http_facing::*;

#[cfg(feature = "http")]
mod http_facing {
    use crate::clock::Clock;
    use crate::config::TenantConfig;
    use crate::host::OzoneHost;
    use crate::store::ModerationStorage;
    use rsky_identity::safe_fetch::{FetchError, SafeClient};
    use rsky_moderation_core::ModError;
    use rsky_oauth::service_jwt::{create_service_jwt, ServiceJwtError, ServiceJwtPayload};
    #[cfg(feature = "postgres")]
    use serde_json::Map;
    use serde_json::Value;

    pub const QUERY_LABELS_DEFAULT_LIMIT: i64 = 50;
    pub const QUERY_LABELS_MAX_LIMIT: i64 = 250;
    const APPVIEW_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
    const SERVICE_JWT_TTL_SECS: i64 = 60;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct QueryLabelsParams {
        pub uri_patterns: Vec<String>,
        pub sources: Vec<String>,
        pub limit: i64,
        pub cursor: Option<i64>,
    }

    impl QueryLabelsParams {
        pub fn new(
            uri_patterns: Vec<String>,
            sources: Vec<String>,
            limit: Option<i64>,
            cursor: Option<&str>,
        ) -> Result<Self, ModError> {
            if uri_patterns.is_empty() {
                return Err(ModError::InvalidRequest(
                    "uriPatterns is required".to_owned(),
                ));
            }
            if uri_patterns.iter().any(|p| p.contains('*')) {
                return Err(ModError::InvalidRequest(
                    "Support for wildcard label queries is temporarily disabled".to_owned(),
                ));
            }
            let limit = limit.unwrap_or(QUERY_LABELS_DEFAULT_LIMIT);
            if !(1..=QUERY_LABELS_MAX_LIMIT).contains(&limit) {
                return Err(ModError::InvalidRequest(format!(
                    "limit must be between 1 and {QUERY_LABELS_MAX_LIMIT}"
                )));
            }
            let cursor = match cursor.filter(|c| !c.is_empty()) {
                None => None,
                Some(c) => Some(
                    c.parse::<i64>()
                        .map_err(|_| ModError::InvalidRequest("invalid cursor".to_owned()))?,
                ),
            };
            Ok(Self {
                uri_patterns,
                sources,
                limit,
                cursor,
            })
        }
    }

    pub async fn do_query_labels(
        host: &OzoneHost,
        params: QueryLabelsParams,
    ) -> Result<Value, ModError> {
        match host.storage() {
            ModerationStorage::InMemoryStub => Err(ModError::Unavailable(format!(
                "moderation storage is not configured for queryLabels limit={}",
                params.limit
            ))),
            #[cfg(feature = "postgres")]
            ModerationStorage::Postgres { ozone, .. } => {
                let (rows, cursor) = ozone
                    .query_labels(
                        &params.uri_patterns,
                        &params.sources,
                        params.limit,
                        params.cursor,
                    )
                    .await?;
                let mut views = Vec::with_capacity(rows.len());
                for row in &rows {
                    views.push(row.to_wire().to_json()?);
                }
                let mut body = Map::new();
                if let Some(c) = cursor {
                    body.insert("cursor".to_owned(), Value::String(c));
                }
                body.insert("labels".to_owned(), Value::Array(views));
                Ok(Value::Object(body))
            }
        }
    }

    pub const APPVIEW_PROXY_LXMS: &[&str] =
        &["app.bsky.actor.getProfiles", "app.bsky.feed.getAuthorFeed"];

    /// AppView reads on behalf of moderators, authenticated with a labeler-signed service JWT.
    #[derive(Debug, Clone)]
    pub struct AppViewProxy {
        client: SafeClient,
    }

    fn fetch_err(e: FetchError) -> ModError {
        ModError::Unavailable(format!("appview request failed: {e}"))
    }

    impl AppViewProxy {
        pub fn new(client: SafeClient) -> Self {
            Self { client }
        }

        fn service_jwt(
            tenant: &TenantConfig,
            clock: &dyn Clock,
            lxm: &str,
        ) -> Result<Option<String>, ModError> {
            let (Some(aud), Some(key_hex)) =
                (tenant.appview_did.as_ref(), tenant.signing_key_hex.as_ref())
            else {
                return Ok(None);
            };
            let key = rsky_common::sign::secret_key_from_hex(key_hex)
                .map_err(|_| ModError::Internal("invalid labeler signing key".to_owned()))?;
            let now = clock.now_unix_secs();
            let payload = ServiceJwtPayload {
                iss: tenant.labeler_did.to_string(),
                aud: aud.clone(),
                exp: now + SERVICE_JWT_TTL_SECS,
                iat: Some(now),
                lxm: Some(lxm.to_owned()),
                jti: None,
            };
            create_service_jwt(&payload, "ES256K", |bytes| {
                rsky_common::sign::sign_sha256_bytes(bytes, &key)
                    .map(|s| s.to_vec())
                    .map_err(|_| ServiceJwtError::BadJwt)
            })
            .map(Some)
            .map_err(|e| ModError::Internal(format!("service jwt signing failed: {e}")))
        }

        pub async fn get(
            &self,
            tenant: &TenantConfig,
            clock: &dyn Clock,
            lxm: &str,
            raw_query: Option<&str>,
        ) -> Result<Value, ModError> {
            if !APPVIEW_PROXY_LXMS.contains(&lxm) {
                return Err(ModError::Forbidden(format!("{lxm} is not proxied")));
            }
            let base = tenant
                .appview_url
                .as_deref()
                .ok_or_else(|| ModError::Unavailable("appview is not configured".to_owned()))?;
            let mut url = format!("{}/xrpc/{lxm}", base.trim_end_matches('/'));
            if let Some(q) = raw_query.filter(|q| !q.is_empty()) {
                url.push('?');
                url.push_str(q);
            }
            let url = self.client.checked(&url).map_err(fetch_err)?;
            let mut builder = self.client.transport().get(url);
            if let Some(jwt) = Self::service_jwt(tenant, clock, lxm)? {
                builder = builder.header("authorization", format!("Bearer {jwt}"));
            }
            let req = builder
                .build()
                .map_err(|e| fetch_err(FetchError::from(e)))?;
            let resp = self.client.send(req).await.map_err(fetch_err)?;
            let (status, body) = SafeClient::read_bounded(resp, APPVIEW_MAX_RESPONSE_BYTES)
                .await
                .map_err(fetch_err)?;
            let parsed: Value = serde_json::from_slice(&body)
                .map_err(|_| ModError::Unavailable("appview returned invalid JSON".to_owned()))?;
            if status.is_success() {
                return Ok(parsed);
            }
            let message = parsed
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("appview request failed")
                .to_owned();
            if status.is_client_error() {
                Err(ModError::InvalidRequest(message))
            } else {
                Err(ModError::Unavailable(message))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_moderation_core::Did;
    use std::collections::BTreeSet;

    fn tenant() -> TenantConfig {
        TenantConfig {
            labeler_did: Did::parse("did:plc:d2mkddsbmnrgr3domzg5qexf").unwrap(),
            public_url: "https://mod.example.com".to_owned(),
            appview_url: Some("https://api.example.com".to_owned()),
            appview_did: None,
            pds_url: None,
            pds_did: None,
            signing_key_hex: None,
            service_tokens: Default::default(),
            peer_mod_policy: Default::default(),
            daemons: Default::default(),
        }
    }

    #[test]
    fn config_view_matches_ozone_shape() {
        let view = build_config_view(&tenant(), &GrantSpec::default());
        assert_eq!(
            view,
            json!({
                "appview": { "url": "https://api.example.com" },
                "blobDivert": {},
                "pds": {},
                "chat": {},
                "viewer": { "role": ROLE_ADMIN },
            })
        );
    }

    #[test]
    fn query_labels_params_reject_wildcards_and_bad_input() {
        assert!(QueryLabelsParams::new(vec!["*".into()], vec![], None, None).is_err());
        assert!(
            QueryLabelsParams::new(vec!["at://did:plc:x/*".into()], vec![], None, None).is_err()
        );
        assert!(QueryLabelsParams::new(vec![], vec![], None, None).is_err());
        assert!(QueryLabelsParams::new(vec!["did:plc:x".into()], vec![], Some(251), None).is_err());
        assert!(QueryLabelsParams::new(vec!["did:plc:x".into()], vec![], None, Some("x")).is_err());
        let ok = QueryLabelsParams::new(vec!["did:plc:x".into()], vec![], None, Some("7")).unwrap();
        assert_eq!(ok.limit, 50);
        assert_eq!(ok.cursor, Some(7));
    }

    #[test]
    fn label_allowlist_is_enforced() {
        let grant = GrantSpec {
            actor_did: None,
            allowed_label_vals: Some(BTreeSet::from(["spam".to_owned()])),
        };
        let ok = json!({ "createLabelVals": ["spam"], "negateLabelVals": [] });
        let bad = json!({ "createLabelVals": ["spam"], "negateLabelVals": ["porn"] });
        assert!(enforce_label_allowlist(&ok, &grant).is_ok());
        assert!(matches!(
            enforce_label_allowlist(&bad, &grant),
            Err(ModError::Forbidden(_))
        ));
    }

    #[test]
    fn label_view_omits_absent_fields_and_encodes_sig() {
        let label = crate::store::ozone_pg::labels::SignedLabelRow {
            id: 1,
            src: "did:plc:a".into(),
            uri: "did:plc:b".into(),
            cid: String::new(),
            val: "spam".into(),
            neg: false,
            cts: "2026-01-01T00:00:00.000Z".into(),
            exp: None,
            sig: Some(vec![1, 2, 3]),
            signing_key_id: Some(1),
        };
        assert_eq!(
            label.to_wire().to_json().expect("json"),
            json!({
                "ver": 1, "src": "did:plc:a", "uri": "did:plc:b", "val": "spam",
                "cts": "2026-01-01T00:00:00.000Z", "sig": { "$bytes": "AQID" }
            })
        );
    }
}

#[cfg(feature = "postgres")]
use pg_bridge::*;

#[cfg(feature = "postgres")]
mod pg_bridge {
    use crate::store::ozone_pg::events::{
        EventCommit, EventSideEffects, ModEventRow, NewModEvent, QueryEventsFilter,
        QueryStatusesFilter, RepoPushWrite, SortDirection, StatusField, StatusSortField,
        SubjectStatusRow, SubjectStatusUpsert, SubjectTypeFilter,
    };
    use crate::store::ozone_pg::OzonePgStore;
    use rsky_moderation_core::ozone_sm::{
        compute_transition, RepoPushOp, ReviewState, SubjectStatusRecord,
    };
    use rsky_moderation_core::{ModError, ModSubject};
    use serde_json::{json, Map, Value};

    pub(super) type SplitPublicSubject = (String, String, Option<String>, Option<String>, String);

    pub(super) fn split_public_subject(
        subject: &ModSubject,
    ) -> Result<SplitPublicSubject, ModError> {
        match subject {
            ModSubject::Account(did) => Ok((
                did.to_string(),
                String::new(),
                None,
                None,
                "com.atproto.admin.defs#repoRef".to_owned(),
            )),
            ModSubject::PublicRecord { uri, cid } => {
                let raw = uri.as_str();
                let rest = raw
                    .strip_prefix("at://")
                    .ok_or_else(|| ModError::InvalidRequest("invalid public AT-URI".to_owned()))?;
                let (did, path) = rest
                    .split_once('/')
                    .ok_or_else(|| ModError::InvalidRequest("missing record path".to_owned()))?;
                Ok((
                    did.to_owned(),
                    path.to_owned(),
                    Some(raw.to_owned()),
                    cid.clone(),
                    "com.atproto.repo.strongRef".to_owned(),
                ))
            }
            _ => Err(ModError::InvalidRequest(
                "space subject cannot use public Ozone store".to_owned(),
            )),
        }
    }

    fn row_to_sm_record(row: &SubjectStatusRow) -> SubjectStatusRecord {
        let tags: Option<Vec<String>> = row.tags.as_ref().and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        });
        let blob_cids: Option<Vec<String>> =
            row.blob_cids.as_ref().and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            });
        SubjectStatusRecord {
            id: Some(i64::from(row.id)),
            did: row.did.clone(),
            record_path: row.record_path.clone(),
            convo_id: row.convo_id.clone(),
            record_cid: row.record_cid.clone(),
            blob_cids,
            review_state: ReviewState::parse(&row.review_state).unwrap_or(ReviewState::ReviewNone),
            comment: row.comment.clone(),
            mute_until: row.mute_until.clone(),
            mute_reporting_until: row.mute_reporting_until.clone(),
            last_reviewed_at: row.last_reviewed_at.clone(),
            last_reviewed_by: row.last_reviewed_by.clone(),
            last_reported_at: row.last_reported_at.clone(),
            last_appealed_at: row.last_appealed_at.clone(),
            takendown: row.takendown,
            suspend_until: row.suspend_until.clone(),
            appealed: row.appealed,
            tags,
            priority_score: row.priority_score,
            hosting_status: row.hosting_status.clone(),
            hosting_created_at: row.hosting_created_at.clone(),
            hosting_updated_at: row.hosting_updated_at.clone(),
            hosting_deleted_at: row.hosting_deleted_at.clone(),
            hosting_deactivated_at: row.hosting_deactivated_at.clone(),
            hosting_reactivated_at: row.hosting_reactivated_at.clone(),
            age_assurance_state: row.age_assurance_state.clone(),
            age_assurance_updated_by: row.age_assurance_updated_by.clone(),
            created_at: row.created_at.clone(),
            updated_at: row.updated_at.clone(),
        }
    }

    fn sm_record_to_upsert(
        rec: &SubjectStatusRecord,
        existing_id: Option<i32>,
        now_iso: &str,
    ) -> SubjectStatusUpsert {
        let tags_val = rec
            .tags
            .as_ref()
            .map(|items| Value::Array(items.iter().map(|t| Value::String(t.clone())).collect()));
        let blob_val = rec
            .blob_cids
            .as_ref()
            .map(|items| Value::Array(items.iter().map(|c| Value::String(c.clone())).collect()));
        let fields = vec![
            StatusField::RecordCid(rec.record_cid.clone()),
            StatusField::BlobCids(blob_val),
            StatusField::ReviewState(rec.review_state.as_str().to_owned()),
            StatusField::Comment(rec.comment.clone()),
            StatusField::MuteUntil(rec.mute_until.clone()),
            StatusField::MuteReportingUntil(rec.mute_reporting_until.clone()),
            StatusField::LastReviewedAt(rec.last_reviewed_at.clone()),
            StatusField::LastReviewedBy(rec.last_reviewed_by.clone()),
            StatusField::LastReportedAt(rec.last_reported_at.clone()),
            StatusField::LastAppealedAt(rec.last_appealed_at.clone()),
            StatusField::Takendown(rec.takendown),
            StatusField::SuspendUntil(rec.suspend_until.clone()),
            StatusField::Appealed(rec.appealed),
            StatusField::Tags(tags_val),
            StatusField::PriorityScore(rec.priority_score),
            StatusField::HostingStatus(rec.hosting_status.clone()),
            StatusField::HostingDeletedAt(rec.hosting_deleted_at.clone()),
            StatusField::HostingUpdatedAt(rec.hosting_updated_at.clone()),
            StatusField::HostingCreatedAt(rec.hosting_created_at.clone()),
            StatusField::HostingDeactivatedAt(rec.hosting_deactivated_at.clone()),
            StatusField::HostingReactivatedAt(rec.hosting_reactivated_at.clone()),
            StatusField::AgeAssuranceState(rec.age_assurance_state.clone()),
            StatusField::AgeAssuranceUpdatedBy(rec.age_assurance_updated_by.clone()),
        ];
        SubjectStatusUpsert {
            did: rec.did.clone(),
            record_path: rec.record_path.clone(),
            convo_id: String::new(),
            id: existing_id,
            now: now_iso.to_owned(),
            insert: fields.clone(),
            update: fields,
        }
    }

    pub(super) struct PublicEventInput<'a> {
        pub event: &'a Value,
        pub subject_type: &'a str,
        pub subject_did: &'a str,
        pub record_path: &'a str,
        pub subject_uri: Option<&'a str>,
        pub subject_cid: Option<&'a str>,
        pub subject_blob_cids: &'a [String],
        pub created_by: &'a str,
        pub now_iso: &'a str,
        pub has_pds: bool,
        pub has_appview: bool,
    }

    pub(super) async fn commit_public_event(
        ozone: &OzonePgStore,
        input: PublicEventInput<'_>,
    ) -> Result<EventCommit, ModError> {
        let PublicEventInput {
            event,
            subject_type,
            subject_did,
            record_path,
            subject_uri,
            subject_cid,
            subject_blob_cids,
            created_by,
            now_iso,
            has_pds,
            has_appview,
        } = input;
        let action = event
            .get("$type")
            .and_then(Value::as_str)
            .ok_or_else(|| ModError::InvalidRequest("missing event $type".to_owned()))?
            .to_owned();
        let comment = event
            .get("comment")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let duration_in_hours = event
            .get("durationInHours")
            .and_then(Value::as_i64)
            .filter(|v| *v > 0)
            .and_then(|v| i32::try_from(v).ok());
        let expires_at = match duration_in_hours {
            Some(hrs) => Some(rsky_moderation_core::ozone_sm::add_hours_iso_ms(
                now_iso,
                i64::from(hrs),
            )?),
            None => None,
        };
        let create_label_vals = join_str_array(event, "createLabelVals");
        let negate_label_vals = join_str_array(event, "negateLabelVals");
        let added_tags = event.get("add").cloned();
        let removed_tags = event.get("remove").cloned();
        let meta = extract_event_meta(event);
        let blob_json = if subject_blob_cids.is_empty() {
            None
        } else {
            Some(Value::Array(
                subject_blob_cids
                    .iter()
                    .map(|c| Value::String(c.clone()))
                    .collect(),
            ))
        };

        let new_event = NewModEvent {
            action: action.clone(),
            subject_type: subject_type.to_owned(),
            subject_did: subject_did.to_owned(),
            subject_uri: subject_uri.map(ToOwned::to_owned),
            subject_cid: subject_cid.map(ToOwned::to_owned),
            subject_blob_cids: blob_json,
            subject_message_id: None,
            subject_convo_id: None,
            comment,
            meta,
            created_at: now_iso.to_owned(),
            created_by: created_by.to_owned(),
            duration_in_hours,
            expires_at,
            create_label_vals,
            negate_label_vals,
            added_tags,
            removed_tags,
            legacy_ref_id: None,
            mod_tool: None,
            external_id: None,
            severity_level: None,
            strike_count: None,
            strike_expires_at: None,
        };

        let mut event_clone = event.clone();
        // Strip client-supplied isReporterMuted on non-report events; reports set it server-side.
        if action != "tools.ozone.moderation.defs#modEventReport" {
            if let Some(obj) = event_clone.as_object_mut() {
                obj.remove("isReporterMuted");
            }
        }
        let did_owned = subject_did.to_owned();
        let path_owned = record_path.to_owned();
        let uri_owned = subject_uri.map(ToOwned::to_owned);
        let cid_owned = subject_cid.map(ToOwned::to_owned);
        let blob_cids_owned: Vec<String> = subject_blob_cids.to_vec();
        let actor_owned = created_by.to_owned();
        let now_owned = now_iso.to_owned();
        let is_reverse_takedown = action == "tools.ozone.moderation.defs#modEventReverseTakedown";

        ozone
            .insert_event_and_update_status_tx(&new_event, move |ev_row, current_row| {
                let current_sm = current_row.map(row_to_sm_record);
                let mut transition = compute_transition(
                    current_sm.as_ref(),
                    &did_owned,
                    &path_owned,
                    cid_owned.as_deref(),
                    &event_clone,
                    &actor_owned,
                    &now_owned,
                )?;
                if !transition.auto_added_tags.is_empty() {
                    let tags = transition.next_status.tags.get_or_insert_with(Vec::new);
                    for t in &transition.auto_added_tags {
                        if !tags.contains(t) {
                            tags.push(t.clone());
                        }
                    }
                }
                if !blob_cids_owned.is_empty() {
                    let blobs = transition
                        .next_status
                        .blob_cids
                        .get_or_insert_with(Vec::new);
                    for c in &blob_cids_owned {
                        if !blobs.contains(c) {
                            blobs.push(c.clone());
                        }
                    }
                }
                let status = if transition.persist_status {
                    Some(sm_record_to_upsert(
                        &transition.next_status,
                        current_row.map(|r| r.id),
                        &now_owned,
                    ))
                } else {
                    None
                };
                let mut repo_push = Vec::new();
                let mut reset_repo_push_did = None;
                // Account-only repo_push_event: NEVER enqueue account takedown for record subjects!
                if uri_owned.is_none() {
                    if let Some(op) = transition.repo_push_op {
                        match op {
                            RepoPushOp::Takedown {
                                is_suspend,
                                target_services,
                                ..
                            } => {
                                let kind = if is_suspend { "SUSPEND" } else { "TAKEDOWN" };
                                let tref = format!("BSKY-{kind}-{}", ev_row.id);
                                let services: Vec<&str> = if target_services.is_empty() {
                                    let mut out = Vec::new();
                                    if has_pds {
                                        out.push("pds");
                                    }
                                    out
                                } else {
                                    target_services
                                        .iter()
                                        .map(String::as_str)
                                        .filter(|s| match *s {
                                            "pds" => has_pds,
                                            "appview" => has_appview,
                                            _ => false,
                                        })
                                        .collect()
                                };
                                for svc in services {
                                    let event_type = match svc {
                                        "appview" => "appview_takedown",
                                        _ => "pds_takedown",
                                    };
                                    repo_push.push(RepoPushWrite {
                                        event_type: event_type.to_owned(),
                                        subject_did: ev_row.subject_did.clone(),
                                        takedown_ref: Some(tref.clone()),
                                    });
                                }
                            }
                            RepoPushOp::ReverseTakedown { .. } => {
                                reset_repo_push_did = Some(ev_row.subject_did.clone());
                            }
                        }
                    }
                }
                let (labels, negate_active_takedown_labels) = if is_reverse_takedown {
                    let target_uri = uri_owned.clone().unwrap_or_else(|| did_owned.clone());
                    let target_cid = cid_owned.clone().unwrap_or_default();
                    (
                        Vec::new(),
                        Some((target_uri, target_cid, now_owned.clone())),
                    )
                } else {
                    (transition.public_labels, None)
                };
                Ok(EventSideEffects {
                    status,
                    labels,
                    negate_active_takedown_labels,
                    repo_push,
                    reset_repo_push_did,
                })
            })
            .await
    }

    fn join_str_array(event: &Value, key: &str) -> Option<String> {
        let arr = event.get(key)?.as_array()?;
        let strs: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
        if strs.is_empty() {
            None
        } else {
            Some(strs.join(" "))
        }
    }

    fn extract_event_meta(event: &Value) -> Option<Value> {
        let mut meta = Map::new();
        for key in [
            "reportType",
            "acknowledgeAccountSubjects",
            "isReporterMuted",
            "sticky",
            "priorityScore",
            "status",
            "timestamp",
        ] {
            if let Some(v) = event.get(key) {
                meta.insert(key.to_owned(), v.clone());
            }
        }
        // Upstream TS views.ts expects comma-joined strings for policies and targetServices.
        for csv_key in ["policies", "targetServices"] {
            if let Some(arr) = event.get(csv_key).and_then(Value::as_array) {
                let joined: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
                if !joined.is_empty() {
                    meta.insert(csv_key.to_owned(), Value::String(joined.join(",")));
                }
            }
        }
        if meta.is_empty() {
            None
        } else {
            Some(Value::Object(meta))
        }
    }

    pub(super) fn format_event_view(row: &ModEventRow) -> Value {
        let mut ev = Map::new();
        ev.insert("$type".to_owned(), Value::String(row.action.clone()));
        if let Some(c) = &row.comment {
            ev.insert("comment".to_owned(), Value::String(c.clone()));
        }
        if let Some(d) = row.duration_in_hours {
            ev.insert("durationInHours".to_owned(), json!(d));
        }
        if let Some(s) = &row.create_label_vals {
            let vals: Vec<Value> = s
                .split_whitespace()
                .map(|v| Value::String(v.to_owned()))
                .collect();
            ev.insert("createLabelVals".to_owned(), Value::Array(vals));
        }
        if let Some(s) = &row.negate_label_vals {
            let vals: Vec<Value> = s
                .split_whitespace()
                .map(|v| Value::String(v.to_owned()))
                .collect();
            ev.insert("negateLabelVals".to_owned(), Value::Array(vals));
        }
        if let Some(rt) = row.meta.as_ref().and_then(|m| m.get("reportType")) {
            ev.insert("reportType".to_owned(), rt.clone());
        }
        if let Some(sticky) = row.meta.as_ref().and_then(|m| m.get("sticky")) {
            ev.insert("sticky".to_owned(), sticky.clone());
        }
        if row.action == "tools.ozone.moderation.defs#modEventTag" {
            ev.insert(
                "add".to_owned(),
                row.added_tags
                    .clone()
                    .unwrap_or_else(|| Value::Array(Vec::new())),
            );
            ev.insert(
                "remove".to_owned(),
                row.removed_tags
                    .clone()
                    .unwrap_or_else(|| Value::Array(Vec::new())),
            );
        }
        let subject = if let Some(uri) = &row.subject_uri {
            let mut s = Map::new();
            s.insert(
                "$type".to_owned(),
                Value::String("com.atproto.repo.strongRef".to_owned()),
            );
            s.insert("uri".to_owned(), Value::String(uri.clone()));
            if let Some(cid) = &row.subject_cid {
                s.insert("cid".to_owned(), Value::String(cid.clone()));
            }
            Value::Object(s)
        } else {
            json!({
                "$type": "com.atproto.admin.defs#repoRef",
                "did": row.subject_did,
            })
        };
        let blob_cids = row
            .subject_blob_cids
            .clone()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        json!({
            "id": row.id,
            "event": Value::Object(ev),
            "subject": subject,
            "subjectBlobCids": blob_cids,
            "createdBy": row.created_by,
            "createdAt": row.created_at,
        })
    }

    pub(super) fn format_status_view(row: &SubjectStatusRow) -> Value {
        let subject = if row.record_path.is_empty() {
            json!({
                "$type": "com.atproto.admin.defs#repoRef",
                "did": row.did,
            })
        } else {
            let mut s = Map::new();
            s.insert(
                "$type".to_owned(),
                Value::String("com.atproto.repo.strongRef".to_owned()),
            );
            s.insert(
                "uri".to_owned(),
                Value::String(format!("at://{}/{}", row.did, row.record_path)),
            );
            if let Some(cid) = &row.record_cid {
                s.insert("cid".to_owned(), Value::String(cid.clone()));
            }
            Value::Object(s)
        };
        let mut obj = Map::new();
        obj.insert("id".to_owned(), json!(row.id));
        obj.insert("subject".to_owned(), subject);
        obj.insert(
            "subjectBlobCids".to_owned(),
            row.blob_cids
                .clone()
                .unwrap_or_else(|| Value::Array(Vec::new())),
        );
        obj.insert(
            "reviewState".to_owned(),
            Value::String(row.review_state.clone()),
        );
        obj.insert("takendown".to_owned(), Value::Bool(row.takendown));
        obj.insert(
            "createdAt".to_owned(),
            Value::String(row.created_at.clone()),
        );
        obj.insert(
            "updatedAt".to_owned(),
            Value::String(row.updated_at.clone()),
        );
        obj.insert("priorityScore".to_owned(), json!(row.priority_score));
        if let Some(v) = &row.comment {
            obj.insert("comment".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &row.mute_until {
            obj.insert("muteUntil".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &row.mute_reporting_until {
            obj.insert("muteReportingUntil".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &row.last_reviewed_at {
            obj.insert("lastReviewedAt".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &row.last_reviewed_by {
            obj.insert("lastReviewedBy".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &row.last_reported_at {
            obj.insert("lastReportedAt".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &row.last_appealed_at {
            obj.insert("lastAppealedAt".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = &row.suspend_until {
            obj.insert("suspendUntil".to_owned(), Value::String(v.clone()));
        }
        if let Some(v) = row.appealed {
            obj.insert("appealed".to_owned(), Value::Bool(v));
        }
        if let Some(v) = &row.tags {
            obj.insert("tags".to_owned(), v.clone());
        }
        Value::Object(obj)
    }

    fn str_opt(v: &Value, k: &str) -> Option<String> {
        v.get(k).and_then(Value::as_str).map(ToOwned::to_owned)
    }

    fn bool_opt(v: &Value, k: &str) -> Option<bool> {
        v.get(k).and_then(Value::as_bool)
    }

    fn i64_opt(v: &Value, k: &str) -> Option<i64> {
        v.get(k).and_then(Value::as_i64)
    }

    fn str_vec(v: &Value, k: &str) -> Vec<String> {
        v.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn parse_query_events_filter(
        params: &Value,
        limit: i64,
    ) -> Result<QueryEventsFilter, ModError> {
        let sort_direction = match str_opt(params, "sortDirection").as_deref() {
            Some("asc") => SortDirection::Asc,
            None | Some("desc") => SortDirection::Desc,
            Some(other) => {
                return Err(ModError::InvalidRequest(format!(
                    "invalid sortDirection: {other}"
                )))
            }
        };
        let subject_type = match str_opt(params, "subjectType").as_deref() {
            None => None,
            Some("account") => Some(SubjectTypeFilter::Account),
            Some("record") => Some(SubjectTypeFilter::Record),
            Some(other) => {
                return Err(ModError::InvalidRequest(format!(
                    "invalid subjectType: {other}"
                )))
            }
        };
        Ok(QueryEventsFilter {
            types: str_vec(params, "types"),
            created_by: str_opt(params, "createdBy"),
            sort_direction,
            created_after: str_opt(params, "createdAfter"),
            created_before: str_opt(params, "createdBefore"),
            subject: str_opt(params, "subject"),
            collections: str_vec(params, "collections"),
            subject_type,
            include_all_user_records: bool_opt(params, "includeAllUserRecords").unwrap_or(false),
            has_comment: bool_opt(params, "hasComment").unwrap_or(false),
            comment: str_opt(params, "comment"),
            added_labels: str_vec(params, "addedLabels"),
            removed_labels: str_vec(params, "removedLabels"),
            added_tags: str_vec(params, "addedTags"),
            removed_tags: str_vec(params, "removedTags"),
            report_types: str_vec(params, "reportTypes"),
            policies: str_vec(params, "policies"),
            mod_tool: str_vec(params, "modTool"),
            batch_id: str_opt(params, "batchId"),
            age_assurance_state: str_opt(params, "ageAssuranceState"),
            with_strike: bool_opt(params, "withStrike"),
            limit,
            cursor: str_opt(params, "cursor"),
        })
    }

    pub(super) fn parse_query_statuses_filter(
        params: &Value,
        limit: i64,
        now_iso: String,
    ) -> Result<QueryStatusesFilter, ModError> {
        let sort_direction = match str_opt(params, "sortDirection").as_deref() {
            Some("asc") => SortDirection::Asc,
            None | Some("desc") => SortDirection::Desc,
            Some(other) => {
                return Err(ModError::InvalidRequest(format!(
                    "invalid sortDirection: {other}"
                )))
            }
        };
        let sort_field = match str_opt(params, "sortField").as_deref() {
            None | Some("lastReportedAt") => StatusSortField::LastReportedAt,
            Some("lastReviewedAt") => StatusSortField::LastReviewedAt,
            Some("reportedRecordsCount") => StatusSortField::ReportedRecordsCount,
            Some("takendownRecordsCount") => StatusSortField::TakendownRecordsCount,
            Some("priorityScore") => StatusSortField::PriorityScore,
            Some(other) => {
                return Err(ModError::InvalidRequest(format!(
                    "invalid sortField: {other}"
                )))
            }
        };
        let subject_type = match str_opt(params, "subjectType").as_deref() {
            None => None,
            Some("account") => Some(SubjectTypeFilter::Account),
            Some("record") => Some(SubjectTypeFilter::Record),
            Some(other) => {
                return Err(ModError::InvalidRequest(format!(
                    "invalid subjectType: {other}"
                )))
            }
        };
        Ok(QueryStatusesFilter {
            now_iso,
            subject: str_opt(params, "subject"),
            include_all_user_records: bool_opt(params, "includeAllUserRecords").unwrap_or(false),
            subject_type,
            queue_count: i64_opt(params, "queueCount"),
            queue_index: i64_opt(params, "queueIndex"),
            queue_seed: str_opt(params, "queueSeed"),
            collections: str_vec(params, "collections"),
            ignore_subjects: str_vec(params, "ignoreSubjects"),
            review_state: str_opt(params, "reviewState"),
            last_reviewed_by: str_opt(params, "lastReviewedBy"),
            reviewed_after: str_opt(params, "reviewedAfter"),
            reviewed_before: str_opt(params, "reviewedBefore"),
            reported_after: str_opt(params, "reportedAfter"),
            reported_before: str_opt(params, "reportedBefore"),
            hosting_updated_after: str_opt(params, "hostingUpdatedAfter"),
            hosting_updated_before: str_opt(params, "hostingUpdatedBefore"),
            hosting_deleted_after: str_opt(params, "hostingDeletedAfter"),
            hosting_deleted_before: str_opt(params, "hostingDeletedBefore"),
            hosting_statuses: str_vec(params, "hostingStatuses"),
            takendown: bool_opt(params, "takendown").unwrap_or(false),
            appealed: bool_opt(params, "appealed"),
            include_muted: bool_opt(params, "includeMuted").unwrap_or(false),
            only_muted: bool_opt(params, "onlyMuted").unwrap_or(false),
            tags: str_vec(params, "tags"),
            exclude_tags: str_vec(params, "excludeTags"),
            min_account_suspend_count: i64_opt(params, "minAccountSuspendCount"),
            min_reported_records_count: i64_opt(params, "minReportedRecordsCount"),
            min_takendown_records_count: i64_opt(params, "minTakendownRecordsCount"),
            min_priority_score: i64_opt(params, "minPriorityScore"),
            min_strike_count: i64_opt(params, "minStrikeCount"),
            age_assurance_state: str_opt(params, "ageAssuranceState"),
            sort_field,
            sort_direction,
            limit,
            cursor: str_opt(params, "cursor"),
            include_stats: false,
        })
    }
}
