use crate::authz::{Authorized, ReadScope};
use crate::config::TenantConfig;
#[cfg(feature = "postgres")]
use crate::host::space_handlers::do_space_get_record;
use crate::host::OzoneHost;
use crate::store::ModerationStorage;
use rsky_moderation_core::command::{
    CreateReportCmd, CreateReportOutput, EmitEventCmd, GetConfigCmd, GetEventCmd, GetRecordCmd,
    GetRecordsCmd, GetRepoCmd, GetReposCmd, QueryEventsCmd, QueryStatusesCmd,
};
#[cfg(feature = "postgres")]
use rsky_moderation_core::views::{
    ModEventViewDetail, RecordViewNotFound, RepoViewDetail, RECORD_VIEW_DETAIL,
    RECORD_VIEW_NOT_FOUND, REPO_VIEW_DETAIL,
};
#[cfg(feature = "postgres")]
use rsky_moderation_core::ModSubject;
use rsky_moderation_core::{enforce_label_allowlist, GrantSpec, ModError};
use serde_json::{json, Map, Value};

pub const ROLE_ADMIN: &str = "tools.ozone.team.defs#roleAdmin";
#[cfg(feature = "postgres")]
pub(crate) const INVALID_HANDLE: &str = "handle.invalid";
pub const MAX_BATCH_LOOKUP: usize = 100;

fn store_unavailable(op: &'static str) -> ModError {
    ModError::Unavailable(format!("moderation storage is not configured for {op}"))
}

#[cfg(feature = "postgres")]
pub(crate) fn to_json<T: serde::Serialize>(view: &T) -> Result<Value, ModError> {
    serde_json::to_value(view).map_err(|e| ModError::Internal(format!("view encode failed: {e}")))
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
            Err(store_unavailable("do_create_report"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
            let mut event = json!({
                "$type": "tools.ozone.moderation.defs#modEventReport",
                "reportType": cmd.reason_type,
            });
            if let Some(reason) = &cmd.reason {
                if let Some(obj) = event.as_object_mut() {
                    obj.insert("comment".to_owned(), Value::String(reason.clone()));
                }
            }
            let parts = split_public_subject(&cmd.subject)?;
            let commit = commit_public_event(
                ozone,
                PublicEventInput {
                    event: &event,
                    subject: &parts,
                    subject_blob_cids: &[],
                    mod_tool: None,
                    external_id: None,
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
            Err(store_unavailable("do_emit_event"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
            let mut cmd = cmd;
            let parts = split_public_subject(&cmd.subject)?;
            if ev_type == crate::daemons::MOD_EVENT_EMAIL {
                let subject_line = cmd
                    .event
                    .get("subjectLine")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if subject_line.trim().is_empty() {
                    return Err(ModError::InvalidRequest(
                        "subjectLine is required for modEventEmail".to_owned(),
                    ));
                }
                if let Some(sender) = host.email_sender() {
                    crate::daemons::dispatch_mod_event_email(
                        sender,
                        Some(&parts.subject_did),
                        &mut cmd.event,
                    )
                    .await?;
                }
            }
            let commit = commit_public_event(
                ozone,
                PublicEventInput {
                    event: &cmd.event,
                    subject: &parts,
                    subject_blob_cids: &cmd.subject_blob_cids,
                    mod_tool: cmd.mod_tool.as_ref(),
                    external_id: cmd.external_id.as_deref(),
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
            Err(store_unavailable("do_query_statuses"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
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
            use crate::host::space_handlers::{do_space_query_statuses, space_status_view};
            use crate::store::space_pg::{SpaceCursor, SpaceStatusQuery, SpaceStatusSort};
            use rsky_moderation_core::cursor::{
                decode_status_cursor, encode_status_cursor, SortDirection, StatusCursorRow,
                StatusSortField,
            };
            use rsky_moderation_core::space_sm::{merge_sorted_pages, DescNullsLastKey};

            let space_sort = match filter.sort_field {
                StatusSortField::LastReviewedAt => SpaceStatusSort::LastReviewedAt,
                StatusSortField::LastReportedAt => SpaceStatusSort::LastReportedAt,
                _ => {
                    return Err(ModError::InvalidRequest(
                        "sortField is not supported for space-scoped queries".to_owned(),
                    ));
                }
            };
            if matches!(filter.sort_direction, SortDirection::Asc) {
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
                .is_some_and(rsky_moderation_core::AtUri::is_space_uri);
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
                    .map(|row| Ok((space_sort.key(&row), to_json(&space_status_view(&row))?)))
                    .collect::<Result<_, ModError>>()?;
            let page_limit = usize::try_from(limit).unwrap_or(50);
            let (merged, has_more) =
                merge_sorted_pages(public_rows, space_rows, page_limit, |(k, _)| k.clone());
            let core_sort = match space_sort {
                SpaceStatusSort::LastReviewedAt => StatusSortField::LastReviewedAt,
                SpaceStatusSort::LastReportedAt => StatusSortField::LastReportedAt,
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
            Err(store_unavailable("do_query_events"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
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
                rsky_moderation_core::cursor::SortDirection::Asc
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
                .is_some_and(rsky_moderation_core::AtUri::is_space_uri);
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
            Err(store_unavailable("do_get_event"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
            let id = i32::try_from(cmd.id)
                .map_err(|_| ModError::InvalidRequest("invalid event id".to_owned()))?;
            let row = ozone
                .get_event(id)
                .await?
                .ok_or_else(|| ModError::NotFound {
                    code: "NotFound",
                    msg: format!("moderation event {id} not found"),
                })?;
            to_json(&ModEventViewDetail {
                event_view: event_view(&row),
                subject_blobs: Vec::new(),
            })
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
            Err(store_unavailable("do_get_repo"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
            let did = cmd.did.to_string();
            let now_iso = host.clock().now_iso_ms();
            let status = ozone.get_repo_status(&did).await?;
            let mut labels = labels_by_uri(ozone, std::slice::from_ref(&did), &now_iso).await?;
            let labels = labels.remove(&did).unwrap_or_default();
            to_json(&repo_view_detail(
                None,
                did,
                status.as_ref(),
                labels,
                &now_iso,
            ))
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
        ModerationStorage::InMemoryStub => Err(store_unavailable("do_get_repos")),
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
            let did_strs: Vec<String> = cmd.dids.iter().map(ToString::to_string).collect();
            let now_iso = host.clock().now_iso_ms();
            let statuses = ozone.search_repos(&did_strs).await?;
            let by_did: std::collections::HashMap<&str, _> =
                statuses.iter().map(|s| (s.did.as_str(), s)).collect();
            let labels = labels_by_uri(ozone, &did_strs, &now_iso).await?;
            let repos: Vec<RepoViewDetail> = did_strs
                .iter()
                .map(|did| {
                    repo_view_detail(
                        Some(REPO_VIEW_DETAIL),
                        did.clone(),
                        by_did.get(did.as_str()).copied(),
                        labels.get(did).cloned().unwrap_or_default(),
                        &now_iso,
                    )
                })
                .collect();
            Ok(json!({ "repos": to_json(&repos)? }))
        }
    }
}

pub(crate) async fn do_get_record(
    host: &OzoneHost,
    authorized: Authorized<GetRecordCmd>,
    scope: Option<&ReadScope>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = (cmd, scope);
            Err(store_unavailable("do_get_record"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
            if matches!(cmd.subject, ModSubject::SpaceRecord { .. }) {
                return to_json(&do_space_get_record(host, scope, &cmd.subject, None).await?);
            }
            let parts = split_public_subject(&cmd.subject)?;
            let uri = parts.subject_uri.clone().unwrap_or_default();
            let now_iso = host.clock().now_iso_ms();
            let mut labels = labels_by_uri(ozone, std::slice::from_ref(&uri), &now_iso).await?;
            let labels = labels.remove(&uri).unwrap_or_default();
            to_json(&public_record_view(ozone, None, parts, labels, &now_iso).await?)
        }
    }
}

pub(crate) async fn do_get_records(
    host: &OzoneHost,
    authorized: Authorized<GetRecordsCmd>,
    scope: Option<&ReadScope>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    check_batch_len(cmd.subjects.len(), "uris")?;
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            let _ = scope;
            Err(store_unavailable("do_get_records"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { ozone } => {
            let now_iso = host.clock().now_iso_ms();
            let public_uris: Vec<String> = cmd
                .subjects
                .iter()
                .filter(|s| matches!(s, ModSubject::PublicRecord { .. }))
                .map(ModSubject::canonical_key)
                .collect();
            let labels = labels_by_uri(ozone, &public_uris, &now_iso).await?;
            let mut records = Vec::with_capacity(cmd.subjects.len());
            for subject in &cmd.subjects {
                if matches!(subject, ModSubject::SpaceRecord { .. }) {
                    records.push(
                        match do_space_get_record(host, scope, subject, Some(RECORD_VIEW_DETAIL))
                            .await
                        {
                            Ok(view) => to_json(&view)?,
                            Err(ModError::NotFound { .. }) => to_json(&RecordViewNotFound {
                                typ: RECORD_VIEW_NOT_FOUND,
                                uri: subject.canonical_key(),
                            })?,
                            Err(e) => return Err(e),
                        },
                    );
                    continue;
                }
                let parts = split_public_subject(subject)?;
                let labels = labels
                    .get(&subject.canonical_key())
                    .cloned()
                    .unwrap_or_default();
                records.push(to_json(
                    &public_record_view(ozone, Some(RECORD_VIEW_DETAIL), parts, labels, &now_iso)
                        .await?,
                )?);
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
    #[cfg(feature = "postgres")]
    use serde_json::Map;
    use serde_json::Value;

    pub const QUERY_LABELS_DEFAULT_LIMIT: i64 = 50;
    pub const QUERY_LABELS_MAX_LIMIT: i64 = 250;
    const APPVIEW_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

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
            ModerationStorage::Postgres { ozone } => {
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
            crate::daemons::sign_service_jwt(
                key_hex,
                tenant.labeler_did.as_str(),
                aud,
                lxm,
                clock.now_unix_secs(),
            )
            .map(Some)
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

    #[cfg(feature = "postgres")]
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

    #[cfg(feature = "postgres")]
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
        BlobPushReset, BlobPushWrite, EventCommit, EventSideEffects, ModEventRow, NewModEvent,
        QueryEventsFilter, QueryStatusesFilter, RepoPushWrite, SortDirection, StatusField,
        StatusSortField, SubjectStatusRow, SubjectStatusUpsert, SubjectTypeFilter,
    };
    use crate::store::ozone_pg::OzonePgStore;
    use rsky_moderation_core::ozone_sm::{
        compute_transition, RepoPushOp, ReviewState, SubjectStatusRecord,
    };
    use rsky_moderation_core::views::{
        LabelView, ModEventView, ModSubjectView, ModTool, RecordViewDetail, RepoModerationView,
        RepoViewDetail, RepoViewStub, SubjectStatusView,
    };
    use rsky_moderation_core::{ModError, ModSubject};
    use serde_json::{Map, Value};
    use std::collections::HashMap;

    pub(super) struct PublicSubjectParts {
        pub subject_type: String,
        pub subject_did: String,
        pub record_path: String,
        pub convo_id: String,
        pub subject_uri: Option<String>,
        pub subject_cid: Option<String>,
        pub subject_message_id: Option<String>,
        pub subject_convo_id: Option<String>,
    }

    pub(super) fn split_public_subject(
        subject: &ModSubject,
    ) -> Result<PublicSubjectParts, ModError> {
        match subject {
            ModSubject::Account(did) => Ok(PublicSubjectParts {
                subject_type: "com.atproto.admin.defs#repoRef".to_owned(),
                subject_did: did.to_string(),
                record_path: String::new(),
                convo_id: String::new(),
                subject_uri: None,
                subject_cid: None,
                subject_message_id: None,
                subject_convo_id: None,
            }),
            ModSubject::PublicRecord { uri, cid } => {
                let (did, collection, rkey) = uri.parts();
                if collection.is_empty() || rkey.is_empty() {
                    return Err(ModError::InvalidRequest("missing record path".to_owned()));
                }
                Ok(PublicSubjectParts {
                    subject_type: "com.atproto.repo.strongRef".to_owned(),
                    subject_did: did.to_owned(),
                    record_path: format!("{collection}/{rkey}"),
                    convo_id: String::new(),
                    subject_uri: Some(uri.as_str().to_owned()),
                    subject_cid: cid.clone(),
                    subject_message_id: None,
                    subject_convo_id: None,
                })
            }
            ModSubject::ChatMessage {
                did,
                convo_id,
                message_id,
            } => Ok(PublicSubjectParts {
                subject_type: "chat.bsky.convo.defs#messageRef".to_owned(),
                subject_did: did.to_string(),
                record_path: String::new(),
                convo_id: convo_id.clone(),
                subject_uri: None,
                subject_cid: None,
                subject_message_id: Some(message_id.clone()),
                subject_convo_id: Some(convo_id.clone()),
            }),
            ModSubject::SpaceRecord { .. }
            | ModSubject::SpaceMember { .. }
            | ModSubject::Space(_) => Err(ModError::InvalidRequest(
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
            convo_id: rec.convo_id.clone(),
            id: existing_id,
            now: now_iso.to_owned(),
            insert: fields.clone(),
            update: fields,
        }
    }

    pub(super) struct PublicEventInput<'a> {
        pub event: &'a Value,
        pub subject: &'a PublicSubjectParts,
        pub subject_blob_cids: &'a [String],
        pub mod_tool: Option<&'a ModTool>,
        pub external_id: Option<&'a str>,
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
            subject,
            subject_blob_cids,
            mod_tool,
            external_id,
            created_by,
            now_iso,
            has_pds,
            has_appview,
        } = input;
        let subject_type = subject.subject_type.as_str();
        let subject_did = subject.subject_did.as_str();
        let record_path = subject.record_path.as_str();
        let convo_id = subject.convo_id.as_str();
        let subject_uri = subject.subject_uri.as_deref();
        let subject_cid = subject.subject_cid.as_deref();
        let subject_message_id = subject.subject_message_id.as_deref();
        let subject_convo_id = subject.subject_convo_id.as_deref();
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
        let mut meta = extract_event_meta(event);
        if let Some(cid_str) = subject_convo_id.filter(|s| !s.is_empty()) {
            let m = meta.get_or_insert_with(|| Value::Object(Map::new()));
            if let Some(obj) = m.as_object_mut() {
                obj.insert("convoId".to_owned(), Value::String(cid_str.to_owned()));
            }
        }
        let supports_strikes = matches!(
            action.as_str(),
            "tools.ozone.moderation.defs#modEventTakedown"
                | "tools.ozone.moderation.defs#modEventEmail"
                | "tools.ozone.moderation.defs#modEventReverseTakedown"
        );
        let severity_level = if supports_strikes {
            event
                .get("severityLevel")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        } else {
            None
        };
        let strike_count = if supports_strikes {
            event
                .get("strikeCount")
                .and_then(Value::as_i64)
                .and_then(|v| i32::try_from(v).ok())
        } else {
            None
        };
        let strike_expires_at = if matches!(
            action.as_str(),
            "tools.ozone.moderation.defs#modEventTakedown"
                | "tools.ozone.moderation.defs#modEventEmail"
        ) {
            event
                .get("strikeExpiresAt")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        } else {
            None
        };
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

        let mut event_clone = event.clone();
        if let Some(obj) = event_clone.as_object_mut() {
            obj.remove("isReporterMuted");
            obj.remove("isSubjectMuted");
        }
        let mut meta = meta;
        if action == "tools.ozone.moderation.defs#modEventReport" {
            let is_reporter_muted = ozone
                .get_repo_status(created_by)
                .await?
                .as_ref()
                .and_then(|s| s.mute_reporting_until.as_deref())
                .is_some_and(|until| until > now_iso);
            let is_subject_muted = ozone
                .get_repo_status(subject_did)
                .await?
                .as_ref()
                .and_then(|s| s.mute_until.as_deref())
                .is_some_and(|until| until > now_iso);
            if is_reporter_muted {
                if let Some(obj) = event_clone.as_object_mut() {
                    obj.insert("isReporterMuted".to_owned(), Value::Bool(true));
                }
                let m = meta.get_or_insert_with(|| Value::Object(Map::new()));
                if let Some(obj) = m.as_object_mut() {
                    obj.insert("isReporterMuted".to_owned(), Value::Bool(true));
                }
            }
            if is_subject_muted {
                let m = meta.get_or_insert_with(|| Value::Object(Map::new()));
                if let Some(obj) = m.as_object_mut() {
                    obj.insert("isSubjectMuted".to_owned(), Value::Bool(true));
                }
            }
        }

        let mod_tool = mod_tool
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| ModError::Internal(format!("modTool encode failed: {e}")))?;
        let new_event = NewModEvent {
            action: action.clone(),
            subject_type: subject_type.to_owned(),
            subject_did: subject_did.to_owned(),
            subject_uri: subject_uri.map(ToOwned::to_owned),
            subject_cid: subject_cid.map(ToOwned::to_owned),
            subject_blob_cids: blob_json,
            subject_message_id: subject_message_id.map(ToOwned::to_owned),
            subject_convo_id: subject_convo_id.map(ToOwned::to_owned),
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
            mod_tool,
            external_id: external_id.map(ToOwned::to_owned),
            severity_level,
            strike_count,
            strike_expires_at,
        };

        let did_owned = subject_did.to_owned();
        let path_owned = record_path.to_owned();
        let convo_owned = convo_id.to_owned();
        let uri_owned = subject_uri.map(ToOwned::to_owned);
        let msg_id_owned = subject_message_id.map(ToOwned::to_owned);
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
                if !convo_owned.is_empty() {
                    transition.next_status.convo_id = convo_owned.clone();
                }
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
                let resolve_takedown_services = |target_services: &[String]| -> Vec<&'static str> {
                    if target_services.is_empty() {
                        let mut out = Vec::new();
                        if has_pds {
                            out.push("pds_takedown");
                        }
                        out
                    } else {
                        let mut out = Vec::new();
                        for svc in target_services {
                            let mapped = match svc.as_str() {
                                "pds" if has_pds => Some("pds_takedown"),
                                "appview" if has_appview => Some("appview_takedown"),
                                _ => None,
                            };
                            if let Some(et) = mapped {
                                if !out.contains(&et) {
                                    out.push(et);
                                }
                            }
                        }
                        out
                    }
                };
                let mut repo_push = Vec::new();
                let mut reset_repo_push_did = None;
                let mut blob_push = Vec::new();
                let mut reset_blob_push = None;
                let is_account_subject = uri_owned.is_none() && msg_id_owned.is_none();
                let is_record_subject = uri_owned.is_some();
                // Account-only repo_push_event: NEVER enqueue account takedown for record/message subjects!
                if is_account_subject {
                    if let Some(op) = transition.repo_push_op {
                        match op {
                            RepoPushOp::Takedown {
                                is_suspend,
                                target_services,
                                ..
                            } => {
                                let kind = if is_suspend { "SUSPEND" } else { "TAKEDOWN" };
                                let tref = format!("BSKY-{kind}-{}", ev_row.id);
                                for event_type in resolve_takedown_services(&target_services) {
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
                } else if is_record_subject && !blob_cids_owned.is_empty() {
                    if let Some(op) = transition.repo_push_op {
                        let mut unique_cids: Vec<String> =
                            Vec::with_capacity(blob_cids_owned.len());
                        for c in &blob_cids_owned {
                            if !unique_cids.contains(c) {
                                unique_cids.push(c.clone());
                            }
                        }
                        match op {
                            RepoPushOp::Takedown {
                                target_services, ..
                            } => {
                                let tref = format!("BSKY-TAKEDOWN-{}", ev_row.id);
                                for event_type in resolve_takedown_services(&target_services) {
                                    for cid in &unique_cids {
                                        blob_push.push(BlobPushWrite {
                                            event_type: event_type.to_owned(),
                                            subject_did: ev_row.subject_did.clone(),
                                            subject_blob_cid: cid.clone(),
                                            subject_uri: uri_owned.clone(),
                                            takedown_ref: Some(tref.clone()),
                                        });
                                    }
                                }
                            }
                            RepoPushOp::ReverseTakedown { .. } => {
                                reset_blob_push = Some(BlobPushReset {
                                    subject_did: ev_row.subject_did.clone(),
                                    blob_cids: unique_cids,
                                });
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
                    blob_push,
                    reset_blob_push,
                    acknowledge_account_subjects: is_account_subject
                        && transition.acknowledge_account_subjects,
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
            "sticky",
            "priorityScore",
            "status",
            "timestamp",
            "subjectLine",
            "content",
            "isDelivered",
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

    fn meta_str(meta: Option<&Value>, key: &str) -> Option<String> {
        meta.and_then(|m| m.get(key))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    }

    fn meta_bool(meta: Option<&Value>, key: &str) -> Option<bool> {
        meta.and_then(|m| m.get(key)).and_then(Value::as_bool)
    }

    fn meta_csv(meta: Option<&Value>, key: &str) -> Option<Vec<String>> {
        let raw = meta.and_then(|m| m.get(key)).and_then(Value::as_str)?;
        if raw.is_empty() {
            return None;
        }
        Some(raw.split(',').map(ToOwned::to_owned).collect())
    }

    fn split_ws(raw: Option<&str>) -> Option<Vec<String>> {
        let s = raw.filter(|v| !v.is_empty())?;
        let vals: Vec<String> = s.split_whitespace().map(ToOwned::to_owned).collect();
        (!vals.is_empty()).then_some(vals)
    }

    fn json_str_vec(val: Option<&Value>) -> Vec<String> {
        val.and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn format_event_view(row: &ModEventRow) -> Value {
        serde_json::to_value(event_view(row)).unwrap_or(Value::Null)
    }

    pub(super) fn event_view(row: &ModEventRow) -> ModEventView {
        use rsky_moderation_core::views::ModEventDetail;

        let meta = row.meta.as_ref();
        let comment = row.comment.clone();
        let ack_acct =
            (meta_bool(meta, "acknowledgeAccountSubjects") == Some(true)).then_some(true);
        let detail = match row.action.as_str() {
            "tools.ozone.moderation.defs#modEventTakedown" => ModEventDetail::Takedown {
                comment,
                duration_in_hours: row.duration_in_hours,
                acknowledge_account_subjects: ack_acct,
                policies: meta_csv(meta, "policies"),
                target_services: meta_csv(meta, "targetServices"),
                severity_level: row.severity_level.clone(),
                strike_count: row.strike_count,
                strike_expires_at: row.strike_expires_at.clone(),
                create_label_vals: split_ws(row.create_label_vals.as_deref()),
                negate_label_vals: split_ws(row.negate_label_vals.as_deref()),
            },
            "tools.ozone.moderation.defs#modEventReverseTakedown" => {
                ModEventDetail::ReverseTakedown {
                    comment,
                    policies: meta_csv(meta, "policies"),
                    severity_level: row.severity_level.clone(),
                    strike_count: row.strike_count,
                }
            }
            "tools.ozone.moderation.defs#modEventAcknowledge" => ModEventDetail::Acknowledge {
                comment,
                acknowledge_account_subjects: ack_acct,
                create_label_vals: split_ws(row.create_label_vals.as_deref()),
                negate_label_vals: split_ws(row.negate_label_vals.as_deref()),
            },
            "tools.ozone.moderation.defs#modEventEscalate" => ModEventDetail::Escalate {
                comment,
                create_label_vals: split_ws(row.create_label_vals.as_deref()),
                negate_label_vals: split_ws(row.negate_label_vals.as_deref()),
            },
            "tools.ozone.moderation.defs#modEventComment" => ModEventDetail::Comment {
                comment,
                sticky: (meta_bool(meta, "sticky") == Some(true)).then_some(true),
            },
            "tools.ozone.moderation.defs#modEventLabel" => ModEventDetail::Label {
                comment,
                duration_in_hours: row.duration_in_hours,
                create_label_vals: split_ws(row.create_label_vals.as_deref()).unwrap_or_default(),
                negate_label_vals: split_ws(row.negate_label_vals.as_deref()).unwrap_or_default(),
            },
            "tools.ozone.moderation.defs#modEventReport" => ModEventDetail::Report {
                comment,
                is_reporter_muted: meta_bool(meta, "isReporterMuted").unwrap_or(false),
                report_type: meta_str(meta, "reportType"),
            },
            "tools.ozone.moderation.defs#modEventMute" => ModEventDetail::Mute {
                comment,
                duration_in_hours: row.duration_in_hours,
            },
            "tools.ozone.moderation.defs#modEventUnmute" => ModEventDetail::Unmute { comment },
            "tools.ozone.moderation.defs#modEventMuteReporter" => ModEventDetail::MuteReporter {
                comment,
                duration_in_hours: row.duration_in_hours,
            },
            "tools.ozone.moderation.defs#modEventUnmuteReporter" => {
                ModEventDetail::UnmuteReporter { comment }
            }
            "tools.ozone.moderation.defs#modEventEmail" => ModEventDetail::Email {
                comment,
                subject_line: meta_str(meta, "subjectLine"),
                content: meta_str(meta, "content"),
                is_delivered: meta_bool(meta, "isDelivered"),
                policies: meta_csv(meta, "policies"),
                severity_level: row.severity_level.clone(),
                strike_count: row.strike_count,
                strike_expires_at: row.strike_expires_at.clone(),
            },
            "tools.ozone.moderation.defs#modEventResolveAppeal" => {
                ModEventDetail::ResolveAppeal { comment }
            }
            "tools.ozone.moderation.defs#modEventDivert" => ModEventDetail::Divert { comment },
            "tools.ozone.moderation.defs#modEventTag" => ModEventDetail::Tag {
                comment,
                add: json_str_vec(row.added_tags.as_ref()),
                remove: json_str_vec(row.removed_tags.as_ref()),
            },
            "tools.ozone.moderation.defs#modEventPriorityScore" => ModEventDetail::PriorityScore {
                comment,
                score: meta
                    .and_then(|m| m.get("priorityScore"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            },
            "tools.ozone.moderation.defs#accountEvent" => ModEventDetail::Account {
                comment,
                active: meta_bool(meta, "active").unwrap_or(false),
                timestamp: meta_str(meta, "timestamp"),
                status: meta_str(meta, "status"),
            },
            "tools.ozone.moderation.defs#identityEvent" => ModEventDetail::Identity {
                comment,
                timestamp: meta_str(meta, "timestamp"),
                handle: meta_str(meta, "handle"),
                pds_host: meta_str(meta, "pdsHost"),
                tombstone: meta_bool(meta, "tombstone").unwrap_or(false),
            },
            "tools.ozone.moderation.defs#recordEvent" => ModEventDetail::Record {
                comment,
                op: meta_str(meta, "op"),
                cid: meta_str(meta, "cid"),
                timestamp: meta_str(meta, "timestamp"),
            },
            "tools.ozone.moderation.defs#ageAssuranceEvent" => ModEventDetail::AgeAssurance {
                comment,
                status: meta_str(meta, "status"),
                access: meta_str(meta, "access"),
                created_at: meta_str(meta, "createdAt"),
                attempt_id: meta_str(meta, "attemptId"),
                init_ip: meta_str(meta, "initIp"),
                init_ua: meta_str(meta, "initUa"),
                complete_ip: meta_str(meta, "completeIp"),
                complete_ua: meta_str(meta, "completeUa"),
            },
            "tools.ozone.moderation.defs#ageAssuranceOverrideEvent" => {
                ModEventDetail::AgeAssuranceOverride {
                    comment,
                    status: meta_str(meta, "status"),
                    access: meta_str(meta, "access"),
                }
            }
            "tools.ozone.moderation.defs#ageAssurancePurgeEvent" => {
                ModEventDetail::AgeAssurancePurge { comment }
            }
            "tools.ozone.moderation.defs#revokeAccountCredentialsEvent" => {
                ModEventDetail::RevokeAccountCredentials { comment }
            }
            "tools.ozone.moderation.defs#scheduleTakedownEvent" => {
                ModEventDetail::ScheduleTakedown {
                    comment,
                    execute_at: meta_str(meta, "executeAt"),
                    execute_after: meta_str(meta, "executeAfter"),
                    execute_until: meta_str(meta, "executeUntil"),
                }
            }
            "tools.ozone.moderation.defs#cancelScheduledTakedownEvent" => {
                ModEventDetail::CancelScheduledTakedown { comment }
            }
            _ => ModEventDetail::Comment {
                comment,
                sticky: None,
            },
        };

        let subject = if row.subject_type == "com.atproto.repo.strongRef" {
            if let Some(uri) = &row.subject_uri {
                ModSubjectView::StrongRef {
                    uri: uri.clone(),
                    cid: row.subject_cid.clone(),
                }
            } else {
                ModSubjectView::RepoRef {
                    did: row.subject_did.clone(),
                }
            }
        } else if row.subject_type == "chat.bsky.convo.defs#messageRef" {
            if let Some(message_id) = &row.subject_message_id {
                let convo_id = meta_str(meta, "convoId")
                    .or_else(|| row.subject_convo_id.clone())
                    .unwrap_or_default();
                ModSubjectView::MessageRef {
                    did: row.subject_did.clone(),
                    convo_id,
                    message_id: message_id.clone(),
                }
            } else {
                ModSubjectView::RepoRef {
                    did: row.subject_did.clone(),
                }
            }
        } else if row.subject_type == "chat.bsky.convo.defs#convoRef" {
            if let Some(convo_id) = &row.subject_convo_id {
                ModSubjectView::ConvoRef {
                    did: row.subject_did.clone(),
                    convo_id: convo_id.clone(),
                }
            } else {
                ModSubjectView::RepoRef {
                    did: row.subject_did.clone(),
                }
            }
        } else {
            ModSubjectView::RepoRef {
                did: row.subject_did.clone(),
            }
        };

        ModEventView {
            id: row.id,
            event: detail,
            subject,
            subject_blob_cids: json_str_vec(row.subject_blob_cids.as_ref()),
            created_by: row.created_by.clone(),
            created_at: row.created_at.clone(),
            mod_tool: row
                .mod_tool
                .as_ref()
                .filter(|v| !v.is_null())
                .and_then(|v| {
                    ModTool::from_stored_value(v)
                        .inspect_err(|e| {
                            tracing::warn!(event_id = row.id, error = %e, "stored modTool is malformed");
                        })
                        .ok()
                }),
        }
    }

    pub(super) async fn labels_by_uri(
        ozone: &OzonePgStore,
        uris: &[String],
        now_iso: &str,
    ) -> Result<HashMap<String, Vec<LabelView>>, ModError> {
        let mut out: HashMap<String, Vec<LabelView>> = HashMap::new();
        for row in ozone.active_labels_for_uris(uris, now_iso).await? {
            let view = row.to_label_view();
            out.entry(row.uri).or_default().push(view);
        }
        Ok(out)
    }

    fn moderation_view(status: Option<&SubjectStatusRow>) -> RepoModerationView {
        RepoModerationView {
            subject_status: status.map(status_view),
        }
    }

    pub(super) fn repo_view_detail(
        typ: Option<&'static str>,
        did: String,
        status: Option<&SubjectStatusRow>,
        labels: Vec<LabelView>,
        now_iso: &str,
    ) -> RepoViewDetail {
        RepoViewDetail {
            typ,
            did,
            handle: super::INVALID_HANDLE.to_owned(),
            related_records: Vec::new(),
            indexed_at: status.map_or_else(|| now_iso.to_owned(), |s| s.created_at.clone()),
            moderation: moderation_view(status),
            labels,
        }
    }

    pub(super) async fn public_record_view(
        ozone: &OzonePgStore,
        typ: Option<&'static str>,
        parts: PublicSubjectParts,
        labels: Vec<LabelView>,
        now_iso: &str,
    ) -> Result<RecordViewDetail, ModError> {
        let status = ozone
            .get_subject_status(&parts.subject_did, &parts.record_path, &parts.convo_id)
            .await?;
        let status = status.as_ref();
        Ok(RecordViewDetail {
            typ,
            uri: parts.subject_uri.unwrap_or_default(),
            cid: parts
                .subject_cid
                .or_else(|| status.and_then(|s| s.record_cid.clone()))
                .unwrap_or_default(),
            value: Value::Object(Map::new()),
            blobs: Vec::new(),
            blob_cids: Vec::new(),
            indexed_at: status.map_or_else(|| now_iso.to_owned(), |s| s.created_at.clone()),
            moderation: moderation_view(status),
            repo: RepoViewStub {
                did: parts.subject_did,
                handle: super::INVALID_HANDLE.to_owned(),
                related_records: Vec::new(),
                indexed_at: now_iso.to_owned(),
                moderation: RepoModerationView::default(),
            },
            labels,
        })
    }

    pub(super) fn format_status_view(row: &SubjectStatusRow) -> Value {
        serde_json::to_value(status_view(row)).unwrap_or(Value::Null)
    }

    fn status_view(row: &SubjectStatusRow) -> SubjectStatusView {
        let subject = if !row.record_path.is_empty() {
            ModSubjectView::StrongRef {
                uri: format!("at://{}/{}", row.did, row.record_path),
                cid: row.record_cid.clone(),
            }
        } else if !row.convo_id.is_empty() {
            ModSubjectView::ConvoRef {
                did: row.did.clone(),
                convo_id: row.convo_id.clone(),
            }
        } else {
            ModSubjectView::RepoRef {
                did: row.did.clone(),
            }
        };
        SubjectStatusView {
            id: i64::from(row.id),
            subject,
            subject_blob_cids: json_str_vec(row.blob_cids.as_ref()),
            review_state: row.review_state.clone(),
            takendown: row.takendown,
            created_at: row.created_at.clone(),
            updated_at: row.updated_at.clone(),
            priority_score: row.priority_score,
            comment: row.comment.clone(),
            mute_until: row.mute_until.clone(),
            mute_reporting_until: row.mute_reporting_until.clone(),
            last_reviewed_at: row.last_reviewed_at.clone(),
            last_reviewed_by: row.last_reviewed_by.clone(),
            last_reported_at: row.last_reported_at.clone(),
            last_appealed_at: row.last_appealed_at.clone(),
            suspend_until: row.suspend_until.clone(),
            appealed: row.appealed,
            tags: json_str_vec(row.tags.as_ref()),
            age_assurance_state: (!row.age_assurance_state.is_empty())
                .then(|| row.age_assurance_state.clone()),
            age_assurance_updated_by: row.age_assurance_updated_by.clone(),
            subject_repo_handle: None,
        }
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
        let sort_direction = SortDirection::parse(str_opt(params, "sortDirection").as_deref())?;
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
        let sort_direction = SortDirection::parse(str_opt(params, "sortDirection").as_deref())?;
        let sort_field = StatusSortField::parse(str_opt(params, "sortField").as_deref())?;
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
