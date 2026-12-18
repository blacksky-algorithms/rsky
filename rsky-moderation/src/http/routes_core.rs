use crate::host::{public_handlers, space_handlers};
use crate::http::typed_router::TypedRouter;
use crate::http::{ApiError, AppState};
use axum::extract::{Extension, Query, State};
use axum::routing::{get, post};
use axum::Json;
use rsky_moderation_core::command::{
    AuxCommand, CreateReportCmd, EmitEventCmd, GetConfigCmd, GetEventCmd, GetRecordCmd, GetRepoCmd,
    QueryEventsCmd, QueryStatusesCmd,
};
use rsky_moderation_core::{ActionKind, Did, ModError, ModSubject, VerifiedCaller};
use serde_json::{json, Value};

pub fn register_core_routes(mut router: TypedRouter) -> Result<TypedRouter, ModError> {
    router = router.public("/xrpc/_health", get(health))?;
    router = router.public("/xrpc/com.atproto.label.queryLabels", get(query_labels))?;
    router = router.public(
        "/xrpc/com.atproto.label.subscribeLabels",
        get(subscribe_labels),
    )?;

    router = router.service_auth(
        "/xrpc/com.atproto.moderation.createReport",
        "com.atproto.moderation.createReport",
        post(create_report),
    );

    router = router
        .mod_command("/xrpc/tools.ozone.moderation.emitEvent", post(emit_event))
        .mod_command(
            "/xrpc/tools.ozone.moderation.queryStatuses",
            get(query_statuses),
        )
        .mod_command(
            "/xrpc/tools.ozone.moderation.queryEvents",
            get(query_events),
        )
        .mod_command("/xrpc/tools.ozone.moderation.getEvent", get(get_event))
        .mod_command("/xrpc/tools.ozone.moderation.getRepo", get(get_repo))
        .mod_command("/xrpc/tools.ozone.moderation.getRepos", get(get_repos))
        .mod_command("/xrpc/tools.ozone.moderation.getRecord", get(get_record))
        .mod_command("/xrpc/tools.ozone.moderation.getRecords", get(get_records))
        .mod_command(
            "/xrpc/tools.ozone.moderation.searchRepos",
            get(search_repos),
        )
        .mod_command("/xrpc/tools.ozone.server.getConfig", get(get_config))
        .mod_command("/xrpc/tools.ozone.team.listMembers", get(team_read))
        .mod_command("/xrpc/tools.ozone.team.addMember", post(team_write))
        .mod_command("/xrpc/tools.ozone.team.updateMember", post(team_write))
        .mod_command("/xrpc/tools.ozone.team.deleteMember", post(team_write))
        .mod_command("/xrpc/app.bsky.actor.getProfiles", get(appview_proxy))
        .mod_command("/xrpc/app.bsky.feed.getAuthorFeed", get(appview_proxy));

    Ok(router)
}

async fn health() -> Json<Value> {
    Json(json!({ "version": env!("CARGO_PKG_VERSION") }))
}

async fn query_labels() -> Result<Json<Value>, ApiError> {
    Err(ApiError(ModError::NotImplemented("queryLabels")))
}

async fn subscribe_labels() -> Result<Json<Value>, ApiError> {
    Err(ApiError(ModError::NotImplemented("subscribeLabels")))
}

fn parse_subject_value(subject: &Value) -> Result<ModSubject, ModError> {
    if let Some(uri) = subject.get("uri").and_then(Value::as_str) {
        let cid = subject
            .get("cid")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        return ModSubject::parse_record_uri(uri, cid);
    }
    if let Some(did) = subject.get("did").and_then(Value::as_str) {
        return Ok(ModSubject::Account(Did::parse(did)?));
    }
    Err(ModError::InvalidRequest(
        "subject must contain uri or did".to_owned(),
    ))
}

async fn create_report(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let reason_type = body
        .get("reasonType")
        .and_then(Value::as_str)
        .ok_or_else(|| ModError::InvalidRequest("missing reasonType".to_owned()))?
        .to_owned();
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let raw_subject = body
        .get("subject")
        .cloned()
        .ok_or_else(|| ModError::InvalidRequest("missing subject".to_owned()))?;
    let subject = parse_subject_value(&raw_subject)?;
    let is_space = subject.is_space();
    let cmd = CreateReportCmd {
        reason_type,
        reason,
        subject,
        raw_subject,
    };
    let out = if is_space {
        state
            .host
            .execute(&caller, cmd, space_handlers::do_space_create_report)
            .await?
    } else {
        state
            .host
            .execute(&caller, cmd, public_handlers::do_create_report)
            .await?
    };
    let val = serde_json::to_value(out).map_err(|e| ModError::Internal(e.to_string()))?;
    Ok(Json(val))
}

async fn emit_event(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let raw_subject = body
        .get("subject")
        .cloned()
        .ok_or_else(|| ModError::InvalidRequest("missing subject".to_owned()))?;
    let subject = parse_subject_value(&raw_subject)?;
    let event = body
        .get("event")
        .cloned()
        .ok_or_else(|| ModError::InvalidRequest("missing event".to_owned()))?;
    let created_by_raw = body
        .get("createdBy")
        .and_then(Value::as_str)
        .ok_or_else(|| ModError::InvalidRequest("missing createdBy".to_owned()))?;
    let created_by = Did::parse(created_by_raw)?;
    let subject_blob_cids = body
        .get("subjectBlobCids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let is_space = subject.is_space();
    let cmd = EmitEventCmd {
        event,
        subject,
        raw_subject,
        created_by,
        subject_blob_cids,
    };
    let out = if is_space {
        state
            .host
            .execute(&caller, cmd, space_handlers::do_space_emit_event)
            .await?
    } else {
        state
            .host
            .execute(&caller, cmd, public_handlers::do_emit_event)
            .await?
    };
    Ok(Json(out))
}

async fn query_statuses(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let scope = state
        .host
        .authorize_read(&caller, ActionKind::QueryStatuses)
        .await?;
    let out = public_handlers::do_query_statuses(
        &state.host,
        scope,
        QueryStatusesCmd {
            params,
            include_spaces: false,
        },
    )
    .await?;
    Ok(Json(out))
}

async fn query_events(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let scope = state
        .host
        .authorize_read(&caller, ActionKind::QueryEvents)
        .await?;
    let out = public_handlers::do_query_events(
        &state.host,
        scope,
        QueryEventsCmd {
            params,
            include_spaces: false,
        },
    )
    .await?;
    Ok(Json(out))
}

async fn get_event(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let id = params
        .get("id")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| ModError::InvalidRequest("missing or invalid id".to_owned()))?;
    let out = state
        .host
        .execute(&caller, GetEventCmd { id }, public_handlers::do_get_event)
        .await?;
    Ok(Json(out))
}

async fn get_repo(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let did = params
        .get("did")
        .and_then(Value::as_str)
        .ok_or_else(|| ModError::InvalidRequest("missing did".to_owned()))?;
    let cmd = GetRepoCmd {
        did: Did::parse(did)?,
    };
    let out = state
        .host
        .execute(&caller, cmd, public_handlers::do_get_repo)
        .await?;
    Ok(Json(out))
}

async fn get_repos(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand {
        action: ActionKind::GetRepo,
        payload: params,
    };
    let out = state
        .host
        .execute(&caller, cmd, crate::host::aux_handlers::do_aux_command)
        .await?;
    Ok(Json(out))
}

async fn get_record(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| ModError::InvalidRequest("missing uri".to_owned()))?;
    let cid = params
        .get("cid")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let subject = ModSubject::parse_record_uri(uri, cid)?;
    let out = state
        .host
        .execute(
            &caller,
            GetRecordCmd { subject },
            public_handlers::do_get_record,
        )
        .await?;
    Ok(Json(out))
}

async fn get_records(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand {
        action: ActionKind::GetRecord,
        payload: params,
    };
    let out = state
        .host
        .execute(&caller, cmd, crate::host::aux_handlers::do_aux_command)
        .await?;
    Ok(Json(out))
}

async fn search_repos(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand {
        action: ActionKind::SearchRepos,
        payload: params,
    };
    let out = state
        .host
        .execute(&caller, cmd, crate::host::aux_handlers::do_aux_command)
        .await?;
    Ok(Json(out))
}

async fn get_config(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
) -> Result<Json<Value>, ApiError> {
    let out = state
        .host
        .execute(&caller, GetConfigCmd, public_handlers::do_get_config)
        .await?;
    Ok(Json(out))
}

async fn team_read(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand {
        action: ActionKind::TeamRead,
        payload: params,
    };
    let out = state
        .host
        .execute(&caller, cmd, crate::host::aux_handlers::do_aux_command)
        .await?;
    Ok(Json(out))
}

async fn team_write(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand {
        action: ActionKind::TeamWrite,
        payload,
    };
    let out = state
        .host
        .execute(&caller, cmd, crate::host::aux_handlers::do_aux_command)
        .await?;
    Ok(Json(out))
}

async fn appview_proxy(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand {
        action: ActionKind::AppViewProxy,
        payload: params,
    };
    let out = state
        .host
        .execute(&caller, cmd, crate::host::aux_handlers::do_aux_command)
        .await?;
    Ok(Json(out))
}
