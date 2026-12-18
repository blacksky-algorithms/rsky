use crate::http::typed_router::TypedRouter;
use crate::http::{ApiError, AppState};
use axum::extract::{Extension, Query, RawQuery, State};
use axum::routing::{get, post};
use axum::Json;
use rsky_moderation_core::command::{
    AuxCommand, CreateReportCmd, EmitEventCmd, GetEventCmd, GetRecordCmd, GetRecordsCmd,
    GetRepoCmd, GetReposCmd, QueryEventsCmd, QueryStatusesCmd,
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

fn extract_repeated_query_param(raw_query: Option<&str>, key: &str) -> Vec<String> {
    let Some(qs) = raw_query else {
        return Vec::new();
    };
    qs.split('&')
        .filter_map(|pair| pair.split_once('='))
        .filter(|(k, _)| *k == key)
        .map(|(_, v)| {
            // Decode percent-encoded URI characters minimally without pulling extra crates.
            percent_decode(v)
        })
        .collect()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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
    let cmd = CreateReportCmd {
        reason_type,
        reason,
        subject,
        raw_subject,
    };
    let out = state.host.create_report(&caller, cmd).await?;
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
    let cmd = EmitEventCmd {
        event,
        subject,
        raw_subject,
        created_by,
        subject_blob_cids,
    };
    let out = state.host.emit_event(&caller, cmd).await?;
    Ok(Json(out))
}

async fn query_statuses(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let out = state
        .host
        .query_statuses(
            &caller,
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
    let out = state
        .host
        .query_events(
            &caller,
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
    let out = state.host.get_event(&caller, GetEventCmd { id }).await?;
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
    let out = state.host.get_repo(&caller, cmd).await?;
    Ok(Json(out))
}

async fn get_repos(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let raw_dids = extract_repeated_query_param(raw.as_deref(), "dids");
    if raw_dids.is_empty() {
        return Err(ApiError(ModError::InvalidRequest(
            "missing dids".to_owned(),
        )));
    }
    let mut dids = Vec::with_capacity(raw_dids.len());
    for raw_did in raw_dids {
        dids.push(Did::parse(raw_did)?);
    }
    let out = state.host.get_repos(&caller, GetReposCmd { dids }).await?;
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
        .get_record(&caller, GetRecordCmd { subject })
        .await?;
    Ok(Json(out))
}

async fn get_records(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let raw_uris = extract_repeated_query_param(raw.as_deref(), "uris");
    if raw_uris.is_empty() {
        return Err(ApiError(ModError::InvalidRequest(
            "missing uris".to_owned(),
        )));
    }
    let mut subjects = Vec::with_capacity(raw_uris.len());
    for uri in raw_uris {
        subjects.push(ModSubject::parse_record_uri(&uri, None)?);
    }
    let out = state
        .host
        .get_records(&caller, GetRecordsCmd { subjects })
        .await?;
    Ok(Json(out))
}

async fn search_repos(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand::new(ActionKind::SearchRepos, params)?;
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

async fn get_config(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
) -> Result<Json<Value>, ApiError> {
    let out = state.host.get_config(&caller).await?;
    Ok(Json(out))
}

async fn team_read(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand::new(ActionKind::TeamRead, params)?;
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

async fn team_write(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand::new(ActionKind::TeamWrite, payload)?;
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

async fn appview_proxy(
    State(state): State<AppState>,
    Extension(caller): Extension<VerifiedCaller>,
    Query(params): Query<Value>,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand::new(ActionKind::AppViewProxy, params)?;
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}
