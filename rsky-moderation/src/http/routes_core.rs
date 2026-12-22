pub use crate::host::public_handlers::AppViewProxy;
use crate::host::public_handlers::{self, QueryLabelsParams};
use crate::http::auth_extract::Caller;
use crate::http::typed_router::TypedRouter;
use crate::http::{ApiError, AppState};
use crate::sequencer::{encode_stream_error_frame, LabelSequencer};
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Json;
use rsky_moderation_core::command::{
    AuxCommand, AuxOp, CreateReportCmd, EmitEventCmd, GetEventCmd, GetRecordCmd, GetRecordsCmd,
    GetRepoCmd, GetReposCmd, QueryEventsCmd, QueryStatusesCmd,
};
use rsky_moderation_core::{Did, ModError, ModSubject, VerifiedCaller};
use serde_json::{json, Map, Value};
use std::sync::Arc;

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
    )?;

    router = router
        .mod_command("/xrpc/tools.ozone.moderation.emitEvent", post(emit_event))?
        .mod_command(
            "/xrpc/tools.ozone.moderation.queryStatuses",
            get(query_statuses),
        )?
        .mod_command(
            "/xrpc/tools.ozone.moderation.queryEvents",
            get(query_events),
        )?
        .mod_command("/xrpc/tools.ozone.moderation.getEvent", get(get_event))?
        .mod_command("/xrpc/tools.ozone.moderation.getRepo", get(get_repo))?
        .mod_command("/xrpc/tools.ozone.moderation.getRepos", get(get_repos))?
        .mod_command("/xrpc/tools.ozone.moderation.getRecord", get(get_record))?
        .mod_command("/xrpc/tools.ozone.moderation.getRecords", get(get_records))?
        .mod_command(
            "/xrpc/tools.ozone.moderation.searchRepos",
            get(search_repos),
        )?
        .mod_command("/xrpc/tools.ozone.server.getConfig", get(get_config))?
        .mod_command("/xrpc/tools.ozone.team.listMembers", get(team_read))?
        .mod_command("/xrpc/tools.ozone.team.addMember", post(team_add_member))?
        .mod_command(
            "/xrpc/tools.ozone.team.updateMember",
            post(team_update_member),
        )?
        .mod_command(
            "/xrpc/tools.ozone.team.deleteMember",
            post(team_delete_member),
        )?
        .mod_command("/xrpc/app.bsky.actor.getProfiles", get(appview_proxy))?
        .mod_command("/xrpc/app.bsky.feed.getAuthorFeed", get(appview_proxy))?
        .mod_command(
            "/xrpc/community.blacksky.moderation.getSpaceBlob",
            get(get_space_blob),
        )?;

    Ok(router)
}

async fn health() -> Json<Value> {
    Json(json!({ "version": env!("CARGO_PKG_VERSION") }))
}

async fn query_labels(
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let q = QueryParams::parse(raw.as_deref());
    let params = QueryLabelsParams::new(
        q.all("uriPatterns"),
        q.all("sources"),
        q.int("limit")?,
        q.first("cursor"),
    )?;
    let out = public_handlers::do_query_labels(&state.host, params).await?;
    Ok(Json(out))
}

async fn subscribe_labels(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let cursor = QueryParams::parse(raw.as_deref()).int("cursor")?;
    let Some(sequencer) = state.sequencer.clone() else {
        return Err(ApiError(ModError::Unavailable(
            "label sequencer is not running".to_owned(),
        )));
    };
    Ok(ws.on_upgrade(move |socket| serve_label_socket(socket, sequencer, cursor)))
}

const WS_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const WS_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

async fn send_frame(socket: &mut WebSocket, frame: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(
            WS_SEND_TIMEOUT,
            socket.send(Message::Binary(frame.to_vec().into())),
        )
        .await,
        Ok(Ok(()))
    )
}

async fn close_socket(socket: &mut WebSocket) {
    let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, socket.send(Message::Close(None))).await;
}

async fn serve_label_socket(
    mut socket: WebSocket,
    sequencer: Arc<LabelSequencer>,
    cursor: Option<i64>,
) {
    let mut stream = match sequencer.open_stream(cursor).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(rejection)) => {
            if let Ok(frame) = rejection.error_frame() {
                send_frame(&mut socket, &frame).await;
            }
            close_socket(&mut socket).await;
            return;
        }
        Err(e) => {
            tracing::warn!(error = %e, "subscribeLabels failed to open stream");
            if let Ok(frame) = encode_stream_error_frame("InternalServerError", None) {
                send_frame(&mut socket, &frame).await;
            }
            close_socket(&mut socket).await;
            return;
        }
    };
    loop {
        tokio::select! {
            next = stream.next_frame() => match next {
                Ok(Some(frame)) => {
                    if !send_frame(&mut socket, &frame).await {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "subscribeLabels stream failed");
                    if let Ok(frame) = encode_stream_error_frame("InternalServerError", None) {
                        send_frame(&mut socket, &frame).await;
                    }
                    break;
                }
            },
            incoming = socket.recv() => match incoming {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                Some(Ok(_)) => {}
            },
        }
    }
    close_socket(&mut socket).await;
}

/// Lexicon-typed query-string parsing that keeps repeated keys (`a=1&a=2`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct QueryParams {
    pairs: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ParamSpec {
    pub arrays: &'static [&'static str],
    pub integers: &'static [&'static str],
    pub booleans: &'static [&'static str],
}

const QUERY_STATUSES_SPEC: ParamSpec = ParamSpec {
    arrays: &[
        "hostingStatuses",
        "ignoreSubjects",
        "tags",
        "excludeTags",
        "collections",
    ],
    integers: &[
        "queueCount",
        "queueIndex",
        "limit",
        "minAccountSuspendCount",
        "minReportedRecordsCount",
        "minTakendownRecordsCount",
        "minPriorityScore",
        "minStrikeCount",
    ],
    booleans: &[
        "includeAllUserRecords",
        "includeMuted",
        "onlyMuted",
        "takendown",
        "appealed",
    ],
};

const QUERY_EVENTS_SPEC: ParamSpec = ParamSpec {
    arrays: &[
        "types",
        "collections",
        "addedLabels",
        "removedLabels",
        "addedTags",
        "removedTags",
        "reportTypes",
        "policies",
        "modTool",
    ],
    integers: &["limit"],
    booleans: &["includeAllUserRecords", "hasComment", "withStrike"],
};

const SEARCH_REPOS_SPEC: ParamSpec = ParamSpec {
    arrays: &[],
    integers: &["limit"],
    booleans: &[],
};

const LIST_MEMBERS_SPEC: ParamSpec = ParamSpec {
    arrays: &["roles"],
    integers: &["limit"],
    booleans: &["disabled"],
};

impl QueryParams {
    pub(crate) fn parse(raw: Option<&str>) -> Self {
        let pairs = url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        Self { pairs }
    }

    pub(crate) fn all(&self, key: &str) -> Vec<String> {
        self.pairs
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub(crate) fn first(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn int(&self, key: &str) -> Result<Option<i64>, ModError> {
        self.first(key)
            .map(|v| {
                v.parse::<i64>()
                    .map_err(|_| ModError::InvalidRequest(format!("{key} must be an integer")))
            })
            .transpose()
    }

    fn bool_value(key: &str, v: &str) -> Result<bool, ModError> {
        match v {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(ModError::InvalidRequest(format!("{key} must be a boolean"))),
        }
    }

    pub(crate) fn to_json(&self, spec: &ParamSpec) -> Result<Value, ModError> {
        let mut out = Map::new();
        for (key, value) in &self.pairs {
            let k = key.as_str();
            if spec.arrays.contains(&k) {
                let entry = out
                    .entry(key.clone())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Value::Array(arr) = entry {
                    arr.push(Value::String(value.clone()));
                }
                continue;
            }
            if out.contains_key(k) {
                continue;
            }
            let v = if spec.integers.contains(&k) {
                json!(value.parse::<i64>().map_err(|_| {
                    ModError::InvalidRequest(format!("{key} must be an integer"))
                })?)
            } else if spec.booleans.contains(&k) {
                Value::Bool(Self::bool_value(k, value)?)
            } else {
                Value::String(value.clone())
            };
            out.insert(key.clone(), v);
        }
        Ok(Value::Object(out))
    }
}

fn parse_subject_value(subject: &Value) -> Result<ModSubject, ModError> {
    if subject.get("$type").and_then(Value::as_str) == Some("chat.bsky.convo.defs#messageRef")
        || subject.get("messageId").is_some()
    {
        let did_raw = subject
            .get("did")
            .and_then(Value::as_str)
            .ok_or_else(|| ModError::InvalidRequest("messageRef missing did".to_owned()))?;
        let message_id = subject
            .get("messageId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ModError::InvalidRequest("messageRef missing messageId".to_owned()))?
            .to_owned();
        let convo_id = subject
            .get("convoId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        return Ok(ModSubject::ChatMessage {
            did: Did::parse(did_raw)?,
            convo_id,
            message_id,
        });
    }
    if let Some(uri) = subject.get("uri").and_then(Value::as_str) {
        let cid = match subject.get("cid") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(ModError::InvalidRequest("cid must be a string".to_owned()));
            }
        };
        let parsed = ModSubject::parse_record_uri(uri, cid)?;
        if let ModSubject::PublicRecord {
            uri: ref at_uri,
            cid: ref rec_cid,
        } = parsed
        {
            Did::parse(at_uri.parts().0).map_err(|_| {
                ModError::InvalidRequest(
                    "public record subject URI authority must be a DID".to_owned(),
                )
            })?;
            let cid_str = rec_cid
                .as_deref()
                .filter(|c| !c.is_empty())
                .ok_or_else(|| {
                    ModError::InvalidRequest("strongRef subject requires cid".to_owned())
                })?;
            rsky_common::ipld::parse_cid(cid_str)
                .map_err(|e| ModError::InvalidRequest(format!("invalid subject cid: {e}")))?;
        }
        return Ok(parsed);
    }
    if let Some(did) = subject.get("did").and_then(Value::as_str) {
        return Ok(ModSubject::Account(Did::parse(did)?));
    }
    Err(ModError::InvalidRequest(
        "subject must contain uri, messageId, or did".to_owned(),
    ))
}

fn parse_subject_blob_cids(body: &Value) -> Result<Vec<String>, ModError> {
    match body.get("subjectBlobCids") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            if arr.len() > public_handlers::MAX_SUBJECT_BLOB_CIDS {
                return Err(ModError::InvalidRequest(format!(
                    "subjectBlobCids exceeds maximum of {}",
                    public_handlers::MAX_SUBJECT_BLOB_CIDS
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let cid_str = item.as_str().ok_or_else(|| {
                    ModError::InvalidRequest("subjectBlobCids must contain only strings".to_owned())
                })?;
                rsky_common::ipld::parse_cid(cid_str).map_err(|e| {
                    ModError::InvalidRequest(format!("invalid subjectBlobCid: {e}"))
                })?;
                out.push(cid_str.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(ModError::InvalidRequest(
            "subjectBlobCids must be an array".to_owned(),
        )),
    }
}

async fn create_report(
    State(state): State<AppState>,
    Caller(caller): Caller,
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
    Caller(caller): Caller,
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
    let subject_blob_cids = parse_subject_blob_cids(&body)?;
    let mod_tool = match body.get("modTool") {
        None | Some(Value::Null) => None,
        Some(v) => Some(rsky_moderation_core::views::ModTool::parse_value(v)?),
    };
    let external_id = match body.get("externalId") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => (!s.is_empty()).then(|| s.clone()),
        Some(_) => {
            return Err(ApiError(ModError::InvalidRequest(
                "externalId must be a string".to_owned(),
            )))
        }
    };
    let cmd = EmitEventCmd {
        event,
        subject,
        raw_subject,
        created_by,
        subject_blob_cids,
        mod_tool,
        external_id,
    };
    let out = state.host.emit_event(&caller, cmd).await?;
    Ok(Json(out))
}

async fn query_statuses(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let params = QueryParams::parse(raw.as_deref()).to_json(&QUERY_STATUSES_SPEC)?;
    let out = state
        .host
        .query_statuses(&caller, QueryStatusesCmd { params })
        .await?;
    Ok(Json(out))
}

async fn query_events(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let params = QueryParams::parse(raw.as_deref()).to_json(&QUERY_EVENTS_SPEC)?;
    let out = state
        .host
        .query_events(&caller, QueryEventsCmd { params })
        .await?;
    Ok(Json(out))
}

fn required<'a>(q: &'a QueryParams, key: &str) -> Result<&'a str, ModError> {
    q.first(key)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| ModError::InvalidRequest(format!("missing {key}")))
}

async fn get_event(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let id = QueryParams::parse(raw.as_deref())
        .int("id")?
        .ok_or_else(|| ModError::InvalidRequest("missing id".to_owned()))?;
    let out = state.host.get_event(&caller, GetEventCmd { id }).await?;
    Ok(Json(out))
}

async fn get_repo(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let q = QueryParams::parse(raw.as_deref());
    let cmd = GetRepoCmd {
        did: Did::parse(required(&q, "did")?)?,
    };
    let out = state.host.get_repo(&caller, cmd).await?;
    Ok(Json(out))
}

async fn get_repos(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let raw_dids = QueryParams::parse(raw.as_deref()).all("dids");
    if raw_dids.is_empty() {
        return Err(ApiError(ModError::InvalidRequest(
            "missing dids".to_owned(),
        )));
    }
    if raw_dids.len() > public_handlers::MAX_BATCH_LOOKUP {
        return Err(ApiError(ModError::InvalidRequest(format!(
            "dids must contain between 1 and {} items",
            public_handlers::MAX_BATCH_LOOKUP
        ))));
    }
    let dids = raw_dids
        .into_iter()
        .map(Did::parse)
        .collect::<Result<Vec<_>, _>>()?;
    let out = state.host.get_repos(&caller, GetReposCmd { dids }).await?;
    Ok(Json(out))
}

async fn get_record(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let q = QueryParams::parse(raw.as_deref());
    let cid = q
        .first("cid")
        .filter(|c| !c.is_empty())
        .map(ToOwned::to_owned);
    let subject = ModSubject::parse_record_uri(required(&q, "uri")?, cid)?;
    let out = state
        .host
        .get_record(&caller, GetRecordCmd { subject })
        .await?;
    Ok(Json(out))
}

async fn get_records(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let raw_uris = QueryParams::parse(raw.as_deref()).all("uris");
    if raw_uris.is_empty() {
        return Err(ApiError(ModError::InvalidRequest(
            "missing uris".to_owned(),
        )));
    }
    if raw_uris.len() > public_handlers::MAX_BATCH_LOOKUP {
        return Err(ApiError(ModError::InvalidRequest(format!(
            "uris must contain between 1 and {} items",
            public_handlers::MAX_BATCH_LOOKUP
        ))));
    }
    let subjects = raw_uris
        .iter()
        .map(|uri| ModSubject::parse_record_uri(uri, None))
        .collect::<Result<Vec<_>, _>>()?;
    let out = state
        .host
        .get_records(&caller, GetRecordsCmd { subjects })
        .await?;
    Ok(Json(out))
}

async fn get_space_blob(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    if matches!(caller, VerifiedCaller::Public) {
        return Err(ApiError(ModError::AuthRequired(
            "authentication required".to_owned(),
        )));
    }
    if matches!(caller, VerifiedCaller::LegacyBasicAdmin) {
        return Err(ApiError(ModError::Forbidden(
            "basic admin cannot access spaces".to_owned(),
        )));
    }
    let q = QueryParams::parse(raw.as_deref());
    let subject_uri = q
        .first("subjectUri")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError(ModError::InvalidRequest("missing subjectUri".to_owned())))?;
    let cid = q
        .first("cid")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| ApiError(ModError::InvalidRequest("missing cid".to_owned())))?;
    let subject = ModSubject::parse_record_uri(subject_uri, None)?;
    let blob = state.host.get_space_blob(&caller, subject, cid).await?;
    let content_type = HeaderValue::from_str(&blob.content_type)
        .map_err(|e| ApiError(ModError::Internal(format!("invalid content type: {e}"))))?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "private, no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'")
        .body(Body::from(blob.bytes))
        .map_err(|e| {
            ApiError(ModError::Internal(format!(
                "failed to build blob response: {e}"
            )))
        })
}

async fn search_repos(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let params = QueryParams::parse(raw.as_deref()).to_json(&SEARCH_REPOS_SPEC)?;
    let cmd = AuxCommand::new(AuxOp::SearchRepos, params);
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

async fn get_config(
    State(state): State<AppState>,
    Caller(caller): Caller,
) -> Result<Json<Value>, ApiError> {
    let out = state.host.get_config(&caller).await?;
    Ok(Json(out))
}

async fn team_read(
    State(state): State<AppState>,
    Caller(caller): Caller,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let params = QueryParams::parse(raw.as_deref()).to_json(&LIST_MEMBERS_SPEC)?;
    let cmd = AuxCommand::new(AuxOp::TeamList, params);
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

async fn team_write_op(
    state: AppState,
    caller: VerifiedCaller,
    op: AuxOp,
    payload: Value,
) -> Result<Json<Value>, ApiError> {
    let cmd = AuxCommand::new(op, payload);
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

async fn team_add_member(
    State(state): State<AppState>,
    Caller(caller): Caller,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    team_write_op(state, caller, AuxOp::TeamAdd, payload).await
}

async fn team_update_member(
    State(state): State<AppState>,
    Caller(caller): Caller,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    team_write_op(state, caller, AuxOp::TeamUpdate, payload).await
}

async fn team_delete_member(
    State(state): State<AppState>,
    Caller(caller): Caller,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    team_write_op(state, caller, AuxOp::TeamDelete, payload).await
}

async fn appview_proxy(
    State(state): State<AppState>,
    Caller(caller): Caller,
    uri: Uri,
    RawQuery(raw): RawQuery,
) -> Result<Json<Value>, ApiError> {
    let op = match uri.path().strip_prefix("/xrpc/") {
        Some("app.bsky.actor.getProfiles") => AuxOp::AppViewGetProfiles,
        Some("app.bsky.feed.getAuthorFeed") => AuxOp::AppViewGetAuthorFeed,
        other => {
            return Err(ApiError(ModError::Forbidden(format!(
                "{} is not proxied",
                other.unwrap_or_default()
            ))));
        }
    };
    let payload = json!({ "rawQuery": raw });
    let cmd = AuxCommand::new(op, payload);
    let out = state.host.execute_aux(&caller, cmd).await?;
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_keys_are_preserved_and_typed() {
        let q = QueryParams::parse(Some(
            "tags=a&tags=b%20c&limit=25&takendown=true&subject=did%3Aplc%3Ax&subject=ignored&ignoreSubjects=at%3A%2F%2Fx",
        ));
        assert_eq!(
            q.to_json(&QUERY_STATUSES_SPEC).unwrap(),
            json!({
                "tags": ["a", "b c"],
                "limit": 25,
                "takendown": true,
                "subject": "did:plc:x",
                "ignoreSubjects": ["at://x"],
            })
        );
    }

    #[test]
    fn single_array_value_is_still_an_array() {
        let q = QueryParams::parse(Some("types=tools.ozone.moderation.defs%23modEventLabel"));
        assert_eq!(
            q.to_json(&QUERY_EVENTS_SPEC).unwrap(),
            json!({ "types": ["tools.ozone.moderation.defs#modEventLabel"] })
        );
    }

    #[test]
    fn bad_scalars_are_rejected() {
        assert!(QueryParams::parse(Some("limit=x"))
            .to_json(&QUERY_EVENTS_SPEC)
            .is_err());
        assert!(QueryParams::parse(Some("hasComment=yes"))
            .to_json(&QUERY_EVENTS_SPEC)
            .is_err());
        assert!(QueryParams::parse(Some("cursor=abc"))
            .int("cursor")
            .is_err());
    }

    #[test]
    fn uri_patterns_and_sources_collect_all_values() {
        let q = QueryParams::parse(Some(
            "uriPatterns=did%3Aplc%3Aa&uriPatterns=did%3Aplc%3Ab&sources=did%3Aplc%3As",
        ));
        assert_eq!(q.all("uriPatterns"), vec!["did:plc:a", "did:plc:b"]);
        assert_eq!(q.all("sources"), vec!["did:plc:s"]);
        assert!(q.all("missing").is_empty());
    }

    #[test]
    fn parse_subject_value_requires_valid_cid_and_did_authority_on_public_strong_ref() {
        let valid_cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let valid_uri = "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c";
        let handle_uri = "at://alice.bsky.social/app.bsky.feed.post/3k2yihcrp6f2c";
        let space_rec_uri = "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c";
        let whole_space_uri = "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1";

        assert!(parse_subject_value(&json!({"uri": valid_uri})).is_err());
        assert!(parse_subject_value(&json!({"uri": valid_uri, "cid": ""})).is_err());
        assert!(parse_subject_value(&json!({"uri": valid_uri, "cid": "not-a-cid"})).is_err());
        assert!(parse_subject_value(&json!({"uri": valid_uri, "cid": 123})).is_err());
        assert!(parse_subject_value(&json!({"uri": handle_uri, "cid": valid_cid})).is_err());

        assert!(parse_subject_value(&json!({"uri": valid_uri, "cid": valid_cid})).is_ok());
        assert!(parse_subject_value(&json!({"uri": space_rec_uri})).is_ok());
        assert!(parse_subject_value(&json!({"uri": whole_space_uri})).is_ok());
    }

    #[test]
    fn parse_subject_blob_cids_rejects_non_string_invalid_cid_and_over_cap() {
        let valid_cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        assert!(parse_subject_blob_cids(&json!({})).is_ok());
        assert!(parse_subject_blob_cids(&json!({"subjectBlobCids": "not-an-array"})).is_err());
        assert!(parse_subject_blob_cids(&json!({"subjectBlobCids": [123]})).is_err());
        assert!(parse_subject_blob_cids(&json!({"subjectBlobCids": ["not-a-cid"]})).is_err());
        let over: Vec<&str> = vec![valid_cid; public_handlers::MAX_SUBJECT_BLOB_CIDS + 1];
        assert!(parse_subject_blob_cids(&json!({"subjectBlobCids": over})).is_err());
        let at_cap: Vec<&str> = vec![valid_cid; public_handlers::MAX_SUBJECT_BLOB_CIDS];
        assert_eq!(
            parse_subject_blob_cids(&json!({"subjectBlobCids": at_cap}))
                .expect("at cap")
                .len(),
            public_handlers::MAX_SUBJECT_BLOB_CIDS
        );
    }
}
