//! Space-sync methods under the names the newer alpha gives them, beside
//! the older names the mounted space host answers: `authorizeSpaceSync`
//! (authorize and register in one call), `listWriters` (`listRepos`),
//! `notifyRepoUpdate` (`notifyWrite`), and `notifyCredentialsRevoked`
//! (`notifyCredentialRevoked`).

use super::{find, forward, rebuild, require_read, Hosted};
use crate::lifecycle::{
    active_group, extract_actor_did, str_field, timestamp_in, ApiError, ApiResult,
};
use crate::policy::{GroupAction, PolicyDecision};
use crate::state::AppState;
use crate::store::lifecycle::MigrationJob;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rsky_space_host::store::Subscriber;
use serde_json::{json, Value};

const REGISTRATION_JOB: &str = "sync_registration";
const REGISTRATION_TTL_SECS: i64 = 24 * 60 * 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/xrpc/com.atproto.space.authorizeSpaceSync",
            post(authorize_space_sync),
        )
        .route("/xrpc/com.atproto.space.listWriters", get(list_writers))
        .route(
            "/xrpc/com.atproto.space.notifyRepoUpdate",
            post(notify_repo_update),
        )
        .route(
            "/xrpc/com.atproto.space.notifyCredentialsRevoked",
            post(notify_credentials_revoked),
        )
}

fn json_body(body: &Bytes) -> ApiResult<Value> {
    serde_json::from_slice(body).map_err(|e| ApiError::bad("InvalidRequest", format!("body: {e}")))
}

/// Answered by the mounted space host under `older`, or by nobody.
async fn delegate(
    state: &AppState,
    method: Method,
    older: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let uri = match query {
        Some(q) => format!("/xrpc/{older}?{q}"),
        None => format!("/xrpc/{older}"),
    };
    let req = rebuild(method, &uri, headers, body);
    forward(state, req)
        .await
        .ok_or_else(|| ApiError::not_found("SpaceNotFound", "no space here by that URI"))
}

fn subscriber(body: &Value) -> ApiResult<Subscriber> {
    let endpoint = body["endpoint"]
        .as_str()
        .ok_or_else(|| ApiError::bad("InvalidRequest", "endpoint is required"))?;
    if !endpoint.starts_with("https://") {
        return Err(ApiError::bad("InvalidRequest", "endpoint must be https"));
    }
    Ok(Subscriber {
        endpoint: endpoint.to_string(),
        service: body["service"].as_str().map(str::to_string),
    })
}

/// Authorizes the caller to sync a group space and registers where its
/// writes are announced, in one call.
async fn authorize_space_sync(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let input = json_body(&body)?;
    let uri = str_field(&input, "space")?;
    let Some(space) = find(&state, uri).await? else {
        return delegate(
            &state,
            Method::POST,
            "com.atproto.space.registerNotify",
            None,
            &headers,
            body,
        )
        .await;
    };
    active_group(&state, space.did()).await?;
    let actor = extract_actor_did(&headers)?;
    require_read(&state, &space, &headers).await?;
    let sub = subscriber(&input)?;
    let expires_at = timestamp_in(REGISTRATION_TTL_SECS);
    let now = rsky_common::now();
    state
        .lifecycle_store
        .put_job(MigrationJob {
            id: format!("{REGISTRATION_JOB}:{}:{}", space.uri(), sub.endpoint),
            kind: REGISTRATION_JOB.into(),
            group_did: space.did().to_string(),
            actor_did: Some(actor.clone()),
            state: "registered".into(),
            token: None,
            detail_json:
                json!({ "space": space.uri(), "endpoint": sub.endpoint, "service": sub.service })
                    .to_string(),
            expires_at: Some(expires_at.clone()),
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;
    tracing::info!(space = %space.uri(), actor, endpoint = %sub.endpoint, "space sync authorized");
    Ok(
        Json(json!({ "space": space.uri(), "authorized": true, "expiresAt": expires_at }))
            .into_response(),
    )
}

fn writers_of(space: &Hosted) -> Value {
    let repos = match &space.detail.rev {
        Some(rev) => {
            vec![json!({ "did": space.did(), "rev": rev, "hash": space.detail.head_hash })]
        }
        None => Vec::new(),
    };
    json!({ "repos": repos })
}

async fn list_writers(
    State(state): State<AppState>,
    headers: HeaderMap,
    req: Request<Body>,
) -> ApiResult<Response> {
    let query = req.uri().query().map(str::to_string);
    let params: axum::extract::Query<std::collections::HashMap<String, String>> =
        axum::extract::Query::try_from_uri(req.uri())
            .map_err(|e| ApiError::bad("InvalidRequest", e.to_string()))?;
    let uri = params
        .get("space")
        .ok_or_else(|| ApiError::bad("InvalidRequest", "space is required"))?;
    let Some(space) = find(&state, uri).await? else {
        return delegate(
            &state,
            Method::GET,
            "com.atproto.space.listRepos",
            query.as_deref(),
            &headers,
            Bytes::new(),
        )
        .await;
    };
    active_group(&state, space.did()).await?;
    require_read(&state, &space, &headers).await?;
    Ok(Json(writers_of(&space)).into_response())
}

async fn notify_repo_update(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let input = json_body(&body)?;
    let uri = str_field(&input, "space")?.to_string();
    let rev = str_field(&input, "rev")?.to_string();
    let repo = str_field(&input, "repo")?.to_string();
    let authority = match find(&state, &uri).await? {
        Some(space) => {
            active_group(&state, space.did()).await?;
            let actor = extract_actor_did(&headers)?;
            if actor != repo {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "InvalidToken",
                    "issuer does not match notified repo",
                ));
            }
            space.did().to_string()
        }
        None => {
            let res = delegate(
                &state,
                Method::POST,
                "com.atproto.space.notifyWrite",
                None,
                &headers,
                body,
            )
            .await?;
            if !res.status().is_success() {
                return Ok(res);
            }
            super::parse_space(&uri)?.authority
        }
    };
    state
        .sync_hook
        .on_space_commit(&authority, &uri, &rev)
        .await?;
    Ok(Json(json!({})).into_response())
}

async fn notify_credentials_revoked(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> ApiResult<Json<Value>> {
    let uri = str_field(&input, "space")?;
    let id = super::parse_space(uri)?;
    let actor = extract_actor_did(&headers)?;
    let revoked: Vec<String> = input["credentials"]
        .as_array()
        .or_else(|| input["dids"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    if actor != id.authority {
        let decision = state
            .policy
            .can_perform_action(&id.authority, &actor, &GroupAction::ManageSpaces)
            .await?;
        if let PolicyDecision::Deny { reason } = decision {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "NotAuthorized",
                reason,
            ));
        }
    }
    state
        .sync_hook
        .on_credentials_revoked(&id.authority, uri, &revoked)
        .await?;
    Ok(Json(json!({})))
}
