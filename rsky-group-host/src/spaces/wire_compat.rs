//! Space-sync methods under the names the newer alpha gives them, beside
//! the older names the mounted space host answers: `authorizeSpaceSync`
//! (`getSpaceCredential`, with a registration to be told of changes),
//! `listWriters` (`listRepos`), `notifyRepoUpdate` (`notifyWrite`), and
//! `notifyCredentialsRevoked` (`notifyCredentialRevoked`).

use super::credential::{self, REVOKED_JOB};
use super::{find, forward, rebuild, require_read, Hosted};
use crate::auth::Xrpc;
use crate::lifecycle::{active_group, plc, str_field, ApiError, ApiResult};
use crate::policy::{GroupAction, PolicyDecision};
use crate::state::AppState;
use crate::store::lifecycle::MigrationJob;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

const REGISTRATION_JOB: &str = "sync_registration";
const DELEGATION_JOB: &str = "spent_delegation";
const TOKEN_AT_MOST: usize = 512;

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

fn space_not_found() -> ApiError {
    ApiError::bad("SpaceNotFound", "space not found")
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
    forward(state, req).await.ok_or_else(space_not_found)
}

/// The endpoint and token `notify` registers: an https URL (or http while
/// this host is on http itself), and a token of at most 512 bytes.
fn notify_of(state: &AppState, body: &Value) -> ApiResult<Option<(String, String)>> {
    let notify = &body["notify"];
    if notify.is_null() {
        return Ok(None);
    }
    let (endpoint, token) = (str_field(notify, "endpoint")?, str_field(notify, "token")?);
    let http_here = state.config.public_url.starts_with("http://");
    let url = reqwest::Url::parse(endpoint).ok();
    if !url.is_some_and(|u| u.scheme() == "https" || (http_here && u.scheme() == "http")) {
        return Err(ApiError::bad(
            "InvalidRequest",
            "notify's endpoint is an https URL",
        ));
    }
    if token.len() > TOKEN_AT_MOST {
        return Err(ApiError::bad(
            "InvalidRequest",
            "notify's token is at most 512 bytes",
        ));
    }
    Ok(Some((endpoint.to_string(), token.to_string())))
}

/// The user a delegation token names, once it is signed by them for this
/// space and its authority.
async fn delegated(
    state: &AppState,
    token: &str,
    space: &Hosted,
) -> ApiResult<(String, String, u64)> {
    let refused = |m: String| ApiError::bad("InvalidDelegationToken", m);
    let decoded = rsky_space::credential::decode(token).map_err(|e| refused(e.to_string()))?;
    let user = decoded.claims.iss.clone();
    let doc = plc::resolve(state, &user, None)
        .await
        .map_err(|_| refused(format!("no document for {user}")))?;
    let key = plc::doc_key(&doc, "atproto")
        .ok_or_else(|| refused(format!("no signing key for {user}")))?;
    rsky_space::credential::verify_delegation_token(
        token,
        &space.uri(),
        space.did(),
        &key,
        credential::now(),
    )
    .map_err(|e| refused(e.to_string()))?;
    Ok((user, decoded.claims.jti, decoded.claims.exp))
}

/// Spends the delegation token: the first insert of its id wins, so two
/// requests presenting it at once cannot both buy a credential.
async fn spend(state: &AppState, user: &str, jti: &str, exp: u64) -> ApiResult<()> {
    let id = format!("{DELEGATION_JOB}:{user}:{jti}");
    let now = rsky_common::now();
    let until = chrono::DateTime::from_timestamp(exp as i64, 0)
        .map(|t| t.format(rsky_common::RFC3339_VARIANT).to_string());
    let spent = job(
        id,
        DELEGATION_JOB,
        user,
        Some(user),
        "spent",
        None,
        json!({}),
        until,
        &now,
    );
    if !state.lifecycle_store.insert_job(spent).await? {
        return Err(ApiError::bad(
            "InvalidDelegationToken",
            "the delegation token was used already",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn job(
    id: String,
    kind: &str,
    group: &str,
    actor: Option<&str>,
    state: &str,
    token: Option<String>,
    detail: Value,
    expires_at: Option<String>,
    now: &str,
) -> MigrationJob {
    MigrationJob {
        id,
        kind: kind.into(),
        group_did: group.into(),
        actor_did: actor.map(str::to_string),
        state: state.into(),
        token,
        detail_json: detail.to_string(),
        expires_at,
        created_at: now.to_string(),
        updated_at: now.to_string(),
    }
}

async fn may_read(state: &AppState, space: &Hosted, user: Option<&str>) -> ApiResult<bool> {
    if space.public_read() {
        return Ok(true);
    }
    let Some(user) = user else {
        return Ok(false);
    };
    Ok(matches!(
        state.policy.can_read_as_group(space.did(), user).await?,
        PolicyDecision::Allow
    ))
}

/// A space credential for the body's `credentialKey`, to the user its
/// `delegationToken` names if the space lets them read it, or to anyone
/// for a space anyone may read; with `notify`, a registration to be told
/// of the space's changes while the credential lasts.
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
            "com.atproto.space.getSpaceCredential",
            None,
            &headers,
            body,
        )
        .await;
    };
    let key = str_field(&input, "credentialKey")?;
    rsky_space::credential::Confirmation::kid(key)
        .map_err(|_| ApiError::bad("InvalidRequest", "credentialKey is a P-256 did:key"))?;
    let notify = notify_of(&state, &input)?;
    active_group(&state, space.did()).await?;
    let delegation = match input["delegationToken"].as_str() {
        Some(token) => Some(delegated(&state, token, &space).await?),
        None => None,
    };
    let user = delegation.as_ref().map(|(u, _, _)| u.as_str());
    if !may_read(&state, &space, user).await? {
        if let Some((endpoint, _)) = &notify {
            state
                .lifecycle_store
                .delete_job(&format!("{REGISTRATION_JOB}:{}:{endpoint}", space.uri()))
                .await?;
        }
        return Err(space_not_found());
    }
    if let Some((user, jti, exp)) = &delegation {
        spend(&state, user, jti, *exp).await?;
    }
    let credential = credential::issue(&space, key)?;
    let expires = credential::now() + rsky_space::credential::CREDENTIAL_TTL_SECS;
    if let Some((endpoint, token)) = notify {
        let until = chrono::DateTime::from_timestamp(expires as i64, 0)
            .map(|t| t.format(rsky_common::RFC3339_VARIANT).to_string());
        let id = format!("{REGISTRATION_JOB}:{}:{endpoint}", space.uri());
        let detail = json!({ "space": space.uri(), "endpoint": endpoint });
        state
            .lifecycle_store
            .put_job(job(
                id,
                REGISTRATION_JOB,
                space.did(),
                user,
                "registered",
                Some(token),
                detail,
                until,
                &rsky_common::now(),
            ))
            .await?;
    }
    tracing::info!(space = %space.uri(), user, "space sync authorized");
    let mut answer = json!({ "credential": credential });
    if let Some(rev) = &space.detail.rev {
        answer["spaceRev"] = json!(rev);
    }
    Ok(Json(answer).into_response())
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
    xrpc: Xrpc,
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
    require_read(&state, &xrpc, &space, &headers).await?;
    Ok(Json(writers_of(&space)).into_response())
}

/// A repo host says a repo was written in a space here. The only repo a
/// group space keeps here is the group's own.
async fn notify_repo_update(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let input = json_body(&body)?;
    let uri = str_field(&input, "space")?.to_string();
    let rev = input["repoRev"]
        .as_str()
        .or_else(|| input["rev"].as_str())
        .ok_or_else(|| ApiError::bad("InvalidRequest", "repoRev is required"))?
        .to_string();
    let repo = str_field(&input, "repo")?.to_string();
    let authority = match find(&state, &uri).await? {
        Some(space) => {
            active_group(&state, space.did()).await?;
            if repo != space.did() {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "the repo does not write in this space",
                ));
            }
            if xrpc.member(&state, &headers).await? != repo {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "notifyRepoUpdate's issuer is not the repo",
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
    crate::lifecycle::handlers::announce(&state, &authority, &uri, &rev).await;
    Ok(Json(json!({})).into_response())
}

async fn notify_credentials_revoked(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> ApiResult<Json<Value>> {
    let uri = str_field(&input, "space")?;
    let id = super::parse_space(uri)?;
    let actor = xrpc.member(&state, &headers).await?;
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
    let now = rsky_common::now();
    for jti in &revoked {
        state
            .lifecycle_store
            .put_job(job(
                format!("{REVOKED_JOB}:{jti}"),
                REVOKED_JOB,
                &id.authority,
                Some(&actor),
                "revoked",
                None,
                json!({ "space": uri }),
                None,
                &now,
            ))
            .await?;
    }
    state
        .sync_hook
        .on_credentials_revoked(&id.authority, uri, &revoked)
        .await?;
    Ok(Json(json!({})))
}
