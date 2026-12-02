//! Authorization-server endpoints, authorization decisions, and connected apps.

use super::console_login::{console_caller, hash_secret};
use super::group_tokens::ensure_configures;
use super::provider::{build_provider, PolicyScopeNarrower};
use super::{dpop_headers, now_secs, request_url, scopes, signed_in, xrpc_error, OAuthDeps};
use crate::error::{GroupHostError, Result};
use crate::policy::{GroupAction, PolicyDecision};
use crate::state::AppState;
use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Extension, Json};
use rsky_lexicon::org::atgrp::auth::{
    ActorView, ApproveAuthorizationInput, AuthorizationClient, AuthorizationGroup,
    ConnectedAppView, DeclineAuthorizationInput, GetAuthorizationOutput, GetViewerOutput,
    GroupParams, ListConnectedAppsOutput, RedirectOutput, RequestUriParams,
    RevokeConnectedAppInput, RoleRef, ScopeRef,
};
use rsky_oauth::request::request_id_from_uri;
use rsky_oauth::{
    AccountProof, ClientCredentials, DeviceData, DpopRequest, OAuthError, OAuthProvider,
    ParRequest, RequestData, TokenRequest,
};
use serde_json::{json, Value};
use std::collections::HashMap;

pub const GET_AUTHORIZATION: &str = "org.atgrp.internal.getAuthorization";
pub const APPROVE_AUTHORIZATION: &str = "org.atgrp.internal.approveAuthorization";
pub const DECLINE_AUTHORIZATION: &str = "org.atgrp.internal.declineAuthorization";
pub const LIST_CONNECTED_APPS: &str = "org.atgrp.internal.listConnectedApps";
pub const REVOKE_CONNECTED_APP: &str = "org.atgrp.internal.revokeConnectedApp";
pub const GET_VIEWER: &str = "org.atgrp.internal.getViewer";

pub async fn protected_resource(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
) -> Json<Value> {
    Json(build_provider(&state, &deps, false).protected_resource_metadata())
}

pub async fn authorization_server(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
) -> Json<Value> {
    Json(build_provider(&state, &deps, false).authorization_server_metadata())
}

pub async fn jwks(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
) -> Json<Value> {
    Json(json!(build_provider(&state, &deps, false).jwks()))
}

/// An RFC 6749 answer carrying the next DPoP nonce and no-store caching.
fn oauth_answer(provider: &OAuthProvider, status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(nonce) = provider
        .next_dpop_nonce(now_secs())
        .and_then(|n| HeaderValue::from_str(&n).ok())
    {
        headers.insert("dpop-nonce", nonce);
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("DPoP-Nonce"),
        );
    }
    response
}

fn oauth_failure(provider: &OAuthProvider, e: OAuthError) -> Response {
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST);
    oauth_answer(provider, status, e.to_json())
}

fn field(form: &HashMap<String, String>, key: &str) -> Option<String> {
    form.get(key).filter(|v| !v.is_empty()).cloned()
}

fn credentials(form: &HashMap<String, String>) -> ClientCredentials {
    ClientCredentials {
        client_id: field(form, "client_id").unwrap_or_default(),
        client_assertion_type: field(form, "client_assertion_type"),
        client_assertion: field(form, "client_assertion"),
    }
}

pub async fn par(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    uri: Uri,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let provider = build_provider(&state, &deps, true);
    let request = ParRequest {
        client_id: field(&form, "client_id").unwrap_or_default(),
        response_type: field(&form, "response_type").unwrap_or_default(),
        redirect_uri: field(&form, "redirect_uri"),
        scope: field(&form, "scope"),
        state: field(&form, "state"),
        code_challenge: field(&form, "code_challenge"),
        code_challenge_method: field(&form, "code_challenge_method"),
        login_hint: field(&form, "login_hint"),
        response_mode: field(&form, "response_mode"),
        prompt: field(&form, "prompt"),
    };
    let proofs = dpop_headers(&headers);
    let url = request_url(&state, &uri);
    let dpop = DpopRequest {
        method: "POST",
        uri: &url,
        dpop_headers: &proofs,
        access_token: None,
    };
    match provider
        .pushed_authorization_request(&credentials(&form), &request, &dpop, now_secs())
        .await
    {
        Ok(pushed) => oauth_answer(&provider, StatusCode::CREATED, json!(pushed)),
        Err(e) => oauth_failure(&provider, e),
    }
}

pub async fn token(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    uri: Uri,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let provider = build_provider(&state, &deps, true);
    let request = TokenRequest {
        grant_type: field(&form, "grant_type").unwrap_or_default(),
        code: field(&form, "code"),
        redirect_uri: field(&form, "redirect_uri"),
        code_verifier: field(&form, "code_verifier"),
        refresh_token: field(&form, "refresh_token"),
    };
    let proofs = dpop_headers(&headers);
    let url = request_url(&state, &uri);
    let dpop = DpopRequest {
        method: "POST",
        uri: &url,
        dpop_headers: &proofs,
        access_token: None,
    };
    match provider
        .token(&credentials(&form), &request, &dpop, now_secs())
        .await
    {
        Ok(tokens) => oauth_answer(&provider, StatusCode::OK, json!(tokens)),
        Err(e) => oauth_failure(&provider, e),
    }
}

pub async fn revoke(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let provider = build_provider(&state, &deps, true);
    let token = field(&form, "token").unwrap_or_default();
    match provider
        .revoke(&credentials(&form), &token, now_secs())
        .await
    {
        Ok(()) => oauth_answer(&provider, StatusCode::OK, json!({})),
        Err(e) => oauth_failure(&provider, e),
    }
}

/// The pending authorization request at `request_uri`.
async fn pending(state: &AppState, request_uri: &str) -> Result<RequestData> {
    let expired = || GroupHostError::BadRequest("ExpiredRequest: unknown or expired".into());
    let id = request_id_from_uri(request_uri).map_err(|_| expired())?;
    match state.auth_store.read_oauth_request(id).await? {
        Some(data) if !data.is_expired(now_secs()) && !data.is_authorized() => Ok(data),
        _ => Err(expired()),
    }
}

/// Sends the browser to the console page that decides `request_uri`.
pub async fn authorize(
    State(state): State<AppState>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let request_uri = q.get("request_uri").map(String::as_str).unwrap_or_default();
    match pending(&state, request_uri).await {
        Ok(data) if q.get("client_id") == Some(&data.client_id) => {
            let mut to =
                reqwest::Url::parse(&format!("{}/console/authorize", state.config.public_url))
                    .expect("the public URL is a URL");
            to.query_pairs_mut()
                .append_pair("request_uri", request_uri)
                .append_pair("client_id", &data.client_id);
            Redirect::to(to.as_str()).into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            "This sign-in request is unknown or has expired. Go back to the app and try again.",
        )
            .into_response(),
    }
}

/// The OAuth device standing for `member` in authorization flows.
async fn member_device(state: &AppState, member: &str) -> Result<(String, String)> {
    let hash = hash_secret(&format!("device|{member}"));
    let (device_id, session_id) = (
        format!("dev-{}", &hash[..32]),
        format!("ses-{}", &hash[32..]),
    );
    if state.auth_store.get_device(&device_id).await?.is_none() {
        state
            .auth_store
            .put_device(
                &device_id,
                &DeviceData {
                    session_id: session_id.clone(),
                    user_agent: None,
                    ip_address: String::new(),
                    last_seen_at: now_secs(),
                },
            )
            .await?;
    }
    Ok((device_id, session_id))
}

/// Resolves a group named by DID or handle.
async fn group_named(state: &AppState, named: &str) -> Result<String> {
    if named.starts_with("did:") {
        return Ok(named.to_string());
    }
    state
        .lifecycle_store
        .get_group_by_handle(&named.to_ascii_lowercase())
        .await?
        .map(|group| group.did)
        .ok_or_else(|| GroupHostError::GroupNotFound(named.to_string()))
}

async fn approve(
    state: &AppState,
    deps: &OAuthDeps,
    me: &str,
    request_uri: &str,
    group: &str,
) -> Result<String> {
    let request = pending(state, request_uri).await?;
    if let Some(hint) = request.parameters.login_hint.as_deref() {
        if group_named(state, hint).await? != group {
            return Err(GroupHostError::Forbidden(
                "the app asked to sign in as another group".into(),
            ));
        }
    }
    if let PolicyDecision::Deny { reason } = state
        .policy
        .can_perform_action(group, me, &GroupAction::IssueGroupToken { space_id: None })
        .await?
    {
        return Err(GroupHostError::Forbidden(reason));
    }
    let (device_id, session_id) = member_device(state, me).await?;
    let now = now_secs();
    state
        .auth_store
        .link_device_account(&device_id, group, now)
        .await?;
    let redirect = build_provider(state, deps, false)
        .accept_as(
            &request.client_id,
            request_uri,
            &device_id,
            group,
            Some(me),
            AccountProof::Device {
                session_id: &session_id,
            },
            None,
            now,
        )
        .await
        .map_err(xrpc_error)?;
    tracing::info!(group, member = me, client = %request.client_id, "approved an app");
    Ok(redirect)
}

async fn decline(
    state: &AppState,
    deps: &OAuthDeps,
    me: &str,
    request_uri: &str,
) -> Result<String> {
    let request = pending(state, request_uri).await?;
    let (device_id, _) = member_device(state, me).await?;
    build_provider(state, deps, false)
        .reject(&request.client_id, request_uri, &device_id, now_secs())
        .await
        .map_err(xrpc_error)
}

/// The console's form post deciding an authorization request.
pub async fn authorize_decision(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response> {
    let Some(me) = console_caller(&state, "POST", &headers).await? else {
        return Err(GroupHostError::Unauthorized("sign in first".into()));
    };
    let request_uri = form
        .get("request_uri")
        .map(String::as_str)
        .unwrap_or_default();
    let redirect = match form.get("decision").map(String::as_str) {
        Some("approve") => {
            let group = form
                .get("group")
                .ok_or_else(|| GroupHostError::BadRequest("which group?".into()))?;
            approve(&state, &deps, &me, request_uri, group).await?
        }
        Some("decline") => decline(&state, &deps, &me, request_uri).await?,
        _ => {
            return Err(GroupHostError::BadRequest(
                "decision must be approve or decline".into(),
            ))
        }
    };
    Ok(Redirect::to(&redirect).into_response())
}

pub async fn approve_authorization(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Json(input): Json<ApproveAuthorizationInput>,
) -> Result<Json<RedirectOutput>> {
    let me = signed_in(&state, &deps, "POST", &headers, APPROVE_AUTHORIZATION).await?;
    let redirect_url = approve(&state, &deps, &me, &input.request_uri, &input.group).await?;
    Ok(Json(RedirectOutput { redirect_url }))
}

pub async fn decline_authorization(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Json(input): Json<DeclineAuthorizationInput>,
) -> Result<Json<RedirectOutput>> {
    let me = signed_in(&state, &deps, "POST", &headers, DECLINE_AUTHORIZATION).await?;
    let redirect_url = decline(&state, &deps, &me, &input.request_uri).await?;
    Ok(Json(RedirectOutput { redirect_url }))
}

pub async fn get_authorization(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Query(params): Query<RequestUriParams>,
) -> Result<Json<GetAuthorizationOutput>> {
    let me = signed_in(&state, &deps, "GET", &headers, GET_AUTHORIZATION).await?;
    let request = pending(&state, &params.request_uri).await?;
    let requested = scopes::split(&request.parameters.scope);
    let metadata = deps
        .fetcher(&state)
        .fetch_client_metadata(&request.client_id)
        .await
        .ok();
    let client = AuthorizationClient {
        client_id: request.client_id.clone(),
        name: metadata.as_ref().and_then(|m| m.client_name.clone()),
        uri: metadata.as_ref().and_then(|m| m.client_uri.clone()),
        logo: metadata.as_ref().and_then(|m| m.logo_uri.clone()),
    };
    let hint = request.parameters.login_hint.clone();
    let candidates = match &hint {
        Some(named) => vec![group_named(&state, named).await?],
        None => state.membership_store.actor_groups(&me).await?,
    };
    let narrower = PolicyScopeNarrower::new(state.policy.clone());
    let mut groups = Vec::new();
    for did in candidates {
        let Some(member) = state.membership_store.get_member(&did, &me).await? else {
            continue;
        };
        let granted = narrower
            .grantable(&did, &me, &requested)
            .await
            .unwrap_or_default();
        let withheld = requested
            .iter()
            .filter(|scope| !granted.contains(scope))
            .map(|scope| ScopeRef {
                scope: scope.clone(),
            })
            .collect();
        let handle = state
            .lifecycle_store
            .get_group(&did)
            .await?
            .map_or_else(|| did.clone(), |group| group.handle);
        groups.push(AuthorizationGroup {
            did,
            handle,
            display_name: None,
            avatar: None,
            roles: member
                .roles
                .into_iter()
                .map(|role| RoleRef { role })
                .collect(),
            granted: granted
                .into_iter()
                .map(|scope| ScopeRef { scope })
                .collect(),
            withheld,
        });
    }
    Ok(Json(GetAuthorizationOutput {
        client,
        requested: requested
            .into_iter()
            .map(|scope| ScopeRef { scope })
            .collect(),
        labels: None,
        login_hint: hint,
        groups,
        mcp: None,
    }))
}

pub async fn list_connected_apps(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Query(params): Query<GroupParams>,
) -> Result<Json<ListConnectedAppsOutput>> {
    let me = signed_in(&state, &deps, "GET", &headers, LIST_CONNECTED_APPS).await?;
    ensure_configures(&state, &params.group, &me).await?;
    let fetcher = deps.fetcher(&state);
    let mut apps = Vec::new();
    for client in state
        .auth_store
        .list_authorized_clients(&params.group)
        .await?
    {
        let name = fetcher
            .fetch_client_metadata(&client.client_id)
            .await
            .ok()
            .and_then(|metadata| metadata.client_name)
            .unwrap_or_else(|| client.client_id.clone());
        apps.push(ConnectedAppView {
            client_id: client.client_id,
            name,
            connected_at: client.created_at,
            used_at: client.updated_at,
        });
    }
    Ok(Json(ListConnectedAppsOutput { apps }))
}

pub async fn revoke_connected_app(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Json(input): Json<RevokeConnectedAppInput>,
) -> Result<Json<Value>> {
    let me = signed_in(&state, &deps, "POST", &headers, REVOKE_CONNECTED_APP).await?;
    ensure_configures(&state, &input.group, &me).await?;
    state
        .auth_store
        .delete_authorized_client(&input.group, &input.client_id)
        .await?;
    let ended = state
        .auth_store
        .delete_client_tokens(&input.group, &input.client_id)
        .await?;
    tracing::info!(group = %input.group, by = %me, client = %input.client_id, ended, "revoked an app");
    Ok(Json(json!({})))
}

pub async fn get_viewer(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
) -> Result<Json<GetViewerOutput>> {
    let me = match signed_in(&state, &deps, "GET", &headers, GET_VIEWER).await {
        Ok(me) => me,
        Err(GroupHostError::Unauthorized(_)) => return Ok(Json(GetViewerOutput::default())),
        Err(e) => return Err(e),
    };
    let handle = deps
        .identity(&state)
        .resolve_did(&me)
        .await
        .ok()
        .flatten()
        .and_then(|identity| identity.handle);
    Ok(Json(GetViewerOutput {
        actor: Some(ActorView {
            did: me,
            handle,
            can_create_group: None,
        }),
        accounts: None,
        sign_up_at: None,
    }))
}
