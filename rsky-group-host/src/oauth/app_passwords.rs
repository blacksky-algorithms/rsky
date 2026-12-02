//! App passwords and the `com.atproto.server` session methods.

use super::group_tokens::ensure_configures;
use super::provider::{build_provider, keyed_hash, PolicyScopeNarrower, APP_PASSWORD_CLIENT};
use super::OAuthDeps;
use super::{authorization, now_secs, request_url, signed_in, verify_group_request, xrpc_error};
use crate::error::{GroupHostError, Result};
use crate::state::AppState;
use crate::store::auth::{AppPassword, SessionRotation};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Uri};
use axum::{Extension, Json};
use rsky_lexicon::com::atproto::server::{
    CreateSessionInput, CreateSessionOutput, GetSessionOutput, RefreshSessionOutput,
};
use rsky_lexicon::org::atgrp::auth::{
    ActorView, AppPasswordView, CreateAppPasswordInput, CreateAppPasswordOutput, GroupParams,
    ListAppPasswordsOutput, RevokeAppPasswordInput,
};
use rsky_oauth::token::{generate_refresh_token, generate_token_id, is_refresh_token};
use rsky_oauth::types::{SCOPE_ATPROTO, SCOPE_TRANSITION_CHAT_BSKY, SCOPE_TRANSITION_GENERIC};
use rsky_oauth::{ClientAuth, DirectTokenParams, ScopeNarrower, TokenInfo, TokenResponse};
use serde_json::{json, Value};

pub const CREATE_APP_PASSWORD: &str = "org.atgrp.internal.createAppPassword";
pub const LIST_APP_PASSWORDS: &str = "org.atgrp.internal.listAppPasswords";
pub const REVOKE_APP_PASSWORD: &str = "org.atgrp.internal.revokeAppPassword";
pub const MAX_APP_PASSWORDS: usize = 50;
const MAX_NAME_LENGTH: usize = 64;
/// How long an app-password session's access token lasts.
pub const SESSION_ACCESS_TTL_SECS: i64 = 2 * 3600;
const PASSWORD_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const HANDLE_INVALID: &str = "handle.invalid";

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= MAX_NAME_LENGTH
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
}

/// `xxxx-xxxx-xxxx-xxxx`, 80 bits of randomness.
pub fn generate_password() -> String {
    let bytes = rsky_crypto::utils::random_bytes(16);
    let chars: Vec<char> = bytes
        .iter()
        .map(|b| PASSWORD_ALPHABET[usize::from(*b) % PASSWORD_ALPHABET.len()] as char)
        .collect();
    chars
        .chunks(4)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// The stored form of an app password: keyed by the host's secret.
pub fn password_hash(state: &AppState, password: &str) -> String {
    keyed_hash(state, "group-host app password", password)
}

pub fn session_client_id(name: &str) -> String {
    format!("{APP_PASSWORD_CLIENT}:{name}")
}

fn session_scope(privileged: bool) -> String {
    let mut scope = vec![SCOPE_ATPROTO, SCOPE_TRANSITION_GENERIC];
    if privileged {
        scope.push(SCOPE_TRANSITION_CHAT_BSKY);
    }
    scope.join(" ")
}

pub async fn create_app_password(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Json(input): Json<CreateAppPasswordInput>,
) -> Result<Json<CreateAppPasswordOutput>> {
    let me = signed_in(&state, &deps, "POST", &headers, CREATE_APP_PASSWORD).await?;
    ensure_configures(&state, &input.group, &me).await?;
    if !valid_name(&input.name) {
        return Err(GroupHostError::BadRequest(format!(
            "InvalidName: up to {MAX_NAME_LENGTH} letters, digits, spaces, '-', '_' or '.'"
        )));
    }
    if state
        .auth_store
        .list_app_passwords(&input.group)
        .await?
        .len()
        >= MAX_APP_PASSWORDS
    {
        return Err(GroupHostError::BadRequest(format!(
            "TooManyAppPasswords: a group may hold {MAX_APP_PASSWORDS}"
        )));
    }
    let password = generate_password();
    let privileged = input.privileged.unwrap_or(false);
    let created_at = rsky_common::now();
    let created = state
        .auth_store
        .create_app_password(AppPassword {
            group_did: input.group.clone(),
            name: input.name.clone(),
            member_did: me.clone(),
            password_hash: password_hash(&state, &password),
            privileged,
            created_at: created_at.clone(),
            last_used_at: None,
        })
        .await?;
    if !created {
        return Err(GroupHostError::Conflict(format!(
            "DuplicateName: the group already has an app password named {}",
            input.name
        )));
    }
    tracing::info!(group = %input.group, member = %me, name = %input.name, "created an app password");
    Ok(Json(CreateAppPasswordOutput {
        name: input.name,
        password,
        privileged,
        created_at,
    }))
}

pub async fn list_app_passwords(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Query(params): Query<GroupParams>,
) -> Result<Json<ListAppPasswordsOutput>> {
    let me = signed_in(&state, &deps, "GET", &headers, LIST_APP_PASSWORDS).await?;
    ensure_configures(&state, &params.group, &me).await?;
    let passwords = state
        .auth_store
        .list_app_passwords(&params.group)
        .await?
        .into_iter()
        .map(|p| AppPasswordView {
            name: p.name,
            actor: Some(ActorView {
                did: p.member_did.clone(),
                ..Default::default()
            }),
            member: p.member_did,
            privileged: p.privileged,
            created_at: p.created_at,
            last_used_at: p.last_used_at,
        })
        .collect();
    Ok(Json(ListAppPasswordsOutput { passwords }))
}

pub async fn revoke_app_password(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Json(input): Json<RevokeAppPasswordInput>,
) -> Result<Json<Value>> {
    let me = signed_in(&state, &deps, "POST", &headers, REVOKE_APP_PASSWORD).await?;
    ensure_configures(&state, &input.group, &me).await?;
    if !state
        .auth_store
        .delete_app_password(&input.group, &input.name)
        .await?
    {
        return Err(GroupHostError::NotFound(format!(
            "no app password named {}",
            input.name
        )));
    }
    let ended = state
        .auth_store
        .delete_client_tokens(&input.group, &session_client_id(&input.name))
        .await?;
    tracing::info!(group = %input.group, by = %me, name = %input.name, ended, "revoked an app password");
    Ok(Json(json!({})))
}

/// The group's handle, when the lifecycle store knows it.
async fn group_handle(state: &AppState, did: &str) -> String {
    match state.lifecycle_store.get_group(did).await {
        Ok(Some(group)) => group.handle,
        Ok(None) => HANDLE_INVALID.to_string(),
        Err(e) => {
            tracing::debug!(error = %e, did, "group handle unavailable");
            HANDLE_INVALID.to_string()
        }
    }
}

async fn group_did(state: &AppState, identifier: &str) -> Result<Option<String>> {
    if identifier.starts_with("did:") {
        return Ok(Some(identifier.to_string()));
    }
    Ok(state
        .lifecycle_store
        .get_group_by_handle(&identifier.to_ascii_lowercase())
        .await?
        .map(|group| group.did))
}

async fn issue_session(
    state: &AppState,
    deps: &OAuthDeps,
    group: &str,
    member: &str,
    client_id: &str,
    scope: &str,
) -> Result<TokenResponse> {
    build_provider(state, deps, false)
        .issue_direct(
            DirectTokenParams {
                did: group.to_string(),
                actor_did: Some(member.to_string()),
                client_id: client_id.to_string(),
                client_auth: ClientAuth::None,
                scope: scope.to_string(),
                dpop_jkt: None,
                ttl_secs: SESSION_ACCESS_TTL_SECS,
                refreshable: true,
            },
            now_secs(),
        )
        .await
        .map_err(xrpc_error)
}

fn invalid_login() -> GroupHostError {
    GroupHostError::Unauthorized("Invalid identifier or password".into())
}

pub async fn create_session(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    Json(input): Json<CreateSessionInput>,
) -> Result<Json<CreateSessionOutput>> {
    let Some(group) = group_did(&state, input.identifier.trim()).await? else {
        return Err(invalid_login());
    };
    let Some(password) = state
        .auth_store
        .find_app_password(&group, &password_hash(&state, input.password.trim()))
        .await?
    else {
        return Err(invalid_login());
    };
    let session = issue_session(
        &state,
        &deps,
        &group,
        &password.member_did,
        &session_client_id(&password.name),
        &session_scope(password.privileged),
    )
    .await?;
    state
        .auth_store
        .touch_app_password(&group, &password.name, &rsky_common::now())
        .await?;
    Ok(Json(CreateSessionOutput {
        access_jwt: session.access_token,
        refresh_jwt: session.refresh_token.unwrap_or_default(),
        handle: group_handle(&state, &group).await,
        did: group,
        did_doc: None,
        email: None,
        email_confirmed: None,
        active: Some(true),
        status: None,
    }))
}

pub async fn get_session(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<Json<GetSessionOutput>> {
    let caller = verify_group_request(&state, "GET", &request_url(&state, &uri), &headers).await?;
    Ok(Json(GetSessionOutput {
        handle: group_handle(&state, &caller.group_did).await,
        did: caller.group_did,
        email: None,
        email_confirmed: None,
        did_doc: None,
        active: Some(true),
        status: None,
    }))
}

/// The app-password session a refresh token presented as `Bearer` belongs
/// to. A rotated-past token ends the session.
async fn refresh_session_of(state: &AppState, headers: &HeaderMap) -> Result<TokenInfo> {
    let expired = || GroupHostError::Unauthorized("ExpiredToken: refresh token is invalid".into());
    let Some((scheme, refresh)) = authorization(headers) else {
        return Err(GroupHostError::Unauthorized(
            "a refresh token is required".into(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("bearer") || !is_refresh_token(refresh) {
        return Err(expired());
    }
    let Some(token) = state
        .auth_store
        .find_oauth_token_by_refresh(refresh)
        .await?
    else {
        return Err(expired());
    };
    if !token.data.client_id.starts_with(APP_PASSWORD_CLIENT) {
        return Err(expired());
    }
    if token.current_refresh_token.as_deref() != Some(refresh) {
        state.auth_store.delete_oauth_token(&token.token_id).await?;
        return Err(expired());
    }
    Ok(token)
}

pub async fn refresh_session(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
) -> Result<Json<RefreshSessionOutput>> {
    let token = refresh_session_of(&state, &headers).await?;
    let ended = |why: String| GroupHostError::Unauthorized(format!("ExpiredToken: {why}"));
    let current = token.current_refresh_token.clone().unwrap_or_default();
    let mut data = token.data;
    let now = now_secs();
    if let Err(e) = data.validate_refresh_lifetimes(now, false) {
        state.auth_store.delete_oauth_token(&token.token_id).await?;
        return Err(ended(e.to_string()));
    }
    let name = data
        .client_id
        .strip_prefix(&format!("{APP_PASSWORD_CLIENT}:"))
        .unwrap_or_default()
        .to_string();
    let scope = match PolicyScopeNarrower::new(state.policy.clone())
        .narrow_scope(
            &data.did,
            data.actor_did.as_deref(),
            &data.client_id,
            &data.parameters.scope,
        )
        .await
    {
        Ok(scope) => scope,
        Err(e) => {
            state.auth_store.delete_oauth_token(&token.token_id).await?;
            return Err(xrpc_error(e));
        }
    };
    let rotation = SessionRotation {
        token_id: token.token_id,
        new_token_id: generate_token_id(),
        new_refresh_token: generate_refresh_token(),
        updated_at: now,
        expires_at: now + SESSION_ACCESS_TTL_SECS as u64,
        scope: Some(scope.clone()),
    };
    if !state
        .auth_store
        .rotate_app_password_session(rotation.clone(), &current, &data.did, &name)
        .await?
    {
        return Err(ended("the session has ended".into()));
    }
    data.updated_at = rotation.updated_at;
    data.expires_at = rotation.expires_at;
    data.scope = Some(scope);
    let session = build_provider(&state, &deps, false)
        .build_token_response(
            &rotation.new_token_id,
            &data,
            Some(rotation.new_refresh_token),
            now,
        )
        .map_err(xrpc_error)?;
    Ok(Json(RefreshSessionOutput {
        handle: group_handle(&state, &data.did).await,
        did: data.did,
        did_doc: None,
        access_jwt: session.access_token,
        refresh_jwt: session.refresh_token.unwrap_or_default(),
        email: None,
        email_confirmed: None,
        active: Some(true),
        status: None,
    }))
}

pub async fn delete_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    let token = refresh_session_of(&state, &headers).await?;
    state.auth_store.delete_oauth_token(&token.token_id).await?;
    Ok(Json(json!({})))
}
