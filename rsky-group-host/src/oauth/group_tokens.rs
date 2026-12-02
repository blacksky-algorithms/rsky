//! `getGroupAuth`, `listGroupTokens`, and `revokeGroupToken`.

use super::provider::{build_provider, PolicyScopeNarrower, GROUP_AUTH_CLIENT};
use super::{dpop_headers, now_secs, request_url, scopes, signed_in, xrpc_error, OAuthDeps};
use crate::error::{GroupHostError, Result};
use crate::policy::{GroupAction, PolicyDecision};
use crate::state::AppState;
use crate::store::auth::{iso_from_secs, AuthStoreReplay};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Uri};
use axum::{Extension, Json};
use rsky_lexicon::org::atgrp::auth::{
    ActorView, CollectionRef, GetGroupAuthInput, GetGroupAuthOutput, GroupParams, GroupSessionView,
    ListGroupTokensOutput, RevokeGroupTokenInput,
};
use rsky_oauth::{ClientAuth, DirectTokenParams, DpopManager, DpopRequest};
use serde_json::{json, Value};

pub const GET_GROUP_AUTH: &str = "org.atgrp.internal.getGroupAuth";
pub const LIST_GROUP_TOKENS: &str = "org.atgrp.internal.listGroupTokens";
pub const REVOKE_GROUP_TOKEN: &str = "org.atgrp.internal.revokeGroupToken";
/// How long a group token lasts.
pub const GROUP_TOKEN_TTL_SECS: i64 = 15 * 60;

/// The authority of an `at://` space reference.
fn space_authority(space: &str) -> Option<&str> {
    let rest = space.strip_prefix("at://")?;
    let authority = rest.split('/').next()?;
    (!authority.is_empty() && !space.contains(char::is_whitespace)).then_some(authority)
}

/// What a group token for `space` asks for; the group's policy narrows it.
fn requested_scopes(space: &str) -> Vec<String> {
    vec![
        "atproto".to_string(),
        format!("space:{space}?action=read&action=create&action=update&action=delete"),
        "blob:*/*".to_string(),
    ]
}

/// The public-repo scopes for the collections a space grant reaches.
fn publishing_scopes(collections: &[String]) -> Vec<String> {
    collections
        .iter()
        .map(|c| format!("repo:{c}?action=create&action=update&action=delete"))
        .collect()
}

fn collection_refs(collections: Vec<String>) -> Vec<CollectionRef> {
    collections
        .into_iter()
        .map(|collection| CollectionRef { collection })
        .collect()
}

pub async fn get_group_auth(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    uri: Uri,
    headers: HeaderMap,
    Json(input): Json<GetGroupAuthInput>,
) -> Result<Json<GetGroupAuthOutput>> {
    let actor = signed_in(&state, &deps, "POST", &headers, GET_GROUP_AUTH).await?;
    if space_authority(&input.space) != Some(input.group.as_str()) {
        return Err(GroupHostError::BadRequest(
            "not one of this group's spaces".into(),
        ));
    }
    let now = now_secs();
    let proofs = dpop_headers(&headers);
    let url = request_url(&state, &uri);
    let proof = DpopManager::new(
        None,
        Box::new(AuthStoreReplay::new(state.auth_store.clone())),
    )
    .check_proof(
        &DpopRequest {
            method: "POST",
            uri: &url,
            dpop_headers: &proofs,
            access_token: None,
        },
        Some(GROUP_AUTH_CLIENT),
        now,
    )
    .await
    .map_err(xrpc_error)?
    .ok_or_else(|| GroupHostError::OAuth("a DPoP proof is required".into()))?;
    let narrower = PolicyScopeNarrower::new(state.policy.clone());
    let in_space = narrower
        .grantable(&input.group, &actor, &requested_scopes(&input.space))
        .await
        .map_err(xrpc_error)?;
    if scopes::spaces(&in_space) != [input.space.clone()] {
        return Err(GroupHostError::Forbidden(
            "no role of yours may act as the group in this space".into(),
        ));
    }
    let mut requested = in_space.clone();
    requested.extend(publishing_scopes(&scopes::collections(&in_space, "space")));
    let granted = narrower
        .grantable(&input.group, &actor, &requested)
        .await
        .map_err(xrpc_error)?;
    let tokens = build_provider(&state, &deps, false)
        .issue_direct(
            DirectTokenParams {
                did: input.group.clone(),
                actor_did: Some(actor.clone()),
                client_id: GROUP_AUTH_CLIENT.to_string(),
                client_auth: ClientAuth::None,
                scope: granted.join(" "),
                dpop_jkt: Some(proof.jkt),
                ttl_secs: GROUP_TOKEN_TTL_SECS,
                refreshable: false,
            },
            now,
        )
        .await
        .map_err(xrpc_error)?;
    let granted = scopes::split(&tokens.scope);
    tracing::info!(group = %input.group, actor = %actor, space = %input.space, "issued a group token");
    Ok(Json(GetGroupAuthOutput {
        did: input.group,
        access_jwt: tokens.access_token,
        pds: state.config.public_url.clone(),
        collections: collection_refs(scopes::collections(&granted, "space")),
        expires_at: iso_from_secs(now + tokens.expires_in),
        scope: Some(tokens.scope.clone()),
        repo_collections: Some(collection_refs(scopes::collections(&granted, "repo"))),
    }))
}

/// `actor_did`'s standing to configure `group_did`.
pub async fn ensure_configures(state: &AppState, group_did: &str, actor_did: &str) -> Result<()> {
    match state
        .policy
        .can_perform_action(group_did, actor_did, &GroupAction::ManageSettings)
        .await?
    {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny { reason } => Err(GroupHostError::Forbidden(reason)),
    }
}

pub async fn list_group_tokens(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Query(params): Query<GroupParams>,
) -> Result<Json<ListGroupTokensOutput>> {
    let me = signed_in(&state, &deps, "GET", &headers, LIST_GROUP_TOKENS).await?;
    ensure_configures(&state, &params.group, &me).await?;
    let sessions = state
        .auth_store
        .list_token_views(&params.group)
        .await?
        .into_iter()
        .map(|view| GroupSessionView {
            token_id: view.token.id,
            client_id: view.token.client_id.unwrap_or_default(),
            actor: Some(ActorView {
                did: view.token.actor_did.clone(),
                ..Default::default()
            }),
            member: view.token.actor_did,
            role: None,
            source: view.source,
            scope: Some(view.token.scopes.join(" ")),
            granted_at: view.token.issued_at,
            last_used_at: view.last_used_at,
            expires_at: Some(view.token.expires_at),
        })
        .collect();
    Ok(Json(ListGroupTokensOutput {
        sessions,
        activity: Vec::new(),
    }))
}

pub async fn revoke_group_token(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Json(input): Json<RevokeGroupTokenInput>,
) -> Result<Json<Value>> {
    let me = signed_in(&state, &deps, "POST", &headers, REVOKE_GROUP_TOKEN).await?;
    ensure_configures(&state, &input.group, &me).await?;
    let token = state.auth_store.get_token(&input.token_id).await?;
    if !token.is_some_and(|t| t.group_did == input.group && t.revoked_at.is_none()) {
        return Err(GroupHostError::NotFound(
            "no such grant of this group".into(),
        ));
    }
    state.auth_store.revoke_token(&input.token_id).await?;
    tracing::info!(group = %input.group, by = %me, token = %input.token_id, "revoked a group token");
    Ok(Json(json!({})))
}
