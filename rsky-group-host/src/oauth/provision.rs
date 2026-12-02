//! `provisionGroup`.

use super::provider::build_provider;
use super::{dpop_headers, now_secs, request_url, OAuthDeps};
use crate::error::{GroupHostError, Result};
use crate::lifecycle::handlers::{found_group, unfound_group};
use crate::state::AppState;
use async_trait::async_trait;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use rsky_lexicon::org::atgrp::auth::{ProvisionGroupInput, ProvisionGroupOutput};
use rsky_oauth::token::TOKEN_MAX_AGE;
use rsky_oauth::types::SCOPE_ATPROTO;
use rsky_oauth::{ClientAuth, ClientCredentials, DirectTokenParams, DpopRequest, OAuthError};
use serde_json::json;

pub const PROVISION_GROUP: &str = "org.atgrp.internal.provisionGroup";

/// A group to make, for `founder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGroupRequest {
    pub founder: String,
    pub input: ProvisionGroupInput,
}

/// A group just made: its DID and its meta and members spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedGroup {
    pub did: String,
    pub meta: String,
    pub members: String,
}

/// Makes groups, and undoes one whose session could not be issued.
#[async_trait]
pub trait GroupProvisioner: Send + Sync {
    async fn create_group(
        &self,
        state: &AppState,
        request: &NewGroupRequest,
    ) -> Result<ProvisionedGroup>;

    async fn undo_group(&self, state: &AppState, group: &ProvisionedGroup) -> Result<()>;
}

/// Founds groups as `createGroup` does.
pub struct LifecycleProvisioner;

#[async_trait]
impl GroupProvisioner for LifecycleProvisioner {
    async fn create_group(
        &self,
        state: &AppState,
        request: &NewGroupRequest,
    ) -> Result<ProvisionedGroup> {
        let body = serde_json::to_value(&request.input)
            .map_err(|e| GroupHostError::Internal(format!("encoding the group: {e}")))?;
        let made = found_group(state, &request.founder, &body)
            .await
            .map_err(GroupHostError::from)?;
        Ok(ProvisionedGroup {
            did: made.did,
            meta: made.meta,
            members: made.members,
        })
    }

    async fn undo_group(&self, state: &AppState, group: &ProvisionedGroup) -> Result<()> {
        unfound_group(state, &group.did)
            .await
            .map_err(GroupHostError::from)
    }
}

/// An OAuth refusal in XRPC form, with the next DPoP nonce.
fn refused(e: &OAuthError, nonce: Option<String>) -> Response {
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::BAD_REQUEST);
    let error = match e {
        OAuthError::InvalidScope(_) => "InvalidScope",
        OAuthError::InvalidClient(_) => "UntrustedApp",
        other => other.error_code(),
    };
    let mut response = (
        status,
        Json(json!({"error": error, "message": e.error_description()})),
    )
        .into_response();
    with_nonce(&mut response, nonce);
    response
}

fn with_nonce(response: &mut Response, nonce: Option<String>) {
    if let Some(value) = nonce.and_then(|n| HeaderValue::from_str(&n).ok()) {
        response.headers_mut().insert("dpop-nonce", value);
        response.headers_mut().insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("DPoP-Nonce"),
        );
    }
}

pub async fn provision_group(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    uri: Uri,
    headers: HeaderMap,
    Json(input): Json<ProvisionGroupInput>,
) -> Result<Response> {
    let founder = crate::auth::member(&state, "POST", &headers, PROVISION_GROUP).await?;
    let provider = build_provider(&state, &deps, true);
    let now = now_secs();
    let nonce = provider.next_dpop_nonce(now);
    let proofs = dpop_headers(&headers);
    let url = request_url(&state, &uri);
    let proof = provider
        .check_dpop_proof(
            &DpopRequest {
                method: "POST",
                uri: &url,
                dpop_headers: &proofs,
                access_token: None,
            },
            Some(&input.client_id),
            now,
        )
        .await;
    let proof = match proof {
        Ok(Some(proof)) => proof,
        Ok(None) => {
            let e = OAuthError::InvalidDpopProof("a DPoP proof is required".into());
            return Ok(refused(&e, nonce));
        }
        Err(e) => return Ok(refused(&e, nonce)),
    };
    let credentials = ClientCredentials {
        client_id: input.client_id.clone(),
        client_assertion_type: input.client_assertion_type.clone(),
        client_assertion: input.client_assertion.clone(),
    };
    let (client, client_auth) = match provider.authenticate_client(&credentials, now).await {
        Ok(found) => found,
        Err(e) => return Ok(refused(&e, nonce)),
    };
    if matches!(client_auth, ClientAuth::None) {
        let e = OAuthError::InvalidClient(format!(
            "{} is not a confidential app; only those may make groups",
            client.id
        ));
        return Ok(refused(&e, nonce));
    }
    let declared = client.metadata.allowed_scopes();
    let requested: Vec<&str> = input.scope.split_ascii_whitespace().collect();
    let undeclared: Vec<&str> = requested
        .iter()
        .filter(|scope| !declared.contains(scope))
        .copied()
        .collect();
    if !requested.contains(&SCOPE_ATPROTO) || !undeclared.is_empty() {
        let why = match undeclared.is_empty() {
            true => format!("the scope must include {SCOPE_ATPROTO}"),
            false => format!("not in the app's client metadata: {}", undeclared.join(" ")),
        };
        return Ok(refused(&OAuthError::InvalidScope(why), nonce));
    }
    let provisioner = deps.provisioner();
    let made = provisioner
        .create_group(
            &state,
            &NewGroupRequest {
                founder: founder.clone(),
                input: input.clone(),
            },
        )
        .await?;
    let session = provider
        .issue_direct(
            DirectTokenParams {
                did: made.did.clone(),
                actor_did: Some(founder.clone()),
                client_id: client.id.clone(),
                client_auth,
                scope: input.scope.clone(),
                dpop_jkt: Some(proof.jkt),
                ttl_secs: i64::try_from(TOKEN_MAX_AGE).unwrap_or(i64::MAX),
                refreshable: true,
            },
            now,
        )
        .await;
    let session = match session {
        Ok(session) => session,
        Err(e) => {
            if let Err(undo) = provisioner.undo_group(&state, &made).await {
                tracing::error!(group = %made.did, error = %undo, "could not undo a group whose session failed");
            }
            return Ok(refused(&e, nonce));
        }
    };
    tracing::info!(group = %made.did, founder = %founder, client = %client.id, "provisioned a group");
    let output = ProvisionGroupOutput {
        did: made.did,
        meta: made.meta,
        members: made.members,
        session: serde_json::to_value(&session)
            .map_err(|e| GroupHostError::Internal(format!("encoding session: {e}")))?,
    };
    let mut response = Json(output).into_response();
    with_nonce(&mut response, nonce);
    Ok(response)
}
