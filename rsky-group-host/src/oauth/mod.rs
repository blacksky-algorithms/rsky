//! Group tokens, OAuth, console sign-in, and app passwords.

pub mod app_passwords;
pub mod console_login;
pub mod group_tokens;
pub mod handlers;
pub mod outbound;
pub mod provider;
pub mod provision;
pub mod scopes;
pub mod service_auth;

#[cfg(test)]
mod tests;

pub use provider::{
    build_provider, HttpClientMetadataFetcher, PolicyScopeNarrower, APP_PASSWORD_CLIENT,
    GROUP_AUTH_CLIENT,
};
pub use provision::{GroupProvisioner, NewGroupRequest, ProvisionedGroup};
pub use service_auth::{
    verify_pds_service_auth, IdentityResolver, NetworkIdentityResolver, ResolvedIdentity,
};

use crate::error::{GroupHostError, Result};
use crate::state::AppState;
use axum::http::{header, HeaderMap, Uri};
use axum::routing::{get, post};
use axum::{Extension, Router};
use rsky_oauth::{ClientMetadataFetcher, DpopRequest, OAuthError};
use std::sync::Arc;

/// Pluggable collaborators of the OAuth routes; each `None` uses the
/// network-backed default built from [`AppState`].
#[derive(Clone, Default)]
pub struct OAuthDeps {
    pub identity: Option<Arc<dyn IdentityResolver>>,
    pub provisioner: Option<Arc<dyn GroupProvisioner>>,
    pub fetcher: Option<Arc<dyn ClientMetadataFetcher>>,
    pub outbound: Option<outbound::Outbound>,
}

impl OAuthDeps {
    pub fn identity(&self, state: &AppState) -> Arc<dyn IdentityResolver> {
        self.identity
            .clone()
            .unwrap_or_else(|| Arc::new(NetworkIdentityResolver::new(&state.config.plc_url)))
    }

    pub fn provisioner(&self) -> Arc<dyn GroupProvisioner> {
        self.provisioner
            .clone()
            .unwrap_or_else(|| Arc::new(provision::UnavailableProvisioner))
    }

    pub fn fetcher(&self) -> Arc<dyn ClientMetadataFetcher> {
        self.fetcher
            .clone()
            .unwrap_or_else(|| Arc::new(HttpClientMetadataFetcher::new(self.outbound())))
    }

    pub fn outbound(&self) -> outbound::Outbound {
        self.outbound
            .clone()
            .unwrap_or_else(outbound::Outbound::guarded)
    }
}

pub fn routes() -> Router<AppState> {
    routes_with(OAuthDeps::default())
}

pub fn routes_with(deps: OAuthDeps) -> Router<AppState> {
    let x = |nsid: &str| format!("/xrpc/{nsid}");
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(handlers::protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(handlers::authorization_server),
        )
        .route("/oauth/jwks", get(handlers::jwks))
        .route("/oauth/par", post(handlers::par))
        .route(
            "/oauth/authorize",
            get(handlers::authorize).post(handlers::authorize_decision),
        )
        .route("/oauth/token", post(handlers::token))
        .route("/oauth/revoke", post(handlers::revoke))
        .route(
            "/console/client-metadata.json",
            get(console_login::client_metadata),
        )
        .route("/console/login", get(console_login::login))
        .route("/console/callback", get(console_login::callback))
        .route("/console/logout", post(console_login::logout))
        .route("/console/session", get(console_login::session))
        .route(
            &x("org.atgrp.internal.getGroupAuth"),
            post(group_tokens::get_group_auth),
        )
        .route(
            &x("org.atgrp.internal.listGroupTokens"),
            get(group_tokens::list_group_tokens),
        )
        .route(
            &x("org.atgrp.internal.revokeGroupToken"),
            post(group_tokens::revoke_group_token),
        )
        .route(
            &x("org.atgrp.internal.provisionGroup"),
            post(provision::provision_group),
        )
        .route(
            &x("org.atgrp.internal.createAppPassword"),
            post(app_passwords::create_app_password),
        )
        .route(
            &x("org.atgrp.internal.listAppPasswords"),
            get(app_passwords::list_app_passwords),
        )
        .route(
            &x("org.atgrp.internal.revokeAppPassword"),
            post(app_passwords::revoke_app_password),
        )
        .route(
            &x("com.atproto.server.createSession"),
            post(app_passwords::create_session),
        )
        .route(
            &x("com.atproto.server.getSession"),
            get(app_passwords::get_session),
        )
        .route(
            &x("com.atproto.server.refreshSession"),
            post(app_passwords::refresh_session),
        )
        .route(
            &x("com.atproto.server.deleteSession"),
            post(app_passwords::delete_session),
        )
        .route(
            &x("org.atgrp.internal.getAuthorization"),
            get(handlers::get_authorization),
        )
        .route(
            &x("org.atgrp.internal.approveAuthorization"),
            post(handlers::approve_authorization),
        )
        .route(
            &x("org.atgrp.internal.declineAuthorization"),
            post(handlers::decline_authorization),
        )
        .route(
            &x("org.atgrp.internal.listConnectedApps"),
            get(handlers::list_connected_apps),
        )
        .route(
            &x("org.atgrp.internal.revokeConnectedApp"),
            post(handlers::revoke_connected_app),
        )
        .route(
            &x("org.atgrp.internal.getViewer"),
            get(handlers::get_viewer),
        )
        .layer(Extension(deps))
}

/// A caller acting as a group through a group token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGroupCaller {
    pub group_did: String,
    pub actor_did: String,
    pub scopes: Vec<String>,
    pub token_id: Option<String>,
}

impl VerifiedGroupCaller {
    pub fn has_scope(&self, scope: &str) -> bool {
        let Some(wanted) = scopes::Scope::parse(scope) else {
            return false;
        };
        self.scopes
            .iter()
            .filter_map(|held| scopes::Scope::parse(held))
            .any(|held| held.covers(&wanted))
    }
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// The absolute URL of a request to this host, as DPoP proofs name it.
pub fn request_url(state: &AppState, uri: &Uri) -> String {
    let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    format!("{}{path}", state.config.public_url)
}

/// `(scheme, credentials)` of the `Authorization` header.
pub fn authorization(headers: &HeaderMap) -> Option<(&str, &str)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, credentials) = value.split_once(' ')?;
    let credentials = credentials.trim();
    (!credentials.is_empty()).then_some((scheme, credentials))
}

pub fn dpop_headers(headers: &HeaderMap) -> Vec<&str> {
    headers
        .get_all("dpop")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect()
}

/// An OAuth failure as an XRPC error.
pub fn xrpc_error(e: OAuthError) -> GroupHostError {
    match e {
        OAuthError::InvalidToken(m)
        | OAuthError::InvalidDpopProof(m)
        | OAuthError::InvalidClient(m) => GroupHostError::OAuth(m),
        OAuthError::InvalidGrant(m) => GroupHostError::Forbidden(m),
        OAuthError::InvalidRequest(m)
        | OAuthError::InvalidScope(m)
        | OAuthError::UseDpopNonce(m) => GroupHostError::BadRequest(m),
        OAuthError::ServerError(m) => GroupHostError::Internal(m),
    }
}

/// Verifies a group token presented to this host: DPoP-bound (`DPoP`
/// scheme) or an unbound session (`Bearer` scheme). `url` is the request's
/// absolute URL.
pub async fn verify_group_request(
    state: &AppState,
    method: &str,
    url: &str,
    headers: &HeaderMap,
) -> Result<VerifiedGroupCaller> {
    let Some((scheme, token)) = authorization(headers) else {
        return Err(GroupHostError::Unauthorized(
            "a group token is required".into(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("dpop") && !scheme.eq_ignore_ascii_case("bearer") {
        return Err(GroupHostError::Unauthorized(format!(
            "unsupported authorization scheme {scheme}"
        )));
    }
    let proofs = dpop_headers(headers);
    let provider = build_provider(state, &OAuthDeps::default(), false);
    let verified = provider
        .verify_access_token(
            token,
            &DpopRequest {
                method,
                uri: url,
                dpop_headers: &proofs,
                access_token: Some(token),
            },
            now_secs(),
        )
        .await
        .map_err(xrpc_error)?;
    let bound = rsky_oauth::jwt::decode(token)
        .ok()
        .is_some_and(|decoded| decoded.claims.extra.contains_key("cnf"));
    if scheme.eq_ignore_ascii_case("bearer") == bound || (!bound && !proofs.is_empty()) {
        return Err(GroupHostError::OAuth(
            "a DPoP-bound token must use the DPoP scheme, an unbound one Bearer".into(),
        ));
    }
    let Some(actor_did) = verified.actor_did else {
        return Err(GroupHostError::OAuth(
            "the token names no acting member".into(),
        ));
    };
    state
        .auth_store
        .touch_token(&verified.token_id, &rsky_common::now())
        .await?;
    Ok(VerifiedGroupCaller {
        group_did: verified.did,
        actor_did,
        scopes: verified.scopes,
        token_id: Some(verified.token_id),
    })
}

/// The member calling a console method.
pub async fn signed_in(
    state: &AppState,
    deps: &OAuthDeps,
    method: &str,
    headers: &HeaderMap,
    nsid: &str,
) -> Result<String> {
    if let Some(did) = console_login::console_caller(state, method, headers).await? {
        return Ok(did);
    }
    if authorization(headers).is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer")) {
        return verify_pds_service_auth(state, deps.identity(state).as_ref(), headers, nsid).await;
    }
    Err(GroupHostError::Unauthorized("sign in first".into()))
}
