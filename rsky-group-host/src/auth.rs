//! Who is calling: a member, by service auth their own server signed for
//! this host or by a console session; or a member acting as a group, by a
//! group token this host issued.

use crate::error::{GroupHostError, Result};
use crate::oauth::{self, console_login, verify_group_request, VerifiedGroupCaller};
use crate::state::AppState;
use async_trait::async_trait;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use std::convert::Infallible;

/// The method of an XRPC request: its HTTP method and NSID.
#[derive(Debug, Clone)]
pub struct Xrpc {
    pub method: String,
    pub lxm: String,
}

impl Xrpc {
    pub fn new(method: &str, lxm: &str) -> Self {
        Self {
            method: method.to_string(),
            lxm: lxm.to_string(),
        }
    }

    /// The member calling, if the request says who they are; a credential
    /// that does not hold up is an error.
    pub async fn optional_member(
        &self,
        state: &AppState,
        headers: &HeaderMap,
    ) -> Result<Option<String>> {
        optional_member(state, &self.method, headers, &self.lxm).await
    }

    /// The member calling, who must say.
    pub async fn member(&self, state: &AppState, headers: &HeaderMap) -> Result<String> {
        member(state, &self.method, headers, &self.lxm).await
    }

    /// The member acting as a group through a group token.
    pub async fn acting(
        &self,
        state: &AppState,
        headers: &HeaderMap,
    ) -> Result<VerifiedGroupCaller> {
        let url = format!("{}/xrpc/{}", state.config.public_url, self.lxm);
        verify_group_request(state, &self.method, &url, headers).await
    }

    /// The member calling by either their own credentials or a group token;
    /// with a group token, the group it is for.
    pub async fn any(
        &self,
        state: &AppState,
        headers: &HeaderMap,
    ) -> Result<(String, Option<VerifiedGroupCaller>)> {
        if presents_group_token(headers) {
            let caller = self.acting(state, headers).await?;
            return Ok((caller.actor_did.clone(), Some(caller)));
        }
        Ok((self.member(state, headers).await?, None))
    }
}

#[async_trait]
impl<S: Send + Sync> FromRequestParts<S> for Xrpc {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> std::result::Result<Self, Self::Rejection> {
        let path = parts.uri.path();
        Ok(Self::new(
            parts.method.as_str(),
            path.strip_prefix("/xrpc/").unwrap_or(path),
        ))
    }
}

/// The member calling `lxm`, if the request says who they are.
pub async fn optional_member(
    state: &AppState,
    method: &str,
    headers: &HeaderMap,
    lxm: &str,
) -> Result<Option<String>> {
    if oauth::authorization(headers).is_none() {
        return console_login::console_caller(state, method, headers).await;
    }
    oauth::verify_pds_service_auth(state, state.identity.as_ref(), headers, lxm)
        .await
        .map(Some)
}

/// The member calling `lxm`, who must say.
pub async fn member(
    state: &AppState,
    method: &str,
    headers: &HeaderMap,
    lxm: &str,
) -> Result<String> {
    optional_member(state, method, headers, lxm)
        .await?
        .ok_or_else(|| GroupHostError::Unauthorized("service auth is required".into()))
}

/// Whether the request carries a group token rather than a member's own
/// service auth: only this host issues the former, never with a DID as its
/// issuer.
pub fn presents_group_token(headers: &HeaderMap) -> bool {
    match oauth::authorization(headers) {
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("dpop") => true,
        Some((_, token)) => rsky_oauth::jwt::decode(token).is_ok_and(|decoded| {
            !decoded
                .claims
                .iss
                .as_deref()
                .is_some_and(|iss| iss.starts_with("did:"))
        }),
        None => false,
    }
}
