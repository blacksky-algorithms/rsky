use crate::http::AppState;
use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rsky_moderation_core::{DelegatedServiceKind, Did, ModError, Nsid, VerifiedCaller};
use rsky_oauth::service_jwt::verify_service_jwt;
use subtle::ConstantTimeEq;

pub const HEADER_MOD_SERVICE_TOKEN: &str = "x-mod-service-token";
pub const HEADER_MODERATOR_DID: &str = "x-moderator-did";
pub const HEADER_PEER_MOD_DID: &str = "x-peer-mod-did";

fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn is_configured_service_token(state: &AppState, candidate: &str) -> bool {
    let tokens = &state.host.tenant().service_tokens;
    let matches_acorn = tokens
        .acorn_web_token
        .as_deref()
        .is_some_and(|t| ct_eq(t, candidate));
    let matches_peer = tokens
        .appview_peer_mod_token
        .as_deref()
        .is_some_and(|t| ct_eq(t, candidate));
    matches_acorn || matches_peer
}

pub async fn extract_service_auth_caller(
    state: &AppState,
    headers: &HeaderMap,
    expected_lxm: &str,
) -> Result<VerifiedCaller, ModError> {
    let auth = header_str(headers, "authorization")
        .ok_or_else(|| ModError::AuthRequired("missing Authorization header".to_owned()))?;
    let jwt = auth
        .strip_prefix("Bearer ")
        .ok_or_else(|| ModError::AuthRequired("expected Bearer service-auth JWT".to_owned()))?;

    if is_configured_service_token(state, jwt) {
        return Err(ModError::AuthRequired(
            "service token must not be sent in Authorization: Bearer".to_owned(),
        ));
    }

    verify_bearer_service_jwt(state, jwt, Some(expected_lxm)).await
}

pub async fn extract_mod_command_caller(
    state: &AppState,
    headers: &HeaderMap,
    expected_lxm: &str,
) -> Result<VerifiedCaller, ModError> {
    if let Some(svc_token) = header_str(headers, HEADER_MOD_SERVICE_TOKEN) {
        let tokens = &state.host.tenant().service_tokens;
        if tokens
            .acorn_web_token
            .as_deref()
            .is_some_and(|t| ct_eq(t, svc_token))
        {
            let acting_raw = header_str(headers, HEADER_MODERATOR_DID).ok_or_else(|| {
                ModError::AuthRequired("missing X-Moderator-Did header".to_owned())
            })?;
            let acting_did = Did::parse(acting_raw).map_err(|_| {
                ModError::AuthRequired("malformed X-Moderator-Did header".to_owned())
            })?;
            return Ok(VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::AcornWeb,
                acting_did,
            });
        }
        if tokens
            .appview_peer_mod_token
            .as_deref()
            .is_some_and(|t| ct_eq(t, svc_token))
        {
            let acting_raw = header_str(headers, HEADER_PEER_MOD_DID).ok_or_else(|| {
                ModError::AuthRequired("missing X-Peer-Mod-Did header".to_owned())
            })?;
            let acting_did = Did::parse(acting_raw).map_err(|_| {
                ModError::AuthRequired("malformed X-Peer-Mod-Did header".to_owned())
            })?;
            return Ok(VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::AppViewPeerMod,
                acting_did,
            });
        }
        return Err(ModError::AuthRequired(
            "invalid X-Mod-Service-Token".to_owned(),
        ));
    }

    let auth = header_str(headers, "authorization")
        .ok_or_else(|| ModError::AuthRequired("missing credentials".to_owned()))?;

    if let Some(basic_b64) = auth.strip_prefix("Basic ") {
        let expected_pw = state
            .host
            .tenant()
            .service_tokens
            .legacy_basic_admin_password
            .as_deref()
            .ok_or_else(|| ModError::AuthRequired("basic admin auth is disabled".to_owned()))?;
        let decoded = STANDARD
            .decode(basic_b64)
            .map_err(|_| ModError::AuthRequired("malformed Basic auth header".to_owned()))?;
        let decoded_str = String::from_utf8(decoded)
            .map_err(|_| ModError::AuthRequired("malformed Basic auth encoding".to_owned()))?;
        let (_user, pass) = decoded_str
            .split_once(':')
            .ok_or_else(|| ModError::AuthRequired("malformed Basic auth credentials".to_owned()))?;
        if ct_eq(pass, expected_pw) {
            return Ok(VerifiedCaller::LegacyBasicAdmin);
        }
        return Err(ModError::AuthRequired(
            "invalid admin credentials".to_owned(),
        ));
    }

    if let Some(jwt) = auth.strip_prefix("Bearer ") {
        if is_configured_service_token(state, jwt) {
            return Err(ModError::AuthRequired(
                "X-Mod-Service-Token must not be passed in Authorization: Bearer".to_owned(),
            ));
        }
        let lxm_opt = if expected_lxm.is_empty() {
            None
        } else {
            Some(expected_lxm)
        };
        return verify_bearer_service_jwt(state, jwt, lxm_opt).await;
    }

    Err(ModError::AuthRequired(
        "unsupported Authorization scheme".to_owned(),
    ))
}

async fn verify_bearer_service_jwt(
    state: &AppState,
    jwt: &str,
    expected_lxm: Option<&str>,
) -> Result<VerifiedCaller, ModError> {
    let labeler_did = state.host.tenant().labeler_did.as_str();
    let now_secs = state.host.clock().now_unix_secs();

    let payload = verify_service_jwt(
        jwt,
        None,
        expected_lxm,
        now_secs,
        state.key_resolver.as_ref(),
    )
    .await
    .map_err(|e| ModError::AuthRequired(e.to_string()))?;

    let aud_matches =
        payload.aud == labeler_did || payload.aud == format!("{labeler_did}#atproto_labeler");
    if !aud_matches {
        return Err(ModError::AuthRequired(
            "jwt audience does not match labeler DID".to_owned(),
        ));
    }

    let iss_did_part = payload
        .iss
        .split_once('#')
        .map_or(payload.iss.as_str(), |(d, _)| d);
    let did = Did::parse(iss_did_part)
        .map_err(|_| ModError::AuthRequired("invalid jwt iss DID".to_owned()))?;
    let lxm_str = payload
        .lxm
        .or_else(|| expected_lxm.map(ToOwned::to_owned))
        .ok_or_else(|| ModError::AuthRequired("missing jwt lxm".to_owned()))?;
    let lxm =
        Nsid::parse(lxm_str).map_err(|_| ModError::AuthRequired("invalid jwt lxm".to_owned()))?;

    Ok(VerifiedCaller::ServiceAuth { did, lxm })
}
