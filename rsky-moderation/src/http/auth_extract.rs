use crate::http::{ApiError, AppState};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rsky_moderation_core::{DelegatedServiceKind, Did, ModError, Nsid, VerifiedCaller};
use rsky_oauth::service_jwt::verify_service_jwt_with_audiences;
use subtle::ConstantTimeEq;

/// Typed extractor for the caller injected by `TypedRouter` auth middleware.
#[derive(Debug, Clone)]
pub struct Caller(pub VerifiedCaller);

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<VerifiedCaller>()
            .cloned()
            .map(Self)
            .ok_or_else(|| {
                ApiError(ModError::AuthRequired(
                    "missing authenticated caller".to_owned(),
                ))
            })
    }
}

pub const HEADER_MOD_SERVICE_TOKEN: &str = "x-mod-service-token";
pub const HEADER_MODERATOR_DID: &str = "x-moderator-did";
pub const HEADER_PEER_MOD_DID: &str = "x-peer-mod-did";

fn ct_eq_non_empty(configured: &str, candidate: &str) -> bool {
    if configured.is_empty() || candidate.is_empty() {
        return false;
    }
    configured.as_bytes().ct_eq(candidate.as_bytes()).into()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn is_configured_service_token(state: &AppState, candidate: &str) -> bool {
    let tokens = &state.host.tenant().service_tokens;
    let matches_mod_app = tokens
        .moderator_app_token
        .as_deref()
        .is_some_and(|t| ct_eq_non_empty(t, candidate));
    let matches_peer = tokens
        .peer_moderator_token
        .as_deref()
        .is_some_and(|t| ct_eq_non_empty(t, candidate));
    matches_mod_app || matches_peer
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

    verify_bearer_service_jwt(state, jwt, expected_lxm).await
}

pub async fn extract_mod_command_caller(
    state: &AppState,
    headers: &HeaderMap,
    expected_lxm: &str,
) -> Result<VerifiedCaller, ModError> {
    if let Some(svc_token) = header_str(headers, HEADER_MOD_SERVICE_TOKEN) {
        let tokens = &state.host.tenant().service_tokens;
        if tokens
            .moderator_app_token
            .as_deref()
            .is_some_and(|t| ct_eq_non_empty(t, svc_token))
        {
            let acting_raw = header_str(headers, HEADER_MODERATOR_DID).ok_or_else(|| {
                ModError::AuthRequired("missing X-Moderator-Did header".to_owned())
            })?;
            let acting_did = Did::parse(acting_raw).map_err(|_| {
                ModError::AuthRequired("malformed X-Moderator-Did header".to_owned())
            })?;
            return Ok(VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::ModeratorApp,
                acting_did,
            });
        }
        if tokens
            .peer_moderator_token
            .as_deref()
            .is_some_and(|t| ct_eq_non_empty(t, svc_token))
        {
            let acting_raw = header_str(headers, HEADER_PEER_MOD_DID).ok_or_else(|| {
                ModError::AuthRequired("missing X-Peer-Mod-Did header".to_owned())
            })?;
            let acting_did = Did::parse(acting_raw).map_err(|_| {
                ModError::AuthRequired("malformed X-Peer-Mod-Did header".to_owned())
            })?;
            return Ok(VerifiedCaller::DelegatedService {
                service: DelegatedServiceKind::PeerModerator,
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
            .filter(|p| !p.is_empty())
            .ok_or_else(|| ModError::AuthRequired("basic admin auth is disabled".to_owned()))?;
        let decoded = STANDARD
            .decode(basic_b64)
            .map_err(|_| ModError::AuthRequired("malformed Basic auth header".to_owned()))?;
        let decoded_str = String::from_utf8(decoded)
            .map_err(|_| ModError::AuthRequired("malformed Basic auth encoding".to_owned()))?;
        let (user, pass) = decoded_str
            .split_once(':')
            .ok_or_else(|| ModError::AuthRequired("malformed Basic auth credentials".to_owned()))?;
        if user == "admin" && ct_eq_non_empty(expected_pw, pass) {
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
        return verify_bearer_service_jwt(state, jwt, expected_lxm).await;
    }

    Err(ModError::AuthRequired(
        "unsupported Authorization scheme".to_owned(),
    ))
}

async fn verify_bearer_service_jwt(
    state: &AppState,
    jwt: &str,
    expected_lxm: &str,
) -> Result<VerifiedCaller, ModError> {
    if expected_lxm.trim().is_empty() {
        return Err(ModError::AuthRequired("missing expected lxm".to_owned()));
    }
    let labeler_did = state.host.tenant().labeler_did.as_str();
    let labeler_service_aud = format!("{labeler_did}#atproto_labeler");
    let allowed_auds = [labeler_did, labeler_service_aud.as_str()];
    let now_secs = state.host.clock().now_unix_secs();

    let payload = verify_service_jwt_with_audiences(
        jwt,
        Some(&allowed_auds),
        Some(expected_lxm),
        now_secs,
        state.key_resolver.as_ref(),
    )
    .await
    .map_err(|e| match e {
        rsky_oauth::service_jwt::ServiceJwtError::KeyResolution(ref msg) => {
            tracing::warn!(error = %msg, "service JWT signing key resolution failed");
            ModError::AuthRequired("unable to verify service JWT signing key".to_owned())
        }
        other => ModError::AuthRequired(other.to_string()),
    })?;

    let iss_did_part = payload
        .iss
        .split_once('#')
        .map_or(payload.iss.as_str(), |(d, _)| d);
    let did = Did::parse(iss_did_part)
        .map_err(|_| ModError::AuthRequired("invalid jwt iss DID".to_owned()))?;
    let lxm_str = payload
        .lxm
        .ok_or_else(|| ModError::AuthRequired("missing jwt lxm".to_owned()))?;
    let lxm =
        Nsid::parse(lxm_str).map_err(|_| ModError::AuthRequired("invalid jwt lxm".to_owned()))?;

    Ok(VerifiedCaller::ServiceAuth { did, lxm })
}
