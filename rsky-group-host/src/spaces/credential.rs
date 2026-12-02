//! Space credentials a group issues as its spaces' authority, and their
//! use on reads: bound to a P-256 key the request is signed with.

use super::Hosted;
use crate::lifecycle::{random_token, ApiError, ApiResult, HostKey};
use crate::state::AppState;
use axum::http::{header, HeaderMap, StatusCode};
use rsky_space::credential::{self, JwtHeader, SpaceClaims, CREDENTIAL_TTL_SECS, CREDENTIAL_TYP};
use rsky_space::http_signature::{self, SignedRequest, AUDIENCE_HEADER};

pub const REVOKED_JOB: &str = "revoked_credential";

fn unauthorized(code: &str, message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, code, message)
}

pub fn now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// A credential for `space`, bound to `credential_key` (a P-256 did:key).
pub fn issue(space: &Hosted, credential_key: &str) -> ApiResult<String> {
    let cnf = credential::Confirmation::kid(credential_key)
        .map_err(|_| ApiError::bad("InvalidRequest", "credentialKey is a P-256 did:key"))?;
    let key = HostKey::from_bytes(&space.group.signing_key)?;
    let iat = now();
    let claims = SpaceClaims {
        iss: space.did().to_string(),
        sub: space.uri(),
        aud: None,
        iat,
        exp: iat + CREDENTIAL_TTL_SECS,
        jti: random_token(),
        cnf: Some(cnf),
    };
    let head = JwtHeader {
        typ: CREDENTIAL_TYP.to_string(),
        alg: rsky_crypto::constants::SECP256K1_JWT_ALG.to_string(),
        kid: Some("#atproto".to_string()),
    };
    credential::encode(&head, &claims, |input| Ok::<_, String>(key.sign(input))).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            e.to_string(),
        )
    })
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

/// Whether the request presents a credential for `space` reading `repo`,
/// checked whole: issued by the group, unexpired, unrevoked, and the
/// request signed by the key it is bound to. `None` when it presents none.
pub async fn presented(
    state: &AppState,
    space: &Hosted,
    headers: &HeaderMap,
    repo: &str,
) -> ApiResult<bool> {
    let authorization = text(headers, header::AUTHORIZATION.as_str());
    let Some(jwt) = http_signature::credential_from_authorization(authorization) else {
        return Ok(false);
    };
    if headers.contains_key("accept-signature") {
        return Err(ApiError::bad(
            "InvalidSpaceMac",
            "this host does not sign its answers with a MAC",
        ));
    }
    let decoded =
        credential::decode(jwt).map_err(|e| unauthorized("InvalidCredential", e.to_string()))?;
    if decoded.claims.sub != space.uri() {
        return Err(ApiError::bad(
            "InvalidCredential",
            "the space credential is not for this space",
        ));
    }
    let key = HostKey::from_bytes(&space.group.signing_key)?.did_key();
    let binding =
        credential::verify_space_credential_binding(jwt, &space.uri(), space.did(), &key, now())
            .map_err(|e| unauthorized("InvalidCredential", e.to_string()))?;
    let kid = binding
        .kid
        .ok_or_else(|| unauthorized("InvalidCredential", "the credential is not bound to a key"))?;
    let revoked = state
        .lifecycle_store
        .get_job(&format!("{REVOKED_JOB}:{}", decoded.claims.jti))
        .await?
        .is_some();
    if revoked {
        return Err(unauthorized(
            "CredentialRevoked",
            "space credential has been revoked",
        ));
    }
    let request = SignedRequest {
        authorization,
        audience: text(headers, AUDIENCE_HEADER),
        signature_input: text(headers, http_signature::SIGNATURE_INPUT_HEADER),
        signature: text(headers, http_signature::SIGNATURE_HEADER),
    };
    http_signature::verify_credential_use(&request, &kid)
        .map_err(|e| unauthorized("BadSpaceSignature", e.to_string()))?;
    if request.audience != repo {
        return Err(unauthorized(
            "BadSpaceAudience",
            "the space audience is not the repo asked for",
        ));
    }
    Ok(true)
}
