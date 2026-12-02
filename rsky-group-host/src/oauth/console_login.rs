//! Console sign-in, session, and sign-out.

use super::outbound::Outbound;
use super::provider::{console_jwks, console_key};
use super::{now_secs, OAuthDeps};
use crate::error::{GroupHostError, Result};
use crate::state::AppState;
use crate::store::auth::{iso_from_secs, ConsoleSession};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Extension, Json};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsky_lexicon::org::atgrp::auth::ActorView;
use rsky_oauth::jwk::{EcCurve, Jwk};
use rsky_oauth::types::CLIENT_ASSERTION_TYPE_JWT_BEARER;
use rsky_oauth::{generate_key, generate_pkce, mint_client_assertion, mint_dpop_proof};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const SESSION_COOKIE: &str = "group_host_session";
pub const LOGIN_COOKIE: &str = "group_host_login";
const SESSION_TTL_SECS: u64 = 7 * 24 * 3600;
const LOGIN_TTL_SECS: u64 = 10 * 60;
const CONSOLE_SCOPE: &str = "atproto";

pub fn client_id(state: &AppState) -> String {
    format!("{}/console/client-metadata.json", state.config.public_url)
}

pub fn callback_url(state: &AppState) -> String {
    format!("{}/console/callback", state.config.public_url)
}

pub async fn client_metadata(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "client_id": client_id(&state),
        "client_name": "Group host",
        "client_uri": state.config.public_url,
        "redirect_uris": [callback_url(&state)],
        "scope": CONSOLE_SCOPE,
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ES256",
        "application_type": "web",
        "dpop_bound_access_tokens": true,
        "jwks": console_jwks(&state),
    }))
}

/// A sign-in under way, kept until the browser comes back.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingLogin {
    did: String,
    issuer: String,
    token_endpoint: String,
    revocation_endpoint: Option<String>,
    dpop_key: Jwk,
    dpop_nonce: Option<String>,
    verifier: String,
    back: String,
}

fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(rsky_crypto::utils::random_bytes(32))
}

pub fn hash_secret(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn secure(state: &AppState) -> bool {
    state.config.public_url.starts_with("https://")
}

fn set_cookie(state: &AppState, name: &str, value: &str, max_age: u64) -> HeaderValue {
    let secure = if secure(state) { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
    .expect("cookie values are URL-safe")
}

pub fn cookie_of<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
}

/// Whether a state-changing request came from a page of another origin.
fn cross_origin(state: &AppState, method: &str, headers: &HeaderMap) -> bool {
    if matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return false;
    }
    headers
        .get(header::ORIGIN)
        .and_then(|origin| origin.to_str().ok())
        .is_some_and(|origin| origin.trim_end_matches('/') != state.config.public_url)
}

/// The member the request's console cookie signs in, if any.
pub async fn console_caller(
    state: &AppState,
    method: &str,
    headers: &HeaderMap,
) -> Result<Option<String>> {
    if cross_origin(state, method, headers) {
        return Ok(None);
    }
    let Some(cookie) = cookie_of(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    Ok(state
        .auth_store
        .get_console_session(&hash_secret(cookie), &rsky_common::now())
        .await?
        .map(|session| session.did))
}

/// A path on this host to return to; anything else goes home.
fn back_to(state: &AppState, back: Option<&String>) -> String {
    let home = "/".to_string();
    let Some(back) = back else {
        return home;
    };
    if back.contains('\\') || back.chars().any(|c| c.is_ascii_control()) {
        return home;
    }
    if back.starts_with('/') && !back.starts_with("//") {
        return back.clone();
    }
    let (Ok(to), Ok(ours)) = (
        reqwest::Url::parse(back),
        reqwest::Url::parse(&state.config.public_url),
    ) else {
        return home;
    };
    if to.origin() != ours.origin() {
        return home;
    }
    match to.query() {
        Some(query) => format!("{}?{query}", to.path()),
        None => to.path().to_string(),
    }
}

fn failed(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(json!({"error": "LoginFailed", "message": message})),
    )
        .into_response()
}

/// A failure at the account's server: the details are logged, never echoed.
fn upstream_failed(why: String) -> Response {
    tracing::info!(why, "console sign-in failed upstream");
    failed(
        StatusCode::BAD_GATEWAY,
        "the account's server could not complete the sign-in",
    )
}

/// The authorization server metadata for the account served by `pds`.
async fn authorization_server(
    outbound: &Outbound,
    pds: &str,
) -> std::result::Result<Value, String> {
    let pds = pds.trim_end_matches('/');
    let resource = outbound
        .get_json(&format!("{pds}/.well-known/oauth-protected-resource"))
        .await?;
    let Some(issuer) = resource["authorization_servers"][0].as_str() else {
        return Err(format!("{pds} names no authorization server"));
    };
    let issuer = issuer.trim_end_matches('/');
    outbound.check_url(issuer)?;
    let metadata = outbound
        .get_json(&format!("{issuer}/.well-known/oauth-authorization-server"))
        .await?;
    if metadata["issuer"].as_str() != Some(issuer) {
        return Err(format!("{issuer} describes another issuer"));
    }
    for endpoint in [
        "pushed_authorization_request_endpoint",
        "authorization_endpoint",
        "token_endpoint",
    ] {
        outbound.check_url(metadata[endpoint].as_str().unwrap_or_default())?;
    }
    if let Some(revocation) = metadata["revocation_endpoint"].as_str() {
        outbound.check_url(revocation)?;
    }
    Ok(metadata)
}

/// POSTs `form` as the console client, answering one DPoP nonce challenge.
async fn client_post(
    state: &AppState,
    outbound: &Outbound,
    url: &str,
    issuer: &str,
    dpop_key: &Jwk,
    nonce: &mut Option<String>,
    form: &[(&str, &str)],
) -> std::result::Result<Value, String> {
    let client = client_id(state);
    let key = console_key(state);
    for attempt in 0..2 {
        let now = now_secs();
        let assertion =
            mint_client_assertion(&key, &client, issuer, now).map_err(|e| e.to_string())?;
        let proof = mint_dpop_proof(dpop_key, "POST", url, now, None, nonce.as_deref())
            .map_err(|e| e.to_string())?;
        let mut body: Vec<(&str, &str)> = form.to_vec();
        body.extend([
            ("client_id", client.as_str()),
            ("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER),
            ("client_assertion", assertion.as_str()),
        ]);
        let answer = outbound.post_form(url, &proof, &body).await?;
        if answer.dpop_nonce.is_some() {
            nonce.clone_from(&answer.dpop_nonce);
        }
        if answer.status.is_success() {
            return Ok(answer.body);
        }
        if attempt == 0 && answer.body["error"] == "use_dpop_nonce" && nonce.is_some() {
            continue;
        }
        return Err(format!(
            "{url} answered {}: {}",
            answer.status, answer.body["error"]
        ));
    }
    Err(format!("{url} kept asking for a new DPoP nonce"))
}

pub async fn login(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response> {
    let Some(handle) = q.get("handle").map(|h| h.trim().trim_start_matches('@')) else {
        return Ok(failed(StatusCode::BAD_REQUEST, "say who you are"));
    };
    let identity = state.identity.clone();
    let did = if handle.starts_with("did:") {
        Some(handle.to_string())
    } else {
        identity.resolve_handle(handle).await?
    };
    let Some(did) = did else {
        return Ok(failed(StatusCode::BAD_REQUEST, "unknown account"));
    };
    let Some(pds) = identity.resolve_did(&did).await?.and_then(|id| id.pds) else {
        return Ok(failed(
            StatusCode::BAD_REQUEST,
            "the account names no server",
        ));
    };
    let outbound = deps.outbound();
    let server = match authorization_server(&outbound, &pds).await {
        Ok(server) => server,
        Err(why) => return Ok(upstream_failed(why)),
    };
    let text = |key: &str| server[key].as_str().unwrap_or_default().to_string();
    let issuer = text("issuer");
    let dpop_key =
        generate_key(EcCurve::P256).map_err(|e| GroupHostError::Internal(e.to_string()))?;
    let (verifier, challenge) = generate_pkce();
    let login_state = random_token();
    let callback = callback_url(&state);
    let mut nonce = None;
    let pushed = client_post(
        &state,
        &outbound,
        &text("pushed_authorization_request_endpoint"),
        &issuer,
        &dpop_key,
        &mut nonce,
        &[
            ("response_type", "code"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("redirect_uri", &callback),
            ("scope", CONSOLE_SCOPE),
            ("state", &login_state),
            ("login_hint", handle),
        ],
    )
    .await;
    let pushed = match pushed {
        Ok(pushed) => pushed,
        Err(why) => return Ok(upstream_failed(why)),
    };
    let Some(request_uri) = pushed["request_uri"].as_str() else {
        return Ok(upstream_failed(format!("{issuer} gave no request_uri")));
    };
    let mut to = outbound
        .check_url(&text("authorization_endpoint"))
        .expect("checked with the server metadata");
    to.query_pairs_mut()
        .append_pair("client_id", &client_id(&state))
        .append_pair("request_uri", request_uri);
    let pending = PendingLogin {
        did,
        issuer: issuer.clone(),
        token_endpoint: text("token_endpoint"),
        revocation_endpoint: server["revocation_endpoint"].as_str().map(String::from),
        dpop_key,
        dpop_nonce: nonce,
        verifier,
        back: back_to(&state, q.get("back")),
    };
    let data = serde_json::to_value(&pending)
        .map_err(|e| GroupHostError::Internal(format!("encoding sign-in: {e}")))?;
    state
        .auth_store
        .put_pending_login(
            &hash_secret(&login_state),
            &data,
            &iso_from_secs(now_secs() + LOGIN_TTL_SECS),
        )
        .await?;
    let mut response = Redirect::to(to.as_str()).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        set_cookie(&state, LOGIN_COOKIE, &login_state, LOGIN_TTL_SECS),
    );
    Ok(response)
}

pub async fn callback(
    State(state): State<AppState>,
    Extension(deps): Extension<OAuthDeps>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response> {
    let login_state = q.get("state").map(String::as_str).unwrap_or_default();
    let ours = !login_state.is_empty() && cookie_of(&headers, LOGIN_COOKIE) == Some(login_state);
    let pending = match ours {
        true => {
            state
                .auth_store
                .take_pending_login(&hash_secret(login_state), &rsky_common::now())
                .await?
        }
        false => None,
    };
    let Some(pending) = pending else {
        return Ok(failed(
            StatusCode::BAD_REQUEST,
            "this browser did not start that sign-in, or it took too long",
        ));
    };
    let mut p: PendingLogin = serde_json::from_value(pending)
        .map_err(|e| GroupHostError::Internal(format!("decoding sign-in: {e}")))?;
    if q.get("iss") != Some(&p.issuer) {
        return Ok(failed(
            StatusCode::BAD_REQUEST,
            "the answer came from another server, or did not say which",
        ));
    }
    let Some(code) = q.get("code") else {
        tracing::info!(did = %p.did, error = ?q.get("error"), "console sign-in refused");
        return Ok(failed(StatusCode::FORBIDDEN, "the sign-in was refused"));
    };
    let outbound = deps.outbound();
    let callback = callback_url(&state);
    let tokens = client_post(
        &state,
        &outbound,
        &p.token_endpoint,
        &p.issuer,
        &p.dpop_key,
        &mut p.dpop_nonce,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &callback),
            ("code_verifier", &p.verifier),
        ],
    )
    .await;
    let tokens = match tokens {
        Ok(tokens) => tokens,
        Err(why) => return Ok(upstream_failed(why)),
    };
    let sub = tokens["sub"].as_str().unwrap_or_default();
    let granted = tokens["access_token"].as_str();
    if let (Some(url), Some(token)) = (&p.revocation_endpoint, granted) {
        let revoked = client_post(
            &state,
            &outbound,
            url,
            &p.issuer,
            &p.dpop_key,
            &mut p.dpop_nonce,
            &[("token", token)],
        )
        .await;
        if let Err(why) = revoked {
            tracing::warn!(did = %p.did, why, "could not revoke the console grant");
        }
    }
    if sub != p.did {
        tracing::info!(did = %p.did, sub, "console sign-in named another account");
        return Ok(failed(
            StatusCode::FORBIDDEN,
            "signed in as another account",
        ));
    }
    let session = random_token();
    let now = now_secs();
    state
        .auth_store
        .put_console_session(ConsoleSession {
            id_hash: hash_secret(&session),
            did: p.did.clone(),
            created_at: iso_from_secs(now),
            expires_at: iso_from_secs(now + SESSION_TTL_SECS),
        })
        .await?;
    tracing::info!(did = %p.did, "signed in to the console");
    let mut response = Redirect::to(&p.back).into_response();
    let set = response.headers_mut();
    set.append(
        header::SET_COOKIE,
        set_cookie(&state, SESSION_COOKIE, &session, SESSION_TTL_SECS),
    );
    set.append(header::SET_COOKIE, set_cookie(&state, LOGIN_COOKIE, "", 0));
    Ok(response)
}

/// Signs this browser out.
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response> {
    if cross_origin(&state, "POST", &headers) {
        return Err(GroupHostError::Forbidden(
            "sign-out must come from this host".into(),
        ));
    }
    if let Some(cookie) = cookie_of(&headers, SESSION_COOKIE) {
        state
            .auth_store
            .delete_console_session(&hash_secret(cookie))
            .await?;
    }
    let mut response = Redirect::to("/").into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        set_cookie(&state, SESSION_COOKIE, "", 0),
    );
    Ok(response)
}

/// Who this browser is signed in as.
pub async fn session(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<ActorView>> {
    match console_caller(&state, "GET", &headers).await? {
        Some(did) => Ok(Json(ActorView {
            did,
            ..Default::default()
        })),
        None => Err(GroupHostError::Unauthorized("not signed in".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GroupHostConfig;

    #[test]
    fn back_to_stays_on_this_host() {
        let state = AppState::new_sqlite(GroupHostConfig::for_test("groups.test")).unwrap();
        let back = |v: &str| back_to(&state, Some(&v.to_string()));
        for evil in [
            "//evil.com",
            "/\\evil.com",
            "\\evil.com",
            "/ok\\..\\x",
            "https://evil.com/x",
            "https://groups.test.evil.com/x",
            "http://groups.test/x",
            "/a\tb",
            "/a\nb",
            "javascript:alert(1)",
            "evil.com",
            "",
        ] {
            assert_eq!(back(evil), "/", "{evil:?}");
        }
        assert_eq!(back("/groups?tab=1"), "/groups?tab=1");
        assert_eq!(back("https://groups.test/groups?x=1"), "/groups?x=1");
        assert_eq!(back("https://groups.test"), "/");
        assert_eq!(back_to(&state, None), "/");
    }
}
