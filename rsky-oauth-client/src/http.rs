use crate::error::OAuthClientError;
use crate::store::DpopNonceStore;
use crate::types::{Clock, DpopHttpRequest, DpopResponse, DpopSigner};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::StatusCode;
use rsky_identity::safe_fetch::{FetchError, SafeClient};
use rsky_oauth::jwk::Jwk;
use rsky_oauth::types::CLIENT_ASSERTION_TYPE_JWT_BEARER;
use rsky_oauth::{mint_client_assertion, mint_dpop_proof, normalize_htu};
use serde::Deserialize;
use std::fmt;
use url::Url;

pub(crate) const MAX_OAUTH_BODY_BYTES: usize = 1 << 20;
pub(crate) const DEFAULT_MAX_RESOURCE_BODY_BYTES: usize = 10 << 20;
const DPOP_HEADER: &str = "DPoP";
const DPOP_NONCE_HEADER: &str = "dpop-nonce";
const USE_DPOP_NONCE_ERROR: &str = "use_dpop_nonce";

#[derive(Clone)]
pub(crate) struct FormAnswer {
    pub status: StatusCode,
    pub dpop_nonce: Option<String>,
    pub body: Vec<u8>,
}

impl fmt::Debug for FormAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormAnswer")
            .field("status", &self.status)
            .field("dpop_nonce", &self.dpop_nonce)
            .field("body_len", &self.body.len())
            .finish()
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthErrorBody {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

pub(crate) fn extract_dpop_nonce(headers: &HeaderMap) -> Option<String> {
    headers
        .get(DPOP_NONCE_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) fn parse_oauth_error(body: &[u8]) -> (Option<String>, Option<String>) {
    serde_json::from_slice::<OAuthErrorBody>(body)
        .map(|parsed| (parsed.error, parsed.error_description))
        .unwrap_or((None, None))
}

fn is_as_use_dpop_nonce(answer: &FormAnswer) -> bool {
    if answer.status != StatusCode::BAD_REQUEST {
        return false;
    }
    let (error, _) = parse_oauth_error(&answer.body);
    error.as_deref() == Some(USE_DPOP_NONCE_ERROR)
}

pub(crate) fn is_rs_use_dpop_nonce(headers: &HeaderMap) -> bool {
    headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(www_auth_has_use_dpop_nonce)
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn read_token<'a>(header: &'a str, pos: &mut usize) -> &'a str {
    let bytes = header.as_bytes();
    let start = *pos;
    while *pos < bytes.len() && is_tchar(bytes[*pos]) {
        *pos += 1;
    }
    &header[start..*pos]
}

fn read_quoted_string(header: &str, pos: &mut usize) -> String {
    let bytes = header.as_bytes();
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let ch = header[*pos..].chars().next().unwrap();
        *pos += ch.len_utf8();
        if ch == '\\' {
            if let Some(escaped) = header[*pos..].chars().next() {
                *pos += escaped.len_utf8();
                out.push(escaped);
            }
        } else if ch == '"' {
            break;
        } else {
            out.push(ch);
        }
    }
    out
}

fn www_auth_has_use_dpop_nonce(header: &str) -> bool {
    let bytes = header.as_bytes();
    let mut pos = 0;
    let mut in_dpop = false;

    while pos < bytes.len() {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let token = read_token(header, &mut pos);
        if token.is_empty() {
            pos += header[pos..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        skip_ws(bytes, &mut pos);
        if pos < bytes.len() && bytes[pos] == b'=' {
            pos += 1;
            skip_ws(bytes, &mut pos);
            let value = if pos < bytes.len() && bytes[pos] == b'"' {
                read_quoted_string(header, &mut pos)
            } else {
                read_token(header, &mut pos).to_string()
            };
            if in_dpop && token.eq_ignore_ascii_case("error") && value == USE_DPOP_NONCE_ERROR {
                return true;
            }
        } else {
            in_dpop = token.eq_ignore_ascii_case("dpop") && pos < bytes.len() && bytes[pos] != b',';
        }
    }
    false
}

pub(crate) async fn post_form(
    safe_client: &SafeClient,
    url: &Url,
    dpop_proof: &str,
    form: &[(&str, &str)],
) -> Result<FormAnswer, OAuthClientError> {
    safe_client.check(url)?;
    let response = safe_client
        .transport()
        .post(url.clone())
        .header(DPOP_HEADER, dpop_proof)
        .form(form)
        .send()
        .await
        .map_err(FetchError::Transport)?;
    let dpop_nonce = extract_dpop_nonce(response.headers());
    let (status, body) = SafeClient::read_bounded(response, MAX_OAUTH_BODY_BYTES).await?;
    Ok(FormAnswer {
        status,
        dpop_nonce,
        body,
    })
}

pub(crate) struct ClientPostParams<'a> {
    pub client_id: &'a str,
    pub signing_key: &'a Jwk,
    pub url: &'a str,
    pub issuer: &'a str,
    pub dpop: DpopSigner<'a>,
    pub form: &'a [(&'a str, &'a str)],
}

async fn post_authenticated_once(
    safe_client: &SafeClient,
    clock: &dyn Clock,
    parsed_url: &Url,
    params: &ClientPostParams<'_>,
    dpop_proof: &str,
) -> Result<FormAnswer, OAuthClientError> {
    // Fresh jti per attempt, including DPoP nonce retries.
    let assertion = mint_client_assertion(
        params.signing_key,
        params.client_id,
        params.issuer,
        clock.now(),
    )?;
    let mut body: Vec<(&str, &str)> = Vec::with_capacity(params.form.len() + 3);
    body.extend_from_slice(params.form);
    body.extend([
        ("client_id", params.client_id),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE_JWT_BEARER),
        ("client_assertion", assertion.as_str()),
    ]);
    post_form(safe_client, parsed_url, dpop_proof, &body).await
}

fn initial_dpop_proof(
    signer: DpopSigner<'_>,
    htm: &str,
    htu: &str,
    clock: &dyn Clock,
    access_token: Option<&str>,
    nonce: Option<&str>,
) -> Result<String, OAuthClientError> {
    match signer {
        DpopSigner::PreSigned(proof) => Ok(proof.to_string()),
        DpopSigner::Key(key) => Ok(mint_dpop_proof(
            key,
            htm,
            htu,
            clock.now(),
            access_token,
            nonce,
        )?),
    }
}

#[derive(Debug)]
pub(crate) struct DpopPostOutcome {
    pub answer: FormAnswer,
    pub effective_nonce: Option<String>,
}

async fn resolve_dpop_nonce(
    nonce_store: &dyn DpopNonceStore,
    origin: &str,
    explicit: Option<&str>,
) -> Option<String> {
    if let Some(nonce) = explicit {
        return Some(nonce.to_string());
    }
    match nonce_store.get(origin).await {
        Ok(nonce) => nonce,
        Err(err) => {
            tracing::warn!(origin = %origin, error = %err, "DPoP nonce cache read failed");
            None
        }
    }
}

async fn store_dpop_nonce(nonce_store: &dyn DpopNonceStore, origin: &str, nonce: Option<&str>) {
    if let Some(nonce) = nonce {
        if let Err(err) = nonce_store.set(origin, nonce).await {
            tracing::warn!(origin = %origin, error = %err, "DPoP nonce cache write failed");
        }
    }
}

pub(crate) async fn dpop_client_post(
    safe_client: &SafeClient,
    clock: &dyn Clock,
    nonce_store: &dyn DpopNonceStore,
    params: ClientPostParams<'_>,
    explicit_nonce: Option<&str>,
) -> Result<DpopPostOutcome, OAuthClientError> {
    let parsed_url = safe_client.checked(params.url)?;
    let origin = parsed_url.origin().ascii_serialization();
    let initial_nonce = resolve_dpop_nonce(nonce_store, &origin, explicit_nonce).await;
    let htu = normalize_htu(&parsed_url);
    let proof = initial_dpop_proof(
        params.dpop,
        "POST",
        &htu,
        clock,
        None,
        initial_nonce.as_deref(),
    )?;
    let answer = post_authenticated_once(safe_client, clock, &parsed_url, &params, &proof).await?;
    let mut server_nonce = answer.dpop_nonce.clone();
    if !is_as_use_dpop_nonce(&answer) {
        store_dpop_nonce(nonce_store, &origin, server_nonce.as_deref()).await;
        return Ok(DpopPostOutcome {
            answer,
            effective_nonce: server_nonce.or(initial_nonce),
        });
    }
    let Some(fresh_nonce) = answer.dpop_nonce.as_deref() else {
        return Err(OAuthClientError::InvalidResponse(
            "authorization server returned use_dpop_nonce without DPoP-Nonce header".to_string(),
        ));
    };
    match params.dpop {
        DpopSigner::PreSigned(_) => {
            store_dpop_nonce(nonce_store, &origin, server_nonce.as_deref()).await;
            Err(OAuthClientError::UseDpopNonce {
                nonce: fresh_nonce.to_string(),
            })
        }
        DpopSigner::Key(dpop_key) => {
            if initial_nonce.as_deref() == Some(fresh_nonce) {
                store_dpop_nonce(nonce_store, &origin, server_nonce.as_deref()).await;
                return Ok(DpopPostOutcome {
                    answer,
                    effective_nonce: server_nonce.or(initial_nonce),
                });
            }
            tracing::debug!(url = %htu, "retrying OAuth POST with fresh DPoP nonce");
            let retry_proof =
                mint_dpop_proof(dpop_key, "POST", &htu, clock.now(), None, Some(fresh_nonce))?;
            let retry_answer =
                post_authenticated_once(safe_client, clock, &parsed_url, &params, &retry_proof)
                    .await?;
            if retry_answer.dpop_nonce.is_some() {
                server_nonce.clone_from(&retry_answer.dpop_nonce);
            }
            store_dpop_nonce(nonce_store, &origin, server_nonce.as_deref()).await;
            if is_as_use_dpop_nonce(&retry_answer) && retry_answer.dpop_nonce.is_none() {
                return Err(OAuthClientError::InvalidResponse(
                    "authorization server returned use_dpop_nonce without DPoP-Nonce header"
                        .to_string(),
                ));
            }
            Ok(DpopPostOutcome {
                answer: retry_answer,
                effective_nonce: server_nonce.or(initial_nonce),
            })
        }
    }
}

async fn send_resource_once(
    safe_client: &SafeClient,
    parsed_url: &Url,
    request: &DpopHttpRequest<'_>,
    dpop_proof: &str,
) -> Result<reqwest::Response, OAuthClientError> {
    let mut headers = request.headers.clone().unwrap_or_default();
    let auth_value = HeaderValue::from_str(&format!("DPoP {}", request.access_token))
        .map_err(|_| OAuthClientError::Config("invalid access token header value".to_string()))?;
    let dpop_value = HeaderValue::from_str(dpop_proof)
        .map_err(|_| OAuthClientError::Config("invalid DPoP proof header value".to_string()))?;
    // Overwrite any caller-supplied Authorization/DPoP entries so duplicate headers are never sent.
    headers.insert(AUTHORIZATION, auth_value);
    headers.insert(HeaderName::from_static("dpop"), dpop_value);

    let mut builder = safe_client
        .transport()
        .request(request.method.clone(), parsed_url.clone())
        .headers(headers);
    if let Some(body) = &request.body {
        builder = builder.body(body.clone());
    }
    builder
        .send()
        .await
        .map_err(|err| OAuthClientError::Fetch(FetchError::Transport(err)))
}

async fn read_dpop_response(
    response: reqwest::Response,
    fallback_nonce: Option<String>,
    attempt_nonce: Option<String>,
    max_bytes: usize,
) -> Result<(DpopResponse, Option<String>), OAuthClientError> {
    let headers = response.headers().clone();
    let header_nonce = extract_dpop_nonce(&headers);
    let server_nonce = header_nonce.clone().or(attempt_nonce);
    // Some resource servers omit DPoP-Nonce on 2xx responses when the nonce has not rotated.
    let dpop_nonce = header_nonce.or(fallback_nonce);
    let (status, body) = SafeClient::read_bounded(response, max_bytes).await?;
    Ok((
        DpopResponse {
            status,
            headers,
            body,
            dpop_nonce,
        },
        server_nonce,
    ))
}

pub(crate) async fn send_dpop_request(
    safe_client: &SafeClient,
    clock: &dyn Clock,
    nonce_store: &dyn DpopNonceStore,
    mut request: DpopHttpRequest<'_>,
) -> Result<DpopResponse, OAuthClientError> {
    let parsed_url = safe_client.checked(request.url)?;
    let origin = parsed_url.origin().ascii_serialization();
    let cached_nonce = if request.dpop_nonce.is_none() {
        resolve_dpop_nonce(nonce_store, &origin, None).await
    } else {
        None
    };
    if let Some(nonce) = cached_nonce.as_deref() {
        request.dpop_nonce = Some(nonce);
    }
    let htu = normalize_htu(&parsed_url);
    let htm = request.method.as_str();
    let max_bytes = request
        .max_response_bytes
        .unwrap_or(DEFAULT_MAX_RESOURCE_BODY_BYTES);

    let proof = initial_dpop_proof(
        request.dpop,
        htm,
        &htu,
        clock,
        Some(request.access_token),
        request.dpop_nonce,
    )?;
    let response = send_resource_once(safe_client, &parsed_url, &request, &proof).await?;
    let nonce = extract_dpop_nonce(response.headers());
    let is_nonce_challenge =
        response.status() == StatusCode::UNAUTHORIZED && is_rs_use_dpop_nonce(response.headers());

    if let (true, Some(fresh_nonce)) = (is_nonce_challenge, nonce) {
        match request.dpop {
            DpopSigner::PreSigned(_) => {
                store_dpop_nonce(nonce_store, &origin, Some(&fresh_nonce)).await;
                return Err(OAuthClientError::UseDpopNonce { nonce: fresh_nonce });
            }
            DpopSigner::Key(dpop_key) => {
                if request.dpop_nonce == Some(fresh_nonce.as_str()) {
                    let (resp, server_nonce) = read_dpop_response(
                        response,
                        Some(fresh_nonce.clone()),
                        Some(fresh_nonce),
                        max_bytes,
                    )
                    .await?;
                    store_dpop_nonce(nonce_store, &origin, server_nonce.as_deref()).await;
                    return Ok(resp);
                }
                tracing::debug!(
                    url = %htu,
                    "retrying DPoP resource request with fresh DPoP nonce"
                );
                drop(response);
                let retry_proof = mint_dpop_proof(
                    dpop_key,
                    htm,
                    &htu,
                    clock.now(),
                    Some(request.access_token),
                    Some(&fresh_nonce),
                )
                .expect("DPoP key already signed initial proof");
                let retry_response =
                    send_resource_once(safe_client, &parsed_url, &request, &retry_proof).await?;
                let (resp, server_nonce) = read_dpop_response(
                    retry_response,
                    Some(fresh_nonce.clone()),
                    Some(fresh_nonce),
                    max_bytes,
                )
                .await?;
                store_dpop_nonce(nonce_store, &origin, server_nonce.as_deref()).await;
                return Ok(resp);
            }
        }
    }
    let (resp, server_nonce) = read_dpop_response(
        response,
        request.dpop_nonce.map(ToOwned::to_owned),
        None,
        max_bytes,
    )
    .await?;
    store_dpop_nonce(nonce_store, &origin, server_nonce.as_deref()).await;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryDpopNonceStore;
    use crate::test_support::{
        test_key, FixedClock, MockResponse, MockServer, FIXED_NOW, TEST_CLIENT_ID,
    };
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use reqwest::Method;
    use rsky_identity::safe_fetch::NetworkPolicy;
    use rsky_oauth::jwt;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn permissive_client() -> SafeClient {
        SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn normalize_htu_strips_query_fragment_and_default_ports() {
        let cases = [
            (
                "https://PDS.Example.COM:443/xrpc/com.atproto.repo.getRecord?repo=did:plc:1#frag",
                "https://pds.example.com/xrpc/com.atproto.repo.getRecord",
            ),
            (
                "https://pds.example.com:8443/oauth/token?a=1#b",
                "https://pds.example.com:8443/oauth/token",
            ),
            (
                "http://127.0.0.1:80/oauth/par?x=1",
                "http://127.0.0.1/oauth/par",
            ),
            (
                "http://127.0.0.1:9999/xrpc/test#section",
                "http://127.0.0.1:9999/xrpc/test",
            ),
        ];
        for (raw, expected) in cases {
            let parsed = Url::parse(raw).unwrap();
            assert_eq!(normalize_htu(&parsed), expected);
        }
    }

    #[test]
    fn rs_www_authenticate_rfc9110_challenge_parsing() {
        let check = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for v in values {
                headers.append(WWW_AUTHENTICATE, HeaderValue::from_str(v).unwrap());
            }
            is_rs_use_dpop_nonce(&headers)
        };
        assert!(check(&[r#"DPoP error="use_dpop_nonce""#]));
        assert!(check(&[r#"DPoP error=use_dpop_nonce"#]));
        assert!(check(&[r#"DPoP error = "use_dpop_nonce""#]));
        assert!(check(&[r#"dpop algs="ES256", ERROR="use_dpop_nonce""#]));
        assert!(check(&[r#"DPoP realm="a\"b, c", error="use_dpop_nonce""#]));
        assert!(check(&[r#"Bearer realm="x", DPoP error="use_dpop_nonce""#]));
        assert!(check(&[
            r#"Bearer error="use_dpop_nonce", DPoP error="use_dpop_nonce""#
        ]));

        // Adversarial cases that MUST return false:
        assert!(!check(&[
            r#"DPoP error="invalid_token", Bearer error="use_dpop_nonce""#
        ]));
        assert!(!check(&[
            r#"Bearer realm="foo dpop ", error="use_dpop_nonce""#
        ]));
        assert!(!check(&[
            r#"DPoP error="invalid_token", x_error="use_dpop_nonce""#
        ]));
        assert!(!check(&[
            r#"DPoP realm="a\"b, error=\"use_dpop_nonce\"", error="invalid_token""#
        ]));
        assert!(!check(&[r#"Bearer error="use_dpop_nonce""#]));
        assert!(!check(&[r#"Bearer error="invalid_token""#]));
        assert!(!check(&[r#"MyDPoP error="use_dpop_nonce""#]));
        assert!(!check(&[r#"DPoP error="invalid_token""#]));
        assert!(!check(&[r#"DPoP ;, "#]));
        assert!(!check(&[]));
        // Multi-byte UTF-8 non-tchar bytes must advance by full char width without panicking.
        assert!(www_auth_has_use_dpop_nonce(
            "DPoP \u{00e9} error=\"use_dpop_nonce\""
        ));
    }

    #[test]
    fn form_answer_debug_redacts_body() {
        let answer = FormAnswer {
            status: StatusCode::OK,
            dpop_nonce: Some("n1".to_string()),
            body: b"SECRET_TOKEN_BODY".to_vec(),
        };
        let cloned = answer.clone();
        let dbg = format!("{cloned:?}");
        assert!(!dbg.contains("SECRET_TOKEN_BODY"));
        assert!(dbg.contains("body_len: 17"));
    }

    #[tokio::test]
    async fn dpop_client_post_key_retries_once_with_fresh_jtis_and_valid_claims() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        let server = MockServer::start(move |_| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
                    .with_header("DPoP-Nonce", "nonce-from-as")
            } else {
                MockResponse::json(200, &json!({ "ok": true }))
                    .with_header("DPoP-Nonce", "nonce-rotated")
            }
        })
        .await;

        let safe = permissive_client();
        let clock = FixedClock(FIXED_NOW);
        let nonce_store = MemoryDpopNonceStore::default();
        let signing_key = test_key("kid-pinned");
        let dpop_key = test_key("dpop");
        let url = format!("{}/oauth/token?ignored=1#frag", server.origin);

        let outcome = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &url,
                issuer: &server.origin,
                dpop: DpopSigner::Key(&dpop_key),
                form: &[("grant_type", "authorization_code")],
            },
            None,
        )
        .await
        .unwrap();

        assert_eq!(outcome.answer.status, StatusCode::OK);
        assert_eq!(outcome.effective_nonce.as_deref(), Some("nonce-rotated"));
        assert_eq!(
            nonce_store.get(&server.origin).await.unwrap().as_deref(),
            Some("nonce-rotated")
        );

        let recorded = server.recorded();
        assert_eq!(recorded.len(), 2);

        let a1 = jwt::verify(
            recorded[0].form_pairs().get("client_assertion").unwrap(),
            &signing_key.to_public(),
        )
        .unwrap();
        let a2 = jwt::verify(
            recorded[1].form_pairs().get("client_assertion").unwrap(),
            &signing_key.to_public(),
        )
        .unwrap();
        assert_eq!(a1.header.kid.as_deref(), Some("kid-pinned"));
        assert_eq!(a2.header.kid.as_deref(), Some("kid-pinned"));
        assert_eq!(a1.claims.iss.as_deref(), Some(TEST_CLIENT_ID));
        assert_eq!(a1.claims.sub.as_deref(), Some(TEST_CLIENT_ID));
        a1.claims.validate_aud(&server.origin).unwrap();
        a2.claims.validate_aud(&server.origin).unwrap();
        assert_ne!(a1.claims.jti, a2.claims.jti);

        let d1 = jwt::verify(recorded[0].header("dpop").unwrap(), &dpop_key.to_public()).unwrap();
        let d2 = jwt::verify(recorded[1].header("dpop").unwrap(), &dpop_key.to_public()).unwrap();
        assert_eq!(d1.claims.extra["htm"], "POST");
        assert_eq!(
            d1.claims.extra["htu"],
            format!("{}/oauth/token", server.origin)
        );
        assert!(!d1.claims.extra.contains_key("nonce"));
        assert_eq!(d2.claims.extra["nonce"], "nonce-from-as");
        assert_ne!(d1.claims.jti, d2.claims.jti);
    }

    #[tokio::test]
    async fn dpop_client_post_nonce_edge_cases_and_transport_errors() {
        let safe = permissive_client();
        let clock = FixedClock(FIXED_NOW);
        let nonce_store = MemoryDpopNonceStore::default();
        let signing_key = test_key("k1");
        let dpop_key = test_key("dpop");

        // Always returns a fresh use_dpop_nonce -> caps at 1 retry (2 requests).
        let always_nonce_seq = Arc::new(AtomicUsize::new(0));
        let seq = always_nonce_seq.clone();
        let always_nonce = MockServer::start(move |_| {
            let n = seq.fetch_add(1, Ordering::SeqCst);
            MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
                .with_header("DPoP-Nonce", format!("n-{n}"))
        })
        .await;
        let outcome = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/token", always_nonce.origin),
                issuer: &always_nonce.origin,
                dpop: DpopSigner::Key(&dpop_key),
                form: &[],
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(outcome.answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(always_nonce.recorded().len(), 2);

        // If server echoes the exact same nonce we already sent, skip retry (1 request).
        let echo_same = MockServer::start(|_| {
            MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
                .with_header("DPoP-Nonce", "same-nonce")
        })
        .await;
        let outcome = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/token", echo_same.origin),
                issuer: &echo_same.origin,
                dpop: DpopSigner::Key(&dpop_key),
                form: &[],
            },
            Some("same-nonce"),
        )
        .await
        .unwrap();
        assert_eq!(outcome.answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(echo_same.recorded().len(), 1);
        assert_eq!(outcome.effective_nonce.as_deref(), Some("same-nonce"));

        // Non-nonce error -> never retried (1 attempt).
        let invalid_grant = MockServer::start(|_| {
            MockResponse::json(400, &json!({ "error": "invalid_grant" }))
                .with_header("DPoP-Nonce", "n")
        })
        .await;
        let outcome = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/token", invalid_grant.origin),
                issuer: &invalid_grant.origin,
                dpop: DpopSigner::Key(&dpop_key),
                form: &[],
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(outcome.answer.status, StatusCode::BAD_REQUEST);
        assert_eq!(invalid_grant.recorded().len(), 1);

        // 400 use_dpop_nonce WITHOUT DPoP-Nonce header is rejected as InvalidResponse.
        let missing_header =
            MockServer::start(|_| MockResponse::json(400, &json!({ "error": "use_dpop_nonce" })))
                .await;
        let err = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/token", missing_header.origin),
                issuer: &missing_header.origin,
                dpop: DpopSigner::Key(&dpop_key),
                form: &[],
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, OAuthClientError::InvalidResponse(_)));
        assert_eq!(missing_header.recorded().len(), 1);

        // Retry returning 400 use_dpop_nonce without DPoP-Nonce header is also InvalidResponse.
        let retry_missing = Arc::new(AtomicUsize::new(0));
        let rm_counter = retry_missing.clone();
        let retry_missing_srv = MockServer::start(move |_| {
            if rm_counter.fetch_add(1, Ordering::SeqCst) == 0 {
                MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
                    .with_header("DPoP-Nonce", "n-once")
            } else {
                MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
            }
        })
        .await;
        let err = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/token", retry_missing_srv.origin),
                issuer: &retry_missing_srv.origin,
                dpop: DpopSigner::Key(&dpop_key),
                form: &[],
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, OAuthClientError::InvalidResponse(_)));
        assert_eq!(
            nonce_store
                .get(&retry_missing_srv.origin)
                .await
                .unwrap()
                .as_deref(),
            Some("n-once")
        );

        // Public policy refuses loopback without opening a socket.
        let public = SafeClient::new(NetworkPolicy::PUBLIC, Duration::from_secs(5)).unwrap();
        let err = dpop_client_post(
            &public,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/token", invalid_grant.origin),
                issuer: &invalid_grant.origin,
                dpop: DpopSigner::Key(&dpop_key),
                form: &[],
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            OAuthClientError::Fetch(FetchError::Refused { .. })
        ));

        // Closed port exercises FetchError::Transport in post_form and does not cache stale nonce.
        let err = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: "http://127.0.0.1:1/oauth/token",
                issuer: "http://127.0.0.1:1",
                dpop: DpopSigner::Key(&dpop_key),
                form: &[],
            },
            Some("stale-nonce"),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            OAuthClientError::Fetch(FetchError::Transport(_))
        ));
        assert_eq!(nonce_store.get("http://127.0.0.1:1").await.unwrap(), None);
    }

    #[tokio::test]
    async fn dpop_client_post_presigned_forwards_verbatim_and_surfaces_nonce() {
        let server = MockServer::start(|req| match req.header("dpop") {
            Some("presigned-v1") => MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
                .with_header("DPoP-Nonce", "fresh-presigned-nonce"),
            Some("presigned-no-header") => {
                MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
            }
            _ => MockResponse::json(200, &json!({ "ok": true }))
                .with_header("DPoP-Nonce", "next-presigned-nonce"),
        })
        .await;

        let safe = permissive_client();
        let clock = FixedClock(FIXED_NOW);
        let nonce_store = MemoryDpopNonceStore::default();
        let signing_key = test_key("k1");

        let err = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/par", server.origin),
                issuer: &server.origin,
                dpop: DpopSigner::PreSigned("presigned-v1"),
                form: &[],
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            OAuthClientError::UseDpopNonce { ref nonce } if nonce == "fresh-presigned-nonce"
        ));
        assert_eq!(
            nonce_store.get(&server.origin).await.unwrap().as_deref(),
            Some("fresh-presigned-nonce")
        );
        assert_eq!(server.recorded().len(), 1);
        assert_eq!(server.recorded()[0].header("dpop"), Some("presigned-v1"));

        let ok = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/par", server.origin),
                issuer: &server.origin,
                dpop: DpopSigner::PreSigned("presigned-v2"),
                form: &[],
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(ok.answer.status, StatusCode::OK);
        assert_eq!(ok.effective_nonce.as_deref(), Some("next-presigned-nonce"));
        assert_eq!(
            nonce_store.get(&server.origin).await.unwrap().as_deref(),
            Some("next-presigned-nonce")
        );
        assert_eq!(server.recorded().len(), 2);
        assert_eq!(server.recorded()[1].header("dpop"), Some("presigned-v2"));

        // PreSigned 400 use_dpop_nonce without DPoP-Nonce header is rejected as InvalidResponse.
        let err = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &signing_key,
                url: &format!("{}/oauth/par", server.origin),
                issuer: &server.origin,
                dpop: DpopSigner::PreSigned("presigned-no-header"),
                form: &[],
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, OAuthClientError::InvalidResponse(_)));
    }

    #[tokio::test]
    async fn send_dpop_request_sets_ath_overwrites_auth_headers_and_retries_on_401() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = attempts.clone();
        let server = MockServer::start(move |_| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                MockResponse::empty(401)
                    .with_header(
                        "WWW-Authenticate",
                        r#"DPoP error="use_dpop_nonce", error_description="need nonce""#,
                    )
                    .with_header("DPoP-Nonce", "rs-nonce-1")
            } else {
                MockResponse::json(
                    200,
                    &json!({ "uri": "at://did:plc:alice/app.bsky.feed.post/1" }),
                )
            }
        })
        .await;

        let safe = permissive_client();
        let clock = FixedClock(FIXED_NOW);
        let nonce_store = MemoryDpopNonceStore::default();
        let dpop_key = test_key("dpop");
        let token = "access-token-for-ath";
        let mut extra_headers = HeaderMap::new();
        extra_headers.insert("x-custom", HeaderValue::from_static("yes"));
        // Stale caller headers must be overwritten, never duplicated.
        extra_headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer stale"));
        extra_headers.insert(
            HeaderName::from_static("dpop"),
            HeaderValue::from_static("stale-proof"),
        );
        let url = format!(
            "{}/xrpc/com.atproto.repo.getRecord?repo=did:plc:alice#top",
            server.origin
        );

        let response = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::POST,
                url: &url,
                access_token: token,
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                headers: Some(extra_headers),
                body: Some(b"{\"hello\":\"world\"}".to_vec()),
                max_response_bytes: Some(4096),
            },
        )
        .await
        .unwrap();

        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.dpop_nonce.as_deref(), Some("rs-nonce-1"));
        assert_eq!(
            nonce_store.get(&server.origin).await.unwrap().as_deref(),
            Some("rs-nonce-1")
        );

        let recorded = server.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, "POST");
        assert_eq!(recorded[0].header_count("authorization"), 1);
        assert_eq!(recorded[0].header_count("dpop"), 1);
        assert_eq!(
            recorded[0].header("authorization"),
            Some("DPoP access-token-for-ath")
        );
        assert_eq!(recorded[0].header("x-custom"), Some("yes"));
        assert_eq!(recorded[1].body, b"{\"hello\":\"world\"}");

        let expected_ath = URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
        let expected_htu = format!("{}/xrpc/com.atproto.repo.getRecord", server.origin);

        let p1 = jwt::verify(recorded[0].header("dpop").unwrap(), &dpop_key.to_public()).unwrap();
        let p2 = jwt::verify(recorded[1].header("dpop").unwrap(), &dpop_key.to_public()).unwrap();
        assert_eq!(p1.claims.extra["htm"], "POST");
        assert_eq!(p1.claims.extra["htu"], expected_htu);
        assert_eq!(p1.claims.extra["ath"], expected_ath);
        assert!(!p1.claims.extra.contains_key("nonce"));
        assert_eq!(p2.claims.extra["nonce"], "rs-nonce-1");
        assert_eq!(p2.claims.extra["ath"], expected_ath);
        assert_ne!(p1.claims.jti, p2.claims.jti);
    }

    #[tokio::test]
    async fn send_dpop_request_presigned_non_nonce_same_nonce_and_body_limit() {
        let server = MockServer::start(|req| match req.path() {
            "/need-nonce" => MockResponse::empty(401)
                .with_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#)
                .with_header("DPoP-Nonce", "rs-presigned-nonce"),
            "/need-nonce-no-header" => MockResponse::empty(401)
                .with_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#),
            "/invalid-token" => MockResponse::empty(401)
                .with_header("WWW-Authenticate", r#"DPoP error="invalid_token""#)
                .with_header("DPoP-Nonce", "ignored"),
            "/big" => MockResponse {
                status: 200,
                headers: vec![],
                body: vec![b'x'; 200],
            },
            "/ok-no-nonce" => MockResponse::json(200, &json!({ "ok": true })),
            _ => MockResponse::json(200, &json!({ "ok": true }))
                .with_header("DPoP-Nonce", "ok-nonce"),
        })
        .await;

        let safe = permissive_client();
        let clock = FixedClock(FIXED_NOW);
        let nonce_store = MemoryDpopNonceStore::default();
        let dpop_key = test_key("dpop");

        let err = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/need-nonce", server.origin),
                access_token: "tok",
                dpop: DpopSigner::PreSigned("pre-rs-1"),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            OAuthClientError::UseDpopNonce { ref nonce } if nonce == "rs-presigned-nonce"
        ));
        assert_eq!(
            nonce_store.get(&server.origin).await.unwrap().as_deref(),
            Some("rs-presigned-nonce")
        );

        // Same nonce echoed back skips retry for Key.
        let before = server.recorded().len();
        let same = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/need-nonce", server.origin),
                access_token: "tok",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: Some("rs-presigned-nonce"),
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(same.status, StatusCode::UNAUTHORIZED);
        assert_eq!(server.recorded().len(), before + 1);

        let ok = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/ok", server.origin),
                access_token: "tok",
                dpop: DpopSigner::PreSigned("pre-rs-2"),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(ok.status, StatusCode::OK);
        assert_eq!(ok.dpop_nonce.as_deref(), Some("ok-nonce"));
        assert_eq!(
            nonce_store.get(&server.origin).await.unwrap().as_deref(),
            Some("ok-nonce")
        );

        // When RS omits DPoP-Nonce on 2xx, caller's previous dpop_nonce is preserved,
        // without overwriting the cached nonce.
        let preserved = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/ok-no-nonce", server.origin),
                access_token: "tok",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: Some("cached-rs-nonce"),
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(preserved.status, StatusCode::OK);
        assert_eq!(preserved.dpop_nonce.as_deref(), Some("cached-rs-nonce"));
        assert_eq!(
            nonce_store.get(&server.origin).await.unwrap().as_deref(),
            Some("ok-nonce")
        );

        // Invalid header value (newline in token or presigned proof) rejected as Config.
        assert!(matches!(
            send_dpop_request(
                &safe,
                &clock,
                &nonce_store,
                DpopHttpRequest {
                    method: Method::GET,
                    url: &format!("{}/ok", server.origin),
                    access_token: "bad\ntoken",
                    dpop: DpopSigner::Key(&dpop_key),
                    dpop_nonce: None,
                    headers: None,
                    body: None,
                    max_response_bytes: None,
                },
            )
            .await
            .unwrap_err(),
            OAuthClientError::Config(_)
        ));
        assert!(matches!(
            send_dpop_request(
                &safe,
                &clock,
                &nonce_store,
                DpopHttpRequest {
                    method: Method::GET,
                    url: &format!("{}/ok", server.origin),
                    access_token: "tok",
                    dpop: DpopSigner::PreSigned("bad\nproof"),
                    dpop_nonce: None,
                    headers: None,
                    body: None,
                    max_response_bytes: None,
                },
            )
            .await
            .unwrap_err(),
            OAuthClientError::Config(_)
        ));

        let before = server.recorded().len();
        let unauth = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/invalid-token", server.origin),
                access_token: "tok",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);
        assert_eq!(server.recorded().len(), before + 1);

        let too_big = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/big", server.origin),
                access_token: "tok",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: Some(50),
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            too_big,
            OAuthClientError::Fetch(FetchError::TooLarge { limit: 50, .. })
        ));

        let pre_no_hdr = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/need-nonce-no-header", server.origin),
                access_token: "tok",
                dpop: DpopSigner::PreSigned("pre-rs-3"),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(pre_no_hdr.status, StatusCode::UNAUTHORIZED);

        let key_no_hdr = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/need-nonce-no-header", server.origin),
                access_token: "tok",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(key_no_hdr.status, StatusCode::UNAUTHORIZED);

        let transport_err = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: "http://127.0.0.1:1/xrpc/test",
                access_token: "tok",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            transport_err,
            OAuthClientError::Fetch(FetchError::Transport(_))
        ));
    }

    #[tokio::test]
    async fn signing_errors_propagate_for_public_only_keys() {
        let safe = permissive_client();
        let clock = FixedClock(FIXED_NOW);
        let nonce_store = MemoryDpopNonceStore::default();
        let valid_key = test_key("k1");
        let public_only = valid_key.to_public();

        let err = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &public_only,
                url: "http://127.0.0.1:1/oauth/token",
                issuer: "http://127.0.0.1:1",
                dpop: DpopSigner::PreSigned("pre-1"),
                form: &[("grant_type", "refresh_token")],
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, OAuthClientError::Signing(_)));

        let err = dpop_client_post(
            &safe,
            &clock,
            &nonce_store,
            ClientPostParams {
                client_id: TEST_CLIENT_ID,
                signing_key: &valid_key,
                url: "http://127.0.0.1:1/oauth/token",
                issuer: "http://127.0.0.1:1",
                dpop: DpopSigner::Key(&public_only),
                form: &[("grant_type", "refresh_token")],
            },
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, OAuthClientError::Signing(_)));

        let err = send_dpop_request(
            &safe,
            &clock,
            &nonce_store,
            DpopHttpRequest {
                method: Method::GET,
                url: "http://127.0.0.1:1/xrpc/test",
                access_token: "tok",
                dpop: DpopSigner::Key(&public_only),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, OAuthClientError::Signing(_)));
    }
}
