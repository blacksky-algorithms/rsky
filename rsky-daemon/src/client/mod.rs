pub mod repo_host;
pub mod space_host;

use crate::error::DaemonError;
use crate::types::SpaceCredential;
use reqwest::header::{HeaderMap, HeaderValue};
use rsky_identity::safe_fetch::SafeClient;
use rsky_space::http_signature::sign_credential_use;
use serde::Deserialize;
use url::Url;

pub(crate) const MAX_JSON_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_STAR_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_BLOB_RESPONSE_BYTES: usize = 20 * 1024 * 1024;
pub(crate) const MAX_PAGINATION_PAGES: usize = 10_000;

#[derive(Debug, Deserialize)]
struct XrpcErrorBody {
    error: Option<String>,
    message: Option<String>,
}

const MAX_ERROR_BODY_BYTES: usize = 512;

fn truncated_utf8(body: &[u8]) -> String {
    let slice = &body[..body.len().min(MAX_ERROR_BODY_BYTES)];
    String::from_utf8_lossy(slice).into_owned()
}

pub(crate) fn parse_xrpc_error(body: &[u8]) -> (Option<String>, String) {
    match serde_json::from_slice::<XrpcErrorBody>(body) {
        Ok(parsed) => (
            parsed.error,
            parsed.message.unwrap_or_else(|| truncated_utf8(body)),
        ),
        Err(_) => (None, truncated_utf8(body)),
    }
}

pub(crate) fn xrpc_url(base: &Url, nsid: &str) -> Result<Url, DaemonError> {
    let mut url = base.clone();
    let trimmed = url.path().trim_end_matches('/');
    url.set_path(&format!("{trimmed}/xrpc/{nsid}"));
    url.set_query(None);
    url.set_fragment(None);
    Ok(url)
}

pub(crate) fn credential_headers(
    credential: &SpaceCredential,
    audience_did: &str,
) -> Result<HeaderMap, DaemonError> {
    let signed = sign_credential_use(
        credential.jwt.as_str(),
        audience_did,
        &credential.signing_key,
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_str(&signed.authorization)
            .map_err(|e| DaemonError::Store(format!("invalid authorization header: {e}")))?,
    );
    headers.insert(
        "atproto-space-audience",
        HeaderValue::from_str(&signed.audience)
            .map_err(|e| DaemonError::Store(format!("invalid audience header: {e}")))?,
    );
    headers.insert(
        "signature-input",
        HeaderValue::from_str(&signed.signature_input)
            .map_err(|e| DaemonError::Store(format!("invalid signature-input header: {e}")))?,
    );
    headers.insert(
        "signature",
        HeaderValue::from_str(&signed.signature)
            .map_err(|e| DaemonError::Store(format!("invalid signature header: {e}")))?,
    );
    Ok(headers)
}

pub(crate) async fn send_bounded(
    http: &SafeClient,
    req: reqwest::Request,
    limit: usize,
) -> Result<(u16, HeaderMap, Vec<u8>), DaemonError> {
    let resp = http.send(req).await?;
    let headers = resp.headers().clone();
    let (status, body) = SafeClient::read_bounded(resp, limit).await?;
    Ok((status.as_u16(), headers, body))
}
