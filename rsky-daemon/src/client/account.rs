//! `com.atproto.sync.getRepoStatus`: what a host says of an account.

use crate::client::{parse_xrpc_error, send_bounded, xrpc_url, MAX_JSON_RESPONSE_BYTES};
use crate::error::DaemonError;
use crate::types::Did;
use rsky_identity::safe_fetch::SafeClient;
use rsky_lexicon::com::atproto::sync::GetRepoStatusOutput;
use url::Url;

const GET_REPO_STATUS: &str = "com.atproto.sync.getRepoStatus";

pub(crate) fn status_url(host: &Url, did: &Did) -> Result<Url, DaemonError> {
    let mut url = xrpc_url(host, GET_REPO_STATUS)?;
    url.query_pairs_mut().append_pair("did", did.as_str());
    Ok(url)
}

pub(crate) fn read_status(
    did: &Did,
    status: u16,
    body: &[u8],
) -> Result<GetRepoStatusOutput, DaemonError> {
    if status != 200 {
        let (error, message) = parse_xrpc_error(body);
        let error = error.as_deref();
        return Err(DaemonError::from_repo_host_xrpc(status, error, message));
    }
    let answer: GetRepoStatusOutput = serde_json::from_slice(body)
        .map_err(|error| DaemonError::Store(format!("invalid getRepoStatus JSON: {error}")))?;
    if answer.did != did.as_str() {
        return Err(DaemonError::Identity("a status of another account".into()));
    }
    Ok(answer)
}

pub(crate) async fn status_at_pds(
    http: &SafeClient,
    pds_url: &Url,
    did: &Did,
) -> Result<GetRepoStatusOutput, DaemonError> {
    let request = reqwest::Request::new(reqwest::Method::GET, status_url(pds_url, did)?);
    let (status, _, body) = send_bounded(http, request, MAX_JSON_RESPONSE_BYTES).await?;
    read_status(did, status, &body)
}
