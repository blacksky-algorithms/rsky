//! Carrying one account's session into the space calls.
//!
//! Everything above this is about what to do; this is the piece that actually
//! acts as somebody. It takes the XRPC call the space client built, finds the
//! session that account enrolled with, and sends it DPoP-bound to that
//! account's own PDS.
//!
//! # What it does not decide
//!
//! It does not classify. A response comes back as a status and a body and goes
//! straight to the caller, which knows what the call was for and therefore
//! what a refusal means. The one judgement made here is about failures that
//! never reached a server at all — no session, no connection, a body that
//! would not arrive — and those are retryable by nature: nothing has been
//! learned that says otherwise.
//!
//! # Refresh, and why this looks like one line
//!
//! Access tokens last under thirty minutes, so almost every pass refreshes.
//! Refresh tokens rotate and are single use, and two concurrent refreshes for
//! one account would spend the same token twice and strand the session. All of
//! that is `restore_session`, which serializes concurrent callers on a lock
//! and hands them the already-rotated session — which is why the unattended
//! service this crate exists to be is one call here rather than a subsystem.
//!
//! The lock is in memory and so is single-process. One process serving many
//! accounts is fine; two processes serving the **same** account are not.

use crate::xrpc::{Failure, Method, Transport, XrpcRequest, XrpcResponse};
use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE, RETRY_AFTER};
use rsky_oauth_client::types::{DpopHttpRequest, DpopSigner};
use rsky_oauth_client::{ConfidentialOAuthClient, RefreshError};
use std::sync::Arc;
use std::time::Duration;

/// How much of a response this service will read.
///
/// A page of a thousand records with their values inlined is the largest thing
/// it asks for. Generous against that, and a bound rather than none, because
/// the service reads from hosts it does not run.
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Sends XRPC calls as one enrolled account.
///
/// One of these per account, holding the DID whose session it acts under. The
/// OAuth client is shared: it is the client's *identity*, and the per-account
/// part lives in the session store behind it.
pub struct OAuthTransport {
    client: Arc<ConfidentialOAuthClient>,
    did: String,
}

impl OAuthTransport {
    pub fn new(client: Arc<ConfidentialOAuthClient>, did: impl Into<String>) -> Self {
        Self {
            client,
            did: did.into(),
        }
    }

    pub fn did(&self) -> &str {
        &self.did
    }
}

impl std::fmt::Debug for OAuthTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTransport")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

/// Build the URL for an XRPC call against one host.
///
/// Query values are percent-encoded here rather than by whoever assembled the
/// call: a space reference carries slashes and colons, a record key may carry
/// almost anything, and leaving either to chance is how a request quietly
/// addresses something other than what was meant.
pub fn xrpc_url(pds: &str, request: &XrpcRequest) -> String {
    let mut url = format!("{}/xrpc/{}", pds.trim_end_matches('/'), request.nsid);
    for (n, (key, value)) in request.query.iter().enumerate() {
        url.push(if n == 0 { '?' } else { '&' });
        url.push_str(&encode(key));
        url.push('=');
        url.push_str(&encode(value));
    }
    url
}

/// Percent-encode everything a query value may not carry literally.
fn encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char)
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }
    encoded
}

/// `Retry-After`, in the only form a purge service needs: whole seconds.
///
/// The header may also carry an HTTP date, which is not parsed. Falling back
/// to the caller's own backoff is correct and costs a little extra patience,
/// where guessing at a date format and getting it wrong would cost a host more
/// traffic while it is already asking for less.
pub fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

#[async_trait]
impl Transport for OAuthTransport {
    async fn send(&self, pds: &str, request: XrpcRequest) -> Result<XrpcResponse, Failure> {
        // Refreshes if the access token has expired or is about to, under a
        // lock so concurrent callers never spend the same single-use refresh
        // token twice.
        let session = self
            .client
            .restore_session(&self.did)
            .await
            .map_err(session_failure)?;

        let mut headers = HeaderMap::new();
        if request.body.is_some() {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }

        let url = xrpc_url(pds, &request);
        let response = self
            .client
            .send_dpop_request(DpopHttpRequest {
                method: match request.method {
                    Method::Get => reqwest::Method::GET,
                    Method::Post => reqwest::Method::POST,
                },
                url: &url,
                access_token: &session.access_token,
                dpop: DpopSigner::Key(&session.dpop_key),
                dpop_nonce: None,
                headers: Some(headers),
                body: request.body,
                max_response_bytes: Some(MAX_RESPONSE_BYTES),
            })
            .await
            .map_err(|error| Failure::transport(error.to_string()))?;

        Ok(XrpcResponse {
            status: response.status.as_u16(),
            retry_after: retry_after(&response.headers),
            body: response.body,
        })
    }
}

/// A session that could not be restored.
///
/// The distinction is the one that matters everywhere else: a transient
/// failure is worth retrying, and a dead session is not. A dead session is the
/// grant revoked, the session expired, or the account moved to another host,
/// and only the user authorizing again changes any of those — which nothing in
/// the protocol can ask them to do, so it is reported to the operator and the
/// account stops being served.
pub(crate) fn session_failure(error: RefreshError) -> Failure {
    match &error {
        RefreshError::Fatal { .. } => Failure {
            disposition: crate::xrpc::Disposition::Permanent,
            error: "SessionLost".to_string(),
            message: Some(error.to_string()),
            status: None,
        },
        _ => Failure::transport(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
    use rsky_identity::types::DidDocument;
    use rsky_oauth::jwk::EcCurve;
    use rsky_oauth_client::store::{MemorySessionStore, SessionStore};
    use rsky_oauth_client::types::{ClientConfig, SigningKeyset, StoredSession, SystemClock};
    use rsky_oauth_client::IdentityResolver;
    use std::sync::Mutex;
    use wiremock::matchers::{method as http_method, path, path_regex};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    const ALICE: &str = "did:plc:scewmn2pl3oz36mxme2b6czz";

    /// Nothing in these tests resolves an identity: the session already names
    /// its PDS, which is what a transport uses.
    struct NoIdentity;

    #[async_trait]
    impl IdentityResolver for NoIdentity {
        async fn resolve_handle(&self, _handle: &str) -> Result<Option<String>, String> {
            Ok(None)
        }
        async fn resolve_did(&self, _did: &str) -> Result<Option<DidDocument>, String> {
            Ok(None)
        }
    }

    fn client(sessions: Arc<MemorySessionStore>) -> Arc<ConfidentialOAuthClient> {
        let key = {
            let mut key = rsky_oauth::generate_key(EcCurve::P256).expect("a key");
            key.kid = Some("client".to_string());
            key
        };
        let config = ClientConfig::new(
            "https://reaper.example.com/client-metadata.json",
            "https://reaper.example.com/oauth/callback",
            "atproto",
            SigningKeyset::new(vec![key]).expect("a keyset"),
        )
        .expect("a config");
        Arc::new(
            ConfidentialOAuthClient::with_components(
                config,
                // Loopback and plain http, because the server under test is a
                // mock on this machine. Production is `PUBLIC`.
                SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5))
                    .expect("a client"),
                Arc::new(NoIdentity),
                Arc::new(SystemClock),
            )
            .with_session_store(sessions),
        )
    }

    /// A session with an access token that is not near expiry, so
    /// `restore_session` hands it back rather than trying to refresh against
    /// an authorization server no test is running.
    fn live_session(pds: &str) -> StoredSession {
        StoredSession {
            sub: ALICE.to_string(),
            issuer: "https://as.example.test".to_string(),
            pds_url: pds.to_string(),
            client_key_kid: "client".to_string(),
            dpop_key: rsky_oauth::generate_key(EcCurve::P256).expect("a key"),
            access_token: "at-live".to_string(),
            token_type: "DPoP".to_string(),
            refresh_token: Some("rt-live".to_string()),
            scope: "atproto".to_string(),
            expires_at: Some(u64::MAX / 2),
        }
    }

    async fn transport_against(server: &MockServer) -> OAuthTransport {
        let sessions = Arc::new(MemorySessionStore::new());
        sessions
            .set(ALICE, live_session(&server.uri()))
            .await
            .expect("store the session");
        OAuthTransport::new(client(sessions), ALICE)
    }

    #[test]
    fn a_url_is_the_host_the_nsid_and_the_query() {
        let request = XrpcRequest::get("com.atproto.space.listRecords")
            .param("repo", ALICE)
            .param("limit", "1000");
        assert_eq!(
            xrpc_url("https://pds.example.com", &request),
            format!("https://pds.example.com/xrpc/com.atproto.space.listRecords?repo={ALICE}&limit=1000")
                .replace(':', "%3A")
                .replacen("https%3A", "https:", 1)
        );
    }

    /// A space reference carries slashes and colons and a record key may carry
    /// almost anything. Leaving either unescaped is how a request quietly
    /// addresses something other than what was meant.
    #[test]
    fn query_values_are_escaped() {
        let request = XrpcRequest::get("com.atproto.space.getRecord")
            .param(
                "space",
                "at:space/did:plc:x/community.blacksky.status/close-friends",
            )
            .param("rkey", "a b&c=d");
        let url = xrpc_url("https://pds.example.com", &request);
        assert!(
            url.contains("space=at%3Aspace%2Fdid%3Aplc%3Ax%2F"),
            "got {url}"
        );
        assert!(url.contains("rkey=a%20b%26c%3Dd"), "got {url}");
        assert_eq!(url.matches('?').count(), 1);
        assert_eq!(url.matches('&').count(), 1, "only the separator is literal");
    }

    #[test]
    fn a_call_with_no_query_has_no_question_mark_and_a_trailing_slash_is_dropped() {
        let request = XrpcRequest::post("com.atproto.space.applyWrites", b"{}".to_vec());
        assert_eq!(
            xrpc_url("https://pds.example.com/", &request),
            "https://pds.example.com/xrpc/com.atproto.space.applyWrites"
        );
    }

    #[test]
    fn retry_after_is_read_in_seconds_and_ignored_in_any_other_form() {
        let header = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(RETRY_AFTER, HeaderValue::from_str(value).expect("a value"));
            headers
        };
        assert_eq!(retry_after(&header("30")), Some(Duration::from_secs(30)));
        assert_eq!(
            retry_after(&header("  30  ")),
            Some(Duration::from_secs(30))
        );
        // An HTTP date is legal and is not parsed: falling back to the
        // caller's own backoff costs patience, where guessing at a date format
        // and getting it wrong costs a host traffic while it is asking for
        // less.
        assert_eq!(retry_after(&header("Wed, 21 Oct 2026 07:28:00 GMT")), None);
        assert_eq!(retry_after(&header("-1")), None);
        assert_eq!(retry_after(&HeaderMap::new()), None);
    }

    #[tokio::test]
    async fn a_query_is_sent_dpop_bound_to_the_accounts_own_pds() {
        let server = MockServer::start().await;
        /// Query string, `Authorization`, `DPoP`.
        type Seen = Vec<(String, Option<String>, Option<String>)>;
        let seen: Arc<Mutex<Seen>> = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        Mock::given(http_method("GET"))
            .and(path("/xrpc/com.atproto.space.listSpaces"))
            .respond_with(move |request: &Request| {
                let header = |name: &str| {
                    request
                        .headers
                        .get(name)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_string)
                };
                recorder.lock().expect("lock").push((
                    request.url.query().unwrap_or_default().to_string(),
                    header("authorization"),
                    header("dpop"),
                ));
                ResponseTemplate::new(200).set_body_string(r#"{"spaces":[]}"#)
            })
            .mount(&server)
            .await;

        let transport = transport_against(&server).await;
        let response = transport
            .send(
                &server.uri(),
                XrpcRequest::get("com.atproto.space.listSpaces").param("spaceType", "c.d.e"),
            )
            .await
            .expect("should send");

        assert_eq!(response.status, 200);
        assert_eq!(response.body, br#"{"spaces":[]}"#);
        assert_eq!(response.retry_after, None);

        let seen = seen.lock().expect("lock");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "spaceType=c.d.e");
        assert_eq!(
            seen[0].1.as_deref(),
            Some("DPoP at-live"),
            "the token is DPoP-bound, not a bearer"
        );
        assert!(seen[0].2.is_some(), "and a proof came with it");
    }

    #[tokio::test]
    async fn a_procedure_carries_its_body_as_json() {
        let server = MockServer::start().await;
        let bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&bodies);
        Mock::given(http_method("POST"))
            .and(path("/xrpc/com.atproto.space.applyWrites"))
            .respond_with(move |request: &Request| {
                assert_eq!(
                    request
                        .headers
                        .get("content-type")
                        .and_then(|value| value.to_str().ok()),
                    Some("application/json")
                );
                recorder.lock().expect("lock").push(request.body.clone());
                ResponseTemplate::new(200).set_body_string(r#"{"results":[]}"#)
            })
            .mount(&server)
            .await;

        let transport = transport_against(&server).await;
        transport
            .send(
                &server.uri(),
                XrpcRequest::post(
                    "com.atproto.space.applyWrites",
                    br#"{"writes":[]}"#.to_vec(),
                ),
            )
            .await
            .expect("should send");

        assert_eq!(bodies.lock().expect("lock")[0], br#"{"writes":[]}"#);
    }

    /// The transport does not classify. A refusal arrives as a status and a
    /// body, and whoever made the call knows what it means.
    #[tokio::test]
    async fn a_refusal_comes_back_whole_rather_than_as_an_error() {
        let server = MockServer::start().await;
        Mock::given(path_regex(".*"))
            .respond_with(ResponseTemplate::new(400).set_body_string(r#"{"error":"RepoNotFound"}"#))
            .mount(&server)
            .await;

        let response = transport_against(&server)
            .await
            .send(
                &server.uri(),
                XrpcRequest::get("com.atproto.space.listRecords"),
            )
            .await
            .expect("a refusal is still a response");
        assert_eq!(response.status, 400);
        assert_eq!(
            crate::xrpc::classify(&response).benign(),
            Some(crate::xrpc::Benign::NoRepoYet)
        );
    }

    #[tokio::test]
    async fn rate_limiting_brings_its_retry_after_through() {
        let server = MockServer::start().await;
        Mock::given(path_regex(".*"))
            .respond_with(
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "42")
                    .set_body_string(r#"{"error":"RateLimitExceeded"}"#),
            )
            .mount(&server)
            .await;

        let response = transport_against(&server)
            .await
            .send(
                &server.uri(),
                XrpcRequest::get("com.atproto.space.listSpaces"),
            )
            .await
            .expect("should send");
        assert_eq!(response.status, 429);
        assert_eq!(response.retry_after, Some(Duration::from_secs(42)));
    }

    /// Nothing was learned about the next attempt, so it is worth making.
    #[tokio::test]
    async fn a_host_that_cannot_be_reached_is_retryable() {
        let server = MockServer::start().await;
        let transport = transport_against(&server).await;
        drop(server);

        let failure = transport
            .send(
                "http://127.0.0.1:1/",
                XrpcRequest::get("com.atproto.space.listSpaces"),
            )
            .await
            .expect_err("should fail");
        assert!(failure.is_retryable());
        assert_eq!(failure.status, None);
    }

    /// No session is the enrolment being gone — revoked, expired, or the
    /// account moved — and only the user authorizing again changes that.
    #[tokio::test]
    async fn an_account_with_no_session_is_a_permanent_failure() {
        let transport = OAuthTransport::new(client(Arc::new(MemorySessionStore::new())), ALICE);
        let failure = transport
            .send(
                "https://pds.example.com",
                XrpcRequest::get("com.atproto.space.listSpaces"),
            )
            .await
            .expect_err("should fail");
        assert_eq!(failure.disposition, crate::xrpc::Disposition::Permanent);
        assert_eq!(failure.error, "SessionLost");
        assert!(!failure.is_retryable());
    }

    /// Only a dead session stops an account being served. A refresh that
    /// failed because the authorization server was unwell, or because it wants
    /// a fresh nonce, says nothing about the grant.
    #[test]
    fn a_transient_refresh_failure_is_retryable_where_a_dead_session_is_not() {
        let transient = session_failure(RefreshError::Transient {
            status: Some(503),
            error: Some("temporarily_unavailable".to_string()),
            description: None,
        });
        assert!(transient.is_retryable());
        assert_ne!(transient.error, "SessionLost");

        let nonce = session_failure(RefreshError::UseDpopNonce {
            nonce: "n-1".to_string(),
        });
        assert!(nonce.is_retryable());

        let fatal = session_failure(RefreshError::Fatal {
            error: "invalid_grant".to_string(),
            description: Some("the grant was revoked".to_string()),
        });
        assert!(!fatal.is_retryable());
        assert_eq!(fatal.error, "SessionLost");
        assert!(fatal.to_string().contains("invalid_grant"));
    }

    #[tokio::test]
    async fn a_transport_says_who_it_acts_as_and_not_what_it_holds() {
        let server = MockServer::start().await;
        let transport = transport_against(&server).await;
        assert_eq!(transport.did(), ALICE);
        let rendered = format!("{transport:?}");
        assert!(rendered.contains(ALICE));
        assert!(!rendered.contains("at-live"), "no token in a log line");
    }
}
