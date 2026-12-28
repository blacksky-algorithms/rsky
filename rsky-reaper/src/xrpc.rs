//! Making an XRPC call, and deciding what a refusal means.
//!
//! The transport is a trait rather than a concrete client because the question
//! this module exists to answer — *what does this response mean?* — is not a
//! question about HTTP, and testing it against a real server would be testing
//! the server. The OAuth-backed implementation is an adapter added where the
//! session lives.
//!
//! # Why the classification is the interesting part
//!
//! A service that retries a permanent failure forever looks healthy and does
//! nothing. A service that gives up on a transient one abandons a record its
//! user believes is scheduled for deletion, and nothing will ever tell that
//! user otherwise. The distinction that matters is therefore not what went
//! wrong but **whether trying again can ever work**, and that is what
//! [`Disposition`] carries.
//!
//! There is a third answer, and leaving it out is how the first bug gets
//! written: some refusals are **not failures at all**. An account that has not
//! yet written into a space has no repo there, and asking for its records says
//! so with an error; a subject that is already gone is the outcome the service
//! wanted. Treating either as a failure produces a service that logs a
//! permanent error forever against a perfectly healthy enrolment.

use async_trait::async_trait;
use serde::Deserialize;
use std::fmt;
use std::time::Duration;

/// The HTTP method an XRPC call uses: queries are GETs, procedures are POSTs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

/// One XRPC call, before anything knows how to send it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrpcRequest {
    pub method: Method,
    /// The NSID, which is also the final path segment of `/xrpc/<nsid>`.
    pub nsid: &'static str,
    /// Query parameters, in the order they were added. Values are unescaped;
    /// escaping belongs to whatever builds the URL.
    pub query: Vec<(String, String)>,
    /// A JSON body, for procedures.
    pub body: Option<Vec<u8>>,
}

impl XrpcRequest {
    pub fn get(nsid: &'static str) -> Self {
        Self {
            method: Method::Get,
            nsid,
            query: Vec::new(),
            body: None,
        }
    }

    pub fn post(nsid: &'static str, body: Vec<u8>) -> Self {
        Self {
            method: Method::Post,
            nsid,
            query: Vec::new(),
            body: Some(body),
        }
    }

    /// Add a query parameter.
    pub fn param(mut self, key: &str, value: impl Into<String>) -> Self {
        self.query.push((key.to_string(), value.into()));
        self
    }

    /// Add a query parameter if there is one to add.
    pub fn maybe(self, key: &str, value: Option<impl Into<String>>) -> Self {
        match value {
            Some(value) => self.param(key, value),
            None => self,
        }
    }
}

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrpcResponse {
    pub status: u16,
    pub body: Vec<u8>,
    /// `Retry-After`, already parsed. The transport reads it because only the
    /// transport sees headers, and honouring it is not optional: a service
    /// that ignores it under rate limiting is the reason it was sent.
    pub retry_after: Option<Duration>,
}

impl XrpcResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Sends an XRPC call to one account's PDS, authenticated as that account.
#[async_trait]
pub trait Transport: Send + Sync {
    /// `pds` is the service endpoint from the account's DID document, resolved
    /// freshly rather than cached indefinitely: treating a resolution as
    /// permanent is what turns a migration into a silent failure.
    async fn send(&self, pds: &str, request: XrpcRequest) -> Result<XrpcResponse, Failure>;
}

/// An XRPC error body: `{"error": "...", "message": "..."}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub struct ErrorBody {
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub message: Option<String>,
}

/// A refusal that is not a failure.
///
/// Each of these is an ordinary state of the world that happens to be reported
/// as an error, and a caller turns it into an empty result rather than into an
/// incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Benign {
    /// The account has no repo in this space **yet** — the ordinary state
    /// before its first write, and the normal state under a grant that names
    /// one space outright and so never consulted a listing.
    ///
    /// Implementations differ here: one reports it, another answers an empty
    /// listing. A service must accept either and distinguish neither.
    NoRepoYet,
    /// The record is not there. For a subject about to be purged this is the
    /// wanted outcome reached by another route: somebody got there first, or
    /// the user deleted it by hand.
    RecordNotFound,
    /// The host compacted its operation log past the revision asked for, and
    /// said so. Not every host does — in the beta form this document uses, a
    /// truncated log is a successful page that is silently short — which is
    /// why the periodic full re-enumeration exists and this is merely a
    /// shortcut to it.
    HistoryUnavailable,
}

/// Whether trying again can ever work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    /// Not a failure. Treat it as an absent or empty result.
    Benign(Benign),
    /// Expected traffic shaping or an unwell server. Back off and retry.
    Retry { after: Option<Duration> },
    /// Not writable right now, but reversibly so. **Keep the schedule**: these
    /// states end, and a service that discarded its entries would have to
    /// rediscover them and might not.
    Pause,
    /// Nothing will change without re-enrolment, a different grant, or a fix
    /// to the service. Stop, and tell the operator — the user cannot be told,
    /// so the operator is the only one who can act.
    Permanent,
}

/// A call that did not succeed, and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub disposition: Disposition,
    /// The XRPC error name, or a short description for a failure that never
    /// reached a server.
    pub error: String,
    pub message: Option<String>,
    /// `None` when nothing was received: a timeout, a refused connection, a
    /// body that would not decode.
    pub status: Option<u16>,
}

impl Failure {
    /// A failure that never reached a server, or whose answer was unusable.
    /// Always retryable: nothing has been learned that says otherwise.
    pub fn transport(detail: impl Into<String>) -> Self {
        Self {
            disposition: Disposition::Retry { after: None },
            error: "TransportError".to_string(),
            message: Some(detail.into()),
            status: None,
        }
    }

    /// A response that arrived and could not be understood. Retryable for the
    /// same reason: a garbled answer is evidence about one response, not about
    /// the next one.
    pub fn undecodable(status: u16, detail: impl Into<String>) -> Self {
        Self {
            disposition: Disposition::Retry { after: None },
            error: "InvalidResponse".to_string(),
            message: Some(detail.into()),
            status: Some(status),
        }
    }

    /// A fault in this service rather than in anything it called.
    pub fn bug(detail: impl Into<String>) -> Self {
        Self {
            disposition: Disposition::Permanent,
            error: "ServiceBug".to_string(),
            message: Some(detail.into()),
            status: None,
        }
    }

    pub fn benign(&self) -> Option<Benign> {
        match self.disposition {
            Disposition::Benign(benign) => Some(benign),
            _ => None,
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(
            self.disposition,
            Disposition::Retry { .. } | Disposition::Pause
        )
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)?;
        if let Some(status) = self.status {
            write!(f, " ({status})")?;
        }
        if let Some(message) = &self.message {
            write!(f, ": {message}")?;
        }
        Ok(())
    }
}

/// Decide what a non-success response means.
///
/// The error **name** decides where there is one to go on: every one of these
/// arrives as a 400, and two 400s can mean opposite things. The status is
/// consulted for the cases that carry no name — rate limiting, and a server
/// that is simply unwell.
///
/// What is left over is retried rather than abandoned. Some of these
/// conditions have no declared name anywhere, and two implementations already
/// word them differently, so an unrecognised answer says nothing about whether
/// trying again can work. Backoff makes being wrong about that cost requests;
/// the other direction costs a record its user believed was scheduled.
pub fn classify(response: &XrpcResponse) -> Failure {
    let body: ErrorBody = serde_json::from_slice(&response.body).unwrap_or_default();
    let disposition = match body.error.as_str() {
        // Not failures.
        "RepoNotFound" => Disposition::Benign(Benign::NoRepoYet),
        "RecordNotFound" => Disposition::Benign(Benign::RecordNotFound),
        "HistoryUnavailable" => Disposition::Benign(Benign::HistoryUnavailable),

        // Reversible states of the account. The schedule stays.
        "RepoTakendown" | "RepoSuspended" | "RepoDeactivated" => Disposition::Pause,
        // Gone, or never there: a re-enumeration is cheap and finding out
        // costs nothing.
        "SpaceNotFound" => Disposition::Pause,
        // Deleted by the authority, which is not a state that reverses.
        // Members' records survive in their own repos, become unreadable, and
        // can no longer be deleted by anybody -- so the purge records naming
        // them will never be acted on, and the right answer is to surface that
        // rather than retry it quietly forever.
        "SpaceDeleted" => Disposition::Permanent,

        // Nothing retrying can fix.
        //
        // An invalid token is the session being lost -- revoked, expired, or
        // the account moved -- and only re-enrolment restores it. The scope
        // errors mean the grant does not reach this collection or this
        // listing. `InvalidSwap` means a guard did not hold, which a retry
        // must re-evaluate rather than repeat.
        "ExpiredToken"
        | "InvalidToken"
        | "AuthenticationRequired"
        | "AuthRequired"
        | "InvalidRequest"
        | "Forbidden"
        | "InvalidSwap"
        | "AccountDeactivated" => Disposition::Permanent,

        _ => match response.status {
            429 => Disposition::Retry {
                after: response.retry_after,
            },
            401 | 403 => Disposition::Permanent,
            status if (500..600).contains(&status) => Disposition::Retry { after: None },
            // Anything this does not recognise is retried with backoff rather
            // than given up on. The set of conditions above is not exhaustive,
            // and the ones that matter most here carry no declared name at all
            // -- a repo mismatch and a scope miss are undeclared errors whose
            // wording already differs between the two implementations this is
            // written against, so a name is the one thing not to depend on.
            //
            // The cost of being wrong in this direction is requests against a
            // host that will keep refusing them, which backoff bounds and the
            // give-up limit ends. The cost of being wrong in the other is an
            // entry silently abandoned, which is the single outcome the
            // reporting rules exist to prevent.
            _ => Disposition::Retry { after: None },
        },
    };
    Failure {
        disposition,
        error: if body.error.is_empty() {
            format!("HTTP {}", response.status)
        } else {
            body.error
        },
        message: body.message,
        status: Some(response.status),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// A transport that answers from a queue and records what it was asked.
    ///
    /// Enough to exercise URL building, paging, decoding and classification
    /// without a server, which is the whole of what this crate owns.
    pub(crate) struct FakeTransport {
        replies: Mutex<VecDeque<Result<XrpcResponse, Failure>>>,
        pub calls: Mutex<Vec<(String, XrpcRequest)>>,
    }

    impl FakeTransport {
        pub(crate) fn new(replies: Vec<Result<XrpcResponse, Failure>>) -> Self {
            Self {
                replies: Mutex::new(replies.into()),
                calls: Mutex::new(Vec::new()),
            }
        }

        pub(crate) fn ok(body: serde_json::Value) -> Result<XrpcResponse, Failure> {
            Ok(XrpcResponse {
                status: 200,
                body: serde_json::to_vec(&body).expect("fixture should serialize"),
                retry_after: None,
            })
        }

        pub(crate) fn err(status: u16, error: &str) -> Result<XrpcResponse, Failure> {
            Ok(XrpcResponse {
                status,
                body: serde_json::to_vec(&serde_json::json!({ "error": error }))
                    .expect("fixture should serialize"),
                retry_after: None,
            })
        }

        pub(crate) fn taken(&self) -> Vec<XrpcRequest> {
            self.calls
                .lock()
                .expect("lock")
                .iter()
                .map(|(_, request)| request.clone())
                .collect()
        }
    }

    #[async_trait]
    impl Transport for FakeTransport {
        async fn send(&self, pds: &str, request: XrpcRequest) -> Result<XrpcResponse, Failure> {
            self.calls
                .lock()
                .expect("lock")
                .push((pds.to_string(), request));
            self.replies
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or_else(|| Err(Failure::bug("the fake transport ran out of replies")))
        }
    }

    fn response(status: u16, error: &str) -> XrpcResponse {
        XrpcResponse {
            status,
            body: serde_json::to_vec(&serde_json::json!({
                "error": error,
                "message": "because",
            }))
            .expect("fixture should serialize"),
            retry_after: None,
        }
    }

    #[test]
    fn requests_build_their_query_in_order_and_skip_absent_values() {
        let request = XrpcRequest::get("com.atproto.space.listRecords")
            .param("space", "at:space/x")
            .maybe("cursor", None::<String>)
            .maybe("limit", Some("1000"));
        assert_eq!(request.method, Method::Get);
        assert_eq!(
            request.query,
            vec![
                ("space".to_string(), "at:space/x".to_string()),
                ("limit".to_string(), "1000".to_string()),
            ]
        );
        assert!(request.body.is_none());
    }

    #[test]
    fn a_procedure_carries_a_body() {
        let request = XrpcRequest::post("com.atproto.space.applyWrites", b"{}".to_vec());
        assert_eq!(request.method, Method::Post);
        assert_eq!(request.body.as_deref(), Some(&b"{}"[..]));
    }

    #[test]
    fn success_is_any_2xx() {
        for status in [200, 201, 299] {
            assert!(XrpcResponse {
                status,
                body: Vec::new(),
                retry_after: None
            }
            .is_success());
        }
        for status in [199, 300, 400, 500] {
            assert!(!XrpcResponse {
                status,
                body: Vec::new(),
                retry_after: None
            }
            .is_success());
        }
    }

    /// The states of the world that arrive as errors and are not failures.
    #[test]
    fn the_benign_refusals_are_not_failures() {
        for (error, expected) in [
            ("RepoNotFound", Benign::NoRepoYet),
            ("RecordNotFound", Benign::RecordNotFound),
            ("HistoryUnavailable", Benign::HistoryUnavailable),
        ] {
            let failure = classify(&response(400, error));
            assert_eq!(failure.benign(), Some(expected), "{error}");
            assert!(!failure.is_retryable(), "{error} is not a thing to retry");
        }
    }

    /// A space the authority deleted is gone for good. Members' records
    /// survive in their own repos and become unreadable, and nothing can
    /// delete them — so there is nothing to come back for, and the entries
    /// are surfaced rather than retried in silence.
    #[test]
    fn a_deleted_space_is_not_something_to_wait_out() {
        let failure = classify(&response(400, "SpaceDeleted"));
        assert_eq!(failure.disposition, Disposition::Permanent);
        assert!(!failure.is_retryable());
    }

    /// The table of conditions is not exhaustive, and a second implementation
    /// spells undeclared errors its own way. Backing off and trying again
    /// costs a request; treating the unknown as permanent abandons an entry
    /// the user believes is scheduled, over a name nobody standardised.
    #[test]
    fn an_unrecognised_condition_is_retried_rather_than_given_up_on() {
        for status in [400, 409, 418, 422] {
            let failure = classify(&response(status, "SomethingNobodyDeclared"));
            assert!(
                failure.is_retryable(),
                "{status} should be retried, not abandoned"
            );
            assert!(failure.benign().is_none(), "{status} is not success either");
        }
    }

    /// Reversible, so the schedule stays.
    #[test]
    fn an_unwritable_account_or_space_pauses() {
        for error in [
            "RepoTakendown",
            "RepoSuspended",
            "RepoDeactivated",
            "SpaceNotFound",
        ] {
            let failure = classify(&response(400, error));
            assert_eq!(failure.disposition, Disposition::Pause, "{error}");
            assert!(failure.is_retryable(), "{error} should not be given up on");
        }
    }

    #[test]
    fn a_lost_session_or_a_short_grant_is_permanent() {
        for error in [
            "ExpiredToken",
            "InvalidToken",
            "AuthenticationRequired",
            "InvalidRequest",
            "Forbidden",
            "InvalidSwap",
        ] {
            let failure = classify(&response(400, error));
            assert_eq!(failure.disposition, Disposition::Permanent, "{error}");
            assert!(!failure.is_retryable(), "{error}");
        }
    }

    #[test]
    fn rate_limiting_is_expected_traffic_shaping_and_honours_retry_after() {
        let mut response = response(429, "RateLimitExceeded");
        response.retry_after = Some(Duration::from_secs(30));
        let failure = classify(&response);
        assert_eq!(
            failure.disposition,
            Disposition::Retry {
                after: Some(Duration::from_secs(30))
            }
        );
    }

    #[test]
    fn rate_limiting_without_a_retry_after_still_backs_off() {
        let failure = classify(&response(429, ""));
        assert_eq!(failure.disposition, Disposition::Retry { after: None });
        assert_eq!(failure.error, "HTTP 429");
    }

    #[test]
    fn an_unwell_server_is_retried_and_a_rejected_session_is_not() {
        for status in [400, 404, 418, 500, 502, 503] {
            assert_eq!(
                classify(&response(status, "")).disposition,
                Disposition::Retry { after: None },
                "{status}"
            );
        }
        // The two that mean the session itself was refused. Only
        // re-enrolment fixes those, so retrying is the thing that looks
        // healthy and does nothing.
        for status in [401, 403] {
            assert_eq!(
                classify(&response(status, "")).disposition,
                Disposition::Permanent,
                "{status}"
            );
        }
    }

    /// The name decides where there is one: a 400 carrying `RepoNotFound` is
    /// not a failure at all, and a 500 carrying `RepoTakendown` is the account
    /// being unwritable rather than the host being unwell.
    #[test]
    fn the_error_name_outranks_the_status() {
        assert_eq!(
            classify(&response(500, "RepoTakendown")).disposition,
            Disposition::Pause
        );
        assert_eq!(
            classify(&response(200, "RecordNotFound")).benign(),
            Some(Benign::RecordNotFound)
        );
    }

    #[test]
    fn a_body_that_is_not_an_error_object_falls_back_to_the_status() {
        let response = XrpcResponse {
            status: 503,
            body: b"<html>gateway</html>".to_vec(),
            retry_after: None,
        };
        let failure = classify(&response);
        assert_eq!(failure.disposition, Disposition::Retry { after: None });
        assert_eq!(failure.error, "HTTP 503");
        assert_eq!(failure.message, None);
    }

    #[test]
    fn failures_that_never_reached_a_server_are_retryable() {
        let failure = Failure::transport("connection refused");
        assert!(failure.is_retryable());
        assert_eq!(failure.status, None);
        assert!(failure.to_string().contains("connection refused"));

        let failure = Failure::undecodable(200, "trailing garbage");
        assert!(failure.is_retryable());
        assert!(failure.to_string().contains("(200)"));
    }

    #[test]
    fn a_service_bug_is_permanent_and_says_so() {
        let failure = Failure::bug("built a space ref from an unresolved `self`");
        assert_eq!(failure.disposition, Disposition::Permanent);
        assert!(!failure.is_retryable());
        assert!(failure.to_string().starts_with("ServiceBug"));
    }

    #[test]
    fn failures_render_what_an_operator_needs() {
        let failure = classify(&response(400, "InvalidToken"));
        assert_eq!(failure.to_string(), "InvalidToken (400): because");
        assert_eq!(failure.benign(), None);
    }
}
