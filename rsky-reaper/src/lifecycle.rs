//! Where an account is, and whether it is still worth serving.
//!
//! An OAuth session belongs to the host that issued it. When an account
//! migrates, the session does not move with it — the enrolment is simply dead,
//! and nothing announces it. The same silence covers an account that was
//! deactivated, suspended or taken down: the service would discover each of
//! them as a run of failures, days or weeks after the fact, and would go on
//! believing it was purging records for somebody it no longer serves.
//!
//! This asks instead. Re-resolve the DID to find where the account is now, and
//! ask that host how it is doing. Both are cheap, neither needs a session, and
//! the second works precisely when the first has stopped working.
//!
//! # Why the DID is resolved every time
//!
//! A service has to resolve a DID to find a PDS at all. Treating that
//! resolution as permanent is exactly what turns a migration into a silent
//! failure — the session keeps being presented to a host that no longer has
//! the account, and the records the user asked to have deleted stay where they
//! moved to.
//!
//! # Why a migration keeps the schedule
//!
//! The purge records are ordinary records in the user's own repo and travel
//! with it. A service that discarded its schedule would rebuild it from them
//! on the next pass anyway, so keeping it only saves a window — but a service
//! that discarded the *enrolment* would lose the knowledge that this user ever
//! wanted the service at all, and neither party would be reminded.

use crate::xrpc::{classify, Failure, Transport, XrpcRequest};
use async_trait::async_trait;
use rsky_lexicon::com::atproto::sync::{GetRepoStatusOutput, RepoStatus};
use rsky_oauth_client::IdentityResolver;

/// The service entry in a DID document that names an account's PDS.
const PDS_SERVICE_ID: &str = "#atproto_pds";

/// What to do about an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// Serve it, at this host. The host is from the DID document rather than
    /// from anything remembered.
    Active { pds: String },
    /// Not writable right now, but reversibly so. Keep the enrolment and the
    /// schedule; these states end.
    Paused { reason: String },
    /// Not writable, and somebody should look. Keep everything — a takedown
    /// can be lifted — but it is not going to clear on its own.
    Blocked { reason: String },
    /// The account is somewhere else now, so the session this service holds
    /// is for a host that no longer has it. Stop serving, keep the schedule,
    /// and tell the operator: only the user authorizing again fixes it, and
    /// nothing in the protocol can ask them to.
    Moved { from: String, to: String },
    /// There is nothing left to purge.
    Gone,
}

impl Standing {
    /// Whether a pass should run for this account now.
    pub fn is_servable(&self) -> bool {
        matches!(self, Standing::Active { .. })
    }

    /// Whether the enrolment should be removed outright, rather than kept
    /// against the account coming back.
    pub fn is_final(&self) -> bool {
        matches!(self, Standing::Gone)
    }
}

/// Find the account, and ask where it is how it is doing.
///
/// `transport` here is **not** the account's own session: it must be able to
/// reach a host without one, because the case this exists to catch is exactly
/// the one where the session no longer works. `com.atproto.sync.getRepoStatus`
/// needs no authorization.
///
/// `issued_for` is the host the session was issued by, which is what a
/// migration is detected against.
pub async fn check<T: Transport, I: IdentityResolver + ?Sized>(
    identity: &I,
    transport: &T,
    did: &str,
    issued_for: &str,
) -> Result<Standing, Failure> {
    let document = identity
        .resolve_did(did)
        .await
        .map_err(|error| Failure::transport(format!("resolving {did}: {error}")))?
        .ok_or_else(|| {
            // Not "the account is gone": a directory that will not answer
            // looks exactly like one that has nothing to say, and acting on
            // the difference would mean dropping enrolments over an outage.
            Failure::transport(format!("{did} did not resolve"))
        })?;

    let Some(pds) = pds_endpoint(&document) else {
        return Err(Failure::transport(format!(
            "{did} resolves to a document with no {PDS_SERVICE_ID} service"
        )));
    };

    if !same_host(&pds, issued_for) {
        return Ok(Standing::Moved {
            from: issued_for.to_string(),
            to: pds,
        });
    }

    let response = transport
        .send(
            &pds,
            XrpcRequest::get("com.atproto.sync.getRepoStatus").param("did", did),
        )
        .await?;
    if !response.is_success() {
        let failure = classify(&response);
        // A host that does not know the account is not the same as a host
        // that says it is gone. Reported rather than acted on.
        return Err(failure);
    }
    let status: GetRepoStatusOutput = serde_json::from_slice(&response.body)
        .map_err(|error| Failure::undecodable(response.status, error.to_string()))?;
    Ok(standing_from(&pds, &status))
}

fn standing_from(pds: &str, status: &GetRepoStatusOutput) -> Standing {
    if status.active {
        return Standing::Active {
            pds: pds.to_string(),
        };
    }
    match status.status {
        Some(RepoStatus::Deleted) => Standing::Gone,
        Some(RepoStatus::Takedown) => Standing::Blocked {
            reason: "the account has been taken down".to_string(),
        },
        Some(RepoStatus::Suspended) => Standing::Paused {
            reason: "the account is suspended".to_string(),
        },
        Some(RepoStatus::Deactivated) => Standing::Paused {
            reason: "the account is deactivated".to_string(),
        },
        Some(RepoStatus::Desynchronized) => Standing::Paused {
            reason: "the host reports the repo is out of sync".to_string(),
        },
        Some(RepoStatus::Throttled) => Standing::Paused {
            reason: "the host is throttling this account".to_string(),
        },
        // The lexicon says a host making no claim is a host making no claim.
        // Inactive is enough to stop writing; guessing why is not this
        // service's to do.
        None => Standing::Paused {
            reason: "the account is not active and the host gives no reason".to_string(),
        },
    }
}

/// The PDS endpoint from a DID document.
fn pds_endpoint(document: &rsky_identity::types::DidDocument) -> Option<String> {
    document.service.as_ref()?.iter().find_map(|service| {
        // The id may be written as the bare fragment or as the full DID with
        // the fragment appended; both name the same entry.
        service
            .id
            .ends_with(PDS_SERVICE_ID)
            .then(|| service.service_endpoint.clone())
    })
}

/// Whether two service endpoints name the same host.
///
/// Compared without a trailing slash, because one host writes it and another
/// does not and neither means anything by it. Nothing else is normalised: a
/// difference in scheme, port or path is a difference worth noticing, and
/// treating a migration as a formatting quirk is the error that costs a user
/// their deletions.
fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// A [`Transport`] that sends to a host without a session.
///
/// `getRepoStatus` takes no authorization, and the moment this is needed is
/// the moment a session has stopped working, so a transport that needs one
/// would be unable to answer exactly when it is asked.
pub struct PublicTransport {
    client: reqwest::Client,
    timeout: std::time::Duration,
}

impl PublicTransport {
    /// The timeout is applied per request rather than to the client, which
    /// leaves nothing about building one that can fail and so nothing for a
    /// caller to handle that could never happen.
    pub fn new(timeout: std::time::Duration) -> Self {
        Self {
            client: reqwest::Client::default(),
            timeout,
        }
    }
}

impl std::fmt::Debug for PublicTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicTransport").finish_non_exhaustive()
    }
}

#[async_trait]
impl Transport for PublicTransport {
    async fn send(
        &self,
        pds: &str,
        request: XrpcRequest,
    ) -> Result<crate::xrpc::XrpcResponse, Failure> {
        let url = crate::transport::xrpc_url(pds, &request);
        let mut builder = match request.method {
            crate::xrpc::Method::Get => self.client.get(&url),
            crate::xrpc::Method::Post => self.client.post(&url),
        }
        .timeout(self.timeout);
        if let Some(body) = request.body {
            builder = builder
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body);
        }
        let response = builder
            .send()
            .await
            .map_err(|error| Failure::transport(error.to_string()))?;
        let status = response.status().as_u16();
        let retry_after = crate::transport::retry_after(response.headers());
        let body = response
            .bytes()
            .await
            .map_err(|error| Failure::transport(error.to_string()))?
            .to_vec();
        Ok(crate::xrpc::XrpcResponse {
            status,
            body,
            retry_after,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xrpc::tests::FakeTransport;
    use crate::xrpc::{Disposition, XrpcResponse};
    use rsky_identity::types::DidDocument;
    use serde_json::json;

    const ALICE: &str = "did:plc:alice";
    const HOME: &str = "https://pds.example.com";
    const ELSEWHERE: &str = "https://other.example.com";

    /// Resolves one DID to whatever document a test hands it.
    struct Directory(Option<serde_json::Value>);

    #[async_trait]
    impl IdentityResolver for Directory {
        async fn resolve_handle(&self, _handle: &str) -> Result<Option<String>, String> {
            Ok(None)
        }
        async fn resolve_did(&self, _did: &str) -> Result<Option<DidDocument>, String> {
            Ok(self
                .0
                .as_ref()
                .map(|value| serde_json::from_value(value.clone()).expect("a DID document")))
        }
    }

    struct Unreachable;

    #[async_trait]
    impl IdentityResolver for Unreachable {
        async fn resolve_handle(&self, _handle: &str) -> Result<Option<String>, String> {
            Ok(None)
        }
        async fn resolve_did(&self, _did: &str) -> Result<Option<DidDocument>, String> {
            Err("the directory is down".to_string())
        }
    }

    fn document(pds: &str) -> serde_json::Value {
        json!({
            "id": ALICE,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds,
            }],
        })
    }

    fn status(active: bool, status: Option<&str>) -> Result<XrpcResponse, Failure> {
        let mut body = json!({ "did": ALICE, "active": active });
        if let Some(status) = status {
            body["status"] = json!(status);
        }
        FakeTransport::ok(body)
    }

    async fn check_with(
        identity: &dyn IdentityResolver,
        replies: Vec<Result<XrpcResponse, Failure>>,
    ) -> Result<Standing, Failure> {
        check(identity, &FakeTransport::new(replies), ALICE, HOME).await
    }

    #[tokio::test]
    async fn an_active_account_is_served_at_the_host_its_document_names() {
        let standing = check_with(&Directory(Some(document(HOME))), vec![status(true, None)])
            .await
            .expect("should check");
        assert_eq!(
            standing,
            Standing::Active {
                pds: HOME.to_string()
            }
        );
        assert!(standing.is_servable());
        assert!(!standing.is_final());
    }

    /// The session belongs to the host that issued it. A move is detected
    /// before anything is asked of either host, because the old one would
    /// answer about an account it no longer has.
    #[tokio::test]
    async fn an_account_that_moved_stops_being_served_and_nothing_is_asked_of_either_host() {
        let transport = FakeTransport::new(vec![]);
        let standing = check(
            &Directory(Some(document(ELSEWHERE))),
            &transport,
            ALICE,
            HOME,
        )
        .await
        .expect("should check");
        assert_eq!(
            standing,
            Standing::Moved {
                from: HOME.to_string(),
                to: ELSEWHERE.to_string(),
            }
        );
        assert!(!standing.is_servable());
        assert!(!standing.is_final(), "the schedule and enrolment are kept");
        assert!(transport.taken().is_empty());
    }

    /// One host writes a trailing slash and another does not, and neither
    /// means anything by it.
    #[tokio::test]
    async fn a_trailing_slash_is_not_a_migration() {
        let standing = check(
            &Directory(Some(document("https://pds.example.com/"))),
            &FakeTransport::new(vec![status(true, None)]),
            ALICE,
            HOME,
        )
        .await
        .expect("should check");
        assert!(standing.is_servable());
    }

    /// Everything else is a difference worth noticing. Treating a migration as
    /// a formatting quirk is the error that costs a user their deletions.
    #[tokio::test]
    async fn a_different_scheme_or_port_is_a_migration() {
        for pds in [
            "http://pds.example.com",
            "https://pds.example.com:8443",
            "https://pds.example.com/alice",
        ] {
            let standing = check(
                &Directory(Some(document(pds))),
                &FakeTransport::new(vec![]),
                ALICE,
                HOME,
            )
            .await
            .expect("should check");
            assert!(
                matches!(standing, Standing::Moved { .. }),
                "{pds} should read as a move"
            );
        }
    }

    #[tokio::test]
    async fn the_reversible_states_pause_and_keep_everything() {
        for (reported, fragment) in [
            ("suspended", "suspended"),
            ("deactivated", "deactivated"),
            ("desynchronized", "out of sync"),
            ("throttled", "throttling"),
        ] {
            let standing = check_with(
                &Directory(Some(document(HOME))),
                vec![status(false, Some(reported))],
            )
            .await
            .expect("should check");
            match &standing {
                Standing::Paused { reason } => assert!(reason.contains(fragment), "{reported}"),
                other => panic!("{reported} should pause, got {other:?}"),
            }
            assert!(!standing.is_servable());
            assert!(!standing.is_final());
        }
    }

    /// A takedown can be lifted, so nothing is thrown away — but it is not
    /// going to clear on its own, and the operator is the only one who can
    /// look.
    #[tokio::test]
    async fn a_takedown_is_held_rather_than_dropped_and_is_worth_surfacing() {
        let standing = check_with(
            &Directory(Some(document(HOME))),
            vec![status(false, Some("takendown"))],
        )
        .await
        .expect("should check");
        assert_eq!(
            standing,
            Standing::Blocked {
                reason: "the account has been taken down".to_string()
            }
        );
        assert!(!standing.is_final(), "a takedown can be lifted");
    }

    #[tokio::test]
    async fn a_deleted_account_has_nothing_left_to_purge() {
        let standing = check_with(
            &Directory(Some(document(HOME))),
            vec![status(false, Some("deleted"))],
        )
        .await
        .expect("should check");
        assert_eq!(standing, Standing::Gone);
        assert!(standing.is_final());
    }

    /// The lexicon says a host making no claim is a host making no claim.
    /// Inactive is enough to stop writing; guessing why is not this service's
    /// to do.
    #[tokio::test]
    async fn an_inactive_account_with_no_reason_pauses() {
        let standing = check_with(&Directory(Some(document(HOME))), vec![status(false, None)])
            .await
            .expect("should check");
        match standing {
            Standing::Paused { reason } => assert!(reason.contains("no reason")),
            other => panic!("expected a pause, got {other:?}"),
        }
    }

    /// A directory that will not answer looks exactly like one that has
    /// nothing to say. Dropping enrolments over an outage is not a trade worth
    /// making.
    #[tokio::test]
    async fn a_directory_that_is_down_is_retryable_rather_than_fatal() {
        let failure = check_with(&Unreachable, vec![])
            .await
            .expect_err("should fail");
        assert!(failure.is_retryable());
        assert!(failure.to_string().contains("the directory is down"));
    }

    #[tokio::test]
    async fn a_did_that_does_not_resolve_is_retryable_rather_than_gone() {
        let failure = check_with(&Directory(None), vec![])
            .await
            .expect_err("should fail");
        assert!(failure.is_retryable());
        assert!(failure.to_string().contains("did not resolve"));
    }

    #[tokio::test]
    async fn a_document_with_no_pds_entry_is_reported_rather_than_guessed_at() {
        let identity = Directory(Some(json!({ "id": ALICE, "service": [] })));
        let failure = check_with(&identity, vec![])
            .await
            .expect_err("should fail");
        assert!(failure.to_string().contains("no #atproto_pds"));

        let identity = Directory(Some(json!({ "id": ALICE })));
        assert!(check_with(&identity, vec![]).await.is_err());
    }

    /// A DID document may write the service id in full rather than as a bare
    /// fragment, and both name the same entry.
    #[tokio::test]
    async fn a_fully_qualified_service_id_is_the_same_entry() {
        let identity = Directory(Some(json!({
            "id": ALICE,
            "service": [{
                "id": format!("{ALICE}#atproto_pds"),
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": HOME,
            }],
        })));
        let standing = check_with(&identity, vec![status(true, None)])
            .await
            .expect("should check");
        assert!(standing.is_servable());
    }

    #[tokio::test]
    async fn a_host_that_refuses_the_question_is_reported_rather_than_acted_on() {
        let failure = check_with(
            &Directory(Some(document(HOME))),
            vec![FakeTransport::err(400, "RepoNotFound")],
        )
        .await
        .expect_err("should fail");
        assert_ne!(failure.disposition, Disposition::Permanent);
    }

    #[tokio::test]
    async fn an_answer_that_will_not_decode_is_retryable() {
        let failure = check_with(
            &Directory(Some(document(HOME))),
            vec![Ok(XrpcResponse {
                status: 200,
                body: b"not json".to_vec(),
                retry_after: None,
            })],
        )
        .await
        .expect_err("should fail");
        assert!(failure.is_retryable());
    }

    #[tokio::test]
    async fn the_question_is_asked_of_the_host_the_document_named() {
        let transport = FakeTransport::new(vec![status(true, None)]);
        check(&Directory(Some(document(HOME))), &transport, ALICE, HOME)
            .await
            .expect("should check");
        let calls = transport.calls.lock().expect("lock");
        assert_eq!(calls[0].0, HOME);
        assert_eq!(calls[0].1.nsid, "com.atproto.sync.getRepoStatus");
        assert_eq!(
            calls[0].1.query,
            vec![("did".to_string(), ALICE.to_string())]
        );
    }

    mod public_transport {
        use super::*;
        use wiremock::matchers::{method as http_method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        #[tokio::test]
        async fn it_asks_without_a_session() {
            let server = MockServer::start().await;
            Mock::given(http_method("GET"))
                .and(path("/xrpc/com.atproto.sync.getRepoStatus"))
                .respond_with(move |request: &wiremock::Request| {
                    assert!(
                        request.headers.get("authorization").is_none(),
                        "this endpoint takes no authorization, and the moment it is needed is \
                         the moment a session has stopped working"
                    );
                    ResponseTemplate::new(200)
                        .set_body_string(r#"{"did":"did:plc:alice","active":true}"#)
                })
                .mount(&server)
                .await;

            let transport = PublicTransport::new(std::time::Duration::from_secs(5));
            let standing = check(
                &Directory(Some(document(&server.uri()))),
                &transport,
                ALICE,
                &server.uri(),
            )
            .await
            .expect("should check");
            assert!(standing.is_servable());
        }

        #[tokio::test]
        async fn it_carries_a_body_and_a_retry_after_through() {
            let server = MockServer::start().await;
            Mock::given(http_method("POST"))
                .and(path("/xrpc/com.atproto.space.applyWrites"))
                .respond_with(
                    ResponseTemplate::new(429)
                        .insert_header("retry-after", "7")
                        .set_body_string(r#"{"error":"RateLimitExceeded"}"#),
                )
                .mount(&server)
                .await;
            let transport = PublicTransport::new(std::time::Duration::from_secs(5));
            let response = transport
                .send(
                    &server.uri(),
                    XrpcRequest::post("com.atproto.space.applyWrites", b"{}".to_vec()),
                )
                .await
                .expect("should send");
            assert_eq!(response.status, 429);
            assert_eq!(
                response.retry_after,
                Some(std::time::Duration::from_secs(7))
            );
        }

        #[tokio::test]
        async fn a_host_that_cannot_be_reached_is_retryable() {
            let transport = PublicTransport::new(std::time::Duration::from_secs(1));
            let failure = transport
                .send(
                    "http://127.0.0.1:1",
                    XrpcRequest::get("com.atproto.sync.getRepoStatus"),
                )
                .await
                .expect_err("should fail");
            assert!(failure.is_retryable());
        }

        #[test]
        fn it_does_not_print_what_it_holds() {
            let transport = PublicTransport::new(std::time::Duration::from_secs(1));
            assert!(format!("{transport:?}").contains("PublicTransport"));
        }
    }
}
