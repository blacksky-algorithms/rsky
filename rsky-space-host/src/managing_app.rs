//! The managing-app access check (spec §managedspace).
//!
//! Under the `managedspace` policy the authority does NOT read the access
//! decision itself: it asks the space's `managingApp`, authenticated with a
//! service-auth JWT so the app can verify the call originates from the
//! space's authority. Reads and writes are checked separately.
//!
//! # Three methods, one question
//!
//! The method has been named three ways, and managing apps in the wild answer
//! each, so the authority tries them in [`CheckMethod::CHAIN`] order:
//!
//! 1. `com.atproto.managedspace.checkAccess` -- the 0016 beta (and the
//!    reference since 2026-11-04): `{space, repo, clientId}`, answering both
//!    `{read, write}`. Its `space` is a `space-ref`, so it is sent in the
//!    beta's `at:space/` form.
//! 2. `com.atproto.managedspace.checkUserAccess` -- the 2026-10-29 spaces
//!    alpha: `{space, user, access, clientId}`, answering `{authorized}`.
//! 3. `com.atproto.simplespace.checkUserAccess` -- the API before the
//!    alphas, which Acorn's feed service still serves: `{space, did,
//!    clientId}`, answering `{allowed}`. It has no access kind, so one answer
//!    stands for reads and writes alike, as it did under that API.
//!
//! It moves on only when a method is **not served** -- `404` or `501` without
//! an XRPC error naming anything but `MethodNotImplemented` -- never on an
//! answer, a refusal, or any other error, so a "no" can never become a "yes"
//! by asking elsewhere. Each call is signed for its own method (`lxm`). The
//! method an app answered is remembered for the endpoints asked most recently,
//! so an app on a later method seldom pays the extra round trips.

use async_trait::async_trait;
use lru::LruCache;
use rsky_identity::safe_fetch::SafeClient;
use rsky_lexicon::com::atproto::managedspace::{Access, CheckUserAccessOutput};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use crate::error::{HostError, Result};
use crate::keys::{service_endpoint_from_doc, DocSource};
use crate::service_jwt;
use crate::signing::Signer;

pub const CHECK_USER_ACCESS_LXM: &str = "com.atproto.managedspace.checkUserAccess";
pub const CHECK_ACCESS_LXM: &str = "com.atproto.managedspace.checkAccess";
pub const LEGACY_CHECK_USER_ACCESS_LXM: &str = "com.atproto.simplespace.checkUserAccess";
/// More than any of the three methods' answers needs.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// A method a managing app may answer the access check on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckMethod {
    /// `com.atproto.managedspace.checkUserAccess`, the 2026-10-29 alpha.
    CheckUserAccess,
    /// `com.atproto.managedspace.checkAccess`, the reference since 2026-11-04.
    CheckAccess,
    /// `com.atproto.simplespace.checkUserAccess`, the API before the alphas.
    LegacySimplespace,
}

impl CheckMethod {
    /// The order the methods are tried in: the 0016 beta's, then the
    /// alpha's, then the one from before the alphas.
    pub const CHAIN: [CheckMethod; 3] = [
        CheckMethod::CheckAccess,
        CheckMethod::CheckUserAccess,
        CheckMethod::LegacySimplespace,
    ];

    /// The method's NSID, also the `lxm` its service auth carries.
    pub fn nsid(self) -> &'static str {
        match self {
            CheckMethod::CheckUserAccess => CHECK_USER_ACCESS_LXM,
            CheckMethod::CheckAccess => CHECK_ACCESS_LXM,
            CheckMethod::LegacySimplespace => LEGACY_CHECK_USER_ACCESS_LXM,
        }
    }
}

/// `com.atproto.managedspace.checkAccess`'s answer.
#[derive(Deserialize)]
struct CheckAccessOutput {
    read: Option<bool>,
    write: Option<bool>,
}

/// How many endpoints' methods are remembered.
const MAX_REMEMBERED: NonZeroUsize = NonZeroUsize::new(1_000).unwrap();

/// The method each managing-app endpoint last answered on. Whoever configures
/// a space names its endpoint, so each is kept as a hash.
fn answered_by() -> MutexGuard<'static, LruCache<[u8; 32], CheckMethod>> {
    static ANSWERED_BY: LazyLock<Mutex<LruCache<[u8; 32], CheckMethod>>> =
        LazyLock::new(|| Mutex::new(LruCache::new(MAX_REMEMBERED)));
    ANSWERED_BY.lock().unwrap_or_else(PoisonError::into_inner)
}

fn endpoint_key(endpoint: &str) -> [u8; 32] {
    Sha256::digest(endpoint).into()
}

/// Whether a response says the method is not served at all, as opposed to an
/// answer or an error from a method that is. `501` is XRPC's
/// `MethodNotImplemented`; a `404` is what a server with no such route
/// answers, unless its body is an XRPC error naming something else, which
/// only a served method would send.
fn not_served(status: reqwest::StatusCode, body: &[u8]) -> bool {
    if status != reqwest::StatusCode::NOT_FOUND && status != reqwest::StatusCode::NOT_IMPLEMENTED {
        return false;
    }
    #[derive(Deserialize)]
    struct XrpcError {
        error: Option<String>,
    }
    match serde_json::from_slice::<XrpcError>(body)
        .ok()
        .and_then(|e| e.error)
    {
        Some(error) => error == "MethodNotImplemented",
        None => true,
    }
}

/// Asks the managing app whether a user may read or write a space.
#[async_trait]
pub trait ManagingAppClient: Send + Sync {
    async fn check_user_access(
        &self,
        space: &str,
        user_did: &str,
        access: Access,
        client_id: Option<&str>,
    ) -> Result<bool>;

    /// Ask about a request that names no user: a read with no delegation
    /// token. The authority passes the account "when it has" one (proposal
    /// §Managed space), and `checkAccess` requires only `space`, so an app
    /// may open a space to anyone.
    ///
    /// Only an app that can be asked without a user is asked. The default
    /// answers no.
    async fn check_anonymous_access(
        &self,
        _space: &str,
        _access: Access,
        _client_id: Option<&str>,
    ) -> Result<bool> {
        Ok(false)
    }
}

/// Split a service identifier into its DID and, when it has one, its
/// fragment. The fragment is optional (`did:web:example.com` or
/// `did:web:example.com#forum`), as upstream `atproto-pds` reads it; an empty
/// one (`did:web:example.com#`) is not a fragment and is refused.
pub fn split_service_id(service_id: &str) -> Result<(&str, Option<&str>)> {
    let invalid = || HostError::ManagingApp(format!("invalid service identifier: {service_id}"));
    let (did, fragment) = match service_id.split_once('#') {
        Some((_, "")) => return Err(invalid()),
        Some((did, fragment)) => (did, Some(fragment)),
        None => (service_id, None),
    };
    if !did.starts_with("did:") || did.len() <= "did:".len() {
        return Err(invalid());
    }
    Ok((did, fragment))
}

/// HTTP [`ManagingAppClient`]: resolves the managing app's service endpoint from
/// its DID document and asks it with authority service auth, on the first
/// method of [`CheckMethod::CHAIN`] it serves. Whoever configures the space
/// chooses that endpoint, so it is only reached through the [`SafeClient`].
pub struct HttpManagingApp {
    service_id: String,
    authority_did: String,
    signer: Signer,
    docs: Arc<dyn DocSource>,
    client: SafeClient,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
    jti: Arc<dyn Fn() -> String + Send + Sync>,
}

impl HttpManagingApp {
    pub fn new(
        service_id: String,
        authority_did: String,
        signer: Signer,
        docs: Arc<dyn DocSource>,
        client: SafeClient,
        now: Arc<dyn Fn() -> u64 + Send + Sync>,
        jti: Arc<dyn Fn() -> String + Send + Sync>,
    ) -> Self {
        Self {
            service_id,
            authority_did,
            signer,
            docs,
            client,
            now,
            jti,
        }
    }

    async fn endpoint(&self) -> Result<String> {
        let (did, fragment) = split_service_id(&self.service_id)?;
        let doc = self.docs.did_document(did).await?;
        // With no fragment, the document's first service, as upstream
        // `atproto-pds` resolves one (`space::recipient`).
        match fragment {
            Some(fragment) => service_endpoint_from_doc(&doc, fragment),
            None => doc
                .service
                .as_deref()
                .and_then(|services| services.first())
                .map(|s| s.service_endpoint.clone())
                .ok_or_else(|| HostError::Resolution(format!("{}: no service", doc.id))),
        }
    }

    /// Ask `endpoint` on one method. `Ok(None)` when the method is not
    /// served there; otherwise the decision, or the error the served method
    /// answered with.
    async fn ask(
        &self,
        endpoint: &str,
        method: CheckMethod,
        space: &str,
        user_did: Option<&str>,
        access: Access,
        client_id: Option<&str>,
    ) -> Result<Option<bool>> {
        let nsid = method.nsid();
        let token = service_jwt::mint(
            &self.signer,
            &self.authority_did,
            &self.service_id,
            nsid,
            (self.now)(),
            (self.jti)(),
        )?;
        let access_str = match access {
            Access::Read => "read",
            Access::Write => "write",
        };
        // The beta's `checkAccess` takes a `space-ref`, which has no `at://`
        // form; the older methods take the space as they always have.
        let space_ref = match rsky_space::space_id::SpaceId::parse(space) {
            Ok(id) => id.space_ref(),
            Err(_) => space.to_string(),
        };
        let mut query: Vec<(&str, &str)> = match method {
            CheckMethod::CheckUserAccess => vec![("space", space), ("access", access_str)],
            // One call answers both kinds of access.
            CheckMethod::CheckAccess => vec![("space", &space_ref)],
            CheckMethod::LegacySimplespace => vec![("space", space)],
        };
        // The account asked about. Only `checkAccess` is ever asked without
        // one: `repo` is optional there and required by the older two.
        if let Some(user_did) = user_did {
            match method {
                // `user` is the alpha's name for the user. `did`, the name
                // rsky sent before, rides beside it for managing apps built
                // to that.
                CheckMethod::CheckUserAccess => {
                    query.push(("user", user_did));
                    query.push(("did", user_did));
                }
                CheckMethod::CheckAccess => query.push(("repo", user_did)),
                CheckMethod::LegacySimplespace => query.push(("did", user_did)),
            }
        }
        if let Some(client_id) = client_id {
            query.push(("clientId", client_id));
        }
        let url = self
            .client
            .checked(&format!("{}/xrpc/{nsid}", endpoint.trim_end_matches('/')))
            .map_err(|e| HostError::ManagingApp(e.to_string()))?;
        let response = self
            .client
            .transport()
            .get(url)
            .query(&query)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| HostError::ManagingApp(e.to_string()))?;
        let (status, body) = SafeClient::read_bounded(response, MAX_ANSWER_BYTES)
            .await
            .map_err(|e| HostError::ManagingApp(e.to_string()))?;
        if not_served(status, &body) {
            return Ok(None);
        }
        // A served method's error -- a 403 included, which is how the legacy
        // method says the caller or client is not approved -- is no decision:
        // an error, so the caller can tell it from a refusal and retry.
        if !status.is_success() {
            return Err(HostError::ManagingApp(format!("{nsid} returned {status}")));
        }
        let decision = match method {
            CheckMethod::CheckUserAccess | CheckMethod::LegacySimplespace => {
                let output: CheckUserAccessOutput = serde_json::from_slice(&body)
                    .map_err(|e| HostError::ManagingApp(e.to_string()))?;
                if output.decision() == Some(false) {
                    tracing::debug!(space, ?user_did, reason = ?output.reason, "managing app denied access");
                }
                output.decision()
            }
            CheckMethod::CheckAccess => {
                let output: CheckAccessOutput = serde_json::from_slice(&body)
                    .map_err(|e| HostError::ManagingApp(e.to_string()))?;
                match access {
                    Access::Read => output.read,
                    Access::Write => output.write,
                }
            }
        };
        // An answer naming no decision is no answer.
        decision
            .map(Some)
            .ok_or_else(|| HostError::ManagingApp(format!("{nsid} answered no decision")))
    }
}

#[async_trait]
impl ManagingAppClient for HttpManagingApp {
    async fn check_user_access(
        &self,
        space: &str,
        user_did: &str,
        access: Access,
        client_id: Option<&str>,
    ) -> Result<bool> {
        let endpoint = self.endpoint().await?;
        // The method this endpoint answered on before goes first; the rest
        // follow in chain order, so an app that changes method is followed.
        let key = endpoint_key(&endpoint);
        let remembered = answered_by().get(&key).copied();
        let order = remembered.into_iter().chain(
            CheckMethod::CHAIN
                .into_iter()
                .filter(|m| Some(*m) != remembered),
        );
        for method in order {
            let answer = self
                .ask(&endpoint, method, space, Some(user_did), access, client_id)
                .await?;
            if let Some(allowed) = answer {
                answered_by().put(key, method);
                return Ok(allowed);
            }
            tracing::debug!(%endpoint, method = method.nsid(), "managing app does not serve this method");
        }
        Err(HostError::ManagingApp(format!(
            "{endpoint} serves no access-check method"
        )))
    }

    async fn check_anonymous_access(
        &self,
        space: &str,
        access: Access,
        client_id: Option<&str>,
    ) -> Result<bool> {
        let endpoint = self.endpoint().await?;
        // An app that does not serve `checkAccess` cannot be asked about
        // nobody, and the methods it does serve are not tried in its place.
        let decision = self
            .ask(
                &endpoint,
                CheckMethod::CheckAccess,
                space,
                None,
                access,
                client_id,
            )
            .await?;
        Ok(decision.unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::test_signer;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rsky_identity::safe_fetch::NetworkPolicy;
    use rsky_identity::types::{DidDocument, Service};
    use std::time::Duration;
    use wiremock::matchers::{method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SPACE: &str = "at://did:plc:auth/space/community.blacksky.feed/main";
    const APP_DID: &str = "did:web:app.example.com";

    struct FixedDoc(DidDocument);
    #[async_trait]
    impl DocSource for FixedDoc {
        async fn did_document(&self, _did: &str) -> Result<DidDocument> {
            Ok(self.0.clone())
        }
    }

    struct AppDoc(String);
    #[async_trait]
    impl DocSource for AppDoc {
        async fn did_document(&self, did: &str) -> Result<DidDocument> {
            Ok(DidDocument {
                context: None,
                id: did.to_string(),
                also_known_as: None,
                verification_method: None,
                service: Some(vec![Service {
                    id: format!("{did}#managing_app"),
                    r#type: "ManagingApp".to_string(),
                    service_endpoint: self.0.clone(),
                }]),
            })
        }
    }

    const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

    fn outbound(policy: NetworkPolicy, timeout: Duration) -> SafeClient {
        SafeClient::new(policy, timeout).unwrap()
    }

    /// A client for the app at `endpoint`, with no method remembered for it:
    /// wiremock reuses its servers across tests, so an endpoint may come with
    /// the method an earlier test's app answered on.
    fn client(endpoint: &str, timeout: Duration) -> HttpManagingApp {
        answered_by().pop(&endpoint_key(endpoint));
        HttpManagingApp::new(
            format!("{APP_DID}#managing_app"),
            "did:plc:auth".to_string(),
            test_signer(),
            Arc::new(AppDoc(endpoint.to_string())),
            outbound(NetworkPolicy::PERMISSIVE, timeout),
            Arc::new(|| 1000),
            Arc::new(|| "jti-fixed".to_string()),
        )
    }

    /// Without a fragment, the document's first service is the endpoint.
    ///
    /// `managingApp` may name a bare DID rather than a `did#serviceId`, and
    /// upstream `atproto-pds` resolves that to the document's first service
    /// (`space::recipient`). A document with no services at all is a
    /// resolution failure rather than a silent one, which matters because
    /// the alternative is asking nobody and treating the answer as a refusal.
    #[tokio::test]
    async fn a_service_id_with_no_fragment_takes_the_first_service() {
        let server = MockServer::start().await;
        let with_doc = |doc: DidDocument| {
            HttpManagingApp::new(
                APP_DID.to_string(),
                "did:plc:auth".to_string(),
                test_signer(),
                Arc::new(FixedDoc(doc)),
                outbound(NetworkPolicy::PERMISSIVE, DEFAULT_TIMEOUT),
                Arc::new(|| 1000),
                Arc::new(|| "jti-fixed".to_string()),
            )
        };
        let endpoint = server.uri();
        let one_service = DidDocument {
            context: None,
            id: APP_DID.to_string(),
            also_known_as: None,
            verification_method: None,
            service: Some(vec![Service {
                id: format!("{APP_DID}#whatever"),
                r#type: "ManagingApp".to_string(),
                service_endpoint: endpoint.clone(),
            }]),
        };
        assert_eq!(
            with_doc(one_service).endpoint().await.expect("resolves"),
            endpoint
        );

        for empty in [None, Some(vec![])] {
            let doc = DidDocument {
                context: None,
                id: APP_DID.to_string(),
                also_known_as: None,
                verification_method: None,
                service: empty,
            };
            let error = with_doc(doc)
                .endpoint()
                .await
                .expect_err("a document with no service cannot resolve")
                .to_string();
            assert!(error.contains("no service"), "unexpected: {error}");
        }
    }

    /// A space the addressing rules cannot parse is passed through as given.
    ///
    /// The beta's `checkAccess` takes a space-ref, which is derived from a
    /// parsed space id. When the string will not parse there is nothing to
    /// derive, and sending it unchanged lets the app decide rather than
    /// having this host refuse on its behalf.
    #[tokio::test]
    async fn an_unparseable_space_is_sent_to_the_app_unchanged() {
        let server = MockServer::start().await;
        // Matching on the raw string is the assertion: the mock answers only
        // if the request carried the space exactly as given. `expect(1)`,
        // checked on drop, then says it was asked once. What the app replies
        // does not matter here -- the point is which space reached it.
        Mock::given(method("GET"))
            .and(query_param("space", "not a space uri"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1..)
            .mount(&server)
            .await;
        let app = client(&server.uri(), Duration::from_secs(5));
        let _ = app
            .check_user_access("not a space uri", "did:plc:member", Access::Read, None)
            .await;
    }

    /// An app on the alpha's `checkUserAccess` only: `checkAccess`, asked
    /// first, is not served, and the alpha method decides.
    #[tokio::test]
    async fn allow_path_sends_service_auth_jwt_with_expected_claims() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/xrpc/{CHECK_USER_ACCESS_LXM}")))
            .and(query_param("space", SPACE))
            // The 2026-10-29 alpha's `user`, and the earlier `did` beside it.
            .and(query_param("user", "did:plc:member"))
            .and(query_param("did", "did:plc:member"))
            .and(query_param("access", "read"))
            .and(query_param("clientId", "https://app.example.com/client"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"authorized": true})),
            )
            .mount(&server)
            .await;

        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        let allowed = app
            .check_user_access(
                SPACE,
                "did:plc:member",
                Access::Read,
                Some("https://app.example.com/client"),
            )
            .await
            .unwrap();
        assert!(allowed);

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].url.path(), format!("/xrpc/{CHECK_ACCESS_LXM}"));
        let auth = requests[1].headers.get("authorization").unwrap();
        let jwt = auth.to_str().unwrap().strip_prefix("Bearer ").unwrap();
        let claims = crate::service_jwt::verify(
            jwt,
            &[&format!("{APP_DID}#managing_app")],
            CHECK_USER_ACCESS_LXM,
            test_signer().did_key(),
            1000,
        )
        .unwrap();
        assert_eq!(claims.iss, "did:plc:auth");
        assert_eq!(claims.aud, format!("{APP_DID}#managing_app"));
        assert_eq!(claims.lxm.as_deref(), Some(CHECK_USER_ACCESS_LXM));
        assert_eq!(claims.exp, 1060);
        // Payload jti matches the injected nonce.
        let payload = URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["jti"], "jti-fixed");
    }

    #[tokio::test]
    async fn deny_path_returns_false_without_client_id() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"read": false, "write": false, "reason": "not a member"}),
            ))
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        let allowed = app
            .check_user_access(SPACE, "did:plc:stranger", Access::Write, None)
            .await
            .unwrap();
        assert!(!allowed);
        // No clientId param when there is no attested client.
        let requests = server.received_requests().await.unwrap();
        assert!(!requests[0].url.query().unwrap().contains("clientId"));
    }

    #[tokio::test]
    async fn server_error_and_bad_body_are_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        let res = app
            .check_user_access(SPACE, "did:plc:member", Access::Read, None)
            .await;
        assert!(matches!(res, Err(HostError::ManagingApp(msg)) if msg.contains("500")));

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        assert!(app
            .check_user_access(SPACE, "did:plc:member", Access::Read, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn timeout_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"allowed": true}))
                    .set_delay(Duration::from_secs(2)),
            )
            .mount(&server)
            .await;
        let app = client(&server.uri(), Duration::from_millis(100));
        let res = app
            .check_user_access(SPACE, "did:plc:member", Access::Read, None)
            .await;
        assert!(matches!(res, Err(HostError::ManagingApp(_))));
    }

    /// The `lxm` of each request a mock received, in order.
    async fn lxms(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| {
                let auth = r.headers.get("authorization").unwrap().to_str().unwrap();
                let jwt = auth.strip_prefix("Bearer ").unwrap();
                let payload = URL_SAFE_NO_PAD
                    .decode(jwt.split('.').nth(1).unwrap())
                    .unwrap();
                let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                payload["lxm"].as_str().unwrap().to_string()
            })
            .collect()
    }

    #[test]
    fn not_served_is_a_missing_route_not_an_answer() {
        use reqwest::StatusCode;
        assert!(not_served(StatusCode::NOT_FOUND, b"<html>404</html>"));
        assert!(not_served(StatusCode::NOT_FOUND, b""));
        assert!(not_served(
            StatusCode::NOT_IMPLEMENTED,
            br#"{"error":"MethodNotImplemented"}"#
        ));
        assert!(not_served(
            StatusCode::NOT_FOUND,
            br#"{"error":"MethodNotImplemented"}"#
        ));
        // A served method's own error is an answer, whatever its status.
        assert!(!not_served(
            StatusCode::NOT_FOUND,
            br#"{"error":"SpaceNotFound"}"#
        ));
        assert!(!not_served(StatusCode::FORBIDDEN, b""));
        assert!(!not_served(StatusCode::BAD_REQUEST, b""));
        assert!(!not_served(StatusCode::INTERNAL_SERVER_ERROR, b""));
    }

    /// The 0016 beta's `checkAccess` is asked first, naming the space in the
    /// beta's `at:space/` form (its `space` is a `space-ref`; the beta has no
    /// `at://` form of a space). An app that answers it is asked nothing
    /// else, whatever else it serves.
    #[tokio::test]
    async fn check_access_is_asked_first_with_the_beta_space_ref() {
        let server = MockServer::start().await;
        Mock::given(path(format!("/xrpc/{CHECK_ACCESS_LXM}")))
            .and(query_param(
                "space",
                "at:space/did:plc:auth/community.blacksky.feed/main",
            ))
            .and(query_param("repo", "did:plc:member"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"read": true, "write": false})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"authorized": true, "allowed": true})),
            )
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        assert!(app
            .check_user_access(SPACE, "did:plc:member", Access::Read, None)
            .await
            .unwrap());
        assert!(!app
            .check_user_access(SPACE, "did:plc:member", Access::Write, None)
            .await
            .unwrap());
        assert_eq!(lxms(&server).await, [CHECK_ACCESS_LXM, CHECK_ACCESS_LXM]);
    }

    /// A request that names no user -- a read with no delegation token -- is
    /// put to `checkAccess` with no `repo`, and the app's answer decides. The
    /// reference asks the same way, and an app may open a space to anyone.
    #[tokio::test]
    async fn check_access_is_asked_about_nobody_with_no_repo() {
        let server = MockServer::start().await;
        Mock::given(path(format!("/xrpc/{CHECK_ACCESS_LXM}")))
            .and(query_param(
                "space",
                "at:space/did:plc:auth/community.blacksky.feed/main",
            ))
            .and(query_param_is_missing("repo"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"read": true, "write": false})),
            )
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        assert!(app
            .check_anonymous_access(SPACE, Access::Read, None)
            .await
            .unwrap());
        assert!(!app
            .check_anonymous_access(SPACE, Access::Write, None)
            .await
            .unwrap());
        assert_eq!(lxms(&server).await, [CHECK_ACCESS_LXM, CHECK_ACCESS_LXM]);
    }

    /// An app that does not serve `checkAccess` cannot be asked about nobody:
    /// the two older methods require a user. The answer is no, and neither of
    /// them is tried in its place.
    #[tokio::test]
    async fn an_app_without_check_access_is_not_asked_about_nobody() {
        let server = MockServer::start().await;
        Mock::given(path(format!("/xrpc/{CHECK_ACCESS_LXM}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"authorized": true, "allowed": true})),
            )
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        assert!(!app
            .check_anonymous_access(SPACE, Access::Read, None)
            .await
            .unwrap());
        assert_eq!(lxms(&server).await, [CHECK_ACCESS_LXM]);
    }

    /// The trait's default: a client that has no way to ask about nobody
    /// answers no.
    #[tokio::test]
    async fn a_client_that_cannot_ask_about_nobody_answers_no() {
        struct UsersOnly;
        #[async_trait]
        impl ManagingAppClient for UsersOnly {
            async fn check_user_access(
                &self,
                _: &str,
                _: &str,
                _: Access,
                _: Option<&str>,
            ) -> Result<bool> {
                Ok(true)
            }
        }
        assert!(UsersOnly
            .check_user_access(SPACE, "did:plc:member", Access::Read, None)
            .await
            .unwrap());
        assert!(!UsersOnly
            .check_anonymous_access(SPACE, Access::Read, None)
            .await
            .unwrap());
    }

    /// An app on the alpha's `checkUserAccess`: `checkAccess` is not
    /// implemented, so the authority asks the alpha method with `user` and
    /// the access kind, signed for it. The second check goes straight there.
    #[tokio::test]
    async fn falls_back_to_check_user_access_and_remembers_it() {
        let server = MockServer::start().await;
        Mock::given(path(format!("/xrpc/{CHECK_ACCESS_LXM}")))
            .respond_with(
                ResponseTemplate::new(501)
                    .set_body_json(serde_json::json!({"error": "MethodNotImplemented"})),
            )
            .mount(&server)
            .await;
        Mock::given(path(format!("/xrpc/{CHECK_USER_ACCESS_LXM}")))
            .and(query_param("space", SPACE))
            .and(query_param("user", "did:plc:member"))
            .and(query_param("access", "read"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"authorized": true})),
            )
            .mount(&server)
            .await;
        Mock::given(path(format!("/xrpc/{CHECK_USER_ACCESS_LXM}")))
            .and(query_param("access", "write"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"authorized": false})),
            )
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        let read = app
            .check_user_access(SPACE, "did:plc:member", Access::Read, None)
            .await
            .unwrap();
        let write = app
            .check_user_access(SPACE, "did:plc:member", Access::Write, None)
            .await
            .unwrap();
        assert!(read);
        assert!(!write);
        assert_eq!(
            lxms(&server).await,
            [
                CHECK_ACCESS_LXM,
                CHECK_USER_ACCESS_LXM,
                CHECK_USER_ACCESS_LXM
            ]
        );
    }

    /// An app on the legacy simplespace method, as Acorn's feed service is:
    /// a server with no route for either managedspace method answers a bare
    /// 404, and the legacy method's `{allowed}` decides reads and writes.
    #[tokio::test]
    async fn falls_back_to_the_legacy_simplespace_method() {
        let server = MockServer::start().await;
        Mock::given(path(format!("/xrpc/{LEGACY_CHECK_USER_ACCESS_LXM}")))
            .and(query_param("space", SPACE))
            .and(query_param("did", "did:plc:member"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"allowed": true})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404).set_body_string("<html>Not Found</html>"))
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        assert!(app
            .check_user_access(
                SPACE,
                "did:plc:member",
                Access::Read,
                Some("https://app.example.com/client")
            )
            .await
            .unwrap());
        assert_eq!(
            lxms(&server).await,
            [
                CHECK_ACCESS_LXM,
                CHECK_USER_ACCESS_LXM,
                LEGACY_CHECK_USER_ACCESS_LXM
            ]
        );
        // The attested client reaches the legacy method too.
        let requests = server.received_requests().await.unwrap();
        assert!(requests[2].url.query().unwrap().contains("clientId="));
        // The same answer stands for a write, asked straight on the legacy
        // method this time.
        assert!(app
            .check_user_access(SPACE, "did:plc:member", Access::Write, None)
            .await
            .unwrap());
        assert_eq!(lxms(&server).await[3..], [LEGACY_CHECK_USER_ACCESS_LXM]);
    }

    /// A served method's refusal or error is final: nothing else is asked, so
    /// a "no" never becomes a "yes" elsewhere.
    #[tokio::test]
    async fn an_answer_or_an_error_never_falls_back() {
        for response in [
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"read": false, "write": false})),
            ResponseTemplate::new(404).set_body_json(serde_json::json!({"error": "SpaceNotFound"})),
            ResponseTemplate::new(403).set_body_json(serde_json::json!({"error": "Forbidden"})),
        ] {
            let server = MockServer::start().await;
            Mock::given(path(format!("/xrpc/{CHECK_ACCESS_LXM}")))
                .respond_with(response)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({"authorized": true, "allowed": true})),
                )
                .mount(&server)
                .await;
            let app = client(&server.uri(), DEFAULT_TIMEOUT);
            let res = app
                .check_user_access(SPACE, "did:plc:member", Access::Read, None)
                .await;
            assert!(!matches!(res, Ok(true)), "{res:?}");
            assert_eq!(lxms(&server).await, [CHECK_ACCESS_LXM]);
        }
    }

    #[tokio::test]
    async fn an_app_serving_no_method_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let app = client(&server.uri(), DEFAULT_TIMEOUT);
        let res = app
            .check_user_access(SPACE, "did:plc:member", Access::Read, None)
            .await;
        assert!(
            matches!(res, Err(HostError::ManagingApp(msg)) if msg.contains("serves no access-check method"))
        );
        assert_eq!(lxms(&server).await.len(), 3);
    }

    #[tokio::test]
    async fn invalid_service_ids_and_endpoints_rejected() {
        assert_eq!(
            split_service_id("did:plc:app").unwrap(),
            ("did:plc:app", None)
        );
        assert!(split_service_id("not-a-did#frag").is_err());
        assert!(split_service_id("not-a-did").is_err());
        assert!(split_service_id("did:").is_err());
        assert!(split_service_id("did:plc:app#").is_err());
        assert_eq!(
            split_service_id("did:plc:app#managing_app").unwrap(),
            ("did:plc:app", Some("managing_app"))
        );
    }

    /// The endpoint is whatever the document of whichever app the space names
    /// says it is, so one the outbound policy does not permit is an error and
    /// is never contacted.
    #[tokio::test]
    async fn an_endpoint_the_policy_refuses_is_never_contacted() {
        let server = MockServer::start().await;
        for endpoint in [
            server.uri(),
            "http://app.example.com".to_string(),
            "https://10.0.0.8".to_string(),
            "http://localhost:1@app.example.com/".to_string(),
            "ftp://app.example.com".to_string(),
            "http://".to_string(),
        ] {
            let app = HttpManagingApp::new(
                format!("{APP_DID}#managing_app"),
                "did:plc:auth".to_string(),
                test_signer(),
                Arc::new(AppDoc(endpoint.clone())),
                outbound(NetworkPolicy::PUBLIC, DEFAULT_TIMEOUT),
                Arc::new(|| 1000),
                Arc::new(|| "jti-fixed".to_string()),
            );
            let answer = app
                .check_user_access(SPACE, "did:plc:member", Access::Read, None)
                .await;
            assert!(
                matches!(answer, Err(HostError::ManagingApp(_))),
                "{endpoint}: {answer:?}"
            );
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// An answer is read up to a bound.
    #[tokio::test]
    async fn an_oversized_answer_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_ANSWER_BYTES + 1]),
            )
            .mount(&server)
            .await;
        let answer = client(&server.uri(), DEFAULT_TIMEOUT)
            .check_user_access(SPACE, "did:plc:member", Access::Read, None)
            .await;
        assert!(matches!(answer, Err(HostError::ManagingApp(m)) if m.contains("exceeds")));
    }
}
