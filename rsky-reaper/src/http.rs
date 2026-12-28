//! The only thing a purge service serves.
//!
//! It defines no XRPC method, is named in no policy, appears in no DID
//! document, and nothing calls it on a schedule. What it does serve is what
//! every confidential OAuth client serves: its **client metadata** at the URL
//! that is its own identity, its **public keys** where an authorization server
//! fetches them, and the **redirect** a user's browser returns to at the end of
//! an enrolment. Plus `/enroll`, which starts one, and `/_health`.
//!
//! All of it is reached by a user's browser and a user's authorization server,
//! on the user's initiative, and never by a space host, a syncer, or another
//! purge service. That is the difference from the endpoint a syncer must keep
//! standing: while this is down nobody can *enrol*, existing enrolments are
//! untouched, nothing lapses, and the schedule keeps running.
//!
//! # Enrolment is the registration
//!
//! There is no method to call and nothing to tell a PDS. When an account
//! authorizes the service, the service learns in that same moment both that
//! the account participates and how to reach it. Un-enrolling is the same act
//! reversed, from the account's own application list, with nothing else to
//! clean up.

use crate::config::Config;
use crate::scope;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use rsky_oauth_client::types::{AuthTarget, StartAuthOptions};
use rsky_oauth_client::{CallbackParams, ConfidentialOAuthClient};
use serde::Deserialize;
use std::sync::Arc;

/// What the handlers need.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub client: Arc<ConfidentialOAuthClient>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/client-metadata.json", get(client_metadata))
        .route("/jwks.json", get(jwks))
        .route("/enroll", get(enroll))
        .route("/oauth/callback", get(callback))
        .route("/_health", get(health))
        .with_state(state)
}

/// How this service identifies itself to an authorization server.
async fn client_metadata(State(state): State<AppState>) -> Response {
    Json(state.config.metadata()).into_response()
}

/// The public half of the key this client authenticates with.
///
/// Read from disk per request rather than held in memory. It is one small file
/// and this endpoint is reached once per enrolment, so the cost is nothing
/// against the benefit: an operator who has rotated the key on disk does not
/// have to restart the service to publish it — and publishing the new key
/// *before* using it is the whole of a safe rotation, because a server revokes
/// every session whose key has left this document.
async fn jwks(State(state): State<AppState>) -> Response {
    match state.config.public_jwks() {
        Ok(keys) => Json(keys).into_response(),
        Err(error) => {
            tracing::error!(%error, "cannot publish the client keys");
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "This service cannot read its own signing key, so no account can enrol until an \
                 operator fixes it.",
            )
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EnrollQuery {
    /// A handle or a DID. Either is enough to find the account's PDS, and
    /// thence the authorization server that speaks for it.
    pub account: String,
}

/// Begin an enrolment: a browser arrives here and leaves for the account's own
/// authorization server.
async fn enroll(State(state): State<AppState>, Query(query): Query<EnrollQuery>) -> Response {
    let scope = state.config.scope();
    let started = state
        .client
        .authorize(StartAuthOptions {
            target: AuthTarget::Account(query.account.clone()),
            scope: Some(&scope),
            dpop: None,
            dpop_nonce: None,
            app_state: None,
            prompt: None,
        })
        .await;
    match started {
        Ok(output) => Redirect::to(output.authorize_url.as_str()).into_response(),
        Err(error) => {
            // The account could not be resolved, its host is unreachable, or
            // its authorization server refused the request. All of them are
            // the user's to retry, and none of them is this service's secret
            // to keep -- but the detail goes to the log rather than the page.
            tracing::warn!(account = %query.account, %error, "could not begin an enrolment");
            problem(
                StatusCode::BAD_GATEWAY,
                "Could not begin an enrolment for that account. Check the handle or DID, and that \
                 the account's server is reachable.",
            )
        }
    }
}

/// Where a browser returns to, with either an authorization code or a refusal.
async fn callback(State(state): State<AppState>, Query(query): Query<CallbackQuery>) -> Response {
    let outcome = state
        .client
        .callback(CallbackParams {
            state: &query.state,
            code: query.code.as_deref(),
            iss: query.iss.as_deref(),
            error: query.error.as_deref(),
            error_description: query.error_description.as_deref(),
        })
        .await;
    let session = match outcome {
        Ok(output) => output.session,
        Err(error) => {
            tracing::warn!(%error, "an enrolment did not complete");
            return problem(
                StatusCode::BAD_REQUEST,
                "That enrolment did not complete. It may have expired, or been declined. Starting \
                 again is safe.",
            );
        }
    };

    // The grant is checked here rather than at the first pass, because here is
    // the only moment a person is present to be told. A service that accepted
    // a grant it will not act under would look enrolled and purge nothing.
    if let Err(refusal) = scope::accept(&session.scope, &session.sub) {
        tracing::warn!(did = %session.sub, %refusal, "an enrolment was refused");
        if let Err(error) = state.client.revoke(&session.sub).await {
            // The session is useless to this service either way; leaving it
            // standing is untidy rather than dangerous, and the user can
            // revoke it themselves.
            tracing::warn!(did = %session.sub, %error, "could not revoke a refused enrolment");
        }
        return problem(
            StatusCode::BAD_REQUEST,
            &format!("This service will not act under that grant: {refusal}"),
        );
    }

    tracing::info!(did = %session.sub, "enrolled");
    page(
        StatusCode::OK,
        &format!(
            "<h1>Enrolled</h1><p>{} will delete records in your repos when your purge records say \
             so.</p><p>You can revoke this at any time from your account's application list. \
             Nothing else needs cleaning up.</p>",
            html_escape(&state.config.client_name)
        ),
    )
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub state: String,
    pub code: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

/// What this deployment is and what it can promise.
///
/// The shortest fuse is here because a service that supports one-minute
/// deadlines and one that polls daily are very different products wearing the
/// same name, and a user writing a purge record has no other way to find out
/// which one they have enrolled.
async fn health(State(state): State<AppState>) -> Response {
    Json(serde_json::json!({
        "status": "ok",
        "client_id": state.config.client_id(),
        "scope": state.config.scope(),
        "shortest_fuse_seconds": state.config.poll_seconds + state.config.grace_seconds,
        "grace_seconds": state.config.grace_seconds,
        "poll_seconds": state.config.poll_seconds,
        "reenumerate_seconds": state.config.reenumerate_seconds,
    }))
    .into_response()
}

fn page(status: StatusCode, body: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Html(format!(
            "<!doctype html><meta charset=\"utf-8\"><title>Purge service</title>{body}"
        )),
    )
        .into_response()
}

fn problem(status: StatusCode, message: &str) -> Response {
    page(status, &format!("<p>{}</p>", html_escape(message)))
}

/// Enough escaping for the two values that reach a page: a configured client
/// name and a refusal built from a scope string.
fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::purge_record::NSID as PURGE_COLLECTION;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::Request;
    use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
    use rsky_identity::types::DidDocument;
    use rsky_oauth::jwk::EcCurve;
    use rsky_oauth_client::store::{MemorySessionStore, SessionStore};
    use rsky_oauth_client::types::{ClientConfig, SigningKeyset, SystemClock};
    use rsky_oauth_client::IdentityResolver;
    use std::path::PathBuf;
    use std::time::Duration;
    use tower::ServiceExt;
    use wiremock::matchers::{method as http_method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ALICE: &str = "did:plc:scewmn2pl3oz36mxme2b6czz";
    const HANDLE: &str = "alice.example.com";

    /// Resolves exactly one account, to one host.
    struct OneAccount {
        pds: String,
    }

    #[async_trait]
    impl IdentityResolver for OneAccount {
        async fn resolve_handle(&self, handle: &str) -> Result<Option<String>, String> {
            Ok((handle == HANDLE).then(|| ALICE.to_string()))
        }
        async fn resolve_did(&self, did: &str) -> Result<Option<DidDocument>, String> {
            if did != ALICE {
                return Ok(None);
            }
            Ok(Some(
                serde_json::from_value(serde_json::json!({
                    "id": ALICE,
                    "alsoKnownAs": [format!("at://{HANDLE}")],
                    "service": [{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": self.pds,
                    }]
                }))
                .expect("a DID document"),
            ))
        }
    }

    /// One client key for the whole test binary.
    ///
    /// Written once rather than per test: the harness runs these in parallel,
    /// and a file that several threads each check for and then write is a file
    /// somebody reads half of.
    fn key_file() -> &'static PathBuf {
        static KEY_FILE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        KEY_FILE.get_or_init(|| {
            let directory =
                std::env::temp_dir().join(format!("rsky-reaper-http-{}", std::process::id()));
            std::fs::create_dir_all(&directory).expect("a directory");
            let path = directory.join("client.jwk");
            let mut key = rsky_oauth::generate_key(EcCurve::P256).expect("a key");
            key.alg = Some("ES256".to_string());
            key.kid = Some(key.thumbprint());
            std::fs::write(&path, serde_json::to_string(&key).expect("json")).expect("write");
            path
        })
    }

    fn config() -> Config {
        Config {
            public_url: "https://reaper.example.com".to_string(),
            bind: "127.0.0.1:0".to_string(),
            db_path: PathBuf::from(":memory:"),
            client_key_path: key_file().clone(),
            space_types: vec!["community.blacksky.status".to_string()],
            collections: vec!["community.blacksky.status.text".to_string()],
            grace_seconds: 300,
            clock_uncertainty_seconds: 5,
            poll_seconds: 900,
            reenumerate_seconds: 21_600,
            batch_size: crate::schedule::DEFAULT_BATCH_SIZE,
            give_up_after_seconds: crate::runner::DEFAULT_GIVE_UP_AFTER.as_secs(),
            client_name: "rsky-reaper".to_string(),
            plc_url: "https://plc.directory".to_string(),
        }
    }

    /// The `state` values the client sent in pushed authorization requests.
    ///
    /// With PAR the authorization URL carries only a `request_uri`; the
    /// `state` travels in the pushed request body, and a real authorization
    /// server echoes it back on the redirect. The mock keeps them so a test
    /// can do the same.
    type ParStates = Arc<std::sync::Mutex<Vec<String>>>;

    /// A PDS and an authorization server on one mock host, serving the
    /// discovery, PAR and token endpoints an enrolment walks through.
    async fn atproto_host(granted_scope: String) -> (MockServer, ParStates) {
        let server = MockServer::start().await;
        let issuer = server.uri();

        Mock::given(http_method("GET"))
            .and(path("/.well-known/oauth-protected-resource"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "resource": issuer,
                "authorization_servers": [issuer],
            })))
            .mount(&server)
            .await;

        let metadata = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "token_endpoint": format!("{issuer}/oauth/token"),
            "pushed_authorization_request_endpoint": format!("{issuer}/oauth/par"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "scopes_supported": ["atproto"],
            "dpop_signing_alg_values_supported": ["ES256"],
            "authorization_response_iss_parameter_supported": true,
            "require_pushed_authorization_requests": true,
            "client_id_metadata_document_supported": true,
        });
        Mock::given(http_method("GET"))
            .and(path("/.well-known/oauth-authorization-server"))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
            .mount(&server)
            .await;

        let states: ParStates = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&states);
        Mock::given(http_method("POST"))
            .and(path("/oauth/par"))
            .respond_with(move |request: &wiremock::Request| {
                let body = String::from_utf8_lossy(&request.body).to_string();
                if let Some(state) = form_value(&body, "state") {
                    recorder.lock().expect("lock").push(state);
                }
                ResponseTemplate::new(201)
                    .insert_header("dpop-nonce", "par-nonce")
                    .set_body_json(serde_json::json!({
                        "request_uri": "urn:ietf:params:oauth:request_uri:abc",
                        "expires_in": 300,
                    }))
            })
            .mount(&server)
            .await;

        Mock::given(http_method("POST"))
            .and(path("/oauth/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("dpop-nonce", "token-nonce")
                    .set_body_json(serde_json::json!({
                        "access_token": "at-1",
                        "token_type": "DPoP",
                        "expires_in": 1800,
                        "refresh_token": "rt-1",
                        "scope": granted_scope,
                        "sub": ALICE,
                    })),
            )
            .mount(&server)
            .await;

        Mock::given(http_method("POST"))
            .and(path("/oauth/revoke"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        (server, states)
    }

    /// One value out of an `application/x-www-form-urlencoded` body.
    fn form_value(body: &str, key: &str) -> Option<String> {
        url::form_urlencoded::parse(body.as_bytes())
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.to_string())
    }

    fn state_for(server: &MockServer, sessions: Arc<dyn SessionStore>) -> AppState {
        let config = config();
        let key = crate::config::parse_client_key(
            &std::fs::read_to_string(key_file()).expect("read the key"),
        )
        .expect("a key");
        let client_config = ClientConfig::new(
            config.client_id(),
            config.redirect_uri(),
            config.scope(),
            SigningKeyset::new(vec![key]).expect("a keyset"),
        )
        .expect("a client config");
        let client = ConfidentialOAuthClient::with_components(
            client_config,
            SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).expect("a client"),
            Arc::new(OneAccount { pds: server.uri() }),
            Arc::new(SystemClock),
        )
        .with_session_store(sessions);
        AppState {
            config: Arc::new(config),
            client: Arc::new(client),
        }
    }

    async fn get(state: AppState, uri: &str) -> (StatusCode, Vec<(String, String)>, String) {
        let response = router(state)
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("a response");
        let status = response.status();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.to_string(),
                    value.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("a body");
        (status, headers, String::from_utf8_lossy(&body).to_string())
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    #[tokio::test]
    async fn the_client_metadata_is_what_an_authorization_server_fetches() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, _, body) = get(state, "/client-metadata.json").await;
        assert_eq!(status, StatusCode::OK);
        let metadata: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(
            metadata["client_id"],
            serde_json::json!("https://reaper.example.com/client-metadata.json")
        );
        assert_eq!(
            metadata["token_endpoint_auth_method"],
            serde_json::json!("private_key_jwt")
        );
        assert_eq!(
            metadata["dpop_bound_access_tokens"],
            serde_json::json!(true)
        );
        assert!(metadata["scope"]
            .as_str()
            .expect("a scope")
            .contains(PURGE_COLLECTION));
    }

    #[tokio::test]
    async fn only_the_public_half_of_the_key_is_published() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, _, body) = get(state, "/jwks.json").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"kty\""));
        assert!(!body.contains("\"d\""), "the private half stays home");
    }

    #[tokio::test]
    async fn a_key_that_cannot_be_read_fails_loudly_rather_than_serving_nothing() {
        let (server, _states) = atproto_host(String::new()).await;
        let mut state = state_for(&server, Arc::new(MemorySessionStore::new()));
        let mut config = config();
        config.client_key_path = PathBuf::from("/does/not/exist/client.jwk");
        state.config = Arc::new(config);
        let (status, _, body) = get(state, "/jwks.json").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(body.contains("cannot read its own signing key"));
    }

    #[tokio::test]
    async fn health_publishes_the_shortest_fuse_this_deployment_can_honour() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, _, body) = get(state, "/_health").await;
        assert_eq!(status, StatusCode::OK);
        let health: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(health["status"], serde_json::json!("ok"));
        assert_eq!(health["shortest_fuse_seconds"], serde_json::json!(1200));
        assert!(health["scope"]
            .as_str()
            .expect("a scope")
            .contains("read_self"));
    }

    #[tokio::test]
    async fn enrolling_sends_the_browser_to_the_accounts_own_authorization_server() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, headers, _) = get(state, &format!("/enroll?account={HANDLE}")).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let location = header(&headers, "location").expect("a redirect");
        assert!(location.starts_with(&format!("{}/oauth/authorize", server.uri())));
        assert!(
            location.contains("request_uri="),
            "the PAR handle travels with it"
        );
    }

    #[tokio::test]
    async fn enrolling_an_account_that_cannot_be_resolved_says_so_without_detail() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, _, body) = get(state, "/enroll?account=nobody.example.com").await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(body.contains("Could not begin an enrolment"));
        assert!(!body.contains("resolve"), "the detail goes to the log");
    }

    #[tokio::test]
    async fn enrolling_without_naming_an_account_is_a_bad_request() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, _, _) = get(state, "/enroll").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// The whole flow: begin an enrolment, follow the redirect the way an
    /// authorization server would, and come back with a code.
    async fn enrol_with(granted_scope: &str) -> (StatusCode, String, Arc<MemorySessionStore>) {
        let (server, par_states) = atproto_host(granted_scope.to_string()).await;
        let sessions = Arc::new(MemorySessionStore::new());
        let state = state_for(&server, Arc::clone(&sessions) as Arc<dyn SessionStore>);

        let (status, headers, body) =
            get(state.clone(), &format!("/enroll?account={HANDLE}")).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "enrolling failed: {body}");
        assert!(header(&headers, "location")
            .expect("a redirect")
            .contains("request_uri="));

        // What an authorization server does once the user has agreed: send
        // the browser back with the code, and the state it was pushed.
        let oauth_state = par_states
            .lock()
            .expect("lock")
            .last()
            .cloned()
            .expect("the client pushed a state");

        let (status, _, body) = get(
            state,
            &format!(
                "/oauth/callback?code=the-code&state={}&iss={}",
                percent(&oauth_state),
                percent(&server.uri())
            ),
        )
        .await;
        (status, body, sessions)
    }

    fn percent(value: &str) -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    }

    #[tokio::test]
    async fn an_enrolment_that_completes_stores_the_session_and_says_how_to_undo_it() {
        let scope = config().scope();
        let (status, body, sessions) = enrol_with(&scope).await;
        assert_eq!(status, StatusCode::OK, "got {body}");
        assert!(body.contains("Enrolled"));
        assert!(
            body.contains("revoke this at any time"),
            "un-enrolling is one act in one place, and the page should say so"
        );
        let session = sessions
            .get(ALICE)
            .await
            .expect("should read")
            .expect("a session");
        assert_eq!(session.sub, ALICE);
        assert_eq!(session.scope, scope);
    }

    /// Checked here because here is the only moment a person is present to be
    /// told. A service that accepted a grant it will not act under would look
    /// enrolled and purge nothing.
    #[tokio::test]
    async fn a_grant_this_service_will_not_act_under_is_refused_to_the_users_face() {
        let (status, body, _) = enrol_with(
            "atproto space:community.blacksky.status?authority=*&action=read&action=delete\
             &collection=community.blacksky.purge.record",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("will not act under that grant"));
        assert!(body.contains("delegation token"), "and says why");
    }

    #[tokio::test]
    async fn a_narrowed_grant_that_drops_the_purge_collection_is_refused() {
        let (status, body, _) = enrol_with(
            "atproto space:community.blacksky.status?authority=*&action=read_self&action=delete\
             &collection=community.blacksky.status.text",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains(PURGE_COLLECTION));
    }

    /// Cleaning up after a refused enrolment is best effort. What is not
    /// optional is telling the person in front of the browser, so a store that
    /// will not let go of the session must not swallow the refusal.
    #[tokio::test]
    async fn a_refusal_still_reaches_the_user_when_the_cleanup_fails() {
        struct WillNotDelete(MemorySessionStore);

        #[async_trait]
        impl SessionStore for WillNotDelete {
            async fn get(
                &self,
                sub: &str,
            ) -> Result<
                Option<rsky_oauth_client::types::StoredSession>,
                rsky_oauth_client::error::OAuthClientError,
            > {
                self.0.get(sub).await
            }
            async fn set(
                &self,
                sub: &str,
                session: rsky_oauth_client::types::StoredSession,
            ) -> Result<(), rsky_oauth_client::error::OAuthClientError> {
                self.0.set(sub, session).await
            }
            async fn delete(
                &self,
                _sub: &str,
            ) -> Result<(), rsky_oauth_client::error::OAuthClientError> {
                Err(rsky_oauth_client::error::OAuthClientError::Store(
                    "the disk is full".to_string(),
                ))
            }
        }

        let (server, par_states) = atproto_host(
            "atproto space:community.blacksky.status?authority=*&action=read&action=delete\
             &collection=community.blacksky.purge.record"
                .to_string(),
        )
        .await;
        let state = state_for(
            &server,
            Arc::new(WillNotDelete(MemorySessionStore::new())) as Arc<dyn SessionStore>,
        );
        let (status, _, body) = get(state.clone(), &format!("/enroll?account={HANDLE}")).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "enrolling failed: {body}");
        let oauth_state = par_states
            .lock()
            .expect("lock")
            .last()
            .cloned()
            .expect("a state");
        let (status, _, body) = get(
            state,
            &format!(
                "/oauth/callback?code=the-code&state={}&iss={}",
                percent(&oauth_state),
                percent(&server.uri())
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("will not act under that grant"));
    }

    #[tokio::test]
    async fn a_callback_the_user_declined_says_starting_again_is_safe() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, _, body) = get(
            state,
            "/oauth/callback?state=unknown&error=access_denied&error_description=no",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("did not complete"));
        assert!(body.contains("Starting again is safe"));
    }

    #[tokio::test]
    async fn a_callback_without_a_state_is_a_bad_request() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, _, _) = get(state, "/oauth/callback?code=x").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn pages_are_not_cached() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (_, headers, _) = get(state, "/oauth/callback?state=unknown&error=access_denied").await;
        assert_eq!(header(&headers, "cache-control"), Some("no-store"));
    }

    #[test]
    fn what_reaches_a_page_is_escaped() {
        assert_eq!(
            html_escape(r#"<script>&"x""#),
            "&lt;script&gt;&amp;&quot;x&quot;"
        );
        let rendered = problem(StatusCode::BAD_REQUEST, "<script>alert(1)</script>");
        assert_eq!(rendered.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn an_unknown_path_is_not_found() {
        let (server, _states) = atproto_host(String::new()).await;
        let state = state_for(
            &server,
            Arc::new(MemorySessionStore::new()) as Arc<dyn SessionStore>,
        );
        let (status, _, _) = get(state, "/anything-else").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
