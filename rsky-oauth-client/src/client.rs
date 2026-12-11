use crate::discovery::{
    discover_authorization_server, discover_from_server_url, fetch_authorization_server_metadata,
    resolve_account_pds, validate_authorization_server_metadata, validate_origin_url,
    verify_protected_resource, verify_subject_issuer, IdentityResolver,
};
use crate::error::{CallbackError, OAuthClientError, RefreshError};
use crate::http::{
    dpop_client_post, parse_oauth_error, send_dpop_request, ClientPostParams, FormAnswer,
};
use crate::store::{
    DpopNonceStore, LockGuard, MemoryDpopNonceStore, MemoryRefreshLock, MemorySessionStore,
    MemoryStateStore, RefreshLock, SessionStore, StateStore, DEFAULT_MAX_NONCE_ENTRIES,
    DEFAULT_NONCE_TTL_SECS,
};
use crate::types::{
    scope_contains_atproto, AuthTarget, AuthorizationServerMetadata, CallbackOutput,
    CallbackParams, ClientConfig, Clock, DpopHttpRequest, DpopResponse, DpopSigner, PendingAuth,
    RawTokenResponse, RefreshTokenRequest, RevokeTokenRequest, StartAuthOptions, StartAuthOutput,
    StoredSession, SystemClock, TokenResponse, TokenTypeHint,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::StatusCode;
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_identity::types::IdentityResolverOpts;
use rsky_identity::IdResolver;
use rsky_oauth::jwk::EcCurve;
use rsky_oauth::types::{
    CODE_CHALLENGE_METHOD_S256, GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, RESPONSE_TYPE_CODE,
};
use rsky_oauth::{generate_key, generate_pkce, ParResponse};
use rsky_syntax::did::is_valid_atproto_did;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_STATE_TTL_SECS: u64 = 600;
const DEFAULT_REFRESH_LEEWAY_SECS: u64 = 30;
const STATE_BYTES: usize = 32;
const INVALID_GRANT_ERROR: &str = "invalid_grant";

struct BestEffortRevoke<'a> {
    issuer: &'a str,
    revocation_endpoint: Option<&'a str>,
    client_key_kid: &'a str,
    dpop: DpopSigner<'a>,
    dpop_nonce: Option<&'a str>,
    refresh_token: Option<&'a str>,
    access_token: &'a str,
}

fn random_state() -> String {
    URL_SAFE_NO_PAD.encode(rsky_crypto::utils::random_bytes(STATE_BYTES))
}

fn server_error(answer: &FormAnswer) -> OAuthClientError {
    let (error, description) = parse_oauth_error(&answer.body);
    OAuthClientError::ServerError {
        status: answer.status.as_u16(),
        error,
        description,
    }
}

fn validate_token_fields(tokens: &TokenResponse) -> Result<(), OAuthClientError> {
    if tokens.access_token.is_empty() {
        return Err(OAuthClientError::InvalidResponse(
            "token response missing access_token".to_string(),
        ));
    }
    if !tokens.token_type.eq_ignore_ascii_case("DPoP") {
        return Err(OAuthClientError::InvalidResponse(format!(
            "unexpected token_type \"{}\", expected \"DPoP\"",
            tokens.token_type
        )));
    }
    if !scope_contains_atproto(&tokens.scope) {
        return Err(OAuthClientError::InvalidScope(
            "token response scope must include \"atproto\"".to_string(),
        ));
    }
    if !is_valid_atproto_did(&tokens.sub) {
        return Err(OAuthClientError::InvalidResponse(
            "token response sub must be a valid AT Protocol DID".to_string(),
        ));
    }
    Ok(())
}

#[derive(Clone)]
pub struct ConfidentialOAuthClient {
    config: ClientConfig,
    safe_client: SafeClient,
    identity: Arc<dyn IdentityResolver>,
    clock: Arc<dyn Clock>,
    state_store: Arc<dyn StateStore>,
    session_store: Arc<dyn SessionStore>,
    nonce_store: Arc<dyn DpopNonceStore>,
    refresh_lock: Arc<dyn RefreshLock>,
}

impl fmt::Debug for ConfidentialOAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfidentialOAuthClient")
            .field("config", &self.config)
            .field("safe_client", &self.safe_client)
            .finish_non_exhaustive()
    }
}

impl ConfidentialOAuthClient {
    pub fn new(config: ClientConfig) -> Result<Self, OAuthClientError> {
        let safe_client = SafeClient::new(NetworkPolicy::PUBLIC, DEFAULT_TIMEOUT)?;
        let identity = IdResolver::new(IdentityResolverOpts {
            timeout: Some(DEFAULT_TIMEOUT),
            plc_url: None,
            did_cache: None,
            backup_nameservers: None,
        });
        Ok(Self::with_components(
            config,
            safe_client,
            Arc::new(identity),
            Arc::new(SystemClock),
        ))
    }

    pub fn with_components(
        config: ClientConfig,
        safe_client: SafeClient,
        identity: Arc<dyn IdentityResolver>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let state_store = Arc::new(MemoryStateStore::with_clock(clock.clone()));
        let nonce_store = Arc::new(MemoryDpopNonceStore::with_config(
            clock.clone(),
            DEFAULT_NONCE_TTL_SECS,
            DEFAULT_MAX_NONCE_ENTRIES,
        ));
        Self {
            config,
            safe_client,
            identity,
            clock,
            state_store,
            session_store: Arc::new(MemorySessionStore::new()),
            nonce_store,
            refresh_lock: Arc::new(MemoryRefreshLock::new()),
        }
    }

    pub fn with_state_store(mut self, state_store: Arc<dyn StateStore>) -> Self {
        self.state_store = state_store;
        self
    }

    pub fn with_session_store(mut self, session_store: Arc<dyn SessionStore>) -> Self {
        self.session_store = session_store;
        self
    }

    pub fn with_nonce_store(mut self, nonce_store: Arc<dyn DpopNonceStore>) -> Self {
        self.nonce_store = nonce_store;
        self
    }

    pub fn with_refresh_lock(mut self, refresh_lock: Arc<dyn RefreshLock>) -> Self {
        self.refresh_lock = refresh_lock;
        self
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    pub fn safe_client(&self) -> &SafeClient {
        &self.safe_client
    }

    pub fn identity(&self) -> &dyn IdentityResolver {
        self.identity.as_ref()
    }

    pub fn state_store(&self) -> &dyn StateStore {
        self.state_store.as_ref()
    }

    pub fn session_store(&self) -> &dyn SessionStore {
        self.session_store.as_ref()
    }

    pub fn nonce_store(&self) -> &dyn DpopNonceStore {
        self.nonce_store.as_ref()
    }

    pub async fn discover_authorization_server(
        &self,
        pds_url: &str,
    ) -> Result<AuthorizationServerMetadata, OAuthClientError> {
        discover_authorization_server(&self.safe_client, pds_url).await
    }

    pub async fn verify_subject_issuer(
        &self,
        sub: &str,
        expected_issuer: &str,
    ) -> Result<(String, AuthorizationServerMetadata), OAuthClientError> {
        verify_subject_issuer(
            &self.safe_client,
            self.identity.as_ref(),
            sub,
            expected_issuer,
        )
        .await
    }

    pub async fn start_auth(
        &self,
        options: StartAuthOptions<'_>,
    ) -> Result<StartAuthOutput, OAuthClientError> {
        let scope = options.scope.unwrap_or(self.config.scope());
        if !scope_contains_atproto(scope) {
            return Err(OAuthClientError::InvalidScope(
                "authorization request scope must include \"atproto\"".to_string(),
            ));
        }
        let state = random_state();
        let app_state = options.app_state.map(ToOwned::to_owned);

        let (server, expected_did, login_hint, pds_url) = match options.target {
            AuthTarget::Account(account) => {
                let (did, pds, hint) =
                    resolve_account_pds(&self.safe_client, self.identity.as_ref(), &account)
                        .await?;
                let server = discover_authorization_server(&self.safe_client, &pds).await?;
                (server, Some(did), Some(hint), Some(pds))
            }
            AuthTarget::Server(server_url) => {
                let (server, pds) =
                    discover_from_server_url(&self.safe_client, &server_url).await?;
                (server, None, None, pds)
            }
            AuthTarget::Discovered {
                server,
                pds_url,
                expected_did,
                login_hint,
            } => {
                validate_authorization_server_metadata(&server, &server.issuer, &self.safe_client)?;
                let validated_pds = match pds_url {
                    Some(pds) => Some(validate_origin_url(
                        pds.strip_suffix('/').unwrap_or(&pds),
                        &self.safe_client,
                    )?),
                    None => None,
                };
                if let Some(pds) = validated_pds.as_deref() {
                    verify_protected_resource(&server, pds)?;
                }
                (*server, expected_did, login_hint, validated_pds)
            }
        };

        let (client_key_kid, signing_key) = self
            .config
            .keyset()
            .select_for_algs(&server.token_endpoint_auth_signing_alg_values_supported)
            .expect("keyset and validated AS metadata both support ES256");

        let owned_dpop_key = match options.dpop {
            None => Some(generate_key(EcCurve::P256)?),
            Some(DpopSigner::Key(key)) => Some(key.clone()),
            Some(DpopSigner::PreSigned(_)) => None,
        };
        let dpop_signer = match options.dpop {
            Some(DpopSigner::PreSigned(proof)) => DpopSigner::PreSigned(proof),
            _ => {
                let key = owned_dpop_key.as_ref().expect("dpop key present");
                let dpop_alg = key.curve()?.alg();
                if !server
                    .dpop_signing_alg_values_supported
                    .iter()
                    .any(|alg| alg == dpop_alg)
                {
                    return Err(OAuthClientError::Config(format!(
                        "authorization server does not support DPoP signing algorithm \"{dpop_alg}\""
                    )));
                }
                DpopSigner::Key(key)
            }
        };

        let (code_verifier, code_challenge) = generate_pkce();
        let mut form: Vec<(&str, &str)> = vec![
            ("response_type", RESPONSE_TYPE_CODE),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", CODE_CHALLENGE_METHOD_S256),
            ("redirect_uri", self.config.redirect_uri()),
            ("scope", scope),
            ("state", &state),
        ];
        if let Some(hint) = login_hint.as_deref() {
            form.push(("login_hint", hint));
        }
        if let Some(prompt) = options.prompt {
            form.push(("prompt", prompt));
        }

        let outcome = dpop_client_post(
            &self.safe_client,
            self.clock.as_ref(),
            self.nonce_store.as_ref(),
            ClientPostParams {
                client_id: self.config.client_id(),
                signing_key,
                url: &server.pushed_authorization_request_endpoint,
                issuer: &server.issuer,
                dpop: dpop_signer,
                form: &form,
            },
            options.dpop_nonce,
        )
        .await?;
        let answer = outcome.answer;

        if !answer.status.is_success() {
            return Err(server_error(&answer));
        }
        if answer.dpop_nonce.is_none() {
            return Err(OAuthClientError::InvalidResponse(
                "PAR response missing required DPoP-Nonce header".to_string(),
            ));
        }
        let par: ParResponse = serde_json::from_slice(&answer.body).map_err(|_| {
            OAuthClientError::InvalidResponse("malformed PAR response JSON".to_string())
        })?;
        if par.request_uri.is_empty() {
            return Err(OAuthClientError::InvalidResponse(
                "PAR response missing request_uri".to_string(),
            ));
        }
        if par.expires_in == 0 {
            return Err(OAuthClientError::InvalidResponse(
                "PAR response expires_in must be positive".to_string(),
            ));
        }

        let mut authorize_url = self.safe_client.checked(&server.authorization_endpoint)?;
        authorize_url
            .query_pairs_mut()
            .append_pair("client_id", self.config.client_id())
            .append_pair("request_uri", &par.request_uri);

        Ok(StartAuthOutput {
            authorize_url,
            expires_in: par.expires_in,
            pending: PendingAuth {
                state,
                app_state,
                code_verifier,
                issuer: server.issuer,
                token_endpoint: server.token_endpoint,
                revocation_endpoint: server.revocation_endpoint,
                client_key_kid: client_key_kid.to_string(),
                dpop_key: owned_dpop_key,
                dpop_nonce: outcome.effective_nonce,
                expected_did,
                pds_url,
            },
        })
    }

    pub async fn exchange_code(
        &self,
        pending: &PendingAuth,
        code: &str,
        iss: &str,
        dpop: Option<DpopSigner<'_>>,
    ) -> Result<TokenResponse, OAuthClientError> {
        if iss != pending.issuer {
            return Err(OAuthClientError::InvalidResponse(format!(
                "callback issuer {iss} does not match expected issuer {}",
                pending.issuer
            )));
        }
        if code.is_empty() {
            return Err(OAuthClientError::InvalidResponse(
                "authorization code must not be empty".to_string(),
            ));
        }
        let signing_key = self.config.keyset().get(&pending.client_key_kid)?;
        let dpop_signer = match (dpop, pending.dpop_key.as_ref()) {
            (Some(signer), _) => signer,
            (None, Some(key)) => DpopSigner::Key(key),
            (None, None) => {
                return Err(OAuthClientError::Config(
                    "DPoP signer is required when PendingAuth has no embedded dpop_key".to_string(),
                ));
            }
        };

        let form = [
            ("grant_type", GRANT_AUTHORIZATION_CODE),
            ("code", code),
            ("redirect_uri", self.config.redirect_uri()),
            ("code_verifier", pending.code_verifier.as_str()),
        ];

        let outcome = dpop_client_post(
            &self.safe_client,
            self.clock.as_ref(),
            self.nonce_store.as_ref(),
            ClientPostParams {
                client_id: self.config.client_id(),
                signing_key,
                url: &pending.token_endpoint,
                issuer: &pending.issuer,
                dpop: dpop_signer,
                form: &form,
            },
            pending.dpop_nonce.as_deref(),
        )
        .await?;
        let answer = outcome.answer;
        let effective_nonce = outcome.effective_nonce;

        if !answer.status.is_success() {
            return Err(server_error(&answer));
        }
        let raw: RawTokenResponse = serde_json::from_slice(&answer.body).map_err(|_| {
            OAuthClientError::InvalidResponse("malformed token response JSON".to_string())
        })?;
        let mut tokens = raw.into_token_response(answer.dpop_nonce.clone(), None);

        let verified_pds = match self
            .validate_exchanged_tokens(pending, &tokens, answer.dpop_nonce.is_some())
            .await
        {
            Ok(pds_url) => pds_url,
            Err(err) => {
                self.best_effort_revoke_after_rejection(
                    pending,
                    &tokens,
                    dpop_signer,
                    effective_nonce.as_deref(),
                )
                .await;
                return Err(err);
            }
        };

        tokens.dpop_nonce = effective_nonce;
        tokens.pds_url = Some(verified_pds);
        Ok(tokens)
    }

    async fn validate_exchanged_tokens(
        &self,
        pending: &PendingAuth,
        tokens: &TokenResponse,
        has_dpop_nonce: bool,
    ) -> Result<String, OAuthClientError> {
        if !has_dpop_nonce {
            return Err(OAuthClientError::InvalidResponse(
                "token response missing required DPoP-Nonce header".to_string(),
            ));
        }
        validate_token_fields(tokens)?;
        if let Some(expected_did) = pending.expected_did.as_deref() {
            if tokens.sub != expected_did {
                return Err(OAuthClientError::Identity(format!(
                    "token response sub {} does not match expected DID {expected_did}",
                    tokens.sub
                )));
            }
        }
        let (pds_url, _) = self
            .verify_subject_issuer(&tokens.sub, &pending.issuer)
            .await?;
        Ok(pds_url)
    }

    async fn best_effort_revoke_tokens(&self, req: BestEffortRevoke<'_>) {
        let (Some(revocation_endpoint), DpopSigner::Key(key)) = (req.revocation_endpoint, req.dpop)
        else {
            return;
        };
        let Some((token, hint)) = req
            .refresh_token
            .filter(|t| !t.is_empty())
            .map(|t| (t, TokenTypeHint::RefreshToken))
            .or_else(|| {
                (!req.access_token.is_empty())
                    .then_some((req.access_token, TokenTypeHint::AccessToken))
            })
        else {
            return;
        };
        if let Err(err) = self
            .revoke_token(RevokeTokenRequest {
                issuer: req.issuer,
                revocation_endpoint,
                token,
                token_type_hint: Some(hint),
                client_key_kid: req.client_key_kid,
                dpop: DpopSigner::Key(key),
                dpop_nonce: req.dpop_nonce,
            })
            .await
        {
            tracing::warn!(issuer = %req.issuer, error = %err, "failed to revoke rejected token");
        }
    }

    async fn best_effort_revoke_after_rejection(
        &self,
        pending: &PendingAuth,
        tokens: &TokenResponse,
        dpop_signer: DpopSigner<'_>,
        dpop_nonce: Option<&str>,
    ) {
        self.best_effort_revoke_tokens(BestEffortRevoke {
            issuer: &pending.issuer,
            revocation_endpoint: pending.revocation_endpoint.as_deref(),
            client_key_kid: &pending.client_key_kid,
            dpop: dpop_signer,
            dpop_nonce,
            refresh_token: tokens.refresh_token.as_deref(),
            access_token: &tokens.access_token,
        })
        .await;
    }

    /// Refreshes a session using its pinned `client_key_kid` and freshly discovered
    /// `token_endpoint` after verifying `expected_sub -> DID -> PDS -> issuer`.
    ///
    /// If an HTTP 200 response omits `DPoP-Nonce`, logs a warning and returns the
    /// rotated tokens rather than stranding the session. Any validation or JSON
    /// failure after HTTP 200 returns `RefreshError::Fatal` because the single-use
    /// refresh token has already been rotated on the authorization server.
    pub async fn refresh_token(
        &self,
        request: RefreshTokenRequest<'_>,
    ) -> Result<TokenResponse, RefreshError> {
        self.refresh_token_inner(request)
            .await
            .map(|(tokens, _)| tokens)
    }

    async fn refresh_token_inner(
        &self,
        request: RefreshTokenRequest<'_>,
    ) -> Result<(TokenResponse, AuthorizationServerMetadata), RefreshError> {
        let signing_key = self
            .config
            .keyset()
            .get(request.client_key_kid)
            .map_err(|err| RefreshError::Fatal {
                error: "unknown_client_key".to_string(),
                description: Some(err.to_string()),
            })?;

        let (verified_pds, metadata) = match self
            .verify_subject_issuer(request.expected_sub, request.issuer)
            .await
        {
            Ok(verified) => verified,
            Err(OAuthClientError::IssuerMismatch {
                expected, actual, ..
            }) => {
                return Err(RefreshError::Fatal {
                    error: "issuer_mismatch".to_string(),
                    description: Some(format!("expected {expected}, resolved {actual}")),
                });
            }
            Err(err) => {
                return Err(RefreshError::Transient {
                    status: None,
                    error: None,
                    description: Some(err.to_string()),
                });
            }
        };

        let key_alg = signing_key
            .curve()
            .expect("curve validated in SigningKeyset::new")
            .alg();
        if !metadata
            .token_endpoint_auth_signing_alg_values_supported
            .iter()
            .any(|alg| alg == key_alg)
        {
            return Err(RefreshError::Fatal {
                error: "unsupported_client_key_alg".to_string(),
                description: Some(format!(
                    "authorization server does not support client key algorithm \"{key_alg}\""
                )),
            });
        }

        let form = [
            ("grant_type", GRANT_REFRESH_TOKEN),
            ("refresh_token", request.refresh_token),
        ];
        let outcome = match dpop_client_post(
            &self.safe_client,
            self.clock.as_ref(),
            self.nonce_store.as_ref(),
            ClientPostParams {
                client_id: self.config.client_id(),
                signing_key,
                url: &metadata.token_endpoint,
                issuer: request.issuer,
                dpop: request.dpop,
                form: &form,
            },
            request.dpop_nonce,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(OAuthClientError::UseDpopNonce { nonce }) => {
                return Err(RefreshError::UseDpopNonce { nonce });
            }
            Err(err) => {
                return Err(RefreshError::Transient {
                    status: None,
                    error: None,
                    description: Some(err.to_string()),
                });
            }
        };
        let answer = outcome.answer;

        if !answer.status.is_success() {
            let (error, description) = parse_oauth_error(&answer.body);
            if answer.status == StatusCode::BAD_REQUEST
                && error.as_deref() == Some(INVALID_GRANT_ERROR)
            {
                return Err(RefreshError::Fatal {
                    error: INVALID_GRANT_ERROR.to_string(),
                    description,
                });
            }
            return Err(RefreshError::Transient {
                status: Some(answer.status.as_u16()),
                error,
                description,
            });
        }

        if answer.dpop_nonce.is_none() {
            // Keep an already-rotated single-use refresh token rather than stranding the session.
            tracing::warn!(issuer = %request.issuer, "refresh response missing DPoP-Nonce");
        }

        let raw: RawTokenResponse =
            serde_json::from_slice(&answer.body).map_err(|_| RefreshError::Fatal {
                error: "invalid_token_response".to_string(),
                description: Some("malformed token response JSON".to_string()),
            })?;
        let tokens = raw.into_token_response(outcome.effective_nonce, Some(verified_pds));
        if let Err(err) = validate_token_fields(&tokens) {
            return Err(RefreshError::Fatal {
                error: "invalid_token_response".to_string(),
                description: Some(err.to_string()),
            });
        }
        if tokens.sub != request.expected_sub {
            return Err(RefreshError::Fatal {
                error: "sub_mismatch".to_string(),
                description: Some(format!(
                    "expected sub {}, got {}",
                    request.expected_sub, tokens.sub
                )),
            });
        }
        Ok((tokens, metadata))
    }

    pub async fn revoke_token(
        &self,
        request: RevokeTokenRequest<'_>,
    ) -> Result<Option<String>, OAuthClientError> {
        let signing_key = self.config.keyset().get(request.client_key_kid)?;
        let mut form: Vec<(&str, &str)> = vec![("token", request.token)];
        if let Some(hint) = request.token_type_hint {
            form.push(("token_type_hint", hint.as_str()));
        }
        let outcome = dpop_client_post(
            &self.safe_client,
            self.clock.as_ref(),
            self.nonce_store.as_ref(),
            ClientPostParams {
                client_id: self.config.client_id(),
                signing_key,
                url: request.revocation_endpoint,
                issuer: request.issuer,
                dpop: request.dpop,
                form: &form,
            },
            request.dpop_nonce,
        )
        .await?;

        if !outcome.answer.status.is_success() {
            return Err(server_error(&outcome.answer));
        }
        Ok(outcome.effective_nonce)
    }

    /// Sends a DPoP-bound HTTP request to a resource server with `ath` and normalized `htu`,
    /// retrying once on `401 WWW-Authenticate: DPoP error="use_dpop_nonce"`.
    ///
    /// When `request.dpop_nonce` is `None`, reads and updates the client's per-origin
    /// [`DpopNonceStore`] whenever the server returns a `DPoP-Nonce` header. When a resource
    /// server omits `DPoP-Nonce` on a non-retry response, `DpopResponse::dpop_nonce` falls back
    /// to the nonce used for the request without rewriting the cache.
    pub async fn send_dpop_request(
        &self,
        request: DpopHttpRequest<'_>,
    ) -> Result<DpopResponse, OAuthClientError> {
        send_dpop_request(
            &self.safe_client,
            self.clock.as_ref(),
            self.nonce_store.as_ref(),
            request,
        )
        .await
    }

    /// Starts an authorization flow via PAR and persists the pending state in [`StateStore`]
    /// with a fixed login TTL (independent of PAR `request_uri` `expires_in`).
    ///
    /// Requires an owned DPoP key (`options.dpop` cannot be [`DpopSigner::PreSigned`]); use
    /// [`Self::start_auth`] for delegated pre-signed DPoP flows.
    pub async fn authorize(
        &self,
        options: StartAuthOptions<'_>,
    ) -> Result<StartAuthOutput, OAuthClientError> {
        if matches!(options.dpop, Some(DpopSigner::PreSigned(_))) {
            return Err(OAuthClientError::Config(
                "authorize requires an owned DPoP key; use start_auth for PreSigned DPoP proofs"
                    .to_string(),
            ));
        }
        let output = self.start_auth(options).await?;
        self.state_store
            .set(
                &output.pending.state,
                output.pending.clone(),
                DEFAULT_STATE_TTL_SECS,
            )
            .await?;
        Ok(output)
    }

    async fn best_effort_revoke_session(&self, session: &StoredSession) {
        let metadata =
            match fetch_authorization_server_metadata(&self.safe_client, &session.issuer).await {
                Ok(metadata) => metadata,
                Err(err) => {
                    let (sub, issuer) = (&session.sub, &session.issuer);
                    tracing::warn!(%sub, %issuer, %err, "revocation metadata fetch failed");
                    return;
                }
            };
        self.best_effort_revoke_tokens(BestEffortRevoke {
            issuer: &session.issuer,
            revocation_endpoint: metadata.revocation_endpoint.as_deref(),
            client_key_kid: &session.client_key_kid,
            dpop: DpopSigner::Key(&session.dpop_key),
            dpop_nonce: None,
            refresh_token: session.refresh_token.as_deref(),
            access_token: &session.access_token,
        })
        .await;
    }

    /// Consumes the single-use `state` from [`StateStore`], handles authorization error redirects,
    /// exchanges the authorization code, verifies `sub -> DID -> PDS -> issuer`, persists the
    /// resulting session in [`SessionStore`] under [`RefreshLock`], and best-effort revokes any
    /// previously stored session for the same `sub`.
    ///
    /// Returns the stored session alongside the caller's `app_state` from [`StartAuthOptions`].
    /// Any error raised after consuming the state entry carries `app_state` on [`CallbackError`].
    pub async fn callback(
        &self,
        params: CallbackParams<'_>,
    ) -> Result<CallbackOutput, CallbackError> {
        let pending = self
            .state_store
            .take(params.state)
            .await
            .map_err(|error| CallbackError {
                error,
                app_state: None,
            })?
            .ok_or_else(|| CallbackError {
                error: OAuthClientError::InvalidResponse(
                    "unknown or expired authorization state".to_string(),
                ),
                app_state: None,
            })?;
        match self.complete_callback(&pending, params).await {
            Ok(session) => Ok(CallbackOutput {
                session,
                app_state: pending.app_state,
            }),
            Err(error) => Err(CallbackError {
                error,
                app_state: pending.app_state,
            }),
        }
    }

    async fn complete_callback(
        &self,
        pending: &PendingAuth,
        params: CallbackParams<'_>,
    ) -> Result<StoredSession, OAuthClientError> {
        if let Some(error) = params.error.filter(|e| !e.is_empty()) {
            return Err(OAuthClientError::AuthorizationError {
                error: error.to_string(),
                description: params
                    .error_description
                    .filter(|d| !d.is_empty())
                    .map(ToOwned::to_owned),
            });
        }
        let code = params.code.filter(|c| !c.is_empty()).ok_or_else(|| {
            OAuthClientError::InvalidResponse(
                "callback missing required code parameter".to_string(),
            )
        })?;
        let iss = params.iss.filter(|i| !i.is_empty()).ok_or_else(|| {
            OAuthClientError::InvalidResponse("callback missing required iss parameter".to_string())
        })?;
        let dpop_key = pending.dpop_key.clone().ok_or_else(|| {
            OAuthClientError::Config(
                "callback requires PendingAuth with an embedded dpop_key".to_string(),
            )
        })?;
        let now = self.clock.now();
        let tokens = self.exchange_code(pending, code, iss, None).await?;
        let session = StoredSession {
            sub: tokens.sub.clone(),
            issuer: pending.issuer.clone(),
            pds_url: tokens
                .pds_url
                .clone()
                .expect("exchange_code populates pds_url"),
            client_key_kid: pending.client_key_kid.clone(),
            dpop_key: dpop_key.clone(),
            access_token: tokens.access_token.clone(),
            token_type: tokens.token_type.clone(),
            refresh_token: tokens.refresh_token.clone(),
            scope: tokens.scope.clone(),
            expires_at: tokens.expires_in.map(|secs| now.saturating_add(secs)),
        };
        let persist_result = match self.refresh_lock.acquire(&session.sub).await {
            Ok(_guard) => {
                let previous = self.session_store.get(&session.sub).await.ok().flatten();
                self.session_store
                    .set(&session.sub, session.clone())
                    .await
                    .map(|()| previous)
            }
            Err(err) => Err(err),
        };
        let previous = match persist_result {
            Ok(previous) => previous,
            Err(err) => {
                self.best_effort_revoke_after_rejection(
                    pending,
                    &tokens,
                    DpopSigner::Key(&dpop_key),
                    tokens.dpop_nonce.as_deref(),
                )
                .await;
                return Err(err);
            }
        };
        if let Some(previous) = previous {
            self.best_effort_revoke_session(&previous).await;
        }
        Ok(session)
    }

    /// Deletes any stored session for `sub` from [`SessionStore`] under [`RefreshLock`]
    /// and best-effort revokes its tokens at the authorization server.
    pub async fn revoke(&self, sub: &str) -> Result<(), OAuthClientError> {
        let existing = {
            let _guard = self.refresh_lock.acquire(sub).await?;
            let existing = self.session_store.get(sub).await?;
            if existing.is_some() {
                self.session_store.delete(sub).await?;
            }
            existing
        };
        if let Some(session) = existing {
            self.best_effort_revoke_session(&session).await;
        }
        Ok(())
    }

    async fn acquire_refresh_lock(&self, sub: &str) -> Result<LockGuard, RefreshError> {
        self.refresh_lock
            .acquire(sub)
            .await
            .map_err(|err| RefreshError::Transient {
                status: None,
                error: None,
                description: Some(err.to_string()),
            })
    }

    async fn load_stored_session(&self, sub: &str) -> Result<StoredSession, RefreshError> {
        match self.session_store.get(sub).await {
            Ok(Some(session)) => {
                if session.sub != sub {
                    if let Err(err) = self.session_store.delete(sub).await {
                        let stored_sub = &session.sub;
                        tracing::warn!(%sub, %stored_sub, %err, "corrupted session delete failed");
                    }
                    return Err(RefreshError::Fatal {
                        error: "sub_mismatch".to_string(),
                        description: Some(format!(
                            "stored session sub {} does not match requested {sub}",
                            session.sub
                        )),
                    });
                }
                Ok(session)
            }
            Ok(None) => Err(RefreshError::Fatal {
                error: "session_not_found".to_string(),
                description: Some(format!("no stored session for {sub}")),
            }),
            Err(err) => Err(RefreshError::Transient {
                status: None,
                error: None,
                description: Some(err.to_string()),
            }),
        }
    }

    async fn execute_locked_refresh(
        &self,
        sub: &str,
        current: StoredSession,
    ) -> Result<StoredSession, RefreshError> {
        let Some(refresh_token) = current.refresh_token.as_deref() else {
            if let Err(err) = self.session_store.delete(sub).await {
                tracing::warn!(sub = %sub, error = %err, "failed to delete session without refresh token");
            }
            return Err(RefreshError::Fatal {
                error: "no_refresh_token".to_string(),
                description: Some(format!("stored session for {sub} has no refresh token")),
            });
        };

        let now = self.clock.now();
        let (tokens, metadata) = match self
            .refresh_token_inner(RefreshTokenRequest {
                issuer: &current.issuer,
                refresh_token,
                client_key_kid: &current.client_key_kid,
                dpop: DpopSigner::Key(&current.dpop_key),
                dpop_nonce: None,
                expected_sub: &current.sub,
            })
            .await
        {
            Ok(res) => res,
            Err(err @ RefreshError::Fatal { .. }) => {
                if let Err(del_err) = self.session_store.delete(sub).await {
                    tracing::warn!(sub = %sub, error = %del_err, "failed to delete dead session");
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        let dpop_nonce = tokens.dpop_nonce;
        let updated = StoredSession {
            sub: current.sub,
            issuer: current.issuer,
            pds_url: tokens.pds_url.unwrap_or(current.pds_url),
            client_key_kid: current.client_key_kid,
            dpop_key: current.dpop_key,
            access_token: tokens.access_token,
            token_type: tokens.token_type,
            refresh_token: tokens.refresh_token.or(current.refresh_token),
            scope: tokens.scope,
            expires_at: tokens.expires_in.map(|secs| now.saturating_add(secs)),
        };
        if let Err(err) = self.session_store.set(sub, updated.clone()).await {
            self.best_effort_revoke_tokens(BestEffortRevoke {
                issuer: &updated.issuer,
                revocation_endpoint: metadata.revocation_endpoint.as_deref(),
                client_key_kid: &updated.client_key_kid,
                dpop: DpopSigner::Key(&updated.dpop_key),
                dpop_nonce: dpop_nonce.as_deref(),
                refresh_token: updated.refresh_token.as_deref(),
                access_token: &updated.access_token,
            })
            .await;
            if let Err(del_err) = self.session_store.delete(sub).await {
                tracing::warn!(sub = %sub, error = %del_err, "failed to delete session after store write error");
            }
            return Err(RefreshError::Fatal {
                error: "session_store_write_failed".to_string(),
                description: Some(err.to_string()),
            });
        }
        Ok(updated)
    }

    async fn run_detached_refresh(
        &self,
        sub: &str,
        current: StoredSession,
        guard: LockGuard,
    ) -> Result<StoredSession, RefreshError> {
        let client = self.clone();
        let sub_owned = sub.to_string();
        let handle = tokio::spawn(async move {
            let _guard = guard;
            client.execute_locked_refresh(&sub_owned, current).await
        });
        handle.await.unwrap_or_else(|err| {
            Err(RefreshError::Transient {
                status: None,
                error: None,
                description: Some(format!("refresh task failed: {err}")),
            })
        })
    }

    /// Loads a stored session for `sub`, transparently refreshing it under [`RefreshLock`]
    /// if its access token is expired or within the refresh leeway window.
    ///
    /// Concurrent callers for the same `sub` serialize on the lock and reuse the already-rotated
    /// session rather than double-spending a single-use refresh token. The locked refresh runs in
    /// a detached task so dropping a caller future mid-refresh never abandons an already-rotated
    /// token. Dead sessions are deleted from [`SessionStore`] on [`RefreshError::Fatal`].
    pub async fn restore_session(&self, sub: &str) -> Result<StoredSession, RefreshError> {
        let session = self.load_stored_session(sub).await?;
        if !session.is_expired(self.clock.now(), DEFAULT_REFRESH_LEEWAY_SECS) {
            return Ok(session);
        }
        let guard = self.acquire_refresh_lock(sub).await?;
        let current = self.load_stored_session(sub).await?;
        if !current.is_expired(self.clock.now(), DEFAULT_REFRESH_LEEWAY_SECS)
            || current.access_token != session.access_token
            || current.refresh_token != session.refresh_token
        {
            return Ok(current);
        }
        self.run_detached_refresh(sub, current, guard).await
    }

    /// Forces a locked refresh of the stored session for `sub` (for example after an upstream
    /// `401 invalid_token`), coalescing concurrent callers so single-use refresh tokens are
    /// never submitted twice.
    ///
    /// Pass `stale_access_token = Some(rejected_token)` when reacting to a `401` so late callers
    /// that arrive after another caller already rotated the session reuse the fresh token without
    /// triggering another rotation.
    pub async fn refresh_session(
        &self,
        sub: &str,
        stale_access_token: Option<&str>,
    ) -> Result<StoredSession, RefreshError> {
        let prior = self.load_stored_session(sub).await?;
        if let Some(stale) = stale_access_token {
            if prior.access_token != stale {
                return Ok(prior);
            }
        }
        let guard = self.acquire_refresh_lock(sub).await?;
        let current = self.load_stored_session(sub).await?;
        let already_rotated = match stale_access_token {
            Some(stale) => current.access_token != stale,
            None => {
                current.access_token != prior.access_token
                    || current.refresh_token != prior.refresh_token
            }
        };
        if already_rotated {
            return Ok(current);
        }
        self.run_detached_refresh(sub, current, guard).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        did_doc_json, test_client, test_client_with_identity, test_config, test_key,
        valid_as_metadata, MockIdentityResolver, MockResponse, MockServer, FIXED_NOW,
        TEST_CLIENT_ID, TEST_DID_ALICE, TEST_DID_EVE, TEST_DID_HANDLEUSER, TEST_DID_MISMATCH,
        TEST_DID_MISSING, TEST_DID_OTHER, TEST_DID_PRESIGNED,
    };
    use reqwest::Method;
    use rsky_identity::types::DidDocument;
    use rsky_oauth::jwt;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    async fn mock_as_and_pds(
        did: &'static str,
        handle: Option<String>,
    ) -> (MockServer, MockServer, MockServer) {
        let par_calls = Arc::new(AtomicUsize::new(0));
        let token_calls = Arc::new(AtomicUsize::new(0));
        let as_server = MockServer::start(move |req| match req.path() {
            "/.well-known/oauth-authorization-server" => {
                let issuer = format!("http://{}", req.header("host").unwrap());
                MockResponse::json(
                    200,
                    &serde_json::to_value(valid_as_metadata(&issuer)).unwrap(),
                )
            }
            "/oauth/par" => {
                let n = par_calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
                        .with_header("DPoP-Nonce", "par-nonce-1")
                } else {
                    MockResponse::json(
                        201,
                        &json!({
                            "request_uri": "urn:ietf:params:oauth:request_uri:abc",
                            "expires_in": 60
                        }),
                    )
                    .with_header("DPoP-Nonce", "par-nonce-2")
                }
            }
            "/oauth/token" => {
                let n = token_calls.fetch_add(1, Ordering::SeqCst);
                let form = req.form_pairs();
                if form.get("grant_type").map(String::as_str) == Some("refresh_token") && n == 1 {
                    return MockResponse::json(400, &json!({ "error": "use_dpop_nonce" }))
                        .with_header("DPoP-Nonce", "refresh-nonce-1");
                }
                let resp = MockResponse::json(
                    200,
                    &json!({
                        "access_token": format!("at-{n}"),
                        "token_type": "DPoP",
                        "expires_in": 300,
                        "refresh_token": format!("rt-{n}"),
                        "scope": "atproto transition:generic",
                        "sub": did
                    }),
                );
                // Omit DPoP-Nonce on the second refresh to verify warn-and-keep behavior.
                if n == 2 && form.get("grant_type").map(String::as_str) == Some("refresh_token") {
                    resp
                } else {
                    resp.with_header("DPoP-Nonce", format!("tok-nonce-{n}"))
                }
            }
            "/oauth/revoke" => MockResponse::empty(200).with_header("DPoP-Nonce", "rev-nonce"),
            _ => MockResponse::empty(404),
        })
        .await;

        let as_origin = as_server.origin.clone();
        let pds_server = MockServer::start(move |req| match req.path() {
            "/.well-known/oauth-protected-resource" => MockResponse::json(
                200,
                &json!({
                    "resource": format!("http://{}", req.header("host").unwrap()),
                    "authorization_servers": [as_origin]
                }),
            ),
            _ => MockResponse::json(200, &json!({ "did": did }))
                .with_header("DPoP-Nonce", "pds-nonce-1"),
        })
        .await;

        let pds_origin = pds_server.origin.clone();
        let plc_handle = handle.unwrap_or_else(|| "alice.example.test".to_string());
        let plc_server = MockServer::start(move |_| {
            MockResponse::json(200, &did_doc_json(did, &plc_handle, &pds_origin))
        })
        .await;

        (as_server, pds_server, plc_server)
    }

    #[tokio::test]
    async fn full_bff_lifecycle_with_key_rotation_and_pinning() {
        let (as_server, pds_server, plc_server) = mock_as_and_pds(TEST_DID_ALICE, None).await;
        let k1 = test_key("kid-1");
        let k2 = test_key("kid-2");

        let client_v1 = test_client(vec![k1.clone()], Some(plc_server.origin.clone()));
        assert_eq!(client_v1.config().client_id(), TEST_CLIENT_ID);
        assert_eq!(client_v1.safe_client().policy(), NetworkPolicy::PERMISSIVE);
        let _ = client_v1.identity();
        let discovered = client_v1
            .discover_authorization_server(&pds_server.origin)
            .await
            .unwrap();
        assert_eq!(discovered.issuer, as_server.origin);

        let started = client_v1
            .start_auth(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("fixed-state"),
                prompt: Some("login"),
            })
            .await
            .unwrap();

        assert_eq!(started.expires_in, 60);
        assert_ne!(started.pending.state, "fixed-state");
        assert!(!started.pending.state.is_empty());
        assert_eq!(started.pending.app_state.as_deref(), Some("fixed-state"));
        assert_eq!(started.pending.client_key_kid, "kid-1");
        assert_eq!(started.pending.dpop_nonce.as_deref(), Some("par-nonce-2"));
        assert_eq!(
            started.pending.expected_did.as_deref(),
            Some(TEST_DID_ALICE)
        );
        assert_eq!(
            started.pending.pds_url.as_deref(),
            Some(pds_server.origin.as_str())
        );
        assert!(started.pending.dpop_key.is_some());
        let query: std::collections::HashMap<_, _> =
            started.authorize_url.query_pairs().into_owned().collect();
        assert_eq!(
            query.get("client_id").map(String::as_str),
            Some(TEST_CLIENT_ID)
        );
        assert_eq!(
            query.get("request_uri").map(String::as_str),
            Some("urn:ietf:params:oauth:request_uri:abc")
        );

        let client_v2 = test_client(
            vec![k2.clone(), k1.clone()],
            Some(plc_server.origin.clone()),
        );

        let tokens = client_v2
            .exchange_code(&started.pending, "code-123", &as_server.origin, None)
            .await
            .unwrap();
        assert_eq!(tokens.access_token, "at-0");
        assert_eq!(tokens.refresh_token.as_deref(), Some("rt-0"));
        assert_eq!(tokens.sub, TEST_DID_ALICE);
        assert_eq!(tokens.pds_url.as_deref(), Some(pds_server.origin.as_str()));
        assert_eq!(tokens.dpop_nonce.as_deref(), Some("tok-nonce-0"));

        let dpop_key = started.pending.dpop_key.as_ref().unwrap();
        let xrpc = client_v2
            .send_dpop_request(DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/xrpc/com.atproto.server.getSession", pds_server.origin),
                access_token: &tokens.access_token,
                dpop: DpopSigner::Key(dpop_key),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(xrpc.status, StatusCode::OK);
        assert_eq!(xrpc.dpop_nonce.as_deref(), Some("pds-nonce-1"));

        // Refresh uses pinned kid-1, survives nonce retry, and keeps token even when 200 omits DPoP-Nonce.
        let refreshed = client_v2
            .refresh_token(RefreshTokenRequest {
                issuer: &as_server.origin,
                refresh_token: tokens.refresh_token.as_deref().unwrap(),
                client_key_kid: "kid-1",
                dpop: DpopSigner::Key(dpop_key),
                dpop_nonce: tokens.dpop_nonce.as_deref(),
                expected_sub: TEST_DID_ALICE,
            })
            .await
            .unwrap();
        assert_eq!(refreshed.access_token, "at-2");
        assert_eq!(
            refreshed.pds_url.as_deref(),
            Some(pds_server.origin.as_str())
        );

        let rev_nonce = client_v2
            .revoke_token(RevokeTokenRequest {
                issuer: &as_server.origin,
                revocation_endpoint: started.pending.revocation_endpoint.as_deref().unwrap(),
                token: refreshed.refresh_token.as_deref().unwrap(),
                token_type_hint: Some(TokenTypeHint::RefreshToken),
                client_key_kid: "kid-1",
                dpop: DpopSigner::Key(dpop_key),
                dpop_nonce: refreshed.dpop_nonce.as_deref(),
            })
            .await
            .unwrap();
        assert_eq!(rev_nonce.as_deref(), Some("rev-nonce"));

        let recorded = as_server.recorded();
        let token_posts: Vec<_> = recorded
            .iter()
            .filter(|r| r.path() == "/oauth/token" || r.path() == "/oauth/revoke")
            .collect();
        assert_eq!(token_posts.len(), 4);
        for req in token_posts {
            let assertion = req.form_pairs().get("client_assertion").unwrap().clone();
            let decoded = jwt::verify(&assertion, &k1.to_public()).unwrap();
            assert_eq!(decoded.header.kid.as_deref(), Some("kid-1"));
            decoded.claims.validate_aud(&as_server.origin).unwrap();
        }
        let revoke_form = recorded
            .iter()
            .find(|r| r.path() == "/oauth/revoke")
            .unwrap()
            .form_pairs();
        assert_eq!(
            revoke_form.get("token_type_hint").map(String::as_str),
            Some("refresh_token")
        );
    }

    #[tokio::test]
    async fn start_auth_from_handle_and_bidirectional_verification_offline() {
        let (as_server, pds_server, _plc) =
            mock_as_and_pds(TEST_DID_HANDLEUSER, Some("alice.example.test".to_string())).await;

        let mut mock_id = MockIdentityResolver::default();
        let valid_doc: DidDocument = serde_json::from_value(did_doc_json(
            TEST_DID_HANDLEUSER,
            "alice.example.test",
            &pds_server.origin,
        ))
        .unwrap();
        let mismatched_doc: DidDocument = serde_json::from_value(did_doc_json(
            TEST_DID_MISMATCH,
            "other.example.test",
            &pds_server.origin,
        ))
        .unwrap();
        mock_id.handles.insert(
            "alice.example.test".to_string(),
            Ok(Some(TEST_DID_HANDLEUSER.to_string())),
        );
        mock_id.handles.insert(
            "mismatch.example.test".to_string(),
            Ok(Some(TEST_DID_MISMATCH.to_string())),
        );
        mock_id.handles.insert(
            "broken.example.test".to_string(),
            Err("resolver down".to_string()),
        );
        mock_id
            .dids
            .insert(TEST_DID_HANDLEUSER.to_string(), Ok(Some(valid_doc)));
        mock_id
            .dids
            .insert(TEST_DID_MISMATCH.to_string(), Ok(Some(mismatched_doc)));

        let client = test_client_with_identity(vec![test_key("k1")], Arc::new(mock_id));

        let custom_dpop = test_key("custom-dpop");
        let started = client
            .start_auth(StartAuthOptions {
                target: AuthTarget::Account("@Alice.Example.Test".to_string()),
                scope: Some("atproto"),
                dpop: Some(DpopSigner::Key(&custom_dpop)),
                dpop_nonce: None,
                app_state: None,
                prompt: None,
            })
            .await
            .unwrap();
        assert_eq!(
            started.pending.expected_did.as_deref(),
            Some(TEST_DID_HANDLEUSER)
        );
        let par_req = as_server
            .recorded()
            .into_iter()
            .find(|r| r.path() == "/oauth/par")
            .unwrap();
        assert_eq!(
            par_req.form_pairs().get("login_hint").map(String::as_str),
            Some("alice.example.test")
        );

        // Bidirectional verification MUST fail when DID doc claims a different handle.
        for bad_account in [
            "mismatch.example.test",
            "broken.example.test",
            "missing.example.test",
            "bad:handle/inject",
            "  @  ",
        ] {
            let err = client
                .start_auth(StartAuthOptions {
                    target: AuthTarget::Account(bad_account.to_string()),
                    scope: None,
                    dpop: None,
                    dpop_nonce: None,
                    app_state: None,
                    prompt: None,
                })
                .await
                .unwrap_err();
            assert!(matches!(err, OAuthClientError::Identity(_)));
        }
    }

    #[tokio::test]
    async fn start_auth_from_server_url_discovered_and_presigned_dpop_flow() {
        let (as_server, pds_server, plc_server) = mock_as_and_pds(TEST_DID_PRESIGNED, None).await;
        let client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()));

        // First PreSigned PAR gets UseDpopNonce.
        let err = client
            .start_auth(StartAuthOptions {
                target: AuthTarget::Server(as_server.origin.clone()),
                scope: None,
                dpop: Some(DpopSigner::PreSigned("presigned-par-1")),
                dpop_nonce: None,
                app_state: Some("presigned-state"),
                prompt: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            OAuthClientError::UseDpopNonce { ref nonce } if nonce == "par-nonce-1"
        ));

        // Second PreSigned PAR uses AuthTarget::Discovered to avoid repeating metadata discovery.
        let meta = client
            .discover_authorization_server(&pds_server.origin)
            .await
            .unwrap();

        // Discovered with invalid pds_url is rejected.
        assert!(matches!(
            client
                .start_auth(StartAuthOptions {
                    target: AuthTarget::Discovered {
                        server: Box::new(meta.clone()),
                        pds_url: Some("http://127.0.0.1:1/with-path".to_string()),
                        expected_did: None,
                        login_hint: None,
                    },
                    scope: None,
                    dpop: Some(DpopSigner::PreSigned("presigned-par-bad-pds")),
                    dpop_nonce: Some("par-nonce-1"),
                    app_state: Some("presigned-state"),
                    prompt: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        // Discovered with mismatched protected_resources is rejected.
        let mut wrong_protected = meta.clone();
        wrong_protected.protected_resources =
            Some(vec!["https://other-pds.example.test".to_string()]);
        assert!(matches!(
            client
                .start_auth(StartAuthOptions {
                    target: AuthTarget::Discovered {
                        server: Box::new(wrong_protected),
                        pds_url: Some(pds_server.origin.clone()),
                        expected_did: None,
                        login_hint: None,
                    },
                    scope: None,
                    dpop: Some(DpopSigner::PreSigned("presigned-par-wrong")),
                    dpop_nonce: Some("par-nonce-1"),
                    app_state: Some("presigned-state"),
                    prompt: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        let meta_reqs_before = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/.well-known/oauth-authorization-server")
            .count();
        let started = client
            .start_auth(StartAuthOptions {
                target: AuthTarget::Discovered {
                    server: Box::new(meta.clone()),
                    pds_url: Some(pds_server.origin.clone()),
                    expected_did: None,
                    login_hint: None,
                },
                scope: None,
                dpop: Some(DpopSigner::PreSigned("presigned-par-2")),
                dpop_nonce: Some("par-nonce-1"),
                app_state: Some("presigned-state"),
                prompt: None,
            })
            .await
            .unwrap();
        let meta_reqs_after = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/.well-known/oauth-authorization-server")
            .count();
        assert_eq!(meta_reqs_before, meta_reqs_after);
        assert!(started.pending.dpop_key.is_none());
        assert!(started.pending.expected_did.is_none());

        // Discovered with pds_url = None also succeeds on a fresh start.
        let discovered_no_pds = client
            .start_auth(StartAuthOptions {
                target: AuthTarget::Discovered {
                    server: Box::new(meta),
                    pds_url: None,
                    expected_did: None,
                    login_hint: None,
                },
                scope: None,
                dpop: Some(DpopSigner::PreSigned("presigned-par-3")),
                dpop_nonce: Some("par-nonce-2"),
                app_state: Some("presigned-state-2"),
                prompt: None,
            })
            .await
            .unwrap();
        assert_eq!(discovered_no_pds.pending.pds_url, None);

        // exchange_code without dpop fails with Config when PendingAuth has no dpop_key.
        let missing_signer = client
            .exchange_code(&started.pending, "code-1", &as_server.origin, None)
            .await
            .unwrap_err();
        assert!(matches!(missing_signer, OAuthClientError::Config(_)));

        let tokens = client
            .exchange_code(
                &started.pending,
                "code-1",
                &as_server.origin,
                Some(DpopSigner::PreSigned("presigned-tok-1")),
            )
            .await
            .unwrap();
        assert_eq!(tokens.sub, TEST_DID_PRESIGNED);
        assert_eq!(tokens.pds_url.as_deref(), Some(pds_server.origin.as_str()));

        // refresh_token with PreSigned surfaces RefreshError::UseDpopNonce.
        let err = client
            .refresh_token(RefreshTokenRequest {
                issuer: &as_server.origin,
                refresh_token: tokens.refresh_token.as_deref().unwrap(),
                client_key_kid: "k1",
                dpop: DpopSigner::PreSigned("presigned-ref-1"),
                dpop_nonce: None,
                expected_sub: TEST_DID_PRESIGNED,
            })
            .await
            .unwrap_err();
        assert_eq!(
            err,
            RefreshError::UseDpopNonce {
                nonce: "refresh-nonce-1".to_string()
            }
        );

        let refreshed = client
            .refresh_token(RefreshTokenRequest {
                issuer: &as_server.origin,
                refresh_token: tokens.refresh_token.as_deref().unwrap(),
                client_key_kid: "k1",
                dpop: DpopSigner::PreSigned("presigned-ref-2"),
                dpop_nonce: Some("refresh-nonce-1"),
                expected_sub: TEST_DID_PRESIGNED,
            })
            .await
            .unwrap();
        assert_eq!(refreshed.access_token, "at-2");
        assert_eq!(
            refreshed.pds_url.as_deref(),
            Some(pds_server.origin.as_str())
        );
    }

    #[tokio::test]
    async fn start_auth_and_exchange_code_error_paths_alg_checks_and_revocation() {
        let mode = Arc::new(std::sync::Mutex::new("par_err".to_string()));
        let revoke_status = Arc::new(AtomicUsize::new(200));
        let mode_srv = mode.clone();
        let rev_srv = revoke_status.clone();

        let as_server = MockServer::start(move |req| {
            let m = mode_srv.lock().unwrap().clone();
            match req.path() {
                "/.well-known/oauth-authorization-server" => {
                    let issuer = format!("http://{}", req.header("host").unwrap());
                    MockResponse::json(
                        200,
                        &serde_json::to_value(valid_as_metadata(&issuer)).unwrap(),
                    )
                }
                "/oauth/par" => match m.as_str() {
                    "par_err" => MockResponse::json(
                        400,
                        &json!({ "error": "invalid_request", "error_description": "bad" }),
                    ),
                    "par_no_nonce" => MockResponse::json(
                        201,
                        &json!({ "request_uri": "urn:x:1", "expires_in": 60 }),
                    ),
                    "par_bad_json" => MockResponse {
                        status: 201,
                        headers: vec![
                            ("Content-Type".to_string(), "application/json".to_string()),
                            ("DPoP-Nonce".to_string(), "n1".to_string()),
                        ],
                        body: b"not-json".to_vec(),
                    },
                    "par_zero_exp" => MockResponse::json(
                        201,
                        &json!({ "request_uri": "urn:x:1", "expires_in": 0 }),
                    )
                    .with_header("DPoP-Nonce", "n1"),
                    _ => MockResponse::json(201, &json!({ "request_uri": "", "expires_in": 60 }))
                        .with_header("DPoP-Nonce", "n1"),
                },
                "/oauth/token" => match m.as_str() {
                    "tok_err" => MockResponse::json(400, &json!({ "error": "invalid_grant" })),
                    "tok_bad_json" => MockResponse {
                        status: 200,
                        headers: vec![("DPoP-Nonce".to_string(), "n1".to_string())],
                        body: b"not-json".to_vec(),
                    },
                    "tok_no_nonce" => MockResponse::json(
                        200,
                        &json!({
                            "access_token": "at",
                            "token_type": "DPoP",
                            "refresh_token": "rt-to-revoke",
                            "scope": "atproto",
                            "sub": TEST_DID_ALICE
                        }),
                    ),
                    "tok_empty_both" => MockResponse::json(
                        200,
                        &json!({
                            "access_token": "",
                            "token_type": "DPoP",
                            "refresh_token": "",
                            "scope": "atproto",
                            "sub": TEST_DID_ALICE
                        }),
                    )
                    .with_header("DPoP-Nonce", "n1"),
                    "tok_bearer" => MockResponse::json(
                        200,
                        &json!({
                            "access_token": "at",
                            "token_type": "Bearer",
                            "scope": "atproto",
                            "sub": TEST_DID_ALICE
                        }),
                    )
                    .with_header("DPoP-Nonce", "n1"),
                    "tok_no_atproto" => MockResponse::json(
                        200,
                        &json!({
                            "access_token": "at",
                            "token_type": "DPoP",
                            "scope": "transition:generic",
                            "sub": TEST_DID_ALICE
                        }),
                    )
                    .with_header("DPoP-Nonce", "n1"),
                    "tok_bad_sub" => MockResponse::json(
                        200,
                        &json!({
                            "access_token": "at",
                            "token_type": "DPoP",
                            "scope": "atproto",
                            "sub": "not-a-did"
                        }),
                    )
                    .with_header("DPoP-Nonce", "n1"),
                    _ => MockResponse::json(
                        200,
                        &json!({
                            "access_token": "at",
                            "token_type": "DPoP",
                            "scope": "atproto",
                            "sub": TEST_DID_EVE
                        }),
                    )
                    .with_header("DPoP-Nonce", "n1"),
                },
                "/oauth/revoke" => MockResponse::empty(rev_srv.load(Ordering::SeqCst) as u16),
                _ => MockResponse::empty(404),
            }
        })
        .await;

        let client = test_client(vec![test_key("k1")], None);

        // Scope without atproto rejected before any request.
        assert!(matches!(
            client
                .start_auth(StartAuthOptions {
                    target: AuthTarget::Server(as_server.origin.clone()),
                    scope: Some("transition:generic"),
                    dpop: None,
                    dpop_nonce: None,
                    app_state: None,
                    prompt: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::InvalidScope(_)
        ));

        // Unsupported DPoP key alg (ES256K when AS supports only ES256) rejected.
        let k256_dpop = generate_key(EcCurve::K256).unwrap();
        assert!(matches!(
            client
                .start_auth(StartAuthOptions {
                    target: AuthTarget::Server(as_server.origin.clone()),
                    scope: None,
                    dpop: Some(DpopSigner::Key(&k256_dpop)),
                    dpop_nonce: None,
                    app_state: None,
                    prompt: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::Config(_)
        ));

        for (case, expect_server_err) in [
            ("par_err", true),
            ("par_no_nonce", false),
            ("par_bad_json", false),
            ("par_zero_exp", false),
            ("par_empty_uri", false),
        ] {
            *mode.lock().unwrap() = case.to_string();
            let err = client
                .start_auth(StartAuthOptions {
                    target: AuthTarget::Server(as_server.origin.clone()),
                    scope: None,
                    dpop: None,
                    dpop_nonce: None,
                    app_state: None,
                    prompt: None,
                })
                .await
                .unwrap_err();
            if expect_server_err {
                assert!(matches!(
                    err,
                    OAuthClientError::ServerError { status: 400, .. }
                ));
            } else {
                assert!(matches!(err, OAuthClientError::InvalidResponse(_)));
            }
        }

        let dpop_key = test_key("dpop");
        let pending = PendingAuth {
            state: "st".to_string(),
            app_state: None,
            code_verifier: "ver".to_string(),
            issuer: as_server.origin.clone(),
            token_endpoint: format!("{}/oauth/token", as_server.origin),
            revocation_endpoint: Some(format!("{}/oauth/revoke", as_server.origin)),
            client_key_kid: "k1".to_string(),
            dpop_key: Some(dpop_key.clone()),
            dpop_nonce: None,
            expected_did: Some(TEST_DID_ALICE.to_string()),
            pds_url: None,
        };

        assert!(matches!(
            client
                .exchange_code(&pending, "c", "http://127.0.0.1:1", None)
                .await
                .unwrap_err(),
            OAuthClientError::InvalidResponse(_)
        ));
        assert!(matches!(
            client
                .exchange_code(&pending, "", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::InvalidResponse(_)
        ));
        let mut unknown_kid = pending.clone();
        unknown_kid.client_key_kid = "missing".to_string();
        assert!(matches!(
            client
                .exchange_code(&unknown_kid, "c", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::UnknownKeyId(_)
        ));

        *mode.lock().unwrap() = "tok_err".to_string();
        assert!(matches!(
            client
                .exchange_code(&pending, "c", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::ServerError { status: 400, .. }
        ));

        *mode.lock().unwrap() = "tok_bad_json".to_string();
        assert!(matches!(
            client
                .exchange_code(&pending, "c", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::InvalidResponse(_)
        ));

        // Missing DPoP-Nonce on token response fails AND best-effort revokes refresh_token first.
        *mode.lock().unwrap() = "tok_no_nonce".to_string();
        assert!(matches!(
            client
                .exchange_code(&pending, "c", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::InvalidResponse(_)
        ));
        let last_revoke = as_server
            .recorded()
            .into_iter()
            .rfind(|r| r.path() == "/oauth/revoke")
            .unwrap()
            .form_pairs();
        assert_eq!(
            last_revoke.get("token").map(String::as_str),
            Some("rt-to-revoke")
        );
        assert_eq!(
            last_revoke.get("token_type_hint").map(String::as_str),
            Some("refresh_token")
        );

        // When both access_token and refresh_token are empty, best-effort revocation is skipped.
        let revokes_before = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .count();
        *mode.lock().unwrap() = "tok_empty_both".to_string();
        assert!(matches!(
            client
                .exchange_code(&pending, "c", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::InvalidResponse(_)
        ));
        let revokes_after = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .count();
        assert_eq!(revokes_before, revokes_after);

        for case in ["tok_bearer", "tok_bad_sub"] {
            *mode.lock().unwrap() = case.to_string();
            assert!(matches!(
                client
                    .exchange_code(&pending, "c", &as_server.origin, None)
                    .await
                    .unwrap_err(),
                OAuthClientError::InvalidResponse(_)
            ));
        }

        // Revocation returning 500 is logged and does not mask original InvalidScope error.
        revoke_status.store(500, Ordering::SeqCst);
        *mode.lock().unwrap() = "tok_no_atproto".to_string();
        assert!(matches!(
            client
                .exchange_code(&pending, "c", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::InvalidScope(_)
        ));

        let mut no_revoke = pending.clone();
        no_revoke.revocation_endpoint = None;
        *mode.lock().unwrap() = "tok_wrong_did".to_string();
        assert!(matches!(
            client
                .exchange_code(&no_revoke, "c", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::Identity(_)
        ));

        assert!(matches!(
            client
                .revoke_token(RevokeTokenRequest {
                    issuer: &as_server.origin,
                    revocation_endpoint: &format!("{}/oauth/revoke", as_server.origin),
                    token: "tok",
                    token_type_hint: None,
                    client_key_kid: "missing",
                    dpop: DpopSigner::Key(&dpop_key),
                    dpop_nonce: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::UnknownKeyId(_)
        ));
        assert!(matches!(
            client
                .revoke_token(RevokeTokenRequest {
                    issuer: &as_server.origin,
                    revocation_endpoint: &format!("{}/oauth/revoke", as_server.origin),
                    token: "tok",
                    token_type_hint: None,
                    client_key_kid: "k1",
                    dpop: DpopSigner::Key(&dpop_key),
                    dpop_nonce: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::ServerError { status: 500, .. }
        ));
        let public = ConfidentialOAuthClient::new(test_config(vec![test_key("k1")])).unwrap();
        assert!(matches!(
            public
                .exchange_code(&pending, "c", &as_server.origin, None)
                .await
                .unwrap_err(),
            OAuthClientError::Fetch(_)
        ));
        assert!(matches!(
            public
                .revoke_token(RevokeTokenRequest {
                    issuer: &as_server.origin,
                    revocation_endpoint: &format!("{}/oauth/revoke", as_server.origin),
                    token: "tok",
                    token_type_hint: None,
                    client_key_kid: "k1",
                    dpop: DpopSigner::Key(&dpop_key),
                    dpop_nonce: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::Fetch(_)
        ));
    }

    #[tokio::test]
    async fn refresh_token_error_classification_matrix() {
        let mode = Arc::new(std::sync::Mutex::new("invalid_grant_400".to_string()));
        let token_endpoint_override: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let mode_srv = mode.clone();
        let ep_srv = token_endpoint_override.clone();
        let token_server = MockServer::start(move |req| match req.path() {
            "/.well-known/oauth-authorization-server" => {
                let issuer = format!("http://{}", req.header("host").unwrap());
                let mut meta = valid_as_metadata(&issuer);
                if let Some(ep) = ep_srv.lock().unwrap().as_ref() {
                    meta.token_endpoint = ep.clone();
                }
                MockResponse::json(200, &serde_json::to_value(meta).unwrap())
            }
            _ => match mode_srv.lock().unwrap().as_str() {
                "invalid_grant_400" => MockResponse::json(
                    400,
                    &json!({ "error": "invalid_grant", "error_description": "revoked" }),
                )
                .with_header("DPoP-Nonce", "n-ignored"),
                "invalid_grant_500" => {
                    MockResponse::json(500, &json!({ "error": "invalid_grant" }))
                }
                "invalid_grant_429" => {
                    MockResponse::json(429, &json!({ "error": "invalid_grant" }))
                }
                "invalid_grant_408" => {
                    MockResponse::json(408, &json!({ "error": "invalid_grant" }))
                }
                "invalid_grant_401" => {
                    MockResponse::json(401, &json!({ "error": "invalid_grant" }))
                }
                "invalid_client_metadata" => {
                    MockResponse::json(400, &json!({ "error": "invalid_client_metadata" }))
                }
                "server_503" => MockResponse::empty(503),
                "bad_json" => MockResponse {
                    status: 200,
                    headers: vec![("DPoP-Nonce".to_string(), "n1".to_string())],
                    body: b"not-json".to_vec(),
                },
                "missing_scope" => MockResponse::json(
                    200,
                    &json!({
                        "access_token": "at",
                        "token_type": "DPoP",
                        "scope": "other",
                        "sub": TEST_DID_ALICE
                    }),
                )
                .with_header("DPoP-Nonce", "n1"),
                _ => MockResponse::json(
                    200,
                    &json!({
                        "access_token": "at",
                        "token_type": "DPoP",
                        "scope": "atproto",
                        "sub": TEST_DID_OTHER
                    }),
                )
                .with_header("DPoP-Nonce", "n1"),
            },
        })
        .await;

        let as_origin = token_server.origin.clone();
        let pds_server = MockServer::start(move |req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": pds_origin,
                    "authorization_servers": [as_origin],
                }),
            )
        })
        .await;
        let pds_origin = pds_server.origin.clone();
        let alice_path = format!("/{}", TEST_DID_ALICE.replace(':', "%3A"));
        let plc_server = MockServer::start(move |req| {
            if req.path() == alice_path {
                MockResponse::json(
                    200,
                    &did_doc_json(TEST_DID_ALICE, "alice.test", &pds_origin),
                )
            } else {
                MockResponse::empty(404)
            }
        })
        .await;

        let client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()));
        let dpop_key = test_key("dpop");

        // HTTP 400 invalid_grant + DPoP-Nonce -> Fatal on attempt 1 (no retry).
        *mode.lock().unwrap() = "invalid_grant_400".to_string();
        let err = client
            .refresh_token(RefreshTokenRequest {
                issuer: &token_server.origin,
                refresh_token: "rt",
                client_key_kid: "k1",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                expected_sub: TEST_DID_ALICE,
            })
            .await
            .unwrap_err();
        assert_eq!(
            err,
            RefreshError::Fatal {
                error: "invalid_grant".to_string(),
                description: Some("revoked".to_string()),
            }
        );
        let token_posts_after = token_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/token")
            .count();
        assert_eq!(token_posts_after, 1);

        // Non-400 status with invalid_grant (500, 429, 408, 401), invalid_client_metadata,
        // and 503 are Transient.
        for (case, expected_status, expected_err) in [
            ("invalid_grant_500", Some(500), Some("invalid_grant")),
            ("invalid_grant_429", Some(429), Some("invalid_grant")),
            ("invalid_grant_408", Some(408), Some("invalid_grant")),
            ("invalid_grant_401", Some(401), Some("invalid_grant")),
            (
                "invalid_client_metadata",
                Some(400),
                Some("invalid_client_metadata"),
            ),
            ("server_503", Some(503), None),
        ] {
            *mode.lock().unwrap() = case.to_string();
            let err = client
                .refresh_token(RefreshTokenRequest {
                    issuer: &token_server.origin,
                    refresh_token: "rt",
                    client_key_kid: "k1",
                    dpop: DpopSigner::Key(&dpop_key),
                    dpop_nonce: None,
                    expected_sub: TEST_DID_ALICE,
                })
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                RefreshError::Transient { status, ref error, .. }
                    if status == expected_status && error.as_deref() == expected_err
            ));
        }

        // Post-200 parse/validation failures are Fatal (single-use refresh token already rotated).
        for case in ["bad_json", "missing_scope"] {
            *mode.lock().unwrap() = case.to_string();
            let err = client
                .refresh_token(RefreshTokenRequest {
                    issuer: &token_server.origin,
                    refresh_token: "rt",
                    client_key_kid: "k1",
                    dpop: DpopSigner::Key(&dpop_key),
                    dpop_nonce: None,
                    expected_sub: TEST_DID_ALICE,
                })
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                RefreshError::Fatal { ref error, .. } if error == "invalid_token_response"
            ));
        }

        // Removed/unknown client signing kid -> Fatal (refresh token is permanently bound to that key).
        let err = client
            .refresh_token(RefreshTokenRequest {
                issuer: &token_server.origin,
                refresh_token: "rt",
                client_key_kid: "unknown",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                expected_sub: TEST_DID_ALICE,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RefreshError::Fatal { ref error, .. } if error == "unknown_client_key"
        ));

        // Pre-refresh issuer mismatch (account migrated PDS) -> Fatal and never hits token endpoint.
        let before_posts = token_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/token")
            .count();
        let err = client
            .refresh_token(RefreshTokenRequest {
                issuer: "http://127.0.0.1:2",
                refresh_token: "rt",
                client_key_kid: "k1",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                expected_sub: TEST_DID_ALICE,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RefreshError::Fatal { ref error, .. } if error == "issuer_mismatch"
        ));
        assert_eq!(
            token_server
                .recorded()
                .iter()
                .filter(|r| r.path() == "/oauth/token")
                .count(),
            before_posts
        );

        // Pre-refresh DID resolution failure -> Transient.
        let err = client
            .refresh_token(RefreshTokenRequest {
                issuer: &token_server.origin,
                refresh_token: "rt",
                client_key_kid: "k1",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                expected_sub: TEST_DID_MISSING,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, RefreshError::Transient { status: None, .. }));

        // Transport failure against freshly discovered token_endpoint -> Transient.
        *token_endpoint_override.lock().unwrap() =
            Some("http://127.0.0.1:1/oauth/token".to_string());
        let err = client
            .refresh_token(RefreshTokenRequest {
                issuer: &token_server.origin,
                refresh_token: "rt",
                client_key_kid: "k1",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                expected_sub: TEST_DID_ALICE,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, RefreshError::Transient { status: None, .. }));
        *token_endpoint_override.lock().unwrap() = None;

        // Response sub mismatch -> Fatal.
        *mode.lock().unwrap() = "wrong_sub".to_string();
        let err = client
            .refresh_token(RefreshTokenRequest {
                issuer: &token_server.origin,
                refresh_token: "rt",
                client_key_kid: "k1",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
                expected_sub: TEST_DID_ALICE,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RefreshError::Fatal { ref error, .. } if error == "sub_mismatch"
        ));
    }

    #[tokio::test]
    async fn managed_authorize_callback_nonce_cache_and_concurrent_refresh_lock() {
        let current_rt = Arc::new(std::sync::Mutex::new("rt-0".to_string()));
        let refresh_posts = Arc::new(AtomicUsize::new(0));
        let fail_refresh_mode = Arc::new(std::sync::Mutex::new(None::<&'static str>));
        let rt_srv = current_rt.clone();
        let posts_srv = refresh_posts.clone();
        let fail_srv = fail_refresh_mode.clone();

        let as_server = MockServer::start(move |req| match req.path() {
            "/.well-known/oauth-authorization-server" => {
                let issuer = format!("http://{}", req.header("host").unwrap());
                MockResponse::json(
                    200,
                    &serde_json::to_value(valid_as_metadata(&issuer)).unwrap(),
                )
            }
            "/oauth/par" => MockResponse::json(
                201,
                &json!({
                    "request_uri": "urn:ietf:params:oauth:request_uri:managed",
                    "expires_in": 60
                }),
            )
            .with_header("DPoP-Nonce", "as-nonce-par"),
            _ => {
                assert_eq!(req.path(), "/oauth/token");
                let form = req.form_pairs();
                if form.get("grant_type").map(String::as_str) == Some("authorization_code") {
                    return MockResponse::json(
                        200,
                        &json!({
                            "access_token": "at-0",
                            "token_type": "DPoP",
                            "expires_in": 10,
                            "refresh_token": "rt-0",
                            "scope": "atproto",
                            "sub": TEST_DID_ALICE
                        }),
                    )
                    .with_header("DPoP-Nonce", "as-nonce-exchange");
                }
                let n = posts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if let Some(mode) = *fail_srv.lock().unwrap() {
                    return match mode {
                        "fatal" => MockResponse::json(400, &json!({ "error": "invalid_grant" })),
                        _ => MockResponse::empty(503),
                    };
                }
                let mut active = rt_srv.lock().unwrap();
                assert_eq!(
                    form.get("refresh_token").map(String::as_str),
                    Some(active.as_str()),
                );
                let next_rt = format!("rt-{n}");
                *active = next_rt.clone();
                MockResponse::json(
                    200,
                    &json!({
                        "access_token": format!("at-{n}"),
                        "token_type": "DPoP",
                        "expires_in": 300,
                        "refresh_token": next_rt,
                        "scope": "atproto",
                        "sub": TEST_DID_ALICE
                    }),
                )
                .with_header("DPoP-Nonce", format!("as-nonce-ref-{n}"))
            }
        })
        .await;

        let as_origin = as_server.origin.clone();
        let pds_server = MockServer::start(move |req| match req.path() {
            "/.well-known/oauth-protected-resource" => MockResponse::json(
                200,
                &json!({
                    "resource": format!("http://{}", req.header("host").unwrap()),
                    "authorization_servers": [as_origin],
                }),
            ),
            "/xrpc/challenge" => MockResponse::empty(401)
                .with_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#)
                .with_header("DPoP-Nonce", "pds-challenge-nonce"),
            "/xrpc/no-nonce" => MockResponse::json(200, &json!({ "ok": true })),
            _ => MockResponse::json(200, &json!({ "ok": true }))
                .with_header("DPoP-Nonce", "pds-cached-nonce"),
        })
        .await;

        let pds_origin = pds_server.origin.clone();
        let plc_server = MockServer::start(move |_| {
            MockResponse::json(
                200,
                &did_doc_json(TEST_DID_ALICE, "alice.test", &pds_origin),
            )
        })
        .await;

        struct CountingNonceStore {
            inner: MemoryDpopNonceStore,
            sets: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl DpopNonceStore for CountingNonceStore {
            async fn get(&self, origin: &str) -> Result<Option<String>, OAuthClientError> {
                self.inner.get(origin).await
            }

            async fn set(&self, origin: &str, nonce: &str) -> Result<(), OAuthClientError> {
                self.sets.fetch_add(1, Ordering::SeqCst);
                self.inner.set(origin, nonce).await
            }
        }

        struct RecordingStateStore {
            inner: MemoryStateStore,
            last_ttl: std::sync::Mutex<Option<u64>>,
        }

        #[async_trait::async_trait]
        impl StateStore for RecordingStateStore {
            async fn set(
                &self,
                state: &str,
                pending: PendingAuth,
                ttl_secs: u64,
            ) -> Result<(), OAuthClientError> {
                *self.last_ttl.lock().unwrap() = Some(ttl_secs);
                self.inner.set(state, pending, ttl_secs).await
            }

            async fn take(&self, state: &str) -> Result<Option<PendingAuth>, OAuthClientError> {
                self.inner.take(state).await
            }
        }

        let nonce_store = Arc::new(CountingNonceStore {
            inner: MemoryDpopNonceStore::new(),
            sets: AtomicUsize::new(0),
        });
        let state_store = Arc::new(RecordingStateStore {
            inner: MemoryStateStore::new(),
            last_ttl: std::sync::Mutex::new(None),
        });
        let client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_nonce_store(nonce_store.clone())
            .with_state_store(state_store.clone());

        // authorize rejects PreSigned DPoP upfront before any HTTP request or state write.
        assert!(matches!(
            client
                .authorize(StartAuthOptions {
                    target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                    scope: None,
                    dpop: Some(DpopSigner::PreSigned("presigned-jwt")),
                    dpop_nonce: None,
                    app_state: None,
                    prompt: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::Config(_)
        ));
        assert_eq!(*state_store.last_ttl.lock().unwrap(), None);

        // authorize stores pending state with fixed DEFAULT_STATE_TTL_SECS (not PAR expires_in=60).
        let started = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("managed-state"),
                prompt: None,
            })
            .await
            .unwrap();
        assert_eq!(started.expires_in, 60);
        assert_ne!(started.pending.state, "managed-state");
        assert_eq!(started.pending.app_state.as_deref(), Some("managed-state"));
        assert_eq!(
            *state_store.last_ttl.lock().unwrap(),
            Some(DEFAULT_STATE_TTL_SECS)
        );
        assert_eq!(
            client
                .nonce_store()
                .get(&as_server.origin)
                .await
                .unwrap()
                .as_deref(),
            Some("as-nonce-par")
        );

        let cb_out = client
            .callback(CallbackParams {
                state: &started.pending.state,
                code: Some("code-1"),
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(cb_out.app_state.as_deref(), Some("managed-state"));
        let session = cb_out.session;
        assert_eq!(session.access_token, "at-0");
        assert_eq!(session.expires_at, Some(FIXED_NOW + 10));
        assert_eq!(
            client
                .nonce_store()
                .get(&as_server.origin)
                .await
                .unwrap()
                .as_deref(),
            Some("as-nonce-exchange")
        );

        // Replaying the same callback state fails because StateStore::take is single-use.
        let replay_err = client
            .callback(CallbackParams {
                state: &started.pending.state,
                code: Some("code-1"),
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            replay_err.error,
            OAuthClientError::InvalidResponse(_)
        ));
        assert_eq!(replay_err.app_state, None);

        // Callback fails with Config if the stored PendingAuth has no embedded dpop_key.
        let mut no_dpop_pending = started.pending.clone();
        no_dpop_pending.dpop_key = None;
        client
            .state_store()
            .set("no-dpop", no_dpop_pending, 60)
            .await
            .unwrap();
        let no_dpop_err = client
            .callback(CallbackParams {
                state: "no-dpop",
                code: Some("code-1"),
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(no_dpop_err.error, OAuthClientError::Config(_)));
        assert_eq!(no_dpop_err.app_state.as_deref(), Some("managed-state"));

        // send_dpop_request populates and reuses the per-origin DpopNonceStore automatically.
        let resp = client
            .send_dpop_request(DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/xrpc/ok", pds_server.origin),
                access_token: &session.access_token,
                dpop: DpopSigner::Key(&session.dpop_key),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(
            client
                .nonce_store()
                .get(&pds_server.origin)
                .await
                .unwrap()
                .as_deref(),
            Some("pds-cached-nonce")
        );

        // 2xx without DPoP-Nonce preserves fallback nonce in DpopResponse without rewriting nonce_store.
        let sets_before = nonce_store.sets.load(Ordering::SeqCst);
        let no_hdr_resp = client
            .send_dpop_request(DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/xrpc/no-nonce", pds_server.origin),
                access_token: &session.access_token,
                dpop: DpopSigner::Key(&session.dpop_key),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            })
            .await
            .unwrap();
        assert_eq!(no_hdr_resp.status, StatusCode::OK);
        assert_eq!(no_hdr_resp.dpop_nonce.as_deref(), Some("pds-cached-nonce"));
        assert_eq!(nonce_store.sets.load(Ordering::SeqCst), sets_before);

        // Second request with dpop_nonce: None sends the cached nonce automatically.
        let _ = client
            .send_dpop_request(DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/xrpc/ok", pds_server.origin),
                access_token: &session.access_token,
                dpop: DpopSigner::Key(&session.dpop_key),
                dpop_nonce: None,
                headers: None,
                body: None,
                max_response_bytes: None,
            })
            .await
            .unwrap();
        let last_pds_dpop = pds_server
            .recorded()
            .into_iter()
            .rfind(|r| r.path() == "/xrpc/ok")
            .unwrap()
            .header("dpop")
            .unwrap()
            .to_string();
        let decoded_dpop = jwt::verify(&last_pds_dpop, &session.dpop_key.to_public()).unwrap();
        assert_eq!(decoded_dpop.claims.extra["nonce"], "pds-cached-nonce");

        // PreSigned UseDpopNonce also updates the nonce cache, and explicit nonce bypasses cache.
        let nonce_err = client
            .send_dpop_request(DpopHttpRequest {
                method: Method::GET,
                url: &format!("{}/xrpc/challenge", pds_server.origin),
                access_token: &session.access_token,
                dpop: DpopSigner::PreSigned("presigned-rs"),
                dpop_nonce: Some("explicit-nonce"),
                headers: None,
                body: None,
                max_response_bytes: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            nonce_err,
            OAuthClientError::UseDpopNonce { ref nonce } if nonce == "pds-challenge-nonce"
        ));
        assert_eq!(
            client
                .nonce_store()
                .get(&pds_server.origin)
                .await
                .unwrap()
                .as_deref(),
            Some("pds-challenge-nonce")
        );
        // Transport error in send_dpop_request returns Fetch error and does not rewrite nonce_store.
        let sets_before_err = nonce_store.sets.load(Ordering::SeqCst);
        assert!(matches!(
            client
                .send_dpop_request(DpopHttpRequest {
                    method: Method::GET,
                    url: "http://127.0.0.1:1/xrpc/fail",
                    access_token: &session.access_token,
                    dpop: DpopSigner::Key(&session.dpop_key),
                    dpop_nonce: None,
                    headers: None,
                    body: None,
                    max_response_bytes: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::Fetch(_)
        ));
        assert_eq!(nonce_store.sets.load(Ordering::SeqCst), sets_before_err);

        // Initial session expires in 10s (within 30s leeway), so two concurrent restore_session calls
        // serialize on RefreshLock and issue only ONE refresh POST against the single-use AS.
        let (r1, r2) = tokio::join!(
            client.restore_session(TEST_DID_ALICE),
            client.restore_session(TEST_DID_ALICE),
        );
        let s1 = r1.unwrap();
        let s2 = r2.unwrap();
        assert_eq!(s1.access_token, "at-1");
        assert_eq!(s2.access_token, "at-1");
        assert_eq!(s1.refresh_token.as_deref(), Some("rt-1"));
        assert_eq!(refresh_posts.load(Ordering::SeqCst), 1);

        // Fresh session (expires_in 300s) returns immediately without hitting AS.
        let cached = client.restore_session(TEST_DID_ALICE).await.unwrap();
        assert_eq!(cached.access_token, "at-1");
        assert_eq!(refresh_posts.load(Ordering::SeqCst), 1);

        // Two concurrent forced refresh_session calls with None coalesce to ONE refresh POST.
        let (f1, f2) = tokio::join!(
            client.refresh_session(TEST_DID_ALICE, None),
            client.refresh_session(TEST_DID_ALICE, None),
        );
        assert_eq!(f1.unwrap().access_token, "at-2");
        assert_eq!(f2.unwrap().access_token, "at-2");
        assert_eq!(refresh_posts.load(Ordering::SeqCst), 2);

        // A late 401 caller passing Some("at-1") after at-1 -> at-2 rotation returns at-2
        // immediately with zero extra refresh calls.
        let late = client
            .refresh_session(TEST_DID_ALICE, Some("at-1"))
            .await
            .unwrap();
        assert_eq!(late.access_token, "at-2");
        assert_eq!(refresh_posts.load(Ordering::SeqCst), 2);

        // Two concurrent 401 callers both passing Some("at-2") coalesce under the lock to ONE POST.
        let (c1, c2) = tokio::join!(
            client.refresh_session(TEST_DID_ALICE, Some("at-2")),
            client.refresh_session(TEST_DID_ALICE, Some("at-2")),
        );
        assert_eq!(c1.unwrap().access_token, "at-3");
        assert_eq!(c2.unwrap().access_token, "at-3");
        assert_eq!(refresh_posts.load(Ordering::SeqCst), 3);

        // Transient refresh failure preserves the stored session.
        *fail_refresh_mode.lock().unwrap() = Some("transient");
        assert!(matches!(
            client
                .refresh_session(TEST_DID_ALICE, None)
                .await
                .unwrap_err(),
            RefreshError::Transient {
                status: Some(503),
                ..
            }
        ));
        assert!(client
            .session_store()
            .get(TEST_DID_ALICE)
            .await
            .unwrap()
            .is_some());

        // Fatal refresh failure deletes the dead session from SessionStore.
        *fail_refresh_mode.lock().unwrap() = Some("fatal");
        assert!(matches!(
            client
                .refresh_session(TEST_DID_ALICE, None)
                .await
                .unwrap_err(),
            RefreshError::Fatal { ref error, .. } if error == "invalid_grant"
        ));
        assert!(client
            .session_store()
            .get(TEST_DID_ALICE)
            .await
            .unwrap()
            .is_none());

        // Missing session returns Fatal session_not_found.
        assert!(matches!(
            client.restore_session(TEST_DID_ALICE).await.unwrap_err(),
            RefreshError::Fatal { ref error, .. } if error == "session_not_found"
        ));

        // Corrupted store entry whose session.sub != requested sub is deleted and returns Fatal sub_mismatch.
        let mut wrong_sub = cached.clone();
        wrong_sub.sub = TEST_DID_OTHER.to_string();
        client
            .session_store()
            .set(TEST_DID_ALICE, wrong_sub)
            .await
            .unwrap();
        assert!(matches!(
            client.restore_session(TEST_DID_ALICE).await.unwrap_err(),
            RefreshError::Fatal { ref error, .. } if error == "sub_mismatch"
        ));
        assert!(client
            .session_store()
            .get(TEST_DID_ALICE)
            .await
            .unwrap()
            .is_none());

        // Session with no refresh token is deleted and returns Fatal no_refresh_token.
        let mut no_rt = cached;
        no_rt.refresh_token = None;
        no_rt.expires_at = Some(FIXED_NOW);
        client
            .session_store()
            .set(TEST_DID_ALICE, no_rt)
            .await
            .unwrap();
        assert!(matches!(
            client.restore_session(TEST_DID_ALICE).await.unwrap_err(),
            RefreshError::Fatal { ref error, .. } if error == "no_refresh_token"
        ));
        assert!(client
            .session_store()
            .get(TEST_DID_ALICE)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn detached_refresh_completes_when_caller_dropped_and_coalesces_short_ttl() {
        let refresh_posts = Arc::new(AtomicUsize::new(0));
        let posts_srv = refresh_posts.clone();
        let as_server = MockServer::start(move |req| match req.path() {
            "/.well-known/oauth-authorization-server" => {
                let issuer = format!("http://{}", req.header("host").unwrap());
                MockResponse::json(
                    200,
                    &serde_json::to_value(valid_as_metadata(&issuer)).unwrap(),
                )
            }
            _ => {
                assert_eq!(req.path(), "/oauth/token");
                let n = posts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                // Short expires_in (5s <= 30s leeway) exercises the post-lock rotated-token check.
                MockResponse::json(
                    200,
                    &json!({
                        "access_token": format!("at-short-{n}"),
                        "token_type": "DPoP",
                        "expires_in": 5,
                        "refresh_token": format!("rt-short-{n}"),
                        "scope": "atproto",
                        "sub": TEST_DID_ALICE
                    }),
                )
                .with_header("DPoP-Nonce", format!("n-{n}"))
            }
        })
        .await;

        let as_origin = as_server.origin.clone();
        let pds_server = MockServer::start(move |req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": pds_origin,
                    "authorization_servers": [as_origin],
                }),
            )
        })
        .await;

        struct GatedIdentity {
            doc: DidDocument,
            entered: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
            gate_once: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl IdentityResolver for GatedIdentity {
            async fn resolve_handle(&self, _handle: &str) -> Result<Option<String>, String> {
                Ok(None)
            }

            async fn resolve_did(&self, _did: &str) -> Result<Option<DidDocument>, String> {
                if self.gate_once.swap(false, Ordering::SeqCst) {
                    self.entered.notify_one();
                    self.release.notified().await;
                }
                Ok(Some(self.doc.clone()))
            }
        }

        let doc: DidDocument = serde_json::from_value(did_doc_json(
            TEST_DID_ALICE,
            "alice.test",
            &pds_server.origin,
        ))
        .unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let identity = Arc::new(GatedIdentity {
            doc,
            entered: entered.clone(),
            release: release.clone(),
            gate_once: std::sync::atomic::AtomicBool::new(true),
        });
        assert_eq!(identity.resolve_handle("unused.test").await.unwrap(), None);

        let lock = Arc::new(MemoryRefreshLock::new());
        let client = test_client_with_identity(vec![test_key("k1")], identity)
            .with_refresh_lock(lock.clone());

        let expired = StoredSession {
            sub: TEST_DID_ALICE.to_string(),
            issuer: as_server.origin.clone(),
            pds_url: pds_server.origin.clone(),
            client_key_kid: "k1".to_string(),
            dpop_key: test_key("dpop"),
            access_token: "at-initial".to_string(),
            token_type: "DPoP".to_string(),
            refresh_token: Some("rt-initial".to_string()),
            scope: "atproto".to_string(),
            expires_at: Some(FIXED_NOW),
        };
        client
            .session_store()
            .set(TEST_DID_ALICE, expired)
            .await
            .unwrap();

        // Start restore_session, wait until the detached task enters refresh under the lock,
        // then cancel/drop the caller future.
        let client_for_drop = client.clone();
        let caller =
            tokio::spawn(async move { client_for_drop.restore_session(TEST_DID_ALICE).await });
        entered.notified().await;
        caller.abort();
        let _ = caller.await;

        // Release the gate and wait for the detached task to release the refresh lock.
        release.notify_one();
        let _wait_for_detached = lock.acquire(TEST_DID_ALICE).await.unwrap();
        drop(_wait_for_detached);

        // The rotated session was persisted despite caller cancellation.
        let stored = client
            .session_store()
            .get(TEST_DID_ALICE)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.access_token, "at-short-1");
        assert_eq!(stored.refresh_token.as_deref(), Some("rt-short-1"));
        assert_eq!(refresh_posts.load(Ordering::SeqCst), 1);

        // Concurrent restore_session when freshly rotated tokens have expires_in <= leeway
        // still coalesces via rotated-token comparison.
        let (r1, r2) = tokio::join!(
            client.restore_session(TEST_DID_ALICE),
            client.restore_session(TEST_DID_ALICE),
        );
        assert_eq!(r1.unwrap().access_token, "at-short-2");
        assert_eq!(r2.unwrap().access_token, "at-short-2");
        assert_eq!(refresh_posts.load(Ordering::SeqCst), 2);
    }

    struct FailingStores {
        fail_get: bool,
        session: Option<StoredSession>,
    }

    #[async_trait::async_trait]
    impl StateStore for FailingStores {
        async fn set(
            &self,
            _state: &str,
            _pending: PendingAuth,
            _ttl_secs: u64,
        ) -> Result<(), OAuthClientError> {
            Err(OAuthClientError::Store("state set failed".to_string()))
        }

        async fn take(&self, _state: &str) -> Result<Option<PendingAuth>, OAuthClientError> {
            Err(OAuthClientError::Store("state take failed".to_string()))
        }
    }

    #[async_trait::async_trait]
    impl DpopNonceStore for FailingStores {
        async fn get(&self, _origin: &str) -> Result<Option<String>, OAuthClientError> {
            Err(OAuthClientError::Store("nonce get failed".to_string()))
        }

        async fn set(&self, _origin: &str, _nonce: &str) -> Result<(), OAuthClientError> {
            Err(OAuthClientError::Store("nonce set failed".to_string()))
        }
    }

    #[async_trait::async_trait]
    impl SessionStore for FailingStores {
        async fn get(&self, _sub: &str) -> Result<Option<StoredSession>, OAuthClientError> {
            if self.fail_get {
                return Err(OAuthClientError::Store("session get failed".to_string()));
            }
            Ok(self.session.clone())
        }

        async fn set(&self, _sub: &str, _session: StoredSession) -> Result<(), OAuthClientError> {
            Err(OAuthClientError::Store("session set failed".to_string()))
        }

        async fn delete(&self, _sub: &str) -> Result<(), OAuthClientError> {
            Err(OAuthClientError::Store("session delete failed".to_string()))
        }
    }

    #[async_trait::async_trait]
    impl RefreshLock for FailingStores {
        async fn acquire(&self, _key: &str) -> Result<LockGuard, OAuthClientError> {
            Err(OAuthClientError::Store("lock failed".to_string()))
        }
    }

    struct PanickingSetSessionStore(StoredSession);

    #[async_trait::async_trait]
    impl SessionStore for PanickingSetSessionStore {
        async fn get(&self, _sub: &str) -> Result<Option<StoredSession>, OAuthClientError> {
            Ok(Some(self.0.clone()))
        }

        async fn set(&self, _sub: &str, _session: StoredSession) -> Result<(), OAuthClientError> {
            panic!("simulated store panic");
        }

        async fn delete(&self, _sub: &str) -> Result<(), OAuthClientError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn custom_store_overrides_and_error_handling() {
        let (as_server, pds_server, plc_server) = mock_as_and_pds(TEST_DID_ALICE, None).await;
        let failing = Arc::new(FailingStores {
            fail_get: true,
            session: None,
        });

        let client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_state_store(failing.clone())
            .with_session_store(failing.clone())
            .with_nonce_store(failing.clone())
            .with_refresh_lock(failing.clone());

        // Nonce store errors degrade gracefully during start_auth; state store set error propagates on authorize.
        assert!(matches!(
            client
                .authorize(StartAuthOptions {
                    target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                    scope: None,
                    dpop: None,
                    dpop_nonce: None,
                    app_state: None,
                    prompt: None,
                })
                .await
                .unwrap_err(),
            OAuthClientError::Store(_)
        ));
        let take_err = client
            .callback(CallbackParams {
                state: "s",
                code: Some("c"),
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(take_err.error, OAuthClientError::Store(_)));
        assert_eq!(take_err.app_state, None);

        // callback revokes newly minted tokens when refresh_lock.acquire OR session_store.set fails.
        let cb_lock_fail = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_refresh_lock(failing.clone());
        let started_cb1 = cb_lock_fail
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("cb-lock-fail"),
                prompt: None,
            })
            .await
            .unwrap();
        let revokes_before = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .count();
        let lock_err = cb_lock_fail
            .callback(CallbackParams {
                state: &started_cb1.pending.state,
                code: Some("code-cb1"),
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(lock_err.error, OAuthClientError::Store(_)));
        assert_eq!(lock_err.app_state.as_deref(), Some("cb-lock-fail"));
        let revokes_after_lock_fail = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .count();
        assert_eq!(revokes_after_lock_fail, revokes_before + 1);

        let cb_set_fail = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_session_store(failing.clone());
        let started_cb2 = cb_set_fail
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("cb-set-fail"),
                prompt: None,
            })
            .await
            .unwrap();
        let set_err = cb_set_fail
            .callback(CallbackParams {
                state: &started_cb2.pending.state,
                code: Some("code-cb2"),
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(set_err.error, OAuthClientError::Store(_)));
        assert_eq!(set_err.app_state.as_deref(), Some("cb-set-fail"));
        let revokes_after_set_fail = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .count();
        assert_eq!(revokes_after_set_fail, revokes_after_lock_fail + 1);

        // Session store get error -> Transient.
        assert!(matches!(
            client.restore_session(TEST_DID_ALICE).await.unwrap_err(),
            RefreshError::Transient { status: None, .. }
        ));

        let expired_session = StoredSession {
            sub: TEST_DID_ALICE.to_string(),
            issuer: as_server.origin.clone(),
            pds_url: pds_server.origin.clone(),
            client_key_kid: "k1".to_string(),
            dpop_key: test_key("dpop"),
            access_token: "at-old".to_string(),
            token_type: "DPoP".to_string(),
            refresh_token: Some("rt-old".to_string()),
            scope: "atproto".to_string(),
            expires_at: Some(FIXED_NOW),
        };

        // Lock acquisition failure -> Transient for both restore_session and refresh_session.
        let readable_failing_lock = Arc::new(FailingStores {
            fail_get: false,
            session: Some(expired_session.clone()),
        });
        let lock_err_client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_session_store(readable_failing_lock.clone())
            .with_refresh_lock(readable_failing_lock.clone());
        assert!(matches!(
            lock_err_client
                .restore_session(TEST_DID_ALICE)
                .await
                .unwrap_err(),
            RefreshError::Transient { status: None, .. }
        ));
        assert!(matches!(
            lock_err_client
                .refresh_session(TEST_DID_ALICE, None)
                .await
                .unwrap_err(),
            RefreshError::Transient { status: None, .. }
        ));

        // Session store set failure after HTTP 200 rotation -> best-effort revoke + delete + Fatal.
        let revokes_before_ref_fail = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .count();
        let set_err_client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_session_store(readable_failing_lock.clone());
        assert!(matches!(
            set_err_client
                .restore_session(TEST_DID_ALICE)
                .await
                .unwrap_err(),
            RefreshError::Fatal { ref error, .. } if error == "session_store_write_failed"
        ));
        let revokes_after_ref_fail = as_server
            .recorded()
            .iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .count();
        assert_eq!(revokes_after_ref_fail, revokes_before_ref_fail + 1);

        // Panic inside detached refresh task surfaces cleanly as Transient JoinError.
        let panic_store = Arc::new(PanickingSetSessionStore(expired_session.clone()));
        panic_store.delete(TEST_DID_ALICE).await.unwrap();
        let panic_client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_session_store(panic_store);
        assert!(matches!(
            panic_client
                .restore_session(TEST_DID_ALICE)
                .await
                .unwrap_err(),
            RefreshError::Transient { status: None, .. }
        ));

        // Session store delete failure on fatal refresh (unknown key) logs warn and still returns Fatal.
        let mut bad_kid_session = expired_session.clone();
        bad_kid_session.client_key_kid = "removed-key".to_string();
        let del_err_store = Arc::new(FailingStores {
            fail_get: false,
            session: Some(bad_kid_session),
        });
        let del_err_client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_session_store(del_err_store);
        assert!(matches!(
            del_err_client
                .restore_session(TEST_DID_ALICE)
                .await
                .unwrap_err(),
            RefreshError::Fatal { ref error, .. } if error == "unknown_client_key"
        ));

        // Delete failure on no_refresh_token logs warn and still returns Fatal.
        let mut no_rt_session = expired_session.clone();
        no_rt_session.refresh_token = None;
        let del_no_rt_store = Arc::new(FailingStores {
            fail_get: false,
            session: Some(no_rt_session),
        });
        let del_no_rt_client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_session_store(del_no_rt_store);
        assert!(matches!(
            del_no_rt_client
                .restore_session(TEST_DID_ALICE)
                .await
                .unwrap_err(),
            RefreshError::Fatal { ref error, .. } if error == "no_refresh_token"
        ));

        // Delete failure on sub_mismatch logs warn and still returns Fatal.
        let mut wrong_sub_session = expired_session;
        wrong_sub_session.sub = TEST_DID_OTHER.to_string();
        let del_sub_err_store = Arc::new(FailingStores {
            fail_get: false,
            session: Some(wrong_sub_session),
        });
        let del_sub_err_client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()))
            .with_session_store(del_sub_err_store);
        assert!(matches!(
            del_sub_err_client
                .restore_session(TEST_DID_ALICE)
                .await
                .unwrap_err(),
            RefreshError::Fatal { ref error, .. } if error == "sub_mismatch"
        ));
    }

    #[tokio::test]
    async fn callback_handles_error_redirect_and_missing_params() {
        let (as_server, _pds_server, plc_server) = mock_as_and_pds(TEST_DID_ALICE, None).await;
        let client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()));

        let err_flow = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("state-err"),
                prompt: None,
            })
            .await
            .unwrap();
        let err = client
            .callback(CallbackParams {
                state: &err_flow.pending.state,
                error: Some("access_denied"),
                error_description: Some("user declined"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err.error,
            OAuthClientError::AuthorizationError {
                ref error,
                description: Some(ref desc),
            } if error == "access_denied" && desc == "user declined"
        ));
        assert_eq!(err.app_state.as_deref(), Some("state-err"));
        assert!(client
            .state_store()
            .take(&err_flow.pending.state)
            .await
            .unwrap()
            .is_none());

        let missing_code = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("state-no-code"),
                prompt: None,
            })
            .await
            .unwrap();
        let no_code_err = client
            .callback(CallbackParams {
                state: &missing_code.pending.state,
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            no_code_err.error,
            OAuthClientError::InvalidResponse(_)
        ));
        assert_eq!(no_code_err.app_state.as_deref(), Some("state-no-code"));
        assert!(client
            .state_store()
            .take(&missing_code.pending.state)
            .await
            .unwrap()
            .is_none());

        let missing_iss = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("state-no-iss"),
                prompt: None,
            })
            .await
            .unwrap();
        let no_iss_err = client
            .callback(CallbackParams {
                state: &missing_iss.pending.state,
                code: Some("code-1"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            no_iss_err.error,
            OAuthClientError::InvalidResponse(_)
        ));
        assert_eq!(no_iss_err.app_state.as_deref(), Some("state-no-iss"));
        assert!(client
            .state_store()
            .take(&missing_iss.pending.state)
            .await
            .unwrap()
            .is_none());

        let exchange_fail = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("state-bad-iss"),
                prompt: None,
            })
            .await
            .unwrap();
        let bad_iss_err = client
            .callback(CallbackParams {
                state: &exchange_fail.pending.state,
                code: Some("code-1"),
                iss: Some("http://127.0.0.1:1"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            bad_iss_err.error,
            OAuthClientError::InvalidResponse(_)
        ));
        assert_eq!(bad_iss_err.app_state.as_deref(), Some("state-bad-iss"));

        let no_app_state_err_flow = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: None,
                prompt: None,
            })
            .await
            .unwrap();
        let no_app_state_err = client
            .callback(CallbackParams {
                state: &no_app_state_err_flow.pending.state,
                error: Some("access_denied"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            no_app_state_err.error,
            OAuthClientError::AuthorizationError { ref error, .. } if error == "access_denied"
        ));
        assert_eq!(no_app_state_err.app_state, None);
    }

    #[tokio::test]
    async fn callback_relogin_revokes_previous_session_and_revoke_deletes_session() {
        let (as_server, pds_server, plc_server) = mock_as_and_pds(TEST_DID_ALICE, None).await;
        let client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()));

        let first_auth = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("relogin-1"),
                prompt: None,
            })
            .await
            .unwrap();
        let first_cb = client
            .callback(CallbackParams {
                state: &first_auth.pending.state,
                code: Some("code-1"),
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(first_cb.app_state.as_deref(), Some("relogin-1"));
        let first_session = first_cb.session;
        assert_eq!(
            as_server
                .recorded()
                .iter()
                .filter(|r| r.path() == "/oauth/revoke")
                .count(),
            0
        );

        let second_auth = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: None,
                prompt: None,
            })
            .await
            .unwrap();
        let second_cb = client
            .callback(CallbackParams {
                state: &second_auth.pending.state,
                code: Some("code-2"),
                iss: Some(&as_server.origin),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(second_cb.app_state, None);
        let second_session = second_cb.session;
        assert_ne!(second_session.access_token, first_session.access_token);
        let revokes_after_relogin: Vec<_> = as_server
            .recorded()
            .into_iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .collect();
        assert_eq!(revokes_after_relogin.len(), 1);
        assert_eq!(
            revokes_after_relogin[0]
                .form_pairs()
                .get("token")
                .map(String::as_str),
            first_session.refresh_token.as_deref()
        );

        client.revoke(TEST_DID_ALICE).await.unwrap();
        assert!(client
            .session_store()
            .get(TEST_DID_ALICE)
            .await
            .unwrap()
            .is_none());
        let revokes_after_logout: Vec<_> = as_server
            .recorded()
            .into_iter()
            .filter(|r| r.path() == "/oauth/revoke")
            .collect();
        assert_eq!(revokes_after_logout.len(), 2);
        assert_eq!(
            revokes_after_logout[1]
                .form_pairs()
                .get("token")
                .map(String::as_str),
            second_session.refresh_token.as_deref()
        );

        // Revoking an absent session is a no-op.
        client.revoke(TEST_DID_ALICE).await.unwrap();
        assert_eq!(
            as_server
                .recorded()
                .iter()
                .filter(|r| r.path() == "/oauth/revoke")
                .count(),
            2
        );

        // Revoke still deletes locally when the AS metadata endpoint is unreachable.
        let unreachable_session = StoredSession {
            sub: TEST_DID_OTHER.to_string(),
            issuer: "http://127.0.0.1:1".to_string(),
            pds_url: pds_server.origin.clone(),
            client_key_kid: "k1".to_string(),
            dpop_key: test_key("dpop-unreach"),
            access_token: "at-unreach".to_string(),
            token_type: "DPoP".to_string(),
            refresh_token: Some("rt-unreach".to_string()),
            scope: "atproto".to_string(),
            expires_at: Some(FIXED_NOW + 300),
        };
        client
            .session_store()
            .set(TEST_DID_OTHER, unreachable_session)
            .await
            .unwrap();
        client.revoke(TEST_DID_OTHER).await.unwrap();
        assert!(client
            .session_store()
            .get(TEST_DID_OTHER)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn start_auth_selects_first_supported_key_from_keyset() {
        let as_server = MockServer::start(move |req| match req.path() {
            "/.well-known/oauth-authorization-server" => {
                let issuer = format!("http://{}", req.header("host").unwrap());
                let mut meta = valid_as_metadata(&issuer);
                meta.token_endpoint_auth_signing_alg_values_supported = vec!["ES256".to_string()];
                MockResponse::json(200, &serde_json::to_value(meta).unwrap())
            }
            "/oauth/par" => MockResponse::json(
                201,
                &json!({
                    "request_uri": "urn:ietf:params:oauth:request_uri:fallback-key",
                    "expires_in": 60
                }),
            )
            .with_header("DPoP-Nonce", "par-nonce"),
            _ => MockResponse::empty(404),
        })
        .await;

        let mut k256 = generate_key(EcCurve::K256).unwrap();
        k256.kid = Some("k-k256".to_string());
        let p256 = test_key("k-p256");

        let client = test_client(vec![k256.clone(), p256], None);
        let started = client
            .start_auth(StartAuthOptions {
                target: AuthTarget::Server(as_server.origin.clone()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("alg-fallback"),
                prompt: None,
            })
            .await
            .unwrap();
        assert_eq!(started.pending.client_key_kid, "k-p256");

        let par_req = as_server
            .recorded()
            .into_iter()
            .find(|r| r.path() == "/oauth/par")
            .unwrap();
        let assertion = par_req
            .form_pairs()
            .get("client_assertion")
            .unwrap()
            .clone();
        let decoded = jwt::decode(&assertion).unwrap();
        assert_eq!(decoded.header.kid.as_deref(), Some("k-p256"));
        assert_eq!(decoded.header.alg, "ES256");
    }

    #[tokio::test]
    async fn authorize_generates_distinct_random_state_for_same_app_state() {
        let (_as_server, _pds_server, plc_server) = mock_as_and_pds(TEST_DID_ALICE, None).await;
        let client = test_client(vec![test_key("k1")], Some(plc_server.origin.clone()));

        let first = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("/dashboard"),
                prompt: None,
            })
            .await
            .unwrap();
        let second = client
            .authorize(StartAuthOptions {
                target: AuthTarget::Account(TEST_DID_ALICE.to_string()),
                scope: None,
                dpop: None,
                dpop_nonce: None,
                app_state: Some("/dashboard"),
                prompt: None,
            })
            .await
            .unwrap();

        assert_ne!(first.pending.state, second.pending.state);
        assert_ne!(first.pending.state, "/dashboard");
        assert_ne!(second.pending.state, "/dashboard");
        assert_eq!(first.pending.app_state.as_deref(), Some("/dashboard"));
        assert_eq!(second.pending.app_state.as_deref(), Some("/dashboard"));

        let taken_first = client
            .state_store()
            .take(&first.pending.state)
            .await
            .unwrap()
            .unwrap();
        let taken_second = client
            .state_store()
            .take(&second.pending.state)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(taken_first.app_state.as_deref(), Some("/dashboard"));
        assert_eq!(taken_second.app_state.as_deref(), Some("/dashboard"));
    }

    #[tokio::test]
    async fn refresh_is_fatal_when_as_drops_pinned_client_key_alg() {
        let (as_server, pds_server, plc_server) = mock_as_and_pds(TEST_DID_ALICE, None).await;
        let mut k256 = generate_key(EcCurve::K256).unwrap();
        k256.kid = Some("k-k256".to_string());
        let p256 = test_key("k-p256");

        let client = test_client(vec![k256, p256], Some(plc_server.origin.clone()));
        let dpop_key = test_key("dpop");

        let err = client
            .refresh_token(RefreshTokenRequest {
                issuer: &as_server.origin,
                expected_sub: TEST_DID_ALICE,
                refresh_token: "rt-1",
                client_key_kid: "k-k256",
                dpop: DpopSigner::Key(&dpop_key),
                dpop_nonce: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RefreshError::Fatal { ref error, .. } if error == "unsupported_client_key_alg"
        ));

        let session = StoredSession {
            sub: TEST_DID_ALICE.to_string(),
            issuer: as_server.origin.clone(),
            pds_url: pds_server.origin.clone(),
            client_key_kid: "k-k256".to_string(),
            dpop_key,
            access_token: "at-expired".to_string(),
            refresh_token: Some("rt-1".to_string()),
            token_type: "DPoP".to_string(),
            scope: "atproto".to_string(),
            expires_at: Some(FIXED_NOW - 10),
        };
        client
            .session_store()
            .set(TEST_DID_ALICE, session)
            .await
            .unwrap();

        let err = client.restore_session(TEST_DID_ALICE).await.unwrap_err();
        assert!(matches!(
            err,
            RefreshError::Fatal { ref error, .. } if error == "unsupported_client_key_alg"
        ));
        assert!(client
            .session_store()
            .get(TEST_DID_ALICE)
            .await
            .unwrap()
            .is_none());
    }
}
