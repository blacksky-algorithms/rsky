//! Confidential AT Protocol OAuth client with DPoP and SSRF-safe HTTP transport.
//!
//! # Deliberate deviations from the AT Protocol OAuth specification
//!
//! The AT Protocol OAuth specification states that clients must reject responses
//! missing a `DPoP-Nonce` header whenever the request included DPoP. PAR
//! (`start_auth`) and authorization code exchange (`exchange_code`) enforce this
//! strictly. Two operations deliberately match `@atproto/oauth-client` leniency:
//!
//! - **`refresh_token`**: if an HTTP 200 response omits `DPoP-Nonce`, the client
//!   logs a warning and preserves the newly rotated tokens rather than discarding
//!   a single-use refresh token and stranding the session.
//! - **`send_dpop_request`** (and **`revoke_token`**): if a non-retry response
//!   omits `DPoP-Nonce`, the client keeps the previously cached nonce rather
//!   than failing the call.
//!
//! # Security and deployment notes
//!
//! - **Login CSRF (`state` binding):** web hosts should bind the OAuth `state`
//!   value returned by [`ConfidentialOAuthClient::authorize`] to the initiating
//!   user's browser session (for example via an `HttpOnly`, `SameSite=Lax`
//!   cookie) and verify that binding before calling
//!   [`ConfidentialOAuthClient::callback`].
//! - **Single-process defaults:** [`MemoryStateStore`], [`MemorySessionStore`],
//!   [`MemoryDpopNonceStore`], and [`MemoryRefreshLock`] are in-memory and
//!   single-process only. Multi-instance deployments must supply shared
//!   implementations via [`ConfidentialOAuthClient::with_state_store`],
//!   [`ConfidentialOAuthClient::with_session_store`],
//!   [`ConfidentialOAuthClient::with_nonce_store`], and
//!   [`ConfidentialOAuthClient::with_refresh_lock`].

mod client;
mod discovery;
pub mod error;
mod http;
pub mod store;
pub mod types;

#[cfg(test)]
pub(crate) mod test_support;

pub use client::ConfidentialOAuthClient;
pub use discovery::{
    discover_authorization_server, discover_from_server_url, fetch_authorization_server_metadata,
    fetch_protected_resource_metadata, validate_authorization_server_metadata,
    verify_subject_issuer, IdentityResolver,
};
pub use error::{CallbackError, OAuthClientError, RefreshError};
pub use rsky_oauth::normalize_htu;
pub use store::{
    DpopNonceStore, LockGuard, MemoryDpopNonceStore, MemoryRefreshLock, MemorySessionStore,
    MemoryStateStore, RefreshLock, SessionStore, StateStore,
};
pub use types::{
    AuthTarget, AuthorizationServerMetadata, CallbackOutput, CallbackParams, ClientConfig, Clock,
    DpopHttpRequest, DpopResponse, DpopSigner, PendingAuth, ProtectedResourceMetadata,
    RefreshTokenRequest, RevokeTokenRequest, SigningKeyset, StartAuthOptions, StartAuthOutput,
    StoredSession, SystemClock, TokenResponse, TokenTypeHint,
};
