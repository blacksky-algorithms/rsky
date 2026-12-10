use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OAuthClientError {
    #[error("invalid client configuration: {0}")]
    Config(String),
    #[error("unknown signing key id: {0}")]
    UnknownKeyId(String),
    #[error("identity resolution failed: {0}")]
    Identity(String),
    #[error("metadata discovery failed: {0}")]
    Discovery(String),
    #[error("issuer mismatch for {sub}: expected {expected}, resolved {actual}")]
    IssuerMismatch {
        sub: String,
        expected: String,
        actual: String,
    },
    #[error("invalid scope: {0}")]
    InvalidScope(String),
    #[error("server requires a fresh DPoP nonce")]
    UseDpopNonce { nonce: String },
    #[error("authorization server denied request (error={error})")]
    AuthorizationError {
        error: String,
        description: Option<String>,
    },
    #[error("OAuth server returned HTTP {status} (error={error:?})")]
    ServerError {
        status: u16,
        error: Option<String>,
        description: Option<String>,
    },
    #[error("invalid OAuth response: {0}")]
    InvalidResponse(String),
    #[error("JOSE signing failed: {0}")]
    Signing(#[from] rsky_oauth::OAuthError),
    #[error("HTTP fetch failed: {0}")]
    Fetch(#[from] rsky_identity::safe_fetch::FetchError),
    #[error("store operation failed: {0}")]
    Store(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RefreshError {
    #[error("fatal token refresh error: {error}")]
    Fatal {
        error: String,
        description: Option<String>,
    },
    #[error("transient token refresh error (status={status:?}, error={error:?})")]
    Transient {
        status: Option<u16>,
        error: Option<String>,
        description: Option<String>,
    },
    #[error("authorization server requires a fresh DPoP nonce")]
    UseDpopNonce { nonce: String },
}

#[derive(Debug, Error)]
#[error("{error}")]
pub struct CallbackError {
    #[source]
    pub error: OAuthClientError,
    pub app_state: Option<String>,
}
