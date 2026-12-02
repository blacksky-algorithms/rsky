//! Framework-agnostic OAuth provider core for AT Protocol services.
//!
//! Scope: JOSE JWK/JWT primitives, DPoP proof validation and minting
//! (RFC 9449), client assertions (RFC 7523), and a provider core for PAR,
//! authorize, token, and direct issuance. No HTTP: hosts own transport.
//!
//! All time-dependent logic takes `now` (unix seconds) parameters so callers
//! and tests stay deterministic.
//!
//! JWT/DPoP signature verification accepts both low-S and high-S ECDSA
//! signatures on BOTH curves (normalize-before-verify), matching upstream
//! jose behavior for interop with wild OAuth clients; DPoP `jti` replay
//! protection neutralizes signature malleability. This policy is deliberate
//! for OAuth only — atproto commit/credential verification elsewhere stays
//! strict low-S.

pub mod client;
pub mod client_assertion;
pub mod device;
pub mod dpop;
pub mod error;
pub mod jwk;
pub mod jwt;
pub mod provider;
pub mod request;
pub mod store;
pub mod token;
pub mod types;

pub use client::{Client, ClientManager, ClientMetadataFetcher, ParRequest};
pub use client_assertion::{
    generate_key, generate_pkce, jwk_thumbprint, mint_client_assertion, mint_dpop_proof,
};
pub use device::{
    generate_device_id, generate_session_id, AUTHENTICATION_MAX_AGE, DEVICE_TOUCH_INTERVAL,
    EPHEMERAL_SESSION_MAX_AGE,
};
pub use dpop::{DpopManager, DpopNonce, DpopProof, DpopRequest, InMemoryReplayStore, ReplayStore};
pub use error::OAuthError;
pub use jwk::{EcCurve, Jwk, JwkSet};
pub use jwt::{DecodedJwt, JwtClaims, JwtHeader};
pub use provider::{
    AccountProof, ActiveOAuthSession, AuthorizeOutcome, AuthorizePageData, ClientCredentials,
    DirectTokenParams, OAuthProvider, OAuthProviderConfig, ParResponse, ScopeExpandError,
    ScopeExpander, ScopeNarrower, SessionInfo, SignInResult, TokenRequest, VerifiedAccess,
};
pub use request::RequestData;
pub use store::{AccountInfo, DeviceAccount, DeviceData, MemoryOAuthStore, OAuthStore};
pub use token::{TokenData, TokenInfo};
pub use types::{AuthorizationRequestParameters, ClientAuth, OAuthClientMetadata, TokenResponse};
