use crate::error::OAuthClientError;
use reqwest::header::HeaderMap;
use reqwest::{Method, StatusCode};
use rsky_oauth::jwk::{EcCurve, Jwk, JwkSet};
use rsky_oauth::types::SCOPE_ATPROTO;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use url::{Host, Url};

pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_secs()
    }
}

pub(crate) fn scope_contains_atproto(scope: &str) -> bool {
    scope
        .split_ascii_whitespace()
        .any(|token| token == SCOPE_ATPROTO)
}

#[derive(Clone)]
pub struct SigningKeyset {
    keys: Vec<(String, Jwk)>,
}

impl SigningKeyset {
    pub fn new(keys: Vec<Jwk>) -> Result<Self, OAuthClientError> {
        if keys.is_empty() {
            return Err(OAuthClientError::Config(
                "signing keyset must contain at least one private key".to_string(),
            ));
        }
        let mut seen = HashSet::with_capacity(keys.len());
        let mut entries = Vec::with_capacity(keys.len());
        let mut has_es256 = false;
        for mut key in keys {
            if !key.is_private() {
                return Err(OAuthClientError::Config(
                    "signing keyset entries must be private keys".to_string(),
                ));
            }
            let curve = key.curve()?;
            if curve == EcCurve::P256 {
                has_es256 = true;
            }
            let d = key.private_key_bytes()?;
            let derived = Jwk::from_private_key_bytes(curve, &d)?;
            if derived.x != key.x || derived.y != key.y {
                return Err(OAuthClientError::Config(
                    "signing key public coordinates do not match private scalar".to_string(),
                ));
            }
            if let Some(alg) = key.alg.as_deref() {
                if alg != curve.alg() {
                    return Err(OAuthClientError::Config(format!(
                        "signing key alg \"{alg}\" does not match curve algorithm \"{}\"",
                        curve.alg()
                    )));
                }
            }
            if let Some(use_val) = key.r#use.as_deref() {
                if use_val != "sig" {
                    return Err(OAuthClientError::Config(format!(
                        "signing key use must be \"sig\", got \"{use_val}\""
                    )));
                }
            }
            let kid = match key.kid.as_deref() {
                Some("") => {
                    return Err(OAuthClientError::Config(
                        "signing key kid must not be empty".to_string(),
                    ));
                }
                Some(kid) => kid.to_string(),
                None => key.thumbprint(),
            };
            if !seen.insert(kid.clone()) {
                return Err(OAuthClientError::Config(format!(
                    "duplicate signing key kid: {kid}"
                )));
            }
            key.kid = Some(kid.clone());
            entries.push((kid, key));
        }
        if !has_es256 {
            return Err(OAuthClientError::Config(
                "signing keyset must contain at least one ES256 signing key".to_string(),
            ));
        }
        Ok(Self { keys: entries })
    }

    pub fn primary(&self) -> (&str, &Jwk) {
        let (kid, key) = &self.keys[0];
        (kid.as_str(), key)
    }

    pub fn primary_kid(&self) -> &str {
        self.keys[0].0.as_str()
    }

    pub fn get(&self, kid: &str) -> Result<&Jwk, OAuthClientError> {
        self.keys
            .iter()
            .find(|(k, _)| k == kid)
            .map(|(_, key)| key)
            .ok_or_else(|| OAuthClientError::UnknownKeyId(kid.to_string()))
    }

    pub fn select_for_algs(&self, supported: &[String]) -> Option<(&str, &Jwk)> {
        self.keys.iter().find_map(|(kid, key)| {
            let alg = key
                .curve()
                .expect("curve validated in SigningKeyset::new")
                .alg();
            supported
                .iter()
                .any(|s| s == alg)
                .then_some((kid.as_str(), key))
        })
    }

    pub fn jwks_public(&self) -> JwkSet {
        let keys = self
            .keys
            .iter()
            .map(|(kid, key)| {
                let mut public = key.to_public();
                public.kid = Some(kid.clone());
                if public.alg.is_none() {
                    let alg = public
                        .curve()
                        .expect("curve validated in SigningKeyset::new")
                        .alg();
                    public.alg = Some(alg.to_string());
                }
                if public.r#use.is_none() {
                    public.r#use = Some("sig".to_string());
                }
                public
            })
            .collect();
        JwkSet { keys }
    }
}

impl fmt::Debug for SigningKeyset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<&str> = self.keys.iter().map(|(kid, _)| kid.as_str()).collect();
        f.debug_struct("SigningKeyset")
            .field("primary_kid", &self.primary_kid())
            .field("kids", &kids)
            .finish()
    }
}

fn validate_redirect_uri(raw: &str) -> Result<(), OAuthClientError> {
    let parsed = Url::parse(raw)
        .map_err(|_| OAuthClientError::Config("redirect_uri must be a valid URL".to_string()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(OAuthClientError::Config(
            "redirect_uri must not contain credentials or a fragment".to_string(),
        ));
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let is_loopback_ip = matches!(
                parsed.host(),
                Some(Host::Ipv4(ip)) if ip.is_loopback()
            ) || matches!(
                parsed.host(),
                Some(Host::Ipv6(ip)) if ip.is_loopback()
            );
            if !is_loopback_ip {
                return Err(OAuthClientError::Config(
                    "http redirect_uri is only permitted for loopback IP addresses".to_string(),
                ));
            }
            Ok(())
        }
        scheme => {
            // Native reverse-domain custom scheme: e.g. com.example.app:/callback.
            let valid_custom = scheme.contains('.')
                && parsed.host().is_none()
                && parsed.path().starts_with('/')
                && !parsed.path().starts_with("//");
            if !valid_custom {
                return Err(OAuthClientError::Config(format!(
                    "unsupported redirect_uri scheme \"{scheme}\""
                )));
            }
            Ok(())
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    client_id: String,
    redirect_uri: String,
    scope: String,
    keyset: SigningKeyset,
}

impl ClientConfig {
    pub fn new(
        client_id: impl Into<String>,
        redirect_uri: impl Into<String>,
        scope: impl Into<String>,
        keyset: SigningKeyset,
    ) -> Result<Self, OAuthClientError> {
        let client_id = client_id.into();
        let redirect_uri = redirect_uri.into();
        let scope = scope.into();
        rsky_oauth::client::validate_discoverable_client_id(&client_id)
            .map_err(|err| OAuthClientError::Config(err.to_string()))?;
        validate_redirect_uri(&redirect_uri)?;
        if !scope_contains_atproto(&scope) {
            return Err(OAuthClientError::InvalidScope(
                "client scope must include \"atproto\"".to_string(),
            ));
        }
        Ok(Self {
            client_id,
            redirect_uri,
            scope,
            keyset,
        })
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }

    pub fn keyset(&self) -> &SigningKeyset {
        &self.keyset
    }
}

#[derive(Clone, Copy)]
pub enum DpopSigner<'a> {
    Key(&'a Jwk),
    PreSigned(&'a str),
}

impl fmt::Debug for DpopSigner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(jwk) => f
                .debug_struct("DpopSigner::Key")
                .field("jkt", &jwk.thumbprint())
                .finish(),
            Self::PreSigned(_) => f.write_str("DpopSigner::PreSigned([REDACTED])"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthTarget {
    Account(String),
    Server(String),
    Discovered {
        server: Box<AuthorizationServerMetadata>,
        pds_url: Option<String>,
        expected_did: Option<String>,
        login_hint: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct StartAuthOptions<'a> {
    pub target: AuthTarget,
    pub scope: Option<&'a str>,
    pub dpop: Option<DpopSigner<'a>>,
    pub dpop_nonce: Option<&'a str>,
    pub app_state: Option<&'a str>,
    pub prompt: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartAuthOutput {
    pub authorize_url: Url,
    pub expires_in: u64,
    pub pending: PendingAuth,
}

pub use rsky_oauth::{AuthorizationServerMetadata, ProtectedResourceMetadata};

#[derive(Deserialize)]
pub(crate) struct RawTokenResponse {
    pub access_token: String,
    pub token_type: String,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    pub scope: String,
    pub sub: String,
}

impl RawTokenResponse {
    pub fn into_token_response(
        self,
        dpop_nonce: Option<String>,
        pds_url: Option<String>,
    ) -> TokenResponse {
        TokenResponse {
            access_token: self.access_token,
            token_type: self.token_type,
            expires_in: self.expires_in,
            refresh_token: self.refresh_token,
            scope: self.scope,
            sub: self.sub,
            dpop_nonce,
            pds_url,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pds_url: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .field("sub", &self.sub)
            .field("dpop_nonce", &self.dpop_nonce)
            .field("pds_url", &self.pds_url)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAuth {
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_state: Option<String>,
    pub code_verifier: String,
    pub issuer: String,
    pub token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    pub client_key_kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_key: Option<Jwk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pds_url: Option<String>,
}

impl fmt::Debug for PendingAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAuth")
            .field("state", &self.state)
            .field("app_state", &self.app_state)
            .field("code_verifier", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("token_endpoint", &self.token_endpoint)
            .field("revocation_endpoint", &self.revocation_endpoint)
            .field("client_key_kid", &self.client_key_kid)
            .field(
                "dpop_key",
                &self.dpop_key.as_ref().map(|key| key.thumbprint()),
            )
            .field("dpop_nonce", &self.dpop_nonce)
            .field("expected_did", &self.expected_did)
            .field("pds_url", &self.pds_url)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTypeHint {
    AccessToken,
    RefreshToken,
}

impl TokenTypeHint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccessToken => "access_token",
            Self::RefreshToken => "refresh_token",
        }
    }
}

#[derive(Clone)]
pub struct RefreshTokenRequest<'a> {
    pub issuer: &'a str,
    pub refresh_token: &'a str,
    pub client_key_kid: &'a str,
    pub dpop: DpopSigner<'a>,
    pub dpop_nonce: Option<&'a str>,
    pub expected_sub: &'a str,
}

impl fmt::Debug for RefreshTokenRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokenRequest")
            .field("issuer", &self.issuer)
            .field("refresh_token", &"[REDACTED]")
            .field("client_key_kid", &self.client_key_kid)
            .field("dpop", &self.dpop)
            .field("dpop_nonce", &self.dpop_nonce)
            .field("expected_sub", &self.expected_sub)
            .finish()
    }
}

#[derive(Clone, Copy, Default)]
pub struct CallbackParams<'a> {
    pub state: &'a str,
    pub code: Option<&'a str>,
    pub iss: Option<&'a str>,
    pub error: Option<&'a str>,
    pub error_description: Option<&'a str>,
}

impl fmt::Debug for CallbackParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackParams")
            .field("state", &self.state)
            .field("code", &self.code.map(|_| "[REDACTED]"))
            .field("iss", &self.iss)
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallbackOutput {
    pub session: StoredSession,
    pub app_state: Option<String>,
}

#[derive(Clone)]
pub struct RevokeTokenRequest<'a> {
    pub issuer: &'a str,
    pub revocation_endpoint: &'a str,
    pub token: &'a str,
    pub token_type_hint: Option<TokenTypeHint>,
    pub client_key_kid: &'a str,
    pub dpop: DpopSigner<'a>,
    pub dpop_nonce: Option<&'a str>,
}

impl fmt::Debug for RevokeTokenRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevokeTokenRequest")
            .field("issuer", &self.issuer)
            .field("revocation_endpoint", &self.revocation_endpoint)
            .field("token", &"[REDACTED]")
            .field("token_type_hint", &self.token_type_hint)
            .field("client_key_kid", &self.client_key_kid)
            .field("dpop", &self.dpop)
            .field("dpop_nonce", &self.dpop_nonce)
            .finish()
    }
}

#[derive(Clone)]
pub struct DpopHttpRequest<'a> {
    pub method: Method,
    pub url: &'a str,
    pub access_token: &'a str,
    pub dpop: DpopSigner<'a>,
    pub dpop_nonce: Option<&'a str>,
    pub headers: Option<HeaderMap>,
    pub body: Option<Vec<u8>>,
    pub max_response_bytes: Option<usize>,
}

impl fmt::Debug for DpopHttpRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopHttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("access_token", &"[REDACTED]")
            .field("dpop", &self.dpop)
            .field("dpop_nonce", &self.dpop_nonce)
            .field("headers", &self.headers.as_ref().map(|h| h.len()))
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DpopResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub dpop_nonce: Option<String>,
}

impl fmt::Debug for DpopResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopResponse")
            .field("status", &self.status)
            .field("headers_len", &self.headers.len())
            .field("body_len", &self.body.len())
            .field("dpop_nonce", &self.dpop_nonce)
            .finish()
    }
}

/// Persisted OAuth session bound to a confidential client key and session DPoP key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSession {
    pub sub: String,
    pub issuer: String,
    pub pds_url: String,
    pub client_key_kid: String,
    pub dpop_key: Jwk,
    pub access_token: String,
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl StoredSession {
    pub fn is_expired(&self, now: u64, leeway_secs: u64) -> bool {
        self.expires_at
            .is_some_and(|exp| exp <= now.saturating_add(leeway_secs))
    }
}

impl fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSession")
            .field("sub", &self.sub)
            .field("issuer", &self.issuer)
            .field("pds_url", &self.pds_url)
            .field("client_key_kid", &self.client_key_kid)
            .field("dpop_key", &self.dpop_key.thumbprint())
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::RefreshError;
    use crate::test_support::{
        test_key, TEST_CLIENT_ID, TEST_DID_ALICE, TEST_REDIRECT_URI, TEST_SCOPE,
    };
    use crate::ConfidentialOAuthClient;
    use rsky_oauth::generate_key;
    use rsky_oauth::jwk::EcCurve;

    #[test]
    fn system_clock_returns_unix_seconds() {
        assert!(SystemClock.now() > 1_700_000_000);
        assert!(format!("{:?}", SystemClock).contains("SystemClock"));
    }

    #[test]
    fn signing_keyset_validation_lookup_and_public_jwks() {
        assert!(matches!(
            SigningKeyset::new(vec![]).unwrap_err(),
            OAuthClientError::Config(_)
        ));

        let public_only = test_key("k1").to_public();
        assert!(matches!(
            SigningKeyset::new(vec![public_only]).unwrap_err(),
            OAuthClientError::Config(_)
        ));

        let mut bad_curve = test_key("k1");
        bad_curve.kty = "RSA".to_string();
        assert!(matches!(
            SigningKeyset::new(vec![bad_curve]).unwrap_err(),
            OAuthClientError::Signing(_)
        ));

        let mut bad_d = test_key("k1");
        bad_d.d = Some("not-valid-base64!".to_string());
        assert!(matches!(
            SigningKeyset::new(vec![bad_d]).unwrap_err(),
            OAuthClientError::Signing(_)
        ));

        // Mismatched public (x, y) vs private scalar d rejected.
        let mut mismatched_xy = test_key("k1");
        mismatched_xy.x = test_key("other").x;
        assert!(matches!(
            SigningKeyset::new(vec![mismatched_xy]).unwrap_err(),
            OAuthClientError::Config(_)
        ));

        // Mismatched alg rejected.
        let mut bad_alg = test_key("k1");
        bad_alg.alg = Some("ES256K".to_string());
        assert!(matches!(
            SigningKeyset::new(vec![bad_alg]).unwrap_err(),
            OAuthClientError::Config(_)
        ));

        // Non-"sig" use rejected.
        let mut bad_use = test_key("k1");
        bad_use.r#use = Some("enc".to_string());
        assert!(matches!(
            SigningKeyset::new(vec![bad_use]).unwrap_err(),
            OAuthClientError::Config(_)
        ));

        let mut empty_kid = test_key("k1");
        empty_kid.kid = Some(String::new());
        assert!(matches!(
            SigningKeyset::new(vec![empty_kid]).unwrap_err(),
            OAuthClientError::Config(_)
        ));

        let dup_a = test_key("same");
        let dup_b = test_key("same");
        assert!(matches!(
            SigningKeyset::new(vec![dup_a, dup_b]).unwrap_err(),
            OAuthClientError::Config(_)
        ));

        // Keyset without any ES256 key is rejected.
        let k256_only = generate_key(EcCurve::K256).unwrap();
        assert!(matches!(
            SigningKeyset::new(vec![k256_only]).unwrap_err(),
            OAuthClientError::Config(_)
        ));

        let mut k1 = test_key("key-primary");
        k1.alg = Some("ES256".to_string());
        k1.r#use = Some("sig".to_string());
        let k2 = generate_key(EcCurve::K256).unwrap();
        let expected_k2_kid = k2.thumbprint();

        let keyset = SigningKeyset::new(vec![k1.clone(), k2]).unwrap();
        assert!(keyset.select_for_algs(&["RS256".to_string()]).is_none());
        assert_eq!(keyset.primary_kid(), "key-primary");
        assert_eq!(keyset.primary().0, "key-primary");
        assert_eq!(keyset.get("key-primary").unwrap().x, k1.x);
        assert_eq!(
            keyset.get(&expected_k2_kid).unwrap().kid.as_deref(),
            Some(expected_k2_kid.as_str())
        );
        assert!(matches!(
            keyset.get("missing").unwrap_err(),
            OAuthClientError::UnknownKeyId(kid) if kid == "missing"
        ));

        let jwks = keyset.jwks_public();
        assert_eq!(jwks.keys.len(), 2);
        assert!(jwks.keys.iter().all(|k| !k.is_private()));
        assert_eq!(jwks.keys[0].kid.as_deref(), Some("key-primary"));
        assert_eq!(jwks.keys[0].alg.as_deref(), Some("ES256"));
        assert_eq!(jwks.keys[0].r#use.as_deref(), Some("sig"));
        assert_eq!(jwks.keys[1].kid.as_deref(), Some(expected_k2_kid.as_str()));
        assert_eq!(jwks.keys[1].alg.as_deref(), Some("ES256K"));
        assert_eq!(jwks.keys[1].r#use.as_deref(), Some("sig"));

        let cloned = keyset.clone();
        assert_eq!(cloned.primary_kid(), "key-primary");
    }

    #[test]
    fn client_config_validates_urls_redirect_uri_and_scope() {
        let keyset = SigningKeyset::new(vec![test_key("k1")]).unwrap();
        let cfg = ClientConfig::new(
            TEST_CLIENT_ID,
            TEST_REDIRECT_URI,
            TEST_SCOPE,
            keyset.clone(),
        )
        .unwrap();
        assert_eq!(cfg.client_id(), TEST_CLIENT_ID);
        assert_eq!(cfg.redirect_uri(), TEST_REDIRECT_URI);
        assert_eq!(cfg.scope(), TEST_SCOPE);
        assert_eq!(cfg.keyset().primary_kid(), "k1");

        // Loopback HTTP and native reverse-domain custom scheme redirect URIs are allowed.
        for ok_redirect in [
            "http://127.0.0.1:8080/cb",
            "http://[::1]:8080/cb",
            "com.example.app:/callback",
        ] {
            assert!(
                ClientConfig::new(TEST_CLIENT_ID, ok_redirect, TEST_SCOPE, keyset.clone()).is_ok()
            );
        }

        for bad_client_id in [
            "not a url",
            "http://client.example.com/meta.json",
            "https://user:pass@client.example.com/meta.json",
            "https://client.example.com/meta.json#frag",
            "https://app.example.com",
            "https://app.example.com/client/",
            "https://203.0.113.5/client.json",
            "https://localhost/client.json",
            "https://client.example.test/meta.json",
            "https://App.Example.com/client.json",
        ] {
            let err =
                ClientConfig::new(bad_client_id, TEST_REDIRECT_URI, TEST_SCOPE, keyset.clone())
                    .unwrap_err();
            assert!(matches!(err, OAuthClientError::Config(_)));
        }

        for bad_redirect in [
            "not-a-url",
            "https://user:pass@client.example.test/cb",
            "https://client.example.test/cb#frag",
            "http://client.example.test/cb",
            "http://localhost:8080/cb",
            "javascript:alert(1)",
            "com.example.app://callback",
            "app:/callback",
        ] {
            let err = ClientConfig::new(TEST_CLIENT_ID, bad_redirect, TEST_SCOPE, keyset.clone())
                .unwrap_err();
            assert!(matches!(err, OAuthClientError::Config(_)));
        }

        assert!(matches!(
            ClientConfig::new(
                TEST_CLIENT_ID,
                TEST_REDIRECT_URI,
                "transition:generic",
                keyset
            )
            .unwrap_err(),
            OAuthClientError::InvalidScope(_)
        ));
    }

    #[test]
    fn debug_formatting_redacts_all_secrets_and_error_display_works() {
        let mut signing_key = test_key("k1");
        let priv_d = signing_key.d.clone().unwrap();
        let mut dpop_key = test_key("dpop");
        let dpop_d = dpop_key.d.clone().unwrap();
        dpop_key.kid = None;

        let access_secret = "SECRET_ACCESS_TOKEN_VALUE_12345";
        let refresh_secret = "SECRET_REFRESH_TOKEN_VALUE_67890";
        let verifier_secret = "SECRET_PKCE_VERIFIER_VALUE_ABCDE";
        let presigned_secret = "SECRET_PRESIGNED_DPOP_JWT_FGHIJ";

        let keyset = SigningKeyset::new(vec![signing_key.clone()]).unwrap();
        let config = ClientConfig::new(
            TEST_CLIENT_ID,
            TEST_REDIRECT_URI,
            TEST_SCOPE,
            keyset.clone(),
        )
        .unwrap();
        let client = ConfidentialOAuthClient::new(config.clone()).unwrap();

        let pending = PendingAuth {
            state: "st-1".to_string(),
            app_state: Some("/dashboard".to_string()),
            code_verifier: verifier_secret.to_string(),
            issuer: "https://as.example.test".to_string(),
            token_endpoint: "https://as.example.test/oauth/token".to_string(),
            revocation_endpoint: Some("https://as.example.test/oauth/revoke".to_string()),
            client_key_kid: "k1".to_string(),
            dpop_key: Some(dpop_key.clone()),
            dpop_nonce: Some("nonce-1".to_string()),
            expected_did: Some(TEST_DID_ALICE.to_string()),
            pds_url: Some("https://pds.example.test".to_string()),
        };
        let output = StartAuthOutput {
            authorize_url: Url::parse("https://as.example.test/oauth/authorize?request_uri=urn:x")
                .unwrap(),
            expires_in: 60,
            pending: pending.clone(),
        };
        let tokens = TokenResponse {
            access_token: access_secret.to_string(),
            token_type: "DPoP".to_string(),
            expires_in: Some(300),
            refresh_token: Some(refresh_secret.to_string()),
            scope: "atproto".to_string(),
            sub: TEST_DID_ALICE.to_string(),
            dpop_nonce: Some("nonce-2".to_string()),
            pds_url: Some("https://pds.example.test".to_string()),
        };
        let stored_session = StoredSession {
            sub: TEST_DID_ALICE.to_string(),
            issuer: "https://as.example.test".to_string(),
            pds_url: "https://pds.example.test".to_string(),
            client_key_kid: "k1".to_string(),
            dpop_key: dpop_key.clone(),
            access_token: access_secret.to_string(),
            token_type: "DPoP".to_string(),
            refresh_token: Some(refresh_secret.to_string()),
            scope: "atproto".to_string(),
            expires_at: Some(1_060),
        };
        assert!(!stored_session.is_expired(1_000, 30));
        assert!(stored_session.is_expired(1_030, 30));
        let start_opts = StartAuthOptions {
            target: AuthTarget::Account("alice.example.test".to_string()),
            scope: Some("atproto"),
            dpop: Some(DpopSigner::PreSigned(presigned_secret)),
            dpop_nonce: None,
            app_state: Some("/dashboard"),
            prompt: None,
        };
        let refresh_req = RefreshTokenRequest {
            issuer: "https://as.example.test",
            refresh_token: refresh_secret,
            client_key_kid: "k1",
            dpop: DpopSigner::Key(&dpop_key),
            dpop_nonce: None,
            expected_sub: TEST_DID_ALICE,
        };
        let revoke_req = RevokeTokenRequest {
            issuer: "https://as.example.test",
            revocation_endpoint: "https://as.example.test/oauth/revoke",
            token: refresh_secret,
            token_type_hint: Some(TokenTypeHint::RefreshToken),
            client_key_kid: "k1",
            dpop: DpopSigner::Key(&dpop_key),
            dpop_nonce: None,
        };
        let dpop_req = DpopHttpRequest {
            method: Method::POST,
            url: "https://pds.example.test/xrpc/test",
            access_token: access_secret,
            dpop: DpopSigner::PreSigned(presigned_secret),
            dpop_nonce: None,
            headers: Some(HeaderMap::new()),
            body: Some(b"payload".to_vec()),
            max_response_bytes: Some(1024),
        };

        let callback_output = CallbackOutput {
            session: stored_session.clone(),
            app_state: Some("/dashboard".to_string()),
        };
        assert_eq!(callback_output.clone(), callback_output);
        let callback_err = crate::error::CallbackError {
            error: OAuthClientError::InvalidResponse("bad callback".to_string()),
            app_state: Some("/dashboard".to_string()),
        };
        assert_eq!(callback_err.to_string(), callback_err.error.to_string());
        assert!(std::error::Error::source(&callback_err).is_some());

        let rendered = [
            format!("{keyset:?}"),
            format!("{config:?}"),
            format!("{client:?}"),
            format!("{pending:?}"),
            format!("{output:?}"),
            format!("{tokens:?}"),
            format!("{stored_session:?}"),
            format!("{callback_output:?}"),
            format!("{callback_err:?}"),
            format!("{start_opts:?}"),
            format!("{refresh_req:?}"),
            format!("{revoke_req:?}"),
            format!("{dpop_req:?}"),
            format!("{:?}", DpopSigner::Key(&dpop_key)),
            format!("{:?}", DpopSigner::PreSigned(presigned_secret)),
        ]
        .join("\n");

        for secret in [
            priv_d.as_str(),
            dpop_d.as_str(),
            access_secret,
            refresh_secret,
            verifier_secret,
            presigned_secret,
        ] {
            assert!(!rendered.contains(secret));
        }

        // TokenResponse preserves dpop_nonce and pds_url across caller serde round-trips.
        signing_key.kid = Some("k1".to_string());
        let rt_tokens: TokenResponse =
            serde_json::from_str(&serde_json::to_string(&tokens).unwrap()).unwrap();
        assert_eq!(rt_tokens, tokens);
        let rt_pending: PendingAuth =
            serde_json::from_str(&serde_json::to_string(&pending).unwrap()).unwrap();
        assert_eq!(rt_pending, pending);
        let rt_session: StoredSession =
            serde_json::from_str(&serde_json::to_string(&stored_session).unwrap()).unwrap();
        assert_eq!(rt_session, stored_session);
        assert_eq!(output.clone(), output);
        assert_eq!(TokenTypeHint::AccessToken.as_str(), "access_token");
        assert_eq!(TokenTypeHint::RefreshToken.as_str(), "refresh_token");
        assert_eq!(
            start_opts.clone().target,
            AuthTarget::Account("alice.example.test".to_string())
        );
        assert_eq!(refresh_req.clone().client_key_kid, "k1");
        assert_eq!(revoke_req.clone().client_key_kid, "k1");
        assert_eq!(dpop_req.clone().url, "https://pds.example.test/xrpc/test");

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            reqwest::header::SET_COOKIE,
            reqwest::header::HeaderValue::from_static("sid=SECRET_COOKIE_VAL"),
        );
        let resp = DpopResponse {
            status: StatusCode::OK,
            headers: resp_headers,
            body: b"SECRET_BODY_VAL".to_vec(),
            dpop_nonce: Some("n".to_string()),
        };
        assert_eq!(resp.clone(), resp);
        let resp_dbg = format!("{resp:?}");
        assert!(!resp_dbg.contains("SECRET_COOKIE_VAL"));
        assert!(!resp_dbg.contains("SECRET_BODY_VAL"));
        assert!(resp_dbg.contains("headers_len: 1"));
        assert!(resp_dbg.contains("body_len: 15"));

        let prm = ProtectedResourceMetadata {
            resource: "https://pds.example.test".to_string(),
            authorization_servers: vec!["https://as.example.test".to_string()],
            ..Default::default()
        };
        let prm_rt: ProtectedResourceMetadata =
            serde_json::from_str(&serde_json::to_string(&prm).unwrap()).unwrap();
        assert_eq!(prm_rt, prm.clone());
        assert!(!format!("{prm:?}").is_empty());

        let cb_params = CallbackParams {
            state: "st-1",
            code: Some("SECRET_AUTH_CODE"),
            iss: Some("https://as.example.test"),
            error: None,
            error_description: None,
        };
        let cb_dbg = format!("{cb_params:?}");
        assert!(!cb_dbg.contains("SECRET_AUTH_CODE"));
        assert!(cb_dbg.contains("st-1"));
        assert_eq!(CallbackParams::default().state, "");

        let mut k256_key = generate_key(EcCurve::K256).unwrap();
        k256_key.kid = Some("k-k256".to_string());
        let mut p256_key = generate_key(EcCurve::P256).unwrap();
        p256_key.kid = Some("k-p256".to_string());
        let mixed = SigningKeyset::new(vec![k256_key, p256_key]).unwrap();
        assert_eq!(
            mixed
                .select_for_algs(&["ES256".to_string()])
                .map(|(k, _)| k),
            Some("k-p256")
        );
        assert_eq!(
            mixed
                .select_for_algs(&["ES256".to_string(), "ES256K".to_string()])
                .map(|(k, _)| k),
            Some("k-k256")
        );
        assert!(mixed.select_for_algs(&["RS256".to_string()]).is_none());

        // Exercise Display on every OAuthClientError and RefreshError variant.
        let client_errors = [
            OAuthClientError::Config("c".to_string()),
            OAuthClientError::UnknownKeyId("k".to_string()),
            OAuthClientError::Identity("i".to_string()),
            OAuthClientError::Discovery("d".to_string()),
            OAuthClientError::IssuerMismatch {
                sub: TEST_DID_ALICE.to_string(),
                expected: "https://a.test".to_string(),
                actual: "https://b.test".to_string(),
            },
            OAuthClientError::InvalidScope("s".to_string()),
            OAuthClientError::UseDpopNonce {
                nonce: "n".to_string(),
            },
            OAuthClientError::AuthorizationError {
                error: "access_denied".to_string(),
                description: Some("user declined".to_string()),
            },
            OAuthClientError::ServerError {
                status: 400,
                error: Some("invalid_request".to_string()),
                description: Some("bad".to_string()),
            },
            OAuthClientError::InvalidResponse("r".to_string()),
            OAuthClientError::Signing(rsky_oauth::OAuthError::InvalidRequest("e".to_string())),
            OAuthClientError::Fetch(rsky_identity::safe_fetch::FetchError::InvalidUrl(
                "u".to_string(),
            )),
            OAuthClientError::Store("db down".to_string()),
        ];
        for err in &client_errors {
            assert!(!err.to_string().is_empty());
        }

        let err = RefreshError::Fatal {
            error: "invalid_grant".to_string(),
            description: Some("revoked".to_string()),
        };
        assert_eq!(err.clone(), err);
        assert!(err.to_string().contains("invalid_grant"));
        let transient = RefreshError::Transient {
            status: Some(503),
            error: None,
            description: None,
        };
        assert!(transient.to_string().contains("503"));
        let nonce_err = RefreshError::UseDpopNonce {
            nonce: "n1".to_string(),
        };
        assert!(nonce_err.to_string().contains("DPoP nonce"));
    }
}
