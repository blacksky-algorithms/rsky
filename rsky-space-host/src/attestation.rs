//! Client attestation verification (spec §Client attestation).
//!
//! An attestation is a `private_key_jwt`-shaped assertion signed by the
//! application's own client authentication key. The authority verifies it by
//! resolving `iss` (the `client_id`) to the client's published metadata,
//! fetching its JWKS, and checking the signature against the key named by the
//! attestation's `kid`. `jti` is single-use.

use async_trait::async_trait;
use lru::LruCache;
use rsky_identity::safe_fetch::{Redirects, SafeClient};
use rsky_space::credential::{self, ATTESTATION_TYP, CREDENTIAL_MAX_AGE_SECS};
use rsky_space::jwk::{verify_es256, EcJwk, JwkSet};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::error::{HostError, Result};

/// Maximum tolerated clock skew for a future `iat`.
pub const MAX_IAT_SKEW_SECS: u64 = 60;

/// Published OAuth client metadata, reduced to the attestation-relevant fields.
#[derive(Debug, Clone, Deserialize)]
pub struct ClientMetadata {
    pub client_id: String,
    #[serde(default)]
    pub jwks: Option<JwkSet>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
}

/// Fetches client metadata and JWKS documents.
#[async_trait]
pub trait MetadataFetcher: Send + Sync {
    async fn client_metadata(&self, client_id: &str) -> Result<ClientMetadata>;
    async fn jwks(&self, url: &str) -> Result<JwkSet>;

    /// Drops what is remembered from `url`, unless it was fetched just now.
    /// Whether anything was dropped, so that another fetch may answer
    /// differently.
    fn forget(&self, _url: &str) -> bool {
        false
    }
}

/// Replay protection: `consume` returns true when `key` was unseen (and records
/// it until `exp`), false when it was already used. Entries past their `exp` at
/// `now` are dropped.
#[async_trait]
pub trait JtiStore: Send + Sync {
    async fn consume(&self, key: &str, exp: u64, now: u64) -> Result<bool>;
}

/// What a single-use token is remembered by: its kind and issuer as well as
/// its `jti`, which only the issuer keeps unique, at a fixed length.
pub fn replay_key(kind: &str, iss: &str, jti: &str) -> String {
    let named = serde_json::json!([kind, iss, jti]).to_string();
    hex::encode(Sha256::digest(named))
}

/// A token that may be used once, and has not been yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleUse {
    pub key: String,
    pub exp: u64,
}

impl SingleUse {
    /// Uses the token up. Answers whether this was its first use.
    pub async fn consume(&self, store: &dyn JtiStore, now: u64) -> Result<bool> {
        store.consume(&self.key, self.exp, now).await
    }
}

#[derive(Default)]
pub struct InMemoryJtiStore {
    seen: Mutex<HashMap<String, u64>>,
}

#[async_trait]
impl JtiStore for InMemoryJtiStore {
    async fn consume(&self, key: &str, exp: u64, now: u64) -> Result<bool> {
        let mut seen = self.seen.lock().unwrap();
        seen.retain(|_, exp| *exp >= now);
        Ok(seen.insert(key.to_string(), exp).is_none())
    }
}

/// The key a client publishes under `kid`.
async fn published_key(
    fetcher: &dyn MetadataFetcher,
    client_id: &str,
    kid: &str,
) -> Result<Option<EcJwk>> {
    let mut may_look_again = true;
    loop {
        let metadata = fetcher.client_metadata(client_id).await?;
        if metadata.client_id != client_id {
            return Err(HostError::Attestation(
                "metadata client_id does not match iss".into(),
            ));
        }
        let uri = metadata.jwks_uri.filter(|_| metadata.jwks.is_none());
        let jwks = match (metadata.jwks, &uri) {
            (Some(jwks), _) => jwks,
            (None, Some(uri)) => fetcher.jwks(uri).await?,
            (None, None) => {
                return Err(HostError::Attestation("client publishes no jwks".into()));
            }
        };
        if let Some(jwk) = jwks.find(kid) {
            return Ok(Some(jwk.clone()));
        }
        // The client may have published the key since its set was read.
        let forgotten = fetcher.forget(client_id) | uri.is_some_and(|uri| fetcher.forget(&uri));
        if !forgotten || !may_look_again {
            return Ok(None);
        }
        may_look_again = false;
    }
}

/// Verify a client attestation and return the attested `client_id`. The
/// attestation is for the caller to use up, once it grants what was asked for:
/// anyone can be a client, so a refused request must leave nothing stored.
pub async fn verify_client_attestation(
    jwt: &str,
    authority_did: &str,
    fetcher: &dyn MetadataFetcher,
    now: u64,
) -> Result<(String, SingleUse)> {
    let decoded = credential::decode(jwt).map_err(|e| HostError::Attestation(e.to_string()))?;
    if decoded.header.typ != ATTESTATION_TYP {
        return Err(HostError::Attestation(format!(
            "typ {} != {ATTESTATION_TYP}",
            decoded.header.typ
        )));
    }
    if decoded.header.alg != "ES256" {
        return Err(HostError::Attestation(format!(
            "unsupported alg {}",
            decoded.header.alg
        )));
    }
    let kid = decoded
        .header
        .kid
        .as_deref()
        .ok_or_else(|| HostError::Attestation("missing kid".into()))?;
    let claims = &decoded.claims;
    if claims.iss != claims.sub {
        return Err(HostError::Attestation("iss != sub".into()));
    }
    if !claims.iss.starts_with("https://") {
        return Err(HostError::Attestation(
            "client_id is not an https url".into(),
        ));
    }
    let want_aud = format!("{authority_did}#atproto_pds");
    if claims.aud.as_deref() != Some(want_aud.as_str()) {
        return Err(HostError::Attestation("aud != space host".into()));
    }
    if now >= claims.exp {
        return Err(HostError::Attestation("attestation expired".into()));
    }
    if claims.iat > now + MAX_IAT_SKEW_SECS {
        return Err(HostError::Attestation("iat too far in the future".into()));
    }
    if claims.exp > now + CREDENTIAL_MAX_AGE_SECS {
        return Err(HostError::Attestation("not short-lived".into()));
    }

    let jwk = published_key(fetcher, &claims.iss, kid)
        .await?
        .ok_or_else(|| HostError::Attestation(format!("no jwk with kid {kid}")))?;
    verify_es256(&jwk, &decoded.signing_input, &decoded.signature)
        .map_err(|e| HostError::Attestation(e.to_string()))?;

    let once = SingleUse {
        key: replay_key("attestation", &claims.iss, &claims.jti),
        exp: claims.exp,
    };
    Ok((claims.iss.clone(), once))
}

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// How long a client's metadata and keys are remembered, and those of how
/// many clients (reference `client-attestation-verifier.ts`).
const REMEMBERED_FOR: Duration = Duration::from_secs(60 * 60);
const MAX_REMEMBERED: NonZeroUsize = NonZeroUsize::new(500).unwrap();
/// A response over this size is used and not remembered.
const MAX_REMEMBERED_BYTES: usize = 64 * 1024;
/// How old what is remembered must be to be fetched again for a key it lacks,
/// since anybody can name a key that does not exist.
const FETCH_AGAIN_AFTER: Duration = Duration::from_secs(60);

/// Responses by URL, with when each was fetched.
type Remembered<T> = Mutex<LruCache<String, (Instant, T)>>;

fn lock<T>(remembered: &Remembered<T>) -> MutexGuard<'_, LruCache<String, (Instant, T)>> {
    remembered.lock().unwrap_or_else(PoisonError::into_inner)
}

fn forget_if_older<T>(remembered: &Remembered<T>, url: &str, age: Duration) -> bool {
    let mut remembered = lock(remembered);
    let old = remembered
        .peek(url)
        .is_some_and(|(fetched, _)| fetched.elapsed() >= age);
    old && remembered.pop(url).is_some()
}

/// HTTPS [`MetadataFetcher`]. The attestation being checked names the URL, so
/// it is only reached through the [`SafeClient`]: no redirects, and a bounded
/// body. A client's syncer brings an attestation with every credential it
/// asks for, so what a client publishes is remembered.
pub struct HttpMetadataFetcher {
    client: SafeClient,
    metadata: Remembered<ClientMetadata>,
    jwks: Remembered<JwkSet>,
    fetch_again_after: Duration,
}

impl HttpMetadataFetcher {
    pub fn new(client: SafeClient) -> Self {
        Self {
            client,
            metadata: Mutex::new(LruCache::new(MAX_REMEMBERED)),
            jwks: Mutex::new(LruCache::new(MAX_REMEMBERED)),
            fetch_again_after: FETCH_AGAIN_AFTER,
        }
    }

    async fn fetch_capped(&self, url: &str) -> Result<Vec<u8>> {
        let failed = |reason: String| HostError::Attestation(format!("{url}: {reason}"));
        let target = self
            .client
            .checked(url)
            .map_err(|e| failed(e.to_string()))?;
        let response = self
            .client
            .get(target, Redirects::None)
            .await
            .map_err(|e| failed(e.to_string()))?;
        let (status, body) = SafeClient::read_bounded(response, MAX_RESPONSE_BYTES)
            .await
            .map_err(|e| failed(e.to_string()))?;
        if !status.is_success() {
            return Err(failed(format!("returned {status}")));
        }
        Ok(body)
    }

    async fn fetch<T: Clone + DeserializeOwned>(
        &self,
        remembered: &Remembered<T>,
        url: &str,
        what: &str,
    ) -> Result<T> {
        if let Some((fetched, value)) = lock(remembered).get(url) {
            if fetched.elapsed() < REMEMBERED_FOR {
                return Ok(value.clone());
            }
        }
        let bytes = self.fetch_capped(url).await?;
        let value: T = serde_json::from_slice(&bytes)
            .map_err(|e| HostError::Attestation(format!("bad {what}: {e}")))?;
        if bytes.len() <= MAX_REMEMBERED_BYTES {
            lock(remembered).put(url.to_string(), (Instant::now(), value.clone()));
        }
        Ok(value)
    }
}

#[async_trait]
impl MetadataFetcher for HttpMetadataFetcher {
    async fn client_metadata(&self, client_id: &str) -> Result<ClientMetadata> {
        self.fetch(&self.metadata, client_id, "client metadata")
            .await
    }

    async fn jwks(&self, url: &str) -> Result<JwkSet> {
        self.fetch(&self.jwks, url, "jwks").await
    }

    fn forget(&self, url: &str) -> bool {
        let metadata = forget_if_older(&self.metadata, url, self.fetch_again_after);
        forget_if_older(&self.jwks, url, self.fetch_again_after) || metadata
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::ecdsa::{Signature, SigningKey};
    use rsky_space::credential::{encode, JwtHeader, SpaceClaims};
    use rsky_space::jwk::EcJwk;

    const AUTHORITY: &str = "did:plc:auth";
    const CLIENT_ID: &str = "https://app.example.com/client-metadata.json";

    fn client_key() -> SigningKey {
        SigningKey::from_slice(&[0x71u8; 32]).unwrap()
    }

    fn client_jwk(kid: &str) -> EcJwk {
        let point = client_key().verifying_key().to_encoded_point(false);
        let bytes = point.as_bytes();
        EcJwk {
            kty: "EC".to_string(),
            crv: "P-256".to_string(),
            x: URL_SAFE_NO_PAD.encode(&bytes[1..33]),
            y: URL_SAFE_NO_PAD.encode(&bytes[33..65]),
            kid: Some(kid.to_string()),
        }
    }

    struct Attestation {
        typ: String,
        alg: String,
        kid: Option<String>,
        iss: String,
        sub: String,
        aud: Option<String>,
        iat: u64,
        exp: u64,
        jti: String,
    }

    impl Default for Attestation {
        fn default() -> Self {
            Self {
                typ: ATTESTATION_TYP.to_string(),
                alg: "ES256".to_string(),
                kid: Some("key-1".to_string()),
                iss: CLIENT_ID.to_string(),
                sub: CLIENT_ID.to_string(),
                aud: Some(format!("{AUTHORITY}#atproto_pds")),
                iat: 1000,
                exp: 1060,
                jti: "attest-jti".to_string(),
            }
        }
    }

    impl Attestation {
        fn jwt(self) -> String {
            let header = JwtHeader {
                typ: self.typ,
                alg: self.alg,
                kid: self.kid,
            };
            let claims = SpaceClaims {
                iss: self.iss,
                sub: self.sub,
                aud: self.aud,
                iat: self.iat,
                exp: self.exp,
                jti: self.jti,
                cnf: None,
            };
            encode(&header, &claims, |input| {
                let digest = Sha256::digest(input);
                let sig: Signature = client_key().sign_prehash(&digest).expect("p256 signs");
                let sig = sig.normalize_s().unwrap_or(sig);
                Ok(sig.to_vec())
            })
            .unwrap()
        }
    }

    struct MockFetcher {
        metadata: ClientMetadata,
        jwks: Option<JwkSet>,
    }

    impl MockFetcher {
        fn inline() -> Self {
            Self {
                metadata: ClientMetadata {
                    client_id: CLIENT_ID.to_string(),
                    jwks: Some(JwkSet {
                        keys: vec![client_jwk("key-1")],
                    }),
                    jwks_uri: None,
                },
                jwks: None,
            }
        }
    }

    #[async_trait]
    impl MetadataFetcher for MockFetcher {
        async fn client_metadata(&self, _client_id: &str) -> Result<ClientMetadata> {
            Ok(self.metadata.clone())
        }
        async fn jwks(&self, _url: &str) -> Result<JwkSet> {
            self.jwks
                .clone()
                .ok_or_else(|| HostError::Attestation("no jwks served".into()))
        }
    }

    async fn verify(jwt: &str, fetcher: &MockFetcher) -> Result<String> {
        let (client_id, _) = verify_client_attestation(jwt, AUTHORITY, fetcher, 1030).await?;
        Ok(client_id)
    }

    #[tokio::test]
    async fn valid_attestation_yields_client_id() {
        let got = verify(&Attestation::default().jwt(), &MockFetcher::inline())
            .await
            .unwrap();
        assert_eq!(got, CLIENT_ID);
    }

    #[tokio::test]
    async fn jwks_uri_path_is_used_when_no_inline_jwks() {
        let fetcher = MockFetcher {
            metadata: ClientMetadata {
                client_id: CLIENT_ID.to_string(),
                jwks: None,
                jwks_uri: Some("https://app.example.com/jwks.json".to_string()),
            },
            jwks: Some(JwkSet {
                keys: vec![client_jwk("key-1")],
            }),
        };
        assert_eq!(
            verify(&Attestation::default().jwt(), &fetcher)
                .await
                .unwrap(),
            CLIENT_ID
        );

        let no_jwks_anywhere = MockFetcher {
            metadata: ClientMetadata {
                client_id: CLIENT_ID.to_string(),
                jwks: None,
                jwks_uri: None,
            },
            jwks: None,
        };
        let err = verify(&Attestation::default().jwt(), &no_jwks_anywhere).await;
        assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("no jwks")));

        // A jwks_uri that fails to fetch propagates the fetch error.
        let broken_jwks_uri = MockFetcher {
            metadata: ClientMetadata {
                client_id: CLIENT_ID.to_string(),
                jwks: None,
                jwks_uri: Some("https://app.example.com/jwks.json".to_string()),
            },
            jwks: None,
        };
        let err = verify(&Attestation::default().jwt(), &broken_jwks_uri).await;
        assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("no jwks served")));
    }

    #[tokio::test]
    async fn header_and_claim_deviations_rejected() {
        let cases: Vec<(Attestation, &str)> = vec![
            (
                Attestation {
                    typ: "JWT".to_string(),
                    ..Default::default()
                },
                "typ",
            ),
            (
                Attestation {
                    alg: "ES256K".to_string(),
                    ..Default::default()
                },
                "alg",
            ),
            (
                Attestation {
                    kid: None,
                    ..Default::default()
                },
                "kid",
            ),
            (
                Attestation {
                    sub: "https://other.example.com/client".to_string(),
                    ..Default::default()
                },
                "iss != sub",
            ),
            (
                Attestation {
                    iss: "http://app.example.com/client".to_string(),
                    sub: "http://app.example.com/client".to_string(),
                    ..Default::default()
                },
                "https",
            ),
            (
                Attestation {
                    aud: Some("did:plc:other#atproto_pds".to_string()),
                    ..Default::default()
                },
                "aud",
            ),
            (
                Attestation {
                    aud: None,
                    ..Default::default()
                },
                "aud",
            ),
            (
                Attestation {
                    exp: 1030,
                    ..Default::default()
                },
                "expired",
            ),
            (
                Attestation {
                    iat: 2000,
                    exp: 2060,
                    ..Default::default()
                },
                "iat",
            ),
            (
                Attestation {
                    exp: 1030 + CREDENTIAL_MAX_AGE_SECS + 1,
                    ..Default::default()
                },
                "short-lived",
            ),
        ];
        for (attestation, needle) in cases {
            let msg = verify(&attestation.jwt(), &MockFetcher::inline())
                .await
                .unwrap_err()
                .to_string();
            assert!(msg.starts_with("client attestation rejected"), "{msg}");
            assert!(msg.contains(needle), "expected {needle} in {msg}");
        }
    }

    #[tokio::test]
    async fn malformed_jwt_rejected() {
        let err = verify("not-a-jwt", &MockFetcher::inline()).await;
        assert!(matches!(err, Err(HostError::Attestation(_))));
    }

    #[tokio::test]
    async fn an_attestation_is_used_up_once() {
        let store = InMemoryJtiStore::default();
        let fetcher = MockFetcher::inline();
        let jwt = Attestation::default().jwt();
        for first in [true, false] {
            let (_, once) = verify_client_attestation(&jwt, AUTHORITY, &fetcher, 1030)
                .await
                .unwrap();
            assert_eq!(once.consume(&store, 1030).await.unwrap(), first);
        }
    }

    #[tokio::test]
    async fn unknown_kid_metadata_mismatch_and_tampered_sig_rejected() {
        let unknown_kid = Attestation {
            kid: Some("key-9".to_string()),
            ..Default::default()
        };
        let err = verify(&unknown_kid.jwt(), &MockFetcher::inline()).await;
        assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("key-9")));

        let mut fetcher = MockFetcher::inline();
        fetcher.metadata.client_id = "https://imposter.example.com".to_string();
        let err = verify(&Attestation::default().jwt(), &fetcher).await;
        assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("client_id")));

        let jwt = Attestation::default().jwt();
        let mut parts: Vec<String> = jwt.split('.').map(str::to_string).collect();
        let mut sig = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
        sig[0] ^= 0xFF;
        parts[2] = URL_SAFE_NO_PAD.encode(sig);
        let err = verify(&parts.join("."), &MockFetcher::inline()).await;
        assert!(matches!(err, Err(HostError::Attestation(_))));
    }

    /// An entry is kept until its own expiry has passed, whatever the expiry
    /// of the tokens that follow it.
    #[tokio::test]
    async fn jti_store_keeps_an_entry_until_it_expires() {
        let store = InMemoryJtiStore::default();
        assert!(store.consume("a", 100, 50).await.unwrap());
        assert!(!store.consume("a", 100, 50).await.unwrap());
        assert!(store.consume("b", 1_000_000, 50).await.unwrap());
        assert!(!store.consume("a", 100, 100).await.unwrap());
        assert!(store.consume("a", 200, 101).await.unwrap());
    }

    /// Two issuers may pick the same `jti`, and a token of one kind never
    /// stands in for one of the other.
    #[test]
    fn a_replay_key_names_the_kind_and_the_issuer() {
        let key = replay_key("attestation", CLIENT_ID, "1");
        assert_eq!(key.len(), 64);
        assert_eq!(key, replay_key("attestation", CLIENT_ID, "1"));
        assert_ne!(key, replay_key("delegation", CLIENT_ID, "1"));
        assert_ne!(
            key,
            replay_key("attestation", "https://other.example.com/", "1")
        );
        assert_ne!(key, replay_key("attestation", CLIENT_ID, "2"));
    }

    mod http_fetcher {
        use super::*;
        use rsky_identity::safe_fetch::NetworkPolicy;
        use std::time::Duration;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        fn fetcher(policy: NetworkPolicy) -> HttpMetadataFetcher {
            HttpMetadataFetcher::new(SafeClient::new(policy, Duration::from_secs(10)).unwrap())
        }

        #[tokio::test]
        async fn fetches_metadata_and_jwks() {
            let server = MockServer::start().await;
            let metadata = serde_json::json!({
                "client_id": CLIENT_ID,
                "jwks_uri": format!("{}/jwks.json", server.uri()),
                "unknown_field": {"ignored": true},
            });
            Mock::given(method("GET"))
                .and(path("/client-metadata.json"))
                .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/jwks.json"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({"keys": [client_jwk("key-1")]})),
                )
                .mount(&server)
                .await;

            let fetcher = fetcher(NetworkPolicy::PERMISSIVE);
            let url = format!("{}/client-metadata.json", server.uri());
            let got = fetcher.client_metadata(&url).await.unwrap();
            assert_eq!(got.client_id, CLIENT_ID);
            let jwks = fetcher.jwks(&got.jwks_uri.unwrap()).await.unwrap();
            assert_eq!(jwks.find("key-1"), Some(&client_jwk("key-1")));
        }

        /// A client's metadata and keys are fetched once, and again when an
        /// attestation names a key that is not among them.
        #[tokio::test]
        async fn what_a_client_publishes_is_remembered_until_it_lacks_a_key() {
            let server = MockServer::start().await;
            let client_id = format!("{}/client-metadata.json", server.uri());
            let jwks_uri = format!("{}/jwks.json", server.uri());
            Mock::given(method("GET"))
                .and(path("/client-metadata.json"))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"client_id": client_id, "jwks_uri": jwks_uri}),
                ))
                .mount(&server)
                .await;
            let publish = |kid: &'static str| {
                let keys = serde_json::json!({"keys": [client_jwk(kid)]});
                Mock::given(method("GET"))
                    .and(path("/jwks.json"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(keys))
                    .mount_as_scoped(&server)
            };
            let fetches = || async { server.received_requests().await.unwrap().len() };
            let mut fetcher = fetcher(NetworkPolicy::PERMISSIVE);

            let before = publish("key-1").await;
            for _ in 0..3 {
                let key = published_key(&fetcher, &client_id, "key-1").await.unwrap();
                assert_eq!(key, Some(client_jwk("key-1")));
            }
            assert_eq!(fetches().await, 2);
            drop(before);

            // Just fetched, so a key it lacks is not looked for again yet.
            let _after = publish("key-2").await;
            let key = published_key(&fetcher, &client_id, "key-2").await.unwrap();
            assert_eq!(key, None);
            let fetched = fetches().await;
            fetcher.fetch_again_after = Duration::ZERO;
            let key = published_key(&fetcher, &client_id, "key-2").await.unwrap();
            assert_eq!(key, Some(client_jwk("key-2")));
            assert_eq!(fetches().await, fetched + 2);
        }

        #[tokio::test]
        async fn a_large_response_is_not_remembered() {
            let server = MockServer::start().await;
            let client_id = format!("{}/client-metadata.json", server.uri());
            let metadata = serde_json::json!({
                "client_id": client_id,
                "client_name": "n".repeat(MAX_REMEMBERED_BYTES),
            });
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
                .expect(2)
                .mount(&server)
                .await;
            let fetcher = fetcher(NetworkPolicy::PERMISSIVE);
            for _ in 0..2 {
                fetcher.client_metadata(&client_id).await.unwrap();
            }
            assert!(!fetcher.forget(&client_id));
        }

        /// The URL comes from the attestation, so one the outbound policy does
        /// not permit is refused without being contacted.
        #[tokio::test]
        async fn a_url_the_policy_refuses_is_never_contacted() {
            let server = MockServer::start().await;
            for url in [
                server.uri(),
                "http://app.example.com/meta".to_string(),
                "https://10.0.0.8/meta".to_string(),
                "https://[::1]/meta".to_string(),
            ] {
                let err = fetcher(NetworkPolicy::PUBLIC).client_metadata(&url).await;
                assert!(matches!(err, Err(HostError::Attestation(_))), "{url}");
            }
            assert!(server.received_requests().await.unwrap().is_empty());
        }

        /// Client metadata is served where the `client_id` says it is: a
        /// redirect is not an answer, and its target is not fetched.
        #[tokio::test]
        async fn a_redirect_is_not_followed() {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/moved"))
                .respond_with(
                    ResponseTemplate::new(302)
                        .insert_header("location", format!("{}/target", server.uri())),
                )
                .mount(&server)
                .await;
            let err = fetcher(NetworkPolicy::PERMISSIVE)
                .client_metadata(&format!("{}/moved", server.uri()))
                .await;
            assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("302")));
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1, "only the first URL is fetched");
        }

        #[tokio::test]
        async fn rejects_errors_and_oversized_bodies() {
            let fetcher = fetcher(NetworkPolicy::PERMISSIVE);
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/missing"))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/huge"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_bytes(vec![b'x'; MAX_RESPONSE_BYTES + 1]),
                )
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/notjson"))
                .respond_with(ResponseTemplate::new(200).set_body_string("nope"))
                .mount(&server)
                .await;

            let err = fetcher
                .client_metadata(&format!("{}/missing", server.uri()))
                .await;
            assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("404")));

            let err = fetcher.jwks(&format!("{}/huge", server.uri())).await;
            assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("exceeds")));

            let err = fetcher
                .client_metadata(&format!("{}/notjson", server.uri()))
                .await;
            assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("metadata")));
            let err = fetcher.jwks(&format!("{}/notjson", server.uri())).await;
            assert!(matches!(err, Err(HostError::Attestation(m)) if m.contains("jwks")));

            // Unreachable host: transport errors surface.
            let err = fetcher.client_metadata("http://127.0.0.1:1/meta").await;
            assert!(matches!(err, Err(HostError::Attestation(_))));
        }
    }
}
