//! A syncer's stream endpoints and the service identity that subscribes to them.

use crate::ingester::relay_http_endpoint;
use crate::types::WintermuteError;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsky_identity::safe_fetch::NetworkPolicy;
use rsky_syntax::did::ensure_valid_did;
use secp256k1::{Message, Secp256k1, SecretKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::{Host, Url};

pub const SUBSCRIBE: &str = "network.bsky.jetstream.spaces.subscribeEvents";
pub const GET_STATUS: &str = "network.bsky.jetstream.spaces.getStatus";

/// The largest message asked for; a syncer leaves out a larger one, which would otherwise end the stream on every attempt.
pub const MAX_MESSAGE_BYTES: u32 = 4 * 1024 * 1024;
const TOKEN_LIFE_SECS: i64 = 60;

fn invalid(what: impl std::fmt::Display) -> WintermuteError {
    WintermuteError::Other(format!("space stream: {what}"))
}

/// The subscribing service, which a syncer admits by its DID.
pub struct Identity {
    did: String,
    key: SecretKey,
}

impl Identity {
    pub fn new(did: &str, key_hex: &str) -> Result<Self, WintermuteError> {
        ensure_valid_did(did).map_err(|_| invalid("the subscriber is not a DID"))?;
        let key = hex::decode(key_hex.trim())
            .ok()
            .and_then(|bytes| SecretKey::from_slice(&bytes).ok())
            .ok_or_else(|| invalid("the signing key is not a k256 key"))?;
        Ok(Self {
            did: did.to_owned(),
            key,
        })
    }

    /// A service-auth token for one call of `method` on `audience`.
    #[must_use]
    pub fn token(&self, audience: &str, method: &str, now: i64) -> String {
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let header = json!({ "typ": "JWT", "alg": rsky_crypto::constants::SECP256K1_JWT_ALG });
        let claims = json!({
            "iss": self.did,
            "aud": audience,
            "lxm": method,
            "iat": now,
            "exp": now + TOKEN_LIFE_SECS,
            "jti": hex::encode(rand::random::<[u8; 16]>()),
        });
        let signed = format!("{}.{}", encode(&header), encode(&claims));
        let digest = Message::from_digest(Sha256::digest(&signed).into());
        let signature = Secp256k1::new().sign_ecdsa(&digest, &self.key);
        let signature = URL_SAFE_NO_PAD.encode(signature.serialize_compact());
        format!("{signed}.{signature}")
    }
}

/// A syncer and the hostname that serves its stream, configured as `did@host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// The syncer's DID, which is the audience of tokens and the source recorded on its rows.
    pub did: String,
    /// Whether notifications are written for its records.
    pub tells: bool,
    status: Url,
    stream: Url,
}

impl Source {
    /// Parses `did@host`; only an address on a private network may be reached without TLS.
    pub fn parse(entry: &str) -> Result<Self, WintermuteError> {
        let (did, host) = entry
            .trim()
            .split_once('@')
            .ok_or_else(|| invalid(format!("{entry:?} is not written did@host")))?;
        ensure_valid_did(did).map_err(|_| invalid(format!("{did:?} is not a DID")))?;
        let (scheme, host) = relay_http_endpoint(host);
        let method = |scheme: &str, method: &str| {
            Url::parse(&format!("{scheme}://{host}/xrpc/{method}"))
                .ok()
                .filter(|url| url.path() == format!("/xrpc/{method}") && url.query().is_none())
                .filter(|url| url.username().is_empty() && url.fragment().is_none())
                .ok_or_else(|| invalid(format!("{host:?} is not a host")))
        };
        let mut status = method(scheme, GET_STATUS)?;
        let is_private = match status.host() {
            Some(Host::Ipv4(ip)) => !NetworkPolicy::PUBLIC.permits(ip.into()),
            Some(Host::Ipv6(ip)) => !NetworkPolicy::PUBLIC.permits(ip.into()),
            _ => false,
        };
        if scheme == "http" && !is_private {
            return Err(invalid(format!(
                "{host} is not an address of a private network, and so needs TLS"
            )));
        }
        status.query_pairs_mut().append_pair("limit", "1");
        let stream = method(if scheme == "http" { "ws" } else { "wss" }, SUBSCRIBE)?;
        Ok(Self {
            did: did.to_owned(),
            tells: false,
            status,
            stream,
        })
    }

    #[must_use]
    pub fn telling(self, tells: bool) -> Self {
        Self { tells, ..self }
    }

    #[must_use]
    pub const fn status_url(&self) -> &Url {
        &self.status
    }

    /// The URL of the stream starting at the message whose `seq` is `cursor`.
    #[must_use]
    pub fn subscribe_url(&self, cursor: i64) -> Url {
        let mut url = self.stream.clone();
        url.query_pairs_mut()
            .append_pair("cursor", &cursor.to_string())
            .append_pair("maxMessageSizeBytes", &MAX_MESSAGE_BYTES.to_string());
        url
    }
}
