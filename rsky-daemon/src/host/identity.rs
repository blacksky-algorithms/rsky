//! The daemon's own service identity.

use crate::error::DaemonError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TOKEN_LIFE_SECS: i64 = 60;
const CLOCK_SKEW_SECS: i64 = 30;

pub struct ServiceIdentity {
    pub did: String,
    key: SecretKey,
}

impl ServiceIdentity {
    pub fn new(did: &str, key_hex: &str) -> Result<Self, DaemonError> {
        let key = hex::decode(key_hex.trim())
            .ok()
            .and_then(|bytes| SecretKey::from_slice(&bytes).ok())
            .ok_or_else(|| DaemonError::Identity("the signing key is not a k256 key".into()))?;
        Ok(Self {
            did: did.to_string(),
            key,
        })
    }

    /// A token with which to call `method` of `audience` once.
    #[must_use]
    pub fn mint(&self, audience: &str, method: &str, now: i64) -> String {
        let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let signed = format!(
            "{}.{}",
            encode(json!({ "typ": "JWT", "alg": "ES256K" })),
            encode(json!({
                "iss": self.did,
                "aud": audience,
                "lxm": method,
                "iat": now,
                "exp": now + TOKEN_LIFE_SECS,
                "jti": hex::encode(rsky_crypto::utils::random_bytes(16)),
            }))
        );
        let digest = Message::from_digest(Sha256::digest(&signed).into());
        let signature = Secp256k1::new().sign_ecdsa(&digest, &self.key);
        let signature = URL_SAFE_NO_PAD.encode(signature.serialize_compact());
        format!("{signed}.{signature}")
    }

    /// A secret for notice tokens that is the same after every restart.
    #[must_use]
    pub fn notify_secret(&self) -> Vec<u8> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key.secret_bytes())
            .expect("HMAC accepts any key length");
        mac.update(b"rsky-daemon notify secret v1");
        mac.finalize().into_bytes().to_vec()
    }

    #[must_use]
    pub fn document(&self, endpoint: Option<&str>) -> Value {
        let did = &self.did;
        let public = PublicKey::from_secret_key(&Secp256k1::new(), &self.key);
        let did_key = rsky_crypto::utils::encode_did_key(&public);
        json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1"
            ],
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": did_key.trim_start_matches("did:key:"),
            }],
            "service": endpoint.map(|endpoint| json!([{
                "id": format!("{did}#atproto_space_syncer"),
                "type": "AtprotoSpaceService",
                "serviceEndpoint": endpoint,
            }])).unwrap_or_else(|| json!([])),
        })
    }
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    lxm: String,
    jti: String,
    iat: i64,
    exp: i64,
}

fn claims(token: &str) -> Option<Claims> {
    let claims = token.split('.').nth(1)?;
    let claims = URL_SAFE_NO_PAD.decode(claims).ok()?;
    serde_json::from_slice(&claims).ok()
}

/// The issuer `token` claims. The signature has not been verified yet.
#[must_use]
pub fn claimed_issuer(token: &str) -> Option<String> {
    claims(token).map(|claims| claims.iss)
}

/// Whether `token` is `issuer`'s to call `method` of `audience`, signed with
/// the key `did_key`.
#[must_use]
pub fn is_valid_token(
    token: &str,
    (issuer, audience, method): (&str, &str, &str),
    did_key: &str,
    now: i64,
) -> bool {
    let Some((signed, signature)) = token.rsplit_once('.') else {
        return false;
    };
    let (Some(claims), Ok(signature)) = (claims(signed), URL_SAFE_NO_PAD.decode(signature)) else {
        return false;
    };
    claims.iss == issuer
        && claims.aud == audience
        && claims.lxm == method
        && !claims.jti.is_empty()
        && claims.iat <= now + CLOCK_SKEW_SECS
        && claims.exp > now
        && claims.exp - claims.iat <= TOKEN_LIFE_SECS
        && rsky_crypto::verify::verify_signature_digest(
            &did_key.to_string(),
            &Sha256::digest(signed),
            &signature,
            None,
        )
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_good_for_one_method_of_one_audience_for_a_minute() {
        let key = hex::encode([7u8; 32]);
        let us = ServiceIdentity::new("did:web:daemon.test", &key).unwrap();
        assert!(ServiceIdentity::new("did:web:daemon.test", "00").is_err());
        let document = us.document(Some("https://daemon.test"));
        assert_eq!(
            document["service"][0]["serviceEndpoint"],
            "https://daemon.test"
        );
        assert_eq!(us.document(None)["service"], json!([]));
        let published = document["verificationMethod"][0]["publicKeyMultibase"]
            .as_str()
            .unwrap();
        let did_key = format!("did:key:{published}");
        let token = us.mint("did:web:feeds.test", "a.b.c", 1000);
        let check = |token: &str, names, now| is_valid_token(token, names, &did_key, now);
        let names = ("did:web:daemon.test", "did:web:feeds.test", "a.b.c");
        assert!(check(&token, names, 1000));
        assert!(!check(&token, names, 1060));
        assert!(!check(&token, names, 900));
        assert!(!check(&token, (names.0, names.1, "a.b.d"), 1000));
        assert!(!check(&token, (names.0, names.0, names.2), 1000));
        assert!(!check(&token, (names.1, names.1, names.2), 1000));
        assert!(!check("token", names, 1000));
        assert!(!check("a.b.c", names, 1000));
        let (signed, _) = token.rsplit_once('.').unwrap();
        let forged = format!("{signed}.{}", URL_SAFE_NO_PAD.encode([1u8; 64]));
        assert!(!check(&forged, names, 1000));
        assert_eq!(us.notify_secret(), us.notify_secret());
    }
}
