use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rsky_crypto::did::parse_did_key;
use rsky_crypto::types::VerifyOptions;
use rsky_crypto::verify::verify_signature_digest;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const DEFAULT_MAX_SERVICE_JWT_TTL_SECS: i64 = 3600;
pub const DEFAULT_MAX_IAT_SKEW_SECS: i64 = 60;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ServiceJwtError {
    #[error("poorly formatted jwt")]
    BadJwt,
    #[error("invalid jwt type \"{0}\"")]
    BadJwtType(String),
    #[error("jwt expired")]
    JwtExpired,
    #[error("jwt audience does not match service did")]
    BadJwtAudience,
    #[error("bad jwt lexicon method (\"lxm\")")]
    BadJwtLexiconMethod,
    #[error("jwt iss is not a valid did")]
    BadJwtIss,
    #[error("jwt signature does not match jwt issuer")]
    BadJwtSignature,
    #[error("signing key resolution failed: {0}")]
    KeyResolution(String),
}

impl ServiceJwtError {
    pub fn xrpc_code(&self) -> &'static str {
        match self {
            Self::BadJwt => "BadJwt",
            Self::BadJwtType(_) => "BadJwtType",
            Self::JwtExpired => "JwtExpired",
            Self::BadJwtAudience => "BadJwtAudience",
            Self::BadJwtLexiconMethod => "BadJwtLexiconMethod",
            Self::BadJwtIss => "BadJwtIss",
            Self::BadJwtSignature => "BadJwtSignature",
            Self::KeyResolution(_) => "BadJwtSignature",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceJwtHeader {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    pub alg: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceJwtPayload {
    pub iss: String,
    pub aud: String,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lxm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[async_trait]
pub trait SigningKeyResolver: Send + Sync {
    async fn resolve_signing_key(
        &self,
        iss: &str,
        force_refresh: bool,
    ) -> Result<String, ServiceJwtError>;
}

pub fn create_service_jwt<F, E>(
    payload: &ServiceJwtPayload,
    alg: &str,
    sign_fn: F,
) -> Result<String, E>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
    E: From<ServiceJwtError>,
{
    let header = ServiceJwtHeader {
        typ: Some("JWT".to_owned()),
        alg: alg.to_owned(),
    };
    let header_json = serde_json::to_vec(&header).map_err(|_| E::from(ServiceJwtError::BadJwt))?;
    let payload_json = serde_json::to_vec(payload).map_err(|_| E::from(ServiceJwtError::BadJwt))?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(payload_json)
    );
    let sig = sign_fn(signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

pub async fn verify_service_jwt(
    jwt_str: &str,
    expected_aud: Option<&str>,
    expected_lxm: Option<&str>,
    now_secs: i64,
    resolver: &dyn SigningKeyResolver,
) -> Result<ServiceJwtPayload, ServiceJwtError> {
    match expected_aud {
        Some(aud) => {
            verify_service_jwt_with_audiences(
                jwt_str,
                Some(&[aud]),
                expected_lxm,
                now_secs,
                resolver,
            )
            .await
        }
        None => {
            verify_service_jwt_with_audiences(jwt_str, None, expected_lxm, now_secs, resolver).await
        }
    }
}

pub async fn verify_service_jwt_with_audiences(
    jwt_str: &str,
    allowed_auds: Option<&[&str]>,
    expected_lxm: Option<&str>,
    now_secs: i64,
    resolver: &dyn SigningKeyResolver,
) -> Result<ServiceJwtPayload, ServiceJwtError> {
    let mut parts = jwt_str.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ServiceJwtError::BadJwt);
    };

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| ServiceJwtError::BadJwt)?;
    let header: ServiceJwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| ServiceJwtError::BadJwt)?;

    if let Some(typ) = header.typ.as_deref() {
        if matches!(typ, "at+jwt" | "refresh+jwt" | "dpop+jwt") {
            return Err(ServiceJwtError::BadJwtType(typ.to_owned()));
        }
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ServiceJwtError::BadJwt)?;
    let payload: ServiceJwtPayload =
        serde_json::from_slice(&payload_bytes).map_err(|_| ServiceJwtError::BadJwt)?;

    if now_secs >= payload.exp {
        return Err(ServiceJwtError::JwtExpired);
    }
    if payload.exp.saturating_sub(now_secs) > DEFAULT_MAX_SERVICE_JWT_TTL_SECS {
        return Err(ServiceJwtError::BadJwt);
    }
    if let Some(iat) = payload.iat {
        if iat > now_secs.saturating_add(DEFAULT_MAX_IAT_SKEW_SECS) || iat > payload.exp {
            return Err(ServiceJwtError::BadJwt);
        }
    }

    if let Some(auds) = allowed_auds {
        if !auds.contains(&payload.aud.as_str()) {
            return Err(ServiceJwtError::BadJwtAudience);
        }
    }

    if let Some(lxm) = expected_lxm {
        if payload.lxm.as_deref() != Some(lxm) {
            return Err(ServiceJwtError::BadJwtLexiconMethod);
        }
    }

    if !is_did_or_service(&payload.iss) {
        return Err(ServiceJwtError::BadJwtIss);
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ServiceJwtError::BadJwt)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let digest = Sha256::digest(signing_input.as_bytes());

    let signing_key = resolver.resolve_signing_key(&payload.iss, false).await?;
    let mut valid = verify_with_key(&signing_key, &digest, &sig_bytes, &header.alg)?;

    if !valid {
        let fresh_key = resolver.resolve_signing_key(&payload.iss, true).await?;
        if fresh_key != signing_key {
            valid = verify_with_key(&fresh_key, &digest, &sig_bytes, &header.alg)?;
        }
    }

    if !valid {
        return Err(ServiceJwtError::BadJwtSignature);
    }

    Ok(payload)
}

fn verify_with_key(
    did_key: &str,
    digest: &[u8],
    sig_bytes: &[u8],
    expected_alg: &str,
) -> Result<bool, ServiceJwtError> {
    let did_key_owned = did_key.to_owned();
    let parsed = parse_did_key(&did_key_owned).map_err(|_| ServiceJwtError::BadJwtSignature)?;
    if parsed.jwt_alg != expected_alg {
        return Ok(false);
    }
    let opts = Some(VerifyOptions {
        allow_malleable_sig: Some(true),
    });
    verify_signature_digest(&did_key_owned, digest, sig_bytes, opts)
        .map_err(|_| ServiceJwtError::BadJwtSignature)
}

fn is_did_or_service(value: &str) -> bool {
    let did_part = match value.split_once('#') {
        Some((did, frag)) => {
            if frag.is_empty() || frag.contains('#') {
                return false;
            }
            did
        }
        None => value,
    };
    rsky_syntax::did::ensure_valid_did(did_part).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_crypto::constants::SECP256K1_JWT_ALG;
    use rsky_crypto::did::format_did_key;
    use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct StaticResolver {
        initial: String,
        refreshed: String,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl SigningKeyResolver for StaticResolver {
        async fn resolve_signing_key(
            &self,
            _iss: &str,
            force_refresh: bool,
        ) -> Result<String, ServiceJwtError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if force_refresh {
                Ok(self.refreshed.clone())
            } else {
                Ok(self.initial.clone())
            }
        }
    }

    fn keypair(seed: u8) -> (SecretKey, String) {
        let sk = SecretKey::from_slice(&[seed; 32]).expect("sk");
        let secp = Secp256k1::new();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        let did = format_did_key(
            SECP256K1_JWT_ALG.to_owned(),
            pk.serialize_uncompressed().to_vec(),
        )
        .expect("did:key");
        (sk, did)
    }

    fn sign_k256(sk: &SecretKey, input: &[u8]) -> Vec<u8> {
        let digest = Sha256::digest(input);
        let msg = Message::from_digest_slice(&digest).expect("msg");
        let mut sig = sk.sign_ecdsa(msg);
        sig.normalize_s();
        sig.serialize_compact().to_vec()
    }

    #[tokio::test]
    async fn verifies_valid_es256k_service_jwt() {
        let (sk, did_key) = keypair(0x11);
        let payload = ServiceJwtPayload {
            iss: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
            aud: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            exp: 2000,
            iat: Some(1900),
            lxm: Some("com.atproto.moderation.createReport".to_owned()),
            jti: Some("abc123".to_owned()),
        };
        let jwt = create_service_jwt(&payload, SECP256K1_JWT_ALG, |input| {
            Ok::<_, ServiceJwtError>(sign_k256(&sk, input))
        })
        .expect("jwt");
        let resolver = StaticResolver {
            initial: did_key.clone(),
            refreshed: did_key,
            calls: AtomicUsize::new(0),
        };
        let verified = verify_service_jwt(
            &jwt,
            Some("did:plc:d2mkddsbmnrgr3domzg5qexf"),
            Some("com.atproto.moderation.createReport"),
            1950,
            &resolver,
        )
        .await
        .expect("verified");
        assert_eq!(verified, payload);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn retries_with_force_refresh_on_key_rotation() {
        let (_old_sk, old_did_key) = keypair(0x11);
        let (new_sk, new_did_key) = keypair(0x22);
        let payload = ServiceJwtPayload {
            iss: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
            aud: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            exp: 2000,
            iat: Some(1900),
            lxm: None,
            jti: None,
        };
        let jwt = create_service_jwt(&payload, SECP256K1_JWT_ALG, |input| {
            Ok::<_, ServiceJwtError>(sign_k256(&new_sk, input))
        })
        .expect("jwt");
        let resolver = StaticResolver {
            initial: old_did_key,
            refreshed: new_did_key,
            calls: AtomicUsize::new(0),
        };
        let verified = verify_service_jwt(
            &jwt,
            Some("did:plc:d2mkddsbmnrgr3domzg5qexf"),
            None,
            1950,
            &resolver,
        )
        .await
        .expect("verified after refresh");
        assert_eq!(verified, payload);
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn rejects_forbidden_typ_expired_wrong_aud_and_wrong_lxm() {
        let (sk, did_key) = keypair(0x11);
        let resolver = StaticResolver {
            initial: did_key.clone(),
            refreshed: did_key,
            calls: AtomicUsize::new(0),
        };
        let payload = ServiceJwtPayload {
            iss: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
            aud: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            exp: 2000,
            iat: Some(1900),
            lxm: Some("com.atproto.moderation.createReport".to_owned()),
            jti: None,
        };
        let jwt = create_service_jwt(&payload, SECP256K1_JWT_ALG, |input| {
            Ok::<_, ServiceJwtError>(sign_k256(&sk, input))
        })
        .expect("jwt");

        assert_eq!(
            verify_service_jwt(&jwt, None, None, 2000, &resolver).await,
            Err(ServiceJwtError::JwtExpired)
        );
        assert!(verify_service_jwt(&jwt, None, None, 1999, &resolver)
            .await
            .is_ok());
        assert_eq!(
            verify_service_jwt(&jwt, None, None, 2001, &resolver).await,
            Err(ServiceJwtError::JwtExpired)
        );
        assert_eq!(
            verify_service_jwt(&jwt, Some("did:plc:wrong"), None, 1950, &resolver).await,
            Err(ServiceJwtError::BadJwtAudience)
        );
        assert_eq!(
            verify_service_jwt(
                &jwt,
                Some("did:plc:d2mkddsbmnrgr3domzg5qexf"),
                Some("tools.ozone.moderation.emitEvent"),
                1950,
                &resolver
            )
            .await,
            Err(ServiceJwtError::BadJwtLexiconMethod)
        );

        let bad_header = URL_SAFE_NO_PAD.encode(r#"{"typ":"at+jwt","alg":"ES256K"}"#);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("json"));
        let bad_jwt = format!("{bad_header}.{payload_b64}.AAAA");
        assert_eq!(
            verify_service_jwt(&bad_jwt, None, None, 1950, &resolver).await,
            Err(ServiceJwtError::BadJwtType("at+jwt".to_owned()))
        );
    }

    #[test]
    fn xrpc_codes_cover_all_error_variants() {
        assert_eq!(ServiceJwtError::BadJwt.xrpc_code(), "BadJwt");
        assert_eq!(
            ServiceJwtError::BadJwtType("at+jwt".to_owned()).xrpc_code(),
            "BadJwtType"
        );
        assert_eq!(ServiceJwtError::JwtExpired.xrpc_code(), "JwtExpired");
        assert_eq!(
            ServiceJwtError::BadJwtAudience.xrpc_code(),
            "BadJwtAudience"
        );
        assert_eq!(
            ServiceJwtError::BadJwtLexiconMethod.xrpc_code(),
            "BadJwtLexiconMethod"
        );
        assert_eq!(ServiceJwtError::BadJwtIss.xrpc_code(), "BadJwtIss");
        assert_eq!(
            ServiceJwtError::BadJwtSignature.xrpc_code(),
            "BadJwtSignature"
        );
        assert_eq!(
            ServiceJwtError::KeyResolution("boom".to_owned()).xrpc_code(),
            "BadJwtSignature"
        );
    }

    #[tokio::test]
    async fn rejects_malformed_jwt_bad_iss_alg_mismatch_and_bad_signature() {
        let (sk_good, did_key_good) = keypair(0x11);
        let (sk_wrong, _did_key_wrong) = keypair(0x33);
        let resolver = StaticResolver {
            initial: did_key_good.clone(),
            refreshed: did_key_good,
            calls: AtomicUsize::new(0),
        };

        // Malformed segment counts (not 3 dot-separated parts).
        assert_eq!(
            verify_service_jwt("not-a-jwt", None, None, 1950, &resolver).await,
            Err(ServiceJwtError::BadJwt)
        );
        assert_eq!(
            verify_service_jwt("a.b.c.d", None, None, 1950, &resolver).await,
            Err(ServiceJwtError::BadJwt)
        );

        // Invalid iss values: non-DID, empty fragment, double fragment.
        for bad_iss in [
            "not-a-did",
            "did:plc:ewvi7nxzyoun6zhxrhs64oiz#",
            "did:plc:ewvi7nxzyoun6zhxrhs64oiz#svc#extra",
        ] {
            let payload = ServiceJwtPayload {
                iss: bad_iss.to_owned(),
                aud: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
                exp: 2000,
                iat: Some(1900),
                lxm: None,
                jti: None,
            };
            let jwt = create_service_jwt(&payload, SECP256K1_JWT_ALG, |input| {
                Ok::<_, ServiceJwtError>(sign_k256(&sk_good, input))
            })
            .expect("jwt");
            assert_eq!(
                verify_service_jwt(&jwt, None, None, 1950, &resolver).await,
                Err(ServiceJwtError::BadJwtIss)
            );
        }

        // Valid DID#fragment service issuer succeeds.
        let svc_payload = ServiceJwtPayload {
            iss: "did:plc:ewvi7nxzyoun6zhxrhs64oiz#atproto_labeler".to_owned(),
            aud: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            exp: 2000,
            iat: Some(1900),
            lxm: None,
            jti: None,
        };
        let svc_jwt = create_service_jwt(&svc_payload, SECP256K1_JWT_ALG, |input| {
            Ok::<_, ServiceJwtError>(sign_k256(&sk_good, input))
        })
        .expect("svc jwt");
        assert_eq!(
            verify_service_jwt(&svc_jwt, None, None, 1950, &resolver).await,
            Ok(svc_payload)
        );

        // Algorithm mismatch (header claims ES256 while resolved key is ES256K) fails signature check.
        let alg_payload = ServiceJwtPayload {
            iss: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
            aud: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            exp: 2000,
            iat: Some(1900),
            lxm: None,
            jti: None,
        };
        let wrong_alg_jwt = create_service_jwt(&alg_payload, "ES256", |input| {
            Ok::<_, ServiceJwtError>(sign_k256(&sk_good, input))
        })
        .expect("wrong alg jwt");
        assert_eq!(
            verify_service_jwt(&wrong_alg_jwt, None, None, 1950, &resolver).await,
            Err(ServiceJwtError::BadJwtSignature)
        );

        // Wrong signing key fails even after force_refresh when key did not change.
        let bad_sig_jwt = create_service_jwt(&alg_payload, SECP256K1_JWT_ALG, |input| {
            Ok::<_, ServiceJwtError>(sign_k256(&sk_wrong, input))
        })
        .expect("bad sig jwt");
        assert_eq!(
            verify_service_jwt(&bad_sig_jwt, None, None, 1950, &resolver).await,
            Err(ServiceJwtError::BadJwtSignature)
        );
    }

    #[tokio::test]
    async fn rejects_excessive_ttl_and_future_or_inverted_iat() {
        let (sk, did_key) = keypair(0x11);
        let resolver = StaticResolver {
            initial: did_key.clone(),
            refreshed: did_key,
            calls: AtomicUsize::new(0),
        };
        let make = |exp: i64, iat: Option<i64>| {
            let payload = ServiceJwtPayload {
                iss: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
                aud: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
                exp,
                iat,
                lxm: None,
                jti: None,
            };
            create_service_jwt(&payload, SECP256K1_JWT_ALG, |input| {
                Ok::<_, ServiceJwtError>(sign_k256(&sk, input))
            })
            .expect("jwt")
        };

        // 10-year exp rejected
        let long_lived = make(10_000 + 10 * 365 * 86_400, None);
        assert_eq!(
            verify_service_jwt(&long_lived, None, None, 10_000, &resolver).await,
            Err(ServiceJwtError::BadJwt)
        );
        // Normal 60s JWT without iat passes
        let short_no_iat = make(10_060, None);
        assert!(
            verify_service_jwt(&short_no_iat, None, None, 10_000, &resolver)
                .await
                .is_ok()
        );
        // Future iat > now + 60 rejected
        let future_iat = make(10_500, Some(10_061));
        assert_eq!(
            verify_service_jwt(&future_iat, None, None, 10_000, &resolver).await,
            Err(ServiceJwtError::BadJwt)
        );
        // Inverted iat > exp rejected
        let inverted_iat = make(10_050, Some(10_055));
        assert_eq!(
            verify_service_jwt(&inverted_iat, None, None, 10_000, &resolver).await,
            Err(ServiceJwtError::BadJwt)
        );
    }
}
