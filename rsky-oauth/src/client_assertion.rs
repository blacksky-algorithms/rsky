//! The client side of the JOSE exchange: RFC 7523 `private_key_jwt` client
//! assertions and RFC 9449 DPoP proofs for outbound requests. Transport is
//! the caller's concern.

use crate::client::CLIENT_ASSERTION_MAX_AGE;
use crate::dpop::DPOP_TYP;
use crate::error::OAuthError;
use crate::jwk::{EcCurve, Jwk};
use crate::jwt::{self, JwtClaims, JwtHeader};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

const JTI_BYTES: usize = 16;
const KEY_GENERATION_ATTEMPTS: usize = 8;

fn random_jti() -> String {
    URL_SAFE_NO_PAD.encode(rsky_crypto::utils::random_bytes(JTI_BYTES))
}

fn private_key(key: &Jwk) -> Result<EcCurve, OAuthError> {
    if !key.is_private() {
        return Err(OAuthError::InvalidRequest(
            "signing requires a private key".to_string(),
        ));
    }
    key.curve()
}

/// RFC 7638 thumbprint of `key`'s public part.
pub fn jwk_thumbprint(key: &Jwk) -> String {
    key.thumbprint()
}

fn generate_key_with(
    curve: EcCurve,
    sample: &mut dyn FnMut() -> Vec<u8>,
) -> Result<Jwk, OAuthError> {
    for _ in 0..KEY_GENERATION_ATTEMPTS {
        let bytes = sample();
        if let Ok(key) = Jwk::from_private_key_bytes(curve, &bytes) {
            return Ok(key);
        }
    }
    Err(OAuthError::ServerError(
        "could not generate a key".to_string(),
    ))
}

/// A fresh private key on `curve`. Rejection-samples because not every
/// 32-byte string is a valid scalar.
pub fn generate_key(curve: EcCurve) -> Result<Jwk, OAuthError> {
    generate_key_with(curve, &mut || rsky_crypto::utils::random_bytes(32))
}

/// A PKCE S256 pair: `(code_verifier, code_challenge)`.
pub fn generate_pkce() -> (String, String) {
    let verifier = URL_SAFE_NO_PAD.encode(rsky_crypto::utils::random_bytes(32));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// JWT `typ` header value for ATProto client attestations (0016 §Client attestation).
pub const CLIENT_ATTESTATION_TYP: &str = "atproto-client-attestation+jwt";

fn mint_client_jwt(
    key: &Jwk,
    client_id: &str,
    audience: &str,
    now: u64,
    typ: Option<&str>,
) -> Result<String, OAuthError> {
    let curve = private_key(key)?;
    let mut header = JwtHeader::new(curve.alg());
    header.typ = typ.map(ToOwned::to_owned);
    header.kid = Some(
        key.kid
            .as_deref()
            .filter(|kid| !kid.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| key.thumbprint()),
    );
    let claims = JwtClaims {
        iss: Some(client_id.to_string()),
        sub: Some(client_id.to_string()),
        aud: Some(Value::String(audience.to_string())),
        jti: Some(random_jti()),
        iat: Some(now),
        exp: Some(now.saturating_add(CLIENT_ASSERTION_MAX_AGE)),
        ..Default::default()
    };
    jwt::sign(&header, &claims, key)
}

/// An RFC 7523 client assertion for `client_id`, addressed to the
/// authorization server `audience`, signed with `key`. The header `kid` is
/// the key's own, or its thumbprint when it has none.
pub fn mint_client_assertion(
    key: &Jwk,
    client_id: &str,
    audience: &str,
    now: u64,
) -> Result<String, OAuthError> {
    mint_client_jwt(key, client_id, audience, now, None)
}

/// An ATProto client attestation (`typ: "atproto-client-attestation+jwt"`) for
/// `client_id`, addressed to `audience` (typically `{authority_did}#atproto_pds`),
/// signed with a P-256 `key`. `key.kid` should match the `kid` published in the
/// client's JWKS; if unset, the RFC 7638 thumbprint is used.
pub fn mint_client_attestation(
    key: &Jwk,
    client_id: &str,
    audience: &str,
    now: u64,
) -> Result<String, OAuthError> {
    if private_key(key)? != EcCurve::P256 {
        return Err(OAuthError::InvalidRequest(
            "client attestation requires a P-256 key".to_string(),
        ));
    }
    mint_client_jwt(key, client_id, audience, now, Some(CLIENT_ATTESTATION_TYP))
}

/// An RFC 9449 DPoP proof for one request. `access_token` adds the `ath`
/// binding; `nonce` echoes the server's `DPoP-Nonce`.
pub fn mint_dpop_proof(
    key: &Jwk,
    htm: &str,
    htu: &str,
    now: u64,
    access_token: Option<&str>,
    nonce: Option<&str>,
) -> Result<String, OAuthError> {
    let curve = private_key(key)?;
    let mut header = JwtHeader::new(curve.alg());
    header.typ = Some(DPOP_TYP.to_string());
    // RFC 9449 section 4.2: DPoP header jwk carries bare public coordinates only.
    header.jwk = Some(Jwk {
        kty: key.kty.clone(),
        crv: key.crv.clone(),
        x: key.x.clone(),
        y: key.y.clone(),
        d: None,
        kid: None,
        alg: None,
        r#use: None,
    });
    let mut claims = JwtClaims {
        iat: Some(now),
        jti: Some(random_jti()),
        ..Default::default()
    };
    claims.extra.insert("htm".to_string(), htm.into());
    claims.extra.insert("htu".to_string(), htu.into());
    if let Some(token) = access_token {
        let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
        claims.extra.insert("ath".to_string(), ath.into());
    }
    if let Some(nonce) = nonce {
        claims.extra.insert("nonce".to_string(), nonce.into());
    }
    jwt::sign(&header, &claims, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Client, CLIENT_ASSERTION_MAX_AGE};
    use crate::dpop::{DpopManager, DpopNonce, DpopRequest, InMemoryReplayStore};
    use crate::jwk::JwkSet;
    use crate::types::{
        ClientAuth, OAuthClientMetadata, AUTH_METHOD_PRIVATE_KEY_JWT,
        CLIENT_ASSERTION_TYPE_JWT_BEARER,
    };

    const NOW: u64 = 1_700_000_000;
    const CLIENT_ID: &str = "https://client.example.com/client-metadata.json";
    const ISSUER: &str = "https://pds.example.com";

    fn confidential_client(key: &Jwk) -> Client {
        let mut metadata = OAuthClientMetadata::new(CLIENT_ID);
        metadata.token_endpoint_auth_method = Some(AUTH_METHOD_PRIVATE_KEY_JWT.to_string());
        Client {
            id: CLIENT_ID.to_string(),
            metadata,
            jwks: Some(JwkSet {
                keys: vec![key.to_public()],
            }),
        }
    }

    #[test]
    fn client_assertion_authenticates_against_the_provider_rules() {
        let mut key = generate_key(EcCurve::P256).unwrap();
        key.kid = Some("primary".to_string());
        let assertion = mint_client_assertion(&key, CLIENT_ID, ISSUER, NOW).unwrap();
        let decoded = jwt::verify(&assertion, &key.to_public()).unwrap();
        assert_eq!(decoded.header.alg, "ES256");
        assert_eq!(decoded.header.kid.as_deref(), Some("primary"));
        assert_eq!(decoded.claims.iss.as_deref(), Some(CLIENT_ID));
        assert_eq!(decoded.claims.sub.as_deref(), Some(CLIENT_ID));
        assert_eq!(decoded.claims.exp, Some(NOW + CLIENT_ASSERTION_MAX_AGE));
        decoded.claims.validate_aud(ISSUER).unwrap();

        let auth = confidential_client(&key)
            .authenticate(
                Some(CLIENT_ASSERTION_TYPE_JWT_BEARER),
                Some(&assertion),
                ISSUER,
                NOW,
            )
            .unwrap();
        assert_eq!(
            auth,
            ClientAuth::PrivateKeyJwt {
                alg: "ES256".to_string(),
                kid: "primary".to_string(),
                jkt: jwk_thumbprint(&key),
            }
        );
        let other = mint_client_assertion(&key, CLIENT_ID, ISSUER, NOW).unwrap();
        assert_ne!(jwt::decode(&other).unwrap().claims.jti, decoded.claims.jti);
        assert!(confidential_client(&key)
            .authenticate(
                Some(CLIENT_ASSERTION_TYPE_JWT_BEARER),
                Some(&assertion),
                "https://other.example.com",
                NOW,
            )
            .is_err());
    }

    #[test]
    fn client_assertion_defaults_kid_to_thumbprint_and_supports_k256() {
        let mut key = generate_key(EcCurve::K256).unwrap();
        let assertion = mint_client_assertion(&key, CLIENT_ID, ISSUER, NOW).unwrap();
        let decoded = jwt::verify(&assertion, &key.to_public()).unwrap();
        assert_eq!(decoded.header.alg, "ES256K");
        assert_eq!(decoded.header.kid, Some(key.thumbprint()));

        key.kid = Some(String::new());
        let empty_kid = mint_client_assertion(&key, CLIENT_ID, ISSUER, NOW).unwrap();
        assert_eq!(
            jwt::decode(&empty_kid).unwrap().header.kid,
            Some(key.thumbprint())
        );
    }

    #[test]
    fn key_generation_exhaustion_returns_server_error() {
        let err = generate_key_with(EcCurve::P256, &mut || vec![0u8; 32]).unwrap_err();
        assert_eq!(
            err,
            OAuthError::ServerError("could not generate a key".to_string())
        );
    }

    #[test]
    fn public_keys_cannot_sign() {
        let key = generate_key(EcCurve::P256).unwrap().to_public();
        assert!(mint_client_assertion(&key, CLIENT_ID, ISSUER, NOW).is_err());
        assert!(mint_dpop_proof(&key, "POST", ISSUER, NOW, None, None).is_err());
    }

    #[tokio::test]
    async fn dpop_proof_verifies_with_ath_and_nonce() {
        let key = generate_key(EcCurve::P256).unwrap();
        let nonce = DpopNonce::new([7u8; 32], 60).unwrap();
        let manager = DpopManager::new(
            Some(DpopNonce::new([7u8; 32], 60).unwrap()),
            Box::new(InMemoryReplayStore::default()),
        );
        let url = "https://pds.example.com/xrpc/com.atproto.repo.createRecord";
        let proof = mint_dpop_proof(
            &key,
            "POST",
            url,
            NOW,
            Some("access-token"),
            Some(&nonce.next(NOW)),
        )
        .unwrap();
        let headers = [proof.as_str()];
        let checked = manager
            .check_proof(
                &DpopRequest {
                    method: "POST",
                    uri: url,
                    dpop_headers: &headers,
                    access_token: Some("access-token"),
                },
                None,
                NOW,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(checked.jkt, jwk_thumbprint(&key));
        assert_eq!(checked.htu, url);

        let replayed = manager
            .check_proof(
                &DpopRequest {
                    method: "POST",
                    uri: url,
                    dpop_headers: &headers,
                    access_token: Some("access-token"),
                },
                None,
                NOW,
            )
            .await
            .unwrap_err();
        assert_eq!(
            replayed,
            OAuthError::InvalidDpopProof("DPoP proof \"jti\" replayed".to_string())
        );
    }

    #[test]
    fn dpop_proof_without_options_has_no_ath_or_nonce_and_uses_bare_jwk() {
        let mut key = generate_key(EcCurve::P256).unwrap();
        key.kid = Some("ignored-kid".to_string());
        key.alg = Some("ES256".to_string());
        key.r#use = Some("sig".to_string());
        let proof = mint_dpop_proof(&key, "GET", ISSUER, NOW, None, None).unwrap();
        let decoded = jwt::decode(&proof).unwrap();
        assert_eq!(decoded.header.typ.as_deref(), Some(DPOP_TYP));
        let header_jwk = decoded.header.jwk.unwrap();
        assert_eq!(header_jwk.x, key.x);
        assert_eq!(header_jwk.y, key.y);
        assert!(header_jwk.d.is_none());
        assert!(header_jwk.kid.is_none());
        assert!(header_jwk.alg.is_none());
        assert!(header_jwk.r#use.is_none());
        assert!(!decoded.claims.extra.contains_key("ath"));
        assert!(!decoded.claims.extra.contains_key("nonce"));
        assert_eq!(decoded.claims.extra["htm"], "GET");
    }

    #[test]
    fn pkce_pair_verifies() {
        let (verifier, challenge) = generate_pkce();
        crate::token::verify_code_challenge(&verifier, &challenge).unwrap();
    }

    #[test]
    fn client_attestation_sets_typ_and_verifies() {
        let mut key = generate_key(EcCurve::P256).unwrap();
        key.kid = Some("att-1".to_string());
        let aud = "did:plc:authority#atproto_pds";
        let jwt = mint_client_attestation(&key, CLIENT_ID, aud, NOW).unwrap();
        let decoded = jwt::verify(&jwt, &key.to_public()).unwrap();
        assert_eq!(decoded.header.typ.as_deref(), Some(CLIENT_ATTESTATION_TYP));
        assert_eq!(decoded.header.alg, "ES256");
        assert_eq!(decoded.header.kid.as_deref(), Some("att-1"));
        assert_eq!(decoded.claims.iss.as_deref(), Some(CLIENT_ID));
        assert_eq!(decoded.claims.sub.as_deref(), Some(CLIENT_ID));
        assert_eq!(decoded.claims.iat, Some(NOW));
        assert_eq!(decoded.claims.exp, Some(NOW + CLIENT_ASSERTION_MAX_AGE));
        decoded.claims.validate_aud(aud).unwrap();

        let other = mint_client_attestation(&key, CLIENT_ID, aud, NOW).unwrap();
        assert_ne!(jwt::decode(&other).unwrap().claims.jti, decoded.claims.jti);

        // Falls back to thumbprint when kid is unset.
        key.kid = None;
        let no_kid = mint_client_attestation(&key, CLIENT_ID, aud, NOW).unwrap();
        assert_eq!(
            jwt::decode(&no_kid).unwrap().header.kid.as_deref(),
            Some(jwk_thumbprint(&key).as_str())
        );

        // Rejects public-only key and non-P256 keys.
        assert!(mint_client_attestation(&key.to_public(), CLIENT_ID, aud, NOW).is_err());
        let k256 = generate_key(EcCurve::K256).unwrap();
        assert!(mint_client_attestation(&k256, CLIENT_ID, aud, NOW).is_err());
    }
}
