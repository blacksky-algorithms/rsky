//! Delegation tokens, space credentials, and client attestations
//! (proposal §Access control).
//!
//! These are structurally atproto inter-service-auth JWTs, distinguished as
//! their own credential class by the `typ` header and their claim shapes:
//!
//! - **delegation token** (`atproto-space-delegation+jwt`): minted by the
//!   user's PDS, `sub` = the space URI, `aud` = the authority space host, signed
//!   by the user's `#atproto` key. No `lxm`.
//! - **space credential** (`atproto-space-credential+jwt`): minted by the space
//!   authority in exchange for a delegation token, `sub` = the space URI, no
//!   `aud` (multi-use across repo hosts), signed by the authority space key.
//! - **client attestation** (`atproto-client-attestation+jwt`): a
//!   `private_key_jwt` client assertion the app presents when the space gates on
//!   app identity.
//!
//! This module handles the JWT envelope (encode signing input, split, verify the
//! signature against a resolved `did:key`, and validate typ/claims). Signing is
//! delegated to a caller-provided closure so this crate stays independent of any
//! particular key type; the authority/PDS wires its secp256k1/p256 key in.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::error::{Result, SpaceError};
use crate::space_id::SpaceId;

/// Whether a token's `sub` names the space `space_uri` names, in either form
/// (the 0016 beta's `at:space/` or the alpha's `at://`).
fn names_space(sub: &str, space_uri: &str) -> bool {
    match (SpaceId::parse(sub), SpaceId::parse(space_uri)) {
        (Ok(sub), Ok(space)) => sub == space,
        _ => sub == space_uri,
    }
}

pub const DELEGATION_TYP: &str = "atproto-space-delegation+jwt";
pub const CREDENTIAL_TYP: &str = "atproto-space-credential+jwt";
pub const ATTESTATION_TYP: &str = "atproto-client-attestation+jwt";

/// Default lifetimes (proposal defaults).
pub const DELEGATION_TTL_SECS: u64 = 60;
pub const CREDENTIAL_TTL_SECS: u64 = 600;

/// The longest a credential may live (proposal §Space credential), and the
/// longest a delegation token or client attestation may: both are exchanged
/// for one, and the proposal has them short-lived without naming a bound.
pub const CREDENTIAL_MAX_AGE_SECS: u64 = 3600;
/// The alpha's credentials, bound by `cnf.jkt`, lived two hours.
pub const ALPHA_CREDENTIAL_MAX_AGE_SECS: u64 = 7200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub typ: String,
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// Confirmation claim: the key the credential is bound to. Exactly one of the
/// two is set.
///
/// - `jkt`: the RFC 9449 thumbprint of a DPoP key, for a credential presented
///   under the DPoP scheme.
/// - `kid`: a P-256 `did:key`, for a credential presented under the
///   `Atproto-Space-Credential` scheme with an HTTP Message Signature by that
///   key (proposal §Space credential).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Confirmation {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jkt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

impl Confirmation {
    /// Bound to the DPoP key with this thumbprint.
    pub fn jkt(thumbprint: impl Into<String>) -> Self {
        Self {
            jkt: thumbprint.into(),
            kid: None,
        }
    }

    /// Bound to `did_key`, which must be a P-256 `did:key`: the proposal
    /// requires the presentation signature to be `ecdsa-p256-sha256`.
    pub fn kid(did_key: &str) -> Result<Self> {
        let parsed = rsky_crypto::did::parse_did_key(&did_key.to_string())
            .map_err(|error| SpaceError::InvalidClaim(format!("credential key: {error}")))?;
        if parsed.jwt_alg != rsky_crypto::constants::P256_JWT_ALG {
            return Err(SpaceError::InvalidClaim(
                "credential key must be a P-256 did:key".into(),
            ));
        }
        Ok(Self {
            jkt: String::new(),
            kid: Some(did_key.to_string()),
        })
    }
}

/// Claims common to delegation tokens and space credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceClaims {
    /// Issuer DID (user for a delegation token, authority for a credential).
    pub iss: String,
    /// Target space URI: `at://authority/space/type/skey`.
    pub sub: String,
    /// Audience (space host) — present on delegation tokens, absent on credentials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub iat: u64,
    pub exp: u64,
    pub jti: String,
    /// DPoP binding — present on credentials, absent on delegation tokens,
    /// which are grants rather than tokens a holder presents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
}

/// A decoded, not-yet-signature-verified JWT.
pub struct DecodedJwt {
    pub header: JwtHeader,
    pub claims: SpaceClaims,
    /// The `header_b64.payload_b64` bytes the signature covers.
    pub signing_input: Vec<u8>,
    /// Raw signature bytes (compact r||s for ES256K/ES256).
    pub signature: Vec<u8>,
}

/// Split and decode a JWT without verifying its signature.
pub fn decode(jwt: &str) -> Result<DecodedJwt> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(SpaceError::MalformedJwt("expected 3 segments".into()));
    }
    let header: JwtHeader = serde_json::from_slice(&b64(parts[0])?)?;
    let claims: SpaceClaims = serde_json::from_slice(&b64(parts[1])?)?;
    let signature = b64(parts[2])?;
    let signing_input = format!("{}.{}", parts[0], parts[1]).into_bytes();
    Ok(DecodedJwt {
        header,
        claims,
        signing_input,
        signature,
    })
}

/// Encode header+claims to the `header_b64.payload_b64` signing input.
pub fn signing_input(header: &JwtHeader, claims: &SpaceClaims) -> Result<String> {
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header)?);
    let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    Ok(format!("{h}.{c}"))
}

/// Assemble a signed JWT: `sign` receives the signing-input bytes and returns
/// the compact (r||s) signature bytes for the issuer's key.
pub fn encode<F>(header: &JwtHeader, claims: &SpaceClaims, sign: F) -> Result<String>
where
    F: FnOnce(&[u8]) -> std::result::Result<Vec<u8>, String>,
{
    let input = signing_input(header, claims)?;
    let sig = sign(input.as_bytes()).map_err(SpaceError::Crypto)?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Verify a JWT's signature against a resolved `did:key` signing key.
///
/// The signature covers `sha256(header_b64.payload_b64)` per the atproto
/// inter-service-auth convention.
pub fn verify_signature(decoded: &DecodedJwt, did_key: &str) -> Result<()> {
    let digest = sha2::Sha256::digest(&decoded.signing_input);
    let ok = rsky_crypto::verify::verify_signature_digest(
        &did_key.to_string(),
        &digest,
        &decoded.signature,
        None,
    )
    .map_err(|e| SpaceError::Crypto(e.to_string()))?;
    if ok {
        Ok(())
    } else {
        Err(SpaceError::BadSignature)
    }
}

/// Whether `aud` names the space host of `authority_did`: its `#atproto_pds`,
/// or the `#atproto_space_host` of the 0016 alpha.
pub fn names_space_host(aud: Option<&str>, authority_did: &str) -> bool {
    aud.and_then(|aud| aud.strip_prefix(authority_did))
        .is_some_and(|service| matches!(service, "#atproto_pds" | "#atproto_space_host"))
}

/// Verify a delegation token end-to-end (envelope only; the caller resolves the
/// user's signing key and provides `now`):
///
/// - `typ` is the delegation type
/// - `sub` matches the requested space URI
/// - `aud` names the authority's space host ([`names_space_host`])
/// - not expired, and short-lived
/// - signature verifies against the user's `did:key`
///
/// Returns the user DID (`iss`) on success.
pub fn verify_delegation_token(
    jwt: &str,
    space_uri: &str,
    authority_did: &str,
    user_signing_key: &str,
    now: u64,
) -> Result<String> {
    let decoded = decode(jwt)?;
    if decoded.header.typ != DELEGATION_TYP {
        return Err(SpaceError::InvalidClaim(format!(
            "typ {} != {DELEGATION_TYP}",
            decoded.header.typ
        )));
    }
    if !names_space(&decoded.claims.sub, space_uri) {
        return Err(SpaceError::InvalidClaim("sub != space".into()));
    }
    if !names_space_host(decoded.claims.aud.as_deref(), authority_did) {
        return Err(SpaceError::InvalidClaim("aud != space host".into()));
    }
    if now.saturating_sub(CLOCK_SKEW_SEC) >= decoded.claims.exp {
        return Err(SpaceError::Expired);
    }
    if decoded.claims.exp > now + CREDENTIAL_MAX_AGE_SECS {
        return Err(SpaceError::InvalidClaim("not short-lived".into()));
    }
    verify_signature(&decoded, user_signing_key)?;
    Ok(decoded.claims.iss)
}

/// Verify a space credential presented by a syncer to a repo host:
///
/// - `typ` is the credential type
/// - `sub` matches the space URI
/// - `iss` is the authority DID
/// - not expired
/// - signature verifies against the authority's space `did:key`
///
/// Returns the `cnf.jkt` the credential is bound to, refusing one bound by
/// `cnf.kid`: for callers that accept only the DPoP presentation. A credential
/// reads every repo in its space and is presented to each host in turn, so an
/// unbound one is a shared secret any of those hosts could replay against the
/// others: the binding is required, not optional (proposals#99).
/// Tolerance for clock disagreement between the host that mints a token and
/// the host that verifies it (reference: `CLOCK_SKEW_SEC`). A credential is
/// expired once `now - CLOCK_SKEW_SEC >= exp`, and refused as issued in the
/// future once `iat > now + CLOCK_SKEW_SEC`.
pub const CLOCK_SKEW_SEC: u64 = 5;

pub fn verify_space_credential(
    jwt: &str,
    space_uri: &str,
    authority_did: &str,
    authority_space_key: &str,
    now: u64,
) -> Result<String> {
    let binding =
        verify_space_credential_binding(jwt, space_uri, authority_did, authority_space_key, now)?;
    if binding.jkt.is_empty() {
        return Err(SpaceError::InvalidClaim(
            "credential is not DPoP-bound".into(),
        ));
    }
    Ok(binding.jkt)
}

/// As [`verify_space_credential`], but returns whichever binding the
/// credential carries: `cnf.jkt` for the DPoP presentation, or `cnf.kid` for
/// the `Atproto-Space-Credential` one. A credential with neither, or with both,
/// is refused, so the presentation it must be checked against is never in
/// doubt.
pub fn verify_space_credential_binding(
    jwt: &str,
    space_uri: &str,
    authority_did: &str,
    authority_space_key: &str,
    now: u64,
) -> Result<Confirmation> {
    let decoded = decode(jwt)?;
    if decoded.header.typ != CREDENTIAL_TYP {
        return Err(SpaceError::InvalidClaim("wrong typ".into()));
    }
    if !names_space(&decoded.claims.sub, space_uri) {
        return Err(SpaceError::InvalidClaim("sub != space".into()));
    }
    if decoded.claims.iss != authority_did {
        return Err(SpaceError::InvalidClaim("iss != authority".into()));
    }
    if decoded.claims.iat > now + CLOCK_SKEW_SEC {
        return Err(SpaceError::InvalidClaim("issued in the future".into()));
    }
    if now.saturating_sub(CLOCK_SKEW_SEC) >= decoded.claims.exp {
        return Err(SpaceError::Expired);
    }
    let binding = match &decoded.claims.cnf {
        Some(cnf) if cnf.jkt.is_empty() != cnf.kid.is_none() => cnf.clone(),
        _ => {
            return Err(SpaceError::InvalidClaim(
                "credential must be bound by exactly one of cnf.jkt and cnf.kid".into(),
            ))
        }
    };
    let max_age = match binding.kid {
        Some(_) => CREDENTIAL_MAX_AGE_SECS,
        None => ALPHA_CREDENTIAL_MAX_AGE_SECS,
    };
    let SpaceClaims { iat, exp, .. } = decoded.claims;
    if exp <= iat || exp - iat > max_age {
        return Err(SpaceError::InvalidClaim(
            "invalid credential lifetime".into(),
        ));
    }
    verify_signature(&decoded, authority_space_key)?;
    Ok(binding)
}

/// Generate a fresh P-256 credential-binding keypair: the `SigningKey` used to
/// sign `Atproto-Space-Credential` HTTP Message Signatures and its compressed
/// P-256 `did:key` sent as `credentialKey` in `authorizeSpaceSync`.
pub fn generate_credential_key() -> (p256::ecdsa::SigningKey, String) {
    let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let did_key = crate::kem::p256_did_key(&secret.public_key())
        .expect("fresh P-256 public key encodes as did:key");
    (p256::ecdsa::SigningKey::from(secret), did_key)
}

fn b64(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| SpaceError::MalformedJwt(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unbound_credential_does_not_verify() {
        let header = JwtHeader {
            typ: CREDENTIAL_TYP.to_string(),
            alg: "ES256K".to_string(),
            kid: Some("#atproto_space".to_string()),
        };
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let claims = SpaceClaims {
            iss: "did:plc:authority".to_string(),
            sub: space.to_string(),
            aud: None,
            iat: 1000,
            exp: 8200,
            jti: "unbound".to_string(),
            cnf: None,
        };
        let jwt = encode(&header, &claims, |_| Ok(vec![0u8; 64])).unwrap();
        // Refused before the signature is even consulted: a credential
        // nothing is bound to is a shared secret.
        assert!(matches!(
            verify_space_credential(&jwt, space, "did:plc:authority", "did:key:x", 1000),
            Err(SpaceError::InvalidClaim(_))
        ));
    }

    /// Two space uris neither form can parse fall back to string equality.
    ///
    /// `names_space` compares parsed `SpaceId`s so the beta's `at:space/`
    /// and the alpha's `at://` forms of one space match. When either side
    /// will not parse there is nothing to compare, and the only honest
    /// answer left is whether the two strings are the same -- which must
    /// still say no for two different unparseable values, or an unparseable
    /// `sub` would match any space at all.
    #[test]
    fn an_unparseable_space_uri_falls_back_to_string_equality() {
        assert!(names_space("not a space uri", "not a space uri"));
        assert!(!names_space("not a space uri", "also not one"));
        // One side parseable, the other not: still not equal.
        assert!(!names_space(
            "at://did:plc:authority/space/community.blacksky.feed/main",
            "not a space uri"
        ));
    }

    /// Expiry is checked against the reference's five-second clock skew.
    ///
    /// `credential.test.ts` fixes all three edges: a credential whose `iat`
    /// is beyond the skew is "issued in the future", one expired *by* exactly
    /// the skew is expired, and one expired by less than the skew is
    /// **accepted**.
    ///
    /// The grace is the protocol's, not a looseness: a credential is minted
    /// by the authority and verified by a different host, so the two clocks
    /// are never identical. Checking `now >= exp` with no tolerance rejects a
    /// still-valid credential up to five seconds early on any host whose
    /// clock runs ahead -- a sporadic, unreproducible auth failure that looks
    /// like nothing at all in a log.
    ///
    /// The `iat` half is the opposite direction and we had no check for it:
    /// nothing refused a credential dated arbitrarily far in the future, and
    /// since its `exp` is further ahead still, `now >= exp` accepts it today.
    #[test]
    fn expiry_is_judged_within_the_reference_s_clock_skew() {
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let signed = |iat: u64, exp: u64| {
            let header = JwtHeader {
                typ: CREDENTIAL_TYP.to_string(),
                alg: "ES256K".to_string(),
                kid: Some("#atproto_space".to_string()),
            };
            let claims = SpaceClaims {
                iss: "did:plc:authority".to_string(),
                sub: space.to_string(),
                aud: None,
                iat,
                exp,
                jti: "skew".to_string(),
                cnf: Some(Confirmation::jkt("test-jkt")),
            };
            encode(&header, &claims, |_| Ok(vec![0u8; 64])).unwrap()
        };
        let now = 10_000u64;
        // The claim checks run before the signature, so a fake signer is
        // enough to tell "expired" from "got as far as the signature".
        let verdict = |iat: u64, exp: u64| {
            verify_space_credential_binding(
                &signed(iat, exp),
                space,
                "did:plc:authority",
                "did:key:x",
                now,
            )
        };

        // Expired by less than the skew: accepted, so it reaches the
        // signature and fails there instead.
        assert!(
            !matches!(verdict(now - 600, now - 2), Err(SpaceError::Expired)),
            "a credential expired by 2s was refused, inside the 5s skew"
        );
        // Expired by exactly the skew: refused.
        assert!(
            matches!(verdict(now - 600, now - 5), Err(SpaceError::Expired)),
            "a credential expired by exactly the skew was not refused"
        );
        // Issued beyond the skew: refused, even though exp is far ahead.
        assert!(
            matches!(
                verdict(now + 60, now + 660),
                Err(SpaceError::InvalidClaim(_))
            ),
            "a credential issued 60s in the future was accepted"
        );
    }

    #[test]
    fn encode_decode_roundtrip() {
        let header = JwtHeader {
            typ: CREDENTIAL_TYP.to_string(),
            alg: "ES256K".to_string(),
            kid: Some("#atproto_space".to_string()),
        };
        let claims = SpaceClaims {
            iss: "did:plc:authority".to_string(),
            sub: "at://did:plc:authority/space/community.blacksky.feed/main".to_string(),
            aud: None,
            iat: 1000,
            exp: 8200,
            jti: "nonce123".to_string(),
            cnf: Some(Confirmation::jkt("test-jkt")),
        };
        // Deterministic fake signer: 64 zero bytes.
        let jwt = encode(&header, &claims, |_| Ok(vec![0u8; 64])).unwrap();
        let decoded = decode(&jwt).unwrap();
        assert_eq!(decoded.header.typ, CREDENTIAL_TYP);
        assert_eq!(decoded.claims.sub, claims.sub);
        assert_eq!(decoded.claims.iss, claims.iss);
        assert_eq!(decoded.signature, vec![0u8; 64]);
    }

    #[test]
    fn es256_delegation_token_roundtrip() {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use p256::ecdsa::{Signature, SigningKey};
        let signing_key = SigningKey::from_slice(&[0x51u8; 32]).unwrap();
        let did_key = rsky_crypto::did::format_did_key(
            rsky_crypto::constants::P256_JWT_ALG.to_string(),
            signing_key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        )
        .unwrap();

        let header = JwtHeader {
            typ: DELEGATION_TYP.to_string(),
            alg: "ES256".to_string(),
            kid: Some("#atproto".to_string()),
        };
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let claims = SpaceClaims {
            iss: "did:plc:user".to_string(),
            sub: space.to_string(),
            aud: Some("did:plc:authority#atproto_pds".to_string()),
            iat: 1000,
            exp: 1060,
            jti: "es256-nonce".to_string(),
            cnf: None,
        };
        let jwt = encode(&header, &claims, |input| {
            let digest = sha2::Sha256::digest(input);
            let sig: Signature = signing_key
                .sign_prehash(&digest)
                .map_err(|e| e.to_string())?;
            let sig = sig.normalize_s().unwrap_or(sig);
            Ok(sig.to_vec())
        })
        .unwrap();

        let iss =
            verify_delegation_token(&jwt, space, "did:plc:authority", &did_key, 1030).unwrap();
        assert_eq!(iss, "did:plc:user");
        // Tampered payload fails signature verification.
        let decoded = decode(&jwt).unwrap();
        let mut bad = decoded;
        bad.signature[0] ^= 0xFF;
        assert!(matches!(
            verify_signature(&bad, &did_key),
            Err(SpaceError::BadSignature)
        ));
    }

    #[test]
    fn secp256k1_credential_roundtrip() {
        use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
        let secret = SecretKey::from_slice(&[0x52u8; 32]).unwrap();
        let secp = Secp256k1::new();
        let pubkey = PublicKey::from_secret_key(&secp, &secret);
        let did_key = rsky_crypto::utils::encode_did_key(&pubkey);

        let header = JwtHeader {
            typ: CREDENTIAL_TYP.to_string(),
            alg: "ES256K".to_string(),
            kid: Some("#atproto_space".to_string()),
        };
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let claims = SpaceClaims {
            iss: "did:plc:authority".to_string(),
            sub: space.to_string(),
            aud: None,
            iat: 1000,
            exp: 1000 + CREDENTIAL_TTL_SECS,
            jti: "k256-nonce".to_string(),
            cnf: Some(Confirmation::jkt("test-jkt")),
        };
        let jwt = encode(&header, &claims, |input| {
            let digest = sha2::Sha256::digest(input);
            let msg = Message::from_digest_slice(&digest).map_err(|e| e.to_string())?;
            let mut sig = secret.sign_ecdsa(msg);
            sig.normalize_s();
            Ok(sig.serialize_compact().to_vec())
        })
        .unwrap();

        verify_space_credential(&jwt, space, "did:plc:authority", &did_key, 1000)
            .expect("secp256k1-signed credential must verify");
    }

    #[test]
    fn the_binding_decides_the_presentation() {
        use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
        let secret = SecretKey::from_slice(&[0x52u8; 32]).unwrap();
        let did_key = rsky_crypto::utils::encode_did_key(&PublicKey::from_secret_key(
            &Secp256k1::new(),
            &secret,
        ));
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let mint = |cnf: Confirmation| {
            let header = JwtHeader {
                typ: CREDENTIAL_TYP.to_string(),
                alg: "ES256K".to_string(),
                kid: Some("#atproto_space".to_string()),
            };
            let claims = SpaceClaims {
                iss: "did:plc:authority".to_string(),
                sub: space.to_string(),
                aud: None,
                iat: 1000,
                exp: 1000 + CREDENTIAL_TTL_SECS,
                jti: "binding".to_string(),
                cnf: Some(cnf),
            };
            encode(&header, &claims, |input| {
                let digest = sha2::Sha256::digest(input);
                let msg = Message::from_digest_slice(&digest).map_err(|e| e.to_string())?;
                let mut sig = secret.sign_ecdsa(msg);
                sig.normalize_s();
                Ok(sig.serialize_compact().to_vec())
            })
            .unwrap()
        };
        let p256_kid = {
            let key = p256::ecdsa::SigningKey::from_slice(&[0x31u8; 32]).unwrap();
            let sec1 = key
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec();
            rsky_crypto::did::format_did_key(rsky_crypto::constants::P256_JWT_ALG.to_string(), sec1)
                .unwrap()
        };

        // A `kid` binding is returned by the binding-aware check and refused by
        // the DPoP-only one.
        let kid_bound = mint(Confirmation::kid(&p256_kid).unwrap());
        let binding =
            verify_space_credential_binding(&kid_bound, space, "did:plc:authority", &did_key, 1000)
                .unwrap();
        assert_eq!(binding.kid.as_deref(), Some(p256_kid.as_str()));
        assert!(binding.jkt.is_empty());
        assert!(
            verify_space_credential(&kid_bound, space, "did:plc:authority", &did_key, 1000)
                .is_err()
        );

        // Both bindings at once, or neither, is refused.
        for cnf in [
            Confirmation {
                jkt: "test-jkt".to_string(),
                kid: Some(p256_kid.clone()),
            },
            Confirmation {
                jkt: String::new(),
                kid: None,
            },
        ] {
            assert!(verify_space_credential_binding(
                &mint(cnf),
                space,
                "did:plc:authority",
                &did_key,
                1000
            )
            .is_err());
        }

        // `Confirmation::kid` takes only a P-256 did:key.
        assert!(Confirmation::kid(&did_key).is_err());
    }

    /// A credential lives an hour at most, or two when it is the alpha's, and
    /// one that expires before it was issued has no lifetime at all.
    #[test]
    fn a_credential_lifetime_is_bounded() {
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let kid = Confirmation {
            jkt: String::new(),
            kid: Some("did:key:unread".to_string()),
        };
        let verdict = |cnf: &Confirmation, iat: u64, exp: u64| {
            let header = JwtHeader {
                typ: CREDENTIAL_TYP.to_string(),
                alg: "ES256K".to_string(),
                kid: Some("#atproto".to_string()),
            };
            let claims = SpaceClaims {
                iss: "did:plc:authority".to_string(),
                sub: space.to_string(),
                aud: None,
                iat,
                exp,
                jti: "lifetime".to_string(),
                cnf: Some(cnf.clone()),
            };
            let jwt = encode(&header, &claims, |_| Ok(vec![0u8; 64])).unwrap();
            let refusal = verify_space_credential_binding(
                &jwt,
                space,
                "did:plc:authority",
                "did:key:x",
                10_000,
            )
            .unwrap_err();
            refusal.to_string().contains("lifetime")
        };
        let jkt = Confirmation::jkt("test-jkt");
        for (cnf, max_age) in [(&kid, 3600), (&jkt, 7200)] {
            assert!(!verdict(cnf, 10_000, 10_000 + max_age), "{cnf:?} at most");
            assert!(verdict(cnf, 10_000, 10_001 + max_age), "{cnf:?} past it");
            assert!(verdict(cnf, 10_003, 10_002), "{cnf:?} expires before iat");
        }
    }

    #[test]
    fn malformed_jwt_rejected() {
        assert!(matches!(decode("not.a"), Err(SpaceError::MalformedJwt(_))));
    }

    #[test]
    fn credential_claim_checks() {
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let make = |typ: &str, iss: &str, sub: &str| {
            let header = JwtHeader {
                typ: typ.to_string(),
                alg: "ES256K".to_string(),
                kid: None,
            };
            let claims = SpaceClaims {
                iss: iss.to_string(),
                sub: sub.to_string(),
                aud: None,
                iat: 1000,
                exp: 9000,
                jti: "n".to_string(),
                cnf: Some(Confirmation::jkt("test-jkt")),
            };
            encode(&header, &claims, |_| Ok(vec![0u8; 64])).unwrap()
        };
        // Wrong typ (a delegation token is not a credential).
        assert!(matches!(
            verify_space_credential(
                &make(DELEGATION_TYP, "did:plc:authority", space),
                space,
                "did:plc:authority",
                "did:key:x",
                1000
            ),
            Err(SpaceError::InvalidClaim(_))
        ));
        // Wrong sub.
        assert!(matches!(
            verify_space_credential(
                &make(CREDENTIAL_TYP, "did:plc:authority", "at://x/space/y/z"),
                space,
                "did:plc:authority",
                "did:key:x",
                1000
            ),
            Err(SpaceError::InvalidClaim(_))
        ));
        // Wrong issuer.
        assert!(matches!(
            verify_space_credential(
                &make(CREDENTIAL_TYP, "did:plc:imposter", space),
                space,
                "did:plc:authority",
                "did:key:x",
                1000
            ),
            Err(SpaceError::InvalidClaim(_))
        ));
    }

    #[test]
    fn a_space_host_is_named_as_the_beta_or_the_alpha_does() {
        let authority = "did:plc:authority";
        for (aud, named) in [
            (Some("did:plc:authority#atproto_pds"), true),
            (Some("did:plc:authority#atproto_space_host"), true),
            (Some("did:plc:authority#atproto_labeler"), false),
            (Some("did:plc:authority"), false),
            (Some("did:plc:other#atproto_pds"), false),
            (None, false),
        ] {
            assert_eq!(names_space_host(aud, authority), named, "{aud:?}");
        }
    }

    #[test]
    fn delegation_wrong_typ_and_aud_rejected() {
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let header = JwtHeader {
            typ: CREDENTIAL_TYP.to_string(),
            alg: "ES256K".to_string(),
            kid: None,
        };
        let claims = SpaceClaims {
            iss: "did:plc:user".to_string(),
            sub: space.to_string(),
            aud: Some("did:plc:authority#atproto_pds".to_string()),
            iat: 1000,
            exp: 1060,
            jti: "n".to_string(),
            cnf: None,
        };
        let wrong_typ = encode(&header, &claims, |_| Ok(vec![0u8; 64])).unwrap();
        assert!(matches!(
            verify_delegation_token(&wrong_typ, space, "did:plc:authority", "did:key:x", 1000),
            Err(SpaceError::InvalidClaim(_))
        ));

        let header = JwtHeader {
            typ: DELEGATION_TYP.to_string(),
            ..header
        };
        let claims = SpaceClaims {
            aud: None,
            ..claims
        };
        let no_aud = encode(&header, &claims, |_| Ok(vec![0u8; 64])).unwrap();
        assert!(matches!(
            verify_delegation_token(&no_aud, space, "did:plc:authority", "did:key:x", 1000),
            Err(SpaceError::InvalidClaim(_))
        ));
    }

    #[test]
    fn delegation_claim_checks() {
        // Build a delegation token with a fake signer, then exercise the
        // envelope validation (claims/typ/exp) up to the signature step.
        let header = JwtHeader {
            typ: DELEGATION_TYP.to_string(),
            alg: "ES256K".to_string(),
            kid: Some("#atproto".to_string()),
        };
        let space = "at://did:plc:authority/space/community.blacksky.feed/main";
        let claims = SpaceClaims {
            iss: "did:plc:user".to_string(),
            sub: space.to_string(),
            aud: Some("did:plc:authority#atproto_pds".to_string()),
            iat: 1000,
            exp: 1060,
            jti: "n".to_string(),
            cnf: None,
        };
        let jwt = encode(&header, &claims, |_| Ok(vec![0u8; 64])).unwrap();

        // Expired (now >= exp) is caught before signature verification.
        assert!(matches!(
            verify_delegation_token(&jwt, space, "did:plc:authority", "did:key:whatever", 2000),
            Err(SpaceError::Expired)
        ));
        // One good for longer than any credential it could be exchanged for.
        let long_lived = SpaceClaims {
            exp: 1000 + CREDENTIAL_MAX_AGE_SECS + 1,
            ..claims.clone()
        };
        let long_lived = encode(&header, &long_lived, |_| Ok(vec![0u8; 64])).unwrap();
        assert!(matches!(
            verify_delegation_token(&long_lived, space, "did:plc:authority", "did:key:x", 1000),
            Err(SpaceError::InvalidClaim(m)) if m.contains("short-lived")
        ));
        // Wrong space is caught.
        assert!(matches!(
            verify_delegation_token(
                &jwt,
                "at://x/space/y/z",
                "did:plc:authority",
                "did:key:x",
                1000
            ),
            Err(SpaceError::InvalidClaim(_))
        ));
    }

    #[test]
    fn generate_credential_key_binds_and_signs_credential_use() {
        let (key_a, did_key_a) = generate_credential_key();
        let (_, did_key_b) = generate_credential_key();
        assert_ne!(did_key_a, did_key_b);

        let cnf = Confirmation::kid(&did_key_a).unwrap();
        assert_eq!(cnf.kid.as_deref(), Some(did_key_a.as_str()));

        let headers =
            crate::http_signature::sign_credential_use("hdr.pay.sig", "did:plc:repo", &key_a);
        let req = crate::http_signature::SignedRequest {
            authorization: &headers.authorization,
            audience: &headers.audience,
            signature_input: &headers.signature_input,
            signature: &headers.signature,
        };
        crate::http_signature::verify_credential_use(&req, &did_key_a).unwrap();
    }
}
