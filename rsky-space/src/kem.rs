//! The shared secret a syncer and repo host MAC a response with (proposal
//! §Shared secret): HPKE secret export (RFC 9180 §6.2) in base mode, with
//! DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and the Export-only AEAD, `info`
//! "atproto-mac" and an empty exporter context, 32 bytes.
//!
//! The syncer encapsulates against the author's `#atproto_kem` key and sends
//! the ephemeral public key, HPKE's `enc`, as a `did:key` (the `keyid` of its
//! MAC request); the repo host decapsulates it with the author's KEM private
//! key. Like the reference (`@atproto/space` `kem.ts`), this spells out the
//! ECDH and HKDF steps for that one ciphersuite rather than depend on an HPKE
//! library (proposal §Appendix: Shared secret without HPKE).
//!
//! The 2026-10-29 alpha keyed its MACs with the KEM step's secret alone; that
//! derivation stays in rsky-pds for alpha clients.

use p256::SecretKey;

use crate::error::{Result, SpaceError};

/// A syncer's encapsulation: the key share to send, and the shared secret.
#[derive(Clone)]
pub struct Encapsulation {
    /// HPKE's `enc`, the syncer's ephemeral P-256 public key, as a `did:key`.
    pub key_share: String,
    pub shared_secret: [u8; 32],
}

/// Syncer side: a fresh ephemeral keypair, and the secret it shares with the
/// author's `#atproto_kem` key. Use a new one for every request.
pub fn encapsulate(author_kem_key: &str) -> Result<Encapsulation> {
    let _ = author_kem_key;
    Err(SpaceError::Crypto("not implemented".to_string()))
}

/// Repo host side: the secret a syncer's `key_share` shares with the author's
/// KEM private key.
pub fn decapsulate(author_kem_key: &SecretKey, key_share: &str) -> Result<[u8; 32]> {
    let _ = (author_kem_key, key_share);
    Err(SpaceError::Crypto("not implemented".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn did_key(key: &SecretKey) -> String {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        rsky_crypto::did::format_did_key(
            rsky_crypto::constants::P256_JWT_ALG.to_string(),
            key.public_key().to_encoded_point(true).as_bytes().to_vec(),
        )
        .unwrap()
    }

    fn author() -> SecretKey {
        SecretKey::from_slice(&[0x11; 32]).unwrap()
    }

    /// The keys are the export-only DHKEM(P-256, HKDF-SHA256) entry of the
    /// HPKE test vectors (the syncer's key share is `enc`, the author's KEM key
    /// `skRm`); the secret is the reference's (`kem.test.ts`), computed with
    /// Go's crypto/hpke under `info` "atproto-mac" and an empty exporter
    /// context.
    #[test]
    #[ignore = "beta: HPKE secret export is not implemented yet"]
    fn matches_hpke_secret_export() {
        let enc = hex::decode(
            "04d804370b7e24b94749eb1dc8df6d4d4a5d75f9effad01739ebcad5c54a40d57aaa8b4190fc124dbde2e4f1e1d1b012a3bc4038157dc29b55533a932306d8d38d",
        )
        .unwrap();
        let sk_rm = SecretKey::from_slice(
            &hex::decode("62c3868357a464f8461d03aa0182c7cebcde841036aea7230ddc7339f1088346")
                .unwrap(),
        )
        .unwrap();
        let key_share = {
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let point = p256::PublicKey::from_sec1_bytes(&enc).unwrap();
            rsky_crypto::did::format_did_key(
                rsky_crypto::constants::P256_JWT_ALG.to_string(),
                point.to_encoded_point(true).as_bytes().to_vec(),
            )
            .unwrap()
        };
        assert_eq!(
            hex::encode(decapsulate(&sk_rm, &key_share).unwrap()),
            "2060e0558d1b34c10086bc137f849bb79ba59fcdc30544418e35c9cd301f0d0d"
        );
    }

    #[test]
    #[ignore = "beta: HPKE secret export is not implemented yet"]
    fn the_author_decapsulates_the_syncers_secret() {
        let author = author();
        let sent = encapsulate(&did_key(&author)).unwrap();
        assert_eq!(
            decapsulate(&author, &sent.key_share).unwrap(),
            sent.shared_secret
        );
        let other = SecretKey::from_slice(&[0x22; 32]).unwrap();
        assert_ne!(
            decapsulate(&other, &sent.key_share).unwrap(),
            sent.shared_secret
        );
    }

    #[test]
    #[ignore = "beta: HPKE secret export is not implemented yet"]
    fn each_encapsulation_has_a_fresh_key_share() {
        let key = did_key(&author());
        let (a, b) = (encapsulate(&key).unwrap(), encapsulate(&key).unwrap());
        assert_ne!(a.key_share, b.key_share);
        assert_ne!(a.shared_secret, b.shared_secret);
    }

    /// Only P-256 did:keys are KEM keys; a secp256k1 one, or no did:key at
    /// all, is refused on either side.
    #[test]
    fn keys_that_are_not_p256_are_refused() {
        let k256 = "did:key:zQ3shZ32Wx1boR2waY3izFhQhFW7RRj7i5qex1joXY8dEP2Sc";
        assert!(encapsulate(k256).is_err());
        assert!(decapsulate(&author(), k256).is_err());
        assert!(decapsulate(&author(), "did:key:nope").is_err());
    }
}
