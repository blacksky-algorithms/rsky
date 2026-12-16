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

use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;

use crate::error::{Result, SpaceError};

/// A fixed label tying the secret to this protocol.
const HPKE_INFO: &[u8] = b"atproto-mac";
const HPKE_VERSION: &[u8] = b"HPKE-v1";
/// DHKEM(P-256, HKDF-SHA256).
const KEM_ID: &[u8] = &[b'K', b'E', b'M', 0x00, 0x10];
/// The KEM, HKDF-SHA256 (0x0001) and the Export-only AEAD (0xffff).
const SUITE_ID: &[u8] = &[b'H', b'P', b'K', b'E', 0x00, 0x10, 0x00, 0x01, 0xff, 0xff];
const MODE_BASE: u8 = 0x00;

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
    let author = p256_key(author_kem_key)?;
    let ephemeral = SecretKey::random(&mut rand::rngs::OsRng);
    let dh = diffie_hellman(ephemeral.to_nonzero_scalar(), author.as_affine());
    let enc = ephemeral.public_key();
    Ok(Encapsulation {
        key_share: p256_did_key(&enc)?,
        shared_secret: shared_secret(dh.raw_secret_bytes(), &enc, &author)?,
    })
}

/// Repo host side: the secret a syncer's `key_share` shares with the author's
/// KEM private key.
pub fn decapsulate(author_kem_key: &SecretKey, key_share: &str) -> Result<[u8; 32]> {
    let enc = p256_key(key_share)?;
    let dh = diffie_hellman(author_kem_key.to_nonzero_scalar(), enc.as_affine());
    shared_secret(dh.raw_secret_bytes(), &enc, &author_kem_key.public_key())
}

/// HPKE's SetupBaseS/SetupBaseR and an export with an empty exporter context,
/// from the ECDH result `dh`. Public keys enter uncompressed, as HPKE encodes
/// them, though `did:key` carries them compressed.
fn shared_secret(dh: &[u8], enc: &PublicKey, author: &PublicKey) -> Result<[u8; 32]> {
    let kem_context = [
        enc.to_encoded_point(false).as_bytes(),
        author.to_encoded_point(false).as_bytes(),
    ]
    .concat();
    let eae_prk = labeled_extract(KEM_ID, b"", b"eae_prk", dh);
    let kem_secret = labeled_expand(KEM_ID, &eae_prk, b"shared_secret", &kem_context)?;

    let psk_id_hash = labeled_extract(SUITE_ID, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(SUITE_ID, b"", b"info_hash", HPKE_INFO);
    let context = [&[MODE_BASE][..], &psk_id_hash, &info_hash].concat();
    let secret = labeled_extract(SUITE_ID, &kem_secret, b"secret", b"");
    let exporter_secret = labeled_expand(SUITE_ID, &secret, b"exp", &context)?;
    labeled_expand(SUITE_ID, &exporter_secret, b"sec", b"")
}

/// `LabeledExtract(id, salt, label, ikm)`: HKDF-Extract over
/// `"HPKE-v1" || id || label || ikm`.
fn labeled_extract(id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let labeled_ikm = [HPKE_VERSION, id, label, ikm].concat();
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &labeled_ikm);
    prk.into()
}

/// `LabeledExpand(id, prk, label, info, 32)`: HKDF-Expand with info
/// `uint16be(32) || "HPKE-v1" || id || label || info`.
fn labeled_expand(id: &[u8], prk: &[u8], label: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let labeled_info = [&32u16.to_be_bytes()[..], HPKE_VERSION, id, label, info].concat();
    let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| SpaceError::Hkdf)?;
    let mut out = [0u8; 32];
    hkdf.expand(&labeled_info, &mut out)
        .map_err(|_| SpaceError::Hkdf)?;
    Ok(out)
}

/// A P-256 `did:key` as a public key. Any other key is refused.
pub fn p256_key(did_key: &str) -> Result<PublicKey> {
    let parsed = rsky_crypto::did::parse_did_key(&did_key.to_string())
        .map_err(|_| SpaceError::Crypto("invalid KEM key".to_string()))?;
    if parsed.jwt_alg != rsky_crypto::constants::P256_JWT_ALG {
        return Err(SpaceError::Crypto(
            "KEM key must be a P-256 did:key".to_string(),
        ));
    }
    PublicKey::from_sec1_bytes(&parsed.key_bytes)
        .map_err(|_| SpaceError::Crypto("invalid KEM key".to_string()))
}

/// A P-256 public key as a `did:key`.
pub fn p256_did_key(key: &PublicKey) -> Result<String> {
    rsky_crypto::did::format_did_key(
        rsky_crypto::constants::P256_JWT_ALG.to_string(),
        key.to_encoded_point(true).as_bytes().to_vec(),
    )
    .map_err(|error| SpaceError::Crypto(error.to_string()))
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
