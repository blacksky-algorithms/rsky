use anyhow::{bail, Result};
use lexicon_cid::Cid;
use multihash::Multihash;
use serde::Serialize;
use sha2::{Digest, Sha256};

const SHA2_256: u64 = 0x12;
const DAGCBORCODEC: u64 = 0x71;
const RAWCODEC: u64 = 0x55;

/// The longest a CID string is in atproto. Some bases take time in the square
/// of their length to decode, so a longer string is refused unread.
pub const MAX_CID_LENGTH: usize = 256;

/// Parse a CID that came from a request or a record.
pub fn parse_cid(cid: &str) -> Result<Cid> {
    if cid.len() > MAX_CID_LENGTH {
        bail!("CID is too long: {} characters", cid.len());
    }
    Ok(Cid::try_from(cid)?)
}

pub fn cid_for_cbor<T: Serialize>(data: &T) -> Result<Cid> {
    let bytes = crate::struct_to_cbor(data)?;
    let mut sha = Sha256::new();
    sha.update(&bytes);
    let hash = sha.finalize();
    let cid = Cid::new_v1(
        DAGCBORCODEC,
        Multihash::<64>::wrap(SHA2_256, hash.as_slice())?,
    );
    Ok(cid)
}

pub fn sha256_to_cid(hash: Vec<u8>) -> Cid {
    let cid = Cid::new_v1(
        RAWCODEC,
        Multihash::<64>::wrap(SHA2_256, hash.as_slice()).unwrap(),
    );
    cid
}

pub fn verify_cid_sha256(cid_str: &str, bytes: &[u8]) -> Result<()> {
    let cid = parse_cid(cid_str)?;
    let hash = cid.hash();
    if hash.code() != SHA2_256 || hash.digest().len() != 32 {
        bail!("unsupported CID multihash");
    }
    let actual = Sha256::digest(bytes);
    if actual.as_slice() != hash.digest() {
        bail!("CID digest mismatch");
    }
    Ok(())
}

pub fn verify_raw_cid_sha256(cid_str: &str, bytes: &[u8]) -> Result<()> {
    let cid = parse_cid(cid_str)?;
    if cid.codec() != RAWCODEC {
        bail!("unsupported CID codec");
    }
    let hash = cid.hash();
    if hash.code() != SHA2_256 || hash.digest().len() != 32 {
        bail!("unsupported CID multihash");
    }
    let actual = Sha256::digest(bytes);
    if actual.as_slice() != hash.digest() {
        bail!("CID digest mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_to_cid_uses_raw_codec() {
        let hash = Sha256::digest(b"").to_vec();
        let cid = sha256_to_cid(hash);
        assert_eq!(cid.codec(), 0x55);
        // CIDv1 raw sha2-256 of empty input
        assert_eq!(
            cid.to_string(),
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
        );
    }

    #[test]
    fn parse_cid_reads_a_cid_and_refuses_a_string_longer_than_one() {
        let cid = sha256_to_cid(Sha256::digest(b"").to_vec());
        assert_eq!(parse_cid(&cid.to_string()).unwrap(), cid);
        assert!(parse_cid("not a cid").is_err());

        let refusal = |length| parse_cid(&"b".repeat(length)).unwrap_err().to_string();
        assert!(!refusal(MAX_CID_LENGTH).contains("too long"));
        assert!(refusal(MAX_CID_LENGTH + 1).contains("too long"));
    }

    #[test]
    fn cid_for_cbor_uses_dag_cbor_codec() {
        let cid = cid_for_cbor(&serde_json::json!({"a": 1})).unwrap();
        assert_eq!(cid.codec(), 0x71);
    }

    #[test]
    fn verify_cid_sha256_checks_digest_and_multihash() {
        let raw_cid = sha256_to_cid(Sha256::digest(b"hello").to_vec()).to_string();
        assert!(verify_cid_sha256(&raw_cid, b"hello").is_ok());
        assert!(verify_cid_sha256(&raw_cid, b"tampered").is_err());

        let cbor_bytes = crate::struct_to_cbor(&serde_json::json!({"a": 1})).unwrap();
        let cbor_cid = cid_for_cbor(&serde_json::json!({"a": 1}))
            .unwrap()
            .to_string();
        assert!(verify_cid_sha256(&cbor_cid, &cbor_bytes).is_ok());
        assert!(verify_cid_sha256(&cbor_cid, b"other").is_err());

        assert!(verify_cid_sha256("not-a-cid", b"hello").is_err());

        let non_sha256 = Cid::new_v1(RAWCODEC, Multihash::<64>::wrap(0x13, &[0u8; 32]).unwrap());
        assert!(verify_cid_sha256(&non_sha256.to_string(), b"").is_err());

        assert!(verify_raw_cid_sha256(&raw_cid, b"hello").is_ok());
        assert!(verify_raw_cid_sha256(&cbor_cid, &cbor_bytes).is_err());
    }
}
