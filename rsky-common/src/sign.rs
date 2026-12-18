use anyhow::Result;
use indexmap::IndexMap;
use secp256k1::ecdsa::Signature;
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use serde::Serialize;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignError {
    #[error("DAG-CBOR encoding failed: {0}")]
    CborEncode(String),
    #[error("invalid digest length")]
    InvalidDigest,
    #[error("invalid signature bytes")]
    InvalidSignature,
    #[error("invalid signing key")]
    InvalidKey,
}

pub fn canonical_dag_cbor_encode<T: Serialize>(obj: &T) -> std::result::Result<Vec<u8>, SignError> {
    serde_ipld_dagcbor::to_vec(obj).map_err(|e| SignError::CborEncode(e.to_string()))
}

pub fn sign_dag_cbor<T: Serialize>(
    obj: &T,
    key: &SecretKey,
) -> std::result::Result<[u8; 64], SignError> {
    let unsigned_bytes = canonical_dag_cbor_encode(obj)?;
    sign_sha256_bytes(&unsigned_bytes, key)
}

pub fn sign_sha256_bytes(
    bytes: &[u8],
    key: &SecretKey,
) -> std::result::Result<[u8; 64], SignError> {
    let hash = Sha256::digest(bytes);
    let message =
        Message::from_digest_slice(hash.as_ref()).map_err(|_| SignError::InvalidDigest)?;
    let mut sig = key.sign_ecdsa(message);
    sig.normalize_s();
    Ok(sig.serialize_compact())
}

pub fn verify_dag_cbor<T: Serialize>(
    obj: &T,
    sig_bytes: &[u8],
    pubkey: &PublicKey,
) -> std::result::Result<bool, SignError> {
    let unsigned_bytes = canonical_dag_cbor_encode(obj)?;
    verify_dag_cbor_bytes(&unsigned_bytes, sig_bytes, pubkey)
}

pub fn verify_dag_cbor_bytes(
    unsigned_bytes: &[u8],
    sig_bytes: &[u8],
    pubkey: &PublicKey,
) -> std::result::Result<bool, SignError> {
    let sig = Signature::from_compact(sig_bytes).map_err(|_| SignError::InvalidSignature)?;
    let mut normalized = sig;
    normalized.normalize_s();
    // ATProto labels require low-S canonical ECDSA signatures.
    if normalized != sig {
        return Ok(false);
    }
    let hash = Sha256::digest(unsigned_bytes);
    let message =
        Message::from_digest_slice(hash.as_ref()).map_err(|_| SignError::InvalidDigest)?;
    let secp = Secp256k1::verification_only();
    Ok(secp.verify_ecdsa(&message, &sig, pubkey).is_ok())
}

pub fn secret_key_from_hex(hex_str: &str) -> std::result::Result<SecretKey, SignError> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 || !trimmed.is_ascii() {
        return Err(SignError::InvalidKey);
    }
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        let pair = &trimmed[i * 2..i * 2 + 2];
        bytes[i] = u8::from_str_radix(pair, 16).map_err(|_| SignError::InvalidKey)?;
    }
    SecretKey::from_slice(&bytes).map_err(|_| SignError::InvalidKey)
}

pub fn public_key_from_secret(key: &SecretKey) -> PublicKey {
    let secp = Secp256k1::new();
    PublicKey::from_secret_key(&secp, key)
}

pub fn atproto_sign<T: Serialize>(obj: &T, key: &SecretKey) -> Result<[u8; 64]> {
    // Encode object to json before dag-cbor because serde_ipld_dagcbor doesn't properly
    // sort by keys
    let json = serde_json::to_string(obj).unwrap();
    // Deserialize to IndexMap with preserve key order enabled. serde_ipld_dagcbor does not sort nested
    // objects properly by keys
    let map_unsigned: IndexMap<String, JsonValue> = serde_json::from_str(&json).unwrap();
    let unsigned_bytes = serde_ipld_dagcbor::to_vec(&map_unsigned).unwrap();
    // Hash dag_cbor to sha256
    let hash = Sha256::digest(&*unsigned_bytes);
    // Sign sha256 hash using private key
    let message = Message::from_digest_slice(hash.as_ref()).unwrap();
    let mut sig = key.sign_ecdsa(message);
    // Convert to low-s
    sig.normalize_s();
    // ASN.1 encoded per decode_dss_signature
    let normalized_compact_sig = sig.serialize_compact();
    Ok(normalized_compact_sig)
}

pub fn sign_without_indexmap<T: Serialize>(obj: &T, key: &SecretKey) -> Result<[u8; 64]> {
    let unsigned_bytes = serde_ipld_dagcbor::to_vec(&obj)?;
    // Hash dag_cbor to sha256
    let hash = Sha256::digest(&*unsigned_bytes);
    // Sign sha256 hash using private key
    let message = Message::from_digest_slice(hash.as_ref())?;
    let mut sig = key.sign_ecdsa(message);
    // Convert to low-s
    sig.normalize_s();
    // ASN.1 encoded per decode_dss_signature
    let normalized_compact_sig = sig.serialize_compact();
    Ok(normalized_compact_sig)
}
