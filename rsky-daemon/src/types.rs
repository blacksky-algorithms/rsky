use crate::error::DaemonError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use lexicon_cid::Cid;
use rand::RngCore;
use rsky_space::star::{canonical_cbor_to_json, extract_blob_cids, Drisl};
use rsky_space::SpaceId;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

const NOTIFY_TOKEN_DOMAIN: &[u8] = b"atproto-space-notify-v1\0";
const MAX_NOTIFY_TOKEN_LEN: usize = 512;

macro_rules! validated_string {
    ($name:ident, $kind:literal, $validate:path) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            pub fn parse(value: impl Into<String>) -> Result<Self, DaemonError> {
                let s = value.into();
                $validate(&s).map_err(|_| DaemonError::InvalidSyntax {
                    kind: $kind,
                    value: s.clone(),
                })?;
                Ok(Self(s))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            #[must_use]
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = DaemonError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl FromStr for $name {
            type Err = DaemonError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

validated_string!(Did, "did", rsky_syntax::did::ensure_valid_did);
validated_string!(Nsid, "nsid", rsky_syntax::nsid::ensure_valid_nsid);
validated_string!(
    RecordKey,
    "record_key",
    rsky_syntax::record_key::ensure_valid_record_key
);
validated_string!(Tid, "tid", rsky_syntax::tid::ensure_valid_tid);

/// Redacted secret string (never printed in `Debug` or logs).
#[derive(Clone)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Opaque per-space notification token (0016 §Registering for notifications).
/// Redacted in `Debug` and compared in constant time.
#[derive(Clone)]
pub struct NotifyToken(String);

impl NotifyToken {
    /// Deterministic HMAC-SHA256 derivation over `"atproto-space-notify-v1\0" || space.space_ref()`.
    /// Panics if `secret` is empty.
    #[must_use]
    pub fn derive(secret: &[u8], space: &SpaceId) -> Self {
        assert!(
            !secret.is_empty(),
            "notify token HMAC secret must not be empty"
        );
        let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
        mac.update(NOTIFY_TOKEN_DOMAIN);
        mac.update(space.space_ref().as_bytes());
        let tag = mac.finalize().into_bytes();
        Self(URL_SAFE_NO_PAD.encode(tag))
    }

    /// Cryptographically random 32-byte token (fallback for standalone CLI).
    #[must_use]
    pub fn random() -> Self {
        let mut buf = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        Self(URL_SAFE_NO_PAD.encode(buf))
    }

    /// Wrap an existing token, enforcing the 0016 lexicon `1..=512` length bound.
    pub fn from_raw(value: impl Into<String>) -> Result<Self, DaemonError> {
        let s = value.into();
        if s.is_empty() || s.len() > MAX_NOTIFY_TOKEN_LEN {
            return Err(DaemonError::InvalidNotifyToken);
        }
        Ok(Self(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Constant-time check against a caller-supplied token.
    #[must_use]
    pub fn verify(&self, candidate: &str) -> bool {
        self.0.as_bytes().ct_eq(candidate.as_bytes()).into()
    }
}

impl PartialEq for NotifyToken {
    fn eq(&self, other: &Self) -> bool {
        self.verify(&other.0)
    }
}

impl Eq for NotifyToken {}

impl fmt::Debug for NotifyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NotifyToken([REDACTED])")
    }
}

/// An active 0016-beta space credential and its freshly generated P-256 binding key.
#[derive(Clone)]
pub struct SpaceCredential {
    pub jwt: SecretString,
    pub jti: String,
    pub iat: u64,
    pub exp: u64,
    pub signing_key: p256::ecdsa::SigningKey,
    pub credential_key: String,
}

impl SpaceCredential {
    /// Dynamic renewal point at 80% of the credential's actual lifetime
    /// (`exp - ceil((exp - iat) / 5)`), strictly before `exp` for any `ttl >= 1`.
    #[must_use]
    pub fn renew_at(&self) -> u64 {
        let ttl = self.exp.saturating_sub(self.iat);
        self.exp.saturating_sub(ttl.div_ceil(5))
    }
}

impl fmt::Debug for SpaceCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaceCredential")
            .field("jwt", &"[REDACTED]")
            .field("jti", &self.jti)
            .field("iat", &self.iat)
            .field("exp", &self.exp)
            .field("credential_key", &self.credential_key)
            .finish_non_exhaustive()
    }
}

/// Canonical DAG-CBOR record produced by both `listRepoOps` and `getRepo` STAR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalRecord {
    pub collection: Nsid,
    pub rkey: RecordKey,
    pub cid: Cid,
    pub cbor: Bytes,
}

impl CanonicalRecord {
    /// Decode the canonical DAG-CBOR bytes into ATProto JSON (`$link` + `$bytes`).
    pub fn decode_json(&self) -> Result<serde_json::Value, DaemonError> {
        Ok(canonical_cbor_to_json(&self.cbor)?)
    }

    /// Extract all blob CIDs referenced by this record, sorted and deduplicated.
    pub fn blob_cids(&self) -> Result<Vec<Cid>, DaemonError> {
        let drisl = Drisl::decode_all(&self.cbor)?;
        Ok(extract_blob_cids(&drisl))
    }
}

/// One verified operation from `listRepoOps`.
///
/// Per 0016 §Incremental sync, `listRepoOps` omits `value` on any `create` or
/// `update` superseded or deleted by a later op in the log; those are
/// represented as [`RecordOp::Superseded`] so `LtHash` folds them while the
/// store applies only the final live record state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordOp {
    Create(CanonicalRecord),
    Update {
        record: CanonicalRecord,
        prev_cid: Cid,
    },
    Superseded {
        collection: Nsid,
        rkey: RecordKey,
        cid: Cid,
        prev_cid: Option<Cid>,
    },
    Delete {
        collection: Nsid,
        rkey: RecordKey,
        prev_cid: Cid,
    },
}

/// Verified incremental delta from `listRepoOps` (MAC + LtHash already checked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRepoDelta {
    pub ops: Vec<RecordOp>,
    pub final_rev: Tid,
    pub final_data: [u8; 32],
}

/// Verified full-state repo snapshot from `getRepo` framed STAR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRepoSnapshot {
    pub records: Vec<CanonicalRecord>,
    pub rev: Tid,
    pub data: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriterStatus {
    Active,
    Takendown,
    Deactivated,
    Suspended,
    /// The writer's account moved to a PDS that has no repo for it. Records
    /// read before the move are kept.
    Missing,
    /// The space moved to a PDS that does not list this writer. Records read
    /// before the move are kept.
    Unlisted,
}

impl WriterStatus {
    /// The status of a writer whose repo cannot be read because of `err`.
    pub(crate) const fn of(err: &DaemonError) -> Self {
        match err {
            DaemonError::RepoTakendown => Self::Takendown,
            DaemonError::RepoDeactivated => Self::Deactivated,
            DaemonError::RepoMissing => Self::Missing,
            _ => Self::Suspended,
        }
    }
}

/// Persisted synchronization head for one writer repo in a space.
/// `rev` is `None` when a writer was recorded as unavailable before any revision was synced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoHead {
    pub rev: Option<Tid>,
    pub data: [u8; 32],
    pub lthash_state: [u8; 2048],
    pub status: WriterStatus,
    /// The PDS the repo was last read from, in a store that tracks it.
    pub host: Option<Url>,
}

/// Persisted space-level metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceMeta {
    pub space: SpaceId,
    pub space_rev: Option<Tid>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub authority_pds: Option<Url>,
    /// The PDS all writers were last listed from, in a store that tracks it.
    pub listed_pds: Option<Url>,
}

/// Push notification registration config passed to `authorizeSpaceSync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyConfig {
    pub endpoint: Url,
    pub token: NotifyToken,
}

/// Injectable clock for deterministic expiry, >72h offline resweep, and backoff tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Configuration for a single-space [`crate::SpaceSyncer`].
#[derive(Clone)]
pub struct SpaceSyncerConfig {
    pub space: SpaceId,
    pub notify: Option<NotifyConfig>,
    pub clock: Arc<dyn Clock>,
    /// The maximum age of the last full listing of writers before another is
    /// made. The first sweep is a full listing. Full listings repeat because
    /// a recreated space does not say who wrote to the one before it. When
    /// unset, a full listing is made only after three days without a sweep.
    pub relist_after: Option<chrono::Duration>,
    /// Whether a PDS that has no repo for a writer must also confirm it has
    /// the account before the repo counts as emptied. Also whether records
    /// missing at a PDS on its first read are kept.
    pub confirms_empty: bool,
}

impl SpaceSyncerConfig {
    pub fn new(space: SpaceId) -> Self {
        Self {
            space,
            notify: None,
            clock: Arc::new(SystemClock),
            relist_after: None,
            confirms_empty: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_space::car::cid_for_block;
    use rsky_space::star::json_to_canonical_cbor;

    #[test]
    fn validated_newtypes_accept_valid_and_reject_invalid_including_serde() {
        let did: Did = "did:plc:alice".parse().unwrap();
        assert_eq!(did.as_str(), "did:plc:alice");
        assert_eq!(did.as_ref(), "did:plc:alice");
        assert_eq!(did.to_string(), "did:plc:alice");
        let serialized = serde_json::to_string(&did).unwrap();
        assert_eq!(serialized, "\"did:plc:alice\"");
        let deserialized: Did = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized, did);
        assert!(serde_json::from_str::<Did>("\"not-a-did\"").is_err());
        assert_eq!(did.into_inner(), "did:plc:alice");
        assert!(Did::parse("not-a-did").is_err());

        let nsid = Nsid::parse("com.example.post").unwrap();
        assert_eq!(nsid.as_str(), "com.example.post");
        assert!(serde_json::from_str::<Nsid>("\"bad\"").is_err());

        let rkey = RecordKey::parse("3jzfcijpj2z2a").unwrap();
        assert_eq!(rkey.as_str(), "3jzfcijpj2z2a");
        assert!(serde_json::from_str::<RecordKey>("\"..\" ").is_err());

        let tid = Tid::parse("3jzfcijpj2z2a").unwrap();
        assert_eq!(tid.as_str(), "3jzfcijpj2z2a");
        assert!(serde_json::from_str::<Tid>("\"short\"").is_err());
    }

    #[test]
    fn secret_string_and_notify_token_are_redacted_and_deterministic() {
        let s1 = SecretString::from("super-secret".to_string());
        let s2 = SecretString::new("super-secret");
        assert_eq!(s1, s2);
        assert_eq!(s1.as_str(), "super-secret");
        assert_eq!(format!("{s1:?}"), "[REDACTED]");

        let space_a = SpaceId::parse("at:space/did:plc:auth/com.example.f/a").unwrap();
        let space_b = SpaceId::parse("at:space/did:plc:auth/com.example.f/b").unwrap();
        let tok_a1 = NotifyToken::derive(b"shared-key", &space_a);
        let tok_a2 = NotifyToken::derive(b"shared-key", &space_a);
        let tok_b = NotifyToken::derive(b"shared-key", &space_b);
        assert_eq!(tok_a1, tok_a2);
        assert_ne!(tok_a1, tok_b);
        assert!(tok_a1.verify(tok_a2.as_str()));
        assert!(!tok_a1.verify("wrong"));
        assert_eq!(format!("{tok_a1:?}"), "NotifyToken([REDACTED])");

        let r1 = NotifyToken::random();
        let r2 = NotifyToken::random();
        assert_ne!(r1, r2);
        assert_eq!(NotifyToken::from_raw(r1.as_str()).unwrap(), r1);
        assert!(NotifyToken::from_raw("").is_err());
        assert!(NotifyToken::from_raw("a".repeat(513)).is_err());
    }

    #[test]
    fn credential_redacts_jwt_and_computes_80_percent_renewal() {
        let (key, did_key) = rsky_space::generate_credential_key();
        let cred = SpaceCredential {
            jwt: SecretString::new("hdr.pay.sig"),
            jti: "jti-1".into(),
            iat: 1_000,
            exp: 1_600,
            signing_key: key.clone(),
            credential_key: did_key.clone(),
        };
        assert_eq!(cred.renew_at(), 1_480);
        let short = SpaceCredential {
            jwt: SecretString::new("hdr.pay.sig"),
            jti: "jti-2".into(),
            iat: 1_000,
            exp: 1_003,
            signing_key: key,
            credential_key: did_key,
        };
        assert!(short.renew_at() < short.exp);
        let dbg = format!("{cred:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("hdr.pay.sig"));
    }

    #[test]
    fn canonical_record_decodes_json_and_extracts_blobs() {
        let blob_cid = "bafkreibme22gw2h7y2h7tg2fhqotaqjucnbc24deqo72b6mkl2egezxhvy";
        let val = serde_json::json!({
            "$type": "com.example.post",
            "text": "hi",
            "img": {
                "$type": "blob",
                "ref": {"$link": blob_cid},
                "mimeType": "image/jpeg",
                "size": 42
            }
        });
        let cbor = Bytes::from(json_to_canonical_cbor(&val).unwrap());
        let cid = cid_for_block(0x71, &cbor);
        let rec = CanonicalRecord {
            collection: Nsid::parse("com.example.post").unwrap(),
            rkey: RecordKey::parse("3jzfcijpj2z2a").unwrap(),
            cid,
            cbor,
        };
        assert_eq!(rec.decode_json().unwrap()["text"], "hi");
        assert_eq!(
            rec.blob_cids()
                .unwrap()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec![blob_cid]
        );
    }

    #[test]
    fn config_and_system_clock() {
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let cfg = SpaceSyncerConfig::new(space.clone());
        assert_eq!(cfg.space, space);
        assert!(cfg.notify.is_none());
        assert!(cfg.clock.now().timestamp() > 0);
    }

    #[test]
    #[should_panic(expected = "notify token HMAC secret must not be empty")]
    fn notify_token_derive_rejects_empty_secret() {
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let _ = NotifyToken::derive(b"", &space);
    }
}
