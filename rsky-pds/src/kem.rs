use anyhow::Result;
use rsky_crypto::constants::P256_JWT_ALG;
use rsky_crypto::did::format_did_key;
use serde::{Deserialize, Serialize};

/// The verification method id an account's KEM key is published under.
pub const KEM_KEY_ID: &str = "atproto_kem";

/// Why an account's KEM key is not published yet, and when publishing is tried again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KemRetry {
    pub reason: String,
    pub attempts: u32,
    /// Unix milliseconds.
    pub retry_at: u64,
}

/// The `did:key` of a KEM key's public half, as a DID document carries it.
pub fn kem_did_key(key: &p256::SecretKey) -> Result<String> {
    format_did_key(
        P256_JWT_ALG.to_string(),
        key.public_key().to_sec1_bytes().to_vec(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actor_store::ActorStore;
    use secp256k1::{Keypair, Secp256k1};

    const DID: &str = "did:plc:kemkeyaaaaaaaaaaaaaaaaaa";

    fn signing_key(byte: u8) -> Keypair {
        let secret = secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
        Keypair::from_secret_key(&Secp256k1::new(), &secret)
    }

    async fn store() -> (tempfile::TempDir, ActorStore) {
        let dir = tempfile::tempdir().unwrap();
        let lifecycle =
            crate::lifecycle::LifecycleStore::open(dir.path().join("rsky/lifecycle.sqlite"))
                .await
                .unwrap();
        let store = ActorStore::new(
            &crate::config::ActorStoreConfig {
                directory: dir.path().join("actors").to_str().unwrap().to_string(),
                cache_size: 10,
            },
            crate::background::BackgroundQueue::default(),
            lifecycle,
        );
        (dir, store)
    }

    #[tokio::test]
    async fn the_kem_key_is_generated_once_and_kept() {
        let (_dir, store) = store().await;
        store.create(DID, &signing_key(0x44)).await.unwrap();
        assert!(store.kem_key(DID).await.unwrap().is_none());

        let first = store.ensure_kem_key(DID).await.unwrap();
        let second = store.ensure_kem_key(DID).await.unwrap();
        assert_eq!(first, second);
        assert_eq!(store.kem_key(DID).await.unwrap(), Some(first.clone()));

        let other = p256::SecretKey::from_slice(&[0x25u8; 32]).unwrap();
        assert_eq!(store.install_kem_key(DID, other).await.unwrap(), first);
        let stored = std::fs::read(store.get_location(DID).unwrap().kem_key_location).unwrap();
        assert_eq!(stored, first.to_bytes().to_vec());
    }

    #[tokio::test]
    async fn an_account_is_created_with_the_key_its_genesis_operation_names() {
        let (_dir, store) = store().await;
        let named = p256::SecretKey::from_slice(&[0x26u8; 32]).unwrap();
        store
            .create_with_kem_key(DID, &signing_key(0x45), Some(&named))
            .await
            .unwrap();
        assert_eq!(store.kem_key(DID).await.unwrap(), Some(named.clone()));
        let published = store.kem_published(DID).await.unwrap();
        assert_eq!(published, Some(kem_did_key(&named).unwrap()));

        let other_did = "did:plc:kemkeybbbbbbbbbbbbbbbbbb";
        store
            .create_with_kem_key(other_did, &signing_key(0x46), None)
            .await
            .unwrap();
        assert!(store.kem_key(other_did).await.unwrap().is_some());
        assert_eq!(store.kem_published(other_did).await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_stored_key_is_never_replaced_by_the_named_one() {
        let (_dir, store) = store().await;
        let location = store.get_location(DID).unwrap();
        std::fs::create_dir_all(&location.directory).unwrap();
        std::fs::write(&location.kem_key_location, [0x27u8; 32]).unwrap();
        let named = p256::SecretKey::from_slice(&[0x28u8; 32]).unwrap();
        let error = store
            .create_with_kem_key(DID, &signing_key(0x47), Some(&named))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("another KEM key is already stored for {DID}")
        );
    }

    #[tokio::test]
    async fn an_unreadable_key_or_record_is_an_error() {
        let (_dir, store) = store().await;
        store.create(DID, &signing_key(0x48)).await.unwrap();
        let location = store.get_location(DID).unwrap();

        std::fs::write(&location.kem_key_location, [1u8, 2, 3]).unwrap();
        assert!(store.kem_key(DID).await.is_err());
        std::fs::remove_file(&location.kem_key_location).unwrap();
        std::fs::create_dir(&location.kem_key_location).unwrap();
        assert!(store.kem_key(DID).await.is_err());
        assert!(store.ensure_kem_key(DID).await.is_err());

        std::fs::create_dir(&location.kem_published_location).unwrap();
        assert!(store.kem_published(DID).await.is_err());

        std::fs::write(&location.kem_retry_location, "not json").unwrap();
        assert!(store.kem_retry(DID).await.is_err());
        std::fs::remove_file(&location.kem_retry_location).unwrap();
        std::fs::create_dir(&location.kem_retry_location).unwrap();
        assert!(store.kem_retry(DID).await.is_err());
        std::fs::remove_dir(&location.kem_published_location).unwrap();
        assert!(store.set_kem_published(DID, "did:key:zKem").await.is_err());
    }

    #[tokio::test]
    async fn the_published_key_is_recorded() {
        let (_dir, store) = store().await;
        store.create(DID, &signing_key(0x49)).await.unwrap();
        assert_eq!(store.kem_published(DID).await.unwrap(), None);
        store.set_kem_published(DID, "did:key:zKem").await.unwrap();
        assert_eq!(
            store.kem_published(DID).await.unwrap().as_deref(),
            Some("did:key:zKem")
        );
    }

    #[tokio::test]
    async fn a_retry_is_recorded_until_the_key_is_published() {
        let (_dir, store) = store().await;
        store.create(DID, &signing_key(0x4a)).await.unwrap();
        assert_eq!(store.kem_retry(DID).await.unwrap(), None);
        let retry = KemRetry {
            reason: "failed".to_owned(),
            attempts: 2,
            retry_at: 1_800_000_000_000,
        };
        store.set_kem_retry(DID, &retry).await.unwrap();
        let location = store.get_location(DID).unwrap().kem_retry_location;
        assert_eq!(
            std::fs::read_to_string(location).unwrap(),
            r#"{"reason":"failed","attempts":2,"retryAt":1800000000000}"#
        );
        assert_eq!(store.kem_retry(DID).await.unwrap(), Some(retry));

        store.set_kem_published(DID, "did:key:zKem").await.unwrap();
        assert_eq!(store.kem_retry(DID).await.unwrap(), None);
    }

    #[test]
    fn kem_did_key_is_a_p256_did_key() {
        let key = p256::SecretKey::from_slice(&[0x24u8; 32]).unwrap();
        let did_key = kem_did_key(&key).unwrap();
        let parsed = rsky_crypto::did::parse_did_key(&did_key).unwrap();
        assert_eq!(parsed.jwt_alg, P256_JWT_ALG);
        assert_eq!(kem_did_key(&key).unwrap(), did_key);
    }
}
