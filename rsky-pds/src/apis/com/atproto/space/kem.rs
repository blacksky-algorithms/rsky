//! The account's `#atproto_kem` key (proposal §KEM key), as the MACs on
//! space answers use it.
//!
//! An account this server creates a `did:plc` for has the key from its
//! genesis operation. One from before KEM keys, or one that brought its own
//! DID, gets it published by the operator-run publisher
//! (`spaces_migration`, `PDS_SPACES_MIGRATION`), which also sequences
//! `#identity`; using spaces does not publish it.

use crate::actor_store::ActorStore;
use crate::space_mac::{KemKeyProvider, MacError};

/// KEM private keys from the actor store, for MACing space answers.
pub struct ActorKemKeys<'a>(pub &'a ActorStore);

#[async_trait::async_trait]
impl KemKeyProvider for ActorKemKeys<'_> {
    async fn get_kem_key(&self, author_did: &str) -> Result<[u8; 32], MacError> {
        match self.0.kem_key(author_did).await {
            Ok(Some(key)) => Ok(key.to_bytes().into()),
            Ok(None) => Err(MacError::KemKeyNotAvailable),
            Err(error) => {
                tracing::warn!(%error, did = author_did, "could not read a KEM key");
                Err(MacError::KemKeyNotAvailable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Keypair, Secp256k1};

    fn keypair(byte: u8) -> Keypair {
        let secret = secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
        Keypair::from_secret_key(&Secp256k1::new(), &secret)
    }

    async fn store_with_actor(did: &str) -> (tempfile::TempDir, ActorStore) {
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
        store.create(did, &keypair(0x44)).await.unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn the_kem_key_is_generated_once_and_kept() {
        let did = "did:plc:kemkeyaaaaaaaaaaaaaaaaaa";
        let (_dir, store) = store_with_actor(did).await;
        assert!(store.kem_key(did).await.unwrap().is_none());
        let first = store.ensure_kem_key(did).await.unwrap();
        let second = store.ensure_kem_key(did).await.unwrap();
        assert_eq!(first.to_bytes(), second.to_bytes());
        assert_eq!(
            store.kem_key(did).await.unwrap().unwrap().to_bytes(),
            first.to_bytes()
        );
        let provided = ActorKemKeys(&store).get_kem_key(did).await.unwrap();
        assert_eq!(provided, <[u8; 32]>::from(first.to_bytes()));
    }

    #[tokio::test]
    async fn a_missing_kem_key_is_not_available_for_macs() {
        let did = "did:plc:kemkeybbbbbbbbbbbbbbbbbb";
        let (_dir, store) = store_with_actor(did).await;
        assert!(matches!(
            ActorKemKeys(&store).get_kem_key(did).await,
            Err(MacError::KemKeyNotAvailable)
        ));
    }
}
