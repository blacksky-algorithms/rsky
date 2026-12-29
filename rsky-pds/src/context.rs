use crate::account_manager::helpers::auth::ServiceJwtParams;
use crate::actor_store::ActorStore;
use crate::xrpc_server::auth::create_service_auth_headers;
use anyhow::Result;
use reqwest::header::HeaderMap;
use secp256k1::{Keypair, Secp256k1, SecretKey};
use std::env;
use std::sync::LazyLock;

pub static PDS_REPO_SIGNING_KEYPAIR: LazyLock<Keypair> = LazyLock::new(|| {
    let secp = Secp256k1::new();
    let private_key = env::var("PDS_REPO_SIGNING_KEY_K256_PRIVATE_KEY_HEX").unwrap();
    let secret_key = SecretKey::from_slice(&hex::decode(private_key.as_bytes()).unwrap()).unwrap();
    Keypair::from_secret_key(&secp, &secret_key)
});

fn resolve_service_signing_keypair(
    override_hex: Option<&str>,
    fallback: impl FnOnce() -> Keypair,
) -> Keypair {
    match override_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(private_key) => {
            let secp = Secp256k1::new();
            let secret_key =
                SecretKey::from_slice(&hex::decode(private_key.as_bytes()).unwrap()).unwrap();
            Keypair::from_secret_key(&secp, &secret_key)
        }
        None => fallback(),
    }
}

pub static PDS_SERVICE_SIGNING_KEYPAIR: LazyLock<Keypair> = LazyLock::new(|| {
    let raw = env::var("PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX").ok();
    resolve_service_signing_keypair(raw.as_deref(), || *PDS_REPO_SIGNING_KEYPAIR)
});

pub async fn service_auth_headers(
    actor_store: &ActorStore,
    did: &str,
    aud: &str,
    lxm: &str,
) -> Result<HeaderMap> {
    let keypair = actor_store.keypair(did).await?;
    create_service_auth_headers(
        ServiceJwtParams {
            iss: did.to_owned(),
            aud: aud.to_owned(),
            exp: None,
            lxm: Some(lxm.to_owned()),
            jti: None,
        },
        &keypair,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_signing_keypair_uses_override_or_falls_back() {
        let secp = Secp256k1::new();
        let fallback_kp =
            Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[1u8; 32]).unwrap());
        let override_hex = "22".repeat(32);
        let expected_override =
            Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x22u8; 32]).unwrap());

        assert_eq!(
            resolve_service_signing_keypair(Some(&override_hex), || fallback_kp),
            expected_override
        );
        assert_eq!(
            resolve_service_signing_keypair(Some("   "), || fallback_kp),
            fallback_kp
        );
        assert_eq!(
            resolve_service_signing_keypair(None, || fallback_kp),
            fallback_kp
        );
    }
}
