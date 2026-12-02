//! How an account's own profile record says to show it on the pages.

use crate::actor_store::blobstore::unavailable;
use crate::actor_store::ActorStore;
use crate::read_after_write::util::nodejs_format;
use anyhow::Result;
use rsky_lexicon::app::bsky::actor::Profile;
use rsky_repo::types::Ids;

/// A display name and an avatar URL, each empty when the profile gives none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    pub name: String,
    pub picture: String,
}

#[derive(Clone)]
pub struct Profiles {
    actor_store: ActorStore,
    hostname: String,
    cdn_url_pattern: Option<String>,
}

impl Profiles {
    pub fn new(actor_store: ActorStore, hostname: String, cdn_url_pattern: Option<String>) -> Self {
        Profiles {
            actor_store,
            hostname,
            cdn_url_pattern,
        }
    }

    /// A profile that cannot be read is no reason to fail the page.
    pub async fn shown(&self, did: &str) -> Shown {
        self.read(did).await.unwrap_or_else(|error| {
            tracing::warn!(did, %error, "could not read the profile record");
            Shown::default()
        })
    }

    async fn read(&self, did: &str) -> Result<Shown> {
        if !self.actor_store.exists(did).await? {
            return Ok(Shown::default());
        }
        let reader = self.actor_store.read(did.to_owned(), unavailable()).await?;
        let Some(content) = reader.record.get_profile_record().await? else {
            return Ok(Shown::default());
        };
        let profile: Profile = serde_ipld_dagcbor::from_slice(&content)?;
        let avatar = profile.avatar.and_then(|avatar| avatar.r#ref);
        Ok(Shown {
            name: profile.display_name.unwrap_or_default(),
            picture: avatar.map_or_else(String::new, |cid| self.avatar_url(did, &cid.to_string())),
        })
    }

    /// The AppView's CDN when one is configured, otherwise the blob as this server serves it.
    fn avatar_url(&self, did: &str, cid: &str) -> String {
        match &self.cdn_url_pattern {
            Some(pattern) => nodejs_format(pattern, &[&"avatar", &did, &cid]),
            None => format!(
                "https://{}/xrpc/{}?did={did}&cid={cid}",
                self.hostname,
                Ids::ComAtprotoSyncGetBlob.as_str()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ActorStoreConfig;
    use secp256k1::{Keypair, Secp256k1, SecretKey};

    const DID: &str = "did:plc:profileaaaaaaaaaaaaaaaaa";

    async fn store(dir: &std::path::Path) -> ActorStore {
        let lifecycle = crate::lifecycle::LifecycleStore::open(dir.join("rsky/lifecycle.sqlite"))
            .await
            .unwrap();
        ActorStore::new(
            &ActorStoreConfig {
                directory: dir.join("actors").to_str().unwrap().to_string(),
                cache_size: 10,
            },
            crate::background::BackgroundQueue::default(),
            lifecycle,
        )
    }

    fn profiles(actor_store: ActorStore, cdn_url_pattern: Option<&str>) -> Profiles {
        let cdn_url_pattern = cdn_url_pattern.map(str::to_owned);
        Profiles::new(actor_store, "pds.test".to_owned(), cdn_url_pattern)
    }

    #[tokio::test]
    async fn an_account_without_a_profile_is_shown_plainly() {
        let dir = tempfile::tempdir().unwrap();
        let actor_store = store(dir.path()).await;
        let shown = profiles(actor_store.clone(), None);
        assert_eq!(shown.shown(DID).await, Shown::default());

        let secret = SecretKey::from_slice(&[0x51; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret);
        actor_store.create(DID, &keypair).await.unwrap();
        assert_eq!(shown.shown(DID).await, Shown::default());

        // A store that cannot be read does not fail the page either.
        let location = actor_store.get_location(DID).unwrap().db_location;
        std::fs::write(location, b"not a database").unwrap();
        let unread = profiles(store(dir.path()).await, None);
        assert_eq!(unread.shown(DID).await, Shown::default());
    }

    #[tokio::test]
    async fn the_avatar_comes_from_the_cdn_when_one_is_configured() {
        let dir = tempfile::tempdir().unwrap();
        let actor_store = store(dir.path()).await;
        let local = profiles(actor_store.clone(), None);
        assert_eq!(
            local.avatar_url(DID, "bafkreicid"),
            format!("https://pds.test/xrpc/com.atproto.sync.getBlob?did={DID}&cid=bafkreicid")
        );
        let cdn = profiles(
            actor_store,
            Some("https://cdn.test/img/{}/plain/{}/{}@jpeg"),
        );
        assert_eq!(
            cdn.avatar_url(DID, "bafkreicid"),
            format!("https://cdn.test/img/avatar/plain/{DID}/bafkreicid@jpeg")
        );
    }
}
