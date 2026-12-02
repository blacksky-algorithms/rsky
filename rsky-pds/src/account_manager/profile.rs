//! What an account's own profile record says about how to show it.

use crate::actor_store::blobstore::unavailable;
use crate::actor_store::ActorStore;
use crate::image::url::ImageUrlBuilder;
use anyhow::Result;
use rsky_lexicon::com::atproto::repo::Blob;
use serde::Deserialize;

/// A display name and an avatar URL, as far as the profile gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Shown {
    pub name: Option<String>,
    pub picture: Option<String>,
}

// Each field is read on its own, so one the record got wrong does not hide the other.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NameOf {
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct AvatarOf {
    avatar: Option<Blob>,
}

#[derive(Clone)]
pub struct Profiles {
    actor_store: ActorStore,
    images: ImageUrlBuilder,
}

impl Profiles {
    pub fn new(actor_store: ActorStore, images: ImageUrlBuilder) -> Self {
        Profiles {
            actor_store,
            images,
        }
    }

    /// A profile that cannot be read is no reason to fail whoever asked for the account.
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
        let name = serde_ipld_dagcbor::from_slice::<NameOf>(&content);
        let avatar = serde_ipld_dagcbor::from_slice::<AvatarOf>(&content);
        // A blob written before blob refs existed names its content by `cid`.
        let avatar = avatar.ok().and_then(|profile| profile.avatar);
        let cid = avatar.and_then(|blob| blob.r#ref.map(|cid| cid.to_string()).or(blob.cid));
        Ok(Shown {
            name: name.ok().and_then(|profile| profile.display_name),
            picture: cid.map(|cid| self.images.build("avatar", did, &cid)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ActorStoreConfig;
    use rusqlite::params;
    use secp256k1::{Keypair, Secp256k1, SecretKey};
    use serde_json::json;

    const DID: &str = "did:plc:profileaaaaaaaaaaaaaaaaa";
    const LEGACY_CID: &str = "bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4";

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

    fn profiles(actor_store: ActorStore) -> Profiles {
        let images = ImageUrlBuilder {
            pds_hostname: "pds.test".to_owned(),
            cdn_url_pattern: None,
        };
        Profiles::new(actor_store, images)
    }

    async fn account(actor_store: &ActorStore) {
        let secret = SecretKey::from_slice(&[0x51; 32]).unwrap();
        let keypair = Keypair::from_secret_key(&Secp256k1::new(), &secret);
        actor_store.create(DID, &keypair).await.unwrap();
    }

    /// Stores `record` as the account's profile, as the bytes a repository holds.
    async fn put_profile(actor_store: &ActorStore, record: serde_json::Value) {
        let content = serde_ipld_dagcbor::to_vec(&record).unwrap();
        let db = actor_store.write_db(DID).await.unwrap();
        db.run(move |conn| {
            conn.execute("DELETE FROM record", [])?;
            conn.execute("DELETE FROM repo_block", [])?;
            conn.execute(
                "INSERT INTO repo_block (cid, \"repoRev\", size, content) VALUES ('cid', 'rev', ?1, ?2)",
                params![content.len() as i64, content],
            )?;
            conn.execute(
                "INSERT INTO record (uri, cid, collection, rkey, \"repoRev\", \"indexedAt\") \
                 VALUES ('at://x/app.bsky.actor.profile/self', 'cid', 'app.bsky.actor.profile', 'self', 'rev', 'now')",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn an_account_without_a_profile_is_shown_plainly() {
        let dir = tempfile::tempdir().unwrap();
        let actor_store = store(dir.path()).await;
        let shown = profiles(actor_store.clone());
        assert_eq!(shown.shown(DID).await, Shown::default());

        account(&actor_store).await;
        assert_eq!(shown.shown(DID).await, Shown::default());

        // A store that cannot be read does not fail the lookup either.
        let location = actor_store.get_location(DID).unwrap().db_location;
        std::fs::write(location, b"not a database").unwrap();
        let unread = profiles(store(dir.path()).await);
        assert_eq!(unread.shown(DID).await, Shown::default());
    }

    #[tokio::test]
    async fn a_legacy_avatar_and_a_partly_unreadable_profile_are_still_shown() {
        let dir = tempfile::tempdir().unwrap();
        let actor_store = store(dir.path()).await;
        account(&actor_store).await;
        let shown = profiles(actor_store.clone());

        put_profile(
            &actor_store,
            json!({
                "$type": "app.bsky.actor.profile",
                "displayName": "Alice",
                "avatar": { "cid": LEGACY_CID, "mimeType": "image/jpeg" },
                "labels": { "$type": "com.example.unknown", "values": 7 },
            }),
        )
        .await;
        let avatar =
            format!("https://pds.test/xrpc/com.atproto.sync.getBlob?did={DID}&cid={LEGACY_CID}");
        assert_eq!(
            shown.shown(DID).await,
            Shown {
                name: Some("Alice".to_owned()),
                picture: Some(avatar),
            }
        );

        // An avatar that is not a blob leaves the name, and a name that is not text the avatar.
        put_profile(&actor_store, json!({ "displayName": "Alice", "avatar": 7 })).await;
        let named = shown.shown(DID).await;
        assert_eq!(
            (named.name.as_deref(), named.picture),
            (Some("Alice"), None)
        );
        let avatar = json!({ "cid": LEGACY_CID, "mimeType": "image/jpeg" });
        put_profile(&actor_store, json!({ "displayName": 7, "avatar": avatar })).await;
        let pictured = shown.shown(DID).await;
        assert!(pictured.name.is_none() && pictured.picture.is_some());
    }
}
