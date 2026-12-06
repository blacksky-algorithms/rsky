use crate::db::migrator::{migrate_to_latest, Migration, MigrationSet};
use crate::db::sqlite::Db;
use anyhow::Result;
use rusqlite::{params, OptionalExtension};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MIGRATIONS: &[Migration] = &[Migration {
    name: "001",
    sql: "CREATE TABLE unacknowledged_rotation (\
            \"tokenId\" TEXT PRIMARY KEY, \
            \"previousRefreshToken\" TEXT NOT NULL\
          );",
}];

const MIGRATION_SET: MigrationSet = MigrationSet {
    shared: &[],
    local: MIGRATIONS,
    legacy: None,
};

#[derive(Clone, Debug)]
pub struct OAuthGraceDb {
    db: Db,
    pending: Arc<Mutex<HashSet<String>>>,
}

impl OAuthGraceDb {
    pub async fn initialize(
        location: impl AsRef<Path>,
        account_db: &Db,
        read_only: bool,
        refresh_grace: bool,
        max_age: Duration,
    ) -> Result<Option<Self>> {
        if read_only {
            return Ok(None);
        }
        if !refresh_grace || max_age.is_zero() {
            Self::clear_if_exists(location).await?;
            return Ok(None);
        }
        let grace = Self::open(location).await?;
        grace.prune_stale(account_db, max_age).await?;
        Ok(Some(grace))
    }

    pub async fn clear_if_exists(location: impl AsRef<Path>) -> Result<()> {
        let path = location.as_ref();
        if !path.exists() {
            return Ok(());
        }
        let db = Db::open(path)?;
        migrate_to_latest(&db, MIGRATION_SET).await?;
        db.run(|conn| {
            conn.execute("DELETE FROM unacknowledged_rotation", [])?;
            Ok(())
        })
        .await
    }

    pub async fn open(location: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = location
            .as_ref()
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let db = Db::open(location)?;
        migrate_to_latest(&db, MIGRATION_SET).await?;
        let token_ids: HashSet<String> = db
            .run(|conn| {
                let mut stmt = conn.prepare("SELECT \"tokenId\" FROM unacknowledged_rotation")?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<HashSet<String>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await?;
        Ok(Self {
            db,
            pending: Arc::new(Mutex::new(token_ids)),
        })
    }

    pub async fn stage_rotation(
        &self,
        new_token_id: &str,
        previous_refresh_token: &str,
    ) -> Result<()> {
        let new_id = new_token_id.to_string();
        let previous = previous_refresh_token.to_string();
        let pending = self.pending.clone();
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO unacknowledged_rotation \
                     (\"tokenId\", \"previousRefreshToken\") VALUES (?1, ?2)",
                    params![new_id, previous],
                )?;
                pending
                    .lock()
                    .expect("oauth grace lock poisoned")
                    .insert(new_id.clone());
                Ok(())
            })
            .await
    }

    pub async fn is_unacknowledged(&self, token_id: &str, refresh_token: &str) -> Result<bool> {
        if !self
            .pending
            .lock()
            .expect("oauth grace lock poisoned")
            .contains(token_id)
        {
            return Ok(false);
        }
        let token_id = token_id.to_string();
        let refresh_token = refresh_token.to_string();
        let matched: Option<bool> = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT \"previousRefreshToken\" = ?2 \
                         FROM unacknowledged_rotation WHERE \"tokenId\" = ?1",
                        params![token_id, refresh_token],
                        |row| row.get(0),
                    )
                    .optional()?)
            })
            .await?;
        Ok(matched.unwrap_or(false))
    }

    pub async fn remove_token(&self, token_id: &str) -> Result<()> {
        if !self
            .pending
            .lock()
            .expect("oauth grace lock poisoned")
            .contains(token_id)
        {
            return Ok(());
        }
        let id = token_id.to_string();
        let pending = self.pending.clone();
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM unacknowledged_rotation WHERE \"tokenId\" = ?1",
                    params![id],
                )?;
                pending
                    .lock()
                    .expect("oauth grace lock poisoned")
                    .remove(&id);
                Ok(())
            })
            .await
    }

    pub async fn remove_tokens(&self, token_ids: &[String]) -> Result<()> {
        let to_remove: Vec<String> = {
            let pending = self.pending.lock().expect("oauth grace lock poisoned");
            token_ids
                .iter()
                .filter(|id| pending.contains(id.as_str()))
                .cloned()
                .collect()
        };
        if to_remove.is_empty() {
            return Ok(());
        }
        let pending = self.pending.clone();
        self.db
            .run(move |conn| {
                let tx = conn.transaction()?;
                for id in &to_remove {
                    tx.execute(
                        "DELETE FROM unacknowledged_rotation WHERE \"tokenId\" = ?1",
                        params![id],
                    )?;
                }
                tx.commit()?;
                let mut pending = pending.lock().expect("oauth grace lock poisoned");
                for id in &to_remove {
                    pending.remove(id);
                }
                Ok(())
            })
            .await
    }

    pub async fn prune_stale(&self, account_db: &Db, max_age: Duration) -> Result<()> {
        let tracked: Vec<String> = self
            .pending
            .lock()
            .expect("oauth grace lock poisoned")
            .iter()
            .cloned()
            .collect();
        if tracked.is_empty() {
            return Ok(());
        }
        let live: HashMap<String, String> = account_db
            .run(|conn| {
                let mut stmt = conn.prepare("SELECT \"tokenId\", \"updatedAt\" FROM token")?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<Result<HashMap<String, String>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await?;
        let now_secs = crate::oauth::now_secs();
        let max_age_secs = max_age.as_secs();
        let stale: Vec<String> = tracked
            .into_iter()
            .filter(|id| {
                live.get(id)
                    .and_then(|updated_at| rsky_common::time::from_str_to_micros(updated_at).ok())
                    .map(|micros| {
                        now_secs.saturating_sub(micros.max(0) as u64 / 1_000_000) > max_age_secs
                    })
                    .unwrap_or(true)
            })
            .collect();
        self.remove_tokens(&stale).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tracks_rotations_across_reopen_and_clears_on_use_or_removal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsky").join("oauth-grace.sqlite");
        let grace = OAuthGraceDb::open(&path).await.unwrap();

        assert!(!grace.is_unacknowledged("tok-1", "ref-1").await.unwrap());
        grace.remove_token("tok-1").await.unwrap();
        grace.remove_tokens(&["tok-1".to_string()]).await.unwrap();

        grace.stage_rotation("tok-2", "ref-1").await.unwrap();
        assert!(grace.is_unacknowledged("tok-2", "ref-1").await.unwrap());
        assert!(!grace.is_unacknowledged("tok-2", "ref-other").await.unwrap());
        assert!(!grace.is_unacknowledged("tok-1", "ref-1").await.unwrap());

        let reopened = OAuthGraceDb::open(&path).await.unwrap();
        assert!(reopened.is_unacknowledged("tok-2", "ref-1").await.unwrap());

        reopened.stage_rotation("tok-3", "ref-2").await.unwrap();
        reopened.remove_token("tok-2").await.unwrap();
        assert!(!reopened.is_unacknowledged("tok-2", "ref-1").await.unwrap());
        assert!(!reopened.is_unacknowledged("tok-3", "ref-1").await.unwrap());
        assert!(reopened.is_unacknowledged("tok-3", "ref-2").await.unwrap());

        reopened.remove_token("tok-3").await.unwrap();
        assert!(!reopened.is_unacknowledged("tok-3", "ref-2").await.unwrap());

        let reopened_after_use = OAuthGraceDb::open(&path).await.unwrap();
        assert!(!reopened_after_use
            .is_unacknowledged("tok-3", "ref-2")
            .await
            .unwrap());

        reopened_after_use
            .stage_rotation("tok-5", "ref-4")
            .await
            .unwrap();
        reopened_after_use
            .remove_tokens(&["tok-5".to_string(), "tok-missing".to_string()])
            .await
            .unwrap();
        assert!(!reopened_after_use
            .is_unacknowledged("tok-5", "ref-4")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn initialize_clears_when_disabled_respects_read_only_and_prunes_stale() {
        let dir = tempfile::tempdir().unwrap();
        let account_db =
            crate::account_manager::db::get_migrated_db(dir.path().join("account.sqlite"))
                .await
                .unwrap();
        let grace_path = dir.path().join("rsky").join("oauth-grace.sqlite");
        let max_age = rsky_oauth::DEFAULT_REFRESH_GRACE_MAX_AGE;

        assert!(
            OAuthGraceDb::initialize(&grace_path, &account_db, true, true, max_age)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!grace_path.exists());

        assert!(
            OAuthGraceDb::initialize(&grace_path, &account_db, false, false, max_age)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!grace_path.exists());

        let recent_iso = rsky_common::now();
        account_db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO actor (did, handle, \"createdAt\") \
                     VALUES ('did:plc:alice', 'alice.test', '2026-01-01T00:00:00.000Z')",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO account (did, email, \"passwordScrypt\") \
                     VALUES ('did:plc:alice', 'alice@test', 'hash')",
                    [],
                )?;
                for (tok, updated_at) in [
                    ("tok-live", recent_iso.as_str()),
                    ("tok-expired", "2020-01-01T00:00:00.000Z"),
                    ("tok-dead", recent_iso.as_str()),
                ] {
                    conn.execute(
                        "INSERT INTO token (did, \"tokenId\", \"createdAt\", \"updatedAt\", \
                         \"expiresAt\", \"clientId\", \"clientAuth\", parameters) \
                         VALUES ('did:plc:alice', ?1, '2026-01-01T00:00:00.000Z', \
                         ?2, '2026-01-01T01:00:00.000Z', \
                         'https://example.com/client', '{}', '{}')",
                        params![tok, updated_at],
                    )?;
                }
                Ok(())
            })
            .await
            .unwrap();

        let grace = OAuthGraceDb::initialize(&grace_path, &account_db, false, true, max_age)
            .await
            .unwrap()
            .expect("grace enabled");
        grace.stage_rotation("tok-live", "ref-live").await.unwrap();
        grace
            .stage_rotation("tok-expired", "ref-expired")
            .await
            .unwrap();
        grace.stage_rotation("tok-dead", "ref-dead").await.unwrap();

        account_db
            .run(|conn| {
                conn.execute("DELETE FROM token WHERE \"tokenId\" = 'tok-dead'", [])?;
                Ok(())
            })
            .await
            .unwrap();

        let pruned = OAuthGraceDb::initialize(&grace_path, &account_db, false, true, max_age)
            .await
            .unwrap()
            .expect("grace enabled");
        assert!(pruned
            .is_unacknowledged("tok-live", "ref-live")
            .await
            .unwrap());
        assert!(!pruned
            .is_unacknowledged("tok-expired", "ref-expired")
            .await
            .unwrap());
        assert!(!pruned
            .is_unacknowledged("tok-dead", "ref-dead")
            .await
            .unwrap());
        let row_count: i64 = pruned
            .db
            .run(|conn| {
                conn.query_row("SELECT COUNT(*) FROM unacknowledged_rotation", [], |r| {
                    r.get(0)
                })
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(row_count, 1);

        assert!(
            OAuthGraceDb::initialize(&grace_path, &account_db, true, false, max_age)
                .await
                .unwrap()
                .is_none()
        );
        let still_present = OAuthGraceDb::open(&grace_path).await.unwrap();
        assert!(still_present
            .is_unacknowledged("tok-live", "ref-live")
            .await
            .unwrap());

        assert!(
            OAuthGraceDb::initialize(&grace_path, &account_db, false, false, max_age)
                .await
                .unwrap()
                .is_none()
        );
        let reopened = OAuthGraceDb::initialize(&grace_path, &account_db, false, true, max_age)
            .await
            .unwrap()
            .expect("grace re-enabled");
        assert!(!reopened
            .is_unacknowledged("tok-live", "ref-live")
            .await
            .unwrap());
        let cleared_count: i64 = reopened
            .db
            .run(|conn| {
                conn.query_row("SELECT COUNT(*) FROM unacknowledged_rotation", [], |r| {
                    r.get(0)
                })
                .map_err(Into::into)
            })
            .await
            .unwrap();
        assert_eq!(cleared_count, 0);
    }
}
