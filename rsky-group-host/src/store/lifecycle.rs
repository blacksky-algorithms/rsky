//! Group accounts, their recovery keys, and the spaces each group hosts.

use super::{Migration, Page, SqliteDb};
use crate::error::{GroupHostError, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub const MIGRATIONS: &[Migration] = &[];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupStatus {
    Active,
    Deactivated,
    Takendown,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRecord {
    pub did: String,
    pub handle: String,
    pub status: GroupStatus,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGroup {
    pub did: String,
    pub handle: String,
    pub signing_key: Vec<u8>,
    pub created_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKey {
    pub group_did: String,
    pub key_did: String,
    pub added_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSpace {
    pub group_did: String,
    pub space_type: String,
    pub skey: String,
    pub created_at: String,
}

#[async_trait]
pub trait LifecycleStore: Send + Sync {
    async fn create_group(&self, group: NewGroup) -> Result<GroupRecord>;
    async fn get_group(&self, did: &str) -> Result<Option<GroupRecord>>;
    async fn get_group_by_handle(&self, handle: &str) -> Result<Option<GroupRecord>>;
    async fn list_groups(&self, cursor: Option<&str>, limit: usize) -> Result<Page<GroupRecord>>;
    async fn set_status(&self, did: &str, status: GroupStatus) -> Result<()>;
    async fn update_handle(&self, did: &str, handle: &str) -> Result<()>;
    async fn signing_key(&self, did: &str) -> Result<Option<Vec<u8>>>;

    async fn list_recovery_keys(&self, group_did: &str) -> Result<Vec<RecoveryKey>>;
    async fn add_recovery_key(&self, group_did: &str, key_did: &str) -> Result<RecoveryKey>;
    async fn remove_recovery_key(&self, group_did: &str, key_did: &str) -> Result<bool>;

    async fn put_space(&self, space: GroupSpace) -> Result<()>;
    async fn get_space(
        &self,
        group_did: &str,
        space_type: &str,
        skey: &str,
    ) -> Result<Option<GroupSpace>>;
    async fn list_spaces(&self, group_did: &str) -> Result<Vec<GroupSpace>>;
    async fn delete_space(&self, group_did: &str, space_type: &str, skey: &str) -> Result<bool>;
}

pub struct SqliteLifecycleStore {
    db: SqliteDb,
}

impl SqliteLifecycleStore {
    pub fn new(db: SqliteDb) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &SqliteDb {
        &self.db
    }
}

fn stub<T>(method: &str) -> Result<T> {
    Err(GroupHostError::not_implemented(format!(
        "LifecycleStore::{method}"
    )))
}

#[async_trait]
impl LifecycleStore for SqliteLifecycleStore {
    async fn create_group(&self, _group: NewGroup) -> Result<GroupRecord> {
        stub("create_group")
    }
    async fn get_group(&self, _did: &str) -> Result<Option<GroupRecord>> {
        stub("get_group")
    }
    async fn get_group_by_handle(&self, _handle: &str) -> Result<Option<GroupRecord>> {
        stub("get_group_by_handle")
    }
    async fn list_groups(&self, _cursor: Option<&str>, _limit: usize) -> Result<Page<GroupRecord>> {
        stub("list_groups")
    }
    async fn set_status(&self, _did: &str, _status: GroupStatus) -> Result<()> {
        stub("set_status")
    }
    async fn update_handle(&self, _did: &str, _handle: &str) -> Result<()> {
        stub("update_handle")
    }
    async fn signing_key(&self, _did: &str) -> Result<Option<Vec<u8>>> {
        stub("signing_key")
    }
    async fn list_recovery_keys(&self, _group_did: &str) -> Result<Vec<RecoveryKey>> {
        stub("list_recovery_keys")
    }
    async fn add_recovery_key(&self, _group_did: &str, _key_did: &str) -> Result<RecoveryKey> {
        stub("add_recovery_key")
    }
    async fn remove_recovery_key(&self, _group_did: &str, _key_did: &str) -> Result<bool> {
        stub("remove_recovery_key")
    }
    async fn put_space(&self, _space: GroupSpace) -> Result<()> {
        stub("put_space")
    }
    async fn get_space(
        &self,
        _group_did: &str,
        _space_type: &str,
        _skey: &str,
    ) -> Result<Option<GroupSpace>> {
        stub("get_space")
    }
    async fn list_spaces(&self, _group_did: &str) -> Result<Vec<GroupSpace>> {
        stub("list_spaces")
    }
    async fn delete_space(&self, _group_did: &str, _space_type: &str, _skey: &str) -> Result<bool> {
        stub("delete_space")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::assert_unimplemented as unimplemented;

    #[tokio::test]
    async fn sqlite_stub_reports_not_implemented() {
        let s = SqliteLifecycleStore::new(SqliteDb::open_in_memory().unwrap());
        let g = NewGroup {
            did: "did:plc:g".into(),
            handle: "g.test".into(),
            signing_key: vec![],
            created_by: "did:plc:a".into(),
        };
        let space = GroupSpace {
            group_did: "did:plc:g".into(),
            space_type: "org.atgrp.space".into(),
            skey: "self".into(),
            created_at: rsky_common::now(),
        };
        unimplemented(s.create_group(g).await);
        unimplemented(s.get_group("d").await);
        unimplemented(s.get_group_by_handle("h").await);
        unimplemented(s.list_groups(None, 10).await);
        unimplemented(s.set_status("d", GroupStatus::Active).await);
        unimplemented(s.update_handle("d", "h").await);
        unimplemented(s.signing_key("d").await);
        unimplemented(s.list_recovery_keys("d").await);
        unimplemented(s.add_recovery_key("d", "k").await);
        unimplemented(s.remove_recovery_key("d", "k").await);
        unimplemented(s.put_space(space).await);
        unimplemented(s.get_space("d", "t", "s").await);
        unimplemented(s.list_spaces("d").await);
        unimplemented(s.delete_space("d", "t", "s").await);
        assert!(s.db().lock().is_ok());
    }
}
