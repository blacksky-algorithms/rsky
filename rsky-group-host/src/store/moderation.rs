//! Bans, reports, and the moderation event log.

use super::{Migration, Page, SqliteDb};
use crate::error::{GroupHostError, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub const MIGRATIONS: &[Migration] = &[];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    pub group_did: String,
    pub actor_did: String,
    pub reason: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub id: String,
    pub group_did: String,
    pub reporter_did: String,
    /// A DID or an `at://` URI.
    pub subject: String,
    pub reason_type: String,
    pub reason: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModerationEvent {
    pub id: String,
    pub group_did: String,
    pub subject: String,
    pub actor_did: String,
    pub action: String,
    pub comment: Option<String>,
    pub created_at: String,
}

#[async_trait]
pub trait ModerationStore: Send + Sync {
    async fn get_ban(&self, group_did: &str, actor_did: &str) -> Result<Option<Ban>>;
    async fn put_ban(&self, ban: Ban) -> Result<()>;
    async fn remove_ban(&self, group_did: &str, actor_did: &str) -> Result<bool>;
    async fn list_bans(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Ban>>;

    async fn create_report(&self, report: Report) -> Result<()>;
    async fn list_reports(
        &self,
        group_did: &str,
        subject: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Report>>;

    async fn append_event(&self, event: ModerationEvent) -> Result<()>;
    async fn subject_history(
        &self,
        group_did: &str,
        subject: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<ModerationEvent>>;
}

pub struct SqliteModerationStore {
    db: SqliteDb,
}

impl SqliteModerationStore {
    pub fn new(db: SqliteDb) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &SqliteDb {
        &self.db
    }
}

fn stub<T>(method: &str) -> Result<T> {
    Err(GroupHostError::not_implemented(format!(
        "ModerationStore::{method}"
    )))
}

#[async_trait]
impl ModerationStore for SqliteModerationStore {
    async fn get_ban(&self, _group_did: &str, _actor_did: &str) -> Result<Option<Ban>> {
        stub("get_ban")
    }
    async fn put_ban(&self, _ban: Ban) -> Result<()> {
        stub("put_ban")
    }
    async fn remove_ban(&self, _group_did: &str, _actor_did: &str) -> Result<bool> {
        stub("remove_ban")
    }
    async fn list_bans(
        &self,
        _group_did: &str,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> Result<Page<Ban>> {
        stub("list_bans")
    }
    async fn create_report(&self, _report: Report) -> Result<()> {
        stub("create_report")
    }
    async fn list_reports(
        &self,
        _group_did: &str,
        _subject: Option<&str>,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> Result<Page<Report>> {
        stub("list_reports")
    }
    async fn append_event(&self, _event: ModerationEvent) -> Result<()> {
        stub("append_event")
    }
    async fn subject_history(
        &self,
        _group_did: &str,
        _subject: &str,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> Result<Page<ModerationEvent>> {
        stub("subject_history")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::assert_unimplemented as unimplemented;

    #[tokio::test]
    async fn sqlite_stub_reports_not_implemented() {
        let s = SqliteModerationStore::new(SqliteDb::open_in_memory().unwrap());
        let now = rsky_common::now();
        let ban = Ban {
            group_did: "g".into(),
            actor_did: "a".into(),
            reason: None,
            created_by: "m".into(),
            created_at: now.clone(),
            expires_at: None,
        };
        let report = Report {
            id: "r".into(),
            group_did: "g".into(),
            reporter_did: "a".into(),
            subject: "did:plc:s".into(),
            reason_type: "spam".into(),
            reason: None,
            created_at: now.clone(),
        };
        let event = ModerationEvent {
            id: "e".into(),
            group_did: "g".into(),
            subject: "did:plc:s".into(),
            actor_did: "m".into(),
            action: "ban".into(),
            comment: None,
            created_at: now,
        };
        unimplemented(s.get_ban("g", "a").await);
        unimplemented(s.put_ban(ban).await);
        unimplemented(s.remove_ban("g", "a").await);
        unimplemented(s.list_bans("g", None, 10).await);
        unimplemented(s.create_report(report).await);
        unimplemented(s.list_reports("g", None, None, 10).await);
        unimplemented(s.append_event(event).await);
        unimplemented(s.subject_history("g", "s", None, 10).await);
        assert!(s.db().lock().is_ok());
    }
}
