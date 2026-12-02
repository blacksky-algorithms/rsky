//! Group-scoped tokens, pending authorization requests, and DPoP replay state.

use super::{Migration, SqliteDb};
use crate::error::{GroupHostError, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub const MIGRATIONS: &[Migration] = &[];

/// A token letting `actor_did` act as `group_did` within `scopes`, optionally
/// narrowed to one space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupToken {
    pub id: String,
    pub group_did: String,
    pub actor_did: String,
    pub client_id: Option<String>,
    pub space_id: Option<String>,
    pub scopes: Vec<String>,
    pub dpop_jkt: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub request_uri: String,
    pub client_id: String,
    pub group_did: Option<String>,
    pub actor_did: Option<String>,
    pub parameters: serde_json::Value,
    pub expires_at: String,
}

#[async_trait]
pub trait AuthStore: Send + Sync {
    async fn put_token(&self, token: GroupToken) -> Result<()>;
    async fn get_token(&self, id: &str) -> Result<Option<GroupToken>>;
    async fn list_tokens(
        &self,
        group_did: &str,
        actor_did: Option<&str>,
    ) -> Result<Vec<GroupToken>>;
    async fn revoke_token(&self, id: &str) -> Result<bool>;
    /// Revokes every live token `actor_did` holds for `group_did`; returns the ids revoked.
    async fn revoke_actor_tokens(&self, group_did: &str, actor_did: &str) -> Result<Vec<String>>;

    async fn put_authorization_request(&self, request: AuthorizationRequest) -> Result<()>;
    /// Removes and returns the request, so each `request_uri` is redeemed once.
    async fn take_authorization_request(
        &self,
        request_uri: &str,
    ) -> Result<Option<AuthorizationRequest>>;

    /// Records a DPoP proof `jti`; returns false if it was already seen.
    async fn consume_jti(&self, jti: &str, expires_at: &str) -> Result<bool>;
    async fn prune_expired(&self, now: &str) -> Result<u64>;
}

pub struct SqliteAuthStore {
    db: SqliteDb,
}

impl SqliteAuthStore {
    pub fn new(db: SqliteDb) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &SqliteDb {
        &self.db
    }
}

fn stub<T>(method: &str) -> Result<T> {
    Err(GroupHostError::not_implemented(format!(
        "AuthStore::{method}"
    )))
}

#[async_trait]
impl AuthStore for SqliteAuthStore {
    async fn put_token(&self, _token: GroupToken) -> Result<()> {
        stub("put_token")
    }
    async fn get_token(&self, _id: &str) -> Result<Option<GroupToken>> {
        stub("get_token")
    }
    async fn list_tokens(
        &self,
        _group_did: &str,
        _actor_did: Option<&str>,
    ) -> Result<Vec<GroupToken>> {
        stub("list_tokens")
    }
    async fn revoke_token(&self, _id: &str) -> Result<bool> {
        stub("revoke_token")
    }
    async fn revoke_actor_tokens(&self, _group_did: &str, _actor_did: &str) -> Result<Vec<String>> {
        stub("revoke_actor_tokens")
    }
    async fn put_authorization_request(&self, _request: AuthorizationRequest) -> Result<()> {
        stub("put_authorization_request")
    }
    async fn take_authorization_request(
        &self,
        _request_uri: &str,
    ) -> Result<Option<AuthorizationRequest>> {
        stub("take_authorization_request")
    }
    async fn consume_jti(&self, _jti: &str, _expires_at: &str) -> Result<bool> {
        stub("consume_jti")
    }
    async fn prune_expired(&self, _now: &str) -> Result<u64> {
        stub("prune_expired")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::assert_unimplemented as unimplemented;

    #[tokio::test]
    async fn sqlite_stub_reports_not_implemented() {
        let s = SqliteAuthStore::new(SqliteDb::open_in_memory().unwrap());
        let now = rsky_common::now();
        let token = GroupToken {
            id: "t".into(),
            group_did: "did:plc:g".into(),
            actor_did: "did:plc:a".into(),
            client_id: None,
            space_id: None,
            scopes: vec![],
            dpop_jkt: None,
            issued_at: now.clone(),
            expires_at: now.clone(),
            revoked_at: None,
        };
        let request = AuthorizationRequest {
            request_uri: "urn:r".into(),
            client_id: "c".into(),
            group_did: None,
            actor_did: None,
            parameters: serde_json::json!({}),
            expires_at: now.clone(),
        };
        unimplemented(s.put_token(token).await);
        unimplemented(s.get_token("t").await);
        unimplemented(s.list_tokens("g", None).await);
        unimplemented(s.revoke_token("t").await);
        unimplemented(s.revoke_actor_tokens("g", "a").await);
        unimplemented(s.put_authorization_request(request).await);
        unimplemented(s.take_authorization_request("urn:r").await);
        unimplemented(s.consume_jti("j", &now).await);
        unimplemented(s.prune_expired(&now).await);
        assert!(s.db().lock().is_ok());
    }
}
