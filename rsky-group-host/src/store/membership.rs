//! Members, role definitions, invites, and join requests.

use super::{Migration, Page, SqliteDb};
use crate::error::{GroupHostError, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub const MIGRATIONS: &[Migration] = &[];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub group_did: String,
    pub actor_did: String,
    pub roles: Vec<String>,
    pub joined_at: String,
}

/// A named bundle of scopes; a member holds the union of their roles' scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDefinition {
    pub group_did: String,
    pub name: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub group_did: String,
    pub code: String,
    pub created_by: String,
    pub invitee_did: Option<String>,
    pub roles: Vec<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub uses_remaining: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    pub group_did: String,
    pub actor_did: String,
    pub message: Option<String>,
    pub created_at: String,
}

#[async_trait]
pub trait MembershipStore: Send + Sync {
    async fn get_member(&self, group_did: &str, actor_did: &str) -> Result<Option<Member>>;
    async fn put_member(&self, member: Member) -> Result<()>;
    async fn remove_member(&self, group_did: &str, actor_did: &str) -> Result<bool>;
    async fn list_members(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Member>>;
    async fn count_members_with_role(&self, group_did: &str, role: &str) -> Result<u64>;
    async fn actor_groups(&self, actor_did: &str) -> Result<Vec<String>>;

    async fn list_roles(&self, group_did: &str) -> Result<Vec<RoleDefinition>>;
    async fn put_role(&self, role: RoleDefinition) -> Result<()>;
    async fn delete_role(&self, group_did: &str, name: &str) -> Result<bool>;

    async fn put_invite(&self, invite: Invite) -> Result<()>;
    async fn get_invite(&self, group_did: &str, code: &str) -> Result<Option<Invite>>;
    async fn list_invites(&self, group_did: &str) -> Result<Vec<Invite>>;
    /// Spends one use of the invite; returns it if it was still redeemable.
    async fn redeem_invite(&self, group_did: &str, code: &str) -> Result<Option<Invite>>;
    async fn delete_invite(&self, group_did: &str, code: &str) -> Result<bool>;

    async fn put_join_request(&self, request: JoinRequest) -> Result<()>;
    async fn get_join_request(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<Option<JoinRequest>>;
    async fn list_join_requests(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<JoinRequest>>;
    async fn delete_join_request(&self, group_did: &str, actor_did: &str) -> Result<bool>;
}

pub struct SqliteMembershipStore {
    db: SqliteDb,
}

impl SqliteMembershipStore {
    pub fn new(db: SqliteDb) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &SqliteDb {
        &self.db
    }
}

fn stub<T>(method: &str) -> Result<T> {
    Err(GroupHostError::not_implemented(format!(
        "MembershipStore::{method}"
    )))
}

#[async_trait]
impl MembershipStore for SqliteMembershipStore {
    async fn get_member(&self, _group_did: &str, _actor_did: &str) -> Result<Option<Member>> {
        stub("get_member")
    }
    async fn put_member(&self, _member: Member) -> Result<()> {
        stub("put_member")
    }
    async fn remove_member(&self, _group_did: &str, _actor_did: &str) -> Result<bool> {
        stub("remove_member")
    }
    async fn list_members(
        &self,
        _group_did: &str,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> Result<Page<Member>> {
        stub("list_members")
    }
    async fn count_members_with_role(&self, _group_did: &str, _role: &str) -> Result<u64> {
        stub("count_members_with_role")
    }
    async fn actor_groups(&self, _actor_did: &str) -> Result<Vec<String>> {
        stub("actor_groups")
    }
    async fn list_roles(&self, _group_did: &str) -> Result<Vec<RoleDefinition>> {
        stub("list_roles")
    }
    async fn put_role(&self, _role: RoleDefinition) -> Result<()> {
        stub("put_role")
    }
    async fn delete_role(&self, _group_did: &str, _name: &str) -> Result<bool> {
        stub("delete_role")
    }
    async fn put_invite(&self, _invite: Invite) -> Result<()> {
        stub("put_invite")
    }
    async fn get_invite(&self, _group_did: &str, _code: &str) -> Result<Option<Invite>> {
        stub("get_invite")
    }
    async fn list_invites(&self, _group_did: &str) -> Result<Vec<Invite>> {
        stub("list_invites")
    }
    async fn redeem_invite(&self, _group_did: &str, _code: &str) -> Result<Option<Invite>> {
        stub("redeem_invite")
    }
    async fn delete_invite(&self, _group_did: &str, _code: &str) -> Result<bool> {
        stub("delete_invite")
    }
    async fn put_join_request(&self, _request: JoinRequest) -> Result<()> {
        stub("put_join_request")
    }
    async fn get_join_request(
        &self,
        _group_did: &str,
        _actor_did: &str,
    ) -> Result<Option<JoinRequest>> {
        stub("get_join_request")
    }
    async fn list_join_requests(
        &self,
        _group_did: &str,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> Result<Page<JoinRequest>> {
        stub("list_join_requests")
    }
    async fn delete_join_request(&self, _group_did: &str, _actor_did: &str) -> Result<bool> {
        stub("delete_join_request")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::assert_unimplemented as unimplemented;

    #[tokio::test]
    async fn sqlite_stub_reports_not_implemented() {
        let s = SqliteMembershipStore::new(SqliteDb::open_in_memory().unwrap());
        let now = rsky_common::now();
        let member = Member {
            group_did: "g".into(),
            actor_did: "a".into(),
            roles: vec![],
            joined_at: now.clone(),
        };
        let role = RoleDefinition {
            group_did: "g".into(),
            name: "r".into(),
            scopes: vec![],
        };
        let invite = Invite {
            group_did: "g".into(),
            code: "c".into(),
            created_by: "a".into(),
            invitee_did: None,
            roles: vec![],
            created_at: now.clone(),
            expires_at: None,
            uses_remaining: None,
        };
        let request = JoinRequest {
            group_did: "g".into(),
            actor_did: "a".into(),
            message: None,
            created_at: now,
        };
        unimplemented(s.get_member("g", "a").await);
        unimplemented(s.put_member(member).await);
        unimplemented(s.remove_member("g", "a").await);
        unimplemented(s.list_members("g", None, 10).await);
        unimplemented(s.count_members_with_role("g", "r").await);
        unimplemented(s.actor_groups("a").await);
        unimplemented(s.list_roles("g").await);
        unimplemented(s.put_role(role).await);
        unimplemented(s.delete_role("g", "r").await);
        unimplemented(s.put_invite(invite).await);
        unimplemented(s.get_invite("g", "c").await);
        unimplemented(s.list_invites("g").await);
        unimplemented(s.redeem_invite("g", "c").await);
        unimplemented(s.delete_invite("g", "c").await);
        unimplemented(s.put_join_request(request).await);
        unimplemented(s.get_join_request("g", "a").await);
        unimplemented(s.list_join_requests("g", None, 10).await);
        unimplemented(s.delete_join_request("g", "a").await);
        assert!(s.db().lock().is_ok());
    }
}
