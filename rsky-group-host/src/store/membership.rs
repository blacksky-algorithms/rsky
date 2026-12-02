//! Members, role definitions, invites, join requests, and membership rules.

use super::{Migration, Page, SqliteDb};
use crate::error::{GroupHostError, Result};
use crate::policy::permissions;
use async_trait::async_trait;
use rsky_lexicon::org::atgrp::membership::MembershipRule;
use rusqlite::{params, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

pub const MIGRATIONS: &[Migration] = &[Migration {
    name: "membership/0001_members_roles_invites_requests_rules",
    sql: "
        CREATE TABLE group_members (
            group_did TEXT NOT NULL,
            member_did TEXT NOT NULL,
            roles_json TEXT NOT NULL DEFAULT '[]',
            handle TEXT,
            display_name TEXT,
            joined_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (group_did, member_did)
        );
        CREATE INDEX group_members_actor_idx ON group_members (member_did, group_did);
        CREATE INDEX group_members_handle_idx ON group_members (group_did, handle);
        CREATE INDEX group_members_any_handle_idx ON group_members (handle);

        CREATE TABLE group_roles (
            group_did TEXT NOT NULL,
            role_id TEXT NOT NULL,
            name TEXT NOT NULL,
            permissions_json TEXT NOT NULL DEFAULT '[]',
            scopes_json TEXT NOT NULL DEFAULT '[]',
            assignable INTEGER NOT NULL DEFAULT 0,
            is_configurer INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, role_id)
        );

        CREATE TABLE group_invites (
            invite_id TEXT PRIMARY KEY,
            group_did TEXT NOT NULL,
            inviter_did TEXT NOT NULL,
            invitee_did TEXT,
            role_id TEXT,
            max_uses INTEGER,
            uses INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active',
            expires_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX group_invites_group_idx ON group_invites (group_did, invite_id);
        CREATE INDEX group_invites_invitee_idx ON group_invites (invitee_did, group_did);

        CREATE TABLE group_join_requests (
            group_did TEXT NOT NULL,
            requester_did TEXT NOT NULL,
            message TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL,
            resolved_at TEXT,
            resolved_by TEXT,
            PRIMARY KEY (group_did, requester_did)
        );
        CREATE INDEX group_join_requests_status_idx
            ON group_join_requests (group_did, status, requester_did);

        CREATE TABLE group_membership_rules (
            group_did TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, rule_id)
        );
    ",
}];

/// The role that configures the group, as the reference host seeds it.
pub const ADMIN_ROLE: &str = "admin";
pub const MODERATOR_ROLE: &str = "moderator";
/// The role a newcomer is given.
pub const MEMBER_ROLE: &str = "member";

pub const INVITE_ACTIVE: &str = "active";
pub const INVITE_DECLINED: &str = "declined";
pub const INVITE_REVOKED: &str = "revoked";

pub const JOIN_PENDING: &str = "pending";
pub const JOIN_APPROVED: &str = "approved";
pub const JOIN_DENIED: &str = "denied";
pub const JOIN_CANCELLED: &str = "cancelled";

const ADMIN_SCOPES: &[&str] = &[
    "include:org.atgrp.authManageGroup",
    "space:*?collection=com.atproto.label.record",
    "space:*?manage=update",
    "space:*?manage=create&manage=delete",
    "space:*?collection=*",
    "repo:*",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub group_did: String,
    pub actor_did: String,
    pub roles: Vec<String>,
    pub joined_at: String,
}

/// A member with the profile the host knows them by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEntry {
    pub member: Member,
    pub handle: Option<String>,
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorProfile {
    pub did: String,
    pub handle: Option<String>,
    pub display_name: Option<String>,
}

/// A named bundle of scopes; a member holds the union of their roles' scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDefinition {
    pub group_did: String,
    pub name: String,
    pub scopes: Vec<String>,
}

/// A role in full: the group actions it permits, the OAuth scopes it grants,
/// whether stewards other than configurers may assign it, and whether it
/// configures the group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub group_did: String,
    pub id: String,
    pub name: String,
    pub permissions: Vec<String>,
    pub scopes: Vec<String>,
    pub assignable: bool,
    pub is_configurer: bool,
    pub created_at: String,
}

impl Role {
    /// The roles every group has until it stores its own under the same id.
    pub fn builtin(group_did: &str, id: &str) -> Option<Role> {
        let (name, perms, scopes, assignable, is_configurer): (_, &[&str], &[&str], _, _) = match id
        {
            ADMIN_ROLE => ("Admin", &[], ADMIN_SCOPES, false, true),
            MODERATOR_ROLE => ("Moderator", permissions::MODERATOR, &[], true, false),
            MEMBER_ROLE => ("Member", permissions::MEMBER, &[], true, false),
            _ => return None,
        };
        Some(Role {
            group_did: group_did.to_string(),
            id: id.to_string(),
            name: name.to_string(),
            permissions: strings(perms),
            scopes: strings(scopes),
            assignable,
            is_configurer,
            created_at: String::new(),
        })
    }

    /// The full role a bare [`RoleDefinition`] stands for: a built-in role's
    /// grants with the given scopes, or an assignable role with no actions.
    pub fn from_definition(def: RoleDefinition) -> Role {
        let base = Role::builtin(&def.group_did, &def.name).unwrap_or_else(|| Role {
            group_did: def.group_did.clone(),
            id: def.name.clone(),
            name: def.name.clone(),
            permissions: Vec::new(),
            scopes: Vec::new(),
            assignable: true,
            is_configurer: false,
            created_at: String::new(),
        });
        Role {
            scopes: def.scopes,
            created_at: rsky_common::now(),
            ..base
        }
    }

    pub fn definition(&self) -> RoleDefinition {
        RoleDefinition {
            group_did: self.group_did.clone(),
            name: self.id.clone(),
            scopes: self.scopes.clone(),
        }
    }
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub group_did: String,
    pub code: String,
    pub created_by: String,
    /// The one account it admits; anyone holding the code when absent.
    pub invitee_did: Option<String>,
    pub role: Option<String>,
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub status: String,
    pub created_at: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    pub group_did: String,
    pub actor_did: String,
    pub message: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipRuleEntry {
    pub group_did: String,
    pub id: String,
    pub rule: MembershipRule,
    pub created_at: String,
}

#[async_trait]
pub trait MembershipStore: Send + Sync {
    async fn get_member(&self, group_did: &str, actor_did: &str) -> Result<Option<Member>>;
    /// Inserts or replaces the member's roles, keeping their join time.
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
    /// The account's request, if one is pending.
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

    async fn get_member_entry(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<Option<MemberEntry>>;
    /// Stores the profile shown for a member; false if they are not one.
    async fn set_member_profile(
        &self,
        group_did: &str,
        actor_did: &str,
        handle: Option<String>,
        display_name: Option<String>,
    ) -> Result<bool>;
    /// Members by DID, optionally only those whose DID, handle, or display
    /// name contains `q`.
    async fn list_member_entries(
        &self,
        group_did: &str,
        q: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<MemberEntry>>;
    /// Members holding any role that configures the group.
    async fn count_configurers(&self, group_did: &str) -> Result<u64>;
    async fn find_actor(&self, actor_did: &str) -> Result<Option<ActorProfile>>;
    async fn search_actors(&self, q: &str, limit: usize) -> Result<Vec<ActorProfile>>;

    /// The stored role, or the built-in role of that id.
    async fn get_role(&self, group_did: &str, id: &str) -> Result<Option<Role>>;
    async fn save_role(&self, role: Role) -> Result<()>;
    /// Stored roles, then each built-in role not overridden.
    async fn list_role_details(&self, group_did: &str) -> Result<Vec<Role>>;

    /// Active, unexpired invites addressed to `invitee_did`.
    async fn invites_for(&self, invitee_did: &str, group_did: Option<&str>) -> Result<Vec<Invite>>;
    async fn set_invite_status(&self, group_did: &str, code: &str, status: &str) -> Result<bool>;

    /// Moves a pending request to `status`; false if none was pending.
    async fn resolve_join_request(
        &self,
        group_did: &str,
        actor_did: &str,
        status: &str,
        resolved_by: &str,
    ) -> Result<bool>;

    async fn put_membership_rule(&self, rule: MembershipRuleEntry) -> Result<()>;
    async fn delete_membership_rule(&self, group_did: &str, id: &str) -> Result<bool>;
    async fn list_membership_rules(&self, group_did: &str) -> Result<Vec<MembershipRuleEntry>>;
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

fn to_json<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| GroupHostError::Storage(e.to_string()))
}

fn from_json<T: serde::de::DeserializeOwned>(s: &str) -> rusqlite::Result<T> {
    serde_json::from_str(s).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

/// A `LIKE` pattern matching `q` anywhere, with its wildcards taken literally.
pub(crate) fn contains_pattern(q: &str) -> String {
    let escaped = q
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// Takes one past `limit` rows and turns the extra into a cursor.
pub(crate) fn paginate<T>(mut items: Vec<T>, limit: usize, key: impl Fn(&T) -> String) -> Page<T> {
    let cursor = if items.len() > limit {
        items.truncate(limit);
        items.last().map(key)
    } else {
        None
    };
    Page { items, cursor }
}

const MEMBER_COLS: &str = "group_did, member_did, roles_json, joined_at, handle, display_name";

fn member_entry(r: &Row) -> rusqlite::Result<MemberEntry> {
    Ok(MemberEntry {
        member: Member {
            group_did: r.get(0)?,
            actor_did: r.get(1)?,
            roles: from_json(&r.get::<_, String>(2)?)?,
            joined_at: r.get(3)?,
        },
        handle: r.get(4)?,
        display_name: r.get(5)?,
    })
}

const ROLE_COLS: &str =
    "group_did, role_id, name, permissions_json, scopes_json, assignable, is_configurer, created_at";

fn role_row(r: &Row) -> rusqlite::Result<Role> {
    Ok(Role {
        group_did: r.get(0)?,
        id: r.get(1)?,
        name: r.get(2)?,
        permissions: from_json(&r.get::<_, String>(3)?)?,
        scopes: from_json(&r.get::<_, String>(4)?)?,
        assignable: r.get(5)?,
        is_configurer: r.get(6)?,
        created_at: r.get(7)?,
    })
}

const INVITE_COLS: &str = "group_did, invite_id, inviter_did, invitee_did, role_id, max_uses, \
                           uses, status, created_at, expires_at";

fn invite_row(r: &Row) -> rusqlite::Result<Invite> {
    Ok(Invite {
        group_did: r.get(0)?,
        code: r.get(1)?,
        created_by: r.get(2)?,
        invitee_did: r.get(3)?,
        role: r.get(4)?,
        max_uses: r.get(5)?,
        uses: r.get(6)?,
        status: r.get(7)?,
        created_at: r.get(8)?,
        expires_at: r.get(9)?,
    })
}

fn join_row(r: &Row) -> rusqlite::Result<JoinRequest> {
    Ok(JoinRequest {
        group_did: r.get(0)?,
        actor_did: r.get(1)?,
        message: r.get(2)?,
        created_at: r.get(3)?,
    })
}

fn profile_row(r: &Row) -> rusqlite::Result<ActorProfile> {
    Ok(ActorProfile {
        did: r.get(0)?,
        handle: r.get(1)?,
        display_name: r.get(2)?,
    })
}

fn rule_row(r: &Row) -> rusqlite::Result<MembershipRuleEntry> {
    Ok(MembershipRuleEntry {
        group_did: r.get(0)?,
        id: r.get(1)?,
        rule: from_json(&r.get::<_, String>(2)?)?,
        created_at: r.get(3)?,
    })
}

fn owned(s: &str) -> String {
    s.to_string()
}

#[async_trait]
impl MembershipStore for SqliteMembershipStore {
    async fn get_member(&self, group_did: &str, actor_did: &str) -> Result<Option<Member>> {
        Ok(self
            .get_member_entry(group_did, actor_did)
            .await?
            .map(|e| e.member))
    }

    async fn put_member(&self, member: Member) -> Result<()> {
        let roles = to_json(&member.roles)?;
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO group_members (group_did, member_did, roles_json, joined_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (group_did, member_did)
                     DO UPDATE SET roles_json = excluded.roles_json, updated_at = excluded.updated_at",
                    params![member.group_did, member.actor_did, roles, member.joined_at, rsky_common::now()],
                )?;
                Ok(())
            })
            .await
    }

    async fn remove_member(&self, group_did: &str, actor_did: &str) -> Result<bool> {
        let (g, a) = (owned(group_did), owned(actor_did));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM group_members WHERE group_did = ?1 AND member_did = ?2",
                    params![g, a],
                )? > 0)
            })
            .await
    }

    async fn list_members(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Member>> {
        let page = self
            .list_member_entries(group_did, None, cursor, limit)
            .await?;
        Ok(Page {
            items: page.items.into_iter().map(|e| e.member).collect(),
            cursor: page.cursor,
        })
    }

    async fn count_members_with_role(&self, group_did: &str, role: &str) -> Result<u64> {
        let (g, role) = (owned(group_did), owned(role));
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM group_members m WHERE m.group_did = ?1
                     AND EXISTS (SELECT 1 FROM json_each(m.roles_json) WHERE value = ?2)",
                    params![g, role],
                    |r| r.get::<_, i64>(0),
                )? as u64)
            })
            .await
    }

    async fn actor_groups(&self, actor_did: &str) -> Result<Vec<String>> {
        let a = owned(actor_did);
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT group_did FROM group_members WHERE member_did = ?1 ORDER BY group_did",
                )?;
                let rows = stmt.query_map([a], |r| r.get(0))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    async fn list_roles(&self, group_did: &str) -> Result<Vec<RoleDefinition>> {
        Ok(self
            .list_role_details(group_did)
            .await?
            .iter()
            .map(Role::definition)
            .collect())
    }

    async fn put_role(&self, role: RoleDefinition) -> Result<()> {
        self.save_role(Role::from_definition(role)).await
    }

    async fn delete_role(&self, group_did: &str, name: &str) -> Result<bool> {
        let (g, n) = (owned(group_did), owned(name));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM group_roles WHERE group_did = ?1 AND role_id = ?2",
                    params![g, n],
                )? > 0)
            })
            .await
    }

    async fn put_invite(&self, invite: Invite) -> Result<()> {
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO group_invites (invite_id, group_did, inviter_did, invitee_did,
                         role_id, max_uses, uses, status, expires_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        invite.code,
                        invite.group_did,
                        invite.created_by,
                        invite.invitee_did,
                        invite.role,
                        invite.max_uses,
                        invite.uses,
                        invite.status,
                        invite.expires_at,
                        invite.created_at
                    ],
                )?;
                Ok(())
            })
            .await
    }

    async fn get_invite(&self, group_did: &str, code: &str) -> Result<Option<Invite>> {
        let (g, code) = (owned(group_did), owned(code));
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {INVITE_COLS} FROM group_invites WHERE group_did = ?1 AND invite_id = ?2"
                );
                Ok(c.query_row(&sql, params![g, code], invite_row).optional()?)
            })
            .await
    }

    async fn list_invites(&self, group_did: &str) -> Result<Vec<Invite>> {
        let g = owned(group_did);
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {INVITE_COLS} FROM group_invites WHERE group_did = ?1 ORDER BY invite_id"
                );
                let mut stmt = c.prepare(&sql)?;
                let rows = stmt.query_map([g], invite_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    async fn redeem_invite(&self, group_did: &str, code: &str) -> Result<Option<Invite>> {
        let (g, code) = (owned(group_did), owned(code));
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "UPDATE group_invites SET uses = uses + 1
                     WHERE group_did = ?1 AND invite_id = ?2 AND status = '{INVITE_ACTIVE}'
                       AND (max_uses IS NULL OR uses < max_uses)
                       AND (expires_at IS NULL OR expires_at > ?3)
                     RETURNING {INVITE_COLS}"
                );
                Ok(
                    c.query_row(&sql, params![g, code, rsky_common::now()], invite_row)
                        .optional()?,
                )
            })
            .await
    }

    async fn delete_invite(&self, group_did: &str, code: &str) -> Result<bool> {
        let (g, code) = (owned(group_did), owned(code));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM group_invites WHERE group_did = ?1 AND invite_id = ?2",
                    params![g, code],
                )? > 0)
            })
            .await
    }

    async fn put_join_request(&self, request: JoinRequest) -> Result<()> {
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO group_join_requests (group_did, requester_did, message, status, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (group_did, requester_did) DO UPDATE SET
                         message = excluded.message, status = excluded.status,
                         created_at = excluded.created_at, resolved_at = NULL, resolved_by = NULL",
                    params![request.group_did, request.actor_did, request.message, JOIN_PENDING, request.created_at],
                )?;
                Ok(())
            })
            .await
    }

    async fn get_join_request(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<Option<JoinRequest>> {
        let (g, a) = (owned(group_did), owned(actor_did));
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT group_did, requester_did, message, created_at FROM group_join_requests
                     WHERE group_did = ?1 AND requester_did = ?2 AND status = ?3",
                    params![g, a, JOIN_PENDING],
                    join_row,
                )
                .optional()?)
            })
            .await
    }

    async fn list_join_requests(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<JoinRequest>> {
        let (g, cur) = (owned(group_did), cursor.unwrap_or_default().to_string());
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT group_did, requester_did, message, created_at FROM group_join_requests
                     WHERE group_did = ?1 AND status = ?2 AND requester_did > ?3
                     ORDER BY requester_did LIMIT ?4",
                )?;
                let rows =
                    stmt.query_map(params![g, JOIN_PENDING, cur, (limit + 1) as i64], join_row)?;
                let items = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(paginate(items, limit, |r| r.actor_did.clone()))
            })
            .await
    }

    async fn delete_join_request(&self, group_did: &str, actor_did: &str) -> Result<bool> {
        let (g, a) = (owned(group_did), owned(actor_did));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM group_join_requests WHERE group_did = ?1 AND requester_did = ?2",
                    params![g, a],
                )? > 0)
            })
            .await
    }

    async fn get_member_entry(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<Option<MemberEntry>> {
        let (g, a) = (owned(group_did), owned(actor_did));
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {MEMBER_COLS} FROM group_members WHERE group_did = ?1 AND member_did = ?2"
                );
                Ok(c.query_row(&sql, params![g, a], member_entry).optional()?)
            })
            .await
    }

    async fn set_member_profile(
        &self,
        group_did: &str,
        actor_did: &str,
        handle: Option<String>,
        display_name: Option<String>,
    ) -> Result<bool> {
        let (g, a) = (owned(group_did), owned(actor_did));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "UPDATE group_members SET handle = ?3, display_name = ?4, updated_at = ?5
                     WHERE group_did = ?1 AND member_did = ?2",
                    params![g, a, handle, display_name, rsky_common::now()],
                )? > 0)
            })
            .await
    }

    async fn list_member_entries(
        &self,
        group_did: &str,
        q: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<MemberEntry>> {
        let g = owned(group_did);
        let pattern = q.filter(|q| !q.is_empty()).map(contains_pattern);
        let cur = cursor.unwrap_or_default().to_string();
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {MEMBER_COLS} FROM group_members
                     WHERE group_did = ?1 AND member_did > ?2
                       AND (?3 IS NULL OR member_did LIKE ?3 ESCAPE '\\'
                            OR handle LIKE ?3 ESCAPE '\\' OR display_name LIKE ?3 ESCAPE '\\')
                     ORDER BY member_did LIMIT ?4"
                );
                let mut stmt = c.prepare(&sql)?;
                let rows =
                    stmt.query_map(params![g, cur, pattern, (limit + 1) as i64], member_entry)?;
                let items = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(paginate(items, limit, |e| e.member.actor_did.clone()))
            })
            .await
    }

    async fn count_configurers(&self, group_did: &str) -> Result<u64> {
        let g = owned(group_did);
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM group_members m WHERE m.group_did = ?1 AND EXISTS (
                         SELECT 1 FROM json_each(m.roles_json) j
                         LEFT JOIN group_roles r ON r.group_did = m.group_did AND r.role_id = j.value
                         WHERE COALESCE(r.is_configurer, j.value = ?2))",
                    params![g, ADMIN_ROLE],
                    |r| r.get::<_, i64>(0),
                )? as u64)
            })
            .await
    }

    async fn find_actor(&self, actor_did: &str) -> Result<Option<ActorProfile>> {
        let a = owned(actor_did);
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT member_did, handle, display_name FROM group_members
                     WHERE member_did = ?1 ORDER BY handle IS NULL, updated_at DESC LIMIT 1",
                    [a],
                    profile_row,
                )
                .optional()?)
            })
            .await
    }

    async fn search_actors(&self, q: &str, limit: usize) -> Result<Vec<ActorProfile>> {
        let pattern = contains_pattern(q);
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT member_did, handle, display_name FROM group_members
                     WHERE handle IS NOT NULL
                       AND (handle LIKE ?1 ESCAPE '\\' OR display_name LIKE ?1 ESCAPE '\\')
                     GROUP BY member_did ORDER BY handle LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![pattern, limit as i64], profile_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    async fn get_role(&self, group_did: &str, id: &str) -> Result<Option<Role>> {
        let (g, i) = (owned(group_did), owned(id));
        let stored = self
            .db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {ROLE_COLS} FROM group_roles WHERE group_did = ?1 AND role_id = ?2"
                );
                Ok(c.query_row(&sql, params![g, i], role_row).optional()?)
            })
            .await?;
        Ok(stored.or_else(|| Role::builtin(group_did, id)))
    }

    async fn save_role(&self, role: Role) -> Result<()> {
        let perms = to_json(&role.permissions)?;
        let scopes = to_json(&role.scopes)?;
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO group_roles (group_did, role_id, name, permissions_json, scopes_json,
                         assignable, is_configurer, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT (group_did, role_id) DO UPDATE SET
                         name = excluded.name, permissions_json = excluded.permissions_json,
                         scopes_json = excluded.scopes_json, assignable = excluded.assignable,
                         is_configurer = excluded.is_configurer",
                    params![
                        role.group_did,
                        role.id,
                        role.name,
                        perms,
                        scopes,
                        role.assignable,
                        role.is_configurer,
                        role.created_at
                    ],
                )?;
                Ok(())
            })
            .await
    }

    async fn list_role_details(&self, group_did: &str) -> Result<Vec<Role>> {
        let g = owned(group_did);
        let mut roles: Vec<Role> = self
            .db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {ROLE_COLS} FROM group_roles WHERE group_did = ?1 ORDER BY role_id"
                );
                let mut stmt = c.prepare(&sql)?;
                let rows = stmt.query_map([g], role_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await?;
        for id in [ADMIN_ROLE, MODERATOR_ROLE, MEMBER_ROLE] {
            if !roles.iter().any(|r| r.id == id) {
                roles.extend(Role::builtin(group_did, id));
            }
        }
        Ok(roles)
    }

    async fn invites_for(&self, invitee_did: &str, group_did: Option<&str>) -> Result<Vec<Invite>> {
        let (a, g) = (owned(invitee_did), group_did.map(owned));
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {INVITE_COLS} FROM group_invites
                     WHERE invitee_did = ?1 AND (?2 IS NULL OR group_did = ?2)
                       AND status = '{INVITE_ACTIVE}'
                       AND (max_uses IS NULL OR uses < max_uses)
                       AND (expires_at IS NULL OR expires_at > ?3)
                     ORDER BY group_did, invite_id"
                );
                let mut stmt = c.prepare(&sql)?;
                let rows = stmt.query_map(params![a, g, rsky_common::now()], invite_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    async fn set_invite_status(&self, group_did: &str, code: &str, status: &str) -> Result<bool> {
        let (g, code, status) = (owned(group_did), owned(code), owned(status));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "UPDATE group_invites SET status = ?3 WHERE group_did = ?1 AND invite_id = ?2",
                    params![g, code, status],
                )? > 0)
            })
            .await
    }

    async fn resolve_join_request(
        &self,
        group_did: &str,
        actor_did: &str,
        status: &str,
        resolved_by: &str,
    ) -> Result<bool> {
        let (g, a, s, by) = (
            owned(group_did),
            owned(actor_did),
            owned(status),
            owned(resolved_by),
        );
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "UPDATE group_join_requests SET status = ?3, resolved_at = ?4, resolved_by = ?5
                     WHERE group_did = ?1 AND requester_did = ?2 AND status = ?6",
                    params![g, a, s, rsky_common::now(), by, JOIN_PENDING],
                )? > 0)
            })
            .await
    }

    async fn put_membership_rule(&self, rule: MembershipRuleEntry) -> Result<()> {
        let json = to_json(&rule.rule)?;
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO group_membership_rules (group_did, rule_id, rule_json, created_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (group_did, rule_id) DO UPDATE SET rule_json = excluded.rule_json",
                    params![rule.group_did, rule.id, json, rule.created_at],
                )?;
                Ok(())
            })
            .await
    }

    async fn delete_membership_rule(&self, group_did: &str, id: &str) -> Result<bool> {
        let (g, i) = (owned(group_did), owned(id));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM group_membership_rules WHERE group_did = ?1 AND rule_id = ?2",
                    params![g, i],
                )? > 0)
            })
            .await
    }

    async fn list_membership_rules(&self, group_did: &str) -> Result<Vec<MembershipRuleEntry>> {
        let g = owned(group_did);
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT group_did, rule_id, rule_json, created_at FROM group_membership_rules
                     WHERE group_did = ?1 ORDER BY rule_id",
                )?;
                let rows = stmt.query_map([g], rule_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "did:plc:group";

    fn store() -> SqliteMembershipStore {
        SqliteMembershipStore::new(SqliteDb::open_in_memory().unwrap())
    }

    fn member(did: &str, roles: &[&str]) -> Member {
        Member {
            group_did: G.into(),
            actor_did: did.into(),
            roles: strings(roles),
            joined_at: rsky_common::now(),
        }
    }

    fn invite(code: &str, invitee: Option<&str>, max_uses: Option<u32>) -> Invite {
        Invite {
            group_did: G.into(),
            code: code.into(),
            created_by: "did:plc:admin".into(),
            invitee_did: invitee.map(owned),
            role: Some(MEMBER_ROLE.into()),
            max_uses,
            uses: 0,
            status: INVITE_ACTIVE.into(),
            created_at: rsky_common::now(),
            expires_at: None,
        }
    }

    #[tokio::test]
    async fn members_round_trip_and_keep_join_time() {
        let s = store();
        let first = member("did:plc:a", &[MEMBER_ROLE]);
        s.put_member(first.clone()).await.unwrap();
        let mut updated = member("did:plc:a", &[MEMBER_ROLE, MODERATOR_ROLE]);
        updated.joined_at = "2099-01-01T00:00:00.000Z".into();
        s.put_member(updated).await.unwrap();
        let got = s.get_member(G, "did:plc:a").await.unwrap().unwrap();
        assert_eq!(got.joined_at, first.joined_at);
        assert_eq!(got.roles, vec![MEMBER_ROLE, MODERATOR_ROLE]);
        assert_eq!(
            s.count_members_with_role(G, MODERATOR_ROLE).await.unwrap(),
            1
        );
        assert_eq!(s.actor_groups("did:plc:a").await.unwrap(), vec![G]);
        assert!(s.remove_member(G, "did:plc:a").await.unwrap());
        assert!(!s.remove_member(G, "did:plc:a").await.unwrap());
        assert!(s.get_member(G, "did:plc:a").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn listing_pages_and_searches() {
        let s = store();
        for i in 0..5 {
            s.put_member(member(&format!("did:plc:m{i}"), &[MEMBER_ROLE]))
                .await
                .unwrap();
        }
        assert!(s
            .set_member_profile(
                G,
                "did:plc:m3",
                Some("alice.test".into()),
                Some("Al_ice".into())
            )
            .await
            .unwrap());
        assert!(!s
            .set_member_profile(G, "did:plc:none", None, None)
            .await
            .unwrap());
        let first = s.list_members(G, None, 2).await.unwrap();
        assert_eq!(first.items.len(), 2);
        assert_eq!(first.cursor.as_deref(), Some("did:plc:m1"));
        let rest = s
            .list_members(G, first.cursor.as_deref(), 10)
            .await
            .unwrap();
        assert_eq!(rest.items.len(), 3);
        assert!(rest.cursor.is_none());

        let hit = s
            .list_member_entries(G, Some("alice"), None, 10)
            .await
            .unwrap();
        assert_eq!(hit.items.len(), 1);
        assert_eq!(hit.items[0].handle.as_deref(), Some("alice.test"));
        let literal = s
            .list_member_entries(G, Some("l_i"), None, 10)
            .await
            .unwrap();
        assert_eq!(literal.items.len(), 1);
        let wildcard = s.list_member_entries(G, Some("%"), None, 10).await.unwrap();
        assert!(wildcard.items.is_empty());
        let all = s.list_member_entries(G, Some(""), None, 10).await.unwrap();
        assert_eq!(all.items.len(), 5);

        let found = s.find_actor("did:plc:m3").await.unwrap().unwrap();
        assert_eq!(found.handle.as_deref(), Some("alice.test"));
        assert!(s.find_actor("did:plc:none").await.unwrap().is_none());
        let searched = s.search_actors("ali", 5).await.unwrap();
        assert_eq!(searched.len(), 1);
        assert_eq!(searched[0].did, "did:plc:m3");
    }

    #[tokio::test]
    async fn roles_merge_builtins_and_count_configurers() {
        let s = store();
        assert_eq!(s.list_role_details(G).await.unwrap().len(), 3);
        assert!(
            s.get_role(G, ADMIN_ROLE)
                .await
                .unwrap()
                .unwrap()
                .is_configurer
        );
        assert!(s.get_role(G, "nope").await.unwrap().is_none());

        s.put_member(member("did:plc:a", &[ADMIN_ROLE]))
            .await
            .unwrap();
        s.put_member(member("did:plc:b", &["owner"])).await.unwrap();
        assert_eq!(s.count_configurers(G).await.unwrap(), 1);

        let mut owner = Role::from_definition(RoleDefinition {
            group_did: G.into(),
            name: "owner".into(),
            scopes: vec!["repo:*".into()],
        });
        assert!(!owner.is_configurer && owner.assignable);
        owner.is_configurer = true;
        s.save_role(owner).await.unwrap();
        assert_eq!(s.count_configurers(G).await.unwrap(), 2);

        s.put_role(RoleDefinition {
            group_did: G.into(),
            name: ADMIN_ROLE.into(),
            scopes: vec![],
        })
        .await
        .unwrap();
        let admin = s.get_role(G, ADMIN_ROLE).await.unwrap().unwrap();
        assert!(admin.is_configurer && admin.scopes.is_empty());
        let defs = s.list_roles(G).await.unwrap();
        assert_eq!(defs.len(), 4);
        assert!(defs
            .iter()
            .any(|d| d.name == "owner" && d.scopes == ["repo:*"]));

        let mut demoted = s.get_role(G, ADMIN_ROLE).await.unwrap().unwrap();
        demoted.is_configurer = false;
        s.save_role(demoted).await.unwrap();
        assert_eq!(s.count_configurers(G).await.unwrap(), 1);
        assert!(s.delete_role(G, ADMIN_ROLE).await.unwrap());
        assert!(!s.delete_role(G, ADMIN_ROLE).await.unwrap());
        assert_eq!(s.count_configurers(G).await.unwrap(), 2);
    }

    #[tokio::test]
    async fn invites_spend_uses_and_change_status() {
        let s = store();
        s.put_invite(invite("one", Some("did:plc:x"), Some(1)))
            .await
            .unwrap();
        s.put_invite(invite("open", None, None)).await.unwrap();
        let mut expired = invite("old", Some("did:plc:x"), None);
        expired.expires_at = Some("2000-01-01T00:00:00.000Z".into());
        s.put_invite(expired).await.unwrap();

        assert_eq!(s.list_invites(G).await.unwrap().len(), 3);
        assert_eq!(s.invites_for("did:plc:x", None).await.unwrap().len(), 1);
        assert_eq!(
            s.invites_for("did:plc:x", Some("other"))
                .await
                .unwrap()
                .len(),
            0
        );

        let spent = s.redeem_invite(G, "one").await.unwrap().unwrap();
        assert_eq!(spent.uses, 1);
        assert!(s.redeem_invite(G, "one").await.unwrap().is_none());
        assert!(s.invites_for("did:plc:x", None).await.unwrap().is_empty());
        assert!(s.redeem_invite(G, "old").await.unwrap().is_none());
        assert!(s.redeem_invite(G, "open").await.unwrap().is_some());

        assert!(s
            .set_invite_status(G, "open", INVITE_REVOKED)
            .await
            .unwrap());
        assert!(s.redeem_invite(G, "open").await.unwrap().is_none());
        assert_eq!(
            s.get_invite(G, "open").await.unwrap().unwrap().status,
            INVITE_REVOKED
        );
        assert!(s.delete_invite(G, "open").await.unwrap());
        assert!(s.get_invite(G, "open").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn join_requests_resolve_and_reopen() {
        let s = store();
        for did in ["did:plc:a", "did:plc:b", "did:plc:c"] {
            s.put_join_request(JoinRequest {
                group_did: G.into(),
                actor_did: did.into(),
                message: Some("hi".into()),
                created_at: rsky_common::now(),
            })
            .await
            .unwrap();
        }
        let page = s.list_join_requests(G, None, 2).await.unwrap();
        assert_eq!(page.items.len(), 2);
        let next = s
            .list_join_requests(G, page.cursor.as_deref(), 2)
            .await
            .unwrap();
        assert_eq!(next.items.len(), 1);

        assert!(s
            .resolve_join_request(G, "did:plc:a", JOIN_DENIED, "did:plc:admin")
            .await
            .unwrap());
        assert!(!s
            .resolve_join_request(G, "did:plc:a", JOIN_APPROVED, "did:plc:admin")
            .await
            .unwrap());
        assert!(s.get_join_request(G, "did:plc:a").await.unwrap().is_none());
        s.put_join_request(JoinRequest {
            group_did: G.into(),
            actor_did: "did:plc:a".into(),
            message: None,
            created_at: rsky_common::now(),
        })
        .await
        .unwrap();
        assert!(s.get_join_request(G, "did:plc:a").await.unwrap().is_some());
        assert!(s.delete_join_request(G, "did:plc:a").await.unwrap());
        assert!(!s.delete_join_request(G, "did:plc:a").await.unwrap());
    }

    #[tokio::test]
    async fn membership_rules_round_trip() {
        let s = store();
        let entry = MembershipRuleEntry {
            group_did: G.into(),
            id: "r1".into(),
            rule: MembershipRule::AccountAge { min_days: 7 },
            created_at: rsky_common::now(),
        };
        s.put_membership_rule(entry.clone()).await.unwrap();
        let replaced = MembershipRuleEntry {
            rule: MembershipRule::AccountAge { min_days: 14 },
            ..entry
        };
        s.put_membership_rule(replaced.clone()).await.unwrap();
        assert_eq!(s.list_membership_rules(G).await.unwrap(), vec![replaced]);
        assert!(s.delete_membership_rule(G, "r1").await.unwrap());
        assert!(!s.delete_membership_rule(G, "r1").await.unwrap());
    }

    #[tokio::test]
    async fn corrupt_json_is_a_storage_error() {
        let s = store();
        s.put_member(member("did:plc:a", &[])).await.unwrap();
        s.db()
            .lock()
            .unwrap()
            .execute("UPDATE group_members SET roles_json = 'nope'", [])
            .unwrap();
        assert!(matches!(
            s.get_member(G, "did:plc:a").await,
            Err(GroupHostError::Storage(_))
        ));
    }

    #[test]
    fn helpers() {
        assert_eq!(contains_pattern(r"a%b_c\"), r"%a\%b\_c\\%");
        let page = paginate(vec![1, 2, 3], 2, |n| n.to_string());
        assert_eq!(page.items, vec![1, 2]);
        assert_eq!(page.cursor.as_deref(), Some("2"));
        assert!(paginate(vec![1], 2, |n: &i32| n.to_string())
            .cursor
            .is_none());
        assert_eq!(
            Role::builtin(G, MEMBER_ROLE).unwrap().definition().name,
            MEMBER_ROLE
        );
    }
}
