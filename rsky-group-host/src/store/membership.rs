//! Members, roles, invites, join requests, and membership rules.

use super::{Migration, Page, SqliteDb};
use crate::error::{GroupHostError, Result};
use crate::members::rules::MembershipRule;
use crate::members::writes::{check, Applied, Book, MemberWrite};
use crate::members::ApiError;
use crate::policy::Grant;
use async_trait::async_trait;
use rsky_lexicon::org::atgrp::membership::RoleRecord;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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

        CREATE TABLE group_roles (
            group_did TEXT NOT NULL,
            role_id TEXT NOT NULL,
            record_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, role_id)
        );

        CREATE TABLE group_invites (
            group_did TEXT NOT NULL,
            invitee_did TEXT NOT NULL,
            rkey TEXT NOT NULL,
            inviter_did TEXT NOT NULL,
            message TEXT,
            expires_at TEXT,
            created_at TEXT NOT NULL,
            PRIMARY KEY (group_did, invitee_did)
        );
        CREATE INDEX group_invites_invitee_idx ON group_invites (invitee_did);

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
        CREATE INDEX group_join_requests_status_idx ON group_join_requests (group_did, status);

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
/// The role everyone in the group holds.
pub const MEMBER_ROLE: &str = "member";

pub const JOIN_PENDING: &str = "pending";
pub const JOIN_APPROVED: &str = "approved";
pub const JOIN_DENIED: &str = "denied";
pub const JOIN_CANCELLED: &str = "cancelled";

pub const ADMIN_SCOPES: [&str; 6] = [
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

/// An `org.atgrp.role` record under its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub group_did: String,
    pub id: String,
    pub record: RoleRecord,
}

impl Role {
    /// The roles the reference host seeds a group with, which count until
    /// the group stores its own under the same key.
    pub fn builtin(group_did: &str, id: &str) -> Option<Role> {
        let record = match id {
            ADMIN_ROLE => RoleRecord {
                display_name: "Admin".into(),
                description: Some("Runs the group.".into()),
                scopes: ADMIN_SCOPES.iter().map(|s| s.to_string()).collect(),
                assignable: vec![crate::policy::EVERY_ROLE.into()],
                ..Default::default()
            },
            MEMBER_ROLE => RoleRecord {
                display_name: "Member".into(),
                default: true,
                ..Default::default()
            },
            _ => return None,
        };
        Some(Role {
            group_did: group_did.into(),
            id: id.into(),
            record,
        })
    }

    pub fn grant(&self) -> Grant {
        Grant {
            role: self.id.clone(),
            scopes: self.record.scopes.clone(),
            assignable: self.record.assignable.clone(),
        }
    }
}

/// A group's invite to one account, its record in their inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub group_did: String,
    pub invitee_did: String,
    pub rkey: String,
    pub created_by: String,
    pub message: Option<String>,
    pub expires_at: Option<String>,
    pub created_at: String,
    /// Its place in the host's list; set by the store.
    pub seq: i64,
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

/// The roles in `roles`, each once, in first-seen order.
pub fn dedup_roles(roles: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    roles
        .iter()
        .filter(|r| seen.insert(r.as_str()))
        .cloned()
        .collect()
}

#[async_trait]
pub trait MembershipStore: Send + Sync {
    async fn get_member(&self, group_did: &str, actor_did: &str) -> Result<Option<Member>>;
    /// Inserts or replaces the member's roles, each once, keeping their
    /// join time. Unchecked: [`MembershipStore::apply_member_writes`] is
    /// the checked path.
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

    async fn put_join_request(&self, request: JoinRequest) -> Result<()>;
    /// The account's request, if one is pending.
    async fn get_join_request(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<Option<JoinRequest>>;
    /// Pending requests, newest first.
    async fn list_join_requests(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<JoinRequest>>;
    async fn delete_join_request(&self, group_did: &str, actor_did: &str) -> Result<bool>;
    /// Moves a pending request to `status`; false if none was pending.
    async fn resolve_join_request(
        &self,
        group_did: &str,
        actor_did: &str,
        status: &str,
        resolved_by: &str,
    ) -> Result<bool>;

    /// Puts the group's invite to `invite.invitee_did`, replacing any.
    async fn put_invite(&self, invite: Invite) -> Result<()>;
    async fn get_invite(&self, group_did: &str, invitee_did: &str) -> Result<Option<Invite>>;
    async fn delete_invite(&self, group_did: &str, invitee_did: &str) -> Result<bool>;
    /// The group's invites still running, newest first.
    async fn list_invites(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Invite>>;
    /// Invites to `invitee_did` still running, newest first.
    async fn invites_to(&self, invitee_did: &str) -> Result<Vec<Invite>>;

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
    /// Members by DID, optionally only those whose DID or handle contains `q`.
    async fn list_member_entries(
        &self,
        group_did: &str,
        q: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<MemberEntry>>;
    async fn count_members(&self, group_did: &str) -> Result<u64>;
    /// Whether the two accounts are members of some group together.
    async fn share_a_group(&self, a: &str, b: &str) -> Result<bool>;
    async fn find_actor(&self, actor_did: &str) -> Result<Option<ActorProfile>>;
    /// Accounts with a handle matching `q` that are `viewer` or share a
    /// group with them.
    async fn search_visible_actors(
        &self,
        viewer: &str,
        q: &str,
        limit: usize,
    ) -> Result<Vec<ActorProfile>>;

    /// The stored role, or the built-in role of that key.
    async fn get_role(&self, group_did: &str, id: &str) -> Result<Option<Role>>;
    /// Stored roles, then each built-in role not overridden.
    async fn list_role_details(&self, group_did: &str) -> Result<Vec<Role>>;
    async fn grants(&self, group_did: &str) -> Result<Vec<Grant>>;
    /// The roles a newcomer gets: those marked default, or `member`.
    async fn default_roles(&self, group_did: &str) -> Result<Vec<String>>;

    /// Checks `writes` against the members space as it is and, if they
    /// keep it whole and `make` is set, makes them, all in one immediate
    /// transaction. `writer` is the writing member's roles, or `None` for
    /// the host itself.
    async fn apply_member_writes(
        &self,
        group_did: &str,
        writer: Option<Vec<String>>,
        writes: Vec<MemberWrite>,
        make: bool,
    ) -> Result<std::result::Result<Applied, ApiError>>;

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

/// A cursor that is a row's sequence number.
pub(crate) fn seq_cursor(cursor: Option<&str>) -> Result<i64> {
    match cursor {
        None => Ok(i64::MAX),
        Some(c) => c
            .parse()
            .map_err(|_| GroupHostError::BadRequest("a cursor this host gave".into())),
    }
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

fn role_row(r: &Row) -> rusqlite::Result<Role> {
    Ok(Role {
        group_did: r.get(0)?,
        id: r.get(1)?,
        record: from_json(&r.get::<_, String>(2)?)?,
    })
}

const INVITE_COLS: &str =
    "group_did, invitee_did, rkey, inviter_did, message, expires_at, created_at, rowid";

fn invite_row(r: &Row) -> rusqlite::Result<Invite> {
    Ok(Invite {
        group_did: r.get(0)?,
        invitee_did: r.get(1)?,
        rkey: r.get(2)?,
        created_by: r.get(3)?,
        message: r.get(4)?,
        expires_at: r.get(5)?,
        created_at: r.get(6)?,
        seq: r.get(7)?,
    })
}

fn join_row(r: &Row) -> rusqlite::Result<(JoinRequest, i64)> {
    Ok((
        JoinRequest {
            group_did: r.get(0)?,
            actor_did: r.get(1)?,
            message: r.get(2)?,
            created_at: r.get(3)?,
        },
        r.get(4)?,
    ))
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

fn stored_roles(c: &Connection, group: &str) -> Result<Vec<Role>> {
    let mut stmt = c.prepare(
        "SELECT group_did, role_id, record_json FROM group_roles WHERE group_did = ?1 ORDER BY role_id",
    )?;
    let rows = stmt.query_map([group], role_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn with_builtins(group: &str, mut roles: Vec<Role>) -> Vec<Role> {
    for id in [ADMIN_ROLE, MEMBER_ROLE] {
        if !roles.iter().any(|r| r.id == id) {
            roles.extend(Role::builtin(group, id));
        }
    }
    roles
}

fn save_role(c: &Connection, group: &str, id: &str, record: &RoleRecord) -> Result<()> {
    c.execute(
        "INSERT INTO group_roles (group_did, role_id, record_json, created_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (group_did, role_id) DO UPDATE SET record_json = excluded.record_json",
        params![group, id, to_json(record)?, rsky_common::now()],
    )?;
    Ok(())
}

fn upsert_member(c: &Connection, group: &str, did: &str, roles: &[String]) -> Result<()> {
    let now = rsky_common::now();
    c.execute(
        "INSERT INTO group_members (group_did, member_did, roles_json, joined_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?4)
         ON CONFLICT (group_did, member_did)
         DO UPDATE SET roles_json = excluded.roles_json, updated_at = excluded.updated_at",
        params![group, did, to_json(&dedup_roles(roles))?, now],
    )?;
    Ok(())
}

fn load_book(c: &Connection, group: &str) -> Result<Book> {
    let stored = stored_roles(c, group)?;
    let keys = stored.iter().map(|r| r.id.clone()).collect();
    let roles = with_builtins(group, stored)
        .into_iter()
        .map(|r| (r.id.clone(), r.grant()))
        .collect();
    let mut stmt =
        c.prepare("SELECT member_did, roles_json FROM group_members WHERE group_did = ?1")?;
    let members = stmt
        .query_map([group], |r| {
            Ok((r.get::<_, String>(0)?, from_json(&r.get::<_, String>(1)?)?))
        })?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
    let mut stmt = c.prepare(
        "SELECT requester_did FROM group_join_requests WHERE group_did = ?1 AND status = ?2",
    )?;
    let asked = stmt
        .query_map(params![group, JOIN_PENDING], |r| r.get(0))?
        .collect::<rusqlite::Result<BTreeSet<String>>>()?;
    Ok(Book {
        roles,
        stored: keys,
        members,
        asked,
    })
}

fn persist(c: &Connection, group: &str, writes: &[MemberWrite], after: &Book) -> Result<()> {
    for write in writes {
        match write {
            MemberWrite::PutRole { key, record } => save_role(c, group, key, record)?,
            MemberWrite::DeleteRole { key } => {
                c.execute(
                    "DELETE FROM group_roles WHERE group_did = ?1 AND role_id = ?2",
                    params![group, key],
                )?;
            }
            MemberWrite::PutMembership { member, .. } => {
                let roles = after.members.get(member).cloned().unwrap_or_default();
                upsert_member(c, group, member, &roles)?;
                c.execute(
                    "UPDATE group_join_requests SET status = ?3, resolved_at = ?4
                     WHERE group_did = ?1 AND requester_did = ?2 AND status = ?5",
                    params![
                        group,
                        member,
                        JOIN_APPROVED,
                        rsky_common::now(),
                        JOIN_PENDING
                    ],
                )?;
            }
            MemberWrite::DeleteMembership { member } => {
                c.execute(
                    "DELETE FROM group_members WHERE group_did = ?1 AND member_did = ?2",
                    params![group, member],
                )?;
            }
        }
    }
    Ok(())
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
        self.db
            .with_conn(move |c| {
                c.execute(
                    "INSERT INTO group_members (group_did, member_did, roles_json, joined_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (group_did, member_did)
                     DO UPDATE SET roles_json = excluded.roles_json, updated_at = excluded.updated_at",
                    params![
                        member.group_did,
                        member.actor_did,
                        to_json(&dedup_roles(&member.roles))?,
                        member.joined_at,
                        rsky_common::now()
                    ],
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
            .into_iter()
            .map(|r| RoleDefinition {
                group_did: r.group_did,
                name: r.id,
                scopes: r.record.scopes,
            })
            .collect())
    }

    async fn put_role(&self, role: RoleDefinition) -> Result<()> {
        let base = Role::builtin(&role.group_did, &role.name).map(|r| r.record);
        let record = RoleRecord {
            scopes: role.scopes,
            created_at: Some(rsky_common::now()),
            ..base.unwrap_or_else(|| RoleRecord {
                display_name: role.name.clone(),
                ..Default::default()
            })
        };
        self.db
            .with_conn(move |c| save_role(c, &role.group_did, &role.name, &record))
            .await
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

    async fn put_join_request(&self, request: JoinRequest) -> Result<()> {
        self.db
            .with_conn(move |c| {
                let tx = c.transaction()?;
                tx.execute(
                    "DELETE FROM group_join_requests WHERE group_did = ?1 AND requester_did = ?2",
                    params![request.group_did, request.actor_did],
                )?;
                tx.execute(
                    "INSERT INTO group_join_requests (group_did, requester_did, message, status, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![request.group_did, request.actor_did, request.message, JOIN_PENDING, request.created_at],
                )?;
                tx.commit()?;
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
                    "SELECT group_did, requester_did, message, created_at, rowid FROM group_join_requests
                     WHERE group_did = ?1 AND requester_did = ?2 AND status = ?3",
                    params![g, a, JOIN_PENDING],
                    join_row,
                )
                .optional()?
                .map(|(r, _)| r))
            })
            .await
    }

    async fn list_join_requests(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<JoinRequest>> {
        let g = owned(group_did);
        let before = seq_cursor(cursor)?;
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT group_did, requester_did, message, created_at, rowid FROM group_join_requests
                     WHERE group_did = ?1 AND status = ?2 AND rowid < ?3
                     ORDER BY rowid DESC LIMIT ?4",
                )?;
                let rows =
                    stmt.query_map(params![g, JOIN_PENDING, before, (limit + 1) as i64], join_row)?;
                let items = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                let page = paginate(items, limit, |(_, seq)| seq.to_string());
                Ok(Page {
                    items: page.items.into_iter().map(|(r, _)| r).collect(),
                    cursor: page.cursor,
                })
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

    async fn put_invite(&self, invite: Invite) -> Result<()> {
        self.db
            .with_conn(move |c| {
                let tx = c.transaction()?;
                tx.execute(
                    "DELETE FROM group_invites WHERE group_did = ?1 AND invitee_did = ?2",
                    params![invite.group_did, invite.invitee_did],
                )?;
                tx.execute(
                    "INSERT INTO group_invites (group_did, invitee_did, rkey, inviter_did, message,
                         expires_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        invite.group_did,
                        invite.invitee_did,
                        invite.rkey,
                        invite.created_by,
                        invite.message,
                        invite.expires_at,
                        invite.created_at
                    ],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await
    }

    async fn get_invite(&self, group_did: &str, invitee_did: &str) -> Result<Option<Invite>> {
        let (g, a) = (owned(group_did), owned(invitee_did));
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {INVITE_COLS} FROM group_invites WHERE group_did = ?1 AND invitee_did = ?2"
                );
                Ok(c.query_row(&sql, params![g, a], invite_row).optional()?)
            })
            .await
    }

    async fn delete_invite(&self, group_did: &str, invitee_did: &str) -> Result<bool> {
        let (g, a) = (owned(group_did), owned(invitee_did));
        self.db
            .with_conn(move |c| {
                Ok(c.execute(
                    "DELETE FROM group_invites WHERE group_did = ?1 AND invitee_did = ?2",
                    params![g, a],
                )? > 0)
            })
            .await
    }

    async fn list_invites(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Invite>> {
        let g = owned(group_did);
        let before = seq_cursor(cursor)?;
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {INVITE_COLS} FROM group_invites
                     WHERE group_did = ?1 AND rowid < ?2
                       AND (expires_at IS NULL OR expires_at > ?3)
                     ORDER BY rowid DESC LIMIT ?4"
                );
                let mut stmt = c.prepare(&sql)?;
                let rows = stmt.query_map(
                    params![g, before, rsky_common::now(), (limit + 1) as i64],
                    invite_row,
                )?;
                let items = rows.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(paginate(items, limit, |i| i.seq.to_string()))
            })
            .await
    }

    async fn invites_to(&self, invitee_did: &str) -> Result<Vec<Invite>> {
        let a = owned(invitee_did);
        self.db
            .with_conn(move |c| {
                let sql = format!(
                    "SELECT {INVITE_COLS} FROM group_invites
                     WHERE invitee_did = ?1 AND (expires_at IS NULL OR expires_at > ?2)
                     ORDER BY rowid DESC"
                );
                let mut stmt = c.prepare(&sql)?;
                let rows = stmt.query_map(params![a, rsky_common::now()], invite_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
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
                            OR handle LIKE ?3 ESCAPE '\\')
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

    async fn count_members(&self, group_did: &str) -> Result<u64> {
        let g = owned(group_did);
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM group_members WHERE group_did = ?1",
                    [g],
                    |r| r.get::<_, i64>(0),
                )? as u64)
            })
            .await
    }

    async fn share_a_group(&self, a: &str, b: &str) -> Result<bool> {
        let (a, b) = (owned(a), owned(b));
        self.db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT EXISTS (SELECT 1 FROM group_members x JOIN group_members y
                         ON x.group_did = y.group_did WHERE x.member_did = ?1 AND y.member_did = ?2)",
                    params![a, b],
                    |r| r.get(0),
                )?)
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

    async fn search_visible_actors(
        &self,
        viewer: &str,
        q: &str,
        limit: usize,
    ) -> Result<Vec<ActorProfile>> {
        let (viewer, pattern) = (owned(viewer), contains_pattern(q));
        self.db
            .with_conn(move |c| {
                let mut stmt = c.prepare(
                    "SELECT m.member_did, m.handle, m.display_name FROM group_members m
                     WHERE m.handle IS NOT NULL AND m.handle LIKE ?2 ESCAPE '\\'
                       AND (m.member_did = ?1 OR m.group_did IN
                            (SELECT group_did FROM group_members WHERE member_did = ?1))
                     GROUP BY m.member_did ORDER BY m.handle LIMIT ?3",
                )?;
                let rows = stmt.query_map(params![viewer, pattern, limit as i64], profile_row)?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .await
    }

    async fn get_role(&self, group_did: &str, id: &str) -> Result<Option<Role>> {
        let (g, i) = (owned(group_did), owned(id));
        let stored = self
            .db
            .with_conn(move |c| {
                Ok(c.query_row(
                    "SELECT group_did, role_id, record_json FROM group_roles
                     WHERE group_did = ?1 AND role_id = ?2",
                    params![g, i],
                    role_row,
                )
                .optional()?)
            })
            .await?;
        Ok(stored.or_else(|| Role::builtin(group_did, id)))
    }

    async fn list_role_details(&self, group_did: &str) -> Result<Vec<Role>> {
        let g = owned(group_did);
        let stored = self.db.with_conn(move |c| stored_roles(c, &g)).await?;
        Ok(with_builtins(group_did, stored))
    }

    async fn grants(&self, group_did: &str) -> Result<Vec<Grant>> {
        Ok(self
            .list_role_details(group_did)
            .await?
            .iter()
            .map(Role::grant)
            .collect())
    }

    async fn default_roles(&self, group_did: &str) -> Result<Vec<String>> {
        let marked: Vec<String> = self
            .list_role_details(group_did)
            .await?
            .into_iter()
            .filter(|r| r.record.default)
            .map(|r| r.id)
            .collect();
        Ok(match marked.is_empty() {
            true => vec![MEMBER_ROLE.into()],
            false => marked,
        })
    }

    async fn apply_member_writes(
        &self,
        group_did: &str,
        writer: Option<Vec<String>>,
        writes: Vec<MemberWrite>,
        make: bool,
    ) -> Result<std::result::Result<Applied, ApiError>> {
        let g = owned(group_did);
        self.db
            .with_conn(move |c| {
                let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let before = load_book(&tx, &g)?;
                let (after, applied) = match check(&g, &before, writer.as_deref(), &writes) {
                    Ok(done) => done,
                    Err(refused) => return Ok(Err(refused)),
                };
                if make {
                    persist(&tx, &g, &writes, &after)?;
                    tx.commit()?;
                }
                Ok(Ok(applied))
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
            roles: roles.iter().map(|r| r.to_string()).collect(),
            joined_at: rsky_common::now(),
        }
    }

    fn invite(invitee: &str, expires_at: Option<&str>) -> Invite {
        Invite {
            group_did: G.into(),
            invitee_did: invitee.into(),
            rkey: "3k".into(),
            created_by: "did:plc:admin".into(),
            message: None,
            expires_at: expires_at.map(String::from),
            created_at: rsky_common::now(),
            seq: 0,
        }
    }

    #[tokio::test]
    async fn members_round_trip_dedupe_and_keep_join_time() {
        let s = store();
        let first = member("did:plc:a", &[MEMBER_ROLE]);
        s.put_member(first.clone()).await.unwrap();
        let mut updated = member("did:plc:a", &[MEMBER_ROLE, "mod", MEMBER_ROLE, "mod"]);
        updated.joined_at = "2099-01-01T00:00:00.000Z".into();
        s.put_member(updated).await.unwrap();
        let got = s.get_member(G, "did:plc:a").await.unwrap().unwrap();
        assert_eq!(got.joined_at, first.joined_at);
        assert_eq!(got.roles, vec![MEMBER_ROLE, "mod"]);
        assert_eq!(s.count_members_with_role(G, "mod").await.unwrap(), 1);
        assert_eq!(s.count_members(G).await.unwrap(), 1);
        assert_eq!(s.actor_groups("did:plc:a").await.unwrap(), vec![G]);
        assert!(s.remove_member(G, "did:plc:a").await.unwrap());
        assert!(!s.remove_member(G, "did:plc:a").await.unwrap());
    }

    #[tokio::test]
    async fn listing_pages_searches_and_scopes_visibility() {
        let s = store();
        for i in 0..5 {
            s.put_member(member(&format!("did:plc:m{i}"), &[MEMBER_ROLE]))
                .await
                .unwrap();
        }
        s.put_member(Member {
            group_did: "did:plc:other".into(),
            ..member("did:plc:x", &[MEMBER_ROLE])
        })
        .await
        .unwrap();
        s.set_member_profile(G, "did:plc:m3", Some("alice.test".into()), None)
            .await
            .unwrap();
        s.set_member_profile(
            "did:plc:other",
            "did:plc:x",
            Some("alicia.test".into()),
            None,
        )
        .await
        .unwrap();
        assert!(!s
            .set_member_profile(G, "did:plc:none", None, None)
            .await
            .unwrap());
        let first = s.list_members(G, None, 2).await.unwrap();
        assert_eq!(first.cursor.as_deref(), Some("did:plc:m1"));
        let rest = s
            .list_members(G, first.cursor.as_deref(), 10)
            .await
            .unwrap();
        assert_eq!(rest.items.len(), 3);
        let hit = s
            .list_member_entries(G, Some("alice"), None, 10)
            .await
            .unwrap();
        assert_eq!(hit.items.len(), 1);
        assert!(s
            .list_member_entries(G, Some("%"), None, 10)
            .await
            .unwrap()
            .items
            .is_empty());

        assert!(s.share_a_group("did:plc:m0", "did:plc:m3").await.unwrap());
        assert!(!s.share_a_group("did:plc:m0", "did:plc:x").await.unwrap());
        let seen = s
            .search_visible_actors("did:plc:m0", "ali", 5)
            .await
            .unwrap();
        assert_eq!(
            seen.iter().map(|a| a.did.as_str()).collect::<Vec<_>>(),
            ["did:plc:m3"]
        );
        let own = s
            .search_visible_actors("did:plc:x", "ali", 5)
            .await
            .unwrap();
        assert_eq!(
            own.iter().map(|a| a.did.as_str()).collect::<Vec<_>>(),
            ["did:plc:x"]
        );
        assert!(s
            .search_visible_actors("did:plc:nobody", "ali", 5)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            s.find_actor("did:plc:m3")
                .await
                .unwrap()
                .unwrap()
                .handle
                .as_deref(),
            Some("alice.test")
        );
    }

    #[tokio::test]
    async fn roles_merge_builtins() {
        let s = store();
        assert_eq!(s.list_role_details(G).await.unwrap().len(), 2);
        assert_eq!(s.default_roles(G).await.unwrap(), [MEMBER_ROLE]);
        let admin = s.get_role(G, ADMIN_ROLE).await.unwrap().unwrap();
        assert_eq!(admin.record.assignable, ["*"]);
        assert!(s.get_role(G, "nope").await.unwrap().is_none());
        s.put_role(RoleDefinition {
            group_did: G.into(),
            name: "poster".into(),
            scopes: vec!["repo:*".into()],
        })
        .await
        .unwrap();
        s.put_role(RoleDefinition {
            group_did: G.into(),
            name: ADMIN_ROLE.into(),
            scopes: vec![],
        })
        .await
        .unwrap();
        let defs = s.list_roles(G).await.unwrap();
        assert_eq!(defs.len(), 3);
        assert!(defs
            .iter()
            .any(|d| d.name == "poster" && d.scopes == ["repo:*"]));
        assert_eq!(
            s.get_role(G, ADMIN_ROLE)
                .await
                .unwrap()
                .unwrap()
                .record
                .assignable,
            ["*"]
        );
        assert_eq!(s.grants(G).await.unwrap().len(), 3);
        assert!(s.delete_role(G, "poster").await.unwrap());
        assert!(!s.delete_role(G, "poster").await.unwrap());
    }

    #[tokio::test]
    async fn invites_replace_lapse_and_page() {
        let s = store();
        s.put_invite(invite("did:plc:x", None)).await.unwrap();
        s.put_invite(invite("did:plc:x", Some("2999-01-01T00:00:00.000Z")))
            .await
            .unwrap();
        s.put_invite(invite("did:plc:y", Some("2000-01-01T00:00:00.000Z")))
            .await
            .unwrap();
        s.put_invite(invite("did:plc:z", None)).await.unwrap();
        let got = s.get_invite(G, "did:plc:x").await.unwrap().unwrap();
        assert_eq!(got.expires_at.as_deref(), Some("2999-01-01T00:00:00.000Z"));
        assert_eq!(s.invites_to("did:plc:x").await.unwrap().len(), 1);
        assert!(s.invites_to("did:plc:y").await.unwrap().is_empty());
        let page = s.list_invites(G, None, 1).await.unwrap();
        assert_eq!(page.items[0].invitee_did, "did:plc:z");
        let rest = s.list_invites(G, page.cursor.as_deref(), 5).await.unwrap();
        assert_eq!(rest.items.len(), 1);
        assert!(s.list_invites(G, Some("x"), 5).await.is_err());
        assert!(s.delete_invite(G, "did:plc:x").await.unwrap());
        assert!(!s.delete_invite(G, "did:plc:x").await.unwrap());
    }

    #[tokio::test]
    async fn join_requests_resolve_reopen_and_page_newest_first() {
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
        assert_eq!(page.items[0].actor_did, "did:plc:c");
        let next = s
            .list_join_requests(G, page.cursor.as_deref(), 2)
            .await
            .unwrap();
        assert_eq!(next.items[0].actor_did, "did:plc:a");
        assert!(s
            .resolve_join_request(G, "did:plc:a", JOIN_DENIED, "did:plc:admin")
            .await
            .unwrap());
        assert!(!s
            .resolve_join_request(G, "did:plc:a", JOIN_CANCELLED, "did:plc:a")
            .await
            .unwrap());
        assert!(s.get_join_request(G, "did:plc:a").await.unwrap().is_none());
        assert!(s.delete_join_request(G, "did:plc:b").await.unwrap());
        assert!(!s.delete_join_request(G, "did:plc:b").await.unwrap());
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
        assert_eq!(s.list_membership_rules(G).await.unwrap(), vec![entry]);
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
        assert_eq!(
            (page.items, page.cursor.as_deref()),
            (vec![1, 2], Some("2"))
        );
        assert_eq!(
            dedup_roles(&["a".into(), "b".into(), "a".into()]),
            ["a", "b"]
        );
        assert_eq!(seq_cursor(None).unwrap(), i64::MAX);
        assert_eq!(seq_cursor(Some("7")).unwrap(), 7);
    }
}
