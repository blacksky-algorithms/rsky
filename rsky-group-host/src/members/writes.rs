//! Writes to the members space's records, as the group: roles
//! (`org.atgrp.role`) and memberships (`org.atgrp.membership`), and the
//! group's declarative membership rules. A repo or space write path calls
//! [`write_members`] for each batch; the host admits through [`admit`].
//!
//! - A role is a key of 64 characters at most; only a writer holding
//!   `group.configure` writes one, and it goes only once nobody holds it.
//! - A membership is made only for someone waiting to join (`admit`),
//!   changed role by role (`role.assign`), or deleted (`eject`), each role
//!   one the writer's grants for that action may give. Everyone in the
//!   group holds `member`.
//! - Whatever is written, someone is left holding a role that configures
//!   the group, if anyone did.
//!
//! Each batch is checked and made in one immediate transaction, so two
//! writers cannot each leave the other the last configurer.

use super::invariants::{last_configurer, runs, Writer};
use super::rules::{validate, MembershipRule};
use super::{commit, member_roles, require, ApiError, ApiResult, MEMBERS_SPACE, META_SPACE};
use crate::moderation::revocation::{revoke_access, Removal};
use crate::policy::{Grant, NS};
use crate::state::AppState;
use crate::store::membership::{dedup_roles, MembershipRuleEntry, Role, MEMBER_ROLE};
use rsky_lexicon::org::atgrp::common::StrongRef;
use rsky_lexicon::org::atgrp::membership::{RoleRecord, MEMBERSHIP_COLLECTION};
use std::collections::{BTreeMap, BTreeSet};

/// The record collection the group's declarative membership rules live in.
pub const MEMBERSHIP_RULE_COLLECTION: &str = "community.blacksky.group.membershipRule";

/// The longest role key.
pub const ROLE_KEY_AT_MOST: usize = 64;

/// One write to the members space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberWrite {
    PutRole {
        key: String,
        record: RoleRecord,
    },
    DeleteRole {
        key: String,
    },
    /// Creates or updates the membership keyed by `member`'s DID.
    PutMembership {
        member: String,
        roles: Vec<String>,
    },
    DeleteMembership {
        member: String,
    },
}

/// The members space as a batch's writes leave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Book {
    /// Each role by its key, built-in ones included.
    pub roles: BTreeMap<String, Grant>,
    /// The keys of stored role records.
    pub stored: BTreeSet<String>,
    /// Each member by DID: their roles.
    pub members: BTreeMap<String, Vec<String>>,
    /// Who is waiting to join.
    pub asked: BTreeSet<String>,
}

/// What a batch did to memberships.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    pub admitted: Vec<String>,
    pub changed: Vec<String>,
    pub ejected: Vec<String>,
}

fn grant_of(key: &str, record: &RoleRecord) -> Grant {
    Grant {
        role: key.into(),
        scopes: record.scopes.clone(),
        assignable: record.assignable.clone(),
    }
}

fn defined<'a>(book: &Book, roles: impl IntoIterator<Item = &'a String>) -> ApiResult<()> {
    let undefined: Vec<&String> = roles
        .into_iter()
        .filter(|r| !book.roles.contains_key(*r))
        .collect();
    match undefined.is_empty() {
        true => Ok(()),
        false => Err(ApiError::invalid(format!("no such roles: {undefined:?}"))),
    }
}

/// `writes` asked of `before`, each of the members space as the writes
/// before it left it, and of the writer's roles as they were before any;
/// `writer` is `None` for the host itself. The space as they leave it.
pub fn check(
    group: &str,
    before: &Book,
    writer: Option<&[String]>,
    writes: &[MemberWrite],
) -> ApiResult<(Book, Applied)> {
    let grants: Vec<Grant> = before.roles.values().cloned().collect();
    let writer = writer.map(|roles| Writer {
        group,
        roles,
        grants: &grants,
    });
    let mut book = before.clone();
    let mut applied = Applied::default();
    let mut named = Vec::new();
    for write in writes {
        match write {
            MemberWrite::PutRole { key, record } => {
                if key.is_empty() || key.len() > ROLE_KEY_AT_MOST {
                    return Err(ApiError::invalid(format!(
                        "a role is a key of {ROLE_KEY_AT_MOST} characters at most"
                    )));
                }
                let now = grant_of(key, record);
                match &writer {
                    Some(w) => {
                        w.holds("group.configure")?;
                        let new = !before.roles.contains_key(key);
                        named.extend(w.role(key, book.roles.get(key), Some(&now), new)?);
                    }
                    None => named.extend(
                        now.assignable
                            .iter()
                            .filter(|r| *r != crate::policy::EVERY_ROLE)
                            .cloned(),
                    ),
                }
                book.roles.insert(key.clone(), now);
                book.stored.insert(key.clone());
            }
            MemberWrite::DeleteRole { key } => {
                if !book.stored.remove(key) {
                    return Err(ApiError::invalid(format!("no role record {key}")));
                }
                let was = book.roles.remove(key);
                if let Some(w) = &writer {
                    w.holds("group.configure")?;
                    w.role(key, was.as_ref(), None, !before.roles.contains_key(key))?;
                }
                if let Some(builtin) = Role::builtin(group, key) {
                    book.roles.insert(key.clone(), builtin.grant());
                }
            }
            MemberWrite::PutMembership { member, roles } => {
                if !member.starts_with("did:") {
                    return Err(ApiError::invalid(
                        "a membership is kept at its member's DID",
                    ));
                }
                let roles = dedup_roles(roles);
                if !roles.iter().any(|r| r == MEMBER_ROLE) {
                    return Err(ApiError::bad(
                        "MemberRole",
                        "everyone in the group holds member: to put someone out, delete their membership",
                    ));
                }
                defined(&book, &roles)?;
                match book.members.get(member) {
                    None => {
                        if let Some(w) = &writer {
                            if !book.asked.contains(member) {
                                return Err(ApiError::bad(
                                    "JoinRequestNotFound",
                                    format!("{member} has not asked to join: a membership admits one who has"),
                                ));
                            }
                            w.may_give(&roles, "admit")?;
                        }
                        applied.admitted.push(member.clone());
                    }
                    Some(current) => {
                        if let Some(w) = &writer {
                            let added = roles.iter().filter(|r| !current.contains(r));
                            let taken = current.iter().filter(|r| !roles.contains(r));
                            w.may_give(added.chain(taken), "role.assign")?;
                        }
                        applied.changed.push(member.clone());
                    }
                }
                book.asked.remove(member);
                book.members.insert(member.clone(), roles);
            }
            MemberWrite::DeleteMembership { member } => {
                let Some(theirs) = book.members.remove(member) else {
                    continue;
                };
                if let Some(w) = &writer {
                    w.may_give(&theirs, "eject")?;
                }
                applied.ejected.push(member.clone());
            }
        }
    }
    for gone in before.roles.keys().filter(|r| !book.roles.contains_key(*r)) {
        if book.members.values().any(|r| r.contains(gone)) {
            return Err(ApiError::bad(
                "RoleInUse",
                format!("{gone} stays while someone holds it"),
            ));
        }
    }
    defined(&book, &named)?;
    if runs(&before.roles, &before.members) && !runs(&book.roles, &book.members) {
        return Err(last_configurer());
    }
    Ok((book, applied))
}

/// What [`write_members`] did, and the members space's new revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteOutcome {
    pub applied: Applied,
    pub rev: String,
}

/// Checks and makes `writes` by `writer_did`, then does what they mean:
/// each member a deletion puts out loses their access before their
/// membership goes, and the ejection is recorded first.
pub async fn write_members(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    writes: Vec<MemberWrite>,
) -> ApiResult<WriteOutcome> {
    let roles = member_roles(state, group_did, writer_did).await?;
    apply(state, group_did, Some(roles), writer_did, writes, None).await
}

/// The host's own members-space writes (`writer` `None`), or a member's,
/// with what they mean: access revoked and the ejection recorded, with the
/// `removal`'s ban if any, before a membership goes.
pub(crate) async fn apply(
    state: &AppState,
    group_did: &str,
    writer: Option<Vec<String>>,
    actor_did: &str,
    writes: Vec<MemberWrite>,
    removal: Option<Removal>,
) -> ApiResult<WriteOutcome> {
    let store = &state.membership_store;
    let planned = store
        .apply_member_writes(group_did, writer.clone(), writes.clone(), false)
        .await??;
    let removed: Vec<String> = match &removal {
        Some(r) => vec![r.target.clone()],
        None => planned.ejected.clone(),
    };
    for member in &removed {
        revoke_access(state, group_did, member).await?;
    }
    for member in &removed {
        crate::moderation::revocation::record(
            state,
            group_did,
            member,
            actor_did,
            removal.as_ref(),
        )
        .await?;
    }
    let applied = store
        .apply_member_writes(group_did, writer, writes, true)
        .await??;
    let rev = commit(state, group_did, MEMBERS_SPACE).await?;
    tracing::info!(
        group = group_did,
        by = actor_did,
        admitted = applied.admitted.len(),
        changed = applied.changed.len(),
        ejected = applied.ejected.len(),
        rev = %rev,
        "members space written"
    );
    Ok(WriteOutcome { applied, rev })
}

/// The URI and CID of `member`'s membership record.
pub fn membership_ref(
    group_did: &str,
    member: &str,
    roles: &[String],
    created_at: &str,
) -> ApiResult<StrongRef> {
    let record = serde_json::json!({
        "$type": MEMBERSHIP_COLLECTION,
        "roles": roles,
        "createdAt": created_at,
    });
    let cid = rsky_common::ipld::cid_for_cbor(&record)
        .map_err(|e| crate::error::GroupHostError::Internal(e.to_string()))?;
    Ok(StrongRef {
        uri: format!(
            "at://{group_did}/space/{NS}.members/self/{group_did}/{MEMBERSHIP_COLLECTION}/{member}"
        ),
        cid: cid.to_string(),
    })
}

/// Admits `member` with the group's default roles, as the host: their
/// request, if they made one, is decided. Their membership's reference.
pub async fn admit(state: &AppState, group_did: &str, member: &str) -> ApiResult<StrongRef> {
    let mut roles = state.membership_store.default_roles(group_did).await?;
    if !roles.iter().any(|r| r == MEMBER_ROLE) {
        roles.insert(0, MEMBER_ROLE.into());
    }
    let write = MemberWrite::PutMembership {
        member: member.into(),
        roles,
    };
    apply(state, group_did, None, group_did, vec![write], None).await?;
    let entry = state
        .membership_store
        .get_member(group_did, member)
        .await?
        .ok_or_else(|| ApiError::invalid("admitted, then gone"))?;
    membership_ref(group_did, member, &entry.roles, &entry.joined_at)
}

/// Writes one of the group's declarative membership rules, for a writer
/// holding `group.configure`.
pub async fn put_membership_rule(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    key: &str,
    rule: MembershipRule,
) -> ApiResult<MembershipRuleEntry> {
    require(state, group_did, writer_did, "group.configure").await?;
    if key.is_empty() || key.len() > 512 {
        return Err(ApiError::invalid("a rule key is 1 to 512 characters"));
    }
    validate(&rule, group_did)?;
    let entry = MembershipRuleEntry {
        group_did: group_did.into(),
        id: key.into(),
        rule,
        created_at: rsky_common::now(),
    };
    state
        .membership_store
        .put_membership_rule(entry.clone())
        .await?;
    commit(state, group_did, META_SPACE).await?;
    Ok(entry)
}

pub async fn delete_membership_rule(
    state: &AppState,
    group_did: &str,
    writer_did: &str,
    key: &str,
) -> ApiResult<()> {
    require(state, group_did, writer_did, "group.configure").await?;
    if !state
        .membership_store
        .delete_membership_rule(group_did, key)
        .await?
    {
        return Err(ApiError::invalid(format!("no rule {key}")));
    }
    commit(state, group_did, META_SPACE).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::test_support::{Fixture, HookCall, G};
    use crate::store::membership::ADMIN_ROLE;

    const ADMIN: &str = "did:plc:admin";
    const ADMIN2: &str = "did:plc:admin2";
    const MODERATOR: &str = "did:plc:mod";
    const MEMBER: &str = "did:plc:member";
    const ASKER: &str = "did:plc:asker";

    async fn fixture() -> Fixture {
        let f = Fixture::new().await;
        f.moderator_role().await;
        f.member(ADMIN, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member(MODERATOR, &["moderator", MEMBER_ROLE]).await;
        f.member(MEMBER, &[MEMBER_ROLE]).await;
        f
    }

    fn put(member: &str, roles: &[&str]) -> MemberWrite {
        MemberWrite::PutMembership {
            member: member.into(),
            roles: roles.iter().map(|r| r.to_string()).collect(),
        }
    }

    fn delete(member: &str) -> MemberWrite {
        MemberWrite::DeleteMembership {
            member: member.into(),
        }
    }

    fn role(key: &str, scopes: &[&str], assignable: &[&str]) -> MemberWrite {
        MemberWrite::PutRole {
            key: key.into(),
            record: RoleRecord {
                display_name: key.into(),
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
                assignable: assignable.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        }
    }

    async fn err(f: &Fixture, by: &str, writes: Vec<MemberWrite>) -> String {
        write_members(&f.state, G, by, writes)
            .await
            .unwrap_err()
            .error
    }

    #[tokio::test]
    async fn admitting_needs_a_request_and_assignable_roles() {
        let f = fixture().await;
        assert_eq!(
            err(&f, MODERATOR, vec![put(ASKER, &[MEMBER_ROLE])]).await,
            "JoinRequestNotFound"
        );
        f.ask(ASKER).await;
        assert_eq!(
            err(&f, MODERATOR, vec![put(ASKER, &[MEMBER_ROLE, ADMIN_ROLE])]).await,
            "NotAssignable"
        );
        assert_eq!(
            err(&f, MEMBER, vec![put(ASKER, &[MEMBER_ROLE])]).await,
            "NotAssignable"
        );
        assert_eq!(
            err(&f, MODERATOR, vec![put(ASKER, &["moderator"])]).await,
            "MemberRole"
        );
        assert_eq!(
            err(&f, MODERATOR, vec![put(ASKER, &[MEMBER_ROLE, "ghost"])]).await,
            "InvalidRequest"
        );
        assert_eq!(
            err(&f, MODERATOR, vec![put("nope", &[MEMBER_ROLE])]).await,
            "InvalidRequest"
        );
        let out = write_members(
            &f.state,
            G,
            MODERATOR,
            vec![put(ASKER, &[MEMBER_ROLE, MEMBER_ROLE])],
        )
        .await
        .unwrap();
        assert_eq!(out.applied.admitted, [ASKER]);
        let m = f
            .stores
            .membership
            .get_member(G, ASKER)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m.roles, [MEMBER_ROLE]);
        assert!(f
            .stores
            .membership
            .get_join_request(G, ASKER)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            f.hook.calls(),
            vec![HookCall::Commit(G.into(), "members".into(), out.rev)]
        );
        assert_eq!(
            err(&f, "did:plc:stranger", vec![put(ASKER, &[MEMBER_ROLE])]).await,
            "Forbidden"
        );
    }

    #[tokio::test]
    async fn role_writes_need_configure_and_held_scopes() {
        let f = fixture().await;
        assert_eq!(
            err(&f, MODERATOR, vec![role("poster", &[], &[])]).await,
            "Forbidden"
        );
        write_members(
            &f.state,
            G,
            ADMIN,
            vec![role("poster", &["repo:app.bsky.feed.post"], &[])],
        )
        .await
        .unwrap();
        assert_eq!(
            err(&f, ADMIN, vec![role(&"x".repeat(65), &[], &[])]).await,
            "InvalidRequest"
        );
        assert_eq!(
            err(&f, ADMIN, vec![role("gives", &[], &["ghost"])]).await,
            "InvalidRequest"
        );
        f.stores
            .membership
            .apply_member_writes(
                G,
                None,
                vec![role(
                    "steward",
                    &["include:org.atgrp.authManageGroup", "repo:app.bsky.*"],
                    &["poster"],
                )],
                true,
            )
            .await
            .unwrap()
            .unwrap();
        f.member("did:plc:steward", &["steward", MEMBER_ROLE]).await;
        assert_eq!(
            err(
                &f,
                "did:plc:steward",
                vec![role("poster", &["repo:*"], &[])]
            )
            .await,
            "ScopeNotHeld"
        );
        assert_eq!(
            err(
                &f,
                "did:plc:steward",
                vec![role("poster", &["repo:app.bskyevil"], &[])]
            )
            .await,
            "ScopeNotHeld"
        );
        assert_eq!(
            err(&f, "did:plc:steward", vec![role("moderator", &[], &[])]).await,
            "NotAssignable"
        );
        write_members(
            &f.state,
            G,
            "did:plc:steward",
            vec![role("poster", &["repo:app.bsky.graph.follow"], &[])],
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn roles_go_only_once_nobody_holds_them() {
        let f = fixture().await;
        let gone = MemberWrite::DeleteRole {
            key: "moderator".into(),
        };
        assert_eq!(err(&f, ADMIN, vec![gone.clone()]).await, "RoleInUse");
        assert_eq!(
            err(
                &f,
                ADMIN,
                vec![MemberWrite::DeleteRole {
                    key: MEMBER_ROLE.into()
                }]
            )
            .await,
            "InvalidRequest"
        );
        write_members(
            &f.state,
            G,
            ADMIN,
            vec![put(MODERATOR, &[MEMBER_ROLE]), gone],
        )
        .await
        .unwrap();
        assert!(f
            .stores
            .membership
            .get_role(G, "moderator")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn last_configurer_is_kept_and_a_second_can_go() {
        let f = fixture().await;
        assert_eq!(
            err(&f, ADMIN, vec![put(ADMIN, &[MEMBER_ROLE])]).await,
            "LastConfigurer"
        );
        assert_eq!(err(&f, ADMIN, vec![delete(ADMIN)]).await, "LastConfigurer");
        f.member(ADMIN2, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        write_members(&f.state, G, ADMIN, vec![put(ADMIN2, &[MEMBER_ROLE])])
            .await
            .unwrap();
        assert_eq!(
            err(&f, ADMIN, vec![put(ADMIN, &[MEMBER_ROLE])]).await,
            "LastConfigurer"
        );
        f.member(ADMIN2, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        let out = write_members(&f.state, G, ADMIN, vec![delete(ADMIN2)])
            .await
            .unwrap();
        assert_eq!(out.applied.ejected, [ADMIN2]);
        assert_eq!(f.auth.revoked(), vec![(G.to_string(), ADMIN2.to_string())]);
        let calls = f.hook.calls();
        assert_eq!(
            calls[1],
            HookCall::Revoked(G.into(), "*".into(), vec![ADMIN2.into()])
        );
        assert_eq!(
            calls[2],
            HookCall::Commit(G.into(), "members".into(), out.rev)
        );
        let history = f
            .stores
            .moderation
            .subject_history(G, ADMIN2, None, None, 5)
            .await
            .unwrap();
        assert_eq!(history.items[0].event_type, "eject");
    }

    #[tokio::test]
    async fn concurrent_demotions_leave_a_configurer() {
        for _ in 0..10 {
            let f = fixture().await;
            f.member(ADMIN2, &[ADMIN_ROLE, MEMBER_ROLE]).await;
            let (a, b) = tokio::join!(
                write_members(&f.state, G, ADMIN, vec![put(ADMIN2, &[MEMBER_ROLE])]),
                write_members(&f.state, G, ADMIN2, vec![put(ADMIN, &[MEMBER_ROLE])]),
            );
            let failures: Vec<_> = [a, b].into_iter().filter_map(|r| r.err()).collect();
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].error, "LastConfigurer");
            let grants = f.stores.membership.grants(G).await.unwrap();
            let mut admins = 0;
            for did in [ADMIN, ADMIN2] {
                let roles = f
                    .stores
                    .membership
                    .get_member(G, did)
                    .await
                    .unwrap()
                    .unwrap()
                    .roles;
                if crate::policy::actions_for(&grants, &roles).contains("group.configure") {
                    admins += 1;
                }
            }
            assert_eq!(admins, 1);
        }
    }

    #[tokio::test]
    async fn eject_needs_assignability_over_every_role() {
        let f = fixture().await;
        assert_eq!(
            err(&f, MODERATOR, vec![delete(ADMIN)]).await,
            "NotAssignable"
        );
        let out = write_members(
            &f.state,
            G,
            MODERATOR,
            vec![delete(MEMBER), delete("did:plc:nobody")],
        )
        .await
        .unwrap();
        assert_eq!(out.applied.ejected, [MEMBER]);
    }

    #[tokio::test]
    async fn failing_token_revocation_keeps_the_member() {
        let f = Fixture::with_auth(std::sync::Arc::new(
            crate::members::test_support::RecordingAuth::failing(),
        ))
        .await;
        f.member(ADMIN, &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member(MEMBER, &[MEMBER_ROLE]).await;
        assert!(write_members(&f.state, G, ADMIN, vec![delete(MEMBER)])
            .await
            .is_err());
        assert!(f
            .stores
            .membership
            .get_member(G, MEMBER)
            .await
            .unwrap()
            .is_some());
        assert!(f.hook.calls().is_empty());
    }

    #[tokio::test]
    async fn host_admission_and_membership_refs() {
        let f = fixture().await;
        let r = admit(&f.state, G, ASKER).await.unwrap();
        assert!(r.uri.ends_with(&format!(
            "/space/org.atgrp.members/self/{G}/org.atgrp.membership/{ASKER}"
        )));
        assert!(r.cid.starts_with("bafyrei"));
        assert_eq!(
            f.stores
                .membership
                .get_member(G, ASKER)
                .await
                .unwrap()
                .unwrap()
                .roles,
            [MEMBER_ROLE]
        );
    }

    #[tokio::test]
    async fn membership_rule_records() {
        let f = fixture().await;
        let rule = MembershipRule::AccountAge { min_days: 30 };
        assert_eq!(
            put_membership_rule(&f.state, G, MODERATOR, "r", rule.clone())
                .await
                .unwrap_err()
                .error,
            "Forbidden"
        );
        put_membership_rule(&f.state, G, ADMIN, "r", rule.clone())
            .await
            .unwrap();
        assert_eq!(
            put_membership_rule(&f.state, G, ADMIN, "", rule.clone())
                .await
                .unwrap_err()
                .error,
            "InvalidRequest"
        );
        let deep = (0..5).fold(rule, |r, _| MembershipRule::Not { rule: Box::new(r) });
        assert_eq!(
            put_membership_rule(&f.state, G, ADMIN, "d", deep)
                .await
                .unwrap_err()
                .error,
            "InvalidRequest"
        );
        delete_membership_rule(&f.state, G, ADMIN, "r")
            .await
            .unwrap();
        assert_eq!(
            delete_membership_rule(&f.state, G, ADMIN, "r")
                .await
                .unwrap_err()
                .error,
            "InvalidRequest"
        );
        assert!(
            matches!(&f.hook.calls()[..], [HookCall::Commit(_, a, _), HookCall::Commit(_, b, _)] if a == "meta" && b == "meta")
        );
    }
}
