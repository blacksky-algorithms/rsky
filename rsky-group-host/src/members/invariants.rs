//! What keeps the members space whole, as pure checks over its records:
//! someone always configures the group, a writer gives or takes only the
//! roles theirs may assign, and grants no scope theirs do not hold.

use super::{ApiError, ApiResult};
use crate::policy::{
    actions_for, actions_of, assignable, assigns, covers_scope, held_scopes, Grant, EVERY_ROLE,
};
use std::collections::BTreeMap;

/// Whether anyone in `members` holds a role that configures the group.
pub fn runs(roles: &BTreeMap<String, Grant>, members: &BTreeMap<String, Vec<String>>) -> bool {
    members.values().flatten().any(|r| {
        roles
            .get(r)
            .is_some_and(|g| actions_of(&g.scopes).contains("group.configure"))
    })
}

pub fn last_configurer() -> ApiError {
    ApiError::bad(
        "LastConfigurer",
        "nobody would be left who can run this group: give that to someone else first",
    )
}

/// Who writes, as the group: their roles and the group's grants, as they
/// were before the writes.
pub struct Writer<'a> {
    pub group: &'a str,
    pub roles: &'a [String],
    pub grants: &'a [Grant],
}

impl Writer<'_> {
    /// Refuses unless the writer's roles grant `action`.
    pub fn holds(&self, action: &str) -> ApiResult<()> {
        match actions_for(self.grants, self.roles).contains(action) {
            true => Ok(()),
            false => Err(ApiError::forbidden(format!("missing {action}"))),
        }
    }

    /// Refuses `changed` unless the writer's grants for `action` may give
    /// or take each.
    pub fn may_give<'a>(
        &self,
        changed: impl IntoIterator<Item = &'a String>,
        action: &str,
    ) -> ApiResult<()> {
        let mine = assignable(self.grants, self.roles, Some(action));
        let blocked: Vec<&String> = changed.into_iter().filter(|r| !assigns(&mine, r)).collect();
        if !blocked.is_empty() {
            return Err(ApiError::bad(
                "NotAssignable",
                format!("not yours to give or take: {blocked:?}"),
            ));
        }
        Ok(())
    }

    /// Refuses a write of the role `key`, its grant `was` before and `now`
    /// after, that changes the grant of a role the writer may not assign
    /// unless the batch makes it (`new`), adds a scope their roles do not
    /// hold, or lets the role assign one they may not. The roles it lets
    /// the role assign anew.
    pub fn role(
        &self,
        key: &str,
        was: Option<&Grant>,
        now: Option<&Grant>,
        new: bool,
    ) -> ApiResult<Vec<String>> {
        let none = Grant {
            role: key.into(),
            scopes: Vec::new(),
            assignable: Vec::new(),
        };
        let (before, after) = (was.unwrap_or(&none), now.unwrap_or(&none));
        if (&before.scopes, &before.assignable) == (&after.scopes, &after.assignable) {
            return Ok(Vec::new());
        }
        let union = assignable(self.grants, self.roles, None);
        if !new && !assigns(&union, key) {
            return Err(ApiError::bad(
                "NotAssignable",
                format!("not yours to change: {key}'s grant"),
            ));
        }
        let held = held_scopes(self.grants, self.roles);
        for scope in after.scopes.iter().filter(|s| !before.scopes.contains(s)) {
            if !covers_scope(&held, scope) {
                return Err(ApiError::bad(
                    "ScopeNotHeld",
                    format!("your roles do not hold {scope}, to give it"),
                ));
            }
        }
        let listed: Vec<&String> = after
            .assignable
            .iter()
            .filter(|r| !before.assignable.contains(r))
            .collect();
        let mine = |r: &&String| match r.as_str() {
            EVERY_ROLE => union.contains(EVERY_ROLE),
            _ => assigns(&union, r),
        };
        if let Some(r) = listed.iter().find(|r| !mine(r)) {
            return Err(ApiError::bad(
                "NotAssignable",
                format!("not yours to give: {r}"),
            ));
        }
        Ok(listed
            .into_iter()
            .filter(|r| *r != EVERY_ROLE)
            .cloned()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{scope_of, Grant};

    fn grant(role: &str, scopes: &[&str], assignable: &[&str]) -> Grant {
        Grant {
            role: role.into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            assignable: assignable.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn admit() -> String {
        scope_of("admit").unwrap()
    }

    #[test]
    fn runs_needs_a_configuring_holder() {
        let roles = BTreeMap::from([
            (
                "admin".to_string(),
                grant("admin", &["include:org.atgrp.authManageGroup"], &["*"]),
            ),
            ("member".to_string(), grant("member", &[], &[])),
        ]);
        let mut members = BTreeMap::from([("did:plc:a".to_string(), vec!["member".to_string()])]);
        assert!(!runs(&roles, &members));
        members.insert("did:plc:b".into(), vec!["admin".into()]);
        assert!(runs(&roles, &members));
        assert_eq!(last_configurer().error, "LastConfigurer");
    }

    #[test]
    fn assignability_follows_the_action() {
        let grants = [
            grant(
                "steward",
                &[&admit(), "repo:app.bsky.*"],
                &["member", "poster"],
            ),
            grant("member", &[], &[]),
        ];
        let roles = ["steward".to_string()];
        let w = Writer {
            group: "did:plc:g",
            roles: &roles,
            grants: &grants,
        };
        w.holds("admit").unwrap();
        assert_eq!(w.holds("eject").unwrap_err().error, "Forbidden");
        w.may_give(&["member".to_string()], "admit").unwrap();
        assert_eq!(
            w.may_give(&["admin".to_string()], "admit")
                .unwrap_err()
                .error,
            "NotAssignable"
        );
        assert_eq!(
            w.may_give(&["member".to_string()], "eject")
                .unwrap_err()
                .error,
            "NotAssignable"
        );
    }

    #[test]
    fn role_changes_stay_within_what_the_writer_holds() {
        let grants = [grant("steward", &["repo:app.bsky.*"], &["poster"])];
        let roles = ["steward".to_string()];
        let w = Writer {
            group: "did:plc:g",
            roles: &roles,
            grants: &grants,
        };
        let narrow = grant("poster", &["repo:app.bsky.feed.post"], &[]);
        assert!(w
            .role("poster", None, Some(&narrow), false)
            .unwrap()
            .is_empty());
        let wide = grant("poster", &["repo:*"], &[]);
        assert_eq!(
            w.role("poster", None, Some(&wide), true).unwrap_err().error,
            "ScopeNotHeld"
        );
        let evil = grant("poster", &["repo:app.bskyevil"], &[]);
        assert_eq!(
            w.role("poster", None, Some(&evil), true).unwrap_err().error,
            "ScopeNotHeld"
        );
        assert_eq!(
            w.role("other", None, Some(&narrow), false)
                .unwrap_err()
                .error,
            "NotAssignable"
        );
        let gives_all = grant("new", &[], &["*"]);
        assert_eq!(
            w.role("new", None, Some(&gives_all), true)
                .unwrap_err()
                .error,
            "NotAssignable"
        );
        let gives_poster = grant("new", &[], &["poster"]);
        assert_eq!(
            w.role("new", None, Some(&gives_poster), true).unwrap(),
            ["poster"]
        );
        assert!(w
            .role("same", Some(&narrow), Some(&narrow), false)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn permission_set_hierarchy_and_space_scopes_are_covered() {
        let grants = [
            grant(
                "admin",
                &[
                    "include:org.atgrp.authManageGroup",
                    "space:*?collection=*",
                    "space:*?manage=create&manage=delete",
                    "repo:*",
                ],
                &["*"],
            ),
            grant("mod", &["include:org.atgrp.authModerate"], &["helper"]),
        ];
        let admin_roles = ["admin".to_string()];
        let admin = Writer {
            group: "did:plc:g",
            roles: &admin_roles,
            grants: &grants,
        };
        let mod_role = grant(
            "mod2",
            &[
                "include:org.atgrp.authModerate",
                "include:org.atgrp.authManageProfile",
                "space:org.atgrp.forum?collection=org.atgrp.post",
                "space:*?manage=create",
                "repo:org.atgrp.post?action=create",
            ],
            &[],
        );
        assert!(admin.role("mod2", None, Some(&mod_role), true).is_ok());

        let mod_roles = ["mod".to_string()];
        let moderator = Writer {
            group: "did:plc:g",
            roles: &mod_roles,
            grants: &grants,
        };
        let escalate_admin = grant("helper", &["include:org.atgrp.authManageGroup"], &[]);
        assert_eq!(
            moderator
                .role("helper", None, Some(&escalate_admin), false)
                .unwrap_err()
                .error,
            "ScopeNotHeld"
        );
        let escalate_profile = grant("helper", &["include:org.atgrp.authManageProfile"], &[]);
        assert_eq!(
            moderator
                .role("helper", None, Some(&escalate_profile), false)
                .unwrap_err()
                .error,
            "ScopeNotHeld"
        );
        let subset_rpc = grant("helper", &["rpc:org.atgrp.resolveModSubject?aud=*"], &[]);
        assert!(moderator
            .role("helper", None, Some(&subset_rpc), false)
            .is_ok());
    }
}
