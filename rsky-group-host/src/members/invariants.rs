//! Rules every membership and role change keeps: the group always has a
//! member able to configure it, stewards assign only the roles they may,
//! and no one hands out a scope or permission they do not hold.

use crate::error::{GroupHostError, Result};
use crate::policy::{held_roles, is_configurer, roles_hold_scope, roles_permit};
use crate::state::AppState;
use crate::store::membership::Role;

/// The acting steward's roles; `NotMember` if they hold none.
pub async fn actor_roles(state: &AppState, group_did: &str, actor_did: &str) -> Result<Vec<Role>> {
    held_roles(state.membership_store.as_ref(), group_did, actor_did)
        .await?
        .ok_or_else(|| GroupHostError::NotMember(actor_did.to_string()))
}

/// Fails with `LastConfigurer` if `target_did` is a configurer and no other
/// member is.
pub async fn ensure_not_last_configurer(
    state: &AppState,
    group_did: &str,
    target_did: &str,
) -> Result<()> {
    let Some(roles) = held_roles(state.membership_store.as_ref(), group_did, target_did).await?
    else {
        return Ok(());
    };
    if is_configurer(&roles) && state.membership_store.count_configurers(group_did).await? <= 1 {
        return Err(GroupHostError::LastConfigurer);
    }
    Ok(())
}

/// Fails with `Forbidden` unless `actor` may assign or revoke `role`: a
/// configurer may assign any role, other stewards only assignable roles
/// that do not configure the group.
pub fn ensure_assignable(actor: &[Role], role: &Role) -> Result<()> {
    if is_configurer(actor) || (role.assignable && !role.is_configurer) {
        return Ok(());
    }
    Err(GroupHostError::Forbidden(format!(
        "role {} is not assignable by the caller",
        role.id
    )))
}

/// Fails with `ScopeNotHeld` naming the first of `scopes` `actor` does not hold.
pub fn ensure_scopes_held(actor: &[Role], scopes: &[String]) -> Result<()> {
    if is_configurer(actor) {
        return Ok(());
    }
    match scopes.iter().find(|s| !roles_hold_scope(actor, s)) {
        Some(missing) => Err(GroupHostError::ScopeNotHeld(missing.clone())),
        None => Ok(()),
    }
}

/// Fails with `Forbidden` naming the first of `permissions` `actor` lacks.
pub fn ensure_permissions_held(actor: &[Role], permissions: &[String]) -> Result<()> {
    match permissions.iter().find(|p| !roles_permit(actor, p)) {
        Some(missing) => Err(GroupHostError::Forbidden(format!(
            "caller does not hold permission {missing}"
        ))),
        None => Ok(()),
    }
}

/// Everything `ensure_assignable` and `ensure_scopes_held` ask of granting
/// `role`.
pub fn ensure_may_grant(actor: &[Role], role: &Role) -> Result<()> {
    ensure_assignable(actor, role)?;
    ensure_scopes_held(actor, &role.scopes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::members::test_support::{Fixture, G};
    use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE, MODERATOR_ROLE};

    fn role(id: &str, scopes: &[&str], assignable: bool, is_configurer: bool) -> Role {
        Role {
            group_did: G.into(),
            id: id.into(),
            name: id.into(),
            permissions: vec!["members.manage".into()],
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            assignable,
            is_configurer,
            created_at: String::new(),
        }
    }

    #[test]
    fn assignable_rules() {
        let admin = [role(ADMIN_ROLE, &[], false, true)];
        let steward = [role("steward", &["repo:app.bsky.*"], true, false)];
        let locked = role("locked", &[], false, false);
        let owner = role("owner", &[], true, true);
        let open = role("open", &[], true, false);
        assert!(ensure_assignable(&admin, &locked).is_ok());
        assert!(ensure_assignable(&admin, &owner).is_ok());
        assert!(ensure_assignable(&steward, &open).is_ok());
        assert!(matches!(
            ensure_assignable(&steward, &locked),
            Err(GroupHostError::Forbidden(_))
        ));
        assert!(matches!(
            ensure_assignable(&steward, &owner),
            Err(GroupHostError::Forbidden(_))
        ));
    }

    #[test]
    fn scope_and_permission_rules() {
        let admin = [role(ADMIN_ROLE, &[], false, true)];
        let steward = [role("steward", &["repo:app.bsky.*"], true, false)];
        let wide = vec!["repo:*".to_string()];
        let narrow = vec!["repo:app.bsky.feed.post".to_string()];
        assert!(ensure_scopes_held(&admin, &wide).is_ok());
        assert!(ensure_scopes_held(&steward, &narrow).is_ok());
        assert!(matches!(
            ensure_scopes_held(&steward, &wide),
            Err(GroupHostError::ScopeNotHeld(s)) if s == "repo:*"
        ));
        assert!(ensure_permissions_held(&steward, &["members.manage".into()]).is_ok());
        assert!(matches!(
            ensure_permissions_held(&steward, &["roles.manage".into()]),
            Err(GroupHostError::Forbidden(_))
        ));
        let grant = role("grant", &["repo:*"], true, false);
        assert!(matches!(
            ensure_may_grant(&steward, &grant),
            Err(GroupHostError::ScopeNotHeld(_))
        ));
        assert!(ensure_may_grant(&admin, &grant).is_ok());
    }

    #[tokio::test]
    async fn last_configurer_is_kept() {
        let f = Fixture::new().await;
        f.member("did:plc:a1", &[ADMIN_ROLE, MEMBER_ROLE]).await;
        f.member("did:plc:mod", &[MODERATOR_ROLE]).await;
        assert!(matches!(
            ensure_not_last_configurer(&f.state, G, "did:plc:a1").await,
            Err(GroupHostError::LastConfigurer)
        ));
        ensure_not_last_configurer(&f.state, G, "did:plc:mod")
            .await
            .unwrap();
        ensure_not_last_configurer(&f.state, G, "did:plc:nobody")
            .await
            .unwrap();
        f.member("did:plc:a2", &[ADMIN_ROLE]).await;
        ensure_not_last_configurer(&f.state, G, "did:plc:a1")
            .await
            .unwrap();
        assert!(matches!(
            actor_roles(&f.state, G, "did:plc:nobody").await,
            Err(GroupHostError::NotMember(_))
        ));
        assert_eq!(
            actor_roles(&f.state, G, "did:plc:mod").await.unwrap()[0].id,
            MODERATOR_ROLE
        );
    }
}
