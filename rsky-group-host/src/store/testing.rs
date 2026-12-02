//! Test wrappers that forward to a real store, record each call, and fail
//! the methods a test names.

use super::auth::*;
use super::membership::*;
use super::{AuthStore, MembershipStore, Page};
use crate::error::{GroupHostError, Result};
use crate::members::writes::{Applied, MemberWrite};
use crate::members::ApiError;
use crate::policy::Grant;
use async_trait::async_trait;
use rsky_oauth::{DeviceData, RequestData, TokenData, TokenInfo};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

pub struct Faulty<T: ?Sized> {
    inner: Arc<T>,
    failing: HashSet<&'static str>,
    calls: Mutex<Vec<(&'static str, Vec<String>)>>,
}

impl<T: ?Sized> Faulty<T> {
    pub fn new(inner: Arc<T>) -> Self {
        Self {
            inner,
            failing: HashSet::new(),
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn failing(mut self, method: &'static str) -> Self {
        self.failing.insert(method);
        self
    }

    /// The string arguments of each call to `method`, in order.
    pub fn calls(&self, method: &str) -> Vec<Vec<String>> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| *m == method)
            .map(|(_, args)| args.clone())
            .collect()
    }

    fn enter(&self, method: &'static str, args: Vec<String>) -> Result<()> {
        self.calls.lock().unwrap().push((method, args));
        if self.failing.contains(method) {
            return Err(GroupHostError::Storage(format!("{method} failed")));
        }
        Ok(())
    }
}

#[async_trait]
impl AuthStore for Faulty<dyn AuthStore> {
    async fn put_token(&self, token: GroupToken) -> Result<()> {
        self.enter("put_token", vec![])?;
        self.inner.put_token(token).await
    }
    async fn get_token(&self, id: &str) -> Result<Option<GroupToken>> {
        self.enter("get_token", vec![id.to_string()])?;
        self.inner.get_token(id).await
    }
    async fn list_tokens(
        &self,
        group_did: &str,
        actor_did: Option<&str>,
    ) -> Result<Vec<GroupToken>> {
        self.enter("list_tokens", vec![group_did.to_string()])?;
        self.inner.list_tokens(group_did, actor_did).await
    }
    async fn revoke_token(&self, id: &str) -> Result<bool> {
        self.enter("revoke_token", vec![id.to_string()])?;
        self.inner.revoke_token(id).await
    }
    async fn revoke_actor_tokens(&self, group_did: &str, actor_did: &str) -> Result<Vec<String>> {
        self.enter(
            "revoke_actor_tokens",
            vec![group_did.to_string(), actor_did.to_string()],
        )?;
        self.inner.revoke_actor_tokens(group_did, actor_did).await
    }
    async fn list_token_views(&self, group_did: &str) -> Result<Vec<GroupTokenView>> {
        self.enter("list_token_views", vec![group_did.to_string()])?;
        self.inner.list_token_views(group_did).await
    }
    async fn touch_token(&self, id: &str, at: &str) -> Result<()> {
        self.enter("touch_token", vec![id.to_string(), at.to_string()])?;
        self.inner.touch_token(id, at).await
    }
    async fn delete_client_tokens(&self, did: &str, client_id: &str) -> Result<u64> {
        self.enter(
            "delete_client_tokens",
            vec![did.to_string(), client_id.to_string()],
        )?;
        self.inner.delete_client_tokens(did, client_id).await
    }
    async fn put_authorization_request(&self, request: AuthorizationRequest) -> Result<()> {
        self.enter("put_authorization_request", vec![])?;
        self.inner.put_authorization_request(request).await
    }
    async fn take_authorization_request(
        &self,
        request_uri: &str,
    ) -> Result<Option<AuthorizationRequest>> {
        self.enter("take_authorization_request", vec![request_uri.to_string()])?;
        self.inner.take_authorization_request(request_uri).await
    }
    async fn consume_jti(&self, jti: &str, expires_at: &str) -> Result<bool> {
        self.enter("consume_jti", vec![jti.to_string(), expires_at.to_string()])?;
        self.inner.consume_jti(jti, expires_at).await
    }
    async fn prune_expired(&self, now: &str) -> Result<u64> {
        self.enter("prune_expired", vec![now.to_string()])?;
        self.inner.prune_expired(now).await
    }
    async fn create_oauth_request(&self, id: &str, data: &RequestData) -> Result<()> {
        self.enter("create_oauth_request", vec![id.to_string()])?;
        self.inner.create_oauth_request(id, data).await
    }
    async fn read_oauth_request(&self, id: &str) -> Result<Option<RequestData>> {
        self.enter("read_oauth_request", vec![id.to_string()])?;
        self.inner.read_oauth_request(id).await
    }
    async fn update_oauth_request(&self, id: &str, data: &RequestData) -> Result<()> {
        self.enter("update_oauth_request", vec![id.to_string()])?;
        self.inner.update_oauth_request(id, data).await
    }
    async fn delete_oauth_request(&self, id: &str) -> Result<()> {
        self.enter("delete_oauth_request", vec![id.to_string()])?;
        self.inner.delete_oauth_request(id).await
    }
    async fn consume_oauth_request_code(
        &self,
        code: &str,
    ) -> Result<Option<(String, RequestData)>> {
        self.enter("consume_oauth_request_code", vec![code.to_string()])?;
        self.inner.consume_oauth_request_code(code).await
    }
    async fn create_oauth_token(
        &self,
        token_id: &str,
        data: &TokenData,
        refresh_token: Option<&str>,
        meta: &TokenMeta,
    ) -> Result<()> {
        self.enter("create_oauth_token", vec![token_id.to_string()])?;
        self.inner
            .create_oauth_token(token_id, data, refresh_token, meta)
            .await
    }
    async fn read_oauth_token(&self, token_id: &str) -> Result<Option<TokenInfo>> {
        self.enter("read_oauth_token", vec![token_id.to_string()])?;
        self.inner.read_oauth_token(token_id).await
    }
    async fn find_oauth_token_by_refresh(&self, refresh_token: &str) -> Result<Option<TokenInfo>> {
        self.enter(
            "find_oauth_token_by_refresh",
            vec![refresh_token.to_string()],
        )?;
        self.inner.find_oauth_token_by_refresh(refresh_token).await
    }
    async fn find_oauth_token_by_code(&self, code: &str) -> Result<Option<TokenInfo>> {
        self.enter("find_oauth_token_by_code", vec![code.to_string()])?;
        self.inner.find_oauth_token_by_code(code).await
    }
    async fn rotate_oauth_token(
        &self,
        token_id: &str,
        new_token_id: &str,
        new_refresh_token: &str,
        updated_at: u64,
        expires_at: u64,
        scope: Option<&str>,
    ) -> Result<()> {
        self.enter(
            "rotate_oauth_token",
            vec![
                token_id.to_string(),
                new_token_id.to_string(),
                new_refresh_token.to_string(),
            ],
        )?;
        self.inner
            .rotate_oauth_token(
                token_id,
                new_token_id,
                new_refresh_token,
                updated_at,
                expires_at,
                scope,
            )
            .await
    }
    async fn rotate_app_password_session(
        &self,
        rotation: SessionRotation,
        current_refresh: &str,
        group_did: &str,
        name: &str,
    ) -> Result<bool> {
        self.enter(
            "rotate_app_password_session",
            vec![
                current_refresh.to_string(),
                group_did.to_string(),
                name.to_string(),
            ],
        )?;
        self.inner
            .rotate_app_password_session(rotation, current_refresh, group_did, name)
            .await
    }
    async fn delete_oauth_token(&self, token_id: &str) -> Result<()> {
        self.enter("delete_oauth_token", vec![token_id.to_string()])?;
        self.inner.delete_oauth_token(token_id).await
    }
    async fn list_oauth_tokens(&self, did: &str) -> Result<Vec<TokenInfo>> {
        self.enter("list_oauth_tokens", vec![did.to_string()])?;
        self.inner.list_oauth_tokens(did).await
    }
    async fn delete_oauth_tokens(&self, did: &str) -> Result<()> {
        self.enter("delete_oauth_tokens", vec![did.to_string()])?;
        self.inner.delete_oauth_tokens(did).await
    }
    async fn put_device(&self, device_id: &str, data: &DeviceData) -> Result<()> {
        self.enter("put_device", vec![device_id.to_string()])?;
        self.inner.put_device(device_id, data).await
    }
    async fn get_device(&self, device_id: &str) -> Result<Option<DeviceData>> {
        self.enter("get_device", vec![device_id.to_string()])?;
        self.inner.get_device(device_id).await
    }
    async fn swap_device_session(
        &self,
        device_id: &str,
        expected: &str,
        new_session_id: &str,
    ) -> Result<bool> {
        self.enter(
            "swap_device_session",
            vec![
                device_id.to_string(),
                expected.to_string(),
                new_session_id.to_string(),
            ],
        )?;
        self.inner
            .swap_device_session(device_id, expected, new_session_id)
            .await
    }
    async fn link_device_account(&self, device_id: &str, did: &str, now: u64) -> Result<()> {
        self.enter(
            "link_device_account",
            vec![device_id.to_string(), did.to_string()],
        )?;
        self.inner.link_device_account(device_id, did, now).await
    }
    async fn get_device_link(&self, device_id: &str, did: &str) -> Result<Option<DeviceLink>> {
        self.enter(
            "get_device_link",
            vec![device_id.to_string(), did.to_string()],
        )?;
        self.inner.get_device_link(device_id, did).await
    }
    async fn list_device_links(&self, device_id: &str) -> Result<Vec<(String, DeviceLink)>> {
        self.enter("list_device_links", vec![device_id.to_string()])?;
        self.inner.list_device_links(device_id).await
    }
    async fn list_account_links(&self, did: &str) -> Result<Vec<(String, DeviceLink)>> {
        self.enter("list_account_links", vec![did.to_string()])?;
        self.inner.list_account_links(did).await
    }
    async fn unlink_device_account(&self, device_id: &str, did: &str) -> Result<()> {
        self.enter(
            "unlink_device_account",
            vec![device_id.to_string(), did.to_string()],
        )?;
        self.inner.unlink_device_account(device_id, did).await
    }
    async fn set_authorized_client(&self, did: &str, client_id: &str, scope: &str) -> Result<()> {
        self.enter(
            "set_authorized_client",
            vec![did.to_string(), client_id.to_string(), scope.to_string()],
        )?;
        self.inner
            .set_authorized_client(did, client_id, scope)
            .await
    }
    async fn get_authorized_client(
        &self,
        did: &str,
        client_id: &str,
    ) -> Result<Option<AuthorizedClient>> {
        self.enter(
            "get_authorized_client",
            vec![did.to_string(), client_id.to_string()],
        )?;
        self.inner.get_authorized_client(did, client_id).await
    }
    async fn list_authorized_clients(&self, did: &str) -> Result<Vec<AuthorizedClient>> {
        self.enter("list_authorized_clients", vec![did.to_string()])?;
        self.inner.list_authorized_clients(did).await
    }
    async fn delete_authorized_client(&self, did: &str, client_id: &str) -> Result<bool> {
        self.enter(
            "delete_authorized_client",
            vec![did.to_string(), client_id.to_string()],
        )?;
        self.inner.delete_authorized_client(did, client_id).await
    }
    async fn delete_authorized_clients(&self, did: &str) -> Result<()> {
        self.enter("delete_authorized_clients", vec![did.to_string()])?;
        self.inner.delete_authorized_clients(did).await
    }
    async fn put_console_session(&self, session: ConsoleSession) -> Result<()> {
        self.enter("put_console_session", vec![])?;
        self.inner.put_console_session(session).await
    }
    async fn get_console_session(
        &self,
        id_hash: &str,
        now: &str,
    ) -> Result<Option<ConsoleSession>> {
        self.enter(
            "get_console_session",
            vec![id_hash.to_string(), now.to_string()],
        )?;
        self.inner.get_console_session(id_hash, now).await
    }
    async fn delete_console_session(&self, id_hash: &str) -> Result<()> {
        self.enter("delete_console_session", vec![id_hash.to_string()])?;
        self.inner.delete_console_session(id_hash).await
    }
    async fn delete_console_sessions(&self, did: &str) -> Result<u64> {
        self.enter("delete_console_sessions", vec![did.to_string()])?;
        self.inner.delete_console_sessions(did).await
    }
    async fn put_pending_login(
        &self,
        state: &str,
        data: &serde_json::Value,
        expires_at: &str,
    ) -> Result<()> {
        self.enter(
            "put_pending_login",
            vec![state.to_string(), expires_at.to_string()],
        )?;
        self.inner.put_pending_login(state, data, expires_at).await
    }
    async fn take_pending_login(
        &self,
        state: &str,
        now: &str,
    ) -> Result<Option<serde_json::Value>> {
        self.enter(
            "take_pending_login",
            vec![state.to_string(), now.to_string()],
        )?;
        self.inner.take_pending_login(state, now).await
    }
    async fn create_app_password(&self, password: AppPassword) -> Result<bool> {
        self.enter("create_app_password", vec![])?;
        self.inner.create_app_password(password).await
    }
    async fn list_app_passwords(&self, group_did: &str) -> Result<Vec<AppPassword>> {
        self.enter("list_app_passwords", vec![group_did.to_string()])?;
        self.inner.list_app_passwords(group_did).await
    }
    async fn find_app_password(
        &self,
        group_did: &str,
        password_hash: &str,
    ) -> Result<Option<AppPassword>> {
        self.enter(
            "find_app_password",
            vec![group_did.to_string(), password_hash.to_string()],
        )?;
        self.inner.find_app_password(group_did, password_hash).await
    }
    async fn touch_app_password(&self, group_did: &str, name: &str, at: &str) -> Result<()> {
        self.enter(
            "touch_app_password",
            vec![group_did.to_string(), name.to_string(), at.to_string()],
        )?;
        self.inner.touch_app_password(group_did, name, at).await
    }
    async fn delete_app_password(&self, group_did: &str, name: &str) -> Result<bool> {
        self.enter(
            "delete_app_password",
            vec![group_did.to_string(), name.to_string()],
        )?;
        self.inner.delete_app_password(group_did, name).await
    }
}

#[async_trait]
impl MembershipStore for Faulty<dyn MembershipStore> {
    async fn get_member(&self, group_did: &str, actor_did: &str) -> Result<Option<Member>> {
        self.enter(
            "get_member",
            vec![group_did.to_string(), actor_did.to_string()],
        )?;
        self.inner.get_member(group_did, actor_did).await
    }
    async fn put_member(&self, member: Member) -> Result<()> {
        self.enter("put_member", vec![])?;
        self.inner.put_member(member).await
    }
    async fn remove_member(&self, group_did: &str, actor_did: &str) -> Result<bool> {
        self.enter(
            "remove_member",
            vec![group_did.to_string(), actor_did.to_string()],
        )?;
        self.inner.remove_member(group_did, actor_did).await
    }
    async fn list_members(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Member>> {
        self.enter("list_members", vec![group_did.to_string()])?;
        self.inner.list_members(group_did, cursor, limit).await
    }
    async fn count_members_with_role(&self, group_did: &str, role: &str) -> Result<u64> {
        self.enter(
            "count_members_with_role",
            vec![group_did.to_string(), role.to_string()],
        )?;
        self.inner.count_members_with_role(group_did, role).await
    }
    async fn actor_groups(&self, actor_did: &str) -> Result<Vec<String>> {
        self.enter("actor_groups", vec![actor_did.to_string()])?;
        self.inner.actor_groups(actor_did).await
    }
    async fn list_roles(&self, group_did: &str) -> Result<Vec<RoleDefinition>> {
        self.enter("list_roles", vec![group_did.to_string()])?;
        self.inner.list_roles(group_did).await
    }
    async fn put_role(&self, role: RoleDefinition) -> Result<()> {
        self.enter("put_role", vec![])?;
        self.inner.put_role(role).await
    }
    async fn delete_role(&self, group_did: &str, name: &str) -> Result<bool> {
        self.enter("delete_role", vec![group_did.to_string(), name.to_string()])?;
        self.inner.delete_role(group_did, name).await
    }
    async fn put_join_request(&self, request: JoinRequest) -> Result<()> {
        self.enter("put_join_request", vec![])?;
        self.inner.put_join_request(request).await
    }
    async fn get_join_request(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<Option<JoinRequest>> {
        self.enter(
            "get_join_request",
            vec![group_did.to_string(), actor_did.to_string()],
        )?;
        self.inner.get_join_request(group_did, actor_did).await
    }
    async fn list_join_requests(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<JoinRequest>> {
        self.enter("list_join_requests", vec![group_did.to_string()])?;
        self.inner
            .list_join_requests(group_did, cursor, limit)
            .await
    }
    async fn delete_join_request(&self, group_did: &str, actor_did: &str) -> Result<bool> {
        self.enter(
            "delete_join_request",
            vec![group_did.to_string(), actor_did.to_string()],
        )?;
        self.inner.delete_join_request(group_did, actor_did).await
    }
    async fn resolve_join_request(
        &self,
        group_did: &str,
        actor_did: &str,
        status: &str,
        resolved_by: &str,
    ) -> Result<bool> {
        self.enter(
            "resolve_join_request",
            vec![
                group_did.to_string(),
                actor_did.to_string(),
                status.to_string(),
                resolved_by.to_string(),
            ],
        )?;
        self.inner
            .resolve_join_request(group_did, actor_did, status, resolved_by)
            .await
    }
    async fn put_invite(&self, invite: Invite) -> Result<()> {
        self.enter("put_invite", vec![])?;
        self.inner.put_invite(invite).await
    }
    async fn get_invite(&self, group_did: &str, invitee_did: &str) -> Result<Option<Invite>> {
        self.enter(
            "get_invite",
            vec![group_did.to_string(), invitee_did.to_string()],
        )?;
        self.inner.get_invite(group_did, invitee_did).await
    }
    async fn delete_invite(&self, group_did: &str, invitee_did: &str) -> Result<bool> {
        self.enter(
            "delete_invite",
            vec![group_did.to_string(), invitee_did.to_string()],
        )?;
        self.inner.delete_invite(group_did, invitee_did).await
    }
    async fn list_invites(
        &self,
        group_did: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<Invite>> {
        self.enter("list_invites", vec![group_did.to_string()])?;
        self.inner.list_invites(group_did, cursor, limit).await
    }
    async fn invites_to(&self, invitee_did: &str) -> Result<Vec<Invite>> {
        self.enter("invites_to", vec![invitee_did.to_string()])?;
        self.inner.invites_to(invitee_did).await
    }
    async fn get_member_entry(
        &self,
        group_did: &str,
        actor_did: &str,
    ) -> Result<Option<MemberEntry>> {
        self.enter(
            "get_member_entry",
            vec![group_did.to_string(), actor_did.to_string()],
        )?;
        self.inner.get_member_entry(group_did, actor_did).await
    }
    async fn set_member_profile(
        &self,
        group_did: &str,
        actor_did: &str,
        handle: Option<String>,
        display_name: Option<String>,
    ) -> Result<bool> {
        self.enter(
            "set_member_profile",
            vec![group_did.to_string(), actor_did.to_string()],
        )?;
        self.inner
            .set_member_profile(group_did, actor_did, handle, display_name)
            .await
    }
    async fn list_member_entries(
        &self,
        group_did: &str,
        q: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Page<MemberEntry>> {
        self.enter("list_member_entries", vec![group_did.to_string()])?;
        self.inner
            .list_member_entries(group_did, q, cursor, limit)
            .await
    }
    async fn count_members(&self, group_did: &str) -> Result<u64> {
        self.enter("count_members", vec![group_did.to_string()])?;
        self.inner.count_members(group_did).await
    }
    async fn share_a_group(&self, a: &str, b: &str) -> Result<bool> {
        self.enter("share_a_group", vec![a.to_string(), b.to_string()])?;
        self.inner.share_a_group(a, b).await
    }
    async fn find_actor(&self, actor_did: &str) -> Result<Option<ActorProfile>> {
        self.enter("find_actor", vec![actor_did.to_string()])?;
        self.inner.find_actor(actor_did).await
    }
    async fn search_visible_actors(
        &self,
        viewer: &str,
        q: &str,
        limit: usize,
    ) -> Result<Vec<ActorProfile>> {
        self.enter(
            "search_visible_actors",
            vec![viewer.to_string(), q.to_string()],
        )?;
        self.inner.search_visible_actors(viewer, q, limit).await
    }
    async fn get_role(&self, group_did: &str, id: &str) -> Result<Option<Role>> {
        self.enter("get_role", vec![group_did.to_string(), id.to_string()])?;
        self.inner.get_role(group_did, id).await
    }
    async fn list_role_details(&self, group_did: &str) -> Result<Vec<Role>> {
        self.enter("list_role_details", vec![group_did.to_string()])?;
        self.inner.list_role_details(group_did).await
    }
    async fn grants(&self, group_did: &str) -> Result<Vec<Grant>> {
        self.enter("grants", vec![group_did.to_string()])?;
        self.inner.grants(group_did).await
    }
    async fn default_roles(&self, group_did: &str) -> Result<Vec<String>> {
        self.enter("default_roles", vec![group_did.to_string()])?;
        self.inner.default_roles(group_did).await
    }
    async fn apply_member_writes(
        &self,
        group_did: &str,
        writer: Option<Vec<String>>,
        writes: Vec<MemberWrite>,
        make: bool,
    ) -> Result<std::result::Result<Applied, ApiError>> {
        self.enter("apply_member_writes", vec![group_did.to_string()])?;
        self.inner
            .apply_member_writes(group_did, writer, writes, make)
            .await
    }
    async fn put_membership_rule(&self, rule: MembershipRuleEntry) -> Result<()> {
        self.enter("put_membership_rule", vec![])?;
        self.inner.put_membership_rule(rule).await
    }
    async fn delete_membership_rule(&self, group_did: &str, id: &str) -> Result<bool> {
        self.enter(
            "delete_membership_rule",
            vec![group_did.to_string(), id.to_string()],
        )?;
        self.inner.delete_membership_rule(group_did, id).await
    }
    async fn list_membership_rules(&self, group_did: &str) -> Result<Vec<MembershipRuleEntry>> {
        self.enter("list_membership_rules", vec![group_did.to_string()])?;
        self.inner.list_membership_rules(group_did).await
    }
}
