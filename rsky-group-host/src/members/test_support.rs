use crate::config::GroupHostConfig;
use crate::error::{GroupHostError, Result};
use crate::policy::DefaultGroupPolicy;
use crate::state::AppState;
use crate::store::auth::{AuthorizationRequest, GroupToken};
use crate::store::lifecycle::{GroupRecord, GroupSpace, GroupStatus, NewGroup, RecoveryKey};
use crate::store::membership::Member;
use crate::store::{AuthStore, LifecycleStore, Page, SqliteStores, Stores};
use crate::sync_hook::LocalSyncHook;
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

pub const G: &str = "did:plc:group";

fn unsupported<T>() -> Result<T> {
    Err(GroupHostError::not_implemented("test lifecycle store"))
}

#[derive(Default)]
pub struct FakeLifecycle {
    groups: Mutex<HashMap<String, GroupRecord>>,
}

impl FakeLifecycle {
    pub fn add(&self, did: &str, handle: &str) {
        let now = rsky_common::now();
        self.groups.lock().unwrap().insert(
            did.to_string(),
            GroupRecord {
                did: did.into(),
                handle: handle.into(),
                status: GroupStatus::Active,
                created_at: now.clone(),
                updated_at: now,
            },
        );
    }
}

pub fn groups_with(dids: &[&str]) -> Arc<FakeLifecycle> {
    let l = FakeLifecycle::default();
    for did in dids {
        l.add(
            did,
            &format!("{}.groups.test", did.rsplit(':').next().unwrap()),
        );
    }
    Arc::new(l)
}

#[async_trait]
impl LifecycleStore for FakeLifecycle {
    async fn create_group(&self, _group: NewGroup) -> Result<GroupRecord> {
        unsupported()
    }
    async fn get_group(&self, did: &str) -> Result<Option<GroupRecord>> {
        Ok(self.groups.lock().unwrap().get(did).cloned())
    }
    async fn get_group_by_handle(&self, _handle: &str) -> Result<Option<GroupRecord>> {
        unsupported()
    }
    async fn list_groups(&self, _cursor: Option<&str>, _limit: usize) -> Result<Page<GroupRecord>> {
        unsupported()
    }
    async fn set_status(&self, did: &str, status: GroupStatus) -> Result<()> {
        if let Some(g) = self.groups.lock().unwrap().get_mut(did) {
            g.status = status;
        }
        Ok(())
    }
    async fn update_handle(&self, _did: &str, _handle: &str) -> Result<()> {
        unsupported()
    }
    async fn signing_key(&self, _did: &str) -> Result<Option<Vec<u8>>> {
        unsupported()
    }
    async fn list_recovery_keys(&self, _group_did: &str) -> Result<Vec<RecoveryKey>> {
        unsupported()
    }
    async fn add_recovery_key(&self, _group_did: &str, _key_did: &str) -> Result<RecoveryKey> {
        unsupported()
    }
    async fn remove_recovery_key(&self, _group_did: &str, _key_did: &str) -> Result<bool> {
        unsupported()
    }
    async fn put_space(&self, _space: GroupSpace) -> Result<()> {
        unsupported()
    }
    async fn get_space(
        &self,
        _group_did: &str,
        _space_type: &str,
        _skey: &str,
    ) -> Result<Option<GroupSpace>> {
        unsupported()
    }
    async fn list_spaces(&self, _group_did: &str) -> Result<Vec<GroupSpace>> {
        unsupported()
    }
    async fn delete_space(&self, _group_did: &str, _space_type: &str, _skey: &str) -> Result<bool> {
        unsupported()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookCall {
    Commit(String, String, String),
    Revoked(String, String, Vec<String>),
}

#[derive(Default)]
pub struct RecordingHook(Mutex<Vec<HookCall>>);

impl RecordingHook {
    pub fn calls(&self) -> Vec<HookCall> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait]
impl LocalSyncHook for RecordingHook {
    async fn on_space_commit(&self, group_did: &str, space_id: &str, rev: &str) -> Result<()> {
        self.0.lock().unwrap().push(HookCall::Commit(
            group_did.into(),
            space_id.into(),
            rev.into(),
        ));
        Ok(())
    }
    async fn on_credentials_revoked(
        &self,
        group_did: &str,
        space_id: &str,
        revoked_dids: &[String],
    ) -> Result<()> {
        self.0.lock().unwrap().push(HookCall::Revoked(
            group_did.into(),
            space_id.into(),
            revoked_dids.to_vec(),
        ));
        Ok(())
    }
}

/// Records `revoke_actor_tokens`; `fail` makes it fail with a storage error.
#[derive(Default)]
pub struct RecordingAuth {
    revoked: Mutex<Vec<(String, String)>>,
    fail: bool,
}

impl RecordingAuth {
    pub fn failing() -> Self {
        Self {
            fail: true,
            ..Default::default()
        }
    }

    pub fn revoked(&self) -> Vec<(String, String)> {
        self.revoked.lock().unwrap().clone()
    }
}

fn no_auth<T>() -> Result<T> {
    Err(GroupHostError::not_implemented("test auth store"))
}

#[async_trait]
impl AuthStore for RecordingAuth {
    async fn put_token(&self, _token: GroupToken) -> Result<()> {
        no_auth()
    }
    async fn get_token(&self, _id: &str) -> Result<Option<GroupToken>> {
        no_auth()
    }
    async fn list_tokens(&self, _g: &str, _a: Option<&str>) -> Result<Vec<GroupToken>> {
        no_auth()
    }
    async fn revoke_token(&self, _id: &str) -> Result<bool> {
        no_auth()
    }
    async fn revoke_actor_tokens(&self, group_did: &str, actor_did: &str) -> Result<Vec<String>> {
        if self.fail {
            return Err(GroupHostError::Storage("token store down".into()));
        }
        self.revoked
            .lock()
            .unwrap()
            .push((group_did.into(), actor_did.into()));
        Ok(vec![format!("token-{actor_did}")])
    }
    async fn put_authorization_request(&self, _r: AuthorizationRequest) -> Result<()> {
        no_auth()
    }
    async fn take_authorization_request(&self, _u: &str) -> Result<Option<AuthorizationRequest>> {
        no_auth()
    }
    async fn consume_jti(&self, _jti: &str, _expires_at: &str) -> Result<bool> {
        no_auth()
    }
    async fn prune_expired(&self, _now: &str) -> Result<u64> {
        no_auth()
    }
}

pub struct Fixture {
    pub state: AppState,
    pub stores: Stores,
    pub lifecycle: Arc<FakeLifecycle>,
    pub hook: Arc<RecordingHook>,
    pub auth: Arc<RecordingAuth>,
}

impl Fixture {
    pub async fn new() -> Self {
        let auth = Arc::new(RecordingAuth::default());
        Self::build(auth.clone(), auth)
    }

    /// Uses `auth_store` in place of the recording one.
    pub async fn with_auth(auth_store: Arc<dyn AuthStore>) -> Self {
        Self::build(Arc::new(RecordingAuth::default()), auth_store)
    }

    fn build(auth: Arc<RecordingAuth>, auth_store: Arc<dyn AuthStore>) -> Self {
        let sqlite = SqliteStores::open_in_memory().unwrap();
        let lifecycle = groups_with(&[G]);
        let stores = Stores {
            lifecycle: lifecycle.clone(),
            auth: auth_store,
            membership: sqlite.membership,
            moderation: sqlite.moderation,
        };
        let policy = Arc::new(DefaultGroupPolicy::new(
            stores.lifecycle.clone(),
            stores.membership.clone(),
            stores.moderation.clone(),
        ));
        let hook = Arc::new(RecordingHook::default());
        let state = AppState::with_components(
            GroupHostConfig::for_test("groups.test"),
            stores.clone(),
            policy,
            hook.clone(),
        );
        Self {
            state,
            stores,
            lifecycle,
            hook,
            auth,
        }
    }

    pub async fn member(&self, did: &str, roles: &[&str]) {
        self.member_of(G, did, roles).await;
    }

    pub async fn member_of(&self, group: &str, did: &str, roles: &[&str]) {
        self.stores
            .membership
            .put_member(Member {
                group_did: group.into(),
                actor_did: did.into(),
                roles: roles.iter().map(|r| r.to_string()).collect(),
                joined_at: rsky_common::now(),
            })
            .await
            .unwrap();
    }

    /// Stores a role record in `G`, unchecked.
    pub async fn role(&self, key: &str, scopes: &[&str], assignable: &[&str]) {
        let write = crate::members::writes::MemberWrite::PutRole {
            key: key.into(),
            record: rsky_lexicon::org::atgrp::membership::RoleRecord {
                display_name: key.into(),
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
                assignable: assignable.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        };
        self.stores
            .membership
            .apply_member_writes(G, None, vec![write], true)
            .await
            .unwrap()
            .unwrap();
    }

    /// A `moderator` role as `org.atgrp.authModerate` grants it, able to
    /// assign `member`.
    pub async fn moderator_role(&self) {
        self.role(
            "moderator",
            &["include:org.atgrp.authModerate"],
            &["member"],
        )
        .await;
    }

    pub async fn ask(&self, did: &str) {
        self.stores
            .membership
            .put_join_request(crate::store::membership::JoinRequest {
                group_did: G.into(),
                actor_did: did.into(),
                message: None,
                created_at: rsky_common::now(),
            })
            .await
            .unwrap();
    }

    pub fn deactivate(&self, did: &str) {
        self.lifecycle
            .groups
            .lock()
            .unwrap()
            .get_mut(did)
            .unwrap()
            .status = GroupStatus::Deactivated;
    }

    pub async fn call(
        &self,
        method: &str,
        uri: &str,
        actor: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(actor) = actor {
            req = req.header("authorization", format!("Bearer {actor}"));
        }
        let req = match body {
            Some(body) => req
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let res = crate::build_router(self.state.clone())
            .oneshot(req)
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).into()));
        (status, json)
    }

    pub async fn get(&self, uri: &str, actor: &str) -> (StatusCode, serde_json::Value) {
        self.call("GET", uri, Some(actor), None).await
    }

    pub async fn post(
        &self,
        nsid: &str,
        actor: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        self.call("POST", &format!("/xrpc/{nsid}"), Some(actor), Some(body))
            .await
    }
}
