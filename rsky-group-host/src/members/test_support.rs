use crate::config::GroupHostConfig;
use crate::error::Result;
use crate::policy::DefaultGroupPolicy;
use crate::state::AppState;
use crate::store::lifecycle::{GroupStatus, NewGroup};
use crate::store::membership::Member;
use crate::store::testing::Faulty;
use crate::store::{AuthStore, SqliteStores, Stores};
use crate::sync_hook::LocalSyncHook;
use crate::test_util::{account_key, service_auth, with_test_identity};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

pub const G: &str = "did:plc:group";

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

pub type RecordingAuth = Faulty<dyn AuthStore>;

impl Faulty<dyn AuthStore> {
    /// Each `(group, actor)` whose tokens were revoked.
    pub fn revoked(&self) -> Vec<(String, String)> {
        self.calls("revoke_actor_tokens")
            .into_iter()
            .map(|args| (args[0].clone(), args[1].clone()))
            .collect()
    }
}

/// A token store whose revocations fail.
pub fn failing_auth() -> Arc<dyn AuthStore> {
    let sqlite = SqliteStores::open_in_memory().unwrap();
    Arc::new(Faulty::new(sqlite.auth as Arc<dyn AuthStore>).failing("revoke_actor_tokens"))
}

pub struct Fixture {
    pub state: AppState,
    pub stores: Stores,
    pub hook: Arc<RecordingHook>,
    pub auth: Arc<RecordingAuth>,
}

impl Fixture {
    pub async fn new() -> Self {
        let sqlite = SqliteStores::open_in_memory().unwrap();
        let auth = Arc::new(Faulty::new(sqlite.auth.clone() as Arc<dyn AuthStore>));
        Self::build(sqlite, auth.clone(), auth).await
    }

    /// Uses `auth_store` in place of the recording one.
    pub async fn with_auth(auth_store: Arc<dyn AuthStore>) -> Self {
        let sqlite = SqliteStores::open_in_memory().unwrap();
        let auth = Arc::new(Faulty::new(sqlite.auth.clone() as Arc<dyn AuthStore>));
        Self::build(sqlite, auth, auth_store).await
    }

    async fn build(
        sqlite: SqliteStores,
        auth: Arc<RecordingAuth>,
        auth_store: Arc<dyn AuthStore>,
    ) -> Self {
        let mut stores: Stores = sqlite.into();
        stores.auth = auth_store;
        let policy = Arc::new(DefaultGroupPolicy::new(
            stores.lifecycle.clone(),
            stores.membership.clone(),
            stores.moderation.clone(),
        ));
        let hook = Arc::new(RecordingHook::default());
        let state = with_test_identity(AppState::with_components(
            GroupHostConfig::for_test("groups.test"),
            stores.clone(),
            policy,
            hook.clone(),
        ));
        let f = Self {
            state,
            stores,
            hook,
            auth,
        };
        f.add_group(G, "group.groups.test").await;
        f
    }

    /// Hosts the active group `did`.
    pub async fn add_group(&self, did: &str, handle: &str) {
        self.stores
            .lifecycle
            .create_group(NewGroup {
                did: did.into(),
                handle: handle.into(),
                signing_key: account_key(did).secret().to_vec(),
                created_by: did.into(),
            })
            .await
            .unwrap();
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

    pub async fn deactivate(&self, did: &str) {
        self.stores
            .lifecycle
            .set_status(did, GroupStatus::Deactivated)
            .await
            .unwrap();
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
            let lxm = uri.trim_start_matches("/xrpc/").split('?').next().unwrap();
            let token = service_auth(&self.state, actor, lxm);
            req = req.header("authorization", format!("Bearer {token}"));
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
