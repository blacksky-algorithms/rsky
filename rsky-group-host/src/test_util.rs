//! Signed credentials for tests: every account has a key derived from its
//! DID, published through [`TestIdentity`], so tests present tokens the
//! release verifiers check.

use crate::error::Result;
use crate::lifecycle::{service_jwt, HostKey};
use crate::oauth::provider::{build_unnarrowed_provider, GROUP_AUTH_CLIENT};
use crate::oauth::{IdentityResolver, ResolvedIdentity};
use crate::state::AppState;
use async_trait::async_trait;
use rsky_oauth::{ClientAuth, DirectTokenParams};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The signing key of the account `did`.
pub fn account_key(did: &str) -> HostKey {
    HostKey::from_bytes(&Sha256::digest(did.as_bytes())).expect("a digest is a valid secp256k1 key")
}

/// Resolves every DID to a document naming [`account_key`], unless told
/// otherwise.
#[derive(Default)]
pub struct TestIdentity {
    dids: Mutex<HashMap<String, ResolvedIdentity>>,
    handles: Mutex<HashMap<String, String>>,
}

impl TestIdentity {
    pub fn insert(&self, identity: ResolvedIdentity) {
        if let Some(handle) = &identity.handle {
            self.handles
                .lock()
                .unwrap()
                .insert(handle.clone(), identity.did.clone());
        }
        self.dids
            .lock()
            .unwrap()
            .insert(identity.did.clone(), identity);
    }
}

#[async_trait]
impl IdentityResolver for TestIdentity {
    async fn resolve_handle(&self, handle: &str) -> Result<Option<String>> {
        Ok(self.handles.lock().unwrap().get(handle).cloned())
    }

    async fn resolve_did(&self, did: &str) -> Result<Option<ResolvedIdentity>> {
        let known = self.dids.lock().unwrap().get(did).cloned();
        Ok(Some(known.unwrap_or_else(|| ResolvedIdentity {
            did: did.to_string(),
            signing_key: Some(account_key(did).did_key()),
            ..Default::default()
        })))
    }
}

/// `state` resolving identities through a fresh [`TestIdentity`].
pub fn with_test_identity(state: AppState) -> AppState {
    state.with_identity(Arc::new(TestIdentity::default()))
}

/// The service auth `did`'s own server would sign for it to call `lxm` here.
pub fn service_auth(state: &AppState, did: &str, lxm: &str) -> String {
    service_jwt(&account_key(did), did, &state.config.service_did, lxm)
}

/// A bearer group token, as `actor` acting as `group` with `scopes`,
/// unbounded by the group's policy: handlers must still check it.
pub async fn group_token(state: &AppState, group: &str, actor: &str, scopes: &[&str]) -> String {
    build_unnarrowed_provider(state)
        .issue_direct(
            DirectTokenParams {
                did: group.to_string(),
                actor_did: Some(actor.to_string()),
                client_id: GROUP_AUTH_CLIENT.to_string(),
                client_auth: ClientAuth::None,
                scope: scopes.join(" "),
                dpop_jkt: None,
                ttl_secs: 900,
                refreshable: false,
            },
            crate::oauth::now_secs(),
        )
        .await
        .expect("issuing a test group token")
        .access_token
}
