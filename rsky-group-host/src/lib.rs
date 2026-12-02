//! `rsky-group-host`: hosts group accounts over the `org.atgrp.*` lexicons.
//!
//! Handlers reach storage only through the domain store traits in [`store`],
//! authorization only through [`policy::GroupPolicy`], and in-process sync
//! notification only through [`sync_hook::LocalSyncHook`]; each can be
//! replaced via [`state::AppState::with_components`].

pub mod auth;
pub mod config;
pub mod error;
pub mod http;
pub mod lifecycle;
pub mod members;
pub mod moderation;
pub mod oauth;
pub mod policy;
pub mod spaces;
pub mod state;
pub mod store;
pub mod sync_hook;
#[cfg(test)]
pub mod test_util;

pub use config::GroupHostConfig;
pub use error::{GroupHostError, Result};
pub use state::AppState;

pub fn build_router(state: AppState) -> axum::Router {
    http::router(state)
}

/// How often expired auth state is pruned.
pub const PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Runs the host's periodic upkeep: pruning expired tokens, requests, and
/// replay records from the auth store.
pub fn spawn_background_tasks(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(PRUNE_INTERVAL);
        loop {
            tick.tick().await;
            prune(&state).await;
        }
    })
}

async fn prune(state: &AppState) {
    match state.auth_store.prune_expired(&rsky_common::now()).await {
        Ok(pruned) => tracing::debug!(pruned, "pruned expired auth state"),
        Err(e) => tracing::error!(error = %e, "could not prune expired auth state"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn background_tasks_prune_at_once() {
        use crate::store::testing::Faulty;
        use crate::store::AuthStore;
        let mut state = AppState::new_sqlite(GroupHostConfig::for_test("groups.test")).unwrap();
        let auth = std::sync::Arc::new(Faulty::new(
            state.auth_store.clone() as std::sync::Arc<dyn AuthStore>
        ));
        state.auth_store = auth.clone();
        let task = spawn_background_tasks(state.clone());
        for _ in 0..100 {
            if !auth.calls("prune_expired").is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        task.abort();
        assert_eq!(auth.calls("prune_expired").len(), 1);
        let failing = Faulty::new(auth as std::sync::Arc<dyn AuthStore>).failing("prune_expired");
        state.auth_store = std::sync::Arc::new(failing);
        prune(&state).await;
    }
}
