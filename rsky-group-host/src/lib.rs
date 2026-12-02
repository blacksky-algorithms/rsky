//! `rsky-group-host`: hosts group accounts over the `org.atgrp.*` lexicons.
//!
//! Handlers reach storage only through the domain store traits in [`store`],
//! authorization only through [`policy::GroupPolicy`], and in-process sync
//! notification only through [`sync_hook::LocalSyncHook`]; each can be
//! replaced via [`state::AppState::with_components`].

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

pub use config::GroupHostConfig;
pub use error::{GroupHostError, Result};
pub use state::AppState;

pub fn build_router(state: AppState) -> axum::Router {
    http::router(state)
}
