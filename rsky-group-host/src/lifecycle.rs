//! Group creation, activation, deactivation, deletion, handles, and recovery keys.

use crate::state::AppState;
use axum::Router;

pub fn routes() -> Router<AppState> {
    Router::new()
}
