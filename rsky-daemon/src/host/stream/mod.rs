//! Serves the daemon's records as one ordered stream that keeps the newest message per subject, so any cursor ends at the current state.

pub mod log;
mod query;
mod server;

pub use server::{is_private, GET_STATUS, SUBSCRIBE};
