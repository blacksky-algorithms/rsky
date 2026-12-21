//! One ordered stream of the records the daemon holds, served to the other
//! services of its application as
//! `network.bsky.jetstream.spaces.subscribeEvents`.
//!
//! Only the newest message for each subject is kept, and it is kept for good,
//! so a reader that starts from any cursor ends with the current state.
//! Sequence numbers are assigned in the transaction that makes a change, and
//! transactions run one after another. So a message replaced while a reader
//! catches up always has a successor the reader has not reached yet.

pub mod log;
mod query;
mod server;

pub use server::{is_private, GET_STATUS, SUBSCRIBE};
