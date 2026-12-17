//! One ordered stream of what the host holds, for the services of the
//! application it belongs to. It is that of
//! `network.bsky.jetstream.spaces.subscribeEvents`.
//!
//! Only the newest message on each subject is kept, and for good, so a reader
//! that starts from any cursor ends with what is there now. Numbers are given
//! in the transaction that makes a change, and transactions follow one
//! another, so a message replaced while a reader catches up always has a
//! successor the reader has yet to come to.

pub mod log;
mod query;
mod server;

pub use server::{is_private, GET_STATUS, SUBSCRIBE};
