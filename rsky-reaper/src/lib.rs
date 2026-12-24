//! `rsky-reaper` — an atproto **purge service**, as specified by BOSS-2.
//!
//! An atproto record never goes away on its own. There is no expiry, no
//! time-to-live and no scheduled deletion anywhere in the protocol: a record
//! stays in its repository until somebody deletes it. Sixty-eight published
//! record types carry a field saying when they stop being *current* — most of
//! them spelled `expiresAt` — and not one of them causes a deletion, because
//! nothing in atproto can.
//!
//! A purge service is the missing half. A user, or the client acting for them,
//! writes a small `community.blacksky.purge.record` beside the record they want
//! gone, saying which record and at what time. The service holds an OAuth grant
//! from that user, watches their own repos for those instructions, and deletes
//! what they name when the time arrives.
//!
//! # What it is, and what it deliberately is not
//!
//! > A service that holds an OAuth grant from a user, watches that user's own
//! > repos for `community.blacksky.purge.record` records, and deletes the
//! > records they name when the time in them arrives — acting as the user, in
//! > the user's own repos, and nowhere else.
//!
//! It is **not a syncer**: it holds no space credential, is not in any writer
//! set, is named in no policy, and a space host that has never heard of it
//! behaves identically. It serves no XRPC method. It is an OAuth client and a
//! scheduler, and that is the whole of it.
//!
//! The smallness is deliberate and it is load-bearing. Everything the service
//! needs already exists: OAuth with `space:` scopes, `com.atproto.space`'s
//! `listSpaces`, `listRecords`, `listRepoOps`, `getRecord` and `applyWrites`.
//! No PDS has to change, no lexicon upstream has to change, and no space host
//! has to cooperate.
//!
//! # The two rules everything else is written around
//!
//! **A write names the repo it targets, and that repo must be the authenticated
//! one.** There is no delegated writing into someone else's permissioned repo —
//! both rsky and the reference implementation refuse it in every write handler.
//! So the service is account-scoped rather than space-scoped: it can only ever
//! delete in repos whose owners enrolled it, which is also why it never needs
//! to read anybody else's repo and so never needs a space credential.
//!
//! **Deleting early is unrecoverable; deleting late is a nuisance.** The
//! protocol keeps no copy and leaves no tombstone. Every rule here that looks
//! over-cautious — parsing `purgeAt` to an instant rather than comparing
//! strings, the non-zero grace margin, re-checking a `cid` guard on every retry
//! rather than once — exists because the two directions of error are not
//! symmetric.
//!
//! # Scope of this implementation
//!
//! atproto Spaces only. Public repositories need entirely different discovery
//! machinery — a firehose exists, backfill is unbounded, and an enumerable
//! index of what is about to vanish is a gift to archivers that it is not
//! inside a space — and are deferred.
//!
//! # The pieces
//!
//! [`purge_record`] is the instruction and the parse that makes deleting early
//! hard. [`scope`] reads the grant an account actually gave and refuses the
//! dangerous ones. [`xrpc`] and [`space`] are the calls, and the judgement
//! about what a refusal means. [`schedule`] decides what is due and in what
//! grouping it may be deleted; [`runner`] does it. [`store`] holds the one
//! thing that cannot be rebuilt. [`config`] and [`http`] are the client's
//! identity and the surface an enrolment arrives through, [`transport`] is
//! how a session reaches a PDS, [`lifecycle`] notices when an account moves or
//! goes away, and [`supervisor`] decides when any of it is worth doing.
//!
//! # Status
//!
//! Early. It runs, enrols accounts, and deletes what their purge records name.
//! It has not been deployed anywhere, and no OAuth-authenticated, unattended
//! deletion service for atproto appears to have existed before, so expect the
//! first deployment to find things this one does not anticipate.
//!
//! # Specification
//!
//! BOSS-2 — *atproto Record Purging*, in `blacksky-proposals`. Nothing in it or
//! here is Blacksky-specific: an NSID's authority names whoever *defined* a
//! lexicon, not who may use it, so anyone may write these records, on any PDS,
//! in any space, and anyone may run a service that acts on them.

pub mod config;
pub mod error;
pub mod http;
pub mod lifecycle;
pub mod purge_record;
pub mod runner;
pub mod schedule;
pub mod scope;
pub mod space;
pub mod store;
pub mod supervisor;
pub mod transport;
pub mod xrpc;

pub use config::Config;
pub use error::{ReaperError, Result};
pub use http::{router, AppState};
pub use lifecycle::{check, PublicTransport, Standing};
pub use purge_record::{Purge, PurgeRecord, Rejection};
pub use runner::{PassReport, Runner};
pub use schedule::{Batch, Entry, Guard, Margin, Schedule};
pub use scope::{Enrolment, Grant, Refusal, SpaceSource};
pub use space::{RecordRef, SpaceClient};
pub use store::{Abandoned, Cursor, SqliteStore};
pub use supervisor::{visit, Visit};
pub use transport::OAuthTransport;
pub use xrpc::{Benign, Disposition, Failure, Transport};
