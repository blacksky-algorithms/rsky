//! `rsky-space` — atproto permissioned-data (spaces) primitives.
//!
//! Permissioned data is a **parallel protocol** to public atproto broadcast: a
//! user's records for a shared context ("space") live in a per-user
//! *permissioned repo* on their own PDS, summarized by a deniable LtHash
//! commit, and gated by credentials issued by a space authority. This crate is
//! the Rust analog of the upstream `@atproto/space` package — the shared
//! primitives consumed by both a space **authority/host** and a **syncer**:
//!
//! - [`car`] — permissioned repo CAR serialization and streaming validation.
//! - [`lthash`] — the homomorphic set-hash commitment over a repo's records.
//! - [`commit`] — the domain-separated commit context and deniable
//!   signature/MAC verification.
//! - [`credential`] — delegation tokens, space credentials, and client
//!   attestations (the JWT envelope + verification).
//! - [`jwk`] — minimal EC JWK (P-256) verification for ES256 client
//!   attestations.
//! - [`space_id`] — space and permissioned-record `at://.../space/...`
//!   addressing.
//! - [`types`] — signed commits, repo ops, and writer-set references.
//!
//! PDS-side hosting of permissioned repos is deferred to upstream
//! (`bluesky-social/atproto` PR #5187); this crate builds and is tested against
//! spec vectors independently of that.

pub mod car;
pub mod commit;
pub mod credential;
pub mod error;
pub mod http_signature;
pub mod jwk;
pub mod kem;
pub mod lthash;
pub mod mac;
pub mod response_mac;
pub mod space_id;
pub mod star;
pub mod types;

pub use car::{repo_car_bytes, repo_car_head, write_car_block, write_repo_car, RepoCarValidator};
pub use credential::generate_credential_key;
pub use error::{Result, SpaceError};
pub use jwk::{verify_es256, EcJwk, JwkSet};
pub use lthash::LtHash;
pub use response_mac::{
    build_response_commit_ctx, build_response_record_ctx, compute_response_commit_mac,
    compute_response_record_mac, verify_response_mac, RESPONSE_COMMIT_TAG, RESPONSE_RECORD_TAG,
};
pub use space_id::{is_space_uri, RecordId, SpaceId};
pub use star::{
    canonical_cbor_to_json, extract_blob_cids, json_to_canonical_cbor, validate_repo_star,
    ValidatedRepoRecord, ValidatedRepoStar,
};
pub use types::{RepoOp, RepoRef, SignedCommit};
