//! `com.atproto.space.*` routes: the repo-host, space-host, and PDS method
//! groups of the permissioned-data proposal.

use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::commit::{sign_commit, to_lexicon};
use crate::actor_store::space::{
    legacy_blob_in_record, oplog_window, SpaceCommitResult, SpaceStoreError, SpaceWrite,
};
use crate::actor_store::{ActorStore, ActorStoreReader, ActorStoreTransactor, ReadOnlyMode};
use crate::admission::NotAdmitted;
use crate::apis::com::atproto::repo::assert_repo_availability;
use crate::apis::ApiError;
use crate::space_auth::require_scope;
use crate::space_scope::{ManageOp, SpaceRequest};
use crate::write_notices::WriteNotices;
use anyhow::Result;
use chrono::{DateTime, Utc};
use rocket::State;
use rsky_space::space_id::SpaceId;

pub mod apply_writes;
pub mod authorize_space_sync;
pub mod clear_records;
pub mod create_record;
pub mod create_space;
pub mod delete_record;
pub mod delete_space;
pub mod delivery;
pub mod export_space_meta;
pub mod get_blob;
pub mod get_delegation_token;
pub mod get_latest_commit;
pub mod get_record;
pub mod get_repo;
pub mod get_repo_state;
pub mod get_space;
pub mod get_space_credential;
pub mod host;
pub mod import_repo;
pub mod import_space_meta;
pub mod kem;
pub mod list_blobs;
pub mod list_records;
pub mod list_repo_ops;
pub mod list_repos;
pub mod list_spaces;
pub mod list_writers;
pub mod notify_credential_revoked;
pub mod notify_write;
pub mod publish;
pub mod put_record;
pub mod register_notify;
pub mod remove_writer;
pub mod update_space;

/// When a registration made with a credential that expires at `exp` ends:
/// with it.
pub fn credential_expiry(exp: u64) -> Result<DateTime<Utc>, ApiError> {
    DateTime::from_timestamp(exp as i64, 0).ok_or(ApiError::RuntimeError)
}

pub fn format_expiry(expiry: &DateTime<Utc>) -> String {
    expiry.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Log-and-500 for local failures (missing key material, storage faults)
/// that a healthy instance never produces.
pub fn internal_error<E: std::fmt::Display>(context: &'static str) -> impl FnOnce(E) -> ApiError {
    move |error| {
        tracing::error!("{context}: {error}");
        ApiError::RuntimeError
    }
}

/// An import's archive body, refused as too large when it runs past `limit`
/// bytes: a STAR archive has no end marker, so one cut at the limit could
/// decode as a complete archive.
pub async fn read_archive(body: rocket::data::Data<'_>, limit: usize) -> Result<Vec<u8>, ApiError> {
    let bytes = body
        .open((limit as u64).into())
        .into_bytes()
        .await
        .map_err(|_| ApiError::RuntimeError)?;
    if !bytes.is_complete() {
        return Err(ApiError::PayloadTooLarge);
    }
    Ok(bytes.into_inner())
}

pub fn parse_space_uri(space: &str) -> Result<SpaceId, ApiError> {
    SpaceId::parse(space)
        .map_err(|_| ApiError::InvalidRequest(format!("invalid space uri: {space}")))
}

/// The refusal for an account whose actor store cannot be opened. A route's
/// own caller always has one, so this is a named function rather than a
/// closure at each call site.
pub fn repo_not_found(error: anyhow::Error) -> ApiError {
    if error.is::<NotAdmitted>() || error.is::<ReadOnlyMode>() {
        return error.into();
    }
    ApiError::BadRequest("RepoNotFound".to_string(), error.to_string())
}

pub fn space_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<SpaceStoreError>() {
        Some(SpaceStoreError::SpaceNotFound(_)) => {
            ApiError::BadRequest("SpaceNotFound".to_string(), error.to_string())
        }
        // Declared beside SpaceNotFound and distinct from it: the space is
        // here, this account just has nothing in it yet. The reference throws
        // this one from `listRepoOps.ts:56`.
        Some(SpaceStoreError::RepoNotFound(_)) => {
            ApiError::BadRequest("RepoNotFound".to_string(), error.to_string())
        }
        Some(SpaceStoreError::SpaceDeleted(_)) => {
            ApiError::BadRequest("SpaceDeleted".to_string(), error.to_string())
        }
        // The name applyWrites declares, and the one the reference throws.
        Some(SpaceStoreError::RecordExists(_)) => {
            ApiError::BadRequest("RecordAlreadyExists".to_string(), error.to_string())
        }
        Some(SpaceStoreError::RecordNotFound(_)) => ApiError::RecordNotFound,
        Some(SpaceStoreError::HistoryUnavailable) => {
            ApiError::BadRequest("HistoryUnavailable".to_string(), error.to_string())
        }
        Some(SpaceStoreError::InvalidSwap(_)) => {
            ApiError::BadRequest("InvalidSwap".to_string(), error.to_string())
        }
        Some(SpaceStoreError::MemberNotFound(_)) => {
            ApiError::BadRequest("MemberNotFound".to_string(), error.to_string())
        }
        Some(SpaceStoreError::InvalidCursor(_)) => {
            ApiError::BadRequest("InvalidCursor".to_string(), error.to_string())
        }
        Some(SpaceStoreError::PolicyMismatch(_)) => {
            ApiError::BadRequest("PolicyMismatch".to_string(), error.to_string())
        }
        None => error.into(),
    }
}

/// Space-definition errors: a conflicting `createSpace` is a
/// `SpaceAlreadyExists`, everything else maps like a repo error.
pub fn space_def_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<SpaceStoreError>() {
        Some(SpaceStoreError::RecordExists(_)) => ApiError::BadRequest(
            "SpaceAlreadyExists".to_string(),
            "a space with this type and key already exists".to_string(),
        ),
        _ => space_error(error),
    }
}

/// A method on a space as a whole is for its authority, whose session must
/// hold the scope for it (reference `assertSpaceAuthority`).
fn require_authority(
    credentials: &crate::auth_verifier::Credentials,
    did: &str,
    space: &SpaceId,
    request: &SpaceRequest,
) -> Result<(), ApiError> {
    require_scope(credentials, did, space, request)?;
    if space.authority != did {
        return Err(ApiError::BadRequest(
            "NotAuthorized".to_string(),
            "Not the space authority".to_string(),
        ));
    }
    Ok(())
}

pub fn require_manage(
    credentials: &crate::auth_verifier::Credentials,
    did: &str,
    space: &SpaceId,
    op: ManageOp,
) -> Result<(), ApiError> {
    require_authority(credentials, did, space, &SpaceRequest::Manage(op))
}

/// `listMembers`-style queries accept a `read_self` grant from the space
/// authority rather than a manage scope.
pub fn require_read_self(
    credentials: &crate::auth_verifier::Credentials,
    did: &str,
    space: &SpaceId,
) -> Result<(), ApiError> {
    require_authority(credentials, did, space, &SpaceRequest::ReadSelf)
}

/// A write names the repo it targets, which must be the authenticated one:
/// there is no delegated writing into someone else's permissioned repo.
pub fn require_repo_matches_subject(repo: &str, subject: &str) -> Result<(), ApiError> {
    if repo == subject {
        Ok(())
    } else {
        Err(ApiError::InvalidRequest(
            "repo must equal the authenticated subject".to_string(),
        ))
    }
}

/// Open a read handle on a locally hosted, available repo.
pub async fn open_local_repo(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: &AccountManager,
    did: &str,
    is_user_or_admin: bool,
) -> Result<ActorStoreReader, ApiError> {
    // Named as public sync names it: RepoNotFound, RepoTakendown or
    // RepoDeactivated (0016 beta, §Takedowns).
    assert_repo_availability(did, is_user_or_admin, account_manager).await?;
    let reader = actor_store
        .read(
            did.to_string(),
            blobstore_factory.blobstore(did.to_string()),
        )
        .await
        .map_err(repo_not_found)?;
    Ok(reader)
}

/// Sign the current commit for a repo at serve time.
pub async fn serve_commit(
    reader: &ActorStoreReader,
    space_uri: &str,
) -> Result<rsky_lexicon::com::atproto::space::SignedCommit, ApiError> {
    let state = reader
        .space
        .live_repo_state(space_uri)
        .await
        .map_err(space_error)?;
    let keypair = reader
        .keypair()
        .await
        .map_err(internal_error("missing actor keypair"))?;
    let commit = sign_commit(&keypair, space_uri, &reader.did, &state.rev, &state.hash())
        .map_err(internal_error("commit signing failed"))?;
    Ok(to_lexicon(&commit))
}

/// `SpaceDeleted` renamed `SpaceNotFound`, for the methods whose lexicons
/// declare only the latter.
pub(crate) fn deleted_as_not_found(error: ApiError) -> ApiError {
    match error {
        ApiError::BadRequest(name, message) if name == "SpaceDeleted" => {
            ApiError::BadRequest("SpaceNotFound".to_string(), message)
        }
        other => other,
    }
}

/// [`space_error`] for the space read methods, which do not declare
/// `SpaceDeleted`.
///
/// `getRepo`, `listRepoOps`, `getLatestCommit`, `listRecords`, `listBlobs`,
/// `getRecord` and `getBlob` each declare `SpaceNotFound` and `RepoNotFound`
/// and no deleted-specific name, so a strict client refuses `SpaceDeleted`
/// from any of them.
///
/// The name is `RepoNotFound`. For three of the seven that is what the
/// reference answers: its `deleteSpace` drops the `space_repo` row outright
/// (`packages/pds/src/actor-store/space/transactor.ts`), and `getRepo.ts`,
/// `getLatestCommit.ts` and `listRepoOps.ts` throw `RepoNotFound` when they
/// then find no repo state. The reference keeps `SpaceNotFound` for a space
/// whose *host account* is missing (`util.ts`), which is not this case.
///
/// The other four are not the reference's shape and are not claimed to be.
/// `listRecords`, `listBlobs`, `getRecord` and `getBlob` have no repo gate
/// there at all -- only `assertSpaceRead` and `assertRepoAvailability`, which
/// asks after the *account* -- and `deleteSpace` drops `space_record` and the
/// blob rows too, so on a deleted space the reference answers an empty list,
/// `RecordNotFound` or `BlobNotFound`. rsky refuses all seven instead, which
/// is what `main` already did for these four; this function only decides what
/// a refusal is called, not whether there is one. `RepoNotFound` is the name
/// for all seven so that the two read gates cannot disagree about one space.
///
/// The distinction reaches rsky-daemon, which reads a writer's repo through
/// four of these methods: `from_repo_host_xrpc` maps `RepoNotFound` to
/// `WriterEmpty`, which lets a sync carry on, and `SpaceNotFound` to
/// `PermanentPark`, which stops it for good. Only the space authority may
/// retire a space, and it says so through `authorizeSpaceSync` — the one
/// space method whose lexicon does declare `SpaceDeleted`, and which keeps
/// [`space_error`] unchanged.
pub fn space_read_error(error: anyhow::Error) -> ApiError {
    match space_error(error) {
        ApiError::BadRequest(name, message) if name == "SpaceDeleted" => {
            ApiError::BadRequest("RepoNotFound".to_string(), message)
        }
        other => other,
    }
}

/// Apply writes to the caller's repo in a space, then tell the space's host
/// (spec §Write notifications).
pub async fn apply_space_writes(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    did: &str,
    space: &SpaceId,
    writes: Vec<SpaceWrite>,
) -> Result<SpaceCommitResult, ApiError> {
    let repo = open_to_write(actor_store, blobstore_factory, did, space).await?;
    commit_space_writes(repo, write_notices, space, writes).await
}

/// The caller's store, to write to its repo in `space`. Nothing else writes
/// to it until it is dropped, so what is read from it holds for the write.
pub async fn open_to_write(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    did: &str,
    space: &SpaceId,
) -> Result<ActorStoreTransactor, ApiError> {
    // The authority may not write into a space it never created. The
    // reference refuses this in `ensureRepo`
    // (`packages/pds/src/actor-store/space/transactor.ts:452`), and the guard
    // there is narrow in the same way: it fires only when the writer is the
    // space's own authority. A member writing into someone else's space
    // legitimately starts with an empty repo, so this must not reach that
    // case.
    //
    // Without it the write succeeds and leaves a `space_repo` row with no
    // `space_def` behind it. That orphan is invisible to `getSpace` and
    // `authorizeSpaceSync`, which resolve through the definition, while
    // `listSpaces` still advertises it from its own `space_repo` arm -- so
    // the account is told it has a space that nothing else will serve.
    //
    // A deleted space answers the same name: the write lexicons declare only
    // `SpaceNotFound`, and `ensureRepo` makes no distinction either.
    if did == space.authority {
        host::local_space_def(actor_store, blobstore_factory, space)
            .await
            .map_err(deleted_as_not_found)?;
    }
    actor_store
        .transact(
            did.to_string(),
            blobstore_factory.blobstore(did.to_string()),
        )
        .await
        .map_err(repo_not_found)
}

/// [`apply_space_writes`] to the store [`open_to_write`] opened.
pub async fn commit_space_writes(
    repo: ActorStoreTransactor,
    write_notices: &State<WriteNotices>,
    space: &SpaceId,
    writes: Vec<SpaceWrite>,
) -> Result<SpaceCommitResult, ApiError> {
    let commit = repo
        .write_to_space(space, writes, oplog_window())
        .await
        .map_err(space_error)?;
    let own_space = repo.space.clone();
    // It holds the account's write lock.
    drop(repo);
    write_notices.tell(&own_space, space, &commit).await;
    Ok(commit)
}

/// The `notifyWrite` body a space host forwards to its registered syncers
/// (leg 2): the notice under its current field names, plus `rev` beside
/// `repoRev`.
///
/// `rev` is `repoRev`'s name before the 2026-10-01 spaces alpha. Syncers built
/// before then require it and refuse a notice without it -- among them the
/// rsky-daemon Acorn deploys. Current syncers read `repoRev`;
/// `NotifyWriteInput` accepts a body carrying both. Leg 1, to space hosts, is
/// unchanged.
pub fn syncer_notice_body(
    notice: &rsky_lexicon::com::atproto::space::NotifyWriteInput,
) -> serde_json::Value {
    let mut body = serde_json::to_value(notice).expect("NotifyWriteInput serializes");
    body["rev"] = serde_json::Value::String(notice.rev.clone());
    body
}

/// Basic rkey/skey syntax check (charset shared with public record keys).
pub fn valid_key_part(part: &str, max_len: usize) -> bool {
    !part.is_empty()
        && part.len() <= max_len
        && part != "."
        && part != ".."
        && part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '~'))
}

/// What `createRecord` and `putRecord` will take for one record.
///
/// The reference sets `jsonLimit: 1_000_000` on both routes
/// (`packages/pds/src/api/com/atproto/space/createRecord.ts:35`,
/// `putRecord.ts:33`). Ours was Rocket's default body limit of 1 MiB --
/// 1,048,576 -- which nobody chose for space records, leaving a band where a
/// record is writable here and refused there.
///
/// The reference counts the whole request body; this counts the record. The
/// envelope `createRecord` adds around it (`space`, `repo`, `collection`,
/// `rkey`) is a few hundred bytes, so at the very top of the range this is
/// still marginally the more permissive of the two. Counting the record is
/// what makes the number mean the same thing on both sides for the part that
/// travels: a record moves between hosts inside a STAR archive, where no
/// request envelope goes with it.
pub const MAX_RECORD_BYTES: usize = 1_000_000;

/// The largest integer every implementation reads back as it was written.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Whether the atproto data model, which has no floats, holds `number`.
fn is_data_model_number(number: &serde_json::Number) -> bool {
    number
        .as_i64()
        .is_some_and(|number| number.unsigned_abs() <= MAX_SAFE_INTEGER)
}

/// The first number in `value`, at any depth, the data model does not hold.
fn bad_number(value: &serde_json::Value) -> Option<&serde_json::Number> {
    match value {
        serde_json::Value::Number(number) => Some(number).filter(|n| !is_data_model_number(n)),
        serde_json::Value::Array(items) => items.iter().find_map(bad_number),
        serde_json::Value::Object(fields) => fields.values().find_map(bad_number),
        _ => None,
    }
}

/// Readies a space record as the reference PDS does: a record without `$type`
/// is given its collection's, and one whose `$type` is another is refused.
/// Records are checked against no Lexicon, so a caller that asks for that with
/// `validate` is refused rather than told it was done.
pub fn prepare_space_record(
    collection: &str,
    mut record: serde_json::Value,
    validate: Option<bool>,
) -> Result<serde_json::Value, ApiError> {
    // Before anything else, as the reference's limit is applied before its
    // handler runs.
    let size = serde_json::to_vec(&record)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);
    if size > MAX_RECORD_BYTES {
        return Err(ApiError::InvalidRequest(format!(
            "record is {size} bytes, over the {MAX_RECORD_BYTES} byte limit"
        )));
    }
    let Some(fields) = record.as_object_mut() else {
        return Err(ApiError::InvalidRequest(
            "record must be an object".to_string(),
        ));
    };
    fields
        .entry("$type")
        .or_insert_with(|| serde_json::Value::String(collection.to_string()));
    match fields["$type"].as_str() {
        None => return Err(ApiError::InvalidRequest("No $type provided".to_string())),
        Some(record_type) if record_type != collection => {
            return Err(ApiError::InvalidRequest(format!(
                "Invalid $type: expected {collection}, got {record_type}"
            )))
        }
        Some(_) => {}
    }
    if validate == Some(true) {
        return Err(ApiError::InvalidRequest(format!(
            "Unknown lexicon type: {collection}"
        )));
    }
    if let Some(number) = bad_number(&record) {
        return Err(ApiError::InvalidRequest(format!(
            "{number} is not an integer a record can hold"
        )));
    }
    if let Some(cid) = legacy_blob_in_record(&record) {
        return Err(ApiError::InvalidRequest(format!(
            "Legacy blobs are not allowed ({cid})"
        )));
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unopenable_store_is_repo_not_found() {
        assert!(matches!(
            repo_not_found(anyhow::anyhow!("no store for did:plc:gone")),
            ApiError::BadRequest(name, message)
                if name == "RepoNotFound" && message == "no store for did:plc:gone"
        ));
    }

    /// The read methods do not declare `SpaceDeleted`, so a deleted space has
    /// to reach them under a declared name, and `RepoNotFound` is the one the
    /// reference answers once `deleteSpace` has dropped the repo row.
    /// Everything else [`space_error`] produces is passed straight through,
    /// including the `SpaceDeleted` that `authorizeSpaceSync` still answers.
    #[test]
    fn a_deleted_space_reads_as_a_missing_repo() {
        assert!(matches!(
            space_read_error(SpaceStoreError::SpaceDeleted("at:space/x/y/z".into()).into()),
            ApiError::BadRequest(name, _) if name == "RepoNotFound"
        ));
        assert!(matches!(
            space_error(SpaceStoreError::SpaceDeleted("at:space/x/y/z".into()).into()),
            ApiError::BadRequest(name, _) if name == "SpaceDeleted"
        ));
        assert!(matches!(
            space_read_error(SpaceStoreError::RepoNotFound("at:space/x/y/z".into()).into()),
            ApiError::BadRequest(name, _) if name == "RepoNotFound"
        ));
        assert!(matches!(
            space_read_error(SpaceStoreError::SpaceNotFound("at:space/x/y/z".into()).into()),
            ApiError::BadRequest(name, _) if name == "SpaceNotFound"
        ));
    }

    #[test]
    fn repo_must_be_the_authenticated_subject() {
        assert!(require_repo_matches_subject("did:plc:a", "did:plc:a").is_ok());
        let error = require_repo_matches_subject("did:plc:b", "did:plc:a").unwrap_err();
        assert!(matches!(error, ApiError::InvalidRequest(_)));
    }

    #[test]
    fn syncer_notices_also_carry_the_pre_alpha_rev() {
        use rsky_lexicon::com::atproto::space::NotifyWriteInput;
        let notice = NotifyWriteInput {
            space: "at://did:plc:auth/space/com.example.forum/self".to_string(),
            repo: "did:plc:writer".to_string(),
            rev: "3jzfcijpj2z2c".to_string(),
            data: Some(vec![1, 2, 3]),
            space_rev: Some("3jzfcijpj2z2d".to_string()),
            prev_space_rev: None,
        };
        let body = syncer_notice_body(&notice);
        assert_eq!(body["repoRev"], "3jzfcijpj2z2c");
        assert_eq!(body["rev"], "3jzfcijpj2z2c");
        assert_eq!(body["spaceRev"], "3jzfcijpj2z2d");
        // A current syncer reads the body back as the notice it was.
        let read: NotifyWriteInput = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(read, notice);

        // A syncer built before the rename: `rev` required, `repoRev` unknown.
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct PreAlphaNotice {
            space: String,
            repo: String,
            rev: String,
        }
        let old: PreAlphaNotice = serde_json::from_value(body).unwrap();
        assert_eq!(old.rev, "3jzfcijpj2z2c");
    }
}
