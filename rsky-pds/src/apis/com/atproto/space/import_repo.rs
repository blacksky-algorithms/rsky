use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::{blob_cids_in_record, oplog_window, ImportedRecord};
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::publish::{published_creates, MANAGED_COLLECTIONS};
use crate::apis::com::atproto::space::repo_not_found;
use crate::apis::com::atproto::space::{
    parse_space_uri, read_archive, require_repo_matches_subject, space_error,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::space_auth::session_permits;
use crate::space_scope::{SpaceAction, SpaceRequest};
use rocket::data::Data;
use rocket::State;
use rsky_space::car::{cid_for_block, RepoCarValidator};
use rsky_space::lthash::{element, LtHash};
use rsky_space::space_id::SpaceId;
use rsky_space::star::{decode_star, Drisl, STAR_MAGIC};

const DAG_CBOR: u64 = 0x71;
const MAX_ARCHIVE: usize = 64 * 1024 * 1024;

/// `com.atproto.space.importRepo`: import the authenticated account's repo
/// in a space from an archive during account migration, replacing whatever
/// this host holds (spec §Repo serialization). Both the spec's STAR archive
/// and the CAR stream `getRepo` serves are accepted.
#[tracing::instrument(skip_all)]
/// The name `importRepo`'s lexicon declares for a body that is not a repo
/// archive this host can take: malformed, truncated, or not matching its own
/// commit digest.
fn invalid_repo_file(message: impl Into<String>) -> ApiError {
    ApiError::BadRequest("InvalidRepoFile".to_string(), message.into())
}

#[rocket::post("/xrpc/com.atproto.space.importRepo?<space>", data = "<body>")]
pub async fn space_import_repo(
    space: Option<String>,
    body: Data<'_>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
) -> Result<(), ApiError> {
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    let bytes = read_archive(body, MAX_ARCHIVE).await?;

    let (space_uri, repo, commit_data, records): (
        String,
        String,
        Option<Vec<u8>>,
        Vec<ImportedRecord>,
    ) = if bytes.len() >= 4 && bytes[..4] == STAR_MAGIC {
        let archive = decode_star(&bytes)
            .map_err(|error| invalid_repo_file(format!("bad repo archive: {error}")))?;
        let meta = &archive.metadata;
        // A STAR archive names its own space, so one that names none, or
        // names one that does not parse, is an archive this host cannot take
        // rather than a request missing or misusing a parameter. The shared
        // `parse_space_uri` below answers `InvalidRequest`, which is right
        // for the CAR path, where the space comes from the query.
        match meta.get("space").and_then(Drisl::as_str) {
            None => return Err(invalid_repo_file("repo archive does not name its space")),
            Some(uri) => {
                parse_space_uri(uri).map_err(|_| {
                    invalid_repo_file(format!("repo archive names an invalid space: {uri}"))
                })?;
            }
        }
        let (space_uri, repo) = (
            meta.get("space")
                .and_then(Drisl::as_str)
                .unwrap_or_default()
                .to_string(),
            meta.get("repo")
                .and_then(Drisl::as_str)
                .unwrap_or_default()
                .to_string(),
        );
        let commit_data = match meta.get("data") {
            Some(Drisl::Bytes(b)) => Some(b.clone()),
            _ => None,
        };
        let mut records = Vec::with_capacity(archive.pairs.len());
        for (path, value) in &archive.pairs {
            let (collection, rkey) = path
                .split_once('/')
                .ok_or_else(|| invalid_repo_file(format!("bad record path: {path}")))?;
            let cid = cid_for_block(DAG_CBOR, value).to_string();
            let mut pos = 0;
            let decoded = Drisl::decode(value, &mut pos)
                .map_err(|error| invalid_repo_file(format!("bad record bytes: {error}")))?;
            records.push(ImportedRecord {
                collection: collection.to_string(),
                rkey: rkey.to_string(),
                cid,
                bytes: value.clone(),
                blob_cids: blob_cids_in_record(&decoded.to_json()),
            });
        }
        (space_uri, repo, commit_data, records)
    } else {
        let validator = RepoCarValidator::new(&bytes[..])
            .await
            .map_err(|error| invalid_repo_file(format!("bad repo archive: {error}")))?;
        let commit = validator.commit().clone();
        let commit_hash = commit.hash.to_vec();
        let raw = validator
            .into_records(&commit_hash)
            .await
            .map_err(|error| invalid_repo_file(format!("bad repo archive: {error}")))?;
        let mut records = Vec::with_capacity(raw.len());
        for (path, cid, value) in raw {
            let (collection, rkey) = path
                .split_once('/')
                .ok_or_else(|| invalid_repo_file(format!("bad record path: {path}")))?;
            // A record that doesn't decode is the caller's archive, as in the STAR path.
            let value_json: serde_json::Value = rsky_common::cbor_to_struct(value.clone())
                .map_err(|error| invalid_repo_file(format!("bad record bytes: {error}")))?;
            records.push(ImportedRecord {
                collection: collection.to_string(),
                rkey: rkey.to_string(),
                cid: cid.to_string(),
                bytes: value,
                blob_cids: blob_cids_in_record(&value_json),
            });
        }
        // The CAR commit does not name its space or repo; the space
        // comes from the query param and the repo is the authenticated
        // account's own.
        (
            space.clone().unwrap_or_default(),
            did.clone(),
            Some(commit_hash),
            records,
        )
    };

    if space_uri.is_empty() {
        return Err(ApiError::InvalidRequest(
            "a space is required when importing a CAR archive".to_string(),
        ));
    }
    let space_id: SpaceId = parse_space_uri(&space_uri)?;
    // Only importRepo's lexicon declares a name for this; the other writers
    // that share the check answer InvalidRequest, which is all their lexicons
    // allow.
    require_repo_matches_subject(&repo, &did).map_err(|_| {
        ApiError::BadRequest(
            "RepoMismatch".to_string(),
            "repo must equal the authenticated subject".to_string(),
        )
    })?;
    // An import replaces the account's whole repo in the space, whatever
    // collections the archive happens to hold (an empty one included): the
    // session needs whole-space read and create/update/delete over every
    // collection, i.e. a grant with a literal `*` collection (reference
    // `importRepo.ts`). Full-access sessions carry no space scopes and pass.
    let whole_repo = [
        SpaceRequest::Read,
        SpaceRequest::Write {
            action: SpaceAction::Create,
            collection: "*".to_string(),
        },
        SpaceRequest::Write {
            action: SpaceAction::Update,
            collection: "*".to_string(),
        },
        SpaceRequest::Write {
            action: SpaceAction::Delete,
            collection: "*".to_string(),
        },
    ];
    if !whole_repo
        .iter()
        .all(|request| session_permits(&credentials, &did, &space_id, request))
    {
        return Err(ApiError::AuthRequiredError(
            "session does not cover importing this repo".to_string(),
        ));
    }
    // The archive's commit digest is recomputed from its records: a missing
    // digest leaves the archive unverifiable, a mismatch means it is corrupt
    // or truncated.
    let Some(want) = commit_data else {
        return Err(invalid_repo_file("repo archive has no commit digest"));
    };
    let mut lthash = LtHash::new();
    for record in &records {
        lthash.add(&element(&record.collection, &record.rkey, &record.cid));
    }
    if lthash.hash().as_slice() != want.as_slice() {
        return Err(invalid_repo_file(
            "repo archive digest does not match its commit",
        ));
    }
    // Policy and member records are a copy of the stored configuration
    // (spec §Publishing to readers): the archive's copies are dropped and,
    // for the authority, republished from the stored def below.
    let records: Vec<ImportedRecord> = records
        .into_iter()
        .filter(|record| !MANAGED_COLLECTIONS.contains(&record.collection.as_str()))
        .collect();
    // Replacing the repo and republishing the authority's policy and member
    // records are one transaction (reference `importRepo.ts`), so a failed
    // republish leaves the repo as it was. The configuration is read under
    // the account's write lock, so the records match the stored state.
    let transactor = actor_store
        .transact(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await
        .map_err(repo_not_found)?;
    let published = if space_id.authority == did {
        // The space itself must exist (importSpaceMeta runs first, spec
        // §Account migration) and not be deleted: deleteSpace keeps the
        // records, and an import must not replace them (reference
        // `getActiveSpacePolicy`).
        let def = transactor
            .space
            .get_space_def(&space_id.uri())
            .await
            .map_err(space_error)?
            .ok_or_else(|| {
                ApiError::BadRequest(
                    "SpaceNotFound".to_string(),
                    "import the space's meta archive first".to_string(),
                )
            })?;
        if def.deleted {
            return Err(ApiError::BadRequest(
                "SpaceNotFound".to_string(),
                "the space has been deleted".to_string(),
            ));
        }
        published_creates(&transactor.space, &space_id, &def.policy).await?
    } else {
        Vec::new()
    };
    transactor
        .space
        .replace_repo(&space_id, records, published, oplog_window())
        .await
        .map_err(space_error)?;
    Ok(())
}
