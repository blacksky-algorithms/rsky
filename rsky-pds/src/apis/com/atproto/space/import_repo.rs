use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::{blob_cids_in_record, decode_record, oplog_window, ImportedRecord};
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::repo::import_repo::{import_limit, require_accepting_imports};
use crate::apis::com::atproto::space::publish::{published_creates, MANAGED_COLLECTIONS};
use crate::apis::com::atproto::space::{
    internal_error, parse_space_uri, read_archive, repo_not_found, require_repo_matches_subject,
    space_error,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpaceImport;
use crate::config::ServerConfig;
use crate::space_auth::require_scope;
use crate::space_scope::{SpaceAction, SpaceRequest};
use rocket::data::Data;
use rocket::State;
use rsky_space::car::{cid_for_block, RepoCarValidator};
use rsky_space::lthash::{element, LtHash};
use rsky_space::space_id::SpaceId;
use rsky_space::star::{record_path, Drisl, StarReader, STAR_MAGIC};
use std::fmt::Display;
use std::time::Duration;
use tokio::sync::{Semaphore, SemaphorePermit};

const DAG_CBOR: u64 = 0x71;
const MAX_ARCHIVE: usize = 64 * 1024 * 1024;
/// Far more than an archive of `MAX_ARCHIVE` bytes holds of real records.
const MAX_RECORDS: usize = 500_000;

/// Reading an archive's records takes a core for as long as it lasts, so only
/// a few are read at once.
static READING: Semaphore = Semaphore::const_new(2);
const WAIT_TO_READ: Duration = Duration::from_secs(30);

/// The name `importRepo`'s lexicon declares for a body that is not a repo
/// archive this host can take: malformed, truncated, or not matching its own
/// commit digest.
fn invalid_repo_file(message: impl Into<String>) -> ApiError {
    ApiError::BadRequest("InvalidRepoFile".to_string(), message.into())
}

fn bad_archive(error: impl Display) -> ApiError {
    invalid_repo_file(format!("bad repo archive: {error}"))
}

fn bad_record(error: impl Display) -> ApiError {
    invalid_repo_file(format!("bad record bytes: {error}"))
}

async fn turn_to_read(wait: Duration) -> Result<SemaphorePermit<'static>, ApiError> {
    match tokio::time::timeout(wait, READING.acquire()).await {
        Ok(Ok(turn)) => Ok(turn),
        _ => Err(ApiError::Overloaded(
            "too many concurrent repo imports".to_string(),
        )),
    }
}

/// The space an archive belongs to and the digest its commit carries, read
/// ahead of the records. Refused unless the repo is `did`'s own.
async fn read_commit(
    bytes: &[u8],
    space: Option<&str>,
    did: &str,
) -> Result<(SpaceId, Vec<u8>), ApiError> {
    if !bytes.starts_with(&STAR_MAGIC) {
        // A CAR's commit names neither: its space comes from the query, and
        // its repo is taken to be the account's own.
        let Some(space) = space.filter(|space| !space.is_empty()) else {
            return Err(ApiError::InvalidRequest(
                "a space is required when importing a CAR archive".to_string(),
            ));
        };
        let space_id = parse_space_uri(space)?;
        let car = RepoCarValidator::new(bytes).await.map_err(bad_archive)?;
        return Ok((space_id, car.commit().hash.to_vec()));
    }
    let archive = StarReader::new(bytes).map_err(bad_archive)?;
    let metadata = archive.metadata();
    let Some(space) = metadata.get("space").and_then(Drisl::as_str) else {
        return Err(invalid_repo_file("repo archive does not name its space"));
    };
    let space_id = SpaceId::parse(space)
        .map_err(|_| invalid_repo_file(format!("repo archive names an invalid space: {space}")))?;
    let repo = metadata.get("repo").and_then(Drisl::as_str);
    require_repo_matches_subject(repo.unwrap_or_default(), did).map_err(|_| {
        ApiError::BadRequest(
            "RepoMismatch".to_string(),
            "repo must equal the authenticated subject".to_string(),
        )
    })?;
    match metadata.get("data") {
        Some(Drisl::Bytes(digest)) => Ok((space_id, digest.clone())),
        _ => Err(invalid_repo_file("repo archive has no commit digest")),
    }
}

/// An archive's records as they are read, with the digest they add up to.
struct Records {
    kept: Vec<ImportedRecord>,
    digest: LtHash,
    limit: usize,
}

impl Records {
    fn add(
        &mut self,
        path: &str,
        bytes: Vec<u8>,
        record: &serde_json::Value,
    ) -> Result<(), ApiError> {
        let Some((collection, rkey)) = record_path(path) else {
            return Err(invalid_repo_file(format!("bad record path: {path}")));
        };
        if !record.is_object() {
            return Err(bad_record(format!("{path} is not an object")));
        }
        let cid = cid_for_block(DAG_CBOR, &bytes).to_string();
        self.digest.add(&element(collection, rkey, &cid));
        // Policy and member records are a copy of the stored configuration
        // (spec §Publishing to readers): the archive's copies are dropped and,
        // for the authority, republished from the stored def.
        if MANAGED_COLLECTIONS.contains(&collection) {
            return Ok(());
        }
        if self.kept.len() == self.limit {
            return Err(invalid_repo_file(format!(
                "repo archive holds more than {} records",
                self.limit
            )));
        }
        self.kept.push(ImportedRecord {
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid,
            bytes,
            blob_cids: blob_cids_in_record(record),
        });
        Ok(())
    }
}

/// The records of an archive, up to `limit` of them, whose digest must be the
/// one its commit carries: another means it is corrupt or truncated.
fn read_records(
    bytes: &[u8],
    digest: &[u8],
    limit: usize,
) -> Result<Vec<ImportedRecord>, ApiError> {
    let mut records = Records {
        kept: Vec::new(),
        digest: LtHash::new(),
        limit,
    };
    if bytes.starts_with(&STAR_MAGIC) {
        let mut archive = StarReader::new(bytes).map_err(bad_archive)?;
        while let Some((path, value)) = archive.next_pair().map_err(bad_archive)? {
            let record = Drisl::decode_all(value).map_err(bad_record)?;
            records.add(path, value.to_vec(), &record.to_json())?;
        }
    } else {
        // The archive is in memory, so this never waits.
        let blocks = tokio::runtime::Handle::current()
            .block_on(async {
                let car = RepoCarValidator::new(bytes).await?;
                car.into_records(digest).await
            })
            .map_err(bad_archive)?;
        for (path, _, value) in blocks {
            let record = decode_record(&value).map_err(bad_record)?;
            records.add(&path, value, &record)?;
        }
    }
    if records.digest.hash().as_slice() != digest {
        return Err(invalid_repo_file(
            "repo archive digest does not match its commit",
        ));
    }
    Ok(records.kept)
}

/// `com.atproto.space.importRepo`: import the authenticated account's repo
/// in a space from an archive during account migration, replacing whatever
/// this host holds (spec §Repo serialization). Both the spec's STAR archive
/// and the CAR stream `getRepo` serves are accepted.
#[tracing::instrument(skip_all)]
#[rocket::post("/xrpc/com.atproto.space.importRepo?<space>", data = "<body>")]
pub async fn space_import_repo(
    space: Option<String>,
    body: Data<'_>,
    auth: AccessSpaceImport,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    cfg: &State<ServerConfig>,
) -> Result<(), ApiError> {
    require_accepting_imports(cfg)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    let bytes = read_archive(body, import_limit(MAX_ARCHIVE).min(MAX_ARCHIVE)).await?;
    let (space_id, digest) = read_commit(&bytes, space.as_deref(), &did).await?;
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
    for request in &whole_repo {
        require_scope(&credentials, &did, &space_id, request)?;
    }
    let turn = turn_to_read(WAIT_TO_READ).await?;
    let records = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        read_records(&bytes, &digest, MAX_RECORDS)
    })
    .await
    .map_err(internal_error("reading a repo archive"))??;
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
        // §Account migration) and not be deleted (reference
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
        .import_space_repo(&space_id, records, published, oplog_window())
        .await
        .map_err(space_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_space::star::encode_star;
    use serde_json::json;

    const DID: &str = "did:plc:writer";
    const SPACE: &str = "at://did:plc:authority/space/com.example.forum/main";

    /// An archive of `paths`, each holding the same small record, and the
    /// digest its commit carries.
    fn archive(paths: &[&str]) -> (Vec<u8>, Vec<u8>) {
        let record = Drisl::from_json(&json!({"$type": "com.example.post"}))
            .unwrap()
            .encode_to_vec();
        let cid = cid_for_block(DAG_CBOR, &record).to_string();
        let mut digest = LtHash::new();
        let mut pairs = Vec::new();
        for path in paths {
            let (collection, rkey) = path.split_once('/').unwrap();
            digest.add(&element(collection, rkey, &cid));
            pairs.push((path.to_string(), record.clone()));
        }
        let metadata = Drisl::from_json(&json!({
            "$type": "atproto-space-repo", "ver": 1, "space": SPACE, "repo": DID
        }))
        .unwrap();
        (encode_star(&metadata, &pairs), digest.hash().to_vec())
    }

    /// Policy and member records count towards the digest, not towards what
    /// is kept.
    #[test]
    fn an_archive_holds_so_many_records_and_no_more() {
        let (bytes, digest) = archive(&[
            "com.atproto.memberspace.member/did:plc:someone",
            "com.example.post/3ka",
            "com.example.post/3kb",
        ]);
        let kept = read_records(&bytes, &digest, 2).unwrap();
        let rkeys: Vec<&str> = kept.iter().map(|record| record.rkey.as_str()).collect();
        assert_eq!(rkeys, ["3ka", "3kb"]);
        let refused = read_records(&bytes, &digest, 1).unwrap_err().to_string();
        assert!(refused.contains("more than 1 records"), "{refused}");
    }

    #[test]
    fn a_path_that_names_no_record_is_refused() {
        for path in [
            "com.example.post/",
            "com.example.post/a/b",
            "com.example.post/..",
            "com.example.post/a b",
            "post/3ka",
        ] {
            let (bytes, digest) = archive(&[path]);
            let refused = read_records(&bytes, &digest, 10).unwrap_err().to_string();
            assert!(refused.contains("bad record path"), "{path}: {refused}");
        }
    }

    #[tokio::test]
    async fn a_commit_without_a_digest_is_refused() {
        let (bytes, _) = archive(&[]);
        let refused = read_commit(&bytes, None, DID)
            .await
            .unwrap_err()
            .to_string();
        assert!(refused.contains("no commit digest"), "{refused}");
    }

    #[tokio::test]
    async fn an_import_is_refused_while_others_are_read() {
        let turns = READING.acquire_many(2).await.unwrap();
        let refused = turn_to_read(Duration::ZERO).await.unwrap_err();
        assert!(matches!(refused, ApiError::Overloaded(_)));
        drop(turns);
        assert!(turn_to_read(Duration::ZERO).await.is_ok());
    }
}
