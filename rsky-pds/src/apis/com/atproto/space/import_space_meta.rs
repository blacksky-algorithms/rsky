use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::{ImportedWriter, SpaceDefRow, SpacePolicy};
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::memberspace::require_member_did;
use crate::apis::com::atproto::repo::import_repo::{import_limit, require_accepting_imports};
use crate::apis::com::atproto::space::host::parse_policy;
use crate::apis::com::atproto::space::{
    internal_error, parse_space_uri, read_archive, repo_not_found, require_manage, space_def_error,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpaceImport;
use crate::config::ServerConfig;
use crate::space_scope::ManageOp;
use rocket::data::Data;
use rocket::State;
use rsky_space::star::{Drisl, StarReader};
use rsky_syntax::did::ensure_valid_did;
use std::fmt::Display;

const MAX_ARCHIVE: usize = 16 * 1024 * 1024;

/// The name importSpaceMeta's lexicon declares for a body that is not a space
/// meta archive, whichever part of it is wrong.
fn invalid_space_meta(message: impl Into<String>) -> ApiError {
    ApiError::BadRequest("InvalidSpaceMeta".to_string(), message.into())
}

fn bad_archive(error: impl Display) -> ApiError {
    invalid_space_meta(format!("bad space meta archive: {error}"))
}

/// What a space meta archive says of the space.
struct SpaceMeta {
    policy: SpacePolicy,
    members: Vec<(String, bool, bool)>,
    writers: Vec<ImportedWriter>,
}

/// Every key must be one this host implements, so the whole body is read
/// before the stored state is touched.
fn read_meta(bytes: &[u8]) -> Result<SpaceMeta, ApiError> {
    let mut archive = StarReader::new(bytes).map_err(bad_archive)?;
    let mut policy: Option<SpacePolicy> = None;
    let mut members: Vec<(String, bool, bool)> = Vec::new();
    let mut writers: Vec<ImportedWriter> = Vec::new();
    while let Some((key, value)) = archive.next_pair().map_err(bad_archive)? {
        let decoded = Drisl::decode_all(value)
            .map_err(|error| invalid_space_meta(format!("bad archive value: {error}")))?;
        let value_json = decoded.to_json();
        if key == "policy" {
            policy = Some(parse_policy(value_json)?);
        } else if let Some(member) = key.strip_prefix("com.atproto.memberspace.member/") {
            require_member_did(member)
                .map_err(|_| invalid_space_meta(format!("malformed member key: {key}")))?;
            let read = value_json["read"].as_bool();
            let write = value_json["write"].as_bool();
            match (read, write) {
                (Some(read), Some(write)) => {
                    members.push((member.to_string(), read, write));
                }
                _ => return Err(invalid_space_meta(format!("malformed member value: {key}"))),
            }
        } else if let Some(writer) = key.strip_prefix("writer/") {
            ensure_valid_did(writer)
                .map_err(|_| invalid_space_meta(format!("malformed writer key: {key}")))?;
            // The 0016 beta names the repo revision `repoRev` and adds the
            // writer's `spaceRev`; the alpha named it `rev`.
            let Some(rev) = value_json["repoRev"]
                .as_str()
                .or_else(|| value_json["rev"].as_str())
            else {
                return Err(invalid_space_meta(format!("malformed writer value: {key}")));
            };
            let space_rev = match &value_json["spaceRev"] {
                serde_json::Value::Null => None,
                serde_json::Value::String(space_rev)
                    if rsky_syntax::tid::is_valid_tid(space_rev.as_str()) =>
                {
                    Some(space_rev.clone())
                }
                _ => {
                    return Err(invalid_space_meta(format!(
                        "malformed writer spaceRev: {key}"
                    )))
                }
            };
            let hash = match decoded.get("data") {
                // How a digest that is not known is exported.
                Some(Drisl::Bytes(hash)) if hash.iter().all(|byte| *byte == 0) => None,
                Some(Drisl::Bytes(bytes)) => Some(hex::encode(bytes)),
                Some(Drisl::Str(hash)) => Some(hash.clone()),
                _ => None,
            };
            writers.push(ImportedWriter {
                did: writer.to_string(),
                rev: rev.to_string(),
                hash,
                space_rev,
            });
        } else {
            return Err(ApiError::BadRequest(
                "UnsupportedPolicy".to_string(),
                format!("unrecognized policy state key: {key}"),
            ));
        }
    }
    let Some(policy) = policy else {
        return Err(invalid_space_meta("space meta archive without a policy"));
    };
    Ok(SpaceMeta {
        policy,
        members,
        writers,
    })
}

/// `com.atproto.space.importSpaceMeta`: restore a space's host-side state
/// from an `atproto-space-meta` STAR archive during account migration
/// (spec §Space meta archive).
#[tracing::instrument(skip_all)]
#[rocket::post("/xrpc/com.atproto.space.importSpaceMeta", data = "<body>")]
pub async fn space_import_space_meta(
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
    let archive = StarReader::new(&bytes).map_err(bad_archive)?;
    let Some(space) = archive.metadata().get("space").and_then(Drisl::as_str) else {
        return Err(invalid_space_meta("space meta archive without a space"));
    };
    let space_id = parse_space_uri(space)?;
    require_manage(&credentials, &did, &space_id, ManageOp::Create)?;
    require_manage(&credentials, &did, &space_id, ManageOp::Update)?;
    let SpaceMeta {
        policy,
        members,
        writers,
    } = tokio::task::spawn_blocking(move || read_meta(&bytes))
        .await
        .map_err(internal_error("reading a space meta archive"))??;

    // The policy, members and writers are one state: replaced together, in
    // one transaction under the actor lock, or not at all.
    let transactor = actor_store
        .transact(did.clone(), blobstore_factory.blobstore(did.clone()))
        .await
        .map_err(repo_not_found)?;
    transactor
        .space
        .import_meta(
            SpaceDefRow {
                space_uri: space_id.uri(),
                space_type: space_id.space_type.clone(),
                skey: space_id.skey.clone(),
                policy,
                deleted: false,
            },
            members,
            writers,
        )
        .await
        .map_err(space_def_error)?;
    Ok(())
}
