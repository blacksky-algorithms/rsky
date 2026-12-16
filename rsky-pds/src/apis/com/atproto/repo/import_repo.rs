use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::ApiError;
use crate::auth_verifier::scope::{AccountRepo, Scoped};
use crate::auth_verifier::AccessFullImport;
use crate::config::ServerConfig;
use crate::repo::prepare::{
    prepare_create, prepare_delete, prepare_update, PrepareCreateOpts, PrepareDeleteOpts,
    PrepareUpdateOpts,
};
use futures::{stream, StreamExt};
use lexicon_cid::Cid;
use reqwest::header;
use rocket::data::{FromData, Outcome, ToByteUnit};
use rocket::http::Status;
use rocket::{Data, Request, State};
use rsky_common::env::env_int;
use rsky_repo::block_map::BlockMap;
use rsky_repo::car::{read_stream_car_with_root, CarWithRoot};
use rsky_repo::parse::get_and_parse_record;
use rsky_repo::repo::Repo;
use rsky_repo::sync::consumer::{verify_diff, VerifyRepoInput};
use rsky_repo::types::{PreparedWrite, RecordWriteDescript, VerifiedDiff};
use std::num::NonZeroU64;

/// The most bytes an import's body may hold: the operator's limit for every
/// import, or `default` without one.
pub fn import_limit(default: usize) -> usize {
    env_int("PDS_MAX_REPO_IMPORT_SIZE").unwrap_or(default)
}

pub fn require_accepting_imports(cfg: &ServerConfig) -> Result<(), ApiError> {
    if !cfg.service.accepting_imports {
        return Err(ApiError::InvalidRequest(
            "Service is not accepting repo imports".to_string(),
        ));
    }
    Ok(())
}

pub struct ImportRepoInput {
    car_with_root: CarWithRoot,
}

#[rocket::async_trait]
impl<'r> FromData<'r> for ImportRepoInput {
    type Error = ApiError;

    #[tracing::instrument(skip_all)]
    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> Outcome<'r, Self, Self::Error> {
        let max_import_size = import_limit(100 * 1024 * 1024).bytes();
        match req.headers().get_one(header::CONTENT_LENGTH.as_ref()) {
            None => {
                let error = ApiError::InvalidRequest("Missing content-length header".to_string());
                req.local_cache(|| Some(error.clone()));
                Outcome::Error((Status::BadRequest, error))
            }
            Some(res) => match res.parse::<NonZeroU64>() {
                Ok(content_length) => {
                    if content_length.get().bytes() > max_import_size {
                        let error = ApiError::InvalidRequest(format!(
                            "Content-Length is greater than maximum of {max_import_size}"
                        ));
                        req.local_cache(|| Some(error.clone()));
                        return Outcome::Error((Status::BadRequest, error));
                    }

                    let import_datastream = data.open(content_length.get().bytes());
                    match read_stream_car_with_root(import_datastream).await {
                        Ok(car_with_root) => Outcome::Success(ImportRepoInput { car_with_root }),
                        Err(error) => {
                            let error = ApiError::InvalidRequest(error.to_string());
                            req.local_cache(|| Some(error.clone()));
                            Outcome::Error((Status::BadRequest, error))
                        }
                    }
                }
                Err(_error) => {
                    tracing::error!("{}", format!("Error parsing content-length\n{_error}"));
                    let error =
                        ApiError::InvalidRequest("Error parsing content-length".to_string());
                    req.local_cache(|| Some(error.clone()));
                    Outcome::Error((Status::BadRequest, error))
                }
            },
        }
    }
}

#[tracing::instrument(skip_all)]
#[rocket::post("/xrpc/com.atproto.repo.importRepo", data = "<import_repo_input>")]
pub async fn import_repo(
    auth: Scoped<AccountRepo, AccessFullImport>,
    import_repo_input: ImportRepoInput,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    cfg: &State<ServerConfig>,
) -> Result<(), ApiError> {
    require_accepting_imports(cfg)?;
    let requester = auth.did().await?;
    let mut actor_txn = actor_store
        .transact(
            requester.clone(),
            blobstore_factory.blobstore(requester.clone()),
        )
        .await?;

    // Get current repo if it exists
    let curr_root: Option<Cid> = actor_txn.get_repo_root().await;
    let curr_repo: Option<Repo> = match curr_root {
        None => None,
        Some(_root) => Some(Repo::load(actor_txn.storage.clone(), curr_root).await?),
    };

    // Process imported car
    let car_with_root = import_repo_input.car_with_root;

    // Get verified difference from current repo and imported repo
    let mut imported_blocks: BlockMap = car_with_root.blocks;
    let imported_root: Cid = car_with_root.root;
    let opts = VerifyRepoInput {
        ensure_leaves: Some(false),
    };

    let diff: VerifiedDiff = match verify_diff(
        curr_repo,
        &mut imported_blocks,
        imported_root,
        None,
        None,
        Some(opts),
    )
    .await
    {
        Ok(res) => res,
        Err(error) => {
            tracing::error!("{:?}", error);
            return Err(ApiError::RuntimeError);
        }
    };

    let commit_data = diff.commit;
    let imported_rev = commit_data.rev.clone();
    let prepared_writes: Vec<PreparedWrite> =
        prepare_import_repo_writes(requester.clone(), diff.writes, &imported_blocks).await?;
    match actor_txn
        .process_import_repo(commit_data, prepared_writes)
        .await
    {
        Ok(_res) => {}
        Err(error) => {
            tracing::error!("Error importing repo\n{error}");
            return Err(ApiError::RuntimeError);
        }
    }
    // an accepted import exposes its revision like a read would
    actor_store.note_exposure(&requester, &imported_rev).await?;

    Ok(())
}

/// Converts list of RecordWriteDescripts into a list of PreparedWrites
async fn prepare_import_repo_writes(
    _did: String,
    writes: Vec<RecordWriteDescript>,
    blocks: &BlockMap,
) -> Result<Vec<PreparedWrite>, ApiError> {
    match stream::iter(writes)
        .then(|write| {
            let did = _did.clone();
            async move {
                Ok::<PreparedWrite, anyhow::Error>(match write {
                    // Imported records already exist and were verified
                    // against the CAR's MST, so they are indexed under the
                    // CAR's own CIDs (never a recomputed one, which diverges
                    // the moment a re-encode differs by a byte) and are not
                    // re-validated against local lexicons.
                    RecordWriteDescript::Create(write) => {
                        let parsed_record = get_and_parse_record(blocks, write.cid)?;
                        let mut prepared = prepare_create(PrepareCreateOpts {
                            did: did.clone(),
                            collection: write.collection,
                            rkey: Some(write.rkey),
                            swap_cid: None,
                            record: parsed_record.record,
                            validate: Some(false),
                        })
                        .await?;
                        prepared.cid = write.cid;
                        PreparedWrite::Create(prepared)
                    }
                    RecordWriteDescript::Update(write) => {
                        let parsed_record = get_and_parse_record(blocks, write.cid)?;
                        let mut prepared = prepare_update(PrepareUpdateOpts {
                            did: did.clone(),
                            collection: write.collection,
                            rkey: write.rkey,
                            swap_cid: None,
                            record: parsed_record.record,
                            validate: Some(false),
                        })
                        .await?;
                        prepared.cid = write.cid;
                        PreparedWrite::Update(prepared)
                    }
                    RecordWriteDescript::Delete(write) => {
                        PreparedWrite::Delete(prepare_delete(PrepareDeleteOpts {
                            did: did.clone(),
                            collection: write.collection,
                            rkey: write.rkey,
                            swap_cid: None,
                        })?)
                    }
                })
            }
        })
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<anyhow::Result<Vec<PreparedWrite>, _>>()
    {
        Ok(res) => Ok(res),
        Err(error) => {
            tracing::error!("Error preparing import repo writes\n{error}");
            Err(ApiError::RuntimeError)
        }
    }
}
