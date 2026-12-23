use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::SpaceWrite;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::publish::reject_managed_collections;
use crate::apis::com::atproto::space::{
    apply_space_writes, parse_space_uri, prepare_space_record, require_repo_matches_subject,
    valid_key_part,
};
use crate::apis::ApiError;
use crate::auth_verifier::AccessSpace;
use crate::rate_limits::{
    Caller, RateLimits, CREATE_POINTS, DELETE_POINTS, SPACE_WRITES, UPDATE_POINTS,
};
use crate::space_auth::require_scope;
use crate::space_scope::{SpaceAction, SpaceRequest};
use crate::write_notices::WriteNotices;
use rocket::serde::json::Json;
use rocket::State;
use rsky_common::tid::TID;
use rsky_lexicon::com::atproto::space::{
    ApplyWritesInput, ApplyWritesOutput, ApplyWritesResult, CreateResult, DeleteResult,
    UpdateResult,
};
use rsky_syntax::nsid::ensure_valid_nsid;

const MAX_WRITES: usize = 200;

/// Apply a batch of creates, updates, and deletes to the caller's repo in one
/// space atomically.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.applyWrites",
    format = "json",
    data = "<body>"
)]
pub async fn space_apply_writes(
    body: Json<ApplyWritesInput>,
    auth: AccessSpace,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    write_notices: &State<WriteNotices>,
    limits: &State<RateLimits>,
    caller: Caller,
) -> Result<Json<ApplyWritesOutput>, ApiError> {
    let ApplyWritesInput {
        space,
        repo,
        validate,
        writes,
    } = body.into_inner();
    let space_id = parse_space_uri(&space)?;
    let credentials = auth.access.credentials.expect("credentials populated");
    let did = credentials.did.clone().expect("did populated");
    require_repo_matches_subject(&repo, &did)?;
    if writes.len() > MAX_WRITES {
        return Err(ApiError::InvalidRequest(format!(
            "too many writes. max: {MAX_WRITES}"
        )));
    }
    let points = writes
        .iter()
        .map(|write| match write.kind() {
            Some("create") => CREATE_POINTS,
            Some("update") => UPDATE_POINTS,
            _ => DELETE_POINTS,
        })
        .sum();
    limits
        .consume_all(&SPACE_WRITES, &did, points, caller.bypass)
        .await?;
    let mut prepared = Vec::with_capacity(writes.len());
    for write in writes {
        let action = match write.kind() {
            Some("create") => SpaceAction::Create,
            Some("update") => SpaceAction::Update,
            Some("delete") => SpaceAction::Delete,
            _ => {
                return Err(ApiError::InvalidRequest(format!(
                    "invalid write: {}",
                    write.r#type.as_deref().unwrap_or(&write.action)
                )))
            }
        };
        let collection = write.collection;
        let rkey = match (action, write.rkey) {
            (_, Some(rkey)) if !rkey.is_empty() => rkey,
            (SpaceAction::Create, _) => TID::next_str(None).map_err(|_| ApiError::RuntimeError)?,
            _ => {
                return Err(ApiError::InvalidRequest(
                    "rkey is required for update and delete".to_string(),
                ))
            }
        };
        let value = match (action, write.value) {
            (SpaceAction::Delete, _) => None,
            (_, Some(value)) => Some(value),
            (_, None) => {
                return Err(ApiError::InvalidRequest(
                    "value is required for create and update".to_string(),
                ))
            }
        };
        if ensure_valid_nsid(&collection).is_err() {
            return Err(ApiError::InvalidRequest(format!(
                "invalid collection: {collection}"
            )));
        }
        reject_managed_collections(&collection)?;
        if !valid_key_part(&rkey, 512) {
            return Err(ApiError::InvalidRequest(format!("invalid rkey: {rkey}")));
        }
        let value = value
            .map(|value| prepare_space_record(&collection, value, validate))
            .transpose()?;
        require_scope(
            &credentials,
            &did,
            &space_id,
            &SpaceRequest::Write {
                action,
                collection: collection.clone(),
            },
        )?;
        prepared.push(match (action, value) {
            (SpaceAction::Create, Some(value)) => SpaceWrite::Create {
                collection,
                rkey,
                value,
            },
            (SpaceAction::Update, Some(value)) => SpaceWrite::Update {
                collection,
                rkey,
                value,
                swap_cid: None,
            },
            _ => SpaceWrite::Delete {
                collection,
                rkey,
                swap_cid: None,
            },
        });
    }
    if prepared.is_empty() {
        return Ok(Json(ApplyWritesOutput {
            results: Some(Vec::new()),
        }));
    }
    let commit = apply_space_writes(
        actor_store,
        blobstore_factory,
        write_notices,
        &did,
        &space_id,
        prepared,
    )
    .await?;
    let results = commit
        .results
        .iter()
        .map(|result| {
            let uri = space_id.display_record_uri(&did, &result.collection, &result.rkey);
            match (&result.cid, &result.prev) {
                (Some(cid), None) => ApplyWritesResult::Create(CreateResult {
                    uri,
                    cid: cid.clone(),
                }),
                (Some(cid), Some(_)) => ApplyWritesResult::Update(UpdateResult {
                    uri,
                    cid: cid.clone(),
                }),
                _ => ApplyWritesResult::Delete(DeleteResult {}),
            }
        })
        .collect();
    // `results` is the one output property this method's lexicon declares
    // (`lexicons/com/atproto/space/applyWrites.json`), here and in the
    // reference, which computes the commit to notify with but answers
    // without it. Sending `commit` as well turned every write away from a
    // client that decodes its lexicon strictly, so it is not sent and the
    // output type no longer carries the field.
    Ok(Json(ApplyWritesOutput {
        results: Some(results),
    }))
}
