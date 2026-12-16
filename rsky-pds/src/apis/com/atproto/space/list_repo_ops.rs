use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::commit::{sign_commit, to_lexicon};
use crate::actor_store::space::{decode_record, SpaceStoreError};
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::get_latest_commit::{commit_fields, space_commit};
use crate::apis::com::atproto::space::kem::ActorKemKeys;
use crate::apis::com::atproto::space::{
    internal_error, open_local_repo, parse_space_uri, space_error,
};
use crate::apis::ApiError;
use crate::space_auth::{authorize_space_read, is_space_user_or_admin, SpaceReadAuth};
use crate::space_mac::{
    beta_mac, compute_response_mac, AcceptSignatureHeader, MacResponse, MacType, WantMacHeader,
};
use crate::space_scope::SpaceRequest;
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::{ListRepoOpsOutput, RepoOp, SpaceRepoOpsOutput};
use rsky_space::mac::{commit_mac_headers, MacProfile};
use rsky_space::space_id::UriForm;
use serde::Serialize;

/// A page in the form its caller addressed the space in: an alpha client
/// cannot read the beta's unsigned commit.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum RepoOpsPage {
    Beta(SpaceRepoOpsOutput),
    Alpha(ListRepoOpsOutput),
}

/// A repo's operation log since a revision, inlining current record values by
/// default. A page ends at `limit` operations, or sooner when their values are
/// large.
///
/// In the 0016 beta every page carries the repo's current commit, unsigned and
/// vouched for by the MAC (§Incremental sync); a syncer compares it with its
/// own set hash after the last page, the one without a cursor. In the alpha
/// only that last page carries the commit, signed, and a syncer takes the
/// first page that has one for the last.
#[tracing::instrument(skip_all)]
#[rocket::get(
    "/xrpc/com.atproto.space.listRepoOps?<space>&<repo>&<since>&<cursor>&<limit>&<excludeValues>"
)]
#[allow(clippy::too_many_arguments, non_snake_case)]
pub async fn space_list_repo_ops(
    space: String,
    repo: String,
    since: Option<String>,
    cursor: Option<String>,
    limit: Option<i64>,
    excludeValues: Option<bool>,
    auth: SpaceReadAuth,
    want_mac: WantMacHeader,
    accept_signature: AcceptSignatureHeader,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: AccountManager,
) -> Result<MacResponse<Json<RepoOpsPage>>, ApiError> {
    let space_id = parse_space_uri(&space)?;
    authorize_space_read(
        &auth,
        &space_id,
        &repo,
        &SpaceRequest::ReadSelf { collection: None },
    )?;
    let limit = limit.unwrap_or(100).clamp(1, 1000) as usize;
    let exclude_values = excludeValues.unwrap_or(false);
    let cursor = match cursor {
        Some(cursor) => Some(cursor.parse::<i64>().map_err(|_| {
            // The name listRepoOps declares.
            ApiError::BadRequest(
                "InvalidCursor".to_string(),
                format!("invalid cursor: {cursor}"),
            )
        })?),
        None => None,
    };
    let reader = open_local_repo(
        actor_store,
        blobstore_factory,
        &account_manager,
        &repo,
        is_space_user_or_admin(&auth, &repo),
    )
    .await?;
    let page = reader
        .space
        .list_repo_ops(
            &space_id.uri(),
            since.clone(),
            cursor,
            limit,
            !exclude_values,
        )
        .await
        .map_err(space_error)?;
    // The beta declares no such error: a syncer learns from the commit that
    // the log it was given does not reach back far enough.
    if space_id.form == UriForm::Alpha && !page.repo.has_history_since(since.as_deref()) {
        return Err(space_error(SpaceStoreError::HistoryUnavailable.into()));
    }
    let next_cursor = if page.has_more {
        page.ops.last().map(|row| row.id.to_string())
    } else {
        None
    };
    let ops = page
        .ops
        .into_iter()
        .map(|row| {
            let value = row
                .value
                .map(|bytes| decode_record(&bytes))
                .transpose()
                .map_err(internal_error("stored record failed to decode"))?;
            Ok(RepoOp {
                rev: row.rev,
                collection: row.collection,
                rkey: row.rkey,
                cid: row.cid,
                prev: row.prev,
                value,
            })
        })
        .collect::<Result<Vec<RepoOp>, ApiError>>()?;

    let hash = page.repo.hash();
    let rev = page.repo.rev;
    // The commit names the space as the caller did, as its MAC does.
    let commit = space_commit(&space_id.display_uri(), &reader.did, &rev, &hash);

    let mac = if let Some(ref want) = want_mac.0 {
        // Validate MAC type matches method
        if want.mac_type != MacType::Commit {
            return Err(ApiError::BadRequest(
                "MacTypeMismatch".to_string(),
                format!(
                    "listRepoOps requires type=\"atproto-space-repo\", got {:?}",
                    want.mac_type
                ),
            ));
        }

        // MAC under the author's `#atproto_kem` key; an account that has none
        // yet answers without a MAC.
        let kem_provider = ActorKemKeys(actor_store);
        compute_response_mac(
            &kem_provider,
            want,
            &repo,
            &space,
            &repo,
            Some(&rev),
            Some(&hash),
            None,
            None,
        )
        .await
        .ok() // Gracefully handle missing KEM key
    } else {
        None
    };

    // The 0016 beta MAC covers the commit.
    let fields = commit_fields(&commit);
    let beta = beta_mac(
        actor_store,
        &repo,
        &accept_signature,
        MacProfile::Commit,
        |request, secret| commit_mac_headers(&fields, request, secret),
    )
    .await?;

    let body = match space_id.form {
        UriForm::Beta => RepoOpsPage::Beta(SpaceRepoOpsOutput {
            cursor: next_cursor,
            ops,
            commit: Some(commit),
        }),
        UriForm::Alpha => {
            let commit = if next_cursor.is_none() {
                let keypair = reader
                    .keypair()
                    .await
                    .map_err(internal_error("missing actor keypair"))?;
                let signed = sign_commit(&keypair, &space_id.uri(), &reader.did, &rev, &hash)
                    .map_err(internal_error("commit signing failed"))?;
                Some(to_lexicon(&signed))
            } else {
                None
            };
            RepoOpsPage::Alpha(ListRepoOpsOutput {
                cursor: next_cursor,
                ops,
                commit,
            })
        }
    };

    Ok(MacResponse::new(Json(body), mac, &want_mac).with_beta(beta))
}
