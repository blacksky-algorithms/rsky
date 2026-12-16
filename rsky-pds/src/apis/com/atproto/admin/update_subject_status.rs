use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::ApiError;
use crate::auth_verifier::Moderator;
use crate::metrics::record_oauth_sessions_revoked;
use crate::repo::prepare::InvalidRecord;
use crate::SharedSequencer;
use anyhow::{bail, Result};
use rocket::serde::json::Json;
use rocket::State;
use rsky_common::ipld::parse_cid;
use rsky_lexicon::com::atproto::admin::{Subject, SubjectStatus, UpdateSubjectStatusOutput};
use rsky_space::space_id::is_space_uri;
use rsky_syntax::aturi::AtUri;

async fn inner_update_subject_status(
    body: Json<SubjectStatus>,
    sequencer: &State<SharedSequencer>,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    account_manager: AccountManager,
) -> Result<UpdateSubjectStatusOutput> {
    let SubjectStatus {
        subject,
        takedown,
        deactivated,
    } = body.into_inner();

    if let Some(takedown) = &takedown {
        match &subject {
            Subject::RepoRef(subject) => {
                let oauth_revoked = account_manager
                    .takedown_account(&subject.did, takedown.clone())
                    .await?;
                record_oauth_sessions_revoked(oauth_revoked);
            }
            Subject::StrongRef(subject) if is_space_uri(&subject.uri) => {
                let reason = "Space records cannot be taken down";
                bail!(InvalidRecord(reason.to_string()));
            }
            Subject::StrongRef(subject) => {
                let subject_at_uri: AtUri = subject.uri.clone().try_into()?;
                let did = subject_at_uri.get_hostname().to_string();
                let actor_store = actor_store
                    .transact(did.clone(), blobstore_factory.blobstore(did))
                    .await?;
                actor_store
                    .record
                    .update_record_takedown_status(&subject_at_uri, takedown.clone())
                    .await?;
            }
            Subject::RepoBlobRef(subject) => {
                let actor_store = actor_store
                    .transact(
                        subject.did.clone(),
                        blobstore_factory.blobstore(subject.did.clone()),
                    )
                    .await?;
                actor_store
                    .with_blob_work(
                        actor_store.blob.update_blob_takedown_status(
                            parse_cid(&subject.cid)?,
                            takedown.clone(),
                        ),
                    )
                    .await?;
            }
        }
    }

    if let Some(deactivated) = deactivated {
        if let Subject::RepoRef(subject) = &subject {
            if deactivated.applied {
                account_manager
                    .deactivate_account(&subject.did, None)
                    .await?;
            } else {
                account_manager.activate_account(&subject.did).await?;
            }
        }
    }

    if let Subject::RepoRef(subject) = &subject {
        let status = account_manager.get_account_status(&subject.did).await?;
        let mut lock = sequencer.sequencer.write().await;
        lock.sequence_account_evt(subject.did.clone(), status)
            .await?;
    }

    Ok(UpdateSubjectStatusOutput { subject, takedown })
}

#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.admin.updateSubjectStatus",
    format = "json",
    data = "<body>"
)]
pub async fn update_subject_status(
    body: Json<SubjectStatus>,
    sequencer: &State<SharedSequencer>,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    _auth: Moderator,
    account_manager: AccountManager,
) -> Result<Json<UpdateSubjectStatusOutput>, ApiError> {
    match inner_update_subject_status(
        body,
        sequencer,
        blobstore_factory,
        actor_store,
        account_manager,
    )
    .await
    {
        Ok(res) => Ok(Json(res)),
        Err(error) => Err(error.into()),
    }
}
