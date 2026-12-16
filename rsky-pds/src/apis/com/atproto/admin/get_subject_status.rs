use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::ApiError;
use crate::auth_verifier::Moderator;
use anyhow::{bail, Result};
use futures::try_join;
use rocket::serde::json::Json;
use rocket::State;
use rsky_common::ipld::parse_cid;
use rsky_lexicon::com::atproto::admin::{RepoBlobRef, RepoRef, StatusAttr, Subject, SubjectStatus};
use rsky_lexicon::com::atproto::repo::StrongRef;
use rsky_space::space_id::{is_space_uri, RecordId};

async fn inner_get_subject_status(
    did: Option<String>,
    uri: Option<String>,
    blob: Option<String>,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    account_manager: AccountManager,
) -> Result<SubjectStatus> {
    let mut body: Option<SubjectStatus> = None;
    if let Some(blob) = blob {
        match did {
            None => bail!("Must provide a did to request blob state"),
            Some(did) => {
                let actor_store = actor_store
                    .read(did.clone(), blobstore_factory.blobstore(did.clone()))
                    .await?;

                let takedown = actor_store
                    .blob
                    .get_blob_takedown_status(parse_cid(&blob)?)
                    .await?;
                if let Some(takedown) = takedown {
                    body = Some(SubjectStatus {
                        subject: Subject::RepoBlobRef(RepoBlobRef {
                            did,
                            cid: blob,
                            record_uri: None,
                        }),
                        takedown: Some(takedown),
                        deactivated: None,
                    });
                }
            }
        }
    } else if let Some(uri) = uri.as_ref().filter(|uri| is_space_uri(uri)) {
        let record = RecordId::parse(uri)?;
        let store = actor_store
            .read(
                record.author.clone(),
                blobstore_factory.blobstore(record.author.clone()),
            )
            .await?;
        let found = store
            .space
            .get_record(&record.space.uri(), &record.collection, &record.rkey)
            .await?;
        // A space record is never taken down on its own.
        body = found.map(|found| SubjectStatus {
            subject: Subject::StrongRef(StrongRef {
                uri: uri.clone(),
                cid: found.cid,
            }),
            takedown: Some(StatusAttr {
                applied: false,
                r#ref: None,
            }),
            deactivated: None,
        });
    } else if let Some(uri) = uri {
        let uri_without_prefix = uri.replace("at://", "");
        let parts = uri_without_prefix.split("/").collect::<Vec<&str>>();
        if let (Some(uri_hostname), Some(_), Some(_)) = (parts.first(), parts.get(1), parts.get(2))
        {
            let actor_store = actor_store
                .read(
                    uri_hostname.to_string(),
                    blobstore_factory.blobstore(uri_hostname.to_string()),
                )
                .await?;
            let (takedown, cid) = try_join!(
                actor_store.record.get_record_takedown_status(uri.clone()),
                actor_store.record.get_current_record_cid(uri.clone()),
            )?;
            if let (Some(cid), Some(takedown)) = (cid, takedown) {
                body = Some(SubjectStatus {
                    subject: Subject::StrongRef(StrongRef {
                        uri,
                        cid: cid.to_string(),
                    }),
                    takedown: Some(takedown),
                    deactivated: None,
                });
            }
        }
    } else if let Some(did) = did {
        let status = account_manager.get_account_admin_status(&did).await?;
        if let Some(status) = status {
            body = Some(SubjectStatus {
                subject: Subject::RepoRef(RepoRef { did }),
                takedown: Some(status.takedown),
                deactivated: Some(status.deactivated),
            });
        }
    } else {
        bail!("No provided subject");
    }
    match body {
        None => bail!("NotFound: Subject not found"),
        Some(body) => Ok(body),
    }
}

#[tracing::instrument(skip_all)]
#[rocket::get("/xrpc/com.atproto.admin.getSubjectStatus?<did>&<uri>&<blob>")]
pub async fn get_subject_status(
    did: Option<String>,
    uri: Option<String>,
    blob: Option<String>,
    blobstore_factory: &State<BlobstoreFactory>,
    actor_store: &State<ActorStore>,
    _auth: Moderator,
    account_manager: AccountManager,
) -> Result<Json<SubjectStatus>, ApiError> {
    match inner_get_subject_status(
        did,
        uri,
        blob,
        blobstore_factory,
        actor_store,
        account_manager,
    )
    .await
    {
        Ok(res) => Ok(Json(res)),
        Err(error) => {
            tracing::error!("@LOG: ERROR: {error}");
            return Err(ApiError::RuntimeError);
        }
    }
}
