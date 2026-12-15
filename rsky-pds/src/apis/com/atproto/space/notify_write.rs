use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::get_space_credential::host_error;
use crate::apis::com::atproto::space::host::{def_policy, local_space_def};
use crate::apis::com::atproto::space::space_update::{notify_registered_syncers, SpaceUpdate};
use crate::apis::com::atproto::space::{
    deliver_notifications, parse_space_uri, space_error, syncer_notice_body,
};
use crate::apis::ApiError;
use crate::auth_verifier::bearer_token_from_req;
use crate::config::ServerConfig;
use crate::space_auth::{verify_space_service_token, NOTIFY_REPO_UPDATE_LXM, NOTIFY_WRITE_LXM};
use crate::SharedIdResolver;
use rocket::request::{FromRequest, Outcome, Request};
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::managedspace::Access;
use rsky_lexicon::com::atproto::space::NotifyWriteInput;
use rsky_space_host::signing::Signer;
use secp256k1::SecretKey;

pub struct BearerToken(pub String);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for BearerToken {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match bearer_token_from_req(req) {
            Ok(Some(token)) => Outcome::Success(BearerToken(token)),
            _ => {
                let error = ApiError::AuthRequiredError("service auth required".to_string());
                req.local_cache(|| Some(error.clone()));
                Outcome::Error((rocket::http::Status::Unauthorized, error))
            }
        }
    }
}

/// Inbound write notification (space-host role): a member's repo host reports
/// that a repo advanced. The authority updates its writer set and forwards the
/// notification to registered syncers (spec §Write notifications).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.notifyWrite",
    format = "json",
    data = "<body>"
)]
pub async fn space_notify_write(
    body: Json<NotifyWriteInput>,
    token: BearerToken,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    id_resolver: &State<SharedIdResolver>,
    server_config: &State<ServerConfig>,
) -> Result<(), ApiError> {
    accept_write_notice(
        body.into_inner(),
        token,
        Notice::NotifyWrite,
        actor_store,
        blobstore_factory,
        id_resolver,
        server_config,
    )
    .await
}

/// The 0016 beta's write notice (proposal §Write notifications): a repo host
/// reports that one of its accounts' repos advanced, signed by that account.
/// Handled as `notifyWrite`'s first leg, and a `repoRev` too far in the future
/// is refused (`FutureRev`).
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.notifyRepoUpdate",
    format = "json",
    data = "<body>"
)]
pub async fn space_notify_repo_update(
    body: Json<NotifyWriteInput>,
    token: BearerToken,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    id_resolver: &State<SharedIdResolver>,
    server_config: &State<ServerConfig>,
) -> Result<(), ApiError> {
    accept_write_notice(
        body.into_inner(),
        token,
        Notice::NotifyRepoUpdate,
        actor_store,
        blobstore_factory,
        id_resolver,
        server_config,
    )
    .await
}

/// Which method a write notice came in on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Notice {
    /// The alpha's `notifyWrite`, which also carries the space host's
    /// forwarded notices.
    NotifyWrite,
    /// The 0016 beta's `notifyRepoUpdate`, from repo hosts only.
    NotifyRepoUpdate,
}

/// How far ahead of this host's clock a `repoRev` may be.
const FUTURE_REV_SKEW_MICROS: u128 = 5 * 60 * 1_000_000;

/// Refuse a `repoRev` that is not a TID, or is more than the clock skew
/// ahead of now.
fn check_repo_rev(rev: &str) -> Result<(), ApiError> {
    // `TID::new` only checks the length, and `timestamp()` below unwraps a
    // lookup into the base32-sortable alphabet, so the characters have to be
    // checked here or a 13-character non-TID panics the handler.
    rsky_syntax::tid::ensure_valid_tid(rev)
        .map_err(|_| ApiError::InvalidRequest(format!("repoRev is not a TID: {rev}")))?;
    let tid = rsky_common::tid::TID::new(rev.to_string())
        .map_err(|_| ApiError::InvalidRequest(format!("repoRev is not a TID: {rev}")))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|now| now.as_micros())
        .unwrap_or_default();
    if tid.timestamp() as u128 > now + FUTURE_REV_SKEW_MICROS {
        return Err(ApiError::BadRequest(
            "FutureRev".to_string(),
            "the repo revision is too far in the future".to_string(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn accept_write_notice(
    input: NotifyWriteInput,
    token: BearerToken,
    notice: Notice,
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    id_resolver: &State<SharedIdResolver>,
    server_config: &State<ServerConfig>,
) -> Result<(), ApiError> {
    // A space host ignores any sequence fields a repo host sends; it assigns
    // its own below.
    let NotifyWriteInput {
        space,
        repo,
        rev,
        data,
        ..
    } = input;
    let space_id = parse_space_uri(&space)?;
    let lxm = match notice {
        Notice::NotifyWrite => NOTIFY_WRITE_LXM,
        Notice::NotifyRepoUpdate => NOTIFY_REPO_UPDATE_LXM,
    };
    let claims =
        verify_space_service_token(actor_store, id_resolver, &token.0, lxm, &space_id.authority)
            .await
            .map_err(|error| {
                tracing::debug!(%error, lxm, "write notice auth rejected");
                ApiError::InvalidToken("Token is invalid".to_string())
            })?;
    // Two legs carry notifyWrite. Leg 1 is a repo host telling the space host
    // that one of its members advanced, signed by that member. Leg 2 is the
    // space host forwarding that to a registered subscriber, signed by the
    // authority -- accepted here so an rsky PDS can be a subscriber, and not
    // forwarded again, which is what would make a loop. notifyRepoUpdate is
    // leg 1 only: the beta forwards with notifySpaceUpdate.
    if notice == Notice::NotifyWrite && claims.iss == space_id.authority && claims.iss != repo {
        tracing::debug!(space = %space, %repo, %rev, "forwarded write notice");
        return Ok(());
    }
    if notice == Notice::NotifyRepoUpdate {
        check_repo_rev(&rev)?;
    }
    if claims.iss != repo {
        return Err(ApiError::InvalidToken("Token is invalid".to_string()));
    }
    let (def, space_store, keypair) =
        local_space_def(actor_store, blobstore_factory, &space_id).await?;
    let fresh = space_store
        .consume_jti(
            &claims.jti,
            claims.exp as i64,
            crate::space_auth::now_secs() as i64,
        )
        .await
        .map_err(space_error)?;
    if !fresh {
        return Err(ApiError::InvalidToken("Token is invalid".to_string()));
    }
    // The space's write axis decides whether this writer is tracked and their
    // notice forwarded; an unauthorized writer's notice is rejected (spec
    // §Baseline policies).
    let signer = Signer::from_secret(
        SecretKey::from_slice(&keypair.secret_bytes()).expect("actor key is a valid secret"),
    );
    let policy = def_policy(
        &def,
        &space_store,
        signer,
        &space_id.authority,
        &server_config.identity.plc_url,
    )
    .await?;
    let authorized = policy
        .authorizes(&space_id.uri(), Some(&repo), Access::Write, None)
        .await
        .map_err(host_error)?;
    if !authorized {
        tracing::debug!(space = %space, %repo, %rev, "write notice from unauthorized writer rejected");
        return Err(ApiError::Forbidden(format!(
            "repo {repo} is not authorized to write in this space"
        )));
    }
    // The notified `data` is kept so `listRepos` reports the writer's real
    // digest. An update that does not advance the writer is ignored, and so
    // not forwarded.
    let Some(advance) = space_store
        .upsert_writer(
            &space_id.uri(),
            &repo,
            &rev,
            data.as_deref().map(hex::encode),
        )
        .await
        .map_err(space_error)?
    else {
        tracing::debug!(space = %space, %repo, %rev, "write notice does not advance the writer; ignored");
        return Ok(());
    };
    // The 0016 beta's registered syncers, told with notifySpaceUpdate. A
    // notice without its data (allowed by the alpha) cannot make a repoWrite.
    if let Some(data) = &data {
        notify_registered_syncers(
            &space_store,
            &space_id,
            SpaceUpdate::RepoWrite {
                repo: repo.clone(),
                repo_rev: rev.clone(),
                data: data.clone(),
                space_rev: advance.space_rev.clone(),
                prev_space_rev: advance.prev_space_rev.clone(),
            },
        )
        .await;
    }
    let endpoints = space_store
        .host_notify_endpoints(&space_id.uri(), &rsky_common::now())
        .await
        .map_err(space_error)?;
    if !endpoints.is_empty() {
        let authority = space_id.authority.clone();
        // Leg 2 carries the space's sequence, so a syncer can tell when it
        // missed a notice.
        let body = syncer_notice_body(&NotifyWriteInput {
            space: space_id.uri(),
            repo,
            rev,
            data,
            space_rev: Some(advance.space_rev),
            prev_space_rev: advance.prev_space_rev,
        });
        actor_store.background_queue.add(async move {
            deliver_notifications(
                &keypair,
                &authority,
                &authority,
                NOTIFY_WRITE_LXM,
                &endpoints,
                &body,
            )
            .await;
            Ok(())
        });
    }
    Ok(())
}
