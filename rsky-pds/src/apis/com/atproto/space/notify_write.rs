use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::host::local_space_def;
use crate::apis::com::atproto::space::{parse_space_uri, space_error};
use crate::apis::ApiError;
use crate::auth_verifier::bearer_token_from_req;
use crate::space_auth::{verify_space_service_token, NOTIFY_REPO_UPDATE_LXM, NOTIFY_WRITE_LXM};
use crate::write_notices::{WriteNotice, WriteNotices};
use crate::SharedIdResolver;
use rocket::request::{FromRequest, Outcome, Request};
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::NotifyWriteInput;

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
    write_notices: &State<WriteNotices>,
) -> Result<(), ApiError> {
    accept_write_notice(
        body.into_inner(),
        token,
        Notice::NotifyWrite,
        actor_store,
        blobstore_factory,
        id_resolver,
        write_notices,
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
    write_notices: &State<WriteNotices>,
) -> Result<(), ApiError> {
    accept_write_notice(
        body.into_inner(),
        token,
        Notice::NotifyRepoUpdate,
        actor_store,
        blobstore_factory,
        id_resolver,
        write_notices,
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
    write_notices: &State<WriteNotices>,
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
    let hosted = local_space_def(actor_store, blobstore_factory, &space_id).await?;
    let fresh = hosted
        .1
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
    let notice = WriteNotice {
        space: space_id,
        repo,
        repo_rev: rev,
        data,
    };
    if !write_notices.record(hosted, &notice).await? {
        return Err(ApiError::Forbidden(format!(
            "repo {} is not authorized to write in this space",
            notice.repo
        )));
    }
    Ok(())
}
