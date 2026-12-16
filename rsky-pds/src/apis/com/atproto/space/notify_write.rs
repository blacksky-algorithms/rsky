use crate::apis::com::atproto::space::parse_space_uri;
use crate::apis::ApiError;
use crate::rate_limits::NOTIFY_REPO_UPDATE;
use crate::space_auth::{Recipient, ServiceToken, NOTIFY_REPO_UPDATE_LXM, NOTIFY_WRITE_LXM};
use crate::write_notices::{WriteNotice, WriteNotices};
use rocket::serde::json::Json;
use rocket::State;
use rsky_lexicon::com::atproto::space::NotifyWriteInput;

/// The 0016 beta's write notice (proposal §Write notifications): a repo host
/// reports that a repo advanced, in a notice signed by the repo's account and
/// addressed to the space's authority. The space's host updates its writer
/// set and tells the registered syncers.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.notifyRepoUpdate",
    format = "json",
    data = "<body>"
)]
pub async fn space_notify_repo_update(
    body: Json<NotifyWriteInput>,
    token: ServiceToken<'_>,
    write_notices: &State<WriteNotices>,
) -> Result<(), ApiError> {
    accept_write_notice(
        body.into_inner(),
        token,
        NOTIFY_REPO_UPDATE_LXM,
        write_notices,
    )
    .await
}

/// The alpha's name for the same notice. A space host of the alpha also tells
/// its syncers of a write with it, and this host is nobody's syncer.
#[tracing::instrument(skip_all)]
#[rocket::post(
    "/xrpc/com.atproto.space.notifyWrite",
    format = "json",
    data = "<body>"
)]
pub async fn space_notify_write(
    body: Json<NotifyWriteInput>,
    token: ServiceToken<'_>,
    write_notices: &State<WriteNotices>,
) -> Result<(), ApiError> {
    accept_write_notice(body.into_inner(), token, NOTIFY_WRITE_LXM, write_notices).await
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

async fn accept_write_notice(
    input: NotifyWriteInput,
    token: ServiceToken<'_>,
    lxm: &str,
    write_notices: &WriteNotices,
) -> Result<(), ApiError> {
    // A space host ignores any sequence fields a repo host sends, and assigns
    // its own.
    let NotifyWriteInput {
        space,
        repo,
        rev,
        data,
        ..
    } = input;
    let space = parse_space_uri(&space)?;
    let recipient = Recipient::SpaceHost(&space.authority);
    let claims = token.verify(lxm, recipient, &NOTIFY_REPO_UPDATE).await?;
    // Only the writer's own account may report its writes.
    if claims.iss != repo {
        return Err(ApiError::Forbidden(
            "the notice is not signed by the repo it names".to_string(),
        ));
    }
    check_repo_rev(&rev)?;
    let notice = WriteNotice {
        space,
        repo,
        repo_rev: rev,
        data,
    };
    write_notices.accept(&notice, &claims).await
}
