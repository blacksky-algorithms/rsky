use crate::error::DaemonError;
use crate::host::db::{self, Wake};
use crate::host::identity::{claimed_issuer, is_valid_token};
use crate::host::{Blob, Host, HOT_SECS};
use crate::store::sqlite::db_err;
use crate::sync::confirm_registration;
use crate::types::{Did, NotifyToken};
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use lexicon_cid::Cid;
use rsky_lexicon::com::atproto::space::{
    ConfirmRegistrationInput, NotifySpaceUpdateInput, SpaceUpdateEvent,
};
use rsky_space::SpaceId;
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

const MAX_BODY_BYTES: usize = 64 * 1024;
const SPACE_REFRESH: &str = "community.blacksky.internal.spaceRefresh";
const SPACE_BLOB: &str = "community.blacksky.internal.spaceBlob";

#[derive(Deserialize)]
struct BlobQuery {
    space: String,
    repo: String,
    cid: String,
}

pub(crate) fn refuse(status: StatusCode, error: &str, message: &str) -> Response {
    (status, Json(json!({ "error": error, "message": message }))).into_response()
}

pub(crate) fn unauthorized() -> Response {
    refuse(StatusCode::UNAUTHORIZED, "InvalidToken", "invalid token")
}

pub(crate) fn failed(error: &DaemonError) -> Response {
    tracing::error!(%error, "a request could not be served");
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "TemporarilyUnavailable",
        "temporarily unavailable",
    )
}

impl Host {
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/.well-known/did.json", get(did_document))
            .route("/xrpc/com.atproto.space.confirmRegistration", post(confirm))
            .route("/xrpc/com.atproto.space.notifySpaceUpdate", post(notice))
            .route("/internal/v1/spaces/refresh", post(refresh))
            .route("/internal/v1/blob", get(blob))
            .route("/_live", get(|| async { "ok" }))
            .route("/_ready", get(ready))
            .route("/_health", get(ready))
            .route("/metrics", get(metrics))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
            .with_state(self.clone())
    }

    /// The routes a metrics scraper may read, and nothing else.
    pub fn metrics_router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/_health", get(ready))
            .route("/metrics", get(metrics))
            .with_state(self.clone())
    }

    pub(crate) fn notify_token(&self, space: &SpaceId) -> NotifyToken {
        NotifyToken::derive(&self.notify_secret, space)
    }

    async fn is_known(&self, space: &SpaceId) -> Result<bool, DaemonError> {
        let space = space.space_ref();
        self.db
            .read(move |tx| {
                tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM spaces WHERE space = ?1)",
                    [space],
                    |row| row.get(0),
                )
                .map_err(db_err)
            })
            .await
    }

    /// The entry of `callers` that sent a request to `method`, as its token
    /// proves.
    pub(crate) async fn caller(
        &self,
        headers: &HeaderMap,
        callers: &[String],
        method: &str,
    ) -> Option<String> {
        let token = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
        let token = token.strip_prefix("Bearer ")?;
        let issuer = claimed_issuer(token).filter(|issuer| callers.contains(issuer))?;
        let did = Did::parse(&issuer).ok()?;
        for force in [false, true] {
            let key = self.resolver.signing_key(&did, force).await;
            let names = (issuer.as_str(), self.identity.did.as_str(), method);
            if key.is_ok_and(|key| is_valid_token(token, names, &key, self.now())) {
                return Some(issuer);
            }
        }
        None
    }

    /// Make a space due, and say whether the authority should go on sending
    /// notices of it.
    async fn note(&self, space: &SpaceId, kind: Wake) -> Result<bool, DaemonError> {
        let (space, now) = (space.space_ref(), self.now());
        self.db
            .write(move |tx| {
                let known: Option<(i64, bool)> = tx
                    .query_row(
                        "SELECT id, status = 'wanted' AND absent_since IS NULL AND sources != 0
                         FROM spaces WHERE space = ?1",
                        [space],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(db_err)?;
                let Some((id, true)) = known else {
                    return Ok(known.is_some() && kind != Wake::Reauthorize);
                };
                tx.execute(
                    "UPDATE spaces SET hot_until = MAX(hot_until, ?2) WHERE id = ?1",
                    params![id, now + HOT_SECS],
                )
                .map_err(db_err)?;
                db::wake(tx, id, kind, now)?;
                Ok(true)
            })
            .await
    }
}

async fn did_document(State(host): State<Arc<Host>>) -> Response {
    let endpoint = host.config.notify_endpoint.as_ref();
    let endpoint = endpoint.map(|url| url.as_str().trim_end_matches('/'));
    Json(host.identity.document(endpoint)).into_response()
}

async fn confirm(
    State(host): State<Arc<Host>>,
    Json(input): Json<ConfirmRegistrationInput>,
) -> Response {
    let Ok(space) = SpaceId::parse(&input.space) else {
        return unauthorized();
    };
    let Ok(confirmation) = confirm_registration(&space, &host.notify_token(&space), &input) else {
        return unauthorized();
    };
    match host.is_known(&space).await {
        Ok(true) => Json(confirmation).into_response(),
        Ok(false) => unauthorized(),
        Err(error) => failed(&error),
    }
}

/// Note that the space is due and answer at once. The authority gives up on a
/// syncer that takes long, and on one that refuses a notice.
async fn notice(
    State(host): State<Arc<Host>>,
    Json(input): Json<NotifySpaceUpdateInput>,
) -> Response {
    let Ok(space) = SpaceId::parse(&input.space) else {
        return unauthorized();
    };
    if !host.notify_token(&space).verify(&input.token) {
        return unauthorized();
    }
    let (kind, name) = match input.update {
        SpaceUpdateEvent::RegistrationExpired { .. } => (Wake::Reauthorize, "registrationExpired"),
        SpaceUpdateEvent::SpaceDeleted => (Wake::Deleted, "spaceDeleted"),
        SpaceUpdateEvent::RepoWrite { .. } => (Wake::Sweep, "repoWrite"),
        SpaceUpdateEvent::RepoRemoved { .. } => (Wake::Sweep, "repoRemoved"),
    };
    host.metrics.notice(name);
    match host.note(&space, kind).await {
        Ok(true) => {
            host.due.notify_one();
            StatusCode::OK.into_response()
        }
        Ok(false) => unauthorized(),
        Err(error) => failed(&error),
    }
}

async fn refresh(State(host): State<Arc<Host>>, headers: HeaderMap) -> Response {
    let Some(issuer) = &host.config.refresh_issuer else {
        return refuse(StatusCode::NOT_FOUND, "NotFound", "refresh is disabled");
    };
    let callers = std::slice::from_ref(issuer);
    if host
        .caller(&headers, callers, SPACE_REFRESH)
        .await
        .is_none()
    {
        return unauthorized();
    }
    host.rediscover.notify_one();
    (StatusCode::ACCEPTED, Json(json!({}))).into_response()
}

async fn blob(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
    Query(query): Query<BlobQuery>,
) -> Response {
    let Some(issuer) = &host.config.blob_issuer else {
        return refuse(StatusCode::NOT_FOUND, "NotFound", "blobs are not served");
    };
    let callers = std::slice::from_ref(issuer);
    if host.caller(&headers, callers, SPACE_BLOB).await.is_none() {
        return unauthorized();
    }
    let (Ok(space), Ok(repo), Ok(cid)) = (
        SpaceId::parse(&query.space),
        Did::parse(&query.repo),
        Cid::try_from(query.cid.as_str()),
    ) else {
        return refuse(StatusCode::BAD_REQUEST, "InvalidRequest", "invalid blob");
    };
    let (result, response) = match host.blob(&space, &repo, &cid).await {
        Ok(Blob::Found(bytes)) => {
            let headers = [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, "no-store"),
            ];
            ("found", (headers, bytes).into_response())
        }
        Ok(Blob::Missing) => (
            "missing",
            refuse(StatusCode::NOT_FOUND, "BlobNotFound", "blob not found"),
        ),
        Ok(Blob::Busy) => (
            "busy",
            refuse(StatusCode::TOO_MANY_REQUESTS, "Busy", "try again"),
        ),
        Err(error) => {
            tracing::warn!(space = %query.space, repo = %query.repo, cid = %query.cid, %error, "a blob could not be fetched");
            (
                "error",
                refuse(
                    StatusCode::BAD_GATEWAY,
                    "UpstreamFailure",
                    "the blob could not be fetched",
                ),
            )
        }
    };
    host.metrics.blob(result);
    response
}

async fn ready(State(host): State<Arc<Host>>) -> Response {
    if host.is_ready() {
        "ok".into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "starting").into_response()
    }
}

async fn metrics(State(host): State<Arc<Host>>) -> Response {
    match host.measure().await {
        Ok(()) => host.metrics.render().into_response(),
        Err(error) => failed(&error),
    }
}
