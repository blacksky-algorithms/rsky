use crate::error::DaemonError;
use crate::host::db::{self, Wake};
use crate::host::identity::is_valid_token;
use crate::host::{Host, HOT_SECS};
use crate::store::sqlite::db_err;
use crate::sync::confirm_registration;
use crate::types::{Did, NotifyToken};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rsky_lexicon::com::atproto::space::{
    ConfirmRegistrationInput, NotifySpaceUpdateInput, SpaceUpdateEvent,
};
use rsky_space::SpaceId;
use rusqlite::{params, OptionalExtension};
use serde_json::json;
use std::sync::Arc;

const MAX_BODY_BYTES: usize = 64 * 1024;
const SPACE_REFRESH: &str = "community.blacksky.internal.spaceRefresh";

fn refuse(status: StatusCode, error: &str, message: &str) -> Response {
    (status, Json(json!({ "error": error, "message": message }))).into_response()
}

fn unauthorized() -> Response {
    refuse(StatusCode::UNAUTHORIZED, "InvalidToken", "invalid token")
}

fn failed(error: &DaemonError) -> Response {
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
            .route("/_live", get(|| async { "ok" }))
            .route("/_ready", get(ready))
            .route("/_health", get(ready))
            .route("/metrics", get(metrics))
            .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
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
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let (Some(token), Ok(did)) = (token, Did::parse(issuer)) else {
        return unauthorized();
    };
    let names = (issuer.as_str(), host.identity.did.as_str(), SPACE_REFRESH);
    for force in [false, true] {
        let key = host.resolver.signing_key(&did, force).await;
        if key.is_ok_and(|key| is_valid_token(token, names, &key, host.now())) {
            host.rediscover.notify_one();
            return (StatusCode::ACCEPTED, Json(json!({}))).into_response();
        }
    }
    unauthorized()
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
