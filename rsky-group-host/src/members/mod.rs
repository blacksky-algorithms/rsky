//! Membership: the members space's records (roles and memberships), join
//! requests, invites, and declarative membership rules.
//!
//! Records are written through the domain functions in [`writes`] and
//! [`invites`], which a repo or space write path calls for each
//! `org.atgrp.role`, `org.atgrp.membership`, and `org.atgrp.invite` write.
//! The XRPC surface is the reference group host's.

pub mod handlers;
pub mod invariants;
pub mod invites;
pub mod join;
pub mod rules;
#[cfg(test)]
pub(crate) mod test_support;
pub mod writes;

use crate::error::GroupHostError;
use crate::policy::{actions_for, NS};
use crate::state::AppState;
use crate::store::lifecycle::GroupStatus;
use crate::store::membership::MemberEntry;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, MethodRouter};
use axum::{Json, Router};
use rsky_common::tid::Ticker;
use rsky_lexicon::org::atgrp::common::{ActorView, MemberView, RoleRef};
use std::sync::{LazyLock, Mutex};

/// The control-plane space holding members and roles.
pub const MEMBERS_SPACE: &str = "members";
/// The control-plane space holding the group's configuration.
pub const META_SPACE: &str = "meta";

pub const DEFAULT_LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 100;

/// An XRPC failure with the reference host's error name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    pub error: String,
    pub message: String,
}

pub type ApiResult<T> = std::result::Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, error: &str, message: impl Into<String>) -> Self {
        Self {
            status,
            error: error.into(),
            message: message.into(),
        }
    }

    /// A 400 with a named error.
    pub fn bad(error: &str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, error, message)
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::bad("InvalidRequest", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "Forbidden", message)
    }
}

impl From<GroupHostError> for ApiError {
    fn from(e: GroupHostError) -> Self {
        Self::new(e.status(), e.code(), e.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.status.is_server_error() {
            tracing::error!(error = %self.error, message = %self.message, "request failed");
        }
        let body = serde_json::json!({ "error": self.error, "message": self.message });
        (self.status, Json(body)).into_response()
    }
}

pub fn routes() -> Router<AppState> {
    let routes: [(&str, MethodRouter<AppState>); 13] = [
        ("requestJoin", post(join::request_join)),
        ("cancelJoinRequest", post(join::cancel_join_request)),
        ("denyJoinRequest", post(join::deny_join_request)),
        ("listJoinRequests", get(join::list_join_requests)),
        ("leaveGroup", post(handlers::leave_group)),
        ("internal.getJoinRequest", get(join::get_join_request)),
        ("internal.listMembers", get(handlers::list_members)),
        ("internal.getActorGroups", get(handlers::get_actor_groups)),
        ("internal.getActor", get(handlers::get_actor)),
        ("internal.searchActors", get(handlers::search_actors)),
        ("internal.listInvites", get(invites::list_invites)),
        ("internal.getActorInvites", get(invites::get_actor_invites)),
        ("internal.declineInvite", post(invites::decline_invite)),
    ];
    mount(routes)
}

/// Serves each method at `/xrpc/org.atgrp.<name>`.
pub(crate) fn mount<const N: usize>(
    routes: [(&str, MethodRouter<AppState>); N],
) -> Router<AppState> {
    routes
        .into_iter()
        .fold(Router::new(), |router, (name, method)| {
            router.route(&format!("/xrpc/{NS}.{name}"), method)
        })
}

/// The DID of the account making the request. Every handler resolves its
/// caller here and nowhere else.
pub fn extract_actor_did(headers: &HeaderMap) -> ApiResult<String> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or_else(|| GroupHostError::Unauthorized("bearer token required".into()))?;
    Ok(verify_bearer(token)?)
}

#[cfg(test)]
fn verify_bearer(token: &str) -> crate::Result<String> {
    match token.starts_with("did:") {
        true => Ok(token.to_string()),
        false => Err(GroupHostError::Unauthorized("invalid token".into())),
    }
}

#[cfg(not(test))]
fn verify_bearer(_token: &str) -> crate::Result<String> {
    Err(GroupHostError::Unauthorized(
        "token verification is not configured".into(),
    ))
}

static TICKER: LazyLock<Mutex<Ticker>> = LazyLock::new(|| Mutex::new(Ticker::new()));

/// A fresh TID, later than every one this process has handed out.
pub fn next_tid() -> String {
    let mut ticker = TICKER.lock().unwrap_or_else(|e| e.into_inner());
    ticker.next(None).to_string()
}

pub fn page_limit(limit: Option<usize>) -> usize {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

/// An RFC 3339 time still to come, written as this host writes times:
/// UTC, milliseconds, `Z`.
pub fn future_datetime(text: &str) -> ApiResult<String> {
    let at = chrono::DateTime::parse_from_rfc3339(text)
        .map_err(|_| ApiError::invalid("expiresAt is a datetime"))?
        .with_timezone(&chrono::Utc);
    if at <= chrono::Utc::now() {
        return Err(ApiError::invalid("expiresAt is a time to come"));
    }
    Ok(at.format(rsky_common::RFC3339_VARIANT).to_string())
}

/// Fails unless the group exists and is active.
pub async fn ensure_active_group(state: &AppState, group_did: &str) -> ApiResult<()> {
    let group = state
        .lifecycle_store
        .get_group(group_did)
        .await?
        .ok_or_else(|| GroupHostError::GroupNotFound(group_did.to_string()))?;
    match group.status {
        GroupStatus::Active => Ok(()),
        _ => Err(GroupHostError::GroupDeactivated(group_did.to_string()).into()),
    }
}

/// The roles of `did`, an unbanned member of the active group `group_did`.
pub async fn member_roles(state: &AppState, group_did: &str, did: &str) -> ApiResult<Vec<String>> {
    ensure_active_group(state, group_did).await?;
    if state.policy.is_banned(group_did, did).await? {
        return Err(GroupHostError::Banned(did.to_string()).into());
    }
    let member = state.membership_store.get_member(group_did, did).await?;
    Ok(member
        .ok_or_else(|| ApiError::forbidden(format!("{did} is not a member")))?
        .roles)
}

/// The roles of `did`, once their roles grant `action` in the group.
pub async fn require(
    state: &AppState,
    group_did: &str,
    did: &str,
    action: &str,
) -> ApiResult<Vec<String>> {
    let roles = member_roles(state, group_did, did).await?;
    let grants = state.membership_store.grants(group_did).await?;
    if !actions_for(&grants, &roles).contains(action) {
        return Err(ApiError::forbidden(format!("missing {action}")));
    }
    Ok(roles)
}

/// Announces a change to one of the group's control-plane spaces under a
/// fresh revision, and returns that revision.
pub async fn commit(state: &AppState, group_did: &str, space: &str) -> ApiResult<String> {
    let rev = next_tid();
    state
        .sync_hook
        .on_space_commit(group_did, space, &rev)
        .await?;
    Ok(rev)
}

pub fn actor_view(did: String, handle: Option<String>) -> ActorView {
    ActorView {
        did,
        handle,
        can_create_group: None,
    }
}

pub fn member_view(entry: MemberEntry) -> MemberView {
    MemberView {
        actor: actor_view(entry.member.actor_did, entry.handle),
        roles: entry
            .member
            .roles
            .into_iter()
            .map(|role| RoleRef { role })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn actor_comes_from_the_bearer_token() {
        let mut headers = HeaderMap::new();
        assert_eq!(extract_actor_did(&headers).unwrap_err().status, 401);
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer nope"));
        assert!(extract_actor_did(&headers).is_err());
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer did:plc:a"));
        assert_eq!(extract_actor_did(&headers).unwrap(), "did:plc:a");
    }

    #[test]
    fn tids_increase_and_limits_clamp() {
        let a = next_tid();
        assert!(next_tid() > a);
        assert_eq!(page_limit(None), DEFAULT_LIMIT);
        assert_eq!(page_limit(Some(0)), 1);
        assert_eq!(page_limit(Some(1000)), MAX_LIMIT);
    }

    #[test]
    fn expiry_times_are_checked_and_normalized() {
        assert_eq!(
            future_datetime("2999-01-01T01:00:00+01:00").unwrap(),
            "2999-01-01T00:00:00.000Z"
        );
        assert_eq!(
            future_datetime("2999-06-01T12:30:45.123456Z").unwrap(),
            "2999-06-01T12:30:45.123Z"
        );
        for bad in [
            "tomorrow",
            "2999-13-01T00:00:00Z",
            "2000-01-01T00:00:00Z",
            "",
        ] {
            assert_eq!(
                future_datetime(bad).unwrap_err().error,
                "InvalidRequest",
                "{bad}"
            );
        }
    }

    #[test]
    fn every_served_method_has_its_lexicon() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../lexicons/org/atgrp");
        let served = [
            ("requestJoin", "procedure"),
            ("cancelJoinRequest", "procedure"),
            ("denyJoinRequest", "procedure"),
            ("listJoinRequests", "query"),
            ("leaveGroup", "procedure"),
            ("createReport", "procedure"),
            ("listModSubjects", "query"),
            ("getModSubjectHistory", "query"),
            ("resolveModSubject", "procedure"),
            ("internal.getJoinRequest", "query"),
            ("internal.listMembers", "query"),
            ("internal.getActorGroups", "query"),
            ("internal.getActor", "query"),
            ("internal.searchActors", "query"),
            ("internal.listInvites", "query"),
            ("internal.getActorInvites", "query"),
            ("internal.declineInvite", "procedure"),
            ("internal.getModSubjectBlob", "query"),
            ("internal.putLabelDefinition", "procedure"),
            ("internal.deleteLabelDefinition", "procedure"),
        ];
        for (name, kind) in served {
            let path = dir.join(format!("{}.json", name.replace('.', "/")));
            let doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(doc["id"], format!("{NS}.{name}"));
            assert_eq!(doc["defs"]["main"]["type"], kind, "{name}");
        }
    }

    #[tokio::test]
    async fn errors_render_as_xrpc() {
        use http_body_util::BodyExt;
        let res = ApiError::bad("NotAssignable", "no").into_response();
        assert_eq!(res.status(), 400);
        let body = res.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"error": "NotAssignable", "message": "no"})
        );
        let e: ApiError = GroupHostError::Storage("disk".into()).into();
        assert_eq!(e.into_response().status(), 500);
    }
}
