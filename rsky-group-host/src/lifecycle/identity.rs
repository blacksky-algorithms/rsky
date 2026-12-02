//! A group's names: its address under this host's domain, a handle on a
//! domain of its own, and how both resolve.

use super::plc;
use super::{audit, group_detail, require, rotation_key, str_field, ApiError, ApiResult};
use crate::auth::Xrpc;
use crate::policy::GroupAction;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

const DID_AT_MOST: usize = 2048;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/.well-known/atproto-did", get(well_known_did))
        .route("/.well-known/did.json", get(did_json))
        .route(
            "/xrpc/com.atproto.server.describeServer",
            get(describe_server),
        )
        .route(
            "/xrpc/com.atproto.identity.resolveHandle",
            get(resolve_handle),
        )
        .route("/xrpc/org.atgrp.internal.checkAddress", get(check_address))
        .route(
            "/xrpc/org.atgrp.internal.checkGroupHandle",
            get(check_group_handle),
        )
        .route(
            "/xrpc/org.atgrp.internal.updateGroupHandle",
            post(update_group_handle),
        )
}

/// A handle as the host reads it: lower case, without `@`, and valid.
pub fn normalize_handle(handle: &str) -> ApiResult<String> {
    let handle = handle.trim().trim_start_matches('@').to_lowercase();
    rsky_syntax::handle::ensure_valid_handle(handle.as_str())
        .map_err(|_| ApiError::bad("InvalidHandle", format!("{handle} is not a valid handle")))?;
    Ok(handle)
}

/// The host domain `handle` is one label under, if any.
pub fn host_domain<'a>(state: &'a AppState, handle: &str) -> Option<&'a str> {
    state.config.handle_domains.iter().find_map(|d| {
        let label = handle.strip_suffix(d.as_str())?;
        (!label.is_empty() && !label.contains('.')).then_some(d.as_str())
    })
}

/// An address for a new group: one label under a host domain.
pub fn check_new_address(state: &AppState, address: &str) -> ApiResult<String> {
    let address = normalize_handle(address)?;
    match host_domain(state, &address) {
        Some(_) => Ok(address),
        None => Err(ApiError::bad(
            "InvalidHandle",
            format!(
                "{address} is not one label under {}",
                state.config.handle_domains.join(", ")
            ),
        )),
    }
}

/// Whether any group holds `name` as its handle or keeps it as its address.
pub async fn name_taken(state: &AppState, name: &str) -> ApiResult<bool> {
    let store = &state.lifecycle_store;
    Ok(store.get_group_by_handle(name).await?.is_some()
        || store.get_group_by_address(name).await?.is_some())
}

fn scheme(state: &AppState) -> &'static str {
    if state.config.public_url.starts_with("http://") {
        "http"
    } else {
        "https"
    }
}

/// The DID a domain names at its `/.well-known/atproto-did`.
pub async fn domain_did(state: &AppState, domain: &str) -> Option<String> {
    let url = format!("{}://{domain}/.well-known/atproto-did", scheme(state));
    let res = super::outbound::get(&url, &[]).await.ok()?;
    let bytes = super::outbound::body(res, DID_AT_MOST).await.ok()?;
    let did = String::from_utf8(bytes).ok()?.trim().to_string();
    did.starts_with("did:").then_some(did)
}

async fn group_for_name(state: &AppState, name: &str) -> ApiResult<Option<String>> {
    let store = &state.lifecycle_store;
    if let Some(g) = store.get_group_by_handle(name).await? {
        return Ok(Some(g.did));
    }
    if let Some(g) = store.get_group_by_address(name).await? {
        return Ok(Some(g.did));
    }
    Ok(store.get_domain(name).await?.map(|d| d.group_did))
}

fn request_host(headers: &HeaderMap) -> Option<String> {
    let host = headers.get(header::HOST)?.to_str().ok()?;
    Some(host.split(':').next()?.to_lowercase())
}

async fn well_known_did(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let host = request_host(&headers).unwrap_or_default();
    match group_for_name(&state, &host).await? {
        Some(did) => Ok(([(header::CONTENT_TYPE, "text/plain")], did).into_response()),
        None => Err(ApiError::not_found(
            "NotFound",
            format!("no group at {host}"),
        )),
    }
}

async fn did_json(State(state): State<AppState>) -> Json<Value> {
    let c = &state.config;
    Json(json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": c.service_did,
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": c.public_url,
        }],
    }))
}

async fn describe_server(State(state): State<AppState>) -> Json<Value> {
    let c = &state.config;
    Json(json!({
        "did": c.service_did,
        "availableUserDomains": c.handle_domains,
        "inviteCodeRequired": false,
        "phoneVerificationRequired": false,
        "links": {},
        "contact": {},
    }))
}

#[derive(Deserialize)]
struct HandleParams {
    handle: String,
}

async fn resolve_handle(
    State(state): State<AppState>,
    Query(p): Query<HandleParams>,
) -> ApiResult<Json<Value>> {
    let handle = normalize_handle(&p.handle)?;
    if let Some(did) = group_for_name(&state, &handle).await? {
        return Ok(Json(json!({ "did": did })));
    }
    for resolver in &state.config.handle_resolvers {
        let url = format!("{resolver}/xrpc/com.atproto.identity.resolveHandle");
        if let Ok(res) = super::outbound::get(&url, &[("handle", handle.as_str())]).await {
            if let Ok(body) = super::outbound::json(res).await {
                if let Some(did) = body["did"].as_str().filter(|d| d.starts_with("did:")) {
                    return Ok(Json(json!({ "did": did })));
                }
            }
        }
    }
    if state.config.plc_url != plc::LOCAL_PLC {
        let resolver = crate::oauth::NetworkIdentityResolver::new(&state.config.plc_url);
        if let Ok(Some(did)) =
            crate::oauth::IdentityResolver::resolve_handle(&resolver, &handle).await
        {
            return Ok(Json(json!({ "did": did })));
        }
    }
    Err(ApiError::bad(
        "HandleNotFound",
        format!("no group here has the handle {handle}"),
    ))
}

#[derive(Deserialize)]
struct AddressParams {
    address: String,
}

async fn check_address(
    State(state): State<AppState>,
    Query(p): Query<AddressParams>,
) -> ApiResult<Json<Value>> {
    let address = check_new_address(&state, &p.address)?;
    let available = !name_taken(&state, &address).await?;
    Ok(Json(json!({ "address": address, "available": available })))
}

/// Whether `handle` may become `group`'s handle now, and what it names.
async fn handle_readiness(
    state: &AppState,
    group: &str,
    address: Option<&str>,
    handle: &str,
) -> ApiResult<(bool, Option<String>)> {
    if Some(handle) == address {
        return Ok((true, Some(group.to_string())));
    }
    if host_domain(state, handle).is_some() {
        return Err(ApiError::bad(
            "UnsupportedDomain",
            "a handle under this host's domain is a group's address",
        ));
    }
    let holder = state.lifecycle_store.get_group_by_handle(handle).await?;
    if holder.is_some_and(|g| g.did != group) {
        return Err(ApiError::bad(
            "HandleNotAvailable",
            format!("{handle} is taken"),
        ));
    }
    let named = domain_did(state, handle).await;
    Ok((named.as_deref() == Some(group), named))
}

#[derive(Deserialize)]
struct CheckHandleParams {
    group: String,
    handle: String,
}

async fn check_group_handle(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<CheckHandleParams>,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
    let group = group_detail(&state, &p.group).await?;
    require(&state, &p.group, &actor, GroupAction::ManageSettings).await?;
    let handle = normalize_handle(&p.handle)?;
    let (ready, did) =
        handle_readiness(&state, &p.group, group.address.as_deref(), &handle).await?;
    let mut out = json!({ "handle": handle, "ready": ready });
    if let Some(did) = did {
        out["did"] = json!(did);
    }
    Ok(Json(out))
}

/// Publishes `edit` as the group's next PLC operation and keeps it.
pub async fn update_plc(
    state: &AppState,
    group: &crate::store::lifecycle::GroupDetail,
    edit: impl FnOnce(&mut Value),
) -> ApiResult<Value> {
    let did = &group.record.did;
    let prev = plc::current_op(state, did, group.plc_op.as_deref()).await?;
    let key = rotation_key(group)?;
    let held = prev["rotationKeys"].as_array().is_some_and(|keys| {
        keys.iter()
            .any(|k| k.as_str() == Some(key.did_key().as_str()))
    });
    if !held {
        return Err(ApiError::bad(
            "NotController",
            "this host no longer holds a rotation key for the group",
        ));
    }
    let op = plc::sign(plc::next_op(&prev, edit)?, &key)?;
    plc::submit(state, did, &op).await?;
    state
        .lifecycle_store
        .set_plc_op(did, &op.to_string())
        .await?;
    Ok(op)
}

async fn update_group_handle(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
    let did = str_field(&body, "group")?;
    let group = group_detail(&state, did).await?;
    require(&state, did, &actor, GroupAction::ManageSettings).await?;
    let handle = normalize_handle(str_field(&body, "handle")?)?;
    let (ready, _) = handle_readiness(&state, did, group.address.as_deref(), &handle).await?;
    if !ready {
        return Err(ApiError::bad(
            "NotPointing",
            format!("{handle} does not name {did}"),
        ));
    }
    if handle != group.record.handle {
        update_plc(&state, &group, |op| {
            op["alsoKnownAs"] = json!([format!("at://{handle}")]);
        })
        .await?;
        state.lifecycle_store.update_handle(did, &handle).await?;
        state.lifecycle_store.delete_domains(did).await?;
        audit(
            &state,
            did,
            Some(&actor),
            "updateGroupHandle",
            json!({ "handle": handle }),
        )
        .await;
    }
    Ok(Json(json!({ "handle": handle })))
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn describe_and_well_known() {
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        let (status, body) = send(
            &h.state,
            "GET",
            "/xrpc/com.atproto.server.describeServer",
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["availableUserDomains"], json!([".groups.test"]));
        let (_, doc) = send(&h.state, "GET", "/.well-known/did.json", None, None).await;
        assert_eq!(doc["id"], "did:web:groups.test");

        let req = |host: &str| {
            axum::http::Request::builder()
                .uri("/.well-known/atproto-did")
                .header("host", host)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        use tower::ServiceExt;
        let res = crate::build_router(h.state.clone())
            .oneshot(req("Riders.groups.test:443"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = http_body_util::BodyExt::collect(res.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(std::str::from_utf8(&body).unwrap(), did);
        let res = crate::build_router(h.state.clone())
            .oneshot(req("nobody.groups.test"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn resolve_handle_and_check_address() {
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        let (status, body) = send(
            &h.state,
            "GET",
            "/xrpc/com.atproto.identity.resolveHandle?handle=@Riders.groups.test",
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["did"], json!(did));
        let (status, body) = send(
            &h.state,
            "GET",
            "/xrpc/com.atproto.identity.resolveHandle?handle=x.groups.test",
            None,
            None,
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("HandleNotFound"))
        );
        let (_, body) = send(
            &h.state,
            "GET",
            "/xrpc/org.atgrp.internal.checkAddress?address=RIDERS.groups.test",
            None,
            None,
        )
        .await;
        assert_eq!(
            body,
            json!({ "address": "riders.groups.test", "available": false })
        );
        let (_, body) = send(
            &h.state,
            "GET",
            "/xrpc/org.atgrp.internal.checkAddress?address=walkers.groups.test",
            None,
            None,
        )
        .await;
        assert_eq!(body["available"], true);
        for bad in ["a.b.groups.test", "riders.org", "not_valid"] {
            let (status, body) = send(
                &h.state,
                "GET",
                &format!("/xrpc/org.atgrp.internal.checkAddress?address={bad}"),
                None,
                None,
            )
            .await;
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("InvalidHandle")),
                "{bad}"
            );
        }
    }

    async fn domain_server(did: &str) -> std::net::SocketAddr {
        let did = did.to_string();
        let app = axum::Router::new().route(
            "/.well-known/atproto-did",
            get(move || {
                let did = did.clone();
                async move { did }
            }),
        );
        let url = serve(app).await;
        url.trim_start_matches("http://").parse().unwrap()
    }

    #[tokio::test]
    async fn custom_handle_lifecycle() {
        let plc = MockPlc::default();
        let plc_url = plc.serve().await;
        let mut cfg = config("groups.test", &plc_url);
        cfg.public_url = "http://groups.test".into();
        let base = harness_with(cfg.clone());
        let did = create_group(&base.state, "riders").await;
        let addr = domain_server(&did).await;
        let wrong = domain_server("did:plc:someoneelse").await;
        super::super::outbound::serve_as("riders.org", addr);
        super::super::outbound::serve_as("wrong.org", wrong);
        let state = base.state.clone();
        let check = |handle: &str| {
            format!("/xrpc/org.atgrp.internal.checkGroupHandle?group={did}&handle={handle}")
        };

        let (status, body) = send(&state, "GET", &check("riders.org"), Some(FOUNDER), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({ "handle": "riders.org", "ready": true, "did": did })
        );
        let (_, body) = send(&state, "GET", &check("wrong.org"), Some(FOUNDER), None).await;
        assert_eq!(
            (body["ready"].clone(), body["did"].clone()),
            (json!(false), json!("did:plc:someoneelse"))
        );
        let (_, body) = send(
            &state,
            "GET",
            &check("riders.groups.test"),
            Some(FOUNDER),
            None,
        )
        .await;
        assert_eq!(body["ready"], true);
        let (_, body) = send(
            &state,
            "GET",
            &check("other.groups.test"),
            Some(FOUNDER),
            None,
        )
        .await;
        assert_eq!(body["error"], "UnsupportedDomain");
        let (status, _) = send(&state, "GET", &check("riders.org"), Some(STRANGER), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let update = |handle: &str| Some(json!({ "group": did, "handle": handle }));
        let uri = "/xrpc/org.atgrp.internal.updateGroupHandle";
        let (_, body) = send(&state, "POST", uri, Some(FOUNDER), update("wrong.org")).await;
        assert_eq!(body["error"], "NotPointing");
        let (status, body) = send(&state, "POST", uri, Some(FOUNDER), update("riders.org")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            plc.last(&did).unwrap()["alsoKnownAs"],
            json!(["at://riders.org"])
        );
        let (_, body) = send(
            &state,
            "GET",
            "/xrpc/com.atproto.identity.resolveHandle?handle=riders.org",
            None,
            None,
        )
        .await;
        assert_eq!(body["did"], json!(did));
        let (_, body) = send(
            &state,
            "GET",
            "/xrpc/org.atgrp.internal.checkAddress?address=riders.groups.test",
            None,
            None,
        )
        .await;
        assert_eq!(body["available"], false);
        let (status, _) = send(
            &state,
            "POST",
            uri,
            Some(FOUNDER),
            update("riders.groups.test"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = send(
            &state,
            "POST",
            uri,
            Some(FOUNDER),
            update("riders.groups.test"),
        )
        .await;
        assert_eq!(body["handle"], "riders.groups.test");

        let other = create_group(&state, "walkers").await;
        state
            .lifecycle_store
            .update_handle(&other, "taken.org")
            .await
            .unwrap();
        let (_, body) = send(&state, "GET", &check("taken.org"), Some(FOUNDER), None).await;
        assert_eq!(body["error"], "HandleNotAvailable");
    }

    #[tokio::test]
    async fn update_plc_requires_a_held_rotation_key() {
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        let mut group = h
            .state
            .lifecycle_store
            .get_group_detail(&did)
            .await
            .unwrap()
            .unwrap();
        group.plc_op = None;
        let err = update_plc(&h.state, &group, |_| {}).await.unwrap_err();
        assert_eq!(err.code, "NotController");
        group.plc_op = Some(json!({ "rotationKeys": ["did:key:zother"] }).to_string());
        let err = update_plc(&h.state, &group, |_| {}).await.unwrap_err();
        assert_eq!(err.code, "NotController");
    }
}
