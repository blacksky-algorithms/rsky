//! Stewards' recovery keys on a group's `did:plc`, and PLC operations the
//! host signs on a group's behalf.

use super::identity::update_plc;
use super::{
    audit, extract_actor_did, group_detail, random_token, require, rotation_key, str_field,
    timestamp_in, ApiError, ApiResult,
};
use crate::policy::GroupAction;
use crate::state::AppState;
use crate::store::lifecycle::{GroupDetail, MigrationJob};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

const PLC_TOKEN_JOB: &str = "plc_token";
const PLC_TOKEN_TTL_SECS: i64 = 15 * 60;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/xrpc/org.atgrp.internal.addRecoveryKey",
            post(add_recovery_key),
        )
        .route(
            "/xrpc/org.atgrp.internal.removeRecoveryKey",
            post(remove_recovery_key),
        )
        .route(
            "/xrpc/org.atgrp.internal.listRecoveryKeys",
            get(list_recovery_keys),
        )
        .route(
            "/xrpc/com.atproto.identity.requestPlcOperationSignature",
            post(request_plc_operation_signature),
        )
        .route(
            "/xrpc/com.atproto.identity.signPlcOperation",
            post(sign_plc_operation),
        )
}

async fn steward(
    state: &AppState,
    headers: &HeaderMap,
    group: &str,
) -> ApiResult<(GroupDetail, String)> {
    let actor = extract_actor_did(headers)?;
    let detail = group_detail(state, group).await?;
    require(state, group, &actor, GroupAction::ManageRecoveryKeys).await?;
    Ok((detail, actor))
}

pub fn check_did_key(key: &str) -> ApiResult<()> {
    rsky_crypto::did::parse_did_key(&key.to_string())
        .map(|_| ())
        .map_err(|_| {
            ApiError::bad(
                "InvalidKey",
                format!("{key} is not a secp256k1 or P-256 did:key"),
            )
        })
}

/// Rotation keys, stewards' first, ahead of the host's.
async fn rotation_keys(state: &AppState, group: &GroupDetail) -> ApiResult<Vec<String>> {
    let host = rotation_key(state, group)?.did_key();
    let mut keys: Vec<String> = state
        .lifecycle_store
        .list_recovery_keys(&group.record.did)
        .await?
        .into_iter()
        .map(|k| k.key_did)
        .collect();
    keys.push(host);
    Ok(keys)
}

async fn add_recovery_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = steward(&state, &headers, str_field(&body, "group")?).await?;
    let did = &group.record.did;
    let key = str_field(&body, "key")?;
    check_did_key(key)?;
    let held = state.lifecycle_store.list_recovery_keys(did).await?;
    if held.iter().any(|k| k.key_did == key) {
        return Err(ApiError::bad(
            "AlreadyAdded",
            format!("{key} is already a recovery key"),
        ));
    }
    if held.len() >= state.config.max_recovery_keys {
        return Err(ApiError::bad(
            "TooManyKeys",
            format!(
                "a group holds at most {} recovery keys",
                state.config.max_recovery_keys
            ),
        ));
    }
    let mut keys: Vec<String> = held.into_iter().map(|k| k.key_did).collect();
    keys.push(key.to_string());
    keys.push(rotation_key(&state, &group)?.did_key());
    update_plc(&state, &group, |op| op["rotationKeys"] = json!(keys)).await?;
    state
        .lifecycle_store
        .add_recovery_key_detail(did, key, body["label"].as_str(), Some(&actor))
        .await?;
    audit(
        &state,
        did,
        Some(&actor),
        "addRecoveryKey",
        json!({ "key": key }),
    )
    .await;
    Ok(Json(json!({})))
}

async fn remove_recovery_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = steward(&state, &headers, str_field(&body, "group")?).await?;
    let did = &group.record.did;
    let key = str_field(&body, "key")?;
    if key == rotation_key(&state, &group)?.did_key() {
        return Err(ApiError::bad(
            "HostKey",
            "this host's own key cannot be removed",
        ));
    }
    let held = state.lifecycle_store.list_recovery_keys(did).await?;
    if !held.iter().any(|k| k.key_did == key) {
        return Err(ApiError::bad(
            "UnknownKey",
            format!("{key} is not a recovery key"),
        ));
    }
    let mut keys: Vec<String> = held
        .into_iter()
        .map(|k| k.key_did)
        .filter(|k| k != key)
        .collect();
    keys.push(rotation_key(&state, &group)?.did_key());
    update_plc(&state, &group, |op| op["rotationKeys"] = json!(keys)).await?;
    state.lifecycle_store.remove_recovery_key(did, key).await?;
    audit(
        &state,
        did,
        Some(&actor),
        "removeRecoveryKey",
        json!({ "key": key }),
    )
    .await;
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct GroupParams {
    group: String,
}

async fn list_recovery_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(p): Query<GroupParams>,
) -> ApiResult<Json<Value>> {
    let (group, _) = steward(&state, &headers, &p.group).await?;
    let host = rotation_key(&state, &group)?.did_key();
    let on_plc: Vec<String> = group
        .plc_op
        .as_deref()
        .and_then(|op| serde_json::from_str::<Value>(op).ok())
        .and_then(|op| serde_json::from_value(op["rotationKeys"].clone()).ok())
        .unwrap_or_default();
    let mut keys: Vec<Value> = state
        .lifecycle_store
        .list_recovery_key_details(&group.record.did)
        .await?
        .into_iter()
        .map(|k| {
            json!({
                "key": k.key.key_did,
                "holder": "steward",
                "addedBy": k.added_by,
                "addedAt": k.key.added_at,
            })
        })
        .collect();
    let host_holds = on_plc.contains(&host);
    if host_holds {
        keys.push(json!({ "key": host, "holder": "host" }));
    }
    Ok(Json(json!({
        "keys": keys,
        "hostHolds": host_holds,
        "max": state.config.max_recovery_keys,
    })))
}

async fn request_plc_operation_signature(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = steward(&state, &headers, str_field(&body, "group")?).await?;
    let did = &group.record.did;
    let now = rsky_common::now();
    let token = random_token();
    state
        .lifecycle_store
        .put_job(MigrationJob {
            id: format!("{PLC_TOKEN_JOB}:{did}"),
            kind: PLC_TOKEN_JOB.into(),
            group_did: did.clone(),
            actor_did: Some(actor.clone()),
            state: "issued".into(),
            token: Some(token.clone()),
            detail_json: "{}".into(),
            expires_at: Some(timestamp_in(PLC_TOKEN_TTL_SECS)),
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;
    audit(
        &state,
        did,
        Some(&actor),
        "requestPlcOperationSignature",
        json!({}),
    )
    .await;
    Ok(Json(json!({ "token": token })))
}

/// Signs the group's next PLC operation with the host's rotation key,
/// without publishing it, for the caller to hand to another host.
async fn sign_plc_operation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = steward(&state, &headers, str_field(&body, "group")?).await?;
    let did = &group.record.did;
    let id = format!("{PLC_TOKEN_JOB}:{did}");
    let job = state.lifecycle_store.get_job(&id).await?;
    let valid = job.as_ref().is_some_and(|j| {
        j.token.as_deref() == body["token"].as_str()
            && j.expires_at
                .as_ref()
                .is_some_and(|e| *e > rsky_common::now())
            && j.actor_did.as_deref() == Some(actor.as_str())
    });
    if !valid {
        return Err(ApiError::bad(
            "InvalidToken",
            "no live signature token for this request",
        ));
    }
    state.lifecycle_store.delete_job(&id).await?;
    let op = signed_operation(&state, &group, &body).await?;
    audit(&state, did, Some(&actor), "signPlcOperation", json!({})).await;
    Ok(Json(json!({ "operation": op })))
}

/// The group's next operation, with the fields `changes` names replacing
/// the current ones, signed by the host's rotation key.
pub async fn signed_operation(
    state: &AppState,
    group: &GroupDetail,
    changes: &Value,
) -> ApiResult<Value> {
    let prev: Value = group
        .plc_op
        .as_deref()
        .and_then(|op| serde_json::from_str(op).ok())
        .ok_or_else(|| {
            ApiError::bad(
                "NotController",
                "this host holds no operation for the group",
            )
        })?;
    let keys = rotation_keys(state, group).await?;
    let op = super::plc::next_op(&prev, |op| {
        op["rotationKeys"] = json!(keys);
        for field in [
            "rotationKeys",
            "alsoKnownAs",
            "verificationMethods",
            "services",
        ] {
            if let Some(v) = changes.get(field) {
                op[field] = v.clone();
            }
        }
    })?;
    Ok(super::plc::sign(op, &rotation_key(state, group)?)?)
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::super::HostKey;
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn add_list_remove_with_limits() {
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let h = harness_with(config("groups.test", &url));
        let did = create_group(&h.state, "riders").await;
        let add = "/xrpc/org.atgrp.internal.addRecoveryKey";
        let keys: Vec<String> = (0..5).map(|_| HostKey::generate().did_key()).collect();
        for k in &keys[..4] {
            let (status, out) = send(
                &h.state,
                "POST",
                add,
                Some(FOUNDER),
                Some(json!({ "group": did, "key": k })),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{out}");
        }
        let rot = plc.last(&did).unwrap()["rotationKeys"].clone();
        assert_eq!(rot.as_array().unwrap().len(), 5);
        assert_eq!(rot[0], json!(keys[0]));
        let (_, out) = send(
            &h.state,
            "POST",
            add,
            Some(FOUNDER),
            Some(json!({ "group": did, "key": keys[4] })),
        )
        .await;
        assert_eq!(out["error"], "TooManyKeys");
        let (_, out) = send(
            &h.state,
            "POST",
            add,
            Some(FOUNDER),
            Some(json!({ "group": did, "key": keys[0] })),
        )
        .await;
        assert_eq!(out["error"], "AlreadyAdded");
        let (_, out) = send(
            &h.state,
            "POST",
            add,
            Some(FOUNDER),
            Some(json!({ "group": did, "key": "did:key:nope" })),
        )
        .await;
        assert_eq!(out["error"], "InvalidKey");
        let (status, _) = send(
            &h.state,
            "POST",
            add,
            Some(STRANGER),
            Some(json!({ "group": did, "key": keys[4] })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let list = format!("/xrpc/org.atgrp.internal.listRecoveryKeys?group={did}");
        let (status, out) = send(&h.state, "GET", &list, Some(FOUNDER), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(out["keys"].as_array().unwrap().len(), 5);
        assert_eq!(out["keys"][0]["addedBy"], FOUNDER);
        assert_eq!(out["keys"][4]["holder"], "host");
        assert_eq!(
            (out["hostHolds"].clone(), out["max"].clone()),
            (json!(true), json!(4))
        );
        assert_eq!(
            send(&h.state, "GET", &list, Some(STRANGER), None).await.0,
            StatusCode::FORBIDDEN
        );

        let remove = "/xrpc/org.atgrp.internal.removeRecoveryKey";
        let host = out["keys"][4]["key"].clone();
        let (_, out) = send(
            &h.state,
            "POST",
            remove,
            Some(FOUNDER),
            Some(json!({ "group": did, "key": host })),
        )
        .await;
        assert_eq!(out["error"], "HostKey");
        let (_, out) = send(
            &h.state,
            "POST",
            remove,
            Some(FOUNDER),
            Some(json!({ "group": did, "key": keys[4] })),
        )
        .await;
        assert_eq!(out["error"], "UnknownKey");
        let (status, _) = send(
            &h.state,
            "POST",
            remove,
            Some(FOUNDER),
            Some(json!({ "group": did, "key": keys[1] })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            plc.last(&did).unwrap()["rotationKeys"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert_eq!(
            h.state
                .lifecycle_store
                .list_recovery_keys(&did)
                .await
                .unwrap()
                .len(),
            3
        );
    }

    #[tokio::test]
    async fn plc_refusal_keeps_keys_unchanged() {
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let h = harness_with(config("groups.test", &url));
        let did = create_group(&h.state, "riders").await;
        plc.set_fail(true);
        let key = HostKey::generate().did_key();
        let (_, out) = send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.addRecoveryKey",
            Some(FOUNDER),
            Some(json!({ "group": did, "key": key })),
        )
        .await;
        assert_eq!(out["error"], "InvalidOperation");
        assert!(h
            .state
            .lifecycle_store
            .list_recovery_keys(&did)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn sign_plc_operation_needs_a_live_token() {
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        let sign = "/xrpc/com.atproto.identity.signPlcOperation";
        let (_, out) = send(
            &h.state,
            "POST",
            sign,
            Some(FOUNDER),
            Some(json!({ "group": did, "token": "x" })),
        )
        .await;
        assert_eq!(out["error"], "InvalidToken");
        let (status, out) = send(
            &h.state,
            "POST",
            "/xrpc/com.atproto.identity.requestPlcOperationSignature",
            Some(FOUNDER),
            Some(json!({ "group": did })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let token = out["token"].as_str().unwrap().to_string();
        let changes = json!({ "group": did, "token": token, "services": { "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": "https://elsewhere.test" } } });
        let (_, out) = send(
            &h.state,
            "POST",
            sign,
            Some(STRANGER),
            Some(changes.clone()),
        )
        .await;
        assert_eq!(out["error"], "Forbidden");
        let (status, out) =
            send(&h.state, "POST", sign, Some(FOUNDER), Some(changes.clone())).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        let op = &out["operation"];
        assert_eq!(
            op["services"]["atproto_pds"]["endpoint"],
            "https://elsewhere.test"
        );
        let detail = h
            .state
            .lifecycle_store
            .get_group_detail(&did)
            .await
            .unwrap()
            .unwrap();
        let key = rotation_key(&h.state, &detail).unwrap();
        assert!(super::super::plc::verify(op, &key.did_key()));
        let (_, out) = send(&h.state, "POST", sign, Some(FOUNDER), Some(changes)).await;
        assert_eq!(out["error"], "InvalidToken");
        let mut detail = detail;
        detail.plc_op = None;
        assert_eq!(
            signed_operation(&h.state, &detail, &json!({}))
                .await
                .unwrap_err()
                .code,
            "NotController"
        );
    }
}
