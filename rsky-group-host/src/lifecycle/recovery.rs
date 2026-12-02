//! Stewards' recovery keys on a group's `did:plc`, and PLC operations the
//! host signs on a group's behalf.

use super::identity::update_plc;
use super::{audit, group_detail, require, rotation_key, str_field, ApiError, ApiResult};
use crate::auth::Xrpc;
use crate::policy::GroupAction;
use crate::state::AppState;
use crate::store::lifecycle::GroupDetail;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

/// PLC allows five rotation keys, one of which is this host's.
pub const PLC_RECOVERY_KEYS_AT_MOST: usize = 4;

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
}

pub fn max_keys(state: &AppState) -> usize {
    state
        .config
        .max_recovery_keys
        .min(PLC_RECOVERY_KEYS_AT_MOST)
}

async fn steward(
    state: &AppState,
    xrpc: &Xrpc,
    headers: &HeaderMap,
    group: &str,
) -> ApiResult<(GroupDetail, String)> {
    let actor = xrpc.member(state, headers).await?;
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

/// The stewards' recovery keys as the group's identity has them: the
/// directory's last operation's rotation keys other than this host's, or
/// those kept here when identities stay on this host.
pub async fn steward_keys(state: &AppState, group: &GroupDetail) -> ApiResult<Vec<String>> {
    if state.config.plc_url == super::plc::LOCAL_PLC {
        return Ok(state
            .lifecycle_store
            .list_recovery_keys(&group.record.did)
            .await?
            .into_iter()
            .map(|k| k.key_did)
            .collect());
    }
    let host = rotation_key(group)?.did_key();
    Ok(current_rotation_keys(state, group)
        .await?
        .into_iter()
        .filter(|k| *k != host)
        .collect())
}

/// The rotation keys of the group's latest operation: the directory's, or
/// the one kept here when identities stay on this host.
async fn current_rotation_keys(state: &AppState, group: &GroupDetail) -> ApiResult<Vec<String>> {
    let op = match state.config.plc_url == super::plc::LOCAL_PLC {
        true => group
            .plc_op
            .as_deref()
            .and_then(|op| serde_json::from_str::<Value>(op).ok())
            .unwrap_or_default(),
        false => super::plc::last_op(state, &group.record.did).await?,
    };
    Ok(op["rotationKeys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect())
}

/// Rotation keys, stewards' first, ahead of the host's.
async fn rotation_keys(state: &AppState, group: &GroupDetail) -> ApiResult<Vec<String>> {
    let mut keys = steward_keys(state, group).await?;
    keys.push(rotation_key(group)?.did_key());
    Ok(keys)
}

async fn add_recovery_key(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = steward(&state, &xrpc, &headers, str_field(&body, "group")?).await?;
    let did = &group.record.did;
    let key = str_field(&body, "key")?;
    check_did_key(key)?;
    let held = steward_keys(&state, &group).await?;
    if held.iter().any(|k| k == key) {
        return Err(ApiError::bad(
            "AlreadyAdded",
            format!("{key} is already a recovery key"),
        ));
    }
    if held.len() >= max_keys(&state) {
        return Err(ApiError::bad(
            "TooManyKeys",
            format!("a group holds at most {} recovery keys", max_keys(&state)),
        ));
    }
    let mut keys = held;
    keys.push(key.to_string());
    keys.push(rotation_key(&group)?.did_key());
    update_plc(&state, &group, |op| op["rotationKeys"] = json!(keys)).await?;
    let kept = state
        .lifecycle_store
        .add_recovery_key_detail(did, key, body["label"].as_str(), Some(&actor))
        .await;
    match kept {
        Ok(_) | Err(crate::error::GroupHostError::Conflict(_)) => {}
        Err(e) => return Err(e.into()),
    }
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
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = steward(&state, &xrpc, &headers, str_field(&body, "group")?).await?;
    let did = &group.record.did;
    let key = str_field(&body, "key")?;
    if key == rotation_key(&group)?.did_key() {
        return Err(ApiError::bad(
            "HostKey",
            "this host's own key cannot be removed",
        ));
    }
    let held = steward_keys(&state, &group).await?;
    if !held.iter().any(|k| k == key) {
        return Err(ApiError::bad(
            "UnknownKey",
            format!("{key} is not a recovery key"),
        ));
    }
    let mut keys: Vec<String> = held.into_iter().filter(|k| k != key).collect();
    keys.push(rotation_key(&group)?.did_key());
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
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GroupParams>,
) -> ApiResult<Json<Value>> {
    let (group, _) = steward(&state, &xrpc, &headers, &p.group).await?;
    let host = rotation_key(&group)?.did_key();
    let details = state
        .lifecycle_store
        .list_recovery_key_details(&group.record.did)
        .await?;
    let mut keys: Vec<Value> = steward_keys(&state, &group)
        .await?
        .into_iter()
        .map(|key| {
            let detail = details.iter().find(|d| d.key.key_did == key);
            let mut view = json!({ "key": key, "holder": "steward" });
            if let Some(d) = detail {
                view["addedBy"] = json!(d.added_by);
                view["addedAt"] = json!(d.key.added_at);
            }
            view
        })
        .collect();
    let host_holds = current_rotation_keys(&state, &group).await?.contains(&host);
    if host_holds {
        keys.push(json!({ "key": host, "holder": "host" }));
    }
    Ok(Json(json!({
        "keys": keys,
        "hostHolds": host_holds,
        "max": max_keys(&state),
    })))
}

/// The group's next operation, with the fields `changes` names replacing
/// the current ones, signed by the host's rotation key.
pub async fn signed_operation(
    state: &AppState,
    group: &GroupDetail,
    changes: &Value,
) -> ApiResult<Value> {
    let prev = super::plc::current_op(state, &group.record.did, group.plc_op.as_deref()).await?;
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
    Ok(super::plc::sign(op, &rotation_key(group)?)?)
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
    async fn listed_keys_are_the_directorys() {
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let h = harness_with(config("groups.test", &url));
        let did = create_group(&h.state, "riders").await;
        let outside = HostKey::generate().did_key();
        let mut op = plc.last(&did).unwrap();
        let host = op["rotationKeys"][0].clone();
        op["rotationKeys"] = json!([outside, host]);
        plc.ops.lock().unwrap().get_mut(&did).unwrap().push(op);
        let list = format!("/xrpc/org.atgrp.internal.listRecoveryKeys?group={did}");
        let (status, out) = send(&h.state, "GET", &list, Some(FOUNDER), None).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(
            out["keys"],
            json!([
                { "key": outside, "holder": "steward" },
                { "key": host, "holder": "host" },
            ])
        );
        assert_eq!(out["hostHolds"], true);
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
    async fn identity_signing_methods_are_not_served() {
        let h = harness();
        for nsid in ["requestPlcOperationSignature", "signPlcOperation"] {
            let (status, _) = send(
                &h.state,
                "POST",
                &format!("/xrpc/com.atproto.identity.{nsid}"),
                Some(FOUNDER),
                Some(json!({})),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{nsid}");
        }
    }

    #[test]
    fn max_keys_never_exceeds_plc() {
        let mut cfg = config("groups.test", "local");
        cfg.max_recovery_keys = 9;
        assert_eq!(max_keys(&harness_with(cfg).state), 4);
        let mut cfg = config("groups.test", "local");
        cfg.max_recovery_keys = 2;
        assert_eq!(max_keys(&harness_with(cfg).state), 2);
    }
}
