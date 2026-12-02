//! Making a group, viewing it, and switching it off, on, and away.

use super::identity::{check_new_address, domain_did, host_domain, name_taken, normalize_handle};
use super::repo::{initial_commit, next_rev, Write};
use super::{
    audit, group_detail, members_space, meta_space, plc, require, rotation_key, str_field,
    ApiError, ApiResult, HostKey, KemKey, NS,
};
use crate::auth::Xrpc;
use crate::error::GroupHostError;
use crate::policy::{GroupAction, PolicyDecision};
use crate::spaces;
use crate::state::AppState;
use crate::store::lifecycle::{
    GroupBootstrap, GroupDetail, GroupSpace, GroupStatus, MigrationJob, NewGroup, SpaceDetail,
};
use crate::store::membership::Member;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use rsky_space::SpaceId;
use serde::Deserialize;
use serde_json::{json, Value};

const MAX_DISPLAY_NAME: usize = 640;
const MAX_DESCRIPTION: usize = 20_000;
const DEACTIVATION_JOB: &str = "deactivation";
pub const MEMBER_ROLES: [&str; 2] = ["admin", "member"];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/xrpc/org.atgrp.internal.createGroup",
            post(create_group_handler),
        )
        .route("/xrpc/org.atgrp.internal.getGroup", get(get_group))
        .route("/xrpc/org.atgrp.internal.getStats", get(get_stats))
        .route("/xrpc/org.atgrp.internal.getLogs", get(get_logs))
        .route(
            "/xrpc/org.atgrp.internal.activateGroup",
            post(activate_group),
        )
        .route(
            "/xrpc/org.atgrp.internal.deactivateGroup",
            post(deactivate_group),
        )
        .route("/xrpc/org.atgrp.internal.deleteGroup", post(delete_group))
        .route(
            "/xrpc/org.atgrp.internal.putGroupDomain",
            post(put_group_domain),
        )
        .route(
            "/xrpc/org.atgrp.internal.deleteGroupDomain",
            post(delete_group_domain),
        )
}

pub fn meta_policy(public: bool) -> Value {
    let write = format!("space:{NS}.meta?collection={NS}.profile&collection={NS}.rule");
    let mut policy = json!({
        "$type": format!("{NS}.policy"),
        "grants": [
            { "role": "member", "read": true },
            { "role": "admin", "read": true, "scopes": [write] },
        ],
    });
    if public {
        policy["publicRead"] = json!(true);
    }
    policy
}

pub fn members_policy() -> Value {
    json!({
        "$type": format!("{NS}.policy"),
        "grants": [{ "role": "member", "read": true, "write": true }],
    })
}

fn default_labeler() -> Value {
    json!({
        "$type": format!("{NS}.labeler"),
        "policies": { "labelValues": ["!hide", "!takedown"] },
        "reasonTypes": ["spam", "violation", "misleading", "nsfw", "rude", "other", "appeal"],
        "subjectTypes": ["account", "record"],
    })
}

fn space_detail(did: &str, space_type: &str, policy: &Value, at: &str) -> SpaceDetail {
    SpaceDetail {
        space: GroupSpace {
            group_did: did.to_string(),
            space_type: space_type.to_string(),
            skey: "self".into(),
            created_at: at.to_string(),
        },
        managing_app_did: None,
        policy_json: policy.to_string(),
        rev: None,
        head_hash: None,
    }
}

/// What a group starts with, as its founders asked for it.
pub struct Founding {
    pub display_name: String,
    pub description: Option<String>,
    pub join_policy: String,
    pub public: bool,
    pub stewards: Vec<String>,
}

impl Founding {
    pub fn from_body(body: &Value, founder: &str) -> ApiResult<Self> {
        let display_name = str_field(body, "displayName")?.to_string();
        if display_name.len() > MAX_DISPLAY_NAME {
            return Err(ApiError::bad("InvalidRequest", "displayName is too long"));
        }
        let description = body["description"].as_str().map(str::to_string);
        if description
            .as_ref()
            .is_some_and(|d| d.len() > MAX_DESCRIPTION)
        {
            return Err(ApiError::bad("InvalidRequest", "description is too long"));
        }
        let join_policy = body["joinPolicy"]
            .as_str()
            .unwrap_or("approval")
            .to_string();
        if !["open", "approval", "invite"].contains(&join_policy.as_str()) {
            return Err(ApiError::bad(
                "InvalidRequest",
                format!("unknown joinPolicy {join_policy}"),
            ));
        }
        let mut stewards = vec![founder.to_string()];
        for s in body["stewards"].as_array().into_iter().flatten() {
            let did = s.as_str().or_else(|| s["did"].as_str()).unwrap_or_default();
            if !did.starts_with("did:") {
                return Err(ApiError::bad("InvalidRequest", "a steward is not a DID"));
            }
            if !stewards.iter().any(|d| d == did) {
                stewards.push(did.to_string());
            }
        }
        Ok(Self {
            display_name,
            description,
            join_policy,
            public: body["metaPublicRead"].as_bool().unwrap_or(true),
            stewards,
        })
    }
}

/// The spaces and records a new group holds from its first day.
pub async fn founding_state(
    did: &str,
    key: &HostKey,
    f: &Founding,
) -> ApiResult<(Vec<SpaceDetail>, Vec<crate::store::lifecycle::RepoCommit>)> {
    let at = rsky_common::now();
    let rev = next_rev(None)?;
    let c = |name: &str| format!("{NS}.{name}");
    let mut profile = json!({
        "$type": c("profile"),
        "displayName": f.display_name,
        "joinPolicy": f.join_policy,
        "createdAt": at,
    });
    if let Some(d) = &f.description {
        profile["description"] = json!(d);
    }
    let meta = SpaceId::new(did, c("meta"), "self");
    let members = SpaceId::new(did, c("members"), "self");
    let meta_writes = vec![
        (c("profile"), "self".to_string(), Some(profile)),
        (c("labeler"), "self".to_string(), Some(default_labeler())),
    ];
    let mut member_writes = vec![
        (
            c("role"),
            "admin".to_string(),
            Some(json!({
                "$type": c("role"),
                "displayName": "Admin",
                "description": "Runs the group.",
                "scopes": crate::store::membership::ADMIN_SCOPES,
                "assignable": [crate::policy::EVERY_ROLE],
                "createdAt": at,
            })),
        ),
        (
            c("role"),
            "member".to_string(),
            Some(
                json!({ "$type": c("role"), "displayName": "Member", "default": true, "createdAt": at }),
            ),
        ),
    ];
    for steward in &f.stewards {
        member_writes.push((
            c("membership"),
            super::did_rkey(steward),
            Some(json!({ "$type": c("membership"), "roles": MEMBER_ROLES, "createdAt": at })),
        ));
    }
    let (meta_commit, _) = spaces::repo::commit(did, &meta, key, &rev, &[], &meta_writes)?;
    let (members_commit, _) = spaces::repo::commit(did, &members, key, &rev, &[], &member_writes)?;
    let mut public_writes = Vec::new();
    if f.public {
        public_writes.push(Write::put(
            &c("declaration"),
            "self",
            json!({ "$type": c("declaration"), "meta": meta.uri(), "createdAt": at }),
        ));
    }
    let public = initial_commit(did, key, &rev, &public_writes).await?;
    let spaces = vec![
        space_detail(did, &c("meta"), &meta_policy(f.public), &at),
        space_detail(did, &c("members"), &members_policy(), &at),
    ];
    Ok((spaces, vec![public, meta_commit, members_commit]))
}

/// Gives `stewards` their roles where membership is kept; on a failure,
/// those already seated are unseated.
pub async fn seat_stewards(state: &AppState, group: &str, stewards: &[String]) -> ApiResult<()> {
    for (seated, steward) in stewards.iter().enumerate() {
        let member = Member {
            group_did: group.to_string(),
            actor_did: steward.clone(),
            roles: MEMBER_ROLES.map(str::to_string).to_vec(),
            joined_at: rsky_common::now(),
        };
        match state.membership_store.put_member(member).await {
            Ok(()) => {}
            Err(GroupHostError::NotImplemented(what)) => {
                tracing::warn!(group, what, "membership store cannot seat stewards yet");
                return Ok(());
            }
            Err(e) => {
                for done in &stewards[..seated] {
                    if let Err(undo) = state.membership_store.remove_member(group, done).await {
                        tracing::warn!(group, steward = %done, error = %undo, "could not unseat a steward");
                    }
                }
                return Err(e.into());
            }
        }
    }
    Ok(())
}

/// Tells the sync hook of commits already kept: a failure is logged, as
/// the commit stands either way.
pub async fn announce(state: &AppState, group: &str, space: &str, rev: &str) {
    if let Err(e) = state.sync_hook.on_space_commit(group, space, rev).await {
        tracing::warn!(group, space, rev, error = %e, "sync hook refused a committed space write");
    }
}

/// Ends a DID made here that never became a group.
pub async fn abandon_identity(state: &AppState, did: &str, op: &Value, key: &HostKey) {
    let ended = plc::tombstone(op).and_then(|t| plc::sign(t, key));
    let result = match ended {
        Ok(t) => plc::submit(state, did, &t).await,
        Err(e) => Err(e),
    };
    if let Err(e) = result {
        tracing::warn!(did, error = %e, "could not end the identity of a group half made");
    }
}

async fn create_group_handler(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let founder = xrpc.member(&state, &headers).await?;
    let made = found_group(&state, &founder, &body).await?;
    Ok(Json(
        json!({ "did": made.did, "meta": made.meta, "members": made.members }),
    ))
}

/// A group just founded: its DID and its meta and members spaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Founded {
    pub did: String,
    pub meta: String,
    pub members: String,
}

/// Founds the group a `createGroup` body describes, `founder` its first
/// admin: its identity, keys, and spaces all made, or none of them.
pub async fn found_group(state: &AppState, founder: &str, body: &Value) -> ApiResult<Founded> {
    let founder = founder.to_string();
    let handle = check_new_address(state, str_field(body, "handle")?)?;
    let founding = Founding::from_body(body, &founder)?;
    if name_taken(state, &handle).await? {
        return Err(ApiError::bad(
            "HandleNotAvailable",
            format!("{handle} is taken"),
        ));
    }
    let (signing, kem, rotation) = (HostKey::generate(), KemKey::generate(), HostKey::generate());
    let (signing_did, kem_did) = (signing.did_key(), kem.did_key());
    let identity = plc::Identity {
        rotation_keys: vec![rotation.did_key()],
        signing: &signing_did,
        kem: Some(&kem_did),
        handle: &handle,
        endpoint: &state.config.public_url,
    };
    let op = plc::sign(plc::unsigned_op(&identity, None), &rotation)?;
    let did = plc::did_for(&op)?;
    let (spaces, commits) = founding_state(&did, &signing, &founding).await?;

    plc::submit(state, &did, &op).await?;
    let bootstrap = GroupBootstrap {
        group: NewGroup {
            did: did.clone(),
            handle: handle.clone(),
            signing_key: signing.secret().to_vec(),
            created_by: founder.clone(),
        },
        address: Some(handle.clone()),
        status: GroupStatus::Active,
        kem_key: Some(kem.secret().to_vec()),
        rotation_key: Some(rotation.secret().to_vec()),
        plc_op: Some(op.to_string()),
        spaces,
        commits,
    };
    if let Err(e) = state.lifecycle_store.bootstrap_group(bootstrap).await {
        abandon_identity(state, &did, &op, &rotation).await;
        return Err(e.into());
    }
    if let Err(e) = seat_stewards(state, &did, &founding.stewards).await {
        if let Err(purge) = state.lifecycle_store.purge_group(&did).await {
            tracing::warn!(did, error = %purge, "could not undo a group half made");
        }
        abandon_identity(state, &did, &op, &rotation).await;
        return Err(e);
    }
    let (meta, members) = (meta_space(&did), members_space(&did));
    let rev = state
        .lifecycle_store
        .get_group_detail(&did)
        .await
        .ok()
        .flatten()
        .and_then(|g| g.rev)
        .unwrap_or_default();
    for space in [&meta, &members] {
        announce(state, &did, space, &rev).await;
    }
    audit(
        state,
        &did,
        Some(&founder),
        "createGroup",
        json!({ "handle": handle }),
    )
    .await;
    tracing::info!(did, handle, founder, "group created");
    Ok(Founded { did, meta, members })
}

/// Undoes a group [`found_group`] made: its state is purged and its
/// identity ended.
pub async fn unfound_group(state: &AppState, did: &str) -> ApiResult<()> {
    let detail = group_detail(state, did).await?;
    state.lifecycle_store.purge_group(did).await?;
    let op = detail
        .plc_op
        .as_deref()
        .and_then(|op| serde_json::from_str::<Value>(op).ok());
    if let (Some(op), Ok(rotation)) = (op, rotation_key(&detail)) {
        abandon_identity(state, did, &op, &rotation).await;
    }
    tracing::info!(did, "group undone");
    Ok(())
}

#[derive(Deserialize)]
struct GroupParams {
    group: String,
}

async fn profile(state: &AppState, did: &str) -> ApiResult<Value> {
    let record = state
        .lifecycle_store
        .get_record(
            did,
            &format!("{NS}.meta/self"),
            &format!("{NS}.profile"),
            "self",
        )
        .await?;
    Ok(record
        .and_then(|r| serde_json::from_str(&r.value_json).ok())
        .unwrap_or(Value::Null))
}

async fn get_group(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<GroupParams>,
) -> ApiResult<Json<Value>> {
    let group = group_detail(&state, &p.group).await?;
    let did = &group.record.did;
    let mut view = json!({ "did": did, "handle": group.record.handle });
    let Some(viewer) = xrpc.optional_member(&state, &headers).await? else {
        return Ok(Json(json!({ "group": view })));
    };
    let may_read = matches!(
        state.policy.can_read_as_group(did, &viewer).await,
        Ok(PolicyDecision::Allow)
    );
    if !may_read {
        return Ok(Json(json!({ "group": view })));
    }
    let profile = profile(&state, did).await?;
    let domains = state.lifecycle_store.list_domains(did).await?;
    view["address"] = json!(group.address);
    if let Some(d) = domains.first() {
        view["domain"] = json!(d.domain);
    }
    view["meta"] = json!(meta_space(did));
    view["members"] = json!(members_space(did));
    for field in ["displayName", "description", "joinPolicy"] {
        if let Some(v) = profile.get(field) {
            view[field] = v.clone();
        }
    }
    view["status"] = json!(group.record.status.as_str());
    view["createdAt"] = json!(group.record.created_at);
    let spaces: Vec<Value> = state
        .lifecycle_store
        .list_space_details(did)
        .await?
        .into_iter()
        .map(|s| {
            let id = SpaceId::new(did.as_str(), s.space.space_type, s.space.skey);
            json!({
                "uri": id.uri(),
                "policy": serde_json::from_str::<Value>(&s.policy_json).unwrap_or(Value::Null),
                "rev": s.rev,
            })
        })
        .collect();
    let meta_records = state
        .lifecycle_store
        .all_records(did, &format!("{NS}.meta/self"))
        .await?;
    let mut rules: Vec<Value> = meta_records
        .iter()
        .filter(|r| r.collection == format!("{NS}.rule"))
        .filter_map(|r| {
            let mut val = serde_json::from_str::<Value>(&r.value_json).ok()?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("key".into(), json!(r.rkey));
            }
            Some(val)
        })
        .collect();
    rules.sort_by_key(|r| r["order"].as_i64().unwrap_or(i64::MAX));
    view["rules"] = json!(rules);
    let labels = meta_records
        .iter()
        .find(|r| r.collection == format!("{NS}.labeler") && r.rkey == "self")
        .and_then(|r| serde_json::from_str::<Value>(&r.value_json).ok())
        .and_then(|v| v.pointer("/policies/labelValueDefinitions").cloned())
        .filter(Value::is_array)
        .unwrap_or_else(|| json!([]));
    view["labels"] = labels;

    let member_records = state
        .lifecycle_store
        .all_records(did, &format!("{NS}.members/self"))
        .await?;
    let mut roles: Vec<Value> = member_records
        .iter()
        .filter(|r| r.collection == format!("{NS}.role"))
        .filter_map(|r| {
            let val = serde_json::from_str::<Value>(&r.value_json).ok()?;
            let mut role = json!({ "key": r.rkey });
            for (from, to) in [
                ("displayName", "name"),
                ("description", "description"),
                ("bot", "bot"),
                ("default", "default"),
            ] {
                if let Some(v) = val.get(from) {
                    role[to] = v.clone();
                }
            }
            Some(role)
        })
        .collect();
    roles.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));

    let member_count = member_records
        .iter()
        .filter(|r| r.collection == format!("{NS}.membership"))
        .count();
    view["memberCount"] = json!(member_count);

    let grants = state.membership_store.grants(did).await.unwrap_or_default();
    let viewer_roles = state
        .membership_store
        .get_member(did, &viewer)
        .await
        .ok()
        .flatten()
        .map(|m| m.roles)
        .unwrap_or_default();
    let viewer_actions: Vec<&str> = crate::policy::actions_for(&grants, &viewer_roles)
        .into_iter()
        .collect();
    view["viewer"] = json!({
        "member": !viewer_roles.is_empty(),
        "roles": viewer_roles.iter().map(|r| json!({ "role": r })).collect::<Vec<_>>(),
        "actions": viewer_actions,
    });
    let bindings: Vec<Value> = grants
        .iter()
        .map(|g| {
            let one = std::slice::from_ref(&g.role);
            let acts: Vec<&str> = crate::policy::actions_for(&grants, one)
                .into_iter()
                .collect();
            json!({
                "role": g.role,
                "actions": acts,
                "assignable": g.assignable.iter().map(|r| json!({ "role": r })).collect::<Vec<_>>(),
                "scopes": g.scopes.iter().map(|s| json!({
                    "scope": s,
                    "actions": crate::policy::actions_of(std::slice::from_ref(s)).into_iter().collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();

    Ok(Json(json!({
        "group": view,
        "roles": roles,
        "bindings": bindings,
        "spaces": spaces,
    })))
}

#[derive(Deserialize)]
struct StatsParams {
    days: Option<u32>,
}

async fn get_stats(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<StatsParams>,
) -> ApiResult<Json<Value>> {
    xrpc.member(&state, &headers).await?;
    let days = p.days.unwrap_or(7).clamp(1, 400);
    let held = state.lifecycle_store.host_counts().await?;
    let today = chrono::Utc::now().date_naive();
    let days: Vec<Value> = (0..days)
        .rev()
        .map(|back| {
            let day = today - chrono::Duration::days(i64::from(back));
            json!({ "day": day.to_string(), "requests": 0, "refused": 0, "failed": 0, "slow": 0 })
        })
        .collect();
    Ok(Json(json!({
        "host": {
            "groups": held.groups,
            "deactivated": held.deactivated,
            "spaces": held.spaces,
            "blobBytes": held.blob_bytes,
        },
        "days": days,
        "routes": [],
        "tools": [],
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogsParams {
    trace: Option<String>,
    message: Option<String>,
    level: Option<String>,
    min_ms: Option<u64>,
    limit: Option<usize>,
}

const LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

/// The host's own lines, for the accounts it names as its operators: its
/// service identity. Lines are its audit log, each at `info` and timed at
/// nothing, so a request for a trace or a duration finds none.
async fn get_logs(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Query(p): Query<LogsParams>,
) -> ApiResult<Json<Value>> {
    let actor = xrpc.member(&state, &headers).await?;
    if actor != state.config.service_did {
        return Err(GroupHostError::Forbidden(
            "only this host's operators may read its logs".into(),
        )
        .into());
    }
    let level = p.level.as_deref().unwrap_or("trace");
    let rank = LEVELS
        .iter()
        .position(|l| *l == level)
        .ok_or_else(|| ApiError::bad("InvalidRequest", format!("unknown level {level}")))?;
    if p.trace.as_ref().is_some_and(|t| t.len() > 64)
        || p.message.as_ref().is_some_and(|m| m.len() > 200)
    {
        return Err(ApiError::bad(
            "InvalidRequest",
            "trace or message is too long",
        ));
    }
    let info = LEVELS.iter().position(|l| *l == "info").unwrap_or_default();
    let limit = p
        .limit
        .unwrap_or(if p.trace.is_some() { 500 } else { 100 })
        .clamp(1, 500);
    if p.trace.is_some() || p.min_ms.unwrap_or(0) > 0 || rank > info {
        return Ok(Json(json!({ "lines": [] })));
    }
    let entries = state.lifecycle_store.list_audit(None, 1000).await?;
    let mut lines: Vec<Value> = entries
        .into_iter()
        .filter(|e| p.message.as_ref().is_none_or(|m| *m == e.action))
        .map(|e| {
            json!({ "line": {
                "timestamp": e.created_at,
                "level": "info",
                "message": e.action,
                "fields": {
                    "group": e.group_did,
                    "actor": e.actor_did,
                    "detail": serde_json::from_str::<Value>(&e.detail_json).unwrap_or(Value::Null),
                },
            }})
        })
        .collect();
    let skip = lines.len().saturating_sub(limit);
    lines.drain(..skip);
    Ok(Json(json!({ "lines": lines })))
}

async fn asked(
    state: &AppState,
    xrpc: &Xrpc,
    headers: &HeaderMap,
    body: &Value,
) -> ApiResult<(GroupDetail, String)> {
    let actor = xrpc.member(state, headers).await?;
    let group = group_detail(state, str_field(body, "group")?).await?;
    Ok((group, actor))
}

/// Whether `actor` may switch the group on, off, or delete it: by the
/// policy while it is on, by having switched it off while it is off.
async fn steward(state: &AppState, group: &str, actor: &str) -> ApiResult<()> {
    let off = state
        .lifecycle_store
        .find_job(DEACTIVATION_JOB, group)
        .await?;
    if let Some(job) = off {
        let detail: Value = serde_json::from_str(&job.detail_json).unwrap_or_default();
        let held = detail["stewards"]
            .as_array()
            .is_some_and(|s| s.iter().any(|d| d.as_str() == Some(actor)));
        if held {
            return Ok(());
        }
    }
    let allowed = state
        .policy
        .can_perform_action(group, actor, &GroupAction::ManageLifecycle)
        .await;
    match allowed {
        Ok(PolicyDecision::Allow) => Ok(()),
        Ok(PolicyDecision::Deny { reason }) => Err(GroupHostError::Forbidden(reason).into()),
        Err(GroupHostError::GroupDeactivated(_)) => {
            Err(GroupHostError::Forbidden("only a steward who switched it off".into()).into())
        }
        Err(e) => Err(e.into()),
    }
}

async fn deactivate_group(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = asked(&state, &xrpc, &headers, &body).await?;
    let did = &group.record.did;
    if group.record.status != GroupStatus::Active {
        return Err(ApiError::bad(
            "AlreadyDeactivated",
            "the group is switched off already",
        ));
    }
    steward(&state, did, &actor).await?;
    let now = rsky_common::now();
    state
        .lifecycle_store
        .put_job(MigrationJob {
            id: format!("{DEACTIVATION_JOB}:{did}"),
            kind: DEACTIVATION_JOB.into(),
            group_did: did.clone(),
            actor_did: Some(actor.clone()),
            state: "off".into(),
            token: None,
            detail_json: json!({ "stewards": [actor] }).to_string(),
            expires_at: None,
            created_at: now.clone(),
            updated_at: now,
        })
        .await?;
    state
        .lifecycle_store
        .set_status(did, GroupStatus::Deactivated)
        .await?;
    audit(&state, did, Some(&actor), "deactivateGroup", json!({})).await;
    Ok(Json(json!({})))
}

async fn activate_group(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = asked(&state, &xrpc, &headers, &body).await?;
    let did = &group.record.did;
    if group.record.status != GroupStatus::Deactivated {
        return Err(ApiError::bad("NotDeactivated", "the group is switched on"));
    }
    steward(&state, did, &actor).await?;
    state
        .lifecycle_store
        .set_status(did, GroupStatus::Active)
        .await?;
    state
        .lifecycle_store
        .delete_job(&format!("{DEACTIVATION_JOB}:{did}"))
        .await?;
    audit(&state, did, Some(&actor), "activateGroup", json!({})).await;
    Ok(Json(json!({})))
}

async fn delete_group(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = asked(&state, &xrpc, &headers, &body).await?;
    let did = &group.record.did;
    steward(&state, did, &actor).await?;
    let recoverable = !state
        .lifecycle_store
        .list_recovery_keys(did)
        .await?
        .is_empty();
    let mut tombstoned = false;
    let last_op = group
        .plc_op
        .as_deref()
        .and_then(|op| serde_json::from_str::<Value>(op).ok());
    if let (false, Some(op), None) = (recoverable, last_op, &group.moved_to) {
        let key = super::rotation_key(&group)?;
        let ended = plc::sign(plc::tombstone(&op)?, &key)?;
        plc::submit(&state, did, &ended).await?;
        tombstoned = true;
    }
    state.lifecycle_store.purge_group(did).await?;
    audit(
        &state,
        did,
        Some(&actor),
        "deleteGroup",
        json!({ "tombstoned": tombstoned }),
    )
    .await;
    tracing::info!(did, actor, tombstoned, "group deleted");
    Ok(Json(json!({ "tombstoned": tombstoned })))
}

async fn put_group_domain(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = asked(&state, &xrpc, &headers, &body).await?;
    let did = &group.record.did;
    require(&state, did, &actor, GroupAction::ManageSettings).await?;
    let domain = normalize_handle(&group.record.handle)?;
    if host_domain(&state, &domain).is_some() || Some(&domain) == group.address.as_ref() {
        return Err(ApiError::bad(
            "NoOwnDomain",
            "the group's handle is its address here",
        ));
    }
    if domain_did(&state, &domain).await.as_deref() != Some(did.as_str()) {
        return Err(ApiError::bad(
            "NotReaching",
            format!("{domain} does not answer as this host for the group"),
        ));
    }
    state.lifecycle_store.put_domain(did, &domain, true).await?;
    audit(
        &state,
        did,
        Some(&actor),
        "putGroupDomain",
        json!({ "domain": domain }),
    )
    .await;
    Ok(Json(json!({ "domain": domain })))
}

async fn delete_group_domain(
    State(state): State<AppState>,
    xrpc: Xrpc,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let (group, actor) = asked(&state, &xrpc, &headers, &body).await?;
    let did = &group.record.did;
    require(&state, did, &actor, GroupAction::ManageSettings).await?;
    state.lifecycle_store.delete_domains(did).await?;
    audit(&state, did, Some(&actor), "deleteGroupDomain", json!({})).await;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn create_group_registers_with_plc_and_bootstraps() {
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let h = harness_with(config("groups.test", &url));
        let (status, body) = send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.createGroup",
            Some(FOUNDER),
            Some(json!({
                "handle": "Riders.groups.test",
                "displayName": "Riders",
                "description": "We ride.",
                "joinPolicy": "open",
                "stewards": [{ "did": "did:plc:steward" }, "did:plc:steward", FOUNDER],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let did = body["did"].as_str().unwrap();
        assert_eq!(body["meta"], json!(meta_space(did)));
        let op = plc.last(did).unwrap();
        assert_eq!(op["alsoKnownAs"], json!(["at://riders.groups.test"]));
        assert_eq!(plc::did_for(&op).unwrap(), did);
        let detail = h
            .state
            .lifecycle_store
            .get_group_detail(did)
            .await
            .unwrap()
            .unwrap();
        let signing = HostKey::from_bytes(&detail.signing_key).unwrap().did_key();
        let rotation = HostKey::from_bytes(detail.rotation_key.as_deref().unwrap())
            .unwrap()
            .did_key();
        assert_ne!(signing, rotation);
        assert_eq!(op["rotationKeys"], json!([rotation]));
        assert!(plc::verify(&op, &rotation));
        assert!(!plc::verify(&op, &signing));
        let kem = op["verificationMethods"]["atproto_kem"].as_str().unwrap();
        let parsed = rsky_crypto::did::parse_did_key(&kem.to_string()).unwrap();
        assert_eq!(parsed.jwt_alg, rsky_crypto::constants::P256_JWT_ALG);
        let stored_kem = KemKey::from_bytes(detail.kem_key.as_deref().unwrap()).unwrap();
        assert_eq!(stored_kem.did_key(), kem);
        assert_eq!(detail.address.as_deref(), Some("riders.groups.test"));
        let members = h
            .state
            .lifecycle_store
            .all_records(did, "org.atgrp.members/self")
            .await
            .unwrap();
        assert_eq!(members.len(), 4);
        assert!(h
            .state
            .lifecycle_store
            .get_record(did, "", "org.atgrp.declaration", "self")
            .await
            .unwrap()
            .is_some());
        assert_eq!(h.hook.0.lock().unwrap().len(), 2);

        let (status, body) = send(
            &h.state,
            "GET",
            &format!("/xrpc/org.atgrp.internal.getGroup?group={did}"),
            Some(FOUNDER),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["group"]["displayName"], "Riders");
        assert_eq!(body["group"]["joinPolicy"], "open");
        assert_eq!(body["spaces"].as_array().unwrap().len(), 2);
        let (_, body) = send(
            &h.state,
            "GET",
            &format!("/xrpc/org.atgrp.internal.getGroup?group={did}"),
            None,
            None,
        )
        .await;
        assert_eq!(
            body,
            json!({ "group": { "did": did, "handle": "riders.groups.test" } })
        );
        let (_, body) = send(
            &h.state,
            "GET",
            &format!("/xrpc/org.atgrp.internal.getGroup?group={did}"),
            Some(STRANGER),
            None,
        )
        .await;
        assert!(body.get("spaces").is_none());
        let (status, body) = send(
            &h.state,
            "GET",
            "/xrpc/org.atgrp.internal.getGroup?group=did:plc:none",
            None,
            None,
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("GroupNotFound"))
        );
    }

    #[tokio::test]
    async fn create_group_rolls_back_when_plc_refuses() {
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let h = harness_with(config("groups.test", &url));
        plc.set_fail(true);
        let (status, body) = send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.createGroup",
            Some(FOUNDER),
            Some(json!({ "handle": "riders.groups.test", "displayName": "Riders" })),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("InvalidOperation"))
        );
        assert!(h
            .state
            .lifecycle_store
            .get_group_by_handle("riders.groups.test")
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            h.state.lifecycle_store.host_counts().await.unwrap().spaces,
            0
        );
        plc.set_fail(false);
        create_group(&h.state, "riders").await;
    }

    #[tokio::test]
    async fn create_group_rolls_back_when_storage_fails() {
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let h = harness_with(config("groups.test", &url));
        let did = create_group(&h.state, "riders").await;
        h.state
            .lifecycle_store
            .update_handle(&did, "riders.org")
            .await
            .unwrap();
        // The address is still kept, so storage refuses the second group.
        let detail = h
            .state
            .lifecycle_store
            .get_group_detail(&did)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(detail.address.as_deref(), Some("riders.groups.test"));
        let store = &h.state.lifecycle_store;
        let before = plc.ops.lock().unwrap().len();
        let mut b = GroupBootstrap {
            group: NewGroup {
                did: "did:plc:x".into(),
                handle: "riders.groups.test".into(),
                signing_key: vec![1; 32],
                created_by: FOUNDER.into(),
            },
            address: None,
            status: GroupStatus::Active,
            kem_key: None,
            rotation_key: None,
            plc_op: None,
            spaces: vec![],
            commits: vec![],
        };
        assert!(store.bootstrap_group(b.clone()).await.is_err());
        b.group.handle = "fresh.groups.test".into();
        b.address = Some("riders.groups.test".into());
        assert!(store.bootstrap_group(b).await.is_err());
        let key = HostKey::generate();
        let op = plc::sign(json!({ "type": "plc_operation", "prev": null }), &key).unwrap();
        abandon_identity(&h.state, "did:plc:x", &op, &key).await;
        assert_eq!(plc.ops.lock().unwrap().len(), before + 1);
        assert_eq!(plc.last("did:plc:x").unwrap()["type"], "plc_tombstone");
    }

    #[tokio::test]
    async fn create_group_handler_rolls_back_when_storage_fails() {
        use crate::store::SqliteStores;
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let stores = SqliteStores::open_in_memory().unwrap();
        stores
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER refuse_spaces BEFORE INSERT ON group_spaces \
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
        let state = crate::test_util::with_test_identity(AppState::with_components(
            config("groups.test", &url),
            stores.into(),
            std::sync::Arc::new(TestPolicy),
            std::sync::Arc::new(RecordingHook::default()),
        ));
        let (status, body) = send(
            &state,
            "POST",
            "/xrpc/org.atgrp.internal.createGroup",
            Some(FOUNDER),
            Some(json!({ "handle": "riders.groups.test", "displayName": "Riders" })),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(state
            .lifecycle_store
            .get_group_by_handle("riders.groups.test")
            .await
            .unwrap()
            .is_none());
        let ops = plc.ops.lock().unwrap();
        assert_eq!(ops.len(), 1);
        let history = ops.values().next().unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0]["type"], "plc_operation");
        assert_eq!(history[1]["type"], "plc_tombstone");
        let rotation = history[0]["rotationKeys"][0].as_str().unwrap();
        assert!(plc::verify(&history[1], rotation));
    }

    #[tokio::test]
    async fn create_group_validates_input() {
        let h = harness();
        create_group(&h.state, "riders").await;
        let uri = "/xrpc/org.atgrp.internal.createGroup";
        let cases = [
            (
                json!({ "handle": "riders.groups.test", "displayName": "R" }),
                "HandleNotAvailable",
            ),
            (
                json!({ "handle": "a.b.groups.test", "displayName": "R" }),
                "InvalidHandle",
            ),
            (json!({ "handle": "x.groups.test" }), "InvalidRequest"),
            (
                json!({ "handle": "x.groups.test", "displayName": "x".repeat(641) }),
                "InvalidRequest",
            ),
            (
                json!({ "handle": "x.groups.test", "displayName": "R", "description": "x".repeat(20_001) }),
                "InvalidRequest",
            ),
            (
                json!({ "handle": "x.groups.test", "displayName": "R", "joinPolicy": "nope" }),
                "InvalidRequest",
            ),
            (
                json!({ "handle": "x.groups.test", "displayName": "R", "stewards": ["nope"] }),
                "InvalidRequest",
            ),
        ];
        for (body, code) in cases {
            let (status, out) =
                send(&h.state, "POST", uri, Some(FOUNDER), Some(body.clone())).await;
            assert_eq!(
                (status, out["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some(code)),
                "{body}"
            );
        }
        let (status, _) = send(&h.state, "POST", uri, None, Some(json!({}))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn deactivate_activate_delete() {
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let h = harness_with(config("groups.test", &url));
        let did = create_group(&h.state, "riders").await;
        let body = Some(json!({ "group": did }));
        let call = |m: &'static str, who: &'static str| {
            let (state, body) = (h.state.clone(), body.clone());
            async move {
                send(
                    &state,
                    "POST",
                    &format!("/xrpc/org.atgrp.internal.{m}"),
                    Some(who),
                    body,
                )
                .await
            }
        };
        assert_eq!(
            call("activateGroup", FOUNDER).await.1["error"],
            "NotDeactivated"
        );
        assert_eq!(
            call("deactivateGroup", STRANGER).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(call("deactivateGroup", FOUNDER).await.0, StatusCode::OK);
        assert_eq!(
            call("deactivateGroup", FOUNDER).await.1["error"],
            "AlreadyDeactivated"
        );
        let (status, out) = send(
            &h.state,
            "GET",
            &format!("/xrpc/com.atproto.sync.getLatestCommit?did={did}"),
            None,
            None,
        )
        .await;
        assert_eq!(
            (status, out["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("RepoDeactivated"))
        );
        assert_eq!(
            call("activateGroup", STRANGER).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(call("activateGroup", FOUNDER).await.0, StatusCode::OK);
        let (status, _) = send(
            &h.state,
            "GET",
            &format!("/xrpc/com.atproto.sync.getLatestCommit?did={did}"),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let operator = h.state.config.service_did.clone();
        let logs = |q: &str| format!("/xrpc/org.atgrp.internal.getLogs{q}");
        let (status, out) = send(&h.state, "GET", &logs(""), Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK);
        let actions: Vec<&str> = out["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["line"]["message"].as_str().unwrap())
            .collect();
        assert_eq!(
            actions,
            vec!["createGroup", "deactivateGroup", "activateGroup"]
        );
        let (_, out) = send(
            &h.state,
            "GET",
            &logs("?message=deactivateGroup&level=info"),
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(out["lines"].as_array().unwrap().len(), 1);
        assert_eq!(out["lines"][0]["line"]["fields"]["group"], json!(did));
        let (_, out) = send(&h.state, "GET", &logs("?limit=1"), Some(&operator), None).await;
        assert_eq!(out["lines"][0]["line"]["message"], "activateGroup");
        for q in ["?level=warn", "?minMs=5", "?trace=abc"] {
            let (status, out) = send(&h.state, "GET", &logs(q), Some(&operator), None).await;
            assert_eq!(
                (status, out["lines"].clone()),
                (StatusCode::OK, json!([])),
                "{q}"
            );
        }
        assert_eq!(
            send(&h.state, "GET", &logs("?level=loud"), Some(&operator), None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        let long = format!("?trace={}", "x".repeat(65));
        assert_eq!(
            send(&h.state, "GET", &logs(&long), Some(&operator), None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            send(&h.state, "GET", &logs(""), Some(FOUNDER), None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&h.state, "GET", &logs(""), None, None).await.0,
            StatusCode::UNAUTHORIZED
        );

        let (status, out) = send(
            &h.state,
            "GET",
            "/xrpc/org.atgrp.internal.getStats?days=3",
            Some(FOUNDER),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(out["host"]["groups"], 1);
        assert_eq!(out["host"]["spaces"], 2);
        assert_eq!(out["days"].as_array().unwrap().len(), 3);
        assert_eq!(
            send(
                &h.state,
                "GET",
                "/xrpc/org.atgrp.internal.getStats",
                None,
                None
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );

        assert_eq!(call("deleteGroup", STRANGER).await.0, StatusCode::FORBIDDEN);
        let (status, out) = call("deleteGroup", FOUNDER).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(out["tombstoned"], true);
        assert_eq!(plc.last(&did).unwrap()["type"], "plc_tombstone");
        assert_eq!(
            call("deleteGroup", FOUNDER).await.1["error"],
            "GroupNotFound"
        );
    }

    #[tokio::test]
    async fn delete_keeps_the_did_for_recovery_key_holders() {
        let h = harness();
        let did = create_group(&h.state, "riders").await;
        h.state
            .lifecycle_store
            .add_recovery_key(&did, "did:key:zabc")
            .await
            .unwrap();
        let (_, out) = send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.deactivateGroup",
            Some(FOUNDER),
            Some(json!({ "group": did })),
        )
        .await;
        assert_eq!(out, json!({}));
        let (status, out) = send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.deleteGroup",
            Some(FOUNDER),
            Some(json!({ "group": did })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(out["tombstoned"], false);
    }

    #[tokio::test]
    async fn custom_domains() {
        let mut cfg = config("groups.test", "local");
        cfg.public_url = "http://groups.test".into();
        let h = harness_with(cfg);
        let did = create_group(&h.state, "riders").await;
        let put = "/xrpc/org.atgrp.internal.putGroupDomain";
        let body = Some(json!({ "group": did }));
        let (_, out) = send(&h.state, "POST", put, Some(FOUNDER), body.clone()).await;
        assert_eq!(out["error"], "NoOwnDomain");
        h.state
            .lifecycle_store
            .update_handle(&did, "riders-domain.org")
            .await
            .unwrap();
        let (_, out) = send(&h.state, "POST", put, Some(FOUNDER), body.clone()).await;
        assert_eq!(out["error"], "NotReaching");
        let did_text = did.clone();
        let app = Router::new().route(
            "/.well-known/atproto-did",
            get(move || {
                let d = did_text.clone();
                async move { d }
            }),
        );
        let addr: std::net::SocketAddr = serve(app)
            .await
            .trim_start_matches("http://")
            .parse()
            .unwrap();
        super::super::outbound::serve_as("riders-domain.org", addr);
        let state = h.state.clone();
        let (status, out) = send(&state, "POST", put, Some(FOUNDER), body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{out}");
        assert_eq!(out["domain"], "riders-domain.org");
        let (_, out) = send(
            &state,
            "GET",
            &format!("/xrpc/org.atgrp.internal.getGroup?group={did}"),
            Some(FOUNDER),
            None,
        )
        .await;
        assert_eq!(out["group"]["domain"], "riders-domain.org");
        assert_eq!(
            send(&state, "POST", put, Some(STRANGER), body.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let del = "/xrpc/org.atgrp.internal.deleteGroupDomain";
        assert_eq!(
            send(&state, "POST", del, Some(STRANGER), body.clone())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&state, "POST", del, Some(FOUNDER), body.clone())
                .await
                .0,
            StatusCode::OK
        );
        assert!(state
            .lifecycle_store
            .list_domains(&did)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn seat_stewards_surfaces_store_failures() {
        use crate::store::testing::Faulty;
        use crate::store::MembershipStore;
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let mut h = harness_with(config("groups.test", &url));
        create_group(&h.state, "riders").await;
        let failing: Faulty<dyn MembershipStore> = Faulty::new(h.state.membership_store.clone())
            .failing("put_member")
            .failing("apply_member_writes");
        h.state.membership_store = std::sync::Arc::new(failing);
        let (status, _) = send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.createGroup",
            Some(FOUNDER),
            Some(json!({ "handle": "walkers.groups.test", "displayName": "W" })),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(h
            .state
            .lifecycle_store
            .get_group_by_handle("walkers.groups.test")
            .await
            .unwrap()
            .is_none());
        let ended = plc
            .ops
            .lock()
            .unwrap()
            .values()
            .filter(|ops| ops.last().unwrap()["type"] == "plc_tombstone")
            .count();
        assert_eq!(ended, 1);
    }
}
