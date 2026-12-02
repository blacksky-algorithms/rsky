use super::*;
use crate::lifecycle::testkit::*;
use axum::extract::Query as Q;
use axum::http::StatusCode;
use std::collections::HashMap;

const CODE: &str = "123456";

/// An account on a server elsewhere, published in the directory.
struct Remote {
    did: String,
    key: HostKey,
    genesis: Value,
}

fn publish(plc: &MockPlc, label: &str, pds: &str) -> Remote {
    let key = HostKey::generate();
    let kd = key.did_key();
    let handle = format!("{label}.pds.test");
    let id = plc::Identity {
        rotation_keys: vec![kd.clone()],
        signing: &kd,
        kem: None,
        handle: &handle,
        endpoint: pds,
    };
    let genesis = plc::sign(plc::unsigned_op(&id, None), &key).unwrap();
    let did = plc::did_for(&genesis).unwrap();
    plc.ops
        .lock()
        .unwrap()
        .insert(did.clone(), vec![genesis.clone()]);
    Remote { did, key, genesis }
}

fn blob_bytes() -> Vec<u8> {
    b"avatar".to_vec()
}

/// A server holding two records and a file for every account, and signing
/// the repointing operation for `remotes` given the right code.
async fn pds(remotes: std::sync::Arc<std::sync::Mutex<Vec<Remote>>>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route("/xrpc/com.atproto.repo.describeRepo", get(|| async { Json(json!({ "collections": ["app.bsky.actor.profile", "app.bsky.feed.post"] })) }))
        .route(
            "/xrpc/com.atproto.repo.listRecords",
            get(|Q(q): Q<HashMap<String, String>>| async move {
                let (repo, coll) = (&q["repo"], &q["collection"]);
                let value = if coll == "app.bsky.actor.profile" { json!({ "displayName": "Alice" }) } else { json!({ "text": "hello" }) };
                Json(json!({ "records": [{ "uri": format!("at://{repo}/{coll}/self"), "value": value }] }))
            }),
        )
        .route("/xrpc/com.atproto.sync.listBlobs", get(|| async { Json(json!({ "cids": [crate::lifecycle::raw_cid(&blob_bytes())] })) }))
        .route("/xrpc/com.atproto.sync.getBlob", get(|| async { ([(header::CONTENT_TYPE, "image/jpeg")], blob_bytes()) }))
        .route(
            "/xrpc/com.atproto.identity.requestPlcOperationSignature",
            post(|headers: HeaderMap| async move {
                session_did(&headers).map(|_| Json(json!({}))).ok_or(StatusCode::UNAUTHORIZED)
            }),
        )
        .route(
            "/xrpc/com.atproto.identity.signPlcOperation",
            post(move |headers: HeaderMap, Json(req): Json<Value>| {
                let remotes = remotes.clone();
                async move {
                    if req["token"] != CODE {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    let did = session_did(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
                    let remotes = remotes.lock().unwrap();
                    let r = remotes.iter().find(|r| r.did == did).ok_or(StatusCode::NOT_FOUND)?;
                    let op = plc::next_op(&r.genesis, |op| {
                        for f in ["rotationKeys", "alsoKnownAs", "verificationMethods", "services"] {
                            op[f] = req[f].clone();
                        }
                    })
                    .unwrap();
                    Ok(Json(json!({ "operation": plc::sign(op, &r.key).unwrap() })))
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

/// A session the mock account server issues for `did`.
fn session_for(did: &str) -> String {
    format!("session-{did}")
}

/// The account a session presented to the mock account server is for.
fn session_did(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    let did = auth.strip_prefix("Bearer session-")?;
    Some(did.to_string())
}

/// What a sign-in to the account's own server leaves for the move.
async fn sign_in(state: &AppState, did: &str) {
    put_move_session(state, did, &session_for(did))
        .await
        .unwrap();
}

async fn setup() -> (
    Harness,
    MockPlc,
    String,
    std::sync::Arc<std::sync::Mutex<Vec<Remote>>>,
) {
    let plc = MockPlc::default();
    let plc_url = plc.serve().await;
    let remotes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let pds_url = pds(remotes.clone()).await;
    let mut cfg = config("groups.test", &plc_url);
    cfg.public_url = "http://groups.test".into();
    (harness_with(cfg), plc, pds_url, remotes)
}

#[tokio::test]
async fn import_account_and_complete() {
    let (h, plc, pds_url, _) = setup().await;
    let alice = publish(&plc, "alice", &pds_url);
    let did = alice.did.clone();

    let (status, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/org.atgrp.internal.checkImport?did={did}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(
        (
            out["handle"].as_str(),
            out["address"].as_str(),
            out["keeps"].as_bool()
        ),
        (
            Some("alice.groups.test"),
            Some("alice.groups.test"),
            Some(false)
        )
    );
    assert_eq!(out["from"], "alice.pds.test");

    let import = "/xrpc/org.atgrp.internal.importAccount";
    let jwt =
        crate::lifecycle::service_jwt(&alice.key, &did, &h.state.config.service_did, IMPORT_LXM);
    let forged = crate::lifecycle::service_jwt(
        &HostKey::generate(),
        &did,
        &h.state.config.service_did,
        IMPORT_LXM,
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            import,
            Some(FOUNDER),
            Some(json!({ "serviceJwt": forged }))
        )
        .await
        .1["error"],
        "InvalidToken"
    );
    let (status, out) = send(
        &h.state,
        "POST",
        import,
        Some(FOUNDER),
        Some(json!({ "serviceJwt": jwt })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(
        (
            out["records"].as_u64(),
            out["blobs"].as_u64(),
            out["displayName"].as_str()
        ),
        (Some(2), Some(1), Some("Alice"))
    );
    let creds = out["recommendedCreds"].clone();
    assert_eq!(
        send(
            &h.state,
            "POST",
            import,
            Some(FOUNDER),
            Some(json!({ "serviceJwt": jwt }))
        )
        .await
        .1["error"],
        "AlreadyExists"
    );
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/org.atgrp.internal.checkImport?did={did}"),
        None,
        None,
    )
    .await;
    assert_eq!(out["refused"]["error"], "HandleNotAvailable");

    let part = |p: &str| format!("/xrpc/org.atgrp.internal.importAccountSpace?did={did}&part={p}");
    let meta = json!({ "spaceType": "org.atgrp.forum", "skey": "main", "policy": { "$type": "com.atproto.memberspace.policy" }, "records": [{ "collection": "org.atgrp.post", "rkey": "a", "value": { "text": "x" } }] });
    let (status, out) = send(&h.state, "POST", &part("meta"), Some(FOUNDER), Some(meta)).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let space = out["space"].as_str().unwrap().to_string();
    let repo = json!({ "space": space, "records": [{ "collection": "org.atgrp.post", "rkey": "b", "value": { "text": "y" } }] });
    assert_eq!(
        send(&h.state, "POST", &part("repo"), Some(FOUNDER), Some(repo))
            .await
            .1["records"],
        1
    );
    let foreign = json!({ "space": "at://did:plc:x/space/a.b.c/d", "records": [] });
    assert_eq!(
        send(
            &h.state,
            "POST",
            &part("repo"),
            Some(FOUNDER),
            Some(foreign)
        )
        .await
        .1["error"],
        "NotSpaceOwner"
    );
    let (status, out, _) = send_raw(
        &h.state,
        "POST",
        &format!("{}&space={space}", part("blob")),
        Some(FOUNDER),
        Some(("image/png", b"pic".to_vec())),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&out));
    let (status, _, _) = send_raw(
        &h.state,
        "POST",
        &part("blob"),
        Some(FOUNDER),
        Some(("image/png", b"pub".to_vec())),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        send(
            &h.state,
            "POST",
            &format!("{}&space=at://did:plc:x/space/a.b.c/d", part("blob")),
            Some(FOUNDER),
            Some(json!({}))
        )
        .await
        .1["error"],
        "NotSpaceOwner"
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            &part("nope"),
            Some(FOUNDER),
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            &part("meta"),
            Some(STRANGER),
            Some(json!({}))
        )
        .await
        .1["error"],
        "NotFound"
    );
    let (status, _, _) = send_raw(
        &h.state,
        "POST",
        &part("meta"),
        Some(FOUNDER),
        Some(("application/json", b"{".to_vec())),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let complete = "/xrpc/org.atgrp.internal.completeImport";
    let elsewhere = plc::sign(plc::next_op(&alice.genesis, |_| {}).unwrap(), &alice.key).unwrap();
    assert_eq!(
        send(
            &h.state,
            "POST",
            complete,
            Some(FOUNDER),
            Some(json!({ "did": did, "operation": elsewhere }))
        )
        .await
        .1["error"],
        "InvalidOperation"
    );
    let op = plc::next_op(&alice.genesis, |op| {
        for f in [
            "rotationKeys",
            "alsoKnownAs",
            "verificationMethods",
            "services",
        ] {
            op[f] = creds[f].clone();
        }
    })
    .unwrap();
    let op = plc::sign(op, &alice.key).unwrap();
    let (status, out) = send(
        &h.state,
        "POST",
        complete,
        Some(FOUNDER),
        Some(json!({ "did": did, "operation": op })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["meta"], json!(meta_space(&did)));
    assert_eq!(plc.last(&did).unwrap(), op);
    let (_, out) = send(
        &h.state,
        "GET",
        &format!(
            "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=self"
        ),
        None,
        None,
    )
    .await;
    assert_eq!(out["value"]["text"], "hello");
    assert_eq!(
        send(
            &h.state,
            "POST",
            complete,
            Some(FOUNDER),
            Some(json!({ "did": did, "operation": op }))
        )
        .await
        .1["error"],
        "NotFound"
    );
}

#[tokio::test]
async fn account_move_start_cancel_finish() {
    let (h, plc, pds_url, remotes) = setup().await;
    let bob = publish(&plc, "bob", &pds_url);
    let did = bob.did.clone();
    remotes.lock().unwrap().push(bob);
    let me = Some(did.as_str());
    let get = "/xrpc/org.atgrp.internal.getAccountMove";
    let (status, out) = send(&h.state, "GET", get, me, None).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(
        (out["started"].as_bool(), out["pds"].as_str()),
        (Some(false), Some(pds_url.as_str()))
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.finishAccountMove",
            me,
            Some(json!({ "code": CODE }))
        )
        .await
        .1["error"],
        "NotStarted"
    );

    let start = "/xrpc/org.atgrp.internal.startAccountMove";
    let (_, out) = send(&h.state, "POST", start, me, Some(json!({}))).await;
    assert_eq!(out["error"], "SignInAgain");
    sign_in(&h.state, &did).await;
    let (status, out) = send(
        &h.state,
        "POST",
        start,
        me,
        Some(json!({ "address": "robert" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["address"], "robert.groups.test");
    assert_eq!(
        send(&h.state, "GET", get, me, None).await.1["started"],
        true
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.cancelAccountMove",
            me,
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&h.state, "GET", get, me, None).await.1["started"],
        false
    );
    assert!(h
        .state
        .lifecycle_store
        .get_group(&did)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        send(
            &h.state,
            "POST",
            "/xrpc/org.atgrp.internal.cancelAccountMove",
            me,
            Some(json!({}))
        )
        .await
        .0,
        StatusCode::OK
    );

    sign_in(&h.state, &did).await;
    let (status, out) = send(&h.state, "POST", start, me, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let finish = "/xrpc/org.atgrp.internal.finishAccountMove";
    let (status, out) = send(
        &h.state,
        "POST",
        finish,
        me,
        Some(json!({ "code": "wrong" })),
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("UpstreamFailure"))
    );
    let (status, out) = send(&h.state, "POST", finish, me, Some(json!({ "code": CODE }))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["handle"], "bob.groups.test");
    let group = h
        .state
        .lifecycle_store
        .get_group(&did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(group.status, GroupStatus::Active);
    assert_eq!(
        plc.last(&did).unwrap()["services"]["atproto_pds"]["endpoint"],
        "http://groups.test"
    );
    let (_, out) = send(&h.state, "POST", finish, me, Some(json!({ "code": CODE }))).await;
    assert_eq!(out["error"], "NotStarted");
    assert_eq!(
        move_session(&h.state, &did).await.unwrap_err().code,
        "SignInAgain"
    );
}

#[tokio::test]
async fn unreachable_servers_are_upstream_failures() {
    let (h, plc, _, _) = setup().await;
    let carol = publish(&plc, "carol", "http://127.0.0.1:1");
    sign_in(&h.state, &carol.did).await;
    let (status, out) = send(
        &h.state,
        "POST",
        "/xrpc/org.atgrp.internal.startAccountMove",
        Some(&carol.did),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("UpstreamFailure"))
    );
    assert_eq!(display_name(&[], "fallback"), "fallback");
}

#[tokio::test]
async fn servers_on_private_addresses_are_refused() {
    let (h, plc, _, _) = setup().await;
    let dave = publish(&plc, "dave", "https://169.254.169.254");
    sign_in(&h.state, &dave.did).await;
    let (status, out) = send(
        &h.state,
        "POST",
        "/xrpc/org.atgrp.internal.startAccountMove",
        Some(&dave.did),
        Some(json!({})),
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidRequest")),
        "{out}"
    );
    assert!(h
        .state
        .lifecycle_store
        .get_group(&dave.did)
        .await
        .unwrap()
        .is_none());
}
