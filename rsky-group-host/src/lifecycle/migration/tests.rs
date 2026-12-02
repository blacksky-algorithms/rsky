use super::*;
use crate::lifecycle::testkit::*;
use axum::http::StatusCode;

/// A host served over HTTP at its own public URL.
async fn host(hostname: &str, plc_url: &str) -> Harness {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut cfg = config(hostname, plc_url);
    cfg.public_url = url;
    let h = harness_with(cfg);
    let app = crate::build_router(h.state.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    h
}

const FORUM: &str = "org.atgrp.forum";

async fn seed(a: &AppState, did: &str) -> String {
    let (status, out) = send(a, "POST", "/xrpc/com.atproto.repo.createRecord", Some(FOUNDER), Some(json!({ "repo": did, "collection": "org.atgrp.post", "rkey": "p1", "record": { "text": "public" } }))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let (status, out, _) = send_raw(
        a,
        "POST",
        &format!("/xrpc/com.atproto.repo.uploadBlob?repo={did}"),
        Some(FOUNDER),
        Some(("image/png", vec![7; 16])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&out));
    let (_, out) = send(a, "POST", "/xrpc/com.atproto.space.createSpace", Some(FOUNDER), Some(json!({ "group": did, "spaceType": FORUM, "skey": "main", "policy": { "$type": "com.atproto.memberspace.policy" } }))).await;
    let space = out["space"].as_str().unwrap().to_string();
    let (status, _) = send(a, "POST", "/xrpc/com.atproto.space.createRecord", Some(FOUNDER), Some(json!({ "space": space, "collection": "org.atgrp.post", "rkey": "s1", "record": { "text": "private" } }))).await;
    assert_eq!(status, StatusCode::OK);
    a.lifecycle_store
        .put_blob(
            did,
            &format!("{FORUM}/main"),
            StoredBlob {
                cid: crate::lifecycle::raw_cid(b"file"),
                mime_type: "text/plain".into(),
                bytes: b"file".to_vec(),
            },
        )
        .await
        .unwrap();
    space
}

#[tokio::test]
async fn live_migration_roundtrip() {
    let plc = MockPlc::default();
    let plc_url = plc.serve().await;
    let a = host("groups-a.test", &plc_url).await;
    let b = host("groups-b.test", &plc_url).await;
    let did = create_group(&a.state, "riders").await;
    let space = seed(&a.state, &did).await;

    let prepare = "/xrpc/org.atgrp.internal.migratePrepare";
    let body = json!({ "group": did, "destDid": b.state.config.service_did });
    assert_eq!(
        send(
            &a.state,
            "POST",
            prepare,
            Some(STRANGER),
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, prepared) = send(&a.state, "POST", prepare, Some(FOUNDER), Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{prepared}");
    assert_eq!(prepared["snapshot"]["spaces"].as_array().unwrap().len(), 3);
    let token = prepared["exportToken"].as_str().unwrap();

    let export = |q: String| format!("/xrpc/org.atgrp.internal.migrateExport?group={did}&{q}");
    let (status, meta) = send(
        &a.state,
        "GET",
        &export(format!("token={token}&part=meta")),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(meta["address"], "riders.groups-a.test");
    let (_, meta) = send(
        &a.state,
        "GET",
        &export(format!("token={token}&part=meta&space={space}")),
        None,
        None,
    )
    .await;
    assert_eq!(meta["records"][0]["value"]["text"], "private");
    let (status, car, _) = send_raw(
        &a.state,
        "GET",
        &export(format!("token={token}&part=repo&space={space}")),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(rsky_space::RepoCarValidator::new(std::io::Cursor::new(car))
        .await
        .is_ok());
    assert_eq!(
        send(
            &a.state,
            "GET",
            &export("token=wrong&part=meta".into()),
            None,
            None
        )
        .await
        .1["error"],
        "InvalidToken"
    );
    assert_eq!(
        send(
            &a.state,
            "GET",
            &export(format!("token={token}&part=nope")),
            None,
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &a.state,
            "GET",
            &export(format!("token={token}&part=blob")),
            None,
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &a.state,
            "GET",
            &export(format!("token={token}&part=blob&cid=bafkno")),
            None,
            None
        )
        .await
        .1["error"],
        "BlobNotFound"
    );
    let other_space = format!("at://{did}/space/a.b.c/none");
    assert_eq!(
        send(
            &a.state,
            "GET",
            &export(format!("token={token}&part=meta&space={other_space}")),
            None,
            None
        )
        .await
        .1["error"],
        "SpaceNotFound"
    );

    let receive = "/xrpc/org.atgrp.internal.migrateReceive";
    let receive_body = json!({ "did": did, "serviceJwt": prepared["serviceJwt"], "snapshot": prepared["snapshot"], "exportToken": token });
    let (status, out) = send(
        &b.state,
        "POST",
        receive,
        Some(STRANGER),
        Some(receive_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
    assert!(b
        .state
        .lifecycle_store
        .get_group(&did)
        .await
        .unwrap()
        .is_none());
    let mut forged = receive_body.clone();
    forged["serviceJwt"] = json!(crate::lifecycle::service_jwt(
        &HostKey::generate(),
        &did,
        &b.state.config.service_did,
        RECEIVE_LXM
    ));
    assert_eq!(
        send(&b.state, "POST", receive, Some(FOUNDER), Some(forged))
            .await
            .1["error"],
        "InvalidToken"
    );

    let (status, received) = send(
        &b.state,
        "POST",
        receive,
        Some(FOUNDER),
        Some(receive_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{received}");
    assert_eq!(received["spaces"], 3);
    assert_eq!(received["blobs"], 2);
    assert_eq!(received["records"].as_u64().unwrap(), 2 + 1 + 3 + 1);
    let arrived = b
        .state
        .lifecycle_store
        .get_group_detail(&did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(arrived.record.status, GroupStatus::Deactivated);
    assert_eq!(arrived.record.handle, "riders.groups-b.test");
    assert_eq!(
        send(&b.state, "POST", receive, Some(FOUNDER), Some(receive_body))
            .await
            .1["error"],
        "AlreadyExists"
    );

    let activate = "/xrpc/org.atgrp.internal.migrateActivate";
    assert_eq!(
        send(
            &b.state,
            "POST",
            activate,
            Some(FOUNDER),
            Some(json!({ "did": did }))
        )
        .await
        .1["error"],
        "NotPointing"
    );
    assert_eq!(
        send(
            &b.state,
            "POST",
            activate,
            Some(STRANGER),
            Some(json!({ "did": did }))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &b.state,
            "POST",
            activate,
            Some(FOUNDER),
            Some(json!({ "did": "did:plc:none" }))
        )
        .await
        .1["error"],
        "NotFound"
    );

    let complete = "/xrpc/org.atgrp.internal.migrateComplete";
    let creds = received["recommendedCreds"].clone();
    let (_, out) = send(
        &a.state,
        "POST",
        complete,
        Some(FOUNDER),
        Some(json!({ "group": did, "recommendedCreds": {} })),
    )
    .await;
    assert_eq!(out["error"], "InvalidRequest");
    let (status, out) = send(
        &a.state,
        "POST",
        complete,
        Some(FOUNDER),
        Some(json!({ "group": did, "recommendedCreds": creds })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["movedTo"], json!(b.state.config.public_url));
    let last = plc.last(&did).unwrap();
    assert_eq!(
        last["services"]["atproto_pds"]["endpoint"],
        json!(b.state.config.public_url)
    );
    assert_eq!(last["alsoKnownAs"], json!(["at://riders.groups-b.test"]));
    let left = a
        .state
        .lifecycle_store
        .get_group_detail(&did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (left.record.status, left.moved_to.as_deref()),
        (
            GroupStatus::Deactivated,
            Some(b.state.config.public_url.as_str())
        )
    );
    assert_eq!(
        send(
            &a.state,
            "POST",
            complete,
            Some(FOUNDER),
            Some(json!({ "group": did, "recommendedCreds": creds }))
        )
        .await
        .1["error"],
        "NotPrepared"
    );

    let (status, out) = send(
        &b.state,
        "POST",
        activate,
        Some(FOUNDER),
        Some(json!({ "did": did })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["spaces"], 3);
    let (status, out) = send(
        &b.state,
        "GET",
        &format!("/xrpc/com.atproto.repo.getRecord?repo={did}&collection=org.atgrp.post&rkey=p1"),
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, out["value"]["text"].as_str()),
        (StatusCode::OK, Some("public"))
    );
    let (_, out) = send(&b.state, "GET", &format!("/xrpc/com.atproto.space.getRecord?space={space}&repo={did}&collection=org.atgrp.post&rkey=s1"), Some(FOUNDER), None).await;
    assert_eq!(out["value"]["text"], "private");
    let (_, car, _) = send_raw(
        &b.state,
        "GET",
        &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
        None,
        None,
    )
    .await;
    let new_key = HostKey::from_bytes(&arrived.signing_key).unwrap().did_key();
    assert_eq!(public_records(&did, &new_key, car).await.unwrap().len(), 2);
    let (_, out) = send(
        &b.state,
        "GET",
        "/xrpc/com.atproto.identity.resolveHandle?handle=riders.groups-b.test",
        None,
        None,
    )
    .await;
    assert_eq!(out["did"], json!(did));
}

#[tokio::test]
async fn space_meta_export_and_import() {
    let h = harness();
    let did = create_group(&h.state, "riders").await;
    let space = seed(&h.state, &did).await;
    let export = format!("/xrpc/org.atgrp.internal.exportSpaceMeta?space={space}");
    assert_eq!(
        send(&h.state, "GET", &export, Some(STRANGER), None).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, meta) = send(&h.state, "GET", &export, Some(FOUNDER), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(meta["spaceType"], FORUM);
    let other = create_group(&h.state, "walkers").await;
    let import = "/xrpc/org.atgrp.internal.importSpaceMeta";
    let body = json!({ "group": other, "meta": meta });
    assert_eq!(
        send(&h.state, "POST", import, Some(STRANGER), Some(body.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    h.hook.0.lock().unwrap().clear();
    let (status, out) = send(&h.state, "POST", import, Some(FOUNDER), Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["records"], 1);
    assert_eq!(h.hook.0.lock().unwrap().len(), 1);
    let copied = h
        .state
        .lifecycle_store
        .all_records(&other, &format!("{FORUM}/main"))
        .await
        .unwrap();
    assert_eq!(copied[0].rkey, "s1");
    assert_eq!(
        send(&h.state, "POST", import, Some(FOUNDER), Some(body))
            .await
            .1["error"],
        "SpaceAlreadyExists"
    );
    let bad = json!({ "group": other, "meta": { "spaceType": FORUM, "skey": "x", "records": [{ "rkey": "1" }] } });
    assert_eq!(
        send(&h.state, "POST", import, Some(FOUNDER), Some(bad))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn receive_refuses_bad_archives() {
    assert_eq!(
        public_records("did:plc:x", "did:key:z", vec![1, 2, 3])
            .await
            .unwrap_err()
            .code,
        "InvalidArchive"
    );
    let h = harness();
    let did = create_group(&h.state, "riders").await;
    let group = h
        .state
        .lifecycle_store
        .get_group_detail(&did)
        .await
        .unwrap()
        .unwrap();
    let car = crate::lifecycle::repo::export(&h.state, &group)
        .await
        .unwrap();
    let wrong = HostKey::generate().did_key();
    assert_eq!(
        public_records(&did, &wrong, car).await.unwrap_err().code,
        "InvalidArchive"
    );
    let mut cfg = config("groups.test", "local");
    cfg.handle_domains.clear();
    assert_eq!(
        arriving_address(&harness_with(cfg).state, "x.y")
            .unwrap_err()
            .code,
        "InvalidHandle"
    );
}
