use super::*;
use crate::lifecycle::testkit::*;
use axum::http::StatusCode;

const POST: &str = "app.bsky.feed.post";

#[tokio::test]
async fn record_writes_reads_and_policy() {
    let h = harness();
    let did = create_group(&h.state, "riders").await;
    let s = &h.state;
    let create = "/xrpc/com.atproto.repo.createRecord";
    let (status, out) = send(
        s,
        "POST",
        create,
        Some(FOUNDER),
        Some(json!({ "repo": did, "collection": POST, "rkey": "a", "record": { "text": "one" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["uri"], json!(format!("at://{did}/{POST}/a")));
    let rev1 = out["commit"]["rev"].as_str().unwrap().to_string();
    let (_, out) = send(
        s,
        "POST",
        create,
        Some(FOUNDER),
        Some(json!({ "repo": did, "collection": POST, "rkey": "a", "record": {} })),
    )
    .await;
    assert_eq!(out["error"], "Conflict");
    let (status, out) = send(s, "POST", create, Some(FOUNDER), Some(json!({ "repo": "riders.groups.test", "collection": POST, "record": { "text": "auto" } }))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let (status, out) = send(
        s,
        "POST",
        create,
        Some(STRANGER),
        Some(json!({ "repo": did, "collection": POST, "record": {} })),
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("Forbidden"))
    );
    for bad in [
        json!({ "repo": did, "collection": "nope", "record": {} }),
        json!({ "repo": did, "collection": POST, "rkey": "bad key", "record": {} }),
        json!({ "repo": did, "collection": POST, "record": "text" }),
    ] {
        assert_eq!(
            send(s, "POST", create, Some(FOUNDER), Some(bad.clone()))
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    assert_eq!(
        send(
            s,
            "POST",
            create,
            Some(FOUNDER),
            Some(json!({ "repo": "nobody.groups.test", "collection": POST, "record": {} }))
        )
        .await
        .1["error"],
        "RepoNotFound"
    );

    let (status, out) = send(
        s,
        "POST",
        "/xrpc/com.atproto.repo.putRecord",
        Some(FOUNDER),
        Some(json!({ "repo": did, "collection": POST, "rkey": "a", "record": { "text": "two" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert!(out["commit"]["rev"].as_str().unwrap() > rev1.as_str());
    let (status, out) = send(s, "POST", "/xrpc/com.atproto.repo.applyWrites", Some(FOUNDER), Some(json!({ "repo": did, "writes": [
        { "$type": "com.atproto.repo.applyWrites#create", "collection": POST, "rkey": "c", "value": { "text": "c" } },
        { "$type": "com.atproto.repo.applyWrites#update", "collection": POST, "rkey": "a", "value": { "text": "three" } },
    ] }))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(
        out["results"][0]["$type"],
        "com.atproto.repo.applyWrites#createResult"
    );
    assert_eq!(
        out["results"][1]["$type"],
        "com.atproto.repo.applyWrites#updateResult"
    );
    for bad in [
        json!({ "repo": did, "writes": [] }),
        json!({ "repo": did, "writes": [{ "$type": "x#nope", "collection": POST, "rkey": "z" }] }),
        json!({ "repo": did, "writes": [{ "$type": "com.atproto.repo.applyWrites#delete", "collection": POST }] }),
    ] {
        assert_eq!(
            send(
                s,
                "POST",
                "/xrpc/com.atproto.repo.applyWrites",
                Some(FOUNDER),
                Some(bad.clone())
            )
            .await
            .0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    let (status, out) = send(s, "POST", "/xrpc/com.atproto.repo.applyWrites", Some(FOUNDER), Some(json!({ "repo": did, "writes": [{ "$type": "com.atproto.repo.applyWrites#delete", "collection": POST, "rkey": "c" }] }))).await;
    assert_eq!(
        (status, out["results"][0]["$type"].as_str()),
        (
            StatusCode::OK,
            Some("com.atproto.repo.applyWrites#deleteResult")
        )
    );
    assert_eq!(send(s, "POST", "/xrpc/com.atproto.repo.applyWrites", Some(STRANGER), Some(json!({ "repo": did, "writes": [{ "$type": "com.atproto.repo.applyWrites#delete", "collection": POST, "rkey": "a" }] }))).await.0, StatusCode::FORBIDDEN);

    let (status, out) = send(
        s,
        "GET",
        &format!("/xrpc/com.atproto.repo.getRecord?repo={did}&collection={POST}&rkey=a"),
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, out["value"]["text"].as_str()),
        (StatusCode::OK, Some("three"))
    );
    let cid = out["cid"].as_str().unwrap().to_string();
    assert_eq!(
        send(
            s,
            "GET",
            &format!(
                "/xrpc/com.atproto.repo.getRecord?repo={did}&collection={POST}&rkey=a&cid={cid}"
            ),
            None,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(send(s, "GET", &format!("/xrpc/com.atproto.repo.getRecord?repo={did}&collection={POST}&rkey=a&cid=bafyother"), None, None).await.1["error"], "RecordNotFound");
    let (_, out) = send(
        s,
        "GET",
        &format!("/xrpc/com.atproto.repo.listRecords?repo={did}&collection={POST}&limit=1"),
        None,
        None,
    )
    .await;
    assert_eq!(out["records"].as_array().unwrap().len(), 1);
    let cursor = out["cursor"].as_str().unwrap().to_string();
    let (_, out) = send(
        s,
        "GET",
        &format!("/xrpc/com.atproto.repo.listRecords?repo={did}&collection={POST}&cursor={cursor}"),
        None,
        None,
    )
    .await;
    assert_eq!(out["records"].as_array().unwrap().len(), 1);
    let (_, out) = send(
        s,
        "GET",
        &format!("/xrpc/com.atproto.repo.listRecords?repo={did}&collection={POST}&reverse=true"),
        None,
        None,
    )
    .await;
    assert_eq!(
        out["records"][1]["uri"],
        json!(format!("at://{did}/{POST}/a"))
    );
    let (_, out) = send(
        s,
        "GET",
        &format!("/xrpc/com.atproto.repo.describeRepo?repo={did}"),
        None,
        None,
    )
    .await;
    assert_eq!(out["collections"], json!([POST, "org.atgrp.declaration"]));
    assert_eq!(out["didDoc"]["id"], json!(did));

    let (status, out) = send(
        s,
        "POST",
        "/xrpc/com.atproto.repo.deleteRecord",
        Some(FOUNDER),
        Some(json!({ "repo": did, "collection": POST, "rkey": "a" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(
        send(
            s,
            "POST",
            "/xrpc/com.atproto.repo.deleteRecord",
            Some(FOUNDER),
            Some(json!({ "repo": did, "collection": POST, "rkey": "a" }))
        )
        .await
        .1["error"],
        "RecordNotFound"
    );
}

#[tokio::test]
async fn sync_reads_and_car_integrity() {
    let h = harness();
    let did = create_group(&h.state, "riders").await;
    let s = &h.state;
    send(
        s,
        "POST",
        "/xrpc/com.atproto.repo.createRecord",
        Some(FOUNDER),
        Some(json!({ "repo": did, "collection": POST, "rkey": "a", "record": { "text": "one" } })),
    )
    .await;
    let (status, latest) = send(
        s,
        "GET",
        &format!("/xrpc/com.atproto.sync.getLatestCommit?did={did}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, car, headers) = send_raw(
        s,
        "GET",
        &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, headers["content-type"].to_str().unwrap()),
        (StatusCode::OK, "application/vnd.ipld.car")
    );
    let parsed = rsky_repo::car::read_car_with_root(car.clone())
        .await
        .unwrap();
    assert_eq!(parsed.root.to_string(), latest["cid"].as_str().unwrap());
    let detail = s
        .lifecycle_store
        .get_group_detail(&did)
        .await
        .unwrap()
        .unwrap();
    let key = HostKey::from_bytes(&detail.signing_key).unwrap().did_key();
    let records = crate::lifecycle::migration::public_records(&did, &key, car)
        .await
        .unwrap();
    assert_eq!(records.len(), 2);

    let (status, car, _) = send_raw(
        s,
        "GET",
        &format!("/xrpc/com.atproto.sync.getRecord?did={did}&collection={POST}&rkey=a"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let parsed = rsky_repo::car::read_car_with_root(car).await.unwrap();
    assert_eq!(parsed.root.to_string(), latest["cid"].as_str().unwrap());
    assert_eq!(
        send(
            s,
            "GET",
            &format!("/xrpc/com.atproto.sync.getRecord?did={did}&collection={POST}&rkey=zz"),
            None,
            None
        )
        .await
        .1["error"],
        "RecordNotFound"
    );

    let (status, out, _) = send_raw(
        s,
        "POST",
        "/xrpc/com.atproto.repo.uploadBlob",
        None,
        Some(("image/png", vec![1, 2, 3])),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&out)
    );
    let acting = {
        use base64::Engine;
        let claims = json!({ "sub": did, "act": { "sub": FOUNDER } });
        format!(
            "Bearer e30.{}.sig",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    };
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/xrpc/com.atproto.repo.uploadBlob")
        .header("authorization", acting)
        .header("content-type", "image/png")
        .body(axum::body::Body::from(vec![1u8, 2, 3]))
        .unwrap();
    use tower::ServiceExt;
    let res = crate::build_router(s.clone()).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes();
    let out: Value = serde_json::from_slice(&body).unwrap();
    let cid = out["blob"]["ref"]["$link"].as_str().unwrap().to_string();
    assert_eq!(out["blob"]["size"], 3);
    let (status, bytes, headers) = send_raw(
        s,
        "GET",
        &format!("/xrpc/com.atproto.sync.getBlob?did={did}&cid={cid}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, bytes, headers["content-type"].to_str().unwrap()),
        (StatusCode::OK, vec![1, 2, 3], "image/png")
    );
    assert_eq!(
        send(
            s,
            "GET",
            &format!("/xrpc/com.atproto.sync.getBlob?did={did}&cid=nope"),
            None,
            None
        )
        .await
        .1["error"],
        "BlobNotFound"
    );
    let (_, out) = send(
        s,
        "GET",
        &format!("/xrpc/com.atproto.sync.listBlobs?did={did}"),
        None,
        None,
    )
    .await;
    assert_eq!(out["cids"], json!([cid]));
    let (status, _, _) = send_raw(
        s,
        "POST",
        &format!("/xrpc/com.atproto.repo.uploadBlob?repo={did}"),
        Some(STRANGER),
        Some(("image/png", vec![1])),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let other = create_group(s, "walkers").await;
    send(
        s,
        "POST",
        "/xrpc/org.atgrp.internal.deactivateGroup",
        Some(FOUNDER),
        Some(json!({ "group": other })),
    )
    .await;
    let (_, out) = send(s, "GET", "/xrpc/com.atproto.sync.listRepos", None, None).await;
    let repos = out["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 2);
    let off = repos.iter().find(|r| r["did"] == json!(other)).unwrap();
    assert_eq!(
        (off["active"].as_bool(), off["status"].as_str()),
        (Some(false), Some("deactivated"))
    );
    assert!(repos
        .iter()
        .find(|r| r["did"] == json!(did))
        .unwrap()
        .get("status")
        .is_none());
    let empty = s
        .lifecycle_store
        .create_group(crate::store::lifecycle::NewGroup {
            did: "did:plc:bare".into(),
            handle: "bare.groups.test".into(),
            signing_key: HostKey::generate().secret().to_vec(),
            created_by: FOUNDER.into(),
        })
        .await
        .unwrap();
    assert_eq!(
        send(
            s,
            "GET",
            &format!("/xrpc/com.atproto.sync.getLatestCommit?did={}", empty.did),
            None,
            None
        )
        .await
        .1["error"],
        "RepoNotFound"
    );
}
