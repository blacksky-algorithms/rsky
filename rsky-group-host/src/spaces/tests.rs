use super::*;
use crate::lifecycle::testkit::*;
use crate::store::lifecycle::StoredBlob;
use async_trait::async_trait;
use rsky_lexicon::com::atproto::space::{NotifySpaceDeletedInput, NotifyWriteInput};
use rsky_space_host::attestation::{ClientMetadata, InMemoryJtiStore, MetadataFetcher};
use rsky_space_host::authority::{Authority, KeyResolver};
use rsky_space_host::error::{HostError, Result as HostResult};
use rsky_space_host::membership::InMemoryMembership;
use rsky_space_host::notify::Notifier;
use rsky_space_host::policy::Policy;
use rsky_space_host::signing::Signer;
use rsky_space_host::store::{InMemoryRegistrations, InMemoryWriterSet};
use std::sync::Arc;
use tower::ServiceExt;

const POST: &str = "org.atgrp.post";

async fn group_with_space(h: &Harness, public: bool) -> (String, String) {
    let did = create_group(&h.state, "riders").await;
    let (status, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.createSpace",
        Some(FOUNDER),
        Some(json!({
            "group": did,
            "spaceType": "org.atgrp.forum",
            "skey": "main",
            "policy": { "$type": "com.atproto.memberspace.policy", "publicRead": public },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    (did, out["space"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn space_crud() {
    let h = harness();
    let (did, space) = group_with_space(&h, false).await;
    assert_eq!(space, format!("at://{did}/space/org.atgrp.forum/main"));
    let create = "/xrpc/com.atproto.space.createSpace";
    let body = |policy: Value| {
        Some(
            json!({ "group": did, "spaceType": "org.atgrp.forum", "skey": "main", "policy": policy }),
        )
    };
    let member = json!({ "$type": "com.atproto.memberspace.policy" });
    assert_eq!(
        send(
            &h.state,
            "POST",
            create,
            Some(FOUNDER),
            body(member.clone())
        )
        .await
        .1["error"],
        "SpaceAlreadyExists"
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            create,
            Some(FOUNDER),
            body(json!({ "$type": "x.y.z" }))
        )
        .await
        .1["error"],
        "UnsupportedPolicy"
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            create,
            Some(STRANGER),
            body(member.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (_, out) = send(
        &h.state,
        "POST",
        create,
        Some(FOUNDER),
        Some(json!({ "spaceType": "a.b.c", "policy": member })),
    )
    .await;
    assert_eq!(out["error"], "InvalidRequest");
    let (status, out) = send(
        &h.state,
        "POST",
        create,
        Some(FOUNDER),
        Some(json!({ "group": did, "spaceType": "org.atgrp.chat", "policy": member })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(out["space"]
        .as_str()
        .unwrap()
        .starts_with(&format!("at://{did}/space/org.atgrp.chat/")));

    let get = format!("/xrpc/com.atproto.space.getSpace?space={space}");
    let (status, out) = send(&h.state, "GET", &get, Some(FOUNDER), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(out["policy"]["publicRead"], false);
    assert_eq!(
        send(&h.state, "GET", &get, None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&h.state, "GET", &get, Some(STRANGER), None).await.1["error"],
        "NotAuthorized"
    );
    let missing =
        format!("/xrpc/com.atproto.space.getSpace?space=at://{did}/space/org.atgrp.none/x");
    assert_eq!(
        send(&h.state, "GET", &missing, Some(FOUNDER), None).await.1["error"],
        "SpaceNotFound"
    );
    assert_eq!(
        send(
            &h.state,
            "GET",
            "/xrpc/com.atproto.space.getSpace",
            None,
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &h.state,
            "GET",
            "/xrpc/com.atproto.space.getSpace?space=nope",
            None,
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    let update = "/xrpc/com.atproto.space.updateSpace";
    let public = json!({ "space": space, "policy": { "$type": "com.atproto.memberspace.policy", "publicRead": true } });
    assert_eq!(
        send(
            &h.state,
            "POST",
            update,
            Some(STRANGER),
            Some(public.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&h.state, "POST", update, Some(FOUNDER), Some(public))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&h.state, "GET", &get, None, None).await.1["policy"]["publicRead"],
        true
    );

    let delete = "/xrpc/com.atproto.space.deleteSpace";
    assert_eq!(
        send(
            &h.state,
            "POST",
            delete,
            Some(STRANGER),
            Some(json!({ "space": space }))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            delete,
            Some(FOUNDER),
            Some(json!({ "space": space }))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&h.state, "GET", &get, None, None).await.1["error"],
        "SpaceNotFound"
    );
}

#[tokio::test]
async fn space_records_commit_and_notify_the_hook() {
    let h = harness();
    let (did, space) = group_with_space(&h, false).await;
    h.hook.0.lock().unwrap().clear();
    let (status, out) = send(&h.state, "POST", "/xrpc/com.atproto.space.createRecord", Some(FOUNDER), Some(json!({ "space": space, "collection": POST, "rkey": "a", "record": { "text": "hi", "subject": { "uri": "x" } } }))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["uri"], json!(format!("{space}/{did}/{POST}/a")));
    let rev1 = out["commit"]["rev"].as_str().unwrap().to_string();
    assert_eq!(
        *h.hook.0.lock().unwrap(),
        vec![format!("commit {did} {space} {rev1}")]
    );
    let (_, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.createRecord",
        Some(FOUNDER),
        Some(json!({ "space": space, "collection": POST, "rkey": "a", "record": {} })),
    )
    .await;
    assert_eq!(out["error"], "RecordAlreadyExists");
    let (status, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.createRecord",
        Some(FOUNDER),
        Some(json!({ "space": space, "collection": POST, "record": { "text": "auto" } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let (status, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.putRecord",
        Some(FOUNDER),
        Some(
            json!({ "space": space, "collection": POST, "rkey": "b", "record": { "text": "put" } }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let (_, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.putRecord",
        Some(FOUNDER),
        Some(json!({ "space": space, "collection": POST, "record": {} })),
    )
    .await;
    assert_eq!(out["error"], "InvalidRequest");
    let (status, out) = send(&h.state, "POST", "/xrpc/com.atproto.space.applyWrites", Some(FOUNDER), Some(json!({ "space": space, "writes": [
        { "$type": "com.atproto.repo.applyWrites#update", "collection": POST, "rkey": "b", "value": { "text": "upd" } },
        { "$type": "com.atproto.repo.applyWrites#delete", "collection": POST, "rkey": "a" },
    ] }))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(
        out["results"][0]["uri"],
        json!(format!("{space}/{did}/{POST}/b"))
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            "/xrpc/com.atproto.space.applyWrites",
            Some(FOUNDER),
            Some(json!({ "space": space, "writes": [] }))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (_, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.deleteRecord",
        Some(FOUNDER),
        Some(json!({ "space": space, "collection": POST, "rkey": "a" })),
    )
    .await;
    assert_eq!(out["error"], "RecordNotFound");
    let (status, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.deleteRecord",
        Some(STRANGER),
        Some(json!({ "space": space, "collection": POST, "rkey": "b" })),
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("NotAuthorized"))
    );
    assert_eq!(h.hook.0.lock().unwrap().len(), 4);

    let q = format!("space={space}&repo={did}");
    let (status, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.getRecord?{q}&collection={POST}&rkey=b"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(out["value"]["text"], "upd");
    assert_eq!(
        send(
            &h.state,
            "GET",
            &format!("/xrpc/com.atproto.space.getRecord?{q}&collection={POST}&rkey=a"),
            Some(FOUNDER),
            None
        )
        .await
        .1["error"],
        "RecordNotFound"
    );
    assert_eq!(
        send(
            &h.state,
            "GET",
            &format!("/xrpc/com.atproto.space.getRecord?{q}&collection={POST}&rkey=b"),
            Some(STRANGER),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.listRecords?{q}&excludeValues=true"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(out["records"].as_array().unwrap().len(), 2);
    assert!(out["records"][0].get("value").is_none());
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.listRecords?{q}&collection={POST}"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert!(out["records"][0].get("value").is_some());
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.listRecords?space={space}&repo=did:plc:other"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(out["error"], "RepoNotFound");

    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.getLatestCommit?{q}"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(out["commit"]["ver"], 1);
    assert!(out["commit"]["hash"]["$bytes"].is_string());
    let (status, bytes, headers) = send_raw(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.getRepo?{q}"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/vnd.ipld.car");
    let reader = rsky_space::RepoCarValidator::new(std::io::Cursor::new(bytes))
        .await
        .unwrap();
    let detail = h
        .state
        .lifecycle_store
        .get_space_detail(&did, "org.atgrp.forum", "main")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        hex::encode(&reader.commit().hash),
        detail.head_hash.unwrap()
    );

    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.listRepoOps?{q}&limit=2"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(out["ops"].as_array().unwrap().len(), 2);
    let cursor = out["cursor"].as_str().unwrap();
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.listRepoOps?{q}&cursor={cursor}"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(out["ops"].as_array().unwrap().len(), 3);
    assert_eq!(out["ops"][2]["cid"], Value::Null);
    assert_eq!(
        send(
            &h.state,
            "GET",
            &format!("/xrpc/com.atproto.space.listRepoOps?{q}&cursor=x"),
            Some(FOUNDER),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    let internal = format!("/xrpc/org.atgrp.internal.listSpaceRecords?group={did}&space={space}");
    let (_, out) = send(&h.state, "GET", &internal, Some(FOUNDER), None).await;
    assert_eq!(out["records"].as_array().unwrap().len(), 2);
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("{internal}&field=text&equals=upd"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(out["records"].as_array().unwrap().len(), 1);
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("{internal}&uri={space}/{did}/{POST}/b"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(out["records"][0]["value"]["text"], "upd");
    assert_eq!(
        send(
            &h.state,
            "GET",
            &format!("{internal}&uri=at://nope"),
            Some(FOUNDER),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/org.atgrp.internal.listSpaceRecords?group=did:plc:other&space={space}"),
        Some(FOUNDER),
        None,
    )
    .await;
    assert_eq!(out["error"], "SpaceNotFound");
    assert!(field_matches(&json!({ "a": { "b": 1 } }), "a.b", "1"));
    assert!(!field_matches(&json!({}), "a", "1"));
}

#[tokio::test]
async fn space_blobs() {
    let h = harness();
    let (did, space) = group_with_space(&h, true).await;
    h.state
        .lifecycle_store
        .put_blob(
            &did,
            "org.atgrp.forum/main",
            StoredBlob {
                cid: "bafkblob".into(),
                mime_type: "image/png".into(),
                bytes: vec![1, 2, 3],
            },
        )
        .await
        .unwrap();
    let q = format!("space={space}&repo={did}");
    let (status, bytes, headers) = send_raw(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.getBlob?{q}&cid=bafkblob"),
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
            &h.state,
            "GET",
            &format!("/xrpc/com.atproto.space.getBlob?{q}&cid=nope"),
            None,
            None
        )
        .await
        .1["error"],
        "BlobNotFound"
    );
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.listBlobs?{q}"),
        None,
        None,
    )
    .await;
    assert_eq!(out["cids"], json!(["bafkblob"]));
    let internal = format!("/xrpc/org.atgrp.internal.getSpaceBlob?group={did}&space={space}");
    assert_eq!(
        send_raw(
            &h.state,
            "GET",
            &format!("{internal}&repo={did}&cid=bafkblob"),
            None,
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &h.state,
            "GET",
            &format!("{internal}&repo=did:plc:x&cid=bafkblob"),
            None,
            None
        )
        .await
        .1["error"],
        "NotFound"
    );
    let other = format!("/xrpc/org.atgrp.internal.getSpaceBlob?group=did:plc:x&space={space}&repo={did}&cid=bafkblob");
    assert_eq!(
        send(&h.state, "GET", &other, None, None).await.1["error"],
        "SpaceNotFound"
    );
    let private =
        json!({ "space": space, "policy": { "$type": "com.atproto.memberspace.policy" } });
    send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.updateSpace",
        Some(FOUNDER),
        Some(private),
    )
    .await;
    let (status, out) = send(
        &h.state,
        "GET",
        &format!("{internal}&repo={did}&cid=bafkblob"),
        Some(STRANGER),
        None,
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("NotAuthorized"))
    );
}

async fn send_with(
    state: &AppState,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = axum::http::Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let res = crate::build_router(state.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let bytes = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Reads `read` with the credential `use_of` presents, asking for a record
/// MAC with a fresh key share, and checks the MAC against the group's
/// published KEM key.
async fn verify_record_mac(
    h: &Harness,
    plc: &MockPlc,
    did: &str,
    read: &str,
    use_of: &[(&str, &str)],
) {
    use crate::spaces::mac::{record_header, send_export, signature_base, RECORD_PROFILE};
    use base64::Engine;
    use hmac::Mac;
    let share = p256::SecretKey::from_slice(&[9; 32]).unwrap();
    let keyid = crate::lifecycle::KemKey::from_bytes(&[9; 32])
        .unwrap()
        .did_key();
    let params = format!("(\"{RECORD_PROFILE}\";sf);keyid=\"{keyid}\";tag=\"{RECORD_PROFILE}\"");
    let accept = format!("mac={params}");
    let mut req = axum::http::Request::builder().uri(read);
    for (k, v) in use_of
        .iter()
        .chain([&("accept-signature", accept.as_str())])
    {
        req = req.header(*k, *v);
    }
    let res = crate::build_router(h.state.clone())
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let header = |name: &str| res.headers()[name].to_str().unwrap().to_string();
    assert_eq!(header("vary"), "Accept-Signature");
    assert_eq!(header("signature-input"), accept);
    let covered = header(RECORD_PROFILE);
    let doc = crate::lifecycle::plc::document(did, &plc.last(did).unwrap());
    let kem = doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| {
            m["id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#atproto_kem"))
        })
        .unwrap()["publicKeyMultibase"]
        .as_str()
        .unwrap()
        .to_string();
    let kem = rsky_crypto::did::parse_did_key(&format!("did:key:{kem}")).unwrap();
    let kem = p256::PublicKey::from_sec1_bytes(&kem.key_bytes).unwrap();
    let secret = send_export(&share, &kem, b"atproto-mac");
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&secret).unwrap();
    mac.update(&signature_base(RECORD_PROFILE, &covered, &params));
    let expected = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    assert_eq!(header("signature"), format!("mac=:{expected}:"));
    let body = http_body_util::BodyExt::collect(res.into_body())
        .await
        .unwrap()
        .to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        covered,
        record_header(body["uri"].as_str().unwrap(), body["cid"].as_str().unwrap())
    );
}

fn delegation(
    user: &crate::lifecycle::HostKey,
    iss: &str,
    space: &str,
    group: &str,
    jti: &str,
) -> String {
    let now = credential::now();
    let head = rsky_space::credential::JwtHeader {
        typ: rsky_space::credential::DELEGATION_TYP.into(),
        alg: rsky_crypto::constants::SECP256K1_JWT_ALG.into(),
        kid: Some("#atproto".into()),
    };
    let claims = rsky_space::credential::SpaceClaims {
        iss: iss.into(),
        sub: space.into(),
        aud: Some(format!("{group}#atproto_pds")),
        iat: now,
        exp: now + 60,
        jti: jti.into(),
        cnf: None,
    };
    rsky_space::credential::encode(&head, &claims, |i| Ok::<_, String>(user.sign(i))).unwrap()
}

#[tokio::test]
async fn authorize_space_sync_issues_bound_credentials() {
    let plc = MockPlc::default();
    let plc_url = plc.serve().await;
    let h = harness_with(config("groups.test", &plc_url));
    let (did, space) = group_with_space(&h, false).await;
    let authorize = "/xrpc/com.atproto.space.authorizeSpaceSync";
    let syncer = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let key = crate::lifecycle::KemKey::from_bytes(&[7; 32])
        .unwrap()
        .did_key();

    let (status, out) = send(
        &h.state,
        "POST",
        authorize,
        None,
        Some(json!({ "space": space, "credentialKey": key })),
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("SpaceNotFound"))
    );
    let k1 = crate::lifecycle::HostKey::generate().did_key();
    assert_eq!(
        send(
            &h.state,
            "POST",
            authorize,
            None,
            Some(json!({ "space": space, "credentialKey": k1 }))
        )
        .await
        .1["error"],
        "InvalidRequest"
    );

    let user = crate::lifecycle::HostKey::generate();
    let uk = user.did_key();
    let id = crate::lifecycle::plc::Identity {
        rotation_keys: vec![uk.clone()],
        signing: &uk,
        kem: None,
        handle: "f.test",
        endpoint: "https://pds.test",
    };
    plc.ops.lock().unwrap().insert(
        FOUNDER.into(),
        vec![crate::lifecycle::plc::unsigned_op(&id, None)],
    );
    plc.ops.lock().unwrap().insert(
        STRANGER.into(),
        vec![crate::lifecycle::plc::unsigned_op(&id, None)],
    );
    let token = delegation(&user, FOUNDER, &space, &did, "j1");
    let notify = json!({ "endpoint": "https://syncer.test/notify", "token": "t" });
    let (status, out) = send(&h.state, "POST", authorize, None, Some(json!({ "space": space, "credentialKey": key, "delegationToken": token, "notify": notify }))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let cred = out["credential"].as_str().unwrap().to_string();
    let group = h
        .state
        .lifecycle_store
        .get_group_detail(&did)
        .await
        .unwrap()
        .unwrap();
    let signing = crate::lifecycle::HostKey::from_bytes(&group.signing_key)
        .unwrap()
        .did_key();
    let binding = rsky_space::credential::verify_space_credential_binding(
        &cred,
        &space,
        &did,
        &signing,
        credential::now(),
    )
    .unwrap();
    assert_eq!(binding.kid.as_deref(), Some(key.as_str()));
    assert!(out.get("spaceRev").is_none());
    assert!(h
        .state
        .lifecycle_store
        .get_job(&format!(
            "sync_registration:{space}:https://syncer.test/notify"
        ))
        .await
        .unwrap()
        .is_some());
    let (_, out) = send(
        &h.state,
        "POST",
        authorize,
        None,
        Some(json!({ "space": space, "credentialKey": key, "delegationToken": token })),
    )
    .await;
    assert_eq!(out["error"], "InvalidDelegationToken");
    let forged = delegation(
        &crate::lifecycle::HostKey::generate(),
        FOUNDER,
        &space,
        &did,
        "j2",
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            authorize,
            None,
            Some(json!({ "space": space, "credentialKey": key, "delegationToken": forged }))
        )
        .await
        .1["error"],
        "InvalidDelegationToken"
    );
    let stranger = delegation(&user, STRANGER, &space, &did, "j3");
    assert_eq!(send(&h.state, "POST", authorize, None, Some(json!({ "space": space, "credentialKey": key, "delegationToken": stranger, "notify": notify }))).await.1["error"], "SpaceNotFound");
    assert!(h
        .state
        .lifecycle_store
        .get_job(&format!(
            "sync_registration:{space}:https://syncer.test/notify"
        ))
        .await
        .unwrap()
        .is_none());
    for bad in [
        json!({ "endpoint": "http://syncer.test", "token": "t" }),
        json!({ "endpoint": "https://s.test", "token": "x".repeat(513) }),
    ] {
        let (status, _) = send(
            &h.state,
            "POST",
            authorize,
            None,
            Some(json!({ "space": space, "credentialKey": key, "notify": bad })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.createRecord",
        Some(FOUNDER),
        Some(json!({ "space": space, "collection": POST, "rkey": "a", "record": {} })),
    )
    .await;
    let token = delegation(&user, FOUNDER, &space, &did, "j4");
    let (_, out) = send(
        &h.state,
        "POST",
        authorize,
        None,
        Some(json!({ "space": space, "credentialKey": key, "delegationToken": token })),
    )
    .await;
    assert!(out["spaceRev"].is_string());

    let read = format!(
        "/xrpc/com.atproto.space.getRecord?space={space}&repo={did}&collection={POST}&rkey=a"
    );
    let scheme = format!("Atproto-Space-Credential {cred}");
    let (status, out) = send_with(
        &h.state,
        "GET",
        &read,
        &[("authorization", &scheme), ("atproto-space-audience", &did)],
        None,
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("BadSpaceSignature"))
    );
    let signed = rsky_space::http_signature::sign_credential_use(&cred, &did, &syncer);
    let use_of = [
        ("authorization", signed.authorization.as_str()),
        ("atproto-space-audience", signed.audience.as_str()),
        ("signature-input", signed.signature_input.as_str()),
        ("signature", signed.signature.as_str()),
    ];
    let (_, out) = send_with(&h.state, "GET", &read, &use_of, None).await;
    assert_eq!(out["error"], "InvalidSpaceMac");
    let mut asked = use_of.to_vec();
    asked.push(("accept-signature", "x"));
    let (_, out) = send_with(&h.state, "GET", &read, &asked, None).await;
    assert_eq!(out["error"], "InvalidSpaceMac");
    verify_record_mac(&h, &plc, &did, &read, &use_of).await;
    let (_, out) = send_with(
        &h.state,
        "GET",
        &read,
        &[("authorization", "Atproto-Space-Credential a.b.c")],
        None,
    )
    .await;
    assert_eq!(out["error"], "InvalidCredential");
    let (_, other) = send(&h.state, "POST", "/xrpc/com.atproto.space.createSpace", Some(FOUNDER), Some(json!({ "group": did, "spaceType": "org.atgrp.chat", "skey": "x", "policy": { "$type": "com.atproto.memberspace.policy", "publicRead": true } }))).await;
    let other_read = format!(
        "/xrpc/com.atproto.space.getRecord?space={}&repo={did}&collection={POST}&rkey=a",
        other["space"].as_str().unwrap()
    );
    let (status, out) = send_with(
        &h.state,
        "GET",
        &other_read,
        &[("authorization", &scheme)],
        None,
    )
    .await;
    assert_eq!(
        (status, out["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidCredential"))
    );
    let jti = rsky_space::credential::decode(&cred).unwrap().claims.jti;
    let revoked = "/xrpc/com.atproto.space.notifyCredentialsRevoked";
    assert_eq!(
        send(
            &h.state,
            "POST",
            revoked,
            Some(FOUNDER),
            Some(json!({ "space": space, "credentials": [jti] }))
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, out) = send_with(&h.state, "GET", &read, &[("authorization", &scheme)], None).await;
    assert_eq!(out["error"], "CredentialRevoked");
}

#[tokio::test]
async fn newer_wire_names_on_group_spaces() {
    let h = harness();
    let (did, space) = group_with_space(&h, false).await;
    let writers = format!("/xrpc/com.atproto.space.listWriters?space={space}");
    assert_eq!(
        send(&h.state, "GET", &writers, Some(FOUNDER), None).await.1,
        json!({ "repos": [] })
    );
    send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.createRecord",
        Some(FOUNDER),
        Some(json!({ "space": space, "collection": POST, "record": {} })),
    )
    .await;
    let (_, out) = send(&h.state, "GET", &writers, Some(FOUNDER), None).await;
    assert_eq!(out["repos"][0]["did"], json!(did));
    assert_eq!(
        send(&h.state, "GET", &writers, Some(STRANGER), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &h.state,
            "GET",
            "/xrpc/com.atproto.space.listWriters",
            Some(FOUNDER),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    h.hook.0.lock().unwrap().clear();
    let update = "/xrpc/com.atproto.space.notifyRepoUpdate";
    let (status, out) = send(
        &h.state,
        "POST",
        update,
        Some(&did),
        Some(json!({ "space": space, "repo": did, "repoRev": "3kabc" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let (status, _) = send(
        &h.state,
        "POST",
        update,
        Some("did:plc:writer"),
        Some(json!({ "space": space, "repo": "did:plc:writer", "repoRev": "3kabd" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(
        &h.state,
        "POST",
        update,
        Some("did:plc:liar"),
        Some(json!({ "space": space, "repo": did, "repoRev": "3kabd" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        send(
            &h.state,
            "POST",
            update,
            Some(&did),
            Some(json!({ "space": space, "repo": did }))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let revoked = "/xrpc/com.atproto.space.notifyCredentialsRevoked";
    assert_eq!(
        send(
            &h.state,
            "POST",
            revoked,
            Some(FOUNDER),
            Some(json!({ "space": space, "credentials": ["c1", "c2"] }))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            revoked,
            Some(&did),
            Some(json!({ "space": space, "dids": ["d1"] }))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            revoked,
            Some(STRANGER),
            Some(json!({ "space": space, "credentials": [] }))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        *h.hook.0.lock().unwrap(),
        vec![
            format!("commit {did} {space} 3kabc"),
            format!("revoked {did} {space} c1,c2"),
            format!("revoked {did} {space} d1"),
        ]
    );
}

#[tokio::test]
async fn concurrent_writes_lose_nothing() {
    let h = harness();
    let (did, space) = group_with_space(&h, false).await;
    let mut tasks = Vec::new();
    for i in 0..24 {
        let state = h.state.clone();
        let (did, space) = (did.clone(), space.clone());
        tasks.push(tokio::spawn(async move {
            let (a, _) = send(&state, "POST", "/xrpc/com.atproto.repo.createRecord", Some(FOUNDER), Some(json!({ "repo": did, "collection": POST, "rkey": format!("p{i}"), "record": { "i": i } }))).await;
            let (b, _) = send(&state, "POST", "/xrpc/com.atproto.space.createRecord", Some(FOUNDER), Some(json!({ "space": space, "collection": POST, "rkey": format!("s{i}"), "record": { "i": i } }))).await;
            (a, b)
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), (StatusCode::OK, StatusCode::OK));
    }
    let public = h.state.lifecycle_store.all_records(&did, "").await.unwrap();
    assert_eq!(public.len(), 24 + 1);
    let (_, car, _) = send_raw(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
        None,
        None,
    )
    .await;
    let group = h
        .state
        .lifecycle_store
        .get_group_detail(&did)
        .await
        .unwrap()
        .unwrap();
    let key = crate::lifecycle::HostKey::from_bytes(&group.signing_key)
        .unwrap()
        .did_key();
    let in_car = crate::lifecycle::migration::public_records(&did, &key, car)
        .await
        .unwrap();
    assert_eq!(in_car.len(), public.len());
    let parsed = rsky_repo::car::read_car_with_root(
        send_raw(
            &h.state,
            "GET",
            &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
            None,
            None,
        )
        .await
        .1,
    )
    .await
    .unwrap();
    assert_eq!(Some(parsed.root.to_string()), group.head_cid);
    let private = h
        .state
        .lifecycle_store
        .all_records(&did, "org.atgrp.forum/main")
        .await
        .unwrap();
    assert_eq!(private.len(), 24);
    let detail = h
        .state
        .lifecycle_store
        .get_space_detail(&did, "org.atgrp.forum", "main")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        detail.head_hash,
        Some(hex::encode(repo::records_digest(&private)))
    );
    let (_, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.createRecord",
        Some(FOUNDER),
        Some(json!({ "space": space, "collection": POST, "rkey": "s0", "record": {} })),
    )
    .await;
    assert_eq!(out["error"], "RecordAlreadyExists");
}

struct NoKeys;
#[async_trait]
impl KeyResolver for NoKeys {
    async fn signing_key(&self, did: &str) -> HostResult<String> {
        Err(HostError::Resolution(format!("unknown did {did}")))
    }
}

struct NoFetch;
#[async_trait]
impl MetadataFetcher for NoFetch {
    async fn client_metadata(&self, _: &str) -> HostResult<ClientMetadata> {
        Err(HostError::Attestation("no metadata".into()))
    }
    async fn jwks(&self, _: &str) -> HostResult<rsky_space::jwk::JwkSet> {
        Err(HostError::Attestation("no jwks".into()))
    }
}

struct NoNotify;
#[async_trait]
impl Notifier for NoNotify {
    async fn notify_write(
        &self,
        _: &rsky_space_host::store::Subscriber,
        _: &NotifyWriteInput,
    ) -> HostResult<()> {
        Ok(())
    }
    async fn notify_space_deleted(
        &self,
        _: &rsky_space_host::store::Subscriber,
        _: &NotifySpaceDeletedInput,
    ) -> HostResult<()> {
        Ok(())
    }
}

struct NoDocs;
#[async_trait]
impl rsky_space_host::keys::DocSource for NoDocs {
    async fn did_document(&self, did: &str) -> HostResult<rsky_identity::types::DidDocument> {
        Err(HostError::Resolution(format!("no document for {did}")))
    }
}

const HOSTED_SPACE: &str = "at://did:plc:spaceauthority/space/community.example.feed/main";

fn space_host() -> rsky_space_host::http::AppState {
    let space = SpaceId::parse(HOSTED_SPACE).unwrap();
    let signer = Signer::from_hex(&hex::encode([0x11u8; 32])).unwrap();
    rsky_space_host::http::AppState {
        authority: Arc::new(Authority::new(space, signer)),
        policy: Arc::new(Policy::Memberspace {
            public_read: false,
            public_write: false,
            allowed_apps: None,
            publish_policy: false,
            publish_members: false,
            members: Arc::new(InMemoryMembership::new(std::iter::empty::<String>())),
        }),
        keys: Arc::new(NoKeys),
        metadata: Arc::new(NoFetch),
        jti_store: Arc::new(InMemoryJtiStore::default()),
        writers: Arc::new(InMemoryWriterSet::default()),
        registrations: Arc::new(InMemoryRegistrations::default()),
        docs: Arc::new(NoDocs),
        notifier: Arc::new(NoNotify),
        dpop: Arc::new(rsky_oauth::dpop::DpopManager::new(
            None,
            Box::new(rsky_oauth::dpop::InMemoryReplayStore::default()),
        )),
        public_url: "https://groups.test".into(),
        now: Arc::new(|| 1000),
        jti: Arc::new(|| "jti".into()),
        registration_ttl_secs: rsky_space_host::http::DEFAULT_REGISTRATION_TTL_SECS,
    }
}

#[tokio::test]
async fn mounted_space_host_answers_the_older_names() {
    let h = harness();
    let state = h.state.clone().with_space_host(space_host());
    let (did, space) = group_with_space(
        &Harness {
            state: state.clone(),
            hook: h.hook.clone(),
        },
        true,
    )
    .await;

    // Group spaces stay with the group host.
    let (status, out) = send(
        &state,
        "GET",
        &format!("/xrpc/com.atproto.space.getSpace?space={space}"),
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, out["space"].as_str()),
        (StatusCode::OK, Some(space.as_str()))
    );
    assert!(did.starts_with("did:"));

    // Spaces of the mounted host go to it, under either name.
    for uri in [
        format!("/xrpc/com.atproto.space.getSpace?space={HOSTED_SPACE}"),
        format!("/xrpc/com.atproto.space.listRepos?space={HOSTED_SPACE}"),
        format!("/xrpc/com.atproto.space.listWriters?space={HOSTED_SPACE}"),
    ] {
        let (status, out) = send(&state, "GET", &uri, None, None).await;
        assert_eq!(
            (status, out["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("AuthenticationRequired")),
            "{uri}"
        );
    }
    let (status, out) = send(
        &state,
        "POST",
        "/xrpc/com.atproto.space.getSpaceCredential",
        None,
        Some(json!({ "space": HOSTED_SPACE })),
    )
    .await;
    assert_ne!(status, StatusCode::NOT_IMPLEMENTED, "{out}");
    assert_ne!(status, StatusCode::NOT_FOUND, "{out}");
    for (older, newer) in [
        ("notifyWrite", "notifyRepoUpdate"),
        ("getSpaceCredential", "authorizeSpaceSync"),
    ] {
        let body = json!({ "space": HOSTED_SPACE, "repo": "did:plc:w", "rev": "3k", "credentialKey": "did:key:x" });
        let a = send(
            &state,
            "POST",
            &format!("/xrpc/com.atproto.space.{older}"),
            None,
            Some(body.clone()),
        )
        .await;
        let b = send(
            &state,
            "POST",
            &format!("/xrpc/com.atproto.space.{newer}"),
            None,
            Some(body),
        )
        .await;
        assert_eq!(a.0, b.0, "{older} vs {newer}: {} / {}", a.1, b.1);
        assert_eq!(a.1["error"], b.1["error"]);
        assert_eq!(a.0, StatusCode::UNAUTHORIZED);
    }
    // Neither host answers these older names; the fallback says so.
    for older in ["unregisterNotify", "notifyCredentialRevoked"] {
        let (status, _) = send(
            &state,
            "POST",
            &format!("/xrpc/com.atproto.space.{older}"),
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{older}");
    }
    // Without a mounted host, a space not here is not found.
    let (_, out) = send(
        &h.state,
        "GET",
        &format!("/xrpc/com.atproto.space.getSpace?space={HOSTED_SPACE}"),
        None,
        None,
    )
    .await;
    assert_eq!(out["error"], "SpaceNotFound");
    let (_, out) = send(
        &h.state,
        "POST",
        "/xrpc/com.atproto.space.notifyRepoUpdate",
        None,
        Some(json!({ "space": HOSTED_SPACE, "repo": "r", "rev": "x" })),
    )
    .await;
    assert_eq!(out["error"], "SpaceNotFound");
}
