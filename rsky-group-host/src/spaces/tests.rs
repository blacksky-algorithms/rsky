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

#[tokio::test]
async fn newer_wire_names_on_group_spaces() {
    let h = harness();
    let (did, space) = group_with_space(&h, false).await;
    let authorize = "/xrpc/com.atproto.space.authorizeSpaceSync";
    let (status, out) = send(&h.state, "POST", authorize, Some(FOUNDER), Some(json!({ "space": space, "endpoint": "https://syncer.test", "service": "did:web:syncer.test#sync" }))).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["authorized"], true);
    assert!(out["expiresAt"].as_str().unwrap().ends_with('Z'));
    assert_eq!(
        send(
            &h.state,
            "POST",
            authorize,
            Some(FOUNDER),
            Some(json!({ "space": space, "endpoint": "http://plain.test" }))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            authorize,
            Some(FOUNDER),
            Some(json!({ "space": space }))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &h.state,
            "POST",
            authorize,
            Some(STRANGER),
            Some(json!({ "space": space, "endpoint": "https://x.test" }))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, _, _) = send_raw(
        &h.state,
        "POST",
        authorize,
        Some(FOUNDER),
        Some(("application/json", b"nope".to_vec())),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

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
    assert_eq!(
        send(
            &h.state,
            "GET",
            "/xrpc/com.atproto.space.listWriters?space=at://did:plc:x/space/a.b.c/d",
            None,
            None
        )
        .await
        .1["error"],
        "SpaceNotFound"
    );

    h.hook.0.lock().unwrap().clear();
    let update = "/xrpc/com.atproto.space.notifyRepoUpdate";
    let (status, _) = send(
        &h.state,
        "POST",
        update,
        Some("did:plc:writer"),
        Some(json!({ "space": space, "repo": "did:plc:writer", "rev": "3kabc" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, out) = send(
        &h.state,
        "POST",
        update,
        Some("did:plc:liar"),
        Some(json!({ "space": space, "repo": "did:plc:writer", "rev": "3kabd" })),
    )
    .await;
    assert_eq!(out["error"], "InvalidToken");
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
        ("registerNotify", "authorizeSpaceSync"),
    ] {
        let body = json!({ "space": HOSTED_SPACE, "repo": "did:plc:w", "rev": "3k", "endpoint": "https://s.test" });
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
