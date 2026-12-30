//! Runs in its own test binary (separate process) because it configures the
//! oplog retention window through the process environment.

use rocket::http::{ContentType, Header, Status};
use rsky_pds::account_manager::AccountManager;
use rsky_pds::config::ServerConfig;
use serde_json::{json, Value};

mod common;

const DID: &str = "did:plc:oplogwindowaaaaaaaaaaaaa";
const SPACE_TYPE: &str = "com.example.forum";
const COLLECTION: &str = "com.example.post";

#[tokio::test]
async fn compacted_history_over_the_wire() {
    std::env::set_var("PDS_SPACE_OPLOG_WINDOW", "2");
    let (_dir, client) = common::get_client().await;

    // account setup
    let domain = client
        .rocket()
        .state::<ServerConfig>()
        .unwrap()
        .identity
        .service_handle_domains
        .first()
        .unwrap()
        .clone();
    let invite = client
        .post("/xrpc/com.atproto.server.createInviteCode")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", common::get_admin_token()))
        .body(json!({"useCount": 1}).to_string())
        .dispatch()
        .await
        .into_json::<Value>()
        .await
        .unwrap()["code"]
        .as_str()
        .unwrap()
        .to_string();
    let response = client
        .post("/xrpc/com.atproto.server.createAccount")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", common::get_admin_token()))
        .body(
            json!({
                "did": DID,
                "email": "oplog@example.com",
                "handle": format!("oplog{domain}"),
                "password": "password",
                "inviteCode": invite
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    client
        .rocket()
        .state::<AccountManager>()
        .unwrap()
        .activate_account(DID)
        .await
        .unwrap();
    let token = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(json!({"identifier": format!("oplog{domain}"), "password": "password"}).to_string())
        .dispatch()
        .await
        .into_json::<Value>()
        .await
        .unwrap()["accessJwt"]
        .as_str()
        .unwrap()
        .to_string();
    let auth = Header::new("Authorization", format!("Bearer {token}"));

    let space = format!("at://{DID}/space/{SPACE_TYPE}/self");
    // Created before it is written to: the authority may not write into a
    // space that does not exist. This test used to rely on the first write
    // bringing the space into being, which left a repo with no definition.
    let created = client
        .post("/xrpc/com.atproto.space.createSpace")
        .header(ContentType::JSON)
        .header(auth.clone())
        .body(
            json!({
                "spaceType": SPACE_TYPE,
                "skey": "self",
                "policy": {"$type": "com.atproto.personalspace.policy"},
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(created.status(), Status::Ok);
    let mut revs: Vec<String> = Vec::new();
    for i in 0..5 {
        let response = client
            .post("/xrpc/com.atproto.space.createRecord")
            .header(ContentType::JSON)
            .header(auth.clone())
            .body(
                json!({
                    "space": space,
                    "repo": DID,
                    "collection": COLLECTION,
                    "rkey": format!("3k{i}"),
                    "record": {"text": format!("post {i}")}
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        // `createRecord` answers the `uri` and `cid` its lexicon declares and
        // nothing more, so the rev each write produced is read from
        // `getLatestCommit`, whose lexicon does declare a commit.
        let head = client
            .get(format!(
                "/xrpc/com.atproto.space.getLatestCommit?space={space}&repo={DID}"
            ))
            .header(auth.clone())
            .dispatch()
            .await;
        assert_eq!(head.status(), Status::Ok);
        let body: Value = head.into_json().await.unwrap();
        revs.push(body["commit"]["rev"].as_str().unwrap().to_string());
    }

    // full-history requests fail once compaction has dropped revisions
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.listRepoOps?space={space}&repo={DID}"
        ))
        .header(auth.clone())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "HistoryUnavailable");

    // requests below the floor fail too
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.listRepoOps?space={space}&repo={DID}&since={}",
            revs[0]
        ))
        .header(auth.clone())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);

    // The beta has no such error: a syncer is given what is kept, with the
    // current commit, whose digest its copy will not reach.
    for since in ["".to_string(), format!("&since={}", revs[0])] {
        let response = client
            .get(format!(
                "/xrpc/com.atproto.space.listRepoOps\
                 ?space=at:space/{DID}/{SPACE_TYPE}/self&repo={DID}{since}"
            ))
            .header(auth.clone())
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let body: Value = response.into_json().await.unwrap();
        let ops = body["ops"].as_array().unwrap();
        let kept: Vec<&str> = ops.iter().map(|op| op["rev"].as_str().unwrap()).collect();
        assert_eq!(kept, revs[3..]);
        assert_eq!(body["commit"]["rev"], revs[4]);
    }

    // requests at or after the floor are served with the current commit
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.listRepoOps?space={space}&repo={DID}&since={}",
            revs[3]
        ))
        .header(auth)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = response.into_json().await.unwrap();
    assert_eq!(body["ops"].as_array().unwrap().len(), 1);
    assert!(body.get("commit").is_some());
    std::env::remove_var("PDS_SPACE_OPLOG_WINDOW");
}
