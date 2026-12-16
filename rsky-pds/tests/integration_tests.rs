use crate::common::{create_account, get_admin_token};
use rocket::http::{ContentType, Header, Status};
use rsky_lexicon::com::atproto::server::CreateInviteCodeOutput;
use rsky_pds::config::ServerConfig;
use serde_json::json;

mod common;

#[tokio::test]
async fn test_index() {
    let (_dir, client) = common::get_client().await;
    let response = client.get("/").dispatch().await;
    assert_eq!(response.status(), Status::Ok);
}

#[tokio::test]
async fn test_health() {
    let (_dir, client) = common::get_client().await;
    let response = client.get("/xrpc/_health").dispatch().await;
    assert_eq!(response.status(), Status::Ok);
}

#[tokio::test]
async fn test_robots_txt() {
    let (_dir, client) = common::get_client().await;
    let response = client.get("/robots.txt").dispatch().await;
    let response_status = response.status();
    let response_body = response.into_string().await.unwrap();
    assert_eq!(response_status, Status::Ok);
    assert_eq!(
        response_body,
        "# Hello!\n\n# Crawling the public API is allowed\nUser-agent: *\nAllow: /"
    );
}

#[tokio::test]
async fn resolve_handle_separates_unresolvable_from_internal_failure() {
    let (dir, client) = common::get_client().await;
    let resolve = |handle: &str| {
        client
            .get(format!(
                "/xrpc/com.atproto.identity.resolveHandle?handle={handle}"
            ))
            .dispatch()
    };

    let response = resolve("nobody.rsky.com").await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "HandleNotFound");
    assert_eq!(body["message"], "Unable to resolve handle");

    let response = resolve("nobody.example.test").await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "InvalidRequest");
    assert_eq!(body["message"], "Unable to resolve handle");

    let response = resolve("not_a_handle").await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "InvalidHandle");

    rusqlite::Connection::open(dir.path().join("account.sqlite"))
        .unwrap()
        .execute_batch("DROP TABLE actor")
        .unwrap();
    let response = resolve("nobody.rsky.com").await;
    assert_eq!(response.status(), Status::InternalServerError);
}

#[tokio::test]
async fn test_create_invite_code() {
    let (_dir, client) = common::get_client().await;
    let input = json!({
        "useCount": 1
    });

    let response = client
        .post("/xrpc/com.atproto.server.createInviteCode")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(input.to_string())
        .dispatch()
        .await;
    let response_status = response.status();

    assert_eq!(response_status, Status::Ok);
    response
        .into_json::<CreateInviteCodeOutput>()
        .await
        .unwrap();
}

#[tokio::test]
async fn test_create_invite_code_and_account() {
    let (_dir, client) = common::get_client().await;
    let domain = client
        .rocket()
        .state::<ServerConfig>()
        .unwrap()
        .identity
        .service_handle_domains
        .first()
        .unwrap();

    let input = json!({
        "useCount": 1
    });

    let response = client
        .post("/xrpc/com.atproto.server.createInviteCode")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(input.to_string())
        .dispatch()
        .await;
    let invite_code = response
        .into_json::<CreateInviteCodeOutput>()
        .await
        .unwrap()
        .code;

    let account_input = json!({
        "did": "did:plc:khvyd3oiw46vif5gm7hijslk",
        "email": "foo@example.com",
        "handle": format!("foo{domain}"),
        "password": "password",
        "inviteCode": invite_code
    });

    let response = client
        .post("/xrpc/com.atproto.server.createAccount")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(account_input.to_string())
        .dispatch()
        .await;
    let response_status = response.status();
    assert_eq!(response_status, Status::Ok);
}

#[tokio::test]
async fn test_create_session() {
    let (_dir, client) = common::get_client().await;

    let (username, password) = create_account(&client).await;

    // Valid Login
    let session_input = json!({
        "identifier": username,
        "password": password,
    });

    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(session_input.to_string())
        .dispatch()
        .await;
    let response_status = response.status();
    assert_eq!(response_status, Status::Ok);

    // Invalid Login
    let session_input = json!({
        "identifier": username,
        "password": password + "1",
    });

    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(session_input.to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Unauthorized);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "AuthenticationRequired");
    assert_eq!(body["message"], "Invalid identifier or password");
}

#[tokio::test]
async fn test_list_repos() {
    let (_dir, client) = common::get_client().await;
    create_account(&client).await;

    let response = client
        .get("/xrpc/com.atproto.sync.listRepos?limit=10")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["repos"].as_array().unwrap().len(), 1);
    assert_eq!(body["repos"][0]["did"], "did:plc:khvyd3oiw46vif5gm7hijslk");
}

#[tokio::test]
async fn test_get_invite_codes() {
    let (_dir, client) = common::get_client().await;
    create_account(&client).await;

    for sort in ["recent", "usage"] {
        let response = client
            .get(format!(
                "/xrpc/com.atproto.admin.getInviteCodes?sort={sort}&limit=10"
            ))
            .header(Header::new("Authorization", get_admin_token()))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        let body: serde_json::Value = response.into_json().await.unwrap();
        assert_eq!(body["codes"].as_array().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn test_liveness_options_and_catcher() {
    let (_dir, client) = common::get_client().await;

    let response = client.get("/xrpc/_health/live").dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.into_string().await.unwrap(), "ok");

    // CORS headers are attached to preflight responses by the fairing
    let response = client
        .options("/xrpc/com.atproto.server.createSession")
        .dispatch()
        .await;
    assert_eq!(
        response.headers().get_one("Access-Control-Allow-Origin"),
        Some("*")
    );

    // unhandled paths fall through to the default catcher, which answers
    // the status it was given
    let response = client.get("/does-not-exist").dispatch().await;
    assert_eq!(response.status(), Status::NotFound);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "NotFound");
}

async fn get_access_token(client: &rocket::local::asynchronous::Client) -> String {
    let (username, password) = create_account(client).await;
    let session_input = json!({
        "identifier": username,
        "password": password,
    });
    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(session_input.to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    body["accessJwt"].as_str().unwrap().to_string()
}

/// `listRecords` must return the record value itself and, like the reference,
/// a cursor on every non-empty page including the final one. Consumers treat
/// a nested `{uri, cid, value}` as a failed write, and clients paginate
/// until a page comes back empty.
/// A record posted without a `$type` is written under its collection's, as
/// the reference does; one naming another collection is a client error.
#[tokio::test]
async fn create_record_defaults_the_type_to_the_collection() {
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();
    let create = |body: serde_json::Value| {
        client
            .post("/xrpc/com.atproto.repo.createRecord")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .body(body.to_string())
            .dispatch()
    };

    let response = create(json!({
        "repo": did,
        "collection": "app.bsky.feed.post",
        "rkey": "untyped",
        "record": {"text": "hello postman", "createdAt": "2026-09-22T15:20:14.000Z", "langs": ["en"]}
    }))
    .await;
    assert_eq!(response.status(), Status::Ok);
    let response = client
        .get(format!(
            "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=untyped"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let record: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(record["value"]["$type"], "app.bsky.feed.post");
    assert_eq!(record["value"]["text"], "hello postman");

    let response = create(json!({
        "repo": did,
        "collection": "app.bsky.feed.post",
        "rkey": "mistyped",
        "record": {"$type": "app.bsky.feed.like", "text": "x", "createdAt": "2026-09-22T15:20:14.000Z"}
    }))
    .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "InvalidRequest");
    assert_eq!(
        body["message"],
        "Invalid $type: expected app.bsky.feed.post, got app.bsky.feed.like"
    );
}

/// `bytes` and raw links in a record body are stored natively (a CBOR byte
/// string and a tag-42 link, so the CID matches what the client computed)
/// and served back in their data model JSON forms, `{"$bytes": base64}` and
/// `{"$link": cid}`, never as integer arrays.
#[tokio::test]
async fn bytes_and_links_round_trip_in_their_json_forms() {
    use rsky_repo::storage::Ipld;
    use std::collections::BTreeMap;

    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();
    let link = "bafkreiey6e2xp4ncufvsyfmubucbsz5xujbc7lguospuziohtgfdik3pr4";
    let key: Vec<u8> = (0..32).collect();
    let key_b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let response = client
        .post("/xrpc/com.atproto.repo.createRecord")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "repo": did,
                "collection": "com.example.declaration",
                "rkey": "self",
                "record": {
                    "$type": "com.example.declaration",
                    "currentKey": {"$bytes": format!("{key_b64}=")},
                    "prev": {"$link": link},
                }
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let created: serde_json::Value = response.into_json().await.unwrap();

    // the block is the same DAG-CBOR any other implementation would write
    let expected = Ipld::Map(BTreeMap::from([
        (
            "$type".to_owned(),
            Ipld::String("com.example.declaration".to_owned()),
        ),
        ("currentKey".to_owned(), Ipld::Bytes(key)),
        ("prev".to_owned(), Ipld::Link(link.parse().unwrap())),
    ]));
    let expected_cid = rsky_common::ipld::cid_for_cbor(&expected).unwrap();
    assert_eq!(created["cid"], expected_cid.to_string());

    let response = client
        .get(format!(
            "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=com.example.declaration&rkey=self"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let record: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(record["value"]["currentKey"], json!({"$bytes": key_b64}));
    assert_eq!(record["value"]["prev"], json!({"$link": link}));

    let response = client
        .get(format!(
            "/xrpc/com.atproto.repo.listRecords?repo={did}&collection=com.example.declaration"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let listed: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(
        listed["records"][0]["value"]["currentKey"],
        json!({"$bytes": key_b64})
    );
}

#[tokio::test]
async fn test_list_records_has_direct_values_and_reference_cursors() {
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";
    // Accounts created with a supplied did start deactivated; writes need it live.
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();

    for rkey in ["one", "two"] {
        let response = client
            .post("/xrpc/com.atproto.repo.createRecord")
            .header(ContentType::JSON)
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .body(
                json!({
                    "repo": did,
                    "collection": "com.example.record",
                    "rkey": rkey,
                    "validate": false,
                    "record": {"$type": "com.example.record", "text": rkey}
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok, "create {rkey}");
    }

    let response = client
        .get(format!(
            "/xrpc/com.atproto.repo.listRecords?repo={did}&collection=com.example.record&limit=1"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let first: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(first["records"].as_array().unwrap().len(), 1);
    assert_eq!(first["records"][0]["value"]["$type"], "com.example.record");
    assert!(first["records"][0]["value"].get("value").is_none());
    let cursor = first["cursor"].as_str().expect("full page has a cursor");

    let response = client
        .get(format!(
            "/xrpc/com.atproto.repo.listRecords?repo={did}&collection=com.example.record&limit=1&cursor={cursor}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let final_page: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(final_page["records"].as_array().unwrap().len(), 1);
    let final_cursor = final_page["cursor"]
        .as_str()
        .expect("final page has a cursor");
    assert_eq!(final_cursor, "one");

    let response = client
        .get(format!(
            "/xrpc/com.atproto.repo.listRecords?repo={did}&collection=com.example.record&limit=1&cursor={final_cursor}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let empty: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(empty["records"].as_array().unwrap().len(), 0);
    assert!(empty.get("cursor").is_none(), "{empty}");
}

#[tokio::test]
async fn test_check_signup_queue() {
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;

    let response = client
        .get("/xrpc/com.atproto.temp.checkSignupQueue")
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["activated"], true);
    assert!(body.get("placeInQueue").is_none());

    // requires auth
    let response = client
        .get("/xrpc/com.atproto.temp.checkSignupQueue")
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);
}

#[tokio::test]
async fn test_get_head_and_get_checkout() {
    let (_dir, client) = common::get_client().await;
    create_account(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";

    // accounts created with a supplied did start deactivated
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();

    let response = client
        .get(format!("/xrpc/com.atproto.sync.getHead?did={did}"))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert!(!body["root"].as_str().unwrap().is_empty());

    let response = client
        .get("/xrpc/com.atproto.sync.getHead?did=did:plc:doesnotexist")
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);

    let response = client
        .get(format!("/xrpc/com.atproto.sync.getCheckout?did={did}"))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        response.headers().get_one("Content-Type"),
        Some("application/vnd.ipld.car")
    );
    assert!(!response.into_bytes().await.unwrap().is_empty());

    let response = client
        .get("/xrpc/com.atproto.sync.getCheckout?did=did:plc:doesnotexist")
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);
}

#[tokio::test]
async fn test_get_account_infos() {
    let (_dir, client) = common::get_client().await;
    create_account(&client).await;

    let response = client
        .get("/xrpc/com.atproto.admin.getAccountInfos?dids=did:plc:khvyd3oiw46vif5gm7hijslk&dids=did:plc:doesnotexist")
        .header(Header::new("Authorization", get_admin_token()))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    let infos = body["infos"].as_array().unwrap();
    // missing accounts are skipped
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0]["did"], "did:plc:khvyd3oiw46vif5gm7hijslk");

    // requires moderator auth
    let response = client
        .get("/xrpc/com.atproto.admin.getAccountInfos?dids=did:plc:khvyd3oiw46vif5gm7hijslk")
        .dispatch()
        .await;
    assert_ne!(response.status(), Status::Ok);
}

#[tokio::test]
async fn test_create_report() {
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;

    // reasonType must not be empty
    let response = client
        .post("/xrpc/com.atproto.moderation.createReport")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "reasonType": " ",
                "subject": {
                    "$type": "com.atproto.admin.defs#repoRef",
                    "did": "did:plc:khvyd3oiw46vif5gm7hijslk"
                }
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "InvalidRequest");

    // the pinned test report service is a localhost url, which the proxy
    // rejects before any request is made
    let response = client
        .post("/xrpc/com.atproto.moderation.createReport")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "reasonType": "com.atproto.moderation.defs#reasonSpam",
                "reason": "spam",
                "subject": {
                    "$type": "com.atproto.repo.strongRef",
                    "uri": "at://did:plc:khvyd3oiw46vif5gm7hijslk/app.bsky.feed.post/abc",
                    "cid": "bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4"
                }
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "InvalidRequest");
}

#[tokio::test]
async fn test_unregister_push() {
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;

    // proxied to the configured (mock) appview
    let response = client
        .post("/xrpc/app.bsky.notification.unregisterPush")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "serviceDid": "did:web:appview.invalid",
                "token": "push-token",
                "platform": "web",
                "appId": "xyz.blueskyweb.app"
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);

    let response = client
        .post("/xrpc/app.bsky.notification.unregisterPush")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "serviceDid": "did:web:api.example.com",
                "token": "push-token",
                "platform": "blackberry",
                "appId": "xyz.blueskyweb.app"
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
}

/// A query this server does not implement is handed to the proxy with the
/// caller's credentials, where the outbound network policy applies: the
/// mock appview is plain http on loopback, which it refuses.
#[tokio::test]
async fn unknown_queries_reach_the_proxy_and_its_network_policy() {
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;
    let response = client
        .get("/xrpc/app.bsky.notification.listNotifications?limit=5")
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value =
        serde_json::from_str(&response.into_string().await.unwrap()).unwrap();
    assert_eq!(body["error"], "InvalidRequest");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Invalid service url"),
        "{body}"
    );
}

#[tokio::test]
async fn test_identity_resolution() {
    let (_dir, client) = common::get_client().await;
    create_account(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";
    let domain = client
        .rocket()
        .state::<ServerConfig>()
        .unwrap()
        .identity
        .service_handle_domains
        .first()
        .unwrap()
        .clone();
    let handle = format!("foo{domain}");

    // local handle lookups only see active accounts
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();

    let response = client
        .get(format!("/xrpc/com.atproto.identity.resolveDid?did={did}"))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["didDoc"]["id"], did);

    // DID input: handle bi-directionally verified via the local account store
    let response = client
        .get(format!(
            "/xrpc/com.atproto.identity.resolveIdentity?identifier={did}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["did"], did);
    assert_eq!(body["handle"], handle.as_str());
    assert_eq!(body["didDoc"]["id"], did);

    // handle input resolves to the same identity
    let response = client
        .get(format!(
            "/xrpc/com.atproto.identity.resolveIdentity?identifier={handle}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["did"], did);
    assert_eq!(body["handle"], handle.as_str());

    // refreshIdentity bypasses the cache and returns the same identity
    let response = client
        .post("/xrpc/com.atproto.identity.refreshIdentity")
        .header(ContentType::JSON)
        .body(json!({ "identifier": did }).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["did"], did);
    assert_eq!(body["handle"], handle.as_str());

    // unsupported DID methods resolve to DidNotFound
    let response = client
        .get("/xrpc/com.atproto.identity.resolveDid?did=did:example:abc")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "DidNotFound");

    let response = client
        .get("/xrpc/com.atproto.identity.resolveIdentity?identifier=did:example:abc")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "DidNotFound");

    let response = client
        .get(
            "/xrpc/com.atproto.identity.resolveIdentity?identifier=nobody.invalid-host.example.com",
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::BadRequest);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["error"], "HandleNotFound");

    // a second account whose handle is not claimed by its (mock) DID document
    // fails bi-directional verification in both directions
    let bar_did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
    let bar_handle = format!("bar{domain}");
    let invite = client
        .post("/xrpc/com.atproto.server.createInviteCode")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(json!({ "useCount": 1 }).to_string())
        .dispatch()
        .await
        .into_json::<CreateInviteCodeOutput>()
        .await
        .unwrap()
        .code;
    let response = client
        .post("/xrpc/com.atproto.server.createAccount")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(
            json!({
                "did": bar_did,
                "email": "bar@example.com",
                "handle": bar_handle,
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
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(bar_did)
        .await
        .unwrap();

    let response = client
        .get(format!(
            "/xrpc/com.atproto.identity.resolveIdentity?identifier={bar_did}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["did"], bar_did);
    assert_eq!(body["handle"], "handle.invalid");

    let response = client
        .get(format!(
            "/xrpc/com.atproto.identity.resolveIdentity?identifier={bar_handle}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    assert_eq!(body["did"], bar_did);
    assert_eq!(body["handle"], "handle.invalid");
}

/// An authorization server resolving an `include:` permission set reaches for
/// this method, unauthenticated, and needs a proof either way: absence is
/// answered with a CAR that proves it, not with an error. Its absence on a PDS
/// surfaces two hops away as an opaque `invalid_scope`, naming neither the
/// method nor the host.
#[tokio::test]
async fn test_sync_get_record_proves_presence_and_absence_anonymously() {
    let (_dir, client) = common::get_client().await;
    create_account(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();

    for rkey in ["self", "nothing-was-ever-written-here"] {
        let response = client
            .get(format!(
                "/xrpc/com.atproto.sync.getRecord?did={did}&collection=com.atproto.lexicon.schema&rkey={rkey}"
            ))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok, "rkey {rkey}");
        assert_eq!(
            response.headers().get_one("Content-Type"),
            Some("application/vnd.ipld.car")
        );
        assert!(
            !response.into_bytes().await.unwrap().is_empty(),
            "the CAR carries the blocks that prove the answer"
        );
    }
}

/// applyWrites must answer with a JSON object {commit, results}, not an empty
/// 200. A client that requires JSON reads an empty body as a failed write and
/// retries, duplicating records — the bug bulleted.app hit.
#[tokio::test]
async fn test_apply_writes_returns_commit_and_results() {
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();

    let response = client
        .post("/xrpc/com.atproto.repo.applyWrites")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "repo": did,
                "validate": false,
                "writes": [{
                    "$type": "com.atproto.repo.applyWrites#create",
                    "collection": "com.example.record",
                    "rkey": "aw1",
                    "value": {"$type": "com.example.record", "text": "batch"}
                }]
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.expect("a JSON body, not empty");
    assert!(body["commit"]["cid"].is_string(), "{body}");
    assert!(body["commit"]["rev"].is_string(), "{body}");
    let results = body["results"].as_array().expect("results array");
    assert_eq!(results.len(), 1);
    assert_eq!(
        results[0]["$type"],
        "com.atproto.repo.applyWrites#createResult"
    );
    assert!(results[0]["uri"]
        .as_str()
        .unwrap()
        .ends_with("/com.example.record/aw1"));
    assert!(results[0]["cid"].is_string());
}

#[tokio::test]
async fn test_delete_record_returns_commit_or_empty_object() {
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();

    let response = client
        .post("/xrpc/com.atproto.repo.createRecord")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "repo": did,
                "collection": "com.example.record",
                "rkey": "del1",
                "validate": false,
                "record": {"$type": "com.example.record", "text": "gone"}
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);

    let delete = json!({
        "repo": did,
        "collection": "com.example.record",
        "rkey": "del1"
    })
    .to_string();

    let response = client
        .post("/xrpc/com.atproto.repo.deleteRecord")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(delete.clone())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::JSON));
    let body: serde_json::Value = response.into_json().await.expect("a JSON body, not empty");
    assert!(body["commit"]["cid"].is_string(), "{body}");
    assert!(body["commit"]["rev"].is_string(), "{body}");
    assert_eq!(body.as_object().unwrap().len(), 1, "{body}");

    let response = client
        .post("/xrpc/com.atproto.repo.deleteRecord")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(delete)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(response.content_type(), Some(ContentType::JSON));
    let body: serde_json::Value = response.into_json().await.expect("a JSON body, not empty");
    assert_eq!(body, json!({}));
}

/// `swapCommit` and `swapRecord` name what the caller last saw, and a write is
/// made only while that still holds.
#[tokio::test]
async fn writes_are_made_only_over_the_commit_and_record_they_name() {
    const STALE: &str = "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a";
    const COLLECTION: &str = "com.example.record";
    let (_dir, client) = common::get_client().await;
    let token = get_access_token(&client).await;
    let did = "did:plc:khvyd3oiw46vif5gm7hijslk";
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();
    let post = |method: &str, body: serde_json::Value| {
        let request = client
            .post(format!("/xrpc/com.atproto.repo.{method}"))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .body(body.to_string());
        async move {
            let response = request.dispatch().await;
            let status = response.status();
            let body: serde_json::Value = response.into_json().await.unwrap_or_default();
            (status, body)
        }
    };
    let latest = || async {
        let response = client
            .get(format!("/xrpc/com.atproto.sync.getLatestCommit?did={did}"))
            .dispatch()
            .await;
        let body: serde_json::Value = response.into_json().await.unwrap();
        body["cid"].as_str().unwrap().to_string()
    };
    let record = json!({"$type": COLLECTION, "text": "swap"});
    let create = |rkey: &str, swap: Option<&str>| {
        let body = json!({
            "repo": did, "collection": COLLECTION, "rkey": rkey, "validate": false,
            "record": record, "swapCommit": swap
        });
        post("createRecord", body)
    };
    let (status, first) = create("swap1", None).await;
    assert_eq!(status, Status::Ok, "{first}");
    let head = latest().await;

    let (status, body) = create("swap2", Some(STALE)).await;
    assert_ne!(status, Status::Ok, "{body}");
    let (status, second) = create("swap2", Some(&head)).await;
    assert_eq!(status, Status::Ok, "{second}");
    let head = latest().await;

    let batch = |swap: &str| {
        let body = json!({
            "repo": did, "validate": false, "swapCommit": swap,
            "writes": [{
                "$type": "com.atproto.repo.applyWrites#create",
                "collection": COLLECTION, "rkey": "swap3", "value": record
            }]
        });
        post("applyWrites", body)
    };
    let (status, body) = batch(STALE).await;
    assert_ne!(status, Status::Ok, "{body}");
    let (status, third) = batch(&head).await;
    assert_eq!(status, Status::Ok, "{third}");
    let head = third["commit"]["cid"].as_str().unwrap();
    assert_eq!(head, latest().await);

    let delete = |commit: &str, cid: &str| {
        let body = json!({
            "repo": did, "collection": COLLECTION, "rkey": "swap1",
            "swapCommit": commit, "swapRecord": cid
        });
        post("deleteRecord", body)
    };
    let cid = first["cid"].as_str().unwrap();
    for (commit, record) in [(STALE, cid), (head, STALE)] {
        let (status, body) = delete(commit, record).await;
        assert_ne!(status, Status::Ok, "{body}");
    }
    let (status, body) = delete(head, cid).await;
    assert_eq!(status, Status::Ok, "{body}");
    let head = body["commit"]["cid"].as_str().unwrap();

    let response = client
        .get(format!(
            "/xrpc/com.atproto.sync.getRecord?did={did}&collection={COLLECTION}&rkey=swap2&commit={head}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
}
