//! Registering for notifications through `com.atproto.space.authorizeSpaceSync`
//! (0016 beta, proposal §Registering for notifications). Before creating a
//! registration the space host calls `confirmRegistration` on the syncer's
//! endpoint with the token, the space and a random challenge, and the syncer
//! echoes the challenge; otherwise the request is refused
//! (`RegistrationNotConfirmed`). A registration is identified by its endpoint
//! and token together, and each authorization carrying the same pair renews
//! it without confirming again.
//!
//! The syncer here is a local wiremock server, which the outbound transport
//! only reaches in development mode: every test in this binary sets
//! `PDS_DEV_MODE` before the server makes its first outbound request.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rsky_pds::actor_store::blobstore::BlobstoreFactory;
use rsky_pds::actor_store::space::{
    NewSyncRegistration, Subscriber, MAX_ACCOUNT_REGISTRATIONS, MAX_ANONYMOUS_REGISTRATIONS,
    MAX_SUBSCRIBERS,
};
use rsky_pds::actor_store::{ActorStore, ActorStoreReader};
use rsky_pds::write_notices::WriteNotices;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

mod common;
use common::oauth::*;

/// The account the OAuth helpers sign in as.
const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const SPACE_TYPE: &str = "com.example.forum";
const AUTHORIZE: &str = "/xrpc/com.atproto.space.authorizeSpaceSync";
const CONFIRM: &str = "/xrpc/com.atproto.space.confirmRegistration";

fn space() -> String {
    format!("at:space/{DID}/{SPACE_TYPE}/main")
}

/// The space as the alpha names it, and as it is stored.
fn alpha_space() -> String {
    format!("at://{DID}/space/{SPACE_TYPE}/main")
}

const FOREVER: &str = "2999-01-01T00:00:00.000Z";
const LONG_AGO: &str = "2000-01-01T00:00:00.000Z";

/// The space authority's store.
async fn authority(client: &Client) -> ActorStoreReader {
    let blobstore = client.rocket().state::<BlobstoreFactory>().unwrap();
    let stores = client.rocket().state::<ActorStore>().unwrap();
    stores
        .read(DID.to_string(), blobstore.blobstore(DID.to_string()))
        .await
        .unwrap()
}

/// Register `endpoint` and `token` for the space in the authority's store,
/// active until `expires_at`, on the delegation of `account`.
async fn put_registration(
    client: &Client,
    endpoint: &str,
    token: &str,
    expires_at: &str,
    account: Option<&str>,
) {
    let new = NewSyncRegistration {
        endpoint: endpoint.to_string(),
        token: token.to_string(),
        expires_at: expires_at.to_string(),
        jti: "jti".to_string(),
        account: account.map(str::to_string),
    };
    let store = authority(client).await.space;
    let registered = store.put_sync_registration(&alpha_space(), new).await;
    assert!(registered.unwrap());
}

/// Register a syncer for the space as the alpha's registerNotify does.
async fn put_subscriber(client: &Client, endpoint: &str, service: &str) {
    let subscriber = Subscriber {
        endpoint: endpoint.to_string(),
        service: service.to_string(),
    };
    let store = authority(client).await.space;
    let put = store
        .put_subscriber(&alpha_space(), subscriber, FOREVER)
        .await;
    assert!(put.unwrap());
}

/// Wait for the notices under way.
async fn notices_sent(client: &Client) {
    let notices = client.rocket().state::<WriteNotices>().unwrap();
    notices.syncers.first_attempts_made().await;
}

fn credential_key() -> String {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let key = p256::SecretKey::from_slice(&[0x51; 32]).unwrap();
    rsky_crypto::did::format_did_key(
        rsky_crypto::constants::P256_JWT_ALG.to_string(),
        key.public_key().to_encoded_point(true).as_bytes().to_vec(),
    )
    .unwrap()
}

/// A server with the OAuth test account and a memberspace it owns that anyone
/// may read, so authorizing needs no delegation token.
async fn setup_with_token() -> (tempfile::TempDir, Client, String) {
    std::env::set_var("PDS_DEV_MODE", "true");
    let (dir, client) = get_oauth_client().await;
    create_active_account(&client).await;
    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(json!({"identifier": "foo@example.com", "password": "password"}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = response.into_json().await.unwrap();
    let token = body["accessJwt"].as_str().unwrap().to_string();
    let status = client
        .post("/xrpc/com.atproto.space.createSpace")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "spaceType": SPACE_TYPE,
                "skey": "main",
                "policy": {"$type": "com.atproto.memberspace.policy", "publicRead": true}
            })
            .to_string(),
        )
        .dispatch()
        .await
        .status();
    assert_eq!(status, Status::Ok);
    (dir, client, token)
}

async fn setup() -> (tempfile::TempDir, Client) {
    let (dir, client, _) = setup_with_token().await;
    (dir, client)
}

async fn authorize(client: &Client, notify: Value) -> (Status, Value) {
    authorize_on(client, notify, None).await
}

/// Authorize syncing the space on a delegation token.
async fn authorize_on(
    client: &Client,
    notify: Value,
    delegation_token: Option<String>,
) -> (Status, Value) {
    let body = json!({
        "space": space(),
        "credentialKey": credential_key(),
        "delegationToken": delegation_token,
        "notify": notify
    });
    let response = client
        .post(AUTHORIZE)
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    let status = response.status();
    (status, response.into_json().await.unwrap_or(Value::Null))
}

/// A syncer that echoes the challenge, or answers another one.
struct Syncer {
    echo: bool,
}

impl Respond for Syncer {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let challenge = if self.echo {
            body["challenge"].clone()
        } else {
            json!("not the challenge")
        };
        ResponseTemplate::new(200).set_body_json(json!({ "challenge": challenge }))
    }
}

async fn syncer(echo: bool) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(CONFIRM))
        .respond_with(Syncer { echo })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(NOTIFY))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    server
}

const NOTIFY: &str = "/xrpc/com.atproto.space.notifySpaceUpdate";

/// The notifySpaceUpdate calls the syncer received, once `count` have
/// arrived (deliveries are asynchronous) or five seconds have passed.
async fn space_updates(server: &MockServer, count: usize) -> Vec<Value> {
    for _ in 0..50 {
        let updates: Vec<Value> = server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| request.url.path() == NOTIFY)
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .collect();
        if updates.len() >= count {
            return updates;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == NOTIFY)
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

async fn create_post(client: &Client, token: &str, rkey: &str) -> Value {
    let response = client
        .post("/xrpc/com.atproto.space.createRecord")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({
                "space": space(),
                "repo": DID,
                "collection": "com.example.post",
                "rkey": rkey,
                "record": {"text": rkey}
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    response.into_json().await.unwrap()
}

/// The repo's current revision.
///
/// `createRecord` answers the `uri` and `cid` its lexicon declares and nothing
/// more, so a test that needs the rev a write produced reads it from
/// `getLatestCommit`, whose lexicon does declare a commit.
async fn head_rev(client: &Client, token: &str) -> String {
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.getLatestCommit?space={}&repo={DID}",
            space()
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = response.into_json().await.unwrap();
    body["commit"]["rev"].as_str().unwrap().to_string()
}

/// The confirmRegistration calls the syncer received.
async fn confirmations(server: &MockServer) -> Vec<Value> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == CONFIRM)
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

#[tokio::test]
async fn a_new_registration_is_confirmed_and_a_renewal_is_not() {
    let (_dir, client) = setup().await;
    let server = syncer(true).await;
    let notify = json!({"endpoint": server.uri(), "token": "token-one"});

    let (status, body) = authorize(&client, notify.clone()).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert!(body["credential"].is_string(), "{body}");
    let calls = confirmations(&server).await;
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0]["space"], space());
    assert_eq!(calls[0]["token"], "token-one");
    let challenge = calls[0]["challenge"].as_str().unwrap();
    assert!(challenge.len() >= 16, "{challenge}");

    // The same endpoint and token renew the registration: no new confirmation.
    let (status, body) = authorize(&client, notify).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(confirmations(&server).await.len(), 1);

    // Another token is another registration, confirmed with a new challenge.
    let (status, body) = authorize(
        &client,
        json!({"endpoint": server.uri(), "token": "token-two"}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    let calls = confirmations(&server).await;
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1]["token"], "token-two");
    assert_ne!(calls[1]["challenge"], calls[0]["challenge"]);
}

#[tokio::test]
async fn an_unconfirmed_registration_is_refused() {
    let (_dir, client) = setup().await;

    // The syncer answers another challenge.
    let wrong = syncer(false).await;
    let (status, body) =
        authorize(&client, json!({"endpoint": wrong.uri(), "token": "token"})).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "RegistrationNotConfirmed", "{body}");

    // The syncer fails.
    let failing = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(CONFIRM))
        .respond_with(ResponseTemplate::new(500))
        .mount(&failing)
        .await;
    let (status, body) = authorize(
        &client,
        json!({"endpoint": failing.uri(), "token": "token"}),
    )
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "RegistrationNotConfirmed", "{body}");

    // Nothing was registered: the right syncer at the first endpoint would be
    // asked to confirm again.
    assert_eq!(confirmations(&wrong).await.len(), 1);
}

/// A registered syncer is told of each update to the space with
/// notifySpaceUpdate (proposal §Write notifications, §Registering for
/// notifications): a `repoWrite` with the repo's and the space's revisions,
/// the token it registered with, no service auth. Once its registration
/// lapses, the next update brings a `registrationExpired` in its place, once,
/// and then nothing until it reauthorizes, other than the space's deletion.
#[tokio::test]
async fn registered_syncers_are_told_of_updates_and_of_their_lapse() {
    let (_dir, client, token) = setup_with_token().await;
    let server = syncer(true).await;
    let (status, body) = authorize(
        &client,
        json!({"endpoint": server.uri(), "token": "token-one"}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");

    // A write: a repoWrite.
    create_post(&client, &token, "3kfirst").await;
    let first_rev = head_rev(&client, &token).await;
    let updates = space_updates(&server, 1).await;
    assert_eq!(updates.len(), 1, "{updates:?}");
    let update = &updates[0];
    assert_eq!(update["space"], space());
    assert_eq!(update["token"], "token-one");
    assert_eq!(
        update["update"]["$type"],
        "com.atproto.space.defs#repoWrite"
    );
    assert_eq!(update["update"]["repo"], DID);
    assert_eq!(update["update"]["repoRev"], first_rev);
    let space_rev = update["update"]["spaceRev"].as_str().unwrap().to_string();
    assert!(rsky_syntax::tid::is_valid_tid(&space_rev), "{update}");

    // The next carries the previous space revision.
    create_post(&client, &token, "3ksecond").await;
    let updates = space_updates(&server, 2).await;
    assert_eq!(updates[1]["update"]["prevSpaceRev"], space_rev.as_str());

    // The registration lapses: the next update is a registrationExpired,
    // once; the one after, nothing.
    put_registration(&client, &server.uri(), "token-one", LONG_AGO, None).await;
    create_post(&client, &token, "3kthird").await;
    let updates = space_updates(&server, 3).await;
    assert_eq!(updates.len(), 3, "{updates:?}");
    assert_eq!(
        updates[2]["update"]["$type"],
        "com.atproto.space.notifySpaceUpdate#registrationExpired"
    );
    assert!(updates[2]["update"]["spaceRev"].is_string(), "{updates:?}");
    create_post(&client, &token, "3kfourth").await;
    notices_sent(&client).await;
    assert_eq!(space_updates(&server, 3).await.len(), 3);

    // The space's deletion reaches it, lapsed as it is.
    let response = client
        .post("/xrpc/com.atproto.space.deleteSpace")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(json!({"space": space()}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let updates = space_updates(&server, 4).await;
    assert_eq!(updates.len(), 4, "{updates:?}");
    assert_eq!(
        updates[3]["update"]["$type"],
        "com.atproto.space.notifySpaceUpdate#spaceDeleted"
    );
}

/// A removal from the writer set reaches registered syncers as a
/// `repoRemoved` (proposal §The sync boundary).
#[tokio::test]
async fn registered_syncers_are_told_of_a_removed_writer() {
    let (_dir, client, token) = setup_with_token().await;
    let server = syncer(true).await;
    let (status, body) = authorize(
        &client,
        json!({"endpoint": server.uri(), "token": "token-one"}),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    create_post(&client, &token, "3kwritten").await;
    let written = space_updates(&server, 1).await;
    assert_eq!(written.len(), 1, "{written:?}");

    let response = client
        .post("/xrpc/com.atproto.space.removeWriter")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(json!({"space": space(), "repo": DID}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let updates = space_updates(&server, 2).await;
    assert_eq!(updates.len(), 2, "{updates:?}");
    let update = &updates[1]["update"];
    assert_eq!(
        update["$type"], "com.atproto.space.defs#repoRemoved",
        "{update}"
    );
    assert_eq!(update["repo"], DID);
    assert_eq!(update["prevSpaceRev"], written[0]["update"]["spaceRev"]);
    assert!(
        update["spaceRev"].as_str() > update["prevSpaceRev"].as_str(),
        "{update}"
    );
}

/// Requests the host can refuse without consuming a delegation token: a
/// `credentialKey` that is not a key, a notify token outside the lexicon's 1
/// to 512 characters, and a delegation token that does not decode. A space whose authority is not hosted here
/// is not one this host deleted, and goes on to be refused for want of a
/// grant.
#[tokio::test]
async fn malformed_authorizations_are_refused_up_front() {
    let (_dir, client) = setup().await;
    let post = |body: Value| {
        let client = &client;
        async move {
            let response = client
                .post(AUTHORIZE)
                .header(ContentType::JSON)
                .body(body.to_string())
                .dispatch()
                .await;
            let status = response.status();
            (
                status,
                response.into_json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };
    let (status, body) = post(json!({"space": space(), "credentialKey": "not-a-key"})).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "InvalidRequest", "{body}");
    for token in [String::new(), "t".repeat(513)] {
        let (status, body) = post(json!({
            "space": space(),
            "credentialKey": credential_key(),
            "notify": {"endpoint": "https://syncer.example", "token": token},
        }))
        .await;
        assert_eq!(status, Status::BadRequest, "{body}");
        assert_eq!(body["error"], "InvalidRequest", "{body}");
    }
    let (status, body) = post(json!({
        "space": space(),
        "credentialKey": credential_key(),
        "delegationToken": "not-a-jwt",
    }))
    .await;
    assert_eq!(status, Status::BadRequest, "{body}");
    // The name authorizeSpaceSync declares for a token it will not take.
    assert_eq!(body["error"], "InvalidDelegationToken", "{body}");
    let (status, body) = post(json!({
        "space": "at://did:plc:notheldhereaaaaaaaaaaaaa/space/com.example.forum/main",
        "credentialKey": credential_key(),
    }))
    .await;
    assert_ne!(status, Status::Ok, "{body}");
    assert_ne!(body["error"], "SpaceDeleted", "{body}");
}

const NOTIFY_WRITE: &str = "/xrpc/com.atproto.space.notifyWrite";

/// The notifyWrite calls `server` received, once `count` have arrived or
/// five seconds have passed.
async fn write_notices(server: &MockServer, count: usize) -> Vec<Value> {
    let received = || async {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| request.url.path() == NOTIFY_WRITE)
            .map(|request| serde_json::from_slice(&request.body).unwrap())
            .collect::<Vec<Value>>()
    };
    for _ in 0..50 {
        let notices = received().await;
        if notices.len() >= count {
            return notices;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    received().await
}

/// A syncer registered with the alpha's registerNotify is forwarded each
/// advance of the writer set with notifyWrite, carrying the space's sequence:
/// for a write on this host, and for a write notice (notifyRepoUpdate) another
/// host sent.
#[tokio::test]
async fn subscribers_are_forwarded_write_notices_with_the_space_sequence() {
    use rsky_common::tid::TID;
    let (_dir, client, token) = setup_with_token().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(NOTIFY_WRITE))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    put_subscriber(&client, &server.uri(), SYNCER).await;

    create_post(&client, &token, "3kforwarded").await;
    let notices = write_notices(&server, 1).await;
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0]["repo"], DID);
    assert!(notices[0]["spaceRev"].is_string(), "{notices:?}");

    // A notice of a later rev, as the account's own host would send it.
    let stores = client.rocket().state::<ActorStore>().unwrap();
    let keypair = stores.keypair(DID).await.unwrap();
    let rev = TID::from_time(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as usize
            + 1_000,
        0,
    )
    .to_string();
    let service_token = rsky_pds::space_auth::mint_space_service_token(
        &keypair,
        DID,
        DID,
        "com.atproto.space.notifyRepoUpdate",
    )
    .unwrap();
    let response = client
        .post("/xrpc/com.atproto.space.notifyRepoUpdate")
        .header(ContentType::JSON)
        .header(Header::new(
            "Authorization",
            format!("Bearer {service_token}"),
        ))
        .body(
            json!({
                "space": space(),
                "repo": DID,
                "repoRev": rev,
                "data": {"$bytes": "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA"}
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let notices = write_notices(&server, 2).await;
    assert_eq!(notices.len(), 2, "{notices:?}");
    assert_eq!(notices[1]["rev"], rev.as_str());
    assert_eq!(notices[1]["prevSpaceRev"], notices[0]["spaceRev"]);
}

/// The registrations the authority's store holds for the space, as
/// `(endpoint, token)`.
async fn registrations(client: &Client) -> Vec<(String, String)> {
    authority(client)
        .await
        .space
        .sync_registrations(&alpha_space())
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.endpoint, r.token))
        .collect()
}

/// A space host drops a registration early when it revokes the credential
/// from the registration's latest authorization, or denies the syncer when
/// it reauthorizes with it (0016 beta, §Registering for notifications). A
/// revocation of another credential, or a refusal for another registration,
/// leaves it.
#[tokio::test]
async fn a_revoked_or_denied_registration_is_dropped() {
    let (_dir, client, token) = setup_with_token().await;
    let server = syncer(true).await;
    let kept = json!({"endpoint": server.uri(), "token": "kept"});
    let revoked = json!({"endpoint": server.uri(), "token": "revoked"});
    let (status, body) = authorize(&client, kept.clone()).await;
    assert_eq!(status, Status::Ok, "{body}");
    let (status, body) = authorize(&client, revoked.clone()).await;
    assert_eq!(status, Status::Ok, "{body}");
    let credential = body["credential"].as_str().unwrap();
    let payload = credential.split('.').nth(1).unwrap();
    use base64::Engine;
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    let jti = claims["jti"].as_str().unwrap().to_string();
    assert_eq!(registrations(&client).await.len(), 2);

    // The authority, hosted here, revokes the credential the "revoked"
    // registration was last authorized with.
    let keypair = client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .keypair(DID)
        .await
        .unwrap();
    let service_token = rsky_pds::space_auth::mint_space_service_token(
        &keypair,
        DID,
        DID,
        "com.atproto.space.notifyCredentialsRevoked",
    )
    .unwrap();
    let response = client
        .post("/xrpc/com.atproto.space.notifyCredentialsRevoked")
        .header(ContentType::JSON)
        .header(Header::new(
            "Authorization",
            format!("Bearer {service_token}"),
        ))
        .body(json!({"space": space(), "credentials": [jti, "some-other-jti"]}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        registrations(&client).await,
        vec![(server.uri(), "kept".to_string())]
    );

    // The space stops admitting anonymous readers, so reauthorizing with the
    // "kept" registration, which brings no delegation token, is denied.
    let response = client
        .post("/xrpc/com.atproto.space.updateSpace")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({"space": space(), "policy": {"$type": "com.atproto.memberspace.policy"}})
                .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let (status, body) = authorize(&client, kept).await;
    assert_eq!(status, Status::BadRequest, "{body}");
    assert_eq!(body["error"], "SpaceNotFound", "{body}");
    assert_eq!(registrations(&client).await, vec![]);
}

async fn delete_space(client: &Client, token: &str) -> Status {
    client
        .post("/xrpc/com.atproto.space.deleteSpace")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(json!({"space": space()}).to_string())
        .dispatch()
        .await
        .status()
}

/// A delete that stopped after the space was deleted and before its syncers'
/// notices were kept is finished by repeating it.
#[tokio::test]
async fn repeating_an_interrupted_delete_tells_the_syncers_it_did_not() {
    let (_dir, client, token) = setup_with_token().await;
    let server = syncer(true).await;
    put_registration(&client, &server.uri(), "owed", FOREVER, None).await;
    let store = authority(&client).await.space;
    store.delete_space(&alpha_space()).await.unwrap();
    assert!(space_updates(&server, 0).await.is_empty());

    assert_eq!(delete_space(&client, &token).await, Status::Ok);
    let updates = space_updates(&server, 1).await;
    assert_eq!(updates.len(), 1, "{updates:?}");
    assert_eq!(
        updates[0]["update"]["$type"],
        "com.atproto.space.notifySpaceUpdate#spaceDeleted"
    );
    assert_eq!(registrations(&client).await, vec![]);
}

const REMOTE_WRITER: &str = "did:plc:remotewriteraaaaaaaaaaaa";

/// Deleting a space tells its registered syncers, not the hosts of its
/// members' repos (0016 beta, §Space deletion: "Members' repo hosts are not
/// notified on deletion"). The writer here is on another host, whose DID
/// document names a server that would see any notice.
#[tokio::test]
async fn deleting_a_space_does_not_notify_its_writers_hosts() {
    let (_dir, client, token) = setup_with_token().await;
    let writer_host = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&writer_host)
        .await;
    common::set_pds_endpoint(REMOTE_WRITER, &writer_host.uri());
    authority(&client)
        .await
        .space
        .upsert_writer(&alpha_space(), REMOTE_WRITER, "3kremoterev", None)
        .await
        .unwrap();

    assert_eq!(delete_space(&client, &token).await, Status::Ok);
    notices_sent(&client).await;
    let notices = writer_host.received_requests().await.unwrap();
    assert!(
        notices.is_empty(),
        "the writer's host was notified: {notices:?}"
    );
}

/// A space takes so many syncers on each account's delegation, and so many on
/// none. One more is refused the registration it asks for, and not the
/// credential it would get without one; a renewal always fits.
#[tokio::test]
async fn a_space_takes_so_many_registrations() {
    let (_dir, client, token) = setup_with_token().await;
    let server = syncer(true).await;
    let notify = |token: &str| json!({"endpoint": server.uri(), "token": token});
    let delegation_token = || async {
        let path = "/xrpc/com.atproto.space.getDelegationToken";
        let space = urlencoding::encode(&space()).to_string();
        let request = client.get(format!("{path}?space={space}"));
        let session = Header::new("Authorization", format!("Bearer {token}"));
        let response = request.header(session).dispatch().await;
        let body: Value = response.into_json().await.unwrap();
        body["token"].as_str().unwrap().to_string()
    };
    for (most, account) in [
        (MAX_ANONYMOUS_REGISTRATIONS, None),
        (MAX_ACCOUNT_REGISTRATIONS, Some(DID)),
    ] {
        let named = |n| format!("{}-{n}", account.unwrap_or("anonymous"));
        for n in 0..most {
            put_registration(&client, &server.uri(), &named(n), FOREVER, account).await;
        }
        for (token, taken) in [(named(0), true), (named(most), false)] {
            let delegation = match account {
                Some(_) => Some(delegation_token().await),
                None => None,
            };
            let (status, body) = authorize_on(&client, notify(&token), delegation).await;
            if taken {
                assert_eq!(status, Status::Ok, "{token}: {body}");
            } else {
                assert_eq!(status, Status::BadRequest, "{token}: {body}");
                assert_eq!(body["error"], "RegistrationNotConfirmed", "{body}");
            }
        }
    }
    let (status, body) = authorize(&client, Value::Null).await;
    assert_eq!(status, Status::Ok, "{body}");
}

const SYNCER: &str = "did:web:syncer.example";

/// Have `did`'s document name `endpoint` as its service `fragment`.
async fn publish_service(client: &Client, did: &str, fragment: &str, endpoint: &str) {
    use rsky_identity::types::{DidDocument, Service};
    let service = Service {
        id: format!("{did}#{fragment}"),
        r#type: "AtprotoSpaceSyncer".to_string(),
        service_endpoint: endpoint.to_string(),
    };
    let doc = DidDocument {
        context: None,
        id: did.to_string(),
        also_known_as: None,
        verification_method: None,
        service: Some(vec![service]),
    };
    let resolver = client
        .rocket()
        .state::<rsky_pds::SharedIdResolver>()
        .unwrap();
    let resolver = resolver.id_resolver.read().await;
    let cache = resolver.did.cache.as_ref().expect("a DID cache");
    cache.cache_did(did.to_string(), doc).await.unwrap();
}

async fn credential(client: &Client) -> String {
    let (status, body) = authorize(client, Value::Null).await;
    assert_eq!(status, Status::Ok, "{body}");
    body["credential"].as_str().unwrap().to_string()
}

/// Register for the space with the alpha's method, with `credential`.
async fn register_notify(client: &Client, credential: &str, body: Value) -> (Status, Value) {
    let key = p256::ecdsa::SigningKey::from_slice(&[0x51; 32]).unwrap();
    let signed = rsky_space::http_signature::sign_credential_use(credential, DID, &key);
    let response = client
        .post("/xrpc/com.atproto.space.registerNotify")
        .header(ContentType::JSON)
        .header(Header::new("authorization", signed.authorization))
        .header(Header::new("atproto-space-audience", signed.audience))
        .header(Header::new("signature-input", signed.signature_input))
        .header(Header::new("signature", signed.signature))
        .body(body.to_string())
        .dispatch()
        .await;
    let status = response.status();
    (status, response.into_json().await.unwrap_or(Value::Null))
}

async fn subscribers(client: &Client) -> Vec<Subscriber> {
    let store = authority(client).await.space;
    store.subscribers(&alpha_space()).await.unwrap()
}

/// A registration made with the alpha's method ends with the credential it was
/// made with. The syncer is called where its service says, whatever endpoint
/// it names beside it.
#[tokio::test]
async fn the_alphas_registration_lasts_as_long_as_its_credential() {
    let (_dir, client, token) = setup_with_token().await;
    let server = syncer(true).await;
    publish_service(&client, SYNCER, "atproto_space_syncer", &server.uri()).await;
    let credential = credential(&client).await;
    let expires = rsky_space::credential::decode(&credential)
        .unwrap()
        .claims
        .exp;
    let body = json!({
        "space": space(),
        "service": SYNCER,
        "endpoint": "https://elsewhere.example",
    });
    let (status, body) = register_notify(&client, &credential, body).await;
    assert_eq!(status, Status::Ok, "{body}");
    let expires_at = body["expiresAt"].as_str().unwrap();
    let expires_at = chrono::DateTime::parse_from_rfc3339(expires_at).unwrap();
    assert_eq!(expires_at.timestamp() as u64, expires);
    let registered = Subscriber {
        endpoint: server.uri(),
        service: SYNCER.to_string(),
    };
    assert_eq!(subscribers(&client).await, [registered]);

    create_post(&client, &token, "3ktold").await;
    assert_eq!(write_notices(&server, 1).await.len(), 1);
}

/// A syncer may name any service of its document, and is told why it is
/// refused when it names none that can be called.
#[tokio::test]
async fn a_syncer_the_alpha_cannot_call_is_refused() {
    let (_dir, client) = setup().await;
    let server = syncer(true).await;
    publish_service(&client, SYNCER, "other", &server.uri()).await;
    let unreachable = "did:web:unreachable.example";
    publish_service(&client, unreachable, "ftp", "ftp://syncer.example").await;
    let credential = credential(&client).await;
    let service = format!("{SYNCER}#other");
    for refused in [
        json!({"endpoint": server.uri()}),
        json!({"service": service, "repo": DID}),
        json!({"service": server.uri()}),
        json!({"service": format!("{SYNCER}#")}),
        json!({"service": SYNCER}),
        json!({"service": "did:web:localhost%3A1"}),
        json!({"service": format!("{unreachable}#ftp")}),
    ] {
        let mut body = refused.clone();
        body["space"] = json!(space());
        let (status, body) = register_notify(&client, &credential, body).await;
        assert_eq!(status, Status::BadRequest, "{refused}: {body}");
        assert_eq!(body["error"], "InvalidRequest", "{refused}: {body}");
    }
    assert_eq!(subscribers(&client).await, []);

    let body = json!({"space": space(), "service": service});
    let (status, body) = register_notify(&client, &credential, body).await;
    assert_eq!(status, Status::Ok, "{body}");

    // Nor is one more than the space takes registered.
    for n in 1..MAX_SUBSCRIBERS {
        put_subscriber(&client, &format!("https://{n}.example"), SYNCER).await;
    }
    let late = "did:web:late.example";
    publish_service(
        &client,
        late,
        "atproto_space_syncer",
        "https://late.example",
    )
    .await;
    let body = json!({"space": space(), "service": late});
    let (status, body) = register_notify(&client, &credential, body).await;
    assert_eq!(status, Status::BadRequest, "{body}");
}

/// Answers as the test last had it answer.
struct Answers(Arc<AtomicU16>);

impl Respond for Answers {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        ResponseTemplate::new(self.0.load(Ordering::SeqCst))
    }
}

/// A syncer that did not answer is left alone for a while, and told of the next
/// update when it has registered since, by either method.
#[tokio::test]
async fn a_syncer_that_registers_again_is_told_of_the_next_update() {
    let (_dir, client, token) = setup_with_token().await;
    let status = Arc::new(AtomicU16::new(503));
    let servers = [MockServer::start().await, MockServer::start().await];
    for server in &servers {
        Mock::given(path(CONFIRM))
            .respond_with(Syncer { echo: true })
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .respond_with(Answers(status.clone()))
            .mount(server)
            .await;
    }
    let [beta, alpha] = &servers;
    publish_service(&client, SYNCER, "atproto_space_syncer", &alpha.uri()).await;
    let register = || async {
        let notify = json!({"endpoint": beta.uri(), "token": "token"});
        let (status, body) = authorize(&client, notify).await;
        assert_eq!(status, Status::Ok, "{body}");
        let credential = body["credential"].as_str().unwrap();
        let body = json!({"space": space(), "service": SYNCER});
        let (status, body) = register_notify(&client, credential, body).await;
        assert_eq!(status, Status::Ok, "{body}");
    };
    register().await;
    create_post(&client, &token, "3kmissed").await;
    notices_sent(&client).await;

    status.store(200, Ordering::SeqCst);
    register().await;
    create_post(&client, &token, "3ktold").await;
    let rev = head_rev(&client, &token).await;
    notices_sent(&client).await;
    assert_eq!(last_request(beta).await["update"]["repoRev"], rev);
    assert_eq!(last_request(alpha).await["repoRev"], rev);
}

async fn last_request(server: &MockServer) -> Value {
    let requests = server.received_requests().await.unwrap();
    serde_json::from_slice(&requests.last().unwrap().body).unwrap()
}
