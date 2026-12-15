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
use serde_json::{json, Value};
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
    let response = client
        .post(AUTHORIZE)
        .header(ContentType::JSON)
        .body(
            json!({"space": space(), "credentialKey": credential_key(), "notify": notify})
                .to_string(),
        )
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
    let first = create_post(&client, &token, "3kfirst").await;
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
    assert_eq!(update["update"]["repoRev"], first["commit"]["rev"]);
    let space_rev = update["update"]["spaceRev"].as_str().unwrap().to_string();
    assert!(rsky_syntax::tid::is_valid_tid(&space_rev), "{update}");

    // The next carries the previous space revision.
    create_post(&client, &token, "3ksecond").await;
    let updates = space_updates(&server, 2).await;
    assert_eq!(updates[1]["update"]["prevSpaceRev"], space_rev.as_str());

    // The registration lapses: the next update is a registrationExpired,
    // once; the one after, nothing.
    let store = client
        .rocket()
        .state::<rsky_pds::actor_store::ActorStore>()
        .unwrap()
        .read(
            DID.to_string(),
            client
                .rocket()
                .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
                .unwrap()
                .blobstore(DID.to_string()),
        )
        .await
        .unwrap();
    let alpha = format!("at://{DID}/space/{SPACE_TYPE}/main");
    store
        .space
        .put_sync_registration(
            &alpha,
            &server.uri(),
            "token-one",
            "2000-01-01T00:00:00.000Z",
            "jti-lapsed",
        )
        .await
        .unwrap();
    create_post(&client, &token, "3kthird").await;
    let updates = space_updates(&server, 3).await;
    assert_eq!(updates.len(), 3, "{updates:?}");
    assert_eq!(
        updates[2]["update"]["$type"],
        "com.atproto.space.notifySpaceUpdate#registrationExpired"
    );
    assert!(updates[2]["update"]["spaceRev"].is_string(), "{updates:?}");
    create_post(&client, &token, "3kfourth").await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(space_updates(&server, 4).await.len(), 3);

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

/// A host-level subscriber (the alpha's space-level registerNotify) is
/// forwarded each advance of the writer set with notifyWrite, carrying the
/// space's sequence: for a write on this host, and for a write notice
/// (notifyRepoUpdate) another host sent.
#[tokio::test]
async fn host_subscribers_are_forwarded_write_notices_with_the_space_sequence() {
    use rsky_common::tid::TID;
    use rsky_pds::actor_store::space::Subscriber;
    use rsky_pds::actor_store::ActorStore;
    let (_dir, client, token) = setup_with_token().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(NOTIFY_WRITE))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let actor_store = client.rocket().state::<ActorStore>().unwrap();
    let blobstore = client
        .rocket()
        .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
        .unwrap();
    let authority = actor_store
        .read(DID.to_string(), blobstore.blobstore(DID.to_string()))
        .await
        .unwrap();
    let alpha = format!("at://{DID}/space/{SPACE_TYPE}/main");
    authority
        .space
        .register_host_notify(
            &alpha,
            &Subscriber {
                endpoint: server.uri(),
                service: None,
            },
            "2999-01-01T00:00:00.000Z",
        )
        .await
        .unwrap();

    create_post(&client, &token, "3kforwarded").await;
    let notices = write_notices(&server, 1).await;
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0]["repo"], DID);
    assert!(notices[0]["spaceRev"].is_string(), "{notices:?}");

    // A notice of a later rev, as the account's own host would send it.
    let keypair = actor_store.keypair(DID).await.unwrap();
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

/// The requests `server` received at `path`, once `count` have arrived or
/// five seconds have passed.
async fn requests_at(server: &MockServer, at: &str, count: usize) -> Vec<Value> {
    let received = || async {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| request.url.path() == at)
            .map(|request| serde_json::from_slice(&request.body).unwrap_or(Value::Null))
            .collect::<Vec<Value>>()
    };
    for _ in 0..50 {
        let requests = received().await;
        if requests.len() >= count {
            return requests;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    received().await
}

/// A write's notice to a space host goes as the 0016 beta's
/// notifyRepoUpdate, naming the space `at:space/`; a host that does not
/// serve it (404) is sent the alpha's notifyWrite, naming the space `at://`.
/// A host that refuses the notice outright (400) is not retried.
#[tokio::test]
async fn write_notices_fall_back_to_the_alpha_and_stop_on_a_refusal() {
    use rsky_pds::actor_store::space::Subscriber;
    use rsky_pds::actor_store::ActorStore;
    const REPO_UPDATE: &str = "/xrpc/com.atproto.space.notifyRepoUpdate";
    let (_dir, client, token) = setup_with_token().await;
    let alpha_host = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(REPO_UPDATE))
        .respond_with(ResponseTemplate::new(404))
        .mount(&alpha_host)
        .await;
    Mock::given(method("POST"))
        .and(path(NOTIFY_WRITE))
        .respond_with(ResponseTemplate::new(200))
        .mount(&alpha_host)
        .await;
    let refusing_host = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400))
        .mount(&refusing_host)
        .await;
    let actor_store = client.rocket().state::<ActorStore>().unwrap();
    let blobstore = client
        .rocket()
        .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
        .unwrap();
    let writer = actor_store
        .read(DID.to_string(), blobstore.blobstore(DID.to_string()))
        .await
        .unwrap();
    let alpha = format!("at://{DID}/space/{SPACE_TYPE}/main");
    for host in [&alpha_host, &refusing_host] {
        writer
            .space
            .register_repo_notify(
                &alpha,
                &Subscriber {
                    endpoint: host.uri(),
                    service: None,
                },
                "2999-01-01T00:00:00.000Z",
            )
            .await
            .unwrap();
    }

    create_post(&client, &token, "3knotice").await;
    let beta = requests_at(&alpha_host, REPO_UPDATE, 1).await;
    assert_eq!(beta.len(), 1);
    assert_eq!(beta[0]["space"], space());
    let fallback = requests_at(&alpha_host, NOTIFY_WRITE, 1).await;
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0]["space"], alpha.as_str());
    assert_eq!(fallback[0]["repo"], DID);

    let refused = requests_at(&refusing_host, REPO_UPDATE, 1).await;
    assert_eq!(refused.len(), 1);
    // Give the notice task the moment it takes to settle, then check it
    // neither retried nor fell back.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let received = refusing_host.received_requests().await.unwrap_or_default();
    assert_eq!(received.len(), 1, "{received:?}");
}

/// The registrations the authority's store holds for the space, as
/// `(endpoint, token)`.
async fn registrations(client: &Client) -> Vec<(String, String)> {
    use rsky_pds::actor_store::ActorStore;
    let actor_store = client.rocket().state::<ActorStore>().unwrap();
    let blobstore = client
        .rocket()
        .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
        .unwrap();
    let authority = actor_store
        .read(DID.to_string(), blobstore.blobstore(DID.to_string()))
        .await
        .unwrap();
    authority
        .space
        .sync_registrations(&format!("at://{DID}/space/{SPACE_TYPE}/main"))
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
    use rsky_pds::actor_store::ActorStore;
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

/// A syncer at a fresh mock answering every notifySpaceUpdate with `status`.
async fn syncer_answering(status: u16) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(NOTIFY))
        .respond_with(ResponseTemplate::new(status))
        .mount(&server)
        .await;
    server
}

/// Register `endpoint` for the space directly in the authority's store,
/// active until `expires_at`.
async fn put_registration(client: &Client, endpoint: &str, token: &str, expires_at: &str) {
    let store = client
        .rocket()
        .state::<rsky_pds::actor_store::ActorStore>()
        .unwrap()
        .read(
            DID.to_string(),
            client
                .rocket()
                .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
                .unwrap()
                .blobstore(DID.to_string()),
        )
        .await
        .unwrap();
    store
        .space
        .put_sync_registration(
            &format!("at://{DID}/space/{SPACE_TYPE}/main"),
            endpoint,
            token,
            expires_at,
            "jti",
        )
        .await
        .unwrap();
}

/// Wait for `server`'s first notifySpaceUpdate, then a moment more, so the
/// attempt that made it has settled.
async fn first_attempt(server: &MockServer) {
    space_updates(server, 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
}

/// The notices the 0016 beta has the space host deliver reliably (a
/// registration's expiry, a space's deletion) are kept in a host-wide outbox
/// until the syncer takes them, and retried with backoff for 72 hours
/// (proposal §Registering for notifications, §Space deletion): a notice a
/// syncer could not take is delivered on a later pass, so neither a
/// failing syncer nor a restart loses it.
#[tokio::test]
async fn an_expiry_notice_is_kept_until_the_syncer_takes_it() {
    use rsky_pds::notice_outbox::NoticeOutbox;
    let (_dir, client, token) = setup_with_token().await;
    let outbox = client.rocket().state::<NoticeOutbox>().unwrap();
    let server = syncer_answering(503).await;
    put_registration(&client, &server.uri(), "lapsed", "2000-01-01T00:00:00.000Z").await;

    // The registration has lapsed: the next update is its expiry notice,
    // which the syncer cannot take yet.
    create_post(&client, &token, "3kexpiry").await;
    first_attempt(&server).await;
    assert_eq!(outbox.pending().await.unwrap(), 1);

    // The syncer recovers; a later pass delivers it.
    server.reset().await;
    Mock::given(method("POST"))
        .and(path(NOTIFY))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let pass = outbox
        .deliver_due(chrono::Utc::now() + chrono::Duration::hours(2))
        .await
        .unwrap();
    assert_eq!(pass.delivered, 1, "{pass:?}");
    assert_eq!(outbox.pending().await.unwrap(), 0);
    let updates = space_updates(&server, 1).await;
    assert_eq!(
        updates[0]["update"]["$type"],
        "com.atproto.space.notifySpaceUpdate#registrationExpired"
    );
    assert_eq!(updates[0]["token"], "lapsed");
}

/// A lapsed registration exists to carry one expiry notice; after that it is
/// sent nothing but a deletion notice until it is renewed. So it is dropped
/// when that notice is **abandoned** — refused outright, or still undelivered
/// after the 72-hour window — and kept when the syncer takes it, which is why
/// a lapsed syncer still hears of the space's deletion. The reference does
/// exactly this in `abandonSyncerNotice`, and only for an expiry notice.
///
/// Without it every lapsed registration is kept for ever, and
/// `sync_registrations` loads all of them on every write.
#[tokio::test]
async fn a_lapsed_registration_goes_when_its_expiry_notice_is_abandoned() {
    use rsky_pds::notice_outbox::NoticeOutbox;
    let (_dir, client, token) = setup_with_token().await;
    let outbox = client.rocket().state::<NoticeOutbox>().unwrap();
    let lapsed = "2000-01-01T00:00:00.000Z";

    let refusing = syncer_answering(400).await;
    let failing = syncer_answering(503).await;
    let taking = syncer_answering(200).await;
    let current = syncer_answering(200).await;
    put_registration(&client, &refusing.uri(), "refused", lapsed).await;
    put_registration(&client, &failing.uri(), "failing", lapsed).await;
    put_registration(&client, &taking.uri(), "taken", lapsed).await;
    put_registration(&client, &current.uri(), "live", "2999-01-01T00:00:00.000Z").await;

    // One write sends each lapsed registration its expiry notice.
    create_post(&client, &token, "3klapsed1").await;
    for server in [&refusing, &failing, &taking, &current] {
        first_attempt(server).await;
    }

    let left = tokens(&client).await;
    assert!(
        !left.contains(&"refused".to_string()),
        "a refused expiry notice is abandoned at once, so its registration goes: {left:?}"
    );
    assert!(
        left.contains(&"taken".to_string()),
        "a delivered expiry notice is not an abandonment: the registration stays, \
         so the space's deletion still reaches it: {left:?}"
    );
    assert!(
        left.contains(&"failing".to_string()),
        "a notice still being retried is not abandoned yet: {left:?}"
    );
    assert!(left.contains(&"live".to_string()), "{left:?}");

    // Past the window, the undelivered one is abandoned too.
    let pass = outbox
        .deliver_due(chrono::Utc::now() + chrono::Duration::hours(73))
        .await
        .unwrap();
    assert_eq!(pass.dropped, 1, "{pass:?}");

    let mut left = tokens(&client).await;
    left.sort();
    assert_eq!(
        left,
        vec!["live".to_string(), "taken".to_string()],
        "only the renewed and the reachable keep their registrations"
    );
}

/// The tokens of the registrations the authority still holds for the space.
async fn tokens(client: &Client) -> Vec<String> {
    registrations(client)
        .await
        .into_iter()
        .map(|(_, token)| token)
        .collect()
}

/// A notice the syncer refuses outright (a 4xx) is dropped at once; one it
/// still cannot take after 72 hours is dropped then.
#[tokio::test]
async fn a_notice_is_dropped_when_refused_or_72_hours_old() {
    use rsky_pds::notice_outbox::NoticeOutbox;
    let (_dir, client, token) = setup_with_token().await;
    let outbox = client.rocket().state::<NoticeOutbox>().unwrap();
    let refusing = syncer_answering(400).await;
    let failing = syncer_answering(503).await;
    put_registration(
        &client,
        &refusing.uri(),
        "refused",
        "2000-01-01T00:00:00.000Z",
    )
    .await;
    put_registration(
        &client,
        &failing.uri(),
        "failing",
        "2000-01-01T00:00:00.000Z",
    )
    .await;

    create_post(&client, &token, "3kdropped").await;
    first_attempt(&refusing).await;
    first_attempt(&failing).await;
    assert_eq!(
        outbox.pending().await.unwrap(),
        1,
        "only the failing one is kept"
    );

    let pass = outbox
        .deliver_due(chrono::Utc::now() + chrono::Duration::hours(73))
        .await
        .unwrap();
    assert_eq!(pass.dropped, 1, "{pass:?}");
    assert_eq!(outbox.pending().await.unwrap(), 0);
}

/// A space's deletion notice goes through the outbox too.
#[tokio::test]
async fn a_deletion_notice_is_kept_until_the_syncer_takes_it() {
    use rsky_pds::notice_outbox::NoticeOutbox;
    let (_dir, client, token) = setup_with_token().await;
    let outbox = client.rocket().state::<NoticeOutbox>().unwrap();
    let server = syncer_answering(503).await;
    put_registration(
        &client,
        &server.uri(),
        "deleted",
        "2999-01-01T00:00:00.000Z",
    )
    .await;

    let response = client
        .post("/xrpc/com.atproto.space.deleteSpace")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(json!({"space": space()}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    first_attempt(&server).await;
    assert_eq!(outbox.pending().await.unwrap(), 1);
    // The registration was owed that notice and no other: repeating the
    // delete keeps no second one.
    assert_eq!(registrations(&client).await, vec![]);
    assert_eq!(delete_space(&client, &token).await, Status::Ok);
    assert_eq!(outbox.pending().await.unwrap(), 1);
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
    use rsky_pds::actor_store::ActorStore;
    let (_dir, client, token) = setup_with_token().await;
    let server = syncer(true).await;
    put_registration(&client, &server.uri(), "owed", "2999-01-01T00:00:00.000Z").await;
    let blobstore = client
        .rocket()
        .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
        .unwrap();
    client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .read(DID.to_string(), blobstore.blobstore(DID.to_string()))
        .await
        .unwrap()
        .space
        .delete_space(&format!("at://{DID}/space/{SPACE_TYPE}/main"))
        .await
        .unwrap();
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
    use rsky_pds::actor_store::ActorStore;
    let (_dir, client, token) = setup_with_token().await;
    let writer_host = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&writer_host)
        .await;
    common::set_pds_endpoint(REMOTE_WRITER, &writer_host.uri());
    let actor_store = client.rocket().state::<ActorStore>().unwrap();
    let blobstore = client
        .rocket()
        .state::<rsky_pds::actor_store::blobstore::BlobstoreFactory>()
        .unwrap();
    let authority = actor_store
        .read(DID.to_string(), blobstore.blobstore(DID.to_string()))
        .await
        .unwrap();
    authority
        .space
        .upsert_writer(
            &format!("at://{DID}/space/{SPACE_TYPE}/main"),
            REMOTE_WRITER,
            "3kremoterev",
            None,
        )
        .await
        .unwrap();

    let response = client
        .post("/xrpc/com.atproto.space.deleteSpace")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(json!({"space": space()}).to_string())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    actor_store.background_queue.process_all().await;

    let notices = requests_at(
        &writer_host,
        "/xrpc/com.atproto.space.notifySpaceDeleted",
        1,
    )
    .await;
    assert!(
        notices.is_empty(),
        "the writer's host was notified: {notices:?}"
    );
}
