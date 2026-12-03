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
async fn setup() -> (tempfile::TempDir, Client) {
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
    server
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
#[ignore = "beta: authorizeSpaceSync does not register for notifications yet"]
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
#[ignore = "beta: authorizeSpaceSync does not register for notifications yet"]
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
