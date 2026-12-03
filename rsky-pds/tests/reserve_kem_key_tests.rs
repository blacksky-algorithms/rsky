//! `com.atproto.server.reserveKemKey` (0016 beta, proposal §Account
//! migration): the KEM counterpart of `reserveSigningKey`. It reserves a
//! P-256 key so a PLC operation can name the account's `#atproto_kem` key
//! before the account exists here, and answers its public key as a did:key.

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};

mod common;

async fn reserve(client: &Client, path: &str, body: Value) -> (Status, Value) {
    let response = client
        .post(path)
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    let status = response.status();
    (status, response.into_json().await.unwrap_or(Value::Null))
}

/// A reservation for a DID is a P-256 key, the same one each time it is
/// asked for, and not the DID's signing-key reservation. A reservation
/// without a DID is a fresh key.
#[tokio::test]
#[ignore = "beta: reserveKemKey"]
async fn reserve_kem_key_reserves_a_p256_key_per_did() {
    const KEM: &str = "/xrpc/com.atproto.server.reserveKemKey";
    let (_dir, client) = common::get_client().await;
    let did = "did:plc:migratingaaaaaaaaaaaaaaa";

    let (status, body) = reserve(&client, KEM, json!({ "did": did })).await;
    assert_eq!(status, Status::Ok, "{body}");
    let kem_key = body["kemKey"].as_str().unwrap().to_string();
    assert!(kem_key.starts_with("did:key:zDn"), "{kem_key}");
    // A key a syncer can encapsulate to.
    rsky_space::kem::encapsulate(&kem_key).unwrap();

    let (status, body) = reserve(&client, KEM, json!({ "did": did })).await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_eq!(body["kemKey"], kem_key.as_str());

    let (status, body) = reserve(
        &client,
        "/xrpc/com.atproto.server.reserveSigningKey",
        json!({ "did": did }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    assert_ne!(body["signingKey"], kem_key.as_str());

    let (status, body) = reserve(&client, KEM, json!({})).await;
    assert_eq!(status, Status::Ok, "{body}");
    let fresh = body["kemKey"].as_str().unwrap();
    assert!(fresh.starts_with("did:key:zDn"), "{fresh}");
    assert_ne!(fresh, kem_key);
}
