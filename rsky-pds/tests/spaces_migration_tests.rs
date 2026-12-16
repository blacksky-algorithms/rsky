use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rsky_lexicon::com::atproto::server::CreateInviteCodeOutput;
use rsky_pds::config::ServerConfig;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Duration;

mod common;

use crate::common::{get_admin_token, get_client_in, set_published_signing_key};

const DID: &str = "did:plc:mmmmmmmmmmmmmmmmmmmmmmmm";

/// Creates an account that brings its own did:plc, as one migrating in does, and answers its
/// access token. Its genesis operation was not written here, so its KEM key is not published yet.
async fn create_account(client: &Client) -> String {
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
                "did": DID,
                "email": "foo@example.com",
                "handle": format!("foo{domain}"),
                "password": "password",
                "inviteCode": invite,
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: serde_json::Value = response.into_json().await.unwrap();
    body["accessJwt"].as_str().unwrap().to_owned()
}

/// A PDS started with the migration enabled publishes the KEM key of an account it already
/// hosts, and records it so the next pass leaves the account alone.
#[tokio::test]
async fn an_enabled_publisher_publishes_for_hosted_accounts() {
    std::env::set_var("PDS_SPACES_MIGRATION", "enabled");
    std::env::set_var("PDS_SPACES_MIGRATION_PUBLISH_INTERVAL_MS", "0");
    let dir = tempfile::tempdir().unwrap();

    let shard = hex::encode(Sha256::digest(DID.as_bytes()));
    let record = dir
        .path()
        .join("actors")
        .join(&shard[0..2])
        .join(DID)
        .join("kem_published");
    let kem_key = {
        let client = get_client_in(dir.path()).await;
        let token = create_account(&client).await;
        let authorization = Header::new("Authorization", format!("Bearer {token}"));
        let response = client
            .get("/xrpc/com.atproto.identity.getRecommendedDidCredentials")
            .header(authorization.clone())
            .dispatch()
            .await;
        let recommended: serde_json::Value = response.into_json().await.unwrap();
        let methods = &recommended["verificationMethods"];
        // The mock directory serves this key as the account's, so the account is this host's to update.
        set_published_signing_key(methods["atproto"].as_str().map(str::to_owned));
        let activated = client
            .post("/xrpc/com.atproto.server.activateAccount")
            .header(authorization)
            .dispatch()
            .await;
        assert_eq!(activated.status(), Status::Ok);
        methods["atproto_kem"].as_str().unwrap().to_owned()
    };

    let client = get_client_in(dir.path()).await;
    for _ in 0..400 {
        if record.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(std::fs::read_to_string(&record).unwrap(), kem_key);
    // Wait for the count as well as the record. The publisher writes the
    // record inside the publish step (`set_kem_published`) and counts the
    // publication once that step returns (`record_kem_key("published")`), so
    // the file can exist a moment before the metric moves. Reading the metric
    // the instant the file appeared made this test fail on a loaded machine.
    let want = "pds_spaces_migration_kem_keys_total{outcome=\"published\"} 1";
    let mut metrics = String::new();
    for _ in 0..400 {
        metrics = rsky_pds::metrics::METRICS.render().unwrap();
        if metrics.contains(want) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(metrics.contains(want), "{metrics}");

    // Shutting the server down stops the publisher.
    let stopped = client.terminate().await;
    let publisher = stopped.state::<Option<rsky_pds::spaces_migration::Running>>();
    assert!(
        publisher
            .unwrap()
            .as_ref()
            .unwrap()
            .stop(Duration::ZERO)
            .await
    );
}
