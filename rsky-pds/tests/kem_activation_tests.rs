use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rsky_lexicon::com::atproto::server::CreateInviteCodeOutput;
use rsky_pds::config::ServerConfig;
use serde_json::{json, Value};

mod common;

use crate::common::{get_admin_token, set_published_kem_key, set_published_signing_key};

const DID: &str = "did:plc:kkkkkkkkkkkkkkkkkkkkkkkk";

/// Creates an account that brings its own did:plc, as one migrating in does, and answers its
/// access token.
async fn migrate_in(client: &Client) -> String {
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
                "email": "kay@example.com",
                "handle": format!("kay{domain}"),
                "password": "password",
                "inviteCode": invite,
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let body: Value = response.into_json().await.unwrap();
    body["accessJwt"].as_str().unwrap().to_owned()
}

async fn get(client: &Client, token: &str, method: &str) -> Value {
    let response = client
        .get(format!("/xrpc/{method}"))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    response.into_json().await.unwrap()
}

async fn activate(client: &Client, token: &str) -> Status {
    let response = client
        .post("/xrpc/com.atproto.server.activateAccount")
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    response.status()
}

/// Once the operator marks the migration complete nothing publishes a key later, so an account
/// cannot activate here until its DID document names the KEM key this server holds for it.
#[tokio::test]
async fn a_complete_migration_refuses_activation_until_the_kem_key_is_published() {
    std::env::set_var("PDS_SPACES_MIGRATION", "complete");
    let (_dir, client) = common::get_client().await;
    let token = migrate_in(&client).await;
    let recommended = get(
        &client,
        &token,
        "com.atproto.identity.getRecommendedDidCredentials",
    )
    .await;
    let methods = &recommended["verificationMethods"];
    let kem_key = methods["atproto_kem"].as_str().unwrap().to_owned();
    set_published_signing_key(methods["atproto"].as_str().map(str::to_owned));

    for document_key in [None, Some("did:key:zOther".to_owned())] {
        set_published_kem_key(document_key);
        assert_ne!(activate(&client, &token).await, Status::Ok);
        let status = get(&client, &token, "com.atproto.server.checkAccountStatus").await;
        assert_eq!(status["activated"], false, "{status}");
        assert_eq!(status["validDid"], false, "{status}");
    }

    set_published_kem_key(Some(kem_key));
    let status = get(&client, &token, "com.atproto.server.checkAccountStatus").await;
    assert_eq!(status["validDid"], true, "{status}");
    assert_eq!(activate(&client, &token).await, Status::Ok);
    let status = get(&client, &token, "com.atproto.server.checkAccountStatus").await;
    assert_eq!(status["activated"], true, "{status}");
}
