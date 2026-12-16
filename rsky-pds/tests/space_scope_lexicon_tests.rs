//! What an OAuth session may do in spaces when its scopes refer to published
//! lexicons: a permission set, or the declaration of a space type (0016
//! §OAuth scopes). And what it may do with `transition:generic` alone.
//!
//! The lexicons are served by a local wiremock server, which the outbound
//! transport only reaches in development mode: every test in this binary sets
//! `PDS_DEV_MODE` before the server makes its first outbound request.

use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod common;
use common::oauth::*;

/// The account the OAuth helpers sign in as.
const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";
const LEXICONS: &str = "did:plc:lexicons";
const FORUM: &str = "com.example.forum";
/// A space type nobody declares.
const CLUB: &str = "com.example.club";
const POSTS: &str = "com.example.post";
const CREATE: &str = "/xrpc/com.atproto.space.createRecord";
const GENERIC: &str = "atproto transition:generic";

/// A server with the OAuth test account owning a forum, where the client that
/// asks for `GENERIC` is the one listed as older than `space:` scopes.
async fn setup() -> (tempfile::TempDir, Client) {
    std::env::set_var("PDS_DEV_MODE", "true");
    std::env::set_var("PDS_LEXICON_AUTHORITY_DID", LEXICONS);
    std::env::set_var(
        "PDS_OAUTH_SPACE_CLIENTS",
        format!(
            "https://other.example/client.json, {}",
            loopback_client_id(GENERIC)
        ),
    );
    let (dir, client) = get_oauth_client().await;
    create_active_account(&client).await;
    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(json!({"identifier": "foo@example.com", "password": "password"}).to_string())
        .dispatch()
        .await;
    let session: Value = response.into_json().await.unwrap();
    let token = session["accessJwt"].as_str().unwrap();
    let policy = json!({"$type": "com.atproto.memberspace.policy"});
    let space = json!({"spaceType": FORUM, "skey": "main", "policy": policy});
    let status = client
        .post("/xrpc/com.atproto.space.createSpace")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(space.to_string())
        .dispatch()
        .await
        .status();
    assert_eq!(status, Status::Ok);
    (dir, client)
}

/// Serves the forum's declaration and a permission set that includes it.
async fn lexicon_host() -> MockServer {
    let server = MockServer::start().await;
    let space = json!({"resource": "space", "spaceType": FORUM});
    let blobs = json!({"resource": "blob", "accept": ["*/*"]});
    for (nsid, main) in [
        (
            FORUM,
            json!({"type": "space", "title": "Example <forum>", "collections": [POSTS]}),
        ),
        (
            "com.example.access",
            json!({"type": "permission-set", "title": "Forums", "permissions": [space, blobs]}),
        ),
    ] {
        let lexicon = json!({"lexicon": 1, "id": nsid, "defs": {"main": main}});
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.repo.getRecord"))
            .and(query_param("repo", LEXICONS))
            .and(query_param("collection", "com.atproto.lexicon.schema"))
            .and(query_param("rkey", nsid))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"value": lexicon})))
            .mount(&server)
            .await;
    }
    common::set_pds_endpoint(LEXICONS, &server.uri());
    server
}

/// Signs in to a client asking for `scope`. Answers the consent page it is
/// shown the next time, and the scope of its access token.
async fn authorize(client: &Client, scope: &str) -> (String, String) {
    let key = dpop_key();
    let client_id = loopback_client_id(scope);
    let (request_uri, nonce) = run_par_scoped(client, &key, &client_id, scope).await;
    let mut session = open_authorize_page_scoped(client, &client_id, &request_uri).await;
    let code = sign_in_and_accept_scoped(client, &client_id, &request_uri, &mut session).await;
    let tokens = exchange_code_scoped(client, &client_id, &key, &code, &nonce).await;
    let again = [("login_hint", DID), ("prompt", "consent")];
    let (request_uri, _) = run_par_with(client, &key, &client_id, scope, &again).await;
    let page = authorize_path(&client_id, &request_uri);
    let html = get_authorize_html(client, page, &session).await;
    (html, tokens["scope"].as_str().unwrap().to_string())
}

/// Creates a record in the forum under a new session with `scope`.
async fn create(client: &Client, scope: &str, collection: &str) -> Status {
    let body = json!({
        "space": format!("at:space/{DID}/{FORUM}/main"),
        "repo": DID,
        "collection": collection,
        "record": {"$type": collection, "text": "hello"},
    });
    scoped_request(client, scope, "POST", CREATE, Some(body))
        .await
        .0
}

#[tokio::test]
async fn a_space_grant_takes_its_collections_from_the_published_lexicon() {
    let _lexicons = lexicon_host().await;
    let (dir, client) = setup().await;
    let compiled = format!("space:{FORUM}?collection={POSTS}");
    let line = "Your own <b>Example &lt;forum&gt;</b> spaces: read everything; \
                create, edit, and delete your own records";
    for scope in [
        "atproto include:com.example.access".to_string(),
        format!("atproto space:{FORUM}"),
    ] {
        let (html, granted) = authorize(&client, &scope).await;
        assert!(html.contains(line), "{html}");
        // The set's `blob` entry confers nothing (0011).
        assert_eq!(granted, format!("atproto {compiled}"));
        assert_eq!(create(&client, &scope, POSTS).await, Status::Ok);
        let refused = create(&client, &scope, "com.example.like").await;
        assert_eq!(refused, Status::Forbidden);
    }

    // So does the grant of a token issued before they were written into it.
    let scope = format!("atproto space:{FORUM}?authority={DID}");
    let (token, key) = granular_access_token(&client, &scope).await;
    let db = rusqlite::Connection::open(dir.path().join("account.sqlite")).unwrap();
    let changed = db
        .execute(
            "UPDATE token SET scope = ?1 WHERE scope LIKE ?1 || '%'",
            [&scope],
        )
        .unwrap();
    assert_eq!(changed, 1);
    for (collection, expected) in [(POSTS, Status::Ok), ("com.example.like", Status::Forbidden)] {
        let body = json!({
            "space": format!("at:space/{DID}/{FORUM}/main"),
            "repo": DID,
            "collection": collection,
            "record": {"$type": collection, "text": "hello"},
        });
        let (status, body) = dpop_post(&client, &key, &token, CREATE, body).await;
        assert_eq!(status, expected, "{body}");
    }
}

/// 0016 §Consent: a named authority goes by its handle, if that is verified.
#[tokio::test]
async fn consent_names_the_owner_of_the_spaces_by_handle() {
    let (_dir, client) = setup().await;
    let of = |did: &str| format!("space:{CLUB}?authority={did}&action=read");
    let scope = format!("atproto {} {}", of(DID), of("did:plc:somebodyelse"));
    let (html, _) = authorize(&client, &scope).await;
    for owner in ["foo.rsky.com", "handle.invalid"] {
        let line = format!("Every <b>{CLUB}</b> space of <b>{owner}</b>: read everything");
        assert!(html.contains(&line), "{html}");
    }
    assert!(html.contains("space of did:plc:somebodyelse"), "{html}");
}

/// 0016 §OAuth scopes: `transition:generic` gives no access to spaces, except
/// to the clients the operator lists.
#[tokio::test]
async fn a_generic_session_uses_spaces_only_for_a_listed_client() {
    let (_dir, client) = setup().await;
    let warning = "access to <b>every space</b> you belong to";
    let (html, granted) = authorize(&client, GENERIC).await;
    assert!(html.contains(warning), "{html}");
    assert_eq!(granted, GENERIC);
    assert_eq!(create(&client, GENERIC, POSTS).await, Status::Ok);

    let unlisted = "atproto transition:generic transition:email";
    let (html, _) = authorize(&client, unlisted).await;
    assert!(!html.contains("space"), "{html}");
    assert_eq!(create(&client, unlisted, POSTS).await, Status::Forbidden);
}
