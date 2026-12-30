//! The reference PDS's request limits, kept in this process.

mod common;

use common::{create_account, create_active_account, get_client};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rsky_pds::actor_store::ActorStore;
use rsky_pds::rate_limits::{
    Limit, RateLimits, CREATE_SESSION, GLOBAL_IP, NOTIFY_CREDENTIALS_REVOKED, NOTIFY_REPO_UPDATE,
    REPO_WRITES, SPACE_WRITES,
};
use rsky_pds::space_auth::mint_space_service_token;
use serde_json::{json, Value};

const DID: &str = "did:plc:khvyd3oiw46vif5gm7hijslk";

async fn login(
    client: &Client,
    password: &str,
    bypass: bool,
) -> (Status, Value, Vec<(String, String)>) {
    let mut request = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(json!({"identifier": "foo@example.com", "password": password}).to_string());
    if bypass {
        request = request.header(Header::new("x-ratelimit-bypass", "bypass-me"));
    }
    let response = request.dispatch().await;
    let status = response.status();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .filter(|h| h.name.as_str().starts_with("RateLimit") || h.name == "Retry-After")
        .map(|h| (h.name.to_string(), h.value.to_string()))
        .collect();
    let body: Value = response.into_json().await.unwrap_or(Value::Null);
    (status, body, headers)
}

#[tokio::test]
async fn limits_follow_the_reference_table() {
    std::env::set_var("PDS_RATE_LIMITS_ENABLED", "true");
    std::env::set_var("PDS_RATE_LIMIT_BYPASS_KEY", "bypass-me");
    let (dir, client) = get_client().await;
    let (identifier, password) = create_account(&client).await;
    rusqlite::Connection::open(dir.path().join("account.sqlite"))
        .unwrap()
        .execute(
            "UPDATE actor SET \"deactivatedAt\" = NULL, \"deleteAfter\" = NULL WHERE did = ?1",
            [DID],
        )
        .unwrap();
    assert_eq!(identifier, "foo@example.com");

    // createSession: 30 attempts per identifier and address in five
    // minutes; most of the budget is spent directly, since a password
    // check is slow in a debug build
    let limits = client.rocket().state::<RateLimits>().unwrap();
    limits
        .consume(&CREATE_SESSION[1], "foo@example.com-", 27)
        .await
        .unwrap();
    for attempt in 0..3 {
        let (status, body, _) = login(&client, "wrong", false).await;
        assert_ne!(status, Status::TooManyRequests, "attempt {attempt}: {body}");
    }
    let (status, body, headers) = login(&client, "wrong", false).await;
    assert_eq!(status, Status::TooManyRequests, "{body}");
    assert_eq!(body["error"], "RateLimitExceeded");
    assert_eq!(body["message"], "Rate Limit Exceeded");
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("{name} missing from {headers:?}"))
    };
    assert_eq!(header("RateLimit-Limit"), "30");
    assert_eq!(header("RateLimit-Remaining"), "0");
    assert_eq!(header("RateLimit-Policy"), "30;w=300");
    assert!(header("RateLimit-Reset").parse::<u64>().unwrap() > 1_600_000_000);
    assert!(header("Retry-After").parse::<u64>().unwrap() <= 300);
    // the bypass key skips every limit
    let (status, body, _) = login(&client, &password, true).await;
    assert_eq!(status, Status::Ok, "{body}");
    let token = format!("Bearer {}", body["accessJwt"].as_str().unwrap());

    // repository writes are charged by kind
    let post = |rkey: &str| {
        json!({
            "repo": DID,
            "collection": "app.bsky.feed.post",
            "rkey": rkey,
            "record": {
                "$type": "app.bsky.feed.post",
                "text": "limited",
                "createdAt": "2024-01-01T00:00:00.000Z",
            },
        })
    };
    let created = client
        .post("/xrpc/com.atproto.repo.createRecord")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", token.clone()))
        .body(post("3lratelimitaa").to_string())
        .dispatch()
        .await;
    assert_eq!(created.status(), Status::Ok);
    let applied = client
        .post("/xrpc/com.atproto.repo.applyWrites")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", token.clone()))
        .body(
            json!({
                "repo": DID,
                "writes": [
                    {"$type": "com.atproto.repo.applyWrites#create", "collection": "app.bsky.feed.post", "rkey": "3lratelimitab", "value": post("x")["record"]},
                    {"$type": "com.atproto.repo.applyWrites#update", "collection": "app.bsky.feed.post", "rkey": "3lratelimitaa", "value": post("x")["record"]},
                    {"$type": "com.atproto.repo.applyWrites#delete", "collection": "app.bsky.feed.post", "rkey": "3lratelimitab"},
                ]
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(applied.status(), Status::Ok);
    let put = client
        .post("/xrpc/com.atproto.repo.putRecord")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", token.clone()))
        .body(post("3lratelimitaa").to_string())
        .dispatch()
        .await;
    assert_eq!(put.status(), Status::Ok);
    let deleted = client
        .post("/xrpc/com.atproto.repo.deleteRecord")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", token.clone()))
        .body(
            json!({"repo": DID, "collection": "app.bsky.feed.post", "rkey": "3lratelimitaa"})
                .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(deleted.status(), Status::Ok);

    // the account routes charge their own budgets before doing anything
    for (path, body) in [
        (
            "/xrpc/com.atproto.server.requestPasswordReset",
            json!({"email": "foo@example.com"}),
        ),
        ("/xrpc/com.atproto.server.requestEmailUpdate", json!({})),
        (
            "/xrpc/com.atproto.server.requestEmailConfirmation",
            json!({}),
        ),
        (
            "/xrpc/com.atproto.identity.updateHandle",
            json!({"handle": "bar.rsky.com"}),
        ),
    ] {
        let response = client
            .post(path)
            .header(ContentType::JSON)
            .header(Header::new("Authorization", token.clone()))
            .body(body.to_string())
            .dispatch()
            .await;
        assert_ne!(response.status(), Status::TooManyRequests, "{path}");
        assert_ne!(response.status(), Status::NotFound, "{path}");
    }

    // notices from other servers are charged to the account that signed
    // them, whichever name they come under
    let keypair = client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .keypair(DID)
        .await
        .unwrap();
    let space = format!("at:space/{DID}/com.example.forum/main");
    let revision = rsky_common::tid::TID::next_str(None).unwrap();
    let write = json!({"space": space, "repo": DID, "repoRev": revision});
    let revocation = json!({"space": space, "credentials": ["jti"]});
    for (names, notice, budget) in [
        (
            ["notifyRepoUpdate", "notifyWrite"],
            write,
            NOTIFY_REPO_UPDATE,
        ),
        (
            ["notifyCredentialsRevoked", "notifyCredentialRevoked"],
            revocation,
            NOTIFY_CREDENTIALS_REVOKED,
        ),
    ] {
        let notify = |name: &str| {
            let lxm = format!("com.atproto.space.{name}");
            let token = mint_space_service_token(&keypair, DID, DID, &lxm).unwrap();
            client
                .post(format!("/xrpc/{lxm}"))
                .header(ContentType::JSON)
                .header(Header::new("Authorization", format!("Bearer {token}")))
                .body(notice.to_string())
                .dispatch()
        };
        limits.consume(&budget[0], DID, 1_498).await.unwrap();
        for name in names {
            let status = notify(name).await.status();
            assert_ne!(status, Status::TooManyRequests, "{name}");
            assert_ne!(status, Status::Unauthorized, "{name}");
        }
        for name in names {
            let status = notify(name).await.status();
            assert_eq!(status, Status::TooManyRequests, "{name}");
        }
    }

    // the global budget: 3000 XRPC requests per address in five minutes,
    // keyed by the forwarded address; the budget is spent down directly
    // rather than with three thousand requests
    let _ = limits.consume(&GLOBAL_IP, "", 2_990).await;
    let mut refused = None;
    for _ in 0..11 {
        let response = client.get("/xrpc/_health/live").dispatch().await;
        if response.status() == Status::TooManyRequests {
            refused = Some(response);
            break;
        }
    }
    let refused = refused.expect("the global limit never triggered");
    assert_eq!(refused.headers().get_one("RateLimit-Limit"), Some("3000"));
    let body: Value = refused.into_json().await.unwrap();
    assert_eq!(body["error"], "RateLimitExceeded");
    let other_address = client
        .get("/xrpc/_health/live")
        .header(Header::new("X-Forwarded-For", "203.0.113.9, 10.0.0.1"))
        .dispatch()
        .await;
    assert_eq!(other_address.status(), Status::Ok);
    let export = client
        .get(format!("/xrpc/com.atproto.sync.getRepo?did={DID}"))
        .dispatch()
        .await;
    assert_eq!(export.status(), Status::Ok);
    let bypassed = client
        .get("/xrpc/_health/live")
        .header(Header::new("x-ratelimit-bypass", "bypass-me"))
        .dispatch()
        .await;
    assert_eq!(bypassed.status(), Status::Ok);
}

/// Writes to spaces are charged by kind, to the account that makes them, from
/// a budget apart from the one for its public repo.
#[tokio::test]
async fn space_writes_have_a_budget_of_their_own() {
    const AUTHORITY: &str = "did:plc:spacewriterbudgetaaaaaaa";
    std::env::set_var("PDS_RATE_LIMITS_ENABLED", "true");
    std::env::set_var("PDS_RATE_LIMIT_BYPASS_KEY", "bypass-me");
    let (_dir, client) = get_client().await;
    let token = create_active_account(&client, AUTHORITY, "spacewriter").await;
    let post = |method: &str, body: &Value, bypass: &'static str| {
        let request = client
            .post(format!("/xrpc/com.atproto.{method}"))
            .header(ContentType::JSON)
            .header(Header::new("Authorization", format!("Bearer {token}")))
            .header(Header::new("x-ratelimit-bypass", bypass))
            .body(body.to_string());
        async move {
            let response = request.dispatch().await;
            let status = response.status();
            (status, response.into_json().await.unwrap_or(Value::Null))
        }
    };
    let limits = client.rocket().state::<RateLimits>().unwrap();
    let spent = |budget: [Limit; 2]| async move {
        let mut spent = Vec::new();
        for limit in budget {
            let left = limits.consume(&limit, AUTHORITY, 0).await.unwrap();
            spent.push(limit.points - left.remaining);
        }
        spent
    };

    let created = json!({"spaceType": "com.example.forum", "skey": "main",
                         "policy": {"$type": "com.atproto.memberspace.policy"}});
    let (status, body) = post("space.createSpace", &created, "").await;
    assert_eq!(status, Status::Ok, "{body}");
    // createSpace answers the beta `space`; the alpha form this test writes
    // with is still read, so build it rather than take it from the answer.
    let space = format!("at://{AUTHORITY}/space/com.example.forum/main");
    let record = |rkey: &str| {
        json!({"space": space, "repo": AUTHORITY, "collection": "com.example.post",
               "rkey": rkey, "record": {"text": rkey}})
    };
    let write = |kind: &str, rkey: &str| {
        json!({"$type": format!("com.atproto.space.applyWrites#{kind}"),
               "collection": "com.example.post", "rkey": rkey, "value": {"text": kind}})
    };
    let writes = [
        write("create", "3kbatched"),
        write("update", "3kbatched"),
        write("delete", "3kbatched"),
    ];
    let member = |did: &str| json!({"space": space, "did": did, "read": true, "write": true});
    let listed = |did: &str| json!({"did": did, "read": true, "write": true});
    let [one, two, three, four] = ["one", "two", "three", "four"].map(|m| format!("did:plc:{m}"));
    let before = spent(REPO_WRITES).await;
    let mut total = 0;
    for (method, body, points) in [
        ("space.createRecord", record("3kone"), 3),
        ("space.putRecord", record("3kone"), 2),
        ("space.deleteRecord", record("3kone"), 1),
        (
            "space.applyWrites",
            json!({"space": space, "repo": AUTHORITY, "writes": writes}),
            6,
        ),
        (
            "memberspace.putMembers",
            json!({"space": space, "members": [listed(&one), listed(&two)]}),
            4,
        ),
        ("memberspace.putMember", member(&three), 2),
        ("simplespace.addMember", member(&four), 2),
        (
            "memberspace.removeMembers",
            json!({"space": space, "dids": [one, two]}),
            2,
        ),
        ("memberspace.removeMember", member(&three), 1),
        ("simplespace.removeMember", member(&four), 1),
        (
            "space.removeWriter",
            json!({"space": space, "repo": AUTHORITY}),
            1,
        ),
        (
            "space.clearRecords",
            json!({"space": space, "repo": AUTHORITY}),
            1,
        ),
    ] {
        let (status, answer) = post(method, &body, "").await;
        assert_eq!(status, Status::Ok, "{method}: {answer}");
        total += points;
        assert_eq!(spent(SPACE_WRITES).await, [total, total], "{method}");
    }
    assert_eq!(spent(REPO_WRITES).await, before);

    let left = SPACE_WRITES[0].points - total;
    let hour = limits.consume(&SPACE_WRITES[0], AUTHORITY, left).await;
    assert_eq!(hour.unwrap().remaining, 0);
    let (status, body) = post("space.createRecord", &record("3klate"), "").await;
    assert_eq!(status, Status::TooManyRequests, "{body}");
    assert_eq!(body["error"], "RateLimitExceeded");
    let (status, body) = post("space.createRecord", &record("3klate"), "bypass-me").await;
    assert_eq!(status, Status::Ok, "{body}");
}
