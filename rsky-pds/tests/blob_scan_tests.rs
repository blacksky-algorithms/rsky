//! An upload is answered at once and scanned behind the request; a blob the
//! scanner rejects stops being served, cannot be uploaded again, and comes
//! back only when a moderator reverses the takedown.

mod common;

use common::{create_active_account, get_admin_token, get_client_in};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rocket::serde::json::json;
use serde_json::Value;
use std::time::{Duration, Instant};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const DID: &str = "did:plc:blobscanauthoraaaaaaaaaa";
const SCANNER_DID: &str = "did:web:scanner.test";

// a one-pixel PNG; bytes after its end make a different blob of the same type
const PNG: [u8; 69] = [
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0x00,
    0x00, 0x03, 0x01, 0x01, 0x00, 0xc9, 0xfe, 0x92, 0xef, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
    0x44, 0xae, 0x42, 0x60, 0x82,
];

fn png(suffix: &[u8]) -> Vec<u8> {
    [&PNG[..], suffix].concat()
}

/// Rejects a blob that ends in `MATCH`, slowly when it ends in `LATE MATCH`.
fn verdict(request: &Request) -> ResponseTemplate {
    let rejected = request.body.ends_with(b"MATCH");
    let body = match rejected {
        true => json!({
            "scanId": "scn_test", "verdict": "reject", "reason": "csam_match",
            "rule": "photodna_csam", "referenceId": "trk-1",
        }),
        false => json!({"scanId": "scn_test", "verdict": "allow"}),
    };
    let delay = match request.body.ends_with(b"LATE MATCH") {
        true => Duration::from_millis(1500),
        false => Duration::ZERO,
    };
    ResponseTemplate::new(200)
        .set_body_json(body)
        .set_delay(delay)
}

async fn upload(client: &Client, token: &str, bytes: Vec<u8>) -> (Status, Value) {
    let response = client
        .post("/xrpc/com.atproto.repo.uploadBlob")
        .header(ContentType::PNG)
        .header(Header::new("Authorization", token.to_owned()))
        .header(Header::new("X-Forwarded-For", "203.0.113.7"))
        .body(bytes)
        .dispatch()
        .await;
    let status = response.status();
    (status, response.into_json().await.unwrap_or(Value::Null))
}

async fn post_with(client: &Client, token: &str, rkey: &str, blob: &Value) -> (Status, Value) {
    let record = json!({
        "repo": DID,
        "collection": "app.bsky.feed.post",
        "rkey": rkey,
        "record": {
            "$type": "app.bsky.feed.post",
            "text": "with blob",
            "createdAt": "2024-01-01T00:00:00.000Z",
            "embed": {
                "$type": "app.bsky.embed.images",
                "images": [{"alt": "", "image": blob["blob"]}],
            },
        },
    });
    post_json(client, "/xrpc/com.atproto.repo.createRecord", token, record).await
}

async fn post_json(client: &Client, path: &str, token: &str, body: Value) -> (Status, Value) {
    let response = client
        .post(path)
        .header(ContentType::JSON)
        .header(Header::new("Authorization", token.to_owned()))
        .body(body.to_string())
        .dispatch()
        .await;
    let status = response.status();
    (status, response.into_json().await.unwrap_or(Value::Null))
}

async fn served_in(client: &Client, token: &str, space: &str, blob: &Value) -> Status {
    let cid = blob["blob"]["ref"]["$link"].as_str().unwrap();
    client
        .get(format!(
            "/xrpc/com.atproto.space.getBlob?space={space}&repo={DID}&cid={cid}"
        ))
        .header(Header::new("Authorization", token.to_owned()))
        .dispatch()
        .await
        .status()
}

async fn served(client: &Client, blob: &Value) -> Status {
    let cid = blob["blob"]["ref"]["$link"].as_str().unwrap();
    client
        .get(format!(
            "/xrpc/com.atproto.sync.getBlob?did={DID}&cid={cid}"
        ))
        .dispatch()
        .await
        .status()
}

/// Waits until the scan queue holds exactly `left` jobs.
async fn queue_settles_at(dir: &std::path::Path, left: i64) {
    let queue = rusqlite::Connection::open(dir.join("rsky/blob-scans.sqlite")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let jobs: i64 = queue
            .query_row("SELECT count(*) FROM blob_scan_job", [], |row| row.get(0))
            .unwrap();
        if jobs == left {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{jobs} scan jobs left, not {left}"
        );
        rocket::tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn uploads_are_scanned_behind_the_request_and_rejected_blobs_are_taken_down() {
    let scanner = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/community.blacksky.moderation.scanBlob"))
        .and(query_param("did", DID))
        .and(query_param("callerIp", "203.0.113.7"))
        .respond_with(verdict)
        .mount(&scanner)
        .await;
    std::env::set_var("PDS_BLOB_SCAN_ENABLED", "true");
    std::env::set_var("PDS_BLOB_SCAN_URL", scanner.uri());
    std::env::set_var("PDS_BLOB_SCAN_DID", SCANNER_DID);
    std::env::set_var(
        "PDS_SERVICE_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
        "22".repeat(32),
    );
    std::env::set_var("PDS_BLOB_SCAN_FORWARD_IP", "true");
    std::env::set_var("PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS", "365");

    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("PDS_DATA_DIRECTORY", dir.path());
    let client = get_client_in(dir.path()).await;
    let token = format!(
        "Bearer {}",
        create_active_account(&client, DID, "blobscan").await
    );

    // a clean image is scanned, forgotten by the queue, and served
    let (status, clean) = upload(&client, &token, png(b"")).await;
    assert_eq!(status, Status::Ok, "{clean}");
    let (status, json) = post_with(&client, &token, "3lfixtureaa2a", &clean).await;
    assert_eq!(status, Status::Ok, "{json}");
    queue_settles_at(dir.path(), 0).await;
    assert_eq!(served(&client, &clean).await, Status::Ok);
    let scans = scanner.received_requests().await.unwrap();
    assert_eq!(scans.len(), 1);
    assert_eq!(scans[0].body, png(b""));
    let auth = scans[0].headers["authorization"].to_str().unwrap();
    let jwt = auth.strip_prefix("Bearer ").unwrap();
    assert_eq!(jwt.split('.').count(), 3, "expected signed service JWT");
    let query: std::collections::HashMap<_, _> = scans[0].url.query_pairs().into_owned().collect();
    assert_eq!(query["did"], DID);
    assert_eq!(
        query["cid"],
        clean["blob"]["ref"]["$link"].as_str().unwrap()
    );
    assert_eq!(scans[0].headers["content-type"], "image/png");
    assert!(chrono::DateTime::parse_from_rfc3339(&query["uploadedAt"]).is_ok());

    // a match that no record names yet is taken down where it was uploaded
    let (status, untethered) = upload(&client, &token, png(b"MATCH")).await;
    assert_eq!(status, Status::Ok, "the upload is answered before the scan");
    queue_settles_at(dir.path(), 0).await;
    let (status, json) = upload(&client, &token, png(b"MATCH")).await;
    assert_ne!(status, Status::Ok, "{json}");
    let temp = std::path::PathBuf::from(std::env::var("PDS_BLOBSTORE_DISK_LOCATION").unwrap())
        .join("tempt")
        .join(DID);
    assert_eq!(
        std::fs::read_dir(&temp).unwrap().count(),
        0,
        "no copy is kept"
    );
    queue_settles_at(dir.path(), 0).await;
    let (status, json) = post_with(&client, &token, "3lfixtureaa2b", &untethered).await;
    assert_ne!(status, Status::Ok, "{json}");
    assert_eq!(served(&client, &untethered).await, Status::BadRequest);

    // a match already in a post is served until the scanner answers
    let (status, posted) = upload(&client, &token, png(b"LATE MATCH")).await;
    assert_eq!(status, Status::Ok);
    let (status, json) = post_with(&client, &token, "3lfixtureaa2c", &posted).await;
    assert_eq!(status, Status::Ok, "{json}");
    assert_eq!(served(&client, &posted).await, Status::Ok);
    queue_settles_at(dir.path(), 0).await;
    assert_eq!(served(&client, &posted).await, Status::BadRequest);
    assert_eq!(served(&client, &clean).await, Status::Ok);

    // blobs of space records are scanned and taken down the same way
    let (status, body) = post_json(
        &client,
        "/xrpc/com.atproto.space.createSpace",
        &token,
        json!({
            "spaceType": "com.example.forum",
            "skey": "main",
            "policy": {"$type": "com.atproto.memberspace.policy"},
        }),
    )
    .await;
    assert_eq!(status, Status::Ok, "{body}");
    // `createSpace` answers `space` alone, the one output field its lexicon
    // declares. It does not send the undeclared `uri` that once sat beside it.
    let space = body["space"].as_str().unwrap().to_owned();
    let (_, private_clean) = upload(&client, &token, png(b"SPACE")).await;
    let (_, private_match) = upload(&client, &token, png(b"SPACE LATE MATCH")).await;
    for (rkey, blob) in [("3kclean", &private_clean), ("3kmatch", &private_match)] {
        let (status, body) = post_json(
            &client,
            "/xrpc/com.atproto.space.createRecord",
            &token,
            json!({
                "space": space,
                "repo": DID,
                "collection": "com.example.post",
                "rkey": rkey,
                "record": {"text": "for my friends", "photo": blob["blob"]},
            }),
        )
        .await;
        assert_eq!(status, Status::Ok, "{body}");
    }
    assert_eq!(
        served_in(&client, &token, &space, &private_match).await,
        Status::Ok
    );
    queue_settles_at(dir.path(), 0).await;
    assert_eq!(
        served_in(&client, &token, &space, &private_match).await,
        Status::BadRequest
    );
    assert_eq!(
        served_in(&client, &token, &space, &private_clean).await,
        Status::Ok
    );

    // a moderator reversing the takedown brings the blob back
    let response = client
        .post("/xrpc/com.atproto.admin.updateSubjectStatus")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(
            json!({
                "subject": {
                    "$type": "com.atproto.admin.defs#repoBlobRef",
                    "did": DID,
                    "cid": posted["blob"]["ref"]["$link"],
                },
                "takedown": {"applied": false},
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(served(&client, &posted).await, Status::Ok);

    // the reversed blob uploaded again is not scanned again
    let (status, json) = upload(&client, &token, png(b"LATE MATCH")).await;
    assert_eq!(status, Status::Ok, "{json}");
    queue_settles_at(dir.path(), 0).await;
    assert_eq!(served(&client, &posted).await, Status::Ok);
    assert_eq!(scanner.received_requests().await.unwrap().len(), 5);

    let metrics = client
        .get("/metrics")
        .dispatch()
        .await
        .into_string()
        .await
        .unwrap();
    for line in [
        "pds_blob_scan_enqueued_total 5",
        "pds_blob_scan_outcomes_total{verdict=\"allow\"} 2",
        "pds_blob_scan_outcomes_total{verdict=\"reject\"} 3",
        "pds_blob_scan_queue_depth{state=\"pending\"} 0",
        "pds_blob_scan_queue_depth{state=\"failed\"} 0",
        "pds_blob_scan_duration_seconds_count 5",
    ] {
        assert!(metrics.contains(line), "missing {line}\n{metrics}");
    }

    let queue = rusqlite::Connection::open(dir.path().join("rsky/blob-scans.sqlite")).unwrap();
    let given_up = "INSERT INTO blob_scan_job \
        (did, cid, mime_type, size, state, next_attempt_at, queued_at, created_at, updated_at) \
        VALUES ('did:plc:nobody', 'cid', 'image/png', 1, 'failed', '', '', '', '')";
    queue.execute(given_up, []).unwrap();
    let (requeued, code) = rsky_pds::cli::run(rsky_pds::cli::Command::RequeueFailedBlobScans)
        .await
        .unwrap();
    assert_eq!(code, 0);
    assert_eq!(requeued["requeued"], 1);

    use rsky_pds::cli::{run, Command};
    let cid_of = |blob: &Value| blob["blob"]["ref"]["$link"].as_str().unwrap().to_owned();
    let list = || async { run(Command::ListScanQuarantine).await.unwrap().0 };
    let purge = |one, expired, confirm| {
        run(Command::PurgeScanQuarantine {
            one,
            expired,
            confirm,
        })
    };
    let cids_in = |objects: &Value| {
        let objects = objects.as_array().unwrap().iter();
        let mut cids: Vec<String> = objects
            .map(|o| o["cid"].as_str().unwrap().to_owned())
            .collect();
        cids.sort();
        cids
    };

    let listed = list().await;
    let mut rejected = vec![cid_of(&untethered), cid_of(&posted), cid_of(&private_match)];
    rejected.sort();
    assert_eq!(cids_in(&listed), rejected);
    for object in listed.as_array().unwrap() {
        assert_eq!(object["did"], DID);
        assert_eq!(object["expired"], false);
        assert!(object["quarantinedAt"].as_str().unwrap() < object["expiresAt"].as_str().unwrap());
    }

    let (dry, code) = purge(None, false, false).await.unwrap();
    assert_eq!(code, 0);
    assert_eq!(dry["deleted"], false);
    assert_eq!(cids_in(&dry["objects"]), rejected);
    assert_eq!(cids_in(&list().await), rejected);

    let one = Some((DID.to_owned(), cid_of(&untethered)));
    let (gone, _) = purge(one.clone(), false, false).await.unwrap();
    assert_eq!(gone["deleted"], true);
    assert_eq!(cids_in(&gone["objects"]), [cid_of(&untethered)]);
    assert!(purge(one, false, false).await.is_err());

    let (expired, _) = purge(None, true, false).await.unwrap();
    assert_eq!(expired["deleted"], true);
    assert!(cids_in(&expired["objects"]).is_empty());
    let mut old = listed.as_array().unwrap().iter();
    let old = old.find(|o| o["cid"] == cid_of(&posted)).unwrap();
    let long_ago = std::time::SystemTime::now() - Duration::from_secs(366 * 86_400);
    let file = std::fs::File::options()
        .write(true)
        .open(old["key"].as_str().unwrap());
    file.unwrap().set_modified(long_ago).unwrap();
    assert_eq!(
        list()
            .await
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["expired"] == true)
            .count(),
        1
    );
    let (expired, _) = purge(None, true, false).await.unwrap();
    assert_eq!(cids_in(&expired["objects"]), [cid_of(&posted)]);
    assert_eq!(cids_in(&list().await), [cid_of(&private_match)]);

    assert_eq!(served(&client, &posted).await, Status::Ok);

    std::env::remove_var("PDS_BLOB_SCAN_ENABLED");
    let unknown = list().await;
    assert_eq!(unknown[0]["expiresAt"], Value::Null);
    assert_eq!(unknown[0]["expired"], false);
    let refused = purge(None, true, false).await.unwrap_err().to_string();
    assert!(
        refused.contains("PDS_BLOB_SCAN_QUARANTINE_RETENTION_DAYS"),
        "{refused}"
    );

    std::env::set_var("PDS_COEXISTENCE", "true");
    let refused = purge(None, false, true).await.unwrap_err().to_string();
    assert!(refused.contains("PDS_COEXISTENCE"), "{refused}");
    std::env::remove_var("PDS_COEXISTENCE");

    let (all, _) = purge(None, false, true).await.unwrap();
    assert_eq!(all["deleted"], true);
    assert_eq!(cids_in(&all["objects"]), [cid_of(&private_match)]);
    assert!(cids_in(&list().await).is_empty());

    Mock::given(method("GET"))
        .and(query_param("list-type", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<ListBucketResult/>"))
        .mount(&scanner)
        .await;
    std::env::remove_var("PDS_BLOBSTORE_DISK_LOCATION");
    std::env::set_var("PDS_ACTOR_STORE_DIRECTORY", dir.path().join("actors"));
    std::env::set_var("PDS_BLOBSTORE_S3_ENDPOINT", scanner.uri());
    std::env::set_var("PDS_BLOBSTORE_S3_REGION", "us-east-1");
    std::env::set_var("PDS_BLOBSTORE_S3_ACCESS_KEY_ID", "k");
    std::env::set_var("PDS_BLOBSTORE_S3_SECRET_ACCESS_KEY", "s");
    assert!(cids_in(&list().await).is_empty());
    let listings = scanner.received_requests().await.unwrap();
    let listings = listings.iter().filter(|r| r.method.as_str() == "GET");
    assert_eq!(listings.count(), 1);

    std::env::set_var("PDS_BLOB_SCAN_DB", dir.path().join("absent.sqlite"));
    assert!(cids_in(&list().await).is_empty());
}
