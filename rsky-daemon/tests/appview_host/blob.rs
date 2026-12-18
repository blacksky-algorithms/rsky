use crate::world::{catch_up, did_document, space, World, ALICE, BOB, DAEMON, SPACE_TYPE};
use rsky_daemon::host::identity::ServiceIdentity;
use rsky_daemon::host::Host;
use rsky_daemon::test_support::Gate;
use rsky_daemon::{Clock, SpaceId};
use std::sync::Arc;

const VIEWER: &str = "did:plc:viewer00000000000000001";
const METHOD: &str = "community.blacksky.internal.spaceBlob";
const IMAGE: &[u8] = b"an image that only its writer keeps";
const STREAM: [&str; 4] = [
    "--stream-bind",
    "127.0.0.1:0",
    "--stream-subscribers",
    VIEWER,
];

struct Served {
    world: World,
    host: Arc<Host>,
    url: String,
    cid: String,
}

fn viewer(key: &str) -> ServiceIdentity {
    ServiceIdentity::new(VIEWER, &key.repeat(32)).unwrap()
}

/// A host that follows Alice's space, in which she keeps one image.
async fn serve(more: &[&str]) -> Served {
    serve_with(IMAGE.to_vec(), more).await
}

async fn serve_with(image: Vec<u8>, more: &[&str]) -> Served {
    let world = World::new().await;
    let key = viewer("0b").document(None)["verificationMethod"][0]["publicKeyMultibase"].clone();
    let keys = [("atproto", key.as_str().unwrap().to_string())];
    let document = did_document(VIEWER, "https://unused.test", &keys);
    let known = world.services().documents.insert(VIEWER.into(), document);
    drop(known);
    let cid = world.write(ALICE, 1, |repo, _| repo.put_blob(image));
    let (host, url) = world.reachable_host(more).await;
    catch_up(&host).await;
    Served {
        world,
        host,
        url,
        cid,
    }
}

impl Served {
    fn token(&self, method: &str) -> String {
        viewer("0b").mint(DAEMON, method, self.world.clock.now().timestamp())
    }

    async fn ask(&self, token: Option<String>, query: &[(&str, &str)]) -> reqwest::Response {
        let request = reqwest::Client::new()
            .get(format!("{}/internal/v1/blob", self.url))
            .query(query);
        let request = match token {
            Some(token) => request.bearer_auth(token),
            None => request,
        };
        request.send().await.unwrap()
    }

    async fn status(&self, space: &str, repo: &str, cid: &str) -> (u16, String) {
        let query = [("space", space), ("repo", repo), ("cid", cid)];
        let answer = self.ask(Some(self.token(METHOD)), &query).await;
        let status = answer.status().as_u16();
        let body: serde_json::Value = answer.json().await.unwrap_or_default();
        (
            status,
            body["error"].as_str().unwrap_or_default().to_string(),
        )
    }

    async fn image(&self) -> reqwest::Response {
        let space = space().space_ref();
        let query = [
            ("space", space.as_str()),
            ("repo", ALICE),
            ("cid", &self.cid),
        ];
        self.ask(Some(self.token(METHOD)), &query).await
    }

    async fn counted(&self, result: &str) -> bool {
        let metrics = reqwest::get(format!("{}/metrics", self.url)).await.unwrap();
        let line = format!("daemon_blobs_total{{result=\"{result}\"}} 1");
        metrics.text().await.unwrap().contains(&line)
    }
}

#[tokio::test]
async fn a_blob_is_passed_on_from_its_writers_host_and_not_kept() {
    for more in [
        &["--blob-issuer", VIEWER][..],
        &[&["--blob-issuer", VIEWER][..], &STREAM].concat(),
    ] {
        let served = serve(more).await;
        let answer = served.image().await;
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.headers()["content-type"], "application/octet-stream");
        assert_eq!(answer.headers()["cache-control"], "no-store");
        assert_eq!(answer.bytes().await.unwrap(), IMAGE);
        assert!(served.counted("found").await);
        drop(served.host);
        let mut files = 0;
        for file in std::fs::read_dir(served.world.dir.path()).unwrap() {
            let kept = std::fs::read(file.unwrap().path()).unwrap();
            assert!(!kept.windows(IMAGE.len()).any(|part| part == IMAGE));
            files += 1;
        }
        assert!(files > 0);
    }
}

#[tokio::test]
async fn a_blob_is_given_to_the_one_service_named_and_to_nobody_else() {
    let served = serve(&["--blob-issuer", VIEWER]).await;
    let space = space().space_ref();
    let query = [
        ("space", space.as_str()),
        ("repo", ALICE),
        ("cid", &served.cid),
    ];
    let now = served.world.clock.now().timestamp();
    let tokens = [
        None,
        Some(served.token("community.blacksky.internal.spaceRefresh")),
        Some(viewer("0c").mint(DAEMON, METHOD, now)),
        Some(viewer("0b").mint(VIEWER, METHOD, now)),
        Some(
            ServiceIdentity::new(BOB, &"0b".repeat(32))
                .unwrap()
                .mint(DAEMON, METHOD, now),
        ),
    ];
    for token in tokens {
        assert_eq!(served.ask(token, &query).await.status(), 401);
    }
    assert_eq!(
        served
            .ask(Some(served.token(METHOD)), &query)
            .await
            .status(),
        200
    );

    let unnamed = serve(&[]).await;
    let answer = unnamed.ask(Some(unnamed.token(METHOD)), &query).await;
    assert_eq!(answer.status(), 404);
    let body: serde_json::Value = answer.json().await.unwrap();
    assert_eq!(body["error"], "NotFound");
}

#[tokio::test]
async fn a_blob_that_cannot_be_had_is_not_made_up() {
    let served = serve(&["--blob-issuer", VIEWER]).await;
    let space = space().space_ref();
    let cid = served.cid.as_str();
    let invalid = (400, "InvalidRequest".to_string());
    assert_eq!(served.status("nowhere", ALICE, cid).await, invalid);
    assert_eq!(served.status(&space, "nobody", cid).await, invalid);
    assert_eq!(served.status(&space, ALICE, "nothing").await, invalid);
    let partial = served
        .ask(Some(served.token(METHOD)), &[("space", &space)])
        .await;
    assert_eq!(partial.status(), 400);

    let missing = (404, "BlobNotFound".to_string());
    let other_space = SpaceId::new(BOB, SPACE_TYPE, "mutuals").space_ref();
    assert_eq!(served.status(&other_space, ALICE, cid).await, missing);
    assert_eq!(served.status(&space, BOB, cid).await, missing);
    let other = rsky_common::ipld::sha256_to_cid(vec![7; 32]).to_string();
    assert_eq!(served.status(&space, ALICE, &other).await, missing);
    assert!(!served.counted("error").await);

    served
        .world
        .fault(|faults| faults.corrupt_blob_cid = Some(cid.to_string()));
    let failed = (502, "UpstreamFailure".to_string());
    assert_eq!(served.status(&space, ALICE, cid).await, failed);
    assert!(served.counted("error").await);
    served.world.fault(|faults| faults.corrupt_blob_cid = None);
    assert_eq!(served.image().await.status(), 200);

    served.world.fault(|faults| faults.space_deleted = true);
    served.world.advance(86_400);
    catch_up(&served.host).await;
    served.world.fault(|faults| faults.space_deleted = false);
    assert_eq!(served.status(&space, ALICE, cid).await, missing);
}

#[tokio::test]
async fn a_slow_host_holds_two_turns_and_no_more() {
    let served = Arc::new(serve(&["--blob-issuer", VIEWER]).await);
    let gate = Arc::new(Gate::default());
    let held = (format!("blob of {ALICE}"), gate.clone());
    served.world.pds.state.write().unwrap().gates = [held].into();
    let mut waiting = Vec::new();
    for _ in 0..2 {
        let served = served.clone();
        waiting.push(tokio::spawn(async move { served.image().await.status() }));
        gate.reached.notified().await;
    }
    let space = space().space_ref();
    let busy = (429, "Busy".to_string());
    assert_eq!(served.status(&space, ALICE, &served.cid).await, busy);
    assert_eq!(served.status(&space, BOB, &served.cid).await, busy);
    assert!(!served.counted("found").await);

    served.world.pds.state.write().unwrap().gates.clear();
    gate.opened.notify_waiters();
    for answer in waiting {
        assert_eq!(answer.await.unwrap(), 200);
    }
    assert_eq!(served.image().await.status(), 200);
}

#[tokio::test]
async fn no_more_blobs_are_fetched_at_once_than_there_is_room_for() {
    let served = Arc::new(serve(&["--blob-issuer", VIEWER, "--blobs-at-once", "1"]).await);
    let gate = Arc::new(Gate::default());
    let held = (format!("blob of {ALICE}"), gate.clone());
    served.world.pds.state.write().unwrap().gates = [held].into();
    let first = served.clone();
    let waiting = tokio::spawn(async move { first.image().await.status() });
    gate.reached.notified().await;

    let space = space().space_ref();
    let busy = (429, "Busy".to_string());
    assert_eq!(served.status(&space, ALICE, &served.cid).await, busy);
    let unknown = SpaceId::new(BOB, SPACE_TYPE, "mutuals").space_ref();
    assert_eq!(served.status(&unknown, ALICE, &served.cid).await, busy);

    served.world.pds.state.write().unwrap().gates.clear();
    gate.opened.notify_waiters();
    assert_eq!(waiting.await.unwrap(), 200);
    assert_eq!(served.image().await.status(), 200);
    let missing = (404, "BlobNotFound".to_string());
    assert_eq!(served.status(&unknown, ALICE, &served.cid).await, missing);
    assert_eq!(served.image().await.status(), 200);
}

#[tokio::test]
async fn a_blob_takes_its_room_until_it_is_sent() {
    let large = vec![7; 16 * 1024 * 1024];
    let limits = ["--blob-issuer", VIEWER, "--blobs-at-once", "1"];
    let served = serve_with(large.clone(), &limits).await;

    let unread = served.image().await;
    assert_eq!(unread.status(), 200);
    let space = space().space_ref();
    let busy = (429, "Busy".to_string());
    assert_eq!(served.status(&space, ALICE, &served.cid).await, busy);

    assert_eq!(unread.bytes().await.unwrap().len(), large.len());
    let next = served.image().await;
    assert_eq!(next.status(), 200);
    drop(next);
    assert_eq!(served.image().await.status(), 200);
}
