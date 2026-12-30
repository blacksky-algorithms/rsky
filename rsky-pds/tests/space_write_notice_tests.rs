//! Telling a space's host of a write (0016 beta, §Write notifications): "Repo
//! hosts are responsible for reliably updating the space host with the latest
//! repo state".
//!
//! A notice waits on another server when the space is hosted elsewhere, or when
//! an app manages it. The notice is kept until that server has answered, and
//! the write does not wait for it.
//!
//! So is the word a space hosted here owes its registered syncers: that their
//! registration lapsed, or that the space was deleted. Of a write they are told
//! once.
//!
//! The other servers here are local ones, which the outbound transport only
//! reaches in development mode: `pds` sets `PDS_DEV_MODE` before the server
//! makes its first outbound request. The server retries on its own every few
//! seconds, so the tests do not count on how many attempts were made.

use chrono::{Duration, Utc};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rsky_lexicon::com::atproto::admin::StatusAttr;
use rsky_pds::account_manager::AccountManager;
use rsky_pds::actor_store::blobstore::BlobstoreFactory;
use rsky_pds::actor_store::space::{NewSyncRegistration, Subscriber};
use rsky_pds::actor_store::{ActorStore, ActorStoreReader};
use rsky_pds::config::ServerConfig;
use rsky_pds::syncer_notices::SyncerNotices;
use rsky_pds::write_notices::{spawn_passes, WriteNotices};
use rsky_space::space_id::SpaceId;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

mod common;
use common::{create_active_account, set_pds_endpoint, set_space_host};

const WRITER: &str = "did:plc:noticewriteraaaaaaaaaaaa";
const SPACE_TYPE: &str = "com.example.forum";
const COLLECTION: &str = "com.example.post";

/// The space authority of the test `name`d. The mock directory is shared by the
/// tests, so each has its own.
fn authority(name: &str) -> String {
    format!("did:plc:{name:a<24}")
}

/// A server with the writer's account, and the writer's session.
async fn pds() -> (tempfile::TempDir, Client, String) {
    std::env::set_var("PDS_DEV_MODE", "true");
    let (dir, client) = common::get_client().await;
    let token = create_active_account(&client, WRITER, "noticewriter").await;
    (dir, client, token)
}

fn notices(client: &Client) -> &WriteNotices {
    client.rocket().state::<WriteNotices>().unwrap()
}

fn accounts(client: &Client) -> &AccountManager {
    client.rocket().state::<AccountManager>().unwrap()
}

async fn store(client: &Client, did: &str) -> ActorStoreReader {
    let blobstore = client.rocket().state::<BlobstoreFactory>().unwrap();
    client
        .rocket()
        .state::<ActorStore>()
        .unwrap()
        .read(did.to_string(), blobstore.blobstore(did.to_string()))
        .await
        .unwrap()
}

async fn post(client: &Client, method: &str, token: &str, body: Value) -> Value {
    let response = client
        .post(format!("/xrpc/{method}"))
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(body.to_string())
        .dispatch()
        .await;
    let status = response.status();
    let body = response.into_json().await.unwrap_or(Value::Null);
    assert_eq!(status, Status::Ok, "{method}: {body}");
    body
}

fn space(authority: &str, skey: &str) -> String {
    format!("at://{authority}/space/{SPACE_TYPE}/{skey}")
}

/// Write a record to the writer's repo in `space`, without reading the repo
/// back. For a space whose authority cannot be resolved, where the write
/// lands but `getLatestCommit` cannot answer.
async fn write_only(client: &Client, token: &str, space: &str, rkey: &str) {
    post(
        client,
        "com.atproto.space.createRecord",
        token,
        json!({"space": space, "repo": WRITER, "collection": COLLECTION,
               "rkey": rkey, "record": {"text": rkey}}),
    )
    .await;
}

/// Write a record to the writer's repo in `space`. Answers the repo's new
/// revision.
async fn write(client: &Client, token: &str, space: &str, rkey: &str) -> String {
    write_only(client, token, space, rkey).await;
    // `createRecord` answers the `uri` and `cid` its lexicon declares and
    // nothing more, so the revision the write produced is read from
    // `getLatestCommit`, whose lexicon does declare a commit.
    let response = client
        .get(format!(
            "/xrpc/com.atproto.space.getLatestCommit?space={space}&repo={WRITER}"
        ))
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let head: Value = response.into_json().await.unwrap();
    head["commit"]["rev"].as_str().unwrap().to_string()
}

/// Answers as the test last had it answer, and remembers what it was sent.
#[derive(Clone)]
struct Answers {
    status: Arc<AtomicU16>,
    body: Value,
    sent: Arc<Mutex<Vec<(u16, Value)>>>,
}

impl Answers {
    fn new(status: u16, body: Value) -> Answers {
        Answers {
            status: Arc::new(AtomicU16::new(status)),
            body,
            sent: Arc::default(),
        }
    }

    fn set(&self, status: u16) {
        self.status.store(status, Ordering::SeqCst);
    }
}

impl Respond for Answers {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let status = self.status.load(Ordering::SeqCst);
        let body = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        self.sent.lock().unwrap().push((status, body));
        ResponseTemplate::new(status).set_body_json(&self.body)
    }
}

/// Another server: a space host, or a syncer.
struct Host {
    server: MockServer,
    answers: Answers,
}

impl Host {
    async fn answering(status: u16) -> Host {
        let server = MockServer::start().await;
        let answers = Answers::new(status, json!({}));
        Mock::given(method("POST"))
            .respond_with(answers.clone())
            .mount(&server)
            .await;
        Host { server, answers }
    }

    /// What it was sent and answered with `status`.
    fn sent(&self, status: u16) -> Vec<Value> {
        let sent = self.answers.sent.lock().unwrap();
        sent.iter()
            .filter(|(answered, _)| *answered == status)
            .map(|(_, body)| body.clone())
            .collect()
    }

    /// The repo revisions it was told of, and answered with `status`.
    fn told(&self, status: u16) -> Vec<String> {
        self.sent(status)
            .iter()
            .map(|notice| notice["repoRev"].as_str().unwrap().to_string())
            .collect()
    }
}

/// Wait for the attempts under way: the first ones, and a pass the server may
/// be making.
async fn attempts_made(client: &Client) {
    notices(client).first_attempts_made().await;
    notices(client).deliver_due(Utc::now()).await.unwrap();
}

/// Make the attempts due an hour from now, by when any rest or backoff after
/// a few attempts has ended.
async fn an_hour_later(client: &Client) {
    notices(client)
        .deliver_due(Utc::now() + Duration::hours(1))
        .await
        .unwrap();
}

async fn waiting(client: &Client) -> usize {
    notices(client).pending().await.unwrap()
}

#[tokio::test]
async fn a_notice_is_kept_until_the_spaces_host_takes_it() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(503).await;
    let authority = authority("kept");
    set_pds_endpoint(&authority, &host.server.uri());
    assert_eq!(waiting(&client).await, 0);

    write(&client, &token, &space(&authority, "main"), "3kfirst").await;
    let latest = write(&client, &token, &space(&authority, "main"), "3ksecond").await;
    attempts_made(&client).await;
    assert!(!host.told(503).is_empty(), "no attempt was made");
    // One for the repo in the space, however many writes it had.
    assert_eq!(waiting(&client).await, 1);

    host.answers.set(200);
    an_hour_later(&client).await;
    assert_eq!(waiting(&client).await, 0);
    assert_eq!(host.told(200), vec![latest]);
    let notice = &host.sent(200)[0];
    assert_eq!(notice["repo"], WRITER);
    assert_eq!(
        notice["space"],
        format!("at:space/{authority}/{SPACE_TYPE}/main")
    );
    assert!(notice["data"]["$bytes"].is_string(), "{notice}");
}

#[tokio::test]
async fn a_restart_does_not_lose_a_notice() {
    let (dir, client, token) = pds().await;
    let host = Host::answering(503).await;
    let authority = authority("restarted");
    set_pds_endpoint(&authority, &host.server.uri());
    let latest = write(&client, &token, &space(&authority, "main"), "3kkept").await;
    attempts_made(&client).await;
    drop(client);

    let client = common::get_client_in(dir.path()).await;
    assert_eq!(waiting(&client).await, 1);
    host.answers.set(200);
    an_hour_later(&client).await;
    assert_eq!(waiting(&client).await, 0);
    assert_eq!(host.told(200), vec![latest]);
}

#[tokio::test]
async fn a_refused_notice_is_dropped() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(400).await;
    let authority = authority("refused");
    set_pds_endpoint(&authority, &host.server.uri());

    let refused = write(&client, &token, &space(&authority, "main"), "3krefused").await;
    attempts_made(&client).await;
    assert_eq!(waiting(&client).await, 0);
    // With the beta's method, then the alpha's.
    assert_eq!(host.told(400), vec![refused.clone(), refused]);
}

#[tokio::test]
async fn a_notice_is_dropped_after_72_hours() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(503).await;
    let authority = authority("old");
    set_pds_endpoint(&authority, &host.server.uri());
    write(&client, &token, &space(&authority, "main"), "3kold").await;
    attempts_made(&client).await;

    let later = |hours| Utc::now() + Duration::hours(hours);
    notices(&client).deliver_due(later(71)).await.unwrap();
    assert_eq!(waiting(&client).await, 1);
    notices(&client).deliver_due(later(73)).await.unwrap();
    assert_eq!(waiting(&client).await, 0);
}

/// A host that does not serve the 0016 beta's method is told with the alpha's,
/// which names the space the alpha's way.
#[tokio::test]
async fn a_host_of_the_alpha_is_told_with_its_own_method() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(200).await;
    Mock::given(path("/xrpc/com.atproto.space.notifyRepoUpdate"))
        .respond_with(ResponseTemplate::new(404))
        .with_priority(1)
        .mount(&host.server)
        .await;
    let authority = authority("alpha");
    let space = space(&authority, "main");
    set_pds_endpoint(&authority, &host.server.uri());
    let written = write(&client, &token, &space, "3kalpha").await;
    attempts_made(&client).await;
    assert_eq!(waiting(&client).await, 0);
    assert_eq!(host.told(200), vec![written]);
    let notice = &host.sent(200)[0];
    assert_eq!(notice["space"], space);
    assert_eq!(notice["repo"], WRITER);
}

/// A host that refuses a notice may be one the authority has since moved away
/// from.
#[tokio::test]
async fn a_notice_follows_the_authority_to_its_new_host() {
    let (_dir, client, token) = pds().await;
    let (old, new) = (Host::answering(200).await, Host::answering(200).await);
    let authority = authority("moved");
    let space = space(&authority, "main");
    set_pds_endpoint(&authority, &old.server.uri());
    let before = write(&client, &token, &space, "3kbefore").await;
    attempts_made(&client).await;
    assert_eq!(old.told(200), vec![before]);

    old.answers.set(400);
    set_pds_endpoint(&authority, &new.server.uri());
    let after = write(&client, &token, &space, "3kafter").await;
    attempts_made(&client).await;
    assert_eq!(new.told(200), vec![after]);
    assert_eq!(waiting(&client).await, 0);
}

/// An authority of the alpha may host its spaces apart from its PDS.
#[tokio::test]
async fn a_notice_the_authoritys_pds_refuses_goes_to_its_space_host() {
    let (_dir, client, token) = pds().await;
    let (its_pds, host) = (Host::answering(400).await, Host::answering(200).await);
    let authority = authority("apart");
    set_pds_endpoint(&authority, &its_pds.server.uri());
    set_space_host(&authority, &host.server.uri());
    let written = write(&client, &token, &space(&authority, "main"), "3kapart").await;
    attempts_made(&client).await;
    assert_eq!(host.told(200), vec![written.clone()]);
    assert_eq!(its_pds.told(400), vec![written.clone(), written]);
    assert_eq!(waiting(&client).await, 0);
}

/// A server that does not answer is left alone for a while. The notices that
/// wait on it do not hold up the notices for other servers.
#[tokio::test]
async fn a_host_that_does_not_answer_holds_up_no_other() {
    let (_dir, client, token) = pds().await;
    let (down, up) = (Host::answering(503).await, Host::answering(200).await);
    let (unanswered, elsewhere) = (authority("down"), authority("up"));
    set_pds_endpoint(&unanswered, &down.server.uri());
    set_pds_endpoint(&elsewhere, &up.server.uri());

    let mut written = Vec::new();
    for skey in ["one", "two", "three"] {
        written.push(write(&client, &token, &space(&unanswered, skey), "3kdown").await);
        attempts_made(&client).await;
    }
    let other = write(&client, &token, &space(&elsewhere, "main"), "3kup").await;
    attempts_made(&client).await;
    assert_eq!(up.told(200), vec![other]);
    assert_eq!(waiting(&client).await, 3);

    down.answers.set(200);
    an_hour_later(&client).await;
    assert_eq!(waiting(&client).await, 0);
    let mut told = down.told(200);
    told.sort();
    assert_eq!(told, written);
}

/// An authority that names no host, or whose document cannot be read, may be
/// reachable later.
#[tokio::test]
async fn a_notice_waits_for_a_host_to_be_named() {
    let (_dir, client, token) = pds().await;
    let authority = authority("unnamed");
    set_pds_endpoint(&authority, "");
    let latest = write(&client, &token, &space(&authority, "main"), "3knohost").await;
    let unreadable = space("did:web:localhost%3A1", "main");
    write_only(&client, &token, &unreadable, "3knodoc").await;
    attempts_made(&client).await;
    assert_eq!(waiting(&client).await, 2);

    let host = Host::answering(200).await;
    set_pds_endpoint(&authority, &host.server.uri());
    an_hour_later(&client).await;
    assert_eq!(host.told(200), vec![latest]);
    assert_eq!(waiting(&client).await, 1);
}

/// A 500 says nothing of the server's other notices.
#[tokio::test]
async fn a_host_that_fails_at_one_notice_is_sent_the_next() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(500).await;
    let authority = authority("failed");
    set_pds_endpoint(&authority, &host.server.uri());
    for skey in ["one", "two"] {
        let written = write(&client, &token, &space(&authority, skey), "3kfailed").await;
        attempts_made(&client).await;
        assert!(host.told(500).contains(&written));
    }
    assert_eq!(waiting(&client).await, 2);
}

/// Once a server has failed to answer, the rest of the notices that wait on it
/// are put off without asking it.
#[tokio::test]
async fn a_host_that_does_not_answer_is_not_sent_every_notice() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(503).await;
    let authority = authority("crowded");
    set_pds_endpoint(&authority, &host.server.uri());
    // More than two passes can have under way at once: the server may make one
    // of its own.
    let many = 40;
    for n in 0..many {
        let space = space(&authority, &format!("s{n}"));
        write(&client, &token, &space, "3kmany").await;
    }
    attempts_made(&client).await;
    let first = host.told(503).len();

    an_hour_later(&client).await;
    let sent = host.told(503).len() - first;
    assert!((1..many).contains(&sent), "sent {sent}");
    assert_eq!(waiting(&client).await, many);
}

/// What is due is sent without anyone asking.
#[tokio::test]
async fn the_background_passes_send_what_is_due() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(500).await;
    let authority = authority("background");
    set_pds_endpoint(&authority, &host.server.uri());
    let latest = write(&client, &token, &space(&authority, "main"), "3kdue").await;
    attempts_made(&client).await;

    host.answers.set(200);
    accounts(&client)
        .db
        .run(|conn| {
            conn.execute("UPDATE rsky_space_write_notice SET next_attempt_at = 0", [])?;
            Ok(())
        })
        .await
        .unwrap();

    spawn_passes(
        notices(&client).clone(),
        std::time::Duration::from_millis(10),
    );
    for _ in 0..500 {
        if waiting(&client).await == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(host.told(200), vec![latest]);
}

/// A space its authority does not have has no writer set to update.
#[tokio::test]
async fn a_write_to_a_space_that_does_not_exist_leaves_no_notice() {
    let (_dir, client, token) = pds().await;
    let authority = authority("nospace");
    create_active_account(&client, &authority, "noticeauthority").await;
    write(&client, &token, &space(&authority, "main"), "3knospace").await;
    attempts_made(&client).await;
    assert_eq!(waiting(&client).await, 0);
}

/// Nothing is said of a deactivated account's repo until the account is back.
#[tokio::test]
async fn a_notice_waits_out_its_writers_deactivation() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(503).await;
    let authority = authority("paused");
    set_pds_endpoint(&authority, &host.server.uri());
    let latest = write(&client, &token, &space(&authority, "main"), "3kpaused").await;
    attempts_made(&client).await;

    let accounts = accounts(&client);
    accounts.deactivate_account(WRITER, None).await.unwrap();
    attempts_made(&client).await;
    host.answers.set(200);
    an_hour_later(&client).await;
    assert!(host.told(200).is_empty());
    assert_eq!(waiting(&client).await, 1);

    accounts.activate_account(WRITER).await.unwrap();
    notices(&client)
        .deliver_due(Utc::now() + Duration::hours(3))
        .await
        .unwrap();
    assert_eq!(host.told(200), vec![latest]);
    assert_eq!(waiting(&client).await, 0);
}

#[tokio::test]
async fn a_deleted_writers_notice_is_dropped() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(503).await;
    let authority = authority("deleted");
    set_pds_endpoint(&authority, &host.server.uri());
    write(&client, &token, &space(&authority, "main"), "3kdeleted").await;
    attempts_made(&client).await;

    accounts(&client).delete_account(WRITER).await.unwrap();
    attempts_made(&client).await;
    host.answers.set(200);
    an_hour_later(&client).await;
    assert!(host.told(200).is_empty());
    assert_eq!(waiting(&client).await, 0);
}

/// A notice that cannot be kept is still sent once.
#[tokio::test]
async fn a_notice_that_cannot_be_kept_is_still_sent() {
    let (_dir, client, token) = pds().await;
    let host = Host::answering(200).await;
    let authority = authority("unkept");
    set_pds_endpoint(&authority, &host.server.uri());
    accounts(&client)
        .db
        .run(|conn| {
            conn.execute("CREATE TABLE rsky_space_write_notice (other TEXT)", [])?;
            Ok(())
        })
        .await
        .unwrap();

    let latest = write(&client, &token, &space(&authority, "main"), "3kunkept").await;
    notices(&client).first_attempts_made().await;
    assert_eq!(host.told(200), vec![latest]);
    assert!(notices(&client).deliver_due(Utc::now()).await.is_err());
}

/// An app that manages a space, at its own `did:web`.
struct App {
    _server: MockServer,
    did: String,
}

impl App {
    /// Answers the access check with `answers`.
    async fn new(answers: impl Respond + 'static) -> App {
        let server = MockServer::start().await;
        let did = format!("did:web:localhost%3A{}", server.address().port());
        Mock::given(path("/.well-known/did.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": did,
                "service": [{"id": "#managing_app", "type": "ManagingApp",
                             "serviceEndpoint": server.uri()}]
            })))
            .mount(&server)
            .await;
        Mock::given(path("/xrpc/com.atproto.managedspace.checkAccess"))
            .respond_with(answers)
            .mount(&server)
            .await;
        App {
            _server: server,
            did,
        }
    }

    /// Creates a space the app manages, owned by `authority`, an account it
    /// creates on this host. Answers the authority's session and the space.
    async fn space(&self, client: &Client, authority: &str) -> (String, String) {
        let token = create_active_account(client, authority, "noticeauthority").await;
        let created = post(
            client,
            "com.atproto.space.createSpace",
            &token,
            json!({"spaceType": SPACE_TYPE, "skey": "managed", "policy": {
                "$type": "com.atproto.managedspace.policy",
                "managingApp": format!("{}#managing_app", self.did),
            }}),
        )
        .await;
        assert!(created["space"].is_string(), "{created}");
        // The alpha form, which this host still reads, built rather than read
        // back: createSpace answers only the beta `space`.
        (
            token,
            format!("at://{authority}/space/{SPACE_TYPE}/managed"),
        )
    }
}

/// Lets anyone write, once the test drops the other end.
struct Held(Mutex<Receiver<()>>);

impl Respond for Held {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let _ = self.0.lock().unwrap().recv();
        ResponseTemplate::new(200).set_body_json(json!({"read": true, "write": true}))
    }
}

/// The revision `space`'s writer set has for the writer's repo.
async fn tracked(client: &Client, authority: &str, space: &str) -> Option<String> {
    store(client, authority)
        .await
        .space
        .list_writers(space, 100, None)
        .await
        .unwrap()
        .into_iter()
        .find(|writer| writer.did == WRITER)
        .map(|writer| writer.rev)
}

#[tokio::test]
async fn a_write_does_not_wait_for_the_managing_app() {
    let (_dir, client, token) = pds().await;
    let (release, held) = channel();
    let app = App::new(Held(Mutex::new(held))).await;
    let authority = authority("slow");
    let (_, space) = app.space(&client, &authority).await;

    let latest = write(&client, &token, &space, "3kmanaged").await;
    assert_eq!(tracked(&client, &authority, &space).await, None);

    drop(release);
    attempts_made(&client).await;
    assert_eq!(tracked(&client, &authority, &space).await, Some(latest));
    assert_eq!(waiting(&client).await, 0);
}

#[tokio::test]
async fn a_managing_apps_outage_does_not_lose_the_writer() {
    let (_dir, client, token) = pds().await;
    let answers = Answers::new(503, json!({"read": true, "write": true}));
    let app = App::new(answers.clone()).await;
    let authority = authority("outage");
    let (_, space) = app.space(&client, &authority).await;

    let latest = write(&client, &token, &space, "3koutage").await;
    attempts_made(&client).await;
    assert_eq!(tracked(&client, &authority, &space).await, None);
    assert_eq!(waiting(&client).await, 1);

    answers.set(200);
    an_hour_later(&client).await;
    assert_eq!(tracked(&client, &authority, &space).await, Some(latest));
    assert_eq!(waiting(&client).await, 0);
}

#[tokio::test]
async fn a_writer_the_managing_app_refuses_is_not_tracked() {
    let (_dir, client, token) = pds().await;
    let app = App::new(Answers::new(200, json!({"read": true, "write": false}))).await;
    let authority = authority("unwelcome");
    let (_, space) = app.space(&client, &authority).await;

    write(&client, &token, &space, "3kunwelcome").await;
    attempts_made(&client).await;
    assert_eq!(tracked(&client, &authority, &space).await, None);
    assert_eq!(waiting(&client).await, 0);
}

/// A space deleted while its app was out has no writer set to update.
#[tokio::test]
async fn a_deleted_spaces_notice_is_dropped() {
    let (_dir, client, token) = pds().await;
    let answers = Answers::new(503, json!({"read": true, "write": true}));
    let app = App::new(answers.clone()).await;
    let (authority_token, space) = app.space(&client, &authority("gone")).await;
    write(&client, &token, &space, "3kgone").await;
    attempts_made(&client).await;
    assert_eq!(waiting(&client).await, 1);

    post(
        &client,
        "com.atproto.space.deleteSpace",
        &authority_token,
        json!({"space": space}),
    )
    .await;
    answers.set(200);
    an_hour_later(&client).await;
    assert_eq!(waiting(&client).await, 0);
}

/// An account for `authority` on this host, and a space of its own that anyone
/// may write to. Answers the authority's session and the space.
async fn open_space(client: &Client, authority: &str) -> (String, String) {
    let token = create_active_account(client, authority, "noticeauthority").await;
    let created = post(
        client,
        "com.atproto.space.createSpace",
        &token,
        json!({"spaceType": SPACE_TYPE, "skey": "open", "policy": {
            "$type": "com.atproto.memberspace.policy", "publicWrite": true,
        }}),
    )
    .await;
    assert!(created["space"].is_string(), "{created}");
    (token, format!("at://{authority}/space/{SPACE_TYPE}/open"))
}

/// An authority that moved to another host leaves its store here, deactivated.
/// Its space is the new host's to keep, so that host is told of a write here,
/// and the writer set left behind does not change.
#[tokio::test]
async fn a_write_is_told_to_the_host_an_authority_here_moved_to() {
    let (_dir, client, token) = pds().await;
    let authority = authority("left");
    let (_, space) = open_space(&client, &authority).await;
    let before = write(&client, &token, &space, "3kbefore").await;
    assert_eq!(
        tracked(&client, &authority, &space).await.as_ref(),
        Some(&before)
    );

    let new = Host::answering(200).await;
    set_pds_endpoint(&authority, &new.server.uri());
    accounts(&client)
        .deactivate_account(&authority, None)
        .await
        .unwrap();
    let after = write(&client, &token, &space, "3kafter").await;
    attempts_made(&client).await;
    assert_eq!(new.told(200), vec![after]);
    assert_eq!(
        tracked(&client, &authority, &space).await.as_ref(),
        Some(&before)
    );
}

/// A deactivated authority has not moved when its DID document still names
/// this host, or names none.
#[tokio::test]
async fn a_deactivated_authority_that_did_not_move_keeps_its_writer_set_here() {
    let (_dir, client, token) = pds().await;
    let config = client.rocket().state::<ServerConfig>().unwrap();
    let authority = authority("stayed");
    let (_, space) = open_space(&client, &authority).await;
    accounts(&client)
        .deactivate_account(&authority, None)
        .await
        .unwrap();

    for (endpoint, rkey) in [
        (config.service.public_url.as_str(), "3khere"),
        ("", "3knone"),
    ] {
        set_pds_endpoint(&authority, endpoint);
        let written = write(&client, &token, &space, rkey).await;
        attempts_made(&client).await;
        assert_eq!(tracked(&client, &authority, &space).await, Some(written));
    }
    assert_eq!(waiting(&client).await, 0);
}

/// While an authority is suspended its writer set is kept current, and its
/// syncers hear nothing (§Deactivation & deletion). The next update they get
/// names the space's previous revision, so they see that they missed one.
#[tokio::test]
async fn a_suspended_authoritys_syncers_hear_nothing_until_it_is_back() {
    let (_dir, client, token) = pds().await;
    let authority = authority("suspended");
    let config = client.rocket().state::<ServerConfig>().unwrap();
    set_pds_endpoint(&authority, &config.service.public_url);
    let (_, space) = open_space(&client, &authority).await;
    let syncer = Host::answering(200).await;
    let registered = store(&client, &authority)
        .await
        .space
        .put_sync_registration(&space, registration(&syncer.server.uri(), "token", ACTIVE))
        .await;
    assert!(registered.unwrap());
    let takedown = |applied: bool| StatusAttr {
        applied,
        r#ref: applied.then(|| "test".to_string()),
    };
    let accounts = accounts(&client);

    accounts
        .takedown_account(&authority, takedown(true))
        .await
        .unwrap();
    let during = write(&client, &token, &space, "3kduring").await;
    attempts_made(&client).await;
    assert_eq!(tracked(&client, &authority, &space).await, Some(during));
    let removed = notices(&client)
        .syncers
        .remove_writer(
            &store(&client, &authority).await.space,
            &SpaceId::parse(&space).unwrap(),
            WRITER,
        )
        .await;
    removed.unwrap();
    assert_eq!(tracked(&client, &authority, &space).await, None);

    accounts
        .takedown_account(&authority, takedown(false))
        .await
        .unwrap();
    let after = write(&client, &token, &space, "3kafter").await;
    for _ in 0..50 {
        if !syncer.sent(200).is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let updates = syncer.sent(200);
    assert_eq!(updates.len(), 1, "{updates:?}");
    assert_eq!(updates[0]["update"]["repoRev"], after.as_str());
    assert!(updates[0]["update"]["prevSpaceRev"].is_string());
}

const ACTIVE: &str = "2999-01-01T00:00:00.000Z";
const LAPSED: &str = "2000-01-01T00:00:00.000Z";

fn registration(endpoint: &str, token: &str, expires_at: &str) -> NewSyncRegistration {
    NewSyncRegistration {
        endpoint: endpoint.to_string(),
        token: token.to_string(),
        expires_at: expires_at.to_string(),
        jti: "jti".to_string(),
        account: None,
    }
}

/// A space hosted here, whose syncers are told of what happens in it.
struct Hosted<'a> {
    client: &'a Client,
    writer: String,
    authority: String,
    session: String,
    space: String,
}

impl<'a> Hosted<'a> {
    async fn open(client: &'a Client, writer: String, name: &str) -> Hosted<'a> {
        let authority = authority(name);
        let config = client.rocket().state::<ServerConfig>().unwrap();
        set_pds_endpoint(&authority, &config.service.public_url);
        let (session, space) = open_space(client, &authority).await;
        Hosted {
            client,
            writer,
            authority,
            session,
            space,
        }
    }

    fn syncers(&self) -> &SyncerNotices {
        &notices(self.client).syncers
    }

    async fn register(&self, endpoint: &str, token: &str, expires_at: &str) {
        let new = registration(endpoint, token, expires_at);
        let store = store(self.client, &self.authority).await;
        let registered = store.space.put_sync_registration(&self.space, new).await;
        assert!(registered.unwrap());
    }

    /// Register a syncer as the alpha's `registerNotify` does.
    async fn subscribe(&self, endpoint: &str) {
        let subscriber = Subscriber {
            endpoint: endpoint.to_string(),
            service: SYNCER.to_string(),
        };
        let store = store(self.client, &self.authority).await;
        let put = store.space.put_subscriber(&self.space, subscriber, ACTIVE);
        assert!(put.await.unwrap());
    }

    /// The tokens still registered.
    async fn registered(&self) -> Vec<String> {
        let store = store(self.client, &self.authority).await;
        let registrations = store.space.sync_registrations(&self.space).await.unwrap();
        let mut tokens: Vec<_> = registrations.into_iter().map(|r| r.token).collect();
        tokens.sort();
        tokens
    }

    /// Write to the space, and wait for the attempts it leads to.
    async fn write(&self, rkey: &str) -> String {
        let written = write(self.client, &self.writer, &self.space, rkey).await;
        attempts_made(self.client).await;
        self.after(0).await;
        written
    }

    async fn delete(&self) {
        let body = json!({"space": self.space});
        post(
            self.client,
            "com.atproto.space.deleteSpace",
            &self.session,
            body,
        )
        .await;
        self.after(0).await;
    }

    /// Make the attempts due `hours` from now.
    async fn after(&self, hours: i64) {
        self.syncers().first_attempts_made().await;
        let now = Utc::now() + Duration::hours(hours);
        self.syncers().deliver_due(now).await.unwrap();
    }

    async fn waiting(&self) -> usize {
        self.syncers().pending().await.unwrap()
    }
}

/// The kinds of update a syncer was sent and answered with `status`, with the
/// token each was sent under.
fn updates(syncer: &Host, status: u16) -> Vec<(String, String)> {
    let kind = |update: &Value| {
        let name = update["update"]["$type"].as_str().unwrap().to_string();
        let name = name.rsplit('#').next().unwrap().to_string();
        (update["token"].as_str().unwrap().to_string(), name)
    };
    syncer.sent(status).iter().map(kind).collect()
}

fn told(token: &str, kind: &str) -> (String, String) {
    (token.to_string(), kind.to_string())
}

const SYNCER: &str = "did:web:syncer.example#atproto_space_syncer";

/// The methods `syncer` was called with, and what the token of each says of
/// its issuer, audience and method.
async fn calls(syncer: &Host) -> Vec<(String, Value)> {
    use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
    let requests = syncer.server.received_requests().await.unwrap();
    let call = |request: &Request| {
        let token = request.headers["authorization"].to_str().unwrap();
        let claims = token.split('.').nth(1).unwrap();
        let claims = BASE64_URL_SAFE_NO_PAD.decode(claims).unwrap();
        let claims: Value = serde_json::from_slice(&claims).unwrap();
        let method = request.url.path().trim_start_matches("/xrpc/").to_string();
        let named = json!([claims["iss"], claims["aud"], claims["lxm"]]);
        (method, named)
    };
    requests.iter().map(call).collect()
}

/// A syncer registered with the alpha's `registerNotify` is told of each write
/// and of the deletion with the alpha's methods: by the authority, and
/// addressed to the service it registered as.
#[tokio::test]
async fn the_alphas_syncers_are_told_of_writes_and_of_the_deletion() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "subscribed").await;
    let syncer = Host::answering(200).await;
    hosted.subscribe(&syncer.server.uri()).await;
    let first = hosted.write("3kfirst").await;
    let second = hosted.write("3ksecond").await;
    let told = syncer.sent(200);
    assert_eq!(told.len(), 2, "{told:?}");
    for (notice, rev) in told.iter().zip([first, second]) {
        assert_eq!(notice["space"], hosted.space);
        assert_eq!(notice["repo"], WRITER);
        assert_eq!(notice["repoRev"], rev);
        assert_eq!(notice["rev"], rev);
    }
    assert_eq!(told[1]["prevSpaceRev"], told[0]["spaceRev"]);

    hosted.delete().await;
    assert_eq!(syncer.sent(200)[2], json!({"space": hosted.space}));
    let expected = ["notifyWrite", "notifyWrite", "notifySpaceDeleted"].map(|name| {
        let method = format!("com.atproto.space.{name}");
        let named = json!([hosted.authority, SYNCER, method]);
        (method, named)
    });
    assert_eq!(calls(&syncer).await, expected);

    // It is registered no longer: a repeated delete tells it nothing.
    hosted.delete().await;
    assert_eq!(calls(&syncer).await.len(), 3);
}

#[tokio::test]
async fn a_lapsed_syncer_is_told_once_however_long_it_takes() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "lapsed").await;
    let syncer = Host::answering(503).await;
    hosted.register(&syncer.server.uri(), "token", LAPSED).await;
    assert_eq!(hosted.waiting().await, 0);

    hosted.write("3kfirst").await;
    hosted.write("3ksecond").await;
    assert!(!syncer.sent(503).is_empty(), "no attempt was made");
    assert_eq!(hosted.waiting().await, 1);

    syncer.answers.set(200);
    hosted.after(1).await;
    hosted.write("3kthird").await;
    hosted.after(2).await;
    assert_eq!(
        updates(&syncer, 200),
        vec![told("token", "registrationExpired")]
    );
    let update = &syncer.sent(200)[0];
    assert!(update["update"]["spaceRev"].is_string(), "{update}");
    assert!(update["space"].as_str().unwrap().starts_with("at:space/"));
    assert_eq!(hosted.waiting().await, 0);
    // It is still to be told if the space is deleted.
    assert_eq!(hosted.registered().await, ["token"]);
}

#[tokio::test]
async fn a_restart_does_not_lose_a_syncers_notice() {
    let (dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "syncrestart").await;
    let syncer = Host::answering(503).await;
    hosted.register(&syncer.server.uri(), "token", LAPSED).await;
    hosted.write("3kkept").await;
    drop(hosted);
    drop(client);

    let client = common::get_client_in(dir.path()).await;
    syncer.answers.set(200);
    let syncers = &notices(&client).syncers;
    let later = Utc::now() + Duration::hours(1);
    syncers.deliver_due(later).await.unwrap();
    assert_eq!(
        updates(&syncer, 200),
        vec![told("token", "registrationExpired")]
    );
    assert_eq!(syncers.pending().await.unwrap(), 0);
}

/// A lapsed registration is kept for its syncer to be told of a deletion. One
/// that cannot be told that it lapsed is dropped with the notice.
#[tokio::test]
async fn a_syncer_that_cannot_be_told_it_lapsed_is_unregistered() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "unregistered").await;
    let refusing = Host::answering(400).await;
    let failing = Host::answering(500).await;
    let taking = Host::answering(200).await;
    for (syncer, token, expires_at) in [
        (refusing.server.uri(), "refusing", LAPSED),
        ("not a url".to_string(), "unreachable", LAPSED),
        (failing.server.uri(), "failing", LAPSED),
        (taking.server.uri(), "taking", LAPSED),
        (refusing.server.uri(), "active", ACTIVE),
    ] {
        hosted.register(&syncer, token, expires_at).await;
    }

    hosted.write("3klapsed").await;
    assert_eq!(hosted.registered().await, ["active", "failing", "taking"]);
    assert_eq!(hosted.waiting().await, 1);
    hosted.after(71).await;
    assert_eq!(hosted.waiting().await, 1);
    assert_eq!(hosted.registered().await, ["active", "failing", "taking"]);
    hosted.after(74).await;
    assert_eq!(hosted.waiting().await, 0);
    assert_eq!(hosted.registered().await, ["active", "taking"]);
}

#[tokio::test]
async fn a_syncer_that_renewed_is_not_told_it_lapsed() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "renewed").await;
    let syncer = Host::answering(500).await;
    let endpoint = syncer.server.uri();
    hosted.register(&endpoint, "token", LAPSED).await;
    hosted.write("3klapsed").await;
    assert_eq!(hosted.waiting().await, 1);

    syncer.answers.set(200);
    hosted.register(&endpoint, "token", ACTIVE).await;
    hosted.after(1).await;
    assert_eq!(hosted.waiting().await, 0);
    assert_eq!(updates(&syncer, 200), vec![]);

    // Its next lapse is told.
    let again = "2001-01-01T00:00:00.000Z";
    hosted.register(&endpoint, "token", again).await;
    hosted.write("3kagain").await;
    assert_eq!(
        updates(&syncer, 200),
        vec![told("token", "registrationExpired")]
    );
}

/// Every registered syncer is told, whether or not its registration lapsed.
#[tokio::test]
async fn a_deletion_is_told_to_every_syncer_however_long_it_takes() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "spacegone").await;
    let syncer = Host::answering(500).await;
    let endpoint = syncer.server.uri();
    hosted.register(&endpoint, "lapsed", LAPSED).await;
    hosted.write("3klapsed").await;
    hosted.register(&endpoint, "active", ACTIVE).await;

    hosted.delete().await;
    assert_eq!(hosted.registered().await, Vec::<String>::new());
    hosted.delete().await;
    // The lapse it was not told of yet no longer matters.
    syncer.answers.set(200);
    hosted.after(1).await;
    assert_eq!(hosted.waiting().await, 0);
    let mut sent = updates(&syncer, 200);
    sent.sort();
    assert_eq!(
        sent,
        vec![
            told("active", "spaceDeleted"),
            told("lapsed", "spaceDeleted")
        ]
    );
}

/// A syncer registered twice is owed a notice for each registration, and one
/// does not wait for the other to be taken back.
#[tokio::test]
async fn a_deletion_is_told_while_the_syncer_has_another_registration() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "twice").await;
    let syncer = Host::answering(500).await;
    let endpoint = syncer.server.uri();
    hosted.register(&endpoint, "first", ACTIVE).await;
    hosted.delete().await;

    let stores = client.rocket().state::<ActorStore>().unwrap();
    let location = stores.get_location(&hosted.authority).unwrap();
    rusqlite::Connection::open(&location.db_location)
        .unwrap()
        .execute(
            "INSERT INTO space_sync_registration \
             (space_uri, endpoint, token, expires_at, created_at) VALUES (?1, ?2, 'second', ?3, '')",
            [&hosted.space, &endpoint, ACTIVE],
        )
        .unwrap();
    syncer.answers.set(200);
    hosted.after(1).await;
    assert_eq!(updates(&syncer, 200), vec![told("first", "spaceDeleted")]);
}

#[tokio::test]
async fn a_deletion_a_syncer_refuses_is_dropped() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "spacerefused").await;
    let syncer = Host::answering(400).await;
    let endpoint = syncer.server.uri();
    hosted.register(&endpoint, "active", ACTIVE).await;
    hosted.delete().await;
    hosted.after(1).await;
    assert_eq!(hosted.waiting().await, 0);
    assert_eq!(
        updates(&syncer, 400),
        vec![told("active", "spaceDeleted")],
        "told once"
    );
}

/// A space made again is another one: a syncer that has registered for it is
/// no longer told that the first was deleted, and any other still is.
#[tokio::test]
async fn a_syncer_of_the_space_made_anew_is_not_told_of_the_deletion() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "madeanew").await;
    let (returning, gone) = (Host::answering(500).await, Host::answering(500).await);
    for syncer in [&returning, &gone] {
        hosted.register(&syncer.server.uri(), "old", ACTIVE).await;
    }
    hosted.delete().await;
    assert_eq!(hosted.waiting().await, 2);

    let skey = hosted.space.rsplit('/').next().unwrap();
    let body = json!({"spaceType": SPACE_TYPE, "skey": skey, "policy": {"$type": "com.atproto.memberspace.policy"}});
    post(
        &client,
        "com.atproto.space.createSpace",
        &hosted.session,
        body,
    )
    .await;
    hosted
        .register(&returning.server.uri(), "new", ACTIVE)
        .await;
    returning.answers.set(200);
    gone.answers.set(200);
    hosted.after(1).await;
    assert_eq!(hosted.waiting().await, 0);
    assert_eq!(updates(&returning, 200), vec![]);
    assert_eq!(updates(&gone, 200), vec![told("old", "spaceDeleted")]);
}

/// "Registrations lapse but are not dropped, so syncers are prompted to
/// reauthorize on the first update after the spaces resume" (§Deactivation &
/// deletion): a suspended authority's notices wait, however long it takes.
#[tokio::test]
async fn a_suspended_authoritys_notices_wait_for_it() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "syncsuspended").await;
    let syncer = Host::answering(500).await;
    hosted.register(&syncer.server.uri(), "token", LAPSED).await;
    hosted.write("3klapsed").await;

    let accounts = accounts(&client);
    let takedown = |applied: bool| StatusAttr {
        applied,
        r#ref: applied.then(|| "test".to_string()),
    };
    accounts
        .takedown_account(&hosted.authority, takedown(true))
        .await
        .unwrap();
    syncer.answers.set(200);
    for hours in [1, 100, 200] {
        hosted.after(hours).await;
        assert_eq!(hosted.waiting().await, 1);
        assert_eq!(hosted.registered().await, ["token"]);
    }
    assert_eq!(updates(&syncer, 200), vec![]);

    accounts
        .takedown_account(&hosted.authority, takedown(false))
        .await
        .unwrap();
    hosted.after(202).await;
    assert_eq!(
        updates(&syncer, 200),
        vec![told("token", "registrationExpired")]
    );
    assert_eq!(hosted.waiting().await, 0);
}

#[tokio::test]
async fn a_deleted_authoritys_notices_are_dropped() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "syncdeleted").await;
    let syncer = Host::answering(500).await;
    hosted.register(&syncer.server.uri(), "token", LAPSED).await;
    hosted.write("3klapsed").await;

    let accounts = accounts(&client);
    accounts.delete_account(&hosted.authority).await.unwrap();
    syncer.answers.set(200);
    hosted.after(1).await;
    assert_eq!(hosted.waiting().await, 0);
    assert_eq!(updates(&syncer, 200), vec![]);
}

/// An endpoint that does not answer is left alone for a while: it is not sent
/// every notice that waits on it, and holds up none for another.
#[tokio::test]
async fn a_syncer_that_does_not_answer_holds_up_no_other() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "syncdown").await;
    let (down, up) = (Host::answering(503).await, Host::answering(200).await);
    // More than two passes can have under way at once: the server may make one
    // of its own.
    let many = 40;
    for n in 0..many {
        hosted
            .register(&down.server.uri(), &format!("down{n}"), LAPSED)
            .await;
    }
    hosted.register(&up.server.uri(), "up", LAPSED).await;

    hosted.write("3klapsed").await;
    assert_eq!(updates(&up, 200), vec![told("up", "registrationExpired")]);
    assert_eq!(hosted.waiting().await, many);

    let first = down.sent(503).len();
    hosted.after(1).await;
    let sent = down.sent(503).len() - first;
    assert!((1..many).contains(&sent), "sent {sent}");
    assert_eq!(hosted.waiting().await, many);
}

/// What is due is sent without anyone asking.
#[tokio::test]
async fn the_background_passes_tell_the_syncers() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "syncbackground").await;
    let syncer = Host::answering(500).await;
    hosted.register(&syncer.server.uri(), "token", LAPSED).await;
    hosted.write("3kdue").await;

    syncer.answers.set(200);
    account_db(
        &client,
        "UPDATE rsky_space_syncer_notice SET next_attempt_at = 0",
    )
    .await;
    spawn_passes(
        notices(&client).clone(),
        std::time::Duration::from_millis(10),
    );
    for _ in 0..500 {
        if hosted.waiting().await == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        updates(&syncer, 200),
        vec![told("token", "registrationExpired")]
    );
}

async fn account_db(client: &Client, sql: &'static str) {
    accounts(client)
        .db
        .run(move |conn| Ok(conn.execute_batch(sql)?))
        .await
        .unwrap();
}

/// A lapse whose notice cannot be kept is told of after the next update.
#[tokio::test]
async fn a_lapse_that_cannot_be_kept_is_told_another_time() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "syncunkept").await;
    let syncer = Host::answering(200).await;
    hosted.register(&syncer.server.uri(), "token", LAPSED).await;
    account_db(
        &client,
        "CREATE TABLE rsky_space_syncer_notice (other TEXT)",
    )
    .await;
    write(&client, &hosted.writer, &hosted.space, "3kunkept").await;
    attempts_made(&client).await;
    hosted.syncers().first_attempts_made().await;
    assert_eq!(updates(&syncer, 200), vec![]);

    account_db(&client, "DROP TABLE rsky_space_syncer_notice").await;
    hosted.write("3kagain").await;
    assert_eq!(
        updates(&syncer, 200),
        vec![told("token", "registrationExpired")]
    );
}

/// A notice whose registration cannot be read is kept for later, up to the 72
/// hours that any other is.
#[tokio::test]
async fn a_store_fault_does_not_lose_a_syncers_notice() {
    let (_dir, client, token) = pds().await;
    let hosted = Hosted::open(&client, token, "syncfault").await;
    let syncer = Host::answering(500).await;
    hosted.register(&syncer.server.uri(), "token", LAPSED).await;
    hosted.write("3klapsed").await;
    let authority = store(&client, &hosted.authority).await;
    let break_table = "DROP TABLE space_sync_registration; \
                       CREATE TABLE space_sync_registration (other TEXT)";
    authority
        .record
        .db
        .run(move |conn| Ok(conn.execute_batch(break_table)?))
        .await
        .unwrap();

    syncer.answers.set(200);
    hosted.after(1).await;
    assert_eq!(hosted.waiting().await, 1);
    hosted.after(74).await;
    assert_eq!(hosted.waiting().await, 0);
    assert_eq!(updates(&syncer, 200), vec![]);
}
