use crate::lexicon::{assert_frame, assert_output};
use crate::world::{
    account_frame, catch_up, did_document, frame, rev, space, RelayEnd, World, ALICE, BOB, DAEMON,
    POST, SPACE_TYPE,
};
use futures_util::{SinkExt, StreamExt};
use rsky_daemon::host::identity::ServiceIdentity;
use rsky_daemon::host::relay::{read_frame, Heard, PLACE_EVERY, SILENCE};
use rsky_daemon::host::stream::{log, GET_STATUS, SUBSCRIBE};
use rsky_daemon::host::Host;
use rsky_daemon::test_support::{Gate, MockPds};
use rsky_daemon::{Clock, DaemonError, NotifyToken};
use rsky_lexicon::com::atproto::space::SpaceUpdateEvent;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error, Message};
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;
use url::Url;

const INDEXER: &str = "did:plc:indexer00000000000000001";
const LIKE: &str = "app.bsky.feed.like";
const STREAM: [&str; 4] = [
    "--stream-bind",
    "127.0.0.1:0",
    "--stream-subscribers",
    INDEXER,
];

fn indexer() -> ServiceIdentity {
    ServiceIdentity::new(INDEXER, &"0a".repeat(32)).unwrap()
}

/// A daemon that serves its stream until it is dropped.
struct Served {
    host: Arc<Host>,
    address: String,
    stop: CancellationToken,
    serving: tokio::task::JoinHandle<std::io::Result<()>>,
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn serve(world: &World) -> Served {
    serve_with(world, &[]).await
}

async fn serve_with(world: &World, more: &[&str]) -> Served {
    let key = indexer().document(None)["verificationMethod"][0]["publicKeyMultibase"].clone();
    let keys = [("atproto", key.as_str().unwrap().to_string())];
    let document = did_document(INDEXER, "https://unused.test", &keys);
    let known = world.services().documents.insert(INDEXER.into(), document);
    drop(known);
    let host = Host::open(world.config(&[&STREAM, more].concat()), world.clock.clone());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let stop = CancellationToken::new();
    let host = host.await.unwrap();
    let serving = tokio::spawn(host.clone().serve_stream(listener, stop.clone()));
    Served {
        host,
        address,
        stop,
        serving,
    }
}

impl Served {
    fn token(&self, world: &World, method: &str) -> String {
        indexer().mint(DAEMON, method, world.clock.now().timestamp())
    }

    async fn connect(&self, world: &World, query: &str) -> Result<Socket, (u16, Value)> {
        let token = self.token(world, SUBSCRIBE);
        self.connect_with(&token, query).await
    }

    async fn connect_with(&self, token: &str, query: &str) -> Result<Socket, (u16, Value)> {
        let url = format!("ws://{}/xrpc/{SUBSCRIBE}?{query}", self.address);
        let mut request = url.into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        headers.insert("sec-websocket-protocol", "xrpc.v1.json".parse().unwrap());
        match connect_async(request).await {
            Ok((socket, response)) => {
                assert_eq!(response.headers()["sec-websocket-protocol"], "xrpc.v1.json");
                Ok(socket)
            }
            Err(Error::Http(response)) => {
                let body = response.body().as_deref().unwrap_or_default();
                let body = serde_json::from_slice(body).unwrap_or_default();
                Err((response.status().as_u16(), body))
            }
            Err(error) => panic!("{error}"),
        }
    }

    async fn status(&self, world: &World, query: &str) -> (u16, Value) {
        let url = format!("http://{}/xrpc/{GET_STATUS}?{query}", self.address);
        let request = reqwest::Client::new().get(url);
        let request = request.bearer_auth(self.token(world, GET_STATUS));
        let answer = request.send().await.unwrap();
        (answer.status().as_u16(), answer.json().await.unwrap())
    }

    /// The number of the newest message.
    async fn head(&self, world: &World) -> i64 {
        world.count("SELECT seq FROM sqlite_sequence WHERE name = 'messages'")
    }

    /// Every message from `cursor` up to the newest, over the network.
    async fn read_from(&self, world: &World, query: &str) -> Vec<Value> {
        let head = self.head(world).await;
        let mut socket = self.connect(world, query).await.unwrap();
        let mut messages = Vec::new();
        while messages
            .last()
            .is_none_or(|last: &Value| last["seq"] != head)
        {
            messages.push(next(&mut socket).await);
        }
        messages
    }
}

async fn receive(socket: &mut Socket) -> Message {
    let received = tokio::time::timeout(Duration::from_secs(10), socket.next());
    received.await.unwrap().unwrap().unwrap()
}

async fn next(socket: &mut Socket) -> Value {
    let Message::Text(text) = receive(socket).await else {
        panic!("not a text frame");
    };
    let mut frame: Value = serde_json::from_str(&text).unwrap();
    assert_frame(SUBSCRIBE, &frame);
    frame["payload"].take()
}

/// What a reader holds that follows the rules of the published guide.
#[derive(Default, Debug, PartialEq, Clone)]
struct Reader {
    next: i64,
    records: BTreeMap<(String, String, String, String), Value>,
    inactive: Vec<String>,
}

impl Reader {
    fn take(&mut self, message: &Value) {
        let text = |key: &str| message[key].as_str().unwrap_or_default().to_string();
        let seq = message["seq"].as_i64().unwrap();
        assert!(seq >= self.next, "numbers go up");
        self.next = seq + 1;
        let kind = text("$type");
        match kind.rsplit_once('#').unwrap().1 {
            "commit" => {
                let path = (text("space"), text("did"), text("collection"), text("rkey"));
                if text("operation") == "delete" {
                    assert!(message.get("record").is_none() && message.get("cid").is_none());
                    self.records.remove(&path);
                } else {
                    assert!(text("cid").starts_with("bafyrei"));
                    self.records.insert(path, message["record"].clone());
                }
            }
            "scope" => {
                let (at, of) = (text("space"), message["did"].as_str());
                let is_whole = text("operation") == "spaceDeleted";
                assert_eq!(is_whole, of.is_none());
                self.records
                    .retain(|(space, did, ..), _| *space != at || of.is_some_and(|of| of != did));
            }
            "account" => {
                let of = text("did");
                assert_eq!(message["account"]["did"], of);
                self.inactive.retain(|did| *did != of);
                if message["account"]["status"] == "deleted" {
                    self.records.retain(|(_, did, ..), _| *did != of);
                }
                if message["account"]["active"] == false {
                    self.inactive.push(of);
                }
            }
            other => panic!("unknown: {other}"),
        }
    }

    /// Read up to `limit` messages of the database as it is now.
    fn read(&mut self, world: &World, limit: usize) -> bool {
        let mut database = world.database();
        let page = log::read(&database.transaction().unwrap(), self.next, limit).unwrap();
        for message in &page.messages {
            let frame: Value = serde_json::from_str(&message.frame()).unwrap();
            assert_frame(SUBSCRIBE, &frame);
            self.take(&frame["payload"]);
        }
        page.is_last
    }
}

/// What a reader must hold in the end.
fn held(world: &World) -> Vec<(String, String, String, String)> {
    let database = world.database();
    let mut rows = database
        .prepare(
            "SELECT s.space, r.repo, r.collection, r.rkey FROM records r
             JOIN spaces s ON s.id = r.space_id ORDER BY 1, 2, 3, 4",
        )
        .unwrap();
    let rows = rows.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    });
    rows.unwrap().collect::<Result<_, _>>().unwrap()
}

/// Set what an account's PDS answers about it from now on, with no event on the relay.
fn answer(world: &World, did: &str, status: Option<Value>) {
    let statuses = &mut world.pds.state.write().unwrap().account_statuses;
    match status {
        Some(status) => statuses.insert(did.into(), status),
        None => statuses.remove(did),
    };
}

/// Change an account's status: its PDS announces it on the relay and answers the same when asked.
fn say(world: &World, did: &str, status: Option<Value>) {
    match &status {
        None => world.tell(did, true, None),
        Some(Value::Null) => world.tell(did, false, Some("deleted")),
        Some(said) => world.tell(did, false, said["status"].as_str()),
    }
    answer(world, did, status);
}

/// Have the daemon read the relay events sent since its last read.
async fn hear(world: &World, host: &Host) {
    for account in world.said() {
        let (Heard::Account(account), _) = read_frame(&account_frame(&account)).unwrap() else {
            unreachable!()
        };
        host.hear(&world.relay(), account).await.unwrap();
    }
}

fn deleted(did: &str) -> Value {
    json!({ "did": did, "active": false, "status": "deleted" })
}

fn delete_account(world: &World, did: &str) {
    say(world, did, Some(Value::Null));
}

fn restore_account(world: &World, did: &str) {
    say(world, did, None);
}

/// Have the daemon read the relay, then ask every PDS that is due a check.
async fn check_accounts(world: &World, host: &Arc<Host>) {
    hear(world, host).await;
    while host.check_accounts().await.unwrap() > 0 {}
}

/// The kind and state of each message of an account or a scope, in order.
fn told(world: &World) -> String {
    let query = "SELECT COALESCE(GROUP_CONCAT(told, ', '), '') FROM (
                 SELECT IIF(kind LIKE 'account%', COALESCE(detail, ''), kind) AS told
                 FROM messages WHERE collection IS NULL ORDER BY seq)";
    world
        .database()
        .query_row(query, [], |row| row.get(0))
        .unwrap()
}

const RECORDS: &str = "SELECT COUNT(*) FROM records";

/// Everything that can happen to a space, each step after a sync.
async fn step(world: &World, host: &Arc<Host>, number: usize) {
    world.advance(300);
    match number {
        0 => {
            for (at, rkey) in ["a", "b", "c"].into_iter().enumerate() {
                world.post(ALICE, 1 + at, rkey, "first");
                world.post(BOB, 11 + at, rkey, "first");
            }
        }
        1 => drop(world.post(ALICE, 21, "a", "edited")),
        2 => world.write(ALICE, 22, |repo, rev| repo.delete_record(rev, POST, "b")),
        3 => drop(world.post(ALICE, 23, "b", "again")),
        4 => world.pds.mark_writer_removed(BOB, &rev(24)),
        5 => {
            world.write(BOB, 25, |repo, rev| repo.delete_record(rev, POST, "c"));
            world.post(BOB, 26, "d", "back");
        }
        6 => {
            delete_account(world, BOB);
            world.pds.mark_writer_removed(BOB, &rev(27));
        }
        7 => {
            restore_account(world, BOB);
            world.write(BOB, 28, |repo, rev| {
                for rkey in ["a", "b"] {
                    repo.delete_record(rev, POST, rkey);
                }
            });
        }
        8 => {
            // Noticed once the credential has to be renewed.
            world.fault(|faults| faults.space_deleted = true);
            world.advance(3600);
        }
        9 => {
            world.fault(|faults| faults.space_deleted = false);
            world.write(ALICE, 29, |repo, rev| repo.delete_record(rev, POST, "c"));
            world.advance(3600);
        }
        _ => drop(world.post(ALICE, 30, "e", "last")),
    }
    catch_up(host).await;
    check_accounts(world, host).await;
    // An account that has come back is synced now.
    catch_up(host).await;
}

const STEPS: usize = 11;

#[tokio::test]
async fn a_reader_misses_nothing_however_far_behind_it_is() {
    let world = World::new().await;
    let Served { host, .. } = serve(&world).await;
    // Readers that take a fixed number of messages per step, and every cursor any reader has stopped at.
    let mut paced = vec![Reader::default(); 8];
    let mut stopped = vec![(0, Reader::default())];
    let mut live = Reader::default();
    for number in 0..STEPS {
        step(&world, &host, number).await;
        while !live.read(&world, 1) {}
        let names: Vec<_> = live.records.keys().cloned().collect();
        assert_eq!(names, held(&world), "after step {number}");
        assert_eq!(names.is_empty(), number == 8, "after step {number}");
        for (since, reader) in &stopped {
            let mut reader = reader.clone();
            while !reader.read(&world, 3) {}
            assert_eq!(reader.records, live.records, "{since} to {number}");
            assert_eq!(reader.inactive, live.inactive, "{since} to {number}");
        }
        for (pace, reader) in paced.iter_mut().enumerate() {
            reader.read(&world, pace + 1);
            stopped.push((number, reader.clone()));
        }
        stopped.extend((1..12).map(|count| {
            let mut reader = Reader::default();
            reader.read(&world, count);
            (number, reader)
        }));
        stopped.push((number, live.clone()));
    }
    assert_eq!(live.records.len(), 4);
    // Of each subject one message is left, however much has happened.
    let left = "SELECT COUNT(*) - COUNT(DISTINCT COALESCE(repo, '') || COALESCE(space_id, '')
                || COALESCE(collection, '') || COALESCE(rkey, '') || IIF(collection IS NULL, kind, ''))
                FROM messages";
    assert_eq!(world.count(left), 0);
}

#[tokio::test]
async fn a_message_replaced_while_a_reader_catches_up_comes_later() {
    let world = World::new().await;
    for (at, rkey) in ["a", "b", "c"].into_iter().enumerate() {
        world.post(ALICE, 1 + at, rkey, "first");
    }
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    let mut reader = Reader::default();
    assert!(!reader.read(&world, 1));
    assert_eq!(reader.records.len(), 1);

    // Behind the reader, just ahead of it, and further on.
    world.advance(300);
    world.post(ALICE, 4, "a", "edited");
    world.post(ALICE, 5, "b", "edited");
    world.write(ALICE, 6, |repo, rev| repo.delete_record(rev, POST, "c"));
    catch_up(&host).await;
    assert!(reader.read(&world, 10));
    let texts: Vec<_> = reader.records.values().map(|r| r["text"].clone()).collect();
    assert_eq!(texts, ["edited", "edited"]);
    let deletion =
        world.count("SELECT COUNT(*) FROM messages WHERE kind = 'delete' AND rkey = 'c'");
    assert_eq!(deletion, 1);
}

#[tokio::test]
async fn what_was_held_before_fills_the_stream() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "one");
    world.post(BOB, 2, "b", "two");
    let before = world.host(&[]).await;
    catch_up(&before).await;
    drop(before);
    let database = world.database();
    let version = || world.count("SELECT user_version FROM pragma_user_version");
    assert_eq!(version(), 1);
    let tables = "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('messages', 'accounts')";
    assert_eq!(world.count(tables), 0);
    // Only named by an earlier version, and unavailable since.
    database
        .execute_batch(
            "INSERT INTO records (space_id, repo, collection, rkey, cid, cbor) SELECT space_id, repo, 'app.bsky.feed.like', 'x', '', x''
             FROM records WHERE rkey = 'b';
             UPDATE repo_heads SET status = 'takendown', rev = NULL WHERE repo LIKE '%bob%';",
        )
        .unwrap();

    let served = serve(&world).await;
    assert_eq!(version(), 2);
    let messages = served.read_from(&world, "cursor=0").await;
    let time = messages[0]["time"].as_str().unwrap();
    assert_eq!(time, "2027-01-15T08:00:00.000000Z");
    let text = |text: &str| json!({ "$type": POST, "text": text, "createdAt": "2026-12-16T00:00:00.000Z" });
    let cid = |rkey: &str| -> String {
        let query = "SELECT cid FROM records WHERE rkey = ?1";
        database.query_row(query, [rkey], |row| row.get(0)).unwrap()
    };
    let commit = |seq: i64, did: &str, rkey: &str, rev: String, record: Value| {
        json!({
            "$type": "network.bsky.jetstream.subscribeEvents#commit",
            "seq": seq, "did": did, "space": space().space_ref(), "time": time, "rev": rev,
            "operation": "create", "collection": POST, "rkey": rkey,
            "record": record, "cid": cid(rkey),
        })
    };
    let expected = [
        commit(2, ALICE, "a", rev(1), text("one")),
        commit(3, BOB, "b", "2222222222222".into(), text("two")),
    ];
    assert_eq!(messages, expected);
    // Every account is checked at once.
    assert_eq!(served.host.check_accounts().await.unwrap(), 2);
    assert_eq!(served.head(&world).await, 3);

    // Opened again it goes on, also while the stream is not served.
    let (stopped, host) = (served.stop.clone(), world.host(&[]).await);
    stopped.cancel();
    world.post(ALICE, 3, "c", "three");
    world.advance(300);
    catch_up(&host).await;
    assert_eq!(
        world.count("SELECT COUNT(*) FROM messages WHERE rkey = 'c'"),
        1
    );
}

#[tokio::test]
async fn what_is_written_is_sent_at_once_and_stored_with_its_message() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let served = serve(&world).await;
    catch_up(&served.host).await;
    let mut live = served.connect(&world, "").await.unwrap();
    let mut all = served.connect(&world, "cursor=1").await.unwrap();
    assert_eq!(next(&mut all).await["rkey"], "a");

    for number in 2..6 {
        world.post(ALICE, number, &format!("live{number}"), "text");
        world.advance(300);
        served.host.sync_due().await.unwrap();
        for socket in [&mut live, &mut all] {
            let message = next(socket).await;
            assert_eq!(message["rkey"], format!("live{number}"));
            assert_eq!(message["rev"], rev(number));
            assert_eq!(message["operation"], "create");
        }
    }

    // If the message cannot be written, neither is the record.
    world
        .database()
        .execute_batch(
            "CREATE TRIGGER no_message BEFORE INSERT ON messages
             BEGIN SELECT RAISE(ABORT, 'full'); END;",
        )
        .unwrap();
    world.post(ALICE, 7, "lost", "text");
    world.advance(300);
    served.host.sync_due().await.unwrap();
    let lost = "SELECT COUNT(*) FROM records WHERE rkey = 'lost'";
    assert_eq!(world.count(lost), 0);
    world
        .database()
        .execute_batch("DROP TRIGGER no_message")
        .unwrap();
    world.advance(3600);
    served.host.sync_due().await.unwrap();
    assert_eq!(world.count(lost), 1);
    assert_eq!(next(&mut live).await["rkey"], "lost");
}

#[tokio::test]
async fn a_reader_goes_from_the_past_to_the_present_without_a_gap() {
    let world = World::new().await;
    const PAST: usize = 450;
    world.write(ALICE, 1, |repo, rev| {
        for number in 0..PAST {
            let record = json!({ "$type": POST, "text": number.to_string() });
            repo.put_record(rev, POST, &format!("past{number:04}"), &record);
        }
    });
    let served = serve(&world).await;
    catch_up(&served.host).await;
    let mut socket = served.connect(&world, "cursor=0").await.unwrap();
    let writing = async {
        for number in 2..22 {
            world.post(ALICE, number, &format!("now{number:04}"), "text");
            world.advance(300);
            served.host.sync_due().await.unwrap();
        }
    };
    let reading = async {
        let mut reader = Reader::default();
        let mut seqs = Vec::new();
        while seqs.len() < PAST + 20 {
            let message = next(&mut socket).await;
            seqs.push(message["seq"].as_i64().unwrap());
            reader.take(&message);
        }
        (reader, seqs)
    };
    let ((), (reader, seqs)) = tokio::join!(writing, reading);
    assert_eq!(seqs, (2..2 + PAST as i64 + 20).collect::<Vec<_>>());
    assert_eq!(reader.records.len(), PAST + 20);
}

#[tokio::test]
async fn a_cursor_names_a_message_or_a_time() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let served = serve(&world).await;
    catch_up(&served.host).await;
    world.advance(300);
    world.post(ALICE, 2, "b", "text");
    catch_up(&served.host).await;
    let head = served.head(&world).await;
    assert_eq!(head, 3);
    let started = 1_800_000_000_000_000_i64;

    for (cursor, first) in [
        (0, "a"),
        (2, "a"),
        (3, "b"),
        (started, "a"),
        (started + 1, "b"),
        (started + 300_000_000, "b"),
    ] {
        let messages = served.read_from(&world, &format!("cursor={cursor}")).await;
        assert_eq!(messages[0]["rkey"], first, "{cursor}");
    }
    let mut early = served
        .connect(&world, &format!("cursor={}", started - 1))
        .await
        .unwrap();
    let info = next(&mut early).await;
    assert_eq!(info["name"], "OutdatedCursor");
    assert!(info.get("seq").is_none());
    assert_eq!(next(&mut early).await["rkey"], "a");

    // From the live end on, without a word, if it names what is yet to come.
    let mut sockets = Vec::new();
    for cursor in [head + 1, head + 2, head + 900, started + 600_000_000] {
        let query = format!("cursor={cursor}");
        sockets.push(served.connect(&world, &query).await.unwrap());
    }
    world.advance(300);
    world.post(ALICE, 3, "c", "text");
    served.host.sync_due().await.unwrap();
    for socket in &mut sockets {
        assert_eq!(next(socket).await["rkey"], "c");
    }
}

#[tokio::test]
async fn a_subscriber_gets_what_it_asks_for() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    world.write(BOB, 2, |repo, rev| {
        repo.put_record(rev, LIKE, "l", &json!({ "$type": LIKE }));
    });
    let served = serve(&world).await;
    catch_up(&served.host).await;
    say(&world, BOB, Some(json!({ "did": BOB, "active": false })));
    check_accounts(&world, &served.host).await;
    world.advance(90_000);
    assert_eq!(served.host.check_accounts().await.unwrap(), 0);
    world.fault(|faults| faults.space_deleted = true);
    catch_up(&served.host).await;
    world.fault(|faults| faults.space_deleted = false);
    world.advance(3600);
    catch_up(&served.host).await;
    say(&world, BOB, None);
    hear(&world, &served.host).await;
    assert_eq!(served.host.check_accounts().await.unwrap(), 1);

    let kinds = |messages: &[Value]| -> Vec<String> {
        let kind = |message: &Value| {
            let (_, kind) = message["$type"].as_str().unwrap().split_once('#').unwrap();
            let of = message["collection"].as_str().unwrap_or_default();
            format!("{kind}{}", of.trim_start_matches("app.bsky.feed"))
        };
        messages.iter().map(kind).collect()
    };
    let end = served.head(&world).await;
    let all = kinds(&served.read_from(&world, "cursor=0").await);
    assert_eq!(
        all,
        ["scope", "commit.post", "commit.like", "account"].map(String::from)
    );
    let size = {
        let messages = served.read_from(&world, "cursor=0").await;
        let post = json!({ "$type": "message", "payload": messages[1] });
        post.to_string().len()
    };
    let other = "spaceTypes=com.example.other";
    for (query, wanted) in [
        (String::new(), vec![0, 1, 2, 3]),
        ("kinds=commit".into(), vec![1, 2]),
        ("kinds=scope&kinds=account".into(), vec![0, 3]),
        (format!("dids={ALICE}"), vec![0, 1]),
        (format!("collections={LIKE}"), vec![0, 2, 3]),
        ("collections=app.bsky.feed.*".into(), vec![0, 1, 2, 3]),
        ("collections=app.bsky.graph.*".into(), vec![0, 3]),
        (format!("spaceTypes={SPACE_TYPE}"), vec![0, 1, 2, 3]),
        (other.into(), vec![3]),
        (
            format!("kinds=commit&maxMessageSizeBytes={size}"),
            vec![1, 2],
        ),
        (
            format!("kinds=commit&maxMessageSizeBytes={}", size - 1),
            vec![2],
        ),
    ] {
        let url = format!("cursor=0&{query}");
        let mut socket = served.connect(&world, &url).await.unwrap();
        let mut got = Vec::new();
        for _ in &wanted {
            got.push(next(&mut socket).await);
        }
        let expected: Vec<_> = wanted.iter().map(|at: &usize| all[*at].clone()).collect();
        assert_eq!(kinds(&got), expected, "{query}");
        assert!(got.last().unwrap()["seq"].as_i64().unwrap() <= end);
        // Nothing else was sent before the goodbye.
        socket.close(None).await.unwrap();
        while let Some(Ok(message)) = socket.next().await {
            assert!(message.is_close(), "{query}: {message}");
        }
    }
}

#[tokio::test]
async fn only_a_known_service_may_subscribe() {
    let world = World::new().await;
    let served = serve(&world).await;
    let now = world.clock.now().timestamp();
    let stranger = ServiceIdentity::new(ALICE, &"0b".repeat(32)).unwrap();
    let forger = ServiceIdentity::new(INDEXER, &"0b".repeat(32)).unwrap();
    for token in [
        String::new(),
        "a.b.c".into(),
        stranger.mint(DAEMON, SUBSCRIBE, now),
        forger.mint(DAEMON, SUBSCRIBE, now),
        indexer().mint(DAEMON, GET_STATUS, now),
        indexer().mint(ALICE, SUBSCRIBE, now),
        indexer().mint(DAEMON, SUBSCRIBE, now - 61),
    ] {
        let refused = served.connect_with(&token, "wantedDids=x").await;
        assert_eq!(refused.unwrap_err().0, 401, "{token}");
    }
    for (query, error) in [
        ("wantedDids=x", "InvalidRequest"),
        ("cursor=-1", "InvalidRequest"),
        ("zstdDictionary=3", "UnknownZstdDictionary"),
    ] {
        let (status, body) = served.connect(&world, query).await.unwrap_err();
        assert_eq!((status, body["error"].as_str()), (400, Some(error)));
    }
    let url = format!("http://{}/xrpc/{SUBSCRIBE}", served.address);
    let request = reqwest::Client::new().get(url);
    let request = request.bearer_auth(served.token(&world, SUBSCRIBE));
    assert!(request.send().await.unwrap().status().is_client_error());

    for (bind, subscribers) in [("0.0.0.0:0", INDEXER), ("1.1.1.1:80", INDEXER)] {
        let more = ["--stream-bind", bind, "--stream-subscribers", subscribers];
        let opened = Host::open(world.config(&more), world.clock.clone()).await;
        assert!(matches!(opened.err(), Some(DaemonError::Identity(_))));
    }
    let config = world.config(&["--stream-bind", "127.0.0.1:0"]);
    let opened = Host::open(config, world.clock.clone()).await;
    assert!(matches!(opened.err(), Some(DaemonError::Identity(_))));
    // Nor without a relay, on which it would hear of accounts.
    let mut config = world.config(&STREAM);
    config.relay_urls.clear();
    let opened = Host::open(config, world.clock.clone()).await;
    assert!(matches!(opened.err(), Some(DaemonError::Identity(_))));
}

#[tokio::test]
async fn a_subscription_ends_with_a_reason() {
    let world = World::new().await;
    let served = serve(&world).await;
    let mut talker = served.connect(&world, "").await.unwrap();
    let mut listener = served.connect(&world, "").await.unwrap();
    let code = |message: Message| match message {
        Message::Close(Some(frame)) => u16::from(frame.code),
        other => panic!("not a goodbye: {other}"),
    };
    talker.send(Message::Ping(b"there".to_vec())).await.unwrap();
    assert!(receive(&mut talker).await.is_pong());
    talker.send(Message::Text("hello".into())).await.unwrap();
    assert_eq!(code(receive(&mut talker).await), 1008);
    drop(talker);
    served.stop.cancel();
    assert_eq!(code(receive(&mut listener).await), 1001);
    served.serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn the_status_names_the_database() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let other = format!("at:space/{BOB}/{SPACE_TYPE}/mutuals");
    world.list(&[&space().space_ref(), &other]);
    let served = serve(&world).await;
    catch_up(&served.host).await;
    let (code, first) = served.status(&world, "limit=1").await;
    assert_eq!(code, 200);
    assert_output(GET_STATUS, &first);
    assert_eq!(first["knownSpaces"], 2);
    assert_eq!(first["sources"].as_array().unwrap().len(), 1);
    let cursor = first["cursor"].as_str().unwrap();
    let next_page = format!("limit=2&cursor={cursor}");
    let (_, second) = served.status(&world, &next_page).await;
    assert_eq!(second["sources"].as_array().unwrap().len(), 1);
    assert!(second.get("cursor").is_none());
    let by_space = |space: &str| {
        let sources = [&first["sources"][0], &second["sources"][0]];
        sources
            .into_iter()
            .find(|s| s["space"] == space)
            .unwrap()
            .clone()
    };
    assert_eq!(by_space(&space().space_ref())["complete"], true);
    assert_eq!(by_space(&other)["complete"], false);
    for query in ["limit=0", "limit=x", "cursor=x", "more=1"] {
        assert_eq!(served.status(&world, query).await.0, 400, "{query}");
    }
    let url = format!("http://{}/xrpc/{GET_STATUS}", served.address);
    assert_eq!(reqwest::get(url).await.unwrap().status(), 401);

    let again = serve(&world).await;
    let same = again.status(&world, "").await.1;
    assert_eq!(same["archiveId"], first["archiveId"]);
}

#[tokio::test]
async fn a_reader_that_compares_the_archive_id_notices_a_new_database() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "first");
    world.post(ALICE, 2, "b", "first");
    let served = serve(&world).await;
    catch_up(&served.host).await;
    for (number, rkey) in [(3, "a"), (4, "b")] {
        world.advance(300);
        world.post(ALICE, number, rkey, "edited");
        catch_up(&served.host).await;
    }
    let known = served.status(&world, "").await.1["archiveId"].clone();
    let last = served.head(&world).await;
    let resume = format!("cursor={last}");
    assert_eq!(served.read_from(&world, &resume).await.len(), 1);

    // The database is lost, and a post is made before all is fetched again.
    served.stop.cancel();
    served.serving.await.unwrap().unwrap();
    drop(served.host);
    for file in std::fs::read_dir(world.dir.path()).unwrap() {
        std::fs::remove_file(file.unwrap().path()).unwrap();
    }
    world.post(ALICE, 5, "c", "missed");
    let served = serve(&world).await;
    catch_up(&served.host).await;
    assert!(served.head(&world).await < last);

    // The old cursor skips that post, and nothing in the stream says so.
    let mut resumed = served.connect(&world, &resume).await.unwrap();
    world.advance(300);
    world.post(ALICE, 6, "d", "text");
    catch_up(&served.host).await;
    assert_eq!(next(&mut resumed).await["rkey"], "d");

    let found = served.status(&world, "").await.1["archiveId"].clone();
    assert!(found.is_string());
    assert_ne!(found, known);
    let mut reader = Reader::default();
    for message in served.read_from(&world, "cursor=1").await {
        reader.take(&message);
    }
    let names: Vec<_> = reader.records.keys().cloned().collect();
    assert_eq!((names.len(), names), (4, held(&world)));
}

#[tokio::test]
async fn an_account_is_deleted_when_its_pds_says_so_on_the_relay() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    world.post(BOB, 2, "b", "text");
    let served = serve(&world).await;
    catch_up(&served.host).await;
    let host = &served.host;
    let inactive =
        |did: &str, status: &str| json!({ "did": did, "active": false, "status": status });

    // No PDS is asked about an account without a reason.
    world.advance(30 * 86_400);
    assert_eq!(host.check_accounts().await.unwrap(), 0);
    let asked = world.pds.state.read().unwrap().status_requests.clone();
    assert_eq!(asked, [] as [&str; 0]);

    // A PDS that is due a check and fails to answer is asked again an hour later.
    answer(&world, BOB, Some(json!(500)));
    let ask_now = format!("UPDATE accounts SET ask_at = 0 WHERE did = '{BOB}'");
    world.database().execute_batch(&ask_now).unwrap();
    for _ in 0..2 {
        assert_eq!(host.check_accounts().await.unwrap(), 1);
        assert_eq!(host.check_accounts().await.unwrap(), 0);
        world.advance(3600);
    }
    answer(&world, BOB, None);
    assert_eq!(host.check_accounts().await.unwrap(), 1);
    world.advance(3600);
    assert_eq!(host.check_accounts().await.unwrap(), 0);
    assert_eq!((world.count(RECORDS), told(&world)), (2, String::new()));

    // An account the DID directory has lost is left unchanged, like one its PDS has lost.
    let lost = world.services().documents.remove(BOB).unwrap();
    world.database().execute_batch(&ask_now).unwrap();
    assert_eq!(host.check_accounts().await.unwrap(), 1);
    world.advance(3600);
    assert_eq!(host.check_accounts().await.unwrap(), 0);
    assert_eq!((world.count(RECORDS), told(&world)), (2, String::new()));
    world.services().documents.insert(BOB.into(), lost);

    // A relay also passes on events from a PDS the account has left, so the daemon asks the current PDS.
    delete_account(&world, BOB);
    let elsewhere = World::new().await;
    let there = elsewhere.services().documents[BOB].clone();
    let here = world.services().documents.insert(BOB.into(), there);
    check_accounts(&world, host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (2, String::new()));
    world.services().documents.insert(BOB.into(), here.unwrap());
    restore_account(&world, BOB);
    check_accounts(&world, host).await;

    say(&world, BOB, Some(inactive(BOB, "deactivated")));
    check_accounts(&world, host).await;
    assert_eq!(told(&world), "deactivated");
    say(&world, BOB, None);
    check_accounts(&world, host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (2, "active".into()));

    // The PDS's answer outranks what the relay said.
    world.tell(BOB, false, Some("deactivated"));
    check_accounts(&world, host).await;
    assert_eq!(told(&world), "active");
    // When the PDS does not answer, the status the relay gave is used.
    answer(&world, BOB, Some(json!(500)));
    world.tell(BOB, false, Some("takendown"));
    check_accounts(&world, host).await;
    assert_eq!(
        (world.count(RECORDS), told(&world)),
        (2, "takendown".into())
    );
    say(&world, BOB, None);
    check_accounts(&world, host).await;

    // The exception is "deleted": the account is kept and asked about until an answer comes.
    let asked_again = || {
        let next = world.clock.now().timestamp() + 3600;
        let held = format!("did = '{BOB}' AND heard = 'deleted' AND ask_at = {next}");
        world.count(&format!("SELECT COUNT(*) FROM accounts WHERE {held}"))
    };
    let here = world.services().documents[BOB].clone();
    let mut nowhere = here.clone();
    nowhere["service"] = json!([]);
    let mut unreadable = here.clone();
    unreadable["service"][0]["serviceEndpoint"] = json!("no address");
    for cannot_say in ["its host", "its document"] {
        match cannot_say {
            "its host" => answer(&world, BOB, Some(json!(500))),
            _ => drop(
                world
                    .services()
                    .documents
                    .insert(BOB.into(), unreadable.clone()),
            ),
        }
        world.tell(BOB, false, Some("deleted"));
        for _ in 0..2 {
            check_accounts(&world, host).await;
            let kept = (2, "active".into());
            assert_eq!((world.count(RECORDS), told(&world)), kept, "{cannot_say}");
            assert_eq!(asked_again(), 1, "{cannot_say}");
            world.advance(3600);
        }
        answer(&world, BOB, None);
        world.services().documents.insert(BOB.into(), here.clone());
        check_accounts(&world, host).await;
        assert_eq!(asked_again(), 0, "{cannot_say}");
    }
    // An account whose DID document names no PDS is left unchanged if no relay said anything about it.
    world
        .services()
        .documents
        .insert(BOB.into(), nowhere.clone());
    say(&world, BOB, None);
    check_accounts(&world, host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (2, "active".into()));
    // A relay status other than "deleted" is also used when no PDS is found.
    world.tell(BOB, false, Some("suspended"));
    check_accounts(&world, host).await;
    assert_eq!(told(&world), "suspended");
    world.services().documents.insert(BOB.into(), here);
    say(&world, BOB, None);
    check_accounts(&world, host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (2, "active".into()));

    delete_account(&world, BOB);
    check_accounts(&world, host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (1, "deleted".into()));

    // The PDS may also answer "deleted" explicitly.
    restore_account(&world, BOB);
    check_accounts(&world, host).await;
    catch_up(host).await;
    let back = (2, "deleted, active".into());
    assert_eq!((world.count(RECORDS), told(&world)), back);
    say(&world, BOB, Some(deleted(BOB)));
    check_accounts(&world, host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (1, "deleted".into()));

    // The account is also deleted when a relay says so and its DID document names no PDS.
    restore_account(&world, BOB);
    check_accounts(&world, host).await;
    world.advance(86_400);
    catch_up(host).await;
    assert_eq!(world.count(RECORDS), 2);
    let here = world.services().documents[BOB].clone();
    let mut nowhere = here;
    nowhere["service"] = json!([]);
    world.services().documents.insert(BOB.into(), nowhere);
    world.tell(BOB, false, Some("deleted"));
    check_accounts(&world, host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (1, "deleted".into()));

    // It is deleted as well if the directory no longer knows it.
    world.services().documents.remove(ALICE);
    world.tell(ALICE, false, Some("deleted"));
    check_accounts(&world, host).await;
    assert_eq!(world.count(RECORDS), 0);
    assert_eq!(told(&world), "deleted, deleted, spaceDeleted");
}

#[tokio::test]
async fn an_owner_whose_account_is_deleted_takes_the_space_along() {
    for is_listed in [true, false] {
        let world = World::new().await;
        world.post(BOB, 1, "b", "text");
        let Served { host, .. } = serve(&world).await;
        catch_up(&host).await;
        check_accounts(&world, &host).await;
        assert_eq!(world.count(RECORDS), 1);

        // Alice has written nothing, and the list may have lost her space.
        if !is_listed {
            world.list(&[]);
            catch_up(&host).await;
            assert_eq!(world.count(RECORDS), 1);
        }
        delete_account(&world, ALICE);
        check_accounts(&world, &host).await;
        assert_eq!(world.count(RECORDS), 0);
        for _ in 0..2 {
            world.advance(86_400);
            assert_eq!(catch_up(&host).await, 0);
            assert_eq!(world.count(RECORDS), 0);
        }
        assert_eq!(told(&world), "deleted, spaceDeleted");

        restore_account(&world, ALICE);
        check_accounts(&world, &host).await;
        catch_up(&host).await;
        assert_eq!(world.count(RECORDS), 1, "{is_listed}");
        assert_eq!(told(&world), "deleted, spaceDeleted, active");
    }
}

#[tokio::test]
async fn a_space_deleted_before_its_owner_left_stays_deleted() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    world.fault(|faults| faults.space_deleted = true);
    world.advance(86_400);
    catch_up(&host).await;
    assert_eq!(world.count(RECORDS), 0);
    world.list(&[]);
    delete_account(&world, ALICE);
    check_accounts(&world, &host).await;
    restore_account(&world, ALICE);
    check_accounts(&world, &host).await;
    let wanted = "SELECT COUNT(*) FROM spaces WHERE status = 'wanted'";
    assert_eq!(world.count(wanted), 0);
}

#[tokio::test]
async fn what_was_fetched_before_an_owner_left_is_not_stored_once_they_are_back() {
    for has_operations in [true, false] {
        let world = World::new().await;
        world.post(BOB, 1, "b", "text");
        let Served { host, .. } = serve(&world).await;
        catch_up(&host).await;
        world.post(BOB, 2, "c", "text");
        if !has_operations {
            let refusal = (400, "HistoryUnavailable".to_string());
            world.fault(|faults| drop(faults.writer_errors.insert(BOB.into(), refusal)));
        }
        world.advance(86_400);

        let gate = Arc::new(Gate::default());
        let part = if has_operations { "" } else { "all of " };
        let gates = &world.pds.state;
        let held_back = (format!("{part}{BOB}"), gate.clone());
        gates.write().unwrap().gates = [held_back].into();
        let syncing = {
            let host = host.clone();
            tokio::spawn(async move { host.sync_due().await })
        };
        gate.reached.notified().await;
        delete_account(&world, ALICE);
        check_accounts(&world, &host).await;
        assert_eq!(world.count(RECORDS), 0);
        restore_account(&world, ALICE);
        check_accounts(&world, &host).await;
        // The space is opened again, and Bob is no longer in it.
        world.recreate_space();
        host.discover().await.unwrap();
        gates.write().unwrap().gates.clear();
        gate.opened.notify_one();
        syncing.await.unwrap().unwrap();

        let commits = "SELECT COUNT(*) FROM messages WHERE collection IS NOT NULL";
        for count in [1, 0] {
            assert_eq!((world.count(RECORDS), world.count(commits)), (0, 0));
            assert_eq!(told(&world), "deleted, spaceDeleted, active");
            assert_eq!(host.sync_due().await.unwrap(), count, "it is due at once");
        }
    }
}

#[tokio::test]
async fn what_was_fetched_before_an_account_ceased_is_not_stored() {
    for status in ["deleted", "deactivated"] {
        let world = World::new().await;
        world.post(BOB, 1, "b", "text");
        let Served { host, .. } = serve(&world).await;
        catch_up(&host).await;
        world.post(BOB, 2, "c", "text");
        world.advance(86_400);

        let gate = Arc::new(Gate::default());
        let gates = |gates: &[(String, Arc<Gate>)]| {
            world.pds.state.write().unwrap().gates = gates.iter().cloned().collect();
        };
        gates(&[(BOB.into(), gate.clone())]);
        let syncing = {
            let host = host.clone();
            tokio::spawn(async move { host.sync_due().await })
        };
        gate.reached.notified().await;
        if status == "deleted" {
            delete_account(&world, BOB);
        } else {
            let said = json!({ "did": BOB, "active": false, "status": status });
            say(&world, BOB, Some(said));
        }
        check_accounts(&world, &host).await;
        let held = i64::from(status != "deleted");
        assert_eq!((world.count(RECORDS), told(&world)), (held, status.into()));
        gates(&[]);
        gate.opened.notify_one();
        syncing.await.unwrap().unwrap();
        assert_eq!((world.count(RECORDS), told(&world)), (held, status.into()));

        // A deleted account stays deleted though its PDS still serves the repo; an inactive one's records are stored.
        world.post(BOB, 3, "d", "text");
        world.advance(300);
        catch_up(&host).await;
        while host.check_accounts().await.unwrap() > 0 {}
        let held = if status == "deleted" { 0 } else { 3 };
        assert_eq!((world.count(RECORDS), told(&world)), (held, status.into()));

        // Once it is back, its spaces are synced without a wait.
        restore_account(&world, BOB);
        hear(&world, &host).await;
        assert_eq!(host.sync_due().await.unwrap(), 0);
        while host.check_accounts().await.unwrap() > 0 {}
        assert_eq!(host.sync_due().await.unwrap(), 1);
        assert_eq!(world.count(RECORDS), 3);
        assert!(told(&world).ends_with("active"));
    }
}

#[tokio::test]
async fn a_doubt_raised_during_a_check_leads_to_another() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    world.advance(86_400);
    let ask_now = "UPDATE accounts SET ask_at = 0";
    world.database().execute_batch(ask_now).unwrap();
    let gate = Arc::new(Gate::default());
    let name = format!("status of {BOB}");
    let state = world.pds.state.clone();
    state.write().unwrap().gates.insert(name, gate.clone());
    let checking = {
        let host = host.clone();
        tokio::spawn(async move { host.check_accounts().await })
    };
    gate.reached.notified().await;
    state.write().unwrap().gates.clear();
    let refusal = (400, "RepoDeactivated".to_string());
    world.fault(|faults| drop(faults.writer_errors.insert(BOB.into(), refusal)));
    world.post(BOB, 2, "c", "text");
    host.sync_due().await.unwrap();
    gate.opened.notify_one();
    assert_eq!(checking.await.unwrap().unwrap(), 2);
    assert_eq!(host.check_accounts().await.unwrap(), 1);
    assert_eq!(host.check_accounts().await.unwrap(), 0);
}

/// Bob's repo is listed with a change, but his PDS says it has no such repo when asked for its operations or all of it.
async fn lose_repo(world: &World, host: &Arc<Host>, has_operations: bool) {
    world.post(BOB, 1, "b", "text");
    catch_up(host).await;
    assert_eq!(world.count(RECORDS), 1);
    world.post(BOB, 2, "c", "text");
    if !has_operations {
        let refusal = (400, "HistoryUnavailable".to_string());
        world.fault(|faults| drop(faults.writer_errors.insert(BOB.into(), refusal)));
    }
    let mut pds = world.pds.state.write().unwrap();
    pds.repos.remove(BOB);
    pds.status_requests.clear();
    drop(pds);
    world.advance(300);
}

#[tokio::test]
async fn a_repo_is_emptied_if_its_pds_has_the_account() {
    for has_operations in [true, false] {
        let world = World::new().await;
        let Served { host, .. } = serve(&world).await;
        lose_repo(&world, &host, has_operations).await;
        assert_eq!(host.sync_due().await.unwrap(), 1);
        let asked = world.pds.state.read().unwrap().status_requests.clone();
        assert_eq!(asked, [BOB]);
        assert_eq!(
            (world.count(RECORDS), told(&world)),
            (0, "repoRemoved".into())
        );
    }
}

#[tokio::test]
async fn an_account_its_pds_has_lost_is_kept() {
    for has_operations in [true, false] {
        let world = World::new().await;
        let Served { host, .. } = serve(&world).await;
        lose_repo(&world, &host, has_operations).await;
        // An old relay event from a PDS the account has left no longer counts.
        world.tell(BOB, false, Some("deleted"));
        check_accounts(&world, &host).await;
        answer(&world, BOB, Some(Value::Null));
        // Bob's PDS says it has no such account but sent no relay event, which a PDS that deletes an account would.
        for _ in 0..2 {
            catch_up(&host).await;
            assert_eq!(host.check_accounts().await.unwrap(), 1);
            assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));
            assert_eq!(host.check_accounts().await.unwrap(), 0);
            world.advance(86_400);
        }

        // Its data is restored.
        answer(&world, BOB, None);
        world.fault(|faults| faults.writer_errors.clear());
        world.post(BOB, 3, "d", "text");
        catch_up(&host).await;
        assert_eq!((world.count(RECORDS), told(&world)), (3, String::new()));

        // Now the account has ended.
        world.pds.state.write().unwrap().repos.remove(BOB);
        delete_account(&world, BOB);
        world.advance(300);
        catch_up(&host).await;
        assert_eq!(world.count(RECORDS), 3);
        check_accounts(&world, &host).await;
        assert_eq!((world.count(RECORDS), told(&world)), (0, "deleted".into()));
    }
}

/// Wait until the PDS has prepared its answer, make a change, then release the answer.
async fn at_gate(gate: &Gate, change: impl FnOnce()) {
    gate.reached.notified().await;
    change();
    gate.opened.notify_one();
}

#[tokio::test]
async fn a_writer_that_moves_is_synced_from_the_new_pds() {
    for (has_operations, event) in [
        (true, "moves"),
        (false, "moves"),
        (true, "is unknown"),
        (true, "moves there and back"),
    ] {
        let world = World::new().await;
        let Served { host, .. } = serve(&world).await;
        lose_repo(&world, &host, has_operations).await;
        let new_host = MockPds::start(BOB, ALICE, space(), world.clock.clone()).await;
        let (old, new) = (Arc::new(Gate::default()), Arc::new(Gate::default()));
        let part = if has_operations { "" } else { "all of " };
        let name = format!("{part}{BOB}");
        let gates = |pds: &MockPds, gate: &Arc<Gate>| {
            let gates = &mut pds.state.write().unwrap().gates;
            gates.insert(name.clone(), gate.clone());
        };
        gates(&world.pds, &old);
        if event == "moves there and back" {
            gates(&new_host, &new);
        } else {
            let repo = world.write(BOB, 3, |repo, _| repo.clone());
            world.pds.state.write().unwrap().repos.remove(BOB);
            new_host.add_writer(BOB, repo, &rev(3));
        }
        let move_to = |pds: &MockPds| {
            let url = pds.url.as_str().trim_end_matches('/');
            let documents = &mut world.services().documents;
            documents.get_mut(BOB).unwrap()["service"][0]["serviceEndpoint"] = url.into();
        };

        let syncing = {
            let host = host.clone();
            tokio::spawn(async move { host.sync_due().await })
        };
        // Bob has not moved yet when his PDS is asked again for that reason.
        at_gate(&old, || ()).await;
        at_gate(&old, || match event {
            "is unknown" => drop(world.services().documents.remove(BOB)),
            _ => move_to(&new_host),
        })
        .await;
        if event == "moves there and back" {
            at_gate(&new, || move_to(&world.pds)).await;
        }
        syncing.await.unwrap().unwrap();
        let held = if event == "moves" { 2 } else { 1 };
        let (count, told) = (world.count(RECORDS), told(&world));
        assert_eq!((count, told), (held, String::new()), "{event}");
    }
}

/// The record keys held, those kept though their repo lacks them, and the stream's message for each record.
fn records(world: &World) -> (String, String, String) {
    let list = |query: &str| -> String {
        let query = format!("SELECT COALESCE(GROUP_CONCAT(x, ' '), '') FROM ({query})");
        world
            .database()
            .query_row(&query, [], |row| row.get(0))
            .unwrap()
    };
    (
        list("SELECT rkey AS x FROM records ORDER BY rkey"),
        list("SELECT rkey AS x FROM records WHERE kept = 1 ORDER BY rkey"),
        list("SELECT kind || ':' || rkey AS x FROM messages WHERE collection IS NOT NULL ORDER BY rkey"),
    )
}

fn writer_status(world: &World, did: &str) -> String {
    let query = "SELECT status FROM repo_heads WHERE repo = ?1";
    world
        .database()
        .query_row(query, [did], |row| row.get(0))
        .unwrap()
}

/// Bob's repo is at `pds` and nowhere else.
fn host_at(world: &World, pds: &MockPds) {
    let repo = world.pds.state.write().unwrap().repos.remove(BOB);
    let repos = &mut pds.state.write().unwrap().repos;
    repos.insert(BOB.into(), repo.unwrap());
}

#[tokio::test]
async fn what_the_pds_a_writer_moved_to_lacks_is_kept() {
    for has_operations in [true, false] {
        let world = World::new().await;
        let Served { host, .. } = serve(&world).await;
        world.post(BOB, 1, "b", "text");
        catch_up(&host).await;

        // His repo was not carried over, and the space says it has changed.
        let new_host = MockPds::start(BOB, ALICE, space(), world.clock.clone()).await;
        if !has_operations {
            let refusal = (400, "HistoryUnavailable".to_string());
            let faults = &mut new_host.state.write().unwrap().faults;
            faults.writer_errors.insert(BOB.into(), refusal);
        }
        world.move_account(BOB, &new_host);
        world.post(BOB, 2, "c", "text");
        world.pds.state.write().unwrap().repos.remove(BOB);
        for _ in 0..2 {
            world.advance(300);
            catch_up(&host).await;
            let held = ("b".into(), String::new(), "create:b".into());
            assert_eq!((records(&world), told(&world)), (held, String::new()));
            assert_eq!(writer_status(&world, BOB), "missing");
        }

        // He writes again, to a repo that starts over.
        world.start_over(BOB);
        world.post(BOB, 3, "d", "text");
        host_at(&world, &new_host);
        world.advance(300);
        catch_up(&host).await;
        let held = ("b d".into(), "b".into(), "create:b create:d".into());
        assert_eq!((records(&world), told(&world)), (held, String::new()));
        assert_eq!(writer_status(&world, BOB), "active");

        // From now on, whatever that PDS lacks is deleted.
        world.start_over(BOB);
        world.post(BOB, 4, "e", "text");
        host_at(&world, &new_host);
        world.advance(300);
        catch_up(&host).await;
        let held = (
            "b e".into(),
            "b".into(),
            "create:b delete:d create:e".into(),
        );
        assert_eq!((records(&world), told(&world)), (held, String::new()));

        // Emptying the repo there deletes the records that PDS had.
        world.start_over(BOB);
        world.write(BOB, 5, |_, _| ());
        world.pds.state.write().unwrap().repos.remove(BOB);
        new_host.state.write().unwrap().repos.remove(BOB);
        world.advance(300);
        catch_up(&host).await;
        let held = ("b".into(), "b".into(), "create:b delete:d delete:e".into());
        assert_eq!((records(&world), told(&world)), (held, String::new()));
        assert_eq!(writer_status(&world, BOB), "active");
        world.post(BOB, 6, "g", "text");
        host_at(&world, &new_host);
        world.advance(300);
        catch_up(&host).await;
        let held = (records(&world).0, records(&world).1);
        assert_eq!(held, ("b g".into(), "b".into()));

        // What was kept is his again once his repo has it.
        if has_operations {
            world.post(BOB, 7, "b", "again");
            host_at(&world, &new_host);
            world.advance(300);
            catch_up(&host).await;
            let held = "update:b delete:d delete:e create:g";
            assert_eq!(records(&world), ("b g".into(), String::new(), held.into()));
        }

        // Removed from the space, he keeps nothing.
        world.start_over(BOB);
        world.post(BOB, 8, "f", "text");
        host_at(&world, &new_host);
        world.advance(300);
        catch_up(&host).await;
        let held = if has_operations { "f" } else { "b f" };
        assert_eq!(records(&world).0, held);
        world.pds.mark_writer_removed(BOB, &rev(9));
        world.advance(300);
        catch_up(&host).await;
        assert_eq!(records(&world).0, "");
    }
}

#[tokio::test]
async fn a_notice_of_an_emptied_repo_leaves_what_an_earlier_pds_had() {
    let world = World::new().await;
    let more = ["--notify-secret", "secret"];
    let (host, url) = world.reachable_host(&[&STREAM[..], &more].concat()).await;
    world.post(BOB, 1, "b", "text");
    catch_up(&host).await;
    let new_host = MockPds::start(BOB, ALICE, space(), world.clock.clone()).await;
    world.move_account(BOB, &new_host);
    world.start_over(BOB);
    world.post(BOB, 2, "d", "text");
    host_at(&world, &new_host);
    world.advance(300);
    catch_up(&host).await;
    assert_eq!(records(&world).1, "b");

    world.start_over(BOB);
    let data = world.write(BOB, 3, |repo, _| repo.lthash.hash().to_vec());
    world.pds.state.write().unwrap().repos.remove(BOB);
    new_host.state.write().unwrap().repos.remove(BOB);
    let update = SpaceUpdateEvent::RepoWrite {
        repo: BOB.into(),
        repo_rev: rev(3),
        data,
        space_rev: rev(3),
        prev_space_rev: Some(rev(2)),
    };
    let body = json!({
        "space": space().space_ref(),
        "token": NotifyToken::derive(b"secret", &space()).as_str(),
        "update": update,
    });
    let notice = reqwest::Client::new()
        .post(format!("{url}/xrpc/com.atproto.space.notifySpaceUpdate"))
        .json(&body);
    assert_eq!(notice.send().await.unwrap().status(), 200);
    assert_eq!(host.sync_due().await.unwrap(), 1);
    let held = ("b".into(), "b".into(), "create:b delete:d".into());
    assert_eq!((records(&world), told(&world)), (held, String::new()));
    let unread = format!("SELECT COUNT(*) FROM repo_heads WHERE repo = '{BOB}' AND rev IS NULL");
    assert_eq!(world.count(&unread), 1);
}

#[tokio::test]
async fn what_the_pds_a_space_moved_to_does_not_list_is_kept() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    world.post(BOB, 2, "b", "text");
    let host = open(&world, &[], true).await;
    catch_up(&host).await;
    assert_eq!(records(&world).0, "a b");

    // The space was not carried over. Alice makes it anew by writing to it.
    let new_host = MockPds::start(ALICE, ALICE, space(), world.clock.clone()).await;
    world.start_over(ALICE);
    world.post(ALICE, 3, "n", "new");
    let repo = world.write(ALICE, 3, |repo, _| repo.clone());
    new_host.add_writer(ALICE, repo, &rev(3));
    world.move_account(ALICE, &new_host);
    let host = open(&world, &[], true).await;
    for hours in [0, 6, 6] {
        world.advance(300 + hours * 3600);
        catch_up(&host).await;
        let held = (
            "a b n".into(),
            "a".into(),
            "create:a create:b create:n".into(),
        );
        assert_eq!((records(&world), told(&world)), (held, String::new()));
        assert_eq!(writer_status(&world, BOB), "unlisted");
    }

    // Bob writes to it from the PDS he has always had.
    world.post(BOB, 4, "c", "text");
    let repo = world.write(BOB, 4, |repo, _| repo.clone());
    new_host.add_writer(BOB, repo, &rev(4));
    world.advance(300);
    catch_up(&host).await;
    assert_eq!(records(&world).0, "a b c n");
    assert_eq!(writer_status(&world, BOB), "active");

    // From now on that PDS decides who is in the space.
    new_host.state.write().unwrap().writers.retain(|writer| {
        !matches!(writer, rsky_lexicon::com::atproto::space::WriterEntry::RepoWrite { repo, .. } if repo == BOB)
    });
    world.advance(6 * 3600);
    catch_up(&host).await;
    assert_eq!(
        (records(&world).0, told(&world)),
        ("a n".into(), "repoRemoved".into())
    );

    // Deleted there, the space keeps nothing.
    new_host.state.write().unwrap().faults.space_deleted = true;
    world.advance(6 * 3600);
    catch_up(&host).await;
    assert_eq!(records(&world).0, "");
}

#[tokio::test]
async fn a_daemon_without_a_stream_holds_what_each_pds_has() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let host = world.host(&[]).await;
    catch_up(&host).await;

    let new_host = MockPds::start(BOB, ALICE, space(), world.clock.clone()).await;
    world.move_account(BOB, &new_host);
    world.start_over(BOB);
    world.post(BOB, 2, "c", "text");
    host_at(&world, &new_host);
    let host = world.host(&[]).await;
    world.advance(300);
    catch_up(&host).await;
    let held = || -> String {
        let held = "SELECT GROUP_CONCAT(rkey, ' ') FROM records";
        world
            .database()
            .query_row(held, [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(held(), "c");

    // The same goes for the writers the space's PDS lists.
    let new_host = MockPds::start(ALICE, ALICE, space(), world.clock.clone()).await;
    world.start_over(ALICE);
    world.post(ALICE, 3, "n", "new");
    let repo = world.write(ALICE, 3, |repo, _| repo.clone());
    new_host.add_writer(ALICE, repo, &rev(3));
    world.move_account(ALICE, &new_host);
    let host = world.host(&[]).await;
    world.advance(73 * 3600);
    catch_up(&host).await;
    assert_eq!(held(), "n");
}

#[tokio::test]
async fn a_writer_whose_records_are_kept_goes_once_the_space_lists_it_no_more() {
    let world = World::new().await;
    let Served { host, .. } = serve(&world).await;
    world.post(BOB, 1, "b", "text");
    catch_up(&host).await;
    let new_host = MockPds::start(BOB, ALICE, space(), world.clock.clone()).await;
    world.move_account(BOB, &new_host);
    world.post(BOB, 2, "c", "text");
    world.pds.state.write().unwrap().repos.remove(BOB);
    world.advance(300);
    catch_up(&host).await;
    assert_eq!(writer_status(&world, BOB), "missing");

    world.pds.state.write().unwrap().writers.clear();
    world.advance(6 * 3600);
    catch_up(&host).await;
    let gone = (String::new(), "repoRemoved".to_string());
    assert_eq!((records(&world).0, told(&world)), gone);
}

#[tokio::test]
async fn a_database_that_cannot_be_read_ends_a_subscription() {
    let world = World::new().await;
    let served = serve(&world).await;
    let mut socket = served.connect(&world, "").await.unwrap();
    let rename = "ALTER TABLE messages RENAME TO lost";
    world.database().execute_batch(rename).unwrap();
    served.host.discover().await.unwrap();
    let Message::Close(Some(frame)) = receive(&mut socket).await else {
        panic!("not a goodbye");
    };
    assert_eq!(u16::from(frame.code), 1011);
    let refused = served.connect(&world, "cursor=1000000000000000").await;
    assert_eq!(refused.unwrap_err().0, 503);
    let rename = "ALTER TABLE meta RENAME TO mislaid";
    world.database().execute_batch(rename).unwrap();
    assert_eq!(served.status(&world, "").await.0, 503);
}

#[tokio::test]
async fn an_account_that_cannot_be_checked_holds_up_no_other() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    let unknown = "INSERT INTO accounts (did, ask_at) VALUES ('nobody', 0)";
    world.database().execute_batch(unknown).unwrap();
    world.pds.state.write().unwrap().repos.remove(BOB);
    delete_account(&world, BOB);
    check_accounts(&world, &host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (0, "deleted".into()));
}

#[tokio::test]
async fn an_account_is_left_as_it_is_while_no_stream_is_kept() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    world.pds.state.write().unwrap().repos.remove(BOB);
    delete_account(&world, BOB);
    let keep = |version: i64| {
        let set = format!("PRAGMA user_version = {version}");
        world.database().execute_batch(&set).unwrap();
    };
    keep(0);
    check_accounts(&world, &host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));
    keep(log::STREAM_VERSION);
    world.advance(3600);
    check_accounts(&world, &host).await;
    assert_eq!((world.count(RECORDS), told(&world)), (0, "deleted".into()));
}

#[tokio::test]
async fn a_daemon_syncs_though_its_accounts_cannot_be_checked() {
    let world = World::new().await;
    let served = serve(&world).await;
    let mut socket = served.connect(&world, "").await.unwrap();
    for (number, rkey) in [(1, "a"), (2, "b")] {
        world.post(ALICE, number, rkey, "text");
        world.advance(300);
        let stop = CancellationToken::new();
        let running = {
            let (host, stop) = (served.host.clone(), stop.clone());
            tokio::spawn(async move { host.run(stop).await })
        };
        assert_eq!(next(&mut socket).await["rkey"], rkey);
        stop.cancel();
        running.await.unwrap();
        // From now on the list of accounts cannot be read.
        let unreadable = "INSERT OR IGNORE INTO accounts (did, ask_at) VALUES (x'ff', 0)";
        world.database().execute_batch(unreadable).unwrap();
    }
}

#[tokio::test]
async fn the_newest_message_is_measured() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/metrics", listener.local_addr().unwrap());
    let router = host.router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    let metrics = reqwest::get(url).await.unwrap().text().await.unwrap();
    assert!(
        metrics.contains("daemon_stream{value=\"head\"} 2"),
        "{metrics}"
    );
}

#[tokio::test]
async fn a_repo_is_kept_while_its_pds_cannot_say_why_it_is_gone() {
    let world = World::new().await;
    let Served { host, .. } = serve(&world).await;
    lose_repo(&world, &host, true).await;
    let other = json!({ "did": ALICE, "active": true });
    for unclear in [json!(500), json!(429), json!("active"), other] {
        answer(&world, BOB, Some(unclear));
        assert_eq!(catch_up(&host).await, 1, "it is asked again soon");
        assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));
        world.advance(300);
    }
    for status in ["deactivated", "takendown"] {
        let said = json!({ "did": BOB, "active": false, "status": status });
        answer(&world, BOB, Some(said));
        world.advance(6 * 3600);
        assert_eq!(catch_up(&host).await, 1);
        assert_eq!(host.check_accounts().await.unwrap(), 1);
        assert_eq!((world.count(RECORDS), told(&world)), (1, status.into()));
    }

    // Once the account is active again, its PDS can confirm it.
    answer(&world, BOB, None);
    world.advance(6 * 3600);
    catch_up(&host).await;
    assert_eq!(world.count(RECORDS), 0);
}

/// A daemon on a database that keeps the stream, whether or not it serves it.
async fn open(world: &World, more: &[&str], is_served: bool) -> Arc<Host> {
    let served = serve_with(world, more).await;
    if is_served {
        return served.host;
    }
    served.stop.cancel();
    world.host(more).await
}

#[tokio::test]
async fn a_relay_is_heard_also_while_the_stream_is_not_served() {
    for has_operations in [true, false] {
        let world = World::new().await;
        let host = open(&world, &[], false).await;
        lose_repo(&world, &host, has_operations).await;
        answer(&world, BOB, Some(Value::Null));
        catch_up(&host).await;
        assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));

        // Nothing but the relay has Alice asked about, who has written nothing.
        world.advance(86_400);
        world.tell(ALICE, false, Some("deactivated"));
        world.services().relayed = world.said().iter().map(account_frame).collect();
        let gate = Arc::new(Gate::default());
        let held_back = (format!("status of {ALICE}"), gate.clone());
        world.pds.state.write().unwrap().gates = [held_back].into();
        let stop = CancellationToken::new();
        let running = {
            let (host, stop) = (host.clone(), stop.clone());
            tokio::spawn(async move { host.run(stop).await })
        };
        let asked = tokio::time::timeout(Duration::from_secs(10), gate.reached.notified());
        asked.await.unwrap();
        gate.opened.notify_one();
        stop.cancel();
        running.await.unwrap();
    }
}

#[tokio::test]
async fn a_space_made_anew_unnoticed_keeps_nobody_of_the_old_one() {
    for (learns_by, is_served) in [
        ("a restart", true),
        ("a late notice", true),
        ("the time", true),
        ("a restart", false),
        ("a late notice", false),
        ("the time", false),
    ] {
        let world = World::new().await;
        world.post(ALICE, 1, "a", "old");
        world.post(BOB, 2, "b", "old");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let mut more = vec!["--notify-secret", "secret"];
        if learns_by == "a late notice" {
            more.extend(["--notify-endpoint", &url]);
        }
        let mut host = open(&world, &more, is_served).await;
        let router = host.router();
        tokio::spawn(async move { axum::serve(listener, router).await });
        catch_up(&host).await;
        assert_eq!(world.count(RECORDS), 2);

        world.recreate_space();
        world.write(BOB, 3, |repo, rev| {
            repo.delete_record(rev, POST, "b");
            repo.put_record(rev, POST, "c", &json!({ "$type": POST, "text": "new" }));
        });
        match learns_by {
            "a restart" => {
                host = open(&world, &more, is_served).await;
                world.advance(300);
            }
            "a late notice" => {
                let notice = json!({
                    "space": space().space_ref(),
                    "token": NotifyToken::derive(b"secret", &space()).as_str(),
                    "update": SpaceUpdateEvent::SpaceDeleted,
                });
                let url = format!("{url}/xrpc/com.atproto.space.notifySpaceUpdate");
                let request = reqwest::Client::new().post(url).json(&notice);
                assert!(request.send().await.unwrap().status().is_success());
            }
            _ => world.advance(6 * 3600),
        }
        assert_eq!(catch_up(&host).await, 1, "{learns_by}");
        let left = held(&world);
        let left: Vec<_> = left
            .iter()
            .map(|(_, did, _, rkey)| (&**did, &**rkey))
            .collect();
        assert_eq!(left, [(BOB, "c")], "{learns_by}");
        let cause = "SELECT COUNT(*) FROM messages WHERE kind = 'repoRemoved'
                     AND detail = 'authorityInventoryWithdrawn'";
        assert_eq!(world.count(cause), 1);
    }
}

#[tokio::test]
async fn listing_every_writer_again_brings_no_old_news() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    world.post(BOB, 2, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    world.pds.mark_writer_removed(BOB, &rev(3));
    world.advance(300);
    catch_up(&host).await;
    while host.check_accounts().await.unwrap() > 0 {}
    let hot = "SELECT hot_until FROM spaces";
    let (hot_until, head) = (
        world.count(hot),
        world.count("SELECT MAX(seq) FROM messages"),
    );
    for _ in 0..3 {
        world.advance(6 * 3600);
        catch_up(&host).await;
        assert_eq!(host.check_accounts().await.unwrap(), 0);
    }
    let cursors = world.pds.state.read().unwrap().list_writers_cursors.clone();
    assert_eq!(cursors.last().unwrap(), &None);
    assert_eq!(world.count(hot), hot_until);
    assert_eq!(world.count("SELECT MAX(seq) FROM messages"), head);
}

#[tokio::test]
async fn every_kind_of_message_is_as_published() {
    let world = World::new().await;
    let Served { host, .. } = serve(&world).await;
    let mut kinds = std::collections::BTreeSet::new();
    let mut note = || {
        let mut database = world.database();
        let page = log::read(&database.transaction().unwrap(), 0, 1000).unwrap();
        for message in page.messages {
            let frame: Value = serde_json::from_str(&message.frame()).unwrap();
            assert_frame(SUBSCRIBE, &frame);
            let payload = &frame["payload"];
            let (_, kind) = payload["$type"].as_str().unwrap().split_once('#').unwrap();
            let account = &payload["account"];
            let of = payload["operation"].as_str().or(account["status"].as_str());
            let of = of.or(account["active"]
                .as_bool()
                .map(|is| if is { "active" } else { "?" }));
            kinds.insert(format!("{kind} {}", of.unwrap()));
        }
    };
    for number in 0..STEPS {
        step(&world, &host, number).await;
        note();
    }
    for status in [
        "deactivated",
        "takendown",
        "suspended",
        "desynchronized",
        "throttled",
        "",
    ] {
        let mut said = json!({ "did": BOB, "active": false });
        if !status.is_empty() {
            said["status"] = status.into();
        }
        say(&world, BOB, Some(said));
        check_accounts(&world, &host).await;
        note();
    }
    let expected = [
        "account ?",
        "account active",
        "account deactivated",
        "account deleted",
        "account desynchronized",
        "account suspended",
        "account takendown",
        "account throttled",
        "commit create",
        "commit delete",
        "commit update",
        "scope repoRemoved",
        "scope spaceDeleted",
    ];
    assert_eq!(
        kinds.iter().collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>()
    );
    let frame = log::info_frame("OutdatedCursor", "a message");
    assert_frame(SUBSCRIBE, &serde_json::from_str(&frame).unwrap());
}

#[tokio::test]
async fn a_refused_repo_has_its_account_checked_at_once() {
    for is_known in [true, false] {
        let world = World::new().await;
        world.post(BOB, 1, "b", "text");
        let Served { host, .. } = serve(&world).await;
        if is_known {
            catch_up(&host).await;
            world.post(BOB, 2, "c", "text");
            world.advance(300);
        } else {
            host.discover().await.unwrap();
        }
        let refusal = (400, "RepoTakendown".to_string());
        world.fault(|faults| drop(faults.writer_errors.insert(BOB.into(), refusal)));
        host.sync_due().await.unwrap();
        assert_eq!(told(&world), "");
        let status = json!({ "did": BOB, "active": false, "status": "takendown" });
        answer(&world, BOB, Some(status));
        assert_eq!(host.check_accounts().await.unwrap(), 1);
        assert_eq!(told(&world), "takendown");

        // With its repo served again, the account is active only once its PDS says so.
        world.fault(|faults| faults.writer_errors.clear());
        world.post(BOB, 3, "d", "text");
        world.advance(300);
        catch_up(&host).await;
        assert_eq!(told(&world), "takendown");
        answer(&world, BOB, None);
        assert_eq!(host.check_accounts().await.unwrap(), 1);
        assert_eq!(told(&world), "active");
    }
}

#[tokio::test]
async fn the_daemon_checks_accounts_while_it_runs() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let before = world.host(&[]).await;
    catch_up(&before).await;
    answer(
        &world,
        ALICE,
        Some(json!({ "did": ALICE, "active": false })),
    );
    let served = serve(&world).await;
    let mut socket = served.connect(&world, "").await.unwrap();
    let stop = CancellationToken::new();
    let running = {
        let (host, stop) = (served.host.clone(), stop.clone());
        tokio::spawn(async move { host.run(stop).await })
    };
    let message = next(&mut socket).await;
    let account = json!({
        "seq": message["seq"], "time": "2027-01-15T08:00:00.000Z", "did": ALICE, "active": false,
    });
    assert_eq!(message["account"], account);
    stop.cancel();
    running.await.unwrap();
}

async fn metrics(host: &Arc<Host>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/metrics", listener.local_addr().unwrap());
    let router = host.router();
    tokio::spawn(async move { axum::serve(listener, router).await });
    reqwest::get(url).await.unwrap().text().await.unwrap()
}

#[tokio::test]
async fn a_relay_is_heard_from_where_it_was_left() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    let relay = world.relay();

    // Of everything a relay sends, only an event about an account the daemon holds causes a PDS to be asked.
    world.tell("did:plc:carol00000000000000000001", false, Some("deleted"));
    delete_account(&world, BOB);
    let mut frames = vec![
        frame(&json!({ "op": 1, "t": "#commit" }), &json!({ "seq": 1 })),
        frame(
            &json!({ "op": 1, "t": "#account" }),
            &json!({ "seq": "two" }),
        ),
        b"not a frame".to_vec(),
    ];
    frames.extend(world.said().iter().map(account_frame));
    let other = json!({ "seq": 9, "did": BOB, "time": "2027-01-15T08:00:00.000Z", "active": true });
    for kind in ["#identity", "#commit"] {
        frames.push(frame(&json!({ "op": 1, "t": kind }), &other));
    }
    for unreadable in ["#identity", "#info"] {
        frames.push(frame(&json!({ "op": 1, "t": unreadable }), &json!({})));
    }
    world.services().relayed = frames;
    host.listen(&relay, SILENCE).await.unwrap();
    assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));
    // The space's owner is asked about along with Bob, because this relay had no cursor yet.
    assert_eq!(host.check_accounts().await.unwrap(), 2);
    assert_eq!((world.count(RECORDS), told(&world)), (0, "deleted".into()));

    // The next time it is asked for what came after.
    host.listen(&relay, SILENCE).await.unwrap();
    let cursors = world.services().relay_cursors.clone();
    assert_eq!(cursors, [None, Some("2".to_string())]);
    let (metrics, named) = (metrics(&host).await, named(&relay));
    for measured in [
        &format!("daemon_relay{{relay=\"{named}\",value=\"seq\"}} 2"),
        &format!("daemon_relay{{relay=\"{named}\",value=\"connected\"}} 1"),
        "daemon_relay_account_events_total{held=\"yes\"} 1",
        "daemon_relay_account_events_total{held=\"no\"} 1",
        "daemon_relay_identity_events_total 1",
        // Once because the relay had no cursor yet, and once for the account event that could not be parsed.
        "daemon_relay_gaps_total 2",
    ] {
        assert!(metrics.contains(measured), "{measured} in {metrics}");
    }
}

/// A relay as its measures name it.
fn named(relay: &Url) -> String {
    format!("{}{}", relay.authority(), relay.path())
}

#[tokio::test]
async fn every_relay_named_is_heard_at_the_same_time() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let (relay, other) = (world.relay(), world.other_relay());
    // A relay named twice is heard once.
    let twice = ["--relay-url", other.as_str(), "--relay-url", relay.as_str()];
    let Served { host, .. } = serve_with(&world, &twice).await;
    catch_up(&host).await;
    let commit = |seq: i64| frame(&json!({ "op": 1, "t": "#commit" }), &json!({ "seq": seq }));
    world.services().relayed = vec![commit(4)];
    world.services().other_relayed = vec![commit(6)];
    host.listen(&relay, SILENCE).await.unwrap();
    host.listen(&other, SILENCE).await.unwrap();
    while host.check_accounts().await.unwrap() > 0 {}
    assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));

    // Only the other relay carries what Bob's PDS says about him.
    delete_account(&world, BOB);
    world.services().relayed = vec![commit(5)];
    world.services().other_relayed = world.said().iter().map(account_frame).collect();
    let stop = CancellationToken::new();
    let running = {
        let (host, stop) = (host.clone(), stop.clone());
        tokio::spawn(async move { host.run(stop).await })
    };
    let deleted = async {
        while world.count(RECORDS) > 0 || world.services().relay_cursors.len() < 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), deleted)
        .await
        .unwrap();
    stop.cancel();
    running.await.unwrap();
    assert_eq!(told(&world), "deleted");

    // Each was asked for what came after its own place, once.
    let cursors = world.services().relay_cursors.clone();
    assert_eq!(cursors, [None, Some("4".to_string())]);
    let cursors = world.services().other_cursors.clone();
    assert_eq!(cursors, [None, Some("6".to_string())]);
    let metrics = metrics(&host).await;
    for (relay, seq) in [(&relay, 4), (&other, 1)] {
        let measured = format!(
            "daemon_relay{{relay=\"{}\",value=\"seq\"}} {seq}",
            named(relay)
        );
        assert!(metrics.contains(&measured), "{measured} in {metrics}");
    }
}

#[tokio::test]
async fn the_status_says_how_the_relays_are_heard() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let (relay, other) = (world.relay(), world.other_relay());
    let served = serve_with(&world, &["--relay-url", other.as_str()]).await;
    catch_up(&served.host).await;
    let account = || async {
        let (code, status) = served.status(&world, "").await;
        assert_eq!(code, 200);
        assert_output(GET_STATUS, &status);
        status["account"].clone()
    };
    let unheard = format!("not connected: {relay}, {other}");
    let nowhere = json!({
        "connected": false, "receivedCursor": "", "appliedCursor": "", "error": unheard,
    });
    assert_eq!(account().await, nowhere);

    // What is said of an account that is not held is heard, and no more.
    let moved = json!({ "seq": 6, "did": "did:plc:carol00000000000000000001", "time": "2027-01-15T08:00:00.000Z" });
    world.services().other_relayed = vec![frame(&json!({ "op": 1, "t": "#identity" }), &moved)];
    served.host.listen(&other, SILENCE).await.unwrap();
    assert_eq!(served.host.check_accounts().await.unwrap(), 2);
    assert_eq!(to_be_asked(&world), (0, 2));
    let unheard = format!("not connected: {relay}");
    let on_other = json!({
        "connected": true, "receivedCursor": "6", "appliedCursor": "6", "error": unheard,
    });
    assert_eq!(account().await, on_other);

    world.services().relayed = vec![frame(
        &json!({ "op": 1, "t": "#commit" }),
        &json!({ "seq": 4 }),
    )];
    served.host.listen(&relay, SILENCE).await.unwrap();
    let on_both = json!({ "connected": true, "receivedCursor": "4", "appliedCursor": "4" });
    assert_eq!(account().await, on_both);
}

#[tokio::test]
async fn a_relay_that_says_nothing_of_accounts_is_still_heard_from_where_it_was_left() {
    let world = World::new().await;
    let Served { host, .. } = serve(&world).await;
    let relay = world.relay();
    let commits = |seqs: std::ops::RangeInclusive<u32>| {
        let commit = |seq| frame(&json!({ "op": 1, "t": "#commit" }), &json!({ "seq": seq }));
        seqs.map(commit).collect::<Vec<_>>()
    };

    // The first event heard gives a place to go on from.
    world.services().relayed = commits(1..=5);
    host.listen(&relay, SILENCE).await.unwrap();
    // From then on the place is noted once in so many events.
    world.services().relayed = commits(2..=PLACE_EVERY);
    host.listen(&relay, SILENCE).await.unwrap();
    world.services().relayed = commits(2..=PLACE_EVERY + 5);
    host.listen(&relay, SILENCE).await.unwrap();
    host.listen(&relay, SILENCE).await.unwrap();
    let cursors = world.services().relay_cursors.clone();
    let place = (PLACE_EVERY + 1).to_string();
    assert_eq!(
        cursors,
        [
            None,
            Some("1".into()),
            Some("1".into()),
            Some(place.clone())
        ]
    );
    let (metrics, named) = (metrics(&host).await, named(&relay));
    for measured in [
        format!("daemon_relay{{relay=\"{named}\",value=\"seq\"}} {place}"),
        "daemon_relay_gaps_total 1".into(),
    ] {
        assert!(metrics.contains(&measured), "{measured} in {metrics}");
    }
}

#[tokio::test]
async fn an_account_event_that_is_not_understood_is_not_lost() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    world.post(BOB, 2, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    let relay = world.relay();
    let event = |kind: &str, body: Value| frame(&json!({ "op": 1, "t": kind }), &body);
    world.services().relayed = vec![event("#commit", json!({ "seq": 0 }))];
    host.listen(&relay, SILENCE).await.unwrap();
    while host.check_accounts().await.unwrap() > 0 {}

    // A status that is not known of is still that of an account not active.
    let paused = json!({ "seq": 1, "did": BOB, "active": false, "status": "paused" });
    world.services().relayed = vec![event("#account", paused)];
    answer(&world, BOB, Some(json!(500)));
    host.listen(&relay, SILENCE).await.unwrap();
    assert_eq!(to_be_asked(&world), (1, 2));
    assert_eq!(host.check_accounts().await.unwrap(), 1);
    assert_eq!((world.count(RECORDS), told(&world)), (2, "paused".into()));

    // An event that cannot be parsed may be about any account, so all are asked about and reading resumes after it.
    let mut events = vec![event("#account", json!({ "seq": 2, "did": 7 }))];
    events.extend((3..=PLACE_EVERY + 1).map(|seq| event("#commit", json!({ "seq": seq }))));
    world.services().relayed = events;
    host.listen(&relay, SILENCE).await.unwrap();
    assert_eq!(to_be_asked(&world), (2, 2));
    host.listen(&relay, SILENCE).await.unwrap();
    let cursors = world.services().relay_cursors.clone();
    let place = |seq: u32| Some(seq.to_string());
    assert_eq!(cursors, [None, place(0), place(1), place(PLACE_EVERY + 1)]);
}

/// Start checking the accounts that are due, and return once Bob's PDS has prepared its answer but not yet sent it.
async fn ask_until_answered(
    world: &World,
    host: &Arc<Host>,
) -> (Arc<Gate>, tokio::task::JoinHandle<usize>) {
    let gate = Arc::new(Gate::default());
    let state = world.pds.state.clone();
    let name = format!("status of {BOB}");
    state.write().unwrap().gates.insert(name, gate.clone());
    let host = host.clone();
    let asking = tokio::spawn(async move { host.check_accounts().await.unwrap() });
    gate.reached.notified().await;
    state.write().unwrap().gates.clear();
    (gate, asking)
}

#[tokio::test]
async fn an_answer_awaited_while_more_is_heard_of_the_account_is_not_taken() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    let relay = world.relay();
    host.listen(&relay, SILENCE).await.unwrap();
    while host.check_accounts().await.unwrap() > 0 {}

    // A relay says Bob is deleted and his PDS has no such account, but before that answer arrives the relay says he is active.
    delete_account(&world, BOB);
    hear(&world, &host).await;
    let (gate, asking) = ask_until_answered(&world, &host).await;
    restore_account(&world, BOB);
    hear(&world, &host).await;
    gate.opened.notify_one();
    assert_eq!(asking.await.unwrap(), 1);
    assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));
    assert_eq!(to_be_asked(&world), (1, 2));
    assert_eq!(host.check_accounts().await.unwrap(), 1);
    assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));
    assert_eq!(to_be_asked(&world), (0, 2));

    // The same when his identity changes meanwhile, because the PDS that was asked may no longer be his.
    delete_account(&world, BOB);
    hear(&world, &host).await;
    let (gate, asking) = ask_until_answered(&world, &host).await;
    let moved = json!({ "seq": 9, "did": BOB, "time": "2027-01-15T08:00:00.000Z" });
    world.services().relayed = vec![frame(&json!({ "op": 1, "t": "#identity" }), &moved)];
    host.listen(&relay, SILENCE).await.unwrap();
    answer(&world, BOB, None);
    gate.opened.notify_one();
    assert_eq!(asking.await.unwrap(), 1);
    assert_eq!((world.count(RECORDS), told(&world)), (1, String::new()));
    assert_eq!(to_be_asked(&world), (1, 2));
}

/// How many accounts are to be asked about now, and how many there are.
fn to_be_asked(world: &World) -> (i64, i64) {
    let count = |of: &str| world.count(&format!("SELECT COUNT(*) FROM accounts {of}"));
    (count("WHERE ask_at = 0"), count(""))
}

#[tokio::test]
async fn a_relay_not_heard_throughout_has_every_account_asked_about() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    world.post(BOB, 2, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    let relay = world.relay();
    assert_eq!(to_be_asked(&world), (0, 2));
    let inactive = json!({ "did": BOB, "active": false, "status": "deactivated" });
    let info = |name: &str| {
        let body = json!({ "name": name, "message": "of the relay" });
        frame(&json!({ "op": 1, "t": "#info" }), &body)
    };

    // Bob's account was deactivated before the relay was first heard.
    answer(&world, BOB, Some(inactive));
    host.listen(&relay, SILENCE).await.unwrap();
    assert_eq!(to_be_asked(&world), (2, 2));
    assert_eq!(host.check_accounts().await.unwrap(), 2);
    let asked = (to_be_asked(&world), told(&world));
    assert_eq!(asked, ((0, 2), "deactivated".into()));

    // Bob is back by the time the relay no longer has the events after the cursor, and its other messages are ignored.
    world.tell(ALICE, true, None);
    world.services().relayed = world.said().iter().map(account_frame).collect();
    host.listen(&relay, SILENCE).await.unwrap();
    while host.check_accounts().await.unwrap() > 0 {}
    answer(&world, BOB, None);
    world.services().relayed = vec![info("SomethingElse")];
    host.listen(&relay, SILENCE).await.unwrap();
    assert_eq!(to_be_asked(&world), (0, 2));
    world.services().relayed = vec![info("OutdatedCursor")];
    host.listen(&relay, SILENCE).await.unwrap();
    assert_eq!(to_be_asked(&world), (2, 2));
    while host.check_accounts().await.unwrap() > 0 {}
    assert_eq!((world.count(RECORDS), told(&world)), (2, "active".into()));
    let metrics = metrics(&host).await;
    // Twice it was heard with no cursor, and once it was behind the cursor.
    assert!(metrics.contains("daemon_relay_gaps_total 3"), "{metrics}");

    // The status a relay gave is kept through that when the account's PDS could not be asked.
    answer(&world, BOB, Some(json!(500)));
    world.tell(BOB, false, Some("deleted"));
    check_accounts(&world, &host).await;
    world.services().relayed = vec![info("OutdatedCursor")];
    host.listen(&relay, SILENCE).await.unwrap();
    answer(&world, BOB, Some(Value::Null));
    while host.check_accounts().await.unwrap() > 0 {}
    assert_eq!((world.count(RECORDS), told(&world)), (1, "deleted".into()));
}

#[tokio::test]
async fn a_relay_behind_the_cursor_is_heard_from_now_on() {
    let world = World::new().await;
    world.post(BOB, 1, "b", "text");
    let Served { host, .. } = serve(&world).await;
    catch_up(&host).await;
    let relay = world.relay();
    world.tell(BOB, true, None);
    world.services().relayed = world.said().iter().map(account_frame).collect();
    host.listen(&relay, SILENCE).await.unwrap();
    while host.check_accounts().await.unwrap() > 0 {}

    // Another refusal leaves the cursor as it is.
    for refused in ["ConsumerTooSlow", "FutureCursor"] {
        let refusal = json!({ "error": refused, "message": "of the relay" });
        world.services().relayed = vec![frame(&json!({ "op": -1 }), &refusal)];
        let error = host.listen(&relay, SILENCE).await.unwrap_err();
        assert!(error.to_string().contains(refused), "{error}");
        assert_eq!(to_be_asked(&world).0, 0);
    }
    host.listen(&relay, SILENCE).await.unwrap();
    let cursors = world.services().relay_cursors.clone();
    let known = Some("1".to_string());
    assert_eq!(cursors, [None, known.clone(), known, None]);
    // What it said in between was not heard.
    let (asked, all) = to_be_asked(&world);
    assert_eq!(asked, all);
}

#[tokio::test]
async fn an_account_whose_identity_changed_is_resolved_anew() {
    for is_told in [false, true] {
        let world = World::new().await;
        let Served { host, .. } = serve(&world).await;
        world.post(BOB, 1, "b", "text");
        catch_up(&host).await;

        // Bob moves. His former PDS keeps serving what it had.
        let former = world.pds.state.read().unwrap().repos[BOB].clone();
        let new_host = MockPds::start(BOB, ALICE, space(), world.clock.clone()).await;
        world.move_account(BOB, &new_host);
        if is_told {
            let identity = json!({ "seq": 3, "did": BOB, "time": "2027-01-15T08:00:00.000Z" });
            let told = frame(&json!({ "op": 1, "t": "#identity" }), &identity);
            world.services().relayed = vec![told];
            host.listen(&world.relay(), SILENCE).await.unwrap();
        }
        world.post(BOB, 2, "c", "text");
        let of_bob =
            |pds: &MockPds, repo| pds.state.write().unwrap().repos.insert(BOB.into(), repo);
        let moved = of_bob(&world.pds, former).unwrap();
        of_bob(&new_host, moved);
        world.advance(300);
        catch_up(&host).await;
        let held = if is_told { "b c" } else { "b" };
        assert_eq!(records(&world).0, held);
    }
}

#[tokio::test]
async fn a_relay_that_cannot_be_heard_is_an_error() {
    let world = World::new().await;
    let Served { host, .. } = serve(&world).await;
    // It ends the connection without a word, or sends nothing for too long.
    world.services().relay_ends = [RelayEnd::Drops, RelayEnd::Stays].into();
    for silence in [SILENCE, Duration::from_millis(50)] {
        host.listen(&world.relay(), silence).await.unwrap_err();
    }
    for nowhere in ["http://127.0.0.1:1", "relay://relay.test"] {
        let nowhere = Url::parse(nowhere).unwrap();
        host.listen(&nowhere, SILENCE).await.unwrap_err();
    }
}

#[tokio::test]
async fn a_relay_that_ends_is_heard_again() {
    let world = World::new().await;
    let Served { host, .. } = serve(&world).await;
    world.services().relay_ends = [RelayEnd::Drops].into();
    let stop = CancellationToken::new();
    let running = {
        let (host, stop) = (host.clone(), stop.clone());
        tokio::spawn(async move { host.run(stop).await })
    };
    let heard_thrice = async {
        while world.services().relay_cursors.len() < 3 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(30), heard_thrice);
    waited.await.unwrap();
    stop.cancel();
    running.await.unwrap();
}

#[tokio::test]
async fn a_daemon_without_a_relay_keeps_its_stream() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let served = serve(&world).await;
    served.stop.cancel();
    let mut config = world.config(&[]);
    config.relay_urls.clear();
    let host = Host::open(config, world.clock.clone()).await.unwrap();
    let stop = CancellationToken::new();
    let running = {
        let (host, stop) = (host.clone(), stop.clone());
        tokio::spawn(async move { host.run(stop).await })
    };
    let synced = async {
        while world.count(RECORDS) < 1 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(30), synced);
    waited.await.unwrap();
    stop.cancel();
    running.await.unwrap();
    assert_eq!(world.services().relay_cursors.len(), 0);
}

/// `RELAY_URL` is a relay of the network, whose account events are read for half a minute.
#[tokio::test]
#[ignore = "needs a relay of the network"]
async fn a_relay_of_the_network_is_heard() {
    let relay = Url::parse(&std::env::var("RELAY_URL").unwrap()).unwrap();
    let world = World::new().await;
    let Served { host, .. } = serve(&world).await;
    let listening = tokio::time::timeout(Duration::from_secs(30), host.listen(&relay, SILENCE));
    assert!(
        listening.await.is_err(),
        "it goes on for as long as it is heard"
    );
    let metrics = metrics(&host).await;
    for heard in [
        "daemon_relay_account_events_total{held=\"no\"} ",
        "daemon_relay_identity_events_total ",
        "daemon_relay_gaps_total 1",
    ] {
        assert!(metrics.contains(heard), "{heard} in {metrics}");
    }
    assert!(!metrics.contains("daemon_relay{value=\"seq\"} 0"));
    let cursor = "SELECT value FROM meta WHERE key LIKE 'relay:%'";
    assert!(world.count(cursor) > 0);
}

/// `JETSTREAM_READER` is a Jetstream Go client program that takes an address, a cursor and a count, and prints that many events as JSON lines.
#[tokio::test]
#[ignore = "needs a program built on the Go client of Jetstream"]
async fn the_go_client_of_jetstream_reads_the_stream() {
    let program = std::env::var("JETSTREAM_READER").unwrap();
    let world = World::new().await;
    let served = serve(&world).await;
    let start = |cursor: i64, count: usize| {
        let mut command = tokio::process::Command::new(&program);
        command.args([&served.address, &cursor.to_string(), &count.to_string()]);
        command.env("TOKEN", served.token(&world, SUBSCRIBE));
        command.stdout(std::process::Stdio::piped());
        command.kill_on_drop(true).spawn().unwrap()
    };
    let event = |line: Option<String>| serde_json::from_str::<Value>(&line.unwrap()).unwrap();
    let same = |got: &[Value], sent: &[Value]| {
        assert_eq!(got.len(), sent.len());
        for (got, sent) in got.iter().zip(sent) {
            assert_eq!(got["cursor"], sent["seq"]);
            assert_eq!(got["did"], sent["did"], "{got}");
            assert_eq!(got["space"], sent["space"], "{got}");
            let kind = got["kind"].as_str().unwrap();
            assert!(sent["$type"].as_str().unwrap().ends_with(kind));
            let body = if kind == "account" { &sent[kind] } else { sent };
            for (name, value) in got[kind].as_object().unwrap() {
                if body.get(name).is_some() {
                    assert_eq!(value, &body[name], "{name} of {got}");
                }
            }
            for name in [
                "operation",
                "collection",
                "rkey",
                "rev",
                "cid",
                "record",
                "cause",
            ] {
                assert_eq!(got[kind].get(name), sent.get(name), "{name} of {got}");
            }
        }
    };

    let mut kinds = std::collections::BTreeSet::new();
    for number in 0..STEPS {
        step(&world, &served.host, number).await;
        let sent = served.read_from(&world, "cursor=0").await;
        let mut reading = start(1, sent.len());
        let mut lines = BufReader::new(reading.stdout.take().unwrap()).lines();
        let mut got = Vec::new();
        for _ in &sent {
            got.push(event(lines.next_line().await.unwrap()));
        }
        assert!(reading.wait().await.unwrap().success());
        same(&got, &sent);
        kinds.extend(sent.iter().map(|message| {
            let of = message["account"]["status"].as_str();
            let of = of.or(message["operation"].as_str()).unwrap_or("active");
            of.to_string()
        }));
    }
    let all = [
        "active",
        "create",
        "delete",
        "deleted",
        "repoRemoved",
        "spaceDeleted",
        "update",
    ];
    assert_eq!(
        kinds.iter().collect::<Vec<_>>(),
        all.iter().collect::<Vec<_>>()
    );

    // The newest message first, then more as they come.
    let head = served.head(&world).await;
    let mut reading = start(head - 1, 4);
    let mut lines = BufReader::new(reading.stdout.take().unwrap()).lines();
    let mut got = vec![event(lines.next_line().await.unwrap())];
    for number in 40..43 {
        world.post(ALICE, number, &format!("live{number}"), "text");
        world.advance(300);
        served.host.sync_due().await.unwrap();
        got.push(event(lines.next_line().await.unwrap()));
    }
    assert!(reading.wait().await.unwrap().success());
    let sent = served.read_from(&world, &format!("cursor={head}")).await;
    same(&got, &sent);
}

/// Needs `WINTERMUTE`, the path of the wintermute binary, and `DATABASE_URL`, a Postgres with an appview's tables that nothing else writes space records to.
#[tokio::test]
#[ignore = "needs wintermute and a Postgres with the tables of an appview"]
async fn wintermute_stores_what_the_stream_says() {
    let program = std::env::var("WINTERMUTE").unwrap();
    let database = std::env::var("DATABASE_URL").unwrap();
    let world = World::new().await;
    // wintermute signs its tokens with the real time, so the test clock moves to it.
    world.advance(chrono::Utc::now().timestamp() - world.clock.now().timestamp());
    let served = serve(&world).await;
    let (client, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    // Deletes what wintermute stored for the space, and its cursor.
    let forget = || async {
        let space = space().space_ref();
        for table in ["space_post", "space_like", "space_record"] {
            let clear = format!("DELETE FROM {table} WHERE \"spaceUri\" = $1");
            client.execute(&clear, &[&space]).await.unwrap();
        }
        let cursor = "DO $$ BEGIN IF to_regclass('wintermute.space_source') IS NOT NULL THEN
              DELETE FROM wintermute.space_source WHERE source = 'did:web:daemon.test';
            END IF; END $$";
        client.batch_execute(cursor).await.unwrap();
    };
    forget().await;
    let free = || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    // Starts wintermute and waits until it reads the stream.
    let start = || async {
        let directory = tempfile::tempdir().unwrap();
        let metrics = free();
        let mut command = tokio::process::Command::new(&program);
        command
            .current_dir(directory.path())
            .env("RELAY_HOSTS", format!("ws://127.0.0.1:{}", free()))
            .env("LABELER_HOSTS", "")
            .env("METRICS_PORT", metrics.to_string())
            .env("DATABASE_URL", &database)
            .env("SPACE_STREAM_URLS", format!("http://{}", served.address))
            .env("SPACE_STREAM_DIDS", DAEMON)
            .env("SERVICE_DID", INDEXER)
            .env("SERVICE_SIGNING_KEY", "0a".repeat(32))
            .env("RUST_LOG", "warn")
            .kill_on_drop(true);
        let wintermute = command.spawn().unwrap();
        let reading = "ingester_websocket_connections{type=\"spaces\"} 1";
        let metrics = format!("http://127.0.0.1:{metrics}/metrics");
        let mut is_reading = false;
        for _ in 0..600 {
            // wintermute signs its tokens with the real time, so the test clock follows it until wintermute reads.
            world.advance(chrono::Utc::now().timestamp() - world.clock.now().timestamp());
            let said = match reqwest::get(&metrics).await {
                Ok(answer) => answer.text().await.unwrap_or_default(),
                Err(_) => String::new(),
            };
            is_reading = said.contains(reading);
            if is_reading {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(is_reading, "wintermute does not read the stream");
        (wintermute, directory)
    };
    // Tells wintermute to stop and waits until it has.
    let stop = |mut wintermute: tokio::process::Child| async move {
        let pid = wintermute.id().unwrap().to_string();
        let told = tokio::process::Command::new("kill")
            .args(["-TERM", &pid])
            .status();
        assert!(told.await.unwrap().success());
        let stopped = tokio::time::timeout(Duration::from_secs(60), wintermute.wait());
        assert!(stopped.await.unwrap().unwrap().success());
    };
    // The records, posts and likes wintermute has stored once its cursor reaches `head`.
    let stored = |head: i64| {
        let client = &client;
        async move {
            let mut cursor = None;
            for _ in 0..300 {
                let row = client
                    .query_opt(
                        "SELECT cursor FROM wintermute.space_source WHERE source = $1",
                        &[&DAEMON],
                    )
                    .await;
                cursor = row.ok().flatten().map(|row| row.get::<_, i64>(0));
                if cursor == Some(head) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(cursor, Some(head), "wintermute's cursor");
            let uris = |table: &'static str| async move {
                let read = format!(
                    "SELECT t.uri FROM {table} t JOIN space_record r ON r.uri = t.uri
                     WHERE r.source = $1 ORDER BY 1"
                );
                let rows = client.query(&read, &[&DAEMON]).await.unwrap();
                rows.iter().map(|row| row.get(0)).collect::<Vec<String>>()
            };
            let records = client
                .query(
                    "SELECT \"spaceUri\", did, collection, rkey, cid, json FROM space_record
                     WHERE source = $1 ORDER BY 1, 2, 3, 4",
                    &[&DAEMON],
                )
                .await
                .unwrap();
            let records: Vec<(String, String, String, String, String, Value)> = records
                .iter()
                .map(|row| {
                    let json: String = row.get(5);
                    let json = serde_json::from_str(&json).unwrap();
                    (
                        row.get(0),
                        row.get(1),
                        row.get(2),
                        row.get(3),
                        row.get(4),
                        json,
                    )
                })
                .collect();
            (records, uris("space_post").await, uris("space_like").await)
        }
    };
    // The records the daemon holds, each with the value its stream last sent.
    let expected = |sent: &[Value]| {
        let database = world.database();
        let mut rows = database
            .prepare(
                "SELECT s.space, r.repo, r.collection, r.rkey, r.cid FROM records r
                 JOIN spaces s ON s.id = r.space_id ORDER BY 1, 2, 3, 4",
            )
            .unwrap();
        let rows = rows.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        });
        let rows: Vec<(String, String, String, String, String)> =
            rows.unwrap().collect::<Result<_, _>>().unwrap();
        let records: Vec<_> = rows
            .into_iter()
            .map(|(space, did, collection, rkey, cid)| {
                let said = sent.iter().rev().find(|message| {
                    message["did"] == did.as_str()
                        && message["collection"] == collection.as_str()
                        && message["rkey"] == rkey.as_str()
                });
                let said = said.unwrap();
                assert_eq!(said["cid"], cid.as_str());
                let record = said["record"].clone();
                (space, did, collection, rkey, cid, record)
            })
            .collect();
        // In an audience space, wintermute stores a top-level post only from the owner.
        let posts: Vec<String> = records
            .iter()
            .filter(|record| record.2 == POST)
            .filter(|record| record.1 == ALICE || !record.5["reply"].is_null())
            .map(|(space, did, collection, rkey, ..)| format!("{space}/{did}/{collection}/{rkey}"))
            .collect();
        let records = records
            .into_iter()
            .filter(|(space, did, collection, rkey, ..)| {
                collection != POST || posts.contains(&format!("{space}/{did}/{collection}/{rkey}"))
            })
            .collect::<Vec<_>>();
        let likes: Vec<String> = records
            .iter()
            .filter(|record| record.2 == LIKE)
            .map(|(space, did, collection, rkey, ..)| format!("{space}/{did}/{collection}/{rkey}"))
            .collect();
        (records, posts, likes)
    };

    // Each step moves the test clock, so wintermute reads the stream before the first step.
    let (wintermute, _directory) = start().await;
    let (mut most, mut liked) = (0, 0);
    for number in 0..STEPS {
        step(&world, &served.host, number).await;
        if number == 0 {
            let first = format!("{}/{ALICE}/{POST}/a", space().space_ref());
            let first = json!({ "uri": first, "cid": "bafyreigyl4i7crxguij74yuunwley4vbhxdtakpaamsmbkr6c4eaxpcirm" });
            let answer = json!({
                "$type": POST, "text": "answer", "createdAt": "2026-12-16T00:00:00.000Z",
                "reply": { "root": first, "parent": first },
            });
            let like =
                json!({ "$type": LIKE, "subject": first, "createdAt": "2026-12-16T00:00:00.000Z" });
            world.write(BOB, 14, |repo, rev| {
                repo.put_record(rev, POST, "answer", &answer)
            });
            world.write(BOB, 15, |repo, rev| repo.put_record(rev, LIKE, "l", &like));
            world.advance(300);
            catch_up(&served.host).await;
        }
        let sent = served.read_from(&world, "cursor=0").await;
        let head = served.head(&world).await;
        let held = stored(head).await;
        eprintln!(
            "after step {number}: {} records, {} posts",
            held.0.len(),
            held.1.len()
        );
        assert_eq!(held, expected(&sent), "after step {number}");
        assert_eq!(held.0.is_empty(), number == 8, "after step {number}");
        most = most.max(held.0.len());
        liked += held.2.len();
    }
    assert_eq!(most, 5);
    assert!(liked > 0, "no step had a like stored");

    // After a restart, wintermute resumes from its saved cursor.
    stop(wintermute).await;
    world.post(ALICE, 40, "late", "text");
    world.advance(300);
    catch_up(&served.host).await;
    let (wintermute, _directory) = start().await;
    let sent = served.read_from(&world, "cursor=0").await;
    let held = stored(served.head(&world).await).await;
    assert_eq!(held, expected(&sent));
    assert_eq!(held.0.len(), 6);

    // With its rows and cursor deleted, wintermute rebuilds the same state from the start of the stream.
    stop(wintermute).await;
    forget().await;
    let (_wintermute, _directory) = start().await;
    assert_eq!(stored(served.head(&world).await).await, held);
}
