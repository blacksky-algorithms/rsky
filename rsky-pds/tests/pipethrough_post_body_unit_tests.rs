//! A unit test of `pipethrough_procedure_post` for blacksky-algorithms/rsky#372.
//!
//! The function's body argument is a `rocket::Data<'_>`, and Rocket's only
//! constructors for it (`Data::from`, `Data::local`) are `pub(crate)` — so the
//! body cannot be synthesised from outside Rocket. The function is isolated
//! here instead by mounting it under a single throwaway route: no account
//! database, no session, no auth verifier, no `build_rocket`. The only state
//! managed is the three values `ProxyRequest` reads.
//!
//! Each test calls the function directly and asserts on what reached the
//! upstream. They fail today.

use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use rocket::{Data, State};
use rsky_identity::types::IdentityResolverOpts;
use rsky_identity::IdResolver;
use rsky_pds::actor_store::ActorStore;
use rsky_pds::apis::ApiError;
use rsky_pds::background::BackgroundQueue;
use rsky_pds::config::{env_to_cfg, ActorStoreConfig, ServerConfig};
use rsky_pds::lifecycle::LifecycleStore;
use rsky_pds::pipethrough::{pipethrough_procedure_post, ProxyRequest};
use rsky_pds::SharedIdResolver;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Once;
use tokio::sync::RwLock;

static UPSTREAM: Once = Once::new();

/// Echoes the request back as JSON: `content-type` and the body as hex, so
/// bytes that are not valid UTF-8 survive the round trip.
fn start_mock_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut raw: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            let head_end = loop {
                if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break raw.len();
                }
                raw.extend_from_slice(&buf[..n]);
            };
            let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
            let header = |name: &str| -> Option<String> {
                head.lines().skip(1).find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.trim()
                        .eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_string())
                })
            };
            let want: usize = header("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body: Vec<u8> = raw[head_end..].to_vec();
            while body.len() < want {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            let echo = serde_json::json!({
                "contentType": header("content-type"),
                "bodyHex": body.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            })
            .to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{echo}",
                echo.len()
            );
        }
    });
    port
}

fn configure() {
    UPSTREAM.call_once(|| {
        let port = start_mock_upstream();
        // lets the outbound safe-client reach a plain-http loopback address
        std::env::set_var("PDS_DEV_MODE", "true");
        std::env::set_var("PDS_BSKY_APP_VIEW_URL", format!("http://127.0.0.1:{port}"));
        std::env::set_var("PDS_BSKY_APP_VIEW_DID", "did:web:upstream.invalid");
    });
}

/// The one route under test. It does nothing but hand the `Data` Rocket built
/// to the function, with no requester, and report what came back: the body the
/// upstream echoed, or the `ApiError` variant the function failed with.
#[rocket::post("/xrpc/<_nsid>", data = "<body>")]
async fn probe(
    _nsid: &str,
    body: Data<'_>,
    cfg: &State<ServerConfig>,
    id_resolver: &State<SharedIdResolver>,
    actor_store: &State<ActorStore>,
) -> String {
    let req = ProxyRequest {
        headers: std::collections::BTreeMap::new(),
        query: None,
        path: "/xrpc/xyz.example.ping".to_string(),
        method: rocket::http::Method::Post,
        id_resolver,
        cfg,
        actor_store,
    };
    match pipethrough_procedure_post(&req, None, Some(body)).await {
        Ok(res) => String::from_utf8_lossy(&res.buffer).to_string(),
        Err(error) => format!("ERROR {error:?}"),
    }
}

async fn client() -> (tempfile::TempDir, Client) {
    configure();
    let dir = tempfile::tempdir().expect("temp dir");
    let cfg = env_to_cfg();
    let lifecycle = LifecycleStore::open(dir.path().join("lifecycle.sqlite"))
        .await
        .expect("lifecycle store");
    let actor_store = ActorStore::new(
        &ActorStoreConfig {
            directory: dir.path().join("actors").to_string_lossy().to_string(),
            cache_size: 1,
        },
        BackgroundQueue::new(1),
        lifecycle,
    );
    let id_resolver = SharedIdResolver {
        id_resolver: RwLock::new(IdResolver::new(IdentityResolverOpts {
            timeout: None,
            plc_url: None,
            did_cache: None,
            backup_nameservers: None,
        })),
    };
    let rocket = rocket::build()
        .manage(cfg)
        .manage(id_resolver)
        .manage(actor_store)
        .mount("/", rocket::routes![probe]);
    let client = Client::untracked(rocket).await.expect("rocket client");
    (dir, client)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A lexicon `procedure` may declare no `input`, so a bodyless POST is valid.
#[tokio::test]
async fn an_empty_body_is_forwarded_as_an_empty_body() {
    let (_dir, client) = client().await;
    let response = client.post("/xrpc/xyz.example.ping").dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    let echo = response.into_string().await.unwrap();
    assert!(
        echo.contains(r#""bodyHex":"""#),
        "upstream did not receive an empty body: {echo}"
    );
}

/// `input.encoding` may be any MIME type; image bytes are not valid UTF-8.
#[tokio::test]
async fn a_binary_body_is_forwarded_byte_for_byte() {
    let (_dir, client) = client().await;
    let image: Vec<u8> = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46];
    let response = client
        .post("/xrpc/xyz.example.ping")
        .header(ContentType::JPEG)
        .body(image.clone())
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo = response.into_string().await.unwrap();
    assert!(
        echo.contains(&format!(r#""bodyHex":"{}""#, hex(&image))),
        "upstream did not receive the image bytes: {echo}"
    );
}

/// Valid UTF-8 that is not JSON is equally valid input.
#[tokio::test]
async fn a_text_body_is_forwarded_unparsed() {
    let (_dir, client) = client().await;
    let response = client
        .post("/xrpc/xyz.example.ping")
        .header(ContentType::Plain)
        .body("hello world")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo = response.into_string().await.unwrap();
    assert!(
        echo.contains(&format!(r#""bodyHex":"{}""#, hex(b"hello world"))),
        "upstream did not receive the text body: {echo}"
    );
}

/// The control: JSON already works. Here so a failure above cannot be read as
/// the harness itself being broken.
#[tokio::test]
async fn a_json_body_is_forwarded() {
    let (_dir, client) = client().await;
    let body = r#"{"hello":"world"}"#;
    let response = client
        .post("/xrpc/xyz.example.ping")
        .header(ContentType::JSON)
        .body(body)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo = response.into_string().await.unwrap();
    assert!(
        echo.contains(&format!(r#""bodyHex":"{}""#, hex(body.as_bytes()))),
        "upstream did not receive the json body: {echo}"
    );
}

/// The failure the issue reports, pinned at the function's own boundary: an
/// empty body must not be an `ApiError::RuntimeError`.
#[tokio::test]
async fn an_empty_body_is_not_an_internal_error() {
    let (_dir, client) = client().await;
    let response = client.post("/xrpc/xyz.example.ping").dispatch().await;
    let echo = response.into_string().await.unwrap();
    assert!(
        !echo.contains(&format!("ERROR {:?}", ApiError::RuntimeError)),
        "bodyless POST failed with RuntimeError: {echo}"
    );
}

/// A body past the proxy's limit is refused outright. `into_bytes` caps
/// instead of failing, so without the completeness check the upstream would
/// receive a truncated body and never know.
#[tokio::test]
async fn a_body_over_the_limit_is_refused() {
    let (_dir, client) = client().await;
    let too_big = vec![b'a'; 50 * 1000 * 1000 + 1];
    let response = client
        .post("/xrpc/xyz.example.ping")
        .header(ContentType::Plain)
        .body(too_big)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let echo = response.into_string().await.unwrap();
    assert_eq!(echo, format!("ERROR {:?}", ApiError::PayloadTooLarge));
}
