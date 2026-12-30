use http_auth_basic::Credentials;
pub mod oauth;

use rocket::http::{ContentType, Header};
use rocket::local::asynchronous::Client;
use rocket::serde::json::json;
use rsky_common::env::env_str;
use rsky_lexicon::com::atproto::server::CreateInviteCodeOutput;
use rsky_pds::config::{ServerConfig, ServiceDbConfig};
use rsky_pds::{build_rocket, RocketConfig};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Mutex, Once};
use tempfile::TempDir;

static INIT_ENV: Once = Once::new();

/// The `atproto` verification method the mock directory serves from
/// `/{did}/data`. Tests that exercise DID-document validation set it.
static PUBLISHED_SIGNING_KEY: Mutex<Option<String>> = Mutex::new(None);

#[allow(dead_code)] // only the signing-key test binary drives this
pub fn set_published_signing_key(signing_key: Option<String>) {
    *PUBLISHED_SIGNING_KEY.lock().unwrap() = signing_key;
}

/// The `#atproto` verification method of one did's document, when a test sets
/// one; otherwise it is [`PUBLISHED_SIGNING_KEY`]'s.
static SIGNING_KEYS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

#[allow(dead_code)] // only the space test binary drives this
pub fn set_signing_key_of(did: &str, signing_key: String) {
    let mut keys = SIGNING_KEYS.lock().unwrap();
    keys.retain(|(d, _)| d != did);
    keys.push((did.to_string(), signing_key));
}

/// The `atproto_kem` verification method the mock directory serves from
/// `/{did}/data`, when a test sets one.
static PUBLISHED_KEM_KEY: Mutex<Option<String>> = Mutex::new(None);

#[allow(dead_code)] // only the activation test binary drives this
pub fn set_published_kem_key(kem_key: Option<String>) {
    *PUBLISHED_KEM_KEY.lock().unwrap() = kem_key;
}

/// The `#atproto_pds` endpoint the mock directory names for a did, when a
/// test sets one (an empty one names no service at all); otherwise every
/// document names the mock itself, as another host would be.
static PDS_ENDPOINTS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

#[allow(dead_code)] // only the space test binary drives this
pub fn set_pds_endpoint(did: &str, endpoint: &str) {
    let mut endpoints = PDS_ENDPOINTS.lock().unwrap();
    endpoints.retain(|(d, _)| d != did);
    endpoints.push((did.to_string(), endpoint.to_string()));
}

/// The `#atproto_space_host` endpoints the mock directory names beside the
/// `#atproto_pds`, when a test sets one.
static SPACE_HOSTS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

#[allow(dead_code)] // only the write-notice test binary drives this
pub fn set_space_host(did: &str, endpoint: &str) {
    let host = (did.to_string(), endpoint.to_string());
    SPACE_HOSTS.lock().unwrap().push(host);
}

/// Serves DID documents for any did requested, claiming the handle of the
/// account created by `create_account`. Keeps DID resolution hermetic.
fn start_mock_plc_directory() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock plc directory");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let did = path
                .trim_start_matches('/')
                .replace("%3A", ":")
                .replace("%3a", ":");
            let domain = std::env::var("PDS_SERVICE_HANDLE_DOMAINS")
                .unwrap_or(".rsky.com".to_string())
                .split(',')
                .next()
                .unwrap()
                .to_string();
            // Every doc claims a PDS service endpoint pointing back at this
            // mock, which answers 200 to any request. This lets best-effort
            // notification fan-out resolve and deliver hermetically.
            // `/{did}/data` is the PLC document-data shape an account's own
            // DID document is validated against.
            let body = if let Some(did) = did.strip_suffix("/log/last") {
                // The last operation of any did, in the shape the PLC client
                // builds the next one from; a POST of that next one lands in
                // the branch below and is acknowledged.
                let hostname =
                    std::env::var("PDS_HOSTNAME").unwrap_or_else(|_| "localhost".to_string());
                let rotation_key = rsky_crypto::utils::encode_did_key(
                    &rsky_pds::apis::com::atproto::server::PDS_PLC_ROTATION_KEYPAIR.public_key(),
                );
                let signing_key = PUBLISHED_SIGNING_KEY
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| rotation_key.clone());
                format!(
                    "{{\"type\":\"plc_operation\",\"rotationKeys\":[\"{rotation_key}\"],\
                     \"verificationMethods\":{{\"atproto\":\"{signing_key}\"}},\
                     \"alsoKnownAs\":[\"at://foo{domain}\"],\
                     \"services\":{{\"atproto_pds\":{{\"type\":\"AtprotoPersonalDataServer\",\
                     \"endpoint\":\"https://{hostname}\"}}}},\"prev\":null,\
                     \"sig\":\"c2ln\"}}"
                )
                .replace("{did}", did)
            } else if req.starts_with("POST ") {
                "{}".to_string()
            } else if let Some(did) = did.strip_suffix("/log/audit") {
                let hostname =
                    std::env::var("PDS_HOSTNAME").unwrap_or_else(|_| "localhost".to_string());
                format!(
                    "[{{\"did\":\"{did}\",\"cid\":\"op0\",\"nullified\":false,\
                     \"createdAt\":\"2026-01-01T00:00:00.000Z\",\"operation\":{{\
                     \"type\":\"plc_operation\",\"services\":{{\"atproto_pds\":{{\
                     \"type\":\"AtprotoPersonalDataServer\",\"endpoint\":\"https://{hostname}\"}}}}}}}}]"
                )
            } else if let Some(did) = did.strip_suffix("/data") {
                let hostname =
                    std::env::var("PDS_HOSTNAME").unwrap_or_else(|_| "localhost".to_string());
                let rotation_key = rsky_crypto::utils::encode_did_key(
                    &rsky_pds::apis::com::atproto::server::PDS_PLC_ROTATION_KEYPAIR.public_key(),
                );
                let signing_key = PUBLISHED_SIGNING_KEY
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_default();
                let kem_key = PUBLISHED_KEM_KEY
                    .lock()
                    .unwrap()
                    .as_deref()
                    .map(|key| format!(",\"atproto_kem\":\"{key}\""))
                    .unwrap_or_default();
                format!(
                    "{{\"did\":\"{did}\",\"rotationKeys\":[\"{rotation_key}\"],\
                     \"verificationMethods\":{{\"atproto\":\"{signing_key}\"{kem_key}}},\
                     \"alsoKnownAs\":[\"at://foo{domain}\"],\
                     \"services\":{{\"atproto_pds\":{{\"type\":\"AtprotoPersonalDataServer\",\
                     \"endpoint\":\"https://{hostname}\"}}}}}}"
                )
            } else {
                // The published key, when set, is also the document's
                // `#atproto` verification method so service tokens the
                // account signs verify against it.
                let own_key = SIGNING_KEYS
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(d, _)| *d == did)
                    .map(|(_, key)| key.clone());
                let verification_methods = own_key
                    .or_else(|| PUBLISHED_SIGNING_KEY.lock().unwrap().clone())
                    .as_deref()
                    .and_then(|key| key.strip_prefix("did:key:"))
                    .map(|multibase| {
                        format!(
                            "{{\"id\":\"{did}#atproto\",\"type\":\"Multikey\",\
                             \"controller\":\"{did}\",\"publicKeyMultibase\":\"{multibase}\"}}"
                        )
                    })
                    .unwrap_or_default();
                let endpoint = PDS_ENDPOINTS
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(d, _)| *d == did)
                    .map(|(_, endpoint)| endpoint.clone())
                    .unwrap_or_else(|| format!("http://127.0.0.1:{port}"));
                let service = if endpoint.is_empty() {
                    String::new()
                } else {
                    format!(
                        "{{\"id\":\"#atproto_pds\",\"type\":\"AtprotoPersonalDataServer\",\
                         \"serviceEndpoint\":\"{endpoint}\"}}"
                    )
                };
                let space_host = SPACE_HOSTS
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(d, _)| *d == did)
                    .map(|(_, endpoint)| {
                        format!(
                            ",{{\"id\":\"#atproto_space_host\",\"type\":\"AtprotoSpaceHost\",\
                             \"serviceEndpoint\":\"{endpoint}\"}}"
                        )
                    })
                    .unwrap_or_default();
                format!(
                    "{{\"id\":\"{did}\",\"alsoKnownAs\":[\"at://foo{domain}\"],\
                     \"verificationMethod\":[{verification_methods}],\
                     \"service\":[{service}{space_host}]}}"
                )
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    port
}

/// Provides the environment the server expects when the caller (e.g. a
/// local `cargo test` run) hasn't configured it. CI sets its own values.
fn init_env() {
    INIT_ENV.call_once(|| {
        let defaults = [
            ("PDS_HOSTNAME", "rsky.com"),
            ("PDS_SERVICE_DID", "did:web:localho.st"),
            ("PDS_SERVICE_HANDLE_DOMAINS", ".rsky.com"),
            ("PDS_ADMIN_PASS", "3ed1c7b568d3328c44430add531a099f"),
            // no mail transport: messages are logged, never sent
            ("PDS_MAILGUN_API_KEY", ""),
            // pin the proxy targets so a developer's .env cannot leak real
            // services into the tests; localhost is rejected by is_safe_url
            ("PDS_MOD_SERVICE_URL", "http://localhost:1"),
            ("PDS_MOD_SERVICE_DID", "did:web:mod.invalid"),
            ("PDS_REPORT_SERVICE_URL", "http://localhost:1"),
            ("PDS_REPORT_SERVICE_DID", "did:web:report.invalid"),
            (
                "PDS_JWT_KEY_K256_PRIVATE_KEY_HEX",
                "9d5907143471e8f0e8df0f8b9512a8c5377878ee767f18fcf961055ecfc071cd",
            ),
            (
                "PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX",
                "fb478b39dd2ddf84bef135dd60f90381903eefadbb9df4b18a2b9b174ae72582",
            ),
            (
                "PDS_REPO_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
                "71cfcf4882a6cff494c3d0affadd3858eb3a5838e7b5e15170e696a590a4fa01",
            ),
        ];
        for (key, value) in defaults {
            if std::env::var(key).is_err() {
                std::env::set_var(key, value);
            }
        }
        // tests never send mail, whatever the caller's environment (CI carries
        // real Mailgun secrets): messages are logged, never sent
        for key in [
            "PDS_MAILGUN_API_KEY",
            "PDS_MAILGUN_DOMAIN",
            "PDS_EMAIL_SMTP_URL",
        ] {
            std::env::set_var(key, "");
        }
        if std::env::var("PDS_BLOBSTORE_DISK_LOCATION").is_err()
            && std::env::var("PDS_BLOBSTORE_S3_BUCKET").is_err()
        {
            let blob_dir =
                std::env::temp_dir().join(format!("rsky-pds-test-blobs-{}", std::process::id()));
            std::fs::create_dir_all(&blob_dir).expect("create test blobstore dir");
            std::env::set_var("PDS_BLOBSTORE_DISK_LOCATION", &blob_dir);
        }
        if std::env::var("PDS_DID_PLC_URL").is_err() {
            let port = start_mock_plc_directory();
            std::env::set_var("PDS_DID_PLC_URL", format!("http://127.0.0.1:{port}"));
        }
        if std::env::var("PDS_BSKY_APP_VIEW_URL").is_err() {
            let port = start_mock_plc_directory();
            std::env::set_var("PDS_BSKY_APP_VIEW_URL", format!("http://127.0.0.1:{port}"));
            std::env::set_var("PDS_BSKY_APP_VIEW_DID", "did:web:appview.invalid");
        }
    });
}

/// Creates and activates an account for `did`, named `prefix` on this host,
/// and signs it in. Returns its access token.
#[allow(dead_code)] // only the space test binaries drive this
pub async fn create_active_account(client: &Client, did: &str, prefix: &str) -> String {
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
        .body(json!({"useCount": 1}).to_string())
        .dispatch()
        .await
        .into_json::<serde_json::Value>()
        .await
        .unwrap()["code"]
        .as_str()
        .unwrap()
        .to_string();
    let response = client
        .post("/xrpc/com.atproto.server.createAccount")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(
            json!({
                "did": did,
                "email": format!("{prefix}@example.com"),
                "handle": format!("{prefix}{domain}"),
                "password": "password",
                "inviteCode": invite
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(
        response.status(),
        rocket::http::Status::Ok,
        "createAccount for {did}"
    );
    client
        .rocket()
        .state::<rsky_pds::account_manager::AccountManager>()
        .unwrap()
        .activate_account(did)
        .await
        .unwrap();
    let response = client
        .post("/xrpc/com.atproto.server.createSession")
        .header(ContentType::JSON)
        .body(
            json!({
                "identifier": format!("{prefix}{domain}"),
                "password": "password",
            })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(
        response.status(),
        rocket::http::Status::Ok,
        "createSession for {did}"
    );
    let body: serde_json::Value = response.into_json().await.unwrap();
    body["accessJwt"].as_str().unwrap().to_string()
}

/**
    Fetch PDS_ADMIN_PASS to be used for creating initial accounts
*/
pub fn get_admin_token() -> String {
    let credentials = Credentials::new("admin", env_str("PDS_ADMIN_PASS").unwrap().as_str());
    credentials.as_http_header()
}

/**
    Start a client for the rsky-pds rocket instance backed by sqlite
    databases under a fresh temporary directory
*/
#[allow(dead_code)] // the compatibility binary boots over the fixture instead
pub async fn get_client() -> (TempDir, Client) {
    let dir = tempfile::tempdir().expect("Valid temporary directory");
    let client = get_client_in(dir.path()).await;
    (dir, client)
}

/// Boots a PDS over an existing data directory, as a restart would.
#[allow(dead_code)]
pub async fn get_client_in(dir: &std::path::Path) -> Client {
    Client::untracked(build_rocket(Some(rocket_config(dir))).await)
        .await
        .expect("Valid Rocket instance")
}

/// Serves a PDS over an existing data directory on a real loopback socket,
/// for requests the local client cannot make (a body cut short mid-upload).
/// Returns the port once the server accepts connections; the server runs
/// until the test's runtime shuts down.
#[allow(dead_code)]
pub async fn serve_in(dir: &std::path::Path) -> u16 {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    serve_in_on(dir, port).await
}

/// Serves on a port the caller already chose.
///
/// A client that builds its own DPoP proofs needs the PDS to be reachable at
/// the URL it signs over: rsky checks a proof's `htu` against
/// `public_url + path`, and `public_url` is `http://localhost:{PDS_PORT}`
/// when `PDS_HOSTNAME` is `localhost`. Such a test picks the port first, sets
/// both variables before `init_env`'s `call_once`, and serves here.
#[allow(dead_code)] // only the crates-client binary drives this
pub async fn serve_in_on(dir: &std::path::Path, port: u16) -> u16 {
    let rocket = build_rocket(Some(rocket_config(dir))).await;
    let figment = rocket
        .figment()
        .clone()
        .merge(("port", port))
        .merge(("address", "127.0.0.1"))
        .merge(("shutdown.ctrlc", false))
        .merge(("shutdown.signals", Vec::<String>::new()));
    let rocket = rocket.configure(figment);
    rocket::tokio::spawn(async move {
        let _ = rocket.launch().await;
    });
    for _ in 0..200 {
        if rocket::tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return port;
        }
        rocket::tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("the PDS never started listening on port {port}");
}

fn rocket_config(dir: &std::path::Path) -> RocketConfig {
    init_env();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    RocketConfig {
        service_db: Some(ServiceDbConfig {
            account_db_location: path("account.sqlite"),
            sequencer_db_location: path("sequencer.sqlite"),
            did_cache_db_location: path("did_cache.sqlite"),
            lifecycle_db_location: path("rsky/lifecycle.sqlite"),
            lock_dir: path("rsky/locks"),
            blob_attempts_db_location: path("rsky/blob-attempts.sqlite"),
            blob_generations_db_location: path("rsky/blob-generations.sqlite"),
            repair_db_location: path("rsky/repair.sqlite"),
            blob_scans_db_location: path("rsky/blob-scans.sqlite"),
        }),
        actor_store_directory: Some(path("actors")),
    }
}

/**
    Creates a mock account for testing purposes
*/
#[allow(dead_code)] // not every test binary drives the account flow
pub async fn create_account(client: &Client) -> (String, String) {
    let domain = client
        .rocket()
        .state::<ServerConfig>()
        .unwrap()
        .identity
        .service_handle_domains
        .first()
        .unwrap();
    let input = json!({
        "useCount": 1
    });

    let response = client
        .post("/xrpc/com.atproto.server.createInviteCode")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(input.to_string())
        .dispatch()
        .await;
    let invite_code = response
        .into_json::<CreateInviteCodeOutput>()
        .await
        .unwrap()
        .code;

    let account_input = json!({
        "did": "did:plc:khvyd3oiw46vif5gm7hijslk",
        "email": "foo@example.com",
        "handle": format!("foo{domain}"),
        "password": "password",
        "inviteCode": invite_code
    });

    client
        .post("/xrpc/com.atproto.server.createAccount")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", get_admin_token()))
        .body(account_input.to_string())
        .dispatch()
        .await;

    ("foo@example.com".to_string(), "password".to_string())
}

/// A private copy of the reference-PDS fixture under `tests/fixtures`,
/// together with its manifest. `PDS_COMPAT_DATA_DIR` points at a freshly
/// built fixture instead of the checked-in one.
#[allow(dead_code)] // only the compatibility test binary drives this
pub struct Fixture {
    pub dir: std::path::PathBuf,
    pub source: std::path::PathBuf,
    pub manifest: serde_json::Value,
}

#[allow(dead_code)]
impl Fixture {
    pub fn account(&self, name: &str) -> &serde_json::Value {
        &self.manifest["accounts"][name]
    }

    pub fn did(&self, name: &str) -> String {
        self.account(name)["did"].as_str().unwrap().to_owned()
    }

    pub fn token(&self, name: &str) -> String {
        self.manifest["tokens"][name].as_str().unwrap().to_owned()
    }

    pub fn secret(&self, name: &str) -> String {
        self.manifest["secrets"][name].as_str().unwrap().to_owned()
    }

    /// An OAuth session the reference PDS issued, as recorded by the builder.
    pub fn oauth(&self, name: &str) -> serde_json::Value {
        serde_json::from_slice(
            &std::fs::read(self.source.join("oauth").join(format!("{name}.json"))).unwrap(),
        )
        .unwrap()
    }

    pub fn expected(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.source.join("expected").join(name)).expect("expected fixture output")
    }

    pub fn expected_json(&self, name: &str) -> serde_json::Value {
        serde_json::from_slice(&self.expected(name)).expect("expected fixture json")
    }

    pub fn expected_status(&self, name: &str) -> u16 {
        self.manifest["expected_status"][name]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    pub fn did_key(&self, name: &str) -> String {
        let doc: serde_json::Value = serde_json::from_slice(
            &std::fs::read(
                self.source
                    .join("plc")
                    .join(format!("{}.json", self.did(name))),
            )
            .unwrap(),
        )
        .unwrap();
        format!(
            "did:key:{}",
            doc["verificationMethod"][0]["publicKeyMultibase"]
                .as_str()
                .unwrap()
        )
    }

    pub fn data(&self, relative: &str) -> std::path::PathBuf {
        self.dir.join("data").join(relative)
    }

    /// `(seq, eventType, event)` rows of the reference sequencer for `did`.
    pub fn reference_events(&self, did: &str) -> Vec<(i64, String, Vec<u8>)> {
        sequencer_events(&self.source.join("data").join("sequencer.sqlite"), did)
    }

    pub fn actor_store(&self, name: &str) -> std::path::PathBuf {
        let did = self.did(name);
        let hash = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(did.as_bytes()));
        self.data("actors")
            .join(&hash[..2])
            .join(did)
            .join("store.sqlite")
    }
}

#[allow(dead_code)]
/// Homes for rsky's own journals, one per client, kept for the life of the
/// process so each directory outlives the client built over it.
///
/// They are deliberately not in the fixture. `rsky/` does not ship with it:
/// the journals are created and migrated on first open, so two tests
/// starting at once raced to create the same files and one lost with
/// SQLITE_BUSY. They are rsky's own state, not the reference PDS's, and
/// nothing in these tests reads them across clients.
static JOURNAL_DIRS: Mutex<Vec<TempDir>> = Mutex::new(Vec::new());

static FIXTURE: std::sync::OnceLock<(TempDir, Fixture)> = std::sync::OnceLock::new();

#[allow(dead_code)]
fn fixture_source() -> std::path::PathBuf {
    match std::env::var("PDS_COMPAT_DATA_DIR") {
        Ok(dir) => std::path::PathBuf::from(dir),
        Err(_) => std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("ts-pds-0.5.27"),
    }
}

/// OAuth session lifetimes are measured from the row timestamps, so a copy
/// of the fixture starts every recorded session as if it were created now.
#[allow(dead_code)]
fn refresh_oauth_session_times(data: &std::path::Path) {
    let conn = rusqlite::Connection::open(data.join("account.sqlite")).unwrap();
    conn.execute(
        "UPDATE token SET \"createdAt\" = ?1, \"updatedAt\" = ?1",
        [rsky_common::now()],
    )
    .unwrap();
}

#[allow(dead_code)]
fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Serves the DID documents the fixture was built against, so identity
/// lookups resolve to exactly what the reference PDS saw.
#[allow(dead_code)]
fn start_fixture_plc_directory(plc_dir: std::path::PathBuf) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture plc directory");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .replace("%3A", ":")
                .replace("%3a", ":");
            let mut parts = path.trim_start_matches('/').splitn(2, '/');
            let did = parts.next().unwrap_or_default().to_owned();
            let file = match parts.next() {
                None => format!("{did}.json"),
                Some("data") => format!("{did}.data.json"),
                Some("log/audit") => format!("{did}.audit.json"),
                Some(_) => String::new(),
            };
            let (status, body) = match std::fs::read(plc_dir.join(&file)) {
                Ok(body) if !file.is_empty() => ("200 OK", body),
                _ => (
                    "404 Not Found",
                    b"{\"message\":\"DID not registered\"}".to_vec(),
                ),
            };
            let header = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    port
}

#[allow(dead_code)]
fn fixture() -> &'static Fixture {
    &FIXTURE
        .get_or_init(|| {
            let source = fixture_source();
            let manifest: serde_json::Value =
                serde_json::from_slice(&std::fs::read(source.join("manifest.json")).unwrap())
                    .unwrap();
            let tmp = tempfile::tempdir().expect("Valid temporary directory");
            copy_dir(&source.join("data"), &tmp.path().join("data"));
            refresh_oauth_session_times(&tmp.path().join("data"));
            let secrets = manifest["secrets"].as_object().unwrap();
            for (key, value) in secrets {
                std::env::set_var(key, value.as_str().unwrap());
            }
            std::env::set_var(
                "PDS_ADMIN_PASS",
                secrets["PDS_ADMIN_PASSWORD"].as_str().unwrap(),
            );
            std::env::set_var("PDS_INVITE_REQUIRED", "false");
            // the fixture is a shared data directory; nothing leaves blob storage
            std::env::set_var("PDS_COEXISTENCE", "true");
            std::env::set_var(
                "PDS_BLOBSTORE_DISK_LOCATION",
                tmp.path().join("data").join("blocks"),
            );
            let port = start_fixture_plc_directory(source.join("plc"));
            std::env::set_var("PDS_DID_PLC_URL", format!("http://127.0.0.1:{port}"));
            let dir = tmp.path().to_path_buf();
            (
                tmp,
                Fixture {
                    dir,
                    source,
                    manifest,
                },
            )
        })
        .1
}

/// Start a client over a private copy of the reference-PDS fixture. The
/// copy is shared by every test in the process, so tests must not mutate
/// the accounts the fixture ships with.
#[allow(dead_code)]
pub async fn get_client_with_fixture() -> (&'static Fixture, Client) {
    let fixture = fixture();
    init_env();
    let path = |name: &str| fixture.data(name).to_str().unwrap().to_owned();
    // The reference PDS's own files stay shared and read-only; rsky's
    // journals get a private directory per client. Sharing those was the
    // cause of the "database is locked" startup failures.
    let journals = TempDir::new().expect("a directory for rsky's journals");
    let journal = |name: &str| {
        journals
            .path()
            .join(name)
            .to_str()
            .expect("a utf-8 temp path")
            .to_owned()
    };
    let rocket_cfg = RocketConfig {
        service_db: Some(ServiceDbConfig {
            account_db_location: path("account.sqlite"),
            sequencer_db_location: path("sequencer.sqlite"),
            did_cache_db_location: path("did_cache.sqlite"),
            lifecycle_db_location: journal("lifecycle.sqlite"),
            lock_dir: journal("locks"),
            blob_attempts_db_location: journal("blob-attempts.sqlite"),
            blob_generations_db_location: journal("blob-generations.sqlite"),
            repair_db_location: journal("repair.sqlite"),
            blob_scans_db_location: journal("blob-scans.sqlite"),
        }),
        actor_store_directory: Some(path("actors")),
    };
    let client = Client::untracked(build_rocket(Some(rocket_cfg)).await)
        .await
        .expect("Valid Rocket instance");
    JOURNAL_DIRS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(journals);
    (fixture, client)
}

/// Start a client over a fresh, private copy of the fixture's data
/// directory, for tests that change session or account rows.
#[allow(dead_code)]
pub async fn get_client_with_fixture_copy() -> (&'static Fixture, TempDir, Client) {
    let fixture = fixture();
    init_env();
    let dir = tempfile::tempdir().expect("Valid temporary directory");
    copy_dir(&fixture.source.join("data"), &dir.path().join("data"));
    refresh_oauth_session_times(&dir.path().join("data"));
    let path = |name: &str| {
        dir.path()
            .join("data")
            .join(name)
            .to_str()
            .unwrap()
            .to_owned()
    };
    let rocket_cfg = RocketConfig {
        service_db: Some(ServiceDbConfig {
            account_db_location: path("account.sqlite"),
            sequencer_db_location: path("sequencer.sqlite"),
            did_cache_db_location: path("did_cache.sqlite"),
            lifecycle_db_location: path("rsky/lifecycle.sqlite"),
            lock_dir: path("rsky/locks"),
            blob_attempts_db_location: path("rsky/blob-attempts.sqlite"),
            blob_generations_db_location: path("rsky/blob-generations.sqlite"),
            repair_db_location: path("rsky/repair.sqlite"),
            blob_scans_db_location: path("rsky/blob-scans.sqlite"),
        }),
        actor_store_directory: Some(path("actors")),
    };
    let client = Client::untracked(build_rocket(Some(rocket_cfg)).await)
        .await
        .expect("Valid Rocket instance");
    (fixture, dir, client)
}

/// `(seq, eventType, event)` rows of a sequencer database for `did`.
#[allow(dead_code)]
pub fn sequencer_events(path: &std::path::Path, did: &str) -> Vec<(i64, String, Vec<u8>)> {
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut stmt = conn
        .prepare("SELECT seq, \"eventType\", event FROM repo_seq WHERE did = ?1 ORDER BY seq")
        .unwrap();
    stmt.query_map([did], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

/// The `rsky-pds` binary configured over `dir`, with the environment of
/// this process left out.
#[allow(dead_code)]
pub fn pds_binary(dir: &std::path::Path) -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_rsky-pds"));
    let path = |name: &str| dir.join(name);
    command
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("PDS_HOSTNAME", "rsky.com")
        .env("PDS_SERVICE_DID", "did:web:localho.st")
        .env("PDS_ADMIN_PASS", "3ed1c7b568d3328c44430add531a099f")
        .env(
            "PDS_JWT_KEY_K256_PRIVATE_KEY_HEX",
            "9d5907143471e8f0e8df0f8b9512a8c5377878ee767f18fcf961055ecfc071cd",
        )
        .env(
            "PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX",
            "6a5e8b2ffbf2d9c9e7c5a2c62f0f19c4ac0a9da1a2a3e9d2f0a4a4a6a5b4c3d2",
        )
        .env(
            "PDS_REPO_SIGNING_KEY_K256_PRIVATE_KEY_HEX",
            "71cfcf4882a6cff494c3d0affadd3858eb3a5838e7b5e15170e696a590a4fa01",
        )
        .env("PDS_BLOBSTORE_DISK_LOCATION", path("blobs"))
        .env("PDS_ACTOR_STORE_DIRECTORY", path("actors"))
        .env("PDS_ACCOUNT_DB_LOCATION", path("account.sqlite"))
        .env("PDS_SEQUENCER_DB_LOCATION", path("sequencer.sqlite"))
        .env("PDS_DID_CACHE_DB_LOCATION", path("did_cache.sqlite"))
        .env("PDS_LIFECYCLE_DB", path("rsky/lifecycle.sqlite"))
        .env("PDS_LOCK_DIR", path("rsky/locks"))
        .env("PDS_BLOB_ATTEMPTS_DB", path("rsky/blob-attempts.sqlite"))
        .env(
            "PDS_BLOB_GENERATIONS_DB",
            path("rsky/blob-generations.sqlite"),
        )
        .env("PDS_REPAIR_DB", path("rsky/repair.sqlite"));
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    command
}

/// A PLC directory for a test that runs another PDS in a container: it binds
/// every interface, so the container can reach it, and serves documents built
/// from the genesis operations that PDS submits, rather than canned ones.
///
/// Unlike [`start_mock_plc_directory`], the document carries the account's
/// `#atproto_kem` key when its operation has one, which space credentials
/// need. The reference PDS puts that key in the genesis operation itself, so
/// serving it back is all a directory has to do.
///
/// `ts_roundtrip_tests` keeps its own copy of this: it pins an older image
/// whose behaviour cannot be re-checked from here, so it is left alone.
#[allow(dead_code)] // only the space interop binary drives this
pub fn start_container_reachable_plc() -> u16 {
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::sync::Arc;

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    let listener = TcpListener::bind("0.0.0.0:0").expect("bind interop plc");
    let port = listener.local_addr().unwrap().port();
    let ops: Arc<Mutex<HashMap<String, Value>>> = Arc::new(Mutex::new(HashMap::new()));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(head_end) = find(&buf, b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let length = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= head_end + 4 + length {
                        break;
                    }
                }
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let request_line = text.lines().next().unwrap_or("").to_string();
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts
                .next()
                .unwrap_or("/")
                .replace("%3A", ":")
                .replace("%3a", ":");
            let body_start = find(buf.as_slice(), b"\r\n\r\n")
                .map(|i| i + 4)
                .unwrap_or(buf.len());
            let body = String::from_utf8_lossy(&buf[body_start..]).to_string();
            let did = path
                .trim_start_matches('/')
                .split('/')
                .next()
                .unwrap_or("")
                .to_string();

            let (status, response) = if method == "POST" {
                if let Ok(op) = serde_json::from_str::<Value>(&body) {
                    ops.lock().unwrap().insert(did.clone(), op);
                }
                ("200 OK", String::new())
            } else {
                let op = ops.lock().unwrap().get(&did).cloned();
                match op {
                    None => (
                        "404 Not Found",
                        "{\"message\":\"DID not registered\"}".to_string(),
                    ),
                    Some(op) => {
                        if path.ends_with("/log/audit") {
                            ("200 OK", json!([{"did": did, "cid": "op0", "nullified": false, "createdAt": "2026-01-01T00:00:00.000Z", "operation": op}]).to_string())
                        } else if path.ends_with("/data") {
                            ("200 OK", json!({"did": did, "alsoKnownAs": op["alsoKnownAs"], "verificationMethods": op["verificationMethods"], "rotationKeys": op["rotationKeys"], "services": op["services"]}).to_string())
                        } else {
                            let multibase = |did_key: &Value| {
                                did_key
                                    .as_str()
                                    .unwrap_or("")
                                    .trim_start_matches("did:key:")
                                    .to_string()
                            };
                            let mut methods = vec![json!({
                                "id": format!("{did}#atproto"),
                                "type": "Multikey",
                                "controller": did,
                                "publicKeyMultibase": multibase(&op["verificationMethods"]["atproto"]),
                            })];
                            // What start_mock_plc_directory does not serve.
                            if op["verificationMethods"]["atproto_kem"].is_string() {
                                methods.push(json!({
                                    "id": format!("{did}#atproto_kem"),
                                    "type": "Multikey",
                                    "controller": did,
                                    "publicKeyMultibase": multibase(&op["verificationMethods"]["atproto_kem"]),
                                }));
                            }
                            let endpoint = op["services"]["atproto_pds"]["endpoint"]
                                .as_str()
                                .unwrap_or("")
                                .replacen(
                                    "https://host.docker.internal:",
                                    "http://host.docker.internal:",
                                    1,
                                )
                                .replacen("https://127.0.0.1:", "http://127.0.0.1:", 1);
                            ("200 OK", json!({
                                "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
                                "id": did,
                                "alsoKnownAs": op["alsoKnownAs"],
                                "verificationMethod": methods,
                                "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": endpoint}],
                            }).to_string())
                        }
                    }
                }
            };
            let out = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{response}",
                response.len()
            );
            let _ = stream.write_all(out.as_bytes());
            let _ = stream.flush();
        }
    });
    port
}
