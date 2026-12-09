use crate::discovery::IdentityResolver;
use crate::types::{AuthorizationServerMetadata, ClientConfig, Clock, SigningKeyset};
use crate::ConfidentialOAuthClient;
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_identity::types::{DidDocument, IdentityResolverOpts};
use rsky_identity::IdResolver;
use rsky_oauth::generate_key;
use rsky_oauth::jwk::{EcCurve, Jwk};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub fn init_test_tracing() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .try_init();
    });
}

pub const FIXED_NOW: u64 = 1_700_000_000;
pub const TEST_CLIENT_ID: &str = "https://client.example.test/oauth-client-metadata.json";
pub const TEST_REDIRECT_URI: &str = "https://client.example.test/oauth/callback";
pub const TEST_SCOPE: &str = "atproto transition:generic";
pub const TEST_DID_ALICE: &str = "did:plc:aliceaaaaaaaaaaaaaaaaaaa";
pub const TEST_DID_BOB: &str = "did:plc:bobaaaaaaaaaaaaaaaaaaaaa";
pub const TEST_DID_EVE: &str = "did:plc:eveaaaaaaaaaaaaaaaaaaaaa";
pub const TEST_DID_HANDLEUSER: &str = "did:plc:handleuseraaaaaaaaaaaaaa";
pub const TEST_DID_MISMATCH: &str = "did:plc:mismatchaaaaaaaaaaaaaaaa";
pub const TEST_DID_PRESIGNED: &str = "did:plc:presignedaaaaaaaaaaaaaaa";
pub const TEST_DID_OTHER: &str = "did:plc:otheraaaaaaaaaaaaaaaaaaa";
pub const TEST_DID_MISSING: &str = "did:plc:missingaaaaaaaaaaaaaaaaa";
pub const TEST_DID_BROKEN: &str = "did:plc:brokenaaaaaaaaaaaaaaaaaa";

pub struct FixedClock(pub u64);

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        self.0
    }
}

#[derive(Default)]
pub struct MockIdentityResolver {
    pub handles: HashMap<String, Result<Option<String>, String>>,
    pub dids: HashMap<String, Result<Option<DidDocument>, String>>,
}

#[async_trait::async_trait]
impl IdentityResolver for MockIdentityResolver {
    async fn resolve_handle(&self, handle: &str) -> Result<Option<String>, String> {
        self.handles.get(handle).cloned().unwrap_or(Ok(None))
    }

    async fn resolve_did(&self, did: &str) -> Result<Option<DidDocument>, String> {
        self.dids.get(did).cloned().unwrap_or(Ok(None))
    }
}

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub target: String,
    pub raw_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or(&self.target)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.raw_headers
            .iter()
            .find(|(k, _)| k == &lower)
            .map(|(_, v)| v.as_str())
    }

    pub fn header_count(&self, name: &str) -> usize {
        let lower = name.to_ascii_lowercase();
        self.raw_headers.iter().filter(|(k, _)| k == &lower).count()
    }

    pub fn form_pairs(&self) -> HashMap<String, String> {
        url::form_urlencoded::parse(&self.body)
            .into_owned()
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct MockResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl MockResponse {
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: serde_json::to_vec(value).unwrap(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

type Handler = Arc<dyn Fn(&RecordedRequest) -> MockResponse + Send + Sync>;

pub struct MockServer {
    pub port: u16,
    pub origin: String,
    pub requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl MockServer {
    pub async fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> MockResponse + Send + Sync + 'static,
    {
        init_test_tracing();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = format!("http://127.0.0.1:{port}");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let handler: Handler = Arc::new(handler);

        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let recorded = recorded.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let req = read_http_request(&mut socket).await;
                    let resp = handler(&req);
                    recorded.lock().unwrap().push(req);
                    let mut raw = format!("HTTP/1.1 {} OK\r\n", resp.status);
                    for (k, v) in &resp.headers {
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw.push_str(&format!(
                        "Content-Length: {}\r\nConnection: close\r\n\r\n",
                        resp.body.len()
                    ));
                    let _ = socket.write_all(raw.as_bytes()).await;
                    let _ = socket.write_all(&resp.body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        Self {
            port,
            origin,
            requests,
        }
    }

    pub fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

async fn read_http_request(socket: &mut tokio::net::TcpStream) -> RecordedRequest {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    let header_end = loop {
        let n = socket.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap().split_whitespace();
    let method = parts.next().unwrap().to_string();
    let target = parts.next().unwrap().to_string();
    let mut raw_headers = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':').unwrap();
        raw_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let content_length = raw_headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let total_needed = header_end + 4 + content_length;
    while buf.len() < total_needed {
        let n = socket.read(&mut chunk).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[header_end + 4..total_needed].to_vec();
    RecordedRequest {
        method,
        target,
        raw_headers,
        body,
    }
}

pub fn test_key(kid: &str) -> Jwk {
    let mut key = generate_key(EcCurve::P256).unwrap();
    key.kid = Some(kid.to_string());
    key
}

pub fn test_config(keys: Vec<Jwk>) -> ClientConfig {
    ClientConfig::new(
        TEST_CLIENT_ID,
        TEST_REDIRECT_URI,
        TEST_SCOPE,
        SigningKeyset::new(keys).unwrap(),
    )
    .unwrap()
}

pub fn test_client(keys: Vec<Jwk>, plc_url: Option<String>) -> ConfidentialOAuthClient {
    let safe_client = SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap();
    // Never default to live plc.directory in unit tests.
    let identity = IdResolver::new(IdentityResolverOpts {
        timeout: Some(Duration::from_secs(5)),
        plc_url: Some(plc_url.unwrap_or_else(|| "http://127.0.0.1:1".to_string())),
        did_cache: None,
        backup_nameservers: None,
    })
    .with_network(NetworkPolicy::PERMISSIVE);
    ConfidentialOAuthClient::with_components(
        test_config(keys),
        safe_client,
        Arc::new(identity),
        Arc::new(FixedClock(FIXED_NOW)),
    )
}

pub fn test_client_with_identity(
    keys: Vec<Jwk>,
    identity: Arc<dyn IdentityResolver>,
) -> ConfidentialOAuthClient {
    let safe_client = SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap();
    ConfidentialOAuthClient::with_components(
        test_config(keys),
        safe_client,
        identity,
        Arc::new(FixedClock(FIXED_NOW)),
    )
}

pub fn valid_as_metadata(issuer: &str) -> AuthorizationServerMetadata {
    AuthorizationServerMetadata {
        issuer: issuer.to_string(),
        authorization_endpoint: format!("{issuer}/oauth/authorize"),
        token_endpoint: format!("{issuer}/oauth/token"),
        pushed_authorization_request_endpoint: format!("{issuer}/oauth/par"),
        revocation_endpoint: Some(format!("{issuer}/oauth/revoke")),
        response_types_supported: vec!["code".to_string()],
        grant_types_supported: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
        ],
        code_challenge_methods_supported: vec!["S256".to_string()],
        token_endpoint_auth_methods_supported: vec![
            "none".to_string(),
            "private_key_jwt".to_string(),
        ],
        token_endpoint_auth_signing_alg_values_supported: vec!["ES256".to_string()],
        scopes_supported: vec!["atproto".to_string(), "transition:generic".to_string()],
        dpop_signing_alg_values_supported: vec!["ES256".to_string()],
        authorization_response_iss_parameter_supported: true,
        require_pushed_authorization_requests: true,
        require_request_uri_registration: Some(true),
        client_id_metadata_document_supported: true,
        protected_resources: None,
        ..Default::default()
    }
}

pub fn did_doc_json(did: &str, handle: &str, pds: &str) -> serde_json::Value {
    serde_json::json!({
        "id": did,
        "alsoKnownAs": [format!("at://{handle}")],
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds
        }]
    })
}
