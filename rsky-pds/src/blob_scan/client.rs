use crate::account_manager::helpers::auth::ServiceJwtParams;
use crate::xrpc_server::auth::create_service_auth_headers;
use async_trait::async_trait;
use bytes::Bytes;
use lexicon_cid::Cid;
use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use reqwest::StatusCode;
use secp256k1::Keypair;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

pub const SCAN_BLOB_NSID: &str = "community.blacksky.moderation.scanBlob";
const UNPROCESSABLE_BLOB: &str = "UnprocessableBlob";

pub struct BlobScanRequest {
    pub did: String,
    pub cid: Cid,
    pub mime_type: String,
    pub caller_ip: Option<String>,
    pub uploaded_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanVerdict {
    Allow,
    Skipped,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanResult {
    pub scan_id: String,
    pub verdict: ScanVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScanClientError {
    #[error("scan not completed: {message}")]
    Transient {
        message: String,
        retry_after: Option<Duration>,
        rate_limited: bool,
    },
    #[error("scan refused: {0}")]
    Permanent(String),
}

impl ScanClientError {
    pub(crate) fn transient(message: impl Into<String>) -> Self {
        ScanClientError::Transient {
            message: message.into(),
            retry_after: None,
            rate_limited: false,
        }
    }
}

#[async_trait]
pub trait BlobScanClient: Send + Sync {
    fn accepts(&self, size: u64) -> bool;
    async fn scan(&self, req: &BlobScanRequest, body: Bytes)
        -> Result<ScanResult, ScanClientError>;
}

#[async_trait]
pub trait ServiceAuthSigner: Send + Sync {
    async fn auth_header(&self, aud: &str, lxm: &str) -> Result<HeaderValue, ScanClientError>;
}

pub struct PdsServiceSigner {
    service_did: String,
    keypair: Keypair,
}

impl PdsServiceSigner {
    pub fn new(service_did: String, keypair: Keypair) -> Self {
        Self {
            service_did,
            keypair,
        }
    }
}

#[async_trait]
impl ServiceAuthSigner for PdsServiceSigner {
    async fn auth_header(&self, aud: &str, lxm: &str) -> Result<HeaderValue, ScanClientError> {
        let headers = create_service_auth_headers(
            ServiceJwtParams {
                iss: self.service_did.clone(),
                aud: aud.to_owned(),
                exp: None,
                lxm: Some(lxm.to_owned()),
                jti: None,
            },
            &self.keypair,
        )
        .await
        .map_err(|error| {
            ScanClientError::transient(format!("service auth signing failed: {error}"))
        })?;
        let mut value = headers.get(AUTHORIZATION).cloned().ok_or_else(|| {
            ScanClientError::transient("service auth produced no Authorization header")
        })?;
        value.set_sensitive(true);
        Ok(value)
    }
}

pub struct HttpBlobScanClient {
    http: reqwest::Client,
    endpoint: String,
    scanner_did: String,
    signer: Arc<dyn ServiceAuthSigner>,
    max_size: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScanResponse {
    scan_id: String,
    verdict: String,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
}

impl HttpBlobScanClient {
    pub fn new(
        base_url: String,
        scanner_did: String,
        signer: Arc<dyn ServiceAuthSigner>,
        max_size: u64,
        timeout: Duration,
    ) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let endpoint = format!("{}/xrpc/{SCAN_BLOB_NSID}", base_url.trim_end_matches('/'));
        Ok(HttpBlobScanClient {
            http,
            endpoint,
            scanner_did,
            signer,
            max_size,
        })
    }
}

fn verdict_of(response: ScanResponse) -> Result<ScanResult, ScanClientError> {
    let verdict = match response.verdict.as_str() {
        "allow" => ScanVerdict::Allow,
        "skipped" => ScanVerdict::Skipped,
        "reject" => ScanVerdict::Reject,
        other => {
            return Err(ScanClientError::transient(format!(
                "unknown verdict: {other}"
            )))
        }
    };
    Ok(ScanResult {
        scan_id: response.scan_id,
        verdict,
    })
}

fn retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    headers
        .get(RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
        .map(Duration::from_secs)
}

#[async_trait]
impl BlobScanClient for HttpBlobScanClient {
    fn accepts(&self, size: u64) -> bool {
        size <= self.max_size
    }

    async fn scan(
        &self,
        req: &BlobScanRequest,
        body: Bytes,
    ) -> Result<ScanResult, ScanClientError> {
        let auth = self
            .signer
            .auth_header(&self.scanner_did, SCAN_BLOB_NSID)
            .await?;
        let cid_str = req.cid.to_string();
        let mut query = vec![
            ("did", req.did.as_str()),
            ("cid", cid_str.as_str()),
            ("uploadedAt", req.uploaded_at.as_str()),
        ];
        if let Some(caller_ip) = &req.caller_ip {
            query.push(("callerIp", caller_ip.as_str()));
        }
        let response = self
            .http
            .post(&self.endpoint)
            .query(&query)
            .header(AUTHORIZATION, auth)
            .header(CONTENT_TYPE, &req.mime_type)
            .body(body)
            .send()
            .await
            .map_err(|error| ScanClientError::transient(error.without_url().to_string()))?;
        let status = response.status();
        if status == StatusCode::OK {
            let parsed = response
                .json::<ScanResponse>()
                .await
                .map_err(|error| ScanClientError::transient(error.without_url().to_string()))?;
            return verdict_of(parsed);
        }
        let retry_after = retry_after(response.headers());
        let error_name = response
            .json::<ErrorResponse>()
            .await
            .ok()
            .map(|body| body.error);
        let permanent = matches!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE | StatusCode::UNSUPPORTED_MEDIA_TYPE
        ) || error_name.as_deref() == Some(UNPROCESSABLE_BLOB);
        if permanent {
            return Err(ScanClientError::Permanent(format!(
                "scanner answered {status}"
            )));
        }
        Err(ScanClientError::Transient {
            message: format!("scanner answered {status}"),
            retry_after,
            rate_limited: status == StatusCode::TOO_MANY_REQUESTS,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_common::ipld::sha256_to_cid;
    use sha2::{Digest, Sha256};
    use wiremock::matchers::{body_bytes, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SCANNER_DID: &str = "did:web:scanner.test";

    struct StubSigner;

    #[async_trait]
    impl ServiceAuthSigner for StubSigner {
        async fn auth_header(&self, aud: &str, lxm: &str) -> Result<HeaderValue, ScanClientError> {
            HeaderValue::from_str(&format!("Bearer jwt:did:web:pds.test:{aud}:{lxm}"))
                .map_err(|e| ScanClientError::Permanent(e.to_string()))
        }
    }

    struct FailingSigner;

    #[async_trait]
    impl ServiceAuthSigner for FailingSigner {
        async fn auth_header(
            &self,
            _aud: &str,
            _lxm: &str,
        ) -> Result<HeaderValue, ScanClientError> {
            Err(ScanClientError::transient("signer down"))
        }
    }

    fn client(server: &MockServer) -> HttpBlobScanClient {
        HttpBlobScanClient::new(
            server.uri(),
            SCANNER_DID.to_owned(),
            Arc::new(StubSigner),
            16,
            Duration::from_millis(500),
        )
        .unwrap()
    }

    fn request(bytes: &[u8], caller_ip: Option<&str>) -> BlobScanRequest {
        BlobScanRequest {
            did: "did:plc:alice".to_owned(),
            cid: sha256_to_cid(Sha256::digest(bytes).to_vec()),
            mime_type: "image/jpeg".to_owned(),
            caller_ip: caller_ip.map(str::to_owned),
            uploaded_at: "2026-01-01T00:00:00.000Z".to_owned(),
        }
    }

    #[tokio::test]
    async fn sends_xrpc_request_and_reads_all_verdicts() {
        let server = MockServer::start().await;
        let bytes = b"hello image";
        let req = request(bytes, Some("203.0.113.7"));
        let expected_auth = format!("Bearer jwt:did:web:pds.test:{SCANNER_DID}:{SCAN_BLOB_NSID}");
        Mock::given(method("POST"))
            .and(path(format!("/xrpc/{SCAN_BLOB_NSID}")))
            .and(query_param("did", req.did.as_str()))
            .and(query_param("cid", req.cid.to_string()))
            .and(query_param("uploadedAt", req.uploaded_at.as_str()))
            .and(header("authorization", expected_auth.as_str()))
            .and(header("content-type", "image/jpeg"))
            .and(query_param("callerIp", "203.0.113.7"))
            .and(body_bytes(bytes.as_slice()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "scanId": "scan_1",
                "verdict": "reject",
                "reason": "csam",
                "rule": "photodna",
                "referenceId": "ncmec-42"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = client(&server);
        assert!(client.accepts(16));
        assert!(!client.accepts(17));
        let result = client.scan(&req, Bytes::from_static(bytes)).await.unwrap();
        assert_eq!(
            result,
            ScanResult {
                scan_id: "scan_1".to_owned(),
                verdict: ScanVerdict::Reject,
            }
        );

        server.reset().await;
        for (wire, expected) in [
            ("allow", ScanVerdict::Allow),
            ("skipped", ScanVerdict::Skipped),
        ] {
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "scanId": format!("scan_{wire}"),
                    "verdict": wire,
                })))
                .mount(&server)
                .await;
            let result = client
                .scan(&request(bytes, None), Bytes::from_static(bytes))
                .await
                .unwrap();
            assert_eq!(result.verdict, expected);
            server.reset().await;
        }
    }

    #[tokio::test]
    async fn transient_and_permanent_errors_are_distinguished() {
        let server = MockServer::start().await;
        let client = client(&server);
        let bytes = b"payload";
        let req = request(bytes, None);

        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "12"))
            .mount(&server)
            .await;
        assert_eq!(
            client.scan(&req, Bytes::from_static(bytes)).await,
            Err(ScanClientError::Transient {
                message: "scanner answered 429 Too Many Requests".to_owned(),
                retry_after: Some(Duration::from_secs(12)),
                rate_limited: true,
            })
        );

        for code in [400, 401, 403, 404, 408, 422, 500, 503, 302] {
            server.reset().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(code))
                .mount(&server)
                .await;
            let error = client
                .scan(&req, Bytes::from_static(bytes))
                .await
                .unwrap_err();
            assert!(
                matches!(error, ScanClientError::Transient { .. }),
                "{code}: {error:?}"
            );
        }

        for code in [413, 415] {
            server.reset().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(code))
                .mount(&server)
                .await;
            let error = client
                .scan(&req, Bytes::from_static(bytes))
                .await
                .unwrap_err();
            assert!(
                matches!(error, ScanClientError::Permanent(_)),
                "{code}: {error:?}"
            );
        }

        server.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(422).set_body_json(serde_json::json!({
                "error": "UnprocessableBlob",
                "message": "scan backend refused this blob"
            })))
            .mount(&server)
            .await;
        assert_eq!(
            client.scan(&req, Bytes::from_static(bytes)).await,
            Err(ScanClientError::Permanent(
                "scanner answered 422 Unprocessable Entity".to_owned()
            ))
        );

        for bad_body in ["not json", r#"{"scanId":"1","verdict":"maybe"}"#] {
            server.reset().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_string(bad_body))
                .mount(&server)
                .await;
            let error = client
                .scan(&req, Bytes::from_static(bytes))
                .await
                .unwrap_err();
            assert!(
                matches!(error, ScanClientError::Transient { .. }),
                "{bad_body}: {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn signer_and_transport_failures_are_transient() {
        let server = MockServer::start().await;
        let bytes = b"x";
        let req = request(bytes, None);

        let failing = HttpBlobScanClient::new(
            server.uri(),
            SCANNER_DID.to_owned(),
            Arc::new(FailingSigner),
            16,
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(matches!(
            failing.scan(&req, Bytes::from_static(bytes)).await,
            Err(ScanClientError::Transient { .. })
        ));

        let unreachable = HttpBlobScanClient::new(
            "http://127.0.0.1:1".to_owned(),
            SCANNER_DID.to_owned(),
            Arc::new(StubSigner),
            16,
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(matches!(
            unreachable.scan(&req, Bytes::from_static(bytes)).await,
            Err(ScanClientError::Transient { .. })
        ));
    }
}
