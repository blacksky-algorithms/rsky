use async_trait::async_trait;
use bytes::Bytes;
use lexicon_cid::Cid;
use reqwest::header::{HeaderValue, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use reqwest::StatusCode;
use serde::Deserialize;
use std::time::Duration;
use zeroize::Zeroizing;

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
    Reject {
        reason: String,
        rule: Option<String>,
        reference_id: Option<String>,
    },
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
    },
    #[error("scan refused: {0}")]
    Permanent(String),
}

impl ScanClientError {
    fn transient(message: impl Into<String>) -> Self {
        ScanClientError::Transient {
            message: message.into(),
            retry_after: None,
        }
    }
}

#[async_trait]
pub trait BlobScanClient: Send + Sync {
    fn accepts(&self, size: u64) -> bool;
    async fn scan(&self, req: &BlobScanRequest, body: Bytes)
        -> Result<ScanResult, ScanClientError>;
}

pub struct HttpBlobScanClient {
    http: reqwest::Client,
    url: String,
    api_key: Zeroizing<String>,
    max_size: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScanResponse {
    scan_id: String,
    verdict: String,
    reason: Option<String>,
    rule: Option<String>,
    reference_id: Option<String>,
}

impl HttpBlobScanClient {
    pub fn new(
        url: String,
        api_key: Zeroizing<String>,
        max_size: u64,
        timeout: Duration,
    ) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(HttpBlobScanClient {
            http,
            url,
            api_key,
            max_size,
        })
    }

    fn authorization(&self) -> Result<HeaderValue, ScanClientError> {
        let bearer = Zeroizing::new(format!("Bearer {}", self.api_key.as_str()));
        let mut value = HeaderValue::from_str(&bearer).map_err(|_| {
            ScanClientError::Permanent("the scan API key is not a header value".into())
        })?;
        value.set_sensitive(true);
        Ok(value)
    }
}

fn verdict_of(response: ScanResponse) -> Result<ScanResult, ScanClientError> {
    let verdict = match response.verdict.as_str() {
        "allow" => ScanVerdict::Allow,
        "skipped" => ScanVerdict::Skipped,
        "reject" => ScanVerdict::Reject {
            reason: response.reason.unwrap_or_default(),
            rule: response.rule,
            reference_id: response.reference_id,
        },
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
        let mut request = self
            .http
            .post(&self.url)
            .header(AUTHORIZATION, self.authorization()?)
            .header(CONTENT_TYPE, &req.mime_type)
            .header("Idempotency-Key", format!("{}:{}", req.did, req.cid))
            .header("X-Blob-Cid", req.cid.to_string())
            .header("X-Blob-Did", &req.did)
            .header("X-Blob-Uploaded-At", &req.uploaded_at);
        if let Some(caller_ip) = &req.caller_ip {
            request = request.header("X-Caller-Ip", caller_ip);
        }
        let response = request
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
        let permanent = matches!(
            status,
            StatusCode::BAD_REQUEST
                | StatusCode::PAYLOAD_TOO_LARGE
                | StatusCode::UNSUPPORTED_MEDIA_TYPE
                | StatusCode::UNPROCESSABLE_ENTITY
        );
        if permanent {
            return Err(ScanClientError::Permanent(format!(
                "scanner answered {status}"
            )));
        }
        Err(ScanClientError::Transient {
            message: format!("scanner answered {status}"),
            retry_after: retry_after(response.headers()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_common::ipld::sha256_to_cid;
    use sha2::{Digest, Sha256};
    use wiremock::matchers::{body_bytes, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const KEY: &str = "bsk_scan_test_secret";

    fn client(server: &MockServer) -> HttpBlobScanClient {
        HttpBlobScanClient::new(
            format!("{}/v1/scans", server.uri()),
            Zeroizing::new(KEY.to_owned()),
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
            uploaded_at: "2026-12-28T19:36:27.287Z".to_owned(),
        }
    }

    async fn answer(template: ResponseTemplate) -> Result<ScanResult, ScanClientError> {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(template)
            .mount(&server)
            .await;
        client(&server)
            .scan(&request(b"bytes", None), Bytes::from_static(b"bytes"))
            .await
    }

    #[tokio::test]
    async fn a_scan_sends_the_blob_and_who_uploaded_it() {
        let server = MockServer::start().await;
        let req = request(b"jpeg bytes", Some("203.0.113.7"));
        Mock::given(method("POST"))
            .and(path("/v1/scans"))
            .and(header("authorization", format!("Bearer {KEY}").as_str()))
            .and(header("content-type", "image/jpeg"))
            .and(header("content-length", "10"))
            .and(header(
                "idempotency-key",
                format!("did:plc:alice:{}", req.cid).as_str(),
            ))
            .and(header("x-blob-cid", req.cid.to_string().as_str()))
            .and(header("x-blob-did", "did:plc:alice"))
            .and(header("x-caller-ip", "203.0.113.7"))
            .and(header("x-blob-uploaded-at", "2026-12-28T19:36:27.287Z"))
            .and(body_bytes(b"jpeg bytes".to_vec()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "scanId": "scn_1", "verdict": "allow"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = client(&server);
        assert!(client.accepts(16) && !client.accepts(17));
        let result = client
            .scan(&req, Bytes::from_static(b"jpeg bytes"))
            .await
            .unwrap();
        assert_eq!(
            result,
            ScanResult {
                scan_id: "scn_1".to_owned(),
                verdict: ScanVerdict::Allow
            }
        );
        // the uploader's address is left out when it is not forwarded
        let anonymous = request(b"jpeg bytes", None);
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "scanId": "scn_1", "verdict": "allow"
            })))
            .mount(&server)
            .await;
        client
            .scan(&anonymous, Bytes::from_static(b"other bytes"))
            .await
            .unwrap();
        let sent = server.received_requests().await.unwrap();
        assert!(!sent[1].headers.contains_key("x-caller-ip"));
    }

    #[tokio::test]
    async fn every_verdict_is_understood_and_an_unknown_one_is_tried_again() {
        let skipped = answer(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "scanId": "scn_2", "verdict": "skipped"
        })))
        .await
        .unwrap();
        assert_eq!(skipped.verdict, ScanVerdict::Skipped);
        let rejected = answer(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "scanId": "scn_3", "verdict": "reject", "reason": "csam_match",
            "rule": "photodna_csam", "referenceId": "trk-1"
        })))
        .await
        .unwrap();
        assert_eq!(
            rejected.verdict,
            ScanVerdict::Reject {
                reason: "csam_match".to_owned(),
                rule: Some("photodna_csam".to_owned()),
                reference_id: Some("trk-1".to_owned()),
            }
        );
        let unknown = answer(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "scanId": "scn_4", "verdict": "maybe"
        })))
        .await
        .unwrap_err();
        assert!(
            matches!(unknown, ScanClientError::Transient { .. }),
            "{unknown}"
        );
        let garbled = answer(ResponseTemplate::new(200).set_body_string("not json"))
            .await
            .unwrap_err();
        assert!(matches!(garbled, ScanClientError::Transient { .. }));
    }

    #[tokio::test]
    async fn a_busy_or_broken_scanner_is_tried_again_and_a_refusal_is_final() {
        let busy = answer(ResponseTemplate::new(429).insert_header("retry-after", "7"))
            .await
            .unwrap_err();
        assert_eq!(
            busy,
            ScanClientError::Transient {
                message: "scanner answered 429 Too Many Requests".to_owned(),
                retry_after: Some(Duration::from_secs(7)),
            }
        );
        for status in [500, 502, 503, 408, 401, 403, 404, 302] {
            let error = answer(ResponseTemplate::new(status)).await.unwrap_err();
            assert!(
                matches!(
                    error,
                    ScanClientError::Transient {
                        retry_after: None,
                        ..
                    }
                ),
                "{status}: {error}"
            );
        }
        let dated = answer(
            ResponseTemplate::new(503)
                .insert_header("retry-after", "Wed, 21 Oct 2026 07:28:00 GMT"),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            dated,
            ScanClientError::Transient {
                retry_after: None,
                ..
            }
        ));
        for status in [400, 413, 415, 422] {
            let error = answer(ResponseTemplate::new(status)).await.unwrap_err();
            assert!(
                matches!(error, ScanClientError::Permanent(_)),
                "{status}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn a_scanner_that_does_not_answer_is_tried_again() {
        let slow = answer(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .await
            .unwrap_err();
        assert!(matches!(slow, ScanClientError::Transient { .. }), "{slow}");
        let unreachable = HttpBlobScanClient::new(
            "http://127.0.0.1:1/v1/scans".to_owned(),
            Zeroizing::new(KEY.to_owned()),
            16,
            Duration::from_millis(500),
        )
        .unwrap();
        let error = unreachable
            .scan(&request(b"x", None), Bytes::from_static(b"x"))
            .await
            .unwrap_err();
        assert!(matches!(error, ScanClientError::Transient { .. }));
        assert!(!error.to_string().contains("127.0.0.1"));

        let unusable = HttpBlobScanClient::new(
            "http://127.0.0.1:1/v1/scans".to_owned(),
            Zeroizing::new("line\nbreak".to_owned()),
            16,
            Duration::from_millis(500),
        )
        .unwrap();
        let error = unusable
            .scan(&request(b"x", None), Bytes::from_static(b"x"))
            .await
            .unwrap_err();
        assert!(matches!(error, ScanClientError::Permanent(_)));
    }
}
