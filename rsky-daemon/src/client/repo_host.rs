use crate::client::{
    credential_headers, parse_xrpc_error, send_bounded, xrpc_url, MAX_BLOB_RESPONSE_BYTES,
    MAX_JSON_RESPONSE_BYTES, MAX_PAGINATION_PAGES, MAX_STAR_RESPONSE_BYTES,
};
use crate::error::DaemonError;
use crate::types::{Did, SpaceCredential, Tid};
use bytes::Bytes;
use lexicon_cid::Cid;
use reqwest::header::{HeaderMap, HeaderValue};
use rsky_identity::safe_fetch::SafeClient;
use rsky_lexicon::com::atproto::space::{ListBlobsOutput, RepoOp, SpaceCommit, SpaceRepoOpsOutput};
use rsky_space::kem::encapsulate;
use rsky_space::mac::{
    format_mac_request, verify_commit_mac, CommitFields, MacProfile, ResponseHeaders,
};
use rsky_space::star::{validate_repo_star, ValidatedRepoStar};
use rsky_space::SpaceId;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use url::Url;

/// Result of paginating `com.atproto.space.listRepoOps` to the terminal page
/// (`cursor == None`), with the final page's `Atproto-Space-Commit` MAC already
/// verified.
pub struct OplogPages {
    pub ops: Vec<RepoOp>,
    pub final_commit: SpaceCommit,
    pub final_data: [u8; 32],
}

/// Stateless 0016-beta repo-host HTTP client with per-request HPKE + RFC 9421
/// MAC verification and per-DID endpoint pinning across pagination.
pub struct HttpRepoHost<'a> {
    http: &'a SafeClient,
    max_pages: usize,
}

impl<'a> HttpRepoHost<'a> {
    #[must_use]
    pub fn new(http: &'a SafeClient) -> Self {
        Self {
            http,
            max_pages: MAX_PAGINATION_PAGES,
        }
    }

    fn verify_commit_response_mac(
        headers: &HeaderMap,
        expected: &CommitFields,
        shared_secret: &[u8; 32],
        key_share: &str,
    ) -> Result<(), DaemonError> {
        let resp_headers = ResponseHeaders {
            covered: headers
                .get("atproto-space-commit")
                .and_then(|v| v.to_str().ok()),
            signature_input: headers.get("signature-input").and_then(|v| v.to_str().ok()),
            signature: headers.get("signature").and_then(|v| v.to_str().ok()),
        };
        verify_commit_mac(expected, key_share, shared_secret, resp_headers)
            .map_err(|e| DaemonError::MacVerificationFailed(e.to_string()))
    }

    /// Fetch all `listRepoOps` pages from a pinned `pds_url`, verifying the
    /// `Atproto-Space-Commit` MAC on the terminal page (`cursor == None`) only.
    pub async fn list_repo_ops(
        &self,
        pds_url: &Url,
        space: &SpaceId,
        repo: &Did,
        kem_key: &str,
        credential: &SpaceCredential,
        since: Option<&Tid>,
    ) -> Result<OplogPages, DaemonError> {
        let mut all_ops = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();

        for _ in 0..self.max_pages {
            let mut url = xrpc_url(pds_url, "com.atproto.space.listRepoOps")?;
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("space", &space.space_ref());
                q.append_pair("repo", repo.as_str());
                if let Some(s) = since {
                    q.append_pair("since", s.as_str());
                }
                if let Some(ref c) = cursor {
                    q.append_pair("cursor", c);
                }
            }
            let enc = encapsulate(kem_key)
                .map_err(|e| DaemonError::MacVerificationFailed(e.to_string()))?;
            let mut headers = credential_headers(credential, repo.as_str())?;
            headers.insert(
                "accept-signature",
                HeaderValue::from_str(&format_mac_request(MacProfile::Commit, &enc.key_share))
                    .map_err(|e| DaemonError::Store(e.to_string()))?,
            );

            let req = self
                .http
                .transport()
                .get(url)
                .headers(headers)
                .build()
                .map_err(|e| DaemonError::Fetch(e.into()))?;
            let (status, resp_headers, bytes) =
                send_bounded(self.http, req, MAX_JSON_RESPONSE_BYTES).await?;
            if !(200..300).contains(&status) {
                let (code, msg) = parse_xrpc_error(&bytes);
                return Err(DaemonError::from_repo_host_xrpc(
                    status,
                    code.as_deref(),
                    msg,
                ));
            }
            let page: SpaceRepoOpsOutput = serde_json::from_slice(&bytes)
                .map_err(|e| DaemonError::Store(format!("invalid listRepoOps JSON: {e}")))?;
            all_ops.extend(page.ops);

            match page.cursor {
                Some(next) if !next.is_empty() => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(DaemonError::PaginationLimit(
                            "listRepoOps cursor cycle".into(),
                        ));
                    }
                    cursor = Some(next);
                }
                _ => {
                    let commit = page.commit.ok_or_else(|| {
                        DaemonError::Diverged("terminal listRepoOps page missing commit".into())
                    })?;
                    let data: [u8; 32] = commit.data.as_slice().try_into().map_err(|_| {
                        DaemonError::Diverged("commit data must be 32 bytes".into())
                    })?;
                    if commit.ver != 1
                        || commit.repo != repo.as_str()
                        || SpaceId::parse(&commit.space).ok().as_ref() != Some(space)
                    {
                        return Err(DaemonError::MacVerificationFailed(
                            "commit body ver/repo/space does not match request".into(),
                        ));
                    }
                    let expected = CommitFields {
                        ver: commit.ver,
                        repo: commit.repo.clone(),
                        space: commit.space.clone(),
                        rev: commit.rev.clone(),
                        data,
                    };
                    Self::verify_commit_response_mac(
                        &resp_headers,
                        &expected,
                        &enc.shared_secret,
                        &enc.key_share,
                    )?;
                    return Ok(OplogPages {
                        ops: all_ops,
                        final_commit: commit,
                        final_data: data,
                    });
                }
            }
        }
        Err(DaemonError::PaginationLimit(
            "listRepoOps exceeded page cap".into(),
        ))
    }

    /// Fetch and fully validate a 0016-beta framed STAR repo archive (`getRepo`),
    /// verifying the `Atproto-Space-Commit` MAC matches the STAR metadata and
    /// requested `(space, repo)`.
    pub async fn get_repo(
        &self,
        pds_url: &Url,
        space: &SpaceId,
        repo: &Did,
        kem_key: &str,
        credential: &SpaceCredential,
    ) -> Result<ValidatedRepoStar, DaemonError> {
        let mut url = xrpc_url(pds_url, "com.atproto.space.getRepo")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("space", &space.space_ref());
            q.append_pair("repo", repo.as_str());
        }
        let enc =
            encapsulate(kem_key).map_err(|e| DaemonError::MacVerificationFailed(e.to_string()))?;
        let mut headers = credential_headers(credential, repo.as_str())?;
        headers.insert(
            "accept-signature",
            HeaderValue::from_str(&format_mac_request(MacProfile::Commit, &enc.key_share))
                .map_err(|e| DaemonError::Store(e.to_string()))?,
        );

        let req = self
            .http
            .transport()
            .get(url)
            .headers(headers)
            .build()
            .map_err(|e| DaemonError::Fetch(e.into()))?;
        let (status, resp_headers, bytes) =
            send_bounded(self.http, req, MAX_STAR_RESPONSE_BYTES).await?;
        if !(200..300).contains(&status) {
            let (code, msg) = parse_xrpc_error(&bytes);
            return Err(DaemonError::from_repo_host_xrpc(
                status,
                code.as_deref(),
                msg,
            ));
        }

        let validated = validate_repo_star(&bytes)?;
        if validated.repo != repo.as_str()
            || SpaceId::parse(&validated.space).ok().as_ref() != Some(space)
        {
            return Err(DaemonError::MacVerificationFailed(
                "STAR metadata repo/space does not match request".into(),
            ));
        }
        let expected = CommitFields {
            ver: validated.ver,
            repo: validated.repo.clone(),
            space: validated.space.clone(),
            rev: validated.rev.clone(),
            data: validated.data,
        };
        Self::verify_commit_response_mac(
            &resp_headers,
            &expected,
            &enc.shared_secret,
            &enc.key_share,
        )?;
        Ok(validated)
    }

    /// Paginate `GET com.atproto.space.listBlobs` with cycle protection.
    pub async fn list_blobs(
        &self,
        pds_url: &Url,
        space: &SpaceId,
        repo: &Did,
        credential: &SpaceCredential,
    ) -> Result<Vec<Cid>, DaemonError> {
        let mut cids = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        for _ in 0..self.max_pages {
            let mut url = xrpc_url(pds_url, "com.atproto.space.listBlobs")?;
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("space", &space.space_ref());
                q.append_pair("repo", repo.as_str());
                if let Some(ref c) = cursor {
                    q.append_pair("cursor", c);
                }
            }
            let headers = credential_headers(credential, repo.as_str())?;
            let req = self
                .http
                .transport()
                .get(url)
                .headers(headers)
                .build()
                .map_err(|e| DaemonError::Fetch(e.into()))?;
            let (status, _resp_headers, bytes) =
                send_bounded(self.http, req, MAX_JSON_RESPONSE_BYTES).await?;
            if !(200..300).contains(&status) {
                let (code, msg) = parse_xrpc_error(&bytes);
                return Err(DaemonError::from_repo_host_xrpc(
                    status,
                    code.as_deref(),
                    msg,
                ));
            }
            let page: ListBlobsOutput = serde_json::from_slice(&bytes)
                .map_err(|e| DaemonError::Store(format!("invalid listBlobs JSON: {e}")))?;
            for raw in page.cids {
                let cid = (!raw.contains('/'))
                    .then(|| Cid::try_from(raw.as_str()).ok())
                    .flatten()
                    .filter(|c| c.to_string() == raw)
                    .ok_or_else(|| DaemonError::InvalidSyntax {
                        kind: "cid",
                        value: raw,
                    })?;
                cids.push(cid);
            }
            match page.cursor {
                Some(next) if !next.is_empty() => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(DaemonError::PaginationLimit(
                            "listBlobs cursor cycle".into(),
                        ));
                    }
                    cursor = Some(next);
                }
                _ => return Ok(cids),
            }
        }
        Err(DaemonError::PaginationLimit(
            "listBlobs exceeded page cap".into(),
        ))
    }

    /// Fetch a single blob (`GET com.atproto.space.getBlob`) and verify its
    /// CIDv1 raw (`0x55`) SHA-256 digest before returning.
    pub async fn get_blob(
        &self,
        pds_url: &Url,
        space: &SpaceId,
        repo: &Did,
        cid: &Cid,
        credential: &SpaceCredential,
    ) -> Result<Bytes, DaemonError> {
        let mut url = xrpc_url(pds_url, "com.atproto.space.getBlob")?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("space", &space.space_ref());
            q.append_pair("repo", repo.as_str());
            q.append_pair("cid", &cid.to_string());
        }
        let headers = credential_headers(credential, repo.as_str())?;
        let req = self
            .http
            .transport()
            .get(url)
            .headers(headers)
            .build()
            .map_err(|e| DaemonError::Fetch(e.into()))?;
        let (status, _resp_headers, bytes) =
            send_bounded(self.http, req, MAX_BLOB_RESPONSE_BYTES).await?;
        if !(200..300).contains(&status) {
            let (code, msg) = parse_xrpc_error(&bytes);
            return Err(DaemonError::from_repo_host_xrpc(
                status,
                code.as_deref(),
                msg,
            ));
        }
        let actual = rsky_common::ipld::sha256_to_cid(Sha256::digest(&bytes).to_vec());
        if &actual != cid {
            return Err(DaemonError::BlobCidMismatch {
                expected: cid.to_string(),
                actual: actual.to_string(),
            });
        }
        Ok(Bytes::from(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SecretString;
    use chrono::Utc;
    use rsky_identity::safe_fetch::NetworkPolicy;
    use rsky_space::star::{encode_repo_star, StarFraming};
    use serde_json::json;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn dummy_cred() -> SpaceCredential {
        let (key, did_key) = rsky_space::generate_credential_key();
        let now = Utc::now().timestamp() as u64;
        SpaceCredential {
            jwt: SecretString::new("tok"),
            jti: "jti-1".into(),
            signing_key: key,
            credential_key: did_key,
            iat: now,
            exp: now + 3600,
        }
    }

    fn dummy_kem_key() -> String {
        let (_, did_key) = rsky_space::generate_credential_key();
        did_key
    }

    #[tokio::test]
    async fn list_repo_ops_errors_and_pagination_limits() {
        let server = MockServer::start().await;
        let http =
            SafeClient::new(NetworkPolicy::PERMISSIVE, std::time::Duration::from_secs(5)).unwrap();
        let host = HttpRepoHost {
            http: &http,
            max_pages: 2,
        };
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:web:auth.test/com.example.f/main").unwrap();
        let repo = Did::parse("did:web:alice.test").unwrap();
        let cred = dummy_cred();
        let kem = dummy_kem_key();

        // Cursor cycle.
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"ops": [], "cursor": "loop"})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_repo_ops(&url, &space, &repo, &kem, &cred, None)
                .await,
            Err(DaemonError::PaginationLimit(_))
        ));

        // Page cap exceeded.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .and(query_param("cursor", "c1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"ops": [], "cursor": "c2"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"ops": [], "cursor": "c1"})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_repo_ops(&url, &space, &repo, &kem, &cred, None)
                .await,
            Err(DaemonError::PaginationLimit(_))
        ));

        // Terminal page missing commit.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"ops": []})))
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_repo_ops(&url, &space, &repo, &kem, &cred, None)
                .await,
            Err(DaemonError::Diverged(_))
        ));

        // Commit data wrong length.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "ops": [],
                "commit": {
                    "ver": 1,
                    "repo": repo.as_str(),
                    "space": space.space_ref(),
                    "rev": "3jzfcijpj2z2a",
                    "data": {"$bytes": "AAAA"}
                }
            })))
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_repo_ops(&url, &space, &repo, &kem, &cred, None)
                .await,
            Err(DaemonError::Diverged(_))
        ));

        // Commit repo/space mismatch.
        server.reset().await;
        let data_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, [0u8; 32]);
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "ops": [],
                "commit": {
                    "ver": 1,
                    "repo": "did:plc:other",
                    "space": space.space_ref(),
                    "rev": "3jzfcijpj2z2a",
                    "data": {"$bytes": data_b64}
                }
            })))
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_repo_ops(&url, &space, &repo, &kem, &cred, None)
                .await,
            Err(DaemonError::MacVerificationFailed(_))
        ));
    }

    #[tokio::test]
    async fn get_repo_error_and_metadata_mismatch() {
        let server = MockServer::start().await;
        let http =
            SafeClient::new(NetworkPolicy::PERMISSIVE, std::time::Duration::from_secs(5)).unwrap();
        let host = HttpRepoHost::new(&http);
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:web:auth.test/com.example.f/main").unwrap();
        let repo = Did::parse("did:web:alice.test").unwrap();
        let cred = dummy_cred();
        let kem = dummy_kem_key();

        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.getRepo"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "RepoNotFound", "message": "empty"})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            host.get_repo(&url, &space, &repo, &kem, &cred).await,
            Err(DaemonError::RepoNotFound)
        ));

        // Valid framed STAR for a different repo triggers mismatch.
        server.reset().await;
        let empty_data = rsky_space::lthash::LtHash::new().hash();
        let star = encode_repo_star(
            StarFraming::Framed,
            &space.space_ref(),
            "did:web:other.test",
            "3jzfcijpj2z2a",
            &empty_data,
            Vec::new(),
        )
        .unwrap();
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.getRepo"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(star))
            .mount(&server)
            .await;
        let err = host
            .get_repo(&url, &space, &repo, &kem, &cred)
            .await
            .unwrap_err();
        assert!(
            matches!(err, DaemonError::MacVerificationFailed(_)),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn list_blobs_ok_errors_and_pagination_limits() {
        let server = MockServer::start().await;
        let http =
            SafeClient::new(NetworkPolicy::PERMISSIVE, std::time::Duration::from_secs(5)).unwrap();
        let host = HttpRepoHost {
            http: &http,
            max_pages: 2,
        };
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:web:auth.test/com.example.f/main").unwrap();
        let repo = Did::parse("did:web:alice.test").unwrap();
        let cred = dummy_cred();

        // Non-2xx error.
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listBlobs"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "RepoTakendown", "message": "td"})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_blobs(&url, &space, &repo, &cred).await,
            Err(DaemonError::RepoTakendown)
        ));

        // Invalid CID in response.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listBlobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"cids": ["not-a-cid"]})))
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_blobs(&url, &space, &repo, &cred).await,
            Err(DaemonError::InvalidSyntax { kind: "cid", .. })
        ));

        // Happy empty terminal page.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listBlobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"cids": []})))
            .mount(&server)
            .await;
        assert!(host
            .list_blobs(&url, &space, &repo, &cred)
            .await
            .unwrap()
            .is_empty());

        // Page cap exceeded with distinct cursors.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listBlobs"))
            .and(query_param("cursor", "c1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"cids": [], "cursor": "c2"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listBlobs"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"cids": [], "cursor": "c1"})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_blobs(&url, &space, &repo, &cred).await,
            Err(DaemonError::PaginationLimit(_))
        ));
    }
}
