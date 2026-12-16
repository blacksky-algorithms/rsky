use crate::auth::SyncAssertions;
use crate::client::{
    credential_headers, parse_xrpc_error, send_bounded, xrpc_url, MAX_JSON_RESPONSE_BYTES,
    MAX_PAGINATION_PAGES,
};
use crate::error::DaemonError;
use crate::types::{NotifyConfig, SecretString, SpaceCredential, Tid};
use rsky_identity::safe_fetch::SafeClient;
use rsky_lexicon::com::atproto::space::{
    AuthorizeSpaceSyncInput, AuthorizeSpaceSyncOutput, ListWritersOutput, SpaceSyncNotify,
    WriterEntry,
};
use rsky_space::credential;
use rsky_space::SpaceId;
use std::collections::HashSet;
use url::Url;

/// Stateless 0016-beta space-host HTTP client (`authorizeSpaceSync`, `listWriters`).
pub struct HttpSpaceHost<'a> {
    http: &'a SafeClient,
    max_pages: usize,
}

impl<'a> HttpSpaceHost<'a> {
    #[must_use]
    pub fn new(http: &'a SafeClient) -> Self {
        Self {
            http,
            max_pages: MAX_PAGINATION_PAGES,
        }
    }

    /// Call `POST com.atproto.space.authorizeSpaceSync` with a freshly generated
    /// ephemeral P-256 `credentialKey`.
    pub async fn authorize_space_sync(
        &self,
        pds_url: &Url,
        space: &SpaceId,
        assertions: &SyncAssertions,
        notify: Option<&NotifyConfig>,
    ) -> Result<(SpaceCredential, Option<Tid>), DaemonError> {
        let (signing_key, credential_key) = rsky_space::generate_credential_key();
        let body = AuthorizeSpaceSyncInput {
            space: space.space_ref(),
            credential_key: credential_key.clone(),
            delegation_token: assertions
                .delegation_token
                .as_ref()
                .map(|s| s.as_str().to_string()),
            client_attestation: assertions
                .client_attestation
                .as_ref()
                .map(|s| s.as_str().to_string()),
            notify: notify.map(|n| SpaceSyncNotify {
                endpoint: n.endpoint.as_str().trim_end_matches('/').to_string(),
                token: n.token.as_str().to_string(),
            }),
        };
        let url = xrpc_url(pds_url, "com.atproto.space.authorizeSpaceSync")?;
        let req = self
            .http
            .transport()
            .post(url)
            .json(&body)
            .build()
            .map_err(|e| DaemonError::Fetch(e.into()))?;
        let (status, _headers, bytes) =
            send_bounded(self.http, req, MAX_JSON_RESPONSE_BYTES).await?;
        if !(200..300).contains(&status) {
            let (code, msg) = parse_xrpc_error(&bytes);
            return Err(DaemonError::from_space_host_xrpc(
                status,
                code.as_deref(),
                msg,
            ));
        }
        let out: AuthorizeSpaceSyncOutput = serde_json::from_slice(&bytes)
            .map_err(|e| DaemonError::Store(format!("invalid authorizeSpaceSync JSON: {e}")))?;
        let decoded = credential::decode(&out.credential)?;
        if decoded.header.typ != credential::CREDENTIAL_TYP
            || decoded.claims.iss != space.authority
            || SpaceId::parse(&decoded.claims.sub).ok().as_ref() != Some(space)
            || decoded.claims.cnf.as_ref().and_then(|c| c.kid.as_deref())
                != Some(credential_key.as_str())
            || decoded.claims.exp <= decoded.claims.iat
        {
            return Err(DaemonError::Protocol(rsky_space::SpaceError::InvalidClaim(
                "authorizeSpaceSync credential claims failed validation".into(),
            )));
        }
        let space_rev = out
            .space_rev
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(Tid::parse)
            .transpose()?;
        let cred = SpaceCredential {
            jwt: SecretString::new(out.credential),
            jti: decoded.claims.jti,
            iat: decoded.claims.iat,
            exp: decoded.claims.exp,
            signing_key,
            credential_key,
        };
        Ok((cred, space_rev))
    }

    /// Paginate `GET com.atproto.space.listWriters` from `cursor` with cycle protection.
    pub async fn list_writers(
        &self,
        pds_url: &Url,
        space: &SpaceId,
        credential: &SpaceCredential,
        mut cursor: Option<String>,
    ) -> Result<Vec<WriterEntry>, DaemonError> {
        let mut all = Vec::new();
        let mut seen_cursors: HashSet<String> = HashSet::new();
        if let Some(ref initial) = cursor {
            seen_cursors.insert(initial.clone());
        }
        for _ in 0..self.max_pages {
            let mut url = xrpc_url(pds_url, "com.atproto.space.listWriters")?;
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("space", &space.space_ref());
                q.append_pair("limit", "100");
                if let Some(ref c) = cursor {
                    q.append_pair("cursor", c);
                }
            }
            let headers = credential_headers(credential, &space.authority)?;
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
                return Err(DaemonError::from_space_host_xrpc(
                    status,
                    code.as_deref(),
                    msg,
                ));
            }
            let page: ListWritersOutput = serde_json::from_slice(&bytes)
                .map_err(|e| DaemonError::Store(format!("invalid listWriters JSON: {e}")))?;
            all.extend(page.repos);
            match page.cursor {
                Some(next) if !next.is_empty() => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(DaemonError::PaginationLimit(
                            "listWriters cursor cycle".into(),
                        ));
                    }
                    cursor = Some(next);
                }
                _ => return Ok(all),
            }
        }
        Err(DaemonError::PaginationLimit(
            "listWriters exceeded page cap".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SpaceCredential;
    use chrono::Utc;
    use rsky_identity::safe_fetch::NetworkPolicy;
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

    #[tokio::test]
    async fn list_writers_errors_cycle_and_page_cap() {
        let server = MockServer::start().await;
        let http =
            SafeClient::new(NetworkPolicy::PERMISSIVE, std::time::Duration::from_secs(5)).unwrap();
        let host = HttpSpaceHost {
            http: &http,
            max_pages: 2,
        };
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let cred = dummy_cred();

        // Non-2xx error mapping.
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "SpaceDeleted", "message": "gone"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_writers(&url, &space, &cred, None).await,
            Err(DaemonError::SpaceDeleted)
        ));

        // Cursor cycle detection.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"repos": [], "cursor": "loop"})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_writers(&url, &space, &cred, None).await,
            Err(DaemonError::PaginationLimit(_))
        ));

        // Page cap exceeded with distinct cursors (starting from Some("c0") to test initial cursor seeding).
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .and(query_param("cursor", "c1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"repos": [], "cursor": "c2"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"repos": [], "cursor": "c1"})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            host.list_writers(&url, &space, &cred, Some("c0".into()))
                .await,
            Err(DaemonError::PaginationLimit(_))
        ));

        // authorizeSpaceSync returning mismatched cnf.kid fails claim validation.
        server.reset().await;
        let h = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            serde_json::to_vec(&json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}))
                .unwrap(),
        );
        let p = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            serde_json::to_vec(&json!({
                "iss": space.authority,
                "sub": space.space_ref(),
                "jti": "j1",
                "iat": 1,
                "exp": 4102444800u64,
                "cnf": {"kid": "did:key:wrong"}
            }))
            .unwrap(),
        );
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"credential": format!("{h}.{p}.sig")})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            host.authorize_space_sync(&url, &space, &SyncAssertions::default(), None)
                .await,
            Err(DaemonError::Protocol(_))
        ));
    }
}
