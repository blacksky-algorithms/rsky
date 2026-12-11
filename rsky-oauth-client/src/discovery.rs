use crate::error::OAuthClientError;
use crate::types::{AuthorizationServerMetadata, ProtectedResourceMetadata};
use reqwest::header::CONTENT_TYPE;
use reqwest::StatusCode;
use rsky_identity::safe_fetch::{Redirects, SafeClient};
use rsky_identity::types::DidDocument;
use rsky_identity::IdResolver;
use rsky_oauth::types::{
    AUTH_METHOD_NONE, AUTH_METHOD_PRIVATE_KEY_JWT, CODE_CHALLENGE_METHOD_S256,
    GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, RESPONSE_TYPE_CODE, SCOPE_ATPROTO,
};
use rsky_syntax::did::is_valid_atproto_did;
use rsky_syntax::handle::normalize_and_ensure_valid_handle;
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use url::Url;

pub(crate) const MAX_METADATA_BYTES: usize = 1 << 20;
const PROTECTED_RESOURCE_PATH: &str = "/.well-known/oauth-protected-resource";
const AUTH_SERVER_PATH: &str = "/.well-known/oauth-authorization-server";
const PDS_SERVICE_FRAGMENT: &str = "#atproto_pds";
const PDS_SERVICE_TYPE: &str = "AtprotoPersonalDataServer";
const REQUIRED_ALG: &str = "ES256";

#[async_trait::async_trait]
pub trait IdentityResolver: Send + Sync {
    async fn resolve_handle(&self, handle: &str) -> Result<Option<String>, String>;
    async fn resolve_did(&self, did: &str) -> Result<Option<DidDocument>, String>;
}

#[async_trait::async_trait]
impl IdentityResolver for IdResolver {
    async fn resolve_handle(&self, handle: &str) -> Result<Option<String>, String> {
        let mut resolver = self.handle.clone();
        // `HandleResolver::resolve` absorbs lookup errors and returns Ok(None).
        Ok(resolver.resolve(&handle.to_string()).await.ok().flatten())
    }

    async fn resolve_did(&self, did: &str) -> Result<Option<DidDocument>, String> {
        self.did
            .resolve_no_cache(did)
            .await
            .map_err(|err| err.to_string())
    }
}

fn strip_single_trailing_slash(value: &str) -> &str {
    value.strip_suffix('/').unwrap_or(value)
}

fn is_json_content_type(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
}

async fn fetch_json_document<T: DeserializeOwned>(
    safe_client: &SafeClient,
    url: &str,
) -> Result<T, OAuthClientError> {
    let parsed = safe_client.checked(url)?;
    let response = safe_client.get(parsed, Redirects::None).await?;
    if response.status() != StatusCode::OK {
        return Err(OAuthClientError::Discovery(format!(
            "{url} returned HTTP {} (expected 200)",
            response.status().as_u16()
        )));
    }
    if !is_json_content_type(response.headers()) {
        return Err(OAuthClientError::Discovery(format!(
            "{url} did not return application/json content-type"
        )));
    }
    let (_, body) = SafeClient::read_bounded(response, MAX_METADATA_BYTES).await?;
    serde_json::from_slice(&body).map_err(|err| {
        OAuthClientError::Discovery(format!("invalid metadata JSON from {url}: {err}"))
    })
}

pub(crate) fn validate_origin_url(
    raw: &str,
    safe_client: &SafeClient,
) -> Result<String, OAuthClientError> {
    let parsed = safe_client.checked(raw)?;
    let origin = parsed.origin().ascii_serialization();
    if raw != origin {
        return Err(OAuthClientError::Discovery(format!(
            "expected simple origin URL without path, query, fragment, or default port: {raw}"
        )));
    }
    Ok(origin)
}

fn check_endpoint_url(
    safe_client: &SafeClient,
    raw: &str,
    field: &str,
) -> Result<Url, OAuthClientError> {
    let parsed = safe_client.checked(raw)?;
    if parsed.fragment().is_some() {
        return Err(OAuthClientError::Discovery(format!(
            "{field} must not contain a fragment"
        )));
    }
    Ok(parsed)
}

pub async fn fetch_protected_resource_metadata(
    safe_client: &SafeClient,
    pds_url: &str,
) -> Result<(String, ProtectedResourceMetadata), OAuthClientError> {
    let pds_origin = validate_origin_url(strip_single_trailing_slash(pds_url), safe_client)?;
    let url = format!("{pds_origin}{PROTECTED_RESOURCE_PATH}");
    let metadata: ProtectedResourceMetadata = fetch_json_document(safe_client, &url).await?;
    if metadata.resource != pds_origin {
        return Err(OAuthClientError::Discovery(format!(
            "protected resource mismatch: expected {pds_origin}, got {}",
            metadata.resource
        )));
    }
    if metadata.authorization_servers.len() != 1 {
        return Err(OAuthClientError::Discovery(format!(
            "{pds_origin} must list exactly one authorization_servers entry, found {}",
            metadata.authorization_servers.len()
        )));
    }
    let _ = validate_origin_url(&metadata.authorization_servers[0], safe_client)?;
    Ok((pds_origin, metadata))
}

pub async fn fetch_authorization_server_metadata(
    safe_client: &SafeClient,
    issuer_url: &str,
) -> Result<AuthorizationServerMetadata, OAuthClientError> {
    let issuer = validate_origin_url(issuer_url, safe_client)?;
    let url = format!("{issuer}{AUTH_SERVER_PATH}");
    let metadata: AuthorizationServerMetadata = fetch_json_document(safe_client, &url).await?;
    validate_authorization_server_metadata(&metadata, &issuer, safe_client)?;
    Ok(metadata)
}

pub fn validate_authorization_server_metadata(
    metadata: &AuthorizationServerMetadata,
    expected_issuer: &str,
    safe_client: &SafeClient,
) -> Result<(), OAuthClientError> {
    let issuer = validate_origin_url(&metadata.issuer, safe_client)?;
    if issuer != expected_issuer {
        return Err(OAuthClientError::Discovery(format!(
            "authorization server issuer mismatch: expected {expected_issuer}, got {issuer}"
        )));
    }
    let authorize = check_endpoint_url(
        safe_client,
        &metadata.authorization_endpoint,
        "authorization_endpoint",
    )?;
    if authorize
        .query_pairs()
        .any(|(key, _)| key == "client_id" || key == "request_uri")
    {
        return Err(OAuthClientError::Discovery(
            "authorization_endpoint must not contain client_id or request_uri query parameters"
                .to_string(),
        ));
    }
    check_endpoint_url(safe_client, &metadata.token_endpoint, "token_endpoint")?;
    check_endpoint_url(
        safe_client,
        &metadata.pushed_authorization_request_endpoint,
        "pushed_authorization_request_endpoint",
    )?;
    if let Some(revocation) = metadata.revocation_endpoint.as_deref() {
        check_endpoint_url(safe_client, revocation, "revocation_endpoint")?;
    }

    require_contains(
        &metadata.response_types_supported,
        RESPONSE_TYPE_CODE,
        "response_types_supported",
    )?;
    require_contains(
        &metadata.grant_types_supported,
        GRANT_AUTHORIZATION_CODE,
        "grant_types_supported",
    )?;
    require_contains(
        &metadata.grant_types_supported,
        GRANT_REFRESH_TOKEN,
        "grant_types_supported",
    )?;
    require_contains(
        &metadata.code_challenge_methods_supported,
        CODE_CHALLENGE_METHOD_S256,
        "code_challenge_methods_supported",
    )?;
    require_contains(
        &metadata.token_endpoint_auth_methods_supported,
        AUTH_METHOD_NONE,
        "token_endpoint_auth_methods_supported",
    )?;
    require_contains(
        &metadata.token_endpoint_auth_methods_supported,
        AUTH_METHOD_PRIVATE_KEY_JWT,
        "token_endpoint_auth_methods_supported",
    )?;
    forbid_none_alg(
        &metadata.token_endpoint_auth_signing_alg_values_supported,
        "token_endpoint_auth_signing_alg_values_supported",
    )?;
    require_contains(
        &metadata.token_endpoint_auth_signing_alg_values_supported,
        REQUIRED_ALG,
        "token_endpoint_auth_signing_alg_values_supported",
    )?;
    require_contains(
        &metadata.scopes_supported,
        SCOPE_ATPROTO,
        "scopes_supported",
    )?;
    if !metadata.authorization_response_iss_parameter_supported {
        return Err(OAuthClientError::Discovery(
            "authorization_response_iss_parameter_supported must be true".to_string(),
        ));
    }
    if !metadata.require_pushed_authorization_requests {
        return Err(OAuthClientError::Discovery(
            "require_pushed_authorization_requests must be true".to_string(),
        ));
    }
    forbid_none_alg(
        &metadata.dpop_signing_alg_values_supported,
        "dpop_signing_alg_values_supported",
    )?;
    require_contains(
        &metadata.dpop_signing_alg_values_supported,
        REQUIRED_ALG,
        "dpop_signing_alg_values_supported",
    )?;
    if metadata.require_request_uri_registration == Some(false) {
        return Err(OAuthClientError::Discovery(
            "require_request_uri_registration must not be false".to_string(),
        ));
    }
    if !metadata.client_id_metadata_document_supported {
        return Err(OAuthClientError::Discovery(
            "client_id_metadata_document_supported must be true".to_string(),
        ));
    }
    Ok(())
}

fn forbid_none_alg(values: &[String], field: &str) -> Result<(), OAuthClientError> {
    if values
        .iter()
        .any(|alg| alg.eq_ignore_ascii_case(AUTH_METHOD_NONE))
    {
        return Err(OAuthClientError::Discovery(format!(
            "{field} must not include \"none\""
        )));
    }
    Ok(())
}

fn require_contains(
    values: &[String],
    expected: &str,
    field: &str,
) -> Result<(), OAuthClientError> {
    if values.iter().any(|value| value == expected) {
        Ok(())
    } else {
        Err(OAuthClientError::Discovery(format!(
            "{field} must include \"{expected}\""
        )))
    }
}

pub(crate) fn verify_protected_resource(
    metadata: &AuthorizationServerMetadata,
    expected_resource: &str,
) -> Result<(), OAuthClientError> {
    if let Some(protected) = metadata.protected_resources.as_deref() {
        if !protected.iter().any(|res| res == expected_resource) {
            return Err(OAuthClientError::Discovery(format!(
                "authorization server {} does not list protected resource {expected_resource}",
                metadata.issuer
            )));
        }
    }
    Ok(())
}

pub async fn discover_authorization_server(
    safe_client: &SafeClient,
    pds_url: &str,
) -> Result<AuthorizationServerMetadata, OAuthClientError> {
    let (_, resource) = fetch_protected_resource_metadata(safe_client, pds_url).await?;
    let metadata =
        fetch_authorization_server_metadata(safe_client, &resource.authorization_servers[0])
            .await?;
    verify_protected_resource(&metadata, &resource.resource)?;
    Ok(metadata)
}

fn normalize_server_input(server_url: &str) -> Cow<'_, str> {
    let trimmed = strip_single_trailing_slash(server_url.trim());
    if trimmed.is_empty() || trimmed.contains("://") {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(format!("https://{}", trimmed.to_ascii_lowercase()))
    }
}

pub async fn discover_from_server_url(
    safe_client: &SafeClient,
    server_url: &str,
) -> Result<(AuthorizationServerMetadata, Option<String>), OAuthClientError> {
    let normalized = normalize_server_input(server_url);
    let origin = validate_origin_url(&normalized, safe_client)?;
    match fetch_protected_resource_metadata(safe_client, &origin).await {
        Ok((_, resource)) => {
            // Once PRM succeeds, its named authorization server is authoritative; do not fall back.
            let metadata = fetch_authorization_server_metadata(
                safe_client,
                &resource.authorization_servers[0],
            )
            .await?;
            verify_protected_resource(&metadata, &resource.resource)?;
            Ok((metadata, Some(origin)))
        }
        Err(first_err) => {
            tracing::debug!(server = %origin, error = %first_err, "PRM failed; falling back to AS");
            let metadata = fetch_authorization_server_metadata(safe_client, &origin).await?;
            Ok((metadata, None))
        }
    }
}

pub(crate) fn extract_pds_url(
    doc: &DidDocument,
    safe_client: &SafeClient,
) -> Result<String, OAuthClientError> {
    let qualified_id = format!("{}{PDS_SERVICE_FRAGMENT}", doc.id);
    let endpoint = doc
        .service
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|service| {
            service.r#type == PDS_SERVICE_TYPE
                && (service.id == PDS_SERVICE_FRAGMENT || service.id == qualified_id)
        })
        .map(|service| service.service_endpoint.as_str())
        .ok_or_else(|| {
            OAuthClientError::Identity(format!(
                "DID document {} has no #atproto_pds service",
                doc.id
            ))
        })?;
    let parsed = safe_client.checked(endpoint)?;
    Ok(parsed.origin().ascii_serialization())
}

pub(crate) fn did_doc_claims_handle(doc: &DidDocument, handle: &str) -> bool {
    doc.also_known_as
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find_map(|aka| aka.strip_prefix("at://"))
        .is_some_and(|claimed| claimed.eq_ignore_ascii_case(handle))
}

async fn resolve_did_doc(
    identity: &dyn IdentityResolver,
    did: &str,
) -> Result<DidDocument, OAuthClientError> {
    if !is_valid_atproto_did(did) {
        return Err(OAuthClientError::Identity(format!("invalid DID: {did}")));
    }
    let doc = identity
        .resolve_did(did)
        .await
        .map_err(|err| OAuthClientError::Identity(format!("failed to resolve {did}: {err}")))?
        .ok_or_else(|| OAuthClientError::Identity(format!("DID document not found for {did}")))?;
    if doc.id != did {
        return Err(OAuthClientError::Identity(format!(
            "DID document id {} does not match requested DID {did}",
            doc.id
        )));
    }
    Ok(doc)
}

pub(crate) async fn resolve_account_pds(
    safe_client: &SafeClient,
    identity: &dyn IdentityResolver,
    raw_account: &str,
) -> Result<(String, String, String), OAuthClientError> {
    let account = raw_account.trim().trim_start_matches('@');
    if account.is_empty() {
        return Err(OAuthClientError::Identity(
            "account identifier must not be empty".to_string(),
        ));
    }
    if account.starts_with("did:") {
        let doc = resolve_did_doc(identity, account).await?;
        let pds = extract_pds_url(&doc, safe_client)?;
        return Ok((doc.id.clone(), pds, doc.id));
    }
    let handle = normalize_and_ensure_valid_handle(account)
        .map_err(|_| OAuthClientError::Identity(format!("invalid handle syntax: {account}")))?;
    let did = identity
        .resolve_handle(&handle)
        .await
        .map_err(|err| {
            OAuthClientError::Identity(format!("failed to resolve handle {handle}: {err}"))
        })?
        .ok_or_else(|| OAuthClientError::Identity(format!("could not resolve handle {handle}")))?;
    let doc = resolve_did_doc(identity, &did).await?;
    if !did_doc_claims_handle(&doc, &handle) {
        return Err(OAuthClientError::Identity(format!(
            "DID document for {did} does not bidirectionally claim handle {handle}"
        )));
    }
    let pds = extract_pds_url(&doc, safe_client)?;
    Ok((did, pds, handle))
}

pub async fn verify_subject_issuer(
    safe_client: &SafeClient,
    identity: &dyn IdentityResolver,
    sub: &str,
    expected_issuer: &str,
) -> Result<(String, AuthorizationServerMetadata), OAuthClientError> {
    let doc = resolve_did_doc(identity, sub).await?;
    let pds_url = extract_pds_url(&doc, safe_client)?;
    let metadata = discover_authorization_server(safe_client, &pds_url).await?;
    if metadata.issuer != expected_issuer {
        return Err(OAuthClientError::IssuerMismatch {
            sub: sub.to_string(),
            expected: expected_issuer.to_string(),
            actual: metadata.issuer,
        });
    }
    Ok((pds_url, metadata))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        did_doc_json, valid_as_metadata, MockResponse, MockServer, TEST_DID_ALICE, TEST_DID_BOB,
        TEST_DID_BROKEN, TEST_DID_MISSING, TEST_DID_OTHER,
    };
    use rsky_identity::safe_fetch::NetworkPolicy;
    use rsky_identity::types::{IdentityResolverOpts, Service};
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Duration;

    fn permissive_client() -> SafeClient {
        SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(5)).unwrap()
    }

    fn public_client() -> SafeClient {
        SafeClient::new(NetworkPolicy::PUBLIC, Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn normalize_server_input_prepends_https_when_scheme_absent() {
        assert_eq!(normalize_server_input("bsky.social"), "https://bsky.social");
        assert_eq!(normalize_server_input("Bsky.Social"), "https://bsky.social");
        assert_eq!(
            normalize_server_input("  BSKY.SOCIAL/  "),
            "https://bsky.social"
        );
        assert_eq!(
            normalize_server_input("Bsky.Social:8443"),
            "https://bsky.social:8443"
        );
        assert_eq!(
            normalize_server_input("https://bsky.social/"),
            "https://bsky.social"
        );
        assert_eq!(
            normalize_server_input("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_server_input("ftp://bsky.social"),
            "ftp://bsky.social"
        );
        assert_eq!(normalize_server_input(""), "");
    }

    #[test]
    fn origin_url_validation_rules() {
        let public = public_client();
        assert_eq!(
            validate_origin_url("https://pds.example.com", &public).unwrap(),
            "https://pds.example.com"
        );
        assert_eq!(
            validate_origin_url("https://pds.example.com:8443", &public).unwrap(),
            "https://pds.example.com:8443"
        );
        for bad in [
            "https://pds.example.com/",
            "https://pds.example.com:443",
            "https://pds.example.com/path",
            "https://pds.example.com?q=1",
            "https://pds.example.com#frag",
        ] {
            assert!(matches!(
                validate_origin_url(bad, &public).unwrap_err(),
                OAuthClientError::Discovery(_)
            ));
        }
        for refused in [
            "http://pds.example.com",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://user:pass@pds.example.com",
        ] {
            assert!(matches!(
                validate_origin_url(refused, &public).unwrap_err(),
                OAuthClientError::Fetch(_)
            ));
        }

        let permissive = permissive_client();
        assert_eq!(
            validate_origin_url("http://127.0.0.1:9000", &permissive).unwrap(),
            "http://127.0.0.1:9000"
        );
        assert!(matches!(
            validate_origin_url("http://127.0.0.1:80", &permissive).unwrap_err(),
            OAuthClientError::Discovery(_)
        ));
    }

    #[test]
    fn authorization_server_metadata_validation_matrix() {
        let public = public_client();
        let issuer = "https://as.example.com";
        let base = valid_as_metadata(issuer);
        validate_authorization_server_metadata(&base, issuer, &public).unwrap();
        assert_eq!(base.clone(), base);
        assert!(!format!("{base:?}").is_empty());

        let mut omitted_req_uri_reg = base.clone();
        omitted_req_uri_reg.require_request_uri_registration = None;
        omitted_req_uri_reg.revocation_endpoint = None;
        validate_authorization_server_metadata(&omitted_req_uri_reg, issuer, &public).unwrap();

        let mutate_and_expect_discovery = |mutate: fn(&mut AuthorizationServerMetadata)| {
            let mut m = base.clone();
            mutate(&mut m);
            assert!(matches!(
                validate_authorization_server_metadata(&m, issuer, &public).unwrap_err(),
                OAuthClientError::Discovery(_)
            ));
        };

        mutate_and_expect_discovery(|m| m.issuer = "https://other.example.com".to_string());
        mutate_and_expect_discovery(|m| m.issuer = "https://as.example.com/sub".to_string());
        mutate_and_expect_discovery(|m| {
            m.authorization_endpoint = "https://as.example.com/oauth/authorize#frag".to_string()
        });
        mutate_and_expect_discovery(|m| {
            m.authorization_endpoint =
                "https://as.example.com/oauth/authorize?client_id=evil".to_string()
        });
        mutate_and_expect_discovery(|m| {
            m.authorization_endpoint =
                "https://as.example.com/oauth/authorize?request_uri=urn:evil".to_string()
        });
        mutate_and_expect_discovery(|m| {
            m.token_endpoint = "https://as.example.com/oauth/token#frag".to_string()
        });
        mutate_and_expect_discovery(|m| {
            m.pushed_authorization_request_endpoint =
                "https://as.example.com/oauth/par#frag".to_string()
        });
        mutate_and_expect_discovery(|m| {
            m.revocation_endpoint = Some("https://as.example.com/oauth/revoke#frag".to_string())
        });
        mutate_and_expect_discovery(|m| m.response_types_supported = vec!["token".to_string()]);
        mutate_and_expect_discovery(|m| {
            m.grant_types_supported = vec!["authorization_code".to_string()]
        });
        mutate_and_expect_discovery(|m| {
            m.grant_types_supported = vec!["refresh_token".to_string()]
        });
        mutate_and_expect_discovery(|m| {
            m.code_challenge_methods_supported = vec!["plain".to_string()]
        });
        mutate_and_expect_discovery(|m| {
            m.token_endpoint_auth_methods_supported = vec!["none".to_string()]
        });
        mutate_and_expect_discovery(|m| {
            m.token_endpoint_auth_methods_supported = vec!["private_key_jwt".to_string()]
        });
        mutate_and_expect_discovery(|m| {
            m.token_endpoint_auth_signing_alg_values_supported =
                vec!["ES256".to_string(), "NONE".to_string()]
        });
        mutate_and_expect_discovery(|m| {
            m.token_endpoint_auth_signing_alg_values_supported = vec!["RS256".to_string()]
        });
        mutate_and_expect_discovery(|m| m.scopes_supported = vec!["openid".to_string()]);
        mutate_and_expect_discovery(|m| m.authorization_response_iss_parameter_supported = false);
        mutate_and_expect_discovery(|m| m.require_pushed_authorization_requests = false);
        mutate_and_expect_discovery(|m| {
            m.dpop_signing_alg_values_supported = vec!["ES256".to_string(), "None".to_string()]
        });
        mutate_and_expect_discovery(|m| {
            m.dpop_signing_alg_values_supported = vec!["RS256".to_string()]
        });
        mutate_and_expect_discovery(|m| m.require_request_uri_registration = Some(false));
        mutate_and_expect_discovery(|m| m.client_id_metadata_document_supported = false);

        for mutate in [
            (|m: &mut AuthorizationServerMetadata| {
                m.authorization_endpoint = "http://127.0.0.1/auth".to_string()
            }) as fn(&mut AuthorizationServerMetadata),
            |m| m.token_endpoint = "https://169.254.169.254/token".to_string(),
            |m| m.pushed_authorization_request_endpoint = "https://10.0.0.1/par".to_string(),
            |m| m.revocation_endpoint = Some("https://127.0.0.1/revoke".to_string()),
        ] {
            let mut m = base.clone();
            mutate(&mut m);
            assert!(matches!(
                validate_authorization_server_metadata(&m, issuer, &public).unwrap_err(),
                OAuthClientError::Fetch(_)
            ));
        }
    }

    #[tokio::test]
    async fn protected_resource_and_as_discovery_strict_http_json_and_fallback() {
        let as_server = MockServer::start(|req| match req.path() {
            AUTH_SERVER_PATH => {
                let issuer = format!("http://{}", req.header("host").unwrap());
                MockResponse::json(
                    200,
                    &serde_json::to_value(valid_as_metadata(&issuer)).unwrap(),
                )
                .with_header("Content-Type", "application/json; charset=utf-8")
            }
            _ => MockResponse::empty(404),
        })
        .await;
        let as_origin = as_server.origin.clone();

        let pds_server = MockServer::start(move |req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": pds_origin,
                    "authorization_servers": [as_origin],
                }),
            )
        })
        .await;

        let safe = permissive_client();
        let meta = discover_authorization_server(&safe, &format!("{}/", pds_server.origin))
            .await
            .unwrap();
        assert_eq!(meta.issuer, as_server.origin);

        // discover_from_server_url: PDS returns Some(pds), entryway-only returns None.
        let (from_pds, pds) = discover_from_server_url(&safe, &pds_server.origin)
            .await
            .unwrap();
        assert_eq!(from_pds.issuer, as_server.origin);
        assert_eq!(pds.as_deref(), Some(pds_server.origin.as_str()));

        let (from_as, pds) = discover_from_server_url(&safe, &as_server.origin)
            .await
            .unwrap();
        assert_eq!(from_as.issuer, as_server.origin);
        assert_eq!(pds, None);

        // When PRM succeeds and points to a broken AS, discover_from_server_url MUST fail
        // without falling back to the PDS's own /.well-known/oauth-authorization-server.
        let broken_as = MockServer::start(|_| MockResponse::empty(500)).await;
        let broken_as_origin = broken_as.origin.clone();
        let pds_pointing_to_broken_as = MockServer::start(move |req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": pds_origin,
                    "authorization_servers": [broken_as_origin],
                }),
            )
        })
        .await;
        assert!(matches!(
            discover_from_server_url(&safe, &pds_pointing_to_broken_as.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));
        assert_eq!(pds_pointing_to_broken_as.recorded().len(), 1);
        assert_eq!(
            pds_pointing_to_broken_as.recorded()[0].path(),
            PROTECTED_RESOURCE_PATH
        );

        // When AS lists protected_resources, it must include the PDS resource origin.
        let listed_pds = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let listed_pds_srv = listed_pds.clone();
        let strict_as = MockServer::start(move |req| {
            let issuer = format!("http://{}", req.header("host").unwrap());
            let mut meta = valid_as_metadata(&issuer);
            meta.protected_resources = Some(listed_pds_srv.lock().unwrap().clone());
            MockResponse::json(200, &serde_json::to_value(meta).unwrap())
        })
        .await;
        let strict_as_origin = strict_as.origin.clone();
        let pds_for_strict_as = MockServer::start(move |req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": pds_origin,
                    "authorization_servers": [strict_as_origin],
                }),
            )
        })
        .await;

        // Empty protected_resources rejects the PDS.
        assert!(matches!(
            discover_authorization_server(&safe, &pds_for_strict_as.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));
        assert!(matches!(
            discover_from_server_url(&safe, &pds_for_strict_as.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        // Listing a different PDS also rejects it.
        *listed_pds.lock().unwrap() = vec!["https://other-pds.example.test".to_string()];
        assert!(matches!(
            discover_authorization_server(&safe, &pds_for_strict_as.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        // Listing the PDS's resource origin succeeds.
        *listed_pds.lock().unwrap() = vec![pds_for_strict_as.origin.clone()];
        let strict_meta = discover_authorization_server(&safe, &pds_for_strict_as.origin)
            .await
            .unwrap();
        assert_eq!(strict_meta.issuer, strict_as.origin);
        assert_eq!(
            strict_meta.protected_resources.as_deref(),
            Some(std::slice::from_ref(&pds_for_strict_as.origin))
        );

        // Bare hostname gets https:// prepended; under public policy 127.0.0.1 is refused,
        // and under permissive policy 127.0.0.1:1 reaches transport (not InvalidUrl).
        let public = public_client();
        assert!(matches!(
            discover_from_server_url(&public, "127.0.0.1")
                .await
                .unwrap_err(),
            OAuthClientError::Fetch(rsky_identity::safe_fetch::FetchError::Refused { .. })
        ));
        assert!(matches!(
            discover_from_server_url(&safe, "127.0.0.1:1")
                .await
                .unwrap_err(),
            OAuthClientError::Fetch(rsky_identity::safe_fetch::FetchError::Transport(_))
        ));

        let non_200 = MockServer::start(|_| MockResponse::json(201, &json!({}))).await;
        assert!(matches!(
            fetch_protected_resource_metadata(&safe, &non_200.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));
        let redirect = MockServer::start(|_| {
            MockResponse::empty(302).with_header("Location", "http://127.0.0.1/other")
        })
        .await;
        assert!(matches!(
            fetch_protected_resource_metadata(&safe, &redirect.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        let wrong_ct = MockServer::start(|_| MockResponse {
            status: 200,
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: b"{}".to_vec(),
        })
        .await;
        assert!(matches!(
            fetch_protected_resource_metadata(&safe, &wrong_ct.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        let bad_json = MockServer::start(|_| MockResponse {
            status: 200,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: b"not-json".to_vec(),
        })
        .await;
        assert!(matches!(
            fetch_protected_resource_metadata(&safe, &bad_json.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));
        assert!(matches!(
            fetch_authorization_server_metadata(&safe, &bad_json.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        // Omitting `resource` is rejected per RFC 9728.
        let missing_resource = MockServer::start(|_| {
            MockResponse::json(
                200,
                &json!({
                    "authorization_servers": ["https://as.example.com"],
                }),
            )
        })
        .await;
        assert!(matches!(
            fetch_protected_resource_metadata(&safe, &missing_resource.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        // Trailing slash in `resource` is rejected (must equal exact origin).
        let wrong_resource = MockServer::start(|req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": format!("{pds_origin}/"),
                    "authorization_servers": ["https://as.example.com"],
                }),
            )
        })
        .await;
        assert!(matches!(
            fetch_protected_resource_metadata(&safe, &wrong_resource.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));

        let two_as = MockServer::start(|req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": pds_origin,
                    "authorization_servers": ["https://a.example.com", "https://b.example.com"],
                }),
            )
        })
        .await;
        assert!(matches!(
            fetch_protected_resource_metadata(&safe, &two_as.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));
        let bad_as_origin = MockServer::start(|req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": pds_origin,
                    "authorization_servers": ["https://as.example.com/with-path"],
                }),
            )
        })
        .await;
        assert!(matches!(
            fetch_protected_resource_metadata(&safe, &bad_as_origin.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Discovery(_)
        ));
    }

    #[test]
    fn extract_pds_and_handle_helpers() {
        let safe = public_client();
        let doc = DidDocument {
            context: None,
            id: TEST_DID_ALICE.to_string(),
            also_known_as: Some(vec![
                "https://alice.example.test".to_string(),
                "at://Alice.Example.Test".to_string(),
                "at://old.example.test".to_string(),
            ]),
            verification_method: None,
            service: Some(vec![Service {
                id: format!("{TEST_DID_ALICE}#atproto_pds"),
                r#type: PDS_SERVICE_TYPE.to_string(),
                service_endpoint: "https://pds.example.com/".to_string(),
            }]),
        };
        assert_eq!(
            extract_pds_url(&doc, &safe).unwrap(),
            "https://pds.example.com"
        );
        for (raw, expected) in [
            ("https://pds.example.com:443", "https://pds.example.com"),
            ("https://PDS.Example.com/", "https://pds.example.com"),
            ("https://pds.example.com/prefix", "https://pds.example.com"),
            (
                "https://PDS.Example.com:8443/prefix",
                "https://pds.example.com:8443",
            ),
        ] {
            let mut variant = doc.clone();
            variant.service.as_mut().unwrap()[0].service_endpoint = raw.to_string();
            assert_eq!(extract_pds_url(&variant, &safe).unwrap(), expected);
        }
        let mut bad_scheme = doc.clone();
        bad_scheme.service.as_mut().unwrap()[0].service_endpoint =
            "http://pds.example.com".to_string();
        assert!(matches!(
            extract_pds_url(&bad_scheme, &safe).unwrap_err(),
            OAuthClientError::Fetch(_)
        ));
        // Only the first at:// entry counts; non-at:// entries before it are ignored
        // and subsequent at:// entries (e.g. old handles) are rejected.
        assert!(did_doc_claims_handle(&doc, "alice.example.test"));
        assert!(!did_doc_claims_handle(&doc, "old.example.test"));
        assert!(!did_doc_claims_handle(&doc, "bob.example.test"));

        let no_service = DidDocument {
            context: None,
            id: TEST_DID_BOB.to_string(),
            also_known_as: None,
            verification_method: None,
            service: None,
        };
        assert!(matches!(
            extract_pds_url(&no_service, &safe).unwrap_err(),
            OAuthClientError::Identity(_)
        ));
        assert!(!did_doc_claims_handle(&no_service, "bob.example.test"));
    }

    #[tokio::test]
    async fn verify_subject_issuer_handles_plc_web_and_mismatch() {
        let as_server = MockServer::start(|req| {
            let issuer = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &serde_json::to_value(valid_as_metadata(&issuer)).unwrap(),
            )
        })
        .await;
        let as_origin = as_server.origin.clone();

        let pds_server = MockServer::start(move |req| {
            let pds_origin = format!("http://{}", req.header("host").unwrap());
            MockResponse::json(
                200,
                &json!({
                    "resource": pds_origin,
                    "authorization_servers": [as_origin],
                }),
            )
        })
        .await;
        let pds_origin = pds_server.origin.clone();

        let pds_for_plc = pds_origin.clone();
        let alice_path = format!("/{}", TEST_DID_ALICE.replace(':', "%3A"));
        let broken_path = format!("/{}", TEST_DID_BROKEN.replace(':', "%3A"));
        let plc_server = MockServer::start(move |req| {
            if req.path() == alice_path {
                MockResponse::json(
                    200,
                    &did_doc_json(TEST_DID_ALICE, "alice.test", &pds_for_plc),
                )
            } else if req.path() == broken_path {
                MockResponse::empty(500)
            } else {
                MockResponse::empty(404)
            }
        })
        .await;

        let pds_for_web = pds_origin.clone();
        let web_server = MockServer::start(move |req| {
            let host = req.header("host").unwrap();
            let did = format!("did:web:{}", host.replace(':', "%3A"));
            MockResponse::json(200, &did_doc_json(&did, "web.test", &pds_for_web))
        })
        .await;

        let safe = permissive_client();
        let identity = IdResolver::new(IdentityResolverOpts {
            timeout: Some(Duration::from_secs(5)),
            plc_url: Some(plc_server.origin.clone()),
            did_cache: None,
            backup_nameservers: None,
        })
        .with_network(NetworkPolicy::PERMISSIVE);

        // Exercise IdResolver::resolve_handle with a locally-rejected label/URL (zero network I/O).
        assert_eq!(identity.resolve_handle("bad handle").await.unwrap(), None);

        let (verified_pds, verified_meta) =
            verify_subject_issuer(&safe, &identity, TEST_DID_ALICE, &as_server.origin)
                .await
                .unwrap();
        assert_eq!(verified_pds, pds_server.origin);
        assert_eq!(verified_meta.issuer, as_server.origin);

        let web_did = format!("did:web:localhost%3A{}", web_server.port);
        let (verified_web, _) =
            verify_subject_issuer(&safe, &identity, &web_did, &as_server.origin)
                .await
                .unwrap();
        assert_eq!(verified_web, pds_server.origin);

        // Custom IdentityResolver returning a mismatched doc.id must be rejected.
        let mut bad_resolver = crate::test_support::MockIdentityResolver::default();
        let wrong_doc: DidDocument =
            serde_json::from_value(did_doc_json(TEST_DID_OTHER, "other.test", &pds_origin))
                .unwrap();
        bad_resolver
            .dids
            .insert(TEST_DID_ALICE.to_string(), Ok(Some(wrong_doc)));
        assert!(matches!(
            verify_subject_issuer(&safe, &bad_resolver, TEST_DID_ALICE, &as_server.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Identity(_)
        ));

        let mismatch =
            verify_subject_issuer(&safe, &identity, TEST_DID_ALICE, "http://127.0.0.1:1")
                .await
                .unwrap_err();
        assert!(matches!(
            mismatch,
            OAuthClientError::IssuerMismatch { ref sub, ref actual, .. }
                if sub == TEST_DID_ALICE && actual == &as_server.origin
        ));

        assert!(matches!(
            verify_subject_issuer(&safe, &identity, "not-a-did", &as_server.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Identity(_)
        ));
        assert!(matches!(
            verify_subject_issuer(&safe, &identity, "did:plc:abc", &as_server.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Identity(_)
        ));
        assert!(matches!(
            verify_subject_issuer(&safe, &identity, TEST_DID_MISSING, &as_server.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Identity(_)
        ));
        assert!(matches!(
            verify_subject_issuer(&safe, &identity, TEST_DID_BROKEN, &as_server.origin)
                .await
                .unwrap_err(),
            OAuthClientError::Identity(_)
        ));
    }
}
