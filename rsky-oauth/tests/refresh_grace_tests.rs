use rsky_oauth::jwk::SigningKey;
use rsky_oauth::request::RequestData;
use rsky_oauth::token::{TokenData, TokenInfo, TOKEN_MAX_AGE};
use rsky_oauth::types::GRANT_REFRESH_TOKEN;
use rsky_oauth::{
    AccountInfo, AuthorizationRequestParameters, ClientAuth, ClientCredentials,
    ClientMetadataFetcher, DeviceAccount, DeviceData, DpopManager, DpopRequest, EcCurve,
    InMemoryReplayStore, Jwk, JwkSet, JwtClaims, JwtHeader, MemoryOAuthStore, OAuthClientMetadata,
    OAuthError, OAuthProvider, OAuthProviderConfig, OAuthStore, TokenRequest,
};
use std::sync::Arc;

const NOW: u64 = 1_700_000_000;
const ISSUER: &str = "https://pds.example.com";
const CLIENT_ID: &str = "https://app.example.com/oauth/client-metadata.json";
const TOKEN_ID: &str = "tok-00000000000000000000000000000001";
const ROTATED_TOKEN_ID: &str = "tok-00000000000000000000000000000002";
const PREVIOUS: &str = "ref-0000000000000000000000000000000000000000000000000000000000000001";
const CURRENT: &str = "ref-0000000000000000000000000000000000000000000000000000000000000002";

struct WithoutGrace(Arc<MemoryOAuthStore>);

struct WithoutExpiryExtension(Arc<MemoryOAuthStore>);

macro_rules! impl_forward_store {
    ($ty:ty $(, { $($extra:tt)* })?) => {
        #[async_trait::async_trait]
        impl OAuthStore for $ty {
            async fn create_request(&self, id: &str, data: &RequestData) -> Result<(), OAuthError> {
                self.0.create_request(id, data).await
            }
            async fn read_request(&self, id: &str) -> Result<Option<RequestData>, OAuthError> {
                self.0.read_request(id).await
            }
            async fn update_request(&self, id: &str, data: &RequestData) -> Result<(), OAuthError> {
                self.0.update_request(id, data).await
            }
            async fn delete_request(&self, id: &str) -> Result<(), OAuthError> {
                self.0.delete_request(id).await
            }
            async fn consume_request_code(
                &self,
                code: &str,
            ) -> Result<Option<(String, RequestData)>, OAuthError> {
                self.0.consume_request_code(code).await
            }
            async fn create_token(
                &self,
                token_id: &str,
                data: &TokenData,
                refresh_token: Option<&str>,
            ) -> Result<(), OAuthError> {
                self.0.create_token(token_id, data, refresh_token).await
            }
            async fn read_token(&self, token_id: &str) -> Result<Option<TokenInfo>, OAuthError> {
                self.0.read_token(token_id).await
            }
            async fn find_token_by_refresh_token(
                &self,
                refresh_token: &str,
            ) -> Result<Option<TokenInfo>, OAuthError> {
                self.0.find_token_by_refresh_token(refresh_token).await
            }
            async fn find_token_by_code(&self, code: &str) -> Result<Option<TokenInfo>, OAuthError> {
                self.0.find_token_by_code(code).await
            }
            async fn rotate_token(
                &self,
                token_id: &str,
                new_token_id: &str,
                new_refresh_token: &str,
                updated_at: u64,
                expires_at: u64,
                scope: Option<&str>,
            ) -> Result<(), OAuthError> {
                self.0
                    .rotate_token(
                        token_id,
                        new_token_id,
                        new_refresh_token,
                        updated_at,
                        expires_at,
                        scope,
                    )
                    .await
            }
            async fn delete_token(&self, token_id: &str) -> Result<(), OAuthError> {
                self.0.delete_token(token_id).await
            }
            async fn list_account_tokens(&self, did: &str) -> Result<Vec<TokenInfo>, OAuthError> {
                self.0.list_account_tokens(did).await
            }
            async fn remove_tokens_by_did(&self, did: &str) -> Result<(), OAuthError> {
                self.0.remove_tokens_by_did(did).await
            }
            async fn authenticate_account(
                &self,
                identifier: &str,
                password: &str,
            ) -> Result<Option<AccountInfo>, OAuthError> {
                self.0.authenticate_account(identifier, password).await
            }
            async fn get_account(&self, did: &str) -> Result<Option<AccountInfo>, OAuthError> {
                self.0.get_account(did).await
            }
            async fn create_device(
                &self,
                device_id: &str,
                data: &DeviceData,
            ) -> Result<(), OAuthError> {
                self.0.create_device(device_id, data).await
            }
            async fn read_device(&self, device_id: &str) -> Result<Option<DeviceData>, OAuthError> {
                self.0.read_device(device_id).await
            }
            async fn update_device(
                &self,
                device_id: &str,
                data: &DeviceData,
            ) -> Result<(), OAuthError> {
                self.0.update_device(device_id, data).await
            }
            async fn touch_device(
                &self,
                device_id: &str,
                user_agent: Option<&str>,
                ip_address: &str,
                last_seen_at: u64,
            ) -> Result<(), OAuthError> {
                self.0
                    .touch_device(device_id, user_agent, ip_address, last_seen_at)
                    .await
            }
            async fn rotate_device_session(
                &self,
                device_id: &str,
                expected_session_id: &str,
                new_session_id: &str,
            ) -> Result<(), OAuthError> {
                self.0
                    .rotate_device_session(device_id, expected_session_id, new_session_id)
                    .await
            }
            async fn upsert_device_account(
                &self,
                device_id: &str,
                did: &str,
                now: u64,
            ) -> Result<(), OAuthError> {
                self.0.upsert_device_account(device_id, did, now).await
            }
            async fn authenticate_device_account(
                &self,
                device_id: &str,
                expected_session_id: &str,
                new_session_id: &str,
                did: &str,
                now: u64,
            ) -> Result<(), OAuthError> {
                self.0
                    .authenticate_device_account(
                        device_id,
                        expected_session_id,
                        new_session_id,
                        did,
                        now,
                    )
                    .await
            }
            async fn get_device_account(
                &self,
                device_id: &str,
                did: &str,
            ) -> Result<Option<DeviceAccount>, OAuthError> {
                self.0.get_device_account(device_id, did).await
            }
            async fn get_device_account_for_session(
                &self,
                device_id: &str,
                session_id: &str,
                did: &str,
            ) -> Result<Option<DeviceAccount>, OAuthError> {
                self.0
                    .get_device_account_for_session(device_id, session_id, did)
                    .await
            }
            async fn list_device_accounts(
                &self,
                device_id: &str,
            ) -> Result<Vec<DeviceAccount>, OAuthError> {
                self.0.list_device_accounts(device_id).await
            }
            async fn list_account_devices(&self, did: &str) -> Result<Vec<DeviceAccount>, OAuthError> {
                self.0.list_account_devices(did).await
            }
            async fn remove_device_account(
                &self,
                device_id: &str,
                did: &str,
            ) -> Result<(), OAuthError> {
                self.0.remove_device_account(device_id, did).await
            }
            async fn set_authorized_client(
                &self,
                did: &str,
                client_id: &str,
                scope: &str,
            ) -> Result<(), OAuthError> {
                self.0.set_authorized_client(did, client_id, scope).await
            }
            async fn get_authorized_client_scope(
                &self,
                did: &str,
                client_id: &str,
            ) -> Result<Option<String>, OAuthError> {
                self.0.get_authorized_client_scope(did, client_id).await
            }
            async fn delete_authorized_clients(&self, did: &str) -> Result<(), OAuthError> {
                self.0.delete_authorized_clients(did).await
            }
            $($($extra)*)?
        }
    };
}

impl_forward_store!(WithoutGrace);

impl_forward_store!(WithoutExpiryExtension, {
    async fn is_unacknowledged_previous_refresh_token(
        &self,
        token_id: &str,
        refresh_token: &str,
    ) -> Result<bool, OAuthError> {
        self.0
            .is_unacknowledged_previous_refresh_token(token_id, refresh_token)
            .await
    }
    async fn mark_token_used(&self, token_id: &str) -> Result<(), OAuthError> {
        self.0.mark_token_used(token_id).await
    }
});

struct StubFetcher;

#[async_trait::async_trait]
impl ClientMetadataFetcher for StubFetcher {
    async fn fetch_client_metadata(&self, url: &str) -> Result<OAuthClientMetadata, OAuthError> {
        let mut metadata = OAuthClientMetadata::new(url);
        metadata.redirect_uris = vec!["https://app.example.com/callback".to_string()];
        metadata.grant_types = vec![
            "authorization_code".to_string(),
            GRANT_REFRESH_TOKEN.to_string(),
        ];
        metadata.scope = Some("atproto".to_string());
        metadata.dpop_bound_access_tokens = true;
        Ok(metadata)
    }

    async fn fetch_jwks(&self, _url: &str) -> Result<JwkSet, OAuthError> {
        Err(OAuthError::InvalidClient("no jwks".into()))
    }
}

fn dpop_proof(key: &Jwk, htu: &str, now: u64) -> String {
    let mut header = JwtHeader::new(key.curve().unwrap().alg());
    header.typ = Some("dpop+jwt".to_string());
    header.jwk = Some(key.to_public());
    let mut claims = JwtClaims {
        iat: Some(now),
        jti: Some("jti-1".to_string()),
        ..Default::default()
    };
    claims.extra.insert("htm".to_string(), "POST".into());
    claims.extra.insert("htu".to_string(), htu.into());
    rsky_oauth::jwt::sign(&header, &claims, key).unwrap()
}

async fn seeded_memory_store(key: &Jwk, rotated_at: u64) -> Arc<MemoryOAuthStore> {
    let memory = Arc::new(MemoryOAuthStore::new());
    let session = TokenData {
        created_at: NOW,
        updated_at: NOW,
        expires_at: NOW + TOKEN_MAX_AGE,
        client_id: CLIENT_ID.to_string(),
        client_auth: ClientAuth::None,
        device_id: None,
        did: "did:plc:alice".to_string(),
        parameters: AuthorizationRequestParameters {
            client_id: CLIENT_ID.to_string(),
            response_type: "code".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            scope: "atproto".to_string(),
            state: None,
            code_challenge: String::new(),
            code_challenge_method: "S256".to_string(),
            login_hint: None,
            response_mode: None,
            prompt: None,
            dpop_jkt: Some(key.thumbprint()),
        },
        code: None,
        scope: None,
    };
    memory
        .create_token(TOKEN_ID, &session, Some(PREVIOUS))
        .await
        .unwrap();
    memory
        .rotate_token(
            TOKEN_ID,
            ROTATED_TOKEN_ID,
            CURRENT,
            rotated_at,
            rotated_at + TOKEN_MAX_AGE,
            None,
        )
        .await
        .unwrap();
    memory
}

async fn refresh_at(
    store: Arc<dyn OAuthStore>,
    key: &Jwk,
    now: u64,
) -> Result<rsky_oauth::TokenResponse, OAuthError> {
    let provider = OAuthProvider::new(OAuthProviderConfig {
        issuer: ISSUER.to_string(),
        audience: "did:web:pds.example.com".to_string(),
        signing_key: SigningKey::Symmetric(b"a shared secret".to_vec()),
        fetcher: Arc::new(StubFetcher),
        store,
        dpop: DpopManager::new(None, Box::new(InMemoryReplayStore::default())),
        trusted_clients: Vec::new(),
        scope_expander: None,
        sessions_since: None,
    })
    .with_refresh_grace(true);
    let htu = format!("{ISSUER}/oauth/token");
    let proof = dpop_proof(key, &htu, now);
    provider
        .token(
            &ClientCredentials {
                client_id: CLIENT_ID.to_string(),
                client_assertion_type: None,
                client_assertion: None,
            },
            &TokenRequest {
                grant_type: GRANT_REFRESH_TOKEN.to_string(),
                refresh_token: Some(PREVIOUS.to_string()),
                ..Default::default()
            },
            &DpopRequest {
                method: "POST",
                uri: &htu,
                dpop_headers: &[proof.as_str()],
                access_token: None,
            },
            now,
        )
        .await
}

#[tokio::test]
async fn default_store_methods_disable_grace() {
    let key = Jwk::from_private_key_bytes(EcCurve::P256, &[0x51u8; 32]).unwrap();
    let rotated_at = NOW + 100;
    let memory = seeded_memory_store(&key, rotated_at).await;

    let retried = refresh_at(memory.clone(), &key, rotated_at + 1)
        .await
        .unwrap();
    assert_eq!(retried.refresh_token.as_deref(), Some(CURRENT));

    let store = Arc::new(WithoutGrace(memory.clone()));
    assert!(!store
        .is_unacknowledged_previous_refresh_token(ROTATED_TOKEN_ID, PREVIOUS)
        .await
        .unwrap());
    store.mark_token_used(ROTATED_TOKEN_ID).await.unwrap();
    assert!(!store
        .extend_token_expiry(ROTATED_TOKEN_ID, rotated_at + 2 * TOKEN_MAX_AGE)
        .await
        .unwrap());
    let err = refresh_at(store, &key, rotated_at + 1).await.unwrap_err();
    assert_eq!(err.error_description(), "Refresh token replayed");
    assert!(memory.read_token(ROTATED_TOKEN_ID).await.unwrap().is_none());
}

#[tokio::test]
async fn grace_refuses_retry_when_expiry_cannot_be_extended() {
    let key = Jwk::from_private_key_bytes(EcCurve::P256, &[0x52u8; 32]).unwrap();
    let rotated_at = NOW + 100;
    let memory = seeded_memory_store(&key, rotated_at).await;

    let store = Arc::new(WithoutExpiryExtension(memory.clone()));
    let err = refresh_at(store, &key, rotated_at + TOKEN_MAX_AGE + 60)
        .await
        .unwrap_err();
    assert_eq!(err.error_description(), "Refresh token replayed");
    assert!(memory.read_token(ROTATED_TOKEN_ID).await.unwrap().is_none());
}
