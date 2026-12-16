//! The space authority: mints space credentials (spec §Access control).

use async_trait::async_trait;
use rsky_lexicon::com::atproto::managedspace::Access;
use rsky_lexicon::com::atproto::space::Policy as LexSpacePolicy;
use rsky_space::credential::{
    self, Confirmation, JwtHeader, SpaceClaims, CLOCK_SKEW_SEC, CREDENTIAL_TTL_SECS, CREDENTIAL_TYP,
};
use rsky_space::space_id::SpaceId;

use crate::attestation::{
    replay_key, verify_client_attestation, JtiStore, MetadataFetcher, SingleUse,
};
use crate::error::{HostError, Result};
use crate::policy::Policy;
use crate::signing::Signer;

/// Resolves an account's atproto signing `did:key` (from its DID document), used
/// to verify a delegation token minted by that user's PDS.
#[async_trait]
pub trait KeyResolver: Send + Sync {
    async fn signing_key(&self, did: &str) -> Result<String>;
}

/// A space authority for a single space.
pub struct Authority {
    pub space: SpaceId,
    pub signer: Signer,
}

impl Authority {
    pub fn new(space: SpaceId, signer: Signer) -> Self {
        Self { space, signer }
    }

    pub fn authority_did(&self) -> &str {
        &self.space.authority
    }

    pub fn space_uri(&self) -> String {
        self.space.uri()
    }

    /// The policy object surfaced by `getSpace`.
    pub fn space_policy(&self, policy: &Policy) -> LexSpacePolicy {
        policy.lexicon_policy()
    }

    /// Mint a space credential for an already-authorized requester (10min, no
    /// `aud`, signed by the authority's space key), bound to `binding`.
    /// `jti` is caller-provided so the method stays deterministic/testable.
    ///
    /// A `jkt` binding must come from a DPoP proof this server verified. A
    /// `kid` binding comes from the request body, as the proposal specifies:
    /// naming a key you do not hold earns a credential you cannot present,
    /// since every presentation is signed by that key.
    pub fn mint_credential(&self, now: u64, jti: String, binding: &Confirmation) -> Result<String> {
        let header = JwtHeader {
            typ: CREDENTIAL_TYP.to_string(),
            alg: rsky_crypto::constants::SECP256K1_JWT_ALG.to_string(),
            // Spec §Space credential: MUST be "#atproto". The signer is the
            // account's repo key, which is what that name resolves to.
            kid: Some("#atproto".to_string()),
        };
        let claims = SpaceClaims {
            iss: self.authority_did().to_string(),
            // The space as the requester named it: the 0016 beta's at:space/
            // or the alpha's at://.
            sub: self.space.display_uri(),
            aud: None,
            iat: now,
            exp: now + CREDENTIAL_TTL_SECS,
            jti,
            cnf: Some(binding.clone()),
        };
        let jwt = credential::encode(&header, &claims, |input| self.signer.sign(input))?;
        Ok(jwt)
    }

    /// The full `getSpaceCredential` flow, in the order of the 2026-10-29
    /// reference (`authorizeCredential`) and upstream `atproto-pds`: verify a
    /// presented client attestation, decide the user, then decide the app.
    ///
    /// The user is decided before the app so a refusal tells a user the
    /// policy does not admit nothing more than an absent space would: not
    /// whether the space restricts apps. Only a user who passes reaches the
    /// app axis, where `allowedApps` applies to everyone, the authority
    /// included.
    ///
    /// The delegation token is optional under a policy that authorizes
    /// anonymous reads (a `memberspace` with `publicRead`): the minted
    /// credential then identifies no user at all.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_space_credential(
        &self,
        delegation_jwt: Option<&str>,
        attestation_jwt: Option<&str>,
        policy: &Policy,
        keys: &dyn KeyResolver,
        metadata: &dyn MetadataFetcher,
        jti_store: &dyn JtiStore,
        now: u64,
        jti: String,
        binding: &Confirmation,
    ) -> Result<String> {
        // The attested client_id is only trustworthy after the attestation's
        // signature has been verified against the client's published JWKS; a
        // bare header value is never consulted. A presented attestation that
        // does not verify is refused whatever the policy. It is verified
        // before the user is decided because a managing app is told it.
        let (attested_client_id, attestation) = match attestation_jwt {
            Some(jwt) => {
                Some(verify_client_attestation(jwt, self.authority_did(), metadata, now).await?)
            }
            None => None,
        }
        .unzip();
        // Verify the delegation token when one was presented: resolve the
        // user's key, check typ/sub/aud/exp/sig.
        let delegation = match delegation_jwt {
            Some(jwt) => {
                let claims = credential::decode(jwt)
                    .map_err(|e| HostError::Delegation(e.to_string()))?
                    .claims;
                let user_key = keys.signing_key(&claims.iss).await?;
                credential::verify_delegation_token(
                    jwt,
                    &self.space_uri(),
                    self.authority_did(),
                    &user_key,
                    now,
                )
                .map_err(|e| HostError::Delegation(e.to_string()))?;
                Some(claims)
            }
            None => None,
        };
        // User axis: the policy decision (member list, public read, or the
        // managing app).
        if !policy
            .authorizes(
                &self.space_uri(),
                delegation.as_ref().map(|claims| claims.iss.as_str()),
                Access::Read,
                attested_client_id.as_deref(),
            )
            .await?
        {
            return Err(HostError::NotAuthorized);
        }
        // App axis, only once the user has passed: `allowedApps` needs an
        // attested client_id on the list.
        if !policy.permits_client(attested_client_id.as_deref()) {
            return Err(
                if attested_client_id.is_none() && policy.requires_attestation() {
                    HostError::AttestationRequired
                } else {
                    HostError::ClientNotAuthorized
                },
            );
        }
        // Both tokens are single-use. They are used up by the request that
        // gets a credential for them, and by no other.
        if let Some(attestation) = attestation {
            if !attestation.consume(jti_store, now).await? {
                return Err(HostError::Attestation("jti replayed".into()));
            }
        }
        if let Some(claims) = delegation {
            let delegation = SingleUse {
                key: replay_key("delegation", &claims.iss, &claims.jti),
                exp: claims.exp + CLOCK_SKEW_SEC,
            };
            if !delegation.consume(jti_store, now).await? {
                return Err(HostError::Delegation("jti replayed".into()));
            }
        }
        self.mint_credential(now, jti, binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{ClientMetadata, InMemoryJtiStore};
    use crate::membership::InMemoryMembership;
    use crate::signing::test_signer;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rsky_space::jwk::{EcJwk, JwkSet};
    use std::sync::Arc;

    const CLIENT_ID: &str = "https://blacksky.community/client-metadata.json";

    fn authority() -> Authority {
        let space = SpaceId::new(
            "did:plc:communityauthority",
            "community.blacksky.feed",
            "main",
        );
        Authority::new(space, test_signer())
    }

    fn member_policy(dids: &[&str]) -> Policy {
        Policy::Memberspace {
            public_read: false,
            public_write: false,
            allowed_apps: None,
            publish_policy: false,
            publish_members: false,
            members: Arc::new(InMemoryMembership::new(dids.iter().map(|d| d.to_string()))),
        }
    }

    fn allowlist_policy(dids: &[&str], allowed: Vec<String>) -> Policy {
        Policy::Memberspace {
            public_read: false,
            public_write: false,
            allowed_apps: Some(allowed),
            publish_policy: false,
            publish_members: false,
            members: Arc::new(InMemoryMembership::new(dids.iter().map(|d| d.to_string()))),
        }
    }

    fn client_key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[0x71u8; 32]).unwrap()
    }

    fn client_jwk() -> EcJwk {
        let point = client_key().verifying_key().to_encoded_point(false);
        let bytes = point.as_bytes();
        EcJwk {
            kty: "EC".to_string(),
            crv: "P-256".to_string(),
            x: URL_SAFE_NO_PAD.encode(&bytes[1..33]),
            y: URL_SAFE_NO_PAD.encode(&bytes[33..65]),
            kid: Some("key-1".to_string()),
        }
    }

    struct InlineJwksFetcher;
    #[async_trait]
    impl MetadataFetcher for InlineJwksFetcher {
        async fn client_metadata(&self, client_id: &str) -> Result<ClientMetadata> {
            Ok(ClientMetadata {
                client_id: client_id.to_string(),
                jwks: Some(JwkSet {
                    keys: vec![client_jwk()],
                }),
                jwks_uri: None,
            })
        }
        async fn jwks(&self, _url: &str) -> Result<JwkSet> {
            Err(HostError::Attestation("not used".into()))
        }
    }

    fn attestation_jwt(auth: &Authority, iat: u64) -> String {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use sha2::Digest;
        let header = JwtHeader {
            typ: rsky_space::credential::ATTESTATION_TYP.to_string(),
            alg: "ES256".to_string(),
            kid: Some("key-1".to_string()),
        };
        let claims = SpaceClaims {
            iss: CLIENT_ID.to_string(),
            sub: CLIENT_ID.to_string(),
            aud: Some(format!("{}#atproto_pds", auth.authority_did())),
            iat,
            exp: iat + 60,
            jti: "attest-jti".to_string(),
            cnf: None,
        };
        credential::encode(&header, &claims, |input| {
            let digest = sha2::Sha256::digest(input);
            let sig: p256::ecdsa::Signature =
                client_key().sign_prehash(&digest).expect("p256 signs");
            let sig = sig.normalize_s().unwrap_or(sig);
            Ok(sig.to_vec())
        })
        .unwrap()
    }

    /// Spec §Space credential: the header's `kid` MUST be `#atproto`, and the
    /// reference refuses any other ("wrong token kid", `BadJwt`, in
    /// `verifySpaceToken`). The PDS already signs with the account's
    /// `#atproto` repo key, so only the name was wrong.
    /// The header of a credential the reference minted, from the vectors in
    /// `rsky-space/tests/fixtures`. A reference host checks this before
    /// anything else — `verifySpaceToken` refuses a `kid` that is not
    /// `#atproto` outright — so a credential whose header differs is refused
    /// whatever else is right about it.
    ///
    /// Read from the manifest rather than copied, so regenerating the vectors
    /// moves both together.
    #[test]
    fn a_credential_s_header_matches_the_reference_s() {
        const MANIFEST: &str =
            include_str!("../../rsky-space/tests/fixtures/reference-0.1.1/manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_str(MANIFEST).expect("the manifest is json");
        let reference = &manifest["credential_header"];

        let auth = authority();
        let jwt = auth
            .mint_credential(1000, "jti-header".to_string(), &Confirmation::jkt("jkt"))
            .unwrap();
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jwt.split('.').next().expect("a jwt header"))
            .expect("the header is base64url");
        let ours: serde_json::Value = serde_json::from_slice(&decoded).expect("the header is json");

        for field in ["typ", "alg", "kid"] {
            assert_eq!(
                ours[field], reference[field],
                "credential header {field} differs from the reference: \
                 ours {ours}, reference {reference}"
            );
        }
    }

    #[test]
    fn a_credential_names_the_atproto_key() {
        let auth = authority();
        let jwt = auth
            .mint_credential(1000, "jti-kid".to_string(), &Confirmation::jkt("test-jkt"))
            .unwrap();
        let header = jwt.split('.').next().expect("a jwt header");
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .expect("the header is base64url");
        let header: serde_json::Value =
            serde_json::from_slice(&decoded).expect("the header is json");
        assert_eq!(
            header["kid"], "#atproto",
            "the spec says the credential's kid MUST be #atproto: {header}"
        );
    }

    #[test]
    fn mint_credential_is_verifiable() {
        let auth = authority();
        // Point the authority DID at its own signing key so the credential's
        // iss/sub/typ and signature all validate against the space key.
        let space_uri = auth.space_uri();
        let jwt = auth
            .mint_credential(1000, "jti-1".to_string(), &Confirmation::jkt("test-jkt"))
            .unwrap();
        let did_key = auth.signer.did_key();
        // A syncer verifies the credential against the authority's space key.
        credential::verify_space_credential(&jwt, &space_uri, auth.authority_did(), did_key, 1000)
            .expect("freshly minted credential must verify");
        // Expired check.
        assert!(matches!(
            credential::verify_space_credential(
                &jwt,
                &space_uri,
                auth.authority_did(),
                did_key,
                99_999
            ),
            Err(rsky_space::SpaceError::Expired)
        ));
    }

    struct DenyAllKeys;
    #[async_trait]
    impl KeyResolver for DenyAllKeys {
        async fn signing_key(&self, _did: &str) -> Result<String> {
            Err(HostError::Membership("no key".into()))
        }
    }

    struct FixedKey(String);
    #[async_trait]
    impl KeyResolver for FixedKey {
        async fn signing_key(&self, _did: &str) -> Result<String> {
            Ok(self.0.clone())
        }
    }

    /// A delegation token signed by a real user key for the authority's space.
    fn user_delegation(auth: &Authority, user_did: &str, iat: u64) -> (String, String) {
        use rsky_space::credential::{encode, JwtHeader, SpaceClaims, DELEGATION_TYP};
        let user_signer =
            Signer::from_secret(secp256k1::SecretKey::from_slice(&[0x77u8; 32]).unwrap());
        let header = JwtHeader {
            typ: DELEGATION_TYP.to_string(),
            alg: rsky_crypto::constants::SECP256K1_JWT_ALG.to_string(),
            kid: Some("#atproto".to_string()),
        };
        let claims = SpaceClaims {
            iss: user_did.to_string(),
            sub: auth.space_uri(),
            aud: Some(format!("{}#atproto_pds", auth.authority_did())),
            iat,
            exp: iat + 60,
            jti: "delegation-jti".to_string(),
            cnf: None,
        };
        let jwt = encode(&header, &claims, |input| user_signer.sign(input)).unwrap();
        (jwt, user_signer.did_key().to_string())
    }

    #[tokio::test]
    async fn key_resolution_failure_propagates() {
        let auth = authority();
        let user = "did:plc:member";
        let (jwt, _) = user_delegation(&auth, user, 1000);
        let policy = member_policy(&[user]);
        let res = auth
            .get_space_credential(
                Some(&jwt),
                None,
                &policy,
                &DenyAllKeys,
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(matches!(res, Err(HostError::Membership(_))));
    }

    #[tokio::test]
    async fn full_mint_flow_authorizes_member() {
        let auth = authority();
        let user = "did:plc:member";
        let (jwt, user_key) = user_delegation(&auth, user, 1000);
        let policy = member_policy(&[user]);

        let credential = auth
            .get_space_credential(
                Some(&jwt),
                None,
                &policy,
                &FixedKey(user_key),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await
            .expect("member with valid delegation gets a credential");
        credential::verify_space_credential(
            &credential,
            &auth.space_uri(),
            auth.authority_did(),
            auth.signer.did_key(),
            1000,
        )
        .expect("minted credential verifies against the space key");
    }

    /// A delegation token buys one credential. A request that is refused --
    /// the signature is not the user's, or the policy does not admit the
    /// user -- leaves it unused, and one that arrives in the moments its
    /// expiry is still forgiven is remembered for as long.
    #[tokio::test]
    async fn a_delegation_token_is_used_up_only_by_the_credential_it_buys() {
        let auth = authority();
        let user = "did:plc:member";
        let (jwt, user_key) = user_delegation(&auth, user, 1000);
        let store = InMemoryJtiStore::default();
        let ask = |policy: Policy, key: String, now: u64| {
            let (auth, jwt, store) = (&auth, &jwt, &store);
            async move {
                auth.get_space_credential(
                    Some(jwt),
                    None,
                    &policy,
                    &FixedKey(key),
                    &InlineJwksFetcher,
                    store,
                    now,
                    "jti".into(),
                    &Confirmation::jkt("test-jkt"),
                )
                .await
            }
        };
        let members = || member_policy(&[user]);
        let other_key = auth.signer.did_key().to_string();
        assert!(matches!(
            ask(members(), other_key, 1000).await,
            Err(HostError::Delegation(_))
        ));
        assert!(matches!(
            ask(member_policy(&[]), user_key.clone(), 1000).await,
            Err(HostError::NotAuthorized)
        ));
        ask(members(), user_key.clone(), 1000)
            .await
            .expect("neither refusal used the token up");
        for now in [1000, 1060, 1064] {
            assert!(
                matches!(
                    ask(members(), user_key.clone(), now).await,
                    Err(HostError::Delegation(m)) if m.contains("replayed")
                ),
                "replayed at {now}"
            );
        }
    }

    #[tokio::test]
    async fn non_member_is_denied() {
        let auth = authority();
        let (jwt, user_key) = user_delegation(&auth, "did:plc:stranger", 1000);
        let policy = member_policy(&[]);
        let res = auth
            .get_space_credential(
                Some(&jwt),
                None,
                &policy,
                &FixedKey(user_key),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(matches!(res, Err(HostError::NotAuthorized)));
    }

    #[tokio::test]
    async fn expired_or_garbage_delegation_is_denied() {
        let auth = authority();
        let user = "did:plc:member";
        let (jwt, user_key) = user_delegation(&auth, user, 1000);
        let policy = member_policy(&[user]);
        let res = auth
            .get_space_credential(
                Some(&jwt),
                None,
                &policy,
                &FixedKey(user_key.clone()),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                5000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(matches!(res, Err(HostError::Delegation(_))));

        let res = auth
            .get_space_credential(
                Some("a.b"),
                None,
                &policy,
                &FixedKey(user_key),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(matches!(res, Err(HostError::Delegation(_))));
    }

    #[tokio::test]
    async fn space_policy_surfaces_the_policy_object() {
        let auth = authority();
        let policy = member_policy(&["did:plc:user"]);
        let lex = auth.space_policy(&policy);
        assert!(matches!(
            lex,
            LexSpacePolicy::Memberspace(ref p)
                if p.public_read == Some(false) && p.allowed_apps.is_none()
        ));

        let policy = allowlist_policy(&["did:plc:user"], vec![CLIENT_ID.to_string()]);
        let lex = auth.space_policy(&policy);
        assert!(matches!(
            lex,
            LexSpacePolicy::Memberspace(ref p)
                if p.allowed_apps.as_deref() == Some(&[CLIENT_ID.to_string()])
        ));

        struct NeverApp;
        #[async_trait]
        impl crate::managing_app::ManagingAppClient for NeverApp {
            async fn check_user_access(
                &self,
                _: &str,
                _: &str,
                _: Access,
                _: Option<&str>,
            ) -> Result<bool> {
                Ok(false)
            }
        }
        let policy = Policy::Managedspace {
            service_id: "did:web:app.example#managing_app".to_string(),
            allowed_apps: None,
            publish_policy: false,
            client: Arc::new(NeverApp),
        };
        let lex = auth.space_policy(&policy);
        assert!(matches!(
            lex,
            LexSpacePolicy::Managedspace(ref p)
                if p.managing_app == "did:web:app.example#managing_app"
        ));
        assert!(!policy
            .authorizes("space", Some("did:plc:u"), Access::Read, None)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn allowlist_without_attestation_requires_one() {
        let auth = authority();
        let user = "did:plc:member";
        let policy = allowlist_policy(&[user], vec![CLIENT_ID.to_string()]);
        let (delegation, user_key) = user_delegation(&auth, user, 1000);
        let res = auth
            .get_space_credential(
                Some(&delegation),
                None,
                &policy,
                &FixedKey(user_key),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(matches!(res, Err(HostError::AttestationRequired)));
    }

    /// The user is decided before the app: a user the policy does not admit
    /// is refused as one, and so learns nothing of the space's `allowedApps`.
    /// A valid attestation a space did not ask for does not spoil the
    /// request.
    ///
    /// `cred.extra-assertion-not-rejected`, a `must` the conformance suite
    /// catalogues and does not run against us: "getSpaceCredential with a
    /// valid but unneeded client attestation still issues a credential."
    ///
    /// The policy here has no `allowed_apps`, so the app axis admits everyone
    /// and the attestation is surplus. A host that treated anything it did
    /// not need as something to refuse would break every client that attests
    /// by habit rather than by configuration -- and an attestation is exactly
    /// the kind of thing a client library attaches once and then sends
    /// everywhere.
    ///
    /// Tested here rather than through `getSpaceCredential` over HTTP for a
    /// specific reason: `verify_client_attestation` requires `client_id` to
    /// start with `https://`, with no exemption for a loopback address, so a
    /// local mock cannot stand in for the client's metadata host. Relaxing
    /// that check to let a test reach the route would be trading a real
    /// defence for coverage. `Authority::get_space_credential` takes the
    /// fetcher as a parameter, so the behaviour is reachable one layer down
    /// with the whole attestation path exercised.
    #[tokio::test]
    async fn an_unneeded_but_valid_attestation_still_mints() {
        let auth = authority();
        // No allowed_apps: nothing about this space asks for an attestation.
        let policy = member_policy(&["did:plc:member"]);
        let (delegation, user_key) = user_delegation(&auth, "did:plc:member", 1000);
        let attestation = attestation_jwt(&auth, 1000);

        let res = auth
            .get_space_credential(
                Some(&delegation),
                Some(&attestation),
                &policy,
                &FixedKey(user_key),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(
            res.is_ok(),
            "a valid attestation the space did not require was refused: {res:?}"
        );
    }

    #[tokio::test]
    async fn an_attestation_is_taken_once() {
        let auth = authority();
        let policy = member_policy(&["did:plc:member"]);
        let (delegation, user_key) = user_delegation(&auth, "did:plc:member", 1000);
        let attestation = attestation_jwt(&auth, 1000);
        let used = InMemoryJtiStore::default();
        let resolver = FixedKey(user_key);
        let binding = Confirmation::jkt("test-jkt");
        let ask = || {
            auth.get_space_credential(
                Some(&delegation),
                Some(&attestation),
                &policy,
                &resolver,
                &InlineJwksFetcher,
                &used,
                1000,
                "jti".into(),
                &binding,
            )
        };
        ask().await.unwrap();
        let refusal = ask().await.unwrap_err();
        assert!(
            matches!(&refusal, HostError::Attestation(reason) if reason == "jti replayed"),
            "{refusal:?}"
        );
    }

    #[tokio::test]
    async fn allowlist_refuses_a_non_member_as_a_user_first() {
        let auth = authority();
        let policy = allowlist_policy(&["did:plc:member"], vec![CLIENT_ID.to_string()]);
        let (delegation, user_key) = user_delegation(&auth, "did:plc:stranger", 1000);
        let res = auth
            .get_space_credential(
                Some(&delegation),
                None,
                &policy,
                &FixedKey(user_key),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(matches!(res, Err(HostError::NotAuthorized)));
    }

    #[tokio::test]
    async fn allowlist_rejects_unlisted_attested_client() {
        let auth = authority();
        let user = "did:plc:member";
        let policy = allowlist_policy(&[user], vec!["https://other.example/client".to_string()]);
        let (delegation, user_key) = user_delegation(&auth, user, 1000);
        // The attestation verifies (proving the client is CLIENT_ID), but that
        // client is not on the allow list.
        let attest = attestation_jwt(&auth, 1000);
        let res = auth
            .get_space_credential(
                Some(&delegation),
                Some(&attest),
                &policy,
                &FixedKey(user_key),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(matches!(res, Err(HostError::ClientNotAuthorized)));
    }

    #[tokio::test]
    async fn allowlisted_attested_client_mints() {
        let auth = authority();
        let policy = allowlist_policy(&["did:plc:member"], vec![CLIENT_ID.to_string()]);
        let user = "did:plc:member";
        let (delegation, user_key) = user_delegation(&auth, user, 1000);
        let attest = attestation_jwt(&auth, 1000);
        let credential = auth
            .get_space_credential(
                Some(&delegation),
                Some(&attest),
                &policy,
                &FixedKey(user_key),
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await
            .expect("attested, allow-listed client mints for a member");
        credential::verify_space_credential(
            &credential,
            &auth.space_uri(),
            auth.authority_did(),
            auth.signer.did_key(),
            1000,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn test_doubles_behave_as_declared() {
        assert!(InlineJwksFetcher.jwks("unused").await.is_err());
        assert!(InlineJwksFetcher
            .client_metadata(CLIENT_ID)
            .await
            .unwrap()
            .jwks
            .is_some());
    }

    #[tokio::test]
    async fn invalid_attestation_is_rejected_even_for_open_access() {
        // An attestation presented voluntarily is still verified.
        let auth = authority();
        let policy = member_policy(&["did:plc:member"]);
        let res = auth
            .get_space_credential(
                Some("a.b.c"),
                Some("garbage"),
                &policy,
                &DenyAllKeys,
                &InlineJwksFetcher,
                &InMemoryJtiStore::default(),
                1000,
                "jti".into(),
                &Confirmation::jkt("test-jkt"),
            )
            .await;
        assert!(matches!(res, Err(HostError::Attestation(_))));
    }
}
