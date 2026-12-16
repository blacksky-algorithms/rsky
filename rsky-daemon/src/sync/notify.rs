use crate::auth::SyncAssertions;
use crate::client::space_host::HttpSpaceHost;
use crate::error::{DaemonError, ErrorDisposition};
use crate::store::SpaceStore;
use crate::sync::{SpaceSyncer, UpdateAction};
use crate::types::{Did, NotifyToken, Tid, WriterStatus};
use chrono::Duration as ChronoDuration;
use rsky_lexicon::com::atproto::space::{
    ConfirmRegistrationInput, ConfirmRegistrationOutput, NotifySpaceUpdateInput, SpaceUpdateEvent,
};
use rsky_space::SpaceId;

const OFFLINE_RESWEEP_HOURS: i64 = 72;

/// Statelessly verify a `com.atproto.space.confirmRegistration` request against
/// the expected space and [`NotifyToken`], echoing the challenge on success.
///
/// Multi-replica hosts (e.g., `acorn-syncer`) can call this directly from any
/// replica without instantiating a [`SpaceSyncer`].
pub fn confirm_registration(
    expected_space: &SpaceId,
    expected_token: &NotifyToken,
    input: &ConfirmRegistrationInput,
) -> Result<ConfirmRegistrationOutput, DaemonError> {
    if !expected_token.verify(&input.token) {
        return Err(DaemonError::InvalidNotifyToken);
    }
    let incoming = SpaceId::parse(&input.space)?;
    if &incoming != expected_space {
        return Err(DaemonError::SpaceMismatch {
            expected: expected_space.space_ref(),
            actual: input.space.clone(),
        });
    }
    Ok(ConfirmRegistrationOutput {
        challenge: input.challenge.clone(),
    })
}

impl<S: SpaceStore> SpaceSyncer<S> {
    pub(crate) async fn handle_space_update_inner(
        &self,
        input: NotifySpaceUpdateInput,
    ) -> Result<UpdateAction, DaemonError> {
        let Some(notify) = &self.config.notify else {
            return Err(DaemonError::InvalidNotifyToken);
        };
        if !notify.token.verify(&input.token) {
            return Err(DaemonError::InvalidNotifyToken);
        }
        let incoming_space = SpaceId::parse(&input.space)?;
        if incoming_space != self.config.space {
            return Err(DaemonError::SpaceMismatch {
                expected: self.config.space.space_ref(),
                actual: input.space,
            });
        }

        match input.update {
            SpaceUpdateEvent::SpaceDeleted => match self.authorize().await {
                Err(DaemonError::SpaceDeleted) => Ok(UpdateAction::SpacePurged),
                Ok(_) => Ok(UpdateAction::DeletionUnconfirmed),
                Err(DaemonError::AuthProvider(_)) => {
                    // 0016 §Space deletion: authority returns SpaceDeleted regardless of auth.
                    let authority_did = Did::parse(&self.config.space.authority)?;
                    let authority_id = self
                        .resources
                        .resolver
                        .resolve(&authority_did, false)
                        .await?;
                    let space_host = HttpSpaceHost::new(&self.resources.safe_http);
                    match space_host
                        .authorize_space_sync(
                            &authority_id.pds_url,
                            &self.config.space,
                            &SyncAssertions::default(),
                            None,
                        )
                        .await
                    {
                        Err(DaemonError::SpaceDeleted) => {
                            self.mark_deleted_and_purge().await?;
                            Ok(UpdateAction::SpacePurged)
                        }
                        Ok(_) => Ok(UpdateAction::DeletionUnconfirmed),
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            },
            SpaceUpdateEvent::RegistrationExpired { .. } => {
                self.authorize().await?;
                self.sweep_inner().await?;
                Ok(UpdateAction::Reauthorized)
            }
            SpaceUpdateEvent::RepoWrite {
                repo,
                space_rev,
                prev_space_rev,
                ..
            } => {
                let sr = Tid::parse(space_rev)?;
                let meta = self.store.space_meta().await?;
                if meta.space_rev.as_ref().is_some_and(|cur| &sr <= cur) {
                    return Ok(UpdateAction::Ignored);
                }
                let prev = prev_space_rev.as_deref().map(Tid::parse).transpose()?;
                let now = self.config.clock.now();
                let stale = meta.last_synced_at.is_none_or(|ts| {
                    now.signed_duration_since(ts) > ChronoDuration::hours(OFFLINE_RESWEEP_HOURS)
                });
                if stale || prev != meta.space_rev {
                    let report = self.sweep_inner().await?;
                    return Ok(UpdateAction::GapCaughtUp(report));
                }
                let repo_did = Did::parse(repo)?;
                match self.sync_repo_inner(&repo_did).await {
                    Ok(()) => {}
                    Err(err) => match err.disposition() {
                        ErrorDisposition::WriterUnavailable => {
                            let status = match err {
                                DaemonError::RepoTakendown => WriterStatus::Takendown,
                                DaemonError::RepoDeactivated => WriterStatus::Deactivated,
                                _ => WriterStatus::Suspended,
                            };
                            self.store.set_writer_status(&repo_did, status).await?;
                        }
                        ErrorDisposition::WriterEmpty => {
                            self.store.remove_repo(&repo_did, None).await?;
                        }
                        _ => return Err(err),
                    },
                }
                let mut latest = self.store.space_meta().await?;
                if latest.space_rev.as_ref().is_none_or(|cur| &sr > cur) {
                    latest.space_rev = Some(sr);
                }
                latest.last_synced_at = Some(now);
                self.store.save_space_meta(&latest).await?;
                Ok(UpdateAction::RepoSynced(repo_did))
            }
            SpaceUpdateEvent::RepoRemoved {
                repo,
                space_rev,
                prev_space_rev,
            } => {
                let sr = Tid::parse(space_rev)?;
                let meta = self.store.space_meta().await?;
                if meta.space_rev.as_ref().is_some_and(|cur| &sr <= cur) {
                    return Ok(UpdateAction::Ignored);
                }
                let prev = prev_space_rev.as_deref().map(Tid::parse).transpose()?;
                let now = self.config.clock.now();
                let stale = meta.last_synced_at.is_none_or(|ts| {
                    now.signed_duration_since(ts) > ChronoDuration::hours(OFFLINE_RESWEEP_HOURS)
                });
                if stale || prev != meta.space_rev {
                    let report = self.sweep_inner().await?;
                    return Ok(UpdateAction::GapCaughtUp(report));
                }
                let repo_did = Did::parse(repo)?;
                self.store.remove_repo(&repo_did, Some(&sr)).await?;
                let mut latest = self.store.space_meta().await?;
                latest.last_synced_at = Some(now);
                self.store.save_space_meta(&latest).await?;
                Ok(UpdateAction::RepoRemoved(repo_did))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NoopAuthProvider;
    use crate::identity::{IdentityResolver, ResolvedIdentity};
    use crate::metrics::NoopMetrics;
    use crate::store::memory::InMemoryStore;
    use crate::sync::SyncerResources;
    use crate::types::{NotifyConfig, SpaceMeta, SpaceSyncerConfig};
    use async_trait::async_trait;
    use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
    use rsky_space::kem::decapsulate;
    use rsky_space::lthash::LtHash;
    use rsky_space::mac::{commit_mac_headers, parse_mac_request, CommitFields, MacProfile};
    use serde_json::json;
    use std::sync::Arc;
    use tokio::sync::Semaphore;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    struct StaticResolver {
        url: Url,
        kem: String,
    }

    #[async_trait]
    impl IdentityResolver for StaticResolver {
        async fn resolve(
            &self,
            _did: &Did,
            _force_refresh: bool,
        ) -> Result<ResolvedIdentity, DaemonError> {
            Ok(ResolvedIdentity {
                pds_url: self.url.clone(),
                kem_key: Some(self.kem.clone()),
                signing_key: None,
            })
        }
    }

    struct EmptySignedOps {
        space: String,
        repo: String,
        kem_secret: p256::SecretKey,
    }

    impl Respond for EmptySignedOps {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let accept = req
                .headers
                .get("accept-signature")
                .unwrap()
                .to_str()
                .unwrap();
            let parsed = parse_mac_request(accept, MacProfile::Commit)
                .unwrap()
                .unwrap();
            let shared = decapsulate(&self.kem_secret, &parsed.key_share).unwrap();
            let data = LtHash::default().hash();
            let fields = CommitFields {
                ver: 1,
                repo: self.repo.clone(),
                space: self.space.clone(),
                rev: "3jzfcijpj2z2b".into(),
                data,
            };
            let mac = commit_mac_headers(&fields, &parsed, &shared).unwrap();
            let data_b64 =
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, data);
            ResponseTemplate::new(200)
                .insert_header("atproto-space-commit", mac.covered.as_str())
                .insert_header("signature-input", mac.signature_input.as_str())
                .insert_header("signature", mac.signature.as_str())
                .set_body_json(json!({
                    "ops": [],
                    "commit": {
                        "ver": 1,
                        "repo": self.repo,
                        "space": self.space,
                        "rev": "3jzfcijpj2z2b",
                        "data": {"$bytes": data_b64}
                    }
                }))
        }
    }

    #[tokio::test]
    async fn handle_space_update_covers_all_branches() {
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let repo = Did::parse("did:plc:alice").unwrap();
        let (kem_key, kem_pub) = rsky_space::generate_credential_key();
        let kem_secret = p256::SecretKey::from_slice(&kem_key.to_bytes()).unwrap();

        let space_ref_auth = space.space_ref();
        let authority_auth = space.authority.clone();
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(move |req: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let kid = body["credentialKey"].as_str().unwrap().to_string();
                let h = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(
                        &json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}),
                    )
                    .unwrap(),
                );
                let p = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(&json!({
                        "iss": authority_auth,
                        "sub": space_ref_auth,
                        "jti": "j1",
                        "iat": 1,
                        "exp": 4102444800u64,
                        "cnf": {"kid": kid}
                    }))
                    .unwrap(),
                );
                ResponseTemplate::new(200)
                    .set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
            })
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"repos": []})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .respond_with(EmptySignedOps {
                space: space.space_ref(),
                repo: repo.as_str().into(),
                kem_secret,
            })
            .mount(&server)
            .await;

        let resources = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(2)),
            blob_transfer_limiter: Arc::new(Semaphore::new(2)),
            safe_http: SafeClient::new(
                NetworkPolicy::PERMISSIVE,
                std::time::Duration::from_secs(5),
            )
            .unwrap(),
            resolver: Arc::new(StaticResolver {
                url: url.clone(),
                kem: kem_pub,
            }),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
        };

        // 1. No notify config -> InvalidNotifyToken.
        let syncer_no_notify = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            Arc::new(InMemoryStore::new(space.clone())),
            Arc::new(NoopAuthProvider),
            resources.clone(),
        );
        let tok = NotifyToken::derive(b"secret", &space);
        assert!(matches!(
            syncer_no_notify
                .handle_space_update(NotifySpaceUpdateInput {
                    space: space.space_ref(),
                    token: tok.as_str().into(),
                    update: SpaceUpdateEvent::SpaceDeleted,
                })
                .await,
            Err(DaemonError::InvalidNotifyToken)
        ));

        // 2. With notify config: test SpaceMismatch, contiguous RepoWrite, stale RepoWrite,
        //    and RepoRemoved (stale, gap, contiguous).
        let store = Arc::new(InMemoryStore::new(space.clone()));
        store
            .save_space_meta(&SpaceMeta {
                space: space.clone(),
                space_rev: Some(Tid::parse("3jzfcijpj2z2a").unwrap()),
                last_synced_at: Some(chrono::Utc::now()),
                authority_pds: Some(url.clone()),
            })
            .await
            .unwrap();
        let mut cfg = SpaceSyncerConfig::new(space.clone());
        cfg.notify = Some(NotifyConfig {
            endpoint: Url::parse("https://notify.example.com").unwrap(),
            token: tok.clone(),
        });
        let syncer = SpaceSyncer::new(cfg, store.clone(), Arc::new(NoopAuthProvider), resources);

        assert!(matches!(
            syncer
                .handle_space_update(NotifySpaceUpdateInput {
                    space: "at:space/did:plc:other/com.example.f/main".into(),
                    token: tok.as_str().into(),
                    update: SpaceUpdateEvent::SpaceDeleted,
                })
                .await,
            Err(DaemonError::SpaceMismatch { .. })
        ));

        // Stale RepoWrite (<= cur) -> Ignored.
        let act = syncer
            .handle_space_update(NotifySpaceUpdateInput {
                space: space.space_ref(),
                token: tok.as_str().into(),
                update: SpaceUpdateEvent::RepoWrite {
                    repo: repo.as_str().into(),
                    repo_rev: "3jzfcijpj2z2a".into(),
                    data: vec![0u8; 32],
                    space_rev: "3jzfcijpj2z2a".into(),
                    prev_space_rev: None,
                },
            })
            .await
            .unwrap();
        assert!(matches!(act, UpdateAction::Ignored));

        // Contiguous RepoWrite -> RepoSynced.
        let act = syncer
            .handle_space_update(NotifySpaceUpdateInput {
                space: space.space_ref(),
                token: tok.as_str().into(),
                update: SpaceUpdateEvent::RepoWrite {
                    repo: repo.as_str().into(),
                    repo_rev: "3jzfcijpj2z2b".into(),
                    data: vec![0u8; 32],
                    space_rev: "3jzfcijpj2z2b".into(),
                    prev_space_rev: Some("3jzfcijpj2z2a".into()),
                },
            })
            .await
            .unwrap();
        assert!(matches!(act, UpdateAction::RepoSynced(_)));

        // Stale RepoRemoved -> Ignored.
        let act = syncer
            .handle_space_update(NotifySpaceUpdateInput {
                space: space.space_ref(),
                token: tok.as_str().into(),
                update: SpaceUpdateEvent::RepoRemoved {
                    repo: repo.as_str().into(),
                    space_rev: "3jzfcijpj2z2b".into(),
                    prev_space_rev: Some("3jzfcijpj2z2a".into()),
                },
            })
            .await
            .unwrap();
        assert!(matches!(act, UpdateAction::Ignored));

        // Contiguous RepoRemoved -> RepoRemoved.
        let act = syncer
            .handle_space_update(NotifySpaceUpdateInput {
                space: space.space_ref(),
                token: tok.as_str().into(),
                update: SpaceUpdateEvent::RepoRemoved {
                    repo: repo.as_str().into(),
                    space_rev: "3jzfcijpj2z2c".into(),
                    prev_space_rev: Some("3jzfcijpj2z2b".into()),
                },
            })
            .await
            .unwrap();
        assert!(matches!(act, UpdateAction::RepoRemoved(_)));

        // Gap RepoRemoved -> GapCaughtUp.
        let act = syncer
            .handle_space_update(NotifySpaceUpdateInput {
                space: space.space_ref(),
                token: tok.as_str().into(),
                update: SpaceUpdateEvent::RepoRemoved {
                    repo: repo.as_str().into(),
                    space_rev: "3jzfcijpj2z2e".into(),
                    prev_space_rev: Some("3jzfcijpj2z2d".into()),
                },
            })
            .await
            .unwrap();
        assert!(matches!(act, UpdateAction::GapCaughtUp(_)));

        // RepoWrite writer error isolation: RepoTakendown, RepoDeactivated, RepoSuspended, RepoNotFound, and 500.
        for (idx, (status, code, expect_err)) in [
            (400u16, "RepoTakendown", false),
            (400u16, "RepoDeactivated", false),
            (400u16, "RepoSuspended", false),
            (400u16, "RepoNotFound", false),
            (500u16, "InternalError", true),
        ]
        .into_iter()
        .enumerate()
        {
            let ch = (b'a' + idx as u8) as char;
            let rev_prev = format!("3jzfcijpj2z3{ch}");
            let rev_cur = format!("3jzfcijpj2z4{ch}");
            let s = Arc::new(InMemoryStore::new(space.clone()));
            s.save_space_meta(&SpaceMeta {
                space: space.clone(),
                space_rev: Some(Tid::parse(&rev_prev).unwrap()),
                last_synced_at: Some(chrono::Utc::now()),
                authority_pds: Some(url.clone()),
            })
            .await
            .unwrap();
            let err_server = MockServer::start().await;
            let err_url = Url::parse(&err_server.uri()).unwrap();
            let sp_ref = space.space_ref();
            let sp_auth = space.authority.clone();
            Mock::given(method("POST"))
                .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
                .respond_with(move |req: &wiremock::Request| {
                    let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                    let kid = body["credentialKey"].as_str().unwrap().to_string();
                    let h = base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        serde_json::to_vec(
                            &json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}),
                        )
                        .unwrap(),
                    );
                    let p = base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        serde_json::to_vec(&json!({
                            "iss": sp_auth,
                            "sub": sp_ref,
                            "jti": "j1",
                            "iat": 1,
                            "exp": 4102444800u64,
                            "cnf": {"kid": kid}
                        }))
                        .unwrap(),
                    );
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
                })
                .mount(&err_server)
                .await;
            Mock::given(method("GET"))
                .and(path("/xrpc/com.atproto.space.listRepoOps"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .set_body_json(json!({"error": code, "message": "err"})),
                )
                .mount(&err_server)
                .await;
            let mut c = SpaceSyncerConfig::new(space.clone());
            c.notify = Some(NotifyConfig {
                endpoint: Url::parse("https://notify.example.com").unwrap(),
                token: tok.clone(),
            });
            let res_err = SyncerResources {
                recovery_limiter: Arc::new(Semaphore::new(2)),
                blob_transfer_limiter: Arc::new(Semaphore::new(2)),
                safe_http: SafeClient::new(
                    NetworkPolicy::PERMISSIVE,
                    std::time::Duration::from_secs(5),
                )
                .unwrap(),
                resolver: Arc::new(StaticResolver {
                    url: err_url,
                    kem: rsky_space::generate_credential_key().1,
                }),
                metrics: Arc::new(NoopMetrics),
                max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
            };
            let sy = SpaceSyncer::new(c, s, Arc::new(NoopAuthProvider), res_err);
            let out = sy
                .handle_space_update(NotifySpaceUpdateInput {
                    space: space.space_ref(),
                    token: tok.as_str().into(),
                    update: SpaceUpdateEvent::RepoWrite {
                        repo: repo.as_str().into(),
                        repo_rev: rev_cur.clone(),
                        data: vec![0u8; 32],
                        space_rev: rev_cur,
                        prev_space_rev: Some(rev_prev),
                    },
                })
                .await;
            assert_eq!(out.is_err(), expect_err);
        }

        // SpaceDeleted with failing AuthProvider falls back to unauthenticated probe.
        struct FailingAuth;
        #[async_trait]
        impl crate::auth::SyncAuthProvider for FailingAuth {
            async fn auth_assertions(
                &self,
                _space: &SpaceId,
                _authority_aud: &str,
            ) -> Result<SyncAssertions, DaemonError> {
                Err(DaemonError::AuthProvider("session revoked".into()))
            }
        }
        let probe_server = MockServer::start().await;
        let probe_url = Url::parse(&probe_server.uri()).unwrap();
        let probe_res = SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(2)),
            blob_transfer_limiter: Arc::new(Semaphore::new(2)),
            safe_http: SafeClient::new(
                NetworkPolicy::PERMISSIVE,
                std::time::Duration::from_secs(5),
            )
            .unwrap(),
            resolver: Arc::new(StaticResolver {
                url: probe_url,
                kem: rsky_space::generate_credential_key().1,
            }),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
        };
        let mut probe_cfg = SpaceSyncerConfig::new(space.clone());
        probe_cfg.notify = Some(NotifyConfig {
            endpoint: Url::parse("https://notify.example.com").unwrap(),
            token: tok.clone(),
        });
        let probe_syncer = SpaceSyncer::new(
            probe_cfg,
            Arc::new(InMemoryStore::new(space.clone())),
            Arc::new(FailingAuth),
            probe_res,
        );
        // Probe returns 200 OK (public space still live) -> DeletionUnconfirmed.
        let sp_ref2 = space.space_ref();
        let sp_auth2 = space.authority.clone();
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(move |req: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let kid = body["credentialKey"].as_str().unwrap().to_string();
                let h = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(
                        &json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}),
                    )
                    .unwrap(),
                );
                let p = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(&json!({
                        "iss": sp_auth2,
                        "sub": sp_ref2,
                        "jti": "j1",
                        "iat": 1,
                        "exp": 4102444800u64,
                        "cnf": {"kid": kid}
                    }))
                    .unwrap(),
                );
                ResponseTemplate::new(200)
                    .set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
            })
            .mount(&probe_server)
            .await;
        let act = probe_syncer
            .handle_space_update(NotifySpaceUpdateInput {
                space: space.space_ref(),
                token: tok.as_str().into(),
                update: SpaceUpdateEvent::SpaceDeleted,
            })
            .await
            .unwrap();
        assert_eq!(act, UpdateAction::DeletionUnconfirmed);
        // Probe returns 500 -> propagates error.
        probe_server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .mount(&probe_server)
            .await;
        assert!(probe_syncer
            .handle_space_update(NotifySpaceUpdateInput {
                space: space.space_ref(),
                token: tok.as_str().into(),
                update: SpaceUpdateEvent::SpaceDeleted,
            })
            .await
            .is_err());
        // Probe returns SpaceDeleted -> SpacePurged.
        probe_server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "SpaceDeleted", "message": "gone"})),
            )
            .mount(&probe_server)
            .await;
        let act = probe_syncer
            .handle_space_update(NotifySpaceUpdateInput {
                space: space.space_ref(),
                token: tok.as_str().into(),
                update: SpaceUpdateEvent::SpaceDeleted,
            })
            .await
            .unwrap();
        assert_eq!(act, UpdateAction::SpacePurged);
    }
}
