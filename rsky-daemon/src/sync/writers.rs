use crate::client::space_host::HttpSpaceHost;
use crate::error::{DaemonError, ErrorDisposition};
use crate::store::SpaceStore;
use crate::sync::{SpaceSyncer, SweepReport};
use crate::types::{Did, Tid, WriterStatus};
use chrono::Duration as ChronoDuration;
use rsky_lexicon::com::atproto::space::WriterEntry;
use std::collections::HashSet;

const OFFLINE_RESWEEP_HOURS: i64 = 72;

impl<S: SpaceStore> SpaceSyncer<S> {
    pub(crate) async fn sweep_inner(&self) -> Result<SweepReport, DaemonError> {
        let meta = self.store.space_meta().await?;
        let now = self.config.clock.now();
        let mut full_resweep = meta
            .last_synced_at
            .map(|ts| now.signed_duration_since(ts) > ChronoDuration::hours(OFFLINE_RESWEEP_HOURS))
            .unwrap_or(true);
        if let Some(after) = self.config.relist_after {
            let last = *self.listed_all_at.lock().await;
            full_resweep |= last.is_none_or(|at| now.signed_duration_since(at) >= after);
        }
        let cursor = if full_resweep {
            None
        } else {
            meta.space_rev.as_ref().map(|t| t.as_str().to_string())
        };

        let authority_did = Did::parse(&self.config.space.authority)?;
        let authority_id = self
            .resources
            .resolver
            .resolve(&authority_did, false)
            .await?;
        let space_host = HttpSpaceHost::new(&self.resources.safe_http);
        let mut from = cursor;
        let mut reauthorized = false;
        let entries = loop {
            let cred = self.ensure_credential().await?;
            match space_host
                .list_writers(
                    &authority_id.pds_url,
                    &self.config.space,
                    &cred,
                    from.clone(),
                )
                .await
            {
                Ok(entries) => break entries,
                Err(DaemonError::InvalidCursor(_)) if from.is_some() => {
                    full_resweep = true;
                    from = None;
                }
                Err(DaemonError::CredentialRejected(_)) if !reauthorized => {
                    self.discard_credential(&cred).await;
                    reauthorized = true;
                }
                Err(DaemonError::SpaceDeleted) => {
                    self.mark_deleted_and_purge().await?;
                    return Err(DaemonError::SpaceDeleted);
                }
                // `listWriters` declares `SpaceNotFound`, not `SpaceDeleted`,
                // so a deleted space reaches us under the same name as a host
                // that does not answer for this space at all. Only the
                // authority may confirm a deletion (0016 beta, §Space
                // deletion), through `authorizeSpaceSync`, which does declare
                // it -- so ask before purging a member's records, and park as
                // before when the answer is no.
                Err(DaemonError::SpaceNotFound(detail)) => {
                    return if self.confirm_deleted().await? {
                        Err(DaemonError::SpaceDeleted)
                    } else {
                        Err(DaemonError::SpaceNotFound(detail))
                    };
                }
                Err(e) => return Err(e),
            }
        };

        let mut report = SweepReport {
            full_resweep,
            ..Default::default()
        };
        let mut active_in_full_resweep: HashSet<Did> = HashSet::new();
        let mut max_space_rev: Option<Tid> = meta.space_rev.clone();

        for entry in entries {
            match entry {
                WriterEntry::RepoRemoved { repo, space_rev } => {
                    let repo_did = Did::parse(repo)?;
                    let sr = Tid::parse(space_rev)?;
                    if full_resweep {
                        active_in_full_resweep.remove(&repo_did);
                    }
                    let is_old_news = full_resweep
                        && self.config.relist_after.is_some()
                        && self.store.repo_head(&repo_did).await?.is_none();
                    if !is_old_news {
                        self.store.remove_repo(&repo_did, None).await?;
                        report.writers_removed += 1;
                    }
                    if report.writers_failed == 0
                        && max_space_rev.as_ref().is_none_or(|cur| &sr > cur)
                    {
                        max_space_rev = Some(sr);
                    }
                }
                WriterEntry::RepoWrite {
                    repo,
                    repo_rev,
                    data,
                    space_rev,
                } => {
                    let repo_did = Did::parse(repo)?;
                    let sr = Tid::parse(space_rev)?;
                    if full_resweep {
                        active_in_full_resweep.insert(repo_did.clone());
                    }

                    // Skip sync if local head already matches (rev, data) and is Active.
                    if let Some(head) = self.store.repo_head(&repo_did).await? {
                        if head.status == WriterStatus::Active
                            && head.rev.as_ref().map(Tid::as_str) == Some(repo_rev.as_str())
                            && head.data.as_slice() == data.as_slice()
                        {
                            if report.writers_failed == 0
                                && max_space_rev.as_ref().is_none_or(|cur| &sr > cur)
                            {
                                max_space_rev = Some(sr);
                            }
                            continue;
                        }
                    }

                    match self.sync_repo_inner(&repo_did).await {
                        Ok(()) => {
                            report.writers_synced += 1;
                            if report.writers_failed == 0
                                && max_space_rev.as_ref().is_none_or(|cur| &sr > cur)
                            {
                                max_space_rev = Some(sr);
                            }
                        }
                        Err(err) => match err.disposition() {
                            ErrorDisposition::SpaceDeleted | ErrorDisposition::Abort => {
                                return Err(err)
                            }
                            ErrorDisposition::WriterUnavailable => {
                                let status = WriterStatus::of(&err);
                                self.store.set_writer_status(&repo_did, status).await?;
                                report.writers_unavailable += 1;
                                if report.writers_failed == 0
                                    && max_space_rev.as_ref().is_none_or(|cur| &sr > cur)
                                {
                                    max_space_rev = Some(sr);
                                }
                            }
                            ErrorDisposition::WriterEmpty => {
                                self.store.empty_repo(&repo_did).await?;
                                report.writers_removed += 1;
                                if report.writers_failed == 0
                                    && max_space_rev.as_ref().is_none_or(|cur| &sr > cur)
                                {
                                    max_space_rev = Some(sr);
                                }
                            }
                            _ => {
                                report.writers_failed += 1;
                            }
                        },
                    }
                }
            }
        }

        // A full resweep drops stored repos missing from the live writer set, except on the first listing from a PDS the space moved to.
        if full_resweep {
            let is_moved = self.config.confirms_empty
                && (meta.listed_pds.as_ref()).is_some_and(|from| *from != authority_id.pds_url);
            for local_repo in self.store.list_repos().await? {
                if active_in_full_resweep.contains(&local_repo) {
                    continue;
                }
                let head = self.store.repo_head(&local_repo).await?;
                if head.is_some_and(|head| head.status == WriterStatus::Unlisted) {
                    continue;
                }
                if is_moved {
                    let (space, did) = (self.config.space.space_ref(), local_repo.as_str());
                    tracing::warn!(space, did, pds = %authority_id.pds_url, "keeping the records of a writer that the PDS the space moved to does not list");
                    let unlisted = WriterStatus::Unlisted;
                    self.store.set_writer_status(&local_repo, unlisted).await?;
                    report.writers_unavailable += 1;
                } else {
                    self.store.remove_repo(&local_repo, None).await?;
                    report.writers_removed += 1;
                }
            }
            *self.listed_all_at.lock().await = Some(now);
        }

        // Re-read metadata before saving so authority_pds / concurrent advances are preserved.
        let mut latest_meta = self.store.space_meta().await?;
        if report.writers_failed == 0 {
            if let Some(new_rev) = max_space_rev {
                if latest_meta
                    .space_rev
                    .as_ref()
                    .is_none_or(|cur| &new_rev > cur)
                {
                    latest_meta.space_rev = Some(new_rev);
                }
            }
            latest_meta.last_synced_at = Some(now);
        }
        if full_resweep {
            latest_meta.listed_pds = Some(authority_id.pds_url.clone());
        }
        latest_meta.authority_pds = Some(authority_id.pds_url);
        self.store.save_space_meta(&latest_meta).await?;
        self.resources.metrics.record_sweep(report.writers_synced);
        Ok(report)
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
    use crate::types::SpaceSyncerConfig;
    use async_trait::async_trait;
    use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
    use rsky_space::SpaceId;
    use serde_json::json;
    use std::sync::Arc;
    use tokio::sync::Semaphore;
    use url::Url;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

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

    /// The other half: `SpaceNotFound` the authority does **not** confirm.
    ///
    /// A space the host does not answer for -- a misconfigured authority URL,
    /// a space moved elsewhere -- raises the same `SpaceNotFound` a deleted
    /// one does. Purging on the name alone would throw away a live space's
    /// records on a routing mistake, so an unconfirmed `SpaceNotFound` parks
    /// exactly as it did before, and the store is left alone.
    #[tokio::test]
    async fn space_not_found_the_authority_does_not_confirm_parks_without_purging() {
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let (_, kem) = rsky_space::generate_credential_key();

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
                kem,
            }),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
        };

        let space_ref = space.space_ref();
        let authority = space.authority.clone();
        let issue_credential = move |req: &wiremock::Request| {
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
                    "iss": authority,
                    "sub": space_ref,
                    "jti": "j1",
                    "iat": 1,
                    "exp": 4102444800u64,
                    "cnf": {"kid": kid}
                }))
                .unwrap(),
            );
            ResponseTemplate::new(200).set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
        };

        // The authority keeps authorizing the sync: the space is alive, and
        // the `SpaceNotFound` came from somewhere other than a deletion.
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(issue_credential)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "SpaceNotFound", "message": "not here"})),
            )
            .mount(&server)
            .await;

        let store = Arc::new(InMemoryStore::new(space.clone()));
        let syncer = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            store.clone(),
            Arc::new(NoopAuthProvider),
            resources,
        );

        assert!(
            matches!(syncer.sweep().await, Err(DaemonError::SpaceNotFound(_))),
            "an unconfirmed SpaceNotFound must stay SpaceNotFound"
        );
        assert!(
            !store.is_purged(),
            "a space the authority did not confirm deleted was purged anyway"
        );
    }

    /// A deleted space answers `listWriters` with `SpaceNotFound`.
    ///
    /// `listWriters.json` declares `SpaceNotFound`, `RepoTakendown` and
    /// `RepoDeactivated` -- not `SpaceDeleted` -- and the reference PDS sends
    /// `SpaceNotFound` here too. So the name a deleted space arrives under on
    /// this route is the same name a host that never answered for the space
    /// would send, and the syncer cannot tell them apart from the name alone.
    ///
    /// Only the authority may confirm a deletion (0016 beta, §Space
    /// deletion), through `authorizeSpaceSync`, which does declare
    /// `SpaceDeleted`. So the syncer asks before it decides: confirmed, it
    /// purges; unconfirmed, `SpaceNotFound` parks as it always did.
    ///
    /// Without that confirmation the syncer parks and keeps every member's
    /// records in a space its authority has deleted.
    #[tokio::test]
    async fn space_not_found_from_list_writers_purges_once_the_authority_confirms() {
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let (_, kem) = rsky_space::generate_credential_key();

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
                kem,
            }),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
        };

        let space_ref = space.space_ref();
        let authority = space.authority.clone();
        let issue_credential = move |req: &wiremock::Request| {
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
                    "iss": authority,
                    "sub": space_ref,
                    "jti": "j1",
                    "iat": 1,
                    "exp": 4102444800u64,
                    "cnf": {"kid": kid}
                }))
                .unwrap(),
            );
            ResponseTemplate::new(200).set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
        };

        // The credential the syncer is already holding when the space is
        // deleted underneath it: the first authorization succeeds, and the
        // confirmation that follows `SpaceNotFound` does not.
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(issue_credential)
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "SpaceDeleted", "message": "gone"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "SpaceNotFound", "message": "gone"})),
            )
            .mount(&server)
            .await;

        let store = Arc::new(InMemoryStore::new(space.clone()));
        let syncer = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            store.clone(),
            Arc::new(NoopAuthProvider),
            resources,
        );

        assert!(
            matches!(syncer.sweep().await, Err(DaemonError::SpaceDeleted)),
            "a listWriters SpaceNotFound the authority confirms as a deletion must \
             end the sweep as a deletion"
        );
        assert!(
            store.is_purged(),
            "the space was confirmed deleted and its records were not purged"
        );
    }

    #[tokio::test]
    async fn sweep_handles_auth_list_writers_and_writer_error_dispositions() {
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let (_, kem) = rsky_space::generate_credential_key();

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
                kem,
            }),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
        };

        // 1. authorizeSpaceSync fails with non-SpaceDeleted error -> propagates.
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(json!({"error": "AppNotAuthorized", "message": "denied"})),
            )
            .mount(&server)
            .await;
        let syncer = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            Arc::new(InMemoryStore::new(space.clone())),
            Arc::new(NoopAuthProvider),
            resources.clone(),
        );
        assert!(matches!(
            syncer.sweep().await,
            Err(DaemonError::AppNotAuthorized(_))
        ));

        let mock_auth = |space: &SpaceId| {
            let space_ref = space.space_ref();
            let authority = space.authority.clone();
            move |req: &wiremock::Request| {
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
                        "iss": authority,
                        "sub": space_ref,
                        "jti": "j1",
                        "iat": 1,
                        "exp": 4102444800u64,
                        "cnf": {"kid": kid}
                    }))
                    .unwrap(),
                );
                ResponseTemplate::new(200)
                    .set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
            }
        };

        // 2. authorizeSpaceSync succeeds, listWriters returns non-SpaceDeleted error -> propagates.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(mock_auth(&space))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;
        assert!(matches!(
            syncer.sweep().await,
            Err(DaemonError::UpstreamHttp { status: 500, .. })
        ));

        // 3. listWriters returns SpaceDeleted -> purges store and returns SpaceDeleted.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "SpaceDeleted", "message": "gone"})),
            )
            .mount(&server)
            .await;
        assert!(matches!(
            syncer.sweep().await,
            Err(DaemonError::SpaceDeleted)
        ));

        // 4. Writer error dispositions: RepoDeactivated, RepoSuspended, and HTTP 500 (writers_failed).
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(mock_auth(&space))
            .mount(&server)
            .await;
        let data_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, [1u8; 32]);
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "repos": [
                    {
                        "$type": "com.atproto.space.defs#repoWrite",
                        "repo": "did:plc:deact",
                        "repoRev": "3jzfcijpj2z2a",
                        "data": {"$bytes": data_b64},
                        "spaceRev": "3jzfcijpj2z2a"
                    },
                    {
                        "$type": "com.atproto.space.defs#repoWrite",
                        "repo": "did:plc:susp",
                        "repoRev": "3jzfcijpj2z2b",
                        "data": {"$bytes": data_b64},
                        "spaceRev": "3jzfcijpj2z2b"
                    },
                    {
                        "$type": "com.atproto.space.defs#repoWrite",
                        "repo": "did:plc:fail500",
                        "repoRev": "3jzfcijpj2z2c",
                        "data": {"$bytes": data_b64},
                        "spaceRev": "3jzfcijpj2z2c"
                    }
                ]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .and(query_param("repo", "did:plc:deact"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "RepoDeactivated", "message": "deact"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .and(query_param("repo", "did:plc:susp"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "RepoSuspended", "message": "susp"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .and(query_param("repo", "did:plc:fail500"))
            .respond_with(ResponseTemplate::new(500).set_body_string("err"))
            .mount(&server)
            .await;

        let store2 = Arc::new(InMemoryStore::new(space.clone()));
        let syncer2 = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            store2.clone(),
            Arc::new(NoopAuthProvider),
            resources.clone(),
        );
        let report = syncer2.sweep().await.unwrap();
        assert_eq!(report.writers_unavailable, 2);
        assert_eq!(report.writers_failed, 1);
        // Because fail500 failed, space_rev and last_synced_at must NOT advance past it.
        assert!(store2.space_meta().await.unwrap().space_rev.is_none());
        assert!(store2.space_meta().await.unwrap().last_synced_at.is_none());
        assert_eq!(
            store2
                .repo_head(&Did::parse("did:plc:deact").unwrap())
                .await
                .unwrap()
                .unwrap()
                .status,
            WriterStatus::Deactivated
        );
        assert_eq!(
            store2
                .repo_head(&Did::parse("did:plc:susp").unwrap())
                .await
                .unwrap()
                .unwrap()
                .status,
            WriterStatus::Suspended
        );

        // 5. InvalidCursor on incremental listWriters falls back to full resweep.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(mock_auth(&space))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .and(query_param("cursor", "3jzfcijpj2z2a"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "InvalidCursor", "message": "expired"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"repos": []})))
            .mount(&server)
            .await;
        let store3 = Arc::new(InMemoryStore::new(space.clone()));
        store3
            .save_space_meta(&crate::types::SpaceMeta {
                space: space.clone(),
                space_rev: Some(Tid::parse("3jzfcijpj2z2a").unwrap()),
                last_synced_at: Some(chrono::Utc::now()),
                authority_pds: None,
                listed_pds: None,
            })
            .await
            .unwrap();
        let syncer3 = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            store3.clone(),
            Arc::new(NoopAuthProvider),
            resources.clone(),
        );
        let report3 = syncer3.sweep().await.unwrap();
        assert!(report3.full_resweep);
        let listed_from = store3.space_meta().await.unwrap().listed_pds;
        assert_eq!(listed_from, Some(url.clone()));

        // Only a full listing records which PDS all writers were listed from.
        let partly = Arc::new(InMemoryStore::new(space.clone()));
        let before = Url::parse("https://before.example").unwrap();
        let mut meta = partly.space_meta().await.unwrap();
        meta.space_rev = Some(Tid::parse("3jzfcijpj2z2b").unwrap());
        meta.last_synced_at = Some(chrono::Utc::now());
        meta.listed_pds = Some(before.clone());
        partly.save_space_meta(&meta).await.unwrap();
        let syncer = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            partly.clone(),
            Arc::new(NoopAuthProvider),
            resources.clone(),
        );
        assert!(!syncer.sweep().await.unwrap().full_resweep);
        let listed_from = partly.space_meta().await.unwrap().listed_pds;
        assert_eq!(listed_from, Some(before));

        // 6. Full resweep with RepoRemoved entry + already-synced writer + mid-sweep SpaceDeleted.
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(mock_auth(&space))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listWriters"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "repos": [
                    {
                        "$type": "com.atproto.space.defs#repoRemoved",
                        "repo": "did:plc:removed",
                        "spaceRev": "3jzfcijpj2z2a"
                    },
                    {
                        "$type": "com.atproto.space.defs#repoWrite",
                        "repo": "did:plc:unchanged",
                        "repoRev": "3jzfcijpj2z2b",
                        "data": {"$bytes": data_b64},
                        "spaceRev": "3jzfcijpj2z2b"
                    }
                ]
            })))
            .mount(&server)
            .await;
        let store4 = Arc::new(InMemoryStore::new(space.clone()));
        let unchanged_did = Did::parse("did:plc:unchanged").unwrap();
        store4
            .replace_repo_snapshot(
                &unchanged_did,
                &crate::types::VerifiedRepoSnapshot {
                    records: vec![],
                    rev: Tid::parse("3jzfcijpj2z2b").unwrap(),
                    data: [1u8; 32],
                },
                &crate::types::RepoHead {
                    rev: Some(Tid::parse("3jzfcijpj2z2b").unwrap()),
                    data: [1u8; 32],
                    lthash_state: [0u8; 2048],
                    status: WriterStatus::Active,
                    host: None,
                },
            )
            .await
            .unwrap();
        let syncer4 = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            store4.clone(),
            Arc::new(NoopAuthProvider),
            resources.clone(),
        );
        let report4 = syncer4.sweep().await.unwrap();
        assert_eq!(report4.writers_removed, 1);
        assert_eq!(
            store4.space_meta().await.unwrap().space_rev,
            Some(Tid::parse("3jzfcijpj2z2b").unwrap())
        );

        // 7. Mid-sweep SpaceDeleted when a writer sync triggers reauth after deletion.
        server.reset().await;
        let auth_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let auth_calls_c = auth_calls.clone();
        let sp_ref7 = space.space_ref();
        let sp_auth7 = space.authority.clone();
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(move |req: &wiremock::Request| {
                if auth_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                    return ResponseTemplate::new(400)
                        .set_body_json(json!({"error": "SpaceDeleted", "message": "gone"}));
                }
                let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
                let kid = body["credentialKey"].as_str().unwrap().to_string();
                let h = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(
                        &json!({"typ": "atproto-space-credential+jwt", "alg": "ES256K"}),
                    )
                    .unwrap(),
                );
                // Already past renew_at() so the next ensure_credential inside sync_repo reauths.
                let p = base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    serde_json::to_vec(&json!({
                        "iss": sp_auth7,
                        "sub": sp_ref7,
                        "jti": "j1",
                        "iat": 1,
                        "exp": 2,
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
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "repos": [{
                    "$type": "com.atproto.space.defs#repoWrite",
                    "repo": "did:plc:late",
                    "repoRev": "3jzfcijpj2z2c",
                    "data": {"$bytes": data_b64},
                    "spaceRev": "3jzfcijpj2z2c"
                }]
            })))
            .mount(&server)
            .await;
        let syncer5 = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            Arc::new(InMemoryStore::new(space)),
            Arc::new(NoopAuthProvider),
            resources.clone(),
        );
        assert!(matches!(
            syncer5.sweep().await,
            Err(DaemonError::SpaceDeleted)
        ));
    }
}
