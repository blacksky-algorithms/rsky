use crate::client::account::status_at_pds;
use crate::client::repo_host::HttpRepoHost;
use crate::error::{DaemonError, ErrorDisposition};
use crate::store::SpaceStore;
use crate::sync::SpaceSyncer;
use crate::types::{
    CanonicalRecord, Did, Nsid, RecordKey, RecordOp, RepoHead, SpaceCredential, Tid,
    VerifiedRepoDelta, VerifiedRepoSnapshot, WriterStatus,
};
use bytes::Bytes;
use lexicon_cid::Cid;
use rsky_lexicon::com::atproto::space::RepoOp;
use rsky_space::car::cid_for_block;
use rsky_space::lthash::{element as lthash_element, LtHash};
use rsky_space::star::json_to_canonical_cbor;
use std::collections::HashSet;

const DAG_CBOR_CODEC: u64 = 0x71;

fn parse_canonical_cid(raw: &str) -> Result<Cid, DaemonError> {
    (!raw.contains('/'))
        .then(|| Cid::try_from(raw).ok())
        .flatten()
        .filter(|c| c.to_string() == raw)
        .ok_or_else(|| DaemonError::InvalidSyntax {
            kind: "cid",
            value: raw.to_string(),
        })
}

/// Build verified [`RecordOp`]s and fold them onto a cloned [`LtHash`] accumulator.
/// Every inlined JSON value is re-encoded to canonical DRISL/DAG-CBOR and its
/// computed CID is verified against `op.cid` before any state is committed.
fn verify_and_fold_ops(
    ops: Vec<RepoOp>,
    mut lthash: LtHash,
) -> Result<(Vec<RecordOp>, LtHash), DaemonError> {
    let mut verified = Vec::with_capacity(ops.len());
    let mut unresolved_superseded: HashSet<(String, String)> = HashSet::new();
    for op in ops {
        let collection = Nsid::parse(op.collection)?;
        let rkey = RecordKey::parse(op.rkey)?;
        let path_key = (collection.as_str().to_string(), rkey.as_str().to_string());
        let prev_cid = op.prev.as_deref().map(parse_canonical_cid).transpose()?;
        if let Some(prev) = prev_cid {
            lthash.remove(&lthash_element(
                collection.as_str(),
                rkey.as_str(),
                &prev.to_string(),
            ));
        }

        match op.cid {
            Some(cid_str) => {
                let expected_cid = parse_canonical_cid(&cid_str)?;
                lthash.add(&lthash_element(
                    collection.as_str(),
                    rkey.as_str(),
                    &expected_cid.to_string(),
                ));
                match op.value {
                    Some(val) => {
                        if !val.is_object() {
                            return Err(DaemonError::Diverged(format!(
                                "listRepoOps record value for {collection}/{rkey} is not a JSON object"
                            )));
                        }
                        let cbor_vec = json_to_canonical_cbor(&val)
                            .map_err(|e| DaemonError::Diverged(format!("invalid op json: {e}")))?;
                        let computed = cid_for_block(DAG_CBOR_CODEC, &cbor_vec);
                        if computed != expected_cid {
                            return Err(DaemonError::Diverged(format!(
                                "listRepoOps CID mismatch for {collection}/{rkey}: expected {expected_cid}, computed {computed}"
                            )));
                        }
                        let rec = CanonicalRecord {
                            collection,
                            rkey,
                            cid: expected_cid,
                            cbor: Bytes::from(cbor_vec),
                        };
                        unresolved_superseded.remove(&path_key);
                        if let Some(prev) = prev_cid {
                            verified.push(RecordOp::Update {
                                record: rec,
                                prev_cid: prev,
                            });
                        } else {
                            verified.push(RecordOp::Create(rec));
                        }
                    }
                    None => {
                        unresolved_superseded.insert(path_key);
                        verified.push(RecordOp::Superseded {
                            collection,
                            rkey,
                            cid: expected_cid,
                            prev_cid,
                        });
                    }
                }
            }
            None => {
                let prev = prev_cid.ok_or_else(|| {
                    DaemonError::Diverged(format!(
                        "delete op for {collection}/{rkey} missing prev cid"
                    ))
                })?;
                unresolved_superseded.remove(&path_key);
                verified.push(RecordOp::Delete {
                    collection,
                    rkey,
                    prev_cid: prev,
                });
            }
        }
    }
    if !unresolved_superseded.is_empty() {
        return Err(DaemonError::Diverged(
            "listRepoOps omitted value on non-superseded op(s)".into(),
        ));
    }
    Ok((verified, lthash))
}

/// What has been tried again for one writer: each remedy is worth one attempt.
#[derive(Default)]
struct WriterRetry {
    refreshed: bool,
    reauthorized: bool,
    moved: bool,
    /// The PDS the repo was last read from, if known.
    read_from: Option<url::Url>,
}

impl<S: SpaceStore> SpaceSyncer<S> {
    /// Whether a failed call to a writer's PDS should be retried. A rejected
    /// credential is replaced. A PDS that has no such repo, or whose MAC does
    /// not verify, may be one the writer has left, so the DID is resolved
    /// again.
    async fn retry_writer(
        &self,
        retry: &mut WriterRetry,
        cred: &SpaceCredential,
        err: &DaemonError,
    ) -> bool {
        if matches!(err, DaemonError::CredentialRejected(_)) && !retry.reauthorized {
            self.discard_credential(cred).await;
            retry.reauthorized = true;
            return true;
        }
        let moved = match err.disposition() {
            ErrorDisposition::RefreshDidAndRetry => {
                self.resources.metrics.record_mac_retry();
                true
            }
            ErrorDisposition::WriterEmpty | ErrorDisposition::WriterUnavailable => true,
            _ => matches!(err, DaemonError::SpaceNotFound(_)),
        };
        moved && !std::mem::replace(&mut retry.refreshed, true)
    }

    /// What an error means for the writer's records. Returns `None` when the
    /// writer has moved and the new PDS should be asked instead.
    ///
    /// A PDS gives the same answer for a repo that was emptied, for an account
    /// it no longer has, and when it has lost its data. Only the first is the
    /// writer's choice, and only a PDS that still has the account can confirm
    /// it.
    async fn why_gone(
        &self,
        retry: &mut WriterRetry,
        repo: &Did,
        asked: &url::Url,
        err: DaemonError,
    ) -> Option<DaemonError> {
        if !self.config.confirms_empty || !matches!(err, DaemonError::RepoNotFound) {
            return Some(err);
        }
        let (space, did) = (self.config.space.space_ref(), repo.as_str());
        let unsure = |error: DaemonError| {
            tracing::warn!(space, did, pds = %asked, %error, "keeping the records of a repo that its PDS no longer has");
            DaemonError::Identity(format!(
                "cannot tell whether {did} emptied its repo: {error}"
            ))
        };
        let current = match self.resources.resolver.resolve(repo, true).await {
            Ok(identity) => identity.pds_url,
            Err(error) => return Some(unsure(error)),
        };
        if current != *asked {
            if std::mem::replace(&mut retry.moved, true) {
                return Some(unsure(err));
            }
            tracing::info!(space, did, pds = %current, "a writer has moved");
            return None;
        }
        match status_at_pds(&self.resources.safe_http, &current, repo).await {
            Ok(answer) if answer.active => {
                // The account moved and the new PDS has no repo for it. That
                // is not the writer emptying the repo.
                if retry
                    .read_from
                    .as_ref()
                    .is_some_and(|host| *host != current)
                {
                    tracing::warn!(space, did, pds = %current, "keeping the records of a repo that the PDS its account moved to does not have");
                    return Some(DaemonError::RepoMissing);
                }
                tracing::info!(space, did, "a writer has emptied its repo");
                Some(err)
            }
            // The account's status decides this. A separate account check
            // reads it.
            Ok(_) | Err(DaemonError::RepoNotFound) => {
                tracing::warn!(space, did, pds = %current, "keeping the records of a repo whose account is not active at its PDS");
                Some(DaemonError::RepoDeactivated)
            }
            Err(error) => Some(unsure(error)),
        }
    }

    async fn resolve_writer_with_kem(
        &self,
        repo: &Did,
        force_refresh: bool,
    ) -> Result<(url::Url, String), DaemonError> {
        let id = self.resources.resolver.resolve(repo, force_refresh).await?;
        let kem = id.kem_key.ok_or_else(|| {
            DaemonError::Identity(format!("writer {} has no #atproto_kem key", repo.as_str()))
        })?;
        Ok((id.pds_url, kem))
    }

    /// Incrementally sync a single writer repo via `listRepoOps`, retrying once
    /// with a forced DID refresh on MAC failure and falling back to framed STAR
    /// recovery if history is unavailable or diverged.
    pub(crate) async fn sync_repo_inner(&self, repo: &Did) -> Result<(), DaemonError> {
        let existing_head = self.store.repo_head(repo).await?;
        let since = existing_head.as_ref().and_then(|h| h.rev.as_ref());
        let base_lthash = existing_head
            .as_ref()
            .filter(|h| h.rev.is_some())
            .map(|h| LtHash::from_state_bytes(&h.lthash_state))
            .unwrap_or_default();

        let client = HttpRepoHost::new(&self.resources.safe_http);
        let mut retry = WriterRetry {
            read_from: existing_head.as_ref().and_then(|head| head.host.clone()),
            ..Default::default()
        };
        let (host, pages) = loop {
            let cred = self.ensure_credential().await?;
            let (pds_url, kem_key) = self.resolve_writer_with_kem(repo, retry.refreshed).await?;
            match client
                .list_repo_ops(&pds_url, &self.config.space, repo, &kem_key, &cred, since)
                .await
            {
                Ok(p) => break (pds_url, p),
                Err(err) if self.retry_writer(&mut retry, &cred, &err).await => {}
                Err(err) if err.disposition() == ErrorDisposition::RecoverFullRepo => {
                    return self.recover_repo_inner(repo).await;
                }
                Err(err) => {
                    let Some(err) = self.why_gone(&mut retry, repo, &pds_url, err).await else {
                        continue;
                    };
                    self.resources.metrics.record_error(err.disposition());
                    return Err(err);
                }
            }
        };

        let (ops, new_lthash) = match verify_and_fold_ops(pages.ops, base_lthash) {
            Ok(res) => res,
            Err(err) if err.disposition() == ErrorDisposition::RecoverFullRepo => {
                return self.recover_repo_inner(repo).await;
            }
            Err(err) => return Err(err),
        };

        if new_lthash.hash() != pages.final_data {
            return self.recover_repo_inner(repo).await;
        }

        let final_rev = Tid::parse(pages.final_commit.rev)?;
        let delta = VerifiedRepoDelta {
            ops,
            final_rev: final_rev.clone(),
            final_data: pages.final_data,
        };
        let new_head = RepoHead {
            rev: Some(final_rev),
            data: pages.final_data,
            lthash_state: new_lthash.state_bytes(),
            status: WriterStatus::Active,
            host: Some(host),
        };
        self.store.commit_repo_delta(repo, &delta, &new_head).await
    }

    /// Force a full-state framed STAR recovery (`getRepo`) for a single writer repo,
    /// serialized by [`crate::SyncerResources::recovery_limiter`].
    pub(crate) async fn recover_repo_inner(&self, repo: &Did) -> Result<(), DaemonError> {
        let _permit = self
            .resources
            .recovery_limiter
            .acquire()
            .await
            .map_err(|_| DaemonError::Store("recovery limiter closed".into()))?;
        let client = HttpRepoHost::new(&self.resources.safe_http);

        let mut retry = WriterRetry {
            read_from: (self.store.repo_head(repo).await?).and_then(|head| head.host),
            ..Default::default()
        };
        let (host, validated) = loop {
            let cred = self.ensure_credential().await?;
            let (pds_url, kem_key) = self.resolve_writer_with_kem(repo, retry.refreshed).await?;
            match client
                .get_repo(&pds_url, &self.config.space, repo, &kem_key, &cred)
                .await
            {
                Ok(v) => break (pds_url, v),
                Err(err) if self.retry_writer(&mut retry, &cred, &err).await => {}
                Err(err) => {
                    let Some(err) = self.why_gone(&mut retry, repo, &pds_url, err).await else {
                        continue;
                    };
                    self.resources.metrics.record_recovery(false);
                    self.resources.metrics.record_error(err.disposition());
                    return Err(err);
                }
            }
        };

        let rev = Tid::parse(validated.rev)?;
        let mut records = Vec::with_capacity(validated.records.len());
        for rec in validated.records {
            records.push(CanonicalRecord {
                collection: Nsid::parse(rec.collection)?,
                rkey: RecordKey::parse(rec.rkey)?,
                cid: rec.cid,
                cbor: Bytes::from(rec.cbor),
            });
        }
        let snapshot = VerifiedRepoSnapshot {
            records,
            rev: rev.clone(),
            data: validated.data,
        };
        let new_head = RepoHead {
            rev: Some(rev),
            data: validated.data,
            lthash_state: validated.lthash_state,
            status: WriterStatus::Active,
            host: Some(host),
        };
        self.store
            .replace_repo_snapshot(repo, &snapshot, &new_head)
            .await?;
        self.resources.metrics.record_recovery(true);
        Ok(())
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
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn make_resources(url: Url, kem: Option<String>) -> SyncerResources {
        SyncerResources {
            recovery_limiter: Arc::new(Semaphore::new(2)),
            blob_transfer_limiter: Arc::new(Semaphore::new(2)),
            safe_http: SafeClient::new(
                NetworkPolicy::PERMISSIVE,
                std::time::Duration::from_secs(5),
            )
            .unwrap(),
            resolver: Arc::new(StaticResolver { url, kem }),
            metrics: Arc::new(NoopMetrics),
            max_blob_bytes: crate::sync::DEFAULT_MAX_BLOB_BYTES,
        }
    }

    struct StaticResolver {
        url: url::Url,
        kem: Option<String>,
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
                kem_key: self.kem.clone(),
                signing_key: None,
            })
        }
    }

    #[test]
    fn verify_and_fold_ops_handles_all_variants_and_errors() {
        let v1 = json!({"$type": "com.example.post", "text": "v1"});
        let c1 = cid_for_block(DAG_CBOR_CODEC, &json_to_canonical_cbor(&v1).unwrap()).to_string();
        let v2 = json!({"$type": "com.example.post", "text": "v2"});
        let c2 = cid_for_block(DAG_CBOR_CODEC, &json_to_canonical_cbor(&v2).unwrap()).to_string();

        // Create, Update, Superseded (resolved by Delete), Delete sequence.
        let ops = vec![
            RepoOp {
                collection: "com.example.post".into(),
                rkey: "3jzfcijpj2z2a".into(),
                cid: Some(c1.clone()),
                prev: None,
                value: Some(v1.clone()),
                rev: "3jzfcijpj2z2a".into(),
            },
            RepoOp {
                collection: "com.example.post".into(),
                rkey: "3jzfcijpj2z2a".into(),
                cid: Some(c2.clone()),
                prev: Some(c1.clone()),
                value: Some(v2),
                rev: "3jzfcijpj2z2b".into(),
            },
            RepoOp {
                collection: "com.example.post".into(),
                rkey: "3jzfcijpj2z2b".into(),
                cid: Some(c1.clone()),
                prev: None,
                value: None,
                rev: "3jzfcijpj2z2c".into(),
            },
            RepoOp {
                collection: "com.example.post".into(),
                rkey: "3jzfcijpj2z2b".into(),
                cid: None,
                prev: Some(c1.clone()),
                value: None,
                rev: "3jzfcijpj2z2d".into(),
            },
        ];
        let (verified, _lt) = verify_and_fold_ops(ops, LtHash::default()).unwrap();
        assert!(matches!(verified[0], RecordOp::Create(_)));
        assert!(matches!(verified[1], RecordOp::Update { .. }));
        assert!(matches!(verified[2], RecordOp::Superseded { .. }));
        assert!(matches!(verified[3], RecordOp::Delete { .. }));

        // Unresolved superseded op (missing final value) triggers Diverged.
        let dangling = vec![RepoOp {
            collection: "com.example.post".into(),
            rkey: "3jzfcijpj2z2b".into(),
            cid: Some(c1.clone()),
            prev: None,
            value: None,
            rev: "3jzfcijpj2z2c".into(),
        }];
        assert!(matches!(
            verify_and_fold_ops(dangling, LtHash::default()),
            Err(DaemonError::Diverged(_))
        ));

        // Non-object value triggers Diverged.
        let non_obj = vec![RepoOp {
            collection: "com.example.post".into(),
            rkey: "3jzfcijpj2z2b".into(),
            cid: Some(c1),
            prev: None,
            value: Some(json!("not-an-object")),
            rev: "3jzfcijpj2z2c".into(),
        }];
        assert!(matches!(
            verify_and_fold_ops(non_obj, LtHash::default()),
            Err(DaemonError::Diverged(_))
        ));

        // Invalid prev CID.
        let bad_prev = vec![RepoOp {
            collection: "com.example.post".into(),
            rkey: "3jzfcijpj2z2a".into(),
            cid: None,
            prev: Some("bad-cid".into()),
            value: None,
            rev: "3jzfcijpj2z2a".into(),
        }];
        assert!(matches!(
            verify_and_fold_ops(bad_prev, LtHash::default()),
            Err(DaemonError::InvalidSyntax { kind: "cid", .. })
        ));

        // Invalid cid.
        let bad_cid = vec![RepoOp {
            collection: "com.example.post".into(),
            rkey: "3jzfcijpj2z2a".into(),
            cid: Some("bad-cid".into()),
            prev: None,
            value: Some(v1),
            rev: "3jzfcijpj2z2a".into(),
        }];
        assert!(matches!(
            verify_and_fold_ops(bad_cid, LtHash::default()),
            Err(DaemonError::InvalidSyntax { kind: "cid", .. })
        ));

        // Delete missing prev.
        let del_no_prev = vec![RepoOp {
            collection: "com.example.post".into(),
            rkey: "3jzfcijpj2z2a".into(),
            cid: None,
            prev: None,
            value: None,
            rev: "3jzfcijpj2z2a".into(),
        }];
        assert!(matches!(
            verify_and_fold_ops(del_no_prev, LtHash::default()),
            Err(DaemonError::Diverged(_))
        ));
    }

    fn mock_authorize_responder(space: &SpaceId) -> impl wiremock::Respond {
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
            ResponseTemplate::new(200).set_body_json(json!({"credential": format!("{h}.{p}.sig")}))
        }
    }

    #[tokio::test]
    async fn sync_repo_missing_kem_and_oplog_unavailable_fallback() {
        let server = MockServer::start().await;
        let url = Url::parse(&server.uri()).unwrap();
        let space = SpaceId::parse("at:space/did:plc:auth/com.example.f/main").unwrap();
        let repo = Did::parse("did:plc:alice").unwrap();

        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(mock_authorize_responder(&space))
            .mount(&server)
            .await;

        // 1. Missing #atproto_kem returns Identity error.
        let syncer = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            Arc::new(InMemoryStore::new(space.clone())),
            Arc::new(NoopAuthProvider),
            make_resources(url.clone(), None),
        );
        assert!(matches!(
            syncer.sync_repo(&repo).await,
            Err(DaemonError::Identity(_))
        ));

        // 2. OplogUnavailable triggers recover_repo fallback (which then hits getRepo -> RepoNotFound).
        let (_, kem) = rsky_space::generate_credential_key();
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "HistoryUnavailable", "message": "pruned"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.getRepo"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(json!({"error": "RepoNotFound", "message": "gone"})),
            )
            .mount(&server)
            .await;
        let syncer2 = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            Arc::new(InMemoryStore::new(space.clone())),
            Arc::new(NoopAuthProvider),
            make_resources(url, Some(kem)),
        );
        assert!(matches!(
            syncer2.sync_repo(&repo).await,
            Err(DaemonError::RepoNotFound)
        ));

        // 3. Valid MAC on listRepoOps with invalid op syntax returns InvalidSyntax directly.
        server.reset().await;
        let (kem_key, kem_pub) = rsky_space::generate_credential_key();
        let kem_secret = p256::SecretKey::from_slice(&kem_key.to_bytes()).unwrap();
        Mock::given(method("POST"))
            .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
            .respond_with(mock_authorize_responder(&space))
            .mount(&server)
            .await;
        let space_ref = space.space_ref();
        let repo_str = repo.as_str().to_string();
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.space.listRepoOps"))
            .respond_with(move |req: &wiremock::Request| {
                let accept = req
                    .headers
                    .get("accept-signature")
                    .unwrap()
                    .to_str()
                    .unwrap();
                let parsed =
                    rsky_space::mac::parse_mac_request(accept, rsky_space::mac::MacProfile::Commit)
                        .unwrap()
                        .unwrap();
                let shared = rsky_space::kem::decapsulate(&kem_secret, &parsed.key_share).unwrap();
                let data = LtHash::default().hash();
                let fields = rsky_space::mac::CommitFields {
                    ver: 1,
                    repo: repo_str.clone(),
                    space: space_ref.clone(),
                    rev: "3jzfcijpj2z2b".into(),
                    data,
                };
                let mac = rsky_space::mac::commit_mac_headers(&fields, &parsed, &shared).unwrap();
                let data_b64 =
                    base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, data);
                ResponseTemplate::new(200)
                    .insert_header("atproto-space-commit", mac.covered.as_str())
                    .insert_header("signature-input", mac.signature_input.as_str())
                    .insert_header("signature", mac.signature.as_str())
                    .set_body_json(json!({
                        "ops": [{
                            "collection": "not a valid nsid",
                            "rkey": "3jzfcijpj2z2a",
                            "cid": null,
                            "prev": null,
                            "rev": "3jzfcijpj2z2b"
                        }],
                        "commit": {
                            "ver": 1,
                            "repo": repo_str,
                            "space": space_ref,
                            "rev": "3jzfcijpj2z2b",
                            "data": {"$bytes": data_b64}
                        }
                    }))
            })
            .mount(&server)
            .await;
        let syncer3 = SpaceSyncer::new(
            SpaceSyncerConfig::new(space.clone()),
            Arc::new(InMemoryStore::new(space)),
            Arc::new(NoopAuthProvider),
            make_resources(Url::parse(&server.uri()).unwrap(), Some(kem_pub)),
        );
        assert!(matches!(
            syncer3.sync_repo(&repo).await,
            Err(DaemonError::InvalidSyntax { kind: "nsid", .. })
        ));
    }
}
