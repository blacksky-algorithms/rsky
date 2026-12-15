#![allow(dead_code)]

use async_trait::async_trait;
use rsky_daemon::{
    DaemonError, Did, IdentityResolver, InMemoryStore, NoopAuthProvider, NoopMetrics, Nsid,
    RecordKey, ResolvedIdentity, SpaceId, SpaceSyncer, SpaceSyncerConfig, SyncerResources,
};
use rsky_identity::did::atproto_data::get_did_key_from_multibase;
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_identity::types::DidDocument;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use url::Url;

/// Minimal PLC-backed [`IdentityResolver`] for live Tier 2 conformance tests.
pub struct PlcIdentityResolver {
    plc_url: String,
    http: reqwest::Client,
}

impl PlcIdentityResolver {
    pub fn new(plc_url: String) -> Self {
        Self {
            plc_url: plc_url.trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl IdentityResolver for PlcIdentityResolver {
    async fn resolve(
        &self,
        did: &Did,
        _force_refresh: bool,
    ) -> Result<ResolvedIdentity, DaemonError> {
        let url = format!("{}/{}", self.plc_url, did.as_str());
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| DaemonError::Identity(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DaemonError::Identity(format!(
                "PLC returned {} for {}",
                resp.status(),
                did.as_str()
            )));
        }
        let doc: DidDocument = resp
            .json()
            .await
            .map_err(|e| DaemonError::Identity(e.to_string()))?;
        let pds_str = doc
            .service
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .find(|s| s.id == "#atproto_pds" || s.id.ends_with("#atproto_pds"))
            .map(|s| s.service_endpoint.clone())
            .ok_or_else(|| DaemonError::Identity(format!("no #atproto_pds in {}", did.as_str())))?;
        let mut pds_url = Url::parse(&pds_str).map_err(|e| DaemonError::Identity(e.to_string()))?;
        // Docker containers publish `host.docker.internal` for cross-container
        // reachability; host-side syncer tests connect via loopback.
        if matches!(
            pds_url.host_str(),
            Some("host.docker.internal") | Some("127.0.0.1") | Some("localhost")
        ) {
            let _ = pds_url.set_host(Some("127.0.0.1"));
            let _ = pds_url.set_scheme("http");
        }
        let extract_key = |fragment: &str| -> Option<String> {
            doc.verification_method
                .as_deref()?
                .iter()
                .find(|m| m.id == fragment || m.id.ends_with(fragment))
                .and_then(|m| {
                    let multibase = m.public_key_multibase.as_deref()?;
                    get_did_key_from_multibase(
                        rsky_identity::did::atproto_data::VerificationMaterial {
                            r#type: m.r#type.clone(),
                            public_key_multibase: multibase.to_string(),
                        },
                    )
                    .ok()
                    .flatten()
                })
        };
        Ok(ResolvedIdentity {
            pds_url,
            kem_key: extract_key("#atproto_kem"),
            signing_key: extract_key("#atproto"),
        })
    }
}

pub struct LiveAccount {
    pub did: String,
    pub access_jwt: String,
}

/// Create an account on a live PDS over HTTP XRPC.
pub async fn create_live_account(
    pds_url: &str,
    handle: &str,
    email: &str,
    password: &str,
) -> LiveAccount {
    let http = reqwest::Client::new();
    let resp = http
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            pds_url.trim_end_matches('/')
        ))
        .json(&json!({
            "handle": handle,
            "email": email,
            "password": password,
        }))
        .send()
        .await
        .expect("createAccount request");
    let status = resp.status();
    let body: Value = resp.json().await.expect("createAccount json");
    assert!(
        status.is_success(),
        "createAccount failed ({status}): {body}"
    );
    LiveAccount {
        did: body["did"].as_str().expect("did").to_string(),
        access_jwt: body["accessJwt"].as_str().expect("accessJwt").to_string(),
    }
}

/// Shared live conformance scenario: works against single-PDS (`authority_pds == member_pds`)
/// and cross-PDS federation (`authority_pds != member_pds`).
pub async fn run_live_conformance(
    authority_pds_url: &str,
    member_pds_url: &str,
    plc_url: &str,
    tag: &str,
) {
    let http = reqwest::Client::new();
    let auth = create_live_account(
        authority_pds_url,
        &format!("auth-{tag}.test"),
        &format!("auth-{tag}@example.test"),
        "password-123",
    )
    .await;
    let member = create_live_account(
        member_pds_url,
        &format!("mem-{tag}.test"),
        &format!("mem-{tag}@example.test"),
        "password-123",
    )
    .await;

    // 1. Create a publicRead memberspace on the authority PDS.
    let create_resp = http
        .post(format!(
            "{}/xrpc/com.atproto.space.createSpace",
            authority_pds_url.trim_end_matches('/')
        ))
        .bearer_auth(&auth.access_jwt)
        .json(&json!({
            "spaceType": "com.example.forum",
            "skey": format!("conf-{tag}"),
            "policy": {
                "$type": "com.atproto.memberspace.policy",
                "publicRead": true,
                "publicWrite": false
            }
        }))
        .send()
        .await
        .expect("createSpace");
    let create_status = create_resp.status();
    let create_body: Value = create_resp.json().await.expect("createSpace json");
    assert!(
        create_status.is_success(),
        "createSpace failed ({create_status}): {create_body}"
    );
    let space_str = create_body["space"]
        .as_str()
        .expect("space ref in createSpace output");
    let space = SpaceId::parse(space_str).expect("valid space ref");

    // Add member as writer on the authority PDS.
    let add_resp = http
        .post(format!(
            "{}/xrpc/com.atproto.memberspace.putMembers",
            authority_pds_url.trim_end_matches('/')
        ))
        .bearer_auth(&auth.access_jwt)
        .json(&json!({
            "space": space.space_ref(),
            "members": [{"did": member.did, "read": true, "write": true}]
        }))
        .send()
        .await
        .expect("putMembers");
    assert!(
        add_resp.status().is_success(),
        "putMembers failed: {}",
        add_resp.text().await.unwrap_or_default()
    );

    // 2. Member writes a record on their PDS.
    let rkey = "3jzfcijpj2z2a";
    let write_resp = http
        .post(format!(
            "{}/xrpc/com.atproto.space.createRecord",
            member_pds_url.trim_end_matches('/')
        ))
        .bearer_auth(&member.access_jwt)
        .json(&json!({
            "space": space.space_ref(),
            "repo": member.did,
            "collection": "com.example.post",
            "rkey": rkey,
            "record": {
                "$type": "com.example.post",
                "text": format!("hello from {tag}")
            }
        }))
        .send()
        .await
        .expect("createRecord");
    assert!(
        write_resp.status().is_success(),
        "createRecord failed: {}",
        write_resp.text().await.unwrap_or_default()
    );

    // 3. Run SpaceSyncer::sweep() (polling briefly for cross-PDS async notifyRepoUpdate)
    //    and verify canonical DAG-CBOR + CID + LtHash.
    let store = Arc::new(InMemoryStore::new(space.clone()));
    let resources = SyncerResources {
        recovery_limiter: Arc::new(Semaphore::new(1)),
        blob_transfer_limiter: Arc::new(Semaphore::new(4)),
        safe_http: SafeClient::new(NetworkPolicy::PERMISSIVE, Duration::from_secs(10)).unwrap(),
        resolver: Arc::new(PlcIdentityResolver::new(plc_url.to_string())),
        metrics: Arc::new(NoopMetrics),
        max_blob_bytes: rsky_daemon::DEFAULT_MAX_BLOB_BYTES,
    };
    let syncer = SpaceSyncer::new(
        SpaceSyncerConfig::new(space.clone()),
        store.clone(),
        Arc::new(NoopAuthProvider),
        resources,
    );

    let member_did = Did::parse(&member.did).unwrap();
    let collection = Nsid::parse("com.example.post").unwrap();
    let rkey_typed = RecordKey::parse(rkey).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let report = syncer.sweep().await.expect("sweep should succeed");
        if report.writers_synced >= 1
            && store
                .get_record(&member_did, &collection, &rkey_typed)
                .is_some()
        {
            break;
        }
        if std::time::Instant::now() >= deadline {
            panic!("timed out waiting for {tag} write notification to reach authority PDS");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let from_oplog = store
        .get_record(&member_did, &collection, &rkey_typed)
        .expect("record synced via listRepoOps");
    assert_eq!(
        from_oplog.decode_json().unwrap()["text"],
        format!("hello from {tag}")
    );

    // 4. Full-state framed STAR recovery must produce byte-identical canonical DAG-CBOR & CID.
    syncer
        .recover_repo(&member_did)
        .await
        .expect("STAR recovery should succeed");
    let from_star = store
        .get_record(&member_did, &collection, &rkey_typed)
        .expect("record synced via getRepo STAR");
    assert_eq!(from_star.cid, from_oplog.cid);
    assert_eq!(from_star.cbor, from_oplog.cbor);

    // 5. Delete space and confirm SpaceDeleted.
    let del_resp = http
        .post(format!(
            "{}/xrpc/com.atproto.space.deleteSpace",
            authority_pds_url.trim_end_matches('/')
        ))
        .bearer_auth(&auth.access_jwt)
        .json(&json!({ "space": space.space_ref() }))
        .send()
        .await
        .expect("deleteSpace");
    assert!(
        del_resp.status().is_success(),
        "deleteSpace failed: {}",
        del_resp.text().await.unwrap_or_default()
    );

    let err = syncer.authorize().await.unwrap_err();
    assert!(matches!(err, DaemonError::SpaceDeleted));
    let sweep_err = syncer.sweep().await.unwrap_err();
    assert!(matches!(sweep_err, DaemonError::SpaceDeleted));
    assert!(store.is_purged());
}
