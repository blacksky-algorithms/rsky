//! Tier 1 fast in-process protocol & fault harness covering all 12 mandatory
//! scenarios (P1–P12) from Section 6 of the 0016-beta syncer plan.

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use lexicon_cid::Cid;
use rsky_daemon::test_support::{
    build_syncer, start_confirm_server, MockClock, MockIdentityResolver, MockPds, RepoData,
};
use rsky_daemon::{
    DaemonError, Did, DriverConfig, DriverStopReason, ErrorDisposition, InMemoryStore, NotifyToken,
    Nsid, RecordKey, RepoHead, SpaceDriver, SpaceId, SpaceMeta, SpaceStore, SpaceSyncer,
    SyncerResources, Tid, UpdateAction, VerifiedRepoDelta, VerifiedRepoSnapshot, WriterStatus,
    DEFAULT_MAX_BLOB_BYTES,
};
use rsky_identity::safe_fetch::{FetchError, NetworkPolicy};
use rsky_lexicon::com::atproto::space::{
    ConfirmRegistrationInput, NotifySpaceUpdateInput, SpaceUpdateEvent,
};
use serde_json::json;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;
use url::Url;

const AUTHORITY: &str = "did:plc:auth00000000000000000001";
const ALICE: &str = "did:plc:alice0000000000000000001";
const BOB: &str = "did:plc:bob000000000000000000001";
const CAROL: &str = "did:plc:carol0000000000000000001";

fn test_space() -> SpaceId {
    SpaceId::parse(&format!("at:space/{AUTHORITY}/com.example.forum/main")).unwrap()
}

/// P1: Fresh P-256 keypair on every `authorizeSpaceSync`; dynamic renewal at 80% of `(exp - iat)`
/// triggered automatically by `sweep()`.
#[tokio::test]
async fn p1_fresh_credential_key_per_reauth_and_80pct_renewal() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );

    let (syncer, _store) = build_syncer(
        space,
        resolver,
        clock.clone(),
        None,
        NetworkPolicy::PERMISSIVE,
    );
    let (cred1, _) = syncer.authorize().await.unwrap();
    assert_eq!(
        cred1.renew_at(),
        cred1.exp - (cred1.exp - cred1.iat).div_ceil(5)
    );

    // Reject old cnf.kid and advance past 80% lifetime; sweep() must auto-reauthorize.
    pds.state
        .write()
        .unwrap()
        .faults
        .reject_old_kids
        .insert(cred1.credential_key.clone());
    clock.advance(ChronoDuration::seconds(500));

    syncer.sweep().await.unwrap();
    let cred2 = syncer
        .cached_credential()
        .await
        .expect("renewed credential");
    assert_ne!(cred1.credential_key, cred2.credential_key);
}

/// P2: (a) Flip 1 byte in `Atproto-Space-Commit` MAC -> rejected with zero store mutation;
/// (b) rotate writer `#atproto_kem` while cached -> 1 forced DID refresh + retry succeeds.
#[tokio::test]
async fn p2_mac_tamper_rejected_and_kem_rotation_refreshes_once() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "hello"}),
    );
    let old_kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(old_kem), None);

    let (syncer, store) = build_syncer(
        space,
        resolver.clone(),
        clock,
        None,
        NetworkPolicy::PERMISSIVE,
    );
    let alice = Did::parse(ALICE).unwrap();

    // (a) Persistent tampered MAC fails with MacVerificationFailed and zero store mutation.
    pds.state.write().unwrap().faults.tamper_mac = true;
    let err = syncer.sync_repo(&alice).await.unwrap_err();
    assert!(matches!(err, DaemonError::MacVerificationFailed(_)));
    assert!(store.repo_records(&alice).is_empty());
    assert!(store.repo_head(&alice).await.unwrap().is_none());
    pds.state.write().unwrap().faults.tamper_mac = false;

    // (b) Rotate KEM on PDS & upstream PLC (cached doc remains stale until forced refresh).
    let before_refreshes = resolver.refresh_count();
    let new_kem = pds
        .state
        .write()
        .unwrap()
        .repos
        .get_mut(ALICE)
        .unwrap()
        .rotate_kem();
    resolver.rotate_kem_key(ALICE, new_kem);

    syncer.sweep().await.unwrap();
    assert_eq!(resolver.refresh_count(), before_refreshes + 1);
    assert!(store
        .get_record(
            &alice,
            &Nsid::parse("com.example.post").unwrap(),
            &RecordKey::parse("3jzfcijpj2z2a").unwrap(),
        )
        .is_some());
}

/// P3: 3-page `listRepoOps`, every page carrying final `SpaceCommit`;
/// follows all 3 pages and verifies MAC + LtHash only on final page.
#[tokio::test]
async fn p3_multipage_list_repo_ops_verifies_on_final_page_only() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    for (i, rkey) in ["3jzfcijpj2z2a", "3jzfcijpj2z2b", "3jzfcijpj2z2c"]
        .iter()
        .enumerate()
    {
        alice_repo.put_record(
            rkey,
            "com.example.post",
            rkey,
            &json!({"$type": "com.example.post", "text": format!("p{i}")}),
        );
    }
    let kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2d");
    pds.state.write().unwrap().faults.oplog_page_size = 1;

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(kem), None);

    let (syncer, store) = build_syncer(space, resolver, clock, None, NetworkPolicy::PERMISSIVE);
    syncer.sweep().await.unwrap();
    assert_eq!(store.repo_records(&Did::parse(ALICE).unwrap()).len(), 3);
    assert_eq!(
        pds.state
            .read()
            .unwrap()
            .max_in_flight_recoveries
            .load(Ordering::SeqCst),
        0,
        "zero spurious STAR recoveries on clean multi-page oplog"
    );
}

/// P4: (a) Tamper JSON body in `listRepoOps` without changing `cid` -> caught before commit;
/// (b) corrupt final `data` mismatch -> atomic rollback -> automatic STAR recovery converges.
#[tokio::test]
async fn p4_oplog_cid_tamper_and_data_mismatch_trigger_star_recovery() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "legit"}),
    );
    let kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(kem), None);

    let (syncer, store) = build_syncer(space, resolver, clock, None, NetworkPolicy::PERMISSIVE);
    let alice = Did::parse(ALICE).unwrap();

    // (a) Tampered JSON body caught by JSON->DRISL->CID check, falls back to STAR recovery.
    pds.state.write().unwrap().faults.tamper_op_json_body = true;
    syncer.sweep().await.unwrap();
    let rec = store
        .get_record(
            &alice,
            &Nsid::parse("com.example.post").unwrap(),
            &RecordKey::parse("3jzfcijpj2z2a").unwrap(),
        )
        .expect("STAR recovery should converge to legit record");
    assert_eq!(rec.decode_json().unwrap()["text"], "legit");
    assert!(
        pds.state
            .read()
            .unwrap()
            .max_in_flight_recoveries
            .load(Ordering::SeqCst)
            >= 1
    );

    // (b) Corrupt final `data` on a new write -> atomic rollback -> STAR recovery converges.
    {
        let mut g = pds.state.write().unwrap();
        g.faults.tamper_op_json_body = false;
        g.faults.corrupt_oplog_final_data = true;
        let repo = g.repos.get_mut(ALICE).unwrap();
        repo.put_record(
            "3jzfcijpj2z2c",
            "com.example.post",
            "3jzfcijpj2z2c",
            &json!({"$type": "com.example.post", "text": "second"}),
        );
        let rev = repo.rev.clone();
        let data = repo.lthash.hash().to_vec();
        g.writers.clear();
        g.writers
            .push(rsky_lexicon::com::atproto::space::WriterEntry::RepoWrite {
                repo: ALICE.into(),
                repo_rev: rev,
                data,
                space_rev: "3jzfcijpj2z2d".into(),
            });
    }
    syncer.sweep().await.unwrap();
    assert_eq!(store.repo_records(&alice).len(), 2);
}

/// P5: Unframed / header!=metadata STAR rejected atomically;
/// `RecoveryLimiter` serializes concurrent recoveries (`max_in_flight == 1`).
#[tokio::test]
async fn p5_star_validation_and_recovery_limiter_serialization() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "star"}),
    );
    let kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(kem), None);

    let (syncer, store) = build_syncer(space, resolver, clock, None, NetworkPolicy::PERMISSIVE);
    let alice = Did::parse(ALICE).unwrap();

    // Unframed alpha STAR rejected.
    pds.state.write().unwrap().faults.serve_unframed_star = true;
    assert!(syncer.recover_repo(&alice).await.is_err());
    assert!(store.repo_records(&alice).is_empty());

    // Header != metadata rejected.
    pds.state.write().unwrap().faults.serve_unframed_star = false;
    pds.state.write().unwrap().faults.star_header_mismatch = true;
    assert!(syncer.recover_repo(&alice).await.is_err());

    // Concurrent recoveries serialized by RecoveryLimiter (max_in_flight == 1).
    pds.state.write().unwrap().faults.star_header_mismatch = false;
    pds.state.write().unwrap().faults.star_delay_ms = 50;
    let (r1, r2) = tokio::join!(syncer.recover_repo(&alice), syncer.recover_repo(&alice));
    r1.unwrap();
    r2.unwrap();
    assert_eq!(
        pds.state
            .read()
            .unwrap()
            .max_in_flight_recoveries
            .load(Ordering::SeqCst),
        1
    );
}

/// P6: `confirmRegistration` challenge echoed; bad notify token rejected;
/// `prevSpaceRev` gap triggers `listWriters(cursor=lastSpaceRev)`; `registrationExpired` triggers reauth.
#[tokio::test]
async fn p6_notify_registration_token_gap_and_expiry() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "v1"}),
    );
    let kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(kem), None);

    let token = NotifyToken::derive(b"test-secret", &space);
    let notify = start_confirm_server(space.clone(), token.clone()).await;
    let token_str = token.as_str().to_string();
    let (syncer, _store) = build_syncer(
        space.clone(),
        resolver,
        clock,
        Some(notify),
        NetworkPolicy::PERMISSIVE,
    );

    let confirmed = syncer
        .confirm_registration(&ConfirmRegistrationInput {
            space: space.space_ref(),
            token: token_str.clone(),
            challenge: "abc".into(),
        })
        .unwrap();
    assert_eq!(confirmed.challenge, "abc");

    let bad = syncer
        .handle_space_update(NotifySpaceUpdateInput {
            space: space.space_ref(),
            token: "wrong-token".into(),
            update: SpaceUpdateEvent::SpaceDeleted,
        })
        .await
        .unwrap_err();
    assert!(matches!(bad, DaemonError::InvalidNotifyToken));

    // Initial sweep sets space_rev = 3jzfcijpj2z2b.
    syncer.sweep().await.unwrap();

    // RepoWrite with prevSpaceRev != 3jzfcijpj2z2b triggers GapCaughtUp with cursor = Some(3jzfcijpj2z2b).
    let gap_action = syncer
        .handle_space_update(NotifySpaceUpdateInput {
            space: space.space_ref(),
            token: token_str.clone(),
            update: SpaceUpdateEvent::RepoWrite {
                repo: ALICE.into(),
                repo_rev: "3jzfcijpj2z2d".into(),
                data: vec![0u8; 32],
                space_rev: "3jzfcijpj2z2e".into(),
                prev_space_rev: Some("3jzfcijpj2z2c".into()),
            },
        })
        .await
        .unwrap();
    assert!(matches!(gap_action, UpdateAction::GapCaughtUp(_)));
    assert_eq!(
        pds.state.read().unwrap().list_writers_cursors.last(),
        Some(&Some("3jzfcijpj2z2b".to_string()))
    );

    // RegistrationExpired triggers immediate reauth against the live confirm server.
    let action = syncer
        .handle_space_update(NotifySpaceUpdateInput {
            space: space.space_ref(),
            token: token_str,
            update: SpaceUpdateEvent::RegistrationExpired {
                space_rev: Some("3jzfcijpj2z2f".into()),
            },
        })
        .await
        .unwrap();
    assert_eq!(action, UpdateAction::Reauthorized);
}

/// P7: Advance injected clock >72h since `last_synced_at` -> full `listWriters(cursor=None)` resweep,
/// missing/removed writers purged while remaining active writers stay intact.
#[tokio::test]
async fn p7_offline_over_72h_triggers_full_resweep_and_purges_missing() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "stay"}),
    );
    let alice_kem = alice_repo.kem_did_key();
    let mut bob_repo = RepoData::new("3jzfcijpj2z2a");
    bob_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "gc-me"}),
    );
    let bob_kem = bob_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");
    pds.add_writer(BOB, bob_repo, "3jzfcijpj2z2c");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(alice_kem), None);
    resolver.register(BOB, pds.url.clone(), Some(bob_kem), None);

    let (syncer, store) = build_syncer(
        space,
        resolver,
        clock.clone(),
        None,
        NetworkPolicy::PERMISSIVE,
    );
    syncer.sweep().await.unwrap();
    assert_eq!(store.list_repos().await.unwrap().len(), 2);

    // Simulate >72h offline + BOB GC'd from writer set while ALICE remains active.
    pds.state.write().unwrap().writers.retain(|w| match w {
        rsky_lexicon::com::atproto::space::WriterEntry::RepoWrite { repo, .. }
        | rsky_lexicon::com::atproto::space::WriterEntry::RepoRemoved { repo, .. } => repo == ALICE,
    });
    clock.advance(ChronoDuration::hours(73));
    let report = syncer.sweep().await.unwrap();
    assert!(report.full_resweep);
    assert_eq!(
        store.list_repos().await.unwrap(),
        vec![Did::parse(ALICE).unwrap()]
    );
    assert_eq!(
        pds.state.read().unwrap().list_writers_cursors.last(),
        Some(&None)
    );
}

/// P8: `spaceDeleted` update with (a) authority answering `SpaceDeleted` -> purge;
/// (b) authority answering `500` -> retain local copy.
#[tokio::test]
async fn p8_space_deleted_confirms_before_purging() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "keep"}),
    );
    let kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(kem), None);

    let token = NotifyToken::derive(b"test-secret", &space);
    let notify = start_confirm_server(space.clone(), token.clone()).await;
    let token_str = token.as_str().to_string();
    let (syncer, store) = build_syncer(
        space.clone(),
        resolver,
        clock,
        Some(notify),
        NetworkPolicy::PERMISSIVE,
    );
    syncer.sweep().await.unwrap();

    // (a0) Authority still serves space -> DeletionUnconfirmed, retain local copy.
    let act = syncer
        .handle_space_update(NotifySpaceUpdateInput {
            space: space.space_ref(),
            token: token_str.clone(),
            update: SpaceUpdateEvent::SpaceDeleted,
        })
        .await
        .unwrap();
    assert_eq!(act, UpdateAction::DeletionUnconfirmed);
    assert!(!store.is_purged());

    // (b) Authority returns 500 -> propagate retryable error (do not ACK), retain local copy.
    pds.state.write().unwrap().faults.auth_500 = true;
    let err = syncer
        .handle_space_update(NotifySpaceUpdateInput {
            space: space.space_ref(),
            token: token_str.clone(),
            update: SpaceUpdateEvent::SpaceDeleted,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DaemonError::UpstreamHttp { status: 500, .. }));
    assert!(!store.is_purged());

    // (a) Authority confirms SpaceDeleted -> purge local copy.
    pds.state.write().unwrap().faults.auth_500 = false;
    pds.state.write().unwrap().faults.space_deleted = true;
    let act = syncer
        .handle_space_update(NotifySpaceUpdateInput {
            space: space.space_ref(),
            token: token_str,
            update: SpaceUpdateEvent::SpaceDeleted,
        })
        .await
        .unwrap();
    assert_eq!(act, UpdateAction::SpacePurged);
    assert!(store.is_purged());
}

/// P9: 3 writers: active, `RepoTakendown`, pre-synced `RepoNotFound` (GC'd), plus `repoRemoved`.
#[tokio::test]
async fn p9_writer_lifecycle_isolation_and_removal() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;

    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "active"}),
    );
    let alice_kem = alice_repo.kem_did_key();
    let bob_repo = RepoData::new("3jzfcijpj2z2a");
    let bob_kem = bob_repo.kem_did_key();
    let mut carol_repo = RepoData::new("3jzfcijpj2z2a");
    carol_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "before-gc"}),
    );
    let carol_kem = carol_repo.kem_did_key();

    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");
    pds.add_writer(BOB, bob_repo, "3jzfcijpj2z2c");
    pds.add_writer(CAROL, carol_repo, "3jzfcijpj2z2d");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(alice_kem), None);
    resolver.register(BOB, pds.url.clone(), Some(bob_kem), None);
    resolver.register(CAROL, pds.url.clone(), Some(carol_kem), None);

    let (syncer, store) = build_syncer(space, resolver, clock, None, NetworkPolicy::PERMISSIVE);
    // Sync Carol first so RepoNotFound genuinely proves store.remove_repo is called.
    syncer.sync_repo(&Did::parse(CAROL).unwrap()).await.unwrap();
    assert_eq!(store.repo_records(&Did::parse(CAROL).unwrap()).len(), 1);

    {
        let mut g = pds.state.write().unwrap();
        g.faults
            .writer_errors
            .insert(BOB.into(), (400, "RepoTakendown".into()));
        g.faults
            .writer_errors
            .insert(CAROL.into(), (404, "RepoNotFound".into()));
        // Carol cleared her repo and was subsequently GC'd, so listWriters advertises
        // a newer repoRev with the empty digest.
        g.writers.retain(|w| match w {
            rsky_lexicon::com::atproto::space::WriterEntry::RepoWrite { repo, .. }
            | rsky_lexicon::com::atproto::space::WriterEntry::RepoRemoved { repo, .. } => {
                repo != CAROL
            }
        });
        g.writers
            .push(rsky_lexicon::com::atproto::space::WriterEntry::RepoWrite {
                repo: CAROL.into(),
                repo_rev: "3jzfcijpj2z2e".into(),
                data: rsky_space::LtHash::new().hash().to_vec(),
                space_rev: "3jzfcijpj2z2f".into(),
            });
    }

    let report = syncer.sweep().await.unwrap();
    assert_eq!(report.writers_synced, 1);
    assert_eq!(report.writers_unavailable, 1);
    assert_eq!(
        store
            .repo_head(&Did::parse(BOB).unwrap())
            .await
            .unwrap()
            .unwrap()
            .status,
        WriterStatus::Takendown
    );
    assert!(store
        .repo_head(&Did::parse(CAROL).unwrap())
        .await
        .unwrap()
        .is_none());

    pds.mark_writer_removed(ALICE, "3jzfcijpj2z2g");
    syncer.sweep().await.unwrap();
    assert!(store
        .repo_head(&Did::parse(ALICE).unwrap())
        .await
        .unwrap()
        .is_none());
}

/// P10: Writers across PDS-A & PDS-B; authority migrates `#atproto_pds` -> reauth on new host.
#[tokio::test]
async fn p10_multi_pds_writers_and_authority_migration() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds_a = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let pds_b = MockPds::start(BOB, AUTHORITY, space.clone(), clock.clone()).await;

    let mut bob_repo = RepoData::new("3jzfcijpj2z2a");
    bob_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "from pds-b"}),
    );
    let bob_kem = bob_repo.kem_did_key();
    pds_a.add_writer(BOB, bob_repo.clone(), "3jzfcijpj2z2b");
    pds_b.add_writer(BOB, bob_repo, "3jzfcijpj2z2b");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds_a.url.clone(),
        None,
        Some(pds_a.authority_signing_key()),
    );
    resolver.register(BOB, pds_b.url.clone(), Some(bob_kem), None);

    let (syncer, store) = build_syncer(
        space,
        resolver.clone(),
        clock,
        None,
        NetworkPolicy::PERMISSIVE,
    );
    syncer.sweep().await.unwrap();
    assert_eq!(store.repo_records(&Did::parse(BOB).unwrap()).len(), 1);
    assert_eq!(
        store.space_meta().await.unwrap().authority_pds,
        Some(pds_a.url.clone())
    );

    // Authority migrates #atproto_pds to pds_b -> next sweep reauthorizes on pds_b.
    resolver.migrate_pds(AUTHORITY, pds_b.url.clone());
    syncer.sweep().await.unwrap();
    assert_eq!(
        store.space_meta().await.unwrap().authority_pds,
        Some(pds_b.url.clone())
    );
    assert!(!pds_b.state.read().unwrap().issued_kids.is_empty());
}

/// P11: SSRF (`SafeClient` blocks loopback, link-local `169.254.169.254`, and 302 redirects)
/// + permanent `AppNotAuthorized`.
#[tokio::test]
async fn p11_ssrf_blocked_and_permanent_app_not_authorized_classified() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );

    // PUBLIC policy refuses loopback authority PDS before connecting.
    let (public_syncer, _) = build_syncer(
        space.clone(),
        resolver.clone(),
        clock.clone(),
        None,
        NetworkPolicy::PUBLIC,
    );
    let err = public_syncer.authorize().await.unwrap_err();
    assert_eq!(err.disposition(), ErrorDisposition::PermanentPark);

    // Link-local metadata endpoint refused even when loopback is permitted.
    let loopback_only = NetworkPolicy {
        allow_loopback: true,
        allow_private: false,
        allow_http: true,
    };
    let meta_resolver = Arc::new(MockIdentityResolver::new());
    meta_resolver.register(
        AUTHORITY,
        Url::parse("http://169.254.169.254").unwrap(),
        None,
        None,
    );
    let (meta_syncer, _) = build_syncer(
        space.clone(),
        meta_resolver,
        clock.clone(),
        None,
        loopback_only,
    );
    assert_eq!(
        meta_syncer.authorize().await.unwrap_err().disposition(),
        ErrorDisposition::PermanentPark
    );

    // 302 redirect on repo host is never followed by SafeClient.
    let alice_repo = RepoData::new("3jzfcijpj2z2a");
    let alice_kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");
    pds.state.write().unwrap().faults.redirect_to_private = true;
    resolver.register(ALICE, pds.url.clone(), Some(alice_kem), None);
    let (redir_syncer, _) = build_syncer(
        space.clone(),
        resolver.clone(),
        clock.clone(),
        None,
        loopback_only,
    );
    assert!(redir_syncer
        .sync_repo(&Did::parse(ALICE).unwrap())
        .await
        .is_err());

    // AppNotAuthorized classified as PermanentPark.
    pds.state.write().unwrap().faults.redirect_to_private = false;
    pds.state.write().unwrap().faults.app_not_authorized = true;
    let (syncer, _) = build_syncer(space, resolver, clock, None, NetworkPolicy::PERMISSIVE);
    let err = syncer.authorize().await.unwrap_err();
    assert!(matches!(err, DaemonError::AppNotAuthorized(_)));
    assert_eq!(err.disposition(), ErrorDisposition::PermanentPark);
}

/// P12: `listBlobs` cursor cycle, corrupted blob bytes, 404 isolation, `com.atproto.label.record`.
#[tokio::test]
async fn p12_blobs_cycle_corruption_404_and_label_record_persisted() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    let good_cid = alice_repo.put_blob(b"good-blob-bytes".to_vec());
    let bad_cid = alice_repo.put_blob(b"corrupted-blob-bytes".to_vec());
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.atproto.label.record",
        "3jzfcijpj2z2a",
        &json!({
            "$type": "com.atproto.label.record",
            "uri": format!("at:space/{AUTHORITY}/com.example.forum/main/{ALICE}/com.example.post/3jzfcijpj2z2a"),
            "val": "!takedown",
            "cts": "2026-12-11T00:00:00Z"
        }),
    );
    let kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2b");
    {
        let mut g = pds.state.write().unwrap();
        g.faults.blob_cursor_cycle = true;
        g.faults.corrupt_blob_cid = Some(bad_cid.clone());
    }

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(kem), None);

    let (syncer, store) = build_syncer(space, resolver, clock, None, NetworkPolicy::PERMISSIVE);
    let alice = Did::parse(ALICE).unwrap();
    syncer.sweep().await.unwrap();

    // Label record persisted verbatim in canonical DAG-CBOR.
    let label = store
        .get_record(
            &alice,
            &Nsid::parse("com.atproto.label.record").unwrap(),
            &RecordKey::parse("3jzfcijpj2z2a").unwrap(),
        )
        .expect("label record persisted");
    assert_eq!(label.decode_json().unwrap()["val"], "!takedown");

    // listBlobs cycle capped.
    let err = syncer.list_blobs(&alice).await.unwrap_err();
    assert!(matches!(err, DaemonError::PaginationLimit(_)));

    // Good blob fetches cleanly; corrupted blob fails CID check; missing blob returns BlobNotFound.
    let good = syncer
        .fetch_blob(&alice, &Cid::try_from(good_cid.as_str()).unwrap())
        .await
        .unwrap();
    assert_eq!(&good[..], b"good-blob-bytes");

    let bad_err = syncer
        .fetch_blob(&alice, &Cid::try_from(bad_cid.as_str()).unwrap())
        .await
        .unwrap_err();
    assert!(matches!(bad_err, DaemonError::BlobCidMismatch { .. }));

    use sha2::{Digest, Sha256};
    let missing_cid = rsky_common::ipld::sha256_to_cid(Sha256::digest(b"does-not-exist").to_vec());
    let nf_err = syncer.fetch_blob(&alice, &missing_cid).await.unwrap_err();
    assert!(matches!(nf_err, DaemonError::BlobNotFound(_)));
}

/// Store whose lease is held elsewhere: reads pass through, every repo write is refused.
struct FencedStore {
    inner: Arc<InMemoryStore>,
    calls: Mutex<Vec<String>>,
}

impl FencedStore {
    fn log(&self, method: &str, repo: &Did) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{method}:{}", repo.as_str()));
    }
}

#[async_trait]
impl SpaceStore for FencedStore {
    async fn space_meta(&self) -> Result<SpaceMeta, DaemonError> {
        self.inner.space_meta().await
    }
    async fn save_space_meta(&self, meta: &SpaceMeta) -> Result<(), DaemonError> {
        self.inner.save_space_meta(meta).await
    }
    async fn repo_head(&self, repo: &Did) -> Result<Option<RepoHead>, DaemonError> {
        self.log("repo_head", repo);
        self.inner.repo_head(repo).await
    }
    async fn commit_repo_delta(
        &self,
        repo: &Did,
        _delta: &VerifiedRepoDelta,
        _new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        self.log("commit_repo_delta", repo);
        Err(DaemonError::LeaseLost("fenced".into()))
    }
    async fn replace_repo_snapshot(
        &self,
        repo: &Did,
        _snapshot: &VerifiedRepoSnapshot,
        _new_head: &RepoHead,
    ) -> Result<(), DaemonError> {
        self.log("replace_repo_snapshot", repo);
        Err(DaemonError::LeaseLost("fenced".into()))
    }
    async fn remove_repo(&self, repo: &Did, space_rev: Option<&Tid>) -> Result<(), DaemonError> {
        self.log("remove_repo", repo);
        self.inner.remove_repo(repo, space_rev).await
    }
    async fn set_writer_status(&self, repo: &Did, status: WriterStatus) -> Result<(), DaemonError> {
        self.log("set_writer_status", repo);
        self.inner.set_writer_status(repo, status).await
    }
    async fn list_repos(&self) -> Result<Vec<Did>, DaemonError> {
        self.inner.list_repos().await
    }
    async fn purge_space(&self) -> Result<(), DaemonError> {
        self.inner.purge_space().await
    }
}

/// `LeaseLost` on the first writer's commit aborts the sweep and stops the driver; the
/// second writer's repo host and store rows are never touched.
#[tokio::test]
async fn lease_lost_aborts_sweep_before_next_writer() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;
    let bob_host = wiremock::MockServer::start().await;

    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    alice_repo.put_record(
        "3jzfcijpj2z2a",
        "com.example.post",
        "3jzfcijpj2z2a",
        &json!({"$type": "com.example.post", "text": "hi"}),
    );
    let alice_kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2a");
    let bob_repo = RepoData::new("3jzfcijpj2z2b");
    let bob_kem = bob_repo.kem_did_key();
    pds.add_writer(BOB, bob_repo, "3jzfcijpj2z2b");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(alice_kem), None);
    resolver.register(
        BOB,
        Url::parse(&bob_host.uri()).unwrap(),
        Some(bob_kem),
        None,
    );

    let (base, inner) = build_syncer(space, resolver, clock, None, NetworkPolicy::PERMISSIVE);
    let store = Arc::new(FencedStore {
        inner,
        calls: Mutex::new(Vec::new()),
    });
    let syncer = Arc::new(SpaceSyncer::new(
        base.config().clone(),
        store.clone(),
        base.auth().clone(),
        base.resources().clone(),
    ));

    let err = syncer.sweep().await.unwrap_err();
    assert!(matches!(err, DaemonError::LeaseLost(_)), "{err}");
    assert_eq!(err.disposition(), ErrorDisposition::Abort);

    let driver = SpaceDriver::new(syncer, DriverConfig::default(), CancellationToken::new());
    assert_eq!(driver.run().await, DriverStopReason::Aborted);
    assert!(!driver.ready_flag().load(Ordering::Acquire));

    let calls = store.calls.lock().unwrap().clone();
    assert!(
        calls.contains(&format!("commit_repo_delta:{ALICE}")),
        "{calls:?}"
    );
    assert!(calls.iter().all(|c| !c.ends_with(BOB)), "{calls:?}");
    assert!(bob_host.received_requests().await.unwrap().is_empty());
}

/// `SyncerResources::max_blob_bytes` bounds `fetch_blob`; the default cap is unchanged.
#[tokio::test]
async fn fetch_blob_enforces_configured_max_blob_bytes() {
    let clock = Arc::new(MockClock::new(Utc::now()));
    let space = test_space();
    let pds = MockPds::start(AUTHORITY, AUTHORITY, space.clone(), clock.clone()).await;

    let mut alice_repo = RepoData::new("3jzfcijpj2z2a");
    let small_cid = Cid::try_from(alice_repo.put_blob(vec![7u8; 32]).as_str()).unwrap();
    let large_cid = Cid::try_from(alice_repo.put_blob(vec![9u8; 128]).as_str()).unwrap();
    let kem = alice_repo.kem_did_key();
    pds.add_writer(ALICE, alice_repo, "3jzfcijpj2z2a");

    let resolver = Arc::new(MockIdentityResolver::new());
    resolver.register(
        AUTHORITY,
        pds.url.clone(),
        None,
        Some(pds.authority_signing_key()),
    );
    resolver.register(ALICE, pds.url.clone(), Some(kem), None);

    let (default_syncer, store) =
        build_syncer(space, resolver, clock, None, NetworkPolicy::PERMISSIVE);
    assert_eq!(
        default_syncer.resources().max_blob_bytes,
        DEFAULT_MAX_BLOB_BYTES
    );
    assert_eq!(DEFAULT_MAX_BLOB_BYTES, 20 * 1024 * 1024);
    let capped = SpaceSyncer::new(
        default_syncer.config().clone(),
        store,
        default_syncer.auth().clone(),
        SyncerResources {
            max_blob_bytes: 64,
            ..default_syncer.resources().clone()
        },
    );
    let alice = Did::parse(ALICE).unwrap();

    assert_eq!(
        capped.fetch_blob(&alice, &small_cid).await.unwrap().len(),
        32
    );
    let err = capped.fetch_blob(&alice, &large_cid).await.unwrap_err();
    assert!(
        matches!(
            err,
            DaemonError::Fetch(FetchError::TooLarge { limit: 64, .. })
        ),
        "{err}"
    );
    assert_eq!(
        default_syncer
            .fetch_blob(&alice, &large_cid)
            .await
            .unwrap()
            .len(),
        128
    );
}
