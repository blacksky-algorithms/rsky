use crate::world::{catch_up, page, rev, space, World, ALICE, BOB, POST, SPACE_TYPE};
use rsky_daemon::host::Host;
use rsky_daemon::{DaemonError, NotifyToken};
use rsky_lexicon::com::atproto::space::SpaceUpdateEvent;
use serde_json::json;
use std::collections::HashMap;

const RECORDS: &str = "SELECT COUNT(*) FROM records";
const LISTED: &str = "SELECT COUNT(*) FROM spaces WHERE absent_since IS NULL";

#[tokio::test]
async fn every_page_of_the_list_is_read() {
    let world = World::new().await;
    let other = format!("at:space/{BOB}/{SPACE_TYPE}/mutuals");
    let own = space().space_ref();
    world.services().pages = HashMap::from([
        (
            String::new(),
            page(
                &[&other, "not a space", "at:space/did:plc:x/com.example.y/z"],
                Some("2"),
            ),
        ),
        ("2".into(), page(&[&own], None)),
    ]);
    let host = world.host(&[]).await;
    host.discover().await.unwrap();
    assert!(host.is_ready());
    assert_eq!(world.count(LISTED), 2);
    let listings = world.services().listings.clone();
    assert_eq!(listings.len(), 2);
    assert_eq!(listings[0]["spaceType"], SPACE_TYPE);
    assert!(!listings[0].contains_key("spaceDid"));

    // A page that fails, or leads back, says nothing of the spaces after it.
    world.services().pages.remove("2");
    assert!(host.discover().await.is_err());
    let circle = page(&[&own], Some("2"));
    world.services().pages.insert("2".into(), circle);
    let error = host.discover().await.unwrap_err();
    assert!(matches!(error, DaemonError::PaginationLimit(_)));
    assert_eq!(world.count(LISTED), 2);

    let host = world.host(&["--authority", ALICE]).await;
    world.list(&[&own, &other]);
    host.discover().await.unwrap();
    assert_eq!(world.services().listings.last().unwrap()["spaceDid"], ALICE);
}

#[tokio::test]
async fn each_authorization_gets_its_own_proof_of_who_asks() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let host = world.host(&[]).await;
    assert_eq!(catch_up(&host).await, 1);
    assert_eq!(world.count(RECORDS), 1);
    let asked = json!({ "aud": format!("{ALICE}#atproto_pds") });
    assert_eq!(world.services().vouched, [asked]);

    let restarted = world.host(&["--auth-profile", "social"]).await;
    world.advance(300);
    assert_eq!(catch_up(&restarted).await, 1);
    let asked = json!({ "aud": format!("{ALICE}#atproto_pds"), "profile": "social" });
    assert_eq!(world.services().vouched.last(), Some(&asked));
    let proofs: Vec<_> = {
        let state = world.pds.state.read().unwrap();
        let sent = state.authorizations.iter();
        sent.map(|input| {
            (
                input.client_attestation.clone(),
                input.delegation_token.clone(),
            )
        })
        .collect()
    };
    assert_eq!(
        proofs,
        [
            (Some("attestation 1".to_string()), None),
            (Some("attestation 2".to_string()), None),
        ]
    );
}

#[tokio::test]
async fn a_space_that_nobody_vouches_for_is_tried_again() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    world.services().vouching_fails = true;
    let host = world.host(&[]).await;
    catch_up(&host).await;
    assert_eq!(world.count(RECORDS), 0);
    world.services().vouching_fails = false;
    world.services().vouches_nothing = true;
    world.advance(3600);
    catch_up(&host).await;
    assert_eq!(world.count(RECORDS), 0);
    // Only whether the space is deleted was asked, which takes no proof.
    let proofs = |world: &World| {
        let state = world.pds.state.read().unwrap();
        let sent = state.authorizations.iter();
        sent.filter_map(|input| input.client_attestation.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (proofs(&world).len(), world.services().vouched.len()),
        (0, 1)
    );
    world.services().vouches_nothing = false;
    world.advance(3600);
    assert_eq!(host.sync_due().await.unwrap(), 1);
    assert_eq!(world.count(RECORDS), 1);
    assert_eq!(proofs(&world), ["attestation 2"]);
}

#[tokio::test]
async fn a_space_listed_no_more_is_synced_until_its_authority_deletes_it() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let host = world.host(&[]).await;
    catch_up(&host).await;

    // Writes and deletes go on, in this run and the next.
    world.list(&[]);
    let mut number = 1;
    for host in [host, world.host(&[]).await] {
        for days in [1, 30] {
            number += 2;
            world.advance(days * 86_400);
            world.post(ALICE, number, "b", "text");
            assert_eq!(catch_up(&host).await, 1);
            assert_eq!(world.count(RECORDS), 2);
            world.write(ALICE, number + 1, |repo, rev| {
                repo.delete_record(rev, POST, "b")
            });
            world.advance(300);
            assert_eq!(catch_up(&host).await, 1);
            assert_eq!(world.count(RECORDS), 1);
        }
    }
    assert_eq!(world.count(LISTED), 1);

    world.fault(|faults| faults.space_deleted = true);
    world.advance(86_400);
    assert_eq!(catch_up(&world.host(&[]).await).await, 1);
    assert_eq!(world.count(RECORDS), 0);
}

#[tokio::test]
async fn notices_count_for_a_space_listed_no_more() {
    let world = World::new().await;
    world.post(ALICE, 1, "a", "text");
    let (host, url) = world.reachable_host(&["--notify-secret", "secret"]).await;
    catch_up(&host).await;
    world.list(&[]);
    catch_up(&host).await;

    let token = NotifyToken::derive(b"secret", &space());
    let notify = |update: SpaceUpdateEvent| {
        let body = json!({
            "space": space().space_ref(),
            "token": token.as_str(),
            "update": update,
        });
        let request = reqwest::Client::new()
            .post(format!("{url}/xrpc/com.atproto.space.notifySpaceUpdate"))
            .json(&body);
        async move { request.send().await.unwrap().status().as_u16() }
    };
    world.pds.mark_writer_removed(ALICE, &rev(2));
    let removal = SpaceUpdateEvent::RepoRemoved {
        repo: ALICE.into(),
        space_rev: rev(2),
        prev_space_rev: None,
    };
    assert_eq!(notify(removal).await, 200);
    assert_eq!(host.sync_due().await.unwrap(), 1);
    assert_eq!(world.count(RECORDS), 0);

    world.post(ALICE, 3, "b", "text");
    world.advance(300);
    catch_up(&host).await;
    assert_eq!(world.count(RECORDS), 2);
    world.fault(|faults| faults.space_deleted = true);
    assert_eq!(notify(SpaceUpdateEvent::SpaceDeleted).await, 200);
    assert_eq!(host.sync_due().await.unwrap(), 1);
    assert_eq!(world.count(RECORDS), 0);
}

#[tokio::test]
async fn an_appview_source_needs_both_of_its_services() {
    let world = World::new().await;
    for missing in 0..4 {
        let mut config = world.config(&[]);
        match missing {
            0 => config.spaces_url = None,
            1 => config.spaces_did.clear(),
            2 => config.auth_url = None,
            _ => config.auth_key.clear(),
        }
        let opened = Host::open(config, world.clock.clone()).await;
        assert!(matches!(opened.err(), Some(DaemonError::Identity(_))));
    }
}
