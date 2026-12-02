use crate::members::test_support::{Fixture, HookCall, G};
use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE, MODERATOR_ROLE};
use axum::http::StatusCode;
use serde_json::json;

const ADMIN: &str = "did:plc:admin";
const MODERATOR: &str = "did:plc:mod";
const MEMBER: &str = "did:plc:member";
const SPAMMER: &str = "did:plc:spammer";
const LABELER: &str = "did:plc:labeler";

async fn fixture() -> Fixture {
    let f = Fixture::new().await;
    f.member(ADMIN, &[ADMIN_ROLE]).await;
    f.member(MODERATOR, &[MODERATOR_ROLE]).await;
    f.member(MEMBER, &[MEMBER_ROLE]).await;
    f.member(SPAMMER, &[MEMBER_ROLE]).await;
    f
}

fn post_uri(n: u32) -> String {
    format!("at://{SPAMMER}/app.bsky.feed.post/{n}")
}

#[tokio::test]
async fn report_takedown_appeal_and_history() {
    let f = fixture().await;
    let subject = post_uri(1);
    let report = json!({"group": G, "subject": subject, "reasonType": "spam", "reason": "ads"});
    let (status, body) = f
        .post("org.atgrp.createReport", MEMBER, report.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["id"].is_string() && body["createdAt"].is_string());
    f.post("org.atgrp.mod.createReport", ADMIN, report).await;

    let list = format!("/xrpc/org.atgrp.listModSubjects?group={G}");
    let (status, _) = f.get(&list, MEMBER).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, open) = f.get(&list, MODERATOR).await;
    assert_eq!(open["subjects"][0]["subject"], subject.as_str());
    assert_eq!(open["subjects"][0]["reportCount"], 2);
    assert_eq!(open["subjects"][0]["subjectType"], "record");

    let resolve = |action: &str| {
        json!({"group": G, "subject": subject, "status": "resolved", "action": action,
               "note": format!("{action} it")})
    };
    let (status, view) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve("takedown"),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        (view["takedown"].clone(), view["status"].clone()),
        (json!(true), json!("resolved"))
    );
    let (_, taken) = f
        .get(&format!("{list}&status=resolved&takedown=true"), MODERATOR)
        .await;
    assert_eq!(taken["subjects"].as_array().unwrap().len(), 1);
    let (_, open) = f.get(&list, MODERATOR).await;
    assert!(open["subjects"].as_array().unwrap().is_empty());

    let appeal = json!({"group": G, "subject": subject, "reason": "not spam"});
    let (status, _) = f
        .post(
            "org.atgrp.internal.appealModSubject",
            MEMBER,
            appeal.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, view) = f
        .post("org.atgrp.internal.appealModSubject", SPAMMER, appeal)
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(
        (view["appealed"].clone(), view["status"].clone()),
        (json!(true), json!("open"))
    );
    let (_, appealed) = f.get(&format!("{list}&appealed=true"), MODERATOR).await;
    assert_eq!(appealed["subjects"].as_array().unwrap().len(), 1);

    let (_, view) = f
        .post("org.atgrp.resolveModSubject", MODERATOR, resolve("restore"))
        .await;
    assert_eq!(view["takedown"], false);
    let (_, view) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve("appealResolve"),
        )
        .await;
    assert_eq!(view["appealed"], false);

    let history = format!("/xrpc/org.atgrp.getModSubjectHistory?group={G}&subject={subject}");
    let (status, h) = f.get(&history, MODERATOR).await;
    assert_eq!(status, StatusCode::OK, "{h}");
    let types: Vec<_> = h["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event"]["$type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "org.atgrp.defs#statusEvent",
            "org.atgrp.defs#statusEvent",
            "org.atgrp.defs#labelEvent",
            "org.atgrp.defs#reportEvent",
            "org.atgrp.defs#statusEvent",
            "org.atgrp.defs#labelEvent",
            "org.atgrp.defs#reportEvent",
            "org.atgrp.defs#reportEvent",
        ]
    );
    assert_eq!(h["events"][2]["event"]["deleted"], true);
    assert_eq!(h["events"][5]["event"]["val"], "!takedown");
    assert_eq!(h["events"][7]["createdBy"], MEMBER);
    let (_, page) = f.get(&format!("{history}&limit=3"), MODERATOR).await;
    let (_, rest) = f
        .get(
            &format!(
                "{history}&limit=10&cursor={}",
                page["cursor"].as_str().unwrap()
            ),
            MODERATOR,
        )
        .await;
    assert_eq!(rest["events"].as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn report_and_resolve_validation() {
    let f = fixture().await;
    let (status, _) = f
        .post(
            "org.atgrp.createReport",
            MEMBER,
            json!({"group": G, "subject": "nope", "reasonType": "spam"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .post(
            "org.atgrp.createReport",
            MEMBER,
            json!({"group": G, "subject": SPAMMER, "reasonType": ""}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .post(
            "org.atgrp.createReport",
            MEMBER,
            json!({"group": G, "subject": SPAMMER, "reasonType": "appeal"}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, body) = f
        .post(
            "org.atgrp.createReport",
            MEMBER,
            json!({"group": "did:plc:x", "subject": SPAMMER, "reasonType": "spam"}),
        )
        .await;
    assert_eq!(body["error"], "GroupNotFound");

    let resolve = |status: &str, action: &str, subject: &str| json!({"group": G, "subject": subject, "status": status, "action": action});
    let (status, _) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve("resolved", "acknowledge", SPAMMER),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.post(
        "org.atgrp.createReport",
        MEMBER,
        json!({"group": G, "subject": post_uri(2), "reasonType": "rude"}),
    )
    .await;
    let (status, _) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve("open", "acknowledge", &post_uri(2)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve("escalated", "label", &post_uri(2)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve("resolved", "ban", &post_uri(2)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, view) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve("escalated", "acknowledge", &post_uri(2)),
        )
        .await;
    assert_eq!(
        (status, view["status"].as_str()),
        (StatusCode::OK, Some("escalated"))
    );
    let (status, _) = f
        .get(
            &format!("/xrpc/org.atgrp.listModSubjects?group={G}&status=bogus"),
            MODERATOR,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .post(
            "org.atgrp.internal.appealModSubject",
            SPAMMER,
            json!({"group": G, "subject": SPAMMER}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn resolving_with_a_ban_revokes_at_once() {
    let f = fixture().await;
    f.post(
        "org.atgrp.createReport",
        MEMBER,
        json!({"group": G, "subject": SPAMMER, "reasonType": "spam"}),
    )
    .await;
    let (status, view) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            json!({"group": G, "subject": SPAMMER, "status": "resolved", "action": "ban", "note": "spam"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(f.auth.revoked(), vec![(G.to_string(), SPAMMER.to_string())]);
    let calls = f.hook.calls();
    assert_eq!(
        calls[0],
        HookCall::Revoked(G.into(), "*".into(), vec![SPAMMER.into()])
    );
    assert!(matches!(&calls[1], HookCall::Commit(g, s, _) if g == G && s == "members"));

    let (_, body) = f
        .post(
            "org.atgrp.createReport",
            SPAMMER,
            json!({"group": G, "subject": MEMBER, "reasonType": "spam"}),
        )
        .await;
    assert_eq!(body["error"], "Banned");
    let (status, _) = f
        .post(
            "org.atgrp.createReport",
            SPAMMER,
            json!({"group": G, "subject": SPAMMER, "reasonType": "appeal"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn ban_endpoints_run_the_revocation_pipeline() {
    let f = fixture().await;
    let (status, ban) = f
        .post(
            "org.atgrp.internal.banMember",
            MODERATOR,
            json!({"group": G, "subject": SPAMMER, "reason": "spam"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{ban}");
    assert_eq!(ban["subject"], SPAMMER);
    assert_eq!(ban["bannedBy"], MODERATOR);

    assert_eq!(f.auth.revoked(), vec![(G.to_string(), SPAMMER.to_string())]);
    let calls = f.hook.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0],
        HookCall::Revoked(G.into(), "*".into(), vec![SPAMMER.into()])
    );
    let HookCall::Commit(g, space, rev) = &calls[1] else {
        panic!("{calls:?}")
    };
    assert_eq!((g.as_str(), space.as_str(), rev.len()), (G, "members", 13));
    assert!(f
        .stores
        .membership
        .get_member(G, SPAMMER)
        .await
        .unwrap()
        .is_none());
    assert!(!f
        .state
        .policy
        .can_read_as_group(G, SPAMMER)
        .await
        .unwrap()
        .is_allowed());
    let (_, history) = f
        .get(
            &format!("/xrpc/org.atgrp.getModSubjectHistory?group={G}&subject={SPAMMER}"),
            ADMIN,
        )
        .await;
    assert_eq!(
        history["events"][0]["event"]["$type"],
        "org.atgrp.internal.moderationDefs#banEvent"
    );
    assert_eq!(history["events"][0]["event"]["reason"], "spam");

    let (_, bans) = f
        .get(
            &format!("/xrpc/org.atgrp.internal.listBans?group={G}"),
            MODERATOR,
        )
        .await;
    assert_eq!(bans["bans"][0]["subject"], SPAMMER);
    let (status, _) = f
        .get(
            &format!("/xrpc/org.atgrp.internal.listBans?group={G}"),
            MEMBER,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = f
        .post(
            "org.atgrp.internal.banMember",
            MODERATOR,
            json!({"group": G, "subject": ADMIN}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, body) = f
        .post(
            "org.atgrp.internal.banMember",
            ADMIN,
            json!({"group": G, "subject": ADMIN}),
        )
        .await;
    assert_eq!(body["error"], "LastConfigurer");
    let (status, _) = f
        .post(
            "org.atgrp.internal.banMember",
            ADMIN,
            json!({"group": G, "subject": post_uri(1)}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = f
        .post(
            "org.atgrp.internal.banMember",
            ADMIN,
            json!({"group": G, "subject": "did:plc:outsider"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let unban = json!({"group": G, "subject": SPAMMER});
    let (status, _) = f
        .post("org.atgrp.internal.unbanMember", MODERATOR, unban.clone())
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .post("org.atgrp.internal.unbanMember", MODERATOR, unban)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, body) = f
        .post("org.atgrp.requestJoin", SPAMMER, json!({"group": G}))
        .await;
    assert_eq!(body["status"], "pending");
}

#[tokio::test]
async fn label_definitions_and_group_labels() {
    let f = fixture().await;
    let def = json!({"group": G, "label": "spoiler", "name": "Spoiler", "description": "Hides it"});
    let (status, _) = f
        .post("org.atgrp.internal.putLabelDefinition", MEMBER, def.clone())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = f
        .post("org.atgrp.internal.putLabelDefinition", MODERATOR, def)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["identifier"], "spoiler");
    assert_eq!(body["locales"][0]["lang"], "en");
    let (status, _) = f
        .post(
            "org.atgrp.internal.putLabelDefinition",
            MODERATOR,
            json!({"group": G, "label": "!hide", "name": "n", "description": "d"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, defs) = f
        .get(
            &format!("/xrpc/org.atgrp.internal.listLabelDefinitions?group={G}"),
            MEMBER,
        )
        .await;
    assert_eq!(defs["definitions"][0]["identifier"], "spoiler");

    let label = |val: &str| json!({"group": G, "subject": post_uri(3), "val": val});
    let (status, body) = f
        .post("org.atgrp.internal.applyLabel", MODERATOR, label("spoiler"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["appliedBy"], G);
    let (status, _) = f
        .post(
            "org.atgrp.internal.applyLabel",
            MODERATOR,
            label("undefined"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .post("org.atgrp.internal.applyLabel", MEMBER, label("spoiler"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, body) = f
        .post(
            "org.atgrp.internal.applyLabel",
            MODERATOR,
            label("!takedown"),
        )
        .await;
    assert_eq!(body["val"], "!takedown");
    let subject = f
        .stores
        .moderation
        .get_subject(G, &post_uri(3))
        .await
        .unwrap()
        .unwrap();
    assert!(subject.takedown);

    let del = json!({"group": G, "label": "spoiler"});
    let (status, _) = f
        .post(
            "org.atgrp.internal.deleteLabelDefinition",
            MODERATOR,
            del.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .post("org.atgrp.internal.deleteLabelDefinition", MODERATOR, del)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn external_labelers_are_held_to_their_allowlist() {
    let f = fixture().await;
    let label = |val: &str, by: &str| json!({"group": G, "subject": post_uri(4), "val": val, "appliedBy": by});
    let (status, body) = f
        .post(
            "org.atgrp.internal.applyLabel",
            LABELER,
            label("spam", LABELER),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let policy = json!({"group": G, "labeler": LABELER, "allowedVals": ["spam", "nsfw-*"]});
    let (status, _) = f
        .post(
            "org.atgrp.internal.putLabelerPolicy",
            MEMBER,
            policy.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = f
        .post("org.atgrp.internal.putLabelerPolicy", MODERATOR, policy)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["allowedVals"], json!(["spam", "nsfw-*"]));
    let (status, _) = f
        .post(
            "org.atgrp.internal.putLabelerPolicy",
            MODERATOR,
            json!({"group": G, "labeler": G, "allowedVals": []}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = f
        .post(
            "org.atgrp.internal.applyLabel",
            LABELER,
            label("spam", LABELER),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["appliedBy"], LABELER);
    let (status, _) = f
        .post(
            "org.atgrp.internal.applyLabel",
            LABELER,
            label("nsfw-graphic", LABELER),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = f
        .post(
            "org.atgrp.internal.applyLabel",
            LABELER,
            label("!takedown", LABELER),
        )
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("Forbidden"))
    );
    let (status, body) = f
        .post(
            "org.atgrp.internal.applyLabel",
            MEMBER,
            label("spam", LABELER),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["message"].as_str().unwrap().contains("appliedBy"));
    assert_eq!(
        f.stores
            .moderation
            .list_labels(G, &post_uri(4))
            .await
            .unwrap()
            .len(),
        2
    );

    let del = json!({"group": G, "labeler": LABELER});
    let (status, _) = f
        .post(
            "org.atgrp.internal.deleteLabelerPolicy",
            MODERATOR,
            del.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = f
        .post("org.atgrp.internal.deleteLabelerPolicy", MODERATOR, del)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f
        .post(
            "org.atgrp.internal.applyLabel",
            LABELER,
            label("spam", LABELER),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

async fn serve(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn subject_blobs_come_from_the_owners_pds() {
    use axum::extract::Query;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use std::collections::HashMap;

    let pds = serve(axum::Router::new().route(
        "/xrpc/com.atproto.sync.getBlob",
        get(|Query(q): Query<HashMap<String, String>>| async move {
            match (q["did"].as_str(), q["cid"].as_str()) {
                (SPAMMER, "bafyblob") => {
                    (StatusCode::OK, [("content-type", "image/png")], "PNG").into_response()
                }
                _ => (StatusCode::NOT_FOUND, [("content-type", "text/plain")], "").into_response(),
            }
        }),
    ))
    .await;
    let doc = json!({"id": SPAMMER, "service": [
        {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds}
    ]});
    let plc = serve(axum::Router::new().route(
        "/:did",
        get(
            move |axum::extract::Path(did): axum::extract::Path<String>| async move {
                match did == SPAMMER {
                    true => axum::Json(doc).into_response(),
                    false => StatusCode::NOT_FOUND.into_response(),
                }
            },
        ),
    ))
    .await;

    let mut f = fixture().await;
    let mut config = (*f.state.config).clone();
    config.plc_url = plc;
    f.state.config = std::sync::Arc::new(config);
    f.post(
        "org.atgrp.createReport",
        MEMBER,
        json!({"group": G, "subject": post_uri(5), "reasonType": "nsfw"}),
    )
    .await;

    let blob = |cid: &str| {
        format!(
            "/xrpc/org.atgrp.internal.getModSubjectBlob?group={G}&subject={}&cid={cid}",
            post_uri(5)
        )
    };
    let (status, body) = f.get(&blob("bafyblob"), MODERATOR).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!("PNG"));
    let (status, _) = f.get(&blob("missing"), MODERATOR).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = f.get(&blob("bafyblob"), MEMBER).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = f
        .get(
            &format!("/xrpc/org.atgrp.internal.getModSubjectBlob?group={G}&subject={MEMBER}&cid=x"),
            MODERATOR,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
