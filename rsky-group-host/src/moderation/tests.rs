use super::labels::{apply_external_label, delete_labeler_policy, put_labeler_policy, write_label};
use super::takedown::{ban_member, unban_member};
use crate::members::test_support::{Fixture, HookCall, G};
use crate::store::membership::{ADMIN_ROLE, MEMBER_ROLE};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde_json::json;

const ADMIN: &str = "did:plc:admin";
const MODERATOR: &str = "did:plc:mod";
const MEMBER: &str = "did:plc:member";
const SPAMMER: &str = "did:plc:spammer";
const LABELER: &str = "did:plc:labeler";

async fn fixture() -> Fixture {
    let f = Fixture::new().await;
    f.moderator_role().await;
    f.member(ADMIN, &[ADMIN_ROLE, MEMBER_ROLE]).await;
    f.member(MODERATOR, &["moderator", MEMBER_ROLE]).await;
    f.member(MEMBER, &[MEMBER_ROLE]).await;
    f.member(SPAMMER, &[MEMBER_ROLE]).await;
    f
}

fn post_uri(n: u32) -> String {
    format!("at://{SPAMMER}/app.bsky.feed.post/{n}")
}

#[tokio::test]
async fn report_resolve_appeal_and_history() {
    let f = fixture().await;
    let subject = post_uri(1);
    let report = json!({"group": G, "subject": subject, "cid": "bafyone", "reasonType": "spam", "reason": "ads"});
    let (status, body) = f
        .post("org.atgrp.createReport", MEMBER, report.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["id"].is_string() && body["createdAt"].is_string());
    f.post("org.atgrp.createReport", ADMIN, report).await;

    let list = format!("/xrpc/org.atgrp.listModSubjects?group={G}");
    let (status, _) = f.get(&list, MEMBER).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, open) = f.get(&list, MODERATOR).await;
    assert_eq!(
        open["subjects"],
        json!([{"subject": subject, "actor": {"did": SPAMMER}, "status": "open", "reportCount": 2,
                "createdAt": open["subjects"][0]["createdAt"], "updatedAt": open["subjects"][0]["updatedAt"]}])
    );

    let resolve = json!({"group": G, "subject": subject, "status": "resolved", "note": "gone"});
    let (status, view) = f
        .post("org.atgrp.resolveModSubject", MODERATOR, resolve)
        .await;
    assert_eq!(
        (status, view["status"].as_str()),
        (StatusCode::OK, Some("resolved")),
        "{view}"
    );
    write_label(&f.state, G, ADMIN, &subject, "!takedown", false)
        .await
        .unwrap();
    let s = f
        .stores
        .moderation
        .get_subject(G, &subject)
        .await
        .unwrap()
        .unwrap();
    assert!(s.takedown);
    let (_, open) = f.get(&list, MODERATOR).await;
    assert_eq!(open["subjects"], json!([]));
    let (_, resolved) = f.get(&format!("{list}&status=resolved"), MODERATOR).await;
    assert_eq!(resolved["subjects"].as_array().unwrap().len(), 1);

    let appeal =
        json!({"group": G, "subject": subject, "reasonType": "appeal", "reason": "not spam"});
    let (_, body) = f
        .post("org.atgrp.createReport", MEMBER, appeal.clone())
        .await;
    assert_eq!(body["error"], "InvalidRequest");
    ban_member(&f.state, G, MODERATOR, SPAMMER, Some("spam".into()), None)
        .await
        .unwrap();
    let (status, body) = f.post("org.atgrp.createReport", SPAMMER, appeal).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "appeals reach the queue after a ban: {body}"
    );
    let s = f
        .stores
        .moderation
        .get_subject(G, &subject)
        .await
        .unwrap()
        .unwrap();
    assert!(s.appealed && s.status == "open");
    write_label(&f.state, G, ADMIN, &subject, "!takedown", true)
        .await
        .unwrap();
    assert!(
        !f.stores
            .moderation
            .get_subject(G, &subject)
            .await
            .unwrap()
            .unwrap()
            .takedown
    );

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
            "org.atgrp.defs#reportEvent",
            "org.atgrp.defs#reportEvent",
            "org.atgrp.defs#statusEvent",
            "org.atgrp.defs#labelEvent",
            "org.atgrp.defs#reportEvent",
            "org.atgrp.defs#labelEvent",
        ]
    );
    assert_eq!(h["events"][0]["createdBy"], MEMBER);
    assert_eq!(h["events"][0]["cid"], "bafyone");
    assert_eq!(h["events"][0]["creator"], json!({"did": MEMBER}));
    assert_eq!(
        h["events"][0]["event"],
        json!({"$type": "org.atgrp.defs#reportEvent", "reasonType": "spam", "reason": "ads"})
    );
    assert_eq!(
        h["events"][2]["event"],
        json!({"$type": "org.atgrp.defs#statusEvent", "status": "resolved", "note": "gone"})
    );
    assert_eq!(h["events"][3]["event"]["val"], "!takedown");
    assert_eq!(h["events"][5]["event"]["deleted"], true);
    assert!(h["events"][3]["event"]["uri"]
        .as_str()
        .unwrap()
        .starts_with(&format!(
            "at://{G}/space/org.atgrp.members/self/{G}/com.atproto.label.record/"
        )));
    let (_, page) = f.get(&format!("{history}&limit=4"), MODERATOR).await;
    let (_, rest) = f
        .get(
            &format!("{history}&cursor={}", page["cursor"].as_str().unwrap()),
            MODERATOR,
        )
        .await;
    assert_eq!(rest["events"].as_array().unwrap().len(), 2);
    let (_, only) = f.get(&format!("{history}&cid=bafyone"), MODERATOR).await;
    assert_eq!(only["events"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn report_and_resolve_validation() {
    let f = fixture().await;
    let report = |subject: &str, extra: serde_json::Value| {
        let mut r = json!({"group": G, "subject": subject, "reasonType": "spam"});
        r.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        r
    };
    let cases = [
        (report("nope", json!({})), "InvalidSubject"),
        (
            report(
                "at://did:plc:x/space/org.atgrp.meta/self/did:plc:a/app.x.y/1",
                json!({}),
            ),
            "InvalidSubject",
        ),
        (report("did:plc:outsider", json!({})), "InvalidSubject"),
        (report(SPAMMER, json!({"reasonType": ""})), "InvalidRequest"),
        (
            report(SPAMMER, json!({"rule": "at://did:plc:x/app.x.rule/1"})),
            "InvalidRequest",
        ),
        (
            report(SPAMMER, json!({"group": "did:plc:nope"})),
            "GroupNotFound",
        ),
    ];
    for (body, error) in cases {
        let (_, got) = f.post("org.atgrp.createReport", MEMBER, body.clone()).await;
        assert_eq!(got["error"], error, "{body}");
    }
    let (_, got) = f
        .post(
            "org.atgrp.createReport",
            "did:plc:outsider",
            report(SPAMMER, json!({})),
        )
        .await;
    assert_eq!(got["error"], "InvalidSubject");
    let rule = format!("at://{G}/space/org.atgrp.meta/self/{G}/org.atgrp.rule/3k");
    let (status, _) = f
        .post(
            "org.atgrp.createReport",
            MEMBER,
            report(SPAMMER, json!({"rule": rule})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let space_record =
        format!("at://{G}/space/org.atgrp.meta/self/{SPAMMER}/app.bsky.feed.post/3k");
    let (status, _) = f
        .post(
            "org.atgrp.createReport",
            MEMBER,
            report(&space_record, json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let resolve =
        |subject: &str, status: &str| json!({"group": G, "subject": subject, "status": status});
    let (_, body) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve(MEMBER, "resolved"),
        )
        .await;
    assert_eq!(body["error"], "SubjectNotFound");
    let (_, body) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve(SPAMMER, "open"),
        )
        .await;
    assert_eq!(body["error"], "InvalidRequest");
    let (_, body) = f
        .post(
            "org.atgrp.resolveModSubject",
            MEMBER,
            resolve(SPAMMER, "resolved"),
        )
        .await;
    assert_eq!(body["error"], "Forbidden");
    let (_, view) = f
        .post(
            "org.atgrp.resolveModSubject",
            MODERATOR,
            resolve(SPAMMER, "escalated"),
        )
        .await;
    assert_eq!(view["status"], "escalated");
    let (_, body) = f
        .get(
            &format!("/xrpc/org.atgrp.listModSubjects?group={G}&status=bogus"),
            MODERATOR,
        )
        .await;
    assert_eq!(body["error"], "InvalidRequest");
    let (_, body) = f
        .get(
            &format!("/xrpc/org.atgrp.listModSubjects?group={G}&cursor=nope"),
            MODERATOR,
        )
        .await;
    assert_eq!(body["error"], "InvalidCursor");
    let (_, page) = f
        .get(
            &format!("/xrpc/org.atgrp.listModSubjects?group={G}&limit=1"),
            MODERATOR,
        )
        .await;
    let cursor = page["cursor"].as_str().unwrap().replace('|', "%7C");
    let (_, rest) = f
        .get(
            &format!("/xrpc/org.atgrp.listModSubjects?group={G}&limit=1&cursor={cursor}"),
            MODERATOR,
        )
        .await;
    assert_ne!(
        rest["subjects"][0]["subject"],
        page["subjects"][0]["subject"]
    );
}

#[tokio::test]
async fn ban_revokes_tokens_and_tells_the_sync_hook_at_once() {
    let f = fixture().await;
    let rev = ban_member(
        &f.state,
        G,
        MODERATOR,
        SPAMMER,
        Some("spam".into()),
        Some("2999-01-01T00:00:00+00:00"),
    )
    .await
    .unwrap();
    assert_eq!(f.auth.revoked(), vec![(G.to_string(), SPAMMER.to_string())]);
    assert_eq!(
        f.hook.calls(),
        vec![
            HookCall::Revoked(G.into(), "*".into(), vec![SPAMMER.into()]),
            HookCall::Commit(G.into(), "members".into(), rev.clone()),
        ]
    );
    assert_eq!(rev.len(), 13);
    let ban = f
        .stores
        .moderation
        .get_ban(G, SPAMMER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (ban.created_by.as_str(), ban.expires_at.as_deref()),
        (MODERATOR, Some("2999-01-01T00:00:00.000Z"))
    );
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
    let h = f
        .stores
        .moderation
        .subject_history(G, SPAMMER, None, None, 5)
        .await
        .unwrap();
    assert_eq!(
        (
            h.items[0].event_type.as_str(),
            h.items[0].actor_did.as_str()
        ),
        ("ban", MODERATOR)
    );

    let e = |r: crate::members::ApiResult<String>| r.unwrap_err().error;
    assert_eq!(
        e(ban_member(&f.state, G, MODERATOR, ADMIN, None, None).await),
        "NotAssignable"
    );
    assert_eq!(
        e(ban_member(&f.state, G, ADMIN, ADMIN, None, None).await),
        "LastConfigurer"
    );
    assert_eq!(
        e(ban_member(&f.state, G, MEMBER, SPAMMER, None, None).await),
        "Forbidden"
    );
    assert_eq!(
        e(ban_member(&f.state, G, ADMIN, &post_uri(1), None, None).await),
        "InvalidRequest"
    );
    assert_eq!(
        e(ban_member(
            &f.state,
            G,
            ADMIN,
            MEMBER,
            None,
            Some("2000-01-01T00:00:00Z")
        )
        .await),
        "InvalidRequest"
    );
    assert_eq!(
        e(ban_member(&f.state, G, ADMIN, MEMBER, None, Some("whenever")).await),
        "InvalidRequest"
    );
    assert!(f
        .stores
        .membership
        .get_member(G, MEMBER)
        .await
        .unwrap()
        .is_some());
    ban_member(&f.state, G, ADMIN, "did:plc:outsider", None, None)
        .await
        .unwrap();

    unban_member(&f.state, G, MODERATOR, SPAMMER).await.unwrap();
    assert_eq!(
        unban_member(&f.state, G, MODERATOR, SPAMMER)
            .await
            .unwrap_err()
            .error,
        "InvalidRequest"
    );
    let (_, body) = f
        .post("org.atgrp.requestJoin", SPAMMER, json!({"group": G}))
        .await;
    assert_eq!(body["status"], "pending");
    let (_, h) = f
        .get(
            &format!("/xrpc/org.atgrp.getModSubjectHistory?group={G}&subject={SPAMMER}"),
            ADMIN,
        )
        .await;
    assert_eq!(
        h["events"].as_array().unwrap().len(),
        1,
        "the unban stays in the log but has no wire form"
    );
}

#[tokio::test]
async fn label_definitions_and_group_labels() {
    let f = fixture().await;
    let def = json!({"group": G, "label": "spoiler", "name": "Spoiler", "description": "Hides it"});
    let (status, _) = f
        .post(
            "org.atgrp.internal.putLabelDefinition",
            MODERATOR,
            def.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = f
        .post("org.atgrp.internal.putLabelDefinition", ADMIN, def)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({"identifier": "spoiler", "severity": "inform", "blurs": "none", "defaultSetting": "warn",
        "locales": [{"lang": "en", "name": "Spoiler", "description": "Hides it"}]})
    );
    let es = json!({"group": G, "label": "spoiler", "name": "Divulgacion", "description": "x", "lang": "es", "adultOnly": true});
    let (_, body) = f
        .post("org.atgrp.internal.putLabelDefinition", ADMIN, es)
        .await;
    assert_eq!(body["locales"].as_array().unwrap().len(), 2);
    assert_eq!(body["adultOnly"], true);
    let (_, body) = f
        .post(
            "org.atgrp.internal.putLabelDefinition",
            ADMIN,
            json!({"group": G, "label": "!hide", "name": "n", "description": "d"}),
        )
        .await;
    assert_eq!(body["error"], "InvalidRequest");

    let e = |r: crate::members::ApiResult<crate::store::moderation::Label>| r.unwrap_err().error;
    write_label(&f.state, G, ADMIN, &post_uri(3), "spoiler", false)
        .await
        .unwrap();
    assert_eq!(
        e(write_label(&f.state, G, ADMIN, &post_uri(3), "undefined", false).await),
        "InvalidRequest"
    );
    assert_eq!(
        e(write_label(&f.state, G, ADMIN, &post_uri(3), "Bad Val", false).await),
        "InvalidRequest"
    );
    assert_eq!(
        e(write_label(&f.state, G, MODERATOR, &post_uri(3), "spoiler", false).await),
        "Forbidden"
    );
    assert_eq!(
        e(write_label(&f.state, G, ADMIN, "https://x", "spoiler", false).await),
        "InvalidSubject"
    );

    let (status, _) = f
        .post(
            "org.atgrp.internal.deleteLabelDefinition",
            ADMIN,
            json!({"group": G, "label": "spoiler"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = f
        .post(
            "org.atgrp.internal.deleteLabelDefinition",
            ADMIN,
            json!({"group": G, "label": "!x"}),
        )
        .await;
    assert_eq!(body["error"], "InvalidRequest");
    assert_eq!(
        f.stores
            .moderation
            .list_labels(G, &post_uri(3))
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn external_labelers_are_held_to_their_allowlist() {
    let f = fixture().await;
    let subject = post_uri(4);
    let apply = |caller: &'static str, val: &'static str| {
        let state = f.state.clone();
        let subject = subject.clone();
        async move { apply_external_label(&state, G, caller, LABELER, &subject, val, false).await }
    };
    assert_eq!(apply(LABELER, "spam").await.unwrap_err().error, "Forbidden");

    let vals = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        put_labeler_policy(&f.state, G, MODERATOR, LABELER, vals(&["spam"]))
            .await
            .unwrap_err()
            .error,
        "Forbidden"
    );
    for bad in [vals(&[]), vals(&["!"]), vals(&["!*"])] {
        assert_eq!(
            put_labeler_policy(&f.state, G, ADMIN, LABELER, bad)
                .await
                .unwrap_err()
                .error,
            "InvalidRequest"
        );
    }
    assert_eq!(
        put_labeler_policy(&f.state, G, ADMIN, G, vals(&["spam"]))
            .await
            .unwrap_err()
            .error,
        "InvalidRequest"
    );
    put_labeler_policy(&f.state, G, ADMIN, LABELER, vals(&["*", "nsfw*"]))
        .await
        .unwrap();

    assert_eq!(apply(LABELER, "spam").await.unwrap().applied_by, LABELER);
    apply(LABELER, "nsfw-graphic").await.unwrap();
    for system in ["!takedown", "!hide", "!suspend"] {
        assert_eq!(
            apply(LABELER, system).await.unwrap_err().error,
            "Forbidden",
            "{system}"
        );
    }
    assert!(
        !f.stores
            .moderation
            .get_subject(G, &subject)
            .await
            .unwrap()
            .unwrap()
            .takedown
    );
    assert_eq!(
        apply(MEMBER, "spam").await.unwrap_err().message,
        "appliedBy does not match the caller"
    );

    put_labeler_policy(&f.state, G, ADMIN, LABELER, vals(&["!takedown"]))
        .await
        .unwrap();
    apply(LABELER, "!takedown").await.unwrap();
    assert!(
        f.stores
            .moderation
            .get_subject(G, &subject)
            .await
            .unwrap()
            .unwrap()
            .takedown
    );
    assert_eq!(apply(LABELER, "spam").await.unwrap_err().error, "Forbidden");

    delete_labeler_policy(&f.state, G, ADMIN, LABELER)
        .await
        .unwrap();
    assert_eq!(
        delete_labeler_policy(&f.state, G, ADMIN, LABELER)
            .await
            .unwrap_err()
            .error,
        "InvalidRequest"
    );
    assert_eq!(
        apply(LABELER, "!takedown").await.unwrap_err().error,
        "Forbidden"
    );
}

async fn serve(router: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}

const BLOB: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
const HTML_BLOB: &str = "bafkreihtmlblobaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_BLOB: &str = "bafkreiotherblobaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// A PLC directory and PDS on loopback; the DID document of `did:plc:evil`
/// names `evil_endpoint` as its PDS.
async fn network(evil_endpoint: &str) -> String {
    use axum::extract::{Path, Query};
    use axum::routing::get;
    use std::collections::HashMap;

    let pds = serve(
        axum::Router::new()
            .route(
                "/xrpc/com.atproto.repo.getRecord",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    let blob = |cid: &str| json!({"$type": "blob", "ref": {"$link": cid}, "mimeType": "image/png", "size": 3});
                    let value = json!({"text": "hi", "embed": {"images": [{"image": blob(BLOB)}, {"image": blob(HTML_BLOB)}]}});
                    match q["repo"].as_str() {
                        SPAMMER | "did:plc:evil" | "did:plc:redirect" => {
                            axum::Json(json!({"uri": "x", "cid": "bafyrecord", "value": value})).into_response()
                        }
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }),
            )
            .route(
                "/xrpc/com.atproto.sync.getBlob",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    match (q["did"].as_str(), q["cid"].as_str()) {
                        (SPAMMER, BLOB) => ([("content-type", "image/png")], "PNG").into_response(),
                        (SPAMMER, HTML_BLOB) => ([("content-type", "text/html")], "<script>x</script>").into_response(),
                        ("did:plc:redirect", _) => (StatusCode::FOUND, [("location", "http://127.0.0.1:1/x")]).into_response(),
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }),
            ),
    )
    .await;
    let evil_endpoint = evil_endpoint.to_string();
    serve(axum::Router::new().route(
        "/:did",
        get(move |Path(did): Path<String>| {
            let pds = pds.clone();
            let evil_endpoint = evil_endpoint.clone();
            async move {
                let endpoint = match did.as_str() {
                    "did:plc:evil" => evil_endpoint,
                    SPAMMER | "did:plc:redirect" => pds,
                    _ => return StatusCode::NOT_FOUND.into_response(),
                };
                let service = json!([{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": endpoint}]);
                axum::Json(json!({"id": did, "service": service})).into_response()
            }
        }),
    ))
    .await
}

async fn with_network(evil_endpoint: &str) -> Fixture {
    let mut f = fixture().await;
    let mut config = (*f.state.config).clone();
    config.plc_url = network(evil_endpoint).await;
    f.state.config = std::sync::Arc::new(config);
    f.member("did:plc:evil", &[MEMBER_ROLE]).await;
    f.member("did:plc:redirect", &[MEMBER_ROLE]).await;
    for who in [SPAMMER, "did:plc:evil", "did:plc:redirect"] {
        let subject = format!("at://{who}/app.bsky.feed.post/5");
        f.post(
            "org.atgrp.createReport",
            MEMBER,
            json!({"group": G, "subject": subject, "reasonType": "nsfw"}),
        )
        .await;
    }
    f
}

async fn blob(f: &Fixture, who: &str, cid: &str) -> axum::response::Response {
    use tower::ServiceExt;
    let uri = format!(
        "/xrpc/org.atgrp.internal.getModSubjectBlob?group={G}&subject=at://{who}/app.bsky.feed.post/5&cid={cid}"
    );
    let req = axum::http::Request::builder()
        .uri(uri)
        .header(
            "authorization",
            format!(
                "Bearer {}",
                crate::test_util::service_auth(
                    &f.state,
                    MODERATOR,
                    "org.atgrp.internal.getModSubjectBlob"
                )
            ),
        )
        .body(axum::body::Body::empty())
        .unwrap();
    crate::build_router(f.state.clone())
        .oneshot(req)
        .await
        .unwrap()
}

#[tokio::test]
async fn subject_blobs_are_checked_and_served_inert() {
    let f = with_network("https://169.254.169.254").await;
    let res = blob(&f, SPAMMER, BLOB).await;
    assert_eq!(res.status(), StatusCode::OK);
    let h = res.headers();
    assert_eq!(h["content-type"], "image/png");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["content-security-policy"], "default-src 'none'; sandbox");

    let res = blob(&f, SPAMMER, HTML_BLOB).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "application/octet-stream");
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");

    assert_eq!(
        blob(&f, SPAMMER, OTHER_BLOB).await.status(),
        StatusCode::BAD_REQUEST,
        "a blob the record does not name"
    );
    assert_eq!(
        blob(&f, SPAMMER, "not-a-cid").await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        blob(&f, "did:plc:evil", BLOB).await.status(),
        StatusCode::BAD_REQUEST,
        "link-local PDS"
    );
    assert_eq!(
        blob(&f, "did:plc:redirect", BLOB).await.status(),
        StatusCode::BAD_REQUEST,
        "redirects are not followed"
    );
    let blob_uri = format!(
        "/xrpc/org.atgrp.internal.getModSubjectBlob?group={G}&subject=at://{SPAMMER}/app.bsky.feed.post/5&cid={BLOB}"
    );
    let (status, _) = f.get(&blob_uri, MEMBER).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let history = |who: &str| {
        format!("/xrpc/org.atgrp.getModSubjectHistory?group={G}&subject=at://{who}/app.bsky.feed.post/5")
    };
    let (_, h) = f.get(&history(SPAMMER), MODERATOR).await;
    assert_eq!(h["record"]["cid"], "bafyrecord");
    assert_eq!(h["record"]["value"]["text"], "hi");
    assert_eq!(h["record"]["takenDown"], false);
    let (_, h) = f.get(&history("did:plc:evil"), MODERATOR).await;
    assert!(h.get("record").is_none(), "{h}");
}

#[tokio::test]
async fn private_endpoints_in_did_documents_are_refused() {
    for endpoint in [
        "https://10.0.0.1",
        "https://[::1]:1",
        "file:///etc/passwd",
        "https://user:pw@127.0.0.1:1",
    ] {
        let f = with_network(endpoint).await;
        assert_eq!(
            blob(&f, "did:plc:evil", BLOB).await.status(),
            StatusCode::BAD_REQUEST,
            "{endpoint}"
        );
    }
}
