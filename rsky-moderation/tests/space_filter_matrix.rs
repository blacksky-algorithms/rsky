//! C3 merged-read filter parity acceptance suite for `rsky-moderation`.
//!
//! Spawns a real `rsky-pds` process, provisions a real memberspace via
//! `com.atproto.space.createSpace` and `com.atproto.memberspace.putMember`,
//! authenticates a mixed-scope moderator (`public.member` `roleModerator` +
//! delegated `SpaceReadFilter::AllForTenant`) via per-endpoint service JWTs
//! minted by `com.atproto.server.getServiceAuth`, and asserts exact row sets
//! and pagination parity across `tools.ozone.moderation.queryStatuses` and
//! `tools.ozone.moderation.queryEvents`.

#![cfg(feature = "cli")]
#![expect(
    clippy::disallowed_methods,
    reason = "C3 filter parity integration test client against local rsky-pds"
)]

mod common;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use common::pds_harness::{
    create_pds_account, db_test_lock, find_workspace_binary, free_port, mint_service_jwt, pg_pool,
    spawn_pds, start_fake_plc, wait_for_health, ChildGuard, FakePlcState, TempDirGuard,
};
use deadpool_postgres::Pool;
use http_body_util::BodyExt as _;
use rsky_moderation::authz::composite::CompositeAuthorizer;
use rsky_moderation::authz::ozone_member::{OzoneMemberAuthorizer, ROLE_MODERATOR};
use rsky_moderation::authz::ModerationAuthorizer;
use rsky_moderation::clock::SystemClock;
use rsky_moderation::config::{
    DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig, TenantView,
};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::http::{build_router, AppState};
use rsky_moderation::store::ozone_pg::OzonePgStore;
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::space_sm::{
    EVT_ACKNOWLEDGE, EVT_COMMENT, EVT_LABEL, EVT_MUTE, EVT_REPORT, EVT_TAG, REVIEW_CLOSED,
    REVIEW_OPEN, SUBJECT_TYPE_MEMBER, SUBJECT_TYPE_RECORD, SUBJECT_TYPE_SPACE,
};
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DenyReason, Did, GrantSpec, ModError, ModSubject, ReadDecision,
    SpaceReadFilter, SpaceRef, VerifiedCaller,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OwnedMutexGuard;
use tower::ServiceExt as _;

const LXM_QUERY_STATUSES: &str = "tools.ozone.moderation.queryStatuses";
const LXM_QUERY_EVENTS: &str = "tools.ozone.moderation.queryEvents";

const REASON_OTHER: &str = "com.atproto.moderation.defs#reasonOther";
const REASON_SPAM: &str = "com.atproto.moderation.defs#reasonSpam";
const EVT_TAKEDOWN_PUBLIC: &str = "tools.ozone.moderation.defs#modEventTakedown";
const EVT_AGE_ASSURANCE_PUBLIC: &str = "tools.ozone.moderation.defs#ageAssuranceEvent";

const MUTE_FAR_FUTURE: &str = "2099-01-01T00:00:00.000Z";
const T_MID: &str = "2026-01-01T00:00:10.000Z";

struct AllSpacesForModAuthorizer {
    moderator_did: Did,
}

#[async_trait]
impl ModerationAuthorizer for AllSpacesForModAuthorizer {
    async fn authorize_command(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
        _subject: Option<&ModSubject>,
        _event_type: Option<&str>,
    ) -> Result<AuthzDecision, ModError> {
        match caller {
            VerifiedCaller::ServiceAuth { did, .. } if did == &self.moderator_did => {
                Ok(AuthzDecision::Allow(GrantSpec {
                    actor_did: Some(did.clone()),
                    allowed_label_vals: None,
                }))
            }
            _ => Ok(AuthzDecision::Deny(DenyReason::NotSpaceModerator)),
        }
    }

    async fn read_scope(
        &self,
        caller: &VerifiedCaller,
        _tenant: &TenantView,
        _action: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        match caller {
            VerifiedCaller::ServiceAuth { did, .. } if did == &self.moderator_did => {
                Ok(ReadDecision {
                    can_read_public: false,
                    space_access: SpaceReadFilter::AllForTenant,
                })
            }
            _ => Ok(ReadDecision {
                can_read_public: false,
                space_access: SpaceReadFilter::None,
            }),
        }
    }
}

struct SeededStatuses {
    space_rec_a_post: i64,
    space_rec_a_like: i64,
    space_rec_b_post: i64,
    space_member_a: i64,
    space_root: i64,
    pub_acct_a: i64,
    pub_rec_a_post: i64,
    pub_rec_b_like: i64,
}

struct SeededEvents {
    ev_p1: i64,
    ev_p2: i64,
    ev_p3: i64,
    ev_p4: i64,
    ev_p5: i64,
    ev_p6: i64,
    ev_s1: i64,
    ev_s2: i64,
    ev_s3: i64,
    ev_s4: i64,
    ev_s5: i64,
    ev_s6: i64,
    ev_s7: i64,
    ev_s8: i64,
    ev_s9: i64,
    ev_s10: i64,
    ev_s11: i64,
    ev_s12: i64,
}

struct MatrixFixture {
    _lock: OwnedMutexGuard<()>,
    _tmp: TempDirGuard,
    _pds: ChildGuard,
    pool: Pool,
    app: Router,
    jwt_statuses: String,
    jwt_events: String,
    labeler_did_str: String,
    moderator_did_str: String,
    space_ref: SpaceRef,
    authority_did: String,
    author_a_did: String,
    author_b_did: String,
    space_rec_a_like_key: String,
    pub_rec_b_like_path: String,
    statuses: SeededStatuses,
    events: SeededEvents,
}

impl MatrixFixture {
    async fn setup() -> Result<Self> {
        let lock = db_test_lock().lock_owned().await;
        let pds_bin = find_workspace_binary("RSKY_PDS_BIN", "rsky-pds")?;
        let tmp = TempDirGuard::create("rsky-mod-filter-matrix")?;
        let pds_port = free_port()?;
        let pds_url = format!("http://127.0.0.1:{pds_port}");

        let plc_state = FakePlcState::new();
        let plc_port = start_fake_plc(plc_state.clone()).await?;
        let plc_url = format!("http://127.0.0.1:{plc_port}");

        let pds = spawn_pds(&pds_bin, &tmp.path().join("pds"), pds_port, &plc_url)?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        wait_for_health(&http, &pds_url, "rsky-pds").await?;

        let (authority_did, authority_jwt) =
            create_pds_account(&http, &pds_url, "mat-authority").await?;
        let (author_a_did, author_a_jwt) =
            create_pds_account(&http, &pds_url, "mat-author-a").await?;
        let (author_b_did, author_b_jwt) =
            create_pds_account(&http, &pds_url, "mat-author-b").await?;
        let (labeler_did_str, _labeler_jwt) =
            create_pds_account(&http, &pds_url, "mat-labeler").await?;
        let (moderator_did_str, moderator_jwt) =
            create_pds_account(&http, &pds_url, "mat-moderator").await?;

        let labeler_did = Did::parse(labeler_did_str.clone())?;
        let moderator_did = Did::parse(moderator_did_str.clone())?;

        // Provision a real memberspace on rsky-pds via com.atproto.space.createSpace.
        let space_type = "com.example.community";
        let create_space_resp = http
            .post(format!("{pds_url}/xrpc/com.atproto.space.createSpace"))
            .header("Authorization", format!("Bearer {authority_jwt}"))
            .json(&json!({
                "spaceType": space_type,
                "policy": {
                    "$type": "com.atproto.memberspace.policy",
                    "publishPolicy": true,
                    "publishMembers": true,
                }
            }))
            .send()
            .await?;
        if !create_space_resp.status().is_success() {
            let body = create_space_resp.text().await.unwrap_or_default();
            bail!("createSpace failed: {body}");
        }
        let create_space_body: Value = create_space_resp.json().await?;
        let space_beta_ref = create_space_body["space"]
            .as_str()
            .ok_or_else(|| anyhow!("missing space in createSpace response: {create_space_body}"))?
            .to_owned();
        let space_ref =
            SpaceRef::parse(&space_beta_ref).map_err(|e| anyhow!("invalid space ref: {e}"))?;

        for member_did in [&author_a_did, &author_b_did, &labeler_did_str] {
            let put_resp = http
                .post(format!("{pds_url}/xrpc/com.atproto.memberspace.putMember"))
                .header("Authorization", format!("Bearer {authority_jwt}"))
                .json(&json!({
                    "space": space_beta_ref,
                    "did": member_did,
                    "read": true,
                    "write": true,
                }))
                .send()
                .await?;
            if !put_resp.status().is_success() {
                let body = put_resp.text().await.unwrap_or_default();
                bail!("putMember({member_did}) failed: {body}");
            }
        }

        // Write real space records for author_a and author_b on rsky-pds.
        let rec_a_post_cid = create_space_record(
            &http,
            &pds_url,
            &author_a_jwt,
            SpaceRecordSeed {
                space: &space_beta_ref,
                repo: &author_a_did,
                collection: "app.bsky.feed.post",
                rkey: "3kmatpost000a",
                record: json!({
                    "$type": "app.bsky.feed.post",
                    "text": "matrix space post a",
                    "createdAt": "2026-01-01T00:00:01.000Z",
                }),
            },
        )
        .await?;
        let rec_a_like_cid = create_space_record(
            &http,
            &pds_url,
            &author_a_jwt,
            SpaceRecordSeed {
                space: &space_beta_ref,
                repo: &author_a_did,
                collection: "app.bsky.feed.like",
                rkey: "3kmatlike000a",
                record: json!({
                    "$type": "app.bsky.feed.like",
                    "subject": {
                        "uri": format!("at://{author_b_did}/app.bsky.feed.post/3ktarget0001"),
                        "cid": rec_a_post_cid,
                    },
                    "createdAt": "2026-01-01T00:00:02.000Z",
                }),
            },
        )
        .await?;
        let rec_b_post_cid = create_space_record(
            &http,
            &pds_url,
            &author_b_jwt,
            SpaceRecordSeed {
                space: &space_beta_ref,
                repo: &author_b_did,
                collection: "app.bsky.feed.post",
                rkey: "3kmatpost000b",
                record: json!({
                    "$type": "app.bsky.feed.post",
                    "text": "matrix space post b",
                    "createdAt": "2026-01-01T00:00:03.000Z",
                }),
            },
        )
        .await?;

        // Mint per-endpoint service JWTs for the moderator from rsky-pds.
        let jwt_statuses = mint_service_jwt(
            &http,
            &pds_url,
            &moderator_jwt,
            &labeler_did_str,
            LXM_QUERY_STATUSES,
        )
        .await?;
        let jwt_events = mint_service_jwt(
            &http,
            &pds_url,
            &moderator_jwt,
            &labeler_did_str,
            LXM_QUERY_EVENTS,
        )
        .await?;

        let pool = pg_pool()?;
        let pg = pool.get().await?;

        // Clean tables so prior integration tests cannot pollute exact assertions.
        pg.batch_execute(
            "TRUNCATE TABLE
                rsky_mod.space_report,
                rsky_mod.space_moderation_event,
                rsky_mod.space_subject_status,
                rsky_mod.space_label_record,
                rsky_mod.space_label_outbox,
                rsky_mod.space_bans,
                public.moderation_event,
                public.moderation_subject_status,
                public.account_strike,
                public.member
             RESTART IDENTITY CASCADE;",
        )
        .await?;

        // Grant moderator public permissions via public.member (roleModerator).
        pg.execute(
            r#"INSERT INTO public.member (did, role, disabled, "createdAt", "updatedAt", "lastUpdatedBy")
               VALUES ($1, $2, FALSE, NOW(), NOW(), $1)"#,
            &[&moderator_did_str, &ROLE_MODERATOR],
        )
        .await?;

        let space_rec_a_post_key =
            format!("{space_ref}/{author_a_did}/app.bsky.feed.post/3kmatpost000a");
        let space_rec_a_like_key =
            format!("{space_ref}/{author_a_did}/app.bsky.feed.like/3kmatlike000a");
        let space_rec_b_post_key =
            format!("{space_ref}/{author_b_did}/app.bsky.feed.post/3kmatpost000b");
        let space_member_a_key = ModSubject::SpaceMember {
            space: space_ref.clone(),
            member: Did::parse(author_a_did.clone())?,
        }
        .canonical_key();
        let space_root_key = space_ref.to_string();

        // Seed 5 space statuses with strictly distinct, interleaved timestamps.
        let space_rec_a_post = insert_space_status(
            &pg,
            SpaceStatusSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_post_cid),
                review_state: REVIEW_CLOSED,
                mute_until: Some(MUTE_FAR_FUTURE),
                last_reported_at: Some("2026-01-01T00:00:04.000Z"),
                last_reviewed_at: Some("2026-01-01T00:00:16.000Z"),
                tags: &["t-alpha"],
            },
        )
        .await?;
        let space_rec_a_like = insert_space_status(
            &pg,
            SpaceStatusSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_like_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_like_cid),
                review_state: REVIEW_OPEN,
                mute_until: None,
                last_reported_at: Some("2026-01-01T00:00:18.000Z"),
                last_reviewed_at: Some("2026-01-01T00:00:06.000Z"),
                tags: &["t-beta"],
            },
        )
        .await?;
        let space_rec_b_post = insert_space_status(
            &pg,
            SpaceStatusSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_b_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_b_did,
                record_cid: Some(&rec_b_post_cid),
                review_state: REVIEW_OPEN,
                mute_until: None,
                last_reported_at: Some("2026-01-01T00:00:13.000Z"),
                last_reviewed_at: None,
                tags: &[],
            },
        )
        .await?;
        let space_member_a = insert_space_status(
            &pg,
            SpaceStatusSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_member_a_key,
                subject_type: SUBJECT_TYPE_MEMBER,
                author_did: &author_a_did,
                record_cid: None,
                review_state: REVIEW_CLOSED,
                mute_until: None,
                last_reported_at: Some("2026-01-01T00:00:09.000Z"),
                last_reviewed_at: Some("2026-01-01T00:00:11.000Z"),
                tags: &[],
            },
        )
        .await?;
        let space_root = insert_space_status(
            &pg,
            SpaceStatusSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_root_key,
                subject_type: SUBJECT_TYPE_SPACE,
                author_did: &authority_did,
                record_cid: None,
                review_state: REVIEW_CLOSED,
                mute_until: None,
                last_reported_at: Some("2026-01-01T00:00:02.000Z"),
                last_reviewed_at: Some("2026-01-01T00:00:03.000Z"),
                tags: &[],
            },
        )
        .await?;

        // Seed 3 public statuses with interleaved timestamps and rich public-only fields.
        let pub_rec_a_post_path = "app.bsky.feed.post/3kpubpost000a";
        let pub_rec_b_like_path = "app.bsky.feed.like/3kpublike000b";
        let pub_rec_a_post_uri = format!("at://{author_a_did}/{pub_rec_a_post_path}");
        let pub_rec_b_like_uri = format!("at://{author_b_did}/{pub_rec_b_like_path}");

        let pub_acct_a: i32 = pg
            .query_one(
                r#"INSERT INTO public.moderation_subject_status (
                       did, "recordPath", "convoId", "reviewState", takendown,
                       "muteUntil", "lastReportedAt", "lastReviewedAt", "lastReviewedBy",
                       tags, "priorityScore", "hostingStatus", "hostingUpdatedAt",
                       "hostingDeletedAt", "ageAssuranceState", "createdAt", "updatedAt"
                   ) VALUES (
                       $1, '', '', $2, FALSE,
                       $3, '2026-01-01T00:00:05.000Z', '2026-01-01T00:00:19.000Z', $4,
                       '["t-alpha"]'::jsonb, 80, 'active', '2026-01-01T00:00:10.000Z',
                       '2026-01-01T00:00:10.000Z', 'assured',
                       '2026-01-01T00:00:01.000Z', '2026-01-01T00:00:19.000Z'
                   ) RETURNING id"#,
                &[
                    &author_a_did,
                    &REVIEW_CLOSED,
                    &MUTE_FAR_FUTURE,
                    &moderator_did_str,
                ],
            )
            .await?
            .get(0);

        let pub_rec_a_post: i32 = pg
            .query_one(
                r#"INSERT INTO public.moderation_subject_status (
                       did, "recordPath", "convoId", "recordCid", "reviewState", takendown,
                       "lastReportedAt", "lastReviewedAt", "lastReviewedBy",
                       "priorityScore", "hostingStatus", "ageAssuranceState",
                       "createdAt", "updatedAt"
                   ) VALUES (
                       $1, $2, '', 'bafyreipubrecapost01', $3, TRUE,
                       '2026-01-01T00:00:15.000Z', '2026-01-01T00:00:07.000Z', $4,
                       40, 'unknown', 'unknown',
                       '2026-01-01T00:00:06.000Z', '2026-01-01T00:00:15.000Z'
                   ) RETURNING id"#,
                &[
                    &author_a_did,
                    &pub_rec_a_post_path,
                    &REVIEW_CLOSED,
                    &moderator_did_str,
                ],
            )
            .await?
            .get(0);

        let pub_rec_b_like: i32 = pg
            .query_one(
                r#"INSERT INTO public.moderation_subject_status (
                       did, "recordPath", "convoId", "recordCid", "reviewState", takendown,
                       "lastReportedAt", "lastReviewedAt",
                       "priorityScore", "hostingStatus", "ageAssuranceState",
                       "createdAt", "updatedAt"
                   ) VALUES (
                       $1, $2, '', 'bafyreipubrecblike01', $3, FALSE,
                       '2026-01-01T00:00:20.000Z', NULL,
                       20, 'unknown', 'unknown',
                       '2026-01-01T00:00:17.000Z', '2026-01-01T00:00:20.000Z'
                   ) RETURNING id"#,
                &[&author_b_did, &pub_rec_b_like_path, &REVIEW_OPEN],
            )
            .await?
            .get(0);

        pg.execute(
            r#"INSERT INTO public.account_strike (did, "firstStrikeAt", "lastStrikeAt", "activeStrikeCount", "totalStrikeCount")
               VALUES ($1, '2026-01-01T00:00:16.000Z', '2026-01-01T00:00:16.000Z', 2, 2)"#,
            &[&author_a_did],
        )
        .await?;

        // Seed 12 space events + 6 public events with strictly distinct, interleaved timestamps (01..18).
        let ev_p2 = insert_public_event(
            &pg,
            PublicEventSeed {
                action: EVT_AGE_ASSURANCE_PUBLIC,
                subject_type: "com.atproto.admin.defs#repoRef",
                subject_did: &author_a_did,
                subject_uri: None,
                subject_cid: None,
                comment: None,
                meta: Some(json!({ "status": "assured" })),
                created_at: "2026-01-01T00:00:01.000Z",
                created_by: &moderator_did_str,
                duration_in_hours: None,
                create_label_vals: None,
                negate_label_vals: None,
                added_tags: None,
                removed_tags: None,
                mod_tool: None,
                strike_count: None,
            },
        )
        .await?;

        let ev_s12 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_root_key,
                subject_type: SUBJECT_TYPE_SPACE,
                author_did: &authority_did,
                record_cid: None,
                action: EVT_ACKNOWLEDGE,
                created_by: &moderator_did_str,
                comment: None,
                meta: json!({}),
                created_at: "2026-01-01T00:00:02.000Z",
            },
        )
        .await?;

        let ev_s1 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_post_cid),
                action: EVT_REPORT,
                created_by: &author_b_did,
                comment: Some("Alpha Space Comment"),
                meta: json!({ "reportType": REASON_OTHER }),
                created_at: "2026-01-01T00:00:03.000Z",
            },
        )
        .await?;

        let ev_s7 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_like_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_like_cid),
                action: EVT_TAG,
                created_by: &moderator_did_str,
                comment: None,
                meta: json!({ "add": ["t-beta"], "remove": ["t-alpha"] }),
                created_at: "2026-01-01T00:00:04.000Z",
            },
        )
        .await?;

        let ev_s8 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_like_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_like_cid),
                action: EVT_LABEL,
                created_by: &moderator_did_str,
                comment: None,
                meta: json!({ "createLabelVals": ["lbl-b"], "negateLabelVals": [] }),
                created_at: "2026-01-01T00:00:05.000Z",
            },
        )
        .await?;

        let ev_p4 = insert_public_event(
            &pg,
            PublicEventSeed {
                action: EVT_LABEL,
                subject_type: "com.atproto.repo.strongRef",
                subject_did: &author_a_did,
                subject_uri: Some(&pub_rec_a_post_uri),
                subject_cid: Some("bafyreipubrecapost01"),
                comment: Some("public label add+negate"),
                meta: None,
                created_at: "2026-01-01T00:00:06.000Z",
                created_by: &moderator_did_str,
                duration_in_hours: None,
                create_label_vals: Some("lbl-a"),
                negate_label_vals: Some("lbl-a"),
                added_tags: None,
                removed_tags: None,
                mod_tool: None,
                strike_count: None,
            },
        )
        .await?;

        let ev_s2 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_post_cid),
                action: EVT_TAG,
                created_by: &moderator_did_str,
                comment: None,
                meta: json!({ "add": ["t-alpha"], "remove": [] }),
                created_at: "2026-01-01T00:00:07.000Z",
            },
        )
        .await?;

        let ev_p5 = insert_public_event(
            &pg,
            PublicEventSeed {
                action: EVT_TAG,
                subject_type: "com.atproto.repo.strongRef",
                subject_did: &author_a_did,
                subject_uri: Some(&pub_rec_a_post_uri),
                subject_cid: Some("bafyreipubrecapost01"),
                comment: None,
                meta: None,
                created_at: "2026-01-01T00:00:08.000Z",
                created_by: &moderator_did_str,
                duration_in_hours: None,
                create_label_vals: None,
                negate_label_vals: None,
                added_tags: Some(json!(["t-alpha"])),
                removed_tags: Some(json!(["t-alpha"])),
                mod_tool: None,
                strike_count: None,
            },
        )
        .await?;

        let ev_s11 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_member_a_key,
                subject_type: SUBJECT_TYPE_MEMBER,
                author_did: &author_a_did,
                record_cid: None,
                action: EVT_ACKNOWLEDGE,
                created_by: &moderator_did_str,
                comment: Some("Member ack"),
                meta: json!({}),
                created_at: "2026-01-01T00:00:09.000Z",
            },
        )
        .await?;

        let ev_s3 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_post_cid),
                action: EVT_LABEL,
                created_by: &moderator_did_str,
                comment: Some("apply alpha label"),
                meta: json!({ "createLabelVals": ["lbl-a"], "negateLabelVals": [] }),
                created_at: "2026-01-01T00:00:10.000Z",
            },
        )
        .await?;

        let ev_s9 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_b_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_b_did,
                record_cid: Some(&rec_b_post_cid),
                action: EVT_REPORT,
                created_by: &author_a_did,
                comment: None,
                meta: json!({ "reportType": REASON_OTHER }),
                created_at: "2026-01-01T00:00:11.000Z",
            },
        )
        .await?;

        let ev_s4 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_post_cid),
                action: EVT_LABEL,
                created_by: &moderator_did_str,
                comment: None,
                meta: json!({ "createLabelVals": [], "negateLabelVals": ["lbl-a"] }),
                created_at: "2026-01-01T00:00:12.000Z",
            },
        )
        .await?;

        let ev_p3 = insert_public_event(
            &pg,
            PublicEventSeed {
                action: EVT_REPORT,
                subject_type: "com.atproto.repo.strongRef",
                subject_did: &author_a_did,
                subject_uri: Some(&pub_rec_a_post_uri),
                subject_cid: Some("bafyreipubrecapost01"),
                comment: None,
                meta: Some(json!({ "reportType": REASON_SPAM })),
                created_at: "2026-01-01T00:00:13.000Z",
                created_by: &author_b_did,
                duration_in_hours: None,
                create_label_vals: None,
                negate_label_vals: None,
                added_tags: None,
                removed_tags: None,
                mod_tool: None,
                strike_count: None,
            },
        )
        .await?;

        let ev_s5 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_post_cid),
                action: EVT_MUTE,
                created_by: &moderator_did_str,
                comment: None,
                meta: json!({ "durationInHours": 24 }),
                created_at: "2026-01-01T00:00:14.000Z",
            },
        )
        .await?;

        let ev_s6 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_a_like_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_a_did,
                record_cid: Some(&rec_a_like_cid),
                action: EVT_REPORT,
                created_by: &author_b_did,
                comment: Some("Beta space note"),
                meta: json!({ "reportType": REASON_SPAM }),
                created_at: "2026-01-01T00:00:15.000Z",
            },
        )
        .await?;

        let ev_p1 = insert_public_event(
            &pg,
            PublicEventSeed {
                action: EVT_TAKEDOWN_PUBLIC,
                subject_type: "com.atproto.admin.defs#repoRef",
                subject_did: &author_a_did,
                subject_uri: None,
                subject_cid: None,
                comment: Some("Alpha space public acct comment"),
                meta: Some(json!({ "policies": "policy-a" })),
                created_at: "2026-01-01T00:00:16.000Z",
                created_by: &moderator_did_str,
                duration_in_hours: Some(24),
                create_label_vals: None,
                negate_label_vals: None,
                added_tags: None,
                removed_tags: None,
                mod_tool: Some(json!({ "name": "tool-x", "meta": { "batchId": "batch-1" } })),
                strike_count: Some(1),
            },
        )
        .await?;

        let ev_p6 = insert_public_event(
            &pg,
            PublicEventSeed {
                action: EVT_REPORT,
                subject_type: "com.atproto.repo.strongRef",
                subject_did: &author_b_did,
                subject_uri: Some(&pub_rec_b_like_uri),
                subject_cid: Some("bafyreipubrecblike01"),
                comment: Some("Public like report"),
                meta: Some(json!({ "reportType": REASON_OTHER })),
                created_at: "2026-01-01T00:00:17.000Z",
                created_by: &author_a_did,
                duration_in_hours: None,
                create_label_vals: None,
                negate_label_vals: None,
                added_tags: None,
                removed_tags: None,
                mod_tool: None,
                strike_count: None,
            },
        )
        .await?;

        let ev_s10 = insert_space_event(
            &pg,
            SpaceEventSeed {
                tenant_did: &labeler_did_str,
                space_ref: &space_ref,
                subject_key: &space_rec_b_post_key,
                subject_type: SUBJECT_TYPE_RECORD,
                author_did: &author_b_did,
                record_cid: Some(&rec_b_post_cid),
                action: EVT_COMMENT,
                created_by: &moderator_did_str,
                comment: Some("Second author space remark"),
                meta: json!({}),
                created_at: "2026-01-01T00:00:18.000Z",
            },
        )
        .await?;

        // Populate materialized views required by public stats filters and sorts.
        pg.batch_execute(
            "REFRESH MATERIALIZED VIEW public.account_events_stats;
             REFRESH MATERIALIZED VIEW public.record_events_stats;
             REFRESH MATERIALIZED VIEW public.account_record_events_stats;
             REFRESH MATERIALIZED VIEW public.account_record_status_stats;",
        )
        .await?;

        let ozone_store = Arc::new(OzonePgStore::new(pool.clone()));
        let public_authz = Arc::new(OzoneMemberAuthorizer::with_store(Arc::clone(&ozone_store)));
        let delegated_authz = Arc::new(AllSpacesForModAuthorizer { moderator_did });
        let authorizer = Arc::new(CompositeAuthorizer::new(
            public_authz,
            Some(delegated_authz),
            PeerModPolicy::default(),
        ));
        let tenant = TenantConfig {
            labeler_did,
            public_url: "http://localhost".to_owned(),
            appview_url: None,
            appview_did: None,
            appview_push_events: false,
            pds_url: None,
            pds_did: None,
            signing_key_hex: None,
            service_tokens: ServiceTokens::default(),
            peer_mod_policy: PeerModPolicy::default(),
            daemons: DaemonConfig::default(),
        };
        let host = Arc::new(OzoneHost::new(
            tenant,
            authorizer,
            Arc::new(SystemClock),
            ModerationStorage::Postgres { ozone: ozone_store },
        ));
        let app = build_router(AppState {
            host,
            key_resolver: Arc::new(plc_state),
            sequencer: None,
        })?;

        Ok(Self {
            _lock: lock,
            _tmp: tmp,
            _pds: pds,
            pool,
            app,
            jwt_statuses,
            jwt_events,
            labeler_did_str,
            moderator_did_str,
            space_ref,
            authority_did,
            author_a_did,
            author_b_did,
            space_rec_a_like_key,
            pub_rec_b_like_path: pub_rec_b_like_path.to_owned(),
            statuses: SeededStatuses {
                space_rec_a_post,
                space_rec_a_like,
                space_rec_b_post,
                space_member_a,
                space_root,
                pub_acct_a: i64::from(pub_acct_a),
                pub_rec_a_post: i64::from(pub_rec_a_post),
                pub_rec_b_like: i64::from(pub_rec_b_like),
            },
            events: SeededEvents {
                ev_p1,
                ev_p2,
                ev_p3,
                ev_p4,
                ev_p5,
                ev_p6,
                ev_s1,
                ev_s2,
                ev_s3,
                ev_s4,
                ev_s5,
                ev_s6,
                ev_s7,
                ev_s8,
                ev_s9,
                ev_s10,
                ev_s11,
                ev_s12,
            },
        })
    }

    async fn get_statuses(&self, params: &[(&str, &str)]) -> Result<(StatusCode, Value)> {
        self.get_xrpc(LXM_QUERY_STATUSES, &self.jwt_statuses, params)
            .await
    }

    async fn get_events(&self, params: &[(&str, &str)]) -> Result<(StatusCode, Value)> {
        self.get_xrpc(LXM_QUERY_EVENTS, &self.jwt_events, params)
            .await
    }

    async fn get_xrpc(
        &self,
        lxm: &str,
        jwt: &str,
        params: &[(&str, &str)],
    ) -> Result<(StatusCode, Value)> {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in params {
            ser.append_pair(k, v);
        }
        let qs = ser.finish();
        let uri = if qs.is_empty() {
            format!("/xrpc/{lxm}")
        } else {
            format!("/xrpc/{lxm}?{qs}")
        };
        let resp = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())?,
            )
            .await?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await?.to_bytes();
        let body: Value = serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "non-JSON body ({status}): {}",
                String::from_utf8_lossy(&bytes)
            )
        })?;
        Ok((status, body))
    }

    async fn status_ids_ok(&self, params: &[(&str, &str)]) -> Result<Vec<i64>> {
        let (status, body) = self.get_statuses(params).await?;
        assert_eq!(
            status,
            StatusCode::OK,
            "queryStatuses({params:?}) failed with {status}: {body}"
        );
        extract_ids(&body, "subjectStatuses")
    }

    async fn event_ids_ok(&self, params: &[(&str, &str)]) -> Result<Vec<i64>> {
        let (status, body) = self.get_events(params).await?;
        assert_eq!(
            status,
            StatusCode::OK,
            "queryEvents({params:?}) failed with {status}: {body}"
        );
        extract_ids(&body, "events")
    }

    async fn walk_status_pages(
        &self,
        base_params: &[(&str, &str)],
        limit: usize,
    ) -> Result<Vec<i64>> {
        let limit_str = limit.to_string();
        let mut collected = Vec::new();
        let mut cursor: Option<String> = None;
        for step in 0..32 {
            let mut params = base_params.to_vec();
            params.push(("limit", limit_str.as_str()));
            if let Some(ref c) = cursor {
                params.push(("cursor", c.as_str()));
            }
            let (status, body) = self.get_statuses(&params).await?;
            assert_eq!(
                status,
                StatusCode::OK,
                "status page {step} ({params:?}) failed with {status}: {body}"
            );
            let page_ids = extract_ids(&body, "subjectStatuses")?;
            assert!(
                page_ids.len() <= limit,
                "page size {} exceeded limit {limit}",
                page_ids.len()
            );
            collected.extend(page_ids);
            cursor = body
                .get("cursor")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if cursor.is_none() {
                return Ok(collected);
            }
        }
        bail!("status pagination did not terminate within 32 pages for {base_params:?}")
    }

    async fn walk_event_pages(
        &self,
        base_params: &[(&str, &str)],
        limit: usize,
    ) -> Result<Vec<i64>> {
        let limit_str = limit.to_string();
        let mut collected = Vec::new();
        let mut cursor: Option<String> = None;
        for step in 0..64 {
            let mut params = base_params.to_vec();
            params.push(("limit", limit_str.as_str()));
            if let Some(ref c) = cursor {
                params.push(("cursor", c.as_str()));
            }
            let (status, body) = self.get_events(&params).await?;
            assert_eq!(
                status,
                StatusCode::OK,
                "event page {step} ({params:?}) failed with {status}: {body}"
            );
            let page_ids = extract_ids(&body, "events")?;
            assert!(
                page_ids.len() <= limit,
                "page size {} exceeded limit {limit}",
                page_ids.len()
            );
            collected.extend(page_ids);
            cursor = body
                .get("cursor")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if cursor.is_none() {
                return Ok(collected);
            }
        }
        bail!("event pagination did not terminate within 64 pages for {base_params:?}")
    }

    async fn pg_shard_for(&self, seed: &str, did: &str, count: i64) -> Result<i64> {
        let pg = self.pool.get().await?;
        let row = pg
            .query_one(
                "SELECT (ABS(HASHTEXT($1::text || $2::text)::bigint) % $3::bigint)::bigint",
                &[&seed, &did, &count],
            )
            .await?;
        Ok(row.get(0))
    }

    fn all_status_ids_set(&self) -> BTreeSet<i64> {
        let s = &self.statuses;
        BTreeSet::from([
            s.space_rec_a_post,
            s.space_rec_a_like,
            s.space_rec_b_post,
            s.space_member_a,
            s.space_root,
            s.pub_acct_a,
            s.pub_rec_a_post,
            s.pub_rec_b_like,
        ])
    }

    fn all_event_ids_desc(&self) -> Vec<i64> {
        let e = &self.events;
        vec![
            e.ev_s10, e.ev_p6, e.ev_p1, e.ev_s6, e.ev_s5, e.ev_p3, e.ev_s4, e.ev_s9, e.ev_s3,
            e.ev_s11, e.ev_p5, e.ev_s2, e.ev_p4, e.ev_s8, e.ev_s7, e.ev_s1, e.ev_s12, e.ev_p2,
        ]
    }
}

fn extract_ids(body: &Value, array_key: &str) -> Result<Vec<i64>> {
    let arr = body
        .get(array_key)
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing `{array_key}` array in response: {body}"))?;
    arr.iter()
        .map(|item| {
            item.get("id")
                .and_then(Value::as_i64)
                .ok_or_else(|| anyhow!("missing integer `id` in {array_key} item: {item}"))
        })
        .collect()
}

fn as_set(ids: &[i64]) -> BTreeSet<i64> {
    ids.iter().copied().collect()
}

struct SpaceRecordSeed<'a> {
    space: &'a str,
    repo: &'a str,
    collection: &'a str,
    rkey: &'a str,
    record: Value,
}

async fn create_space_record(
    http: &reqwest::Client,
    pds_url: &str,
    access_jwt: &str,
    seed: SpaceRecordSeed<'_>,
) -> Result<String> {
    let resp = http
        .post(format!("{pds_url}/xrpc/com.atproto.space.createRecord"))
        .header("Authorization", format!("Bearer {access_jwt}"))
        .json(&json!({
            "space": seed.space,
            "repo": seed.repo,
            "collection": seed.collection,
            "rkey": seed.rkey,
            "record": seed.record,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!(
            "space.createRecord({}/{}) failed: {body}",
            seed.collection,
            seed.rkey
        );
    }
    let body: Value = resp.json().await?;
    body["cid"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("missing cid in space.createRecord response: {body}"))
}

struct SpaceStatusSeed<'a> {
    tenant_did: &'a str,
    space_ref: &'a SpaceRef,
    subject_key: &'a str,
    subject_type: &'a str,
    author_did: &'a str,
    record_cid: Option<&'a str>,
    review_state: &'a str,
    mute_until: Option<&'a str>,
    last_reported_at: Option<&'a str>,
    last_reviewed_at: Option<&'a str>,
    tags: &'a [&'a str],
}

async fn insert_space_status(
    pg: &deadpool_postgres::Object,
    seed: SpaceStatusSeed<'_>,
) -> Result<i64> {
    let space_uri = seed.space_ref.to_string();
    let tag_vec: Vec<String> = seed.tags.iter().map(|t| (*t).to_owned()).collect();
    let row = pg
        .query_one(
            "INSERT INTO rsky_mod.space_subject_status (
                tenant_did, space_did, space_type, space_uri, subject_key, subject_type,
                author_did, record_cid, review_state, takendown, appealed, mute_until,
                last_reported_at, last_reviewed_at, report_count, priority_score, tags,
                created_at, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, FALSE, FALSE, $10,
                $11, $12, 1, 0, $13,
                '2026-01-01T00:00:01.000Z', '2026-01-01T00:00:20.000Z'
             ) RETURNING id",
            &[
                &seed.tenant_did,
                &seed.space_ref.space_did,
                &seed.space_ref.space_type,
                &space_uri,
                &seed.subject_key,
                &seed.subject_type,
                &seed.author_did,
                &seed.record_cid,
                &seed.review_state,
                &seed.mute_until,
                &seed.last_reported_at,
                &seed.last_reviewed_at,
                &tag_vec,
            ],
        )
        .await?;
    Ok(row.get(0))
}

struct SpaceEventSeed<'a> {
    tenant_did: &'a str,
    space_ref: &'a SpaceRef,
    subject_key: &'a str,
    subject_type: &'a str,
    author_did: &'a str,
    record_cid: Option<&'a str>,
    action: &'a str,
    created_by: &'a str,
    comment: Option<&'a str>,
    meta: Value,
    created_at: &'a str,
}

async fn insert_space_event(
    pg: &deadpool_postgres::Object,
    seed: SpaceEventSeed<'_>,
) -> Result<i64> {
    let space_uri = seed.space_ref.to_string();
    let row = pg
        .query_one(
            "INSERT INTO rsky_mod.space_moderation_event (
                tenant_did, space_did, space_type, space_uri, subject_key, subject_type,
                author_did, record_cid, action, created_by, comment, meta, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             RETURNING id",
            &[
                &seed.tenant_did,
                &seed.space_ref.space_did,
                &seed.space_ref.space_type,
                &space_uri,
                &seed.subject_key,
                &seed.subject_type,
                &seed.author_did,
                &seed.record_cid,
                &seed.action,
                &seed.created_by,
                &seed.comment,
                &seed.meta,
                &seed.created_at,
            ],
        )
        .await?;
    Ok(row.get(0))
}

struct PublicEventSeed<'a> {
    action: &'a str,
    subject_type: &'a str,
    subject_did: &'a str,
    subject_uri: Option<&'a str>,
    subject_cid: Option<&'a str>,
    comment: Option<&'a str>,
    meta: Option<Value>,
    created_at: &'a str,
    created_by: &'a str,
    duration_in_hours: Option<i32>,
    create_label_vals: Option<&'a str>,
    negate_label_vals: Option<&'a str>,
    added_tags: Option<Value>,
    removed_tags: Option<Value>,
    mod_tool: Option<Value>,
    strike_count: Option<i32>,
}

async fn insert_public_event(
    pg: &deadpool_postgres::Object,
    seed: PublicEventSeed<'_>,
) -> Result<i64> {
    let row = pg
        .query_one(
            r#"INSERT INTO public.moderation_event (
                   action, "subjectType", "subjectDid", "subjectUri", "subjectCid",
                   comment, meta, "createdAt", "createdBy", "durationInHours",
                   "createLabelVals", "negateLabelVals", "addedTags", "removedTags",
                   "modTool", "strikeCount"
               ) VALUES (
                   $1, $2, $3, $4, $5,
                   $6, $7, $8, $9, $10,
                   $11, $12, $13, $14,
                   $15, $16
               ) RETURNING id"#,
            &[
                &seed.action,
                &seed.subject_type,
                &seed.subject_did,
                &seed.subject_uri,
                &seed.subject_cid,
                &seed.comment,
                &seed.meta,
                &seed.created_at,
                &seed.created_by,
                &seed.duration_in_hours,
                &seed.create_label_vals,
                &seed.negate_label_vals,
                &seed.added_tags,
                &seed.removed_tags,
                &seed.mod_tool,
                &seed.strike_count,
            ],
        )
        .await?;
    let id: i32 = row.get(0);
    Ok(i64::from(id))
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn matrix_fixture_merged_reads_succeed() -> Result<()> {
    let fx = MatrixFixture::setup().await?;
    let s = &fx.statuses;

    // Default queryStatuses omits muted subjects (space_rec_a_post, pub_acct_a).
    let unmuted_ids = fx.status_ids_ok(&[("limit", "50")]).await?;
    assert_eq!(
        as_set(&unmuted_ids),
        BTreeSet::from([
            s.space_rec_a_like,
            s.space_rec_b_post,
            s.space_member_a,
            s.space_root,
            s.pub_rec_a_post,
            s.pub_rec_b_like,
        ])
    );

    // includeMuted=true returns all 8 seeded statuses (5 space + 3 public).
    let all_status_ids = fx
        .status_ids_ok(&[("includeMuted", "true"), ("limit", "50")])
        .await?;
    assert_eq!(as_set(&all_status_ids), fx.all_status_ids_set());

    // Unfiltered queryEvents returns all 18 events (12 space + 6 public) in strict DESC order.
    let all_event_ids = fx.event_ids_ok(&[("limit", "50")]).await?;
    assert_eq!(all_event_ids, fx.all_event_ids_desc());

    // Whole-space subjects render as strongRef with the space URI, never bare repoRef.
    let expected_space_uri = fx.space_ref.to_string();
    let (_, statuses_body) = fx
        .get_statuses(&[("includeMuted", "true"), ("limit", "50")])
        .await?;
    let space_status = statuses_body["subjectStatuses"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["id"].as_i64() == Some(s.space_root)))
        .ok_or_else(|| anyhow!("missing space_root status"))?;
    assert_eq!(
        space_status["subject"]["$type"],
        "com.atproto.repo.strongRef"
    );
    assert_eq!(space_status["subject"]["uri"], expected_space_uri);
    assert!(space_status["subject"].get("did").is_none());

    let (_, events_body) = fx.get_events(&[("limit", "50")]).await?;
    let space_event = events_body["events"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|r| r["id"].as_i64() == Some(fx.events.ev_s12))
        })
        .ok_or_else(|| anyhow!("missing ev_s12 event"))?;
    assert_eq!(
        space_event["subject"]["$type"],
        "com.atproto.repo.strongRef"
    );
    assert_eq!(space_event["subject"]["uri"], expected_space_uri);
    assert!(space_event["subject"].get("did").is_none());

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn c3_query_statuses_supported_filters() -> Result<()> {
    let fx = MatrixFixture::setup().await?;
    let s = &fx.statuses;

    // 1. ignoreSubjects: exclude one public record (by recordPath) + one space record (by subject_key).
    let ignored_pair = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("ignoreSubjects", fx.pub_rec_b_like_path.as_str()),
            ("ignoreSubjects", fx.space_rec_a_like_key.as_str()),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&ignored_pair),
        BTreeSet::from([
            s.space_rec_a_post,
            s.space_rec_b_post,
            s.space_member_a,
            s.space_root,
            s.pub_acct_a,
            s.pub_rec_a_post,
        ])
    );

    // ignoreSubjects by DID excludes both public and space rows owned by author_b.
    let ignored_did = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("ignoreSubjects", fx.author_b_did.as_str()),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&ignored_did),
        BTreeSet::from([
            s.space_rec_a_post,
            s.space_rec_a_like,
            s.space_member_a,
            s.space_root,
            s.pub_acct_a,
            s.pub_rec_a_post,
        ])
    );

    // 2. onlyMuted=true (paired with includeMuted=true per Ozone 0.10.9 semantics).
    let muted = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("onlyMuted", "true"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&muted),
        BTreeSet::from([s.space_rec_a_post, s.pub_acct_a])
    );

    // 3. reviewedAfter & reviewedBefore.
    let reviewed_after = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("reviewedAfter", T_MID),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&reviewed_after),
        BTreeSet::from([s.pub_acct_a, s.space_rec_a_post, s.space_member_a])
    );

    let reviewed_before = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("reviewedBefore", T_MID),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&reviewed_before),
        BTreeSet::from([s.pub_rec_a_post, s.space_rec_a_like, s.space_root])
    );

    // 4. reportedAfter MUST mirror upstream Ozone 0.10.9 quirk (filters on lastReviewedAt > v).
    // Seeded space_rec_a_post & pub_acct_a have lastReportedAt < T_MID < lastReviewedAt, while
    // space_rec_a_like & pub_rec_a_post have lastReviewedAt < T_MID < lastReportedAt.
    let reported_after = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("reportedAfter", T_MID),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&reported_after),
        BTreeSet::from([s.pub_acct_a, s.space_rec_a_post, s.space_member_a])
    );

    // 5. reportedBefore filters on lastReportedAt < v.
    let reported_before = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("reportedBefore", T_MID),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&reported_before),
        BTreeSet::from([
            s.space_member_a,
            s.pub_acct_a,
            s.space_rec_a_post,
            s.space_root,
        ])
    );

    // 6. collections (single and multi-value).
    let posts_only = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("collections", "app.bsky.feed.post"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&posts_only),
        BTreeSet::from([s.space_rec_a_post, s.space_rec_b_post, s.pub_rec_a_post])
    );

    let posts_and_likes = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("collections", "app.bsky.feed.post"),
            ("collections", "app.bsky.feed.like"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&posts_and_likes),
        BTreeSet::from([
            s.space_rec_a_post,
            s.space_rec_a_like,
            s.space_rec_b_post,
            s.pub_rec_a_post,
            s.pub_rec_b_like,
        ])
    );

    // 7. subject=<author_a>&includeAllUserRecords=true vs false.
    let all_author_a = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("subject", fx.author_a_did.as_str()),
            ("includeAllUserRecords", "true"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&all_author_a),
        BTreeSet::from([
            s.pub_acct_a,
            s.pub_rec_a_post,
            s.space_rec_a_post,
            s.space_rec_a_like,
            s.space_member_a,
        ])
    );

    let only_author_a_acct = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("subject", fx.author_a_did.as_str()),
            ("includeAllUserRecords", "false"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(as_set(&only_author_a_acct), BTreeSet::from([s.pub_acct_a]));

    // 8. subjectType=record vs account, plus unfiltered check for Space root.
    let records_only = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("subjectType", "record"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&records_only),
        BTreeSet::from([
            s.space_rec_a_post,
            s.space_rec_a_like,
            s.space_rec_b_post,
            s.pub_rec_a_post,
            s.pub_rec_b_like,
        ])
    );

    let accounts_only = fx
        .status_ids_ok(&[
            ("includeMuted", "true"),
            ("subjectType", "account"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        as_set(&accounts_only),
        BTreeSet::from([s.pub_acct_a, s.space_member_a])
    );

    let unfiltered = fx
        .status_ids_ok(&[("includeMuted", "true"), ("limit", "50")])
        .await?;
    assert!(
        unfiltered.contains(&s.space_root),
        "unfiltered queryStatuses must include space_root"
    );
    assert!(!records_only.contains(&s.space_root));
    assert!(!accounts_only.contains(&s.space_root));

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn c3_query_statuses_queue_sharding() -> Result<()> {
    let fx = MatrixFixture::setup().await?;
    let s = &fx.statuses;
    let seed = "synth-seed";
    let queue_count: i64 = 4;

    let shard_a = fx.pg_shard_for(seed, &fx.author_a_did, queue_count).await?;
    let shard_b = fx.pg_shard_for(seed, &fx.author_b_did, queue_count).await?;
    let shard_auth = fx
        .pg_shard_for(seed, &fx.authority_did, queue_count)
        .await?;

    let mut expected_by_shard: HashMap<i64, BTreeSet<i64>> = HashMap::new();
    for idx in 0..queue_count {
        expected_by_shard.insert(idx, BTreeSet::new());
    }
    for (id, shard) in [
        (s.space_rec_a_post, shard_a),
        (s.space_rec_a_like, shard_a),
        (s.space_member_a, shard_a),
        (s.pub_acct_a, shard_a),
        (s.pub_rec_a_post, shard_a),
        (s.space_rec_b_post, shard_b),
        (s.pub_rec_b_like, shard_b),
        (s.space_root, shard_auth),
    ] {
        expected_by_shard.entry(shard).or_default().insert(id);
    }

    let mut seen_union = BTreeSet::new();
    let mut total_seen = 0usize;
    for idx in 0..queue_count {
        let idx_str = idx.to_string();
        let ids = fx
            .status_ids_ok(&[
                ("includeMuted", "true"),
                ("queueCount", "4"),
                ("queueIndex", idx_str.as_str()),
                ("queueSeed", seed),
                ("limit", "50"),
            ])
            .await?;
        let actual_set = as_set(&ids);
        assert_eq!(
            actual_set.len(),
            ids.len(),
            "duplicate status ID within shard {idx}: {ids:?}"
        );
        assert_eq!(
            actual_set, expected_by_shard[&idx],
            "queue shard {idx} mismatch"
        );
        total_seen += actual_set.len();
        seen_union.extend(actual_set);
    }

    let expected_all = fx.all_status_ids_set();
    assert_eq!(
        total_seen,
        expected_all.len(),
        "every subject must appear in exactly 1 shard"
    );
    assert_eq!(seen_union, expected_all);

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn c3_query_statuses_exclude_when_set() -> Result<()> {
    let fx = MatrixFixture::setup().await?;
    let s = &fx.statuses;

    let all_public = BTreeSet::from([s.pub_acct_a, s.pub_rec_a_post, s.pub_rec_b_like]);
    let author_a_public = BTreeSet::from([s.pub_acct_a, s.pub_rec_a_post]);
    let acct_a_only = BTreeSet::from([s.pub_acct_a]);

    struct StatusExcludeCase<'a> {
        label: &'a str,
        params: Vec<(&'a str, &'a str)>,
        expected: BTreeSet<i64>,
    }

    let cases = [
        StatusExcludeCase {
            label: "minPriorityScore=1",
            params: vec![
                ("includeMuted", "true"),
                ("minPriorityScore", "1"),
                ("limit", "50"),
            ],
            expected: all_public.clone(),
        },
        StatusExcludeCase {
            label: "sortField=priorityScore",
            params: vec![
                ("includeMuted", "true"),
                ("sortField", "priorityScore"),
                ("limit", "50"),
            ],
            expected: all_public.clone(),
        },
        StatusExcludeCase {
            label: "sortField=reportedRecordsCount",
            params: vec![
                ("includeMuted", "true"),
                ("sortField", "reportedRecordsCount"),
                ("limit", "50"),
            ],
            expected: all_public.clone(),
        },
        StatusExcludeCase {
            label: "sortField=takendownRecordsCount",
            params: vec![
                ("includeMuted", "true"),
                ("sortField", "takendownRecordsCount"),
                ("limit", "50"),
            ],
            expected: all_public,
        },
        StatusExcludeCase {
            label: "hostingStatuses=active",
            params: vec![
                ("includeMuted", "true"),
                ("hostingStatuses", "active"),
                ("limit", "50"),
            ],
            expected: acct_a_only.clone(),
        },
        StatusExcludeCase {
            label: "hostingUpdatedAfter",
            params: vec![
                ("includeMuted", "true"),
                ("hostingUpdatedAfter", "2026-01-01T00:00:05.000Z"),
                ("limit", "50"),
            ],
            expected: acct_a_only.clone(),
        },
        StatusExcludeCase {
            label: "hostingUpdatedBefore",
            params: vec![
                ("includeMuted", "true"),
                ("hostingUpdatedBefore", "2026-01-01T00:00:15.000Z"),
                ("limit", "50"),
            ],
            expected: acct_a_only.clone(),
        },
        StatusExcludeCase {
            label: "hostingDeletedAfter",
            params: vec![
                ("includeMuted", "true"),
                ("hostingDeletedAfter", "2026-01-01T00:00:05.000Z"),
                ("limit", "50"),
            ],
            expected: acct_a_only.clone(),
        },
        StatusExcludeCase {
            label: "hostingDeletedBefore",
            params: vec![
                ("includeMuted", "true"),
                ("hostingDeletedBefore", "2026-01-01T00:00:15.000Z"),
                ("limit", "50"),
            ],
            expected: acct_a_only.clone(),
        },
        StatusExcludeCase {
            label: "minAccountSuspendCount=1",
            params: vec![
                ("includeMuted", "true"),
                ("minAccountSuspendCount", "1"),
                ("limit", "50"),
            ],
            expected: author_a_public.clone(),
        },
        StatusExcludeCase {
            label: "minReportedRecordsCount=1",
            params: vec![
                ("includeMuted", "true"),
                ("minReportedRecordsCount", "1"),
                ("limit", "50"),
            ],
            expected: BTreeSet::from([s.pub_acct_a, s.pub_rec_a_post, s.pub_rec_b_like]),
        },
        StatusExcludeCase {
            label: "minTakendownRecordsCount=1",
            params: vec![
                ("includeMuted", "true"),
                ("minTakendownRecordsCount", "1"),
                ("limit", "50"),
            ],
            expected: author_a_public.clone(),
        },
        StatusExcludeCase {
            label: "minStrikeCount=1",
            params: vec![
                ("includeMuted", "true"),
                ("minStrikeCount", "1"),
                ("limit", "50"),
            ],
            expected: author_a_public,
        },
        StatusExcludeCase {
            label: "ageAssuranceState=assured",
            params: vec![
                ("includeMuted", "true"),
                ("ageAssuranceState", "assured"),
                ("limit", "50"),
            ],
            expected: acct_a_only,
        },
        StatusExcludeCase {
            label: "subjectType=conversation",
            params: vec![
                ("includeMuted", "true"),
                ("subjectType", "conversation"),
                ("limit", "50"),
            ],
            expected: BTreeSet::new(),
        },
    ];

    for case in cases {
        let ids = fx.status_ids_ok(&case.params).await?;
        assert!(
            ids.iter().all(|id| *id > 0),
            "{}: expected zero space rows (id < 0), got {ids:?}",
            case.label
        );
        assert_eq!(
            as_set(&ids),
            case.expected,
            "{}: public-only row set mismatch",
            case.label
        );
    }

    let count_cursor_ids = fx
        .status_ids_ok(&[
            ("sortField", "priorityScore"),
            ("cursor", "100::1"),
            ("limit", "50"),
        ])
        .await?;
    assert!(
        count_cursor_ids.iter().all(|id| *id > 0),
        "sortField=priorityScore with cursor: expected zero space rows, got {count_cursor_ids:?}"
    );

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn c3_query_statuses_asc_and_pagination() -> Result<()> {
    let fx = MatrixFixture::setup().await?;
    let s = &fx.statuses;

    // lastReviewedAt: 6 non-nulls interleaved + 2 NULLs (NULLS LAST; DESC puts pub id > space id, ASC puts space id < pub id).
    let expected_reviewed_desc = vec![
        s.pub_acct_a,
        s.space_rec_a_post,
        s.space_member_a,
        s.pub_rec_a_post,
        s.space_rec_a_like,
        s.space_root,
        s.pub_rec_b_like,
        s.space_rec_b_post,
    ];
    let expected_reviewed_asc = vec![
        s.space_root,
        s.space_rec_a_like,
        s.pub_rec_a_post,
        s.space_member_a,
        s.space_rec_a_post,
        s.pub_acct_a,
        s.space_rec_b_post,
        s.pub_rec_b_like,
    ];

    // lastReportedAt: all 8 non-null, strictly distinct and interleaved.
    let expected_reported_desc = vec![
        s.pub_rec_b_like,
        s.space_rec_a_like,
        s.pub_rec_a_post,
        s.space_rec_b_post,
        s.space_member_a,
        s.pub_acct_a,
        s.space_rec_a_post,
        s.space_root,
    ];
    let expected_reported_asc: Vec<i64> = expected_reported_desc.iter().copied().rev().collect();

    let combos: Vec<(&str, &str, Vec<i64>)> = vec![
        ("lastReviewedAt", "desc", expected_reviewed_desc),
        ("lastReviewedAt", "asc", expected_reviewed_asc),
        ("lastReportedAt", "desc", expected_reported_desc),
        ("lastReportedAt", "asc", expected_reported_asc),
    ];

    for (sort_field, sort_dir, expected) in combos {
        let base = [
            ("includeMuted", "true"),
            ("sortField", sort_field),
            ("sortDirection", sort_dir),
        ];
        let full = fx
            .status_ids_ok(&[
                ("includeMuted", "true"),
                ("sortField", sort_field),
                ("sortDirection", sort_dir),
                ("limit", "50"),
            ])
            .await?;
        assert_eq!(
            full, expected,
            "full sort mismatch for ({sort_field}, {sort_dir})"
        );

        for page_limit in [1usize, 2, 3] {
            let walked = fx.walk_status_pages(&base, page_limit).await?;
            assert_eq!(
                walked, expected,
                "cursor walk mismatch for ({sort_field}, {sort_dir}, limit={page_limit})"
            );
        }
    }

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn c3_query_events_supported_filters() -> Result<()> {
    let fx = MatrixFixture::setup().await?;
    let e = &fx.events;

    // 1. hasComment=true vs hasComment=false.
    let commented = fx
        .event_ids_ok(&[("hasComment", "true"), ("limit", "50")])
        .await?;
    assert_eq!(
        commented,
        vec![e.ev_s10, e.ev_p6, e.ev_p1, e.ev_s6, e.ev_s3, e.ev_s11, e.ev_p4, e.ev_s1]
    );

    let has_comment_false = fx
        .event_ids_ok(&[("hasComment", "false"), ("limit", "50")])
        .await?;
    assert_eq!(has_comment_false, fx.all_event_ids_desc());

    // 2. comment=alpha space (case-insensitive substring match across public + space).
    let comment_search = fx
        .event_ids_ok(&[("comment", "alpha space"), ("limit", "50")])
        .await?;
    assert_eq!(comment_search, vec![e.ev_p1, e.ev_s1]);

    // 3. addedLabels & removedLabels.
    let added_lbl = fx
        .event_ids_ok(&[("addedLabels", "lbl-a"), ("limit", "50")])
        .await?;
    assert_eq!(added_lbl, vec![e.ev_s3, e.ev_p4]);

    let removed_lbl = fx
        .event_ids_ok(&[("removedLabels", "lbl-a"), ("limit", "50")])
        .await?;
    assert_eq!(removed_lbl, vec![e.ev_s4, e.ev_p4]);

    // 4. addedTags & removedTags.
    let added_tag = fx
        .event_ids_ok(&[("addedTags", "t-alpha"), ("limit", "50")])
        .await?;
    assert_eq!(added_tag, vec![e.ev_p5, e.ev_s2]);

    let removed_tag = fx
        .event_ids_ok(&[("removedTags", "t-alpha"), ("limit", "50")])
        .await?;
    assert_eq!(removed_tag, vec![e.ev_p5, e.ev_s7]);

    // 5. reportTypes=reasonSpam.
    let spam_reports = fx
        .event_ids_ok(&[("reportTypes", REASON_SPAM), ("limit", "50")])
        .await?;
    assert_eq!(spam_reports, vec![e.ev_s6, e.ev_p3]);

    // 6. collections=app.bsky.feed.post.
    let post_events = fx
        .event_ids_ok(&[("collections", "app.bsky.feed.post"), ("limit", "50")])
        .await?;
    assert_eq!(
        post_events,
        vec![
            e.ev_s10, e.ev_s5, e.ev_p3, e.ev_s4, e.ev_s9, e.ev_s3, e.ev_p5, e.ev_s2, e.ev_p4,
            e.ev_s1,
        ]
    );

    // 7. subject=<author_a>&includeAllUserRecords=true vs false.
    let author_a_all = fx
        .event_ids_ok(&[
            ("subject", fx.author_a_did.as_str()),
            ("includeAllUserRecords", "true"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(
        author_a_all,
        vec![
            e.ev_p1, e.ev_s6, e.ev_s5, e.ev_p3, e.ev_s4, e.ev_s3, e.ev_s11, e.ev_p5, e.ev_s2,
            e.ev_p4, e.ev_s8, e.ev_s7, e.ev_s1, e.ev_p2,
        ]
    );

    let author_a_acct_only = fx
        .event_ids_ok(&[
            ("subject", fx.author_a_did.as_str()),
            ("includeAllUserRecords", "false"),
            ("limit", "50"),
        ])
        .await?;
    assert_eq!(author_a_acct_only, vec![e.ev_p1, e.ev_p2]);

    // 8. subjectType=record vs account (space member in account, space record in record, space root in neither).
    let record_events = fx
        .event_ids_ok(&[("subjectType", "record"), ("limit", "50")])
        .await?;
    assert_eq!(
        record_events,
        vec![
            e.ev_s10, e.ev_p6, e.ev_s6, e.ev_s5, e.ev_p3, e.ev_s4, e.ev_s9, e.ev_s3, e.ev_p5,
            e.ev_s2, e.ev_p4, e.ev_s8, e.ev_s7, e.ev_s1,
        ]
    );

    let account_events = fx
        .event_ids_ok(&[("subjectType", "account"), ("limit", "50")])
        .await?;
    assert_eq!(account_events, vec![e.ev_p1, e.ev_s11, e.ev_p2]);

    assert!(!record_events.contains(&e.ev_s12));
    assert!(!account_events.contains(&e.ev_s12));

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn c3_query_events_exclude_when_set() -> Result<()> {
    let fx = MatrixFixture::setup().await?;
    let e = &fx.events;

    struct EventExcludeCase<'a> {
        label: &'a str,
        params: Vec<(&'a str, &'a str)>,
        expected: Vec<i64>,
    }

    let cases = [
        EventExcludeCase {
            label: "policies=policy-a",
            params: vec![("policies", "policy-a"), ("limit", "50")],
            expected: vec![e.ev_p1],
        },
        EventExcludeCase {
            label: "modTool=tool-x",
            params: vec![("modTool", "tool-x"), ("limit", "50")],
            expected: vec![e.ev_p1],
        },
        EventExcludeCase {
            label: "batchId=batch-1",
            params: vec![("batchId", "batch-1"), ("limit", "50")],
            expected: vec![e.ev_p1],
        },
        EventExcludeCase {
            label: "ageAssuranceState=assured",
            params: vec![("ageAssuranceState", "assured"), ("limit", "50")],
            expected: vec![e.ev_p2],
        },
        EventExcludeCase {
            label: "withStrike=true",
            params: vec![("withStrike", "true"), ("limit", "50")],
            expected: vec![e.ev_p1],
        },
        EventExcludeCase {
            label: "subjectType=conversation",
            params: vec![("subjectType", "conversation"), ("limit", "50")],
            expected: Vec::new(),
        },
        EventExcludeCase {
            label: "addedLabels=[",
            params: vec![("addedLabels", "["), ("limit", "50")],
            expected: Vec::new(),
        },
    ];

    for case in cases {
        let ids = fx.event_ids_ok(&case.params).await?;
        assert!(
            ids.iter().all(|id| *id > 0),
            "{}: expected zero space rows (id < 0), got {ids:?}",
            case.label
        );
        assert_eq!(
            ids, case.expected,
            "{}: public-only event list mismatch",
            case.label
        );
    }

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn c3_query_events_asc_and_pagination() -> Result<()> {
    let fx = MatrixFixture::setup().await?;

    let expected_desc = fx.all_event_ids_desc();
    let expected_asc: Vec<i64> = expected_desc.iter().copied().rev().collect();

    for (sort_dir, expected) in [("desc", expected_desc), ("asc", expected_asc)] {
        let base = [("sortDirection", sort_dir)];
        let full = fx
            .event_ids_ok(&[("sortDirection", sort_dir), ("limit", "50")])
            .await?;
        assert_eq!(full, expected, "full event sort mismatch for {sort_dir}");

        for page_limit in [1usize, 2, 3] {
            let walked = fx.walk_event_pages(&base, page_limit).await?;
            assert_eq!(
                walked, expected,
                "event cursor walk mismatch for ({sort_dir}, limit={page_limit})"
            );
        }
    }

    Ok(())
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn c3_cross_leg_ties_and_last_reported_nulls_last() -> Result<()> {
    let fx = MatrixFixture::setup().await?;
    let pg = fx.pool.get().await?;

    let tie_ts = "2026-01-01T00:00:12.500Z";

    // 1. Cross-leg non-null timestamp tie on statuses (public id > 0 vs space id < 0).
    let tie_pub_status_id: i32 = pg
        .query_one(
            r#"INSERT INTO public.moderation_subject_status (
                   did, "recordPath", "convoId", "recordCid", "reviewState", takendown,
                   "lastReportedAt", "lastReviewedAt", "lastReviewedBy",
                   "createdAt", "updatedAt"
               ) VALUES (
                   $1, 'app.bsky.feed.post/3ktiepub0001', '', 'bafyreitiepub0001', $2, FALSE,
                   $3, $3, $4,
                   $3, $3
               ) RETURNING id"#,
            &[
                &fx.author_a_did,
                &REVIEW_OPEN,
                &tie_ts,
                &fx.moderator_did_str,
            ],
        )
        .await?
        .get(0);
    let tie_pub_status = i64::from(tie_pub_status_id);

    let tie_space_status_key = format!(
        "{}/{}/app.bsky.feed.post/3ktiespace001",
        fx.space_ref, fx.author_a_did
    );
    let tie_space_status = insert_space_status(
        &pg,
        SpaceStatusSeed {
            tenant_did: &fx.labeler_did_str,
            space_ref: &fx.space_ref,
            subject_key: &tie_space_status_key,
            subject_type: SUBJECT_TYPE_RECORD,
            author_did: &fx.author_a_did,
            record_cid: Some("bafyreitiespace001"),
            review_state: REVIEW_OPEN,
            mute_until: None,
            last_reported_at: Some(tie_ts),
            last_reviewed_at: Some(tie_ts),
            tags: &[],
        },
    )
    .await?;

    // 2. lastReportedAt IS NULL rows on both legs (must sort NULLS LAST in both desc and asc).
    let null_rep_pub_id: i32 = pg
        .query_one(
            r#"INSERT INTO public.moderation_subject_status (
                   did, "recordPath", "convoId", "recordCid", "reviewState", takendown,
                   "lastReportedAt", "lastReviewedAt", "lastReviewedBy",
                   "createdAt", "updatedAt"
               ) VALUES (
                   $1, 'app.bsky.feed.post/3knullreppub1', '', 'bafyreinullreppub1', $2, FALSE,
                   NULL, '2026-01-01T00:00:01.000Z', $3,
                   '2026-01-01T00:00:01.000Z', '2026-01-01T00:00:01.000Z'
               ) RETURNING id"#,
            &[&fx.author_b_did, &REVIEW_CLOSED, &fx.moderator_did_str],
        )
        .await?
        .get(0);
    let null_rep_pub = i64::from(null_rep_pub_id);

    let null_rep_space_key = format!(
        "{}/{}/app.bsky.feed.post/3knullrepspc1",
        fx.space_ref, fx.author_b_did
    );
    let null_rep_space = insert_space_status(
        &pg,
        SpaceStatusSeed {
            tenant_did: &fx.labeler_did_str,
            space_ref: &fx.space_ref,
            subject_key: &null_rep_space_key,
            subject_type: SUBJECT_TYPE_RECORD,
            author_did: &fx.author_b_did,
            record_cid: Some("bafyreinullrepspc1"),
            review_state: REVIEW_CLOSED,
            mute_until: None,
            last_reported_at: None,
            last_reviewed_at: Some("2026-01-01T00:00:01.500Z"),
            tags: &[],
        },
    )
    .await?;

    // Verify status tie ordering and cursor walk across limit=1 and limit=2 in both desc and asc.
    for sort_field in ["lastReviewedAt", "lastReportedAt"] {
        for sort_dir in ["desc", "asc"] {
            let base = [("sortField", sort_field), ("sortDirection", sort_dir)];
            let full = fx
                .status_ids_ok(&[
                    ("sortField", sort_field),
                    ("sortDirection", sort_dir),
                    ("limit", "50"),
                ])
                .await?;
            let pub_pos = full
                .iter()
                .position(|id| *id == tie_pub_status)
                .ok_or_else(|| anyhow!("missing tie_pub_status in {full:?}"))?;
            let space_pos = full
                .iter()
                .position(|id| *id == tie_space_status)
                .ok_or_else(|| anyhow!("missing tie_space_status in {full:?}"))?;
            if sort_dir == "desc" {
                assert_eq!(
                    pub_pos + 1,
                    space_pos,
                    "({sort_field}, desc): tied public row (id > 0) must immediately precede space row (id < 0): {full:?}"
                );
            } else {
                assert_eq!(
                    space_pos + 1,
                    pub_pos,
                    "({sort_field}, asc): tied space row (id < 0) must immediately precede public row (id > 0): {full:?}"
                );
            }

            if sort_field == "lastReportedAt" {
                let tail: BTreeSet<i64> = full[full.len() - 2..].iter().copied().collect();
                assert_eq!(
                    tail,
                    BTreeSet::from([null_rep_pub, null_rep_space]),
                    "(lastReportedAt, {sort_dir}): NULL rows must sort NULLS LAST, got {full:?}"
                );
            }

            for page_limit in [1usize, 2] {
                let walked = fx.walk_status_pages(&base, page_limit).await?;
                assert_eq!(
                    walked, full,
                    "status tie cursor walk mismatch for ({sort_field}, {sort_dir}, limit={page_limit})"
                );
            }
        }
    }

    // 3. Cross-leg non-null timestamp tie on events (public id > 0 vs space id < 0).
    let tie_pub_event_id: i32 = pg
        .query_one(
            r#"INSERT INTO public.moderation_event (
                   action, "subjectType", "subjectDid", "subjectUri", "subjectCid",
                   "createdBy", "createdAt", comment
               ) VALUES (
                   $1, 'com.atproto.repo.strongRef', $2, $3, 'bafyreitiepub0001',
                   $4, $5, 'tie-pub-event'
               ) RETURNING id"#,
            &[
                &EVT_COMMENT,
                &fx.author_a_did,
                &format!("at://{}/app.bsky.feed.post/3ktiepub0001", fx.author_a_did),
                &fx.moderator_did_str,
                &tie_ts,
            ],
        )
        .await?
        .get(0);
    let tie_pub_event = i64::from(tie_pub_event_id);

    let tie_space_event = insert_space_event(
        &pg,
        SpaceEventSeed {
            tenant_did: &fx.labeler_did_str,
            space_ref: &fx.space_ref,
            subject_key: &tie_space_status_key,
            subject_type: SUBJECT_TYPE_RECORD,
            author_did: &fx.author_a_did,
            record_cid: Some("bafyreitiespace001"),
            action: EVT_COMMENT,
            created_by: &fx.moderator_did_str,
            comment: Some("tie-space-event"),
            meta: json!({}),
            created_at: tie_ts,
        },
    )
    .await?;

    for sort_dir in ["desc", "asc"] {
        let base = [("sortDirection", sort_dir)];
        let full = fx
            .event_ids_ok(&[("sortDirection", sort_dir), ("limit", "50")])
            .await?;
        let pub_pos = full
            .iter()
            .position(|id| *id == tie_pub_event)
            .ok_or_else(|| anyhow!("missing tie_pub_event in {full:?}"))?;
        let space_pos = full
            .iter()
            .position(|id| *id == tie_space_event)
            .ok_or_else(|| anyhow!("missing tie_space_event in {full:?}"))?;
        if sort_dir == "desc" {
            assert_eq!(
                pub_pos + 1,
                space_pos,
                "(events, desc): tied public event (id > 0) must immediately precede space event (id < 0): {full:?}"
            );
        } else {
            assert_eq!(
                space_pos + 1,
                pub_pos,
                "(events, asc): tied space event (id < 0) must immediately precede public event (id > 0): {full:?}"
            );
        }

        for page_limit in [1usize, 2] {
            let walked = fx.walk_event_pages(&base, page_limit).await?;
            assert_eq!(
                walked, full,
                "event tie cursor walk mismatch for ({sort_dir}, limit={page_limit})"
            );
        }
    }

    Ok(())
}
