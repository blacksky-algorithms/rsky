#![cfg(feature = "postgres")]
#![expect(
    clippy::disallowed_methods,
    clippy::expect_used,
    clippy::panic,
    reason = "Postgres space isolation integration test harness"
)]

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};
use deadpool_postgres::{Config, Pool, Runtime};
use rsky_moderation::authz::composite::CompositeAuthorizer;
use rsky_moderation::authz::ozone_member::{MemberRecord, OzoneMemberAuthorizer, ROLE_ADMIN};
use rsky_moderation::authz::ModerationAuthorizer;
use rsky_moderation::clock::{Clock, FakeClock};
use rsky_moderation::config::{
    DaemonConfig, PeerModPolicy, ServiceTokens, TenantConfig, TenantView,
};
use rsky_moderation::daemons::{classify_push_response, PdsPushClient};
use rsky_moderation::host::OzoneHost;
use rsky_moderation::space_remote::outbox_worker::{OutboxWorkerConfig, SpaceLabelOutboxWorker};
use rsky_moderation::space_remote::{
    ClientAttestation, CreateRecordOutput, LabelerCallError, LabelerXrpcClient,
    ReporterAccessChecker, ReporterStanding, SpaceCreateRecord, SpaceDeleteRecord, SpaceGetRecord,
    SpaceGetVideo, SpacePutRecord, SpaceReportGate, SpaceVideo,
};
use rsky_moderation::store::ozone_pg::aux::{
    SQL_LIST_COMMUNICATION_TEMPLATES, SQL_LIST_MEMBERS, SQL_QUERY_SAFELINK_EVENTS,
};
use rsky_moderation::store::ozone_pg::daemons::{
    SQL_FETCH_PENDING_BLOB_PUSH_EVENTS, SQL_FETCH_PENDING_REPO_PUSH_EVENTS,
};
use rsky_moderation::store::ozone_pg::events::{
    SQL_GET_EVENT_BY_ID, SQL_GET_SUBJECT_STATUS, SQL_RESET_BLOB_PUSH_EVENTS,
    SQL_UPSERT_BLOB_PUSH_EVENT,
};
use rsky_moderation::store::ozone_pg::labels::{
    SQL_GET_ACTIVE_SIGNING_KEY, SQL_QUERY_LABELS_BY_CURSOR,
};
use rsky_moderation::store::ozone_pg::{LabelSigner, OzonePgStore};
use rsky_moderation::store::space_pg::{
    apply_space_plan, PgSpaceModStore, SpaceCursor, SpaceEventQuery, SpaceStatusQuery,
    SpaceStatusSort, SQL_GET_SPACE_STATUS_FOR_UPDATE, SQL_IS_MEMBER_BANNED,
};
use rsky_moderation::store::ModerationStorage;
use rsky_moderation_core::command::{
    CreateReportCmd, EmitEventCmd, GetEventCmd, GetRecordCmd, GetRecordsCmd, QueryEventsCmd,
    QueryStatusesCmd,
};
use rsky_moderation_core::cursor::SortDirection;
use rsky_moderation_core::space_sm::{
    compute_space_transition, deterministic_label_rkey, merge_sorted_pages, NullsLastKey,
    SpaceLabelRecord, EVT_LABEL, EVT_RESOLVE_APPEAL, EVT_REVERSE_TAKEDOWN, EVT_TAKEDOWN,
    OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN, OUTBOX_OP_APPVIEW_TAKEDOWN, OUTBOX_OP_DELETE,
    OUTBOX_OP_PUT, TAKEDOWN_LABEL_VAL,
};
use rsky_moderation_core::{
    ActionKind, AuthzDecision, DelegatedServiceKind, Did, GrantSpec, ModError, ModSubject, Nsid,
    ReadDecision, SpaceReadFilter, SpaceRef, VerifiedCaller,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use tokio_postgres::NoTls;

const SK: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SPACE_TYPE: &str = "app.example.space";
const MOD_APP_TOKEN: &str = "moderator-app-test-secret-token";

fn test_pool() -> Pool {
    let url = std::env::var("RSKY_MOD_TEST_DATABASE_URL")
        .expect("RSKY_MOD_TEST_DATABASE_URL must be set by verify-integration.sh");
    let mut cfg = Config::new();
    cfg.url = Some(url);
    cfg.create_pool(Some(Runtime::Tokio1), NoTls)
        .expect("create pg pool")
}

/// Migration DDL deadlocks with writes from tests running in parallel, so it runs up front,
/// once per binary. The second pass proves it is idempotent.
async fn migrate_once(pool: &Pool) {
    static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    MIGRATED
        .get_or_init(|| async {
            for _ in 0..2 {
                PgSpaceModStore::new(pool.clone())
                    .run_migrations()
                    .await
                    .expect("rsky_mod migrations must be idempotent");
            }
        })
        .await;
}

fn did(s: &str) -> Did {
    Did::parse(s).expect("did")
}

fn pid() -> u32 {
    std::process::id()
}

fn tenant(labeler: &Did) -> TenantConfig {
    TenantConfig {
        labeler_did: labeler.clone(),
        public_url: "http://localhost".to_owned(),
        appview_url: None,
        appview_did: None,
        appview_push_events: false,
        pds_url: None,
        pds_did: None,
        signing_key_hex: None,
        service_tokens: ServiceTokens {
            moderator_app_token: Some(MOD_APP_TOKEN.to_owned()),
            ..ServiceTokens::default()
        },
        peer_mod_policy: PeerModPolicy::default(),
        daemons: DaemonConfig::default(),
    }
}

fn space_ref(space_did: &str, space_type: &str, skey: &str) -> SpaceRef {
    SpaceRef {
        space_did: space_did.to_owned(),
        space_type: space_type.to_owned(),
        skey: skey.to_owned(),
    }
}

fn space_record(space: &SpaceRef, author: &str, rkey: &str) -> (ModSubject, Value) {
    let uri = format!("{space}/{author}/app.example.post/{rkey}");
    let subject = ModSubject::parse_record_uri(&uri, Some("bafyreicanarycid".to_owned()))
        .expect("space subject");
    let raw = json!({"$type": "com.atproto.repo.strongRef", "uri": uri, "cid": "bafyreicanarycid"});
    (subject, raw)
}

fn service(d: &Did) -> VerifiedCaller {
    VerifiedCaller::ServiceAuth {
        did: d.clone(),
        lxm: Nsid::parse("tools.ozone.moderation.emitEvent").expect("nsid"),
    }
}

fn app(d: &Did) -> VerifiedCaller {
    VerifiedCaller::DelegatedService {
        service: DelegatedServiceKind::ModeratorApp,
        acting_did: d.clone(),
    }
}

fn peer(d: &Did) -> VerifiedCaller {
    VerifiedCaller::DelegatedService {
        service: DelegatedServiceKind::PeerModerator,
        acting_did: d.clone(),
    }
}

fn actor(caller: &VerifiedCaller) -> Option<Did> {
    match caller {
        VerifiedCaller::ServiceAuth { did, .. } => Some(did.clone()),
        VerifiedCaller::DelegatedService { acting_did, .. } => Some(acting_did.clone()),
        _ => None,
    }
}

/// In-memory stand-in for an external, space-aware authorization service.
struct FakeDelegated {
    down: AtomicBool,
    scope: SpaceReadFilter,
}

#[async_trait]
impl ModerationAuthorizer for FakeDelegated {
    async fn authorize_command(
        &self,
        caller: &VerifiedCaller,
        _: &TenantView,
        _: ActionKind,
        _: Option<&ModSubject>,
    ) -> Result<AuthzDecision, ModError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(ModError::Internal("authz backend timeout".to_owned()));
        }
        Ok(AuthzDecision::Allow(GrantSpec {
            actor_did: actor(caller),
            allowed_label_vals: None,
        }))
    }

    async fn read_scope(
        &self,
        _: &VerifiedCaller,
        _: &TenantView,
        _: ActionKind,
    ) -> Result<ReadDecision, ModError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(ModError::Unavailable("authz backend timeout".to_owned()));
        }
        Ok(ReadDecision {
            can_read_public: false,
            space_access: self.scope.clone(),
        })
    }
}

#[derive(Default)]
struct FakeReporterAccess {
    allow: bool,
    calls: AtomicUsize,
}

#[async_trait]
impl ReporterAccessChecker for FakeReporterAccess {
    async fn can_report(
        &self,
        _: &Did,
        _: &ModSubject,
        _: bool,
    ) -> Result<ReporterStanding, ModError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(if self.allow {
            ReporterStanding::Verified
        } else {
            ReporterStanding::Denied
        })
    }
}

type VideoOutcome = fn() -> Result<Option<SpaceVideo>, LabelerCallError>;

struct CountingHydratorClient {
    calls: AtomicUsize,
    snapshot: Value,
    video: Option<VideoOutcome>,
}

#[async_trait]
impl LabelerXrpcClient for CountingHydratorClient {
    async fn get_delegation_token(
        &self,
        _: &Did,
        _: &SpaceRef,
    ) -> Result<String, LabelerCallError> {
        Err(LabelerCallError::Permanent("unused".to_owned()))
    }

    async fn get_client_attestation(&self, _: &str) -> Result<ClientAttestation, LabelerCallError> {
        Err(LabelerCallError::Permanent("unused".to_owned()))
    }

    async fn space_create_record(
        &self,
        _: &Did,
        _: SpaceCreateRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        Err(LabelerCallError::Permanent("unused".to_owned()))
    }

    async fn space_put_record(
        &self,
        _: &Did,
        _: SpacePutRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        Err(LabelerCallError::Permanent("unused".to_owned()))
    }

    async fn space_delete_record(
        &self,
        _: &Did,
        _: SpaceDeleteRecord,
    ) -> Result<(), LabelerCallError> {
        Err(LabelerCallError::Permanent("unused".to_owned()))
    }

    async fn space_get_record(
        &self,
        _: &Did,
        _: SpaceGetRecord,
    ) -> Result<Option<Value>, LabelerCallError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.snapshot.clone()))
    }

    async fn space_get_blob(
        &self,
        _: &Did,
        _: rsky_moderation::space_remote::SpaceGetBlob,
    ) -> Result<Option<rsky_moderation::space_remote::SpaceBlob>, LabelerCallError> {
        Ok(None)
    }

    async fn space_get_video(
        &self,
        _: &Did,
        _: SpaceGetVideo,
    ) -> Result<Option<SpaceVideo>, LabelerCallError> {
        self.video.map_or(Ok(None), |outcome| outcome())
    }
}

struct Fixture {
    host: OzoneHost,
    ozone: Arc<OzonePgStore>,
    spaces: Arc<PgSpaceModStore>,
    delegated: Arc<FakeDelegated>,
}

async fn fixture(
    pool: &Pool,
    labeler: &Did,
    admin: &Did,
    scope: SpaceReadFilter,
    policy: PeerModPolicy,
) -> Fixture {
    let spaces = Arc::new(PgSpaceModStore::new(pool.clone()));
    migrate_once(pool).await;
    let base = OzonePgStore::new(pool.clone());
    let key_id = base
        .ensure_signing_key("did:key:test-signer")
        .await
        .expect("signing key");
    let ozone = Arc::new(base.with_label_signer(LabelSigner {
        src: labeler.to_string(),
        signing_key_hex: SK.to_owned(),
        signing_key_id: key_id,
    }));
    let delegated = Arc::new(FakeDelegated {
        down: AtomicBool::new(false),
        scope,
    });
    let public = Arc::new(OzoneMemberAuthorizer::with_members([(
        admin.clone(),
        MemberRecord {
            role: ROLE_ADMIN.to_owned(),
            disabled: false,
        },
    )]));
    let composite = Arc::new(CompositeAuthorizer::new(
        public,
        Some(delegated.clone() as Arc<dyn ModerationAuthorizer>),
        policy,
    ));
    let clock = Arc::new(FakeClock::new(
        Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0)
            .single()
            .expect("time"),
    ));
    let host = OzoneHost::new(
        tenant(labeler),
        composite,
        clock,
        ModerationStorage::Postgres {
            ozone: ozone.clone(),
        },
    );
    Fixture {
        host,
        ozone,
        spaces,
        delegated,
    }
}

fn emit(subject: &ModSubject, raw: &Value, event: Value, by: &Did) -> EmitEventCmd {
    EmitEventCmd::new(
        event,
        subject.clone(),
        raw.clone(),
        by.clone(),
        Vec::new(),
        None,
        None,
    )
    .expect("emit cmd")
}

fn report(subject: &ModSubject, raw: &Value, reason_type: &str, reason: &str) -> CreateReportCmd {
    CreateReportCmd {
        reason_type: reason_type.to_owned(),
        reason: Some(reason.to_owned()),
        subject: subject.clone(),
        raw_subject: raw.clone(),
    }
}

fn err_shape(e: &ModError) -> (u16, &'static str, String) {
    (
        e.http_status_code(),
        e.xrpc_error_name(),
        e.client_message(),
    )
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_schema_fingerprint_and_prepare_all_sql_constants() {
    let pool = test_pool();
    let ozone_store = OzonePgStore::new(pool.clone());
    ozone_store
        .verify_schema_fingerprint()
        .await
        .expect("public schema fingerprint must match ozone 0.10.9");

    migrate_once(&pool).await;

    let client = pool.get().await.expect("pg client");
    for (name, sql) in [
        ("SQL_GET_EVENT_BY_ID", SQL_GET_EVENT_BY_ID),
        ("SQL_GET_SUBJECT_STATUS", SQL_GET_SUBJECT_STATUS),
        ("SQL_GET_ACTIVE_SIGNING_KEY", SQL_GET_ACTIVE_SIGNING_KEY),
        ("SQL_QUERY_LABELS_BY_CURSOR", SQL_QUERY_LABELS_BY_CURSOR),
        (
            "SQL_FETCH_PENDING_REPO_PUSH_EVENTS",
            SQL_FETCH_PENDING_REPO_PUSH_EVENTS,
        ),
        (
            "SQL_FETCH_PENDING_BLOB_PUSH_EVENTS",
            SQL_FETCH_PENDING_BLOB_PUSH_EVENTS,
        ),
        ("SQL_UPSERT_BLOB_PUSH_EVENT", SQL_UPSERT_BLOB_PUSH_EVENT),
        ("SQL_RESET_BLOB_PUSH_EVENTS", SQL_RESET_BLOB_PUSH_EVENTS),
        ("SQL_LIST_MEMBERS", SQL_LIST_MEMBERS),
        (
            "SQL_LIST_COMMUNICATION_TEMPLATES",
            SQL_LIST_COMMUNICATION_TEMPLATES,
        ),
        ("SQL_QUERY_SAFELINK_EVENTS", SQL_QUERY_SAFELINK_EVENTS),
        (
            "SQL_INSERT_SPACE_EVENT",
            rsky_moderation::store::space_pg::SQL_INSERT_SPACE_EVENT,
        ),
        (
            "SQL_UPSERT_SPACE_STATUS",
            rsky_moderation::store::space_pg::SQL_UPSERT_SPACE_STATUS,
        ),
        (
            "SQL_INSERT_SPACE_REPORT",
            rsky_moderation::store::space_pg::SQL_INSERT_SPACE_REPORT,
        ),
        (
            "SQL_UPSERT_SPACE_LABEL_RECORD",
            rsky_moderation::store::space_pg::SQL_UPSERT_SPACE_LABEL_RECORD,
        ),
        (
            "SQL_INSERT_SPACE_OUTBOX",
            rsky_moderation::store::space_pg::SQL_INSERT_SPACE_OUTBOX,
        ),
        (
            "SQL_UPSERT_SPACE_BAN",
            rsky_moderation::store::space_pg::SQL_UPSERT_SPACE_BAN,
        ),
        (
            "SQL_DELETE_SPACE_BAN",
            rsky_moderation::store::space_pg::SQL_DELETE_SPACE_BAN,
        ),
        ("SQL_IS_MEMBER_BANNED", SQL_IS_MEMBER_BANNED),
        (
            "SQL_GET_SPACE_STATUS_FOR_UPDATE",
            SQL_GET_SPACE_STATUS_FOR_UPDATE,
        ),
        (
            "SQL_CLAIM_HEAD_OF_LINE",
            rsky_moderation::space_remote::outbox_worker::SQL_CLAIM_HEAD_OF_LINE,
        ),
        (
            "SQL_RECLAIM_STALE_IN_FLIGHT",
            rsky_moderation::space_remote::outbox_worker::SQL_RECLAIM_STALE_IN_FLIGHT,
        ),
        (
            "SQL_SETTLE_OUTBOX_ITEM",
            rsky_moderation::space_remote::outbox_worker::SQL_SETTLE_OUTBOX_ITEM,
        ),
    ] {
        client
            .prepare(sql)
            .await
            .unwrap_or_else(|e| panic!("PREPARE failed for {name}: {e}\nSQL:\n{sql}"));
    }

    let neg_event_id: i64 = client
        .query_one(
            "SELECT nextval('rsky_mod.space_moderation_event_id_seq')",
            &[],
        )
        .await
        .expect("nextval event")
        .get(0);
    let neg_status_id: i64 = client
        .query_one(
            "SELECT nextval('rsky_mod.space_subject_status_id_seq')",
            &[],
        )
        .await
        .expect("nextval status")
        .get(0);
    assert!(neg_event_id < 0, "space event ID must be negative");
    assert!(neg_status_id < 0, "space status ID must be negative");
}

async fn public_canary_hits(pool: &Pool, canary: &str) -> Vec<(String, i64)> {
    let client = pool.get().await.expect("client");
    let tables: Vec<String> = client
        .query(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
            &[],
        )
        .await
        .expect("tables")
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(tables.iter().any(|t| t == "moderation_event"));
    let pattern = format!("%{canary}%");
    let mut hits = Vec::new();
    for t in tables {
        let sql =
            format!("SELECT count(*) FROM public.\"{t}\" x WHERE row_to_json(x)::text LIKE $1");
        let n: i64 = client
            .query_one(sql.as_str(), &[&pattern])
            .await
            .expect("scan")
            .get(0);
        if n > 0 {
            hits.push((t, n));
        }
    }
    hits
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_zero_public_leak_and_anti_oracle() {
    let pool = test_pool();
    let p = pid();
    let canary = format!("zqcanary{p}k");
    let labeler = did(&format!("did:plc:f3leaklabeler{p}"));
    let admin = did(&format!("did:plc:f3leakadmin{p}"));
    let moderator = did(&format!("did:plc:f3leakmod{p}"));
    let reporter = did(&format!("did:plc:f3leakreporter{p}"));
    let author = did(&format!("did:plc:f3leakauthor{p}"));
    let peer_did = did(&format!("did:plc:f3leakpeer{p}"));
    let space_did = format!("did:plc:f3leakspace{p}");
    let space = space_ref(&space_did, SPACE_TYPE, &canary);
    let other_space = space_ref(&space_did, SPACE_TYPE, "otherspace");

    let fx = fixture(
        &pool,
        &labeler,
        &admin,
        SpaceReadFilter::Allow {
            allowed_authority_types: vec![(did(&space_did), SPACE_TYPE.to_owned())],
            allowed_space_uris: Vec::new(),
        },
        PeerModPolicy {
            allowed_label_vals: BTreeSet::from(["peer-ok".to_owned()]),
            allowed_space_uris: BTreeSet::from([space.to_string()]),
        },
    )
    .await;

    // Sentinel public label proves the public write path is live in this run.
    let sentinel = format!("sentinel{p}");
    let pub_uri = format!("at://{author}/app.bsky.feed.post/3k2yihcrp6f2c");
    let pub_subject = ModSubject::parse_record_uri(
        &pub_uri,
        Some("bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned()),
    )
    .expect("pub");
    let pub_raw = json!({"$type": "com.atproto.repo.strongRef", "uri": pub_uri, "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"});
    fx.host
        .emit_event(
            &service(&admin),
            emit(
                &pub_subject,
                &pub_raw,
                json!({"$type": EVT_LABEL, "createLabelVals": [sentinel], "negateLabelVals": []}),
                &admin,
            ),
        )
        .await
        .expect("sentinel public label");

    let (rec, rec_raw) = space_record(&space, author.as_str(), "3k2yihcrp6f2c");
    let member = ModSubject::SpaceMember {
        space: space.clone(),
        member: author.clone(),
    };
    let member_raw = json!({"$type": "com.atproto.admin.defs#repoRef", "did": author.to_string()});
    let reason_spam = "com.atproto.moderation.defs#reasonSpam";
    let reason_appeal = "com.atproto.moderation.defs#reasonAppeal";

    // Without a configured SpaceReportGate, host.create_report MUST fail closed (Unavailable).
    let unconfigured_err = fx
        .host
        .create_report(
            &service(&reporter),
            report(&rec, &rec_raw, reason_spam, &format!("report {canary}")),
        )
        .await
        .expect_err("unconfigured space report gate must fail closed");
    assert!(matches!(unconfigured_err, ModError::Unavailable(_)));

    let hydrator = Arc::new(CountingHydratorClient {
        calls: AtomicUsize::new(0),
        snapshot: json!({"text": format!("snapshot {canary}")}),
        video: None,
    });
    let allow_gate = Arc::new(SpaceReportGate::new(
        Arc::new(FakeReporterAccess {
            allow: true,
            ..Default::default()
        }),
        Some((
            hydrator.clone() as Arc<dyn LabelerXrpcClient>,
            labeler.clone(),
        )),
    ));
    let mut fx = fx;
    fx.host = fx.host.with_space_report_gate(allow_gate);
    let first = fx
        .host
        .create_report(
            &service(&reporter),
            report(&rec, &rec_raw, reason_spam, &format!("report {canary}")),
        )
        .await
        .expect("space report");
    assert!(first.id < 0);

    fx.host
        .create_report(
            &service(&reporter),
            report(&rec, &rec_raw, reason_spam, &format!("gated {canary}")),
        )
        .await
        .expect("gated report");

    let m = app(&moderator);
    let mut event_ids = Vec::new();
    for event in [
        json!({"$type": EVT_LABEL, "createLabelVals": [format!("lbl-{canary}")], "negateLabelVals": [], "comment": canary}),
        json!({"$type": "tools.ozone.moderation.defs#modEventTag", "add": [canary], "remove": []}),
        json!({"$type": "tools.ozone.moderation.defs#modEventComment", "comment": format!("note {canary}")}),
        json!({"$type": EVT_TAKEDOWN, "comment": canary}),
        json!({"$type": EVT_REVERSE_TAKEDOWN, "comment": canary}),
        json!({"$type": "tools.ozone.moderation.defs#modEventEscalate"}),
    ] {
        let out = fx
            .host
            .emit_event(&m, emit(&rec, &rec_raw, event, &moderator))
            .await
            .expect("space event");
        let id = out.get("id").and_then(Value::as_i64).expect("id");
        assert!(id < 0, "space event ids are negative");
        event_ids.push(id);
    }
    fx.host
        .emit_event(
            &m,
            emit(
                &member,
                &member_raw,
                json!({"$type": EVT_TAKEDOWN, "comment": format!("ban {canary}")}),
                &moderator,
            ),
        )
        .await
        .expect("member ban");
    assert!(fx
        .spaces
        .is_member_banned(
            labeler.as_str(),
            &space.to_string(),
            author.as_str(),
            "2026-12-18T12:00:00.000Z"
        )
        .await
        .expect("ban lookup"));
    // Another authorized member of the same space CANNOT appeal someone else's space post:
    // must fail 403 before touching hydration or writing any event/status rows.
    let hydrations_before = hydrator.calls.load(Ordering::SeqCst);
    let client_pre = pool.get().await.expect("client");
    let events_before: i64 = client_pre
        .query_one(
            "SELECT count(*) FROM rsky_mod.space_moderation_event WHERE tenant_did = $1",
            &[&labeler.as_str()],
        )
        .await
        .expect("count before")
        .get(0);
    let non_owner_appeal = fx
        .host
        .create_report(
            &service(&reporter),
            report(&rec, &rec_raw, reason_appeal, "forged appeal"),
        )
        .await
        .expect_err("non-owner space appeal must be rejected");
    assert_eq!(non_owner_appeal.http_status_code(), 403);
    assert_eq!(
        hydrator.calls.load(Ordering::SeqCst),
        hydrations_before,
        "non-owner space appeal must reject before hydrating snapshot"
    );
    let events_after: i64 = client_pre
        .query_one(
            "SELECT count(*) FROM rsky_mod.space_moderation_event WHERE tenant_did = $1",
            &[&labeler.as_str()],
        )
        .await
        .expect("count after")
        .get(0);
    assert_eq!(
        events_after, events_before,
        "non-owner space appeal must not create events"
    );

    // Banned author keeps appeal standing on their own record.
    fx.host
        .create_report(
            &service(&author),
            report(&rec, &rec_raw, reason_appeal, &format!("appeal {canary}")),
        )
        .await
        .expect("banned author appeal");
    let denied = fx
        .host
        .create_report(
            &service(&author),
            report(&rec, &rec_raw, reason_spam, "spam"),
        )
        .await
        .expect_err("banned member cannot file non-appeal report");
    assert_eq!(denied.http_status_code(), 403);

    // Positive control: canaries landed in rsky_mod.
    let client = pool.get().await.expect("client");
    let pattern = format!("%{canary}%");
    let space_hits: i64 = client
        .query_one(
            "SELECT count(*) FROM rsky_mod.space_moderation_event x WHERE row_to_json(x)::text LIKE $1",
            &[&pattern],
        )
        .await
        .expect("space scan")
        .get(0);
    assert!(space_hits >= 8, "space events recorded: {space_hits}");
    let snapshots: i64 = client
        .query_one(
            "SELECT count(*) FROM rsky_mod.space_report WHERE snapshot_json::text LIKE $1",
            &[&pattern],
        )
        .await
        .expect("snapshot scan")
        .get(0);
    assert_eq!(snapshots, 3);
    let sentinel_rows: i64 = client
        .query_one(
            "SELECT count(*) FROM public.label WHERE val = $1",
            &[&sentinel],
        )
        .await
        .expect("sentinel")
        .get(0);
    assert!(sentinel_rows >= 1, "sentinel public label must exist");

    // Zero leak into every public.* table.
    assert_eq!(public_canary_hits(&pool, &canary).await, Vec::new());

    // Zero leak via public read surfaces.
    let (labels, _) = fx
        .ozone
        .query_labels(
            &[
                rec_raw["uri"].as_str().expect("uri").to_owned(),
                space.to_string(),
            ],
            &[],
            50,
            None,
        )
        .await
        .expect("queryLabels");
    assert!(labels.is_empty());
    let (pub_labels, _) = fx
        .ozone
        .query_labels(&[pub_uri.clone()], &[], 50, None)
        .await
        .expect("queryLabels public");
    assert!(!pub_labels.is_empty());
    // LegacyBasicAdmin is hardcoded-denied from spaces: zero canary leak on all read paths.
    for caller in [VerifiedCaller::LegacyBasicAdmin] {
        let statuses = fx
            .host
            .query_statuses(
                &caller,
                QueryStatusesCmd {
                    params: json!({"limit": 100}),
                },
            )
            .await
            .expect("queryStatuses");
        assert!(!statuses.to_string().contains(&canary));
        let events = fx
            .host
            .query_events(
                &caller,
                QueryEventsCmd {
                    params: json!({"limit": 100}),
                },
            )
            .await
            .expect("queryEvents");
        assert!(!events.to_string().contains(&canary));
        if let Err(e) = fx
            .host
            .get_event(&caller, GetEventCmd { id: event_ids[0] })
            .await
        {
            assert!(!e.client_message().contains(&canary));
        } else {
            panic!("LegacyBasicAdmin getEvent must not return a space event");
        }
    }

    // ServiceAuth merges delegated ReadScope: admin with FakeDelegated space scope CAN read in-scope space rows.
    let svc_statuses = fx
        .host
        .query_statuses(
            &service(&admin),
            QueryStatusesCmd {
                params: json!({"limit": 100}),
            },
        )
        .await
        .expect("service auth queryStatuses");
    assert!(svc_statuses.to_string().contains(&canary));
    let svc_events = fx
        .host
        .query_events(
            &service(&admin),
            QueryEventsCmd {
                params: json!({"limit": 100}),
            },
        )
        .await
        .expect("service auth queryEvents");
    assert!(svc_events.to_string().contains(&canary));
    let svc_ev = fx
        .host
        .get_event(&service(&admin), GetEventCmd { id: event_ids[0] })
        .await
        .expect("service auth getEvent in-scope space event");
    assert_eq!(svc_ev.get("id").and_then(Value::as_i64), Some(event_ids[0]));
    assert_eq!(svc_ev["subjectBlobs"], json!([]));

    // Anti-oracle: getEvent outside ReadScope.
    let app_scope = fx
        .host
        .authorize_read(&m, ActionKind::GetEvent)
        .await
        .expect("app scope");
    assert!(fx
        .spaces
        .get_space_event(&app_scope, event_ids[0])
        .await
        .expect("get")
        .is_some());
    let narrow = fixture(
        &pool,
        &labeler,
        &admin,
        SpaceReadFilter::None,
        PeerModPolicy {
            allowed_label_vals: BTreeSet::new(),
            allowed_space_uris: BTreeSet::from([other_space.to_string()]),
        },
    )
    .await;
    let peer_scope = narrow
        .host
        .authorize_read(&peer(&peer_did), ActionKind::GetEvent)
        .await
        .expect("peer scope");
    let existing = narrow
        .spaces
        .get_space_event(&peer_scope, event_ids[0])
        .await
        .expect("existing");
    let missing = narrow
        .spaces
        .get_space_event(&peer_scope, -987_654_321)
        .await
        .expect("missing");
    assert_eq!(existing, None);
    assert_eq!(missing, None);
    let scoped = narrow
        .spaces
        .query_space_events(
            &peer_scope,
            &SpaceEventQuery {
                limit: 100,
                ..Default::default()
            },
        )
        .await
        .expect("scoped query");
    assert!(scoped
        .iter()
        .all(|e| e.space_uri == other_space.to_string()));

    // Anti-oracle: reporter without standing, existing vs non-existent subject.
    let deny_checker = Arc::new(FakeReporterAccess::default());
    let hydrator = Arc::new(CountingHydratorClient {
        calls: AtomicUsize::new(0),
        snapshot: json!({}),
        video: None,
    });
    let deny_gate = Arc::new(SpaceReportGate::new(
        deny_checker.clone(),
        Some((
            hydrator.clone() as Arc<dyn LabelerXrpcClient>,
            labeler.clone(),
        )),
    ));
    fx.host = fx.host.with_space_report_gate(deny_gate);
    let outsider = did(&format!("did:plc:f3leakoutsider{p}"));
    let (ghost, ghost_raw) = space_record(&space, author.as_str(), "3zzzzzzzzzzzz");
    let e_existing = fx
        .host
        .create_report(
            &service(&outsider),
            report(&rec, &rec_raw, reason_spam, "x"),
        )
        .await
        .expect_err("denied");
    let e_missing = fx
        .host
        .create_report(
            &service(&outsider),
            report(&ghost, &ghost_raw, reason_spam, "x"),
        )
        .await
        .expect_err("denied");
    assert_eq!(err_shape(&e_existing), err_shape(&e_missing));
    assert_eq!(e_existing.http_status_code(), 403);
    assert_eq!(deny_checker.calls.load(Ordering::SeqCst), 2);
    assert_eq!(hydrator.calls.load(Ordering::SeqCst), 0);

    // CompositeAuthorizer fails closed on external authz outage.
    let before: i64 = client
        .query_one(
            "SELECT count(*) FROM rsky_mod.space_moderation_event WHERE tenant_did = $1",
            &[&labeler.to_string()],
        )
        .await
        .expect("count")
        .get(0);
    fx.delegated.down.store(true, Ordering::SeqCst);
    let outage = fx
        .host
        .emit_event(
            &m,
            emit(
                &rec,
                &rec_raw,
                json!({"$type": "tools.ozone.moderation.defs#modEventEscalate"}),
                &moderator,
            ),
        )
        .await
        .expect_err("outage must fail closed");
    assert_eq!(outage.http_status_code(), 503);
    assert!(!outage.client_message().contains("timeout"));
    let read_outage = fx
        .host
        .authorize_read(&m, ActionKind::QueryEvents)
        .await
        .err()
        .expect("read outage must fail closed");
    assert_eq!(read_outage.http_status_code(), 503);
    let report_outage = fx
        .host
        .create_report(
            &service(&reporter),
            report(&rec, &rec_raw, reason_spam, "x"),
        )
        .await
        .expect_err("report outage");
    assert_eq!(report_outage.http_status_code(), 503);
    fx.delegated.down.store(false, Ordering::SeqCst);
    let after: i64 = client
        .query_one(
            "SELECT count(*) FROM rsky_mod.space_moderation_event WHERE tenant_did = $1",
            &[&labeler.to_string()],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(before, after, "no side effects during outage");

    // PeerModPolicy: label allowlist + space allowlist + event-type restriction.
    let pc = peer(&peer_did);
    fx.host
        .emit_event(
            &pc,
            emit(
                &rec,
                &rec_raw,
                json!({"$type": EVT_LABEL, "createLabelVals": ["peer-ok"], "negateLabelVals": []}),
                &peer_did,
            ),
        )
        .await
        .expect("peer allowed label");
    for (subject, raw, event) in [
        (
            rec.clone(),
            rec_raw.clone(),
            json!({"$type": EVT_LABEL, "createLabelVals": ["peer-bad"], "negateLabelVals": []}),
        ),
        (rec.clone(), rec_raw.clone(), json!({"$type": EVT_TAKEDOWN})),
        (
            space_record(&other_space, author.as_str(), "3k2yihcrp6f2c").0,
            rec_raw.clone(),
            json!({"$type": EVT_LABEL, "createLabelVals": ["peer-ok"], "negateLabelVals": []}),
        ),
    ] {
        let e = fx
            .host
            .emit_event(&pc, emit(&subject, &raw, event, &peer_did))
            .await
            .expect_err("peer policy must deny");
        assert_eq!(e.http_status_code(), 403);
    }

    // LegacyBasicAdmin never touches spaces.
    let legacy = fx
        .host
        .emit_event(
            &VerifiedCaller::LegacyBasicAdmin,
            emit(
                &rec,
                &rec_raw,
                json!({"$type": "tools.ozone.moderation.defs#modEventEscalate"}),
                &admin,
            ),
        )
        .await
        .expect_err("legacy denied");
    assert_eq!(legacy.http_status_code(), 403);

    assert_eq!(public_canary_hits(&pool, &canary).await, Vec::new());
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_record_and_blob_reads_enforce_read_scope_even_when_command_is_allowed() {
    let pool = test_pool();
    let p = pid();
    let labeler = did(&format!("did:plc:rscopelabeler{p}"));
    let admin = did(&format!("did:plc:rscopeadmin{p}"));
    let space_did = format!("did:plc:rscopespace{p}");
    let space_a = space_ref(&space_did, SPACE_TYPE, "alpha");
    let space_b = space_ref(&space_did, SPACE_TYPE, "beta");
    let only = |space: &SpaceRef| SpaceReadFilter::Allow {
        allowed_authority_types: Vec::new(),
        allowed_space_uris: vec![space.to_string()],
    };
    let in_scope = fixture(
        &pool,
        &labeler,
        &admin,
        only(&space_a),
        PeerModPolicy::default(),
    )
    .await;
    let out_of_scope = fixture(
        &pool,
        &labeler,
        &admin,
        only(&space_b),
        PeerModPolicy::default(),
    )
    .await;
    let caller = app(&admin);
    let author = format!("did:plc:rscopeauthor{p}");
    let (existing, raw) = space_record(&space_a, &author, "3k2yihcrp6f2c");
    let (missing, _) = space_record(&space_a, &author, "3zzzzzzzzzzzz");

    // The write succeeds, which proves the authorizer allows commands on space A.
    out_of_scope
        .host
        .emit_event(
            &caller,
            emit(
                &existing,
                &raw,
                json!({"$type": EVT_LABEL, "createLabelVals": ["scoped"]}),
                &admin,
            ),
        )
        .await
        .expect("command on space A is allowed");

    let get = |host, subject: &ModSubject| {
        let cmd = GetRecordCmd {
            subject: subject.clone(),
        };
        let caller = &caller;
        async move { OzoneHost::get_record(host, caller, cmd).await }
    };
    let visible = get(&in_scope.host, &existing).await.expect("in scope");
    assert_eq!(visible["labels"][0]["val"], "scoped");

    let hidden = get(&out_of_scope.host, &existing)
        .await
        .expect_err("out of scope");
    assert_eq!(hidden.xrpc_error_name(), "RecordNotFound");
    assert_eq!(hidden.http_status_code(), 400);
    for (host, subject) in [(&out_of_scope.host, &missing), (&in_scope.host, &missing)] {
        let absent = get(host, subject).await.expect_err("missing record");
        assert_eq!(err_shape(&hidden), err_shape(&absent));
    }

    let batch = out_of_scope
        .host
        .get_records(
            &caller,
            GetRecordsCmd {
                subjects: vec![existing.clone(), missing.clone()],
            },
        )
        .await
        .expect("batch");
    for (i, subject) in [&existing, &missing].into_iter().enumerate() {
        assert_eq!(
            batch["records"][i],
            json!({
                "$type": "tools.ozone.moderation.defs#recordViewNotFound",
                "uri": subject.canonical_key(),
            })
        );
    }

    let blob = out_of_scope
        .host
        .get_space_blob(&caller, existing, "bafkreiblob")
        .await
        .expect_err("out of scope blob");
    assert!(matches!(blob, ModError::HttpNotFound { .. }), "{blob:?}");
    assert_eq!(blob.http_status_code(), 404);
}

const VIDEO_CID: &str = "bafkreivideoclip";

fn streamed_video() -> Result<Option<SpaceVideo>, LabelerCallError> {
    Ok(Some(SpaceVideo {
        playlist: "https://video.example.test/clip/playlist.m3u8".to_owned(),
        thumbnail: "https://video.example.test/clip/thumbnail.jpg".to_owned(),
    }))
}

fn insecure_video() -> Result<Option<SpaceVideo>, LabelerCallError> {
    Ok(Some(SpaceVideo {
        playlist: "http://video.example.test/clip/playlist.m3u8".to_owned(),
        thumbnail: "https://video.example.test/clip/thumbnail.jpg".to_owned(),
    }))
}

fn unreachable_video() -> Result<Option<SpaceVideo>, LabelerCallError> {
    Err(LabelerCallError::Transient("video host down".to_owned()))
}

async fn video_host(
    pool: &Pool,
    labeler: &Did,
    admin: &Did,
    scope: SpaceReadFilter,
    video: Option<VideoOutcome>,
) -> OzoneHost {
    let hydrator = Arc::new(CountingHydratorClient {
        calls: AtomicUsize::new(0),
        snapshot: json!({
            "text": "clip",
            "embed": {
                "$type": "app.bsky.embed.video",
                "video": {
                    "$type": "blob",
                    "ref": {"$link": VIDEO_CID},
                    "mimeType": "video/mp4",
                    "size": 1,
                },
            },
        }),
        video,
    });
    let gate = Arc::new(SpaceReportGate::new(
        Arc::new(FakeReporterAccess {
            allow: true,
            ..Default::default()
        }),
        Some((hydrator as Arc<dyn LabelerXrpcClient>, labeler.clone())),
    ));
    fixture(pool, labeler, admin, scope, PeerModPolicy::default())
        .await
        .host
        .with_space_report_gate(gate)
}

#[cfg(feature = "http")]
mod video_route {
    use super::{MOD_APP_TOKEN, VIDEO_CID};
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use rsky_moderation::host::OzoneHost;
    use rsky_moderation::http::auth_extract::{HEADER_MODERATOR_DID, HEADER_MOD_SERVICE_TOKEN};
    use rsky_moderation::http::{build_router, AppState};
    use rsky_moderation_core::{Did, ModSubject};
    use rsky_oauth::service_jwt::{ServiceJwtError, SigningKeyResolver};
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    struct NoKeys;

    #[async_trait]
    impl SigningKeyResolver for NoKeys {
        async fn resolve_signing_key(&self, _: &str, _: bool) -> Result<String, ServiceJwtError> {
            Err(ServiceJwtError::KeyResolution("unused".to_owned()))
        }
    }

    pub(super) async fn assert_served(host: OzoneHost, moderator: &Did, subject: &ModSubject) {
        let router = build_router(AppState {
            host: Arc::new(host),
            key_resolver: Arc::new(NoKeys),
            sequencer: None,
        })
        .expect("router");
        let resp = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/xrpc/community.blacksky.moderation.getSpaceVideo?subjectUri={}&cid={VIDEO_CID}",
                        subject.canonical_key()
                    ))
                    .header(HEADER_MOD_SERVICE_TOKEN, MOD_APP_TOKEN)
                    .header(HEADER_MODERATOR_DID, moderator.as_str())
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).expect("json"),
            json!({
                "playlist": "https://video.example.test/clip/playlist.m3u8",
                "thumbnail": "https://video.example.test/clip/thumbnail.jpg",
            })
        );
    }
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_space_video_links_require_reported_cid_read_scope_and_https() {
    let pool = test_pool();
    let p = pid();
    let labeler = did(&format!("did:plc:vidlabeler{p}"));
    let admin = did(&format!("did:plc:vidadmin{p}"));
    let reporter = did(&format!("did:plc:vidreporter{p}"));
    let space_did = format!("did:plc:vidspace{p}");
    let space_a = space_ref(&space_did, SPACE_TYPE, "alpha");
    let space_b = space_ref(&space_did, SPACE_TYPE, "beta");
    let only = |space: &SpaceRef| SpaceReadFilter::Allow {
        allowed_authority_types: Vec::new(),
        allowed_space_uris: vec![space.to_string()],
    };
    let author = format!("did:plc:vidauthor{p}");
    let (subject, raw) = space_record(&space_a, &author, "3k2yihcrp6f2c");
    let caller = app(&admin);

    let streamed = video_host(
        &pool,
        &labeler,
        &admin,
        only(&space_a),
        Some(streamed_video),
    )
    .await;
    streamed
        .create_report(
            &service(&reporter),
            report(
                &subject,
                &raw,
                "com.atproto.moderation.defs#reasonSpam",
                "video report",
            ),
        )
        .await
        .expect("space report");

    let links = streamed
        .get_space_video(&caller, subject.clone(), VIDEO_CID)
        .await
        .expect("reported video");
    assert_eq!(Some(links), streamed_video().expect("links"));

    let unreported = streamed
        .get_space_video(&caller, subject.clone(), "bafkreinotreported")
        .await
        .expect_err("unreported cid");
    assert_eq!(unreported.http_status_code(), 404);

    let out_of_scope = video_host(
        &pool,
        &labeler,
        &admin,
        only(&space_b),
        Some(streamed_video),
    )
    .await
    .get_space_video(&caller, subject.clone(), VIDEO_CID)
    .await
    .expect_err("out of scope");
    assert_eq!(err_shape(&out_of_scope), err_shape(&unreported));

    let not_streamed = video_host(&pool, &labeler, &admin, only(&space_a), None)
        .await
        .get_space_video(&caller, subject.clone(), VIDEO_CID)
        .await
        .expect_err("host without streaming links");
    assert_eq!(err_shape(&not_streamed), err_shape(&unreported));

    for (outcome, status) in [
        (insecure_video as VideoOutcome, 502),
        (unreachable_video as VideoOutcome, 503),
    ] {
        let err = video_host(&pool, &labeler, &admin, only(&space_a), Some(outcome))
            .await
            .get_space_video(&caller, subject.clone(), VIDEO_CID)
            .await
            .expect_err("unusable video");
        assert_eq!(err.http_status_code(), status, "{err:?}");
    }

    let unconfigured = fixture(
        &pool,
        &labeler,
        &admin,
        only(&space_a),
        PeerModPolicy::default(),
    )
    .await
    .host;
    let err = unconfigured
        .get_space_video(&caller, subject.clone(), VIDEO_CID)
        .await
        .expect_err("no space client");
    assert!(matches!(err, ModError::Unavailable(_)), "{err:?}");

    let blank = streamed
        .get_space_video(&caller, subject.clone(), "  ")
        .await
        .expect_err("blank cid");
    assert!(matches!(blank, ModError::InvalidRequest(_)), "{blank:?}");
    let public_subject = ModSubject::parse_record_uri(
        &format!("at://{author}/app.bsky.feed.post/3k2yihcrp6f2c"),
        None,
    )
    .expect("public subject");
    let public = streamed
        .get_space_video(&caller, public_subject, VIDEO_CID)
        .await
        .expect_err("public record");
    assert!(matches!(public, ModError::InvalidRequest(_)), "{public:?}");
    let anonymous = streamed
        .get_space_video(&VerifiedCaller::Public, subject.clone(), VIDEO_CID)
        .await
        .expect_err("anonymous");
    assert!(
        matches!(anonymous, ModError::AuthRequired(_)),
        "{anonymous:?}"
    );
    let basic = streamed
        .get_space_video(
            &VerifiedCaller::LegacyBasicAdmin,
            subject.clone(),
            VIDEO_CID,
        )
        .await
        .expect_err("basic admin");
    assert!(matches!(basic, ModError::Forbidden(_)), "{basic:?}");

    #[cfg(feature = "http")]
    video_route::assert_served(streamed, &admin, &subject).await;
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_space_views_use_lexicon_subject_refs() {
    let pool = test_pool();
    let p = pid();
    let labeler = did(&format!("did:plc:svreflabeler{p}"));
    let admin = did(&format!("did:plc:svrefadmin{p}"));
    let author = did(&format!("did:plc:svrefauthor{p}"));
    let space = space_ref(&format!("did:plc:svrefspace{p}"), SPACE_TYPE, "refs");
    let fx = fixture(
        &pool,
        &labeler,
        &admin,
        SpaceReadFilter::AllForTenant,
        PeerModPolicy::default(),
    )
    .await;
    let caller = app(&admin);
    let uri = format!("{space}/{author}/app.example.post/3k2yihcrp6f2c");
    let without_cid = ModSubject::parse_record_uri(&uri, None).expect("record");
    let member = ModSubject::SpaceMember {
        space: space.clone(),
        member: author.clone(),
    };
    for subject in [&without_cid, &member] {
        fx.host
            .emit_event(
                &caller,
                emit(
                    subject,
                    &json!({}),
                    json!({"$type": EVT_LABEL, "createLabelVals": ["refs"]}),
                    &admin,
                ),
            )
            .await
            .expect("label");
    }
    let params = json!({"limit": 50});
    let statuses = fx
        .host
        .query_statuses(
            &caller,
            QueryStatusesCmd {
                params: params.clone(),
            },
        )
        .await
        .expect("statuses");
    let events = fx
        .host
        .query_events(&caller, QueryEventsCmd { params })
        .await
        .expect("events");
    // The newest (most negative) id sorts last when sort timestamps are equal.
    let expected = [
        json!({ "$type": "com.atproto.repo.strongRef", "uri": uri }),
        json!({ "$type": "com.atproto.admin.defs#repoRef", "did": author.to_string() }),
    ];
    for rows in [&statuses["subjectStatuses"], &events["events"]] {
        let rows = rows.as_array().expect("rows");
        let subjects: Vec<&Value> = rows.iter().map(|r| &r["subject"]).collect();
        assert_eq!(subjects, expected.iter().collect::<Vec<_>>());
        assert!(rows.iter().all(|r| r.get("subjectRepoHandle").is_none()));
    }
    let record = fx
        .host
        .get_record(
            &caller,
            GetRecordCmd {
                subject: without_cid,
            },
        )
        .await
        .expect("record");
    assert_eq!(
        record["moderation"]["subjectStatus"],
        statuses["subjectStatuses"][0]
    );
    assert_eq!(record["labels"][0]["val"], "refs");
    assert!(record["labels"][0].get("cid").is_none());
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

fn ts(day: u64, hour: u64) -> String {
    format!("2026-01-{:02}T{:02}:00:00.000Z", day + 1, hour)
}

type Key = (Option<String>, i64);

fn k(r: &Key) -> NullsLastKey {
    NullsLastKey {
        direction: SortDirection::Desc,
        primary: r.0.clone(),
        id: r.1,
    }
}

fn public_cursor_sql(
    col: &str,
    cursor: &Option<Key>,
    next: usize,
) -> (
    String,
    Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>>,
) {
    match cursor {
        None => ("TRUE".to_owned(), Vec::new()),
        Some((Some(p), id)) => (
            format!(
                "(({col} COLLATE \"C\" < ${a} COLLATE \"C\") OR ({col} = ${a} AND id::bigint < ${b}) OR {col} IS NULL)",
                a = next,
                b = next + 1
            ),
            vec![Box::new(p.clone()), Box::new(*id)],
        ),
        Some((None, id)) => (
            format!("({col} IS NULL AND id::bigint < ${next})"),
            vec![Box::new(*id)],
        ),
    }
}

async fn public_page(
    pool: &Pool,
    base_sql: &str,
    col: &str,
    filter_param: &str,
    cursor: &Option<Key>,
    limit: i64,
) -> Vec<Key> {
    let client = pool.get().await.expect("client");
    let (pred, mut extra) = public_cursor_sql(col, cursor, 2);
    let lim_idx = 2 + extra.len();
    let sql = format!(
        "{base_sql} AND {pred} ORDER BY {col} COLLATE \"C\" DESC NULLS LAST, id DESC LIMIT ${lim_idx}"
    );
    let mut params: Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> =
        vec![Box::new(filter_param.to_owned())];
    params.append(&mut extra);
    params.push(Box::new(limit));
    let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params
        .iter()
        .map(|b| b.as_ref() as &(dyn tokio_postgres::types::ToSql + Sync))
        .collect();
    client
        .query(sql.as_str(), &refs)
        .await
        .expect("public page")
        .iter()
        .map(|r| (r.get::<_, Option<String>>(0), r.get::<_, i64>(1)))
        .collect()
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_two_way_merge_property_test() {
    let pool = test_pool();
    let p = pid();
    let labeler = did(&format!("did:plc:f3mergelabeler{p}"));
    let admin = did(&format!("did:plc:f3mergeadmin{p}"));
    let moderator = did(&format!("did:plc:f3mergemod{p}"));
    let space_did = format!("did:plc:f3mergespace{p}");
    let decoy_did = format!("did:plc:f3mergedecoy{p}");
    let fx = fixture(
        &pool,
        &labeler,
        &admin,
        SpaceReadFilter::Allow {
            allowed_authority_types: vec![(did(&space_did), SPACE_TYPE.to_owned())],
            allowed_space_uris: Vec::new(),
        },
        PeerModPolicy::default(),
    )
    .await;
    let scope = fx
        .host
        .authorize_read(&app(&moderator), ActionKind::QueryEvents)
        .await
        .expect("scope");
    let client = pool.get().await.expect("client");

    for seed in 1..=3_u64 {
        let mut rng = Lcg(seed * 7919 + u64::from(p));
        let marker = format!("did:plc:f3mergemarker{p}s{seed}");
        let skey = format!("merge{seed}");
        let space_uri = space_ref(&space_did, SPACE_TYPE, &skey).to_string();
        let n = 25 + rng.next(15);
        for i in 0..n {
            let t = ts(rng.next(4), rng.next(3));
            client
                .execute(
                    "INSERT INTO public.moderation_event (action, \"subjectType\", \"subjectDid\", \"createdAt\", \"createdBy\") VALUES ('tools.ozone.moderation.defs#modEventComment', 'com.atproto.admin.defs#repoRef', $1, $2, $1)",
                    &[&marker, &t],
                )
                .await
                .expect("public event");
            let t2 = ts(rng.next(4), rng.next(3));
            for (sd, st) in [
                (space_did.as_str(), SPACE_TYPE),
                (space_did.as_str(), "app.example.other"),
                (decoy_did.as_str(), SPACE_TYPE),
            ] {
                let uri = space_ref(sd, st, &skey).to_string();
                client
                    .execute(
                        "INSERT INTO rsky_mod.space_moderation_event (tenant_did, space_did, space_type, space_uri, subject_key, subject_type, author_did, action, created_by, created_at) VALUES ($1, $2, $3, $4, $5, 'record', $6, 'tools.ozone.moderation.defs#modEventComment', $6, $7)",
                        &[&labeler.to_string(), &sd, &st, &uri, &format!("{uri}#{seed}e{i}"), &marker, &t2],
                    )
                    .await
                    .expect("space event");
            }
            let reviewed: Option<String> = (rng.next(3) != 0).then(|| ts(rng.next(4), rng.next(3)));
            client
                .execute(
                    "INSERT INTO public.moderation_subject_status (did, \"reviewState\", \"createdAt\", \"updatedAt\", \"lastReviewedAt\") VALUES ($1, 'tools.ozone.moderation.defs#reviewOpen', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', $2)",
                    &[&format!("{marker}r{i}"), &reviewed],
                )
                .await
                .expect("public status");
            let reviewed2: Option<String> =
                (rng.next(3) != 0).then(|| ts(rng.next(4), rng.next(3)));
            for (sd, st) in [
                (space_did.as_str(), SPACE_TYPE),
                (decoy_did.as_str(), SPACE_TYPE),
            ] {
                let uri = space_ref(sd, st, &skey).to_string();
                client
                    .execute(
                        "INSERT INTO rsky_mod.space_subject_status (tenant_did, space_did, space_type, space_uri, subject_key, subject_type, author_did, review_state, last_reviewed_at, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, 'record', $6, 'tools.ozone.moderation.defs#reviewOpen', $7, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')",
                        &[&labeler.to_string(), &sd, &st, &uri, &format!("{uri}#{seed}s{i}"), &marker, &reviewed2],
                    )
                    .await
                    .expect("space status");
            }
        }

        let ev_oracle: Vec<Key> = client
            .query(
                "SELECT k, id FROM (
                    SELECT \"createdAt\" AS k, id::bigint AS id FROM public.moderation_event WHERE \"createdBy\" = $1
                    UNION ALL
                    SELECT created_at, id FROM rsky_mod.space_moderation_event
                    WHERE tenant_did = $2 AND space_did = $3 AND space_type = $4 AND space_uri = $5
                 ) u ORDER BY k COLLATE \"C\" DESC NULLS LAST, id DESC",
                &[&marker, &labeler.to_string(), &space_did, &SPACE_TYPE, &space_uri],
            )
            .await
            .expect("event oracle")
            .iter()
            .map(|r| (r.get::<_, Option<String>>(0), r.get::<_, i64>(1)))
            .collect();
        assert!(ev_oracle.iter().any(|r| r.1 > 0) && ev_oracle.iter().any(|r| r.1 < 0));

        let st_oracle: Vec<Key> = client
            .query(
                "SELECT k, id FROM (
                    SELECT \"lastReviewedAt\" AS k, id::bigint AS id FROM public.moderation_subject_status WHERE did LIKE $1
                    UNION ALL
                    SELECT last_reviewed_at, id FROM rsky_mod.space_subject_status
                    WHERE tenant_did = $2 AND space_did = $3 AND space_type = $4 AND space_uri = $5
                 ) u ORDER BY k COLLATE \"C\" DESC NULLS LAST, id DESC",
                &[&format!("{marker}r%"), &labeler.to_string(), &space_did, &SPACE_TYPE, &space_uri],
            )
            .await
            .expect("status oracle")
            .iter()
            .map(|r| (r.get::<_, Option<String>>(0), r.get::<_, i64>(1)))
            .collect();
        assert!(st_oracle.iter().any(|r| r.0.is_none() && r.1 > 0));
        assert!(st_oracle.iter().any(|r| r.0.is_none() && r.1 < 0));

        for limit in [1_usize, 2, 3, 5, 8, 200] {
            let lim = i64::try_from(limit).expect("lim");
            // Events
            let mut got: Vec<Key> = Vec::new();
            let mut cursor: Option<Key> = None;
            loop {
                let public = public_page(
                    &pool,
                    "SELECT \"createdAt\", id::bigint FROM public.moderation_event WHERE \"createdBy\" = $1",
                    "\"createdAt\"",
                    &marker,
                    &cursor,
                    lim + 1,
                )
                .await;
                let space: Vec<Key> = fx
                    .spaces
                    .query_space_events(
                        &scope,
                        &SpaceEventQuery {
                            limit: lim + 1,
                            cursor: cursor
                                .clone()
                                .map(|(primary, id)| SpaceCursor { primary, id }),
                            created_by: Some(marker.clone()),
                            ..Default::default()
                        },
                    )
                    .await
                    .expect("space events")
                    .into_iter()
                    .map(|e| {
                        assert_eq!(e.space_did, space_did);
                        assert_eq!(e.space_type, SPACE_TYPE);
                        (Some(e.created_at), e.id)
                    })
                    .collect();
                let (page, more) = merge_sorted_pages(public, space, limit, k);
                let start = got.len();
                let end = (start + limit).min(ev_oracle.len());
                assert_eq!(
                    page,
                    ev_oracle[start..end].to_vec(),
                    "events seed={seed} limit={limit} start={start}"
                );
                assert_eq!(more, end < ev_oracle.len());
                got.extend(page);
                if !more {
                    break;
                }
                cursor = got.last().cloned();
            }
            assert_eq!(got, ev_oracle);

            // Statuses (nullable primary)
            let mut got: Vec<Key> = Vec::new();
            let mut cursor: Option<Key> = None;
            loop {
                let public = public_page(
                    &pool,
                    "SELECT \"lastReviewedAt\", id::bigint FROM public.moderation_subject_status WHERE did LIKE $1",
                    "\"lastReviewedAt\"",
                    &format!("{marker}r%"),
                    &cursor,
                    lim + 1,
                )
                .await;
                let space: Vec<Key> = fx
                    .spaces
                    .query_space_statuses(
                        &scope,
                        &SpaceStatusQuery {
                            sort: SpaceStatusSort::LastReviewedAt,
                            limit: lim + 1,
                            cursor: cursor
                                .clone()
                                .map(|(primary, id)| SpaceCursor { primary, id }),
                            ..Default::default()
                        },
                    )
                    .await
                    .expect("space statuses")
                    .into_iter()
                    .filter(|r| r.status.space_uri == space_uri)
                    .map(|r| (r.status.last_reviewed_at, r.id))
                    .collect();
                let (page, more) = merge_sorted_pages(public, space, limit, k);
                let start = got.len();
                let end = (start + limit).min(st_oracle.len());
                assert_eq!(
                    page,
                    st_oracle[start..end].to_vec(),
                    "statuses seed={seed} limit={limit} start={start}"
                );
                assert_eq!(more, end < st_oracle.len());
                got.extend(page);
                if !more {
                    break;
                }
                cursor = got.last().cloned();
            }
            assert_eq!(got, st_oracle);
        }
        // Statuses of earlier seeds share the space authority; isolate by space_uri via a
        // per-seed scope so the space side never over-fetches across seeds.
        client
            .execute(
                "UPDATE rsky_mod.space_subject_status SET space_did = $1 WHERE tenant_did = $2 AND space_uri = $3",
                &[&format!("{space_did}done"), &labeler.to_string(), &space_uri],
            )
            .await
            .expect("retire seed statuses");
    }
}

#[derive(Debug, Clone, Copy)]
enum Outcome {
    AlreadyExists,
    NotFound,
    SessionInvalid,
    SpaceForbidden,
    Transient,
    Permanent,
}

impl Outcome {
    fn err(self) -> LabelerCallError {
        match self {
            Self::AlreadyExists => LabelerCallError::AlreadyExists,
            Self::NotFound => LabelerCallError::NotFound,
            Self::SessionInvalid => LabelerCallError::SessionInvalid,
            Self::SpaceForbidden => LabelerCallError::SpaceForbidden,
            Self::Transient => LabelerCallError::Transient("503".to_owned()),
            Self::Permanent => LabelerCallError::Permanent("400".to_owned()),
        }
    }
}

#[derive(Default)]
struct ScriptedLabeler {
    calls: Mutex<Vec<(String, String)>>,
    records: Mutex<Vec<Value>>,
    script: Mutex<HashMap<(String, String), VecDeque<Outcome>>>,
}

impl ScriptedLabeler {
    fn push(&self, op: &str, rkey: &str, outcomes: &[Outcome]) {
        self.script.lock().expect("lock").insert(
            (op.to_owned(), rkey.to_owned()),
            outcomes.iter().copied().collect(),
        );
    }

    fn next(&self, op: &str, rkey: &str) -> Option<Outcome> {
        self.calls
            .lock()
            .expect("lock")
            .push((op.to_owned(), rkey.to_owned()));
        self.script
            .lock()
            .expect("lock")
            .get_mut(&(op.to_owned(), rkey.to_owned()))
            .and_then(VecDeque::pop_front)
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().expect("lock").clone()
    }
}

#[async_trait]
impl LabelerXrpcClient for ScriptedLabeler {
    async fn get_delegation_token(
        &self,
        _: &Did,
        _: &SpaceRef,
    ) -> Result<String, LabelerCallError> {
        Err(LabelerCallError::Permanent("unused".to_owned()))
    }
    async fn get_client_attestation(&self, _: &str) -> Result<ClientAttestation, LabelerCallError> {
        Err(LabelerCallError::Permanent("unused".to_owned()))
    }
    async fn space_create_record(
        &self,
        _: &Did,
        req: SpaceCreateRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        self.records.lock().expect("lock").push(req.record.clone());
        match self.next("create", &req.rkey) {
            None => Ok(CreateRecordOutput {
                uri: format!("{}/x/{}/{}", req.space, req.collection, req.rkey),
                cid: "bafyreiok".to_owned(),
            }),
            Some(o) => Err(o.err()),
        }
    }
    async fn space_put_record(
        &self,
        _: &Did,
        req: SpacePutRecord,
    ) -> Result<CreateRecordOutput, LabelerCallError> {
        self.records.lock().expect("lock").push(req.record.clone());
        match self.next("put", &req.rkey) {
            None => Ok(CreateRecordOutput {
                uri: format!("{}/x/{}/{}", req.space, req.collection, req.rkey),
                cid: "bafyreiok".to_owned(),
            }),
            Some(o) => Err(o.err()),
        }
    }
    async fn space_delete_record(
        &self,
        _: &Did,
        req: SpaceDeleteRecord,
    ) -> Result<(), LabelerCallError> {
        match self.next("delete", &req.rkey) {
            None => Ok(()),
            Some(o) => Err(o.err()),
        }
    }
    async fn space_get_record(
        &self,
        _: &Did,
        _: SpaceGetRecord,
    ) -> Result<Option<Value>, LabelerCallError> {
        Ok(None)
    }
    async fn space_get_blob(
        &self,
        _: &Did,
        _: rsky_moderation::space_remote::SpaceGetBlob,
    ) -> Result<Option<rsky_moderation::space_remote::SpaceBlob>, LabelerCallError> {
        Ok(None)
    }
}

async fn outbox_rows(pool: &Pool, tenant: &str) -> Vec<(i64, String, String, String, i32)> {
    let client = pool.get().await.expect("client");
    client
        .query(
            "SELECT id, subject_key, op, status, attempts FROM rsky_mod.space_label_outbox WHERE tenant_did = $1 ORDER BY id",
            &[&tenant],
        )
        .await
        .expect("rows")
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect()
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_outbox_fifo_and_idempotency() {
    let pool = test_pool();
    let p = pid();
    let tenant = format!("did:plc:f3outboxlabeler{p}");
    let space_did = format!("did:plc:f3outboxspace{p}");
    let space = space_ref(&space_did, SPACE_TYPE, "outbox");
    migrate_once(&pool).await;
    let now_iso = "2026-12-18T12:00:00.000Z";

    let subj = |rkey: &str| space_record(&space, &format!("did:plc:f3outboxauthor{p}"), rkey).0;
    let (a, b, c, d, e, f) = (
        subj("3aaaaaaaaaaaa"),
        subj("3bbbbbbbbbbbb"),
        subj("3cccccccccccc"),
        subj("3dddddddddddd"),
        subj("3eeeeeeeeeeee"),
        subj("3ffffffffffff"),
    );
    let enqueue = |prev: Option<rsky_moderation_core::space_sm::SpaceStatusRecord>,
                   subject: ModSubject,
                   event: Value| {
        let pool = pool.clone();
        let tenant = tenant.clone();
        async move {
            let plan = compute_space_transition(
                prev.as_ref(),
                &tenant,
                &subject,
                &event,
                "did:plc:mod",
                now_iso,
            )
            .expect("plan");
            let mut client = pool.get().await.expect("client");
            let tx = client.transaction().await.expect("tx");
            apply_space_plan(&tx, &plan).await.expect("apply");
            tx.commit().await.expect("commit");
            plan.next_status
        }
    };
    let a_status = enqueue(None, a.clone(), json!({"$type": EVT_TAKEDOWN})).await;
    let _ = enqueue(a_status, a.clone(), json!({"$type": EVT_REVERSE_TAKEDOWN})).await;
    let _ = enqueue(
        None,
        b.clone(),
        json!({"$type": EVT_LABEL, "createLabelVals": ["b1"]}),
    )
    .await;
    let c_status = enqueue(
        None,
        c.clone(),
        json!({"$type": EVT_LABEL, "createLabelVals": ["c1"]}),
    )
    .await;
    let _ = enqueue(
        c_status,
        c.clone(),
        json!({"$type": EVT_LABEL, "negateLabelVals": ["c1"]}),
    )
    .await;
    let _ = enqueue(
        None,
        d.clone(),
        json!({"$type": EVT_LABEL, "createLabelVals": ["d1"]}),
    )
    .await;
    let _ = enqueue(
        None,
        e.clone(),
        json!({"$type": EVT_LABEL, "createLabelVals": ["e1"]}),
    )
    .await;
    let _ = enqueue(
        None,
        f.clone(),
        json!({"$type": EVT_LABEL, "createLabelVals": ["f1"]}),
    )
    .await;

    let space_uri = space.to_string();
    let rk =
        |s: &ModSubject, val: &str| deterministic_label_rkey(&space_uri, &s.canonical_key(), val);
    let rk_a = rk(&a, TAKEDOWN_LABEL_VAL);
    let rk_b = rk(&b, "b1");
    let rk_c = rk(&c, "c1");
    let rk_e = rk(&e, "e1");
    let rk_f = rk(&f, "f1");

    let labeler = Arc::new(ScriptedLabeler::default());
    labeler.push("put", &rk_a, &[Outcome::Transient]);
    labeler.push("delete", &rk_a, &[Outcome::NotFound]);
    labeler.push("put", &rk_b, &[Outcome::SessionInvalid]);
    labeler.push("put", &rk_c, &[Outcome::SpaceForbidden]);
    labeler.push("put", &rk_e, &[Outcome::Permanent]);
    labeler.push("put", &rk_f, &[Outcome::AlreadyExists]);

    let start: DateTime<Utc> = Utc
        .with_ymd_and_hms(2099, 1, 1, 0, 0, 0)
        .single()
        .expect("time");
    let clock = Arc::new(FakeClock::new(start));
    let worker = SpaceLabelOutboxWorker::new(
        pool.clone(),
        labeler.clone(),
        clock.clone() as Arc<dyn Clock>,
        Arc::new(Notify::new()),
        OutboxWorkerConfig {
            tenant_dids: Some(vec![tenant.clone()]),
            ..Default::default()
        },
    );
    let metrics = worker.metrics();

    // Drain 1: only heads of line (a1, b1, c1, d1, e1, f1).
    assert_eq!(worker.drain_once().await.expect("drain"), 6);
    let rows = outbox_rows(&pool, &tenant).await;
    let status = |rows: &[(i64, String, String, String, i32)], key: &str, op: &str| {
        rows.iter()
            .find(|r| r.1 == key && r.2 == op)
            .map(|r| (r.3.clone(), r.4))
            .expect("row")
    };
    let ka = a.canonical_key();
    let kb = b.canonical_key();
    let kc = c.canonical_key();
    assert_eq!(status(&rows, &ka, "put"), ("pending".to_owned(), 1));
    assert_eq!(status(&rows, &ka, "delete"), ("pending".to_owned(), 0));
    assert_eq!(status(&rows, &kb, "put"), ("pending".to_owned(), 1));
    assert_eq!(
        status(&rows, &kc, "put"),
        ("revoked_by_space".to_owned(), 1)
    );
    assert_eq!(status(&rows, &d.canonical_key(), "put").0, "delivered");
    assert_eq!(
        status(&rows, &e.canonical_key(), "put").0,
        "failed_permanent"
    );
    assert_eq!(
        status(&rows, &f.canonical_key(), "put").0,
        "failed_permanent"
    );
    assert_eq!(metrics.session_invalid_total.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.revoked_by_space_total.load(Ordering::Relaxed), 1);

    // Drain 2: revoked c1 no longer blocks c2; a2 stays blocked behind a1's backoff.
    assert_eq!(worker.drain_once().await.expect("drain"), 1);
    let rows = outbox_rows(&pool, &tenant).await;
    assert_eq!(status(&rows, &kc, "delete").0, "delivered");
    assert_eq!(worker.drain_once().await.expect("drain"), 0);
    assert_eq!(
        status(&outbox_rows(&pool, &tenant).await, &ka, "delete"),
        ("pending".to_owned(), 0)
    );

    // Past backoff: a1 retries (putRecord upsert = delivered), b1 retries and succeeds.
    clock.advance(chrono::Duration::seconds(5));
    assert_eq!(worker.drain_once().await.expect("drain"), 2);
    // Then a2 (NotFound on delete = delivered).
    assert_eq!(worker.drain_once().await.expect("drain"), 1);
    assert_eq!(worker.drain_once().await.expect("drain"), 0);

    let rows = outbox_rows(&pool, &tenant).await;
    assert_eq!(status(&rows, &ka, "put"), ("delivered".to_owned(), 2));
    assert_eq!(status(&rows, &ka, "delete"), ("delivered".to_owned(), 1));
    assert_eq!(status(&rows, &kb, "put").0, "delivered");
    assert_eq!(status(&rows, &kc, "put").0, "revoked_by_space");
    assert!(rows.iter().all(|r| r.3 != "in_flight"));

    let written = labeler.records.lock().expect("lock").clone();
    assert!(!written.is_empty());
    for raw in &written {
        let label: SpaceLabelRecord =
            serde_json::from_value(raw.clone()).expect("lexicon label record");
        assert!(
            label.uri.starts_with(&format!("{space_uri}/")),
            "{}",
            label.uri
        );
        assert_eq!(raw.get("cid").and_then(Value::as_str), label.cid.as_deref());
        assert!(label.cid.is_some(), "{raw}");
    }

    let a_calls: Vec<(String, String)> = labeler
        .calls()
        .into_iter()
        .filter(|(_, rkey)| *rkey == rk_a)
        .collect();
    assert_eq!(
        a_calls,
        vec![
            ("put".to_owned(), rk_a.clone()),
            ("put".to_owned(), rk_a.clone()),
            ("delete".to_owned(), rk_a.clone()),
        ],
        "apply -> reverse must be strictly FIFO on one deterministic rkey"
    );
    assert_eq!(metrics.session_invalid_total.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.revoked_by_space_total.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.failed_permanent_total.load(Ordering::Relaxed), 2);
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_all_for_tenant_isolation_and_basic_admin_ban() {
    let pool = test_pool();
    let p = pid();
    let tenant_a = did(&format!("did:plc:afttenanta{p}"));
    let tenant_b = did(&format!("did:plc:afttenantb{p}"));
    let admin = did(&format!("did:plc:aftadmin{p}"));
    let reporter = did(&format!("did:plc:aftrep{p}"));

    let fx_a = fixture(
        &pool,
        &tenant_a,
        &admin,
        SpaceReadFilter::AllForTenant,
        PeerModPolicy::default(),
    )
    .await;
    let fx_b = fixture(
        &pool,
        &tenant_b,
        &admin,
        SpaceReadFilter::AllForTenant,
        PeerModPolicy::default(),
    )
    .await;

    struct AllowAllReporters;
    #[async_trait]
    impl ReporterAccessChecker for AllowAllReporters {
        async fn can_report(
            &self,
            _reporter: &Did,
            _subject: &ModSubject,
            _is_appeal: bool,
        ) -> Result<ReporterStanding, ModError> {
            Ok(ReporterStanding::Verified)
        }
    }
    let gate = Arc::new(SpaceReportGate::new(Arc::new(AllowAllReporters), None));
    let host_a = fx_a.host.with_space_report_gate(Arc::clone(&gate));
    let host_b = fx_b.host.with_space_report_gate(gate);

    // Two distinct user-owned spaces with different space_dids and space_types on tenant_a,
    // plus one space on tenant_b.
    let user_space_1 = space_ref(
        &format!("did:plc:aftuser1{p}"),
        "app.example.closefriends",
        "main",
    );
    let user_space_2 = space_ref(
        &format!("did:plc:aftuser2{p}"),
        "app.example.mutuals",
        "group1",
    );
    let other_tenant_space = space_ref(
        &format!("did:plc:aftuser3{p}"),
        "app.example.closefriends",
        "main",
    );

    let (sub_a1, raw_a1) = space_record(&user_space_1, &format!("did:plc:aftauth1{p}"), "3kaft1");
    let (sub_a2, raw_a2) = space_record(&user_space_2, &format!("did:plc:aftauth2{p}"), "3kaft2");
    let (sub_b1, raw_b1) = space_record(
        &other_tenant_space,
        &format!("did:plc:aftauth3{p}"),
        "3kaft3",
    );

    let rep_caller = VerifiedCaller::ServiceAuth {
        did: reporter.clone(),
        lxm: Nsid::parse("com.atproto.moderation.createReport").expect("nsid"),
    };
    for (host, sub, raw) in [
        (&host_a, &sub_a1, &raw_a1),
        (&host_a, &sub_a2, &raw_a2),
        (&host_b, &sub_b1, &raw_b1),
    ] {
        host.create_report(
            &rep_caller,
            CreateReportCmd {
                subject: sub.clone(),
                raw_subject: raw.clone(),
                reason_type: "com.atproto.moderation.defs#reasonSpam".to_owned(),
                reason: Some("all-for-tenant report".to_owned()),
            },
        )
        .await
        .expect("create space report");
    }

    // Grab the negated event ID for tenant_b's report to verify cross-tenant anti-oracle error.
    let pg = pool.get().await.expect("pg");
    let b_event_id: i64 = pg
        .query_one(
            "SELECT id FROM rsky_mod.space_moderation_event WHERE tenant_did = $1 AND subject_key = $2 ORDER BY id DESC LIMIT 1",
            &[&tenant_b.as_str(), &sub_b1.canonical_key()],
        )
        .await
        .expect("b event id")
        .get(0);

    // 1. Moderator with AllForTenant on tenant_a sees BOTH user_space_1 and user_space_2,
    //    and ZERO rows from tenant_b.
    let mod_caller = VerifiedCaller::DelegatedService {
        service: DelegatedServiceKind::ModeratorApp,
        acting_did: admin.clone(),
    };
    let statuses = host_a
        .query_statuses(
            &mod_caller,
            QueryStatusesCmd {
                params: json!({"limit": 50}),
            },
        )
        .await
        .expect("query_statuses");
    let status_uris: Vec<&str> = statuses["subjectStatuses"]
        .as_array()
        .expect("subjectStatuses")
        .iter()
        .filter_map(|s| s.pointer("/subject/uri").and_then(Value::as_str))
        .collect();
    assert!(
        status_uris.contains(&sub_a1.canonical_key().as_str()),
        "AllForTenant must see user_space_1: {status_uris:?}"
    );
    assert!(
        status_uris.contains(&sub_a2.canonical_key().as_str()),
        "AllForTenant must see user_space_2: {status_uris:?}"
    );
    assert!(
        !status_uris.contains(&sub_b1.canonical_key().as_str()),
        "AllForTenant must NEVER see tenant_b rows: {status_uris:?}"
    );

    let events = host_a
        .query_events(
            &mod_caller,
            QueryEventsCmd {
                params: json!({"limit": 50}),
            },
        )
        .await
        .expect("query_events");
    let event_uris: Vec<&str> = events["events"]
        .as_array()
        .expect("events")
        .iter()
        .filter_map(|e| e.pointer("/subject/uri").and_then(Value::as_str))
        .collect();
    assert!(event_uris.contains(&sub_a1.canonical_key().as_str()));
    assert!(event_uris.contains(&sub_a2.canonical_key().as_str()));
    assert!(!event_uris.contains(&sub_b1.canonical_key().as_str()));

    assert!(
        b_event_id < 0,
        "space event IDs must be negative, got {b_event_id}"
    );
    let cross_tenant_get = host_a
        .get_event(&mod_caller, GetEventCmd { id: b_event_id })
        .await;
    assert!(
        matches!(cross_tenant_get, Err(ModError::NotFound { .. })),
        "cross-tenant getEvent must return NotFound (anti-oracle), got {cross_tenant_get:?}"
    );

    // 2. LegacyBasicAdmin is still hardcoded-denied SpaceReadFilter::None even when the
    //    underlying authorizer grants AllForTenant.
    let basic_statuses = host_a
        .query_statuses(
            &VerifiedCaller::LegacyBasicAdmin,
            QueryStatusesCmd {
                params: json!({"limit": 50}),
            },
        )
        .await
        .expect("basic query_statuses");
    let basic_uris: Vec<&str> = basic_statuses["subjectStatuses"]
        .as_array()
        .expect("subjectStatuses")
        .iter()
        .filter_map(|s| s.pointer("/subject/uri").and_then(Value::as_str))
        .collect();
    assert!(
        !basic_uris.contains(&sub_a1.canonical_key().as_str())
            && !basic_uris.contains(&sub_a2.canonical_key().as_str()),
        "LegacyBasicAdmin must never see space rows even under AllForTenant: {basic_uris:?}"
    );
}

#[derive(Default)]
struct RecordingAppViewPush {
    record_calls: Mutex<Vec<(String, String, Option<String>)>>,
    script: Mutex<HashMap<String, VecDeque<Result<(), ModError>>>>,
}

impl RecordingAppViewPush {
    fn push_result(&self, uri: &str, res: Result<(), ModError>) {
        self.script
            .lock()
            .expect("lock")
            .entry(uri.to_owned())
            .or_default()
            .push_back(res);
    }
}

#[async_trait]
impl PdsPushClient for RecordingAppViewPush {
    async fn update_subject_status(
        &self,
        _did: &str,
        _takedown_ref: Option<&str>,
    ) -> Result<(), ModError> {
        Ok(())
    }

    async fn update_blob_status(
        &self,
        _did: &str,
        _cid: &str,
        _takedown_ref: Option<&str>,
    ) -> Result<(), ModError> {
        Ok(())
    }

    async fn update_record_status(
        &self,
        uri: &str,
        cid: &str,
        takedown_ref: Option<&str>,
    ) -> Result<(), ModError> {
        self.record_calls.lock().expect("lock").push((
            uri.to_owned(),
            cid.to_owned(),
            takedown_ref.map(ToOwned::to_owned),
        ));
        if let Some(res) = self
            .script
            .lock()
            .expect("lock")
            .get_mut(uri)
            .and_then(VecDeque::pop_front)
        {
            return res;
        }
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_space_record_takedown_appview_push_durable_outbox() {
    let pool = test_pool();
    migrate_once(&pool).await;
    let p = pid();
    let tenant_on = did(&format!("did:plc:avpushon{p:016}"));
    let tenant_off = did(&format!("did:plc:avpushoff{p:015}"));
    let mod_did = did("did:plc:avpushmod11111111111111");
    let author = format!("did:plc:avpushauth{p:014}");
    let space = space_ref(
        &format!("did:plc:avpushspc{p:015}"),
        "community.blacksky.space",
        "s1",
    );
    let (rec_subject, rec_raw) = space_record(&space, &author, "3k2yihcrp6f2c");
    let rec_uri = format!("{space}/{author}/app.example.post/3k2yihcrp6f2c");
    let rec_cid = "bafyreicanarycid";

    let start: DateTime<Utc> = Utc
        .with_ymd_and_hms(2099, 2, 1, 0, 0, 0)
        .single()
        .expect("time");
    let clock = Arc::new(FakeClock::new(start));

    let delegated = Arc::new(FakeDelegated {
        down: AtomicBool::new(false),
        scope: SpaceReadFilter::AllForTenant,
    });
    let authz = Arc::new(CompositeAuthorizer::new(
        Arc::new(OzoneMemberAuthorizer::with_members([(
            mod_did.clone(),
            MemberRecord {
                role: ROLE_ADMIN.to_owned(),
                disabled: false,
            },
        )])),
        Some(delegated),
        PeerModPolicy::default(),
    ));
    let ozone = Arc::new(OzonePgStore::new(pool.clone()));

    let mut cfg_on = tenant(&tenant_on);
    cfg_on.appview_push_events = true;
    cfg_on.appview_url = Some("https://appview.example.test".to_owned());
    cfg_on.appview_did = Some("did:web:appview.example.test".to_owned());

    let host_on = OzoneHost::new(
        cfg_on,
        authz.clone(),
        clock.clone(),
        ModerationStorage::Postgres {
            ozone: ozone.clone(),
        },
    );
    let host_off = OzoneHost::new(
        tenant(&tenant_off),
        authz,
        clock.clone(),
        ModerationStorage::Postgres { ozone },
    );
    let caller = app(&mod_did);

    // 1. Space record takedown with appview_push_events=true enqueues BOTH put and appview_takedown.
    host_on
        .emit_event(
            &caller,
            EmitEventCmd::new(
                json!({"$type": EVT_TAKEDOWN}),
                rec_subject.clone(),
                rec_raw.clone(),
                mod_did.clone(),
                Vec::new(),
                None,
                None,
            )
            .expect("cmd"),
        )
        .await
        .expect("emit takedown");

    let rows = outbox_rows(&pool, tenant_on.as_str()).await;
    assert_eq!(
        rows.len(),
        2,
        "expected put + appview_takedown, got {rows:?}"
    );
    assert_eq!(rows[0].2, OUTBOX_OP_PUT);
    assert_eq!(rows[1].2, OUTBOX_OP_APPVIEW_TAKEDOWN);
    let appview_td_id = rows[1].0;

    // space_label_record must only track the !takedown label (never polluted by appview_* ops).
    let pg = pool.get().await.expect("pg");
    let label_count: i64 = pg
        .query_one(
            "SELECT COUNT(*) FROM rsky_mod.space_label_record WHERE tenant_did = $1",
            &[&tenant_on.as_str()],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(label_count, 1);

    // 2. Owner blocks modDid (SpaceForbidden on putRecord): put settles revoked_by_space,
    //    head-of-line queue immediately advances to appview_takedown and delivers to AppView!
    let rk = deterministic_label_rkey(
        &space.to_string(),
        &rec_subject.canonical_key(),
        TAKEDOWN_LABEL_VAL,
    );
    let labeler = Arc::new(ScriptedLabeler::default());
    labeler.push("put", &rk, &[Outcome::SpaceForbidden]);
    let appview_push = Arc::new(RecordingAppViewPush::default());

    let worker = SpaceLabelOutboxWorker::new(
        pool.clone(),
        labeler.clone(),
        clock.clone() as Arc<dyn Clock>,
        Arc::new(Notify::new()),
        OutboxWorkerConfig {
            tenant_dids: Some(vec![tenant_on.to_string()]),
            ..Default::default()
        },
    )
    .with_appview_push(appview_push.clone());

    // 2. Owner blocks modDid (SpaceForbidden on putRecord): PDS lane and AppView lane are
    //    independent heads-of-line, so a single drain settles put as revoked_by_space AND
    //    immediately delivers appview_takedown to AppView!
    assert_eq!(worker.drain_once().await.expect("drain 1"), 2);
    let rows = outbox_rows(&pool, tenant_on.as_str()).await;
    assert_eq!(rows[0].3, "revoked_by_space");
    assert_eq!(rows[1].3, "delivered");
    assert_eq!(worker.drain_once().await.expect("drain 2"), 0);

    {
        let calls = appview_push.record_calls.lock().expect("lock");
        assert_eq!(
            *calls,
            vec![(
                rec_uri.clone(),
                rec_cid.to_owned(),
                Some(format!("BSKY-TAKEDOWN-{appview_td_id}")),
            )]
        );
    }

    // 3. Space record reverseTakedown enqueues delete + appview_reverse_takedown and delivers applied=false.
    host_on
        .emit_event(
            &caller,
            EmitEventCmd::new(
                json!({"$type": EVT_REVERSE_TAKEDOWN}),
                rec_subject.clone(),
                rec_raw.clone(),
                mod_did.clone(),
                Vec::new(),
                None,
                None,
            )
            .expect("cmd"),
        )
        .await
        .expect("emit reverse takedown");

    let rows = outbox_rows(&pool, tenant_on.as_str()).await;
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[2].2, OUTBOX_OP_DELETE);
    assert_eq!(rows[3].2, OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN);

    assert_eq!(worker.drain_once().await.expect("drain 3"), 2);
    assert_eq!(worker.drain_once().await.expect("drain 4"), 0);

    let rows = outbox_rows(&pool, tenant_on.as_str()).await;
    assert_eq!(rows[2].3, "delivered");
    assert_eq!(rows[3].3, "delivered");
    {
        let calls = appview_push.record_calls.lock().expect("lock");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1], (rec_uri, rec_cid.to_owned(), None));
    }

    // Whole-space takedown with appview_push_events=true must NOT enqueue appview_takedown.
    let whole_space_sub = ModSubject::Space(space.clone());
    host_on
        .emit_event(
            &caller,
            EmitEventCmd::new(
                json!({"$type": EVT_TAKEDOWN}),
                whole_space_sub.clone(),
                json!({"$type": "com.atproto.repo.strongRef", "uri": space.to_string()}),
                mod_did.clone(),
                Vec::new(),
                None,
                None,
            )
            .expect("cmd"),
        )
        .await
        .expect("emit whole space takedown");
    let rows = outbox_rows(&pool, tenant_on.as_str()).await;
    let whole_space_ops: Vec<&str> = rows
        .iter()
        .filter(|r| r.1 == whole_space_sub.canonical_key())
        .map(|r| r.2.as_str())
        .collect();
    assert_eq!(whole_space_ops, vec![OUTBOX_OP_PUT]);

    // 4. With OZONE_APPVIEW_PUSH_EVENTS=false (default), NO appview_* outbox row is enqueued.
    host_off
        .emit_event(
            &caller,
            EmitEventCmd::new(
                json!({"$type": EVT_TAKEDOWN}),
                rec_subject,
                rec_raw,
                mod_did,
                Vec::new(),
                None,
                None,
            )
            .expect("cmd"),
        )
        .await
        .expect("emit takedown off");
    let rows_off = outbox_rows(&pool, tenant_off.as_str()).await;
    assert_eq!(rows_off.len(), 1);
    assert_eq!(rows_off[0].2, OUTBOX_OP_PUT);
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_space_outbox_lane_isolation_and_deterministic_4xx_and_unconfigured_appview() {
    let pool = test_pool();
    migrate_once(&pool).await;
    let p = pid();
    let tenant_did = did(&format!("did:plc:avlane{p:018}"));
    let tenant_unwired = did(&format!("did:plc:avunw{p:019}"));
    let mod_did = did("did:plc:avlanemod11111111111111");
    let author = format!("did:plc:avlaneauth{p:014}");
    let space = space_ref(
        &format!("did:plc:avlanespc{p:015}"),
        "community.blacksky.space",
        "s2",
    );
    let (rec_transient_pds, raw_transient_pds) = space_record(&space, &author, "3k2yihcrp6f2d");
    let uri_transient_pds = format!("{space}/{author}/app.example.post/3k2yihcrp6f2d");
    let (rec_400_av, raw_400_av) = space_record(&space, &author, "3k2yihcrp6f2e");
    let uri_400_av = format!("{space}/{author}/app.example.post/3k2yihcrp6f2e");
    let (rec_unwired, raw_unwired) = space_record(&space, &author, "3k2yihcrp6f2f");

    let start: DateTime<Utc> = Utc
        .with_ymd_and_hms(2099, 3, 1, 0, 0, 0)
        .single()
        .expect("time");
    let clock = Arc::new(FakeClock::new(start));
    let delegated = Arc::new(FakeDelegated {
        down: AtomicBool::new(false),
        scope: SpaceReadFilter::AllForTenant,
    });
    let authz = Arc::new(CompositeAuthorizer::new(
        Arc::new(OzoneMemberAuthorizer::with_members([(
            mod_did.clone(),
            MemberRecord {
                role: ROLE_ADMIN.to_owned(),
                disabled: false,
            },
        )])),
        Some(delegated),
        PeerModPolicy::default(),
    ));
    let ozone = Arc::new(OzonePgStore::new(pool.clone()));

    let mut cfg = tenant(&tenant_did);
    cfg.appview_push_events = true;
    cfg.appview_url = Some("https://appview.example.test".to_owned());
    cfg.appview_did = Some("did:web:appview.example.test".to_owned());
    let host = OzoneHost::new(
        cfg,
        authz.clone(),
        clock.clone(),
        ModerationStorage::Postgres {
            ozone: ozone.clone(),
        },
    );

    let mut cfg_unwired = tenant(&tenant_unwired);
    cfg_unwired.appview_push_events = true;
    cfg_unwired.appview_url = Some("https://appview.example.test".to_owned());
    cfg_unwired.appview_did = Some("did:web:appview.example.test".to_owned());
    let host_unwired = OzoneHost::new(
        cfg_unwired,
        authz,
        clock.clone(),
        ModerationStorage::Postgres { ozone },
    );
    let caller = app(&mod_did);

    // 1. PDS Transient failure does NOT head-of-line block AppView takedown on the same subject.
    host.emit_event(
        &caller,
        EmitEventCmd::new(
            json!({"$type": EVT_TAKEDOWN}),
            rec_transient_pds.clone(),
            raw_transient_pds.clone(),
            mod_did.clone(),
            Vec::new(),
            None,
            None,
        )
        .expect("cmd"),
    )
    .await
    .expect("emit transient takedown");

    // 2. Deterministic 400 from AppView settles immediately as failed_permanent (1 attempt)
    //    and never blocks subsequent PDS delete or AppView reversal.
    host.emit_event(
        &caller,
        EmitEventCmd::new(
            json!({"$type": EVT_TAKEDOWN}),
            rec_400_av.clone(),
            raw_400_av.clone(),
            mod_did.clone(),
            Vec::new(),
            None,
            None,
        )
        .expect("cmd"),
    )
    .await
    .expect("emit 400 takedown");

    let rk_transient = deterministic_label_rkey(
        &space.to_string(),
        &rec_transient_pds.canonical_key(),
        TAKEDOWN_LABEL_VAL,
    );
    let labeler = Arc::new(ScriptedLabeler::default());
    labeler.push("put", &rk_transient, &[Outcome::Transient]);

    let appview_push = Arc::new(RecordingAppViewPush::default());
    let deterministic_400 = classify_push_response(
        400,
        &json!({
            "error": "InvalidRequest",
            "message": "Not a record in an audience space",
        }),
    );
    assert!(matches!(
        deterministic_400,
        Err(ModError::InvalidRequest(_))
    ));
    appview_push.push_result(&uri_400_av, deterministic_400);

    let worker = SpaceLabelOutboxWorker::new(
        pool.clone(),
        labeler.clone(),
        clock.clone() as Arc<dyn Clock>,
        Arc::new(Notify::new()),
        OutboxWorkerConfig {
            tenant_dids: Some(vec![tenant_did.to_string()]),
            ..Default::default()
        },
    )
    .with_appview_push(appview_push.clone());

    assert_eq!(worker.drain_once().await.expect("drain 1"), 4);
    let rows = outbox_rows(&pool, tenant_did.as_str()).await;
    let find = |rows: &[(i64, String, String, String, i32)], key: &str, op: &str| {
        rows.iter()
            .find(|r| r.1 == key && r.2 == op)
            .map(|r| (r.3.clone(), r.4))
            .expect("row")
    };
    let kt = rec_transient_pds.canonical_key();
    let k400 = rec_400_av.canonical_key();
    assert_eq!(
        find(&rows, &kt, OUTBOX_OP_PUT),
        ("pending".to_owned(), 1),
        "PDS put must stay pending for retry"
    );
    assert_eq!(
        find(&rows, &kt, OUTBOX_OP_APPVIEW_TAKEDOWN),
        ("delivered".to_owned(), 1),
        "AppView takedown must deliver immediately despite PDS Transient failure"
    );
    assert_eq!(
        find(&rows, &k400, OUTBOX_OP_PUT),
        ("delivered".to_owned(), 1)
    );
    assert_eq!(
        find(&rows, &k400, OUTBOX_OP_APPVIEW_TAKEDOWN),
        ("failed_permanent".to_owned(), 1),
        "deterministic 400 must settle failed_permanent in 1 attempt, not retry 20x"
    );

    // Reverse the 400 subject: both PDS delete and AppView reverse must deliver cleanly.
    host.emit_event(
        &caller,
        EmitEventCmd::new(
            json!({"$type": EVT_REVERSE_TAKEDOWN}),
            rec_400_av.clone(),
            raw_400_av.clone(),
            mod_did.clone(),
            Vec::new(),
            None,
            None,
        )
        .expect("cmd"),
    )
    .await
    .expect("emit reverse");
    assert_eq!(worker.drain_once().await.expect("drain 2"), 2);
    let rows = outbox_rows(&pool, tenant_did.as_str()).await;
    assert_eq!(
        find(&rows, &k400, OUTBOX_OP_DELETE),
        ("delivered".to_owned(), 1)
    );
    assert_eq!(
        find(&rows, &k400, OUTBOX_OP_APPVIEW_REVERSE_TAKEDOWN),
        ("delivered".to_owned(), 1)
    );

    // Confirm transient PDS put did not block AppView delivery for uri_transient_pds.
    let calls = appview_push.record_calls.lock().expect("lock").clone();
    assert!(
        calls
            .iter()
            .any(|(u, _, td_ref)| u == &uri_transient_pds && td_ref.is_some()),
        "expected AppView takedown call for {uri_transient_pds}, got {calls:?}"
    );

    // 3. Unconfigured appview_push=None fails fast and loudly (failed_permanent, 1 attempt).
    host_unwired
        .emit_event(
            &caller,
            EmitEventCmd::new(
                json!({"$type": EVT_TAKEDOWN}),
                rec_unwired.clone(),
                raw_unwired,
                mod_did,
                Vec::new(),
                None,
                None,
            )
            .expect("cmd"),
        )
        .await
        .expect("emit unwired");
    let worker_unwired = SpaceLabelOutboxWorker::new(
        pool.clone(),
        labeler,
        clock as Arc<dyn Clock>,
        Arc::new(Notify::new()),
        OutboxWorkerConfig {
            tenant_dids: Some(vec![tenant_unwired.to_string()]),
            ..Default::default()
        },
    );
    assert_eq!(worker_unwired.drain_once().await.expect("drain unwired"), 2);
    let rows_unwired = outbox_rows(&pool, tenant_unwired.as_str()).await;
    assert_eq!(
        find(&rows_unwired, &rec_unwired.canonical_key(), OUTBOX_OP_PUT),
        ("delivered".to_owned(), 1)
    );
    assert_eq!(
        find(
            &rows_unwired,
            &rec_unwired.canonical_key(),
            OUTBOX_OP_APPVIEW_TAKEDOWN
        ),
        ("failed_permanent".to_owned(), 1),
        "unconfigured appview_push must settle failed_permanent in 1 attempt"
    );
}

#[tokio::test]
#[ignore = "requires-postgres"]
async fn pg_space_repeat_appeal_returns_already_appealed_until_resolved() {
    struct AllowAllReporters;

    #[async_trait]
    impl ReporterAccessChecker for AllowAllReporters {
        async fn can_report(
            &self,
            _: &Did,
            _: &ModSubject,
            _: bool,
        ) -> Result<ReporterStanding, ModError> {
            Ok(ReporterStanding::Verified)
        }
    }

    let pool = test_pool();
    migrate_once(&pool).await;
    let p = pid();
    let tenant_did = did(&format!("did:plc:spcappl{p:017}"));
    let mod_did = did("did:plc:spcapplmod1111111111111");
    let author_did = did(&format!("did:plc:spcapplau{p:015}"));
    let space = space_ref(
        &format!("did:plc:spcapplsp{p:015}"),
        "community.blacksky.space",
        "s1",
    );
    let (rec_subject, rec_raw) = space_record(&space, author_did.as_str(), "3k2yihcrp6f2z");

    let start: DateTime<Utc> = Utc
        .with_ymd_and_hms(2099, 4, 1, 0, 0, 0)
        .single()
        .expect("time");
    let clock = Arc::new(FakeClock::new(start));
    let delegated = Arc::new(FakeDelegated {
        down: AtomicBool::new(false),
        scope: SpaceReadFilter::AllForTenant,
    });
    let authz = Arc::new(CompositeAuthorizer::new(
        Arc::new(OzoneMemberAuthorizer::with_members([(
            mod_did.clone(),
            MemberRecord {
                role: ROLE_ADMIN.to_owned(),
                disabled: false,
            },
        )])),
        Some(delegated),
        PeerModPolicy::default(),
    ));
    let ozone = Arc::new(OzonePgStore::new(pool.clone()));
    let gate = Arc::new(SpaceReportGate::new(Arc::new(AllowAllReporters), None));
    let host = OzoneHost::new(
        tenant(&tenant_did),
        authz,
        clock,
        ModerationStorage::Postgres { ozone },
    )
    .with_space_report_gate(gate);

    let author_caller = VerifiedCaller::ServiceAuth {
        did: author_did.clone(),
        lxm: Nsid::parse("com.atproto.moderation.createReport").expect("nsid"),
    };
    let appeal_cmd = || {
        CreateReportCmd::new(
            "com.atproto.moderation.defs#reasonAppeal".to_owned(),
            Some("please reconsider".to_owned()),
            rec_subject.clone(),
            rec_raw.clone(),
        )
        .expect("appeal cmd")
    };

    // 1. Appeal #1 succeeds.
    host.create_report(&author_caller, appeal_cmd())
        .await
        .expect("appeal 1 must succeed");

    // 2. Repeat appeal #2 while pending returns 403 AlreadyAppealed.
    let err = host
        .create_report(&author_caller, appeal_cmd())
        .await
        .expect_err("repeat appeal must fail");
    assert_eq!(
        err,
        ModError::ForbiddenCoded {
            code: "AlreadyAppealed",
            msg: "Awaiting decision on previous appeal".to_owned(),
        }
    );
    assert_eq!(err.http_status_code(), 403);
    assert_eq!(err.xrpc_error_name(), "AlreadyAppealed");

    // 3. Moderator resolves appeal.
    let mod_caller = app(&mod_did);
    host.emit_event(
        &mod_caller,
        EmitEventCmd::new(
            json!({"$type": EVT_RESOLVE_APPEAL}),
            rec_subject.clone(),
            rec_raw.clone(),
            mod_did,
            Vec::new(),
            None,
            None,
        )
        .expect("resolve cmd"),
    )
    .await
    .expect("resolve appeal must succeed");

    // 4. Appeal #3 succeeds after resolution.
    host.create_report(&author_caller, appeal_cmd())
        .await
        .expect("appeal 3 after resolution must succeed");
}
