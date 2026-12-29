# `rsky-moderation`

An embeddable Rust moderation and labeling engine for AT Protocol, with native **ATProto 0016 permissioned spaces** support, **peer / delegated moderation**, and **drop-in compatibility with Ozone `0.10.9`**.

`rsky-moderation` ships in two forms:

- **Embeddable library** (`rsky-moderation` + pure `rsky-moderation-core`) — plug in custom authorization (e.g. external ReBAC or group-membership policies), delegated operator UIs, peer moderators, and permissioned-space runtimes (`SpacesRuntime`, `CompositeAuthorizer`, `apply_space_plan`).
- **Standalone server binary** (`rsky-ozone`, built with `--features cli`) — runs directly on an existing Ozone `0.10.9` PostgreSQL database with `OzoneMemberAuthorizer` for public moderation and labeling. Permissioned-space runtime wiring is library-embedded.

---

## How We Think About Moderation

`rsky-moderation` is built around the principles that guide how Blacksky designs moderation tools:

- **Moderation is community care, and tools should protect moderators too.** Moderation isn't about extracting maximum throughput from moderators — it's care work that has to be sustainable for the people doing it. While `rsky-moderation` is a backend engine rather than a UI, it is built to power care-oriented, trauma-informed operator interfaces (separating community and public context, supporting queue routing, and embedding cleanly behind delegated UIs) rather than locking teams into a single interface.
- **Distributed decision-making and relationship-based control.** Flat global roles rarely capture how real communities operate — who someone is in relation to a community, feed, or space shapes both what permissions they should hold and how moderation decisions are made. Authorization is kept behind pluggable traits (`ModerationAuthorizer`, `CompositeAuthorizer`) so hosts can enforce relationship-based access control (ReBAC) and community-defined governance rather than a single hardcoded role table.
- **Peer and delegated moderation by explicit consent.** Moderation is necessary and heavy work, especially for young and growing communities. Communities should be able to invite outside or peer moderation services into their workflow with scoped, bounded permissions — where composing authorizers always intersects permissions rather than widening them, attribution stays clear, and community stewards can override decisions or revoke access.
- **Private spaces stay private.** Public labelers cannot see inside private spaces, and publishing public labels on private content would expose who is in a community and what they are saying. Space moderation keeps reports, record snapshots, media previews, and `com.atproto.label.record` writes strictly isolated from public tables and firehoses, while still supporting real `!takedown` actions when a community needs content removed rather than merely hidden.
- **Lazy trust and clean exit paths.** Communities shouldn't have to self-host every piece of infrastructure on day one, nor feel trapped if they outgrow a host later. Staying compatible with open ATProto primitives (ATProto 0016 spaces and drop-in Ozone `0.10.9` schemas with zero DDL changes to `public.*`) keeps adoption incremental and exit reversible.

---

## Core Capabilities

### 1. Permissioned Spaces Moderation (ATProto 0016)
Upstream Ozone only models public repositories and public label streams. `rsky-moderation` adds end-to-end moderation for private / permissioned spaces without leaking private metadata onto public surfaces:

- **Strict schema and firehose isolation:** Space moderation state lives in a dedicated `rsky_mod` PostgreSQL schema with negative event/status ID sequences and zero foreign keys onto `public.*`. Space actions never write to `public.label` and never touch the `com.atproto.label.subscribeLabels` sequencer.
- **Unified moderator queue:** `queryStatuses` and `queryEvents` merge public and authorized space items with 2-way keyset pagination (`asc` / `desc`) and shared filter semantics (`reviewState`, `tags`/`excludeTags`, `collections`, `appealed`, `takendown`, `muted`, `comment`, `types`, `reportTypes`, `createdBy`, `lastReviewedBy`, time bounds).
- **Safe reporting and snapshotting (`SpaceReportGate`):** Incoming space reports pass through per-reporter sliding-window rate limits (`429 RateLimitExceeded`), tiered standing verification (`ReporterAccessChecker` for policy/membership lookup, or a rate-limited CID-capability check verifying `hydrated_record.cid == strongRef.cid`), and record snapshotting via `com.atproto.space.getRecord` so moderators can review reported posts even if the author deletes them.
- **Authenticated media previews (`GET /xrpc/community.blacksky.moderation.getSpaceBlob`):** Streams blobs on demand for reported space records after checking caller authorization (`ModCommand` with explicit `lxm`, rejecting legacy Basic admin), verifying the requested CID appears in the reported record's `snapshot_json` (preventing arbitrary space-blob browsing), enforcing a streaming 10 MiB cap, and verifying the raw-CID (`0x55`) SHA-256 digest before returning bytes with `Cache-Control: private, no-store`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'`.
- **Streamed video previews (`GET /xrpc/community.blacksky.moderation.getSpaceVideo`):** Returns `{ playlist, thumbnail }` https links for a reported video whose host serves it as a stream rather than a blob. Same authorization and snapshot CID binding as `getSpaceBlob`; hosts that do not implement `LabelerXrpcClient::space_get_video` answer `404`.
- **Durable label delivery (`SpaceLabelOutboxWorker`):** Space labels and `!takedown` actions (including optional `exp` from `durationInHours`) are written back to the space repository as `com.atproto.label.record` records via a head-of-line FIFO PostgreSQL outbox with lease reclaim, CAS settlement, and idempotent retries.

### 2. Peer Moderation, Delegated UIs & Pluggable Extension Seams
Rather than hardcoding one deployment's auth or OAuth stack, host-specific concerns sit behind narrow traits so multi-tenant hosts and group hosts (such as `rsky-group-host`) can embed the engine without re-implementing moderation state machines:

- **`ModerationAuthorizer` & `CompositeAuthorizer`:** Controls both command authorization (`authorize_command`) and read visibility (`read_scope` returning `SpaceReadFilter::{None, AllForTenant, Allow { .. }}`). `CompositeAuthorizer` combines multiple authorizers by **intersecting** grants (`GrantSpec::intersect`) and read scopes—never widening them.
- **Delegated service callers (`DelegatedServiceKind`):** Supports both **`ModeratorApp`** (a trusted downstream operator UI passing an acting moderator DID) and **`PeerModerator`** (peer moderation services allowed to emit scoped moderation events/labels under policy bounds), alongside standard ATProto **`ServiceAuth`** JWTs and legacy HTTP Basic admin credentials (which are hard-blocked from space operations).
- **`LabelerXrpcClient` & `ReporterAccessChecker`:** Decouple space credential/record/blob RPCs and reporter standing checks from any specific OAuth backend, BFF, or membership database.
- **Transactional embedding seam (`store::space_pg::apply_space_plan(&Transaction, &SpaceWritePlan)`):** Allows an embedded host (like a group host) to commit space moderation state atomically inside the same PostgreSQL transaction as its own space repository writes.
- **`EmailSender` & `Clock`:** Injectable email transport for `modEventEmail` and deterministic wall-clock abstraction for testing and replay.

### 3. Drop-In Ozone `0.10.9` Engine & Daemons
- **Zero-ETL, reversible cutover:** Operates directly on an existing Ozone `0.10.9` `public.*` PostgreSQL schema with zero DDL modifications to `public.*`, verified at boot via a read-only schema fingerprint check and a fail-closed guard on pending `scheduled_action` rows.
- **Label firehose (`sequencer`):** Dedicated PostgreSQL `LISTEN`/`NOTIFY` fan-out serving DAG-CBOR `com.atproto.label.subscribeLabels` with backfill-to-live handoff, catch-up backfill fallback on bursts, and graceful `SIGTERM` drain.
- **Leader-locked background daemons (`daemons`):** Advisory-locked `EventPusher` (with per-target `429` isolation and `repo_push_event` / `blob_push_event` delivery), `EventReverser` (transactional expiry re-check + timed blob reversals), `StrikeExpiry`, `MaterializedViewRefresher`, and `QueueRouter`.

---

## Why It Is Built This Way

### Two-Crate Split: Pure Core (`rsky-moderation-core`) vs. Runtime (`rsky-moderation`)
```text
rsky-moderation-core/         # Pure domain crate (zero I/O, tokio, SQL, HTTP, or wall-clock)
├── src/ozone_sm.rs           # Pure Ozone 0.10.9 event -> status / label / push transition machine
├── src/space_sm.rs           # Pure ATProto 0016 space SM, deterministic label rkey, 2-way merge
├── src/subject.rs            # Validated Did, Nsid, RecordKey, AtUri, ModSubject + write validation
├── src/command.rs            # Typed ModCommand, OzoneEventType, AuxOp
├── src/auth.rs               # VerifiedCaller, ActionKind::EmitEvent(OzoneEventType), GrantSpec
├── src/views.rs              # Typed Ozone 0.10.9 wire view DTOs
├── src/cursor.rs             # Canonical ISO-ms keyset cursor codecs & ASC/DESC comparators
└── src/filters.rs            # Shared merged-queue filter classification

rsky-moderation/              # Embeddable runtime + thin [[bin]] rsky-ozone (feature = "cli")
├── src/host/                 # OzoneHost single execute<C: ModCommand> choke point + handlers
├── src/authz/                # Private Authorized<C> & ReadScope tokens, OzoneMemberAuthorizer, CompositeAuthorizer
├── src/store/                # OzonePgStore, PgSpaceModStore, pg_tls, apply_space_plan(&tx)
├── src/sequencer/            # PG LISTEN -> bounded WS subscribeLabels fan-out
├── src/daemons/              # Advisory-locked background daemons
├── src/space_remote/         # SpaceReportGate, RemoteAtprotoSpaceAdapter, SpaceLabelOutboxWorker
├── src/http/                 # TypedRouter (single route registration point), auth extractors, DID resolver
└── src/bin/rsky-ozone.rs     # Thin standalone CLI composition root
```

Keeping `rsky-moderation-core` completely free of I/O, async runtimes, databases, HTTP, and system clocks makes every state transition deterministic, trivially unit-testable, and safe to share with `rsky-group-host` without dragging in a Postgres/Axum stack. Shared transition helpers and `cross_machine_parity_with_ozone_sm` keep public and space moderation semantics aligned over time.

### Unbypassable Authorization & Typed Capabilities
- **Private capability tokens (`Authorized<C>` and `ReadScope`):** Handler functions do not accept raw callers or unverified queries. `OzoneHost` routes every mutation through a single `execute<C: ModCommand>` choke point that mints an `Authorized<C>` token from `ModerationAuthorizer`, and every space read in `store/space_pg.rs` requires a `ReadScope` token minted by `read_scope()`.
- **Type-level fail-closed RBAC:** `ActionKind::EmitEvent(OzoneEventType)` carries the parsed event enum directly rather than an optional string, making `$type`-less fail-open bugs unrepresentable across all current and future `ModerationAuthorizer` implementations.
- **Anti-oracle space reads:** Every `space_pg.rs` query pushes `SpaceReadFilter` into the SQL `WHERE` clause before `ORDER BY` / `LIMIT` (and returns early without running SQL if the filter grants nothing), preventing existence leaks across unauthorized spaces.

### Transaction, Concurrency & Read-Path Hygiene
- **Never hold a DB connection across network I/O:** `commit_space_transition` takes a synchronous plan-builder closure (record hydration happens before the transaction opens), and `SpaceLabelOutboxWorker` claims a row, drops the connection, performs the HTTP write, then re-acquires a connection to CAS-settle.
- **Lock-then-check-then-write:** Public event transactions (`try_event_tx`) acquire advisory locks, load the status row `FOR UPDATE`, evaluate any transactional precondition (e.g. `EventReverser` verifying a suspension wasn't escalated to permanent mid-batch), and only then insert the event row—with bounded SQLSTATE `40P01` deadlock retry.
- **Versioned, locked `rsky_mod` migrations:** `run_space_migrations` executes versioned SQL files (`0001_init.sql`, `0002_space_status_parity.sql`) inside a single transaction holding `pg_advisory_xact_lock`, preventing concurrent startup or parallel test deadlocks.
- **Strictly read-only anonymous label endpoints:** `queryLabels` and `subscribeLabels` backfill never mutate `public.label`; any unsigned or rotated own-`src` row is signed in memory on read, avoiding write amplification from unauthenticated callers.

---

## Architectural Invariants for Contributors

Many of the architectural rules above are enforced mechanically by `clippy.toml`, `deny.toml`, and `./rsky-moderation/scripts/verify-fast.sh`. Keep these in mind when modifying either crate:

1. **Keep `rsky-moderation-core` pure:** Do not add `tokio`, `tokio-postgres`, `rusqlite`, `axum`, `reqwest`, `rsky-crypto`, `rsky-oauth`, `rsky-space`, `rsky-identity`, or wall-clock calls to `rsky-moderation-core`. Checked by the L2 `cargo tree` gate and `clippy.toml`.
2. **Never modify `public.*` schema:** All new tables or columns belong in a new versioned migration under `rsky-moderation/schema/rsky_mod/` (never alter `schema/ozone-0.10.9.sql`, which is the pinned reference schema for boot fingerprinting and tests).
3. **Register every HTTP route through `TypedRouter`:** Every endpoint in `src/http/routes_core.rs` must declare an explicit auth class (`Public`, `ServiceAuth`, or `ModCommand`) and `lxm` binding. CORS applies only to `/xrpc/*` routes. Update `tests/route_allowlist.rs` and `tests/authz_matrix.rs` whenever adding a route.
4. **Never route space data into public label paths:** Space handlers and stores must never write to `public.label` or notify the `subscribeLabels` sequencer. Every read function in `store/space_pg.rs` must take a `ReadScope` parameter (enforced by static check in `verify-fast.sh`).
5. **Keep authz out of `host/`:** Direct `public.member` SQL queries in `src/host/` are forbidden (enforced by `verify-fast.sh`)—route role and policy checks through `ModerationAuthorizer`.
6. **Keep config parsing in `config.rs`:** `std::env::var` is banned outside `src/config.rs` via `clippy.toml`. Keep `pg_tls.rs` pure and derive takedown push targets through `TenantConfig::resolve_takedown_push_targets` so enqueueing and `EventPusher` never drift.
7. **Use workspace protocol crates, not ad-hoc string parsing:** `verify-fast.sh` rejects raw `.well-known/did.json`, `starts_with("at://")`, etc. in non-test `src/`—use `rsky-identity`, `rsky-syntax`, `rsky-common`, and `rsky-moderation-core::subject`.
8. **No `#[allow(...)]` or `cfg!(test)` runtime branching in `src/`:** Both are blocked by `verify-fast.sh`; fix clippy warnings at the root and inject seams via traits (`Clock`, `LabelerXrpcClient`, `EmailSender`).
9. **Keep `rsky-moderation` embedder-agnostic:** Deployment-specific OAuth clients, BFF URLs, or external ReBAC engines belong in the host embedding this crate, not in `rsky-moderation`.

---

## Features & Build Modes

- `postgres` — PostgreSQL stores (`ozone_pg` and `space_pg`) and TLS support (`pg_tls`).
- `http` — Axum HTTP/WebSocket router, `/xrpc/*` CORS middleware, and caller authentication extractors.
- `cli` — enables `postgres` + `http` and builds the standalone `rsky-ozone` binary.

---

## Environment Variables

### Runtime Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `OZONE_DB_POSTGRES_URL` | Yes* | — | PostgreSQL connection URL (falls back to `DATABASE_URL`). |
| `DATABASE_URL` | Yes* | — | Fallback PostgreSQL connection URL if `OZONE_DB_POSTGRES_URL` is unset. |
| `OZONE_DB_SSL_MODE` | No | `disable` | PostgreSQL TLS mode. Precedence: `OZONE_DB_SSL_MODE > URL ?sslmode= > PGSSLMODE > disable` (case-insensitive URL param). |
| `PGSSLMODE` | No | — | Fallback PostgreSQL TLS mode when neither `OZONE_DB_SSL_MODE` nor a URL `sslmode=` query parameter is set. |
| `OZONE_DB_CA_CERT_PATH` | No | — | Path to CA certificate PEM for PostgreSQL TLS (falls back to `PGSSLROOTCERT`). Pins strictly to the provided CA PEM and excludes public WebPKI roots. |
| `OZONE_PORT` | No | `3000` | HTTP listen port (`u16`). |
| `OZONE_DID_PLC_URL` | No | `https://plc.directory` | PLC directory base URL for DID resolution. |
| `RSKY_MOD_SEQ_SUBSCRIBER_BUFFER` | No | `1024` | Per-subscriber buffer size for `subscribeLabels` (minimum `2`). |
| `RSKY_MOD_ALLOW_LOOPBACK_HTTP` | No | `false` | Allow loopback HTTP upstream URLs (local dev/testing). |
| `RSKY_MOD_ALLOW_PENDING_SCHEDULED_ACTIONS` | No | `false` | Set to `1`/`true` to bypass the fail-closed boot guard when pending `scheduled_action` rows exist (logs `ERROR`). |

### Tenant & Daemon Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `OZONE_SERVER_DID` | Yes | — | Labeler / moderation service DID. |
| `OZONE_PUBLIC_URL` | No | `http://localhost:3000` | Public base URL of the service. |
| `OZONE_APPVIEW_URL` | No | — | Upstream AppView base URL for proxied reads and (when opted in) takedown event pushing. |
| `OZONE_APPVIEW_DID` | No | — | Upstream AppView service DID. |
| `OZONE_APPVIEW_PUSH_EVENTS` | No | `false` | Opt-in flag enabling `appview_takedown` push events and AppView EventPusher delivery (matching upstream Ozone `0.10.9`). |
| `OZONE_PDS_URL` | No | — | Upstream PDS base URL for takedown/event pushing. |
| `OZONE_PDS_DID` | No | — | Upstream PDS service DID. |
| `OZONE_SIGNING_KEY_HEX` | Yes (`rsky-ozone`) | — | Hex-encoded private signing key for label signatures. Standalone `rsky-ozone` fails closed at startup if unset/empty. |
| `OZONE_ADMIN_PASSWORD` | No | — | Legacy HTTP Basic admin password (public moderation only). |
| `RSKY_MOD_ENABLE_DAEMONS` | No | `false` | Enable background daemons (event pusher, event reverser, strike expiry, materialized-view refresher, queue router). |
| `RSKY_MOD_EVENT_PUSHER_INTERVAL_MS` | No | `5000` | Event pusher polling interval in milliseconds. |
| `RSKY_MOD_EVENT_REVERSER_INTERVAL_MS` | No | `15000` | Event reverser polling interval in milliseconds. |
| `RSKY_MOD_STRIKE_EXPIRY_INTERVAL_MS` | No | `60000` | Strike expiry polling interval in milliseconds. |
| `RSKY_MOD_MV_REFRESHER_INTERVAL_MS` | No | `1800000` | Materialized-view refresher interval in milliseconds (30 minutes). |
| `RSKY_MOD_QUEUE_ROUTER_INTERVAL_MS` | No | `5000` | Queue router polling interval in milliseconds. |

### Library-Embedded Delegated Auth Tokens (Not Accepted by Standalone `rsky-ozone`)

`TenantConfig::from_env()` also reads the following tokens for library embedders wiring `CompositeAuthorizer` / `SpacesRuntime`. The standalone `rsky-ozone` binary uses `OzoneMemberAuthorizer` only and rejects delegated service tokens:

| Variable | Required | Default | Description |
|---|---|---|---|
| `RSKY_MOD_MODERATOR_APP_TOKEN` | No | — | Shared service token for a trusted downstream operator UI (library-embedded only). |
| `RSKY_MOD_PEER_MODERATOR_TOKEN` | No | — | Shared service token for peer moderator callers (library-embedded only). |

---

## Verification Scripts

All scripts run from the workspace root and target Rust `1.86`:

- **`./rsky-moderation/scripts/verify-fast.sh`** — Fast offline gate (no Docker): `cargo fmt --check`, 5-way `cargo clippy -D warnings` feature matrix (`rsky-moderation-core`, `--no-default-features`, `postgres`, `http`, `cli`), `cargo-deny` ban checks, L2 `rsky-moderation-core` dependency isolation check, mechanical static hygiene checks, and unit / `authz_matrix` / `route_allowlist` / `label_cbor_parity` tests.
- **`./rsky-moderation/scripts/verify-integration.sh`** — Starts an ephemeral `postgres:16` Docker container, loads `schema/ozone-0.10.9.sql` and `schema/rsky_mod/0001_init.sql` + `0002_space_status_parity.sql`, builds `rsky-space-host` and `rsky-pds`, and runs Postgres integration tests (`pg_tests`), space isolation tests (`spaces_isolation`), real PDS space wire E2E tests (`space_wire_e2e`), and merged-read filter parity matrix tests (`space_filter_matrix`).
- **`./rsky-moderation/scripts/verify-oracle.sh`** — Runs differential compatibility and round-trip suites (`ozone_ts_compat`, `ozone_ts_roundtrip`) against the pinned `@atproto/ozone@0.10.9` Docker image.

---

## Ozone `0.10.9` Compatibility Reference

> **Pinned target & upgrade roadmap:** `rsky-moderation` targets and is verified against `@atproto/ozone@0.10.9` (including the `public.*_stats` materialized views and `queue_router` table layout). Upgrading to newer upstream Ozone schema releases (post-`0.10.9` migrations, removal of `queue_router`, and newer event/chat fields) is deferred to a dedicated schema-upgrade release after cutover.

### Auth Classes & CORS

- **`Public`** — unauthenticated endpoints.
- **`ServiceAuth`** — AT Protocol service JWT (`Authorization: Bearer ...`) bound to the route's XRPC `lxm`.
- **`ModCommand`** — moderator endpoints accepting service JWTs, library-embedded delegated operator UI / peer moderator tokens, or legacy HTTP Basic admin credentials (restricted to public moderation; rejected for space operations).
- **CORS:** applied to `/xrpc/*` routes only (including `GET /xrpc/community.blacksky.moderation.getSpaceBlob`). Non-XRPC routes registered via `TypedRouter::mod_command_with_lxm` are excluded from CORS.

### Registered Routes (39)

| Namespace / Group | Method & Path | Auth Class | Notes |
|---|---|---|---|
| Health | `GET /xrpc/_health` | `Public` | Returns crate version |
| `com.atproto.label` | `GET /xrpc/com.atproto.label.queryLabels` | `Public` | Read-only (in-memory signing if needed) |
| `com.atproto.label` | `GET /xrpc/com.atproto.label.subscribeLabels` | `Public` | WebSocket label stream |
| `com.atproto.moderation` | `POST /xrpc/com.atproto.moderation.createReport` | `ServiceAuth` | Explicit `lxm: com.atproto.moderation.createReport` |
| `tools.ozone.moderation` | `POST /xrpc/tools.ozone.moderation.emitEvent` | `ModCommand` | Public + permissioned spaces |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.queryStatuses` | `ModCommand` | Merged public + space queue |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.queryEvents` | `ModCommand` | Merged public + space event log |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getEvent` | `ModCommand` | Public (positive ID) + space (negative ID) |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getRepo` | `ModCommand` | Stub hydration (see below) |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getRepos` | `ModCommand` | Stub hydration (see below) |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getRecord` | `ModCommand` | Public stub / space snapshot hydration |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getRecords` | `ModCommand` | Public stub / space snapshot hydration |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.searchRepos` | `ModCommand` | |
| `tools.ozone.server` | `GET /xrpc/tools.ozone.server.getConfig` | `ModCommand` | |
| `tools.ozone.team` | `GET /xrpc/tools.ozone.team.listMembers` | `ModCommand` | |
| `tools.ozone.team` | `POST /xrpc/tools.ozone.team.addMember` | `ModCommand` | |
| `tools.ozone.team` | `POST /xrpc/tools.ozone.team.updateMember` | `ModCommand` | |
| `tools.ozone.team` | `POST /xrpc/tools.ozone.team.deleteMember` | `ModCommand` | |
| `tools.ozone.safelink` | `POST /xrpc/tools.ozone.safelink.queryEvents` | `ModCommand` | |
| `tools.ozone.safelink` | `POST /xrpc/tools.ozone.safelink.queryRules` | `ModCommand` | |
| `tools.ozone.safelink` | `POST /xrpc/tools.ozone.safelink.addRule` | `ModCommand` | |
| `tools.ozone.safelink` | `POST /xrpc/tools.ozone.safelink.updateRule` | `ModCommand` | |
| `tools.ozone.safelink` | `POST /xrpc/tools.ozone.safelink.removeRule` | `ModCommand` | |
| `tools.ozone.inbox` | `GET /xrpc/tools.ozone.inbox.getUnreadCount` | `ModCommand` | |
| `tools.ozone.inbox` | `GET /xrpc/tools.ozone.inbox.listNotifications` | `ModCommand` | |
| `tools.ozone.inbox` | `POST /xrpc/tools.ozone.inbox.updateSeen` | `ModCommand` | |
| `tools.ozone.communication` | `GET /xrpc/tools.ozone.communication.listTemplates` | `ModCommand` | |
| `tools.ozone.communication` | `POST /xrpc/tools.ozone.communication.createTemplate` | `ModCommand` | |
| `tools.ozone.communication` | `POST /xrpc/tools.ozone.communication.updateTemplate` | `ModCommand` | |
| `tools.ozone.communication` | `POST /xrpc/tools.ozone.communication.deleteTemplate` | `ModCommand` | |
| `tools.ozone.verification` | `GET /xrpc/tools.ozone.verification.listVerifications` | `ModCommand` | |
| `tools.ozone.verification` | `POST /xrpc/tools.ozone.verification.grantVerifications` | `ModCommand` | Returns `400 InvalidRequest("Verifier not configured")` |
| `tools.ozone.verification` | `POST /xrpc/tools.ozone.verification.revokeVerifications` | `ModCommand` | Returns `400 InvalidRequest("Verifier not configured")` |
| `tools.ozone.setting` | `GET /xrpc/tools.ozone.setting.listOptions` | `ModCommand` | Read-only |
| `tools.ozone.set` | `GET /xrpc/tools.ozone.set.querySets` | `ModCommand` | Read-only |
| `app.bsky` (AppView proxy) | `GET /xrpc/app.bsky.actor.getProfiles` | `ModCommand` | Proxied to configured AppView |
| `app.bsky` (AppView proxy) | `GET /xrpc/app.bsky.feed.getAuthorFeed` | `ModCommand` | Proxied to configured AppView |
| `community.blacksky.moderation` | `GET /xrpc/community.blacksky.moderation.getSpaceBlob` | `ModCommand` | Explicit `lxm` on Bearer auth; no legacy Basic admin; CID-bound to reported snapshot |
| `community.blacksky.moderation` | `GET /xrpc/community.blacksky.moderation.getSpaceVideo` | `ModCommand` | Explicit `lxm` on Bearer auth; no legacy Basic admin; CID-bound to reported snapshot |

### Not-Yet-Implemented Ozone `0.10.9` Route Families

Unimplemented `/xrpc/*` paths return `501 MethodNotImplemented` (with `/xrpc/*` CORS headers); non-XRPC paths (such as `/.well-known/*` and `/robots.txt`) return `404` without CORS headers:

- **`tools.ozone.moderation.*` (remaining 7):** `getSubjects`, `getReporterStats`, `getAccountTimeline`, `getAccountPreferences`, `scheduleAction`, `listScheduledActions`, `cancelScheduledActions`.
- **`tools.ozone.report.*` (14):** `queryReports`, `getReport`, `getLatestReport`, `closeReports`, `assignModerator`, `unassignModerator`, `getAssignments`, `reassignQueue`, `createActivity`, `listActivities`, `queryActivities`, `getHistoricalStats`, `getLiveStats`, `refreshStats`.
- **`tools.ozone.queue.*` (8):** `listQueues`, `createQueue`, `updateQueue`, `deleteQueue`, `assignModerator`, `unassignModerator`, `getAssignments`, `routeReports`.
- **`tools.ozone.inbox.*` (remaining 8):** `getReport`, `listReports`, `getAccountStatus`, `getActionedSubject`, `listActionedSubjects`, `appealActionedSubject`, `getNotificationPreferences`, `putNotificationPreferences`.
- **`tools.ozone.set.*` (remaining 5):** 4 writes (`upsertSet`, `deleteSet`, `addValues`, `deleteValues`) and 1 `GET` read (`getValues`).
- **`tools.ozone.setting.*` writes (2):** `upsertOption`, `removeOptions`.
- **`tools.ozone.safelink.syncSource` (1).**
- **`chat.bsky.moderation.*` (5):** `getConvo`, `getConvos`, `getConvoMembers`, `getMessageContext`, `getActorMetadata`.
- **Misc (5):** `tools.ozone.server.getCapabilities`, `com.atproto.temp.fetchLabels`, `GET /.well-known/did.json`, `GET /.well-known/ozone-metadata.json` (returns `404` without CORS headers; stalls stock Ozone UI metadata discovery unless served externally or via a reverse proxy), `GET /robots.txt`.
- **Proxied AppView / upstream routes (20):** `app.bsky.actor.getProfile`, `app.bsky.actor.searchActorsTypeahead`, `app.bsky.feed.getPostThread`, `app.bsky.feed.getLikes`, `app.bsky.feed.getRepostedBy`, `app.bsky.feed.searchPosts`, `app.bsky.feed.getFeedGenerator`, `app.bsky.graph.*` (7 routes, including `getFollows`), `com.atproto.admin.searchAccounts`, `com.atproto.temp.revokeAccountCredentials`, `tools.ozone.hosting.getAccountHistory`, `tools.ozone.signature.*` (3 routes, including `findRelatedAccounts`).

### Known Behavioral Differences & Residuals

- **`tools.ozone.server.getConfig` `viewer.role`:** Populated for `LegacyBasicAdmin` (`tools.ozone.team.defs#roleAdmin`) and for `ServiceAuth` Ozone team members (looked up from `public.member`). Omitted for `DelegatedService` callers.
- **Authenticated RBAC denial status (`403` vs `401`):** Returns `403 Forbidden` for all authenticated role and policy denials (including `emitEvent`), whereas upstream Ozone `0.10.9` throws `401 AuthenticationRequired` on several `emitEvent` role checks.
- **Admin-only `app.bsky.feed.generator` takedowns/reversals:** Enforces admin-only feed-generator takedowns and reversals (`403 Forbidden` for non-admin moderators), fixing an upstream Ozone `0.10.9` bug where `subject.recordPath` lacked a leading `/`.
- **View hydration gaps (public subjects):** `queryStatuses` omits `subjectRepoHandle`, `accountStats`, `recordsStats`, and `hosting`; `queryEvents` omits `subjectHandle` and `creatorHandle`; `getEvent` returns `strongRef` rather than hydrated `recordView`; `team.listMembers` omits `profile`; `searchRepos` matches stored DIDs only; public `getRepo`/`getRecord` return a `200` stub (`labels` + `moderation.subjectStatus`) rather than `NotFound` when no upstream AppView hydration is present (while permissioned-space `getRecord`/`getRecords` hydrate `value`, `cid`, and `blobCids` from `snapshot_json`). Downstream operator UIs that hydrate public content directly from an AppView or PDS are unaffected.
- **No automatic post language tagging:** `lang:*` auto-tag events/tags are not generated.
- **Mixed public + space filters & sorts:** Comment keyword filters escape `\`, `%`, and `_` literally on both public and space queries for consistent merged-queue matching. Public-only filters and sorts exclude space rows when active: `minAccountSuspendCount > 0`, `minReportedRecordsCount > 0`, `minTakendownRecordsCount > 0`, `minPriorityScore >= 0`, `minStrikeCount >= 0`, `hosting*`, `ageAssuranceState`, and count/priority sort fields on `queryStatuses`; `withStrike`, `policies`, `modTool`, `batchId`, and `ageAssuranceState` on `queryEvents`.
- **Whole-space `SpaceRef` rendering vs. public `strongRef`:** Public `com.atproto.repo.strongRef` write inputs (`createReport`, `emitEvent`) require a DID authority and a non-empty valid `cid`. Whole-space moderation subjects (`at:space/<did>/<type>/<skey>`) render as `com.atproto.repo.strongRef` with `cid` intentionally omitted on the wire rather than a bare `repoRef`, avoiding collision with account moderation.
- **Permissioned-space `emitEvent` vocabulary (11 of 25 variants):** Space subjects handle `modEventReport`, `modEventEscalate`, `modEventAcknowledge`, `modEventComment`, `modEventTag`, `modEventMute`, `modEventUnmute`, `modEventResolveAppeal`, `modEventTakedown`, `modEventReverseTakedown`, and `modEventLabel`, failing closed with `400 InvalidRequest` for the remaining 14 public-only variants (`divert`, `email`, `muteReporter`, `unmuteReporter`, `priorityScore`, scheduled takedowns, age assurance, lifecycle events, and `revokeAccountCredentials`).
- **Read-only anonymous label reads:** `com.atproto.label.queryLabels` and `subscribeLabels` backfill never mutate `public.label`; unsigned or stale own-`src` rows are signed in memory on read.
- **Legacy Basic admin on space subjects:** Direct space operations return `403 Forbidden`. On `queryStatuses`, `subject=at:space/...` under `LegacyBasicAdmin` falls through to the public store (`400 InvalidRequest`); `queryEvents` returns an empty `200` list.
- **`createReport` and space report rate limiting:** Rejects admin Basic credentials, ignores `modTool`, and enforces `AlreadyAppealed` / `AccountTakedown` reporter standing guards on public reports. Labeler-profile `reasonType` allowlist validation is not enforced yet. Space reports enforce a per-reporter sliding-window rate limiter (`429 RateLimitExceeded`), including on the CID-capability fallback path.
- **Inbox notification producers:** Read/watermark endpoints (`getUnreadCount`, `listNotifications`, `updateSeen`) are wired, while automatic inbox notification producers on moderation events are not yet implemented.
- **`/xrpc/_health`:** Returns the static crate version without running a live `SELECT 1` database probe.
- **Scheduled actions (`scheduled_action`):** Not executed yet; `rsky-ozone` fails closed on startup if pending `scheduled_action` rows exist unless `RSKY_MOD_ALLOW_PENDING_SCHEDULED_ACTIONS=1` is set.
- **`modTool` and `externalId`:** Supported on public `emitEvent`; not carried on permissioned-space moderation events.
- **Service JWT temporal bounds:** `verify_service_jwt` caps remaining TTL at `3600s` (matching PDS `getServiceAuth` limits) and validates `iat` (`iat <= now + 60`, `iat <= exp`) when present, whereas upstream `@atproto/xrpc-server` checks `exp` only.
- **DID `iss` fragment routing:** Bare DIDs and `#atproto` resolve `#atproto`, `#atproto_labeler` resolves `#atproto_label`, and any other fragment is rejected with `BadJwtIss`. Purely additive over Ozone `0.10.9` (which fails DID resolution on any `#fragment`), so rollback would be one-way only if callers start relying on fragment-bearing `iss`.
- **Negative `durationInHours`:** Rejected with `400 InvalidRequest` rather than matching upstream Ozone `0.10.9`'s `200` past-timestamp behavior.
- **Queue router lookback:** Scans a bounded `1,000`-ID lookback with `NOT EXISTS` and monotonic cursor advancement; a report transaction held open while more than `1,000` subsequent reports commit falls outside the lookback window.
