# `rsky-moderation`

An AT Protocol / Ozone 0.10.9 compatible moderation engine and permissioned-space moderation runtime written in Rust.

`rsky-moderation` can be embedded as a library (with pluggable external authorizers, `SpacesRuntime`, `CompositeAuthorizer`, and delegated service tokens for permissioned spaces) or run as a standalone HTTP/WebSocket server (`rsky-ozone`, built with `--features cli`) backed by an Ozone 0.10.9 PostgreSQL schema. The standalone `rsky-ozone` binary uses `OzoneMemberAuthorizer` and serves public Ozone moderation only; permissioned-space runtime wiring is library-embedded.

> **Compatibility scope & upgrade target:** `rsky-moderation` targets and is verified against pinned `@atproto/ozone@0.10.9` (including the 4 `public.*_stats` materialized views and `queue_router` table layout). It implements the core moderation, labeling, team, safelink, communication template, verification, inbox-notification, `tools.ozone.setting.listOptions`, and `tools.ozone.set.querySets` endpoints compatible with Ozone `0.10.9`. Upgrading to newer upstream Ozone schema releases (post-`0.10.9` migrations, removal of `queue_router`, and newer event/chat fields) is deferred to a dedicated schema-upgrade release after cutover. It does **not** implement the full `tools.ozone.*` surface; see the route matrix and unimplemented route families below.

## Features

- `postgres` — PostgreSQL stores (`ozone_pg` and `space_pg`) and TLS support.
- `http` — Axum HTTP/WebSocket router, CORS middleware, and caller authentication extractors.
- `cli` — enables `postgres` + `http` and builds the `rsky-ozone` binary.

## Supported Route Matrix

### Auth Classes & CORS

- **`Public`** — unauthenticated endpoints.
- **`ServiceAuth`** — AT Protocol service JWT (`Authorization: Bearer ...`) bound to the route's XRPC `lxm`.
- **`ModCommand`** — moderator endpoints accepting service JWTs, trusted downstream operator UI / peer moderator tokens, or legacy HTTP Basic admin credentials (note: legacy Basic admin is restricted to public moderation and is rejected for permissioned-space operations).
- **CORS:** applied to `/xrpc/*` routes only (including `GET /xrpc/community.blacksky.moderation.getSpaceBlob`). Non-XRPC internal routes registered via `TypedRouter::mod_command_with_lxm` are excluded from CORS. `getSpaceBlob` requires an explicit `lxm: community.blacksky.moderation.getSpaceBlob` claim on Bearer service JWT auth and rejects legacy Basic admin credentials.

### Registered Routes (38)

| Namespace / Group | Method & Path | Auth Class | Notes |
|---|---|---|---|
| Health | `GET /xrpc/_health` | `Public` | Returns crate version |
| `com.atproto.label` | `GET /xrpc/com.atproto.label.queryLabels` | `Public` | |
| `com.atproto.label` | `GET /xrpc/com.atproto.label.subscribeLabels` | `Public` | WebSocket label stream |
| `com.atproto.moderation` | `POST /xrpc/com.atproto.moderation.createReport` | `ServiceAuth` | Explicit `lxm: com.atproto.moderation.createReport` |
| `tools.ozone.moderation` | `POST /xrpc/tools.ozone.moderation.emitEvent` | `ModCommand` | |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.queryStatuses` | `ModCommand` | |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.queryEvents` | `ModCommand` | |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getEvent` | `ModCommand` | |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getRepo` | `ModCommand` | Stub hydration (see below) |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getRepos` | `ModCommand` | Stub hydration (see below) |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getRecord` | `ModCommand` | Public stub / space snapshot hydration (see below) |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getRecords` | `ModCommand` | Public stub / space snapshot hydration (see below) |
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
| `community.blacksky.moderation` | `GET /xrpc/community.blacksky.moderation.getSpaceBlob` | `ModCommand` | Explicit `lxm: community.blacksky.moderation.getSpaceBlob` on Bearer auth; no legacy Basic admin; CID-bound to reported snapshot |

## Not-Yet-Implemented Ozone 0.10.9 Route Families

The following Ozone `0.10.9` routes are not implemented in `rsky-moderation`. Unimplemented `/xrpc/*` paths return `501 MethodNotImplemented` (with `/xrpc/*` CORS headers); non-XRPC paths (such as `/.well-known/*` and `/robots.txt`) return `404` without CORS headers:

- **`tools.ozone.moderation.*` (remaining 7):** `getSubjects`, `getReporterStats`, `getAccountTimeline`, `getAccountPreferences`, `scheduleAction`, `listScheduledActions`, `cancelScheduledActions`.
- **`tools.ozone.report.*` (14):** `queryReports`, `getReport`, `getLatestReport`, `closeReports`, `assignModerator`, `unassignModerator`, `getAssignments`, `reassignQueue`, `createActivity`, `listActivities`, `queryActivities`, `getHistoricalStats`, `getLiveStats`, `refreshStats`.
- **`tools.ozone.queue.*` (8):** `listQueues`, `createQueue`, `updateQueue`, `deleteQueue`, `assignModerator`, `unassignModerator`, `getAssignments`, `routeReports`.
- **`tools.ozone.inbox.*` (remaining 8):** `getReport`, `listReports`, `getAccountStatus`, `getActionedSubject`, `listActionedSubjects`, `appealActionedSubject`, `getNotificationPreferences`, `putNotificationPreferences`.
- **`tools.ozone.set.*` (remaining 5):** 4 writes (`upsertSet`, `deleteSet`, `addValues`, `deleteValues`) and 1 `GET` read (`getValues`).
- **`tools.ozone.setting.*` writes (2):** `upsertOption`, `removeOptions`.
- **`tools.ozone.safelink.syncSource` (1).**
- **`chat.bsky.moderation.*` (5):** `getConvo`, `getConvos`, `getConvoMembers`, `getMessageContext`, `getActorMetadata`.
- **Misc (5):** `tools.ozone.server.getCapabilities`, `com.atproto.temp.fetchLabels`, `GET /.well-known/did.json`, `GET /.well-known/ozone-metadata.json` (returns `404` without CORS headers; stalls stock Ozone UI metadata discovery unless served externally or via a reverse proxy), `GET /robots.txt`.
- **Proxied AppView / upstream routes (20):** `app.bsky.actor.getProfile`, `app.bsky.actor.searchActorsTypeahead`, `app.bsky.feed.getPostThread`, `app.bsky.feed.getLikes`, `app.bsky.feed.getRepostedBy`, `app.bsky.feed.searchPosts`, `app.bsky.feed.getFeedGenerator`, `app.bsky.graph.*` (7 routes, including `getFollows`), `com.atproto.admin.searchAccounts`, `com.atproto.temp.revokeAccountCredentials` (mutating `POST` procedure, not a read), `tools.ozone.hosting.getAccountHistory`, `tools.ozone.signature.*` (3 routes, including `findRelatedAccounts`).

## Known Behavioral Differences & Residuals

- **`tools.ozone.server.getConfig` `viewer.role`:** Populated for `LegacyBasicAdmin` (`tools.ozone.team.defs#roleAdmin`) and for `ServiceAuth` Ozone team members (looked up from `public.member`). Omitted for `DelegatedService` callers.
- **Authenticated RBAC denial status (`403` vs `401`):** `rsky-moderation` returns `403 Forbidden` for all authenticated role and policy denials (including `emitEvent`), whereas upstream Ozone `0.10.9` throws `401 AuthenticationRequired` on several `emitEvent` role checks (such as non-moderator takedowns, non-admin feed-generator actions, and non-moderator labels).
- **Admin-only `app.bsky.feed.generator` takedowns/reversals:** `rsky-moderation` enforces admin-only `app.bsky.feed.generator` takedowns and reversals (`403 Forbidden` for non-admin moderators), fixing an upstream Ozone `0.10.9` bug where `subject.recordPath` has no leading `/` so `recordPath.includes('/app.bsky.feed.generator/')` never matched.
- **`GET /.well-known/ozone-metadata.json`:** Not implemented; returns `404` without CORS headers because CORS is applied only to `/xrpc/*` routes. This stalls stock Ozone UI metadata discovery unless served externally or via a reverse proxy.
- **View hydration gaps (public subjects):**
  - `queryStatuses`: omits `subjectRepoHandle`, `accountStats`, `recordsStats`, and `hosting`.
  - `queryEvents`: omits `subjectHandle` and `creatorHandle`.
  - `getEvent`: returns `subject` as `com.atproto.repo.strongRef` rather than a hydrated `tools.ozone.moderation.defs#recordView` (omitting `value`, `blobCids`, `indexedAt`, `repo`, and `moderation`).
  - `team.listMembers`: omits `profile`.
  - `searchRepos`: has no handle/term search index without external AppView/PDS hydration (returns an empty `repos` list for non-DID terms; a `did:` term returns matching stored subjects with stub fields).
  - `getRepo` / `getRepos` / `getRecord` / `getRecords`: permissioned-space `getRecord` and `getRecords` hydrate `value`, `cid`, and `blobCids` from the stored `snapshot_json`. Public repo/record detail views populate `labels` and `moderation.subjectStatus`, while returning stub hydration fields (`handle: "handle.invalid"`, stub `indexedAt`, `value: {}`, `blobs: []`, `relatedRecords: []`), omitting `email` and public record `value`, and never returning `RepoNotFound`, `RecordNotFound`, `*ViewNotFound`, or external labeler views. Downstream operator UIs that hydrate public content directly from an AppView or PDS are unaffected.
- **No automatic post language tagging:** `lang:*` auto-tag events and corresponding `lang:*` subject status tags are not generated.
- **Mixed public + space `queryStatuses` / `queryEvents` filters:** Merged queries support `tags` / `excludeTags`, `collections`, `ignoreSubjects`, `queueCount` / `queueIndex` (with optional `queueSeed`), `addedLabels` / `removedLabels`, `addedTags` / `removedTags`, `comment` / `hasComment`, `includeMuted` / `onlyMuted`, `reviewState`, `takendown`, `appealed`, `types`, `reportTypes`, `createdBy`, `lastReviewedBy`, time bounds, and `asc` / `desc` cursor pagination (`lastReportedAt` / `lastReviewedAt` for statuses). Comment keyword filters escape `\`, `%`, and `_` literally on both public and space queries for consistent merged-queue matching. Public-only filters and sorts exclude space rows when active: `minAccountSuspendCount > 0`, `minReportedRecordsCount > 0`, `minTakendownRecordsCount > 0`, `minPriorityScore >= 0`, `minStrikeCount >= 0`, `hosting*`, `ageAssuranceState`, and count/priority sort fields on `queryStatuses`; `withStrike`, `policies`, `modTool`, `batchId`, and `ageAssuranceState` on `queryEvents`.
- **Whole-space `SpaceRef` rendering vs. public `strongRef`:** Public `com.atproto.repo.strongRef` write inputs (`createReport`, `emitEvent`) require a DID authority and a non-empty valid `cid`. Whole-space moderation subjects (`at:space/<did>/<type>/<skey>`) render as `com.atproto.repo.strongRef` with `cid` intentionally omitted on the wire rather than a bare `repoRef`, so clients never mistake a whole-space moderation subject for a subject on the space authority's public account.
- **Permissioned-space `emitEvent` vocabulary (11 of 25 variants):** Space subjects handle 11 event variants (`modEventReport`, `modEventEscalate`, `modEventAcknowledge`, `modEventComment`, `modEventTag`, `modEventMute`, `modEventUnmute`, `modEventResolveAppeal`, `modEventTakedown`, `modEventReverseTakedown`, `modEventLabel`) and fail closed with `400 InvalidRequest` naming the unsupported event `$type` for the remaining 14 public-only variants (`divert`, `email`, `muteReporter`, `unmuteReporter`, `priorityScore`, scheduled takedowns, age assurance, lifecycle events, and `revokeAccountCredentials`).
- **Read-only anonymous label reads:** `com.atproto.label.queryLabels` and `subscribeLabels` backfill never mutate `public.label`; any unsigned or stale own-`src` row is signed in memory on read without issuing `UPDATE` writes.
- **Legacy Basic admin on space subjects:** Direct space operations (`emitEvent`, `getEvent` for negative space event IDs, `getRecord`, `getRecords`, `getSpaceBlob`) return `403 Forbidden` for `LegacyBasicAdmin`. On `queryStatuses`, passing `subject=at:space/...` under `LegacyBasicAdmin` falls through to the public store (space access is disabled) and returns `400 InvalidRequest` (`Subject is neither a did nor an at-uri`); `queryEvents` with `subject=at:space/...` returns an empty `200` list.
- **`createReport` and space report rate limiting:** Rejects admin Basic credentials, ignores `modTool`, and skips public `AlreadyAppealed` / `AccountTakedown` pre-checks. Permissioned-space reports are gated by a per-reporter sliding-window rate limiter that returns `429 RateLimitExceeded` when exceeded, including on the CID-capability verification fallback when reporter membership is not directly verified and the reported record CID must be verified against the space host.
- **`/xrpc/_health`:** Returns the static crate version without executing a live database `SELECT 1` readiness probe.
- **Scheduled actions (`scheduled_action`):** `scheduled_action` rows are **not** executed (no scheduler routes or executor daemon). At startup, `rsky-ozone` fails closed if pending `scheduled_action` rows exist in Postgres; setting `RSKY_MOD_ALLOW_PENDING_SCHEDULED_ACTIONS=1` (or `true`/`TRUE`/`yes`) overrides the boot guard and logs an `ERROR` warning.
- **`modTool` and `externalId` on `emitEvent`:** Public `emitEvent` parses, persists, and renders `modTool` and deduplicates `externalId`. Permissioned-space moderation events do not carry `modTool` or `externalId`.
- **Service JWT temporal bounds:** `verify_service_jwt` caps remaining TTL at `3600s` (matching PDS `getServiceAuth` limits) and validates `iat` (`iat <= now + 60`, `iat <= exp`) when present, whereas upstream `@atproto/xrpc-server` checks `exp` only.
- **DID `iss` fragment routing:** Bare DIDs and `#atproto` resolve `#atproto`, `#atproto_labeler` resolves `#atproto_label`, and any other fragment is rejected with `BadJwtIss`. This is purely additive over Ozone `0.10.9` (which fails DID resolution on any `#fragment`), so rollback would be one-way only if callers start relying on fragment-bearing `iss`.
- **Negative `durationInHours`:** Rejected with `400 InvalidRequest` rather than matching upstream Ozone `0.10.9`'s `200` past-timestamp behavior.
- **Queue router lookback:** Scans a bounded `1,000`-ID lookback with `NOT EXISTS` and monotonic cursor advancement; a report transaction held open while more than `1,000` subsequent reports commit falls outside the lookback window.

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
| `OZONE_SIGNING_KEY_HEX` | No | — | Hex-encoded private signing key for label signatures. |
| `OZONE_ADMIN_PASSWORD` | No | — | Legacy HTTP Basic admin password (public moderation only). |
| `RSKY_MOD_ENABLE_DAEMONS` | No | `false` | Enable background daemons (event pusher, event reverser, strike expiry, materialized-view refresher, queue router). |
| `RSKY_MOD_EVENT_PUSHER_INTERVAL_MS` | No | `5000` | Event pusher polling interval in milliseconds. |
| `RSKY_MOD_EVENT_REVERSER_INTERVAL_MS` | No | `15000` | Event reverser polling interval in milliseconds. |
| `RSKY_MOD_STRIKE_EXPIRY_INTERVAL_MS` | No | `60000` | Strike expiry polling interval in milliseconds. |
| `RSKY_MOD_MV_REFRESHER_INTERVAL_MS` | No | `60000` | Materialized-view refresher interval in milliseconds. |
| `RSKY_MOD_QUEUE_ROUTER_INTERVAL_MS` | No | `5000` | Queue router polling interval in milliseconds. |

### Library-Embedded Delegated Auth Tokens (Not Accepted by Standalone `rsky-ozone`)

`TenantConfig::from_env()` also reads the following tokens for library embedders that wire `CompositeAuthorizer` / `SpacesRuntime`. The standalone `rsky-ozone` binary uses `OzoneMemberAuthorizer` only and rejects delegated service tokens:

| Variable | Required | Default | Description |
|---|---|---|---|
| `RSKY_MOD_MODERATOR_APP_TOKEN` | No | — | Shared service token for a trusted downstream operator UI (library-embedded only). |
| `RSKY_MOD_PEER_MODERATOR_TOKEN` | No | — | Shared service token for peer moderator callers (library-embedded only). |

## Verification Scripts

All scripts are run from the workspace root and target Rust `1.86`:

- **`./rsky-moderation/scripts/verify-fast.sh`** — Fast offline gate (no Docker): `cargo fmt --check`, 5-way `cargo clippy -D warnings` feature matrix (`rsky-moderation-core`, `--no-default-features`, `postgres`, `http`, `cli`), `cargo-deny` ban checks, `rsky-moderation-core` dependency isolation check, static hygiene checks, and unit/authz-matrix/route-allowlist/label-CBOR-parity tests.
- **`./rsky-moderation/scripts/verify-integration.sh`** — Starts an ephemeral `postgres:16` Docker container, loads `schema/ozone-0.10.9.sql` and `schema/rsky_mod/0001_init.sql` + `0002_space_status_parity.sql`, builds `rsky-space-host` and `rsky-pds`, and runs Postgres integration tests (`pg_tests`), space isolation tests (`spaces_isolation`), real PDS space wire E2E tests (`space_wire_e2e`), and C3 merged-read filter parity matrix tests (`space_filter_matrix`).
- **`./rsky-moderation/scripts/verify-oracle.sh`** — Verifies the pinned upstream Ozone `0.10.9` container image is available locally and runs differential compatibility and round-trip suites (`ozone_ts_compat`, `ozone_ts_roundtrip`) against it.
