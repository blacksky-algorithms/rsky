# `rsky-moderation`

An AT Protocol / Ozone 0.10.9 compatible moderation engine and permissioned-space moderation runtime written in Rust.

`rsky-moderation` can be embedded as a library (with pluggable external authorizers) or run as a standalone HTTP/WebSocket server (`rsky-ozone`, built with `--features cli`) backed by an Ozone 0.10.9 PostgreSQL schema plus the `rsky_mod` schema for permissioned spaces.

> **Compatibility scope:** `rsky-moderation` implements the core moderation, labeling, team, safelink, communication template, verification, inbox-notification, `tools.ozone.setting.listOptions`, and `tools.ozone.set.querySets` endpoints compatible with Ozone `0.10.9`. It does **not** implement the full `tools.ozone.*` surface; see the route matrix and unimplemented route families below.

## Features

- `postgres` — PostgreSQL stores (`ozone_pg` and `space_pg`) and TLS support.
- `http` — Axum HTTP/WebSocket router, CORS middleware, and caller authentication extractors.
- `cli` — enables `postgres` + `http` and builds the `rsky-ozone` binary.

## Supported Route Matrix

### Auth Classes & CORS

- **`Public`** — unauthenticated endpoints.
- **`ServiceAuth`** — AT Protocol service JWT (`Authorization: Bearer ...`) bound to the route's XRPC `lxm`.
- **`ModCommand`** — moderator endpoints accepting service JWTs, trusted downstream operator UI / peer moderator tokens, or legacy HTTP Basic admin credentials (note: legacy Basic admin is restricted to public moderation and is rejected for permissioned-space operations).
- **CORS:** applied to `/xrpc/*` routes only (including `GET /xrpc/tools.ozone.moderation.getSpaceBlob`). Non-XRPC internal routes registered via `TypedRouter::mod_command_with_lxm` are excluded from CORS. `getSpaceBlob` requires an explicit `lxm: tools.ozone.moderation.getSpaceBlob` claim on Bearer service JWT auth and rejects legacy Basic admin credentials.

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
| `tools.ozone.verification` | `POST /xrpc/tools.ozone.verification.grantVerifications` | `ModCommand` | |
| `tools.ozone.verification` | `POST /xrpc/tools.ozone.verification.revokeVerifications` | `ModCommand` | |
| `tools.ozone.setting` | `GET /xrpc/tools.ozone.setting.listOptions` | `ModCommand` | Read-only |
| `tools.ozone.set` | `GET /xrpc/tools.ozone.set.querySets` | `ModCommand` | Read-only |
| `app.bsky` (AppView proxy) | `GET /xrpc/app.bsky.actor.getProfiles` | `ModCommand` | Proxied to configured AppView |
| `app.bsky` (AppView proxy) | `GET /xrpc/app.bsky.feed.getAuthorFeed` | `ModCommand` | Proxied to configured AppView |
| `tools.ozone.moderation` | `GET /xrpc/tools.ozone.moderation.getSpaceBlob` | `ModCommand` | Explicit `lxm: tools.ozone.moderation.getSpaceBlob` on Bearer auth; no legacy Basic admin; CID-bound to reported snapshot |

## Not-Yet-Implemented Ozone 0.10.9 Route Families

The following Ozone `0.10.9` routes are not implemented in `rsky-moderation`:

- **`tools.ozone.moderation.*` (remaining 7):** `getSubjects`, `getReporterStats`, `getAccountTimeline`, `getAccountPreferences`, `scheduleAction`, `listScheduledActions`, `cancelScheduledActions`.
- **`tools.ozone.report.*` (14):** `queryReports`, `getReport`, `getLatestReport`, `closeReports`, `assignModerator`, `unassignModerator`, `getAssignments`, `reassignQueue`, `createActivity`, `listActivities`, `queryActivities`, `getHistoricalStats`, `getLiveStats`, `refreshStats`.
- **`tools.ozone.queue.*` (8):** `listQueues`, `createQueue`, `updateQueue`, `deleteQueue`, `assignModerator`, `unassignModerator`, `getAssignments`, `routeReports`.
- **`tools.ozone.inbox.*` (remaining 8):** `getReport`, `listReports`, `getAccountStatus`, `getActionedSubject`, `listActionedSubjects`, `appealActionedSubject`, `getNotificationPreferences`, `putNotificationPreferences`.
- **`tools.ozone.set.*` (remaining 5):** 4 writes (`upsertSet`, `deleteSet`, `addValues`, `deleteValues`) and 1 `GET` read (`getValues`).
- **`tools.ozone.setting.*` writes (2):** `upsertOption`, `removeOptions`.
- **`tools.ozone.safelink.syncSource` (1).**
- **`chat.bsky.moderation.*` (5):** `getConvo`, `getConvos`, `getConvoMembers`, `getMessageContext`, `getActorMetadata`.
- **Misc (5):** `tools.ozone.server.getCapabilities`, `com.atproto.temp.fetchLabels`, `GET /.well-known/did.json`, `GET /.well-known/ozone-metadata.json`, `GET /robots.txt`.
- **Proxied AppView / upstream routes (20):** `app.bsky.actor.getProfile`, `app.bsky.actor.searchActorsTypeahead`, `app.bsky.feed.getPostThread`, `app.bsky.feed.getLikes`, `app.bsky.feed.getRepostedBy`, `app.bsky.feed.searchPosts`, `app.bsky.feed.getFeedGenerator`, `app.bsky.graph.*` (7 routes), `com.atproto.admin.searchAccounts`, `com.atproto.temp.revokeAccountCredentials` (mutating `POST` procedure, not a read), `tools.ozone.hosting.getAccountHistory`, `tools.ozone.signature.*` (3 routes).

## Known Behavioral Differences & Residuals

- **Public vs. space hydration in `getRepo` / `getRepos` / `getRecord` / `getRecords`:** Permissioned-space `getRecord` and `getRecords` hydrate `value`, `cid`, and `blobCids` from the stored `snapshot_json`. Public repo/record detail views populate `labels` and `moderation.subjectStatus`, while returning stub hydration fields (`handle: "handle.invalid"`, `value: {}`, `blobs: []`, `relatedRecords: []`), and never return `RepoNotFound`, `RecordNotFound`, `*ViewNotFound`, or external labeler views. Downstream operator UIs that hydrate public content directly from an AppView or PDS are unaffected.
- **`getConfig` `viewer.role`:** `tools.ozone.server.getConfig` populates `viewer.role` only for `LegacyBasicAdmin` callers (not `ServiceAuth` or `DelegatedService` callers).
- **`/xrpc/_health`:** Returns the static crate version without executing a live database `SELECT 1` readiness probe.
- **`createReport`:** Rejects admin Basic credentials, ignores `modTool`, and skips public `AlreadyAppealed` / `AccountTakedown` pre-checks.
- **Mixed public + space `queryStatuses` / `queryEvents` filters:** Cross-store merged queries spanning both public and permissioned-space subjects have limited filter pushdown compared to single-store queries (space-side filters are narrower than the full Ozone SQL filter surface).
- **Scheduled actions (`scheduled_action`):** `scheduled_action` rows are **not** executed (no scheduler routes or executor daemon). At startup, the server fails closed if pending `scheduled_action` rows exist in Postgres; setting `RSKY_MOD_ALLOW_PENDING_SCHEDULED_ACTIONS=1` overrides the boot guard and logs an `ERROR` warning.
- **`modTool` and `externalId` on `emitEvent`:** Public `emitEvent` parses, persists, and renders `modTool` and deduplicates `externalId`. Permissioned-space moderation events do not carry `modTool` or `externalId`.

## Environment Variables

### Runtime Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `OZONE_DB_POSTGRES_URL` | Yes* | — | PostgreSQL connection URL (falls back to `DATABASE_URL`). |
| `DATABASE_URL` | Yes* | — | Fallback PostgreSQL connection URL if `OZONE_DB_POSTGRES_URL` is unset. |
| `OZONE_DB_SSL_MODE` | No | — | PostgreSQL TLS mode. |
| `OZONE_DB_CA_CERT_PATH` | No | — | Path to CA certificate for PostgreSQL TLS (falls back to `PGSSLROOTCERT`). |
| `OZONE_PORT` | No | `3000` | HTTP listen port (`u16`). |
| `OZONE_DID_PLC_URL` | No | `https://plc.directory` | PLC directory base URL for DID resolution. |
| `RSKY_MOD_SEQ_SUBSCRIBER_BUFFER` | No | `256` | Per-subscriber buffer size for `subscribeLabels` (minimum `2`). |
| `RSKY_MOD_ALLOW_LOOPBACK_HTTP` | No | `false` | Allow loopback HTTP upstream URLs (local dev/testing). |
| `RSKY_MOD_ALLOW_PENDING_SCHEDULED_ACTIONS` | No | `false` | Set to `1`/`true` to bypass the fail-closed boot guard when pending `scheduled_action` rows exist (logs `ERROR`). |

### Tenant & Daemon Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `OZONE_SERVER_DID` | Yes | — | Labeler / moderation service DID. |
| `OZONE_PUBLIC_URL` | No | `http://localhost:3000` | Public base URL of the service. |
| `OZONE_APPVIEW_URL` | No | — | Upstream AppView base URL for proxied reads and event pushing. |
| `OZONE_APPVIEW_DID` | No | — | Upstream AppView service DID. |
| `OZONE_PDS_URL` | No | — | Upstream PDS base URL for takedown/event pushing. |
| `OZONE_PDS_DID` | No | — | Upstream PDS service DID. |
| `OZONE_SIGNING_KEY_HEX` | No | — | Hex-encoded private signing key for label signatures. |
| `RSKY_MOD_MODERATOR_APP_TOKEN` | No | — | Shared service token for a trusted downstream operator UI. |
| `RSKY_MOD_PEER_MODERATOR_TOKEN` | No | — | Shared service token for peer moderator callers. |
| `OZONE_ADMIN_PASSWORD` | No | — | Legacy HTTP Basic admin password (public moderation only). |
| `RSKY_MOD_ENABLE_DAEMONS` | No | `false` | Enable background daemons (event pusher, event reverser, strike expiry, materialized-view refresher, queue router). |
| `RSKY_MOD_EVENT_PUSHER_INTERVAL_MS` | No | `5000` | Event pusher polling interval in milliseconds. |
| `RSKY_MOD_EVENT_REVERSER_INTERVAL_MS` | No | `15000` | Event reverser polling interval in milliseconds. |
| `RSKY_MOD_STRIKE_EXPIRY_INTERVAL_MS` | No | `60000` | Strike expiry polling interval in milliseconds. |
| `RSKY_MOD_MV_REFRESHER_INTERVAL_MS` | No | `60000` | Materialized-view refresher interval in milliseconds. |
| `RSKY_MOD_QUEUE_ROUTER_INTERVAL_MS` | No | `5000` | Queue router polling interval in milliseconds. |

## Verification Scripts

All scripts are run from the workspace root and target Rust `1.86`:

- **`./rsky-moderation/scripts/verify-fast.sh`** — Fast offline gate (no Docker): `cargo fmt --check`, 5-way `cargo clippy -D warnings` feature matrix (`rsky-moderation-core`, `--no-default-features`, `postgres`, `http`, `cli`), `cargo-deny` ban checks, `rsky-moderation-core` dependency isolation check, static hygiene checks, and unit/authz-matrix/route-allowlist/label-CBOR-parity tests.
- **`./rsky-moderation/scripts/verify-integration.sh`** — Starts an ephemeral `postgres:16` Docker container, loads `schema/ozone-0.10.9.sql` and `schema/rsky_mod/0001_init.sql`, builds `rsky-pds`, and runs Postgres integration tests (`pg_tests`), space isolation tests (`spaces_isolation`), and real PDS space wire E2E tests (`space_wire_e2e`).
- **`./rsky-moderation/scripts/verify-oracle.sh`** — Verifies the pinned upstream Ozone `0.10.9` container image is available locally and runs differential compatibility and round-trip suites (`ozone_ts_compat`, `ozone_ts_roundtrip`) against it.
