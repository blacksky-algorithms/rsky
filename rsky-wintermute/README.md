`wintermute`: AT Protocol indexer for bsky app-view
========================================

Wintermute is a monolithic indexer that subscribes to AT Protocol relays, processes the firehose, backfills historical data, and writes to a PostgreSQL database compatible with the bsky app-view dataplane.

Wintermute combines three logical components (ingester, backfiller, indexer) into a single binary for simplified deployment. It uses Fjall (an LSM-tree embedded database) for high-throughput internal queues, avoiding external dependencies like Redis.

Features and design decisions:

- full-network indexing: processes all repos on the AT Protocol network
- automatic backfill: fetches historical data from PDSs via `com.atproto.sync.listRepos`
- label subscription: connects to labeler services to index labels
- parallel processing: independent queues for live events, backfill, and labels
- durable queues: Fjall-backed on-disk queues survive restarts
- dataplane compatible: writes to PostgreSQL schema expected by bsky app-view
- Prometheus metrics: exposes `/metrics` endpoint for monitoring
- graceful shutdown: drains in-flight work on SIGTERM/SIGINT

This tool is designed for operating a bsky app-view that needs to index the entire AT Protocol network (40M+ users, 15B+ records).

## Architecture

```
                    AT Protocol Relay
       (Firehose WebSocket + listRepos + Labels endpoint)
                            |
           +----------------+----------------+
           |                |                |
           v                v                v
    +-----------+    +-----------+    +-----------+
    | Firehose  |    | listRepos |    |  Labels   |
    +-----------+    +-----------+    +-----------+
           |                |                |
           |                v                |
           |         +-------------+         |
           |         |repo_backfill|         |
           |         |   (fjall)   |         |
           |         +------+------+         |
           |                |                |
           |                v                |
           |         +-----------+           |
           |         | Backfiller|           |
           |         +-----------+           |
           |                |                |
           |                v                |
           |        +--------------+         |
           |        |firehose_     |         |
           |        |backfill(fjall|         |
           |        +------+-------+         |
           |               |                 |
           |    +----------+                 |
           |    |                            |
           v    v                            v
    +------------------+            +------------------+
    | Inline Indexing  |            | Inline Indexing  |
    | (firehose+backfill)          |    (labels)      |
    +--------+---------+            +--------+---------+
             |                               |
             v                               v
            +---------------------------+
            |        PostgreSQL         |
            |   (bsky dataplane schema) |
            +---------------------------+
```

**Data flow:**
- **Firehose (live)**: Events are parsed and indexed inline (directly to PostgreSQL, no queue)
- **Labels (live)**: Events are parsed and indexed inline (directly to PostgreSQL, no queue)
- **Backfill**: DIDs queued to `repo_backfill`, backfiller fetches CARs, records queued to `firehose_backfill`, then indexed

## Quick Start

```bash
# Build wintermute
cargo build --release --package rsky-wintermute

# Run wintermute (requires PostgreSQL with bsky schema)
RELAY_HOSTS=bsky.network \
DATABASE_URL=postgresql://user:pass@localhost:5432/bsky \
RUST_LOG=info \
./target/release/wintermute
```

## Configuration

### Required Environment Variables

| Variable | Description                                                                                                     |
|----------|-----------------------------------------------------------------------------------------------------------------|
| `RELAY_HOSTS` | Comma-separated relay hosts (e.g., `bsky.network` or `relay1.us-east.bsky.network,relay1.us-west.bsky.network`); a host written with `ws://` is reached without TLS |
| `DATABASE_URL` | PostgreSQL connection string                                                                                    |

### Optional Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `LABELER_HOSTS` | (empty) | Comma-separated labeler hosts for label subscription |
| `SPACE_STREAM_URLS` | (empty) | Comma-separated URLs of the syncers whose space streams to follow |
| `SPACE_STREAM_DIDS` | (empty) | The DIDs of those syncers, in the same order |
| `SPACE_STREAM_NOTIFICATIONS` | `false` | `true` to write notifications for space stream records |
| `SERVICE_DID` | (none) | The DID wintermute signs service tokens as; required with `SPACE_STREAM_URLS` |
| `SERVICE_SIGNING_KEY` | (none) | The k256 signing key of that DID, in hex; required with `SPACE_STREAM_URLS` |
| `METRICS_PORT` | `9090` | Port for Prometheus metrics endpoint |
| `PLC_URL` | `https://plc.directory` | PLC directory used to resolve DID documents |
| `RUST_LOG` | (none) | Log level (`error`, `warn`, `info`, `debug`, `trace`) |
| `INDEXER_WORKERS` | `16` | Concurrent index workers per queue |
| `INDEXER_BATCH_SIZE` | `1000` | Records per batch (test only) |
| `BACKFILLER_WORKERS` | `32` | Concurrent repo fetch workers |
| `BACKFILLER_BATCH_SIZE` | `1000` | Repos to dequeue per batch |
| `BACKFILLER_OUTPUT_HIGH_WATER_MARK` | `100000` | Max records in firehose_backfill before backpressure |
| `BACKFILLER_TIMEOUT_SECS` | `120` | Timeout for fetching repo CAR from PDS |
| `DB_POOL_SIZE` | `20` | Connections per pool (4 pools: firehose, labels, indexer, backfiller) |
| `FETCH_ALLOW_PRIVATE` | (unset) | Let repository and status fetches reach private or plain-http hosts (local development only); otherwise only public https hosts are reachable |
| `RECONCILE_PDS_URL` | (none) | The PDS `reindex_did` reads frontiers and exports from, as a fixed address |
| `RECONCILE_PDS_ADMIN_PASSWORD` | (none) | Admin password for the frontier read on that PDS |

## Utilities

### queue_backfill

Manually queue DIDs for backfill from various sources:

```bash
# Queue DIDs from a CSV file
./target/release/queue_backfill csv --file dids.csv

# Queue all repos from a specific PDS
./target/release/queue_backfill pds --host blacksky.app

# Queue specific DIDs
./target/release/queue_backfill dids --did did:plc:abc123 --did did:plc:def456

# Show queue status
./target/release/queue_backfill status
```

### reindex_did

Reconciles one actor's downstream state against its repository under a
fence, or verifies that a recovery commit was acknowledged:

```bash
DATABASE_URL=... RECONCILE_PDS_URL=https://pds.example RECONCILE_PDS_ADMIN_PASSWORD=... \
  reindex_did --did did:plc:... --reconcile [--dry-run] [--reset-to-repo] [--break-glass]
reindex_did --did did:plc:... --verify-recovery <commit cid>
```

The report is JSON. Exit code 1 means the run was refused and nothing
changed: the PDS reported an incomplete history (`--break-glass` proceeds
but records an obligation that never converges), the export did not match
the frontier's current commit after three attempts, or the downstream
state holds records newer than the repository (`--reset-to-repo` deletes
or overwrites them). See Reconciliation under Operations.

## Queues

Wintermute uses Fjall for durable backfill queues:

| Queue | Purpose |
|-------|---------|
| `repo_backfill` | DIDs awaiting full repo fetch |
| `firehose_backfill` | Records extracted from backfilled repos |

**Inline processing (no queue):**
- **Firehose live events**: Parsed and indexed directly to PostgreSQL with concurrent tasks
- **Label live events**: Parsed and indexed directly to PostgreSQL with concurrent tasks

**Cursor state:** Stored in PostgreSQL `sub_state` table, not Fjall

Backfill uses semaphore-controlled concurrency with backpressure. Live events are never blocked by backfill processing.

## Indexed Record Types

Wintermute indexes all standard bsky record types:

- `app.bsky.feed.post` - Posts
- `app.bsky.feed.like` - Likes
- `app.bsky.feed.repost` - Reposts
- `app.bsky.graph.follow` - Follows
- `app.bsky.graph.block` - Blocks
- `app.bsky.actor.profile` - Profiles
- `app.bsky.feed.generator` - Feed generators
- `app.bsky.graph.list` - Lists
- `app.bsky.graph.listitem` - List items
- `app.bsky.graph.listblock` - List blocks
- `app.bsky.graph.starterpack` - Starter packs
- `app.bsky.labeler.service` - Labeler services
- `app.bsky.feed.threadgate` - Thread gates
- `app.bsky.feed.postgate` - Post gates
- `app.bsky.verification.proof` - Verification proofs
- `chat.bsky.actor.declaration` - Chat declarations
- `app.bsky.notification.declaration` - Notification declarations
- `app.bsky.actor.status` - Actor status
- `community.lexicon.calendar.event` - Calendar events (needs `community.lexicon.calendar.` in `RECORD_COLLECTION_ALLOWLIST` when the allowlist is set)
- `community.lexicon.calendar.rsvp` - Calendar RSVPs; one row per actor and event, the latest write wins

All records are also stored in the generic `record` table with full JSON.

## Metrics

Prometheus metrics are exposed at `http://localhost:9090/metrics`:

- `ingester_firehose_events_total` - Events received by stream type
- `ingester_firehose_live_length` - Current firehose_live queue size
- `ingester_firehose_backfill_length` - Current firehose_backfill queue size
- `ingester_label_live_length` - Current label_live queue size
- `audience_refresh_total` - Repositories compared for limited audiences, by outcome (`ok`, `incomplete`, `rolled_back`, `failed`)
- `ingester_websocket_connections` - Active WebSocket connections
- `space_stream_messages_total` - Space stream messages applied, by kind (`put`, `delete`, `invalid`, `removal`, `other`)
- `space_stream_errors_total` - Space stream messages not stored (`not_understood`, `invalid`, `refused`) and failures (`store`, `connection`)
- `space_stream_notifications_total` - Notifications written for space stream records, by kind (`named`, `reply`, `like`, `repost`)
- `space_stream_cursor` - `seq` of the last message stored, by syncer
- `space_stream_last_stored_seconds` - Unix time a message was last stored, by syncer
- `ingester_errors_total` - Ingestion errors by type
- `indexer_records_processed_total` - Total records processed
- `indexer_records_failed_total` - Failed record indexing
- `indexer_stale_writes_skipped_total` - Skipped stale writes (older rev)
- `indexer_post_events_total` - Posts indexed
- `indexer_like_events_total` - Likes indexed
- `indexer_follow_events_total` - Follows indexed
- `indexer_repost_events_total` - Reposts indexed
- `indexer_block_events_total` - Blocks indexed
- `indexer_profile_events_total` - Profiles indexed
- `backfiller_repos_processed_total` - Repos backfilled
- `backfiller_repos_failed_total` - Failed repo backfills
- `backfiller_records_extracted_total` - Records extracted from repos

## Operations

### Cursor Management

Firehose and label cursors are stored in the PostgreSQL `sub_state` table. On restart, wintermute resumes from the last saved cursor position. The firehose cursor is saved every 5 seconds. A label cursor is saved in the same transaction as the labels before it, which are applied in order: a label that cannot be written stops its stream, which reconnects and tries again. One instance at a time follows a labeler, because a labeler may start its numbering over, after which sequences alone do not tell which label is the later. The right to is a lock held by the database connection that stores the labels, so an instance that loses the connection stores nothing more; any other instance waits without connecting to the labeler and, once it has the lock, goes on from the saved cursor. An instance gives the lock up when the labeler cannot be reached within 15 seconds or is not heard from for 60, not even in answer to a ping, and when a write takes too long. If the instance itself stops responding, the database ends its session after 60 seconds; this needs PostgreSQL 14, and on an older server a warning is logged and such an instance has to be stopped by hand.

The lock and the cursor go by the address of the labeler, however `LABELER_HOSTS` has it written. A cursor saved under another spelling is taken over the first time; if there are two, the lower is kept, so that some labels may be repeated but none is missed.

Label services are always reached over TLS, except at a loopback address given with `ws://` or `http://`.

### Edited and deleted follows, blocks and lists

An edit of a follow, block, list item or list block replaces its row, and
follower counts move only when a row does. `wintermute.graph_revision` keeps
the revision of the last edit or delete of each address for good, and
`wintermute.graph_export` the newest repository export applied for each
actor, so that nothing older is applied: not a create that arrives after its
delete, and not an old export. A plain create is not remembered, so one whose
address was deleted and created again can be mistaken if an event in between
was missed.

The appview holds one row for each relationship, such as one person following
another. A second record for the same relationship waits in
`wintermute.graph_duplicate` and takes the row's place when the first is
deleted or edited away; counts do not move while either remains. Duplicates
turned away before this table existed are found only when their author is
indexed again.

A list item belongs to the owner of its list. One in another author's
repository is not indexed, and an edit that moves an item to such a list
removes its row. `direct_index --prune` removes rows indexed before this was
checked, both those of the account and those of others on its lists.

Where the appview has an `audience_space` table, every author in it, and
every owner of a list such an author blocks, is compared with their
repository when first seen and daily after that, as by
`direct_index --missing-only --prune`. `wintermute.audience_refresh` holds
when each is next due: a day after a complete comparison, an hour after one
that failed, could not read or write a record, or met an export older than
what is indexed. Such an export is not applied; the account is added to
`wintermute.reconcile_request` for an operator to reconcile, and removed when
its host catches up or the reconciliation completes. Of several instances on
one database, one compares at a time. Without the `audience_space` table
nothing runs.

### Space streams

Records in permissioned spaces are not on the firehose. A syncer such as
`rsky-daemon` collects them from each writer's PDS and serves them as one
ordered stream, `network.bsky.jetstream.spaces.subscribeEvents`, to the
services it admits. When `SPACE_STREAM_URLS` is set, wintermute subscribes to
each listed syncer and stores its records in the appview's `space_record`,
`space_post`, `space_like`, `space_repost` and `space_label` tables. When it
is not set, nothing runs and those tables need not exist.

#### Configuration

A syncer is configured by its URL and its DID:

```
SPACE_STREAM_URLS=https://syncer.example
SPACE_STREAM_DIDS=did:web:syncer.example
```

wintermute sends its requests to the URL. It addresses its service tokens to
the DID and records the DID as the source of every row. For more than one
syncer, list their URLs and their DIDs in the same order, separated by commas.
A URL must use `https` unless it is a private-network address, which may use
`http`.

Every request carries a service token signed with `SERVICE_SIGNING_KEY`. The
syncer must be able to resolve `SERVICE_DID` to the matching public key, and
must list that DID among its subscribers.

#### Ordering and resuming

Only one wintermute instance stores a syncer's stream at a time. The instance
holds an advisory lock on its database connection, the same way label streams
work. Messages are applied in order. Each message commits in the same
transaction as its `seq`, which is saved in `wintermute.space_source`. A
stream resumed from the saved `seq` repeats nothing already stored and skips
nothing.

When several syncers are followed, their transactions run one at a time.
Storing a like, repost or reply reads rows that another syncer may be
writing.

A `seq` only has meaning inside one syncer archive. wintermute reads the
syncer's `archiveId` before every connection and again once connected. If it
differs from the saved one, wintermute removes everything stored from that
syncer and reads the stream from its start.

#### Limits

wintermute asks the syncer to leave out messages larger than 4 MiB, so a
larger record is not stored. A space should be served by one syncer. If two
syncers send the same record, the row belongs to whichever sent it last, and
only a delete from that syncer removes it.

#### What is stored

Every record is stored as written in `space_record`, whatever its collection.
A post, like, repost or label also gets a row in its own table when it passes
these checks:

- In a `community.blacksky.audience` space, only the owner writes top-level posts.
- A reply's root and parent, the subject of a like or repost, and the subject of a label are records in the same space.
- A threadgate or postgate belongs to its author's post with the same record key in the same space.

A record that fails a check is stored in no table. If an edit makes a stored
record fail a check, the record is removed. A post that quotes a space post
is marked as violating embedding rules. So is a post that quotes a public
post whose postgate disables quotes.

A reply is checked against the threadgate of its thread when it is stored,
by the rules the reference appview applies. The author of the root post may
always reply. Anyone may reply when the thread has no threadgate or the gate
has no `allow` list. Otherwise a reply needs one of the gate's first five
rules to let its author in: the root post mentions them, they follow the
root's author, the root's author follows them, or they are on a named list.
Follows and lists are read from the public graph. A reply that fails is
marked as violating the threadgate. A gate that arrives later leaves stored
replies as they are.

One person's likes of one post count once, and so do their reposts. The
record with the smallest record key gets the row in `space_like` or
`space_repost`. The others are listed in `wintermute.space_duplicate`. When
the stored record is deleted or changes its subject, the smallest of them
takes the row. The reference appview keeps the record it indexed first
instead; the smallest key gives the same rows in any order of arrival.

A `community.blacksky.audience` space is for one audience, named by its space
key: `mutuals`, `close-friends` or `lists`, alone or followed by `-` and a
TID. The appview registers a space of this type only under such a key, so the
key is all wintermute reads to tell what a space is for. In a `lists` space the only records with a table of their own are the
owner's `community.blacksky.audience.closeFriend` records, which go to
`space_close_friend`. Each has the chosen account's DID as its record key and
names the follow between the two accounts in each direction. A list keeps
1,000 of them: those with the smallest record keys, in any order of arrival.
A record past them is stored and waits, and takes a place when one is freed.
In a `close-friends` space a repost gets no row.

Records that a version before 0.22.0 stored in a `lists` or `close-friends`
space are indexed by these rules once, the next time their syncer's stream
is read. That pass notifies no one.

#### Removal

Only the syncer that sent a record removes it. That happens when the record
is deleted, the writer is removed from the space, the space is deleted, or
the account is deleted. An unreachable syncer removes nothing, and neither
does a space that a syncer stops listing.

#### Notifications

With `SPACE_STREAM_NOTIFICATIONS=true`, a stored post, like or repost also
writes rows to the appview's `notification` table. The recipients match those
of a public record: the accounts a post mentions, the author of a quoted
public post, the authors of the four posts above a reply, the author of a
liked or reposted post, and the author of the repost a like or repost came
through. In a `close-friends` space the author of a quoted public post is not
told. A recipient gets one row per record and none for their own record.
A reply marked as violating its threadgate notifies only the accounts it
mentions, the author of a post it quotes and its author's subscribers. A
duplicate like or repost notifies no one. When it takes the place of the
stored record, that record's rows become its own, so no one is notified a
second time.

A post in a `mutuals` or `close-friends` space also notifies the accounts
that subscribed to its author's posts, or to their replies when it is a
reply. The rules are those of a public post: the subscriber follows the
author, the author's declaration allows the subscription, and the post is
less than a day old. Only the space's owner and accounts that follow the
owner and are followed back are notified this way, and in a `close-friends`
space only those of them the owner chose who have not left. A subscriber
already notified of the post for another reason gets no second row.

A stored choice of a close friend notifies the account it chooses, with the
reason `close-friend-added`, when the choice is less than a day old, both
follows it names exist and that account has not left. An older choice
notifies no one, so a list that is resent does not tell of choices made long
ago. A new version of a kept choice notifies again only
when it names another follow. A choice that waits for a place in a full list
keeps its row, so taking a place again notifies no one a second time.

For every other recipient wintermute does not check whether they may see the
record. The appview checks each row when it reads it and before it sends a
push. Leave this setting off until the appview does both, because a row
triggers a push as soon as it is written.

Each version of a record writes its rows once. Replaying a stream from its
start writes no new rows, and neither does a syncer that resends an author's
records. A new version of a post, like or repost replaces the rows of the
previous version.
Rows are deleted with their record, a removed writer, a deleted space or a
deleted account, whether or not the setting is on.

A resend, or a new archive, removes records that are expected to come back.
Their rows are kept meanwhile, and the records are listed in
`wintermute.space_awaited`. A record that has not come back after 30 days
loses its rows. So does one whose writer, space or account is removed before
it comes back.

### Backpressure

The backfiller implements backpressure via `BACKFILLER_OUTPUT_HIGH_WATER_MARK`. When the `firehose_backfill` queue exceeds this threshold, the backfiller pauses repo fetching until the indexer drains the queue. Live events are never affected by backpressure.

### Handle Resolution

Handles are resolved asynchronously after initial indexing. Actors with NULL handles are prioritized and re-checked every hour. Valid handles are re-verified every 24 hours.

### Graceful Shutdown

On SIGTERM or SIGINT, wintermute:
1. Stops accepting new events
2. Drains all in-flight work
3. Saves cursor positions
4. Exits cleanly

### Reconciliation

Every writer takes a shared per-actor advisory lock (`hashtext(did)`) and
reads the actor's fence, boundary, and generation from the `wintermute`
schema before it writes; `reindex_did` takes the exclusive lock, so a
writer cannot check "no fence", pause, and commit after the fence is
installed. Work for a fenced actor is deferred and retried; work at or
below the persisted boundary is dropped, deletes included; work stamped
with an older generation (or none, once the actor has one) is dropped and
the actor's repository is fetched again under the current generation.
Every job carries the generation captured before its data was obtained
(relay sequence for firehose jobs; host and fetch time for backfill jobs).

`wintermute.did_progress` records each actor's highest applied revision
and the last commit applied, including commits that changed no record. A
reconciliation fetches the export and a fresh, complete frontier from the
PDS, persists the boundary (the greatest of the previous boundary, the
frontier, the export's revision, and the PDS's exposed maximum) with a new
generation before any change, then deletes phantoms, overwrites differing
records, and inserts missing ones. What is indexed is read from `record`,
from the tables of follows, blocks, list items and list blocks, and from
their remembered duplicates, and read again afterwards: if anything still
differs, the run fails and the actor stays fenced. When the boundary exceeds the export's
revision the run ends in the recovery branch: the application fence is
released so the PDS's recovery commit can be applied, and
`--verify-recovery` checks that `did_progress.last_commit_cid` names it
before the PDS mutation fence is released. Otherwise the fence is
released at once. A run with a complete history also clears the actor's
remembered graph revisions, which the boundary replaces.
`reindex_did --requested` lists the actors waiting for a reconciliation. The
`indexer_admission_total{outcome}` metric counts gate outcomes.

### Recovery

Fjall queues are durable and survive crashes. On restart, wintermute:
1. Resumes firehose from saved cursor
2. Continues processing queued backfill work
3. Reprocesses any in-flight records that weren't acknowledged

## Requirements

### System Requirements

- **Memory**: 8GB minimum, 32GB+ recommended for full network indexing
- **Storage**: 100GB+ for Fjall queues during backfill
- **CPU**: 8+ cores recommended for parallel processing

### PostgreSQL

Requires a PostgreSQL database with the bsky dataplane schema. Tables include:
- `actor`, `profile`, `profile_agg`
- `post`, `post_agg`
- `like`, `repost`, `follow`
- `actor_block`, `list`, `list_item`, `list_block`
- `feed_generator`, `labeler`, `starter_pack`
- `thread_gate`, `post_gate`
- `notification`, `label`
- `record`, `sub_state`
- `verification`
- `calendar_event`, `calendar_rsvp`

## Running the database-backed tests

`indexer::tests` and `ingester::tests` write to a real PostgreSQL that carries the
appview dataplane schema. They read `DATABASE_URL` and default to
`postgresql://postgres:postgres@localhost:5432/bsky_test`. A snapshot of that schema
lives in [`tests/schema/appview.sql`](tests/schema/appview.sql); CI applies it to a
stock `postgres:17` container before `cargo test`, and you can do the same locally:

```bash
docker run -d --name wintermute-pg -e POSTGRES_PASSWORD=postgres \
  -e POSTGRES_DB=bsky_test -p 5432:5432 postgres:17
until docker exec wintermute-pg pg_isready -U postgres -d bsky_test; do sleep 1; done
docker exec -i wintermute-pg psql -U postgres -d bsky_test -v ON_ERROR_STOP=1 \
  < rsky-wintermute/tests/schema/appview.sql

DATABASE_URL=postgresql://postgres:postgres@localhost:5432/bsky_test \
  cargo test -p rsky-wintermute
```

The snapshot creates every object in `public` (the `bsky.` qualifiers from the dump
are stripped) so the tests' default URL works without a `search_path` option.
Production runs the same tables in schema `bsky` with `search_path=bsky` set on the
connection string; wintermute's queries are unqualified, so both layouts behave the
same. A few tests (`test_live_label_stream`, the hubble `getRepo` fetch) hit the
network and are `#[ignore]`d.

### Regenerating the schema snapshot

The file is a cleaned `pg_dump` of a database migrated with the
[blacksky-algorithms/atproto](https://github.com/blacksky-algorithms/atproto) fork's
`packages/bsky` kysely migrations (currently `_20260816T120000000Z`). When those
migrations change, redump from any database at the new migration head:

```bash
pg_dump --schema-only --no-owner --no-privileges --no-comments -n bsky appview_db \
  > appview-bsky.sql
```

Then, to produce `tests/schema/appview.sql`: drop the `\restrict`/`\unrestrict`
lines, the `SET ...`/`SELECT pg_catalog.set_config(...)` preamble and
`CREATE SCHEMA bsky;`; strip the `bsky.` schema qualifier from every identifier
(including the `nextval('bsky....')` defaults); prepend
`CREATE EXTENSION IF NOT EXISTS pg_trgm;` for the trigram indexes; keep the
provenance header up to date; and do not include any rows (in particular the
`kysely_migration` rows). Verify with the docker commands above before committing.

The space-record and audience tables at the end of that file come from
migration `_20261217T120000000Z`. They were added by hand and stay that way
until a dump includes them.

## License

rsky-wintermute is released under the [Apache License 2.0](../LICENSE).
