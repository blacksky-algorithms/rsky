# rsky-reaper

An AT Protocol **purge service**: it deletes a user's own records, in the user's own space repos, at
the time the user asked for.

> **Status: early.**
> The service runs, enrols accounts, and deletes what their purge records name.
> It has not been deployed anywhere, and nobody appears to have built an OAuth-authenticated,
> unattended deletion service for ATProto before, so expect the first deployment to find things
> this one does not anticipate.

## The problem

An atproto record never goes away on its own. There is no expiry, no time-to-live and no scheduled
deletion anywhere in the protocol — a record stays in its repository until somebody deletes it, and
nothing in atproto will ever be that somebody.

Applications have noticed. A survey of 10,650 published lexicon schemas finds 68 record types
carrying an expiry-shaped field, 45 of them spelled `expiresAt`. Every one of them means *stop
treating this as current*, and not one of them causes a deletion, because nothing in atproto can. A
"story" record that declared a life of 1440 minutes was still sitting in its author's repository,
blob and all, eleven months later. That is not a bug in the app that wrote it — it did the only
thing available.

This matters most where the data is not public. Spaces exist so somebody can share something with a
bounded audience, and the things people share with a bounded audience are frequently the things
they most want to stop existing.

## The two moments

The common mistake is to think there is one event. There are two.

| | **Expiry** | **Purge** |
|---|---|---|
| What happens | readers stop showing it | the record is deleted |
| Who acts | every reader | one actor: the author's repo, through this service |
| Field | `expiresAt`, declared by each record type | `purgeAt`, in a record beside it |
| If nothing honours it | the record is shown | the record stays |
| Reversible | yes | **no** |

`rsky-reaper` implements the second. It does not touch the first, which is an existing convention
with 45 implementors and is every reader's job.

## How it works

A client writes a small record beside the one it wants deleted:

```json
{
  "$type": "community.blacksky.purge.record",
  "collection": "community.blacksky.status.text",
  "rkey": "self",
  "cid": "bafyrei…",
  "purgeAt": "2026-12-27T12:00:00.000Z",
  "createdAt": "2026-12-24T12:00:00.000Z"
}
```

The subject is named by its parts, not by a URI, and resolved relative to the purge record's own
location — same repo, same space. There is nothing for it to disagree with, which is most of why it
has that shape: every delete traces to an instruction written by the same account, in the same repo,
under the same authorization.

The service then, for each enrolled account, forever:

1. enumerates the account's spaces with `com.atproto.space.listSpaces`;
2. enumerates its purge records with `com.atproto.space.listRecords` — **the source of truth**, run
   on a bounded cycle, because a host may truncate its operation log and in the 0016 beta a
   truncated log is not an error, just a page that is silently short;
3. keeps up cheaply in between with `com.atproto.space.listRepoOps?since=<rev>`;
4. at `purgeAt` plus a grace margin, deletes the subject and the instruction together in one
   `com.atproto.space.applyWrites` — one commit, one revision, one op pair for every syncer to see.

## What it is not

- **Not a syncer.** It holds no space credential, is in no writer set, is named in no policy. A
  space host that has never heard of it behaves identically. A syncer's extra power is reading other
  people's repos, and this service could not delete anything it found there anyway.
- **Not able to purge anybody else's records.** Not the space authority's, not a member's, not on
  anyone's behalf. A write names the repo it targets and that repo must be the authenticated one —
  which makes this impossible rather than merely forbidden.
- **Not a deniability mechanism.** It removes a record from the network's current state. It does not
  unsay it. Anyone who held a space credential while the record existed may have kept a copy.
- **Not an XRPC service.** It serves no method and nobody calls it. Being a confidential OAuth
  client, it does serve the three documents every confidential OAuth client serves — its client
  metadata, its public keys, and the redirect a user's browser returns to — and nothing past them.

## Enrolment

One OAuth authorization, once, by hand, in a browser. That grant *is* the registration: there is no
method to call, nothing to register and no PDS to tell. Revoking it from the account's own
application list is the whole of un-enrolling.

The grant asks for `read_self` and never `read` — `read` would hand the service the key to every
repo in the space, including the repos of people who never enrolled it, in exchange for no
capability it needs.

## Running it

Two files matter, and they are not alike.

**The client key** (`REAPER_CLIENT_KEY_PATH`) is an ES256 private key as a JWK — a P-256 key with
its `d` present.
It is what this client authenticates with.
Replacing it without publishing the new one first ends **every** enrolment at once, because an
authorization server revokes any session whose key has left the client's published metadata.

**The database** (`REAPER_DB_PATH`) holds the enrolments: one refresh token and one session key per
account.
Nothing can re-derive them.
Losing the file means every user must authorize the service again, by hand, and nothing in the
protocol will tell them so.

Everything else the service holds is a cache and is rebuilt by reading the purge records again.

```sh
rsky-reaper   --public-url https://reaper.example.com   --client-key-path /etc/reaper/client.jwk   --db-path /var/lib/reaper/reaper.db   --space-type community.blacksky.status   --collection community.blacksky.status.text
```

`rsky-reaper --help` lists the rest; every flag has a `REAPER_`-prefixed environment variable.

The scope it asks accounts for is **derived** from `--space-type` and `--collection` rather than
configured directly, because the parts that are easy to get wrong are the parts you would have to
type.
Naming no space type asks for every one, which is the widest grant the protocol can express and
should be a deliberate choice.
The service refuses to start on a grant it would refuse to accept.
The granted scope is checked again when an account enrols, and a grant carrying `manage` —
authority over the space itself, up to deleting it — is refused to the user's face rather
than quietly left unused.

### What it serves

| Path | For |
|---|---|
| `/client-metadata.json` | the authorization server, which fetches it at the `client_id` |
| `/jwks.json` | the same, for the client's public key |
| `/enroll?account=<handle or did>` | a person starting an enrolment |
| `/oauth/callback` | the browser coming back from one |
| `/_health` | an operator, and anyone wanting the shortest fuse this deployment can honour |

Nothing calls it on a schedule.
While it is down nobody can enrol; existing enrolments are untouched, nothing lapses, and the
schedule keeps running.

### Running more than one

Don't, yet — not of the same deployment.
Multi-tenant is not multi-instance: one process serving many accounts is fine, two processes
serving the **same** account are not, because a refresh token rotates and is single use.
A second instance needs shared implementations of the session lock and the DPoP nonce cache first.

## Operating it

The user cannot be told anything.
There is no channel from a purge service back to the account whose records it failed to delete, so
the operator is the only one who can act on any of the following.

- **A refused delete** is logged with the account, the space, the subject and whether it is worth
  retrying.
- **An entry the service has given up on** is written to the `abandoned` table rather than
  dropped: it is a record its author believes is scheduled for deletion and which will now never be
  deleted.
  An entry is given up on when a refusal cannot be fixed by retrying, or when it has been failing
  for longer than `--give-up-after-seconds` (a week by default).
  Setting that to `0` retries for as long as the service runs, which is a choice worth making
  deliberately: a retry nobody is watching looks exactly like working.
- **A lost enrolment** — revoked, expired, or the account moved — is marked rather than removed, so
  it is still visible as something that stopped and when.
- **An unusable purge record** is always a fault in whatever wrote it, and never clears by itself.

## Specification

BOSS-2 — *AT Protocol Record Purging*.

https://github.com/blacksky-algorithms/blacksky-proposals/blob/master/boss/2/README.md

Nothing in it is Blacksky-specific.
An NSID's authority names whoever **defined** a lexicon, not who may use it, in the same way that accounts outside Bluesky publish `app.bsky.feed.post` records.
Anyone may write `community.blacksky.purge.record` records, on any PDS, in any space, and anyone may run a service that acts on them.

## Licence

Apache-2.0, as the rest of the workspace.
