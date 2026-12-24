# rsky-reaper

An AT Protocol **purge service**: it deletes a user's own records, in the user's own space repos, at
the time the user asked for.

> **Status: under construction.** The crate is being built in reviewable stages and does not run
> yet. This README describes what it is for and how it will work; it will grow as the pieces land.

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

## Specification

BOSS-2 — *AT Protocol Record Purging*.

https://github.com/blacksky-algorithms/blacksky-proposals/blob/master/boss/2/README.md

Nothing in it is Blacksky-specific.
An NSID's authority names whoever **defined** a lexicon, not who may use it, in the same way that accounts outside Bluesky publish `app.bsky.feed.post` records.
Anyone may write `community.blacksky.purge.record` records, on any PDS, in any space, and anyone may run a service that acts on them.

## Licence

Apache-2.0, as the rest of the workspace.
