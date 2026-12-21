# rsky-daemon

Syncer for AT Protocol permissioned data, as a library and a service. It pulls
each member's permissioned repo from their PDS, verifies it, and indexes it so a
space can be read as one whole.

`rsky-daemon --help` lists every setting. Each can be given as an option or as
an environment variable.

## Metrics

`/metrics` and `/_health` are served with the other routes. With
`DAEMON_METRICS_PORT` set they are also served alone on that port, on every
interface, for a scraper on another host.

## Stream

What is held can be served as `network.bsky.jetstream.spaces.subscribeEvents`.

- `DAEMON_STREAM_BIND`: address to serve it on, which must be one of a private
  network. The database keeps the stream from the first time this is set, also
  while it is not served.
- `DAEMON_STREAM_SUBSCRIBER_DIDS`: DIDs that may subscribe.
- `DAEMON_RELAY_URLS`: the relays to read account and identity events from,
  separated by commas. A daemon that serves the stream needs at least one. The
  daemon reads all of them at the same time and saves a cursor for each, so an
  event one relay does not carry is still read from another.

How the daemon uses those events:

- An account's PDS announces on a relay when the account is deactivated, taken
  down, deleted or active again. The daemon then asks that PDS directly for
  the account's status.
- An account and its records are deleted when a relay says the account is
  deleted and one of these also holds: its PDS says the same, its PDS has no
  such account, or its DID document names no PDS.
- While the PDS cannot be reached, the account is kept and checked again every
  hour.
- A PDS that lacks an account, with no relay event saying why, may have lost
  it. The account's records are kept.
- On an identity event, the daemon resolves the account's DID document again
  and asks its PDS.
- If a newer event arrives while the daemon waits for a PDS to answer, the
  answer is discarded and the PDS is asked again.
- When the daemon cannot resume a relay from its saved cursor, or cannot parse
  an account event, it asks the PDS of every account once.

A daemon that keeps the stream also keeps records an account's move leaves
behind. The first time it reads from the new PDS, it keeps the records that PDS
lacks for a writer, and the writers that PDS does not list for a space. On
later reads, whatever that PDS lacks is deleted, except what was kept on the
first read. A deleted record, space or account, or a writer removed from the
space, is deleted as always.

Do not restore this database from a backup; start with an empty one.
