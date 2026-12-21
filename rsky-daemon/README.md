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
- `DAEMON_RELAY_URLS`: the relays whose account and identity events are heard,
  separated by commas, of which a daemon that serves the stream needs at least
  one. All are heard at the same time, each from where it was left, so what
  one relay does not carry is still heard on another. An account's host says there
  when the account is deactivated, taken down, deleted or active again, and is
  then asked itself. An account is deleted, and its records with it, when a
  relay says so and its host answers the same or has no such account, or its
  DID document names no host. While
  its host cannot be asked, it is kept and asked about again every hour. A host
  that merely lacks an account it said nothing of on the relay may have lost
  it, so its records are kept. An identity event has the account's DID
  document resolved anew and its host asked. An answer that was awaited while
  more was heard of the account is not taken, and its host is asked again.
  When a relay cannot be heard from where it was left, or an account event
  cannot be read, the host of every account is asked once.

A daemon that keeps the stream also keeps what an account's move leaves behind:
records that the new host of a writer lacks, or writers that the new host of a
space does not list, the first time that host is read. After that, what the
host lacks is deleted, except what was kept before. A deleted record, space or account, or a writer removed
from the space, is deleted as always.

Do not restore this database from a backup; start with an empty one.
