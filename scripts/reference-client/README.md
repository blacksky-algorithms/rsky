# Reference client

The reference implementation's own spaces client — [`@atproto/lex-space`][1],
the package `@atproto/pds` 0.6.x ships — pointed at a running rsky-pds by
`rsky-pds/tests/space_reference_client_tests.rs`.

[1]: https://www.npmjs.com/package/@atproto/lex-space

`rsky-pds/tests/space_interop_tests.rs` covers the other direction: rsky as a
syncer reading from the reference PDS, with the requests written by us. Our
own client agreeing with our own server says as little as our own encoder
agreeing with our own decoder — which is how the space meta archive's section
order came to be wrong in both directions at once. Here the reference does all
the protocol work and rsky only answers: `read-space.mjs` hands
`SpaceReader.openSpace` a delegation-token provider and a DID resolver, and
the client exchanges the token for a space credential, signs each credential
use (RFC 9421), and verifies the record and commit MACs itself.

To install:

    cd scripts/reference-client
    npm ci          # or: npm install

Then `cargo test -p rsky-pds --test space_reference_client_tests`. Without Node
or `node_modules` the test says it skipped and passes, as the Docker-gated
tests do, so a fresh checkout does not need this. CI's `space-interop` job
installs the client and sets `SPACE_REFERENCE_CLIENT_REQUIRED`, which makes a
missing client a failure there.

## How the client finds the PDS

It does not take a base URL. `SpaceReader.openSpace` takes a space ref and a
DID resolver, and reads the PDS out of the authority's DID document. So the
test republishes the account's document in its own PLC with `#atproto_pds`
naming the port it actually serves on: rsky publishes `PDS_HOSTNAME`, which
nothing in the test can reach.

## Bumping the pinned version

Deliberate, as with the vectors: change `package.json`, reinstall, run the
test, and read any new failure as a wire-format change to understand before
accepting.
