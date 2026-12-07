# Reference vectors

STAR archives written by the reference implementation — `@atproto/space` and
`@atproto/star`, the packages the reference PDS 0.6.x uses — and read back by
`rsky-space/tests/reference_vectors.rs`.

Our own encoder and decoder agreeing with each other says nothing about either
agreeing with the reference: that is how the space meta archive's section order
was wrong in both directions at once. These vectors are the outside check.

To regenerate (needs Node and network):

    cd scripts/reference-vectors
    npm ci          # or: npm install
    npm run gen

The archives land in `rsky-space/tests/fixtures/reference-0.1.1/`, with
`manifest.json` recording what each one holds and which package versions wrote
it. Both the archives and the manifest are committed, so the Rust test needs
neither Node nor the network.

Bumping the pinned versions is a deliberate act: regenerate, read the diff, and
treat any byte change as a wire-format change to understand before accepting.
