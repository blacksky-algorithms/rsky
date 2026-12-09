# atproto-crates client

A second implementation's spaces client — [`atproto-space-client`][1] from
`atproto-crates` — pointed at a running rsky-pds by
`rsky-pds/tests/space_crates_client_tests.rs`.

[1]: https://tangled.org/ngerakines.me/atproto-crates

`scripts/reference-client/` already drives the reference's own
`@atproto/lex-space`. This is a different Rust implementation of 0016, by
another author, tracking the same beta: its `KID_SPACE_CREDENTIAL` is
`#atproto` and it refuses the retired `#atproto_space`, the same call rsky
makes. Two independent readers agreeing is a different claim from one.

It reads on a **space credential**, not on the session. A session read checks
nothing; on a credential the client verifies the host's record and commit MACs
against the author's `#atproto_kem` key and checks each value against its CID.
That verification is the point — proved by pointing `PLC_URL` at a dead port,
which turns the reads into "No usable KEM key" instead of passing.

## Why it is not a dev-dependency of rsky-pds

Three reasons, each sufficient:

- **The compilers differ.** atproto-crates requires rustc 1.97; rsky's own
  `rust-toolchain` pins 1.86. One workspace has one compiler. The
  `rust-toolchain.toml` here gives this directory 1.97 and leaves rsky's build
  alone.
- **The source is a git host, not crates.io.** crates.io has only 0.15.0,
  which predates the beta; the beta work is 0.16.0-rc.1, unpublished. Cargo's
  own git fetcher took over ten minutes on this repository and did not finish
  (`CARGO_NET_GIT_FETCH_WITH_CLI=true` makes it seconds). Every clean build and
  every CI job would pay that.
- **It is optional.** The test skips when this binary is absent, so nothing in
  CI or a fresh checkout needs it.

## Building it

    cd scripts/crates-client
    CARGO_NET_GIT_FETCH_WITH_CLI=true cargo build

Then `cargo test -p rsky-pds --test space_crates_client_tests`.

## Bumping the pin

The `rev` in `Cargo.toml` is deliberate: a moving branch would make the test's
subject change under it. Change it, rebuild, run the test, and read any new
failure as a wire-format disagreement to understand before accepting.
