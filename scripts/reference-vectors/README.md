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

## The live fixtures

`live-repo.star` and `live-space-meta.star` were not written by the codec
packages: a running reference PDS 0.6.5 served them, over the wire, from
`getRepo` and `exportSpaceMeta`. They check that the server emits the format,
not just that the codec can.

`gen.mjs` cannot reproduce them. To make them again, build the reference image
and drive it:

1. `git clone --depth 1 --branch '@atproto/pds@0.6.5' https://github.com/bluesky-social/atproto`
2. `docker buildx bake pds` in that checkout, which tags `pds:local`.
3. Run a PLC directory stub that serves `#atproto_kem` in the DID document, and
   start the image against it.
4. Create an account, then a space, then a record, then members; export both
   archives.

Four things cost time the first time round, so they are written down here:

- **The PDS needs `#atproto_kem` in the DID document** for space credentials.
  It puts the key in the genesis operation itself, so a PLC stub only has to
  serve it back as a second `verificationMethod` with id `#atproto_kem` and
  type `Multikey` (`ATPROTO_KEM_VERIFICATION_METHOD_TYPES` also allows
  `EcdsaSecp256r1VerificationKey2019`).
- **`PDS_JWT_SECRET` and `PDS_DPOP_SECRET` must be 64-character hex**, and the
  data directory must be mounted, or the container exits at startup.
- **`authorizeSpaceSync` answers `SpaceNotFound` when it means "not
  authorized"**, deliberately, so that a space's existence cannot be probed.
  An unauthenticated syncer with no delegation token can only authorize against
  a space whose policy has `publicRead: true`.
- **The `atproto-space-audience` header is a bare DID.** `spaceHostAud()`
  builds the credential's `aud` claim, which carries an `#atproto_pds`
  fragment; putting that in the header fails the server's `isDidString` check.

Spaces need no feature flag: `packages/pds/src/api/com/atproto/index.ts`
registers the space and memberspace routes unconditionally.
