# rsky-syntax: validation helpers for identifier strings

Validation logic for [atproto](https://atproto.com) identifiers - DIDs, Handles, NSIDs, and AT URIs.

[![Crate](https://img.shields.io/crates/v/rsky-syntax?logo=rust&style=flat-square&logoColor=E05D44&color=E05D44)](https://crates.io/crates/rsky-syntax)

## Space URIs

`at:space/{spaceDid}/{spaceType}/{skey}` addresses a [permissioned space](https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data), and the same URI followed by `/{authorDid}/{collection}/{rkey}` addresses a record in one. Both DIDs must be DIDs, never handles.

```rust
use rsky_syntax::aturi::{AtUri, SpaceRef};

let space = SpaceRef::parse("at:space/did:plc:asdf123/com.example.group/default")?;
let record: AtUri = space.record_uri("did:plc:user1", "com.example.post", "abc123")?;

assert!(record.is_space);
assert_eq!(record.get_author_did().as_deref(), Some("did:plc:user1"));
assert_eq!(SpaceRef::for_uri(&record.to_string())?, space);
```

## License

rsky is released under the [Apache License 2.0](../LICENSE).