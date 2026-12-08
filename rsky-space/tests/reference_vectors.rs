//! Archives written by the reference implementation, read back here.
//!
//! The fixtures in `tests/fixtures/reference-0.1.1` come from `@atproto/space`
//! and `@atproto/star` 0.1.1 — the packages the reference PDS 0.6.x uses — via
//! `scripts/reference-vectors/gen.mjs`. They are the check our own encoder and
//! decoder cannot give us: the two agreeing with each other says nothing about
//! either agreeing with the reference, which is how the space meta archive's
//! section order came to be wrong in both directions at once.
//!
//! The fixtures are committed, so this test needs neither Node nor a network.

use rsky_space::star::{
    decode_star, encode_star_as, Drisl, StarFraming, PROFILE_SPACE_META, PROFILE_SPACE_REPO,
};

const META: &[u8] = include_bytes!("fixtures/reference-0.1.1/space-meta.star");
const META_POLICY_ONLY: &[u8] =
    include_bytes!("fixtures/reference-0.1.1/space-meta-policy-only.star");
const REPO: &[u8] = include_bytes!("fixtures/reference-0.1.1/repo.star");

// Served by a running reference PDS 0.6.5, rather than written by the codec
// packages directly: these went over the wire from `getRepo` and
// `exportSpaceMeta`. See scripts/reference-vectors/README.md.
const LIVE_REPO: &[u8] = include_bytes!("fixtures/reference-0.1.1/live-repo.star");
const LIVE_META: &[u8] = include_bytes!("fixtures/reference-0.1.1/live-space-meta.star");

const AUTHORITY: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const ALICE: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
const BOB: &str = "did:plc:cccccccccccccccccccccccc";

fn space() -> String {
    format!("at:space/{AUTHORITY}/com.example.forum/general")
}

fn keys(bytes: &[u8]) -> Vec<String> {
    decode_star(bytes)
        .expect("the reference archive decodes")
        .pairs
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

/// The 0016 beta's meta archive has three sections in order — `policy`, the
/// policy state, then the writers — each in strict key order. `policy` sorts
/// after a `com.atproto.*` policy-state key and still leads, so the body is
/// deliberately not one ordered run. This is the reference's own output.
#[test]
fn the_reference_space_meta_archive_is_read() {
    let archive = decode_star(META).expect("the reference meta archive decodes");
    assert_eq!(
        archive.metadata.get("$type"),
        Some(&Drisl::Str(PROFILE_SPACE_META.to_string()))
    );
    assert_eq!(archive.metadata.get("ver"), Some(&Drisl::Int(1)));
    assert_eq!(archive.metadata.get("space"), Some(&Drisl::Str(space())));

    let got: Vec<&str> = archive.pairs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        got,
        vec![
            "policy".to_string(),
            format!("com.atproto.memberspace.member/{ALICE}"),
            format!("com.atproto.memberspace.member/{BOB}"),
            format!("writer/{ALICE}"),
            format!("writer/{BOB}"),
        ]
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>(),
        "the reference orders the body by section, not as one run"
    );
}

/// A writer entry carries `repoRev`, `data` and `spaceRev` (§Space meta
/// archive), which is what `listWriters` needs after a migration.
#[test]
fn a_reference_writer_entry_carries_the_beta_s_fields() {
    let archive = decode_star(META).unwrap();
    let (_, value) = archive
        .pairs
        .iter()
        .find(|(k, _)| k == &format!("writer/{ALICE}"))
        .expect("alice is in the writer set");
    let mut at = 0usize;
    let entry = Drisl::decode(value, &mut at).expect("the writer entry decodes");
    assert_eq!(
        entry.get("repoRev"),
        Some(&Drisl::Str("3mwdj00000001".to_string()))
    );
    assert_eq!(
        entry.get("spaceRev"),
        Some(&Drisl::Str("3mwdk00000001".to_string()))
    );
    assert_eq!(entry.get("data"), Some(&Drisl::Bytes(vec![1u8; 32])));
}

/// The two trailing sections may be absent.
#[test]
fn a_reference_meta_archive_may_hold_only_a_policy() {
    assert_eq!(keys(META_POLICY_ONLY), vec!["policy".to_string()]);
}

/// The repo profile is one ordered run of record paths over the whole body,
/// with no sections (§Repo serialization).
#[test]
fn the_reference_repo_archive_is_read() {
    let archive = decode_star(REPO).expect("the reference repo archive decodes");
    assert_eq!(
        archive.metadata.get("$type"),
        Some(&Drisl::Str(PROFILE_SPACE_REPO.to_string()))
    );
    assert_eq!(
        archive.metadata.get("repo"),
        Some(&Drisl::Str(ALICE.into()))
    );
    assert_eq!(
        archive
            .pairs
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        vec![
            "com.example.post/3ka",
            "com.example.post/3kb",
            "com.example.post/3kc"
        ]
    );
}

/// A record carrying a blob ref holds a CID link — DAG-CBOR tag 42 — which is
/// how every image and link in a record is stored. A reader that cannot decode
/// one cannot read any repo holding such a record, which is most of them.
/// `blob_refs_in_record` finds a blob by its `ref.$link`, so the link has to
/// reach JSON in that shape too.
#[test]
#[ignore = "bug: the archive reader does not decode CID links"]
fn a_reference_record_with_a_blob_ref_is_read() {
    let archive = decode_star(REPO).expect("the reference repo archive decodes");
    let (_, value) = archive
        .pairs
        .iter()
        .find(|(k, _)| k == "com.example.post/3kc")
        .expect("the record with a blob ref");
    let mut at = 0usize;
    let record = Drisl::decode(value, &mut at).expect("a record with a blob ref decodes");

    let json = record.to_json();
    let link = json["image"]["ref"]["$link"]
        .as_str()
        .expect("the blob ref's link reaches json as $link");
    assert_eq!(
        link, "bafkreibme22gw2h7y2h7tg2fhqotaqjucnbc24deqo72b6mkl2egezxhvy",
        "the link must be the blob's cid"
    );
    assert_eq!(json["image"]["$type"], "blob");
    assert_eq!(json["image"]["mimeType"], "image/jpeg");
}

/// Re-encoding what the reference wrote reproduces its bytes: the framing, the
/// varints, the section order and our DRISL metadata encoding all match.
#[test]
fn the_reference_archives_re_encode_byte_for_byte() {
    for (name, bytes) in [
        ("space-meta.star", META),
        ("space-meta-policy-only.star", META_POLICY_ONLY),
        ("repo.star", REPO),
    ] {
        let archive = decode_star(bytes).expect("decodes");
        let again = encode_star_as(StarFraming::Framed, &archive.metadata, &archive.pairs);
        assert_eq!(again, bytes, "{name} did not re-encode to the same bytes");
    }
}

/// What the reference refuses, we refuse: a body whose sections run backwards.
/// `readSpaceMetaStar` rejects an archive whose section is "out of place", and
/// a globally sorted body puts `policy` after the policy state.
#[test]
fn a_reference_meta_archive_sorted_as_one_run_is_refused() {
    let archive = decode_star(META).unwrap();
    let mut pairs = archive.pairs.clone();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    assert_ne!(pairs, archive.pairs, "sorting must change the order");
    let globally_sorted = encode_star_as(StarFraming::Framed, &archive.metadata, &pairs);
    assert!(
        decode_star(&globally_sorted).is_err(),
        "a globally sorted meta body must be refused"
    );
}

/// Archives a running reference PDS 0.6.5 actually served. The codec vectors
/// above check the format; these check that the server emits it, with a meta
/// archive whose three sections are all populated — a policy, two members and
/// the authority's own writer entry.
#[test]
fn archives_a_live_reference_pds_served_are_read() {
    assert_eq!(
        decode_star(LIVE_REPO)
            .expect("the live repo archive decodes")
            .pairs
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        vec!["com.example.post/3kfirst"]
    );

    let meta = decode_star(LIVE_META).expect("the live meta archive decodes");
    let keys: Vec<&str> = meta.pairs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys.len(), 4, "policy, two members, one writer: {keys:?}");
    assert_eq!(keys[0], "policy", "the policy section leads: {keys:?}");
    assert!(
        keys[1].starts_with("com.atproto.memberspace.member/")
            && keys[2].starts_with("com.atproto.memberspace.member/"),
        "the policy state follows the policy: {keys:?}"
    );
    assert!(keys[1] < keys[2], "members in key order: {keys:?}");
    assert!(
        keys[3].starts_with("writer/"),
        "the writers come last: {keys:?}"
    );
}
