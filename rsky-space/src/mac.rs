//! Response MACs (proposal §Requesting a MAC, §Commit MAC, §Record MAC).
//!
//! Space repos authenticate commits and records with a MAC rather than a
//! signature, so a leaked response proves nothing to a third party. A MAC is
//! an RFC 9421 HTTP message signature using `hmac-sha256`, keyed by the
//! per-request shared secret of [`crate::kem`].
//!
//! The syncer asks for one with `Accept-Signature`, whose `tag` names a
//! profile; the host answers with the header the profile covers -- an
//! `Atproto-Space-Commit` or `Atproto-Space-Record` structured-field dictionary
//! -- and `Signature-Input` / `Signature` under the requested label and
//! parameters. This follows the reference (`@atproto/space` `mac.ts`) byte for
//! byte.
//!
//! The 2026-10-29 alpha's `Atproto-Space-Want-Mac` / `Atproto-Space-Mac`
//! scheme is [`crate::response_mac`], kept for alpha syncers.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sfv::{BareItem, Dictionary, FieldType as _, InnerList, Item, ListEntry, Parameters, Parser};
use subtle::ConstantTimeEq;

use crate::error::{Result, SpaceError};

const MAC_ALG: &str = "hmac-sha256";
/// The label a syncer here requests its MAC under. A host answers under the
/// label requested; a syncer finds the MAC by its tag.
const MAC_LABEL: &str = "mac";
/// The parameters a host fulfills: the key share, the profile's tag, and
/// optionally the algorithm.
const MAC_REQUEST_PARAMS: [&str; 3] = ["keyid", "tag", "alg"];

/// A MAC profile: what the MAC covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacProfile {
    /// `atproto-space-commit`, covering `Atproto-Space-Commit`.
    Commit,
    /// `atproto-space-record`, covering `Atproto-Space-Record`.
    Record,
}

impl MacProfile {
    /// The profile's tag, which is also the name of the header it covers.
    pub fn tag(self) -> &'static str {
        match self {
            MacProfile::Commit => "atproto-space-commit",
            MacProfile::Record => "atproto-space-record",
        }
    }
}

/// A MAC request, as the host reads it from `Accept-Signature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacRequest {
    pub label: String,
    /// The syncer's key share (HPKE `enc`), as a `did:key`.
    pub key_share: String,
    /// The requested signature parameters, serialized; the MAC uses them as
    /// given.
    pub signature_params: String,
}

/// A commit's fields, as the `Atproto-Space-Commit` header carries them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFields {
    pub ver: i64,
    pub repo: String,
    pub space: String,
    pub rev: String,
    pub data: [u8; 32],
}

/// The headers of a MAC'd response: the covered header and the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacHeaders {
    /// The covered header's name, lower-case (the profile's tag).
    pub covered_name: &'static str,
    pub covered: String,
    pub signature_input: String,
    pub signature: String,
}

/// A response's headers, as a syncer checks them.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResponseHeaders<'a> {
    pub covered: Option<&'a str>,
    pub signature_input: Option<&'a str>,
    pub signature: Option<&'a str>,
}

fn refused(reason: impl Into<String>) -> SpaceError {
    SpaceError::BadHttpSignature(reason.into())
}

fn sf_string(value: &str) -> Result<BareItem> {
    sfv::String::from_string(value.to_string())
        .map(BareItem::String)
        .map_err(|_| refused(format!("not a structured-field string: {value}")))
}

/// The profile's covered component: its header, flagged `sf`.
fn components(profile: MacProfile) -> InnerList {
    let mut params = Parameters::new();
    params.insert(sfv::key_ref("sf").to_owned(), BareItem::Boolean(true));
    InnerList::new(vec![Item::with_params(
        BareItem::String(sfv::string_ref(profile.tag()).to_owned()),
        params,
    )])
}

fn serialize_inner_list(list: &InnerList) -> String {
    vec![ListEntry::InnerList(list.clone())]
        .serialize()
        .unwrap_or_default()
}

/// The signature base (RFC 9421 §2.5): the covered header, then
/// `@signature-params`.
fn signature_base(profile: MacProfile, covered: &str, signature_params: &str) -> Vec<u8> {
    let component = &components(profile).items[0];
    format!(
        "{}: {}\n\"@signature-params\": {signature_params}",
        component.serialize(),
        covered.trim()
    )
    .into_bytes()
}

fn hmac_sha256(secret: &[u8; 32], base: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("any key length");
    mac.update(base);
    mac.finalize().into_bytes().into()
}

fn parse_dictionary(value: &str, name: &str) -> Result<Dictionary> {
    Parser::new(value)
        .parse()
        .map_err(|_| refused(format!("malformed {name} header")))
}

/// The one member of `dictionary` that is an inner list tagged `tag`; `None`
/// if there is none, an error if there are several.
fn tagged<'a>(dictionary: &'a Dictionary, tag: &str) -> Result<Option<(&'a str, &'a InnerList)>> {
    let mut found = dictionary.iter().filter_map(|(label, entry)| match entry {
        ListEntry::InnerList(list)
            if matches!(list.params.get("tag"), Some(BareItem::String(t)) if t.as_str() == tag) =>
        {
            Some((label.as_str(), list))
        }
        _ => None,
    });
    let first = found.next();
    if found.next().is_some() {
        return Err(refused(format!("more than one signature tagged \"{tag}\"")));
    }
    Ok(first)
}

fn covers_exactly(list: &InnerList, profile: MacProfile) -> bool {
    let bare = InnerList::new(list.items.clone());
    serialize_inner_list(&bare) == serialize_inner_list(&components(profile))
}

/// The syncer's `Accept-Signature` value asking for a `profile` MAC keyed by
/// `key_share`.
pub fn format_mac_request(profile: MacProfile, key_share: &str) -> String {
    let mut list = components(profile);
    if let Ok(keyid) = sf_string(key_share) {
        list.params.insert(sfv::key_ref("keyid").to_owned(), keyid);
    }
    list.params.insert(
        sfv::key_ref("tag").to_owned(),
        BareItem::String(sfv::string_ref(profile.tag()).to_owned()),
    );
    format!("{MAC_LABEL}={}", serialize_inner_list(&list))
}

/// The MAC requested for `profile` in `Accept-Signature`, checked as one the
/// host can fulfill; `None` when no request has the profile's tag.
pub fn parse_mac_request(value: &str, profile: MacProfile) -> Result<Option<MacRequest>> {
    let requests = parse_dictionary(value, "Accept-Signature")?;
    let Some((label, list)) = tagged(&requests, profile.tag())? else {
        return Ok(None);
    };
    if !covers_exactly(list, profile) {
        return Err(refused(format!(
            "MAC must cover exactly {}",
            serialize_inner_list(&components(profile))
        )));
    }
    for name in list.params.keys() {
        if !MAC_REQUEST_PARAMS.contains(&name.as_str()) {
            return Err(refused(format!(
                "unsupported MAC parameter: {}",
                name.as_str()
            )));
        }
    }
    match list.params.get("alg") {
        None => {}
        Some(BareItem::String(alg)) if alg.as_str() == MAC_ALG => {}
        Some(_) => return Err(refused(format!("MAC algorithm must be {MAC_ALG}"))),
    }
    let key_share = match list.params.get("keyid") {
        Some(BareItem::String(keyid))
            if rsky_syntax::did::ensure_valid_did(keyid.as_str()).is_ok() =>
        {
            keyid.as_str().to_string()
        }
        _ => return Err(refused("missing or malformed keyid")),
    };
    Ok(Some(MacRequest {
        label: label.to_string(),
        key_share,
        signature_params: serialize_inner_list(list),
    }))
}

/// The response headers for `commit`, MAC'd as `request` asked.
pub fn commit_mac_headers(
    commit: &CommitFields,
    request: &MacRequest,
    shared_secret: &[u8; 32],
) -> Result<MacHeaders> {
    let mut fields = Dictionary::new();
    let mut put = |key: &'static str, value: BareItem| {
        fields.insert(
            sfv::key_ref(key).to_owned(),
            ListEntry::Item(Item::new(value)),
        );
    };
    put(
        "ver",
        BareItem::Integer(
            sfv::Integer::try_from(commit.ver)
                .map_err(|_| refused("commit version out of range"))?,
        ),
    );
    put("repo", sf_string(&commit.repo)?);
    put("space", sf_string(&commit.space)?);
    put("rev", sf_string(&commit.rev)?);
    put("data", BareItem::ByteSequence(commit.data.to_vec()));
    mac_headers(MacProfile::Commit, &fields, request, shared_secret)
}

/// The response headers for the record `uri` with `cid`, MAC'd as `request`
/// asked.
pub fn record_mac_headers(
    uri: &str,
    cid: &str,
    request: &MacRequest,
    shared_secret: &[u8; 32],
) -> Result<MacHeaders> {
    let mut fields = Dictionary::new();
    fields.insert(
        sfv::key_ref("uri").to_owned(),
        ListEntry::Item(Item::new(sf_string(uri)?)),
    );
    fields.insert(
        sfv::key_ref("cid").to_owned(),
        ListEntry::Item(Item::new(sf_string(cid)?)),
    );
    mac_headers(MacProfile::Record, &fields, request, shared_secret)
}

fn mac_headers(
    profile: MacProfile,
    fields: &Dictionary,
    request: &MacRequest,
    shared_secret: &[u8; 32],
) -> Result<MacHeaders> {
    let covered = fields
        .serialize()
        .ok_or_else(|| refused("covered header does not serialize"))?;
    let mac = hmac_sha256(
        shared_secret,
        &signature_base(profile, &covered, &request.signature_params),
    );
    let label = &request.label;
    Ok(MacHeaders {
        covered_name: profile.tag(),
        covered,
        signature_input: format!("{label}={}", request.signature_params),
        signature: format!("{label}=:{}:", STANDARD.encode(mac)),
    })
}

/// Verify a response's commit MAC, and that its header describes `commit`.
pub fn verify_commit_mac(
    commit: &CommitFields,
    key_share: &str,
    shared_secret: &[u8; 32],
    headers: ResponseHeaders<'_>,
) -> Result<()> {
    let fields = verify_mac(MacProfile::Commit, key_share, shared_secret, headers)?;
    let matches = bare_item(&fields, "ver").and_then(BareItem::as_integer)
        == sfv::Integer::try_from(commit.ver).ok()
        && string_field(&fields, "repo") == Some(commit.repo.as_str())
        && string_field(&fields, "space") == Some(commit.space.as_str())
        && string_field(&fields, "rev") == Some(commit.rev.as_str())
        && bare_item(&fields, "data").and_then(BareItem::as_byte_sequence)
            == Some(&commit.data[..]);
    if !matches {
        return Err(refused("commit does not match its MAC"));
    }
    Ok(())
}

/// Verify a response's record MAC, and that its header names `uri` and `cid`.
pub fn verify_record_mac(
    uri: &str,
    cid: &str,
    key_share: &str,
    shared_secret: &[u8; 32],
    headers: ResponseHeaders<'_>,
) -> Result<()> {
    let fields = verify_mac(MacProfile::Record, key_share, shared_secret, headers)?;
    if string_field(&fields, "uri") != Some(uri) || string_field(&fields, "cid") != Some(cid) {
        return Err(refused("record does not match its MAC"));
    }
    Ok(())
}

/// Check the `profile` MAC in `headers`, answering the fields of the header it
/// covers.
fn verify_mac(
    profile: MacProfile,
    key_share: &str,
    shared_secret: &[u8; 32],
    headers: ResponseHeaders<'_>,
) -> Result<Dictionary> {
    let (Some(signature_input), Some(signature)) = (headers.signature_input, headers.signature)
    else {
        return Err(refused("missing or malformed signature headers"));
    };
    let inputs = parse_dictionary(signature_input, "Signature-Input")?;
    let Some((label, list)) = tagged(&inputs, profile.tag())? else {
        return Err(refused(format!(
            "no signature tagged \"{}\"",
            profile.tag()
        )));
    };
    if !covers_exactly(list, profile) {
        return Err(refused(format!(
            "MAC must cover exactly {}",
            serialize_inner_list(&components(profile))
        )));
    }
    match list.params.get("keyid") {
        None => {}
        Some(BareItem::String(keyid)) if keyid.as_str() == key_share => {}
        Some(_) => return Err(refused("keyid does not match the request")),
    }
    match list.params.get("alg") {
        None => {}
        Some(BareItem::String(alg)) if alg.as_str() == MAC_ALG => {}
        Some(_) => return Err(refused(format!("signature algorithm must be {MAC_ALG}"))),
    }
    let signatures = parse_dictionary(signature, "Signature")?;
    let mac = match signatures.get(label) {
        Some(ListEntry::Item(Item {
            bare_item: BareItem::ByteSequence(bytes),
            ..
        })) => bytes,
        _ => return Err(refused("missing or malformed signature headers")),
    };
    let covered = headers
        .covered
        .ok_or_else(|| refused(format!("missing or malformed {} header", profile.tag())))?;
    let fields = parse_dictionary(covered, profile.tag())?;
    // The `sf` flag covers the header as re-serialized from its parsed form.
    let normalized = fields
        .serialize()
        .ok_or_else(|| refused(format!("malformed {} header", profile.tag())))?;
    let expected = hmac_sha256(
        shared_secret,
        &signature_base(profile, &normalized, &serialize_inner_list(list)),
    );
    if !bool::from(expected.ct_eq(mac.as_slice())) {
        return Err(refused("MAC does not match"));
    }
    Ok(fields)
}

/// A dictionary member's value, ignoring any parameters.
fn bare_item<'a>(fields: &'a Dictionary, key: &str) -> Option<&'a BareItem> {
    match fields.get(key) {
        Some(ListEntry::Item(item)) => Some(&item.bare_item),
        _ => None,
    }
}

fn string_field<'a>(fields: &'a Dictionary, key: &str) -> Option<&'a str> {
    bare_item(fields, key)
        .and_then(BareItem::as_string)
        .map(|value| value.as_str())
}

/// Ported from the reference's `mac.test.ts`.
#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use hmac::{Hmac, Mac};

    // Only ever parsed: these tests choose the shared secret.
    const KEY_SHARE: &str = "did:key:zDnaExample";
    const SPACE: &str = "at:space/did:example:space/app.bsky.group/test";
    const CID_A: &str = "bafyreidefdycgbfy3oglcb6ism3eqhyp5llsrpzxjsuac2gsy4mtrtx244";
    const CID_B: &str = "bafyreidpw4cbv6gr4ukh33z23pvvrpr3wi4gnpmi4doamlsl3sa4rgri2a";
    const SECRET: [u8; 32] = [7; 32];

    fn uri() -> String {
        format!("{SPACE}/did:example:alice/app.bsky.feed.post/1")
    }

    fn commit_request() -> String {
        format!(
            "mac=(\"atproto-space-commit\";sf);keyid=\"{KEY_SHARE}\";tag=\"atproto-space-commit\""
        )
    }

    fn commit_params() -> String {
        commit_request()["mac=".len()..].to_string()
    }

    fn commit() -> CommitFields {
        CommitFields {
            ver: 1,
            repo: "did:example:alice".to_string(),
            space: SPACE.to_string(),
            rev: "3kbcq3p7ad400".to_string(),
            data: [1; 32],
        }
    }

    fn hmac(base: &str) -> String {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&SECRET).unwrap();
        mac.update(base.as_bytes());
        STANDARD.encode(mac.finalize().into_bytes())
    }

    fn request(profile: MacProfile) -> MacRequest {
        parse_mac_request(&format_mac_request(profile, KEY_SHARE), profile)
            .unwrap()
            .unwrap()
    }

    fn headers(mac: &MacHeaders) -> ResponseHeaders<'_> {
        ResponseHeaders {
            covered: Some(&mac.covered),
            signature_input: Some(&mac.signature_input),
            signature: Some(&mac.signature),
        }
    }

    /// `keyid` is optional, and `bare_item` ignores an inner list.
    ///
    /// Both are the quiet halves of checks whose loud halves are tested: a
    /// MAC that omits `keyid` must verify, and a dictionary member that is
    /// an inner list rather than an item must read as absent rather than
    /// being mistaken for a value.
    #[test]
    fn an_absent_keyid_is_allowed_and_an_inner_list_is_not_a_bare_item() {
        let mut without = request(MacProfile::Commit);
        without.signature_params = without
            .signature_params
            .replace(&format!(";keyid=\"{KEY_SHARE}\""), "");
        assert!(
            !without.signature_params.contains("keyid"),
            "the keyid did not come out: {}",
            without.signature_params
        );
        let mac = commit_mac_headers(&commit(), &without, &SECRET).unwrap();
        verify_commit_mac(&commit(), KEY_SHARE, &SECRET, headers(&mac))
            .expect("a MAC without a keyid must verify");

        let dictionary: Dictionary = Parser::new("a=(\"x\"), b=1").parse().unwrap();
        assert!(
            bare_item(&dictionary, "a").is_none(),
            "an inner list is not a bare item"
        );
        assert!(bare_item(&dictionary, "b").is_some());
        assert!(bare_item(&dictionary, "missing").is_none());
    }

    /// Each way a response MAC's headers can be wrong.
    ///
    /// Covers `mac.test.ts` case 5, "accepts an explicit hmac-sha256 alg",
    /// which the reference tests and we did not: `alg` is optional, so a
    /// peer that states it must be accepted rather than refused for saying
    /// out loud what was already implied.
    #[test]
    fn a_response_mac_is_refused_when_its_headers_are_wrong() {
        let good = commit_mac_headers(&commit(), &request(MacProfile::Commit), &SECRET).unwrap();
        verify_commit_mac(&commit(), KEY_SHARE, &SECRET, headers(&good))
            .expect("the unmodified MAC must verify, or none of this proves anything");

        let refuse = |input: &str, signature: &str| {
            verify_commit_mac(
                &commit(),
                KEY_SHARE,
                &SECRET,
                ResponseHeaders {
                    covered: Some(&good.covered),
                    signature_input: Some(input),
                    signature: Some(signature),
                },
            )
            .expect_err("these headers must be refused")
            .to_string()
        };

        // Covering the wrong components.
        let wrong_components = format!(
            "mac=(\"atproto-space-record\";sf);keyid=\"{KEY_SHARE}\";tag=\"atproto-space-commit\""
        );
        assert!(refuse(&wrong_components, &good.signature).contains("must cover exactly"));

        // Naming an algorithm that is not the one this profile uses.
        let wrong_alg = format!(
            "mac=(\"atproto-space-commit\";sf);keyid=\"{KEY_SHARE}\";tag=\"atproto-space-commit\";alg=\"hmac-sha512\""
        );
        assert!(refuse(&wrong_alg, &good.signature).contains("algorithm must be"));

        // A signature member that is not a byte sequence.
        assert!(refuse(&good.signature_input, "mac=\"not-bytes\"")
            .contains("missing or malformed signature"));

        // Stating the algorithm explicitly is accepted: `alg` is optional,
        // and naming the right one is not an error. Built through
        // `commit_mac_headers` so the signature covers the stated params.
        let mut explicit = request(MacProfile::Commit);
        explicit.signature_params = format!("{};alg=\"{MAC_ALG}\"", explicit.signature_params);
        let stated = commit_mac_headers(&commit(), &explicit, &SECRET).unwrap();
        assert!(
            stated.signature_input.contains(MAC_ALG),
            "the request's alg did not reach the header: {}",
            stated.signature_input
        );
        verify_commit_mac(&commit(), KEY_SHARE, &SECRET, headers(&stated))
            .expect("an explicit hmac-sha256 alg must be accepted");
    }

    #[test]
    fn formats_the_accept_signature_header_for_each_profile() {
        assert_eq!(
            format_mac_request(MacProfile::Commit, KEY_SHARE),
            commit_request()
        );
        assert_eq!(
            format_mac_request(MacProfile::Record, KEY_SHARE),
            format!("mac=(\"atproto-space-record\";sf);keyid=\"{KEY_SHARE}\";tag=\"atproto-space-record\"")
        );
    }

    #[test]
    fn parses_a_request_by_its_tag_under_any_label() {
        let expected = |label: &str| MacRequest {
            label: label.to_string(),
            key_share: KEY_SHARE.to_string(),
            signature_params: commit_params(),
        };
        assert_eq!(
            parse_mac_request(&commit_request(), MacProfile::Commit).unwrap(),
            Some(expected("mac"))
        );
        let header = format!(
            "other=(\"content-digest\");tag=\"other\", m={}",
            commit_params()
        );
        assert_eq!(
            parse_mac_request(&header, MacProfile::Commit).unwrap(),
            Some(expected("m"))
        );
        let record = format_mac_request(MacProfile::Record, KEY_SHARE);
        let header = format!("other=(\"content-digest\");tag=\"other\", {record}");
        assert_eq!(
            parse_mac_request(&header, MacProfile::Commit).unwrap(),
            None
        );
        let with_alg = format!("{};alg=\"hmac-sha256\"", commit_request());
        assert!(parse_mac_request(&with_alg, MacProfile::Commit)
            .unwrap()
            .is_some());
    }

    #[test]
    fn refuses_requests_the_host_cannot_fulfill() {
        let params = commit_params();
        let request = commit_request();
        for header in [
            "???".to_string(),
            format!("a={params}, b={params}"),
            format!("{request};created=1700000000"),
            format!("{request};alg=\"ecdsa-p256-sha256\""),
            format!("mac=(\"atproto-space-record\";sf);keyid=\"{KEY_SHARE}\";tag=\"atproto-space-commit\""),
            format!("mac=(\"atproto-space-commit\");keyid=\"{KEY_SHARE}\";tag=\"atproto-space-commit\""),
            format!("mac=(\"atproto-space-commit\";sf \"authorization\");keyid=\"{KEY_SHARE}\";tag=\"atproto-space-commit\""),
            "mac=(\"atproto-space-commit\";sf);tag=\"atproto-space-commit\"".to_string(),
            "mac=(\"atproto-space-commit\";sf);keyid=\"key-1\";tag=\"atproto-space-commit\"".to_string(),
        ] {
            assert!(parse_mac_request(&header, MacProfile::Commit).is_err(), "{header}");
        }
    }

    /// The exact header and signature base the reference produces.
    #[test]
    fn covers_an_atproto_space_commit_header_under_the_requested_parameters() {
        let request = parse_mac_request(&format!("sig1={}", commit_params()), MacProfile::Commit)
            .unwrap()
            .unwrap();
        let mac = commit_mac_headers(&commit(), &request, &SECRET).unwrap();
        let covered = format!(
            "ver=1, repo=\"did:example:alice\", space=\"{SPACE}\", rev=\"3kbcq3p7ad400\", data=:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:"
        );
        let base = format!(
            "\"atproto-space-commit\";sf: {covered}\n\"@signature-params\": {}",
            commit_params()
        );
        assert_eq!(
            mac,
            MacHeaders {
                covered_name: "atproto-space-commit",
                covered,
                signature_input: format!("sig1={}", commit_params()),
                signature: format!("sig1=:{}:", hmac(&base)),
            }
        );
    }

    #[test]
    fn a_commit_mac_verifies_under_the_same_secret_only() {
        let mac = commit_mac_headers(&commit(), &request(MacProfile::Commit), &SECRET).unwrap();
        verify_commit_mac(&commit(), KEY_SHARE, &SECRET, headers(&mac)).unwrap();
        assert!(verify_commit_mac(&commit(), KEY_SHARE, &[8; 32], headers(&mac)).is_err());
        // A commit the header does not describe.
        for changed in [
            CommitFields { ver: 2, ..commit() },
            CommitFields {
                repo: "did:example:bob".to_string(),
                ..commit()
            },
            CommitFields {
                space: format!("{SPACE}2"),
                ..commit()
            },
            CommitFields {
                rev: "3kbcq3p7ad401".to_string(),
                ..commit()
            },
            CommitFields {
                data: [2; 32],
                ..commit()
            },
        ] {
            assert!(verify_commit_mac(&changed, KEY_SHARE, &SECRET, headers(&mac)).is_err());
        }
        // A tampered header.
        let tampered = mac.covered.replace("3kbcq3p7ad400", "3kbcq3p7ad401");
        let mut changed = headers(&mac);
        changed.covered = Some(&tampered);
        assert!(verify_commit_mac(&commit(), KEY_SHARE, &SECRET, changed).is_err());
        // Insignificant whitespace in the covered header is not a change.
        let spaced = mac.covered.replace(", ", ",   ");
        let mut changed = headers(&mac);
        changed.covered = Some(&spaced);
        verify_commit_mac(&commit(), KEY_SHARE, &SECRET, changed).unwrap();
        // Another keyid.
        assert!(verify_commit_mac(&commit(), "did:key:zDnaOther", &SECRET, headers(&mac)).is_err());
        // Missing headers.
        assert!(
            verify_commit_mac(&commit(), KEY_SHARE, &SECRET, ResponseHeaders::default()).is_err()
        );
    }

    #[test]
    fn a_record_mac_names_its_uri_and_cid() {
        let mac = record_mac_headers(&uri(), CID_A, &request(MacProfile::Record), &SECRET).unwrap();
        assert_eq!(mac.covered_name, "atproto-space-record");
        assert_eq!(mac.covered, format!("uri=\"{}\", cid=\"{CID_A}\"", uri()));
        verify_record_mac(&uri(), CID_A, KEY_SHARE, &SECRET, headers(&mac)).unwrap();
        assert!(verify_record_mac(
            &format!("{}2", uri()),
            CID_A,
            KEY_SHARE,
            &SECRET,
            headers(&mac)
        )
        .is_err());
        assert!(verify_record_mac(&uri(), CID_B, KEY_SHARE, &SECRET, headers(&mac)).is_err());
        // Not accepted as a commit MAC.
        assert!(verify_commit_mac(&commit(), KEY_SHARE, &SECRET, headers(&mac)).is_err());
    }
}
