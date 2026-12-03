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

use crate::error::{Result, SpaceError};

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

fn not_yet() -> SpaceError {
    SpaceError::BadMac
}

/// The syncer's `Accept-Signature` value asking for a `profile` MAC keyed by
/// `key_share`.
pub fn format_mac_request(profile: MacProfile, key_share: &str) -> String {
    let _ = (profile, key_share);
    String::new()
}

/// The MAC requested for `profile` in `Accept-Signature`, checked as one the
/// host can fulfill; `None` when no request has the profile's tag.
pub fn parse_mac_request(value: &str, profile: MacProfile) -> Result<Option<MacRequest>> {
    let _ = (value, profile);
    Err(not_yet())
}

/// The response headers for `commit`, MAC'd as `request` asked.
pub fn commit_mac_headers(
    commit: &CommitFields,
    request: &MacRequest,
    shared_secret: &[u8; 32],
) -> MacHeaders {
    let _ = (commit, request, shared_secret);
    MacHeaders {
        covered_name: MacProfile::Commit.tag(),
        covered: String::new(),
        signature_input: String::new(),
        signature: String::new(),
    }
}

/// The response headers for the record `uri` with `cid`, MAC'd as `request`
/// asked.
pub fn record_mac_headers(
    uri: &str,
    cid: &str,
    request: &MacRequest,
    shared_secret: &[u8; 32],
) -> MacHeaders {
    let _ = (uri, cid, request, shared_secret);
    MacHeaders {
        covered_name: MacProfile::Record.tag(),
        covered: String::new(),
        signature_input: String::new(),
        signature: String::new(),
    }
}

/// Verify a response's commit MAC, and that its header describes `commit`.
pub fn verify_commit_mac(
    commit: &CommitFields,
    key_share: &str,
    shared_secret: &[u8; 32],
    headers: ResponseHeaders<'_>,
) -> Result<()> {
    let _ = (commit, key_share, shared_secret, headers);
    Err(not_yet())
}

/// Verify a response's record MAC, and that its header names `uri` and `cid`.
pub fn verify_record_mac(
    uri: &str,
    cid: &str,
    key_share: &str,
    shared_secret: &[u8; 32],
    headers: ResponseHeaders<'_>,
) -> Result<()> {
    let _ = (uri, cid, key_share, shared_secret, headers);
    Err(not_yet())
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

    #[test]
    #[ignore = "beta: response MACs are not implemented yet"]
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
    #[ignore = "beta: response MACs are not implemented yet"]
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
    #[ignore = "beta: response MACs are not implemented yet"]
    fn covers_an_atproto_space_commit_header_under_the_requested_parameters() {
        let request = parse_mac_request(&format!("sig1={}", commit_params()), MacProfile::Commit)
            .unwrap()
            .unwrap();
        let mac = commit_mac_headers(&commit(), &request, &SECRET);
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
    #[ignore = "beta: response MACs are not implemented yet"]
    fn a_commit_mac_verifies_under_the_same_secret_only() {
        let mac = commit_mac_headers(&commit(), &request(MacProfile::Commit), &SECRET);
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
    #[ignore = "beta: response MACs are not implemented yet"]
    fn a_record_mac_names_its_uri_and_cid() {
        let mac = record_mac_headers(&uri(), CID_A, &request(MacProfile::Record), &SECRET);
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
