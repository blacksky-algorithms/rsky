//! HTTP Message Signatures for space credentials (proposal §Presenting a space
//! credential).
//!
//! A space credential bound by `cnf.kid` is presented as
//! `Authorization: Atproto-Space-Credential <credential>`, beside an
//! `Atproto-Space-Audience` header and an [RFC 9421] signature by the bound key
//! over both. The proposal fixes the profile:
//!
//! - the signature is the one `Signature-Input` member whose parameters carry
//!   `tag="atproto-space-credential"`, under whatever label (the 0016 beta finds
//!   it by tag, "since intermediaries may relabel signatures"); none, or more
//!   than one, is refused, and so is that label named twice in either header;
//!   members with other tags are ignored;
//! - the covered components are exactly `("authorization"
//!   "atproto-space-audience")`, in that order;
//! - a `keyid` parameter is optional and must equal `cnf.kid`; any other
//!   parameter is ignored, as the 0016 beta says (the alpha profile refused an
//!   `alg` other than `ecdsa-p256-sha256`);
//! - the signature is the 64-byte `r || s` of `ecdsa-p256-sha256`, verified
//!   against `cnf.kid`, which must be a P-256 `did:key`. High-S is accepted.
//!
//! The signature base is the two components and `@signature-params`, joined by
//! LF with no trailing LF:
//!
//! ```text
//! "authorization": Atproto-Space-Credential eyJ...
//! "atproto-space-audience": did:plc:repoowner
//! "@signature-params": ("authorization" "atproto-space-audience");tag="atproto-space-credential"
//! ```
//!
//! Each component is its header value trimmed of surrounding whitespace and
//! nothing else, the scheme's case included. `@signature-params` is the
//! canonical [RFC 8941] serialization of the inner list the request carried,
//! rebuilt rather than copied, as the reference does.
//!
//! The signature binds neither method nor URL, and carries no nonce or
//! `created`: the proposal allows reusing one for the same credential and
//! audience until the credential expires. Checking that the audience is the
//! right one for the request is the caller's job, as is recognising the scheme
//! and requiring each of `Authorization` and `Atproto-Space-Audience` to
//! arrive exactly once.
//!
//! This follows the profile as `atproto-space`'s `http_signature.rs`
//! (`atproto-crates`, MIT) implements it, so the two verify the same bytes.
//!
//! [RFC 9421]: https://www.rfc-editor.org/rfc/rfc9421
//! [RFC 8941]: https://www.rfc-editor.org/rfc/rfc8941

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sfv::{BareItem, FieldType as _, InnerList, Item, ListEntry, Parameters, Parser};

use crate::error::{Result, SpaceError};

/// The label this module signs under. Verifiers find the signature by its tag,
/// but alpha verifiers look for this label, so signing under it suits both.
pub const SIGNATURE_LABEL: &str = "atproto-space-credential";
pub const SIGNATURE_TAG: &str = "atproto-space-credential";
pub const SIGNATURE_ALG: &str = "ecdsa-p256-sha256";
pub const AUTH_SCHEME: &str = "Atproto-Space-Credential";
pub const AUDIENCE_HEADER: &str = "atproto-space-audience";
pub const SIGNATURE_INPUT_HEADER: &str = "signature-input";
pub const SIGNATURE_HEADER: &str = "signature";

const AUTHORIZATION_COMPONENT: &str = "authorization";
const COVERED: [&str; 2] = [AUTHORIZATION_COMPONENT, AUDIENCE_HEADER];
const SIGNATURE_LEN: usize = 64;

/// The header values a verifier needs, one each. `Signature-Input` and
/// `Signature` are dictionaries, so a request may split either across field
/// lines; pass them joined with `", "` in the order received (RFC 9110 §5.3).
/// An absent header is the empty string, which verification refuses.
#[derive(Debug, Clone, Copy)]
pub struct SignedRequest<'a> {
    pub authorization: &'a str,
    pub audience: &'a str,
    pub signature_input: &'a str,
    pub signature: &'a str,
}

/// The headers a client sets to use a credential.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialHeaders {
    pub authorization: String,
    pub audience: String,
    pub signature_input: String,
    pub signature: String,
}

impl std::fmt::Debug for CredentialHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialHeaders")
            .field("authorization", &format_args!("{AUTH_SCHEME} <redacted>"))
            .field("audience", &self.audience)
            .field("signature_input", &self.signature_input)
            .field("signature", &self.signature)
            .finish()
    }
}

/// The credential in an `Authorization` value, when its scheme is
/// `Atproto-Space-Credential`. The scheme is recognised in any case.
pub fn credential_from_authorization(authorization: &str) -> Option<&str> {
    let (scheme, credential) = authorization.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case(AUTH_SCHEME) {
        return None;
    }
    let credential = credential.trim();
    (!credential.is_empty()).then_some(credential)
}

/// Sign a request that uses `credential` against `audience`, as the reference
/// client does: no `alg` or `keyid`, and a padded base64 `Signature`.
pub fn sign_credential_use(
    credential: &str,
    audience: &str,
    signing_key: &SigningKey,
) -> CredentialHeaders {
    let authorization = format!("{AUTH_SCHEME} {credential}");
    let mut params = Parameters::new();
    params.insert(
        sfv::key_ref("tag").to_owned(),
        BareItem::String(sfv::string_ref(SIGNATURE_TAG).to_owned()),
    );
    let params = serialize_inner_list(&covered_list(params));
    let base = signature_base(&authorization, audience, &params);
    let signature: Signature = signing_key.sign(&base);
    CredentialHeaders {
        authorization,
        audience: audience.to_string(),
        signature_input: format!("{SIGNATURE_LABEL}={params}"),
        signature: format!(
            "{SIGNATURE_LABEL}=:{}:",
            STANDARD.encode(signature.to_bytes())
        ),
    }
}

/// Verify a request's credential-use signature against `cnf_kid`.
///
/// Checks every rule in the module docs except the audience's correctness for
/// the call and the `Authorization` scheme, which are the caller's.
pub fn verify_credential_use(request: &SignedRequest<'_>, cnf_kid: &str) -> Result<()> {
    if request.authorization.trim().is_empty() {
        return Err(refused("missing authorization"));
    }
    if request.audience.trim().is_empty() {
        return Err(refused("missing atproto-space-audience"));
    }
    let key = p256_verifying_key(cnf_kid)?;
    let (label, input) = tagged_label(request.signature_input)?;
    let signature = match member(SIGNATURE_HEADER, request.signature, &label)? {
        ListEntry::Item(Item {
            bare_item: BareItem::ByteSequence(bytes),
            params,
        }) if params.is_empty() => bytes,
        _ => return Err(refused("signature member is not a byte sequence")),
    };

    let covered = input.items.len() == COVERED.len()
        && input.items.iter().zip(COVERED).all(|(item, expected)| {
            item.params.is_empty()
                && matches!(&item.bare_item, BareItem::String(value) if value.as_str() == expected)
        });
    if !covered {
        return Err(refused(
            "covered components must be exactly (\"authorization\" \"atproto-space-audience\")",
        ));
    }
    match input.params.get("keyid") {
        None => {}
        Some(BareItem::String(keyid)) if keyid.as_str() == cnf_kid => {}
        Some(_) => return Err(refused("keyid does not match the credential's cnf.kid")),
    }
    // Spec §Presenting a credential: "If an `alg` parameter is present, it
    // MUST be `ecdsa-p256-sha256`." Absent is fine, and we do not emit one.
    match input.params.get("alg") {
        None => {}
        Some(BareItem::String(alg)) if alg.as_str() == SIGNATURE_ALG => {}
        Some(_) => {
            return Err(refused(concat!(
                "signature algorithm must be ",
                "ecdsa-p256-sha256"
            )))
        }
    }

    if signature.len() != SIGNATURE_LEN {
        return Err(refused("signature must be 64 bytes"));
    }
    let signature = Signature::from_slice(&signature)
        .map_err(|_| refused("signature is not a valid r || s"))?;
    let base = signature_base(
        request.authorization,
        request.audience,
        &serialize_inner_list(&input),
    );
    key.verify(&base, &signature)
        .map_err(|_| refused("signature does not verify against cnf.kid"))
}

/// The signature base for `authorization`, `audience` and the serialized
/// `@signature-params` value.
pub fn signature_base(authorization: &str, audience: &str, signature_params: &str) -> Vec<u8> {
    [
        format!("\"{AUTHORIZATION_COMPONENT}\": {}", authorization.trim()),
        format!("\"{AUDIENCE_HEADER}\": {}", audience.trim()),
        format!("\"@signature-params\": {signature_params}"),
    ]
    .join("\n")
    .into_bytes()
}

fn refused(reason: &str) -> SpaceError {
    SpaceError::BadHttpSignature(reason.to_string())
}

/// `did_key` as a P-256 verifying key. Anything else -- another curve, or a
/// private key -- is refused.
fn p256_verifying_key(did_key: &str) -> Result<VerifyingKey> {
    let parsed = rsky_crypto::did::parse_did_key(&did_key.to_string())
        .map_err(|error| refused(&format!("cnf.kid is not a did:key: {error}")))?;
    if parsed.jwt_alg != rsky_crypto::constants::P256_JWT_ALG {
        return Err(refused("cnf.kid must be a P-256 did:key"));
    }
    VerifyingKey::from_sec1_bytes(&parsed.key_bytes)
        .map_err(|_| refused("cnf.kid is not a valid P-256 key"))
}

fn covered_list(params: Parameters) -> InnerList {
    let items = COVERED
        .iter()
        .map(|component| Item::new(BareItem::String(sfv::string_ref(component).to_owned())))
        .collect();
    InnerList::with_params(items, params)
}

fn serialize_inner_list(input: &InnerList) -> String {
    vec![ListEntry::InnerList(input.clone())]
        .serialize()
        .unwrap_or_default()
}

/// The label of the one `Signature-Input` member tagged
/// [`SIGNATURE_TAG`]. None, or more than one, is refused.
fn tagged_label(signature_input: &str) -> Result<(String, InnerList)> {
    if signature_input.trim().is_empty() {
        return Err(refused(&format!("missing {SIGNATURE_INPUT_HEADER}")));
    }
    let dictionary: sfv::Dictionary = Parser::new(signature_input)
        .parse()
        .map_err(|error| refused(&format!("malformed {SIGNATURE_INPUT_HEADER}: {error}")))?;
    let mut tagged = dictionary.iter().filter(|(_, entry)| {
        matches!(entry, ListEntry::InnerList(input)
            if matches!(input.params.get("tag"), Some(BareItem::String(tag)) if tag.as_str() == SIGNATURE_TAG))
    });
    let (label, entry) = tagged
        .next()
        .ok_or_else(|| refused("no signature is tagged \"atproto-space-credential\""))?;
    if tagged.next().is_some() {
        return Err(refused(
            "more than one signature is tagged \"atproto-space-credential\"",
        ));
    }
    let label = label.as_str().to_string();
    // The filter above selected an inner list, so this cannot be anything
    // else; returning it is what lets the caller skip a second lookup that
    // could only find this same entry.
    let ListEntry::InnerList(input) = entry else {
        unreachable!("the tag filter admits only an inner list")
    };
    // RFC 8941 keeps the last of two members under one label, which leaves
    // open which one the client signed. The dictionary above has already
    // collapsed them, so the raw header is counted instead. This check used
    // to live in `member`, which the caller no longer reaches for this
    // header.
    let labelled = Parser::new(signature_input)
        .parse_dictionary_with_visitor(LabelCount {
            label: &label,
            count: 0,
        })
        .map_err(|error| refused(&format!("malformed {SIGNATURE_INPUT_HEADER}: {error}")))?;
    if labelled > 1 {
        return Err(refused(&format!(
            "{SIGNATURE_INPUT_HEADER} names {label} twice"
        )));
    }
    Ok((label, input.clone()))
}

/// The `label` member of the dictionary in header `name`. Two members under
/// that label are refused: RFC 8941 keeps the last, which leaves open which
/// one the client signed.
fn member(name: &str, value: &str, label: &str) -> Result<ListEntry> {
    if value.trim().is_empty() {
        return Err(refused(&format!("missing {name}")));
    }
    let malformed = |error: sfv::Error| refused(&format!("malformed {name}: {error}"));
    let mut dictionary: sfv::Dictionary = Parser::new(value).parse().map_err(malformed)?;
    let labelled = Parser::new(value)
        .parse_dictionary_with_visitor(LabelCount { label, count: 0 })
        .map_err(malformed)?;
    if labelled > 1 {
        return Err(refused(&format!("{name} names {label} twice")));
    }
    dictionary
        .shift_remove(label)
        .ok_or_else(|| refused(&format!("{name} has no {label} member")))
}

/// Counts dictionary members keyed `label`, which [`sfv::Dictionary`] cannot:
/// it keeps only the last.
struct LabelCount<'a> {
    label: &'a str,
    count: usize,
}

impl<'de> sfv::visitor::DictionaryVisitor<'de> for LabelCount<'_> {
    type Out = usize;
    type Error = std::convert::Infallible;

    fn entry(
        &mut self,
        key: &'de sfv::KeyRef,
    ) -> std::result::Result<impl sfv::visitor::EntryVisitor<'de>, Self::Error> {
        if key.as_str() == self.label {
            self.count += 1;
        }
        Ok(sfv::visitor::Ignored)
    }

    fn finish(self) -> std::result::Result<usize, Self::Error> {
        Ok(self.count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CREDENTIAL: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJkaWQ6cGxjOmEifQ.c2ln";
    const AUDIENCE: &str = "did:plc:repoowner";

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn did_key(key: &SigningKey) -> String {
        let sec1 = key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        rsky_crypto::did::format_did_key(rsky_crypto::constants::P256_JWT_ALG.to_string(), sec1)
            .unwrap()
    }

    fn request(headers: &CredentialHeaders) -> SignedRequest<'_> {
        SignedRequest {
            authorization: &headers.authorization,
            audience: &headers.audience,
            signature_input: &headers.signature_input,
            signature: &headers.signature,
        }
    }

    #[test]
    fn the_reference_header_shape() {
        let headers = sign_credential_use(CREDENTIAL, AUDIENCE, &signing_key(1));
        assert_eq!(
            headers.authorization,
            format!("Atproto-Space-Credential {CREDENTIAL}")
        );
        assert_eq!(
            headers.signature_input,
            "atproto-space-credential=(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\""
        );
        assert!(headers.signature.starts_with("atproto-space-credential=:"));
    }

    #[test]
    fn a_signed_request_verifies_against_its_key() {
        let key = signing_key(1);
        let headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
        verify_credential_use(&request(&headers), &did_key(&key)).unwrap();
    }

    #[test]
    fn another_key_does_not_verify() {
        let headers = sign_credential_use(CREDENTIAL, AUDIENCE, &signing_key(1));
        assert!(verify_credential_use(&request(&headers), &did_key(&signing_key(2))).is_err());
    }

    #[test]
    fn the_signature_covers_the_audience_and_the_authorization_as_sent() {
        let key = signing_key(1);
        let headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
        let mut other = headers.clone();
        other.audience = "did:plc:someoneelse".to_string();
        assert!(verify_credential_use(&request(&other), &did_key(&key)).is_err());
        let mut lowered = headers.clone();
        lowered.authorization = format!("atproto-space-credential {CREDENTIAL}");
        assert!(verify_credential_use(&request(&lowered), &did_key(&key)).is_err());
    }

    #[test]
    fn the_profile_is_enforced() {
        let key = signing_key(1);
        let kid = did_key(&key);
        let signed = |input: &str| {
            let params = input.split_once('=').unwrap().1;
            let base = signature_base(&format!("{AUTH_SCHEME} {CREDENTIAL}"), AUDIENCE, params);
            let signature: Signature = key.sign(&base);
            CredentialHeaders {
                authorization: format!("{AUTH_SCHEME} {CREDENTIAL}"),
                audience: AUDIENCE.to_string(),
                signature_input: input.to_string(),
                signature: format!(
                    "{SIGNATURE_LABEL}=:{}:",
                    STANDARD.encode(signature.to_bytes())
                ),
            }
        };
        // Optional parameters, correctly valued, are accepted.
        let ok = signed(&format!(
            "{SIGNATURE_LABEL}=(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\";alg=\"ecdsa-p256-sha256\";keyid=\"{kid}\""
        ));
        verify_credential_use(&request(&ok), &kid).unwrap();
        for bad in [
            // components reordered
            format!("{SIGNATURE_LABEL}=(\"atproto-space-audience\" \"authorization\");tag=\"atproto-space-credential\""),
            // missing tag
            format!("{SIGNATURE_LABEL}=(\"authorization\" \"atproto-space-audience\")"),
            // keyid naming another key
            format!("{SIGNATURE_LABEL}=(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\";keyid=\"did:key:zOther\""),
            // a Signature-Input whose label has no member in Signature
            "atproto-space=(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\"".to_string(),
        ] {
            assert!(verify_credential_use(&request(&signed(&bad)), &kid).is_err(), "{bad}");
        }
    }

    /// `headers` with the signature moved to `label` in both dictionaries.
    fn relabelled(mut headers: CredentialHeaders, label: &str) -> CredentialHeaders {
        let from = format!("{SIGNATURE_LABEL}=");
        headers.signature_input = headers
            .signature_input
            .replacen(&from, &format!("{label}="), 1);
        headers.signature = headers.signature.replacen(&from, &format!("{label}="), 1);
        headers
    }

    /// The 0016 beta finds the signature by its `tag`, under any label, since
    /// intermediaries may relabel signatures (proposal §Presenting a space
    /// credential); its example uses `sig`.
    #[test]
    fn a_signature_under_another_label_is_found_by_its_tag() {
        let key = signing_key(1);
        let headers = relabelled(sign_credential_use(CREDENTIAL, AUDIENCE, &key), "sig");
        assert!(headers.signature_input.starts_with("sig=("));
        verify_credential_use(&request(&headers), &did_key(&key)).unwrap();
    }

    /// "require exactly one signature with `tag` set to
    /// `atproto-space-credential`": a second, under another label, is refused.
    #[test]
    fn two_signatures_with_the_tag_are_refused() {
        let key = signing_key(1);
        let headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
        let again = relabelled(headers.clone(), "sig");
        let both = CredentialHeaders {
            signature_input: format!("{}, {}", headers.signature_input, again.signature_input),
            signature: format!("{}, {}", headers.signature, again.signature),
            ..headers
        };
        assert!(verify_credential_use(&request(&both), &did_key(&key)).is_err());
    }

    /// Spec §Presenting a credential: "If an `alg` parameter is present, it
    /// MUST be `ecdsa-p256-sha256`." The reference refuses any other
    /// (`http-signature.ts`: "signature algorithm must be ..."), so a request
    /// it rejects is accepted here.
    #[test]
    fn a_signature_naming_another_algorithm_is_refused() {
        let key = signing_key(1);
        let kid = did_key(&key);
        for alg in ["ed25519", "rsa-pss-sha512", "ecdsa-p384-sha384"] {
            let params = format!(
                "(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\";alg=\"{alg}\""
            );
            let base = signature_base(&format!("{AUTH_SCHEME} {CREDENTIAL}"), AUDIENCE, &params);
            let signature: Signature = key.sign(&base);
            let headers = CredentialHeaders {
                authorization: format!("{AUTH_SCHEME} {CREDENTIAL}"),
                audience: AUDIENCE.to_string(),
                signature_input: format!("sig={params}"),
                signature: format!("sig=:{}:", STANDARD.encode(signature.to_bytes())),
            };
            assert!(
                verify_credential_use(&request(&headers), &kid).is_err(),
                "alg {alg} must be refused"
            );
        }
    }

    /// An absent `alg` is still fine: the spec only constrains it when present,
    /// and `sign_credential_use` does not emit one.
    #[test]
    fn a_signature_naming_the_right_algorithm_is_accepted() {
        let key = signing_key(1);
        let kid = did_key(&key);
        let params = format!(
            "(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\";alg=\"{SIGNATURE_ALG}\";created=1"
        );
        let base = signature_base(&format!("{AUTH_SCHEME} {CREDENTIAL}"), AUDIENCE, &params);
        let signature: Signature = key.sign(&base);
        let headers = CredentialHeaders {
            authorization: format!("{AUTH_SCHEME} {CREDENTIAL}"),
            audience: AUDIENCE.to_string(),
            signature_input: format!("sig={params}"),
            signature: format!("sig=:{}:", STANDARD.encode(signature.to_bytes())),
        };
        verify_credential_use(&request(&headers), &kid).expect("the declared algorithm verifies");
    }

    /// Other signature parameters are ignored. Not `alg`, which the spec
    /// constrains when it is present; `created` stands for the rest.
    #[test]
    fn other_signature_parameters_are_ignored() {
        let key = signing_key(1);
        let kid = did_key(&key);
        let params =
            "(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\";created=1";
        let base = signature_base(&format!("{AUTH_SCHEME} {CREDENTIAL}"), AUDIENCE, params);
        let signature: Signature = key.sign(&base);
        let headers = CredentialHeaders {
            authorization: format!("{AUTH_SCHEME} {CREDENTIAL}"),
            audience: AUDIENCE.to_string(),
            signature_input: format!("sig={params}"),
            signature: format!("sig=:{}:", STANDARD.encode(signature.to_bytes())),
        };
        verify_credential_use(&request(&headers), &kid).unwrap();
    }

    /// Both low-S and high-S signatures verify.
    ///
    /// 0016 §Credential key binding: "Unlike atproto commit signatures, low-S
    /// normalization is not required, and verifiers MUST accept both low-S
    /// and high-S signatures."
    ///
    /// That is the opposite of the rule for atproto commits, where rsky-crypto
    /// refuses a high-S signature as malleable. This path does not go through
    /// that check -- it calls `p256`'s verifier directly -- and this test is
    /// what says so, rather than the absence of a call saying it by accident.
    ///
    /// ECDSA malleability is what makes the test constructible: for a valid
    /// `(r, s)`, `(r, n - s)` is equally valid over the same message, and
    /// exactly one of the pair is high-S.
    ///
    /// happyproto/conformance catalogues this as `cred.httpsig-high-s-accepted`
    /// and has no test for it.
    #[test]
    fn a_high_s_signature_is_accepted() {
        let key = signing_key(1);
        let kid = did_key(&key);
        let params =
            "(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\"";
        let base = signature_base(&format!("{AUTH_SCHEME} {CREDENTIAL}"), AUDIENCE, params);
        let low: Signature = key.sign(&base);
        // `normalize_s` answers None when `s` is already low, so flipping to
        // the other half of the pair gives the high-S form.
        let high = Signature::from_scalars(low.r().to_owned(), -low.s().to_owned())
            .expect("the negated scalar is a valid signature component");
        assert!(
            high.normalize_s().is_some(),
            "the constructed signature is not high-S, so this proves nothing"
        );
        let headers = CredentialHeaders {
            authorization: format!("{AUTH_SCHEME} {CREDENTIAL}"),
            audience: AUDIENCE.to_string(),
            signature_input: format!("sig={params}"),
            signature: format!("sig=:{}:", STANDARD.encode(high.to_bytes())),
        };
        verify_credential_use(&request(&headers), &kid)
            .expect("a high-S signature must be accepted");
    }

    /// The Signature header, too, refuses a label it carries twice.
    ///
    /// `tagged_label` now makes this check for `Signature-Input`, so
    /// `member`'s own copy is reached only through the `Signature` header.
    /// The rule is the same and the reason is the same: RFC 8941 keeps the
    /// last of two members under one label, which leaves open which one the
    /// client signed.
    #[test]
    fn a_signature_header_naming_its_label_twice_is_refused() {
        let key = signing_key(1);
        let mut headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
        headers.signature = format!("{}, {}", headers.signature, headers.signature);
        let message = verify_credential_use(&request(&headers), &did_key(&key))
            .expect_err("a Signature label named twice must be refused")
            .to_string();
        assert!(
            message.contains("twice"),
            "refused for the wrong reason: {message}"
        );
    }

    /// Each malformed-header refusal, and the Debug that must not leak.
    ///
    /// Covers `http-signature.test.ts` cases 8 and 14 -- "rejects signature
    /// input that does not parse" and "rejects a signature that is not a
    /// byte sequence" -- which the reference tests and we did not.
    ///
    /// The `Debug` half is the one worth having. `CredentialHeaders` holds a
    /// live credential in `authorization`, and its `Debug` redacts it. The
    /// struct is exactly the sort of thing that ends up in a `tracing` field
    /// or an `unwrap` panic while someone is debugging a signature, so the
    /// redaction is all that stands between a failing request and a usable
    /// credential in a log. Nothing asserted it.
    #[test]
    fn malformed_headers_are_refused_and_debug_redacts_the_credential() {
        let key = signing_key(1);
        let kid = did_key(&key);
        let params =
            "(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\"";
        let signed = |headers: &CredentialHeaders| {
            let base = signature_base(&headers.authorization, &headers.audience, params);
            let signature: Signature = key.sign(&base);
            CredentialHeaders {
                signature: format!("sig=:{}:", STANDARD.encode(signature.to_bytes())),
                ..headers.clone()
            }
        };
        let good = signed(&CredentialHeaders {
            authorization: format!("{AUTH_SCHEME} {CREDENTIAL}"),
            audience: AUDIENCE.to_string(),
            signature_input: format!("sig={params}"),
            signature: String::new(),
        });
        verify_credential_use(&request(&good), &kid)
            .expect("the unmodified headers must verify, or the cases below prove nothing");

        let refused_for = |headers: &CredentialHeaders| {
            verify_credential_use(&request(headers), &kid)
                .expect_err("these headers must be refused")
                .to_string()
        };

        // Absent, and present-but-blank: `trim().is_empty()` covers both and
        // only the blank form reaches it with a header actually sent.
        let blank_auth = CredentialHeaders {
            authorization: "   ".to_string(),
            ..good.clone()
        };
        assert!(refused_for(&blank_auth).contains("missing authorization"));
        let blank_audience = CredentialHeaders {
            audience: String::new(),
            ..good.clone()
        };
        assert!(refused_for(&blank_audience).contains("missing atproto-space-audience"));

        // A bare item carrying the tag is not a signature at all: the tag
        // search only ever selects an inner list, so this is "nothing is
        // tagged" rather than "the member is not an inner list". The latter
        // arm is unreachable -- see the note on `verify_credential_use`.
        let not_a_list = CredentialHeaders {
            signature_input: format!("sig=42;tag=\"{SIGNATURE_TAG}\""),
            ..good.clone()
        };
        assert!(refused_for(&not_a_list).contains("no signature is tagged"));

        // Signature whose member is a string rather than a byte sequence.
        let not_bytes = CredentialHeaders {
            signature: "sig=\"not-a-byte-sequence\"".to_string(),
            ..good.clone()
        };
        assert!(refused_for(&not_bytes).contains("not a byte sequence"));

        // An inner list carrying the right components under another tag.
        let wrong_tag = CredentialHeaders {
            signature_input:
                "sig=(\"authorization\" \"atproto-space-audience\");tag=\"something-else\""
                    .to_string(),
            ..good.clone()
        };
        let message = refused_for(&wrong_tag);
        assert!(
            message.contains("tag") || message.contains("not found"),
            "unexpected refusal for a foreign tag: {message}"
        );

        // And the credential never reaches a log through Debug.
        let rendered = format!("{good:?}");
        assert!(
            !rendered.contains(CREDENTIAL),
            "Debug leaked the credential: {rendered}"
        );
        assert!(
            rendered.contains("<redacted>"),
            "Debug did not mark the redaction: {rendered}"
        );
        assert!(
            rendered.contains(AUDIENCE),
            "Debug should still show the audience: {rendered}"
        );
    }

    /// A DER-encoded signature is refused; only the compact 64 bytes count.
    ///
    /// `http-signature.test.ts`, "rejects a DER-encoded signature". RFC 9421's
    /// `ecdsa-p256-sha256` is the raw `r || s`, and DER is the other common
    /// encoding of the very same signature -- same key, same message, same
    /// scalars, different wrapper. A verifier that fed the bytes to a
    /// permissive ASN.1 parser would accept both, which makes one signature
    /// into two distinct byte strings and quietly breaks anything that
    /// identifies a signature by its bytes.
    ///
    /// We are safe by construction rather than by intent: the length check at
    /// `SIGNATURE_LEN` runs before any parsing, and DER of a P-256 signature
    /// is 70-72 bytes. This pins that, so swapping the fixed-length check for
    /// a tolerant parser fails here.
    #[test]
    fn a_der_encoded_signature_is_refused() {
        let key = signing_key(1);
        let kid = did_key(&key);
        let params =
            "(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\"";
        let base = signature_base(&format!("{AUTH_SCHEME} {CREDENTIAL}"), AUDIENCE, params);
        let signature: Signature = key.sign(&base);
        let compact = signature.to_bytes();

        // The same scalars, wrapped as SEQUENCE { INTEGER r, INTEGER s },
        // with a leading zero wherever the high bit would read as negative.
        let der_integer = |value: &[u8]| {
            let mut bytes = Vec::new();
            if value[0] & 0x80 != 0 {
                bytes.push(0u8);
            }
            bytes.extend_from_slice(value);
            let mut out = vec![0x02u8, bytes.len() as u8];
            out.extend_from_slice(&bytes);
            out
        };
        let mut integers = der_integer(&compact[..32]);
        integers.extend(der_integer(&compact[32..]));
        let mut der = vec![0x30u8, integers.len() as u8];
        der.extend_from_slice(&integers);
        assert_ne!(
            der.len(),
            SIGNATURE_LEN,
            "the DER form happened to be 64 bytes, so this proves nothing"
        );

        let headers = CredentialHeaders {
            authorization: format!("{AUTH_SCHEME} {CREDENTIAL}"),
            audience: AUDIENCE.to_string(),
            signature_input: format!("sig={params}"),
            signature: format!("sig=:{}:", STANDARD.encode(&der)),
        };
        assert!(
            verify_credential_use(&request(&headers), &kid).is_err(),
            "a DER-encoded signature was accepted"
        );

        // The compact form of those same scalars still verifies, so the
        // refusal above is about the encoding and nothing else.
        let ok = CredentialHeaders {
            signature: format!("sig=:{}:", STANDARD.encode(compact)),
            ..headers
        };
        verify_credential_use(&request(&ok), &kid)
            .expect("the compact form of the same signature must verify");
    }

    /// The same credential and signature verify twice against one audience.
    ///
    /// 0016 §Presenting a space credential: the signature "does not bind the
    /// HTTP method or URI. It MAY be reused with the same authorization token
    /// and audience DID until the token expires. Replay against the same
    /// audience is allowed."
    ///
    /// A MUST-not-refuse, which is the kind that breaks quietly: nothing here
    /// tracks a nonce today, so the test exists to fail if replay protection
    /// is ever added to this path by analogy with the delegation token, which
    /// genuinely is single-use.
    ///
    /// Catalogued as `cred.reuse-allowed`, untested by the suite.
    #[test]
    fn the_same_signature_verifies_twice() {
        let key = signing_key(1);
        let kid = did_key(&key);
        let headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
        verify_credential_use(&request(&headers), &kid).expect("first use");
        verify_credential_use(&request(&headers), &kid).expect("replay against the same audience");
    }

    /// A signature tagged as something else is not this credential's.
    ///
    /// The host finds the signature by its `tag` rather than its label, so a
    /// request carrying a well-formed signature under a different tag has not
    /// presented one at all.
    ///
    /// Catalogued as `cred.httpsig-wrong-tag`, untested by the suite.
    #[test]
    fn a_signature_tagged_otherwise_is_not_found() {
        let key = signing_key(1);
        let mut headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
        headers.signature_input = headers
            .signature_input
            .replace("atproto-space-credential", "something-else");
        assert!(verify_credential_use(&request(&headers), &did_key(&key)).is_err());
    }

    /// Each of the three headers the presentation needs is required.
    ///
    /// Catalogued as `cred.httpsig-no-signature`, untested by the suite. The
    /// audience half is checked at the route in rsky-pds; here it is the two
    /// signature headers, each dropped on its own so a single missing header
    /// cannot hide behind another.
    #[test]
    fn each_signature_header_is_required() {
        let key = signing_key(1);
        let kid = did_key(&key);
        for drop in ["signature", "signature-input"] {
            let mut headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
            match drop {
                "signature" => headers.signature = String::new(),
                _ => headers.signature_input = String::new(),
            }
            assert!(
                verify_credential_use(&request(&headers), &kid).is_err(),
                "a presentation with no {drop} header was accepted"
            );
        }
    }

    #[test]
    fn a_label_named_twice_is_refused() {
        let key = signing_key(1);
        let mut headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
        headers.signature_input =
            format!("{}, {}", headers.signature_input, headers.signature_input);
        // By name, not merely `is_err`: the duplicate-label count moved from
        // `member` into `tagged_label` when the caller stopped looking this
        // header up twice, and a bare is_err would still pass if the request
        // were refused for some other reason entirely.
        let message = verify_credential_use(&request(&headers), &did_key(&key))
            .expect_err("a label named twice must be refused")
            .to_string();
        assert!(
            message.contains("twice"),
            "refused for the wrong reason: {message}"
        );
    }

    #[test]
    fn other_labels_beside_it_are_ignored() {
        let key = signing_key(1);
        let mut headers = sign_credential_use(CREDENTIAL, AUDIENCE, &key);
        headers.signature_input = format!("other=(\"@method\"), {}", headers.signature_input);
        headers.signature = format!("other=:AAAA:, {}", headers.signature);
        verify_credential_use(&request(&headers), &did_key(&key)).unwrap();
    }

    #[test]
    fn cnf_kid_must_be_a_p256_public_did_key() {
        let headers = sign_credential_use(CREDENTIAL, AUDIENCE, &signing_key(1));
        for kid in [
            "not-a-did-key",
            "did:key:zQ3shZ32Wx1boR2waY3izFhQhFW7RRj7i5qex1joXY8dEP2Sc",
        ] {
            assert!(
                verify_credential_use(&request(&headers), kid).is_err(),
                "{kid}"
            );
        }
    }

    #[test]
    fn the_scheme_is_recognised_in_any_case() {
        assert_eq!(
            credential_from_authorization(&format!("atproto-space-credential {CREDENTIAL}")),
            Some(CREDENTIAL)
        );
        assert_eq!(
            credential_from_authorization(&format!("Bearer {CREDENTIAL}")),
            None
        );
        assert_eq!(
            credential_from_authorization("Atproto-Space-Credential "),
            None
        );
    }
}
