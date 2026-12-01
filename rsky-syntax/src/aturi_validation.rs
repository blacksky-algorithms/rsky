use lazy_static::lazy_static;
use regex::Regex;
use thiserror::Error;

use crate::{
    aturi::AtUri,
    did::{ensure_valid_did, ensure_valid_did_regex},
    handle::{ensure_valid_handle, ensure_valid_handle_regex, is_valid_handle},
    nsid::{ensure_valid_nsid, ensure_valid_nsid_regex},
    record_key::{ensure_valid_record_key, is_valid_record_key},
};

// Note: Typescript implementation allows for (8 * 1024) bytes
const MAX_URI_LEN: usize = 8 * 1024;

pub const SPACE_URI_PREFIX: &str = "at:space/";
const PUBLIC_URI_PREFIX: &str = "at://";

lazy_static! {
    static ref ATURI_REGEX: Regex = Regex::new(
        // Support both NSID-style paths and bsky profile paths
        r"^at://(?P<authority>[a-zA-Z0-9._:%-]+)(?:/(?:(?P<collection>[a-zA-Z0-9-.]+)(?:/(?P<rkey>[a-zA-Z0-9._~:@!$&%')(*+,;=-]+))?|profile/[a-zA-Z0-9.-]+/post/[a-zA-Z0-9]+))?(?:#(?P<fragment>/[a-zA-Z0-9._~:@!$&%'()*+,;=\[\]/\\-]*))?$"
    ).unwrap();

    // Path component characters
    static ref VALID_PATH_CHARS: Regex = Regex::new(r"^[a-zA-Z0-9._~:@!$&'()*+,;=%/-]*$").unwrap();

    // Fragment validation - fixed pattern
    static ref VALID_FRAGMENT_CHARS: Regex = Regex::new(r"^/[a-zA-Z0-9._~:@!$&'()*+,;=\[\]/\\-]*$").unwrap();

    static ref INVALID_CHAR_REGEX: Regex =
        Regex::new(r"[^a-zA-Z0-9._~:@!$&'()*+,;=%/\\\[\]#?-]").unwrap();

    static ref PUBLIC_AT_URI_REGEX: Regex = Regex::new(
        r"^at://(?P<authority>[^/?#\s]+)(?:/(?P<collection>[^/?#\s]+)(?:/(?P<rkey>[^/?#\s]+))?)?(?P<trailing_slash>/)?(?:\?(?P<query>[^#\s]*))?(?:#(?P<hash>[^\s]*))?$"
    ).unwrap();

    static ref SPACE_AT_URI_REGEX: Regex = Regex::new(
        r"^at:space/(?P<authority>[^/?#\s]+)/(?P<space_type>[^/?#\s]+)/(?P<skey>[^/?#\s]+)(?:/(?P<author_did>[^/?#\s]+)/(?P<collection>[^/?#\s]+)/(?P<rkey>[^/?#\s]+))?(?P<trailing_slash>/)?(?:\?(?P<query>[^#\s]*))?(?:#(?P<hash>[^\s]*))?$"
    ).unwrap();

    static ref JSON_POINTER_REGEX: Regex =
        Regex::new(r"^/[a-zA-Z0-9._~:@!$&')(*+,;=%\[\]/-]*$").unwrap();
}

#[derive(Error, Debug)]
#[error("AtUriValidationError: {0}")]
pub struct AtUriValidationError(String);

// Human-readable constraints on ATURI:
//   - following regular URLs, a 8KByte hard total length limit
//   - follows ATURI docs on website
//      - all ASCII characters, no whitespace. non-ASCII could be URL-encoded;
//        - I believe "non-ASCII could be URL-encoded" to conform to
//          "Hex-encoding of characters is permitted (but in practice not necessary)" in the docs
//      - starts "at://"
//      - "authority" is a valid DID or a valid handle
//      - optionally, follow "authority" with "/" and valid NSID as start of path
//      - optionally, if NSID given, follow that with "/" and a valid Record Key
//      - rkey path component is [a-zA-Z0-9._~:-], 1 to 512 characters, and not "." or ".."
//      - regardless of path component, a fragment can follow as "#" and then a JSON pointer (RFC-6901)
pub fn ensure_valid_at_uri<S: Into<String>>(uri: S) -> Result<AtUri, AtUriValidationError> {
    let uri: String = uri.into();
    if uri.len() > MAX_URI_LEN {
        return Err(AtUriValidationError("ATURI is far too long".into()));
    }
    if uri.starts_with(SPACE_URI_PREFIX) {
        return AtUri::new(uri, None).map_err(|e| AtUriValidationError(e.to_string()));
    }
    let uri_parts = uri.split("#").map(|p| p.into()).collect::<Vec<String>>();
    if uri_parts.len() > 2 {
        return Err(AtUriValidationError(
            "ATURI can have at most one '#', separating fragment out".into(),
        ));
    }
    let hacky_empty = String::from("");
    let fragment_part = uri_parts.get(1).unwrap_or(&hacky_empty).to_string();
    let uri = uri_parts.first().unwrap().to_string();
    // check that all chars are boring ASCII
    if !VALID_PATH_CHARS.is_match(&uri) {
        return Err(AtUriValidationError(
            "Disallowed characters in ATURI (ASCII)".into(),
        ));
    }

    let at_colon = String::from("at:");
    let parts = uri.split("/").map(|p| p.into()).collect::<Vec<String>>();
    if parts.len() >= 3 && (parts[0] != at_colon || !parts[1].is_empty()) {
        return Err(AtUriValidationError(
            "ATURI must start with \"at://\"".into(),
        ));
    }
    if parts.len() < 3 {
        return Err(AtUriValidationError(
            "ATURI requires at least method and authority sections".into(),
        ));
    }

    use std::result::Result::Ok as Okay;
    {
        match (
            ensure_valid_did(parts[2].clone()),
            ensure_valid_handle(parts[2].clone()),
        ) {
            (Err(_), Err(_)) => Err(AtUriValidationError(
                "ATURI authority must be a valid handle or DID".into(),
            )),
            (Okay(()), _) => {
                if !parts[2].starts_with("did:") {
                    return Err(AtUriValidationError(
                        "ATURI authority is not in a valid DID format".into(),
                    ));
                }
                Okay(())
            }
            (_, Okay(())) => Okay(()),
        }
    }?;

    if parts.len() >= 4 {
        if parts[3].is_empty() {
            return Err(AtUriValidationError(
                "ATURI can not have a slash after authority without a path segment".into(),
            ));
        }
        if let Err(e) = ensure_valid_nsid(parts[3].clone()) {
            return Err(AtUriValidationError(e.to_string()));
        }
    }

    if parts.len() >= 5 {
        if parts[4].is_empty() {
            return Err(AtUriValidationError(
                "ATURI can not have a slash after collection, unless record key is provided".into(),
            ));
        }
        if let Err(e) = ensure_valid_record_key(parts[4].clone()) {
            return Err(AtUriValidationError(e.to_string()));
        }
    }

    if parts.len() >= 6 {
        return Err(AtUriValidationError(
            "ATURI path can have at most two parts, and no trailing slash".into(),
        ));
    }

    if uri_parts.len() >= 2 && fragment_part.is_empty() {
        return Err(AtUriValidationError(
            "ATURI fragment must be non-empty and start with slash".into(),
        ));
    }

    if !fragment_part.is_empty() {
        if fragment_part.is_empty() || !fragment_part.starts_with("/") {
            return Err(AtUriValidationError(
                "ATURI fragment must be non-empty and start with slash".into(),
            ));
        }
        // NOTE: enforcing *some* checks here for sanity. Eg, at least no whitespace
        if !VALID_FRAGMENT_CHARS.is_match(&fragment_part) {
            return Err(AtUriValidationError(
                "Disallowed characters in ATURI fragment (ASCII)".into(),
            ));
        }
    }

    match uri.try_into() {
        Okay(at_uri) => Okay(at_uri),
        // should never fail since it is valid
        Err(err) => Err(AtUriValidationError(err.to_string())),
    }
}

pub fn ensure_valid_at_uri_regex<S: Into<String>>(uri: S) -> Result<(), AtUriValidationError> {
    let uri: String = uri.into();
    if uri.len() > MAX_URI_LEN {
        return Err(AtUriValidationError("ATURI is far too long".to_string()));
    }
    if uri.starts_with(SPACE_URI_PREFIX) {
        return parse_at_uri_string(&uri, &ParseAtUriStringOptions::default()).map(|_| ());
    }
    let captures = ATURI_REGEX
        .captures(&uri)
        .ok_or_else(|| AtUriValidationError("ATURI didn't validate via regex".to_string()))?;

    if let Some(authority) = captures.name("authority") {
        use std::result::Result::Ok as Okay;
        {
            match (
                ensure_valid_did_regex(authority.as_str()),
                ensure_valid_handle_regex(authority.as_str()),
            ) {
                (Err(_), Err(_)) => Err(AtUriValidationError(
                    "ATURI authority must be a valid handle or DID".into(),
                )),
                (Okay(()), _) => Okay(()),
                (_, Okay(())) => Okay(()),
            }
        }?;
    }

    if let Some(collection) = captures.name("collection") {
        if let Err(e) = ensure_valid_nsid_regex(collection.as_str()) {
            return Err(AtUriValidationError(e.to_string()));
        }
    }

    if let Some(rkey) = captures.name("rkey") {
        if let Err(e) = ensure_valid_record_key(rkey.as_str()) {
            return Err(AtUriValidationError(e.to_string()));
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtUriType {
    Public,
    Space,
}

impl AtUriType {
    fn name(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Space => "space",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseAtUriStringOptions {
    /// Require a valid record key and space key, and refuse a trailing slash or a query.
    pub strict: bool,
    pub detailed: bool,
    pub uri_type: Option<AtUriType>,
}

impl Default for ParseAtUriStringOptions {
    fn default() -> Self {
        Self {
            strict: true,
            detailed: false,
            uri_type: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicAtUriParts {
    pub authority: String,
    pub collection: Option<String>,
    pub rkey: Option<String>,
    pub query: Option<String>,
    pub hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceAtUriParts {
    pub authority: String,
    pub space_type: String,
    pub skey: String,
    pub author_did: Option<String>,
    pub collection: Option<String>,
    pub rkey: Option<String>,
    pub query: Option<String>,
    pub hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtUriParts {
    Public(PublicAtUriParts),
    Space(SpaceAtUriParts),
}

impl AtUriParts {
    #[must_use]
    pub fn is_space(&self) -> bool {
        matches!(self, Self::Space(_))
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T, AtUriValidationError> {
    Err(AtUriValidationError(message.into()))
}

fn group(captures: &regex::Captures, name: &str) -> Option<String> {
    captures.name(name).map(|m| m.as_str().to_string())
}

pub(crate) fn is_valid_did(value: &str) -> bool {
    ensure_valid_did(value).is_ok()
}

pub(crate) fn is_valid_nsid(value: &str) -> bool {
    ensure_valid_nsid(value).is_ok()
}

fn is_at_identifier(value: &str) -> bool {
    if value.starts_with("did:") {
        is_valid_did(value)
    } else {
        is_valid_handle(value)
    }
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = value.get(index + 1..index + 3)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// A fragment is a JSON pointer (RFC 6901). Strict parsing also requires valid percent-encoding.
fn parse_json_pointer(value: &str, strict: bool) -> Result<String, &'static str> {
    if !JSON_POINTER_REGEX.is_match(value) {
        return Err("Invalid JSON pointer");
    }
    match percent_decode(value) {
        Some(decoded) => Ok(decoded),
        None if strict => Err("Invalid percent-encoding"),
        None => Ok(value.to_string()),
    }
}

fn parse_hash(
    hash: Option<String>,
    strict: bool,
    label: &str,
) -> Result<Option<String>, AtUriValidationError> {
    match hash {
        None => Ok(None),
        Some(hash) => match parse_json_pointer(&hash, strict) {
            Ok(pointer) => Ok(Some(pointer)),
            Err(message) => invalid(format!("{label} has invalid fragment ({message})")),
        },
    }
}

fn describe_public_mismatch(input: &str) -> &'static str {
    if !input.starts_with(PUBLIC_URI_PREFIX) {
        return "ATURI must start with \"at://\" or \"at:space/\"";
    }
    let after_prefix = &input[PUBLIC_URI_PREFIX.len()..];
    if after_prefix.contains("//") {
        return "ATURI can not have empty path segments";
    }
    let path = after_prefix.split('#').next().unwrap_or(after_prefix);
    if let Some(first_slash) = path.find('/') {
        if let Some(second_slash) = path[first_slash + 1..].find('/') {
            if first_slash + 1 + second_slash != path.len() - 1 {
                return "ATURI can not have more than two path segments";
            }
        }
    }
    "ATURI does not match expected format"
}

pub fn parse_at_uri_string(
    input: &str,
    options: &ParseAtUriStringOptions,
) -> Result<AtUriParts, AtUriValidationError> {
    if input.len() > MAX_URI_LEN {
        return invalid("ATURI exceeds maximum length");
    }
    if INVALID_CHAR_REGEX.is_match(input) {
        return invalid("Disallowed characters in ATURI (ASCII)");
    }
    if input.starts_with(SPACE_URI_PREFIX) {
        return parse_space_at_uri_string(input, options).map(AtUriParts::Space);
    }
    if let Some(uri_type) = options.uri_type {
        if uri_type != AtUriType::Public {
            return invalid(format!("Expected a {} AT URI", uri_type.name()));
        }
    }
    let Some(captures) = PUBLIC_AT_URI_REGEX.captures(input) else {
        return invalid(if options.detailed {
            describe_public_mismatch(input)
        } else {
            "ATURI does not match expected format"
        });
    };

    let authority = captures["authority"].to_string();
    if !is_at_identifier(&authority) {
        return invalid("ATURI has invalid authority");
    }
    let collection = group(&captures, "collection");
    if collection.as_deref().is_some_and(|c| !is_valid_nsid(c)) {
        return invalid("ATURI has invalid collection");
    }
    let hash = parse_hash(group(&captures, "hash"), options.strict, "ATURI")?;
    let query = group(&captures, "query");
    let rkey = group(&captures, "rkey");
    if options.strict {
        if captures.name("trailing_slash").is_some() {
            return invalid("ATURI can not have a trailing slash");
        }
        if query.is_some() {
            return invalid("ATURI query part is not allowed");
        }
        if rkey.as_deref().is_some_and(|r| !is_valid_record_key(r)) {
            return invalid("ATURI has invalid record key");
        }
    }

    Ok(AtUriParts::Public(PublicAtUriParts {
        authority,
        collection,
        rkey,
        query,
        hash,
    }))
}

/// A space and its members are keyed on DIDs, so neither the authority nor the author may be a handle.
fn parse_space_at_uri_string(
    input: &str,
    options: &ParseAtUriStringOptions,
) -> Result<SpaceAtUriParts, AtUriValidationError> {
    if let Some(uri_type) = options.uri_type {
        if uri_type != AtUriType::Space {
            return invalid(format!("Expected a {} AT URI", uri_type.name()));
        }
    }
    let Some(captures) = SPACE_AT_URI_REGEX.captures(input) else {
        return invalid("Space ATURI does not match expected format");
    };

    let authority = captures["authority"].to_string();
    if !is_valid_did(&authority) {
        return invalid("Space ATURI authority must be a DID");
    }
    let space_type = captures["space_type"].to_string();
    if !is_valid_nsid(&space_type) {
        return invalid("Space ATURI has invalid space type");
    }
    let author_did = group(&captures, "author_did");
    let collection = group(&captures, "collection");
    if author_did.as_deref().is_some_and(|d| !is_valid_did(d)) {
        return invalid("Space ATURI author must be a DID");
    }
    if collection.as_deref().is_some_and(|c| !is_valid_nsid(c)) {
        return invalid("Space ATURI has invalid collection");
    }
    let hash = parse_hash(group(&captures, "hash"), options.strict, "Space ATURI")?;
    let query = group(&captures, "query");
    let skey = captures["skey"].to_string();
    let rkey = group(&captures, "rkey");
    if options.strict {
        if captures.name("trailing_slash").is_some() {
            return invalid("Space ATURI can not have a trailing slash");
        }
        if query.is_some() {
            return invalid("Space ATURI query part is not allowed");
        }
        if !is_valid_record_key(skey.as_str()) {
            return invalid("Space ATURI has invalid space key");
        }
        if rkey.as_deref().is_some_and(|r| !is_valid_record_key(r)) {
            return invalid("Space ATURI has invalid record key");
        }
    }

    Ok(SpaceAtUriParts {
        authority,
        space_type,
        skey,
        author_did,
        collection,
        rkey,
        query,
        hash,
    })
}

#[must_use]
pub fn is_at_uri_string(input: &str, options: &ParseAtUriStringOptions) -> bool {
    parse_at_uri_string(input, options).is_ok()
}

fn is_at_uri_string_of_type(input: &str, strict: bool, uri_type: AtUriType) -> bool {
    is_at_uri_string(
        input,
        &ParseAtUriStringOptions {
            strict,
            detailed: false,
            uri_type: Some(uri_type),
        },
    )
}

#[must_use]
pub fn is_public_at_uri_string(input: &str, strict: bool) -> bool {
    is_at_uri_string_of_type(input, strict, AtUriType::Public)
}

#[must_use]
pub fn is_space_at_uri_string(input: &str, strict: bool) -> bool {
    is_at_uri_string_of_type(input, strict, AtUriType::Space)
}

/// Whether `input` is a space ref: the three-part form, not a record within a space.
#[must_use]
pub fn is_space_ref_string(input: &str) -> bool {
    let options = ParseAtUriStringOptions {
        uri_type: Some(AtUriType::Space),
        ..ParseAtUriStringOptions::default()
    };
    matches!(
        parse_at_uri_string(input, &options),
        Ok(AtUriParts::Space(parts)) if parts.author_did.is_none()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expect_valid(uri: &str) {
        ensure_valid_at_uri(uri).unwrap_or_else(|e| {
            panic!(
                "ensure_valid_at_uri validation test: Expected '{}' to be valid, but got error: {}",
                uri, e
            )
        });
        ensure_valid_at_uri_regex(uri).unwrap_or_else(|e| panic!("ensure_valid_at_uri_regex validation test: Expected '{}' to be valid, but got error: {}", uri, e));
    }

    fn expect_invalid(uri: &str) {
        assert!(ensure_valid_at_uri(uri).is_err(), "ensure_valid_at_uri invalidation test: Expected '{}' to be invalid, but it was considered valid", uri);
        assert!(ensure_valid_at_uri_regex(uri).is_err(),  "ensure_valid_at_uri_regex invalidation test: Expected '{}' to be invalid, but it was considered valid", uri);
    }

    #[test]
    fn test_debug_me() {
        expect_invalid(&format!(
            "at://did:plc:asdf123/com.atproto.feed.post/{}",
            "o".repeat(MAX_URI_LEN + 100)
        ));
        expect_invalid(&format!(
            "at://did:plc:asdf123#/{}",
            "o".repeat(MAX_URI_LEN + 100)
        ));
    }

    #[test]
    fn test_debug_me_2() {
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post");
    }

    #[test]
    fn test_invalid_debug() {
        // Test invalid fragments
        expect_invalid("at://did:plc:asdf123#");
        expect_invalid("at://did:plc:asdf123##");
        expect_invalid("#at://did:plc:asdf123");
        expect_invalid("at://did:plc:asdf123#/asdf#/asdf");
    }

    #[test]
    fn test_aturi_syntax_valid_txt_file() {
        // enforces spec basics
        expect_valid("at://did:plc:asdf123");
        expect_valid("at://user.bsky.social");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/record");

        // enforces no trailing slashes
        expect_valid("at://did:plc:asdf123");
        expect_valid("at://user.bsky.social");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/record");

        // enforces strict paths
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/asdf123");

        // is very permissive about record keys
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/asdf123");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/a");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/asdf-123");
        expect_valid("at://did:abc:123");
        expect_valid("at://did:abc:123/io.nsid.someFunc/record-key");

        expect_valid("at://did:abc:123/io.nsid.someFunc/self.");
        expect_valid("at://did:abc:123/io.nsid.someFunc/lang:");
        expect_valid("at://did:abc:123/io.nsid.someFunc/:");
        expect_valid("at://did:abc:123/io.nsid.someFunc/-");
        expect_valid("at://did:abc:123/io.nsid.someFunc/_");
        expect_valid("at://did:abc:123/io.nsid.someFunc/~");
        expect_valid("at://did:abc:123/io.nsid.someFunc/...");
    }

    #[test]
    fn test_valid_spec_basics() {
        expect_valid("at://did:plc:asdf123");
        expect_valid("at://user.bsky.social");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/record");

        expect_valid("at://did:plc:asdf123#/frag");
        expect_valid("at://user.bsky.social#/frag");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post#/frag");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/record#/frag");
    }
    #[test]
    fn test_invalid_spec_basics() {
        expect_invalid("a://did:plc:asdf123");
        expect_invalid("at//did:plc:asdf123");
        expect_invalid("at:/a/did:plc:asdf123");
        expect_invalid("at:/did:plc:asdf123");
        expect_invalid("AT://did:plc:asdf123");
        expect_invalid("http://did:plc:asdf123");
        expect_invalid("://did:plc:asdf123");
        expect_invalid("at:did:plc:asdf123");
        expect_invalid("at:/did:plc:asdf123");
        expect_invalid("at:///did:plc:asdf123");
        expect_invalid("at://:/did:plc:asdf123");
        expect_invalid("at:/ /did:plc:asdf123");
        expect_invalid("at://did:plc:asdf123 ");
        expect_invalid("at://did:plc:asdf123/ ");
        expect_invalid(" at://did:plc:asdf123");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post ");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post# ");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post#/ ");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post#/frag ");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post#fr ag");
        expect_invalid("//did:plc:asdf123");
        expect_invalid("at://name");
        expect_invalid("at://name.0");
        expect_invalid("at://diD:plc:asdf123");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.p@st");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.p$st");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.p%st");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.p&st");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.p()t");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed_post");
        expect_invalid("at://did:plc:asdf123/-com.atproto.feed.post");
        expect_invalid("at://did:plc:asdf@123/com.atproto.feed.post");

        expect_invalid("at://DID:plc:asdf123");
        expect_invalid("at://user.bsky.123");
        expect_invalid("at://bsky");
        expect_invalid("at://did:plc:");
        expect_invalid("at://did:plc:");
        expect_invalid("at://frag");

        expect_invalid(&format!(
            "at://did:plc:asdf123/com.atproto.feed.post/{}",
            "o".repeat(8200)
        ));
    }

    #[test]
    fn test_invalid_edge_cases() {
        expect_invalid("at://user.bsky.social//");
        expect_invalid("at://user.bsky.social//com.atproto.feed.post");
        expect_invalid("at://user.bsky.social/com.atproto.feed.post//");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/asdf123/more/more");
        expect_invalid("at://did:plc:asdf123/short/stuff");
        expect_invalid("at://did:plc:asdf123/12345");
    }

    #[test]
    fn test_no_trailing_slashes() {
        expect_valid("at://did:plc:asdf123");
        expect_invalid("at://did:plc:asdf123/");

        expect_valid("at://user.bsky.social");
        expect_invalid("at://user.bsky.social/");

        expect_valid("at://did:plc:asdf123/com.atproto.feed.post");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/");

        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/record");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/record/");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/record/#/frag");
    }

    #[test]
    fn test_strict_path() {
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/asdf123");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/asdf123/asdf");
    }

    #[test]
    fn test_record_keys_follow_the_record_key_syntax() {
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/asdf123");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/a");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/a~1.2-3_");
        expect_valid("at://did:plc:asdf123/com.atproto.feed.post/pre:fix");
        expect_valid(&format!(
            "at://did:plc:asdf123/com.atproto.feed.post/{}",
            "o".repeat(512)
        ));

        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/%23");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/$@!*)(:,;~.sdf123");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/~'sdf123");

        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/$");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/@");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/!");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/*");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/(");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/,");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/;");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/abc%30123");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/.");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/..");
        expect_invalid(&format!(
            "at://did:plc:asdf123/com.atproto.feed.post/{}",
            "o".repeat(513)
        ));
    }

    #[test]
    fn test_percent_encoding_is_not_a_valid_record_key() {
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/%30");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/%3");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/%");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/%zz");
        expect_invalid("at://did:plc:asdf123/com.atproto.feed.post/%%%");
    }

    #[test]
    fn test_is_very_permissive_about_fragments() {
        expect_valid("at://did:plc:asdf123#/frac");

        expect_invalid("at://did:plc:asdf123#");
        expect_invalid("at://did:plc:asdf123##");
        expect_invalid("#at://did:plc:asdf123");
        expect_invalid("at://did:plc:asdf123#/asdf#/asdf");

        expect_valid("at://did:plc:asdf123#/com.atproto.feed.post");
        expect_valid("at://did:plc:asdf123#/com.atproto.feed.post/");
        expect_valid("at://did:plc:asdf123#/asdf/");

        expect_valid("at://did:plc:asdf123/com.atproto.feed.post#/$@!*():,;~.sdf123");
        expect_valid("at://did:plc:asdf123#/[asfd]");

        expect_valid("at://did:plc:asdf123#/$");
        expect_valid("at://did:plc:asdf123#/*");
        expect_valid("at://did:plc:asdf123#/;");
        expect_valid("at://did:plc:asdf123#/,");
    }
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    const SPACE: &str = "at:space/did:plc:asdf123/com.example.group/default";
    const RECORD: &str =
        "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1/com.atproto.feed.post/abc123";
    const PUBLIC: &str = "at://did:plc:asdf123/com.atproto.feed.post/abc";

    fn strict() -> ParseAtUriStringOptions {
        ParseAtUriStringOptions::default()
    }

    fn loose() -> ParseAtUriStringOptions {
        ParseAtUriStringOptions {
            strict: false,
            ..ParseAtUriStringOptions::default()
        }
    }

    fn detailed_error(input: &str) -> String {
        let options = ParseAtUriStringOptions {
            detailed: true,
            ..ParseAtUriStringOptions::default()
        };
        parse_at_uri_string(input, &options)
            .unwrap_err()
            .to_string()
    }

    fn error(input: &str, options: &ParseAtUriStringOptions) -> String {
        parse_at_uri_string(input, options).unwrap_err().to_string()
    }

    fn assert_valid(input: &str) {
        assert!(is_at_uri_string(input, &strict()), "strict: {input}");
        assert!(is_at_uri_string(input, &loose()), "loose: {input}");
    }

    fn assert_invalid(input: &str) {
        assert!(!is_at_uri_string(input, &strict()), "strict: {input}");
    }

    fn assert_loose(input: &str) {
        assert!(!is_at_uri_string(input, &strict()), "strict: {input}");
        assert!(is_at_uri_string(input, &loose()), "loose: {input}");
    }

    #[test]
    fn valid_public_uris() {
        for input in [
            "at://did:plc:asdf123",
            "at://user.bsky.social",
            "at://did:plc:asdf123/com.atproto.feed.post",
            "at://did:plc:asdf123/com.atproto.feed.post/record",
            "at://did:plc:asdf123#/frag",
            "at://user.bsky.social#/frag",
            "at://did:plc:asdf123/com.atproto.feed.post#/frag",
            "at://did:plc:asdf123/com.atproto.feed.post/record#/frag",
            "at://did:plc:asdf123/com.atproto.feed.post/a",
            "at://did:plc:asdf123#/com.atproto.feed.post/",
            "at://did:plc:asdf123/com.atproto.feed.post#/$@!*():,;~.sdf123",
            "at://did:plc:asdf123#/[asfd]",
            "at://did:plc:asdf123#/%41",
        ] {
            assert_valid(input);
        }
        assert_valid(&format!(
            "at://did:plc:asdf123/com.atproto.feed.post/{}",
            "o".repeat(512)
        ));
        assert_valid(&format!(
            "at://did:web:x{}/com.atproto.feed.post/record",
            ".y".repeat(100)
        ));
    }

    #[test]
    fn invalid_public_uris() {
        for input in [
            "a://did:plc:asdf123",
            "at//did:plc:asdf123",
            "at:/did:plc:asdf123",
            "AT://did:plc:asdf123",
            "http://did:plc:asdf123",
            "at:did:plc:asdf123",
            "at:///did:plc:asdf123",
            "at://did:plc:asdf123 ",
            " at://did:plc:asdf123",
            "at://did:plc:asdf123/com.atproto.feed.post#fr ag",
            "//did:plc:asdf123",
            "at://name",
            "at://name.0",
            "at://diD:plc:asdf123",
            "at://did:plc:asdf123/com.atproto.feed.p@st",
            "at://did:plc:asdf123/com.atproto.feed_post",
            "at://did:plc:asdf123/-com.atproto.feed.post",
            "at://did:plc:asdf@123/com.atproto.feed.post",
            "at://did:plc:asdf123?a",
            "at://did:plc:asdf123/com.atproto.feed.post/record?q=3",
            "at://did:plc:asdf123?a=b#/frag",
            "at://DID:plc:asdf123",
            "at://user.bsky.123",
            "at://did:plc:",
            "at://did:plc:asdf123/short/stuff",
            "at://did:plc:asdf123/12345",
            "at://user.bsky.social//",
            "at://user.bsky.social//com.atproto.feed.post",
            "at://did:plc:asdf123/com.atproto.feed.post/asdf123/asdf",
            "at://did:plc:asdf123#",
            "at://did:plc:asdf123##",
            "#at://did:plc:asdf123",
            "at://did:plc:asdf123#/asdf#/asdf",
            "at://did:plc:asdf123/space/com.example.group/default",
        ] {
            assert_invalid(input);
        }
        assert_invalid(&format!(
            "at://did:plc:{}/com.atproto.feed.post/record",
            "o".repeat(8200)
        ));
        assert_invalid(&format!(
            "at://did:plc:asdf123/com.atproto.feed.post/{}",
            "o".repeat(513)
        ));
    }

    #[test]
    fn loosely_valid_public_uris() {
        for input in [
            "at://did:plc:asdf123/",
            "at://user.bsky.social/",
            "at://did:plc:asdf123/com.atproto.feed.post/",
            "at://did:plc:asdf123/com.atproto.feed.post/record/",
            "at://did:plc:asdf123/com.atproto.feed.post/record/#/frag",
            "at://did:plc:asdf123/com.atproto.feed.post/%23",
            "at://did:plc:asdf123/com.atproto.feed.post/$@!*)(:,;~.sdf123",
            "at://did:plc:asdf123/com.atproto.feed.post/%zz",
            "at://did:plc:asdf123/com.atproto.feed.post/[baz]",
            "at://did:plc:asdf123/com.atproto.feed.post?foo=bar",
            "at://did:plc:asdf123#/%zz",
            "at://did:plc:asdf123#/%4",
            "at://did:plc:asdf123#/%ff",
        ] {
            assert_loose(input);
        }
    }

    #[test]
    fn space_uris() {
        assert_valid(SPACE);
        assert_valid(RECORD);
        assert_valid(&format!("{SPACE}#/frag"));
        for input in [
            "at:space".to_string(),
            "at:space/did:plc:asdf123".to_string(),
            "at:space/did:plc:asdf123/com.example.group".to_string(),
            "at:space/did:plc:asdf123/short/default".to_string(),
            "at:space/user.bsky.social/com.example.group/default".to_string(),
            "at:space//did:plc:asdf123/com.example.group/default".to_string(),
            format!("{SPACE}/user.bsky.social/com.atproto.feed.post/abc123"),
            format!("{SPACE}/did:plc:user1"),
            format!("{SPACE}/did:plc:user1/com.atproto.feed.post"),
            format!("{SPACE}/did:plc:user1/com.atproto.feed.post/abc123/extra"),
            format!("{SPACE}/did:plc:user1/short/abc123"),
            format!("{SPACE}#"),
        ] {
            assert_invalid(&input);
            assert!(!is_at_uri_string(&input, &loose()), "loose: {input}");
        }
        for input in [
            "at:space/did:plc:asdf123/com.example.group/..".to_string(),
            format!("{SPACE}/did:plc:user1/com.atproto.feed.post/%%%"),
            format!("{SPACE}?foo=bar"),
            format!("{SPACE}/"),
        ] {
            assert_loose(&input);
        }
    }

    #[test]
    fn space_uri_accepts_any_valid_did() {
        for did in [
            "did:web:example.com",
            "did:web:foo_bar.example.com",
            "did:web:localhost%3A1234",
        ] {
            assert!(is_space_ref_string(&format!(
                "at:space/{did}/com.example.group/default"
            )));
        }
    }

    #[test]
    fn tells_space_and_public_uris_apart() {
        assert!(is_space_at_uri_string(SPACE, true));
        assert!(is_space_at_uri_string(RECORD, true));
        assert!(!is_space_at_uri_string(PUBLIC, true));
        assert!(!is_space_at_uri_string("at:space/did:plc:asdf123", true));

        assert!(is_public_at_uri_string(PUBLIC, true));
        assert!(!is_public_at_uri_string(SPACE, true));
        assert!(!is_public_at_uri_string("hello", true));

        assert!(is_space_ref_string(SPACE));
        assert!(!is_space_ref_string(RECORD));
        assert!(!is_space_ref_string(PUBLIC));

        let public_only = ParseAtUriStringOptions {
            uri_type: Some(AtUriType::Public),
            ..strict()
        };
        assert_eq!(
            error(SPACE, &public_only),
            "AtUriValidationError: Expected a public AT URI"
        );
        let space_only = ParseAtUriStringOptions {
            uri_type: Some(AtUriType::Space),
            ..strict()
        };
        assert_eq!(
            error(PUBLIC, &space_only),
            "AtUriValidationError: Expected a space AT URI"
        );
    }

    #[test]
    fn parses_public_parts() {
        let parts = parse_at_uri_string(&format!("{PUBLIC}#/a%20b"), &strict()).unwrap();
        assert!(!parts.is_space());
        assert_eq!(
            parts,
            AtUriParts::Public(PublicAtUriParts {
                authority: "did:plc:asdf123".to_string(),
                collection: Some("com.atproto.feed.post".to_string()),
                rkey: Some("abc".to_string()),
                query: None,
                hash: Some("/a b".to_string()),
            })
        );
    }

    #[test]
    fn parses_space_parts() {
        let parts = parse_at_uri_string(RECORD, &strict()).unwrap();
        assert!(parts.is_space());
        assert_eq!(
            parts,
            AtUriParts::Space(SpaceAtUriParts {
                authority: "did:plc:asdf123".to_string(),
                space_type: "com.example.group".to_string(),
                skey: "default".to_string(),
                author_did: Some("did:plc:user1".to_string()),
                collection: Some("com.atproto.feed.post".to_string()),
                rkey: Some("abc123".to_string()),
                query: None,
                hash: None,
            })
        );
        assert_eq!(
            parse_at_uri_string(&format!("{SPACE}/?a=b#/%zz"), &loose()).unwrap(),
            AtUriParts::Space(SpaceAtUriParts {
                authority: "did:plc:asdf123".to_string(),
                space_type: "com.example.group".to_string(),
                skey: "default".to_string(),
                author_did: None,
                collection: None,
                rkey: None,
                query: Some("a=b".to_string()),
                hash: Some("/%zz".to_string()),
            })
        );
    }

    #[test]
    fn reports_why_a_public_uri_is_invalid() {
        for (input, message) in [
            ("at://name", "ATURI has invalid authority"),
            ("at://did:plc:a/short", "ATURI has invalid collection"),
            (
                "at://did:plc:a#frag",
                "ATURI has invalid fragment (Invalid JSON pointer)",
            ),
            (
                "at://did:plc:a#/%zz",
                "ATURI has invalid fragment (Invalid percent-encoding)",
            ),
            ("at://did:plc:a/", "ATURI can not have a trailing slash"),
            ("at://did:plc:a?b=c", "ATURI query part is not allowed"),
            (
                "at://did:plc:a/com.example.post/..",
                "ATURI has invalid record key",
            ),
            ("at://did:plc:a b", "Disallowed characters in ATURI (ASCII)"),
            ("at://a.b/c/d/e", "ATURI does not match expected format"),
        ] {
            assert_eq!(
                error(input, &strict()),
                format!("AtUriValidationError: {message}")
            );
        }
        assert_eq!(
            error(&format!("at://{}", "a".repeat(MAX_URI_LEN)), &strict()),
            "AtUriValidationError: ATURI exceeds maximum length"
        );
    }

    #[test]
    fn explains_a_format_mismatch_when_detailed() {
        for (input, message) in [
            (
                "http://did:plc:a",
                "ATURI must start with \"at://\" or \"at:space/\"",
            ),
            ("at://a.b//c", "ATURI can not have empty path segments"),
            (
                "at://a.b/c/d/e",
                "ATURI can not have more than two path segments",
            ),
            ("at:///c/", "ATURI does not match expected format"),
            ("at:///c", "ATURI does not match expected format"),
            ("at://#/frag", "ATURI does not match expected format"),
        ] {
            assert_eq!(
                detailed_error(input),
                format!("AtUriValidationError: {message}")
            );
        }
    }

    #[test]
    fn reports_why_a_space_uri_is_invalid() {
        for (input, message) in [
            (
                "at:space/did:plc:a".to_string(),
                "Space ATURI does not match expected format",
            ),
            (
                "at:space/a.b/com.example.group/default".to_string(),
                "Space ATURI authority must be a DID",
            ),
            (
                "at:space/did:plc:a/short/default".to_string(),
                "Space ATURI has invalid space type",
            ),
            (
                format!("{SPACE}/a.b/com.example.post/abc"),
                "Space ATURI author must be a DID",
            ),
            (
                format!("{SPACE}/did:plc:b/short/abc"),
                "Space ATURI has invalid collection",
            ),
            (
                format!("{SPACE}#frag"),
                "Space ATURI has invalid fragment (Invalid JSON pointer)",
            ),
            (
                format!("{SPACE}/"),
                "Space ATURI can not have a trailing slash",
            ),
            (
                format!("{SPACE}?a=b"),
                "Space ATURI query part is not allowed",
            ),
            (
                "at:space/did:plc:a/com.example.group/..".to_string(),
                "Space ATURI has invalid space key",
            ),
            (
                format!("{SPACE}/did:plc:b/com.example.post/.."),
                "Space ATURI has invalid record key",
            ),
        ] {
            assert_eq!(
                error(&input, &strict()),
                format!("AtUriValidationError: {message}")
            );
        }
    }

    #[test]
    fn legacy_validators_accept_space_uris() {
        let uri = ensure_valid_at_uri(RECORD).unwrap();
        assert!(uri.is_space);
        assert_eq!(uri.to_string(), RECORD);
        assert!(ensure_valid_at_uri_regex(SPACE).is_ok());

        let invalid = "at:space/did:plc:asdf123";
        assert!(ensure_valid_at_uri(invalid).is_err());
        assert!(ensure_valid_at_uri_regex(invalid).is_err());
    }
}
