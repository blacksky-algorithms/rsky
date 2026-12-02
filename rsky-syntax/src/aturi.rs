use crate::aturi_validation::{
    is_valid_did, is_valid_nsid, parse_at_uri_string, AtUriType, ParseAtUriStringOptions,
    SPACE_URI_PREFIX,
};
use crate::did::ensure_valid_did;
use crate::nsid::ensure_valid_nsid;
use crate::record_key::{ensure_valid_record_key, is_valid_record_key};
use anyhow::{bail, Result};
use lazy_static::lazy_static;
use regex::Regex;
use std::fmt::Display;
use std::str::FromStr;
use url::Url;

fn capture_groups<'a>(regex: &Regex, input: &'a str) -> Option<Vec<&'a str>> {
    regex.captures(input).map(|captures| {
        captures
            .iter()
            .skip(1) // Skip the first capture which is the entire match
            .map(|c| c.map_or("", |m| m.as_str()))
            .collect()
    })
}

const PUBLIC_URI_PREFIX: &str = "at://";

fn public_uri_regex(input: &str) -> Option<Vec<&str>> {
    lazy_static! {
        static ref RE: Regex = Regex::new(r"(?i)^(at://)?((?:did:[a-z0-9._:%-]+)|(?:[a-z0-9][a-z0-9.:-]*))(/[^?#\s]*)?(\?[^#\s]+)?(#[^\s]+)?$").unwrap();
    }
    capture_groups(&RE, input)
}

fn is_host(host: &str) -> bool {
    let bytes = host.as_bytes();
    let is_did = bytes.len() > 4
        && bytes[..4].eq_ignore_ascii_case(b"did:")
        && bytes[4..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'%' | b'-'));
    let is_name = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-'));
    is_did || is_name
}

fn has_whitespace(part: &str) -> bool {
    part.bytes().any(|b| matches!(b, b' ' | 0x09..=0x0D))
}

fn scan_after_protocol(rest: &str) -> Option<[&str; 4]> {
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, tail) = rest.split_at(host_end);
    let path_end = match tail.starts_with('/') {
        true => tail.find(['?', '#']).unwrap_or(tail.len()),
        false => 0,
    };
    let (path, tail) = tail.split_at(path_end);
    let query_end = match tail.starts_with('?') {
        true => tail.find('#').unwrap_or(tail.len()),
        false => 0,
    };
    let (query, hash) = tail.split_at(query_end);
    let is_match = is_host(host)
        && query.len() != 1
        && hash.len() != 1
        && !has_whitespace(path)
        && !has_whitespace(query)
        && !has_whitespace(hash);
    is_match.then_some([host, path, query, hash])
}

/// Matches ASCII input exactly as `public_uri_regex` does, without running the regex.
fn scan_public_uri(input: &str) -> Option<[&str; 5]> {
    input
        .get(..PUBLIC_URI_PREFIX.len())
        .filter(|protocol| protocol.eq_ignore_ascii_case(PUBLIC_URI_PREFIX))
        .and_then(|protocol| {
            scan_after_protocol(&input[PUBLIC_URI_PREFIX.len()..])
                .map(|[host, path, query, hash]| [protocol, host, path, query, hash])
        })
        .or_else(|| {
            scan_after_protocol(input)
                .map(|[host, path, query, hash]| ["", host, path, query, hash])
        })
}

fn public_uri_groups(input: &str) -> Option<[&str; 5]> {
    if input.is_ascii() {
        scan_public_uri(input)
    } else {
        public_uri_regex(input).and_then(|groups| groups.try_into().ok())
    }
}

pub fn atp_uri_regex(input: &str) -> Option<Vec<&str>> {
    public_uri_groups(input).map(|groups| groups.to_vec())
}

pub fn space_uri_regex(input: &str) -> Option<Vec<&str>> {
    lazy_static! {
        static ref RE: Regex =
            Regex::new(r"(?i)^(at:space/)(did:[a-z0-9._:%-]+)(/[^?#\s]*)?(\?[^#\s]+)?(#[^\s]+)?$")
                .unwrap();
    }
    capture_groups(&RE, input)
}

pub fn relative_regex(input: &str) -> Option<Vec<&str>> {
    lazy_static! {
        static ref RE: Regex = Regex::new(r"(?i)^(/[^?#\s]*)?(\?[^#\s]+)?(#[^\s]+)?$").unwrap();
    }
    capture_groups(&RE, input)
}

pub struct ParsedOutput {
    pub hash: String,
    pub host: String,
    pub pathname: String,
    pub search_params: Vec<(String, String)>,
    pub is_space: bool,
}

pub struct ParsedRelativeOutput {
    pub hash: String,
    pub pathname: String,
    pub search_params: Vec<(String, String)>,
}

/// On a space URI (`at:space/{spaceDid}/...`), `host` holds the space DID and `pathname` the segments after it.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct AtUri {
    pub hash: String,
    pub host: String,
    pub pathname: String,
    pub search_params: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_space: bool,
}

impl AtUri {
    /// Build an AtUri from pre-validated components without regex parsing.
    /// Use this when host and pathname are already known-good (e.g., from MST keys).
    #[must_use]
    pub fn from_parts(host: String, pathname: String) -> Self {
        Self {
            hash: String::new(),
            host,
            pathname,
            search_params: Vec::new(),
            is_space: false,
        }
    }

    pub fn new(uri: String, base: Option<String>) -> Result<Self> {
        let parsed: ParsedOutput = match base {
            Some(base) => match parse(&base)? {
                None => bail!("Invalid at uri: `{base}`"),
                Some(parsed_base) => match parse_relative(&uri)? {
                    None => bail!("Invalid path: `{uri}`"),
                    Some(relativep) => ParsedOutput {
                        hash: relativep.hash,
                        host: parsed_base.host,
                        pathname: relativep.pathname,
                        search_params: relativep.search_params,
                        is_space: parsed_base.is_space,
                    },
                },
            },
            None => match parse(&uri)? {
                None => bail!("Invalid at uri: `{uri}`"),
                Some(result) => result,
            },
        };
        let at_uri = Self {
            hash: parsed.hash,
            host: parsed.host,
            pathname: parsed.pathname,
            search_params: parsed.search_params,
            is_space: parsed.is_space,
        };
        if at_uri.is_space {
            at_uri.ensure_valid_space()?;
        }
        Ok(at_uri)
    }

    /// Public URIs stay lenient for historical reasons; a space URI must be valid in full.
    fn ensure_valid_space(&self) -> Result<()> {
        let options = ParseAtUriStringOptions {
            uri_type: Some(AtUriType::Space),
            ..ParseAtUriStringOptions::default()
        };
        parse_at_uri_string(&self.to_string(), &options)?;
        Ok(())
    }

    fn segments(&self) -> Vec<&str> {
        self.pathname.split('/').filter(|s| !s.is_empty()).collect()
    }

    fn space_segment(&self, index: usize, is_valid: fn(&str) -> bool) -> Option<String> {
        if !self.is_space {
            return None;
        }
        self.segments()
            .get(index)
            .filter(|segment| is_valid(segment))
            .map(|segment| segment.to_string())
    }

    /// The record path of a space URI follows its author, so a space ref has none to set.
    fn set_space_record_segment(&mut self, offset: usize, v: String) -> Result<()> {
        let mut segments: Vec<String> = self.segments().into_iter().map(String::from).collect();
        if segments.len() < 3 {
            bail!("Cannot set a record path on space URI `{self}` without an author");
        }
        let index = 3 + offset;
        segments.resize(segments.len().max(index + 1), "undefined".to_string());
        segments[index] = v;
        self.pathname = segments.join("/");
        Ok(())
    }

    pub fn make(
        handle_or_did: String,
        collection: Option<String>,
        rkey: Option<String>,
    ) -> Result<Self> {
        let mut str = handle_or_did;
        if let Some(collection) = collection {
            str += format!("/{collection}").as_str();
        }
        if let Some(rkey) = rkey {
            str += format!("/{rkey}").as_str();
        }
        AtUri::new(str, None)
    }

    pub fn get_protocol(&self) -> String {
        "at:".to_string()
    }

    pub fn get_origin(&self) -> String {
        if self.is_space {
            format!("{SPACE_URI_PREFIX}{}", self.host)
        } else {
            format!("{PUBLIC_URI_PREFIX}{}", self.host)
        }
    }

    pub fn get_hostname(&self) -> &String {
        &self.host
    }

    /// A space URI is addressed under its space DID, never a handle.
    pub fn set_hostname(&mut self, v: String) -> Result<()> {
        if self.is_space {
            ensure_valid_did(v.as_str())?;
        }
        self.host = v;
        Ok(())
    }

    pub fn get_space_did(&self) -> Option<String> {
        (self.is_space && is_valid_did(&self.host)).then(|| self.host.clone())
    }

    pub fn get_space_type(&self) -> Option<String> {
        self.space_segment(0, is_valid_nsid)
    }

    pub fn get_skey(&self) -> Option<String> {
        self.space_segment(1, |skey| is_valid_record_key(skey))
    }

    pub fn get_author_did(&self) -> Option<String> {
        if self.is_space {
            return self.space_segment(2, is_valid_did);
        }
        is_valid_did(&self.host).then(|| self.host.clone())
    }

    pub fn get_search(&self) -> Result<Option<String>> {
        let url = Url::parse_with_params("http://example.com", &self.search_params)?;
        match url.query() {
            Some(query) => Ok(Some(query.to_string())),
            None => Ok(None),
        }
    }

    pub fn set_search(&mut self, v: String) -> Result<()> {
        let dummy_url = format!("http://example.com{}", v);
        let url = Url::parse(&dummy_url)?;
        let query_pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|pair| (pair.0.to_string(), pair.1.to_string()))
            .collect();
        self.search_params = query_pairs;
        Ok(())
    }

    pub fn get_collection(&self) -> String {
        if self.is_space {
            return self.space_segment(3, is_valid_nsid).unwrap_or_default();
        }
        self.pathname
            .split('/')
            .nth(1)
            .unwrap_or_default()
            .to_string()
    }

    pub fn set_collection(&mut self, v: String) -> Result<()> {
        if self.is_space {
            ensure_valid_nsid(v.as_str())?;
            return self.set_space_record_segment(0, v);
        }
        let mut parts: Vec<String> = self
            .pathname
            .split("/")
            .collect::<Vec<&str>>()
            .into_iter()
            .map(|p| p.to_string())
            .collect::<Vec<String>>();
        if !parts.is_empty() {
            parts[0] = v;
        } else {
            parts.push(v);
        }
        self.pathname = parts.join("/");
        Ok(())
    }

    pub fn get_rkey(&self) -> String {
        if self.is_space {
            return self
                .space_segment(4, |rkey| is_valid_record_key(rkey))
                .unwrap_or_default();
        }
        self.pathname
            .split('/')
            .nth(2)
            .unwrap_or_default()
            .to_string()
    }

    pub fn set_rkey(&mut self, v: String) -> Result<()> {
        if self.is_space {
            ensure_valid_record_key(v.as_str())?;
            return self.set_space_record_segment(1, v);
        }
        let mut parts: Vec<String> = self
            .pathname
            .split("/")
            .collect::<Vec<&str>>()
            .into_iter()
            .map(|p| p.to_string())
            .collect::<Vec<String>>();
        if parts.len() > 1 {
            parts[1] = v;
        } else if !parts.is_empty() {
            parts.push(v);
        } else {
            parts.push("undefined".to_string());
            parts.push(v);
        }
        self.pathname = parts.join("/");
        Ok(())
    }

    pub fn get_href(&self) -> String {
        self.to_string()
    }
}

fn query_pairs(query: &str) -> Result<Vec<(String, String)>> {
    if query.is_empty() {
        return Ok(Vec::new());
    }
    let url = Url::parse(&format!("http://example.com{query}"))?;
    Ok(url
        .query_pairs()
        .map(|pair| (pair.0.to_string(), pair.1.to_string()))
        .collect())
}

pub fn parse(str: &str) -> Result<Option<ParsedOutput>> {
    let is_space = str.starts_with(SPACE_URI_PREFIX);
    let groups = if is_space {
        space_uri_regex(str).and_then(|groups| groups.try_into().ok())
    } else {
        public_uri_groups(str)
    };
    let Some([_, host, pathname, query, hash]) = groups else {
        return Ok(None);
    };
    Ok(Some(ParsedOutput {
        hash: hash.to_string(),
        host: host.to_string(),
        pathname: pathname.to_string(),
        search_params: query_pairs(query)?,
        is_space,
    }))
}

pub fn parse_relative(str: &str) -> Result<Option<ParsedRelativeOutput>> {
    let Some(matches) = relative_regex(str) else {
        return Ok(None);
    };
    Ok(Some(ParsedRelativeOutput {
        hash: matches[2].to_string(),
        pathname: matches[0].to_string(),
        search_params: query_pairs(matches[1])?,
    }))
}

impl Display for AtUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (prefix, path, hash) = if self.is_space {
            let hash = if self.hash == "#" { "" } else { &self.hash };
            (SPACE_URI_PREFIX, self.pathname.trim_end_matches('/'), hash)
        } else {
            (
                PUBLIC_URI_PREFIX,
                self.pathname.as_str(),
                self.hash.as_str(),
            )
        };
        f.write_str(prefix)?;
        f.write_str(&self.host)?;
        if !(path.starts_with('/') || self.is_space && path.is_empty()) {
            f.write_str("/")?;
        }
        f.write_str(path)?;
        if !self.search_params.is_empty() {
            if let Ok(Some(search)) = self.get_search() {
                write!(f, "?{search}")?;
            }
        }
        if !hash.is_empty() && !hash.starts_with('#') {
            f.write_str("#")?;
        }
        f.write_str(hash)
    }
}

impl TryFrom<&str> for AtUri {
    type Error = anyhow::Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        AtUri::new(value.to_string(), None)
    }
}

impl TryFrom<String> for AtUri {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        AtUri::new(value, None)
    }
}

impl TryFrom<&String> for AtUri {
    type Error = anyhow::Error;

    fn try_from(value: &String) -> Result<Self, Self::Error> {
        AtUri::new(value.to_string(), None)
    }
}

impl From<AtUri> for String {
    fn from(value: AtUri) -> Self {
        value.to_string()
    }
}

impl From<&AtUri> for String {
    fn from(value: &AtUri) -> Self {
        value.to_string()
    }
}

impl From<&&AtUri> for String {
    fn from(value: &&AtUri) -> Self {
        value.to_string()
    }
}

/// A space, as distinct from a record within one: `at:space/{spaceDid}/{spaceType}/{skey}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct SpaceRef {
    pub space_did: String,
    pub space_type: String,
    pub skey: String,
}

impl SpaceRef {
    /// The space any space URI belongs to.
    pub fn for_uri(uri: &str) -> Result<Self> {
        let at_uri = AtUri::new(uri.to_string(), None)?;
        match (
            at_uri.get_space_did(),
            at_uri.get_space_type(),
            at_uri.get_skey(),
        ) {
            (Some(space_did), Some(space_type), Some(skey)) => Ok(Self {
                space_did,
                space_type,
                skey,
            }),
            _ => bail!("Invalid space ref: `{uri}`"),
        }
    }

    /// Read a space ref, refusing the URI of a record within a space.
    pub fn parse(uri: &str) -> Result<Self> {
        let space_ref = Self::for_uri(uri)?;
        if space_ref.to_string() != uri {
            bail!("Invalid space ref: `{uri}`");
        }
        Ok(space_ref)
    }

    pub fn record_uri(&self, author_did: &str, collection: &str, rkey: &str) -> Result<AtUri> {
        ensure_valid_did(author_did)?;
        ensure_valid_nsid(collection)?;
        ensure_valid_record_key(rkey)?;
        AtUri::new(format!("{self}/{author_did}/{collection}/{rkey}"), None)
    }
}

impl Display for SpaceRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{SPACE_URI_PREFIX}{}/{}/{}",
            self.space_did, self.space_type, self.skey
        )
    }
}

impl FromStr for SpaceRef {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl TryFrom<String> for SpaceRef {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<SpaceRef> for String {
    fn from(value: SpaceRef) -> Self {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper function that constructs AtUri using the new() method and returns a Result
    fn create_at_uri(
        host: &str,
        pathname: &str,
        search_params: Vec<(String, String)>,
        hash: &str,
    ) -> Result<AtUri> {
        let mut uri = AtUri::new(host.to_string(), None)?;
        uri.pathname = pathname.to_string();
        uri.search_params = search_params;
        uri.hash = hash.to_string();
        Ok(uri)
    }

    #[test]
    fn test_display_basic_uri() {
        // Test a basic AT URI with just host and pathname
        let uri = create_at_uri("example.com", "app.bsky.feed.post/123", vec![], "")
            .expect("Should create valid basic URI");
        assert_eq!(uri.to_string(), "at://example.com/app.bsky.feed.post/123");
    }

    #[test]
    fn test_display_empty_pathname() {
        // Empty pathname should result in a single slash
        let uri = create_at_uri("example.com", "", vec![], "")
            .expect("Should create valid URI with empty pathname");
        assert_eq!(uri.to_string(), "at://example.com/");
    }

    #[test]
    fn test_display_with_did() {
        // Test URI with DID in host
        let uri = create_at_uri(
            "did:plc:44ybard66vv44zksje25o7dz",
            "app.bsky.feed.post/123",
            vec![],
            "",
        )
        .expect("Should create valid URI with DID");
        assert_eq!(
            uri.to_string(),
            "at://did:plc:44ybard66vv44zksje25o7dz/app.bsky.feed.post/123"
        );
    }

    #[test]
    fn test_display_with_search_params() {
        // Test URI with query parameters
        let uri = create_at_uri(
            "example.com",
            "app.bsky.feed.post/123",
            vec![
                ("key1".to_string(), "value1".to_string()),
                ("key2".to_string(), "value2".to_string()),
            ],
            "",
        )
        .expect("Should create valid URI with search parameters");
        assert_eq!(
            uri.to_string(),
            "at://example.com/app.bsky.feed.post/123?key1=value1&key2=value2"
        );
    }

    #[test]
    fn test_display_with_hash() {
        // Test URI with hash fragment
        let uri = create_at_uri("example.com", "app.bsky.feed.post/123", vec![], "fragment")
            .expect("Should create valid URI with hash fragment");
        assert_eq!(
            uri.to_string(),
            "at://example.com/app.bsky.feed.post/123#fragment"
        );
    }

    #[test]
    fn test_display_complete_uri() {
        // Test URI with all components
        let uri = create_at_uri(
            "example.com",
            "app.bsky.feed.post/123",
            vec![("key".to_string(), "value".to_string())],
            "fragment",
        )
        .expect("Should create valid complete URI");
        assert_eq!(
            uri.to_string(),
            "at://example.com/app.bsky.feed.post/123?key=value#fragment"
        );
    }

    #[test]
    fn test_display_pathname_formatting() {
        // Test pathname without leading slash gets one added
        let uri = create_at_uri("example.com", "app.bsky.feed.post/123", vec![], "")
            .expect("Should create valid URI with pathname");
        assert!(uri.to_string().contains("/app.bsky.feed.post/123"));
    }

    #[test]
    fn test_display_search_params_formatting() {
        // Test search params formatting without leading question mark
        let uri = create_at_uri(
            "example.com",
            "path",
            vec![("key".to_string(), "value".to_string())],
            "",
        )
        .expect("Should create valid URI with search params");
        let result = uri.to_string();
        assert!(result.contains("?key=value"));
        assert!(
            !result.contains("??"),
            "Should not contain double question marks"
        );
    }

    #[test]
    fn test_display_hash_formatting() {
        // Test hash formatting without leading hash symbol
        let uri = create_at_uri("example.com", "path", vec![], "fragment")
            .expect("Should create valid URI with hash");
        let result = uri.to_string();
        assert!(result.contains("#fragment"));
        assert!(
            !result.contains("##"),
            "Should not contain double hash symbols"
        );
    }

    #[test]
    fn test_display_spec_compliance() {
        // Test various cases from the AT URI spec examples
        let cases = vec![
            (
                "foo.com",
                "com.example.foo/123",
                "at://foo.com/com.example.foo/123",
            ),
            (
                "did:plc:44ybard66vv44zksje25o7dz",
                "app.bsky.feed.post/3jwdwj2ctlk26",
                "at://did:plc:44ybard66vv44zksje25o7dz/app.bsky.feed.post/3jwdwj2ctlk26",
            ),
            (
                "bnewbold.bsky.team",
                "app.bsky.feed.post/3jwdwj2ctlk26",
                "at://bnewbold.bsky.team/app.bsky.feed.post/3jwdwj2ctlk26",
            ),
        ];

        for (host, pathname, expected) in cases {
            let uri = create_at_uri(host, pathname, vec![], "")
                .expect("Should create valid URI for spec compliance test");
            assert_eq!(uri.to_string(), expected);
        }
    }

    // one negative test
    #[test]
    fn test_invalid_query_parameters() {
        let invalid_cases = vec![
            // Empty key
            vec![("".to_string(), "value".to_string())],
            // Multiple question marks
            vec![("??key".to_string(), "value".to_string())],
            // Invalid characters in query params
            vec![("key#invalid".to_string(), "value".to_string())],
        ];

        for search_params in invalid_cases {
            let result = create_at_uri("example.com", "path", search_params.clone(), "");

            // If construction succeeds (query param validation might not be in new())
            if let Ok(uri) = result {
                let display_result = uri.to_string();
                assert!(
                    display_result.matches('?').count() <= 1,
                    "Query string should contain at most one question mark: {}",
                    display_result
                );
            }
        }
    }

    #[test]
    fn test_valid_str_conversion() {
        let valid_cases = vec![
            "did:plc:44ybard66vv44zksje25o7dz/app.bsky.feed.post/3jwdwj2ctlk26",
            "at://foo.com/com.example.foo/123",
            "bnewbold.bsky.team/app.bsky.feed.post/3jwdwj2ctlk26",
        ];

        for case in valid_cases {
            let result: Result<AtUri, _> = case.try_into();
            assert!(result.is_ok(), "Failed to parse valid URI: {}", case);

            let uri = result.unwrap();
            assert_eq!(
                uri.to_string(),
                format!("at://{}", case.trim_start_matches("at://"))
            );
        }
    }

    #[test]
    fn test_valid_string_conversion() {
        let valid_cases = vec![
            String::from("did:plc:44ybard66vv44zksje25o7dz/app.bsky.feed.post/3jwdwj2ctlk26"),
            String::from("at://foo.com/com.example.foo/123"),
            String::from("bnewbold.bsky.team/app.bsky.feed.post/3jwdwj2ctlk26"),
        ];

        for case in valid_cases {
            let result: Result<AtUri, _> = case.clone().try_into();
            assert!(result.is_ok(), "Failed to parse valid URI: {}", case);

            let uri = result.unwrap();
            assert_eq!(
                uri.to_string(),
                format!("at://{}", case.trim_start_matches("at://"))
            );
        }
    }

    #[test]
    fn test_invalid_str_conversion() {
        let invalid_cases = vec![
            "", // Empty string
        ];

        for case in invalid_cases {
            let result: Result<AtUri, _> = case.try_into();
            assert!(result.is_err(), "Unexpectedly parsed invalid URI: {}", case);
        }
    }

    #[test]
    fn test_invalid_string_conversion() {
        let invalid_cases = vec![String::from("")];

        for case in invalid_cases {
            let result: Result<AtUri, _> = case.clone().try_into();
            assert!(result.is_err(), "Unexpectedly parsed invalid URI: {}", case);
        }
    }

    #[test]
    fn test_conversion_with_query_params() {
        let uri_str = "at://host.com/collection/123?key=value";
        let result: Result<AtUri, _> = uri_str.try_into();
        assert!(result.is_ok());
        let uri = result.unwrap();
        assert_eq!(uri.host, "host.com");
        assert_eq!(uri.get_collection(), "collection");
        assert_eq!(uri.get_rkey(), "123");
        assert_eq!(
            uri.search_params,
            vec![("key".to_string(), "value".to_string())]
        );
    }

    #[test]
    fn test_conversion_with_hash() {
        let uri_str = "at://host.com/collection/123#fragment";
        let result: Result<AtUri, _> = uri_str.try_into();
        assert!(result.is_ok());
        let uri = result.unwrap();
        assert_eq!(uri.host, "host.com");
        assert_eq!(uri.get_collection(), "collection");
        assert_eq!(uri.get_rkey(), "123");
        assert_eq!(uri.hash, "#fragment");
    }

    #[test]
    fn test_conversion_full_uri() {
        let uri_str = "at://host.com/collection/123?key=value#fragment";
        let result: Result<AtUri, _> = uri_str.try_into();
        assert!(
            result.is_ok(),
            "test_conversion_full_uri error: Validation error {:?}",
            result
        );
        let uri = result.unwrap();
        assert_eq!(uri.host, "host.com");
        assert_eq!(uri.get_collection(), "collection");
        assert_eq!(uri.get_rkey(), "123");
        assert_eq!(
            uri.search_params,
            vec![("key".to_string(), "value".to_string())]
        );
        assert_eq!(uri.hash, "#fragment");
    }

    #[test]
    fn test_uri_modifications() -> Result<()> {
        // Start with basic URI
        let mut uri = AtUri::new("at://foo.com".to_string(), None)?;
        assert_eq!(uri.to_string(), "at://foo.com/");

        // Test host modifications
        uri.set_hostname("bar.com".to_string())?;
        assert_eq!(uri.to_string(), "at://bar.com/");
        uri.set_hostname("did:web:localhost%3A1234".to_string())?;
        assert_eq!(uri.to_string(), "at://did:web:localhost%3A1234/");
        uri.set_hostname("foo.com".to_string())?;
        assert_eq!(uri.to_string(), "at://foo.com/");

        // Test pathname modifications
        uri.pathname = "/".to_string();
        assert_eq!(uri.to_string(), "at://foo.com/");
        uri.pathname = "/foo".to_string();
        assert_eq!(uri.to_string(), "at://foo.com/foo");
        uri.pathname = "foo".to_string();
        assert_eq!(uri.to_string(), "at://foo.com/foo");

        // Test collection and rkey modifications
        uri.set_collection("com.example.foo".to_string())?;
        uri.set_rkey("123".to_string())?;
        assert_eq!(uri.to_string(), "at://foo.com/com.example.foo/123");
        uri.set_rkey("124".to_string())?;
        assert_eq!(uri.to_string(), "at://foo.com/com.example.foo/124");
        uri.set_collection("com.other.foo".to_string())?;
        assert_eq!(uri.to_string(), "at://foo.com/com.other.foo/124");
        uri.pathname = "".to_string();
        uri.set_rkey("123".to_string())?;
        assert_eq!(uri.to_string(), "at://foo.com/123");
        uri.pathname = "foo".to_string();

        // Test search parameter modifications
        uri.set_search("?foo=bar".to_string())?;
        assert_eq!(uri.to_string(), "at://foo.com/foo?foo=bar");
        uri.search_params = vec![
            ("foo".to_string(), "bar".to_string()),
            ("baz".to_string(), "buux".to_string()),
        ];
        assert_eq!(uri.to_string(), "at://foo.com/foo?foo=bar&baz=buux");

        // Test hash modifications
        // @TODO should set # automatically if not set to conform with typescript
        // see https://github.com/bluesky-social/atproto/blob/688ff0/packages/syntax/tests/aturi.test.ts#L314
        // uri.hash = "#hash".to_string();
        // assert_eq!(uri.to_string(), "at://foo.com/foo?foo=bar&baz=buux#hash");
        // uri.hash = "hash".to_string();  // Should automatically add # when missing
        // assert_eq!(uri.to_string(), "at://foo.com/foo?foo=bar&baz=buux#hash");

        Ok(())
    }

    #[test]
    fn test_relative_uris() -> Result<()> {
        // Define test cases as tuples of (input, expected_pathname, expected_search, expected_hash)
        let test_cases = vec![
            ("", "", "", ""),
            ("/", "/", "", ""),
            ("/foo", "/foo", "", ""),
            ("/foo/", "/foo/", "", ""),
            ("/foo/bar", "/foo/bar", "", ""),
            ("?foo=bar", "", "foo=bar", ""),
            ("?foo=bar&baz=buux", "", "foo=bar&baz=buux", ""),
            ("/?foo=bar", "/", "foo=bar", ""),
            ("/foo?foo=bar", "/foo", "foo=bar", ""),
            ("/foo/?foo=bar", "/foo/", "foo=bar", ""),
            ("#hash", "", "", "#hash"),
            ("/#hash", "/", "", "#hash"),
            ("/foo#hash", "/foo", "", "#hash"),
            ("/foo/#hash", "/foo/", "", "#hash"),
            ("?foo=bar#hash", "", "foo=bar", "#hash"),
        ];

        // Define base URIs to test against
        let base_uris = vec![
            "did:web:localhost%3A1234",
            "at://did:web:localhost%3A1234",
            "at://did:web:localhost%3A1234/foo/bar?foo=bar&baz=buux#hash",
        ];

        for base in base_uris {
            let base_uri = AtUri::new(base.to_string(), None)?;

            for (relative, exp_path, exp_search, exp_hash) in test_cases.iter() {
                let uri = AtUri::new(relative.to_string(), Some(base.to_string()))?;

                // Verify the components match expectations
                assert_eq!(uri.get_protocol(), "at:".to_string());
                assert_eq!(uri.host, base_uri.host);
                assert_eq!(uri.get_hostname(), base_uri.get_hostname());
                assert_eq!(uri.get_origin(), base_uri.get_origin());
                assert_eq!(uri.pathname, exp_path.to_string());

                // Compare search params
                if exp_search.is_empty() {
                    assert!(uri.get_search()?.is_none() || uri.get_search()?.unwrap().is_empty());
                } else {
                    assert_eq!(uri.get_search()?.unwrap(), exp_search.to_string());
                }

                // Compare hash
                assert_eq!(uri.hash, exp_hash.to_string());
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod space_tests {
    use super::*;
    const SPACE: &str = "at:space/did:plc:asdf123/com.example.group/default";
    const RECORD: &str =
        "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1/com.atproto.feed.post/abc123";

    fn at_uri(uri: &str) -> AtUri {
        AtUri::new(uri.to_string(), None).unwrap()
    }

    fn is_invalid(uri: &str) -> bool {
        AtUri::new(uri.to_string(), None).is_err()
    }

    #[test]
    fn reads_the_parts_of_a_space_ref() {
        let uri = at_uri(SPACE);
        assert!(uri.is_space);
        assert_eq!(uri.get_origin(), "at:space/did:plc:asdf123");
        assert_eq!(uri.get_hostname(), "did:plc:asdf123");
        assert_eq!(uri.get_space_did().as_deref(), Some("did:plc:asdf123"));
        assert_eq!(uri.get_space_type().as_deref(), Some("com.example.group"));
        assert_eq!(uri.get_skey().as_deref(), Some("default"));
        assert_eq!(uri.get_author_did(), None);
        assert_eq!(uri.get_collection(), "");
        assert_eq!(uri.get_rkey(), "");
        assert_eq!(uri.to_string(), SPACE);
    }

    #[test]
    fn reads_the_record_part_of_a_record_uri() {
        let uri = at_uri(RECORD);
        assert!(uri.is_space);
        assert_eq!(uri.get_space_did().as_deref(), Some("did:plc:asdf123"));
        assert_eq!(uri.get_author_did().as_deref(), Some("did:plc:user1"));
        assert_eq!(uri.get_collection(), "com.atproto.feed.post");
        assert_eq!(uri.get_rkey(), "abc123");
        assert_eq!(uri.to_string(), RECORD);
    }

    #[test]
    fn has_no_space_parts_on_a_public_uri() {
        let uri = at_uri("at://did:plc:asdf123/com.atproto.feed.post/abc");
        assert!(!uri.is_space);
        assert_eq!(uri.get_author_did().as_deref(), Some("did:plc:asdf123"));
        assert_eq!(uri.get_space_did(), None);
        assert_eq!(uri.get_space_type(), None);
        assert_eq!(uri.get_skey(), None);
        assert_eq!(
            at_uri("at://user.bsky.social/com.atproto.feed.post/abc").get_author_did(),
            None
        );
    }

    #[test]
    fn builds_a_public_uri_from_parts() {
        let uri = AtUri::from_parts(
            "did:plc:asdf123".to_string(),
            "/com.atproto.feed.post/abc".to_string(),
        );
        assert!(!uri.is_space);
        assert_eq!(
            uri.to_string(),
            "at://did:plc:asdf123/com.atproto.feed.post/abc"
        );
    }

    #[test]
    fn reads_the_space_path_segment_as_a_public_collection() {
        let uri = at_uri("at://did:plc:asdf123/space/com.example.group/default");
        assert!(!uri.is_space);
        assert_eq!(uri.get_collection(), "space");
        assert_eq!(uri.get_space_did(), None);
    }

    #[test]
    fn rejects_invalid_space_parts() {
        for invalid in [
            "at:space/did:plc:asdf123/short/default".to_string(),
            "at:space/did:plc:asdf123/com.example.group/..".to_string(),
            "at:space/user.bsky.social/com.example.group/default".to_string(),
            "at:space/did:plc/com.example.group/default".to_string(),
            format!("{SPACE}/user.bsky.social/com.atproto.feed.post/abc123"),
            format!("{SPACE}/did:plc:user1/short/abc123"),
            format!("{SPACE}/did:plc:user1/com.atproto.feed.post/.."),
            format!("{SPACE}?foo=bar"),
        ] {
            assert!(is_invalid(&invalid), "{invalid}");
        }
    }

    #[test]
    fn references_only_a_space_or_a_record_in_a_space() {
        for invalid in [
            "at:space/did:plc:asdf123".to_string(),
            "at:space/did:plc:asdf123/com.example.group".to_string(),
            format!("{SPACE}/did:plc:user1"),
            format!("{SPACE}/did:plc:user1/com.atproto.feed.post"),
            format!("{RECORD}/extra"),
        ] {
            assert!(is_invalid(&invalid), "{invalid}");
        }
        assert!(AtUri::new("/com.example.group".to_string(), Some(SPACE.to_string())).is_err());
    }

    #[test]
    fn accepts_any_valid_did_as_the_space_did() {
        for space_did in [
            "did:web:example.com",
            "did:web:foo_bar.example.com",
            "did:web:localhost%3A1234",
        ] {
            let space = format!("at:space/{space_did}/com.example.group/default");
            let uri = at_uri(&space);
            assert_eq!(uri.get_space_did().as_deref(), Some(space_did));
            assert_eq!(uri.host, space_did);
            assert_eq!(SpaceRef::parse(&space).unwrap().to_string(), space);
        }
    }

    #[test]
    fn public_uri_accepts_every_did_character_in_its_authority() {
        for did in ["did:web:foo_bar.example.com", "did:web:example.com%3A8080"] {
            let uri = at_uri(&format!("at://{did}/com.atproto.feed.post/abc"));
            assert_eq!(uri.host, did);
            assert_eq!(uri.get_collection(), "com.atproto.feed.post");
        }
    }

    #[test]
    fn requires_the_space_did_to_be_a_did() {
        let mut uri = at_uri(SPACE);
        assert!(uri.set_hostname("user.bsky.social".to_string()).is_err());
        assert_eq!(uri.to_string(), SPACE);
        uri.set_hostname("did:plc:other".to_string()).unwrap();
        assert_eq!(
            uri.to_string(),
            "at:space/did:plc:other/com.example.group/default"
        );
        uri.host = "user.bsky.social".to_string();
        assert_eq!(uri.get_space_did(), None);
    }

    #[test]
    fn keeps_the_space_prefix_when_resolving_a_relative_path() {
        let uri = AtUri::new(
            "/com.example.group/other".to_string(),
            Some(SPACE.to_string()),
        )
        .unwrap();
        assert!(uri.is_space);
        assert_eq!(
            uri.to_string(),
            "at:space/did:plc:asdf123/com.example.group/other"
        );
    }

    #[test]
    fn sets_the_record_part_after_the_author() {
        let mut uri = at_uri(RECORD);
        uri.set_collection("com.example.other".to_string()).unwrap();
        uri.set_rkey("xyz".to_string()).unwrap();
        assert_eq!(
            uri.to_string(),
            format!("{SPACE}/did:plc:user1/com.example.other/xyz")
        );
        assert!(uri.set_collection("short".to_string()).is_err());
        assert!(uri.set_rkey("..".to_string()).is_err());

        uri.pathname = "/com.example.group/default/did:plc:user1".to_string();
        uri.set_rkey("abc".to_string()).unwrap();
        assert_eq!(
            uri.to_string(),
            format!("{SPACE}/did:plc:user1/undefined/abc")
        );
    }

    #[test]
    fn refuses_to_set_a_record_part_on_a_space_ref() {
        let mut uri = at_uri(SPACE);
        assert!(uri.set_collection("com.example.post".to_string()).is_err());
        assert!(uri.set_rkey("abc".to_string()).is_err());
        assert_eq!(uri.to_string(), SPACE);
    }

    #[test]
    fn formats_the_query_and_fragment_of_a_space_uri() {
        assert_eq!(
            at_uri(&format!("{SPACE}/#/frag")).to_string(),
            format!("{SPACE}#/frag")
        );
        let mut uri = at_uri(SPACE);
        uri.hash = "#".to_string();
        assert_eq!(uri.to_string(), SPACE);
        uri.hash = "/frag".to_string();
        assert_eq!(uri.to_string(), format!("{SPACE}#/frag"));
        uri.hash = String::new();
        uri.set_search("?foo=bar".to_string()).unwrap();
        assert_eq!(uri.to_string(), format!("{SPACE}?foo=bar"));
    }

    #[test]
    fn serializes_a_public_uri_without_the_space_flag() {
        let public = at_uri("at://did:plc:asdf123/com.atproto.feed.post/abc");
        let json = serde_json::to_value(&public).unwrap();
        assert!(json.get("is_space").is_none());
        assert_eq!(serde_json::from_value::<AtUri>(json).unwrap(), public);

        let space = at_uri(SPACE);
        let json = serde_json::to_value(&space).unwrap();
        assert_eq!(json["is_space"], true);
        assert_eq!(serde_json::from_value::<AtUri>(json).unwrap(), space);
    }

    #[test]
    fn parses_a_space_ref() {
        let space_ref = SpaceRef::parse(SPACE).unwrap();
        assert_eq!(
            space_ref,
            SpaceRef {
                space_did: "did:plc:asdf123".to_string(),
                space_type: "com.example.group".to_string(),
                skey: "default".to_string(),
            }
        );
        assert_eq!(space_ref.to_string(), SPACE);
        assert_eq!(SPACE.parse::<SpaceRef>().unwrap(), space_ref);
        assert_eq!(SpaceRef::try_from(SPACE.to_string()).unwrap(), space_ref);
        assert_eq!(String::from(space_ref.clone()), SPACE);

        let json = serde_json::to_value(&space_ref).unwrap();
        assert_eq!(json, SPACE);
        assert_eq!(serde_json::from_value::<SpaceRef>(json).unwrap(), space_ref);
        assert!(serde_json::from_value::<SpaceRef>(RECORD.into()).is_err());
    }

    #[test]
    fn parses_only_a_space_ref() {
        assert!(SpaceRef::parse(RECORD).is_err());
        assert!(SpaceRef::parse("at://did:plc:asdf123/com.atproto.feed.post/abc").is_err());
        assert!(SpaceRef::parse("not a uri").is_err());
    }

    #[test]
    fn finds_the_space_a_record_uri_belongs_to() {
        assert_eq!(SpaceRef::for_uri(RECORD).unwrap().to_string(), SPACE);
    }

    #[test]
    fn readme_example() -> Result<()> {
        let space = SpaceRef::parse("at:space/did:plc:asdf123/com.example.group/default")?;
        let record: AtUri = space.record_uri("did:plc:user1", "com.example.post", "abc123")?;

        assert!(record.is_space);
        assert_eq!(record.get_author_did().as_deref(), Some("did:plc:user1"));
        assert_eq!(SpaceRef::for_uri(&record.to_string())?, space);
        Ok(())
    }

    #[test]
    fn builds_the_uri_of_a_record_in_the_space() {
        let space_ref = SpaceRef::parse(SPACE).unwrap();
        assert_eq!(
            space_ref
                .record_uri("did:plc:user1", "com.atproto.feed.post", "abc123")
                .unwrap()
                .to_string(),
            RECORD
        );
        assert!(space_ref
            .record_uri("user.bsky.social", "com.atproto.feed.post", "abc123")
            .is_err());
        assert!(space_ref
            .record_uri("did:plc:user1", "short", "abc123")
            .is_err());
        assert!(space_ref
            .record_uri("did:plc:user1", "com.atproto.feed.post", "..")
            .is_err());
    }
}

#[cfg(test)]
mod scanner_tests {
    use super::*;

    const TOKENS: [&str; 22] = [
        "at://",
        "AT://",
        "at:",
        "did:",
        "DID:plc:abc",
        "did:web:a_b%3A1",
        "foo.com",
        "a",
        "Z9",
        ".",
        "_",
        "%",
        "-",
        ":",
        "/",
        "?",
        "#",
        " ",
        "\t",
        "\u{b}",
        "x=y",
        "path",
    ];

    fn sequences(length: usize) -> Vec<String> {
        (0..length).fold(vec![String::new()], |prefixes, _| {
            prefixes
                .iter()
                .flat_map(|prefix| TOKENS.iter().map(move |token| format!("{prefix}{token}")))
                .collect()
        })
    }

    #[test]
    fn scanner_matches_the_regex_on_ascii_input() {
        let inputs: Vec<String> = (0..=4).flat_map(sequences).collect();
        assert_eq!(inputs.len(), 245_411);
        let mismatches: Vec<&String> = inputs
            .iter()
            .filter(|input| {
                scan_public_uri(input).map(|groups| groups.to_vec()) != public_uri_regex(input)
            })
            .collect();
        assert_eq!(mismatches, Vec::<&String>::new());
        let matched = inputs
            .iter()
            .filter(|input| scan_public_uri(input).is_some())
            .count();
        assert_eq!(matched, 50_989);
    }

    #[test]
    fn rejects_a_relative_path_without_a_leading_slash() {
        let base = Some("at://foo.com".to_string());
        assert!(AtUri::new("bar".to_string(), base.clone()).is_err());
        assert_eq!(
            AtUri::new("/bar".to_string(), base).unwrap().to_string(),
            "at://foo.com/bar"
        );
    }

    #[test]
    fn non_ascii_input_is_matched_by_the_regex() {
        assert_eq!(
            atp_uri_regex("at://foo.com/caf\u{e9}"),
            Some(vec!["at://", "foo.com", "/caf\u{e9}", "", ""])
        );
        assert_eq!(atp_uri_regex("caf\u{e9}.com"), None);
        assert_eq!(
            atp_uri_regex("at://foo.com/a?b=c#d"),
            Some(vec!["at://", "foo.com", "/a", "?b=c", "#d"])
        );
        let uri = AtUri::new("at://foo.com/caf\u{e9}".to_string(), None).unwrap();
        assert_eq!(uri.pathname, "/caf\u{e9}");
    }
}
