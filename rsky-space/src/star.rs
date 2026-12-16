//! STAR archives and the DRISL subset they carry (spec §Repo serialization,
//! §Space meta archive).
//!
//! A STAR file is a magic header, a DRISL metadata item, then key/value pairs
//! with strictly increasing keys. The 0016 beta (and dasl.ing's STAR) frames
//! each pair with a leading `0x01` and ends the archive with `0x00`; the
//! alpha's STAR-lite has neither:
//!
//! ```text
//! beta:  [ magic | len | metadata ] [ 1 | len | path | len | record ]... [ 0 ]
//! alpha: [ magic | len | metadata ] [ len | path | len | record ]...
//! ```
//!
//! [`StarReader`] reads both. The byte after the metadata tells them apart: in
//! the alpha form it starts a key length, and no profile's key is 0 or 1 bytes
//! long, so `0x00` and `0x01` there can only be the beta's markers.

use crate::error::SpaceError;
use crate::lthash::{element as lthash_element, LtHash};
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use lexicon_cid::Cid;
use rsky_common::ipld::parse_cid;
use rsky_syntax::nsid::ensure_valid_nsid;
use rsky_syntax::record_key::ensure_valid_record_key;
use serde_json::Value;

const BASE64_PADDING_OPTIONAL: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// DAG-CBOR multicodec code for record CIDs.
const DAG_CBOR_CODEC: u64 = 0x71;

/// Parse a canonical ATProto CID string, refusing `/ipfs/` path prefixes and
/// trailing garbage bytes that `cid::Cid::try_from(&str)` would otherwise accept.
fn parse_cid_str(s: &str) -> Result<Cid, SpaceError> {
    if s.contains('/') {
        return Err(err("cid must not contain path separators"));
    }
    let cid = parse_cid(s).map_err(|_| err("invalid cid"))?;
    if cid.to_string() != s {
        return Err(err("cid is not canonically encoded"));
    }
    Ok(cid)
}

/// DAG-CBOR's tag for a CID link.
const CID_TAG: u64 = 42;

pub const STAR_MAGIC: [u8; 4] = [0x2A, 0x6C, 0x01, 0x00];
pub const PROFILE_SPACE_REPO: &str = "atproto-space-repo";
pub const PROFILE_SPACE_META: &str = "atproto-space-meta";

/// A parsed STAR archive: the decoded metadata item and the raw body pairs
/// (values stay encoded; each profile defines their shape).
#[derive(Debug, Clone, PartialEq)]
pub struct StarArchive {
    pub metadata: Drisl,
    pub pairs: Vec<(String, Vec<u8>)>,
}

/// How deep arrays and maps may nest in a decoded item. Far deeper than any
/// record needs, and shallow enough that the recursion stays well inside a
/// thread's stack, even in a debug build.
pub const MAX_DRISL_DEPTH: usize = 128;

/// Archive limits (proposal §Archive limits), in either form.
pub const MAX_METADATA_BYTES: usize = 65_536;
pub const MAX_KEY_BYTES: usize = 4_096;
pub const MAX_VALUE_BYTES: usize = 1_048_576;

/// The byte before each pair in the framed form.
const PAIR_MARKER: u8 = 0x01;
/// The byte that ends a framed archive.
const END_MARKER: u8 = 0x00;

fn err(msg: impl Into<String>) -> SpaceError {
    SpaceError::Decode(msg.into())
}

pub(crate) fn write_varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// The longest varint STAR allows.
const MAX_VARINT_BYTES: usize = 9;

fn read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, SpaceError> {
    let (mut value, mut shift) = (0u64, 0u32);
    let mut read = 0usize;
    loop {
        let byte = *bytes.get(*pos).ok_or_else(|| err("truncated varint"))?;
        *pos += 1;
        read += 1;
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            // One number, one encoding. A final byte of zero past the first
            // contributes nothing, so the value could have been written
            // shorter -- and two spellings of one length let two hosts read
            // the same archive differently, which is the whole hazard a
            // canonical format exists to remove.
            if read > 1 && byte == 0 {
                return Err(err("varint is not canonical"));
            }
            return Ok(value);
        }
        // Nine bytes at most, as STAR reads them. A tenth would be shifted
        // past the top of a u64 and lose its high bits, so a length could be
        // written a second way.
        if read == MAX_VARINT_BYTES {
            return Err(err("varint too long"));
        }
        shift += 7;
    }
}

/// The DRISL value subset space archives need: nulls, bools, ints, byte
/// strings, text, arrays, and maps with canonical (length-then-bytewise) key
/// order. Floating point and tags are rejected: nothing the profiles carry
/// can express them.
#[derive(Debug, Clone, PartialEq)]
pub enum Drisl {
    Null,
    Bool(bool),
    Int(i64),
    Bytes(Vec<u8>),
    Str(String),
    Array(Vec<Drisl>),
    /// Kept in canonical order by the encoder; decoders preserve read order.
    Map(Vec<(String, Drisl)>),
    /// A CID link: DAG-CBOR tag 42 around a byte string whose first byte is
    /// the multibase identity prefix. Every image and link in a record is one,
    /// and in JSON it is `{"$link": "bafy..."}`.
    Link(Cid),
}

impl Drisl {
    /// Convert an ATProto JSON value (recognizing `{"$link": cid}` and
    /// `{"$bytes": base64}`) into canonical DRISL.
    pub fn from_json(value: &Value) -> Result<Self, SpaceError> {
        Self::from_json_at(value, 0)
    }

    fn from_json_at(value: &Value, depth: usize) -> Result<Self, SpaceError> {
        Ok(match value {
            Value::Null => Drisl::Null,
            Value::Bool(b) => Drisl::Bool(*b),
            Value::Number(n) => Drisl::Int(
                n.as_i64()
                    .ok_or_else(|| err("non-integer numbers are not drisl"))?,
            ),
            Value::String(s) => Drisl::Str(s.clone()),
            Value::Array(items) => {
                if depth >= MAX_DRISL_DEPTH {
                    return Err(err("drisl nested too deeply"));
                }
                Drisl::Array(
                    items
                        .iter()
                        .map(|item| Drisl::from_json_at(item, depth + 1))
                        .collect::<Result<Vec<_>, _>>()?,
                )
            }
            // The data model's JSON forms for a link (`{"$link": "..."}`) and
            // byte string (`{"$bytes": "..."}`), so records round-trip between
            // ATProto JSON and canonical DAG-CBOR without changing CIDs.
            Value::Object(map) => {
                if map.len() == 1 {
                    if let Some(Value::String(cid)) = map.get("$link") {
                        return Ok(Drisl::Link(
                            parse_cid_str(cid).map_err(|_| err("$link is not a cid"))?,
                        ));
                    }
                    if let Some(Value::String(b64)) = map.get("$bytes") {
                        return Ok(Drisl::Bytes(
                            BASE64_PADDING_OPTIONAL
                                .decode(b64)
                                .map_err(|_| err("$bytes is not valid base64"))?,
                        ));
                    }
                }
                if depth >= MAX_DRISL_DEPTH {
                    return Err(err("drisl nested too deeply"));
                }
                Drisl::Map(
                    map.iter()
                        .map(|(k, v)| Drisl::from_json_at(v, depth + 1).map(|d| (k.clone(), d)))
                        .collect::<Result<Vec<_>, _>>()?,
                )
            }
        })
    }

    /// Convert to ATProto JSON (`{"$link": cid}` for links, `{"$bytes": base64}` for bytes).
    pub fn to_json(&self) -> Value {
        match self {
            Drisl::Null => Value::Null,
            Drisl::Bool(b) => Value::Bool(*b),
            Drisl::Int(i) => Value::Number((*i).into()),
            Drisl::Bytes(b) => {
                let mut map = serde_json::Map::new();
                map.insert(
                    "$bytes".to_string(),
                    Value::String(STANDARD_NO_PAD.encode(b)),
                );
                Value::Object(map)
            }
            Drisl::Str(s) => Value::String(s.clone()),
            Drisl::Array(items) => Value::Array(items.iter().map(Drisl::to_json).collect()),
            Drisl::Map(entries) => Value::Object(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_json()))
                    .collect(),
            ),
            Drisl::Link(cid) => {
                let mut map = serde_json::Map::new();
                map.insert("$link".to_string(), Value::String(cid.to_string()));
                Value::Object(map)
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<&Drisl> {
        match self {
            Drisl::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Drisl::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Drisl::Int(i) => Some(*i),
            _ => None,
        }
    }

    fn encode_head(major: u8, len: u64, out: &mut Vec<u8>) {
        let head = major << 5;
        match len {
            0..=23 => out.push(head | len as u8),
            24..=0xff => out.extend([head | 24, len as u8]),
            0x100..=0xffff => out.extend([head | 25, (len >> 8) as u8, len as u8]),
            // DAG-CBOR is canonical: the head is the shortest that holds the
            // length. Skipping this arm emitted an 8-byte head where four
            // bytes suffice, which cborg's strict decoder -- the reference's
            // -- refuses outright.
            0x1_0000..=0xffff_ffff => {
                out.push(head | 26);
                out.extend((len as u32).to_be_bytes());
            }
            _ => {
                out.push(head | 27);
                out.extend(len.to_be_bytes());
            }
        }
    }

    /// Canonical encoding: map keys sort by encoded length then bytes.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Drisl::Null => out.push(0xf6),
            Drisl::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
            Drisl::Int(i) if *i >= 0 => Self::encode_head(0, *i as u64, out),
            Drisl::Int(i) => Self::encode_head(1, (-1 - *i) as u64, out),
            Drisl::Bytes(b) => {
                Self::encode_head(2, b.len() as u64, out);
                out.extend(b);
            }
            Drisl::Str(s) => {
                Self::encode_head(3, s.len() as u64, out);
                out.extend(s.as_bytes());
            }
            Drisl::Array(items) => {
                Self::encode_head(4, items.len() as u64, out);
                for item in items {
                    item.encode(out);
                }
            }
            Drisl::Link(cid) => {
                Self::encode_head(6, CID_TAG, out);
                let bytes = cid.to_bytes();
                // The identity multibase prefix the tag's byte string carries.
                Self::encode_head(2, bytes.len() as u64 + 1, out);
                out.push(0x00);
                out.extend(bytes);
            }
            Drisl::Map(entries) => {
                let mut entries = entries.clone();
                entries.sort_by(|a, b| (a.0.len(), &a.0).cmp(&(b.0.len(), &b.0)));
                Self::encode_head(5, entries.len() as u64, out);
                for (key, value) in entries {
                    Self::encode_head(3, key.len() as u64, out);
                    out.extend(key.as_bytes());
                    value.encode(out);
                }
            }
        }
    }

    pub fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// Decode one item at `pos`, returning it and the position just past it.
    /// Arrays and maps may nest at most [`MAX_DRISL_DEPTH`] deep: decoding
    /// recurses once per level, and request bodies reach it.
    pub fn decode(bytes: &[u8], pos: &mut usize) -> Result<Drisl, SpaceError> {
        Drisl::decode_at(bytes, pos, 0)
    }

    /// Decode a value that must be the whole of `bytes`, as an archive's
    /// record values are: bytes after the value are refused.
    pub fn decode_all(bytes: &[u8]) -> Result<Drisl, SpaceError> {
        let mut pos = 0;
        let value = Drisl::decode(bytes, &mut pos)?;
        if pos != bytes.len() {
            return Err(err("bytes after the drisl value"));
        }
        Ok(value)
    }

    fn decode_at(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Drisl, SpaceError> {
        let initial = *bytes.get(*pos).ok_or_else(|| err("truncated drisl"))?;
        *pos += 1;
        let (major, info) = (initial >> 5, initial & 0x1f);
        let len = |pos: &mut usize| -> Result<u64, SpaceError> {
            Ok(match info {
                0..=23 => info as u64,
                24 => {
                    let n = *bytes.get(*pos).ok_or_else(|| err("truncated drisl"))?;
                    *pos += 1;
                    n as u64
                }
                25 => {
                    let n = bytes
                        .get(*pos..*pos + 2)
                        .ok_or_else(|| err("truncated drisl"))?;
                    *pos += 2;
                    u16::from_be_bytes([n[0], n[1]]) as u64
                }
                26 => {
                    let n = bytes
                        .get(*pos..*pos + 4)
                        .ok_or_else(|| err("truncated drisl"))?;
                    *pos += 4;
                    u32::from_be_bytes([n[0], n[1], n[2], n[3]]) as u64
                }
                27 => {
                    let n = bytes
                        .get(*pos..*pos + 8)
                        .ok_or_else(|| err("truncated drisl"))?;
                    *pos += 8;
                    u64::from_be_bytes(n.try_into().unwrap())
                }
                _ => return Err(err("indefinite-length drisl")),
            })
        };
        // A head must be the narrowest that holds its value: DAG-CBOR is
        // canonical, so each value has one encoding. Accepting a wider one
        // would let two byte strings decode to the same value -- and since
        // we re-encode narrowly, a record could enter with one cid and leave
        // with another.
        let len = |pos: &mut usize| -> Result<u64, SpaceError> {
            let value = len(pos)?;
            let narrowest = match value {
                0..=23 => 0,
                24..=0xff => 24,
                0x100..=0xffff => 25,
                0x1_0000..=0xffff_ffff => 26,
                _ => 27,
            };
            let used = if info <= 23 { 0 } else { info };
            if used != narrowest {
                return Err(err("drisl head is not minimally encoded"));
            }
            Ok(value)
        };
        let take = |n: u64, pos: &mut usize| -> Result<&[u8], SpaceError> {
            let end = pos
                .checked_add(n as usize)
                .ok_or_else(|| err("drisl length overflow"))?;
            let slice = bytes.get(*pos..end).ok_or_else(|| err("truncated drisl"))?;
            *pos = end;
            Ok(slice)
        };
        Ok(match major {
            // Both integer majors carry a 64-bit magnitude, and `Drisl::Int`
            // is an i64, so half of each range has nowhere to land. `as i64`
            // wrapped it: u64::MAX arrived as -1 and re-encoded to one byte.
            // Refusing keeps a misread value from being given a cid.
            0 => Drisl::Int(
                i64::try_from(len(pos)?).map_err(|_| err("drisl integer is out of range"))?,
            ),
            1 => {
                let magnitude = len(pos)?;
                // -1 - magnitude, which reaches i64::MIN exactly when
                // magnitude is i64::MAX, and nothing beyond it.
                let magnitude =
                    i64::try_from(magnitude).map_err(|_| err("drisl integer is out of range"))?;
                Drisl::Int(
                    (-1i64)
                        .checked_sub(magnitude)
                        .ok_or_else(|| err("drisl integer is out of range"))?,
                )
            }
            2 => Drisl::Bytes(take(len(pos)?, pos)?.to_vec()),
            3 => {
                let raw = take(len(pos)?, pos)?;
                Drisl::Str(
                    std::str::from_utf8(raw)
                        .map_err(|_| err("invalid utf-8 in drisl text"))?
                        .to_string(),
                )
            }
            4 => {
                if depth >= MAX_DRISL_DEPTH {
                    return Err(err("drisl nested too deeply"));
                }
                let n = len(pos)?;
                let cap = usize::try_from(n)
                    .unwrap_or(usize::MAX)
                    .min(bytes.len().saturating_sub(*pos));
                let mut items = Vec::with_capacity(cap);
                for _ in 0..n {
                    items.push(Drisl::decode_at(bytes, pos, depth + 1)?);
                }
                Drisl::Array(items)
            }
            5 => {
                if depth >= MAX_DRISL_DEPTH {
                    return Err(err("drisl nested too deeply"));
                }
                let n = len(pos)?;
                let cap = usize::try_from(n)
                    .unwrap_or(usize::MAX)
                    .min(bytes.len().saturating_sub(*pos));
                let mut entries: Vec<(String, Drisl)> = Vec::with_capacity(cap);
                for _ in 0..n {
                    let key = match Drisl::decode_at(bytes, pos, depth + 1)? {
                        Drisl::Str(s) => s,
                        _ => return Err(err("non-text drisl map key")),
                    };
                    // Canonical order, the same rule the encoder applies:
                    // by key length first, then bytewise. Requiring it on the
                    // way in is what makes the encoding canonical rather than
                    // merely conventional -- without it one map has many
                    // spellings, and a duplicate key has none at all, since
                    // a repeated key can never be strictly greater than
                    // itself.
                    if let Some((previous, _)) = entries.last() {
                        if (key.len(), key.as_str()) <= (previous.len(), previous.as_str()) {
                            return Err(err(if key == *previous {
                                "duplicate drisl map key"
                            } else {
                                "drisl map keys are not in canonical order"
                            }));
                        }
                    }
                    entries.push((key, Drisl::decode_at(bytes, pos, depth + 1)?));
                }
                Drisl::Map(entries)
            }
            6 => {
                let tag = len(pos)?;
                if tag != CID_TAG {
                    return Err(err("drisl allows no tag but 42"));
                }
                let initial = *bytes.get(*pos).ok_or_else(|| err("truncated drisl"))?;
                *pos += 1;
                if initial >> 5 != 2 {
                    return Err(err("a cid link must hold a byte string"));
                }
                let info = initial & 0x1f;
                let n = {
                    let mut at = *pos;
                    let value = match info {
                        0..=23 => info as u64,
                        24 => {
                            let b = *bytes.get(at).ok_or_else(|| err("truncated drisl"))?;
                            at += 1;
                            if b < 24 {
                                return Err(err("a cid link's length is not canonical"));
                            }
                            b as u64
                        }
                        _ => return Err(err("a cid link's length is not canonical")),
                    };
                    // The narrowest head that holds the length, as every
                    // other length is held to.
                    if (info == 24 && value < 24) || (info == 25 && value < 0x100) {
                        return Err(err("a cid link's length is not canonical"));
                    }
                    *pos = at;
                    value
                };
                let raw = take(n, pos)?;
                match raw.split_first() {
                    Some((0x00, mut rest)) => {
                        // Read from the front, then require nothing after:
                        // `Cid::try_from` stops at the end of the cid and
                        // would drop whatever followed it.
                        let cid = Cid::read_bytes(&mut rest)
                            .map_err(|_| err("a cid link holds an invalid cid"))?;
                        if !rest.is_empty() {
                            return Err(err("a cid link holds bytes after its cid"));
                        }
                        Drisl::Link(cid)
                    }
                    _ => return Err(err("a cid link must start with the identity prefix")),
                }
            }
            7 if info == 20 => Drisl::Bool(false),
            7 if info == 21 => Drisl::Bool(true),
            7 if info == 22 => Drisl::Null,
            _ => return Err(err("unsupported drisl item")),
        })
    }
}

/// Which STAR form to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarFraming {
    /// The alpha's STAR-lite: pairs back to back, no end byte.
    Unframed,
    /// The 0016 beta's (and dasl.ing's) STAR: `0x01` before each pair, `0x00`
    /// at the end.
    Framed,
}

/// Serialize an unframed STAR archive. `pairs` must already be in strict
/// lexicographic order of key bytes with no duplicates (callers sort).
pub fn encode_star(metadata: &Drisl, pairs: &[(String, Vec<u8>)]) -> Vec<u8> {
    encode_star_as(StarFraming::Unframed, metadata, pairs)
}

/// Serialize a STAR archive in `framing`. `pairs` must already be in strict
/// lexicographic order of key bytes with no duplicates (callers sort).
pub fn encode_star_as(
    framing: StarFraming,
    metadata: &Drisl,
    pairs: &[(String, Vec<u8>)],
) -> Vec<u8> {
    let mut out = star_head(metadata);
    for (key, value) in pairs {
        write_star_pair(framing, key, value, &mut out);
    }
    out.extend(star_end(framing));
    out
}

/// The start of a STAR archive, up to its first pair. An archive too large to
/// hold is written as this, each pair with [`write_star_pair`], and
/// [`star_end`].
pub fn star_head(metadata: &Drisl) -> Vec<u8> {
    let mut out = STAR_MAGIC.to_vec();
    let meta = metadata.encode_to_vec();
    write_varint(meta.len() as u64, &mut out);
    out.extend(meta);
    out
}

/// Append one pair to an archive. Pairs go in strict lexicographic order of
/// their key bytes.
pub fn write_star_pair(framing: StarFraming, key: &str, value: &[u8], out: &mut Vec<u8>) {
    if framing == StarFraming::Framed {
        out.push(PAIR_MARKER);
    }
    write_varint(key.len() as u64, out);
    out.extend(key.as_bytes());
    write_varint(value.len() as u64, out);
    out.extend(value);
}

/// What follows an archive's last pair.
pub fn star_end(framing: StarFraming) -> &'static [u8] {
    match framing {
        StarFraming::Framed => &[END_MARKER],
        StarFraming::Unframed => &[],
    }
}

/// The metadata of the `atproto-space-repo` profile (spec §Repo
/// serialization): the unsigned commit -- `ver`, `repo`, `space`, `rev`, and
/// `data`, the 32-byte digest of the LtHash state -- plus `$type`. It carries
/// no MAC or signature: the MAC is per request, in the `Atproto-Space-Mac`
/// response header.
pub fn repo_star_metadata(space: &str, repo: &str, rev: &str, data: &[u8; 32]) -> Drisl {
    Drisl::Map(vec![
        (
            "$type".to_string(),
            Drisl::Str(PROFILE_SPACE_REPO.to_string()),
        ),
        ("ver".to_string(), Drisl::Int(REPO_COMMIT_VERSION)),
        ("repo".to_string(), Drisl::Str(repo.to_string())),
        ("space".to_string(), Drisl::Str(space.to_string())),
        ("rev".to_string(), Drisl::Str(rev.to_string())),
        ("data".to_string(), Drisl::Bytes(data.to_vec())),
    ])
}

/// Serialize a space repo with the `atproto-space-repo` profile, whose
/// metadata is [`repo_star_metadata`]. Each record is keyed by
/// `{collection}/{rkey}` with its DRISL bytes as the value.
///
/// `records` are sorted here: the profile requires strict byte order of the
/// keys, and a reader rejects the whole archive otherwise. A duplicate key is
/// an error rather than something to choose between.
///
/// `framing` and the form `space` is written in go together: the 0016 beta's
/// archive is framed and names the space `at:space/`, the alpha's is not.
pub fn encode_repo_star(
    framing: StarFraming,
    space: &str,
    repo: &str,
    rev: &str,
    data: &[u8; 32],
    mut records: Vec<(String, Vec<u8>)>,
) -> Result<Vec<u8>, SpaceError> {
    records.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    if records.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(err("duplicate record path in repo archive"));
    }
    let metadata = repo_star_metadata(space, repo, rev, data);
    Ok(encode_star_as(framing, &metadata, &records))
}

/// The commit format version a repo archive's metadata carries.
pub const REPO_COMMIT_VERSION: i64 = 1;

/// Which section of a 0016 beta space meta archive a key belongs to
/// (§Space meta archive): the `policy` key, then the policy state, then the
/// writers. Keys
/// are ordered within a section, not across the body, so the section comes
/// first when ordering. A policy-state key is `{NSID}/{rkey}`, and `writer`
/// is not an NSID, so the three are disjoint.
pub fn space_meta_section(key: &str) -> u8 {
    match key {
        "policy" => 0,
        k if k.starts_with("writer/") => 2,
        _ => 1,
    }
}

/// The collection and record key a repo archive's key names:
/// `{collection}/{rkey}`.
pub fn record_path(key: &str) -> Option<(&str, &str)> {
    key.split_once('/').filter(|(collection, rkey)| {
        ensure_valid_nsid(*collection).is_ok() && ensure_valid_record_key(*rkey).is_ok()
    })
}

/// A length-prefixed item of at most `limit` bytes.
fn read_item<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    limit: usize,
    name: &str,
) -> Result<&'a [u8], SpaceError> {
    let len = read_varint(bytes, pos)? as usize;
    if len > limit {
        return Err(err(format!("{name} over the archive limit")));
    }
    let item = bytes
        .get(*pos..*pos + len)
        .ok_or_else(|| err(format!("truncated {name}")))?;
    *pos += len;
    Ok(item)
}

/// A STAR archive, framed or not, read in place: the metadata first, then
/// each pair as it is asked for.
#[derive(Debug)]
pub struct StarReader<'a> {
    metadata: Drisl,
    bytes: &'a [u8],
    pos: usize,
    framed: bool,
    sectioned: bool,
    last_key: Option<&'a str>,
}

impl<'a> StarReader<'a> {
    /// Errors on a bad magic, and on metadata that is malformed, over the
    /// archive limit or names no profile.
    pub fn new(bytes: &'a [u8]) -> Result<Self, SpaceError> {
        if !bytes.starts_with(&STAR_MAGIC) {
            return Err(err("bad star magic"));
        }
        let mut pos = STAR_MAGIC.len();
        let meta_bytes = read_item(bytes, &mut pos, MAX_METADATA_BYTES, "metadata")?;
        let mut inner = 0usize;
        let metadata = Drisl::decode(meta_bytes, &mut inner)?;
        if inner != meta_bytes.len() {
            return Err(err("trailing bytes in metadata"));
        }
        // The metadata is a map naming the profile. Nothing here used to require
        // that, so an archive whose metadata was an int, an array, or a map with
        // no `$type` decoded cleanly and left every later reader to discover the
        // profile was missing.
        if !matches!(metadata, Drisl::Map(_)) {
            return Err(err("metadata is not a map"));
        }
        let Some(profile) = metadata.get("$type").and_then(Drisl::as_str) else {
            return Err(err("metadata has no $type"));
        };
        // Only the 0016 beta's meta profile divides its body into sections. A repo
        // archive is one run of record paths ordered over the whole body, and so
        // is the alpha's meta archive, which carries the same profile and is told
        // apart by the form of the space ref in its metadata.
        let sectioned = profile == PROFILE_SPACE_META
            && metadata
                .get("space")
                .and_then(Drisl::as_str)
                .is_some_and(|space| space.starts_with(crate::space_id::SPACE_URI_PREFIX));
        let framed = matches!(bytes.get(pos), Some(&PAIR_MARKER) | Some(&END_MARKER));
        Ok(StarReader {
            metadata,
            bytes,
            pos,
            framed,
            sectioned,
            last_key: None,
        })
    }

    pub fn metadata(&self) -> &Drisl {
        &self.metadata
    }

    /// Whether the archive is in the beta's form.
    pub fn is_framed(&self) -> bool {
        self.framed
    }

    /// The next pair, or `None` at the end of the archive. Errors on a
    /// malformed item or one over the archive limits, a duplicate or
    /// out-of-order key, a framed archive without its end byte, or bytes
    /// after it.
    pub fn next_pair(&mut self) -> Result<Option<(&'a str, &'a [u8])>, SpaceError> {
        if self.framed {
            match self.bytes.get(self.pos) {
                Some(&PAIR_MARKER) => self.pos += 1,
                Some(&END_MARKER) if self.pos + 1 == self.bytes.len() => return Ok(None),
                Some(&END_MARKER) => return Err(err("bytes after the end of the archive")),
                Some(_) => return Err(err("expected a pair or the end of the archive")),
                None => return Err(err("archive has no end byte")),
            }
        } else if self.pos == self.bytes.len() {
            return Ok(None);
        }
        let key = read_item(self.bytes, &mut self.pos, MAX_KEY_BYTES, "key")?;
        let key = std::str::from_utf8(key).map_err(|_| err("invalid utf-8 key"))?;
        let value = read_item(self.bytes, &mut self.pos, MAX_VALUE_BYTES, "value")?;
        if let Some(last) = self.last_key {
            let (section, last_section) = if self.sectioned {
                (space_meta_section(key), space_meta_section(last))
            } else {
                (0, 0)
            };
            if (section, key) <= (last_section, last) {
                return Err(err("star keys out of order or duplicated"));
            }
        }
        self.last_key = Some(key);
        Ok(Some((key, value)))
    }
}

/// A whole STAR archive, copied out of `bytes`. [`StarReader`] reads one that
/// may be large without holding every pair.
pub fn decode_star(bytes: &[u8]) -> Result<StarArchive, SpaceError> {
    let mut reader = StarReader::new(bytes)?;
    let mut pairs = Vec::new();
    while let Some((key, value)) = reader.next_pair()? {
        pairs.push((key.to_string(), value.to_vec()));
    }
    Ok(StarArchive {
        metadata: reader.metadata,
        pairs,
    })
}

/// Encode an ATProto JSON value to canonical DRISL / DAG-CBOR bytes.
pub fn json_to_canonical_cbor(value: &Value) -> Result<Vec<u8>, SpaceError> {
    Ok(Drisl::from_json(value)?.encode_to_vec())
}

/// Decode canonical DRISL / DAG-CBOR bytes to ATProto JSON, rejecting trailing
/// bytes.
pub fn canonical_cbor_to_json(bytes: &[u8]) -> Result<Value, SpaceError> {
    Ok(Drisl::decode_all(bytes)?.to_json())
}

/// One validated record from a 0016-beta `atproto-space-repo` STAR archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRepoRecord {
    pub collection: String,
    pub rkey: String,
    pub cid: Cid,
    pub cbor: Vec<u8>,
}

/// A fully validated 0016-beta `atproto-space-repo` STAR archive: strictly
/// framed, canonical DRISL records, and verified LtHash commitment matching
/// metadata `data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRepoStar {
    pub ver: i64,
    pub repo: String,
    pub space: String,
    pub rev: String,
    pub data: [u8; 32],
    pub records: Vec<ValidatedRepoRecord>,
    pub lthash_state: [u8; 2048],
}

/// Validate a 0016-beta `atproto-space-repo` STAR archive:
/// - rejects unframed (alpha) archives;
/// - checks metadata `$type`, `ver`, DID `repo`, 0016-beta `at:space/...` `space`,
///   TID `rev`, and 32-byte `data`;
/// - validates every `{collection}/{rkey}` NSID/rkey path and canonical DRISL map value;
/// - computes each record's DAG-CBOR CID and checks the folded `LtHash`
///   against metadata `data`.
///
/// Callers must additionally verify the HTTP-signature commit MAC on the
/// response and check that `validated.repo` and `validated.space` match the
/// requested repo and space.
pub fn validate_repo_star(bytes: &[u8]) -> Result<ValidatedRepoStar, SpaceError> {
    let mut archive = StarReader::new(bytes)?;
    if !archive.is_framed() {
        return Err(err("star archive must be framed"));
    }
    let profile = archive.metadata.get("$type").and_then(Drisl::as_str);
    if profile != Some(PROFILE_SPACE_REPO) {
        return Err(err("star archive is not atproto-space-repo"));
    }
    let ver = archive
        .metadata
        .get("ver")
        .and_then(Drisl::as_int)
        .ok_or_else(|| err("repo star metadata missing ver"))?;
    if ver != REPO_COMMIT_VERSION {
        return Err(err("unsupported repo star commit version"));
    }
    let repo = archive
        .metadata
        .get("repo")
        .and_then(Drisl::as_str)
        .ok_or_else(|| err("repo star metadata missing repo"))?
        .to_string();
    rsky_syntax::did::ensure_valid_did(&repo)
        .map_err(|_| err("repo star metadata repo is not a valid did"))?;
    let space = archive
        .metadata
        .get("space")
        .and_then(Drisl::as_str)
        .ok_or_else(|| err("repo star metadata missing space"))?
        .to_string();
    if !space.starts_with(crate::space_id::SPACE_URI_PREFIX)
        || crate::space_id::SpaceId::parse(&space).is_err()
    {
        return Err(err(
            "repo star metadata space is not a valid beta space ref",
        ));
    }
    let rev = archive
        .metadata
        .get("rev")
        .and_then(Drisl::as_str)
        .ok_or_else(|| err("repo star metadata missing rev"))?
        .to_string();
    rsky_syntax::tid::ensure_valid_tid(&rev)
        .map_err(|_| err("repo star metadata rev is not a valid tid"))?;
    let data: [u8; 32] = match archive.metadata.get("data") {
        Some(Drisl::Bytes(b)) => b
            .as_slice()
            .try_into()
            .map_err(|_| err("repo star metadata data must be 32 bytes"))?,
        _ => return Err(err("repo star metadata missing data")),
    };

    let mut lthash = LtHash::new();
    let mut records = Vec::new();
    while let Some((key, value)) = archive.next_pair()? {
        let (collection, rkey) =
            record_path(key).ok_or_else(|| err("repo star key is not a valid collection/rkey"))?;
        let record = Drisl::decode_all(value)?;
        if !matches!(record, Drisl::Map(_)) {
            return Err(err("repo star record must be a map"));
        }
        let cid = crate::car::cid_for_block(DAG_CBOR_CODEC, value);
        lthash.add(&lthash_element(collection, rkey, &cid.to_string()));
        records.push(ValidatedRepoRecord {
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid,
            cbor: value.to_vec(),
        });
    }

    if lthash.hash() != data {
        return Err(SpaceError::IndexHashMismatch);
    }

    Ok(ValidatedRepoStar {
        ver,
        repo,
        space,
        rev,
        data,
        records,
        lthash_state: lthash.state_bytes(),
    })
}

/// Collect all blob CIDs referenced by a decoded DRISL record, sorted and
/// deduplicated. Recognizes typed blobs (`{"$type": "blob", "ref": Link}`) and
/// legacy untyped blobs (`{"cid": "...", "mimeType": "..."}`).
pub fn extract_blob_cids(value: &Drisl) -> Vec<Cid> {
    fn walk(value: &Drisl, out: &mut Vec<Cid>) {
        match value {
            Drisl::Map(entries) => {
                let record_type = value.get("$type").and_then(Drisl::as_str);
                if record_type == Some("blob") {
                    if let Some(Drisl::Link(cid)) = value.get("ref") {
                        out.push(*cid);
                    }
                } else if value.get("$type").is_none() {
                    if let (Some(cid_str), Some(_)) = (
                        value.get("cid").and_then(Drisl::as_str),
                        value.get("mimeType").and_then(Drisl::as_str),
                    ) {
                        if let Ok(cid) = parse_cid_str(cid_str) {
                            out.push(cid);
                        }
                    }
                }
                for (_, child) in entries {
                    walk(child, out);
                }
            }
            Drisl::Array(items) => {
                for item in items {
                    walk(item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, &mut out);
    out.sort_by_key(|a| a.to_bytes());
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drisl_roundtrip_and_canonical_order() {
        let meta = Drisl::from_json(&serde_json::json!({
            "$type": "atproto-space-meta",
            "ver": 1,
            "space": "at://did:plc:a/space/com.example.f/x"
        }))
        .unwrap();
        let bytes = meta.encode_to_vec();
        // canonical order: "$type" (5) < "ver" (3)? No — (len,bytes): "ver"(3),
        // "$type"(5), "space"(5 -> "$" < "s").
        assert_eq!(&bytes[..7], &[0xa3, 0x63, b'v', b'e', b'r', 0x01, 0x65]);
        let mut pos = 0;
        let decoded = Drisl::decode(&bytes, &mut pos).unwrap();
        assert_eq!(decoded.get("ver"), Some(&Drisl::Int(1)));
        assert_eq!(
            decoded.get("$type"),
            Some(&Drisl::Str("atproto-space-meta".to_string()))
        );
        assert!(matches!(decoded.get("space"), Some(Drisl::Str(_))));
        assert_eq!(pos, bytes.len());
    }

    #[test]
    fn star_roundtrip_with_bytes_values() {
        // Keys as the profiles have them: a one-byte key's length is 0x01,
        // the byte that marks a pair in the framed form.
        let pairs = vec![
            ("policy".to_string(), vec![0xf4]),
            ("writer/did:plc:x".to_string(), vec![1, 2, 3]),
        ];
        let archive = decode_star(&encode_star(&meta(), &pairs)).unwrap();
        assert_eq!(archive.metadata, meta());
        assert_eq!(archive.pairs, pairs);
    }

    #[test]
    fn star_rejects_out_of_order_and_bad_magic() {
        let pairs = vec![("b".to_string(), vec![0]), ("a".to_string(), vec![0])];
        assert!(decode_star(&encode_star(&meta(), &pairs)).is_err());
        assert!(decode_star(b"\x2a\x6c\x01").is_err());
        assert!(decode_star(&encode_star(&meta(), &pairs)[..5]).is_err());
    }

    #[test]
    fn a_repo_archive_carries_the_commit_and_sorted_records() {
        let space = "at://did:plc:a/space/com.example.f/x";
        let data = [7u8; 32];
        let records = vec![
            ("com.example.post/3kb".to_string(), vec![0xa0]),
            ("com.example.post/3ka".to_string(), vec![0xf6]),
        ];
        let bytes = encode_repo_star(
            StarFraming::Unframed,
            space,
            "did:plc:b",
            "3kabc",
            &data,
            records,
        )
        .unwrap();
        assert_eq!(&bytes[..4], &STAR_MAGIC);
        let archive = decode_star(&bytes).unwrap();
        assert_eq!(
            archive.metadata.get("$type"),
            Some(&Drisl::Str("atproto-space-repo".to_string()))
        );
        assert_eq!(archive.metadata.get("ver"), Some(&Drisl::Int(1)));
        assert_eq!(
            archive.metadata.get("repo"),
            Some(&Drisl::Str("did:plc:b".to_string()))
        );
        assert_eq!(
            archive.metadata.get("space"),
            Some(&Drisl::Str(space.to_string()))
        );
        assert_eq!(
            archive.metadata.get("rev"),
            Some(&Drisl::Str("3kabc".to_string()))
        );
        assert_eq!(
            archive.metadata.get("data"),
            Some(&Drisl::Bytes(data.to_vec()))
        );
        // Sorted by key bytes, whatever order they arrived in.
        assert_eq!(
            archive.pairs,
            vec![
                ("com.example.post/3ka".to_string(), vec![0xf6]),
                ("com.example.post/3kb".to_string(), vec![0xa0]),
            ]
        );
    }

    #[test]
    fn a_repo_archive_refuses_a_duplicate_path() {
        let records = vec![
            ("com.example.post/3ka".to_string(), vec![0xa0]),
            ("com.example.post/3ka".to_string(), vec![0xf6]),
        ];
        assert!(encode_repo_star(
            StarFraming::Unframed,
            "at://did:plc:a/space/c.e.f/x",
            "did:plc:b",
            "3k",
            &[0; 32],
            records
        )
        .is_err());
    }

    /// A cid link's contents are not validated, deliberately, because the
    /// reference does not validate them either.
    ///
    /// `dasl-testing`'s `cid.json` marks all of these `invalid_in`, and we
    /// accept six of them: a CIDv0, an empty cid, a 31- and a 33-byte
    /// digest, the dag-pb codec, and a SHA-1 hash. By DASL's CID profile
    /// that is wrong. By the reference's behaviour it is right, and the
    /// reference is what we exchange archives with.
    ///
    /// The trail, because it is not obvious and the doc comment is
    /// misleading. `lex-cbor`'s tag-42 handler calls `decodeCid(cidBytes)`
    /// with no options; `decodeCid` -> `asCid` -> `isCid` -> `checkCid`,
    /// whose first arm is `case undefined: return true`. No check runs.
    /// `decodeCid`'s own doc says it "throws if the input do not represent a
    /// valid DASL Cid" -- true only when a `flavor` is passed, which the
    /// CBOR path does not do. The strict predicate `isDaslCid` (version 1,
    /// raw or dag-cbor, SHA-256, 32-byte digest) exists and is never reached
    /// from here.
    ///
    /// So this test exists to fail if someone tightens the cid path. Doing
    /// so looks like an improvement, DASL's suite argues for it, and
    /// `isDaslCid` reads like the intended rule -- and it would make us
    /// refuse links the reference emits and accepts. If the tightening is
    /// wanted, it belongs upstream in the reference first, and this test is
    /// where to record that it moved.
    #[test]
    fn a_cid_link_is_taken_as_the_reference_takes_it() {
        // Accepted here and by the reference, refused by DASL's profile.
        for (hex_s, note) in [
            (
                "d82a582300122022ad631c69ee983095b5b8acd029ff94aff1dc6c48837878589a92b90dfea317",
                "a CIDv0",
            ),
            (
                "d82a58250001701220e9822efc7c48027a5429fdbd988d02b2b8e4eaee8f62c32bd1021dcf922e05de",
                "the dag-pb codec",
            ),
            (
                "d82a58190001551114f572d396fae9206628714fb2ce00f72e94f2258f",
                "a SHA-1 hash",
            ),
        ] {
            let bytes = hex::decode(hex_s).expect("the fixture's hex decodes");
            let mut pos = 0;
            assert!(
                matches!(Drisl::decode(&bytes, &mut pos), Ok(Drisl::Link(_))),
                "{note} was refused; the reference accepts it, so this now diverges"
            );
        }

        // What we do refuse is the framing around the cid, which the
        // reference refuses too: the leading 0x00 the tag requires.
        let no_prefix = hex::decode(
            "d82a5824015512205891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
        )
        .expect("hex");
        let mut pos = 0;
        assert!(
            Drisl::decode(&no_prefix, &mut pos).is_err(),
            "a cid link without the identity prefix must be refused"
        );
    }

    /// Everything `hyphacoop/dasl-testing` says a DAG-CBOR decoder must
    /// refuse, refused here. No bug -- all twenty already were.
    ///
    /// Only the cases tagged `dag-cbor` or `basic`. The suite covers several
    /// CBOR profiles at once and they disagree on purpose: `f93e00` is a
    /// roundtrip under rfc8949 and invalid under dag-cbor, and `6365cc81`
    /// (text not in Unicode NFC) is invalid under dCBOR and a roundtrip
    /// under dag-cbor. Feeding another profile's rules to this decoder would
    /// be testing a spec we do not implement.
    ///
    /// One place we are deliberately stricter than this suite's `dag-cbor`
    /// profile: it round-trips `fb3ff8000000000000`, a 64-bit float, and we
    /// have no float at all. That follows the reference, whose own encoder
    /// comment says "Only safe integer numbers are allowed (no floats or
    /// non-integer values)" -- atproto's data model narrows DAG-CBOR further
    /// than DASL's profile does, and our `from_json` says the same in its
    /// "non-integer numbers are not drisl".
    #[test]
    fn everything_dasl_testing_rejects_is_rejected_here() {
        let mut accepted = Vec::new();
        for (hex_s, note) in [
            ("d8207368747470733a2f2f6578616d706c652e636f6d", "tag 32"),
            ("d9d9f700", "tag 55799, self-describing"),
            ("bfff", "indefinite map"),
            ("9fff", "indefinite array"),
            ("5fff", "indefinite byte string"),
            ("7fff", "indefinite text string"),
            ("f93e00", "16-bit float"),
            ("fb7ff8000000000000", "long NaN"),
            ("fb8000000000000000", "negative zero f64"),
            ("f97e00", "short NaN"),
            ("f97c00", "short Inf"),
            ("fa7f800000", "32-bit Inf"),
            ("fb7ff0000000000000", "64-bit Inf"),
            ("f9fc00", "short -Inf"),
            ("faff800000", "32-bit -Inf"),
            ("fbfff0000000000000", "64-bit -Inf"),
            ("f97d00", "signaling NaN"),
            ("f7", "simple value undefined"),
            ("e0", "unassigned simple value"),
            ("62c328", "text that is not valid UTF-8"),
        ] {
            let bytes = hex::decode(hex_s).expect("the fixture's hex decodes");
            let mut pos = 0;
            if Drisl::decode(&bytes, &mut pos).is_ok() {
                accepted.push(note);
            }
        }
        assert!(
            accepted.is_empty(),
            "accepted what a DAG-CBOR decoder must refuse: {accepted:?}"
        );

        // And the cases that profile round-trips, which must still decode,
        // so the refusals above are not a decoder that refuses everything.
        for (hex_s, note) in [
            ("630d0a09", "commonly escaped characters"),
            ("6365cc81", "text not in Unicode NFC"),
            ("a1616100", "a map with a string key"),
        ] {
            let bytes = hex::decode(hex_s).expect("the fixture's hex decodes");
            let mut pos = 0;
            assert!(
                Drisl::decode(&bytes, &mut pos).is_ok(),
                "{note} was refused"
            );
        }
    }

    /// `dasl-testing`'s remaining map-key and sequence cases. No bug.
    ///
    /// The map cases exercise, on that suite's own bytes, the two rules the
    /// canonical-order fix added: keys sorted by length then bytewise, and
    /// no duplicates. They pass, which is worth having separately from the
    /// tests written when those rules went in -- those used bytes I chose.
    ///
    /// `concat.json`'s single case is a CBOR sequence, `0000`: two zeros
    /// where one value is expected. `Drisl::decode` reports where it stopped
    /// rather than refusing, and every caller checks that it consumed the
    /// whole input -- `decode_star`'s metadata reads it and answers
    /// "trailing bytes in metadata". The test asserts that contract rather
    /// than an error, because the error belongs to the caller.
    ///
    /// `numeric_reduction.json` is skipped entirely: all four of its cases
    /// are tagged dCBOR or CBOR-Core and none dag-cbor. They are about
    /// reducing floats to integers, a dCBOR rule, and we have no float.
    #[test]
    fn the_last_dasl_testing_cases_behave() {
        let decode = |hex_s: &str| {
            let bytes = hex::decode(hex_s).expect("the fixture's hex decodes");
            let mut pos = 0;
            let got = Drisl::decode(&bytes, &mut pos);
            (got, pos, bytes.len())
        };

        // A sequence is not refused outright; it is reported as unconsumed.
        let (got, pos, len) = decode("0000");
        assert!(got.is_ok(), "the first value of a sequence still decodes");
        assert!(
            pos < len,
            "a CBOR sequence must leave bytes unconsumed for the caller to catch"
        );

        for (hex_s, note) in [
            ("a1616100", "a map with a string key"),
            ("a361610161620262616103", "map keys in canonical order"),
        ] {
            let (got, pos, len) = decode(hex_s);
            assert!(got.is_ok() && pos == len, "{note} was not accepted whole");
        }

        for (hex_s, note) in [
            ("a10000", "a map with an int key"),
            ("a2616201616100", "map keys out of canonical order"),
            ("a2616100616101", "duplicate map keys"),
        ] {
            let (got, _, _) = decode(hex_s);
            assert!(got.is_err(), "{note} was accepted");
        }
    }

    /// An integer that will not fit an i64 is refused, not wrapped.
    ///
    /// `Drisl::Int` is an `i64` and the decoder reached it with `as i64`, a
    /// cast that wraps silently. CBOR's major types 0 and 1 both carry a
    /// 64-bit magnitude, so half of each type's range has no `i64` to land
    /// in: `1bffffffffffffffff` is 18446744073709551615 and arrived as
    /// `-1`, re-encoding to the single byte `20`.
    ///
    /// Worse than the two non-minimal-head bugs, which re-spelled a value
    /// while preserving it. This one changes the value, so a record is
    /// misread, re-encoded to different bytes, and given a different cid --
    /// all without an error anywhere.
    ///
    /// Refusing is the conservative repair. The reference preserves these
    /// instead, decoding with cborg's `allowBigInt: true`, so an archive
    /// carrying one would be read there and refused here. That is a
    /// divergence worth taking: atproto's data model has no use for an
    /// integer beyond `i64`, and a loud refusal is better than a quiet
    /// wrong answer. Widening `Drisl::Int` would be the other repair and a
    /// much larger change.
    #[test]
    fn an_integer_too_large_for_i64_is_refused() {
        for (hex_s, note) in [
            ("1b8000000000000000", "2^63, one past i64::MAX"),
            ("1bffffffffffffffff", "u64::MAX"),
            ("3b8000000000000000", "major 1 past what i64 holds"),
            ("3bffffffffffffffff", "major 1 at u64::MAX"),
        ] {
            let bytes = hex::decode(hex_s).expect("the hex decodes");
            let mut pos = 0;
            assert!(
                Drisl::decode(&bytes, &mut pos).is_err(),
                "{note} was accepted; it cannot be represented and wraps"
            );
        }

        // The edges that do fit are still accepted, and still round-trip, so
        // the check refuses what overflows rather than what is merely large.
        for (hex_s, note) in [
            ("1b7fffffffffffffff", "i64::MAX"),
            ("3b7ffffffffffffffe", "near i64::MIN"),
        ] {
            let bytes = hex::decode(hex_s).expect("the hex decodes");
            let mut pos = 0;
            let value = Drisl::decode(&bytes, &mut pos)
                .unwrap_or_else(|e| panic!("{note} was refused: {e}"));
            assert_eq!(
                hex::encode(value.encode_to_vec()),
                hex_s,
                "{note} did not round-trip"
            );
        }
    }

    /// A head wider than the value needs is refused.
    ///
    /// From `hyphacoop/dasl-testing`'s `short_form.json`, where every one of
    /// these is `invalid_in`. DAG-CBOR is canonical, so a value has exactly
    /// one encoding: `1801` says "integer, one following byte" for a 1 that
    /// fits in the head byte as `01`.
    ///
    /// This is the decoding half of the non-minimal length fix, and the
    /// worse half. Writing a wide head made our archives unreadable to a
    /// strict decoder, which fails loudly. Reading one breaks the promise a
    /// cid makes: we accept `1801`, re-encode it as `01`, and hand back a
    /// different cid than the bytes we were given -- so a record can round
    /// trip through this host and come out with another identity.
    #[test]
    fn a_head_wider_than_its_value_needs_is_refused() {
        for (bytes, note) in [
            (vec![0x18u8, 0x01], "integer 1 in a 1-byte header"),
            (vec![0x19, 0x00, 0x01], "integer 1 in a 2-byte header"),
            (
                vec![0x1a, 0x00, 0x00, 0x00, 0x01],
                "integer 1 in a 4-byte header",
            ),
            (
                vec![0x1b, 0, 0, 0, 0, 0, 0, 0, 1],
                "integer 1 in an 8-byte header",
            ),
            (vec![0x38, 0x00], "-1 in a 1-byte header"),
            (vec![0x58, 0x00], "byte string, 1-byte length of 0"),
            (vec![0x78, 0x00], "text string, 1-byte length of 0"),
            (vec![0x98, 0x00], "array, 1-byte length of 0"),
            (
                vec![0xb8, 0x01, 0x61, 0x61, 0x00],
                "map, 1-byte length of 1",
            ),
        ] {
            let mut pos = 0;
            assert!(
                Drisl::decode(&bytes, &mut pos).is_err(),
                "{note} was accepted"
            );
        }

        // The minimal spelling of each width is still accepted, so the check
        // refuses the padding rather than the width.
        for (bytes, note) in [
            (vec![0x01u8], "1 in the head byte"),
            (vec![0x18, 0x18], "24, the smallest needing one byte"),
            (vec![0x19, 0x01, 0x00], "256, the smallest needing two"),
            (
                vec![0x1a, 0x00, 0x01, 0x00, 0x00],
                "65536, the smallest needing four",
            ),
        ] {
            let mut pos = 0;
            assert!(
                Drisl::decode(&bytes, &mut pos).is_ok(),
                "{note} was refused"
            );
        }
    }

    /// Declared lengths over the archive limit, and a framed archive that
    /// stops before its end byte.
    ///
    /// The limits exist so a hostile archive cannot make this decoder
    /// allocate on a declared length it never has to supply -- the check has
    /// to come before the slice, or the declaration alone is enough to do
    /// harm. These two bounds had no test, so nothing said the check ran
    /// first rather than after.
    #[test]
    fn a_declared_length_over_the_archive_limit_is_refused() {
        let varint = |n: u64, out: &mut Vec<u8>| {
            let mut n = n;
            loop {
                let byte = (n & 0x7f) as u8;
                n >>= 7;
                if n == 0 {
                    out.push(byte);
                    return;
                }
                out.push(byte | 0x80);
            }
        };

        // A key declaring more than MAX_KEY_BYTES, with no bytes behind it.
        let mut archive = Vec::from(STAR_MAGIC);
        let meta_bytes = meta().encode_to_vec();
        varint(meta_bytes.len() as u64, &mut archive);
        archive.extend(&meta_bytes);
        archive.push(PAIR_MARKER);
        let mut oversize = archive.clone();
        varint(MAX_KEY_BYTES as u64 + 1, &mut oversize);
        let message = decode_star(&oversize)
            .expect_err("an oversized key must be refused")
            .to_string();
        assert!(message.contains("key over"), "unexpected: {message}");

        // And a value, past a key short enough to pass.
        let mut oversize = archive.clone();
        varint(1, &mut oversize);
        oversize.push(b'k');
        varint(MAX_VALUE_BYTES as u64 + 1, &mut oversize);
        let message = decode_star(&oversize)
            .expect_err("an oversized value must be refused")
            .to_string();
        assert!(message.contains("value over"), "unexpected: {message}");

        // A framed archive that simply stops: the pair marker commits it to
        // the framed form, so running out of bytes is a truncation rather
        // than an end. Without this the last pair of a cut-off transfer
        // would read as a whole archive.
        let mut truncated = archive.clone();
        varint(1, &mut truncated);
        truncated.push(b'k');
        varint(0, &mut truncated);
        let message = decode_star(&truncated)
            .expect_err("a framed archive with no end byte must be refused")
            .to_string();
        assert!(message.contains("no end byte"), "unexpected: {message}");
    }

    /// The accessors answer None off their own variant, and the two
    /// length guards refuse what they are there to refuse.
    ///
    /// `as_str`/`as_int` are the shape every caller reads a decoded archive
    /// through, so the None arm is the one that runs whenever an archive
    /// carries a field of the wrong type -- the ordinary case for untrusted
    /// input, not an exotic one.
    ///
    /// The varint guard matters for the same reason. A STAR archive frames
    /// its sections with varints, and without the shift ceiling a run of
    /// continuation bytes walks the shift off the end of a u64 rather than
    /// stopping.
    #[test]
    fn accessors_and_length_guards() {
        assert_eq!(Drisl::Str("x".into()).as_str(), Some("x"));
        assert_eq!(Drisl::Int(1).as_str(), None);
        assert_eq!(Drisl::Int(1).as_int(), Some(1));
        assert_eq!(Drisl::Str("x".into()).as_int(), None);
        assert_eq!(Drisl::Null.get("k"), None);

        // Ten continuation bytes: shift passes 64 before any terminator.
        let mut pos = 0usize;
        let runaway = vec![0xffu8; 10];
        let message = read_varint(&runaway, &mut pos)
            .expect_err("a varint without a terminator must be refused")
            .to_string();
        assert!(message.contains("too long"), "unexpected: {message}");

        // Ten bytes that do terminate. The tenth byte's bits fall off the top
        // of a u64, so this used to read as 6: a second spelling of `06`.
        let mut pos = 0usize;
        let ten = [0x86, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        let message = read_varint(&ten, &mut pos)
            .expect_err("a ten-byte varint must be refused")
            .to_string();
        assert!(message.contains("too long"), "unexpected: {message}");

        // Nine bytes is the longest STAR allows, and still reads.
        let mut pos = 0usize;
        let nine = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
        assert_eq!(read_varint(&nine, &mut pos).unwrap(), 1u64 << 56);
        assert_eq!(pos, 9);

        // Metadata whose declared length covers more than the value inside
        // it. The layout is magic(4), a varint length, then that many bytes.
        // `meta()` is the eight-byte map {"$type": ""}, so widening the
        // declared length by one and adding a null after it leaves a byte
        // the decoder reaches the end of its value without consuming.
        let mut archive = encode_star(&meta(), &[("a".to_string(), vec![0])]);
        assert_eq!(
            (archive[4], archive[5]),
            (0x08, 0xa1),
            "the metadata framing is not where this test assumes"
        );
        archive[4] = 0x09;
        archive.insert(13, 0xf6);
        let message = decode_star(&archive)
            .expect_err("metadata with a second value must be refused")
            .to_string();
        assert!(message.contains("trailing bytes"), "unexpected: {message}");
    }

    /// The widths and refusals that only foreign bytes reach.
    ///
    /// Our encoder emits the shortest head, so the 8-byte form and the
    /// non-canonical cid-link widths never appear in anything we write.
    /// They still have to be handled, because an archive arrives from
    /// another host: the 8-byte form is legal DAG-CBOR for a length past
    /// 4 GiB, and a cid link wider than two bytes is the malformed case this
    /// decoder exists to refuse. `encode_head` only writes bytes, so the
    /// 8-byte width can be driven with a huge length without allocating
    /// anything.
    #[test]
    fn widths_and_refusals_only_foreign_bytes_reach() {
        // The 8-byte encode arm, without a 4 GiB value behind it.
        let mut out = Vec::new();
        Drisl::encode_head(2, 0x1_0000_0000, &mut out);
        assert_eq!(
            out[0] & 0x1f,
            27,
            "a length past 4 GiB needs the 8-byte head"
        );
        assert_eq!(out.len(), 9);
        assert_eq!(&out[1..], &0x1_0000_0000u64.to_be_bytes());

        // And its decode side. The 8-byte width can only carry a length past
        // 4 GiB -- a smaller one in that width is not minimally encoded and
        // is refused -- so the head is read and then the body runs out. The
        // error says "truncated" rather than "not minimally encoded", which
        // is what shows the width itself was accepted.
        let mut crafted = vec![0x5b];
        crafted.extend(0x1_0000_0000u64.to_be_bytes());
        crafted.push(0xaa);
        let mut pos = 0;
        let message = Drisl::decode(&crafted, &mut pos)
            .expect_err("a 4 GiB byte string is not there to be read")
            .to_string();
        assert!(message.contains("truncated"), "unexpected: {message}");

        // The same width holding a value that does not need it is refused as
        // non-minimal, before any attempt to read a body.
        let mut narrow = vec![0x5b];
        narrow.extend(1u64.to_be_bytes());
        narrow.push(0xaa);
        let mut pos = 0;
        let message = Drisl::decode(&narrow, &mut pos)
            .expect_err("an 8-byte head holding 1 is not minimal")
            .to_string();
        assert!(message.contains("minimally"), "unexpected: {message}");

        // A cid link whose length takes a width the form does not allow.
        let mut wide = vec![0xd8, 0x2a, 0x5a];
        wide.extend(1u32.to_be_bytes());
        wide.push(0x00);
        let mut pos = 0;
        let message = Drisl::decode(&wide, &mut pos)
            .expect_err("a 4-byte cid-link length must be refused")
            .to_string();
        assert!(message.contains("not canonical"), "unexpected: {message}");

        // A cid link's length is held to the narrowest head too. A 37-byte
        // cid fits the 1-byte width, so the 2-byte one is a second spelling
        // of the same link, which the reference's strict decoder refuses.
        let cid_bytes = {
            let mut v = vec![0x00];
            v.extend([0x01, 0x71, 0x12, 0x20]);
            v.extend([0x11u8; 32]);
            v
        };
        let mut two_byte = vec![0xd8, 0x2a, 0x59];
        two_byte.extend((cid_bytes.len() as u16).to_be_bytes());
        two_byte.extend(&cid_bytes);
        let mut pos = 0;
        let message = Drisl::decode(&two_byte, &mut pos)
            .expect_err("a 2-byte length holding 37 must be refused")
            .to_string();
        assert!(message.contains("not canonical"), "unexpected: {message}");

        // The 1-byte width holding a length the head itself could carry.
        let mut short = vec![0xd8, 0x2a, 0x58, 0x17];
        short.extend([0u8; 0x17]);
        let mut pos = 0;
        let message = Drisl::decode(&short, &mut pos)
            .expect_err("a 1-byte length holding 23 must be refused")
            .to_string();
        assert!(message.contains("not canonical"), "unexpected: {message}");

        // The narrowest form reads.
        let mut one_byte = vec![0xd8, 0x2a, 0x58, cid_bytes.len() as u8];
        one_byte.extend(&cid_bytes);
        let mut pos = 0;
        assert!(
            matches!(Drisl::decode(&one_byte, &mut pos), Ok(Drisl::Link(_))),
            "a 1-byte cid-link length must be accepted"
        );

        // A byte after the cid, inside the link's byte string.
        let mut padded = vec![0xd8, 0x2a, 0x58, cid_bytes.len() as u8 + 1];
        padded.extend(&cid_bytes);
        padded.push(0xff);
        let mut pos = 0;
        let message = Drisl::decode(&padded, &mut pos)
            .expect_err("a byte after the cid must be refused")
            .to_string();
        assert!(message.contains("after its cid"), "unexpected: {message}");

        // The 2-byte width is still read when the length needs it. No cid
        // is that long, so what follows is refused as a cid, not as a head.
        let mut long = vec![0xd8, 0x2a, 0x59, 0x01, 0x00, 0x00];
        long.extend([0xffu8; 255]);
        let mut pos = 0;
        let message = Drisl::decode(&long, &mut pos)
            .expect_err("256 bytes are not a cid")
            .to_string();
        assert!(message.contains("invalid cid"), "unexpected: {message}");

        // A map nested past the depth limit. Arrays already have a test;
        // maps carry their own check and had none.
        let mut deep = Vec::new();
        for _ in 0..=MAX_DRISL_DEPTH {
            deep.extend([0xa1, 0x61, b'k']);
        }
        deep.push(0xf6);
        let mut pos = 0;
        let message = Drisl::decode(&deep, &mut pos)
            .expect_err("a map nested too deeply must be refused")
            .to_string();
        assert!(message.contains("too deeply"), "unexpected: {message}");
    }

    /// Lengths are encoded in the shortest form, as DAG-CBOR requires.
    ///
    /// `encode_head` went from the 2-byte form (additional info 25) straight
    /// to the 8-byte one (27), skipping the 4-byte form (26). DAG-CBOR is a
    /// canonical encoding: a head must be as short as it can be, so a length
    /// that fits in 32 bits must use 26.
    ///
    /// The reference decodes with cborg's `strict: true`
    /// (`lex-cbor/src/encoding.ts`), which refuses a non-minimal head, so
    /// anything we encoded with a length of 65 536 or more was unreadable to
    /// it -- not mis-read, refused outright, taking the whole archive with
    /// it. Our own decoder accepts both widths, so nothing on this side ever
    /// noticed.
    ///
    /// Found through the coverage gate: the 4-byte arm of the decoder was
    /// unreachable from our own encoder's output, which is exactly what a
    /// width we never emit looks like.
    #[test]
    fn a_length_is_encoded_in_the_shortest_head_that_holds_it() {
        // (length, expected additional info)
        for (len, info) in [
            (23usize, 23u8),
            (24, 24),
            (0xff, 24),
            (0x100, 25),
            (0xffff, 25),
            (0x1_0000, 26),
        ] {
            let bytes = Drisl::Str("x".repeat(len)).encode_to_vec();
            assert_eq!(
                bytes[0] & 0x1f,
                info,
                "a string of {len} bytes took additional info {} instead of {info}",
                bytes[0] & 0x1f
            );
            // And it still round-trips.
            let mut pos = 0;
            let back = Drisl::decode(&bytes, &mut pos).expect("decodes");
            assert_eq!(back.as_str().map(str::len), Some(len));
            assert_eq!(pos, bytes.len());
        }
    }

    /// Negative integers, arrays and the wider length headers round-trip.
    ///
    /// Three shapes the existing tests never reach, each a hole in the
    /// encoder rather than an error path:
    ///
    /// - a negative integer takes DAG-CBOR major type 1, encoded as
    ///   `-1 - n`, a different branch from every positive value tested here;
    /// - arrays were exercised only as already-encoded bytes, so neither
    ///   `from_json`/`to_json` nor `encode` had been run over one;
    /// - a length under 24 rides in the head byte, and only longer values
    ///   reach the 1-, 2- and 4-byte forms. A record with 300 entries or a
    ///   70 000-byte blob is ordinary, so these are the sizes real data
    ///   takes rather than edge cases.
    #[test]
    fn negatives_arrays_and_wide_lengths_round_trip() {
        let roundtrip = |value: &Drisl| {
            let bytes = value.encode_to_vec();
            let mut pos = 0;
            let back = Drisl::decode(&bytes, &mut pos).expect("decodes");
            assert_eq!(pos, bytes.len(), "decode left trailing bytes");
            assert_eq!(&back, value);
        };

        for n in [-1i64, -24, -25, -256, -65_537] {
            roundtrip(&Drisl::Int(n));
        }
        // Through JSON too, which is the path from_json/to_json take.
        let json = serde_json::json!([1, -1, "two", [3, [-4]]]);
        let value = Drisl::from_json(&json).expect("an array of integers is drisl");
        assert!(matches!(value, Drisl::Array(_)));
        roundtrip(&value);
        assert_eq!(value.to_json(), json);

        // Lengths needing a 1-, 2- and 4-byte header.
        for len in [24usize, 300, 70_000] {
            roundtrip(&Drisl::Str("x".repeat(len)));
            roundtrip(&Drisl::Bytes(vec![7u8; len]));
        }
        roundtrip(&Drisl::Array((0..300).map(Drisl::Int).collect()));
    }

    /// Every way decoding drisl can refuse the bytes it is given.
    ///
    /// A STAR archive arrives from another host, so this decoder is a trust
    /// boundary: each of these stops a malformed or hostile archive rather
    /// than catching a bug in our own encoder's output. None had a test.
    #[test]
    fn malformed_drisl_is_refused() {
        let refused = |bytes: &[u8], note: &str| {
            let mut pos = 0;
            Drisl::decode(bytes, &mut pos)
                .expect_err(&format!("{note}: must be refused"))
                .to_string()
        };

        // Additional-info 31: indefinite length.
        assert!(refused(&[0x1f], "indefinite length").contains("indefinite"));
        // A text string promising more bytes than follow.
        assert!(
            refused(&[0x79, 0x01, 0x00, b'a'], "truncated 2-byte length").contains("truncated")
        );
        // A map whose key is not text.
        assert!(refused(&[0xa1, 0x01, 0x01], "integer map key").contains("non-text"));
        // A tag other than 42.
        assert!(refused(&[0xd8, 0x2b, 0x40], "tag 43").contains("no tag but 42"));
        // Tag 42 around something that is not a byte string.
        assert!(refused(&[0xd8, 0x2a, 0x01], "tag 42 over an int").contains("byte string"));
        // Tag 42 around bytes not starting with the identity prefix.
        assert!(refused(
            &[0xd8, 0x2a, 0x42, 0x01, 0x02],
            "cid without identity prefix"
        )
        .contains("identity prefix"));
    }

    /// The smallest metadata an archive may carry: a map naming a profile.
    ///
    /// These tests used `Drisl::Null` as a stand-in until the decoder began
    /// requiring what the format requires. The reference's own minimal
    /// fixture is this value, and it refuses a non-map metadata outright.
    fn meta() -> Drisl {
        Drisl::Map(vec![("$type".to_string(), Drisl::Str(String::new()))])
    }

    /// `depth` one-item arrays (`0x81`) around a null (`0xf6`).
    fn nested_arrays(depth: usize) -> Vec<u8> {
        let mut bytes = vec![0x81; depth];
        bytes.push(0xf6);
        bytes
    }

    /// A record's value is one item and nothing else. `a0 00` is an empty
    /// map followed by a stray byte, which the reference's decoder refuses.
    #[test]
    fn decode_all_refuses_bytes_after_the_value() {
        assert_eq!(Drisl::decode_all(&[0xa0]).unwrap(), Drisl::Map(vec![]));
        let message = Drisl::decode_all(&[0xa0, 0x00])
            .expect_err("a byte after the value must be refused")
            .to_string();
        assert!(message.contains("after the drisl value"), "{message}");
        assert!(Drisl::decode_all(&[]).is_err(), "no value at all");
    }

    /// Nesting a real record uses still decodes.
    #[test]
    fn drisl_decodes_moderate_nesting() {
        let bytes = nested_arrays(64);
        let mut pos = 0;
        assert!(Drisl::decode(&bytes, &mut pos).is_ok());
        assert_eq!(pos, bytes.len());
    }

    /// Decoding recurses once per nested array or map, so unbounded nesting
    /// from a request body overflows the stack and aborts the process (in a
    /// debug build, 1,000 levels already do). Past a small limit it must be an
    /// error instead. 256 levels is past the limit yet shallow enough to have
    /// returned (wrongly decoded) before it was enforced.
    #[test]
    fn drisl_refuses_deep_nesting() {
        let mut pos = 0;
        let result = Drisl::decode(&nested_arrays(256), &mut pos);
        assert!(
            matches!(&result, Err(error) if error.to_string().contains("too deep")),
            "{:?}",
            result.map(|_| ())
        );
    }

    /// Rudy's input: about 1 MB of nesting, a million levels deep. Without
    /// the limit this overflowed the stack and aborted the test binary.
    #[test]
    fn drisl_refuses_a_million_levels_of_nesting() {
        let mut pos = 0;
        let result = Drisl::decode(&nested_arrays(1_000_000), &mut pos);
        assert!(
            matches!(&result, Err(error) if error.to_string().contains("too deep")),
            "{:?}",
            result.map(|_| ())
        );
    }

    /// The metadata of a STAR archive goes through the same decoder before
    /// anything else in the archive is looked at.
    #[test]
    fn decode_star_refuses_deeply_nested_metadata() {
        let meta = nested_arrays(256);
        let mut bytes = STAR_MAGIC.to_vec();
        write_varint(meta.len() as u64, &mut bytes);
        bytes.extend(meta);
        let result = decode_star(&bytes);
        assert!(
            matches!(&result, Err(error) if error.to_string().contains("too deep")),
            "{:?}",
            result.map(|_| ())
        );
    }

    /// The framed form the 0016 beta uses (and dasl.ing's STAR): each pair is
    /// preceded by a 0x01 byte and the archive ends with a 0x00 byte.
    fn framed(metadata: &Drisl, pairs: &[(&str, &[u8])], end: &[u8]) -> Vec<u8> {
        let mut out = STAR_MAGIC.to_vec();
        let meta = metadata.encode_to_vec();
        write_varint(meta.len() as u64, &mut out);
        out.extend(meta);
        for (key, value) in pairs {
            out.push(0x01);
            write_varint(key.len() as u64, &mut out);
            out.extend(key.as_bytes());
            write_varint(value.len() as u64, &mut out);
            out.extend(*value);
        }
        out.extend(end);
        out
    }

    #[test]
    fn the_framed_form_is_read() {
        let bytes = framed(
            &meta(),
            &[("app.x.post/3ka", &[0xf4]), ("app.x.post/3kb", &[1, 2])],
            &[0x00],
        );
        let archive = decode_star(&bytes).unwrap();
        assert_eq!(
            archive.pairs,
            vec![
                ("app.x.post/3ka".to_string(), vec![0xf4]),
                ("app.x.post/3kb".to_string(), vec![1, 2]),
            ]
        );
        let empty = decode_star(&framed(&meta(), &[], &[0x00])).unwrap();
        assert!(empty.pairs.is_empty());
    }

    #[test]
    fn the_framed_form_must_end_with_its_end_byte_and_nothing_after() {
        let pairs: &[(&str, &[u8])] = &[("app.x.post/3ka", &[0xf4])];
        for end in [&[][..], &[0x00, 0x00][..], &[0x00, 0x01][..], &[0x02][..]] {
            let message = decode_star(&framed(&meta(), pairs, end))
                .expect_err("a bad end must be refused")
                .to_string();
            // Refused for its end, not for anything before it.
            assert!(
                message.contains("end") || message.contains("pair"),
                "end {end:?}: {message}"
            );
        }
    }

    /// Proposal §Space meta archive: the body has three sections, in order —
    /// a single `policy` key, the policy state (`{NSID}/{rkey}` keys), then
    /// one `writer/{did}` key per writer — and keys are in strict
    /// lexicographic order only *within* each section. `policy` sorts after a
    /// `com.atproto.*` policy-state key, so a correct archive is deliberately
    /// not ordered as a whole. This is the draft's own example.
    #[test]
    fn a_space_meta_archive_is_ordered_by_section() {
        let pairs: &[(&str, &[u8])] = &[
            ("policy", &[0xf4]),
            ("com.atproto.memberspace.member/did:example:alice", &[0xf4]),
            ("com.atproto.memberspace.member/did:example:bob", &[0xf4]),
            ("writer/did:example:alice", &[0xf4]),
            ("writer/did:example:bob", &[0xf4]),
        ];
        let archive = decode_star(&framed(&space_meta_metadata(), pairs, &[0x00])).unwrap();
        let keys: Vec<&str> = archive.pairs.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "policy",
                "com.atproto.memberspace.member/did:example:alice",
                "com.atproto.memberspace.member/did:example:bob",
                "writer/did:example:alice",
                "writer/did:example:bob",
            ]
        );
    }

    /// A body to decode: what the case is called, and its key/value pairs.
    type OrderCase<'a> = (&'a str, Vec<(&'a str, &'a [u8])>);

    /// Order is still required: within a section keys must strictly increase,
    /// the sections must not come out of order, and no key may repeat. A
    /// globally sorted body puts `policy` after the policy state, which is the
    /// second section running backwards.
    #[test]
    fn a_space_meta_archive_refuses_a_body_out_of_order() {
        let cases: Vec<OrderCase> = vec![
            (
                "policy state not increasing",
                vec![
                    ("policy", &[0xf4][..]),
                    (
                        "com.atproto.memberspace.member/did:example:bob",
                        &[0xf4][..],
                    ),
                    (
                        "com.atproto.memberspace.member/did:example:alice",
                        &[0xf4][..],
                    ),
                ],
            ),
            (
                "writers not increasing",
                vec![
                    ("policy", &[0xf4][..]),
                    ("writer/did:example:bob", &[0xf4][..]),
                    ("writer/did:example:alice", &[0xf4][..]),
                ],
            ),
            (
                "policy state after the writers",
                vec![
                    ("policy", &[0xf4][..]),
                    ("writer/did:example:alice", &[0xf4][..]),
                    (
                        "com.atproto.memberspace.member/did:example:alice",
                        &[0xf4][..],
                    ),
                ],
            ),
            (
                "globally sorted: the policy after the policy state",
                vec![
                    (
                        "com.atproto.memberspace.member/did:example:alice",
                        &[0xf4][..],
                    ),
                    ("policy", &[0xf4][..]),
                    ("writer/did:example:alice", &[0xf4][..]),
                ],
            ),
            (
                "a repeated key",
                vec![
                    ("policy", &[0xf4][..]),
                    ("writer/did:example:alice", &[0xf4][..]),
                    ("writer/did:example:alice", &[0xf4][..]),
                ],
            ),
        ];
        for (name, pairs) in cases {
            assert!(
                decode_star(&framed(&space_meta_metadata(), &pairs, &[0x00])).is_err(),
                "{name}"
            );
        }
    }

    /// Only the meta profile has sections. A repo archive is one run of record
    /// paths, which must increase strictly across the whole body
    /// (§Repo serialization).
    #[test]
    fn a_repo_archive_is_ordered_as_a_whole() {
        let metadata = Drisl::from_json(&serde_json::json!({
            "$type": PROFILE_SPACE_REPO,
            "ver": 1,
        }))
        .unwrap();
        let backwards: &[(&str, &[u8])] =
            &[("app.x.post/3kb", &[0xf4]), ("app.x.post/3ka", &[0xf4])];
        assert!(decode_star(&framed(&metadata, backwards, &[0x00])).is_err());
        // "policy" would start a new section in the meta profile; here it is
        // just a key, and it sorts after "com.atproto.*".
        let sectioned: &[(&str, &[u8])] = &[("policy", &[0xf4]), ("com.atproto.x/3ka", &[0xf4])];
        assert!(decode_star(&framed(&metadata, sectioned, &[0x00])).is_err());
    }

    fn space_meta_metadata() -> Drisl {
        Drisl::from_json(&serde_json::json!({
            "$type": PROFILE_SPACE_META,
            "ver": 1,
            "space": "at:space/did:example:forum/com.atmoboards.forum/general",
        }))
        .unwrap()
    }

    /// A link survives both round trips: the bytes a record was stored with,
    /// and the JSON form a record is read back from. `importRepo` keeps the
    /// original bytes, but anything that rebuilds a record from JSON must not
    /// turn its links into ordinary maps, which would change its CID.
    #[test]
    fn a_cid_link_round_trips_through_bytes_and_json() {
        let cid = "bafkreibme22gw2h7y2h7tg2fhqotaqjucnbc24deqo72b6mkl2egezxhvy";
        let record = Drisl::from_json(&serde_json::json!({
            "$type": "com.example.post",
            "image": {
                "$type": "blob",
                "ref": {"$link": cid},
                "mimeType": "image/jpeg",
                "size": 12345,
            },
        }))
        .unwrap();

        // Compared as encoded bytes, since the encoder puts map keys in
        // canonical order and the decoder preserves the order it read.
        let bytes = record.encode_to_vec();
        let mut at = 0usize;
        let again = Drisl::decode(&bytes, &mut at).unwrap();
        assert_eq!(at, bytes.len());
        assert_eq!(again.encode_to_vec(), bytes, "a link survives the bytes");
        let link = match &again {
            Drisl::Map(entries) => entries.iter().find(|(k, _)| k == "image").map(|(_, v)| v),
            _ => None,
        }
        .and_then(|image| match image {
            Drisl::Map(entries) => entries.iter().find(|(k, _)| k == "ref").map(|(_, v)| v),
            _ => None,
        });
        assert!(
            matches!(link, Some(Drisl::Link(_))),
            "the blob's ref stays a link, not a map: {link:?}"
        );

        assert_eq!(again.to_json()["image"]["ref"]["$link"], cid);
        assert_eq!(
            Drisl::from_json(&again.to_json()).unwrap().encode_to_vec(),
            bytes,
            "and survives json in both directions"
        );

        // A one-key map that is not a link stays a map.
        let plain = Drisl::from_json(&serde_json::json!({"$link": 1})).unwrap();
        assert!(matches!(plain, Drisl::Map(_)));
        let too_long = serde_json::json!({"$link": format!("z{}", "1".repeat(1_000))});
        assert!(Drisl::from_json(&too_long).is_err());
    }

    /// Archive limits (proposal §Archive limits): metadata 64 KiB, each key
    /// 4 KiB, each value 1 MiB, in either form.
    #[test]
    fn the_archive_limits_are_enforced() {
        let big_meta = Drisl::Bytes(vec![0; 65_537]);
        let long_key = format!("app.x.post/{}", "k".repeat(4_096));
        let big_value = vec![0u8; 1_048_577];
        // Each case names the limit it must be refused for, so a case that
        // is refused earlier for something else fails here.
        let no_pairs: Vec<(String, Vec<u8>)> = vec![];
        let cases = vec![
            (big_meta, no_pairs, "metadata over"),
            (meta(), vec![(long_key, vec![0xf4])], "key over"),
            (
                meta(),
                vec![("app.x.post/3ka".to_string(), big_value)],
                "value over",
            ),
        ];
        for (metadata, pairs, limit) in cases {
            let unframed = decode_star(&encode_star(&metadata, &pairs))
                .expect_err("over the limit")
                .to_string();
            assert!(unframed.contains(limit), "{limit}: {unframed}");
            let borrowed: Vec<(&str, &[u8])> = pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_slice()))
                .collect();
            let in_frame = decode_star(&framed(&metadata, &borrowed, &[0x00]))
                .expect_err("over the limit")
                .to_string();
            assert!(in_frame.contains(limit), "{limit}: {in_frame}");
        }
        // At the limits exactly, both forms read.
        let at_limit = vec![("app.x.post/3ka".to_string(), vec![0u8; 1_048_576])];
        decode_star(&encode_star(&meta(), &at_limit)).unwrap();
    }

    #[test]
    fn bytes_round_trip_through_atproto_json_and_drisl() {
        let raw = vec![0u8, 1, 2, 255];
        let json = serde_json::json!({
            "$type": "com.example.bin",
            "payload": {"$bytes": "AAEC/w"},
            "padded": {"$bytes": "AAEC/w=="},
            "plain": {"$bytes": 42},
        });
        let drisl = Drisl::from_json(&json).unwrap();
        let cbor = json_to_canonical_cbor(&json).unwrap();
        assert_eq!(cbor, drisl.encode_to_vec());

        let back = canonical_cbor_to_json(&cbor).unwrap();
        assert_eq!(back["payload"], serde_json::json!({"$bytes": "AAEC/w"}));
        assert_eq!(back["padded"], serde_json::json!({"$bytes": "AAEC/w"}));
        assert_eq!(back["plain"], serde_json::json!({"$bytes": 42}));
        assert_eq!(
            Drisl::Bytes(raw).to_json(),
            serde_json::json!({"$bytes": "AAEC/w"})
        );

        // Invalid base64 and non-canonical / path-prefixed $link are rejected.
        assert!(Drisl::from_json(&serde_json::json!({"$bytes": "not!base64"})).is_err());
        let valid_cid = "bafkreibme22gw2h7y2h7tg2fhqotaqjucnbc24deqo72b6mkl2egezxhvy";
        assert!(
            Drisl::from_json(&serde_json::json!({"$link": format!("/ipfs/{valid_cid}")})).is_err()
        );
        assert!(Drisl::from_json(&serde_json::json!({"$link": valid_cid.to_uppercase()})).is_err());

        // Non-canonical Tag-42 head widths and trailing bytes inside Tag-42 are rejected.
        let cid_bytes = Cid::try_from(valid_cid).unwrap().to_bytes();
        let mut wide_24 = vec![0xd8, 42, 0x58, 5, 0x00, 1, 2, 3, 4];
        assert!(Drisl::decode_all(&wide_24).is_err());
        let mut wide_25 = vec![0xd8, 42, 0x59, 0x00, (cid_bytes.len() + 1) as u8, 0x00];
        wide_25.extend_from_slice(&cid_bytes);
        assert!(Drisl::decode_all(&wide_25).is_err());
        wide_24.clear();
        let mut trailing_cid = vec![0xd8, 42, 0x58, (cid_bytes.len() + 2) as u8, 0x00];
        trailing_cid.extend_from_slice(&cid_bytes);
        trailing_cid.push(0xde);
        assert!(Drisl::decode_all(&trailing_cid).is_err());

        // Trailing bytes rejected by canonical_cbor_to_json.
        let mut trailing = cbor.clone();
        trailing.push(0x00);
        assert!(canonical_cbor_to_json(&trailing).is_err());

        // Nesting depth enforced in from_json for arrays, 1-key maps, and multi-key maps.
        let mut deep_arr = serde_json::json!(1);
        for _ in 0..=MAX_DRISL_DEPTH {
            deep_arr = serde_json::json!([deep_arr]);
        }
        assert!(Drisl::from_json(&deep_arr).is_err());

        let mut deep_one_key = serde_json::json!(1);
        for _ in 0..=MAX_DRISL_DEPTH {
            deep_one_key = serde_json::json!({"a": deep_one_key});
        }
        assert!(Drisl::from_json(&deep_one_key).is_err());

        let mut deep_multi_key = serde_json::json!(1);
        for _ in 0..=MAX_DRISL_DEPTH {
            deep_multi_key = serde_json::json!({"a": deep_multi_key, "b": 0});
        }
        assert!(Drisl::from_json(&deep_multi_key).is_err());
    }

    #[test]
    fn validate_repo_star_accepts_valid_framed_and_rejects_unframed_or_corrupt() {
        let space = "at:space/did:plc:auth/com.example.f/x";
        let repo = "did:plc:alice";
        let rev = "3jzfcijpj2z2a";
        let rec_a =
            json_to_canonical_cbor(&serde_json::json!({"$type": "com.example.post", "text": "a"}))
                .unwrap();
        let rec_b =
            json_to_canonical_cbor(&serde_json::json!({"$type": "com.example.post", "text": "b"}))
                .unwrap();
        let cid_a = crate::car::cid_for_block(DAG_CBOR_CODEC, &rec_a);
        let cid_b = crate::car::cid_for_block(DAG_CBOR_CODEC, &rec_b);
        let mut lthash = LtHash::new();
        lthash.add(&lthash_element(
            "com.example.post",
            "3ka",
            &cid_a.to_string(),
        ));
        lthash.add(&lthash_element(
            "com.example.post",
            "3kb",
            &cid_b.to_string(),
        ));
        let data = lthash.hash();

        let pairs = vec![
            ("com.example.post/3ka".to_string(), rec_a.clone()),
            ("com.example.post/3kb".to_string(), rec_b.clone()),
        ];

        // Framed valid archive succeeds.
        let valid =
            encode_repo_star(StarFraming::Framed, space, repo, rev, &data, pairs.clone()).unwrap();
        let validated = validate_repo_star(&valid).unwrap();
        assert_eq!(validated.ver, 1);
        assert_eq!(validated.repo, repo);
        assert_eq!(validated.space, space);
        assert_eq!(validated.rev, rev);
        assert_eq!(validated.data, data);
        assert_eq!(validated.lthash_state, lthash.state_bytes());
        assert_eq!(validated.records.len(), 2);
        assert_eq!(validated.records[0].cid, cid_a);
        assert_eq!(validated.records[1].cid, cid_b);

        // Unframed alpha archive is rejected (both non-empty and empty).
        let unframed = encode_repo_star(
            StarFraming::Unframed,
            space,
            repo,
            rev,
            &data,
            pairs.clone(),
        )
        .unwrap();
        assert!(validate_repo_star(&unframed).is_err());
        let empty_unframed = encode_repo_star(
            StarFraming::Unframed,
            space,
            repo,
            rev,
            &LtHash::new().hash(),
            vec![],
        )
        .unwrap();
        assert!(validate_repo_star(&empty_unframed).is_err());

        // Empty framed archive with empty LtHash succeeds.
        let empty_framed = encode_repo_star(
            StarFraming::Framed,
            space,
            repo,
            rev,
            &LtHash::new().hash(),
            vec![],
        )
        .unwrap();
        assert!(validate_repo_star(&empty_framed)
            .unwrap()
            .records
            .is_empty());

        // Wrong LtHash digest fails with IndexHashMismatch.
        let bad_hash =
            encode_repo_star(StarFraming::Framed, space, repo, rev, &[9u8; 32], pairs).unwrap();
        assert!(matches!(
            validate_repo_star(&bad_hash),
            Err(SpaceError::IndexHashMismatch)
        ));

        // Wrong $type rejected.
        let wrong_profile = encode_star_as(StarFraming::Framed, &meta(), &[]);
        assert!(validate_repo_star(&wrong_profile).is_err());

        // Metadata missing / invalid fields rejected.
        let base_meta = |omit: &str| {
            let mut entries = vec![
                (
                    "$type".to_string(),
                    Drisl::Str(PROFILE_SPACE_REPO.to_string()),
                ),
                ("ver".to_string(), Drisl::Int(1)),
                ("repo".to_string(), Drisl::Str(repo.to_string())),
                ("space".to_string(), Drisl::Str(space.to_string())),
                ("rev".to_string(), Drisl::Str(rev.to_string())),
                (
                    "data".to_string(),
                    Drisl::Bytes(LtHash::new().hash().to_vec()),
                ),
            ];
            entries.retain(|(k, _)| k != omit);
            Drisl::Map(entries)
        };
        for field in ["ver", "repo", "space", "rev", "data"] {
            let bytes = encode_star_as(StarFraming::Framed, &base_meta(field), &[]);
            assert!(
                validate_repo_star(&bytes).is_err(),
                "missing {field} must fail"
            );
        }
        let bad_ver = Drisl::Map(vec![
            (
                "$type".to_string(),
                Drisl::Str(PROFILE_SPACE_REPO.to_string()),
            ),
            ("ver".to_string(), Drisl::Int(2)),
            ("repo".to_string(), Drisl::Str(repo.to_string())),
            ("space".to_string(), Drisl::Str(space.to_string())),
            ("rev".to_string(), Drisl::Str(rev.to_string())),
            (
                "data".to_string(),
                Drisl::Bytes(LtHash::new().hash().to_vec()),
            ),
        ]);
        assert!(validate_repo_star(&encode_star_as(StarFraming::Framed, &bad_ver, &[])).is_err());
        let short_data = Drisl::Map(vec![
            (
                "$type".to_string(),
                Drisl::Str(PROFILE_SPACE_REPO.to_string()),
            ),
            ("ver".to_string(), Drisl::Int(1)),
            ("repo".to_string(), Drisl::Str(repo.to_string())),
            ("space".to_string(), Drisl::Str(space.to_string())),
            ("rev".to_string(), Drisl::Str(rev.to_string())),
            ("data".to_string(), Drisl::Bytes(vec![0u8; 16])),
        ]);
        assert!(
            validate_repo_star(&encode_star_as(StarFraming::Framed, &short_data, &[])).is_err()
        );

        // Malformed metadata identifiers (non-DID repo, alpha space URI, non-TID rev) rejected.
        let bad_repo = encode_repo_star(
            StarFraming::Framed,
            space,
            "not-a-did",
            rev,
            &LtHash::new().hash(),
            vec![],
        )
        .unwrap();
        assert!(validate_repo_star(&bad_repo).is_err());
        let alpha_space = encode_repo_star(
            StarFraming::Framed,
            "at://did:plc:auth/space/com.example.f/x",
            repo,
            rev,
            &LtHash::new().hash(),
            vec![],
        )
        .unwrap();
        assert!(validate_repo_star(&alpha_space).is_err());
        let bad_rev = encode_repo_star(
            StarFraming::Framed,
            space,
            repo,
            "not-a-tid",
            &LtHash::new().hash(),
            vec![],
        )
        .unwrap();
        assert!(validate_repo_star(&bad_rev).is_err());

        // Malformed record keys and values rejected.
        for bad_key in ["noslash", "/rkey", "col/", "col/rk/extra"] {
            let bytes = encode_repo_star(
                StarFraming::Framed,
                space,
                repo,
                rev,
                &data,
                vec![(bad_key.to_string(), rec_a.clone())],
            )
            .unwrap();
            assert!(
                validate_repo_star(&bytes).is_err(),
                "bad key {bad_key} must fail"
            );
        }
        let mut trailing_rec = rec_a.clone();
        trailing_rec.push(0x00);
        let trailing_bytes = encode_repo_star(
            StarFraming::Framed,
            space,
            repo,
            rev,
            &data,
            vec![("com.example.post/3ka".to_string(), trailing_rec)],
        )
        .unwrap();
        assert!(validate_repo_star(&trailing_bytes).is_err());
        let non_map_bytes = encode_repo_star(
            StarFraming::Framed,
            space,
            repo,
            rev,
            &data,
            vec![(
                "com.example.post/3ka".to_string(),
                Drisl::Int(7).encode_to_vec(),
            )],
        )
        .unwrap();
        assert!(validate_repo_star(&non_map_bytes).is_err());
    }

    #[test]
    fn extract_blob_cids_finds_typed_and_legacy_blobs_deduped() {
        let cid1 = "bafkreibme22gw2h7y2h7tg2fhqotaqjucnbc24deqo72b6mkl2egezxhvy";
        let cid2 = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let record = Drisl::from_json(&serde_json::json!({
            "$type": "com.example.post",
            "images": [
                {
                    "$type": "blob",
                    "ref": {"$link": cid1},
                    "mimeType": "image/jpeg",
                    "size": 100
                },
                {
                    "$type": "blob",
                    "ref": {"$link": cid1},
                    "mimeType": "image/jpeg",
                    "size": 100
                }
            ],
            "legacy": {
                "cid": cid2,
                "mimeType": "image/png"
            },
            "badLegacy": {
                "cid": "not-a-cid",
                "mimeType": "image/png"
            },
            "notABlob": {
                "$type": "other",
                "ref": {"$link": cid2},
                "cid": cid2,
                "mimeType": "image/png"
            }
        }))
        .unwrap();
        let cids = extract_blob_cids(&record);
        let mut expected = vec![Cid::try_from(cid1).unwrap(), Cid::try_from(cid2).unwrap()];
        expected.sort_by_key(|a| a.to_bytes());
        assert_eq!(cids, expected);
    }
}
