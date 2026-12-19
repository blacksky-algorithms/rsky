use crate::error::ModError;
pub use rsky_syntax::aturi::SpaceRef;
use rsky_syntax::aturi_validation::{parse_at_uri_string, AtUriParts, ParseAtUriStringOptions};
use rsky_syntax::did::ensure_valid_did;
use rsky_syntax::nsid::ensure_valid_nsid;
use rsky_syntax::record_key::ensure_valid_record_key;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Did(String);

impl Did {
    pub fn parse(input: impl Into<String>) -> Result<Self, ModError> {
        let s = input.into();
        ensure_valid_did(&s).map_err(|e| ModError::InvalidRequest(format!("invalid DID: {e}")))?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Did {
    type Error = ModError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<Did> for String {
    fn from(value: Did) -> Self {
        value.0
    }
}

impl fmt::Display for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Nsid(String);

impl Nsid {
    pub fn parse(input: impl Into<String>) -> Result<Self, ModError> {
        let s = input.into();
        ensure_valid_nsid(&s)
            .map_err(|e| ModError::InvalidRequest(format!("invalid NSID: {e}")))?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Nsid {
    type Error = ModError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<Nsid> for String {
    fn from(value: Nsid) -> Self {
        value.0
    }
}

impl fmt::Display for Nsid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RecordKey(String);

impl RecordKey {
    pub fn parse(input: impl Into<String>) -> Result<Self, ModError> {
        let s = input.into();
        ensure_valid_record_key(&s)
            .map_err(|e| ModError::InvalidRequest(format!("invalid rkey: {e}")))?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RecordKey {
    type Error = ModError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<RecordKey> for String {
    fn from(value: RecordKey) -> Self {
        value.0
    }
}

impl fmt::Display for RecordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AtUri {
    raw: String,
    authority: String,
    collection: String,
    rkey: String,
}

impl AtUri {
    pub fn parse(input: impl Into<String>) -> Result<Self, ModError> {
        let s = input.into();
        let parsed = rsky_syntax::aturi_validation::ensure_valid_at_uri(s)
            .map_err(|e| ModError::InvalidRequest(format!("invalid AT-URI: {e}")))?;
        if parsed.is_space {
            return Err(ModError::InvalidRequest(
                "space URI must be parsed via ModSubject::parse_record_uri or SpaceRef".to_owned(),
            ));
        }
        Ok(Self {
            authority: parsed.get_hostname().to_owned(),
            collection: parsed.get_collection().to_owned(),
            rkey: parsed.get_rkey().to_owned(),
            raw: parsed.to_string(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn is_space_uri(input: &str) -> bool {
        rsky_syntax::aturi::parse(input)
            .ok()
            .flatten()
            .is_some_and(|u| u.is_space)
    }

    pub fn parts(&self) -> (&str, &str, &str) {
        (&self.authority, &self.collection, &self.rkey)
    }
}

impl TryFrom<String> for AtUri {
    type Error = ModError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<AtUri> for String {
    fn from(value: AtUri) -> Self {
        value.raw
    }
}

impl fmt::Display for AtUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ModSubject {
    Account(Did),
    PublicRecord {
        uri: AtUri,
        cid: Option<String>,
    },
    ChatMessage {
        did: Did,
        convo_id: String,
        message_id: String,
    },
    SpaceRecord {
        space: SpaceRef,
        author: Did,
        collection: Nsid,
        rkey: RecordKey,
        cid: Option<String>,
    },
    SpaceMember {
        space: SpaceRef,
        member: Did,
    },
    Space(SpaceRef),
}

impl ModSubject {
    pub fn parse_record_uri(uri: &str, cid: Option<String>) -> Result<Self, ModError> {
        match parse_at_uri_string(uri, &ParseAtUriStringOptions::default())
            .map_err(|e| ModError::InvalidRequest(format!("invalid subject URI: {e}")))?
        {
            AtUriParts::Public(_) => Ok(Self::PublicRecord {
                uri: AtUri::parse(uri)?,
                cid,
            }),
            AtUriParts::Space(parts) => {
                let space = SpaceRef {
                    space_did: parts.authority,
                    space_type: parts.space_type,
                    skey: parts.skey,
                };
                match (parts.author_did, parts.collection, parts.rkey) {
                    (Some(author), Some(collection), Some(rkey)) => Ok(Self::SpaceRecord {
                        space,
                        author: Did::parse(author)?,
                        collection: Nsid::parse(collection)?,
                        rkey: RecordKey::parse(rkey)?,
                        cid,
                    }),
                    (None, None, None) => Ok(Self::Space(space)),
                    _ => Err(ModError::InvalidRequest(
                        "space URI must be either a space ref or a full space record URI"
                            .to_owned(),
                    )),
                }
            }
        }
    }

    pub fn from_space_row_parts(
        subject_type: crate::space_sm::SpaceSubjectType,
        space_uri: &str,
        subject_key: &str,
        author_did: &str,
        record_cid: Option<String>,
    ) -> Result<Self, ModError> {
        match subject_type {
            crate::space_sm::SpaceSubjectType::Record => {
                Self::parse_record_uri(subject_key, record_cid)
            }
            crate::space_sm::SpaceSubjectType::Member => Ok(Self::SpaceMember {
                space: SpaceRef::parse(space_uri)
                    .map_err(|_| ModError::Internal("invalid stored space_uri".to_owned()))?,
                member: Did::parse(author_did)?,
            }),
            crate::space_sm::SpaceSubjectType::Space => {
                Ok(Self::Space(SpaceRef::parse(space_uri).map_err(|_| {
                    ModError::Internal("invalid stored space_uri".to_owned())
                })?))
            }
        }
    }

    pub fn is_space(&self) -> bool {
        match self {
            Self::Account(_) | Self::PublicRecord { .. } | Self::ChatMessage { .. } => false,
            Self::SpaceRecord { .. } | Self::SpaceMember { .. } | Self::Space(_) => true,
        }
    }

    pub fn canonical_key(&self) -> String {
        match self {
            Self::Account(did) => did.to_string(),
            Self::PublicRecord { uri, .. } => uri.to_string(),
            Self::ChatMessage {
                did,
                convo_id,
                message_id,
            } => format!("chat:{did}/{convo_id}/{message_id}"),
            Self::SpaceRecord {
                space,
                author,
                collection,
                rkey,
                ..
            } => format!("{space}/{author}/{collection}/{rkey}"),
            Self::SpaceMember { space, member } => format!("{space}#{member}"),
            Self::Space(space) => space.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_public_and_space_subjects() {
        let pub_sub = ModSubject::parse_record_uri(
            "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
            Some("bafyreiabc".to_owned()),
        )
        .expect("public subject");
        assert!(!pub_sub.is_space());

        let space_sub = ModSubject::parse_record_uri(
            "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c",
            None,
        )
        .expect("space record");
        assert!(space_sub.is_space());
        assert!(space_sub
            .canonical_key()
            .starts_with("at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/"));
    }
}
