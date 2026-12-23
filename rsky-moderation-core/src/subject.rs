use crate::error::ModError;
pub use rsky_syntax::aturi::SpaceRef;
use rsky_syntax::aturi_validation::{parse_at_uri_string, AtUriParts, ParseAtUriStringOptions};
use rsky_syntax::did::ensure_valid_did;
use rsky_syntax::nsid::ensure_valid_nsid;
use rsky_syntax::record_key::ensure_valid_record_key;
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_CID_LENGTH: usize = 256;

pub fn validate_cid(cid: &str) -> Result<(), ModError> {
    if cid.is_empty() {
        return Err(ModError::InvalidRequest("cid must not be empty".to_owned()));
    }
    if cid.len() > MAX_CID_LENGTH {
        return Err(ModError::InvalidRequest(format!(
            "cid exceeds maximum length of {MAX_CID_LENGTH}"
        )));
    }
    lexicon_cid::Cid::try_from(cid)
        .map(|_| ())
        .map_err(|e| ModError::InvalidRequest(format!("invalid subject cid: {e}")))
}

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

    /// Returns the DID that owns this subject (the account DID, record repo/author DID,
    /// chat participant DID, space member DID, or space authority DID).
    pub fn owner_did(&self) -> &str {
        match self {
            Self::Account(did) | Self::ChatMessage { did, .. } => did.as_str(),
            Self::PublicRecord { uri, .. } => uri.parts().0,
            Self::SpaceRecord { author, .. } => author.as_str(),
            Self::SpaceMember { member, .. } => member.as_str(),
            Self::Space(space) => space.space_did.as_str(),
        }
    }

    /// Enforces write-path subject invariants for `createReport` and `emitEvent`:
    /// public `strongRef` subjects must use a DID authority and carry a non-empty valid CID.
    /// Read/query paths (`getRecord`, `getRecords`, filters) remain permissive.
    pub fn validate_write_subject(&self) -> Result<(), ModError> {
        if let Self::PublicRecord { uri, cid } = self {
            Did::parse(uri.parts().0).map_err(|_| {
                ModError::InvalidRequest(
                    "public record subject URI authority must be a DID".to_owned(),
                )
            })?;
            let cid_str = cid.as_deref().filter(|c| !c.is_empty()).ok_or_else(|| {
                ModError::InvalidRequest("strongRef subject requires cid".to_owned())
            })?;
            validate_cid(cid_str)?;
        }
        Ok(())
    }

    /// Parses a wire-format moderation subject (`createReport` / `emitEvent`) by dispatching
    /// strictly on `$type`, failing closed on `convoRef`, missing `$type`, or unknown `$type`
    /// so unrecognized subjects can never fall through to an account-level action.
    pub fn from_wire_json(subject: &serde_json::Value) -> Result<Self, ModError> {
        let Some(typ) = subject.get("$type").and_then(serde_json::Value::as_str) else {
            return Err(ModError::InvalidRequest("Invalid subject".to_owned()));
        };
        match typ {
            "com.atproto.admin.defs#repoRef" => {
                let did = subject
                    .get("did")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| ModError::InvalidRequest("Invalid subject".to_owned()))?;
                Ok(Self::Account(Did::parse(did)?))
            }
            "com.atproto.repo.strongRef" => {
                let uri = subject
                    .get("uri")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| ModError::InvalidRequest("Invalid subject".to_owned()))?;
                let cid = match subject.get("cid") {
                    None | Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(s)) => Some(s.clone()),
                    Some(_) => {
                        return Err(ModError::InvalidRequest("cid must be a string".to_owned()));
                    }
                };
                let parsed = Self::parse_record_uri(uri, cid)?;
                parsed.validate_write_subject()?;
                Ok(parsed)
            }
            "chat.bsky.convo.defs#messageRef" => {
                let did = subject
                    .get("did")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| ModError::InvalidRequest("messageRef missing did".to_owned()))?;
                let message_id = subject
                    .get("messageId")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ModError::InvalidRequest("messageRef missing messageId".to_owned())
                    })?
                    .to_owned();
                let convo_id = subject
                    .get("convoId")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                Ok(Self::ChatMessage {
                    did: Did::parse(did)?,
                    convo_id,
                    message_id,
                })
            }
            _ => Err(ModError::InvalidRequest("Invalid subject".to_owned())),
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

    #[test]
    fn validate_write_subject_enforces_did_authority_and_valid_cid_for_public_records() {
        let valid_cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let valid_uri = "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c";
        let handle_uri = "at://alice.bsky.social/app.bsky.feed.post/3k2yihcrp6f2c";
        let space_rec_uri = "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.feed.post/3k2yihcrp6f2c";

        assert!(ModSubject::parse_record_uri(valid_uri, None)
            .expect("parse")
            .validate_write_subject()
            .is_err());
        assert!(ModSubject::parse_record_uri(valid_uri, Some(String::new()))
            .expect("parse")
            .validate_write_subject()
            .is_err());
        assert!(
            ModSubject::parse_record_uri(valid_uri, Some("not-a-cid".to_owned()))
                .expect("parse")
                .validate_write_subject()
                .is_err()
        );
        assert!(
            ModSubject::parse_record_uri(handle_uri, Some(valid_cid.to_owned()))
                .expect("parse")
                .validate_write_subject()
                .is_err()
        );
        assert!(
            ModSubject::parse_record_uri(valid_uri, Some(valid_cid.to_owned()))
                .expect("parse")
                .validate_write_subject()
                .is_ok()
        );
        assert!(ModSubject::parse_record_uri(space_rec_uri, None)
            .expect("parse")
            .validate_write_subject()
            .is_ok());
    }

    #[test]
    fn from_wire_json_dispatches_strictly_on_type_and_rejects_convo_or_missing_type() {
        use serde_json::json;

        let did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
        let valid_cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let valid_uri = format!("at://{did}/app.bsky.feed.post/3k2yihcrp6f2c");
        let space_uri = format!(
            "at:space/did:plc:d2mkddsbmnrgr3domzg5qexf/app.bsky.feed.post/skey1/{did}/app.bsky.feed.post/3k2yihcrp6f2c"
        );

        assert!(matches!(
            ModSubject::from_wire_json(&json!({
                "$type": "com.atproto.admin.defs#repoRef",
                "did": did,
            })),
            Ok(ModSubject::Account(_))
        ));
        assert!(matches!(
            ModSubject::from_wire_json(&json!({
                "$type": "com.atproto.repo.strongRef",
                "uri": valid_uri,
                "cid": valid_cid,
            })),
            Ok(ModSubject::PublicRecord { .. })
        ));
        assert!(matches!(
            ModSubject::from_wire_json(&json!({
                "$type": "com.atproto.repo.strongRef",
                "uri": space_uri,
            })),
            Ok(ModSubject::SpaceRecord { .. })
        ));
        assert!(matches!(
            ModSubject::from_wire_json(&json!({
                "$type": "chat.bsky.convo.defs#messageRef",
                "did": did,
                "convoId": "c1",
                "messageId": "m1",
            })),
            Ok(ModSubject::ChatMessage { .. })
        ));

        for rejected in [
            json!({ "$type": "chat.bsky.convo.defs#convoRef", "did": did, "convoId": "c1" }),
            json!({ "did": did }),
            json!({ "uri": valid_uri, "cid": valid_cid }),
            json!({ "did": did, "convoId": "c1", "messageId": "m1" }),
            json!({ "$type": "com.example.unknown#ref", "did": did }),
            json!({ "$type": "com.atproto.admin.defs#repoRef", "uri": valid_uri }),
            json!({ "$type": "com.atproto.repo.strongRef", "did": did }),
        ] {
            assert_eq!(
                ModSubject::from_wire_json(&rejected),
                Err(ModError::InvalidRequest("Invalid subject".to_owned())),
                "must fail closed on {rejected}"
            );
        }
    }
}
