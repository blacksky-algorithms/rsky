//! Space and permissioned-record addressing (proposal §Addressing).
//!
//! The 0016 beta writes them with an `at:space/` prefix:
//!
//! ```text
//! Space:  at:space/{spaceDid}/{spaceType}/{skey}
//! Record: at:space/{spaceDid}/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}
//! ```
//!
//! The 2026-10-29 alpha wrote them as `at://` URIs, with a literal `space`
//! marker where a collection NSID would appear in a public at-uri:
//!
//! ```text
//! Space:  at://{spaceDid}/space/{spaceType}/{skey}
//! Record: at://{spaceDid}/space/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}
//! ```
//!
//! Both are accepted. [`SpaceId::uri`] is always the alpha form: it is the key
//! the space is stored under and the form commits and credentials carry, so
//! it does not change with the caller. [`SpaceId::display_uri`] is the form
//! the URI was given in, for answering a caller in the form it used.

use crate::error::{Result, SpaceError};
use rsky_syntax::aturi::SpaceRef;

/// The fixed marker segment identifying an alpha permissioned-space URI.
pub const SPACE_MARKER: &str = "space";

/// The prefix of a beta space URI.
pub const SPACE_URI_PREFIX: &str = "at:space/";

/// Which form a space URI was written in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UriForm {
    /// `at://{spaceDid}/space/{spaceType}/{skey}` (2026-10-29 alpha).
    #[default]
    Alpha,
    /// `at:space/{spaceDid}/{spaceType}/{skey}` (0016 beta).
    Beta,
}

/// A space identity: `(authority, type, skey)`.
///
/// `form` records how the URI it was parsed from was written; two ids name
/// the same space whatever their forms, so equality ignores it.
#[derive(Debug, Clone)]
pub struct SpaceId {
    pub authority: String,
    pub space_type: String,
    pub skey: String,
    pub form: UriForm,
}

impl PartialEq for SpaceId {
    fn eq(&self, other: &Self) -> bool {
        self.authority == other.authority
            && self.space_type == other.space_type
            && self.skey == other.skey
    }
}

impl Eq for SpaceId {}

impl SpaceId {
    pub fn new(
        authority: impl Into<String>,
        space_type: impl Into<String>,
        skey: impl Into<String>,
    ) -> Self {
        Self {
            authority: authority.into(),
            space_type: space_type.into(),
            skey: skey.into(),
            form: UriForm::Alpha,
        }
    }

    /// `at://{authority}/space/{type}/{skey}`, whatever form this id was
    /// parsed from: the space's storage key and the form commits carry.
    pub fn uri(&self) -> String {
        format!(
            "at://{}/{}/{}/{}",
            self.authority, SPACE_MARKER, self.space_type, self.skey
        )
    }

    /// `at:space/{authority}/{type}/{skey}`.
    pub fn space_ref(&self) -> String {
        format!(
            "{SPACE_URI_PREFIX}{}/{}/{}",
            self.authority, self.space_type, self.skey
        )
    }

    /// The URI in the form this id was parsed from.
    pub fn display_uri(&self) -> String {
        match self.form {
            UriForm::Alpha => self.uri(),
            UriForm::Beta => self.space_ref(),
        }
    }

    /// Parse a space URI in either form. Rejects public at-uris (no `space`
    /// marker) and, in both forms, a handle in place of the authority DID, a
    /// type that is not an NSID and an skey that is not a record key.
    pub fn parse(uri: &str) -> Result<Self> {
        let (form, space_ref) =
            in_beta_form(uri).ok_or_else(|| SpaceError::InvalidSpaceUri(uri.to_string()))?;
        let space = SpaceRef::parse(&space_ref)
            .map_err(|_| SpaceError::InvalidSpaceUri(uri.to_string()))?;
        Ok(Self {
            form,
            ..Self::new(space.space_did, space.space_type, space.skey)
        })
    }

    /// Build a permissioned-record URI within this space, in the alpha form.
    pub fn record_uri(&self, author_did: &str, collection: &str, rkey: &str) -> String {
        format!("{}/{}/{}/{}", self.uri(), author_did, collection, rkey)
    }

    /// Build a permissioned-record URI within this space, in the beta form.
    pub fn record_ref(&self, author_did: &str, collection: &str, rkey: &str) -> String {
        format!("{}/{author_did}/{collection}/{rkey}", self.space_ref())
    }

    /// Build a permissioned-record URI in the form this id was parsed from.
    pub fn display_record_uri(&self, author_did: &str, collection: &str, rkey: &str) -> String {
        format!(
            "{}/{}/{}/{}",
            self.display_uri(),
            author_did,
            collection,
            rkey
        )
    }
}

/// The form `uri` is in, and `uri` in the beta's. `None` unless it has the
/// prefix and marker of a permissioned-space URI.
fn in_beta_form(uri: &str) -> Option<(UriForm, String)> {
    if uri.starts_with(SPACE_URI_PREFIX) {
        return Some((UriForm::Beta, uri.to_string()));
    }
    let mut parts = uri.strip_prefix("at://")?.splitn(3, '/');
    let (authority, marker, path) = (parts.next()?, parts.next()?, parts.next()?);
    (marker == SPACE_MARKER).then(|| {
        (
            UriForm::Alpha,
            format!("{SPACE_URI_PREFIX}{authority}/{path}"),
        )
    })
}

/// True if `uri` is a permissioned-space URI, in either form.
pub fn is_space_uri(uri: &str) -> bool {
    if uri.starts_with(SPACE_URI_PREFIX) {
        return SpaceRef::for_uri(uri).is_ok();
    }
    uri.strip_prefix("at://")
        .and_then(|rest| rest.split('/').nth(1))
        .map(|seg| seg == SPACE_MARKER)
        .unwrap_or(false)
}

/// A fully-qualified permissioned record reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordId {
    pub space: SpaceId,
    pub author: String,
    pub collection: String,
    pub rkey: String,
}

impl RecordId {
    pub fn parse(uri: &str) -> Result<Self> {
        let invalid = || SpaceError::InvalidRecordUri(uri.to_string());
        let (form, record_uri) = in_beta_form(uri).ok_or_else(invalid)?;
        let parts: Vec<&str> = record_uri[SPACE_URI_PREFIX.len()..].split('/').collect();
        let [authority, space_type, skey, author, collection, rkey] = parts[..] else {
            return Err(invalid());
        };
        let space = SpaceRef::parse(&format!(
            "{SPACE_URI_PREFIX}{authority}/{space_type}/{skey}"
        ))
        .map_err(|_| invalid())?;
        space
            .record_uri(author, collection, rkey)
            .map_err(|_| invalid())?;
        Ok(Self {
            space: SpaceId {
                form,
                ..SpaceId::new(space.space_did, space.space_type, space.skey)
            },
            author: author.to_string(),
            collection: collection.to_string(),
            rkey: rkey.to_string(),
        })
    }

    /// The record's URI in the alpha form.
    pub fn uri(&self) -> String {
        self.space
            .record_uri(&self.author, &self.collection, &self.rkey)
    }

    /// The record's URI in the beta form.
    pub fn record_ref(&self) -> String {
        self.space
            .record_ref(&self.author, &self.collection, &self.rkey)
    }

    /// The record's URI in the form it was parsed from.
    pub fn display_uri(&self) -> String {
        self.space
            .display_record_uri(&self.author, &self.collection, &self.rkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTH: &str = "did:plc:spaceauthority";
    const AUTHOR: &str = "did:plc:author";

    #[test]
    fn space_uri_roundtrip() {
        let s = SpaceId::new(AUTH, "community.blacksky.feed", "main");
        let uri = s.uri();
        assert_eq!(
            uri,
            format!("at://{AUTH}/space/community.blacksky.feed/main")
        );
        assert_eq!(SpaceId::parse(&uri).unwrap(), s);
        assert!(is_space_uri(&uri));
    }

    #[test]
    fn record_uri_roundtrip() {
        let s = SpaceId::new(AUTH, "community.blacksky.feed", "main");
        let uri = s.record_uri(AUTHOR, "community.blacksky.feed.post", "3kabc");
        let rid = RecordId::parse(&uri).unwrap();
        assert_eq!(rid.author, AUTHOR);
        assert_eq!(rid.collection, "community.blacksky.feed.post");
        assert_eq!(rid.rkey, "3kabc");
        assert_eq!(rid.uri(), uri);
        let beta = format!(
            "at:space/{AUTH}/community.blacksky.feed/main/{AUTHOR}/community.blacksky.feed.post/3kabc"
        );
        assert_eq!(
            s.record_ref(AUTHOR, "community.blacksky.feed.post", "3kabc"),
            beta
        );
        assert_eq!(rid.record_ref(), beta);
    }

    /// The 0016 beta addresses a space as `at:space/{spaceDid}/{spaceType}/{skey}`
    /// (proposal §Addressing). It names the same space as the alpha form.
    #[test]
    fn the_beta_space_uri_names_the_same_space() {
        let beta = format!("at:space/{AUTH}/community.blacksky.feed/main");
        let s = SpaceId::new(AUTH, "community.blacksky.feed", "main");
        assert_eq!(SpaceId::parse(&beta).unwrap(), s);
        assert!(is_space_uri(&beta));
    }

    #[test]
    fn the_beta_record_uri_names_the_same_record() {
        let beta = format!(
            "at:space/{AUTH}/community.blacksky.feed/main/{AUTHOR}/community.blacksky.feed.post/3kabc"
        );
        let rid = RecordId::parse(&beta).unwrap();
        assert_eq!(
            rid.space,
            SpaceId::new(AUTH, "community.blacksky.feed", "main")
        );
        assert_eq!(rid.author, AUTHOR);
        assert_eq!(rid.collection, "community.blacksky.feed.post");
        assert_eq!(rid.rkey, "3kabc");
        // `display_uri` is "the form it was parsed from", so a beta uri must
        // come back as one -- while `uri()` stays the alpha form the rest of
        // the code addresses records by. Nothing checked either direction.
        assert_eq!(rid.display_uri(), beta);
        assert_eq!(
            rid.uri(),
            format!("at://{AUTH}/space/community.blacksky.feed/main/{AUTHOR}/community.blacksky.feed.post/3kabc")
        );
    }

    /// Both DIDs must be DIDs, not handles, and only the space and record
    /// lengths are valid.
    #[test]
    fn a_beta_uri_with_a_handle_or_another_length_is_refused() {
        assert!(SpaceId::parse("at:space/alice.test/community.blacksky.feed/main").is_err());
        assert!(SpaceId::parse(&format!("at:space/{AUTH}/community.blacksky.feed")).is_err());
        assert!(RecordId::parse(&format!(
            "at:space/{AUTH}/community.blacksky.feed/main/alice.test/community.blacksky.feed.post/3kabc"
        ))
        .is_err());
        assert!(RecordId::parse(&format!(
            "at:space/{AUTH}/community.blacksky.feed/main/{AUTHOR}/community.blacksky.feed.post"
        ))
        .is_err());
        // A well-formed one is accepted, so the refusals above are about the
        // shape, not the prefix.
        assert!(SpaceId::parse(&format!("at:space/{AUTH}/community.blacksky.feed/main")).is_ok());
    }

    #[test]
    fn an_alpha_uri_is_held_to_the_same_syntax() {
        for bad in [
            "at://alice.test/space/community.blacksky.feed/main".to_string(),
            format!("at://{AUTH}/space/feed/main"),
            format!("at://{AUTH}/space/community.blacksky.feed/a b"),
            format!("at://{AUTH}/space/community.blacksky.feed"),
        ] {
            assert!(SpaceId::parse(&bad).is_err(), "{bad}");
        }
        let space = format!("at://{AUTH}/space/community.blacksky.feed/main");
        for bad in [
            "alice.test/community.blacksky.feed.post/3kabc".to_string(),
            format!("{AUTHOR}/post/3kabc"),
            format!("{AUTHOR}/community.blacksky.feed.post"),
        ] {
            assert!(RecordId::parse(&format!("{space}/{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_public_aturi() {
        let public = format!("at://{AUTHOR}/app.bsky.feed.post/3kabc");
        assert!(!is_space_uri(&public));
        assert!(SpaceId::parse(&public).is_err());
        assert!(RecordId::parse(&public).is_err());
    }
}
