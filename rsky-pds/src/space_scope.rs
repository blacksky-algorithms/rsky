//! `space:` OAuth scope grammar (permissioned-data proposal §OAuth scopes).
//!
//! ```text
//! space:<spaceType>[?authority=<did>][&skey=<skey>][&collection=<nsid>...]
//!                  [&action=<action>...][&manage=<op>...]
//! ```
//!
//! This module is pure: parsing and matching only. A grant that may write but
//! names no `collection` takes those its space type declares, which
//! [`crate::permission_set`] fills in before the grant is matched. Until then
//! it confers no writes, and neither does one for every space type, which has
//! no declaration to take them from.

use crate::oauth_scope::percent_decoded;
use rsky_syntax::did::ensure_valid_did;
use rsky_syntax::nsid::ensure_valid_nsid;
use rsky_syntax::record_key::is_valid_record_key;
use std::fmt;

pub const SPACE_SCOPE_PREFIX: &str = "space:";

/// Every operation on every space the account can reach.
pub const ALL_SPACES: &str =
    "space:*?authority=*&collection=*&manage=create&manage=update&manage=delete";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceAction {
    ReadSelf,
    Read,
    Create,
    Update,
    Delete,
}

impl SpaceAction {
    fn parse(s: &str) -> Result<Self, ScopeParseError> {
        match s {
            "read_self" => Ok(SpaceAction::ReadSelf),
            "read" => Ok(SpaceAction::Read),
            "create" => Ok(SpaceAction::Create),
            "update" => Ok(SpaceAction::Update),
            "delete" => Ok(SpaceAction::Delete),
            _ => Err(ScopeParseError(format!("invalid action `{s}`"))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            SpaceAction::ReadSelf => "read_self",
            SpaceAction::Read => "read",
            SpaceAction::Create => "create",
            SpaceAction::Update => "update",
            SpaceAction::Delete => "delete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManageOp {
    Create,
    Update,
    Delete,
}

impl ManageOp {
    fn parse(s: &str) -> Result<Self, ScopeParseError> {
        match s {
            "create" => Ok(ManageOp::Create),
            "update" => Ok(ManageOp::Update),
            "delete" => Ok(ManageOp::Delete),
            _ => Err(ScopeParseError(format!("invalid manage op `{s}`"))),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            ManageOp::Create => "create",
            ManageOp::Update => "update",
            ManageOp::Delete => "delete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeParseError(pub String);

impl fmt::Display for ScopeParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid space scope: {}", self.0)
    }
}

impl std::error::Error for ScopeParseError {}

/// A parsed `space:` scope grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceScope {
    /// Space-type NSID or `*`.
    pub space_type: String,
    /// Authority DID, `self`, or `*`. Defaults to `self`.
    pub authority: String,
    /// Space key or `*`. Defaults to `*`.
    pub skey: String,
    /// `None` means the space type declaration's `collections` default.
    pub collections: Option<Vec<String>>,
    /// `None` means the default set: read, create, update, delete.
    pub actions: Option<Vec<SpaceAction>>,
    /// Empty by default: a record-access grant confers no admin capability.
    pub manage: Vec<ManageOp>,
}

impl SpaceScope {
    pub fn parse(scope: &str) -> Result<Self, ScopeParseError> {
        let rest = scope
            .strip_prefix(SPACE_SCOPE_PREFIX)
            .ok_or_else(|| ScopeParseError(format!("missing `{SPACE_SCOPE_PREFIX}` prefix")))?;
        let Some((space_type, query)) = rest.split_once('?') else {
            return Self::from_params(rest, []);
        };
        let params = query
            .split('&')
            .map(|pair| match pair.split_once('=') {
                Some((key, value)) => Ok((key, percent_decoded(value))),
                None => Err(ScopeParseError(format!("malformed parameter `{pair}`"))),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_params(space_type, params.iter().map(|(k, v)| (*k, v.as_str())))
    }

    /// A grant for `space_type` from its other parameters, one pair per value.
    pub fn from_params<'a>(
        space_type: &str,
        params: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, ScopeParseError> {
        if space_type != "*" && ensure_valid_nsid(space_type).is_err() {
            return Err(ScopeParseError(format!(
                "space type `{space_type}` is not an NSID or `*`"
            )));
        }
        let mut authority: Option<String> = None;
        let mut skey: Option<String> = None;
        let mut collections: Vec<String> = Vec::new();
        let mut actions: Vec<SpaceAction> = Vec::new();
        let mut manage: Vec<ManageOp> = Vec::new();
        for (key, value) in params {
            match key {
                "authority" => {
                    if authority.is_some() {
                        return Err(ScopeParseError("duplicate authority".into()));
                    }
                    if value != "self" && value != "*" && ensure_valid_did(value).is_err() {
                        return Err(ScopeParseError(format!(
                            "authority `{value}` is not a DID, `self`, or `*`"
                        )));
                    }
                    authority = Some(value.to_string());
                }
                "skey" => {
                    if skey.is_some() {
                        return Err(ScopeParseError("duplicate skey".into()));
                    }
                    if value != "*" && !is_valid_record_key(value) {
                        return Err(ScopeParseError(format!(
                            "skey `{value}` is not a space key or `*`"
                        )));
                    }
                    skey = Some(value.to_string());
                }
                "collection" => {
                    if value != "*" && ensure_valid_nsid(value).is_err() {
                        return Err(ScopeParseError(format!(
                            "collection `{value}` is not an NSID or `*`"
                        )));
                    }
                    collections.push(value.to_string());
                }
                "action" => actions.push(SpaceAction::parse(value)?),
                "manage" => manage.push(ManageOp::parse(value)?),
                _ => return Err(ScopeParseError(format!("unknown parameter `{key}`"))),
            }
        }
        Ok(SpaceScope {
            space_type: space_type.to_string(),
            authority: authority.unwrap_or_else(|| "self".to_string()),
            skey: skey.unwrap_or_else(|| "*".to_string()),
            collections: if collections.is_empty() {
                None
            } else {
                Some(collections)
            },
            actions: if actions.is_empty() {
                None
            } else {
                Some(actions)
            },
            manage,
        })
    }

    /// Whether this grant's `(authority, spaceType, skey)` selector covers the
    /// requested space. `self` resolves to the granting session's DID.
    pub fn covers_space(
        &self,
        session_did: &str,
        authority: &str,
        space_type: &str,
        skey: &str,
    ) -> bool {
        let authority_ok = match self.authority.as_str() {
            "*" => true,
            "self" => authority == session_did,
            grant => grant == authority,
        };
        authority_ok
            && (self.space_type == "*" || self.space_type == space_type)
            && (self.skey == "*" || self.skey == skey)
    }

    fn has_action(&self, action: SpaceAction) -> bool {
        match &self.actions {
            // omitted action grants read/create/update/delete (read implies read_self)
            None => true,
            Some(actions) => match action {
                SpaceAction::ReadSelf => {
                    actions.contains(&SpaceAction::ReadSelf) || actions.contains(&SpaceAction::Read)
                }
                other => actions.contains(&other),
            },
        }
    }

    /// The writes this grant allows to some collection. One for every space
    /// type allows none unless it names collections: no declaration gives it
    /// any.
    pub fn writes(&self) -> Vec<SpaceAction> {
        if self.collections.is_none() && self.space_type == "*" {
            return Vec::new();
        }
        [
            SpaceAction::Create,
            SpaceAction::Update,
            SpaceAction::Delete,
        ]
        .into_iter()
        .filter(|action| self.has_action(*action))
        .collect()
    }

    /// The space type whose declaration names this grant's collections: that of
    /// a grant which may write and names none itself.
    pub fn undeclared_type(&self) -> Option<&str> {
        (self.collections.is_none() && !self.writes().is_empty())
            .then_some(self.space_type.as_str())
    }

    fn permits_write_collection(&self, collection: &str) -> bool {
        matches!(&self.collections, Some(collections)
            if collections.iter().any(|c| c == "*" || c == collection))
    }

    /// Read of every repo in the space.
    pub fn permits_read(&self) -> bool {
        self.has_action(SpaceAction::Read)
    }

    /// Read of the holder's own repo. Like a whole-space read, it covers every
    /// collection: `collection` narrows writes only.
    pub fn permits_read_self(&self) -> bool {
        self.has_action(SpaceAction::ReadSelf)
    }

    /// A create/update/delete of a specific record, constrained by `collection`.
    pub fn permits_record_write(&self, action: SpaceAction, collection: &str) -> bool {
        matches!(
            action,
            SpaceAction::Create | SpaceAction::Update | SpaceAction::Delete
        ) && self.has_action(action)
            && self.permits_write_collection(collection)
    }

    /// A space-management operation. Ignores `collection`; omitted by default.
    pub fn permits_manage(&self, op: ManageOp) -> bool {
        self.manage.contains(&op)
    }
}

impl fmt::Display for SpaceScope {
    /// The scope string, with parameters at their default left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut params: Vec<String> = Vec::new();
        if self.authority != "self" {
            // A DID may carry a percent sign, which a scope string escapes.
            params.push(format!("authority={}", self.authority.replace('%', "%25")));
        }
        if self.skey != "*" {
            params.push(format!("skey={}", self.skey));
        }
        let collections = self.collections.iter().flatten();
        params.extend(collections.map(|c| format!("collection={c}")));
        let actions = self.actions.iter().flatten();
        params.extend(actions.map(|a| format!("action={}", a.as_str())));
        params.extend(self.manage.iter().map(|m| format!("manage={}", m.as_str())));
        write!(f, "{SPACE_SCOPE_PREFIX}{}", self.space_type)?;
        if params.is_empty() {
            return Ok(());
        }
        write!(f, "?{}", params.join("&"))
    }
}

/// A concrete authorization request evaluated against a set of grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpaceRequest {
    /// Whole-space read (any repo in the space); confers `getDelegationToken`.
    Read,
    /// Read of the requester's own repo.
    ReadSelf,
    /// A record mutation.
    Write {
        action: SpaceAction,
        collection: String,
    },
    /// A space-management operation.
    Manage(ManageOp),
}

impl SpaceRequest {
    /// The narrowest grant that allows this in the space named.
    pub fn scope_needed(&self, space_type: &str, authority: &str, skey: &str) -> SpaceScope {
        let (action, collections, manage) = match self {
            SpaceRequest::Read => (SpaceAction::Read, None, vec![]),
            SpaceRequest::ReadSelf => (SpaceAction::ReadSelf, None, vec![]),
            SpaceRequest::Write { action, collection } => {
                (*action, Some(vec![collection.clone()]), vec![])
            }
            // Naming no action would ask for all of them.
            SpaceRequest::Manage(op) => (SpaceAction::ReadSelf, None, vec![*op]),
        };
        SpaceScope {
            space_type: space_type.to_string(),
            authority: authority.to_string(),
            skey: skey.to_string(),
            collections,
            actions: Some(vec![action]),
            manage,
        }
    }
}

/// Protocol-level default: a session with no `space:` grants at all is denied.
pub fn authorize(
    scopes: &[SpaceScope],
    session_did: &str,
    authority: &str,
    space_type: &str,
    skey: &str,
    request: &SpaceRequest,
) -> bool {
    scopes.iter().any(|scope| {
        scope.covers_space(session_did, authority, space_type, skey)
            && match request {
                SpaceRequest::Read => scope.permits_read(),
                SpaceRequest::ReadSelf => scope.permits_read_self(),
                SpaceRequest::Write { action, collection } => {
                    scope.permits_record_write(*action, collection)
                }
                SpaceRequest::Manage(op) => scope.permits_manage(*op),
            }
    })
}

/// Whether `scopes` cover a `listSpaces` filter (0016 beta, §XRPC API): a
/// `read_self` grant for every space key, whose space type is `*` or the
/// filter's, and whose authority is `*` or the filter's (`self` being the
/// session's DID). An unfiltered listing thus needs `space:*?authority=*`.
pub fn authorize_listing(
    scopes: &[SpaceScope],
    session_did: &str,
    space_type: Option<&str>,
    authority: Option<&str>,
) -> bool {
    scopes.iter().any(|scope| {
        let type_ok = scope.space_type == "*" || Some(scope.space_type.as_str()) == space_type;
        let authority_ok = match scope.authority.as_str() {
            "*" => true,
            "self" => authority == Some(session_did),
            grant => Some(grant) == authority,
        };
        type_ok && authority_ok && scope.skey == "*" && scope.permits_read_self()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_is_covered_by_read_self_matching_its_filter() {
        let grants = |s: &str| vec![scope(s)];
        let named = grants(&format!(
            "space:{FORUM}?authority={OTHER_AUTH}&action=read_self"
        ));
        assert!(authorize_listing(
            &named,
            SELF_DID,
            Some(FORUM),
            Some(OTHER_AUTH)
        ));
        assert!(!authorize_listing(
            &named,
            SELF_DID,
            Some(FORUM),
            Some(SELF_DID)
        ));
        assert!(!authorize_listing(&named, SELF_DID, Some(FORUM), None));
        let own = grants(&format!("space:{FORUM}?action=read_self"));
        assert!(authorize_listing(
            &own,
            SELF_DID,
            Some(FORUM),
            Some(SELF_DID)
        ));
        assert!(!authorize_listing(&own, SELF_DID, None, Some(SELF_DID)));
        // One space key is not every space.
        let one_key = grants(&format!("space:{FORUM}?skey=main&action=read_self"));
        assert!(!authorize_listing(
            &one_key,
            SELF_DID,
            Some(FORUM),
            Some(SELF_DID)
        ));
        let all = grants("space:*?authority=*&action=read_self");
        assert!(authorize_listing(&all, SELF_DID, None, None));
        let write_only = grants(&format!("space:{FORUM}?action=create&collection={THREAD}"));
        assert!(!authorize_listing(
            &write_only,
            SELF_DID,
            Some(FORUM),
            Some(SELF_DID)
        ));
    }

    const SELF_DID: &str = "did:plc:granter";
    const OTHER_AUTH: &str = "did:plc:abc123";
    const FORUM: &str = "com.atmoboards.forum";
    const THREAD: &str = "com.atmoboards.thread";
    const REPLY: &str = "com.atmoboards.reply";

    fn scope(s: &str) -> SpaceScope {
        SpaceScope::parse(s).unwrap()
    }

    fn rejects(s: &str) -> bool {
        SpaceScope::parse(s).is_err()
    }

    fn allowed(s: &str, authority: &str, request: &SpaceRequest) -> bool {
        authorize(&[scope(s)], SELF_DID, authority, FORUM, "default", request)
    }

    fn write(action: SpaceAction, collection: &str) -> SpaceRequest {
        SpaceRequest::Write {
            action,
            collection: collection.to_string(),
        }
    }

    #[test]
    fn parse_defaults() {
        let s = scope("space:com.example.bookmarks");
        assert_eq!(s.space_type, "com.example.bookmarks");
        assert_eq!(s.authority, "self");
        assert_eq!(s.skey, "*");
        assert!(s.collections.is_none());
        assert!(s.actions.is_none());
        assert!(s.manage.is_empty());
    }

    #[test]
    fn parse_full_form() {
        let s = scope(
            "space:com.atmoboards.forum?authority=did:plc:abc123&skey=default\
             &collection=com.atmoboards.thread&action=create&action=update&manage=delete",
        );
        assert_eq!(s.authority, OTHER_AUTH);
        assert_eq!(s.skey, "default");
        assert_eq!(s.collections, Some(vec![THREAD.to_string()]));
        assert_eq!(
            s.actions,
            Some(vec![SpaceAction::Create, SpaceAction::Update])
        );
        assert_eq!(s.manage, vec![ManageOp::Delete]);
    }

    #[test]
    fn parse_rejects_malformed_scopes() {
        for bad in [
            "repo:com.example.thing",                                // wrong prefix
            "space:notannsid",                                       // not an NSID
            "space:com.example.forum?authority=",                    // empty value
            "space:com.example.forum?authority",                     // no '='
            "space:com.example.forum?authority=nota-did",            // bad authority
            "space:com.example.forum?authority=did:plc:",            // not a did
            "space:com.example.forum?skey=a%2Fb",                    // not a space key
            "space:com.example.forum?authority=self&authority=self", // duplicate
            "space:com.example.forum?skey=a&skey=b",                 // duplicate
            "space:com.example.forum?collection=nodots",             // bad collection
            "space:com.example.forum?action=admin",                  // bad action
            "space:com.example.forum?manage=read",                   // bad manage op
            "space:com.example.forum?unknown=1",                     // unknown param
        ] {
            assert!(SpaceScope::parse(bad).is_err(), "{bad} should fail");
        }
        let long_skey = format!("space:com.example.forum?skey={}", "a".repeat(513));
        assert!(SpaceScope::parse(&long_skey).is_err());
        let ok_skey = format!("space:com.example.forum?skey={}", "a".repeat(512));
        assert!(SpaceScope::parse(&ok_skey).is_ok());
    }

    // Spec-invalid NSIDs must fail at the scope parser, not at the route.
    // Cases drawn from the atproto-interop-tests nsid syntax vectors.
    #[test]
    fn parse_enforces_spec_nsid_syntax() {
        let long_label = format!("com.{}.foo", "o".repeat(64));
        let bad = [
            "com.example.foo-bar",
            "com.example.3",
            "a-0.b-1.c-3",
            "com.example-.foo",
            "0two.example.foo",
            "1.0.0.127.record",
            "com.exa\u{1f4a9}ple.thing",
            "com.atproto.feed.p_st",
            "com.atproto.feed.p@st",
            "com.example",
            "one.two.three ",
            long_label.as_str(),
        ];
        for nsid in bad {
            let as_type = format!("space:{nsid}");
            assert!(rejects(&as_type), "{as_type} should fail");
            let as_coll = format!("space:{FORUM}?collection={nsid}");
            assert!(rejects(&as_coll), "{as_coll} should fail");
        }
    }

    // The permission spec allows a bare `*` but no partial wildcard.
    #[test]
    fn parse_rejects_partial_nsid_wildcards() {
        for bad in [
            "com.atmoboards.*",
            "com.atmoboards.for*",
            "*.atmoboards.forum",
        ] {
            let as_type = format!("space:{bad}");
            assert!(rejects(&as_type), "{as_type} should fail");
            let as_coll = format!("space:{FORUM}?collection={bad}");
            assert!(rejects(&as_coll), "{as_coll} should fail");
        }
        assert!(SpaceScope::parse("space:*").is_ok());
        assert!(SpaceScope::parse(&format!("space:{FORUM}?collection=*")).is_ok());
    }

    #[test]
    fn parse_accepts_spec_valid_nsids() {
        for good in [
            "com.example.fooBar",
            "com.example.fooBarV2",
            "a.b.c",
            "a-0.b-1.c",
            "cn.8.lex.stuff",
            "net.users.bob.ping",
        ] {
            let as_type = format!("space:{good}");
            assert!(!rejects(&as_type), "{as_type} should parse");
            let as_coll = format!("space:{FORUM}?collection={good}");
            assert!(!rejects(&as_coll), "{as_coll} should parse");
        }
    }

    // §Examples: `space:com.example.bookmarks`
    /// Each manage op is granted on its own and never stands in for another.
    ///
    /// Three `must` rows the conformance suite catalogues and does not run
    /// against us, which share one semantic: `scope.manage-create-required`
    /// (createSpace without `manage=create`), `scope.manage-update-required`
    /// (updateSpace, putMember, removeMember and removeWriter without
    /// `manage=update`) and `scope.manage-delete-required` (deleteSpace
    /// without `manage=delete`).
    ///
    /// The routes already ask for the right op -- createSpace for Create,
    /// the four membership and policy routes for Update, deleteSpace for
    /// Delete. What nothing said is that holding one does not confer
    /// another. That is the whole value of splitting them: a session granted
    /// `manage=update` to maintain a member list should not be able to
    /// delete the space, and the failure would be silent, since a consent
    /// screen naming only "update" would look exactly the same.
    #[test]
    fn a_manage_op_is_granted_alone_and_covers_no_other() {
        use ManageOp::{Create, Delete, Update};
        let ops = [Create, Update, Delete];
        for granted in ops {
            let name = match granted {
                Create => "create",
                Update => "update",
                Delete => "delete",
            };
            let s = format!("space:com.atmoboards.forum?manage={name}");
            for op in ops {
                let want = op == granted;
                assert_eq!(
                    allowed(&s, SELF_DID, &SpaceRequest::Manage(op)),
                    want,
                    "a grant of manage={name} {} manage={op:?}",
                    if want { "must carry" } else { "must not carry" }
                );
            }
        }

        // Several named together carry exactly those.
        let two = "space:com.atmoboards.forum?manage=create&manage=delete";
        assert!(allowed(two, SELF_DID, &SpaceRequest::Manage(Create)));
        assert!(allowed(two, SELF_DID, &SpaceRequest::Manage(Delete)));
        assert!(
            !allowed(two, SELF_DID, &SpaceRequest::Manage(Update)),
            "naming two ops granted a third"
        );
    }

    /// A grant that names no action carries all four.
    ///
    /// `scope.omitted-action-all`, a `must` the conformance suite catalogues
    /// and does not run against us: "A grant with no action reads, creates,
    /// updates and deletes."
    ///
    /// `actions: None` is documented to mean the default set, and the test
    /// below shows a collection-scoped bare grant creating. Only creating,
    /// though -- a default set that had quietly narrowed to read and create
    /// would pass every test here. The four are asserted together because
    /// the claim is about the set, and a consent screen that said "full
    /// access" while delete had dropped out would be wrong in the direction
    /// users notice last.
    #[test]
    fn a_grant_naming_no_action_carries_all_four() {
        let s = "space:com.atmoboards.forum?collection=com.atmoboards.thread";
        assert_eq!(scope(s).actions, None, "this grant is meant to name none");
        assert!(allowed(s, SELF_DID, &SpaceRequest::Read), "read");
        for action in [
            SpaceAction::Create,
            SpaceAction::Update,
            SpaceAction::Delete,
        ] {
            assert!(
                allowed(s, SELF_DID, &write(action, THREAD)),
                "{action:?} is not in the default action set"
            );
        }

        // And naming one action narrows to it, so the default is a default
        // rather than the only behaviour.
        let only_read = "space:com.atmoboards.forum?collection=com.atmoboards.thread&action=read";
        assert!(allowed(only_read, SELF_DID, &SpaceRequest::Read));
        assert!(!allowed(
            only_read,
            SELF_DID,
            &write(SpaceAction::Delete, THREAD)
        ));
    }

    #[test]
    fn bare_scope_covers_own_spaces_with_full_access() {
        let s = "space:com.atmoboards.forum";
        // authority defaults to self
        assert!(allowed(s, SELF_DID, &SpaceRequest::Read));
        assert!(!allowed(s, OTHER_AUTH, &SpaceRequest::Read));
        // Its collections are those the space type declares, which are filled
        // in before a grant is matched, so one without them confers no writes.
        assert!(!allowed(s, SELF_DID, &write(SpaceAction::Create, THREAD)));
        assert!(!allowed(s, SELF_DID, &write(SpaceAction::Delete, REPLY)));
        // Naming the collection grants the write.
        let s_col = "space:com.atmoboards.forum?collection=com.atmoboards.thread";
        assert!(allowed(
            s_col,
            SELF_DID,
            &write(SpaceAction::Create, THREAD)
        ));
        // no manage capability by default
        assert!(!allowed(
            s,
            SELF_DID,
            &SpaceRequest::Manage(ManageOp::Update)
        ));
    }

    // §Examples: `space:com.atmoboards.forum?authority=*`
    #[test]
    fn wildcard_authority_reaches_shared_spaces() {
        let s = "space:com.atmoboards.forum?authority=*";
        assert!(allowed(s, OTHER_AUTH, &SpaceRequest::Read));
        assert!(allowed(s, SELF_DID, &SpaceRequest::Read));
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
        // a different space type is not covered
        assert!(!authorize(
            &[scope(s)],
            SELF_DID,
            OTHER_AUTH,
            "com.example.other",
            "default",
            &SpaceRequest::Read
        ));
    }

    // §Examples: `space:com.atmoboards.forum?authority=*&action=read`
    #[test]
    fn read_only_grant_denies_writes_and_needs_no_collection() {
        let s = "space:com.atmoboards.forum?authority=*&action=read";
        assert!(allowed(s, OTHER_AUTH, &SpaceRequest::Read));
        assert!(allowed(s, OTHER_AUTH, &SpaceRequest::ReadSelf));
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Delete, THREAD)));
    }

    // §Examples: `space:com.atmoboards.forum?authority=*&action=read_self`
    #[test]
    fn read_self_grant_is_own_repo_only() {
        let s = "space:com.atmoboards.forum?authority=*&action=read_self";
        assert!(!allowed(s, OTHER_AUTH, &SpaceRequest::Read));
        assert!(allowed(s, OTHER_AUTH, &SpaceRequest::ReadSelf));
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
    }

    // §Matching: `read_self` "similarly ignores `collection`"
    #[test]
    fn a_collection_narrows_writes_and_no_reads() {
        let s = "space:com.atmoboards.forum?authority=*&action=read_self&action=create\
                 &collection=com.atmoboards.thread";
        assert!(allowed(s, OTHER_AUTH, &SpaceRequest::ReadSelf));
        assert!(allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Create, REPLY)));
    }

    // §Examples: `space:com.atmoboards.forum?authority=*&collection=*`
    #[test]
    fn wildcard_collection_widens_writes() {
        let s = "space:com.atmoboards.forum?authority=*&collection=*";
        assert!(allowed(s, OTHER_AUTH, &SpaceRequest::Read));
        assert!(allowed(
            s,
            OTHER_AUTH,
            &write(SpaceAction::Create, "com.arbitrary.other.type")
        ));
    }

    // §Examples: authority+skey+collection+action pinned grant
    #[test]
    fn pinned_grant_matches_exactly() {
        let s = "space:com.atmoboards.forum?authority=did:plc:abc123&skey=default\
                 &collection=com.atmoboards.thread&action=create&action=update";
        assert!(allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
        assert!(allowed(s, OTHER_AUTH, &write(SpaceAction::Update, THREAD)));
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Delete, THREAD)));
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Create, REPLY)));
        // read was not granted
        assert!(!allowed(s, OTHER_AUTH, &SpaceRequest::Read));
        // wrong skey
        assert!(!authorize(
            &[scope(s)],
            SELF_DID,
            OTHER_AUTH,
            FORUM,
            "other-skey",
            &write(SpaceAction::Create, THREAD)
        ));
        // wrong authority
        assert!(!authorize(
            &[scope(s)],
            SELF_DID,
            "did:plc:someoneelse",
            FORUM,
            "default",
            &write(SpaceAction::Create, THREAD)
        ));
    }

    // §Examples: admin grants
    #[test]
    fn manage_grants() {
        // read_self + manage, no record writes
        let s =
            "space:com.atmoboards.forum?authority=*&action=read_self&manage=update&manage=delete";
        assert!(allowed(
            s,
            OTHER_AUTH,
            &SpaceRequest::Manage(ManageOp::Update)
        ));
        assert!(allowed(
            s,
            OTHER_AUTH,
            &SpaceRequest::Manage(ManageOp::Delete)
        ));
        assert!(!allowed(
            s,
            OTHER_AUTH,
            &SpaceRequest::Manage(ManageOp::Create)
        ));
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
        assert!(!allowed(s, OTHER_AUTH, &SpaceRequest::Read));

        // manage alongside record access
        let s = "space:com.atmoboards.forum?authority=*&collection=com.atmoboards.thread&manage=update&manage=delete";
        assert!(allowed(
            s,
            OTHER_AUTH,
            &SpaceRequest::Manage(ManageOp::Update)
        ));
        assert!(allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
        assert!(allowed(s, OTHER_AUTH, &SpaceRequest::Read));

        // manage=create is typically granted with skey=*
        let s = "space:com.atmoboards.forum?manage=create";
        assert!(allowed(
            s,
            SELF_DID,
            &SpaceRequest::Manage(ManageOp::Create)
        ));
    }

    // §Examples: `space:*?authority=did:plc:abc123`
    #[test]
    fn wildcard_space_type_reads_but_confers_no_default_writes() {
        let s = "space:*?authority=did:plc:abc123";
        assert!(allowed(s, OTHER_AUTH, &SpaceRequest::Read));
        assert!(authorize(
            &[scope(s)],
            SELF_DID,
            OTHER_AUTH,
            "com.any.type",
            "any",
            &SpaceRequest::Read
        ));
        // no declaration to draw a collection default from: no write targets
        assert!(!allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
        // unless a collection is provided explicitly
        let s = "space:*?authority=did:plc:abc123&collection=*";
        assert!(allowed(s, OTHER_AUTH, &write(SpaceAction::Create, THREAD)));
    }

    #[test]
    fn empty_scope_set_denies() {
        assert!(!authorize(
            &[],
            SELF_DID,
            SELF_DID,
            FORUM,
            "default",
            &SpaceRequest::Read
        ));
    }

    #[test]
    fn any_grant_in_the_set_suffices() {
        let scopes = vec![
            scope("space:com.other.thing"),
            scope("space:com.atmoboards.forum?authority=*&action=read"),
        ];
        assert!(authorize(
            &scopes,
            SELF_DID,
            OTHER_AUTH,
            FORUM,
            "default",
            &SpaceRequest::Read
        ));
        assert!(!authorize(
            &scopes,
            SELF_DID,
            OTHER_AUTH,
            FORUM,
            "default",
            &write(SpaceAction::Create, THREAD)
        ));
    }

    #[test]
    fn write_actions_reject_read_verbs_and_read_self_denial() {
        let s = scope("space:com.atmoboards.forum?authority=*&action=create");
        // a write-only grant does not satisfy read_self
        assert!(!s.permits_read_self());
        // read verbs are never record writes
        assert!(!s.permits_record_write(SpaceAction::Read, THREAD));
        assert!(!s.permits_record_write(SpaceAction::ReadSelf, THREAD));
    }

    #[test]
    fn a_grant_is_written_as_it_is_read() {
        for written in [
            "space:com.atmoboards.forum",
            "space:*?authority=*",
            ALL_SPACES,
            "space:com.atmoboards.forum?authority=did:web:localhost%253A8080&skey=a:b\
             &collection=*&action=read_self&action=read&action=create&action=update\
             &action=delete&manage=create&manage=update&manage=delete",
        ] {
            assert_eq!(scope(written).to_string(), written);
        }
        let escaped = scope("space:com.atmoboards.forum?authority=did%3Aplc%3Aabc123&skey=a%3Ab");
        assert_eq!(escaped.authority, OTHER_AUTH);
        assert_eq!(escaped.skey, "a:b");
        let port = scope("space:com.atmoboards.forum?authority=did:web:localhost%253A8080");
        assert_eq!(port.authority, "did:web:localhost%3A8080");
    }

    /// Only a grant that may write and names no collections takes them from
    /// the declaration of its space type.
    #[test]
    fn a_grant_takes_its_collections_from_its_space_type_when_it_names_none() {
        for (grant, undeclared) in [
            ("space:com.atmoboards.forum", Some(FORUM)),
            ("space:com.atmoboards.forum?action=delete", Some(FORUM)),
            ("space:com.atmoboards.forum?action=read", None),
            ("space:com.atmoboards.forum?action=read_self", None),
            ("space:com.atmoboards.forum?collection=*", None),
            ("space:*?authority=*", None),
        ] {
            assert_eq!(scope(grant).undeclared_type(), undeclared, "{grant}");
        }
    }

    /// As the reference's `scopeNeededFor` writes them.
    #[test]
    fn a_request_names_the_narrowest_scope_that_allows_it() {
        let manage = SpaceRequest::Manage(ManageOp::Delete);
        for (request, params) in [
            (SpaceRequest::Read, "&action=read"),
            (SpaceRequest::ReadSelf, "&action=read_self"),
            (
                write(SpaceAction::Update, THREAD),
                "&collection=com.atmoboards.thread&action=update",
            ),
            (manage, "&action=read_self&manage=delete"),
        ] {
            let needed = request
                .scope_needed(FORUM, OTHER_AUTH, "default")
                .to_string();
            let space = format!("space:{FORUM}?authority={OTHER_AUTH}&skey=default");
            assert_eq!(needed, format!("{space}{params}"));
            assert!(allowed(&needed, OTHER_AUTH, &request));
        }
    }

    #[test]
    fn parse_error_displays() {
        let err = SpaceScope::parse("nope").unwrap_err();
        assert!(err.to_string().contains("invalid space scope"));
    }
}
