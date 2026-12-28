//! The `space:` OAuth scope, read from the grant an account actually gave.
//!
//! ```text
//! atproto
//! space:community.blacksky.status?authority=*&action=read_self&action=delete
//!      &collection=community.blacksky.status.text
//!      &collection=community.blacksky.purge.record
//! ```
//!
//! This module reads such a string and answers two questions. **May the service
//! accept this enrolment at all?** And **how does it enumerate the account's
//! spaces under it?**
//!
//! # Why the granted scope, and not the one that was asked for
//!
//! What the service requested is not what it holds. A consent screen may narrow
//! a grant, and the authorization server resolves `self` and materializes a
//! space type's default collections at the moment a token is issued. The scope
//! that comes back with the token is therefore the only authority on what the
//! service may do, and it is what this module is given.
//!
//! # Why enumeration is not simply "list everything"
//!
//! `com.atproto.space.listSpaces` takes optional `spaceType` and `spaceDid`
//! filters, and the grant must cover the filter that is used. A grant naming
//! one space type does not authorize an unfiltered listing — the check wants
//! the grant's space type to be `*` or the filter's, its authority to be `*` or
//! the filter's, and its `skey` to be `*`. So a service holding a narrow grant
//! must ask a narrow question, and this is the service's **first** call, which
//! makes it the first thing a misconfigured enrolment gets wrong.
//!
//! There is also a grant that needs no listing at all: one pinning authority,
//! space type and skey names exactly one space, so the service builds the
//! reference itself. That is the narrowest grant the protocol can express, and
//! refusing it for being un-enumerable would mean refusing the safest enrolment
//! there is.
//!
//! # Why anything is refused
//!
//! The grant is already more powerful than the job — there is no way to say
//! *delete only what a purge record says is due* — so the little narrowing that
//! is available is worth insisting on. Three refusals matter more than they
//! look:
//!
//! - **`read`.** It grants every repo in the space, including the repos of
//!   people who never enrolled this service, and with it the delegation token
//!   that mints exactly that access. It buys no capability the service needs.
//! - **A grant naming no `action` at all.** This fails *open*, not closed: the
//!   default action set is read, create, update and delete, so the careless
//!   grant is the dangerous one.
//! - **A grant that does not cover `community.blacksky.purge.record`.**
//!   Everything appears to work until the service tries to delete the
//!   instruction it has just acted on, and then every later pass re-deletes an
//!   already-absent subject and fails again on the second write.

use crate::error::ReaperError;
use crate::purge_record::NSID as PURGE_COLLECTION;
use rsky_syntax::did::ensure_valid_did;
use rsky_syntax::nsid::ensure_valid_nsid;
use rsky_syntax::record_key::is_valid_record_key;

/// The scope every atproto OAuth session must carry: "No access to any
/// atproto-specific PDS resources will be granted without this scope included."
pub const ATPROTO_SCOPE: &str = "atproto";

const SPACE_PREFIX: &str = "space:";

/// The actions a `space:` grant can confer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action {
    ReadSelf,
    Read,
    Create,
    Update,
    Delete,
}

impl Action {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "read_self" => Some(Action::ReadSelf),
            "read" => Some(Action::Read),
            "create" => Some(Action::Create),
            "update" => Some(Action::Update),
            "delete" => Some(Action::Delete),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Action::ReadSelf => "read_self",
            Action::Read => "read",
            Action::Create => "create",
            Action::Update => "update",
            Action::Delete => "delete",
        }
    }
}

/// One `space:` grant, exactly as it was granted.
///
/// `collections` and `actions` are `Option` because their absence is not the
/// same as their being empty: an absent `collection` means "whatever this space
/// type declares", and an absent `action` means the default set. Both are
/// resolved by the authorization server before a token is issued, so a grant
/// that still has them absent here is one the service cannot interpret, and
/// [`Grant::accept`] says so rather than guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// A space-type NSID, or `*`.
    pub space_type: String,
    /// An authority DID, `self`, or `*`.
    pub authority: String,
    /// A space key, or `*`.
    pub skey: String,
    pub collections: Option<Vec<String>>,
    pub actions: Option<Vec<Action>>,
    pub manage: Vec<String>,
}

/// Where one grant's spaces come from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SpaceSource {
    /// Call `com.atproto.space.listSpaces` with these filters. `None` on an
    /// axis means that axis is not filtered, which only a grant wild on it
    /// authorizes.
    List {
        space_type: Option<String>,
        authority: Option<String>,
    },
    /// The grant names exactly one space. Build the reference from these parts
    /// and never call `listSpaces`.
    ///
    /// `authority` is always a concrete DID here: `self` has been resolved to
    /// the enrollee's own. A reference built from the literal string `self`
    /// would fail every call with `SpaceNotFound`, on the one path that has no
    /// listing to fall back to.
    Pinned {
        authority: String,
        space_type: String,
        skey: String,
    },
}

/// An accepted enrolment: the grants, and how to enumerate under them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolment {
    pub grants: Vec<Grant>,
    /// Deduplicated and ordered, so two grants that imply the same listing cost
    /// one call rather than two.
    pub sources: Vec<SpaceSource>,
}

/// Why an enrolment is not accepted.
///
/// Every one is permanent: no retry changes a grant, and only re-authorization
/// with a different one does. They are reported to the operator as a
/// misconfigured enrolment, because the account that granted it will never find
/// out on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The session does not carry the `atproto` scope.
    NoAtprotoScope,
    /// There is no `space:` grant to act under.
    NoSpaceGrant,
    /// A `space:` token could not be parsed.
    Malformed { scope: String, detail: String },
    /// The grant confers `read`: every repo in the space, and the delegation
    /// token that mints a credential for it.
    GrantsRead(String),
    /// The grant names no `action`, which confers read, create, update and
    /// delete rather than nothing.
    NoAction(String),
    /// The grant confers a write the service never performs.
    GrantsWrite { scope: String, action: Action },
    /// The grant carries `manage`, which is authority over the space itself
    /// rather than over the records in it.
    GrantsManage { scope: String, ops: Vec<String> },
    /// The grant does not confer `read_self`, so the service cannot read the
    /// account's own repo.
    NoReadSelf(String),
    /// The grant does not confer `delete`, so the service cannot do its job.
    NoDelete(String),
    /// The grant names no collection, and so permits no write at all.
    NoCollections(String),
    /// The grant's collections do not cover the purge collection, so the
    /// service could delete subjects and never their instructions.
    NoPurgeCollection(String),
    /// The grant pins a space key without pinning the authority and space type,
    /// so it can neither authorize a listing nor name one space.
    UnusableSkey(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NoAtprotoScope => write!(
                f,
                "the session does not carry the `{ATPROTO_SCOPE}` scope, without which no \
                 atproto-specific resource is granted at all"
            ),
            Refusal::NoSpaceGrant => {
                write!(
                    f,
                    "the session carries no `{SPACE_PREFIX}` grant to act under"
                )
            }
            Refusal::Malformed { scope, detail } => {
                write!(f, "`{scope}` is not a space grant: {detail}")
            }
            Refusal::GrantsRead(scope) => write!(
                f,
                "`{scope}` confers `read`, which reaches every repo in the space and the \
                 delegation token that mints a credential for it; a purge service needs \
                 `read_self` and must not hold `read`"
            ),
            Refusal::NoAction(scope) => write!(
                f,
                "`{scope}` names no action, which confers read, create, update and delete \
                 rather than nothing; name `read_self` and `delete` explicitly"
            ),
            Refusal::GrantsWrite { scope, action } => write!(
                f,
                "`{scope}` confers `{}`, which this service never performs",
                action.as_str()
            ),
            Refusal::GrantsManage { scope, ops } => write!(
                f,
                "`{scope}` carries `manage={}`, which is authority over the space itself and \
                 not over the records in it: `manage=delete` would let its holder delete the \
                 space. A purge service deletes records and manages nothing",
                ops.join("`, `manage=")
            ),
            Refusal::NoReadSelf(scope) => write!(
                f,
                "`{scope}` does not confer `read_self`, so the account's own repo cannot be read"
            ),
            Refusal::NoDelete(scope) => {
                write!(
                    f,
                    "`{scope}` does not confer `delete`, which is the whole job"
                )
            }
            Refusal::NoCollections(scope) => write!(
                f,
                "`{scope}` names no collection, and a grant with no write target permits no \
                 write at all"
            ),
            Refusal::NoPurgeCollection(scope) => write!(
                f,
                "`{scope}` does not cover `{PURGE_COLLECTION}`, so a subject could be deleted \
                 and the instruction naming it could not"
            ),
            Refusal::UnusableSkey(scope) => write!(
                f,
                "`{scope}` pins a space key without pinning both the authority and the space \
                 type: it authorizes no listing, because a listing's grant must cover every \
                 key, and it names no single space either"
            ),
        }
    }
}

impl From<Refusal> for ReaperError {
    fn from(refusal: Refusal) -> Self {
        ReaperError::Enrolment(refusal.to_string())
    }
}

/// Decode `%XX` escapes. A DID may carry a percent sign, which a scope string
/// escapes as `%25`; anything that is not a complete escape is left alone,
/// since a bare `%` is not an error in a value this module only compares.
fn percent_decoded(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = (bytes[i] == b'%' && i + 2 < bytes.len())
            .then(|| std::str::from_utf8(&bytes[i + 1..i + 3]).ok())
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match decoded {
            Some(byte) => {
                out.push(byte as char);
                i += 3;
            }
            None => {
                out.push(bytes[i] as char);
                i += 1;
            }
        }
    }
    out
}

impl Grant {
    /// Parse one `space:` token.
    pub fn parse(scope: &str) -> std::result::Result<Self, Refusal> {
        let malformed = |detail: &str| Refusal::Malformed {
            scope: scope.to_string(),
            detail: detail.to_string(),
        };
        let rest = scope
            .strip_prefix(SPACE_PREFIX)
            .ok_or_else(|| malformed("missing the `space:` prefix"))?;
        let (space_type, query) = match rest.split_once('?') {
            Some((space_type, query)) => (space_type, Some(query)),
            None => (rest, None),
        };
        if space_type != "*" && ensure_valid_nsid(space_type).is_err() {
            return Err(malformed(&format!(
                "space type `{space_type}` is not an NSID or `*`"
            )));
        }

        let mut authority: Option<String> = None;
        let mut skey: Option<String> = None;
        let mut collections: Vec<String> = Vec::new();
        let mut actions: Vec<Action> = Vec::new();
        let mut manage: Vec<String> = Vec::new();

        for pair in query.into_iter().flat_map(|query| query.split('&')) {
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| malformed(&format!("malformed parameter `{pair}`")))?;
            let value = percent_decoded(value);
            match key {
                "authority" => {
                    if authority.is_some() {
                        return Err(malformed("duplicate authority"));
                    }
                    if value != "self" && value != "*" && ensure_valid_did(value.as_str()).is_err()
                    {
                        return Err(malformed(&format!(
                            "authority `{value}` is not a DID, `self`, or `*`"
                        )));
                    }
                    authority = Some(value);
                }
                "skey" => {
                    if skey.is_some() {
                        return Err(malformed("duplicate skey"));
                    }
                    if value != "*" && !is_valid_record_key(value.as_str()) {
                        return Err(malformed(&format!(
                            "skey `{value}` is not a space key or `*`"
                        )));
                    }
                    skey = Some(value);
                }
                "collection" => {
                    if value != "*" && ensure_valid_nsid(value.as_str()).is_err() {
                        return Err(malformed(&format!(
                            "collection `{value}` is not an NSID or `*`"
                        )));
                    }
                    collections.push(value);
                }
                "action" => {
                    let action = Action::parse(&value)
                        .ok_or_else(|| malformed(&format!("invalid action `{value}`")))?;
                    actions.push(action);
                }
                "manage" => manage.push(value),
                other => return Err(malformed(&format!("unknown parameter `{other}`"))),
            }
        }

        Ok(Grant {
            space_type: space_type.to_string(),
            authority: authority.unwrap_or_else(|| "self".to_string()),
            skey: skey.unwrap_or_else(|| "*".to_string()),
            collections: (!collections.is_empty()).then_some(collections),
            actions: (!actions.is_empty()).then_some(actions),
            manage,
        })
    }

    fn has(&self, action: Action) -> bool {
        self.actions
            .as_ref()
            .is_some_and(|actions| actions.contains(&action))
    }

    /// Whether this grant covers writes to `collection`.
    pub fn covers_collection(&self, collection: &str) -> bool {
        self.collections.as_ref().is_some_and(|collections| {
            collections
                .iter()
                .any(|granted| granted == "*" || granted == collection)
        })
    }

    /// Check the grant and say where its spaces come from.
    ///
    /// `enrollee` is the DID the session authenticates as, which is what `self`
    /// resolves to.
    pub fn accept(&self, enrollee: &str) -> std::result::Result<SpaceSource, Refusal> {
        let scope = self.to_string();
        // First, because it is the most dangerous thing a grant can carry and
        // because an operator reading one refusal should read this one.
        // `manage` is a separate parameter from `action` and disjoint from it:
        // it confers create, update and delete over the *space*, so
        // `manage=delete` lets its holder delete the space and everything
        // every member ever wrote into it. The service manages nothing.
        if !self.manage.is_empty() {
            return Err(Refusal::GrantsManage {
                scope,
                ops: self.manage.clone(),
            });
        }
        let Some(actions) = &self.actions else {
            return Err(Refusal::NoAction(scope));
        };
        if actions.contains(&Action::Read) {
            return Err(Refusal::GrantsRead(scope));
        }
        for action in [Action::Create, Action::Update] {
            if actions.contains(&action) {
                return Err(Refusal::GrantsWrite { scope, action });
            }
        }
        if !self.has(Action::ReadSelf) {
            return Err(Refusal::NoReadSelf(scope));
        }
        if !self.has(Action::Delete) {
            return Err(Refusal::NoDelete(scope));
        }
        if self.collections.is_none() {
            return Err(Refusal::NoCollections(scope));
        }
        if !self.covers_collection(PURGE_COLLECTION) {
            return Err(Refusal::NoPurgeCollection(scope));
        }

        let authority = match self.authority.as_str() {
            "self" => Some(enrollee.to_string()),
            "*" => None,
            did => Some(did.to_string()),
        };
        if self.skey != "*" {
            // A listing's grant must cover every space key and `listSpaces` has
            // no `skey` parameter, so there is no narrower call to make. The
            // grant is usable only if it names one space outright.
            return match (authority, self.space_type.as_str()) {
                (Some(authority), space_type) if space_type != "*" => Ok(SpaceSource::Pinned {
                    authority,
                    space_type: space_type.to_string(),
                    skey: self.skey.clone(),
                }),
                _ => Err(Refusal::UnusableSkey(scope)),
            };
        }
        Ok(SpaceSource::List {
            space_type: (self.space_type != "*").then(|| self.space_type.clone()),
            authority,
        })
    }
}

impl std::fmt::Display for Grant {
    /// The grant as a scope string, with parameters left at their default
    /// omitted — the form it would have been written in.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{SPACE_PREFIX}{}", self.space_type)?;
        let mut params: Vec<String> = Vec::new();
        if self.authority != "self" {
            params.push(format!("authority={}", self.authority.replace('%', "%25")));
        }
        if self.skey != "*" {
            params.push(format!("skey={}", self.skey));
        }
        params.extend(
            self.collections
                .iter()
                .flatten()
                .map(|collection| format!("collection={collection}")),
        );
        params.extend(
            self.actions
                .iter()
                .flatten()
                .map(|action| format!("action={}", action.as_str())),
        );
        params.extend(self.manage.iter().map(|op| format!("manage={op}")));
        if params.is_empty() {
            return Ok(());
        }
        write!(f, "?{}", params.join("&"))
    }
}

/// Read a granted scope string and accept or refuse the enrolment.
///
/// Every `space:` grant must be acceptable, not merely one of them. A session
/// that carried one good grant and one conferring `read` would still hold
/// `read`, and the honest thing is to refuse the enrolment rather than to use
/// the half of it that is narrow.
pub fn accept(scope: &str, enrollee: &str) -> std::result::Result<Enrolment, Refusal> {
    let tokens: Vec<&str> = scope.split_whitespace().collect();
    if !tokens.contains(&ATPROTO_SCOPE) {
        return Err(Refusal::NoAtprotoScope);
    }
    let mut grants = Vec::new();
    let mut sources: Vec<SpaceSource> = Vec::new();
    for token in tokens {
        if !token.starts_with(SPACE_PREFIX) {
            continue;
        }
        let grant = Grant::parse(token)?;
        let source = grant.accept(enrollee)?;
        if !sources.contains(&source) {
            sources.push(source);
        }
        grants.push(grant);
    }
    if grants.is_empty() {
        return Err(Refusal::NoSpaceGrant);
    }
    // An unfiltered listing returns everything every other listing would, so
    // when one is authorized the filtered ones are round trips for nothing.
    let unfiltered = SpaceSource::List {
        space_type: None,
        authority: None,
    };
    if sources.contains(&unfiltered) {
        sources
            .retain(|source| *source == unfiltered || matches!(source, SpaceSource::Pinned { .. }));
    }
    sources.sort();
    Ok(Enrolment { grants, sources })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "did:plc:scewmn2pl3oz36mxme2b6czz";
    const BOB: &str = "did:plc:24kqkpfy6z7avtgu3qg57vvl";
    const STATUS: &str = "community.blacksky.status";
    const TEXT: &str = "community.blacksky.status.text";

    /// The narrow form BOSS-2 recommends, as Appendix A.1 writes it.
    fn narrow() -> String {
        format!(
            "atproto space:{STATUS}?authority=*&action=read_self&action=delete\
             &collection={TEXT}&collection={PURGE_COLLECTION}"
        )
    }

    fn wide() -> String {
        "atproto space:*?authority=*&action=read_self&action=delete&collection=*".to_string()
    }

    #[test]
    fn the_narrow_grant_lists_by_space_type() {
        let enrolment = accept(&narrow(), ALICE).expect("should accept");
        assert_eq!(
            enrolment.sources,
            vec![SpaceSource::List {
                space_type: Some(STATUS.to_string()),
                authority: None,
            }]
        );
        assert_eq!(enrolment.grants.len(), 1);
    }

    #[test]
    fn the_wide_grant_lists_without_a_filter() {
        let enrolment = accept(&wide(), ALICE).expect("should accept");
        assert_eq!(
            enrolment.sources,
            vec![SpaceSource::List {
                space_type: None,
                authority: None,
            }]
        );
    }

    /// `authority` defaults to `self`, which reaches only spaces the account is
    /// the authority of — so a grant that omits it silently misses the
    /// account's records in anybody else's space.
    #[test]
    fn an_omitted_authority_narrows_the_listing_to_the_enrollees_own_spaces() {
        let scope = format!(
            "atproto space:{STATUS}?action=read_self&action=delete&collection={PURGE_COLLECTION}"
        );
        let enrolment = accept(&scope, ALICE).expect("should accept");
        assert_eq!(
            enrolment.sources,
            vec![SpaceSource::List {
                space_type: Some(STATUS.to_string()),
                authority: Some(ALICE.to_string()),
            }]
        );
    }

    #[test]
    fn a_named_authority_lists_by_that_did() {
        let scope = format!(
            "atproto space:{STATUS}?authority={BOB}&action=read_self&action=delete\
             &collection={PURGE_COLLECTION}"
        );
        let enrolment = accept(&scope, ALICE).expect("should accept");
        assert_eq!(
            enrolment.sources,
            vec![SpaceSource::List {
                space_type: Some(STATUS.to_string()),
                authority: Some(BOB.to_string()),
            }]
        );
    }

    /// The narrowest grant the protocol can express. It cannot authorize a
    /// listing, and does not need one.
    #[test]
    fn a_fully_pinned_grant_names_one_space_and_skips_the_listing() {
        let scope = format!(
            "atproto space:{STATUS}?authority={BOB}&skey=close-friends\
             &action=read_self&action=delete&collection={PURGE_COLLECTION}"
        );
        let enrolment = accept(&scope, ALICE).expect("should accept");
        assert_eq!(
            enrolment.sources,
            vec![SpaceSource::Pinned {
                authority: BOB.to_string(),
                space_type: STATUS.to_string(),
                skey: "close-friends".to_string(),
            }]
        );
    }

    /// `self` is concrete, and must be resolved before the reference is built.
    /// A reference carrying the literal string `self` would fail every call
    /// with `SpaceNotFound`, on the one path with no listing to fall back to.
    #[test]
    fn a_pinned_grant_resolves_self_to_the_enrollees_did() {
        let scope = format!(
            "atproto space:{STATUS}?authority=self&skey=close-friends\
             &action=read_self&action=delete&collection={PURGE_COLLECTION}"
        );
        let enrolment = accept(&scope, ALICE).expect("should accept");
        assert_eq!(
            enrolment.sources,
            vec![SpaceSource::Pinned {
                authority: ALICE.to_string(),
                space_type: STATUS.to_string(),
                skey: "close-friends".to_string(),
            }]
        );
        assert!(
            !format!("{:?}", enrolment.sources).contains("\"self\""),
            "the literal `self` must not reach a space reference"
        );
    }

    #[test]
    fn a_pinned_skey_without_a_pinned_authority_is_refused() {
        let scope = format!(
            "atproto space:{STATUS}?authority=*&skey=close-friends\
             &action=read_self&action=delete&collection={PURGE_COLLECTION}"
        );
        assert!(matches!(
            accept(&scope, ALICE),
            Err(Refusal::UnusableSkey(_))
        ));
    }

    #[test]
    fn a_pinned_skey_without_a_pinned_space_type_is_refused() {
        let scope = format!(
            "atproto space:*?authority={BOB}&skey=close-friends\
             &action=read_self&action=delete&collection={PURGE_COLLECTION}"
        );
        assert!(matches!(
            accept(&scope, ALICE),
            Err(Refusal::UnusableSkey(_))
        ));
    }

    /// The dangerous grant is the one you get by not typing anything: an
    /// omitted `action` confers read, create, update and delete.
    #[test]
    fn a_grant_naming_no_action_is_refused() {
        let scope = format!("atproto space:{STATUS}?authority=*&collection={PURGE_COLLECTION}");
        assert!(matches!(accept(&scope, ALICE), Err(Refusal::NoAction(_))));
    }

    /// `manage` is a separate parameter from `action`, disjoint from it, and
    /// carries create, update and delete over the **space itself**. A grant
    /// with `manage=delete` lets its holder delete the space — orders of
    /// magnitude beyond purging a record, and the one thing §16.2 says nobody
    /// should be able to do casually. A purge service needs none of it.
    #[test]
    fn a_grant_carrying_manage_is_refused() {
        for op in ["create", "update", "delete"] {
            let scope = format!(
                "atproto space:{STATUS}?authority=*&action=read_self&action=delete\
                 &collection={PURGE_COLLECTION}&manage={op}"
            );
            assert!(
                matches!(accept(&scope, ALICE), Err(Refusal::GrantsManage { .. })),
                "manage={op} should be refused"
            );
        }
    }

    /// Refused for carrying `manage`, not for anything else it happens to get
    /// wrong: the dangerous parameter is the one the operator is told about.
    #[test]
    fn manage_is_refused_before_anything_else_about_the_grant() {
        let scope = format!("atproto space:{STATUS}?manage=delete");
        assert!(matches!(
            accept(&scope, ALICE),
            Err(Refusal::GrantsManage { .. })
        ));
    }

    #[test]
    fn a_grant_conferring_read_is_refused() {
        let scope = format!(
            "atproto space:{STATUS}?authority=*&action=read&action=delete\
             &collection={PURGE_COLLECTION}"
        );
        assert!(matches!(accept(&scope, ALICE), Err(Refusal::GrantsRead(_))));
    }

    #[test]
    fn a_grant_conferring_create_or_update_is_refused() {
        for action in ["create", "update"] {
            let scope = format!(
                "atproto space:{STATUS}?authority=*&action=read_self&action=delete\
                 &action={action}&collection={PURGE_COLLECTION}"
            );
            assert!(
                matches!(accept(&scope, ALICE), Err(Refusal::GrantsWrite { .. })),
                "{action} should be refused"
            );
        }
    }

    #[test]
    fn a_grant_without_read_self_or_without_delete_is_refused() {
        let only = |action: &str| {
            format!(
                "atproto space:{STATUS}?authority=*&action={action}&collection={PURGE_COLLECTION}"
            )
        };
        assert!(matches!(
            accept(&only("delete"), ALICE),
            Err(Refusal::NoReadSelf(_))
        ));
        assert!(matches!(
            accept(&only("read_self"), ALICE),
            Err(Refusal::NoDelete(_))
        ));
    }

    /// Appendix A.6's first trap: everything works until the service tries to
    /// delete the instruction it has just acted on.
    #[test]
    fn a_grant_omitting_the_purge_collection_is_refused() {
        let scope = format!(
            "atproto space:{STATUS}?authority=*&action=read_self&action=delete&collection={TEXT}"
        );
        assert!(matches!(
            accept(&scope, ALICE),
            Err(Refusal::NoPurgeCollection(_))
        ));
    }

    #[test]
    fn a_grant_naming_no_collection_is_refused() {
        let scope = format!("atproto space:{STATUS}?authority=*&action=read_self&action=delete");
        assert!(matches!(
            accept(&scope, ALICE),
            Err(Refusal::NoCollections(_))
        ));
    }

    #[test]
    fn a_wildcard_collection_covers_the_purge_collection() {
        let grant = Grant::parse(&format!("space:{STATUS}?collection=*")).expect("should parse");
        assert!(grant.covers_collection(PURGE_COLLECTION));
        assert!(grant.covers_collection("anything.at.all"));
    }

    #[test]
    fn a_session_without_the_atproto_scope_is_refused() {
        let scope = format!(
            "space:{STATUS}?authority=*&action=read_self&action=delete&collection={PURGE_COLLECTION}"
        );
        assert_eq!(accept(&scope, ALICE), Err(Refusal::NoAtprotoScope));
    }

    #[test]
    fn a_session_with_no_space_grant_is_refused() {
        assert_eq!(
            accept("atproto transition:generic", ALICE),
            Err(Refusal::NoSpaceGrant)
        );
    }

    /// One bad grant refuses the enrolment, however good the others are: the
    /// session still holds what the bad one confers.
    #[test]
    fn one_unacceptable_grant_refuses_the_whole_enrolment() {
        let scope = format!("{} space:other.space.type?action=read", narrow());
        assert!(matches!(accept(&scope, ALICE), Err(Refusal::GrantsRead(_))));
    }

    #[test]
    fn two_grants_give_two_listings_and_duplicates_collapse() {
        let one = format!(
            "space:{STATUS}?authority=*&action=read_self&action=delete&collection={PURGE_COLLECTION}"
        );
        let two = format!(
            "space:other.space.type?authority=*&action=read_self&action=delete\
             &collection={PURGE_COLLECTION}"
        );
        let enrolment =
            accept(&format!("atproto {one} {two} {one}"), ALICE).expect("should accept");
        assert_eq!(enrolment.grants.len(), 3);
        assert_eq!(enrolment.sources.len(), 2);
    }

    /// An unfiltered listing returns everything a filtered one would, so a
    /// filtered call beside it is a round trip for nothing. A pinned space is
    /// not dropped: it costs no listing at all.
    #[test]
    fn an_unfiltered_listing_absorbs_the_filtered_ones_but_not_a_pinned_space() {
        let pinned = format!(
            "space:{STATUS}?authority={BOB}&skey=close-friends&action=read_self&action=delete\
             &collection={PURGE_COLLECTION}"
        );
        let narrow_grant = format!(
            "space:{STATUS}?authority=*&action=read_self&action=delete&collection={PURGE_COLLECTION}"
        );
        let scope = format!("{} {narrow_grant} {pinned}", wide());
        let enrolment = accept(&scope, ALICE).expect("should accept");
        assert_eq!(
            enrolment.sources,
            vec![
                SpaceSource::List {
                    space_type: None,
                    authority: None
                },
                SpaceSource::Pinned {
                    authority: BOB.to_string(),
                    space_type: STATUS.to_string(),
                    skey: "close-friends".to_string(),
                },
            ]
        );
    }

    #[test]
    fn non_space_scopes_are_ignored_rather_than_refused() {
        let scope = format!("atproto include:com.example.set {}", narrow());
        let scope = scope.replace("atproto space:", "space:");
        let enrolment = accept(&format!("atproto {scope}"), ALICE).expect("should accept");
        assert_eq!(enrolment.grants.len(), 1);
    }

    #[test]
    fn malformed_grants_are_refused_with_the_reason() {
        let cases = [
            ("space:not an nsid?action=delete", "not an NSID"),
            ("space:*?authority=notadid", "not a DID"),
            ("space:*?skey=", "not a space key"),
            ("space:*?collection=not an nsid", "not an NSID"),
            ("space:*?action=destroy", "invalid action"),
            ("space:*?nonsense=1", "unknown parameter"),
            ("space:*?authority", "malformed parameter"),
            ("space:*?authority=*&authority=*", "duplicate authority"),
            ("space:*?skey=a&skey=b", "duplicate skey"),
        ];
        for (scope, expected) in cases {
            match Grant::parse(scope) {
                Err(Refusal::Malformed { detail, .. }) => assert!(
                    detail.contains(expected),
                    "`{scope}` said {detail:?}, expected {expected:?}"
                ),
                other => panic!("`{scope}` should be malformed, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_token_without_the_space_prefix_is_not_a_grant() {
        assert!(matches!(
            Grant::parse("atproto"),
            Err(Refusal::Malformed { .. })
        ));
    }

    /// A DID may carry a percent sign, which a scope string escapes.
    #[test]
    fn percent_escapes_are_decoded() {
        assert_eq!(percent_decoded("a%25b"), "a%b");
        assert_eq!(percent_decoded("plain"), "plain");
        // Not a complete escape: left exactly as it was.
        assert_eq!(percent_decoded("100%"), "100%");
        assert_eq!(percent_decoded("%zz"), "%zz");
    }

    #[test]
    fn a_grant_round_trips_through_its_scope_string() {
        for scope in [
            format!("space:{STATUS}?authority=*&collection={TEXT}&action=delete"),
            format!("space:{STATUS}"),
            "space:*?skey=main&manage=create".to_string(),
        ] {
            let grant = Grant::parse(&scope).expect("should parse");
            assert_eq!(grant.to_string(), scope);
            assert_eq!(Grant::parse(&grant.to_string()), Ok(grant));
        }
    }

    #[test]
    fn refusals_explain_themselves_and_become_reaper_errors() {
        let scope = format!("space:{STATUS}");
        assert!(Refusal::NoAtprotoScope.to_string().contains("atproto"));
        assert!(Refusal::NoSpaceGrant.to_string().contains("space:"));
        assert!(Refusal::GrantsRead(scope.clone())
            .to_string()
            .contains("delegation token"));
        assert!(Refusal::NoAction(scope.clone())
            .to_string()
            .contains("rather than nothing"));
        assert!(Refusal::GrantsWrite {
            scope: scope.clone(),
            action: Action::Create
        }
        .to_string()
        .contains("create"));
        let managing = Refusal::GrantsManage {
            scope: scope.clone(),
            ops: vec!["create".to_string(), "delete".to_string()],
        }
        .to_string();
        assert!(managing.contains("manage=create"), "{managing}");
        assert!(managing.contains("manage=delete"), "{managing}");
        assert!(managing.contains("delete the space"), "{managing}");
        assert!(Refusal::NoReadSelf(scope.clone())
            .to_string()
            .contains("read_self"));
        assert!(Refusal::NoDelete(scope.clone())
            .to_string()
            .contains("delete"));
        assert!(Refusal::NoCollections(scope.clone())
            .to_string()
            .contains("no write target"));
        assert!(Refusal::NoPurgeCollection(scope.clone())
            .to_string()
            .contains(PURGE_COLLECTION));
        assert!(Refusal::UnusableSkey(scope.clone())
            .to_string()
            .contains("every key"));
        assert!(Refusal::Malformed {
            scope,
            detail: "why".to_string()
        }
        .to_string()
        .contains("why"));

        let error: ReaperError = Refusal::NoAtprotoScope.into();
        assert!(error.to_string().contains("enrolment"));
    }

    #[test]
    fn actions_name_themselves() {
        for action in [
            Action::ReadSelf,
            Action::Read,
            Action::Create,
            Action::Update,
            Action::Delete,
        ] {
            assert_eq!(Action::parse(action.as_str()), Some(action));
        }
        assert_eq!(Action::parse("nonsense"), None);
    }
}
