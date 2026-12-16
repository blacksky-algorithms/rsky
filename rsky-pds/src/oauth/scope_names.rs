//! Looks up what the scopes of an authorization request name, for the consent
//! page to say in words.

use crate::account_manager::AccountManager;
use crate::apis::com::atproto::identity::resolve_identity::inner_resolve_identity;
use crate::oauth_scope::INCLUDE_PREFIX;
use crate::permission_set::{PermissionSetError, SharedPermissionSets};
use crate::space_scope::SpaceScope;
use crate::ui::scopes::ScopeNames;
use crate::SharedIdResolver;
use futures::future::ready;
use futures::{stream, StreamExt};
use rocket::request::{FromRequest, Outcome, Request};
use rocket::State;
use rsky_syntax::handle::INVALID_HANDLE;
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::time::Duration;

/// Names looked up at once.
const CONCURRENT: usize = 8;

/// How long the page waits for the names it can do without.
const PATIENCE: Duration = Duration::from_secs(5);

pub struct NameLookup<'r> {
    sets: &'r State<SharedPermissionSets>,
    id_resolver: &'r State<SharedIdResolver>,
    account_manager: AccountManager,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for NameLookup<'r> {
    type Error = Infallible;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        Outcome::Success(NameLookup {
            sets: req.guard().await.expect("SharedPermissionSets managed"),
            id_resolver: req.guard().await.expect("SharedIdResolver managed"),
            account_manager: req.guard().await.expect("AccountManager managed"),
        })
    }
}

impl NameLookup<'_> {
    /// Fails when a permission set cannot be resolved, as the grant would. A
    /// space type whose title cannot be told goes without, and an authority
    /// whose handle cannot be verified is `handle.invalid`.
    pub async fn names(&self, scopes: &[String]) -> Result<ScopeNames, PermissionSetError> {
        let mut names = ScopeNames::default();
        for include in scopes.iter().filter_map(|s| s.strip_prefix(INCLUDE_PREFIX)) {
            if !names.sets.contains_key(include) {
                let set = self.sets.resolver.included_set(include).await?;
                names.sets.insert(include.to_string(), set);
            }
        }
        let included = names.sets.values().flat_map(|set| &set.scopes);
        let grants: Vec<SpaceScope> = scopes
            .iter()
            .chain(included)
            .filter_map(|scope| SpaceScope::parse(scope).ok())
            .collect();
        let space_types: BTreeSet<String> = grants
            .iter()
            .map(|grant| grant.space_type.clone())
            .filter(|space_type| space_type != "*")
            .collect();
        let authorities: BTreeSet<String> = grants
            .iter()
            .map(|grant| grant.authority.clone())
            .filter(|authority| authority.starts_with("did:"))
            .collect();
        names.handles = authorities
            .iter()
            .map(|did| (did.clone(), INVALID_HANDLE.to_string()))
            .collect();
        let titles = stream::iter(space_types)
            .map(|nsid| self.title(nsid))
            .buffer_unordered(CONCURRENT)
            .filter_map(ready)
            .take_until(tokio::time::sleep(PATIENCE));
        let handles = stream::iter(authorities)
            .map(|did| self.handle(did))
            .buffer_unordered(CONCURRENT)
            .filter_map(ready)
            .take_until(tokio::time::sleep(PATIENCE));
        let (titles, handles) =
            futures::join!(titles.collect::<Vec<_>>(), handles.collect::<Vec<_>>());
        names.space_types.extend(titles);
        names.handles.extend(handles);
        Ok(names)
    }

    async fn title(&self, nsid: String) -> Option<(String, String)> {
        let declaration = self.sets.resolver.space_declaration(&nsid).await.ok()?;
        Some((nsid, declaration.title?))
    }

    async fn handle(&self, did: String) -> Option<(String, String)> {
        let identity =
            inner_resolve_identity(did.clone(), false, self.id_resolver, &self.account_manager);
        Some((did, identity.await.ok()?.handle))
    }
}
