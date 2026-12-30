//! The published lexicons OAuth scopes refer to: permission sets, named by
//! `include:<nsid>` (proposal 0011), and space type declarations, named by
//! `space:<nsid>` (proposal 0016).
//!
//! Until its set is fetched, an `include:` says nothing about what it confers;
//! likewise a `space:` grant that names no collections takes those its type
//! declares. Resolution follows the NSID's authority: `_lexicon.<authority>`
//! TXT gives a DID, whose document names the PDS holding the
//! `com.atproto.lexicon.schema` record.
//!
//! # Failure is a denial, not an opening
//!
//! A lexicon that cannot be fetched contributes nothing. The alternative --
//! treating an unreachable set as permissive -- would make a DNS outage into an
//! authorization bypass. A lexicon that was resolved once outlives a later
//! failure to refresh it, so an outage does not take access away either.

use crate::oauth_scope::percent_decoded;
use crate::space_scope::SpaceScope;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use lru::LruCache;
use rsky_common::env::env_str;
use rsky_identity::did::did_resolver::DidResolver;
use rsky_identity::safe_fetch::{Redirects, SafeClient};
use rsky_identity::types::{DidResolverOpts, MemoryCache};
use rsky_syntax::did::ensure_valid_did;
use rsky_syntax::nsid::{ensure_valid_nsid, Nsid};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

const LEXICON_SUBDOMAIN: &str = "_lexicon";
const SCHEMA_COLLECTION: &str = "com.atproto.lexicon.schema";

/// How long one resolution may take, from the DNS query to the record.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a resolved lexicon is used before it is fetched again.
const OK_TTL: Duration = Duration::from_secs(3600);

/// How long after that it is still answered while it is fetched. Once it is a
/// day old, a new attempt comes first.
const STALE_TTL: Duration = Duration::from_secs(23 * 3600);

/// How long a failure is remembered. Short, so a lexicon that comes back is
/// picked up quickly, but non-zero so an unresolvable one cannot make every
/// request from that session a fresh DNS lookup.
const ERR_TTL: Duration = Duration::from_secs(60);

/// Anybody may publish a lexicon and name it in a scope, so what one can take
/// up is limited, to more than any needs.
const MAX_RESPONSE_SIZE: usize = 256 * 1024;
const MAX_NAMES: usize = 1000;
const CACHE_CAPACITY: NonZeroUsize = NonZeroUsize::new(512).unwrap();

/// The most a scope may grow to as the lexicons it names are filled in. An
/// access token carries it in a header.
pub const MAX_SCOPE_LENGTH: usize = 64 * 1024;

/// What a published lexicon gives the scopes that name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Definition {
    PermissionSet {
        /// The set's name and description, as shown to users.
        title: Option<String>,
        detail: Option<String>,
        permissions: Vec<Permission>,
    },
    Space(SpaceDeclaration),
}

/// What an `include:` confers: the scopes of the set it names, with what the
/// set says of itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IncludedSet {
    pub title: Option<String>,
    pub detail: Option<String>,
    pub scopes: Vec<String>,
}

/// A space type declaration (0016 §Space type declarations).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpaceDeclaration {
    /// The name shown to users.
    pub title: Option<String>,
    /// The collections a grant has when it names none.
    pub collections: Vec<String>,
}

impl Definition {
    fn from_record(nsid: &str, record: &Value) -> anyhow::Result<Self> {
        if record["id"] != nsid {
            anyhow::bail!("the record is for another lexicon");
        }
        let main = &record["defs"]["main"];
        let text = |key: &str| main[key].as_str().map(str::to_owned);
        let entries = |key: &str| main[key].as_array().into_iter().flatten();
        let (definition, names) = match main["type"].as_str() {
            Some("permission-set") => {
                let permissions: Vec<Permission> = entries("permissions")
                    .filter_map(|entry| Permission::from_entry(entry.as_object()?))
                    .collect();
                let names = permissions.iter().map(|entry| 1 + entry.params.len()).sum();
                let definition = Definition::PermissionSet {
                    title: text("title"),
                    detail: text("detail"),
                    permissions,
                };
                (definition, names)
            }
            Some("space") => {
                let collections: Vec<String> = entries("collections")
                    .filter_map(Value::as_str)
                    .filter(|collection| ensure_valid_nsid(*collection).is_ok())
                    .map(str::to_owned)
                    .collect();
                let names = collections.len();
                let title = text("title");
                let declaration = SpaceDeclaration { title, collections };
                (Definition::Space(declaration), names)
            }
            _ => anyhow::bail!("neither a permission set nor a space type"),
        };
        if names > MAX_NAMES {
            anyhow::bail!("it names more than {MAX_NAMES} things");
        }
        Ok(definition)
    }
}

/// One entry of a permission set: the resource it names and its parameters, an
/// array being one pair per value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    resource: String,
    params: Vec<(String, String)>,
}

/// The parameters given as an array; any other is a single value.
const LISTS: [&str; 4] = ["action", "collection", "lxm", "manage"];

impl Permission {
    /// `None` when a value is not of the kind its parameter takes.
    fn from_entry(entry: &Map<String, Value>) -> Option<Self> {
        let mut params = Vec::new();
        for (key, value) in entry {
            let list = LISTS.contains(&key.as_str());
            match value {
                _ if key == "type" || key == "resource" => {}
                Value::Array(values) if list && !values.is_empty() => {
                    for value in values {
                        params.push((key.clone(), value.as_str()?.to_owned()));
                    }
                }
                Value::String(value) if !list => params.push((key.clone(), value.clone())),
                Value::Bool(flag) if key == "inheritAud" => {
                    params.push((key.clone(), flag.to_string()));
                }
                _ => return None,
            }
        }
        Some(Permission {
            resource: entry.get("resource")?.as_str()?.to_owned(),
            params,
        })
    }

    /// The scope this entry grants a session that includes its set, which the
    /// same parsers then read as they would one the client wrote out.
    ///
    /// `None` when it grants nothing: it names a resource a set cannot give
    /// access to (`blob`, `identity`, `account`), something outside the set's
    /// own namespace, or a parameter or value not understood here, which may
    /// well have been there to narrow it.
    fn scope(&self, include: &IncludeScope) -> Option<String> {
        match self.resource.as_str() {
            "repo" => self.repo_scope(include),
            "rpc" => self.rpc_scope(include),
            "space" => self.space_scope(include),
            _ => None,
        }
    }

    fn repo_scope(&self, include: &IncludeScope) -> Option<String> {
        let (mut collections, mut actions) = (Vec::new(), Vec::new());
        for (key, value) in &self.params {
            match (key.as_str(), value.as_str()) {
                ("collection", nsid) if include.has_authority_over(nsid) => collections.push(nsid),
                ("action", "create" | "update" | "delete") => {
                    actions.push(format!("action={value}"));
                }
                _ => return None,
            }
        }
        scope_string("repo", "collection", &collections, actions)
    }

    fn rpc_scope(&self, include: &IncludeScope) -> Option<String> {
        let (mut lxms, mut any_aud, mut inherit_aud) = (Vec::new(), false, false);
        for (key, value) in &self.params {
            match (key.as_str(), value.as_str()) {
                ("lxm", nsid) if include.has_authority_over(nsid) => lxms.push(nsid),
                ("aud", "*") => any_aud = true,
                ("inheritAud", flag) => inherit_aud = flag == "true",
                _ => return None,
            }
        }
        let aud = match (any_aud, inherit_aud) {
            (true, false) => "*",
            (false, true) => include.aud.as_deref()?,
            _ => return None,
        };
        // A DID may carry a percent sign, which a scope string escapes.
        let aud = format!("aud={}", aud.replace('%', "%25"));
        scope_string("rpc", "lxm", &lxms, vec![aud])
    }

    /// Only the space type is held to the set's namespace: its records may be
    /// of any other (0016 §Permission sets).
    fn space_scope(&self, include: &IncludeScope) -> Option<String> {
        let (types, params): (Vec<_>, Vec<_>) = self
            .params
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .partition(|(key, _)| *key == "spaceType");
        match types[..] {
            [(_, space_type)] if include.has_authority_over(space_type) => {
                let scope = SpaceScope::from_params(space_type, params).ok()?;
                Some(scope.to_string())
            }
            _ => None,
        }
    }
}

/// A scope string in the form the reference implementation writes: a single
/// `key` value goes in the positional slot (`rpc:<lxm>?aud=...`), several go
/// in the query form, which has no colon (`rpc?lxm=...&lxm=...&aud=...`). The
/// reference parser rejects an empty positional slot (`rpc:?lxm=...`).
fn scope_string(resource: &str, key: &str, values: &[&str], params: Vec<String>) -> Option<String> {
    let (head, params): (String, Vec<String>) = match values {
        [] => return None,
        [value] => (format!("{resource}:{value}"), params),
        _ => (
            resource.to_string(),
            values
                .iter()
                .map(|value| format!("{key}={value}"))
                .chain(params)
                .collect(),
        ),
    };
    Some(if params.is_empty() {
        head
    } else {
        format!("{head}?{}", params.join("&"))
    })
}

#[derive(Debug, Deserialize)]
struct GetRecordOutput {
    value: Value,
}

/// What follows `include:` in a scope: the set's NSID and, optionally, the
/// audience its inherited-audience `rpc` permissions apply to, as
/// `include:<nsid>?aud=<did%23service>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludeScope {
    pub nsid: String,
    pub aud: Option<String>,
}

impl IncludeScope {
    pub fn parse(token: &str) -> Result<Self, PermissionSetError> {
        let (nsid, params) = token.split_once('?').unwrap_or((token, ""));
        let unresolved = |reason: String| PermissionSetError {
            nsid: nsid.to_string(),
            reason,
        };
        Nsid::parse(nsid).map_err(|error| unresolved(format!("invalid nsid: {error}")))?;
        let mut aud = None;
        for pair in params.split('&').filter(|pair| !pair.is_empty()) {
            match pair.strip_prefix("aud=").map(percent_decoded) {
                Some(value) if aud.is_none() && is_service_reference(&value) => aud = Some(value),
                _ => return Err(unresolved(format!("unexpected include parameter: {pair}"))),
            }
        }
        Ok(Self {
            nsid: nsid.to_string(),
            aud,
        })
    }

    /// Whether the set may grant access to `nsid`: only to names in its own
    /// group or below it, and never to a wildcard (0011 §Namespace Authority).
    fn has_authority_over(&self, nsid: &str) -> bool {
        let group = self.nsid.rfind('.').map_or("", |dot| &self.nsid[..=dot]);
        !group.is_empty() && nsid.starts_with(group) && ensure_valid_nsid(nsid).is_ok()
    }
}

/// Whether `value` names a service of a DID, `<did>#<service id>`.
fn is_service_reference(value: &str) -> bool {
    value
        .split_once('#')
        .is_some_and(|(did, service)| ensure_valid_did(did).is_ok() && !service.is_empty())
}

struct CacheEntry {
    /// What was last resolved, which a failure to fetch it again leaves.
    definition: Option<Definition>,
    expires: Instant,
}

/// A lexicon a scope names could not be fetched, or is not what the scope
/// needs it to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionSetError {
    pub nsid: String,
    pub reason: String,
}

impl std::fmt::Display for PermissionSetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lexicon {} unresolved: {}", self.nsid, self.reason)
    }
}

impl std::error::Error for PermissionSetError {}

/// Resolves the lexicons scopes name, remembering them in a cache its clones
/// have in common.
#[derive(Clone)]
pub struct PermissionSetResolver {
    cache: Arc<Mutex<LruCache<String, CacheEntry>>>,
}

impl Default for PermissionSetResolver {
    fn default() -> Self {
        PermissionSetResolver {
            cache: Arc::new(Mutex::new(LruCache::new(CACHE_CAPACITY))),
        }
    }
}

impl PermissionSetResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// What follows `include:` in a scope, resolved.
    pub async fn included_set(&self, include: &str) -> Result<IncludedSet, PermissionSetError> {
        let include = IncludeScope::parse(include)?;
        match self.definition(&include.nsid).await? {
            Definition::PermissionSet {
                title,
                detail,
                permissions,
            } => Ok(IncludedSet {
                title,
                detail,
                scopes: permissions
                    .iter()
                    .filter_map(|permission| permission.scope(&include))
                    .collect(),
            }),
            Definition::Space(_) => Err(PermissionSetError {
                nsid: include.nsid,
                reason: "not a permission set".to_string(),
            }),
        }
    }

    /// The declaration of the space type `nsid`.
    pub async fn space_declaration(
        &self,
        nsid: &str,
    ) -> Result<SpaceDeclaration, PermissionSetError> {
        match self.definition(nsid).await? {
            Definition::Space(declaration) => Ok(declaration),
            Definition::PermissionSet { .. } => Err(PermissionSetError {
                nsid: nsid.to_string(),
                reason: "not a space type".to_string(),
            }),
        }
    }

    /// Gives each `space:` grant that may write but names no collections those
    /// its space type declares now (0016 §Matching). One whose declaration
    /// cannot be resolved is left as it is, and confers no writes. So are the
    /// rest once that has taken as long as one look-up may, or the scopes
    /// would grow longer than they may.
    pub async fn declare_collections(&self, scopes: &mut [String]) {
        self.declare_within(FETCH_TIMEOUT, scopes).await;
    }

    async fn declare_within(&self, patience: Duration, scopes: &mut [String]) {
        let started = Instant::now();
        let mut length: usize = scopes.iter().map(String::len).sum();
        for scope in scopes {
            let Ok(mut grant) = SpaceScope::parse(scope) else {
                continue;
            };
            let Some(space_type) = grant.undeclared_type() else {
                continue;
            };
            match self.space_declaration(space_type).await {
                Ok(declaration) => {
                    grant.collections = Some(declaration.collections);
                    let declared = grant.to_string();
                    length += declared.len();
                    if length > MAX_SCOPE_LENGTH {
                        tracing::warn!(%scope, length, "too many collections to fill in");
                        break;
                    }
                    *scope = declared;
                }
                Err(error) => {
                    tracing::warn!(%scope, %error, "a space grant's collections are unknown");
                }
            }
            if started.elapsed() > patience {
                tracing::warn!(length, "no time left to fill in space grants");
                break;
            }
        }
    }

    /// The published definition of `nsid`. One already known is answered at
    /// once when it is due to be fetched again, for later requests to have.
    async fn definition(&self, nsid: &str) -> Result<Definition, PermissionSetError> {
        let now = Instant::now();
        let (known, overdue) = match self.cache().get_mut(nsid) {
            Some(entry) if now < entry.expires => {
                return entry.definition.clone().ok_or_else(|| PermissionSetError {
                    nsid: nsid.to_string(),
                    reason: "recent fetch failed".to_string(),
                });
            }
            Some(entry) => {
                let overdue = now >= entry.expires + STALE_TTL;
                // Nobody else fetches it meanwhile.
                entry.expires = now + ERR_TTL;
                (entry.definition.clone(), overdue)
            }
            None => (None, true),
        };
        match known {
            Some(definition) if !overdue => {
                let (resolver, nsid) = (self.clone(), nsid.to_string());
                let known = Some(definition.clone());
                tokio::spawn(async move { resolver.refresh(&nsid, known).await });
                Ok(definition)
            }
            known => self.refresh(nsid, known).await,
        }
    }

    /// Fetches the definition of `nsid`, or makes do with the one `known`.
    async fn refresh(
        &self,
        nsid: &str,
        known: Option<Definition>,
    ) -> Result<Definition, PermissionSetError> {
        let fetched = tokio::time::timeout(FETCH_TIMEOUT, fetch(nsid)).await;
        match fetched.unwrap_or_else(|_| Err(anyhow::anyhow!("timed out"))) {
            Ok(definition) => {
                self.remember(nsid, Some(definition.clone()), OK_TTL);
                Ok(definition)
            }
            Err(error) => {
                tracing::warn!(%nsid, %error, known = known.is_some(), "lexicon unresolved");
                self.remember(nsid, known.clone(), ERR_TTL);
                known.ok_or_else(|| PermissionSetError {
                    nsid: nsid.to_string(),
                    reason: error.to_string(),
                })
            }
        }
    }

    fn remember(&self, nsid: &str, definition: Option<Definition>, ttl: Duration) {
        let entry = CacheEntry {
            definition,
            expires: Instant::now() + ttl,
        };
        self.cache().put(nsid.to_string(), entry);
    }

    fn cache(&self) -> MutexGuard<'_, LruCache<String, CacheEntry>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remembers `main` as the published definition of `nsid`.
    #[cfg(test)]
    pub fn prime(&self, nsid: &str, main: Value) {
        let record = serde_json::json!({"id": nsid, "defs": {"main": main}});
        let definition = Definition::from_record(nsid, &record).unwrap();
        self.remember(nsid, Some(definition), OK_TTL);
    }
}

/// Override from `PDS_LEXICON_AUTHORITY_DID`, when set to a non-blank DID.
fn lexicon_authority_did_override() -> Option<String> {
    env_str("PDS_LEXICON_AUTHORITY_DID")
        .map(|did| did.trim().to_string())
        .filter(|did| !did.is_empty())
}

async fn fetch(nsid: &str) -> anyhow::Result<Definition> {
    let parsed = Nsid::parse(nsid).map_err(|error| anyhow::anyhow!("invalid nsid: {error}"))?;
    let did = match lexicon_authority_did_override() {
        Some(did) => did,
        None => resolve_lexicon_authority(&parsed.authority()).await?,
    };
    let endpoint = resolve_pds_endpoint(&did).await?;
    let client = crate::outbound::lookup_client();
    let mut url = client.checked(&format!(
        "{}/xrpc/com.atproto.repo.getRecord",
        endpoint.trim_end_matches('/')
    ))?;
    url.query_pairs_mut()
        .append_pair("repo", &did)
        .append_pair("collection", SCHEMA_COLLECTION)
        .append_pair("rkey", nsid);
    let response = client.get(url, Redirects::None).await?;
    let (status, body) = SafeClient::read_bounded(response, MAX_RESPONSE_SIZE).await?;
    if !status.is_success() {
        anyhow::bail!("{endpoint} answered {status}");
    }
    let output: GetRecordOutput = serde_json::from_slice(&body)?;
    Definition::from_record(nsid, &output.value)
}

/// `_lexicon.<authority>` TXT -> the DID publishing that authority's lexicons.
async fn resolve_lexicon_authority(authority: &str) -> anyhow::Result<String> {
    let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default());
    let lookup = resolver
        .txt_lookup(format!("{LEXICON_SUBDOMAIN}.{authority}"))
        .await?;
    lookup
        .iter()
        .map(ToString::to_string)
        .find_map(|record| {
            record
                .trim()
                .strip_prefix("did=")
                .map(|did| did.trim().to_string())
        })
        .ok_or_else(|| anyhow::anyhow!("no did= TXT record at {LEXICON_SUBDOMAIN}.{authority}"))
}

async fn resolve_pds_endpoint(did: &str) -> anyhow::Result<String> {
    let plc_url = env_str("PDS_DID_PLC_URL").unwrap_or_else(|| "https://plc.directory".to_string());
    let resolver = DidResolver::new(DidResolverOpts {
        timeout: None,
        plc_url: Some(plc_url),
        did_cache: Arc::new(MemoryCache::new(None, None)),
    });
    let doc = resolver.ensure_resolve(&did.to_string(), None).await?;
    doc.service
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|entry| entry.id.rsplit_once('#').map(|(_, f)| f) == Some("atproto_pds"))
        .map(|entry| entry.service_endpoint.clone())
        .ok_or_else(|| anyhow::anyhow!("no #atproto_pds service in the DID document for {did}"))
}

/// The resolver shared by every request, whose cache issuing a token and
/// enforcing one then have in common.
#[derive(Clone, Default)]
pub struct SharedPermissionSets {
    pub resolver: PermissionSetResolver,
}

/// Expand every `include:` in a session's granted scopes into the `repo:`,
/// `rpc:` and `space:` scopes it confers, appended to the scopes as granted.
///
/// The result is fed to the same parser an inline scope of that kind goes
/// through, so a resolved permission behaves identically to one the client
/// wrote out. This is what makes a permission-set-only grant (no bare `repo:`
/// alongside the `include:`) actually restrict the session instead of leaving
/// `GrantedScopes` with nothing to enforce.
pub async fn expand_includes(resolver: &PermissionSetResolver, granted: &[String]) -> Vec<String> {
    let mut expanded = granted.to_vec();
    for scope in granted {
        if let Some(include) = scope.strip_prefix(crate::oauth_scope::INCLUDE_PREFIX) {
            let set = resolver.included_set(include).await.unwrap_or_default();
            expanded.extend(set.scopes);
        }
    }
    expanded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_scope::{GrantedScopes, RepoAction};
    use crate::space_scope::{ManageOp, SpaceAction};
    use serde_json::json;

    /// The real `app.bulleted.spaceAccess` record, fetched from
    /// `did:plc:geqwme5xqva5iasvlrwi4izj` on 2026-12-15. Vendored because the
    /// bug this file exists to fix was invisible to every round-trip test:
    /// they only ever asked our own code whether it agreed with itself.
    const BULLETED_SPACE_ACCESS: &str = r#"{
      "$type": "com.atproto.lexicon.schema",
      "lexicon": 1,
      "id": "app.bulleted.spaceAccess",
      "defs": {
        "main": {
          "type": "permission-set",
          "title": "Bulleted spaces",
          "detail": "Read the outlines shared in your Bulleted spaces, write your own bullets in them, and create, rename and delete the spaces you own.",
          "permissions": [
            {
              "type": "permission",
              "resource": "space",
              "spaceType": "app.bulleted.space",
              "authority": "*",
              "collection": [
                "app.bulleted.node",
                "app.bulleted.note",
                "app.bulleted.outline",
                "app.bulleted.mirror",
                "app.bulleted.comment",
                "app.bulleted.commentPolicy"
              ],
              "action": ["read", "create", "update", "delete"]
            },
            {
              "type": "permission",
              "resource": "space",
              "spaceType": "app.bulleted.space",
              "manage": ["create", "update", "delete"],
              "action": ["read_self"]
            }
          ]
        }
      }
    }"#;

    /// What `include:<set>` confers when the set's entries are `permissions`.
    async fn conferred(include: &str, permissions: Value) -> Vec<String> {
        let resolver = PermissionSetResolver::new();
        let nsid = include.split('?').next().unwrap();
        resolver.prime(
            nsid,
            json!({"type": "permission-set", "permissions": permissions}),
        );
        resolver.included_set(include).await.unwrap().scopes
    }

    /// `declare_collections` on one scope, where `app.example.forum` declares
    /// two collections.
    async fn declared(scope: &str) -> String {
        let resolver = PermissionSetResolver::new();
        let collections = ["app.example.post", "app.example.reply"];
        resolver.prime(
            "app.example.forum",
            json!({"type": "space", "title": "Forum", "key": "any", "collections": collections}),
        );
        let mut scopes = [scope.to_string()];
        resolver.declare_collections(&mut scopes).await;
        let [scope] = scopes;
        scope
    }

    #[tokio::test]
    async fn a_published_set_becomes_scopes_the_normal_parser_accepts() {
        let record: Value = serde_json::from_str(BULLETED_SPACE_ACCESS).unwrap();
        let nsid = "app.bulleted.spaceAccess";
        let resolver = PermissionSetResolver::new();
        resolver.prime(nsid, record["defs"]["main"].clone());
        let set = resolver.included_set(nsid).await.unwrap();
        assert_eq!(set.title.unwrap(), "Bulleted spaces");
        assert!(set.detail.unwrap().starts_with("Read the outlines shared"));
        let scopes: Vec<SpaceScope> = set
            .scopes
            .iter()
            .map(|scope| SpaceScope::parse(scope).unwrap())
            .collect();
        assert_eq!(scopes.len(), 2);
        assert_eq!(scopes[0].space_type, "app.bulleted.space");
        assert_eq!(scopes[0].authority, "*");
        assert!(scopes[0].permits_read());
        assert!(scopes[0].permits_record_write(SpaceAction::Create, "app.bulleted.node"));
        assert!(scopes[0].manage.is_empty());
        assert!(scopes[1].permits_manage(ManageOp::Delete));
    }

    /// 0011 §Namespace Authority: a set names what is in its own group or
    /// below, so a set cannot hand out what its author does not own.
    #[tokio::test]
    async fn a_set_grants_only_what_is_in_its_namespace() {
        let set = "app.example.feed.authBasic";
        for (nsid, allowed) in [
            ("app.example.feed.post", true),
            ("app.example.feed.draft.note", true),
            ("app.example.actor.profile", false),
            ("app.example.feeds.post", false),
            ("app.example.profile", false),
            ("app.bsky.feed.post", false),
            ("app.example.feed.*", false),
            ("*", false),
        ] {
            let granted = conferred(
                set,
                json!([
                    {"type": "permission", "resource": "repo", "collection": [nsid]},
                    {"type": "permission", "resource": "rpc", "lxm": [nsid], "aud": "*"},
                    {"type": "permission", "resource": "space", "spaceType": nsid},
                ]),
            )
            .await;
            let expected = [
                format!("repo:{nsid}"),
                format!("rpc:{nsid}?aud=*"),
                format!("space:{nsid}"),
            ];
            assert_eq!(granted, &expected[..if allowed { 3 } else { 0 }], "{nsid}");
        }
        // One name outside it takes the whole permission with it.
        let mixed = ["app.example.feed.post", "app.bsky.feed.post"];
        let granted = conferred(
            set,
            json!([
                {"type": "permission", "resource": "repo", "collection": mixed},
                {"type": "permission", "resource": "rpc", "lxm": mixed, "aud": "*"},
            ]),
        )
        .await;
        assert!(granted.is_empty(), "{granted:?}");
    }

    /// 0016 §Permission sets: only the space type is held to the namespace.
    #[tokio::test]
    async fn the_records_of_a_space_may_be_of_any_namespace() {
        let granted = conferred(
            "app.example.access",
            json!([{
                "type": "permission",
                "resource": "space",
                "spaceType": "app.example.forum",
                "authority": "*",
                "skey": "main",
                "collection": ["app.example.post", "app.bsky.feed.like"],
                "action": ["read", "create"],
                "manage": ["update"],
            }]),
        )
        .await;
        assert_eq!(
            granted,
            ["space:app.example.forum?authority=*&skey=main\
              &collection=app.example.post&collection=app.bsky.feed.like\
              &action=read&action=create&manage=update"]
        );
        assert!(SpaceScope::parse(&granted[0]).is_ok());
    }

    /// A set gives no access to these, so an entry for one is skipped.
    #[tokio::test]
    async fn a_set_gives_no_access_to_the_account_itself() {
        let granted = conferred(
            "app.example.access",
            json!([
                {"type": "permission", "resource": "blob", "accept": ["image/*"]},
                {"type": "permission", "resource": "identity", "attr": "handle"},
                {"type": "permission", "resource": "account", "attr": "email"},
                {"type": "permission", "resource": "later"},
                {"type": "permission"},
                "not an entry",
                {"type": "permission", "resource": "repo", "collection": ["app.example.post"]},
            ]),
        )
        .await;
        assert_eq!(granted, ["repo:app.example.post"]);
    }

    /// What is not understood may be there to narrow a permission, so it takes
    /// that permission with it, and no other.
    #[tokio::test]
    async fn a_permission_not_fully_understood_is_skipped_alone() {
        let post = "app.example.post";
        let forum = "app.example.forum";
        for entry in [
            json!({"resource": "repo", "collection": [post], "until": "tomorrow"}),
            json!({"resource": "repo", "collection": [post], "max": 3}),
            json!({"resource": "repo", "collection": [post], "action": ["create", "archive"]}),
            json!({"resource": "repo", "collection": [post], "action": []}),
            json!({"resource": "repo", "collection": [post], "action": "create"}),
            json!({"resource": "repo", "collection": [post, 3]}),
            json!({"resource": "repo", "collection": post}),
            json!({"resource": "repo"}),
            json!({"resource": "rpc", "lxm": [post], "aud": ["*"]}),
            json!({"resource": "rpc", "lxm": [post], "aud": "*", "until": "tomorrow"}),
            json!({"resource": "space", "spaceType": [forum]}),
            json!({"resource": "space", "spaceType": forum, "until": "tomorrow"}),
            json!({"resource": "space", "spaceType": forum, "authority": "somebody"}),
            json!({"resource": "space", "spaceType": forum, "action": []}),
            json!({"resource": "space", "collection": [post]}),
        ] {
            let other = json!({"resource": "repo", "collection": ["app.example.like"]});
            let granted = conferred("app.example.access", json!([entry, other])).await;
            assert_eq!(granted, ["repo:app.example.like"], "{entry}");
        }
    }

    /// Several collections or methods use the query form, which has no colon
    /// (`repo?collection=...`), as the reference implementation writes it.
    #[tokio::test]
    async fn several_values_use_the_query_form() {
        let granted = conferred(
            "app.example.access",
            json!([
                {"resource": "repo", "collection": ["app.example.a", "app.example.b"],
                 "action": ["create"]},
                {"resource": "rpc", "lxm": ["app.example.getA", "app.example.getB"], "aud": "*"},
            ]),
        )
        .await;
        assert_eq!(
            granted,
            [
                "repo?collection=app.example.a&collection=app.example.b&action=create",
                "rpc?lxm=app.example.getA&lxm=app.example.getB&aud=*",
            ]
        );
        let granted = GrantedScopes::parse(&granted);
        assert!(granted.allows_repo("app.example.b", RepoAction::Create));
        assert!(!granted.allows_repo("app.example.b", RepoAction::Delete));
        assert!(granted.allows_rpc("app.example.getB", "did:web:api.example.com"));
    }

    /// An `rpc` permission of a set may go to any service or to the one its
    /// `include:` names, and not to one the set names.
    #[tokio::test]
    async fn the_audience_of_a_call_is_any_or_the_one_the_include_names() {
        let lxm = ["app.example.getThing"];
        let permissions = json!([
            {"resource": "rpc", "lxm": lxm, "inheritAud": true},
            {"resource": "rpc", "lxm": lxm, "inheritAud": false, "aud": "*"},
            {"resource": "rpc", "lxm": lxm, "inheritAud": true, "aud": "*"},
            {"resource": "rpc", "lxm": lxm, "aud": "did:web:api.example.com#svc"},
            {"resource": "rpc", "lxm": lxm},
        ]);
        let named = "app.example.access?aud=did:web:localhost%253A8080%23svc";
        let granted = conferred(named, permissions.clone()).await;
        assert_eq!(
            granted,
            [
                "rpc:app.example.getThing?aud=did:web:localhost%253A8080#svc",
                "rpc:app.example.getThing?aud=*",
            ]
        );
        assert!(GrantedScopes::parse(&granted[..1])
            .allows_rpc("app.example.getThing", "did:web:localhost%3A8080#svc"));
        let unnamed = conferred("app.example.access", permissions).await;
        assert_eq!(unnamed, ["rpc:app.example.getThing?aud=*"]);
    }

    /// A permission set naming only a `repo:` grant gives a session that
    /// granted only `include:<nsid>` that grant and no other.
    #[tokio::test]
    async fn a_permission_set_only_grant_restricts_rather_than_failing_open() {
        let resolver = PermissionSetResolver::new();
        let repo = json!({"resource": "repo", "collection": ["app.example.post"]});
        resolver.prime(
            "app.example.access",
            json!({"type": "permission-set", "permissions": [repo]}),
        );
        let granted = [
            "atproto".to_string(),
            "include:app.example.access".to_string(),
        ];
        let expanded = expand_includes(&resolver, &granted).await;
        assert_eq!(expanded[..2], granted);
        let granted = GrantedScopes::parse(&expanded);
        assert!(granted.allows_repo("app.example.post", RepoAction::Create));
        assert!(!granted.allows_repo("app.example.like", RepoAction::Create));
    }

    #[tokio::test]
    async fn expansion_leaves_scopes_that_are_not_includes_alone() {
        let resolver = PermissionSetResolver::new();
        let granted = vec!["atproto".to_string(), "blob:image/*".to_string()];
        assert_eq!(expand_includes(&resolver, &granted).await, granted);
    }

    /// 0016 §Matching: a grant that names no collections has those its space
    /// type declares.
    #[tokio::test]
    async fn a_grant_naming_no_collections_takes_those_its_type_declares() {
        let bare = "space:app.example.forum?authority=*";
        let filled = declared(bare).await;
        assert_eq!(
            filled,
            "space:app.example.forum?authority=*\
             &collection=app.example.post&collection=app.example.reply"
        );
        let grant = SpaceScope::parse(&filled).unwrap();
        assert!(grant.permits_record_write(SpaceAction::Create, "app.example.post"));
        assert!(!grant.permits_record_write(SpaceAction::Create, "app.example.like"));
        for unchanged in [
            "atproto",
            "space:app.example.forum?collection=app.example.other",
            "space:app.example.forum?action=read",
            "space:app.example.forum?action=read_self&manage=create",
            "space:*?authority=*",
            // not declared anywhere: it stays a grant without writes
            "space:invalid.example.forum?authority=*",
        ] {
            assert_eq!(declared(unchanged).await, unchanged);
        }
    }

    #[test]
    fn only_a_lexicon_for_the_name_asked_for_defines_it() {
        let set = json!({"type": "permission-set", "permissions": []});
        let record = |id: &str, def: &str, main: &Value| json!({"id": id, "defs": {def: main}});
        let nsid = "app.example.access";
        assert!(matches!(
            Definition::from_record(nsid, &record(nsid, "main", &set)).unwrap(),
            Definition::PermissionSet { permissions, .. } if permissions.is_empty()
        ));
        for other in [
            record("app.example.other", "main", &set),
            record(nsid, "extra", &set),
            record(nsid, "main", &json!({"type": "record"})),
            json!({}),
        ] {
            assert!(Definition::from_record(nsid, &other).is_err(), "{other}");
        }
        let names = json!(["app.example.post", "app.example.*", "*", 3]);
        let space = json!({"type": "space", "collections": names});
        assert_eq!(
            Definition::from_record(nsid, &record(nsid, "main", &space)).unwrap(),
            Definition::Space(SpaceDeclaration {
                title: None,
                collections: vec!["app.example.post".to_string()],
            })
        );
    }

    #[tokio::test]
    async fn a_name_defined_as_something_else_does_not_resolve() {
        let resolver = PermissionSetResolver::new();
        resolver.prime(
            "app.example.access",
            json!({"type": "permission-set", "permissions": []}),
        );
        resolver.prime("app.example.forum", json!({"type": "space"}));
        let error = resolver.included_set("app.example.forum").await;
        assert_eq!(error.unwrap_err().reason, "not a permission set");
        let error = resolver.space_declaration("app.example.access").await;
        assert_eq!(error.unwrap_err().reason, "not a space type");
    }

    #[tokio::test]
    async fn an_unresolvable_set_confers_nothing_and_is_not_retried_immediately() {
        let resolver = PermissionSetResolver::new();
        // `.invalid` is reserved by RFC 2606 and never resolves.
        let include = "invalid.example.nothing";
        let granted = [format!("include:{include}")];
        assert_eq!(expand_includes(&resolver, &granted).await, granted);
        // The failure is remembered, so the next call is a cache hit rather
        // than another DNS lookup, and it still reports as a failure.
        let error = resolver.included_set(include).await.unwrap_err();
        assert_eq!(error.nsid, include);
        assert_eq!(error.reason, "recent fetch failed");
        assert!(error.to_string().contains(include));
        // Until it is due again.
        resolver.remember(include, None, Duration::ZERO);
        let error = resolver.included_set(include).await.unwrap_err();
        assert_ne!(error.reason, "recent fetch failed");
    }

    /// A lexicon resolved once is answered while it is fetched again, and
    /// when that fails.
    #[tokio::test]
    async fn a_failure_to_fetch_a_lexicon_again_leaves_the_one_known() {
        let nsid = "invalid.example.known";
        for (overdue, fetching) in [(Duration::ZERO, true), (STALE_TTL, false)] {
            let resolver = PermissionSetResolver::new();
            resolver.prime(nsid, json!({"type": "space"}));
            let known = resolver.definition(nsid).await.unwrap();
            resolver.cache().get_mut(nsid).unwrap().expires = Instant::now() - overdue;
            assert_eq!(resolver.definition(nsid).await.unwrap(), known);
            // A fetch still under way holds the cache too.
            assert_eq!(Arc::strong_count(&resolver.cache) == 2, fetching);
            assert!(resolver.cache().get(nsid).unwrap().expires > Instant::now());
            assert_eq!(resolver.definition(nsid).await.unwrap(), known);
        }
    }

    /// 0011 and 0016 set no limits, and anybody can publish a lexicon.
    #[tokio::test]
    async fn what_lexicons_can_take_up_is_limited() {
        let names = |count: usize| -> Vec<String> {
            let label = "x".repeat(59);
            (0..count)
                .map(|n| format!("app.example.{label}{n}"))
                .collect()
        };
        let parse = |main: Value| {
            Definition::from_record("a.b.c", &json!({"id": "a.b.c", "defs": {"main": main}}))
        };
        let space = |count| json!({"type": "space", "collections": names(count)});
        assert!(parse(space(MAX_NAMES)).is_ok());
        assert!(parse(space(MAX_NAMES + 1)).is_err());
        let set = |count| {
            let entry = json!({"resource": "repo", "collection": names(count)});
            json!({"type": "permission-set", "permissions": [entry]})
        };
        assert!(parse(set(MAX_NAMES - 1)).is_ok());
        assert!(parse(set(MAX_NAMES)).is_err());

        let resolver = PermissionSetResolver::new();
        let bare: Vec<String> = (0..3).map(|n| format!("space:app.example.t{n}")).collect();
        for n in 0..3 {
            resolver.prime(&format!("app.example.t{n}"), space(300));
        }
        let mut scopes = bare.clone();
        resolver.declare_collections(&mut scopes).await;
        let filled: Vec<bool> = scopes.iter().zip(&bare).map(|(a, b)| a != b).collect();
        assert_eq!(filled, [true, true, false]);

        let mut late = bare.clone();
        resolver.declare_within(Duration::ZERO, &mut late).await;
        assert_ne!(late[0], bare[0]);
        assert_eq!(late[1..], bare[1..], "no time was left for these");
        assert!(scopes.iter().map(String::len).sum::<usize>() <= MAX_SCOPE_LENGTH);
    }

    #[test]
    fn the_names_remembered_are_bounded() {
        let resolver = PermissionSetResolver::new();
        for n in 0..CACHE_CAPACITY.get() + 5 {
            resolver.remember(&format!("app.example.n{n}"), None, OK_TTL);
        }
        assert_eq!(resolver.cache().len(), CACHE_CAPACITY.get());
    }

    /// The whole chain against the live network: `_lexicon.bulleted.app` TXT,
    /// the DID document, and the record itself.
    ///
    /// Ignored by default because it depends on DNS and someone else's server,
    /// and a test that fails when a third party has an outage is a test people
    /// learn to ignore. Run it with `--ignored` when touching resolution.
    #[tokio::test]
    #[ignore = "requires network and a third-party PDS"]
    async fn resolves_the_real_bulleted_permission_set() {
        let nsid = "app.bulleted.spaceAccess";
        let record: Value = serde_json::from_str(BULLETED_SPACE_ACCESS).unwrap();
        assert_eq!(
            PermissionSetResolver::new().definition(nsid).await.unwrap(),
            Definition::from_record(nsid, &record).unwrap(),
            "the published set no longer matches the vendored fixture"
        );
    }

    #[test]
    fn blank_lexicon_authority_did_env_is_unset() {
        const VAR: &str = "PDS_LEXICON_AUTHORITY_DID";
        let saved = std::env::var(VAR).ok();
        for value in ["", "   ", "\t"] {
            std::env::set_var(VAR, value);
            assert_eq!(
                lexicon_authority_did_override(),
                None,
                "expected {VAR}={value:?} to be unset"
            );
        }
        std::env::set_var(VAR, " did:plc:lexicons ");
        assert_eq!(
            lexicon_authority_did_override().as_deref(),
            Some("did:plc:lexicons")
        );
        match saved {
            Some(value) => std::env::set_var(VAR, value),
            None => std::env::remove_var(VAR),
        }
    }

    #[test]
    fn include_scopes_carry_an_optional_audience() {
        let include = |aud: Option<&str>| IncludeScope {
            nsid: "app.bsky.authViewAll".into(),
            aud: aud.map(str::to_string),
        };
        assert_eq!(
            IncludeScope::parse("app.bsky.authViewAll").unwrap(),
            include(None)
        );
        let service = "did:web:api.bsky.app#bsky_appview";
        for aud in [service, "did:web:api.bsky.app%23bsky_appview"] {
            let parsed = IncludeScope::parse(&format!("app.bsky.authViewAll?aud={aud}"));
            assert_eq!(parsed.unwrap(), include(Some(service)));
        }
        for params in [
            "aud=",
            "aud=*",
            "aud=did:web:api.bsky.app",
            "aud=did:web:api.bsky.app%23",
            "aud=api.bsky.app%23bsky_appview",
            "aud=did:web:a.example%23x&aud=did:web:b.example%23x",
            "lxm=x",
            "aud",
        ] {
            let error = IncludeScope::parse(&format!("app.bsky.authViewAll?{params}"));
            let reason = error.unwrap_err().reason;
            let last = params.split('&').next_back().unwrap();
            assert_eq!(reason, format!("unexpected include parameter: {last}"));
        }
        let error = IncludeScope::parse("not an nsid").unwrap_err();
        assert!(error.reason.starts_with("invalid nsid"), "{error}");
    }
}
