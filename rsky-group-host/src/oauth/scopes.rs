//! atproto permission scopes (`atproto`, `transition:*`, `repo:`, `rpc:`,
//! `blob:`, `space:`) parsed into dimensions so two can be intersected.

use std::collections::BTreeMap;
use std::fmt;

pub const ANY: &str = "*";
const REPO_ACTIONS: &[&str] = &["create", "update", "delete"];
const SPACE_ACTIONS: &[&str] = &["read"];

/// One scope value: `resource[:positional][?key=value&...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub resource: String,
    /// Each dimension's values; the positional value is stored under the
    /// resource's primary dimension.
    pub dims: BTreeMap<String, Vec<String>>,
}

/// The dimension a resource's positional value names, if it has one.
fn primary_dim(resource: &str) -> Option<&'static str> {
    match resource {
        "repo" => Some("collection"),
        "rpc" => Some("lxm"),
        "blob" => Some("accept"),
        "space" => Some("space"),
        "account" => Some("attr"),
        "identity" => Some("attr"),
        "include" => Some("nsid"),
        "transition" => Some("name"),
        _ => None,
    }
}

/// What an absent dimension means: these defaults, or anything.
fn default_values(resource: &str, dim: &str) -> Option<&'static [&'static str]> {
    match (resource, dim) {
        ("repo", "action") => Some(REPO_ACTIONS),
        ("space", "action") => Some(SPACE_ACTIONS),
        _ => None,
    }
}

/// Resources compared whole rather than dimension by dimension.
fn is_opaque(resource: &str) -> bool {
    !matches!(resource, "repo" | "rpc" | "blob" | "space")
}

impl Scope {
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() || value.contains(char::is_whitespace) {
            return None;
        }
        let (head, query) = match value.split_once('?') {
            Some((head, query)) => (head, Some(query)),
            None => (value, None),
        };
        let (resource, positional) = match head.split_once(':') {
            Some((resource, positional)) => (resource, Some(positional)),
            None => (head, None),
        };
        if resource.is_empty() || positional.is_some_and(str::is_empty) {
            return None;
        }
        let mut dims: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(positional) = positional {
            let dim = primary_dim(resource)?;
            dims.entry(dim.to_string())
                .or_default()
                .push(positional.to_string());
        }
        for (key, value) in query_pairs(query.unwrap_or_default())? {
            let values = dims.entry(key).or_default();
            if !values.contains(&value) {
                values.push(value);
            }
        }
        Some(Self {
            resource: resource.to_string(),
            dims,
        })
    }

    fn values(&self, dim: &str) -> Option<Vec<String>> {
        self.dims.get(dim).cloned().or_else(|| {
            default_values(&self.resource, dim)
                .map(|defaults| defaults.iter().map(|v| v.to_string()).collect())
        })
    }

    /// The part of `self` that `granted` allows, if any.
    pub fn intersect(&self, granted: &Scope) -> Option<Scope> {
        if self.resource != granted.resource {
            return None;
        }
        if is_opaque(&self.resource) {
            return (self == granted).then(|| self.clone());
        }
        let mut dims = BTreeMap::new();
        let keys: Vec<&String> = self.dims.keys().chain(granted.dims.keys()).collect();
        for dim in keys {
            if dims.contains_key(dim) {
                continue;
            }
            let values = match (self.values(dim), granted.values(dim)) {
                (Some(requested), Some(allowed)) => intersect_values(dim, &requested, &allowed),
                (Some(only), None) | (None, Some(only)) => only,
                (None, None) => continue,
            };
            if values.is_empty() {
                return None;
            }
            dims.insert(dim.clone(), values);
        }
        Some(Scope {
            resource: self.resource.clone(),
            dims,
        })
    }

    /// Whether `self` grants everything `requested` asks for.
    pub fn covers(&self, requested: &Scope) -> bool {
        let Some(narrowed) = requested.intersect(self) else {
            return false;
        };
        requested
            .dims
            .keys()
            .chain(narrowed.dims.keys())
            .all(|dim| match (requested.values(dim), narrowed.values(dim)) {
                (Some(asked), Some(kept)) => asked.iter().all(|v| kept.contains(v)),
                (None, None) => true,
                _ => false,
            })
    }
}

/// The decoded `key=value` pairs of a query string.
fn query_pairs(query: &str) -> Option<Vec<(String, String)>> {
    let url = reqwest::Url::parse(&format!("scope:?{query}")).ok()?;
    Some(
        url.query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect(),
    )
}

/// Values of `dim` both sides allow, as the requesting side names them.
fn intersect_values(dim: &str, requested: &[String], allowed: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for asked in requested {
        for given in allowed {
            let value = if value_covers(dim, given, asked) {
                Some(asked)
            } else if value_covers(dim, asked, given) {
                Some(given)
            } else {
                None
            };
            if let Some(value) = value {
                if !out.contains(value) {
                    out.push(value.clone());
                }
            }
        }
    }
    out
}

/// Whether the value `outer` includes `inner`: `*` includes everything and a
/// MIME range `type/*` includes every subtype.
fn value_covers(dim: &str, outer: &str, inner: &str) -> bool {
    if outer == inner || outer == ANY || (dim == "accept" && outer == "*/*") {
        return true;
    }
    if dim == "accept" {
        if let (Some(range), Some((kind, _))) = (outer.strip_suffix("/*"), inner.split_once('/')) {
            return range == kind;
        }
    }
    false
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.resource)?;
        let primary = primary_dim(&self.resource);
        let positional = primary.and_then(|dim| match self.dims.get(dim) {
            Some(values) if values.len() == 1 => Some((dim, values[0].as_str())),
            _ => None,
        });
        if let Some((_, value)) = positional {
            write!(f, ":{value}")?;
        }
        let mut query = reqwest::Url::parse("scope:").expect("a static URL");
        for (dim, values) in &self.dims {
            if positional.is_some_and(|(primary, _)| primary == dim) {
                continue;
            }
            for value in values {
                query.query_pairs_mut().append_pair(dim, value);
            }
        }
        if let Some(query) = query.query() {
            write!(f, "?{query}")?;
        }
        Ok(())
    }
}

/// Splits a space-separated scope string.
pub fn split(scope: &str) -> Vec<String> {
    scope.split_ascii_whitespace().map(String::from).collect()
}

/// Each requested scope narrowed to what `granted` allows, in request order;
/// unparseable or ungranted values are dropped.
pub fn intersect(requested: &[String], granted: &[String]) -> Vec<String> {
    let granted: Vec<Scope> = granted.iter().filter_map(|g| Scope::parse(g)).collect();
    let mut out: Vec<String> = Vec::new();
    for asked in requested.iter().filter_map(|r| Scope::parse(r)) {
        for given in &granted {
            if let Some(narrowed) = asked.intersect(given) {
                let narrowed = narrowed.to_string();
                if !out.contains(&narrowed) {
                    out.push(narrowed);
                }
            }
        }
    }
    out
}

/// The spaces the `space:` scopes in `scopes` name.
pub fn spaces(scopes: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for scope in scopes.iter().filter_map(|s| Scope::parse(s)) {
        if scope.resource == "space" {
            for space in scope.dims.get("space").into_iter().flatten() {
                if !out.contains(space) {
                    out.push(space.clone());
                }
            }
        }
    }
    out
}

/// The collections the `space:` and `repo:` scopes in `scopes` reach.
pub fn collections(scopes: &[String], resource: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for scope in scopes.iter().filter_map(|s| Scope::parse(s)) {
        if scope.resource == resource {
            let found = scope
                .dims
                .get("collection")
                .cloned()
                .unwrap_or_else(|| vec![ANY.to_string()]);
            for collection in found {
                if !out.contains(&collection) {
                    out.push(collection);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn parses_and_prints_every_form() {
        for value in [
            "atproto",
            "transition:generic",
            "repo:app.bsky.feed.post?action=create",
            "repo?collection=a.b.c&collection=d.e.f",
            "rpc:app.bsky.feed.getFeed?aud=did%3Aweb%3Aapi.example%23bsky_appview",
            "blob:image/*",
            "space:at%3A%2F%2Fdid%3Aplc%3Ag%2Fspace%2Fx?action=read&action=write",
        ] {
            let scope = Scope::parse(value).unwrap_or_else(|| panic!("{value}"));
            assert_eq!(Scope::parse(&scope.to_string()).unwrap(), scope, "{value}");
        }
        let repo = Scope::parse("repo:app.bsky.feed.post?action=create&action=create").unwrap();
        assert_eq!(repo.dims["collection"], s(&["app.bsky.feed.post"]));
        assert_eq!(repo.dims["action"], s(&["create"]));
        for bad in ["", "repo:", ":x", "a b", "atproto:x"] {
            assert!(Scope::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn opaque_scopes_need_an_exact_match() {
        assert_eq!(
            intersect(
                &s(&["atproto", "transition:generic", "transition:chat.bsky"]),
                &s(&["atproto", "transition:generic"])
            ),
            s(&["atproto", "transition:generic"])
        );
    }

    #[test]
    fn repo_actions_and_collections_narrow() {
        assert_eq!(
            intersect(
                &s(&["repo:app.bsky.feed.post"]),
                &s(&["repo:app.bsky.feed.post?action=create"])
            ),
            s(&["repo:app.bsky.feed.post?action=create"])
        );
        assert_eq!(
            intersect(&s(&["repo:app.bsky.feed.post"]), &s(&["repo:*"])),
            s(&["repo:app.bsky.feed.post"])
        );
        assert_eq!(
            intersect(
                &s(&["repo:*?action=create"]),
                &s(&["repo:app.bsky.feed.like"])
            ),
            s(&["repo:app.bsky.feed.like?action=create"])
        );
        assert!(intersect(&s(&["repo:a.b.c"]), &s(&["repo:d.e.f"])).is_empty());
        assert!(intersect(
            &s(&["repo:a.b.c?action=delete"]),
            &s(&["repo:a.b.c?action=create"])
        )
        .is_empty());
    }

    #[test]
    fn rpc_and_blob_narrow() {
        assert_eq!(
            intersect(
                &s(&["rpc:app.bsky.feed.getFeed?aud=*"]),
                &s(&["rpc:*?aud=did:web:api.example"])
            ),
            s(&["rpc:app.bsky.feed.getFeed?aud=did%3Aweb%3Aapi.example"])
        );
        assert_eq!(
            intersect(&s(&["blob:*/*"]), &s(&["blob:image/*"])),
            s(&["blob:image/*"])
        );
        assert_eq!(
            intersect(&s(&["blob:image/png"]), &s(&["blob:image/*"])),
            s(&["blob:image/png"])
        );
        assert!(intersect(&s(&["blob:video/mp4"]), &s(&["blob:image/*"])).is_empty());
    }

    #[test]
    fn space_scopes_narrow_to_one_space() {
        let space = "space:s1?action=read&action=write";
        let granted = s(&["space:s1?action=read", "space:s2?action=read&action=write"]);
        assert_eq!(
            intersect(&s(&[space]), &granted),
            s(&["space:s1?action=read"])
        );
        assert_eq!(
            intersect(&s(&["space:s1"]), &s(&["space:*?action=read&action=write"])),
            s(&["space:s1?action=read"])
        );
        assert_eq!(spaces(&s(&[space, "atproto", "space:s1"])), s(&["s1"]));
        assert_eq!(
            collections(
                &s(&["space:s1?collection=a.b.c", "space:s1", "repo:d.e.f"]),
                "space"
            ),
            s(&["a.b.c", "*"])
        );
        assert_eq!(collections(&s(&["repo:d.e.f"]), "repo"), s(&["d.e.f"]));
    }

    #[test]
    fn covers_compares_requests() {
        let star = Scope::parse("repo:*").unwrap();
        let post = Scope::parse("repo:app.bsky.feed.post?action=create").unwrap();
        assert!(star.covers(&post));
        assert!(!post.covers(&star));
        assert!(Scope::parse("atproto")
            .unwrap()
            .covers(&Scope::parse("atproto").unwrap()));
        assert!(!Scope::parse("blob:image/*")
            .unwrap()
            .covers(&Scope::parse("blob:*/*").unwrap()));
        assert_eq!(split(" atproto  repo:x "), s(&["atproto", "repo:x"]));
    }
}
