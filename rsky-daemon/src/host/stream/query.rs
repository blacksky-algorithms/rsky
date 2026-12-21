//! Parses a subscriber's query. A query that is not understood is refused, so
//! a subscriber never gets more than it asked for.

use super::log::{Kind, Message};
use crate::types::{Did, Nsid};
use std::collections::HashSet;

const MAX_DIDS: usize = 10_000;
const MAX_PATTERNS: usize = 100;
const MAX_KINDS: usize = 5;

#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub error: &'static str,
    pub message: String,
}

fn invalid(message: impl Into<String>) -> Refused {
    Refused {
        error: "InvalidRequest",
        message: message.into(),
    }
}

/// The messages a subscriber wants. An empty set matches everything.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Filter {
    kinds: Vec<String>,
    dids: HashSet<String>,
    collections: HashSet<String>,
    prefixes: Vec<String>,
    space_types: HashSet<String>,
    max_bytes: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Query {
    pub cursor: Option<i64>,
    pub filter: Filter,
}

impl Query {
    pub fn parse(raw: &str) -> Result<Self, Refused> {
        let mut query = Self::default();
        let filter = &mut query.filter;
        let mut single = HashSet::new();
        let (mut dids, mut collections, mut space_types) = (0, 0, 0);
        for (name, value) in url::form_urlencoded::parse(raw.as_bytes()) {
            let value = value.into_owned();
            let is_single = matches!(&*name, "cursor" | "maxMessageSizeBytes" | "zstdDictionary");
            if is_single && (value.is_empty() || !single.insert(name.to_string())) {
                return Err(invalid(format!("{name} must be one nonempty value")));
            }
            let nsid = |value: &str| {
                let parsed = Nsid::parse(value);
                parsed.map_err(|_| invalid(format!("{name}: {value:?} is not an NSID")))
            };
            match &*name {
                "cursor" => {
                    let cursor = value.parse().ok().filter(|cursor: &i64| *cursor >= 0);
                    let cursor =
                        cursor.ok_or_else(|| invalid("cursor must be a nonnegative integer"))?;
                    query.cursor = Some(cursor);
                }
                "maxMessageSizeBytes" => {
                    let bytes: Result<u32, _> = value.parse();
                    let bytes = bytes.map_err(|_| {
                        invalid("maxMessageSizeBytes must be an unsigned 32-bit integer")
                    })?;
                    filter.max_bytes = bytes as usize;
                }
                "zstdDictionary" => {
                    return Err(match value.parse::<u32>() {
                        Ok(id) if id > 0 => Refused {
                            error: "UnknownZstdDictionary",
                            message: format!("unknown zstd dictionary {id}; none is served"),
                        },
                        _ => invalid("zstdDictionary must be a positive integer"),
                    });
                }
                "kinds" => {
                    let known = ["commit", "sync", "identity", "account", "scope"];
                    if filter.kinds.len() == MAX_KINDS || !known.contains(&&*value) {
                        let message = format!("kinds takes up to {MAX_KINDS} of {known:?}");
                        return Err(invalid(message));
                    }
                    filter.kinds.push(value);
                }
                "dids" => {
                    count(&name, &mut dids, MAX_DIDS)?;
                    Did::parse(&*value)
                        .map_err(|_| invalid(format!("dids: {value:?} is not a DID")))?;
                    filter.dids.insert(value);
                }
                "collections" => {
                    count(&name, &mut collections, MAX_PATTERNS)?;
                    if let Some(head) = value.strip_suffix(".*") {
                        nsid(&format!("{head}.x"))?;
                        filter.prefixes.push(format!("{head}."));
                    } else {
                        nsid(&value)?;
                        filter.collections.insert(value);
                    }
                }
                "spaceTypes" => {
                    count(&name, &mut space_types, MAX_PATTERNS)?;
                    nsid(&value)?;
                    filter.space_types.insert(value);
                }
                _ => return Err(invalid(format!("unsupported parameter {name:?}"))),
            }
        }
        let wants_commits = filter.kinds.is_empty() || filter.kinds.iter().any(|k| k == "commit");
        if collections > 0 && !wants_commits {
            return Err(invalid("collections never apply: kinds leaves out commit"));
        }
        Ok(query)
    }
}

fn count(name: &str, so_far: &mut usize, most: usize) -> Result<(), Refused> {
    *so_far += 1;
    if *so_far > most {
        return Err(invalid(format!("more than {most} values of {name}")));
    }
    Ok(())
}

impl Filter {
    pub fn wants(&self, message: &Message) -> bool {
        let kind = match message.kind {
            Kind::Commit => "commit",
            Kind::Scope => "scope",
            Kind::Account => "account",
        };
        if !self.kinds.is_empty() && !self.kinds.iter().any(|wanted| wanted == kind) {
            return false;
        }
        // A message with no author, such as a deleted space, passes any
        // author filter.
        if let (false, Some(did)) = (self.dids.is_empty(), &message.did) {
            if !self.dids.contains(did) {
                return false;
            }
        }
        if let (false, Some(space)) = (self.space_types.is_empty(), &message.space) {
            let space_type = space.rsplit('/').nth(1).unwrap_or_default();
            if !self.space_types.contains(space_type) {
                return false;
            }
        }
        match &message.collection {
            Some(collection) if !(self.collections.is_empty() && self.prefixes.is_empty()) => {
                self.collections.contains(collection)
                    || self
                        .prefixes
                        .iter()
                        .any(|head| collection.starts_with(head))
            }
            _ => true,
        }
    }

    pub fn fits(&self, frame: &str) -> bool {
        self.max_bytes == 0 || frame.len() <= self.max_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_not_understood_is_refused() {
        let many = |one: &str, times: usize| vec![one; times].join("&");
        for raw in [
            "wantedDids=did:plc:a".to_string(),
            "wantedCollections=a.b.c".into(),
            "requireHello=true".into(),
            "compress=true".into(),
            "cursor=".into(),
            "cursor=1&cursor=1".into(),
            "cursor=-1".into(),
            "cursor=now".into(),
            "maxMessageSizeBytes=4294967296".into(),
            "zstdDictionary=0".into(),
            "zstdDictionary=one".into(),
            "kinds=post".into(),
            many("kinds=commit", 6),
            "dids=alice.test".into(),
            many("dids=did:plc:a", 10_001),
            "collections=post".into(),
            "collections=post.*".into(),
            many("collections=a.b.c", 101),
            "collections=a.b.c&kinds=account".into(),
            "spaceTypes=".into(),
            "spaceTypes=a.b.*".into(),
            many("spaceTypes=a.b.c", 101),
        ] {
            let refused = Query::parse(&raw).unwrap_err();
            assert_eq!(refused.error, "InvalidRequest", "{raw:.80}");
        }
        let refused = Query::parse("zstdDictionary=7").unwrap_err();
        assert_eq!(refused.error, "UnknownZstdDictionary");
        assert_eq!(Query::parse("").unwrap(), Query::default());
        let most = [
            many("kinds=commit", 5),
            many("dids=did:plc:a", 10_000),
            many("collections=a.b.*", 100),
            many("spaceTypes=a.b.c", 100),
        ];
        let query = Query::parse(&format!("cursor=0&{}", most.join("&"))).unwrap();
        assert_eq!(query.cursor, Some(0));
    }
}
