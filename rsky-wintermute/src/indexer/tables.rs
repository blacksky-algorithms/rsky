//! Which tables hold each collection's records.
//!
//! Look a collection up with [`tables_for`]:
//!
//! ```
//! use rsky_wintermute::indexer::tables::tables_for;
//!
//! let post = tables_for("app.bsky.feed.post").unwrap();
//! assert_eq!(post.own.name, "post");
//! // Every table to clear when a post is deleted:
//! let names: Vec<&str> = post.all().map(|table| table.name).collect();
//! assert!(names.contains(&"feed_item"));
//! ```

use rsky_syntax::aturi::AtUri;

/// A table with rows that belong to a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordTable {
    /// The table's name as SQL needs it, quoted where it is a keyword.
    pub name: &'static str,
    /// The column holding the record's AT URI.
    pub uri_column: &'static str,
}

/// The tables one collection's records are indexed into.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectionTables {
    /// The collection's NSID.
    pub collection: &'static str,
    /// The table with one row per record, keyed by the record's URI.
    pub own: RecordTable,
    /// Whether an edited record replaces its row there. Where it does not,
    /// the row keeps the CID of the version first indexed.
    pub edit_replaces_own_row: bool,
    /// Tables whose rows exist because of that row and go when it goes.
    pub dependents: &'static [RecordTable],
}

impl CollectionTables {
    /// The collection's own table followed by its dependents.
    pub fn all(&self) -> impl Iterator<Item = &RecordTable> {
        std::iter::once(&self.own).chain(self.dependents)
    }
}

/// Every collection that is indexed into tables beyond `record`.
pub const COLLECTIONS: [CollectionTables; 17] = [
    CollectionTables {
        collection: "app.bsky.feed.post",
        own: RecordTable {
            name: "post",
            uri_column: "uri",
        },
        edit_replaces_own_row: false,
        dependents: &[
            RecordTable {
                name: "feed_item",
                uri_column: "uri",
            },
            RecordTable {
                name: "quote",
                uri_column: "uri",
            },
            RecordTable {
                name: "post_embed_image",
                uri_column: "\"postUri\"",
            },
            RecordTable {
                name: "post_embed_video",
                uri_column: "\"postUri\"",
            },
        ],
    },
    CollectionTables {
        collection: "app.bsky.feed.repost",
        own: RecordTable {
            name: "repost",
            uri_column: "uri",
        },
        edit_replaces_own_row: false,
        dependents: &[RecordTable {
            name: "feed_item",
            uri_column: "uri",
        }],
    },
    CollectionTables {
        collection: "app.bsky.feed.like",
        own: RecordTable {
            name: "\"like\"",
            uri_column: "uri",
        },
        edit_replaces_own_row: false,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.graph.follow",
        own: RecordTable {
            name: "follow",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.graph.block",
        own: RecordTable {
            name: "actor_block",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.actor.profile",
        own: RecordTable {
            name: "profile",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.graph.list",
        own: RecordTable {
            name: "list",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.graph.listitem",
        own: RecordTable {
            name: "list_item",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.graph.listblock",
        own: RecordTable {
            name: "list_block",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.feed.threadgate",
        own: RecordTable {
            name: "thread_gate",
            uri_column: "uri",
        },
        edit_replaces_own_row: false,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.feed.postgate",
        own: RecordTable {
            name: "post_gate",
            uri_column: "uri",
        },
        edit_replaces_own_row: false,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.feed.generator",
        own: RecordTable {
            name: "feed_generator",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.labeler.service",
        own: RecordTable {
            name: "labeler",
            uri_column: "uri",
        },
        edit_replaces_own_row: false,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.graph.starterpack",
        own: RecordTable {
            name: "starter_pack",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "app.bsky.graph.verification",
        own: RecordTable {
            name: "verification",
            uri_column: "uri",
        },
        edit_replaces_own_row: false,
        dependents: &[],
    },
    CollectionTables {
        collection: "community.lexicon.calendar.event",
        own: RecordTable {
            name: "calendar_event",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
    CollectionTables {
        collection: "community.lexicon.calendar.rsvp",
        own: RecordTable {
            name: "calendar_rsvp",
            uri_column: "uri",
        },
        edit_replaces_own_row: true,
        dependents: &[],
    },
];

/// Collections with one record per repository, under the key `self`.
const SELF_KEYED: [&str; 2] = ["app.bsky.actor.profile", "app.bsky.labeler.service"];

/// Whether a record under `rkey` has a row in its collection's own table.
///
/// ```
/// use rsky_wintermute::indexer::tables::has_own_row;
///
/// assert!(has_own_row("app.bsky.labeler.service", "self"));
/// assert!(!has_own_row("app.bsky.labeler.service", "other"));
/// assert!(has_own_row("app.bsky.feed.post", "other"));
/// ```
#[must_use]
pub fn has_own_row(collection: &str, rkey: &str) -> bool {
    rkey == "self" || !SELF_KEYED.contains(&collection)
}

/// The tables `collection` is indexed into, if it has any beyond `record`.
#[must_use]
pub fn tables_for(collection: &str) -> Option<&'static CollectionTables> {
    COLLECTIONS
        .iter()
        .find(|tables| tables.collection == collection)
}

/// The collection of a record's AT URI.
#[must_use]
pub fn uri_collection(uri: &str) -> Option<String> {
    let collection = AtUri::new(uri.to_owned(), None).ok()?.get_collection();
    (!collection.is_empty()).then_some(collection)
}
