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
    /// Tables whose rows exist because of that row and go when it goes.
    pub dependents: &'static [RecordTable],
}

impl CollectionTables {
    /// The collection's own table followed by its dependents.
    pub fn all(&self) -> impl Iterator<Item = &RecordTable> {
        std::iter::once(&self.own).chain(self.dependents)
    }
}

const fn keyed_by_uri(name: &'static str) -> RecordTable {
    RecordTable {
        name,
        uri_column: "uri",
    }
}

const fn keyed_by_post_uri(name: &'static str) -> RecordTable {
    RecordTable {
        name,
        uri_column: "\"postUri\"",
    }
}

const fn only(collection: &'static str, table: &'static str) -> CollectionTables {
    CollectionTables {
        collection,
        own: keyed_by_uri(table),
        dependents: &[],
    }
}

/// Every collection that is indexed into tables beyond `record`.
pub const COLLECTIONS: [CollectionTables; 17] = [
    CollectionTables {
        collection: "app.bsky.feed.post",
        own: keyed_by_uri("post"),
        dependents: &[
            keyed_by_uri("feed_item"),
            keyed_by_uri("quote"),
            keyed_by_post_uri("post_embed_image"),
            keyed_by_post_uri("post_embed_video"),
        ],
    },
    CollectionTables {
        collection: "app.bsky.feed.repost",
        own: keyed_by_uri("repost"),
        dependents: &[keyed_by_uri("feed_item")],
    },
    only("app.bsky.feed.like", "\"like\""),
    only("app.bsky.graph.follow", "follow"),
    only("app.bsky.graph.block", "actor_block"),
    only("app.bsky.actor.profile", "profile"),
    only("app.bsky.graph.list", "list"),
    only("app.bsky.graph.listitem", "list_item"),
    only("app.bsky.graph.listblock", "list_block"),
    only("app.bsky.feed.threadgate", "thread_gate"),
    only("app.bsky.feed.postgate", "post_gate"),
    only("app.bsky.feed.generator", "feed_generator"),
    only("app.bsky.labeler.service", "labeler"),
    only("app.bsky.graph.starterpack", "starter_pack"),
    only("app.bsky.graph.verification", "verification"),
    only("community.lexicon.calendar.event", "calendar_event"),
    only("community.lexicon.calendar.rsvp", "calendar_rsvp"),
];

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
