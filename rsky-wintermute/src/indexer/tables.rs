//! Where each collection's records are indexed.

use rsky_syntax::aturi::AtUri;

/// Tables holding rows keyed by a record's URI, per collection ("table",
/// "uri column"). The record's own row comes first.
pub const COLLECTION_TABLES: [(&str, &[(&str, &str)]); 17] = [
    (
        "app.bsky.feed.post",
        &[
            ("post", "uri"),
            ("feed_item", "uri"),
            ("quote", "uri"),
            ("post_embed_image", "\"postUri\""),
            ("post_embed_video", "\"postUri\""),
        ],
    ),
    (
        "app.bsky.feed.repost",
        &[("repost", "uri"), ("feed_item", "uri")],
    ),
    ("app.bsky.feed.like", &[("\"like\"", "uri")]),
    ("app.bsky.graph.follow", &[("follow", "uri")]),
    ("app.bsky.graph.block", &[("actor_block", "uri")]),
    ("app.bsky.actor.profile", &[("profile", "uri")]),
    ("app.bsky.graph.list", &[("list", "uri")]),
    ("app.bsky.graph.listitem", &[("list_item", "uri")]),
    ("app.bsky.graph.listblock", &[("list_block", "uri")]),
    ("app.bsky.feed.threadgate", &[("thread_gate", "uri")]),
    ("app.bsky.feed.postgate", &[("post_gate", "uri")]),
    ("app.bsky.feed.generator", &[("feed_generator", "uri")]),
    ("app.bsky.labeler.service", &[("labeler", "uri")]),
    ("app.bsky.graph.starterpack", &[("starter_pack", "uri")]),
    ("app.bsky.graph.verification", &[("verification", "uri")]),
    (
        "community.lexicon.calendar.event",
        &[("calendar_event", "uri")],
    ),
    (
        "community.lexicon.calendar.rsvp",
        &[("calendar_rsvp", "uri")],
    ),
];

#[must_use]
pub fn collection_tables(collection: &str) -> &'static [(&'static str, &'static str)] {
    COLLECTION_TABLES
        .iter()
        .find(|(known, _)| *known == collection)
        .map_or(&[], |(_, tables)| *tables)
}

/// The collection of a record's AT URI.
#[must_use]
pub fn uri_collection(uri: &str) -> Option<String> {
    let collection = AtUri::new(uri.to_owned(), None).ok()?.get_collection();
    (!collection.is_empty()).then_some(collection)
}
