//! Writes notifications for space records; whether a recipient may see the record is checked when the notification is read, and only subscribers and those chosen as close friends are also narrowed here to those the space is shared with.

use super::message::{MAX_URI_BYTES, Record};
use super::store::{Audience, audience};
use crate::indexer::bulk::{SUBSCRIBERS, a_day_ago};
use crate::metrics;
use crate::types::WintermuteError;
use deadpool_postgres::Transaction;
use rsky_syntax::aturi::AtUri;
use rsky_syntax::did::ensure_valid_did;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::LazyLock;

const MENTION: &str = "app.bsky.richtext.facet#mention";
const THREADGATE: &str = "app.bsky.feed.threadgate";
/// A reply notifies the authors of its ancestors fewer than this many levels up.
const REPLY_DEPTH: i32 = 5;
/// The most hidden replies read from one threadgate.
const MAX_HIDDEN: usize = 300;

/// Inserts reply notifications between the post `$1`, its ancestors and its stored descendants: the nearest ancestor per recipient, none for a reply that violates the threadgate, none across a hidden reply, none for a recipient already notified of that record.
const REPLIES: &str = "\
WITH RECURSIVE above(uri, creator, parent, height) AS ( \
    SELECT p.uri, p.creator, p.\"replyParent\", 0 FROM space_post p WHERE p.uri = $1 \
  UNION ALL \
    SELECT p.uri, p.creator, p.\"replyParent\", a.height + 1 \
    FROM above a JOIN space_post p ON p.uri = a.parent \
    WHERE a.height + 1 < $2 AND (a.height = 0 OR a.uri <> ALL($3)) \
), below(uri, cid, creator, sort_at, allowed, depth) AS ( \
    SELECT p.uri, p.cid, p.creator, p.\"sortAt\", p.\"violatesThreadGate\" IS NOT TRUE, 0 \
    FROM space_post p WHERE p.uri = $1 \
  UNION ALL \
    SELECT p.uri, p.cid, p.creator, p.\"sortAt\", \
      p.\"violatesThreadGate\" IS NOT TRUE, b.depth + 1 \
    FROM below b JOIN space_post p ON p.\"replyParent\" = b.uri \
    WHERE b.depth + 1 < $2 AND (b.depth = 0 OR b.uri <> ALL($3)) \
) \
INSERT INTO notification \
  (did, author, \"recordUri\", \"recordCid\", reason, \"reasonSubject\", \"sortAt\") \
SELECT DISTINCT ON (a.creator, b.uri) \
  a.creator, b.creator, b.uri, b.cid, 'reply', a.uri, b.sort_at \
FROM below b JOIN above a ON a.height + b.depth BETWEEN 1 AND $2 - 1 \
WHERE a.creator <> b.creator AND b.allowed AND (b.depth = 0 OR a.height = 0 OR NOT $4) \
  AND NOT EXISTS (SELECT 1 FROM notification n \
                  WHERE n.did = a.creator AND n.\"recordUri\" = b.uri) \
ORDER BY a.creator, b.uri, a.height \
ON CONFLICT (did, \"recordUri\", reason) DO NOTHING";

/// Whether `$6` chose the subscriber `a` as a close friend by two follows that still stand, and `a` has not left.
const CHOSEN: &str = "\
AND EXISTS (SELECT 1 FROM space_close_friend c \
  WHERE c.creator = $6::varchar AND c.\"subjectDid\" = a.creator \
    AND EXISTS (SELECT 1 FROM follow f WHERE f.uri = c.\"followUri\" \
                AND f.creator = c.creator AND f.\"subjectDid\" = c.\"subjectDid\") \
    AND EXISTS (SELECT 1 FROM follow f WHERE f.uri = c.\"followedByUri\" \
                AND f.creator = c.\"subjectDid\" AND f.\"subjectDid\" = c.creator)) \
AND NOT EXISTS (SELECT 1 FROM audience_left l \
  WHERE l.\"ownerDid\" = $6::varchar AND l.did = a.creator)";

/// Inserts `subscribed-post` notifications for the post `$2` by `$1` in the audience of `$6`: only to a subscriber who is `$6` or whom `$6` follows and is followed by and who meets `chosen`, since anyone else could not open the post, and to no one already notified of that record.
fn subscribed(chosen: &str) -> String {
    format!(
        "INSERT INTO notification (did, author, \"recordUri\", \"recordCid\", reason, \"sortAt\") \
         SELECT a.creator, s.did, s.uri, s.cid, 'subscribed-post', s.sort_at \
         FROM (VALUES ($1::varchar, $2::varchar, $3::varchar, $4::varchar, $5::bool)) \
           AS s(did, uri, cid, sort_at, is_reply) \
         {SUBSCRIBERS} \
           AND (a.creator = $6::varchar OR ( \
             EXISTS (SELECT 1 FROM follow f \
                     WHERE f.creator = a.creator AND f.\"subjectDid\" = $6::varchar) \
             AND EXISTS (SELECT 1 FROM follow f \
                         WHERE f.creator = $6::varchar AND f.\"subjectDid\" = a.creator) \
             {chosen})) \
           AND NOT EXISTS (SELECT 1 FROM notification n \
                           WHERE n.did = a.creator AND n.\"recordUri\" = s.uri) \
         ON CONFLICT (did, \"recordUri\", reason) DO NOTHING"
    )
}

static SUBSCRIBED_MUTUALS: LazyLock<String> = LazyLock::new(|| subscribed(""));
static SUBSCRIBED_FRIENDS: LazyLock<String> = LazyLock::new(|| subscribed(CHOSEN));

/// Inserts a `close-friend-added` notification from `$2` to `$1` for the record `$3`, if the choice is less than a day old, the follows `$6` and `$7` it names stand, `$1` has not left, and `$1` is not already notified of that record. An older choice notifies no one, so that a resent list does not tell of choices made long ago.
const ADDED: &str = concat!(
    "\
INSERT INTO notification (did, author, \"recordUri\", \"recordCid\", reason, \"sortAt\") \
SELECT $1::varchar, $2::varchar, $3::varchar, $4, 'close-friend-added', $5::varchar \
WHERE $5::varchar > ",
    a_day_ago!(),
    " \
  AND EXISTS (SELECT 1 FROM follow f WHERE f.uri = $6 \
              AND f.creator = $2::varchar AND f.\"subjectDid\" = $1::varchar) \
  AND EXISTS (SELECT 1 FROM follow f WHERE f.uri = $7 \
              AND f.creator = $1::varchar AND f.\"subjectDid\" = $2::varchar) \
  AND NOT EXISTS (SELECT 1 FROM audience_left l \
                  WHERE l.\"ownerDid\" = $2::varchar AND l.did = $1::varchar) \
  AND NOT EXISTS (SELECT 1 FROM notification n \
                  WHERE n.did = $1::varchar AND n.\"recordUri\" = $3::varchar) \
ON CONFLICT (did, \"recordUri\", reason) DO NOTHING"
);

/// Deletes the notifications for `uri` if no record is stored there any more, and stops waiting for a resend of it.
pub async fn forget_gone(txn: &Transaction<'_>, uri: &str) -> Result<(), WintermuteError> {
    let statement = txn
        .prepare_cached(
            "WITH late AS (DELETE FROM wintermute.space_awaited WHERE uri = $1) \
             DELETE FROM notification WHERE \"recordUri\" = $1 \
             AND NOT EXISTS (SELECT 1 FROM space_record WHERE uri = $1)",
        )
        .await?;
    txn.execute(&statement, &[&uri]).await?;
    Ok(())
}

/// Deletes every notification for `uri`.
pub async fn forget_all(txn: &Transaction<'_>, uri: &str) -> Result<(), WintermuteError> {
    let statement = txn
        .prepare_cached("DELETE FROM notification WHERE \"recordUri\" = $1")
        .await?;
    txn.execute(&statement, &[&uri]).await?;
    Ok(())
}

/// A recipient's DID, the notification reason, and the reason subject.
type Told = (String, &'static str, Option<String>);

pub(super) fn author(uri: &str) -> Option<String> {
    AtUri::new(uri.to_owned(), None).ok()?.get_author_did()
}

/// The URI of the threadgate for the thread that starts at the post `root`.
pub(super) fn thread_gate(root: &str) -> String {
    let (post, rkey) = root.rsplit_once('/').unwrap_or_default();
    let (author, _) = post.rsplit_once('/').unwrap_or_default();
    format!("{author}/{THREADGATE}/{rkey}")
}

/// The DIDs a post's facets mention.
pub(super) fn mentions(post: &Value) -> impl Iterator<Item = &str> {
    let facets = post["facets"].as_array();
    let features = facets
        .into_iter()
        .flatten()
        .filter_map(|facet| facet["features"].as_array())
        .flatten();
    features
        .filter(|feature| feature["$type"] == MENTION)
        .filter_map(|feature| feature["did"].as_str())
}

/// The recipients a post names: each mentioned DID, then the quoted post's author; no one twice and never the post's own author.
fn named(record: &Record, quoted: Option<&str>) -> Vec<Told> {
    let mentioned = mentions(&record.value)
        .filter(|did| did.len() <= MAX_URI_BYTES && ensure_valid_did(*did).is_ok())
        .map(|did| (did.to_owned(), "mention", None));
    let quoted = quoted.and_then(|uri| Some((author(uri)?, "quote", Some(uri.to_owned()))));
    let mut told = HashSet::from([record.at.did.clone()]);
    mentioned
        .chain(quoted)
        .filter(|one| told.insert(one.0.clone()))
        .collect()
}

/// Deletes notifications for other versions of the record and keeps those for this CID, so that a replayed record notifies no one twice; a syncer that resends an older version does notify again.
pub async fn forget(txn: &Transaction<'_>, record: &Record) -> Result<(), WintermuteError> {
    let statement = txn
        .prepare_cached("DELETE FROM notification WHERE \"recordUri\" = $1 AND \"recordCid\" <> $2")
        .await?;
    txn.execute(&statement, &[&record.at.uri, &record.cid])
        .await?;
    Ok(())
}

fn count(kind: &str, told: u64) {
    metrics::SPACE_STREAM_NOTIFICATIONS_TOTAL
        .with_label_values(&[kind])
        .inc_by(told);
}

/// The recipients, reasons and reason subjects of `told`, each as a column.
fn columns(told: &[Told]) -> (Vec<&str>, Vec<&str>, Vec<Option<&str>>) {
    let dids = told.iter().map(|one| one.0.as_str()).collect();
    let reasons = told.iter().map(|one| one.1).collect();
    let subjects = told.iter().map(|one| one.2.as_deref()).collect();
    (dids, reasons, subjects)
}

/// Gives `record` the notifications of `from` that it would write itself and deletes the others; a row changes in place, so that no one is notified again.
async fn pass(
    txn: &Transaction<'_>,
    from: &str,
    record: &Record,
    sort_at: &str,
    told: &[Told],
) -> Result<(), WintermuteError> {
    let (dids, reasons, subjects) = columns(told);
    let statement = txn
        .prepare_cached(
            "UPDATE notification n SET \"recordUri\" = $2::varchar, \"recordCid\" = $3, \
               \"sortAt\" = $4, \"reasonSubject\" = told.subject \
             FROM UNNEST($5::varchar[], $6::varchar[], $7::varchar[]) \
               AS told(did, reason, subject) \
             WHERE n.\"recordUri\" = $1 AND n.did = told.did AND n.reason = told.reason \
               AND NOT EXISTS (SELECT 1 FROM notification m \
                               WHERE m.did = n.did AND m.\"recordUri\" = $2)",
        )
        .await?;
    let (to, cid) = (&record.at.uri, &record.cid);
    txn.execute(
        &statement,
        &[&from, to, cid, &sort_at, &dids, &reasons, &subjects],
    )
    .await?;
    forget_all(txn, from).await
}

async fn tell(
    txn: &Transaction<'_>,
    record: &Record,
    sort_at: &str,
    kind: &str,
    told: &[Told],
) -> Result<(), WintermuteError> {
    if told.is_empty() {
        return Ok(());
    }
    let (dids, reasons, subjects) = columns(told);
    let statement = txn
        .prepare_cached(
            "INSERT INTO notification \
               (did, author, \"recordUri\", \"recordCid\", reason, \"reasonSubject\", \"sortAt\") \
             SELECT told.did, $1, $2::varchar, $3, told.reason, told.subject, $4 \
             FROM UNNEST($5::varchar[], $6::varchar[], $7::varchar[]) \
               AS told(did, reason, subject) \
             WHERE NOT EXISTS (SELECT 1 FROM notification n \
                               WHERE n.did = told.did AND n.\"recordUri\" = $2) \
             ON CONFLICT (did, \"recordUri\", reason) DO NOTHING",
        )
        .await?;
    let (at, cid) = (&record.at, &record.cid);
    let told = txn
        .execute(
            &statement,
            &[&at.did, &at.uri, cid, &sort_at, &dids, &reasons, &subjects],
        )
        .await?;
    count(kind, told);
    Ok(())
}

/// The reply URIs hidden by the threadgate of the thread that starts at `root`.
async fn hidden(txn: &Transaction<'_>, root: &str) -> Result<Vec<String>, WintermuteError> {
    let statement = txn
        .prepare_cached("SELECT json FROM space_record WHERE uri = $1")
        .await?;
    let gate = txn.query_opt(&statement, &[&thread_gate(root)]).await?;
    let gate = gate.and_then(|row| serde_json::from_str::<Value>(row.get(0)).ok());
    let hidden = gate
        .as_ref()
        .and_then(|gate| gate["hiddenReplies"].as_array());
    let hidden = hidden.into_iter().flatten().take(MAX_HIDDEN);
    let hidden = hidden.filter_map(Value::as_str);
    let hidden = hidden.filter(|uri| !uri.contains('\0'));
    Ok(hidden.map(str::to_owned).collect())
}

/// Notifies those who asked to hear of the author's posts; only in a space shared with mutuals or close friends, the kinds whose readers are known here.
async fn subscribers(
    txn: &Transaction<'_>,
    record: &Record,
    is_reply: bool,
    sort_at: &str,
) -> Result<(), WintermuteError> {
    let (at, space) = (&record.at, &record.at.space);
    let statement = match audience(space) {
        Some(Audience::Mutuals) => &SUBSCRIBED_MUTUALS,
        Some(Audience::CloseFriends) => &SUBSCRIBED_FRIENDS,
        Some(Audience::Lists) | None => return Ok(()),
    };
    let statement = txn.prepare_cached(statement).await?;
    let told = txn
        .execute(
            &statement,
            &[
                &at.did,
                &at.uri,
                &record.cid,
                &sort_at,
                &is_reply,
                &space.space_did,
            ],
        )
        .await?;
    count("subscribed-post", told);
    Ok(())
}

/// Writes the notifications for a stored post: mentions and quote first, then replies, then subscribers; `root` is the thread's root when the post is a reply.
pub async fn post(
    txn: &Transaction<'_>,
    record: &Record,
    root: Option<&str>,
    quoted: Option<&str>,
    sort_at: &str,
) -> Result<(), WintermuteError> {
    tell(txn, record, sort_at, "named", &named(record, quoted)).await?;
    let hidden = hidden(txn, root.unwrap_or(&record.at.uri)).await?;
    let is_hidden = hidden.contains(&record.at.uri);
    let statement = txn.prepare_cached(REPLIES).await?;
    let told = txn
        .execute(
            &statement,
            &[&record.at.uri, &REPLY_DEPTH, &hidden, &is_hidden],
        )
        .await?;
    count("reply", told);
    subscribers(txn, record, root.is_some(), sort_at).await
}

/// Notifies `subject` that the author of `record` chose them as a close friend by `follows`, the author's follow of them and theirs of the author.
pub async fn chosen(
    txn: &Transaction<'_>,
    record: &Record,
    subject: &str,
    follows: &[String; 2],
    sort_at: &str,
) -> Result<(), WintermuteError> {
    let statement = txn.prepare_cached(ADDED).await?;
    let (at, [follow, followed_by]) = (&record.at, follows);
    let told = txn
        .execute(
            &statement,
            &[
                &subject,
                &at.did,
                &at.uri,
                &record.cid,
                &sort_at,
                follow,
                followed_by,
            ],
        )
        .await?;
    count("close-friend-added", told);
    Ok(())
}

/// Notifies the subject's author of a like or repost with `reasons[0]` and the author of the `via` repost with `reasons[1]`; never the actor, one person only once, and no one whom `from`, the like or repost it replaces, already notified.
pub async fn subject(
    txn: &Transaction<'_>,
    record: &Record,
    reasons: [&'static str; 2],
    subject: &str,
    via: Option<&str>,
    sort_at: &str,
    from: Option<&str>,
) -> Result<(), WintermuteError> {
    let told = |uri: &str, reason| {
        let did = author(uri).filter(|did| *did != record.at.did)?;
        Some((did, reason, Some(uri.to_owned())))
    };
    let of = told(subject, reasons[0]);
    let by = via.and_then(|via| told(via, reasons[1]));
    let by = by.filter(|by| of.as_ref().is_some_and(|of| of.0 != by.0));
    let told: Vec<Told> = of.into_iter().chain(by).collect();
    if let Some(from) = from {
        pass(txn, from, record, sort_at, &told).await?;
    }
    tell(txn, record, sort_at, reasons[0], &told).await
}
