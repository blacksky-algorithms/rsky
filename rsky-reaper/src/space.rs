//! The `com.atproto.space.*` calls a purge service makes, and no others.
//!
//! Five of them read and two write. The service never creates, never updates,
//! and never calls `clearRecords` — which empties a repo, and is not what a
//! purge record asked for even when every record in the repo happens to have
//! one.
//!
//! # Why there are two ways to delete
//!
//! `applyWrites` puts a subject and the instructions naming it in one commit,
//! which is what the service wants: one revision, one notification, one op pair
//! for a syncer to see. But it is **not** idempotent — the guard against
//! deleting an absent record lives in the `deleteRecord` handler, not in the
//! store — so a batch holding one delete of something already gone raises
//! `RecordNotFound` and rolls the entire call back, succeeding writes included.
//!
//! A subject the user already deleted by hand is the ordinary case, so this is
//! routine traffic and not an incident. `deleteRecord` **is** guarded and is
//! idempotent, so a rolled-back batch is re-driven through it one record at a
//! time. The batch is never re-sent unchanged.
//!
//! # Paging by cursor, never by count
//!
//! A lexicon's `limit` maximum bounds what a caller may **ask for**, never what
//! a host must **return**. One of the two implementations this is written
//! against clamps `listRecords` to a tenth of its own lexicon's maximum, so a
//! service that stopped paging when a page came back short of what it requested
//! would silently truncate its own enumeration — which, of everything, is the
//! one thing it must not do, because a purge record never seen is a record
//! never deleted and nothing will ever say so.
//!
//! So every listing here follows the cursor and ignores the page size entirely.
//!
//! # The poll never reads a record body
//!
//! `listRepoOps` inlines record values by default and takes no collection
//! filter, so the cheap path would otherwise stream this service the plaintext
//! of everything its enrollee writes in every space the grant reaches. It is
//! asked for ops without values. An op says that a purge record changed; the
//! record itself is read back from a listing filtered to the purge collection,
//! which is the same call the mandatory re-enumeration already makes.
//!
//! # No response MACs
//!
//! Several of these can authenticate their answers with a MAC, requested by an
//! `Accept-Signature` header. None is asked for. The MAC exists so a reader
//! holding a space credential can satisfy itself that relayed data is genuine;
//! this service reads only its own enrollee's repo, directly from the PDS that
//! issued its session, over TLS. There is nothing the MAC would tell it that
//! the session does not.

use crate::xrpc::{classify, Benign, Failure, Transport, XrpcRequest, XrpcResponse};
use rsky_lexicon::com::atproto::space::{
    ApplyWritesInput, ApplyWritesOp, DeleteRecordInput, ListRecordsOutput, ListSpacesOutput,
    Record, RepoOp, SpaceInfo,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;

/// The most writes one `applyWrites` may carry. The lexicon declares no
/// maximum; the handlers enforce this, and a service clearing a backlog chunks
/// at it.
pub const MAX_WRITES: usize = 200;

/// The most pages one listing will follow before it gives up, unless a
/// deployment says otherwise.
///
/// The repeating-cursor check below catches the obvious way a listing fails to
/// terminate. This catches the rest: a host that advanced its cursor forever
/// would otherwise be followed forever. At a thousand records a page it is
/// more than any real repo holds and far short of forever.
pub const MAX_PAGES: usize = 10_000;

/// What a purge service asks for per page. Hosts may serve less, and the
/// paging does not care.
const PAGE_LIMIT: &str = "1000";

/// The ops a host reports for one repo since a revision.
///
/// Deliberately not the lexicon's output type. That carries a `commit`, whose
/// shape differs between the two generations of the space lexicons, and which
/// a purge service has no use for: verifying it means holding a set hash over
/// every record in the repo, and a service that held one would have turned
/// itself into a copy of its users' private spaces for no reason. Ignoring the
/// field means neither generation can break this call.
#[derive(Debug, Clone, PartialEq, Deserialize, Default)]
pub struct RepoOps {
    #[serde(default)]
    pub ops: Vec<RepoOp>,
    #[serde(default)]
    pub cursor: Option<String>,
}

/// One record, named the way everything that is not a URI names it.
///
/// Ordered so a schedule can key on it: the order is arbitrary but stable,
/// which is what makes a pass over a schedule reproducible.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordRef {
    pub collection: String,
    pub rkey: String,
}

/// `at:space/{authority}/{spaceType}/{skey}`.
///
/// Built only for a grant that pins all three — everything else arrives
/// already formatted, in a listing. `authority` must already be a DID: a
/// reference carrying the literal string `self` fails every call with
/// `SpaceNotFound`, on the one path that has no listing to fall back to.
pub fn space_ref(authority: &str, space_type: &str, skey: &str) -> String {
    format!("at:space/{authority}/{space_type}/{skey}")
}

/// The calls, over whatever can send them.
pub struct SpaceClient<T: Transport> {
    transport: T,
    max_pages: usize,
}

impl<T: Transport> SpaceClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            max_pages: MAX_PAGES,
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Follow fewer pages than [`MAX_PAGES`] before giving up.
    pub fn with_max_pages(mut self, max_pages: usize) -> Self {
        self.max_pages = max_pages;
        self
    }

    async fn call<O: DeserializeOwned>(
        &self,
        pds: &str,
        request: XrpcRequest,
    ) -> Result<O, Failure> {
        let response: XrpcResponse = self.transport.send(pds, request).await?;
        if !response.is_success() {
            return Err(classify(&response));
        }
        serde_json::from_slice(&response.body)
            .map_err(|error| Failure::undecodable(response.status, error.to_string()))
    }

    /// Follow a cursor to the end, collecting every page.
    ///
    /// `benign_empty` is the refusal that means "there is nothing here", which
    /// for a listing is an empty result rather than a failure.
    async fn paged<O, I, F>(
        &self,
        pds: &str,
        build: F,
        take: impl Fn(O) -> (Vec<I>, Option<String>),
        benign_empty: Option<Benign>,
    ) -> Result<Vec<I>, Failure>
    where
        O: DeserializeOwned,
        F: Fn(Option<String>) -> XrpcRequest,
    {
        let mut collected = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..self.max_pages {
            let page: O = match self.call(pds, build(cursor.clone())).await {
                Ok(page) => page,
                Err(failure) if failure.benign() == benign_empty && benign_empty.is_some() => {
                    return Ok(collected)
                }
                Err(failure) => return Err(failure),
            };
            let (items, next) = take(page);
            collected.extend(items);
            match next {
                // A host that keeps handing back the cursor it was given is
                // not making progress, and following it is how a poll becomes
                // an outage.
                Some(next) if Some(&next) == cursor.as_ref() => {
                    return Err(Failure::undecodable(200, "the cursor did not advance"))
                }
                Some(next) => cursor = Some(next),
                None => return Ok(collected),
            }
        }
        Err(Failure::undecodable(
            200,
            format!("a listing ran past {} pages", self.max_pages),
        ))
    }

    /// The spaces the account holds a repo in or is the authority of.
    ///
    /// The filters must be covered by the grant: a narrow grant does not
    /// authorize an unfiltered listing, and this is the first call the service
    /// makes, so getting it wrong is the first thing a bad enrolment does.
    pub async fn list_spaces(
        &self,
        pds: &str,
        space_type: Option<&str>,
        authority: Option<&str>,
    ) -> Result<Vec<SpaceInfo>, Failure> {
        self.paged::<ListSpacesOutput, _, _>(
            pds,
            |cursor| {
                XrpcRequest::get("com.atproto.space.listSpaces")
                    .maybe("spaceType", space_type)
                    .maybe("spaceDid", authority)
                    .maybe("cursor", cursor)
            },
            |page| (page.spaces, page.cursor),
            None,
        )
        .await
    }

    /// Every record of one collection in one repo in one space.
    ///
    /// This is the source of truth for the schedule, and it is run on a bounded
    /// cycle rather than only at startup: a host may truncate its operation
    /// log, and in the form this service uses a truncated log is not an error
    /// but a page that is silently short. A service that trusted the cheap
    /// incremental path alone would lose purge records, delete nothing, and
    /// look perfectly healthy while doing it.
    pub async fn list_records(
        &self,
        pds: &str,
        space: &str,
        repo: &str,
        collection: &str,
    ) -> Result<Vec<Record>, Failure> {
        self.paged::<ListRecordsOutput, _, _>(
            pds,
            |cursor| {
                XrpcRequest::get("com.atproto.space.listRecords")
                    .param("space", space)
                    .param("repo", repo)
                    .param("collection", collection)
                    .param("limit", PAGE_LIMIT)
                    .maybe("cursor", cursor)
            },
            |page| (page.records, page.cursor),
            // An account that has not written into this space yet has no repo
            // in it. That is the ordinary state before a first write, not a
            // fault, and one implementation reports it where another answers
            // an empty listing.
            Some(Benign::NoRepoYet),
        )
        .await
    }

    /// The operations on one repo since a revision — the cheap path between
    /// re-enumerations, and never a replacement for one.
    pub async fn list_repo_ops(
        &self,
        pds: &str,
        space: &str,
        repo: &str,
        since: Option<&str>,
    ) -> Result<Vec<RepoOp>, Failure> {
        self.paged::<RepoOps, _, _>(
            pds,
            |cursor| {
                XrpcRequest::get("com.atproto.space.listRepoOps")
                    .param("space", space)
                    .param("repo", repo)
                    .param("limit", PAGE_LIMIT)
                    // Without this the host inlines the body of every record
                    // in the op log, and this call has no collection filter --
                    // so the default hands the service the plaintext of
                    // everything the enrollee writes anywhere the grant
                    // reaches. It needs to know *which* purge records changed,
                    // never what any other record says.
                    .param("excludeValues", "true")
                    .maybe("since", since)
                    .maybe("cursor", cursor)
            },
            |page| (page.ops, page.cursor),
            Some(Benign::NoRepoYet),
        )
        .await
    }

    /// Re-read a subject to check a `cid` guard.
    ///
    /// `Ok(None)` means the record is not there, which for something about to
    /// be purged is the wanted outcome reached by another route.
    pub async fn get_record_cid(
        &self,
        pds: &str,
        space: &str,
        repo: &str,
        subject: &RecordRef,
    ) -> Result<Option<String>, Failure> {
        #[derive(Deserialize)]
        struct Output {
            #[serde(default)]
            cid: Option<String>,
        }
        let request = XrpcRequest::get("com.atproto.space.getRecord")
            .param("space", space)
            .param("repo", repo)
            .param("collection", &subject.collection)
            .param("rkey", &subject.rkey);
        match self.call::<Output>(pds, request).await {
            Ok(output) => Ok(output.cid),
            Err(failure) if failure.benign() == Some(Benign::RecordNotFound) => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    /// Delete records, in one repo in one space, in one commit.
    ///
    /// `repo` is always the enrollee's own DID, because it must be: a write
    /// names the repo it targets and the handler refuses anything that is not
    /// the authenticated account. There is no delegated writing into somebody
    /// else's permissioned repo, which is what makes "purge anybody else's
    /// records" impossible rather than merely forbidden.
    pub async fn delete(
        &self,
        pds: &str,
        space: &str,
        repo: &str,
        records: &[RecordRef],
    ) -> Result<(), Failure> {
        if records.is_empty() {
            return Ok(());
        }
        if records.len() > MAX_WRITES {
            return Err(Failure::bug(format!(
                "{} writes in one batch, which is more than the {MAX_WRITES} a commit may carry",
                records.len()
            )));
        }
        let input = ApplyWritesInput {
            space: space.to_string(),
            repo: repo.to_string(),
            validate: None,
            writes: records
                .iter()
                .map(|record| ApplyWritesOp {
                    r#type: Some("com.atproto.space.applyWrites#delete".to_string()),
                    action: String::new(),
                    collection: record.collection.clone(),
                    rkey: Some(record.rkey.clone()),
                    value: None,
                })
                .collect(),
        };
        let body = serde_json::to_vec(&input)
            .map_err(|error| Failure::bug(format!("applyWrites would not serialize: {error}")))?;
        let request = XrpcRequest::post("com.atproto.space.applyWrites", body);
        let response = self.transport.send(pds, request).await?;
        if response.is_success() {
            return Ok(());
        }
        match classify(&response) {
            // `applyWrites` is **not** idempotent, and this is the one place
            // it matters. The guard against deleting an absent record lives in
            // the `deleteRecord` handler, not in the store, so a batch holding
            // such a delete raises `RecordNotFound` and rolls the whole call
            // back: nothing in it was deleted, including the writes that would
            // have succeeded.
            //
            // The case is ordinary rather than exotic -- a subject the user
            // deleted by hand, or another service winning the race -- so it is
            // routine and not an incident. The batch is never sent again;
            // the records are re-driven one at a time through `deleteRecord`,
            // which is handler-guarded and is idempotent. Probing each one
            // with `getRecord` first would cost a request on every delete and
            // would still race.
            failure if failure.benign() == Some(Benign::RecordNotFound) => {
                tracing::debug!(space, "batch rolled back; re-driving");
                self.delete_each(pds, space, repo, records).await
            }
            failure => Err(failure),
        }
    }

    /// Re-drive a rolled-back batch, one record at a time, in the order the
    /// batch carried: the subject before the instructions naming it.
    ///
    /// These calls are not atomic with each other. Subject first means a
    /// failure part-way leaves an orphaned purge record, which the next pass
    /// clears harmlessly; the other order leaves a subject with nothing left
    /// to delete it and nothing that will ever notice.
    async fn delete_each(
        &self,
        pds: &str,
        space: &str,
        repo: &str,
        records: &[RecordRef],
    ) -> Result<(), Failure> {
        for record in records {
            self.delete_one(pds, space, repo, record).await?;
        }
        Ok(())
    }

    /// Delete one record.
    ///
    /// Idempotent, unlike `applyWrites`: the handler checks whether the record
    /// is there and answers success if it is not.
    async fn delete_one(
        &self,
        pds: &str,
        space: &str,
        repo: &str,
        record: &RecordRef,
    ) -> Result<(), Failure> {
        let input = DeleteRecordInput {
            space: space.to_string(),
            repo: repo.to_string(),
            collection: record.collection.clone(),
            rkey: record.rkey.clone(),
            // No published lexicon declares this field, and an undeclared
            // input is silently ignored by a host that does not implement it.
            // A guard sent this way would not degrade to *no guard*; it would
            // degrade to believed-safe-and-in-fact-unguarded, which is worse
            // than never having asked.
            swap_record: None,
        };
        let body = serde_json::to_vec(&input)
            .map_err(|error| Failure::bug(format!("deleteRecord would not serialize: {error}")))?;
        let request = XrpcRequest::post("com.atproto.space.deleteRecord", body);
        let response = self.transport.send(pds, request).await?;
        if response.is_success() {
            return Ok(());
        }
        match classify(&response) {
            // Already gone is the outcome, reached by another route.
            failure if failure.benign() == Some(Benign::RecordNotFound) => Ok(()),
            failure => Err(failure),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xrpc::tests::FakeTransport;
    use crate::xrpc::{Disposition, Method};
    use serde_json::json;

    const PDS: &str = "https://pds.example.com";
    const SPACE: &str = "at:space/did:plc:alice/community.blacksky.status/close-friends";
    const ALICE: &str = "did:plc:alice";
    const PURGE: &str = "community.blacksky.purge.record";
    const TEXT: &str = "community.blacksky.status.text";

    fn client(replies: Vec<Result<XrpcResponse, Failure>>) -> SpaceClient<FakeTransport> {
        SpaceClient::new(FakeTransport::new(replies))
    }

    fn param<'a>(request: &'a XrpcRequest, key: &str) -> Option<&'a str> {
        request
            .query
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn a_pinned_space_reference_is_built_from_its_parts() {
        assert_eq!(
            space_ref(ALICE, "community.blacksky.status", "close-friends"),
            "at:space/did:plc:alice/community.blacksky.status/close-friends"
        );
    }

    #[tokio::test]
    async fn listing_spaces_passes_only_the_filters_it_was_given() {
        let client = client(vec![FakeTransport::ok(json!({ "spaces": [] }))]);
        client
            .list_spaces(PDS, Some("community.blacksky.status"), None)
            .await
            .expect("should list");
        let calls = client.transport.taken();
        assert_eq!(calls[0].nsid, "com.atproto.space.listSpaces");
        assert_eq!(calls[0].method, Method::Get);
        assert_eq!(
            param(&calls[0], "spaceType"),
            Some("community.blacksky.status")
        );
        assert_eq!(param(&calls[0], "spaceDid"), None);
    }

    /// The page size is never assumed: a short page with a cursor is followed,
    /// which is the whole defence against a host that serves fewer records
    /// than its own lexicon's maximum.
    #[tokio::test]
    async fn a_listing_follows_the_cursor_however_short_the_pages_are() {
        let page = |rkey: &str, cursor: Option<&str>| {
            let mut body = json!({
                "records": [{ "collection": PURGE, "rkey": rkey, "cid": "bafy" }]
            });
            if let Some(cursor) = cursor {
                body["cursor"] = json!(cursor);
            }
            FakeTransport::ok(body)
        };
        let client = client(vec![
            page("one", Some("c1")),
            page("two", Some("c2")),
            page("three", None),
        ]);
        let records = client
            .list_records(PDS, SPACE, ALICE, PURGE)
            .await
            .expect("should list");
        assert_eq!(records.len(), 3);
        let calls = client.transport.taken();
        assert_eq!(calls.len(), 3);
        assert_eq!(param(&calls[0], "cursor"), None);
        assert_eq!(param(&calls[1], "cursor"), Some("c1"));
        assert_eq!(param(&calls[2], "cursor"), Some("c2"));
        assert_eq!(param(&calls[0], "collection"), Some(PURGE));
    }

    /// A host that keeps handing back the cursor it was given is not making
    /// progress, and following it would turn a poll into an outage.
    #[tokio::test]
    async fn a_cursor_that_does_not_advance_is_refused_rather_than_followed() {
        let page = FakeTransport::ok(json!({ "records": [], "cursor": "stuck" }));
        let client = client(vec![page.clone(), page]);
        let failure = client
            .list_records(PDS, SPACE, ALICE, PURGE)
            .await
            .expect_err("should refuse");
        assert!(failure.to_string().contains("did not advance"));
    }

    /// The ordinary state before an account's first write into a space. One
    /// implementation reports it, another answers an empty listing, and a
    /// service must accept either and distinguish neither.
    #[tokio::test]
    async fn a_repo_that_does_not_exist_yet_lists_as_empty() {
        let reports_it = client(vec![FakeTransport::err(400, "RepoNotFound")]);
        let records = reports_it
            .list_records(PDS, SPACE, ALICE, PURGE)
            .await
            .expect("should be empty, not an error");
        assert!(records.is_empty());

        let answers_empty = client(vec![FakeTransport::ok(json!({ "records": [] }))]);
        assert!(answers_empty
            .list_records(PDS, SPACE, ALICE, PURGE)
            .await
            .expect("should be empty")
            .is_empty());
    }

    /// The other way a listing can fail to terminate: a cursor that advances
    /// every time and never ends.
    #[tokio::test]
    async fn a_listing_that_never_ends_is_given_up_on() {
        let page =
            |n: usize| FakeTransport::ok(json!({ "records": [], "cursor": format!("c{n}") }));
        let client = SpaceClient::new(FakeTransport::new((0..10).map(page).collect::<Vec<_>>()))
            .with_max_pages(3);
        let failure = client
            .list_records(PDS, SPACE, ALICE, PURGE)
            .await
            .expect_err("should give up");
        assert!(failure.to_string().contains("ran past 3 pages"));
        assert_eq!(client.transport.taken().len(), 3, "and stops there");
    }

    #[tokio::test]
    async fn a_refused_guard_read_keeps_its_classification() {
        let client = client(vec![FakeTransport::err(400, "RepoTakendown")]);
        let failure = client
            .get_record_cid(
                PDS,
                SPACE,
                ALICE,
                &RecordRef {
                    collection: "c.d.e".to_string(),
                    rkey: "f".to_string(),
                },
            )
            .await
            .expect_err("should fail");
        assert_eq!(failure.disposition, Disposition::Pause);
    }

    #[tokio::test]
    async fn listing_spaces_does_not_treat_a_missing_repo_as_empty() {
        let client = client(vec![FakeTransport::err(400, "RepoNotFound")]);
        let failure = client
            .list_spaces(PDS, None, None)
            .await
            .expect_err("a listing of spaces has no repo to be missing");
        assert_eq!(failure.benign(), Some(Benign::NoRepoYet));
    }

    #[tokio::test]
    async fn repo_ops_are_read_without_the_commit_either_generation_carries() {
        let client = client(vec![FakeTransport::ok(json!({
            "ops": [
                { "rev": "3m2k", "collection": PURGE, "rkey": "a", "cid": "bafy", "prev": null },
                { "rev": "3m2l", "collection": PURGE, "rkey": "b", "cid": null, "prev": "bafy" },
            ],
            "commit": { "ver": 1, "rev": "3m2l", "anything": "a shape this does not read" },
        }))]);
        let ops = client
            .list_repo_ops(PDS, SPACE, ALICE, Some("3m2j"))
            .await
            .expect("should read");
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[1].cid, None, "a null cid is a delete");
        assert_eq!(param(&client.transport.taken()[0], "since"), Some("3m2j"));
    }

    #[tokio::test]
    async fn repo_ops_without_a_since_ask_from_the_beginning() {
        let client = client(vec![FakeTransport::ok(json!({ "ops": [] }))]);
        client
            .list_repo_ops(PDS, SPACE, ALICE, None)
            .await
            .expect("should read");
        assert_eq!(param(&client.transport.taken()[0], "since"), None);
    }

    /// `listRepoOps` has no collection filter and `excludeValues` defaults to
    /// `false`, so the default streams the service the plaintext of every
    /// record the enrollee writes in every space the grant covers — which it
    /// has no business holding and no use for. The op says *that* a purge
    /// record changed; the body is read back from a filtered listing.
    #[tokio::test]
    async fn polling_never_asks_for_the_bodies_of_records() {
        let client = client(vec![FakeTransport::ok(json!({ "ops": [] }))]);
        client
            .list_repo_ops(PDS, SPACE, ALICE, None)
            .await
            .expect("should read");
        assert_eq!(
            param(&client.transport.taken()[0], "excludeValues"),
            Some("true"),
            "the default is false, so it has to be asked for"
        );
    }

    #[tokio::test]
    async fn getting_a_record_returns_its_cid_and_names_the_subject_by_parts() {
        let client = client(vec![FakeTransport::ok(json!({
            "uri": "at:space/…/community.blacksky.status.text/self",
            "cid": "bafyguard",
            "value": { "text": "the service never keeps this" },
        }))]);
        let subject = RecordRef {
            collection: "community.blacksky.status.text".to_string(),
            rkey: "self".to_string(),
        };
        let cid = client
            .get_record_cid(PDS, SPACE, ALICE, &subject)
            .await
            .expect("should read");
        assert_eq!(cid.as_deref(), Some("bafyguard"));
        let calls = client.transport.taken();
        assert_eq!(
            param(&calls[0], "collection"),
            Some("community.blacksky.status.text")
        );
        assert_eq!(param(&calls[0], "rkey"), Some("self"));
    }

    /// A subject that is already gone is the outcome the service wanted,
    /// reached by another route.
    #[tokio::test]
    async fn a_subject_that_is_already_gone_reads_as_absent_rather_than_failing() {
        let client = client(vec![FakeTransport::err(400, "RecordNotFound")]);
        let cid = client
            .get_record_cid(
                PDS,
                SPACE,
                ALICE,
                &RecordRef {
                    collection: "c.d.e".to_string(),
                    rkey: "f".to_string(),
                },
            )
            .await
            .expect("absent is not a failure");
        assert_eq!(cid, None);
    }

    #[tokio::test]
    async fn deleting_sends_one_commit_naming_both_records() {
        let client = client(vec![FakeTransport::ok(json!({ "results": [{}, {}] }))]);
        let records = vec![
            RecordRef {
                collection: "community.blacksky.status.text".to_string(),
                rkey: "self".to_string(),
            },
            RecordRef {
                collection: PURGE.to_string(),
                rkey: "3m2kqf7u1c3d".to_string(),
            },
        ];
        client
            .delete(PDS, SPACE, ALICE, &records)
            .await
            .expect("should delete");
        let calls = client.transport.taken();
        assert_eq!(calls.len(), 1, "one commit, not two calls");
        assert_eq!(calls[0].nsid, "com.atproto.space.applyWrites");
        let input: serde_json::Value =
            serde_json::from_slice(calls[0].body.as_ref().expect("a body")).expect("json");
        assert_eq!(input["repo"], json!(ALICE));
        assert_eq!(input["space"], json!(SPACE));
        assert_eq!(input["writes"].as_array().expect("writes").len(), 2);
        assert_eq!(
            input["writes"][0]["$type"],
            json!("com.atproto.space.applyWrites#delete")
        );
        assert_eq!(input["writes"][1]["rkey"], json!("3m2kqf7u1c3d"));
        assert!(
            input["writes"][0].get("value").is_none(),
            "a delete carries no value"
        );
    }

    #[tokio::test]
    async fn deleting_nothing_sends_nothing() {
        let client = client(vec![]);
        client.delete(PDS, SPACE, ALICE, &[]).await.expect("no-op");
        assert!(client.transport.taken().is_empty());
    }

    #[tokio::test]
    async fn a_batch_larger_than_a_commit_may_carry_is_a_bug_in_this_service() {
        let client = client(vec![]);
        let records: Vec<RecordRef> = (0..=MAX_WRITES)
            .map(|n| RecordRef {
                collection: PURGE.to_string(),
                rkey: format!("r{n}"),
            })
            .collect();
        let failure = client
            .delete(PDS, SPACE, ALICE, &records)
            .await
            .expect_err("should refuse before sending");
        assert_eq!(failure.disposition, Disposition::Permanent);
        assert!(failure.to_string().contains("ServiceBug"));
        assert!(client.transport.taken().is_empty(), "nothing was sent");
    }

    /// Already gone is still success — but not for free. Even a batch of one
    /// is rolled back rather than ignored, so reaching that answer costs the
    /// fallback call.
    #[tokio::test]
    async fn deleting_an_already_absent_record_succeeds_through_the_fallback() {
        let client = client(vec![
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::err(400, "RecordNotFound"),
        ]);
        client
            .delete(
                PDS,
                SPACE,
                ALICE,
                &[RecordRef {
                    collection: PURGE.to_string(),
                    rkey: "gone".to_string(),
                }],
            )
            .await
            .expect("already gone is success");
        let sent = client.transport.taken();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].nsid, "com.atproto.space.deleteRecord");
    }

    /// `applyWrites` is **not** idempotent. A batch holding a delete of a
    /// record that is not there raises `RecordNotFound` and rolls the whole
    /// call back, so nothing in it was deleted — including the writes that
    /// would have succeeded. The records must be re-driven one at a time
    /// through `deleteRecord`, which is handler-guarded and is idempotent.
    #[tokio::test]
    async fn a_rolled_back_batch_is_re_driven_one_record_at_a_time() {
        let client = client(vec![
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::ok(json!({})),
            FakeTransport::ok(json!({})),
        ]);
        let records = [
            RecordRef {
                collection: TEXT.to_string(),
                rkey: "self".to_string(),
            },
            RecordRef {
                collection: PURGE.to_string(),
                rkey: "3m2kqf7u2c3dk".to_string(),
            },
        ];
        client
            .delete(PDS, SPACE, ALICE, &records)
            .await
            .expect("the fallback completes what the batch did not");

        let sent = client.transport.taken();
        assert_eq!(sent.len(), 3, "the batch, then one deleteRecord per record");
        assert_eq!(sent[0].nsid, "com.atproto.space.applyWrites");
        for (request, record) in sent[1..].iter().zip(records.iter()) {
            assert_eq!(request.nsid, "com.atproto.space.deleteRecord");
            assert_eq!(request.method, Method::Post);
            let body: serde_json::Value =
                serde_json::from_slice(request.body.as_ref().expect("a body")).expect("json");
            assert_eq!(body["space"], SPACE);
            assert_eq!(body["repo"], ALICE);
            assert_eq!(body["collection"], record.collection);
            assert_eq!(body["rkey"], record.rkey);
            assert!(
                body.get("swapRecord").is_none(),
                "no undeclared compare-and-delete"
            );
        }
    }

    /// The order is the one the batch carried: the subject before the
    /// instructions that name it. Two `deleteRecord` calls are not atomic, and
    /// a crash between them must leave the recoverable half.
    #[tokio::test]
    async fn the_fallback_keeps_the_subject_first() {
        let client = client(vec![
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::ok(json!({})),
            FakeTransport::ok(json!({})),
        ]);
        client
            .delete(
                PDS,
                SPACE,
                ALICE,
                &[
                    RecordRef {
                        collection: TEXT.to_string(),
                        rkey: "self".to_string(),
                    },
                    RecordRef {
                        collection: PURGE.to_string(),
                        rkey: "3m2kqf7u2c3dk".to_string(),
                    },
                ],
            )
            .await
            .expect("the fallback completes it");
        let sent = client.transport.taken();
        let collection = |request: &XrpcRequest| -> String {
            let body: serde_json::Value =
                serde_json::from_slice(request.body.as_ref().expect("a body")).expect("json");
            body["collection"]
                .as_str()
                .expect("a collection")
                .to_string()
        };
        assert_eq!(collection(&sent[1]), TEXT);
        assert_eq!(collection(&sent[2]), PURGE);
    }

    /// A record already gone is the outcome reached by another route, and
    /// through `deleteRecord` it is a no-op rather than an error. The fallback
    /// therefore finishes even when every record in it has gone.
    #[tokio::test]
    async fn the_fallback_tolerates_a_record_that_is_already_gone() {
        let client = client(vec![
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::ok(json!({})),
        ]);
        client
            .delete(
                PDS,
                SPACE,
                ALICE,
                &[
                    RecordRef {
                        collection: TEXT.to_string(),
                        rkey: "self".to_string(),
                    },
                    RecordRef {
                        collection: PURGE.to_string(),
                        rkey: "3m2kqf7u2c3dk".to_string(),
                    },
                ],
            )
            .await
            .expect("an absent record is a no-op through deleteRecord");
        assert_eq!(client.transport.taken().len(), 3);
    }

    /// The fallback is one attempt, not a second batch. A refusal that is not
    /// about an absent record still means what it meant.
    #[tokio::test]
    async fn a_refusal_during_the_fallback_is_reported() {
        let client = client(vec![
            FakeTransport::err(400, "RecordNotFound"),
            FakeTransport::err(400, "RepoTakendown"),
        ]);
        let failure = client
            .delete(
                PDS,
                SPACE,
                ALICE,
                &[
                    RecordRef {
                        collection: TEXT.to_string(),
                        rkey: "self".to_string(),
                    },
                    RecordRef {
                        collection: PURGE.to_string(),
                        rkey: "3m2kqf7u2c3dk".to_string(),
                    },
                ],
            )
            .await
            .expect_err("the account is not writable");
        assert_eq!(failure.disposition, Disposition::Pause);
        assert_eq!(
            client.transport.taken().len(),
            2,
            "it stops at the refusal rather than carrying on"
        );
    }

    #[tokio::test]
    async fn a_refused_delete_keeps_its_classification() {
        let client = client(vec![FakeTransport::err(400, "RepoTakendown")]);
        let failure = client
            .delete(
                PDS,
                SPACE,
                ALICE,
                &[RecordRef {
                    collection: PURGE.to_string(),
                    rkey: "x".to_string(),
                }],
            )
            .await
            .expect_err("should fail");
        assert_eq!(failure.disposition, Disposition::Pause);
    }

    #[tokio::test]
    async fn a_body_that_will_not_decode_is_retryable_rather_than_fatal() {
        let client = client(vec![Ok(XrpcResponse {
            status: 200,
            body: b"not json".to_vec(),
            retry_after: None,
        })]);
        let failure = client
            .list_spaces(PDS, None, None)
            .await
            .expect_err("should fail");
        assert!(failure.is_retryable());
    }

    #[tokio::test]
    async fn a_transport_failure_reaches_the_caller_unchanged() {
        let client = client(vec![Err(Failure::transport("connection refused"))]);
        let failure = client
            .list_spaces(PDS, None, None)
            .await
            .expect_err("should fail");
        assert!(failure.to_string().contains("connection refused"));
    }

    #[tokio::test]
    async fn every_call_goes_to_the_pds_it_was_given() {
        let client = client(vec![FakeTransport::ok(json!({ "spaces": [] }))]);
        client
            .list_spaces(PDS, None, None)
            .await
            .expect("should list");
        let calls = client.transport.calls.lock().expect("lock");
        assert_eq!(calls[0].0, PDS);
    }
}
