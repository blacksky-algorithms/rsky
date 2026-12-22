//! Edits, deletes and late arrivals of graph records through every path that writes them, against a live Postgres (`DATABASE_URL`).

use super::IndexerManager;
use super::graph::{self, Mode};
use crate::reconcile::prune::{Indexed, prune};
use crate::reconcile::{GateMode, Provenance, Source};
use crate::types::{IndexJob, WriteAction};
use deadpool_postgres::{Client, Pool};
use serde_json::{Value, json};

const OLD: &str = "2026-01-01T00:00:00.000Z";
const NEW: &str = "2026-02-01T00:00:00.000Z";
const COLLECTIONS: [&str; 4] = [
    "app.bsky.graph.follow",
    "app.bsky.graph.block",
    "app.bsky.graph.listitem",
    "app.bsky.graph.listblock",
];

/// A way a job reaches the tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Path {
    Single,
    Batch,
    BulkLoad,
}

const PATHS: [Path; 3] = [Path::Single, Path::Batch, Path::BulkLoad];

fn pool() -> Pool {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned());
    crate::config::create_pg_pool(&url, crate::config::pg_pool_config(12)).unwrap()
}

/// One author with their own accounts to point at, emptied on creation.
struct Author {
    pool: Pool,
    client: Client,
    did: String,
    path: Path,
    skip_boilerplate: bool,
}

impl Author {
    async fn new(pool: &Pool, name: &str, path: Path, skip_boilerplate: bool) -> Self {
        let did = format!("did:plc:graph-{name}-{path:?}-{skip_boilerplate}").to_lowercase();
        let client = pool.get().await.unwrap();
        for (table, column) in [
            ("follow", "creator"),
            ("actor_block", "creator"),
            ("list_item", "creator"),
            ("list_block", "creator"),
            ("notification", "author"),
            ("record", "did"),
            ("profile_agg", "did"),
            ("wintermute.graph_revision", "uri"),
            ("wintermute.graph_export", "did"),
            ("wintermute.graph_duplicate", "uri"),
            ("wintermute.did_progress", "did"),
            ("wintermute.did_generation", "did"),
        ] {
            client
                .execute(
                    &format!("DELETE FROM {table} WHERE strpos({column}, $1) > 0"),
                    &[&did],
                )
                .await
                .unwrap();
        }
        Self {
            pool: pool.clone(),
            client,
            did,
            path,
            skip_boilerplate,
        }
    }

    fn target(&self, name: &str) -> String {
        format!("{}-{name}", self.did)
    }

    fn uri(&self, collection: &str, rkey: &str) -> String {
        format!("at://{}/{collection}/{rkey}", self.did)
    }

    fn record(&self, collection: &str, target: &str) -> Value {
        let target = self.target(target);
        match collection {
            "app.bsky.graph.listitem" => json!({
                "subject": target,
                "list": format!("at://{}/app.bsky.graph.list/{target}", self.did),
                "createdAt": OLD,
            }),
            "app.bsky.graph.listblock" => json!({
                "subject": format!("at://{target}/app.bsky.graph.list/l"),
                "createdAt": OLD,
            }),
            _ => json!({"subject": target, "createdAt": OLD}),
        }
    }

    fn job(
        &self,
        action: WriteAction,
        collection: &str,
        rkey: &str,
        target: &str,
        rev: &str,
    ) -> IndexJob {
        let record =
            (!matches!(action, WriteAction::Delete)).then(|| self.record(collection, target));
        IndexJob {
            uri: self.uri(collection, rkey),
            cid: format!("cid-{target}-{rev}"),
            action,
            record,
            indexed_at: NEW.to_owned(),
            rev: rev.to_owned(),
            provenance: Some(Provenance {
                generation: None,
                source: Source::Firehose { seq: 1 },
            }),
        }
    }

    /// The create that a repo export at `rev` yields for a record whose CID is `cid`.
    fn export(&self, collection: &str, target: &str, cid: &str, rev: &str) -> IndexJob {
        IndexJob {
            cid: cid.to_owned(),
            provenance: Some(Provenance {
                generation: None,
                source: Source::Direct,
            }),
            ..self.job(WriteAction::Create, collection, "r", target, rev)
        }
    }

    async fn apply(&self, jobs: Vec<IndexJob>) {
        for result in self.try_apply(jobs, GateMode::Normal).await {
            result.unwrap();
        }
    }

    async fn try_apply(
        &self,
        jobs: Vec<IndexJob>,
        mode: GateMode,
    ) -> Vec<Result<(), crate::types::WintermuteError>> {
        if self.path == Path::Single {
            let mut results = Vec::new();
            for job in &jobs {
                results.push(
                    IndexerManager::process_job_with(
                        &self.pool,
                        job,
                        self.skip_boilerplate,
                        mode.clone(),
                    )
                    .await,
                );
            }
            return results;
        }
        let keyed: Vec<(Vec<u8>, IndexJob)> = jobs
            .into_iter()
            .enumerate()
            .map(|(i, job)| (i.to_string().into_bytes(), job))
            .collect();
        let (mut results, _) = IndexerManager::process_jobs_batch_with(
            &self.pool,
            &keyed,
            self.path == Path::BulkLoad,
            self.skip_boilerplate,
            mode,
        )
        .await;
        assert_eq!(results.len(), keyed.len());
        results.sort_by(|a, b| a.0.cmp(&b.0));
        results.into_iter().map(|(_, result)| result).collect()
    }

    /// The CID and everything the row points at.
    async fn row(&self, collection: &str, rkey: &str) -> Option<(String, String)> {
        let (table, columns) = match collection {
            "app.bsky.graph.follow" => ("follow", "\"subjectDid\""),
            "app.bsky.graph.block" => ("actor_block", "\"subjectDid\""),
            "app.bsky.graph.listitem" => ("list_item", "\"subjectDid\" || ' ' || \"listUri\""),
            _ => ("list_block", "\"subjectUri\""),
        };
        self.client
            .query_opt(
                &format!("SELECT cid, {columns} FROM {table} WHERE uri = $1"),
                &[&self.uri(collection, rkey)],
            )
            .await
            .unwrap()
            .map(|row| (row.get(0), row.get(1)))
    }

    fn expected(&self, collection: &str, target: &str, cid: &str) -> (String, String) {
        let record = self.record(collection, target);
        let mut points_at = record["subject"].as_str().unwrap().to_owned();
        if let Some(list) = record.get("list").and_then(Value::as_str) {
            points_at = format!("{points_at} {list}");
        }
        (cid.to_owned(), points_at)
    }

    /// Checks the row, and the `record` row where the collection keeps one.
    async fn assert_holds(&self, collection: &str, held: Option<(&str, &str)>) {
        let context = format!(
            "{collection} {:?} skip={}",
            self.path, self.skip_boilerplate
        );
        let expected = held.map(|(target, cid)| self.expected(collection, target, cid));
        assert_eq!(self.row(collection, "r").await, expected, "{context}");
        let recorded: Option<String> = self
            .client
            .query_opt(
                "SELECT cid FROM record WHERE uri = $1",
                &[&self.uri(collection, "r")],
            )
            .await
            .unwrap()
            .map(|row| row.get(0));
        let keeps_record =
            !(self.skip_boilerplate && crate::config::boilerplate_collection(collection));
        let expected = held.map(|(_, cid)| cid.to_owned()).filter(|_| keeps_record);
        assert_eq!(recorded, expected, "{context} record");
    }

    async fn remembered(&self, collection: &str) -> Option<String> {
        self.client
            .query_opt(
                "SELECT rev FROM wintermute.graph_revision WHERE uri = $1",
                &[&self.uri(collection, "r")],
            )
            .await
            .unwrap()
            .map(|row| row.get(0))
    }

    /// The rkey and CID of every stored duplicate.
    async fn duplicates(&self) -> Vec<(String, String)> {
        self.client
            .query(
                "SELECT split_part(uri, '/', 5), cid FROM wintermute.graph_duplicate \
                 WHERE creator = $1 ORDER BY uri",
                &[&self.did],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect()
    }

    /// Checks which record is indexed for each target, which are stored as duplicates, and that a follow is counted once.
    async fn assert_relationships(
        &self,
        collection: &str,
        indexed: &[(&str, &str)],
        duplicates: &[&str],
    ) {
        let context = format!(
            "{collection} {:?} skip={}",
            self.path, self.skip_boilerplate
        );
        for (rkey, target) in indexed {
            let (_, points_at) = self.expected(collection, target, "");
            let row = self.row(collection, rkey).await;
            assert_eq!(row.map(|row| row.1), Some(points_at), "{context} {rkey}");
        }
        let remembered: Vec<String> = self
            .duplicates()
            .await
            .into_iter()
            .map(|(rkey, _)| rkey)
            .collect();
        assert_eq!(remembered, duplicates, "{context}");
        for rkey in duplicates {
            assert_eq!(self.row(collection, rkey).await, None, "{context} {rkey}");
        }
        if collection == graph::FOLLOW.collection && self.path != Path::BulkLoad {
            let follows = i64::try_from(indexed.len()).unwrap();
            assert_eq!(
                self.counts(&self.did).await,
                Some((follows, 0)),
                "{context}"
            );
            for target in ["a", "b"] {
                let followers = indexed.iter().filter(|(_, held)| *held == target).count();
                let counted = self.counts(&self.target(target)).await;
                assert_eq!(
                    counted.map_or(0, |counts| counts.1),
                    i64::try_from(followers).unwrap(),
                    "{context} {target}"
                );
            }
        }
    }

    /// `(followsCount, followersCount)`, or `None` without a row.
    async fn counts(&self, did: &str) -> Option<(i64, i64)> {
        self.client
            .query_opt(
                "SELECT \"followsCount\", \"followersCount\" FROM profile_agg WHERE did = $1",
                &[&did],
            )
            .await
            .unwrap()
            .map(|row| (row.get(0), row.get(1)))
    }

    async fn notified(&self) -> Vec<String> {
        self.client
            .query(
                "SELECT did FROM notification WHERE author = $1 ORDER BY did",
                &[&self.did],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.get(0))
            .collect()
    }
}

/// Runs `check` for every path, record setting and collection.
async fn everywhere<F>(name: &str, check: F)
where
    F: AsyncFn(Author, &'static str),
{
    let pool = pool();
    for path in PATHS {
        for skip_boilerplate in [false, true] {
            for collection in COLLECTIONS {
                let kind = collection.rsplit('.').next().unwrap();
                let author =
                    Author::new(&pool, &format!("{name}-{kind}"), path, skip_boilerplate).await;
                check(author, collection).await;
            }
        }
    }
}

use WriteAction::{Create, Delete, Update};

#[tokio::test]
async fn a_newer_edit_replaces_the_row() {
    everywhere("edit", async |author, collection| {
        author
            .apply(vec![author.job(Create, collection, "r", "a", "3a")])
            .await;
        author
            .assert_holds(collection, Some(("a", "cid-a-3a")))
            .await;
        assert_eq!(author.remembered(collection).await, None);

        author
            .apply(vec![author.job(Update, collection, "r", "b", "3b")])
            .await;
        author
            .assert_holds(collection, Some(("b", "cid-b-3b")))
            .await;
        assert_eq!(author.remembered(collection).await.as_deref(), Some("3b"));
    })
    .await;
}

#[tokio::test]
async fn an_older_edit_is_refused() {
    everywhere("stale", async |author, collection| {
        author
            .apply(vec![author.job(Create, collection, "r", "a", "3a")])
            .await;
        author
            .apply(vec![author.job(Update, collection, "r", "c", "3c")])
            .await;
        author
            .apply(vec![author.job(Update, collection, "r", "b", "3b")])
            .await;
        author
            .assert_holds(collection, Some(("c", "cid-c-3c")))
            .await;
        assert_eq!(author.remembered(collection).await.as_deref(), Some("3c"));
    })
    .await;
}

#[tokio::test]
async fn a_late_create_does_not_bring_back_a_deleted_record() {
    everywhere("late", async |author, collection| {
        // A delete can be the first event seen for a record.
        author
            .apply(vec![author.job(Delete, collection, "r", "a", "3b")])
            .await;
        author
            .apply(vec![author.job(Create, collection, "r", "a", "3a")])
            .await;
        author.assert_holds(collection, None).await;

        author
            .apply(vec![author.job(Create, collection, "r", "c", "3c")])
            .await;
        author
            .assert_holds(collection, Some(("c", "cid-c-3c")))
            .await;
        author
            .apply(vec![author.job(Delete, collection, "r", "a", "3b")])
            .await;
        author
            .assert_holds(collection, Some(("c", "cid-c-3c")))
            .await;

        author
            .apply(vec![author.job(Delete, collection, "r", "c", "3d")])
            .await;
        author.assert_holds(collection, None).await;
        author
            .apply(vec![author.job(Update, collection, "r", "c", "3c")])
            .await;
        author.assert_holds(collection, None).await;
        assert_eq!(author.remembered(collection).await.as_deref(), Some("3d"));
    })
    .await;
}

#[tokio::test]
async fn an_old_export_does_not_undo_an_edit_or_a_delete() {
    everywhere("export", async |author, collection| {
        author
            .apply(vec![author.export(collection, "a", "v1", "3b")])
            .await;
        author
            .apply(vec![author.job(Update, collection, "r", "c", "3c")])
            .await;
        author
            .apply(vec![author.export(collection, "a", "v1", "3b")])
            .await;
        author
            .assert_holds(collection, Some(("c", "cid-c-3c")))
            .await;

        author
            .apply(vec![author.job(Delete, collection, "r", "c", "3d")])
            .await;
        author
            .apply(vec![author.export(collection, "c", "cid-c-3c", "3c")])
            .await;
        author.assert_holds(collection, None).await;
    })
    .await;
}

#[tokio::test]
async fn the_newest_of_two_exports_wins_in_either_order() {
    everywhere("exports", async |author, collection| {
        author
            .apply(vec![author.export(collection, "b", "v2", "3f")])
            .await;
        author
            .apply(vec![author.export(collection, "a", "v1", "3b")])
            .await;
        author.assert_holds(collection, Some(("b", "v2"))).await;
        author
            .apply(vec![author.export(collection, "c", "v3", "3g")])
            .await;
        author.assert_holds(collection, Some(("c", "v3"))).await;
        // Replacing a row is an edit, however it was learned of.
        assert_eq!(author.remembered(collection).await.as_deref(), Some("3g"));
    })
    .await;
}

#[tokio::test]
async fn repeat_delivery_changes_nothing() {
    everywhere("repeat", async |author, collection| {
        let events = [
            author.job(Create, collection, "r", "a", "3a"),
            author.job(Update, collection, "r", "b", "3b"),
        ];
        for _ in 0..2 {
            for event in &events {
                author.apply(vec![event.clone()]).await;
            }
            author
                .assert_holds(collection, Some(("b", "cid-b-3b")))
                .await;
        }
        let gone = author.job(Delete, collection, "r", "b", "3c");
        for event in [&gone, &gone, &events[0], &events[1]] {
            author.apply(vec![event.clone()]).await;
        }
        author.assert_holds(collection, None).await;
        if collection == graph::FOLLOW.collection && author.path != Path::BulkLoad {
            assert_eq!(author.counts(&author.did).await, Some((0, 0)));
            assert_eq!(author.counts(&author.target("a")).await, Some((0, 0)));
            assert_eq!(author.counts(&author.target("b")).await, Some((0, 0)));
        }
    })
    .await;
}

#[tokio::test]
async fn one_batch_keeps_the_newest_version_of_a_record() {
    everywhere("together", async |author, collection| {
        for (first, second) in [(0, 1), (1, 0)] {
            let versions = [
                author.job(Create, collection, "r", "a", "3a"),
                author.job(Update, collection, "r", "b", "3b"),
            ];
            author
                .apply(vec![versions[first].clone(), versions[second].clone()])
                .await;
            author
                .assert_holds(collection, Some(("b", "cid-b-3b")))
                .await;
            assert_eq!(author.remembered(collection).await.as_deref(), Some("3b"));
            author
                .client
                .execute(
                    "DELETE FROM wintermute.graph_revision WHERE strpos(uri, $1) > 0",
                    &[&author.did],
                )
                .await
                .unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn counts_move_only_when_a_follow_changes() {
    let pool = pool();
    for path in PATHS {
        let author = Author::new(&pool, "counts", path, true).await;
        let follow = graph::FOLLOW.collection;
        let (a, b) = (author.target("a"), author.target("b"));
        let counted = path != Path::BulkLoad;
        let at = |follows, followers| counted.then_some((follows, followers));

        author
            .apply(vec![author.job(Create, follow, "r", "a", "3a")])
            .await;
        assert_eq!(author.counts(&author.did).await, at(1, 0));
        assert_eq!(author.counts(&a).await, at(0, 1));
        assert_eq!(
            author.notified().await,
            if counted { vec![a.clone()] } else { vec![] }
        );

        // Same subject, new version.
        author
            .apply(vec![author.job(Update, follow, "r", "a", "3b")])
            .await;
        assert_eq!(author.counts(&author.did).await, at(1, 0));
        assert_eq!(author.counts(&a).await, at(0, 1));

        author
            .apply(vec![author.job(Update, follow, "r", "b", "3c")])
            .await;
        assert_eq!(author.counts(&author.did).await, at(1, 0));
        assert_eq!(author.counts(&a).await, at(0, 0));
        assert_eq!(author.counts(&b).await, at(0, 1));

        // A refused write neither counts nor notifies.
        let notified = author.notified().await;
        author
            .apply(vec![author.job(Update, follow, "r", "c", "3b")])
            .await;
        assert_eq!(author.counts(&author.did).await, at(1, 0));
        assert_eq!(author.counts(&author.target("c")).await, None);
        assert_eq!(author.notified().await, notified);

        author
            .apply(vec![author.job(Delete, follow, "r", "b", "3d")])
            .await;
        author
            .apply(vec![author.job(Delete, follow, "r", "b", "3d")])
            .await;
        assert_eq!(author.counts(&author.did).await, at(0, 0));
        assert_eq!(author.counts(&b).await, at(0, 0));
    }
}

#[tokio::test]
async fn only_a_newly_indexed_follow_notifies_its_subject() {
    let pool = pool();
    for path in [Path::Single, Path::Batch] {
        let author = Author::new(&pool, "notify", path, true).await;
        let follow = graph::FOLLOW.collection;
        let [a, c] = ["a", "c"].map(|name| author.target(name));

        author
            .apply(vec![author.job(Create, follow, "r", "a", "3a")])
            .await;
        assert_eq!(author.notified().await, [a.clone()], "{path:?}");

        let edit = author.job(Update, follow, "r", "b", "3b");
        for delivery in ["first", "repeated"] {
            author.apply(vec![edit.clone()]).await;
            assert_eq!(author.notified().await, [a.clone()], "{path:?} {delivery}");
        }

        // An edit can be the first event indexed for a record.
        author
            .apply(vec![author.job(Update, follow, "s", "c", "3c")])
            .await;
        assert_eq!(author.notified().await, [a, c], "{path:?}");
    }
}

#[tokio::test]
async fn a_lost_count_row_is_not_created_negative() {
    let pool = pool();
    let author = Author::new(&pool, "negative", Path::Batch, true).await;
    let follow = graph::FOLLOW.collection;
    author
        .apply(vec![author.job(Create, follow, "r", "a", "3a")])
        .await;
    author
        .client
        .execute(
            "DELETE FROM profile_agg WHERE did = $1",
            &[&author.target("a")],
        )
        .await
        .unwrap();
    author
        .apply(vec![author.job(Delete, follow, "r", "a", "3b")])
        .await;
    assert_eq!(author.counts(&author.did).await, Some((0, 0)));
    assert_eq!(author.counts(&author.target("a")).await, None);
}

#[tokio::test]
async fn an_old_export_does_not_undo_a_delete_and_recreate() {
    everywhere("recreated", async |author, collection| {
        for job in [
            author.job(Create, collection, "r", "a", "3a"),
            author.job(Delete, collection, "r", "a", "3b"),
            author.job(Create, collection, "r", "c", "3d"),
        ] {
            author.apply(vec![job]).await;
        }
        assert_eq!(author.remembered(collection).await.as_deref(), Some("3d"));
        author
            .apply(vec![author.export(collection, "a", "cid-a-3a", "3c")])
            .await;
        author
            .assert_holds(collection, Some(("c", "cid-c-3d")))
            .await;
    })
    .await;
}

#[tokio::test]
async fn an_edit_onto_a_subject_another_record_holds_waits_its_turn() {
    everywhere("taken", async |author, collection| {
        author
            .apply(vec![
                author.job(Create, collection, "other", "b", "3a"),
                author.job(Create, collection, "r", "a", "3a"),
            ])
            .await;
        author
            .assert_relationships(collection, &[("other", "b"), ("r", "a")], &[])
            .await;
        author
            .apply(vec![author.job(Update, collection, "r", "b", "3b")])
            .await;
        author
            .assert_relationships(collection, &[("other", "b")], &["r"])
            .await;
        author
            .apply(vec![author.job(Delete, collection, "other", "b", "3c")])
            .await;
        author
            .assert_relationships(collection, &[("r", "b")], &[])
            .await;
        author
            .assert_holds(collection, Some(("b", "cid-b-3b")))
            .await;
    })
    .await;
}

#[tokio::test]
async fn a_second_record_takes_over_when_the_first_is_edited_away() {
    everywhere("second", async |author, collection| {
        author
            .apply(vec![author.job(Create, collection, "r", "a", "3a")])
            .await;
        // Two at once, and delivered twice.
        for _ in 0..2 {
            author
                .apply(vec![
                    author.job(Create, collection, "s", "a", "3b"),
                    author.job(Create, collection, "t", "a", "3b"),
                ])
                .await;
            author
                .assert_relationships(collection, &[("r", "a")], &["s", "t"])
                .await;
        }
        author
            .apply(vec![author.job(Update, collection, "r", "b", "3c")])
            .await;
        author
            .assert_relationships(collection, &[("r", "b"), ("s", "a")], &["t"])
            .await;
        author
            .apply(vec![
                author.job(Delete, collection, "r", "b", "3d"),
                author.job(Delete, collection, "s", "a", "3d"),
            ])
            .await;
        author
            .assert_relationships(collection, &[("t", "a")], &[])
            .await;
        author
            .apply(vec![author.job(Delete, collection, "t", "a", "3e")])
            .await;
        author.assert_relationships(collection, &[], &[]).await;
    })
    .await;
}

#[tokio::test]
async fn a_remembered_duplicate_follows_its_own_edits_and_delete() {
    everywhere("spare", async |author, collection| {
        for rkey in ["r", "s", "t"] {
            author
                .apply(vec![author.job(Create, collection, rkey, "a", "3a")])
                .await;
        }
        author
            .assert_relationships(collection, &[("r", "a")], &["s", "t"])
            .await;
        author
            .apply(vec![author.job(Delete, collection, "t", "a", "3b")])
            .await;
        author
            .assert_relationships(collection, &[("r", "a")], &["s"])
            .await;

        author
            .apply(vec![author.job(Update, collection, "s", "a", "3c")])
            .await;
        assert_eq!(
            author.duplicates().await,
            [("s".to_owned(), "cid-a-3c".to_owned())]
        );
        // Older than the edit it carries.
        author
            .apply(vec![author.job(Delete, collection, "s", "a", "3b")])
            .await;
        author
            .assert_relationships(collection, &[("r", "a")], &["s"])
            .await;

        author
            .apply(vec![author.job(Update, collection, "s", "b", "3d")])
            .await;
        author
            .assert_relationships(collection, &[("r", "a"), ("s", "b")], &[])
            .await;
        author
            .apply(vec![author.job(Delete, collection, "r", "a", "3e")])
            .await;
        author
            .assert_relationships(collection, &[("s", "b")], &[])
            .await;
    })
    .await;
}

/// The same person can be followed and blocked, or in two lists, at once.
#[tokio::test]
async fn a_duplicate_takes_over_only_its_own_relationship() {
    let pool = pool();
    let author = Author::new(&pool, "apart", Path::Batch, true).await;
    let (follow, block) = (graph::FOLLOW.collection, graph::BLOCK.collection);
    for collection in [follow, block] {
        for rkey in ["r", "s"] {
            author
                .apply(vec![author.job(Create, collection, rkey, "a", "3a")])
                .await;
        }
    }
    author
        .apply(vec![author.job(Delete, follow, "r", "a", "3b")])
        .await;
    assert!(author.row(follow, "s").await.is_some());
    assert_eq!(author.row(block, "s").await, None);
    assert_eq!(author.duplicates().await.len(), 1);

    let item = graph::LIST_ITEM.collection;
    let in_list = |rkey, list: &str| {
        let mut job = author.job(Create, item, rkey, "b", "3a");
        job.record.as_mut().unwrap()["list"] = json!(format!("at://{}/l/{list}", author.did));
        job
    };
    for (rkey, list) in [("r", "one"), ("s", "two"), ("t", "two")] {
        author.apply(vec![in_list(rkey, list)]).await;
    }
    author
        .apply(vec![author.job(Delete, item, "r", "b", "3b")])
        .await;
    assert_eq!(author.row(item, "t").await, None);
    author
        .apply(vec![author.job(Delete, item, "s", "b", "3b")])
        .await;
    assert!(author.row(item, "t").await.is_some());
}

#[tokio::test]
async fn a_takedown_stays_with_its_record() {
    let pool = pool();
    let author = Author::new(&pool, "spare-takedown", Path::Batch, true).await;
    let follow = graph::FOLLOW.collection;
    let taken_down = async || -> Vec<(String, Option<String>)> {
        author
            .client
            .query(
                "SELECT split_part(uri, '/', 5), \"takedownRef\" FROM follow \
                 WHERE creator = $1 ORDER BY uri COLLATE \"C\"",
                &[&author.did],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect()
    };
    author
        .apply(vec![
            author.job(Create, follow, "r", "a", "3a"),
            author.job(Create, follow, "s", "b", "3a"),
        ])
        .await;
    author
        .client
        .execute(
            "UPDATE follow SET \"takedownRef\" = 'ref' WHERE uri = $1",
            &[&author.uri(follow, "r")],
        )
        .await
        .unwrap();
    for rev in ["3b", "3c"] {
        author
            .apply(vec![author.job(Update, follow, "r", "b", rev)])
            .await;
        assert_eq!(taken_down().await, [("s".to_owned(), None)]);
    }
    author
        .apply(vec![author.job(Delete, follow, "s", "b", "3d")])
        .await;
    let held = [("r".to_owned(), Some("ref".to_owned()))];
    assert_eq!(taken_down().await, held);

    // Of two that could take over, the one that was not taken down does.
    author
        .apply(vec![author.job(Create, follow, "s", "c", "3e")])
        .await;
    author
        .apply(vec![author.job(Update, follow, "r", "c", "3e")])
        .await;
    author
        .apply(vec![author.job(Create, follow, "t", "c", "3e")])
        .await;
    author
        .apply(vec![author.job(Delete, follow, "s", "c", "3f")])
        .await;
    assert_eq!(taken_down().await, [("t".to_owned(), None)]);
    // Written again where nothing is in its way, it is still taken down.
    author
        .apply(vec![author.job(Update, follow, "r", "a", "3g")])
        .await;
    let both = [held[0].clone(), ("t".to_owned(), None)];
    assert_eq!(taken_down().await, both);
}

#[tokio::test]
async fn a_remembered_duplicate_is_not_missing_and_is_pruned() {
    everywhere("pruned", async |author, collection| {
        let skip = author.skip_boilerplate;
        for rkey in ["r", "s", "t"] {
            let mut job = author.job(Create, collection, rkey, "a", "3a");
            job.indexed_at = OLD.to_owned();
            author.apply(vec![job]).await;
        }
        let listed = |rkeys: &[&str]| -> Vec<(String, String)> {
            rkeys
                .iter()
                .map(|rkey| (author.uri(collection, rkey), "cid-a-3a".to_owned()))
                .collect()
        };
        let diff = async |rkeys: &[&str]| {
            let repo = listed(rkeys);
            Indexed::load(
                &author.pool,
                &author.did,
                repo.iter().map(|(uri, _)| uri.as_str()),
            )
            .await
            .unwrap()
            .diff(&repo, NEW, skip)
        };
        let everything = diff(&["r", "s", "t"]).await;
        assert!(everything.write.is_empty() && everything.delete.is_empty());

        let absent = diff(&["t"]).await.delete;
        assert_eq!(
            absent,
            [author.uri(collection, "r"), author.uri(collection, "s")]
        );
        let pruned = prune(&author.pool, &author.did, &absent, "3b", NEW, skip)
            .await
            .unwrap();
        assert_eq!((pruned.absent, pruned.remaining), (2, 0));
        assert!(author.row(collection, "t").await.is_some());
        assert!(author.duplicates().await.is_empty());
    })
    .await;
}

#[tokio::test]
async fn a_takedown_outlives_an_edit() {
    let pool = pool();
    let author = Author::new(&pool, "takedown", Path::Batch, true).await;
    let follow = graph::FOLLOW.collection;
    author
        .apply(vec![author.job(Create, follow, "r", "a", "3a")])
        .await;
    let uri = author.uri(follow, "r");
    author
        .client
        .execute(
            "UPDATE follow SET \"takedownRef\" = 'ref' WHERE uri = $1",
            &[&uri],
        )
        .await
        .unwrap();
    author
        .apply(vec![author.job(Update, follow, "r", "b", "3b")])
        .await;
    let row = author
        .client
        .query_one(
            "SELECT cid, \"takedownRef\" FROM follow WHERE uri = $1",
            &[&uri],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "cid-b-3b");
    assert_eq!(row.get::<_, Option<String>>(1).as_deref(), Some("ref"));
}

#[tokio::test]
async fn a_reconciliation_applies_whatever_the_revisions_say() {
    everywhere("force", async |author, collection| {
        author
            .apply(vec![author.job(Update, collection, "r", "b", "3f")])
            .await;
        let mode = GateMode::Workflow("reset".to_owned());
        for result in author
            .try_apply(
                vec![author.job(Create, collection, "r", "a", "3a")],
                mode.clone(),
            )
            .await
        {
            result.unwrap();
        }
        author
            .assert_holds(collection, Some(("a", "cid-a-3a")))
            .await;
        assert_eq!(author.remembered(collection).await.as_deref(), Some("3f"));
        for result in author
            .try_apply(vec![author.job(Delete, collection, "r", "a", "3a")], mode)
            .await
        {
            result.unwrap();
        }
        author.assert_holds(collection, None).await;
    })
    .await;
}

#[tokio::test]
async fn an_edited_row_indexed_before_edits_applied_is_rewritten() {
    let pool = pool();
    for collection in COLLECTIONS {
        let kind = collection.rsplit('.').next().unwrap();
        let author = Author::new(&pool, &format!("heal-{kind}"), Path::Single, true).await;
        author
            .apply(vec![author.job(Create, collection, "r", "a", "3a")])
            .await;
        let uri = author.uri(collection, "r");
        let repo = vec![(uri.clone(), "v2".to_owned())];
        let diff = async || {
            Indexed::load(&pool, &author.did, [uri.as_str()])
                .await
                .unwrap()
                .diff(&repo, NEW, true)
        };
        assert!(diff().await.write.contains(&uri), "{collection}");
        author
            .apply(vec![author.export(collection, "b", "v2", "3b")])
            .await;
        author.assert_holds(collection, Some(("b", "v2"))).await;
        assert!(diff().await.write.is_empty(), "{collection}");

        // A record the export lacks stays gone when its create comes late.
        let pruned = prune(
            &pool,
            &author.did,
            std::slice::from_ref(&uri),
            "3c",
            NEW,
            true,
        )
        .await
        .unwrap();
        assert_eq!((pruned.absent, pruned.remaining), (1, 0));
        author
            .apply(vec![author.job(Create, collection, "r", "a", "3a")])
            .await;
        author.assert_holds(collection, None).await;
    }
}

#[tokio::test]
async fn an_unusable_record_does_not_hold_up_its_batch() {
    let pool = pool();
    for path in PATHS {
        for (collection, field) in [
            ("app.bsky.graph.follow", "subject"),
            ("app.bsky.graph.block", "subject"),
            ("app.bsky.graph.listitem", "subject"),
            ("app.bsky.graph.listitem", "list"),
            ("app.bsky.graph.listblock", "subject"),
        ] {
            let author = Author::new(&pool, &format!("partial-{field}"), path, true).await;
            let mut lacking = author.job(Create, collection, "lacking", "b", "3a");
            lacking.record.as_mut().unwrap()[field] = Value::Null;
            let mut long = author.job(Create, collection, "long", "b", "3a");
            long.record.as_mut().unwrap()[field] = json!("x".repeat(40_000));
            let mut empty = author.job(Create, collection, "empty", "b", "3a");
            empty.record = None;
            let good = author.job(Create, collection, "r", "a", "3a");
            author.apply(vec![lacking, long, empty, good]).await;
            author
                .assert_holds(collection, Some(("a", "cid-a-3a")))
                .await;
            for rkey in ["lacking", "long", "empty"] {
                assert_eq!(author.row(collection, rkey).await, None, "{rkey}");
            }
        }
    }
}

#[tokio::test]
async fn a_failed_write_leaves_nothing_behind() {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned());
    let separator = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{separator}options=-csearch_path%3Dgraph_failed_test,public");
    let pool = crate::config::create_pg_pool(&url, crate::config::pg_pool_config(12)).unwrap();
    pool.get()
        .await
        .unwrap()
        .batch_execute(
            "DROP SCHEMA IF EXISTS graph_failed_test CASCADE; CREATE SCHEMA graph_failed_test; \
             CREATE TABLE graph_failed_test.follow (LIKE public.follow INCLUDING ALL, \
               CHECK (\"subjectDid\" NOT LIKE '%-bad')); \
             CREATE TABLE graph_failed_test.actor_block (LIKE public.actor_block INCLUDING ALL, \
               CHECK (\"subjectDid\" NOT LIKE '%-bad')); \
             CREATE TABLE graph_failed_test.notification (LIKE public.notification INCLUDING ALL, \
               CHECK (did NOT LIKE '%-unnotified'));",
        )
        .await
        .unwrap();
    let author = Author::new(&pool, "failed", Path::Batch, true).await;
    for collection in ["app.bsky.graph.follow", "app.bsky.graph.block"] {
        let bad = author.job(Create, collection, "bad", "bad", "3a");
        let good = author.job(Update, collection, "r", "a", "3a");
        let results = author.try_apply(vec![bad, good], GateMode::Normal).await;
        assert!(results.iter().all(Result::is_err), "{collection}");
        author.assert_holds(collection, None).await;
        assert_eq!(author.remembered(collection).await, None);
    }
    assert_eq!(author.counts(&author.did).await, None);

    let follow = graph::FOLLOW.collection;
    let unnotified = author.job(Create, follow, "r", "unnotified", "3a");
    let results = author.try_apply(vec![unnotified], GateMode::Normal).await;
    assert!(results[0].is_err());
    author.assert_holds(follow, None).await;
    assert_eq!(author.counts(&author.did).await, None);

    author
        .apply(vec![author.job(Create, follow, "r", "a", "3a")])
        .await;
    let pinned = author.uri(follow, "r");
    author
        .client
        .batch_execute(&format!(
            "CREATE TABLE graph_failed_test.pin (uri varchar REFERENCES follow (uri)); \
             INSERT INTO graph_failed_test.pin VALUES ('{pinned}');"
        ))
        .await
        .unwrap();
    let gone = author.job(Delete, follow, "r", "a", "3b");
    let results = author.try_apply(vec![gone], GateMode::Normal).await;
    assert!(results[0].is_err());
    author.assert_holds(follow, Some(("a", "cid-a-3a"))).await;
    assert_eq!(author.remembered(follow).await, None);
    assert_eq!(author.counts(&author.did).await, Some((1, 0)));

    // Deletes of other records in the batch fail first.
    author
        .client
        .batch_execute("CREATE TABLE graph_failed_test.record (uri varchar)")
        .await
        .unwrap();
    let gone = [
        author.job(Delete, "app.bsky.feed.post", "p", "a", "3b"),
        author.job(Delete, follow, "r", "a", "3b"),
    ];
    let results = author.try_apply(gone.to_vec(), GateMode::Normal).await;
    assert!(results.iter().all(Result::is_err));
    assert!(author.row(follow, "r").await.is_some());

    let client = pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO wintermute.reconcile_fence (did, workflow_id) VALUES ($1, 'w') \
             ON CONFLICT DO NOTHING",
            &[&author.did],
        )
        .await
        .unwrap();
    let deferred = author
        .try_apply(
            vec![author.job(Create, "app.bsky.graph.follow", "r", "a", "3a")],
            GateMode::Normal,
        )
        .await;
    assert!(deferred[0].is_err());
    client
        .execute(
            "DELETE FROM wintermute.reconcile_fence WHERE did = $1",
            &[&author.did],
        )
        .await
        .unwrap();
}

const LIST_ITEM: &str = "app.bsky.graph.listitem";

/// An item by `author` that puts their target `a` on a list of `owner`.
fn item_of(author: &Author, owner: &str, action: WriteAction, rkey: &str, rev: &str) -> IndexJob {
    let mut job = author.job(action, LIST_ITEM, rkey, "a", rev);
    let list = author.target("a");
    job.record.as_mut().unwrap()["list"] =
        json!(format!("at://{owner}/app.bsky.graph.list/{list}"));
    job
}

/// Everything stored for one record URI, if anything is.
async fn kept(author: &Author, rkey: &str) -> (bool, bool, bool) {
    let row = author
        .client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM list_item WHERE uri = $1), \
                    EXISTS (SELECT 1 FROM record WHERE uri = $1), \
                    EXISTS (SELECT 1 FROM wintermute.graph_duplicate WHERE uri = $1)",
            &[&author.uri(LIST_ITEM, rkey)],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

#[tokio::test]
async fn an_item_belongs_to_the_owner_of_its_list() {
    let nothing = (false, false, false);
    everywhere("owner", async |author, collection| {
        if collection != LIST_ITEM {
            return;
        }
        let longer = format!("{}-longer", author.did);
        for (at, owner) in ["did:plc:another", longer.as_str(), ""]
            .into_iter()
            .enumerate()
        {
            let rkey = format!("other{at}");
            author
                .apply(vec![item_of(&author, owner, Create, &rkey, "3a")])
                .await;
            assert_eq!(kept(&author, &rkey).await, nothing, "{owner}");
        }
        let remembered: i64 = author
            .client
            .query_one(
                "SELECT count(*) FROM wintermute.graph_revision WHERE strpos(uri, $1) > 0",
                &[&author.did],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(remembered, 0);

        // An edit that moves an item to that list removes the item's previous row.
        for rkey in ["r", "s", "t"] {
            author
                .apply(vec![author.job(Create, LIST_ITEM, rkey, "a", "3a")])
                .await;
        }
        author
            .assert_relationships(LIST_ITEM, &[("r", "a")], &["s", "t"])
            .await;
        let moved = |rkey| item_of(&author, "did:plc:another", Update, rkey, "3c");
        author.apply(vec![moved("t")]).await;
        assert_eq!(kept(&author, "t").await, nothing);
        author
            .assert_relationships(LIST_ITEM, &[("r", "a")], &["s"])
            .await;
        author.apply(vec![moved("r")]).await;
        assert_eq!(kept(&author, "r").await, nothing);
        author
            .assert_relationships(LIST_ITEM, &[("s", "a")], &[])
            .await;
        assert_eq!(author.remembered(LIST_ITEM).await.as_deref(), Some("3c"));

        author
            .apply(vec![author.job(Update, LIST_ITEM, "r", "b", "3b")])
            .await;
        author.assert_holds(LIST_ITEM, None).await;
        author
            .apply(vec![author.job(Update, LIST_ITEM, "r", "b", "3d")])
            .await;
        author
            .assert_holds(LIST_ITEM, Some(("b", "cid-b-3d")))
            .await;
    })
    .await;
}

/// Rows from before the rule: one indexed, one waiting as a duplicate.
#[tokio::test]
async fn items_others_put_on_a_list_give_way_to_its_owners() {
    let pool = pool();
    let owner = Author::new(&pool, "list-owner", Path::Batch, false).await;
    let other = Author::new(&pool, "list-other", Path::Batch, false).await;
    let own = owner.job(Create, LIST_ITEM, "own", "a", "3a");
    let list = own.record.as_ref().unwrap()["list"]
        .as_str()
        .unwrap()
        .to_owned();
    for statement in [
        format!(
            "DELETE FROM list WHERE creator = '{did}'; \
             INSERT INTO list (uri, cid, creator, name, purpose, \"createdAt\", \"indexedAt\") \
             VALUES ('{list}', 'c', '{did}', 'n', 'p', '{OLD}', '{OLD}')",
            did = owner.did
        ),
        format!(
            "INSERT INTO list_item (uri, cid, creator, \"subjectDid\", \"listUri\", \"createdAt\", \"indexedAt\") \
             VALUES ('{uri}', 'c', '{did}', '{subject}', '{list}', '{OLD}', '{OLD}'); \
             INSERT INTO record (uri, cid, did, json, \"indexedAt\") \
             VALUES ('{uri}', 'c', '{did}', '{{}}', '{OLD}')",
            uri = other.uri(LIST_ITEM, "first"),
            did = other.did,
            subject = owner.target("a"),
        ),
        format!(
            "INSERT INTO wintermute.graph_duplicate \
               (uri, cid, creator, subject, list, created_at, indexed_at) \
             VALUES ('{uri}', 'c', '{did}', '{subject}', '{list}', '{OLD}', '{OLD}')",
            uri = other.uri(LIST_ITEM, "second"),
            did = other.did,
            subject = owner.target("a"),
        ),
    ] {
        owner.client.batch_execute(&statement).await.unwrap();
    }
    owner.apply(vec![own.clone()]).await;
    assert_eq!(kept(&owner, "own").await, (false, true, true));

    // Their author's repository still holds them; neither belongs.
    let repo: Vec<(String, String)> = ["first", "second"]
        .map(|rkey| (other.uri(LIST_ITEM, rkey), "c".to_owned()))
        .to_vec();
    let diff = async || {
        Indexed::load(&pool, &other.did, repo.iter().map(|(uri, _)| uri.as_str()))
            .await
            .unwrap()
            .diff(&repo, NEW, false)
    };
    assert_eq!(diff().await.delete, [repo[0].0.clone(), repo[1].0.clone()]);

    let pruned = prune(&pool, &owner.did, &[], "3b", NEW, false)
        .await
        .unwrap();
    assert_eq!((pruned.absent, pruned.evicted), (0, 1));
    assert_eq!(kept(&other, "first").await, (false, false, false));
    assert_eq!(kept(&owner, "own").await, (true, true, false));

    // With the owner's gone, the other's does not take its place.
    owner
        .apply(vec![owner.job(Delete, LIST_ITEM, "own", "a", "3c")])
        .await;
    assert_eq!(kept(&other, "second").await, (false, false, true));
    let pruned = prune(&pool, &other.did, &diff().await.delete, "3b", NEW, false)
        .await
        .unwrap();
    assert_eq!((pruned.absent, pruned.remaining), (1, 0));
    assert_eq!(kept(&other, "second").await, (false, false, false));
}

/// A create read before a delete commits must still see the delete.
#[tokio::test]
async fn writers_of_one_author_take_turns() {
    let pool = pool();
    let author = Author::new(&pool, "turns", Path::Batch, true).await;
    let follow = graph::FOLLOW.collection;
    let mut holder = pool.get().await.unwrap();
    let txn = holder.transaction().await.unwrap();
    txn.execute(
        "SELECT pg_advisory_xact_lock(2, hashtext($1))",
        &[&author.did],
    )
    .await
    .unwrap();

    let create = author.job(Create, follow, "r", "a", "3a");
    let late = tokio::spawn({
        let pool = pool.clone();
        async move { IndexerManager::process_job(&pool, &create, true).await }
    });
    loop {
        let waiting: i64 = author
            .client
            .query_one(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
                 AND classid = 2 AND objid::bigint = (hashtext($1)::bigint & 4294967295)",
                &[&author.did],
            )
            .await
            .unwrap()
            .get(0);
        if waiting > 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    txn.execute(
        "INSERT INTO wintermute.graph_revision (uri, rev) VALUES ($1, '3b')",
        &[&author.uri(follow, "r")],
    )
    .await
    .unwrap();
    txn.commit().await.unwrap();
    late.await.unwrap().unwrap();
    author.assert_holds(follow, None).await;
}

#[tokio::test]
async fn empty_batches_are_no_work() {
    let pool = pool();
    let mut client = pool.get().await.unwrap();
    let mode = Mode {
        count: true,
        force: false,
    };
    let refused = graph::write(&mut client, &graph::FOLLOW, Vec::new(), mode)
        .await
        .unwrap();
    assert_eq!(refused, 0);
    graph::delete(&mut client, &graph::FOLLOW, &[], mode)
        .await
        .unwrap();
}
