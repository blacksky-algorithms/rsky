//! Fenced reconciliation of one actor's downstream state against its
//! repository, and the admission rules every writer applies so that stale
//! work can never undo a reconciliation.
//!
//! Every writer takes a shared per-actor advisory lock before it checks the
//! fence; a reconcile takes the exclusive lock, so a writer cannot check
//! "no fence", pause, and commit after the fence is installed. Work is
//! admitted only above the actor's persisted boundary and only from the
//! actor's current acquisition generation.

pub mod direct;
pub mod frontier;
pub mod prune;
pub mod refresh;
pub mod workflow;

use crate::types::WintermuteError;
use deadpool_postgres::{Client, Pool};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Everything reconciliation persists lives in its own schema, beside the
/// appview's.
pub const SCHEMA_DDL: &str = "\
BEGIN;
SELECT pg_advisory_xact_lock(hashtext('wintermute.schema'));
CREATE SCHEMA IF NOT EXISTS wintermute;
CREATE TABLE IF NOT EXISTS wintermute.did_progress (
    did text PRIMARY KEY,
    max_rev text NOT NULL,
    last_commit_cid text,
    last_commit_rev text,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS wintermute.did_generation (
    did text PRIMARY KEY,
    generation bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS wintermute.reconcile_fence (
    did text PRIMARY KEY,
    workflow_id text NOT NULL,
    installed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS wintermute.reconcile_boundary (
    did text PRIMARY KEY,
    rev text NOT NULL,
    frontier jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS wintermute.reconcile_journal (
    did text PRIMARY KEY,
    workflow_id text NOT NULL,
    step text NOT NULL,
    branch text,
    boundary text,
    recovery_commit_cid text,
    obligation text,
    report jsonb,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS wintermute.reconcile_request (
    did text PRIMARY KEY,
    export_rev text NOT NULL,
    known_rev text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS wintermute.graph_revision (
    uri text COLLATE \"C\" PRIMARY KEY,
    rev text NOT NULL
);
CREATE TABLE IF NOT EXISTS wintermute.graph_duplicate (
    uri text COLLATE \"C\" PRIMARY KEY,
    cid text NOT NULL,
    creator text NOT NULL,
    subject text NOT NULL,
    list text,
    via text,
    via_cid text,
    created_at text NOT NULL,
    indexed_at text NOT NULL,
    takedown_ref text
);
DO $$ BEGIN
    IF to_regclass('wintermute.graph_duplicate_relationship') IS NULL THEN
        CREATE INDEX graph_duplicate_relationship
            ON wintermute.graph_duplicate (subject, (COALESCE(list, creator)));
    END IF;
END $$;
CREATE TABLE IF NOT EXISTS wintermute.graph_export (
    did text PRIMARY KEY,
    rev text NOT NULL
);
CREATE TABLE IF NOT EXISTS wintermute.audience_refresh (
    did text PRIMARY KEY,
    author boolean NOT NULL,
    next_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS wintermute.space_source (
    source text PRIMARY KEY,
    archive text,
    cursor bigint NOT NULL DEFAULT 0
);
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute
                   WHERE attrelid = 'wintermute.space_source'::regclass
                     AND attname = 'rules' AND NOT attisdropped) THEN
        ALTER TABLE wintermute.space_source ADD COLUMN rules integer NOT NULL DEFAULT 0;
    END IF;
END $$;
CREATE TABLE IF NOT EXISTS wintermute.space_duplicate (
    uri text PRIMARY KEY,
    duplicate_of text NOT NULL
);
CREATE TABLE IF NOT EXISTS wintermute.space_awaited (
    uri text PRIMARY KEY,
    \"spaceUri\" text NOT NULL,
    did text NOT NULL,
    source text NOT NULL,
    since timestamptz NOT NULL DEFAULT now()
);
DO $$ BEGIN
    IF to_regclass('wintermute.space_duplicate_of') IS NULL THEN
        CREATE INDEX space_duplicate_of ON wintermute.space_duplicate (duplicate_of);
    END IF;
    IF to_regclass('wintermute.space_awaited_author') IS NULL THEN
        CREATE INDEX space_awaited_author ON wintermute.space_awaited (\"spaceUri\", did);
    END IF;
    IF to_regclass('wintermute.space_awaited_did') IS NULL THEN
        CREATE INDEX space_awaited_did ON wintermute.space_awaited (did);
    END IF;
    IF to_regclass('wintermute.space_awaited_source') IS NULL THEN
        CREATE INDEX space_awaited_source ON wintermute.space_awaited (source, since);
    END IF;
END $$;
COMMIT;";

/// Where a job's data was obtained, captured before the data itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    /// A relay frame, by its sequence number.
    Firehose { seq: i64 },
    /// A repository export, by the host and the time the fetch started.
    Backfill { host: String, fetched_at: String },
    /// Records handed to the indexer directly by an operator tool.
    Direct,
}

/// The acquisition identity stamped on a job when its source is obtained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// The actor's generation when the source was obtained; `None` when
    /// the actor had never been reconciled.
    pub generation: Option<i64>,
    pub source: Source,
}

/// What a writer may do with a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    Apply,
    /// The actor is fenced: keep the job and try again later.
    Deferred,
    /// The job's revision is at or below the persisted boundary.
    BelowBoundary,
    /// The job was obtained under an older generation; its source must be
    /// fetched again.
    StaleGeneration,
}

impl Admission {
    /// The metric label for the outcome.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Deferred => "deferred",
            Self::BelowBoundary => "below_boundary",
            Self::StaleGeneration => "stale_generation",
        }
    }
}

/// How a writer identifies itself to the fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateMode {
    /// An ordinary writer: fenced actors defer, boundaries and generations apply.
    Normal,
    /// The workflow holding the fence for the named reconciliation; nothing
    /// else is checked because the workflow writes the reconciled state.
    Workflow(String),
}

/// The per-actor state a writer read under its shared locks.
#[derive(Debug)]
pub struct Gate {
    mode: GateMode,
    /// Actors whose lock could not be taken because a reconcile holds it.
    busy: HashSet<String>,
    fences: HashMap<String, String>,
    generations: HashMap<String, i64>,
    boundaries: HashMap<String, String>,
}

impl Gate {
    /// Takes the shared lock of every actor in `dids` on `client` and reads
    /// their fences, generations, and boundaries. The locks are session
    /// level so that they outlive the autocommit statements of a batch;
    /// [`Gate::close`] releases them.
    pub async fn open(
        client: &Client,
        dids: &[&str],
        mode: GateMode,
    ) -> Result<Self, WintermuteError> {
        let mut sorted: Vec<&str> = dids
            .iter()
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        sorted.sort_unstable();
        let keys: Vec<String> = sorted.iter().map(|did| (*did).to_owned()).collect();
        let rows = client
            .query(
                "SELECT d.did, pg_try_advisory_lock_shared(hashtext(d.did)) \
                 FROM unnest($1::text[]) AS d(did)",
                &[&keys],
            )
            .await?;
        let mut busy = HashSet::new();
        for row in rows {
            let did: String = row.get(0);
            let locked: bool = row.get(1);
            if !locked {
                busy.insert(did);
            }
        }
        let fences = client
            .query(
                "SELECT did, workflow_id FROM wintermute.reconcile_fence WHERE did = ANY($1)",
                &[&keys],
            )
            .await?
            .into_iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, String>(1)))
            .collect();
        let generations = client
            .query(
                "SELECT did, generation FROM wintermute.did_generation WHERE did = ANY($1)",
                &[&keys],
            )
            .await?
            .into_iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, i64>(1)))
            .collect();
        let boundaries = client
            .query(
                "SELECT did, rev FROM wintermute.reconcile_boundary WHERE did = ANY($1)",
                &[&keys],
            )
            .await?
            .into_iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, String>(1)))
            .collect();
        Ok(Self {
            mode,
            busy,
            fences,
            generations,
            boundaries,
        })
    }

    /// Whether a job for `did` at `rev` with `provenance` may be applied.
    #[must_use]
    pub fn admit(&self, did: &str, rev: &str, provenance: Option<&Provenance>) -> Admission {
        match &self.mode {
            GateMode::Workflow(workflow_id) => {
                return if self
                    .fences
                    .get(did)
                    .is_none_or(|holder| holder == workflow_id)
                {
                    Admission::Apply
                } else {
                    Admission::Deferred
                };
            }
            GateMode::Normal => {}
        }
        if self.busy.contains(did) || self.fences.contains_key(did) {
            return Admission::Deferred;
        }
        if let Some(boundary) = self.boundaries.get(did) {
            if rev <= boundary.as_str() {
                return Admission::BelowBoundary;
            }
        }
        if let Some(current) = self.generations.get(did) {
            let stamped = provenance.and_then(|provenance| provenance.generation);
            if stamped != Some(*current) {
                return Admission::StaleGeneration;
            }
        }
        Admission::Apply
    }

    /// Releases every advisory lock this connection holds.
    pub async fn close(self, client: &Client) -> Result<(), WintermuteError> {
        client
            .execute("SELECT pg_advisory_unlock_all()", &[])
            .await?;
        Ok(())
    }
}

/// Asks an operator to reconcile an actor, until it is done or withdrawn.
pub async fn request(
    client: &Client,
    did: &str,
    rollback: &direct::Rollback,
) -> Result<(), WintermuteError> {
    client
        .execute(
            "INSERT INTO wintermute.reconcile_request (did, export_rev, known_rev) \
             VALUES ($1, $2, $3) ON CONFLICT (did) DO UPDATE SET \
               export_rev = EXCLUDED.export_rev, known_rev = EXCLUDED.known_rev",
            &[&did, &rollback.export_rev, &rollback.known_rev],
        )
        .await?;
    Ok(())
}

pub async fn withdraw_request(client: &Client, did: &str) -> Result<(), WintermuteError> {
    client
        .execute(
            "DELETE FROM wintermute.reconcile_request WHERE did = $1",
            &[&did],
        )
        .await?;
    Ok(())
}

/// The actors to reconcile, longest waiting first.
pub async fn requests(client: &Client) -> Result<Vec<(String, direct::Rollback)>, WintermuteError> {
    let rows = client
        .query(
            "SELECT did, export_rev, known_rev FROM wintermute.reconcile_request \
             ORDER BY requested_at, did",
            &[],
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let rollback = direct::Rollback {
                export_rev: row.get(1),
                known_rev: row.get(2),
            };
            (row.get(0), rollback)
        })
        .collect())
}

/// Raises the actor's progress lower bound to `max_rev`.
pub async fn record_progress(
    client: &Client,
    dids_and_revs: &[(String, String)],
) -> Result<(), WintermuteError> {
    if dids_and_revs.is_empty() {
        return Ok(());
    }
    let dids: Vec<&str> = dids_and_revs.iter().map(|(did, _)| did.as_str()).collect();
    let revs: Vec<&str> = dids_and_revs.iter().map(|(_, rev)| rev.as_str()).collect();
    client
        .execute(
            "INSERT INTO wintermute.did_progress (did, max_rev) \
             SELECT * FROM unnest($1::text[], $2::text[]) \
             ON CONFLICT (did) DO UPDATE SET \
               max_rev = GREATEST(wintermute.did_progress.max_rev, EXCLUDED.max_rev), \
               updated_at = now()",
            &[&dids, &revs],
        )
        .await?;
    Ok(())
}

/// Records the commit an event delivered, the acknowledgement a recovery
/// waits for, and raises the progress bound to its revision.
pub async fn record_commit_progress(
    client: &Client,
    did: &str,
    rev: &str,
    commit_cid: &str,
) -> Result<(), WintermuteError> {
    client
        .execute(
            "INSERT INTO wintermute.did_progress (did, max_rev, last_commit_cid, last_commit_rev) \
             VALUES ($1, $2, $3, $2) \
             ON CONFLICT (did) DO UPDATE SET \
               max_rev = GREATEST(wintermute.did_progress.max_rev, EXCLUDED.max_rev), \
               last_commit_cid = EXCLUDED.last_commit_cid, \
               last_commit_rev = EXCLUDED.last_commit_rev, \
               updated_at = now()",
            &[&did, &rev, &commit_cid],
        )
        .await?;
    Ok(())
}

/// The progress row of an actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Progress {
    pub max_rev: String,
    pub last_commit_cid: Option<String>,
    pub last_commit_rev: Option<String>,
}

pub async fn progress_of(client: &Client, did: &str) -> Result<Option<Progress>, WintermuteError> {
    let row = client
        .query_opt(
            "SELECT max_rev, last_commit_cid, last_commit_rev \
             FROM wintermute.did_progress WHERE did = $1",
            &[&did],
        )
        .await?;
    Ok(row.map(|row| Progress {
        max_rev: row.get(0),
        last_commit_cid: row.get(1),
        last_commit_rev: row.get(2),
    }))
}

pub async fn generation_of(client: &Client, did: &str) -> Result<Option<i64>, WintermuteError> {
    let row = client
        .query_opt(
            "SELECT generation FROM wintermute.did_generation WHERE did = $1",
            &[&did],
        )
        .await?;
    Ok(row.map(|row| row.get(0)))
}

/// The generation to stamp on work obtained now for `did`.
///
/// Read from the table every time: a reconcile in another process bumps
/// it, and a stamp taken from a stale copy would reject the very commit
/// that acknowledges the recovery.
pub async fn current_generation(pool: &Pool, did: &str) -> Result<Option<i64>, WintermuteError> {
    let client = pool.get().await?;
    generation_of(&client, did).await
}

/// The generations to stamp on work obtained now for `dids`, in one read;
/// actors that were never reconciled are absent. Read from the table every
/// time, for the reason [`current_generation`] gives.
pub async fn current_generations(
    pool: &Pool,
    dids: &[&str],
) -> Result<HashMap<String, i64>, WintermuteError> {
    let client = pool.get().await?;
    let statement = client
        .prepare_cached("SELECT did, generation FROM wintermute.did_generation WHERE did = ANY($1)")
        .await?;
    let rows = client.query(&statement, &[&dids]).await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect())
}

#[cfg(test)]
mod refresh_tests;
#[cfg(test)]
mod tests;
