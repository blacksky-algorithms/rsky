// based on https://github.com/bluesky-social/atproto/blob/main/packages/pds/src/actor-store/db

use crate::db::migrator::{migrate_to_latest, Migration, MigrationSet};
use crate::db::sqlite::{Db, Synchronous};
use anyhow::Result;
use std::path::Path;

pub type ActorDb = Db;

/// The TID syntax as a SQL GLOB pattern: thirteen characters, the first from
/// the half of the base32-sortable alphabet that keeps the high bit clear.
///
/// Migration 008 uses it to decide which revisions it may carry forward; a
/// read of a store that predates 008 derives the same ones through it, so the
/// two cannot disagree.
macro_rules! tid_glob {
    () => {
        "[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]\
[234567abcdefghijklmnopqrstuvwxyz][234567abcdefghijklmnopqrstuvwxyz]\
[234567abcdefghijklmnopqrstuvwxyz][234567abcdefghijklmnopqrstuvwxyz]\
[234567abcdefghijklmnopqrstuvwxyz][234567abcdefghijklmnopqrstuvwxyz]\
[234567abcdefghijklmnopqrstuvwxyz][234567abcdefghijklmnopqrstuvwxyz]\
[234567abcdefghijklmnopqrstuvwxyz][234567abcdefghijklmnopqrstuvwxyz]\
[234567abcdefghijklmnopqrstuvwxyz]"
    };
}
pub(crate) use tid_glob;

/// A space's policy as the `$type`-tagged object, from whichever schema the
/// row is in: a policy that is already JSON is itself, and the legacy scalar
/// together with `app_access`, `allowed_clients` and `managing_app` folds
/// into one (spec §Space policy).
///
/// Migration 006 writes this into `space_def.policy`. A read of a store that
/// predates 006 selects through it instead, so a process that may not migrate
/// the store — a read-only one — answers what the migrated store would.
macro_rules! json_policy_expr {
    () => {
        "CASE \
            WHEN json_valid(policy) THEN policy \
            ELSE json_patch( \
                CASE \
                    WHEN policy = 'managing-app' AND managing_app IS NOT NULL \
                        THEN json_object('$type', 'com.atproto.managedspace.policy', \
                                         'managingApp', managing_app) \
                    WHEN policy = 'public' \
                        THEN '{\"$type\":\"com.atproto.memberspace.policy\",\
                               \"publicRead\":true,\"publicWrite\":true}' \
                    ELSE '{\"$type\":\"com.atproto.memberspace.policy\"}' \
                END, \
                CASE \
                    WHEN app_access = 'allow-list' \
                        THEN json_object('allowedApps', \
                                         json(COALESCE(allowed_clients, '[]'))) \
                    ELSE '{}' \
                END) \
        END"
    };
}
pub(crate) use json_policy_expr;

pub const ACTOR_DB_MIGRATIONS: &[Migration] = &[
    Migration {
        name: "001",
        sql: "\
    CREATE TABLE repo_root (\
        did TEXT PRIMARY KEY, \
        cid TEXT NOT NULL, \
        rev TEXT NOT NULL, \
        \"indexedAt\" TEXT NOT NULL\
    );\
    CREATE TABLE repo_block (\
        cid TEXT PRIMARY KEY, \
        \"repoRev\" TEXT NOT NULL, \
        size INTEGER NOT NULL, \
        content BLOB NOT NULL\
    );\
    CREATE INDEX repo_block_repo_rev_idx ON repo_block (\"repoRev\", cid);\
    CREATE TABLE record (\
        uri TEXT PRIMARY KEY, \
        cid TEXT NOT NULL, \
        collection TEXT NOT NULL, \
        rkey TEXT NOT NULL, \
        \"repoRev\" TEXT NOT NULL, \
        \"indexedAt\" TEXT NOT NULL, \
        \"takedownRef\" TEXT\
    );\
    CREATE INDEX record_cid_idx ON record (cid);\
    CREATE INDEX record_collection_idx ON record (collection);\
    CREATE INDEX record_repo_rev_idx ON record (\"repoRev\");\
    CREATE TABLE blob (\
        cid TEXT PRIMARY KEY, \
        \"mimeType\" TEXT NOT NULL, \
        size INTEGER NOT NULL, \
        \"tempKey\" TEXT, \
        width INTEGER, \
        height INTEGER, \
        \"createdAt\" TEXT NOT NULL, \
        \"takedownRef\" TEXT\
    );\
    CREATE INDEX blob_tempkey_idx ON blob (\"tempKey\");\
    CREATE TABLE record_blob (\
        \"blobCid\" TEXT NOT NULL, \
        \"recordUri\" TEXT NOT NULL, \
        PRIMARY KEY (\"blobCid\", \"recordUri\")\
    );\
    CREATE TABLE backlink (\
        uri TEXT NOT NULL, \
        path TEXT NOT NULL, \
        \"linkTo\" TEXT NOT NULL, \
        PRIMARY KEY (uri, path)\
    );\
    CREATE INDEX backlink_link_to_idx ON backlink (path, \"linkTo\");\
    CREATE TABLE account_pref (\
        id INTEGER PRIMARY KEY AUTOINCREMENT, \
        name TEXT NOT NULL, \
        \"valueJson\" TEXT NOT NULL\
    );",
    },
    Migration {
        name: "002",
        sql: "\
    CREATE TABLE space_repo (\
        space_uri TEXT PRIMARY KEY, \
        authority TEXT NOT NULL, \
        space_type TEXT NOT NULL, \
        skey TEXT NOT NULL, \
        rev TEXT NOT NULL, \
        lthash_state BLOB NOT NULL, \
        oplog_floor_rev TEXT, \
        deleted INTEGER NOT NULL DEFAULT 0, \
        created_at TEXT NOT NULL\
    );\
    CREATE TABLE space_record (\
        space_uri TEXT NOT NULL, \
        collection TEXT NOT NULL, \
        rkey TEXT NOT NULL, \
        cid TEXT NOT NULL, \
        rev TEXT NOT NULL, \
        value BLOB NOT NULL, \
        PRIMARY KEY (space_uri, collection, rkey)\
    );\
    CREATE TABLE space_oplog (\
        id INTEGER PRIMARY KEY AUTOINCREMENT, \
        space_uri TEXT NOT NULL, \
        rev TEXT NOT NULL, \
        collection TEXT NOT NULL, \
        rkey TEXT NOT NULL, \
        cid TEXT, \
        prev TEXT\
    );\
    CREATE INDEX space_oplog_space_idx ON space_oplog (space_uri, id);\
    CREATE TABLE space_blob_ref (\
        space_uri TEXT NOT NULL, \
        blob_cid TEXT NOT NULL, \
        collection TEXT NOT NULL, \
        rkey TEXT NOT NULL, \
        PRIMARY KEY (space_uri, blob_cid, collection, rkey)\
    );\
    CREATE TABLE space_repo_notify (\
        space_uri TEXT NOT NULL, \
        endpoint TEXT NOT NULL, \
        expires_at TEXT NOT NULL, \
        PRIMARY KEY (space_uri, endpoint)\
    );\
    CREATE TABLE space_def (\
        space_uri TEXT PRIMARY KEY, \
        space_type TEXT NOT NULL, \
        skey TEXT NOT NULL, \
        policy TEXT NOT NULL DEFAULT 'member-list', \
        app_access TEXT NOT NULL DEFAULT 'open', \
        allowed_clients TEXT, \
        managing_app TEXT, \
        deleted INTEGER NOT NULL DEFAULT 0, \
        created_at TEXT NOT NULL\
    );\
    CREATE TABLE space_member (\
        space_uri TEXT NOT NULL, \
        did TEXT NOT NULL, \
        PRIMARY KEY (space_uri, did)\
    );\
    CREATE TABLE space_writer (\
        space_uri TEXT NOT NULL, \
        did TEXT NOT NULL, \
        rev TEXT NOT NULL, \
        hash TEXT, \
        PRIMARY KEY (space_uri, did)\
    );\
    CREATE TABLE space_host_reg (\
        space_uri TEXT NOT NULL, \
        endpoint TEXT NOT NULL, \
        expires_at TEXT NOT NULL, \
        PRIMARY KEY (space_uri, endpoint)\
    );\
    CREATE TABLE space_used_jti (\
        jti TEXT PRIMARY KEY, \
        exp INTEGER NOT NULL\
    );",
    },
    // A notification is delivered with service auth addressed to the
    // subscriber, so a registration has to remember who the subscriber is.
    // Rows written before this carry no service identifier and keep the
    // pre-amendment behaviour (proposals#100).
    Migration {
        name: "003",
        sql: "\
    ALTER TABLE space_repo_notify ADD COLUMN service TEXT;\
    ALTER TABLE space_host_reg ADD COLUMN service TEXT;",
    },
    // Member rows carry when and at what rev they were added, which clients
    // surface; and each account keeps a local index of spaces it was enrolled
    // in, because listSpaces is how a member discovers a shared space at all --
    // a repo row only exists after the member's first write.
    Migration {
        name: "004",
        sql: "\
    ALTER TABLE space_member ADD COLUMN member_rev TEXT NOT NULL DEFAULT '';\
    ALTER TABLE space_member ADD COLUMN added_at TEXT NOT NULL DEFAULT '';\
    CREATE TABLE space_joined (\
        space_uri TEXT PRIMARY KEY, \
        authority TEXT NOT NULL, \
        space_type TEXT NOT NULL, \
        created_at TEXT NOT NULL\
    );",
    },
    // A write commits its publication intent with its blocks, so a crash
    // between the commit and the sequencer cannot lose or duplicate the
    // event; blob work is journaled the same way instead of queued in
    // memory; and repair steps are recognisable from the store itself.
    Migration {
        name: "005",
        sql: "\
    CREATE TABLE publish_intent (\
        id INTEGER PRIMARY KEY AUTOINCREMENT, \
        rev TEXT NOT NULL, \
        cid TEXT NOT NULL, \
        \"eventType\" TEXT NOT NULL, \
        event BLOB NOT NULL, \
        \"createdAt\" TEXT NOT NULL, \
        state TEXT NOT NULL DEFAULT 'pending', \
        \"seqFloor\" INTEGER, \
        seq INTEGER\
    );\
    CREATE INDEX publish_intent_state_idx ON publish_intent (state, id);\
    CREATE TABLE publish_ack (\
        \"intentId\" INTEGER PRIMARY KEY, \
        seq INTEGER NOT NULL, \
        \"ackedAt\" TEXT NOT NULL\
    );\
    CREATE TABLE blob_work (\
        id INTEGER PRIMARY KEY AUTOINCREMENT, \
        kind TEXT NOT NULL, \
        key TEXT NOT NULL, \
        cid TEXT, \
        state TEXT NOT NULL, \
        version INTEGER, \
        \"createdAt\" TEXT NOT NULL, \
        \"updatedAt\" TEXT NOT NULL\
    );\
    CREATE INDEX blob_work_state_idx ON blob_work (state, id);\
    CREATE TABLE blob_moderation (\
        cid TEXT PRIMARY KEY, \
        version INTEGER NOT NULL\
    );\
    CREATE TABLE repair_step (\
        \"repairId\" TEXT NOT NULL, \
        \"stepNo\" INTEGER NOT NULL, \
        rev TEXT NOT NULL, \
        cid TEXT NOT NULL, \
        PRIMARY KEY (\"repairId\", \"stepNo\")\
    );",
    },
    // Member-list entries carry independent read/write booleans, and a
    // space's configuration is a `$type`-tagged policy object stored as JSON
    // (spec §Space policy). The legacy `policy` scalar and `app_access`/
    // `allowed_clients`/`managing_app` columns are folded into the object;
    // pre-migration rows map 'public' onto a fully public memberspace (the
    // old code tracked every writer), 'member-list' onto a plain memberspace
    // (preserving allowed_clients as allowedApps), and 'managing-app' onto a
    // managedspace. No policy has both a managing app and an allow-list: a
    // space with both keeps the list, so that no app it left out gets in, and
    // its own members. A row that already holds a JSON policy is kept: one can be
    // written before this migration runs, through a store opened for reading
    // (none of the legacy scalars is valid JSON).
    Migration {
        name: "006",
        sql: concat!(
            "ALTER TABLE space_member ADD COLUMN read INTEGER NOT NULL DEFAULT 1;\
             ALTER TABLE space_member ADD COLUMN write INTEGER NOT NULL DEFAULT 1;\
             UPDATE space_def SET policy = ",
            json_policy_expr!(),
            ";"
        ),
    },
    // Revoked space credentials (spec §Access control): a repo host keeps
    // each revoked jti for at least 60 minutes, by which time every
    // credential with it has expired anyway.
    Migration {
        name: "007",
        sql: "\
    CREATE TABLE space_revoked (\
        space_uri TEXT NOT NULL, \
        jti TEXT NOT NULL, \
        revoked_at INTEGER NOT NULL, \
        PRIMARY KEY (space_uri, jti)\
    );",
    },
    // A sequenced writer set (2026-10-01 spaces alpha): each writer carries
    // the space revision of its latest accepted update, and listRepos pages in
    // that order. Existing rows take their repo rev, also a TID, so they sort
    // before anything stamped after the upgrade.
    //
    // Only when it really is a TID. Earlier versions accepted any string as a
    // rev, and the next writer update reads `MAX(space_rev)` back through
    // `TID::next_str`, which unwraps a lookup into the base32-sortable
    // alphabet. A rev outside it would panic that update, so it is left
    // behind: an empty `space_rev` sorts first, which is where a writer that
    // has not been stamped since the upgrade belongs anyway. The GLOB is the
    // TID syntax — 13 characters, the first from the half of the alphabet
    // that keeps the high bit clear.
    Migration {
        name: "008",
        sql: concat!(
            "ALTER TABLE space_writer ADD COLUMN space_rev TEXT NOT NULL DEFAULT '';\
             UPDATE space_writer SET space_rev = rev \
             WHERE space_rev = '' AND rev GLOB '",
            tid_glob!(),
            "';\
             CREATE INDEX space_writer_space_rev_idx \
             ON space_writer (space_uri, space_rev);"
        ),
    },
    // Sequenced removals (0016 beta): a writer removed from the writer set
    // keeps its row, marked, with the space revision of its removal, so
    // listWriters can report it and syncers learn of it.
    Migration {
        name: "009",
        sql: "ALTER TABLE space_writer ADD COLUMN removed INTEGER NOT NULL DEFAULT 0;",
    },
    // A space's blob references are looked up by record, to drop them, and by
    // blob, to tell whether anything still uses it. Used tokens are dropped
    // by their expiry. Before 1.16, deleting a space also marked its members'
    // repos here deleted; those stay theirs to read.
    //
    // The `UPDATE` clears only rows whose space the store does not define --
    // members' repos. It deliberately leaves an *authority's* `space_repo`
    // row alone, which looks like a gap now that the reads key on `space_def`
    // alone (`space_is_deleted_in`): a stale `space_repo.deleted = 1` beside
    // a `space_def.deleted = 0` would be ignored, and the space would read as
    // live. Two reviews have asked about it, so the reasoning is recorded
    // here. That pairing cannot occur:
    //
    // - `DELETE FROM space_def` appears nowhere in this repo's history, so a
    //   definition row is only ever flagged, never dropped and re-inserted
    //   with a fresh `deleted = 0`.
    // - Recreating a deleted space was impossible before 1.16. The
    //   `create_space_def` of the day answered `SpaceDeleted` to it, so
    //   `space_def.deleted` had no path from 1 back to 0 at all. Recreate
    //   arrived later, with `empty_deleted_space`.
    // - That recreate clears both flags. Its `space_repo` clear is guarded by
    //   `repo_state_in(..).is_some()`, and `repo_state_in` does not filter on
    //   `deleted`, so a deleted repo row is always found and always cleared.
    //
    // So a store that predates 1.16 carries the two flags in step for its own
    // spaces, and the members' rows above are the only legacy shape left to
    // repair.
    Migration {
        name: "010",
        sql: "\
    CREATE INDEX space_blob_ref_record_idx \
        ON space_blob_ref (space_uri, collection, rkey);\
    CREATE INDEX space_blob_ref_blob_cid_idx ON space_blob_ref (blob_cid);\
    CREATE INDEX space_used_jti_exp_idx ON space_used_jti (exp);\
    UPDATE space_repo SET deleted = 0 \
        WHERE deleted = 1 AND space_uri NOT IN (SELECT space_uri FROM space_def);",
    },
];

/// The first migration is the reference actor-store schema; the rest are
/// rsky-only tables that the reference PDS never reads.
pub const ACTOR_DB_MIGRATION_SET: MigrationSet = MigrationSet {
    shared: ACTOR_DB_MIGRATIONS.split_at(1).0,
    local: ACTOR_DB_MIGRATIONS.split_at(1).1,
    legacy: None,
};

/// Opens a store for reading with the default durability.
pub fn get_db(location: impl AsRef<Path>) -> Result<ActorDb> {
    Db::open(location)
}

/// Opens a store for writing: every commit waits for stable storage, since
/// the write is acknowledged to the client and published from it.
pub async fn get_migrated_db(location: impl AsRef<Path>) -> Result<ActorDb> {
    let db = Db::open_with(location, Synchronous::Full)?;
    migrate_to_latest(&db, ACTOR_DB_MIGRATION_SET).await?;
    Ok(db)
}

#[derive(Debug, Clone, PartialEq)]
pub struct RepoRoot {
    pub did: String,
    pub cid: String,
    pub rev: String,
    pub indexed_at: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RepoBlock {
    pub cid: String,
    pub repo_rev: String,
    pub size: i64,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub uri: String,
    pub cid: String,
    pub collection: String,
    pub rkey: String,
    pub repo_rev: String,
    pub indexed_at: String,
    pub takedown_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Blob {
    pub cid: String,
    pub mime_type: String,
    pub size: i64,
    pub temp_key: Option<String>,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub created_at: String,
    pub takedown_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecordBlob {
    pub blob_cid: String,
    pub record_uri: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Backlink {
    pub uri: String,
    pub path: String,
    pub link_to: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AccountPref {
    pub id: i64,
    pub name: String,
    pub value_json: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Migration 008 gives every existing writer a `space_rev`, taking its
    /// repo `rev` because that is also a TID. Earlier versions accepted any
    /// string as a rev, so some are not: `TID::new` checks only the length.
    ///
    /// A writer update takes the next revision after `MAX(space_rev)` through
    /// `TID::next_str`, which reaches `Ticker::next` and `prev.timestamp()` —
    /// an unwrap into the base32-sortable alphabet. A 13-character rev outside
    /// it panics there, so copying one forward arms the next update.
    #[tokio::test]
    async fn migration_008_leaves_a_rev_that_is_not_a_tid_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.sqlite");

        // Migrate to 007, insert the rows, then let 008 run over them.
        let db = crate::db::sqlite::Db::open(&path).unwrap();
        let upto_008 = ACTOR_DB_MIGRATIONS
            .iter()
            .position(|m| m.name == "008")
            .expect("008 is in the set");
        let through_007 = MigrationSet {
            shared: ACTOR_DB_MIGRATION_SET.shared,
            local: &ACTOR_DB_MIGRATIONS[1..upto_008],
            legacy: None,
        };
        migrate_to_latest(&db, through_007).await.unwrap();
        db.run(|conn| {
            for (did, rev) in [
                ("did:plc:good", "3kqcb45gzpk2c"),  // a TID
                ("did:plc:upper", "AAAAAAAAAAAAA"), // 13 chars, not the alphabet
                ("did:plc:short", "legacy"),        // not 13 chars either
            ] {
                conn.execute(
                    "INSERT INTO space_writer (space_uri, did, rev, hash) \
                     VALUES ('at://space', ?1, ?2, '')",
                    rusqlite::params![did, rev],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();

        migrate_to_latest(&db, ACTOR_DB_MIGRATION_SET)
            .await
            .unwrap();

        let revs: Vec<(String, String)> = db
            .run(|conn| {
                let mut stmt =
                    conn.prepare("SELECT did, space_rev FROM space_writer ORDER BY did")?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<Result<Vec<_>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
            .unwrap();

        for (did, space_rev) in &revs {
            if space_rev.is_empty() {
                continue;
            }
            assert!(
                rsky_syntax::tid::is_valid_tid(space_rev.as_str()),
                "{did} carried a space_rev that is not a TID: {space_rev:?}"
            );
        }
        assert_eq!(
            revs.iter()
                .find(|(did, _)| did == "did:plc:good")
                .map(|(_, rev)| rev.as_str()),
            Some("3kqcb45gzpk2c"),
            "a writer whose rev is a TID still carries it: {revs:?}"
        );
    }

    /// A space with a managing app and an allow-list keeps both, an allow-list
    /// without entries admits no app, and a member's repo marked deleted with another account's space is its own
    /// again.
    #[tokio::test]
    async fn the_upgrade_keeps_allow_lists_and_members_repos() {
        let dir = tempfile::tempdir().unwrap();
        let db = crate::db::sqlite::Db::open(dir.path().join("store.sqlite")).unwrap();
        let before_006 = ACTOR_DB_MIGRATIONS
            .iter()
            .position(|m| m.name == "006")
            .unwrap();
        let through_005 = MigrationSet {
            shared: ACTOR_DB_MIGRATION_SET.shared,
            local: &ACTOR_DB_MIGRATIONS[1..before_006],
            legacy: None,
        };
        migrate_to_latest(&db, through_005).await.unwrap();
        db.run(|conn| {
            conn.execute_batch(
                "INSERT INTO space_def \
                     (space_uri, space_type, skey, policy, app_access, allowed_clients, \
                      managing_app, deleted, created_at) \
                 VALUES ('own', 't', 'own', 'managing-app', 'allow-list', '[\"app\"]', \
                         'did:web:app#app', 1, '2026-11-01T00:00:00Z'), \
                        ('closed', 't', 'closed', 'public', 'allow-list', NULL, \
                         NULL, 0, '2026-11-01T00:00:00Z');\
                 INSERT INTO space_repo (space_uri, authority, space_type, skey, rev, \
                                         lthash_state, deleted, created_at) \
                 VALUES ('own', 'a', 't', 'own', '', x'', 1, ''), \
                        ('joined', 'b', 't', 'joined', '', x'', 1, '');",
            )?;
            Ok(())
        })
        .await
        .unwrap();
        migrate_to_latest(&db, ACTOR_DB_MIGRATION_SET)
            .await
            .unwrap();
        let (policies, deleted) = db
            .run(|conn| {
                let policies = "SELECT json_group_array(json(policy)) \
                                FROM (SELECT policy FROM space_def ORDER BY space_uri)";
                let policies: String = conn.query_row(policies, [], |row| row.get(0))?;
                let deleted = "SELECT space_uri FROM space_repo WHERE deleted = 1";
                let deleted: String = conn.query_row(deleted, [], |row| row.get(0))?;
                Ok((policies, deleted))
            })
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&policies).unwrap(),
            serde_json::json!([
                {
                    "$type": "com.atproto.memberspace.policy",
                    "publicRead": true,
                    "publicWrite": true,
                    "allowedApps": [],
                },
                {
                    "$type": "com.atproto.managedspace.policy",
                    "managingApp": "did:web:app#app",
                    "allowedApps": ["app"],
                },
            ])
        );
        assert_eq!(deleted, "own");
    }

    #[tokio::test]
    async fn migrates_actor_db_schema() {
        let dir = tempfile::tempdir().unwrap();
        let db = get_migrated_db(dir.path().join("store.sqlite"))
            .await
            .unwrap();
        // migrating again is a no-op
        migrate_to_latest(&db, ACTOR_DB_MIGRATION_SET)
            .await
            .unwrap();
        let tables: Vec<String> = db
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'table' \
                     AND name NOT LIKE 'sqlite_%' ORDER BY name",
                )?;
                let names = stmt
                    .query_map([], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?;
                Ok(names)
            })
            .await
            .unwrap();
        assert_eq!(
            tables,
            [
                "account_pref",
                "backlink",
                "blob",
                "blob_moderation",
                "blob_work",
                "kysely_migration",
                "kysely_migration_lock",
                "migrations",
                "publish_ack",
                "publish_intent",
                "record",
                "record_blob",
                "repair_step",
                "repo_block",
                "repo_root",
                "space_blob_ref",
                "space_def",
                "space_host_reg",
                "space_joined",
                "space_member",
                "space_oplog",
                "space_record",
                "space_repo",
                "space_repo_notify",
                "space_revoked",
                "space_used_jti",
                "space_writer"
            ]
        );
    }

    /// Lifts the SQL out of the README's `### Migrations` section, so the
    /// steps an operator is told to run are the steps this test runs.
    fn documented_downgrade_sql() -> String {
        let readme =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md"))
                .expect("rsky-pds/README.md is readable");
        let section = readme
            .split_once("\n### Migrations\n")
            .expect("the README has a Migrations section")
            .1;
        let block = section
            .split_once("```sql\n")
            .expect("the Migrations section gives the downgrade as SQL")
            .1;
        block
            .split_once("\n```")
            .expect("the SQL block is closed")
            .0
            .to_string()
    }

    /// Migrations 006 to 010 are this version's; 1.15.3 knows only 001 to 005
    /// and refuses a store whose ledger names one it does not (`reject_unknown`
    /// in the migrator). An operator who upgrades and then has to go back
    /// needs the way back written down, and needs it to be right — so the
    /// README's steps are run here rather than only read.
    #[tokio::test]
    async fn the_documented_downgrade_takes_a_store_back_to_1_15_3() {
        let dir = tempfile::tempdir().unwrap();
        let db = get_migrated_db(dir.path().join("store.sqlite"))
            .await
            .unwrap();

        // One space of each policy, and the rows only 006 to 010 can hold.
        //
        // The three `stale-` spaces were made on 1.15.3 and changed on 1.16.0.
        // Migration 006 folds the legacy columns into the JSON policy and
        // leaves them as they were, and a policy update writes only the JSON,
        // so each still holds what 1.15.3 last wrote: a managing app since
        // replaced, an allow-list since shortened, one since removed.
        db.run(|conn| {
            conn.execute_batch(
                "INSERT INTO space_def \
                     (space_uri, space_type, skey, policy, app_access, allowed_clients, \
                      managing_app, created_at) \
                 VALUES \
                 ('at:space/app', 'managedspace', 'app', \
                  '{\"$type\":\"com.atproto.managedspace.policy\",\
                    \"managingApp\":\"did:web:app\"}', \
                  'open', NULL, NULL, '2026-12-08T00:00:00Z'), \
                 ('at:space/list', 'memberspace', 'list', \
                  '{\"$type\":\"com.atproto.memberspace.policy\",\
                    \"allowedApps\":[\"did:web:app\"]}', \
                  'open', NULL, NULL, '2026-12-08T00:00:00Z'), \
                 ('at:space/open', 'memberspace', 'open', \
                  '{\"$type\":\"com.atproto.memberspace.policy\",\
                    \"publicRead\":true,\"publicWrite\":true}', \
                  'open', NULL, NULL, '2026-12-08T00:00:00Z'), \
                 ('at:space/own', 'personalspace', 'own', \
                  '{\"$type\":\"com.atproto.personalspace.policy\"}', \
                  'open', NULL, NULL, '2026-12-08T00:00:00Z'), \
                 ('at:space/stale-app', 'managedspace', 'stale-app', \
                  '{\"$type\":\"com.atproto.managedspace.policy\",\
                    \"managingApp\":\"did:web:new\"}', \
                  'open', NULL, 'did:web:old', '2026-11-01T00:00:00Z'), \
                 ('at:space/stale-list', 'memberspace', 'stale-list', \
                  '{\"$type\":\"com.atproto.memberspace.policy\",\
                    \"allowedApps\":[\"did:web:kept\"]}', \
                  'allow-list', '[\"did:web:kept\",\"did:web:dropped\"]', NULL, \
                  '2026-11-01T00:00:00Z'), \
                 ('at:space/stale-open', 'memberspace', 'stale-open', \
                  '{\"$type\":\"com.atproto.memberspace.policy\"}', \
                  'allow-list', '[\"did:web:dropped\"]', NULL, \
                  '2026-11-01T00:00:00Z');\
                 INSERT INTO space_member (space_uri, did, read, write) \
                 VALUES ('at:space/list', 'did:plc:a', 1, 0), \
                        ('at:space/list', 'did:plc:unread', 0, 1);\
                 INSERT INTO space_writer (space_uri, did, rev, hash, space_rev, removed) \
                 VALUES ('at:space/list', 'did:plc:a', '3kqcb45gzpk2c', '', '3kqcb45gzpk2c', 1);\
                 INSERT INTO space_revoked (space_uri, jti, revoked_at) \
                 VALUES ('at:space/list', 'jti', 0);",
            )?;
            Ok(())
        })
        .await
        .unwrap();

        let sql = documented_downgrade_sql();
        db.run(move |conn| {
            conn.execute_batch(&sql)?;
            Ok(())
        })
        .await
        .expect("the documented downgrade runs");

        // 1.15.3's view of the set: the reference schema plus 002 to 005.
        let before_006 = ACTOR_DB_MIGRATIONS
            .iter()
            .position(|m| m.name == "006")
            .expect("006 is in the set");
        let as_of_1_15_3 = MigrationSet {
            shared: ACTOR_DB_MIGRATION_SET.shared,
            local: &ACTOR_DB_MIGRATIONS[1..before_006],
            legacy: None,
        };
        let pending = crate::db::migrator::pending_read_only(&db, as_of_1_15_3)
            .await
            .expect("1.15.3 opens the downgraded store");
        assert!(
            pending.is_empty(),
            "1.15.3 would still want to migrate: {pending:?}"
        );

        // A writer removed since the upgrade is marked, not deleted. The old
        // schema has no mark, so the row has to go: left behind, the writer
        // would be live again.
        let writers: i64 = db
            .run(|conn| {
                Ok(conn.query_row("SELECT count(*) FROM space_writer", [], |row| row.get(0))?)
            })
            .await
            .unwrap();
        assert_eq!(writers, 0, "a removed writer came back as a live one");
        let members = db
            .run(|conn| {
                crate::actor_store::blob::query_strings::<&str>(
                    conn,
                    "SELECT did FROM space_member",
                    &[],
                )
            })
            .await
            .unwrap();
        assert_eq!(members, ["did:plc:a"], "one that may not read can again");

        // Every policy is a scalar 1.15.3 understands again. A personal space
        // has no legacy form; it becomes a member list with no members, which
        // is the same thing: only the authority writes.
        let policies: Vec<(String, String, Option<String>, String)> = db
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT space_uri, policy, allowed_clients, app_access \
                     FROM space_def WHERE space_uri NOT LIKE 'at:space/stale-%' \
                     ORDER BY space_uri",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                    })?
                    .collect::<Result<Vec<_>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
            .unwrap();
        assert_eq!(
            policies,
            vec![
                (
                    "at:space/app".to_string(),
                    "managing-app".to_string(),
                    None,
                    "open".to_string()
                ),
                (
                    "at:space/list".to_string(),
                    "member-list".to_string(),
                    Some("[\"did:web:app\"]".to_string()),
                    "allow-list".to_string()
                ),
                (
                    "at:space/open".to_string(),
                    "public".to_string(),
                    None,
                    "open".to_string()
                ),
                (
                    "at:space/own".to_string(),
                    "member-list".to_string(),
                    None,
                    "open".to_string()
                ),
            ]
        );

        // The legacy columns take the JSON policy's values, not whatever they
        // held before. Read the other way round, the downgrade would hand
        // 1.15.3 the app a space had replaced and the apps it had dropped.
        let legacy: Vec<(String, Option<String>, Option<String>, String)> = db
            .run(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT space_uri, managing_app, allowed_clients, app_access \
                     FROM space_def WHERE space_uri LIKE 'at:space/stale-%' \
                     ORDER BY space_uri",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                    })?
                    .collect::<Result<Vec<_>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
            .unwrap();
        assert_eq!(
            legacy,
            vec![
                (
                    "at:space/stale-app".to_string(),
                    Some("did:web:new".to_string()),
                    None,
                    "open".to_string()
                ),
                (
                    "at:space/stale-list".to_string(),
                    None,
                    Some("[\"did:web:kept\"]".to_string()),
                    "allow-list".to_string()
                ),
                (
                    "at:space/stale-open".to_string(),
                    None,
                    None,
                    "open".to_string()
                ),
            ]
        );

        // And the upgrade can be run again, which it could not if 006's
        // columns were still there.
        migrate_to_latest(&db, ACTOR_DB_MIGRATION_SET)
            .await
            .expect("the store upgrades again");
        let policy: String = db
            .run(|conn| {
                Ok(conn.query_row(
                    "SELECT policy FROM space_def WHERE space_uri = 'at:space/list'",
                    [],
                    |row| row.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&policy).unwrap(),
            serde_json::json!({
                "$type": "com.atproto.memberspace.policy",
                "allowedApps": ["did:web:app"],
            }),
            "the allow-list came back through the round trip"
        );
    }
}
