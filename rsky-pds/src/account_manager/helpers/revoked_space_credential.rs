// based on https://github.com/bluesky-social/atproto/blob/main/packages/pds/src/account-manager/helpers/revoked-space-credential.ts

use crate::db::sqlite::Db;
use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use rsky_space::credential::{ALPHA_CREDENTIAL_MAX_AGE_SECS, CLOCK_SKEW_SEC};
use rusqlite::{params, OptionalExtension};
use std::time::Duration;

/// How long a revocation is kept: the longest a credential accepted here may
/// live, the 0016 alpha's, and the clock skew allowed at either end of it.
const KEPT_SECS: u64 = ALPHA_CREDENTIAL_MAX_AGE_SECS + 2 * CLOCK_SKEW_SEC;

/// rsky's host-wide table of revoked space credentials (reference
/// `revoked_space_credential`, account migration `010-spaces`, under an rsky
/// name). Created by the first revocation rather than by a startup
/// migration, so a host serving a reference PDS's data leaves its schema as
/// the reference made it until a revocation actually arrives.
const TABLE: &str = "rsky_revoked_space_credential";
const CREATE_TABLE: &str = "\
    CREATE TABLE IF NOT EXISTS rsky_revoked_space_credential (\
        space varchar NOT NULL, \
        jti varchar NOT NULL, \
        \"expiresAt\" varchar NOT NULL, \
        CONSTRAINT rsky_revoked_space_credential_pkey PRIMARY KEY (space, jti)\
    );\
    CREATE INDEX IF NOT EXISTS rsky_revoked_space_credential_expires_at_idx \
        ON rsky_revoked_space_credential (\"expiresAt\");";

fn iso(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Record `jtis` as revoked for `space`, until no credential carrying one
/// can still be valid. Expired revocations are dropped on the way.
pub async fn add_revoked_space_credentials(space: &str, jtis: &[String], db: &Db) -> Result<()> {
    let now = Utc::now();
    let expires_at = iso(now + Duration::from_secs(KEPT_SECS));
    let now = iso(now);
    let (space, jtis) = (space.to_string(), jtis.to_vec());
    db.tx(move |tx| {
        tx.execute_batch(CREATE_TABLE)?;
        for jti in &jtis {
            tx.execute(
                "INSERT INTO rsky_revoked_space_credential (space, jti, \"expiresAt\") \
                 VALUES (?1, ?2, ?3) \
                 ON CONFLICT (space, jti) DO UPDATE SET \"expiresAt\" = excluded.\"expiresAt\"",
                params![space, jti, expires_at],
            )?;
        }
        tx.execute(
            "DELETE FROM rsky_revoked_space_credential WHERE \"expiresAt\" <= ?1",
            params![now],
        )?;
        Ok(())
    })
    .await
}

/// Whether the credential `jti` for `space` has been revoked. With no table
/// yet, nothing has ever been revoked on this host.
pub async fn is_space_credential_revoked(space: &str, jti: &str, db: &Db) -> Result<bool> {
    let now = iso(Utc::now());
    let (space, jti) = (space.to_string(), jti.to_string());
    db.run(move |conn| {
        let exists = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [TABLE],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !exists {
            return Ok(false);
        }
        Ok(conn
            .query_row(
                "SELECT 1 FROM rsky_revoked_space_credential \
                 WHERE space = ?1 AND jti = ?2 AND \"expiresAt\" > ?3",
                params![space, jti, now],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_revocation_outlasts_every_credential_accepted_here() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path().join("account.sqlite")).unwrap();
        let outlived = iso(Utc::now() + Duration::from_secs(ALPHA_CREDENTIAL_MAX_AGE_SECS));
        add_revoked_space_credentials("space", &["jti".to_string()], &db)
            .await
            .unwrap();
        let kept_until: String = db
            .run(|conn| {
                let sql = format!("SELECT \"expiresAt\" FROM {TABLE}");
                Ok(conn.query_row(&sql, [], |row| row.get(0))?)
            })
            .await
            .unwrap();
        assert!(kept_until > outlived, "{kept_until}");
    }
}
