pub mod aux;
pub mod daemons;
pub mod events;
pub mod labels;

use deadpool_postgres::Pool;
use rsky_moderation_core::{ModError, WritePlan};

pub const REQUIRED_OZONE_TABLES: &[&str] = &[
    "moderation_event",
    "moderation_subject_status",
    "label",
    "signing_key",
    "member",
    "repo_push_event",
    "report",
    "report_stat",
    "inbox_notification",
    "communication_template",
    "job_cursor",
    "safelink_rule",
    "safelink_event",
];

pub struct OzonePgStore {
    pool: Pool,
}

impl OzonePgStore {
    pub fn new(pool: Pool) -> Self {
        Self { pool }
    }

    pub(crate) fn _pool(&self) -> &Pool {
        &self.pool
    }

    pub async fn verify_schema_fingerprint(&self) -> Result<(), ModError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))?;

        let rows = client
            .query(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public'",
                &[],
            )
            .await
            .map_err(|e| ModError::Internal(format!("schema fingerprint query failed: {e}")))?;

        let present: std::collections::HashSet<String> =
            rows.into_iter().map(|r| r.get::<_, String>(0)).collect();

        for required in REQUIRED_OZONE_TABLES {
            if !present.contains(*required) {
                return Err(ModError::Internal(format!(
                    "missing required public table: {required}"
                )));
            }
        }
        Ok(())
    }

    pub async fn commit_public_plan(&self, _plan: &WritePlan) -> Result<(), ModError> {
        Err(ModError::NotImplemented("OzonePgStore::commit_public_plan"))
    }
}
