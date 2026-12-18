use crate::store::{SpaceCommitOutcome, SpaceModStore};
use async_trait::async_trait;
use deadpool_postgres::Pool;
use rsky_moderation_core::{ModError, SpaceWritePlan};

pub const RSKY_MOD_INIT_SQL: &str = include_str!("../../schema/rsky_mod/0001_init.sql");

pub struct PgSpaceModStore {
    pool: Pool,
}

impl PgSpaceModStore {
    pub fn new(pool: Pool) -> Self {
        Self { pool }
    }

    pub async fn run_migrations(&self) -> Result<(), ModError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))?;
        client
            .batch_execute(RSKY_MOD_INIT_SQL)
            .await
            .map_err(|e| ModError::Internal(format!("rsky_mod migration failed: {e}")))?;
        Ok(())
    }
}

pub async fn apply_space_plan(
    _tx: &tokio_postgres::Transaction<'_>,
    _plan: &SpaceWritePlan,
) -> Result<SpaceCommitOutcome, ModError> {
    Err(ModError::NotImplemented("space_pg::apply_space_plan"))
}

#[async_trait]
impl SpaceModStore for PgSpaceModStore {
    async fn apply_space_plan(
        &self,
        plan: &SpaceWritePlan,
    ) -> Result<SpaceCommitOutcome, ModError> {
        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| ModError::Internal(format!("begin tx failed: {e}")))?;
        let outcome = apply_space_plan(&tx, plan).await?;
        tx.commit()
            .await
            .map_err(|e| ModError::Internal(format!("commit tx failed: {e}")))?;
        Ok(outcome)
    }
}
