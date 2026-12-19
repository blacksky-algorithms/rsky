pub mod aux;
pub mod daemons;
pub mod events;
pub mod labels;

use deadpool_postgres::Pool;
use rsky_moderation_core::ModError;
use tokio_postgres::types::ToSql;

pub const REQUIRED_OZONE_TABLES: &[&str] = &[
    "moderation_event",
    "moderation_subject_status",
    "label",
    "signing_key",
    "member",
    "repo_push_event",
    "blob_push_event",
    "report",
    "report_stat",
    "inbox_notification",
    "inbox_seen",
    "communication_template",
    "job_cursor",
    "safelink_rule",
    "safelink_event",
    "account_strike",
    "expiring_tag",
    "scheduled_action",
    "set_detail",
    "set_value",
    "setting",
    "verification",
];

pub const REQUIRED_OZONE_MATVIEWS: &[&str] = &[
    "account_events_stats",
    "record_events_stats",
    "account_record_events_stats",
    "account_record_status_stats",
];

#[derive(Clone)]
pub struct LabelSigner {
    pub src: String,
    pub signing_key_hex: String,
    pub signing_key_id: i32,
}

impl std::fmt::Debug for LabelSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabelSigner")
            .field("src", &self.src)
            .field("signing_key_hex", &"[REDACTED]")
            .field("signing_key_id", &self.signing_key_id)
            .finish()
    }
}

impl LabelSigner {
    pub async fn provision(
        store: &OzonePgStore,
        tenant: &crate::config::TenantConfig,
    ) -> Result<Option<Self>, ModError> {
        let Some(signing_key_hex) = tenant.signing_key_hex.as_deref() else {
            return Ok(None);
        };
        let sk = rsky_common::sign::secret_key_from_hex(signing_key_hex)
            .map_err(|e| ModError::InvalidRequest(format!("invalid OZONE_SIGNING_KEY_HEX: {e}")))?;
        let pk = rsky_common::sign::public_key_from_secret(&sk);
        let did_key = rsky_crypto::did::format_did_key(
            rsky_crypto::constants::SECP256K1_JWT_ALG.to_owned(),
            pk.serialize_uncompressed().to_vec(),
        )
        .map_err(|e| ModError::Internal(format!("failed to format signing did:key: {e}")))?;
        let signing_key_id = store.ensure_signing_key(&did_key).await?;
        Ok(Some(Self {
            src: tenant.labeler_did.to_string(),
            signing_key_hex: signing_key_hex.to_owned(),
            signing_key_id,
        }))
    }
}

pub struct OzonePgStore {
    pool: Pool,
    label_signer: Option<LabelSigner>,
    label_query_wildcards_enabled: bool,
}

impl OzonePgStore {
    pub fn new(pool: Pool) -> Self {
        Self {
            pool,
            label_signer: None,
            label_query_wildcards_enabled: false,
        }
    }

    pub fn with_label_signer(mut self, signer: LabelSigner) -> Self {
        self.label_signer = Some(signer);
        self
    }

    pub fn with_label_query_wildcards(mut self, enabled: bool) -> Self {
        self.label_query_wildcards_enabled = enabled;
        self
    }

    pub fn label_signer(&self) -> Option<&LabelSigner> {
        self.label_signer.as_ref()
    }

    pub(crate) fn pool(&self) -> &Pool {
        &self.pool
    }

    pub(crate) async fn client(&self) -> Result<deadpool_postgres::Object, ModError> {
        self.pool()
            .get()
            .await
            .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))
    }

    pub async fn verify_schema_fingerprint(&self) -> Result<(), ModError> {
        self.verify_schema_fingerprint_in_schema("public").await
    }

    pub(crate) async fn verify_schema_fingerprint_in_schema(
        &self,
        schema: &str,
    ) -> Result<(), ModError> {
        let client = self.client().await?;

        let table_rows = client
            .query(
                "SELECT tablename FROM pg_tables WHERE schemaname = $1",
                &[&schema],
            )
            .await
            .map_err(|e| ModError::Internal(format!("schema fingerprint query failed: {e}")))?;

        let present_tables: std::collections::HashSet<String> = table_rows
            .into_iter()
            .map(|r| r.get::<_, String>(0))
            .collect();
        check_required_objects(&present_tables, REQUIRED_OZONE_TABLES, schema, "table")?;

        let mv_rows = client
            .query(
                "SELECT matviewname FROM pg_matviews WHERE schemaname = $1",
                &[&schema],
            )
            .await
            .map_err(|e| {
                ModError::Internal(format!("schema matview fingerprint query failed: {e}"))
            })?;

        let present_matviews: std::collections::HashSet<String> =
            mv_rows.into_iter().map(|r| r.get::<_, String>(0)).collect();
        check_required_objects(
            &present_matviews,
            REQUIRED_OZONE_MATVIEWS,
            schema,
            "materialized view",
        )?;

        Ok(())
    }

    pub async fn ensure_signing_key(&self, signing_key_did: &str) -> Result<i32, ModError> {
        let client = self.client().await?;
        labels::ensure_signing_key(&**client, signing_key_did).await
    }

    pub async fn query_labels(
        &self,
        uri_patterns: &[String],
        sources: &[String],
        limit: i64,
        cursor: Option<i64>,
    ) -> Result<(Vec<labels::SignedLabelRow>, Option<String>), ModError> {
        let client = self.client().await?;
        let signer = self.label_signer.as_ref();
        labels::query_labels_with_options(
            &**client,
            uri_patterns,
            sources,
            limit,
            cursor,
            signer.map(|s| s.signing_key_hex.as_str()),
            signer.map(|s| s.signing_key_id),
            self.label_query_wildcards_enabled,
        )
        .await
    }

    pub async fn fetch_labels_after_cursor(
        &self,
        cursor: i64,
        limit: i64,
    ) -> Result<Vec<labels::SignedLabelRow>, ModError> {
        let client = self.client().await?;
        labels::fetch_labels_after_cursor(&**client, cursor, limit).await
    }

    pub async fn latest_label_id(&self) -> Result<i64, ModError> {
        let client = self.client().await?;
        labels::latest_label_id(&**client).await
    }
}

#[derive(Default)]
pub(crate) struct SqlParams {
    values: Vec<Box<dyn ToSql + Sync + Send>>,
}

impl SqlParams {
    pub(crate) fn bind<T: ToSql + Sync + Send + 'static>(&mut self, value: T) -> String {
        self.values.push(Box::new(value));
        format!("${}", self.values.len())
    }

    pub(crate) fn refs(&self) -> Vec<&(dyn ToSql + Sync)> {
        self.values
            .iter()
            .map(|v| v.as_ref() as &(dyn ToSql + Sync))
            .collect()
    }
}

fn check_required_objects(
    present: &std::collections::HashSet<String>,
    required: &[&str],
    schema: &str,
    kind: &str,
) -> Result<(), ModError> {
    for name in required {
        if !present.contains(*name) {
            return Err(ModError::Internal(format!(
                "missing required {schema} {kind}: {name}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn pg_err(e: tokio_postgres::Error) -> ModError {
    ModError::Internal(format!("postgres error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn required_object_lists_have_expected_counts() {
        assert_eq!(REQUIRED_OZONE_TABLES.len(), 22);
        assert_eq!(REQUIRED_OZONE_MATVIEWS.len(), 4);
    }

    #[test]
    fn check_required_objects_reports_missing_item() {
        let present: HashSet<String> = REQUIRED_OZONE_TABLES
            .iter()
            .filter(|t| **t != "account_strike")
            .map(|t| (*t).to_owned())
            .collect();
        let err = check_required_objects(&present, REQUIRED_OZONE_TABLES, "public", "table")
            .expect_err("expected missing table error");
        assert!(matches!(err, ModError::Internal(ref m) if m.contains("account_strike")));
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use deadpool_postgres::{Config, Runtime};
    use tokio_postgres::NoTls;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn test_store() -> Result<OzonePgStore, Box<dyn std::error::Error>> {
        let mut cfg = Config::new();
        cfg.url = Some(std::env::var("RSKY_MOD_TEST_DATABASE_URL")?);
        let pool = cfg.create_pool(Some(Runtime::Tokio1), NoTls)?;
        Ok(OzonePgStore::new(pool))
    }

    async fn create_full_dummy_schema(store: &OzonePgStore, schema: &str) -> TestResult {
        let client = store.client().await?;
        client
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema};"
            ))
            .await?;
        for table in REQUIRED_OZONE_TABLES {
            client
                .batch_execute(&format!("CREATE TABLE {schema}.{table} (id int);"))
                .await?;
        }
        for mv in REQUIRED_OZONE_MATVIEWS {
            client
                .batch_execute(&format!(
                    "CREATE MATERIALIZED VIEW {schema}.{mv} AS SELECT 1 AS id;"
                ))
                .await?;
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn verify_schema_fingerprint_passes_on_full_public_schema() -> TestResult {
        let store = test_store()?;
        store.verify_schema_fingerprint().await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn verify_schema_fingerprint_fails_when_required_table_missing() -> TestResult {
        let store = test_store()?;
        let schema = format!("rsky_fp_missing_tbl_{}", std::process::id());
        create_full_dummy_schema(&store, &schema).await?;

        let full_res = store.verify_schema_fingerprint_in_schema(&schema).await;
        let client = store.client().await?;
        client
            .batch_execute(&format!("DROP TABLE {schema}.account_strike;"))
            .await?;
        let missing_res = store.verify_schema_fingerprint_in_schema(&schema).await;
        client
            .batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE;"))
            .await?;

        full_res?;
        let err = missing_res.expect_err("expected missing table error");
        assert!(
            matches!(err, ModError::Internal(ref m) if m.contains("account_strike")),
            "unexpected error: {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn verify_schema_fingerprint_fails_when_required_matview_missing() -> TestResult {
        let store = test_store()?;
        let schema = format!("rsky_fp_missing_mv_{}", std::process::id());
        create_full_dummy_schema(&store, &schema).await?;

        let full_res = store.verify_schema_fingerprint_in_schema(&schema).await;
        let client = store.client().await?;
        client
            .batch_execute(&format!(
                "DROP MATERIALIZED VIEW {schema}.account_record_status_stats;"
            ))
            .await?;
        let missing_res = store.verify_schema_fingerprint_in_schema(&schema).await;
        client
            .batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE;"))
            .await?;

        full_res?;
        let err = missing_res.expect_err("expected missing materialized view error");
        assert!(
            matches!(err, ModError::Internal(ref m) if m.contains("account_record_status_stats")),
            "unexpected error: {err:?}"
        );
        Ok(())
    }
}
