use crate::authz::{Authorized, ReadScope};
use crate::config::TenantConfig;
use crate::host::OzoneHost;
use crate::store::ModerationStorage;
use rsky_moderation_core::command::{
    CreateReportCmd, CreateReportOutput, EmitEventCmd, GetConfigCmd, GetEventCmd, GetRecordCmd,
    GetRecordsCmd, GetRepoCmd, GetReposCmd, QueryEventsCmd, QueryStatusesCmd,
};
use rsky_moderation_core::{GrantSpec, ModError};
use serde_json::{json, Map, Value};

pub const ROLE_ADMIN: &str = "tools.ozone.team.defs#roleAdmin";
pub const MAX_BATCH_LOOKUP: usize = 100;

/// Distinguishes "no Ozone database configured" from "storage present, operation not wired".
fn store_pending(host: &OzoneHost, op: &'static str) -> ModError {
    match host.storage() {
        ModerationStorage::InMemoryStub => {
            ModError::Unavailable(format!("moderation storage is not configured for {op}"))
        }
        #[cfg(feature = "postgres")]
        ModerationStorage::Postgres { .. } => ModError::NotImplemented(op),
    }
}

fn reporter_did(grant: &GrantSpec, host: &OzoneHost) -> String {
    grant.actor_did.as_ref().map_or_else(
        || host.tenant().labeler_did.to_string(),
        ToString::to_string,
    )
}

pub(crate) async fn do_create_report(
    host: &OzoneHost,
    authorized: Authorized<CreateReportCmd>,
) -> Result<CreateReportOutput, ModError> {
    let (cmd, grant) = authorized.into_parts();
    if cmd.reason_type.trim().is_empty() {
        return Err(ModError::InvalidRequest(
            "reasonType is required".to_owned(),
        ));
    }
    let _reported_by = reporter_did(&grant, host);
    let _created_at = host.clock().now_iso_ms();
    Err(store_pending(host, "do_create_report"))
}

fn label_vals(event: &Value, key: &str) -> Vec<String> {
    event
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn enforce_label_allowlist(event: &Value, grant: &GrantSpec) -> Result<(), ModError> {
    let Some(allowed) = grant.allowed_label_vals.as_ref() else {
        return Ok(());
    };
    for key in ["createLabelVals", "negateLabelVals"] {
        if let Some(val) = label_vals(event, key)
            .into_iter()
            .find(|v| !allowed.contains(v))
        {
            return Err(ModError::Forbidden(format!(
                "label value not allowed by policy: {val}"
            )));
        }
    }
    Ok(())
}

pub(crate) fn event_type(event: &Value) -> Result<&str, ModError> {
    event
        .get("$type")
        .and_then(Value::as_str)
        .filter(|t| t.starts_with("tools.ozone.moderation.defs#modEvent"))
        .ok_or_else(|| ModError::InvalidRequest("unsupported event $type".to_owned()))
}

pub(crate) async fn do_emit_event(
    host: &OzoneHost,
    authorized: Authorized<EmitEventCmd>,
) -> Result<Value, ModError> {
    let (cmd, grant) = authorized.into_parts();
    event_type(&cmd.event)?;
    enforce_label_allowlist(&cmd.event, &grant)?;
    Err(store_pending(host, "do_emit_event"))
}

pub(crate) fn bounded_limit(params: &Value, default: i64, max: i64) -> Result<i64, ModError> {
    let limit = match params.get("limit") {
        None | Some(Value::Null) => default,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| ModError::InvalidRequest("limit must be an integer".to_owned()))?,
    };
    if !(1..=max).contains(&limit) {
        return Err(ModError::InvalidRequest(format!(
            "limit must be between 1 and {max}"
        )));
    }
    Ok(limit)
}

fn require_public_read(scope: &ReadScope) -> Result<(), ModError> {
    if scope.can_read_public() {
        Ok(())
    } else {
        Err(ModError::Forbidden(
            "caller has no public read scope".to_owned(),
        ))
    }
}

pub(crate) async fn do_query_statuses(
    host: &OzoneHost,
    scope: ReadScope,
    cmd: QueryStatusesCmd,
) -> Result<Value, ModError> {
    require_public_read(&scope)?;
    bounded_limit(&cmd.params, 50, 100)?;
    Err(store_pending(host, "do_query_statuses"))
}

pub(crate) async fn do_query_events(
    host: &OzoneHost,
    scope: ReadScope,
    cmd: QueryEventsCmd,
) -> Result<Value, ModError> {
    require_public_read(&scope)?;
    bounded_limit(&cmd.params, 50, 100)?;
    Err(store_pending(host, "do_query_events"))
}

pub(crate) async fn do_get_event(
    host: &OzoneHost,
    authorized: Authorized<GetEventCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(store_pending(host, "do_get_event"))
}

pub(crate) async fn do_get_repo(
    host: &OzoneHost,
    authorized: Authorized<GetRepoCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(store_pending(host, "do_get_repo"))
}

fn check_batch_len(len: usize, name: &str) -> Result<(), ModError> {
    if len == 0 || len > MAX_BATCH_LOOKUP {
        return Err(ModError::InvalidRequest(format!(
            "{name} must contain between 1 and {MAX_BATCH_LOOKUP} items"
        )));
    }
    Ok(())
}

pub(crate) async fn do_get_repos(
    host: &OzoneHost,
    authorized: Authorized<GetReposCmd>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    check_batch_len(cmd.dids.len(), "dids")?;
    Err(store_pending(host, "do_get_repos"))
}

pub(crate) async fn do_get_record(
    host: &OzoneHost,
    authorized: Authorized<GetRecordCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(store_pending(host, "do_get_record"))
}

pub(crate) async fn do_get_records(
    host: &OzoneHost,
    authorized: Authorized<GetRecordsCmd>,
) -> Result<Value, ModError> {
    let (cmd, _grant) = authorized.into_parts();
    check_batch_len(cmd.subjects.len(), "uris")?;
    Err(store_pending(host, "do_get_records"))
}

fn url_obj(url: Option<&str>) -> Value {
    let mut obj = Map::new();
    if let Some(u) = url {
        obj.insert("url".to_owned(), Value::String(u.to_owned()));
    }
    Value::Object(obj)
}

/// Mirrors @atproto/ozone 0.10.9 getConfig; absent URLs serialize as `{}` like the TS output.
pub(crate) fn build_config_view(tenant: &TenantConfig, grant: &GrantSpec) -> Value {
    let mut viewer = Map::new();
    if grant.actor_did.is_none() {
        viewer.insert("role".to_owned(), Value::String(ROLE_ADMIN.to_owned()));
    }
    json!({
        "appview": url_obj(tenant.appview_url.as_deref()),
        "blobDivert": url_obj(None),
        "pds": url_obj(tenant.pds_url.as_deref()),
        "chat": url_obj(None),
        "viewer": Value::Object(viewer),
    })
}

pub(crate) async fn do_get_config(
    host: &OzoneHost,
    authorized: Authorized<GetConfigCmd>,
) -> Result<Value, ModError> {
    let (_cmd, grant) = authorized.into_parts();
    Ok(build_config_view(host.tenant(), &grant))
}

#[cfg(feature = "http")]
pub use http_facing::*;

#[cfg(feature = "http")]
mod http_facing {
    use crate::clock::Clock;
    use crate::config::TenantConfig;
    use crate::host::OzoneHost;
    use crate::store::ModerationStorage;
    use rsky_identity::safe_fetch::{FetchError, SafeClient};
    use rsky_moderation_core::ModError;
    use rsky_oauth::service_jwt::{create_service_jwt, ServiceJwtError, ServiceJwtPayload};
    use serde_json::Value;
    #[cfg(feature = "postgres")]
    use serde_json::{json, Map};

    pub const QUERY_LABELS_DEFAULT_LIMIT: i64 = 50;
    pub const QUERY_LABELS_MAX_LIMIT: i64 = 250;
    const APPVIEW_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
    const SERVICE_JWT_TTL_SECS: i64 = 60;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct QueryLabelsParams {
        pub uri_patterns: Vec<String>,
        pub sources: Vec<String>,
        pub limit: i64,
        pub cursor: Option<i64>,
    }

    impl QueryLabelsParams {
        pub fn new(
            uri_patterns: Vec<String>,
            sources: Vec<String>,
            limit: Option<i64>,
            cursor: Option<&str>,
        ) -> Result<Self, ModError> {
            if uri_patterns.is_empty() {
                return Err(ModError::InvalidRequest(
                    "uriPatterns is required".to_owned(),
                ));
            }
            if uri_patterns.iter().any(|p| p.contains('*')) {
                return Err(ModError::InvalidRequest(
                    "Support for wildcard label queries is temporarily disabled".to_owned(),
                ));
            }
            let limit = limit.unwrap_or(QUERY_LABELS_DEFAULT_LIMIT);
            if !(1..=QUERY_LABELS_MAX_LIMIT).contains(&limit) {
                return Err(ModError::InvalidRequest(format!(
                    "limit must be between 1 and {QUERY_LABELS_MAX_LIMIT}"
                )));
            }
            let cursor = match cursor.filter(|c| !c.is_empty()) {
                None => None,
                Some(c) => Some(
                    c.parse::<i64>()
                        .map_err(|_| ModError::InvalidRequest("invalid cursor".to_owned()))?,
                ),
            };
            Ok(Self {
                uri_patterns,
                sources,
                limit,
                cursor,
            })
        }
    }

    #[cfg(feature = "postgres")]
    pub fn label_view(label: &crate::sequencer::SequencedLabel) -> Value {
        use base64::Engine;
        let mut obj = Map::new();
        obj.insert("ver".to_owned(), json!(label.ver));
        obj.insert("src".to_owned(), json!(label.src));
        obj.insert("uri".to_owned(), json!(label.uri));
        if let Some(cid) = &label.cid {
            obj.insert("cid".to_owned(), json!(cid));
        }
        obj.insert("val".to_owned(), json!(label.val));
        if let Some(neg) = label.neg {
            obj.insert("neg".to_owned(), json!(neg));
        }
        obj.insert("cts".to_owned(), json!(label.cts));
        if let Some(exp) = &label.exp {
            obj.insert("exp".to_owned(), json!(exp));
        }
        if let Some(sig) = &label.sig {
            let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(sig);
            obj.insert("sig".to_owned(), json!({ "$bytes": b64 }));
        }
        Value::Object(obj)
    }

    pub async fn do_query_labels(
        host: &OzoneHost,
        params: QueryLabelsParams,
    ) -> Result<Value, ModError> {
        match host.storage() {
            ModerationStorage::InMemoryStub => Err(ModError::Unavailable(format!(
                "moderation storage is not configured for queryLabels limit={}",
                params.limit
            ))),
            #[cfg(feature = "postgres")]
            ModerationStorage::Postgres { ozone, .. } => {
                let labels = pg_query_labels(ozone._pool(), &params).await?;
                let cursor = labels.last().map(|l| l.seq.to_string());
                let views: Vec<Value> = labels.iter().map(label_view).collect();
                let mut body = Map::new();
                if let Some(c) = cursor {
                    body.insert("cursor".to_owned(), Value::String(c));
                }
                body.insert("labels".to_owned(), Value::Array(views));
                Ok(Value::Object(body))
            }
        }
    }

    #[cfg(feature = "postgres")]
    async fn pg_query_labels(
        pool: &deadpool_postgres::Pool,
        params: &QueryLabelsParams,
    ) -> Result<Vec<crate::sequencer::SequencedLabel>, ModError> {
        const SQL: &str = r#"
SELECT id::bigint AS id, src, uri, cid, val, neg, cts, exp, sig
FROM public.label
WHERE uri = ANY($1::text[])
  AND (cardinality($2::text[]) = 0 OR src = ANY($2::text[]))
  AND ($3::bigint IS NULL OR id > $3::bigint)
ORDER BY id ASC
LIMIT $4::bigint
"#;
        let client = pool
            .get()
            .await
            .map_err(|e| ModError::Unavailable(format!("postgres pool error: {e}")))?;
        let rows = client
            .query(
                SQL,
                &[
                    &params.uri_patterns,
                    &params.sources,
                    &params.cursor,
                    &params.limit,
                ],
            )
            .await
            .map_err(|e| ModError::Internal(format!("queryLabels failed: {e}")))?;
        rows.iter().map(crate::sequencer::label_from_row).collect()
    }

    pub const APPVIEW_PROXY_LXMS: &[&str] =
        &["app.bsky.actor.getProfiles", "app.bsky.feed.getAuthorFeed"];

    /// AppView reads on behalf of moderators, authenticated with a labeler-signed service JWT.
    #[derive(Debug, Clone)]
    pub struct AppViewProxy {
        client: SafeClient,
    }

    fn fetch_err(e: FetchError) -> ModError {
        ModError::Unavailable(format!("appview request failed: {e}"))
    }

    impl AppViewProxy {
        pub fn new(client: SafeClient) -> Self {
            Self { client }
        }

        fn service_jwt(
            tenant: &TenantConfig,
            clock: &dyn Clock,
            lxm: &str,
        ) -> Result<Option<String>, ModError> {
            let (Some(aud), Some(key_hex)) =
                (tenant.appview_did.as_ref(), tenant.signing_key_hex.as_ref())
            else {
                return Ok(None);
            };
            let key = rsky_common::sign::secret_key_from_hex(key_hex)
                .map_err(|_| ModError::Internal("invalid labeler signing key".to_owned()))?;
            let now = clock.now_unix_secs();
            let payload = ServiceJwtPayload {
                iss: tenant.labeler_did.to_string(),
                aud: aud.clone(),
                exp: now + SERVICE_JWT_TTL_SECS,
                iat: Some(now),
                lxm: Some(lxm.to_owned()),
                jti: None,
            };
            create_service_jwt(&payload, "ES256K", |bytes| {
                rsky_common::sign::sign_sha256_bytes(bytes, &key)
                    .map(|s| s.to_vec())
                    .map_err(|_| ServiceJwtError::BadJwt)
            })
            .map(Some)
            .map_err(|e| ModError::Internal(format!("service jwt signing failed: {e}")))
        }

        pub async fn get(
            &self,
            tenant: &TenantConfig,
            clock: &dyn Clock,
            lxm: &str,
            raw_query: Option<&str>,
        ) -> Result<Value, ModError> {
            if !APPVIEW_PROXY_LXMS.contains(&lxm) {
                return Err(ModError::Forbidden(format!("{lxm} is not proxied")));
            }
            let base = tenant
                .appview_url
                .as_deref()
                .ok_or_else(|| ModError::Unavailable("appview is not configured".to_owned()))?;
            let mut url = format!("{}/xrpc/{lxm}", base.trim_end_matches('/'));
            if let Some(q) = raw_query.filter(|q| !q.is_empty()) {
                url.push('?');
                url.push_str(q);
            }
            let url = self.client.checked(&url).map_err(fetch_err)?;
            let mut builder = self.client.transport().get(url);
            if let Some(jwt) = Self::service_jwt(tenant, clock, lxm)? {
                builder = builder.header("authorization", format!("Bearer {jwt}"));
            }
            let req = builder
                .build()
                .map_err(|e| fetch_err(FetchError::from(e)))?;
            let resp = self.client.send(req).await.map_err(fetch_err)?;
            let (status, body) = SafeClient::read_bounded(resp, APPVIEW_MAX_RESPONSE_BYTES)
                .await
                .map_err(fetch_err)?;
            let parsed: Value = serde_json::from_slice(&body)
                .map_err(|_| ModError::Unavailable("appview returned invalid JSON".to_owned()))?;
            if status.is_success() {
                return Ok(parsed);
            }
            let message = parsed
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("appview request failed")
                .to_owned();
            if status.is_client_error() {
                Err(ModError::InvalidRequest(message))
            } else {
                Err(ModError::Unavailable(message))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_moderation_core::Did;
    use std::collections::BTreeSet;

    fn tenant() -> TenantConfig {
        TenantConfig {
            labeler_did: Did::parse("did:plc:d2mkddsbmnrgr3domzg5qexf").unwrap(),
            public_url: "https://mod.example.com".to_owned(),
            appview_url: Some("https://api.example.com".to_owned()),
            appview_did: None,
            pds_url: None,
            pds_did: None,
            signing_key_hex: None,
            service_tokens: Default::default(),
            peer_mod_policy: Default::default(),
            daemons: Default::default(),
        }
    }

    #[test]
    fn config_view_matches_ozone_shape() {
        let view = build_config_view(&tenant(), &GrantSpec::default());
        assert_eq!(
            view,
            json!({
                "appview": { "url": "https://api.example.com" },
                "blobDivert": {},
                "pds": {},
                "chat": {},
                "viewer": { "role": ROLE_ADMIN },
            })
        );
    }

    #[test]
    fn query_labels_params_reject_wildcards_and_bad_input() {
        assert!(QueryLabelsParams::new(vec!["*".into()], vec![], None, None).is_err());
        assert!(
            QueryLabelsParams::new(vec!["at://did:plc:x/*".into()], vec![], None, None).is_err()
        );
        assert!(QueryLabelsParams::new(vec![], vec![], None, None).is_err());
        assert!(QueryLabelsParams::new(vec!["did:plc:x".into()], vec![], Some(251), None).is_err());
        assert!(QueryLabelsParams::new(vec!["did:plc:x".into()], vec![], None, Some("x")).is_err());
        let ok = QueryLabelsParams::new(vec!["did:plc:x".into()], vec![], None, Some("7")).unwrap();
        assert_eq!(ok.limit, 50);
        assert_eq!(ok.cursor, Some(7));
    }

    #[test]
    fn label_allowlist_is_enforced() {
        let grant = GrantSpec {
            actor_did: None,
            allowed_label_vals: Some(BTreeSet::from(["spam".to_owned()])),
        };
        let ok = json!({ "createLabelVals": ["spam"], "negateLabelVals": [] });
        let bad = json!({ "createLabelVals": ["spam"], "negateLabelVals": ["porn"] });
        assert!(enforce_label_allowlist(&ok, &grant).is_ok());
        assert!(matches!(
            enforce_label_allowlist(&bad, &grant),
            Err(ModError::Forbidden(_))
        ));
    }

    #[test]
    fn label_view_omits_absent_fields_and_encodes_sig() {
        let label = crate::sequencer::SequencedLabel {
            seq: 1,
            ver: 1,
            src: "did:plc:a".into(),
            uri: "did:plc:b".into(),
            cid: None,
            val: "spam".into(),
            neg: None,
            cts: "2026-01-01T00:00:00.000Z".into(),
            exp: None,
            sig: Some(vec![1, 2, 3]),
        };
        assert_eq!(
            label_view(&label),
            json!({
                "ver": 1, "src": "did:plc:a", "uri": "did:plc:b", "val": "spam",
                "cts": "2026-01-01T00:00:00.000Z", "sig": { "$bytes": "AQID" }
            })
        );
    }
}
