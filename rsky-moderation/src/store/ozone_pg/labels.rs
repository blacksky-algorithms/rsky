use super::events::TxError;
use super::{pg_err, LabelSigner, OzonePgStore, SqlParams};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use rsky_common::sign::{secret_key_from_hex, sign_dag_cbor};
use rsky_moderation_core::views::{AtprotoBytesView, LabelView};
use rsky_moderation_core::{ModError, PublicLabelOp};
use serde::{Deserialize, Serialize};
use tokio_postgres::{GenericClient, Row, Transaction};

pub const LABEL_SEQ_ADVISORY_LOCK_KEY: i64 = 0x5253_4b59_4c42_4c53;

pub const LABEL_CHANNEL: &str = "label_channel";

pub const SQL_GET_ACTIVE_SIGNING_KEY: &str = r#"
SELECT id, key
FROM public.signing_key
ORDER BY id DESC
LIMIT 1
"#;

pub const SQL_QUERY_LABELS_BY_CURSOR: &str = r#"
SELECT id, src, uri, cid, val, neg, cts, exp, sig, "signingKeyId"
FROM public.label
WHERE id > $1
ORDER BY id ASC
LIMIT $2
"#;

pub const SQL_SELECT_SIGNING_KEY_ID: &str = r#"
SELECT id
FROM public.signing_key
WHERE key = $1
"#;

pub const SQL_INSERT_SIGNING_KEY: &str = r#"
INSERT INTO public.signing_key (key)
VALUES ($1)
ON CONFLICT (key) DO UPDATE SET key = EXCLUDED.key
RETURNING id
"#;

pub const SQL_LABEL_SEQ_LOCK: &str = "SELECT pg_advisory_xact_lock($1)";

pub const SQL_UPSERT_LABEL: &str = r#"
INSERT INTO public.label (src, uri, cid, val, neg, cts, exp, sig, "signingKeyId")
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (src, uri, cid, val) DO UPDATE SET
    id = EXCLUDED.id,
    neg = EXCLUDED.neg,
    cts = EXCLUDED.cts,
    exp = EXCLUDED.exp,
    sig = EXCLUDED.sig,
    "signingKeyId" = EXCLUDED."signingKeyId"
RETURNING id, src, uri, cid, val, neg, cts, exp, sig, "signingKeyId"
"#;

pub const SQL_NOTIFY_LABEL_CHANNEL: &str = "SELECT pg_notify('label_channel', $1)";

pub const SQL_RESIGN_LABEL: &str = r#"
UPDATE public.label
SET sig = $1, "signingKeyId" = $2
WHERE id = $3
"#;

pub const SQL_LATEST_LABEL_ID: &str = "SELECT COALESCE(MAX(id), 0)::bigint FROM public.label";

pub const SQL_ACTIVE_LABEL_VALS_FOR_URI: &str = r#"
SELECT val
FROM public.label
WHERE src = $1
  AND uri = $2
  AND cid = $3
  AND val = ANY($4)
  AND neg = false
  AND (exp IS NULL OR exp > $5)
"#;

pub const SQL_ACTIVE_LABELS_FOR_URIS: &str = r#"
SELECT id, src, uri, cid, val, neg, cts, exp, sig, "signingKeyId"
FROM public.label
WHERE uri = ANY($1) AND neg = false AND (exp IS NULL OR exp > $2)
ORDER BY id ASC
"#;

const LABEL_COLUMNS: &str = r#"id, src, uri, cid, val, neg, cts, exp, sig, "signingKeyId""#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedLabelRow {
    pub id: i64,
    pub src: String,
    pub uri: String,
    pub cid: String,
    pub val: String,
    pub neg: bool,
    pub cts: String,
    pub exp: Option<String>,
    pub sig: Option<Vec<u8>>,
    pub signing_key_id: Option<i32>,
}

impl SignedLabelRow {
    pub fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            id: row.try_get("id").map_err(pg_err)?,
            src: row.try_get("src").map_err(pg_err)?,
            uri: row.try_get("uri").map_err(pg_err)?,
            cid: row.try_get("cid").map_err(pg_err)?,
            val: row.try_get("val").map_err(pg_err)?,
            neg: row.try_get("neg").map_err(pg_err)?,
            cts: row.try_get("cts").map_err(pg_err)?,
            exp: row.try_get("exp").map_err(pg_err)?,
            sig: row.try_get("sig").map_err(pg_err)?,
            signing_key_id: row.try_get("signingKeyId").map_err(pg_err)?,
        })
    }

    pub fn to_wire(&self) -> WireLabel {
        WireLabel {
            ver: 1,
            src: self.src.clone(),
            uri: self.uri.clone(),
            cid: (!self.cid.is_empty()).then(|| self.cid.clone()),
            val: self.val.clone(),
            neg: self.neg.then_some(true),
            cts: self.cts.clone(),
            exp: self.exp.clone(),
            sig: self.sig.clone(),
        }
    }

    pub fn to_label_view(&self) -> LabelView {
        let wire = self.to_wire();
        LabelView {
            ver: wire.ver,
            src: wire.src,
            uri: wire.uri,
            cid: wire.cid,
            val: wire.val,
            neg: wire.neg,
            cts: wire.cts,
            exp: wire.exp,
            sig: wire.sig.map(|s| AtprotoBytesView {
                bytes: STANDARD_NO_PAD.encode(s),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireLabel {
    pub ver: i64,
    pub src: String,
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub val: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neg: Option<bool>,
    pub cts: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "opt_atproto_bytes"
    )]
    pub sig: Option<Vec<u8>>,
}

impl WireLabel {
    pub fn unsigned(&self) -> Self {
        Self {
            sig: None,
            ..self.clone()
        }
    }

    pub fn to_json(&self) -> Result<serde_json::Value, ModError> {
        serde_json::to_value(self)
            .map_err(|e| ModError::Internal(format!("label json encode failed: {e}")))
    }
}

mod opt_atproto_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => rsky_lexicon::atproto_bytes::serialize(bytes, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        rsky_lexicon::atproto_bytes::deserialize(d).map(Some)
    }
}

pub fn sign_wire_label(label: &WireLabel, signing_key_hex: &str) -> Result<Vec<u8>, ModError> {
    let key = secret_key_from_hex(signing_key_hex)
        .map_err(|e| ModError::Internal(format!("invalid label signing key: {e}")))?;
    let sig = sign_dag_cbor(&label.unsigned(), &key)
        .map_err(|e| ModError::Internal(format!("label signing failed: {e}")))?;
    Ok(sig.to_vec())
}

pub async fn ensure_signing_key<C: GenericClient>(
    client: &C,
    signing_key_did: &str,
) -> Result<i32, ModError> {
    if let Some(row) = client
        .query_opt(SQL_SELECT_SIGNING_KEY_ID, &[&signing_key_did])
        .await
        .map_err(pg_err)?
    {
        return row.try_get(0).map_err(pg_err);
    }
    client
        .query_one(SQL_INSERT_SIGNING_KEY, &[&signing_key_did])
        .await
        .map_err(pg_err)?
        .try_get(0)
        .map_err(pg_err)
}

pub async fn upsert_labels_in_tx(
    tx: &Transaction<'_>,
    src: &str,
    signing_key_hex: &str,
    signing_key_id: i32,
    ops: &[PublicLabelOp],
) -> Result<Vec<SignedLabelRow>, TxError> {
    if ops.is_empty() {
        return Ok(Vec::new());
    }
    let key = secret_key_from_hex(signing_key_hex)
        .map_err(|e| ModError::Internal(format!("invalid label signing key: {e}")))?;

    tx.execute(SQL_LABEL_SEQ_LOCK, &[&LABEL_SEQ_ADVISORY_LOCK_KEY])
        .await?;

    let mut out = Vec::with_capacity(ops.len());
    for op in ops {
        let unsigned = WireLabel {
            ver: 1,
            src: src.to_owned(),
            uri: op.uri.clone(),
            cid: (!op.cid.is_empty()).then(|| op.cid.clone()),
            val: op.val.clone(),
            neg: op.neg.then_some(true),
            cts: op.cts.clone(),
            exp: op.exp.clone(),
            sig: None,
        };
        let sig = sign_dag_cbor(&unsigned, &key)
            .map_err(|e| ModError::Internal(format!("label signing failed: {e}")))?
            .to_vec();
        let row = tx
            .query_one(
                SQL_UPSERT_LABEL,
                &[
                    &src,
                    &op.uri,
                    &op.cid,
                    &op.val,
                    &op.neg,
                    &op.cts,
                    &op.exp,
                    &sig,
                    &signing_key_id,
                ],
            )
            .await?;
        out.push(SignedLabelRow::from_row(&row)?);
    }

    let max_id = out.iter().map(|r| r.id).max().unwrap_or_default();
    tx.execute(SQL_NOTIFY_LABEL_CHANNEL, &[&max_id.to_string()])
        .await?;
    Ok(out)
}

pub async fn active_label_vals_for_uri<C: GenericClient>(
    client: &C,
    src: &str,
    uri: &str,
    cid: &str,
    vals: &[String],
    now_iso: &str,
) -> Result<Vec<String>, TxError> {
    client
        .query(
            SQL_ACTIVE_LABEL_VALS_FOR_URI,
            &[&src, &uri, &cid, &vals, &now_iso],
        )
        .await?
        .iter()
        .map(|r| r.try_get(0).map_err(TxError::from))
        .collect()
}

impl OzonePgStore {
    pub async fn active_labels_for_uris(
        &self,
        uris: &[String],
        now_iso: &str,
    ) -> Result<Vec<SignedLabelRow>, ModError> {
        if uris.is_empty() {
            return Ok(Vec::new());
        }
        let client = self.client().await?;
        let rows = client
            .query(SQL_ACTIVE_LABELS_FOR_URIS, &[&uris, &now_iso])
            .await
            .map_err(pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut label = SignedLabelRow::from_row(row)?;
            if let Some(signer) = self.label_signer() {
                ensure_label_sig(
                    &**client,
                    &mut label,
                    &signer.src,
                    &signer.signing_key_hex,
                    Some(signer.signing_key_id),
                )
                .await?;
            }
            out.push(label);
        }
        Ok(out)
    }
}

pub async fn query_labels<C: GenericClient>(
    client: &C,
    uri_patterns: &[String],
    sources: &[String],
    limit: i64,
    cursor: Option<i64>,
    signer: Option<&LabelSigner>,
) -> Result<(Vec<SignedLabelRow>, Option<String>), ModError> {
    query_labels_with_options(client, uri_patterns, sources, limit, cursor, signer, false).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UriMatch {
    Exact(String),
    Prefix(String),
}

fn parse_uri_patterns(
    uri_patterns: &[String],
    wildcards_enabled: bool,
) -> Result<Option<Vec<UriMatch>>, ModError> {
    if !wildcards_enabled && uri_patterns.iter().any(|p| p.contains('*')) {
        return Err(ModError::InvalidRequest(
            "Support for wildcard label queries is temporarily disabled".to_owned(),
        ));
    }
    if uri_patterns.iter().any(|p| p == "*") {
        return Ok(None);
    }
    uri_patterns
        .iter()
        .map(|pattern| match pattern.find('*') {
            None => Ok(UriMatch::Exact(pattern.clone())),
            Some(idx) if idx == pattern.len() - 1 => Ok(UriMatch::Prefix(
                pattern[..idx].replace('%', "").replace('_', "\\_"),
            )),
            Some(_) => Err(ModError::InvalidRequest(format!(
                "invalid pattern: {pattern}"
            ))),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

pub async fn query_labels_with_options<C: GenericClient>(
    client: &C,
    uri_patterns: &[String],
    sources: &[String],
    limit: i64,
    cursor: Option<i64>,
    signer: Option<&LabelSigner>,
    wildcards_enabled: bool,
) -> Result<(Vec<SignedLabelRow>, Option<String>), ModError> {
    let matches = parse_uri_patterns(uri_patterns, wildcards_enabled)?;

    let mut params = SqlParams::default();
    let mut clauses: Vec<String> = Vec::new();

    if let Some(matches) = matches {
        if matches.is_empty() {
            return Ok((Vec::new(), None));
        }
        let ors: Vec<String> = matches
            .into_iter()
            .map(|m| match m {
                UriMatch::Exact(uri) => format!("uri = {}", params.bind(uri)),
                UriMatch::Prefix(prefix) => {
                    format!("uri LIKE {}", params.bind(format!("{prefix}%")))
                }
            })
            .collect();
        clauses.push(format!("({})", ors.join(" OR ")));
    }
    if !sources.is_empty() {
        clauses.push(format!("src = ANY({})", params.bind(sources.to_vec())));
    }
    if let Some(cursor) = cursor {
        clauses.push(format!("id > {}", params.bind(cursor)));
    }
    let limit_p = params.bind(limit);

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let sql = format!(
        "SELECT {LABEL_COLUMNS} FROM public.label {where_sql} ORDER BY id ASC LIMIT {limit_p}"
    );
    let rows = client.query(&sql, &params.refs()).await.map_err(pg_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut label = SignedLabelRow::from_row(row)?;
        if let Some(signer) = signer {
            ensure_label_sig(
                client,
                &mut label,
                &signer.src,
                &signer.signing_key_hex,
                Some(signer.signing_key_id),
            )
            .await?;
        }
        out.push(label);
    }
    let next_cursor = out.last().map(|l| l.id.to_string());
    Ok((out, next_cursor))
}

pub(crate) async fn ensure_label_sig<C: GenericClient>(
    client: &C,
    label: &mut SignedLabelRow,
    signer_src: &str,
    signing_key_hex: &str,
    signing_key_id: Option<i32>,
) -> Result<(), ModError> {
    if label.src != signer_src {
        return Ok(());
    }
    let stale_key = signing_key_id.is_some() && label.signing_key_id != signing_key_id;
    if label.sig.is_some() && !stale_key {
        return Ok(());
    }
    let sig = sign_wire_label(&label.to_wire(), signing_key_hex)?;
    if let Err(e) = client
        .execute(SQL_RESIGN_LABEL, &[&sig, &signing_key_id, &label.id])
        .await
    {
        tracing::error!(label_id = label.id, error = %e, "failed to update resigned label");
    }
    label.sig = Some(sig);
    label.signing_key_id = signing_key_id;
    Ok(())
}

pub async fn fetch_labels_after_cursor<C: GenericClient>(
    client: &C,
    cursor: i64,
    limit: i64,
) -> Result<Vec<SignedLabelRow>, ModError> {
    client
        .query(SQL_QUERY_LABELS_BY_CURSOR, &[&cursor, &limit])
        .await
        .map_err(pg_err)?
        .iter()
        .map(SignedLabelRow::from_row)
        .collect()
}

pub async fn latest_label_id<C: GenericClient>(client: &C) -> Result<i64, ModError> {
    client
        .query_one(SQL_LATEST_LABEL_ID, &[])
        .await
        .map_err(pg_err)?
        .try_get(0)
        .map_err(pg_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestResult = Result<(), Box<dyn std::error::Error>>;
    use rsky_common::sign::{canonical_dag_cbor_encode, public_key_from_secret, verify_dag_cbor};

    const PRIV_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const GOLDEN_CASE2_SIG: &str = "c781e352b0f595f7d33c396f0bdf3c265f1cb025885dd9a8e03f0aa2c20ad92d590b2e43440d95b683a4efd1467893b63ac1e37da0b47705e9c740363e78d3af";

    fn row(cid: &str, neg: bool, sig: Option<Vec<u8>>) -> SignedLabelRow {
        SignedLabelRow {
            id: 7,
            src: "did:plc:d2mkddsbmnrgr3domzg5qexf".to_owned(),
            uri: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
            cid: cid.to_owned(),
            val: "!takedown".to_owned(),
            neg,
            cts: "2026-12-17T23:45:00.000Z".to_owned(),
            exp: None,
            sig,
            signing_key_id: Some(1),
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn wire_label_omits_empty_cid_and_false_neg_and_matches_golden_sig() -> TestResult {
        let wire = row("", false, None).to_wire();
        assert_eq!(wire.cid, None);
        assert_eq!(wire.neg, None);
        let sig = sign_wire_label(&wire, PRIV_HEX)?;
        assert_eq!(hex(&sig), GOLDEN_CASE2_SIG);
        let pk = public_key_from_secret(&secret_key_from_hex(PRIV_HEX)?);
        assert!(verify_dag_cbor(&wire.unsigned(), &sig, &pk)?);
        Ok(())
    }

    #[test]
    fn signing_ignores_existing_sig_field() -> TestResult {
        let with_sig = row("", false, Some(vec![9; 64])).to_wire();
        let sig = sign_wire_label(&with_sig, PRIV_HEX)?;
        assert_eq!(hex(&sig), GOLDEN_CASE2_SIG);
        Ok(())
    }

    #[test]
    fn json_sig_is_dollar_bytes_unpadded_and_cbor_sig_is_byte_string() -> TestResult {
        let mut wire = row("bafyx", true, None).to_wire();
        wire.sig = Some(vec![0xab; 64]);
        let json = wire.to_json()?;
        let b64 = json["sig"]["$bytes"].as_str().ok_or("sig")?;
        assert!(!b64.ends_with('='));
        assert_eq!(json["neg"], serde_json::json!(true));
        assert_eq!(json["cid"], serde_json::json!("bafyx"));
        assert_eq!(json["ver"], serde_json::json!(1));
        assert!(json.get("exp").is_none());

        let mut labeled = row("bafyx", true, None);
        labeled.sig = wire.sig.clone();
        assert_eq!(serde_json::to_value(labeled.to_label_view())?, json);

        let back: WireLabel = serde_json::from_value(json)?;
        assert_eq!(back, wire);

        let cbor = canonical_dag_cbor_encode(&wire)?;
        let needle = [&[0x63u8, b's', b'i', b'g', 0x58, 0x40][..], &[0xab; 64][..]].concat();
        assert!(cbor.windows(needle.len()).any(|w| w == needle.as_slice()));
        Ok(())
    }

    #[test]
    fn uri_pattern_parsing_matches_ozone_0_10_9() -> TestResult {
        let star = vec!["*".to_owned()];
        assert!(matches!(
            parse_uri_patterns(&star, false),
            Err(ModError::InvalidRequest(m)) if m == "Support for wildcard label queries is temporarily disabled"
        ));
        let prefix = vec!["at://did:plc:abc*".to_owned()];
        assert!(matches!(
            parse_uri_patterns(&prefix, false),
            Err(ModError::InvalidRequest(_))
        ));
        assert_eq!(
            parse_uri_patterns(&prefix, true)?,
            Some(vec![UriMatch::Prefix("at://did:plc:abc".to_owned())])
        );
        assert_eq!(parse_uri_patterns(&star, true)?, None);
        let mid = vec!["at://*/x".to_owned()];
        assert!(matches!(
            parse_uri_patterns(&mid, true),
            Err(ModError::InvalidRequest(m)) if m.starts_with("invalid pattern")
        ));
        let escaped = vec!["at://a_b%c*".to_owned()];
        assert_eq!(
            parse_uri_patterns(&escaped, true)?,
            Some(vec![UriMatch::Prefix("at://a\\_bc".to_owned())])
        );
        let exact = vec!["did:plc:abc".to_owned()];
        assert_eq!(
            parse_uri_patterns(&exact, false)?,
            Some(vec![UriMatch::Exact("did:plc:abc".to_owned())])
        );
        Ok(())
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use deadpool_postgres::{Config, Runtime};
    use tokio_postgres::NoTls;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    const PRIV_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_query_labels_skips_resigning_foreign_src() -> TestResult {
        let mut cfg = Config::new();
        cfg.url = Some(crate::config::test_database_url()?);
        let pool = cfg.create_pool(Some(Runtime::Tokio1), NoTls)?;
        let raw = OzonePgStore::new(pool);
        let signing_key_id = raw
            .ensure_signing_key("did:key:label-foreign-guard")
            .await?;
        let local_src = format!("did:plc:localsrc{}", std::process::id());
        let foreign_src = format!("did:plc:foreignsrc{}", std::process::id());
        let store = raw.with_label_signer(LabelSigner {
            src: local_src.clone(),
            signing_key_hex: PRIV_HEX.to_owned(),
            signing_key_id,
        });
        let local_uri = format!(
            "at://did:plc:subjlocal{}/app.bsky.feed.post/1",
            std::process::id()
        );
        let foreign_uri = format!(
            "at://did:plc:subjforeign{}/app.bsky.feed.post/1",
            std::process::id()
        );
        let client = store.client().await?;
        for (src, uri) in [(&local_src, &local_uri), (&foreign_src, &foreign_uri)] {
            client
                .execute(
                    r#"INSERT INTO public.label (src, uri, cid, val, neg, cts, exp, sig, "signingKeyId")
VALUES ($1, $2, '', 'spam', false, '2026-12-17T00:00:00.000Z', NULL, NULL, NULL)
ON CONFLICT (src, uri, cid, val) DO UPDATE SET sig = NULL, "signingKeyId" = NULL"#,
                    &[src, uri],
                )
                .await?;
        }

        let (rows, _) = store
            .query_labels(&[local_uri.clone(), foreign_uri.clone()], &[], 10, None)
            .await?;
        let local_row = rows
            .iter()
            .find(|r| r.uri == local_uri)
            .ok_or("missing local label")?;
        let foreign_row = rows
            .iter()
            .find(|r| r.uri == foreign_uri)
            .ok_or("missing foreign label")?;
        assert!(local_row.sig.is_some());
        assert_eq!(local_row.signing_key_id, Some(signing_key_id));
        assert!(foreign_row.sig.is_none());
        assert_eq!(foreign_row.signing_key_id, None);

        let persisted_local = client
            .query_one(
                r#"SELECT sig, "signingKeyId" FROM public.label WHERE src = $1 AND uri = $2"#,
                &[&local_src, &local_uri],
            )
            .await?;
        assert!(persisted_local.get::<_, Option<Vec<u8>>>(0).is_some());
        assert_eq!(
            persisted_local.get::<_, Option<i32>>(1),
            Some(signing_key_id)
        );

        let persisted_foreign = client
            .query_one(
                r#"SELECT sig, "signingKeyId" FROM public.label WHERE src = $1 AND uri = $2"#,
                &[&foreign_src, &foreign_uri],
            )
            .await?;
        assert!(persisted_foreign.get::<_, Option<Vec<u8>>>(0).is_none());
        assert_eq!(persisted_foreign.get::<_, Option<i32>>(1), None);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_active_label_vals_filters_src_cid_and_exp() -> TestResult {
        let mut cfg = Config::new();
        cfg.url = Some(crate::config::test_database_url()?);
        let pool = cfg.create_pool(Some(Runtime::Tokio1), NoTls)?;
        let store = OzonePgStore::new(pool);
        let client = store.client().await?;

        let pid = std::process::id();
        let own_src = format!("did:plc:ownact{pid}");
        let other_src = format!("did:plc:othact{pid}");
        let uri = format!("at://did:plc:subjact{pid}/app.bsky.feed.post/1");
        let cid_match = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let cid_other = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let now = "2026-12-22T12:00:00.000Z";
        let past = "2026-12-21T12:00:00.000Z";
        let future = "2026-12-23T12:00:00.000Z";

        // 1. Expired own label (must be excluded)
        client
            .execute(
                r#"INSERT INTO public.label (src, uri, cid, val, neg, cts, exp)
VALUES ($1, $2, $3, '!suspend', false, $4, $5)
ON CONFLICT (src, uri, cid, val) DO UPDATE SET neg = false, exp = EXCLUDED.exp"#,
                &[&own_src, &uri, &cid_match, &past, &past],
            )
            .await?;
        // 2. Foreign src active label (must be excluded)
        client
            .execute(
                r#"INSERT INTO public.label (src, uri, cid, val, neg, cts, exp)
VALUES ($1, $2, $3, '!takedown', false, $4, NULL)
ON CONFLICT (src, uri, cid, val) DO UPDATE SET neg = false, exp = NULL"#,
                &[&other_src, &uri, &cid_match, &now],
            )
            .await?;
        // 3. Different cid active own label (must be excluded)
        client
            .execute(
                r#"INSERT INTO public.label (src, uri, cid, val, neg, cts, exp)
VALUES ($1, $2, $3, '!takedown', false, $4, NULL)
ON CONFLICT (src, uri, cid, val) DO UPDATE SET neg = false, exp = NULL"#,
                &[&own_src, &uri, &cid_other, &now],
            )
            .await?;

        let vals = vec!["!takedown".to_owned(), "!suspend".to_owned()];
        let none_found =
            active_label_vals_for_uri(&**client, &own_src, &uri, cid_match, &vals, now).await?;
        assert!(none_found.is_empty(), "expected no active labels, got {none_found:?}");

        // 4. Matching own src + cid + unexpired label (must be included)
        client
            .execute(
                r#"INSERT INTO public.label (src, uri, cid, val, neg, cts, exp)
VALUES ($1, $2, $3, '!takedown', false, $4, $5)
ON CONFLICT (src, uri, cid, val) DO UPDATE SET neg = false, exp = EXCLUDED.exp"#,
                &[&own_src, &uri, &cid_match, &now, &future],
            )
            .await?;
        let found =
            active_label_vals_for_uri(&**client, &own_src, &uri, cid_match, &vals, now).await?;
        assert_eq!(found, vec!["!takedown".to_owned()]);
        Ok(())
    }
}
