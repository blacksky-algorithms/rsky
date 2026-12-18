pub const LABEL_SEQ_ADVISORY_LOCK_KEY: i64 = 0x5253_4b59_4c42_4c53;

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
