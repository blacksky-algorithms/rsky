pub const SQL_FETCH_PENDING_REPO_PUSH_EVENTS: &str = r#"
SELECT id, "eventType", "subjectDid", "takedownRef", attempts, "lastAttempted"
FROM public.repo_push_event
WHERE "confirmedAt" IS NULL
ORDER BY id ASC
LIMIT $1
FOR UPDATE SKIP LOCKED
"#;
