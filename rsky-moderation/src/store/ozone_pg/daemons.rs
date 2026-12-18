pub const SQL_FETCH_PENDING_REPO_PUSH_EVENTS: &str = r#"
SELECT id, "eventType", "subjectDid", "subjectUri", "subjectBlobCid",
       takedown_ref, attempts, "lastAttempted"
FROM public.repo_push_event
WHERE confirmed = FALSE
ORDER BY id ASC
LIMIT $1
FOR UPDATE SKIP LOCKED
"#;
