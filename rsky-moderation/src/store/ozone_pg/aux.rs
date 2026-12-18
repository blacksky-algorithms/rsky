pub const SQL_LIST_MEMBERS: &str = r#"
SELECT did, role, disabled, "createdAt", "updatedAt", "lastUpdatedBy"
FROM public.member
ORDER BY "createdAt" DESC
LIMIT $1
"#;

pub const SQL_LIST_COMMUNICATION_TEMPLATES: &str = r#"
SELECT id, name, subject, "contentMarkdown", disabled, lang,
       "createdAt", "updatedAt", "lastUpdatedBy"
FROM public.communication_template
ORDER BY id ASC
"#;

pub const SQL_QUERY_SAFELINK_EVENTS: &str = r#"
SELECT id, "eventType", url, pattern, action, reason, "createdBy", "createdAt", comment
FROM public.safelink_event
ORDER BY id DESC
LIMIT $1
"#;
