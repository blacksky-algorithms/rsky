pub const SQL_GET_EVENT_BY_ID: &str = r#"
SELECT id, action, "subjectType", "subjectDid", "subjectUri", "subjectCid",
       "createLabelVals", "negateLabelVals", comment, "createdAt", "createdBy",
       "durationInHours", "expiresAt", meta, "legacyRefId", "modTool"
FROM public.moderation_event
WHERE id = $1
"#;

pub const SQL_GET_SUBJECT_STATUS: &str = r#"
SELECT id, did, "recordPath", "convoId", "recordCid", "reviewState",
       takendown, appealed, "muteUntil", "suspendUntil", "lastReportedAt",
       "lastReviewedAt", "lastReviewedBy", tags, "priorityScore", "createdAt", "updatedAt"
FROM public.moderation_subject_status
WHERE did = $1 AND "recordPath" = $2 AND "convoId" = $3
"#;
