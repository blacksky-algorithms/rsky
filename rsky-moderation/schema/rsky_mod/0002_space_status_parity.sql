ALTER TABLE rsky_mod.space_subject_status
    ADD COLUMN IF NOT EXISTS last_appealed_at TEXT,
    ADD COLUMN IF NOT EXISTS comment TEXT;

ALTER TABLE rsky_mod.space_subject_status
    ALTER COLUMN appealed DROP NOT NULL,
    ALTER COLUMN appealed DROP DEFAULT;

UPDATE rsky_mod.space_subject_status
SET appealed = NULL
WHERE appealed = FALSE
  AND NOT EXISTS (
      SELECT 1
      FROM rsky_mod.space_moderation_event e
      WHERE e.tenant_did = rsky_mod.space_subject_status.tenant_did
        AND e.subject_key = rsky_mod.space_subject_status.subject_key
        AND (
            e.action = 'tools.ozone.moderation.defs#modEventResolveAppeal'
            OR (
                e.action = 'tools.ozone.moderation.defs#modEventReport'
                AND e.meta->>'reportType' IN (
                    'com.atproto.moderation.defs#reasonAppeal',
                    'tools.ozone.report.defs#reasonAppeal'
                )
            )
        )
  );
