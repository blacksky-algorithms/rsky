CREATE SCHEMA IF NOT EXISTS rsky_mod;

CREATE TABLE IF NOT EXISTS rsky_mod.schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE SEQUENCE IF NOT EXISTS rsky_mod.space_moderation_event_id_seq START WITH -1 INCREMENT BY -1 NO MINVALUE MAXVALUE -1;
CREATE SEQUENCE IF NOT EXISTS rsky_mod.space_subject_status_id_seq   START WITH -1 INCREMENT BY -1 NO MINVALUE MAXVALUE -1;

CREATE TABLE IF NOT EXISTS rsky_mod.space_subject_status (
    id                 BIGINT PRIMARY KEY DEFAULT nextval('rsky_mod.space_subject_status_id_seq'),
    tenant_did         TEXT NOT NULL,
    space_did          TEXT NOT NULL,
    space_type         TEXT NOT NULL,
    space_uri          TEXT NOT NULL,
    subject_key        TEXT NOT NULL,
    subject_type       TEXT NOT NULL,
    author_did         TEXT NOT NULL,
    record_cid         TEXT,
    review_state       TEXT NOT NULL,
    takendown          BOOLEAN NOT NULL DEFAULT FALSE,
    appealed           BOOLEAN NOT NULL DEFAULT FALSE,
    mute_until         TEXT,
    suspend_until      TEXT,
    last_reported_at   TEXT,
    last_reviewed_at   TEXT,
    last_reviewed_by   TEXT,
    report_count       INTEGER NOT NULL DEFAULT 0,
    priority_score     INTEGER NOT NULL DEFAULT 0,
    tags               TEXT[] NOT NULL DEFAULT '{}',
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    UNIQUE (tenant_did, subject_key)
);

CREATE INDEX IF NOT EXISTS space_status_reported_idx     ON rsky_mod.space_subject_status (tenant_did, last_reported_at COLLATE "C" DESC NULLS LAST, id DESC);
CREATE INDEX IF NOT EXISTS space_status_reported_asc_idx ON rsky_mod.space_subject_status (tenant_did, last_reported_at COLLATE "C" ASC NULLS LAST, id ASC);
CREATE INDEX IF NOT EXISTS space_status_reviewed_idx     ON rsky_mod.space_subject_status (tenant_did, last_reviewed_at COLLATE "C" DESC NULLS LAST, id DESC);
CREATE INDEX IF NOT EXISTS space_status_reviewed_asc_idx ON rsky_mod.space_subject_status (tenant_did, last_reviewed_at COLLATE "C" ASC NULLS LAST, id ASC);
CREATE INDEX IF NOT EXISTS space_status_tags_idx         ON rsky_mod.space_subject_status USING GIN (tags);
CREATE INDEX IF NOT EXISTS space_status_author_idx   ON rsky_mod.space_subject_status (tenant_did, author_did, id DESC);
CREATE INDEX IF NOT EXISTS space_status_scope_idx    ON rsky_mod.space_subject_status (tenant_did, space_did, space_type, space_uri);

CREATE TABLE IF NOT EXISTS rsky_mod.space_moderation_event (
    id                 BIGINT PRIMARY KEY DEFAULT nextval('rsky_mod.space_moderation_event_id_seq'),
    tenant_did         TEXT NOT NULL,
    space_did          TEXT NOT NULL,
    space_type         TEXT NOT NULL,
    space_uri          TEXT NOT NULL,
    subject_key        TEXT NOT NULL,
    subject_type       TEXT NOT NULL,
    author_did         TEXT NOT NULL,
    record_cid         TEXT,
    action             TEXT NOT NULL,
    created_by         TEXT NOT NULL,
    comment            TEXT,
    meta               JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS space_event_time_id_idx   ON rsky_mod.space_moderation_event (tenant_did, created_at COLLATE "C" DESC, id DESC);
CREATE INDEX IF NOT EXISTS space_event_author_idx    ON rsky_mod.space_moderation_event (tenant_did, author_did, created_at COLLATE "C" DESC, id DESC);
CREATE INDEX IF NOT EXISTS space_event_subject_idx   ON rsky_mod.space_moderation_event (tenant_did, subject_key, created_at COLLATE "C" DESC, id DESC);
CREATE INDEX IF NOT EXISTS space_event_scope_idx     ON rsky_mod.space_moderation_event (tenant_did, space_did, space_type, space_uri);

CREATE TABLE IF NOT EXISTS rsky_mod.space_report (
    id                 BIGSERIAL PRIMARY KEY,
    tenant_did         TEXT NOT NULL,
    space_did          TEXT NOT NULL,
    space_type         TEXT NOT NULL,
    space_uri          TEXT NOT NULL,
    subject_key        TEXT NOT NULL,
    author_did         TEXT NOT NULL,
    reporter_did       TEXT NOT NULL,
    reason_type        TEXT NOT NULL,
    reason             TEXT,
    event_id           BIGINT NOT NULL REFERENCES rsky_mod.space_moderation_event(id),
    snapshot_json      JSONB,
    created_at         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS space_report_subject_idx  ON rsky_mod.space_report (tenant_did, subject_key, created_at DESC);

CREATE TABLE IF NOT EXISTS rsky_mod.space_label_record (
    tenant_did         TEXT NOT NULL,
    space_uri          TEXT NOT NULL,
    subject_key        TEXT NOT NULL,
    val                TEXT NOT NULL,
    rkey               TEXT NOT NULL,
    neg                BOOLEAN NOT NULL DEFAULT FALSE,
    exp                TEXT,
    applied_by         TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    PRIMARY KEY (tenant_did, space_uri, subject_key, val)
);

CREATE TABLE IF NOT EXISTS rsky_mod.space_label_outbox (
    id                 BIGSERIAL PRIMARY KEY,
    tenant_did         TEXT NOT NULL,
    space_uri          TEXT NOT NULL,
    subject_key        TEXT NOT NULL,
    val                TEXT NOT NULL,
    rkey               TEXT NOT NULL,
    op                 TEXT NOT NULL,
    payload_json       JSONB NOT NULL,
    status             TEXT NOT NULL DEFAULT 'pending',
    attempts           INTEGER NOT NULL DEFAULT 0,
    next_attempt_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error         TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS space_outbox_fifo_idx     ON rsky_mod.space_label_outbox (tenant_did, subject_key, id ASC)
    WHERE status IN ('pending', 'in_flight');
CREATE INDEX IF NOT EXISTS space_outbox_ready_idx    ON rsky_mod.space_label_outbox (next_attempt_at ASC, id ASC)
    WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS rsky_mod.space_bans (
    tenant_did         TEXT NOT NULL,
    space_uri          TEXT NOT NULL,
    member_did         TEXT NOT NULL,
    banned_by          TEXT NOT NULL,
    reason             TEXT,
    expires_at         TEXT,
    created_at         TEXT NOT NULL,
    PRIMARY KEY (tenant_did, space_uri, member_did)
);
