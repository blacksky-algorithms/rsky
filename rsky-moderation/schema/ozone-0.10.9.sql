--
-- PostgreSQL database dump
--

\restrict XkEBXb6BqzxDZb4Ag5510IpkkCEOQLfvLme5vuWRiE7Uh0SsxcCjbbjKUAbqrD2

-- Dumped from database version 16.16 (Debian 16.16-1.pgdg13+1)
-- Dumped by pg_dump version 16.16 (Debian 16.16-1.pgdg13+1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: public; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA public;


--
-- Name: SCHEMA public; Type: COMMENT; Schema: -; Owner: -
--

COMMENT ON SCHEMA public IS 'standard public schema';


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: moderation_event; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.moderation_event (
    id integer NOT NULL,
    action character varying NOT NULL,
    "subjectType" character varying NOT NULL,
    "subjectDid" character varying NOT NULL,
    "subjectUri" character varying,
    "subjectCid" character varying,
    comment text,
    meta jsonb,
    "createdAt" character varying NOT NULL,
    "createdBy" character varying NOT NULL,
    "reversedAt" character varying,
    "reversedBy" character varying,
    "durationInHours" integer,
    "expiresAt" character varying,
    "reversedReason" text,
    "createLabelVals" character varying,
    "negateLabelVals" character varying,
    "legacyRefId" integer,
    "subjectBlobCids" jsonb,
    "addedTags" jsonb,
    "removedTags" jsonb,
    "subjectMessageId" character varying,
    "modTool" jsonb,
    "externalId" character varying,
    "severityLevel" character varying,
    "strikeCount" integer,
    "strikeExpiresAt" character varying,
    "subjectConvoId" character varying
);


--
-- Name: account_events_stats; Type: MATERIALIZED VIEW; Schema: public; Owner: -
--

CREATE MATERIALIZED VIEW public.account_events_stats AS
 SELECT "subjectDid",
    count(*) FILTER (WHERE (((action)::text = 'tools.ozone.moderation.defs#modEventTakedown'::text) AND ("durationInHours" IS NULL))) AS "takedownCount",
    count(*) FILTER (WHERE (((action)::text = 'tools.ozone.moderation.defs#modEventTakedown'::text) AND ("durationInHours" IS NOT NULL))) AS "suspendCount",
    count(*) FILTER (WHERE ((action)::text = 'tools.ozone.moderation.defs#modEventEscalate'::text)) AS "escalateCount",
    count(*) FILTER (WHERE (((action)::text = 'tools.ozone.moderation.defs#modEventReport'::text) AND ((meta ->> 'reportType'::text) <> ALL (ARRAY['com.atproto.moderation.defs#reasonAppeal'::text, 'tools.ozone.report.defs#reasonAppeal'::text])))) AS "reportCount",
    count(*) FILTER (WHERE (((action)::text = 'tools.ozone.moderation.defs#modEventReport'::text) AND ((meta ->> 'reportType'::text) = ANY (ARRAY['com.atproto.moderation.defs#reasonAppeal'::text, 'tools.ozone.report.defs#reasonAppeal'::text])))) AS "appealCount"
   FROM public.moderation_event
  WHERE ((("subjectType")::text = 'com.atproto.admin.defs#repoRef'::text) AND ("subjectUri" IS NULL))
  GROUP BY "subjectDid"
  WITH NO DATA;


--
-- Name: record_events_stats; Type: MATERIALIZED VIEW; Schema: public; Owner: -
--

CREATE MATERIALIZED VIEW public.record_events_stats AS
 SELECT "subjectDid",
    COALESCE("subjectUri", (COALESCE(NULLIF(("subjectConvoId")::text, ''::text), NULLIF((meta ->> 'convoId'::text), ''::text)))::character varying) AS "subjectKey",
    count(*) FILTER (WHERE ((action)::text = 'tools.ozone.moderation.defs#modEventEscalate'::text)) AS "escalateCount",
    count(*) FILTER (WHERE (((action)::text = 'tools.ozone.moderation.defs#modEventReport'::text) AND ((meta ->> 'reportType'::text) <> ALL (ARRAY['com.atproto.moderation.defs#reasonAppeal'::text, 'tools.ozone.report.defs#reasonAppeal'::text])))) AS "reportCount",
    count(*) FILTER (WHERE (((action)::text = 'tools.ozone.moderation.defs#modEventReport'::text) AND ((meta ->> 'reportType'::text) = ANY (ARRAY['com.atproto.moderation.defs#reasonAppeal'::text, 'tools.ozone.report.defs#reasonAppeal'::text])))) AS "appealCount"
   FROM public.moderation_event
  WHERE (((("subjectType")::text = 'com.atproto.repo.strongRef'::text) AND ("subjectUri" IS NOT NULL)) OR ((("subjectType")::text = ANY ((ARRAY['chat.bsky.convo.defs#convoRef'::character varying, 'chat.bsky.convo.defs#messageRef'::character varying])::text[])) AND (COALESCE(NULLIF(("subjectConvoId")::text, ''::text), NULLIF((meta ->> 'convoId'::text), ''::text)) IS NOT NULL)))
  GROUP BY "subjectDid", COALESCE("subjectUri", (COALESCE(NULLIF(("subjectConvoId")::text, ''::text), NULLIF((meta ->> 'convoId'::text), ''::text)))::character varying)
  WITH NO DATA;


--
-- Name: account_record_events_stats; Type: MATERIALIZED VIEW; Schema: public; Owner: -
--

CREATE MATERIALIZED VIEW public.account_record_events_stats AS
 SELECT "subjectDid",
    (sum("reportCount"))::bigint AS "totalReports",
    count(*) FILTER (WHERE ("reportCount" > 0)) AS "reportedCount",
    count(*) FILTER (WHERE ("escalateCount" > 0)) AS "escalatedCount",
    count(*) FILTER (WHERE ("appealCount" > 0)) AS "appealedCount"
   FROM public.record_events_stats
  GROUP BY "subjectDid"
  WITH NO DATA;


--
-- Name: moderation_subject_status; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.moderation_subject_status (
    id integer NOT NULL,
    did character varying NOT NULL,
    "recordPath" character varying DEFAULT ''::character varying NOT NULL,
    "blobCids" jsonb,
    "recordCid" character varying,
    "reviewState" character varying NOT NULL,
    comment character varying,
    "muteUntil" character varying,
    "lastReviewedAt" character varying,
    "lastReviewedBy" character varying,
    "lastReportedAt" character varying,
    "lastAppealedAt" character varying,
    takendown boolean DEFAULT false NOT NULL,
    "suspendUntil" character varying,
    appealed boolean,
    "createdAt" character varying NOT NULL,
    "updatedAt" character varying NOT NULL,
    tags jsonb,
    "muteReportingUntil" character varying,
    "hostingStatus" character varying DEFAULT 'unknown'::character varying NOT NULL,
    "hostingDeletedAt" character varying,
    "hostingUpdatedAt" character varying,
    "hostingCreatedAt" character varying,
    "hostingDeactivatedAt" character varying,
    "hostingReactivatedAt" character varying,
    "priorityScore" integer DEFAULT 0 NOT NULL,
    "ageAssuranceState" character varying DEFAULT 'unknown'::character varying NOT NULL,
    "ageAssuranceUpdatedBy" character varying,
    "convoId" character varying DEFAULT ''::character varying NOT NULL
);


--
-- Name: account_record_status_stats; Type: MATERIALIZED VIEW; Schema: public; Owner: -
--

CREATE MATERIALIZED VIEW public.account_record_status_stats AS
 SELECT did,
    count(*) AS "subjectCount",
    count(*) FILTER (WHERE (("reviewState")::text = ANY ((ARRAY['tools.ozone.moderation.defs#reviewOpen'::character varying, 'tools.ozone.moderation.defs#reviewEscalated'::character varying])::text[]))) AS "pendingCount",
    count(*) FILTER (WHERE (("reviewState")::text <> ALL ((ARRAY['tools.ozone.moderation.defs#reviewOpen'::character varying, 'tools.ozone.moderation.defs#reviewEscalated'::character varying])::text[]))) AS "processedCount",
    count(*) FILTER (WHERE takendown) AS "takendownCount"
   FROM public.moderation_subject_status
  WHERE ((("recordPath")::text <> ''::text) OR (("convoId")::text <> ''::text))
  GROUP BY did
  WITH NO DATA;


--
-- Name: account_strike; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.account_strike (
    did text NOT NULL,
    "firstStrikeAt" character varying,
    "lastStrikeAt" character varying,
    "activeStrikeCount" integer DEFAULT 0 NOT NULL,
    "totalStrikeCount" integer DEFAULT 0 NOT NULL
);


--
-- Name: blob_push_event; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.blob_push_event (
    id integer NOT NULL,
    "eventType" character varying NOT NULL,
    "subjectDid" character varying NOT NULL,
    "subjectBlobCid" character varying NOT NULL,
    "subjectUri" character varying,
    "takedownRef" character varying,
    "confirmedAt" timestamp with time zone,
    "lastAttempted" timestamp with time zone,
    attempts integer DEFAULT 0 NOT NULL
);


--
-- Name: blob_push_event_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.blob_push_event_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: blob_push_event_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.blob_push_event_id_seq OWNED BY public.blob_push_event.id;


--
-- Name: communication_template; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.communication_template (
    id integer NOT NULL,
    name character varying NOT NULL,
    "contentMarkdown" character varying NOT NULL,
    subject character varying,
    disabled boolean DEFAULT false NOT NULL,
    "createdAt" timestamp with time zone,
    "updatedAt" timestamp with time zone,
    "lastUpdatedBy" character varying NOT NULL,
    lang character varying
);


--
-- Name: communication_template_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.communication_template_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: communication_template_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.communication_template_id_seq OWNED BY public.communication_template.id;


--
-- Name: expiring_tag; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.expiring_tag (
    id integer NOT NULL,
    "eventId" integer NOT NULL,
    did character varying NOT NULL,
    "recordPath" character varying NOT NULL,
    tag character varying NOT NULL,
    "expiresAt" character varying NOT NULL,
    "createdBy" character varying NOT NULL,
    "convoId" character varying DEFAULT ''::character varying NOT NULL
);


--
-- Name: expiring_tag_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.expiring_tag_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: expiring_tag_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.expiring_tag_id_seq OWNED BY public.expiring_tag.id;


--
-- Name: firehose_cursor; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.firehose_cursor (
    service text NOT NULL,
    cursor bigint,
    "updatedAt" text DEFAULT now() NOT NULL
);


--
-- Name: inbox_notification; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.inbox_notification (
    id integer NOT NULL,
    "recipientDid" character varying NOT NULL,
    reason character varying NOT NULL,
    section character varying NOT NULL,
    target jsonb NOT NULL,
    "sourceKey" character varying NOT NULL,
    "createdAt" character varying NOT NULL
);


--
-- Name: inbox_notification_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.inbox_notification_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: inbox_notification_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.inbox_notification_id_seq OWNED BY public.inbox_notification.id;


--
-- Name: inbox_notification_preference; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.inbox_notification_preference (
    did character varying NOT NULL,
    push boolean DEFAULT true NOT NULL,
    reports boolean,
    account boolean,
    labels boolean
);


--
-- Name: inbox_seen; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.inbox_seen (
    did character varying NOT NULL,
    section character varying NOT NULL,
    "seenAt" character varying NOT NULL
);


--
-- Name: job_cursor; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.job_cursor (
    job text NOT NULL,
    cursor text,
    "updatedAt" text DEFAULT now() NOT NULL
);


--
-- Name: kysely_migration; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kysely_migration (
    name character varying(255) NOT NULL,
    "timestamp" character varying(255) NOT NULL
);


--
-- Name: kysely_migration_lock; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.kysely_migration_lock (
    id character varying(255) NOT NULL,
    is_locked integer DEFAULT 0 NOT NULL
);


--
-- Name: label; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.label (
    id bigint NOT NULL,
    src character varying NOT NULL,
    uri character varying NOT NULL,
    cid character varying NOT NULL,
    val character varying NOT NULL,
    neg boolean NOT NULL,
    cts character varying NOT NULL,
    exp character varying,
    sig bytea,
    "signingKeyId" integer
);


--
-- Name: label_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.label_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: label_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.label_id_seq OWNED BY public.label.id;


--
-- Name: member; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.member (
    did character varying NOT NULL,
    role character varying NOT NULL,
    disabled boolean DEFAULT false NOT NULL,
    "createdAt" timestamp with time zone NOT NULL,
    "updatedAt" timestamp with time zone NOT NULL,
    "lastUpdatedBy" character varying NOT NULL,
    handle text,
    "displayName" text
);


--
-- Name: moderation_event_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.moderation_event_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: moderation_event_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.moderation_event_id_seq OWNED BY public.moderation_event.id;


--
-- Name: moderation_subject_status_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.moderation_subject_status_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: moderation_subject_status_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.moderation_subject_status_id_seq OWNED BY public.moderation_subject_status.id;


--
-- Name: moderator_assignment; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.moderator_assignment (
    id integer NOT NULL,
    did text NOT NULL,
    "reportId" integer,
    "queueId" integer,
    "startAt" character varying NOT NULL,
    "endAt" character varying
);


--
-- Name: moderator_assignment_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.moderator_assignment_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: moderator_assignment_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.moderator_assignment_id_seq OWNED BY public.moderator_assignment.id;


--
-- Name: record_push_event; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.record_push_event (
    id integer NOT NULL,
    "eventType" character varying NOT NULL,
    "subjectDid" character varying NOT NULL,
    "subjectUri" character varying NOT NULL,
    "subjectCid" character varying,
    "takedownRef" character varying,
    "confirmedAt" timestamp with time zone,
    "lastAttempted" timestamp with time zone,
    attempts integer DEFAULT 0 NOT NULL
);


--
-- Name: record_push_event_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.record_push_event_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: record_push_event_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.record_push_event_id_seq OWNED BY public.record_push_event.id;


--
-- Name: repo_push_event; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.repo_push_event (
    id integer NOT NULL,
    "eventType" character varying NOT NULL,
    "subjectDid" character varying NOT NULL,
    "takedownRef" character varying,
    "confirmedAt" timestamp with time zone,
    "lastAttempted" timestamp with time zone,
    attempts integer DEFAULT 0 NOT NULL
);


--
-- Name: repo_push_event_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.repo_push_event_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: repo_push_event_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.repo_push_event_id_seq OWNED BY public.repo_push_event.id;


--
-- Name: report; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.report (
    id integer NOT NULL,
    "eventId" integer NOT NULL,
    "queueId" integer,
    "queuedAt" character varying,
    "actionEventIds" jsonb,
    "actionNote" text,
    "isMuted" boolean DEFAULT false NOT NULL,
    status character varying DEFAULT 'open'::character varying NOT NULL,
    "reportType" character varying NOT NULL,
    did character varying NOT NULL,
    "recordPath" character varying DEFAULT ''::character varying NOT NULL,
    "subjectMessageId" character varying,
    "createdAt" character varying NOT NULL,
    "updatedAt" character varying NOT NULL,
    "assignedTo" character varying,
    "assignedAt" character varying,
    "closedAt" character varying,
    "subjectConvoId" character varying,
    "isAutomated" boolean DEFAULT false NOT NULL,
    "reporterDid" character varying,
    "priorityLevel" character varying,
    "priorityScore" integer,
    "priorityTargetMinutes" integer
);


--
-- Name: report_activity; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.report_activity (
    id integer NOT NULL,
    "reportId" integer NOT NULL,
    "activityType" character varying NOT NULL,
    "previousStatus" character varying,
    "internalNote" text,
    "publicNote" text,
    meta jsonb,
    "isAutomated" boolean DEFAULT false NOT NULL,
    "createdBy" text NOT NULL,
    "createdAt" character varying NOT NULL
);


--
-- Name: report_activity_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.report_activity_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: report_activity_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.report_activity_id_seq OWNED BY public.report_activity.id;


--
-- Name: report_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.report_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: report_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.report_id_seq OWNED BY public.report.id;


--
-- Name: report_queue; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.report_queue (
    id integer NOT NULL,
    name character varying NOT NULL,
    description character varying,
    "subjectTypes" jsonb NOT NULL,
    collection character varying,
    "reportTypes" jsonb NOT NULL,
    "createdBy" character varying NOT NULL,
    "createdAt" character varying NOT NULL,
    "updatedAt" character varying NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    "deletedAt" character varying,
    "recommendedPolicies" jsonb DEFAULT '[]'::jsonb NOT NULL,
    "recommendedLabels" jsonb DEFAULT '[]'::jsonb NOT NULL,
    "reporterTags" jsonb,
    "accountTags" jsonb,
    "strictAccess" boolean DEFAULT false NOT NULL
);


--
-- Name: report_queue_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.report_queue_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: report_queue_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.report_queue_id_seq OWNED BY public.report_queue.id;


--
-- Name: report_stat; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.report_stat (
    id integer NOT NULL,
    "computedAt" character varying NOT NULL,
    date character varying NOT NULL,
    "queueId" integer,
    "reportTypes" jsonb,
    "moderatorDid" character varying,
    "inboundCount" integer,
    "pendingCount" integer,
    "actionedCount" integer,
    "escalatedCount" integer,
    "actionRate" integer,
    "avgHandlingTimeSec" integer,
    "closedCount" integer,
    "acknowledgedCount" integer,
    "labelActionCount" integer,
    "tagActionCount" integer,
    "takedownActionCount" integer,
    "ahtDurationSec" bigint,
    "ahtSampleCount" integer,
    "resolutionDurationSec" bigint,
    "resolutionSampleCount" integer,
    "avgResolutionTimeSec" integer,
    "closureTargetMetCount" integer,
    "closureTargetMissedCount" integer,
    "closureTargetOverdueCount" integer
);


--
-- Name: report_stat_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.report_stat_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: report_stat_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.report_stat_id_seq OWNED BY public.report_stat.id;


--
-- Name: safelink_event; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.safelink_event (
    id bigint NOT NULL,
    "eventType" character varying NOT NULL,
    url character varying NOT NULL,
    pattern character varying NOT NULL,
    action character varying NOT NULL,
    reason character varying NOT NULL,
    "createdBy" character varying NOT NULL,
    "createdAt" character varying NOT NULL,
    comment text,
    source character varying DEFAULT 'ozone/default'::character varying NOT NULL
);


--
-- Name: safelink_event_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.safelink_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: safelink_event_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.safelink_event_id_seq OWNED BY public.safelink_event.id;


--
-- Name: safelink_rule; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.safelink_rule (
    id bigint NOT NULL,
    url character varying NOT NULL,
    pattern character varying NOT NULL,
    action character varying NOT NULL,
    reason character varying NOT NULL,
    "createdBy" character varying NOT NULL,
    "createdAt" character varying NOT NULL,
    "updatedAt" character varying NOT NULL,
    comment text,
    source character varying DEFAULT 'ozone/default'::character varying NOT NULL
);


--
-- Name: safelink_rule_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.safelink_rule_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: safelink_rule_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.safelink_rule_id_seq OWNED BY public.safelink_rule.id;


--
-- Name: scheduled_action; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.scheduled_action (
    id bigint NOT NULL,
    action character varying NOT NULL,
    "eventData" jsonb,
    did character varying NOT NULL,
    "executeAt" character varying,
    "executeAfter" character varying,
    "executeUntil" character varying,
    "randomizeExecution" boolean DEFAULT false NOT NULL,
    "createdBy" character varying NOT NULL,
    "createdAt" character varying NOT NULL,
    "updatedAt" character varying NOT NULL,
    status character varying DEFAULT 'pending'::character varying NOT NULL,
    "lastExecutedAt" character varying,
    "lastFailureReason" text,
    "executionEventId" bigint
);


--
-- Name: scheduled_action_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.scheduled_action_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: scheduled_action_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.scheduled_action_id_seq OWNED BY public.scheduled_action.id;


--
-- Name: set_detail; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.set_detail (
    id integer NOT NULL,
    name character varying NOT NULL,
    description character varying,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: set_detail_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.set_detail_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: set_detail_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.set_detail_id_seq OWNED BY public.set_detail.id;


--
-- Name: set_value; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.set_value (
    id bigint NOT NULL,
    "setId" integer NOT NULL,
    value character varying NOT NULL,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: set_value_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.set_value_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: set_value_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.set_value_id_seq OWNED BY public.set_value.id;


--
-- Name: setting; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.setting (
    id integer NOT NULL,
    key text NOT NULL,
    did text NOT NULL,
    value jsonb NOT NULL,
    description text,
    "createdAt" timestamp with time zone DEFAULT now() NOT NULL,
    "updatedAt" timestamp with time zone DEFAULT now() NOT NULL,
    "managerRole" text,
    scope text NOT NULL,
    "createdBy" text NOT NULL,
    "lastUpdatedBy" text NOT NULL
);


--
-- Name: setting_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.setting_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: setting_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.setting_id_seq OWNED BY public.setting.id;


--
-- Name: signing_key; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.signing_key (
    id integer NOT NULL,
    key character varying NOT NULL
);


--
-- Name: signing_key_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.signing_key_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: signing_key_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.signing_key_id_seq OWNED BY public.signing_key.id;


--
-- Name: verification; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.verification (
    uri text NOT NULL,
    cid text NOT NULL,
    issuer text NOT NULL,
    subject text NOT NULL,
    handle text NOT NULL,
    "displayName" text NOT NULL,
    "revokeReason" text,
    "revokedBy" text,
    "revokedAt" text,
    "createdAt" text NOT NULL,
    "updatedAt" text DEFAULT now() NOT NULL
);


--
-- Name: blob_push_event id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blob_push_event ALTER COLUMN id SET DEFAULT nextval('public.blob_push_event_id_seq'::regclass);


--
-- Name: communication_template id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.communication_template ALTER COLUMN id SET DEFAULT nextval('public.communication_template_id_seq'::regclass);


--
-- Name: expiring_tag id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.expiring_tag ALTER COLUMN id SET DEFAULT nextval('public.expiring_tag_id_seq'::regclass);


--
-- Name: inbox_notification id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inbox_notification ALTER COLUMN id SET DEFAULT nextval('public.inbox_notification_id_seq'::regclass);


--
-- Name: label id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.label ALTER COLUMN id SET DEFAULT nextval('public.label_id_seq'::regclass);


--
-- Name: moderation_event id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.moderation_event ALTER COLUMN id SET DEFAULT nextval('public.moderation_event_id_seq'::regclass);


--
-- Name: moderation_subject_status id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.moderation_subject_status ALTER COLUMN id SET DEFAULT nextval('public.moderation_subject_status_id_seq'::regclass);


--
-- Name: moderator_assignment id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.moderator_assignment ALTER COLUMN id SET DEFAULT nextval('public.moderator_assignment_id_seq'::regclass);


--
-- Name: record_push_event id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.record_push_event ALTER COLUMN id SET DEFAULT nextval('public.record_push_event_id_seq'::regclass);


--
-- Name: repo_push_event id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.repo_push_event ALTER COLUMN id SET DEFAULT nextval('public.repo_push_event_id_seq'::regclass);


--
-- Name: report id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report ALTER COLUMN id SET DEFAULT nextval('public.report_id_seq'::regclass);


--
-- Name: report_activity id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report_activity ALTER COLUMN id SET DEFAULT nextval('public.report_activity_id_seq'::regclass);


--
-- Name: report_queue id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report_queue ALTER COLUMN id SET DEFAULT nextval('public.report_queue_id_seq'::regclass);


--
-- Name: report_stat id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report_stat ALTER COLUMN id SET DEFAULT nextval('public.report_stat_id_seq'::regclass);


--
-- Name: safelink_event id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.safelink_event ALTER COLUMN id SET DEFAULT nextval('public.safelink_event_id_seq'::regclass);


--
-- Name: safelink_rule id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.safelink_rule ALTER COLUMN id SET DEFAULT nextval('public.safelink_rule_id_seq'::regclass);


--
-- Name: scheduled_action id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_action ALTER COLUMN id SET DEFAULT nextval('public.scheduled_action_id_seq'::regclass);


--
-- Name: set_detail id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.set_detail ALTER COLUMN id SET DEFAULT nextval('public.set_detail_id_seq'::regclass);


--
-- Name: set_value id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.set_value ALTER COLUMN id SET DEFAULT nextval('public.set_value_id_seq'::regclass);


--
-- Name: setting id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.setting ALTER COLUMN id SET DEFAULT nextval('public.setting_id_seq'::regclass);


--
-- Name: signing_key id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_key ALTER COLUMN id SET DEFAULT nextval('public.signing_key_id_seq'::regclass);


--
-- Name: account_strike account_strike_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.account_strike
    ADD CONSTRAINT account_strike_pkey PRIMARY KEY (did);


--
-- Name: blob_push_event blob_push_event_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blob_push_event
    ADD CONSTRAINT blob_push_event_pkey PRIMARY KEY (id);


--
-- Name: blob_push_event blob_push_event_unique_evt; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.blob_push_event
    ADD CONSTRAINT blob_push_event_unique_evt UNIQUE ("subjectDid", "subjectBlobCid", "eventType");


--
-- Name: communication_template communication_template_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.communication_template
    ADD CONSTRAINT communication_template_pkey PRIMARY KEY (id);


--
-- Name: communication_template communication_template_unique_name; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.communication_template
    ADD CONSTRAINT communication_template_unique_name UNIQUE (name, disabled);


--
-- Name: expiring_tag expiring_tag_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.expiring_tag
    ADD CONSTRAINT expiring_tag_pkey PRIMARY KEY (id);


--
-- Name: firehose_cursor firehose_cursor_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.firehose_cursor
    ADD CONSTRAINT firehose_cursor_pkey PRIMARY KEY (service);


--
-- Name: inbox_notification inbox_notification_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inbox_notification
    ADD CONSTRAINT inbox_notification_pkey PRIMARY KEY (id);


--
-- Name: inbox_notification_preference inbox_notification_preference_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inbox_notification_preference
    ADD CONSTRAINT inbox_notification_preference_pkey PRIMARY KEY (did);


--
-- Name: inbox_notification inbox_notification_sourceKey_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inbox_notification
    ADD CONSTRAINT "inbox_notification_sourceKey_key" UNIQUE ("sourceKey");


--
-- Name: inbox_seen inbox_seen_pk; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.inbox_seen
    ADD CONSTRAINT inbox_seen_pk PRIMARY KEY (did, section);


--
-- Name: job_cursor job_cursor_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.job_cursor
    ADD CONSTRAINT job_cursor_pkey PRIMARY KEY (job);


--
-- Name: kysely_migration_lock kysely_migration_lock_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kysely_migration_lock
    ADD CONSTRAINT kysely_migration_lock_pkey PRIMARY KEY (id);


--
-- Name: kysely_migration kysely_migration_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.kysely_migration
    ADD CONSTRAINT kysely_migration_pkey PRIMARY KEY (name);


--
-- Name: label label_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.label
    ADD CONSTRAINT label_pkey PRIMARY KEY (id);


--
-- Name: member member_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.member
    ADD CONSTRAINT member_pkey PRIMARY KEY (did);


--
-- Name: moderation_event moderation_event_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.moderation_event
    ADD CONSTRAINT moderation_event_pkey PRIMARY KEY (id);


--
-- Name: moderation_subject_status moderation_status_unique_idx; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.moderation_subject_status
    ADD CONSTRAINT moderation_status_unique_idx UNIQUE (did, "recordPath", "convoId");


--
-- Name: moderation_subject_status moderation_subject_status_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.moderation_subject_status
    ADD CONSTRAINT moderation_subject_status_pkey PRIMARY KEY (id);


--
-- Name: moderator_assignment moderator_assignment_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.moderator_assignment
    ADD CONSTRAINT moderator_assignment_pkey PRIMARY KEY (id);


--
-- Name: record_push_event record_push_event_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.record_push_event
    ADD CONSTRAINT record_push_event_pkey PRIMARY KEY (id);


--
-- Name: record_push_event record_push_event_unique_evt; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.record_push_event
    ADD CONSTRAINT record_push_event_unique_evt UNIQUE ("subjectUri", "eventType");


--
-- Name: repo_push_event repo_push_event_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.repo_push_event
    ADD CONSTRAINT repo_push_event_pkey PRIMARY KEY (id);


--
-- Name: repo_push_event repo_push_event_unique_evt; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.repo_push_event
    ADD CONSTRAINT repo_push_event_unique_evt UNIQUE ("subjectDid", "eventType");


--
-- Name: report_activity report_activity_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report_activity
    ADD CONSTRAINT report_activity_pkey PRIMARY KEY (id);


--
-- Name: report report_eventId_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report
    ADD CONSTRAINT "report_eventId_key" UNIQUE ("eventId");


--
-- Name: report report_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report
    ADD CONSTRAINT report_pkey PRIMARY KEY (id);


--
-- Name: report_queue report_queue_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report_queue
    ADD CONSTRAINT report_queue_pkey PRIMARY KEY (id);


--
-- Name: report_stat report_stat_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.report_stat
    ADD CONSTRAINT report_stat_pkey PRIMARY KEY (id);


--
-- Name: safelink_event safelink_event_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.safelink_event
    ADD CONSTRAINT safelink_event_pkey PRIMARY KEY (id);


--
-- Name: safelink_rule safelink_rule_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.safelink_rule
    ADD CONSTRAINT safelink_rule_pkey PRIMARY KEY (id);


--
-- Name: safelink_rule safelink_rule_url_pattern_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.safelink_rule
    ADD CONSTRAINT safelink_rule_url_pattern_key UNIQUE (url, pattern);


--
-- Name: scheduled_action scheduled_action_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.scheduled_action
    ADD CONSTRAINT scheduled_action_pkey PRIMARY KEY (id);


--
-- Name: set_detail set_detail_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.set_detail
    ADD CONSTRAINT set_detail_name_key UNIQUE (name);


--
-- Name: set_detail set_detail_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.set_detail
    ADD CONSTRAINT set_detail_pkey PRIMARY KEY (id);


--
-- Name: set_value set_value_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.set_value
    ADD CONSTRAINT set_value_pkey PRIMARY KEY (id);


--
-- Name: set_value set_value_setid_value_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.set_value
    ADD CONSTRAINT set_value_setid_value_unique UNIQUE ("setId", value);


--
-- Name: setting setting_did_scope_key_idx; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.setting
    ADD CONSTRAINT setting_did_scope_key_idx UNIQUE (did, scope, key);


--
-- Name: setting setting_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.setting
    ADD CONSTRAINT setting_pkey PRIMARY KEY (id);


--
-- Name: signing_key signing_key_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_key
    ADD CONSTRAINT signing_key_key_key UNIQUE (key);


--
-- Name: signing_key signing_key_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.signing_key
    ADD CONSTRAINT signing_key_pkey PRIMARY KEY (id);


--
-- Name: verification verification_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.verification
    ADD CONSTRAINT verification_pkey PRIMARY KEY (uri);


--
-- Name: account_events_stats_did_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX account_events_stats_did_idx ON public.account_events_stats USING btree ("subjectDid");


--
-- Name: account_events_stats_suspend_count_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX account_events_stats_suspend_count_idx ON public.account_events_stats USING btree ("suspendCount" NULLS FIRST, "subjectDid");


--
-- Name: account_record_events_stats_did_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX account_record_events_stats_did_idx ON public.account_record_events_stats USING btree ("subjectDid");


--
-- Name: account_record_events_stats_reported_count_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX account_record_events_stats_reported_count_idx ON public.account_record_events_stats USING btree ("reportedCount" NULLS FIRST, "subjectDid");


--
-- Name: account_record_status_stats_did_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX account_record_status_stats_did_idx ON public.account_record_status_stats USING btree (did);


--
-- Name: account_record_status_stats_takendown_count_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX account_record_status_stats_takendown_count_idx ON public.account_record_status_stats USING btree ("takendownCount" NULLS FIRST, did);


--
-- Name: account_strike_active_count_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX account_strike_active_count_idx ON public.account_strike USING btree ("activeStrikeCount");


--
-- Name: blob_push_confirmation_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX blob_push_confirmation_idx ON public.blob_push_event USING btree ("confirmedAt", attempts);


--
-- Name: idx_assignment_permanent_did; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_assignment_permanent_did ON public.moderator_assignment USING btree (did, "reportId") WHERE ("endAt" IS NULL);


--
-- Name: idx_assignment_queue_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_assignment_queue_active ON public.moderator_assignment USING btree ("endAt") WHERE ("reportId" IS NULL);


--
-- Name: idx_assignment_report_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_assignment_report_active ON public.moderator_assignment USING btree ("reportId", "endAt");


--
-- Name: idx_assignment_report_by_queue; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_assignment_report_by_queue ON public.moderator_assignment USING btree ("queueId", "endAt") WHERE ("reportId" IS NOT NULL);


--
-- Name: idx_expiring_tag_did_record_path; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_expiring_tag_did_record_path ON public.expiring_tag USING btree (did, "recordPath");


--
-- Name: idx_expiring_tag_did_record_path_convo_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_expiring_tag_did_record_path_convo_id ON public.expiring_tag USING btree (did, "recordPath", "convoId");


--
-- Name: idx_expiring_tag_expires_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_expiring_tag_expires_at ON public.expiring_tag USING btree ("expiresAt");


--
-- Name: idx_inbox_notification_recipient_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_inbox_notification_recipient_created ON public.inbox_notification USING btree ("recipientDid", "createdAt", id);


--
-- Name: idx_inbox_notification_recipient_section_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_inbox_notification_recipient_section_created ON public.inbox_notification USING btree ("recipientDid", section, "createdAt", id);


--
-- Name: idx_moderation_event_inbox_public_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_moderation_event_inbox_public_created ON public.moderation_event USING btree ("subjectDid", "createdAt" DESC, id DESC) INCLUDE ("subjectUri", action) WHERE ((("subjectType")::text = ANY ((ARRAY['com.atproto.admin.defs#repoRef'::character varying, 'com.atproto.repo.strongRef'::character varying])::text[])) AND ((action)::text = ANY ((ARRAY['tools.ozone.moderation.defs#modEventTakedown'::character varying, 'tools.ozone.moderation.defs#modEventLabel'::character varying, 'tools.ozone.moderation.defs#modEventEmail'::character varying, 'tools.ozone.moderation.defs#modEventMuteReporter'::character varying, 'tools.ozone.moderation.defs#revokeAccountCredentialsEvent'::character varying, 'tools.ozone.moderation.defs#modEventReverseTakedown'::character varying])::text[])));


--
-- Name: idx_queue_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_queue_active ON public.report_queue USING btree (enabled, "createdAt", id) WHERE ("deletedAt" IS NULL);


--
-- Name: idx_queue_name_unique; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX idx_queue_name_unique ON public.report_queue USING btree (name) WHERE ("deletedAt" IS NULL);


--
-- Name: idx_report_active_assigned_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_active_assigned_created ON public.report USING btree ("assignedTo", status, "createdAt" DESC, id DESC) WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_active_did_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_active_did_created ON public.report USING btree (did, status, "createdAt" DESC, id DESC) WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_active_queue_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_active_queue_created ON public.report USING btree ("queueId", status, "createdAt" DESC, id DESC) WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_active_queue_updated; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_active_queue_updated ON public.report USING btree ("queueId", status, "updatedAt" DESC, id DESC) WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_active_status_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_active_status_created ON public.report USING btree (status, "createdAt" DESC, id DESC) WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_active_status_updated; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_active_status_updated ON public.report USING btree (status, "updatedAt" DESC, id DESC) WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_activity_automated; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_activity_automated ON public.report_activity USING btree ("reportId", "createdAt", id) WHERE ("isAutomated" = true);


--
-- Name: idx_report_activity_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_activity_created ON public.report_activity USING btree ("createdAt", id);


--
-- Name: idx_report_activity_report_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_activity_report_created ON public.report_activity USING btree ("reportId", "createdAt", id);


--
-- Name: idx_report_appeal_subject; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_appeal_subject ON public.report USING btree (did, "recordPath", id DESC) WHERE (("reportType")::text = 'tools.ozone.report.defs#reasonAppeal'::text);


--
-- Name: idx_report_closed_assigned_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_closed_assigned_created ON public.report USING btree ("assignedTo", "createdAt" DESC, id DESC) WHERE ((status)::text = 'closed'::text);


--
-- Name: idx_report_closed_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_closed_at ON public.report USING btree ("closedAt") WHERE ("closedAt" IS NOT NULL);


--
-- Name: idx_report_closed_did_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_closed_did_created ON public.report USING btree (did, "createdAt" DESC, id DESC) WHERE ((status)::text = 'closed'::text);


--
-- Name: idx_report_closed_queue_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_closed_queue_created ON public.report USING btree ("queueId", "createdAt" DESC, id DESC) WHERE ((status)::text = 'closed'::text);


--
-- Name: idx_report_created_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_created_type ON public.report USING btree ("createdAt", "reportType");


--
-- Name: idx_report_event; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_event ON public.report USING btree ("eventId");


--
-- Name: idx_report_pending; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_pending ON public.report USING btree (id) WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_queue_created_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_queue_created_id ON public.report USING btree ("queueId", "createdAt", id);


--
-- Name: idx_report_queue_pending; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_queue_pending ON public.report USING btree ("queueId") WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_record_path_pattern; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_record_path_pattern ON public.report USING btree ("recordPath" text_pattern_ops);


--
-- Name: idx_report_reporter_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_reporter_created ON public.report USING btree ("reporterDid", "createdAt" DESC, id DESC) WHERE (("reportType")::text <> 'tools.ozone.report.defs#reasonAppeal'::text);


--
-- Name: idx_report_reporter_updated; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_reporter_updated ON public.report USING btree ("reporterDid", "updatedAt" DESC, id DESC) WHERE (("reportType")::text <> 'tools.ozone.report.defs#reasonAppeal'::text);


--
-- Name: idx_report_stat_lookup; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_stat_lookup ON public.report_stat USING btree (date, "queueId", "moderatorDid", "reportTypes", "computedAt");


--
-- Name: idx_report_subject_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_subject_active ON public.report USING btree (did, "recordPath", "createdAt" DESC, id DESC) WHERE ((status)::text <> 'closed'::text);


--
-- Name: idx_report_unassigned_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_report_unassigned_id ON public.report USING btree (id) INCLUDE (status, "reportType", "recordPath", "subjectMessageId", "subjectConvoId") WHERE (("queueId" IS NULL) AND ((status)::text <> 'closed'::text));


--
-- Name: label_uri_index; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX label_uri_index ON public.label USING btree (uri);


--
-- Name: moderation_event_account_actions_ids; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_account_actions_ids ON public.moderation_event USING btree ("subjectDid", action, "createdAt") WHERE (("subjectUri" IS NULL) AND ((action)::text = ANY ((ARRAY['tools.ozone.moderation.defs#modEventTakedown'::character varying, 'tools.ozone.moderation.defs#modEventLabel'::character varying])::text[])));


--
-- Name: moderation_event_account_reports_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_account_reports_idx ON public.moderation_event USING btree ("createdBy", "subjectDid", "createdAt") WHERE (("subjectUri" IS NULL) AND ((action)::text = 'tools.ozone.moderation.defs#modEventReport'::text));


--
-- Name: moderation_event_convo_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_convo_idx ON public.moderation_event USING btree ("subjectConvoId") WHERE ("subjectConvoId" IS NOT NULL);


--
-- Name: moderation_event_created_at_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_created_at_idx ON public.moderation_event USING btree ("createdAt");


--
-- Name: moderation_event_created_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_created_by_idx ON public.moderation_event USING btree ("createdBy", "createdAt", id);


--
-- Name: moderation_event_message_id_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_message_id_idx ON public.moderation_event USING btree ("subjectMessageId") WHERE (("subjectMessageId" IS NOT NULL) AND ((action)::text = 'tools.ozone.moderation.defs#modEventReport'::text));


--
-- Name: moderation_event_mod_tool_batch_id_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_mod_tool_batch_id_idx ON public.moderation_event USING btree (((("modTool" -> 'meta'::text) ->> 'batchId'::text))) WHERE (("modTool" #> '{meta,batchId}'::text[]) IS NOT NULL);


--
-- Name: moderation_event_mod_tool_name_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_mod_tool_name_idx ON public.moderation_event USING btree ((("modTool" ->> 'name'::text)));


--
-- Name: moderation_event_record_actions_ids; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_record_actions_ids ON public.moderation_event USING btree ("subjectDid", "subjectUri", action, "createdAt") WHERE (("subjectUri" IS NOT NULL) AND ((action)::text = ANY ((ARRAY['tools.ozone.moderation.defs#modEventTakedown'::character varying, 'tools.ozone.moderation.defs#modEventLabel'::character varying])::text[])));


--
-- Name: moderation_event_record_reports_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_record_reports_idx ON public.moderation_event USING btree ("createdBy", "subjectDid", "subjectUri", "createdAt") WHERE (("subjectUri" IS NOT NULL) AND ((action)::text = 'tools.ozone.moderation.defs#modEventReport'::text));


--
-- Name: moderation_event_report_id_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_report_id_idx ON public.moderation_event USING btree (id) WHERE ((action)::text = 'tools.ozone.moderation.defs#modEventReport'::text);


--
-- Name: moderation_event_strike_expires_at_strike_count_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_strike_expires_at_strike_count_idx ON public.moderation_event USING btree ("strikeExpiresAt", "strikeCount") WHERE (("strikeExpiresAt" IS NOT NULL) AND ("strikeCount" IS NOT NULL));


--
-- Name: moderation_event_subject_did_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_subject_did_idx ON public.moderation_event USING btree ("subjectDid");


--
-- Name: moderation_event_subject_did_strike_count_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_event_subject_did_strike_count_idx ON public.moderation_event USING btree ("subjectDid", "strikeCount");


--
-- Name: moderation_subject_status_blob_cids_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_subject_status_blob_cids_idx ON public.moderation_subject_status USING gin ("blobCids");


--
-- Name: moderation_subject_status_did_id_review_state_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_subject_status_did_id_review_state_idx ON public.moderation_subject_status USING btree (did, id NULLS FIRST, "reviewState");


--
-- Name: moderation_subject_status_priority_score_index; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_subject_status_priority_score_index ON public.moderation_subject_status USING btree ("priorityScore");


--
-- Name: moderation_subject_status_review_state_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_subject_status_review_state_idx ON public.moderation_subject_status USING btree ("reviewState");


--
-- Name: moderation_subject_status_sort_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_subject_status_sort_idx ON public.moderation_subject_status USING btree ("lastReportedAt" DESC NULLS LAST, id DESC NULLS LAST);


--
-- Name: moderation_subject_status_unreviewed_sort_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX moderation_subject_status_unreviewed_sort_idx ON public.moderation_subject_status USING btree ("lastReportedAt" DESC NULLS LAST, id DESC NULLS LAST) WHERE (("reviewState")::text = 'tools.ozone.moderation.defs#reviewNone'::text);


--
-- Name: record_events_stats_did_key_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX record_events_stats_did_key_idx ON public.record_events_stats USING btree ("subjectDid", "subjectKey");


--
-- Name: record_push_confirmation_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX record_push_confirmation_idx ON public.record_push_event USING btree ("confirmedAt", attempts);


--
-- Name: record_push_event_did_type_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX record_push_event_did_type_idx ON public.record_push_event USING btree ("subjectDid", "eventType");


--
-- Name: repo_push_confirmation_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX repo_push_confirmation_idx ON public.repo_push_event USING btree ("confirmedAt", attempts);


--
-- Name: safelink_event_url_pattern_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX safelink_event_url_pattern_idx ON public.safelink_event USING btree (url, pattern);


--
-- Name: safelink_rule_action_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX safelink_rule_action_idx ON public.safelink_rule USING btree (action);


--
-- Name: safelink_rule_reason_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX safelink_rule_reason_idx ON public.safelink_rule USING btree (reason);


--
-- Name: safelink_rule_source_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX safelink_rule_source_idx ON public.safelink_rule USING btree (source);


--
-- Name: scheduled_action_did_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX scheduled_action_did_idx ON public.scheduled_action USING btree (did);


--
-- Name: scheduled_action_execute_time_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX scheduled_action_execute_time_idx ON public.scheduled_action USING btree ("executeAt", "executeAfter", status);


--
-- Name: scheduled_action_status_created_at_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX scheduled_action_status_created_at_idx ON public.scheduled_action USING btree (status, "createdAt");


--
-- Name: scheduled_action_unique_pending_subject; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX scheduled_action_unique_pending_subject ON public.scheduled_action USING btree (did, action) WHERE ((status)::text = 'pending'::text);


--
-- Name: set_detail_name_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX set_detail_name_idx ON public.set_detail USING btree (name);


--
-- Name: set_value_setid_created_at_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX set_value_setid_created_at_idx ON public.set_value USING btree ("setId", "createdAt");


--
-- Name: unique_label_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX unique_label_idx ON public.label USING btree (src, uri, cid, val);


--
-- Name: verification_createdat_uri_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX verification_createdat_uri_idx ON public.verification USING btree ("createdAt", uri);


--
-- Name: verification_issuer_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX verification_issuer_idx ON public.verification USING btree (issuer);


--
-- Name: set_value set_value_setId_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.set_value
    ADD CONSTRAINT "set_value_setId_fkey" FOREIGN KEY ("setId") REFERENCES public.set_detail(id);


--
-- PostgreSQL database dump complete
--

\unrestrict XkEBXb6BqzxDZb4Ag5510IpkkCEOQLfvLme5vuWRiE7Uh0SsxcCjbbjKUAbqrD2

