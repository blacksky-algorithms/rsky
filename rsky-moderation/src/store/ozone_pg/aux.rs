use super::{pg_err, OzonePgStore, SqlParams};
use chrono::{DateTime, Utc};
use rsky_moderation_core::ModError;
use serde_json::{json, Map, Value};
use tokio_postgres::error::SqlState;
use tokio_postgres::Row;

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

pub const DEFAULT_SAFELINK_SOURCE: &str = "ozone/default";
const TEMPLATE_UNIQUE_NAME_CONSTRAINT: &str = "communication_template_unique_name";
const SAFELINK_RULE_COLS: &str =
    r#"id, url, pattern, action, reason, "createdBy", "createdAt", "updatedAt", comment, source"#;
const SAFELINK_EVENT_COLS: &str =
    r#"id, "eventType", url, pattern, action, reason, "createdBy", "createdAt", comment, source"#;
const TEMPLATE_COLS: &str = r#"id, name, "contentMarkdown", subject, disabled, lang, "createdAt", "updatedAt", "lastUpdatedBy""#;
const VERIFICATION_COLS: &str = r#"uri, cid, issuer, subject, handle, "displayName", "revokeReason", "revokedBy", "revokedAt", "createdAt", "updatedAt""#;

fn col<'a, T: tokio_postgres::types::FromSql<'a>>(row: &'a Row, name: &str) -> Result<T, ModError> {
    row.try_get(name).map_err(pg_err)
}

fn iso(dt: &DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn insert_opt(obj: &mut Map<String, Value>, key: &str, v: Option<&str>) {
    if let Some(v) = v.filter(|v| !v.is_empty()) {
        obj.insert(key.to_owned(), Value::String(v.to_owned()));
    }
}

fn parse_id_cursor(cursor: Option<&str>) -> Result<Option<i64>, ModError> {
    cursor
        .map(|c| {
            c.parse::<i64>()
                .map_err(|_| ModError::InvalidRequest("invalid cursor".to_owned()))
        })
        .transpose()
}

fn order_kw(desc: bool) -> (&'static str, &'static str) {
    if desc {
        ("DESC", "<")
    } else {
        ("ASC", ">")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafelinkEventType {
    AddRule,
    UpdateRule,
    RemoveRule,
}

impl SafelinkEventType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AddRule => "addRule",
            Self::UpdateRule => "updateRule",
            Self::RemoveRule => "removeRule",
        }
    }
}

pub fn validate_safelink_pattern(v: &str) -> Result<(), ModError> {
    matches!(v, "domain" | "url")
        .then_some(())
        .ok_or_else(|| ModError::InvalidRequest("Invalid safelink pattern type".to_owned()))
}

pub fn validate_safelink_action(v: &str) -> Result<(), ModError> {
    matches!(v, "block" | "warn" | "whitelist")
        .then_some(())
        .ok_or_else(|| ModError::InvalidRequest("Invalid safelink action type".to_owned()))
}

pub fn validate_safelink_reason(v: &str) -> Result<(), ModError> {
    matches!(v, "csam" | "spam" | "phishing" | "none")
        .then_some(())
        .ok_or_else(|| ModError::InvalidRequest("Invalid safelink reason type".to_owned()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafelinkRuleRow {
    pub id: i64,
    pub url: String,
    pub pattern: String,
    pub action: String,
    pub reason: String,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub comment: Option<String>,
    pub source: String,
}

impl SafelinkRuleRow {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            id: col(row, "id")?,
            url: col(row, "url")?,
            pattern: col(row, "pattern")?,
            action: col(row, "action")?,
            reason: col(row, "reason")?,
            created_by: col(row, "createdBy")?,
            created_at: col(row, "createdAt")?,
            updated_at: col(row, "updatedAt")?,
            comment: col(row, "comment")?,
            source: col(row, "source")?,
        })
    }

    pub fn view(&self) -> Value {
        let mut o = Map::new();
        o.insert("url".to_owned(), json!(self.url));
        o.insert("pattern".to_owned(), json!(self.pattern));
        o.insert("action".to_owned(), json!(self.action));
        o.insert("reason".to_owned(), json!(self.reason));
        o.insert("source".to_owned(), json!(self.source));
        o.insert("createdBy".to_owned(), json!(self.created_by));
        o.insert("createdAt".to_owned(), json!(self.created_at));
        o.insert("updatedAt".to_owned(), json!(self.updated_at));
        insert_opt(&mut o, "comment", self.comment.as_deref());
        Value::Object(o)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafelinkEventRow {
    pub id: i64,
    pub event_type: String,
    pub url: String,
    pub pattern: String,
    pub action: String,
    pub reason: String,
    pub created_by: String,
    pub created_at: String,
    pub comment: Option<String>,
    pub source: String,
}

impl SafelinkEventRow {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            id: col(row, "id")?,
            event_type: col(row, "eventType")?,
            url: col(row, "url")?,
            pattern: col(row, "pattern")?,
            action: col(row, "action")?,
            reason: col(row, "reason")?,
            created_by: col(row, "createdBy")?,
            created_at: col(row, "createdAt")?,
            comment: col(row, "comment")?,
            source: col(row, "source")?,
        })
    }

    pub fn view(&self) -> Value {
        let mut o = Map::new();
        o.insert("id".to_owned(), json!(self.id));
        o.insert("eventType".to_owned(), json!(self.event_type));
        o.insert("url".to_owned(), json!(self.url));
        o.insert("pattern".to_owned(), json!(self.pattern));
        o.insert("action".to_owned(), json!(self.action));
        o.insert("reason".to_owned(), json!(self.reason));
        o.insert("source".to_owned(), json!(self.source));
        o.insert("createdBy".to_owned(), json!(self.created_by));
        o.insert("createdAt".to_owned(), json!(self.created_at));
        insert_opt(&mut o, "comment", self.comment.as_deref());
        Value::Object(o)
    }
}

#[derive(Debug, Clone, Default)]
pub struct SafelinkRuleQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub urls: Vec<String>,
    pub pattern: Option<String>,
    pub actions: Vec<String>,
    pub reason: Option<String>,
    pub source: Option<String>,
    pub created_by: Option<String>,
    pub desc: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SafelinkEventQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub urls: Vec<String>,
    pub pattern: Option<String>,
    pub desc: bool,
}

#[derive(Debug, Clone)]
pub struct SafelinkRuleWrite {
    pub url: String,
    pub pattern: String,
    pub action: String,
    pub reason: String,
    pub source: String,
    pub created_by: String,
    pub comment: Option<String>,
    pub now: String,
}

#[derive(Debug, Clone)]
pub struct SafelinkRuleRemove {
    pub url: String,
    pub pattern: String,
    pub source: String,
    pub created_by: String,
    pub comment: Option<String>,
    pub now: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboxSection {
    Reports,
    Subjects,
    AccountStatus,
}

impl InboxSection {
    pub const ALL: [Self; 3] = [Self::Reports, Self::Subjects, Self::AccountStatus];

    pub fn parse(v: &str) -> Result<Self, ModError> {
        match v {
            "reports" => Ok(Self::Reports),
            "subjects" => Ok(Self::Subjects),
            "accountStatus" => Ok(Self::AccountStatus),
            _ => Err(ModError::InvalidRequest("Invalid section".to_owned())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reports => "reports",
            Self::Subjects => "subjects",
            Self::AccountStatus => "accountStatus",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct InboxListQuery {
    pub section: Option<InboxSection>,
    pub reasons: Vec<String>,
    pub cursor: Option<String>,
    pub limit: i64,
    pub unread_only: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct InboxNotificationRow {
    pub id: i32,
    pub reason: String,
    pub target: Value,
    pub created_at: String,
    pub seen_at: Option<String>,
}

impl InboxNotificationRow {
    pub fn view(&self) -> Value {
        json!({
            "id": self.id,
            "reason": self.reason,
            "target": self.target,
            "isRead": self.seen_at.as_deref().is_some_and(|s| self.created_at.as_str() <= s),
            "createdAt": self.created_at,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunicationTemplateRow {
    pub id: i32,
    pub name: String,
    pub content_markdown: String,
    pub subject: Option<String>,
    pub disabled: bool,
    pub lang: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
    pub last_updated_by: String,
}

impl CommunicationTemplateRow {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            id: col(row, "id")?,
            name: col(row, "name")?,
            content_markdown: col(row, "contentMarkdown")?,
            subject: col(row, "subject")?,
            disabled: col(row, "disabled")?,
            lang: col(row, "lang")?,
            created_at: col(row, "createdAt")?,
            updated_at: col(row, "updatedAt")?,
            last_updated_by: col(row, "lastUpdatedBy")?,
        })
    }

    pub fn view(&self) -> Value {
        let mut o = Map::new();
        o.insert("id".to_owned(), json!(self.id.to_string()));
        o.insert("name".to_owned(), json!(self.name));
        o.insert("contentMarkdown".to_owned(), json!(self.content_markdown));
        o.insert("disabled".to_owned(), json!(self.disabled));
        insert_opt(&mut o, "lang", self.lang.as_deref());
        insert_opt(&mut o, "subject", self.subject.as_deref());
        if let Some(c) = &self.created_at {
            o.insert("createdAt".to_owned(), json!(iso(c)));
        }
        if let Some(u) = &self.updated_at {
            o.insert("updatedAt".to_owned(), json!(iso(u)));
        }
        o.insert("lastUpdatedBy".to_owned(), json!(self.last_updated_by));
        Value::Object(o)
    }
}

#[derive(Debug, Clone)]
pub struct NewCommunicationTemplate {
    pub name: String,
    pub content_markdown: String,
    pub subject: Option<String>,
    pub lang: Option<String>,
    pub last_updated_by: String,
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct CommunicationTemplateUpdate {
    pub name: Option<String>,
    pub content_markdown: Option<String>,
    pub subject: Option<String>,
    pub lang: Option<String>,
    pub disabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationRow {
    pub uri: String,
    pub cid: String,
    pub issuer: String,
    pub subject: String,
    pub handle: String,
    pub display_name: String,
    pub revoke_reason: Option<String>,
    pub revoked_by: Option<String>,
    pub revoked_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl VerificationRow {
    fn from_row(row: &Row) -> Result<Self, ModError> {
        Ok(Self {
            uri: col(row, "uri")?,
            cid: col(row, "cid")?,
            issuer: col(row, "issuer")?,
            subject: col(row, "subject")?,
            handle: col(row, "handle")?,
            display_name: col(row, "displayName")?,
            revoke_reason: col(row, "revokeReason")?,
            revoked_by: col(row, "revokedBy")?,
            revoked_at: col(row, "revokedAt")?,
            created_at: col(row, "createdAt")?,
            updated_at: col(row, "updatedAt")?,
        })
    }

    pub fn view(&self) -> Value {
        let mut o = Map::new();
        o.insert(
            "$type".to_owned(),
            json!("tools.ozone.verification.defs#verificationView"),
        );
        o.insert("uri".to_owned(), json!(self.uri));
        o.insert("issuer".to_owned(), json!(self.issuer));
        o.insert("subject".to_owned(), json!(self.subject));
        o.insert("createdAt".to_owned(), json!(self.created_at));
        o.insert("displayName".to_owned(), json!(self.display_name));
        o.insert("handle".to_owned(), json!(self.handle));
        insert_opt(&mut o, "updatedAt", Some(self.updated_at.as_str()));
        insert_opt(&mut o, "revokedAt", self.revoked_at.as_deref());
        insert_opt(&mut o, "revokedBy", self.revoked_by.as_deref());
        insert_opt(&mut o, "revokeReason", self.revoke_reason.as_deref());
        Value::Object(o)
    }
}

#[derive(Debug, Clone, Default)]
pub struct VerificationQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub issuers: Vec<String>,
    pub subjects: Vec<String>,
    pub created_after: Option<String>,
    pub created_before: Option<String>,
    pub is_revoked: Option<bool>,
    pub desc: bool,
}

#[derive(Debug, Clone)]
pub struct NewVerification {
    pub uri: String,
    pub cid: String,
    pub issuer: String,
    pub subject: String,
    pub handle: String,
    pub display_name: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct VerificationRevoke {
    pub uris: Vec<String>,
    pub revoked_by: String,
    pub revoke_reason: Option<String>,
    pub now: String,
}

#[derive(Debug, Clone, Default)]
pub struct SettingQuery {
    pub scope: String,
    pub did: String,
    pub keys: Vec<String>,
    pub prefix: Option<String>,
    pub cursor: Option<String>,
    pub limit: i64,
}

#[derive(Debug, Clone, Default)]
pub struct SetQuery {
    pub cursor: Option<String>,
    pub limit: i64,
    pub name_prefix: Option<String>,
    pub sort_by: String,
    pub desc: bool,
}

fn escape_like(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1);
    for ch in prefix.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

fn last_id_cursor<T>(rows: &[T], id: impl Fn(&T) -> String) -> Option<String> {
    rows.last().map(id)
}

pub(crate) fn build_query_safelink_rules(
    q: &SafelinkRuleQuery,
) -> Result<(String, SqlParams), ModError> {
    let mut p = SqlParams::default();
    let mut wh: Vec<String> = Vec::new();
    if !q.urls.is_empty() {
        wh.push(format!("url = ANY({})", p.bind(q.urls.clone())));
    }
    if let Some(v) = &q.pattern {
        wh.push(format!("pattern = {}", p.bind(v.clone())));
    }
    if !q.actions.is_empty() {
        wh.push(format!("action = ANY({})", p.bind(q.actions.clone())));
    }
    if let Some(v) = &q.reason {
        wh.push(format!("reason = {}", p.bind(v.clone())));
    }
    if let Some(v) = &q.source {
        wh.push(format!("source = {}", p.bind(v.clone())));
    }
    if let Some(v) = &q.created_by {
        wh.push(format!(r#""createdBy" = {}"#, p.bind(v.clone())));
    }
    let (dir, cmp) = order_kw(q.desc);
    if let Some(c) = parse_id_cursor(q.cursor.as_deref())? {
        wh.push(format!("id {cmp} {}", p.bind(c)));
    }
    let where_sql = if wh.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", wh.join(" AND "))
    };
    let limit = p.bind(q.limit);
    Ok((
        format!("SELECT {SAFELINK_RULE_COLS} FROM public.safelink_rule {where_sql} ORDER BY id {dir} LIMIT {limit}"),
        p,
    ))
}

pub(crate) fn build_query_safelink_events(
    q: &SafelinkEventQuery,
) -> Result<(String, SqlParams), ModError> {
    let mut p = SqlParams::default();
    let mut wh: Vec<String> = Vec::new();
    if !q.urls.is_empty() {
        wh.push(format!("url = ANY({})", p.bind(q.urls.clone())));
    }
    if let Some(v) = &q.pattern {
        wh.push(format!("pattern = {}", p.bind(v.clone())));
    }
    let (dir, cmp) = order_kw(q.desc);
    if let Some(c) = parse_id_cursor(q.cursor.as_deref())? {
        wh.push(format!("id {cmp} {}", p.bind(c)));
    }
    let where_sql = if wh.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", wh.join(" AND "))
    };
    let limit = p.bind(q.limit);
    Ok((
        format!("SELECT {SAFELINK_EVENT_COLS} FROM public.safelink_event {where_sql} ORDER BY id {dir} LIMIT {limit}"),
        p,
    ))
}

fn parse_inbox_cursor(cursor: &str) -> Result<(String, i32), ModError> {
    let bad = || ModError::InvalidRequest("Malformed cursor".to_owned());
    let (sort, id) = cursor.rsplit_once("::").ok_or_else(bad)?;
    let id = id.parse::<i32>().map_err(|_| bad())?;
    if sort.is_empty() {
        return Err(bad());
    }
    Ok((sort.to_owned(), id))
}

pub(crate) fn build_list_inbox_notifications(
    did: &str,
    q: &InboxListQuery,
    watermarks: &[(InboxSection, Option<String>)],
) -> Result<(String, SqlParams), ModError> {
    let mut p = SqlParams::default();
    let did_ref = p.bind(did.to_owned());
    let mut base: Vec<String> = vec![format!(r#"n."recipientDid" = {did_ref}"#)];
    if !q.reasons.is_empty() {
        base.push(format!("n.reason = ANY({})", p.bind(q.reasons.clone())));
    }
    if let Some(c) = &q.cursor {
        let (sort, id) = parse_inbox_cursor(c)?;
        base.push(format!(
            r#"(n."createdAt", n.id) < ({}::varchar, {}::int)"#,
            p.bind(sort),
            p.bind(id)
        ));
    }
    let limit = p.bind(q.limit + 1);
    let select = r#"SELECT n.id, n.reason, n.target, n.section, n."createdAt", s."seenAt"
FROM public.inbox_notification n
LEFT JOIN public.inbox_seen s ON s.did = n."recipientDid" AND s.section = n.section"#;
    let order = format!(r#"ORDER BY "createdAt" DESC, id DESC LIMIT {limit}"#);
    let sql = if q.unread_only {
        let mut branches = Vec::with_capacity(watermarks.len());
        for (section, seen) in watermarks {
            let mut wh = base.clone();
            wh.push(format!(
                "n.section = {}",
                p.bind(section.as_str().to_owned())
            ));
            if let Some(seen) = seen {
                wh.push(format!(r#"n."createdAt" > {}"#, p.bind(seen.clone())));
            }
            wh.push(r#"(s."seenAt" IS NULL OR n."createdAt" > s."seenAt")"#.to_owned());
            branches.push(format!(
                r#"(SELECT * FROM ({select} WHERE {} ORDER BY n."createdAt" DESC, n.id DESC LIMIT {limit}) b)"#,
                wh.join(" AND ")
            ));
        }
        format!(
            "SELECT * FROM ({}) notifications {order}",
            branches.join(" UNION ALL ")
        )
    } else {
        if let Some(section) = q.section {
            base.push(format!(
                "n.section = {}",
                p.bind(section.as_str().to_owned())
            ));
        }
        format!(
            "SELECT * FROM ({select} WHERE {}) notifications {order}",
            base.join(" AND ")
        )
    };
    Ok((sql, p))
}

fn parse_verification_cursor(cursor: &str) -> Result<(String, String), ModError> {
    let bad = || ModError::InvalidRequest("Malformed cursor".to_owned());
    let (primary, secondary) = cursor.split_once("::").ok_or_else(bad)?;
    let millis = primary.parse::<i64>().map_err(|_| bad())?;
    let dt = DateTime::<Utc>::from_timestamp_millis(millis).ok_or_else(bad)?;
    Ok((iso(&dt), secondary.to_owned()))
}

fn verification_cursor(row: &VerificationRow) -> Option<String> {
    DateTime::parse_from_rfc3339(&row.created_at)
        .ok()
        .map(|dt| format!("{}::{}", dt.timestamp_millis(), row.uri))
}

pub(crate) fn build_list_verifications(
    q: &VerificationQuery,
) -> Result<(String, SqlParams), ModError> {
    let mut p = SqlParams::default();
    let mut wh: Vec<String> = Vec::new();
    if !q.issuers.is_empty() {
        wh.push(format!("issuer = ANY({})", p.bind(q.issuers.clone())));
    }
    if let Some(revoked) = q.is_revoked {
        wh.push(if revoked {
            r#""revokedAt" IS NOT NULL"#.to_owned()
        } else {
            r#""revokedAt" IS NULL"#.to_owned()
        });
    }
    if !q.subjects.is_empty() {
        wh.push(format!("subject = ANY({})", p.bind(q.subjects.clone())));
    }
    if let Some(v) = &q.created_after {
        wh.push(format!(r#""createdAt" >= {}"#, p.bind(v.clone())));
    }
    if let Some(v) = &q.created_before {
        wh.push(format!(r#""createdAt" <= {}"#, p.bind(v.clone())));
    }
    let (dir, cmp) = order_kw(q.desc);
    if let Some(c) = &q.cursor {
        let (created_at, uri) = parse_verification_cursor(c)?;
        wh.push(format!(
            r#"("createdAt", uri) {cmp} ({}::text, {}::text)"#,
            p.bind(created_at),
            p.bind(uri)
        ));
    }
    let where_sql = if wh.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", wh.join(" AND "))
    };
    let limit = p.bind(q.limit);
    Ok((
        format!(
            r#"SELECT {VERIFICATION_COLS} FROM public.verification {where_sql} ORDER BY "createdAt" {dir}, uri {dir} LIMIT {limit}"#
        ),
        p,
    ))
}

pub(crate) fn build_list_setting_options(
    q: &SettingQuery,
) -> Result<(String, SqlParams), ModError> {
    let mut p = SqlParams::default();
    let mut wh: Vec<String> = vec![
        format!("scope = {}", p.bind(q.scope.clone())),
        format!("did = {}", p.bind(q.did.clone())),
    ];
    if let Some(prefix) = q.prefix.as_deref().filter(|s| !s.is_empty()) {
        wh.push(format!("key LIKE {}", p.bind(escape_like(prefix))));
    } else if !q.keys.is_empty() {
        wh.push(format!("key = ANY({})", p.bind(q.keys.clone())));
    }
    if let Some(c) = q.cursor.as_deref() {
        let id = c
            .parse::<i32>()
            .map_err(|_| ModError::InvalidRequest("invalid cursor".to_owned()))?;
        wh.push(format!("id < {}", p.bind(id)));
    }
    let limit = p.bind(q.limit);
    Ok((
        format!(
            r#"SELECT id, key, did, value, description, "createdAt", "updatedAt", "managerRole", scope, "createdBy", "lastUpdatedBy"
FROM public.setting WHERE {} ORDER BY id DESC LIMIT {limit}"#,
            wh.join(" AND ")
        ),
        p,
    ))
}

pub(crate) fn build_query_sets(q: &SetQuery) -> Result<(String, SqlParams), ModError> {
    let sort_col = match q.sort_by.as_str() {
        "name" => "name",
        "createdAt" => r#""createdAt""#,
        "updatedAt" => r#""updatedAt""#,
        _ => return Err(ModError::InvalidRequest("Invalid sortBy".to_owned())),
    };
    let mut p = SqlParams::default();
    let mut wh: Vec<String> = Vec::new();
    if let Some(prefix) = q.name_prefix.as_deref().filter(|s| !s.is_empty()) {
        wh.push(format!("s.name LIKE {}", p.bind(escape_like(prefix))));
    }
    let (dir, cmp) = order_kw(q.desc);
    if let Some(c) = q.cursor.as_deref() {
        if sort_col == "name" {
            wh.push(format!("s.name {cmp} {}", p.bind(c.to_owned())));
        } else {
            let dt = DateTime::parse_from_rfc3339(c)
                .map_err(|_| ModError::InvalidRequest("invalid cursor".to_owned()))?
                .with_timezone(&Utc);
            wh.push(format!("s.{sort_col} {cmp} {}", p.bind(dt)));
        }
    }
    let where_sql = if wh.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", wh.join(" AND "))
    };
    let limit = p.bind(q.limit);
    Ok((
        format!(
            r#"SELECT s.name, s.description, s."createdAt", s."updatedAt",
       (SELECT count(*) FROM public.set_value v WHERE v."setId" = s.id) AS "setSize"
FROM public.set_detail s {where_sql} ORDER BY s.{sort_col} {dir} LIMIT {limit}"#
        ),
        p,
    ))
}

fn setting_view(row: &Row) -> Result<Value, ModError> {
    let mut o = Map::new();
    o.insert("key".to_owned(), json!(col::<String>(row, "key")?));
    o.insert("value".to_owned(), col::<Value>(row, "value")?);
    o.insert("did".to_owned(), json!(col::<String>(row, "did")?));
    o.insert("scope".to_owned(), json!(col::<String>(row, "scope")?));
    o.insert(
        "createdBy".to_owned(),
        json!(col::<String>(row, "createdBy")?),
    );
    o.insert(
        "lastUpdatedBy".to_owned(),
        json!(col::<String>(row, "lastUpdatedBy")?),
    );
    insert_opt(
        &mut o,
        "managerRole",
        col::<Option<String>>(row, "managerRole")?.as_deref(),
    );
    insert_opt(
        &mut o,
        "description",
        col::<Option<String>>(row, "description")?.as_deref(),
    );
    o.insert(
        "createdAt".to_owned(),
        json!(iso(&col::<DateTime<Utc>>(row, "createdAt")?)),
    );
    o.insert(
        "updatedAt".to_owned(),
        json!(iso(&col::<DateTime<Utc>>(row, "updatedAt")?)),
    );
    Ok(Value::Object(o))
}

fn set_view(row: &Row) -> Result<(Value, String, DateTime<Utc>, DateTime<Utc>), ModError> {
    let name: String = col(row, "name")?;
    let created: DateTime<Utc> = col(row, "createdAt")?;
    let updated: DateTime<Utc> = col(row, "updatedAt")?;
    let mut o = Map::new();
    o.insert("name".to_owned(), json!(name));
    insert_opt(
        &mut o,
        "description",
        col::<Option<String>>(row, "description")?.as_deref(),
    );
    o.insert("setSize".to_owned(), json!(col::<i64>(row, "setSize")?));
    o.insert("createdAt".to_owned(), json!(iso(&created)));
    o.insert("updatedAt".to_owned(), json!(iso(&updated)));
    Ok((Value::Object(o), name, created, updated))
}

fn is_duplicate_template_name(e: &tokio_postgres::Error) -> bool {
    e.code() == Some(&SqlState::UNIQUE_VIOLATION)
        && e.as_db_error()
            .and_then(|d| d.constraint())
            .is_some_and(|c| c == TEMPLATE_UNIQUE_NAME_CONSTRAINT)
}

fn template_err(name: &str, e: tokio_postgres::Error) -> ModError {
    if is_duplicate_template_name(&e) {
        ModError::Conflict {
            code: "DuplicateTemplateName",
            msg: format!("{name} already exists. Please choose a different name."),
        }
    } else {
        pg_err(e)
    }
}

const SAFELINK_WRITE_LOCK: &str = "SELECT pg_advisory_xact_lock(87213, 1)";

const SQL_INSERT_SAFELINK_EVENT: &str = r#"
INSERT INTO public.safelink_event
    ("eventType", url, pattern, action, reason, source, "createdBy", "createdAt", comment)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING id, "eventType", url, pattern, action, reason, "createdBy", "createdAt", comment, source
"#;

async fn insert_safelink_event(
    tx: &tokio_postgres::Transaction<'_>,
    event_type: SafelinkEventType,
    rule: (&str, &str, &str, &str, &str),
    created_by: &str,
    created_at: &str,
    comment: Option<&str>,
) -> Result<SafelinkEventRow, ModError> {
    let (url, pattern, action, reason, source) = rule;
    let row = tx
        .query_one(
            SQL_INSERT_SAFELINK_EVENT,
            &[
                &event_type.as_str(),
                &url,
                &pattern,
                &action,
                &reason,
                &source,
                &created_by,
                &created_at,
                &comment,
            ],
        )
        .await
        .map_err(pg_err)?;
    SafelinkEventRow::from_row(&row)
}

async fn find_safelink_rule(
    tx: &tokio_postgres::Transaction<'_>,
    url: &str,
    pattern: &str,
) -> Result<Option<SafelinkRuleRow>, ModError> {
    tx.query_opt(
        &format!("SELECT {SAFELINK_RULE_COLS} FROM public.safelink_rule WHERE url = $1 AND pattern = $2 FOR UPDATE"),
        &[&url, &pattern],
    )
    .await
    .map_err(pg_err)?
    .as_ref()
    .map(SafelinkRuleRow::from_row)
    .transpose()
}

fn source_conflict(existing: &str, requested: &str) -> ModError {
    ModError::Conflict {
        code: "RuleSourceConflict",
        msg: format!(
            "A rule for this URL/domain is owned by source {existing:?}. Remove it before adding a rule from {requested:?}."
        ),
    }
}

fn rule_not_found() -> ModError {
    ModError::Conflict {
        code: "RuleNotFound",
        msg: "No active rule found for this URL/domain".to_owned(),
    }
}

impl OzonePgStore {
    pub async fn query_safelink_events(
        &self,
        q: &SafelinkEventQuery,
    ) -> Result<(Vec<SafelinkEventRow>, Option<String>), ModError> {
        let (sql, p) = build_query_safelink_events(q)?;
        let client = self.client().await?;
        let rows = client
            .query(&sql, &p.refs())
            .await
            .map_err(pg_err)?
            .iter()
            .map(SafelinkEventRow::from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let cursor = last_id_cursor(&rows, |r| r.id.to_string());
        Ok((rows, cursor))
    }

    pub async fn query_safelink_rules(
        &self,
        q: &SafelinkRuleQuery,
    ) -> Result<(Vec<SafelinkRuleRow>, Option<String>), ModError> {
        let (sql, p) = build_query_safelink_rules(q)?;
        let client = self.client().await?;
        let rows = client
            .query(&sql, &p.refs())
            .await
            .map_err(pg_err)?
            .iter()
            .map(SafelinkRuleRow::from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let cursor = last_id_cursor(&rows, |r| r.id.to_string());
        Ok((rows, cursor))
    }

    pub async fn add_safelink_rule(
        &self,
        w: &SafelinkRuleWrite,
    ) -> Result<SafelinkEventRow, ModError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(pg_err)?;
        tx.execute(SAFELINK_WRITE_LOCK, &[]).await.map_err(pg_err)?;
        let existing = find_safelink_rule(&tx, &w.url, &w.pattern).await?;
        if let Some(e) = &existing {
            if e.source != w.source {
                return Err(source_conflict(&e.source, &w.source));
            }
        }
        let event_type = if existing.is_some() {
            SafelinkEventType::UpdateRule
        } else {
            SafelinkEventType::AddRule
        };
        let event = insert_safelink_event(
            &tx,
            event_type,
            (&w.url, &w.pattern, &w.action, &w.reason, &w.source),
            &w.created_by,
            &w.now,
            w.comment.as_deref(),
        )
        .await?;
        if let Some(e) = existing {
            tx.execute(
                r#"UPDATE public.safelink_rule SET action = $1, reason = $2, "createdBy" = $3, comment = $4, "updatedAt" = $5 WHERE id = $6"#,
                &[&w.action, &w.reason, &w.created_by, &w.comment, &w.now, &e.id],
            )
            .await
            .map_err(pg_err)?;
        } else {
            tx.execute(
                r#"INSERT INTO public.safelink_rule (url, pattern, action, reason, source, "createdBy", comment, "createdAt", "updatedAt")
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)"#,
                &[&w.url, &w.pattern, &w.action, &w.reason, &w.source, &w.created_by, &w.comment, &w.now],
            )
            .await
            .map_err(pg_err)?;
        }
        tx.commit().await.map_err(pg_err)?;
        Ok(event)
    }

    pub async fn update_safelink_rule(
        &self,
        w: &SafelinkRuleWrite,
    ) -> Result<SafelinkEventRow, ModError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(pg_err)?;
        tx.execute(SAFELINK_WRITE_LOCK, &[]).await.map_err(pg_err)?;
        let existing = find_safelink_rule(&tx, &w.url, &w.pattern)
            .await?
            .ok_or_else(rule_not_found)?;
        if existing.source != w.source {
            return Err(source_conflict(&existing.source, &w.source));
        }
        let event = insert_safelink_event(
            &tx,
            SafelinkEventType::UpdateRule,
            (
                &existing.url,
                &existing.pattern,
                &w.action,
                &w.reason,
                &existing.source,
            ),
            &w.created_by,
            &w.now,
            w.comment.as_deref(),
        )
        .await?;
        tx.execute(
            r#"UPDATE public.safelink_rule SET action = $1, reason = $2, "createdBy" = $3, comment = $4, "updatedAt" = $5 WHERE id = $6"#,
            &[&w.action, &w.reason, &w.created_by, &w.comment, &w.now, &existing.id],
        )
        .await
        .map_err(pg_err)?;
        tx.commit().await.map_err(pg_err)?;
        Ok(event)
    }

    pub async fn remove_safelink_rule(
        &self,
        r: &SafelinkRuleRemove,
    ) -> Result<SafelinkEventRow, ModError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(pg_err)?;
        tx.execute(SAFELINK_WRITE_LOCK, &[]).await.map_err(pg_err)?;
        let existing = find_safelink_rule(&tx, &r.url, &r.pattern)
            .await?
            .filter(|e| e.source == r.source)
            .ok_or_else(rule_not_found)?;
        let event = insert_safelink_event(
            &tx,
            SafelinkEventType::RemoveRule,
            (
                &existing.url,
                &existing.pattern,
                &existing.action,
                &existing.reason,
                &existing.source,
            ),
            &r.created_by,
            &r.now,
            r.comment.as_deref(),
        )
        .await?;
        tx.execute(
            "DELETE FROM public.safelink_rule WHERE id = $1",
            &[&existing.id],
        )
        .await
        .map_err(pg_err)?;
        tx.commit().await.map_err(pg_err)?;
        Ok(event)
    }

    pub async fn get_inbox_seen_at(
        &self,
        did: &str,
        section: InboxSection,
    ) -> Result<Option<String>, ModError> {
        let client = self.client().await?;
        client
            .query_opt(
                r#"SELECT "seenAt" FROM public.inbox_seen WHERE did = $1 AND section = $2"#,
                &[&did, &section.as_str()],
            )
            .await
            .map_err(pg_err)?
            .map(|r| r.try_get::<_, String>(0).map_err(pg_err))
            .transpose()
    }

    pub async fn get_inbox_unread_count(
        &self,
        did: &str,
        section: InboxSection,
    ) -> Result<i64, ModError> {
        let seen = self.get_inbox_seen_at(did, section).await?;
        let client = self.client().await?;
        let mut p = SqlParams::default();
        let mut wh = vec![
            format!(r#""recipientDid" = {}"#, p.bind(did.to_owned())),
            format!("section = {}", p.bind(section.as_str().to_owned())),
        ];
        if let Some(s) = seen {
            wh.push(format!(r#""createdAt" > {}"#, p.bind(s)));
        }
        let sql = if section == InboxSection::AccountStatus {
            format!(
                "SELECT count(*) FROM (SELECT 1 FROM public.inbox_notification WHERE {} LIMIT 1) t",
                wh.join(" AND ")
            )
        } else {
            format!(
                "SELECT count(*) FROM public.inbox_notification WHERE {}",
                wh.join(" AND ")
            )
        };
        client
            .query_one(&sql, &p.refs())
            .await
            .map_err(pg_err)?
            .try_get::<_, i64>(0)
            .map_err(pg_err)
    }

    pub async fn list_inbox_notifications(
        &self,
        did: &str,
        q: &InboxListQuery,
    ) -> Result<(Vec<InboxNotificationRow>, Option<String>), ModError> {
        let sections: Vec<InboxSection> = q
            .section
            .map_or_else(|| InboxSection::ALL.to_vec(), |s| vec![s]);
        let mut watermarks = Vec::with_capacity(sections.len());
        if q.unread_only {
            for s in sections {
                watermarks.push((s, self.get_inbox_seen_at(did, s).await?));
            }
        }
        let (sql, p) = build_list_inbox_notifications(did, q, &watermarks)?;
        let client = self.client().await?;
        let mut rows = client
            .query(&sql, &p.refs())
            .await
            .map_err(pg_err)?
            .iter()
            .map(|r| {
                Ok(InboxNotificationRow {
                    id: col(r, "id")?,
                    reason: col(r, "reason")?,
                    target: col(r, "target")?,
                    created_at: col(r, "createdAt")?,
                    seen_at: col(r, "seenAt")?,
                })
            })
            .collect::<Result<Vec<_>, ModError>>()?;
        let limit = usize::try_from(q.limit).unwrap_or(0);
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        let cursor = has_more
            .then(|| rows.last().map(|r| format!("{}::{}", r.created_at, r.id)))
            .flatten();
        Ok((rows, cursor))
    }

    pub async fn update_inbox_seen(
        &self,
        did: &str,
        sections: &[InboxSection],
        seen_at: &str,
    ) -> Result<String, ModError> {
        let mut unique: Vec<&'static str> = Vec::with_capacity(sections.len());
        for s in sections {
            if !unique.contains(&s.as_str()) {
                unique.push(s.as_str());
            }
        }
        if unique.is_empty() {
            return Err(ModError::InvalidRequest(
                "sections must not be empty".to_owned(),
            ));
        }
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(pg_err)?;
        tx.execute("SELECT pg_advisory_xact_lock(hashtext($1))", &[&did])
            .await
            .map_err(pg_err)?;
        let rows = tx
            .query(
                r#"INSERT INTO public.inbox_seen (did, section, "seenAt")
SELECT $1, sec, $3 FROM unnest($2::varchar[]) AS sec
ON CONFLICT (did, section) DO UPDATE SET "seenAt" = GREATEST(public.inbox_seen."seenAt", EXCLUDED."seenAt")
RETURNING "seenAt""#,
                &[&did, &unique, &seen_at],
            )
            .await
            .map_err(pg_err)?;
        tx.commit().await.map_err(pg_err)?;
        rows.iter()
            .map(|r| r.try_get::<_, String>(0).map_err(pg_err))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .min()
            .ok_or_else(|| ModError::Internal("inbox_seen upsert returned no rows".to_owned()))
    }

    pub async fn list_communication_templates(
        &self,
    ) -> Result<Vec<CommunicationTemplateRow>, ModError> {
        let client = self.client().await?;
        client
            .query(
                &format!(
                    "SELECT {TEMPLATE_COLS} FROM public.communication_template ORDER BY id ASC"
                ),
                &[],
            )
            .await
            .map_err(pg_err)?
            .iter()
            .map(CommunicationTemplateRow::from_row)
            .collect()
    }

    pub async fn create_communication_template(
        &self,
        t: &NewCommunicationTemplate,
    ) -> Result<CommunicationTemplateRow, ModError> {
        let client = self.client().await?;
        let row = client
            .query_one(
                &format!(
                    r#"INSERT INTO public.communication_template
    (name, "contentMarkdown", subject, lang, disabled, "lastUpdatedBy", "createdAt", "updatedAt")
VALUES ($1, $2, $3, $4, false, $5, $6, $6)
RETURNING {TEMPLATE_COLS}"#
                ),
                &[
                    &t.name,
                    &t.content_markdown,
                    &t.subject,
                    &t.lang,
                    &t.last_updated_by,
                    &t.now,
                ],
            )
            .await
            .map_err(|e| template_err(&t.name, e))?;
        CommunicationTemplateRow::from_row(&row)
    }

    pub async fn update_communication_template(
        &self,
        id: i32,
        u: &CommunicationTemplateUpdate,
        last_updated_by: &str,
        now: DateTime<Utc>,
    ) -> Result<CommunicationTemplateRow, ModError> {
        let mut p = SqlParams::default();
        let mut sets = vec![
            format!(
                r#""lastUpdatedBy" = {}"#,
                p.bind(last_updated_by.to_owned())
            ),
            format!(r#""updatedAt" = {}"#, p.bind(now)),
        ];
        if let Some(v) = &u.name {
            sets.push(format!("name = {}", p.bind(v.clone())));
        }
        if let Some(v) = &u.content_markdown {
            sets.push(format!(r#""contentMarkdown" = {}"#, p.bind(v.clone())));
        }
        if let Some(v) = &u.subject {
            sets.push(format!("subject = {}", p.bind(v.clone())));
        }
        if let Some(v) = &u.lang {
            sets.push(format!("lang = {}", p.bind(v.clone())));
        }
        if let Some(v) = u.disabled {
            sets.push(format!("disabled = {}", p.bind(v)));
        }
        let id_ref = p.bind(id);
        let sql = format!(
            "UPDATE public.communication_template SET {} WHERE id = {id_ref} RETURNING {TEMPLATE_COLS}",
            sets.join(", ")
        );
        let client = self.client().await?;
        let name = u.name.clone().unwrap_or_default();
        let row = client
            .query_opt(&sql, &p.refs())
            .await
            .map_err(|e| template_err(&name, e))?
            .ok_or_else(|| ModError::NotFound {
                code: "NotFound",
                msg: "communication template not found".to_owned(),
            })?;
        CommunicationTemplateRow::from_row(&row)
    }

    pub async fn delete_communication_template(&self, id: i32) -> Result<(), ModError> {
        let client = self.client().await?;
        client
            .execute(
                "DELETE FROM public.communication_template WHERE id = $1",
                &[&id],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    pub async fn list_verifications(
        &self,
        q: &VerificationQuery,
    ) -> Result<(Vec<VerificationRow>, Option<String>), ModError> {
        let (sql, p) = build_list_verifications(q)?;
        let client = self.client().await?;
        let rows = client
            .query(&sql, &p.refs())
            .await
            .map_err(pg_err)?
            .iter()
            .map(VerificationRow::from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let cursor = rows.last().and_then(verification_cursor);
        Ok((rows, cursor))
    }

    pub async fn grant_verifications(
        &self,
        items: &[NewVerification],
    ) -> Result<Vec<VerificationRow>, ModError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(pg_err)?;
        let mut out = Vec::with_capacity(items.len());
        for v in items {
            if let Some(row) = tx
                .query_opt(
                    &format!(
                        r#"INSERT INTO public.verification (uri, cid, issuer, subject, handle, "displayName", "createdAt", "updatedAt")
VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
ON CONFLICT DO NOTHING
RETURNING {VERIFICATION_COLS}"#
                    ),
                    &[&v.uri, &v.cid, &v.issuer, &v.subject, &v.handle, &v.display_name, &v.created_at],
                )
                .await
                .map_err(pg_err)?
            {
                out.push(VerificationRow::from_row(&row)?);
            }
        }
        tx.commit().await.map_err(pg_err)?;
        Ok(out)
    }

    pub async fn revoke_verifications(
        &self,
        r: &VerificationRevoke,
    ) -> Result<Vec<String>, ModError> {
        let client = self.client().await?;
        client
            .query(
                r#"UPDATE public.verification
SET "revokeReason" = $1, "updatedAt" = $2, "revokedAt" = $2, "revokedBy" = $3
WHERE uri = ANY($4) AND "revokedAt" IS NULL
RETURNING uri"#,
                &[&r.revoke_reason, &r.now, &r.revoked_by, &r.uris],
            )
            .await
            .map_err(pg_err)?
            .iter()
            .map(|row| row.try_get::<_, String>(0).map_err(pg_err))
            .collect()
    }

    pub async fn get_instance_setting_value(
        &self,
        key: &str,
        did: &str,
    ) -> Result<Option<Value>, ModError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                r#"SELECT value FROM public.setting WHERE key = $1 AND scope = 'instance' AND did = $2 ORDER BY id DESC LIMIT 1"#,
                &[&key, &did],
            )
            .await
            .map_err(pg_err)?;
        row.map(|r| r.try_get("value").map_err(pg_err)).transpose()
    }

    pub async fn list_setting_options(
        &self,
        q: &SettingQuery,
    ) -> Result<(Vec<Value>, Option<String>), ModError> {
        let (sql, p) = build_list_setting_options(q)?;
        let client = self.client().await?;
        let rows = client.query(&sql, &p.refs()).await.map_err(pg_err)?;
        let cursor = rows
            .last()
            .map(|r| r.try_get::<_, i32>("id").map_err(pg_err))
            .transpose()?
            .map(|id| id.to_string());
        let options = rows
            .iter()
            .map(setting_view)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((options, cursor))
    }

    pub async fn query_sets(&self, q: &SetQuery) -> Result<(Vec<Value>, Option<String>), ModError> {
        let (sql, p) = build_query_sets(q)?;
        let client = self.client().await?;
        let rows = client.query(&sql, &p.refs()).await.map_err(pg_err)?;
        let mut sets = Vec::with_capacity(rows.len());
        let mut cursor = None;
        for r in &rows {
            let (view, name, created, updated) = set_view(r)?;
            cursor = Some(match q.sort_by.as_str() {
                "name" => name,
                "createdAt" => iso(&created),
                _ => iso(&updated),
            });
            sets.push(view);
        }
        Ok((sets, cursor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safelink_value_validation_matches_upstream_sets() {
        assert!(validate_safelink_pattern("domain").is_ok());
        assert!(validate_safelink_pattern("url").is_ok());
        assert!(validate_safelink_pattern("regex").is_err());
        assert!(validate_safelink_action("whitelist").is_ok());
        assert!(validate_safelink_action("allow").is_err());
        assert!(validate_safelink_reason("phishing").is_ok());
        assert!(validate_safelink_reason("other").is_err());
    }

    #[test]
    fn safelink_rule_query_binds_every_dynamic_value() -> Result<(), ModError> {
        let (sql, p) = build_query_safelink_rules(&SafelinkRuleQuery {
            cursor: Some("42".to_owned()),
            limit: 10,
            urls: vec!["https://x.test'; DROP TABLE x;--".to_owned()],
            pattern: Some("url".to_owned()),
            actions: vec!["block".to_owned()],
            reason: Some("spam".to_owned()),
            source: Some("ozone/default".to_owned()),
            created_by: Some("did:plc:mod".to_owned()),
            desc: true,
        })?;
        assert!(!sql.contains("DROP"));
        assert!(sql.contains("FROM public.safelink_rule"));
        assert!(sql.contains("id < $7"));
        assert!(sql.contains("ORDER BY id DESC LIMIT $8"));
        assert_eq!(p.refs().len(), 8);
        Ok(())
    }

    #[test]
    fn safelink_cursor_must_be_numeric() {
        assert!(matches!(
            build_query_safelink_events(&SafelinkEventQuery {
                cursor: Some("abc".to_owned()),
                limit: 5,
                ..Default::default()
            }),
            Err(ModError::InvalidRequest(_))
        ));
    }

    #[test]
    fn inbox_section_parse_round_trips() {
        for s in InboxSection::ALL {
            assert_eq!(InboxSection::parse(s.as_str()).ok(), Some(s));
        }
        assert!(InboxSection::parse("all").is_err());
    }

    #[test]
    fn inbox_unread_query_unions_one_branch_per_section() -> Result<(), ModError> {
        let wm = vec![
            (
                InboxSection::Reports,
                Some("2026-01-01T00:00:00.000Z".to_owned()),
            ),
            (InboxSection::Subjects, None),
        ];
        let (sql, _) = build_list_inbox_notifications(
            "did:plc:a",
            &InboxListQuery {
                limit: 5,
                unread_only: true,
                cursor: Some("2026-02-01T00:00:00.000Z::9".to_owned()),
                ..Default::default()
            },
            &wm,
        )?;
        assert_eq!(sql.matches("UNION ALL").count(), 1);
        assert!(sql.contains("public.inbox_seen"));
        assert!(build_list_inbox_notifications(
            "did:plc:a",
            &InboxListQuery {
                cursor: Some("garbage".to_owned()),
                limit: 5,
                ..Default::default()
            },
            &[],
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn notification_is_read_uses_watermark() {
        let mut row = InboxNotificationRow {
            id: 1,
            reason: "actionTaken".to_owned(),
            target: json!({}),
            created_at: "2026-01-02T00:00:00.000Z".to_owned(),
            seen_at: None,
        };
        assert_eq!(row.view()["isRead"], json!(false));
        row.seen_at = Some("2026-01-02T00:00:00.000Z".to_owned());
        assert_eq!(row.view()["isRead"], json!(true));
    }

    #[test]
    fn verification_cursor_round_trips() -> Result<(), ModError> {
        let row = VerificationRow {
            uri: "at://did:plc:v/app.bsky.graph.verification/1".to_owned(),
            cid: "c".to_owned(),
            issuer: "did:plc:v".to_owned(),
            subject: "did:plc:s".to_owned(),
            handle: "s.test".to_owned(),
            display_name: "S".to_owned(),
            revoke_reason: None,
            revoked_by: None,
            revoked_at: None,
            created_at: "2026-03-04T05:06:07.890Z".to_owned(),
            updated_at: "2026-03-04T05:06:07.890Z".to_owned(),
        };
        let c = verification_cursor(&row).ok_or(ModError::Internal("no cursor".to_owned()))?;
        let (created, uri) = parse_verification_cursor(&c)?;
        assert_eq!(created, row.created_at);
        assert_eq!(uri, row.uri);
        assert!(parse_verification_cursor("nope").is_err());
        Ok(())
    }

    #[test]
    fn like_prefix_is_escaped() {
        assert_eq!(escape_like("a_b%"), "a\\_b\\%%");
    }

    #[test]
    fn set_query_rejects_unknown_sort() {
        assert!(build_query_sets(&SetQuery {
            limit: 5,
            sort_by: "id; DROP".to_owned(),
            ..Default::default()
        })
        .is_err());
    }

    #[test]
    fn template_view_stringifies_id() {
        let t = CommunicationTemplateRow {
            id: 7,
            name: "n".to_owned(),
            content_markdown: "c".to_owned(),
            subject: None,
            disabled: false,
            lang: Some(String::new()),
            created_at: None,
            updated_at: None,
            last_updated_by: "did:plc:m".to_owned(),
        };
        let v = t.view();
        assert_eq!(v["id"], json!("7"));
        assert!(v.get("lang").is_none());
        assert!(v.get("subject").is_none());
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use deadpool_postgres::{Config, Runtime};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio_postgres::NoTls;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn uniq(prefix: &str) -> String {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        format!("{prefix}{n:0>4}x{}", std::process::id())
    }

    fn store() -> Result<OzonePgStore, Box<dyn std::error::Error>> {
        let mut cfg = Config::new();
        cfg.url = Some(crate::config::test_database_url()?);
        Ok(OzonePgStore::new(
            cfg.create_pool(Some(Runtime::Tokio1), NoTls)?,
        ))
    }

    fn rule(url: &str, action: &str, now: &str) -> SafelinkRuleWrite {
        SafelinkRuleWrite {
            url: url.to_owned(),
            pattern: "url".to_owned(),
            action: action.to_owned(),
            reason: "spam".to_owned(),
            source: DEFAULT_SAFELINK_SOURCE.to_owned(),
            created_by: "did:plc:mod".to_owned(),
            comment: None,
            now: now.to_owned(),
        }
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_safelink_crud_writes_audit_events() -> TestResult {
        let s = store()?;
        let url = format!("https://{}.test/", uniq("sl"));
        let added = s
            .add_safelink_rule(&rule(&url, "block", "2026-01-01T00:00:00.000Z"))
            .await?;
        assert_eq!(added.event_type, "addRule");
        let readded = s
            .add_safelink_rule(&rule(&url, "warn", "2026-01-01T00:00:01.000Z"))
            .await?;
        assert_eq!(readded.event_type, "updateRule");
        let updated = s
            .update_safelink_rule(&rule(&url, "whitelist", "2026-01-01T00:00:02.000Z"))
            .await?;
        assert_eq!(updated.action, "whitelist");

        let (rules, _) = s
            .query_safelink_rules(&SafelinkRuleQuery {
                urls: vec![url.clone()],
                limit: 10,
                desc: true,
                ..Default::default()
            })
            .await?;
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].action, "whitelist");
        assert_eq!(rules[0].created_at, "2026-01-01T00:00:00.000Z");
        assert_eq!(rules[0].updated_at, "2026-01-01T00:00:02.000Z");

        let mut foreign = rule(&url, "block", "2026-01-01T00:00:03.000Z");
        foreign.source = "other/source".to_owned();
        assert!(matches!(
            s.add_safelink_rule(&foreign).await,
            Err(ModError::Conflict {
                code: "RuleSourceConflict",
                ..
            })
        ));

        let removed = s
            .remove_safelink_rule(&SafelinkRuleRemove {
                url: url.clone(),
                pattern: "url".to_owned(),
                source: DEFAULT_SAFELINK_SOURCE.to_owned(),
                created_by: "did:plc:mod2".to_owned(),
                comment: Some("bye".to_owned()),
                now: "2026-01-01T00:00:04.000Z".to_owned(),
            })
            .await?;
        assert_eq!(removed.event_type, "removeRule");
        assert_eq!(removed.action, "whitelist");
        assert!(matches!(
            s.update_safelink_rule(&rule(&url, "block", "2026-01-01T00:00:05.000Z"))
                .await,
            Err(ModError::Conflict {
                code: "RuleNotFound",
                ..
            })
        ));

        let (events, cursor) = s
            .query_safelink_events(&SafelinkEventQuery {
                urls: vec![url.clone()],
                limit: 2,
                desc: true,
                ..Default::default()
            })
            .await?;
        let kinds: Vec<_> = events.iter().map(|e| e.event_type.as_str()).collect();
        assert_eq!(kinds, ["removeRule", "updateRule"]);
        let (older, _) = s
            .query_safelink_events(&SafelinkEventQuery {
                urls: vec![url],
                limit: 10,
                desc: true,
                cursor,
                ..Default::default()
            })
            .await?;
        let kinds: Vec<_> = older.iter().map(|e| e.event_type.as_str()).collect();
        assert_eq!(kinds, ["updateRule", "addRule"]);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_inbox_unread_count_and_seen_watermark() -> TestResult {
        let s = store()?;
        let did = format!("did:plc:{}", uniq("inbox"));
        let client = s.client().await?;
        for (i, (reason, section, at)) in [
            ("reportResolved", "reports", "2026-01-01T00:00:01.000Z"),
            ("reportReopened", "reports", "2026-01-01T00:00:03.000Z"),
            ("actionTaken", "subjects", "2026-01-01T00:00:02.000Z"),
            (
                "standingChanged",
                "accountStatus",
                "2026-01-01T00:00:04.000Z",
            ),
            (
                "standingChanged",
                "accountStatus",
                "2026-01-01T00:00:05.000Z",
            ),
        ]
        .iter()
        .enumerate()
        {
            client
                .execute(
                    r#"INSERT INTO public.inbox_notification ("recipientDid", reason, section, target, "sourceKey", "createdAt")
VALUES ($1, $2, $3, $4, $5, $6)"#,
                    &[&did, reason, section, &json!({"$type": "tools.ozone.inbox.defs#standingRef"}), &format!("{did}:{i}"), at],
                )
                .await?;
        }
        assert_eq!(
            s.get_inbox_unread_count(&did, InboxSection::Reports)
                .await?,
            2
        );
        assert_eq!(
            s.get_inbox_unread_count(&did, InboxSection::AccountStatus)
                .await?,
            1
        );

        let applied = s
            .update_inbox_seen(
                &did,
                &[InboxSection::Reports, InboxSection::Reports],
                "2026-01-01T00:00:02.000Z",
            )
            .await?;
        assert_eq!(applied, "2026-01-01T00:00:02.000Z");
        assert_eq!(
            s.get_inbox_unread_count(&did, InboxSection::Reports)
                .await?,
            1
        );
        let regressed = s
            .update_inbox_seen(&did, &[InboxSection::Reports], "2025-01-01T00:00:00.000Z")
            .await?;
        assert_eq!(
            regressed, "2026-01-01T00:00:02.000Z",
            "seenAt must be monotonic"
        );

        let (page, cursor) = s
            .list_inbox_notifications(
                &did,
                &InboxListQuery {
                    limit: 2,
                    ..Default::default()
                },
            )
            .await?;
        assert_eq!(page.len(), 2);
        assert!(cursor.is_some());
        let (rest, end) = s
            .list_inbox_notifications(
                &did,
                &InboxListQuery {
                    limit: 10,
                    cursor,
                    ..Default::default()
                },
            )
            .await?;
        assert_eq!(rest.len(), 3);
        assert!(end.is_none());

        let (unread, _) = s
            .list_inbox_notifications(
                &did,
                &InboxListQuery {
                    limit: 10,
                    unread_only: true,
                    ..Default::default()
                },
            )
            .await?;
        assert_eq!(unread.len(), 4);
        assert!(unread
            .iter()
            .all(|n| !n.view()["isRead"].as_bool().unwrap_or(true)));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_communication_templates_reject_duplicate_names() -> TestResult {
        let s = store()?;
        let name = uniq("tpl");
        let now = DateTime::<Utc>::from_timestamp_millis(1_767_225_600_000).ok_or("ts")?;
        let new = NewCommunicationTemplate {
            name: name.clone(),
            content_markdown: "hello".to_owned(),
            subject: Some("subj".to_owned()),
            lang: None,
            last_updated_by: "did:plc:mod".to_owned(),
            now,
        };
        let created = s.create_communication_template(&new).await?;
        assert!(matches!(
            s.create_communication_template(&new).await,
            Err(ModError::Conflict {
                code: "DuplicateTemplateName",
                ..
            })
        ));
        let other = s
            .create_communication_template(&NewCommunicationTemplate {
                name: uniq("tpl"),
                ..new.clone()
            })
            .await?;
        assert!(matches!(
            s.update_communication_template(
                other.id,
                &CommunicationTemplateUpdate {
                    name: Some(name.clone()),
                    ..Default::default()
                },
                "did:plc:mod",
                now
            )
            .await,
            Err(ModError::Conflict {
                code: "DuplicateTemplateName",
                ..
            })
        ));
        let updated = s
            .update_communication_template(
                created.id,
                &CommunicationTemplateUpdate {
                    content_markdown: Some("bye".to_owned()),
                    ..Default::default()
                },
                "did:plc:mod2",
                now,
            )
            .await?;
        assert_eq!(updated.content_markdown, "bye");
        assert_eq!(updated.last_updated_by, "did:plc:mod2");
        assert!(s
            .list_communication_templates()
            .await?
            .iter()
            .any(|t| t.id == created.id));
        s.delete_communication_template(created.id).await?;
        s.delete_communication_template(other.id).await?;
        assert!(!s
            .list_communication_templates()
            .await?
            .iter()
            .any(|t| t.id == created.id));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_verifications_grant_list_revoke() -> TestResult {
        let s = store()?;
        let issuer = format!("did:plc:{}", uniq("iss"));
        let mk = |n: u32| NewVerification {
            uri: format!("at://{issuer}/app.bsky.graph.verification/{n}"),
            cid: "bafy".to_owned(),
            issuer: issuer.clone(),
            subject: format!("did:plc:subj{n}"),
            handle: format!("s{n}.test"),
            display_name: format!("S{n}"),
            created_at: format!("2026-01-01T00:00:0{n}.000Z"),
        };
        let granted = s.grant_verifications(&[mk(1), mk(2), mk(3)]).await?;
        assert_eq!(granted.len(), 3);
        assert!(s.grant_verifications(&[mk(1)]).await?.is_empty());
        let q = VerificationQuery {
            issuers: vec![issuer.clone()],
            limit: 2,
            ..Default::default()
        };
        let (page, cursor) = s.list_verifications(&q).await?;
        assert_eq!(page.len(), 2);
        let (rest, _) = s
            .list_verifications(&VerificationQuery {
                cursor,
                ..q.clone()
            })
            .await?;
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].uri, mk(3).uri);
        let revoked = s
            .revoke_verifications(&VerificationRevoke {
                uris: vec![mk(1).uri, mk(2).uri],
                revoked_by: "did:plc:mod".to_owned(),
                revoke_reason: Some("r".to_owned()),
                now: "2026-02-01T00:00:00.000Z".to_owned(),
            })
            .await?;
        assert_eq!(revoked.len(), 2);
        let (active, _) = s
            .list_verifications(&VerificationQuery {
                is_revoked: Some(false),
                limit: 10,
                ..q
            })
            .await?;
        assert_eq!(active.len(), 1);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires-postgres"]
    async fn pg_settings_and_sets_return_empty_collections() -> TestResult {
        let s = store()?;
        let (options, cursor) = s
            .list_setting_options(&SettingQuery {
                scope: "instance".to_owned(),
                did: format!("did:plc:{}", uniq("nobody")),
                limit: 50,
                ..Default::default()
            })
            .await?;
        assert!(options.is_empty() && cursor.is_none());
        let (sets, cursor) = s
            .query_sets(&SetQuery {
                limit: 50,
                name_prefix: Some(uniq("none")),
                sort_by: "name".to_owned(),
                ..Default::default()
            })
            .await?;
        assert!(sets.is_empty() && cursor.is_none());
        Ok(())
    }
}
