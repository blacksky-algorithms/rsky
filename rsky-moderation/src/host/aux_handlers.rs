use crate::authz::Authorized;
use crate::host::OzoneHost;
#[cfg(feature = "postgres")]
use crate::store::ModerationStorage;
use rsky_moderation_core::command::{AuxCommand, AuxOp};
use rsky_moderation_core::ModError;
#[cfg(feature = "postgres")]
use serde_json::json;
use serde_json::Value;

#[cfg(feature = "postgres")]
fn format_member_view(m: &crate::store::ozone_pg::events::MemberRow) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("did".to_owned(), Value::String(m.did.clone()));
    obj.insert("role".to_owned(), Value::String(m.role.clone()));
    obj.insert("disabled".to_owned(), Value::Bool(m.disabled));
    obj.insert(
        "createdAt".to_owned(),
        Value::String(m.created_at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()),
    );
    obj.insert(
        "updatedAt".to_owned(),
        Value::String(m.updated_at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()),
    );
    obj.insert(
        "lastUpdatedBy".to_owned(),
        Value::String(m.last_updated_by.clone()),
    );
    Value::Object(obj)
}

pub(crate) async fn do_aux_command(
    host: &OzoneHost,
    authorized: Authorized<AuxCommand>,
) -> Result<Value, ModError> {
    let (cmd, grant) = authorized.into_parts();
    match cmd.op() {
        AuxOp::AppViewGetProfiles | AuxOp::AppViewGetAuthorFeed => {
            #[cfg(feature = "http")]
            {
                let lxm = match cmd.op() {
                    AuxOp::AppViewGetProfiles => "app.bsky.actor.getProfiles",
                    _ => "app.bsky.feed.getAuthorFeed",
                };
                let proxy = host.appview_proxy().ok_or_else(|| {
                    ModError::Unavailable("appview proxy is not configured".to_owned())
                })?;
                let raw_query = cmd.payload().get("rawQuery").and_then(Value::as_str);
                return proxy.get(host.tenant(), host.clock(), lxm, raw_query).await;
            }
            #[cfg(not(feature = "http"))]
            {
                return Err(ModError::Unavailable(
                    "http feature is required for appview proxy".to_owned(),
                ));
            }
        }
        _ => {}
    }

    #[cfg(feature = "postgres")]
    if let ModerationStorage::Postgres { ozone } = host.storage() {
        let p = cmd.payload();
        match cmd.op() {
            AuxOp::SearchRepos => {
                let term = p
                    .get("q")
                    .or_else(|| p.get("term"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let dids: Vec<String> = match term {
                    Some(t) if t.starts_with("did:") => vec![t.to_owned()],
                    _ => Vec::new(),
                };
                let statuses = if dids.is_empty() {
                    Vec::new()
                } else {
                    ozone.search_repos(&dids).await?
                };
                let repos: Vec<Value> = statuses
                    .iter()
                    .map(|s| {
                        json!({
                            "did": s.did,
                            "handle": "handle.invalid",
                            "relatedRecords": [],
                            "indexedAt": s.created_at,
                            "moderation": {},
                        })
                    })
                    .collect();
                return Ok(json!({ "repos": repos }));
            }
            AuxOp::TeamList => {
                let limit = p.get("limit").and_then(Value::as_i64).unwrap_or(50);
                if !(1..=100).contains(&limit) {
                    return Err(ModError::InvalidRequest(
                        "limit must be between 1 and 100".to_owned(),
                    ));
                }
                let cursor = p
                    .get("cursor")
                    .and_then(Value::as_str)
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&chrono::Utc));
                let roles: Vec<String> = p
                    .get("roles")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let disabled = p.get("disabled").and_then(Value::as_bool);
                let q = p.get("q").and_then(Value::as_str).map(ToOwned::to_owned);
                let (rows, next_cursor) = ozone
                    .list_members(&crate::store::ozone_pg::events::ListMembersFilter {
                        limit,
                        cursor,
                        roles: (!roles.is_empty()).then_some(roles),
                        disabled,
                        q,
                    })
                    .await?;
                let members: Vec<Value> = rows.iter().map(format_member_view).collect();
                let mut out = serde_json::Map::new();
                if let Some(c) = next_cursor {
                    out.insert("cursor".to_owned(), Value::String(c));
                }
                out.insert("members".to_owned(), Value::Array(members));
                return Ok(Value::Object(out));
            }
            AuxOp::TeamAdd | AuxOp::TeamUpdate | AuxOp::TeamDelete => {
                let did = ozone_aux::json_str_req(p, "did")?;
                let actor = grant.actor_did.as_ref().map_or_else(
                    || host.tenant().labeler_did.to_string(),
                    ToString::to_string,
                );
                let now = host.clock().now();
                match cmd.op() {
                    AuxOp::TeamAdd => {
                        let role_str = ozone_aux::json_str_req(p, "role")?;
                        let role = crate::store::ozone_pg::events::MemberRole::parse(&role_str)
                            .ok_or_else(|| {
                                ModError::InvalidRequest(format!("invalid role: {role_str}"))
                            })?;
                        let member = ozone.add_member(&did, role, &actor, now).await?;
                        return Ok(format_member_view(&member));
                    }
                    AuxOp::TeamUpdate => {
                        let role = match ozone_aux::json_str_opt(p, "role")? {
                            Some(r) => Some(
                                crate::store::ozone_pg::events::MemberRole::parse(&r).ok_or_else(
                                    || ModError::InvalidRequest(format!("invalid role: {r}")),
                                )?,
                            ),
                            None => None,
                        };
                        let disabled = ozone_aux::json_bool_opt(p, "disabled")?;
                        let member = ozone
                            .update_member(
                                &did,
                                &crate::store::ozone_pg::events::MemberUpdate {
                                    role,
                                    disabled,
                                    last_updated_by: actor,
                                    updated_at: now,
                                },
                            )
                            .await?;
                        return Ok(format_member_view(&member));
                    }
                    AuxOp::TeamDelete => {
                        if grant
                            .actor_did
                            .as_ref()
                            .map(rsky_moderation_core::Did::as_str)
                            == Some(did.as_str())
                        {
                            return Err(ModError::Conflict {
                                code: "CannotDeleteSelf",
                                msg: "You can not delete yourself from the team".to_owned(),
                            });
                        }
                        ozone.delete_member(&did).await?;
                        return Ok(json!({}));
                    }
                    _ => unreachable!(),
                }
            }
            op => {
                let actor = grant.actor_did.as_ref().map(ToString::to_string);
                return ozone_aux::dispatch(host, ozone, op, p, actor.as_deref()).await;
            }
        }
    }
    let _ = (host, cmd, grant);
    Err(ModError::Unavailable(
        "moderation storage is not configured".to_owned(),
    ))
}

#[cfg(feature = "postgres")]
mod ozone_aux {
    use crate::host::OzoneHost;
    use crate::store::ozone_pg::aux::{
        validate_safelink_action, validate_safelink_pattern, validate_safelink_reason,
        CommunicationTemplateUpdate, InboxListQuery, InboxSection, NewCommunicationTemplate,
        SafelinkEventQuery, SafelinkRuleQuery, SafelinkRuleRemove, SafelinkRuleWrite, SetQuery,
        SettingQuery, VerificationQuery, DEFAULT_SAFELINK_SOURCE,
    };
    use crate::store::ozone_pg::OzonePgStore;
    use rsky_moderation_core::command::AuxOp;
    use rsky_moderation_core::ModError;
    use serde_json::{json, Map, Value};

    fn bad(msg: impl Into<String>) -> ModError {
        ModError::InvalidRequest(msg.into())
    }

    pub(super) fn query_str_opt(p: &Value, key: &str) -> Option<String> {
        p.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
    }

    pub(super) fn json_str_opt(p: &Value, key: &str) -> Result<Option<String>, ModError> {
        match p.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(bad(format!("{key} must be a string"))),
        }
    }

    pub(super) fn json_str_req(p: &Value, key: &str) -> Result<String, ModError> {
        json_str_opt(p, key)?.ok_or_else(|| bad(format!("{key} is required")))
    }

    pub(super) fn query_str_list(p: &Value, key: &str) -> Vec<String> {
        match p.get(key) {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => Vec::new(),
        }
    }

    pub(super) fn json_str_list(p: &Value, key: &str) -> Result<Vec<String>, ModError> {
        match p.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(ToOwned::to_owned)
                        .ok_or_else(|| bad(format!("{key} must contain only strings")))
                })
                .collect(),
            Some(_) => Err(bad(format!("{key} must be an array of strings"))),
        }
    }

    pub(super) fn query_bool_opt(p: &Value, key: &str) -> Result<Option<bool>, ModError> {
        match p.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(Value::String(s)) if s == "true" => Ok(Some(true)),
            Some(Value::String(s)) if s == "false" => Ok(Some(false)),
            Some(_) => Err(bad(format!("{key} must be a boolean"))),
        }
    }

    pub(super) fn json_bool_opt(p: &Value, key: &str) -> Result<Option<bool>, ModError> {
        match p.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(bad(format!("{key} must be a boolean"))),
        }
    }

    pub(super) fn query_limit(p: &Value, default: i64) -> Result<i64, ModError> {
        let v = match p.get("limit") {
            None | Some(Value::Null) => default,
            Some(Value::Number(n)) => n.as_i64().ok_or_else(|| bad("limit must be an integer"))?,
            Some(Value::String(s)) => s.parse().map_err(|_| bad("limit must be an integer"))?,
            Some(_) => return Err(bad("limit must be an integer")),
        };
        if !(1..=100).contains(&v) {
            return Err(bad("limit must be between 1 and 100"));
        }
        Ok(v)
    }

    pub(super) fn json_limit(p: &Value, default: i64) -> Result<i64, ModError> {
        let v = match p.get("limit") {
            None | Some(Value::Null) => default,
            Some(Value::Number(n)) => n.as_i64().ok_or_else(|| bad("limit must be an integer"))?,
            Some(_) => return Err(bad("limit must be an integer")),
        };
        if !(1..=100).contains(&v) {
            return Err(bad("limit must be between 1 and 100"));
        }
        Ok(v)
    }

    pub(super) fn sort_desc(p: &Value, default_desc: bool) -> Result<bool, ModError> {
        match json_str_opt(p, "sortDirection")?.as_deref() {
            None => Ok(default_desc),
            Some("desc") => Ok(true),
            Some("asc") => Ok(false),
            Some(_) => Err(bad("sortDirection must be asc or desc")),
        }
    }

    fn with_cursor(mut out: Map<String, Value>, cursor: Option<String>) -> Value {
        if let Some(c) = cursor {
            out.insert("cursor".to_owned(), Value::String(c));
        }
        Value::Object(out)
    }

    fn template_id(p: &Value) -> Result<i32, ModError> {
        let raw = match p.get("id") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => return Err(bad("id is required")),
        };
        raw.parse().map_err(|_| bad("id must be numeric"))
    }

    fn safelink_actor(p: &Value, actor: Option<&str>) -> Result<String, ModError> {
        if let Some(a) = actor {
            return Ok(a.to_owned());
        }
        json_str_opt(p, "createdBy")?.ok_or_else(|| {
            ModError::AuthRequired("Must specify createdBy when using admin auth".to_owned())
        })
    }

    pub(super) fn template_actor(
        p: &Value,
        actor: Option<&str>,
        field: &str,
    ) -> Result<String, ModError> {
        if let Some(a) = actor {
            return Ok(a.to_owned());
        }
        let raw =
            json_str_opt(p, field)?.ok_or_else(|| bad(format!("{field} field is required")))?;
        rsky_moderation_core::Did::parse(raw)
            .map(|d| d.to_string())
            .map_err(|_| bad(format!("{field} must be a valid DID")))
    }

    pub(super) fn normalize_seen_at(
        requested: Option<&str>,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<String, ModError> {
        let at = match requested {
            Some(r) => chrono::DateTime::parse_from_rfc3339(r)
                .map_err(|_| bad("seenAt must be a datetime"))?
                .with_timezone(&chrono::Utc),
            None => now,
        };
        Ok(at.min(now).format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
    }

    fn inbox_viewer(actor: Option<&str>, requested: Option<String>) -> Result<String, ModError> {
        // Cross-actor reads are already authorized by OzoneHost::execute_aux via ActionKind::InboxReadOther.
        match (actor, requested) {
            (Some(a), None) => Ok(a.to_owned()),
            (_, Some(r)) => Ok(r),
            (None, None) => Err(bad("did is required")),
        }
    }

    pub(super) async fn dispatch(
        host: &OzoneHost,
        ozone: &OzonePgStore,
        op: AuxOp,
        p: &Value,
        actor: Option<&str>,
    ) -> Result<Value, ModError> {
        match op {
            AuxOp::SafelinkQueryEvents => {
                let pattern = json_str_opt(p, "patternType")?;
                if let Some(v) = &pattern {
                    validate_safelink_pattern(v)?;
                }
                let (events, cursor) = ozone
                    .query_safelink_events(&SafelinkEventQuery {
                        cursor: json_str_opt(p, "cursor")?,
                        limit: json_limit(p, 50)?,
                        urls: json_str_list(p, "urls")?,
                        pattern,
                        desc: sort_desc(p, true)?,
                    })
                    .await?;
                let mut out = Map::new();
                out.insert(
                    "events".to_owned(),
                    events.iter().map(|e| e.view()).collect(),
                );
                Ok(with_cursor(out, cursor))
            }
            AuxOp::SafelinkQueryRules => {
                let pattern = json_str_opt(p, "patternType")?;
                if let Some(v) = &pattern {
                    validate_safelink_pattern(v)?;
                }
                let actions = json_str_list(p, "actions")?;
                for a in &actions {
                    validate_safelink_action(a)?;
                }
                let reason = json_str_opt(p, "reason")?;
                if let Some(v) = &reason {
                    validate_safelink_reason(v)?;
                }
                let (rules, cursor) = ozone
                    .query_safelink_rules(&SafelinkRuleQuery {
                        cursor: json_str_opt(p, "cursor")?,
                        limit: json_limit(p, 50)?,
                        urls: json_str_list(p, "urls")?,
                        pattern,
                        actions,
                        reason,
                        source: json_str_opt(p, "source")?,
                        created_by: json_str_opt(p, "createdBy")?,
                        desc: sort_desc(p, true)?,
                    })
                    .await?;
                let mut out = Map::new();
                out.insert("rules".to_owned(), rules.iter().map(|r| r.view()).collect());
                Ok(with_cursor(out, cursor))
            }
            AuxOp::SafelinkAddRule | AuxOp::SafelinkUpdateRule => {
                let w = SafelinkRuleWrite {
                    url: json_str_req(p, "url")?,
                    pattern: json_str_req(p, "pattern")?,
                    action: json_str_req(p, "action")?,
                    reason: json_str_req(p, "reason")?,
                    source: json_str_opt(p, "source")?
                        .unwrap_or_else(|| DEFAULT_SAFELINK_SOURCE.to_owned()),
                    created_by: safelink_actor(p, actor)?,
                    comment: json_str_opt(p, "comment")?.filter(|c| !c.is_empty()),
                    now: host.clock().now_iso_ms(),
                };
                validate_safelink_pattern(&w.pattern)?;
                validate_safelink_action(&w.action)?;
                validate_safelink_reason(&w.reason)?;
                let event = if op == AuxOp::SafelinkAddRule {
                    ozone.add_safelink_rule(&w).await?
                } else {
                    ozone.update_safelink_rule(&w).await?
                };
                Ok(event.view())
            }
            AuxOp::SafelinkRemoveRule => {
                let r = SafelinkRuleRemove {
                    url: json_str_req(p, "url")?,
                    pattern: json_str_req(p, "pattern")?,
                    source: json_str_opt(p, "source")?
                        .unwrap_or_else(|| DEFAULT_SAFELINK_SOURCE.to_owned()),
                    created_by: safelink_actor(p, actor)?,
                    comment: json_str_opt(p, "comment")?.filter(|c| !c.is_empty()),
                    now: host.clock().now_iso_ms(),
                };
                validate_safelink_pattern(&r.pattern)?;
                Ok(ozone.remove_safelink_rule(&r).await?.view())
            }
            AuxOp::InboxGetUnreadCount => {
                let did = inbox_viewer(actor, query_str_opt(p, "did"))?;
                if let Some(section) = query_str_opt(p, "section") {
                    let total = ozone
                        .get_inbox_unread_count(&did, InboxSection::parse(&section)?)
                        .await?;
                    return Ok(json!({ "unreadCounts": { "total": total } }));
                }
                let reports = ozone
                    .get_inbox_unread_count(&did, InboxSection::Reports)
                    .await?;
                let subjects = ozone
                    .get_inbox_unread_count(&did, InboxSection::Subjects)
                    .await?;
                let account = ozone
                    .get_inbox_unread_count(&did, InboxSection::AccountStatus)
                    .await?;
                Ok(json!({
                    "unreadCounts": {
                        "total": reports + subjects + account,
                        "reports": reports,
                        "subjects": subjects,
                        "accountStatus": account,
                    }
                }))
            }
            AuxOp::InboxListNotifications => {
                let did = inbox_viewer(actor, query_str_opt(p, "did"))?;
                let section = query_str_opt(p, "section")
                    .map(|s| InboxSection::parse(&s))
                    .transpose()?;
                let (rows, cursor) = ozone
                    .list_inbox_notifications(
                        &did,
                        &InboxListQuery {
                            section,
                            reasons: query_str_list(p, "reasons"),
                            cursor: query_str_opt(p, "cursor"),
                            limit: query_limit(p, 50)?,
                            unread_only: query_bool_opt(p, "unreadOnly")?.unwrap_or(false),
                        },
                    )
                    .await?;
                let mut out = Map::new();
                out.insert(
                    "notifications".to_owned(),
                    rows.iter().map(|r| r.view()).collect(),
                );
                Ok(with_cursor(out, cursor))
            }
            AuxOp::InboxMarkNotificationsSeen => {
                let did = actor.ok_or_else(|| {
                    ModError::AuthRequired(
                        "updateSeen requires an authenticated account".to_owned(),
                    )
                })?;
                let sections = json_str_list(p, "sections")?
                    .iter()
                    .map(|s| InboxSection::parse(s))
                    .collect::<Result<Vec<_>, _>>()?;
                let seen_at =
                    normalize_seen_at(json_str_opt(p, "seenAt")?.as_deref(), host.clock().now())?;
                let applied = ozone.update_inbox_seen(did, &sections, &seen_at).await?;
                Ok(json!({ "seenAt": applied }))
            }
            AuxOp::CommunicationListTemplates => {
                let list = ozone.list_communication_templates().await?;
                Ok(
                    json!({ "communicationTemplates": list.iter().map(|t| t.view()).collect::<Vec<_>>() }),
                )
            }
            AuxOp::CommunicationCreateTemplate => {
                let created_by = template_actor(p, actor, "createdBy")?;
                let t = ozone
                    .create_communication_template(&NewCommunicationTemplate {
                        name: json_str_req(p, "name")?,
                        content_markdown: json_str_req(p, "contentMarkdown")?,
                        subject: Some(json_str_req(p, "subject")?),
                        lang: json_str_opt(p, "lang")?.filter(|l| !l.is_empty()),
                        last_updated_by: created_by,
                        now: host.clock().now(),
                    })
                    .await?;
                Ok(t.view())
            }
            AuxOp::CommunicationUpdateTemplate => {
                let id = template_id(p)?;
                let updated_by = template_actor(p, actor, "updatedBy")?;
                let update = CommunicationTemplateUpdate {
                    name: json_str_opt(p, "name")?,
                    content_markdown: json_str_opt(p, "contentMarkdown")?,
                    subject: json_str_opt(p, "subject")?,
                    lang: json_str_opt(p, "lang")?,
                    disabled: json_bool_opt(p, "disabled")?,
                };
                if update.name.is_none()
                    && update.content_markdown.is_none()
                    && update.subject.is_none()
                    && update.lang.is_none()
                    && update.disabled.is_none()
                {
                    return Err(bad("Missing update data in request body"));
                }
                let t = ozone
                    .update_communication_template(id, &update, &updated_by, host.clock().now())
                    .await?;
                Ok(t.view())
            }
            AuxOp::CommunicationDeleteTemplate => {
                ozone.delete_communication_template(template_id(p)?).await?;
                Ok(json!({}))
            }
            AuxOp::VerificationList => {
                let (rows, cursor) = ozone
                    .list_verifications(&VerificationQuery {
                        cursor: query_str_opt(p, "cursor"),
                        limit: query_limit(p, 50)?,
                        issuers: query_str_list(p, "issuers"),
                        subjects: query_str_list(p, "subjects"),
                        created_after: query_str_opt(p, "createdAfter"),
                        created_before: query_str_opt(p, "createdBefore"),
                        is_revoked: query_bool_opt(p, "isRevoked")?,
                        desc: sort_desc(p, true)?,
                    })
                    .await?;
                let mut out = Map::new();
                out.insert(
                    "verifications".to_owned(),
                    rows.iter().map(|r| r.view()).collect(),
                );
                Ok(with_cursor(out, cursor))
            }
            AuxOp::VerificationGrant | AuxOp::VerificationRevoke => {
                Err(bad("Verifier not configured"))
            }
            AuxOp::SettingListOptions => {
                let scope = query_str_opt(p, "scope").unwrap_or_else(|| "instance".to_owned());
                let did = if scope == "personal" {
                    actor.map(ToOwned::to_owned).ok_or_else(|| {
                        ModError::AuthRequired(
                            "Must use moderator auth to get personal set details".to_owned(),
                        )
                    })?
                } else {
                    host.tenant().labeler_did.to_string()
                };
                let (options, cursor) = ozone
                    .list_setting_options(&SettingQuery {
                        scope: if scope == "personal" {
                            scope
                        } else {
                            "instance".to_owned()
                        },
                        did,
                        keys: query_str_list(p, "keys"),
                        prefix: query_str_opt(p, "prefix"),
                        cursor: query_str_opt(p, "cursor"),
                        limit: query_limit(p, 50)?,
                    })
                    .await?;
                let mut out = Map::new();
                out.insert("options".to_owned(), Value::Array(options));
                Ok(with_cursor(out, cursor))
            }
            AuxOp::SetQuerySets => {
                let (sets, cursor) = ozone
                    .query_sets(&SetQuery {
                        cursor: query_str_opt(p, "cursor"),
                        limit: query_limit(p, 50)?,
                        name_prefix: query_str_opt(p, "namePrefix"),
                        sort_by: query_str_opt(p, "sortBy").unwrap_or_else(|| "name".to_owned()),
                        desc: sort_desc(p, false)?,
                    })
                    .await?;
                let mut out = Map::new();
                out.insert("sets".to_owned(), Value::Array(sets));
                Ok(with_cursor(out, cursor))
            }
            AuxOp::SearchRepos
            | AuxOp::TeamList
            | AuxOp::TeamAdd
            | AuxOp::TeamUpdate
            | AuxOp::TeamDelete
            | AuxOp::AppViewGetProfiles
            | AuxOp::AppViewGetAuthorFeed => Err(bad("unsupported aux operation")),
        }
    }
}

#[cfg(all(test, feature = "postgres"))]
mod tests {
    use super::ozone_aux::{
        json_bool_opt, json_limit, json_str_list, json_str_opt, normalize_seen_at, query_bool_opt,
        query_limit, query_str_list, sort_desc, template_actor,
    };
    use serde_json::json;

    #[test]
    fn limit_defaults_and_bounds_match_lexicons() {
        assert_eq!(query_limit(&json!({}), 50).ok(), Some(50));
        assert_eq!(query_limit(&json!({"limit": "7"}), 50).ok(), Some(7));
        assert!(query_limit(&json!({"limit": 0}), 50).is_err());
        assert!(query_limit(&json!({"limit": 101}), 50).is_err());
        assert!(query_limit(&json!({"limit": "x"}), 50).is_err());

        assert_eq!(json_limit(&json!({}), 50).ok(), Some(50));
        assert_eq!(json_limit(&json!({"limit": 7}), 50).ok(), Some(7));
        assert!(json_limit(&json!({"limit": "7"}), 50).is_err());
    }

    #[test]
    fn strict_json_body_extractors_reject_wrong_types() {
        assert_eq!(
            json_bool_opt(&json!({"disabled": true}), "disabled").ok(),
            Some(Some(true))
        );
        assert_eq!(json_bool_opt(&json!({}), "disabled").ok(), Some(None));
        assert!(json_bool_opt(&json!({"disabled": "true"}), "disabled").is_err());
        assert!(json_bool_opt(&json!({"disabled": 1}), "disabled").is_err());

        assert_eq!(
            query_bool_opt(&json!({"unreadOnly": "true"}), "unreadOnly").ok(),
            Some(Some(true))
        );

        assert_eq!(
            json_str_opt(&json!({"role": "tools.ozone.team.defs#roleAdmin"}), "role").ok(),
            Some(Some("tools.ozone.team.defs#roleAdmin".to_owned()))
        );
        assert!(json_str_opt(&json!({"role": 123}), "role").is_err());
        assert!(json_str_opt(&json!({"role": true}), "role").is_err());

        assert_eq!(
            json_str_list(&json!({"urls": ["a", "b"]}), "urls").ok(),
            Some(vec!["a".to_owned(), "b".to_owned()])
        );
        assert!(json_str_list(&json!({"urls": "a"}), "urls").is_err());
        assert!(json_str_list(&json!({"urls": ["a", 2]}), "urls").is_err());
    }

    #[test]
    fn sort_direction_parses_known_values_only() {
        assert_eq!(sort_desc(&json!({}), true).ok(), Some(true));
        assert_eq!(
            sort_desc(&json!({"sortDirection": "asc"}), true).ok(),
            Some(false)
        );
        assert!(sort_desc(&json!({"sortDirection": "up"}), true).is_err());
        assert!(sort_desc(&json!({"sortDirection": 1}), true).is_err());
    }

    #[test]
    fn list_params_accept_single_value() {
        assert_eq!(
            query_str_list(&json!({"urls": "a"}), "urls"),
            vec!["a".to_owned()]
        );
        assert_eq!(
            query_str_list(&json!({"urls": ["a", "b"]}), "urls").len(),
            2
        );
    }

    #[test]
    fn seen_at_is_normalized_and_clamped_to_now() -> Result<(), rsky_moderation_core::ModError> {
        let now = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .map_err(|e| rsky_moderation_core::ModError::Internal(e.to_string()))?
            .with_timezone(&chrono::Utc);
        assert_eq!(
            normalize_seen_at(Some("2030-01-01T00:00:00Z"), now)?,
            "2026-01-01T00:00:00.000Z"
        );
        assert_eq!(
            normalize_seen_at(Some("2025-06-01T12:00:00+02:00"), now)?,
            "2025-06-01T10:00:00.000Z"
        );
        assert_eq!(normalize_seen_at(None, now)?, "2026-01-01T00:00:00.000Z");
        assert!(normalize_seen_at(Some("yesterday"), now).is_err());
        Ok(())
    }

    #[test]
    fn template_actor_prefers_authenticated_caller_and_validates_admin_did() {
        let auth_did = "did:plc:authmod00000000000000001";
        let spoofed = json!({"createdBy": "did:plc:spoofed0000000000000001"});
        assert_eq!(
            template_actor(&spoofed, Some(auth_did), "createdBy").ok(),
            Some(auth_did.to_owned())
        );
        assert_eq!(
            template_actor(&json!({}), Some(auth_did), "updatedBy").ok(),
            Some(auth_did.to_owned())
        );
        assert_eq!(
            template_actor(&spoofed, None, "createdBy").ok(),
            Some("did:plc:spoofed0000000000000001".to_owned())
        );
        assert!(template_actor(&json!({}), None, "createdBy").is_err());
        assert!(template_actor(&json!({"createdBy": "not-a-did"}), None, "createdBy").is_err());
    }
}
