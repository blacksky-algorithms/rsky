use crate::auth::ActionKind;
use crate::error::ModError;
use crate::ozone_sm::OzoneEventType;
use crate::subject::{Did, ModSubject};
use crate::views::ModTool;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub trait ModCommand: Sized + Send + 'static {
    type Output: Send + 'static;

    fn action_kind(&self) -> ActionKind;
    fn target_subjects(&self) -> &[ModSubject];
    fn touches_spaces(&self) -> bool;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateReportOutput {
    pub id: i64,
    pub reason_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub subject: Value,
    pub reported_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct CreateReportCmd {
    pub reason_type: String,
    pub reason: Option<String>,
    pub subject: ModSubject,
    pub raw_subject: Value,
}

impl CreateReportCmd {
    pub fn new(
        reason_type: String,
        reason: Option<String>,
        subject: ModSubject,
        raw_subject: Value,
    ) -> Result<Self, ModError> {
        subject.validate_write_subject()?;
        Ok(Self {
            reason_type,
            reason,
            subject,
            raw_subject,
        })
    }

    /// Enforces appeal ownership: only the subject's owner DID may submit an appeal report.
    pub fn validate_appeal_caller(&self, reporter_did: &str) -> Result<(), ModError> {
        if crate::ozone_sm::is_appeal_report(Some(&self.reason_type))
            && self.subject.owner_did() != reporter_did
        {
            return Err(ModError::Forbidden(
                "You cannot appeal this report".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn validate_reporter_status(
        &self,
        reporter_appealed: bool,
        reporter_takendown: bool,
    ) -> Result<(), ModError> {
        if crate::ozone_sm::is_appeal_report(Some(&self.reason_type)) {
            if reporter_appealed {
                return Err(ModError::ForbiddenCoded {
                    code: "AlreadyAppealed",
                    msg: "Awaiting decision on previous appeal".to_owned(),
                });
            }
        } else if reporter_takendown {
            return Err(ModError::ForbiddenCoded {
                code: "AccountTakedown",
                msg: "Report not accepted from takendown account".to_owned(),
            });
        }
        Ok(())
    }
}

impl ModCommand for CreateReportCmd {
    type Output = CreateReportOutput;

    fn action_kind(&self) -> ActionKind {
        ActionKind::CreateReport
    }

    fn target_subjects(&self) -> &[ModSubject] {
        std::slice::from_ref(&self.subject)
    }

    fn touches_spaces(&self) -> bool {
        self.subject.is_space()
    }
}

#[derive(Debug, Clone)]
pub struct EmitEventCmd {
    event_type: OzoneEventType,
    pub event: Value,
    pub subject: ModSubject,
    pub raw_subject: Value,
    pub created_by: Did,
    pub subject_blob_cids: Vec<String>,
    pub mod_tool: Option<ModTool>,
    pub external_id: Option<String>,
}

impl EmitEventCmd {
    fn parse_event_type(event: &Value) -> Result<OzoneEventType, ModError> {
        let raw = event
            .get("$type")
            .and_then(Value::as_str)
            .ok_or_else(|| ModError::InvalidRequest("unsupported event $type".to_owned()))?;
        OzoneEventType::parse(raw)
    }

    pub fn new(
        event: Value,
        subject: ModSubject,
        raw_subject: Value,
        created_by: Did,
        subject_blob_cids: Vec<String>,
        mod_tool: Option<ModTool>,
        external_id: Option<String>,
    ) -> Result<Self, ModError> {
        let event_type = Self::parse_event_type(&event)?;
        subject.validate_write_subject()?;
        if matches!(subject, ModSubject::Account(_)) && !subject_blob_cids.is_empty() {
            return Err(ModError::InvalidRequest(
                "Blobs do not apply to repo subjects".to_owned(),
            ));
        }
        Ok(Self {
            event_type,
            event,
            subject,
            raw_subject,
            created_by,
            subject_blob_cids,
            mod_tool,
            external_id,
        })
    }

    /// Constructs an internal system-emitted event command (such as automated expiry reversal)
    /// that may target legacy public record status rows whose `recordCid` column is NULL.
    pub fn new_system_reversal(
        event: Value,
        subject: ModSubject,
        raw_subject: Value,
        created_by: Did,
        subject_blob_cids: Vec<String>,
    ) -> Result<Self, ModError> {
        let event_type = Self::parse_event_type(&event)?;
        Ok(Self {
            event_type,
            event,
            subject,
            raw_subject,
            created_by,
            subject_blob_cids,
            mod_tool: None,
            external_id: None,
        })
    }

    pub const fn event_type(&self) -> OzoneEventType {
        self.event_type
    }
}

impl ModCommand for EmitEventCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::EmitEvent(self.event_type)
    }

    fn target_subjects(&self) -> &[ModSubject] {
        std::slice::from_ref(&self.subject)
    }

    fn touches_spaces(&self) -> bool {
        self.subject.is_space()
    }
}

#[derive(Debug, Clone, Default)]
pub struct QueryStatusesCmd {
    pub params: Value,
}

impl ModCommand for QueryStatusesCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::QueryStatuses
    }

    fn target_subjects(&self) -> &[ModSubject] {
        &[]
    }

    fn touches_spaces(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Default)]
pub struct QueryEventsCmd {
    pub params: Value,
}

impl ModCommand for QueryEventsCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::QueryEvents
    }

    fn target_subjects(&self) -> &[ModSubject] {
        &[]
    }

    fn touches_spaces(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct GetEventCmd {
    pub id: i64,
}

impl ModCommand for GetEventCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::GetEvent
    }

    fn target_subjects(&self) -> &[ModSubject] {
        &[]
    }

    fn touches_spaces(&self) -> bool {
        self.id < 0
    }
}

#[derive(Debug, Clone)]
pub struct GetRepoCmd {
    pub did: Did,
}

impl ModCommand for GetRepoCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::GetRepo
    }

    fn target_subjects(&self) -> &[ModSubject] {
        &[]
    }

    fn touches_spaces(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct GetReposCmd {
    pub dids: Vec<Did>,
}

impl ModCommand for GetReposCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::GetRepo
    }

    fn target_subjects(&self) -> &[ModSubject] {
        &[]
    }

    fn touches_spaces(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct GetRecordCmd {
    pub subject: ModSubject,
}

impl ModCommand for GetRecordCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::GetRecord
    }

    fn target_subjects(&self) -> &[ModSubject] {
        std::slice::from_ref(&self.subject)
    }

    fn touches_spaces(&self) -> bool {
        self.subject.is_space()
    }
}

#[derive(Debug, Clone)]
pub struct GetRecordsCmd {
    pub subjects: Vec<ModSubject>,
}

impl ModCommand for GetRecordsCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::GetRecord
    }

    fn target_subjects(&self) -> &[ModSubject] {
        &self.subjects
    }

    fn touches_spaces(&self) -> bool {
        self.subjects.iter().any(ModSubject::is_space)
    }
}

#[derive(Debug, Clone)]
pub struct GetConfigCmd;

impl ModCommand for GetConfigCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::GetConfig
    }

    fn target_subjects(&self) -> &[ModSubject] {
        &[]
    }

    fn touches_spaces(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuxOp {
    SearchRepos,
    TeamList,
    TeamAdd,
    TeamUpdate,
    TeamDelete,
    AppViewGetProfiles,
    AppViewGetAuthorFeed,
    SafelinkQueryEvents,
    SafelinkQueryRules,
    SafelinkAddRule,
    SafelinkUpdateRule,
    SafelinkRemoveRule,
    InboxListNotifications,
    InboxGetUnreadCount,
    InboxMarkNotificationsSeen,
    CommunicationListTemplates,
    CommunicationCreateTemplate,
    CommunicationUpdateTemplate,
    CommunicationDeleteTemplate,
    VerificationList,
    VerificationGrant,
    VerificationRevoke,
    SettingListOptions,
    SetQuerySets,
}

impl AuxOp {
    pub const ALL: &'static [Self] = &[
        Self::SearchRepos,
        Self::TeamList,
        Self::TeamAdd,
        Self::TeamUpdate,
        Self::TeamDelete,
        Self::AppViewGetProfiles,
        Self::AppViewGetAuthorFeed,
        Self::SafelinkQueryEvents,
        Self::SafelinkQueryRules,
        Self::SafelinkAddRule,
        Self::SafelinkUpdateRule,
        Self::SafelinkRemoveRule,
        Self::InboxListNotifications,
        Self::InboxGetUnreadCount,
        Self::InboxMarkNotificationsSeen,
        Self::CommunicationListTemplates,
        Self::CommunicationCreateTemplate,
        Self::CommunicationUpdateTemplate,
        Self::CommunicationDeleteTemplate,
        Self::VerificationList,
        Self::VerificationGrant,
        Self::VerificationRevoke,
        Self::SettingListOptions,
        Self::SetQuerySets,
    ];

    pub const fn action_kind(self) -> ActionKind {
        match self {
            Self::SearchRepos => ActionKind::SearchRepos,
            Self::TeamList => ActionKind::TeamRead,
            Self::TeamAdd | Self::TeamUpdate | Self::TeamDelete => ActionKind::TeamWrite,
            Self::AppViewGetProfiles | Self::AppViewGetAuthorFeed => ActionKind::AppViewProxy,
            Self::SafelinkQueryEvents | Self::SafelinkQueryRules => ActionKind::SafelinkRead,
            Self::SafelinkAddRule | Self::SafelinkUpdateRule | Self::SafelinkRemoveRule => {
                ActionKind::SafelinkWrite
            }
            Self::InboxListNotifications | Self::InboxGetUnreadCount => ActionKind::InboxRead,
            Self::InboxMarkNotificationsSeen => ActionKind::InboxWrite,
            Self::CommunicationListTemplates => ActionKind::CommunicationRead,
            Self::CommunicationCreateTemplate
            | Self::CommunicationUpdateTemplate
            | Self::CommunicationDeleteTemplate => ActionKind::CommunicationWrite,
            Self::VerificationList => ActionKind::VerificationRead,
            Self::VerificationGrant | Self::VerificationRevoke => ActionKind::VerificationWrite,
            Self::SettingListOptions => ActionKind::SettingRead,
            Self::SetQuerySets => ActionKind::SetRead,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuxCommand {
    pub op: AuxOp,
    pub payload: Value,
}

impl AuxCommand {
    pub fn new(op: AuxOp, payload: Value) -> Self {
        Self { op, payload }
    }

    pub fn op(&self) -> AuxOp {
        self.op
    }

    pub fn payload(&self) -> &Value {
        &self.payload
    }
}

impl ModCommand for AuxCommand {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        self.op.action_kind()
    }

    fn target_subjects(&self) -> &[ModSubject] {
        &[]
    }

    fn touches_spaces(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aux_op_always_derives_matching_action_kind() {
        for &op in AuxOp::ALL {
            let cmd = AuxCommand::new(op, Value::Null);
            assert_eq!(cmd.action_kind(), op.action_kind());
            assert!(!cmd.touches_spaces());
            assert!(cmd.target_subjects().is_empty());
        }
    }

    #[test]
    fn validate_appeal_caller_enforces_subject_owner_across_all_variants() {
        use crate::subject::{Nsid, RecordKey, SpaceRef};
        let owner = "did:plc:subjectowner000000000001";
        let other = "did:plc:othercaller0000000000002";
        let cid = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned();
        let space = SpaceRef {
            space_did: owner.to_owned(),
            space_type: "com.example.forum".to_owned(),
            skey: "self".to_owned(),
        };
        let subjects = [
            ModSubject::Account(Did::parse(owner).unwrap_or_else(|_| unreachable!())),
            ModSubject::parse_record_uri(
                &format!("at://{owner}/app.bsky.feed.post/3k2yihcrp6f2c"),
                Some(cid.clone()),
            )
            .unwrap_or_else(|_| unreachable!()),
            ModSubject::ChatMessage {
                did: Did::parse(owner).unwrap_or_else(|_| unreachable!()),
                convo_id: "c1".to_owned(),
                message_id: "m1".to_owned(),
            },
            ModSubject::SpaceRecord {
                space: SpaceRef {
                    space_did: "did:plc:spacehost000000000000009".to_owned(),
                    space_type: "com.example.forum".to_owned(),
                    skey: "self".to_owned(),
                },
                author: Did::parse(owner).unwrap_or_else(|_| unreachable!()),
                collection: Nsid::parse("app.bsky.feed.post").unwrap_or_else(|_| unreachable!()),
                rkey: RecordKey::parse("3k2yihcrp6f2c").unwrap_or_else(|_| unreachable!()),
                cid: Some(cid),
            },
            ModSubject::SpaceMember {
                space: SpaceRef {
                    space_did: "did:plc:spacehost000000000000009".to_owned(),
                    space_type: "com.example.forum".to_owned(),
                    skey: "self".to_owned(),
                },
                member: Did::parse(owner).unwrap_or_else(|_| unreachable!()),
            },
            ModSubject::Space(space),
        ];

        for subj in subjects {
            assert_eq!(subj.owner_did(), owner);
            for appeal_reason in [
                "com.atproto.moderation.defs#reasonAppeal",
                "tools.ozone.report.defs#reasonAppeal",
            ] {
                let cmd = CreateReportCmd::new(
                    appeal_reason.to_owned(),
                    None,
                    subj.clone(),
                    serde_json::json!({}),
                )
                .unwrap_or_else(|_| unreachable!());
                assert!(cmd.validate_appeal_caller(owner).is_ok());
                let err = cmd.validate_appeal_caller(other);
                assert!(
                    matches!(err, Err(ModError::Forbidden(ref msg)) if msg == "You cannot appeal this report"),
                    "expected Forbidden for {appeal_reason} on {subj:?}, got {err:?}"
                );
            }
            let spam = CreateReportCmd::new(
                "com.atproto.moderation.defs#reasonSpam".to_owned(),
                None,
                subj,
                serde_json::json!({}),
            )
            .unwrap_or_else(|_| unreachable!());
            assert!(spam.validate_appeal_caller(other).is_ok());
        }
    }

    #[test]
    fn emit_event_rejects_non_empty_subject_blob_cids_on_repo_ref() {
        let actor =
            Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").unwrap_or_else(|_| unreachable!());
        let repo_subject = ModSubject::Account(actor.clone());
        let err = EmitEventCmd::new(
            serde_json::json!({"$type": "tools.ozone.moderation.defs#modEventTakedown"}),
            repo_subject.clone(),
            serde_json::json!({"$type": "com.atproto.admin.defs#repoRef", "did": actor.as_str()}),
            actor.clone(),
            vec!["bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned()],
            None,
            None,
        )
        .expect_err("repoRef with subjectBlobCids must fail");
        assert_eq!(
            err,
            ModError::InvalidRequest("Blobs do not apply to repo subjects".to_owned())
        );

        assert!(EmitEventCmd::new(
            serde_json::json!({"$type": "tools.ozone.moderation.defs#modEventTakedown"}),
            repo_subject,
            serde_json::json!({"$type": "com.atproto.admin.defs#repoRef", "did": actor.as_str()}),
            actor,
            Vec::new(),
            None,
            None,
        )
        .is_ok());
    }

    #[test]
    fn validate_reporter_status_covers_appeal_and_non_appeal_matrix() {
        let actor =
            Did::parse("did:plc:ewvi7nxzyoun6zhxrhs64oiz").unwrap_or_else(|_| unreachable!());
        let subject = ModSubject::Account(actor.clone());
        let raw =
            serde_json::json!({"$type": "com.atproto.admin.defs#repoRef", "did": actor.as_str()});

        for appeal_reason in [
            "com.atproto.moderation.defs#reasonAppeal",
            "tools.ozone.report.defs#reasonAppeal",
        ] {
            let cmd =
                CreateReportCmd::new(appeal_reason.to_owned(), None, subject.clone(), raw.clone())
                    .unwrap_or_else(|_| unreachable!());
            assert!(cmd.validate_reporter_status(false, false).is_ok());
            assert!(cmd.validate_reporter_status(false, true).is_ok());
            for takendown in [false, true] {
                let err = cmd.validate_reporter_status(true, takendown);
                assert_eq!(
                    err,
                    Err(ModError::ForbiddenCoded {
                        code: "AlreadyAppealed",
                        msg: "Awaiting decision on previous appeal".to_owned(),
                    })
                );
            }
        }

        let spam = CreateReportCmd::new(
            "com.atproto.moderation.defs#reasonSpam".to_owned(),
            None,
            subject,
            raw,
        )
        .unwrap_or_else(|_| unreachable!());
        assert!(spam.validate_reporter_status(false, false).is_ok());
        assert!(spam.validate_reporter_status(true, false).is_ok());
        for appealed in [false, true] {
            let err = spam.validate_reporter_status(appealed, true);
            assert_eq!(
                err,
                Err(ModError::ForbiddenCoded {
                    code: "AccountTakedown",
                    msg: "Report not accepted from takendown account".to_owned(),
                })
            );
        }
    }
}
