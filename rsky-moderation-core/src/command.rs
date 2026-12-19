use crate::auth::ActionKind;
use crate::subject::{Did, ModSubject};
use crate::views::ModTool;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub trait ModCommand: Sized + Send + 'static {
    type Output: Send + 'static;

    fn action_kind(&self) -> ActionKind;
    fn target_subjects(&self) -> &[ModSubject];
    fn touches_spaces(&self) -> bool;
    fn event_type(&self) -> Option<&str> {
        None
    }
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
    pub event: Value,
    pub subject: ModSubject,
    pub raw_subject: Value,
    pub created_by: Did,
    pub subject_blob_cids: Vec<String>,
    pub mod_tool: Option<ModTool>,
    pub external_id: Option<String>,
}

impl ModCommand for EmitEventCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::EmitEvent
    }

    fn target_subjects(&self) -> &[ModSubject] {
        std::slice::from_ref(&self.subject)
    }

    fn touches_spaces(&self) -> bool {
        self.subject.is_space()
    }

    fn event_type(&self) -> Option<&str> {
        self.event.get("$type").and_then(Value::as_str)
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
}
