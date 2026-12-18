use crate::auth::ActionKind;
use crate::subject::{Did, ModSubject};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub trait ModCommand: Sized + Send + 'static {
    type Output: Send + 'static;

    fn action_kind(&self) -> ActionKind;
    fn target_subject(&self) -> Option<&ModSubject>;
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

impl ModCommand for CreateReportCmd {
    type Output = CreateReportOutput;

    fn action_kind(&self) -> ActionKind {
        ActionKind::CreateReport
    }

    fn target_subject(&self) -> Option<&ModSubject> {
        Some(&self.subject)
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
}

impl ModCommand for EmitEventCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::EmitEvent
    }

    fn target_subject(&self) -> Option<&ModSubject> {
        Some(&self.subject)
    }

    fn touches_spaces(&self) -> bool {
        self.subject.is_space()
    }
}

#[derive(Debug, Clone, Default)]
pub struct QueryStatusesCmd {
    pub params: Value,
    pub include_spaces: bool,
}

impl ModCommand for QueryStatusesCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::QueryStatuses
    }

    fn target_subject(&self) -> Option<&ModSubject> {
        None
    }

    fn touches_spaces(&self) -> bool {
        self.include_spaces
    }
}

#[derive(Debug, Clone, Default)]
pub struct QueryEventsCmd {
    pub params: Value,
    pub include_spaces: bool,
}

impl ModCommand for QueryEventsCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::QueryEvents
    }

    fn target_subject(&self) -> Option<&ModSubject> {
        None
    }

    fn touches_spaces(&self) -> bool {
        self.include_spaces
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

    fn target_subject(&self) -> Option<&ModSubject> {
        None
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

    fn target_subject(&self) -> Option<&ModSubject> {
        None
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

    fn target_subject(&self) -> Option<&ModSubject> {
        Some(&self.subject)
    }

    fn touches_spaces(&self) -> bool {
        self.subject.is_space()
    }
}

#[derive(Debug, Clone)]
pub struct GetConfigCmd;

impl ModCommand for GetConfigCmd {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        ActionKind::GetConfig
    }

    fn target_subject(&self) -> Option<&ModSubject> {
        None
    }

    fn touches_spaces(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone)]
pub struct AuxCommand {
    pub action: ActionKind,
    pub payload: Value,
}

impl ModCommand for AuxCommand {
    type Output = Value;

    fn action_kind(&self) -> ActionKind {
        self.action
    }

    fn target_subject(&self) -> Option<&ModSubject> {
        None
    }

    fn touches_spaces(&self) -> bool {
        false
    }
}
