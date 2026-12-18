use crate::authz::{Authorized, ReadScope};
use crate::host::OzoneHost;
use rsky_moderation_core::command::{
    CreateReportCmd, CreateReportOutput, EmitEventCmd, GetConfigCmd, GetEventCmd, GetRecordCmd,
    GetRecordsCmd, GetRepoCmd, GetReposCmd, QueryEventsCmd, QueryStatusesCmd,
};
use rsky_moderation_core::ModError;
use serde_json::Value;

pub(crate) async fn do_create_report(
    _host: &OzoneHost,
    authorized: Authorized<CreateReportCmd>,
) -> Result<CreateReportOutput, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_create_report"))
}

pub(crate) async fn do_emit_event(
    _host: &OzoneHost,
    authorized: Authorized<EmitEventCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_emit_event"))
}

pub(crate) async fn do_query_statuses(
    _host: &OzoneHost,
    _scope: ReadScope,
    _cmd: QueryStatusesCmd,
) -> Result<Value, ModError> {
    Err(ModError::NotImplemented("do_query_statuses"))
}

pub(crate) async fn do_query_events(
    _host: &OzoneHost,
    _scope: ReadScope,
    _cmd: QueryEventsCmd,
) -> Result<Value, ModError> {
    Err(ModError::NotImplemented("do_query_events"))
}

pub(crate) async fn do_get_event(
    _host: &OzoneHost,
    authorized: Authorized<GetEventCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_get_event"))
}

pub(crate) async fn do_get_repo(
    _host: &OzoneHost,
    authorized: Authorized<GetRepoCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_get_repo"))
}

pub(crate) async fn do_get_repos(
    _host: &OzoneHost,
    authorized: Authorized<GetReposCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_get_repos"))
}

pub(crate) async fn do_get_record(
    _host: &OzoneHost,
    authorized: Authorized<GetRecordCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_get_record"))
}

pub(crate) async fn do_get_records(
    _host: &OzoneHost,
    authorized: Authorized<GetRecordsCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_get_records"))
}

pub(crate) async fn do_get_config(
    host: &OzoneHost,
    authorized: Authorized<GetConfigCmd>,
) -> Result<Value, ModError> {
    let _ = host.storage();
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_get_config"))
}
