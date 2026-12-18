use crate::authz::Authorized;
use crate::host::OzoneHost;
use rsky_moderation_core::command::{CreateReportCmd, CreateReportOutput, EmitEventCmd};
use rsky_moderation_core::ModError;
use serde_json::Value;

pub(crate) async fn do_space_create_report(
    _host: &OzoneHost,
    authorized: Authorized<CreateReportCmd>,
) -> Result<CreateReportOutput, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_space_create_report"))
}

pub(crate) async fn do_space_emit_event(
    _host: &OzoneHost,
    authorized: Authorized<EmitEventCmd>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_space_emit_event"))
}
