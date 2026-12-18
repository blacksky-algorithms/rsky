use crate::authz::Authorized;
use crate::host::OzoneHost;
use rsky_moderation_core::command::AuxCommand;
use rsky_moderation_core::ModError;
use serde_json::Value;

pub(crate) async fn do_aux_command(
    _host: &OzoneHost,
    authorized: Authorized<AuxCommand>,
) -> Result<Value, ModError> {
    let (_cmd, _grant) = authorized.into_parts();
    Err(ModError::NotImplemented("do_aux_command"))
}
