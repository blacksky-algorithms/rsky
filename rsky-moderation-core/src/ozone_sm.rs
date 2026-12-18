use crate::error::ModError;
use crate::plan::WritePlan;
use serde_json::Value;

pub fn apply_public_event(
    _current_status: Option<&Value>,
    _event: &Value,
    _now_iso: &str,
) -> Result<WritePlan, ModError> {
    Err(ModError::NotImplemented("ozone_sm::apply_public_event"))
}
