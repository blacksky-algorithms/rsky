use crate::error::ModError;
use crate::plan::SpaceWritePlan;
use serde_json::Value;

pub fn apply_space_event(
    _current_status: Option<&Value>,
    _event: &Value,
    _now_iso: &str,
) -> Result<SpaceWritePlan, ModError> {
    Err(ModError::NotImplemented("space_sm::apply_space_event"))
}
