use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicLabelOp {
    pub uri: String,
    pub cid: String,
    pub val: String,
    pub neg: bool,
    pub cts: String,
    pub exp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxItem {
    pub tenant_did: String,
    pub space_uri: String,
    pub subject_key: String,
    pub val: String,
    pub rkey: String,
    pub op: String,
    pub payload_json: Value,
}

#[derive(Debug, Clone, Default)]
pub struct WritePlan {
    pub event: Option<Value>,
    pub next_status: Option<Value>,
    pub public_labels: Vec<PublicLabelOp>,
    pub push_events: Vec<Value>,
}

#[derive(Debug, Clone, Default)]
pub struct SpaceWritePlan {
    pub event: Option<Value>,
    pub next_status: Option<Value>,
    pub report: Option<Value>,
    pub outbox_items: Vec<OutboxItem>,
    pub ban_op: Option<Value>,
}
