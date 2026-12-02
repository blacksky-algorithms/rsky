//! Group lifecycle DTOs for `org.atgrp.*`: creation, identity, activation,
//! recovery keys, live migration, and account import.

use serde_json::Value;

/// `org.atgrp.internal.defs#accountRef`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRef {
    pub did: String,
}

/// `org.atgrp.internal.createGroup` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateGroupInput {
    pub handle: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_public_read: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stewards: Vec<AccountRef>,
}

/// `org.atgrp.internal.createGroup` and `completeImport` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGroupOutput {
    pub did: String,
    pub meta: String,
    pub members: String,
}

/// The `{group}` input of activate, deactivate, delete, and domain methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInput {
    pub group: String,
}

/// `org.atgrp.internal.deleteGroup` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteGroupOutput {
    #[serde(default)]
    pub tombstoned: bool,
}

/// `org.atgrp.internal.putGroupDomain` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutGroupDomainOutput {
    pub domain: String,
}

/// `org.atgrp.internal.checkAddress` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckAddressOutput {
    pub address: String,
    pub available: bool,
}

/// `org.atgrp.internal.checkGroupHandle` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckGroupHandleOutput {
    pub handle: String,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
}

/// `org.atgrp.internal.updateGroupHandle` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateGroupHandleInput {
    pub group: String,
    pub handle: String,
}

/// `org.atgrp.internal.addRecoveryKey` and `removeRecoveryKey` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyInput {
    pub group: String,
    pub key: String,
}

/// `org.atgrp.internal.listRecoveryKeys#key`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryKeyView {
    pub key: String,
    pub holder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
}

/// `org.atgrp.internal.listRecoveryKeys` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListRecoveryKeysOutput {
    pub keys: Vec<RecoveryKeyView>,
    pub host_holds: bool,
    pub max: i64,
}

/// `org.atgrp.internal.getStats#held`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostHeld {
    pub groups: i64,
    pub deactivated: i64,
    pub spaces: i64,
    pub blob_bytes: i64,
}

/// `org.atgrp.internal.migratePrepare` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigratePrepareInput {
    pub group: String,
    pub dest_did: String,
}

/// `org.atgrp.internal.migratePrepare` output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigratePrepareOutput {
    pub service_jwt: String,
    pub snapshot: Value,
    pub export_token: String,
}

/// `org.atgrp.internal.migrateReceive` input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrateReceiveInput {
    pub did: String,
    pub service_jwt: String,
    pub snapshot: Value,
    pub export_token: String,
}

/// `org.atgrp.internal.migrateReceive` output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrateReceiveOutput {
    pub recommended_creds: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blobs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spaces: Option<i64>,
}

/// `org.atgrp.internal.migrateActivate` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrateActivateOutput {
    pub spaces: i64,
}

/// `org.atgrp.internal.migrateComplete` input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrateCompleteInput {
    pub group: String,
    pub recommended_creds: Value,
}

/// `org.atgrp.internal.migrateComplete` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrateCompleteOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_to: Option<String>,
}

/// `org.atgrp.internal.importAccount` and `startAccountMove` output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportAccountOutput {
    pub did: String,
    pub handle: String,
    pub address: String,
    pub display_name: String,
    pub records: i64,
    pub blobs: i64,
    pub recommended_creds: Value,
}

/// `org.atgrp.internal.completeImport` input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompleteImportInput {
    pub did: String,
    pub operation: Value,
}

/// `org.atgrp.internal.completeImport` and `finishAccountMove` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedGroupOutput {
    pub did: String,
    pub handle: String,
    pub address: String,
    pub meta: String,
    pub members: String,
}

/// `org.atgrp.internal.getAccountMove` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetAccountMoveOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pds: Option<String>,
    #[serde(default)]
    pub started: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn create_group_input_uses_lexicon_names() {
        let input: CreateGroupInput = serde_json::from_value(json!({
            "handle": "riders.groups.test",
            "displayName": "Riders",
            "metaPublicRead": false,
            "stewards": [{ "did": "did:plc:a" }],
        }))
        .unwrap();
        assert_eq!(input.meta_public_read, Some(false));
        assert_eq!(input.stewards[0].did, "did:plc:a");
        let out = serde_json::to_value(&input).unwrap();
        assert!(out.get("description").is_none());
        assert_eq!(out["displayName"], "Riders");
    }

    #[test]
    fn outputs_roundtrip() {
        let keys = ListRecoveryKeysOutput {
            keys: vec![RecoveryKeyView {
                key: "did:key:z".into(),
                holder: "host".into(),
                added_by: None,
                added_at: None,
            }],
            host_holds: true,
            max: 4,
        };
        let v = serde_json::to_value(&keys).unwrap();
        assert_eq!(v["hostHolds"], true);
        assert_eq!(
            serde_json::from_value::<ListRecoveryKeysOutput>(v).unwrap(),
            keys
        );
        let prepared: MigratePrepareOutput = serde_json::from_value(json!({
            "serviceJwt": "a.b.c", "snapshot": { "handle": "h" }, "exportToken": "t"
        }))
        .unwrap();
        assert_eq!(prepared.export_token, "t");
        let moved: GetAccountMoveOutput = serde_json::from_value(json!({})).unwrap();
        assert!(!moved.started);
        let held: HostHeld = serde_json::from_value(
            json!({ "groups": 1, "deactivated": 0, "spaces": 2, "blobBytes": 3 }),
        )
        .unwrap();
        assert_eq!(held.blob_bytes, 3);
    }
}
