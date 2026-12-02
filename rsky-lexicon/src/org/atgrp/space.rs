//! Group space DTOs for `org.atgrp.*`, and the space-sync methods under the
//! names the newer space alpha gives them.

use serde_json::Value;

/// `org.atgrp.internal.listSpaceRecords#spaceRecord`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpaceRecord {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub cid: String,
    pub value: Value,
}

/// `org.atgrp.internal.listSpaceRecords` output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListSpaceRecordsOutput {
    pub records: Vec<SpaceRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// `org.atgrp.internal.exportSpaceMeta#spaceMetaRecord`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpaceMetaRecord {
    pub collection: String,
    pub rkey: String,
    pub value: Value,
}

/// `org.atgrp.internal.exportSpaceMeta#spaceMeta`
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceMeta {
    pub space: String,
    pub space_type: String,
    pub skey: String,
    pub policy: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managing_app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    #[serde(default)]
    pub records: Vec<SpaceMetaRecord>,
}

/// `org.atgrp.internal.importSpaceMeta` input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportSpaceMetaInput {
    pub group: String,
    pub meta: SpaceMeta,
}

/// `com.atproto.space.authorizeSpaceSync` input: authorize a syncer and
/// register where writes are announced, in one call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizeSpaceSyncInput {
    pub space: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

/// `com.atproto.space.authorizeSpaceSync` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeSpaceSyncOutput {
    pub space: String,
    pub authorized: bool,
    pub expires_at: String,
}

/// `com.atproto.space.notifyRepoUpdate` input (`notifyWrite` before).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyRepoUpdateInput {
    pub space: String,
    pub repo: String,
    pub rev: String,
}

/// `com.atproto.space.notifyCredentialsRevoked` input
/// (`notifyCredentialRevoked` before).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyCredentialsRevokedInput {
    pub space: String,
    #[serde(default)]
    pub credentials: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn space_meta_roundtrip() {
        let meta: SpaceMeta = serde_json::from_value(json!({
            "space": "at://did:plc:g/space/org.atgrp.forum/main",
            "spaceType": "org.atgrp.forum",
            "skey": "main",
            "policy": { "$type": "com.atproto.memberspace.policy" },
            "records": [{ "collection": "org.atgrp.post", "rkey": "a", "value": {} }],
        }))
        .unwrap();
        assert_eq!(meta.records.len(), 1);
        let v = serde_json::to_value(&meta).unwrap();
        assert_eq!(v["spaceType"], "org.atgrp.forum");
        assert!(v.get("managingApp").is_none());
        let input = ImportSpaceMetaInput {
            group: "did:plc:g".into(),
            meta,
        };
        assert_eq!(
            serde_json::from_value::<ImportSpaceMetaInput>(serde_json::to_value(&input).unwrap())
                .unwrap(),
            input
        );
    }

    #[test]
    fn sync_inputs_and_outputs() {
        let out = AuthorizeSpaceSyncOutput {
            space: "s".into(),
            authorized: true,
            expires_at: "2026-12-01T00:00:00.000Z".into(),
        };
        assert_eq!(
            serde_json::to_value(&out).unwrap()["expiresAt"],
            "2026-12-01T00:00:00.000Z"
        );
        let revoked: NotifyCredentialsRevokedInput =
            serde_json::from_value(json!({ "space": "s" })).unwrap();
        assert!(revoked.credentials.is_empty());
        let sync: AuthorizeSpaceSyncInput =
            serde_json::from_value(json!({ "space": "s", "endpoint": "https://x" })).unwrap();
        assert_eq!(sync.service, None);
        let note: NotifyRepoUpdateInput =
            serde_json::from_value(json!({ "space": "s", "repo": "r", "rev": "v" })).unwrap();
        assert_eq!(note.rev, "v");
        let list: ListSpaceRecordsOutput =
            serde_json::from_value(json!({ "records": [{ "uri": "u", "cid": "c", "value": {} }] }))
                .unwrap();
        assert!(list.cursor.is_none() && list.records[0].repo.is_none());
    }
}
