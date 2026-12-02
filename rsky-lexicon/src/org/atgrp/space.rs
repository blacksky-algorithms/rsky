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

/// One of the group's records in a space meta archive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpaceMetaRecord {
    pub collection: String,
    pub rkey: String,
    pub value: Value,
}

/// A space meta archive: a space's policy and the group's records in it.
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

/// The input that makes a space of a group from a space meta archive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportSpaceMetaInput {
    pub group: String,
    pub meta: SpaceMeta,
}

/// Where a syncer asks to be told of a space's changes, and the token it
/// is told with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncNotify {
    pub endpoint: String,
    pub token: String,
}

/// `com.atproto.space.authorizeSpaceSync` input: a credential bound to
/// `credentialKey` (a P-256 did:key), and optionally a registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeSpaceSyncInput {
    pub space: String,
    pub credential_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_attestation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<SyncNotify>,
}

/// `com.atproto.space.authorizeSpaceSync` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeSpaceSyncOutput {
    pub credential: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_rev: Option<String>,
}

/// `com.atproto.space.notifyRepoUpdate` input (`notifyWrite` before).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifyRepoUpdateInput {
    pub space: String,
    pub repo: String,
    pub repo_rev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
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
            credential: "a.b.c".into(),
            space_rev: None,
        };
        let v = serde_json::to_value(&out).unwrap();
        assert_eq!(v, json!({ "credential": "a.b.c" }));
        let revoked: NotifyCredentialsRevokedInput =
            serde_json::from_value(json!({ "space": "s" })).unwrap();
        assert!(revoked.credentials.is_empty());
        let sync: AuthorizeSpaceSyncInput = serde_json::from_value(json!({
            "space": "s",
            "credentialKey": "did:key:zDn",
            "notify": { "endpoint": "https://x", "token": "t" },
        }))
        .unwrap();
        assert_eq!(sync.notify.unwrap().token, "t");
        assert!(sync.delegation_token.is_none());
        let note: NotifyRepoUpdateInput =
            serde_json::from_value(json!({ "space": "s", "repo": "r", "repoRev": "v" })).unwrap();
        assert_eq!(note.repo_rev, "v");
        let list: ListSpaceRecordsOutput =
            serde_json::from_value(json!({ "records": [{ "uri": "u", "cid": "c", "value": {} }] }))
                .unwrap();
        assert!(list.cursor.is_none() && list.records[0].repo.is_none());
    }
}
