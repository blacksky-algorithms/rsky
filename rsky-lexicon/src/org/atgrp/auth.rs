//! Group token and authorization DTOs for `org.atgrp.*`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A person: their DID, and the handle their DID document names.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorView {
    pub did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_create_group: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRef {
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleRef {
    pub role: String,
}

/// A collection by its NSID, or `*` for any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionRef {
    pub collection: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRef {
    pub did: String,
}

/// `org.atgrp.internal.getGroupAuth` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetGroupAuthInput {
    pub group: String,
    pub space: String,
}

/// `org.atgrp.internal.getGroupAuth` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetGroupAuthOutput {
    pub did: String,
    pub access_jwt: String,
    pub pds: String,
    pub collections: Vec<CollectionRef>,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_collections: Option<Vec<CollectionRef>>,
}

/// `org.atgrp.internal.provisionGroup` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisionGroupInput {
    pub handle: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_public_read: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stewards: Option<Vec<AccountRef>>,
    pub scope: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_assertion_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_assertion: Option<String>,
}

/// `org.atgrp.internal.provisionGroup` output; `session` is an OAuth token
/// response as `/oauth/token` returns it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvisionGroupOutput {
    pub did: String,
    pub meta: String,
    pub members: String,
    pub session: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupParams {
    pub group: String,
}

/// A grant that acts as a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupSessionView {
    pub token_id: String,
    pub client_id: String,
    pub member: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub granted_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// A record a grant wrote, in parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteView {
    pub operation: String,
    pub collection: String,
    pub rkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
}

/// Something a grant did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityView {
    pub member: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<WriteView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<ActorView>,
    pub at: String,
}

/// `org.atgrp.internal.listGroupTokens` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListGroupTokensOutput {
    pub sessions: Vec<GroupSessionView>,
    pub activity: Vec<ActivityView>,
}

/// `org.atgrp.internal.revokeGroupToken` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeGroupTokenInput {
    pub group: String,
    pub token_id: String,
}

/// `org.atgrp.internal.createAppPassword` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAppPasswordInput {
    pub group: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged: Option<bool>,
}

/// `org.atgrp.internal.createAppPassword` output; the password is shown
/// this once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAppPasswordOutput {
    pub name: String,
    pub password: String,
    pub privileged: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppPasswordView {
    pub name: String,
    pub member: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorView>,
    pub privileged: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
}

/// `org.atgrp.internal.listAppPasswords` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListAppPasswordsOutput {
    pub passwords: Vec<AppPasswordView>,
}

/// `org.atgrp.internal.revokeAppPassword` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeAppPasswordInput {
    pub group: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestUriParams {
    pub request_uri: String,
}

/// The app asking for authorization.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationClient {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
}

/// A group the caller may sign the app in as, with what it would get.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizationGroup {
    pub did: String,
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    pub roles: Vec<RoleRef>,
    pub granted: Vec<ScopeRef>,
    pub withheld: Vec<ScopeRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationLabel {
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub text: String,
}

/// `org.atgrp.internal.getAuthorization` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetAuthorizationOutput {
    pub client: AuthorizationClient,
    pub requested: Vec<ScopeRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<Vec<AuthorizationLabel>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_hint: Option<String>,
    pub groups: Vec<AuthorizationGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<bool>,
}

/// `org.atgrp.internal.approveAuthorization` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveAuthorizationInput {
    pub request_uri: String,
    pub group: String,
}

/// `org.atgrp.internal.declineAuthorization` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclineAuthorizationInput {
    pub request_uri: String,
}

/// Where to send the browser next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedirectOutput {
    pub redirect_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedAppView {
    pub client_id: String,
    pub name: String,
    pub connected_at: String,
    pub used_at: String,
}

/// `org.atgrp.internal.listConnectedApps` output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListConnectedAppsOutput {
    pub apps: Vec<ConnectedAppView>,
}

/// `org.atgrp.internal.revokeConnectedApp` input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeConnectedAppInput {
    pub group: String,
    pub client_id: String,
}

/// `org.atgrp.internal.getViewer` output.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetViewerOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<Vec<ActorView>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_up_at: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wire_names_are_camel_case() {
        let output = GetGroupAuthOutput {
            did: "did:plc:g".into(),
            access_jwt: "jwt".into(),
            pds: "https://groups.test".into(),
            collections: vec![CollectionRef {
                collection: "*".into(),
            }],
            expires_at: "2026-12-01T00:00:00.000Z".into(),
            scope: Some("atproto".into()),
            repo_collections: None,
        };
        assert_eq!(
            serde_json::to_value(&output).unwrap(),
            json!({
                "did": "did:plc:g",
                "accessJwt": "jwt",
                "pds": "https://groups.test",
                "collections": [{"collection": "*"}],
                "expiresAt": "2026-12-01T00:00:00.000Z",
                "scope": "atproto",
            })
        );
        let input: ProvisionGroupInput = serde_json::from_value(json!({
            "handle": "g.groups.test",
            "displayName": "G",
            "scope": "atproto",
            "clientId": "https://app.test/client-metadata.json",
            "clientAssertionType": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        }))
        .unwrap();
        assert_eq!(input.display_name, "G");
        assert_eq!(input.client_assertion, None);
        let revoke: RevokeGroupTokenInput =
            serde_json::from_value(json!({"group": "did:plc:g", "tokenId": "tok-1"})).unwrap();
        assert_eq!(revoke.token_id, "tok-1");
        assert_eq!(
            serde_json::to_value(GetViewerOutput::default()).unwrap(),
            json!({})
        );
        let params: RequestUriParams =
            serde_json::from_value(json!({"requestUri": "urn:x"})).unwrap();
        assert_eq!(params.request_uri, "urn:x");
    }
}
