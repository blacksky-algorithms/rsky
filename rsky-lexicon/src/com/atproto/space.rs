use chrono::{DateTime, Utc};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCommit {
    pub ver: i64,
    #[serde(with = "crate::atproto_bytes")]
    pub hash: Vec<u8>,
    #[serde(with = "crate::atproto_bytes")]
    pub ikm: Vec<u8>,
    #[serde(with = "crate::atproto_bytes")]
    pub sig: Vec<u8>,
    #[serde(with = "crate::atproto_bytes")]
    pub mac: Vec<u8>,
    pub rev: String,
}

/// A null `cid` means a delete; a null `prev` means a create. Both are
/// written, null or not, as the lexicon's `opEntry` requires them; a host
/// that leaves them out still reads. Operations applied atomically share a
/// `rev`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoOp {
    pub rev: String,
    pub collection: String,
    pub rkey: String,
    #[serde(default)]
    pub cid: Option<String>,
    #[serde(default)]
    pub prev: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRef {
    pub did: String,
    pub rev: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitMeta {
    pub rev: String,
    pub hash: String,
}

/// A space commit as the 2026-10-22 spaces alpha defines it: unsigned, and
/// vouched for per request by the `Atproto-Space-Mac` response header rather
/// than by a signature. [`SignedCommit`] is the earlier shape, which rsky's
/// daemon and standalone space host still speak.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCommit {
    pub ver: i64,
    pub repo: String,
    pub space: String,
    pub rev: String,
    /// `sha256` of the LtHash state.
    #[serde(with = "crate::atproto_bytes")]
    pub data: Vec<u8>,
}

/// `getLatestCommit`'s output with a [`SpaceCommit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatestSpaceCommitOutput {
    pub commit: SpaceCommit,
}

/// `listRepoOps`'s output with a [`SpaceCommit`], which every page carries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpaceRepoOpsOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub ops: Vec<RepoOp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<SpaceCommit>,
}

/// One repo in a space's sequenced writer set, as `listRepos` reports it.
/// [`RepoRef`] is the earlier, unsequenced shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterRef {
    pub did: String,
    /// The repo's latest revision the space host accepted.
    #[serde(rename = "repoRev")]
    pub repo_rev: String,
    /// Its commit `data` at that revision. Unauthenticated: a reason for a
    /// syncer to fetch the repo's head commit, never proof of it.
    #[serde(with = "crate::atproto_bytes")]
    pub data: Vec<u8>,
    /// The space revision of its latest accepted update.
    #[serde(rename = "spaceRev")]
    pub space_rev: String,
    /// The same revision as `repoRev`, under the name `listRepos` gave it
    /// before the 2026-10-29 spaces alpha (see [`RepoRef`]).
    ///
    /// Backwards compatibility only. Syncers built before then require `rev`
    /// and reject a page with a row that lacks it, so a host sets it on every
    /// row, even one whose revision it does not know. Current syncers ignore
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    /// The digest `data` carries, as the hex string `listRepos` answered as
    /// `hash` before the 2026-10-29 spaces alpha. Backwards compatibility
    /// only, like `rev`; absent when the digest is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

/// `listRepos`'s output as a feed in ascending `spaceRev` order. `cursor` is
/// the last entry's `spaceRev`, present on every non-empty page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterSetOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub repos: Vec<WriterRef>,
}

/// A space's policy object (spec §Space policy): a `$type`-tagged union of
/// the baseline policies every PDS must support. Policy parsing happens at
/// the API boundary, where an unrecognized `$type` is an `UnsupportedPolicy`
/// error rather than a generic deserialization failure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "$type")]
pub enum Policy {
    #[serde(rename = "com.atproto.personalspace.policy")]
    Personalspace(crate::com::atproto::personalspace::Policy),
    #[serde(rename = "com.atproto.memberspace.policy")]
    Memberspace(crate::com::atproto::memberspace::Policy),
    #[serde(rename = "com.atproto.managedspace.policy")]
    Managedspace(crate::com::atproto::managedspace::Policy),
}

impl Policy {
    /// The policy's `$type` identifier.
    pub fn type_name(&self) -> &'static str {
        match self {
            Policy::Personalspace(_) => "com.atproto.personalspace.policy",
            Policy::Memberspace(_) => "com.atproto.memberspace.policy",
            Policy::Managedspace(_) => "com.atproto.managedspace.policy",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetSpaceParams {
    pub space: String,
}

/// `getSpace`'s output. [`GetSpaceOutput::new`] answers what the lexicon
/// declares and nothing else; the alpha's extra fields are added explicitly,
/// per caller, with [`GetSpaceOutput::with_alpha_uri`] and
/// [`GetSpaceOutput::with_legacy_config`].
#[allow(deprecated)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetSpaceOutput {
    pub space: String,
    /// The same space URI as `space`, under the name an older version of the
    /// atproto spaces specification gave it.
    ///
    /// Backwards compatibility only. Until 2026-11-04 the `getSpace` lexicon
    /// named this output field `uri`; bluesky-social/atproto `6bfb3eba` renamed
    /// it to `space`, on the spaces branches before they reached `main`.
    /// Clients written against the earlier lexicon require `uri` and reject an
    /// answer without it -- among them `atproto-space-client` up to at least
    /// `be466e5a`, which Bulleted uses. Sending both lets those clients and
    /// current ones read the same answer; current clients ignore `uri`, as the
    /// Lexicon spec asks of fields a schema does not define.
    ///
    /// Answered only to a caller that asked in the alpha's own spelling,
    /// `at://{did}/space/{type}/{skey}` -- which is what those clients send,
    /// since it is the only spelling their lexicon had. A caller that asks in
    /// the beta's `at:space/{did}/{type}/{skey}` is a beta client and gets the
    /// beta's answer, because a strict one refuses two space fields: Comail's
    /// `MatchesResponseSpace` reads a pair as a host it cannot place. Set with
    /// [`GetSpaceOutput::with_alpha_uri`].
    ///
    /// `default` lets rsky read an answer from a host that sends only `space`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uri: String,
    pub policy: Policy,
    /// `policy` translated to the `com.atproto.simplespace.defs#config` object
    /// the `getSpace` answer carried before `config` was replaced by `policy`.
    ///
    /// Backwards compatibility only, like `uri`. Clients written against the
    /// simplespace API read the space's configuration back from `config`;
    /// among them Acorn, which on a `SpaceExists` from
    /// `simplespace.createSpace` compares `config` against what it asked for.
    /// Answered on the same condition as `uri`: to a caller that asked in the
    /// alpha's spelling, which is what Acorn sends. Absent unless set with
    /// [`GetSpaceOutput::with_legacy_config`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<crate::com::atproto::simplespace::TypedConfig>,
}

#[allow(deprecated)]
impl GetSpaceOutput {
    /// The answer the lexicon declares: `space` and `policy`, nothing else.
    pub fn new(space: String, policy: Policy) -> Self {
        Self {
            uri: String::new(),
            space,
            policy,
            config: None,
        }
    }

    /// Also answer the space under the alpha's name for it, `uri`. For a
    /// caller that asked in the alpha's spelling; see [`GetSpaceOutput::uri`].
    pub fn with_alpha_uri(mut self) -> Self {
        self.uri = self.space.clone();
        self
    }

    /// Also answer the policy as a legacy simplespace `config`.
    pub fn with_legacy_config(mut self, config: crate::com::atproto::simplespace::Config) -> Self {
        self.config = Some(crate::com::atproto::simplespace::TypedConfig::Config(
            config,
        ));
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSpaceInput {
    /// `spaceType` on the wire; `type`, its name before the 2026-10-01 spaces
    /// alpha, is still accepted on input.
    #[serde(rename = "spaceType", alias = "type")]
    pub space_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skey: Option<String>,
    /// Raw policy object; decode to [`Policy`] at the boundary so an
    /// unrecognized `$type` maps to `UnsupportedPolicy`. Absent is `Null`,
    /// which fails the same way.
    #[serde(default)]
    pub policy: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSpaceOutput {
    /// The space in the alpha form, `at://{did}/space/{type}/{skey}`. A beta
    /// host leaves it out, and this one is a beta host: the field stays so an
    /// alpha host's answer still parses, but is never written.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uri: String,
    /// The space in the 0016 beta form, `at:space/{did}/{type}/{skey}`
    /// (the reference lexicon's only output field).
    pub space: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpdateSpaceInput {
    pub space: String,
    /// Raw policy object; see [`CreateSpaceInput::policy`].
    #[serde(default)]
    pub policy: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteSpaceInput {
    pub space: String,
}

/// `com.atproto.space.clearRecords`: delete every record in the
/// authenticated account's space repo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearRecordsInput {
    pub space: String,
    /// The DID of the repo to clear; must equal the authenticated member.
    pub repo: String,
}

/// `com.atproto.space.notifyCredentialRevoked`: jtis of credentials a repo
/// host must now reject (service auth from the space authority).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyCredentialRevokedInput {
    pub space: String,
    /// The `jti` of each revoked credential (1–100).
    pub credentials: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveWriterInput {
    pub space: String,
    /// The account to remove: the 0016 beta's `repo`, the alpha's `did`.
    #[serde(rename = "repo", alias = "did")]
    pub did: String,
}

/// `com.atproto.space.authorizeSpaceSync` (0016 beta): a credential for a
/// space, its current revision, and optionally a notification registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeSpaceSyncInput {
    pub space: String,
    /// The P-256 `did:key` the credential binds to, as its `cnf.kid`.
    pub credential_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_attestation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notify: Option<SpaceSyncNotify>,
}

/// Where and how to notify a syncer of updates to a space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSyncNotify {
    /// Base HTTPS URL that notification methods are called against.
    pub endpoint: String,
    /// Opaque secret included in each request to the endpoint.
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeSpaceSyncOutput {
    pub credential: String,
    /// The space's current revision; absent before its first update.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space_rev: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetSpaceCredentialInput {
    pub space: String,
    /// The P-256 `did:key` the credential binds to, as its `cnf.kid`. The
    /// lexicon names it `credentialKey` and the proposal's prose
    /// `credentialKid`; both are accepted. Absent, the credential binds to the
    /// request's DPoP key instead.
    #[serde(
        rename = "credentialKey",
        alias = "credentialKid",
        skip_serializing_if = "Option::is_none"
    )]
    pub credential_key: Option<String>,
    /// The delegation token, when the space requires one. Also accepted as
    /// the request's bearer credential for pre-amendment clients; the body
    /// field wins when both are sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_attestation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetSpaceCredentialOutput {
    pub credential: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListReposParams {
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListReposOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub repos: Vec<RepoRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRecordParams {
    pub space: String,
    pub repo: String,
    pub collection: String,
    pub rkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetRecordOutput {
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListRecordsParams {
    pub space: String,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_values: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListRecordsOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub records: Vec<Record>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetBlobParams {
    pub space: String,
    pub repo: String,
    pub cid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListBlobsParams {
    pub space: String,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListBlobsOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub cids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterNotifyInput {
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetLatestCommitParams {
    pub space: String,
    pub repo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetLatestCommitOutput {
    pub commit: SignedCommit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRepoParams {
    pub space: String,
    pub repo: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListRepoOpsParams {
    pub space: String,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclude_values: Option<bool>,
}

/// `commit` is present if and only if the page includes the last available
/// operation for the repo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListRepoOpsOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub ops: Vec<RepoOp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<SignedCommit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetDelegationTokenParams {
    pub space: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetDelegationTokenOutput {
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreateRecordInput {
    pub space: String,
    pub repo: String,
    pub collection: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validate: Option<bool>,
    pub record: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRecordOutput {
    pub uri: String,
    pub cid: String,
    /// The commit the write landed in. This method's lexicon declares no
    /// `commit`, in the reference or in our byte-identical copy, and the
    /// reference answers without one. The field stays so another host's
    /// answer still parses, and is never written: a strict client refuses a
    /// body carrying a property its lexicon does not declare. See
    /// `ApplyWritesOutput::commit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitMeta>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PutRecordInput {
    pub space: String,
    pub repo: String,
    pub collection: String,
    pub rkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validate: Option<bool>,
    pub record: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_record: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutRecordOutput {
    pub uri: String,
    pub cid: String,
    /// The commit the write landed in. This method's lexicon declares no
    /// `commit`, in the reference or in our byte-identical copy, and the
    /// reference answers without one. The field stays so another host's
    /// answer still parses, and is never written: a strict client refuses a
    /// body carrying a property its lexicon does not declare. See
    /// `ApplyWritesOutput::commit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteRecordInput {
    pub space: String,
    pub repo: String,
    pub collection: String,
    pub rkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_record: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRecordOutput {
    /// The commit the write landed in. This method's lexicon declares no
    /// `commit`, in the reference or in our byte-identical copy, and the
    /// reference answers without one. The field stays so another host's
    /// answer still parses, and is never written: a strict client refuses a
    /// body carrying a property its lexicon does not declare. See
    /// `ApplyWritesOutput::commit`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitMeta>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyWritesInput {
    pub space: String,
    pub repo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validate: Option<bool>,
    pub writes: Vec<ApplyWritesOp>,
}

/// One operation in a space `applyWrites` batch: the lexicon's closed union,
/// tagged by `$type` (`com.atproto.space.applyWrites#create`, `#update`,
/// `#delete`), or the `action` string rsky and its clients (Bulleted among
/// them) sent before it. [`ApplyWritesOp::kind`] reads either.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyWritesOp {
    /// The lexicon's tag.
    #[serde(rename = "$type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    /// `"create"` | `"update"` | `"delete"`, when the write has no `$type`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    pub collection: String,
    /// Empty or omitted on create means auto-TID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rkey: Option<String>,
    /// The record value; omitted for delete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

impl ApplyWritesOp {
    /// `"create"`, `"update"` or `"delete"`, from the `$type` when there is
    /// one, else from `action`. `None` for a `$type` outside the union.
    pub fn kind(&self) -> Option<&str> {
        match self.r#type.as_deref() {
            Some(tag) => tag.strip_prefix("com.atproto.space.applyWrites#"),
            None => Some(self.action.as_str()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyWritesOutput {
    /// The commit the writes landed in. `com.atproto.space.applyWrites`
    /// declares one output property, `results`, in the reference lexicon and
    /// in our byte-identical copy of it; the reference computes a commit and
    /// uses it to notify, but does not answer with it
    /// (`packages/pds/src/api/com/atproto/space/applyWrites.ts` returns
    /// `body: { results }`). The field stays so another host's answer still
    /// parses, and is never written: a strict client refuses a body carrying
    /// a property its lexicon does not declare.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<Vec<ApplyWritesResult>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type")]
pub enum ApplyWritesResult {
    #[serde(rename = "com.atproto.space.applyWrites#createResult")]
    Create(CreateResult),
    #[serde(rename = "com.atproto.space.applyWrites#updateResult")]
    Update(UpdateResult),
    #[serde(rename = "com.atproto.space.applyWrites#deleteResult")]
    Delete(DeleteResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateResult {
    pub uri: String,
    pub cid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResult {
    pub uri: String,
    pub cid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResult {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSpacesParams {
    /// `spaceType` and `spaceDid` on the wire; `type` and `did`, their earlier
    /// names, are still accepted on input.
    #[serde(
        rename = "spaceType",
        alias = "type",
        skip_serializing_if = "Option::is_none"
    )]
    pub space_type: Option<String>,
    #[serde(
        rename = "spaceDid",
        alias = "did",
        skip_serializing_if = "Option::is_none"
    )]
    pub did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSpacesOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub spaces: Vec<SpaceInfo>,
}

/// One entry in `listSpaces`: the 0016 beta's `spaceView` (`space`, and
/// `repoRev`/`data`/`spaceRev` when they apply) beside the alpha's `uri` and
/// the viewer's relationship to the space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceInfo {
    /// The space as a `space-ref` (`at:space/`).
    pub space: String,
    /// The current revision of the viewer's repo in the space, if it has one.
    #[serde(rename = "repoRev", default, skip_serializing_if = "Option::is_none")]
    pub repo_rev: Option<String>,
    /// The current commit `data` of the viewer's repo in the space, if it has
    /// one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::atproto_bytes::option"
    )]
    pub data: Option<Vec<u8>>,
    /// The space's current revision; only for its authority.
    #[serde(rename = "spaceRev", default, skip_serializing_if = "Option::is_none")]
    pub space_rev: Option<String>,
    /// The alpha's name for the space, `at://`. A beta host leaves out this
    /// and the rest.
    #[serde(default)]
    pub uri: String,
    #[serde(rename = "isOwner", default)]
    pub is_owner: bool,
    #[serde(rename = "isMember", default)]
    pub is_member: bool,
    #[serde(rename = "createdAt", default)]
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterNotifyInput {
    pub space: String,
    /// Service identifier of the subscriber: a DID with an optional service
    /// fragment naming the entry in its DID document to deliver to. Supplies
    /// both the audience and the endpoint; a bare URL cannot be an audience,
    /// so a registration without this leaves its deliveries unverifiable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Pre-amendment shape, kept so a deployed subscriber keeps receiving
    /// notifications. `service` wins when both are sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterNotifyOutput {
    pub expires_at: DateTime<Utc>,
}

/// `notifyWrite`'s body: `repo` advanced to `repoRev` in `space`, with its
/// commit `data`. The same body travels both legs; a forward from the space
/// host to a registered syncer also carries the `spaceRev` the host assigned
/// and the `prevSpaceRev` before it, so a syncer can tell when it missed one.
///
/// The wire names follow the spaces alphas: `repoRev` was `rev` until the
/// 2026-10-01 alpha, and `data` was `hash` until the 2026-10-22 one. The
/// earlier names are still accepted on input, alone or beside the current
/// ones, so a peer on either side of those renames is understood; output always
/// uses the current names. See [`NotifyWriteWire`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "NotifyWriteWire")]
pub struct NotifyWriteInput {
    pub space: String,
    pub repo: String,
    #[serde(rename = "repoRev")]
    pub rev: String,
    /// `sha256` of the repo's LtHash state after the write. Unauthenticated: a
    /// reason for a syncer to fetch the head commit, never proof of it.
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "crate::atproto_bytes::option"
    )]
    pub data: Option<Vec<u8>>,
    #[serde(rename = "spaceRev", default, skip_serializing_if = "Option::is_none")]
    pub space_rev: Option<String>,
    #[serde(
        rename = "prevSpaceRev",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub prev_space_rev: Option<String>,
}

/// [`NotifyWriteInput`] as read off the wire, each renamed field under both
/// its current and its earlier name.
///
/// A serde `alias` would refuse a body carrying both names as a duplicate
/// field, and rsky's space host sends both to syncers: `rev` beside `repoRev`,
/// for syncers built before the rename. The current name wins when both are
/// present.
#[derive(Deserialize)]
struct NotifyWriteWire {
    space: String,
    repo: String,
    #[serde(rename = "repoRev", default)]
    repo_rev: Option<String>,
    #[serde(default)]
    rev: Option<String>,
    #[serde(default, with = "crate::atproto_bytes::option")]
    data: Option<Vec<u8>>,
    #[serde(default, with = "crate::atproto_bytes::option")]
    hash: Option<Vec<u8>>,
    #[serde(rename = "spaceRev", default)]
    space_rev: Option<String>,
    #[serde(rename = "prevSpaceRev", default)]
    prev_space_rev: Option<String>,
}

impl TryFrom<NotifyWriteWire> for NotifyWriteInput {
    type Error = &'static str;

    fn try_from(wire: NotifyWriteWire) -> Result<Self, Self::Error> {
        Ok(Self {
            space: wire.space,
            repo: wire.repo,
            rev: wire
                .repo_rev
                .or(wire.rev)
                .ok_or("missing field `repoRev`")?,
            data: wire.data.or(wire.hash),
            space_rev: wire.space_rev,
            prev_space_rev: wire.prev_space_rev,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifySpaceDeletedInput {
    pub space: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListWritersParams {
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type")]
pub enum WriterEntry {
    #[serde(rename = "com.atproto.space.defs#repoWrite")]
    RepoWrite {
        repo: String,
        #[serde(rename = "repoRev")]
        repo_rev: String,
        #[serde(with = "crate::atproto_bytes")]
        data: Vec<u8>,
        #[serde(rename = "spaceRev")]
        space_rev: String,
    },
    #[serde(rename = "com.atproto.space.defs#repoRemoved")]
    RepoRemoved {
        repo: String,
        #[serde(rename = "spaceRev")]
        space_rev: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListWritersOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    pub repos: Vec<WriterEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmRegistrationInput {
    pub space: String,
    pub token: String,
    pub challenge: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmRegistrationOutput {
    pub challenge: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "$type")]
pub enum SpaceUpdateEvent {
    #[serde(rename = "com.atproto.space.defs#repoWrite")]
    RepoWrite {
        repo: String,
        #[serde(rename = "repoRev")]
        repo_rev: String,
        #[serde(with = "crate::atproto_bytes")]
        data: Vec<u8>,
        #[serde(rename = "spaceRev")]
        space_rev: String,
        #[serde(
            rename = "prevSpaceRev",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        prev_space_rev: Option<String>,
    },
    #[serde(rename = "com.atproto.space.defs#repoRemoved")]
    RepoRemoved {
        repo: String,
        #[serde(rename = "spaceRev")]
        space_rev: String,
        #[serde(
            rename = "prevSpaceRev",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        prev_space_rev: Option<String>,
    },
    #[serde(rename = "com.atproto.space.notifySpaceUpdate#registrationExpired")]
    RegistrationExpired {
        #[serde(rename = "spaceRev", default, skip_serializing_if = "Option::is_none")]
        space_rev: Option<String>,
    },
    #[serde(rename = "com.atproto.space.notifySpaceUpdate#spaceDeleted")]
    SpaceDeleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifySpaceUpdateInput {
    pub space: String,
    pub token: String,
    pub update: SpaceUpdateEvent,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde::de::DeserializeOwned;
    use serde::Serialize;
    use serde_json::json;
    use std::fmt::Debug;

    const SPACE: &str = "at://did:plc:auth/space/com.example.forum/self";

    /// `type_name` is the `$type` the policy is written with, for each of
    /// the three: the two are separate lists and could drift.
    #[test]
    fn a_policy_names_the_type_it_is_tagged_with() {
        for policy in [
            json!({"$type": "com.atproto.personalspace.policy"}),
            json!({"$type": "com.atproto.memberspace.policy"}),
            json!({"$type": "com.atproto.managedspace.policy", "managingApp": "did:web:app"}),
        ] {
            let parsed: Policy = serde_json::from_value(policy.clone()).unwrap();
            assert_eq!(policy["$type"], parsed.type_name());
            assert_eq!(
                serde_json::to_value(&parsed).unwrap()["$type"],
                policy["$type"]
            );
        }
    }

    fn roundtrip<T>(value: &T, expected: &str)
    where
        T: Serialize + DeserializeOwned + PartialEq + Debug + Clone,
    {
        assert_eq!(serde_json::to_string(value).unwrap(), expected);
        assert_eq!(&serde_json::from_str::<T>(expected).unwrap(), value);
        assert_eq!(&value.clone(), value);
        assert!(!format!("{value:?}").is_empty());
    }

    fn signed_commit() -> SignedCommit {
        SignedCommit {
            ver: 1,
            hash: vec![1, 2, 3],
            ikm: vec![4, 5, 6],
            sig: vec![7, 8, 9],
            mac: vec![10, 11, 12],
            rev: "3jzfcijpj2z2a".to_string(),
        }
    }

    #[test]
    fn signed_commit_json_is_byte_exact() {
        roundtrip(
            &signed_commit(),
            r#"{"ver":1,"hash":{"$bytes":"AQID"},"ikm":{"$bytes":"BAUG"},"sig":{"$bytes":"BwgJ"},"mac":{"$bytes":"CgsM"},"rev":"3jzfcijpj2z2a"}"#,
        );
    }

    #[test]
    fn signed_commit_deserializes_from_seq() {
        let commit: SignedCommit = serde_json::from_str(
            r#"[1,{"$bytes":"AQID"},{"$bytes":"BAUG"},{"$bytes":"BwgJ"},{"$bytes":"CgsM"},"3jzfcijpj2z2a"]"#,
        )
        .unwrap();
        assert_eq!(commit, signed_commit());
    }

    #[test]
    fn signed_commit_cbor_roundtrips_raw_bytes() {
        let commit = signed_commit();
        let bytes = serde_cbor::to_vec(&commit).unwrap();
        assert_eq!(
            serde_cbor::from_slice::<SignedCommit>(&bytes).unwrap(),
            commit
        );
    }

    #[test]
    fn repo_op_delete_writes_a_null_cid() {
        let op = RepoOp {
            rev: "3jzfcijpj2z2a".to_string(),
            collection: "com.example.post".to_string(),
            rkey: "3jzfcijpj2z2b".to_string(),
            cid: None,
            prev: Some("bafyreiaold".to_string()),
            value: None,
        };
        roundtrip(
            &op,
            r#"{"rev":"3jzfcijpj2z2a","collection":"com.example.post","rkey":"3jzfcijpj2z2b","cid":null,"prev":"bafyreiaold"}"#,
        );
        assert!(op.cid.is_none());
        // A host that leaves the key out, as rsky did, still reads.
        let omitted: RepoOp = serde_json::from_str(
            r#"{"rev":"3jzfcijpj2z2a","collection":"com.example.post","rkey":"3jzfcijpj2z2b","prev":"bafyreiaold"}"#,
        )
        .unwrap();
        assert_eq!(omitted, op);
    }

    #[test]
    fn repo_op_accepts_null_cid_for_delete() {
        let op: RepoOp = serde_json::from_str(
            r#"{"rev":"3jzfcijpj2z2a","collection":"com.example.post","rkey":"3jzfcijpj2z2b","cid":null,"prev":"bafyreiaold"}"#,
        )
        .unwrap();
        assert!(op.cid.is_none());
    }

    #[test]
    fn repo_op_create_inlines_value() {
        roundtrip(
            &RepoOp {
                rev: "3jzfcijpj2z2a".to_string(),
                collection: "com.example.post".to_string(),
                rkey: "3jzfcijpj2z2b".to_string(),
                cid: Some("bafyreianew".to_string()),
                prev: None,
                value: Some(json!({"text": "hi"})),
            },
            r#"{"rev":"3jzfcijpj2z2a","collection":"com.example.post","rkey":"3jzfcijpj2z2b","cid":"bafyreianew","prev":null,"value":{"text":"hi"}}"#,
        );
    }

    #[test]
    fn repo_ref_omits_absent_hash() {
        roundtrip(
            &RepoRef {
                did: "did:plc:writer".to_string(),
                rev: "3jzfcijpj2z2a".to_string(),
                hash: None,
            },
            r#"{"did":"did:plc:writer","rev":"3jzfcijpj2z2a"}"#,
        );
        roundtrip(
            &RepoRef {
                did: "did:plc:writer".to_string(),
                rev: "3jzfcijpj2z2a".to_string(),
                hash: Some("ab12".to_string()),
            },
            r#"{"did":"did:plc:writer","rev":"3jzfcijpj2z2a","hash":"ab12"}"#,
        );
    }

    #[test]
    fn get_space_pair() {
        roundtrip(
            &GetSpaceParams {
                space: SPACE.to_string(),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self"}"#,
        );
        let policy = Policy::Memberspace(crate::com::atproto::memberspace::Policy {
            public_read: Some(true),
            ..Default::default()
        });
        // `new` is the shape the lexicon declares: `space` and `policy`.
        roundtrip(
            &GetSpaceOutput::new(SPACE.to_string(), policy.clone()),
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","policy":{"$type":"com.atproto.memberspace.policy","publicRead":true}}"#,
        );
        // `with_alpha_uri` repeats `space` under the name the earlier lexicon
        // gave it, for a caller that asked in the alpha's spelling.
        roundtrip(
            &GetSpaceOutput::new(SPACE.to_string(), policy.clone()).with_alpha_uri(),
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","uri":"at://did:plc:auth/space/com.example.forum/self","policy":{"$type":"com.atproto.memberspace.policy","publicRead":true}}"#,
        );
        // An answer with only `space`, as the current lexicon defines it, still
        // reads.
        let current: GetSpaceOutput = serde_json::from_str(
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","policy":{"$type":"com.atproto.memberspace.policy","publicRead":true}}"#,
        )
        .unwrap();
        assert_eq!(current.space, SPACE);
        assert_eq!(current.policy, policy);
        assert_eq!(current.config, None);
    }

    #[test]
    #[allow(deprecated)]
    fn get_space_legacy_config() {
        use crate::com::atproto::simplespace::{AppAccess, AppAccessOpen, Config};
        let policy = Policy::Managedspace(crate::com::atproto::managedspace::Policy {
            managing_app: "did:web:feeds.example#bsky_fg".to_string(),
            allowed_apps: None,
            publish_policy: None,
        });
        // The simplespace `config` rides beside `policy`, tagged with its
        // `$type`, for clients that read the space back from `config`.
        roundtrip(
            &GetSpaceOutput::new(SPACE.to_string(), policy)
                .with_alpha_uri()
                .with_legacy_config(Config {
                    policy: Some("managing-app".to_string()),
                    app_access: Some(AppAccess::Open(AppAccessOpen {})),
                    managing_app: Some("did:web:feeds.example#bsky_fg".to_string()),
                }),
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","uri":"at://did:plc:auth/space/com.example.forum/self","policy":{"$type":"com.atproto.managedspace.policy","managingApp":"did:web:feeds.example#bsky_fg"},"config":{"$type":"com.atproto.simplespace.defs#config","policy":"managing-app","appAccess":{"$type":"com.atproto.simplespace.defs#appAccessOpen"},"managingApp":"did:web:feeds.example#bsky_fg"}}"#,
        );
    }

    #[test]
    fn get_space_credential_pair() {
        roundtrip(
            &GetSpaceCredentialInput {
                space: SPACE.to_string(),
                credential_key: None,
                delegation_token: Some("dt.jwt".to_string()),
                client_attestation: Some("ca.jwt".to_string()),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","delegationToken":"dt.jwt","clientAttestation":"ca.jwt"}"#,
        );
        let keyed = GetSpaceCredentialInput {
            space: SPACE.to_string(),
            credential_key: Some("did:key:zDnaeTest".to_string()),
            delegation_token: Some("dt.jwt".to_string()),
            client_attestation: None,
        };
        roundtrip(
            &keyed,
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","credentialKey":"did:key:zDnaeTest","delegationToken":"dt.jwt"}"#,
        );
        // The proposal's prose names the field `credentialKid`.
        assert_eq!(
            serde_json::from_str::<GetSpaceCredentialInput>(
                r#"{"space":"at://did:plc:auth/space/com.example.forum/self","credentialKid":"did:key:zDnaeTest","delegationToken":"dt.jwt"}"#
            )
            .unwrap(),
            keyed,
        );
        roundtrip(
            &GetSpaceCredentialOutput {
                credential: "sc.jwt".to_string(),
            },
            r#"{"credential":"sc.jwt"}"#,
        );
    }

    #[test]
    fn list_repos_pair() {
        roundtrip(
            &ListReposParams {
                space: SPACE.to_string(),
                limit: Some(500),
                cursor: None,
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","limit":500}"#,
        );
        roundtrip(
            &ListReposOutput {
                cursor: Some("c1".to_string()),
                repos: vec![RepoRef {
                    did: "did:plc:writer".to_string(),
                    rev: "3jzfcijpj2z2a".to_string(),
                    hash: None,
                }],
            },
            r#"{"cursor":"c1","repos":[{"did":"did:plc:writer","rev":"3jzfcijpj2z2a"}]}"#,
        );
        // The writer set, with the pre-alpha `rev` and `hash` beside the
        // current fields when they are set, and without them when they are not.
        let writer = WriterRef {
            did: "did:plc:writer".to_string(),
            repo_rev: "3jzfcijpj2z2a".to_string(),
            data: vec![1, 2, 3],
            space_rev: "3jzfcijpj2z2b".to_string(),
            rev: None,
            hash: None,
        };
        roundtrip(
            &WriterSetOutput {
                cursor: Some("3jzfcijpj2z2b".to_string()),
                repos: vec![writer.clone()],
            },
            r#"{"cursor":"3jzfcijpj2z2b","repos":[{"did":"did:plc:writer","repoRev":"3jzfcijpj2z2a","data":{"$bytes":"AQID"},"spaceRev":"3jzfcijpj2z2b"}]}"#,
        );
        roundtrip(
            &WriterSetOutput {
                cursor: None,
                repos: vec![WriterRef {
                    rev: Some("3jzfcijpj2z2a".to_string()),
                    hash: Some("010203".to_string()),
                    ..writer
                }],
            },
            r#"{"repos":[{"did":"did:plc:writer","repoRev":"3jzfcijpj2z2a","data":{"$bytes":"AQID"},"spaceRev":"3jzfcijpj2z2b","rev":"3jzfcijpj2z2a","hash":"010203"}]}"#,
        );
        // A syncer built before the alpha reads the same row as a `RepoRef`.
        let legacy: ListReposOutput = serde_json::from_str(
            r#"{"repos":[{"did":"did:plc:writer","repoRev":"3jzfcijpj2z2a","data":{"$bytes":"AQID"},"spaceRev":"3jzfcijpj2z2b","rev":"3jzfcijpj2z2a","hash":"010203"}]}"#,
        )
        .unwrap();
        assert_eq!(legacy.repos[0].rev, "3jzfcijpj2z2a");
        assert_eq!(legacy.repos[0].hash.as_deref(), Some("010203"));
    }

    #[test]
    fn get_record_pair() {
        roundtrip(
            &GetRecordParams {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                collection: "com.example.post".to_string(),
                rkey: "3jzfcijpj2z2b".to_string(),
                cid: None,
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","collection":"com.example.post","rkey":"3jzfcijpj2z2b"}"#,
        );
        roundtrip(
            &GetRecordOutput {
                uri: format!("{SPACE}/did:plc:writer/com.example.post/3jzfcijpj2z2b"),
                cid: Some("bafyreianew".to_string()),
                value: json!({"text": "hi"}),
            },
            r#"{"uri":"at://did:plc:auth/space/com.example.forum/self/did:plc:writer/com.example.post/3jzfcijpj2z2b","cid":"bafyreianew","value":{"text":"hi"}}"#,
        );
    }

    #[test]
    fn list_records_pair() {
        roundtrip(
            &ListRecordsParams {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                collection: None,
                limit: Some(50),
                cursor: None,
                exclude_values: Some(true),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","limit":50,"excludeValues":true}"#,
        );
        // Row shape per the reference's `listRecords#record`: {collection,
        // rkey, cid, value?} — consumers key on collection/rkey, not a uri.
        roundtrip(
            &ListRecordsOutput {
                cursor: None,
                records: vec![Record {
                    collection: "com.example.post".to_string(),
                    rkey: "3jzfcijpj2z2b".to_string(),
                    cid: "bafyreianew".to_string(),
                    value: None,
                }],
            },
            r#"{"records":[{"collection":"com.example.post","rkey":"3jzfcijpj2z2b","cid":"bafyreianew"}]}"#,
        );
    }

    #[test]
    fn car_and_blob_params() {
        roundtrip(
            &GetBlobParams {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                cid: "bafkreiblob".to_string(),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","cid":"bafkreiblob"}"#,
        );
        roundtrip(
            &GetRepoParams {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer"}"#,
        );
    }

    #[test]
    fn get_latest_commit_pair() {
        roundtrip(
            &GetLatestCommitParams {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer"}"#,
        );
        roundtrip(
            &GetLatestCommitOutput {
                commit: signed_commit(),
            },
            r#"{"commit":{"ver":1,"hash":{"$bytes":"AQID"},"ikm":{"$bytes":"BAUG"},"sig":{"$bytes":"BwgJ"},"mac":{"$bytes":"CgsM"},"rev":"3jzfcijpj2z2a"}}"#,
        );
    }

    #[test]
    fn list_repo_ops_pair() {
        roundtrip(
            &ListRepoOpsParams {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                since: Some("3jzfcijpj2z2a".to_string()),
                cursor: None,
                limit: Some(500),
                exclude_values: None,
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","since":"3jzfcijpj2z2a","limit":500}"#,
        );
        roundtrip(
            &ListRepoOpsOutput {
                cursor: None,
                ops: vec![RepoOp {
                    rev: "3jzfcijpj2z2c".to_string(),
                    collection: "com.example.post".to_string(),
                    rkey: "3jzfcijpj2z2b".to_string(),
                    cid: Some("bafyreianew".to_string()),
                    prev: None,
                    value: None,
                }],
                commit: Some(signed_commit()),
            },
            r#"{"ops":[{"rev":"3jzfcijpj2z2c","collection":"com.example.post","rkey":"3jzfcijpj2z2b","cid":"bafyreianew","prev":null}],"commit":{"ver":1,"hash":{"$bytes":"AQID"},"ikm":{"$bytes":"BAUG"},"sig":{"$bytes":"BwgJ"},"mac":{"$bytes":"CgsM"},"rev":"3jzfcijpj2z2a"}}"#,
        );
    }

    #[test]
    fn get_delegation_token_pair() {
        roundtrip(
            &GetDelegationTokenParams {
                space: SPACE.to_string(),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self"}"#,
        );
        roundtrip(
            &GetDelegationTokenOutput {
                token: "dt.jwt".to_string(),
            },
            r#"{"token":"dt.jwt"}"#,
        );
    }

    #[test]
    fn create_record_pair() {
        roundtrip(
            &CreateRecordInput {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                collection: "com.example.post".to_string(),
                rkey: None,
                validate: Some(true),
                record: json!({"text": "hi"}),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","collection":"com.example.post","validate":true,"record":{"text":"hi"}}"#,
        );
        roundtrip(
            &CreateRecordOutput {
                uri: format!("{SPACE}/did:plc:writer/com.example.post/3jzfcijpj2z2b"),
                cid: "bafyreianew".to_string(),
                commit: Some(CommitMeta {
                    rev: "3jzfcijpj2z2c".to_string(),
                    hash: "ab12".to_string(),
                }),
            },
            r#"{"uri":"at://did:plc:auth/space/com.example.forum/self/did:plc:writer/com.example.post/3jzfcijpj2z2b","cid":"bafyreianew","commit":{"rev":"3jzfcijpj2z2c","hash":"ab12"}}"#,
        );
    }

    #[test]
    fn put_record_pair() {
        roundtrip(
            &PutRecordInput {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                collection: "com.example.post".to_string(),
                rkey: "3jzfcijpj2z2b".to_string(),
                validate: None,
                record: json!({"text": "hi"}),
                swap_record: Some("bafyreiaold".to_string()),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","collection":"com.example.post","rkey":"3jzfcijpj2z2b","record":{"text":"hi"},"swapRecord":"bafyreiaold"}"#,
        );
        roundtrip(
            &PutRecordOutput {
                uri: format!("{SPACE}/did:plc:writer/com.example.post/3jzfcijpj2z2b"),
                cid: "bafyreianew".to_string(),
                commit: None,
            },
            r#"{"uri":"at://did:plc:auth/space/com.example.forum/self/did:plc:writer/com.example.post/3jzfcijpj2z2b","cid":"bafyreianew"}"#,
        );
    }

    #[test]
    fn delete_record_pair() {
        roundtrip(
            &DeleteRecordInput {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                collection: "com.example.post".to_string(),
                rkey: "3jzfcijpj2z2b".to_string(),
                swap_record: None,
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","collection":"com.example.post","rkey":"3jzfcijpj2z2b"}"#,
        );
        roundtrip(
            &DeleteRecordOutput {
                commit: Some(CommitMeta {
                    rev: "3jzfcijpj2z2c".to_string(),
                    hash: "ab12".to_string(),
                }),
            },
            r#"{"commit":{"rev":"3jzfcijpj2z2c","hash":"ab12"}}"#,
        );
    }

    #[test]
    fn apply_writes_pair() {
        roundtrip(
            &ApplyWritesInput {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                validate: None,
                writes: vec![
                    ApplyWritesOp {
                        r#type: None,
                        action: "create".to_string(),
                        collection: "com.example.post".to_string(),
                        rkey: None,
                        value: Some(json!({"text": "hi"})),
                    },
                    ApplyWritesOp {
                        r#type: None,
                        action: "update".to_string(),
                        collection: "com.example.post".to_string(),
                        rkey: Some("3jzfcijpj2z2b".to_string()),
                        value: Some(json!({"text": "hello"})),
                    },
                    ApplyWritesOp {
                        r#type: None,
                        action: "delete".to_string(),
                        collection: "com.example.post".to_string(),
                        rkey: Some("3jzfcijpj2z2d".to_string()),
                        value: None,
                    },
                ],
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","writes":[{"action":"create","collection":"com.example.post","value":{"text":"hi"}},{"action":"update","collection":"com.example.post","rkey":"3jzfcijpj2z2b","value":{"text":"hello"}},{"action":"delete","collection":"com.example.post","rkey":"3jzfcijpj2z2d"}]}"#,
        );
        // The exact body bulleted's writer sent (from the PDS log of the run
        // this shape bug blocked). It must parse; a `$type` union here refuses
        // it with `missing field $type`.
        let bulleted: ApplyWritesInput = serde_json::from_str(
            r#"{"repo":"did:plc:ajbz7fsdsj3d5nfrspm7tco3","space":"at://did:plc:ajbz7fsdsj3d5nfrspm7tco3/space/app.bulleted.space/interop","writes":[{"action":"create","collection":"app.bulleted.node","rkey":"3mt2hejeu2lr3","value":{"$type":"app.bulleted.node","createdAt":"2026-08-14T15:18:25.406992798Z","layout":"bullet","sortKey":"a0","text":"rt2-1507-b"}}]}"#,
        )
        .expect("bulleted's captured applyWrites body must parse");
        assert_eq!(bulleted.writes[0].kind(), Some("create"));
        // The lexicon's own shape, a $type union.
        let typed: ApplyWritesInput = serde_json::from_str(
            r#"{"space":"at:space/did:plc:auth/com.example.forum/self","repo":"did:plc:writer","writes":[{"$type":"com.atproto.space.applyWrites#create","collection":"com.example.post","value":{"text":"hi"}},{"$type":"com.atproto.space.applyWrites#delete","collection":"com.example.post","rkey":"3jzfcijpj2z2d"},{"$type":"com.atproto.repo.applyWrites#create","collection":"com.example.post","value":{}}]}"#,
        )
        .unwrap();
        let kinds: Vec<Option<&str>> = typed.writes.iter().map(ApplyWritesOp::kind).collect();
        assert_eq!(kinds, [Some("create"), Some("delete"), None]);
        roundtrip(
            &ApplyWritesOutput {
                commit: Some(CommitMeta {
                    rev: "3jzfcijpj2z2c".to_string(),
                    hash: "ab12".to_string(),
                }),
                results: Some(vec![
                    ApplyWritesResult::Create(CreateResult {
                        uri: "u1".to_string(),
                        cid: "c1".to_string(),
                    }),
                    ApplyWritesResult::Update(UpdateResult {
                        uri: "u2".to_string(),
                        cid: "c2".to_string(),
                    }),
                    ApplyWritesResult::Delete(DeleteResult {}),
                ]),
            },
            r#"{"commit":{"rev":"3jzfcijpj2z2c","hash":"ab12"},"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"u1","cid":"c1"},{"$type":"com.atproto.space.applyWrites#updateResult","uri":"u2","cid":"c2"},{"$type":"com.atproto.space.applyWrites#deleteResult"}]}"#,
        );
        // The shape a host actually answers: `results`, and nothing else. The
        // lexicon declares no `commit`, and a strict client refuses one.
        roundtrip(
            &ApplyWritesOutput {
                commit: None,
                results: Some(vec![ApplyWritesResult::Create(CreateResult {
                    uri: "u1".to_string(),
                    cid: "c1".to_string(),
                })]),
            },
            r#"{"results":[{"$type":"com.atproto.space.applyWrites#createResult","uri":"u1","cid":"c1"}]}"#,
        );
    }

    #[test]
    fn list_spaces_pair() {
        roundtrip(
            &ListSpacesParams {
                space_type: Some("com.example.forum".to_string()),
                did: Some("did:plc:auth".to_string()),
                limit: None,
                cursor: Some("c1".to_string()),
            },
            r#"{"spaceType":"com.example.forum","spaceDid":"did:plc:auth","cursor":"c1"}"#,
        );
        // The names before the 2026-10-01 spaces alpha are still accepted.
        assert_eq!(
            serde_json::from_str::<ListSpacesParams>(
                r#"{"type":"com.example.forum","did":"did:plc:auth","cursor":"c1"}"#
            )
            .unwrap(),
            ListSpacesParams {
                space_type: Some("com.example.forum".to_string()),
                did: Some("did:plc:auth".to_string()),
                limit: None,
                cursor: Some("c1".to_string()),
            },
        );
        roundtrip(
            &ListSpacesOutput {
                cursor: None,
                spaces: vec![SpaceInfo {
                    space: "at:space/did:plc:auth/com.example.forum/self".to_string(),
                    repo_rev: Some("3jzfcijpj2z2a".to_string()),
                    data: Some(vec![0xab; 4]),
                    space_rev: Some("3jzfcijpj2z2b".to_string()),
                    uri: SPACE.to_string(),
                    is_owner: true,
                    is_member: true,
                    created_at: "2026-01-01T00:00:00.000Z".to_string(),
                }],
            },
            r#"{"spaces":[{"space":"at:space/did:plc:auth/com.example.forum/self","repoRev":"3jzfcijpj2z2a","data":{"$bytes":"q6urqw"},"spaceRev":"3jzfcijpj2z2b","uri":"at://did:plc:auth/space/com.example.forum/self","isOwner":true,"isMember":true,"createdAt":"2026-01-01T00:00:00.000Z"}]}"#,
        );
    }

    #[test]
    fn register_notify_pair() {
        roundtrip(
            &RegisterNotifyInput {
                space: SPACE.to_string(),
                service: Some("did:web:sync.example#atproto_space_syncer".to_string()),
                endpoint: Some("https://sync.example.com".to_string()),
                repo: Some("did:plc:writer".to_string()),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","service":"did:web:sync.example#atproto_space_syncer","endpoint":"https://sync.example.com","repo":"did:plc:writer"}"#,
        );
        // The pre-amendment shape still parses, and a subscriber that names
        // only an endpoint stays legible on the wire.
        roundtrip(
            &RegisterNotifyInput {
                space: SPACE.to_string(),
                service: None,
                endpoint: Some("https://sync.example.com".to_string()),
                repo: None,
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","endpoint":"https://sync.example.com"}"#,
        );
        roundtrip(
            &UnregisterNotifyInput {
                space: SPACE.to_string(),
                service: Some("did:web:sync.example#atproto_space_syncer".to_string()),
                endpoint: None,
                repo: None,
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","service":"did:web:sync.example#atproto_space_syncer"}"#,
        );
        roundtrip(
            &ListBlobsParams {
                space: SPACE.to_string(),
                repo: "did:plc:writer".to_string(),
                limit: Some(500),
                cursor: None,
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","limit":500}"#,
        );
        roundtrip(
            &ListBlobsOutput {
                cursor: Some("bafkreiblob".to_string()),
                cids: vec!["bafkreiblob".to_string()],
            },
            r#"{"cursor":"bafkreiblob","cids":["bafkreiblob"]}"#,
        );
        roundtrip(
            &RegisterNotifyOutput {
                expires_at: chrono::Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap(),
            },
            r#"{"expiresAt":"2030-01-01T00:00:00Z"}"#,
        );
    }

    #[test]
    fn notify_inputs() {
        // Leg 1, repo host to space host.
        let leg1 = NotifyWriteInput {
            space: SPACE.to_string(),
            repo: "did:plc:writer".to_string(),
            rev: "3jzfcijpj2z2c".to_string(),
            data: Some(vec![1, 2, 3]),
            ..Default::default()
        };
        roundtrip(
            &leg1,
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","repoRev":"3jzfcijpj2z2c","data":{"$bytes":"AQID"}}"#,
        );
        // Leg 2, space host to syncer, with the space's sequence.
        roundtrip(
            &NotifyWriteInput {
                space_rev: Some("3jzfcijpj2z2d".to_string()),
                prev_space_rev: Some("3jzfcijpj2z2b".to_string()),
                ..leg1.clone()
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","repoRev":"3jzfcijpj2z2c","data":{"$bytes":"AQID"},"spaceRev":"3jzfcijpj2z2d","prevSpaceRev":"3jzfcijpj2z2b"}"#,
        );
        // The names before the 2026-10-01 (`rev`) and 2026-10-22 (`hash`)
        // alphas are still read, and a body with neither digest still reads.
        let earlier: NotifyWriteInput = serde_json::from_str(
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","rev":"3jzfcijpj2z2c","hash":{"$bytes":"AQID"}}"#,
        )
        .unwrap();
        assert_eq!(earlier, leg1);
        let bare: NotifyWriteInput = serde_json::from_str(
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","rev":"3jzfcijpj2z2c"}"#,
        )
        .unwrap();
        assert_eq!(bare.data, None);
        // Both names at once, as rsky's space host sends syncers, read too;
        // the current name wins.
        let both: NotifyWriteInput = serde_json::from_str(
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer","repoRev":"3jzfcijpj2z2c","rev":"3jzfcijpj2z2a","data":{"$bytes":"AQID"},"hash":{"$bytes":"BAUG"}}"#,
        )
        .unwrap();
        assert_eq!(both, leg1);
        // Neither revision name is an error.
        assert!(serde_json::from_str::<NotifyWriteInput>(
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self","repo":"did:plc:writer"}"#,
        )
        .is_err());
        roundtrip(
            &NotifySpaceDeletedInput {
                space: SPACE.to_string(),
            },
            r#"{"space":"at://did:plc:auth/space/com.example.forum/self"}"#,
        );
    }

    #[test]
    fn beta_list_writers_roundtrip() {
        let beta_space = "at:space/did:plc:auth/com.example.forum/self";
        roundtrip(
            &ListWritersParams {
                space: beta_space.to_string(),
                limit: Some(50),
                cursor: Some("3jzfcijpj2z2a".to_string()),
            },
            r#"{"space":"at:space/did:plc:auth/com.example.forum/self","limit":50,"cursor":"3jzfcijpj2z2a"}"#,
        );
        roundtrip(
            &ListWritersOutput {
                cursor: Some("3jzfcijpj2z2d".to_string()),
                repos: vec![
                    WriterEntry::RepoWrite {
                        repo: "did:plc:alice".to_string(),
                        repo_rev: "3jzfcijpj2z2b".to_string(),
                        data: vec![1, 2, 3],
                        space_rev: "3jzfcijpj2z2c".to_string(),
                    },
                    WriterEntry::RepoRemoved {
                        repo: "did:plc:bob".to_string(),
                        space_rev: "3jzfcijpj2z2d".to_string(),
                    },
                ],
            },
            r#"{"cursor":"3jzfcijpj2z2d","repos":[{"$type":"com.atproto.space.defs#repoWrite","repo":"did:plc:alice","repoRev":"3jzfcijpj2z2b","data":{"$bytes":"AQID"},"spaceRev":"3jzfcijpj2z2c"},{"$type":"com.atproto.space.defs#repoRemoved","repo":"did:plc:bob","spaceRev":"3jzfcijpj2z2d"}]}"#,
        );
    }

    #[test]
    fn beta_confirm_registration_and_notify_space_update_roundtrip() {
        let beta_space = "at:space/did:plc:auth/com.example.forum/self";
        roundtrip(
            &ConfirmRegistrationInput {
                space: beta_space.to_string(),
                token: "tok-1".to_string(),
                challenge: "chal-1".to_string(),
            },
            r#"{"space":"at:space/did:plc:auth/com.example.forum/self","token":"tok-1","challenge":"chal-1"}"#,
        );
        roundtrip(
            &ConfirmRegistrationOutput {
                challenge: "chal-1".to_string(),
            },
            r#"{"challenge":"chal-1"}"#,
        );
        roundtrip(
            &NotifySpaceUpdateInput {
                space: beta_space.to_string(),
                token: "tok-1".to_string(),
                update: SpaceUpdateEvent::RepoWrite {
                    repo: "did:plc:alice".to_string(),
                    repo_rev: "3jzfcijpj2z2b".to_string(),
                    data: vec![1, 2, 3],
                    space_rev: "3jzfcijpj2z2c".to_string(),
                    prev_space_rev: Some("3jzfcijpj2z2a".to_string()),
                },
            },
            r#"{"space":"at:space/did:plc:auth/com.example.forum/self","token":"tok-1","update":{"$type":"com.atproto.space.defs#repoWrite","repo":"did:plc:alice","repoRev":"3jzfcijpj2z2b","data":{"$bytes":"AQID"},"spaceRev":"3jzfcijpj2z2c","prevSpaceRev":"3jzfcijpj2z2a"}}"#,
        );
        roundtrip(
            &NotifySpaceUpdateInput {
                space: beta_space.to_string(),
                token: "tok-1".to_string(),
                update: SpaceUpdateEvent::RepoRemoved {
                    repo: "did:plc:bob".to_string(),
                    space_rev: "3jzfcijpj2z2d".to_string(),
                    prev_space_rev: None,
                },
            },
            r#"{"space":"at:space/did:plc:auth/com.example.forum/self","token":"tok-1","update":{"$type":"com.atproto.space.defs#repoRemoved","repo":"did:plc:bob","spaceRev":"3jzfcijpj2z2d"}}"#,
        );
        roundtrip(
            &NotifySpaceUpdateInput {
                space: beta_space.to_string(),
                token: "tok-1".to_string(),
                update: SpaceUpdateEvent::RegistrationExpired {
                    space_rev: Some("3jzfcijpj2z2e".to_string()),
                },
            },
            r#"{"space":"at:space/did:plc:auth/com.example.forum/self","token":"tok-1","update":{"$type":"com.atproto.space.notifySpaceUpdate#registrationExpired","spaceRev":"3jzfcijpj2z2e"}}"#,
        );
        roundtrip(
            &NotifySpaceUpdateInput {
                space: beta_space.to_string(),
                token: "tok-1".to_string(),
                update: SpaceUpdateEvent::RegistrationExpired { space_rev: None },
            },
            r#"{"space":"at:space/did:plc:auth/com.example.forum/self","token":"tok-1","update":{"$type":"com.atproto.space.notifySpaceUpdate#registrationExpired"}}"#,
        );
        roundtrip(
            &NotifySpaceUpdateInput {
                space: beta_space.to_string(),
                token: "tok-1".to_string(),
                update: SpaceUpdateEvent::SpaceDeleted,
            },
            r#"{"space":"at:space/did:plc:auth/com.example.forum/self","token":"tok-1","update":{"$type":"com.atproto.space.notifySpaceUpdate#spaceDeleted"}}"#,
        );
    }

    #[test]
    fn a_beta_hosts_answers_parse_without_the_alphas_fields() {
        let space = "at:space/did:plc:auth/com.example.forum/main";
        let body = serde_json::json!({ "space": space });
        let info: SpaceInfo = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(info.space, space);
        let created: CreateSpaceOutput = serde_json::from_value(body).unwrap();
        assert_eq!(created.space, space);
        assert_eq!(created.uri, "");
    }

    /// We are a beta host, so we write what the lexicon declares and nothing
    /// else: an answer carrying both `space` and the alpha `uri` reads as a
    /// host a strict client cannot place.
    #[test]
    fn create_space_answers_only_the_declared_space() {
        let created = CreateSpaceOutput {
            uri: String::new(),
            space: "at:space/did:plc:auth/com.example.forum/main".to_string(),
        };
        assert_eq!(
            serde_json::to_string(&created).unwrap(),
            r#"{"space":"at:space/did:plc:auth/com.example.forum/main"}"#
        );
    }
}
