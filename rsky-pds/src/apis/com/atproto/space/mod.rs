//! `com.atproto.space.*` routes: the repo-host, space-host, and PDS method
//! groups of the permissioned-data proposal.

use crate::account_manager::AccountManager;
use crate::actor_store::blobstore::BlobstoreFactory;
use crate::actor_store::space::commit::{sign_commit, to_lexicon};
use crate::actor_store::space::{
    blob_refs_in_record, oplog_window, SpaceCommitResult, SpaceStore, SpaceStoreError, SpaceWrite,
    Subscriber, WriterAdvance,
};
use crate::actor_store::{ActorStore, ActorStoreReader};
use crate::apis::com::atproto::repo::assert_repo_availability;
use crate::apis::ApiError;
use crate::config::ServerConfig;
use crate::space_auth::{
    mint_space_service_token, session_permits, NOTIFY_SPACE_DELETED_LXM, NOTIFY_WRITE_LXM,
};
use crate::space_scope::{ManageOp, SpaceRequest};
use anyhow::Result;
use rocket::State;
use rsky_lexicon::com::atproto::space::CommitMeta;
use rsky_space::space_id::SpaceId;
use secp256k1::Keypair;

pub mod apply_writes;
pub mod authorize_space_sync;
pub mod clear_records;
pub mod create_record;
pub mod create_space;
pub mod delete_record;
pub mod delete_space;
pub mod delivery;
pub mod export_space_meta;
pub mod get_blob;
pub mod get_delegation_token;
pub mod get_latest_commit;
pub mod get_record;
pub mod get_repo;
pub mod get_repo_state;
pub mod get_space;
pub mod get_space_credential;
pub mod host;
pub mod import_repo;
pub mod import_space_meta;
pub mod kem;
pub mod list_blobs;
pub mod list_records;
pub mod list_repo_ops;
pub mod list_repos;
pub mod list_spaces;
pub mod list_writers;
pub mod notify_credential_revoked;
pub mod notify_space_deleted;
pub mod notify_write;
pub mod publish;
pub mod put_record;
pub mod register_notify;
pub mod remove_writer;
pub mod space_update;
pub mod unregister_notify;
pub mod update_space;

/// How long a notify registration (explicit or auto) stays live.
pub const NOTIFY_REGISTRATION_TTL_SECS: i64 = 7 * 24 * 3600;

pub fn notify_expiry() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now() + chrono::Duration::seconds(NOTIFY_REGISTRATION_TTL_SECS)
}

pub fn format_expiry(expiry: &chrono::DateTime<chrono::Utc>) -> String {
    expiry.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// Log-and-500 for local failures (missing key material, storage faults)
/// that a healthy instance never produces.
pub fn internal_error<E: std::fmt::Display>(context: &'static str) -> impl FnOnce(E) -> ApiError {
    move |error| {
        tracing::error!("{context}: {error}");
        ApiError::RuntimeError
    }
}

/// An import's archive body, refused as too large when it runs past `limit`
/// bytes: a STAR archive has no end marker, so one cut at the limit could
/// decode as a complete archive.
pub async fn read_archive(body: rocket::data::Data<'_>, limit: usize) -> Result<Vec<u8>, ApiError> {
    let bytes = body
        .open((limit as u64).into())
        .into_bytes()
        .await
        .map_err(|_| ApiError::RuntimeError)?;
    if !bytes.is_complete() {
        return Err(ApiError::PayloadTooLarge);
    }
    Ok(bytes.into_inner())
}

pub fn parse_space_uri(space: &str) -> Result<SpaceId, ApiError> {
    SpaceId::parse(space)
        .map_err(|_| ApiError::InvalidRequest(format!("invalid space uri: {space}")))
}

/// The refusal for an account whose actor store cannot be opened. A route's
/// own caller always has one, so this is a named function rather than a
/// closure at each call site.
pub fn repo_not_found(error: anyhow::Error) -> ApiError {
    ApiError::BadRequest("RepoNotFound".to_string(), error.to_string())
}

pub fn space_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<SpaceStoreError>() {
        Some(SpaceStoreError::SpaceNotFound(_)) => {
            ApiError::BadRequest("SpaceNotFound".to_string(), error.to_string())
        }
        // Declared beside SpaceNotFound and distinct from it: the space is
        // here, this account just has nothing in it yet. The reference throws
        // this one from `listRepoOps.ts:56`.
        Some(SpaceStoreError::RepoNotFound(_)) => {
            ApiError::BadRequest("RepoNotFound".to_string(), error.to_string())
        }
        Some(SpaceStoreError::SpaceDeleted(_)) => {
            ApiError::BadRequest("SpaceDeleted".to_string(), error.to_string())
        }
        // The name applyWrites declares, and the one the reference throws.
        Some(SpaceStoreError::RecordExists(_)) => {
            ApiError::BadRequest("RecordAlreadyExists".to_string(), error.to_string())
        }
        Some(SpaceStoreError::RecordNotFound(_)) => ApiError::RecordNotFound,
        Some(SpaceStoreError::HistoryUnavailable) => {
            ApiError::BadRequest("HistoryUnavailable".to_string(), error.to_string())
        }
        Some(SpaceStoreError::InvalidSwap(_)) => {
            ApiError::BadRequest("InvalidSwap".to_string(), error.to_string())
        }
        Some(SpaceStoreError::MemberNotFound(_)) => {
            ApiError::BadRequest("MemberNotFound".to_string(), error.to_string())
        }
        Some(SpaceStoreError::InvalidCursor(_)) => {
            ApiError::BadRequest("InvalidCursor".to_string(), error.to_string())
        }
        None => {
            tracing::error!("space route error: {error}");
            ApiError::RuntimeError
        }
    }
}

/// Space-definition errors: a conflicting `createSpace` is a
/// `SpaceAlreadyExists`, everything else maps like a repo error.
pub fn space_def_error(error: anyhow::Error) -> ApiError {
    match error.downcast_ref::<SpaceStoreError>() {
        Some(SpaceStoreError::RecordExists(_)) => ApiError::BadRequest(
            "SpaceAlreadyExists".to_string(),
            "a space with this type and key already exists".to_string(),
        ),
        _ => space_error(error),
    }
}

/// Space-management procedures run on the space authority's own account:
/// the caller must be the authority, and their session must carry the
/// relevant `manage` scope.
pub fn require_manage(
    credentials: &crate::auth_verifier::Credentials,
    did: &str,
    space: &SpaceId,
    op: ManageOp,
) -> Result<(), ApiError> {
    if space.authority != did {
        return Err(ApiError::AuthRequiredError(
            "only the space authority may manage a space".to_string(),
        ));
    }
    if !session_permits(credentials, did, space, &SpaceRequest::Manage(op)) {
        return Err(ApiError::AuthRequiredError(
            "session does not cover managing this space".to_string(),
        ));
    }
    Ok(())
}

/// `listMembers`-style queries accept a `read_self` grant from the space
/// authority rather than a manage scope.
pub fn require_read_self(
    credentials: &crate::auth_verifier::Credentials,
    did: &str,
    space: &SpaceId,
) -> Result<(), ApiError> {
    if space.authority != did {
        return Err(ApiError::AuthRequiredError(
            "only the space authority may read this space's management state".to_string(),
        ));
    }
    if !session_permits(
        credentials,
        did,
        space,
        &SpaceRequest::ReadSelf { collection: None },
    ) {
        return Err(ApiError::AuthRequiredError(
            "session does not cover reading this space".to_string(),
        ));
    }
    Ok(())
}

/// Resolve the caller's keypair for signed notifications.
pub async fn actor_keypair(
    actor_store: &ActorStore,
    did: &str,
) -> Result<secp256k1::Keypair, ApiError> {
    actor_store
        .keypair(did)
        .await
        .map_err(internal_error("missing actor keypair"))
}

/// A write names the repo it targets, which must be the authenticated one:
/// there is no delegated writing into someone else's permissioned repo.
pub fn require_repo_matches_subject(repo: &str, subject: &str) -> Result<(), ApiError> {
    if repo == subject {
        Ok(())
    } else {
        Err(ApiError::InvalidRequest(
            "repo must equal the authenticated subject".to_string(),
        ))
    }
}

/// Open a read handle on a locally hosted, available repo.
pub async fn open_local_repo(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    account_manager: &AccountManager,
    did: &str,
    is_user_or_admin: bool,
) -> Result<ActorStoreReader, ApiError> {
    // Named as public sync names it: RepoNotFound, RepoTakendown or
    // RepoDeactivated (0016 beta, §Takedowns).
    assert_repo_availability(did, is_user_or_admin, account_manager).await?;
    let reader = actor_store
        .read(
            did.to_string(),
            blobstore_factory.blobstore(did.to_string()),
        )
        .await
        .map_err(repo_not_found)?;
    Ok(reader)
}

/// Sign the current commit for a repo at serve time.
pub async fn serve_commit(
    reader: &ActorStoreReader,
    space_uri: &str,
) -> Result<rsky_lexicon::com::atproto::space::SignedCommit, ApiError> {
    let state = reader
        .space
        .live_repo_state(space_uri)
        .await
        .map_err(space_error)?;
    let keypair = reader
        .keypair()
        .await
        .map_err(internal_error("missing actor keypair"))?;
    let commit = sign_commit(&keypair, space_uri, &reader.did, &state.rev, &state.hash())
        .map_err(internal_error("commit signing failed"))?;
    Ok(to_lexicon(&commit))
}

pub fn commit_meta(commit: &SpaceCommitResult) -> CommitMeta {
    CommitMeta {
        rev: commit.rev.clone(),
        hash: hex::encode(commit.hash),
    }
}

/// `SpaceDeleted` renamed `SpaceNotFound`, for the methods whose lexicons
/// declare only the latter.
fn deleted_as_not_found(error: ApiError) -> ApiError {
    match error {
        ApiError::BadRequest(name, message) if name == "SpaceDeleted" => {
            ApiError::BadRequest("SpaceNotFound".to_string(), message)
        }
        other => other,
    }
}

/// Apply writes to the caller's repo in a space, then fan out best-effort
/// write notifications (spec §Write notifications).
pub async fn apply_space_writes(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    server_config: &State<ServerConfig>,
    account_manager: &AccountManager,
    did: &str,
    space: &SpaceId,
    writes: Vec<SpaceWrite>,
) -> Result<SpaceCommitResult, ApiError> {
    // The authority may not write into a space it never created. The
    // reference refuses this in `ensureRepo`
    // (`packages/pds/src/actor-store/space/transactor.ts:452`), and the guard
    // there is narrow in the same way: it fires only when the writer is the
    // space's own authority. A member writing into someone else's space
    // legitimately starts with an empty repo, so this must not reach that
    // case.
    //
    // Without it the write succeeds and leaves a `space_repo` row with no
    // `space_def` behind it. That orphan is invisible to `getSpace` and
    // `authorizeSpaceSync`, which resolve through the definition, while
    // `listSpaces` still advertises it from its own `space_repo` arm -- so
    // the account is told it has a space that nothing else will serve.
    //
    // A deleted space answers the same name: the write lexicons declare only
    // `SpaceNotFound`, and `ensureRepo` makes no distinction either.
    if did == space.authority {
        host::local_space_def(actor_store, blobstore_factory, space)
            .await
            .map_err(deleted_as_not_found)?;
    }
    let transactor = actor_store
        .transact(
            did.to_string(),
            blobstore_factory.blobstore(did.to_string()),
        )
        .await
        .map_err(repo_not_found)?;
    let blob_refs: Vec<(String, String)> = writes
        .iter()
        .flat_map(|write| match write {
            SpaceWrite::Create { value, .. } | SpaceWrite::Update { value, .. } => {
                blob_refs_in_record(value)
            }
            SpaceWrite::Delete { .. } => Vec::new(),
        })
        .collect();
    let commit = transactor
        .space
        .apply_writes(space, writes, oplog_window())
        .await
        .map_err(space_error)?;
    // Promote referenced blobs out of temp storage, like the public write
    // path. Unparseable refs are skipped: they can never be fetched.
    for (blob_cid, mime_type) in blob_refs {
        let Ok(cid) = <lexicon_cid::Cid as std::str::FromStr>::from_str(&blob_cid) else {
            continue;
        };
        transactor
            .blob
            .verify_blob_and_make_permanent(rsky_repo::types::PreparedBlobRef {
                cid,
                mime_type,
                constraints: rsky_repo::types::BlobConstraint {
                    max_size: None,
                    accept: None,
                },
            })
            .await
            .map_err(|error| ApiError::BadRequest("BlobNotFound".to_string(), error.to_string()))?;
    }
    notify_after_write(
        actor_store,
        blobstore_factory,
        server_config,
        account_manager,
        transactor.keypair,
        transactor.space.clone(),
        did,
        space,
        &commit,
    )
    .await;
    Ok(commit)
}

/// The policy of a space whose authority is hosted here.
async fn local_space_policy(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    server_config: &State<ServerConfig>,
    space: &SpaceId,
) -> Result<rsky_space_host::policy::Policy, ApiError> {
    let (def, space_store, keypair) =
        host::local_space_def(actor_store, blobstore_factory, space).await?;
    let signer = rsky_space_host::signing::Signer::from_secret(
        secp256k1::SecretKey::from_slice(&keypair.secret_bytes())
            .expect("actor key is a valid secret"),
    );
    host::def_policy(
        &def,
        &space_store,
        signer,
        &space.authority,
        &server_config.identity.plc_url,
    )
    .await
}

/// Whether the space's policy authorizes `did` to write, as the authority
/// decides it for a remote writer's `notifyWrite`. Fails closed: a space that
/// cannot be loaded, or a managing app that cannot be asked, authorizes no one.
async fn writer_authorized(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    server_config: &State<ServerConfig>,
    space: &SpaceId,
    did: &str,
) -> bool {
    let Ok(policy) = local_space_policy(actor_store, blobstore_factory, server_config, space).await
    else {
        return false;
    };
    policy
        .authorizes(
            &space.uri(),
            Some(did),
            rsky_lexicon::com::atproto::managedspace::Access::Write,
            None,
        )
        .await
        .unwrap_or(false)
}

/// Whether the space's authority is hosted here: its store is here, and its
/// account is active here or its DID document still names this host. An
/// account that moved to another host leaves its store here, deactivated; its
/// spaces are the new host's then. Only a deactivated (or taken-down) account
/// costs a DID document lookup, and one that cannot be resolved stays here.
pub async fn authority_hosted_here(
    actor_store: &State<ActorStore>,
    account_manager: &AccountManager,
    server_config: &State<ServerConfig>,
    authority: &str,
) -> bool {
    if !actor_store.exists(authority).await.unwrap_or(false) {
        return false;
    }
    if crate::apis::com::atproto::repo::assert_repo_availability(authority, false, account_manager)
        .await
        .is_ok()
    {
        return true;
    }
    match resolve_space_host_endpoint(&server_config.identity.plc_url, authority).await {
        Ok(endpoint) => {
            endpoint.trim_end_matches('/') == server_config.service.public_url.trim_end_matches('/')
        }
        Err(_) => true,
    }
}

/// Update the writer set and queue notifyWrite deliveries. The authority's
/// space host is auto-registered as a subscriber on the first write into a
/// shared space; an authority hosted here is updated in place instead.
#[allow(clippy::too_many_arguments)]
pub async fn notify_after_write(
    actor_store: &State<ActorStore>,
    blobstore_factory: &State<BlobstoreFactory>,
    server_config: &State<ServerConfig>,
    account_manager: &AccountManager,
    keypair: Keypair,
    own_space_store: SpaceStore,
    did: &str,
    space: &SpaceId,
    commit: &SpaceCommitResult,
) {
    // Two legs with different issuers: registrations held by the authority
    // (syncers) get leg 2 signed by the authority; registrations held by the
    // writing repo (the auto-registered space host) get leg 1 signed by the
    // writer.
    let mut host_subscribers: Vec<Subscriber> = Vec::new();
    let mut repo_subscribers: Vec<Subscriber> = Vec::new();
    let mut authority_keypair: Option<Keypair> = None;
    // Where the update sits in the space's sequence, when the authority is
    // hosted here and so assigns it; leg 2 carries it to syncers.
    let mut advance: Option<WriterAdvance> = None;
    let now = rsky_common::now();
    let authority_here = authority_hosted_here(
        actor_store,
        account_manager,
        server_config,
        &space.authority,
    )
    .await;
    // The authority's view of the space: writer set + registered syncers.
    if authority_here {
        match actor_store
            .read(
                space.authority.clone(),
                blobstore_factory.blobstore(space.authority.clone()),
            )
            .await
        {
            Ok(authority_reader) => {
                // A writer on this host is held to the space's write axis as
                // a remote writer's `notifyWrite` is (`notify_write.rs`):
                // tracked, and forwarded to syncers, only when the policy
                // authorizes the write. Without this, a write into a personal
                // space or a members-only one by any account on the
                // authority's own host joined its writer set.
                let authorized = did == space.authority
                    || writer_authorized(actor_store, blobstore_factory, server_config, space, did)
                        .await;
                if authorized {
                    advance = authority_reader
                        .space
                        .upsert_writer(
                            &space.uri(),
                            did,
                            &commit.rev,
                            Some(hex::encode(commit.hash)),
                        )
                        .await
                        .inspect_err(space_update::warn_store_fault)
                        .ok()
                        .flatten();
                    if let Some(advance) = &advance {
                        space_update::notify_registered_syncers(
                            &authority_reader.space,
                            space,
                            space_update::SpaceUpdate::RepoWrite {
                                repo: did.to_string(),
                                repo_rev: commit.rev.clone(),
                                data: commit.hash.to_vec(),
                                space_rev: advance.space_rev.clone(),
                                prev_space_rev: advance.prev_space_rev.clone(),
                            },
                        )
                        .await;
                    }
                    host_subscribers.extend(
                        authority_reader
                            .space
                            .host_notify_endpoints(&space.uri(), &now)
                            .await
                            .inspect_err(space_update::warn_store_fault)
                            .unwrap_or_default(),
                    );
                } else {
                    tracing::debug!(space = %space.uri(), %did, "write by an unauthorized writer not tracked");
                }
                match authority_reader.keypair().await {
                    Ok(kp) => authority_keypair = Some(kp),
                    Err(error) => tracing::warn!(%error, "missing authority keypair"),
                }
            }
            Err(error) => tracing::warn!(%error, "failed to open authority store"),
        }
    }
    match own_space_store
        .repo_notify_endpoints(&space.uri(), &now)
        .await
    {
        Ok(repo_endpoints) => repo_subscribers.extend(repo_endpoints),
        Err(error) => tracing::warn!(%error, "failed to load repo notify registrations"),
    }
    host_subscribers.sort_by(|a, b| a.endpoint.cmp(&b.endpoint));
    host_subscribers.dedup_by(|a, b| a.endpoint == b.endpoint);
    repo_subscribers.sort_by(|a, b| a.endpoint.cmp(&b.endpoint));
    repo_subscribers.dedup_by(|a, b| a.endpoint == b.endpoint);
    repo_subscribers.retain(|s| !host_subscribers.iter().any(|h| h.endpoint == s.endpoint));

    let remote_authority = space.authority != did && !authority_here;
    let ctx = NotifyWriteTask {
        keypair,
        authority_keypair,
        own_space_store,
        did: did.to_string(),
        space: space.clone(),
        rev: commit.rev.clone(),
        data: commit.hash.to_vec(),
        advance,
        host_subscribers,
        repo_subscribers,
        plc_url: server_config.identity.plc_url.clone(),
        auto_register_authority: remote_authority,
    };
    actor_store
        .background_queue
        .add(async move { ctx.run().await });
}

struct NotifyWriteTask {
    keypair: Keypair,
    authority_keypair: Option<Keypair>,
    own_space_store: SpaceStore,
    did: String,
    space: SpaceId,
    rev: String,
    /// The commit `data` after the write: `sha256` of the LtHash state.
    data: Vec<u8>,
    advance: Option<WriterAdvance>,
    host_subscribers: Vec<Subscriber>,
    repo_subscribers: Vec<Subscriber>,
    plc_url: String,
    auto_register_authority: bool,
}

impl NotifyWriteTask {
    async fn run(mut self) -> Result<()> {
        if self.auto_register_authority {
            match resolve_space_host_endpoint(&self.plc_url, &self.space.authority).await {
                Ok(endpoint) => {
                    // The authority is the audience for leg 1, and it is the
                    // one identity here that is known without being told.
                    let subscriber = Subscriber {
                        endpoint,
                        service: Some(self.space.authority.clone()),
                    };
                    let expires_at = format_expiry(&notify_expiry());
                    if let Err(error) = self
                        .own_space_store
                        .register_repo_notify(&self.space.uri(), &subscriber, &expires_at)
                        .await
                    {
                        tracing::warn!(%error, "failed to auto-register space host");
                    }
                    if !self
                        .repo_subscribers
                        .iter()
                        .any(|s| s.endpoint == subscriber.endpoint)
                    {
                        self.repo_subscribers.push(subscriber);
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, authority = %self.space.authority,
                        "could not resolve space host for auto-registration");
                }
            }
        }
        // Serialize the typed input rather than hand-building the JSON, so the
        // wire field names cannot drift from the lexicon (`repo`, `repoRev`,
        // `data`).
        let notice = rsky_lexicon::com::atproto::space::NotifyWriteInput {
            space: self.space.uri(),
            repo: self.did.clone(),
            rev: self.rev.clone(),
            data: Some(self.data.clone()),
            ..Default::default()
        };
        // Leg 1: the writing repo's host tells the space host the repo
        // advanced, issued by the writer: the 0016 beta's notifyRepoUpdate,
        // or notifyWrite to an alpha host, retried with backoff
        // (`delivery.rs`).
        for subscriber in &self.repo_subscribers {
            delivery::spawn_write_notice(
                self.keypair,
                self.did.clone(),
                subscriber
                    .service
                    .clone()
                    .unwrap_or_else(|| self.space.authority.clone()),
                subscriber.endpoint.clone(),
                self.space.clone(),
                self.rev.clone(),
                self.data.clone(),
            );
        }
        // Leg 2: the space host forwards to registered syncers, issued by the
        // authority. Only populated when the authority is hosted here. It also
        // carries the space's sequence, so a syncer can tell when it missed a
        // notice.
        if !self.host_subscribers.is_empty() {
            if let Some(authority_keypair) = &self.authority_keypair {
                let forward = rsky_lexicon::com::atproto::space::NotifyWriteInput {
                    space_rev: self.advance.as_ref().map(|a| a.space_rev.clone()),
                    prev_space_rev: self.advance.as_ref().and_then(|a| a.prev_space_rev.clone()),
                    ..notice
                };
                let forward = syncer_notice_body(&forward);
                deliver_notifications(
                    authority_keypair,
                    &self.space.authority,
                    &self.space.authority,
                    NOTIFY_WRITE_LXM,
                    &self.host_subscribers,
                    &forward,
                )
                .await;
            } else {
                tracing::warn!(space = %self.space.uri(),
                    "leg-2 notifications skipped: no authority keypair");
            }
        }
        Ok(())
    }
}

/// Resolve the authority's `#atproto_pds` service endpoint, falling
/// back to its `#atproto_space_host` endpoint (spec §Space authority).
pub async fn resolve_space_host_endpoint(plc_url: &str, authority: &str) -> Result<String> {
    use rsky_identity::did::did_resolver::DidResolver;
    use rsky_identity::types::{DidResolverOpts, MemoryCache};
    use std::sync::Arc;

    let resolver = DidResolver::new(DidResolverOpts {
        timeout: None,
        plc_url: Some(plc_url.to_string()),
        did_cache: Arc::new(MemoryCache::new(None, None)),
    });
    let doc = resolver
        .ensure_resolve(&authority.to_string(), None)
        .await?;
    let services = doc
        .service
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("no services in DID document for {authority}"))?;
    for fragment in ["atproto_pds", "atproto_space_host"] {
        if let Some(service) = services
            .iter()
            .find(|s| s.id.rsplit_once('#').map(|(_, f)| f) == Some(fragment) || s.id == fragment)
        {
            return Ok(service.service_endpoint.clone());
        }
    }
    anyhow::bail!("no space host endpoint in DID document for {authority}")
}

/// The `notifyWrite` body a space host forwards to its registered syncers
/// (leg 2): the notice under its current field names, plus `rev` beside
/// `repoRev`.
///
/// `rev` is `repoRev`'s name before the 2026-10-01 spaces alpha. Syncers built
/// before then require it and refuse a notice without it -- among them the
/// rsky-daemon Acorn deploys. Current syncers read `repoRev`;
/// `NotifyWriteInput` accepts a body carrying both. Leg 1, to space hosts, is
/// unchanged.
pub fn syncer_notice_body(
    notice: &rsky_lexicon::com::atproto::space::NotifyWriteInput,
) -> serde_json::Value {
    let mut body = serde_json::to_value(notice).expect("NotifyWriteInput serializes");
    body["rev"] = serde_json::Value::String(notice.rev.clone());
    body
}

/// POST a signed, method-bound notification to each subscriber, best-effort.
///
/// Each delivery is addressed to the subscriber that registered
/// (proposals#100), which is what lets the receiver verify the call was meant
/// for it. `fallback_aud` covers subscribers registered before the amendment,
/// which named an endpoint and no identity.
pub async fn deliver_notifications(
    keypair: &Keypair,
    iss: &str,
    fallback_aud: &str,
    lxm: &str,
    subscribers: &[Subscriber],
    body: &serde_json::Value,
) {
    let client = crate::outbound::client()
        .builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .expect("reqwest client");
    for subscriber in subscribers {
        let aud = subscriber.service.as_deref().unwrap_or(fallback_aud);
        let token = match mint_space_service_token(keypair, iss, aud, lxm) {
            Ok(token) => token,
            Err(error) => {
                tracing::warn!(%error, "failed to mint notification token");
                return;
            }
        };
        let url = format!("{}/xrpc/{lxm}", subscriber.endpoint.trim_end_matches('/'));
        let url = match crate::outbound::client().checked(&url) {
            Ok(url) => url,
            Err(refused) => {
                tracing::warn!(%refused, "notification endpoint refused");
                continue;
            }
        };
        match client
            .post(url.clone())
            .bearer_auth(token)
            .json(body)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {
                tracing::debug!(%url, "notification delivered");
            }
            Ok(response) => {
                tracing::debug!(%url, status = %response.status(), "notification rejected");
            }
            Err(error) => {
                tracing::debug!(%url, %error, "notification delivery failed");
            }
        }
    }
}

/// Queue best-effort notifySpaceDeleted deliveries (spec §Space deletion).
pub fn queue_space_deleted_notifications(
    actor_store: &State<ActorStore>,
    keypair: Keypair,
    authority: String,
    space_uri: String,
    endpoints: Vec<Subscriber>,
) {
    actor_store.background_queue.add(async move {
        let body = serde_json::json!({ "space": space_uri });
        deliver_notifications(
            &keypair,
            &authority,
            &authority,
            NOTIFY_SPACE_DELETED_LXM,
            &endpoints,
            &body,
        )
        .await;
        Ok(())
    });
}

/// Basic rkey/skey syntax check (charset shared with public record keys).
pub fn valid_key_part(part: &str, max_len: usize) -> bool {
    !part.is_empty()
        && part.len() <= max_len
        && part != "."
        && part != ".."
        && part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '~'))
}

/// Readies a space record as `prepare_create` / `prepare_update` ready a
/// public one: a record without `$type` is given its collection's and,
/// unless `validate` is false, one whose `$type` is not its collection is
/// refused. The reference PDS runs space records through the same checks.
/// What `createRecord` and `putRecord` will take for one record.
///
/// The reference sets `jsonLimit: 1_000_000` on both routes
/// (`packages/pds/src/api/com/atproto/space/createRecord.ts:35`,
/// `putRecord.ts:33`). Ours was Rocket's default body limit of 1 MiB --
/// 1,048,576 -- which nobody chose for space records, leaving a band where a
/// record is writable here and refused there.
///
/// The reference counts the whole request body; this counts the record. The
/// envelope `createRecord` adds around it (`space`, `repo`, `collection`,
/// `rkey`) is a few hundred bytes, so at the very top of the range this is
/// still marginally the more permissive of the two. Counting the record is
/// what makes the number mean the same thing on both sides for the part that
/// travels: a record moves between hosts inside a STAR archive, where no
/// request envelope goes with it.
pub const MAX_RECORD_BYTES: usize = 1_000_000;

pub fn prepare_space_record(
    collection: &str,
    mut record: serde_json::Value,
    validate: Option<bool>,
) -> Result<serde_json::Value, ApiError> {
    // Before anything else, as the reference's limit is applied before its
    // handler runs.
    let size = serde_json::to_vec(&record)
        .map(|bytes| bytes.len())
        .unwrap_or(usize::MAX);
    if size > MAX_RECORD_BYTES {
        return Err(ApiError::InvalidRequest(format!(
            "record is {size} bytes, over the {MAX_RECORD_BYTES} byte limit"
        )));
    }
    let Some(fields) = record.as_object_mut() else {
        return Err(ApiError::InvalidRequest(
            "record must be an object".to_string(),
        ));
    };
    fields
        .entry("$type")
        .or_insert_with(|| serde_json::Value::String(collection.to_string()));
    if validate.unwrap_or(true) {
        match fields.get("$type").and_then(|value| value.as_str()) {
            None => return Err(ApiError::InvalidRequest("No $type provided".to_string())),
            Some(record_type) if record_type != collection => {
                return Err(ApiError::InvalidRequest(format!(
                    "Invalid $type: expected {collection}, got {record_type}"
                )))
            }
            Some(_) => {}
        }
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unopenable_store_is_repo_not_found() {
        assert!(matches!(
            repo_not_found(anyhow::anyhow!("no store for did:plc:gone")),
            ApiError::BadRequest(name, message)
                if name == "RepoNotFound" && message == "no store for did:plc:gone"
        ));
    }

    #[test]
    fn repo_must_be_the_authenticated_subject() {
        assert!(require_repo_matches_subject("did:plc:a", "did:plc:a").is_ok());
        let error = require_repo_matches_subject("did:plc:b", "did:plc:a").unwrap_err();
        assert!(matches!(error, ApiError::InvalidRequest(_)));
    }

    #[test]
    fn syncer_notices_also_carry_the_pre_alpha_rev() {
        use rsky_lexicon::com::atproto::space::NotifyWriteInput;
        let notice = NotifyWriteInput {
            space: "at://did:plc:auth/space/com.example.forum/self".to_string(),
            repo: "did:plc:writer".to_string(),
            rev: "3jzfcijpj2z2c".to_string(),
            data: Some(vec![1, 2, 3]),
            space_rev: Some("3jzfcijpj2z2d".to_string()),
            prev_space_rev: None,
        };
        let body = syncer_notice_body(&notice);
        assert_eq!(body["repoRev"], "3jzfcijpj2z2c");
        assert_eq!(body["rev"], "3jzfcijpj2z2c");
        assert_eq!(body["spaceRev"], "3jzfcijpj2z2d");
        // A current syncer reads the body back as the notice it was.
        let read: NotifyWriteInput = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(read, notice);

        // A syncer built before the rename: `rev` required, `repoRev` unknown.
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct PreAlphaNotice {
            space: String,
            repo: String,
            rev: String,
        }
        let old: PreAlphaNotice = serde_json::from_value(body).unwrap();
        assert_eq!(old.rev, "3jzfcijpj2z2c");
    }
}
