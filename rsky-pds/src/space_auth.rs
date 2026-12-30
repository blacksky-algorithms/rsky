//! Auth for permissioned-data routes: space-credential verification, what a
//! session's scopes let it do, delegation-token minting, and the actor-key
//! service tokens used for write notifications.
//!
//! Every route a session may call evaluates it through [`session_permits`].
//! Route-level ownership checks come on top: a session reads the caller's own
//! repo and writes under the caller's own authorship, and reading the rest of
//! a space always takes a space credential.

use crate::account_manager::AccountManager;
use crate::actor_store::ActorStore;
use crate::apis::ApiError;
use crate::auth_verifier::{
    access_check, bearer_token_from_req, dpop_token_from_req, may_use_spaces, AdminToken,
    AuthError, AuthScope, Credentials,
};
use crate::rate_limits::{Caller, Limit, RateLimits};
use crate::space_scope::{self, SpaceRequest, SpaceScope};
use crate::SharedIdResolver;
use anyhow::{bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome, Request};
use rocket::State;
use rsky_common::get_random_str;
use rsky_common::get_verification_material;
use rsky_crypto::utils::encode_did_key;
use rsky_identity::did::atproto_data::get_did_key_from_multibase;
use rsky_oauth::dpop::{DpopManager, InMemoryReplayStore};
use rsky_space::credential::{
    self, JwtHeader, SpaceClaims, CREDENTIAL_TYP, DELEGATION_TTL_SECS, DELEGATION_TYP,
};
use rsky_space::http_signature;
use rsky_space::space_id::SpaceId;
use rsky_space_host::attestation::replay_key;
use rsky_syntax::did::ensure_valid_did;
use secp256k1::{Keypair, Message};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

/// DPoP verification for the space surface.
///
/// Its own manager rather than the OAuth provider's: space credentials are not
/// OAuth tokens, and issuance does not challenge with nonces, so a proof
/// arrives without one. The replay store is what makes a proof single-use.
pub struct SharedSpaceDpop {
    pub dpop: DpopManager,
}

impl Default for SharedSpaceDpop {
    fn default() -> Self {
        Self {
            dpop: DpopManager::new(None, Box::new(InMemoryReplayStore::default())),
        }
    }
}

fn dpop_request_uri(req: &Request) -> Result<String> {
    let Some(cfg) = req.rocket().state::<crate::config::ServerConfig>() else {
        bail!("server config is not available")
    };
    Ok(format!("{}{}", cfg.service.public_url, req.uri()))
}

async fn check_space_proof(
    req: &Request<'_>,
    access_token: Option<&str>,
) -> Result<rsky_oauth::dpop::DpopProof> {
    let shared = req
        .guard::<&State<SharedSpaceDpop>>()
        .await
        .expect("SharedSpaceDpop managed");
    let uri = dpop_request_uri(req)?;
    let headers: Vec<String> = req.headers().get("dpop").map(String::from).collect();
    let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
    let proof = shared
        .dpop
        .check_proof(
            &rsky_oauth::dpop::DpopRequest {
                method: req.method().as_str(),
                uri: &uri,
                dpop_headers: &refs,
                access_token,
            },
            None,
            now_secs(),
        )
        .await
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    proof.ok_or_else(|| anyhow::anyhow!("missing DPoP proof"))
}

/// The thumbprint a credential minted for this request must be bound to.
///
/// Taken from the verified proof's own key, never from a request field: a
/// field is an assertion anyone holding a delegation token can make about a
/// key someone else controls. The proof carries no `ath`, because a delegation
/// token is a grant rather than an access token.
pub async fn verify_issuance_proof(req: &Request<'_>) -> Result<String> {
    Ok(check_space_proof(req, None).await?.jkt)
}

/// Confirm the presenter holds the key the credential is bound to.
pub async fn verify_bound_proof(
    req: &Request<'_>,
    credential: &str,
    bound_jkt: &str,
) -> Result<()> {
    let proof = check_space_proof(req, Some(credential)).await?;
    if proof.jkt != bound_jkt {
        bail!("DPoP key thumbprint does not match the credential binding");
    }
    Ok(())
}

pub const NOTIFY_WRITE_LXM: &str = "com.atproto.space.notifyWrite";
/// The 0016 beta's write notice, from a repo host to the space host.
pub const NOTIFY_REPO_UPDATE_LXM: &str = "com.atproto.space.notifyRepoUpdate";
pub const NOTIFY_SPACE_DELETED_LXM: &str = "com.atproto.space.notifySpaceDeleted";
pub const SPACE_SERVICE_TOKEN_TTL_SECS: u64 = 60;
/// Allowance for clock drift between the issuer and this PDS when checking
/// `iat`/`exp` on inbound service tokens.
pub const SPACE_SERVICE_CLOCK_SKEW_SECS: u64 = 30;
/// How long after it was issued a service token is accepted.
const SPACE_SERVICE_TOKEN_MAX_AGE_SECS: u64 =
    SPACE_SERVICE_TOKEN_TTL_SECS + SPACE_SERVICE_CLOCK_SKEW_SECS;

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("time after unix epoch")
        .as_secs()
}

/// Sign bytes the atproto way: sha256, ECDSA, low-S, compact `r||s`.
pub fn sign_with_keypair(keypair: &Keypair, input: &[u8]) -> Result<Vec<u8>, String> {
    let digest = Sha256::digest(input);
    let message = Message::from_digest_slice(&digest).map_err(|e| e.to_string())?;
    let mut sig = keypair.secret_key().sign_ecdsa(message);
    sig.normalize_s();
    Ok(sig.serialize_compact().to_vec())
}

/// Resolve a DID's atproto signing key as a `did:key`. Accounts active here
/// are answered from the local actor store; other DIDs resolve through the
/// id resolver's DID document, preferring the fragments in `key_ids` order.
pub async fn resolve_signing_did_key(
    actor_store: &ActorStore,
    id_resolver: &SharedIdResolver,
    did: &str,
    key_ids: &[&str],
) -> Result<String> {
    let resolve =
        |refresh| resolve_signing_did_key_cached(actor_store, id_resolver, did, key_ids, refresh);
    match resolve(false).await {
        // The document may have been read before the key was in it.
        Err(error) if error.is::<NoSigningKey>() => resolve(true).await,
        resolved => resolved,
    }
}

/// The key `did` signs with, optionally ignoring the cached DID document.
///
/// A signing key is rotated like any other: the document says which key is
/// current, and a host that answers from a cached copy keeps checking against
/// the key from before. `force_refresh` is for the one moment that matters --
/// a signature that did not verify, where the document may have moved on.
async fn resolve_signing_did_key_cached(
    actor_store: &ActorStore,
    id_resolver: &SharedIdResolver,
    did: &str,
    key_ids: &[&str],
    force_refresh: bool,
) -> Result<String> {
    if actor_store.active_here(did).await.unwrap_or(false) {
        let keypair = actor_store.keypair(did).await?;
        return Ok(encode_did_key(&keypair.public_key()));
    }
    let did_doc = {
        let lock = id_resolver.id_resolver.read().await;
        lock.did
            .ensure_resolve(&did.to_string(), Some(force_refresh))
            .await?
    };
    for key_id in key_ids {
        if let Some(material) = get_verification_material(&did_doc, key_id) {
            // A key the document names but this host cannot read is no key:
            // the next name is tried, and failing that the DID has none.
            if let Ok(Some(did_key)) = get_did_key_from_multibase(material) {
                return Ok(did_key);
            }
        }
    }
    bail!(NoSigningKey(did.to_string()))
}

/// A DID whose document names no key this host can verify with.
#[derive(Debug, thiserror::Error)]
#[error("no usable signing key in DID document for {0}")]
pub struct NoSigningKey(pub String);

/// Whether a failure to resolve `did`'s signing key says the DID cannot be
/// authenticated at all -- it has no document, is not a DID this host can
/// resolve, or its document names no usable key -- rather than that this
/// host could not find out. The directory not answering, or a local key that
/// will not read, is the second kind: the same request may succeed later.
pub(crate) fn signer_is_unknown(error: &anyhow::Error) -> bool {
    error.downcast_ref::<NoSigningKey>().is_some()
        || error
            .downcast_ref::<rsky_identity::errors::Error>()
            .is_some()
}

/// `did`'s signing key resolved again with the cache bypassed, when it differs
/// from `stale` -- the key a check has just failed against.
///
/// `None` when the document has not moved, so a caller does not repeat a
/// check that can only fail the same way. Errors are `None` too: a refresh
/// that cannot be had leaves the original verdict standing, which is a
/// refusal, rather than turning a bad signature into a 500.
///
/// Only the failure path reaches here, so a wrong signature costs one extra
/// resolution and a correct one costs none.
pub(crate) async fn refreshed_signing_did_key(
    actor_store: &ActorStore,
    id_resolver: &SharedIdResolver,
    did: &str,
    key_ids: &[&str],
    stale: &str,
) -> Option<String> {
    let fresh = resolve_signing_did_key_cached(actor_store, id_resolver, did, key_ids, true)
        .await
        .ok()?;
    (fresh != stale).then_some(fresh)
}

/// The 0016 alpha's dedicated space signing key, which the beta drops. Still
/// resolved for a credential that names it, since this host answers alpha
/// callers.
pub const SPACE_KEY_IDS: &[&str] = &["atproto_space", "atproto"];
/// Delegation tokens are always signed by the account `#atproto` key.
pub const ATPROTO_KEY_IDS: &[&str] = &["atproto"];

/// The DID-document keys a space credential may be signed with, by the key its
/// `kid` names. The beta fixes that at `#atproto`, and the reference refuses
/// anything else (`parseSpaceToken`). The alpha named `#atproto_space`; rsky
/// before 1.16 does too, but signs with `#atproto` and publishes no other, so
/// that key stands in where `#atproto_space` is not published.
pub fn credential_key_ids(kid: Option<&str>) -> &'static [&'static str] {
    match kid.map(|kid| kid.trim_start_matches('#')) {
        Some("atproto_space") => SPACE_KEY_IDS,
        _ => ATPROTO_KEY_IDS,
    }
}

#[cfg(test)]
mod credential_key_tests {
    use super::*;

    #[test]
    fn a_credential_is_verified_with_the_key_it_names() {
        for kid in [Some("#atproto"), Some("atproto"), None] {
            assert_eq!(credential_key_ids(kid), ["atproto"]);
        }
        assert_eq!(
            credential_key_ids(Some("#atproto_space")),
            ["atproto_space", "atproto"]
        );
    }
}

fn jwt_typ(token: &str) -> Option<String> {
    let header_b64 = token.split('.').next()?;
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).ok()?).ok()?;
    header
        .get("typ")
        .and_then(|t| t.as_str())
        .map(str::to_string)
}

/// A verified `atproto-space-credential+jwt` presented as a bearer token: the
/// space URI (`sub`), whose authority (`iss`) signed it.
pub struct SpaceCredentialAuth {
    pub space_uri: String,
    pub authority: String,
    pub jti: String,
    pub exp: u64,
    /// Whether it is the beta's, presented with a signature.
    pub signed: bool,
}

/// The credential in a request's `Authorization`, when it is presented under
/// the `Atproto-Space-Credential` scheme (recognised in any case). `None` when
/// the scheme is another, or when `Authorization` arrived more than once: the
/// signature covers one value, and two leave open which.
fn signed_space_credential_from_req(req: &Request<'_>) -> Option<String> {
    let mut values = req.headers().get("authorization");
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    http_signature::credential_from_authorization(value).map(str::to_string)
}

/// Check the HTTP Message Signature beside a credential bound by `cnf.kid`,
/// and that its audience is the one this request is addressed to: the repo's
/// owner for a repo operation, which names it as `repo`, and otherwise the
/// space authority (proposal §Presenting a space credential).
fn verify_signed_presentation(req: &Request<'_>, cnf_kid: &str, authority: &str) -> Result<()> {
    let headers = req.headers();
    // Only called once `signed_space_credential_from_req` has found exactly
    // one `Authorization`, carrying the credential.
    let authorization_value = headers.get_one("authorization").unwrap_or_default();
    let mut audience = headers.get(http_signature::AUDIENCE_HEADER);
    let (Some(audience_value), None) = (audience.next(), audience.next()) else {
        bail!("exactly one atproto-space-audience header is required");
    };
    let signature_input: Vec<&str> = headers
        .get(http_signature::SIGNATURE_INPUT_HEADER)
        .collect();
    let signature: Vec<&str> = headers.get(http_signature::SIGNATURE_HEADER).collect();
    http_signature::verify_credential_use(
        &http_signature::SignedRequest {
            authorization: authorization_value,
            audience: audience_value,
            signature_input: &signature_input.join(", "),
            signature: &signature.join(", "),
        },
        cnf_kid,
    )
    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    // Spec §Presenting a credential: the audience is the repo's account when
    // syncing a repo and the space authority otherwise, "derived from the
    // request". Replay against the same audience is allowed by design, so the
    // audience must come from the route and never from the query alone: a
    // member's repo host holds signatures audienced to that member, and would
    // otherwise replay one here by adding `?repo=` to a route that takes none.
    let route_takes_repo = req
        .route()
        .is_some_and(|route| route.uri.to_string().contains("<repo>"));
    let expected = match req
        .query_value::<String>("repo")
        .filter(|_| route_takes_repo)
    {
        Some(Ok(repo)) => repo,
        _ => authority.to_string(),
    };
    if audience_value.trim() != expected {
        bail!("atproto-space-audience does not name this request's audience");
    }
    Ok(())
}

async fn verify_space_credential_token(
    req: &Request<'_>,
    token: &str,
) -> Result<SpaceCredentialAuth> {
    // Scheme discipline: a credential reads every repo in its space, so
    // presenting one as a bearer token makes it a shared secret. `Bearer` is
    // refused even with a valid proof beside it; a credential arrives under the
    // DPoP scheme or the `Atproto-Space-Credential` one, and its binding below
    // decides which it must have been.
    let signed = signed_space_credential_from_req(req).as_deref() == Some(token);
    if !signed && dpop_token_from_req(req).as_deref() != Some(token) {
        bail!(
            "space credentials must be presented under the DPoP or Atproto-Space-Credential scheme"
        );
    }
    let decoded = credential::decode(token).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    if decoded.header.typ != CREDENTIAL_TYP {
        bail!("not a space credential");
    }
    let space_uri = decoded.claims.sub.clone();
    let authority = decoded.claims.iss.clone();
    let space = SpaceId::parse(&space_uri).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    if space.authority != authority {
        bail!("credential issuer is not the space authority");
    }
    let actor_store = req
        .guard::<&State<ActorStore>>()
        .await
        .expect("ActorStore managed");
    let id_resolver = req
        .guard::<&State<SharedIdResolver>>()
        .await
        .expect("SharedIdResolver managed");
    let key_ids = credential_key_ids(decoded.header.kid.as_deref());
    let did_key = resolve_signing_did_key(actor_store, id_resolver, &authority, key_ids).await?;
    let bind = |key: &String| {
        credential::verify_space_credential_binding(token, &space_uri, &authority, key, now_secs())
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    };
    let binding = match bind(&did_key) {
        Ok(binding) => binding,
        Err(error) => {
            // The authority may have rotated its key since this document was
            // cached, which looks exactly like a bad signature. Try once more
            // against the document resolved without the cache, and only when
            // it names a different key.
            match refreshed_signing_did_key(actor_store, id_resolver, &authority, key_ids, &did_key)
                .await
            {
                Some(fresh) => bind(&fresh)?,
                None => return Err(error),
            }
        }
    };
    // The binding above checks the credential's own `sub` as written. From
    // here on the space is named by its stored key, so a credential naming it
    // in either form (the 0016 beta `at:space/` or the alpha `at://`) matches
    // the space and its revocations.
    let space_uri = space.uri();
    let jti = decoded.claims.jti.clone();
    // Revocations from every authority, local or not, are kept host-wide
    // (com.atproto.space.notifyCredentialRevoked; reference
    // `auth-verifier.ts`). A lookup that fails refuses the credential: not
    // knowing whether it was revoked is no reason to accept it.
    let account_manager = req
        .guard::<&State<AccountManager>>()
        .await
        .expect("AccountManager managed");
    if account_manager
        .is_space_credential_revoked(&space_uri, &jti)
        .await?
    {
        bail!(CredentialRevoked);
    }
    // A space its authority deleted here reads nothing, whatever credential
    // was issued before (0016 beta, §Space deletion): members' records become
    // "unreadable to everyone but the member's own account". A lookup that
    // fails refuses, as for revocations.
    //
    // This check has to live here, and it has to read the **authority's**
    // store. A member's own store carries no `space_def` row, so it does not
    // know the space is gone -- which is precisely what keeps the member's
    // own reads working after the deletion. Move this to the handler gates
    // and a credential minted before the delete goes on reading the member's
    // records; make the member's own store answer it and the member loses the
    // access the beta grants them. The two stores disagreeing is the design,
    // not a defect.
    let blobstore_factory = req
        .guard::<&State<crate::actor_store::blobstore::BlobstoreFactory>>()
        .await
        .expect("BlobstoreFactory managed");
    if crate::apis::com::atproto::space::host::space_is_deleted(
        actor_store,
        blobstore_factory,
        &space,
    )
    .await
    .map_err(|error| anyhow::anyhow!(error.to_string()))?
    {
        return Err(crate::actor_store::space::SpaceStoreError::SpaceDeleted(space_uri).into());
    }
    match (&binding.kid, signed) {
        (Some(cnf_kid), true) => verify_signed_presentation(req, cnf_kid, &authority)?,
        (None, false) => verify_bound_proof(req, token, &binding.jkt).await?,
        (Some(_), false) => {
            bail!("a cnf.kid credential must be presented as Atproto-Space-Credential")
        }
        (None, true) => bail!("a cnf.jkt credential must be presented under the DPoP scheme"),
    }
    Ok(SpaceCredentialAuth {
        space_uri,
        authority,
        jti,
        exp: decoded.claims.exp,
        signed,
    })
}

#[derive(Debug, thiserror::Error)]
#[error("space credential has been revoked")]
struct CredentialRevoked;

/// How a refused space credential is answered. A revoked credential says so
/// explicitly; anything else is an invalid token.
///
/// A deleted space is named by `deleted_name`, which the guard type supplies
/// rather than this function deducing it. `authorizeSpaceSync` is the only
/// space lexicon that declares `SpaceDeleted`, and it does not use this guard
/// (`notifySpaceDeleted` declares no errors at all), so no route behind this
/// guard may answer that name -- and no one substitute is declared by all of
/// them. Each guard type stands for one set of routes with one name they all
/// declare, so choosing the guard chooses the name, and a route added later
/// cannot be left off a list it never had to be on.
fn credential_refusal(error: anyhow::Error, deleted_name: &'static str) -> (Status, ApiError) {
    tracing::debug!(%error, "space credential rejected");
    if error.is::<CredentialRevoked>() {
        let name = "CredentialRevoked".to_string();
        return (
            Status::Unauthorized,
            ApiError::UpstreamResponse(401, name, error.to_string()),
        );
    }
    match error.downcast_ref() {
        Some(crate::actor_store::space::SpaceStoreError::SpaceDeleted(_)) => (
            Status::BadRequest,
            ApiError::BadRequest(deleted_name.to_string(), error.to_string()),
        ),
        _ => (
            Status::Unauthorized,
            ApiError::InvalidToken("Token is invalid".to_string()),
        ),
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SpaceCredentialAuth {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let token = match signed_space_credential_from_req(req).or_else(|| dpop_token_from_req(req))
        {
            Some(token) => token,
            None => {
                let error = ApiError::AuthRequiredError("space credential required".to_string());
                req.local_cache(|| Some(error.clone()));
                return Outcome::Error((Status::Unauthorized, error));
            }
        };
        match verify_space_credential_token(req, &token).await {
            Ok(auth) => Outcome::Success(auth),
            Err(error) => {
                // `SpaceNotFound` is the only name all three routes behind
                // this guard declare: `listWriters` adds `RepoTakendown` and
                // `RepoDeactivated`, `registerNotify` adds `RepoNotFound`,
                // and `listRepos` declares `SpaceNotFound` alone.
                let (status, error) = credential_refusal(error, "SpaceNotFound");
                req.local_cache(|| Some(error.clone()));
                Outcome::Error((status, error))
            }
        }
    }
}

/// Whether this request is the repo's own account, or an admin.
///
/// 0016 §Account migration: an account taken down by its host "should still
/// be able to export its spaces ... just as it can export its public repo, so
/// that it can migrate away". `assert_repo_availability` takes this as its
/// override, exactly as `com.atproto.sync.getRepo` does for the public repo.
/// A space credential is held by a syncer, never by the account, so it is
/// never the exception.
#[must_use]
pub fn is_space_user_or_admin(auth: &SpaceReadAuth, repo: &str) -> bool {
    match auth {
        SpaceReadAuth::Session { did, credentials } => {
            // `r#type`, not `did`: the admin guard builds its credentials with
            // `r#type: "admin_token"` and `did: None`, so comparing `did`
            // never matches. `auth_verifier::is_user_or_admin` compares `did`
            // and has the same dead arm, which is where this was copied from.
            did == repo || credentials.r#type == "admin_token"
        }
        SpaceReadAuth::Admin => true,
        SpaceReadAuth::Credential(_) => false,
    }
}

/// Read/sync methods accept either a covering OAuth session or a valid space
/// credential (spec §Read access).
pub enum SpaceReadAuth {
    Session {
        did: String,
        credentials: Credentials,
    },
    Credential(SpaceCredentialAuth),
    /// Basic admin auth. The reference accepts it on space reads -- its
    /// `auth.test.ts` asserts "lets an admin read a taken-down repo" -- so
    /// moderation can look at what it has taken down.
    Admin,
}

impl SpaceReadAuth {
    /// Whether the caller has to ask for a MAC of what it reads: a syncer does
    /// under the beta (0016 beta, §Requesting a MAC). The alpha's has its own.
    pub fn must_ask_for_mac(&self) -> bool {
        matches!(self, SpaceReadAuth::Credential(credential) if credential.signed)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SpaceReadAuth {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        // The repo reads -- `getLatestCommit`, `getRepoState`, `listRepoOps`,
        // `listRecords`, `getRecord`. Each declares `RepoNotFound`, which is
        // what their own read gate answers a session, so one condition keeps
        // one name whichever way the caller came in.
        SpaceReadAuth::from_request_admitting(req, &[], "RepoNotFound").await
    }
}

/// [`SpaceReadAuth`] that also admits a taken-down account's own session.
///
/// 0016 §Account migration: an account taken down by its host "should still
/// be able to export its spaces through `listSpaces`, `exportSpaceMeta`,
/// `getRepo`, `listBlobs`, and `getBlob`". Those three of the five that read
/// a repo take this guard; the other reads keep [`SpaceReadAuth`], as the
/// reference adds the scope on these routes only.
pub struct SpaceExportAuth(pub SpaceReadAuth);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SpaceExportAuth {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        SpaceReadAuth::from_request_admitting(req, &[AuthScope::Takendown], "RepoNotFound")
            .await
            .map(SpaceExportAuth)
    }
}

/// [`SpaceReadAuth`] for `getSpace`, the one route behind that guard whose
/// lexicon declares `SpaceNotFound` and not `RepoNotFound`. It reads a
/// space's own definition rather than a repo in it, so there is no repo for a
/// `RepoNotFound` to be about.
pub struct SpaceMetaAuth(pub SpaceReadAuth);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for SpaceMetaAuth {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        SpaceReadAuth::from_request_admitting(req, &[], "SpaceNotFound")
            .await
            .map(SpaceMetaAuth)
    }
}

impl SpaceReadAuth {
    /// The guard, admitting `additional` session scopes beside the usual ones.
    async fn from_request_admitting(
        req: &Request<'_>,
        additional: &[AuthScope],
        deleted_name: &'static str,
    ) -> Outcome<Self, ApiError> {
        // Basic admin auth carries no bearer, DPoP or credential token, so it
        // is recognised before the hunt below, which would otherwise refuse
        // the request as unauthenticated.
        if let Outcome::Success(_) = AdminToken::from_request(req).await {
            return Outcome::Success(SpaceReadAuth::Admin);
        }
        let token = match signed_space_credential_from_req(req)
            .or_else(|| dpop_token_from_req(req))
            .or(bearer_token_from_req(req).ok().flatten())
        {
            Some(token) => token,
            None => {
                let error = ApiError::AuthRequiredError("authentication required".to_string());
                req.local_cache(|| Some(error.clone()));
                return Outcome::Error((Status::Unauthorized, error));
            }
        };
        if jwt_typ(&token).as_deref() == Some(CREDENTIAL_TYP) {
            return match verify_space_credential_token(req, &token).await {
                Ok(auth) => Outcome::Success(SpaceReadAuth::Credential(auth)),
                Err(error) => {
                    let (status, error) = credential_refusal(error, deleted_name);
                    req.local_cache(|| Some(error.clone()));
                    Outcome::Error((status, error))
                }
            };
        }
        // The same verification, and the same statuses, as `AccessSpace`: a
        // DPoP nonce challenge is 401 with `WWW-Authenticate: DPoP
        // error="use_dpop_nonce"` (RFC 9449 §9), not a 400, and an expired
        // session stays 400 `ExpiredToken` so clients know to refresh.
        let mut scopes = vec![
            AuthScope::Access,
            AuthScope::AppPass,
            AuthScope::AppPassPrivileged,
        ];
        scopes.extend_from_slice(additional);
        let checked = access_check(req, scopes, None).await;
        if let Outcome::Error((status, error)) = checked {
            let error = ApiError::from(&error);
            req.local_cache(|| Some(error.clone()));
            return Outcome::Error((status, error));
        }
        let Outcome::Success(access) = checked else {
            unreachable!("access_check never forwards")
        };
        let credentials = access.credentials.expect("credentials populated");
        if !may_use_spaces(&credentials, additional) {
            let error = ApiError::from(&AuthError::BadJwt(
                "space methods require an OAuth session".to_string(),
            ));
            req.local_cache(|| Some(error.clone()));
            return Outcome::Error((Status::BadRequest, error));
        }
        let did = credentials.did.clone().expect("did populated");
        Outcome::Success(SpaceReadAuth::Session { did, credentials })
    }
}

/// The `space:` grants a session carries, parsed. An `include:` has been
/// expanded into the ones it confers by the time a session is judged.
///
/// `None` is a session signed in with the account password, which has no
/// scopes to evaluate and is governed by route-level ownership checks alone
/// (0016 §Legacy sessions). An OAuth session has the spaces it was granted and
/// no others: a `transition:` scope confers none.
pub fn session_space_scopes(credentials: &Credentials) -> Option<Vec<SpaceScope>> {
    let granted = credentials.granted_scopes.as_ref()?;
    let scopes = crate::oauth_scope::GrantedScopes::parse(granted);
    Some(
        scopes
            .space_grants()
            .iter()
            .filter_map(|grant| match SpaceScope::parse(grant) {
                Ok(scope) => Some(scope),
                Err(error) => {
                    tracing::warn!(%grant, %error, "ignoring unparseable space scope");
                    None
                }
            })
            .collect(),
    )
}

/// Evaluate a session against a space request. The `space:` grants of an OAuth
/// session are authoritative -- including when it has none, which denies. A
/// password session has full access, where route-level ownership checks still
/// apply.
fn session_permits(
    credentials: &Credentials,
    session_did: &str,
    space: &SpaceId,
    request: &SpaceRequest,
) -> bool {
    match session_space_scopes(credentials) {
        Some(scopes) => space_scope::authorize(
            &scopes,
            session_did,
            &space.authority,
            &space.space_type,
            &space.skey,
            request,
        ),
        None => true,
    }
}

/// Refuses what the session's scopes do not allow, naming one that would.
pub fn require_scope(
    credentials: &Credentials,
    session_did: &str,
    space: &SpaceId,
    request: &SpaceRequest,
) -> Result<(), ApiError> {
    if session_permits(credentials, session_did, space, request) {
        return Ok(());
    }
    let needed = request.scope_needed(&space.space_type, &space.authority, &space.skey);
    Err(scope_missing(session_did, &needed))
}

fn scope_missing(session_did: &str, needed: &SpaceScope) -> ApiError {
    tracing::info!(did = %session_did, %needed, "a session lacks the scope for a space request");
    ApiError::ScopeMissing(needed.to_string())
}

/// [`require_scope`] for a `listSpaces` filtered by `space_type` and
/// `authority` (either `None` when not filtered).
pub fn require_listing_scope(
    credentials: &Credentials,
    session_did: &str,
    space_type: Option<&str>,
    authority: Option<&str>,
) -> Result<(), ApiError> {
    match session_space_scopes(credentials) {
        Some(scopes)
            if !space_scope::authorize_listing(&scopes, session_did, space_type, authority) =>
        {
            let (space_type, authority) = (space_type.unwrap_or("*"), authority.unwrap_or("*"));
            let needed = SpaceRequest::ReadSelf.scope_needed(space_type, authority, "*");
            Err(scope_missing(session_did, &needed))
        }
        _ => Ok(()),
    }
}

/// Authorize a read/sync request against a repo in a space. A credential
/// grants whole-space access; a session reads only the holder's own repo.
pub fn authorize_space_read(
    auth: &SpaceReadAuth,
    space: &SpaceId,
    repo_did: &str,
    request: &SpaceRequest,
) -> Result<(), ApiError> {
    match auth {
        // The reference admits admin auth on exactly the seven read routes
        // that reach a repo -- getRecord, getRepo, getBlob, listBlobs,
        // listRecords, listRepoOps, getLatestCommit -- all of which land
        // here. `getSpace` is not one of them and refuses it in its handler.
        SpaceReadAuth::Admin => Ok(()),
        SpaceReadAuth::Credential(credential) => {
            if credential.space_uri == space.uri() {
                Ok(())
            } else {
                Err(ApiError::InvalidToken("Token is invalid".to_string()))
            }
        }
        SpaceReadAuth::Session { did, credentials } => {
            if did != repo_did {
                // As for a repo that is not here: a session does not learn
                // who else has one (reference `assertSpaceRead`).
                return Err(ApiError::BadRequest(
                    "RepoNotFound".to_string(),
                    format!("Could not find repo for DID: {repo_did}"),
                ));
            }
            require_scope(credentials, did, space, request)
        }
    }
}

/// Mint a delegation token: `typ atproto-space-delegation+jwt`, `kid #atproto`,
/// `iss` the user, `sub` the space, `aud` the authority's space host, 60s
/// expiry, random `jti`, signed with the account's signing key.
pub fn mint_delegation_token(keypair: &Keypair, user_did: &str, space: &SpaceId) -> Result<String> {
    let now = now_secs();
    let header = JwtHeader {
        typ: DELEGATION_TYP.to_string(),
        alg: rsky_crypto::constants::SECP256K1_JWT_ALG.to_string(),
        kid: Some("#atproto".to_string()),
    };
    let claims = SpaceClaims {
        iss: user_did.to_string(),
        sub: space.display_uri(),
        aud: Some(format!("{}#atproto_pds", space.authority)),
        iat: now,
        exp: now + DELEGATION_TTL_SECS,
        jti: get_random_str(),
        cnf: None,
    };
    credential::encode(&header, &claims, |input| sign_with_keypair(keypair, input))
        .map_err(|e| anyhow::anyhow!(e.to_string()))
}

/// Service-auth claims for space write notifications (spec §Write
/// notifications): `iss` the writing account, `aud` the receiving identity,
/// short-lived, method-bound. Times are unix seconds per the proposal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceServiceClaims {
    pub iss: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
    pub lxm: String,
    pub jti: String,
}

impl SpaceServiceClaims {
    /// What the token is remembered by once it is used.
    pub fn replay_key(&self) -> String {
        replay_key("service", &self.iss, &self.jti)
    }

    /// Until when [`verify_space_service_token`] accepts the token, however
    /// long it was issued for.
    pub fn accepted_until(&self) -> u64 {
        let oldest = self.iat.saturating_add(SPACE_SERVICE_TOKEN_MAX_AGE_SECS);
        self.exp.min(oldest)
    }
}

/// The DID of `id`, a DID with or without a service fragment.
pub fn bare_did(id: &str) -> &str {
    id.split_once('#').map_or(id, |(did, _)| did)
}

/// Who a space service token has to be addressed to.
#[derive(Debug, Clone, Copy)]
pub enum Recipient<'a> {
    /// The host of a space, by the DID of the space's authority.
    SpaceHost(&'a str),
    /// The repo host of an account, whichever of the accounts here it is.
    RepoHost,
}

/// Mint a service token signed by the actor's own signing key.
pub fn mint_space_service_token(
    keypair: &Keypair,
    iss: &str,
    aud: &str,
    lxm: &str,
) -> Result<String> {
    let header =
        serde_json::json!({"typ": "JWT", "alg": rsky_crypto::constants::SECP256K1_JWT_ALG});
    let now = now_secs();
    let claims = SpaceServiceClaims {
        iss: iss.to_string(),
        aud: aud.to_string(),
        iat: now,
        exp: now + SPACE_SERVICE_TOKEN_TTL_SECS,
        lxm: lxm.to_string(),
        jti: get_random_str(),
    };
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?)
    );
    let sig =
        sign_with_keypair(keypair, signing_input.as_bytes()).map_err(|e| anyhow::anyhow!(e))?;
    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
}

/// Verify an inbound space service token: expiry, audience, `lxm` binding,
/// and the issuer's signature (local accounts answered from the actor store,
/// remote issuers from their DID document `#atproto` key). Returns the claims;
/// the caller checks `iss` against the request semantics.
pub async fn verify_space_service_token(
    actor_store: &ActorStore,
    id_resolver: &SharedIdResolver,
    token: &str,
    expected_lxm: &str,
    recipient: Recipient<'_>,
) -> Result<SpaceServiceClaims> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        bail!(AuthError::AuthRequired("poorly formatted jwt".to_string()));
    }
    // Every refusal below is an `AuthError`, so each answers 401. Only a
    // failure of this host's own -- it could not reach the directory, say --
    // leaves as anything else, and answers 500.
    let claims: SpaceServiceClaims = URL_SAFE_NO_PAD
        .decode(parts[1])
        .ok()
        .and_then(|payload| serde_json::from_slice(&payload).ok())
        .ok_or_else(|| AuthError::AuthRequired("poorly formatted jwt".to_string()))?;
    let now = now_secs();
    if claims.exp <= now {
        bail!(AuthError::AuthRequired("jwt expired".to_string()));
    }
    // iat must be present and recent: not from the future (small skew) and
    // not older than the token's own lifetime (XRPC service-auth semantics).
    if claims.iat > now + SPACE_SERVICE_CLOCK_SKEW_SECS {
        bail!(AuthError::AuthRequired("jwt iat in the future".to_string()));
    }
    if now.saturating_sub(claims.iat) > SPACE_SERVICE_TOKEN_MAX_AGE_SECS {
        bail!(AuthError::AuthRequired("jwt iat too old".to_string()));
    }
    // A token addressed to anyone else here is refused too: one account's
    // token must not act on another's spaces.
    let aud_did = bare_did(&claims.aud);
    let addressed_here = match recipient {
        Recipient::SpaceHost(authority) => aud_did == authority,
        Recipient::RepoHost => {
            ensure_valid_did(aud_did).is_ok() && actor_store.exists(aud_did).await?
        }
    };
    if !addressed_here {
        bail!(AuthError::BadJwtAudience(claims.aud.clone()));
    }
    if claims.lxm != expected_lxm {
        bail!(AuthError::AuthRequired(format!(
            "bad lxm: expected {expected_lxm}"
        )));
    }
    let iss_did = bare_did(&claims.iss);
    let did_key =
        match resolve_signing_did_key(actor_store, id_resolver, iss_did, ATPROTO_KEY_IDS).await {
            Ok(did_key) => did_key,
            Err(error) if signer_is_unknown(&error) => bail!(AuthError::AuthRequired(
                "could not resolve the jwt's issuer".to_string()
            )),
            // Not a verdict on the token. Left a server error, so a sender
            // that retries on 5xx and gives up on 401 retries.
            Err(error) => return Err(error),
        };
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let digest = Sha256::digest(signing_input.as_bytes());
    let Ok(sig) = URL_SAFE_NO_PAD.decode(parts[2]) else {
        bail!(AuthError::AuthRequired("poorly formatted jwt".to_string()));
    };
    // A signature the verifier cannot read is no better than one that does
    // not verify.
    let check = |key: &String| {
        rsky_crypto::verify::verify_signature_digest(key, &digest, &sig, None).unwrap_or(false)
    };
    let mut valid = check(&did_key);
    if !valid {
        // The issuer may have rotated its key since this document was cached.
        if let Some(fresh) =
            refreshed_signing_did_key(actor_store, id_resolver, iss_did, ATPROTO_KEY_IDS, &did_key)
                .await
        {
            valid = check(&fresh);
        }
    }
    if !valid {
        bail!(AuthError::AuthRequired("bad jwt signature".to_string()));
    }
    Ok(claims)
}

/// The service token a notice from another server came with, and what it is
/// checked against.
pub struct ServiceToken<'r> {
    token: String,
    caller: Caller,
    limits: &'r State<RateLimits>,
    actor_store: &'r State<ActorStore>,
    id_resolver: &'r State<SharedIdResolver>,
}

impl ServiceToken<'_> {
    /// [`verify_space_service_token`], charging `limits` to the issuer.
    pub async fn verify(
        &self,
        lxm: &str,
        recipient: Recipient<'_>,
        limits: &[Limit],
    ) -> Result<SpaceServiceClaims, ApiError> {
        let claims = verify_space_service_token(
            self.actor_store,
            self.id_resolver,
            &self.token,
            lxm,
            recipient,
        )
        .await?;
        self.limits
            .consume_all(limits, &claims.iss, 1, self.caller.bypass)
            .await?;
        Ok(claims)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ServiceToken<'r> {
    type Error = ApiError;

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let Ok(Some(token)) = bearer_token_from_req(req) else {
            // The default catcher answers with the cached error.
            let error = ApiError::AuthRequiredError("service auth required".to_string());
            req.local_cache(|| Some(error.clone()));
            return Outcome::Error((Status::Unauthorized, error));
        };
        Outcome::Success(ServiceToken {
            token,
            caller: req.guard().await.expect("Caller never fails"),
            limits: req.guard().await.expect("RateLimits managed"),
            actor_store: req.guard().await.expect("ActorStore managed"),
            id_resolver: req.guard().await.expect("SharedIdResolver managed"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Secp256k1, SecretKey};

    fn keypair() -> Keypair {
        let secp = Secp256k1::new();
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x55u8; 32]).unwrap())
    }

    fn space() -> SpaceId {
        SpaceId::new("did:plc:auth", "com.example.forum", "self")
    }

    fn session(granted: Option<&[&str]>) -> Credentials {
        Credentials {
            r#type: "oauth".to_string(),
            granted_scopes: granted.map(|scopes| scopes.iter().map(|s| (*s).to_string()).collect()),
            did: Some("did:plc:member".to_string()),
            scope: Some(AuthScope::Access),
            audience: None,
            token_id: None,
            aud: None,
            iss: None,
            is_privileged: None,
        }
    }

    /// Only a session without scopes is left to the routes' ownership checks:
    /// an OAuth session may use the spaces it was granted.
    #[test]
    fn a_transition_scope_grants_no_access_to_spaces() {
        fn read(granted: Option<&[&str]>) -> bool {
            let session = session(granted);
            session_permits(&session, "did:plc:member", &space(), &SpaceRequest::Read)
        }
        assert!(session_space_scopes(&session(None)).is_none());
        assert!(read(None));
        for transition in ["transition:generic", "transition:chat.bsky"] {
            assert!(!read(Some(&["atproto", transition])));
            assert!(read(Some(&[
                "atproto",
                transition,
                "space:com.example.forum?authority=*"
            ])));
        }
    }

    #[test]
    fn a_scoped_session_gets_exactly_the_space_access_it_asked_for() {
        let creds = session(Some(&[
            "atproto",
            "space:com.example.forum?authority=did:plc:auth&skey=self&action=read_self",
        ]));
        assert_eq!(session_space_scopes(&creds).unwrap().len(), 1);
        assert!(session_permits(
            &creds,
            "did:plc:member",
            &space(),
            &SpaceRequest::ReadSelf
        ));
        // Reading the whole space is a different grant, and was not given.
        assert!(!session_permits(
            &creds,
            "did:plc:member",
            &space(),
            &SpaceRequest::Read
        ));
    }

    /// Bulleted's production scope string, verbatim from
    /// `https://bulleted.app/oauth-client-metadata.json`.
    const BULLETED_SCOPE: &str = "atproto include:app.bulleted.authFull blob:image/* \
         include:app.bulleted.spaceAccess \
         space:app.bulleted.space?manage=create&manage=update&manage=delete&action=read_self";

    /// What the inline `space:` grant confers on its own, before the permission
    /// set beside it is resolved.
    ///
    /// This is the shape that shipped broken: `authority` defaults to `self`,
    /// so the inline grant covers only spaces the user anchors, and every
    /// operation on a shared space is denied. The fix is resolution, not a
    /// looser default -- so this test pins the unresolved behaviour to prove
    /// the resolution is doing the work.
    #[test]
    fn the_inline_grant_alone_does_not_reach_a_shared_space() {
        let granted: Vec<&str> = BULLETED_SCOPE.split_ascii_whitespace().collect();
        let creds = session(Some(&granted));
        let shared = SpaceId::new("did:plc:someoneelse", "app.bulleted.space", "main");
        for request in [
            SpaceRequest::ReadSelf,
            SpaceRequest::Read,
            SpaceRequest::Write {
                action: space_scope::SpaceAction::Create,
                collection: "app.bulleted.node".to_string(),
            },
        ] {
            assert!(
                !session_permits(&creds, "did:plc:member", &shared, &request),
                "{request:?} should need the permission set"
            );
        }
        // Its own spaces it can manage, which is all the inline grant claims.
        let own = SpaceId::new("did:plc:member", "app.bulleted.space", "main");
        assert!(session_permits(
            &creds,
            "did:plc:member",
            &own,
            &SpaceRequest::Manage(space_scope::ManageOp::Create)
        ));
    }

    /// The same session once `include:app.bulleted.spaceAccess` is resolved.
    ///
    /// The expansion is what `permission_set::expand_includes` produces from
    /// the published record; this test asserts the enforcement seam accepts it,
    /// so the two halves cannot drift apart.
    #[test]
    fn the_resolved_permission_set_reaches_a_shared_space() {
        let mut granted: Vec<String> = BULLETED_SCOPE
            .split_ascii_whitespace()
            .map(str::to_owned)
            .collect();
        granted.push(
            "space:app.bulleted.space?authority=*\
             &collection=app.bulleted.node&collection=app.bulleted.note\
             &collection=app.bulleted.outline&collection=app.bulleted.mirror\
             &collection=app.bulleted.comment&collection=app.bulleted.commentPolicy\
             &action=read&action=create&action=update&action=delete"
                .to_string(),
        );
        let refs: Vec<&str> = granted.iter().map(String::as_str).collect();
        let creds = session(Some(&refs));
        let shared = SpaceId::new("did:plc:someoneelse", "app.bulleted.space", "main");

        assert!(session_permits(
            &creds,
            "did:plc:member",
            &shared,
            &SpaceRequest::ReadSelf
        ));
        assert!(session_permits(
            &creds,
            "did:plc:member",
            &shared,
            &SpaceRequest::Read
        ));
        assert!(session_permits(
            &creds,
            "did:plc:member",
            &shared,
            &SpaceRequest::Write {
                action: space_scope::SpaceAction::Create,
                collection: "app.bulleted.node".to_string(),
            }
        ));
        // The set names its collections, so it does not confer others.
        assert!(!session_permits(
            &creds,
            "did:plc:member",
            &shared,
            &SpaceRequest::Write {
                action: space_scope::SpaceAction::Create,
                collection: "com.example.something".to_string(),
            }
        ));
    }

    #[test]
    fn a_scoped_session_with_no_space_grant_is_denied() {
        // Including one whose space access would come from an `include:` set:
        // an unresolved permission set confers nothing, not everything.
        let creds = session(Some(&["atproto", "include:app.example.spaceAccess"]));
        assert_eq!(session_space_scopes(&creds).unwrap().len(), 0);
        assert!(!session_permits(
            &creds,
            "did:plc:member",
            &space(),
            &SpaceRequest::ReadSelf
        ));
    }

    #[test]
    fn an_unparseable_space_grant_confers_nothing_rather_than_failing_the_session() {
        let creds = session(Some(&["atproto", "space:not a space type?action=bogus"]));
        assert_eq!(session_space_scopes(&creds).unwrap().len(), 0);
    }

    #[test]
    fn delegation_token_verifies_against_the_account_key() {
        let keypair = keypair();
        let did_key = encode_did_key(&keypair.public_key());
        let space = space();
        let jwt = mint_delegation_token(&keypair, "did:plc:user", &space).unwrap();
        assert_eq!(jwt_typ(&jwt).as_deref(), Some(DELEGATION_TYP));
        let iss = credential::verify_delegation_token(
            &jwt,
            &space.uri(),
            "did:plc:auth",
            &did_key,
            now_secs(),
        )
        .unwrap();
        assert_eq!(iss, "did:plc:user");
        // jtis are random per token
        let second = mint_delegation_token(&keypair, "did:plc:user", &space).unwrap();
        let a = credential::decode(&jwt).unwrap().claims.jti;
        let b = credential::decode(&second).unwrap().claims.jti;
        assert_ne!(a, b);
    }

    #[test]
    fn jwt_typ_reads_the_header() {
        assert_eq!(jwt_typ("garbage"), None);
        assert_eq!(jwt_typ("bm90anNvbg.x.y"), None);
        let jwt = mint_space_service_token(&keypair(), "did:plc:a", "did:plc:b", NOTIFY_WRITE_LXM)
            .unwrap();
        assert_eq!(jwt_typ(&jwt).as_deref(), Some("JWT"));
    }

    #[tokio::test]
    async fn service_token_roundtrip_and_rejections() {
        // A local-account issuer resolves through the actor store.
        let dir = tempfile::tempdir().unwrap();
        let lifecycle =
            crate::lifecycle::LifecycleStore::open(dir.path().join("rsky/lifecycle.sqlite"))
                .await
                .unwrap();
        let actor_store = ActorStore::new(
            &crate::config::ActorStoreConfig {
                directory: dir.path().join("actors").to_str().unwrap().to_string(),
                cache_size: 10,
            },
            crate::background::BackgroundQueue::default(),
            lifecycle,
        );
        let keypair = keypair();
        actor_store
            .create("did:plc:writer", &keypair)
            .await
            .unwrap();
        let id_resolver = SharedIdResolver {
            id_resolver: tokio::sync::RwLock::new(rsky_identity::IdResolver::new(
                rsky_identity::types::IdentityResolverOpts {
                    timeout: None,
                    plc_url: Some("http://127.0.0.1:1".to_string()),
                    did_cache: None,
                    backup_nameservers: None,
                },
            )),
        };

        let token = mint_space_service_token(
            &keypair,
            "did:plc:writer",
            "did:plc:auth#atproto_pds",
            NOTIFY_WRITE_LXM,
        )
        .unwrap();
        let claims = verify_space_service_token(
            &actor_store,
            &id_resolver,
            &token,
            NOTIFY_WRITE_LXM,
            Recipient::SpaceHost("did:plc:auth"),
        )
        .await
        .unwrap();
        assert_eq!(claims.iss, "did:plc:writer");
        assert_eq!(claims.aud, "did:plc:auth#atproto_pds");

        // wrong lxm
        let err = verify_space_service_token(
            &actor_store,
            &id_resolver,
            &token,
            NOTIFY_SPACE_DELETED_LXM,
            Recipient::SpaceHost("did:plc:auth"),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("bad lxm"));

        // malformed
        assert!(verify_space_service_token(
            &actor_store,
            &id_resolver,
            "a.b",
            NOTIFY_WRITE_LXM,
            Recipient::SpaceHost("did:plc:auth")
        )
        .await
        .is_err());

        // expired
        let expired_claims = SpaceServiceClaims {
            iss: "did:plc:writer".to_string(),
            aud: "did:plc:auth".to_string(),
            iat: 900,
            exp: 1000,
            lxm: NOTIFY_WRITE_LXM.to_string(),
            jti: "expired".to_string(),
        };
        let header = serde_json::json!({"typ": "JWT", "alg": "ES256K"});
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&expired_claims).unwrap())
        );
        let sig = sign_with_keypair(&keypair, signing_input.as_bytes()).unwrap();
        let expired = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));
        let err = verify_space_service_token(
            &actor_store,
            &id_resolver,
            &expired,
            NOTIFY_WRITE_LXM,
            Recipient::SpaceHost("did:plc:auth"),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("expired"));

        // tampered signature
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let mut sig = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
        sig[0] ^= 0xFF;
        parts[2] = URL_SAFE_NO_PAD.encode(sig);
        assert!(verify_space_service_token(
            &actor_store,
            &id_resolver,
            &parts.join("."),
            NOTIFY_WRITE_LXM,
            Recipient::SpaceHost("did:plc:auth"),
        )
        .await
        .is_err());

        // unknown issuer: resolution fails (unreachable plc)
        let other = mint_space_service_token(
            &keypair,
            "did:plc:unknownissuer",
            "did:plc:auth",
            NOTIFY_WRITE_LXM,
        )
        .unwrap();
        assert!(verify_space_service_token(
            &actor_store,
            &id_resolver,
            &other,
            NOTIFY_WRITE_LXM,
            Recipient::SpaceHost("did:plc:auth")
        )
        .await
        .is_err());

        // addressed to an account here that is not the one the space is of
        let elsewhere = mint_space_service_token(
            &keypair,
            "did:plc:writer",
            "did:plc:writer",
            NOTIFY_WRITE_LXM,
        )
        .unwrap();
        for (recipient, accepted) in [
            (Recipient::SpaceHost("did:plc:auth"), false),
            (Recipient::SpaceHost("did:plc:writer"), true),
            (Recipient::RepoHost, true),
        ] {
            let verified = verify_space_service_token(
                &actor_store,
                &id_resolver,
                &elsewhere,
                NOTIFY_WRITE_LXM,
                recipient,
            )
            .await;
            assert_eq!(verified.is_ok(), accepted, "{recipient:?}");
        }
        // addressed to no account here, or to nobody
        for aud in ["did:plc:auth", "did:plc:auth#atproto_pds", "nobody", ""] {
            let token = mint_space_service_token(&keypair, "did:plc:writer", aud, NOTIFY_WRITE_LXM)
                .unwrap();
            let err = verify_space_service_token(
                &actor_store,
                &id_resolver,
                &token,
                NOTIFY_WRITE_LXM,
                Recipient::RepoHost,
            )
            .await
            .unwrap_err();
            let refused = err.downcast_ref::<AuthError>();
            assert!(
                matches!(refused, Some(AuthError::BadJwtAudience(_))),
                "{aud}: {err}"
            );
        }

        // local key resolution shortcut yields the account key
        let did_key = resolve_signing_did_key(
            &actor_store,
            &id_resolver,
            "did:plc:writer",
            ATPROTO_KEY_IDS,
        )
        .await
        .unwrap();
        assert_eq!(did_key, encode_did_key(&keypair.public_key()));
    }
}
