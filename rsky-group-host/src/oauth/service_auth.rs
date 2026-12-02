//! Identity resolution and atproto service-auth JWTs from members' servers.

use super::{authorization, now_secs};
use crate::error::{GroupHostError, Result};
use crate::state::AppState;
use crate::store::auth::iso_from_secs;
use async_trait::async_trait;
use axum::http::HeaderMap;
use rsky_common::{get_handle, get_service_endpoint, get_verification_material};
use rsky_identity::did::atproto_data::{get_did_key_from_multibase, VerificationMaterial};
use rsky_identity::types::{DidDocument, IdentityResolverOpts};
use rsky_identity::IdResolver;
use rsky_oauth::jwt;
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_FUTURE_IAT_SECS: u64 = 60;
const MAX_LIFETIME_SECS: u64 = 300;

/// What a DID document says about an account.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedIdentity {
    pub did: String,
    pub handle: Option<String>,
    /// The atproto signing key, as a `did:key`.
    pub signing_key: Option<String>,
    pub pds: Option<String>,
}

#[async_trait]
pub trait IdentityResolver: Send + Sync {
    async fn resolve_handle(&self, handle: &str) -> Result<Option<String>>;
    async fn resolve_did(&self, did: &str) -> Result<Option<ResolvedIdentity>>;
}

/// Resolves over the network: PLC and `did:web` documents, DNS and HTTPS
/// handles.
pub struct NetworkIdentityResolver {
    resolver: IdResolver,
}

impl NetworkIdentityResolver {
    pub fn new(plc_url: &str) -> Self {
        Self {
            resolver: IdResolver::new(IdentityResolverOpts {
                timeout: None,
                plc_url: Some(plc_url.to_string()),
                did_cache: None,
                backup_nameservers: None,
            }),
        }
    }
}

fn upstream(e: impl std::fmt::Display) -> GroupHostError {
    GroupHostError::SpaceHost(format!("identity resolution: {e}"))
}

#[async_trait]
impl IdentityResolver for NetworkIdentityResolver {
    async fn resolve_handle(&self, handle: &str) -> Result<Option<String>> {
        let mut handles = self.resolver.handle.clone();
        handles.resolve(&handle.to_string()).await.map_err(upstream)
    }

    async fn resolve_did(&self, did: &str) -> Result<Option<ResolvedIdentity>> {
        let doc = self
            .resolver
            .did
            .resolve(did.to_string(), None)
            .await
            .map_err(upstream)?;
        Ok(doc.map(|doc| identity_from_doc(&doc)))
    }
}

/// The atproto parts of a DID document.
pub fn identity_from_doc(doc: &DidDocument) -> ResolvedIdentity {
    let signing_key = get_verification_material(doc, "atproto")
        .and_then(|material| {
            get_did_key_from_multibase(VerificationMaterial {
                r#type: material.r#type,
                public_key_multibase: material.public_key_multibase,
            })
            .ok()
        })
        .flatten();
    let pds = get_service_endpoint(
        doc.clone(),
        rsky_common::GetServiceEndpointOpts {
            id: "#atproto_pds".to_string(),
            r#type: Some("AtprotoPersonalDataServer".to_string()),
        },
    );
    ResolvedIdentity {
        did: doc.id.clone(),
        handle: get_handle(doc),
        signing_key,
        pds,
    }
}

fn refuse(message: impl Into<String>) -> GroupHostError {
    GroupHostError::Unauthorized(message.into())
}

/// Verifies a `Bearer` atproto service-auth JWT for `lxm`; returns the issuer's DID.
pub async fn verify_pds_service_auth(
    state: &AppState,
    identity: &dyn IdentityResolver,
    headers: &HeaderMap,
    lxm: &str,
) -> Result<String> {
    let Some((scheme, token)) = authorization(headers) else {
        return Err(refuse("service auth is required"));
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(refuse("service auth uses the Bearer scheme"));
    }
    let decoded = jwt::decode(token).map_err(|e| refuse(format!("malformed service auth: {e}")))?;
    if !matches!(decoded.header.alg.as_str(), "ES256K" | "ES256") {
        return Err(refuse("unsupported service auth algorithm"));
    }
    if decoded
        .header
        .typ
        .as_deref()
        .is_some_and(|typ| !typ.eq_ignore_ascii_case("jwt"))
    {
        return Err(refuse("not a service auth token"));
    }
    let claims = &decoded.claims;
    let Some(iss) = claims.iss.as_deref() else {
        return Err(refuse("service auth names no issuer"));
    };
    let did = iss.to_string();
    if iss.contains('#') {
        return Err(refuse("service auth issuer must be a bare DID"));
    }
    if !did.starts_with("did:") {
        return Err(refuse("service auth issuer is not a DID"));
    }
    let audience = &state.config.service_did;
    let aud_ok = match &claims.aud {
        Some(Value::String(aud)) => {
            aud == audience
                || aud
                    .split_once('#')
                    .is_some_and(|(base, _)| base == audience)
        }
        _ => false,
    };
    if !aud_ok {
        return Err(refuse("service auth is addressed to another service"));
    }
    let now = now_secs();
    let Some(exp) = claims.exp.filter(|exp| *exp > now) else {
        return Err(refuse("service auth has expired"));
    };
    let iat = claims.iat.unwrap_or(now);
    if iat > now + MAX_FUTURE_IAT_SECS {
        return Err(refuse("service auth is issued in the future"));
    }
    if exp.saturating_sub(iat) > MAX_LIFETIME_SECS {
        return Err(refuse("service auth lives too long"));
    }
    if claims.extra.get("lxm").and_then(Value::as_str) != Some(lxm) {
        return Err(refuse(format!("service auth is not for {lxm}")));
    }
    let Some(jti) = claims.jti.as_deref().filter(|jti| !jti.is_empty()) else {
        return Err(refuse("service auth carries no jti"));
    };
    let Some(signing_key) = identity
        .resolve_did(&did)
        .await?
        .and_then(|resolved| resolved.signing_key)
    else {
        return Err(refuse(format!("no signing key for {did}")));
    };
    let digest = Sha256::digest(decoded.signing_input.as_bytes());
    let verified = rsky_crypto::verify::verify_signature_digest(
        &signing_key,
        &digest,
        &decoded.signature,
        None,
    )
    .unwrap_or(false);
    if !verified {
        return Err(refuse("service auth signature is invalid"));
    }
    if !state
        .auth_store
        .consume_jti(&format!("service-auth|{did}|{jti}"), &iso_from_secs(exp))
        .await?
    {
        return Err(refuse("service auth replayed"));
    }
    Ok(did)
}
