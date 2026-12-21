use crate::error::DaemonError;
use crate::types::{Clock, Did, SystemClock};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rsky_identity::did::atproto_data::{get_did_key_from_multibase, VerificationMaterial};
use rsky_identity::did::did_resolver::DidResolver;
use rsky_identity::safe_fetch::NetworkPolicy;
use rsky_identity::types::{DidCache, DidDocument, DidResolverOpts, MemoryCache};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use url::Url;

const STALE_OUTAGE_GRACE_HOURS: i64 = 1;

/// Resolved PDS endpoint and keys extracted from an actor's DID document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub pds_url: Url,
    /// P-256 `did:key` from `#atproto_kem`, if published.
    pub kem_key: Option<String>,
    /// Signing `did:key` from `#atproto`, if published.
    pub signing_key: Option<String>,
}

/// Resolves writer and authority DID documents, with forced cache bypass on
/// MAC or key rotation failure.
#[async_trait]
pub trait IdentityResolver: Send + Sync {
    async fn resolve(
        &self,
        did: &Did,
        force_refresh: bool,
    ) -> Result<ResolvedIdentity, DaemonError>;
}

/// Production [`IdentityResolver`] backed by `rsky_identity::did::did_resolver::DidResolver`
/// with a 1-hour stale-endpoint grace window across transient DNS/PLC outages.
pub struct RskyIdentityResolver {
    inner: DidResolver,
    documents: Arc<MemoryCache>,
    clock: Arc<dyn Clock>,
    last_good: RwLock<HashMap<String, (ResolvedIdentity, DateTime<Utc>)>>,
}

impl RskyIdentityResolver {
    #[must_use]
    pub fn new(plc_url: Option<String>, policy: NetworkPolicy) -> Self {
        Self::with_clock(plc_url, policy, Arc::new(SystemClock))
    }

    #[must_use]
    pub fn with_clock(
        plc_url: Option<String>,
        policy: NetworkPolicy,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let documents = Arc::new(MemoryCache::new(None, None));
        let inner = DidResolver::new(DidResolverOpts {
            timeout: Some(Duration::from_secs(5)),
            plc_url,
            did_cache: documents.clone(),
        })
        .with_network(policy);
        Self {
            inner,
            documents,
            clock,
            last_good: RwLock::new(HashMap::new()),
        }
    }

    /// The `#atproto` key of `did`, which may be a service without a PDS.
    pub async fn signing_key(&self, did: &Did, force_refresh: bool) -> Result<String, DaemonError> {
        self.inner
            .resolve(did.as_str().to_string(), Some(force_refresh))
            .await
            .map_err(|error| DaemonError::Identity(error.to_string()))?
            .and_then(|document| Self::extract_key(&document, "#atproto", false))
            .ok_or_else(|| DaemonError::Identity(format!("{} has no #atproto key", did.as_str())))
    }

    /// The current PDS of `did`, resolved again and not read from the cache.
    /// `None` if the DID directory has no such DID or the DID document names
    /// no PDS.
    pub async fn current_pds(&self, did: &Did) -> Result<Option<Url>, DaemonError> {
        let found = self
            .inner
            .resolve(did.as_str().to_string(), Some(true))
            .await
            .map_err(|error| DaemonError::Identity(error.to_string()))?;
        let Some(named) = found.as_ref().and_then(Self::named_pds) else {
            return Ok(None);
        };
        Self::pds_url(&named).map(Some)
    }

    fn named_pds(doc: &DidDocument) -> Option<String> {
        let pds_full_id = format!("{}#atproto_pds", doc.id);
        let services = doc.service.as_deref().unwrap_or(&[]).iter();
        let mut named = services.filter(|s| s.id == "#atproto_pds" || s.id == pds_full_id);
        named.next().map(|s| s.service_endpoint.clone())
    }

    fn pds_url(named: &str) -> Result<Url, DaemonError> {
        Url::parse(named)
            .map_err(|e| DaemonError::Identity(format!("invalid #atproto_pds url: {e}")))
    }

    /// Drop the cached DID document of `did`, so the next lookup resolves it
    /// again.
    pub async fn forget(&self, did: &str) -> Result<(), DaemonError> {
        let cleared = self.documents.clear_entry(did.to_string()).await;
        cleared.map_err(|error| DaemonError::Identity(error.to_string()))
    }

    pub(crate) fn extract_identity(doc: &DidDocument) -> Result<ResolvedIdentity, DaemonError> {
        let named = Self::named_pds(doc).ok_or_else(|| {
            DaemonError::Identity(format!("DID document {} has no #atproto_pds", doc.id))
        })?;
        Ok(ResolvedIdentity {
            pds_url: Self::pds_url(&named)?,
            kem_key: Self::extract_key(doc, "#atproto_kem", true),
            signing_key: Self::extract_key(doc, "#atproto", false),
        })
    }

    fn extract_key(doc: &DidDocument, fragment: &str, require_multikey: bool) -> Option<String> {
        let full_id = format!("{}{fragment}", doc.id);
        let method = doc.verification_method.as_deref()?.iter().find(|m| {
            (m.id == fragment || m.id == full_id)
                && m.controller == doc.id
                && (!require_multikey || m.r#type == "Multikey")
        })?;
        get_did_key_from_multibase(VerificationMaterial {
            r#type: method.r#type.clone(),
            public_key_multibase: method.public_key_multibase.clone()?,
        })
        .ok()
        .flatten()
    }
}

#[async_trait]
impl IdentityResolver for RskyIdentityResolver {
    async fn resolve(
        &self,
        did: &Did,
        force_refresh: bool,
    ) -> Result<ResolvedIdentity, DaemonError> {
        let now = self.clock.now();
        match self
            .inner
            .resolve(did.as_str().to_string(), Some(force_refresh))
            .await
        {
            Ok(Some(doc)) => {
                let resolved = Self::extract_identity(&doc)?;
                let mut cache = self
                    .last_good
                    .write()
                    .expect("identity grace cache poisoned");
                cache.retain(|_, (_, at)| {
                    now.signed_duration_since(*at)
                        <= ChronoDuration::hours(STALE_OUTAGE_GRACE_HOURS)
                });
                cache.insert(did.as_str().to_string(), (resolved.clone(), now));
                Ok(resolved)
            }
            Ok(None) => {
                self.last_good
                    .write()
                    .expect("identity grace cache poisoned")
                    .remove(did.as_str());
                Err(DaemonError::Identity(format!(
                    "DID document not found for {}",
                    did.as_str()
                )))
            }
            Err(err) => {
                if !force_refresh {
                    let guard = self
                        .last_good
                        .read()
                        .expect("identity grace cache poisoned");
                    if let Some((cached, at)) = guard.get(did.as_str()) {
                        if now.signed_duration_since(*at)
                            <= ChronoDuration::hours(STALE_OUTAGE_GRACE_HOURS)
                        {
                            return Ok(cached.clone());
                        }
                    }
                }
                Err(DaemonError::Identity(format!(
                    "failed to resolve {}: {err}",
                    did.as_str()
                )))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_identity::types::{Service, VerificationMethod};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct FixedClock(RwLock<DateTime<Utc>>);
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.read().unwrap()
        }
    }

    #[tokio::test]
    async fn rsky_identity_resolver_extracts_keys_and_honors_outage_grace() {
        let server = MockServer::start().await;
        let did = "did:plc:alice0000000000000000001";
        let (_, p256_did_key) = rsky_space::generate_credential_key();
        let p256_mb = p256_did_key.strip_prefix("did:key:").unwrap().to_string();

        let doc = DidDocument {
            context: None,
            id: did.to_string(),
            also_known_as: None,
            verification_method: Some(vec![VerificationMethod {
                id: format!("{did}#atproto_kem"),
                r#type: "Multikey".to_string(),
                controller: did.to_string(),
                public_key_multibase: Some(p256_mb),
            }]),
            service: Some(vec![Service {
                id: "#atproto_pds".to_string(),
                r#type: "AtprotoPersonalDataServer".to_string(),
                service_endpoint: "https://pds.example.com".to_string(),
            }]),
        };

        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&doc))
            .mount(&server)
            .await;

        let clock = Arc::new(FixedClock(RwLock::new(Utc::now())));
        let resolver = RskyIdentityResolver::with_clock(
            Some(server.uri()),
            NetworkPolicy::PERMISSIVE,
            clock.clone(),
        );
        let parsed_did = Did::parse(did).unwrap();
        let resolved = resolver.resolve(&parsed_did, false).await.unwrap();
        assert_eq!(resolved.pds_url.as_str(), "https://pds.example.com/");
        assert_eq!(resolved.kem_key.as_deref(), Some(p256_did_key.as_str()));

        // Simulate PLC outage: stale-grace returns cached endpoint for non-forced resolve.
        server.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let cached = resolver.resolve(&parsed_did, false).await.unwrap();
        assert_eq!(cached.pds_url, resolved.pds_url);
        // Forced refresh bypasses stale grace and fails.
        assert!(resolver.resolve(&parsed_did, true).await.is_err());
        // After advancing past 1h grace window, even non-forced resolve fails once inner cache expires.
        *clock.0.write().unwrap() += ChronoDuration::hours(2);
        let expired_resolver = RskyIdentityResolver::with_clock(
            Some(server.uri()),
            NetworkPolicy::PERMISSIVE,
            clock.clone(),
        );
        expired_resolver.last_good.write().unwrap().insert(
            parsed_did.as_str().into(),
            (resolved, Utc::now() - ChronoDuration::hours(2)),
        );
        assert!(expired_resolver.resolve(&parsed_did, false).await.is_err());

        // Missing #atproto_pds errors cleanly.
        let bare = DidDocument {
            context: None,
            id: did.to_string(),
            also_known_as: None,
            verification_method: None,
            service: None,
        };
        assert!(RskyIdentityResolver::extract_identity(&bare).is_err());

        // Exercise `new` constructor with default SystemClock.
        let default_resolver =
            RskyIdentityResolver::new(Some(server.uri()), NetworkPolicy::PERMISSIVE);
        assert!(default_resolver.resolve(&parsed_did, true).await.is_err());
    }
}
