use anyhow::Result as AnyResult;
use async_trait::async_trait;
use rsky_identity::did::atproto_data::{get_did_key_from_multibase, VerificationMaterial};
use rsky_identity::safe_fetch::NetworkPolicy;
use rsky_identity::types::{CacheResult, DidCache, DidDocument, GetDocFn, IdentityResolverOpts};
use rsky_identity::IdResolver;
use rsky_moderation_core::Did;
use rsky_oauth::service_jwt::{ServiceJwtError, SigningKeyResolver};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

pub const DEFAULT_DID_CACHE_MAX_ENTRIES: usize = 1024;
pub const DEFAULT_DID_CACHE_TTL: Duration = Duration::from_secs(600);
pub const DEFAULT_DID_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
struct CacheEntry {
    doc: DidDocument,
    inserted_at: Instant,
    updated_at_micros: u128,
    seq: u64,
}

#[derive(Debug)]
pub struct BoundedDidCache {
    max_entries: usize,
    stale_ttl: Duration,
    max_ttl: Duration,
    started_at: Instant,
    seq: AtomicU64,
    entries: RwLock<HashMap<String, CacheEntry>>,
}

impl BoundedDidCache {
    pub fn new(max_entries: usize, max_ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            stale_ttl: max_ttl / 2,
            max_ttl,
            started_at: Instant::now(),
            seq: AtomicU64::new(0),
            entries: RwLock::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[async_trait]
impl DidCache for BoundedDidCache {
    async fn cache_did(&self, did: String, doc: DidDocument) -> AnyResult<()> {
        let now = Instant::now();
        let updated_at_micros = now.duration_since(self.started_at).as_micros();
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut map = self.entries.write().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| now.duration_since(v.inserted_at) < self.max_ttl);
        if !map.contains_key(&did) && map.len() >= self.max_entries {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| (v.inserted_at, v.seq))
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(
            did,
            CacheEntry {
                doc,
                inserted_at: now,
                updated_at_micros,
                seq,
            },
        );
        Ok(())
    }

    async fn refresh_cache(&self, did: String, get_doc: GetDocFn) -> AnyResult<()> {
        match get_doc().await? {
            Some(doc) => self.cache_did(did, doc).await,
            None => self.clear_entry(did).await,
        }
    }

    async fn check_cache(&self, did: String) -> AnyResult<Option<CacheResult>> {
        let now = Instant::now();
        let entry = {
            let map = self.entries.read().unwrap_or_else(|e| e.into_inner());
            map.get(&did).cloned()
        };
        let Some(entry) = entry else {
            return Ok(None);
        };
        let elapsed = now.duration_since(entry.inserted_at);
        if elapsed >= self.max_ttl {
            self.clear_entry(did).await?;
            return Ok(None);
        }
        Ok(Some(CacheResult {
            did,
            doc: entry.doc,
            updated_at: entry.updated_at_micros,
            stale: elapsed >= self.stale_ttl,
            expired: false,
        }))
    }

    async fn clear_entry(&self, did: String) -> AnyResult<()> {
        let mut map = self.entries.write().unwrap_or_else(|e| e.into_inner());
        map.remove(&did);
        Ok(())
    }

    async fn clear(&self) -> AnyResult<()> {
        let mut map = self.entries.write().unwrap_or_else(|e| e.into_inner());
        map.clear();
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct IdResolverSigningKeyResolver {
    resolver: IdResolver,
}

impl IdResolverSigningKeyResolver {
    pub fn new(plc_url: Option<String>, policy: NetworkPolicy) -> Self {
        Self::with_limits(
            plc_url,
            policy,
            DEFAULT_DID_RESOLVE_TIMEOUT,
            DEFAULT_DID_CACHE_MAX_ENTRIES,
            DEFAULT_DID_CACHE_TTL,
        )
    }

    pub fn with_limits(
        plc_url: Option<String>,
        policy: NetworkPolicy,
        timeout: Duration,
        max_cache_entries: usize,
        cache_ttl: Duration,
    ) -> Self {
        let cache = Arc::new(BoundedDidCache::new(max_cache_entries, cache_ttl));
        Self::with_cache(plc_url, policy, timeout, cache)
    }

    pub fn with_cache(
        plc_url: Option<String>,
        policy: NetworkPolicy,
        timeout: Duration,
        cache: Arc<dyn DidCache>,
    ) -> Self {
        let resolver = IdResolver::new(IdentityResolverOpts {
            timeout: Some(timeout),
            plc_url,
            did_cache: Some(cache),
            backup_nameservers: None,
        })
        .with_network(policy);
        Self { resolver }
    }
}

fn parse_iss_did_and_key_id(iss: &str) -> Result<(&str, &'static str), ServiceJwtError> {
    let (bare_did, key_id) = match iss.split_once('#') {
        None => (iss, "atproto"),
        Some((did, "atproto")) => (did, "atproto"),
        Some((did, "atproto_labeler")) => (did, "atproto_label"),
        Some(_) => return Err(ServiceJwtError::BadJwtIss),
    };
    Did::parse(bare_did).map_err(|_| ServiceJwtError::BadJwtIss)?;
    Ok((bare_did, key_id))
}

fn extract_signing_key(
    iss_did: &str,
    key_id: &str,
    doc: &DidDocument,
) -> Result<String, ServiceJwtError> {
    let methods = doc.verification_method.as_deref().ok_or_else(|| {
        ServiceJwtError::KeyResolution("DID document missing verification methods".to_owned())
    })?;
    let expected_short_id = format!("#{key_id}");
    let expected_full_id = format!("{iss_did}#{key_id}");
    let method = methods
        .iter()
        .find(|m| m.id == expected_short_id || m.id == expected_full_id)
        .ok_or_else(|| {
            ServiceJwtError::KeyResolution(format!("DID document missing #{key_id} key"))
        })?;
    let multibase = method.public_key_multibase.as_ref().ok_or_else(|| {
        ServiceJwtError::KeyResolution(format!("#{key_id} key missing multibase material"))
    })?;
    let material = VerificationMaterial {
        r#type: method.r#type.clone(),
        public_key_multibase: multibase.clone(),
    };
    get_did_key_from_multibase(material)
        .map_err(|e| {
            ServiceJwtError::KeyResolution(format!("invalid #{key_id} key material: {e}"))
        })?
        .ok_or_else(|| {
            ServiceJwtError::KeyResolution(format!(
                "unsupported #{key_id} key type: {}",
                method.r#type
            ))
        })
}

#[async_trait]
impl SigningKeyResolver for IdResolverSigningKeyResolver {
    async fn resolve_signing_key(
        &self,
        iss: &str,
        force_refresh: bool,
    ) -> Result<String, ServiceJwtError> {
        let (bare_did, key_id) = parse_iss_did_and_key_id(iss)?;
        let doc = self
            .resolver
            .did
            .resolve(bare_did.to_owned(), Some(force_refresh))
            .await
            .map_err(|e| ServiceJwtError::KeyResolution(format!("DID resolution failed: {e}")))?
            .ok_or_else(|| ServiceJwtError::KeyResolution(format!("DID not found: {bare_did}")))?;
        extract_signing_key(bare_did, key_id, &doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Path;
    use axum::routing::get;
    use axum::{Json, Router};
    use rsky_common::sign::{public_key_from_secret, secret_key_from_hex};
    use rsky_crypto::constants::{P256_JWT_ALG, SECP256K1_JWT_ALG};
    use rsky_crypto::did::{format_did_key, parse_did_key};
    use serde_json::{json, Value};
    use std::sync::atomic::AtomicUsize;

    const SK_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn sample_secp256k1_did_key() -> (String, String, String) {
        let sk = secret_key_from_hex(SK_HEX).expect("sk");
        let pk = public_key_from_secret(&sk);
        let did_key = format_did_key(
            SECP256K1_JWT_ALG.to_owned(),
            pk.serialize_uncompressed().to_vec(),
        )
        .expect("did:key");
        let multikey = did_key.strip_prefix("did:key:").expect("prefix").to_owned();
        let legacy_b58 = format!("z{}", bs58_encode(&pk.serialize()));
        (did_key, multikey, legacy_b58)
    }

    fn bs58_encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let mut digits = vec![0u8];
        for &byte in bytes {
            let mut carry = u32::from(byte);
            for d in &mut digits {
                carry += u32::from(*d) << 8;
                *d = (carry % 58) as u8;
                carry /= 58;
            }
            while carry > 0 {
                digits.push((carry % 58) as u8);
                carry /= 58;
            }
        }
        let mut out = String::new();
        for &b in bytes.iter().take_while(|&&b| b == 0) {
            let _ = b;
            out.push('1');
        }
        for &d in digits.iter().rev() {
            out.push(ALPHABET[usize::from(d)] as char);
        }
        out
    }

    async fn serve_did_docs(docs: HashMap<String, Value>) -> (u16, Arc<AtomicUsize>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let docs = Arc::new(docs);
        let docs_web = Arc::clone(&docs);
        let hits_web = Arc::clone(&hits);
        #[expect(
            clippy::disallowed_methods,
            reason = "in-process mock DID server in unit test"
        )]
        let app = Router::new()
            .route(
                "/.well-known/did.json",
                get(move || {
                    let docs = Arc::clone(&docs_web);
                    let hits = Arc::clone(&hits_web);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Json(docs.get("web").cloned().unwrap_or(Value::Null))
                    }
                }),
            )
            .route(
                "/{did}",
                get(move |Path(did): Path<String>| {
                    let docs = Arc::clone(&docs);
                    let hits = Arc::clone(&hits_clone);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Json(docs.get(&did).cloned().unwrap_or(Value::Null))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (port, hits)
    }

    #[tokio::test]
    async fn resolves_plc_multikey_and_legacy_2019_keys_and_caches() {
        let (expected_did_key, multikey, legacy_k256) = sample_secp256k1_did_key();
        let plc_multi = "did:plc:multikey0000000000000001";
        let plc_k256 = "did:plc:legacyk25600000000000001";
        let plc_p256 = "did:plc:legacyp25600000000000001";
        let p256_compressed: [u8; 33] = [
            0x03, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96,
        ];
        let legacy_p256 = format!("z{}", bs58_encode(&p256_compressed));

        let mut docs = HashMap::new();
        docs.insert(
            plc_multi.to_owned(),
            json!({
                "id": plc_multi,
                "verificationMethod": [{
                    "id": format!("{plc_multi}#atproto"),
                    "type": "Multikey",
                    "controller": plc_multi,
                    "publicKeyMultibase": multikey,
                }]
            }),
        );
        docs.insert(
            plc_k256.to_owned(),
            json!({
                "id": plc_k256,
                "verificationMethod": [{
                    "id": "#atproto",
                    "type": "EcdsaSecp256k1VerificationKey2019",
                    "controller": plc_k256,
                    "publicKeyMultibase": legacy_k256,
                }]
            }),
        );
        docs.insert(
            plc_p256.to_owned(),
            json!({
                "id": plc_p256,
                "verificationMethod": [{
                    "id": format!("{plc_p256}#atproto"),
                    "type": "EcdsaSecp256r1VerificationKey2019",
                    "controller": plc_p256,
                    "publicKeyMultibase": legacy_p256,
                }]
            }),
        );

        let (port, hits) = serve_did_docs(docs).await;
        let resolver = IdResolverSigningKeyResolver::new(
            Some(format!("http://127.0.0.1:{port}")),
            NetworkPolicy::PERMISSIVE,
        );

        let k1 = resolver
            .resolve_signing_key(plc_multi, false)
            .await
            .expect("multikey");
        assert_eq!(k1, expected_did_key);
        let k1_cached = resolver
            .resolve_signing_key(plc_multi, false)
            .await
            .expect("cached");
        assert_eq!(k1_cached, expected_did_key);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // force_refresh hits origin again.
        let _ = resolver
            .resolve_signing_key(plc_multi, true)
            .await
            .expect("force refresh");
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        let k2 = resolver
            .resolve_signing_key(plc_k256, false)
            .await
            .expect("legacy k256");
        assert_eq!(k2, expected_did_key);

        let k3 = resolver
            .resolve_signing_key(plc_p256, false)
            .await
            .expect("legacy p256");
        assert_eq!(parse_did_key(&k3).expect("parse").jwt_alg, P256_JWT_ALG);
    }

    #[tokio::test]
    async fn did_web_enforces_atproto_no_path_and_ssrf_policy() {
        let (expected_did_key, multikey, _) = sample_secp256k1_did_key();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let did_web = format!("did:web:localhost%3A{port}");
        let doc = json!({
            "id": did_web,
            "verificationMethod": [{
                "id": format!("{did_web}#atproto"),
                "type": "Multikey",
                "controller": did_web,
                "publicKeyMultibase": multikey,
            }]
        });
        #[expect(
            clippy::disallowed_methods,
            reason = "in-process mock did:web server in unit test"
        )]
        let app = Router::new().route(
            "/.well-known/did.json",
            get(move || {
                let doc = doc.clone();
                async move { Json(doc) }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Public policy MUST reject loopback did:web (SSRF protection).
        let public = IdResolverSigningKeyResolver::new(None, NetworkPolicy::PUBLIC);
        assert!(public.resolve_signing_key(&did_web, false).await.is_err());

        // Permissive policy resolves valid host-only did:web.
        let local = IdResolverSigningKeyResolver::new(None, NetworkPolicy::PERMISSIVE);
        let got = local
            .resolve_signing_key(&did_web, false)
            .await
            .expect("did:web");
        assert_eq!(got, expected_did_key);

        // ATProto forbids path segments in did:web (e.g. did:web:example.com:u:alice).
        let with_path = format!("did:web:localhost%3A{port}:u:alice");
        assert!(local.resolve_signing_key(&with_path, false).await.is_err());

        // #atproto fragment resolves #atproto key; unknown fragments return BadJwtIss.
        let with_atproto = format!("{did_web}#atproto");
        assert_eq!(
            local
                .resolve_signing_key(&with_atproto, false)
                .await
                .expect("did:web#atproto"),
            expected_did_key
        );
        let with_unknown = format!("{did_web}#atproto_pds");
        assert_eq!(
            local.resolve_signing_key(&with_unknown, false).await,
            Err(ServiceJwtError::BadJwtIss)
        );
    }

    #[test]
    fn fragment_routing_selects_atproto_or_atproto_label_and_rejects_unknown() {
        let (did_key_atproto, multikey_atproto, _) = sample_secp256k1_did_key();
        let sk2 =
            secret_key_from_hex("2222222222222222222222222222222222222222222222222222222222222222")
                .expect("sk2");
        let pk2 = public_key_from_secret(&sk2);
        let did_key_label = format_did_key(
            SECP256K1_JWT_ALG.to_owned(),
            pk2.serialize_uncompressed().to_vec(),
        )
        .expect("label did:key");
        let multikey_label = did_key_label
            .strip_prefix("did:key:")
            .expect("prefix")
            .to_owned();

        let base_did = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
        let doc: DidDocument = serde_json::from_value(json!({
            "id": base_did,
            "verificationMethod": [
                {
                    "id": format!("{base_did}#atproto"),
                    "type": "Multikey",
                    "controller": base_did,
                    "publicKeyMultibase": multikey_atproto,
                },
                {
                    "id": format!("{base_did}#atproto_label"),
                    "type": "Multikey",
                    "controller": base_did,
                    "publicKeyMultibase": multikey_label,
                }
            ]
        }))
        .expect("doc");

        let (d1, k1) = parse_iss_did_and_key_id(base_did).expect("bare");
        assert_eq!((d1, k1), (base_did, "atproto"));
        assert_eq!(
            extract_signing_key(d1, k1, &doc).expect("k1"),
            did_key_atproto
        );

        let iss_atproto = format!("{base_did}#atproto");
        let (d2, k2) = parse_iss_did_and_key_id(&iss_atproto).expect("#atproto");
        assert_eq!((d2, k2), (base_did, "atproto"));
        assert_eq!(
            extract_signing_key(d2, k2, &doc).expect("k2"),
            did_key_atproto
        );

        let iss_labeler = format!("{base_did}#atproto_labeler");
        let (d3, k3) = parse_iss_did_and_key_id(&iss_labeler).expect("#labeler");
        assert_eq!((d3, k3), (base_did, "atproto_label"));
        assert_eq!(
            extract_signing_key(d3, k3, &doc).expect("k3"),
            did_key_label
        );

        for bad in [
            format!("{base_did}#atproto_pds"),
            format!("{base_did}#atproto_label"),
            format!("{base_did}#"),
            format!("{base_did}#other"),
        ] {
            assert_eq!(
                parse_iss_did_and_key_id(&bad),
                Err(ServiceJwtError::BadJwtIss),
                "expected BadJwtIss for {bad}"
            );
        }
    }

    #[tokio::test]
    async fn bounded_cache_evicts_oldest_and_expires_by_ttl() {
        let cache = BoundedDidCache::new(2, Duration::from_millis(50));
        let mk_doc = |id: &str| DidDocument {
            context: None,
            id: id.to_owned(),
            also_known_as: None,
            verification_method: None,
            service: None,
        };
        cache
            .cache_did("did:plc:a".to_owned(), mk_doc("did:plc:a"))
            .await
            .expect("cache a");
        cache
            .cache_did("did:plc:b".to_owned(), mk_doc("did:plc:b"))
            .await
            .expect("cache b");
        cache
            .cache_did("did:plc:c".to_owned(), mk_doc("did:plc:c"))
            .await
            .expect("cache c");
        assert_eq!(cache.len(), 2);
        assert!(cache
            .check_cache("did:plc:a".to_owned())
            .await
            .expect("check a")
            .is_none());
        assert!(cache
            .check_cache("did:plc:b".to_owned())
            .await
            .expect("check b")
            .is_some());

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(cache
            .check_cache("did:plc:b".to_owned())
            .await
            .expect("expired b")
            .is_none());
    }
}
