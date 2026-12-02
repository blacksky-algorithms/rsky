//! `did:plc` operations for groups: building, signing, deriving the DID,
//! and publishing to the PLC directory.

use super::{dag_cbor_cid, HostKey};
use crate::error::{GroupHostError, Result};
use crate::state::AppState;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// A `plc_url` of this value keeps identities on this host alone, for tests
/// and isolated deployments.
pub const LOCAL_PLC: &str = "local";

pub struct Identity<'a> {
    pub rotation_keys: Vec<String>,
    pub signing: &'a str,
    pub kem: Option<&'a str>,
    pub handle: &'a str,
    pub endpoint: &'a str,
}

pub fn unsigned_op(id: &Identity, prev: Option<String>) -> Value {
    let mut methods = Map::new();
    methods.insert("atproto".into(), json!(id.signing));
    if let Some(kem) = id.kem {
        methods.insert("atproto_kem".into(), json!(kem));
    }
    json!({
        "type": "plc_operation",
        "rotationKeys": id.rotation_keys,
        "verificationMethods": methods,
        "alsoKnownAs": [format!("at://{}", id.handle)],
        "services": {
            "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": id.endpoint }
        },
        "prev": prev,
    })
}

pub fn sign(mut op: Value, key: &HostKey) -> Result<Value> {
    if let Some(obj) = op.as_object_mut() {
        obj.remove("sig");
    }
    let bytes = rsky_common::struct_to_cbor(&op)
        .map_err(|e| GroupHostError::Internal(format!("encoding operation: {e}")))?;
    op["sig"] = json!(URL_SAFE_NO_PAD.encode(key.sign(&bytes)));
    Ok(op)
}

/// Whether `op` is signed by `did_key`.
pub fn verify(op: &Value, did_key: &str) -> bool {
    let Some(sig) = op["sig"]
        .as_str()
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
    else {
        return false;
    };
    let mut unsigned = op.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("sig");
    }
    let Ok(bytes) = rsky_common::struct_to_cbor(&unsigned) else {
        return false;
    };
    let digest = Sha256::digest(&bytes);
    rsky_crypto::verify::verify_signature_digest(&did_key.to_string(), &digest, &sig, None)
        .unwrap_or(false)
}

pub fn did_for(genesis: &Value) -> Result<String> {
    let bytes = rsky_common::struct_to_cbor(genesis)
        .map_err(|e| GroupHostError::Internal(format!("encoding operation: {e}")))?;
    let hash = super::base32_lower(&Sha256::digest(&bytes));
    Ok(format!("did:plc:{}", &hash[..24]))
}

pub fn op_cid(op: &Value) -> Result<String> {
    dag_cbor_cid(op)
}

/// The operation following `prev`, with `edit` applied to a copy of it.
pub fn next_op(prev: &Value, edit: impl FnOnce(&mut Value)) -> Result<Value> {
    let mut op = prev.clone();
    if let Some(obj) = op.as_object_mut() {
        obj.remove("sig");
    }
    op["prev"] = json!(op_cid(prev)?);
    op["type"] = json!("plc_operation");
    edit(&mut op);
    Ok(op)
}

pub fn tombstone(prev: &Value) -> Result<Value> {
    Ok(json!({ "type": "plc_tombstone", "prev": op_cid(prev)? }))
}

/// The DID document an operation describes.
pub fn document(did: &str, op: &Value) -> Value {
    let methods = op["verificationMethods"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(id, key)| {
                    let multibase = key.as_str()?.strip_prefix("did:key:")?;
                    Some(json!({
                        "id": format!("{did}#{id}"),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": multibase,
                    }))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let services = op["services"]
        .as_object()
        .map(|s| {
            s.iter()
                .map(|(id, svc)| {
                    json!({
                        "id": format!("#{id}"),
                        "type": svc["type"],
                        "serviceEndpoint": svc["endpoint"],
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1",
            "https://w3id.org/security/suites/secp256k1-2019/v1"
        ],
        "id": did,
        "alsoKnownAs": op["alsoKnownAs"],
        "verificationMethod": methods,
        "service": services,
    })
}

/// The `did:key` a DID document names for `#{id}`.
pub fn doc_key(doc: &Value, id: &str) -> Option<String> {
    doc["verificationMethod"]
        .as_array()?
        .iter()
        .find(|m| {
            m["id"]
                .as_str()
                .is_some_and(|i| i.ends_with(&format!("#{id}")))
        })
        .and_then(|m| m["publicKeyMultibase"].as_str())
        .map(|mb| format!("did:key:{mb}"))
}

/// The PDS endpoint a DID document names.
pub fn doc_pds(doc: &Value) -> Option<String> {
    doc["service"]
        .as_array()?
        .iter()
        .find(|s| {
            s["id"]
                .as_str()
                .is_some_and(|i| i.ends_with("#atproto_pds"))
        })
        .and_then(|s| s["serviceEndpoint"].as_str())
        .map(|s| s.trim_end_matches('/').to_string())
}

pub fn doc_handle(doc: &Value) -> Option<String> {
    doc["alsoKnownAs"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find_map(|a| a.strip_prefix("at://"))
        .map(str::to_string)
}

fn is_local(state: &AppState) -> bool {
    state.config.plc_url == LOCAL_PLC
}

fn plc_url(state: &AppState) -> &str {
    state.config.plc_url.trim_end_matches('/')
}

fn upstream(e: impl std::fmt::Display) -> GroupHostError {
    GroupHostError::SpaceHost(format!("PLC directory: {e}"))
}

/// Publishes `op` as `did`'s next operation.
pub async fn submit(state: &AppState, did: &str, op: &Value) -> Result<()> {
    if is_local(state) {
        return Ok(());
    }
    let res = state
        .http_client
        .post(format!("{}/{did}", plc_url(state)))
        .json(op)
        .send()
        .await
        .map_err(upstream)?;
    let status = res.status();
    if status.is_success() {
        return Ok(());
    }
    let said = res.text().await.unwrap_or_default();
    tracing::warn!(did, %status, said, "PLC directory refused an operation");
    if status.is_client_error() {
        Err(GroupHostError::BadRequest(format!(
            "InvalidOperation: the PLC directory refused it ({status}): {said}"
        )))
    } else {
        Err(upstream(format!("{status}: {said}")))
    }
}

/// `did`'s DID document: from the directory, or from `local_op` when
/// identities are kept on this host.
pub async fn resolve(state: &AppState, did: &str, local_op: Option<&str>) -> Result<Value> {
    if is_local(state) || !did.starts_with("did:plc:") {
        if let Some(op) = local_op {
            let op: Value = serde_json::from_str(op)
                .map_err(|e| GroupHostError::Storage(format!("stored operation: {e}")))?;
            return Ok(document(did, &op));
        }
        if is_local(state) {
            return Err(GroupHostError::NotFound(format!("no document for {did}")));
        }
    }
    if let Some(host) = did.strip_prefix("did:web:") {
        let url = format!("https://{}/.well-known/did.json", host.replace("%3A", ":"));
        let res = super::outbound::get(&url, &[])
            .await
            .map_err(|_| GroupHostError::NotFound(format!("no document for {did}")))?;
        return super::outbound::json(res)
            .await
            .map_err(|e| GroupHostError::SpaceHost(e.message));
    }
    let res = state
        .http_client
        .get(format!("{}/{did}", plc_url(state)))
        .send()
        .await
        .map_err(upstream)?;
    if !res.status().is_success() {
        return Err(GroupHostError::NotFound(format!("no document for {did}")));
    }
    res.json().await.map_err(upstream)
}

/// The operation the group's next one builds on: the directory's last,
/// or the one kept here when identities stay on this host.
pub async fn current_op(state: &AppState, did: &str, stored: Option<&str>) -> Result<Value> {
    if !is_local(state) {
        return last_op(state, did).await;
    }
    stored
        .and_then(|op| serde_json::from_str(op).ok())
        .ok_or_else(|| {
            GroupHostError::BadRequest(
                "NotController: this host holds no operation for the group".into(),
            )
        })
}

/// `did`'s last operation, as the directory has it.
pub async fn last_op(state: &AppState, did: &str) -> Result<Value> {
    let res = state
        .http_client
        .get(format!("{}/{did}/log/last", plc_url(state)))
        .send()
        .await
        .map_err(upstream)?;
    if !res.status().is_success() {
        return Err(GroupHostError::NotFound(format!("no operations for {did}")));
    }
    res.json().await.map_err(upstream)
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;

    fn identity<'a>(signing: &'a str, kem: &'a str) -> Identity<'a> {
        Identity {
            rotation_keys: vec!["did:key:zrot".into()],
            signing,
            kem: Some(kem),
            handle: "g.groups.test",
            endpoint: "https://groups.test",
        }
    }

    #[test]
    fn dag_cbor_maps_are_canonically_ordered() {
        let bytes = rsky_common::struct_to_cbor(&json!({ "bb": 1, "a": 2, "ccc": 3 })).unwrap();
        assert_eq!(&bytes[..3], &[0xa3, 0x61, b'a']);
        assert_eq!(&bytes[4..7], &[0x62, b'b', b'b']);
    }

    #[test]
    fn genesis_signs_and_derives_a_did() {
        let (signing, kem, rot) = (
            HostKey::generate(),
            HostKey::generate(),
            HostKey::generate(),
        );
        let (sk, kk) = (signing.did_key(), kem.did_key());
        let op = sign(unsigned_op(&identity(&sk, &kk), None), &rot).unwrap();
        assert!(verify(&op, &rot.did_key()));
        assert!(!verify(&op, &signing.did_key()));
        assert!(!verify(&json!({}), &rot.did_key()));
        let did = did_for(&op).unwrap();
        assert!(did.starts_with("did:plc:") && did.len() == 32);
        let doc = document(&did, &op);
        assert_eq!(doc_key(&doc, "atproto"), Some(sk));
        assert_eq!(doc_key(&doc, "atproto_kem"), Some(kk));
        assert_eq!(doc_pds(&doc).as_deref(), Some("https://groups.test"));
        assert_eq!(doc_handle(&doc).as_deref(), Some("g.groups.test"));
        let next = next_op(&op, |o| o["alsoKnownAs"] = json!(["at://x.test"])).unwrap();
        assert_eq!(next["prev"], json!(op_cid(&op).unwrap()));
        assert!(next.get("sig").is_none());
        assert_eq!(tombstone(&op).unwrap()["type"], "plc_tombstone");
        assert_eq!(doc_key(&json!({}), "atproto"), None);
        assert_eq!(doc_pds(&json!({})), None);
        assert_eq!(doc_handle(&json!({})), None);
    }

    #[tokio::test]
    async fn submit_and_resolve_against_a_directory() {
        let plc = MockPlc::default();
        let url = plc.serve().await;
        let h = harness_with(config("groups.test", &url));
        let key = HostKey::generate();
        let kd = key.did_key();
        let op = sign(unsigned_op(&identity(&kd, &kd), None), &key).unwrap();
        let did = did_for(&op).unwrap();
        submit(&h.state, &did, &op).await.unwrap();
        assert_eq!(plc.last(&did), Some(op.clone()));
        assert_eq!(last_op(&h.state, &did).await.unwrap(), op);
        assert!(last_op(&h.state, "did:plc:missing").await.is_err());
        let doc = resolve(&h.state, &did, None).await.unwrap();
        assert_eq!(doc["id"], json!(did));
        assert!(matches!(
            resolve(&h.state, "did:plc:missing", None).await,
            Err(GroupHostError::NotFound(_))
        ));
        plc.set_fail(true);
        let err = submit(&h.state, &did, &op).await.unwrap_err();
        assert!(err.to_string().starts_with("InvalidOperation"));
        let dead = harness_with(config("groups.test", "http://127.0.0.1:1"));
        assert!(matches!(
            submit(&dead.state, &did, &op).await,
            Err(GroupHostError::SpaceHost(_))
        ));
        assert!(resolve(&dead.state, &did, None).await.is_err());
        assert!(last_op(&dead.state, &did).await.is_err());
    }

    #[tokio::test]
    async fn local_mode_never_calls_out() {
        let h = harness();
        let key = HostKey::generate();
        let kd = key.did_key();
        let op = sign(unsigned_op(&identity(&kd, &kd), None), &key).unwrap();
        submit(&h.state, "did:plc:x", &op).await.unwrap();
        let doc = resolve(&h.state, "did:plc:x", Some(&op.to_string()))
            .await
            .unwrap();
        assert_eq!(doc_key(&doc, "atproto"), Some(kd));
        assert!(resolve(&h.state, "did:plc:x", None).await.is_err());
        assert!(resolve(&h.state, "did:plc:x", Some("not json"))
            .await
            .is_err());
    }
}
