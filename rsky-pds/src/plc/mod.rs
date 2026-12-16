use crate::plc::operations::{update_atproto_key_op, update_handle_op, update_kem_key_op};
use crate::plc::types::{CompatibleOp, OpOrTombstone};
use crate::APP_USER_AGENT;
use anyhow::{bail, Result};
use rsky_common::encode_uri_component;
use secp256k1::SecretKey;
use serde::de::DeserializeOwned;
use std::time::Duration;
use types::{AuditLogEntry, CompatibleOpOrTombstone, DocumentData};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The directory answered a request with an error status.
#[derive(Debug, thiserror::Error)]
#[error("the plc directory answered {status}: {body}")]
pub struct DirectoryError {
    pub status: u16,
    pub body: String,
}

/// The status the directory refused a request with, if that is why `error` was raised.
pub fn directory_status(error: &anyhow::Error) -> Option<u16> {
    error.downcast_ref::<DirectoryError>().map(|e| e.status)
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(APP_USER_AGENT)
        .timeout(REQUEST_TIMEOUT)
        .build()?)
}

async fn ensure_success(response: reqwest::Response) -> Result<reqwest::Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await?;
    bail!(DirectoryError {
        status: status.as_u16(),
        body
    })
}

/// How an update relates to the identifier's latest operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Follows {
    /// Built on the latest operation, so the directory refuses it if the identifier has moved on.
    Head,
    /// Signed by the client, who may be recovering the identifier from an earlier operation.
    Any,
}

/// An update tells the directory what it follows, which also tells it from the creation of an
/// identifier (did:plc v0.3.1).
fn if_match(op: &OpOrTombstone, follows: Follows) -> Option<String> {
    let prev = match op {
        OpOrTombstone::Operation(op) => op.prev.clone(),
        OpOrTombstone::Tombstone(op) => Some(op.prev.clone()),
    };
    prev.map(|prev| match follows {
        Follows::Head => format!("\"{prev}\""),
        Follows::Any => "*".to_owned(),
    })
}

pub struct Client {
    pub url: String,
}

impl Client {
    pub fn new(url: String) -> Self {
        Self { url }
    }

    pub fn post_op_url(&self, did: &String) -> String {
        format!("{0}/{1}", self.url, encode_uri_component(did))
    }

    // @TODO: Add better failure mode here
    async fn make_get_req<T: DeserializeOwned>(
        &self,
        url: String,
        params: Option<Vec<(&str, String)>>,
    ) -> Result<T> {
        let mut builder = http_client()?
            .get(url)
            .header("Connection", "Keep-Alive")
            .header("Keep-Alive", "timeout=5, max=1000");
        if let Some(params) = params {
            builder = builder.query(&params);
        }
        let res = ensure_success(builder.send().await?).await?;
        Ok(res.json().await?)
    }

    pub async fn send_operation(&self, did: &String, op: &OpOrTombstone) -> Result<()> {
        self.send(did, op, Follows::Head).await
    }

    /// Sends an operation the client signed. The directory is asked only that the identifier
    /// exists, since a recovery operation follows an earlier operation than the latest.
    pub async fn send_client_operation(&self, did: &String, op: &OpOrTombstone) -> Result<()> {
        self.send(did, op, Follows::Any).await
    }

    async fn send(&self, did: &String, op: &OpOrTombstone, follows: Follows) -> Result<()> {
        let mut builder = http_client()?
            .post(self.post_op_url(did))
            .json(op)
            .header("Connection", "Keep-Alive")
            .header("Keep-Alive", "timeout=5, max=1000");
        if let Some(if_match) = if_match(op, follows) {
            builder = builder.header("If-Match", if_match);
        }
        ensure_success(builder.send().await?).await?;
        Ok(())
    }

    pub async fn get_document_data(&self, did: &String) -> Result<DocumentData> {
        match self
            .make_get_req(
                format!("{0}/{1}/data", self.url, encode_uri_component(did)),
                None,
            )
            .await
        {
            Ok(res) => Ok(res),
            Err(error) => bail!(error.to_string()),
        }
    }

    /// The directory's full operation history for a DID, nullified
    /// operations included.
    pub async fn get_audit_log(&self, did: &String) -> Result<Vec<AuditLogEntry>> {
        match self
            .make_get_req(
                format!("{0}/{1}/log/audit", self.url, encode_uri_component(did)),
                None,
            )
            .await
        {
            Ok(res) => Ok(res),
            Err(error) => bail!(error.to_string()),
        }
    }

    pub async fn get_last_op(&self, did: &String) -> Result<CompatibleOpOrTombstone> {
        self.make_get_req(
            format!("{0}/{1}/log/last", self.url, encode_uri_component(did)),
            None,
        )
        .await
    }

    pub async fn ensure_last_op(&self, did: &String) -> Result<CompatibleOpOrTombstone> {
        let last_op: CompatibleOpOrTombstone = self.get_last_op(did).await?;
        match last_op {
            CompatibleOpOrTombstone::Tombstone(_) => bail!("Cannot apply op to tombstone"),
            _ => Ok(last_op),
        }
    }

    pub async fn update_handle(
        &self,
        did: &String,
        signer: &SecretKey,
        handle: &str,
    ) -> Result<()> {
        let last_op: CompatibleOp = match self.ensure_last_op(did).await? {
            CompatibleOpOrTombstone::CreateOpV1(last_op) => CompatibleOp::CreateOpV1(last_op),
            CompatibleOpOrTombstone::Operation(last_op) => CompatibleOp::Operation(last_op),
            CompatibleOpOrTombstone::Tombstone(_) => {
                panic!("ensure_last_op() didn't prevent tombstone")
            }
        };
        let op = update_handle_op(last_op, signer, handle.to_owned()).await?;
        self.send_operation(did, &OpOrTombstone::Operation(op))
            .await
    }

    pub async fn update_atproto_key(
        &self,
        did: &String,
        signer: &SecretKey,
        signing_key: &str,
    ) -> Result<()> {
        let last_op: CompatibleOp = match self.ensure_last_op(did).await? {
            CompatibleOpOrTombstone::CreateOpV1(last_op) => CompatibleOp::CreateOpV1(last_op),
            CompatibleOpOrTombstone::Operation(last_op) => CompatibleOp::Operation(last_op),
            CompatibleOpOrTombstone::Tombstone(_) => {
                panic!("ensure_last_op() didn't prevent tombstone")
            }
        };
        let op = update_atproto_key_op(last_op, signer, signing_key.to_owned()).await?;
        self.send_operation(did, &OpOrTombstone::Operation(op))
            .await
    }

    /// Publish `kem_key` as the DID's `atproto_kem` verification method.
    /// Returns `false`, sending nothing, when the directory already has it.
    pub async fn update_kem_key(
        &self,
        did: &String,
        signer: &SecretKey,
        kem_key: &str,
    ) -> Result<bool> {
        let last_op: CompatibleOp = match self.get_last_op(did).await? {
            CompatibleOpOrTombstone::CreateOpV1(last_op) => CompatibleOp::CreateOpV1(last_op),
            CompatibleOpOrTombstone::Operation(last_op) => {
                if last_op
                    .verification_methods
                    .get("atproto_kem")
                    .map(String::as_str)
                    == Some(kem_key)
                {
                    return Ok(false);
                }
                CompatibleOp::Operation(last_op)
            }
            CompatibleOpOrTombstone::Tombstone(_) => bail!("Cannot apply op to tombstone"),
        };
        let op = update_kem_key_op(last_op, signer, kem_key.to_owned()).await?;
        self.send_operation(did, &OpOrTombstone::Operation(op))
            .await?;
        Ok(true)
    }
}

pub mod operations;
#[cfg(test)]
pub(crate) mod test_support;
pub mod types;

#[cfg(test)]
mod tests {
    use super::test_support::MockPlc;
    use super::*;
    use crate::plc::types::Operation;
    use rsky_crypto::utils::encode_did_key;
    use secp256k1::{Keypair, Secp256k1};
    use std::collections::BTreeMap;

    fn keypair(byte: u8) -> Keypair {
        let secret = secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
        Keypair::from_secret_key(&Secp256k1::new(), &secret)
    }

    /// update_kem_key sends nothing when the directory already serves the
    /// key, builds on a legacy create operation or an ordinary one without
    /// the key, and refuses a tombstone.
    #[tokio::test]
    async fn update_kem_key_skips_a_published_key_and_refuses_a_tombstone() {
        let rotation = keypair(0x11);
        let kem_key = encode_did_key(&keypair(0x44).public_key());
        let did = "did:plc:alice".to_owned();
        let plc = MockPlc::start(&encode_did_key(&rotation.public_key()), BTreeMap::new());
        let client = Client::new(plc.url.clone());

        let mut published = genesis_op();
        published
            .verification_methods
            .insert("atproto_kem".to_owned(), kem_key.clone());
        plc.set_last_op(&did, serde_json::to_value(&published).unwrap());
        assert!(!client
            .update_kem_key(&did, &rotation.secret_key(), &kem_key)
            .await
            .unwrap());
        assert!(plc.posted().is_empty());

        plc.set_last_op(
            &did,
            serde_json::json!({
                "type": "create",
                "signingKey": encode_did_key(&keypair(0x22).public_key()),
                "recoveryKey": encode_did_key(&rotation.public_key()),
                "handle": "alice.test",
                "service": "https://pds.test",
                "prev": null,
                "sig": "c2ln",
            }),
        );
        assert!(client
            .update_kem_key(&did, &rotation.secret_key(), &kem_key)
            .await
            .unwrap());
        let op: Operation = serde_json::from_value(plc.posted()[0].clone()).unwrap();
        assert_eq!(op.verification_methods.get("atproto_kem"), Some(&kem_key));

        // An ordinary operation without the key gets one that adds it.
        plc.set_last_op(&did, serde_json::to_value(genesis_op()).unwrap());
        assert!(client
            .update_kem_key(&did, &rotation.secret_key(), &kem_key)
            .await
            .unwrap());
        let op: Operation = serde_json::from_value(plc.posted()[1].clone()).unwrap();
        assert_eq!(op.verification_methods.get("atproto_kem"), Some(&kem_key));

        plc.set_last_op(
            &did,
            serde_json::json!({"type": "plc_tombstone", "prev": "bafyprev", "sig": "c2ln"}),
        );
        assert!(client
            .update_kem_key(&did, &rotation.secret_key(), &kem_key)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn update_atproto_key_publishes_the_new_verification_method() {
        let rotation = keypair(0x11);
        let old_key = encode_did_key(&keypair(0x22).public_key());
        let new_key = encode_did_key(&keypair(0x33).public_key());
        let did = "did:plc:alice".to_owned();
        let plc = MockPlc::start(
            &encode_did_key(&rotation.public_key()),
            BTreeMap::from([(did.clone(), old_key.clone())]),
        );
        let client = Client::new(plc.url.clone());

        client
            .update_atproto_key(&did, &rotation.secret_key(), &new_key)
            .await
            .unwrap();

        let posted = plc.posted();
        assert_eq!(posted.len(), 1);
        let op: Operation = serde_json::from_value(posted[0].clone()).unwrap();
        assert_eq!(op.verification_methods.get("atproto"), Some(&new_key));
        assert!(op.prev.is_some());
        assert!(op.sig.is_some());
        assert_eq!(plc.published_key(&did), Some(new_key));
    }

    fn genesis_op() -> Operation {
        Operation {
            r#type: "plc_operation".to_owned(),
            rotation_keys: vec![],
            verification_methods: BTreeMap::new(),
            also_known_as: vec![],
            services: BTreeMap::new(),
            prev: None,
            sig: None,
        }
    }

    #[tokio::test]
    async fn an_update_names_the_operation_it_follows() {
        let rotation = keypair(0x11);
        let did = "did:plc:alice".to_owned();
        let plc = MockPlc::start(&encode_did_key(&rotation.public_key()), BTreeMap::new());
        let client = Client::new(plc.url.clone());

        let genesis = OpOrTombstone::Operation(genesis_op());
        client.send_operation(&did, &genesis).await.unwrap();
        client
            .update_handle(&did, &rotation.secret_key(), "alice.test")
            .await
            .unwrap();
        let tombstone = OpOrTombstone::Tombstone(types::Tombstone {
            r#type: "plc_tombstone".to_owned(),
            prev: "bafyprev".to_owned(),
            sig: None,
        });
        client.send_operation(&did, &tombstone).await.unwrap();
        // An operation the client signed may follow any earlier one; a new identifier follows none.
        client
            .send_client_operation(&did, &tombstone)
            .await
            .unwrap();
        client.send_client_operation(&did, &genesis).await.unwrap();

        let update_prev = plc.posted()[1]["prev"].as_str().unwrap().to_owned();
        assert_eq!(
            plc.if_matches(),
            vec![
                None,
                Some(format!("\"{update_prev}\"")),
                Some("\"bafyprev\"".to_owned()),
                Some("*".to_owned()),
                None
            ]
        );
    }

    #[tokio::test]
    async fn a_refused_request_carries_the_directory_status() {
        let rotation = keypair(0x11);
        let did = "did:plc:alice".to_owned();
        let plc = MockPlc::start(&encode_did_key(&rotation.public_key()), BTreeMap::new());
        let client = Client::new(plc.url.clone());

        plc.refuse_next(&[429]);
        let op = OpOrTombstone::Operation(genesis_op());
        let error = client.send_operation(&did, &op).await.unwrap_err();
        assert_eq!(directory_status(&error), Some(429));
        assert_eq!(error.to_string(), "the plc directory answered 429: refused");
        assert!(plc.posted().is_empty());

        let missing = Client::new(format!("{}/missing", plc.url));
        let error = missing.get_last_op(&did).await.unwrap_err();
        assert_eq!(directory_status(&error), Some(404));
        assert_eq!(directory_status(&anyhow::anyhow!("other")), None);
    }

    #[tokio::test]
    async fn update_atproto_key_propagates_a_directory_error() {
        let rotation = keypair(0x11);
        let plc = MockPlc::start(&encode_did_key(&rotation.public_key()), BTreeMap::new());
        let client = Client::new(format!("{}/missing", plc.url));
        let error = client
            .update_atproto_key(
                &"did:plc:gone".to_owned(),
                &rotation.secret_key(),
                "did:key:whatever",
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.is_empty());
    }
}
