//! Reads a space out of a running rsky-pds with atproto-crates' spaces
//! client, and prints what it read as JSON on stdout.
//!
//! Driven by `rsky-pds/tests/space_crates_client_tests.rs`, which starts the
//! PDS, creates the space, runs the OAuth flow, and passes the result here.
//!
//! This is a second reader beside the reference's own `@atproto/lex-space`
//! (`scripts/reference-client/`). atproto-crates is a separate Rust
//! implementation of 0016, by another author, and it tracks the beta: its
//! `KID_SPACE_CREDENTIAL` is `#atproto` and it refuses the retired
//! `#atproto_space`, the same call rsky makes.
//!
//! It reads on a **space credential**, not on the session, because a session
//! read checks nothing: on a credential the client verifies the host's record
//! and commit MACs against the author's `#atproto_kem` key and checks each
//! value against its CID. That verification is the point of the test.
//!
//! Its own crate, outside rsky's workspace, because its dependency comes from
//! a git host rather than crates.io and no rsky build should have to fetch it.

use async_trait::async_trait;
use atproto_identity::key::KeyData;
use atproto_identity::model::Document;
use atproto_space::types::SpaceUri;
use atproto_space_client::kem_keys::KemKeySource;
use atproto_space_client::{
    ListRecords, SpaceAccess, SpaceHosts, get_latest_commit, get_record, kem_key_from_document,
    list_records, space_read_credential,
};
// The client's own reqwest, re-exported. Declaring our own would put a second
// copy in the graph, and `Client` from one is not `Client` from the other.
use atproto_space_client::reqwest;
use serde_json::{Value, json};

fn need(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing env {name}"))
}

/// The test's PLC, asked directly. A real syncer would resolve through an
/// identity resolver with a cache; here the document is two hops away and the
/// point is the MAC, not the resolution.
struct TestPlc {
    http: reqwest::Client,
    plc_url: String,
}

#[async_trait]
impl KemKeySource for TestPlc {
    async fn kem_key(&self, did: &str, _refresh: bool) -> anyhow::Result<KeyData> {
        let document: Document = self
            .http
            .get(format!("{}/{did}", self.plc_url))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(kem_key_from_document(&document)?)
    }
}

#[tokio::main]
async fn main() {
    let host = need("RSKY_URL");
    let space = SpaceUri::parse(&need("SPACE")).expect("a space uri");
    let repo = need("REPO");
    let collection = need("COLLECTION");
    let rkey = need("RKEY");
    let access_token = need("ACCESS_TOKEN");

    // The same P-256 private key the test's DPoP proofs were signed with, so
    // the proofs this client makes are bound to the token the test obtained.
    let dpop_key = KeyData::new(
        atproto_identity::key::KeyType::P256Private,
        hex::decode(need("DPOP_KEY_HEX")).expect("the dpop key is hex"),
    );

    let http = reqwest::Client::new();
    let keys = TestPlc {
        http: http.clone(),
        plc_url: need("PLC_URL"),
    };

    // Hop 1 at the member's own PDS, hop 2 at the authority: here the same
    // host, because the account that owns the space is the one reading it.
    let grant = match space_read_credential(
        &http,
        SpaceHosts {
            member_pds: &host,
            authority: &host,
        },
        &dpop_key,
        &access_token,
        &space,
        None,
    )
    .await
    {
        Ok(grant) => grant,
        Err(error) => {
            println!(
                "{}",
                json!({"failed": "credential", "steps": {"credential": {"ok": false, "error": error.to_string()}}})
            );
            std::process::exit(1);
        }
    };

    let access = SpaceAccess::credential(&http, &host, &grant).with_kem_keys(&keys);

    let mut steps = serde_json::Map::new();
    let mut failed: Option<String> = None;
    let mut step = |name: &str, result: Result<Value, String>| match result {
        Ok(value) => {
            steps.insert(name.to_string(), json!({"ok": true, "value": value}));
        }
        Err(error) => {
            steps.insert(name.to_string(), json!({"ok": false, "error": error}));
            failed.get_or_insert_with(|| name.to_string());
        }
    };

    step(
        "credential",
        Ok(json!({"sub": grant.claims.sub.to_string()})),
    );

    step(
        "getRecord",
        get_record(access, &space, &repo, &collection, &rkey)
            .await
            .map(|record| json!({"uri": record.uri, "cid": record.cid, "value": record.value}))
            .map_err(|e| e.to_string()),
    );

    step(
        "listRecords",
        list_records(
            access,
            &ListRecords {
                space: &space,
                repo: &repo,
                collection: Some(&collection),
                cursor: None,
                limit: None,
                exclude_values: None,
            },
        )
        .await
        .map(|page| {
            json!(
                page.records
                    .into_iter()
                    .map(|r| json!({"collection": r.collection, "rkey": r.rkey, "cid": r.cid, "value": r.value}))
                    .collect::<Vec<_>>()
            )
        })
        .map_err(|e| e.to_string()),
    );

    step(
        "getLatestCommit",
        get_latest_commit(access, &space, &repo)
            .await
            .map(|commit| json!({"repo": commit.repo, "space": commit.space, "rev": commit.rev}))
            .map_err(|e| e.to_string()),
    );

    let out = json!({"space": space.to_string(), "repo": repo, "steps": steps, "failed": failed});
    println!("{out}");
    if failed.is_some() {
        std::process::exit(1);
    }
}
