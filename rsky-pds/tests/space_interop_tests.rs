//! rsky and the reference PDS reading each other's spaces, over the wire.
//!
//! The vectors in `rsky-space/tests/reference_vectors.rs` check our codec
//! against archives the reference wrote. This checks the protocol around them:
//! a credential obtained from `authorizeSpaceSync`, presented with an RFC 9421
//! signature, a MAC keyed by an HPKE shared secret, and the archives that come
//! back from `getRepo` and `exportSpaceMeta`. Then the reverse: an archive
//! this crate encoded, which the reference's `importRepo` has to accept.
//!
//! Needs Docker and `TS_PDS_IMAGE`, an `@atproto/pds` 0.6.x image (build one
//! with `docker buildx bake pds` in a checkout of bluesky-social/atproto; see
//! `scripts/reference-vectors/README.md`). Without them the test says it
//! skipped and passes, as `ts_roundtrip_tests` does.

mod common;

use common::start_container_reachable_plc;
use rsky_space::kem::encapsulate;
use rsky_space::mac::{verify_commit_mac, CommitFields, MacProfile, ResponseHeaders};
use rsky_space::star::{
    decode_star, encode_star_as, Drisl, StarFraming, PROFILE_SPACE_META, PROFILE_SPACE_REPO,
};
use serde_json::{json, Value};
use std::process::Command;
use std::time::{Duration, Instant};

const ADMIN: &str = "interop-admin";
const PASSWORD: &str = "interop-pw-123";
const HANDLE: &str = "alice.test";
const SPACE_TYPE: &str = "com.example.forum";
const SKEY: &str = "public";
const COLLECTION: &str = "com.example.post";
const RKEY: &str = "3kfirst";
const MEMBER_ONE: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
const MEMBER_TWO: &str = "did:plc:cccccccccccccccccccccccc";

struct Pds {
    name: String,
    port: u16,
}

impl Pds {
    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
}

impl Drop for Pds {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A P-256 keypair, and the `did:key` a credential is bound to.
fn credential_key() -> (p256::ecdsa::SigningKey, String) {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let did = rsky_crypto::did::format_did_key(
        rsky_crypto::constants::P256_JWT_ALG.to_string(),
        secret
            .public_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec(),
    )
    .expect("format a p256 did:key");
    (p256::ecdsa::SigningKey::from(&secret), did)
}

/// Whether a container can be started at all. Distinguished from a run that
/// fails: no Docker is a reason to skip, but a `docker run` that fails with
/// Docker present is a real failure, not something to pass quietly.
fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

async fn start_pds(image: &str, plc_port: u16) -> Pds {
    let port = free_port();
    let name = format!("rsky-space-interop-{}", std::process::id());
    let data = std::env::temp_dir().join(&name);
    std::fs::create_dir_all(data.join("blocks")).expect("make the pds data directory");
    // The container writes its databases here as its own user, which is not
    // the one that made the directory. Docker Desktop's bind mounts hide that
    // by translating ownership; a Linux runner does not, and the PDS dies with
    // "unable to open database file". Scaffolding in a temp directory, so the
    // mode is not worth being careful about.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [data.as_path(), &data.join("blocks")] {
            let mut perms = std::fs::metadata(dir)
                .expect("stat the data directory")
                .permissions();
            perms.set_mode(0o777);
            std::fs::set_permissions(dir, perms).expect("open the data directory to the container");
        }
    }
    let hex = "c".repeat(64);
    let status = Command::new("docker")
        .args(["run", "-d", "--name", &name, "-p", &format!("127.0.0.1:{port}:{port}")])
        .args(["-v", &format!("{}:/pds", data.display())])
        .args(["--add-host", "host.docker.internal:host-gateway"])
        .args(["-e", &format!("PDS_PORT={port}")])
        .args(["-e", &format!("PDS_HOSTNAME=host.docker.internal:{port}")])
        .args(["-e", "PDS_DATA_DIRECTORY=/pds", "-e", "PDS_BLOBSTORE_DISK_LOCATION=/pds/blocks"])
        .args(["-e", &format!("PDS_DID_PLC_URL=http://host.docker.internal:{plc_port}")])
        // Both must be 64-char hex or the process exits before it listens.
        .args(["-e", &format!("PDS_JWT_SECRET={hex}"), "-e", &format!("PDS_DPOP_SECRET={hex}")])
        .args(["-e", &format!("PDS_ADMIN_PASSWORD={ADMIN}")])
        .args(["-e", "PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX=fb478b39dd2ddf84bef135dd60f90381903eefadbb9df4b18a2b9b174ae72582"])
        .args(["-e", "PDS_SERVICE_HANDLE_DOMAINS=.test", "-e", "PDS_INVITE_REQUIRED=false"])
        .args(["-e", "PDS_DEV_MODE=true", "-e", "PDS_CRAWLERS="])
        .args(["-e", "PDS_BSKY_APP_VIEW_URL=http://127.0.0.1:1", "-e", "PDS_BSKY_APP_VIEW_DID=did:web:appview.invalid"])
        .args(["-e", "LOG_ENABLED=true", "-e", "LOG_LEVEL=warn"])
        .arg(image)
        .output()
        .expect("run docker");
    assert!(
        status.status.success(),
        "docker run failed for {image}:\n{}",
        String::from_utf8_lossy(&status.stderr)
    );
    let pds = Pds { name, port };
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(90) {
        if let Ok(res) = reqwest::get(pds.url("/xrpc/_health")).await {
            if res.status().is_success() {
                return pds;
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let logs = Command::new("docker")
        .args(["logs", "--tail", "30", &pds.name])
        .output()
        .expect("read the container's logs");
    panic!(
        "the reference pds did not come up:\n{}{}",
        String::from_utf8_lossy(&logs.stdout),
        String::from_utf8_lossy(&logs.stderr)
    );
}

async fn post(
    client: &reqwest::Client,
    pds: &Pds,
    nsid: &str,
    token: Option<&str>,
    body: Value,
) -> Value {
    let mut req = client.post(pds.url(&format!("/xrpc/{nsid}"))).json(&body);
    if let Some(token) = token {
        req = req.bearer_auth(token);
    }
    let res = req.send().await.expect("request the reference pds");
    let status = res.status();
    let text = res.text().await.unwrap_or_default();
    assert!(status.is_success(), "{nsid} -> {status}: {text}");
    if text.is_empty() {
        json!({})
    } else {
        serde_json::from_str(&text).unwrap_or(json!({}))
    }
}

#[tokio::test]
async fn rsky_and_the_reference_pds_read_each_other() {
    let Ok(image) = std::env::var("TS_PDS_IMAGE") else {
        eprintln!("TS_PDS_IMAGE is not set; skipping the space interop test");
        return;
    };
    if !docker_available() {
        eprintln!("docker is not available; skipping the space interop test");
        return;
    }
    let plc_port = start_container_reachable_plc();
    let pds = start_pds(&image, plc_port).await;
    let client = reqwest::Client::new();

    // An account, a space its policy lets anyone read, a record, and members,
    // so the meta archive has all three of its sections.
    let account = post(
        &client,
        &pds,
        "com.atproto.server.createAccount",
        None,
        json!({"email": "alice@interop.invalid", "handle": HANDLE, "password": PASSWORD}),
    )
    .await;
    let did = account["did"].as_str().expect("a did").to_string();
    let token = account["accessJwt"].as_str().expect("a token").to_string();

    let space = post(
        &client,
        &pds,
        "com.atproto.space.createSpace",
        Some(&token),
        json!({"spaceType": SPACE_TYPE, "skey": SKEY, "policy": {
            "$type": "com.atproto.memberspace.policy", "publicRead": true, "publicWrite": false}}),
    )
    .await["space"]
        .as_str()
        .expect("a space ref")
        .to_string();
    assert_eq!(space, format!("at:space/{did}/{SPACE_TYPE}/{SKEY}"));

    post(
        &client,
        &pds,
        "com.atproto.space.createRecord",
        Some(&token),
        json!({"space": space, "repo": did, "collection": COLLECTION, "rkey": RKEY,
               "record": {"$type": COLLECTION, "text": "hello from the reference"}}),
    )
    .await;
    post(
        &client,
        &pds,
        "com.atproto.memberspace.putMembers",
        Some(&token),
        json!({"space": space, "members": [
            {"did": MEMBER_ONE, "read": true, "write": true},
            {"did": MEMBER_TWO, "read": true, "write": false}]}),
    )
    .await;

    // A syncer authorizes. With no delegation token this only works because
    // the policy is publicRead: the host answers SpaceNotFound rather than
    // disclose that a space it will not serve exists.
    let (signing_key, credential_key) = credential_key();
    let authorized = post(
        &client,
        &pds,
        "com.atproto.space.authorizeSpaceSync",
        None,
        json!({"space": space, "credentialKey": credential_key}),
    )
    .await;
    let credential = authorized["credential"]
        .as_str()
        .expect("a credential")
        .to_string();
    assert!(
        authorized["spaceRev"].is_string(),
        "a spaceRev: {authorized}"
    );

    // The author's #atproto_kem key, from the document the directory serves,
    // and a secret shared with it.
    let doc: Value = client
        .get(format!("http://127.0.0.1:{plc_port}/{did}"))
        .send()
        .await
        .expect("resolve the did")
        .json()
        .await
        .expect("a did document");
    let kem_key = doc["verificationMethod"]
        .as_array()
        .expect("verification methods")
        .iter()
        .find(|m| {
            m["id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#atproto_kem"))
        })
        .map(|m| format!("did:key:{}", m["publicKeyMultibase"].as_str().unwrap_or("")))
        .expect("the reference publishes an #atproto_kem key");
    let encapsulated = encapsulate(&kem_key).expect("encapsulate against the author's kem key");

    // getRepo, with the credential presented and a commit MAC asked for. The
    // audience header is the bare space-host did: the credential's own `aud`
    // carries an #atproto_pds fragment, which this header must not.
    let headers = rsky_space::http_signature::sign_credential_use(&credential, &did, &signing_key);
    let res = client
        .get(pds.url("/xrpc/com.atproto.space.getRepo"))
        .query(&[("space", space.as_str()), ("repo", did.as_str())])
        .header("authorization", &headers.authorization)
        .header("atproto-space-audience", &headers.audience)
        .header("signature-input", &headers.signature_input)
        .header("signature", &headers.signature)
        .header(
            "accept-signature",
            rsky_space::mac::format_mac_request(MacProfile::Commit, &encapsulated.key_share),
        )
        .send()
        .await
        .expect("getRepo");
    assert!(
        res.status().is_success(),
        "getRepo -> {}: {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );

    let commit_header = res
        .headers()
        .get("atproto-space-commit")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .expect("the beta answers Accept-Signature with Atproto-Space-Commit");
    let signature_input = res
        .headers()
        .get("signature-input")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .expect("a signature-input");
    let signature = res
        .headers()
        .get("signature")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .expect("a signature");
    let archive = res.bytes().await.expect("the archive").to_vec();

    // The archive reads, and its commit is the one the MAC covers.
    let repo = decode_star(&archive).expect("the reference repo archive decodes");
    assert_eq!(
        repo.metadata.get("$type"),
        Some(&Drisl::Str(PROFILE_SPACE_REPO.to_string()))
    );
    assert_eq!(
        repo.pairs
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        vec![format!("{COLLECTION}/{RKEY}")]
    );
    let data: [u8; 32] = match repo.metadata.get("data") {
        Some(Drisl::Bytes(bytes)) => bytes.clone().try_into().expect("a 32-byte digest"),
        other => panic!("the commit carries a digest: {other:?}"),
    };
    let commit = CommitFields {
        ver: repo
            .metadata
            .get("ver")
            .and_then(|v| match v {
                Drisl::Int(n) => Some(*n),
                _ => None,
            })
            .expect("a commit version"),
        repo: did.clone(),
        space: space.clone(),
        rev: repo
            .metadata
            .get("rev")
            .and_then(|v| match v {
                Drisl::Str(s) => Some(s.clone()),
                _ => None,
            })
            .expect("a commit rev"),
        data,
    };
    verify_commit_mac(
        &commit,
        &encapsulated.key_share,
        &encapsulated.shared_secret,
        ResponseHeaders {
            covered: Some(&commit_header),
            signature_input: Some(&signature_input),
            signature: Some(&signature),
        },
    )
    .expect("the commit MAC the reference answered with verifies");

    // The meta archive: the path the section-order bug lived on. Its body is
    // the policy, then the policy state in key order, then the writers.
    let meta = client
        .get(pds.url("/xrpc/com.atproto.space.exportSpaceMeta"))
        .query(&[("space", space.as_str())])
        .bearer_auth(&token)
        .send()
        .await
        .expect("exportSpaceMeta");
    assert!(
        meta.status().is_success(),
        "exportSpaceMeta -> {}",
        meta.status()
    );
    let meta = decode_star(&meta.bytes().await.expect("the meta archive"))
        .expect("the reference meta archive decodes");
    assert_eq!(
        meta.metadata.get("$type"),
        Some(&Drisl::Str(PROFILE_SPACE_META.to_string()))
    );
    let keys: Vec<&str> = meta.pairs.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        vec![
            "policy",
            &format!("com.atproto.memberspace.member/{MEMBER_ONE}")[..],
            &format!("com.atproto.memberspace.member/{MEMBER_TWO}")[..],
            &format!("writer/{did}")[..],
        ],
        "the reference orders the meta body by section"
    );

    // ---- The other direction: the reference taking what rsky writes. ----
    //
    // The 12-01 parity comment asked for the round trip "in both directions".
    // Everything above is rsky reading the reference. Nothing until now put
    // bytes this crate produced in front of the reference and made it accept
    // them, which is the half that matters for account migration: a member
    // moving to a reference PDS arrives carrying an archive we wrote.

    // Re-encoding what was just decoded must reproduce the reference's bytes
    // exactly. Both sides claim canonical encoding, so a disagreement about
    // head width, key order or pair framing shows up here as a byte
    // difference rather than later as a refusal with no diagnosis. The
    // archive came off the wire framed, so it is re-encoded framed.
    let reencoded = encode_star_as(StarFraming::Framed, &repo.metadata, &repo.pairs);
    assert_eq!(
        reencoded.len(),
        archive.len(),
        "re-encoding the reference's repo archive changed its length"
    );
    assert!(
        reencoded == archive,
        "re-encoding the reference's repo archive did not reproduce it byte for byte"
    );

    // And the reference accepts it back. importRepo carries the archive as
    // its body and names no space: the space is read out of the archive's own
    // metadata, so this also checks that what we write identifies itself.
    let res = client
        .post(pds.url("/xrpc/com.atproto.space.importRepo"))
        .bearer_auth(&token)
        .header("content-type", "application/vnd.dasl.star")
        .body(reencoded)
        .send()
        .await
        .expect("importRepo");
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "the reference refused an archive this crate encoded: importRepo -> {status}: {body}"
    );
}
