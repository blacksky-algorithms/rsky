//! The operator tools, run as programs against a live Postgres
//! (`DATABASE_URL`) with the PLC directory and the host mocked.

use mockito::{Matcher, ServerGuard};
use rsky_repo::repo::Repo;
use rsky_repo::storage::memory_blockstore::MemoryBlockstore;
use rsky_repo::types::{RecordCreateOrUpdateOp, WriteOpAction};
use serde_json::json;
use std::process::{Command, Output};
use std::sync::Arc;
use tokio::sync::RwLock;

fn database_url() -> String {
    std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgresql://postgres:postgres@localhost:5432/bsky_test".to_owned())
}

async fn client() -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(&database_url(), tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);
    client
}

async fn forget(client: &tokio_postgres::Client, did: &str) {
    client
        .batch_execute(rsky_wintermute::reconcile::SCHEMA_DDL)
        .await
        .unwrap();
    for (table, column) in [
        ("follow", "creator"),
        ("profile_agg", "did"),
        ("wintermute.graph_export", "did"),
        ("wintermute.graph_revision", "uri"),
        ("wintermute.did_progress", "did"),
        ("wintermute.reconcile_request", "did"),
    ] {
        client
            .execute(
                &format!("DELETE FROM {table} WHERE strpos({column}, $1) > 0"),
                &[&did],
            )
            .await
            .unwrap();
    }
}

/// The export of a repository that follows `subject`.
async fn export(did: &str, subject: &str) -> Vec<u8> {
    let keypair = secp256k1::Keypair::from_seckey_slice(secp256k1::SECP256K1, &[7; 32]).unwrap();
    let storage = Arc::new(RwLock::new(MemoryBlockstore::new(None).await.unwrap()));
    let follow = RecordCreateOrUpdateOp {
        action: WriteOpAction::Create,
        collection: "app.bsky.graph.follow".to_owned(),
        rkey: "r".to_owned(),
        record: serde_json::from_value(json!({
            "$type": "app.bsky.graph.follow",
            "subject": subject,
            "createdAt": "2026-01-01T00:00:00.000Z",
        }))
        .unwrap(),
    };
    let repo = Repo::create(
        storage.clone(),
        did.to_owned(),
        &keypair,
        Some(vec![follow]),
    )
    .await
    .unwrap();
    let blocks = storage.read().await.blocks.read().await.clone();
    rsky_repo::car::blocks_to_car_file(Some(&repo.cid), blocks)
        .await
        .unwrap()
}

async fn serve(server: &mut ServerGuard, did: &str, car: Vec<u8>) {
    server
        .mock(
            "GET",
            Matcher::Regex(format!("^/{}$", did.replace(':', "(%3A|:)"))),
        )
        .with_header("content-type", "application/json")
        .with_body(
            json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "service": [{
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": server.url(),
                }],
            })
            .to_string(),
        )
        .create_async()
        .await;
    server
        .mock("GET", "/xrpc/com.atproto.sync.getRepo")
        .match_query(Matcher::UrlEncoded("did".into(), did.into()))
        .with_body(car)
        .create_async()
        .await;
}

async fn run(program: &str, plc: &str, args: &[&str]) -> (bool, String) {
    let mut command = Command::new(program);
    command
        .args(args)
        .env("DATABASE_URL", database_url())
        .env("PLC_URL", plc)
        .env("FETCH_ALLOW_PRIVATE", "true");
    let Output {
        status,
        stdout,
        stderr,
    } = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    let output = [stdout, stderr].concat();
    (status.success(), String::from_utf8(output).unwrap())
}

#[tokio::test]
async fn direct_index_indexes_prunes_and_counts() {
    let program = env!("CARGO_BIN_EXE_direct_index");
    let did = "did:plc:wintermute-tool-direct";
    let unknown = "did:plc:wintermute-tool-unknown";
    let client = client().await;
    forget(&client, did).await;
    client
        .execute(
            "INSERT INTO follow (uri, cid, creator, \"subjectDid\", \"createdAt\", \"indexedAt\") \
             VALUES ('at://' || $1 || '/app.bsky.graph.follow/gone', 'c', $1, 'did:plc:gone', $2, $2)",
            &[&did, &"2020-01-01T00:00:00.000Z"],
        )
        .await
        .unwrap();
    let mut server = mockito::Server::new_async().await;
    serve(&mut server, did, export(did, "did:plc:followed").await).await;
    let plc = server.url();

    let (ok, output) = run(program, &plc, &[]).await;
    assert!(ok && output.contains("No valid DIDs"), "{output}");

    let both = format!("{did},{unknown}");
    let args = ["--did", &both, "--prune", "--missing-only"];
    let (ok, output) = run(program, &plc, &args).await;
    assert!(ok, "{output}");
    for line in [
        "Pruned: 1 absent from the repo, 0 still indexed",
        "Indexed: 1, Skipped: 0, Failed: 0",
        "Already indexed: 0",
        &format!("Successfully indexed 1 records for {did}"),
        &format!("Failed to index {unknown}"),
    ] {
        assert!(output.contains(line), "{line} not in {output}");
    }
    let counted: i64 = client
        .query_one(
            "SELECT \"followsCount\" FROM profile_agg WHERE did = $1",
            &[&did],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(counted, 1);

    client
        .execute(
            "UPDATE wintermute.did_progress SET max_rev = 'zzz' WHERE did = $1",
            &[&did],
        )
        .await
        .unwrap();
    let (ok, output) = run(program, &plc, &["--did", did, "--prune"]).await;
    assert!(ok && output.contains("Prune skipped"), "{output}");
    forget(&client, did).await;
}

#[tokio::test]
async fn reindex_did_lists_who_needs_a_reconciliation() {
    let program = env!("CARGO_BIN_EXE_reindex_did");
    let did = "did:plc:wintermute-tool-requested";
    let client = client().await;
    forget(&client, did).await;
    client
        .execute(
            "INSERT INTO wintermute.reconcile_request (did, export_rev, known_rev) \
             VALUES ($1, '3a', '3b')",
            &[&did],
        )
        .await
        .unwrap();
    let (ok, output) = run(program, "", &["--requested"]).await;
    let line = format!("{did} exported at 3a, indexed to 3b");
    assert!(ok && output.contains(&line), "{output}");
    forget(&client, did).await;

    let (ok, output) = run(program, "", &["--did", did, "--verify-recovery", "bafy"]).await;
    assert!(
        !ok && output.contains("\"acknowledged\": false"),
        "{output}"
    );
    let (ok, output) = run(program, "", &["--reconcile"]).await;
    assert!(!ok && output.contains("--did"), "{output}");

    let mut server = mockito::Server::new_async().await;
    serve(&mut server, did, export(did, "did:plc:followed").await).await;
    let frontier = json!({"did": did, "complete": false, "reason": "test"});
    server
        .mock("GET", "/xrpc/community.blacksky.pds.getPublicationFrontier")
        .match_query(Matcher::UrlEncoded("did".into(), did.into()))
        .with_body(frontier.to_string())
        .create_async()
        .await;
    let args = [
        "--did",
        did,
        "--reconcile",
        "--dry-run",
        "--pds-url",
        &server.url(),
        "--pds-admin-password",
        "test",
    ];
    let (ok, output) = run(program, "", &args).await;
    assert!(!ok && output.contains("\"refusal\": {"), "{output}");
}
