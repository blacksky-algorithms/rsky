use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures::StreamExt;
use rsky_common::stream::{decode_frame, DecodedFrame};
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use rsky_moderation::clock::{Clock, SystemClock};
use rsky_moderation::parity_report::{
    compare_json_redacted, CborFailureReason, CborSweepAccumulator, CheckStatus,
    CutoverRehearsalReport, MismatchKind, RedactedReport, SweepAccumulator, TwinReplayAccumulator,
    ValueShape,
};
use rsky_moderation::sequencer::{encode_labels_frame, SequencedLabel};
use rsky_moderation::store::ozone_pg::labels::SignedLabelRow;
use rsky_moderation::store::pg_tls::{create_pg_pool, PgTlsMode};
use rsky_moderation::store::space_pg::{commit_space_transition, PgSpaceModStore};
use rsky_moderation_core::space_sm::{compute_space_transition, EVT_COMMENT};
use rsky_moderation_core::{Did, ModSubject, Nsid, RecordKey, SpaceRef};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::{Child, Command as TokioCommand};
use tokio_tungstenite::tungstenite::Message;

const PINNED_OZONE_IMAGE: &str =
    "ghcr.io/bluesky-social/ozone@sha256:4d88c2f12c0e48125411d1647c30a19a4211f89ee0e44f102cabb990829b3fc4";
const POSTGRES_IMAGE: &str = "postgres:16";
const CADDY_IMAGE: &str = "caddy:2";
const TEST_ADMIN_PASS: &str = "parity-ephemeral-admin-pass";
const TEST_SIGNING_KEY_HEX: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";
const DEFAULT_LABELER_DID: &str = "did:plc:d2mkddsbmnrgr3domzg5qexf";
const OZONE_SCHEMA_SQL: &str = include_str!("../../schema/ozone-0.10.9.sql");

type BoxErr = Box<dyn std::error::Error + Send + Sync>;

struct CliArgs {
    dump_path: Option<PathBuf>,
    generate_synthetic_dump: Option<PathBuf>,
    replay_max_subjects: usize,
    skip_cutover: bool,
    rsky_ozone_bin: Option<PathBuf>,
    debug_unsafe: bool,
}

fn parse_args() -> Result<CliArgs, BoxErr> {
    let mut args = std::env::args().skip(1);
    let mut out = CliArgs {
        dump_path: None,
        generate_synthetic_dump: None,
        replay_max_subjects: 500,
        skip_cutover: false,
        rsky_ozone_bin: None,
        debug_unsafe: false,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dump" => {
                let v = args.next().ok_or("missing value for --dump")?;
                out.dump_path = Some(PathBuf::from(v));
            }
            "--generate-synthetic-dump" => {
                let v = args
                    .next()
                    .ok_or("missing value for --generate-synthetic-dump")?;
                out.generate_synthetic_dump = Some(PathBuf::from(v));
            }
            "--replay-max-subjects" => {
                let v = args
                    .next()
                    .ok_or("missing value for --replay-max-subjects")?;
                out.replay_max_subjects = v.parse::<usize>()?;
            }
            "--skip-cutover" => out.skip_cutover = true,
            "--rsky-ozone-bin" => {
                let v = args.next().ok_or("missing value for --rsky-ozone-bin")?;
                out.rsky_ozone_bin = Some(PathBuf::from(v));
            }
            "--debug-unsafe" => out.debug_unsafe = true,
            "-h" | "--help" => {
                let mut err = std::io::stderr();
                let _ = writeln!(
                    err,
                    "Usage: ozone-parity --dump <pg_custom.dump> [--replay-max-subjects 500] [--skip-cutover] [--rsky-ozone-bin <path>]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    if out.dump_path.is_none() && out.generate_synthetic_dump.is_none() {
        return Err("either --dump <path> or --generate-synthetic-dump <path> is required".into());
    }
    Ok(out)
}

fn resolve_rsky_ozone_bin(explicit: Option<&Path>) -> Result<PathBuf, BoxErr> {
    if let Some(p) = explicit {
        if p.exists() {
            return Ok(p.to_path_buf());
        }
        return Err(format!("rsky-ozone binary not found at {}", p.display()).into());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("rsky-ozone");
            if sibling.exists() {
                return Ok(sibling);
            }
        }
    }
    for candidate in ["target/release/rsky-ozone", "target/debug/rsky-ozone"] {
        let p = PathBuf::from(candidate);
        if p.exists() {
            return Ok(p);
        }
    }
    Err("could not locate rsky-ozone binary; pass --rsky-ozone-bin or build it first".into())
}

fn free_local_port() -> Result<u16, BoxErr> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(l.local_addr()?.port())
}

fn basic_auth_header() -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("admin:{TEST_ADMIN_PASS}"))
    )
}

/// Minimal zero-egress HTTP/1.1 stub responder for PLC, PDS, and AppView endpoints.
/// Never logs request payloads or paths.
struct LocalNoopUpstreams {
    addr: SocketAddr,
    handle: tokio::task::JoinHandle<()>,
}

impl LocalNoopUpstreams {
    async fn start() -> Result<Self, BoxErr> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let base = base_url.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req_head = String::from_utf8_lossy(&buf[..n]);
                    let path_and_query = req_head
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (path, _query) = path_and_query
                        .split_once('?')
                        .unwrap_or((path_and_query, ""));
                    let body = match path {
                        "/xrpc/com.atproto.admin.getAccountInfo" => json!({
                            "did": "did:plc:noopaccount000000000000",
                            "handle": "noop.invalid",
                            "indexedAt": "2026-01-01T00:00:00.000Z"
                        }),
                        "/xrpc/com.atproto.admin.updateSubjectStatus" => json!({}),
                        "/xrpc/com.atproto.admin.sendEmail" => json!({ "sent": true }),
                        "/xrpc/com.atproto.repo.getRecord" => json!({
                            "uri": "at://did:plc:noop/app.bsky.feed.post/noop",
                            "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                            "value": { "$type": "app.bsky.feed.post", "text": "", "createdAt": "2026-01-01T00:00:00.000Z" }
                        }),
                        "/xrpc/app.bsky.actor.getProfiles" => json!({ "profiles": [] }),
                        "/xrpc/app.bsky.feed.getAuthorFeed" => json!({ "feed": [] }),
                        "/xrpc/app.bsky.feed.getPosts" => json!({ "posts": [] }),
                        p if p.ends_with("/log/audit") => json!([]),
                        p => {
                            let did = p.trim_start_matches('/');
                            let doc = rsky_identity::types::DidDocument {
                                context: Some(vec![
                                    "https://www.w3.org/ns/did/v1".to_owned(),
                                    "https://w3id.org/security/multikey/v1".to_owned(),
                                ]),
                                id: did.to_owned(),
                                also_known_as: Some(vec!["at://noop.invalid".to_owned()]),
                                verification_method: Some(vec![
                                    rsky_identity::types::VerificationMethod {
                                        id: format!("{did}#atproto"),
                                        r#type: "Multikey".to_owned(),
                                        controller: did.to_owned(),
                                        public_key_multibase: Some(
                                            "zQ3shjyJXUaRJC2GC43mX8aPrUhoTdoiongXhZjsdTzPKYZUM"
                                                .to_owned(),
                                        ),
                                    },
                                ]),
                                service: Some(vec![
                                    rsky_identity::types::Service {
                                        id: "#atproto_pds".to_owned(),
                                        r#type: "AtprotoPersonalDataServer".to_owned(),
                                        service_endpoint: base.clone(),
                                    },
                                    rsky_identity::types::Service {
                                        id: "#atproto_labeler".to_owned(),
                                        r#type: "AtprotoLabeler".to_owned(),
                                        service_endpoint: base,
                                    },
                                ]),
                            };
                            serde_json::to_value(doc).unwrap_or(Value::Null)
                        }
                    };
                    let body_bytes = serde_json::to_vec(&body).unwrap_or_default();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body_bytes.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body_bytes).await;
                });
            }
        });
        Ok(Self { addr, handle })
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for LocalNoopUpstreams {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// RAII manager for ephemeral Docker containers, bridge network, and child processes.
struct EphemeralEnv {
    suffix: String,
    network: String,
    pg_container: String,
    pg_port: u16,
    containers: Vec<String>,
    children: Vec<Child>,
    debug_unsafe: bool,
}

impl EphemeralEnv {
    fn start(debug_unsafe: bool) -> Result<Self, BoxErr> {
        let clock = SystemClock;
        let suffix = format!("{}-{}", std::process::id(), clock.now_unix_secs());
        let network = format!("rsky-parity-net-{suffix}");
        let pg_container = format!("rsky-parity-pg-{suffix}");
        let pg_port = free_local_port()?;

        let mut env = Self {
            suffix,
            network: network.clone(),
            pg_container: pg_container.clone(),
            pg_port,
            containers: Vec::new(),
            children: Vec::new(),
            debug_unsafe,
        };

        run_docker(&["network", "create", &network])?;
        run_docker(&[
            "run",
            "-d",
            "--rm",
            "--name",
            &pg_container,
            "--network",
            &network,
            "-e",
            "POSTGRES_PASSWORD=postgres",
            "-e",
            "POSTGRES_USER=postgres",
            "-e",
            "POSTGRES_DB=postgres",
            "-p",
            &format!("127.0.0.1:{pg_port}:5432"),
            POSTGRES_IMAGE,
            "-c",
            "max_connections=200",
        ])?;
        env.containers.push(pg_container.clone());

        for _ in 0..60 {
            let ok = Command::new("docker")
                .args(["exec", &pg_container, "pg_isready", "-U", "postgres"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                return Ok(env);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err("ephemeral postgres:16 did not become ready".into())
    }

    fn pg_url(&self, db_name: &str) -> String {
        format!(
            "postgres://postgres:postgres@127.0.0.1:{}/{db_name}",
            self.pg_port
        )
    }

    fn pg_docker_url(&self, db_name: &str) -> String {
        format!(
            "postgres://postgres:postgres@{}:5432/{db_name}",
            self.pg_container
        )
    }

    fn create_db(&self, db_name: &str) -> Result<(), BoxErr> {
        let sql = format!("CREATE DATABASE \"{db_name}\";");
        run_docker(&[
            "exec",
            &self.pg_container,
            "psql",
            "-U",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            &sql,
        ])
    }

    fn load_ozone_schema(&self, db_name: &str) -> Result<(), BoxErr> {
        run_docker(&[
            "exec",
            &self.pg_container,
            "psql",
            "-U",
            "postgres",
            "-d",
            db_name,
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "DROP SCHEMA IF EXISTS public CASCADE;",
        ])?;
        let mut child = Command::new("docker")
            .args([
                "exec",
                "-i",
                &self.pg_container,
                "psql",
                "-U",
                "postgres",
                "-d",
                db_name,
                "-v",
                "ON_ERROR_STOP=1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(if self.debug_unsafe {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(OZONE_SCHEMA_SQL.as_bytes())?;
        }
        let status = child.wait()?;
        if !status.success() {
            return Err(format!("failed loading ozone schema into {db_name}").into());
        }
        Ok(())
    }

    fn restore_custom_dump(&self, db_name: &str, dump_path: &Path) -> Result<(), BoxErr> {
        let dump_file = std::fs::File::open(dump_path)?;
        let status = Command::new("docker")
            .args([
                "exec",
                "-i",
                &self.pg_container,
                "pg_restore",
                "--no-owner",
                "--no-privileges",
                "-U",
                "postgres",
                "-d",
                db_name,
            ])
            .stdin(Stdio::from(dump_file))
            .stdout(Stdio::null())
            .stderr(if self.debug_unsafe {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .status()?;
        // pg_restore returns 1 on harmless warnings (e.g. transaction_timeout on PG16 vs PG17);
        // verify restoration succeeded by checking core tables exist.
        if !matches!(status.code(), Some(0) | Some(1)) {
            return Err(format!("pg_restore failed with status {status}").into());
        }
        run_docker(&[
            "exec",
            &self.pg_container,
            "psql",
            "-U",
            "postgres",
            "-d",
            db_name,
            "-c",
            "SELECT 1 FROM public.moderation_event LIMIT 1;",
        ])?;
        // Ensure Ozone stats materialized views are populated so TS Ozone 0.10.9 queryStatuses does not 500.
        for mv in [
            "public.account_events_stats",
            "public.record_events_stats",
            "public.account_record_events_stats",
            "public.account_record_status_stats",
        ] {
            let _ = run_docker(&[
                "exec",
                &self.pg_container,
                "psql",
                "-U",
                "postgres",
                "-d",
                db_name,
                "-c",
                &format!("REFRESH MATERIALIZED VIEW {mv};"),
            ]);
        }
        Ok(())
    }

    fn dump_custom(&self, db_name: &str, out_path: &Path) -> Result<(), BoxErr> {
        let out_file = std::fs::File::create(out_path)?;
        let status = Command::new("docker")
            .args([
                "exec",
                &self.pg_container,
                "pg_dump",
                "--format=custom",
                "--schema=public",
                "-U",
                "postgres",
                db_name,
            ])
            .stdout(Stdio::from(out_file))
            .stderr(if self.debug_unsafe {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .status()?;
        if !status.success() {
            return Err(format!("pg_dump failed with status {status}").into());
        }
        Ok(())
    }

    fn start_ts_ozone(
        &mut self,
        tag: &str,
        db_name: &str,
        labeler_did: &str,
        upstream_port: u16,
    ) -> Result<(String, String, u16), BoxErr> {
        let name = format!("rsky-parity-ts-{tag}-{}", self.suffix);
        let port = free_local_port()?;
        let pg_docker_url = self.pg_docker_url(db_name);
        let upstream_docker_url = format!("http://host.docker.internal:{upstream_port}");
        let log_level = if self.debug_unsafe { "info" } else { "fatal" };
        run_docker(&[
            "run",
            "-d",
            "--rm",
            "--name",
            &name,
            "--network",
            &self.network,
            "--add-host=host.docker.internal:host-gateway",
            "-p",
            &format!("127.0.0.1:{port}:3000"),
            "-e",
            "OZONE_PORT=3000",
            "-e",
            &format!("OZONE_PUBLIC_URL=http://127.0.0.1:{port}"),
            "-e",
            &format!("OZONE_SERVER_DID={labeler_did}"),
            "-e",
            &format!("OZONE_ADMIN_DIDS={labeler_did}"),
            "-e",
            &format!("OZONE_SIGNING_KEY_HEX={TEST_SIGNING_KEY_HEX}"),
            "-e",
            &format!("OZONE_ADMIN_PASSWORD={TEST_ADMIN_PASS}"),
            "-e",
            &format!("OZONE_DB_POSTGRES_URL={pg_docker_url}"),
            "-e",
            "OZONE_DB_POSTGRES_SCHEMA=public",
            "-e",
            &format!("OZONE_DID_PLC_URL={upstream_docker_url}"),
            "-e",
            &format!("OZONE_APPVIEW_URL={upstream_docker_url}"),
            "-e",
            "OZONE_APPVIEW_DID=did:web:appview.test",
            "-e",
            &format!("OZONE_PDS_URL={upstream_docker_url}"),
            "-e",
            "OZONE_PDS_DID=did:web:pds.test",
            "-e",
            &format!("LOG_LEVEL={log_level}"),
            "-e",
            "OZONE_DEV_MODE=true",
            PINNED_OZONE_IMAGE,
        ])?;
        self.containers.push(name.clone());
        Ok((name, format!("http://127.0.0.1:{port}"), port))
    }

    fn stop_container(&mut self, name: &str) {
        let _ = Command::new("docker")
            .args(["rm", "-f", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        self.containers.retain(|c| c != name);
    }

    fn start_rsky_ozone(
        &mut self,
        bin_path: &Path,
        db_name: &str,
        labeler_did: &str,
        upstream_url: &str,
        enable_daemons: bool,
    ) -> Result<(usize, String, u16, u32), BoxErr> {
        let port = free_local_port()?;
        let pg_url = self.pg_url(db_name);
        let rust_log = if self.debug_unsafe { "info" } else { "error" };
        let child = TokioCommand::new(bin_path)
            .env("OZONE_SERVER_DID", labeler_did)
            .env("OZONE_PUBLIC_URL", format!("http://127.0.0.1:{port}"))
            .env("OZONE_PORT", port.to_string())
            .env("OZONE_DB_POSTGRES_URL", pg_url)
            .env("OZONE_DB_SSL_MODE", "disable")
            .env("OZONE_SIGNING_KEY_HEX", TEST_SIGNING_KEY_HEX)
            .env("OZONE_ADMIN_PASSWORD", TEST_ADMIN_PASS)
            .env("OZONE_DID_PLC_URL", upstream_url)
            .env("OZONE_APPVIEW_URL", upstream_url)
            .env("OZONE_APPVIEW_DID", "did:web:appview.test")
            .env("OZONE_PDS_URL", upstream_url)
            .env("OZONE_PDS_DID", "did:web:pds.test")
            .env("RSKY_MOD_ALLOW_LOOPBACK_HTTP", "1")
            .env(
                "RSKY_MOD_ENABLE_DAEMONS",
                if enable_daemons { "1" } else { "0" },
            )
            .env("RUST_LOG", rust_log)
            .stdout(Stdio::null())
            .stderr(if self.debug_unsafe {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .spawn()?;
        let pid = child.id().unwrap_or(0);
        let idx = self.children.len();
        self.children.push(child);
        Ok((idx, format!("http://127.0.0.1:{port}"), port, pid))
    }

    async fn stop_rsky_ozone(&mut self, idx: usize) -> Result<bool, BoxErr> {
        if let Some(child) = self.children.get_mut(idx) {
            if let Some(pid) = child.id() {
                let _ = Command::new("kill")
                    .args(["-TERM", &pid.to_string()])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                if let Ok(Ok(status)) =
                    tokio::time::timeout(Duration::from_secs(5), child.wait()).await
                {
                    return Ok(status.success());
                }
                let _ = child.kill().await;
            }
        }
        Ok(false)
    }

    fn start_caddy(&mut self) -> Result<(String, u16, u16), BoxErr> {
        let name = format!("rsky-parity-caddy-{}", self.suffix);
        let proxy_port = free_local_port()?;
        let admin_port = free_local_port()?;
        run_docker(&[
            "run",
            "-d",
            "--rm",
            "--name",
            &name,
            "--network",
            &self.network,
            "--add-host=host.docker.internal:host-gateway",
            "-e",
            "CADDY_ADMIN=0.0.0.0:2019",
            "-p",
            &format!("127.0.0.1:{proxy_port}:8080"),
            "-p",
            &format!("127.0.0.1:{admin_port}:2019"),
            CADDY_IMAGE,
            "caddy",
            "run",
        ])?;
        self.containers.push(name.clone());
        Ok((name, proxy_port, admin_port))
    }
}

impl Drop for EphemeralEnv {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.start_kill();
        }
        for c in self.containers.iter().rev() {
            let _ = Command::new("docker")
                .args(["rm", "-f", c])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = Command::new("docker")
            .args(["network", "rm", &self.network])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn run_docker(args: &[&str]) -> Result<(), BoxErr> {
    let out = Command::new("docker").args(args).output()?;
    if !out.status.success() {
        return Err(format!("docker {} failed (status {})", args[0], out.status).into());
    }
    Ok(())
}

fn http_client() -> Result<SafeClient, BoxErr> {
    Ok(SafeClient::new(
        NetworkPolicy::PERMISSIVE,
        Duration::from_secs(30),
    )?)
}

async fn http_get_json(
    client: &SafeClient,
    url: &str,
    auth: Option<&str>,
) -> Result<(u16, Value), BoxErr> {
    let checked = client.checked(url)?;
    let mut b = client.transport().get(checked);
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    let req = b.build()?;
    let resp = client.send(req).await?;
    let (status, bytes) = SafeClient::read_bounded(resp, 32 * 1024 * 1024).await?;
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status.as_u16(), val))
}

async fn http_post_json(
    client: &SafeClient,
    url: &str,
    auth: Option<&str>,
    body: &Value,
) -> Result<(u16, Value), BoxErr> {
    let checked = client.checked(url)?;
    let mut b = client.transport().post(checked).json(body);
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    let req = b.build()?;
    let resp = client.send(req).await?;
    let (status, bytes) = SafeClient::read_bounded(resp, 32 * 1024 * 1024).await?;
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok((status.as_u16(), val))
}

async fn wait_healthy(client: &SafeClient, base_url: &str) -> Result<(), BoxErr> {
    let url = format!("{base_url}/xrpc/_health");
    for _ in 0..80 {
        if let Ok((status, _)) = http_get_json(client, &url, None).await {
            if (200..300).contains(&status) {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err("service did not become healthy within timeout".into())
}

async fn configure_caddy_upstream(
    client: &SafeClient,
    admin_port: u16,
    upstream_dial: &str,
) -> Result<(), BoxErr> {
    let cfg = json!({
        "admin": { "listen": "0.0.0.0:2019" },
        "apps": {
            "http": {
                "servers": {
                    "parity": {
                        "listen": [":8080"],
                        "routes": [{
                            "handle": [{
                                "handler": "reverse_proxy",
                                "upstreams": [{ "dial": upstream_dial }]
                            }]
                        }]
                    }
                }
            }
        }
    });
    let url = format!("http://127.0.0.1:{admin_port}/load");
    for _ in 0..40 {
        if let Ok((status, _)) = http_post_json(client, &url, None, &cfg).await {
            if (200..300).contains(&status) {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err("failed to configure caddy upstream".into())
}

fn sample_rss_kib(pid: u32) -> u64 {
    if pid == 0 {
        return 0;
    }
    let Ok(out) = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
    else {
        return 0;
    };
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .unwrap_or(0)
}

async fn detect_labeler_did(pg_url: &str) -> Result<String, BoxErr> {
    let pool = create_pg_pool(pg_url, &PgTlsMode::Disable)?;
    let client = pool.get().await?;
    let row = client
        .query_opt("SELECT src FROM public.label ORDER BY id DESC LIMIT 1", &[])
        .await?;
    if let Some(r) = row {
        let src: String = r.try_get(0)?;
        if !src.is_empty() {
            return Ok(src);
        }
    }
    Ok(DEFAULT_LABELER_DID.to_owned())
}

// ---------------------------------------------------------------------------
// Check 3A: Historical Decode & Wire Parity Sweep
// ---------------------------------------------------------------------------

async fn run_check_3a_sweep(
    client: &SafeClient,
    ts_url: &str,
    rs_url: &str,
) -> Result<(SweepAccumulator, SweepAccumulator), BoxErr> {
    let auth = basic_auth_header();
    let events = sweep_paginated_endpoint(
        client,
        ts_url,
        rs_url,
        &auth,
        "tools.ozone.moderation.queryEvents",
        "events",
        &[
            "creatorHandle",
            "subjectHandle",
            "modTool",
            "event.policies",
            "event.targetServices",
        ],
    )
    .await?;
    let statuses = sweep_paginated_endpoint(
        client,
        ts_url,
        rs_url,
        &auth,
        "tools.ozone.moderation.queryStatuses",
        "subjectStatuses",
        &[
            "subjectHandle",
            "subjectRepoHandle",
            "accountStats",
            "recordsStats",
            "accountStrike",
            "hosting",
        ],
    )
    .await?;
    Ok((events, statuses))
}

fn progress_tick(msg: &str) {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "[ozone-parity] {msg}");
}

async fn sweep_paginated_endpoint(
    client: &SafeClient,
    ts_url: &str,
    rs_url: &str,
    auth: &str,
    lxm: &str,
    array_key: &str,
    ignored_fields: &[&str],
) -> Result<SweepAccumulator, BoxErr> {
    let mut acc = SweepAccumulator::default();
    let mut ts_cursor: Option<String> = None;
    let mut rs_cursor: Option<String> = None;
    let mut ts_done = false;
    let mut rs_done = false;

    loop {
        let (ts_status, ts_body) = if ts_done {
            (200, json!({ array_key: [] }))
        } else {
            let mut u = format!("{ts_url}/xrpc/{lxm}?limit=100");
            if let Some(c) = &ts_cursor {
                u.push_str("&cursor=");
                u.push_str(&url::form_urlencoded::byte_serialize(c.as_bytes()).collect::<String>());
            }
            acc.ts_pages += 1;
            http_get_json(client, &u, Some(auth)).await?
        };
        let (rs_status, rs_body) = if rs_done {
            (200, json!({ array_key: [] }))
        } else {
            let mut u = format!("{rs_url}/xrpc/{lxm}?limit=100");
            if let Some(c) = &rs_cursor {
                u.push_str("&cursor=");
                u.push_str(&url::form_urlencoded::byte_serialize(c.as_bytes()).collect::<String>());
            }
            acc.rs_pages += 1;
            http_get_json(client, &u, Some(auth)).await?
        };

        if ts_status >= 500 {
            acc.server_errors_ts += 1;
        }
        if rs_status >= 500 {
            acc.server_errors_rs += 1;
        }
        if ts_status != rs_status {
            acc.status_mismatches += 1;
            break;
        }
        if ts_status != 200 {
            break;
        }

        let ts_items = ts_body
            .get(array_key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let rs_items = rs_body
            .get(array_key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        acc.ts_total += ts_items.len() as u64;
        acc.rs_total += rs_items.len() as u64;

        let mut diffs = Vec::new();
        for (tv, rv) in ts_items.iter().zip(rs_items.iter()) {
            compare_json_redacted(tv, rv, ignored_fields, &mut diffs);
        }
        for d in diffs {
            acc.record_diff(d);
        }

        ts_cursor = ts_body
            .get("cursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        rs_cursor = rs_body
            .get("cursor")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if acc.ts_pages % 100 == 0 {
            let short = lxm.rsplit('.').next().unwrap_or(lxm);
            progress_tick(&format!(
                "3A {short}: page {} (ts={}, rs={})",
                acc.ts_pages, acc.ts_total, acc.rs_total
            ));
        }

        if ts_cursor.is_none() || ts_items.is_empty() {
            ts_done = true;
        }
        if rs_cursor.is_none() || rs_items.is_empty() {
            rs_done = true;
        }
        if ts_done && rs_done {
            break;
        }
    }
    Ok(acc)
}

// ---------------------------------------------------------------------------
// Check 3B: 100% Historical Label CBOR & Signature Verification Sweep
// ---------------------------------------------------------------------------

async fn run_check_3b_cbor_labels(pg_url: &str) -> Result<CborSweepAccumulator, BoxErr> {
    let pool = create_pg_pool(pg_url, &PgTlsMode::Disable)?;
    let client = pool.get().await?;
    let mut acc = CborSweepAccumulator::default();

    let key_rows = client
        .query(
            "SELECT id, key FROM public.signing_key ORDER BY id ASC",
            &[],
        )
        .await?;
    let mut keys: HashMap<i32, String> = HashMap::new();
    for r in key_rows {
        let id: i32 = r.try_get(0)?;
        let key: String = r.try_get(1)?;
        keys.insert(id, key);
    }
    acc.signing_keys_loaded = keys.len() as u64;
    let fallback_key = if keys.len() == 1 {
        keys.values().next().cloned()
    } else {
        None
    };

    let mut cursor: i64 = 0;
    loop {
        let rows = client
            .query(
                r#"SELECT id, src, uri, cid, val, neg, cts, exp, sig, "signingKeyId"
FROM public.label
WHERE id > $1
ORDER BY id ASC
LIMIT 5000"#,
                &[&cursor],
            )
            .await?;
        if rows.is_empty() {
            break;
        }
        for r in rows {
            let label = match SignedLabelRow::from_row(&r) {
                Ok(l) => l,
                Err(_) => {
                    acc.total += 1;
                    acc.record_failure(CborFailureReason::DecodeError, false, false);
                    continue;
                }
            };
            cursor = label.id;
            acc.total += 1;
            let has_exp = label.exp.is_some();
            let neg = label.neg;
            let wire = label.to_wire();

            let seq_label = SequencedLabel {
                seq: label.id,
                ver: 1,
                src: wire.src.clone(),
                uri: wire.uri.clone(),
                cid: wire.cid.clone(),
                val: wire.val.clone(),
                neg: wire.neg,
                cts: wire.cts.clone(),
                exp: wire.exp.clone(),
                sig: wire.sig.clone(),
            };
            if encode_labels_frame(label.id, vec![seq_label]).is_err() {
                acc.record_failure(CborFailureReason::CborEncodeError, has_exp, neg);
                continue;
            }

            let Some(sig) = label.sig.as_deref() else {
                acc.record_failure(CborFailureReason::MissingSig, has_exp, neg);
                continue;
            };
            let did_key = label
                .signing_key_id
                .and_then(|id| keys.get(&id).cloned())
                .or_else(|| fallback_key.clone());
            let Some(did_key) = did_key else {
                acc.record_failure(CborFailureReason::UnknownSigningKey, has_exp, neg);
                continue;
            };
            let Ok(unsigned_cbor) = serde_ipld_dagcbor::to_vec(&wire.unsigned()) else {
                acc.record_failure(CborFailureReason::CborEncodeError, has_exp, neg);
                continue;
            };
            let digest = Sha256::digest(&unsigned_cbor);
            match rsky_crypto::verify::verify_signature_digest(&did_key, &digest, sig, None) {
                Ok(true) => acc.verified_sigs += 1,
                Ok(false) => acc.record_failure(CborFailureReason::InvalidSignature, has_exp, neg),
                Err(_) => acc.record_failure(CborFailureReason::InvalidSigningKey, has_exp, neg),
            }
            if acc.total % 5000 == 0 {
                progress_tick(&format!(
                    "3B cbor_labels: {} verified={}",
                    acc.total, acc.verified_sigs
                ));
            }
        }
    }
    progress_tick(&format!(
        "3B cbor_labels done: total={} verified={} failed={}",
        acc.total, acc.verified_sigs, acc.failed_sigs
    ));
    Ok(acc)
}

// ---------------------------------------------------------------------------
// Check 3C: Mode B Twin Historical Event-Log Replay
// ---------------------------------------------------------------------------

fn fnv1a_64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

struct ReplayRow {
    action: String,
    subject_type: String,
    subject_did: String,
    subject_uri: Option<String>,
    subject_cid: Option<String>,
    subject_blob_cids: Option<Value>,
    subject_message_id: Option<String>,
    subject_convo_id: Option<String>,
    comment: Option<String>,
    meta: Option<Value>,
    created_by: String,
    duration_in_hours: Option<i32>,
    create_label_vals: Option<String>,
    negate_label_vals: Option<String>,
    added_tags: Option<Value>,
    removed_tags: Option<Value>,
    severity_level: Option<String>,
    strike_count: Option<i32>,
    strike_expires_at: Option<String>,
}

fn reconstruct_emit_body(row: &ReplayRow) -> Option<Value> {
    // Secondary child rows auto-generated by a parent acknowledgeAccountSubjects=true action
    // are recreated automatically on both servers when the parent event is replayed.
    if row
        .comment
        .as_deref()
        .is_some_and(|c| c.starts_with("[AUTO_RESOLVE_ON_ACCOUNT_ACTION]:"))
    {
        return None;
    }
    let mut ev = Map::new();
    ev.insert("$type".to_owned(), Value::String(row.action.clone()));
    if let Some(c) = &row.comment {
        ev.insert("comment".to_owned(), Value::String(c.clone()));
    }
    if let Some(d) = row.duration_in_hours {
        if d > 0 {
            ev.insert("durationInHours".to_owned(), json!(d));
        }
    }
    if let Some(sl) = &row.severity_level {
        if !sl.is_empty() {
            ev.insert("severityLevel".to_owned(), Value::String(sl.clone()));
        }
    }
    if let Some(sc) = row.strike_count {
        ev.insert("strikeCount".to_owned(), json!(sc));
    }
    if let Some(se) = &row.strike_expires_at {
        if !se.is_empty() {
            ev.insert("strikeExpiresAt".to_owned(), Value::String(se.clone()));
        }
    }
    if let Some(s) = &row.create_label_vals {
        let vals: Vec<Value> = s
            .split_whitespace()
            .filter(|v| !v.is_empty())
            .map(|v| Value::String(v.to_owned()))
            .collect();
        ev.insert("createLabelVals".to_owned(), Value::Array(vals));
    }
    if let Some(s) = &row.negate_label_vals {
        let vals: Vec<Value> = s
            .split_whitespace()
            .filter(|v| !v.is_empty())
            .map(|v| Value::String(v.to_owned()))
            .collect();
        ev.insert("negateLabelVals".to_owned(), Value::Array(vals));
    }
    if let Some(meta) = row.meta.as_ref().and_then(Value::as_object) {
        for key in [
            "reportType",
            "acknowledgeAccountSubjects",
            "isReporterMuted",
            "sticky",
            "priorityScore",
            "status",
            "timestamp",
            "subjectLine",
            "content",
        ] {
            if let Some(v) = meta.get(key) {
                ev.insert(key.to_owned(), v.clone());
            }
        }
        for csv_key in ["policies", "targetServices"] {
            if let Some(s) = meta.get(csv_key).and_then(Value::as_str) {
                let arr: Vec<Value> = s
                    .split(',')
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(|v| Value::String(v.to_owned()))
                    .collect();
                if !arr.is_empty() {
                    ev.insert(csv_key.to_owned(), Value::Array(arr));
                }
            }
        }
    }
    match row.action.as_str() {
        "tools.ozone.moderation.defs#modEventLabel" => {
            ev.entry("createLabelVals".to_owned())
                .or_insert_with(|| json!([]));
            ev.entry("negateLabelVals".to_owned())
                .or_insert_with(|| json!([]));
        }
        "tools.ozone.moderation.defs#modEventTag" => {
            if row.comment.is_none() {
                if let Some(arr) = row.added_tags.as_ref().and_then(Value::as_array) {
                    if !arr.is_empty()
                        && arr.iter().all(|v| {
                            v.as_str().is_some_and(|t| {
                                t.starts_with("report:")
                                    || t.starts_with("lang:")
                                    || t.starts_with("embed:")
                            })
                        })
                    {
                        return None;
                    }
                }
            }
            ev.insert(
                "add".to_owned(),
                row.added_tags.clone().unwrap_or_else(|| json!([])),
            );
            ev.insert(
                "remove".to_owned(),
                row.removed_tags.clone().unwrap_or_else(|| json!([])),
            );
        }
        "tools.ozone.moderation.defs#modEventReport" => {
            ev.entry("reportType".to_owned())
                .or_insert_with(|| json!("com.atproto.moderation.defs#reasonOther"));
        }
        "tools.ozone.moderation.defs#modEventEmail" => {
            ev.entry("subjectLine".to_owned())
                .or_insert_with(|| json!("Moderation notice"));
        }
        "tools.ozone.moderation.defs#modEventPriorityScore" => {
            if !ev.contains_key("score") {
                if let Some(ps) = ev.remove("priorityScore") {
                    ev.insert("score".to_owned(), ps);
                } else {
                    ev.insert("score".to_owned(), json!(0));
                }
            }
        }
        "tools.ozone.moderation.defs#accountEvent"
        | "tools.ozone.moderation.defs#identityEvent"
        | "tools.ozone.moderation.defs#recordEvent"
        | "tools.ozone.moderation.defs#ageAssuranceEvent"
        | "tools.ozone.moderation.defs#ageAssuranceOverrideEvent"
        | "tools.ozone.moderation.defs#ageAssurancePurgeEvent"
        | "tools.ozone.moderation.defs#scheduleTakedownEvent"
        | "tools.ozone.moderation.defs#cancelScheduledTakedownEvent" => {
            // Skip internal/automated ingestion events that cannot be reconstructed without original firehose payload.
            return None;
        }
        _ => {}
    }

    let subject = if row.subject_type == "chat.bsky.convo.defs#messageRef" {
        let message_id = row.subject_message_id.as_deref()?;
        let convo_id = row
            .meta
            .as_ref()
            .and_then(|m| m.get("convoId"))
            .and_then(Value::as_str)
            .or(row.subject_convo_id.as_deref())
            .unwrap_or_default();
        json!({
            "$type": "chat.bsky.convo.defs#messageRef",
            "did": row.subject_did,
            "convoId": convo_id,
            "messageId": message_id,
        })
    } else if row.subject_type == "chat.bsky.convo.defs#convoRef" {
        let convo_id = row.subject_convo_id.as_deref()?;
        json!({
            "$type": "chat.bsky.convo.defs#convoRef",
            "did": row.subject_did,
            "convoId": convo_id,
        })
    } else if let Some(uri) = &row.subject_uri {
        let mut s = Map::new();
        s.insert(
            "$type".to_owned(),
            Value::String("com.atproto.repo.strongRef".to_owned()),
        );
        s.insert("uri".to_owned(), Value::String(uri.clone()));
        if let Some(cid) = &row.subject_cid {
            s.insert("cid".to_owned(), Value::String(cid.clone()));
        } else {
            s.insert(
                "cid".to_owned(),
                Value::String(
                    "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned(),
                ),
            );
        }
        Value::Object(s)
    } else {
        json!({
            "$type": "com.atproto.admin.defs#repoRef",
            "did": row.subject_did,
        })
    };

    let mut body = Map::new();
    body.insert("event".to_owned(), Value::Object(ev));
    body.insert("subject".to_owned(), subject);
    body.insert(
        "createdBy".to_owned(),
        Value::String(row.created_by.clone()),
    );
    if let Some(blobs) = &row.subject_blob_cids {
        if blobs.as_array().is_some_and(|a| !a.is_empty()) {
            body.insert("subjectBlobCids".to_owned(), blobs.clone());
        }
    }
    Some(Value::Object(body))
}

async fn copy_reference_tables(src_pg_url: &str, dst_pg_urls: &[&str]) -> Result<(), BoxErr> {
    let src_pool = create_pg_pool(src_pg_url, &PgTlsMode::Disable)?;
    let src = src_pool.get().await?;
    let members = src
        .query(
            r#"SELECT did, role, disabled, "createdAt", "updatedAt", "lastUpdatedBy" FROM public.member"#,
            &[],
        )
        .await?;
    for dst_url in dst_pg_urls {
        let dst_pool = create_pg_pool(dst_url, &PgTlsMode::Disable)?;
        let dst = dst_pool.get().await?;
        for m in &members {
            let did: String = m.try_get(0)?;
            let role: String = m.try_get(1)?;
            let disabled: bool = m.try_get(2)?;
            let created_at: chrono::DateTime<chrono::Utc> = m.try_get(3)?;
            let updated_at: chrono::DateTime<chrono::Utc> = m.try_get(4)?;
            let last_updated_by: String = m.try_get(5)?;
            dst.execute(
                r#"INSERT INTO public.member (did, role, disabled, "createdAt", "updatedAt", "lastUpdatedBy")
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (did) DO NOTHING"#,
                &[&did, &role, &disabled, &created_at, &updated_at, &last_updated_by],
            )
            .await?;
        }
    }
    Ok(())
}

async fn run_check_3c_twin_replay(
    client: &SafeClient,
    src_pg_url: &str,
    ts_url: &str,
    rs_url: &str,
    ts_pg_url: &str,
    rs_pg_url: &str,
    max_subjects: usize,
) -> Result<TwinReplayAccumulator, BoxErr> {
    let mut acc = TwinReplayAccumulator::default();
    let src_pool = create_pg_pool(src_pg_url, &PgTlsMode::Disable)?;
    let src = src_pool.get().await?;

    let selected_dids: Option<HashSet<String>> = if max_subjects > 0 {
        let did_rows = src
            .query(
                r#"SELECT DISTINCT "subjectDid" FROM public.moderation_event"#,
                &[],
            )
            .await?;
        let mut ranked: Vec<(u64, String)> = Vec::with_capacity(did_rows.len());
        for r in did_rows {
            let did: String = r.try_get(0)?;
            ranked.push((fnv1a_64(&did), did));
        }
        ranked.sort_by_key(|(h, _)| *h);
        ranked.truncate(max_subjects);
        acc.sampled_subjects = ranked.len() as u64;
        Some(ranked.into_iter().map(|(_, d)| d).collect())
    } else {
        let count_row = src
            .query_one(
                r#"SELECT COUNT(DISTINCT "subjectDid")::bigint FROM public.moderation_event"#,
                &[],
            )
            .await?;
        let count: i64 = count_row.try_get(0)?;
        acc.sampled_subjects = u64::try_from(count).unwrap_or(0);
        None
    };

    let auth = basic_auth_header();
    let ts_emit = format!("{ts_url}/xrpc/tools.ozone.moderation.emitEvent");
    let rs_emit = format!("{rs_url}/xrpc/tools.ozone.moderation.emitEvent");

    let mut cursor_id: i32 = 0;
    loop {
        let rows = src
            .query(
                r#"SELECT id, action, "subjectType", "subjectDid", "subjectUri", "subjectCid", "subjectBlobCids",
"subjectMessageId", "subjectConvoId", comment, meta, "createdBy", "durationInHours",
"createLabelVals", "negateLabelVals", "addedTags", "removedTags",
"severityLevel", "strikeCount", "strikeExpiresAt"
FROM public.moderation_event
WHERE id > $1
ORDER BY id ASC
LIMIT 1000"#,
                &[&cursor_id],
            )
            .await?;
        if rows.is_empty() {
            break;
        }
        for r in rows {
            let id: i32 = r.try_get(0)?;
            cursor_id = id;
            let subject_did: String = r.try_get(3)?;
            if let Some(ref set) = selected_dids {
                if !set.contains(&subject_did) {
                    continue;
                }
            }
            let rr = ReplayRow {
                action: r.try_get(1)?,
                subject_type: r.try_get(2)?,
                subject_did,
                subject_uri: r.try_get(4)?,
                subject_cid: r.try_get(5)?,
                subject_blob_cids: r.try_get(6)?,
                subject_message_id: r.try_get(7)?,
                subject_convo_id: r.try_get(8)?,
                comment: r.try_get(9)?,
                meta: r.try_get(10)?,
                created_by: r.try_get(11)?,
                duration_in_hours: r.try_get(12)?,
                create_label_vals: r.try_get(13)?,
                negate_label_vals: r.try_get(14)?,
                added_tags: r.try_get(15)?,
                removed_tags: r.try_get(16)?,
                severity_level: r.try_get(17)?,
                strike_count: r.try_get(18)?,
                strike_expires_at: r.try_get(19)?,
            };
            let Some(body) = reconstruct_emit_body(&rr) else {
                acc.record_skipped(&rr.action);
                continue;
            };
            acc.events_replayed += 1;
            if acc.events_replayed % 200 == 0 {
                progress_tick(&format!("3C replay: {} events...", acc.events_replayed));
            }
            let (ts_status, ts_resp) = http_post_json(client, &ts_emit, Some(&auth), &body).await?;
            let (rs_status, rs_resp) = http_post_json(client, &rs_emit, Some(&auth), &body).await?;
            let ts_err = ts_resp.get("error").and_then(Value::as_str);
            let rs_err = rs_resp.get("error").and_then(Value::as_str);
            if ts_status != rs_status || ts_err != rs_err {
                acc.record_http_diff(&rr.action, ts_status, rs_status, ts_err, rs_err);
            }
        }
    }
    progress_tick(&format!(
        "3C replay done: replayed={} skipped={}",
        acc.events_replayed, acc.events_skipped_unsupported
    ));

    diff_twin_replay_tables(ts_pg_url, rs_pg_url, &mut acc).await?;
    Ok(acc)
}

async fn diff_twin_replay_tables(
    ts_pg_url: &str,
    rs_pg_url: &str,
    acc: &mut TwinReplayAccumulator,
) -> Result<(), BoxErr> {
    let ts_pool = create_pg_pool(ts_pg_url, &PgTlsMode::Disable)?;
    let rs_pool = create_pg_pool(rs_pg_url, &PgTlsMode::Disable)?;
    let ts = ts_pool.get().await?;
    let rs = rs_pool.get().await?;

    // 1. moderation_event: group by (subjectDid, subjectUri, subjectMessageId, action) so a single
    // extra/missing row in one group never causes cascading positional index-shift diffs across other rows.
    let q_ev = r#"SELECT action, "subjectType", "subjectDid", "subjectUri", "subjectCid",
"subjectMessageId", "subjectConvoId", comment, "createdBy", "durationInHours",
"createLabelVals", "negateLabelVals", "severityLevel", "strikeCount", "strikeExpiresAt"
FROM public.moderation_event
WHERE NOT (
    action = 'tools.ozone.moderation.defs#modEventTag'
    AND comment IS NULL
    AND "addedTags" IS NOT NULL
    AND jsonb_typeof("addedTags") = 'array'
    AND jsonb_array_length("addedTags") > 0
    AND NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements_text("addedTags") t
        WHERE t NOT LIKE 'report:%' AND t NOT LIKE 'lang:%' AND t NOT LIKE 'embed:%'
    )
)
ORDER BY id ASC"#;
    type EvGroupKey = (String, String, String, String);
    let mut ts_groups: BTreeMap<EvGroupKey, Vec<tokio_postgres::Row>> = BTreeMap::new();
    for r in ts.query(q_ev, &[]).await? {
        let key = (
            r.try_get::<_, String>(2)?,
            r.try_get::<_, Option<String>>(3)?.unwrap_or_default(),
            r.try_get::<_, Option<String>>(5)?.unwrap_or_default(),
            r.try_get::<_, String>(0)?,
        );
        ts_groups.entry(key).or_default().push(r);
    }
    let mut rs_groups: BTreeMap<EvGroupKey, Vec<tokio_postgres::Row>> = BTreeMap::new();
    for r in rs.query(q_ev, &[]).await? {
        let key = (
            r.try_get::<_, String>(2)?,
            r.try_get::<_, Option<String>>(3)?.unwrap_or_default(),
            r.try_get::<_, Option<String>>(5)?.unwrap_or_default(),
            r.try_get::<_, String>(0)?,
        );
        rs_groups.entry(key).or_default().push(r);
    }
    let mut all_keys: Vec<EvGroupKey> = ts_groups.keys().chain(rs_groups.keys()).cloned().collect();
    all_keys.sort();
    all_keys.dedup();
    for key in all_keys {
        let action = key.3.as_str();
        let tv_list = ts_groups.get(&key);
        let rv_list = rs_groups.get(&key);
        match (tv_list, rv_list) {
            (Some(tl), None) => {
                for _ in tl {
                    acc.record_db_diff(
                        "moderation_event",
                        "row",
                        action,
                        MismatchKind::MissingOnRs,
                        ValueShape::NonEmptyObject,
                        ValueShape::Missing,
                    );
                }
            }
            (None, Some(rl)) => {
                for _ in rl {
                    acc.record_db_diff(
                        "moderation_event",
                        "row",
                        action,
                        MismatchKind::MissingOnTs,
                        ValueShape::Missing,
                        ValueShape::NonEmptyObject,
                    );
                }
            }
            (Some(tl), Some(rl)) => {
                if tl.len() != rl.len() {
                    acc.record_db_diff(
                        "moderation_event",
                        "row_count",
                        action,
                        MismatchKind::LengthDiffers,
                        ValueShape::Int,
                        ValueShape::Int,
                    );
                }
                for (tr, rr) in tl.iter().zip(rl.iter()) {
                    for (col_idx, col_name) in [
                        (1usize, "subjectType"),
                        (4, "subjectCid"),
                        (6, "subjectConvoId"),
                        (7, "comment"),
                        (8, "createdBy"),
                        (10, "createLabelVals"),
                        (11, "negateLabelVals"),
                        (12, "severityLevel"),
                        (14, "strikeExpiresAt"),
                    ] {
                        let tv: Option<String> = tr.try_get(col_idx)?;
                        let rv: Option<String> = rr.try_get(col_idx)?;
                        if tv != rv {
                            // Normalize Account Event ID in auto-resolve comments (IDs may differ if TagService incremented sequence).
                            if col_name == "comment"
                                && tv.as_deref().is_some_and(|s| {
                                    s.starts_with("[AUTO_RESOLVE_ON_ACCOUNT_ACTION]:")
                                })
                                && rv.as_deref().is_some_and(|s| {
                                    s.starts_with("[AUTO_RESOLVE_ON_ACCOUNT_ACTION]:")
                                })
                            {
                                continue;
                            }
                            acc.record_db_diff(
                                "moderation_event",
                                col_name,
                                action,
                                if ValueShape::of_opt_str(tv.as_deref())
                                    == ValueShape::of_opt_str(rv.as_deref())
                                {
                                    MismatchKind::ValueDiffers
                                } else {
                                    MismatchKind::ShapeDiffers
                                },
                                ValueShape::of_opt_str(tv.as_deref()),
                                ValueShape::of_opt_str(rv.as_deref()),
                            );
                        }
                    }
                    for (col_idx, col_name) in [(9usize, "durationInHours"), (13, "strikeCount")] {
                        let td: Option<i32> = tr.try_get(col_idx)?;
                        let rd: Option<i32> = rr.try_get(col_idx)?;
                        if td != rd {
                            acc.record_db_diff(
                                "moderation_event",
                                col_name,
                                action,
                                MismatchKind::ValueDiffers,
                                ValueShape::of_opt_i64(td.map(i64::from)),
                                ValueShape::of_opt_i64(rd.map(i64::from)),
                            );
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }

    // 2. moderation_subject_status (keyed by did, recordPath, convoId)
    let q_st = r#"SELECT did, "recordPath", "convoId", "reviewState", takendown, appealed,
comment, ("muteUntil" IS NOT NULL), ("muteReportingUntil" IS NOT NULL),
("suspendUntil" IS NOT NULL), "priorityScore"
FROM public.moderation_subject_status
ORDER BY did, "recordPath", "convoId""#;
    type StatusKey = (String, String, String);
    type StatusVal = (
        String,
        bool,
        Option<bool>,
        Option<String>,
        bool,
        bool,
        bool,
        i32,
    );
    let mut ts_st: BTreeMap<StatusKey, StatusVal> = BTreeMap::new();
    for r in ts.query(q_st, &[]).await? {
        ts_st.insert(
            (r.try_get(0)?, r.try_get(1)?, r.try_get(2)?),
            (
                r.try_get(3)?,
                r.try_get(4)?,
                r.try_get(5)?,
                r.try_get(6)?,
                r.try_get(7)?,
                r.try_get(8)?,
                r.try_get(9)?,
                r.try_get(10)?,
            ),
        );
    }
    let mut rs_st: BTreeMap<StatusKey, StatusVal> = BTreeMap::new();
    for r in rs.query(q_st, &[]).await? {
        rs_st.insert(
            (r.try_get(0)?, r.try_get(1)?, r.try_get(2)?),
            (
                r.try_get(3)?,
                r.try_get(4)?,
                r.try_get(5)?,
                r.try_get(6)?,
                r.try_get(7)?,
                r.try_get(8)?,
                r.try_get(9)?,
                r.try_get(10)?,
            ),
        );
    }
    for (k, tv) in &ts_st {
        match rs_st.get(k) {
            None => acc.record_db_diff(
                "moderation_subject_status",
                "row",
                "other_action",
                MismatchKind::MissingOnRs,
                ValueShape::NonEmptyObject,
                ValueShape::Missing,
            ),
            Some(rv) => {
                if tv.0 != rv.0 {
                    acc.record_db_diff(
                        "moderation_subject_status",
                        "reviewState",
                        "other_action",
                        MismatchKind::ValueDiffers,
                        ValueShape::NonEmptyString,
                        ValueShape::NonEmptyString,
                    );
                }
                if tv.1 != rv.1 {
                    acc.record_db_diff(
                        "moderation_subject_status",
                        "takendown",
                        "other_action",
                        MismatchKind::ValueDiffers,
                        ValueShape::of_opt_bool(Some(tv.1)),
                        ValueShape::of_opt_bool(Some(rv.1)),
                    );
                }
                if tv.2 != rv.2 {
                    acc.record_db_diff(
                        "moderation_subject_status",
                        "appealed",
                        "other_action",
                        MismatchKind::ValueDiffers,
                        ValueShape::of_opt_bool(tv.2),
                        ValueShape::of_opt_bool(rv.2),
                    );
                }
                if tv.3 != rv.3 {
                    acc.record_db_diff(
                        "moderation_subject_status",
                        "comment",
                        "other_action",
                        MismatchKind::ValueDiffers,
                        ValueShape::of_opt_str(tv.3.as_deref()),
                        ValueShape::of_opt_str(rv.3.as_deref()),
                    );
                }
                if tv.4 != rv.4 {
                    acc.record_db_diff(
                        "moderation_subject_status",
                        "muteUntil_present",
                        "other_action",
                        MismatchKind::ValueDiffers,
                        ValueShape::of_opt_bool(Some(tv.4)),
                        ValueShape::of_opt_bool(Some(rv.4)),
                    );
                }
                if tv.5 != rv.5 {
                    acc.record_db_diff(
                        "moderation_subject_status",
                        "muteReportingUntil_present",
                        "other_action",
                        MismatchKind::ValueDiffers,
                        ValueShape::of_opt_bool(Some(tv.5)),
                        ValueShape::of_opt_bool(Some(rv.5)),
                    );
                }
                if tv.6 != rv.6 {
                    acc.record_db_diff(
                        "moderation_subject_status",
                        "suspendUntil_present",
                        "other_action",
                        MismatchKind::ValueDiffers,
                        ValueShape::of_opt_bool(Some(tv.6)),
                        ValueShape::of_opt_bool(Some(rv.6)),
                    );
                }
                if tv.7 != rv.7 {
                    acc.record_db_diff(
                        "moderation_subject_status",
                        "priorityScore",
                        "other_action",
                        MismatchKind::ValueDiffers,
                        ValueShape::Int,
                        ValueShape::Int,
                    );
                }
            }
        }
    }
    for k in rs_st.keys() {
        if !ts_st.contains_key(k) {
            acc.record_db_diff(
                "moderation_subject_status",
                "row",
                "other_action",
                MismatchKind::MissingOnTs,
                ValueShape::Missing,
                ValueShape::NonEmptyObject,
            );
        }
    }

    // 3. label (semantic fields: src, uri, cid, val, neg, exp_present)
    let q_lbl = r#"SELECT src, uri, cid, val, neg, (exp IS NOT NULL)
FROM public.label ORDER BY src, uri, cid, val"#;
    type LblKey = (String, String, String, String);
    let mut ts_lbl: BTreeMap<LblKey, (bool, bool)> = BTreeMap::new();
    for r in ts.query(q_lbl, &[]).await? {
        ts_lbl.insert(
            (r.try_get(0)?, r.try_get(1)?, r.try_get(2)?, r.try_get(3)?),
            (r.try_get(4)?, r.try_get(5)?),
        );
    }
    let mut rs_lbl: BTreeMap<LblKey, (bool, bool)> = BTreeMap::new();
    for r in rs.query(q_lbl, &[]).await? {
        rs_lbl.insert(
            (r.try_get(0)?, r.try_get(1)?, r.try_get(2)?, r.try_get(3)?),
            (r.try_get(4)?, r.try_get(5)?),
        );
    }
    for (k, tv) in &ts_lbl {
        match rs_lbl.get(k) {
            None => acc.record_db_diff(
                "label",
                "row",
                "modEventLabel",
                MismatchKind::MissingOnRs,
                ValueShape::NonEmptyObject,
                ValueShape::Missing,
            ),
            Some(rv) => {
                if tv.0 != rv.0 {
                    acc.record_db_diff(
                        "label",
                        "neg",
                        "modEventLabel",
                        MismatchKind::ValueDiffers,
                        ValueShape::of_opt_bool(Some(tv.0)),
                        ValueShape::of_opt_bool(Some(rv.0)),
                    );
                }
                if tv.1 != rv.1 {
                    acc.record_db_diff(
                        "label",
                        "exp_present",
                        "modEventLabel",
                        MismatchKind::ValueDiffers,
                        ValueShape::of_opt_bool(Some(tv.1)),
                        ValueShape::of_opt_bool(Some(rv.1)),
                    );
                }
            }
        }
    }
    for k in rs_lbl.keys() {
        if !ts_lbl.contains_key(k) {
            acc.record_db_diff(
                "label",
                "row",
                "modEventLabel",
                MismatchKind::MissingOnTs,
                ValueShape::Missing,
                ValueShape::NonEmptyObject,
            );
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Check 3D: Full Live Cutover & Rollback Rehearsal + Peak RSS
// ---------------------------------------------------------------------------

async fn run_check_3d_cutover(
    env: &mut EphemeralEnv,
    client: &SafeClient,
    rsky_bin: &Path,
    dump_path: &Path,
    labeler_did: &str,
    upstreams: &LocalNoopUpstreams,
) -> Result<CutoverRehearsalReport, BoxErr> {
    let mut rep = CutoverRehearsalReport {
        pre_cutover_ts: CheckStatus::Fail,
        rsky_cutover: CheckStatus::Fail,
        space_ops_on_rsky: CheckStatus::Fail,
        label_cursor_continuity: CheckStatus::Fail,
        rollback_to_ts_0_10_9: CheckStatus::Fail,
        rsky_peak_rss_mib: 0.0,
    };
    let auth = basic_auth_header();

    progress_tick("3D cutover rehearsal starting...");
    env.create_db("cutover_db")?;
    env.restore_custom_dump("cutover_db", dump_path)?;
    let cutover_pg_url = env.pg_url("cutover_db");
    let pool = create_pg_pool(&cutover_pg_url, &PgTlsMode::Disable)?;

    let (_caddy_name, proxy_port, admin_port) = env.start_caddy()?;
    let proxy_url = format!("http://127.0.0.1:{proxy_port}");

    // 1. Pre-cutover TS Ozone 0.10.9 behind Caddy.
    let (ts_name, ts_direct_url, _) =
        env.start_ts_ozone("cutover", "cutover_db", labeler_did, upstreams.port())?;
    wait_healthy(client, &ts_direct_url).await?;
    configure_caddy_upstream(client, admin_port, &format!("{ts_name}:3000")).await?;
    wait_healthy(client, &proxy_url).await?;

    let (ev_st, _) = http_get_json(
        client,
        &format!("{proxy_url}/xrpc/tools.ozone.moderation.queryEvents?limit=10"),
        Some(&auth),
    )
    .await?;
    let (st_st, _) = http_get_json(
        client,
        &format!("{proxy_url}/xrpc/tools.ozone.moderation.queryStatuses?limit=10"),
        Some(&auth),
    )
    .await?;
    let pre_seq: i64 = pool
        .get()
        .await?
        .query_one("SELECT COALESCE(MAX(id), 0)::bigint FROM public.label", &[])
        .await?
        .try_get(0)?;
    if ev_st == 200 && st_st == 200 {
        rep.pre_cutover_ts = CheckStatus::Pass;
    }

    // 2. Run rsky_mod migrations on cutover_db, start release rsky-ozone, swap Caddy upstream.
    let space_store = PgSpaceModStore::new(pool.clone());
    space_store.run_migrations().await?;

    let (rs_idx, rs_direct_url, rs_port, rs_pid) = env.start_rsky_ozone(
        rsky_bin,
        "cutover_db",
        labeler_did,
        &upstreams.base_url(),
        true,
    )?;
    wait_healthy(client, &rs_direct_url).await?;

    let peak_rss_kib = Arc::new(AtomicU64::new(sample_rss_kib(rs_pid)));
    let peak_clone = Arc::clone(&peak_rss_kib);
    let rss_sampler = tokio::spawn(async move {
        loop {
            let cur = sample_rss_kib(rs_pid);
            peak_clone.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    configure_caddy_upstream(
        client,
        admin_port,
        &format!("host.docker.internal:{rs_port}"),
    )
    .await?;
    wait_healthy(client, &proxy_url).await?;

    // Open subscribeLabels WS through Caddy starting from pre_seq.
    let ws_url = format!(
        "ws://127.0.0.1:{proxy_port}/xrpc/com.atproto.label.subscribeLabels?cursor={pre_seq}"
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await?;

    // Emit a public label through Caddy -> rsky-ozone.
    let (emit_st, _) = http_post_json(
        client,
        &format!("{proxy_url}/xrpc/tools.ozone.moderation.emitEvent"),
        Some(&auth),
        &json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventLabel",
                "createLabelVals": ["parity-cutover-canary"],
                "negateLabelVals": []
            },
            "subject": {
                "$type": "com.atproto.admin.defs#repoRef",
                "did": "did:plc:paritycutover000000000001"
            },
            "createdBy": labeler_did
        }),
    )
    .await?;
    if emit_st == 200 {
        rep.rsky_cutover = CheckStatus::Pass;
    }

    // Verify WS cursor continuity strictly > pre_seq.
    #[derive(serde::Deserialize)]
    struct LabelsFrameSeq {
        seq: i64,
    }
    let mut got_new_seq = false;
    if let Ok(Some(Ok(Message::Binary(bytes)))) =
        tokio::time::timeout(Duration::from_secs(5), ws.next()).await
    {
        if let Ok(DecodedFrame::Message { body, .. }) = decode_frame::<LabelsFrameSeq>(&bytes) {
            if body.seq > pre_seq {
                got_new_seq = true;
            }
        }
    }
    drop(ws);
    if got_new_seq {
        rep.label_cursor_continuity = CheckStatus::Pass;
    }

    // Verify space moderation ops write cleanly into rsky_mod on the same cutover_db.
    let space = SpaceRef {
        space_did: labeler_did.to_owned(),
        space_type: "app.bsky.feed.post".to_owned(),
        skey: "paritycutover".to_owned(),
    };
    let space_subject = ModSubject::SpaceRecord {
        space,
        author: Did::parse("did:plc:paritycutover000000000001")?,
        collection: Nsid::parse("app.bsky.feed.post")?,
        rkey: RecordKey::parse("3k2yihcrp6f2c")?,
        cid: None,
    };
    let now_iso = SystemClock.now_iso_ms();
    let labeler_owned = labeler_did.to_owned();
    let subj_clone = space_subject.clone();
    let space_ok = commit_space_transition(&pool, labeler_did, &space_subject, None, move |cur| {
        compute_space_transition(
            cur,
            &labeler_owned,
            &subj_clone,
            &json!({ "$type": EVT_COMMENT, "comment": "parity cutover check" }),
            &labeler_owned,
            &now_iso,
        )
    })
    .await
    .is_ok();
    if space_ok {
        rep.space_ops_on_rsky = CheckStatus::Pass;
    }

    rss_sampler.abort();
    peak_rss_kib.fetch_max(sample_rss_kib(rs_pid), Ordering::SeqCst);
    rep.rsky_peak_rss_mib = (peak_rss_kib.load(Ordering::SeqCst) as f64) / 1024.0;

    // 3. Rollback to TS Ozone 0.10.9 on the exact same cutover_db (with rsky_mod schema present).
    configure_caddy_upstream(client, admin_port, &format!("{ts_name}:3000")).await?;
    let _ = env.stop_rsky_ozone(rs_idx).await?;
    wait_healthy(client, &proxy_url).await?;

    let (rb_read_st, _) = http_get_json(
        client,
        &format!("{proxy_url}/xrpc/tools.ozone.moderation.queryEvents?limit=10"),
        Some(&auth),
    )
    .await?;
    let (rb_write_st, _) = http_post_json(
        client,
        &format!("{proxy_url}/xrpc/tools.ozone.moderation.emitEvent"),
        Some(&auth),
        &json!({
            "event": {
                "$type": "tools.ozone.moderation.defs#modEventComment",
                "comment": "post-rollback check"
            },
            "subject": {
                "$type": "com.atproto.admin.defs#repoRef",
                "did": "did:plc:paritycutover000000000001"
            },
            "createdBy": labeler_did
        }),
    )
    .await?;
    if rb_read_st == 200 && rb_write_st == 200 {
        rep.rollback_to_ts_0_10_9 = CheckStatus::Pass;
    }

    env.stop_container(&ts_name);
    Ok(rep)
}

// ---------------------------------------------------------------------------
// Synthetic Dump Generator (for self-verification without real prod data)
// ---------------------------------------------------------------------------

async fn generate_synthetic_dump(out_path: &Path, debug_unsafe: bool) -> Result<(), BoxErr> {
    let upstreams = LocalNoopUpstreams::start().await?;
    let mut env = EphemeralEnv::start(debug_unsafe)?;
    let client = http_client()?;
    let auth = basic_auth_header();

    env.create_db("synth_db")?;
    env.load_ozone_schema("synth_db")?;
    let (ts_name, ts_url, _) =
        env.start_ts_ozone("synth", "synth_db", DEFAULT_LABELER_DID, upstreams.port())?;
    wait_healthy(&client, &ts_url).await?;

    let emit_url = format!("{ts_url}/xrpc/tools.ozone.moderation.emitEvent");
    let subj_a = json!({ "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:synthuser000000000000001" });
    let subj_b = json!({ "$type": "com.atproto.admin.defs#repoRef", "did": "did:plc:synthuser000000000000002" });
    let subj_rec = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": "at://did:plc:synthuser000000000000001/app.bsky.feed.post/3k2yihcrp6f2c",
        "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
    });
    let subj_rec_open = json!({
        "$type": "com.atproto.repo.strongRef",
        "uri": "at://did:plc:synthuser000000000000002/app.bsky.feed.post/3k2yihcrp6f2d",
        "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
    });
    let subj_msg = json!({
        "$type": "chat.bsky.convo.defs#messageRef",
        "did": "did:plc:synthuser000000000000002",
        "convoId": "synth-convo-1",
        "messageId": "synth-msg-1"
    });

    let events = vec![
        // Account A lifecycle: report -> escalate -> comment -> tags (add & remove all to exercise empty tags=[]) -> label -> takedown -> reverse -> mute -> unmute
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventReport", "reportType": "com.atproto.moderation.defs#reasonSpam", "comment": "synthetic report" }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventEscalate", "comment": "escalating" }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventComment", "comment": "sticky note", "sticky": true }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventTag", "add": ["spam", "review"], "remove": [] }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventLabel", "createLabelVals": ["spam"], "negateLabelVals": [] }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "temp suspend", "durationInHours": 24 }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventReverseTakedown", "comment": "lifted" }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventMute", "durationInHours": 12 }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventUnmute" }, "subject": subj_a, "createdBy": DEFAULT_LABELER_DID }),
        // Record lifecycle: report -> appeal -> resolve appeal -> label negate -> tag add+remove (empty []) -> acknowledge
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventReport", "reportType": "com.atproto.moderation.defs#reasonAppeal", "comment": "appeal" }, "subject": subj_rec, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventResolveAppeal", "comment": "resolved" }, "subject": subj_rec, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventLabel", "createLabelVals": ["rude"], "negateLabelVals": [] }, "subject": subj_rec, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventLabel", "createLabelVals": [], "negateLabelVals": ["rude"] }, "subject": subj_rec, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventTag", "add": ["temp"], "remove": [] }, "subject": subj_rec, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventTag", "add": [], "remove": ["temp", "report:appeal"] }, "subject": subj_rec, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventAcknowledge", "comment": "done" }, "subject": subj_rec, "createdBy": DEFAULT_LABELER_DID }),
        // Account B lifecycle: open child record + chat messageRef + mute/unmute reporter + email + takedown with acknowledgeAccountSubjects=true & strikes
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventReport", "reportType": "com.atproto.moderation.defs#reasonSpam", "comment": "child open report" }, "subject": subj_rec_open, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventReport", "reportType": "com.atproto.moderation.defs#reasonSpam", "comment": "chat msg report" }, "subject": subj_msg, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventMuteReporter", "durationInHours": 6 }, "subject": subj_b, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventUnmuteReporter" }, "subject": subj_b, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventEmail", "subjectLine": "Notice", "content": "Synthetic notice", "strikeCount": 1, "severityLevel": "sev-1" }, "subject": subj_b, "createdBy": DEFAULT_LABELER_DID }),
        json!({ "event": { "$type": "tools.ozone.moderation.defs#modEventTakedown", "comment": "perm takedown", "acknowledgeAccountSubjects": true, "strikeCount": 2, "severityLevel": "sev-2", "strikeExpiresAt": "2027-06-01T00:00:00.000Z" }, "subject": subj_b, "createdBy": DEFAULT_LABELER_DID }),
    ];

    for (idx, ev) in events.iter().enumerate() {
        let (st, resp) = http_post_json(&client, &emit_url, Some(&auth), ev).await?;
        if st != 200 {
            return Err(
                format!("synthetic seed emitEvent[{idx}] returned HTTP {st}: {resp}").into(),
            );
        }
    }

    env.stop_container(&ts_name);
    env.dump_custom("synth_db", out_path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() -> Result<(), BoxErr> {
    let cli = parse_args()?;
    if let Some(synth_out) = &cli.generate_synthetic_dump {
        generate_synthetic_dump(synth_out, cli.debug_unsafe).await?;
        let mut out = std::io::stdout();
        writeln!(out, "synthetic dump written cleanly")?;
        return Ok(());
    }

    let dump_path = cli.dump_path.as_ref().ok_or("--dump <path> is required")?;
    if !dump_path.exists() {
        return Err("dump file does not exist".into());
    }
    let rsky_bin = resolve_rsky_ozone_bin(cli.rsky_ozone_bin.as_deref())?;
    let upstreams = LocalNoopUpstreams::start().await?;
    let mut env = EphemeralEnv::start(cli.debug_unsafe)?;
    let client = http_client()?;

    // Restore dump into sweep_db for Checks 3A & 3B (and source for 3C).
    env.create_db("sweep_db")?;
    env.restore_custom_dump("sweep_db", dump_path)?;
    let sweep_pg_url = env.pg_url("sweep_db");
    let labeler_did = detect_labeler_did(&sweep_pg_url).await?;

    // Check 3B: 100% Historical Label CBOR & Signature Verification Sweep.
    let cbor_acc = run_check_3b_cbor_labels(&sweep_pg_url).await?;

    // Check 3A: Historical Decode & Wire Parity Sweep (read-only against sweep_db).
    let (ts_sweep_name, ts_sweep_url, _) =
        env.start_ts_ozone("sweep", "sweep_db", &labeler_did, upstreams.port())?;
    wait_healthy(&client, &ts_sweep_url).await?;
    let (rs_sweep_idx, rs_sweep_url, _, _) = env.start_rsky_ozone(
        &rsky_bin,
        "sweep_db",
        &labeler_did,
        &upstreams.base_url(),
        false,
    )?;
    wait_healthy(&client, &rs_sweep_url).await?;
    let (sweep_events_acc, sweep_statuses_acc) =
        run_check_3a_sweep(&client, &ts_sweep_url, &rs_sweep_url).await?;
    let _ = env.stop_rsky_ozone(rs_sweep_idx).await?;
    env.stop_container(&ts_sweep_name);

    // Check 3C: Mode B Twin Historical Event-Log Replay.
    env.create_db("replay_ts")?;
    env.load_ozone_schema("replay_ts")?;
    env.create_db("replay_rs")?;
    env.load_ozone_schema("replay_rs")?;
    let replay_ts_pg = env.pg_url("replay_ts");
    let replay_rs_pg = env.pg_url("replay_rs");
    copy_reference_tables(&sweep_pg_url, &[&replay_ts_pg, &replay_rs_pg]).await?;

    let (ts_rep_name, ts_rep_url, _) =
        env.start_ts_ozone("replay", "replay_ts", &labeler_did, upstreams.port())?;
    wait_healthy(&client, &ts_rep_url).await?;
    let (rs_rep_idx, rs_rep_url, _, _) = env.start_rsky_ozone(
        &rsky_bin,
        "replay_rs",
        &labeler_did,
        &upstreams.base_url(),
        false,
    )?;
    wait_healthy(&client, &rs_rep_url).await?;

    let replay_acc = run_check_3c_twin_replay(
        &client,
        &sweep_pg_url,
        &ts_rep_url,
        &rs_rep_url,
        &replay_ts_pg,
        &replay_rs_pg,
        cli.replay_max_subjects,
    )
    .await?;
    let _ = env.stop_rsky_ozone(rs_rep_idx).await?;
    env.stop_container(&ts_rep_name);

    // Check 3D: Live Cutover & Rollback Rehearsal + Peak RSS.
    let cutover_report = if cli.skip_cutover {
        CutoverRehearsalReport::default()
    } else {
        run_check_3d_cutover(
            &mut env,
            &client,
            &rsky_bin,
            dump_path,
            &labeler_did,
            &upstreams,
        )
        .await?
    };

    let mut report = RedactedReport {
        overall_pass: false,
        sweep_events: sweep_events_acc.into_report(),
        sweep_statuses: sweep_statuses_acc.into_report(),
        cbor_labels: cbor_acc.into_report(),
        twin_replay: replay_acc.into_report(),
        cutover_rehearsal: cutover_report,
    };
    report.compute_overall_pass();

    // Explicitly drop ephemeral Docker/process resources before exit so RAII cleanup always runs.
    drop(env);
    drop(upstreams);

    let mut stdout = std::io::stdout();
    write!(stdout, "{}", report.format_summary())?;
    stdout.flush()?;

    if !report.overall_pass {
        std::process::exit(1);
    }
    Ok(())
}
