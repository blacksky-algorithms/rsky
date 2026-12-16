//! Tier 2b: live `rsky-daemon` conformance suite against Docker `@atproto/pds` 0.6.x
//! (`TS_PDS_IMAGE`) AND cross-PDS federation (`rsky-pds` <-> `@atproto/pds` both ways).
//!
//! Skips cleanly when `TS_PDS_IMAGE` is unset; fails hard when `TS_PDS_IMAGE` is set
//! and Docker/container startup fails.

mod common;

#[path = "common/space_daemon_conformance.rs"]
mod conformance;

use common::start_container_reachable_plc;
use std::process::Command;
use std::time::{Duration, Instant};

struct DockerPds {
    name: String,
    port: u16,
}

impl DockerPds {
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for DockerPds {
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

async fn start_ts_pds(image: &str, plc_port: u16, suffix: &str) -> DockerPds {
    let port = free_port();
    let name = format!("rsky-daemon-interop-{}-{suffix}", std::process::id());
    let hex = "c".repeat(64);
    let mut cmd = Command::new("docker");
    cmd.args(["run", "-d", "--name", &name]);
    if cfg!(target_arch = "aarch64") {
        cmd.args(["--platform", "linux/amd64"]);
    }
    let out = cmd
        .args(["-p", &format!("127.0.0.1:{port}:{port}")])
        .args(["--tmpfs", "/pds:rw,mode=1777"])
        .args(["--add-host", "host.docker.internal:host-gateway"])
        .args(["-e", &format!("PDS_PORT={port}")])
        .args(["-e", "PDS_HOSTNAME=localhost"])
        .args([
            "-e",
            "PDS_DATA_DIRECTORY=/pds",
            "-e",
            "PDS_BLOBSTORE_DISK_LOCATION=/pds/blocks",
        ])
        .args([
            "-e",
            &format!("PDS_DID_PLC_URL=http://host.docker.internal:{plc_port}"),
        ])
        .args([
            "-e",
            &format!("PDS_JWT_SECRET={hex}"),
            "-e",
            &format!("PDS_DPOP_SECRET={hex}"),
        ])
        .args(["-e", "PDS_ADMIN_PASSWORD=interop-admin"])
        .args(["-e", "PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX=fb478b39dd2ddf84bef135dd60f90381903eefadbb9df4b18a2b9b174ae72582"])
        .args([
            "-e",
            "PDS_SERVICE_HANDLE_DOMAINS=.test",
            "-e",
            "PDS_INVITE_REQUIRED=false",
        ])
        .args(["-e", "PDS_DEV_MODE=true", "-e", "PDS_CRAWLERS="])
        .args([
            "-e",
            "PDS_BSKY_APP_VIEW_URL=http://127.0.0.1:1",
            "-e",
            "PDS_BSKY_APP_VIEW_DID=did:web:appview.invalid",
        ])
        .args(["-e", "LOG_ENABLED=true", "-e", "LOG_LEVEL=warn"])
        .arg(image)
        .output()
        .expect("docker run");
    assert!(
        out.status.success(),
        "docker run failed for {image}:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pds = DockerPds { name, port };
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(30) {
        if let Ok(res) = reqwest::get(format!("{}/xrpc/_health", pds.url())).await {
            if res.status().is_success() {
                return pds;
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let logs = Command::new("docker")
        .args(["logs", &pds.name])
        .output()
        .map(|o| {
            format!(
                "stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
        })
        .unwrap_or_default();
    panic!(
        "TS_PDS_IMAGE container {} did not become healthy:\n{logs}",
        pds.name
    );
}

#[tokio::test]
async fn tier2b_rsky_daemon_against_ts_pds_and_cross_pds_federation() {
    let Ok(image) = std::env::var("TS_PDS_IMAGE") else {
        eprintln!("TS_PDS_IMAGE unset; skipping Tier 2b interop test");
        return;
    };
    let plc_port = start_container_reachable_plc();
    let plc_url = format!("http://127.0.0.1:{plc_port}");

    // Matrix 2: @atproto/pds <-> @atproto/pds
    let ts_pds = start_ts_pds(&image, plc_port, "ts").await;
    conformance::run_live_conformance(&ts_pds.url(), &ts_pds.url(), &plc_url, "ts2ts").await;

    // Matrix 3: Cross-PDS federation (rsky-pds <-> @atproto/pds in both directions).
    // `common::serve_in_on` binds 127.0.0.1, so forward a 0.0.0.0 port to it for container reachability.
    let rsky_port = free_port();
    let proxy_listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = proxy_listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut outbound) =
                    tokio::net::TcpStream::connect(("127.0.0.1", rsky_port)).await
                {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });

    std::env::set_var("PDS_DID_PLC_URL", &plc_url);
    std::env::set_var("PDS_HOSTNAME", format!("host.docker.internal:{proxy_port}"));
    std::env::set_var("PDS_PORT", rsky_port.to_string());
    std::env::set_var("PDS_SERVICE_HANDLE_DOMAINS", ".test");
    std::env::set_var("PDS_INVITE_REQUIRED", "false");
    std::env::set_var("PDS_DEV_MODE", "true");

    let dir = tempfile::tempdir().expect("tempdir");
    let bound = common::serve_in_on(dir.path(), rsky_port).await;
    let rsky_url = format!("http://127.0.0.1:{bound}");
    conformance::run_live_conformance(&rsky_url, &ts_pds.url(), &plc_url, "rsky2ts").await;
    conformance::run_live_conformance(&ts_pds.url(), &rsky_url, &plc_url, "ts2rsky").await;
}
