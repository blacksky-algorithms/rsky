//! Tier 2a: live in-process `rsky-daemon` conformance suite against `rsky-pds` (zero Docker).

mod common;

#[path = "common/space_daemon_conformance.rs"]
mod conformance;

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn tier2a_rsky_daemon_against_in_process_rsky_pds() {
    let plc_port = common::start_container_reachable_plc();
    let plc_url = format!("http://127.0.0.1:{plc_port}");
    let pds_port = free_port();
    std::env::set_var("PDS_DID_PLC_URL", &plc_url);
    std::env::set_var("PDS_HOSTNAME", format!("127.0.0.1:{pds_port}"));
    std::env::set_var("PDS_PORT", pds_port.to_string());
    std::env::set_var("PDS_SERVICE_HANDLE_DOMAINS", ".test");
    std::env::set_var("PDS_INVITE_REQUIRED", "false");
    std::env::set_var("PDS_DEV_MODE", "true");

    let dir = tempfile::tempdir().expect("tempdir");
    let bound = common::serve_in_on(dir.path(), pds_port).await;
    let pds_url = format!("http://127.0.0.1:{bound}");

    conformance::run_live_conformance(&pds_url, &pds_url, &plc_url, "t2a").await;
}
