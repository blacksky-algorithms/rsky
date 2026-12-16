//! Configuration for the space-host service (env prefix `SPACEHOST_`).

use crate::keys::ResolverDocSource;
use crate::managing_app::HttpManagingApp;
use crate::membership::InMemoryMembership;
use crate::policy::Policy;
use crate::signing::Signer;
use clap::Parser;
use rsky_identity::safe_fetch::{NetworkPolicy, SafeClient};
use std::sync::Arc;

/// The Blacksky community space (v1: a single typed space under the authority).
pub const SPACE_TYPE: &str = "community.blacksky.feed";
pub const SPACE_SKEY: &str = "main";

/// The baseline policies every PDS must support (spec §Baseline policies).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PolicyMode {
    Personalspace,
    Memberspace,
    Managedspace,
}

#[derive(Debug, Parser)]
#[command(
    name = "rsky-space-host",
    about = "atproto permissioned-data space authority/host"
)]
pub struct Config {
    /// The space authority DID (dedicated community DID).
    #[arg(long, env = "SPACEHOST_AUTHORITY_DID")]
    pub authority_did: String,

    /// Hex-encoded secp256k1 signing key for the space credentials this host
    /// mints. It MUST be the key published as `#atproto` in the authority's
    /// DID document: the 0016 beta fixes a credential's `kid` at `#atproto`,
    /// so that is the fragment a verifier resolves. A deployment carried over
    /// from the alpha, whose key is published as `#atproto_space`, will mint
    /// credentials nothing can verify until it publishes the key as
    /// `#atproto`.
    #[arg(long, env = "SPACEHOST_SIGNING_KEY_HEX")]
    pub signing_key_hex: String,

    /// How the authority authorizes users: `personalspace` (authority only),
    /// `memberspace` (member list), or `managedspace` (managing app).
    #[arg(
        long,
        env = "SPACEHOST_POLICY",
        value_enum,
        default_value = "memberspace"
    )]
    pub policy: PolicyMode,

    /// Memberspace flag: authorize anyone to read; no delegation token is
    /// required.
    #[arg(long, env = "SPACEHOST_PUBLIC_READ")]
    pub public_read: bool,

    /// Memberspace flag: track and forward notifications for any user's
    /// writes.
    #[arg(long, env = "SPACEHOST_PUBLIC_WRITE")]
    pub public_write: bool,

    /// Memberspace field: comma-separated OAuth client_ids the authority
    /// authorizes. Any app when empty.
    #[arg(long, env = "SPACEHOST_ALLOWED_APPS", default_value = "")]
    pub allowed_apps: String,

    /// The managing app's service identifier (`did#fragment`); required when
    /// the policy is `managedspace`.
    #[arg(long, env = "SPACEHOST_MANAGING_APP", default_value = "")]
    pub managing_app: String,

    /// Comma-separated member DIDs seeding the `memberspace` member list,
    /// each granted read and write access.
    #[arg(long, env = "SPACEHOST_MEMBERS", default_value = "")]
    pub members: String,

    /// Postgres URL for the `blacksky-beta` membership list (managing-app policy).
    #[arg(long, env = "SPACEHOST_MEMBERSHIP_DB_URL", default_value = "")]
    pub membership_db_url: String,

    /// SQLite path for host state (writer set, registrations, used nonces).
    #[arg(long, env = "SPACEHOST_DB_PATH", default_value = "./space_host.db")]
    pub db_path: String,

    /// PLC directory used for DID resolution.
    #[arg(
        long,
        env = "SPACEHOST_PLC_URL",
        default_value = "https://plc.directory"
    )]
    pub plc_url: String,

    /// Bind address for the HTTP host.
    #[arg(long, env = "SPACEHOST_BIND", default_value = "0.0.0.0:3600")]
    pub bind: String,

    /// Public origin this host is reached at. DPoP proofs bind to it, so a
    /// value that does not match what clients call fails every proof.
    #[arg(
        long,
        env = "SPACEHOST_PUBLIC_URL",
        default_value = "http://localhost:3600"
    )]
    pub public_url: String,

    /// Permit outbound requests to private addresses and over plain http, for
    /// development against local services.
    #[arg(long, env = "SPACEHOST_DEV_MODE")]
    pub dev_mode: bool,
}

impl Config {
    pub fn space_type(&self) -> &str {
        SPACE_TYPE
    }
    pub fn space_skey(&self) -> &str {
        SPACE_SKEY
    }

    pub fn member_dids(&self) -> Vec<String> {
        self.members
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn allowed_app_list(&self) -> Option<Vec<String>> {
        let list: Vec<String> = self
            .allowed_apps
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        (!list.is_empty()).then_some(list)
    }

    /// The space's policy, as configured.
    ///
    /// The one piece of real decision-making in the startup path -- which
    /// reads are public, which writes are, and which apps may ask at all --
    /// so it lives here rather than in `main`, where no test reaches.
    /// Transposing two of those fields would be a security bug that compiles,
    /// runs, and looks right.
    pub fn policy(
        &self,
        signer: &Signer,
        docs: &Arc<ResolverDocSource>,
        outbound: &SafeClient,
        now: &Arc<dyn Fn() -> u64 + Send + Sync>,
        jti: &Arc<dyn Fn() -> String + Send + Sync>,
    ) -> Policy {
        match self.policy {
            PolicyMode::Personalspace => Policy::Personalspace,
            PolicyMode::Memberspace => Policy::Memberspace {
                public_read: self.public_read,
                public_write: self.public_write,
                allowed_apps: self.allowed_app_list(),
                publish_policy: false,
                publish_members: false,
                members: Arc::new(InMemoryMembership::new(self.member_dids())),
            },
            PolicyMode::Managedspace => Policy::Managedspace {
                service_id: self.managing_app.clone(),
                allowed_apps: None,
                publish_policy: false,
                client: Arc::new(HttpManagingApp::new(
                    self.managing_app.clone(),
                    self.authority_did.clone(),
                    signer.clone(),
                    docs.clone(),
                    outbound.clone(),
                    now.clone(),
                    jti.clone(),
                )),
            },
        }
    }

    /// Where requests to an address someone else chose may go.
    pub fn network_policy(&self) -> NetworkPolicy {
        if self.dev_mode {
            NetworkPolicy::PERMISSIVE
        } else {
            NetworkPolicy::PUBLIC
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.policy == PolicyMode::Managedspace && !self.managing_app.contains('#') {
            return Err(
                "managedspace policy requires SPACEHOST_MANAGING_APP (did#fragment)".to_string(),
            );
        }
        if self.public_url.trim_end_matches('/').is_empty() {
            return Err("SPACEHOST_PUBLIC_URL must be an absolute origin".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_identity::did::did_resolver::DidResolver;
    use rsky_identity::types::{DidResolverOpts, MemoryCache};
    use std::time::Duration;

    /// Private addresses are out of reach unless development mode asks.
    #[test]
    fn only_development_mode_reaches_private_addresses() {
        assert_eq!(cfg_from(&[]).network_policy(), NetworkPolicy::PUBLIC);
        assert_eq!(
            cfg_from(&["--dev-mode"]).network_policy(),
            NetworkPolicy::PERMISSIVE
        );
    }

    /// `--allowed-apps` is a comma list, and an empty one means unrestricted.
    ///
    /// The distinction is the point: `None` leaves the space open to any
    /// client, while `Some(list)` gates it, so a parser that returned an
    /// empty `Some` for a blank setting would lock every app out of a space
    /// nobody meant to restrict.
    #[test]
    fn the_allowed_apps_list_separates_empty_from_unrestricted() {
        let with = |apps: &str| {
            Config::try_parse_from([
                "rsky-space-host",
                "--authority-did",
                "did:plc:authority",
                "--signing-key-hex",
                "aa".repeat(32).as_str(),
                "--allowed-apps",
                apps,
            ])
            .expect("parses")
            .allowed_app_list()
        };
        assert_eq!(with(""), None, "a blank setting must not gate the space");
        assert_eq!(with("  ,  , "), None, "separators alone are still blank");
        assert_eq!(
            with("https://a.example"),
            Some(vec!["https://a.example".to_string()])
        );
        assert_eq!(
            with(" https://a.example , https://b.example "),
            Some(vec![
                "https://a.example".to_string(),
                "https://b.example".to_string()
            ]),
            "entries are trimmed"
        );
    }

    // One sequential test: the env-var section mutates process-global state,
    // which would race sibling tests run in parallel.
    #[test]
    fn parses_args_env_and_requirements() {
        assert!(Config::try_parse_from(["rsky-space-host"]).is_err());

        let cfg = Config::try_parse_from([
            "rsky-space-host",
            "--authority-did",
            "did:plc:authority",
            "--signing-key-hex",
            "aa".repeat(32).as_str(),
        ])
        .unwrap();
        assert_eq!(cfg.authority_did, "did:plc:authority");
        assert_eq!(cfg.bind, "0.0.0.0:3600");
        assert_eq!(cfg.policy, PolicyMode::Memberspace);
        assert_eq!(cfg.db_path, "./space_host.db");
        assert_eq!(cfg.plc_url, "https://plc.directory");
        assert_eq!(cfg.space_type(), SPACE_TYPE);
        assert_eq!(cfg.space_skey(), SPACE_SKEY);
        assert!(cfg.member_dids().is_empty());
        assert!(cfg.validate().is_ok());
        assert!(format!("{cfg:?}").contains("did:plc:authority"));

        let mut cfg = cfg;
        cfg.update_from(["rsky-space-host", "--bind", "127.0.0.1:9"]);
        assert_eq!(cfg.bind, "127.0.0.1:9");
        assert_eq!(cfg.authority_did, "did:plc:authority");

        // Unknown policy values are rejected.
        assert!(Config::try_parse_from([
            "rsky-space-host",
            "--authority-did",
            "did:plc:authority",
            "--signing-key-hex",
            "aa",
            "--policy",
            "bogus",
        ])
        .is_err());

        std::env::set_var("SPACEHOST_AUTHORITY_DID", "did:plc:envauthority");
        std::env::set_var("SPACEHOST_SIGNING_KEY_HEX", "bb".repeat(32));
        std::env::set_var("SPACEHOST_POLICY", "managedspace");
        std::env::set_var("SPACEHOST_MANAGING_APP", "did:web:app#svc");
        std::env::set_var("SPACEHOST_MEMBERS", "did:plc:aaa, did:plc:bbb,");
        std::env::set_var("SPACEHOST_MEMBERSHIP_DB_URL", "postgres://env");
        std::env::set_var("SPACEHOST_DB_PATH", "/tmp/space.db");
        std::env::set_var("SPACEHOST_PLC_URL", "https://plc.example");
        std::env::set_var("SPACEHOST_BIND", "127.0.0.1:1234");
        let cfg = Config::try_parse_from(["rsky-space-host"]).unwrap();
        for k in [
            "SPACEHOST_AUTHORITY_DID",
            "SPACEHOST_SIGNING_KEY_HEX",
            "SPACEHOST_POLICY",
            "SPACEHOST_MANAGING_APP",
            "SPACEHOST_MEMBERS",
            "SPACEHOST_MEMBERSHIP_DB_URL",
            "SPACEHOST_DB_PATH",
            "SPACEHOST_PLC_URL",
            "SPACEHOST_BIND",
        ] {
            std::env::remove_var(k);
        }
        assert_eq!(cfg.authority_did, "did:plc:envauthority");
        assert_eq!(cfg.policy, PolicyMode::Managedspace);
        assert_eq!(cfg.managing_app, "did:web:app#svc");
        assert_eq!(
            cfg.member_dids(),
            vec!["did:plc:aaa".to_string(), "did:plc:bbb".to_string()]
        );
        assert_eq!(cfg.db_path, "/tmp/space.db");
        assert_eq!(cfg.plc_url, "https://plc.example");
        assert_eq!(cfg.bind, "127.0.0.1:1234");
        assert!(cfg.validate().is_ok());

        // managedspace policy without a service identifier is invalid.
        let mut invalid = cfg;
        invalid.managing_app = String::new();
        assert!(invalid.validate().is_err());
    }

    fn cfg_from(args: &[&str]) -> Config {
        let mut all = vec![
            "rsky-space-host",
            "--authority-did",
            "did:plc:authority",
            "--signing-key-hex",
        ];
        let key = "aa".repeat(32);
        all.push(&key);
        all.extend_from_slice(args);
        Config::try_parse_from(all).expect("parses")
    }

    type Shared<T> = Arc<dyn Fn() -> T + Send + Sync>;

    fn deps() -> (Signer, Arc<ResolverDocSource>, Shared<u64>, Shared<String>) {
        let signer = Signer::from_hex(&"aa".repeat(32)).expect("a valid key");
        let docs = Arc::new(ResolverDocSource::new(DidResolver::new(DidResolverOpts {
            timeout: None,
            plc_url: Some("https://plc.example".to_string()),
            did_cache: std::sync::Arc::new(MemoryCache::new(None, None)),
        })));
        let now: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1000);
        let jti: Arc<dyn Fn() -> String + Send + Sync> = Arc::new(|| "jti".to_string());
        (signer, docs, now, jti)
    }

    /// Each mode builds the policy it names, and the two public flags do not
    /// cross.
    ///
    /// This is the only decision the startup path makes. `public_read` and
    /// `public_write` are the same type, sit next to each other, and are set
    /// from fields of the same name -- which is exactly the shape of a
    /// transposition that compiles, runs, and quietly opens a space's writes
    /// to anyone. The test sets them differently so a swap cannot pass.
    #[test]
    fn the_policy_follows_the_configured_mode() {
        let (signer, docs, now, jti) = deps();
        let outbound = SafeClient::new(NetworkPolicy::PUBLIC, Duration::from_secs(1)).unwrap();
        let build = |args: &[&str]| cfg_from(args).policy(&signer, &docs, &outbound, &now, &jti);

        assert!(matches!(
            build(&["--policy", "personalspace"]),
            Policy::Personalspace
        ));

        // Deliberately asymmetric: read public, write not.
        match build(&["--policy", "memberspace", "--public-read"]) {
            Policy::Memberspace {
                public_read,
                public_write,
                allowed_apps,
                ..
            } => {
                assert!(public_read, "--public-read did not reach public_read");
                assert!(!public_write, "write was opened by a read-only flag");
                assert_eq!(allowed_apps, None, "no --allowed-apps must not gate");
            }
            _ => panic!("expected a memberspace policy"),
        }

        // And the other way round, so neither flag can stand in for the other.
        match build(&["--policy", "memberspace", "--public-write"]) {
            Policy::Memberspace {
                public_read,
                public_write,
                ..
            } => {
                assert!(!public_read, "read was opened by a write-only flag");
                assert!(public_write, "--public-write did not reach public_write");
            }
            _ => panic!("expected a memberspace policy"),
        }

        match build(&[
            "--policy",
            "managedspace",
            "--managing-app",
            "did:web:app.example#managing_app",
        ]) {
            Policy::Managedspace { service_id, .. } => {
                assert_eq!(service_id, "did:web:app.example#managing_app");
            }
            _ => panic!("expected a managedspace policy"),
        }
    }
}
