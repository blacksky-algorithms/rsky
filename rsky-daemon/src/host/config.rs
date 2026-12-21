use clap::{Parser, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use url::Url;

/// Where the list of spaces to sync comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SourceKind {
    /// The services behind community feeds.
    Community,
    /// An appview, which lists the spaces of its users.
    Appview,
}

/// Keeps a copy of permissioned spaces in step with their authorities, and
/// tells the services that index them what changed.
#[derive(Parser, Clone)]
#[command(name = "rsky-daemon", version)]
pub struct HostConfig {
    /// Database holding every space.
    #[arg(long, env = "DAEMON_DB_PATH", default_value = "/data/daemon.sqlite")]
    pub db_path: PathBuf,

    /// Index of a version before 1.0, read once to learn which records the
    /// destinations were told of.
    #[arg(long, env = "DAEMON_INDEX_DB_PATH")]
    pub index_db_path: Option<PathBuf>,

    /// Address of every route.
    #[arg(long, env = "DAEMON_NOTIFY_BIND", default_value = "127.0.0.1:8055")]
    pub bind: SocketAddr,

    /// Public base URL at which space authorities send notices. Without one
    /// spaces are only polled.
    #[arg(long, env = "DAEMON_NOTIFY_ENDPOINT")]
    pub notify_endpoint: Option<Url>,

    /// Secret from which each space's notice token is derived. Derived from
    /// the signing key when not given.
    #[arg(long, env = "DAEMON_NOTIFY_SECRET", hide_env_values = true)]
    pub notify_secret: Option<String>,

    /// DID of this service.
    #[arg(long, env = "DAEMON_SERVICE_IDENTITY")]
    pub service_did: String,

    /// secp256k1 key of this service, in hex.
    #[arg(long, env = "DAEMON_SERVICE_SIGNING_KEY_HEX", hide_env_values = true)]
    pub signing_key: String,

    /// A publicly readable space to sync besides those discovered.
    #[arg(long, env = "DAEMON_SPACE_URI")]
    pub space: Option<String>,

    /// Where the list of spaces to sync comes from.
    #[arg(long, env = "DAEMON_SPACE_SOURCE", value_enum, default_value_t = SourceKind::Community)]
    pub space_source: SourceKind,

    /// Service that lists the spaces to sync.
    #[arg(long, env = "DAEMON_SPACES_URL")]
    pub spaces_url: Option<String>,

    #[arg(
        long,
        env = "DAEMON_SPACES_API_KEY",
        hide_env_values = true,
        default_value = ""
    )]
    pub spaces_key: String,

    /// DID of the service that lists the spaces, for an appview source.
    #[arg(long, env = "DAEMON_SPACES_SERVICE_DID", default_value = "")]
    pub spaces_did: String,

    /// Sync only the spaces of this authority.
    #[arg(long, env = "DAEMON_AUTHORITY_DID")]
    pub authority: Option<String>,

    /// Sync only spaces of this type.
    #[arg(
        long,
        env = "DAEMON_SPACE_TYPE",
        default_value = "community.blacksky.feed",
        default_value_if("space_source", "appview", "community.blacksky.audience")
    )]
    pub space_type: String,

    /// URL of the service that supplies the credentials a space's PDS
    /// requires before this syncer may read the space.
    #[arg(long, env = "DAEMON_AUTH_URL")]
    pub auth_url: Option<String>,

    #[arg(
        long,
        env = "DAEMON_AUTH_KEY",
        hide_env_values = true,
        default_value = ""
    )]
    pub auth_key: String,

    /// The application this syncer belongs to at that service, if the
    /// service serves more than one.
    #[arg(long, env = "DAEMON_AUTH_PROFILE")]
    pub auth_profile: Option<String>,

    #[arg(long, env = "DAEMON_FEEDS_URL")]
    pub feeds_url: Option<String>,

    #[arg(long, env = "DAEMON_FEEDS_SERVICE_DID", default_value = "")]
    pub feeds_did: String,

    #[arg(long, env = "DAEMON_APPVIEW_URL")]
    pub appview_url: Option<String>,

    #[arg(long, env = "DAEMON_APPVIEW_SERVICE_DID", default_value = "")]
    pub appview_did: String,

    /// The only service that may ask for the spaces to be listed anew.
    #[arg(long, env = "DAEMON_REFRESH_ISSUER_DID")]
    pub refresh_issuer: Option<String>,

    /// DID of the only service that may request a space's blobs.
    #[arg(long, env = "DAEMON_BLOB_ISSUER_DID")]
    pub blob_issuer: Option<String>,

    /// How many blob requests are served at once. Requests beyond that are
    /// told to retry.
    #[arg(long, env = "DAEMON_BLOBS_AT_ONCE", default_value_t = 16, value_parser = clap::value_parser!(u16).range(1..))]
    pub blobs_at_once: u16,

    #[arg(long, env = "DAEMON_PLC_URL")]
    pub plc_url: Option<String>,

    /// How often spaces are listed, and one in use is swept.
    #[arg(long, env = "DAEMON_SWEEP_INTERVAL_SECS", default_value_t = 300, value_parser = clap::value_parser!(i64).range(1..))]
    pub sweep_interval_secs: i64,

    /// How often a space is swept that nothing is heard of.
    #[arg(long, env = "DAEMON_COLD_SWEEP_HOURS", default_value_t = 6, value_parser = clap::value_parser!(i64).range(1..))]
    pub cold_sweep_hours: i64,

    /// Address to serve the stream on. It must be on a private network. Once
    /// this has been set, the database keeps the stream from then on, even
    /// while this is unset.
    #[arg(long, env = "DAEMON_STREAM_BIND")]
    pub stream_bind: Option<SocketAddr>,

    /// Port that serves only `/metrics` and `/_health`, on every interface.
    #[arg(long, env = "DAEMON_METRICS_PORT")]
    pub metrics_port: Option<u16>,

    /// DIDs that may subscribe to the stream.
    #[arg(long, env = "DAEMON_STREAM_SUBSCRIBER_DIDS", value_delimiter = ',')]
    pub stream_subscribers: Vec<String>,

    /// The relays to read account and identity events from, for the stream.
    /// All are read at the same time.
    #[arg(long = "relay-url", env = "DAEMON_RELAY_URLS", value_delimiter = ',')]
    pub relay_urls: Vec<Url>,

    /// How long a space may be missing from the list before its copy is
    /// deleted. With an appview source the copy is kept regardless.
    #[arg(long, env = "DAEMON_ABSENT_GRACE_SECS", default_value_t = 259_200)]
    pub absent_grace_secs: i64,

    /// How many spaces are synced at once.
    #[arg(long, env = "DAEMON_WORKERS", default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..))]
    pub workers: u16,

    /// Milliseconds between two requests to one destination.
    #[arg(long, env = "DAEMON_REQUEST_INTERVAL_MS", default_value_t = 250)]
    pub request_interval_ms: u64,

    /// Allow private addresses and plain HTTP, for development only.
    #[arg(long, env = "DAEMON_PERMISSIVE_NETWORK", default_value_t = false)]
    pub permissive_network: bool,
}

/// Settings of versions before 1.0 that no longer do anything.
const RETIRED: [&str; 10] = [
    "DAEMON_SPACE_HOST_URL",
    "DAEMON_REPO_HOST_URL",
    "DAEMON_PDS_URL",
    "DAEMON_PDS_ACCESS_TOKEN",
    "DAEMON_STATIC_CREDENTIAL",
    "DAEMON_SPACE_HOST_MINT_TOKEN",
    "DAEMON_DPOP_KEY_PATH",
    "DAEMON_BLOB_FETCH_ENABLED",
    "DAEMON_DENIAL_PARK_AFTER",
    "DAEMON_ALLOW_HTTP_LOOPBACK_PDS",
];

/// The names among `set` that have no effect.
pub fn retired<'a>(set: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    set.filter(|name| RETIRED.contains(name)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_have_the_names_and_defaults_deployments_rely_on() {
        let config = HostConfig::parse_from([
            "rsky-daemon",
            "--service-did",
            "did:web:daemon.test",
            "--signing-key",
            "00",
        ]);
        assert_eq!(config.bind.port(), 8055);
        assert_eq!(config.sweep_interval_secs, 300);
        assert_eq!(config.space_source, SourceKind::Community);
        assert_eq!(config.space_type, "community.blacksky.feed");
        assert!(!config.permissive_network);
        assert!(config.stream_bind.is_none() && config.stream_subscribers.is_empty());
        assert!(config.metrics_port.is_none());
        let mut arguments = vec!["rsky-daemon", "--service-did", "did:web:daemon.test"];
        arguments.extend(["--signing-key", "00", "--space-source", "appview"]);
        let config = HostConfig::parse_from(&arguments);
        assert_eq!(config.space_type, "community.blacksky.audience");
        arguments.extend(["--space-type", "com.example.other"]);
        assert_eq!(
            HostConfig::parse_from(arguments).space_type,
            "com.example.other"
        );
        let set = ["DAEMON_FEEDS_URL", "DAEMON_SPACE_HOST_URL"];
        assert_eq!(retired(set.into_iter()), ["DAEMON_SPACE_HOST_URL"]);
    }
}
