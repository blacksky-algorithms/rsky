//! Configuration, and the OAuth client identity it implies.
//!
//! A purge service is an OAuth client and a scheduler. Almost everything here
//! is about the first half: who this client says it is, what it asks accounts
//! for, and where a browser comes back to.
//!
//! # The scope is built, not configured
//!
//! An operator says which space types and which collections the deployment
//! purges. The scope string is derived from that, so the parts that are easy
//! to get wrong cannot be got wrong by hand: `authority=*`, which is what
//! reaches a user's records in somebody *else's* space; `action=read_self` and
//! `action=delete` and nothing else from the write set; and
//! `community.blacksky.purge.record` named explicitly beside the subject
//! collections, without which the service could delete a subject and never the
//! instruction that named it.
//!
//! # The service refuses to start on a grant it would refuse to accept
//!
//! [`Config::validate`] runs the scope it is going to request through the same
//! check an incoming enrolment gets. A deployment that would ask for something
//! it then declines to act under fails at startup, with the reason, rather
//! than at the first enrolment — which is the one moment a user is present and
//! waiting.

use crate::error::ReaperError;
use crate::purge_record::NSID as PURGE_COLLECTION;
use crate::runner::DEFAULT_GIVE_UP_AFTER;
use crate::schedule::{BatchSize, Margin, DEFAULT_BATCH_SIZE};
use crate::scope::{self, ATPROTO_SCOPE};
use clap::Parser;
use rsky_oauth::jwk::{EcCurve, Jwk, JwkSet};
use rsky_oauth::types::OAuthClientMetadata;
use rsky_syntax::nsid::ensure_valid_nsid;
use std::path::PathBuf;
use std::time::Duration;

/// The DID a scope is checked against at startup, when no account has enrolled
/// yet. Only `authority=self` would resolve against it, and a service that
/// requested `self` would be asking for the wrong thing anyway.
const PLACEHOLDER_DID: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";

#[derive(Debug, Parser, Clone)]
#[command(
    name = "rsky-reaper",
    about = "atproto purge service: deletes a user's own records, in their own space repos, at \
             the time their purge records name"
)]
pub struct Config {
    /// The base HTTPS URL this service is reachable at, with no trailing
    /// slash. Everything a browser or an authorization server fetches hangs
    /// off it.
    #[arg(long, env = "REAPER_PUBLIC_URL")]
    pub public_url: String,

    /// The address to listen on.
    #[arg(long, env = "REAPER_BIND", default_value = "127.0.0.1:8080")]
    pub bind: String,

    /// Where the enrolments live. Losing this file means every user must
    /// authorize the service again, by hand, and nothing will tell them so.
    #[arg(long, env = "REAPER_DB_PATH", default_value = "./reaper.db")]
    pub db_path: PathBuf,

    /// The ES256 private key this client authenticates with, as a JWK.
    ///
    /// Rotating it carelessly is not a routine operation: an authorization
    /// server revokes a session when the key it was issued against is no
    /// longer in the client's published metadata, so replacing this key
    /// without publishing both ends every enrolment the service holds.
    #[arg(long, env = "REAPER_CLIENT_KEY_PATH")]
    pub client_key_path: PathBuf,

    /// A space type this deployment purges in. Repeatable.
    ///
    /// Naming none asks for every space type, which is the widest grant the
    /// protocol can express and should be a deliberate choice rather than a
    /// default anybody falls into.
    #[arg(long = "space-type", env = "REAPER_SPACE_TYPES", value_delimiter = ',')]
    pub space_types: Vec<String>,

    /// A subject collection this deployment may delete. Repeatable.
    ///
    /// The purge collection itself is always added and does not need naming.
    #[arg(long = "collection", env = "REAPER_COLLECTIONS", value_delimiter = ',')]
    pub collections: Vec<String>,

    /// How long after `purgeAt` to wait before deleting.
    ///
    /// Not symmetric with its opposite, and not a performance knob. A record
    /// deleted late is a nuisance; a record deleted early is gone, with no
    /// copy kept anywhere and no tombstone left behind.
    #[arg(long, env = "REAPER_GRACE_SECONDS", default_value_t = 300)]
    pub grace_seconds: u64,

    /// How wrong this service believes its own clock might be.
    #[arg(long, env = "REAPER_CLOCK_UNCERTAINTY_SECONDS", default_value_t = 5)]
    pub clock_uncertainty_seconds: u64,

    /// How often to ask an account's repos what has changed.
    ///
    /// This bounds the shortest useful fuse rather than the accuracy of long
    /// ones: a purge record three days out is found long before it is due
    /// whatever this is set to. What it decides is the shortest deadline this
    /// deployment can honour, which is worth publishing rather than leaving
    /// users to infer.
    #[arg(long, env = "REAPER_POLL_SECONDS", default_value_t = 900)]
    pub poll_seconds: u64,

    /// How often to re-read the purge collection in full, whatever the
    /// operation log says.
    ///
    /// Not an optimisation that can be turned off. A host may truncate its
    /// log, and a truncated log is not an error — it is a successful page that
    /// is silently short. A service that trusted the incremental path alone
    /// would lose purge records, delete nothing, and look healthy doing it.
    #[arg(long, env = "REAPER_REENUMERATE_SECONDS", default_value_t = 21_600)]
    pub reenumerate_seconds: u64,

    /// How many records one `applyWrites` carries.
    ///
    /// Batching buys one commit, one revision and one notification — not a
    /// cheaper request. And a batch is all-or-nothing: one subject that has
    /// already gone rolls the whole call back and the work is re-driven one
    /// record at a time, so the size that suits the ordinary case beats the
    /// 200 the protocol allows. Clamped into `1..=200`.
    #[arg(long, env = "REAPER_BATCH_SIZE", default_value_t = DEFAULT_BATCH_SIZE)]
    pub batch_size: usize,

    /// How long one entry's retryable failures are tolerated before it is
    /// given up on and written to the store. `0` keeps retrying for as long as
    /// the service runs.
    ///
    /// Retrying forever is not patience; it is a condition nobody is watching
    /// made indistinguishable from working. Giving up writes the entry down,
    /// where `--db-path`'s `abandoned` table and the log both show it.
    #[arg(long, env = "REAPER_GIVE_UP_AFTER_SECONDS", default_value_t = DEFAULT_GIVE_UP_AFTER.as_secs())]
    pub give_up_after_seconds: u64,

    /// The name an account sees on the consent screen.
    #[arg(long, env = "REAPER_CLIENT_NAME", default_value = "rsky-reaper")]
    pub client_name: String,

    /// The PLC directory used to resolve DIDs.
    #[arg(long, env = "REAPER_PLC_URL", default_value = "https://plc.directory")]
    pub plc_url: String,
}

impl Config {
    /// The client's identity, which is a URL that serves its metadata.
    pub fn client_id(&self) -> String {
        format!("{}/client-metadata.json", self.public_url)
    }

    /// Where a browser returns to at the end of an enrolment.
    pub fn redirect_uri(&self) -> String {
        format!("{}/oauth/callback", self.public_url)
    }

    /// Where the authorization server fetches this client's public keys.
    pub fn jwks_uri(&self) -> String {
        format!("{}/jwks.json", self.public_url)
    }

    /// Every collection the grant must cover: the subjects an operator named,
    /// and the purge collection, which is not optional.
    pub fn granted_collections(&self) -> Vec<String> {
        let mut collections: Vec<String> = self.collections.clone();
        if !collections.iter().any(|c| c == PURGE_COLLECTION) {
            collections.push(PURGE_COLLECTION.to_string());
        }
        collections
    }

    /// The scope this service asks an account for.
    ///
    /// `authority=*` so the service also reaches the account's records in
    /// other people's spaces, which is the only mechanism in the protocol by
    /// which a person's contributions to somebody else's space leave on the
    /// contributor's terms. `read_self` and never `read`: `read` would grant
    /// every repo in the space — the records of people who never enrolled this
    /// service — and the delegation token that mints exactly that, in exchange
    /// for no capability this service needs.
    pub fn scope(&self) -> String {
        let collections: String = self
            .granted_collections()
            .iter()
            .map(|collection| format!("&collection={collection}"))
            .collect();
        let grant = |space_type: &str, collections: &str| {
            format!("space:{space_type}?authority=*&action=read_self&action=delete{collections}")
        };
        let grants: Vec<String> = if self.space_types.is_empty() {
            // Nothing named: every space type, and with it every collection,
            // since no space type's declaration can supply a default for a
            // grant that names no type.
            vec![grant("*", "&collection=*")]
        } else {
            self.space_types
                .iter()
                .map(|space_type| grant(space_type, &collections))
                .collect()
        };
        format!("{ATPROTO_SCOPE} {}", grants.join(" "))
    }

    pub fn margin(&self) -> Result<Margin, ReaperError> {
        Margin::new(
            Duration::from_secs(self.grace_seconds),
            Duration::from_secs(self.clock_uncertainty_seconds),
        )
    }

    pub fn poll_interval(&self) -> Duration {
        Duration::from_secs(self.poll_seconds)
    }

    pub fn reenumerate_interval(&self) -> Duration {
        Duration::from_secs(self.reenumerate_seconds)
    }

    pub fn batch(&self) -> BatchSize {
        BatchSize::new(self.batch_size)
    }

    /// `None` means never give up, which an operator chooses explicitly.
    pub fn give_up_after(&self) -> Option<Duration> {
        (self.give_up_after_seconds > 0).then(|| Duration::from_secs(self.give_up_after_seconds))
    }

    /// The document served at `client_id`, which is how an authorization
    /// server learns what this client is.
    pub fn metadata(&self) -> OAuthClientMetadata {
        OAuthClientMetadata {
            client_id: self.client_id(),
            redirect_uris: vec![self.redirect_uri()],
            grant_types: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            response_types: vec!["code".to_string()],
            scope: Some(self.scope()),
            // A confidential client, which is what makes an unattended service
            // possible at all: a public client's session is capped at two
            // weeks, and an expired enrolment fails silently and silently
            // stops deleting.
            token_endpoint_auth_method: Some("private_key_jwt".to_string()),
            token_endpoint_auth_signing_alg: Some("ES256".to_string()),
            application_type: "web".to_string(),
            dpop_bound_access_tokens: true,
            jwks: None,
            jwks_uri: Some(self.jwks_uri()),
            client_name: Some(self.client_name.clone()),
            client_uri: Some(self.public_url.clone()),
            ..OAuthClientMetadata::new(self.client_id())
        }
    }

    /// Read the client's signing key.
    pub fn client_key(&self) -> Result<Jwk, ReaperError> {
        let json = std::fs::read_to_string(&self.client_key_path).map_err(|error| {
            ReaperError::Config(format!(
                "cannot read the client key at {}: {error}",
                self.client_key_path.display()
            ))
        })?;
        parse_client_key(&json)
    }

    /// The public half, which is what `jwks_uri` serves.
    pub fn public_jwks(&self) -> Result<JwkSet, ReaperError> {
        Ok(JwkSet {
            keys: vec![self.client_key()?.to_public()],
        })
    }

    /// Check everything that can be checked before anything is served.
    ///
    /// The last of these is the one worth having: the scope this service is
    /// going to request is run through the same check an arriving enrolment
    /// gets, so a deployment that would ask for something it then declines to
    /// act under fails here rather than at the first enrolment, which is the
    /// one moment a user is present and waiting.
    pub fn validate(&self) -> Result<(), ReaperError> {
        let bad = |detail: String| Err(ReaperError::Config(detail));
        if !self.public_url.starts_with("https://") {
            return bad(format!(
                "the public URL must be https: a confidential client's metadata is fetched by \
                 somebody else's authorization server, which will not fetch `{}`",
                self.public_url
            ));
        }
        if self.public_url.ends_with('/') {
            return bad(format!(
                "the public URL must not end in a slash, or every URL built from it carries a \
                 double one: `{}`",
                self.public_url
            ));
        }
        if self.public_url.contains('?') || self.public_url.contains('#') {
            return bad(format!(
                "the public URL must be a bare origin and path: `{}`",
                self.public_url
            ));
        }
        for space_type in &self.space_types {
            if ensure_valid_nsid(space_type.as_str()).is_err() {
                return bad(format!("`{space_type}` is not a space type NSID"));
            }
        }
        for collection in &self.collections {
            if ensure_valid_nsid(collection.as_str()).is_err() {
                return bad(format!("`{collection}` is not a collection NSID"));
            }
        }
        if self.space_types.is_empty() && !self.collections.is_empty() {
            return bad(
                "collections were named but no space type was: a grant for every space type \
                 takes every collection with it, so the named ones would not narrow anything"
                    .to_string(),
            );
        }
        self.margin()?;
        if self.poll_seconds == 0 || self.reenumerate_seconds == 0 {
            return bad("the poll and re-enumeration intervals must be greater than zero".into());
        }
        if self.reenumerate_seconds < self.poll_seconds {
            return bad(format!(
                "re-enumerating every {}s and polling every {}s is the wrong way round: the \
                 re-enumeration is the expensive path and exists to catch what the poll cannot \
                 see, so it belongs on the slower cycle",
                self.reenumerate_seconds, self.poll_seconds
            ));
        }
        validate_scope(&self.scope())?;
        Ok(())
    }
}

/// Check that a scope is one this service would act under.
///
/// Called on the scope the service is about to request, so a deployment that
/// would ask for something it then declines fails at startup rather than at
/// the first enrolment -- the one moment a user is present and waiting. It is
/// a function of its own so the refusal path is exercised by a test rather
/// than only by a future mistake.
pub fn validate_scope(scope: &str) -> Result<(), ReaperError> {
    scope::accept(scope, PLACEHOLDER_DID).map_err(|refusal| {
        ReaperError::Config(format!(
            "this service would request a grant it then refuses to act under: {refusal}"
        ))
    })?;
    Ok(())
}

/// Parse and check the client's signing key.
pub fn parse_client_key(json: &str) -> Result<Jwk, ReaperError> {
    let bad = |detail: String| ReaperError::Config(detail);
    let mut key: Jwk = serde_json::from_str(json)
        .map_err(|error| bad(format!("the client key is not a JWK: {error}")))?;
    if !key.is_private() {
        return Err(bad(
            "the client key has no private half, so this client could not authenticate with it"
                .to_string(),
        ));
    }
    match key.curve() {
        Ok(EcCurve::P256) => {}
        Ok(other) => {
            return Err(bad(format!(
                "the client key is on {other:?}; atproto OAuth client assertions are ES256, \
                 which is P-256"
            )))
        }
        Err(error) => return Err(bad(format!("the client key is unusable: {error}"))),
    }
    key.alg.get_or_insert_with(|| "ES256".to_string());
    if key.kid.is_none() {
        // An authorization server names the key a session was issued against,
        // so it needs one; the thumbprint is stable and says nothing the
        // public key does not already say.
        key.kid = Some(key.thumbprint());
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A usable client key. The service never generates one -- an operator
    /// supplies it, and rotating it carelessly ends every enrolment -- so this
    /// lives with the tests that need one rather than in the crate's surface.
    fn generate_client_key() -> Jwk {
        let mut key = rsky_oauth::generate_key(EcCurve::P256).expect("a key");
        key.alg = Some("ES256".to_string());
        key.kid = Some(key.thumbprint());
        key
    }

    fn config() -> Config {
        Config {
            public_url: "https://reaper.example.com".to_string(),
            bind: "127.0.0.1:8080".to_string(),
            db_path: PathBuf::from("./reaper.db"),
            client_key_path: PathBuf::from("./client.jwk"),
            space_types: vec!["community.blacksky.status".to_string()],
            collections: vec!["community.blacksky.status.text".to_string()],
            grace_seconds: 300,
            clock_uncertainty_seconds: 5,
            poll_seconds: 900,
            reenumerate_seconds: 21_600,
            batch_size: DEFAULT_BATCH_SIZE,
            give_up_after_seconds: DEFAULT_GIVE_UP_AFTER.as_secs(),
            client_name: "rsky-reaper".to_string(),
            plc_url: "https://plc.directory".to_string(),
        }
    }

    /// Zero is the operator saying "never give up", which is a choice and not
    /// the default: §11's rule is that a service SHOULD NOT retry forever
    /// unless it was told to.
    #[test]
    fn giving_up_is_bounded_unless_an_operator_says_otherwise() {
        let mut config = config();
        assert_eq!(config.give_up_after(), Some(DEFAULT_GIVE_UP_AFTER));
        config.give_up_after_seconds = 0;
        assert_eq!(config.give_up_after(), None);
        config.give_up_after_seconds = 60;
        assert_eq!(config.give_up_after(), Some(Duration::from_secs(60)));
    }

    /// Whatever is configured, the host's commit limit still holds.
    #[test]
    fn a_configured_batch_size_cannot_exceed_a_commit() {
        let mut config = config();
        assert_eq!(config.batch().get(), DEFAULT_BATCH_SIZE);
        config.batch_size = 10_000;
        assert_eq!(config.batch().get(), crate::space::MAX_WRITES);
        config.batch_size = 0;
        assert_eq!(config.batch().get(), 1);
    }

    #[test]
    fn every_url_hangs_off_the_public_one() {
        let config = config();
        assert_eq!(
            config.client_id(),
            "https://reaper.example.com/client-metadata.json"
        );
        assert_eq!(
            config.redirect_uri(),
            "https://reaper.example.com/oauth/callback"
        );
        assert_eq!(config.jwks_uri(), "https://reaper.example.com/jwks.json");
    }

    /// The parts that are easy to get wrong are derived rather than typed.
    #[test]
    fn the_narrow_scope_names_both_collections_and_reaches_other_authorities() {
        let scope = config().scope();
        assert_eq!(
            scope,
            "atproto space:community.blacksky.status?authority=*&action=read_self&action=delete\
             &collection=community.blacksky.status.text\
             &collection=community.blacksky.purge.record"
        );
        assert!(
            scope.contains("authority=*"),
            "or records in other people's spaces are missed"
        );
        assert!(!scope.contains("action=read&"), "read is never asked for");
        assert!(!scope.contains("action=create"));
        assert!(!scope.contains("action=update"));
    }

    #[test]
    fn the_purge_collection_is_added_once_however_it_was_configured() {
        let mut config = config();
        config.collections.push(PURGE_COLLECTION.to_string());
        assert_eq!(
            config
                .granted_collections()
                .iter()
                .filter(|c| *c == PURGE_COLLECTION)
                .count(),
            1
        );
    }

    #[test]
    fn several_space_types_make_several_grants() {
        let mut config = config();
        config
            .space_types
            .push("community.blacksky.graph".to_string());
        let scope = config.scope();
        assert_eq!(scope.split(" space:").count(), 3, "atproto plus two grants");
        assert!(scope.contains("space:community.blacksky.graph?"));
    }

    /// Naming no space type asks for every one, and with it every collection:
    /// no space type's declaration can supply a default for a grant that names
    /// no type.
    #[test]
    fn naming_no_space_type_asks_for_the_wide_grant() {
        let mut config = config();
        config.space_types.clear();
        config.collections.clear();
        assert_eq!(
            config.scope(),
            "atproto space:*?authority=*&action=read_self&action=delete&collection=*"
        );
    }

    /// The property worth having: what this service asks for is what it would
    /// accept.
    #[test]
    fn the_scope_it_requests_is_one_it_would_accept() {
        for config in [config(), {
            let mut wide = config();
            wide.space_types.clear();
            wide.collections.clear();
            wide
        }] {
            config.validate().expect("should be self-consistent");
            scope::accept(&config.scope(), PLACEHOLDER_DID).expect("and acceptable on its own");
        }
    }

    /// Unreachable through `Config`, which derives the scope -- which is the
    /// point of having it. Exercised here so the refusal path is known to
    /// work before a future change needs it to.
    #[test]
    fn a_scope_this_service_would_not_act_under_is_refused() {
        let error = validate_scope("atproto space:community.blacksky.status?action=read")
            .expect_err("should refuse");
        assert!(error.to_string().contains("refuses to act under"));
        assert!(error.to_string().contains("delegation token"));
        validate_scope(&config().scope()).expect("the derived scope is fine");
    }

    #[test]
    fn a_public_url_that_is_not_https_is_refused() {
        let mut config = config();
        config.public_url = "http://reaper.example.com".to_string();
        let error = config.validate().expect_err("should refuse");
        assert!(error.to_string().contains("must be https"));
    }

    #[test]
    fn a_public_url_with_a_trailing_slash_or_a_query_is_refused() {
        for url in [
            "https://reaper.example.com/",
            "https://reaper.example.com?x=1",
            "https://reaper.example.com#x",
        ] {
            let mut config = config();
            config.public_url = url.to_string();
            assert!(config.validate().is_err(), "{url} should be refused");
        }
    }

    #[test]
    fn a_space_type_or_collection_that_is_not_an_nsid_is_refused() {
        let mut config = config();
        config.space_types = vec!["not an nsid".to_string()];
        assert!(config
            .validate()
            .expect_err("should refuse")
            .to_string()
            .contains("space type NSID"));

        let mut config = self::config();
        config.collections = vec!["not an nsid".to_string()];
        assert!(config
            .validate()
            .expect_err("should refuse")
            .to_string()
            .contains("collection NSID"));
    }

    #[test]
    fn naming_collections_without_a_space_type_is_refused_as_meaningless() {
        let mut config = config();
        config.space_types.clear();
        let error = config.validate().expect_err("should refuse");
        assert!(error.to_string().contains("would not narrow anything"));
    }

    #[test]
    fn a_grace_margin_of_zero_is_refused_here_too() {
        let mut config = config();
        config.grace_seconds = 0;
        assert!(config
            .validate()
            .expect_err("should refuse")
            .to_string()
            .contains("not yet due"));
    }

    #[test]
    fn intervals_must_be_positive_and_the_expensive_one_must_be_the_slower() {
        let mut config = config();
        config.poll_seconds = 0;
        assert!(config.validate().is_err());

        let mut config = self::config();
        config.reenumerate_seconds = 0;
        assert!(config.validate().is_err());

        let mut config = self::config();
        config.reenumerate_seconds = 60;
        config.poll_seconds = 900;
        let error = config.validate().expect_err("should refuse");
        assert!(error.to_string().contains("the wrong way round"));
    }

    #[test]
    fn the_intervals_come_back_as_durations() {
        let config = config();
        assert_eq!(config.poll_interval(), Duration::from_secs(900));
        assert_eq!(config.reenumerate_interval(), Duration::from_secs(21_600));
        assert_eq!(
            config.margin().expect("a margin").threshold(),
            Duration::from_secs(300)
        );
    }

    #[test]
    fn the_metadata_says_this_is_a_confidential_dpop_client() {
        let metadata = config().metadata();
        assert_eq!(metadata.client_id, config().client_id());
        assert_eq!(metadata.redirect_uris, vec![config().redirect_uri()]);
        assert_eq!(
            metadata.token_endpoint_auth_method.as_deref(),
            Some("private_key_jwt")
        );
        assert_eq!(
            metadata.token_endpoint_auth_signing_alg.as_deref(),
            Some("ES256")
        );
        assert!(metadata.dpop_bound_access_tokens);
        assert_eq!(
            metadata.jwks_uri.as_deref(),
            Some(config().jwks_uri().as_str())
        );
        assert!(metadata.jwks.is_none(), "the keys are served separately");
        assert_eq!(metadata.scope.as_deref(), Some(config().scope().as_str()));
        assert!(metadata.grant_types.contains(&"refresh_token".to_string()));
        assert_eq!(metadata.client_name.as_deref(), Some("rsky-reaper"));
    }

    #[test]
    fn the_metadata_serializes_to_what_an_authorization_server_reads() {
        let json = serde_json::to_value(config().metadata()).expect("should serialize");
        assert_eq!(json["client_id"], serde_json::json!(config().client_id()));
        assert_eq!(json["dpop_bound_access_tokens"], serde_json::json!(true));
        assert_eq!(json["application_type"], serde_json::json!("web"));
    }

    #[test]
    fn a_generated_key_is_usable_as_a_client_key() {
        let key = generate_client_key();
        assert!(key.is_private());
        assert_eq!(key.alg.as_deref(), Some("ES256"));
        assert_eq!(key.kid.as_deref(), Some(key.thumbprint().as_str()));

        let json = serde_json::to_string(&key).expect("should serialize");
        assert_eq!(parse_client_key(&json).expect("should parse"), key);
    }

    #[test]
    fn a_key_missing_its_algorithm_or_id_gets_them() {
        let mut key = generate_client_key();
        key.alg = None;
        key.kid = None;
        let parsed =
            parse_client_key(&serde_json::to_string(&key).expect("json")).expect("should parse");
        assert_eq!(parsed.alg.as_deref(), Some("ES256"));
        assert_eq!(parsed.kid, Some(parsed.thumbprint()));
    }

    #[test]
    fn a_public_key_is_refused_as_a_client_key() {
        let key = generate_client_key().to_public();
        let error = parse_client_key(&serde_json::to_string(&key).expect("json"))
            .expect_err("should refuse");
        assert!(error.to_string().contains("no private half"));
    }

    #[test]
    fn something_that_is_not_a_jwk_is_refused() {
        assert!(parse_client_key("not json")
            .expect_err("should refuse")
            .to_string()
            .contains("not a JWK"));
    }

    /// A curve the library supports but atproto client assertions do not:
    /// `secp256k1` signs repo commits, and ES256 is P-256.
    #[test]
    fn a_key_on_a_supported_but_wrong_curve_is_refused() {
        let mut key = generate_client_key();
        key.crv = EcCurve::K256.crv().to_string();
        let error = parse_client_key(&serde_json::to_string(&key).expect("json"))
            .expect_err("should refuse");
        assert!(error.to_string().contains("ES256"), "got {error}");
    }

    #[test]
    fn a_key_on_a_curve_nothing_supports_is_refused() {
        let mut key = generate_client_key();
        key.crv = "P-384".to_string();
        let error = parse_client_key(&serde_json::to_string(&key).expect("json"))
            .expect_err("should refuse");
        assert!(error.to_string().contains("unusable"), "got {error}");

        key.kty = "oct".to_string();
        let error = parse_client_key(&serde_json::to_string(&key).expect("json"))
            .expect_err("should refuse");
        assert!(error.to_string().contains("unusable"), "got {error}");
    }

    #[test]
    fn a_key_is_read_from_a_file_and_only_its_public_half_is_published() {
        let directory =
            std::env::temp_dir().join(format!("rsky-reaper-key-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("a directory");
        let path = directory.join("client.jwk");
        let key = generate_client_key();
        std::fs::write(&path, serde_json::to_string(&key).expect("json")).expect("write");

        let mut config = config();
        config.client_key_path = path.clone();
        assert_eq!(config.client_key().expect("should read"), key);

        let published = config.public_jwks().expect("should publish");
        assert_eq!(published.keys.len(), 1);
        assert!(
            !published.keys[0].is_private(),
            "the private half stays home"
        );
        assert_eq!(published.keys[0].kid, key.kid);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_missing_key_file_says_which_path_it_looked_at() {
        let mut config = config();
        config.client_key_path = PathBuf::from("/does/not/exist/client.jwk");
        let error = config.client_key().expect_err("should fail");
        assert!(error.to_string().contains("/does/not/exist/client.jwk"));
    }

    #[test]
    fn the_command_line_parses_with_only_what_has_no_default() {
        let config = Config::try_parse_from([
            "rsky-reaper",
            "--public-url",
            "https://reaper.example.com",
            "--client-key-path",
            "/etc/reaper/client.jwk",
        ])
        .expect("should parse");
        assert_eq!(config.bind, "127.0.0.1:8080");
        assert_eq!(config.grace_seconds, 300);
        assert!(config.space_types.is_empty());
        assert_eq!(config.plc_url, "https://plc.directory");
    }

    #[test]
    fn repeated_space_types_and_collections_accumulate() {
        let config = Config::try_parse_from([
            "rsky-reaper",
            "--public-url",
            "https://reaper.example.com",
            "--client-key-path",
            "/etc/reaper/client.jwk",
            "--space-type",
            "community.blacksky.status",
            "--space-type",
            "community.blacksky.graph",
            "--collection",
            "community.blacksky.status.text",
        ])
        .expect("should parse");
        assert_eq!(config.space_types.len(), 2);
        assert_eq!(config.collections.len(), 1);
        config.validate().expect("should be usable");
    }

    #[test]
    fn the_public_url_is_required() {
        assert!(Config::try_parse_from(["rsky-reaper"]).is_err());
    }
}
