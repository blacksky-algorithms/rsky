//! A host-wide outbox for the space notices the 0016 beta requires to be
//! delivered reliably: a registration's expiry, and a space's deletion, each
//! retried with exponential backoff "for at least 72 hrs" (proposal
//! §Registering for notifications, §Space deletion). The notices are kept in
//! `account.sqlite`, so a restart does not lose them.
//!
//! A notice is attempted as soon as it is kept, and then by a pass every
//! [`PASS_INTERVAL`]. It leaves the outbox when the syncer takes it (2xx),
//! refuses it (a status not worth retrying), or 72 hours after it was kept.

use crate::actor_store::ActorStore;
use crate::apis::com::atproto::space::delivery::is_transient;
use crate::db::sqlite::Db;
use anyhow::Result;
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{params, OptionalExtension};
use serde_json::Value;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Created by the first notice rather than at startup, as
/// `rsky_revoked_space_credential` is, so a host serving a reference PDS's
/// data leaves its schema alone until a notice is kept.
const TABLE: &str = "rsky_space_notice_outbox";
const CREATE_TABLE: &str = "\
    CREATE TABLE IF NOT EXISTS rsky_space_notice_outbox (\
        id INTEGER PRIMARY KEY AUTOINCREMENT, \
        endpoint TEXT NOT NULL, \
        body TEXT NOT NULL, \
        attempts INTEGER NOT NULL DEFAULT 0, \
        next_attempt_at TEXT NOT NULL, \
        give_up_at TEXT NOT NULL, \
        created_at TEXT NOT NULL\
    );\
    CREATE INDEX IF NOT EXISTS rsky_space_notice_outbox_next_attempt_idx \
        ON rsky_space_notice_outbox (next_attempt_at);";

/// How long a notice is retried for.
pub const RETENTION: Duration = Duration::from_secs(72 * 3600);
/// The wait before the first retry; it doubles from there.
const FIRST_RETRY: Duration = Duration::from_secs(30);
/// The longest wait between attempts.
const MAX_RETRY: Duration = Duration::from_secs(3600);
/// How often the background pass runs.
pub const PASS_INTERVAL: Duration = Duration::from_secs(30);
/// The most notices one pass attempts.
const BATCH: i64 = 100;
const NOTIFY_SPACE_UPDATE: &str = "com.atproto.space.notifySpaceUpdate";
const REGISTRATION_EXPIRED: &str = "com.atproto.space.notifySpaceUpdate#registrationExpired";

fn iso(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// What one delivery pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryPass {
    pub delivered: usize,
    pub retried: usize,
    pub dropped: usize,
}

struct DueNotice {
    id: i64,
    endpoint: String,
    body: String,
    attempts: u32,
    give_up_at: String,
}

#[derive(Clone)]
pub struct NoticeOutbox {
    db: Db,
    /// Passes run one at a time, so a notice is never sent twice at once.
    pass: Arc<tokio::sync::Mutex<()>>,
    /// The actor stores, so an abandoned expiry notice can drop the
    /// registration it was for. Set once they exist, which is after this,
    /// because they hold the outbox; shared by every clone.
    stores: Arc<OnceLock<ActorStore>>,
}

impl NoticeOutbox {
    pub fn new(db: Db) -> Self {
        NoticeOutbox {
            db,
            pass: Arc::default(),
            stores: Arc::default(),
        }
    }

    /// Hand the outbox the actor stores. `stores` must not itself hold an
    /// outbox (see `ActorStore::without_notice_outbox`), or the two keep
    /// each other alive. Called once, before the delivery passes start; a
    /// second call is ignored.
    pub fn attach_stores(&self, stores: ActorStore) {
        let _ = self.stores.set(stores);
    }

    /// Keep `body` for `endpoint`'s `notifySpaceUpdate` until delivered,
    /// refused, or 72 hours old. Due at once.
    pub async fn enqueue(&self, endpoint: &str, body: Value, now: DateTime<Utc>) -> Result<()> {
        let (endpoint, body) = (endpoint.to_string(), body.to_string());
        let give_up_at = iso(now + chrono::Duration::from_std(RETENTION)?);
        let now = iso(now);
        self.db
            .tx(move |tx| {
                tx.execute_batch(CREATE_TABLE)?;
                tx.execute(
                    "INSERT INTO rsky_space_notice_outbox \
                     (endpoint, body, next_attempt_at, give_up_at, created_at) \
                     VALUES (?1, ?2, ?3, ?4, ?3)",
                    params![endpoint, body, now, give_up_at],
                )?;
                Ok(())
            })
            .await
    }

    /// Keep `body` and attempt it now, in a task of its own; the background
    /// pass takes over if the syncer cannot take it yet.
    pub async fn enqueue_and_send(&self, endpoint: &str, body: Value) -> Result<()> {
        self.enqueue(endpoint, body, Utc::now()).await?;
        let outbox = self.clone();
        tokio::spawn(async move {
            let _ = outbox
                .deliver_due(Utc::now())
                .await
                .inspect_err(warn_pass_failed);
        });
        Ok(())
    }

    /// How many notices are waiting.
    pub async fn pending(&self) -> Result<usize> {
        self.db
            .run(|conn| {
                if !has_table(conn)? {
                    return Ok(0);
                }
                let count: i64 =
                    conn.query_row("SELECT COUNT(*) FROM rsky_space_notice_outbox", [], |row| {
                        row.get(0)
                    })?;
                Ok(count as usize)
            })
            .await
    }

    /// Attempt every notice due at `now`: one taken or refused leaves the
    /// outbox, one that could not be delivered waits twice as long as last
    /// time (up to an hour), or leaves once it is past its 72 hours.
    pub async fn deliver_due(&self, now: DateTime<Utc>) -> Result<DeliveryPass> {
        let _pass = self.pass.lock().await;
        let mut pass = DeliveryPass::default();
        let due_at = iso(now);
        let due = self
            .db
            .run(move |conn| {
                if !has_table(conn)? {
                    return Ok(Vec::new());
                }
                let mut stmt = conn.prepare(
                    "SELECT id, endpoint, body, attempts, give_up_at \
                     FROM rsky_space_notice_outbox WHERE next_attempt_at <= ?1 \
                     ORDER BY next_attempt_at LIMIT ?2",
                )?;
                let rows = stmt
                    .query_map(params![due_at, BATCH], |row| {
                        Ok(DueNotice {
                            id: row.get(0)?,
                            endpoint: row.get(1)?,
                            body: row.get(2)?,
                            attempts: row.get(3)?,
                            give_up_at: row.get(4)?,
                        })
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        for notice in due {
            match send(&notice.endpoint, &notice.body).await {
                Ok(status) if (200..300).contains(&status) => {
                    self.remove(notice.id).await?;
                    pass.delivered += 1;
                }
                Ok(status) if !is_transient(status) => {
                    tracing::warn!(endpoint = %notice.endpoint, status, "space notice refused");
                    self.remove(notice.id).await?;
                    self.abandon(&notice).await;
                    pass.dropped += 1;
                }
                _ if iso(now) >= notice.give_up_at => {
                    tracing::warn!(endpoint = %notice.endpoint, "space notice undelivered after 72 hours");
                    self.remove(notice.id).await?;
                    self.abandon(&notice).await;
                    pass.dropped += 1;
                }
                _ => {
                    let attempts = notice.attempts + 1;
                    let wait = FIRST_RETRY
                        .saturating_mul(1 << attempts.min(16))
                        .min(MAX_RETRY);
                    let next = iso(now + chrono::Duration::from_std(wait)?);
                    let id = notice.id;
                    self.db
                        .run(move |conn| {
                            conn.execute(
                                "UPDATE rsky_space_notice_outbox \
                                 SET attempts = ?2, next_attempt_at = ?3 WHERE id = ?1",
                                params![id, attempts, next],
                            )?;
                            Ok(())
                        })
                        .await?;
                    pass.retried += 1;
                }
            }
        }
        Ok(pass)
    }

    /// Give up on a notice for good. A syncer that refuses its expiry
    /// notice, or that never takes it, is unregistered — unless it has
    /// renewed since, which `remove_lapsed_sync_registration` checks
    /// (0016 beta, §Registering for notifications; the reference does the
    /// same in `abandonSyncerNotice`). Every other notice leaves nothing
    /// behind: a deleted space's registrations went with it.
    ///
    /// A fault here is logged, not raised: the notice is already out of the
    /// outbox, and the registration is dropped again the next time one of
    /// its space's notices is abandoned.
    async fn abandon(&self, notice: &DueNotice) {
        let Some(recipient) = expired_registration(&notice.endpoint, &notice.body) else {
            return;
        };
        let Some(stores) = self.stores.get() else {
            tracing::warn!(space = %recipient.space, "no stores to drop a registration with");
            return;
        };
        let drop = async {
            let held = stores.transact_space(&recipient.authority).await?;
            held.space
                .remove_lapsed_sync_registration(
                    &recipient.space,
                    &recipient.endpoint,
                    &recipient.token,
                    &iso(Utc::now()),
                )
                .await
        };
        if let Err(error) = drop.await {
            tracing::warn!(%error, space = %recipient.space, "lapsed registration not dropped");
        }
    }

    async fn remove(&self, id: i64) -> Result<()> {
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM rsky_space_notice_outbox WHERE id = ?1",
                    params![id],
                )?;
                Ok(())
            })
            .await
    }
}

fn has_table(conn: &rusqlite::Connection) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [TABLE],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// The registration an expiry notice was for, named the way the store holds
/// it. `None` for any other notice.
struct ExpiredRegistration {
    /// The DID whose store holds the registration: the space's authority.
    authority: String,
    /// The space, in the `at://` form the registration is keyed by, whichever
    /// form the notice carried.
    space: String,
    endpoint: String,
    token: String,
}

fn expired_registration(endpoint: &str, body: &str) -> Option<ExpiredRegistration> {
    let body: Value = serde_json::from_str(body).ok()?;
    if body["update"]["$type"].as_str()? != REGISTRATION_EXPIRED {
        return None;
    }
    let space = rsky_space::space_id::SpaceId::parse(body["space"].as_str()?).ok()?;
    // A space ref may name its authority by handle; only a DID has a store.
    if !space.authority.starts_with("did:") {
        return None;
    }
    Some(ExpiredRegistration {
        authority: space.authority.clone(),
        space: space.uri(),
        endpoint: endpoint.to_string(),
        token: body["token"].as_str()?.to_string(),
    })
}

/// Run a delivery pass every `interval`, for the life of the process.
pub fn spawn_passes(outbox: NoticeOutbox, interval: Duration) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let _ = outbox
                .deliver_due(Utc::now())
                .await
                .inspect_err(warn_pass_failed);
        }
    });
}

/// A pass that failed (a store fault) is logged; the next one tries again.
pub fn warn_pass_failed(error: &anyhow::Error) {
    tracing::warn!(%error, "space notice pass failed");
}

/// The status `endpoint` answered `body` with. An endpoint the outbound
/// transport refuses to call answers as a permanent refusal would (403); a
/// network failure is an error, retried.
async fn send(endpoint: &str, body: &str) -> Result<u16> {
    let client = crate::outbound::client();
    let url = format!(
        "{}/xrpc/{NOTIFY_SPACE_UPDATE}",
        endpoint.trim_end_matches('/')
    );
    let Ok(url) = client.checked(&url) else {
        return Ok(403);
    };
    let response = client
        .transport()
        .post(url)
        .timeout(Duration::from_secs(10))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await?;
    Ok(response.status().as_u16())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Before any notice there is no table: nothing is pending, a pass does
    /// nothing, and a store fault in a pass is logged.
    #[tokio::test]
    async fn an_empty_outbox_has_no_table_and_nothing_due() {
        let dir = tempfile::tempdir().unwrap();
        let outbox = NoticeOutbox::new(Db::open(dir.path().join("account.sqlite")).unwrap());
        assert_eq!(outbox.pending().await.unwrap(), 0);
        assert_eq!(
            outbox.deliver_due(Utc::now()).await.unwrap(),
            DeliveryPass::default()
        );
        warn_pass_failed(&anyhow::anyhow!("database is locked"));
    }

    /// The background passes deliver what is due without anyone asking.
    #[tokio::test]
    async fn background_passes_take_what_is_due() {
        let dir = tempfile::tempdir().unwrap();
        let outbox = NoticeOutbox::new(Db::open(dir.path().join("account.sqlite")).unwrap());
        outbox
            .enqueue("http://127.0.0.1:9", serde_json::json!({}), Utc::now())
            .await
            .unwrap();
        spawn_passes(outbox.clone(), Duration::from_millis(10));
        for _ in 0..100 {
            if outbox.pending().await.unwrap() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the background passes left the notice pending");
    }

    fn expiry_notice(space: &str) -> String {
        serde_json::json!({
            "space": space,
            "token": "lapsed",
            "update": {
                "$type": REGISTRATION_EXPIRED,
                "spaceRev": "3kqcb45gzpk2c",
            },
        })
        .to_string()
    }

    /// Only an expiry notice names a registration to drop, and only when its
    /// space names an authority with a store here. A deletion notice leaves
    /// nothing behind: a deleted space's registrations went with it.
    #[test]
    fn only_an_expiry_notice_names_a_registration_to_drop() {
        let beta = "at:space/did:plc:authority/com.example.forum/main";
        let found = expired_registration("https://syncer.test", &expiry_notice(beta))
            .expect("an expiry notice names one");
        assert_eq!(found.authority, "did:plc:authority");
        // Keyed the way the store holds it, whichever form the notice carried.
        assert_eq!(
            found.space,
            "at://did:plc:authority/space/com.example.forum/main"
        );
        assert_eq!(found.endpoint, "https://syncer.test");
        assert_eq!(found.token, "lapsed");

        let deletion = serde_json::json!({
            "space": beta,
            "token": "lapsed",
            "update": {"$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted"},
        })
        .to_string();
        assert!(expired_registration("https://syncer.test", &deletion).is_none());

        // An authority may be named by handle, and only a DID has a store
        // here. The beta form refuses a handle outright; the alpha form takes
        // it, which is the case the guard is for.
        let by_handle = expiry_notice("at://alice.test/space/com.example.forum/main");
        assert!(expired_registration("https://syncer.test", &by_handle).is_none());

        // And a body that is not a notice at all.
        let bodies = ["{}", "not json", r#"{"space":"nonsense","update":{}}"#];
        let named: Vec<bool> = bodies
            .iter()
            .map(|body| expired_registration("https://syncer.test", body).is_some())
            .collect();
        assert_eq!(named, [false, false, false], "{bodies:?}");
    }

    /// A pass runs before the stores are attached — `lib.rs` attaches them
    /// first, but nothing in the type makes that so — and an abandoned expiry
    /// notice then has nowhere to drop its registration. The pass must still
    /// finish: the notice has left the outbox either way.
    #[tokio::test]
    async fn an_abandoned_notice_survives_having_no_stores_to_drop_it_with() {
        let dir = tempfile::tempdir().unwrap();
        let outbox = NoticeOutbox::new(Db::open(dir.path().join("account.sqlite")).unwrap());
        let body: Value = serde_json::from_str(&expiry_notice(
            "at:space/did:plc:authority/com.example.forum/main",
        ))
        .unwrap();
        outbox
            .enqueue("http://127.0.0.1:9", body, Utc::now())
            .await
            .unwrap();

        let pass = outbox.deliver_due(Utc::now()).await.unwrap();
        assert_eq!(pass.dropped, 1, "{pass:?}");
        assert_eq!(outbox.pending().await.unwrap(), 0);
    }

    /// Nor does a store fault fail the pass. The notice is already out of the
    /// outbox, and the row is dropped the next time one of its space's
    /// notices is abandoned.
    #[tokio::test]
    async fn an_abandoned_notice_survives_a_store_that_will_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let outbox = NoticeOutbox::new(Db::open(dir.path().join("account.sqlite")).unwrap());
        let lifecycle =
            crate::lifecycle::LifecycleStore::open(dir.path().join("rsky/lifecycle.sqlite"))
                .await
                .unwrap();
        // Read-only stores refuse to open for writing, which is the shape of
        // every store fault here: the drop cannot happen and is logged.
        outbox.attach_stores(
            ActorStore::new(
                &crate::config::ActorStoreConfig {
                    directory: dir.path().join("actors").to_str().unwrap().to_string(),
                    cache_size: 10,
                },
                crate::background::BackgroundQueue::default(),
                lifecycle,
            )
            .with_read_only(true),
        );

        let body: Value = serde_json::from_str(&expiry_notice(
            "at:space/did:plc:authority/com.example.forum/main",
        ))
        .unwrap();
        outbox
            .enqueue("http://127.0.0.1:9", body, Utc::now())
            .await
            .unwrap();

        let pass = outbox.deliver_due(Utc::now()).await.unwrap();
        assert_eq!(pass.dropped, 1, "{pass:?}");
        assert_eq!(outbox.pending().await.unwrap(), 0);
    }

    /// An endpoint the outbound transport refuses (dev mode is off here, so
    /// a loopback address is refused) is dropped as a refusal.
    #[tokio::test]
    async fn an_endpoint_the_transport_refuses_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let outbox = NoticeOutbox::new(Db::open(dir.path().join("account.sqlite")).unwrap());
        outbox
            .enqueue("http://127.0.0.1:9", serde_json::json!({}), Utc::now())
            .await
            .unwrap();
        let pass = outbox.deliver_due(Utc::now()).await.unwrap();
        assert_eq!(pass.dropped, 1, "{pass:?}");
        assert_eq!(outbox.pending().await.unwrap(), 0);
    }
}
