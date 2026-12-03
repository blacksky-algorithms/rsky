//! A host-wide outbox for the space notices the 0016 beta requires to be
//! delivered reliably: a registration's expiry, and a space's deletion, each
//! retried with exponential backoff "for at least 72 hrs" (proposal
//! §Registering for notifications, §Space deletion). The notices are kept in
//! `account.sqlite`, so a restart does not lose them.
//!
//! STUB: nothing is stored or delivered yet.

use crate::db::sqlite::Db;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::Value;

/// What one delivery pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryPass {
    pub delivered: usize,
    pub retried: usize,
    pub dropped: usize,
}

#[derive(Clone)]
pub struct NoticeOutbox {
    #[allow(dead_code)]
    db: Db,
}

impl NoticeOutbox {
    pub fn new(db: Db) -> Self {
        NoticeOutbox { db }
    }

    /// Keep `body` for `endpoint`'s `notifySpaceUpdate` until delivered,
    /// refused, or 72 hours old.
    pub async fn enqueue(&self, _endpoint: &str, _body: Value, _now: DateTime<Utc>) -> Result<()> {
        Ok(())
    }

    /// How many notices are waiting.
    pub async fn pending(&self) -> Result<usize> {
        Ok(0)
    }

    /// Attempt every notice due at `now`.
    pub async fn deliver_due(&self, _now: DateTime<Utc>) -> Result<DeliveryPass> {
        Ok(DeliveryPass::default())
    }
}
