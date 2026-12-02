//! Group-scoped tokens, OAuth sessions, console sessions, app passwords, and
//! DPoP replay state.

use super::{Migration, SqliteDb};
use crate::error::{GroupHostError, Result};
use async_trait::async_trait;
use rsky_oauth::{
    AccountInfo, DeviceAccount, DeviceData, OAuthError, OAuthStore, ReplayStore, RequestData,
    TokenData, TokenInfo,
};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        name: "auth/0001_tokens",
        sql: "CREATE TABLE auth_token (
                id TEXT PRIMARY KEY,
                group_did TEXT NOT NULL,
                actor_did TEXT NOT NULL,
                client_id TEXT,
                space_id TEXT,
                scopes TEXT NOT NULL,
                dpop_jkt TEXT,
                source TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                last_used_at TEXT,
                data TEXT,
                refresh_token TEXT UNIQUE,
                code TEXT
            );
            CREATE INDEX auth_token_group_idx ON auth_token (group_did, actor_did);
            CREATE INDEX auth_token_code_idx ON auth_token (code);
            CREATE TABLE auth_used_refresh_token (
                refresh_token TEXT PRIMARY KEY,
                token_id TEXT NOT NULL
                    REFERENCES auth_token (id) ON DELETE CASCADE ON UPDATE CASCADE
            );
            CREATE INDEX auth_used_refresh_token_idx ON auth_used_refresh_token (token_id);",
    },
    Migration {
        name: "auth/0002_requests",
        sql: "CREATE TABLE auth_oauth_request (
                id TEXT PRIMARY KEY,
                code TEXT UNIQUE,
                data TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE auth_authorization_request (
                request_uri TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                group_did TEXT,
                actor_did TEXT,
                parameters TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE auth_dpop_jti (
                jti TEXT PRIMARY KEY,
                expires_at TEXT NOT NULL
            );",
    },
    Migration {
        name: "auth/0003_devices_and_clients",
        sql: "CREATE TABLE auth_device (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                user_agent TEXT,
                ip_address TEXT NOT NULL,
                last_seen_at INTEGER NOT NULL
            );
            CREATE TABLE auth_device_account (
                device_id TEXT NOT NULL REFERENCES auth_device (id) ON DELETE CASCADE,
                did TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (device_id, did)
            );
            CREATE INDEX auth_device_account_did_idx ON auth_device_account (did);
            CREATE TABLE auth_authorized_client (
                did TEXT NOT NULL,
                client_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (did, client_id)
            );",
    },
    Migration {
        name: "auth/0004_console_and_app_passwords",
        sql: "CREATE TABLE auth_console_session (
                id_hash TEXT PRIMARY KEY,
                did TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX auth_console_session_did_idx ON auth_console_session (did);
            CREATE TABLE auth_pending_login (
                state TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE TABLE auth_app_password (
                group_did TEXT NOT NULL,
                name TEXT NOT NULL,
                member_did TEXT NOT NULL,
                password_hash TEXT NOT NULL UNIQUE,
                privileged INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                PRIMARY KEY (group_did, name)
            );",
    },
];

/// A token letting `actor_did` act as `group_did` within `scopes`, optionally
/// narrowed to one space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupToken {
    pub id: String,
    pub group_did: String,
    pub actor_did: String,
    pub client_id: Option<String>,
    pub space_id: Option<String>,
    pub scopes: Vec<String>,
    pub dpop_jkt: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

/// A live token as its group's configurers see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTokenView {
    pub token: GroupToken,
    /// How it was issued: `oauth`, `getGroupAuth`, `appPassword`, or `direct`.
    pub source: String,
    pub last_used_at: Option<String>,
}

/// What a stored OAuth token records beyond its [`TokenData`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMeta {
    pub source: String,
    pub space_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    pub request_uri: String,
    pub client_id: String,
    pub group_did: Option<String>,
    pub actor_did: Option<String>,
    pub parameters: serde_json::Value,
    pub expires_at: String,
}

/// An app's standing consent to act for a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedClient {
    pub did: String,
    pub client_id: String,
    pub scope: String,
    pub created_at: String,
    pub updated_at: String,
}

/// A member signed in to the console; keyed by the hash of its cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleSession {
    pub id_hash: String,
    pub did: String,
    pub created_at: String,
    pub expires_at: String,
}

/// A password a member made to sign apps in as the group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPassword {
    pub group_did: String,
    pub name: String,
    pub member_did: String,
    pub password_hash: String,
    pub privileged: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// A session moving to new identifiers; timestamps are unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRotation {
    pub token_id: String,
    pub new_token_id: String,
    pub new_refresh_token: String,
    pub updated_at: u64,
    pub expires_at: u64,
    pub scope: Option<String>,
}

/// A device row with the accounts linked to it, as unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceLink {
    pub created_at: u64,
    pub updated_at: u64,
}

#[async_trait]
pub trait AuthStore: Send + Sync {
    async fn put_token(&self, token: GroupToken) -> Result<()>;
    async fn get_token(&self, id: &str) -> Result<Option<GroupToken>>;
    async fn list_tokens(
        &self,
        group_did: &str,
        actor_did: Option<&str>,
    ) -> Result<Vec<GroupToken>>;
    async fn revoke_token(&self, id: &str) -> Result<bool>;
    /// Revokes every live token `actor_did` holds for `group_did` and ends
    /// their console sessions; returns the token ids revoked.
    async fn revoke_actor_tokens(&self, group_did: &str, actor_did: &str) -> Result<Vec<String>>;
    /// Every unrevoked token of `group_did`, newest first.
    async fn list_token_views(&self, group_did: &str) -> Result<Vec<GroupTokenView>>;
    async fn touch_token(&self, id: &str, at: &str) -> Result<()>;
    /// Removes every token `did` holds for `client_id`; returns how many.
    async fn delete_client_tokens(&self, did: &str, client_id: &str) -> Result<u64>;

    async fn put_authorization_request(&self, request: AuthorizationRequest) -> Result<()>;
    /// Removes and returns the request, so each `request_uri` is redeemed once.
    async fn take_authorization_request(
        &self,
        request_uri: &str,
    ) -> Result<Option<AuthorizationRequest>>;

    /// Records a DPoP proof `jti`; returns false if it was already seen.
    async fn consume_jti(&self, jti: &str, expires_at: &str) -> Result<bool>;
    async fn prune_expired(&self, now: &str) -> Result<u64>;

    async fn create_oauth_request(&self, id: &str, data: &RequestData) -> Result<()>;
    async fn read_oauth_request(&self, id: &str) -> Result<Option<RequestData>>;
    async fn update_oauth_request(&self, id: &str, data: &RequestData) -> Result<()>;
    async fn delete_oauth_request(&self, id: &str) -> Result<()>;
    async fn consume_oauth_request_code(&self, code: &str)
        -> Result<Option<(String, RequestData)>>;

    async fn create_oauth_token(
        &self,
        token_id: &str,
        data: &TokenData,
        refresh_token: Option<&str>,
        meta: &TokenMeta,
    ) -> Result<()>;
    async fn read_oauth_token(&self, token_id: &str) -> Result<Option<TokenInfo>>;
    /// Also finds tokens by refresh tokens they have rotated past.
    async fn find_oauth_token_by_refresh(&self, refresh_token: &str) -> Result<Option<TokenInfo>>;
    async fn find_oauth_token_by_code(&self, code: &str) -> Result<Option<TokenInfo>>;
    async fn rotate_oauth_token(
        &self,
        token_id: &str,
        new_token_id: &str,
        new_refresh_token: &str,
        updated_at: u64,
        expires_at: u64,
        scope: Option<&str>,
    ) -> Result<()>;
    /// Rotates an app-password session presented with `current_refresh`, only
    /// while it is still the session's refresh token and the group's app
    /// password `name` still exists; false otherwise.
    async fn rotate_app_password_session(
        &self,
        rotation: SessionRotation,
        current_refresh: &str,
        group_did: &str,
        name: &str,
    ) -> Result<bool>;
    async fn delete_oauth_token(&self, token_id: &str) -> Result<()>;
    async fn list_oauth_tokens(&self, did: &str) -> Result<Vec<TokenInfo>>;
    async fn delete_oauth_tokens(&self, did: &str) -> Result<()>;

    async fn put_device(&self, device_id: &str, data: &DeviceData) -> Result<()>;
    async fn get_device(&self, device_id: &str) -> Result<Option<DeviceData>>;
    /// Compare-and-set of the device's session id; false when it did not
    /// carry `expected`.
    async fn swap_device_session(
        &self,
        device_id: &str,
        expected: &str,
        new_session_id: &str,
    ) -> Result<bool>;
    async fn link_device_account(&self, device_id: &str, did: &str, now: u64) -> Result<()>;
    async fn get_device_link(&self, device_id: &str, did: &str) -> Result<Option<DeviceLink>>;
    /// `(did, link)` pairs on `device_id`, most recently authenticated first.
    async fn list_device_links(&self, device_id: &str) -> Result<Vec<(String, DeviceLink)>>;
    /// `(device_id, link)` pairs of `did`, most recently authenticated first.
    async fn list_account_links(&self, did: &str) -> Result<Vec<(String, DeviceLink)>>;
    async fn unlink_device_account(&self, device_id: &str, did: &str) -> Result<()>;

    async fn set_authorized_client(&self, did: &str, client_id: &str, scope: &str) -> Result<()>;
    async fn get_authorized_client(
        &self,
        did: &str,
        client_id: &str,
    ) -> Result<Option<AuthorizedClient>>;
    async fn list_authorized_clients(&self, did: &str) -> Result<Vec<AuthorizedClient>>;
    async fn delete_authorized_client(&self, did: &str, client_id: &str) -> Result<bool>;
    async fn delete_authorized_clients(&self, did: &str) -> Result<()>;

    async fn put_console_session(&self, session: ConsoleSession) -> Result<()>;
    /// The session, while it lasts at `now`.
    async fn get_console_session(&self, id_hash: &str, now: &str)
        -> Result<Option<ConsoleSession>>;
    async fn delete_console_session(&self, id_hash: &str) -> Result<()>;
    async fn delete_console_sessions(&self, did: &str) -> Result<u64>;

    async fn put_pending_login(
        &self,
        state: &str,
        data: &serde_json::Value,
        expires_at: &str,
    ) -> Result<()>;
    /// Removes and returns the pending sign-in, while it lasts at `now`.
    async fn take_pending_login(&self, state: &str, now: &str)
        -> Result<Option<serde_json::Value>>;

    /// False when the group already has a password by that name.
    async fn create_app_password(&self, password: AppPassword) -> Result<bool>;
    async fn list_app_passwords(&self, group_did: &str) -> Result<Vec<AppPassword>>;
    async fn find_app_password(
        &self,
        group_did: &str,
        password_hash: &str,
    ) -> Result<Option<AppPassword>>;
    async fn touch_app_password(&self, group_did: &str, name: &str, at: &str) -> Result<()>;
    async fn delete_app_password(&self, group_did: &str, name: &str) -> Result<bool>;
}

pub struct SqliteAuthStore {
    db: SqliteDb,
}

impl SqliteAuthStore {
    pub fn new(db: SqliteDb) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &SqliteDb {
        &self.db
    }

    async fn run<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        self.db.with_conn(f).await
    }
}

/// Unix seconds as the store's RFC 3339 millisecond timestamps.
pub fn iso_from_secs(secs: u64) -> String {
    let millis = i64::try_from(secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    rsky_common::time::from_millis_to_str(millis)
}

fn to_json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|e| GroupHostError::Storage(format!("encoding: {e}")))
}

fn from_json<T: serde::de::DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| GroupHostError::Storage(format!("decoding: {e}")))
}

fn secs(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

fn db_secs(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

const TOKEN_COLUMNS: &str = "id, group_did, actor_did, client_id, space_id, scopes, dpop_jkt, \
     issued_at, expires_at, revoked_at, source, last_used_at";

fn group_token(row: &Row<'_>) -> rusqlite::Result<(GroupToken, String, Option<String>, String)> {
    Ok((
        GroupToken {
            id: row.get(0)?,
            group_did: row.get(1)?,
            actor_did: row.get(2)?,
            client_id: row.get(3)?,
            space_id: row.get(4)?,
            scopes: Vec::new(),
            dpop_jkt: row.get(6)?,
            issued_at: row.get(7)?,
            expires_at: row.get(8)?,
            revoked_at: row.get(9)?,
        },
        row.get(10)?,
        row.get(11)?,
        row.get(5)?,
    ))
}

fn token_view(
    (mut token, source, last_used_at, scopes): (GroupToken, String, Option<String>, String),
) -> Result<GroupTokenView> {
    token.scopes = from_json(&scopes)?;
    Ok(GroupTokenView {
        token,
        source,
        last_used_at,
    })
}

fn query_views(
    conn: &Connection,
    filter: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<GroupTokenView>> {
    let sql = format!(
        "SELECT {TOKEN_COLUMNS} FROM auth_token WHERE {filter} ORDER BY issued_at DESC, rowid DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(args, group_token)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rows.into_iter().map(token_view).collect()
}

fn token_info(row: &Row<'_>) -> rusqlite::Result<(String, String, Option<String>)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
}

fn decode_info((token_id, data, refresh): (String, String, Option<String>)) -> Result<TokenInfo> {
    Ok(TokenInfo {
        token_id,
        data: from_json(&data)?,
        current_refresh_token: refresh,
    })
}

fn find_info(conn: &Connection, filter: &str, arg: &str) -> Result<Option<TokenInfo>> {
    let sql = format!(
        "SELECT id, data, refresh_token FROM auth_token
         WHERE data IS NOT NULL AND revoked_at IS NULL AND {filter}"
    );
    conn.query_row(&sql, [arg], token_info)
        .optional()?
        .map(decode_info)
        .transpose()
}

/// Moves a session to new identifiers, recording the refresh token it
/// leaves behind. With `expected_refresh`, only from that refresh token.
fn rotate_in(
    tx: &rusqlite::Transaction<'_>,
    rotation: &SessionRotation,
    expected_refresh: Option<&str>,
) -> Result<bool> {
    let Some(info) = find_info(tx, "id = ?1", &rotation.token_id)? else {
        return Ok(false);
    };
    if expected_refresh
        .is_some_and(|expected| info.current_refresh_token.as_deref() != Some(expected))
    {
        return Ok(false);
    }
    let mut data = info.data;
    data.updated_at = rotation.updated_at;
    data.expires_at = rotation.expires_at;
    if let Some(scope) = &rotation.scope {
        data.scope = Some(scope.clone());
    }
    let scopes: Vec<&str> = data.granted_scope().split_ascii_whitespace().collect();
    if let Some(old) = &info.current_refresh_token {
        tx.execute(
            "INSERT OR IGNORE INTO auth_used_refresh_token (refresh_token, token_id)
             VALUES (?1, ?2)",
            params![old, rotation.token_id],
        )?;
    }
    tx.execute(
        "UPDATE auth_token SET id = ?2, refresh_token = ?3, expires_at = ?4, data = ?5,
             scopes = ?6
         WHERE id = ?1",
        params![
            rotation.token_id,
            rotation.new_token_id,
            rotation.new_refresh_token,
            iso_from_secs(rotation.expires_at),
            to_json(&data)?,
            to_json(&scopes)?
        ],
    )?;
    Ok(true)
}

fn link(row: &Row<'_>) -> rusqlite::Result<(String, DeviceLink)> {
    Ok((
        row.get(0)?,
        DeviceLink {
            created_at: secs(row.get(1)?),
            updated_at: secs(row.get(2)?),
        },
    ))
}

fn authorized_client(row: &Row<'_>) -> rusqlite::Result<AuthorizedClient> {
    Ok(AuthorizedClient {
        did: row.get(0)?,
        client_id: row.get(1)?,
        scope: row.get(2)?,
        created_at: row.get(3)?,
        updated_at: row.get(4)?,
    })
}

fn app_password(row: &Row<'_>) -> rusqlite::Result<AppPassword> {
    Ok(AppPassword {
        group_did: row.get(0)?,
        name: row.get(1)?,
        member_did: row.get(2)?,
        password_hash: row.get(3)?,
        privileged: row.get(4)?,
        created_at: row.get(5)?,
        last_used_at: row.get(6)?,
    })
}

const APP_PASSWORD_COLUMNS: &str =
    "group_did, name, member_did, password_hash, privileged, created_at, last_used_at";

#[async_trait]
impl AuthStore for SqliteAuthStore {
    async fn put_token(&self, token: GroupToken) -> Result<()> {
        let scopes = to_json(&token.scopes)?;
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_token (id, group_did, actor_did, client_id, space_id, scopes,
                     dpop_jkt, source, issued_at, expires_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'direct', ?8, ?9, ?10)",
                params![
                    token.id,
                    token.group_did,
                    token.actor_did,
                    token.client_id,
                    token.space_id,
                    scopes,
                    token.dpop_jkt,
                    token.issued_at,
                    token.expires_at,
                    token.revoked_at
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_token(&self, id: &str) -> Result<Option<GroupToken>> {
        let id = id.to_string();
        self.run(move |c| {
            let views = query_views(c, "id = ?1", &[&id])?;
            Ok(views.into_iter().next().map(|view| view.token))
        })
        .await
    }

    async fn list_tokens(
        &self,
        group_did: &str,
        actor_did: Option<&str>,
    ) -> Result<Vec<GroupToken>> {
        let group = group_did.to_string();
        let actor = actor_did.map(String::from);
        self.run(move |c| {
            let views = match &actor {
                Some(actor) => query_views(
                    c,
                    "group_did = ?1 AND actor_did = ?2 AND revoked_at IS NULL",
                    &[&group, actor],
                )?,
                None => query_views(c, "group_did = ?1 AND revoked_at IS NULL", &[&group])?,
            };
            Ok(views.into_iter().map(|view| view.token).collect())
        })
        .await
    }

    async fn revoke_token(&self, id: &str) -> Result<bool> {
        let id = id.to_string();
        self.run(move |c| {
            let n = c.execute(
                "UPDATE auth_token SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
                params![id, rsky_common::now()],
            )?;
            Ok(n > 0)
        })
        .await
    }

    async fn revoke_actor_tokens(&self, group_did: &str, actor_did: &str) -> Result<Vec<String>> {
        let (group, actor) = (group_did.to_string(), actor_did.to_string());
        self.run(move |c| {
            let tx = c.transaction()?;
            let ids = tx
                .prepare(
                    "SELECT id FROM auth_token
                     WHERE group_did = ?1 AND actor_did = ?2 AND revoked_at IS NULL
                     ORDER BY rowid",
                )?
                .query_map([&group, &actor], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            tx.execute(
                "UPDATE auth_token SET revoked_at = ?3
                 WHERE group_did = ?1 AND actor_did = ?2 AND revoked_at IS NULL",
                params![group, actor, rsky_common::now()],
            )?;
            tx.execute("DELETE FROM auth_console_session WHERE did = ?1", [&actor])?;
            tx.commit()?;
            Ok(ids)
        })
        .await
    }

    async fn list_token_views(&self, group_did: &str) -> Result<Vec<GroupTokenView>> {
        let group = group_did.to_string();
        self.run(move |c| query_views(c, "group_did = ?1 AND revoked_at IS NULL", &[&group]))
            .await
    }

    async fn touch_token(&self, id: &str, at: &str) -> Result<()> {
        let (id, at) = (id.to_string(), at.to_string());
        self.run(move |c| {
            c.execute(
                "UPDATE auth_token SET last_used_at = ?2 WHERE id = ?1",
                params![id, at],
            )?;
            Ok(())
        })
        .await
    }

    async fn delete_client_tokens(&self, did: &str, client_id: &str) -> Result<u64> {
        let (did, client) = (did.to_string(), client_id.to_string());
        self.run(move |c| {
            let n = c.execute(
                "DELETE FROM auth_token WHERE group_did = ?1 AND client_id = ?2",
                params![did, client],
            )?;
            Ok(n as u64)
        })
        .await
    }

    async fn put_authorization_request(&self, request: AuthorizationRequest) -> Result<()> {
        let parameters = to_json(&request.parameters)?;
        self.run(move |c| {
            c.execute(
                "INSERT OR REPLACE INTO auth_authorization_request
                     (request_uri, client_id, group_did, actor_did, parameters, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    request.request_uri,
                    request.client_id,
                    request.group_did,
                    request.actor_did,
                    parameters,
                    request.expires_at
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn take_authorization_request(
        &self,
        request_uri: &str,
    ) -> Result<Option<AuthorizationRequest>> {
        let uri = request_uri.to_string();
        self.run(move |c| {
            let tx = c.transaction()?;
            let found = tx
                .query_row(
                    "SELECT request_uri, client_id, group_did, actor_did, parameters, expires_at
                     FROM auth_authorization_request WHERE request_uri = ?1",
                    [&uri],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                        ))
                    },
                )
                .optional()?;
            tx.execute(
                "DELETE FROM auth_authorization_request WHERE request_uri = ?1",
                [&uri],
            )?;
            tx.commit()?;
            found
                .map(
                    |(request_uri, client_id, group_did, actor_did, parameters, expires_at)| {
                        Ok(AuthorizationRequest {
                            request_uri,
                            client_id,
                            group_did,
                            actor_did,
                            parameters: from_json(&parameters)?,
                            expires_at,
                        })
                    },
                )
                .transpose()
        })
        .await
    }

    async fn consume_jti(&self, jti: &str, expires_at: &str) -> Result<bool> {
        let (jti, expires_at) = (jti.to_string(), expires_at.to_string());
        self.run(move |c| {
            c.execute(
                "DELETE FROM auth_dpop_jti WHERE jti = ?1 AND expires_at <= ?2",
                params![jti, rsky_common::now()],
            )?;
            let n = c.execute(
                "INSERT OR IGNORE INTO auth_dpop_jti (jti, expires_at) VALUES (?1, ?2)",
                params![jti, expires_at],
            )?;
            Ok(n == 1)
        })
        .await
    }

    async fn prune_expired(&self, now: &str) -> Result<u64> {
        let now = now.to_string();
        let now_secs = rsky_common::time::from_str_to_millis(&now)
            .map_err(|e| GroupHostError::BadRequest(format!("invalid timestamp {now}: {e}")))?
            / 1000;
        self.run(move |c| {
            let tx = c.transaction()?;
            let mut n = 0;
            for table in [
                "auth_dpop_jti",
                "auth_authorization_request",
                "auth_pending_login",
                "auth_console_session",
            ] {
                n += tx.execute(
                    &format!("DELETE FROM {table} WHERE expires_at <= ?1"),
                    [&now],
                )?;
            }
            n += tx.execute(
                "DELETE FROM auth_oauth_request WHERE expires_at <= ?1",
                [now_secs],
            )?;
            n += tx.execute(
                "DELETE FROM auth_token WHERE data IS NULL AND expires_at <= ?1",
                [&now],
            )?;
            tx.commit()?;
            Ok(n as u64)
        })
        .await
    }

    async fn create_oauth_request(&self, id: &str, data: &RequestData) -> Result<()> {
        let (id, code, json, expires) = (
            id.to_string(),
            data.code.clone(),
            to_json(data)?,
            db_secs(data.expires_at),
        );
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_oauth_request (id, code, data, expires_at) VALUES (?1, ?2, ?3, ?4)",
                params![id, code, json, expires],
            )?;
            Ok(())
        })
        .await
    }

    async fn read_oauth_request(&self, id: &str) -> Result<Option<RequestData>> {
        let id = id.to_string();
        self.run(move |c| {
            c.query_row(
                "SELECT data FROM auth_oauth_request WHERE id = ?1",
                [&id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|data| from_json(&data))
            .transpose()
        })
        .await
    }

    async fn update_oauth_request(&self, id: &str, data: &RequestData) -> Result<()> {
        let (id, code, json, expires) = (
            id.to_string(),
            data.code.clone(),
            to_json(data)?,
            db_secs(data.expires_at),
        );
        self.run(move |c| {
            c.execute(
                "UPDATE auth_oauth_request SET code = ?2, data = ?3, expires_at = ?4 WHERE id = ?1",
                params![id, code, json, expires],
            )?;
            Ok(())
        })
        .await
    }

    async fn delete_oauth_request(&self, id: &str) -> Result<()> {
        let id = id.to_string();
        self.run(move |c| {
            c.execute("DELETE FROM auth_oauth_request WHERE id = ?1", [&id])?;
            Ok(())
        })
        .await
    }

    async fn consume_oauth_request_code(
        &self,
        code: &str,
    ) -> Result<Option<(String, RequestData)>> {
        let code = code.to_string();
        self.run(move |c| {
            let tx = c.transaction()?;
            let found = tx
                .query_row(
                    "SELECT id, data FROM auth_oauth_request WHERE code = ?1",
                    [&code],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?;
            tx.execute("DELETE FROM auth_oauth_request WHERE code = ?1", [&code])?;
            tx.commit()?;
            found
                .map(|(id, data)| Ok((id, from_json(&data)?)))
                .transpose()
        })
        .await
    }

    async fn create_oauth_token(
        &self,
        token_id: &str,
        data: &TokenData,
        refresh_token: Option<&str>,
        meta: &TokenMeta,
    ) -> Result<()> {
        let scopes: Vec<&str> = data.granted_scope().split_ascii_whitespace().collect();
        let row = (
            token_id.to_string(),
            data.did.clone(),
            data.actor_did.clone().unwrap_or_else(|| data.did.clone()),
            data.client_id.clone(),
            meta.space_id.clone(),
            to_json(&scopes)?,
            data.parameters.dpop_jkt.clone(),
            meta.source.clone(),
            iso_from_secs(data.created_at),
            iso_from_secs(data.expires_at),
            to_json(data)?,
            refresh_token.map(String::from),
            data.code.clone(),
        );
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_token (id, group_did, actor_did, client_id, space_id, scopes,
                     dpop_jkt, source, issued_at, expires_at, data, refresh_token, code)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    row.0, row.1, row.2, row.3, row.4, row.5, row.6, row.7, row.8, row.9, row.10,
                    row.11, row.12
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn read_oauth_token(&self, token_id: &str) -> Result<Option<TokenInfo>> {
        let id = token_id.to_string();
        self.run(move |c| find_info(c, "id = ?1", &id)).await
    }

    async fn find_oauth_token_by_refresh(&self, refresh_token: &str) -> Result<Option<TokenInfo>> {
        let refresh = refresh_token.to_string();
        self.run(move |c| {
            if let Some(found) = find_info(c, "refresh_token = ?1", &refresh)? {
                return Ok(Some(found));
            }
            find_info(
                c,
                "id = (SELECT token_id FROM auth_used_refresh_token WHERE refresh_token = ?1)",
                &refresh,
            )
        })
        .await
    }

    async fn find_oauth_token_by_code(&self, code: &str) -> Result<Option<TokenInfo>> {
        let code = code.to_string();
        self.run(move |c| find_info(c, "code = ?1", &code)).await
    }

    async fn rotate_oauth_token(
        &self,
        token_id: &str,
        new_token_id: &str,
        new_refresh_token: &str,
        updated_at: u64,
        expires_at: u64,
        scope: Option<&str>,
    ) -> Result<()> {
        let rotation = SessionRotation {
            token_id: token_id.to_string(),
            new_token_id: new_token_id.to_string(),
            new_refresh_token: new_refresh_token.to_string(),
            updated_at,
            expires_at,
            scope: scope.map(String::from),
        };
        self.run(move |c| {
            let tx = c.transaction()?;
            if !rotate_in(&tx, &rotation, None)? {
                return Err(GroupHostError::NotFound(format!(
                    "token {}",
                    rotation.token_id
                )));
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn rotate_app_password_session(
        &self,
        rotation: SessionRotation,
        current_refresh: &str,
        group_did: &str,
        name: &str,
    ) -> Result<bool> {
        let (current, group, name) = (
            current_refresh.to_string(),
            group_did.to_string(),
            name.to_string(),
        );
        self.run(move |c| {
            let tx = c.transaction()?;
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM auth_app_password WHERE group_did = ?1 AND name = ?2)",
                [&group, &name],
                |r| r.get(0),
            )?;
            let rotated = exists && rotate_in(&tx, &rotation, Some(&current))?;
            tx.commit()?;
            Ok(rotated)
        })
        .await
    }

    async fn delete_oauth_token(&self, token_id: &str) -> Result<()> {
        let id = token_id.to_string();
        self.run(move |c| {
            c.execute("DELETE FROM auth_token WHERE id = ?1", [&id])?;
            Ok(())
        })
        .await
    }

    async fn list_oauth_tokens(&self, did: &str) -> Result<Vec<TokenInfo>> {
        let did = did.to_string();
        self.run(move |c| {
            let mut stmt = c.prepare(
                "SELECT id, data, refresh_token FROM auth_token
                 WHERE group_did = ?1 AND data IS NOT NULL AND revoked_at IS NULL
                 ORDER BY issued_at DESC, rowid DESC",
            )?;
            let rows = stmt
                .query_map([&did], token_info)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter().map(decode_info).collect()
        })
        .await
    }

    async fn delete_oauth_tokens(&self, did: &str) -> Result<()> {
        let did = did.to_string();
        self.run(move |c| {
            c.execute(
                "DELETE FROM auth_token WHERE group_did = ?1 AND data IS NOT NULL",
                [&did],
            )?;
            Ok(())
        })
        .await
    }

    async fn put_device(&self, device_id: &str, data: &DeviceData) -> Result<()> {
        let id = device_id.to_string();
        let data = data.clone();
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_device (id, session_id, user_agent, ip_address, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (id) DO UPDATE SET session_id = ?2, user_agent = ?3,
                     ip_address = ?4, last_seen_at = ?5",
                params![
                    id,
                    data.session_id,
                    data.user_agent,
                    data.ip_address,
                    db_secs(data.last_seen_at)
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_device(&self, device_id: &str) -> Result<Option<DeviceData>> {
        let id = device_id.to_string();
        self.run(move |c| {
            Ok(c.query_row(
                "SELECT session_id, user_agent, ip_address, last_seen_at
                 FROM auth_device WHERE id = ?1",
                [&id],
                |r| {
                    Ok(DeviceData {
                        session_id: r.get(0)?,
                        user_agent: r.get(1)?,
                        ip_address: r.get(2)?,
                        last_seen_at: secs(r.get(3)?),
                    })
                },
            )
            .optional()?)
        })
        .await
    }

    async fn swap_device_session(
        &self,
        device_id: &str,
        expected: &str,
        new_session_id: &str,
    ) -> Result<bool> {
        let (id, expected, new) = (
            device_id.to_string(),
            expected.to_string(),
            new_session_id.to_string(),
        );
        self.run(move |c| {
            let n = c.execute(
                "UPDATE auth_device SET session_id = ?3 WHERE id = ?1 AND session_id = ?2",
                params![id, expected, new],
            )?;
            Ok(n == 1)
        })
        .await
    }

    async fn link_device_account(&self, device_id: &str, did: &str, now: u64) -> Result<()> {
        let (id, did) = (device_id.to_string(), did.to_string());
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_device_account (device_id, did, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?3)
                 ON CONFLICT (device_id, did) DO UPDATE SET updated_at = ?3",
                params![id, did, db_secs(now)],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_device_link(&self, device_id: &str, did: &str) -> Result<Option<DeviceLink>> {
        let (id, did) = (device_id.to_string(), did.to_string());
        self.run(move |c| {
            Ok(c.query_row(
                "SELECT did, created_at, updated_at FROM auth_device_account
                 WHERE device_id = ?1 AND did = ?2",
                [&id, &did],
                link,
            )
            .optional()?
            .map(|(_, link)| link))
        })
        .await
    }

    async fn list_device_links(&self, device_id: &str) -> Result<Vec<(String, DeviceLink)>> {
        let id = device_id.to_string();
        self.run(move |c| {
            let mut stmt = c.prepare(
                "SELECT did, created_at, updated_at FROM auth_device_account
                 WHERE device_id = ?1 ORDER BY updated_at DESC, did",
            )?;
            let links = stmt
                .query_map([&id], link)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(links)
        })
        .await
    }

    async fn list_account_links(&self, did: &str) -> Result<Vec<(String, DeviceLink)>> {
        let did = did.to_string();
        self.run(move |c| {
            let mut stmt = c.prepare(
                "SELECT device_id, created_at, updated_at FROM auth_device_account
                 WHERE did = ?1 ORDER BY updated_at DESC, device_id",
            )?;
            let links = stmt
                .query_map([&did], link)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(links)
        })
        .await
    }

    async fn unlink_device_account(&self, device_id: &str, did: &str) -> Result<()> {
        let (id, did) = (device_id.to_string(), did.to_string());
        self.run(move |c| {
            c.execute(
                "DELETE FROM auth_device_account WHERE device_id = ?1 AND did = ?2",
                [&id, &did],
            )?;
            Ok(())
        })
        .await
    }

    async fn set_authorized_client(&self, did: &str, client_id: &str, scope: &str) -> Result<()> {
        let (did, client, scope) = (did.to_string(), client_id.to_string(), scope.to_string());
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_authorized_client (did, client_id, scope, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT (did, client_id) DO UPDATE SET scope = ?3, updated_at = ?4",
                params![did, client, scope, rsky_common::now()],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_authorized_client(
        &self,
        did: &str,
        client_id: &str,
    ) -> Result<Option<AuthorizedClient>> {
        let (did, client) = (did.to_string(), client_id.to_string());
        self.run(move |c| {
            Ok(c.query_row(
                "SELECT did, client_id, scope, created_at, updated_at FROM auth_authorized_client
                 WHERE did = ?1 AND client_id = ?2",
                [&did, &client],
                authorized_client,
            )
            .optional()?)
        })
        .await
    }

    async fn list_authorized_clients(&self, did: &str) -> Result<Vec<AuthorizedClient>> {
        let did = did.to_string();
        self.run(move |c| {
            let mut stmt = c.prepare(
                "SELECT did, client_id, scope, created_at, updated_at FROM auth_authorized_client
                 WHERE did = ?1 ORDER BY updated_at DESC, client_id",
            )?;
            let clients = stmt
                .query_map([&did], authorized_client)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(clients)
        })
        .await
    }

    async fn delete_authorized_client(&self, did: &str, client_id: &str) -> Result<bool> {
        let (did, client) = (did.to_string(), client_id.to_string());
        self.run(move |c| {
            let n = c.execute(
                "DELETE FROM auth_authorized_client WHERE did = ?1 AND client_id = ?2",
                [&did, &client],
            )?;
            Ok(n > 0)
        })
        .await
    }

    async fn delete_authorized_clients(&self, did: &str) -> Result<()> {
        let did = did.to_string();
        self.run(move |c| {
            c.execute("DELETE FROM auth_authorized_client WHERE did = ?1", [&did])?;
            Ok(())
        })
        .await
    }

    async fn put_console_session(&self, session: ConsoleSession) -> Result<()> {
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_console_session (id_hash, did, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    session.id_hash,
                    session.did,
                    session.created_at,
                    session.expires_at
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_console_session(
        &self,
        id_hash: &str,
        now: &str,
    ) -> Result<Option<ConsoleSession>> {
        let (id, now) = (id_hash.to_string(), now.to_string());
        self.run(move |c| {
            Ok(c.query_row(
                "SELECT id_hash, did, created_at, expires_at FROM auth_console_session
                 WHERE id_hash = ?1 AND expires_at > ?2",
                [&id, &now],
                |r| {
                    Ok(ConsoleSession {
                        id_hash: r.get(0)?,
                        did: r.get(1)?,
                        created_at: r.get(2)?,
                        expires_at: r.get(3)?,
                    })
                },
            )
            .optional()?)
        })
        .await
    }

    async fn delete_console_session(&self, id_hash: &str) -> Result<()> {
        let id = id_hash.to_string();
        self.run(move |c| {
            c.execute("DELETE FROM auth_console_session WHERE id_hash = ?1", [&id])?;
            Ok(())
        })
        .await
    }

    async fn delete_console_sessions(&self, did: &str) -> Result<u64> {
        let did = did.to_string();
        self.run(move |c| {
            let n = c.execute("DELETE FROM auth_console_session WHERE did = ?1", [&did])?;
            Ok(n as u64)
        })
        .await
    }

    async fn put_pending_login(
        &self,
        state: &str,
        data: &serde_json::Value,
        expires_at: &str,
    ) -> Result<()> {
        let (state, data, expires) = (state.to_string(), to_json(data)?, expires_at.to_string());
        self.run(move |c| {
            c.execute(
                "INSERT INTO auth_pending_login (state, data, expires_at) VALUES (?1, ?2, ?3)",
                params![state, data, expires],
            )?;
            Ok(())
        })
        .await
    }

    async fn take_pending_login(
        &self,
        state: &str,
        now: &str,
    ) -> Result<Option<serde_json::Value>> {
        let (state, now) = (state.to_string(), now.to_string());
        self.run(move |c| {
            let tx = c.transaction()?;
            let found = tx
                .query_row(
                    "SELECT data FROM auth_pending_login WHERE state = ?1 AND expires_at > ?2",
                    [&state, &now],
                    |r| r.get::<_, String>(0),
                )
                .optional()?;
            tx.execute("DELETE FROM auth_pending_login WHERE state = ?1", [&state])?;
            tx.commit()?;
            found.map(|data| from_json(&data)).transpose()
        })
        .await
    }

    async fn create_app_password(&self, password: AppPassword) -> Result<bool> {
        self.run(move |c| {
            let n = c.execute(
                &format!(
                    "INSERT OR IGNORE INTO auth_app_password ({APP_PASSWORD_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
                ),
                params![
                    password.group_did,
                    password.name,
                    password.member_did,
                    password.password_hash,
                    password.privileged,
                    password.created_at,
                    password.last_used_at
                ],
            )?;
            Ok(n == 1)
        })
        .await
    }

    async fn list_app_passwords(&self, group_did: &str) -> Result<Vec<AppPassword>> {
        let group = group_did.to_string();
        self.run(move |c| {
            let mut stmt = c.prepare(&format!(
                "SELECT {APP_PASSWORD_COLUMNS} FROM auth_app_password
                 WHERE group_did = ?1 ORDER BY created_at, name"
            ))?;
            let passwords = stmt
                .query_map([&group], app_password)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(passwords)
        })
        .await
    }

    async fn find_app_password(
        &self,
        group_did: &str,
        password_hash: &str,
    ) -> Result<Option<AppPassword>> {
        let (group, hash) = (group_did.to_string(), password_hash.to_string());
        self.run(move |c| {
            Ok(c.query_row(
                &format!(
                    "SELECT {APP_PASSWORD_COLUMNS} FROM auth_app_password
                     WHERE group_did = ?1 AND password_hash = ?2"
                ),
                [&group, &hash],
                app_password,
            )
            .optional()?)
        })
        .await
    }

    async fn touch_app_password(&self, group_did: &str, name: &str, at: &str) -> Result<()> {
        let (group, name, at) = (group_did.to_string(), name.to_string(), at.to_string());
        self.run(move |c| {
            c.execute(
                "UPDATE auth_app_password SET last_used_at = ?3 WHERE group_did = ?1 AND name = ?2",
                [&group, &name, &at],
            )?;
            Ok(())
        })
        .await
    }

    async fn delete_app_password(&self, group_did: &str, name: &str) -> Result<bool> {
        let (group, name) = (group_did.to_string(), name.to_string());
        self.run(move |c| {
            let n = c.execute(
                "DELETE FROM auth_app_password WHERE group_did = ?1 AND name = ?2",
                [&group, &name],
            )?;
            Ok(n > 0)
        })
        .await
    }
}

/// How a token was issued, from the client it was issued to.
pub type SourceOf = dyn Fn(&TokenData) -> TokenMeta + Send + Sync;

/// [`OAuthStore`] over any [`AuthStore`]; groups have no passwords.
pub struct OAuthStoreAdapter {
    store: Arc<dyn AuthStore>,
    meta: Arc<SourceOf>,
}

impl OAuthStoreAdapter {
    pub fn new(store: Arc<dyn AuthStore>, meta: Arc<SourceOf>) -> Self {
        Self { store, meta }
    }
}

fn oauth_err(e: GroupHostError) -> OAuthError {
    tracing::error!(error = %e, "auth store failed");
    OAuthError::ServerError(e.to_string())
}

fn group_account(did: &str) -> AccountInfo {
    AccountInfo {
        did: did.to_string(),
        handle: None,
        email: None,
        email_verified: false,
        deactivated: false,
    }
}

type OAuthResult<T> = std::result::Result<T, OAuthError>;

impl OAuthStoreAdapter {
    async fn device_account(
        &self,
        device_id: &str,
        did: &str,
    ) -> OAuthResult<Option<DeviceAccount>> {
        let Some(device) = self.store.get_device(device_id).await.map_err(oauth_err)? else {
            return Ok(None);
        };
        let link = self
            .store
            .get_device_link(device_id, did)
            .await
            .map_err(oauth_err)?;
        Ok(link.map(|link| DeviceAccount {
            device_id: device_id.to_string(),
            account: group_account(did),
            device,
            created_at: link.created_at,
            updated_at: link.updated_at,
        }))
    }

    async fn device_accounts(
        &self,
        links: Vec<(String, String, DeviceLink)>,
    ) -> OAuthResult<Vec<DeviceAccount>> {
        let mut found = Vec::new();
        for (device_id, did, link) in links {
            if let Some(device) = self.store.get_device(&device_id).await.map_err(oauth_err)? {
                found.push(DeviceAccount {
                    device_id,
                    account: group_account(&did),
                    device,
                    created_at: link.created_at,
                    updated_at: link.updated_at,
                });
            }
        }
        Ok(found)
    }
}

#[async_trait]
impl OAuthStore for OAuthStoreAdapter {
    async fn create_request(&self, id: &str, data: &RequestData) -> OAuthResult<()> {
        self.store
            .create_oauth_request(id, data)
            .await
            .map_err(oauth_err)
    }
    async fn read_request(&self, id: &str) -> OAuthResult<Option<RequestData>> {
        self.store.read_oauth_request(id).await.map_err(oauth_err)
    }
    async fn update_request(&self, id: &str, data: &RequestData) -> OAuthResult<()> {
        self.store
            .update_oauth_request(id, data)
            .await
            .map_err(oauth_err)
    }
    async fn delete_request(&self, id: &str) -> OAuthResult<()> {
        self.store.delete_oauth_request(id).await.map_err(oauth_err)
    }
    async fn consume_request_code(&self, code: &str) -> OAuthResult<Option<(String, RequestData)>> {
        self.store
            .consume_oauth_request_code(code)
            .await
            .map_err(oauth_err)
    }

    async fn create_token(
        &self,
        token_id: &str,
        data: &TokenData,
        refresh_token: Option<&str>,
    ) -> OAuthResult<()> {
        let meta = (self.meta)(data);
        self.store
            .create_oauth_token(token_id, data, refresh_token, &meta)
            .await
            .map_err(oauth_err)
    }
    async fn read_token(&self, token_id: &str) -> OAuthResult<Option<TokenInfo>> {
        self.store
            .read_oauth_token(token_id)
            .await
            .map_err(oauth_err)
    }
    async fn find_token_by_refresh_token(
        &self,
        refresh_token: &str,
    ) -> OAuthResult<Option<TokenInfo>> {
        self.store
            .find_oauth_token_by_refresh(refresh_token)
            .await
            .map_err(oauth_err)
    }
    async fn find_token_by_code(&self, code: &str) -> OAuthResult<Option<TokenInfo>> {
        self.store
            .find_oauth_token_by_code(code)
            .await
            .map_err(oauth_err)
    }
    async fn rotate_token(
        &self,
        token_id: &str,
        new_token_id: &str,
        new_refresh_token: &str,
        updated_at: u64,
        expires_at: u64,
        scope: Option<&str>,
    ) -> OAuthResult<()> {
        self.store
            .rotate_oauth_token(
                token_id,
                new_token_id,
                new_refresh_token,
                updated_at,
                expires_at,
                scope,
            )
            .await
            .map_err(oauth_err)
    }
    async fn delete_token(&self, token_id: &str) -> OAuthResult<()> {
        self.store
            .delete_oauth_token(token_id)
            .await
            .map_err(oauth_err)
    }
    async fn list_account_tokens(&self, did: &str) -> OAuthResult<Vec<TokenInfo>> {
        self.store.list_oauth_tokens(did).await.map_err(oauth_err)
    }
    async fn remove_tokens_by_did(&self, did: &str) -> OAuthResult<()> {
        self.store.delete_oauth_tokens(did).await.map_err(oauth_err)
    }

    async fn authenticate_account(
        &self,
        _identifier: &str,
        _password: &str,
    ) -> OAuthResult<Option<AccountInfo>> {
        Ok(None)
    }
    async fn get_account(&self, did: &str) -> OAuthResult<Option<AccountInfo>> {
        Ok(did.starts_with("did:").then(|| group_account(did)))
    }

    async fn create_device(&self, device_id: &str, data: &DeviceData) -> OAuthResult<()> {
        self.store
            .put_device(device_id, data)
            .await
            .map_err(oauth_err)
    }
    async fn read_device(&self, device_id: &str) -> OAuthResult<Option<DeviceData>> {
        self.store.get_device(device_id).await.map_err(oauth_err)
    }
    async fn update_device(&self, device_id: &str, data: &DeviceData) -> OAuthResult<()> {
        self.store
            .put_device(device_id, data)
            .await
            .map_err(oauth_err)
    }
    async fn touch_device(
        &self,
        device_id: &str,
        user_agent: Option<&str>,
        ip_address: &str,
        last_seen_at: u64,
    ) -> OAuthResult<()> {
        let Some(mut device) = self.read_device(device_id).await? else {
            return Ok(());
        };
        device.user_agent = user_agent.map(String::from);
        device.ip_address = ip_address.to_string();
        device.last_seen_at = last_seen_at;
        self.update_device(device_id, &device).await
    }
    async fn rotate_device_session(
        &self,
        device_id: &str,
        expected_session_id: &str,
        new_session_id: &str,
    ) -> OAuthResult<()> {
        if self
            .store
            .swap_device_session(device_id, expected_session_id, new_session_id)
            .await
            .map_err(oauth_err)?
        {
            Ok(())
        } else {
            Err(OAuthError::InvalidRequest(
                "device session changed".to_string(),
            ))
        }
    }
    async fn upsert_device_account(&self, device_id: &str, did: &str, now: u64) -> OAuthResult<()> {
        self.store
            .link_device_account(device_id, did, now)
            .await
            .map_err(oauth_err)
    }
    async fn authenticate_device_account(
        &self,
        device_id: &str,
        expected_session_id: &str,
        new_session_id: &str,
        did: &str,
        now: u64,
    ) -> OAuthResult<()> {
        self.rotate_device_session(device_id, expected_session_id, new_session_id)
            .await?;
        self.upsert_device_account(device_id, did, now).await
    }
    async fn get_device_account(
        &self,
        device_id: &str,
        did: &str,
    ) -> OAuthResult<Option<DeviceAccount>> {
        self.device_account(device_id, did).await
    }
    async fn get_device_account_for_session(
        &self,
        device_id: &str,
        session_id: &str,
        did: &str,
    ) -> OAuthResult<Option<DeviceAccount>> {
        Ok(self
            .device_account(device_id, did)
            .await?
            .filter(|linked| linked.device.session_id == session_id))
    }
    async fn list_device_accounts(&self, device_id: &str) -> OAuthResult<Vec<DeviceAccount>> {
        let links = self
            .store
            .list_device_links(device_id)
            .await
            .map_err(oauth_err)?;
        self.device_accounts(
            links
                .into_iter()
                .map(|(did, link)| (device_id.to_string(), did, link))
                .collect(),
        )
        .await
    }
    async fn list_account_devices(&self, did: &str) -> OAuthResult<Vec<DeviceAccount>> {
        let links = self
            .store
            .list_account_links(did)
            .await
            .map_err(oauth_err)?;
        self.device_accounts(
            links
                .into_iter()
                .map(|(device_id, link)| (device_id, did.to_string(), link))
                .collect(),
        )
        .await
    }
    async fn remove_device_account(&self, device_id: &str, did: &str) -> OAuthResult<()> {
        self.store
            .unlink_device_account(device_id, did)
            .await
            .map_err(oauth_err)
    }

    async fn set_authorized_client(
        &self,
        did: &str,
        client_id: &str,
        scope: &str,
    ) -> OAuthResult<()> {
        self.store
            .set_authorized_client(did, client_id, scope)
            .await
            .map_err(oauth_err)
    }
    async fn get_authorized_client_scope(
        &self,
        did: &str,
        client_id: &str,
    ) -> OAuthResult<Option<String>> {
        Ok(self
            .store
            .get_authorized_client(did, client_id)
            .await
            .map_err(oauth_err)?
            .map(|client| client.scope))
    }
    async fn delete_authorized_clients(&self, did: &str) -> OAuthResult<()> {
        self.store
            .delete_authorized_clients(did)
            .await
            .map_err(oauth_err)
    }
}

/// DPoP `jti` replay tracking over the [`AuthStore`], so replays are caught
/// across restarts.
pub struct AuthStoreReplay {
    store: Arc<dyn AuthStore>,
}

impl AuthStoreReplay {
    pub fn new(store: Arc<dyn AuthStore>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl ReplayStore for AuthStoreReplay {
    async fn unique(&self, namespace: &str, nonce: &str, time_frame_ms: u64) -> OAuthResult<bool> {
        let now = rsky_common::time::from_str_to_millis(&rsky_common::now())
            .map_err(|e| OAuthError::ServerError(e.to_string()))?;
        let until = now.saturating_add(i64::try_from(time_frame_ms).unwrap_or(i64::MAX));
        self.store
            .consume_jti(
                &format!("{namespace}|{nonce}"),
                &rsky_common::time::from_millis_to_str(until),
            )
            .await
            .map_err(oauth_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsky_oauth::types::CODE_CHALLENGE_METHOD_S256;
    use rsky_oauth::{AuthorizationRequestParameters, ClientAuth};

    const NOW: u64 = 1_900_000_000;

    fn store() -> Arc<SqliteAuthStore> {
        Arc::new(SqliteAuthStore::new(SqliteDb::open_in_memory().unwrap()))
    }

    fn group_token(id: &str, actor: &str) -> GroupToken {
        GroupToken {
            id: id.into(),
            group_did: "did:plc:g".into(),
            actor_did: actor.into(),
            client_id: Some("c".into()),
            space_id: Some("s".into()),
            scopes: vec!["atproto".into()],
            dpop_jkt: Some("jkt".into()),
            issued_at: iso_from_secs(NOW),
            expires_at: iso_from_secs(NOW + 60),
            revoked_at: None,
        }
    }

    fn parameters(scope: &str) -> AuthorizationRequestParameters {
        AuthorizationRequestParameters {
            client_id: "https://app.example.com/c.json".into(),
            response_type: "code".into(),
            redirect_uri: "https://app.example.com/cb".into(),
            scope: scope.into(),
            state: None,
            code_challenge: "challenge".into(),
            code_challenge_method: CODE_CHALLENGE_METHOD_S256.into(),
            login_hint: None,
            response_mode: None,
            prompt: None,
            dpop_jkt: Some("jkt".into()),
        }
    }

    fn token_data(code: Option<&str>) -> TokenData {
        TokenData {
            created_at: NOW,
            updated_at: NOW,
            expires_at: NOW + 3600,
            client_id: "https://app.example.com/c.json".into(),
            client_auth: ClientAuth::None,
            device_id: None,
            did: "did:plc:g".into(),
            parameters: parameters("atproto transition:generic"),
            code: code.map(String::from),
            scope: Some("atproto".into()),
            actor_did: Some("did:plc:a".into()),
        }
    }

    fn meta() -> TokenMeta {
        TokenMeta {
            source: "oauth".into(),
            space_id: None,
        }
    }

    #[tokio::test]
    async fn group_tokens_list_touch_and_revoke() {
        let s = store();
        s.put_token(group_token("t1", "did:plc:a")).await.unwrap();
        s.put_token(group_token("t2", "did:plc:b")).await.unwrap();
        assert_eq!(
            s.get_token("t1").await.unwrap(),
            Some(group_token("t1", "did:plc:a"))
        );
        assert_eq!(s.get_token("nope").await.unwrap(), None);
        assert_eq!(s.list_tokens("did:plc:g", None).await.unwrap().len(), 2);
        assert_eq!(
            s.list_tokens("did:plc:g", Some("did:plc:b")).await.unwrap()[0].id,
            "t2"
        );
        s.touch_token("t1", "2030-01-01T00:00:00.000Z")
            .await
            .unwrap();
        let views = s.list_token_views("did:plc:g").await.unwrap();
        let t1 = views.iter().find(|v| v.token.id == "t1").unwrap();
        assert_eq!(t1.source, "direct");
        assert_eq!(t1.last_used_at.as_deref(), Some("2030-01-01T00:00:00.000Z"));
        assert!(s.revoke_token("t1").await.unwrap());
        assert!(!s.revoke_token("t1").await.unwrap());
        assert!(s
            .get_token("t1")
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some());
        assert_eq!(
            s.revoke_actor_tokens("did:plc:g", "did:plc:b")
                .await
                .unwrap(),
            vec!["t2".to_string()]
        );
        assert!(s.list_tokens("did:plc:g", None).await.unwrap().is_empty());
        assert_eq!(s.delete_client_tokens("did:plc:g", "c").await.unwrap(), 2);
    }

    #[tokio::test]
    async fn revoking_an_actor_ends_their_console_sessions() {
        let s = store();
        s.put_token(group_token("t", "did:plc:a")).await.unwrap();
        for (hash, did) in [("ha", "did:plc:a"), ("hb", "did:plc:b")] {
            s.put_console_session(ConsoleSession {
                id_hash: hash.into(),
                did: did.into(),
                created_at: iso_from_secs(NOW),
                expires_at: iso_from_secs(NOW + 60),
            })
            .await
            .unwrap();
        }
        assert_eq!(
            s.revoke_actor_tokens("did:plc:g", "did:plc:a")
                .await
                .unwrap(),
            vec!["t".to_string()]
        );
        let now = iso_from_secs(NOW);
        assert!(s.get_console_session("ha", &now).await.unwrap().is_none());
        assert!(s.get_console_session("hb", &now).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn authorization_requests_jtis_and_pruning() {
        let s = store();
        let request = AuthorizationRequest {
            request_uri: "urn:r".into(),
            client_id: "c".into(),
            group_did: Some("did:plc:g".into()),
            actor_did: None,
            parameters: serde_json::json!({"scope": "atproto"}),
            expires_at: iso_from_secs(NOW),
        };
        s.put_authorization_request(request.clone()).await.unwrap();
        assert_eq!(
            s.take_authorization_request("urn:r").await.unwrap(),
            Some(request.clone())
        );
        assert_eq!(s.take_authorization_request("urn:r").await.unwrap(), None);

        let later = "2999-01-01T00:00:00.000Z";
        assert!(s.consume_jti("j", later).await.unwrap());
        assert!(!s.consume_jti("j", later).await.unwrap());
        assert!(s
            .consume_jti("old", "2000-01-01T00:00:00.000Z")
            .await
            .unwrap());
        assert!(
            s.consume_jti("old", later).await.unwrap(),
            "an expired jti may recur"
        );

        s.put_authorization_request(request).await.unwrap();
        s.put_pending_login("st", &serde_json::json!({}), &iso_from_secs(NOW))
            .await
            .unwrap();
        s.put_token(group_token("t", "did:plc:a")).await.unwrap();
        let mut data = RequestData {
            client_id: "c".into(),
            client_auth: ClientAuth::None,
            parameters: parameters("atproto"),
            expires_at: NOW,
            device_id: None,
            did: None,
            code: None,
            actor_did: None,
        };
        s.create_oauth_request("req", &data).await.unwrap();
        data.expires_at = NOW + 10;
        s.update_oauth_request("req", &data).await.unwrap();
        let pruned = s.prune_expired(&iso_from_secs(NOW + 100)).await.unwrap();
        assert_eq!(pruned, 4);
        assert!(s.get_token("t").await.unwrap().is_none());
        assert!(matches!(
            s.prune_expired("yesterday").await,
            Err(GroupHostError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn oauth_requests_round_trip() {
        let s = store();
        let mut data = RequestData {
            client_id: "c".into(),
            client_auth: ClientAuth::None,
            parameters: parameters("atproto"),
            expires_at: NOW,
            device_id: None,
            did: None,
            code: None,
            actor_did: None,
        };
        s.create_oauth_request("req", &data).await.unwrap();
        assert_eq!(
            s.read_oauth_request("req").await.unwrap(),
            Some(data.clone())
        );
        data.code = Some("cod".into());
        data.actor_did = Some("did:plc:a".into());
        s.update_oauth_request("req", &data).await.unwrap();
        assert_eq!(
            s.consume_oauth_request_code("cod").await.unwrap(),
            Some(("req".to_string(), data.clone()))
        );
        assert_eq!(s.consume_oauth_request_code("cod").await.unwrap(), None);
        s.create_oauth_request("req2", &data).await.unwrap();
        s.delete_oauth_request("req2").await.unwrap();
        assert_eq!(s.read_oauth_request("req2").await.unwrap(), None);
    }

    #[tokio::test]
    async fn oauth_tokens_rotate_and_remember_used_refresh_tokens() {
        let s = store();
        let data = token_data(Some("cod"));
        s.create_oauth_token("tok-1", &data, Some("ref-1"), &meta())
            .await
            .unwrap();
        let info = s.read_oauth_token("tok-1").await.unwrap().unwrap();
        assert_eq!(info.data, data);
        assert_eq!(info.current_refresh_token.as_deref(), Some("ref-1"));
        assert_eq!(
            s.find_oauth_token_by_code("cod")
                .await
                .unwrap()
                .unwrap()
                .token_id,
            "tok-1"
        );
        let view = &s.list_token_views("did:plc:g").await.unwrap()[0];
        assert_eq!(view.token.actor_did, "did:plc:a");
        assert_eq!(view.token.scopes, vec!["atproto".to_string()]);

        s.rotate_oauth_token(
            "tok-1",
            "tok-2",
            "ref-2",
            NOW + 5,
            NOW + 99,
            Some("atproto x"),
        )
        .await
        .unwrap();
        assert!(s.read_oauth_token("tok-1").await.unwrap().is_none());
        let rotated = s
            .find_oauth_token_by_refresh("ref-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rotated.token_id, "tok-2");
        assert_eq!(rotated.current_refresh_token.as_deref(), Some("ref-2"));
        assert_eq!(rotated.data.updated_at, NOW + 5);
        assert_eq!(rotated.data.granted_scope(), "atproto x");
        s.rotate_oauth_token("tok-2", "tok-3", "ref-3", NOW + 6, NOW + 100, None)
            .await
            .unwrap();
        let again = s
            .find_oauth_token_by_refresh("ref-3")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again.data.granted_scope(), "atproto x");
        assert!(matches!(
            s.rotate_oauth_token("tok-9", "tok-10", "ref-10", NOW, NOW, None)
                .await,
            Err(GroupHostError::NotFound(_))
        ));

        assert_eq!(s.list_oauth_tokens("did:plc:g").await.unwrap().len(), 1);
        s.revoke_token("tok-3").await.unwrap();
        assert!(s.read_oauth_token("tok-3").await.unwrap().is_none());
        assert!(s
            .find_oauth_token_by_refresh("ref-1")
            .await
            .unwrap()
            .is_none());

        s.create_oauth_token("tok-4", &token_data(None), None, &meta())
            .await
            .unwrap();
        s.delete_oauth_token("tok-4").await.unwrap();
        assert!(s.read_oauth_token("tok-4").await.unwrap().is_none());
        s.create_oauth_token("tok-5", &token_data(None), None, &meta())
            .await
            .unwrap();
        s.put_token(group_token("direct", "did:plc:a"))
            .await
            .unwrap();
        s.delete_oauth_tokens("did:plc:g").await.unwrap();
        assert!(s.list_oauth_tokens("did:plc:g").await.unwrap().is_empty());
        assert!(s.get_token("direct").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn console_sessions_logins_and_app_passwords() {
        let s = store();
        let session = ConsoleSession {
            id_hash: "h".into(),
            did: "did:plc:a".into(),
            created_at: iso_from_secs(NOW),
            expires_at: iso_from_secs(NOW + 10),
        };
        s.put_console_session(session.clone()).await.unwrap();
        assert_eq!(
            s.get_console_session("h", &iso_from_secs(NOW))
                .await
                .unwrap(),
            Some(session.clone())
        );
        assert_eq!(
            s.get_console_session("h", &iso_from_secs(NOW + 10))
                .await
                .unwrap(),
            None
        );
        s.delete_console_session("h").await.unwrap();
        assert_eq!(
            s.get_console_session("h", &iso_from_secs(NOW))
                .await
                .unwrap(),
            None
        );
        s.put_console_session(session.clone()).await.unwrap();
        assert_eq!(s.delete_console_sessions("did:plc:a").await.unwrap(), 1);

        let pending = serde_json::json!({"did": "did:plc:a"});
        s.put_pending_login("st", &pending, &iso_from_secs(NOW + 10))
            .await
            .unwrap();
        assert_eq!(
            s.take_pending_login("st", &iso_from_secs(NOW))
                .await
                .unwrap(),
            Some(pending.clone())
        );
        assert_eq!(
            s.take_pending_login("st", &iso_from_secs(NOW))
                .await
                .unwrap(),
            None
        );
        s.put_pending_login("old", &pending, &iso_from_secs(NOW))
            .await
            .unwrap();
        assert_eq!(
            s.take_pending_login("old", &iso_from_secs(NOW))
                .await
                .unwrap(),
            None
        );

        let password = AppPassword {
            group_did: "did:plc:g".into(),
            name: "phone".into(),
            member_did: "did:plc:a".into(),
            password_hash: "hash".into(),
            privileged: true,
            created_at: iso_from_secs(NOW),
            last_used_at: None,
        };
        assert!(s.create_app_password(password.clone()).await.unwrap());
        assert!(!s.create_app_password(password.clone()).await.unwrap());
        assert_eq!(
            s.list_app_passwords("did:plc:g").await.unwrap(),
            vec![password.clone()]
        );
        s.touch_app_password("did:plc:g", "phone", "2030-01-01T00:00:00.000Z")
            .await
            .unwrap();
        let found = s
            .find_app_password("did:plc:g", "hash")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            found.last_used_at.as_deref(),
            Some("2030-01-01T00:00:00.000Z")
        );
        assert!(s
            .find_app_password("did:plc:other", "hash")
            .await
            .unwrap()
            .is_none());
        assert!(s.delete_app_password("did:plc:g", "phone").await.unwrap());
        assert!(!s.delete_app_password("did:plc:g", "phone").await.unwrap());
    }

    fn adapter(s: Arc<SqliteAuthStore>) -> OAuthStoreAdapter {
        OAuthStoreAdapter::new(
            s,
            Arc::new(|_: &TokenData| TokenMeta {
                source: "oauth".into(),
                space_id: Some("s".into()),
            }),
        )
    }

    fn device(session: &str) -> DeviceData {
        DeviceData {
            session_id: session.into(),
            user_agent: Some("ua".into()),
            ip_address: "127.0.0.1".into(),
            last_seen_at: NOW,
        }
    }

    #[tokio::test]
    async fn adapter_serves_the_oauth_store_contract() {
        let s = store();
        let a = adapter(s.clone());
        assert_eq!(
            a.get_account("did:plc:g").await.unwrap().unwrap().did,
            "did:plc:g"
        );
        assert!(a.get_account("alice").await.unwrap().is_none());
        assert!(a
            .authenticate_account("did:plc:g", "pw")
            .await
            .unwrap()
            .is_none());

        a.create_device("dev", &device("ses-1")).await.unwrap();
        a.touch_device("dev", None, "10.0.0.1", NOW + 1)
            .await
            .unwrap();
        a.touch_device("missing", None, "10.0.0.1", NOW + 1)
            .await
            .unwrap();
        let touched = a.read_device("dev").await.unwrap().unwrap();
        assert_eq!(
            (touched.user_agent, touched.ip_address.as_str()),
            (None, "10.0.0.1")
        );
        assert_eq!(
            a.rotate_device_session("dev", "wrong", "ses-2")
                .await
                .unwrap_err(),
            OAuthError::InvalidRequest("device session changed".into())
        );
        a.authenticate_device_account("dev", "ses-1", "ses-2", "did:plc:g", NOW)
            .await
            .unwrap();
        a.upsert_device_account("dev", "did:plc:h", NOW + 5)
            .await
            .unwrap();
        let linked = a
            .get_device_account("dev", "did:plc:g")
            .await
            .unwrap()
            .unwrap();
        assert_eq!((linked.created_at, linked.updated_at), (NOW, NOW));
        assert!(a
            .get_device_account_for_session("dev", "ses-1", "did:plc:g")
            .await
            .unwrap()
            .is_none());
        assert!(a
            .get_device_account_for_session("dev", "ses-2", "did:plc:g")
            .await
            .unwrap()
            .is_some());
        assert!(a
            .get_device_account("nodev", "did:plc:g")
            .await
            .unwrap()
            .is_none());
        let on_device: Vec<String> = a
            .list_device_accounts("dev")
            .await
            .unwrap()
            .into_iter()
            .map(|d| d.account.did)
            .collect();
        assert_eq!(on_device, vec!["did:plc:h", "did:plc:g"]);
        assert_eq!(
            a.list_account_devices("did:plc:g").await.unwrap()[0].device_id,
            "dev"
        );
        a.update_device("dev", &device("ses-3")).await.unwrap();
        a.remove_device_account("dev", "did:plc:g").await.unwrap();
        assert!(a
            .list_account_devices("did:plc:g")
            .await
            .unwrap()
            .is_empty());

        a.set_authorized_client("did:plc:g", "c", "atproto")
            .await
            .unwrap();
        a.set_authorized_client("did:plc:g", "c", "atproto x")
            .await
            .unwrap();
        assert_eq!(
            a.get_authorized_client_scope("did:plc:g", "c")
                .await
                .unwrap()
                .as_deref(),
            Some("atproto x")
        );
        assert_eq!(
            s.list_authorized_clients("did:plc:g").await.unwrap().len(),
            1
        );
        assert!(s.delete_authorized_client("did:plc:g", "c").await.unwrap());
        assert!(!s.delete_authorized_client("did:plc:g", "c").await.unwrap());
        a.set_authorized_client("did:plc:g", "c", "atproto")
            .await
            .unwrap();
        a.delete_authorized_clients("did:plc:g").await.unwrap();
        assert!(a
            .get_authorized_client_scope("did:plc:g", "c")
            .await
            .unwrap()
            .is_none());

        let request = RequestData {
            client_id: "c".into(),
            client_auth: ClientAuth::None,
            parameters: parameters("atproto"),
            expires_at: NOW,
            device_id: None,
            did: None,
            code: Some("cod".into()),
            actor_did: None,
        };
        a.create_request("req", &request).await.unwrap();
        a.update_request("req", &request).await.unwrap();
        assert!(a.read_request("req").await.unwrap().is_some());
        assert!(a.consume_request_code("cod").await.unwrap().is_some());
        a.create_request("req", &request).await.unwrap();
        a.delete_request("req").await.unwrap();

        a.create_token("tok-1", &token_data(Some("c1")), Some("ref-1"))
            .await
            .unwrap();
        assert_eq!(
            s.list_token_views("did:plc:g").await.unwrap()[0]
                .token
                .space_id
                .as_deref(),
            Some("s")
        );
        assert!(a.find_token_by_code("c1").await.unwrap().is_some());
        a.rotate_token("tok-1", "tok-2", "ref-2", NOW, NOW + 1, None)
            .await
            .unwrap();
        assert!(a
            .find_token_by_refresh_token("ref-1")
            .await
            .unwrap()
            .is_some());
        assert!(a.read_token("tok-2").await.unwrap().is_some());
        assert_eq!(a.list_account_tokens("did:plc:g").await.unwrap().len(), 1);
        a.delete_token("tok-2").await.unwrap();
        a.create_token("tok-3", &token_data(None), None)
            .await
            .unwrap();
        a.remove_tokens_by_did("did:plc:g").await.unwrap();
        assert!(a.list_account_tokens("did:plc:g").await.unwrap().is_empty());

        let failing = adapter(s.clone());
        s.db()
            .lock()
            .unwrap()
            .execute_batch("DROP TABLE auth_oauth_request")
            .unwrap();
        assert!(matches!(
            failing.read_request("req").await,
            Err(OAuthError::ServerError(_))
        ));
    }

    #[tokio::test]
    async fn replay_store_tracks_namespaced_jtis() {
        let s = store();
        let replay = AuthStoreReplay::new(s.clone());
        assert!(replay.unique("DPoP", "j", 60_000).await.unwrap());
        assert!(!replay.unique("DPoP", "j", 60_000).await.unwrap());
        assert!(replay.unique("DPoP@client", "j", 60_000).await.unwrap());
    }

    #[test]
    fn timestamps_are_rfc3339_millis() {
        assert_eq!(iso_from_secs(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_from_secs(NOW), "2030-03-17T17:46:40.000Z");
    }
}
