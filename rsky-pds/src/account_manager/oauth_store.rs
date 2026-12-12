use crate::account_manager::helpers::account::AvailabilityFlags;
use crate::account_manager::helpers::{account, password};
use crate::account_manager::oauth_grace::OAuthGraceDb;
use crate::account_manager::profile::Profiles;
use crate::db::sqlite::Db;
use anyhow::Result;
use rsky_common::time::from_str_to_micros;
use rsky_common::RFC3339_VARIANT;
use rsky_oauth::request::RequestData;
use rsky_oauth::store::{AccountInfo, DeviceAccount, DeviceData, OAuthStore};
use rsky_oauth::token::{TokenData, TokenInfo};
use rsky_oauth::types::{AuthorizationRequestParameters, ClientAuth};
use rsky_oauth::OAuthError;
use rusqlite::{params, OptionalExtension, Row};

/// [`OAuthStore`] implementation over the PDS account database, mirroring
/// the upstream `oauth-store.ts` semantics.
#[derive(Clone)]
pub struct PdsOAuthStore {
    db: Db,
    service_did: String,
    profiles: Profiles,
    grace: Option<OAuthGraceDb>,
}

impl PdsOAuthStore {
    pub fn new(db: Db, service_did: String, profiles: Profiles) -> Self {
        Self {
            db,
            service_did,
            profiles,
            grace: None,
        }
    }

    pub fn with_grace(mut self, grace: OAuthGraceDb) -> Self {
        self.grace = Some(grace);
        self
    }

    pub fn has_grace(&self) -> bool {
        self.grace.is_some()
    }

    async fn account_info(&self, actor: account::ActorAccount) -> AccountInfo {
        let shown = self.profiles.shown(&actor.did).await;
        let email_verified = actor.email_confirmed_at.is_some();
        AccountInfo {
            did: actor.did,
            pds: self.service_did.clone(),
            deactivated: actor.deactivated_at.is_some(),
            locale: None,
            handle: actor.handle,
            email_verified: actor.email.as_ref().map(|_| email_verified),
            email: actor.email,
            email_auth_factor: None,
            name: shown.name,
            picture: shown.picture,
        }
    }
}

fn server_error(err: impl std::fmt::Display) -> OAuthError {
    OAuthError::ServerError(err.to_string())
}

async fn best_effort_stage_grace_rotation(
    grace: &OAuthGraceDb,
    new_token_id: &str,
    previous: &str,
) -> bool {
    match grace.stage_rotation(new_token_id, previous).await {
        Ok(()) => true,
        Err(err) => {
            tracing::warn!(token_id = new_token_id, %err, "failed to stage oauth grace entry");
            false
        }
    }
}

async fn best_effort_remove_grace_token(grace: &OAuthGraceDb, token_id: &str) {
    if let Err(err) = grace.remove_token(token_id).await {
        tracing::warn!(token_id, %err, "failed to clear oauth grace entry");
    }
}

async fn best_effort_remove_grace_tokens(grace: &OAuthGraceDb, token_ids: &[String]) {
    if let Err(err) = grace.remove_tokens(token_ids).await {
        tracing::warn!(count = token_ids.len(), %err, "failed to clear oauth grace entries");
    }
}

fn secs_to_iso(secs: u64) -> String {
    let dt =
        chrono::DateTime::from_timestamp(secs as i64, 0).expect("unix seconds within chrono range");
    format!("{}", dt.format(RFC3339_VARIANT))
}

fn iso_to_secs(iso: &str) -> Result<u64, OAuthError> {
    Ok(from_str_to_micros(iso).map_err(server_error)? as u64 / 1_000_000)
}

const UPSERT_ACCOUNT_DEVICE: &str = "INSERT INTO account_device \
    (did, \"deviceId\", \"createdAt\", \"updatedAt\") VALUES (?1, ?2, ?3, ?3) \
    ON CONFLICT (\"deviceId\", did) DO UPDATE SET \"updatedAt\" = excluded.\"updatedAt\"";

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, OAuthError> {
    serde_json::to_string(value).map_err(server_error)
}

fn from_json<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, OAuthError> {
    serde_json::from_str(json).map_err(server_error)
}

fn device_session_changed() -> OAuthError {
    OAuthError::InvalidRequest("device session changed".to_string())
}

struct DeviceAccountRow {
    did: String,
    device_id: String,
    created_at: String,
    updated_at: String,
    session_id: String,
    user_agent: Option<String>,
    ip_address: String,
    last_seen_at: String,
}

impl DeviceAccountRow {
    const SELECT: &'static str = "SELECT ad.did, ad.\"deviceId\", ad.\"createdAt\", \
        ad.\"updatedAt\", d.\"sessionId\", d.\"userAgent\", d.\"ipAddress\", d.\"lastSeenAt\" \
        FROM account_device ad JOIN device d ON d.id = ad.\"deviceId\"";

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            did: row.get("did")?,
            device_id: row.get("deviceId")?,
            created_at: row.get("createdAt")?,
            updated_at: row.get("updatedAt")?,
            session_id: row.get("sessionId")?,
            user_agent: row.get("userAgent")?,
            ip_address: row.get("ipAddress")?,
            last_seen_at: row.get("lastSeenAt")?,
        })
    }

    fn into_device_account(self, account: AccountInfo) -> Result<DeviceAccount, OAuthError> {
        Ok(DeviceAccount {
            device_id: self.device_id,
            account,
            device: DeviceData {
                session_id: self.session_id,
                user_agent: self.user_agent,
                ip_address: self.ip_address,
                last_seen_at: iso_to_secs(&self.last_seen_at)?,
            },
            created_at: iso_to_secs(&self.created_at)?,
            updated_at: iso_to_secs(&self.updated_at)?,
        })
    }
}

struct RequestRow {
    did: Option<String>,
    device_id: Option<String>,
    client_id: String,
    client_auth: String,
    parameters: String,
    expires_at: String,
    code: Option<String>,
}

impl RequestRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            did: row.get("did")?,
            device_id: row.get("deviceId")?,
            client_id: row.get("clientId")?,
            client_auth: row.get("clientAuth")?,
            parameters: row.get("parameters")?,
            expires_at: row.get("expiresAt")?,
            code: row.get("code")?,
        })
    }

    fn into_request_data(self) -> Result<RequestData, OAuthError> {
        Ok(RequestData {
            client_id: self.client_id,
            client_auth: from_json::<ClientAuth>(&self.client_auth)?,
            parameters: from_json::<AuthorizationRequestParameters>(&self.parameters)?,
            expires_at: iso_to_secs(&self.expires_at)?,
            device_id: self.device_id,
            did: self.did,
            code: self.code,
        })
    }
}

struct TokenRow {
    token_id: String,
    did: String,
    created_at: String,
    updated_at: String,
    expires_at: String,
    client_id: String,
    client_auth: String,
    device_id: Option<String>,
    parameters: String,
    code: Option<String>,
    current_refresh_token: Option<String>,
    scope: Option<String>,
}

impl TokenRow {
    const COLUMNS: &'static str = "\"tokenId\", did, \"createdAt\", \"updatedAt\", \
        \"expiresAt\", \"clientId\", \"clientAuth\", \"deviceId\", parameters, code, \
        \"currentRefreshToken\", scope";

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            token_id: row.get("tokenId")?,
            did: row.get("did")?,
            created_at: row.get("createdAt")?,
            updated_at: row.get("updatedAt")?,
            expires_at: row.get("expiresAt")?,
            client_id: row.get("clientId")?,
            client_auth: row.get("clientAuth")?,
            device_id: row.get("deviceId")?,
            parameters: row.get("parameters")?,
            code: row.get("code")?,
            current_refresh_token: row.get("currentRefreshToken")?,
            scope: row.get("scope")?,
        })
    }

    fn into_token_info(self) -> Result<TokenInfo, OAuthError> {
        Ok(TokenInfo {
            token_id: self.token_id,
            data: TokenData {
                created_at: iso_to_secs(&self.created_at)?,
                updated_at: iso_to_secs(&self.updated_at)?,
                expires_at: iso_to_secs(&self.expires_at)?,
                client_id: self.client_id,
                client_auth: from_json::<ClientAuth>(&self.client_auth)?,
                device_id: self.device_id,
                did: self.did,
                parameters: from_json::<AuthorizationRequestParameters>(&self.parameters)?,
                code: self.code,
                scope: self.scope,
            },
            current_refresh_token: self.current_refresh_token,
        })
    }
}

async fn execute_where(db: &Db, sql: &'static str, value: String) -> Result<usize, OAuthError> {
    db.run(move |conn| Ok(conn.execute(sql, params![value])?))
        .await
        .map_err(server_error)
}

async fn find_token_where(
    db: &Db,
    condition: &'static str,
    value: String,
) -> Result<Option<TokenInfo>, OAuthError> {
    let row: Option<TokenRow> = db
        .run(move |conn| {
            Ok(conn
                .query_row(
                    &format!("SELECT {} FROM token WHERE {condition}", TokenRow::COLUMNS),
                    params![value],
                    TokenRow::from_row,
                )
                .optional()?)
        })
        .await
        .map_err(server_error)?;
    row.map(TokenRow::into_token_info).transpose()
}

impl PdsOAuthStore {
    /// Device memberships matching `condition` over the `account_device`
    /// (`ad`) and `device` (`d`) join, most recently authenticated first.
    async fn device_accounts_where(
        &self,
        condition: &'static str,
        values: Vec<String>,
    ) -> Result<Vec<DeviceAccount>, OAuthError> {
        let rows: Vec<DeviceAccountRow> = self
            .db
            .run(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "{} WHERE {condition} ORDER BY ad.\"updatedAt\" DESC",
                    DeviceAccountRow::SELECT
                ))?;
                let rows = stmt
                    .query_map(
                        rusqlite::params_from_iter(values.iter()),
                        DeviceAccountRow::from_row,
                    )?
                    .collect::<Result<Vec<DeviceAccountRow>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
            .map_err(server_error)?;
        let mut found = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(account) = self.get_account(&row.did).await? {
                found.push(row.into_device_account(account)?);
            }
        }
        Ok(found)
    }
}

#[async_trait::async_trait]
impl OAuthStore for PdsOAuthStore {
    async fn create_request(&self, id: &str, data: &RequestData) -> Result<(), OAuthError> {
        let id = id.to_string();
        let data = data.clone();
        let client_auth = to_json(&data.client_auth)?;
        let parameters = to_json(&data.parameters)?;
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO authorization_request \
                     (id, did, \"deviceId\", \"clientId\", \"clientAuth\", parameters, \
                      \"expiresAt\", code) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        id,
                        data.did,
                        data.device_id,
                        data.client_id,
                        client_auth,
                        parameters,
                        secs_to_iso(data.expires_at),
                        data.code,
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(server_error)
    }

    async fn read_request(&self, id: &str) -> Result<Option<RequestData>, OAuthError> {
        let id = id.to_string();
        let row: Option<RequestRow> = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT did, \"deviceId\", \"clientId\", \"clientAuth\", parameters, \
                         \"expiresAt\", code FROM authorization_request WHERE id = ?1",
                        params![id],
                        RequestRow::from_row,
                    )
                    .optional()?)
            })
            .await
            .map_err(server_error)?;
        row.map(RequestRow::into_request_data).transpose()
    }

    async fn update_request(&self, id: &str, data: &RequestData) -> Result<(), OAuthError> {
        let id = id.to_string();
        let data = data.clone();
        let client_auth = to_json(&data.client_auth)?;
        let parameters = to_json(&data.parameters)?;
        let updated = self
            .db
            .run(move |conn| {
                Ok(conn.execute(
                    "UPDATE authorization_request SET did = ?2, \"deviceId\" = ?3, \
                     \"clientAuth\" = ?4, parameters = ?5, \"expiresAt\" = ?6, code = ?7 \
                     WHERE id = ?1",
                    params![
                        id,
                        data.did,
                        data.device_id,
                        client_auth,
                        parameters,
                        secs_to_iso(data.expires_at),
                        data.code,
                    ],
                )?)
            })
            .await
            .map_err(server_error)?;
        if updated == 0 {
            return Err(OAuthError::ServerError("unknown request".to_string()));
        }
        Ok(())
    }

    async fn delete_request(&self, id: &str) -> Result<(), OAuthError> {
        let id = id.to_string();
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM authorization_request WHERE id = ?1",
                    params![id],
                )?;
                Ok(())
            })
            .await
            .map_err(server_error)
    }

    async fn consume_request_code(
        &self,
        code: &str,
    ) -> Result<Option<(String, RequestData)>, OAuthError> {
        let code = code.to_string();
        let row: Option<(String, RequestRow)> = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "DELETE FROM authorization_request WHERE code = ?1 AND code IS NOT NULL \
                         RETURNING id, did, \"deviceId\", \"clientId\", \"clientAuth\", \
                         parameters, \"expiresAt\", code",
                        params![code],
                        |row| Ok((row.get("id")?, RequestRow::from_row(row)?)),
                    )
                    .optional()?)
            })
            .await
            .map_err(server_error)?;
        row.map(|(id, row)| Ok((id, row.into_request_data()?)))
            .transpose()
    }

    async fn create_token(
        &self,
        token_id: &str,
        data: &TokenData,
        refresh_token: Option<&str>,
    ) -> Result<(), OAuthError> {
        let token_id = token_id.to_string();
        let data = data.clone();
        let refresh_token = refresh_token.map(String::from);
        let client_auth = to_json(&data.client_auth)?;
        let parameters = to_json(&data.parameters)?;
        self.db
            .tx(move |tx| {
                if let Some(refresh_token) = &refresh_token {
                    let used: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM used_refresh_token WHERE \"refreshToken\" = ?1",
                        params![refresh_token],
                        |row| row.get(0),
                    )?;
                    if used > 0 {
                        anyhow::bail!("refresh token already in use");
                    }
                }
                tx.execute(
                    "INSERT INTO token (did, \"tokenId\", \"createdAt\", \"updatedAt\", \
                     \"expiresAt\", \"clientId\", \"clientAuth\", \"deviceId\", parameters, \
                     details, code, \"currentRefreshToken\", scope) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, ?12)",
                    params![
                        data.did,
                        token_id,
                        secs_to_iso(data.created_at),
                        secs_to_iso(data.updated_at),
                        secs_to_iso(data.expires_at),
                        data.client_id,
                        client_auth,
                        data.device_id,
                        parameters,
                        data.code,
                        refresh_token,
                        data.granted_scope(),
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(server_error)
    }

    async fn read_token(&self, token_id: &str) -> Result<Option<TokenInfo>, OAuthError> {
        find_token_where(&self.db, "\"tokenId\" = ?1", token_id.to_string()).await
    }

    async fn find_token_by_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<TokenInfo>, OAuthError> {
        let refresh = refresh_token.to_string();
        let row: Option<TokenRow> = self
            .db
            .run(move |conn| {
                let used_token_pk: Option<i64> = conn
                    .query_row(
                        "SELECT \"tokenId\" FROM used_refresh_token WHERE \"refreshToken\" = ?1",
                        params![refresh],
                        |row| row.get(0),
                    )
                    .optional()?;
                let row = match used_token_pk {
                    Some(pk) => conn
                        .query_row(
                            &format!("SELECT {} FROM token WHERE id = ?1", TokenRow::COLUMNS),
                            params![pk],
                            TokenRow::from_row,
                        )
                        .optional()?,
                    None => conn
                        .query_row(
                            &format!(
                                "SELECT {} FROM token WHERE \"currentRefreshToken\" = ?1",
                                TokenRow::COLUMNS
                            ),
                            params![refresh],
                            TokenRow::from_row,
                        )
                        .optional()?,
                };
                Ok(row)
            })
            .await
            .map_err(server_error)?;
        row.map(TokenRow::into_token_info).transpose()
    }

    async fn find_token_by_code(&self, code: &str) -> Result<Option<TokenInfo>, OAuthError> {
        find_token_where(&self.db, "code = ?1 AND code IS NOT NULL", code.to_string()).await
    }

    async fn rotate_token(
        &self,
        token_id: &str,
        new_token_id: &str,
        new_refresh_token: &str,
        updated_at: u64,
        expires_at: u64,
        scope: Option<&str>,
    ) -> Result<(), OAuthError> {
        let staged_previous = if let Some(grace) = &self.grace {
            let lookup_id = token_id.to_string();
            let current_refresh_token: Option<String> = self
                .db
                .run(move |conn| {
                    Ok(conn
                        .query_row(
                            "SELECT \"currentRefreshToken\" FROM token WHERE \"tokenId\" = ?1",
                            params![lookup_id],
                            |row| row.get::<_, Option<String>>(0),
                        )
                        .optional()?
                        .flatten())
                })
                .await
                .map_err(server_error)?;
            if let Some(previous) = current_refresh_token {
                best_effort_stage_grace_rotation(grace, new_token_id, &previous)
                    .await
                    .then_some(previous)
            } else {
                None
            }
        } else {
            None
        };

        let old_token_id = token_id.to_string();
        let next_token_id = new_token_id.to_string();
        let new_refresh_token = new_refresh_token.to_string();
        let scope = scope.map(String::from);
        let expected_refresh = staged_previous.clone();
        let rotate_result = self
            .db
            .tx(move |tx| {
                let row: Option<(i64, Option<String>)> = tx
                    .query_row(
                        "SELECT id, \"currentRefreshToken\" FROM token \
                         WHERE \"tokenId\" = ?1 AND (?2 IS NULL OR \"currentRefreshToken\" = ?2)",
                        params![old_token_id, expected_refresh],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                let Some((pk, current_refresh_token)) = row else {
                    anyhow::bail!("unknown token");
                };
                if let Some(ref current_refresh_token) = current_refresh_token {
                    tx.execute(
                        "INSERT INTO used_refresh_token (\"refreshToken\", \"tokenId\") \
                         VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                        params![current_refresh_token, pk],
                    )?;
                }
                let reused: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM used_refresh_token WHERE \"refreshToken\" = ?1",
                    params![new_refresh_token],
                    |row| row.get(0),
                )?;
                if reused > 0 {
                    anyhow::bail!("new refresh token already in use");
                }
                tx.execute(
                    "UPDATE token SET \"tokenId\" = ?2, \"currentRefreshToken\" = ?3, \
                     \"updatedAt\" = ?4, \"expiresAt\" = ?5, scope = COALESCE(?6, scope) \
                     WHERE id = ?1",
                    params![
                        pk,
                        next_token_id,
                        new_refresh_token,
                        secs_to_iso(updated_at),
                        secs_to_iso(expires_at),
                        scope,
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(server_error);

        match (&self.grace, rotate_result) {
            (Some(grace), Ok(())) => {
                best_effort_remove_grace_token(grace, token_id).await;
                Ok(())
            }
            (Some(grace), Err(err)) => {
                if staged_previous.is_some() {
                    best_effort_remove_grace_token(grace, new_token_id).await;
                }
                Err(err)
            }
            (None, result) => result,
        }
    }

    async fn delete_token(&self, token_id: &str) -> Result<(), OAuthError> {
        execute_where(
            &self.db,
            "DELETE FROM token WHERE \"tokenId\" = ?1",
            token_id.to_string(),
        )
        .await?;
        if let Some(grace) = &self.grace {
            best_effort_remove_grace_token(grace, token_id).await;
        }
        Ok(())
    }

    async fn list_account_tokens(&self, did: &str) -> Result<Vec<TokenInfo>, OAuthError> {
        let did = did.to_string();
        let rows: Vec<TokenRow> = self
            .db
            .run(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT {} FROM token WHERE did = ?1 ORDER BY \"createdAt\" DESC, id DESC",
                    TokenRow::COLUMNS
                ))?;
                let rows = stmt
                    .query_map(params![did], TokenRow::from_row)?
                    .collect::<Result<Vec<TokenRow>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
            .map_err(server_error)?;
        rows.into_iter().map(TokenRow::into_token_info).collect()
    }

    async fn remove_tokens_by_did(&self, did: &str) -> Result<(), OAuthError> {
        let did = did.to_string();
        let removed: Vec<String> = self
            .db
            .run(move |conn| {
                let mut stmt =
                    conn.prepare("DELETE FROM token WHERE did = ?1 RETURNING \"tokenId\"")?;
                let rows = stmt
                    .query_map(params![did], |row| row.get::<_, String>(0))?
                    .collect::<Result<Vec<String>, rusqlite::Error>>()?;
                Ok(rows)
            })
            .await
            .map_err(server_error)?;
        if let Some(grace) = &self.grace {
            best_effort_remove_grace_tokens(grace, &removed).await;
        }
        Ok(())
    }

    async fn authenticate_account(
        &self,
        identifier: &str,
        password_str: &str,
    ) -> Result<Option<AccountInfo>, OAuthError> {
        let flags = Some(AvailabilityFlags {
            include_taken_down: None,
            include_deactivated: Some(true),
        });
        let identifier = identifier.to_ascii_lowercase();
        let found = if identifier.contains('@') {
            account::get_account_by_email(&identifier, flags, &self.db).await
        } else {
            account::get_account(&identifier, flags, &self.db).await
        }
        .map_err(server_error)?;
        let Some(actor) = found else {
            return Ok(None);
        };
        // OAuth sign-in only accepts the account password; app passwords
        // are rejected by never consulting them here.
        let valid =
            password::verify_account_password(&actor.did, &password_str.to_string(), &self.db)
                .await
                .map_err(server_error)?;
        Ok(match valid {
            true => Some(self.account_info(actor).await),
            false => None,
        })
    }

    async fn get_account(&self, did: &str) -> Result<Option<AccountInfo>, OAuthError> {
        let found = account::get_account(
            did,
            Some(AvailabilityFlags {
                include_taken_down: None,
                include_deactivated: Some(true),
            }),
            &self.db,
        )
        .await
        .map_err(server_error)?;
        Ok(match found {
            Some(actor) => Some(self.account_info(actor).await),
            None => None,
        })
    }

    async fn create_device(&self, device_id: &str, data: &DeviceData) -> Result<(), OAuthError> {
        let device_id = device_id.to_string();
        let data = data.clone();
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO device (id, \"sessionId\", \"userAgent\", \"ipAddress\", \
                     \"lastSeenAt\") VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        device_id,
                        data.session_id,
                        data.user_agent,
                        data.ip_address,
                        secs_to_iso(data.last_seen_at),
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(server_error)
    }

    async fn read_device(&self, device_id: &str) -> Result<Option<DeviceData>, OAuthError> {
        let device_id = device_id.to_string();
        let row: Option<(String, Option<String>, String, String)> = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT \"sessionId\", \"userAgent\", \"ipAddress\", \"lastSeenAt\" \
                         FROM device WHERE id = ?1",
                        params![device_id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()?)
            })
            .await
            .map_err(server_error)?;
        row.map(|(session_id, user_agent, ip_address, last_seen_at)| {
            Ok(DeviceData {
                session_id,
                user_agent,
                ip_address,
                last_seen_at: iso_to_secs(&last_seen_at)?,
            })
        })
        .transpose()
    }

    async fn update_device(&self, device_id: &str, data: &DeviceData) -> Result<(), OAuthError> {
        let device_id = device_id.to_string();
        let data = data.clone();
        let updated = self
            .db
            .run(move |conn| {
                Ok(conn.execute(
                    "UPDATE device SET \"sessionId\" = ?2, \"userAgent\" = ?3, \
                     \"ipAddress\" = ?4, \"lastSeenAt\" = ?5 WHERE id = ?1",
                    params![
                        device_id,
                        data.session_id,
                        data.user_agent,
                        data.ip_address,
                        secs_to_iso(data.last_seen_at),
                    ],
                )?)
            })
            .await
            .map_err(server_error)?;
        if updated == 0 {
            return Err(OAuthError::ServerError("unknown device".to_string()));
        }
        Ok(())
    }

    async fn touch_device(
        &self,
        device_id: &str,
        user_agent: Option<&str>,
        ip_address: &str,
        last_seen_at: u64,
    ) -> Result<(), OAuthError> {
        let device_id = device_id.to_string();
        let user_agent = user_agent.map(String::from);
        let ip_address = ip_address.to_string();
        let updated = self
            .db
            .run(move |conn| {
                Ok(conn.execute(
                    "UPDATE device SET \"userAgent\" = ?2, \"ipAddress\" = ?3, \
                     \"lastSeenAt\" = ?4 WHERE id = ?1",
                    params![device_id, user_agent, ip_address, secs_to_iso(last_seen_at)],
                )?)
            })
            .await
            .map_err(server_error)?;
        if updated == 0 {
            return Err(OAuthError::ServerError("unknown device".to_string()));
        }
        Ok(())
    }

    async fn rotate_device_session(
        &self,
        device_id: &str,
        expected_session_id: &str,
        new_session_id: &str,
    ) -> Result<(), OAuthError> {
        let device_id = device_id.to_string();
        let expected_session_id = expected_session_id.to_string();
        let new_session_id = new_session_id.to_string();
        let updated = self
            .db
            .run(move |conn| {
                Ok(conn.execute(
                    "UPDATE device SET \"sessionId\" = ?3 WHERE id = ?1 AND \"sessionId\" = ?2",
                    params![device_id, expected_session_id, new_session_id],
                )?)
            })
            .await
            .map_err(server_error)?;
        if updated == 0 {
            return Err(device_session_changed());
        }
        Ok(())
    }

    async fn upsert_device_account(
        &self,
        device_id: &str,
        did: &str,
        now: u64,
    ) -> Result<(), OAuthError> {
        let device_id = device_id.to_string();
        let did = did.to_string();
        let now = secs_to_iso(now);
        self.db
            .run(move |conn| {
                conn.execute(UPSERT_ACCOUNT_DEVICE, params![did, device_id, now])?;
                Ok(())
            })
            .await
            .map_err(server_error)
    }

    async fn authenticate_device_account(
        &self,
        device_id: &str,
        expected_session_id: &str,
        new_session_id: &str,
        did: &str,
        now: u64,
    ) -> Result<(), OAuthError> {
        let device_id = device_id.to_string();
        let expected_session_id = expected_session_id.to_string();
        let new_session_id = new_session_id.to_string();
        let did = did.to_string();
        let now = secs_to_iso(now);
        let rotated = self
            .db
            .tx(move |tx| {
                let rotated = tx.execute(
                    "UPDATE device SET \"sessionId\" = ?3 WHERE id = ?1 AND \"sessionId\" = ?2",
                    params![device_id, expected_session_id, new_session_id],
                )?;
                if rotated == 0 {
                    return Ok(false);
                }
                tx.execute(UPSERT_ACCOUNT_DEVICE, params![did, device_id, now])?;
                Ok(true)
            })
            .await
            .map_err(server_error)?;
        if !rotated {
            return Err(device_session_changed());
        }
        Ok(())
    }

    async fn get_device_account(
        &self,
        device_id: &str,
        did: &str,
    ) -> Result<Option<DeviceAccount>, OAuthError> {
        Ok(self
            .device_accounts_where(
                "ad.\"deviceId\" = ?1 AND ad.did = ?2",
                vec![device_id.to_string(), did.to_string()],
            )
            .await?
            .into_iter()
            .next())
    }

    async fn get_device_account_for_session(
        &self,
        device_id: &str,
        session_id: &str,
        did: &str,
    ) -> Result<Option<DeviceAccount>, OAuthError> {
        Ok(self
            .device_accounts_where(
                "ad.\"deviceId\" = ?1 AND ad.did = ?2 AND d.\"sessionId\" = ?3",
                vec![
                    device_id.to_string(),
                    did.to_string(),
                    session_id.to_string(),
                ],
            )
            .await?
            .into_iter()
            .next())
    }

    async fn list_device_accounts(
        &self,
        device_id: &str,
    ) -> Result<Vec<DeviceAccount>, OAuthError> {
        self.device_accounts_where("ad.\"deviceId\" = ?1", vec![device_id.to_string()])
            .await
    }

    async fn list_account_devices(&self, did: &str) -> Result<Vec<DeviceAccount>, OAuthError> {
        self.device_accounts_where("ad.did = ?1", vec![did.to_string()])
            .await
    }

    async fn remove_device_account(&self, device_id: &str, did: &str) -> Result<(), OAuthError> {
        let device_id = device_id.to_string();
        let did = did.to_string();
        self.db
            .run(move |conn| {
                conn.execute(
                    "DELETE FROM account_device WHERE \"deviceId\" = ?1 AND did = ?2",
                    params![device_id, did],
                )?;
                Ok(())
            })
            .await
            .map_err(server_error)
    }

    async fn set_authorized_client(
        &self,
        did: &str,
        client_id: &str,
        scope: &str,
    ) -> Result<(), OAuthError> {
        let did = did.to_string();
        let client_id = client_id.to_string();
        let data = serde_json::json!({
            "authorizedScopes": scope.split_ascii_whitespace().collect::<Vec<&str>>(),
        })
        .to_string();
        let now = rsky_common::now();
        self.db
            .run(move |conn| {
                conn.execute(
                    "INSERT INTO authorized_client (did, \"clientId\", \"createdAt\", \
                     \"updatedAt\", data) VALUES (?1, ?2, ?3, ?3, ?4) \
                     ON CONFLICT (did, \"clientId\") DO UPDATE SET \"updatedAt\" = ?3, data = ?4",
                    params![did, client_id, now, data],
                )?;
                Ok(())
            })
            .await
            .map_err(server_error)
    }

    async fn get_authorized_client_scope(
        &self,
        did: &str,
        client_id: &str,
    ) -> Result<Option<String>, OAuthError> {
        let did = did.to_string();
        let client_id = client_id.to_string();
        let data: Option<String> = self
            .db
            .run(move |conn| {
                Ok(conn
                    .query_row(
                        "SELECT data FROM authorized_client WHERE did = ?1 AND \"clientId\" = ?2",
                        params![did, client_id],
                        |row| row.get(0),
                    )
                    .optional()?)
            })
            .await
            .map_err(server_error)?;
        data.map(|data| {
            let parsed: serde_json::Value = from_json(&data)?;
            let scopes = parsed["authorizedScopes"]
                .as_array()
                .map(|scopes| {
                    scopes
                        .iter()
                        .filter_map(|scope| scope.as_str())
                        .collect::<Vec<&str>>()
                        .join(" ")
                })
                .unwrap_or_default();
            Ok(scopes)
        })
        .transpose()
    }

    async fn delete_authorized_clients(&self, did: &str) -> Result<(), OAuthError> {
        execute_where(
            &self.db,
            "DELETE FROM authorized_client WHERE did = ?1",
            did.to_string(),
        )
        .await
        .map(drop)
    }

    async fn is_unacknowledged_previous_refresh_token(
        &self,
        token_id: &str,
        refresh_token: &str,
    ) -> Result<bool, OAuthError> {
        let Some(grace) = &self.grace else {
            return Ok(false);
        };
        match grace.is_unacknowledged(token_id, refresh_token).await {
            Ok(unacknowledged) => Ok(unacknowledged),
            Err(err) => {
                tracing::warn!(token_id, %err, "failed to read oauth grace entry");
                Ok(false)
            }
        }
    }

    async fn mark_token_used(&self, token_id: &str) -> Result<(), OAuthError> {
        if let Some(grace) = &self.grace {
            best_effort_remove_grace_token(grace, token_id).await;
        }
        Ok(())
    }

    async fn extend_token_expiry(
        &self,
        token_id: &str,
        expires_at: u64,
    ) -> Result<bool, OAuthError> {
        let token_id = token_id.to_string();
        let expires_at = secs_to_iso(expires_at);
        let updated = self
            .db
            .run(move |conn| {
                Ok(conn.execute(
                    "UPDATE token \
                     SET \"expiresAt\" = CASE WHEN \"expiresAt\" < ?2 THEN ?2 ELSE \"expiresAt\" END \
                     WHERE \"tokenId\" = ?1",
                    params![token_id, expires_at],
                )?)
            })
            .await
            .map_err(server_error)?;
        Ok(updated > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_manager::db::get_migrated_db;
    use crate::account_manager::tests::init_env;
    use crate::account_manager::{AccountManager, CreateAccountOpts};
    use lexicon_cid::Cid;
    use rsky_oauth::store::{DeviceData, OAuthStore};
    use std::str::FromStr;

    const NOW: u64 = 1_700_000_000;
    const DID: &str = "did:plc:oauthstoretest";
    const HANDLE: &str = "alice.test";
    const SERVICE_DID: &str = "did:web:pds.test";

    async fn test_store() -> (tempfile::TempDir, PdsOAuthStore) {
        init_env();
        let dir = tempfile::tempdir().unwrap();
        let db = get_migrated_db(dir.path().join("account.sqlite"))
            .await
            .unwrap();
        let account_manager = AccountManager::new(db.clone());
        account_manager
            .create_account(CreateAccountOpts {
                did: DID.to_owned(),
                handle: HANDLE.to_owned(),
                email: Some("alice@example.com".to_owned()),
                password: Some("password123".to_owned()),
                repo_cid: Cid::from_str(
                    "bafkreibjfgx2gprinfvicegelk5kosd6y2frmqpqzwqkg7usac74l3t2v4",
                )
                .unwrap(),
                repo_rev: "3jzfcijpj2z2a".to_owned(),
                invite_code: None,
                deactivated: None,
            })
            .await
            .unwrap();
        let lifecycle =
            crate::lifecycle::LifecycleStore::open(dir.path().join("rsky/lifecycle.sqlite"))
                .await
                .unwrap();
        let actor_store = crate::actor_store::ActorStore::new(
            &crate::config::ActorStoreConfig {
                directory: dir.path().join("actors").to_str().unwrap().to_owned(),
                cache_size: 10,
            },
            crate::background::BackgroundQueue::default(),
            lifecycle,
        );
        let images = crate::image::url::ImageUrlBuilder::new("pds.test".to_owned(), None);
        let profiles = Profiles::new(actor_store, images);
        (
            dir,
            PdsOAuthStore::new(db, SERVICE_DID.to_owned(), profiles),
        )
    }

    fn parameters() -> AuthorizationRequestParameters {
        AuthorizationRequestParameters {
            client_id: "https://app.example.com/client".to_string(),
            response_type: "code".to_string(),
            redirect_uri: "https://app.example.com/cb".to_string(),
            scope: "atproto transition:generic".to_string(),
            state: Some("state-1".to_string()),
            code_challenge: "challenge".to_string(),
            code_challenge_method: "S256".to_string(),
            login_hint: None,
            response_mode: None,
            prompt: Some("consent".to_string()),
            dpop_jkt: Some("jkt-1".to_string()),
        }
    }

    fn request_data() -> RequestData {
        RequestData {
            client_id: "https://app.example.com/client".to_string(),
            client_auth: ClientAuth::None,
            parameters: parameters(),
            expires_at: NOW + 300,
            device_id: None,
            did: None,
            code: None,
        }
    }

    fn token_data() -> TokenData {
        TokenData {
            created_at: NOW,
            updated_at: NOW,
            expires_at: NOW + 3600,
            client_id: "https://app.example.com/client".to_string(),
            client_auth: ClientAuth::PrivateKeyJwt {
                alg: "ES256".to_string(),
                kid: "key-1".to_string(),
                jkt: "client-jkt".to_string(),
            },
            device_id: None,
            did: DID.to_string(),
            parameters: parameters(),
            code: Some("cod-1".to_string()),
            scope: Some("atproto".to_string()),
        }
    }

    fn device_data() -> DeviceData {
        DeviceData {
            session_id: "ses-1".to_string(),
            user_agent: Some("test-agent".to_string()),
            ip_address: "127.0.0.1".to_string(),
            last_seen_at: NOW,
        }
    }

    #[tokio::test]
    async fn request_crud_roundtrip() {
        let (_dir, store) = test_store().await;
        assert!(store.read_request("req-1").await.unwrap().is_none());
        store
            .create_request("req-1", &request_data())
            .await
            .unwrap();
        assert_eq!(
            store.read_request("req-1").await.unwrap(),
            Some(request_data())
        );

        let mut updated = request_data();
        updated.did = Some(DID.to_string());
        updated.device_id = Some("dev-1".to_string());
        updated.code = Some("cod-abc".to_string());
        updated.expires_at = NOW + 600;
        store.update_request("req-1", &updated).await.unwrap();
        assert_eq!(
            store.read_request("req-1").await.unwrap(),
            Some(updated.clone())
        );
        assert!(store.update_request("req-missing", &updated).await.is_err());

        // consume by code is atomic delete + return
        let (id, data) = store
            .consume_request_code("cod-abc")
            .await
            .unwrap()
            .expect("code consumed");
        assert_eq!(id, "req-1");
        assert_eq!(data, updated);
        assert!(store.read_request("req-1").await.unwrap().is_none());
        assert!(store
            .consume_request_code("cod-abc")
            .await
            .unwrap()
            .is_none());

        store
            .create_request("req-2", &request_data())
            .await
            .unwrap();
        store.delete_request("req-2").await.unwrap();
        assert!(store.read_request("req-2").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn token_lifecycle_and_refresh_rotation() {
        let (_dir, store) = test_store().await;
        assert!(store.read_token("tok-1").await.unwrap().is_none());
        store
            .create_token("tok-1", &token_data(), Some("ref-1"))
            .await
            .unwrap();

        let info = store.read_token("tok-1").await.unwrap().unwrap();
        assert_eq!(info.token_id, "tok-1");
        assert_eq!(info.data, token_data());
        assert_eq!(info.current_refresh_token.as_deref(), Some("ref-1"));

        let by_code = store.find_token_by_code("cod-1").await.unwrap().unwrap();
        assert_eq!(by_code.token_id, "tok-1");
        let by_refresh = store
            .find_token_by_refresh_token("ref-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_refresh.token_id, "tok-1");

        store
            .rotate_token("tok-1", "tok-2", "ref-2", NOW + 100, NOW + 100 + 3600, None)
            .await
            .unwrap();
        assert!(store.read_token("tok-1").await.unwrap().is_none());
        let rotated = store.read_token("tok-2").await.unwrap().unwrap();
        assert_eq!(rotated.data.updated_at, NOW + 100);
        assert_eq!(rotated.data.created_at, NOW);
        assert_eq!(rotated.data.scope.as_deref(), Some("atproto"));
        assert_eq!(rotated.current_refresh_token.as_deref(), Some("ref-2"));

        // the rotated-out refresh token still resolves (replay detection)
        let replay = store
            .find_token_by_refresh_token("ref-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replay.token_id, "tok-2");
        assert_eq!(replay.current_refresh_token.as_deref(), Some("ref-2"));

        // a used refresh token cannot back a new token
        assert!(store
            .create_token("tok-3", &token_data(), Some("ref-1"))
            .await
            .is_err());
        // rotating onto a used refresh token is rejected
        assert!(store
            .rotate_token("tok-2", "tok-4", "ref-1", NOW + 200, NOW + 200 + 3600, None)
            .await
            .is_err());
        assert!(store
            .rotate_token("tok-missing", "tok-5", "ref-5", NOW, NOW, None)
            .await
            .is_err());
        // a recompiled scope replaces the stored one
        store
            .rotate_token(
                "tok-2",
                "tok-6",
                "ref-6",
                NOW + 300,
                NOW + 300 + 3600,
                Some("atproto repo:app.example.record"),
            )
            .await
            .unwrap();
        assert_eq!(
            store
                .read_token("tok-6")
                .await
                .unwrap()
                .unwrap()
                .data
                .scope
                .as_deref(),
            Some("atproto repo:app.example.record")
        );
        store
            .rotate_token(
                "tok-6",
                "tok-2",
                "ref-2b",
                NOW + 400,
                NOW + 400 + 3600,
                None,
            )
            .await
            .unwrap();

        // deleting the token cascades used_refresh_token rows
        store.delete_token("tok-2").await.unwrap();
        assert!(store.read_token("tok-2").await.unwrap().is_none());
        assert!(store
            .find_token_by_refresh_token("ref-1")
            .await
            .unwrap()
            .is_none());
        assert!(store
            .find_token_by_refresh_token("ref-2")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn device_and_device_account_lifecycle() {
        let (_dir, store) = test_store().await;
        assert!(store.read_device("dev-1").await.unwrap().is_none());
        assert!(store.update_device("dev-1", &device_data()).await.is_err());
        store.create_device("dev-1", &device_data()).await.unwrap();
        assert_eq!(
            store.read_device("dev-1").await.unwrap(),
            Some(device_data())
        );
        let mut updated = device_data();
        updated.last_seen_at = NOW + 60;
        updated.user_agent = None;
        store.update_device("dev-1", &updated).await.unwrap();
        assert_eq!(
            store.read_device("dev-1").await.unwrap().as_ref(),
            Some(&updated)
        );

        assert!(store
            .get_device_account("dev-1", DID)
            .await
            .unwrap()
            .is_none());
        store
            .upsert_device_account("dev-1", DID, NOW)
            .await
            .unwrap();
        store
            .upsert_device_account("dev-1", DID, NOW + 5)
            .await
            .unwrap();
        let linked = store
            .get_device_account("dev-1", DID)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(linked.account.did, DID);
        assert_eq!(linked.account.handle.as_deref(), Some(HANDLE));
        assert_eq!(linked.account.email_verified, Some(false));
        assert_eq!(linked.device_id, "dev-1");
        assert_eq!(linked.device, updated);
        assert_eq!(linked.created_at, NOW);
        assert_eq!(linked.updated_at, NOW + 5);
        assert_eq!(store.list_device_accounts("dev-1").await.unwrap().len(), 1);
        assert_eq!(store.list_account_devices(DID).await.unwrap().len(), 1);
        assert!(store
            .list_device_accounts("dev-2")
            .await
            .unwrap()
            .is_empty());
        // a taken-down account's memberships are invisible
        store
            .upsert_device_account("dev-1", DID, NOW)
            .await
            .unwrap();
        store
            .db
            .run(|conn| {
                conn.execute(
                    "UPDATE actor SET \"takedownRef\" = 'ref' WHERE did = ?1",
                    params![DID],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(store
            .list_device_accounts("dev-1")
            .await
            .unwrap()
            .is_empty());
        store
            .db
            .run(|conn| {
                conn.execute(
                    "UPDATE actor SET \"takedownRef\" = NULL WHERE did = ?1",
                    params![DID],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(store.list_device_accounts("dev-1").await.unwrap().len(), 1);

        store.remove_device_account("dev-1", DID).await.unwrap();
        assert!(store
            .list_device_accounts("dev-1")
            .await
            .unwrap()
            .is_empty());
        assert!(store.list_account_devices(DID).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn touch_and_rotate_device_session() {
        let (_dir, store) = test_store().await;
        assert!(store
            .touch_device("dev-1", None, "10.0.0.1", NOW)
            .await
            .is_err());
        assert_eq!(
            store
                .rotate_device_session("dev-1", "ses-1", "ses-2")
                .await
                .unwrap_err(),
            device_session_changed()
        );
        store.create_device("dev-1", &device_data()).await.unwrap();
        store
            .touch_device("dev-1", Some("other-agent"), "10.0.0.1", NOW + 60)
            .await
            .unwrap();
        assert_eq!(
            store.read_device("dev-1").await.unwrap(),
            Some(DeviceData {
                session_id: "ses-1".to_string(),
                user_agent: Some("other-agent".to_string()),
                ip_address: "10.0.0.1".to_string(),
                last_seen_at: NOW + 60,
            })
        );
        assert_eq!(
            store
                .rotate_device_session("dev-1", "ses-stale", "ses-2")
                .await
                .unwrap_err(),
            device_session_changed()
        );
        store
            .rotate_device_session("dev-1", "ses-1", "ses-2")
            .await
            .unwrap();
        // a touch carrying a pre-rotation snapshot leaves the new secret alone
        store
            .touch_device("dev-1", Some("test-agent"), "127.0.0.1", NOW + 120)
            .await
            .unwrap();
        assert_eq!(
            store
                .read_device("dev-1")
                .await
                .unwrap()
                .unwrap()
                .session_id,
            "ses-2"
        );
    }

    #[tokio::test]
    async fn authenticate_device_account_is_one_transaction() {
        let (_dir, store) = test_store().await;
        store.create_device("dev-1", &device_data()).await.unwrap();

        // a failed compare-and-set writes nothing
        assert_eq!(
            store
                .authenticate_device_account("dev-1", "ses-stale", "ses-2", DID, NOW)
                .await
                .unwrap_err(),
            device_session_changed()
        );
        assert!(store
            .get_device_account("dev-1", DID)
            .await
            .unwrap()
            .is_none());
        assert_eq!(
            store
                .read_device("dev-1")
                .await
                .unwrap()
                .unwrap()
                .session_id,
            "ses-1"
        );

        store
            .authenticate_device_account("dev-1", "ses-1", "ses-2", DID, NOW)
            .await
            .unwrap();
        assert!(store
            .get_device_account_for_session("dev-1", "ses-1", DID)
            .await
            .unwrap()
            .is_none());
        let linked = store
            .get_device_account_for_session("dev-1", "ses-2", DID)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(linked.device.session_id, "ses-2");
        assert_eq!(linked.created_at, NOW);
        assert_eq!(linked.updated_at, NOW);
        assert!(store
            .get_device_account_for_session("dev-1", "ses-2", "did:plc:other")
            .await
            .unwrap()
            .is_none());

        // re-authentication advances updated_at only; a later failed CAS
        // leaves it alone
        store
            .authenticate_device_account("dev-1", "ses-2", "ses-3", DID, NOW + 50)
            .await
            .unwrap();
        assert!(store
            .authenticate_device_account("dev-1", "ses-2", "ses-4", DID, NOW + 90)
            .await
            .is_err());
        let linked = store
            .get_device_account("dev-1", DID)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(linked.created_at, NOW);
        assert_eq!(linked.updated_at, NOW + 50);
        assert_eq!(linked.device.session_id, "ses-3");
    }

    #[tokio::test]
    async fn account_token_listing_and_removal() {
        let (_dir, store) = test_store().await;
        assert!(store.list_account_tokens(DID).await.unwrap().is_empty());
        let mut older = token_data();
        older.created_at = NOW - 10;
        older.code = Some("cod-older".to_string());
        store
            .create_token("tok-older", &older, Some("ref-older"))
            .await
            .unwrap();
        store
            .create_token("tok-newer", &token_data(), Some("ref-newer"))
            .await
            .unwrap();
        let mut other = token_data();
        other.did = "did:plc:other".to_string();
        other.code = None;
        store
            .create_token("tok-other", &other, Some("ref-other"))
            .await
            .unwrap();

        let ids: Vec<String> = store
            .list_account_tokens(DID)
            .await
            .unwrap()
            .into_iter()
            .map(|token| token.token_id)
            .collect();
        assert_eq!(ids, vec!["tok-newer", "tok-older"]);

        store.remove_tokens_by_did(DID).await.unwrap();
        assert!(store.list_account_tokens(DID).await.unwrap().is_empty());
        assert!(store.read_token("tok-other").await.unwrap().is_some());
        assert!(store
            .find_token_by_refresh_token("ref-newer")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn authenticate_and_get_account() {
        let (_dir, store) = test_store().await;
        let by_handle = store
            .authenticate_account(HANDLE, "password123")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_handle.did, DID);
        assert!(!by_handle.deactivated);
        assert_eq!(by_handle.pds, SERVICE_DID);
        assert_eq!(by_handle.email_verified, Some(false));
        assert_eq!(
            (by_handle.locale, by_handle.email_auth_factor),
            (None, None)
        );
        let by_email = store
            .authenticate_account("ALICE@example.com", "password123")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_email.did, DID);
        assert!(store
            .authenticate_account(HANDLE, "wrong")
            .await
            .unwrap()
            .is_none());
        assert!(store
            .authenticate_account("nobody.test", "password123")
            .await
            .unwrap()
            .is_none());
        assert!(store
            .authenticate_account("nobody@example.com", "password123")
            .await
            .unwrap()
            .is_none());

        assert!(store.get_account(DID).await.unwrap().is_some());
        assert!(store
            .get_account("did:plc:missing")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn authorized_clients() {
        let (_dir, store) = test_store().await;
        assert!(store
            .get_authorized_client_scope(DID, "client-1")
            .await
            .unwrap()
            .is_none());
        store
            .set_authorized_client(DID, "client-1", "atproto")
            .await
            .unwrap();
        assert_eq!(
            store
                .get_authorized_client_scope(DID, "client-1")
                .await
                .unwrap()
                .as_deref(),
            Some("atproto")
        );
        store
            .set_authorized_client(DID, "client-1", "atproto transition:generic")
            .await
            .unwrap();
        assert_eq!(
            store
                .get_authorized_client_scope(DID, "client-1")
                .await
                .unwrap()
                .as_deref(),
            Some("atproto transition:generic")
        );
        store
            .set_authorized_client(DID, "client-2", "atproto")
            .await
            .unwrap();
        store.delete_authorized_clients(DID).await.unwrap();
        for client_id in ["client-1", "client-2"] {
            assert!(store
                .get_authorized_client_scope(DID, client_id)
                .await
                .unwrap()
                .is_none());
        }
    }

    #[tokio::test]
    async fn email_verification_is_reported() {
        let (_dir, store) = test_store().await;
        let account = store.get_account(DID).await.unwrap().unwrap();
        assert_eq!(account.email_verified, Some(false));
        store
            .db
            .run(|conn| {
                conn.execute(
                    "UPDATE account SET \"emailConfirmedAt\" = ?1 WHERE did = ?2",
                    params![secs_to_iso(NOW), DID],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let account = store.get_account(DID).await.unwrap().unwrap();
        assert_eq!(account.email_verified, Some(true));

        // An actor without an email has nothing to verify.
        store
            .db
            .run(|conn| Ok(conn.execute("DELETE FROM account", [])?))
            .await
            .unwrap();
        let account = store.get_account(DID).await.unwrap().unwrap();
        assert_eq!((account.email, account.email_verified), (None, None));
    }

    #[tokio::test]
    async fn refresh_grace_and_expiry_extension() {
        let (dir, plain) = test_store().await;
        plain
            .create_token("tok-plain", &token_data(), Some("ref-plain-1"))
            .await
            .unwrap();
        plain
            .rotate_token(
                "tok-plain",
                "tok-plain-2",
                "ref-plain-2",
                NOW + 10,
                NOW + 3610,
                None,
            )
            .await
            .unwrap();
        assert!(!plain
            .is_unacknowledged_previous_refresh_token("tok-plain-2", "ref-plain-1")
            .await
            .unwrap());
        plain.mark_token_used("tok-plain-2").await.unwrap();
        assert!(plain
            .extend_token_expiry("tok-plain-2", NOW + 7200)
            .await
            .unwrap());
        assert_eq!(
            plain
                .read_token("tok-plain-2")
                .await
                .unwrap()
                .unwrap()
                .data
                .expires_at,
            NOW + 7200
        );
        assert!(plain
            .extend_token_expiry("tok-plain-2", NOW + 4000)
            .await
            .unwrap());
        assert_eq!(
            plain
                .read_token("tok-plain-2")
                .await
                .unwrap()
                .unwrap()
                .data
                .expires_at,
            NOW + 7200
        );
        assert!(!plain
            .extend_token_expiry("tok-missing", NOW + 7200)
            .await
            .unwrap());
        plain.delete_token("tok-plain-2").await.unwrap();

        let grace_path = dir.path().join("rsky").join("oauth-grace.sqlite");
        let grace = OAuthGraceDb::open(&grace_path).await.unwrap();
        let store = plain.with_grace(grace);

        store
            .create_token("tok-1", &token_data(), Some("ref-1"))
            .await
            .unwrap();
        store
            .rotate_token("tok-1", "tok-2", "ref-2", NOW + 100, NOW + 3700, None)
            .await
            .unwrap();
        assert!(store
            .is_unacknowledged_previous_refresh_token("tok-2", "ref-1")
            .await
            .unwrap());
        assert!(!store
            .is_unacknowledged_previous_refresh_token("tok-2", "ref-2")
            .await
            .unwrap());

        assert!(store
            .rotate_token("tok-2", "tok-failed", "ref-1", NOW + 150, NOW + 3750, None)
            .await
            .is_err());
        assert!(!store
            .is_unacknowledged_previous_refresh_token("tok-failed", "ref-2")
            .await
            .unwrap());
        assert!(store
            .is_unacknowledged_previous_refresh_token("tok-2", "ref-1")
            .await
            .unwrap());
        let reopened_grace = OAuthGraceDb::open(&grace_path).await.unwrap();
        assert!(!reopened_grace
            .is_unacknowledged("tok-failed", "ref-2")
            .await
            .unwrap());
        assert!(reopened_grace
            .is_unacknowledged("tok-2", "ref-1")
            .await
            .unwrap());

        assert!(store
            .rotate_token(
                "tok-missing",
                "tok-missing-2",
                "ref-x",
                NOW + 160,
                NOW + 3760,
                None
            )
            .await
            .is_err());

        store
            .rotate_token("tok-2", "tok-3", "ref-3", NOW + 200, NOW + 3800, None)
            .await
            .unwrap();
        assert!(!store
            .is_unacknowledged_previous_refresh_token("tok-3", "ref-1")
            .await
            .unwrap());
        assert!(store
            .is_unacknowledged_previous_refresh_token("tok-3", "ref-2")
            .await
            .unwrap());

        store.mark_token_used("tok-3").await.unwrap();
        assert!(!store
            .is_unacknowledged_previous_refresh_token("tok-3", "ref-2")
            .await
            .unwrap());

        store
            .rotate_token("tok-3", "tok-4", "ref-4", NOW + 300, NOW + 3900, None)
            .await
            .unwrap();
        store.delete_token("tok-4").await.unwrap();
        assert!(!store
            .is_unacknowledged_previous_refresh_token("tok-4", "ref-3")
            .await
            .unwrap());

        store
            .create_token("tok-5", &token_data(), Some("ref-5"))
            .await
            .unwrap();
        store
            .rotate_token("tok-5", "tok-6", "ref-6", NOW + 400, NOW + 4000, None)
            .await
            .unwrap();
        assert!(store
            .is_unacknowledged_previous_refresh_token("tok-6", "ref-5")
            .await
            .unwrap());
        store.remove_tokens_by_did(DID).await.unwrap();
        assert!(!store
            .is_unacknowledged_previous_refresh_token("tok-6", "ref-5")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn concurrent_lookup_and_rotation_never_loses_session() {
        let (dir, plain) = test_store().await;
        let grace = OAuthGraceDb::open(dir.path().join("rsky").join("oauth-grace.sqlite"))
            .await
            .unwrap();
        let store = plain.with_grace(grace);
        store
            .create_token("tok-0", &token_data(), Some("ref-0"))
            .await
            .unwrap();

        for i in 0..20u64 {
            let cur_tok = format!("tok-{i}");
            let next_tok = format!("tok-{}", i + 1);
            let cur_ref = format!("ref-{i}");
            let next_ref = format!("ref-{}", i + 1);
            let (rotated, found) = tokio::join!(
                store.rotate_token(
                    &cur_tok,
                    &next_tok,
                    &next_ref,
                    NOW + i + 1,
                    NOW + i + 3601,
                    None,
                ),
                store.find_token_by_refresh_token(&cur_ref),
            );
            rotated.unwrap();
            let found = found.unwrap().expect("refresh token lookup returned None");
            if found.token_id == next_tok {
                assert!(store
                    .is_unacknowledged_previous_refresh_token(&next_tok, &cur_ref)
                    .await
                    .unwrap());
            } else {
                assert_eq!(found.token_id, cur_tok);
            }
        }
    }

    #[tokio::test]
    async fn grace_db_errors_do_not_fail_oauth_operations() {
        let (dir, plain) = test_store().await;
        let grace_path = dir.path().join("rsky").join("oauth-grace.sqlite");
        let grace = OAuthGraceDb::open(&grace_path).await.unwrap();
        let store = plain.with_grace(grace.clone());

        let mut extra_data = token_data();
        extra_data.code = None;
        store
            .create_token("tok-1", &token_data(), Some("ref-1"))
            .await
            .unwrap();
        store
            .create_token("tok-2", &extra_data, Some("ref-2"))
            .await
            .unwrap();
        store
            .create_token("tok-3", &extra_data, Some("ref-3"))
            .await
            .unwrap();
        grace.stage_rotation("tok-1", "ref-0").await.unwrap();
        grace.stage_rotation("tok-2", "ref-0").await.unwrap();
        grace.stage_rotation("tok-3", "ref-0").await.unwrap();

        {
            let conn = rusqlite::Connection::open(&grace_path).unwrap();
            conn.execute("DROP TABLE unacknowledged_rotation", [])
                .unwrap();
        }

        assert!(!store
            .is_unacknowledged_previous_refresh_token("tok-1", "ref-0")
            .await
            .unwrap());

        store.mark_token_used("tok-1").await.unwrap();

        store
            .rotate_token("tok-1", "tok-1b", "ref-1b", NOW + 10, NOW + 3610, None)
            .await
            .unwrap();
        let rotated = store.read_token("tok-1b").await.unwrap().unwrap();
        assert_eq!(rotated.current_refresh_token.as_deref(), Some("ref-1b"));

        store.delete_token("tok-3").await.unwrap();
        assert!(store.read_token("tok-3").await.unwrap().is_none());

        store.remove_tokens_by_did(DID).await.unwrap();
        assert!(store.read_token("tok-1b").await.unwrap().is_none());
        assert!(store.read_token("tok-2").await.unwrap().is_none());
    }
}
