use crate::account_manager::helpers::account::{
    AccountStatus, ActorAccount, AvailabilityFlags, GetAccountAdminStatusOutput,
};
use crate::account_manager::helpers::auth::{
    AuthHelperError, CreateTokensOpts, RefreshGracePeriodOpts,
};
use crate::account_manager::helpers::invite::CodeDetail;
use crate::account_manager::helpers::password::{AppPassDescript, UpdateUserPasswordOpts};
use crate::account_manager::helpers::repo;
use crate::auth_verifier::AuthScope;
use crate::db::sqlite::Db;
use crate::models::models::EmailTokenPurpose;
use anyhow::Result;
use chrono::offset::Utc as UtcOffset;
use chrono::DateTime;
use futures::try_join;
use helpers::{account, auth, email_token, invite, password, revoked_space_credential};
use lexicon_cid::Cid;
use rocket::http::Status;
use rocket::request::{FromRequest, Outcome};
use rocket::Request;
use rsky_common;
use rsky_common::time::{from_str_to_micros, HOUR};
use rsky_common::RFC3339_VARIANT;
use rsky_lexicon::com::atproto::admin::StatusAttr;
use rsky_lexicon::com::atproto::server::{AccountCodes, CreateAppPasswordOutput};
use std::collections::BTreeMap;
use std::env;
use std::time::SystemTime;

fn format_micros(micros: i64) -> Result<String> {
    let dt = DateTime::from_timestamp_micros(micros)
        .ok_or_else(|| anyhow::anyhow!("timestamp out of range: {micros}"))?;
    Ok(format!("{}", dt.format(RFC3339_VARIANT)))
}

/// Helps with readability when calling create_account()
pub struct CreateAccountOpts {
    pub did: String,
    pub handle: String,
    pub email: Option<String>,
    pub password: Option<String>,
    pub repo_cid: Cid,
    pub repo_rev: String,
    pub invite_code: Option<String>,
    pub deactivated: Option<bool>,
}

pub struct ConfirmEmailOpts<'em> {
    pub did: &'em String,
    pub token: &'em String,
}

pub struct ResetPasswordOpts {
    pub password: String,
    pub token: String,
}

pub struct UpdateAccountPasswordOpts {
    pub did: String,
    pub password: String,
}

pub struct UpdateEmailOpts {
    pub did: String,
    pub email: String,
}

pub struct DisableInviteCodesOpts {
    pub codes: Vec<String>,
    pub accounts: Vec<String>,
}

#[derive(Clone)]
pub struct AccountManager {
    pub db: Db,
    admission: std::sync::Arc<crate::admission::Admission>,
    /// Signalled each time an account is activated.
    pub activated: std::sync::Arc<tokio::sync::Notify>,
}

impl std::fmt::Debug for AccountManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountManager").finish_non_exhaustive()
    }
}

impl AccountManager {
    pub fn new(db: Db) -> Self {
        Self {
            db,
            admission: std::sync::Arc::new(crate::admission::Admission::unrestricted()),
            activated: std::sync::Arc::default(),
        }
    }

    pub fn with_admission(
        mut self,
        admission: std::sync::Arc<crate::admission::Admission>,
    ) -> Self {
        self.admission = admission;
        self
    }

    /// Account-state mutations are admitted per actor like repository
    /// writes; session and token operations are not gated, since a session
    /// is served wherever the account's reads are.
    fn admit(&self, did: &str) -> Result<()> {
        Ok(self.admission.admit_mutation(did)?)
    }

    pub async fn get_account(
        &self,
        handle_or_did: &str,
        flags: Option<AvailabilityFlags>,
    ) -> Result<Option<ActorAccount>> {
        account::get_account(handle_or_did, flags, &self.db).await
    }

    pub async fn get_account_by_email(
        &self,
        email: &str,
        flags: Option<AvailabilityFlags>,
    ) -> Result<Option<ActorAccount>> {
        account::get_account_by_email(email, flags, &self.db).await
    }

    pub async fn is_account_activated(&self, did: &str) -> Result<bool> {
        let account = self
            .get_account(
                did,
                Some(AvailabilityFlags {
                    include_taken_down: None,
                    include_deactivated: Some(true),
                }),
            )
            .await?;
        if let Some(account) = account {
            Ok(account.deactivated_at.is_none())
        } else {
            Ok(false)
        }
    }

    pub async fn get_did_for_actor(
        &self,
        handle_or_did: &str,
        flags: Option<AvailabilityFlags>,
    ) -> Result<Option<String>> {
        match self.get_account(handle_or_did, flags).await {
            Ok(Some(got)) => Ok(Some(got.did)),
            _ => Ok(None),
        }
    }

    pub async fn create_account(&self, opts: CreateAccountOpts) -> Result<(String, String)> {
        self.admit(&opts.did)?;
        let CreateAccountOpts {
            did,
            handle,
            email,
            password,
            repo_cid,
            repo_rev,
            invite_code,
            deactivated,
        } = opts;
        let password_encrypted: Option<String> = match password {
            Some(password) => Some(password::gen_salt_and_hash(password)?),
            None => None,
        };

        let (access_jwt, refresh_jwt) = auth::create_tokens(CreateTokensOpts {
            did: did.clone(),
            service_did: env::var("PDS_SERVICE_DID").unwrap(),
            scope: Some(AuthScope::Access),
            jti: None,
            expires_in_secs: None,
            issued_at: None,
        })?;
        let refresh_payload = auth::decode_refresh_token(refresh_jwt.clone())?;
        let now = rsky_common::now();

        if let Some(invite_code) = invite_code.clone() {
            invite::ensure_invite_is_available(invite_code, &self.db).await?;
        }
        account::register_actor(did.clone(), handle, deactivated, &self.db).await?;
        if let (Some(email), Some(password_encrypted)) = (email, password_encrypted) {
            account::register_account(did.clone(), email, password_encrypted, &self.db).await?;
        }
        invite::record_invite_use(did.clone(), invite_code, now, &self.db).await?;
        auth::store_refresh_token(refresh_payload, None, &self.db).await?;
        repo::update_root(did, repo_cid, repo_rev, &self.db).await?;
        Ok((access_jwt, refresh_jwt))
    }

    pub async fn get_account_admin_status(
        &self,
        did: &str,
    ) -> Result<Option<GetAccountAdminStatusOutput>> {
        account::get_account_admin_status(did, &self.db).await
    }

    /// The root the account database records for `did`, as `(cid, rev)`.
    pub async fn get_repo_root(&self, did: &str) -> Result<Option<(String, String)>> {
        repo::get_root(did, &self.db).await
    }

    pub async fn update_repo_root(&self, did: String, cid: Cid, rev: String) -> Result<()> {
        self.admit(&did)?;
        repo::update_root(did, cid, rev, &self.db).await
    }

    /// The root update the publisher owes after a commit; allowed while the
    /// actor drains, like every other piece of its outstanding work.
    pub async fn update_repo_root_as_worker(
        &self,
        did: String,
        cid: Cid,
        rev: String,
    ) -> Result<()> {
        self.admission.admit_worker(&did)?;
        repo::update_root(did, cid, rev, &self.db).await
    }

    /// Deletes the account and revokes its OAuth sessions, returning how
    /// many OAuth sessions (`token` rows) were revoked.
    pub async fn delete_account(&self, did: &str) -> Result<u64> {
        self.admit(did)?;
        account::delete_account(did, &self.db).await
    }

    /// Applies or reverses a takedown and revokes every refresh token and
    /// OAuth session either way, so reversing a takedown still forces a
    /// fresh login. Returns how many OAuth sessions were revoked.
    pub async fn takedown_account(&self, did: &str, takedown: StatusAttr) -> Result<u64> {
        self.admit(did)?;
        let (_, _, oauth_revoked) = try_join!(
            account::update_account_takedown_status(did, takedown, &self.db),
            auth::revoke_refresh_tokens_by_did(did, &self.db),
            auth::revoke_oauth_tokens_by_did(did, &self.db)
        )?;
        Ok(oauth_revoked)
    }

    // @NOTE should always be paired with a sequenceHandle().
    pub async fn update_handle(&self, did: &str, handle: &str) -> Result<()> {
        self.admit(did)?;
        account::update_handle(did, handle, &self.db).await
    }

    pub async fn deactivate_account(&self, did: &str, delete_after: Option<String>) -> Result<()> {
        self.admit(did)?;
        account::deactivate_account(did, delete_after, &self.db).await
    }

    /// Deactivates the account and, in the same transaction, revokes every
    /// way back in that does not go through a sign-in: OAuth sessions, the
    /// clients they had authorized, and app passwords.
    pub async fn deactivate_account_and_credentials(
        &self,
        did: &str,
        delete_after: Option<String>,
    ) -> Result<()> {
        self.admit(did)?;
        let did = did.to_string();
        let deactivated_at = rsky_common::now();
        self.db
            .tx(move |tx| {
                tx.execute("DELETE FROM token WHERE did = ?1", [&did])?;
                tx.execute("DELETE FROM authorized_client WHERE did = ?1", [&did])?;
                tx.execute("DELETE FROM app_password WHERE did = ?1", [&did])?;
                tx.execute(
                    "UPDATE actor SET \"deactivatedAt\" = ?1, \"deleteAfter\" = ?2 WHERE did = ?3",
                    rusqlite::params![deactivated_at, delete_after, did],
                )?;
                Ok(())
            })
            .await
    }

    pub async fn activate_account(&self, did: &str) -> Result<()> {
        self.admit(did)?;
        account::activate_account(did, &self.db).await?;
        self.activated.notify_one();
        Ok(())
    }

    pub async fn get_account_status(&self, handle_or_did: &str) -> Result<AccountStatus> {
        let got = account::get_account(
            handle_or_did,
            Some(AvailabilityFlags {
                include_deactivated: Some(true),
                include_taken_down: Some(true),
            }),
            &self.db,
        )
        .await?;
        let res = account::format_account_status(got);
        match res.active {
            true => Ok(AccountStatus::Active),
            false => Ok(res.status.expect("Account status not properly formatted.")),
        }
    }

    // Auth
    // ----------
    pub async fn create_session(
        &self,
        did: String,
        app_password: Option<AppPassDescript>,
        is_soft_deleted: bool,
    ) -> Result<(String, String)> {
        let scope = auth::format_scope(app_password.as_ref(), is_soft_deleted);
        let (access_jwt, refresh_jwt) = auth::create_tokens(CreateTokensOpts {
            did,
            service_did: env::var("PDS_SERVICE_DID").unwrap(),
            scope: Some(scope),
            jti: None,
            expires_in_secs: None,
            issued_at: None,
        })?;
        let refresh_payload = auth::decode_refresh_token(refresh_jwt.clone())?;
        auth::store_refresh_token(
            refresh_payload,
            app_password.map(|app_password| app_password.name),
            &self.db,
        )
        .await?;
        Ok((access_jwt, refresh_jwt))
    }

    pub async fn rotate_refresh_token(&self, id: &String) -> Result<Option<(String, String)>> {
        let Some(token) = auth::get_refresh_token(id, &self.db).await? else {
            return Ok(None);
        };
        let system_time = SystemTime::now();
        let dt: DateTime<UtcOffset> = system_time.into();
        let now = format!("{}", dt.format(RFC3339_VARIANT));

        // take the chance to tidy all of a user's expired tokens
        // does not need to be transactional since this is just best-effort
        auth::delete_expired_refresh_tokens(&token.did, now, &self.db).await?;

        // Shorten the refresh token lifespan down from its
        // original expiration time to its revocation grace period.
        let prev_expires_at = from_str_to_micros(&token.expires_at)?;

        const REFRESH_GRACE_MS: i64 = 2 * HOUR as i64;
        let grace_expires_at = dt.timestamp_micros() + REFRESH_GRACE_MS * 1000;

        let expires_at = if grace_expires_at < prev_expires_at {
            grace_expires_at
        } else {
            prev_expires_at
        };

        if expires_at <= dt.timestamp_micros() {
            return Ok(None);
        }

        // Determine the next refresh token id: upon refresh token
        // reuse you always receive a refresh token with the same id.
        let next_id = token.next_id.unwrap_or_else(auth::get_refresh_token_id);

        let (access_jwt, refresh_jwt) = auth::create_tokens(CreateTokensOpts {
            did: token.did,
            service_did: env::var("PDS_SERVICE_DID").unwrap(),
            scope: Some(auth::format_scope(token.app_password.as_ref(), false)),
            jti: Some(next_id.clone()),
            expires_in_secs: None,
            issued_at: None,
        })?;
        let refresh_payload = auth::decode_refresh_token(refresh_jwt.clone())?;
        let rotated = auth::rotate_refresh_token_rows(
            RefreshGracePeriodOpts {
                id: id.clone(),
                expires_at: format_micros(expires_at)?,
                next_id,
            },
            refresh_payload,
            token.app_password.map(|app_password| app_password.name),
            &self.db,
        )
        .await;
        match rotated {
            Ok(()) => Ok(Some((access_jwt, refresh_jwt))),
            Err(e) => match e.downcast_ref() {
                Some(AuthHelperError::ConcurrentRefresh) => {
                    Box::pin(self.rotate_refresh_token(id)).await
                }
                _ => Err(e),
            },
        }
    }

    pub async fn revoke_refresh_token(&self, id: String) -> Result<bool> {
        auth::revoke_refresh_token(id, &self.db).await
    }

    // Invites
    // ----------

    pub async fn create_invite_codes(
        &self,
        to_create: Vec<AccountCodes>,
        use_count: i32,
    ) -> Result<()> {
        invite::create_invite_codes(to_create, use_count, &self.db).await
    }

    pub async fn create_account_invite_codes(
        &self,
        for_account: &str,
        codes: Vec<String>,
        expected_total: usize,
        disabled: bool,
    ) -> Result<Vec<CodeDetail>> {
        invite::create_account_invite_codes(for_account, codes, expected_total, disabled, &self.db)
            .await
    }

    pub async fn get_account_invite_codes(&self, did: &str) -> Result<Vec<CodeDetail>> {
        invite::get_account_invite_codes(did, &self.db).await
    }

    pub async fn get_invited_by_for_accounts(
        &self,
        dids: Vec<String>,
    ) -> Result<BTreeMap<String, CodeDetail>> {
        invite::get_invited_by_for_accounts(dids, &self.db).await
    }

    pub async fn set_account_invites_disabled(&self, did: &str, disabled: bool) -> Result<()> {
        self.admit(did)?;
        invite::set_account_invites_disabled(did, disabled, &self.db).await
    }

    pub async fn disable_invite_codes(&self, opts: DisableInviteCodesOpts) -> Result<()> {
        invite::disable_invite_codes(opts, &self.db).await
    }

    // Passwords
    // ----------

    pub async fn create_app_password(
        &self,
        did: String,
        name: String,
    ) -> Result<CreateAppPasswordOutput> {
        self.admit(&did)?;
        password::create_app_password(did, name, &self.db).await
    }

    pub async fn list_app_passwords(&self, did: &str) -> Result<Vec<(String, String, bool)>> {
        password::list_app_passwords(did, &self.db).await
    }

    pub async fn verify_account_password(&self, did: &str, password_str: &String) -> Result<bool> {
        password::verify_account_password(did, password_str, &self.db).await
    }

    pub async fn verify_app_password(
        &self,
        did: &str,
        password_str: &str,
    ) -> Result<Option<AppPassDescript>> {
        password::verify_app_password(did, password_str, &self.db).await
    }

    pub async fn reset_password(&self, opts: ResetPasswordOpts) -> Result<()> {
        let did = email_token::assert_valid_token_and_find_did(
            EmailTokenPurpose::ResetPassword,
            &opts.token,
            None,
            &self.db,
        )
        .await?;
        self.update_account_password(UpdateAccountPasswordOpts {
            did,
            password: opts.password,
        })
        .await
    }

    pub async fn update_account_password(&self, opts: UpdateAccountPasswordOpts) -> Result<()> {
        self.admit(&opts.did)?;
        let UpdateAccountPasswordOpts { did, .. } = opts;
        let password_encrypted = password::gen_salt_and_hash(opts.password)?;
        try_join!(
            password::update_user_password(
                UpdateUserPasswordOpts {
                    did: did.clone(),
                    password_encrypted
                },
                &self.db
            ),
            email_token::delete_email_token(&did, EmailTokenPurpose::ResetPassword, &self.db),
            auth::revoke_refresh_tokens_by_did(&did, &self.db)
        )?;
        Ok(())
    }

    pub async fn revoke_app_password(&self, did: String, name: String) -> Result<()> {
        self.admit(&did)?;
        try_join!(
            password::delete_app_password(&did, &name, &self.db),
            auth::revoke_app_password_refresh_token(&did, &name, &self.db)
        )?;
        Ok(())
    }

    // Email Tokens
    // ----------
    pub async fn confirm_email(&self, opts: ConfirmEmailOpts<'_>) -> Result<()> {
        self.admit(opts.did)?;
        let ConfirmEmailOpts { did, token } = opts;
        email_token::assert_valid_token(
            did,
            EmailTokenPurpose::ConfirmEmail,
            token,
            None,
            &self.db,
        )
        .await?;
        let now = rsky_common::now();
        try_join!(
            email_token::delete_email_token(did, EmailTokenPurpose::ConfirmEmail, &self.db),
            account::set_email_confirmed_at(did, now, &self.db)
        )?;
        Ok(())
    }

    pub async fn update_email(&self, opts: UpdateEmailOpts) -> Result<()> {
        self.admit(&opts.did)?;
        let UpdateEmailOpts { did, email } = opts;
        try_join!(
            account::update_email(&did, &email, &self.db),
            email_token::delete_all_email_tokens(&did, &self.db)
        )?;
        Ok(())
    }

    pub async fn assert_valid_email_token(
        &self,
        did: &str,
        purpose: EmailTokenPurpose,
        token: &str,
    ) -> Result<()> {
        email_token::assert_valid_token(did, purpose, token, None, &self.db).await
    }

    pub async fn assert_valid_email_token_and_cleanup(
        &self,
        did: &str,
        purpose: EmailTokenPurpose,
        token: &str,
    ) -> Result<()> {
        email_token::assert_valid_token(did, purpose, token, None, &self.db).await?;
        email_token::delete_email_token(did, purpose, &self.db).await
    }

    pub async fn create_email_token(
        &self,
        did: &str,
        purpose: EmailTokenPurpose,
    ) -> Result<String> {
        email_token::create_email_token(did, purpose, &self.db).await
    }

    pub async fn add_revoked_space_credentials(&self, space: &str, jtis: &[String]) -> Result<()> {
        revoked_space_credential::add_revoked_space_credentials(space, jtis, &self.db).await
    }

    pub async fn is_space_credential_revoked(&self, space: &str, jti: &str) -> Result<bool> {
        revoked_space_credential::is_space_credential_revoked(space, jti, &self.db).await
    }
}

pub mod db;
pub mod helpers;
pub mod oauth_store;
pub mod profile;
#[cfg(test)]
pub(crate) mod tests;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AccountManager {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        match req.rocket().state::<AccountManager>() {
            None => Outcome::Error((Status::InternalServerError, ())),
            Some(account_manager) => Outcome::Success(account_manager.clone()),
        }
    }
}
