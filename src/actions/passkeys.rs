//! Passkeys of a signed-in account (PHP `Actions\Passkeys\*`).

use package_toolkit_for_rust_laravel::reference::ModelRef;
use passkeys_for_rust_laravel::{
    CreationOptions, Passkey, PasskeyUser, RegistrationOptionsOverrides, RegistrationResponse, passkeys,
};

use crate::account::AuthAccount;
use crate::config::GuardSettings;
use crate::data::{ActorData, CurrentToken, NotificationData, RegisteredPasskeyData, SessionContext, TokenPair};
use crate::enums::{InvalidationReason, LoginMethod, NotificationType, PasskeyMode, PasskeySecondFactor};
use crate::error::{AuthenticationError, Result};
use crate::events::{PasskeyAdded, PasskeyRemoved, emit};
use crate::guard::GuardConfig;
use crate::internal::{notify, reauth, sessions};

fn user(account: &dyn AuthAccount) -> Result<&dyn PasskeyUser> {
    account
        .passkey_user()
        .ok_or_else(|| AuthenticationError::misconfigured("The account model does not use passkeys."))
}

fn ensure_enabled(guard: &GuardConfig) -> Result<()> {
    if guard.settings().passkeys.mode == PasskeyMode::Off {
        Err(AuthenticationError::LoginMethodDisabled)
    } else {
        Ok(())
    }
}

/// Starts a passkey registration.
#[derive(Debug, Clone, Copy, Default)]
pub struct BeginPasskeyRegistration;

impl BeginPasskeyRegistration {
    /// The options for `navigator.credentials.create()`.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled` when passkeys are off.
    pub async fn execute(&self, guard: &GuardConfig, account: &dyn AuthAccount) -> Result<CreationOptions> {
        guard.ensure_owns(account)?;
        ensure_enabled(guard)?;
        Ok(passkeys()
            .await?
            .registration_options(user(account)?, RegistrationOptionsOverrides::default())
            .await?)
    }
}

/// The account's passkeys.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListPasskeys;

impl ListPasskeys {
    /// Them.
    ///
    /// # Errors
    ///
    /// A foreign account.
    pub async fn execute(&self, guard: &GuardConfig, account: &dyn AuthAccount) -> Result<Vec<Passkey>> {
        guard.ensure_owns(account)?;
        Ok(passkeys().await?.list(user(account)?).await?)
    }
}

/// Finishes a passkey registration.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegisterPasskey;

impl RegisterPasskey {
    /// The passkey, and the kept session's new tokens.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `PasskeyRegistrationFailed`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        response: &RegistrationResponse,
        name: Option<&str>,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
    ) -> Result<RegisteredPasskeyData> {
        guard.ensure_owns(account)?;
        ensure_enabled(guard)?;
        let name = SessionContext::clean(name);
        let passkey = match passkeys()
            .await?
            .register(user(account)?, response, name.as_deref())
            .await
        {
            Ok(passkey) => passkey,
            Err(error) if super::login::is_ceremony_failure(&error) => {
                return Err(AuthenticationError::PasskeyRegistrationFailed);
            }
            Err(error) => return Err(error.into()),
        };
        emit(PasskeyAdded {
            guard: guard.name().to_owned(),
            account: account.reference(),
            passkey_id: passkey.id,
        })
        .await?;
        notify::send(
            guard,
            NotificationType::PasskeyAdded,
            account,
            NotificationData::new(guard.name()),
        )
        .await?;
        let context = context.cloned().unwrap_or_default();
        let tokens = sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::PasskeyChanged,
            current,
            &context,
            None,
        )
        .await?
        .tokens;
        Ok(RegisteredPasskeyData { passkey, tokens })
    }
}

/// Renames a passkey.
#[derive(Debug, Clone, Copy, Default)]
pub struct RenamePasskey;

impl RenamePasskey {
    /// The renamed passkey.
    ///
    /// # Errors
    ///
    /// `PasskeyNotFound`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &dyn AuthAccount,
        passkey_id: i64,
        name: &str,
    ) -> Result<Passkey> {
        guard.ensure_owns(account)?;
        let api = passkeys().await?;
        let user = user(account)?;
        if api.find(user, passkey_id).await?.is_none() {
            return Err(AuthenticationError::PasskeyNotFound);
        }
        let name = SessionContext::clean(Some(name)).unwrap_or_default();
        Ok(api.rename(user, passkey_id, &name).await?)
    }
}

/// Removes a passkey, refusing the last one when the account needs it to sign in.
#[derive(Debug, Clone, Copy, Default)]
pub struct RemovePasskey;

impl RemovePasskey {
    /// The kept session's new tokens.
    ///
    /// # Errors
    ///
    /// `PasskeyNotFound`, `LastCredential`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        passkey_id: i64,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
        actor: Option<&ModelRef>,
    ) -> Result<Option<TokenPair>> {
        guard.ensure_owns(account)?;
        let actor = reauth::other_actor(account, actor, current)?;
        let data = NotificationData::new(guard.name()).actor(actor.as_ref().map(ActorData::of));
        let mut failure: Option<AuthenticationError> = None;
        let removed = {
            let account: &dyn AuthAccount = account;
            laravel::db::transaction(async |_| match remove(guard, account, passkey_id).await {
                Ok(()) => Ok(()),
                Err(error) => {
                    failure = Some(error);
                    Err(laravel::Error::msg("passkey removal rolled back"))
                }
            })
            .await
        };
        if let Err(error) = removed {
            return Err(failure.unwrap_or(AuthenticationError::Framework(error)));
        }
        emit(PasskeyRemoved {
            guard: guard.name().to_owned(),
            account: account.reference(),
            passkey_id,
            actor,
        })
        .await?;
        notify::send(guard, NotificationType::PasskeyRemoved, account, data).await?;
        let context = context.cloned().unwrap_or_default();
        Ok(sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::PasskeyChanged,
            current,
            &context,
            None,
        )
        .await?
        .tokens)
    }
}

async fn remove(guard: &GuardConfig, account: &dyn AuthAccount, passkey_id: i64) -> Result<()> {
    guard.accounts.lock(account.key()).await?;
    let api = passkeys().await?;
    let user = user(account)?;
    if api.find(user, passkey_id).await?.is_none() {
        return Err(AuthenticationError::PasskeyNotFound);
    }
    if api.count(user).await? <= 1 && last_one_is_needed(guard.settings(), account) {
        return Err(AuthenticationError::LastCredential);
    }
    api.revoke(user, passkey_id).await?;
    Ok(())
}

fn last_one_is_needed(settings: &GuardSettings, account: &dyn AuthAccount) -> bool {
    let other_way_in = (settings.login_method_enabled(LoginMethod::Password) && account.has_password())
        || settings.login_method_enabled(LoginMethod::MagicLink)
        || settings.login_method_enabled(LoginMethod::EmailOtp);
    !other_way_in
        || settings.passkeys.mode == PasskeyMode::Required
        || settings.passkeys.second_factor == PasskeySecondFactor::Required
}
