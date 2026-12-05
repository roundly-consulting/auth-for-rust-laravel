//! Account state and re-authentication (PHP `Actions\Account\*`).

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use passkeys_for_rust_laravel::{RequestOptions, passkeys};
use serde_json::Map;
use two_factor_for_rust_laravel::{TwoFactorError, TwoFactorMethod, two_factor};

use crate::account::{AccountWrite, AuthAccount};
use crate::data::{
    ActorData, CurrentToken, LocaleData, LoginActivityData, NotificationData, ReauthenticationData,
    ReauthenticationProof, SessionContext,
};
use crate::enums::{
    ActivityOutcome, ActivityType, InvalidationReason, NotificationType, OneTimeTokenPurpose, ReauthenticationMethod,
    ThrottleKind,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{
    AccountDisabled, AccountEnabled, AccountLocked, AccountUnlocked, LocaleUpdated, Reauthenticated, RecoveryCodeUsed,
    emit,
};
use crate::guard::GuardConfig;
use crate::internal::{activity, lockout, notify, ott, policy, reauth, sessions, throttle};
use crate::support::same_secret;

/// Disables an account and revokes everything it holds.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisableAccount;

impl DisableAccount {
    /// Disables it.
    ///
    /// # Errors
    ///
    /// A foreign account or an unsaved actor.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        reason: Option<&str>,
        actor: Option<&ModelRef>,
    ) -> Result<()> {
        guard.ensure_owns(account)?;
        let actor = reauth::other_actor(account, actor, None)?;
        let reason = reason.map(|reason| reason.chars().take(255).collect::<String>());
        account
            .write(AccountWrite {
                disabled_at: Some(Some(laravel::now().timestamp())),
                disabled_reason: Some(reason.clone()),
                ..AccountWrite::default()
            })
            .await?;
        sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::AccountDisabled,
            None,
            &SessionContext::default(),
            None,
        )
        .await?;
        emit(AccountDisabled {
            guard: guard.name().to_owned(),
            account: account.reference(),
            reason,
            actor,
        })
        .await
    }
}

/// Enables a disabled account.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnableAccount;

impl EnableAccount {
    /// Enables it.
    ///
    /// # Errors
    ///
    /// A foreign account or an unsaved actor.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        actor: Option<&ModelRef>,
    ) -> Result<()> {
        guard.ensure_owns(account)?;
        let actor = reauth::other_actor(account, actor, None)?;
        account
            .write(AccountWrite {
                disabled_at: Some(None),
                disabled_reason: Some(None),
                ..AccountWrite::default()
            })
            .await?;
        emit(AccountEnabled {
            guard: guard.name().to_owned(),
            account: account.reference(),
            actor,
        })
        .await
    }
}

/// Hard-locks an account.
#[derive(Debug, Clone, Copy, Default)]
pub struct LockAccount;

impl LockAccount {
    /// Until when it is locked.
    ///
    /// # Errors
    ///
    /// A foreign account or an unsaved actor.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        seconds: Option<i64>,
        actor: Option<&ModelRef>,
    ) -> Result<Timestamp> {
        guard.ensure_owns(account)?;
        let actor = reauth::other_actor(account, actor, None)?;
        let data = NotificationData::new(guard.name()).actor(actor.as_ref().map(ActorData::of));
        let until = crate::support::after(seconds.unwrap_or(guard.settings().lockout.duration).max(1));
        account
            .write(AccountWrite {
                locked_until: Some(Some(until)),
                failed_login_count: Some(0),
                ..AccountWrite::default()
            })
            .await?;
        emit(AccountLocked {
            guard: guard.name().to_owned(),
            account: account.reference(),
            until,
            actor,
        })
        .await?;
        notify::send(guard, NotificationType::AccountLocked, account, data).await?;
        Ok(until)
    }
}

/// Lifts a lock.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnlockAccount;

impl UnlockAccount {
    /// Unlocks it.
    ///
    /// # Errors
    ///
    /// A foreign account or an unsaved actor.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        actor: Option<&ModelRef>,
    ) -> Result<()> {
        guard.ensure_owns(account)?;
        let actor = reauth::other_actor(account, actor, None)?;
        account
            .write(AccountWrite {
                locked_until: Some(None),
                failed_login_count: Some(0),
                ..AccountWrite::default()
            })
            .await?;
        emit(AccountUnlocked {
            guard: guard.name().to_owned(),
            account: account.reference(),
            actor,
        })
        .await
    }
}

/// Stores the account's locale and timezone.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdateLocale;

impl UpdateLocale {
    /// Updates them.
    ///
    /// # Errors
    ///
    /// A 422 for an unsupported locale or an unknown timezone.
    pub async fn execute(&self, guard: &GuardConfig, account: &mut dyn AuthAccount, data: &LocaleData) -> Result<()> {
        guard.ensure_owns(account)?;
        let mut errors = Vec::new();
        if let Some(locale) = &data.locale
            && !policy::is_supported_locale(guard, locale)
        {
            errors.push(("locale".to_owned(), vec![policy::locale_message()]));
        }
        if let Some(timezone) = &data.timezone
            && !crate::support::is_timezone(timezone)
        {
            errors.push(("timezone".to_owned(), vec![policy::timezone_message()]));
        }
        if !errors.is_empty() {
            return Err(AuthenticationError::Validation { errors });
        }
        let timezones = guard.settings().locale.timezone;
        let mut write = AccountWrite::default();
        if data.updates_locale {
            write.locale = Some(data.locale.clone());
        }
        if data.updates_timezone || !timezones {
            write.timezone = Some(if timezones { data.timezone.clone() } else { None });
        }
        if write.locale.is_some() || write.timezone.is_some() {
            account.write(write).await?;
        }
        emit(LocaleUpdated {
            guard: guard.name().to_owned(),
            account: account.reference(),
            locale: account.locale(),
            timezone: account.timezone(),
        })
        .await
    }
}

/// Requires a recent re-authentication of the session.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnsureRecentlyAuthenticated;

impl EnsureRecentlyAuthenticated {
    /// Passes, or fails with `ReauthenticationRequired` and the methods to use.
    ///
    /// # Errors
    ///
    /// `ReauthenticationRequired`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        current: &CurrentToken,
        account: &dyn AuthAccount,
        seconds: Option<i64>,
    ) -> Result<()> {
        reauth::ensure_recent(guard, current, account, seconds).await
    }
}

/// Mails a re-authentication code to an account without a password or second factor.
#[derive(Debug, Clone, Copy, Default)]
pub struct SendReauthenticationCode;

impl SendReauthenticationCode {
    /// Sends the code.
    ///
    /// # Errors
    ///
    /// `FactorNotAllowed`, `TooManyAttempts`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &dyn AuthAccount,
        context: &SessionContext,
    ) -> Result<()> {
        guard.ensure_owns(account)?;
        if !reauth::available(guard, account)
            .await?
            .contains(&ReauthenticationMethod::EmailOtp)
        {
            return Err(AuthenticationError::FactorNotAllowed);
        }
        let email = account.email().unwrap_or_default();
        throttle::attempt(
            guard,
            &[ThrottleKind::EmailRequestAccount],
            Some(&email),
            context,
            Some(ActivityType::Reauthentication),
        )
        .await?;
        let secret = ott::issue(
            guard,
            account,
            OneTimeTokenPurpose::Reauthentication,
            &email,
            context,
            Map::new(),
        )
        .await?;
        notify::send(
            guard,
            NotificationType::EmailOtp,
            account,
            NotificationData::new(guard.name())
                .code(secret.code.clone().unwrap_or_default())
                .expires_at(secret.record.expires_at),
        )
        .await
    }
}

/// Starts a passkey re-authentication, bound to the session.
#[derive(Debug, Clone, Copy, Default)]
pub struct BeginPasskeyReauthentication;

impl BeginPasskeyReauthentication {
    /// The options for `navigator.credentials.get()`.
    ///
    /// # Errors
    ///
    /// `FactorNotAllowed`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &dyn AuthAccount,
        current: &CurrentToken,
    ) -> Result<RequestOptions> {
        guard.ensure_owns(account)?;
        if !reauth::available(guard, account)
            .await?
            .contains(&ReauthenticationMethod::Passkey)
        {
            return Err(AuthenticationError::FactorNotAllowed);
        }
        let user = account.passkey_user().ok_or(AuthenticationError::FactorNotAllowed)?;
        let options = passkeys()
            .await?
            .authentication_options(
                Some(user),
                passkeys_for_rust_laravel::AuthenticationOptionsOverrides::default(),
            )
            .await?;
        reauth::bind_ceremony(
            guard.name(),
            current.session_key(),
            &options.ceremony_id,
            guard.settings().challenge.ttl,
        )
        .await?;
        Ok(options)
    }
}

/// Proves the session's owner again (password, TOTP, recovery code, passkey or email code).
#[derive(Debug, Clone, Copy, Default)]
pub struct Reauthenticate;

impl Reauthenticate {
    /// Until when the proof holds.
    ///
    /// # Errors
    ///
    /// `AccountLocked`, `FactorNotAllowed`, `InvalidCredentials`, `InvalidCode`,
    /// `TooManyAttempts`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        data: &ReauthenticationData,
    ) -> Result<Timestamp> {
        guard.ensure_owns(account)?;
        let session_key = data.current.session_key().to_owned();
        throttle::attempt(
            guard,
            &[ThrottleKind::Reauthentication],
            Some(&session_key),
            &data.context,
            Some(ActivityType::Reauthentication),
        )
        .await?;
        let mut recovery_codes_left = None;
        let outcome = self.prove(guard, account, data, &mut recovery_codes_left).await;
        let wrong = matches!(&outcome, Err(Wrong::Factor(_)));
        if !wrong {
            throttle::release(
                guard,
                &[ThrottleKind::Reauthentication],
                Some(&session_key),
                data.context.ip_address.as_deref(),
            )
            .await?;
        }
        let proven = match outcome {
            Ok(proven) => proven,
            Err(Wrong::Factor(error) | Wrong::Other(error)) => return Err(error),
        };
        let now = laravel::now().timestamp();
        let settings = guard.settings();
        reauth::put(
            guard.name(),
            &session_key,
            &ReauthenticationProof {
                method: proven,
                at: now,
            },
            settings.reauthentication.timeout.max(settings.tokens.refresh_ttl),
        )
        .await?;
        throttle::clear(guard, ThrottleKind::Reauthentication, Some(&session_key), None).await?;
        activity::record(
            guard,
            LoginActivityData::new(
                guard.name(),
                ActivityType::Reauthentication,
                ActivityOutcome::Succeeded,
                &data.context,
            )
            .method(proven.as_str())
            .account(Some(&*account))
            .session_id(data.current.session_id.clone()),
        )
        .await?;
        emit(Reauthenticated {
            guard: guard.name().to_owned(),
            account: account.reference(),
            method: proven,
        })
        .await?;
        announce_recovery_code(guard, account, proven, recovery_codes_left).await?;
        Ok(crate::support::after(settings.reauthentication.timeout))
    }

    async fn prove(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        data: &ReauthenticationData,
        recovery_codes_left: &mut Option<u64>,
    ) -> std::result::Result<ReauthenticationMethod, Wrong> {
        if account.is_locked() {
            return Err(Wrong::Other(AuthenticationError::account_locked(
                lockout::seconds_remaining(account),
            )));
        }
        let available = reauth::available(guard, account).await.map_err(Wrong::Other)?;
        if !available.contains(&data.method) {
            return Err(Wrong::Other(AuthenticationError::FactorNotAllowed));
        }
        let verified = match verify(guard, account, data, recovery_codes_left).await {
            Ok(verified) => verified,
            Err(error @ AuthenticationError::InvalidCode { .. }) => {
                record_failure(guard, account, data).await.map_err(Wrong::Other)?;
                return Err(Wrong::Factor(error));
            }
            Err(error) => return Err(Wrong::Other(error)),
        };
        let Some(proven) = verified else {
            record_failure(guard, account, data).await.map_err(Wrong::Other)?;
            return Err(Wrong::Factor(if data.method == ReauthenticationMethod::Password {
                AuthenticationError::InvalidCredentials
            } else {
                AuthenticationError::InvalidCode { attempts_left: None }
            }));
        };
        if !available.contains(&proven) {
            record_failure(guard, account, data).await.map_err(Wrong::Other)?;
            announce_recovery_code(guard, account, proven, *recovery_codes_left)
                .await
                .map_err(Wrong::Other)?;
            return Err(Wrong::Factor(AuthenticationError::FactorNotAllowed));
        }
        Ok(proven)
    }
}

enum Wrong {
    Factor(AuthenticationError),
    Other(AuthenticationError),
}

async fn verify(
    guard: &GuardConfig,
    account: &mut dyn AuthAccount,
    data: &ReauthenticationData,
    recovery_codes_left: &mut Option<u64>,
) -> Result<Option<ReauthenticationMethod>> {
    let verified = match data.method {
        ReauthenticationMethod::Password => {
            let hash = account.password_hash().filter(|hash| !hash.as_str().is_empty());
            let real = hash.is_some();
            crate::support::check_login(data.password.as_deref().unwrap_or_default(), hash.as_ref()).await && real
        }
        ReauthenticationMethod::Totp | ReauthenticationMethod::RecoveryCode => {
            let user = account.two_factor().ok_or(AuthenticationError::FactorNotAllowed)?;
            let api = two_factor().await?;
            let result = match api
                .for_user(user)
                .attempt(data.code.as_deref().unwrap_or_default())
                .await
            {
                Ok(result) => result,
                Err(TwoFactorError::RateLimited {
                    seconds_until_available,
                }) => {
                    return Err(AuthenticationError::too_many_attempts(seconds_until_available));
                }
                Err(error) => return Err(error.into()),
            };
            if result.verified && result.method == Some(TwoFactorMethod::RecoveryCode) {
                *recovery_codes_left = Some(u64::try_from(result.remaining_recovery_codes).unwrap_or(0));
            }
            result.verified
        }
        ReauthenticationMethod::Passkey => {
            let ceremony = reauth::pull_ceremony(guard.name(), data.current.session_key()).await?;
            match (&data.assertion, ceremony) {
                (Some(assertion), Some(ceremony))
                    if same_secret(&ceremony, assertion.ceremony_id.as_deref().unwrap_or_default()) =>
                {
                    let user = account.passkey_user().ok_or(AuthenticationError::FactorNotAllowed)?;
                    let expectation = passkeys_for_rust_laravel::AuthenticationExpectation::for_user(user);
                    match passkeys().await?.authenticate(assertion, Some(&expectation)).await {
                        Ok(_) => true,
                        Err(error) if super::login::is_ceremony_failure(&error) => false,
                        Err(error) => return Err(error.into()),
                    }
                }
                _ => false,
            }
        }
        ReauthenticationMethod::EmailOtp => {
            let redeemed = ott::verify_code(
                guard,
                OneTimeTokenPurpose::Reauthentication,
                &account.email().unwrap_or_default(),
                data.code.as_deref().unwrap_or_default(),
                true,
            )
            .await?;
            redeemed.account.key() == account.key()
        }
    };
    if !verified {
        return Ok(None);
    }
    Ok(Some(match data.method {
        ReauthenticationMethod::Totp | ReauthenticationMethod::RecoveryCode => {
            if recovery_codes_left.is_some() {
                ReauthenticationMethod::RecoveryCode
            } else {
                ReauthenticationMethod::Totp
            }
        }
        other => other,
    }))
}

async fn record_failure(guard: &GuardConfig, account: &dyn AuthAccount, data: &ReauthenticationData) -> Result<()> {
    activity::record(
        guard,
        LoginActivityData::new(
            guard.name(),
            ActivityType::Reauthentication,
            ActivityOutcome::FailedFactor,
            &data.context,
        )
        .method(data.method.as_str())
        .account(Some(account))
        .session_id(data.current.session_id.clone()),
    )
    .await?;
    Ok(())
}

async fn announce_recovery_code(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    proven: ReauthenticationMethod,
    left: Option<u64>,
) -> Result<()> {
    if proven != ReauthenticationMethod::RecoveryCode {
        return Ok(());
    }
    let remaining = left.unwrap_or(0);
    emit(RecoveryCodeUsed {
        guard: guard.name().to_owned(),
        account: account.reference(),
        remaining,
    })
    .await?;
    notify::send(
        guard,
        NotificationType::RecoveryCodeUsed,
        account,
        NotificationData::new(guard.name()).replace("remaining", remaining.to_string()),
    )
    .await
}
