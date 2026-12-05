//! Passwords (PHP `Actions\Passwords\*`).

use package_toolkit_for_rust_laravel::database::query;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde_json::Map;

use crate::account::{AccountWrite, AuthAccount};
use crate::data::{
    ActorData, ChangePasswordData, LoginActivityData, LoginResult, NotificationData, PasswordResetData, SessionContext,
    TokenPair,
};
use crate::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, InvalidationReason, LoginMethod, NotificationType,
    OneTimeTokenPurpose, SensitiveAction, ThrottleKind, UrlKind,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{PasswordChanged, PasswordReset, PasswordResetRequested, emit};
use crate::guard::GuardConfig;
use crate::internal::{activity, login, notify, ott, policy, reauth, sessions, throttle};
use crate::models::{Digest, OneTimeToken};
use crate::support::{hasher, mail::line};

async fn write_password(account: &mut dyn AuthAccount, password: &str) -> Result<()> {
    let hash = laravel::hash::make(password).await?;
    account
        .write(AccountWrite {
            password: Some(Some(hash)),
            password_changed_at: Some(Some(laravel::now().timestamp())),
            ..AccountWrite::default()
        })
        .await
}

async fn verify_password(account: &dyn AuthAccount, password: &str) -> bool {
    let hash = account.password_hash().filter(|hash| !hash.as_str().is_empty());
    let real = hash.is_some();
    crate::support::check_login(password, hash.as_ref()).await && real
}

/// Checks a password against the guard's policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct ValidatePasswordPolicy;

impl ValidatePasswordPolicy {
    /// Passes, or fails with a 422 on `password`.
    ///
    /// # Errors
    ///
    /// The policy's messages; `BreachCheckUnavailable` never escapes (it is a message).
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        password: &str,
        account: Option<&dyn AuthAccount>,
        email: Option<&str>,
    ) -> Result<()> {
        let email = email
            .map(str::to_owned)
            .or_else(|| account.and_then(AuthAccount::email));
        policy::ensure_password(guard, password, email.as_deref()).await
    }

    /// The policy's messages, empty when the password passes.
    ///
    /// # Errors
    ///
    /// A breach-check failure other than unavailability.
    pub async fn messages(&self, guard: &GuardConfig, password: &str, email: Option<&str>) -> Result<Vec<String>> {
        policy::password_errors(guard, password, email).await
    }
}

/// Sets a password for the account (an admin action or a host flow).
#[derive(Debug, Clone, Copy, Default)]
pub struct SetPassword;

impl SetPassword {
    /// Sets it and invalidates sessions for `reason`.
    ///
    /// # Errors
    ///
    /// The policy's 422, a foreign account or an unsaved actor.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        password: &str,
        reason: InvalidationReason,
        actor: Option<&ModelRef>,
    ) -> Result<()> {
        guard.ensure_owns(account)?;
        let actor = reauth::other_actor(account, actor, None)?;
        let data = NotificationData::new(guard.name()).actor(actor.as_ref().map(ActorData::of));
        policy::ensure_password(guard, password, account.email().as_deref()).await?;
        write_password(account, password).await?;
        sessions::invalidate_account_tokens(guard, account, reason, None, &SessionContext::default(), None).await?;
        // Committed: a failing listener, mail or activity row is reported, not answered.
        crate::internal::settle(
            async {
                emit(PasswordChanged {
                    guard: guard.name().to_owned(),
                    account: account.reference(),
                    actor,
                })
                .await?;
                notify::send(guard, NotificationType::PasswordChanged, account, data).await
            }
            .await,
        );
        Ok(())
    }
}

/// Changes the signed-in account's password.
#[derive(Debug, Clone, Copy, Default)]
pub struct ChangePassword;

impl ChangePassword {
    /// The kept session's new tokens, when the guard keeps it.
    ///
    /// # Errors
    ///
    /// A 422 for a wrong current password, a reused or weak new one; `ReauthenticationRequired`
    /// when setting a first password needs it; `TooManyAttempts`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        data: &ChangePasswordData,
    ) -> Result<Option<TokenPair>> {
        guard.ensure_owns(account)?;
        if !guard.settings().passwords.change_enabled {
            return Err(AuthenticationError::LoginMethodDisabled);
        }
        let session_key = data.current.session_key().to_owned();
        throttle::attempt(
            guard,
            &[ThrottleKind::Reauthentication],
            Some(&session_key),
            &data.context,
            Some(ActivityType::Reauthentication),
        )
        .await?;
        if account.has_password()
            && !verify_password(account, data.current_password.as_deref().unwrap_or_default()).await
        {
            return Err(AuthenticationError::invalid(
                "current_password",
                line("validation.password.current_incorrect", &[]),
            ));
        }
        throttle::release(
            guard,
            &[ThrottleKind::Reauthentication],
            Some(&session_key),
            data.context.ip_address.as_deref(),
        )
        .await?;
        if account.has_password() {
            if verify_password(account, &data.new_password).await {
                return Err(AuthenticationError::invalid(
                    "password",
                    line("validation.password.reused", &[]),
                ));
            }
        } else {
            reauth::gate(guard, SensitiveAction::SetPassword, &data.current, account).await?;
        }
        policy::ensure_password(guard, &data.new_password, account.email().as_deref()).await?;
        write_password(account, &data.new_password).await?;
        let tokens = sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::PasswordChanged,
            Some(&data.current),
            &data.context,
            None,
        )
        .await?
        .tokens;
        // Committed: a failing listener, mail or activity row is reported, not answered.
        crate::internal::settle(
            async {
                emit(PasswordChanged {
                    guard: guard.name().to_owned(),
                    account: account.reference(),
                    actor: None,
                })
                .await?;
                notify::send(
                    guard,
                    NotificationType::PasswordChanged,
                    account,
                    NotificationData::new(guard.name()),
                )
                .await?;
                Ok(())
            }
            .await,
        );
        Ok(tokens)
    }
}

/// Mails a reset link (silently nothing for unknown or disabled addresses).
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestPasswordReset;

impl RequestPasswordReset {
    /// Sends the link.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TooManyAttempts`.
    pub async fn execute(&self, guard: &GuardConfig, email: &str, context: &SessionContext) -> Result<()> {
        if !guard.settings().password_reset_enabled() {
            return Err(AuthenticationError::LoginMethodDisabled);
        }
        let kinds = [
            ThrottleKind::EmailRequest,
            ThrottleKind::EmailRequestIp,
            ThrottleKind::EmailRequestAccount,
        ];
        throttle::attempt(
            guard,
            &kinds,
            Some(email),
            context,
            Some(ActivityType::PasswordResetRequest),
        )
        .await?;
        let account = guard.find_by_email(email, false).await?;
        let known = account.as_ref().is_some_and(|account| !account.is_disabled());
        activity::record(
            guard,
            LoginActivityData::new(
                guard.name(),
                ActivityType::PasswordResetRequest,
                if known {
                    ActivityOutcome::Succeeded
                } else {
                    ActivityOutcome::FailedCredentials
                },
                context,
            )
            .account(account.as_deref())
            .identifier(Some(email)),
        )
        .await?;
        let Some(account) = account.filter(|_| known) else {
            return Ok(());
        };
        let address = account.email().unwrap_or_default();
        let secret = ott::issue(
            guard,
            account.as_ref(),
            OneTimeTokenPurpose::PasswordReset,
            &address,
            context,
            Map::new(),
        )
        .await?;
        notify::send(
            guard,
            NotificationType::ResetPassword,
            account.as_ref(),
            NotificationData::new(guard.name())
                .url(guard.url(
                    UrlKind::ResetPassword,
                    secret.token.as_deref().unwrap_or_default(),
                    Some(&address),
                ))
                .expires_at(secret.record.expires_at),
        )
        .await?;
        emit(PasswordResetRequested {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await
    }
}

/// Resets a password with a mailed link.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResetPassword;

impl ResetPassword {
    /// The login, when the guard signs in after a reset.
    ///
    /// # Errors
    ///
    /// `InvalidOneTimeToken`, the policy's 422, `TooManyAttempts`.
    #[allow(clippy::too_many_lines, reason = "one PHP action, step by step")]
    pub async fn execute(&self, guard: &GuardConfig, data: &PasswordResetData) -> Result<Option<LoginResult>> {
        if !guard.settings().password_reset_enabled() {
            return Err(AuthenticationError::LoginMethodDisabled);
        }
        throttle::attempt(
            guard,
            &[ThrottleKind::LoginIp],
            None,
            &data.context,
            Some(ActivityType::PasswordReset),
        )
        .await?;
        let purpose = OneTimeTokenPurpose::PasswordReset;
        let pending = query::<OneTimeToken>()
            .filter(OneTimeToken::live())
            .filter(OneTimeToken::for_purpose(guard.name(), purpose))
            .filter(OneTimeToken::token_hash.eq(Some(Digest::new(hasher::link(
                guard.name(),
                purpose.as_str(),
                &data.token,
            )?))))
            .filter(OneTimeToken::usable())
            .first()
            .await?;
        let Some(pending) = pending else {
            return Err(fail(guard, data).await);
        };
        if let Err(error) = policy::ensure_password(guard, &data.password, Some(&pending.email)).await {
            throttle::release(
                guard,
                &[ThrottleKind::LoginIp],
                None,
                data.context.ip_address.as_deref(),
            )
            .await?;
            return Err(error);
        }
        let mut account = match ott::consume(guard, purpose, &data.token, Some(&data.context)).await {
            Ok(redeemed) => redeemed.account,
            Err(AuthenticationError::InvalidOneTimeToken) => return Err(fail(guard, data).await),
            Err(error) => return Err(error),
        };
        throttle::release(
            guard,
            &[ThrottleKind::LoginIp],
            None,
            data.context.ip_address.as_deref(),
        )
        .await?;
        write_password(account.as_mut(), &data.password).await?;
        if !account.has_verified_email() {
            account
                .write(AccountWrite {
                    email_verified_at: Some(Some(laravel::now().timestamp())),
                    ..AccountWrite::default()
                })
                .await?;
        }
        if guard.settings().lockout.reset_unlocks && account.is_locked() {
            account
                .write(AccountWrite {
                    locked_until: Some(None),
                    failed_login_count: Some(0),
                    ..AccountWrite::default()
                })
                .await?;
        }
        sessions::invalidate_account_tokens(
            guard,
            account.as_mut(),
            InvalidationReason::PasswordReset,
            None,
            &data.context,
            None,
        )
        .await?;
        // Committed: a failing listener, mail or activity row is reported, not answered.
        crate::internal::settle(
            async {
                emit(PasswordReset {
                    guard: guard.name().to_owned(),
                    account: account.reference(),
                })
                .await?;
                notify::send(
                    guard,
                    NotificationType::PasswordChanged,
                    account.as_ref(),
                    NotificationData::new(guard.name()),
                )
                .await?;
                activity::record(
                    guard,
                    LoginActivityData::new(
                        guard.name(),
                        ActivityType::PasswordReset,
                        ActivityOutcome::Succeeded,
                        &data.context,
                    )
                    .account(Some(account.as_ref())),
                )
                .await?;
                Ok(())
            }
            .await,
        );
        if !guard.settings().passwords.reset.login_after {
            return Ok(None);
        }
        Ok(Some(
            login::complete_first_factor(
                guard,
                account,
                LoginMethod::PasswordReset,
                &data.context,
                vec![AuthMethodReference::Email],
                None,
            )
            .await?,
        ))
    }
}

async fn fail(guard: &GuardConfig, data: &PasswordResetData) -> AuthenticationError {
    match activity::record(
        guard,
        LoginActivityData::new(
            guard.name(),
            ActivityType::PasswordReset,
            ActivityOutcome::FailedToken,
            &data.context,
        ),
    )
    .await
    {
        Ok(_) => AuthenticationError::InvalidOneTimeToken,
        Err(error) => error,
    }
}
