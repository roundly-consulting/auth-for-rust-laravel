//! First factors (PHP `Actions\Login\*`).

use passkeys_for_rust_laravel::{
    AuthenticationExpectation, AuthenticationOptionsOverrides, AuthenticationResponse, PasskeysError, RequestOptions,
    UserVerification, passkeys,
};
use serde_json::Map;

use crate::account::AuthAccount;
use crate::data::{LoginActivityData, LoginResult, NotificationData, PasswordCredentials, SessionContext};
use crate::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, LoginMethod, NotificationType, OneTimeTokenPurpose,
    ThrottleKind, UrlKind,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{EmailOtpRequested, LoginFailed, MagicLinkRequested, emit};
use crate::guard::GuardConfig;
use crate::internal::{activity, lockout, login, notify, ott, throttle};

fn ensure_enabled(guard: &GuardConfig, method: LoginMethod) -> Result<()> {
    if guard.settings().login_method_enabled(method) {
        Ok(())
    } else {
        Err(AuthenticationError::LoginMethodDisabled)
    }
}

/// Whether a passkeys failure is the ceremony failing (not the database or configuration).
pub(crate) fn is_ceremony_failure(error: &PasskeysError) -> bool {
    !matches!(
        error,
        PasskeysError::Framework(_) | PasskeysError::InvalidConfiguration(_)
    )
}

/// Signs in with an identifier and password.
#[derive(Debug, Clone, Copy, Default)]
pub struct AttemptPasswordLogin;

impl AttemptPasswordLogin {
    /// Tokens, or a challenge.
    ///
    /// # Errors
    ///
    /// `InvalidCredentials` (uniform for unknown accounts, wrong passwords and locked accounts),
    /// `TooManyAttempts`, and the account checks.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        credentials: &PasswordCredentials,
        context: &SessionContext,
    ) -> Result<LoginResult> {
        ensure_enabled(guard, LoginMethod::Password)?;
        let kinds = [ThrottleKind::Login, ThrottleKind::LoginIp, ThrottleKind::LoginAccount];
        throttle::attempt(
            guard,
            &kinds,
            Some(&credentials.identifier),
            context,
            Some(ActivityType::PasswordLogin),
        )
        .await?;
        let mut account = guard.find_for_login(&credentials.identifier).await?;
        let account_bucket = take_account_bucket(guard, account.as_deref(), &kinds, credentials, context).await?;
        if let Some(found) = &account
            && found.is_locked()
        {
            crate::support::check_login(&credentials.password, None).await;
            fail(guard, account.as_deref(), context, credentials, ActivityOutcome::Locked).await?;
            return Err(AuthenticationError::InvalidCredentials);
        }
        let hash = account.as_ref().and_then(|account| account.password_hash());
        let valid = crate::support::check_login(&credentials.password, hash.as_ref()).await;
        if let Some(found) = account.as_mut() {
            // Re-read the lock alone (PHP `lockedMeanwhile`): the token version and the hash stay
            // the ones checked, so a reset that commits while this hashes still revokes the session.
            found.reload_lock().await?;
            if found.is_locked() {
                fail(guard, account.as_deref(), context, credentials, ActivityOutcome::Locked).await?;
                return Err(AuthenticationError::InvalidCredentials);
            }
        }
        let Some(found) = account.filter(|_| valid) else {
            if let Some(mut found) = guard.find_for_login(&credentials.identifier).await? {
                lockout::record_failure(guard, found.as_mut()).await?;
                fail(
                    guard,
                    Some(found.as_ref()),
                    context,
                    credentials,
                    ActivityOutcome::FailedCredentials,
                )
                .await?;
            } else {
                fail(guard, None, context, credentials, ActivityOutcome::FailedCredentials).await?;
            }
            return Err(AuthenticationError::InvalidCredentials);
        };
        let result = login::complete_first_factor(
            guard,
            found,
            LoginMethod::Password,
            context,
            vec![AuthMethodReference::Pwd],
            Some(credentials),
        )
        .await;
        match result {
            Err(AuthenticationError::InvalidCredentials) => Err(AuthenticationError::InvalidCredentials),
            Err(error) if error.code().is_some() => {
                throttle::release(
                    guard,
                    &kinds,
                    Some(&credentials.identifier),
                    context.ip_address.as_deref(),
                )
                .await?;
                release_account(guard, account_bucket.as_deref()).await?;
                Err(error)
            }
            Err(error) => Err(error),
            Ok(result) => {
                throttle::release(
                    guard,
                    &kinds,
                    Some(&credentials.identifier),
                    context.ip_address.as_deref(),
                )
                .await?;
                release_account(guard, account_bucket.as_deref()).await?;
                Ok(result)
            }
        }
    }
}

/// Takes an attempt of the found account's own bucket (every identifier that finds the account
/// counts against one limit); over it, gives the identifier's attempts back and fails.
async fn take_account_bucket(
    guard: &GuardConfig,
    account: Option<&dyn AuthAccount>,
    kinds: &[ThrottleKind],
    credentials: &PasswordCredentials,
    context: &SessionContext,
) -> Result<Option<String>> {
    let Some(found) = account else {
        return Ok(None);
    };
    let bucket = throttle::account_key(guard.name(), found)?;
    if let Err(error) = throttle::attempt_account(
        guard,
        found,
        Some(&credentials.identifier),
        context,
        Some(ActivityType::PasswordLogin),
    )
    .await
    {
        throttle::release(
            guard,
            kinds,
            Some(&credentials.identifier),
            context.ip_address.as_deref(),
        )
        .await?;
        return Err(error);
    }
    Ok(Some(bucket))
}

async fn release_account(guard: &GuardConfig, bucket: Option<&str>) -> Result<()> {
    match bucket {
        Some(bucket) => throttle::release_account(guard, bucket).await,
        None => Ok(()),
    }
}

async fn fail(
    guard: &GuardConfig,
    account: Option<&dyn crate::account::AuthAccount>,
    context: &SessionContext,
    credentials: &PasswordCredentials,
    outcome: ActivityOutcome,
) -> Result<()> {
    activity::record(
        guard,
        LoginActivityData::new(guard.name(), ActivityType::PasswordLogin, outcome, context)
            .method(LoginMethod::Password.as_str())
            .reason(outcome.as_str())
            .account(account)
            .identifier(Some(&credentials.identifier)),
    )
    .await?;
    emit(LoginFailed {
        guard: guard.name().to_owned(),
        account: account.map(super::super::account::AuthAccount::reference),
        method: LoginMethod::Password,
        outcome,
        reason: Some(outcome.as_str().to_owned()),
        context: context.clone(),
    })
    .await
}

/// Mails a sign-in link (silently nothing for unknown or disabled addresses).
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestMagicLink;

impl RequestMagicLink {
    /// Sends the link.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TooManyAttempts`, or a framework failure.
    pub async fn execute(&self, guard: &GuardConfig, email: &str, context: &SessionContext) -> Result<()> {
        ensure_enabled(guard, LoginMethod::MagicLink)?;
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
            Some(ActivityType::MagicLinkRequest),
        )
        .await?;
        let account = guard.find_by_email(email, false).await?;
        let known = account.as_ref().is_some_and(|account| !account.is_disabled());
        activity::record(
            guard,
            LoginActivityData::new(
                guard.name(),
                ActivityType::MagicLinkRequest,
                if known {
                    ActivityOutcome::Succeeded
                } else {
                    ActivityOutcome::FailedCredentials
                },
                context,
            )
            .method(LoginMethod::MagicLink.as_str())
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
            OneTimeTokenPurpose::MagicLink,
            &address,
            context,
            Map::new(),
        )
        .await?;
        let url = guard.url(
            UrlKind::MagicLink,
            secret.token.as_deref().unwrap_or_default(),
            Some(&address),
        );
        notify::send(
            guard,
            NotificationType::MagicLink,
            account.as_ref(),
            NotificationData::new(guard.name())
                .url(url)
                .expires_at(secret.record.expires_at),
        )
        .await?;
        emit(MagicLinkRequested {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await
    }
}

/// Signs in with a mailed link.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConsumeMagicLink;

impl ConsumeMagicLink {
    /// Tokens, or a challenge.
    ///
    /// # Errors
    ///
    /// `InvalidOneTimeToken`, `TooManyAttempts`, and the account checks.
    pub async fn execute(&self, guard: &GuardConfig, token: &str, context: &SessionContext) -> Result<LoginResult> {
        ensure_enabled(guard, LoginMethod::MagicLink)?;
        throttle::attempt(
            guard,
            &[ThrottleKind::LoginIp],
            None,
            context,
            Some(ActivityType::MagicLinkLogin),
        )
        .await?;
        let redeemed = match ott::consume(guard, OneTimeTokenPurpose::MagicLink, token, Some(context)).await {
            Ok(redeemed) => redeemed,
            Err(AuthenticationError::InvalidOneTimeToken) => {
                activity::record(
                    guard,
                    LoginActivityData::new(
                        guard.name(),
                        ActivityType::MagicLinkLogin,
                        ActivityOutcome::FailedToken,
                        context,
                    )
                    .method(LoginMethod::MagicLink.as_str()),
                )
                .await?;
                return Err(AuthenticationError::InvalidOneTimeToken);
            }
            Err(error) => return Err(error),
        };
        throttle::release(guard, &[ThrottleKind::LoginIp], None, context.ip_address.as_deref()).await?;
        login::complete_first_factor(
            guard,
            redeemed.account,
            LoginMethod::MagicLink,
            context,
            vec![AuthMethodReference::Email],
            None,
        )
        .await
    }
}

/// Mails a sign-in code (silently nothing for unknown or disabled addresses).
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestEmailOtp;

impl RequestEmailOtp {
    /// Sends the code.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TooManyAttempts`, or a framework failure.
    pub async fn execute(&self, guard: &GuardConfig, email: &str, context: &SessionContext) -> Result<()> {
        ensure_enabled(guard, LoginMethod::EmailOtp)?;
        let kinds = [
            ThrottleKind::EmailRequest,
            ThrottleKind::EmailRequestIp,
            ThrottleKind::EmailRequestAccount,
        ];
        throttle::attempt(guard, &kinds, Some(email), context, Some(ActivityType::EmailOtpRequest)).await?;
        let account = guard.find_by_email(email, false).await?;
        let known = account.as_ref().is_some_and(|account| !account.is_disabled());
        activity::record(
            guard,
            LoginActivityData::new(
                guard.name(),
                ActivityType::EmailOtpRequest,
                if known {
                    ActivityOutcome::Succeeded
                } else {
                    ActivityOutcome::FailedCredentials
                },
                context,
            )
            .method(LoginMethod::EmailOtp.as_str())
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
            OneTimeTokenPurpose::EmailOtp,
            &address,
            context,
            Map::new(),
        )
        .await?;
        notify::send(
            guard,
            NotificationType::EmailOtp,
            account.as_ref(),
            NotificationData::new(guard.name())
                .code(secret.code.clone().unwrap_or_default())
                .expires_at(secret.record.expires_at),
        )
        .await?;
        emit(EmailOtpRequested {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await
    }
}

/// Signs in with a mailed code.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyEmailOtp;

impl VerifyEmailOtp {
    /// Tokens, or a challenge.
    ///
    /// # Errors
    ///
    /// `InvalidCode`, `TooManyAttempts`, and the account checks.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        email: &str,
        code: &str,
        context: &SessionContext,
    ) -> Result<LoginResult> {
        ensure_enabled(guard, LoginMethod::EmailOtp)?;
        let kinds = [ThrottleKind::Login, ThrottleKind::LoginIp, ThrottleKind::LoginAccount];
        throttle::attempt(guard, &kinds, Some(email), context, Some(ActivityType::EmailOtpLogin)).await?;
        let redeemed = match ott::verify_code(guard, OneTimeTokenPurpose::EmailOtp, email, code, false).await {
            Ok(redeemed) => redeemed,
            Err(error @ AuthenticationError::InvalidCode { .. }) => {
                activity::record(
                    guard,
                    LoginActivityData::new(
                        guard.name(),
                        ActivityType::EmailOtpLogin,
                        ActivityOutcome::FailedToken,
                        context,
                    )
                    .method(LoginMethod::EmailOtp.as_str())
                    .identifier(Some(email)),
                )
                .await?;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        throttle::release(guard, &kinds, Some(email), context.ip_address.as_deref()).await?;
        login::complete_first_factor(
            guard,
            redeemed.account,
            LoginMethod::EmailOtp,
            context,
            vec![AuthMethodReference::Otp],
            None,
        )
        .await
    }
}

fn passkey_login_key(guard: &str, ceremony: &str) -> String {
    format!("authentication:passkey-login:{guard}:{ceremony}")
}

/// Starts a passkey sign-in (discoverable credentials).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BeginPasskeyLogin;

impl BeginPasskeyLogin {
    /// The options for `navigator.credentials.get()`.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TooManyAttempts`, or a passkeys failure.
    pub(crate) async fn execute(&self, guard: &GuardConfig, context: &SessionContext) -> Result<RequestOptions> {
        ensure_enabled(guard, LoginMethod::Passkey)?;
        throttle::attempt(
            guard,
            &[ThrottleKind::LoginIp],
            None,
            context,
            Some(ActivityType::PasskeyLogin),
        )
        .await?;
        let require_uv = guard.settings().passkeys.satisfies_mfa;
        let overrides = if require_uv {
            AuthenticationOptionsOverrides::new().user_verification(UserVerification::Required)
        } else {
            AuthenticationOptionsOverrides::new()
        };
        let options = passkeys().await?.authentication_options(None, overrides).await?;
        let ttl = std::time::Duration::from_secs(guard.settings().challenge.ttl.max(1).unsigned_abs());
        laravel::cache::manager()
            .default_store()?
            .put(
                &passkey_login_key(guard.name(), &options.ceremony_id),
                if require_uv { "uv" } else { "up" }.to_owned(),
                ttl,
            )
            .await?;
        Ok(options)
    }
}

/// Finishes a passkey sign-in.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompletePasskeyLogin;

impl CompletePasskeyLogin {
    /// Tokens, or a challenge.
    ///
    /// # Errors
    ///
    /// `InvalidCredentials` for any ceremony failure, `TooManyAttempts`, and the account checks.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        response: &AuthenticationResponse,
        context: &SessionContext,
    ) -> Result<LoginResult> {
        ensure_enabled(guard, LoginMethod::Passkey)?;
        throttle::attempt(
            guard,
            &[ThrottleKind::LoginIp],
            None,
            context,
            Some(ActivityType::PasskeyLogin),
        )
        .await?;
        let ceremony: Option<String> = match &response.ceremony_id {
            Some(ceremony) => laravel::cache::manager()
                .default_store()?
                .pull(&passkey_login_key(guard.name(), ceremony))
                .await
                .ok()
                .flatten(),
            None => None,
        };
        let Some(ceremony) = ceremony else {
            return Err(passkey_fail(guard, context).await);
        };
        let passkey = match passkeys()
            .await?
            .authenticate(response, Some(&AuthenticationExpectation::owner_type(guard.morph())))
            .await
        {
            Ok(passkey) => passkey,
            Err(error) if is_ceremony_failure(&error) => return Err(passkey_fail(guard, context).await),
            Err(error) => return Err(error.into()),
        };
        let Some(account) = guard.find_by_key(passkey.authenticatable_id).await? else {
            return Err(passkey_fail(guard, context).await);
        };
        throttle::release(guard, &[ThrottleKind::LoginIp], None, context.ip_address.as_deref()).await?;
        let mut amr = vec![AuthMethodReference::Hwk, AuthMethodReference::User];
        if ceremony == "uv" {
            amr.push(AuthMethodReference::Mfa);
        }
        login::complete_first_factor(guard, account, LoginMethod::Passkey, context, amr, None).await
    }
}

async fn passkey_fail(guard: &GuardConfig, context: &SessionContext) -> AuthenticationError {
    let result = async {
        activity::record(
            guard,
            LoginActivityData::new(
                guard.name(),
                ActivityType::PasskeyLogin,
                ActivityOutcome::FailedCredentials,
                context,
            )
            .method(LoginMethod::Passkey.as_str()),
        )
        .await?;
        emit(LoginFailed {
            guard: guard.name().to_owned(),
            account: None,
            method: LoginMethod::Passkey,
            outcome: ActivityOutcome::FailedCredentials,
            reason: Some("passkey".to_owned()),
            context: context.clone(),
        })
        .await
    }
    .await;
    result.err().unwrap_or(AuthenticationError::InvalidCredentials)
}
