//! Challenge steps (PHP `Actions\Challenges\*`).

use passkeys_for_rust_laravel::{CreationOptions, RegistrationOptionsOverrides, RequestOptions, passkeys};
use serde_json::{Value, json};
use two_factor_for_rust_laravel::{TwoFactorError, TwoFactorMethod, two_factor};

use crate::account::AuthAccount;
use crate::data::{ChallengeFactorData, LoginResult, NotificationData, SessionContext, TwoFactorSetupData};
use crate::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, ChallengeStep, FactorMethod, InvalidationReason,
    NotificationType, ThrottleKind,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{PasskeyAdded, RecoveryCodeUsed, TwoFactorEnabled, emit};
use crate::guard::GuardConfig;
use crate::internal::{challenge, factors, notify, sessions, throttle};
use crate::models::LoginChallenge;
use crate::support::same_secret;

fn ensure_enrolment_allowed(guard: &GuardConfig, account: &dyn AuthAccount) -> Result<()> {
    let settings = guard.settings().challenge;
    if !settings.allow_enrolment || (settings.enrolment_requires_verified_email && !account.has_verified_email()) {
        return Err(AuthenticationError::EnrolmentRequired);
    }
    Ok(())
}

/// Starts a two-factor enrolment and its QR code (PHP `TwoFactorEnrolments::start`).
pub(crate) async fn start_two_factor(guard: &GuardConfig, account: &mut dyn AuthAccount) -> Result<TwoFactorSetupData> {
    let issuer = guard.settings().two_factor.issuer.clone();
    let user = account.two_factor().ok_or_else(|| {
        AuthenticationError::misconfigured("The account model does not use two-factor authentication.")
    })?;
    let api = two_factor().await?;
    let setup = match api.for_user(user).start(None, issuer.as_deref()).await {
        Ok(setup) => setup,
        Err(TwoFactorError::AlreadyEnabled) => return Err(AuthenticationError::TwoFactorAlreadyEnabled),
        Err(error) => return Err(error.into()),
    };
    let qr = guard.settings().two_factor.qr;
    let qr_svg = if qr.enabled {
        guard.qr.otpauth_svg(&setup.provisioning_uri, qr.size)
    } else {
        None
    };
    Ok(TwoFactorSetupData {
        secret: setup.secret,
        provisioning_uri: setup.provisioning_uri,
        qr_svg,
        recovery_codes: setup.recovery_codes,
        issuer: setup.issuer,
    })
}

fn rate_limited(error: TwoFactorError) -> AuthenticationError {
    match error {
        TwoFactorError::RateLimited {
            seconds_until_available,
        } => AuthenticationError::too_many_attempts(seconds_until_available),
        other => other.into(),
    }
}

/// Answers a two-factor (TOTP or recovery code) step.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompleteTwoFactorStep;

impl CompleteTwoFactorStep {
    /// The next step, or tokens.
    ///
    /// # Errors
    ///
    /// `ChallengeInvalid`, `FactorNotAllowed`, `ChallengeFactorFailed`, `TooManyAttempts`.
    pub async fn execute(&self, guard: &GuardConfig, data: &ChallengeFactorData) -> Result<LoginResult> {
        let found = challenge::find_active(guard, &data.challenge_token, &data.context).await?;
        let wanted = if data.method == FactorMethod::RecoveryCode {
            FactorMethod::RecoveryCode
        } else {
            FactorMethod::Totp
        };
        challenge::next_requirement(&found, &[ChallengeStep::SecondFactor], wanted)?;
        let mut account = challenge::account_of(guard, &found).await?;
        challenge::take_attempt(&found).await?;
        let api = two_factor().await?;
        let user = account.two_factor().ok_or(AuthenticationError::ChallengeInvalid)?;
        let result = match api
            .for_user(user)
            .attempt(data.code.as_deref().unwrap_or_default())
            .await
        {
            Ok(result) => result,
            Err(error @ TwoFactorError::RateLimited { .. }) => {
                challenge::give_back_attempt(&found).await?;
                return Err(rate_limited(error));
            }
            Err(error) => return Err(error.into()),
        };
        if !result.verified {
            let outcome = if result.replayed {
                ActivityOutcome::Replayed
            } else {
                ActivityOutcome::FailedFactor
            };
            let left =
                challenge::record_failure(guard, &found, outcome, &data.context, Some(data.method.as_str()), true)
                    .await?;
            return Err(AuthenticationError::ChallengeFactorFailed { attempts_left: left });
        }
        challenge::give_back_attempt(&found).await?;
        let method = if result.method == Some(TwoFactorMethod::RecoveryCode) {
            FactorMethod::RecoveryCode
        } else {
            FactorMethod::Totp
        };
        if method == FactorMethod::RecoveryCode {
            let remaining = u64::try_from(result.remaining_recovery_codes).unwrap_or(0);
            emit(RecoveryCodeUsed {
                guard: guard.name().to_owned(),
                account: account.reference(),
                remaining,
            })
            .await?;
            notify::send(
                guard,
                NotificationType::RecoveryCodeUsed,
                account.as_ref(),
                NotificationData::new(guard.name()).replace("remaining", remaining.to_string()),
            )
            .await?;
        }
        challenge::advance(
            guard,
            &found,
            ChallengeStep::SecondFactor,
            &data.challenge_token,
            method,
            &[AuthMethodReference::Otp],
            &data.context,
            None,
        )
        .await
    }
}

/// Starts a passkey step: the assertion options, bound to the challenge.
#[derive(Debug, Clone, Copy, Default)]
pub struct BeginPasskeyStep;

impl BeginPasskeyStep {
    /// The options for `navigator.credentials.get()`.
    ///
    /// # Errors
    ///
    /// `ChallengeInvalid`, `FactorNotAllowed`, `TooManyAttempts`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        challenge_token: &str,
        context: &SessionContext,
    ) -> Result<RequestOptions> {
        throttle::attempt(
            guard,
            &[ThrottleKind::LoginIp],
            None,
            context,
            Some(ActivityType::ChallengeStep),
        )
        .await?;
        let found = challenge::find_active(guard, challenge_token, context).await?;
        challenge::next_requirement(
            &found,
            &[ChallengeStep::SecondFactor, ChallengeStep::Passkey],
            FactorMethod::Passkey,
        )?;
        let account = challenge::account_of(guard, &found).await?;
        let user = account.passkey_user().ok_or(AuthenticationError::ChallengeInvalid)?;
        let options = passkeys()
            .await?
            .authentication_options(
                Some(user),
                passkeys_for_rust_laravel::AuthenticationOptionsOverrides::default(),
            )
            .await?;
        challenge::put_context(&found, "passkey_ceremony", json!(options.ceremony_id)).await?;
        Ok(options)
    }
}

async fn factor_failed(
    guard: &GuardConfig,
    found: &LoginChallenge,
    context: &SessionContext,
    method: FactorMethod,
) -> AuthenticationError {
    match challenge::record_failure(
        guard,
        found,
        ActivityOutcome::FailedFactor,
        context,
        Some(method.as_str()),
        false,
    )
    .await
    {
        Ok(left) => AuthenticationError::ChallengeFactorFailed { attempts_left: left },
        Err(error) => error,
    }
}

/// Answers a passkey step.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompletePasskeyStep;

impl CompletePasskeyStep {
    /// The next step, or tokens.
    ///
    /// # Errors
    ///
    /// `ChallengeInvalid`, `FactorNotAllowed`, `ChallengeFactorFailed`.
    pub async fn execute(&self, guard: &GuardConfig, data: &ChallengeFactorData) -> Result<LoginResult> {
        let found = challenge::find_active(guard, &data.challenge_token, &data.context).await?;
        let requirement = challenge::next_requirement(
            &found,
            &[ChallengeStep::SecondFactor, ChallengeStep::Passkey],
            FactorMethod::Passkey,
        )?;
        let account = challenge::account_of(guard, &found).await?;
        let ceremony = found.context_value("passkey_ceremony").and_then(Value::as_str);
        let Some(assertion) = data.assertion.as_ref().filter(|assertion| {
            ceremony.is_some_and(|ceremony| same_secret(ceremony, assertion.ceremony_id.as_deref().unwrap_or_default()))
        }) else {
            return Err(factor_failed(guard, &found, &data.context, FactorMethod::Passkey).await);
        };
        let expectation = account
            .passkey_user()
            .map(passkeys_for_rust_laravel::AuthenticationExpectation::for_user);
        match passkeys().await?.authenticate(assertion, expectation.as_ref()).await {
            Ok(_) => {}
            Err(error) if super::login::is_ceremony_failure(&error) => {
                return Err(factor_failed(guard, &found, &data.context, FactorMethod::Passkey).await);
            }
            Err(error) => return Err(error.into()),
        }
        challenge::advance(
            guard,
            &found,
            requirement.step,
            &data.challenge_token,
            FactorMethod::Passkey,
            &[AuthMethodReference::Hwk],
            &data.context,
            None,
        )
        .await
    }
}

/// Starts the two-factor enrolment a challenge asks for.
#[derive(Debug, Clone, Copy, Default)]
pub struct StartTwoFactorEnrolmentStep;

impl StartTwoFactorEnrolmentStep {
    /// The secret, URI, QR code and recovery codes.
    ///
    /// # Errors
    ///
    /// `ChallengeInvalid`, `FactorNotAllowed`, `EnrolmentRequired`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        challenge_token: &str,
        context: &SessionContext,
    ) -> Result<TwoFactorSetupData> {
        let found = challenge::find_active(guard, challenge_token, context).await?;
        challenge::next_requirement(&found, &[ChallengeStep::EnrolTwoFactor], FactorMethod::TotpEnrolment)?;
        let mut account = challenge::account_of(guard, &found).await?;
        ensure_enrolment_allowed(guard, account.as_ref())?;
        match start_two_factor(guard, account.as_mut()).await {
            Err(AuthenticationError::TwoFactorAlreadyEnabled) => {
                Err(challenge::invalidate(&found, "factor_changed").await)
            }
            other => other,
        }
    }
}

/// Confirms the two-factor enrolment a challenge asks for.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfirmTwoFactorEnrolmentStep;

impl ConfirmTwoFactorEnrolmentStep {
    /// The next step, or tokens.
    ///
    /// # Errors
    ///
    /// `ChallengeInvalid`, `FactorNotAllowed`, `EnrolmentRequired`, `ChallengeFactorFailed`.
    pub async fn execute(&self, guard: &GuardConfig, data: &ChallengeFactorData) -> Result<LoginResult> {
        let found = challenge::find_active(guard, &data.challenge_token, &data.context).await?;
        challenge::next_requirement(&found, &[ChallengeStep::EnrolTwoFactor], FactorMethod::TotpEnrolment)?;
        let mut account = challenge::account_of(guard, &found).await?;
        ensure_enrolment_allowed(guard, account.as_ref())?;
        if factors::has_totp(guard, account.as_ref())
            || account
                .two_factor_ref()
                .is_some_and(|user| user.two_factor_state().enabled())
        {
            return Err(challenge::invalidate(&found, "factor_changed").await);
        }
        challenge::take_attempt(&found).await?;
        let api = two_factor().await?;
        let user = account.two_factor().ok_or(AuthenticationError::ChallengeInvalid)?;
        match api
            .for_user(user)
            .confirm(data.code.as_deref().unwrap_or_default())
            .await
        {
            Ok(()) => {}
            Err(TwoFactorError::InvalidCode) => {
                let left = challenge::record_failure(
                    guard,
                    &found,
                    ActivityOutcome::FailedFactor,
                    &data.context,
                    Some(FactorMethod::TotpEnrolment.as_str()),
                    true,
                )
                .await?;
                return Err(AuthenticationError::ChallengeFactorFailed { attempts_left: left });
            }
            Err(TwoFactorError::NotPending | TwoFactorError::NotPendingAlreadyEnabled) => {
                return Err(challenge::invalidate(&found, "factor_changed").await);
            }
            Err(error) => return Err(rate_limited(error)),
        }
        challenge::give_back_attempt(&found).await?;
        emit(TwoFactorEnabled {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await?;
        notify::send(
            guard,
            NotificationType::TwoFactorEnabled,
            account.as_ref(),
            NotificationData::new(guard.name()),
        )
        .await?;
        sessions::invalidate_account_tokens(
            guard,
            account.as_mut(),
            InvalidationReason::TwoFactorChanged,
            None,
            &data.context,
            Some(found.id),
        )
        .await?;
        challenge::advance(
            guard,
            &found,
            ChallengeStep::EnrolTwoFactor,
            &data.challenge_token,
            FactorMethod::TotpEnrolment,
            &[AuthMethodReference::Otp],
            &data.context,
            Some(account.token_version()),
        )
        .await
    }
}

/// Starts the passkey enrolment a challenge asks for.
#[derive(Debug, Clone, Copy, Default)]
pub struct BeginPasskeyEnrolmentStep;

impl BeginPasskeyEnrolmentStep {
    /// The options for `navigator.credentials.create()`.
    ///
    /// # Errors
    ///
    /// `ChallengeInvalid`, `FactorNotAllowed`, `EnrolmentRequired`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        challenge_token: &str,
        context: &SessionContext,
    ) -> Result<CreationOptions> {
        let found = challenge::find_active(guard, challenge_token, context).await?;
        challenge::next_requirement(&found, &[ChallengeStep::EnrolPasskey], FactorMethod::PasskeyEnrolment)?;
        let account = challenge::account_of(guard, &found).await?;
        ensure_enrolment_allowed(guard, account.as_ref())?;
        if factors::has_passkeys(guard, account.as_ref()).await? {
            return Err(challenge::invalidate(&found, "factor_changed").await);
        }
        let user = account
            .passkey_user()
            .ok_or_else(|| AuthenticationError::misconfigured("The account model does not use passkeys."))?;
        let options = passkeys()
            .await?
            .registration_options(user, RegistrationOptionsOverrides::default())
            .await?;
        challenge::put_context(&found, "passkey_enrolment_ceremony", json!(options.ceremony_id)).await?;
        Ok(options)
    }
}

/// Finishes the passkey enrolment a challenge asks for.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompletePasskeyEnrolmentStep;

impl CompletePasskeyEnrolmentStep {
    /// The next step, or tokens.
    ///
    /// # Errors
    ///
    /// `ChallengeInvalid`, `FactorNotAllowed`, `EnrolmentRequired`, `ChallengeFactorFailed`.
    pub async fn execute(&self, guard: &GuardConfig, data: &ChallengeFactorData) -> Result<LoginResult> {
        let found = challenge::find_active(guard, &data.challenge_token, &data.context).await?;
        challenge::next_requirement(&found, &[ChallengeStep::EnrolPasskey], FactorMethod::PasskeyEnrolment)?;
        let mut account = challenge::account_of(guard, &found).await?;
        ensure_enrolment_allowed(guard, account.as_ref())?;
        if factors::has_passkeys(guard, account.as_ref()).await? {
            return Err(challenge::invalidate(&found, "factor_changed").await);
        }
        let ceremony = found
            .context_value("passkey_enrolment_ceremony")
            .and_then(Value::as_str);
        let Some(attestation) = data.attestation.as_ref().filter(|attestation| {
            ceremony
                .is_some_and(|ceremony| same_secret(ceremony, attestation.ceremony_id.as_deref().unwrap_or_default()))
        }) else {
            return Err(factor_failed(guard, &found, &data.context, FactorMethod::PasskeyEnrolment).await);
        };
        let user = account.passkey_user().ok_or(AuthenticationError::ChallengeInvalid)?;
        let passkey = match passkeys()
            .await?
            .register(user, attestation, data.passkey_name.as_deref())
            .await
        {
            Ok(passkey) => passkey,
            Err(error) if super::login::is_ceremony_failure(&error) => {
                return Err(factor_failed(guard, &found, &data.context, FactorMethod::PasskeyEnrolment).await);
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
            account.as_ref(),
            NotificationData::new(guard.name()),
        )
        .await?;
        sessions::invalidate_account_tokens(
            guard,
            account.as_mut(),
            InvalidationReason::PasskeyChanged,
            None,
            &data.context,
            Some(found.id),
        )
        .await?;
        challenge::advance(
            guard,
            &found,
            ChallengeStep::EnrolPasskey,
            &data.challenge_token,
            FactorMethod::PasskeyEnrolment,
            &[AuthMethodReference::Hwk],
            &data.context,
            Some(account.token_version()),
        )
        .await
    }
}
