//! The shared login path (PHP `EnsureAccountCanLogin`, `CompleteFirstFactor`, `CompleteLogin`,
//! `SecureClaimedAccount`).

use laravel::time::Timestamp;
use laravel::time::tz::TimeZone;
use passkeys_for_rust_laravel::passkeys;
use two_factor_for_rust_laravel::two_factor;

use crate::account::{AccountWrite, AuthAccount};
use crate::data::{
    LoginActivityData, LoginResult, LoginRiskContext, NotificationData, PasswordCredentials, PendingLogin,
    RiskAssessment, SessionContext, TokenPair,
};
use crate::enums::{
    ActivityOutcome, AuthMethodReference, DenyResponse, EmailVerificationMode, InvalidationReason, LoginMethod,
    NotificationType, RiskReaction, ThrottleKind,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{
    AccountClaimed, LoginChallenged, LoginFailed, LoginSucceeded, NewDeviceDetected, PasswordRehashed,
    SuspiciousLoginDetected, TokensIssued, emit,
};
use crate::guard::GuardConfig;

async fn record_and_fail(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    method: LoginMethod,
    context: &SessionContext,
    identifier: Option<&str>,
    outcome: ActivityOutcome,
    error: AuthenticationError,
) -> Result<()> {
    super::activity::record(
        guard,
        LoginActivityData::new(guard.name(), method.activity_type(), outcome, context)
            .method(method.as_str())
            .reason(outcome.as_str())
            .account(Some(account))
            .identifier(identifier),
    )
    .await?;
    emit(LoginFailed {
        guard: guard.name().to_owned(),
        account: Some(account.reference()),
        method,
        outcome,
        reason: Some(outcome.as_str().to_owned()),
        context: context.clone(),
    })
    .await?;
    Err(error)
}

/// Refuses disabled, locked and (when required) unverified accounts.
pub(crate) async fn ensure_can_login(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    method: LoginMethod,
    context: &SessionContext,
    identifier: Option<&str>,
) -> Result<()> {
    let reveal = guard.settings().login.reveal_account_state;
    if account.is_disabled() {
        let error = if reveal {
            AuthenticationError::AccountDisabled
        } else {
            AuthenticationError::InvalidCredentials
        };
        return record_and_fail(
            guard,
            account,
            method,
            context,
            identifier,
            ActivityOutcome::Disabled,
            error,
        )
        .await;
    }
    if account.is_locked() {
        let error = AuthenticationError::too_many_attempts(super::lockout::seconds_remaining(account));
        return record_and_fail(
            guard,
            account,
            method,
            context,
            identifier,
            ActivityOutcome::Locked,
            error,
        )
        .await;
    }
    if guard.settings().verification.mode == EmailVerificationMode::RequiredForLogin && !account.has_verified_email() {
        let error = if reveal {
            AuthenticationError::EmailNotVerified
        } else {
            AuthenticationError::InvalidCredentials
        };
        return record_and_fail(
            guard,
            account,
            method,
            context,
            identifier,
            ActivityOutcome::Unverified,
            error,
        )
        .await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, reason = "the PHP login pipeline's inputs")]
async fn record(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    method: LoginMethod,
    context: &SessionContext,
    identifier: Option<&str>,
    outcome: ActivityOutcome,
    reason: Option<&str>,
    challenge_id: Option<i64>,
) -> Result<()> {
    let mut data = LoginActivityData::new(guard.name(), method.activity_type(), outcome, context)
        .method(method.as_str())
        .account(Some(account))
        .identifier(identifier)
        .challenge_id(challenge_id);
    if let Some(reason) = reason {
        data = data.reason(reason);
    }
    super::activity::record(guard, data).await?;
    Ok(())
}

async fn deny(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    method: LoginMethod,
    context: &SessionContext,
    identifier: Option<&str>,
    reason: &str,
) -> AuthenticationError {
    let result = async {
        record(
            guard,
            account,
            method,
            context,
            identifier,
            ActivityOutcome::Denied,
            Some(reason),
            None,
        )
        .await?;
        emit(LoginFailed {
            guard: guard.name().to_owned(),
            account: Some(account.reference()),
            method,
            outcome: ActivityOutcome::Denied,
            reason: Some(reason.to_owned()),
            context: context.clone(),
        })
        .await
    }
    .await;
    match result {
        Err(error) => error,
        Ok(()) if guard.settings().risk.deny_response == DenyResponse::Uniform => {
            AuthenticationError::InvalidCredentials
        }
        Ok(()) => AuthenticationError::LoginDenied,
    }
}

/// After a first factor: claim/verify, checks, rehash, risk, then tokens or a challenge.
#[allow(clippy::too_many_lines, reason = "one PHP action, step by step")]
pub(crate) async fn complete_first_factor(
    guard: &GuardConfig,
    mut account: Box<dyn AuthAccount>,
    method: LoginMethod,
    context: &SessionContext,
    auth_methods: Vec<AuthMethodReference>,
    credentials: Option<&PasswordCredentials>,
) -> Result<LoginResult> {
    let now = laravel::now().timestamp();
    let identifier = credentials.map_or_else(|| account.email(), |credentials| Some(credentials.identifier.clone()));
    let settings = guard.settings();
    if matches!(method, LoginMethod::MagicLink | LoginMethod::EmailOtp)
        && settings.verification.verify_on_email_login
        && !account.has_verified_email()
    {
        if settings.verification.secure_on_email_login {
            secure_claimed_account(guard, account.as_mut(), method, context).await?;
        } else {
            account
                .write(AccountWrite {
                    email_verified_at: Some(Some(now)),
                    ..AccountWrite::default()
                })
                .await?;
        }
    }
    ensure_can_login(guard, account.as_ref(), method, context, identifier.as_deref()).await?;
    // A password over bcrypt's 72 bytes can't be hashed again (it was stored by another hasher or
    // before the cap): keep its hash rather than refuse a correct login.
    if let Some(credentials) = credentials
        && settings.passwords.rehash_on_login
        && credentials.password.len() <= laravel::hash::MAX_PASSWORD_BYTES
        && account
            .password_hash()
            .is_some_and(|hash| laravel::hash::needs_rehash(hash.as_str()))
    {
        let hash = laravel::hash::make(&credentials.password).await?;
        account
            .write(AccountWrite {
                password: Some(Some(hash)),
                ..AccountWrite::default()
            })
            .await?;
        emit(PasswordRehashed {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await?;
    }
    if settings.locale.fill_on_login
        && account.locale().is_none()
        && let Some(locale) = &context.locale
    {
        account
            .write(AccountWrite {
                locale: Some(Some(locale.clone())),
                ..AccountWrite::default()
            })
            .await?;
    }
    let new_device = super::activity::detect_new_device(guard, account.as_ref(), context).await?;
    let assessment = super::activity::assess(
        &LoginRiskContext {
            guard: guard.name(),
            account: account.as_ref(),
            method,
            context,
            new_device,
        },
        guard,
    )
    .await?;
    let reaction = settings.risk_reaction(assessment.level);
    if reaction == RiskReaction::Deny {
        emit(SuspiciousLoginDetected {
            guard: guard.name().to_owned(),
            account: account.reference(),
            assessment: assessment.clone(),
            context: context.clone(),
        })
        .await?;
        super::notify::send(
            guard,
            NotificationType::SignInBlocked,
            account.as_ref(),
            NotificationData::new(guard.name()),
        )
        .await?;
        return Err(deny(guard, account.as_ref(), method, context, identifier.as_deref(), "risk").await);
    }
    let steps = match super::challenge::resolve_steps(guard, account.as_ref(), method, reaction).await {
        Ok(steps) => steps,
        Err(AuthenticationError::LoginDenied) => {
            emit(SuspiciousLoginDetected {
                guard: guard.name().to_owned(),
                account: account.reference(),
                assessment: assessment.clone(),
                context: context.clone(),
            })
            .await?;
            return Err(deny(
                guard,
                account.as_ref(),
                method,
                context,
                identifier.as_deref(),
                "step_up_unavailable",
            )
            .await);
        }
        Err(error) => return Err(error),
    };
    if let Some(credentials) = credentials {
        super::lockout::reset(guard, account.as_mut()).await?;
        super::throttle::clear(
            guard,
            ThrottleKind::Login,
            Some(&credentials.identifier),
            context.ip_address.as_deref(),
        )
        .await?;
    }
    let pending = PendingLogin {
        guard: guard.name().to_owned(),
        account,
        method,
        auth_methods,
        auth_time: now,
        context: context.clone(),
        new_device,
        risk_level: assessment.level,
        notify_risk: reaction == RiskReaction::Notify,
        challenge_id: None,
        identifier,
    };
    if steps.is_empty() {
        return Ok(LoginResult::Authenticated(complete_login(guard, pending).await?));
    }
    let enrols = steps.iter().any(|requirement| requirement.step.is_enrolment());
    let challenge_settings = settings.challenge;
    if enrols
        && (!challenge_settings.allow_enrolment
            || (challenge_settings.enrolment_requires_verified_email && !pending.account.has_verified_email()))
    {
        record(
            guard,
            pending.account.as_ref(),
            pending.method,
            &pending.context,
            pending.identifier.as_deref(),
            ActivityOutcome::Denied,
            Some("enrolment_required"),
            None,
        )
        .await?;
        return Err(AuthenticationError::EnrolmentRequired);
    }
    let challenge = super::challenge::start(guard, &pending, &steps).await?;
    record(
        guard,
        pending.account.as_ref(),
        pending.method,
        &pending.context,
        pending.identifier.as_deref(),
        ActivityOutcome::Challenged,
        None,
        challenge.challenge_id,
    )
    .await?;
    emit(LoginChallenged {
        guard: guard.name().to_owned(),
        account: pending.account.reference(),
        challenge_id: challenge.challenge_id.unwrap_or_default(),
        remaining: steps,
    })
    .await?;
    Ok(LoginResult::ChallengeRequired(challenge))
}

/// Issues tokens for a finished login and records it.
pub(crate) async fn complete_login(guard: &GuardConfig, mut login: PendingLogin) -> Result<TokenPair> {
    let now = laravel::now().timestamp();
    let tokens = super::tokens::issue_token_pair(
        guard,
        login.account.as_ref(),
        login.method,
        &login.auth_methods,
        &login.context,
        Some(login.auth_time),
    )
    .await?;
    // The session exists from here: a failing listener, mail or activity row is reported, not
    // answered, so the client still gets the tokens it already holds a session for.
    super::settle(announce_login(guard, &mut login, &tokens, now).await);
    Ok(tokens)
}

/// The bookkeeping after a login's tokens exist: the last-login stamp, the activity row, the
/// events and the new-device / unusual-sign-in mails.
async fn announce_login(
    guard: &GuardConfig,
    login: &mut PendingLogin,
    tokens: &TokenPair,
    now: Timestamp,
) -> Result<()> {
    login
        .account
        .write(AccountWrite {
            last_login_at: Some(Some(now)),
            ..AccountWrite::default()
        })
        .await?;
    let account = login.account.as_ref();
    super::activity::record(
        guard,
        LoginActivityData::new(
            guard.name(),
            login.method.activity_type(),
            ActivityOutcome::Succeeded,
            &login.context,
        )
        .method(login.method.as_str())
        .account(Some(account))
        .identifier(login.identifier.as_deref())
        .session_id(Some(tokens.session_id.clone()))
        .challenge_id(login.challenge_id)
        .new_device(login.new_device),
    )
    .await?;
    emit(LoginSucceeded {
        guard: guard.name().to_owned(),
        account: account.reference(),
        method: login.method,
        session_id: tokens.session_id.clone(),
        context: login.context.clone(),
    })
    .await?;
    emit(TokensIssued {
        guard: guard.name().to_owned(),
        account: account.reference(),
        session_id: tokens.session_id.clone(),
        jti: tokens.access_token_id.clone(),
        method: login.method,
    })
    .await?;
    if login.new_device {
        emit(NewDeviceDetected {
            guard: guard.name().to_owned(),
            account: account.reference(),
            context: login.context.clone(),
        })
        .await?;
        let zone = account
            .timezone()
            .and_then(|zone| TimeZone::get(&zone).ok())
            .unwrap_or(TimeZone::UTC);
        let time = now.to_zoned_datetime(zone).strftime("%Y-%m-%d %H:%M %Z").to_string();
        super::notify::send(
            guard,
            NotificationType::NewDevice,
            account,
            NotificationData::new(guard.name())
                .replace("ip", login.context.ip_address.clone().unwrap_or_else(|| "-".to_owned()))
                .replace(
                    "user_agent",
                    login.context.user_agent.clone().unwrap_or_else(|| "-".to_owned()),
                )
                .replace("time", time),
        )
        .await?;
    }
    if login.notify_risk {
        emit(SuspiciousLoginDetected {
            guard: guard.name().to_owned(),
            account: account.reference(),
            assessment: RiskAssessment {
                level: login.risk_level,
                ..RiskAssessment::default()
            },
            context: login.context.clone(),
        })
        .await?;
        super::notify::send(
            guard,
            NotificationType::UnusualSignIn,
            account,
            NotificationData::new(guard.name()),
        )
        .await?;
    }
    Ok(())
}

/// An email login proved the address of an unverified account: take it over safely by
/// removing every other credential an earlier squatter may have set.
pub(crate) async fn secure_claimed_account(
    guard: &GuardConfig,
    account: &mut dyn AuthAccount,
    method: LoginMethod,
    context: &SessionContext,
) -> Result<bool> {
    // One transaction (PHP `SecureClaimedAccount`): a failure part-way rolls the verification back
    // too, so the account is never verified with a squatter's credential still on it.
    let claimed = super::atomically(async || {
        let won = account.claim_verification(laravel::now().timestamp()).await?;
        if !won {
            return Ok(None);
        }
        let password_removed = account.has_password();
        if password_removed {
            account.clear_password().await?;
        }
        let mut two_factor_removed = false;
        if let Some(user) = account.two_factor() {
            let state = user.two_factor_state();
            if state.enabled() || state.pending() {
                two_factor().await?.for_user(user).disable().await?;
                two_factor_removed = true;
            }
        }
        let mut passkeys_removed = 0_u64;
        if guard.passkeys_enabled()
            && let Some(user) = account.passkey_user()
        {
            let api = passkeys().await?;
            for passkey in api.list(user).await? {
                api.revoke(user, passkey.id).await?;
                passkeys_removed += 1;
            }
        }
        let revoked = super::sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::Security,
            None,
            context,
            None,
        )
        .await?
        .revoked;
        Ok(Some((password_removed, two_factor_removed, passkeys_removed, revoked)))
    })
    .await?;
    let Some((password_removed, two_factor_removed, passkeys_removed, revoked)) = claimed else {
        return Ok(false);
    };
    emit(AccountClaimed {
        guard: guard.name().to_owned(),
        account: account.reference(),
        method,
        password_removed,
        two_factor_removed,
        passkeys_removed,
        sessions_revoked: revoked,
    })
    .await?;
    Ok(true)
}
