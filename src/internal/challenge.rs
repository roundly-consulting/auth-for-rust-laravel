//! Login challenges (PHP `ResolveRequiredSteps`, `StartLoginChallenge`, `FindActiveChallenge`,
//! `AdvanceChallenge`, `FinalizeChallenge`, `InvalidateChallenge`, `RecordChallengeFailure`,
//! `ChallengeAttempts`, `ChallengeContext`, `ChallengeFingerprint`).

use laravel::db::{Json, Values, col};
use laravel::model::{create, update};
use package_toolkit_for_rust_laravel::database::query;
use serde_json::{Map, Value, json};

use crate::account::AuthAccount;
use crate::data::{
    ChallengeRequirement, LoginActivityData, LoginResult, PendingChallenge, PendingLogin, SessionContext, TokenPair,
};
use crate::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, ChallengeStep, FactorMethod, LoginMethod, PasskeyMode,
    PasskeySecondFactor, RiskLevel, RiskReaction, TwoFactorMode,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{ChallengeFailed, ChallengeStepCompleted, emit};
use crate::guard::GuardConfig;
use crate::models::{Digest, LoginChallenge};
use crate::support::{hasher, same_secret};

/// The steps a login still needs, verification before enrolment.
pub(crate) async fn resolve_steps(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    method: LoginMethod,
    reaction: RiskReaction,
) -> Result<Vec<ChallengeRequirement>> {
    let settings = guard.settings();
    let second_factor = if settings.passkeys.mode == PasskeyMode::Off {
        PasskeySecondFactor::Off
    } else {
        settings.passkeys.second_factor
    };
    let has_totp = super::factors::has_totp(guard, account);
    let has_passkeys = super::factors::has_passkeys(guard, account).await?;
    let mut steps = policy_steps(guard, method, second_factor, has_totp, has_passkeys);
    if reaction == RiskReaction::RequireSecondFactor
        && (method != LoginMethod::Passkey || !settings.passkeys.satisfies_mfa)
        && !contains(&steps, ChallengeStep::SecondFactor)
        && !contains(&steps, ChallengeStep::Passkey)
    {
        let mut available = Vec::new();
        if has_totp {
            available.extend([FactorMethod::Totp, FactorMethod::RecoveryCode]);
        }
        if has_passkeys && second_factor != PasskeySecondFactor::Off && method != LoginMethod::Passkey {
            available.push(FactorMethod::Passkey);
        }
        if available.is_empty() {
            return Err(AuthenticationError::LoginDenied);
        }
        steps.insert(0, ChallengeRequirement::new(ChallengeStep::SecondFactor, available));
    }
    let (verify, enrol): (Vec<_>, Vec<_>) = steps
        .into_iter()
        .partition(|requirement| !requirement.step.is_enrolment());
    Ok(verify.into_iter().chain(enrol).collect())
}

fn contains(steps: &[ChallengeRequirement], step: ChallengeStep) -> bool {
    steps.iter().any(|requirement| requirement.step == step)
}

fn policy_steps(
    guard: &GuardConfig,
    method: LoginMethod,
    second_factor: PasskeySecondFactor,
    has_totp: bool,
    has_passkeys: bool,
) -> Vec<ChallengeRequirement> {
    let settings = guard.settings();
    let two_factor = settings.two_factor.mode;
    let satisfies_mfa = settings.passkeys.satisfies_mfa;
    let passkey_satisfies_required = settings.two_factor.passkey_satisfies_required;
    let totp = || {
        ChallengeRequirement::new(
            ChallengeStep::SecondFactor,
            vec![FactorMethod::Totp, FactorMethod::RecoveryCode],
        )
    };
    let enrol_totp = || ChallengeRequirement::new(ChallengeStep::EnrolTwoFactor, vec![FactorMethod::TotpEnrolment]);
    let passkey = || ChallengeRequirement::new(ChallengeStep::Passkey, vec![FactorMethod::Passkey]);
    let enrol_passkey = || ChallengeRequirement::new(ChallengeStep::EnrolPasskey, vec![FactorMethod::PasskeyEnrolment]);

    if method == LoginMethod::Passkey {
        if has_totp && !satisfies_mfa {
            return vec![totp()];
        }
        if two_factor == TwoFactorMode::Required
            && !has_totp
            && (!satisfies_mfa || settings.two_factor.required_with_passkey)
        {
            return vec![enrol_totp()];
        }
        return Vec::new();
    }

    let exempt = matches!(
        method,
        LoginMethod::MagicLink | LoginMethod::EmailOtp | LoginMethod::Invitation
    ) && !settings.two_factor.after_email_login;
    let passkey_alternative = second_factor == PasskeySecondFactor::Allowed
        && has_passkeys
        && (two_factor != TwoFactorMode::Required || passkey_satisfies_required);
    let totp_still_needed = two_factor == TwoFactorMode::Required && !passkey_satisfies_required;
    let mut steps = Vec::new();
    if exempt {
    } else if second_factor == PasskeySecondFactor::Required
        || (second_factor == PasskeySecondFactor::RequiredWhenEnrolled && has_passkeys)
    {
        steps.push(if has_passkeys { passkey() } else { enrol_passkey() });
        if totp_still_needed {
            steps.push(if has_totp { totp() } else { enrol_totp() });
        }
    } else if has_totp {
        steps.push(if passkey_alternative {
            ChallengeRequirement::new(
                ChallengeStep::SecondFactor,
                vec![FactorMethod::Totp, FactorMethod::RecoveryCode, FactorMethod::Passkey],
            )
        } else {
            totp()
        });
    } else if two_factor == TwoFactorMode::Required {
        steps.push(if passkey_alternative && passkey_satisfies_required {
            ChallengeRequirement::new(ChallengeStep::SecondFactor, vec![FactorMethod::Passkey])
        } else {
            enrol_totp()
        });
    }
    if settings.passkeys.mode == PasskeyMode::Required
        && !has_passkeys
        && !contains(&steps, ChallengeStep::EnrolPasskey)
    {
        steps.push(enrol_passkey());
    }
    steps
}

/// The challenge binding: the keyed digest of the bound request parts, `None` when unbound.
pub(crate) fn fingerprint(guard: &GuardConfig, context: &SessionContext) -> Result<Option<String>> {
    let bind = guard.settings().challenge.bind;
    if !bind.user_agent && !bind.ip && !bind.device_header {
        return Ok(None);
    }
    Ok(Some(hasher::fingerprint(
        guard.name(),
        &[
            Some("challenge"),
            if bind.user_agent {
                context.user_agent.as_deref()
            } else {
                None
            },
            if bind.ip { context.ip_address.as_deref() } else { None },
            if bind.device_header {
                context.device_id.as_deref()
            } else {
                None
            },
        ],
    )?))
}

fn rows_of(guard: &str, account: &dyn AuthAccount) -> laravel::db::Builder<LoginChallenge> {
    query::<LoginChallenge>()
        .filter(LoginChallenge::live())
        .filter(LoginChallenge::guard.eq(guard))
        .filter(LoginChallenge::account_type.eq(account.morph()))
        .filter(LoginChallenge::account_id.eq(account.key()))
}

pub(crate) fn by_id(id: i64) -> laravel::db::Builder<LoginChallenge> {
    // Trashed rows are gone (PHP's default soft-delete scope).
    query::<LoginChallenge>()
        .filter(LoginChallenge::live())
        .filter(LoginChallenge::id.eq(id))
}

async fn supersede_older(guard: &str, account: &dyn AuthAccount, keep: i64) -> Result<()> {
    let active: Vec<i64> = rows_of(guard, account)
        .filter(LoginChallenge::active())
        .order_by(LoginChallenge::id.desc())
        .pluck(LoginChallenge::id)
        .await?;
    let keep = usize::try_from(keep.max(0)).unwrap_or(0);
    let stale: Vec<i64> = active.into_iter().skip(keep).collect();
    if !stale.is_empty() {
        update!(query::<LoginChallenge>().filter(LoginChallenge::id.is_in(stale)) {
            invalidated_at: Some(laravel::now().timestamp()),
            invalidated_reason: Some("superseded".to_owned()),
        })
        .await?;
    }
    Ok(())
}

/// Opens a challenge for a pending login.
pub(crate) async fn start(
    guard: &GuardConfig,
    login: &PendingLogin,
    requirements: &[ChallengeRequirement],
) -> Result<PendingChallenge> {
    let settings = guard.settings().challenge;
    let account = login.account.as_ref();
    supersede_older(guard.name(), account, settings.max_active_per_account - 1).await?;
    let enrols = requirements.iter().any(|requirement| requirement.step.is_enrolment());
    let expires_at = crate::support::after(if enrols { settings.enrolment_ttl } else { settings.ttl });
    let token = crate::support::url_safe_token(64)?;
    let mut context = Map::new();
    context.insert(
        "amr".to_owned(),
        json!(AuthMethodReference::to_values(&login.auth_methods)),
    );
    context.insert("auth_time".to_owned(), json!(login.auth_time.as_second()));
    context.insert("token_version".to_owned(), json!(account.token_version()));
    context.insert("new_device".to_owned(), json!(login.new_device));
    context.insert("risk_level".to_owned(), json!(login.risk_level.as_str()));
    context.insert("notify_risk".to_owned(), json!(login.notify_risk));
    context.insert("identifier".to_owned(), json!(login.identifier));
    let challenge = create!(LoginChallenge {
        guard: guard.name().to_owned(),
        account_type: account.morph().to_owned(),
        account_id: account.key(),
        token_hash: Digest::new(hasher::link(guard.name(), "challenge", &token)?),
        method: login.method,
        required_steps: Json(requirements.iter().map(ChallengeRequirement::to_storage).collect()),
        completed_steps: Json(Vec::new()),
        context: Some(Json(context)),
        fingerprint_hash: fingerprint(guard, &login.context)?.map(Digest::new),
        ip_address: login.context.ip_address.clone(),
        user_agent: login.context.user_agent.clone(),
        attempts: 0_i64,
        max_attempts: settings.max_attempts,
        version: 0_i64,
        expires_at: expires_at,
    })
    .await?;
    supersede_older(guard.name(), account, settings.max_active_per_account).await?;
    Ok(PendingChallenge {
        token,
        expires_at,
        method: login.method,
        completed: Vec::new(),
        remaining: requirements.to_vec(),
        attempts_left: settings.max_attempts,
        challenge_id: Some(challenge.id),
    })
}

/// The live challenge a token names; a binding mismatch counts as a failure.
pub(crate) async fn find_active(guard: &GuardConfig, token: &str, context: &SessionContext) -> Result<LoginChallenge> {
    let challenge = query::<LoginChallenge>()
        .filter(LoginChallenge::live())
        .filter(LoginChallenge::guard.eq(guard.name()))
        .filter(LoginChallenge::token_hash.eq(Digest::new(hasher::link(guard.name(), "challenge", token)?)))
        .filter(LoginChallenge::active())
        .first()
        .await?
        .ok_or(AuthenticationError::ChallengeInvalid)?;
    if let Some(expected) = &challenge.fingerprint_hash {
        let matches = fingerprint(guard, context)?.is_some_and(|actual| same_secret(expected.expose(), &actual));
        if !matches {
            record_failure(
                guard,
                &challenge,
                ActivityOutcome::FingerprintMismatch,
                context,
                None,
                false,
            )
            .await?;
            return Err(AuthenticationError::ChallengeInvalid);
        }
    }
    Ok(challenge)
}

/// The next requirement, which must be one of `steps` and allow `method`.
pub(crate) fn next_requirement(
    challenge: &LoginChallenge,
    steps: &[ChallengeStep],
    method: FactorMethod,
) -> Result<ChallengeRequirement> {
    challenge
        .remaining()?
        .into_iter()
        .next()
        .filter(|next| steps.contains(&next.step) && next.allows(method))
        .ok_or(AuthenticationError::FactorNotAllowed)
}

/// The challenge's account.
pub(crate) async fn account_of(guard: &GuardConfig, challenge: &LoginChallenge) -> Result<Box<dyn AuthAccount>> {
    if challenge.account_type != guard.morph() {
        return Err(AuthenticationError::ChallengeInvalid);
    }
    guard
        .find_by_key(challenge.account_id)
        .await?
        .ok_or(AuthenticationError::ChallengeInvalid)
}

/// Takes one factor attempt, atomically.
pub(crate) async fn take_attempt(challenge: &LoginChallenge) -> Result<()> {
    let taken = by_id(challenge.id)
        .filter(col("attempts").lt(col("max_attempts")))
        .filter(LoginChallenge::active())
        .update_values(Values::new().set("attempts", col("attempts") + 1_i64))
        .await?;
    if taken == 0 {
        return Err(AuthenticationError::ChallengeInvalid);
    }
    Ok(())
}

/// Gives a factor attempt back.
pub(crate) async fn give_back_attempt(challenge: &LoginChallenge) -> Result<()> {
    by_id(challenge.id)
        .filter(LoginChallenge::attempts.gt(0_i64))
        .update_values(Values::new().set("attempts", col("attempts") - 1_i64))
        .await?;
    Ok(())
}

/// Stores a context value under the optimistic lock.
pub(crate) async fn put_context(challenge: &LoginChallenge, key: &str, value: Value) -> Result<()> {
    let mut context = challenge.context.as_ref().map_or_default(|context| context.0.clone());
    context.insert(key.to_owned(), value);
    let written = update!(by_id(challenge.id).filter(LoginChallenge::version.eq(challenge.version)).filter(LoginChallenge::active()) {
        context: Some(Json(context)),
        version: challenge.version + 1,
    })
    .await?;
    if written == 0 {
        return Err(AuthenticationError::ChallengeInvalid);
    }
    Ok(())
}

/// Kills the challenge and fails with [`AuthenticationError::ChallengeInvalid`].
pub(crate) async fn invalidate(challenge: &LoginChallenge, reason: &str) -> AuthenticationError {
    let result = update!(by_id(challenge.id).filter(LoginChallenge::completed_at.is_null()).filter(LoginChallenge::invalidated_at.is_null()) {
        invalidated_at: Some(laravel::now().timestamp()),
        invalidated_reason: Some(reason.to_owned()),
    })
    .await;
    match result {
        Ok(_) => AuthenticationError::ChallengeInvalid,
        Err(error) => error.into(),
    }
}

/// Counts a failed factor (unless the attempt was taken already) and records it. The attempts
/// left.
pub(crate) async fn record_failure(
    guard: &GuardConfig,
    challenge: &LoginChallenge,
    outcome: ActivityOutcome,
    context: &SessionContext,
    method: Option<&str>,
    attempt_taken: bool,
) -> Result<i64> {
    if !attempt_taken {
        by_id(challenge.id)
            .filter(LoginChallenge::attempts.lt(challenge.max_attempts))
            .filter(LoginChallenge::completed_at.is_null())
            .filter(LoginChallenge::invalidated_at.is_null())
            .update_values(Values::new().set("attempts", col("attempts") + 1_i64))
            .await?;
    }
    let fresh = by_id(challenge.id).first().await?.unwrap_or_else(|| challenge.clone());
    let left = fresh.attempts_left();
    if left == 0 && fresh.invalidated_at.is_none() && fresh.completed_at.is_none() {
        update!(by_id(challenge.id).filter(LoginChallenge::invalidated_at.is_null()) {
            invalidated_at: Some(laravel::now().timestamp()),
            invalidated_reason: Some("attempts_exhausted".to_owned()),
        })
        .await?;
    }
    let account = if challenge.account_type == guard.morph() {
        guard.find_by_key(challenge.account_id).await?
    } else {
        None
    };
    let mut data = LoginActivityData::new(&challenge.guard, ActivityType::ChallengeStep, outcome, context)
        .reason(if left == 0 {
            "attempts_exhausted"
        } else {
            outcome.as_str()
        })
        .account(account.as_deref())
        .challenge_id(Some(challenge.id));
    if let Some(method) = method {
        data = data.method(method);
    }
    super::activity::record(guard, data).await?;
    emit(ChallengeFailed {
        guard: challenge.guard.clone(),
        account: account.as_ref().map(|account| account.reference()),
        outcome,
    })
    .await?;
    Ok(left)
}

/// Completes the next step; the last one finishes the login.
#[allow(clippy::too_many_arguments, reason = "the PHP action's parameters")]
pub(crate) async fn advance(
    guard: &GuardConfig,
    challenge: &LoginChallenge,
    completes: ChallengeStep,
    token: &str,
    method: FactorMethod,
    auth_methods: &[AuthMethodReference],
    context: &SessionContext,
    token_version: Option<i64>,
) -> Result<LoginResult> {
    let mut remaining = challenge.remaining()?;
    if remaining.is_empty() || remaining[0].step != completes {
        return Err(AuthenticationError::ChallengeInvalid);
    }
    let step = remaining.remove(0);
    let mut done = challenge.completed();
    done.push(step.step);
    let mut stored = challenge.context.as_ref().map_or_default(|context| context.0.clone());
    let mut amr = challenge.auth_methods();
    amr.extend_from_slice(auth_methods);
    stored.insert("amr".to_owned(), json!(AuthMethodReference::to_values(&amr)));
    if let Some(version) = token_version {
        stored.insert("token_version".to_owned(), json!(version));
    }
    let advanced = update!(by_id(challenge.id).filter(LoginChallenge::version.eq(challenge.version)).filter(LoginChallenge::active()) {
        completed_steps: Json(done.iter().map(|step| json!(step.as_str())).collect::<Vec<Value>>()),
        required_steps: Json(remaining.iter().map(ChallengeRequirement::to_storage).collect::<Vec<Value>>()),
        context: Some(Json(stored)),
        version: challenge.version + 1,
    })
    .await?;
    if advanced == 0 {
        return Err(AuthenticationError::ChallengeInvalid);
    }
    if challenge.account_type == guard.morph()
        && let Some(account) = guard.find_by_key(challenge.account_id).await?
    {
        emit(ChallengeStepCompleted {
            guard: challenge.guard.clone(),
            account: account.reference(),
            step: step.step,
            method,
        })
        .await?;
    }
    let fresh = by_id(challenge.id)
        .first()
        .await?
        .ok_or(AuthenticationError::ChallengeInvalid)?;
    if remaining.is_empty() {
        return Ok(LoginResult::Authenticated(finalize(guard, &fresh, context).await?));
    }
    Ok(LoginResult::ChallengeRequired(PendingChallenge {
        token: token.to_owned(),
        expires_at: fresh.expires_at,
        method: fresh.method,
        completed: fresh.completed(),
        remaining: fresh.remaining()?,
        attempts_left: fresh.attempts_left(),
        challenge_id: Some(fresh.id),
    }))
}

/// Claims a completed challenge once and signs the account in.
pub(crate) async fn finalize(
    guard: &GuardConfig,
    challenge: &LoginChallenge,
    context: &SessionContext,
) -> Result<TokenPair> {
    let account = account_of(guard, challenge).await?;
    let identifier = challenge
        .context_value("identifier")
        .and_then(Value::as_str)
        .map(str::to_owned);
    super::login::ensure_can_login(
        guard,
        account.as_ref(),
        challenge.method,
        context,
        identifier.as_deref(),
    )
    .await?;
    let now = laravel::now().timestamp();
    let stored_version = challenge
        .context_value("token_version")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if stored_version != account.token_version() {
        update!(by_id(challenge.id).filter(LoginChallenge::invalidated_at.is_null()) {
            invalidated_at: Some(now),
            invalidated_reason: Some("superseded".to_owned()),
        })
        .await?;
        return Err(AuthenticationError::ChallengeInvalid);
    }
    let claimed = update!(by_id(challenge.id)
        .filter(LoginChallenge::completed_at.is_null())
        .filter(LoginChallenge::invalidated_at.is_null())
        .filter(LoginChallenge::version.eq(challenge.version)) {
        completed_at: Some(now),
    })
    .await?;
    if claimed == 0 {
        super::activity::record(
            guard,
            LoginActivityData::new(
                guard.name(),
                ActivityType::ChallengeStep,
                ActivityOutcome::Replayed,
                context,
            )
            .account(Some(account.as_ref()))
            .challenge_id(Some(challenge.id)),
        )
        .await?;
        return Err(AuthenticationError::ChallengeInvalid);
    }
    let mut amr = challenge.auth_methods();
    amr.push(AuthMethodReference::Mfa);
    let auth_time = challenge
        .context_value("auth_time")
        .and_then(Value::as_i64)
        .and_then(|seconds| laravel::time::Timestamp::from_second(seconds).ok())
        .unwrap_or(now);
    let flag = |key: &str| challenge.context_value(key).is_some_and(truthy);
    let login = PendingLogin {
        guard: guard.name().to_owned(),
        method: challenge.method,
        auth_methods: amr,
        auth_time,
        context: context.clone(),
        new_device: flag("new_device"),
        risk_level: challenge
            .context_value("risk_level")
            .and_then(Value::as_str)
            .and_then(RiskLevel::parse)
            .unwrap_or(RiskLevel::Low),
        notify_risk: flag("notify_risk"),
        challenge_id: Some(challenge.id),
        identifier,
        account,
    };
    super::login::complete_login(guard, login).await
}

/// PHP's `(bool)` of a JSON value.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty() && text != "0",
        Value::Array(items) => !items.is_empty(),
        Value::Object(_) => true,
    }
}
