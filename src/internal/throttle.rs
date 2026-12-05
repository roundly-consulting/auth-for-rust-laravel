//! Rate limits (PHP `Throttle` + `ThrottleKey`): fixed windows per guard, kind and
//! identifier/IP, released again when a login goes through.

use crate::account::AuthAccount;
use crate::data::{LoginActivityData, SessionContext};
use crate::enums::{ActivityOutcome, ActivityType, ThrottleKind};
use crate::error::{AuthenticationError, Result};
use crate::events::{LoginThrottled, emit};
use crate::guard::GuardConfig;
use crate::support::{compose, hasher, limiter, php_trim};

/// The key of one limit: `authentication:{guard}:{kind}:{id|ip}`.
pub(crate) fn key(guard: &str, kind: ThrottleKind, identifier: Option<&str>, ip: Option<&str>) -> Result<String> {
    let id = match identifier {
        Some(identifier) => hasher::identifier(guard, &compose(php_trim(identifier)).to_lowercase())?,
        None => "-".to_owned(),
    };
    let ip = ip.unwrap_or("-");
    let discriminator = match kind {
        ThrottleKind::Login | ThrottleKind::EmailRequest | ThrottleKind::Verification => format!("{id}|{ip}"),
        ThrottleKind::LoginIp | ThrottleKind::EmailRequestIp | ThrottleKind::Refresh | ThrottleKind::Registration => {
            ip.to_owned()
        }
        ThrottleKind::LoginAccount | ThrottleKind::EmailRequestAccount | ThrottleKind::Reauthentication => id,
    };
    Ok(format!("authentication:{guard}:{}:{discriminator}", kind.as_str()))
}

/// The key of the account-exists mail cooldown.
pub(crate) fn account_exists_key(guard: &str, email: &str) -> Result<String> {
    Ok(format!(
        "authentication:{guard}:account-exists:{}",
        hasher::identifier(guard, &compose(php_trim(email)).to_lowercase())?
    ))
}

/// The per-account login bucket of a resolved account: every identifier that finds the account
/// (another identifier column, an accent variant a case-insensitive collation matches) shares it.
pub(crate) fn account_key(guard: &str, account: &dyn AuthAccount) -> Result<String> {
    let id = hasher::identifier(guard, &format!("#{}:{}", account.morph(), account.key()))?;
    Ok(format!(
        "authentication:{guard}:{}:#{id}",
        ThrottleKind::LoginAccount.as_str()
    ))
}

/// Takes one attempt of each kind; over any limit, gives every taken attempt back and fails with
/// [`AuthenticationError::TooManyAttempts`].
pub(crate) async fn attempt(
    guard: &GuardConfig,
    kinds: &[ThrottleKind],
    identifier: Option<&str>,
    context: &SessionContext,
    record_as: Option<ActivityType>,
) -> Result<()> {
    let mut keyed = Vec::with_capacity(kinds.len());
    for kind in kinds {
        keyed.push((
            *kind,
            key(guard.name(), *kind, identifier, context.ip_address.as_deref())?,
        ));
    }
    attempt_keys(guard, &keyed, identifier, context, record_as).await
}

/// Takes one attempt of the account's login bucket (see [`account_key`]).
pub(crate) async fn attempt_account(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    identifier: Option<&str>,
    context: &SessionContext,
    record_as: Option<ActivityType>,
) -> Result<()> {
    let keyed = [(ThrottleKind::LoginAccount, account_key(guard.name(), account)?)];
    attempt_keys(guard, &keyed, identifier, context, record_as).await
}

/// Gives one attempt of the account's login bucket back.
pub(crate) async fn release_account(guard: &GuardConfig, key: &str) -> Result<()> {
    if limiter::attempts(key).await? > 0 {
        limiter::increment(key, guard.settings().throttle(ThrottleKind::LoginAccount).decay, -1).await?;
    }
    Ok(())
}

async fn attempt_keys(
    guard: &GuardConfig,
    keyed: &[(ThrottleKind, String)],
    identifier: Option<&str>,
    context: &SessionContext,
    record_as: Option<ActivityType>,
) -> Result<()> {
    let mut taken: Vec<(String, i64)> = Vec::new();
    for (kind, key) in keyed {
        let key = key.clone();
        let limit = guard.settings().throttle(*kind);
        taken.push((key.clone(), limit.decay));
        if limiter::increment(&key, limit.decay, 1).await? <= limit.max {
            continue;
        }
        for (taken_key, decay) in &taken {
            limiter::increment(taken_key, *decay, -1).await?;
        }
        let retry_after = limiter::available_in(&key).await?.max(1);
        emit(LoginThrottled {
            guard: guard.name().to_owned(),
            kind: *kind,
            retry_after,
            context: context.clone(),
        })
        .await?;
        if let Some(kind_recorded) = record_as {
            super::activity::record(
                guard,
                LoginActivityData::new(guard.name(), kind_recorded, ActivityOutcome::Throttled, context)
                    .reason(kind.as_str())
                    .identifier(identifier),
            )
            .await?;
        }
        return Err(AuthenticationError::too_many_attempts(
            u64::try_from(retry_after).unwrap_or(1),
        ));
    }
    Ok(())
}

/// Gives one attempt of each kind back.
pub(crate) async fn release(
    guard: &GuardConfig,
    kinds: &[ThrottleKind],
    identifier: Option<&str>,
    ip: Option<&str>,
) -> Result<()> {
    for kind in kinds {
        let key = key(guard.name(), *kind, identifier, ip)?;
        if limiter::attempts(&key).await? > 0 {
            limiter::increment(&key, guard.settings().throttle(*kind).decay, -1).await?;
        }
    }
    Ok(())
}

/// Forgets one limit.
pub(crate) async fn clear(
    guard: &GuardConfig,
    kind: ThrottleKind,
    identifier: Option<&str>,
    ip: Option<&str>,
) -> Result<()> {
    limiter::clear(&key(guard.name(), kind, identifier, ip)?).await
}

/// Whether a once-per-`seconds` action may run now.
pub(crate) async fn cooldown(key: &str, seconds: i64) -> Result<bool> {
    if seconds <= 0 {
        return Ok(true);
    }
    Ok(limiter::increment(key, seconds, 1).await? == 1)
}

/// The ten-minute cooldown of the account-exists mail.
pub(crate) async fn account_exists_cooldown(guard: &GuardConfig, email: &str) -> Result<bool> {
    cooldown(&account_exists_key(guard.name(), email)?, 600).await
}
