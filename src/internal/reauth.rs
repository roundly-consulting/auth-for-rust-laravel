//! Re-authentication state (PHP `ReauthenticationMarker`, `ReauthenticationMethods`, `Actors`,
//! `SensitiveActionGate`).

use std::time::Duration;

use laravel::cache::Repository;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use serde::{Deserialize, Serialize};

use crate::account::AuthAccount;
use crate::config::AuthenticationConfig;
use crate::data::{CurrentToken, ReauthenticationProof};
use crate::enums::{AuthMethodReference, ReauthenticationMethod, SensitiveAction};
use crate::error::{AuthenticationError, Result};
use crate::guard::GuardConfig;

fn store() -> Result<Repository> {
    let name = AuthenticationConfig::current()
        .and_then(|config| config.reauthentication_store)
        .filter(|name| !name.trim().is_empty());
    let manager = laravel::cache::manager();
    Ok(match name {
        Some(name) => manager.store(&name)?,
        None => manager.default_store()?,
    })
}

fn key(guard: &str, session_key: &str) -> String {
    format!("authentication:reauth:{guard}:{session_key}")
}

fn ttl(seconds: i64) -> Duration {
    Duration::from_secs(seconds.max(1).unsigned_abs())
}

#[derive(Serialize, Deserialize)]
struct StoredProof {
    method: String,
    at: i64,
}

/// Stores a proof for the session.
pub(crate) async fn put(guard: &str, session_key: &str, proof: &ReauthenticationProof, seconds: i64) -> Result<()> {
    let stored = StoredProof {
        method: proof.method.as_str().to_owned(),
        at: proof.at.as_second(),
    };
    store()?.put(&key(guard, session_key), stored, ttl(seconds)).await?;
    Ok(())
}

/// The session's proof.
pub(crate) async fn proof(guard: &str, session_key: &str) -> Result<Option<ReauthenticationProof>> {
    let stored: Option<StoredProof> = store()?.get(&key(guard, session_key)).await.ok().flatten();
    Ok(stored.and_then(|stored| {
        Some(ReauthenticationProof {
            method: ReauthenticationMethod::parse(&stored.method)?,
            at: laravel::time::Timestamp::from_second(stored.at).ok()?,
        })
    }))
}

/// Binds a passkey ceremony to the session.
pub(crate) async fn bind_ceremony(guard: &str, session_key: &str, ceremony: &str, seconds: i64) -> Result<()> {
    store()?
        .put(
            &format!("{}:ceremony", key(guard, session_key)),
            ceremony.to_owned(),
            ttl(seconds),
        )
        .await?;
    Ok(())
}

/// Takes the session's passkey ceremony.
pub(crate) async fn pull_ceremony(guard: &str, session_key: &str) -> Result<Option<String>> {
    Ok(store()?
        .pull::<String>(&format!("{}:ceremony", key(guard, session_key)))
        .await
        .ok()
        .flatten())
}

/// The methods the account may re-authenticate with.
pub(crate) async fn available(guard: &GuardConfig, account: &dyn AuthAccount) -> Result<Vec<ReauthenticationMethod>> {
    let has_totp = super::factors::has_totp(guard, account);
    let has_passkeys = super::factors::has_passkeys(guard, account).await?;
    let strong = has_totp || has_passkeys;
    let settings = &guard.settings().reauthentication;
    let restrict = strong && settings.require_second_factor_when_enrolled;
    Ok(settings
        .methods
        .iter()
        .copied()
        .filter(|method| match method {
            ReauthenticationMethod::Password => !restrict && account.has_password(),
            ReauthenticationMethod::Totp | ReauthenticationMethod::RecoveryCode => has_totp,
            ReauthenticationMethod::Passkey => has_passkeys,
            ReauthenticationMethod::EmailOtp => !strong && !account.has_password() && account.email().is_some(),
        })
        .collect())
}

/// Whether re-authentication must prove a second factor.
pub(crate) async fn require_second_factor(guard: &GuardConfig, account: &dyn AuthAccount) -> Result<bool> {
    Ok(guard.settings().reauthentication.require_second_factor_when_enrolled
        && (super::factors::has_totp(guard, account) || super::factors::has_passkeys(guard, account).await?))
}

/// Fails with [`AuthenticationError::ReauthenticationRequired`] unless the session proved
/// itself within `seconds` (PHP `EnsureRecentlyAuthenticated`).
pub(crate) async fn ensure_recent(
    guard: &GuardConfig,
    current: &CurrentToken,
    account: &dyn AuthAccount,
    seconds: Option<i64>,
) -> Result<()> {
    guard.ensure_owns(account)?;
    let settings = &guard.settings().reauthentication;
    let window = crate::support::before(seconds.unwrap_or(settings.timeout));
    let second_factor = require_second_factor(guard, account).await?;
    if settings.fresh_login_counts
        && current.auth_time.is_some_and(|at| at >= window)
        && (!second_factor || AuthMethodReference::proves_second_factor(&current.auth_methods))
    {
        return Ok(());
    }
    if let Some(proof) = proof(guard.name(), current.session_key()).await?
        && proof.at >= window
        && (!second_factor || proof.method.is_second_factor())
    {
        return Ok(());
    }
    Err(AuthenticationError::ReauthenticationRequired {
        methods: available(guard, account).await?,
    })
}

/// Requires a recent re-authentication when the guard lists the action.
pub(crate) async fn gate(
    guard: &GuardConfig,
    action: SensitiveAction,
    current: &CurrentToken,
    account: &dyn AuthAccount,
) -> Result<()> {
    if guard.settings().requires_reauthentication(action) {
        ensure_recent(guard, current, account, None).await?;
    }
    Ok(())
}

/// The actor when it is someone other than the account (PHP `Actors::other`).
pub(crate) fn other_actor(
    account: &dyn AuthAccount,
    actor: Option<&ModelRef>,
    current: Option<&CurrentToken>,
) -> Result<Option<ModelRef>> {
    let Some(actor) = actor else {
        return Ok(None);
    };
    if *actor == account.reference() {
        return Ok(None);
    }
    if current.is_some() {
        return Err(AuthenticationError::InvalidArgument(
            "Another actor cannot keep a current token: leave out the current token when passing an actor.".to_owned(),
        ));
    }
    Ok(Some(actor.clone()))
}
