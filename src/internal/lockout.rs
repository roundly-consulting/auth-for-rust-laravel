//! The hard lock after repeated failed passwords (PHP `Lockout`).

use crate::account::{AccountWrite, AuthAccount};
use crate::data::NotificationData;
use crate::enums::NotificationType;
use crate::error::Result;
use crate::events::{AccountLocked, emit};
use crate::guard::GuardConfig;

/// Counts a failed password; at the threshold, locks the account. Whether this call locked it.
pub(crate) async fn record_failure(guard: &GuardConfig, account: &mut dyn AuthAccount) -> Result<bool> {
    let settings = guard.settings().lockout;
    if !settings.enabled || account.is_locked() {
        return Ok(false);
    }
    account.count_failed_login(settings.threshold).await?;
    let until = crate::support::after(settings.duration);
    if !account.claim_lock(settings.threshold, until).await? {
        return Ok(false);
    }
    emit(AccountLocked {
        guard: guard.name().to_owned(),
        account: account.reference(),
        until,
        actor: None,
    })
    .await?;
    super::notify::send(
        guard,
        NotificationType::AccountLocked,
        account,
        NotificationData::new(guard.name()),
    )
    .await?;
    Ok(true)
}

/// Seconds until the lock lapses, at least 1.
pub(crate) fn seconds_remaining(account: &dyn AuthAccount) -> u64 {
    account.locked_until().map_or(1, |until| {
        u64::try_from(crate::support::seconds_until(until).max(1)).unwrap_or(1)
    })
}

/// Clears the failed-login count after a successful password.
pub(crate) async fn reset(guard: &GuardConfig, account: &mut dyn AuthAccount) -> Result<()> {
    if !guard.settings().lockout.enabled || account.failed_login_count() == 0 {
        return Ok(());
    }
    account
        .write(AccountWrite {
            failed_login_count: Some(0),
            ..AccountWrite::default()
        })
        .await
}
