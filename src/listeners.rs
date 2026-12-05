//! The refresh-token reuse listener (PHP `ReportRefreshTokenReuse`): when refresh-tokens kills a
//! session for a replayed token, the owning guard reports it and mails the account.

use laravel::event::{Event, listener};
use refresh_tokens_for_rust_laravel::RefreshTokenReuseDetected;

use crate::data::NotificationData;
use crate::enums::NotificationType;
use crate::events::{RefreshTokenReuseReported, emit};

/// Reports a reused refresh token of an account a guard owns.
#[listener]
pub async fn report_refresh_token_reuse(event: Event<RefreshTokenReuseDetected>) -> laravel::Result<()> {
    let registry = crate::guard::registry().await?;
    let Some(guard) = registry.for_morph(&event.owner_type) else {
        return Ok(());
    };
    let Some(account) = guard.find_by_key(event.owner_id).await? else {
        return Ok(());
    };
    emit(RefreshTokenReuseReported {
        guard: guard.name().to_owned(),
        account: account.reference(),
        session_id: event.family_id.to_string(),
    })
    .await?;
    let data = NotificationData::new(guard.name()).replace("reason", "refresh_token_reuse");
    crate::internal::notify::send(&guard, NotificationType::RefreshTokenReuse, account.as_ref(), data).await?;
    Ok(())
}
