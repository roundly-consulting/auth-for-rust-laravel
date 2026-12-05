//! What an account has enrolled (PHP `ReauthenticationMethods::hasTotp` / `hasPasskeys`).

use passkeys_for_rust_laravel::passkeys;

use crate::account::AuthAccount;
use crate::error::Result;
use crate::guard::GuardConfig;

/// Two-factor is offered and confirmed on the account.
pub(crate) fn has_totp(guard: &GuardConfig, account: &dyn AuthAccount) -> bool {
    guard.two_factor_enabled()
        && account
            .two_factor_ref()
            .is_some_and(|two_factor| two_factor.two_factor_state().enabled())
}

/// Passkeys are offered and the account has one.
pub(crate) async fn has_passkeys(guard: &GuardConfig, account: &dyn AuthAccount) -> Result<bool> {
    if !guard.passkeys_enabled() {
        return Ok(false);
    }
    let Some(user) = account.passkey_user() else {
        return Ok(false);
    };
    Ok(passkeys().await?.exists(user).await?)
}
