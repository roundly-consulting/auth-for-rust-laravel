//! The bearer-token pipeline of a guard's routes (the PHP `auth:<jwt guard>` middleware): verify
//! for the guard's audience, check the scope, the denylist, the subject and the token version.

use jwt_for_rust_laravel::jwt;
use laravel::http::Request;

use crate::account::AuthAccount;
use crate::data::CurrentToken;
use crate::error::Result;
use crate::guard::GuardConfig;

/// The signed-in account and its token, `None` when the request carries no valid token or the
/// account is disabled (PHP `AccountUserProvider` never resolves a disabled account).
pub(crate) async fn authenticate(
    guard: &GuardConfig,
    request: &Request,
) -> Result<Option<(Box<dyn AuthAccount>, CurrentToken)>> {
    Ok(authenticate_any(guard, request)
        .await?
        .filter(|(account, _)| !account.is_disabled()))
}

/// As [`authenticate`], disabled accounts included: `EnsureAccountIsActive` answers
/// `account_disabled` for them.
pub(crate) async fn authenticate_any(
    guard: &GuardConfig,
    request: &Request,
) -> Result<Option<(Box<dyn AuthAccount>, CurrentToken)>> {
    let Some(token) = request.bearer_token() else {
        return Ok(None);
    };
    let api = jwt().await?;
    let settings = api.guard_settings(guard.jwt_guard()).await?;
    let claims = match api.verify_user_token(token, Some(&settings.audience)).await {
        Ok(claims) => claims,
        Err(error) if error.is_rejection() => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if claims.get_str("scope") != Some(settings.scope.as_str()) {
        return Ok(None);
    }
    let Some(jti) = claims.get_str("jti") else {
        return Ok(None);
    };
    if settings.check_denylist && api.denylist().await?.has(jti).await? {
        return Ok(None);
    }
    let Some(key) = claims
        .get_str("sub")
        .and_then(package_toolkit_for_rust_laravel::reference::parse_int_key)
    else {
        return Ok(None);
    };
    let Some(account) = guard.find_by_key(key).await? else {
        return Ok(None);
    };
    if account.key().to_string() != claims.get_str("sub").unwrap_or_default() {
        return Ok(None);
    }
    if !claims.has("tv") || claims.int("tv").ok() != Some(account.token_version()) {
        return Ok(None);
    }
    let Ok(current) = CurrentToken::from_claims(&claims) else {
        return Ok(None);
    };
    Ok(Some((account, current)))
}
