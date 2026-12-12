//! The host jwt bridge (PHP `AccountUserProvider` + `TokenVersionResolver`): a host that guards its
//! own routes with `Authenticate::via::<JwtGuard<User>>()` implements jwt's `JwtUser` with
//! [`jwt_user!`](crate::jwt_user), so those routes refuse disabled and trashed accounts and every
//! token a token-version bump revoked, as the package's own routes do.
//!
//! ```ignore
//! impl jwt_for_rust_laravel::JwtUser for User {
//!     auth_for_rust_laravel::jwt_user!();
//! }
//! ```

use jwt_for_rust_laravel::Claims;

use crate::account::{Account, AuthAccount, live_query};

/// The live, enabled account a verified token's `sub` names: a key of this build's type in its
/// canonical spelling (`"05"` names nobody, see [`AccountKey`](crate::AccountKey)), soft-deleted and
/// disabled accounts excluded.
///
/// # Errors
///
/// A database failure (the guard answers it as a server error, never as "unauthenticated").
pub async fn account_from_claims<A: Account>(claims: &Claims) -> laravel::Result<Option<A>> {
    let Some(key) = claims.get_str("sub").and_then(crate::keys::parse_str) else {
        return Ok(None);
    };
    let account = live_query::<A>().filter(A::META.key.eq(key)).first().await?;
    Ok(account.filter(|account| !AuthAccount::is_disabled(account)))
}

/// Implements jwt's `JwtUser` for an [`Account`] model: [`account_from_claims`] resolves the
/// user, and the token's `tv` must equal the account's token version.
#[macro_export]
macro_rules! jwt_user {
    () => {
        fn from_claims(
            claims: &$crate::__private::Claims,
        ) -> impl ::core::future::Future<
            Output = ::core::result::Result<::core::option::Option<Self>, $crate::__private::LaravelError>,
        > + ::core::marker::Send {
            $crate::account_from_claims::<Self>(claims)
        }

        fn token_version(&self) -> $crate::__private::TokenVersion {
            $crate::__private::TokenVersion::Current(<Self as $crate::AuthAccount>::token_version(self))
        }
    };
}
