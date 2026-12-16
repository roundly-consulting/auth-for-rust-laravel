//! Authentication for Laravel Rust: password, magic-link, email-code and passkey logins,
//! challenges (two-factor, passkeys, enrolment), refresh-token sessions, registration,
//! invitations, email verification and change, password reset and change, re-authentication,
//! lockout, rate limits, login activity and en/sk notification mails, over a JSON API whose
//! responses match the PHP twin `auth-for-laravel` byte for byte.

pub mod account;
pub mod actions;
mod bridge;
mod commands;
pub mod config;
pub mod data;
pub mod enums;
mod error;
pub mod events;
pub mod guard;
pub mod http;
mod internal;
pub(crate) mod keys;
mod listeners;
mod manager;
pub mod models;
mod provider;
mod scaffold;
pub mod schema;
pub mod services;
pub(crate) mod support;
#[cfg(feature = "testing")]
pub mod testing;

pub use account::{Account, AccountWrite, AuthAccount};
pub use bridge::account_from_claims;
pub use config::{AuthenticationConfig, GuardSettings};
pub use error::{AuthenticationError, Result};
pub use guard::{
    AccountRepository, AuthGuard, AuthNotification, DefaultNotification, GuardConfig, GuardRegistry, ModelAccounts,
    NewAccountRow, RouteHook,
};
pub use internal::tokens::JwtAccessTokenRevoker;
pub use keys::{AccountKey, account_key_type};
pub use manager::{
    AuthenticationManager, ChallengesContext, EmailContext, GuardContext, InvitationsContext, PasskeysContext,
    PasswordsContext, ReauthenticationContext, TwoFactorContext,
};
pub use provider::{AuthenticationServiceProvider, guard_problems, problems};
pub use support::mail::{AuthenticationMail, MailAction, MailContent};

// Hosts implement the service traits (`async_trait`), name actors and inviters (`ModelRef`) and call
// the enums' `label()`/`to_options()` (`Helpers`) without adding the toolkit or the enums crate.
pub use enums_for_rust_laravel::Helpers;
pub use package_toolkit_for_rust_laravel::async_trait;
/// The host-model soft-delete hook every account model implements (`impl SoftDeletable for User {}`),
/// shared with refresh-tokens, two-factor and passkeys.
pub use package_toolkit_for_rust_laravel::database::SoftDeletable;
pub use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

/// The API of the running application: `authentication().await?.guard(None)?.attempt(…)`.
///
/// # Errors
///
/// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside a running
/// application (never a panic), or the container's error before [`AuthenticationServiceProvider`]
/// registered.
pub async fn authentication() -> Result<laravel::container::Inject<AuthenticationManager>> {
    Ok(package_toolkit_for_rust_laravel::app::resolve::<AuthenticationManager>().await?)
}

/// The translation namespace: `authentication::messages.errors.invalid_credentials`.
pub const NAMESPACE: &str = "authentication";

#[doc(hidden)]
pub mod __private {
    pub use crate::commands::wiring_snippet;
    pub use jwt_for_rust_laravel::{Claims, TokenVersion};
    pub use laravel::Error as LaravelError;
    pub use laravel::hash::PasswordHash;
    pub use laravel::model::Column;
    pub use laravel::time::Timestamp;
}

/// The keyed digests and keys the PHP contract goldens pin (not part of the API).
#[doc(hidden)]
pub mod __contract {
    use crate::enums::ThrottleKind;
    use crate::error::Result;

    pub fn link(guard: &str, purpose: &str, token: &str) -> Result<String> {
        crate::support::hasher::link(guard, purpose, token)
    }

    pub fn code(guard: &str, purpose: &str, email: &str, code: &str) -> Result<String> {
        crate::support::hasher::code(guard, purpose, email, code)
    }

    pub fn fingerprint(guard: &str, parts: &[Option<&str>]) -> Result<String> {
        crate::support::hasher::fingerprint(guard, parts)
    }

    pub fn identifier(guard: &str, identifier: &str) -> Result<String> {
        crate::support::hasher::identifier(guard, identifier)
    }

    pub fn throttle_key(guard: &str, kind: ThrottleKind, identifier: Option<&str>, ip: Option<&str>) -> Result<String> {
        crate::internal::throttle::key(guard, kind, identifier, ip)
    }

    pub fn account_exists_key(guard: &str, email: &str) -> Result<String> {
        crate::internal::throttle::account_exists_key(guard, email)
    }

    pub fn mail(kind: crate::enums::NotificationType, data: &crate::data::NotificationData) -> crate::MailContent {
        crate::support::mail::render(kind, data)
    }

    pub fn encode(value: &serde_json::Value) -> String {
        crate::support::json::encode(value)
    }

    pub fn render_url(template: &str, frontend: Option<&str>, guard: &str, token: &str, email: Option<&str>) -> String {
        crate::support::urls::render(template, frontend, guard, token, email)
    }
}
