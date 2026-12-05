//! Route middleware (PHP `Http\Middleware\*`, aliased `authentication.*`). Each takes the guard
//! it checks (the default guard when `None`): the PHP request attribute is explicit here.

use laravel::http::header::{CACHE_CONTROL, HeaderValue, PRAGMA};
use laravel::http::{Middleware, Next};
use laravel::http::{Request, Response};
use package_toolkit_for_rust_laravel::locale;

use crate::enums::EmailVerificationMode;
use crate::error::AuthenticationError;
use crate::guard::GuardConfig;

/// Marks a response `Cache-Control: no-store, private` + `Pragma: no-cache`.
pub fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

async fn guard(name: Option<&str>) -> crate::Result<std::sync::Arc<GuardConfig>> {
    let registry = crate::guard::registry().await?;
    let name = name.unwrap_or(registry.default_name()).to_owned();
    registry.get(&name)
}

fn refuse(error: AuthenticationError) -> laravel::Result<Response> {
    super::failure(error)
}

/// `authentication.no-store`: no caching of the response.
#[derive(Debug, Clone, Copy, Default)]
pub struct PreventResponseCaching;

impl Middleware for PreventResponseCaching {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        Ok(no_store(next.run(request).await))
    }
}

/// `authentication.active`: a disabled account gets `account_disabled`.
#[derive(Debug, Clone, Default)]
pub struct EnsureAccountIsActive {
    /// The guard (default guard when `None`).
    pub guard: Option<String>,
}

impl Middleware for EnsureAccountIsActive {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = match guard(self.guard.as_deref()).await {
            Ok(config) => config,
            Err(error) => return refuse(error),
        };
        match crate::internal::bearer::authenticate_any(&config, &request).await {
            Ok(Some((account, _))) if account.is_disabled() => refuse(AuthenticationError::AccountDisabled),
            Ok(_) => Ok(next.run(request).await),
            Err(error) => refuse(error),
        }
    }
}

/// `authentication.verified`: an unverified account gets `email_not_verified` when the guard
/// enforces verification.
#[derive(Debug, Clone, Default)]
pub struct EnsureEmailIsVerified {
    /// The guard (default guard when `None`).
    pub guard: Option<String>,
}

impl Middleware for EnsureEmailIsVerified {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = match guard(self.guard.as_deref()).await {
            Ok(config) => config,
            Err(error) => return refuse(error),
        };
        let enforced = matches!(
            config.settings().verification.mode,
            EmailVerificationMode::RequiredForActions | EmailVerificationMode::RequiredForLogin
        );
        match crate::internal::bearer::authenticate(&config, &request).await {
            Ok(Some((account, _))) if enforced && !account.has_verified_email() => {
                refuse(AuthenticationError::EmailNotVerified)
            }
            Ok(_) => Ok(next.run(request).await),
            Err(error) => refuse(error),
        }
    }
}

/// `authentication.reauthenticated:{seconds}`: requires a recent re-authentication.
#[derive(Debug, Clone, Default)]
pub struct RequireRecentAuthentication {
    /// The window in seconds (the guard's timeout when `None`).
    pub seconds: Option<i64>,
    /// The guard (default guard when `None`).
    pub guard: Option<String>,
}

impl Middleware for RequireRecentAuthentication {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = match guard(self.guard.as_deref()).await {
            Ok(config) => config,
            Err(error) => return refuse(error),
        };
        let (account, current) = match crate::internal::bearer::authenticate(&config, &request).await {
            Ok(Some(signed_in)) => signed_in,
            Ok(None) => return refuse(AuthenticationError::Unauthenticated),
            Err(error) => return refuse(error),
        };
        match crate::internal::reauth::ensure_recent(&config, &current, account.as_ref(), self.seconds).await {
            Ok(()) => Ok(next.run(request).await),
            Err(error) => refuse(error),
        }
    }
}

/// `authentication.locale`: the signed-in account's locale, else the negotiated one.
#[derive(Debug, Clone, Default)]
pub struct ApplyAccountLocale {
    /// The guard (default guard when `None`).
    pub guard: Option<String>,
}

impl Middleware for ApplyAccountLocale {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = match guard(self.guard.as_deref()).await {
            Ok(config) => config,
            Err(error) => return refuse(error),
        };
        let account_locale = match crate::internal::bearer::authenticate(&config, &request).await {
            Ok(signed_in) => signed_in.and_then(|(account, _)| account.locale()),
            Err(error) => return refuse(error),
        };
        if let Some(locale) = account_locale.or_else(|| config.locale.negotiate(&request, &config)) {
            locale::set(locale);
        }
        Ok(next.run(request).await)
    }
}
