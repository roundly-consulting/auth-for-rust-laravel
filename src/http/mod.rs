//! The JSON API of a guard (PHP `Http\*`): the route table, the controllers, the resources and
//! the middleware.
//!
//! A guard with `routes.enabled` mounts its routes at boot; mount one yourself, inside your
//! own middleware, with [`routes`]:
//!
//! ```ignore
//! router.middleware(MyMiddleware).group(|route| auth_for_rust_laravel::http::routes(route, &guard));
//! ```

mod controllers;
mod input;
pub mod middleware;
pub mod resources;

use std::sync::Arc;

use laravel::http::{Request, Response};
use laravel::routing::{Params, Router};
use serde_json::Value;

use crate::data::SessionContext;
use crate::enums::{
    EmailVerificationMode, LoginMethod, PasskeyMode, ReauthenticationMethod, RegistrationMode, TwoFactorMode,
};
use crate::error::AuthenticationError;
use crate::guard::GuardConfig;

pub(crate) use self::input::Input;

/// One route of a guard's API (PHP `RouteDefinition`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDefinition {
    /// The group `routes.only` / `routes.except` select by.
    pub group: &'static str,
    /// The HTTP method.
    pub method: &'static str,
    /// The URI under the guard's prefix.
    pub uri: &'static str,
    /// The PHP route name under the guard's name prefix.
    pub name: &'static str,
    /// Whether the route needs a signed-in account.
    pub authenticated: bool,
}

const fn route(
    group: &'static str,
    method: &'static str,
    uri: &'static str,
    name: &'static str,
    authenticated: bool,
) -> RouteDefinition {
    RouteDefinition {
        group,
        method,
        uri,
        name,
        authenticated,
    }
}

/// The guard's routes, with the PHP twin's groups, URIs and names, filtered by what the guard
/// enables and by `routes.only` / `routes.except`.
#[must_use]
#[allow(clippy::too_many_lines, reason = "the PHP route table, one line per route")]
pub fn definitions(guard: &GuardConfig) -> Vec<RouteDefinition> {
    let settings = guard.settings();
    let two_factor = settings.two_factor.mode != TwoFactorMode::Off;
    let passkeys = settings.passkeys.mode != PasskeyMode::Off;
    let enrolment = settings.challenge.allow_enrolment;
    let invitations = settings.invitations.enabled;
    let manage = invitations && settings.routes.invitations_management;
    let verification = settings.verification.mode != EmailVerificationMode::Off;
    let method = |login: LoginMethod| settings.login_method_enabled(login);
    let all = [
        (
            route("login", "POST", "login", "login", false),
            method(LoginMethod::Password),
        ),
        (
            route("login", "POST", "login/magic-link", "login.magic-link", false),
            method(LoginMethod::MagicLink),
        ),
        (
            route(
                "login",
                "POST",
                "login/magic-link/consume",
                "login.magic-link.consume",
                false,
            ),
            method(LoginMethod::MagicLink),
        ),
        (
            route("login", "POST", "login/otp", "login.otp", false),
            method(LoginMethod::EmailOtp),
        ),
        (
            route("login", "POST", "login/otp/verify", "login.otp.verify", false),
            method(LoginMethod::EmailOtp),
        ),
        (
            route("login", "POST", "login/passkey/options", "login.passkey.options", false),
            method(LoginMethod::Passkey),
        ),
        (
            route("login", "POST", "login/passkey", "login.passkey", false),
            method(LoginMethod::Passkey),
        ),
        (
            route(
                "challenge",
                "POST",
                "challenge/two-factor",
                "challenge.two-factor",
                false,
            ),
            two_factor,
        ),
        (
            route(
                "challenge",
                "POST",
                "challenge/two-factor/enrol",
                "challenge.two-factor.enrol",
                false,
            ),
            two_factor && enrolment,
        ),
        (
            route(
                "challenge",
                "POST",
                "challenge/two-factor/enrol/confirm",
                "challenge.two-factor.enrol.confirm",
                false,
            ),
            two_factor && enrolment,
        ),
        (
            route(
                "challenge",
                "POST",
                "challenge/passkey/options",
                "challenge.passkey.options",
                false,
            ),
            passkeys,
        ),
        (
            route("challenge", "POST", "challenge/passkey", "challenge.passkey", false),
            passkeys,
        ),
        (
            route(
                "challenge",
                "POST",
                "challenge/passkey/enrol/options",
                "challenge.passkey.enrol.options",
                false,
            ),
            passkeys && enrolment,
        ),
        (
            route(
                "challenge",
                "POST",
                "challenge/passkey/enrol",
                "challenge.passkey.enrol",
                false,
            ),
            passkeys && enrolment,
        ),
        (route("tokens", "POST", "refresh", "refresh", false), true),
        (
            route("registration", "POST", "register", "register", false),
            settings.registration.mode != RegistrationMode::Closed,
        ),
        (
            route(
                "invitations",
                "POST",
                "invitations/preview",
                "invitations.preview",
                false,
            ),
            invitations,
        ),
        (
            route("invitations", "POST", "invitations/accept", "invitations.accept", false),
            invitations,
        ),
        (
            route("passwords", "POST", "password/forgot", "password.forgot", false),
            settings.password_reset_enabled(),
        ),
        (
            route("passwords", "POST", "password/reset", "password.reset", false),
            settings.password_reset_enabled(),
        ),
        (
            route("passwords", "PUT", "password", "password.update", true),
            settings.passwords.change_enabled,
        ),
        (
            route("email", "POST", "email/verify", "email.verify", false),
            verification,
        ),
        (
            route("email", "POST", "email/verification/resend", "email.resend", false),
            verification,
        ),
        (
            route("email", "POST", "email/verification", "email.send", true),
            verification,
        ),
        (
            route("email", "POST", "email/change", "email.change", true),
            settings.email_change.enabled,
        ),
        (
            route("email", "POST", "email/change/confirm", "email.change.confirm", false),
            settings.email_change.enabled,
        ),
        (route("account", "GET", "me", "me", true), true),
        (route("account", "PATCH", "locale", "locale", true), true),
        (route("account", "POST", "reauthenticate", "reauthenticate", true), true),
        (
            route(
                "account",
                "POST",
                "reauthenticate/passkey/options",
                "reauthenticate.passkey.options",
                true,
            ),
            passkeys,
        ),
        (
            route("account", "POST", "reauthenticate/otp", "reauthenticate.otp", true),
            settings
                .reauthentication
                .methods
                .contains(&ReauthenticationMethod::EmailOtp),
        ),
        (
            route("account", "GET", "activity", "activity", true),
            settings.activity.enabled,
        ),
        (route("sessions", "POST", "logout", "logout", true), true),
        (route("sessions", "POST", "logout/others", "logout.others", true), true),
        (
            route("sessions", "POST", "logout/everywhere", "logout.everywhere", true),
            true,
        ),
        (route("sessions", "GET", "sessions", "sessions", true), true),
        (
            route("sessions", "DELETE", "sessions/{session}", "sessions.destroy", true),
            true,
        ),
        (
            route("two-factor", "GET", "two-factor", "two-factor.show", true),
            two_factor,
        ),
        (
            route("two-factor", "POST", "two-factor", "two-factor.enable", true),
            two_factor,
        ),
        (
            route("two-factor", "POST", "two-factor/confirm", "two-factor.confirm", true),
            two_factor,
        ),
        (
            route("two-factor", "DELETE", "two-factor", "two-factor.disable", true),
            settings.two_factor.mode == TwoFactorMode::Optional,
        ),
        (
            route(
                "two-factor",
                "POST",
                "two-factor/recovery-codes",
                "two-factor.recovery-codes",
                true,
            ),
            two_factor,
        ),
        (
            route("invitations.manage", "GET", "invitations", "invitations.index", true),
            manage,
        ),
        (
            route("invitations.manage", "POST", "invitations", "invitations.store", true),
            manage,
        ),
        (
            route(
                "invitations.manage",
                "POST",
                "invitations/{invitation}/resend",
                "invitations.resend",
                true,
            ),
            manage,
        ),
        (
            route(
                "invitations.manage",
                "DELETE",
                "invitations/{invitation}",
                "invitations.destroy",
                true,
            ),
            manage,
        ),
        (route("passkeys", "GET", "passkeys", "passkeys.index", true), passkeys),
        (
            route("passkeys", "POST", "passkeys/options", "passkeys.options", true),
            passkeys,
        ),
        (route("passkeys", "POST", "passkeys", "passkeys.store", true), passkeys),
        (
            route("passkeys", "PATCH", "passkeys/{passkey}", "passkeys.update", true),
            passkeys,
        ),
        (
            route("passkeys", "DELETE", "passkeys/{passkey}", "passkeys.destroy", true),
            passkeys,
        ),
    ];
    let routes = &settings.routes;
    all.into_iter()
        .filter(|(definition, enabled)| {
            *enabled
                && (routes.only.is_empty() || routes.only.iter().any(|group| group == definition.group))
                && !routes.except.iter().any(|group| group == definition.group)
        })
        .map(|(definition, _)| definition)
        .collect()
}

/// The guard's route prefix (`routes.prefix`, `{guard}` replaced, slashes trimmed).
#[must_use]
pub fn prefix(guard: &GuardConfig) -> String {
    guard
        .settings()
        .routes
        .prefix
        .replace("{guard}", guard.name())
        .trim_matches('/')
        .to_owned()
}

/// The guard's route-name prefix (`routes.name`, `{guard}` replaced).
#[must_use]
pub fn name_prefix(guard: &GuardConfig) -> String {
    guard.settings().routes.name.replace("{guard}", guard.name())
}

macro_rules! mount {
    ($route:ident, $method:ident, $uri:expr, $guard:ident, $handler:path) => {{
        let guard = Arc::clone(&$guard);
        $route.$method($uri, move |request: Request| {
            let guard = Arc::clone(&guard);
            async move { $handler(&guard, request).await }
        });
    }};
    ($route:ident, $method:ident, $uri:expr, $guard:ident, $handler:path, param) => {{
        let guard = Arc::clone(&$guard);
        $route.$method($uri, move |Params(param): Params<String>, request: Request| {
            let guard = Arc::clone(&guard);
            async move { $handler(&guard, param, request).await }
        });
    }};
}

/// Mounts the guard's routes on `router` under its prefix, with the guard's
/// [`route_middleware`](crate::AuthGuard::route_middleware) on all of them and its
/// [`authenticated_middleware`](crate::AuthGuard::authenticated_middleware) on the signed-in ones.
/// Hosts that mount by hand call [`AuthenticationServiceProvider::mount`](crate::AuthenticationServiceProvider::mount).
pub fn routes(router: &mut Router, guard: &GuardConfig) {
    let (signed_in, public): (Vec<RouteDefinition>, Vec<RouteDefinition>) = definitions(guard)
        .into_iter()
        .partition(|definition| definition.authenticated);
    let name: Arc<str> = Arc::from(guard.name());
    let prefix = format!("/{}", prefix(guard));
    let outer = router.prefix(&prefix).middleware(middleware::PreventResponseCaching);
    let outer = match &guard.route_middleware {
        Some(hook) => hook(outer),
        None => outer,
    };
    let authenticated = guard.authenticated_middleware.clone();
    outer.group(|route| {
        for definition in &public {
            register(route, definition, &name);
        }
        let inner = route.prefix("");
        let inner = match &authenticated {
            Some(hook) => hook(inner),
            None => inner,
        };
        inner.group(|route| {
            for definition in &signed_in {
                register(route, definition, &name);
            }
        });
    });
}

fn register(route: &mut Router, definition: &RouteDefinition, guard: &Arc<str>) {
    use controllers as c;
    let uri = format!("/{}", definition.uri);
    let uri = uri.as_str();
    match definition.name {
        "login" => mount!(route, post, uri, guard, c::password_login),
        "login.magic-link" => mount!(route, post, uri, guard, c::request_magic_link),
        "login.magic-link.consume" => mount!(route, post, uri, guard, c::consume_magic_link),
        "login.otp" => mount!(route, post, uri, guard, c::request_email_otp),
        "login.otp.verify" => mount!(route, post, uri, guard, c::verify_email_otp),
        "login.passkey.options" => mount!(route, post, uri, guard, c::passkey_login_options),
        "login.passkey" => mount!(route, post, uri, guard, c::passkey_login),
        "challenge.two-factor" => mount!(route, post, uri, guard, c::challenge_two_factor),
        "challenge.two-factor.enrol" => mount!(route, post, uri, guard, c::challenge_two_factor_enrol),
        "challenge.two-factor.enrol.confirm" => mount!(route, post, uri, guard, c::challenge_two_factor_confirm),
        "challenge.passkey.options" => mount!(route, post, uri, guard, c::challenge_passkey_options),
        "challenge.passkey" => mount!(route, post, uri, guard, c::challenge_passkey),
        "challenge.passkey.enrol.options" => mount!(route, post, uri, guard, c::challenge_passkey_enrol_options),
        "challenge.passkey.enrol" => mount!(route, post, uri, guard, c::challenge_passkey_enrol),
        "refresh" => mount!(route, post, uri, guard, c::refresh),
        "register" => mount!(route, post, uri, guard, c::register),
        "invitations.preview" => mount!(route, post, uri, guard, c::invitation_preview),
        "invitations.accept" => mount!(route, post, uri, guard, c::invitation_accept),
        "password.forgot" => mount!(route, post, uri, guard, c::password_forgot),
        "password.reset" => mount!(route, post, uri, guard, c::password_reset),
        "password.update" => mount!(route, put, uri, guard, c::password_update),
        "email.verify" => mount!(route, post, uri, guard, c::email_verify),
        "email.resend" => mount!(route, post, uri, guard, c::email_resend),
        "email.send" => mount!(route, post, uri, guard, c::email_send),
        "email.change" => mount!(route, post, uri, guard, c::email_change),
        "email.change.confirm" => mount!(route, post, uri, guard, c::email_change_confirm),
        "me" => mount!(route, get, uri, guard, c::me),
        "locale" => mount!(route, patch, uri, guard, c::locale),
        "reauthenticate" => mount!(route, post, uri, guard, c::reauthenticate),
        "reauthenticate.passkey.options" => mount!(route, post, uri, guard, c::reauthenticate_passkey_options),
        "reauthenticate.otp" => mount!(route, post, uri, guard, c::reauthenticate_otp),
        "activity" => mount!(route, get, uri, guard, c::activity),
        "logout" => mount!(route, post, uri, guard, c::logout),
        "logout.others" => mount!(route, post, uri, guard, c::logout_others),
        "logout.everywhere" => mount!(route, post, uri, guard, c::logout_everywhere),
        "sessions" => mount!(route, get, uri, guard, c::sessions),
        "sessions.destroy" => mount!(route, delete, uri, guard, c::session_destroy, param),
        "two-factor.show" => mount!(route, get, uri, guard, c::two_factor_show),
        "two-factor.enable" => mount!(route, post, uri, guard, c::two_factor_enable),
        "two-factor.confirm" => mount!(route, post, uri, guard, c::two_factor_confirm),
        "two-factor.disable" => mount!(route, delete, uri, guard, c::two_factor_disable),
        "two-factor.recovery-codes" => mount!(route, post, uri, guard, c::two_factor_recovery_codes),
        "invitations.index" => mount!(route, get, uri, guard, c::invitations_index),
        "invitations.store" => mount!(route, post, uri, guard, c::invitations_store),
        "invitations.resend" => mount!(route, post, uri, guard, c::invitations_resend, param),
        "invitations.destroy" => mount!(route, delete, uri, guard, c::invitations_destroy, param),
        "passkeys.index" => mount!(route, get, uri, guard, c::passkeys_index),
        "passkeys.options" => mount!(route, post, uri, guard, c::passkeys_options),
        "passkeys.store" => mount!(route, post, uri, guard, c::passkeys_store),
        "passkeys.update" => mount!(route, patch, uri, guard, c::passkeys_update, param),
        "passkeys.destroy" => mount!(route, delete, uri, guard, c::passkeys_destroy, param),
        _ => {}
    }
}

/// The request's context (PHP `SessionContext::fromRequest`): IP, user agent, the device header,
/// the negotiated locale, and the body's `device_name` and `timezone`.
#[must_use]
pub fn context_from(
    guard: &GuardConfig,
    request: &Request,
    device_name: Option<&str>,
    timezone: Option<&str>,
) -> SessionContext {
    let ip = request.ip().to_string();
    SessionContext::new(Some(&ip), request.header("user-agent"))
        .device_id(request.header(guard.settings().activity.new_device.header.as_str()))
        .device_name(device_name)
        .locale(guard.locale.negotiate(request, guard).as_deref())
        .timezone(timezone)
}

/// A package error as the handler's error: the provider's renderer draws the PHP response, and
/// the framework reports the 5xx ones, as PHP's `report()` does.
pub(crate) fn failure(error: AuthenticationError) -> laravel::Result<Response> {
    // PHP's BreachCheckUnavailable (503) answers without a report; returning its response keeps
    // the framework from reporting it as a 5xx.
    if matches!(error, AuthenticationError::BreachCheckUnavailable)
        && let Some(response) = error.render()
    {
        return Ok(response);
    }
    Err(match error {
        AuthenticationError::Framework(error) => error,
        other => laravel::Error::from(other),
    })
}

/// A JSON response with `no-store` caching (PHP `PreventResponseCaching` on the group).
pub(crate) fn respond(status: u16, body: &Value) -> Response {
    middleware::no_store(crate::support::json::response(status, body))
}
