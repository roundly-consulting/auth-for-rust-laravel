//! Host wiring: the printed provider snippet compiles and boots, routes mount by hand under the
//! guard's own middleware hooks, the hardened preset, and `authentication:check`'s cross-guard
//! and two-factor warnings.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::__private::wiring_snippet;
use auth_for_rust_laravel::enums::{EmailVerificationMode, RegistrationMode};
use auth_for_rust_laravel::{AuthGuard, AuthenticationServiceProvider, GuardSettings};
use laravel::http::header::HeaderValue;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::testing::prelude::*;
use serde_json::json;

use common::User;

/// Exactly what `authentication:install --guard=users` prints, as a host pastes it.
#[rustfmt::skip]
fn printed_wiring() -> Application {
    Application::configure()
        .for_testing(common::DIR)
        .with_providers(|providers| {
            providers.add(crypto_for_rust_laravel::CryptoServiceProvider);
            providers.add(jwt_for_rust_laravel::JwtServiceProvider);
            providers.add(refresh_tokens_for_rust_laravel::RefreshTokensServiceProvider::new().owner::<User>());
            providers.add(two_factor_for_rust_laravel::TwoFactorServiceProvider);
            providers.add(passkeys_for_rust_laravel::PasskeysServiceProvider::new().owner::<User>());
            providers.add(qr_for_rust_laravel::QrServiceProvider);
            providers.add(auth_for_rust_laravel::AuthenticationServiceProvider::new().guard(auth_for_rust_laravel::AuthGuard::<User>::new("users").jwt_audience("users")));
        })
        .with_envs(common::envs(&[]))
        .with_migrations(common::fixture_migrations())
        .refresh_database()
        .create()
}

fn squashed(text: &str) -> String {
    text.chars().filter(|character| !character.is_whitespace()).collect()
}

#[laravel::test(app = printed_wiring)]
async fn the_printed_wiring_compiles_and_boots(app: Application) {
    let source = squashed(include_str!("wiring.rs"));
    assert!(source.contains(&squashed(&wiring_snippet("users", "users", "User"))));
    app.command("authentication:install --guard=users")
        .await
        .assert_successful()
        .assert_output_contains("providers.add(jwt_for_rust_laravel::JwtServiceProvider);");
    app.command("authentication:check users").await.assert_successful();
    assert!(wiring_snippet("users", "app", "User").contains("settings.jwt_guard = Some(\"app\".to_owned())"));
}

/// Adds `x-guard-routes` to every response of the group.
#[derive(Clone, Copy)]
struct Tag(&'static str);

impl Middleware for Tag {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let mut response = next.run(request).await;
        response.headers_mut().append("x-tag", HeaderValue::from_static(self.0));
        Ok(response)
    }
}

fn hand_mounted() -> Application {
    let auth = AuthenticationServiceProvider::new().guard(
        common::users_guard()
            .configure(|settings| settings.routes.enabled = false)
            .route_middleware(|group| group.middleware(Tag("all")))
            .authenticated_middleware(|group| group.middleware(Tag("signed-in"))),
    );
    let mount = auth.clone();
    common::configure_using(auth, &[])
        .with_services(move |app| {
            let config = app.config().clone();
            app.routing().routes(move |router| {
                assert!(mount.mount(router, "nobody", &config).is_err());
                router
                    .prefix("/api")
                    .group(|router| mount.mount(router, "users", &config).unwrap());
            });
        })
        .create()
}

#[laravel::test(app = hand_mounted)]
async fn routes_mount_by_hand_with_the_guards_middleware(app: Application) {
    common::user("ada@example.com").await;
    app.post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await
        .assert_status(404);
    let login = app
        .post("/api/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    login.assert_status(200);
    let tags: Vec<_> = login.headers().get_all("x-tag").iter().collect();
    assert_eq!(tags, ["all"]);
    let me = app.get("/api/users/auth/me").token(common::bearer(&login.json())).await;
    me.assert_status(200);
    let mut tags: Vec<_> = me.headers().get_all("x-tag").iter().collect();
    tags.sort();
    assert_eq!(tags, ["all", "signed-in"]);
    assert!(me.headers().get("cache-control").is_some());
}

#[test]
fn the_hardened_preset_matches_php_and_yields_to_overrides() {
    let mut settings = GuardSettings::default();
    settings.harden();
    assert!(settings.registration.uniform_response);
    assert_eq!(settings.verification.mode, EmailVerificationMode::RequiredForLogin);
    assert!(settings.verification.verify_on_email_login);
    assert!(settings.verification.secure_on_email_login);
    assert!(settings.lockout.enabled);
    let _guard = AuthGuard::<User>::new("users")
        .hardened()
        .configure(|settings| settings.registration.mode = RegistrationMode::Open);
}

fn hardened_app() -> Application {
    common::configure_using(
        AuthenticationServiceProvider::new().guard(
            common::users_guard()
                .hardened()
                .configure(|settings| settings.lockout.enabled = false),
        ),
        &[],
    )
    .create()
}

#[laravel::test(app = hardened_app)]
async fn a_hardened_guard_refuses_unverified_sign_in(app: Application) {
    let _mails = laravel::mail::fake();
    let guard = auth_for_rust_laravel::authentication()
        .await
        .unwrap()
        .guard(Some("users"))
        .unwrap();
    let settings = guard.config().settings();
    assert!(settings.registration.uniform_response);
    assert!(!settings.lockout.enabled, "a later configure wins");
    let mut user = common::user("ada@example.com").await;
    laravel::model::update!(user {
        email_verified_at: None
    })
    .await
    .unwrap();
    app.post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await
        .assert_status(403);
}

#[tokio::test]
async fn two_guards_on_one_route_prefix_fail_the_boot() {
    let provider =
        AuthenticationServiceProvider::new()
            .guard(common::users_guard())
            .guard(common::clients_guard().configure(|settings| {
                settings.routes.enabled = true;
                settings.routes.prefix = "users/auth".to_owned();
            }));
    let app = common::configure_using(provider, &[])
        .try_create()
        .map_err(|error| error.to_string());
    let error = match app {
        Ok(app) => app
            .boot()
            .await
            .err()
            .map_or_else(String::new, |error| error.to_string()),
        Err(error) => error,
    };
    assert!(
        error.contains("use the prefix [users/auth], already taken by guard"),
        "{error}"
    );
}

fn limiter_off() -> Application {
    common::configure_using(common::provider(), &[("TWO_FACTOR_ATTEMPTS_ENABLED", "false")]).create()
}

#[laravel::test(app = limiter_off)]
async fn check_warns_when_two_factors_limiter_is_off(app: Application) {
    app.command("authentication:check users")
        .await
        .assert_successful()
        .assert_output_contains("two-factor.attempts is null, so two-factor's per-account limiter is off");
}
