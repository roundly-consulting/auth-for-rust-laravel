//! The provider boots with the PHP twin's guards and checks the configuration.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn it_boots_with_both_guards(_app: Application) {
    let registry = auth_for_rust_laravel::guard::registry().await.unwrap();
    assert_eq!(registry.names(), vec!["users".to_owned(), "clients".to_owned()]);
    assert_eq!(
        auth_for_rust_laravel::problems(&registry).await,
        [] as [std::string::String; 0]
    );
}

async fn booted(
    guard: auth_for_rust_laravel::AuthGuard<common::User>,
    clients: Option<auth_for_rust_laravel::AuthGuard<common::Client>>,
) -> Result<(), String> {
    let mut provider = auth_for_rust_laravel::AuthenticationServiceProvider::new().guard(guard);
    if let Some(clients) = clients {
        provider = provider.guard(clients);
    }
    boot(common::configure_using(provider, &[])).await
}

async fn boot(builder: laravel::foundation::ApplicationBuilder) -> Result<(), String> {
    let app = builder.try_create().map_err(|error| error.to_string())?;
    app.boot().await.map_err(|error| error.to_string())
}

#[tokio::test]
async fn a_misconfigured_guard_stops_the_boot() {
    let cases: Vec<(auth_for_rust_laravel::AuthGuard<common::User>, &str)> = vec![
        (
            common::users_guard().configure(|settings| {
                settings.login.password = false;
                settings.login.magic_link = false;
                settings.login.email_otp = false;
                settings.login.passkey = false;
            }),
            "at least one login method must be enabled",
        ),
        (
            common::users_guard().configure(|settings| {
                settings.registration.mode = auth_for_rust_laravel::enums::RegistrationMode::InviteOnly;
                settings.invitations.enabled = false;
            }),
            "invitations.enabled must be true",
        ),
        (
            common::users_guard().configure(|settings| settings.challenge.max_attempts = 0),
            "challenge.max_attempts",
        ),
        (
            common::users_guard().configure(|settings| settings.identifier.email_column = " ".to_owned()),
            "identifier.email_column",
        ),
        (
            common::users_guard().configure(|settings| {
                settings.passkeys.mode = auth_for_rust_laravel::enums::PasskeyMode::Off;
                settings.login.passkey = true;
            }),
            "passkeys.mode",
        ),
    ];
    for (guard, expected) in cases {
        let error = booted(guard, Some(common::clients_guard()))
            .await
            .err()
            .unwrap_or_default();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

#[tokio::test]
async fn two_guards_may_not_share_a_jwt_guard_or_audience() {
    let shared = common::clients_guard().jwt(jwt_for_rust_laravel::GuardOptions {
        audience: Some("app-users".to_owned()),
        ..jwt_for_rust_laravel::GuardOptions::default()
    });
    let error = booted(common::users_guard(), Some(shared))
        .await
        .err()
        .unwrap_or_default();
    assert!(error.contains("audience") || error.contains("jwt_guard"), "{error}");
}

#[tokio::test]
async fn a_missing_default_guard_stops_the_boot() {
    let error = boot(common::configure_with(&[("AUTHENTICATION_GUARD", "nobody")]))
        .await
        .err();
    assert!(error.unwrap_or_default().contains("nobody"));
}

#[tokio::test]
async fn the_email_column_must_be_the_models_email_column() {
    // The model reads and writes its `EMAIL` column; a guard looking addresses up elsewhere would
    // answer 202 without mailing and fail every registration (chat review #1).
    let guard = common::users_guard().configure(|settings| settings.identifier.email_column = "name".to_owned());
    let error = booted(guard, Some(common::clients_guard()))
        .await
        .err()
        .unwrap_or_default();
    assert!(
        error.contains("identifier.email_column [name] must be the model's email column [email]"),
        "{error}"
    );
}

#[tokio::test]
async fn a_guard_name_may_be_registered_once() {
    let twice = auth_for_rust_laravel::AuthGuard::<common::Client>::new("users")
        .jwt_audience("app-clients")
        .configure(|settings| {
            settings.login.password = false;
            settings.login.magic_link = true;
            settings.passkeys.mode = auth_for_rust_laravel::enums::PasskeyMode::Off;
            settings.passkeys.second_factor = auth_for_rust_laravel::enums::PasskeySecondFactor::Off;
            settings.login.passkey = false;
        });
    let provider = auth_for_rust_laravel::AuthenticationServiceProvider::new()
        .guard(common::users_guard())
        .guard(twice);
    let error = boot(common::configure_using(provider, &[]))
        .await
        .err()
        .unwrap_or_default();
    assert!(error.contains("The guard [users] is registered twice"), "{error}");
}
