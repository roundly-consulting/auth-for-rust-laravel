//! The per-guard extension points, the password policy and the error catalogue.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::data::{
    AccessTokenClaims, LoginResult, NewAccountData, PasswordCredentials, SessionContext,
};
use auth_for_rust_laravel::enums::{AuthMethodReference, NotificationType};
use auth_for_rust_laravel::services::{
    AccountCreator, BreachedPasswordChecker, ClaimsResolver, DeviceFingerprinter, LocaleNegotiator, QrRenderer,
};
use auth_for_rust_laravel::{AuthAccount, AuthenticationError, GuardConfig, authentication};
use crypto_for_rust_laravel::codec::base64url;
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::async_trait;
use serde_json::{Value, json};

struct Breached(Option<bool>);

#[async_trait]
impl BreachedPasswordChecker for Breached {
    async fn is_breached(&self, _password: &str, _guard: &GuardConfig) -> auth_for_rust_laravel::Result<bool> {
        self.0.ok_or(AuthenticationError::BreachCheckUnavailable)
    }
}

struct Claims;

#[async_trait]
impl ClaimsResolver for Claims {
    async fn resolve(
        &self,
        account: &dyn AuthAccount,
        _guard: &GuardConfig,
    ) -> auth_for_rust_laravel::Result<AccessTokenClaims> {
        Ok(AccessTokenClaims {
            email: account.email(),
            email_verified: account.has_verified_email(),
            permissions: vec!["posts.write".to_owned()],
            extra: serde_json::Map::from_iter([("tenant".to_owned(), json!(7))]),
        })
    }
}

struct Creator;

#[async_trait]
impl AccountCreator for Creator {
    async fn create(
        &self,
        _guard: &GuardConfig,
        data: NewAccountData,
    ) -> auth_for_rust_laravel::Result<Box<dyn AuthAccount>> {
        let user = laravel::model::create!(common::User {
            email: data.email,
            name: Some("Created by the host".to_owned()),
            password: match data.password {
                Some(password) => Some(laravel::hash::make(&password).await?),
                None => None,
            },
        })
        .await?;
        Ok(Box::new(user))
    }
}

struct Fingerprints;

impl DeviceFingerprinter for Fingerprints {
    fn fingerprint(
        &self,
        _context: &SessionContext,
        _guard: &GuardConfig,
    ) -> auth_for_rust_laravel::Result<Option<String>> {
        Ok(Some("same-device".to_owned()))
    }
}

struct Slovak;

impl LocaleNegotiator for Slovak {
    fn negotiate(&self, _request: &laravel::http::Request, _guard: &GuardConfig) -> Option<String> {
        Some("sk".to_owned())
    }
}

struct NoQr;

impl QrRenderer for NoQr {
    fn otpauth_svg(&self, _provisioning_uri: &str, _size: i64) -> Option<String> {
        None
    }
}

fn extended() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(
                common::users_guard()
                    .breach_checker(Breached(Some(true)))
                    .claims(Claims)
                    .creator(Creator)
                    .fingerprinter(Fingerprints)
                    .locale_negotiator(Slovak)
                    .qr_renderer(NoQr)
                    .without_notification(NotificationType::VerifyEmail)
                    .account_resource(|account| json!({ "id": account.key(), "kind": "member" }))
                    .configure(|settings| {
                        settings.passwords.policy.uncompromised.enabled = true;
                        settings.locale.supported = vec!["en".to_owned(), "sk".to_owned()];
                    }),
            )
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

fn payload(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&base64url::decode(part).unwrap()).unwrap()
}

#[laravel::test(app = extended)]
async fn the_guard_services_are_swapped(app: Application) {
    let mails = laravel::mail::fake();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let messages = guard
        .passwords()
        .messages("a-long-enough-passphrase", None)
        .await
        .unwrap();
    assert_eq!(
        messages,
        vec!["This password has appeared in a data leak. Please choose a different password.".to_owned()]
    );

    let registered = app
        .post("/users/auth/register")
        .json(json!({ "email": "new@example.com", "password": "password" }))
        .await;
    registered.assert_status(422);

    common::user("ada@example.com").await;
    let login = guard
        .attempt(
            &PasswordCredentials::new("ada@example.com", "password"),
            &common::context(),
        )
        .await
        .unwrap();
    let tokens = login.tokens().unwrap();
    assert!(login.challenge().is_none());
    let claims = payload(&tokens.access_token);
    assert_eq!(claims["tenant"], 7);
    assert_eq!(claims["permissions"], json!(["posts.write"]));

    let me = app.get("/users/auth/me").token(&tokens.access_token).await;
    assert_eq!(me.json()["data"]["kind"], "member", "{}", me.text());
    let setup = app
        .post("/users/auth/two-factor")
        .token(&tokens.access_token)
        .await
        .json();
    assert!(setup["qr_svg"].is_null());
    assert!(
        mails
            .sent::<auth_for_rust_laravel::AuthenticationMail>()
            .iter()
            .all(|sent| sent.mailable().kind != NotificationType::VerifyEmail)
    );
}

fn unavailable() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(
                common::users_guard()
                    .breach_checker(Breached(None))
                    .configure(|settings| {
                        settings.passwords.policy.uncompromised.enabled = true;
                    }),
            )
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

#[laravel::test(app = unavailable)]
async fn an_unavailable_breach_check_is_a_message(app: Application) {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let messages = guard
        .passwords()
        .messages("a-long-enough-passphrase", None)
        .await
        .unwrap();
    assert_eq!(
        messages,
        vec!["The password could not be checked right now. Please try again.".to_owned()]
    );
    let _ = app;
}

fn strict() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().creator(Creator).configure(|settings| {
                let policy = &mut settings.passwords.policy;
                policy.max = 40;
                policy.letters = true;
                policy.mixed_case = true;
                policy.numbers = true;
                policy.symbols = true;
                policy.not_identifier = true;
            }))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

#[laravel::test(app = strict)]
async fn the_password_policy_composes_laravels_rules(app: Application) {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let messages = guard.passwords().messages("1234567890", None).await.unwrap();
    assert_eq!(
        messages,
        vec![
            "The password field must contain at least one uppercase and one lowercase letter.".to_owned(),
            "The password field must contain at least one letter.".to_owned(),
            "The password field must contain at least one symbol.".to_owned(),
        ]
    );
    let messages = guard.passwords().messages(&"Aa1!".repeat(11), None).await.unwrap();
    assert_eq!(
        messages,
        vec!["The password field must not be greater than 40 characters.".to_owned()]
    );
    let messages = guard
        .passwords()
        .messages("Lovelace-Rules-1", Some("lovelace@example.com"))
        .await
        .unwrap();
    assert_eq!(
        messages,
        vec!["The password may not contain your email address.".to_owned()]
    );
    assert!(guard.passwords().messages("", None).await.unwrap()[0].contains("required"));
    assert_eq!(
        guard
            .passwords()
            .messages("Strong-Pass-123", Some("ada@example.com"))
            .await
            .unwrap(),
        [] as [std::string::String; 0]
    );

    // Mixed case, a number, under the 40-byte cap.
    let passphrase = ["Long", "enough", "passphrase", "9"].join("-");
    let registered = app
        .post("/users/auth/register")
        .json(json!({ "email": "new@example.com", "password": passphrase }))
        .await;
    registered.assert_status(200);
    let user = common::User::query().first().await.unwrap().unwrap();
    assert_eq!(user.name.as_deref(), Some("Created by the host"));
}

#[test]
fn the_error_codes_are_sorted_and_unique() {
    let codes = AuthenticationError::codes();
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(codes, sorted);
    assert!(codes.contains(&"invalid_credentials"));
    assert_eq!(
        AuthenticationError::InvalidCredentials.code(),
        Some("invalid_credentials")
    );
}

#[laravel::test(app = common::create)]
async fn a_login_result_exposes_its_parts(app: Application) {
    let user = common::user("ada@example.com").await;
    let pair = common::issue_pair(&user, &[AuthMethodReference::Pwd]).await;
    let result = LoginResult::Authenticated(pair);
    assert!(result.is_authenticated());
    assert!(result.tokens().is_some());
    let actor = auth_for_rust_laravel::data::ActorData::of(&user.reference());
    assert!(actor.is(&user.reference()));
    let _ = app;
}

/// Inserts the account, then fails: a host creator with a second write that breaks.
struct HalfCreator;

#[async_trait]
impl AccountCreator for HalfCreator {
    async fn create(
        &self,
        _guard: &GuardConfig,
        data: NewAccountData,
    ) -> auth_for_rust_laravel::Result<Box<dyn AuthAccount>> {
        laravel::model::create!(common::User {
            email: data.email,
            name: Some("Half".to_owned()),
            password: None,
        })
        .await?;
        Err(AuthenticationError::InvalidArgument(
            "the profile row failed".to_owned(),
        ))
    }
}

fn half() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().creator(HalfCreator))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

#[laravel::test(app = half)]
async fn a_failing_creator_rolls_its_insert_back(app: Application) {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let registered = guard
        .register(&auth_for_rust_laravel::data::RegistrationData {
            email: "half@example.com".to_owned(),
            password: Some("a-long-enough-passphrase".to_owned()),
            context: common::context(),
            attributes: serde_json::Map::new(),
        })
        .await;
    assert!(
        matches!(registered, Err(AuthenticationError::InvalidArgument(_))),
        "{registered:?}"
    );
    // PHP runs the creator inside one transaction: the half-written account is gone.
    assert!(common::User::query().get().await.unwrap().is_empty());
    let _ = app;
}
