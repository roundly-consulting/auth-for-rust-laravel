//! Registration over the routes and the manager (the PHP `RegistrationFlowTest`).

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::data::RegistrationData;
use auth_for_rust_laravel::enums::{EmailVerificationMode, NotificationType, RegistrationMode};
use auth_for_rust_laravel::services::RegistrationRules;
use auth_for_rust_laravel::{AuthenticationError, GuardConfig, GuardSettings, authentication};
use laravel::testing::prelude::*;
use serde_json::{Map, Value, json};

struct ProfileRules;

impl RegistrationRules for ProfileRules {
    fn validate(
        &self,
        _guard: &GuardConfig,
        attributes: &Map<String, Value>,
    ) -> Result<Map<String, Value>, Vec<(String, String)>> {
        match attributes.get("name").and_then(Value::as_str) {
            Some(name) if !name.is_empty() => Ok(Map::from_iter([("name".to_owned(), json!(name))])),
            _ => Err(vec![("name".to_owned(), "The name field is required.".to_owned())]),
        }
    }
}

fn app_with(configure: impl Fn(&mut GuardSettings) + Send + Sync + 'static) -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(
                common::users_guard()
                    .registration_rules(ProfileRules)
                    .configure(move |settings| {
                        settings.locale.supported = vec!["en".to_owned(), "sk".to_owned()];
                        configure(settings);
                    }),
            )
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

fn registration(overrides: Value) -> Value {
    let mut body = json!({
        "email": "New.User@Example.com",
        "password": "a-long-enough-passphrase",
        "attributes": { "name": "New User", "is_admin": true },
    });
    if let Value::Object(overrides) = overrides {
        for (key, value) in overrides {
            body[key] = value;
        }
    }
    body
}

fn open() -> Application {
    app_with(|_| {})
}

#[laravel::test(app = open)]
async fn it_registers_sends_the_verification_mail_and_signs_in(app: Application) {
    let mails = laravel::mail::fake();
    let response = app
        .post("/users/auth/register")
        .header("user-agent", "PestBrowser/1.0")
        .header("accept-language", "sk")
        .json(registration(json!({})))
        .await;
    response.assert_status(200);
    assert_eq!(response.json()["status"], "authenticated");
    let users = common::User::query().get().await.unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].email, "new.user@example.com");
    assert_eq!(users[0].name.as_deref(), Some("New User"));
    assert_eq!(users[0].locale.as_deref(), Some("sk"));
    assert!(users[0].email_verified_at.is_none());
    assert!(users[0].password_changed_at.is_some());
    common::last_mail(&mails, NotificationType::VerifyEmail, "new.user@example.com");
}

#[laravel::test(app = open)]
async fn host_fields_and_the_password_policy_are_validated(app: Application) {
    let response = app
        .post("/users/auth/register")
        .json(registration(json!({ "password": "short", "attributes": {} })))
        .await;
    response.assert_status(422);
    let errors = &response.json()["errors"];
    assert!(errors["password"].is_array(), "{errors}");
    assert!(errors["attributes.name"].is_array(), "{errors}");
}

fn closed() -> Application {
    app_with(|settings| settings.registration.mode = RegistrationMode::Closed)
}

fn invite_only() -> Application {
    app_with(|settings| settings.registration.mode = RegistrationMode::InviteOnly)
}

fn data(email: &str) -> RegistrationData {
    RegistrationData {
        email: email.to_owned(),
        password: Some("a-long-enough-passphrase".to_owned()),
        context: common::context(),
        attributes: Map::from_iter([("name".to_owned(), json!("A"))]),
    }
}

#[laravel::test(app = closed)]
async fn closed_registration_is_refused(app: Application) {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    assert!(matches!(
        guard.register(&data("a@b.test")).await,
        Err(AuthenticationError::RegistrationClosed)
    ));
    app.post("/users/auth/register")
        .json(registration(json!({})))
        .await
        .assert_status(404);
    app.post("/clients/auth/register")
        .json(registration(json!({})))
        .await
        .assert_status(404);
}

#[laravel::test(app = invite_only)]
async fn invite_only_registration_needs_an_invitation(app: Application) {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    assert!(matches!(
        guard.register(&data("a@b.test")).await,
        Err(AuthenticationError::InvitationRequired)
    ));
    let _ = app;
}

fn enumeration_safe(mode: EmailVerificationMode, login_after: bool, uniform: bool) -> Application {
    app_with(move |settings| {
        settings.verification.mode = mode;
        settings.registration.login_after = login_after;
        settings.registration.uniform_response = uniform;
    })
}

fn required_for_login() -> Application {
    enumeration_safe(EmailVerificationMode::RequiredForLogin, true, false)
}

fn no_login_after() -> Application {
    enumeration_safe(EmailVerificationMode::Optional, false, false)
}

fn uniform() -> Application {
    enumeration_safe(EmailVerificationMode::Optional, true, true)
}

async fn new_and_taken(app: &Application, status: &str) {
    let mails = laravel::mail::fake();
    common::user("taken@example.com").await;
    let new = app
        .post("/users/auth/register")
        .json(registration(json!({ "email": "fresh@example.com" })))
        .await;
    new.assert_status(202);
    let taken = app
        .post("/users/auth/register")
        .json(registration(json!({ "email": "taken@example.com" })))
        .await;
    taken.assert_status(202);
    assert_eq!(new.text(), taken.text());
    assert_eq!(new.json(), json!({ "status": status }));
    common::last_mail(&mails, NotificationType::AccountExists, "taken@example.com");
}

#[laravel::test(app = required_for_login)]
async fn a_taken_address_answers_alike_when_login_needs_verification(app: Application) {
    new_and_taken(&app, "verification_required").await;
}

#[laravel::test(app = no_login_after)]
async fn a_taken_address_answers_alike_without_login_after(app: Application) {
    new_and_taken(&app, "accepted").await;
}

#[laravel::test(app = uniform)]
async fn a_taken_address_answers_alike_with_uniform_response(app: Application) {
    new_and_taken(&app, "accepted").await;
    let fresh = common::User::query()
        .filter(common::User::email.eq("fresh@example.com"))
        .first()
        .await
        .unwrap()
        .unwrap();
    let sessions = authentication()
        .await
        .unwrap()
        .guard(Some("users"))
        .unwrap()
        .sessions(&fresh, None)
        .await
        .unwrap();
    assert_eq!(sessions, [] as [auth_for_rust_laravel::data::SessionData; 0]);
}

#[laravel::test(app = open)]
async fn a_taken_address_is_named_when_tokens_would_be_issued(app: Application) {
    common::user("taken@example.com").await;
    let response = app
        .post("/users/auth/register")
        .json(registration(json!({ "email": "taken@example.com" })))
        .await;
    response.assert_status(422);
    assert!(response.json()["errors"]["email"].is_array());
}

fn passwordless() -> Application {
    app_with(|settings| {
        settings.login.password = false;
        settings.registration.require_password = false;
    })
}

#[laravel::test(app = passwordless)]
async fn it_registers_without_a_password_when_password_login_is_off(app: Application) {
    let response = app
        .post("/users/auth/register")
        .json(json!({ "email": "new@example.com", "attributes": { "name": "N" } }))
        .await;
    assert!(response.status().is_success(), "{}", response.text());
    let user = common::User::query().first().await.unwrap().unwrap();
    assert!(user.password.is_none());
}

fn throttled() -> Application {
    app_with(|settings| {
        settings.throttle.registration.max = 1;
        settings.throttle.registration.decay = 60;
    })
}

#[laravel::test(app = throttled)]
async fn registrations_are_throttled_per_ip(app: Application) {
    app.post("/users/auth/register")
        .json(registration(json!({ "email": "a@example.com" })))
        .await
        .assert_status(200);
    let second = app
        .post("/users/auth/register")
        .json(registration(json!({ "email": "b@example.com" })))
        .await;
    second.assert_status(429);
    assert!(second.header("retry-after").is_some());
}
