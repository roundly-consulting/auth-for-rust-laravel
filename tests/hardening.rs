//! Fixes from the wave-6a dual review: each test failed on the code before its fix.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use auth_for_rust_laravel::data::{PasswordCredentials, RegistrationData};
use auth_for_rust_laravel::enums::{AuthMethodReference, NotificationType};
use auth_for_rust_laravel::services::RegistrationRules;
use auth_for_rust_laravel::{AuthenticationError, GuardConfig, GuardSettings, authentication, testing};
use laravel::event::Event;
use laravel::model::update;
use laravel::testing::prelude::*;
use serde_json::{Map, Value, json};

/// Fails the first query whose SQL (lower-cased, identifier quotes removed) `matches`, once.
fn fail_once(matches: impl Fn(&str) -> bool + Send + Sync + 'static) -> Arc<AtomicBool> {
    let failed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&failed);
    laravel::db::manager().before_executing(move |query| {
        let sql = query.sql.replace(['`', '"'], "").to_lowercase();
        if matches(&sql) && !flag.swap(true, Ordering::SeqCst) {
            return Err(laravel::Error::msg("injected failure"));
        }
        Ok(())
    });
    failed
}

fn users_with(configure: impl Fn(&mut GuardSettings) + Send + Sync + 'static) -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(configure))
            .guard(common::clients_guard())
            .guard(common::members_guard()),
        &[],
    )
    .create()
}

// A2 / B1: a disabled account's unexpired token no longer signs it in.

#[laravel::test(app = common::create)]
async fn a_disabled_account_is_refused_on_signed_in_routes(app: Application) {
    let mut user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.get("/users/auth/me").token(&token).await.assert_status(200);
    update!(user {
        disabled_at: Some(laravel::now().timestamp())
    })
    .await
    .unwrap();
    app.get("/users/auth/me").token(&token).await.assert_status(401);
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    assert!(
        guard
            .authenticate(&common::request_with(&token))
            .await
            .unwrap()
            .is_none()
    );
}

// A4 / B3: a passwordless guard registers without a password under the default
// `registration.require_password`.

fn passwordless() -> Application {
    users_with(|settings| settings.login.password = false)
}

#[laravel::test(app = passwordless)]
async fn a_passwordless_guard_registers_without_a_password(app: Application) {
    let _mails = laravel::mail::fake();
    let response = app
        .post("/users/auth/register")
        .json(json!({ "email": "new@example.com" }))
        .await;
    assert!(response.status().is_success(), "{}", response.text());
    let user = common::User::query().first().await.unwrap().unwrap();
    assert!(user.password.is_none());
}

// A5 / B4 / A12: the breach check fails closed on an error reply, and a huge timeout can't panic.

fn breach_checked_within(timeout: i64) -> Application {
    users_with(move |settings| {
        let check = &mut settings.passwords.policy.uncompromised;
        check.enabled = true;
        check.fail_closed = true;
        check.timeout = timeout;
    })
}

fn breach_checked() -> Application {
    breach_checked_within(3)
}

fn breach_checked_forever() -> Application {
    breach_checked_within(i64::MAX)
}

#[laravel::test(app = breach_checked)]
async fn an_error_reply_from_the_breach_check_fails_closed(app: Application) {
    assert_unavailable_on_error_reply().await;
    let _ = app;
}

#[laravel::test(app = breach_checked_forever)]
async fn a_huge_breach_check_timeout_does_not_panic(app: Application) {
    assert_unavailable_on_error_reply().await;
    let _ = app;
}

async fn assert_unavailable_on_error_reply() {
    let _http = laravel::http::client::fake().with("api.pwnedpasswords.com/*", 503);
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
}

// A6 / B5 / B11: the default account creator writes the model's own columns, binds typed values,
// and the case-insensitive lookup quotes the identifier column.

struct MemberRules;

impl RegistrationRules for MemberRules {
    fn validate(
        &self,
        _guard: &GuardConfig,
        attributes: &Map<String, Value>,
    ) -> Result<Map<String, Value>, Vec<(String, String)>> {
        Ok(attributes
            .iter()
            .filter(|(key, _)| ["user", "age", "newsletter"].contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }
}

fn typed_members() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard())
            .guard(common::members_guard().registration_rules(MemberRules)),
        &[],
    )
    .create()
}

#[laravel::test(app = typed_members)]
async fn a_remapped_account_registers_with_typed_attributes_and_signs_in(app: Application) {
    let _mails = laravel::mail::fake();
    let response = app
        .post("/members/auth/register")
        .json(json!({
            "email": "ada@example.com",
            "password": "a-long-enough-passphrase",
            "attributes": { "user": "Ada", "age": 36, "newsletter": true },
        }))
        .await;
    assert!(response.status().is_success(), "{}", response.text());
    let member = common::Member::query().first().await.unwrap().unwrap();
    assert!(member.password_digest.is_some());
    assert!(member.password_changed_at.is_some());
    assert_eq!(member.age, Some(36));
    assert!(member.newsletter);
    for identifier in ["ada@example.com", "ADA"] {
        let login = app
            .post("/members/auth/login")
            .json(json!({ "identifier": identifier, "password": "a-long-enough-passphrase" }))
            .await;
        login.assert_status(200);
        assert_eq!(login.json()["status"], "authenticated", "{identifier}");
    }
}

// A7 / B12: a huge `--days` keeps everything instead of wrapping around.

#[laravel::test(app = common::create)]
async fn a_huge_retention_keeps_every_row(app: Application) {
    common::user("ada@example.com").await;
    common::sign_in(&app, "ada@example.com").await;
    let before = auth_for_rust_laravel::models::LoginActivity::query()
        .count()
        .await
        .unwrap();
    assert!(before > 0);
    let report = authentication().await.unwrap().prune(Some(i64::MAX)).await.unwrap();
    assert_eq!(report.activities, 0);
    let after = auth_for_rust_laravel::models::LoginActivity::query()
        .count()
        .await
        .unwrap();
    assert_eq!(after, before);
}

// A8 / B13: only the unique index maps to an invalid token; any other write failure surfaces.

#[laravel::test(app = common::create)]
async fn a_failed_email_change_write_is_not_an_invalid_token(app: Application) {
    let mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let signed_in = testing::acting_as(&user, None, &common::MFA).await.unwrap();
    let current = common::current_of(signed_in.bearer()).await;
    guard
        .email()
        .request_change(
            &user,
            &auth_for_rust_laravel::data::EmailChangeData {
                new_email: "lovelace@example.com".to_owned(),
                current: Some(current),
                context: common::context(),
            },
        )
        .await
        .unwrap();
    let mail = common::last_mail(
        &mails,
        NotificationType::EmailChangeConfirmation,
        "lovelace@example.com",
    );
    let token = common::token_in(&mail.action.unwrap().url);
    let failed = fail_once(|sql| sql.starts_with("update users set email"));
    let error = guard
        .email()
        .confirm_change(&token, &common::context())
        .await
        .err()
        .unwrap();
    assert!(failed.load(Ordering::SeqCst));
    assert!(!matches!(error, AuthenticationError::InvalidOneTimeToken), "{error:?}");
    let _ = app;
}

// A9: an account hashed with fewer rounds takes a full-cost check, like an unknown account.

fn ten_rounds() -> Application {
    common::configure_with(&[("BCRYPT_ROUNDS", "10")]).create()
}

/// `password` at cost 4 (PHP `password_hash`).
const COST_FOUR: &str = "$2y$04$4O1numW/TCS6rId3cuw.Q.207tD1EsaPfPm5U89B1FU9sMlJxBsOS";

#[laravel::test(app = ten_rounds)]
async fn a_legacy_cost_hash_takes_the_full_cost(app: Application) {
    let mut user = common::user("ada@example.com").await;
    update!(user {
        password: Some(laravel::hash::PasswordHash::from(COST_FOUR))
    })
    .await
    .unwrap();
    let started = std::time::Instant::now();
    laravel::hash::make("a reference").await.unwrap();
    let full = started.elapsed();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let started = std::time::Instant::now();
    let refused = guard
        .attempt(
            &PasswordCredentials::new("ada@example.com", "wrong"),
            &common::context(),
        )
        .await;
    let taken = started.elapsed();
    assert!(matches!(refused, Err(AuthenticationError::InvalidCredentials)));
    assert!(taken * 2 >= full, "{taken:?} vs {full:?}");
    let _ = app;
}

// A10 / B7: a password over 72 bytes whose hash needs a rehash still signs in.

/// 80 × `a` at cost 4, re-tagged `$2b$` (PHP truncates at 72 bytes, as bcrypt does).
const LONG: &str = "$2b$04$vwVZK5fKtWr2YzagcuqGI.ys0Y07dx9b5WbYp03jygICj2hNoH6Qm";

#[laravel::test(app = common::create)]
async fn a_long_password_needing_a_rehash_signs_in(app: Application) {
    let mut user = common::user("ada@example.com").await;
    update!(user {
        password: Some(laravel::hash::PasswordHash::from(LONG))
    })
    .await
    .unwrap();
    let response = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "a".repeat(80) }))
        .await;
    response.assert_status(200);
    assert_eq!(response.json()["status"], "authenticated");
}

// A11: two identifiers of one account share the per-account login bucket.

fn one_account_attempt() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard())
            .guard(common::members_guard().configure(|settings| {
                settings.throttle.login_account.max = 1;
                settings.throttle.login.max = 100;
                settings.throttle.login_ip.max = 100;
            })),
        &[],
    )
    .create()
}

#[laravel::test(app = one_account_attempt)]
async fn every_identifier_of_an_account_shares_its_login_bucket(app: Application) {
    laravel::model::create!(common::Member {
        user: "ada".to_owned(),
        email: "ada@example.com".to_owned(),
        password_digest: Some(laravel::hash::make("password").await.unwrap()),
    })
    .await
    .unwrap();
    app.post("/members/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "wrong" }))
        .await
        .assert_status(422);
    let second = app
        .post("/members/auth/login")
        .json(json!({ "identifier": "ada", "password": "wrong" }))
        .await;
    second.assert_status(429);
}

// B2: the squatter clean-up is one transaction: a failure leaves the account unclaimed.

fn securing() -> Application {
    users_with(|settings| {
        settings.two_factor.after_email_login = false;
        settings.verification.secure_on_email_login = true;
    })
}

#[laravel::test(app = securing)]
async fn a_failed_claim_leaves_no_half_secured_account(app: Application) {
    let mails = laravel::mail::fake();
    let mut user = common::user("ada@example.com").await;
    update!(user {
        email_verified_at: None
    })
    .await
    .unwrap();
    common::issue_pair(&user, &[AuthMethodReference::Pwd]).await;
    app.post("/users/auth/login/magic-link")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    let mail = common::last_mail(&mails, NotificationType::MagicLink, "ada@example.com");
    let token = common::token_in(&mail.action.unwrap().url);
    let failed = fail_once(|sql| sql.starts_with("update users set password"));
    let response = app
        .post("/users/auth/login/magic-link/consume")
        .json(json!({ "token": token }))
        .await;
    assert!(failed.load(Ordering::SeqCst));
    assert!(response.status().is_server_error(), "{}", response.text());
    let fresh = common::fresh(&user).await;
    assert!(
        fresh.email_verified_at.is_none(),
        "verified with the squatter's password still set"
    );
    // Rolled back whole, so the next email login secures it.
    app.post("/users/auth/login/magic-link")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    let mail = common::last_mail(&mails, NotificationType::MagicLink, "ada@example.com");
    let token = common::token_in(&mail.action.unwrap().url);
    app.post("/users/auth/login/magic-link/consume")
        .json(json!({ "token": token }))
        .await
        .assert_status(200);
    let fresh = common::fresh(&user).await;
    assert!(fresh.email_verified_at.is_some());
    assert!(fresh.password.is_none());
}

// B6: the token invalidation is one transaction.

#[laravel::test(app = common::create)]
async fn a_failed_invalidation_keeps_the_token_version(app: Application) {
    let user = common::user("ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let failed = fail_once(|sql| sql.starts_with("update auth_one_time_tokens"));
    let mut account = common::fresh(&user).await;
    assert!(guard.logout_everywhere(&mut account).await.is_err());
    assert!(failed.load(Ordering::SeqCst));
    assert_eq!(common::fresh(&user).await.token_version, 0);
    let _ = app;
}

// B8: a failing listener after the tokens exist is reported, not the login's answer.

fn failing_listener() -> Application {
    common::configure()
        .with_services(|app| {
            app.events().listen(
                async |_: Event<auth_for_rust_laravel::events::LoginSucceeded>| -> laravel::Result<()> {
                    Err(laravel::Error::msg("listener failed"))
                },
            );
        })
        .create()
}

#[laravel::test(app = failing_listener)]
async fn a_failing_login_listener_still_answers_the_tokens(app: Application) {
    common::user("ada@example.com").await;
    let body = common::sign_in(&app, "ada@example.com").await;
    app.get("/users/auth/me")
        .token(common::bearer(&body))
        .await
        .assert_status(200);
}

// B14: Laravel's `email` rule (RFC) refuses what the loose pattern let through.

fn roomy_registration() -> Application {
    users_with(|settings| settings.throttle.registration.max = 100)
}

#[laravel::test(app = roomy_registration)]
async fn loose_addresses_are_refused(app: Application) {
    for email in [
        "a..b@x.com",
        ".a@x.com",
        "a.@x.com",
        "a@x.com,",
        "a@-x.com",
        "a@x..com",
        "a b@x.com",
    ] {
        let response = app
            .post("/users/auth/register")
            .json(json!({ "email": email, "password": "a-long-enough-passphrase" }))
            .await;
        response.assert_status(422);
        assert!(response.json()["errors"]["email"].is_array(), "{email}");
    }
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let _mails = laravel::mail::fake();
    for email in [
        "a+b@x.com",
        "\"a b\"@x.com",
        "àda@x.com",
        "a@[127.0.0.1]",
        "a{b}|~@x.com",
    ] {
        let result = guard
            .register(&RegistrationData {
                email: email.to_owned(),
                password: Some("a-long-enough-passphrase".to_owned()),
                context: common::context(),
                attributes: Map::new(),
            })
            .await;
        assert!(result.is_ok(), "{email}: {result:?}");
    }
}

// B15: a mail's Debug output never prints its link or code.

#[laravel::test(app = common::create)]
async fn a_mail_debug_hides_the_link_and_the_code(app: Application) {
    let mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    app.post("/users/auth/login/magic-link")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    let mail = common::last_mail(&mails, NotificationType::MagicLink, "ada@example.com");
    let token = common::token_in(&mail.action.clone().unwrap().url);
    let mail = auth_for_rust_laravel::AuthenticationMail {
        kind: NotificationType::MagicLink,
        content: mail,
    };
    let printed = format!("{mail:?}");
    assert!(!printed.contains(&token), "{printed}");
    app.post("/users/auth/login/otp")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    let otp = common::last_mail(&mails, NotificationType::EmailOtp, "ada@example.com");
    let code = common::code_in(&otp);
    assert!(!format!("{otp:?}").contains(&code));
}

// B16: inside a queue worker, `after_response` sends inline (a transport failure fails the job).

fn worker_mail() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new().guard(common::users_guard().configure(
            |settings| {
                settings.notifications.delivery = auth_for_rust_laravel::enums::NotificationDelivery::AfterResponse;
            },
        )),
        // Resend without a key: every delivery fails.
        &[("MAIL_MAILER", "resend")],
    )
    .create()
}

#[laravel::test(app = worker_mail)]
async fn inside_a_worker_after_response_mail_is_sent_inline(app: Application) {
    common::user("ada@example.com").await;
    laravel_core::task::ticks::start(
        &laravel::context::Context::current().unwrap(),
        laravel::foundation::Host::Worker {
            connection: "sync".to_owned(),
            queues: vec!["default".to_owned()],
        },
    );
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    assert!(
        guard
            .request_magic_link("ada@example.com", &common::context())
            .await
            .is_err()
    );
    let _ = app;
}
