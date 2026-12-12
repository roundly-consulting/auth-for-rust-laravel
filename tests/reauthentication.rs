//! Re-authentication over the routes (the PHP `ReauthenticationFlowTest`).

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::enums::{AuthMethodReference, NotificationType};
use laravel::testing::prelude::*;
use serde_json::json;

fn long_tokens() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(|settings| settings.tokens.access_ttl = Some(7200)))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

/// A session half an hour old: past the re-authentication window, inside the token's life.
async fn stale(app: &Application, user: &common::User) -> String {
    let pair = common::issue_pair(user, &[AuthMethodReference::Pwd]).await;
    app.travel(laravel::time::ToSpan::minutes(30));
    pair.access_token
}

#[laravel::test(app = long_tokens)]
async fn a_passwordless_account_reauthenticates_with_an_email_code(app: Application) {
    let mails = laravel::mail::fake();
    let mut user = common::user("ada@example.com").await;
    laravel::model::update!(user { password: None }).await.unwrap();
    let token = stale(&app, &user).await;
    app.post("/users/auth/reauthenticate/otp")
        .token(&token)
        .await
        .assert_status(202);
    let code = common::code_in(&common::last_mail(
        &mails,
        NotificationType::EmailOtp,
        "ada@example.com",
    ));
    let wrong = app
        .post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "email_otp", "code": "000000" }))
        .await;
    wrong.assert_status(422);
    assert_eq!(wrong.json()["attempts_left"], 4);
    app.post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "email_otp", "code": code }))
        .await
        .assert_status(200);
}

#[laravel::test(app = long_tokens)]
async fn an_email_code_is_refused_for_an_account_with_a_password(app: Application) {
    let user = common::user("ada@example.com").await;
    let token = stale(&app, &user).await;
    let response = app.post("/users/auth/reauthenticate/otp").token(&token).await;
    response.assert_status(422);
    assert_eq!(response.json()["code"], "factor_not_allowed");
}

#[laravel::test(app = long_tokens)]
async fn a_locked_account_is_refused(app: Application) {
    let mut user = common::user("ada@example.com").await;
    let token = stale(&app, &user).await;
    let until = laravel::now().timestamp() + laravel::time::SignedDuration::from_hours(1);
    laravel::model::update!(user {
        locked_until: Some(until)
    })
    .await
    .unwrap();
    let response = app
        .post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "password", "password": "password" }))
        .await;
    assert!(response.status().is_client_error(), "{}", response.text());
}

async fn with_totp(app: &Application, user: &common::User) -> (String, Vec<String>) {
    let token = common::issue_pair(user, &[AuthMethodReference::Pwd]).await.access_token;
    let setup = app.post("/users/auth/two-factor").token(&token).await.json();
    let code = common::totp(setup["secret"].as_str().unwrap()).await;
    app.post("/users/auth/two-factor/confirm")
        .token(&token)
        .json(json!({ "code": code }))
        .await
        .assert_status(200);
    let codes = setup["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect();
    (setup["secret"].as_str().unwrap().to_owned(), codes)
}

#[laravel::test(app = long_tokens)]
async fn a_recovery_code_reauthenticates_and_is_announced(app: Application) {
    let mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let (_, codes) = with_totp(&app, &user).await;
    let user = common::fresh(&user).await;
    for claimed in ["recovery_code", "totp"] {
        let token = stale(&app, &user).await;
        let password = app
            .post("/users/auth/reauthenticate")
            .token(&token)
            .json(json!({ "method": "password", "password": "password" }))
            .await;
        password.assert_status(422);
        let code = if claimed == "totp" { &codes[1] } else { &codes[0] };
        app.post("/users/auth/reauthenticate")
            .token(&token)
            .json(json!({ "method": claimed, "code": code }))
            .await
            .assert_status(200);
    }
    common::last_mail(&mails, NotificationType::RecoveryCodeUsed, "ada@example.com");
}

#[laravel::test(app = long_tokens)]
async fn a_totp_code_reauthenticates(app: Application) {
    let user = common::user("ada@example.com").await;
    let (secret, _) = with_totp(&app, &user).await;
    let user = common::fresh(&user).await;
    let token = stale(&app, &user).await;
    let wrong = app
        .post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "totp", "code": "000000" }))
        .await;
    wrong.assert_status(422);
    let code = common::totp(&secret).await;
    app.post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "totp", "code": code }))
        .await
        .assert_status(200);
    // The marker now lets a sensitive action through.
    app.post("/users/auth/two-factor/recovery-codes")
        .token(&token)
        .await
        .assert_status(200);
}
