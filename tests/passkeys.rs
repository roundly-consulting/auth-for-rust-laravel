//! Passkeys over the routes: registration, passwordless login, management.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn a_passkey_registers_and_signs_in(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let mut device = common::authenticator();
    let stored = common::register_passkey(&app, &token, &mut device).await;
    assert_eq!(stored["passkey"]["name"], "Laptop");

    let listed = app.get("/users/auth/passkeys").token(&token).await;
    listed.assert_status(200);
    assert_eq!(listed.json()["data"].as_array().unwrap().len(), 1);

    let options = app.post("/users/auth/login/passkey/options").await;
    options.assert_status(200);
    let assertion = device
        .assert(&common::request_options(&options.json()), true, None)
        .unwrap();
    let login = app
        .post("/users/auth/login/passkey")
        .json(json!({ "credential": assertion.to_value() }))
        .await;
    login.assert_status(200);
    assert_eq!(login.json()["status"], "authenticated");
}

#[laravel::test(app = common::create)]
async fn a_malformed_credential_is_a_validation_error(app: Application) {
    let response = app
        .post("/users/auth/login/passkey")
        .json(json!({ "credential": { "id": 1 } }))
        .await;
    response.assert_status(422);
    assert!(response.json()["errors"]["credential"].is_array());
}

#[laravel::test(app = common::create)]
async fn a_passkey_is_renamed_and_removed(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let mut device = common::authenticator();
    let stored = common::register_passkey(&app, &token, &mut device).await;
    let id = stored["passkey"]["id"].as_i64().unwrap();
    // Only the canonical spelling names the passkey: "05" is not passkey 5.
    for alias in [format!("0{id}"), format!("+{id}"), format!("%20{id}")] {
        app.patch(format!("/users/auth/passkeys/{alias}"))
            .token(&token)
            .json(json!({ "name": "Alias" }))
            .await
            .assert_status(404);
    }
    let renamed = app
        .patch(format!("/users/auth/passkeys/{id}"))
        .token(&token)
        .json(json!({ "name": "Phone" }))
        .await;
    renamed.assert_status(200);
    assert_eq!(renamed.json()["data"]["name"], "Phone");
    // The account now has a second factor: a fresh password login is no longer recent enough.
    let refused = app.delete(format!("/users/auth/passkeys/{id}")).token(&token).await;
    refused.assert_status(403);
    assert_eq!(refused.json()["methods"], json!(["passkey"]));
    let options = app
        .post("/users/auth/reauthenticate/passkey/options")
        .token(&token)
        .await;
    options.assert_status(200);
    let assertion = device
        .assert(&common::request_options(&options.json()), true, None)
        .unwrap();
    app.post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "passkey", "credential": assertion.to_value() }))
        .await
        .assert_status(200);
    let removed = app.delete(format!("/users/auth/passkeys/{id}")).token(&token).await;
    removed.assert_status(200);
    assert_eq!(removed.json()["status"], "removed");
    app.delete(format!("/users/auth/passkeys/{id}"))
        .token(&token)
        .await
        .assert_status(404);
}

fn second_factor(mode: auth_for_rust_laravel::enums::PasskeySecondFactor) -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(move |settings| {
                settings.passkeys.second_factor = mode;
                settings.challenge.allow_enrolment = true;
            }))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

fn when_enrolled() -> Application {
    second_factor(auth_for_rust_laravel::enums::PasskeySecondFactor::RequiredWhenEnrolled)
}

fn required() -> Application {
    second_factor(auth_for_rust_laravel::enums::PasskeySecondFactor::Required)
}

async fn password_login(app: &Application) -> serde_json::Value {
    let response = app
        .post("/users/auth/login")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    response.assert_status(200);
    response.json()
}

#[laravel::test(app = when_enrolled)]
async fn a_passkey_is_the_second_factor_bound_to_the_challenge_ceremony(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let mut device = common::authenticator();
    common::register_passkey(&app, &token, &mut device).await;
    let challenge = password_login(&app).await;
    assert_eq!(challenge["remaining"][0]["step"], "passkey", "{challenge}");
    let challenge_token = challenge["challenge_token"].clone();

    // An assertion for another ceremony can't complete this one.
    let stray = app.post("/users/auth/login/passkey/options").await.json();
    let stray = device.assert(&common::request_options(&stray), true, None).unwrap();
    let refused = app
        .post("/users/auth/challenge/passkey")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "challenge_token": challenge_token, "credential": stray.to_value() }))
        .await;
    refused.assert_status(422);
    assert_eq!(refused.json()["code"], "factor_failed");

    let options = app
        .post("/users/auth/challenge/passkey/options")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "challenge_token": challenge_token }))
        .await;
    options.assert_status(200);
    let assertion = device
        .assert(&common::request_options(&options.json()), true, None)
        .unwrap();
    let done = app
        .post("/users/auth/challenge/passkey")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "challenge_token": challenge_token, "credential": assertion.to_value() }))
        .await;
    done.assert_status(200);
    assert_eq!(done.json()["status"], "authenticated");
}

#[laravel::test(app = required)]
async fn a_passkey_enrolment_is_forced_inside_the_challenge(app: Application) {
    let mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    let challenge = password_login(&app).await;
    assert_eq!(challenge["remaining"][0]["step"], "enrol_passkey", "{challenge}");
    let challenge_token = challenge["challenge_token"].clone();
    let options = app
        .post("/users/auth/challenge/passkey/enrol/options")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "challenge_token": challenge_token }))
        .await;
    options.assert_status(200);
    let mut device = common::authenticator();
    let attestation = device
        .register(&common::creation_options(&options.json()), true)
        .unwrap();
    let done = app
        .post("/users/auth/challenge/passkey/enrol")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "challenge_token": challenge_token, "credential": attestation.to_value(), "name": "Laptop" }))
        .await;
    done.assert_status(200);
    assert_eq!(done.json()["status"], "authenticated");
    let _ = common::last_mail(
        &mails,
        auth_for_rust_laravel::enums::NotificationType::PasskeyAdded,
        "ada@example.com",
    );
}
