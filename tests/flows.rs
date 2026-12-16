//! End-to-end flows over the routes, as the PHP twin's feature tests run them.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::enums::NotificationType;
use laravel::testing::prelude::*;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn a_password_login_signs_in_and_out(app: Application) {
    common::user("ada@example.com").await;
    let tokens = common::sign_in(&app, "ada@example.com").await;
    let token = common::bearer(&tokens);
    let me = app.get("/users/auth/me").token(&token).await;
    me.assert_status(200);
    me.assert_header("cache-control", "no-store, private");
    assert_eq!(me.json()["data"]["email"], "ada@example.com");
    app.post("/users/auth/logout").token(&token).await.assert_status(204);
    let after = app.get("/users/auth/me").token(&token).await;
    after.assert_status(401);
    assert_eq!(after.text(), r#"{"message":"Unauthenticated."}"#);
}

#[laravel::test(app = common::create)]
async fn wrong_and_unknown_credentials_answer_alike(app: Application) {
    common::user("ada@example.com").await;
    let wrong = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "nope" }))
        .await;
    let unknown = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "nobody@example.com", "password": "nope" }))
        .await;
    wrong.assert_status(422);
    unknown.assert_status(422);
    assert_eq!(wrong.text(), unknown.text());
    assert_eq!(wrong.json()["code"], "invalid_credentials");
}

#[laravel::test(app = common::create)]
async fn the_login_input_is_validated_with_laravel_messages(app: Application) {
    let response = app.post("/users/auth/login").json(json!({ "identifier": "  " })).await;
    response.assert_status(422);
    let body = response.json();
    assert_eq!(body["errors"]["identifier"][0], "The identifier field is required.");
    assert_eq!(body["errors"]["password"][0], "The password field is required.");
}

#[laravel::test(app = common::create)]
async fn a_magic_link_signs_in(app: Application) {
    let mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    app.post("/users/auth/login/magic-link")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    let mail = common::last_mail(&mails, NotificationType::MagicLink, "ada@example.com");
    let token = common::token_in(&mail.action.unwrap().url);
    let response = app
        .post("/users/auth/login/magic-link/consume")
        .json(json!({ "token": token }))
        .await;
    response.assert_status(200);
    assert_eq!(response.json()["status"], "authenticated");
    let again = app
        .post("/users/auth/login/magic-link/consume")
        .json(json!({ "token": token }))
        .await;
    again.assert_status(422);
    assert_eq!(again.json()["code"], "invalid_token");
}

#[laravel::test(app = common::create)]
async fn an_unknown_address_gets_the_same_magic_link_answer(app: Application) {
    let mails = laravel::mail::fake();
    let response = app
        .post("/users/auth/login/magic-link")
        .json(json!({ "email": "nobody@example.com" }))
        .await;
    response.assert_status(202);
    assert_eq!(response.text(), r#"{"status":"sent"}"#);
    assert!(mails.sent::<auth_for_rust_laravel::AuthenticationMail>().is_empty());
}

#[laravel::test(app = common::create)]
async fn an_email_code_signs_in(app: Application) {
    let mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    app.post("/users/auth/login/otp")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    let code = common::code_in(&common::last_mail(
        &mails,
        NotificationType::EmailOtp,
        "ada@example.com",
    ));
    let response = app
        .post("/users/auth/login/otp/verify")
        .json(json!({ "email": "ada@example.com", "code": code }))
        .await;
    response.assert_status(200);
    assert_eq!(response.json()["status"], "authenticated");
}

#[laravel::test(app = common::create)]
async fn a_refresh_rotates_the_pair(app: Application) {
    common::user("ada@example.com").await;
    let tokens = common::sign_in(&app, "ada@example.com").await;
    let refreshed = app
        .post("/users/auth/refresh")
        .json(json!({ "refresh_token": tokens["refresh_token"] }))
        .await;
    refreshed.assert_status(200);
    let body = refreshed.json();
    assert_eq!(body["session_id"], tokens["session_id"]);
    assert_ne!(body["refresh_token"], tokens["refresh_token"]);
    let bad = app
        .post("/users/auth/refresh")
        .json(json!({ "refresh_token": "nope" }))
        .await;
    bad.assert_status(401);
    assert_eq!(bad.json()["code"], "refresh_invalid");
}

#[laravel::test(app = common::create)]
async fn registration_signs_up(app: Application) {
    let response = app
        .post("/users/auth/register")
        .json(json!({ "email": "new@example.com", "password": "correct-horse-battery-staple" }))
        .await;
    let status = response.status();
    assert!(status == 200 || status == 202, "{}", response.text());
}

#[laravel::test(app = common::create)]
async fn sessions_are_listed_and_revoked(app: Application) {
    common::user("ada@example.com").await;
    let first = common::sign_in(&app, "ada@example.com").await;
    let second = common::sign_in(&app, "ada@example.com").await;
    let token = common::bearer(&first);
    let sessions = app.get("/users/auth/sessions").token(&token).await;
    sessions.assert_status(200);
    let list = sessions.json();
    assert_eq!(list["data"].as_array().unwrap().len(), 2);
    let other = second["session_id"].as_str().unwrap();
    app.delete(format!("/users/auth/sessions/{other}"))
        .token(&token)
        .await
        .assert_status(204);
    app.get("/users/auth/me")
        .token(common::bearer(&second))
        .await
        .assert_status(401);
    app.delete("/users/auth/sessions/unknown")
        .token(&token)
        .await
        .assert_status(404);
}

#[laravel::test(app = common::create)]
async fn the_locale_is_updated(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let response = app
        .patch("/users/auth/locale")
        .token(&token)
        .json(json!({ "locale": "en", "timezone": "Europe/Bratislava" }))
        .await;
    response.assert_status(200);
    assert_eq!(
        response.json(),
        json!({ "locale": "en", "timezone": "Europe/Bratislava" })
    );
    let invalid = app
        .patch("/users/auth/locale")
        .token(&token)
        .json(json!({ "timezone": "Mars/Base" }))
        .await;
    invalid.assert_status(422);
}

/// PHP's `timezone:all` rule: `DateTimeZone::listIdentifiers(ALL)` plus `UTC`, spelled exactly; no
/// backward-compatible links (`US/Eastern`, `Etc/UTC`, `Europe/Kiev`) and no other case.
#[laravel::test(app = common::create)]
async fn the_timezone_must_be_in_php_s_list(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    for zone in ["UTC", "Europe/Kyiv", "America/New_York"] {
        app.patch("/users/auth/locale")
            .token(&token)
            .json(json!({ "timezone": zone }))
            .await
            .assert_status(200);
    }
    for zone in ["US/Eastern", "Etc/UTC", "Europe/Kiev", "europe/bratislava", "GMT"] {
        app.patch("/users/auth/locale")
            .token(&token)
            .json(json!({ "timezone": zone }))
            .await
            .assert_status(422);
    }
}

#[test]
fn the_session_context_keeps_only_php_s_timezones() {
    use auth_for_rust_laravel::data::SessionContext;

    let zone = |name: &str| SessionContext::default().timezone(Some(name)).timezone;
    assert_eq!(zone("UTC").as_deref(), Some("UTC"));
    assert_eq!(zone("Europe/Bratislava").as_deref(), Some("Europe/Bratislava"));
    for link in ["US/Eastern", "Etc/UTC", "Europe/Kiev", "europe/bratislava"] {
        assert_eq!(zone(link), None, "{link}");
    }
}

#[laravel::test(app = common::create)]
async fn a_forgotten_password_is_reset(app: Application) {
    let mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    app.post("/users/auth/password/forgot")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    let mail = common::last_mail(&mails, NotificationType::ResetPassword, "ada@example.com");
    let token = common::token_in(&mail.action.unwrap().url);
    let response = app
        .post("/users/auth/password/reset")
        .json(json!({ "token": token, "password": "a-brand-new-password-1" }))
        .await;
    response.assert_status(200);
    let login = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "a-brand-new-password-1" }))
        .await;
    login.assert_status(200);
}
