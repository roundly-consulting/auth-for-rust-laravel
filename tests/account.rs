//! Account routes: password change, email verification and change, re-authentication,
//! activity, logout everywhere, disabled accounts and the middleware.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::enums::NotificationType;
use laravel::testing::prelude::*;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn the_password_is_changed(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let wrong = app
        .put("/users/auth/password")
        .token(&token)
        .json(json!({ "current_password": "nope", "password": "another-good-password-1" }))
        .await;
    wrong.assert_status(422);
    let changed = app
        .put("/users/auth/password")
        .token(&token)
        .json(json!({ "current_password": "password", "password": "another-good-password-1" }))
        .await;
    changed.assert_status(200);
    assert_eq!(changed.json()["status"], "changed");
}

#[laravel::test(app = common::create)]
async fn an_email_is_verified_with_the_link(app: Application) {
    let mails = laravel::mail::fake();
    let mut user = common::user("ada@example.com").await;
    laravel::model::update!(user {
        email_verified_at: None
    })
    .await
    .unwrap();
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.post("/users/auth/email/verification")
        .token(&token)
        .await
        .assert_status(202);
    let mail = common::last_mail(&mails, NotificationType::VerifyEmail, "ada@example.com");
    let link = common::token_in(&mail.action.unwrap().url);
    let verified = app
        .post("/users/auth/email/verify")
        .json(json!({ "token": link }))
        .await;
    verified.assert_status(200);
    assert_eq!(verified.json(), json!({ "status": "verified" }));
}

#[laravel::test(app = common::create)]
async fn a_password_reauthenticates(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let wrong = app
        .post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "password", "password": "nope" }))
        .await;
    wrong.assert_status(422);
    let confirmed = app
        .post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "password", "password": "password" }))
        .await;
    confirmed.assert_status(200);
    assert_eq!(confirmed.json()["status"], "confirmed");
    let missing = app
        .post("/users/auth/reauthenticate")
        .token(&token)
        .json(json!({ "method": "password" }))
        .await;
    missing.assert_status(422);
    assert_eq!(
        missing.json()["errors"]["password"][0],
        "The password field is required when method is password."
    );
}

#[laravel::test(app = common::create)]
async fn logout_everywhere_revokes_every_session(app: Application) {
    common::user("ada@example.com").await;
    let first = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let second = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let response = app.post("/users/auth/logout/everywhere").token(&first).await;
    response.assert_status(200);
    assert_eq!(response.json()["revoked"], 2);
    app.get("/users/auth/me").token(&second).await.assert_status(401);
}

#[laravel::test(app = common::create)]
async fn logout_others_keeps_this_session(app: Application) {
    common::user("ada@example.com").await;
    let first = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let second = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let response = app.post("/users/auth/logout/others").token(&first).await;
    response.assert_status(200);
    assert_eq!(response.json()["revoked"], 1);
    app.get("/users/auth/me").token(&first).await.assert_status(200);
    app.get("/users/auth/me").token(&second).await.assert_status(401);
}

#[laravel::test(app = common::create)]
async fn a_disabled_account_cannot_sign_in(app: Application) {
    let mut user = common::user("ada@example.com").await;
    laravel::model::update!(user {
        disabled_at: Some(laravel::now().timestamp())
    })
    .await
    .unwrap();
    let response = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    assert!(
        response.status() == 403 || response.status() == 422,
        "{}",
        response.text()
    );
}

/// One `impl SoftDeletable` (the toolkit's, shared with refresh-tokens, two-factor and passkeys)
/// hides a trashed account from every guard lookup, as PHP's `SoftDeletes` scope does.
#[laravel::test(app = common::create)]
async fn a_trashed_account_cannot_sign_in_or_use_its_token(app: Application) {
    let mut user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    laravel::model::update!(user {
        deleted_at: Some(laravel::now().timestamp())
    })
    .await
    .unwrap();
    app.get("/users/auth/me").token(&token).await.assert_status(401);
    app.post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await
        .assert_status(422);
}

#[laravel::test(app = common::create)]
async fn login_attempts_are_rate_limited(app: Application) {
    common::user("ada@example.com").await;
    let mut last = None;
    for _ in 0..12 {
        let response = app
            .post("/users/auth/login")
            .json(json!({ "identifier": "ada@example.com", "password": "nope" }))
            .await;
        last = Some((
            response.status(),
            response.header("retry-after").map(str::to_owned),
            response.text(),
        ));
        if response.status() == 429 {
            break;
        }
    }
    let (status, retry_after, body) = last.unwrap();
    assert!(status == 429 || status == 423, "{status} {body}");
    assert!(retry_after.is_some());
}

#[laravel::test(app = common::create)]
async fn every_route_needs_its_bearer(app: Application) {
    for uri in [
        "/users/auth/me",
        "/users/auth/sessions",
        "/users/auth/two-factor",
        "/users/auth/passkeys",
    ] {
        let response = app.get(uri).await;
        response.assert_status(401);
        response.assert_header("cache-control", "no-store, private");
        response.assert_header("pragma", "no-cache");
    }
    // A token of one guard never authenticates on another.
    common::client("c@example.com").await;
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.get("/clients/auth/me").token(&token).await.assert_status(401);
}
