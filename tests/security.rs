//! Security pins: refresh-token reuse, no class names over the wire, no secrets in Debug.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::data::PasswordCredentials;
use auth_for_rust_laravel::enums::NotificationType;
use laravel::testing::prelude::*;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn a_replayed_refresh_token_ends_the_session_and_tells_the_owner(app: Application) {
    let mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    let pair = common::sign_in(&app, "ada@example.com").await;
    let refresh = pair["refresh_token"].as_str().unwrap().to_owned();
    let rotated = app
        .post("/users/auth/refresh")
        .json(json!({ "refresh_token": refresh }))
        .await;
    rotated.assert_status(200);
    let replay = app
        .post("/users/auth/refresh")
        .json(json!({ "refresh_token": refresh }))
        .await;
    replay.assert_status(401);
    let mail = common::last_mail(&mails, NotificationType::RefreshTokenReuse, "ada@example.com");
    assert_ne!(mail.subject, "");
    // The whole family is gone: the rotated pair no longer refreshes either.
    let next = rotated.json()["refresh_token"].as_str().unwrap().to_owned();
    app.post("/users/auth/refresh")
        .json(json!({ "refresh_token": next }))
        .await
        .assert_status(401);
}

#[laravel::test(app = common::create)]
async fn no_response_carries_a_class_name(app: Application) {
    let _mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.post("/users/auth/invitations")
        .token(&token)
        .json(json!({ "email": "new@example.com" }))
        .await
        .assert_status(201);
    for uri in [
        "/users/auth/me",
        "/users/auth/sessions",
        "/users/auth/activity",
        "/users/auth/invitations",
    ] {
        let response = app.get(uri).token(&token).await;
        response.assert_status(200);
        let body = response.text();
        for key in [
            "owner_type",
            "account_type",
            "invited_by_type",
            "authenticatable_type",
            "morph",
        ] {
            assert!(!body.contains(key), "{uri}: {body}");
        }
        assert!(!body.contains("::"), "{uri}: {body}");
        assert!(!body.contains("\\\\"), "{uri}: {body}");
    }
}

#[laravel::test(app = common::create)]
async fn debug_output_never_shows_a_secret(app: Application) {
    common::user("ada@example.com").await;
    let credentials = PasswordCredentials::new("ada@example.com", "hunter2-secret");
    assert!(!format!("{credentials:?}").contains("hunter2"));
    let user = common::User::find(1).await.unwrap().unwrap();
    let pair = common::issue_pair(&user, &[auth_for_rust_laravel::enums::AuthMethodReference::Pwd]).await;
    let printed = format!("{pair:?}");
    assert!(!printed.contains(&pair.access_token));
    assert!(!printed.contains(&pair.refresh_token));
    let _ = app;
}
