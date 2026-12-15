//! Route input is validated with Laravel's rules and English messages.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use serde_json::{Value, json};

async fn errors(app: &Application, uri: &str, token: Option<&str>, body: Value) -> Value {
    let mut request = app.post(uri).json(body);
    if let Some(token) = token {
        request = request.token(token);
    }
    let response = request.await;
    response.assert_status(422);
    response.json()["errors"].clone()
}

#[laravel::test(app = common::create)]
async fn guest_routes_answer_laravels_messages(app: Application) {
    let long = "x".repeat(300);
    let e = errors(
        &app,
        "/users/auth/login",
        None,
        json!({ "identifier": ["a"], "password": "p", "device_name": long }),
    )
    .await;
    assert_eq!(e["identifier"][0], "The identifier field must be a string.");
    assert_eq!(
        e["device_name"][0],
        "The device name field must not be greater than 255 characters."
    );
    let e = errors(
        &app,
        "/users/auth/login/magic-link",
        None,
        json!({ "email": "not-an-email" }),
    )
    .await;
    assert_eq!(e["email"][0], "The email field must be a valid email address.");
    let e = errors(&app, "/users/auth/login/magic-link", None, json!({})).await;
    assert_eq!(e["email"][0], "The email field is required.");
    let e = errors(
        &app,
        "/users/auth/login/otp/verify",
        None,
        json!({ "email": "a@example.com" }),
    )
    .await;
    assert_eq!(e["code"][0], "The code field is required.");
    let e = errors(&app, "/users/auth/login/passkey", None, json!({ "credential": "x" })).await;
    assert_eq!(e["credential"][0], "The credential field must be an array.");
    let e = errors(
        &app,
        "/users/auth/challenge/two-factor",
        None,
        json!({ "challenge_token": "t", "code": "1", "method": "sms" }),
    )
    .await;
    assert_eq!(e["method"][0], "The selected method is invalid.");
    let e = errors(&app, "/users/auth/refresh", None, json!({})).await;
    assert_eq!(e["refresh_token"][0], "The refresh token field is required.");
    let e = errors(
        &app,
        "/users/auth/register",
        None,
        json!({ "email": "a@example.com", "attributes": "x" }),
    )
    .await;
    assert_eq!(e["attributes"][0], "The attributes field must be an array.");
    let e = errors(&app, "/users/auth/password/reset", None, json!({ "token": "t" })).await;
    assert_eq!(e["password"][0], "The password field is required.");
    let e = errors(&app, "/users/auth/invitations/accept", None, json!({})).await;
    assert_eq!(e["token"][0], "The token field is required.");
}

#[laravel::test(app = common::create)]
async fn signed_in_routes_answer_laravels_messages(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let e = errors(
        &app,
        "/users/auth/invitations",
        Some(&token),
        json!({ "email": "x", "ttl": 5, "send": "maybe", "payload": 3 }),
    )
    .await;
    assert_eq!(e["email"][0], "The email field must be a valid email address.");
    assert_eq!(e["ttl"][0], "The ttl field must be at least 60.");
    assert_eq!(e["send"][0], "The send field must be true or false.");
    assert_eq!(e["payload"][0], "The payload field must be an array.");
    let e = errors(
        &app,
        "/users/auth/invitations",
        Some(&token),
        json!({ "email": "a@example.com", "ttl": "soon", "locale": "xx" }),
    )
    .await;
    assert_eq!(e["ttl"][0], "The ttl field must be an integer.");
    assert!(e["locale"].is_array());
    let e = errors(
        &app,
        "/users/auth/reauthenticate",
        Some(&token),
        json!({ "method": "telepathy" }),
    )
    .await;
    assert_eq!(e["method"][0], "The selected method is invalid.");
    let e = errors(
        &app,
        "/users/auth/reauthenticate",
        Some(&token),
        json!({ "method": "passkey" }),
    )
    .await;
    assert_eq!(
        e["credential"][0],
        "The credential field is required when method is passkey."
    );
    let e = errors(&app, "/users/auth/email/change", Some(&token), json!({})).await;
    assert_eq!(e["email"][0], "The email field is required.");
    let response = app
        .patch("/users/auth/locale")
        .token(&token)
        .json(json!({ "locale": "xx", "timezone": "Mars/Base" }))
        .await;
    response.assert_status(422);
    let e = response.json()["errors"].clone();
    assert!(e["locale"].is_array() && e["timezone"].is_array(), "{e}");
    let response = app.put("/users/auth/password").token(&token).json(json!({})).await;
    response.assert_status(422);
    assert_eq!(
        response.json()["errors"]["password"][0],
        "The password field is required."
    );
}

#[laravel::test(app = common::create)]
async fn a_form_body_is_read_like_json(app: Application) {
    common::user("ada@example.com").await;
    let response = app
        .post("/users/auth/login")
        .form([("identifier", " ada@example.com "), ("password", "password")])
        .await;
    response.assert_status(200);
    assert_eq!(response.json()["status"], "authenticated");
}

// Laravel's `integer` rule is `filter_var(FILTER_VALIDATE_INT)`: a sign, no leading zeros, an
// integral float (chat review #4).
#[laravel::test(app = common::create)]
async fn the_integer_rule_follows_filter_validate_int(app: Application) {
    let _mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    for (index, ttl) in [json!("+600"), json!(600.0), json!(6e2), json!("-0600")]
        .into_iter()
        .enumerate()
    {
        let accepted = index < 3;
        let response = app
            .post("/users/auth/invitations")
            .token(&token)
            .json(json!({ "email": format!("guest{index}@example.com"), "send": false, "ttl": ttl }))
            .await;
        if accepted {
            response.assert_status(201);
        } else {
            response.assert_status(422);
            assert_eq!(response.json()["errors"]["ttl"][0], "The ttl field must be an integer.");
        }
    }
    for ttl in [
        json!("0600"),
        json!("00600"),
        json!(600.5),
        json!("6 00"),
        json!("1e3"),
        json!(false),
    ] {
        let e = errors(
            &app,
            "/users/auth/invitations",
            Some(&token),
            json!({ "email": "a@example.com", "ttl": ttl }),
        )
        .await;
        assert_eq!(e["ttl"][0], "The ttl field must be an integer.", "{ttl}");
    }
    // `true` is the integer 1 to Laravel, so it fails `min`, not `integer`.
    let e = errors(
        &app,
        "/users/auth/invitations",
        Some(&token),
        json!({ "email": "a@example.com", "ttl": true }),
    )
    .await;
    assert_eq!(e["ttl"][0], "The ttl field must be at least 60.");
}
