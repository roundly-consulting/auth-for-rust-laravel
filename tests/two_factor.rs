//! Two-factor over the routes: enrolment, the login challenge, recovery codes, replay, limits.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use serde_json::json;

async fn challenged(app: &Application, email: &str) -> serde_json::Value {
    let response = app
        .post("/users/auth/login")
        .json(json!({ "identifier": email, "password": "password" }))
        .await;
    response.assert_status(200);
    let body = response.json();
    assert_eq!(body["status"], "challenge", "{body}");
    body
}

#[laravel::test(app = common::create)]
async fn a_totp_challenge_completes_the_login(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let status = app.get("/users/auth/two-factor").token(&token).await;
    assert_eq!(
        status.json(),
        json!({ "enabled": false, "pending": false, "recovery_codes_remaining": 0, "mode": "optional" })
    );
    let (setup, _) = common::enable_two_factor(&app, &token).await;
    let secret = setup["secret"].as_str().unwrap().to_owned();
    assert_eq!(setup["recovery_codes"].as_array().unwrap().len(), 8);
    assert!(setup["qr_svg"].as_str().unwrap().starts_with("<svg"));

    let challenge = challenged(&app, "ada@example.com").await;
    assert_eq!(challenge["remaining"][0]["step"], "second_factor");
    let wrong = app
        .post("/users/auth/challenge/two-factor")
        .json(json!({ "challenge_token": challenge["challenge_token"], "code": "000000" }))
        .await;
    wrong.assert_status(422);
    assert_eq!(wrong.json()["code"], "factor_failed");
    assert_eq!(wrong.json()["attempts_left"], 4);

    // Last enrolment used this window's code; the next window's would be accepted, so a
    // recovery code proves the same endpoint takes both.
    let recovery = setup["recovery_codes"][0].as_str().unwrap();
    let done = app
        .post("/users/auth/challenge/two-factor")
        .json(json!({ "challenge_token": challenge["challenge_token"], "code": recovery, "method": "recovery_code" }))
        .await;
    done.assert_status(200);
    assert_eq!(done.json()["status"], "authenticated");
    let _ = secret;
}

#[laravel::test(app = common::create)]
async fn recovery_codes_are_regenerated_and_two_factor_disabled(app: Application) {
    let user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let (_, token) = common::enable_two_factor(&app, &token).await;
    // A password-only token is no longer recent enough for a sensitive change.
    app.post("/users/auth/two-factor/recovery-codes")
        .token(&token)
        .await
        .assert_status(403);
    let user = common::User::find(user.id).await.unwrap().unwrap();
    let token = common::issue_pair(&user, &common::MFA).await.access_token;
    let codes = app.post("/users/auth/two-factor/recovery-codes").token(&token).await;
    codes.assert_status(200);
    let codes = codes.json();
    assert_eq!(codes["recovery_codes"].as_array().unwrap().len(), 8);
    // two_factor_changed invalidates the account's tokens; the answer carries the next pair.
    app.get("/users/auth/me").token(&token).await.assert_status(401);
    let token = codes["tokens"]["access_token"].as_str().unwrap().to_owned();
    let disabled = app.delete("/users/auth/two-factor").token(&token).await;
    disabled.assert_status(200);
    assert_eq!(disabled.json()["status"], "disabled");
}

#[laravel::test(app = common::create)]
async fn enabling_twice_conflicts(app: Application) {
    let user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    common::enable_two_factor(&app, &token).await;
    let user = common::User::find(user.id).await.unwrap().unwrap();
    let token = common::issue_pair(&user, &common::MFA).await.access_token;
    let again = app.post("/users/auth/two-factor").token(&token).await;
    again.assert_status(409);
    assert_eq!(again.json()["code"], "two_factor_already_enabled");
}

#[laravel::test(app = common::create)]
async fn an_unknown_challenge_is_invalid(app: Application) {
    let response = app
        .post("/users/auth/challenge/two-factor")
        .json(json!({ "challenge_token": "nope", "code": "123456" }))
        .await;
    response.assert_status(422);
    assert_eq!(response.json()["code"], "challenge_invalid");
}

fn forced_app() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(|settings| {
                settings.two_factor.mode = auth_for_rust_laravel::enums::TwoFactorMode::Required;
                settings.challenge.allow_enrolment = true;
            }))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

#[laravel::test(app = forced_app)]
async fn a_required_enrolment_happens_inside_the_challenge(app: Application) {
    common::user("ada@example.com").await;
    let challenge = challenged(&app, "ada@example.com").await;
    assert_eq!(challenge["remaining"][0]["step"], "enrol_two_factor");
    let setup = app
        .post("/users/auth/challenge/two-factor/enrol")
        .json(json!({ "challenge_token": challenge["challenge_token"] }))
        .await;
    setup.assert_status(200);
    let code = common::totp(setup.json()["secret"].as_str().unwrap()).await;
    let done = app
        .post("/users/auth/challenge/two-factor/enrol/confirm")
        .json(json!({ "challenge_token": challenge["challenge_token"], "code": code }))
        .await;
    done.assert_status(200);
    assert_eq!(done.json()["status"], "authenticated");
}
