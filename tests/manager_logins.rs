//! The login methods through the manager, sessions, and the redacted `Debug` of every secret
//! holder.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::data::{
    ChallengeFactorData, LoginResult, NewAccountData, NotificationData, PendingChallenge, RegistrationData,
};
use auth_for_rust_laravel::enums::{AuthMethodReference, FactorMethod, NotificationType};
use auth_for_rust_laravel::{AuthenticationError, authentication};
use laravel::testing::prelude::*;
use serde_json::Map;

#[laravel::test(app = common::create)]
async fn every_login_method_runs_through_the_manager(app: Application) {
    let mails = laravel::mail::fake();
    let _ = &mails;
    let user = common::user("ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();

    guard
        .request_magic_link("ada@example.com", &common::context())
        .await
        .unwrap();
    let token = common::token_in(
        &common::last_mail(&mails, NotificationType::MagicLink, "ada@example.com")
            .action
            .unwrap()
            .url,
    );
    assert!(
        guard
            .consume_magic_link(&token, &common::context())
            .await
            .unwrap()
            .is_authenticated()
    );
    assert!(matches!(
        guard.consume_magic_link(&token, &common::context()).await,
        Err(AuthenticationError::InvalidOneTimeToken)
    ));

    guard
        .request_email_otp("ada@example.com", &common::context())
        .await
        .unwrap();
    let code = common::code_in(&common::last_mail(
        &mails,
        NotificationType::EmailOtp,
        "ada@example.com",
    ));
    assert!(
        guard
            .verify_email_otp("ada@example.com", "000000", &common::context())
            .await
            .is_err()
    );
    assert!(
        guard
            .verify_email_otp("ada@example.com", &code, &common::context())
            .await
            .unwrap()
            .is_authenticated()
    );

    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let mut device = common::authenticator();
    common::register_passkey(&app, &token, &mut device).await;
    let options = guard.passkey_login_options(&common::context()).await.unwrap();
    let assertion = device.assert(&options, true, None).unwrap();
    assert!(
        guard
            .login_with_passkey(&assertion, &common::context())
            .await
            .unwrap()
            .is_authenticated()
    );
    let replay = guard.login_with_passkey(&assertion, &common::context()).await;
    assert!(replay.is_err());

    let request = common::request_with(&token);
    let (account, current) = guard.authenticate(&request).await.unwrap().unwrap();
    assert_eq!(account.key(), user.id);
    assert!(
        guard
            .authenticate(&common::request_with("nope"))
            .await
            .unwrap()
            .is_none()
    );
    let sessions = guard
        .sessions(account.as_ref(), current.session_id.as_deref())
        .await
        .unwrap();
    let other = sessions.iter().find(|session| !session.current).unwrap();
    guard.logout_session(account.as_ref(), &other.id).await.unwrap();
    assert!(guard.logout_session(account.as_ref(), "missing").await.is_err());
}

fn grace() -> Application {
    common::configure_with(&[("REFRESH_TOKENS_ROTATION_GRACE", "60")]).create()
}

#[laravel::test(app = grace)]
async fn a_losing_concurrent_refresh_is_superseded(app: Application) {
    common::user("ada@example.com").await;
    let pair = common::sign_in(&app, "ada@example.com").await;
    let refresh = pair["refresh_token"].as_str().unwrap();
    app.post("/users/auth/refresh")
        .json(serde_json::json!({ "refresh_token": refresh }))
        .await
        .assert_status(200);
    let late = app
        .post("/users/auth/refresh")
        .json(serde_json::json!({ "refresh_token": refresh }))
        .await;
    late.assert_status(409);
    assert_eq!(late.json()["code"], "refresh_superseded");
}

#[laravel::test(app = common::create)]
async fn a_refresh_after_an_invalidation_is_refused(app: Application) {
    let user = common::user("ada@example.com").await;
    let pair = common::sign_in(&app, "ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let mut account = common::fresh(&user).await;
    guard
        .invalidate(
            &mut account,
            auth_for_rust_laravel::enums::InvalidationReason::Security,
            None,
            None,
        )
        .await
        .unwrap();
    let refused = app
        .post("/users/auth/refresh")
        .json(serde_json::json!({ "refresh_token": pair["refresh_token"] }))
        .await;
    refused.assert_status(401);
    app.post("/users/auth/refresh")
        .json(serde_json::json!({ "refresh_token": "nope" }))
        .await
        .assert_status(401);
}

#[test]
fn no_secret_holder_prints_its_secret() {
    let challenge = PendingChallenge {
        token: "challenge-secret".to_owned(),
        expires_at: laravel::time::Timestamp::UNIX_EPOCH,
        method: auth_for_rust_laravel::enums::LoginMethod::Password,
        completed: Vec::new(),
        remaining: Vec::new(),
        attempts_left: 5,
        challenge_id: None,
    };
    let registration = RegistrationData {
        email: "a@example.com".to_owned(),
        password: Some("password-secret".to_owned()),
        context: common::context(),
        attributes: Map::new(),
    };
    let account = NewAccountData {
        email: "a@example.com".to_owned(),
        password: Some("password-secret".to_owned()),
        locale: None,
        timezone: None,
        email_verified: false,
        attributes: Map::new(),
    };
    let notification = NotificationData::new("users")
        .url("https://app.test/?token=link-secret")
        .code("code-secret")
        .expires_at(laravel::time::Timestamp::UNIX_EPOCH)
        .replace("a", "b")
        .actor(None);
    let factor = ChallengeFactorData {
        challenge_token: "challenge-secret".to_owned(),
        method: FactorMethod::Totp,
        context: common::context(),
        code: Some("code-secret".to_owned()),
        assertion: None,
        attestation: None,
        passkey_name: None,
    };
    for printed in [
        format!("{challenge:?}"),
        format!("{registration:?}"),
        format!("{account:?}"),
        format!("{notification:?}"),
        format!("{factor:?}"),
    ] {
        assert!(!printed.contains("secret"), "{printed}");
    }
    let result = LoginResult::ChallengeRequired(challenge);
    assert!(result.challenge().is_some() && result.tokens().is_none() && !result.is_authenticated());
    let _ = AuthMethodReference::Pwd;
}

#[laravel::test(app = common::create)]
async fn the_challenge_steps_refuse_an_unknown_challenge(_app: Application) {
    let guard = authentication().await.unwrap().guard(None).unwrap();
    let challenges = guard.challenges();
    let context = common::context();
    assert!(matches!(
        challenges.passkey_options("nope", &context).await,
        Err(AuthenticationError::ChallengeInvalid)
    ));
    assert!(matches!(
        challenges.passkey_enrolment_options("nope", &context).await,
        Err(AuthenticationError::ChallengeInvalid)
    ));
    assert!(matches!(
        challenges.start_two_factor_enrolment("nope", &context).await,
        Err(AuthenticationError::ChallengeInvalid)
    ));
    for printed in [
        format!("{guard:?}"),
        format!("{challenges:?}"),
        format!("{:?}", guard.passkeys()),
        format!("{:?}", guard.passwords()),
        format!("{:?}", guard.email()),
        format!("{:?}", guard.invitations()),
        format!("{:?}", guard.reauthentication()),
    ] {
        assert!(printed.contains("users"), "{printed}");
    }
    let setup = auth_for_rust_laravel::data::TwoFactorSetupData {
        secret: "totp-secret".to_owned(),
        provisioning_uri: "otpauth://totp/x?secret=totp-secret".to_owned(),
        qr_svg: None,
        recovery_codes: vec!["recovery-secret".to_owned()],
        issuer: "App".to_owned(),
    };
    assert!(!format!("{setup:?}").contains("secret\""));
    assert!(!format!("{setup:?}").contains("totp-secret"));
}
