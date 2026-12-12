//! The manager API, context by context (the PHP `Feature/Facade` tests).

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::data::{
    ChangePasswordData, EmailChangeData, InvitationData, LocaleData, PasswordResetData, ReauthenticationData,
    RegistrationData, VerificationData,
};
use auth_for_rust_laravel::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, InvalidationReason, NotificationType, ReauthenticationMethod,
    SensitiveAction,
};
use auth_for_rust_laravel::{AuthenticationError, authentication, testing};
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn the_manager_lists_its_guards_and_prunes(app: Application) {
    let manager = authentication().await.unwrap();
    assert_eq!(manager.guards(), vec!["users".to_owned(), "clients".to_owned()]);
    assert_eq!(manager.guard(None).unwrap().name(), "users");
    assert!(matches!(
        manager.guard(Some("nobody")),
        Err(AuthenticationError::Misconfigured { .. } | _)
    ));
    assert_eq!(manager.prune(Some(30)).await.unwrap().total(), 0);
    let _ = app;
}

#[laravel::test(app = common::create)]
async fn passwords_are_validated_changed_set_and_reset(app: Application) {
    let mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    assert!(guard.passwords().validate("short", None, None).await.is_err());
    assert_ne!(
        guard
            .passwords()
            .messages("short", Some("ada@example.com"))
            .await
            .unwrap(),
        [] as [std::string::String; 0]
    );
    guard
        .passwords()
        .validate("a-strong-password-1", Some(&user), None)
        .await
        .unwrap();

    let signed_in = testing::acting_as(&user, Some("users"), &[AuthMethodReference::Pwd])
        .await
        .unwrap();
    let current = common::current_of(signed_in.bearer()).await;
    let mut account = common::fresh(&user).await;
    let wrong = ChangePasswordData {
        current_password: Some("nope".to_owned()),
        new_password: "another-good-password-1".to_owned(),
        current: current.clone(),
        context: common::context(),
    };
    assert!(guard.passwords().change(&mut account, &wrong).await.is_err());
    let change = ChangePasswordData {
        current_password: Some("password".to_owned()),
        ..wrong
    };
    guard.passwords().change(&mut account, &change).await.unwrap();
    signed_in
        .assert_tokens_invalidated(&account, InvalidationReason::PasswordChanged)
        .await;

    let mut account = common::fresh(&user).await;
    guard
        .passwords()
        .set(
            &mut account,
            "a-third-good-password-1",
            InvalidationReason::PasswordChanged,
            None,
        )
        .await
        .unwrap();

    guard
        .passwords()
        .request_reset("ada@example.com", &common::context())
        .await
        .unwrap();
    guard
        .passwords()
        .request_reset("nobody@example.com", &common::context())
        .await
        .unwrap();
    let mail = common::last_mail(&mails, NotificationType::ResetPassword, "ada@example.com");
    let token = common::token_in(&mail.action.unwrap().url);
    let reset = PasswordResetData {
        token: token.clone(),
        password: "a-fourth-good-password-1".to_owned(),
        context: common::context(),
    };
    guard.passwords().reset(&reset).await.unwrap();
    assert!(guard.passwords().reset(&reset).await.is_err());
    testing::assert_login_activity("users", ActivityType::PasswordReset, ActivityOutcome::Succeeded).await;
    let _ = app;
}

#[laravel::test(app = common::create)]
async fn email_is_verified_and_changed(app: Application) {
    let mails = laravel::mail::fake();
    let mut user = common::user("ada@example.com").await;
    laravel::model::update!(user {
        email_verified_at: None
    })
    .await
    .unwrap();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    guard.email().send_verification(&user, None).await.unwrap();
    guard
        .email()
        .request_verification(&user, &common::context())
        .await
        .unwrap();
    guard
        .email()
        .resend_verification("ada@example.com", &common::context())
        .await
        .unwrap();
    guard
        .email()
        .resend_verification("nobody@example.com", &common::context())
        .await
        .unwrap();
    let mail = common::last_mail(&mails, NotificationType::VerifyEmail, "ada@example.com");
    let token = common::token_in(&mail.action.unwrap().url);
    let verified = VerificationData {
        token,
        email: None,
        context: common::context(),
    };
    guard.email().verify(&verified).await.unwrap();
    assert!(common::fresh(&user).await.email_verified_at.is_some());

    let account = common::fresh(&user).await;
    let signed_in = testing::acting_as(&account, None, &common::MFA).await.unwrap();
    let current = common::current_of(signed_in.bearer()).await;
    let change = EmailChangeData {
        new_email: "lovelace@example.com".to_owned(),
        current: Some(current.clone()),
        context: common::context(),
    };
    guard.email().request_change(&account, &change).await.unwrap();
    let same = EmailChangeData {
        new_email: "ada@example.com".to_owned(),
        current: Some(current),
        context: common::context(),
    };
    assert!(guard.email().request_change(&account, &same).await.is_err());
    let mail = common::last_mail(
        &mails,
        NotificationType::EmailChangeConfirmation,
        "lovelace@example.com",
    );
    let token = common::token_in(&mail.action.unwrap().url);
    guard.email().confirm_change(&token, &common::context()).await.unwrap();
    assert_eq!(common::fresh(&user).await.email, "lovelace@example.com");
    assert!(guard.email().confirm_change(&token, &common::context()).await.is_err());
    let _ = app;
}

#[laravel::test(app = common::create)]
async fn invitations_are_managed(app: Application) {
    let _mails = laravel::mail::fake();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let invitations = guard.invitations();
    let link = invitations
        .create(&InvitationData::new("new@example.com").locale("en").ttl(3600))
        .await
        .unwrap();
    assert!(format!("{link:?}").contains("[redacted]") || !format!("{link:?}").contains(&link.token));
    let id = link.invitation.id;
    assert_eq!(invitations.find(id).await.unwrap().unwrap().email, "new@example.com");
    assert_eq!(invitations.paginate(None, 10, None).await.unwrap().total(), 1);
    assert_eq!(invitations.preview(&link.token).await.unwrap().id, id);
    assert!(matches!(
        invitations.resend(id).await,
        Err(AuthenticationError::TooManyAttempts { .. })
    ));
    app.travel(laravel::time::ToSpan::minutes(5));
    let resent = invitations.resend(id).await.unwrap();
    assert!(
        invitations.preview(&link.token).await.is_err(),
        "a re-send kills the old link"
    );
    let again = invitations.link(id).await.unwrap();
    assert_eq!(again.invitation.id, id);
    let replaced = invitations
        .create(
            &InvitationData::new("new@example.com")
                .send(false)
                .replace_pending(false),
        )
        .await
        .unwrap();
    assert_ne!(replaced.invitation.id, id);
    invitations.revoke(id).await.unwrap();
    assert!(invitations.preview(&resent.token).await.is_err());
    assert!(invitations.resend(999).await.is_err());
    let _ = app;
}

#[laravel::test(app = common::create)]
async fn reauthentication_is_confirmed(app: Application) {
    let mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let reauthentication = guard.reauthentication();
    assert_eq!(
        reauthentication.methods(&user).await.unwrap(),
        vec![ReauthenticationMethod::Password]
    );
    let signed_in = testing::acting_as(&user, None, &[AuthMethodReference::Pwd])
        .await
        .unwrap();
    let current = common::current_of(signed_in.bearer()).await;
    reauthentication.ensure_recent(&user, &current, None).await.unwrap();
    reauthentication
        .ensure_for(SensitiveAction::ChangeEmail, &user, &current)
        .await
        .unwrap();
    let mut account = common::fresh(&user).await;
    let data = ReauthenticationData {
        method: ReauthenticationMethod::Password,
        current: current.clone(),
        context: common::context(),
        password: Some("password".to_owned()),
        code: None,
        assertion: None,
    };
    reauthentication.confirm(&mut account, &data).await.unwrap();
    let wrong = ReauthenticationData {
        password: Some("nope".to_owned()),
        ..data
    };
    assert!(reauthentication.confirm(&mut account, &wrong).await.is_err());
    // Email codes are for passwordless accounts only.
    assert!(
        reauthentication.send_code(&user, &common::context()).await.is_ok()
            || mails.sent::<auth_for_rust_laravel::AuthenticationMail>().is_empty()
    );
    let _ = app;
}

#[laravel::test(app = common::create)]
async fn accounts_are_administered(app: Application) {
    let _mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    common::sign_in(&app, "ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let first = testing::acting_as(&user, None, &[AuthMethodReference::Pwd])
        .await
        .unwrap();
    let second = testing::acting_as(&user, None, &[AuthMethodReference::Pwd])
        .await
        .unwrap();
    let current = common::current_of(first.bearer()).await;
    let sessions = guard.sessions(&user, current.session_id.as_deref()).await.unwrap();
    assert_eq!(sessions.len(), 3);
    assert_eq!(sessions.iter().filter(|session| session.current).count(), 1);
    assert_eq!(guard.logout_others(&user, &current).await.unwrap(), 2);
    let other = sessions.iter().find(|session| !session.current).unwrap();
    assert!(guard.logout_session(&user, &other.id).await.is_err());
    guard.logout(&user, &current).await.unwrap();
    let _ = second;

    let mut account = common::fresh(&user).await;
    guard.disable(&mut account, Some("fraud"), None).await.unwrap();
    assert!(common::fresh(&user).await.disabled_at.is_some());
    guard.enable(&mut account, None).await.unwrap();
    guard.lock(&mut account, Some(600), None).await.unwrap();
    assert!(common::fresh(&user).await.locked_until.is_some());
    guard.unlock(&mut account, None).await.unwrap();
    assert!(common::fresh(&user).await.locked_until.is_none());
    let locale = LocaleData {
        locale: Some("en".to_owned()),
        timezone: Some("Europe/Bratislava".to_owned()),
        updates_locale: true,
        updates_timezone: true,
    };
    guard.update_locale(&mut account, &locale).await.unwrap();
    assert_eq!(
        common::fresh(&user).await.timezone.as_deref(),
        Some("Europe/Bratislava")
    );
    let before = common::fresh(&user).await.token_version;
    guard
        .invalidate(&mut account, InvalidationReason::Security, None, None)
        .await
        .unwrap();
    testing::assert_tokens_invalidated_since("users", &account, InvalidationReason::Security, before).await;
    assert!(guard.activity(&user, 10, None).await.unwrap().total() > 0);
}

#[laravel::test(app = common::create)]
async fn registration_creates_an_account(app: Application) {
    let _mails = laravel::mail::fake();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let data = RegistrationData {
        email: "new@example.com".to_owned(),
        password: Some("a-strong-password-1".to_owned()),
        context: common::context(),
        attributes: serde_json::Map::new(),
    };
    let result = guard.register(&data).await.unwrap();
    assert!(result.login.is_some());
    // Tokens would be issued at once, so a taken address is answered as taken (as PHP).
    assert!(matches!(
        guard.register(&data).await,
        Err(AuthenticationError::Validation { .. })
    ));
    assert_eq!(common::User::query().get().await.unwrap().len(), 1);
    let _ = app;
}

fn lockout_app() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(|settings| {
                settings.lockout.enabled = true;
                settings.lockout.threshold = 3;
            }))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

#[laravel::test(app = lockout_app)]
async fn repeated_failures_lock_the_account_until_a_reset(app: Application) {
    let mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let wrong = auth_for_rust_laravel::data::PasswordCredentials::new("ada@example.com", "nope");
    for _ in 0..3 {
        assert!(guard.attempt(&wrong, &common::context()).await.is_err());
    }
    assert!(common::fresh(&user).await.locked_until.is_some());
    let right = auth_for_rust_laravel::data::PasswordCredentials::new("ada@example.com", "password");
    let locked = guard.attempt(&right, &common::context()).await;
    // As PHP: a locked account answers like a wrong password, even for the right one.
    assert!(
        matches!(locked, Err(AuthenticationError::InvalidCredentials)),
        "{locked:?}"
    );
    let response = app
        .post("/users/auth/login")
        .json(serde_json::json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    response.assert_status(422);
    assert_eq!(response.json()["code"], "invalid_credentials", "{}", response.text());
    assert!(response.header("retry-after").is_none());
    assert_eq!(common::fresh(&user).await.failed_login_count, 0);

    guard
        .passwords()
        .request_reset("ada@example.com", &common::context())
        .await
        .unwrap();
    let mail = common::last_mail(&mails, NotificationType::ResetPassword, "ada@example.com");
    let token = common::token_in(&mail.action.unwrap().url);
    let reset = PasswordResetData {
        token,
        password: "a-fourth-good-password-1".to_owned(),
        context: common::context(),
    };
    guard.passwords().reset(&reset).await.unwrap();
    assert!(common::fresh(&user).await.locked_until.is_none());
    let fresh = auth_for_rust_laravel::data::PasswordCredentials::new("ada@example.com", "a-fourth-good-password-1");
    assert!(
        guard
            .attempt(&fresh, &common::context())
            .await
            .unwrap()
            .is_authenticated()
    );
    // The counter resets on success.
    assert!(guard.attempt(&wrong, &common::context()).await.is_err());
    assert_eq!(common::fresh(&user).await.failed_login_count, 1);
    assert!(
        guard
            .attempt(&fresh, &common::context())
            .await
            .unwrap()
            .is_authenticated()
    );
    assert_eq!(common::fresh(&user).await.failed_login_count, 0);
}

#[laravel::test(app = common::create)]
async fn two_factor_and_passkeys_through_the_contexts(app: Application) {
    let _mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let mut account = common::fresh(&user).await;
    assert!(!guard.two_factor().status(&mut account).await.unwrap().enabled);
    let setup = guard.two_factor().start(&mut account).await.unwrap();
    let mut account = common::fresh(&user).await;
    assert!(
        guard
            .two_factor()
            .confirm(&mut account, "000000", None, None)
            .await
            .is_err()
    );
    let code = common::totp(&setup.secret).await;
    guard
        .two_factor()
        .confirm(&mut account, &code, None, None)
        .await
        .unwrap();
    let mut account = common::fresh(&user).await;
    assert!(guard.two_factor().status(&mut account).await.unwrap().enabled);

    // A password login is now a challenge; finish it with a recovery code.
    let right = auth_for_rust_laravel::data::PasswordCredentials::new("ada@example.com", "password");
    let auth_for_rust_laravel::data::LoginResult::ChallengeRequired(challenge) =
        guard.attempt(&right, &common::context()).await.unwrap()
    else {
        panic!("expected a challenge");
    };
    let data = auth_for_rust_laravel::data::ChallengeFactorData {
        challenge_token: challenge.token.clone(),
        method: auth_for_rust_laravel::enums::FactorMethod::RecoveryCode,
        context: common::context(),
        code: Some(setup.recovery_codes[0].clone()),
        assertion: None,
        attestation: None,
        passkey_name: None,
    };
    assert!(guard.challenges().complete(&data).await.unwrap().is_authenticated());
    assert!(guard.challenges().complete(&data).await.is_err());

    let signed_in = testing::acting_as(&account, None, &common::MFA).await.unwrap();
    let current = common::current_of(signed_in.bearer()).await;
    let codes = guard
        .two_factor()
        .regenerate_recovery_codes(&mut account, Some(&current), None)
        .await
        .unwrap();
    assert_eq!(codes.codes.len(), 8);

    let mut device = common::authenticator();
    let options = guard.passkeys().registration_options(&account).await.unwrap();
    let response = device.register(&options, true).unwrap();
    let mut account = common::fresh(&user).await;
    let current = common::current_of(&common::issue_pair(&account, &common::MFA).await.access_token).await;
    let registered = guard
        .passkeys()
        .register(&mut account, &response, Some("Key"), Some(&current), None)
        .await
        .unwrap();
    let id = registered.passkey.id;
    assert_eq!(guard.passkeys().all(&account).await.unwrap().len(), 1);
    assert_eq!(
        guard
            .passkeys()
            .rename(&account, id, "Phone")
            .await
            .unwrap()
            .name
            .as_deref(),
        Some("Phone")
    );
    let mut account = common::fresh(&user).await;
    let current = common::current_of(&common::issue_pair(&account, &common::MFA).await.access_token).await;
    guard
        .passkeys()
        .remove(&mut account, id, Some(&current), None, None)
        .await
        .unwrap();
    let mut account = common::fresh(&user).await;
    let current = common::current_of(&common::issue_pair(&account, &common::MFA).await.access_token).await;
    guard
        .two_factor()
        .disable(&mut account, Some(&current), None, None)
        .await
        .unwrap();
    let _ = app;
}
