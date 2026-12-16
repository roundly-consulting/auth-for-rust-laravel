//! The challenge engine, email-login account claims and risk reactions (the PHP
//! `ChallengeEngineTest`, `AccountClaimTest` and `ActivityAndRiskTest`).

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::data::{
    ChallengeFactorData, LoginResult, LoginRiskContext, PasswordCredentials, PendingChallenge, RiskAssessment,
    SessionContext,
};
use auth_for_rust_laravel::enums::{FactorMethod, NotificationType, RiskLevel, RiskReaction};
use auth_for_rust_laravel::services::RiskAssessor;
use auth_for_rust_laravel::{AuthenticationError, GuardSettings, authentication};
use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::async_trait;
use serde_json::json;

fn app_with(configure: impl Fn(&mut GuardSettings) + Send + Sync + 'static) -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(configure))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

async fn with_totp(email: &str) -> (common::User, String) {
    let user = common::user(email).await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let mut account = common::fresh(&user).await;
    let setup = guard.two_factor().start(&mut account).await.unwrap();
    let code = common::totp(&setup.secret).await;
    let mut account = common::fresh(&user).await;
    guard
        .two_factor()
        .confirm(&mut account, &code, None, None)
        .await
        .unwrap();
    (common::fresh(&user).await, setup.secret)
}

async fn challenge(context: &SessionContext) -> PendingChallenge {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    match guard
        .attempt(&PasswordCredentials::new("ada@example.com", "password"), context)
        .await
        .unwrap()
    {
        LoginResult::ChallengeRequired(challenge) => challenge,
        LoginResult::Authenticated(_) => panic!("expected a challenge"),
    }
}

fn step(token: &str, code: &str, context: SessionContext) -> ChallengeFactorData {
    ChallengeFactorData {
        challenge_token: token.to_owned(),
        method: FactorMethod::Totp,
        context,
        code: Some(code.to_owned()),
        assertion: None,
        attestation: None,
        passkey_name: None,
    }
}

#[laravel::test(app = common::create)]
async fn a_challenge_expires_exactly_at_its_expiry(app: Application) {
    let (_, secret) = with_totp("ada@example.com").await;
    let pending = challenge(&common::context()).await;
    app.travel_to(pending.expires_at);
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    app.travel(laravel::time::ToSpan::seconds(31));
    let code = common::totp(&secret).await;
    let expired = guard
        .challenges()
        .complete(&step(&pending.token, &code, common::context()))
        .await;
    assert!(
        matches!(expired, Err(AuthenticationError::ChallengeInvalid)),
        "{expired:?}"
    );
}

#[laravel::test(app = common::create)]
async fn a_challenge_dies_after_its_attempts(app: Application) {
    let (_, secret) = with_totp("ada@example.com").await;
    let pending = challenge(&common::context()).await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    for _ in 0..5 {
        assert!(
            guard
                .challenges()
                .complete(&step(&pending.token, "000000", common::context()))
                .await
                .is_err()
        );
    }
    app.travel(laravel::time::ToSpan::seconds(31));
    let code = common::totp(&secret).await;
    assert!(
        guard
            .challenges()
            .complete(&step(&pending.token, &code, common::context()))
            .await
            .is_err()
    );
}

#[laravel::test(app = common::create)]
async fn a_challenge_is_bound_to_the_user_agent_and_its_guard(app: Application) {
    let (_, secret) = with_totp("ada@example.com").await;
    let pending = challenge(&common::context()).await;
    app.travel(laravel::time::ToSpan::seconds(31));
    let code = common::totp(&secret).await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let elsewhere = SessionContext::new(Some("10.0.0.1"), Some("OtherBrowser/2.0"));
    assert!(
        guard
            .challenges()
            .complete(&step(&pending.token, &code, elsewhere))
            .await
            .is_err()
    );
    // Another IP is fine by default.
    let moved = SessionContext::new(Some("10.9.9.9"), Some("PestBrowser/1.0"));
    let clients = authentication().await.unwrap().guard(Some("clients")).unwrap();
    assert!(
        clients
            .challenges()
            .complete(&step(&pending.token, &code, moved.clone()))
            .await
            .is_err()
    );
    assert!(
        guard
            .challenges()
            .complete(&step(&pending.token, &code, moved))
            .await
            .unwrap()
            .is_authenticated()
    );
}

fn capped() -> Application {
    app_with(|settings| settings.challenge.max_active_per_account = 1)
}

#[laravel::test(app = capped)]
async fn the_oldest_challenges_are_superseded_beyond_the_cap(app: Application) {
    let (_, secret) = with_totp("ada@example.com").await;
    let first = challenge(&common::context()).await;
    let second = challenge(&common::context()).await;
    app.travel(laravel::time::ToSpan::seconds(31));
    let code = common::totp(&secret).await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    assert!(
        guard
            .challenges()
            .complete(&step(&first.token, &code, common::context()))
            .await
            .is_err()
    );
    assert!(
        guard
            .challenges()
            .complete(&step(&second.token, &code, common::context()))
            .await
            .unwrap()
            .is_authenticated()
    );
}

#[laravel::test(app = common::create)]
async fn the_challenge_routes_answer_like_php(app: Application) {
    let (_, secret) = with_totp("ada@example.com").await;
    let login = app
        .post("/users/auth/login")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    let body = login.json();
    assert_eq!(body["status"], "challenge");
    assert_eq!(body["method"], "password");
    assert_eq!(body["attempts_left"], 5);
    assert_eq!(body["completed"], json!([]));
    assert_eq!(body["remaining"][0]["step"], "second_factor");
    assert_eq!(body["remaining"][0]["methods"], json!(["totp", "recovery_code"]));
    app.travel(laravel::time::ToSpan::seconds(31));
    let code = common::totp(&secret).await;
    let done = app
        .post("/users/auth/challenge/two-factor")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "challenge_token": body["challenge_token"], "code": code }))
        .await;
    done.assert_status(200);
    let replay = app
        .post("/users/auth/challenge/two-factor")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "challenge_token": body["challenge_token"], "code": code }))
        .await;
    replay.assert_status(422);
}

fn email_logins(secure: bool) -> Application {
    app_with(move |settings| {
        settings.two_factor.after_email_login = false;
        settings.verification.secure_on_email_login = secure;
    })
}

fn keeping() -> Application {
    email_logins(false)
}

fn securing() -> Application {
    email_logins(true)
}

async fn claim(app: &Application, mails: &laravel::mail::MailFake, how: &str, email: &str) -> serde_json::Value {
    if how == "magic link" {
        app.post("/users/auth/login/magic-link")
            .json(json!({ "email": email }))
            .await
            .assert_status(202);
        let mail = common::last_mail(mails, NotificationType::MagicLink, email);
        let token = common::token_in(&mail.action.unwrap().url);
        let response = app
            .post("/users/auth/login/magic-link/consume")
            .json(json!({ "token": token }))
            .await;
        response.assert_status(200);
        return response.json();
    }
    app.post("/users/auth/login/otp")
        .json(json!({ "email": email }))
        .await
        .assert_status(202);
    let mail = common::last_mail(mails, NotificationType::EmailOtp, email);
    let response = app
        .post("/users/auth/login/otp/verify")
        .json(json!({ "email": email, "code": common::code_in(&mail) }))
        .await;
    response.assert_status(200);
    response.json()
}

#[laravel::test(app = keeping)]
async fn an_email_login_keeps_the_earlier_credentials_by_default(app: Application) {
    let mails = laravel::mail::fake();
    for (how, email) in [("magic link", "ada@example.com"), ("email code", "bob@example.com")] {
        let mut user = common::user(email).await;
        laravel::model::update!(user {
            email_verified_at: None
        })
        .await
        .unwrap();
        let earlier = common::issue_pair(&user, &[auth_for_rust_laravel::enums::AuthMethodReference::Pwd]).await;
        let body = claim(&app, &mails, how, email).await;
        assert_eq!(body["status"], "authenticated", "{how}");
        let fresh = common::fresh(&user).await;
        assert!(fresh.email_verified_at.is_some());
        assert!(fresh.password.is_some());
        app.get("/users/auth/me")
            .token(&earlier.access_token)
            .await
            .assert_status(200);
    }
}

#[laravel::test(app = securing)]
async fn an_email_login_claims_a_pre_hijacked_account(app: Application) {
    let mails = laravel::mail::fake();
    let (user, _) = with_totp("ada@example.com").await;
    let mut user = user;
    laravel::model::update!(user {
        email_verified_at: None
    })
    .await
    .unwrap();
    let earlier = common::issue_pair(&user, &[auth_for_rust_laravel::enums::AuthMethodReference::Pwd]).await;
    let body = claim(&app, &mails, "magic link", "ada@example.com").await;
    assert_eq!(body["status"], "authenticated");
    let fresh = common::fresh(&user).await;
    assert!(fresh.email_verified_at.is_some());
    assert!(fresh.password.is_none());
    assert!(fresh.two_factor_secret.is_none());
    app.get("/users/auth/me")
        .token(&earlier.access_token)
        .await
        .assert_status(401);
    app.get("/users/auth/me")
        .token(body["access_token"].as_str().unwrap())
        .await
        .assert_status(200);
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    assert!(matches!(
        guard
            .attempt(
                &PasswordCredentials::new("ada@example.com", "password"),
                &common::context()
            )
            .await,
        Err(AuthenticationError::InvalidCredentials)
    ));
}

struct Risky(RiskLevel);

#[async_trait]
impl RiskAssessor for Risky {
    async fn assess(&self, _context: &LoginRiskContext<'_>) -> auth_for_rust_laravel::Result<RiskAssessment> {
        Ok(RiskAssessment {
            level: self.0,
            signals: vec!["test".to_owned()],
        })
    }
}

fn risky(level: RiskLevel, reaction: RiskReaction) -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().risk(Risky(level)).configure(move |settings| {
                settings.risk.reactions.high = reaction;
                settings.risk.reactions.elevated = reaction;
            }))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

fn high_deny() -> Application {
    risky(RiskLevel::High, RiskReaction::Deny)
}

fn high_step_up() -> Application {
    risky(RiskLevel::High, RiskReaction::RequireSecondFactor)
}

fn elevated_notify() -> Application {
    risky(RiskLevel::Elevated, RiskReaction::Notify)
}

#[laravel::test(app = high_deny)]
async fn a_high_risk_login_is_denied(app: Application) {
    common::user("ada@example.com").await;
    let response = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    assert!(response.status().is_client_error(), "{}", response.text());
}

#[laravel::test(app = high_step_up)]
async fn a_high_risk_login_steps_up_or_is_denied_without_a_factor(app: Application) {
    common::user("bob@example.com").await;
    let denied = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "bob@example.com", "password": "password" }))
        .await;
    assert!(denied.status().is_client_error(), "{}", denied.text());
    with_totp("ada@example.com").await;
    let stepped = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    assert_eq!(stepped.json()["status"], "challenge", "{}", stepped.text());
}

#[laravel::test(app = elevated_notify)]
async fn an_elevated_risk_login_notifies_the_owner(app: Application) {
    let mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    let response = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    response.assert_status(200);
    assert!(!mails.sent::<auth_for_rust_laravel::AuthenticationMail>().is_empty());
}

// Q16: a stored step this version doesn't know (the PHP twin's or a newer release's) refuses the
// challenge. Dropping it would let the last known step finish the login without it.
#[laravel::test(app = common::create)]
async fn a_challenge_with_a_stored_step_it_does_not_know_is_refused(app: Application) {
    use auth_for_rust_laravel::models::LoginChallenge;
    use laravel::db::Json;

    let (_, secret) = with_totp("ada@example.com").await;
    let pending = challenge(&common::context()).await;
    let mut stored = LoginChallenge::query().first().await.unwrap().unwrap();
    let mut steps = stored.required_steps.0.clone();
    steps.push(json!({"step": "hardware_key", "methods": ["totp"]}));
    laravel::model::update!(stored {
        required_steps: Json(steps)
    })
    .await
    .unwrap();
    app.travel(laravel::time::ToSpan::seconds(31));
    let code = common::totp(&secret).await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let refused = guard
        .challenges()
        .complete(&step(&pending.token, &code, common::context()))
        .await;
    assert!(
        matches!(refused, Err(AuthenticationError::ChallengeInvalid)),
        "{refused:?}"
    );
    let fresh = LoginChallenge::query().first().await.unwrap().unwrap();
    assert!(fresh.completed_at.is_none());
    assert_eq!(fresh.version, 0);

    for bad in [
        json!({"step": "hardware_key", "methods": ["totp"]}),
        json!({"methods": ["totp"]}),
        json!("second_factor"),
    ] {
        let mut row = LoginChallenge::query().first().await.unwrap().unwrap();
        laravel::model::update!(row {
            required_steps: Json(vec![bad.clone(), json!({"step": "second_factor", "methods": ["totp"]})])
        })
        .await
        .unwrap();
        assert!(
            matches!(row.remaining(), Err(AuthenticationError::ChallengeInvalid)),
            "{bad}"
        );
    }
}
