//! True concurrency on a database of its own (a file on SQLite, its own database on
//! PostgreSQL and MySQL), with no test transaction: a single-use token is consumed exactly once (the PHP
//! `lets two concurrent accepts create exactly one account`), and no session outlives a password
//! reset that raced its login (the PHP `lets no session outlive an invalidation that raced its login`).

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use auth_for_rust_laravel::authentication;
use auth_for_rust_laravel::data::{AcceptInvitationData, LoginResult, PasswordCredentials, SessionContext};
use auth_for_rust_laravel::enums::NotificationType;
use laravel::event::Event;
use laravel::testing::prelude::*;
use serde_json::json;

const RACERS: usize = 8;

/// A database of its own for `name`, so no other test sees the racing rows.
fn database(name: &str) -> String {
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    if url.starts_with("postgres") || url.starts_with("mysql") {
        let (base, database) = url.rsplit_once('/').unwrap_or((url.as_str(), "testing"));
        return format!("{base}/{database}_auth_race_{name}");
    }
    let path = std::env::temp_dir().join(format!("auth-race-{name}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    format!("sqlite://{}?mode=rwc", path.display())
}

fn racing(name: &str) -> Application {
    racing_with(name, &[])
}

fn racing_with(name: &str, extra: &[(&str, &str)]) -> Application {
    let url = database(name);
    let mut envs = vec![("DATABASE_URL", url.as_str())];
    envs.extend_from_slice(extra);
    common::configure_without_refresh(common::provider(), &envs).create()
}

fn magic_app() -> Application {
    racing("magic")
}

fn invitation_app() -> Application {
    racing("invitation")
}

async fn outcomes<F, Fut>(run: F) -> Vec<bool>
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool> + Send + 'static,
{
    let handles: Vec<_> = (0..RACERS).map(|_| laravel::task::spawn(run())).collect();
    let mut won = Vec::new();
    for handle in handles {
        won.push(handle.await.unwrap());
    }
    won
}

#[laravel::test(app = magic_app)]
async fn a_magic_link_signs_in_exactly_once(app: Application) {
    app.command("migrate:fresh --force").await.assert_successful();
    let mails = laravel::mail::fake();
    common::user("ada@example.com").await;
    app.post("/users/auth/login/magic-link")
        .json(json!({ "email": "ada@example.com" }))
        .await
        .assert_status(202);
    let mail = common::last_mail(&mails, NotificationType::MagicLink, "ada@example.com");
    let token = common::token_in(&mail.action.unwrap().url);
    let won = outcomes(|| {
        let token = token.clone();
        async move {
            let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
            guard
                .consume_magic_link(&token, &SessionContext::new(None, None))
                .await
                .is_ok()
        }
    })
    .await;
    assert_eq!(won.iter().filter(|won| **won).count(), 1, "{won:?}");
}

#[laravel::test(app = invitation_app)]
async fn two_concurrent_accepts_create_one_account(app: Application) {
    app.command("migrate:fresh --force").await.assert_successful();
    let _mails = laravel::mail::fake();
    common::user("admin@example.com").await;
    let bearer = common::bearer(&common::sign_in(&app, "admin@example.com").await);
    let created = app
        .post("/users/auth/invitations")
        .token(&bearer)
        .json(json!({ "email": "new@example.com", "send": false }))
        .await;
    created.assert_status(201);
    let token = common::token_in(created.json()["url"].as_str().unwrap());
    let won = outcomes(|| {
        let token = token.clone();
        async move {
            let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
            let data = AcceptInvitationData {
                token,
                password: Some("a-strong-password-1".to_owned()),
                context: SessionContext::new(None, None),
                attributes: serde_json::Map::new(),
                email: None,
            };
            guard.invitations().accept(&data).await.is_ok()
        }
    })
    .await;
    assert_eq!(won.iter().filter(|won| **won).count(), 1, "{won:?}");
    let accounts = common::User::query()
        .filter(common::User::email.eq("new@example.com"))
        .get()
        .await
        .unwrap();
    assert_eq!(accounts.len(), 1);
}

/// Slow hashing, so a reset lands while the login checks the old password.
fn reset_app() -> Application {
    racing_with("reset", &[("BCRYPT_ROUNDS", "11")])
}

/// The new password's hash and the token-version bump of a reset, written as fast as possible.
async fn reset(user: &common::User, hash: laravel::hash::PasswordHash) {
    let mut fresh = common::fresh(user).await;
    laravel::model::update!(fresh { password: Some(hash) }).await.unwrap();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    guard.logout_everywhere(&mut fresh).await.unwrap();
}

async fn assert_no_live_session(app: &Application, user: &common::User, result: LoginResult) {
    let LoginResult::Authenticated(tokens) = result else {
        panic!("expected tokens");
    };
    app.get("/users/auth/me")
        .token(&tokens.access_token)
        .await
        .assert_status(401);
    let refreshed = app
        .post("/users/auth/refresh")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "refresh_token": tokens.refresh_token }))
        .await;
    refreshed.assert_status(401);
    assert_eq!(refreshed.json()["code"], "refresh_invalid");
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let account = common::fresh(user).await;
    assert_eq!(guard.sessions(&account, None).await.unwrap().len(), 0);
}

#[laravel::test(app = reset_app)]
async fn no_session_outlives_a_reset_that_raced_its_login(app: Application) {
    app.command("migrate:fresh --force").await.assert_successful();
    let _mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let hash = laravel::hash::make("a-brand-new-passphrase").await.unwrap();
    // The login's account lookup done, it hashes for a while: the reset lands meanwhile.
    let loaded = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&loaded);
    let seen = AtomicBool::new(false);
    laravel::db::listen(move |query| {
        let sql = query.sql.replace(['`', '"'], "");
        if query.read && sql.contains("from users") && !seen.swap(true, Ordering::SeqCst) {
            signal.notify_one();
        }
    });
    let login = laravel::task::spawn(async {
        let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
        guard
            .attempt(
                &PasswordCredentials::new("ada@example.com", "password"),
                &SessionContext::new(Some("10.0.0.1"), Some("PestBrowser/1.0")),
            )
            .await
    });
    loaded.notified().await;
    reset(&user, hash).await;
    let result = login.await.unwrap().unwrap();
    assert_no_live_session(&app, &user, result).await;
}

fn finalize_app() -> Application {
    common::configure_without_refresh(common::provider(), &[("DATABASE_URL", database("finalize").as_str())])
        .with_services(|app| {
            app.events().listen(
                async |_: laravel::event::Event<jwt_for_rust_laravel::events::UserTokenIssued>| -> laravel::Result<()> {
                    let user = FINALIZING.lock().unwrap().take();
                    if let Some(user) = user {
                        let hash = laravel::hash::make("a-brand-new-passphrase").await?;
                        reset(&user, hash).await;
                    }
                    Ok(())
                },
            );
        })
        .create()
}

static FINALIZING: std::sync::Mutex<Option<common::User>> = std::sync::Mutex::new(None);

#[laravel::test(app = finalize_app)]
async fn no_session_outlives_a_reset_that_raced_its_challenge(app: Application) {
    app.command("migrate:fresh --force").await.assert_successful();
    let _mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let (setup, _) = common::enable_two_factor(&app, &token).await;
    let challenge = app
        .post("/users/auth/login")
        .header("user-agent", "PestBrowser/1.0")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    challenge.assert_status(200);
    let body = challenge.json();
    assert_eq!(body["status"], "challenge", "{body}");
    // The next time step: the enrolment spent this one's code.
    app.travel(laravel::time::ToSpan::seconds(30));
    let code = common::totp(setup["secret"].as_str().unwrap()).await;
    // The reset lands right after the finalize claimed the challenge, before the pair is issued.
    *FINALIZING.lock().unwrap() = Some(common::fresh(&user).await);
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let result = guard
        .challenges()
        .complete(&auth_for_rust_laravel::data::ChallengeFactorData {
            challenge_token: body["challenge_token"].as_str().unwrap().to_owned(),
            method: auth_for_rust_laravel::enums::FactorMethod::Totp,
            context: SessionContext::new(Some("10.0.0.1"), Some("PestBrowser/1.0")),
            code: Some(code),
            assertion: None,
            attestation: None,
            passkey_name: None,
        })
        .await
        .unwrap();
    assert!(FINALIZING.lock().unwrap().is_none(), "the reset never ran");
    assert_no_live_session(&app, &user, result).await;
}

// B9: a failing passkeys listener at commit still finishes the removal.

fn failing_passkey_listener() -> Application {
    let url = database("passkey");
    common::configure_without_refresh(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(|settings| {
                settings.invalidation.passkey_changed = auth_for_rust_laravel::enums::InvalidationScope::All;
            }))
            .guard(common::clients_guard())
            .guard(common::members_guard()),
        &[("DATABASE_URL", url.as_str())],
    )
    .with_services(|app| {
        app.events().listen(
            async |_: Event<passkeys_for_rust_laravel::PasskeyRevoked>| -> laravel::Result<()> {
                Err(laravel::Error::msg("listener failed"))
            },
        );
    })
    .create()
}

#[laravel::test(app = failing_passkey_listener)]
async fn a_failing_revoke_listener_still_revokes_the_sessions(app: Application) {
    // No test transaction: `PasskeyRevoked` listeners run at the real commit.
    app.command("migrate:fresh --force").await.assert_successful();
    let _mails = laravel::mail::fake();
    let user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let mut device = common::authenticator();
    let stored = common::register_passkey(&app, &token, &mut device).await;
    let id = stored["passkey"]["id"].as_i64().unwrap();
    // Signed in after the registration, which revoked every earlier session.
    let other = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.get("/users/auth/me").token(&other).await.assert_status(200);
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let mut account = common::fresh(&user).await;
    guard
        .passkeys()
        .remove(&mut account, id, None, None, None)
        .await
        .unwrap();
    app.get("/users/auth/me").token(&other).await.assert_status(401);
}
