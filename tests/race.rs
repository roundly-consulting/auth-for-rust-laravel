//! True concurrency on a database of its own (a file on SQLite, its own database on
//! PostgreSQL), with no test transaction: a single-use token is consumed exactly once (the PHP
//! `lets two concurrent accepts create exactly one account`).

mod common;

use auth_for_rust_laravel::authentication;
use auth_for_rust_laravel::data::{AcceptInvitationData, SessionContext};
use auth_for_rust_laravel::enums::NotificationType;
use laravel::testing::prelude::*;
use serde_json::json;

const RACERS: usize = 8;

/// A database of its own for `name`, so no other test sees the racing rows.
fn database(name: &str) -> String {
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    if url.starts_with("postgres") {
        let (base, database) = url.rsplit_once('/').unwrap_or((url.as_str(), "testing"));
        return format!("{base}/{database}_auth_race_{name}");
    }
    let path = std::env::temp_dir().join(format!("auth-race-{name}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    format!("sqlite://{}?mode=rwc", path.display())
}

fn racing(name: &str) -> Application {
    let url = database(name);
    common::configure_without_refresh(common::provider(), &[("DATABASE_URL", url.as_str())]).create()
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
