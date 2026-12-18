//! The package models and their factories.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::enums::{InvitationStatus, OneTimeTokenPurpose};
use auth_for_rust_laravel::models::{Invitation, LoginActivity, LoginChallenge, OneTimeToken};
use laravel::testing::prelude::*;

#[laravel::test(app = common::create)]
async fn every_model_has_a_factory(app: Application) {
    let invitation = Invitation::factory().create().await.unwrap();
    assert!(invitation.is_pending());
    assert_eq!(invitation.status(), InvitationStatus::Pending);
    assert!(invitation.payload_value("team").is_none());
    for status in [
        InvitationStatus::Pending,
        InvitationStatus::Accepted,
        InvitationStatus::Revoked,
        InvitationStatus::Expired,
    ] {
        let found = Invitation::query()
            .filter(Invitation::with_status(status))
            .get()
            .await
            .unwrap();
        assert_eq!(
            found.len(),
            usize::from(status == InvitationStatus::Pending),
            "{status:?}"
        );
    }
    app.travel(laravel::time::ToSpan::days(8));
    assert_eq!(
        Invitation::find(invitation.id).await.unwrap().unwrap().status(),
        InvitationStatus::Expired
    );
    app.travel_back();

    let token = OneTimeToken::factory().create().await.unwrap();
    assert!(token.payload_value("x").is_none());
    let usable = OneTimeToken::query()
        .filter(
            OneTimeToken::live()
                & OneTimeToken::usable()
                & OneTimeToken::for_purpose("users", OneTimeTokenPurpose::MagicLink),
        )
        .get()
        .await
        .unwrap();
    assert_eq!(usable.len(), 1);

    let challenge = LoginChallenge::factory().create().await.unwrap();
    assert!(challenge.attempts_left() > 0);
    assert_eq!(
        challenge.completed(),
        [] as [auth_for_rust_laravel::enums::ChallengeStep; 0]
    );
    assert!(challenge.context_value("amr").is_none() || !challenge.auth_methods().is_empty());
    assert_eq!(challenge.remaining().unwrap().len(), 0);
    assert_eq!(
        LoginChallenge::query()
            .filter(LoginChallenge::live() & LoginChallenge::active())
            .get()
            .await
            .unwrap()
            .len(),
        1
    );

    let mut activity = LoginActivity::factory().create().await.unwrap();
    activity.enrich(Some("ske"), Some("Bratislava")).await.unwrap();
    let activity = LoginActivity::find(activity.id).await.unwrap().unwrap();
    assert_eq!(activity.country_code.as_deref(), Some("SK"));
    assert_eq!(
        LoginActivity::query()
            .filter(LoginActivity::live())
            .get()
            .await
            .unwrap()
            .len(),
        1
    );
}

/// MySQL commits the test's transaction (and drops its savepoints) at the first DDL statement, so
/// there the schema helpers run on a database of their own, without one.
fn schema_app() -> Application {
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    if !url.starts_with("mysql") {
        return common::create();
    }
    let (base, database) = url.rsplit_once('/').unwrap_or((url.as_str(), "testing"));
    let url = format!("{base}/{database}_auth_schema_helpers");
    common::configure_without_refresh(common::provider(), &[("DATABASE_URL", url.as_str())]).create()
}

#[laravel::test(app = schema_app)]
async fn the_schema_helpers_add_and_drop_the_account_columns(app: Application) {
    use auth_for_rust_laravel::schema::{
        AuthenticationColumnNames, add_missing_authentication_columns, drop_authentication_columns,
    };

    if std::env::var("DATABASE_URL").is_ok_and(|url| url.starts_with("mysql")) {
        app.command("migrate:fresh --force").await.assert_successful();
    }
    let names = AuthenticationColumnNames::default();
    let connection = laravel::db::default_connection().unwrap();
    let mut tx = connection.begin().await.unwrap();
    add_missing_authentication_columns(&mut tx, "operators", &names)
        .await
        .unwrap();
    for column in names.all() {
        assert!(tx.schema().has_column("operators", column).await.unwrap(), "{column}");
    }
    // A second run adds nothing.
    add_missing_authentication_columns(&mut tx, "operators", &names)
        .await
        .unwrap();
    drop_authentication_columns(&mut tx, "operators", &names).await.unwrap();
    assert!(!tx.schema().has_column("operators", "token_version").await.unwrap());
    tx.rollback().await.unwrap();
}
