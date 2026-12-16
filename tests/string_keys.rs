//! Accounts keyed by UUID or ULID (`AUTHENTICATION_KEY_TYPE`, the `uuid-keys` / `ulid-keys`
//! builds, which switch refresh-tokens and passkeys to the same owner type):
//! `cargo test --features sqlite,uuid-keys --test string_keys`.

#![cfg(any(feature = "uuid-keys", feature = "ulid-keys"))]

mod common;

use auth_for_rust_laravel::data::{AcceptInvitationData, InvitationData};
use auth_for_rust_laravel::models::{Invitation, LoginActivity, LoginChallenge};
use auth_for_rust_laravel::{AccountKey, AuthenticationError, ModelRef, account_key_type, authentication};
use common::User;
use laravel::model::create;
use laravel::testing::prelude::*;
use serde_json::{Map, json};

fn key() -> AccountKey {
    common::new_key()
}

/// A verified user with password `password`, keyed by this build's type.
async fn user(email: &str) -> User {
    create!(User {
        id: key(),
        email: email.to_owned(),
        name: Some("Ada".to_owned()),
        password: Some(laravel::hash::make("password").await.unwrap()),
        email_verified_at: Some(laravel::now().timestamp()),
    })
    .await
    .unwrap()
}

fn other_type() -> &'static str {
    if account_key_type() == "uuid" { "ulid" } else { "uuid" }
}

#[laravel::test(app = common::create)]
async fn a_string_keyed_account_signs_in_refreshes_and_signs_out(app: Application) {
    let ada = user("ada@example.com").await;
    let tokens = common::sign_in(&app, "ada@example.com").await;
    let token = common::bearer(&tokens);
    let me = app.get("/users/auth/me").token(&token).await;
    me.assert_status(200);
    assert_eq!(me.json()["data"]["id"], json!(ada.id.to_string()));

    let activity = LoginActivity::query()
        .filter(LoginActivity::account_id.eq(Some(ada.id)))
        .first()
        .await
        .unwrap();
    assert!(activity.is_some(), "the login is recorded against the string key");

    let refreshed = app
        .post("/users/auth/refresh")
        .json(json!({ "refresh_token": tokens["refresh_token"] }))
        .await;
    refreshed.assert_status(200);
    let next = refreshed.json()["access_token"].as_str().unwrap().to_owned();
    app.get("/users/auth/me").token(&next).await.assert_status(200);

    app.command(&format!("authentication:logout-everywhere users {}", ada.id))
        .await
        .assert_successful();
    app.get("/users/auth/me").token(&next).await.assert_status(401);
    app.command("authentication:logout-everywhere users 5")
        .await
        .assert_exit_code(1);
}

#[laravel::test(app = common::create)]
async fn registration_and_invitations_make_string_keys(app: Application) {
    let response = app
        .post("/users/auth/register")
        .json(json!({
            "email": "new@example.com",
            "password": "a-long-enough-passphrase",
            "password_confirmation": "a-long-enough-passphrase",
        }))
        .await;
    response.assert_status(200);
    let registered = User::query()
        .filter(User::email.eq("new@example.com"))
        .first()
        .await
        .unwrap()
        .unwrap();
    let me = app
        .get("/users/auth/me")
        .token(response.json()["access_token"].as_str().unwrap())
        .await;
    assert_eq!(me.json()["data"]["id"], json!(registered.id.to_string()));

    let inviter = user("inviter@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let link = guard
        .invitations()
        .create(
            &InvitationData::new("invitee@example.com")
                .invited_by(ModelRef::of(&inviter))
                .send(false),
        )
        .await
        .unwrap();
    let accepted = guard
        .invitations()
        .accept(&AcceptInvitationData {
            token: link.token,
            password: Some("a-long-enough-passphrase".to_owned()),
            context: common::context(),
            attributes: Map::new(),
            email: None,
        })
        .await;
    assert!(accepted.is_ok(), "{:?}", accepted.err());
    let invitation = Invitation::query().first().await.unwrap().unwrap();
    let joined = User::query()
        .filter(User::email.eq("invitee@example.com"))
        .first()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (invitation.inviter_id, invitation.account_id),
        (Some(inviter.id), Some(joined.id))
    );
}

#[laravel::test(app = common::create)]
async fn a_key_of_another_type_is_refused_not_a_panic(app: Application) {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let refused = guard
        .invitations()
        .create(&InvitationData::new("invitee@example.com").invited_by(ModelRef::new("user", 5)))
        .await;
    assert!(
        matches!(refused, Err(AuthenticationError::InvalidArgument(_))),
        "{refused:?}"
    );
    assert_eq!(Invitation::query().count().await.unwrap(), 0, "nothing was written");
    let foreign = app
        .command("authentication:logout-everywhere users 0193b6a2-6f1e-7C3A-9d2b-4c5e6f708192")
        .await;
    foreign.assert_exit_code(1);
}

#[laravel::test(app = common::create)]
async fn a_passkey_signs_a_string_keyed_account_in(app: Application) {
    let ada = user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let mut device = common::authenticator();
    common::register_passkey(&app, &token, &mut device).await;
    let options = app.post("/users/auth/login/passkey/options").await;
    options.assert_status(200);
    let assertion = device
        .assert(&common::request_options(&options.json()), true, None)
        .unwrap();
    let login = app
        .post("/users/auth/login/passkey")
        .json(json!({ "credential": assertion.to_value() }))
        .await;
    login.assert_status(200);
    let me = app
        .get("/users/auth/me")
        .token(login.json()["access_token"].as_str().unwrap())
        .await;
    assert_eq!(me.json()["data"]["id"], json!(ada.id.to_string()));
}

#[laravel::test(app = common::create)]
async fn a_two_factor_challenge_holds_the_string_key(app: Application) {
    let ada = user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    common::enable_two_factor(&app, &token).await;
    let login = app
        .post("/users/auth/login")
        .json(json!({ "identifier": "ada@example.com", "password": "password" }))
        .await;
    login.assert_status(200);
    assert_eq!(login.json()["status"], "challenge");
    let challenge = LoginChallenge::query().first().await.unwrap().unwrap();
    assert_eq!(challenge.account_id, ada.id);
}

#[cfg(feature = "ulid-keys")]
#[laravel::test(app = common::create)]
async fn ulid_keys_are_stored_lower_case_like_php(_app: Application) {
    let ada = user("ada@example.com").await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    guard
        .invitations()
        .create(&InvitationData::new("invitee@example.com").invited_by(ModelRef::new("user", ada.id.to_string())))
        .await
        .unwrap();
    // PHP's `HasUlids` stores `strtolower(Str::ulid())`: the key and every column naming it.
    let lower = ada.id.to_string().to_lowercase();
    let ids: Vec<String> = laravel::db::table("users").pluck("id").await.unwrap();
    let inviters: Vec<String> = laravel::db::table("auth_invitations")
        .pluck("inviter_id")
        .await
        .unwrap();
    assert_eq!((ids, inviters), (vec![lower.clone()], vec![lower]));
}

#[cfg(feature = "ulid-keys")]
#[laravel::test(app = common::create)]
async fn an_upper_case_ulid_names_the_same_account(app: Application) {
    let ada = user("ada@example.com").await;
    let upper = ada.id.to_string().to_uppercase();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let invitation = guard
        .invitations()
        .create(&InvitationData::new("invitee@example.com").invited_by(ModelRef::new("user", upper.as_str())))
        .await
        .unwrap();
    let _ = invitation;
    let stored = Invitation::query().first().await.unwrap().unwrap();
    assert_eq!(stored.inviter_id, Some(ada.id), "stored in the canonical spelling");
    app.command(&format!("authentication:logout-everywhere users {upper}"))
        .await
        .assert_successful();
}

#[laravel::test]
async fn a_key_type_other_than_the_build_stores_stops_the_boot() {
    for (key, value) in [
        ("AUTHENTICATION_KEY_TYPE", other_type()),
        ("AUTHENTICATION_KEY_TYPE", "foo"),
    ] {
        let error = common::configure_with(&[(key, value)])
            .create()
            .boot()
            .await
            .err()
            .map_or_default(|error| error.to_string());
        assert!(error.contains("AUTHENTICATION_KEY_TYPE"), "{value}: {error}");
    }
}

fn scaffold_app() -> Application {
    let dir = std::env::temp_dir().join(format!("auth-scaffold-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("database/migrations")).unwrap();
    common::configure_with(&[("APP_BASE_PATH", dir.to_str().unwrap())]).create()
}

#[laravel::test(app = scaffold_app)]
async fn the_guard_scaffold_keys_its_model_as_the_build_does(app: Application) {
    let base = laravel::config().app.base_path.clone();
    app.command("authentication:guard admins").await.assert_successful();
    let model = std::fs::read_to_string(base.join("src/models/admin.rs")).unwrap();
    let (key, make) = if account_key_type() == "uuid" {
        ("laravel::str::Uuid", "id: laravel::str::uuid7(),")
    } else {
        (
            "auth_for_rust_laravel::AccountKey",
            "id: auth_for_rust_laravel::AccountKey::generate(),",
        )
    };
    assert!(
        model.contains(&format!("pub id: {key},")) && model.contains(make),
        "{model}"
    );
    assert!(model.contains(&format!("type Id = {key};")), "{model}");
    let migration = std::fs::read_dir(base.join("database/migrations"))
        .unwrap()
        .flatten()
        .map(|entry| std::fs::read_to_string(entry.path()).unwrap())
        .next()
        .unwrap();
    assert!(
        migration.contains(&format!("table.{}(\"id\");", account_key_type()))
            && migration.contains("table.primary(\"id\");"),
        "{migration}"
    );
    let _ = std::fs::remove_dir_all(base);
}
