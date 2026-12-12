//! The `authentication:*` commands.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use laravel::testing::prelude::*;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn check_passes_on_a_wired_app(app: Application) {
    app.command("authentication:check")
        .await
        .assert_successful()
        .assert_error_output_contains("Guard [users]")
        .assert_error_output_contains("Guard [clients]")
        .assert_output_contains("Configuration and wiring ........ OK")
        .assert_output_contains("Keys, revoker, mail ........ OK");
    app.command("authentication:check users").await.assert_successful();
    app.command("authentication:check nobody")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("The authentication guard [nobody] is not configured.");
}

fn broken_app() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(|settings| {
                settings.notifications.urls.magic_link = "https://app.test/login".to_owned();
                settings.notifications.delivery = auth_for_rust_laravel::enums::NotificationDelivery::Queue;
            }))
            .guard(common::clients_guard()),
        &[("MAIL_MAILER", "")],
    )
    .create()
}

#[laravel::test(app = broken_app)]
async fn check_reports_what_is_wrong(app: Application) {
    let result = app.command("authentication:check users").await;
    result
        .assert_exit_code(1)
        .assert_output_contains("notifications.urls.magic_link must contain {token}.")
        .assert_output_contains("notifications.delivery is queue but queue.default is sync.");
}

#[laravel::test(app = common::create)]
async fn install_prints_the_wiring(app: Application) {
    app.command("authentication:install --guard=users")
        .await
        .assert_successful()
        .assert_output_contains(
            "AuthenticationServiceProvider::new().guard(auth_for_rust_laravel::AuthGuard::<User>::new(\"users\")",
        )
        .assert_output_contains(".jwt_audience(\"users\")");
}

#[laravel::test(app = common::create)]
async fn prune_reports_the_counts(app: Application) {
    app.command("authentication:prune --days=30")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 0 rows.");
    app.command("authentication:prune --days=soon")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("--days must be a whole number.");
}

#[laravel::test(app = common::create)]
async fn logout_everywhere_revokes_an_accounts_sessions(app: Application) {
    let user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.command(&format!("authentication:logout-everywhere users {}", user.id))
        .await
        .assert_successful()
        .assert_error_output_contains("1 session(s) revoked");
    app.get("/users/auth/me").token(&token).await.assert_status(401);
    // PHP's canonical-digits rule: "05" names no account, even though 5 exists.
    app.command(&format!("authentication:logout-everywhere users 0{}", user.id))
        .await
        .assert_exit_code(1);
    app.command("authentication:logout-everywhere users 999")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("No [users] account with key [999].");
}

fn scaffold_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("auth-scaffold-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("database/migrations")).unwrap();
    dir
}

fn scaffold_app() -> Application {
    let dir = scaffold_dir();
    common::configure_with(&[("APP_BASE_PATH", dir.to_str().unwrap())]).create()
}

#[laravel::test(app = scaffold_app)]
async fn guard_scaffolds_a_model_and_migration(app: Application) {
    let base = laravel::config().app.base_path.clone();
    app.command("authentication:guard admins --no-passkeys")
        .await
        .assert_successful()
        .assert_output_contains("Created src/models/admin.rs")
        .assert_output_contains(".guard(AuthGuard::<Admin>::new(\"admins\")")
        .assert_output_contains(".jwt_audience(\"admins\"))")
        .assert_output_contains("RefreshTokensServiceProvider::new() /* … */ .owner::<Admin>()");
    let model = std::fs::read_to_string(base.join("src/models/admin.rs")).unwrap();
    assert!(model.contains("#[model(table = \"admins\""), "{model}");
    assert!(model.contains("two_factor_columns!()"));
    assert!(!model.contains("HasPasskeys"));
    let migrations: Vec<_> = std::fs::read_dir(base.join("database/migrations"))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(migrations.len(), 1);
    let migration = std::fs::read_to_string(migrations[0].path()).unwrap();
    assert!(migration.contains("\"admins\""));
    assert!(!migration.contains("passkey_user_handle"));

    app.command("authentication:guard admins")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("already exists");
    app.command("authentication:guard admins --force")
        .await
        .assert_successful();
    assert_eq!(std::fs::read_dir(base.join("database/migrations")).unwrap().count(), 1);
    app.command("authentication:guard Bad-Name").await.assert_exit_code(1);
    app.command("authentication:guard ok --table=Bad-Table")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("The table name must be a plain identifier");
    let _ = std::fs::remove_dir_all(base);
    let _ = json!(null);
}
