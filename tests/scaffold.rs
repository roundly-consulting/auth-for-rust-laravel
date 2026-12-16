//! What `authentication:guard` writes compiles in a host app: the generated model and migration
//! for this build's key type are pinned in `tests/scaffold/<key type>/` and built into this test
//! binary as modules. Regenerate with `AUTH_WRITE_SCAFFOLD=1 cargo test --test scaffold` (once per
//! key-type build).

mod common;

use auth_for_rust_laravel::account_key_type;
use laravel::testing::prelude::*;

// The pinned output of this build, compiled as a host would compile it.
#[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
#[allow(dead_code, reason = "compiled, not called")]
#[rustfmt::skip] // kept byte for byte as the command writes it
#[path = "scaffold/bigint/admin.rs"]
mod admin;
#[cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]
#[allow(dead_code, reason = "compiled, not called")]
#[rustfmt::skip] // kept byte for byte as the command writes it
#[path = "scaffold/bigint/migration.rs"]
mod migration;
#[cfg(feature = "uuid-keys")]
#[allow(dead_code, reason = "compiled, not called")]
#[rustfmt::skip] // kept byte for byte as the command writes it
#[path = "scaffold/uuid/admin.rs"]
mod admin;
#[cfg(feature = "uuid-keys")]
#[allow(dead_code, reason = "compiled, not called")]
#[rustfmt::skip] // kept byte for byte as the command writes it
#[path = "scaffold/uuid/migration.rs"]
mod migration;
#[cfg(feature = "ulid-keys")]
#[allow(dead_code, reason = "compiled, not called")]
#[rustfmt::skip] // kept byte for byte as the command writes it
#[path = "scaffold/ulid/admin.rs"]
mod admin;
#[cfg(feature = "ulid-keys")]
#[allow(dead_code, reason = "compiled, not called")]
#[rustfmt::skip] // kept byte for byte as the command writes it
#[path = "scaffold/ulid/migration.rs"]
mod migration;

fn scaffold_app() -> Application {
    let dir = std::env::temp_dir().join(format!("auth-scaffold-compiles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("database/migrations")).unwrap();
    common::configure_with(&[("APP_BASE_PATH", dir.to_str().unwrap())]).create()
}

#[laravel::test(app = scaffold_app)]
async fn the_scaffold_writes_the_files_this_test_compiles(app: Application) {
    let base = laravel::config().app.base_path.clone();
    app.command("authentication:guard admins").await.assert_successful();
    let model = std::fs::read_to_string(base.join("src/models/admin.rs")).unwrap();
    let migration = std::fs::read_dir(base.join("database/migrations"))
        .unwrap()
        .flatten()
        .map(|entry| std::fs::read_to_string(entry.path()).unwrap())
        .next()
        .unwrap();
    let _ = std::fs::remove_dir_all(base);

    let pinned = format!("{}/tests/scaffold/{}", common::DIR, account_key_type());
    for (file, generated) in [("admin.rs", model), ("migration.rs", migration)] {
        let path = format!("{pinned}/{file}");
        if std::env::var_os("AUTH_WRITE_SCAFFOLD").is_some() {
            std::fs::create_dir_all(&pinned).unwrap();
            std::fs::write(&path, &generated).unwrap();
        }
        let expected = std::fs::read_to_string(&path).unwrap();
        assert_eq!(generated, expected, "{path} is stale: rerun with AUTH_WRITE_SCAFFOLD=1");
    }
}

#[test]
fn the_scaffolded_model_is_a_soft_deleting_account() {
    use auth_for_rust_laravel::SoftDeletable;

    fn account<A: auth_for_rust_laravel::Account>() {}
    account::<admin::Admin>();
    assert_eq!(<admin::Admin as SoftDeletable>::DELETED_AT, Some("deleted_at"));
    let _ = migration::migrate;
}
