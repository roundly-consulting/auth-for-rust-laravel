//! Host fixture tables (the PHP twin's `create_fixture_accounts_tables`): two account tables with
//! the authentication, two-factor and passkey columns, `members` (remapped columns, no timestamps)
//! and `operators`, a model that is no account.

use auth_for_rust_laravel::schema::{AuthenticationColumnNames, define_authentication_columns};
use laravel::db::AnyTransaction;
use two_factor_for_rust_laravel::schema::{TwoFactorColumnNames, define_two_factor_columns};

/// The account key column, typed as the build keys accounts.
fn account_key(table: &mut laravel::db::schema::Blueprint) {
    match auth_for_rust_laravel::account_key_type() {
        "uuid" => {
            table.uuid("id");
            table.primary("id");
        }
        "ulid" => {
            table.ulid("id");
            table.primary("id");
        }
        _ => {
            table.id();
        }
    }
}

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    for name in ["users", "clients"] {
        tx.schema()
            .create(name, |table| {
                account_key(table);
                table.string("name").nullable();
                table.string("email").unique();
                table.timestamp("email_verified_at").nullable();
                table.string("password").nullable();
                define_authentication_columns(table, &AuthenticationColumnNames::default());
                define_two_factor_columns(table, &TwoFactorColumnNames::default());
                passkeys_for_rust_laravel::schema::passkey_user_handle(table);
                table.timestamps();
                table.soft_deletes();
            })
            .await?;
    }
    // An account with remapped columns, no timestamps, typed host columns and a `user` identifier.
    tx.schema()
        .create("members", |table| {
            account_key(table);
            table.string("user").unique();
            table.string("email").unique();
            table.timestamp("verified_at").nullable();
            table.string("password_digest").nullable();
            table.integer("age").nullable();
            table.boolean("newsletter").default("0");
            define_authentication_columns(table, &AuthenticationColumnNames::default());
        })
        .await?;
    tx.schema()
        .create("operators", |table| {
            table.id();
            table.string("name").nullable();
            table.string("email").unique();
            table.string("password").nullable();
            table.timestamps();
            table.soft_deletes();
        })
        .await
}
