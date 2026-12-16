//! The `admins` guard's accounts.

use auth_for_rust_laravel::schema::{AuthenticationColumnNames, define_authentication_columns};
use laravel::db::Transaction;
use two_factor_for_rust_laravel::schema::{TwoFactorColumnNames, define_two_factor_columns};

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("admins", |table| {
            table.uuid("id");
            table.primary("id");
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
        .await
}
