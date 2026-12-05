//! The account columns for your own migrations (PHP `AuthenticationColumns` and the
//! `authenticationColumns()` blueprint macro): `token_version`, `locale`, `timezone`,
//! `password_changed_at`, `last_login_at`, `disabled_at`, `disabled_reason`, `locked_until` and
//! `failed_login_count`.
//!
//! ```ignore
//! pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
//!     auth_for_rust_laravel::schema::add_missing_authentication_columns(tx, "users", &AuthenticationColumnNames::default()).await
//! }
//! ```

use laravel::db::AnyTransaction;
use laravel::db::schema::Blueprint;

/// The names of the account columns (the PHP `authentication.columns.*` keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationColumnNames {
    /// `token_version`.
    pub token_version: String,
    /// `locale`.
    pub locale: String,
    /// `timezone`.
    pub timezone: String,
    /// `password_changed_at`.
    pub password_changed_at: String,
    /// `last_login_at`.
    pub last_login_at: String,
    /// `disabled_at`.
    pub disabled_at: String,
    /// `disabled_reason`.
    pub disabled_reason: String,
    /// `locked_until`.
    pub locked_until: String,
    /// `failed_login_count`.
    pub failed_login_count: String,
}

impl Default for AuthenticationColumnNames {
    fn default() -> Self {
        Self {
            token_version: "token_version".to_owned(),
            locale: "locale".to_owned(),
            timezone: "timezone".to_owned(),
            password_changed_at: "password_changed_at".to_owned(),
            last_login_at: "last_login_at".to_owned(),
            disabled_at: "disabled_at".to_owned(),
            disabled_reason: "disabled_reason".to_owned(),
            locked_until: "locked_until".to_owned(),
            failed_login_count: "failed_login_count".to_owned(),
        }
    }
}

impl AuthenticationColumnNames {
    /// Every name, in the PHP stub's order.
    pub fn all(&self) -> [&str; 9] {
        [
            &self.token_version,
            &self.locale,
            &self.timezone,
            &self.password_changed_at,
            &self.last_login_at,
            &self.disabled_at,
            &self.disabled_reason,
            &self.locked_until,
            &self.failed_login_count,
        ]
    }
}

/// Defines every account column on `table` (inside `create` or `alter`).
pub fn define_authentication_columns(table: &mut Blueprint, names: &AuthenticationColumnNames) {
    define(table, names, [true; 9]);
}

/// Adds the account columns `table` doesn't have yet.
pub async fn add_missing_authentication_columns(
    tx: &mut AnyTransaction<'_>,
    table: &str,
    names: &AuthenticationColumnNames,
) -> laravel::Result<()> {
    let mut wanted = [false; 9];
    for (wanted, column) in wanted.iter_mut().zip(names.all()) {
        *wanted = !tx.schema().has_column(table, column).await?;
    }
    if !wanted.contains(&true) {
        return Ok(());
    }
    tx.schema()
        .alter(table, |blueprint| define(blueprint, names, wanted))
        .await
}

/// Drops every account column from `table`.
pub async fn drop_authentication_columns(
    tx: &mut AnyTransaction<'_>,
    table: &str,
    names: &AuthenticationColumnNames,
) -> laravel::Result<()> {
    let columns: Vec<String> = names.all().into_iter().map(str::to_owned).collect();
    tx.schema()
        .alter(table, |blueprint| {
            blueprint.drop_column(columns);
        })
        .await
}

fn define(table: &mut Blueprint, names: &AuthenticationColumnNames, wanted: [bool; 9]) {
    if wanted[0] {
        table.integer(&names.token_version).unsigned().default("0");
    }
    if wanted[1] {
        table.string(&names.locale).length(12).nullable();
    }
    if wanted[2] {
        table.string(&names.timezone).length(64).nullable();
    }
    if wanted[3] {
        table.timestamp(&names.password_changed_at).nullable();
    }
    if wanted[4] {
        table.timestamp(&names.last_login_at).nullable();
    }
    if wanted[5] {
        table.timestamp(&names.disabled_at).nullable();
    }
    if wanted[6] {
        table.string(&names.disabled_reason).length(255).nullable();
    }
    if wanted[7] {
        table.timestamp(&names.locked_until).nullable();
    }
    if wanted[8] {
        table.integer(&names.failed_login_count).unsigned().default("0");
    }
}
