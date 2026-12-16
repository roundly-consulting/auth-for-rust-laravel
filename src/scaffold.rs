//! The files `authentication:guard` writes (PHP `MakeGuardCommand` with its stubs): the account
//! model with its factory, the migration and the provider line.

use std::fmt::Write as _;

/// What to scaffold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuardScaffold {
    pub name: String,
    pub class: String,
    pub table: String,
    pub two_factor: bool,
    pub passkeys: bool,
}

impl GuardScaffold {
    /// The model file name (`src/models/<snake>.rs`).
    pub(crate) fn model_path(&self) -> String {
        format!("src/models/{}.rs", laravel::str::Str::snake(self.class.as_str()))
    }

    /// The model, its traits and its factory.
    #[allow(clippy::too_many_lines, reason = "the model template")]
    pub(crate) fn model(&self) -> String {
        let mut imports = vec![
            "auth_for_rust_laravel::{Account, SoftDeletable, authentication_columns}",
            "laravel::auth::Authenticatable",
            "laravel::hash::PasswordHash",
            "laravel::model::{Faker, IntoCreate, create, factory, model}",
            "laravel::time::Timestamp",
            "refresh_tokens_for_rust_laravel::HasRefreshTokens",
        ];
        if self.two_factor {
            imports.push("laravel::crypt::Encrypted");
            imports.push(
                "two_factor_for_rust_laravel::{HasTwoFactorAuthentication, StoredRecoveryCodes, TwoFactorAccount, two_factor_columns}",
            );
        }
        if self.passkeys {
            imports.push("passkeys_for_rust_laravel::{HasPasskeys, PasskeyUser}");
        }
        imports.sort_unstable();
        let class = &self.class;
        let mut out = String::new();
        let _ = writeln!(out, "//! The `{}` guard's account model.\n", self.name);
        for import in &imports {
            let _ = writeln!(out, "use {import};");
        }
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "#[model(table = \"{}\", morph = \"{}\")]",
            self.table,
            laravel::str::Str::snake(class.as_str())
        );
        let _ = writeln!(out, "pub struct {class} {{");
        // The key follows the build (PHP's `make:guard` picks `HasUuids` / `HasUlids` from
        // `authentication.key_type`).
        let (key, new_key) = match crate::keys::account_key_type() {
            "uuid" => ("laravel::str::Uuid", "\n            id: laravel::str::uuid7(),"),
            // A lower-case ULID (the toolkit's `LowerUlid`), as `HasUlids` stores it.
            "ulid" => (
                "auth_for_rust_laravel::AccountKey",
                "\n            id: auth_for_rust_laravel::AccountKey::generate(),",
            ),
            _ => ("i64", ""),
        };
        let id_field = format!("    pub id: {key},");
        let mut fields = vec![
            id_field.as_str(),
            "    pub name: Option<String>,",
            "    #[default]\n    pub email: String,",
            "    pub email_verified_at: Option<Timestamp>,",
            "    #[serde(skip)]\n    pub password: Option<PasswordHash>,",
            "    #[default]\n    pub token_version: i64,",
            "    pub locale: Option<String>,",
            "    pub timezone: Option<String>,",
            "    pub password_changed_at: Option<Timestamp>,",
            "    pub last_login_at: Option<Timestamp>,",
            "    pub disabled_at: Option<Timestamp>,",
            "    pub disabled_reason: Option<String>,",
            "    pub locked_until: Option<Timestamp>,",
            "    #[default]\n    pub failed_login_count: i64,",
        ];
        if self.two_factor {
            fields.extend([
                "    #[serde(skip)]\n    pub two_factor_secret: Option<Encrypted<String>>,",
                "    #[serde(skip)]\n    pub two_factor_recovery_codes: Option<StoredRecoveryCodes>,",
                "    pub two_factor_confirmed_at: Option<Timestamp>,",
                "    #[serde(skip)]\n    pub two_factor_last_used_timestep: Option<i64>,",
            ]);
        }
        if self.passkeys {
            fields.push("    pub passkey_user_handle: Option<String>,");
        }
        fields.extend([
            "    pub created_at: Option<Timestamp>,",
            "    pub updated_at: Option<Timestamp>,",
            "    pub deleted_at: Option<Timestamp>,",
        ]);
        for field in fields {
            let _ = writeln!(out, "{field}");
        }
        let _ = writeln!(out, "}}\n");
        let _ = writeln!(
            out,
            "impl Authenticatable for {class} {{\n    type Id = {key};\n\n    fn auth_id(&self) -> {key} {{\n        self.id\n    }}\n\n    fn auth_password(&self) -> Option<&PasswordHash> {{\n        self.password.as_ref()\n    }}\n\n    fn remember_token(&self) -> Option<&str> {{\n        None\n    }}\n}}\n"
        );
        let _ = writeln!(
            out,
            "impl SoftDeletable for {class} {{\n    const DELETED_AT: Option<&'static str> = Some(\"deleted_at\");\n}}\n"
        );
        let _ = writeln!(out, "impl HasRefreshTokens for {class} {{}}\n");
        if self.two_factor {
            let _ = writeln!(
                out,
                "impl HasTwoFactorAuthentication for {class} {{\n    two_factor_columns!();\n}}\n"
            );
        }
        if self.passkeys {
            let _ = writeln!(out, "impl HasPasskeys for {class} {{}}\n");
        }
        let _ = writeln!(
            out,
            "impl Account for {class} {{\n    authentication_columns!();\n    const DELETED_AT: Option<&'static str> = Some(\"deleted_at\");"
        );
        if self.two_factor {
            let _ = writeln!(
                out,
                "\n    fn two_factor(&mut self) -> Option<&mut dyn TwoFactorAccount> {{\n        Some(self)\n    }}\n\n    fn two_factor_ref(&self) -> Option<&dyn TwoFactorAccount> {{\n        Some(self)\n    }}"
            );
        }
        if self.passkeys {
            let _ = writeln!(
                out,
                "\n    fn passkey_user(&self) -> Option<&dyn PasskeyUser> {{\n        Some(self)\n    }}"
            );
        }
        let _ = writeln!(out, "}}\n");
        let _ = writeln!(
            out,
            "#[factory({class})]\npub struct {class}Factory;\n\nimpl {class}Factory {{\n    fn definition(fake: &mut Faker) -> impl IntoCreate<{class}> {{\n        create!({class} {{{new_key}\n            name: Some(fake.name()),\n            email: fake.email().to_lowercase(),\n            email_verified_at: Some(laravel::now().timestamp()),\n            // bcrypt of \"password\", as Laravel's UserFactory hashes it once.
            password: Some(PasswordHash::from(\"$2y$12$cvo0O3UXW8DNo0k5rBrosOGGeALkeU3oYNd7bQIo2imVq9YDws3YK\")),\n        }})\n    }}\n}}"
        );
        out
    }

    /// The migration file name.
    pub(crate) fn migration_path(&self, timestamp: &str) -> String {
        format!("database/migrations/{timestamp}_create_{}_table.rs", self.table)
    }

    /// The migration.
    pub(crate) fn migration(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "//! The `{}` guard's accounts.\n", self.name);
        let _ = writeln!(
            out,
            "use auth_for_rust_laravel::schema::{{AuthenticationColumnNames, define_authentication_columns}};"
        );
        let _ = writeln!(out, "use laravel::db::Transaction;");
        if self.two_factor {
            let _ = writeln!(
                out,
                "use two_factor_for_rust_laravel::schema::{{TwoFactorColumnNames, define_two_factor_columns}};"
            );
        }
        let _ = writeln!(
            out,
            "\npub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {{"
        );
        let _ = writeln!(out, "    tx.schema()\n        .create(\"{}\", |table| {{", self.table);
        match crate::keys::account_key_type() {
            "uuid" => {
                let _ = writeln!(
                    out,
                    "            table.uuid(\"id\");\n            table.primary(\"id\");"
                );
            }
            "ulid" => {
                let _ = writeln!(
                    out,
                    "            table.ulid(\"id\");\n            table.primary(\"id\");"
                );
            }
            _ => {
                let _ = writeln!(out, "            table.id();");
            }
        }
        let _ = writeln!(out, "            table.string(\"name\").nullable();");
        let _ = writeln!(out, "            table.string(\"email\").unique();");
        let _ = writeln!(out, "            table.timestamp(\"email_verified_at\").nullable();");
        let _ = writeln!(out, "            table.string(\"password\").nullable();");
        let _ = writeln!(
            out,
            "            define_authentication_columns(table, &AuthenticationColumnNames::default());"
        );
        if self.two_factor {
            let _ = writeln!(
                out,
                "            define_two_factor_columns(table, &TwoFactorColumnNames::default());"
            );
        }
        if self.passkeys {
            let _ = writeln!(
                out,
                "            passkeys_for_rust_laravel::schema::passkey_user_handle(table);"
            );
        }
        let _ = writeln!(
            out,
            "            table.timestamps();\n            table.soft_deletes();\n        }})\n        .await\n}}"
        );
        out
    }

    /// The guard's provider line.
    pub(crate) fn guard_line(&self) -> String {
        let mut line = format!("AuthGuard::<{}>::new(\"{}\")", self.class, self.name);
        if !self.two_factor || !self.passkeys {
            line.push_str(".configure(|settings| {");
            if !self.two_factor {
                line.push_str(" settings.two_factor.mode = TwoFactorMode::Off;");
            }
            if !self.passkeys {
                line.push_str(" settings.passkeys.mode = PasskeyMode::Off; settings.passkeys.second_factor = PasskeySecondFactor::Off;");
            }
            line.push_str(" })");
        }
        line
    }
}
