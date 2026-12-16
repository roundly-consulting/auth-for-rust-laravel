//! The `admins` guard's account model.

use auth_for_rust_laravel::{Account, SoftDeletable, authentication_columns};
use laravel::auth::Authenticatable;
use laravel::crypt::Encrypted;
use laravel::hash::PasswordHash;
use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;
use passkeys_for_rust_laravel::{HasPasskeys, PasskeyUser};
use refresh_tokens_for_rust_laravel::HasRefreshTokens;
use two_factor_for_rust_laravel::{HasTwoFactorAuthentication, StoredRecoveryCodes, TwoFactorAccount, two_factor_columns};

#[model(table = "admins", morph = "admin")]
pub struct Admin {
    pub id: auth_for_rust_laravel::AccountKey,
    pub name: Option<String>,
    #[default]
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[default]
    pub token_version: i64,
    pub locale: Option<String>,
    pub timezone: Option<String>,
    pub password_changed_at: Option<Timestamp>,
    pub last_login_at: Option<Timestamp>,
    pub disabled_at: Option<Timestamp>,
    pub disabled_reason: Option<String>,
    pub locked_until: Option<Timestamp>,
    #[default]
    pub failed_login_count: i64,
    #[serde(skip)]
    pub two_factor_secret: Option<Encrypted<String>>,
    #[serde(skip)]
    pub two_factor_recovery_codes: Option<StoredRecoveryCodes>,
    pub two_factor_confirmed_at: Option<Timestamp>,
    #[serde(skip)]
    pub two_factor_last_used_timestep: Option<i64>,
    pub passkey_user_handle: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
    pub deleted_at: Option<Timestamp>,
}

impl Authenticatable for Admin {
    type Id = auth_for_rust_laravel::AccountKey;

    fn auth_id(&self) -> auth_for_rust_laravel::AccountKey {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        self.password.as_ref()
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl SoftDeletable for Admin {
    const DELETED_AT: Option<&'static str> = Some("deleted_at");
}

impl HasRefreshTokens for Admin {}

impl HasTwoFactorAuthentication for Admin {
    two_factor_columns!();
}

impl HasPasskeys for Admin {}

impl Account for Admin {
    authentication_columns!();
    const DELETED_AT: Option<&'static str> = Some("deleted_at");

    fn two_factor(&mut self) -> Option<&mut dyn TwoFactorAccount> {
        Some(self)
    }

    fn two_factor_ref(&self) -> Option<&dyn TwoFactorAccount> {
        Some(self)
    }

    fn passkey_user(&self) -> Option<&dyn PasskeyUser> {
        Some(self)
    }
}

#[factory(Admin)]
pub struct AdminFactory;

impl AdminFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Admin> {
        create!(Admin {
            id: auth_for_rust_laravel::AccountKey::generate(),
            name: Some(fake.name()),
            email: fake.email().to_lowercase(),
            email_verified_at: Some(laravel::now().timestamp()),
            // bcrypt of "password", as Laravel's UserFactory hashes it once.
            password: Some(PasswordHash::from("$2y$12$cvo0O3UXW8DNo0k5rBrosOGGeALkeU3oYNd7bQIo2imVq9YDws3YK")),
        })
    }
}
