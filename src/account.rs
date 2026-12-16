//! The host account model: the [`Account`] trait a host implements (the PHP `Account` contract and
//! `HasAuthentication` trait in one), and the object-safe [`AuthAccount`] view every action works
//! through.

use std::any::Any;

use laravel::auth::Authenticatable;
use laravel::db::{Values, col};
use laravel::hash::PasswordHash;
use laravel::model::{Column, Model};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::database::SoftDeletable;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use passkeys_for_rust_laravel::PasskeyUser;
use two_factor_for_rust_laravel::TwoFactorAccount;

use crate::error::Result;

/// An account model a guard signs in: a model keyed by [`AccountKey`](crate::AccountKey) (an integer
/// unless the `uuid-keys` / `ulid-keys` feature is on) with the account columns
/// ([`schema::define_authentication_columns`](crate::schema::define_authentication_columns)).
///
/// The column constants name the model's fields, so a host with other column names maps them here
/// (the PHP `authentication.columns.*` keys); [`authentication_columns!`](crate::authentication_columns)
/// fills in the defaults. Two-factor authentication and passkeys are opt-in: override
/// [`two_factor`](Account::two_factor) / [`passkey_user`](Account::passkey_user) to return `self`
/// when the model implements those crates' traits.
///
/// The model's soft-delete column comes from its [`SoftDeletable`] impl (the toolkit's hook, shared
/// with refresh-tokens, two-factor and passkeys): a trashed account never signs in and its tokens
/// stop working, as PHP's `SoftDeletes` scope hides it.
///
/// ```ignore
/// impl SoftDeletable for User {
///     const DELETED_AT: Option<&'static str> = Some("deleted_at"); // or `{}` without soft deletes
/// }
///
/// impl Account for User {
///     authentication_columns!();
/// }
/// ```
pub trait Account:
    Model<Key = crate::keys::AccountKey> + SoftDeletable + Authenticatable + Clone + Send + Sync + 'static
{
    /// The email address (the guard's `identifier.email_column`).
    const EMAIL: Column<Self, String>;
    /// The password hash (`password`); `None` for a passwordless account.
    const PASSWORD: Column<Self, Option<PasswordHash>>;
    /// When the email was verified (`email_verified_at`).
    const EMAIL_VERIFIED_AT: Column<Self, Option<Timestamp>>;
    /// The token version every access token carries (`token_version`).
    const TOKEN_VERSION: Column<Self, i64>;
    /// The preferred locale (`locale`).
    const LOCALE: Column<Self, Option<String>>;
    /// The timezone (`timezone`).
    const TIMEZONE: Column<Self, Option<String>>;
    /// When the password last changed (`password_changed_at`).
    const PASSWORD_CHANGED_AT: Column<Self, Option<Timestamp>>;
    /// When the account last signed in (`last_login_at`).
    const LAST_LOGIN_AT: Column<Self, Option<Timestamp>>;
    /// When the account was disabled (`disabled_at`).
    const DISABLED_AT: Column<Self, Option<Timestamp>>;
    /// Why the account was disabled (`disabled_reason`).
    const DISABLED_REASON: Column<Self, Option<String>>;
    /// Until when the account is locked (`locked_until`).
    const LOCKED_UNTIL: Column<Self, Option<Timestamp>>;
    /// Failed password logins since the last success (`failed_login_count`).
    const FAILED_LOGIN_COUNT: Column<Self, i64>;
    /// The model's two-factor view, when it implements
    /// `two_factor_for_rust_laravel::HasTwoFactorAuthentication` (return `Some(self)`).
    fn two_factor(&mut self) -> Option<&mut dyn TwoFactorAccount> {
        None
    }

    /// The model's two-factor view, read-only.
    fn two_factor_ref(&self) -> Option<&dyn TwoFactorAccount> {
        None
    }

    /// The model's passkey view, when it implements `passkeys_for_rust_laravel::HasPasskeys`
    /// (return `Some(self)`).
    fn passkey_user(&self) -> Option<&dyn PasskeyUser> {
        None
    }
}

/// Fills in [`Account`]'s column constants with the default field names: `email`, `password`,
/// `email_verified_at`, `token_version`, `locale`, `timezone`, `password_changed_at`,
/// `last_login_at`, `disabled_at`, `disabled_reason`, `locked_until` and `failed_login_count`.
#[macro_export]
macro_rules! authentication_columns {
    () => {
        const EMAIL: $crate::__private::Column<Self, ::std::string::String> = Self::email;
        const PASSWORD: $crate::__private::Column<Self, ::core::option::Option<$crate::__private::PasswordHash>> =
            Self::password;
        const EMAIL_VERIFIED_AT: $crate::__private::Column<Self, ::core::option::Option<$crate::__private::Timestamp>> =
            Self::email_verified_at;
        const TOKEN_VERSION: $crate::__private::Column<Self, i64> = Self::token_version;
        const LOCALE: $crate::__private::Column<Self, ::core::option::Option<::std::string::String>> = Self::locale;
        const TIMEZONE: $crate::__private::Column<Self, ::core::option::Option<::std::string::String>> = Self::timezone;
        const PASSWORD_CHANGED_AT: $crate::__private::Column<
            Self,
            ::core::option::Option<$crate::__private::Timestamp>,
        > = Self::password_changed_at;
        const LAST_LOGIN_AT: $crate::__private::Column<Self, ::core::option::Option<$crate::__private::Timestamp>> =
            Self::last_login_at;
        const DISABLED_AT: $crate::__private::Column<Self, ::core::option::Option<$crate::__private::Timestamp>> =
            Self::disabled_at;
        const DISABLED_REASON: $crate::__private::Column<Self, ::core::option::Option<::std::string::String>> =
            Self::disabled_reason;
        const LOCKED_UNTIL: $crate::__private::Column<Self, ::core::option::Option<$crate::__private::Timestamp>> =
            Self::locked_until;
        const FAILED_LOGIN_COUNT: $crate::__private::Column<Self, i64> = Self::failed_login_count;
    };
}

/// Account columns to write: `None` leaves a column alone, `Some(value)` sets it.
#[derive(Clone, Default)]
pub struct AccountWrite {
    /// The email address.
    pub email: Option<String>,
    /// The password hash.
    pub password: Option<Option<PasswordHash>>,
    /// When the email was verified.
    pub email_verified_at: Option<Option<Timestamp>>,
    /// The locale.
    pub locale: Option<Option<String>>,
    /// The timezone.
    pub timezone: Option<Option<String>>,
    /// When the password changed.
    pub password_changed_at: Option<Option<Timestamp>>,
    /// When the account last signed in.
    pub last_login_at: Option<Option<Timestamp>>,
    /// When the account was disabled.
    pub disabled_at: Option<Option<Timestamp>>,
    /// Why it was disabled.
    pub disabled_reason: Option<Option<String>>,
    /// Until when it is locked.
    pub locked_until: Option<Option<Timestamp>>,
    /// The failed login count.
    pub failed_login_count: Option<i64>,
}

impl std::fmt::Debug for AccountWrite {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AccountWrite")
            .field("email", &self.email)
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("locked_until", &self.locked_until)
            .finish_non_exhaustive()
    }
}

/// The object-safe view of an [`Account`] model that every action works through. Every account
/// model implements it; a host never does.
#[async_trait]
pub trait AuthAccount: Send + Sync + 'static {
    /// The model by morph name and key.
    fn reference(&self) -> ModelRef;
    /// The morph name.
    fn morph(&self) -> &'static str;
    /// The key.
    fn key(&self) -> crate::keys::AccountKey;
    /// The non-empty email address.
    fn email(&self) -> Option<String>;
    /// The password hash.
    fn password_hash(&self) -> Option<PasswordHash>;
    /// Whether the account has a password.
    fn has_password(&self) -> bool {
        self.password_hash().is_some_and(|hash| !hash.as_str().is_empty())
    }
    /// When the email was verified.
    fn email_verified_at(&self) -> Option<Timestamp>;
    /// Whether the email is verified.
    fn has_verified_email(&self) -> bool {
        self.email_verified_at().is_some()
    }
    /// The token version.
    fn token_version(&self) -> i64;
    /// The non-empty locale.
    fn locale(&self) -> Option<String>;
    /// The non-empty timezone.
    fn timezone(&self) -> Option<String>;
    /// When the password changed.
    fn password_changed_at(&self) -> Option<Timestamp>;
    /// When the account last signed in.
    fn last_login_at(&self) -> Option<Timestamp>;
    /// When it was disabled.
    fn disabled_at(&self) -> Option<Timestamp>;
    /// Why it was disabled.
    fn disabled_reason(&self) -> Option<String>;
    /// Until when it is locked.
    fn locked_until(&self) -> Option<Timestamp>;
    /// Failed logins since the last success.
    fn failed_login_count(&self) -> i64;
    /// Whether the account is disabled.
    fn is_disabled(&self) -> bool {
        self.disabled_at().is_some()
    }
    /// Whether a lock is in force.
    fn is_locked(&self) -> bool {
        self.locked_until()
            .is_some_and(|until| until > laravel::now().timestamp())
    }

    /// Writes `write` to the row by key (touching `updated_at`, no hooks) and puts it on the model.
    async fn write(&mut self, write: AccountWrite) -> Result<()>;
    /// Adds one to the token version and returns the new one.
    async fn bump_token_version(&mut self) -> Result<i64>;
    /// Reloads the row; `false` when it is gone.
    async fn refresh(&mut self) -> Result<bool>;
    /// Re-reads `locked_until` alone onto the model (every other column keeps the loaded value).
    async fn reload_lock(&mut self) -> Result<()>;
    /// Locks the row for update (inside a transaction).
    async fn lock_row(&self) -> Result<()>;
    /// Adds a failed login while the count is under `threshold` and no lock is in force.
    async fn count_failed_login(&self, threshold: i64) -> Result<()>;
    /// Locks the account until `until` when the count reached `threshold`: `true` when this call
    /// locked it. Otherwise reloads the count.
    async fn claim_lock(&mut self, threshold: i64, until: Timestamp) -> Result<bool>;
    /// Sets `email_verified_at` only while it is null; whether this call set it.
    async fn claim_verification(&mut self, at: Timestamp) -> Result<bool>;
    /// Removes the password (null) and its change time.
    async fn clear_password(&mut self) -> Result<()>;

    /// The two-factor view.
    fn two_factor(&mut self) -> Option<&mut dyn TwoFactorAccount>;
    /// The two-factor view, read-only.
    fn two_factor_ref(&self) -> Option<&dyn TwoFactorAccount>;
    /// The passkey view.
    fn passkey_user(&self) -> Option<&dyn PasskeyUser>;
    /// The model itself, to downcast to the host type.
    fn as_any(&self) -> &dyn Any;
    /// A boxed copy.
    fn clone_account(&self) -> Box<dyn AuthAccount>;
}

fn non_empty(value: Option<&String>) -> Option<String> {
    value.filter(|value| !value.is_empty()).cloned()
}

#[async_trait]
impl<A: Account> AuthAccount for A {
    fn reference(&self) -> ModelRef {
        ModelRef::new(A::META.morph, crate::keys::to_ref(A::META.key.get(self)))
    }

    fn morph(&self) -> &'static str {
        A::META.morph
    }

    fn key(&self) -> crate::keys::AccountKey {
        *A::META.key.get(self)
    }

    fn email(&self) -> Option<String> {
        non_empty(Some(A::EMAIL.get(self)))
    }

    fn password_hash(&self) -> Option<PasswordHash> {
        A::PASSWORD.get(self).clone()
    }

    fn email_verified_at(&self) -> Option<Timestamp> {
        *A::EMAIL_VERIFIED_AT.get(self)
    }

    fn token_version(&self) -> i64 {
        *A::TOKEN_VERSION.get(self)
    }

    fn locale(&self) -> Option<String> {
        non_empty(A::LOCALE.get(self).as_ref())
    }

    fn timezone(&self) -> Option<String> {
        non_empty(A::TIMEZONE.get(self).as_ref())
    }

    fn password_changed_at(&self) -> Option<Timestamp> {
        *A::PASSWORD_CHANGED_AT.get(self)
    }

    fn last_login_at(&self) -> Option<Timestamp> {
        *A::LAST_LOGIN_AT.get(self)
    }

    fn disabled_at(&self) -> Option<Timestamp> {
        *A::DISABLED_AT.get(self)
    }

    fn disabled_reason(&self) -> Option<String> {
        A::DISABLED_REASON.get(self).clone()
    }

    fn locked_until(&self) -> Option<Timestamp> {
        *A::LOCKED_UNTIL.get(self)
    }

    fn failed_login_count(&self) -> i64 {
        *A::FAILED_LOGIN_COUNT.get(self)
    }

    async fn write(&mut self, write: AccountWrite) -> Result<()> {
        let mut values = Values::new();
        if let Some(email) = &write.email {
            values = values.set(A::EMAIL.name(), email.clone());
        }
        if let Some(password) = &write.password {
            values = values.set(
                A::PASSWORD.name(),
                password.as_ref().map(|hash| hash.as_str().to_owned()),
            );
        }
        if let Some(at) = write.email_verified_at {
            values = values.set(A::EMAIL_VERIFIED_AT.name(), at);
        }
        if let Some(locale) = &write.locale {
            values = values.set(A::LOCALE.name(), locale.clone());
        }
        if let Some(timezone) = &write.timezone {
            values = values.set(A::TIMEZONE.name(), timezone.clone());
        }
        if let Some(at) = write.password_changed_at {
            values = values.set(A::PASSWORD_CHANGED_AT.name(), at);
        }
        if let Some(at) = write.last_login_at {
            values = values.set(A::LAST_LOGIN_AT.name(), at);
        }
        if let Some(at) = write.disabled_at {
            values = values.set(A::DISABLED_AT.name(), at);
        }
        if let Some(reason) = &write.disabled_reason {
            values = values.set(A::DISABLED_REASON.name(), reason.clone());
        }
        if let Some(at) = write.locked_until {
            values = values.set(A::LOCKED_UNTIL.name(), at);
        }
        if let Some(count) = write.failed_login_count {
            values = values.set(A::FAILED_LOGIN_COUNT.name(), count);
        }
        row_query(self).update_values(values).await?;
        if let Some(email) = write.email {
            *A::EMAIL.__get_mut(self) = email;
        }
        if let Some(password) = write.password {
            *A::PASSWORD.__get_mut(self) = password;
        }
        if let Some(at) = write.email_verified_at {
            *A::EMAIL_VERIFIED_AT.__get_mut(self) = at;
        }
        if let Some(locale) = write.locale {
            *A::LOCALE.__get_mut(self) = locale;
        }
        if let Some(timezone) = write.timezone {
            *A::TIMEZONE.__get_mut(self) = timezone;
        }
        if let Some(at) = write.password_changed_at {
            *A::PASSWORD_CHANGED_AT.__get_mut(self) = at;
        }
        if let Some(at) = write.last_login_at {
            *A::LAST_LOGIN_AT.__get_mut(self) = at;
        }
        if let Some(at) = write.disabled_at {
            *A::DISABLED_AT.__get_mut(self) = at;
        }
        if let Some(reason) = write.disabled_reason {
            *A::DISABLED_REASON.__get_mut(self) = reason;
        }
        if let Some(at) = write.locked_until {
            *A::LOCKED_UNTIL.__get_mut(self) = at;
        }
        if let Some(count) = write.failed_login_count {
            *A::FAILED_LOGIN_COUNT.__get_mut(self) = count;
        }
        Ok(())
    }

    async fn bump_token_version(&mut self) -> Result<i64> {
        let column = A::TOKEN_VERSION;
        row_query(self)
            .update_values(Values::new().set(column.name(), col(column.name()) + 1_i64))
            .await?;
        let fresh: Option<i64> = row_query(self).value(column).await?;
        let fresh = fresh.unwrap_or_default();
        *column.__get_mut(self) = fresh;
        Ok(fresh)
    }

    async fn refresh(&mut self) -> Result<bool> {
        match row_query(self).first().await? {
            Some(fresh) => {
                *self = fresh;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn reload_lock(&mut self) -> Result<()> {
        let column = A::LOCKED_UNTIL;
        let fresh: Option<Option<Timestamp>> = row_query(self).value(column).await?;
        *column.__get_mut(self) = fresh.flatten();
        Ok(())
    }

    async fn lock_row(&self) -> Result<()> {
        row_query(self).lock_for_update().first().await?;
        Ok(())
    }

    async fn count_failed_login(&self, threshold: i64) -> Result<()> {
        let count = A::FAILED_LOGIN_COUNT;
        let locked = A::LOCKED_UNTIL;
        row_query(self)
            .filter(count.lt(threshold) & (locked.is_null() | locked.le(laravel::now().timestamp())))
            .update_values(Values::new().set(count.name(), col(count.name()) + 1_i64))
            .await?;
        Ok(())
    }

    async fn claim_verification(&mut self, at: Timestamp) -> Result<bool> {
        let column = A::EMAIL_VERIFIED_AT;
        let affected = row_query(self)
            .filter(column.is_null())
            .update_values(Values::new().set(column.name(), Some(at)))
            .await?;
        self.refresh().await?;
        Ok(affected == 1)
    }

    async fn clear_password(&mut self) -> Result<()> {
        row_query(self)
            .update_values(
                Values::new()
                    .set(A::PASSWORD.name(), Option::<String>::None)
                    .set(A::PASSWORD_CHANGED_AT.name(), Option::<Timestamp>::None),
            )
            .await?;
        *A::PASSWORD.__get_mut(self) = None;
        *A::PASSWORD_CHANGED_AT.__get_mut(self) = None;
        Ok(())
    }

    async fn claim_lock(&mut self, threshold: i64, until: Timestamp) -> Result<bool> {
        let count = A::FAILED_LOGIN_COUNT;
        let affected = row_query(self)
            .filter(count.ge(threshold))
            .update_values(
                Values::new()
                    .set(count.name(), 0_i64)
                    .set(A::LOCKED_UNTIL.name(), Some(until)),
            )
            .await?;
        if affected == 0 {
            let fresh: Option<i64> = row_query(self).value(count).await?;
            *count.__get_mut(self) = fresh.unwrap_or_default();
            return Ok(false);
        }
        *count.__get_mut(self) = 0;
        *A::LOCKED_UNTIL.__get_mut(self) = Some(until);
        Ok(true)
    }

    fn two_factor(&mut self) -> Option<&mut dyn TwoFactorAccount> {
        Account::two_factor(self)
    }

    fn two_factor_ref(&self) -> Option<&dyn TwoFactorAccount> {
        Account::two_factor_ref(self)
    }

    fn passkey_user(&self) -> Option<&dyn PasskeyUser> {
        Account::passkey_user(self)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn clone_account(&self) -> Box<dyn AuthAccount> {
        Box::new(self.clone())
    }
}

/// A query of the model's own row (trashed rows included, as PHP's `whereKey` on a loaded model).
fn row_query<A: Account>(model: &A) -> laravel::db::Builder<A> {
    package_toolkit_for_rust_laravel::database::query::<A>().filter(A::META.key.eq(*A::META.key.get(model)))
}

/// A query of the account table without trashed rows ([`SoftDeletable`]).
pub(crate) fn live_query<A: Account>() -> laravel::db::Builder<A> {
    package_toolkit_for_rust_laravel::database::query_without_trashed::<A>()
}
