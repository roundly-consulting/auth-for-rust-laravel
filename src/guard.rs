//! Guards: a named account type with its settings and extension points (PHP `GuardConfig`,
//! `GuardRegistry`, `AccountRepository`). The host registers each one on the service provider:
//!
//! ```ignore
//! AuthenticationServiceProvider::new().guard(AuthGuard::<User>::new("users").configure(|settings| {
//!     settings.login.magic_link = true;
//! }))
//! ```

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use laravel::db::sqlx::AssertSqlSafe;
use laravel::db::{self, Values, col};
use laravel::hash::PasswordHash;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use serde_json::{Value, json};

use crate::account::{Account, AuthAccount, live_query};
use crate::config::{AuthenticationConfig, GuardSettings};
use crate::data::NewAccountData;
use crate::enums::{NotificationType, PasskeyMode, TwoFactorMode};
use crate::error::{AuthenticationError, Result};
use crate::keys::AccountKey;
use crate::services::{
    AcceptLanguage, AccountCreator, BreachedPasswordChecker, ClaimsResolver, DefaultClaimsResolver,
    DeviceFingerprinter, KeyedDeviceFingerprinter, LocaleNegotiator, NotPwnedPasswordChecker, NullRiskAssessor,
    QrCodeRenderer, QrRenderer, RegistrationRules, RiskAssessor,
};
use crate::support::mail::{AuthenticationMail, MailContent};

/// Loads the accounts of one guard (PHP `AccountRepository`). [`ModelAccounts`] implements it
/// for any [`Account`] model.
#[async_trait]
pub trait AccountRepository: Send + Sync {
    /// The account model's morph name.
    fn morph(&self) -> &'static str;

    /// The live account whose `column` equals `value` (lower-cased on both sides when
    /// `case_insensitive`).
    async fn find_where(
        &self,
        column: &str,
        value: &str,
        case_insensitive: bool,
        with_trashed: bool,
    ) -> Result<Option<Box<dyn AuthAccount>>>;

    /// The live account with key `key`.
    async fn find_by_key(&self, key: AccountKey) -> Result<Option<Box<dyn AuthAccount>>>;

    /// Inserts an account row (each value in the model's own column) and loads it.
    async fn insert(&self, row: NewAccountRow) -> Result<Box<dyn AuthAccount>>;

    /// Locks the account row for the running transaction (`SELECT … FOR UPDATE`).
    async fn lock(&self, key: AccountKey) -> Result<()>;

    /// The account table (for `authentication:check`).
    fn table(&self) -> &'static str;

    /// The account columns every guard needs: email, password, token version, locale, timezone,
    /// and the password-change, login, disable and lockout columns.
    fn account_columns(&self) -> Vec<&'static str>;

    /// The email-verified-at column.
    fn verified_column(&self) -> &'static str;

    /// The model's email column ([`Account::EMAIL`]): the guard's `identifier.email_column` must
    /// name it.
    fn email_column(&self) -> &'static str;
}

/// The [`AccountRepository`] of an [`Account`] model.
pub struct ModelAccounts<A>(PhantomData<fn() -> A>);

impl<A> Default for ModelAccounts<A> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

#[async_trait]
impl<A: Account> AccountRepository for ModelAccounts<A> {
    fn morph(&self) -> &'static str {
        A::META.morph
    }

    async fn find_where(
        &self,
        column: &str,
        value: &str,
        case_insensitive: bool,
        with_trashed: bool,
    ) -> Result<Option<Box<dyn AuthAccount>>> {
        if !crate::support::is_identifier(column) {
            return Err(AuthenticationError::misconfigured(format!(
                "The identifier column [{column}] is not a plain column name."
            )));
        }
        let query = if with_trashed {
            package_toolkit_for_rust_laravel::database::query::<A>()
        } else {
            live_query::<A>()
        };
        let query = if case_insensitive {
            // The column name is checked above (letters, digits and underscores only) and quoted
            // for the driver, as PHP's grammar wraps it: unquoted, `lower(user)` is PostgreSQL's
            // current role, not the column.
            let connection = match A::META.connection {
                Some(name) => db::connection(name)?,
                None => db::default_connection()?,
            };
            let quoted = match connection.driver() {
                db::Driver::MySql | db::Driver::MariaDb => format!("`{column}`"),
                db::Driver::Postgres | db::Driver::Sqlite => format!("\"{column}\""),
            };
            query.filter(db::Expr::from(db::raw!(AssertSqlSafe(format!("lower({quoted})")))).eq(value.to_lowercase()))
        } else {
            query.filter(col(column).eq(value.to_owned()))
        };
        Ok(query
            .first()
            .await?
            .map(|account| Box::new(account) as Box<dyn AuthAccount>))
    }

    async fn find_by_key(&self, key: AccountKey) -> Result<Option<Box<dyn AuthAccount>>> {
        #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
        if key < 0 {
            return Ok(None);
        }
        Ok(live_query::<A>()
            .filter(A::META.key.eq(key))
            .first()
            .await?
            .map(|account| Box::new(account) as Box<dyn AuthAccount>))
    }

    async fn insert(&self, row: NewAccountRow) -> Result<Box<dyn AuthAccount>> {
        // The model's column constants, not the default names: a host maps `PASSWORD` to
        // `password_digest` (PHP `Columns::password()`), and may have no timestamps at all.
        let mut values = row
            .attributes
            .set(row.email_column.as_str(), row.email)
            .set(A::PASSWORD.name(), row.password.map(PasswordHash::into_string))
            .set(A::PASSWORD_CHANGED_AT.name(), row.password_changed_at)
            .set(A::EMAIL_VERIFIED_AT.name(), row.email_verified_at);
        if let Some(locale) = row.locale {
            values = values.set(A::LOCALE.name(), locale);
        }
        if let Some(timezone) = row.timezone {
            values = values.set(A::TIMEZONE.name(), timezone);
        }
        for stamp in [A::META.created_at, A::META.updated_at].into_iter().flatten() {
            values = values.set(stamp.name, row.now);
        }
        // A UUID / ULID key is made here (PHP's `HasUuids` / `HasUlids`); an integer one by the
        // database.
        #[cfg(not(any(feature = "ulid-keys", feature = "uuid-keys")))]
        let id: AccountKey = db::table(A::META.table)
            .insert_get_id(values, A::META.key.name())
            .await?;
        #[cfg(any(feature = "ulid-keys", feature = "uuid-keys"))]
        let id = {
            let key = crate::keys::new_key();
            db::table(A::META.table)
                .insert(values.set(A::META.key.name(), key))
                .await?;
            key
        };
        let account = package_toolkit_for_rust_laravel::database::query::<A>()
            .filter(A::META.key.eq(id))
            .first()
            .await?
            .ok_or_else(|| {
                AuthenticationError::InvalidArgument("The created account could not be loaded.".to_owned())
            })?;
        Ok(Box::new(account))
    }

    fn table(&self) -> &'static str {
        A::META.table
    }

    fn account_columns(&self) -> Vec<&'static str> {
        vec![
            A::EMAIL.name(),
            A::PASSWORD.name(),
            A::TOKEN_VERSION.name(),
            A::LOCALE.name(),
            A::TIMEZONE.name(),
            A::PASSWORD_CHANGED_AT.name(),
            A::LAST_LOGIN_AT.name(),
            A::DISABLED_AT.name(),
            A::DISABLED_REASON.name(),
            A::LOCKED_UNTIL.name(),
            A::FAILED_LOGIN_COUNT.name(),
        ]
    }

    fn verified_column(&self) -> &'static str {
        A::EMAIL_VERIFIED_AT.name()
    }

    fn email_column(&self) -> &'static str {
        A::EMAIL.name()
    }

    async fn lock(&self, key: AccountKey) -> Result<()> {
        package_toolkit_for_rust_laravel::database::query::<A>()
            .filter(A::META.key.eq(key))
            .lock_for_update()
            .first()
            .await?;
        Ok(())
    }
}

/// Sends one notification's mail (PHP `AuthenticationNotification` subclasses). The default
/// sends the translated content; a host swaps it per type to change the message.
pub trait AuthNotification: Send + Sync {
    /// The mail of `content`.
    fn mail(&self, kind: NotificationType, content: MailContent) -> AuthenticationMail {
        AuthenticationMail { kind, content }
    }
}

/// The default mail of every notification.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultNotification;

impl AuthNotification for DefaultNotification {}

type AccountResource = Arc<dyn Fn(&dyn AuthAccount) -> Value + Send + Sync>;
type ManagesInvitations = Arc<dyn Fn(&dyn AuthAccount) -> bool + Send + Sync>;

/// One configured guard.
#[derive(Clone)]
pub struct GuardConfig {
    name: String,
    settings: GuardSettings,
    pub(crate) accounts: Arc<dyn AccountRepository>,
    pub(crate) claims: Arc<dyn ClaimsResolver>,
    pub(crate) creator: Option<Arc<dyn AccountCreator>>,
    pub(crate) registration_rules: Option<Arc<dyn RegistrationRules>>,
    pub(crate) risk: Arc<dyn RiskAssessor>,
    pub(crate) breach: Arc<dyn BreachedPasswordChecker>,
    pub(crate) fingerprints: Arc<dyn DeviceFingerprinter>,
    pub(crate) locale: Arc<dyn LocaleNegotiator>,
    pub(crate) qr: Arc<dyn QrRenderer>,
    pub(crate) notifications: HashMap<NotificationType, Arc<dyn AuthNotification>>,
    pub(crate) disabled_notifications: HashSet<NotificationType>,
    pub(crate) account_resource: Option<AccountResource>,
    pub(crate) manages_invitations: Option<ManagesInvitations>,
    pub(crate) jwt_options: Option<jwt_for_rust_laravel::GuardOptions>,
    pub(crate) route_middleware: Option<RouteHook>,
    pub(crate) authenticated_middleware: Option<RouteHook>,
}

/// Adds middleware (or any other group setting) to a guard's route group: PHP
/// `routes.middleware` / `routes.authenticated_middleware`.
pub type RouteHook =
    Arc<dyn for<'a> Fn(laravel::routing::RouteGroup<'a>) -> laravel::routing::RouteGroup<'a> + Send + Sync>;

impl fmt::Debug for GuardConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GuardConfig")
            .field("name", &self.name)
            .field("morph", &self.accounts.morph())
            .finish_non_exhaustive()
    }
}

impl GuardConfig {
    /// The guard's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The guard's settings.
    #[must_use]
    pub fn settings(&self) -> &GuardSettings {
        &self.settings
    }

    /// The account model's morph name.
    #[must_use]
    pub fn morph(&self) -> &'static str {
        self.accounts.morph()
    }

    /// The jwt guard minting this guard's tokens (`jwt_guard`, else the guard's name).
    #[must_use]
    pub fn jwt_guard(&self) -> &str {
        self.settings
            .jwt_guard
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(&self.name)
    }

    /// The locales the guard speaks (`locale.supported`, else `app.locale`, else `en`).
    #[must_use]
    pub fn supported_locales(&self) -> Vec<String> {
        if !self.settings.locale.supported.is_empty() {
            return self.settings.locale.supported.clone();
        }
        let locale = package_toolkit_for_rust_laravel::locale::config().locale;
        vec![if locale.is_empty() { "en".to_owned() } else { locale }]
    }

    /// A frontend URL of `kind` carrying `token` (PHP `UrlTemplate::render`).
    #[must_use]
    pub fn url(&self, kind: crate::enums::UrlKind, token: &str, email: Option<&str>) -> String {
        crate::support::urls::render(
            self.settings.url_template(kind),
            self.settings.notifications.frontend_url.as_deref(),
            &self.name,
            token,
            email,
        )
    }

    /// Whether two-factor is offered at all.
    #[must_use]
    pub fn two_factor_enabled(&self) -> bool {
        self.settings.two_factor.mode != TwoFactorMode::Off
    }

    /// Whether passkeys are offered at all.
    #[must_use]
    pub fn passkeys_enabled(&self) -> bool {
        self.settings.passkeys.mode != PasskeyMode::Off
    }

    /// `trim` + NFC, lower-cased when the guard lower-cases identifiers.
    #[must_use]
    pub fn normalize(&self, identifier: &str) -> String {
        let composed = crate::support::compose(crate::support::php_trim(identifier));
        if self.settings.lowercases_identifiers() {
            composed.to_lowercase()
        } else {
            composed
        }
    }

    /// The account an identifier names, trying each identifier column in order.
    ///
    /// # Errors
    ///
    /// A database failure, or a column name that isn't plain.
    pub async fn find_for_login(&self, identifier: &str) -> Result<Option<Box<dyn AuthAccount>>> {
        let identifier = self.normalize(identifier);
        if identifier.is_empty() {
            return Ok(None);
        }
        for column in self.settings.identifier_columns() {
            if let Some(account) = self
                .accounts
                .find_where(
                    &column,
                    &identifier,
                    self.settings.identifier.case_insensitive_lookup,
                    false,
                )
                .await?
            {
                return Ok(Some(account));
            }
        }
        Ok(None)
    }

    /// The account with this email address (trashed rows too, when asked).
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn find_by_email(&self, email: &str, with_trashed: bool) -> Result<Option<Box<dyn AuthAccount>>> {
        let email = self.normalize(email);
        if email.is_empty() {
            return Ok(None);
        }
        self.accounts
            .find_where(
                &self.settings.identifier.email_column,
                &email,
                self.settings.identifier.case_insensitive_lookup,
                with_trashed,
            )
            .await
    }

    /// The live account with this key.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn find_by_key(&self, key: AccountKey) -> Result<Option<Box<dyn AuthAccount>>> {
        self.accounts.find_by_key(key).await
    }

    /// Whether an account (trashed ones included) holds this email address.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn email_taken(&self, email: &str) -> Result<bool> {
        Ok(self.find_by_email(email, true).await?.is_some())
    }

    /// Fails unless the account belongs to this guard's model.
    ///
    /// # Errors
    ///
    /// [`AuthenticationError::Misconfigured`] for a foreign account.
    pub fn ensure_owns(&self, account: &dyn AuthAccount) -> Result<()> {
        if account.morph() == self.morph() {
            Ok(())
        } else {
            Err(AuthenticationError::misconfigured(format!(
                "The account [{}] belongs to another guard than [{}].",
                account.morph(),
                self.name
            )))
        }
    }

    /// The account's JSON (PHP `AccountResource`, swappable per guard).
    #[must_use]
    pub fn account_json(&self, account: &dyn AuthAccount) -> Value {
        if let Some(resource) = &self.account_resource {
            return resource(account);
        }
        json!({
            "id": account.key(),
            "email": account.email(),
            "email_verified": account.has_verified_email(),
            "locale": account.locale(),
            "timezone": account.timezone(),
        })
    }

    /// Whether the account may manage invitations over HTTP (default: nobody).
    #[must_use]
    pub fn may_manage_invitations(&self, account: &dyn AuthAccount) -> bool {
        self.manages_invitations.as_ref().is_some_and(|gate| gate(account))
    }

    /// The notification sender of a type, `None` when the guard disables it.
    #[must_use]
    pub fn notification(&self, kind: NotificationType) -> Option<Arc<dyn AuthNotification>> {
        if self.disabled_notifications.contains(&kind) {
            return None;
        }
        Some(
            self.notifications
                .get(&kind)
                .cloned()
                .unwrap_or_else(|| Arc::new(DefaultNotification)),
        )
    }

    /// Inserts a new account with the default columns (the default [`AccountCreator`]).
    pub(crate) async fn create_account(&self, data: NewAccountData) -> Result<Box<dyn AuthAccount>> {
        if let Some(creator) = &self.creator {
            return creator.create(self, data).await;
        }
        let now = laravel::now().timestamp();
        let mut attributes = Values::new();
        for (name, value) in &data.attributes {
            if !crate::support::is_identifier(name) {
                return Err(AuthenticationError::InvalidArgument(format!(
                    "The registration attribute [{name}] is not a plain column name."
                )));
            }
            attributes = bind_json(attributes, name, value);
        }
        let password = match &data.password {
            Some(password) => Some(laravel::hash::make(password).await?),
            None => None,
        };
        let row = NewAccountRow {
            email_column: self.settings.identifier.email_column.clone(),
            email: data.email.clone(),
            password_changed_at: password.as_ref().map(|_| now),
            password,
            email_verified_at: data.email_verified.then_some(now),
            locale: data.locale.clone(),
            timezone: data.timezone.clone().filter(|_| self.settings.locale.timezone),
            attributes,
            now,
        };
        self.accounts.insert(row).await
    }
}

/// A new account row for [`AccountRepository::insert`]: the package's values, which the repository
/// writes to the model's own columns, and the host's validated attributes.
pub struct NewAccountRow {
    /// The guard's email column (`identifier.email_column`).
    pub email_column: String,
    /// The normalized email.
    pub email: String,
    /// The password hash (`None`: passwordless).
    pub password: Option<PasswordHash>,
    /// When the password was set.
    pub password_changed_at: Option<Timestamp>,
    /// When the email was verified.
    pub email_verified_at: Option<Timestamp>,
    /// The locale.
    pub locale: Option<String>,
    /// The timezone.
    pub timezone: Option<String>,
    /// The host's validated attributes, bound by their JSON type.
    pub attributes: Values,
    /// The creation time (the model's timestamps, when it has them).
    pub now: Timestamp,
}

impl fmt::Debug for NewAccountRow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewAccountRow")
            .field("email", &self.email)
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

/// Binds a host attribute by its JSON type: PostgreSQL refuses a text bind for an integer, boolean
/// or JSON column, where PHP's untyped PDO binds pass.
fn bind_json(values: Values, name: &str, value: &Value) -> Values {
    match value {
        Value::Null => values.set(name, Option::<String>::None),
        Value::Bool(flag) => values.set(name, *flag),
        Value::Number(number) => match (number.as_i64(), number.as_f64()) {
            (Some(integer), _) => values.set(name, integer),
            (None, Some(float)) => values.set(name, float),
            (None, None) => values.set(name, number.to_string()),
        },
        Value::String(text) => values.set(name, text.clone()),
        Value::Array(_) | Value::Object(_) => values.set(name, value.clone()),
    }
}

type Configure = Arc<dyn Fn(&mut GuardSettings) + Send + Sync>;

/// A guard's registration, built by the host.
pub struct AuthGuard<A> {
    config: GuardConfig,
    configure: Vec<Configure>,
    _account: PhantomData<fn() -> A>,
}

impl<A: Account> AuthGuard<A> {
    /// A guard named `name` for the account model `A`, with the environment's defaults.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            config: GuardConfig {
                name: name.into(),
                settings: GuardSettings::default(),
                accounts: Arc::new(ModelAccounts::<A>::default()),
                claims: Arc::new(DefaultClaimsResolver),
                creator: None,
                registration_rules: None,
                risk: Arc::new(NullRiskAssessor),
                breach: Arc::new(NotPwnedPasswordChecker),
                fingerprints: Arc::new(KeyedDeviceFingerprinter),
                locale: Arc::new(AcceptLanguage),
                qr: Arc::new(QrCodeRenderer),
                notifications: HashMap::new(),
                disabled_notifications: HashSet::new(),
                account_resource: None,
                manages_invitations: None,
                jwt_options: None,
                route_middleware: None,
                authenticated_middleware: None,
            },
            configure: Vec::new(),
            _account: PhantomData,
        }
    }
}

impl<A> AuthGuard<A> {
    /// Changes the settings (applied over the environment's defaults at boot).
    #[must_use]
    pub fn configure(mut self, configure: impl Fn(&mut GuardSettings) + Send + Sync + 'static) -> Self {
        self.configure.push(Arc::new(configure));
        self
    }

    /// Swaps the access-token claims (`claims_resolver`).
    #[must_use]
    pub fn claims(mut self, resolver: impl ClaimsResolver + 'static) -> Self {
        self.config.claims = Arc::new(resolver);
        self
    }

    /// Swaps account creation (`registration.creator`).
    #[must_use]
    pub fn creator(mut self, creator: impl AccountCreator + 'static) -> Self {
        self.config.creator = Some(Arc::new(creator));
        self
    }

    /// Adds host registration rules (`registration.rules`).
    #[must_use]
    pub fn registration_rules(mut self, rules: impl RegistrationRules + 'static) -> Self {
        self.config.registration_rules = Some(Arc::new(rules));
        self
    }

    /// Swaps the risk assessor (`risk.assessor`).
    #[must_use]
    pub fn risk(mut self, assessor: impl RiskAssessor + 'static) -> Self {
        self.config.risk = Arc::new(assessor);
        self
    }

    /// Swaps the breached-password checker (`passwords.policy.uncompromised.checker`).
    #[must_use]
    pub fn breach_checker(mut self, checker: impl BreachedPasswordChecker + 'static) -> Self {
        self.config.breach = Arc::new(checker);
        self
    }

    /// Swaps the device fingerprinter (`activity.new_device.fingerprinter`).
    #[must_use]
    pub fn fingerprinter(mut self, fingerprinter: impl DeviceFingerprinter + 'static) -> Self {
        self.config.fingerprints = Arc::new(fingerprinter);
        self
    }

    /// Swaps the locale negotiator (`locale.negotiator`).
    #[must_use]
    pub fn locale_negotiator(mut self, negotiator: impl LocaleNegotiator + 'static) -> Self {
        self.config.locale = Arc::new(negotiator);
        self
    }

    /// Swaps the QR renderer (`two_factor.qr.renderer`).
    #[must_use]
    pub fn qr_renderer(mut self, renderer: impl QrRenderer + 'static) -> Self {
        self.config.qr = Arc::new(renderer);
        self
    }

    /// Swaps one notification's mail (`notifications.classes.<type>`).
    #[must_use]
    pub fn notification(mut self, kind: NotificationType, notification: impl AuthNotification + 'static) -> Self {
        self.config.disabled_notifications.remove(&kind);
        self.config.notifications.insert(kind, Arc::new(notification));
        self
    }

    /// Disables one notification (`notifications.classes.<type> => null`).
    #[must_use]
    pub fn without_notification(mut self, kind: NotificationType) -> Self {
        self.config.disabled_notifications.insert(kind);
        self
    }

    /// Swaps the account JSON (`resources.account`).
    #[must_use]
    pub fn account_resource(mut self, resource: impl Fn(&dyn AuthAccount) -> Value + Send + Sync + 'static) -> Self {
        self.config.account_resource = Some(Arc::new(resource));
        self
    }

    /// Who may manage invitations over HTTP (`routes.invitations_management`; the PHP
    /// `manage-authentication-invitations` gate).
    #[must_use]
    pub fn manages_invitations(mut self, gate: impl Fn(&dyn AuthAccount) -> bool + Send + Sync + 'static) -> Self {
        self.config.manages_invitations = Some(Arc::new(gate));
        self
    }

    /// Registers the guard's jwt guard (named by `jwt_guard`, else the guard's name) with these
    /// options at boot, unless a `JwtGuardServiceProvider` registered it already. Give each guard
    /// its own audience.
    #[must_use]
    pub fn jwt(mut self, options: jwt_for_rust_laravel::GuardOptions) -> Self {
        self.config.jwt_options = Some(options);
        self
    }

    /// [`jwt`](Self::jwt) with an audience and the global scope and denylist switch.
    #[must_use]
    pub fn jwt_audience(self, audience: impl Into<String>) -> Self {
        self.jwt(jwt_for_rust_laravel::GuardOptions {
            audience: Some(audience.into()),
            ..jwt_for_rust_laravel::GuardOptions::default()
        })
    }

    /// Applies PHP's `GuardPreset::hardened` (see [`GuardSettings::harden`]); a later
    /// [`configure`](Self::configure) overrides any of it.
    #[must_use]
    pub fn hardened(self) -> Self {
        self.configure(|settings| {
            settings.harden();
        })
    }

    /// Wraps every route of the guard (PHP `routes.middleware`), inside the package's own
    /// cache-control middleware:
    ///
    /// ```ignore
    /// AuthGuard::<User>::new("users").route_middleware(|group| group.middleware(TrustProxies));
    /// ```
    #[must_use]
    pub fn route_middleware(
        mut self,
        hook: impl for<'a> Fn(laravel::routing::RouteGroup<'a>) -> laravel::routing::RouteGroup<'a> + Send + Sync + 'static,
    ) -> Self {
        self.config.route_middleware = Some(Arc::new(hook));
        self
    }

    /// Wraps the guard's signed-in routes only (PHP `routes.authenticated_middleware`), inside
    /// [`route_middleware`](Self::route_middleware). The package checks the bearer token itself.
    #[must_use]
    pub fn authenticated_middleware(
        mut self,
        hook: impl for<'a> Fn(laravel::routing::RouteGroup<'a>) -> laravel::routing::RouteGroup<'a> + Send + Sync + 'static,
    ) -> Self {
        self.config.authenticated_middleware = Some(Arc::new(hook));
        self
    }

    /// The finished guard, settings resolved against `defaults`.
    pub(crate) fn build(&self, defaults: GuardSettings) -> GuardConfig {
        let mut config = self.config.clone();
        config.settings = defaults;
        for configure in &self.configure {
            configure(&mut config.settings);
        }
        config
    }
}

/// A type-erased [`AuthGuard`], as the provider stores it.
pub(crate) trait PendingGuard: Send + Sync {
    fn name(&self) -> &str;
    fn build(&self, defaults: GuardSettings) -> GuardConfig;
}

impl<A: Send + Sync + 'static> PendingGuard for AuthGuard<A> {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn build(&self, defaults: GuardSettings) -> GuardConfig {
        AuthGuard::build(self, defaults)
    }
}

/// Every configured guard (PHP `GuardRegistry`).
#[derive(Debug, Clone, Default)]
pub struct GuardRegistry {
    guards: Vec<Arc<GuardConfig>>,
    default: String,
}

impl GuardRegistry {
    pub(crate) fn new(guards: Vec<GuardConfig>, config: &AuthenticationConfig) -> Self {
        Self {
            guards: guards.into_iter().map(Arc::new).collect(),
            default: config.default_guard().to_owned(),
        }
    }

    /// The guard named `name`.
    ///
    /// # Errors
    ///
    /// [`AuthenticationError::Misconfigured`] for an unknown name.
    pub fn get(&self, name: &str) -> Result<Arc<GuardConfig>> {
        self.guards
            .iter()
            .find(|guard| guard.name() == name)
            .cloned()
            .ok_or_else(|| AuthenticationError::guard_not_configured(name))
    }

    /// Whether `name` is configured.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.guards.iter().any(|guard| guard.name() == name)
    }

    /// Every guard's name, in registration order.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.guards.iter().map(|guard| guard.name().to_owned()).collect()
    }

    /// The default guard's name.
    #[must_use]
    pub fn default_name(&self) -> &str {
        &self.default
    }

    /// The first guard whose model has this morph name.
    #[must_use]
    pub fn for_morph(&self, morph: &str) -> Option<Arc<GuardConfig>> {
        self.guards.iter().find(|guard| guard.morph() == morph).cloned()
    }

    /// The guard `name`, which must own `account`.
    ///
    /// # Errors
    ///
    /// An unknown guard or a foreign account.
    pub fn owning(&self, name: &str, account: &dyn AuthAccount) -> Result<Arc<GuardConfig>> {
        let guard = self.get(name)?;
        guard.ensure_owns(account)?;
        Ok(guard)
    }

    /// Every guard.
    #[must_use]
    pub fn all(&self) -> &[Arc<GuardConfig>] {
        &self.guards
    }
}

/// The registry of the running application.
///
/// # Errors
///
/// Outside an application, or before the provider booted.
pub async fn registry() -> Result<Arc<GuardRegistry>> {
    Ok(package_toolkit_for_rust_laravel::app::resolve::<GuardRegistry>()
        .await?
        .into())
}

/// A guard of the running application.
///
/// # Errors
///
/// An unknown guard, or no application.
pub async fn guard(name: &str) -> Result<Arc<GuardConfig>> {
    registry().await?.get(name)
}
