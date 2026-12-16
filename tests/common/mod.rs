//! Host fixtures (the PHP twin's `TestCase`): `users` and `clients` account models, the
//! `operators` actor, the guards, keys and the test application.

#![allow(dead_code, reason = "each test binary uses a part")]

use std::path::PathBuf;
use std::sync::OnceLock;

use auth_for_rust_laravel::{
    Account, AccountKey, AuthGuard, AuthenticationServiceProvider, SoftDeletable, account_key_type,
    authentication_columns,
};
use laravel::auth::Authenticatable;
use laravel::crypt::Encrypted;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use passkeys_for_rust_laravel::{HasPasskeys, PasskeyUser, PasskeysServiceProvider};
use refresh_tokens_for_rust_laravel::{HasRefreshTokens, RefreshTokensServiceProvider};
use serde_json::Value;
use two_factor_for_rust_laravel::{
    HasTwoFactorAuthentication, StoredRecoveryCodes, TwoFactorAccount, TwoFactorServiceProvider, two_factor_columns,
};

laravel::db::migrations!(pub fn fixture_migrations = "tests/migrations");

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

/// The PHP twin's test `app.key`.
pub const APP_KEY: &str = "base64:a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=";

/// A golden from `tests/goldens/contract`.
pub fn golden(name: &str) -> Value {
    testing_for_rust_laravel::goldens::json(DIR, &format!("contract/{name}.json"))
}

/// The raw text of a golden.
pub fn golden_text(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/tests/goldens/contract/{name}")).unwrap()
}

macro_rules! account_model {
    ($name:ident, $table:tt, $morph:tt) => {
        #[model(table = $table, morph = $morph)]
        pub struct $name {
            pub id: AccountKey,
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

        impl Authenticatable for $name {
            type Id = AccountKey;

            fn auth_id(&self) -> AccountKey {
                self.id
            }

            fn auth_password(&self) -> Option<&PasswordHash> {
                self.password.as_ref()
            }

            fn remember_token(&self) -> Option<&str> {
                None
            }
        }

        impl HasTwoFactorAuthentication for $name {
            two_factor_columns!();
        }

        impl SoftDeletable for $name {
            const DELETED_AT: Option<&'static str> = Some("deleted_at");
        }

        impl HasPasskeys for $name {}

        impl HasRefreshTokens for $name {}

        impl Account for $name {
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
    };
}

account_model!(User, "users", "user");
account_model!(Client, "clients", "client");

/// An account with remapped columns (`password_digest`, `verified_at`), no timestamps, typed host
/// columns and a `user` login identifier.
#[model(table = "members", morph = "member")]
pub struct Member {
    pub id: AccountKey,
    #[default]
    pub user: String,
    #[default]
    pub email: String,
    pub verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password_digest: Option<PasswordHash>,
    pub age: Option<i64>,
    #[default]
    pub newsletter: bool,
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
}

impl Authenticatable for Member {
    type Id = AccountKey;

    fn auth_id(&self) -> AccountKey {
        self.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        self.password_digest.as_ref()
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl SoftDeletable for Member {}

impl HasRefreshTokens for Member {}

impl Account for Member {
    const EMAIL: laravel::model::Column<Self, String> = Self::email;
    const PASSWORD: laravel::model::Column<Self, Option<PasswordHash>> = Self::password_digest;
    const EMAIL_VERIFIED_AT: laravel::model::Column<Self, Option<Timestamp>> = Self::verified_at;
    const TOKEN_VERSION: laravel::model::Column<Self, i64> = Self::token_version;
    const LOCALE: laravel::model::Column<Self, Option<String>> = Self::locale;
    const TIMEZONE: laravel::model::Column<Self, Option<String>> = Self::timezone;
    const PASSWORD_CHANGED_AT: laravel::model::Column<Self, Option<Timestamp>> = Self::password_changed_at;
    const LAST_LOGIN_AT: laravel::model::Column<Self, Option<Timestamp>> = Self::last_login_at;
    const DISABLED_AT: laravel::model::Column<Self, Option<Timestamp>> = Self::disabled_at;
    const DISABLED_REASON: laravel::model::Column<Self, Option<String>> = Self::disabled_reason;
    const LOCKED_UNTIL: laravel::model::Column<Self, Option<Timestamp>> = Self::locked_until;
    const FAILED_LOGIN_COUNT: laravel::model::Column<Self, i64> = Self::failed_login_count;
}

/// The `members` guard: password login by email or `user` (case-insensitive), open registration,
/// no second factors.
pub fn members_guard() -> AuthGuard<Member> {
    AuthGuard::<Member>::new("members")
        .jwt_audience("app-members")
        .configure(|settings| {
            settings.identifier.columns = vec!["email".to_owned(), "user".to_owned()];
            settings.identifier.case_insensitive_lookup = true;
            settings.registration.mode = auth_for_rust_laravel::enums::RegistrationMode::Open;
            settings.two_factor.mode = auth_for_rust_laravel::enums::TwoFactorMode::Off;
            settings.passkeys.mode = auth_for_rust_laravel::enums::PasskeyMode::Off;
            settings.passkeys.second_factor = auth_for_rust_laravel::enums::PasskeySecondFactor::Off;
            settings.login.passkey = false;
            settings.notifications.delivery = auth_for_rust_laravel::enums::NotificationDelivery::Sync;
            settings.notifications.frontend_url = Some("https://members.app.test".to_owned());
            settings.routes.enabled = true;
        })
}

/// A model that is no account, acting on one.
#[model(table = "operators", morph = "operator")]
pub struct Operator {
    pub id: i64,
    pub name: Option<String>,
    #[default]
    pub email: String,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

/// A fresh RS256 key pair for the jwt package, written once per test binary.
pub fn key_files() -> &'static (PathBuf, PathBuf) {
    static FILES: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    FILES.get_or_init(|| {
        let pair = crypto_for_rust_laravel::signature::keys::RsaKey::generate(2048).unwrap();
        let dir = std::env::temp_dir().join(format!("auth-for-rust-laravel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let private = dir.join("jwt-private.pem");
        let public = dir.join("jwt-public.pem");
        std::fs::write(&private, pair.private_pem().unwrap()).unwrap();
        std::fs::write(&public, pair.public_pem()).unwrap();
        (private, public)
    })
}

/// The `users` guard of the PHP twin's tests: every login method, open registration,
/// invitations, sync mail, routes with invitation management.
pub fn users_guard() -> AuthGuard<User> {
    AuthGuard::<User>::new("users")
        .jwt_audience("app-users")
        .manages_invitations(|_| true)
        .configure(|settings| {
            settings.login.password = true;
            settings.login.magic_link = true;
            settings.login.email_otp = true;
            settings.login.passkey = true;
            settings.registration.mode = auth_for_rust_laravel::enums::RegistrationMode::Open;
            settings.invitations.enabled = true;
            settings.notifications.delivery = auth_for_rust_laravel::enums::NotificationDelivery::Sync;
            settings.notifications.frontend_url = Some("https://users.app.test".to_owned());
            settings.routes.enabled = true;
            settings.routes.invitations_management = true;
        })
}

/// The `clients` guard: magic links only, no second factors.
pub fn clients_guard() -> AuthGuard<Client> {
    AuthGuard::<Client>::new("clients")
        .jwt_audience("app-clients")
        .configure(|settings| {
            settings.login.password = false;
            settings.login.magic_link = true;
            settings.two_factor.mode = auth_for_rust_laravel::enums::TwoFactorMode::Off;
            settings.passkeys.mode = auth_for_rust_laravel::enums::PasskeyMode::Off;
            settings.passkeys.second_factor = auth_for_rust_laravel::enums::PasskeySecondFactor::Off;
            settings.notifications.delivery = auth_for_rust_laravel::enums::NotificationDelivery::Sync;
            settings.routes.enabled = true;
        })
}

/// The test database: a server database gets a name per account key type, because it keeps one
/// migrated copy per name and the string-keyed schema differs.
pub fn database_url() -> String {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned());
    if url.starts_with("sqlite") || account_key_type() == "bigint" {
        return url;
    }
    let (base, query) = url
        .split_once('?')
        .map_or((url.as_str(), None), |(base, query)| (base, Some(query)));
    let named = format!("{base}_ak_{}", account_key_type());
    query.map_or(named.clone(), |query| format!("{named}?{query}"))
}

/// A new account key (PHP's `HasUuids`).
#[cfg(feature = "uuid-keys")]
pub fn new_key() -> AccountKey {
    laravel::str::uuid7()
}

/// A new account key (PHP's `HasUlids`).
#[cfg(feature = "ulid-keys")]
pub fn new_key() -> AccountKey {
    AccountKey::generate()
}

/// The environment of the PHP twin's tests.
pub fn envs(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let (private, public) = key_files();
    let mut all = vec![
        (
            "DB_CONNECTION".to_owned(),
            std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
        ),
        ("DATABASE_URL".to_owned(), database_url()),
        // One account key type for the three crates that share the morph columns.
        ("AUTHENTICATION_KEY_TYPE".to_owned(), account_key_type().to_owned()),
        ("REFRESH_TOKENS_KEY_TYPE".to_owned(), account_key_type().to_owned()),
        ("PASSKEYS_KEY_TYPE".to_owned(), account_key_type().to_owned()),
        ("APP_KEY".to_owned(), APP_KEY.to_owned()),
        ("APP_URL".to_owned(), "https://app.test".to_owned()),
        ("APP_NAME".to_owned(), "Laravel".to_owned()),
        ("CACHE_STORE".to_owned(), "memory".to_owned()),
        ("QUEUE_CONNECTION".to_owned(), "sync".to_owned()),
        ("BCRYPT_ROUNDS".to_owned(), "4".to_owned()),
        ("JWT_PRIVATE_KEY_PATH".to_owned(), private.display().to_string()),
        ("JWT_PUBLIC_KEY_PATH".to_owned(), public.display().to_string()),
        ("JWT_ISSUER".to_owned(), "https://auth.app.test".to_owned()),
        ("JWT_AUDIENCE".to_owned(), "app-users".to_owned()),
        ("PASSKEYS_RP_ID".to_owned(), "app.test".to_owned()),
        ("PASSKEYS_RP_NAME".to_owned(), "Laravel".to_owned()),
        ("PASSKEYS_ORIGINS".to_owned(), "https://app.test".to_owned()),
    ];
    all.extend(
        extra
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    );
    all
}

/// The test application with `provider` as the authentication provider.
pub fn configure_using(provider: AuthenticationServiceProvider, extra: &[(&str, &str)]) -> ApplicationBuilder {
    configure_without_refresh(provider, extra).refresh_database()
}

/// As [`configure_using`], without the per-test transaction (for true concurrency).
pub fn configure_without_refresh(
    provider: AuthenticationServiceProvider,
    extra: &[(&str, &str)],
) -> ApplicationBuilder {
    Application::configure()
        .for_testing(DIR)
        .with_providers(move |providers| {
            providers.add(crypto_for_rust_laravel::CryptoServiceProvider);
            providers.add(jwt_for_rust_laravel::JwtServiceProvider);
            providers.add(
                RefreshTokensServiceProvider::new()
                    .owner::<User>()
                    .owner::<Client>()
                    .owner::<Member>(),
            );
            providers.add(TwoFactorServiceProvider);
            providers.add(PasskeysServiceProvider::new().owner::<User>().owner::<Client>());
            providers.add(qr_for_rust_laravel::QrServiceProvider);
            providers.add(provider);
        })
        .with_envs(envs(extra))
        .with_migrations(fixture_migrations())
}

/// As [`configure_using`] with the PHP twin's guards, `first` registering providers ahead of the
/// package's (a host's `JwtGuardServiceProvider`).
pub fn configure_with_first(
    first: impl Fn(&mut laravel::foundation::Providers) + Send + Sync + 'static,
) -> ApplicationBuilder {
    Application::configure()
        .for_testing(DIR)
        .with_providers(move |providers| {
            first(providers);
            providers.add(crypto_for_rust_laravel::CryptoServiceProvider);
            providers.add(jwt_for_rust_laravel::JwtServiceProvider);
            providers.add(
                RefreshTokensServiceProvider::new()
                    .owner::<User>()
                    .owner::<Client>()
                    .owner::<Member>(),
            );
            providers.add(TwoFactorServiceProvider);
            providers.add(PasskeysServiceProvider::new().owner::<User>().owner::<Client>());
            providers.add(qr_for_rust_laravel::QrServiceProvider);
            providers.add(provider());
        })
        .with_envs(envs(&[]))
        .with_migrations(fixture_migrations())
        .refresh_database()
}

/// The PHP twin's guards.
pub fn provider() -> AuthenticationServiceProvider {
    AuthenticationServiceProvider::new()
        .guard(users_guard())
        .guard(clients_guard())
}

pub fn configure_with(extra: &[(&str, &str)]) -> ApplicationBuilder {
    configure_using(provider(), extra)
}

pub fn configure() -> ApplicationBuilder {
    configure_with(&[])
}

pub fn create() -> Application {
    configure().create()
}

/// Whether the suite runs on SQLite (byte-level goldens) or a server database.
pub fn on_sqlite() -> bool {
    std::env::var("DB_CONNECTION").map_or(true, |connection| connection == "sqlite")
}

/// A verified user with password `password`.
pub async fn user(email: &str) -> User {
    create!(User {
        email: email.to_owned(),
        name: Some("Ada".to_owned()),
        password: Some(laravel::hash::make("password").await.unwrap()),
        email_verified_at: Some(laravel::now().timestamp()),
    })
    .await
    .unwrap()
}

/// A client (no password).
pub async fn client(email: &str) -> Client {
    create!(Client {
        email: email.to_owned(),
    })
    .await
    .unwrap()
}

/// The token in a frontend link (`…#token=<rawurlencoded>`).
pub fn token_in(url: &str) -> String {
    let encoded = url.split("token=").nth(1).unwrap().split('&').next().unwrap();
    percent_decode(encoded)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() && index + 2 < bytes.len() {
            out.push(u8::from_str_radix(&value[index + 1..index + 3], 16).unwrap());
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// The one-time code in a mail (`Your code: 123456`).
pub fn code_in(content: &auth_for_rust_laravel::MailContent) -> String {
    content
        .intro
        .iter()
        .chain(&content.outro)
        .find_map(|line| {
            line.split(": ")
                .nth(1)
                .filter(|code| code.chars().all(|c| c.is_ascii_alphanumeric()))
        })
        .unwrap()
        .to_owned()
}

/// The last mail of `kind` sent to `email`.
pub fn last_mail(
    mails: &laravel::mail::MailFake,
    kind: auth_for_rust_laravel::enums::NotificationType,
    email: &str,
) -> auth_for_rust_laravel::MailContent {
    mails
        .sent::<auth_for_rust_laravel::AuthenticationMail>()
        .into_iter()
        .filter(|sent| sent.mailable().kind == kind && sent.has_to(email))
        .last()
        .unwrap_or_else(|| panic!("no {} mail to {email}", kind.as_str()))
        .mailable()
        .content
        .clone()
}

/// Signs `email` in with `password` and returns the token pair body.
pub async fn sign_in(app: &Application, email: &str) -> Value {
    let response = app
        .post("/users/auth/login")
        .json(serde_json::json!({ "identifier": email, "password": "password" }))
        .await;
    response.assert_status(200);
    let body = response.json();
    assert_eq!(body["status"], "authenticated", "{body}");
    body
}

/// The bearer token of a token pair body.
pub fn bearer(body: &Value) -> String {
    body["access_token"].as_str().unwrap().to_owned()
}

/// The current TOTP code of a setup body's secret.
pub async fn totp(secret: &str) -> String {
    two_factor_for_rust_laravel::two_factor()
        .await
        .unwrap()
        .current_code(secret, None)
        .await
        .unwrap()
}

/// Enables two-factor for a signed-in account over the routes: the setup body, and the bearer
/// to go on with (enabling invalidates the account's tokens and answers a fresh pair).
pub async fn enable_two_factor(app: &Application, token: &str) -> (Value, String) {
    let setup = app.post("/users/auth/two-factor").token(token).await;
    setup.assert_status(200);
    let setup = setup.json();
    let code = totp(setup["secret"].as_str().unwrap()).await;
    let confirmed = app
        .post("/users/auth/two-factor/confirm")
        .token(token)
        .json(serde_json::json!({ "code": code }))
        .await;
    confirmed.assert_status(200);
    let body = confirmed.json();
    assert_eq!(body["status"], "enabled");
    let next = body["tokens"]["access_token"]
        .as_str()
        .map_or_else(|| token.to_owned(), str::to_owned);
    (setup, next)
}

/// Creation options from a route's JSON (what the virtual authenticator reads).
pub fn creation_options(body: &Value) -> passkeys_for_rust_laravel::CreationOptions {
    use crypto_for_rust_laravel::codec::base64url;
    let public = &body["publicKey"];
    passkeys_for_rust_laravel::CreationOptions {
        ceremony_id: body["ceremonyId"].as_str().unwrap().to_owned(),
        rp_id: public["rp"]["id"].as_str().unwrap().to_owned(),
        rp_name: public["rp"]["name"].as_str().unwrap().to_owned(),
        user_handle: base64url::decode(public["user"]["id"].as_str().unwrap()).unwrap(),
        user_name: public["user"]["name"].as_str().unwrap().to_owned(),
        user_display_name: public["user"]["displayName"].as_str().unwrap().to_owned(),
        challenge: public["challenge"].as_str().unwrap().to_owned(),
        algorithms: vec![-7],
        timeout_ms: 60_000,
        attestation: passkeys_for_rust_laravel::AttestationConveyance::None,
        user_verification: passkeys_for_rust_laravel::UserVerification::Preferred,
        exclude_credentials: Vec::new(),
        resident_key: passkeys_for_rust_laravel::ResidentKey::Preferred,
        authenticator_attachment: None,
    }
}

/// Request options from a route's JSON.
pub fn request_options(body: &Value) -> passkeys_for_rust_laravel::RequestOptions {
    let public = &body["publicKey"];
    passkeys_for_rust_laravel::RequestOptions {
        ceremony_id: body["ceremonyId"].as_str().unwrap().to_owned(),
        rp_id: public["rpId"].as_str().unwrap().to_owned(),
        challenge: public["challenge"].as_str().unwrap().to_owned(),
        timeout_ms: 60_000,
        user_verification: passkeys_for_rust_laravel::UserVerification::Preferred,
        allow_credentials: Vec::new(),
    }
}

/// A new virtual authenticator for the test relying party.
pub fn authenticator() -> passkeys_for_rust_laravel::testing::VirtualAuthenticator {
    passkeys_for_rust_laravel::testing::VirtualAuthenticator::es256(None, None).unwrap()
}

/// Registers a passkey for a signed-in account over the routes.
pub async fn register_passkey(
    app: &Application,
    token: &str,
    device: &mut passkeys_for_rust_laravel::testing::VirtualAuthenticator,
) -> Value {
    let options = app.post("/users/auth/passkeys/options").token(token).await;
    options.assert_status(200);
    let response = device.register(&creation_options(&options.json()), true).unwrap();
    let stored = app
        .post("/users/auth/passkeys")
        .token(token)
        .json(serde_json::json!({ "credential": response.to_value(), "name": "Laptop" }))
        .await;
    stored.assert_status(201);
    stored.json()
}

/// A token pair for `account` with these `amr` values (PHP `issuePair`).
pub async fn issue_pair(
    account: &dyn auth_for_rust_laravel::AuthAccount,
    amr: &[auth_for_rust_laravel::enums::AuthMethodReference],
) -> auth_for_rust_laravel::data::TokenPair {
    auth_for_rust_laravel::authentication()
        .await
        .unwrap()
        .guard(Some("users"))
        .unwrap()
        .issue_tokens(
            account,
            &auth_for_rust_laravel::data::SessionContext::new(Some("10.0.0.1"), Some("PestBrowser/1.0")),
            auth_for_rust_laravel::enums::LoginMethod::Password,
            amr,
        )
        .await
        .unwrap()
}

/// The `amr` of a TOTP login.
pub const MFA: [auth_for_rust_laravel::enums::AuthMethodReference; 3] = [
    auth_for_rust_laravel::enums::AuthMethodReference::Pwd,
    auth_for_rust_laravel::enums::AuthMethodReference::Otp,
    auth_for_rust_laravel::enums::AuthMethodReference::Mfa,
];

/// A request carrying `token` as its bearer.
pub fn request_with(token: &str) -> laravel::http::Request {
    laravel::http::Request::from_http(
        http::Request::builder()
            .header("authorization", format!("Bearer {token}"))
            .header("user-agent", "PestBrowser/1.0")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
}

/// The caller's token of a bearer, as the HTTP layer reads it.
pub async fn current_of(token: &str) -> auth_for_rust_laravel::data::CurrentToken {
    let guard = auth_for_rust_laravel::authentication()
        .await
        .unwrap()
        .guard(Some("users"))
        .unwrap();
    guard.token_from(&request_with(token)).await.unwrap()
}

/// A fresh copy of a user.
pub async fn fresh(user: &User) -> User {
    User::find(user.id).await.unwrap().unwrap()
}

/// The request context of the PHP tests.
pub fn context() -> auth_for_rust_laravel::data::SessionContext {
    auth_for_rust_laravel::data::SessionContext::new(Some("10.0.0.1"), Some("PestBrowser/1.0"))
}
