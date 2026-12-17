<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/auth-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=auth-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/auth-for-rust-laravel/main/art/hero.png" alt="Auth for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/auth-for-rust-laravel"><img src="https://img.shields.io/crates/v/auth-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/auth-for-rust-laravel"><img src="https://img.shields.io/docsrs/auth-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/auth-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/auth-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/auth-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/auth-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=auth-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Auth for Rust Laravel

Headless, multi-guard account authentication for Laravel Rust: password, magic-link, email-code and
passkey login, a challenge engine for two-factor and forced enrolment, RS256 access tokens with
rotating refresh tokens and device sessions, registration, invitations, email verification,
password resets and a login-activity log, with an event for every state change and opt-in JSON
endpoints. The twin of `auth-for-laravel`, sharing its tables, tokens and responses.

## Installation

Requires Rust 1.99 and Laravel Rust 0.4.

```bash
cargo add auth-for-rust-laravel
cargo add crypto-for-rust-laravel
cargo add jwt-for-rust-laravel
cargo add refresh-tokens-for-rust-laravel
cargo add two-factor-for-rust-laravel
cargo add passkeys-for-rust-laravel
cargo add qr-for-rust-laravel
```

The six companion crates are the providers your app registers next to this one. Your application's
own `laravel-rust` driver feature (`database-sqlite`, `database-postgres` or `database-mysql`)
completes the build: the crate's `sqlite` / `postgres` / `mysql` features are for standalone builds,
tests and docs.rs only. Accounts keyed by UUID or ULID take the `uuid-keys` / `ulid-keys` feature
(`AUTHENTICATION_KEY_TYPE`), which switches refresh-tokens and passkeys to the same key type.

Register the providers (see Usage), then create the signing keys, migrate and check the wiring:

```bash
laravel jwt:generate-keys
laravel migrate
laravel authentication:check
```

## Usage

Give the guard's model the account columns, then register the providers and a guard for it in
`src/app.rs`:

```rust
use auth_for_rust_laravel::{Account, AuthGuard, AuthenticationServiceProvider, SoftDeletable, authentication_columns};
use crypto_for_rust_laravel::CryptoServiceProvider;
use jwt_for_rust_laravel::JwtServiceProvider;
use passkeys_for_rust_laravel::PasskeysServiceProvider;
use qr_for_rust_laravel::QrServiceProvider;
use refresh_tokens_for_rust_laravel::RefreshTokensServiceProvider;
use two_factor_for_rust_laravel::TwoFactorServiceProvider;

impl SoftDeletable for User {
    const DELETED_AT: Option<&'static str> = Some("deleted_at"); // or `{}` without soft deletes
}

impl Account for User {
    authentication_columns!();
}

Application::configure().with_providers(|providers| {
    providers.add(CryptoServiceProvider);
    providers.add(JwtServiceProvider);
    providers.add(RefreshTokensServiceProvider::new().owner::<User>());
    providers.add(TwoFactorServiceProvider);
    providers.add(PasskeysServiceProvider::new().owner::<User>());
    providers.add(QrServiceProvider);
    providers.add(AuthenticationServiceProvider::new().guard(
        AuthGuard::<User>::new("users").jwt_audience("app-users").configure(|settings| {
            settings.routes.enabled = true;   // the JSON endpoints under /users/auth
        }),
    ));
});
```

Log in: the result is a token pair, or a challenge when a second factor is due:

```rust
use auth_for_rust_laravel::{authentication, data::{LoginResult, PasswordCredentials}};

let guard = authentication().await?.guard(Some("users"))?;
let context = guard.context_from(&request);

match guard.attempt(&PasswordCredentials::new(email, password), &context).await? {
    LoginResult::Authenticated(tokens) => tokens.access_token,
    LoginResult::ChallengeRequired(challenge) => challenge.token, // finish with guard.challenges().complete(…)
};
```

Rotate the refresh token, or sign the account out of every device:

```rust
let tokens = guard.refresh(&refresh_token, &context).await?;   // the old access token stops working

guard.logout_everywhere(&mut user).await?;
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/auth-for-rust-laravel](https://roundly-consulting.com/open-source/docs/auth-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=auth-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=auth-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=auth-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
