# Changelog

All notable changes to `auth-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`) and the 0.2 roundly crates.
- **Breaking:** with `ulid-keys`, `AccountKey` is the framework's `laravel::str::Ulid` (lower case, as PHP's
  `HasUlids` stores it) instead of the toolkit's removed `LowerUlid`. Keys still read all lower or all
  upper case; mixed case is still refused.
- `authentication:guard` scaffolds a ULID-keyed model with `id: laravel::str::ulid()`.

## 0.1.0 - 2026-12-16

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`); migrations take 0.3's `Transaction`.
- Account models implement the toolkit's `SoftDeletable`, re-exported as
  `auth_for_rust_laravel::SoftDeletable`, because refresh-tokens, two-factor and passkeys now
  require it: move `const DELETED_AT` from `impl HasRefreshTokens` / `impl HasPasskeys` to
  `impl SoftDeletable for <Model>`. `authentication:guard` writes that impl.
- `Account` requires `SoftDeletable` and loses its own `const DELETED_AT`: one
  `impl SoftDeletable for <Model>` now hides a trashed account from every guard lookup (sign-in, the
  JWT bridge, `find_by_key`), qualified with the table. Before, a model that declared the column
  only for refresh-tokens and passkeys could still sign in once trashed.
- With `ulid-keys`, `AccountKey` is the toolkit's `LowerUlid` (refresh-tokens and passkeys moved
  their owner keys to it): account keys and every column naming one (`account_id`, `inviter_id`,
  the morph ids) are bound and stored lower case, as PHP's `HasUlids` stores them. A `ModelRef`,
  token `sub` or command argument still reads either case. `authentication:guard` keys a ULID model
  by `auth_for_rust_laravel::AccountKey`.
- A timezone (`PATCH /auth/locale`, `update_locale`, the session context) must be in PHP's list:
  `DateTimeZone::listIdentifiers(ALL)` or `UTC`, spelled exactly (the toolkit's
  `timezone::is_valid`). Links such as `US/Eastern`, `Etc/UTC` and `Europe/Kiev` are now refused
  (`422`, or dropped from the session context), as in PHP.

### Added

- Multi-guard account authentication, the twin of `auth-for-laravel` 2.4.0, sharing its four tables,
  token formats, secrets, mails and JSON responses (proven by golden fixtures).
- Password, magic-link, email-code and passkey login; a challenge engine for TOTP, recovery codes and
  passkeys as second factors, with forced enrolment, attempt caps, device binding and supersession.
- RS256 access tokens with token versions, rotating refresh tokens, device sessions, logout (this
  session, others, everywhere) and refresh-token reuse reports.
- Registration (open, invite-only, closed; enumeration-safe answers), invitations with the 2.4.0
  options (`reject_other_email`, `mail_payload_keys`, `distinct_errors`, `replace_pending`), email
  verification by link or code, email change, password change, reset and policy (breached-password
  check), re-authentication for sensitive actions, lockout, risk reactions and the login-activity log.
- An event for every state change and English + Slovak mails.
- Opt-in JSON routes per guard with the PHP twin's URIs, rules, messages and error codes, and the
  `PreventResponseCaching`, `EnsureAccountIsActive`, `EnsureEmailIsVerified`,
  `RequireRecentAuthentication` and `ApplyAccountLocale` middleware.
- `authentication:check`, `:install`, `:guard`, `:prune` and `:logout-everywhere` commands.
- The `testing` feature: `acting_as` with real tokens, `assert_login_activity` and
  `assert_tokens_invalidated`.
- `AuthGuard::hardened()` (PHP `GuardPreset::hardened`), the `route_middleware` and
  `authenticated_middleware` route hooks (PHP `routes.middleware` / `routes.authenticated_middleware`),
  and `AuthenticationServiceProvider::mount` for mounting a guard's routes by hand.
- The host jwt bridge: `account_from_claims` and `jwt_user!()` for jwt's `JwtUser`, so routes behind
  `JwtGuard<User>` refuse disabled accounts and revoked token versions.
- UUID and ULID account keys (`authentication.key_type`, `AUTHENTICATION_KEY_TYPE`): the `uuid-keys` /
  `ulid-keys` features type every account key (`AccountKey`) and the `account_id` / `inviter_id`
  columns, forward the same feature to refresh-tokens and passkeys (the morph columns are shared),
  and make the `authentication:guard` scaffold key its model the same way; the boot stops when the
  setting names another type. An inviter key of another type is refused with `InvalidArgument`.

### Changed

- `ModelRef`, `RefKey`, `async_trait` and `Helpers` are re-exported at the crate root, so hosts don't
  add the toolkit or the enums crate for an actor, a service or an enum's labels.
- `authentication()`, `guard::registry()` and `JwtAccessTokenRevoker` return an error, never a
  panic, outside a running application (the toolkit's `app::resolve` / `app::ensure_running`).
- Registration runs the account creator in one transaction, as PHP does: a host creator whose later
  write fails rolls the account row back.
- Invitation and passkey route ids, token subjects and owner keys are read only in their canonical
  form (`reference::parse_int_key`): `"05"`, `"+5"` and `" 5"` name nothing.
- CI runs the doctests (`cargo test --doc`), which `llvm-cov` skips.

### Fixed

- A login challenge with a stored step this version doesn't know (the PHP twin's or a newer
  release's) is refused with `ChallengeInvalid` instead of skipping the step, which let the last
  known step finish the login without it. `LoginChallenge::remaining()` returns a `Result`.
- The boot (and `authentication:check`) reports an `identifier.email_column` that is not the
  model's `EMAIL` column; lookups and inserts used one, the model the other.
- The boot (and `authentication:check`) reports a guard name registered twice; the second guard
  was unreachable.
- `ResendInvitation` no longer overflows on a huge `invitations.resend_cooldown` (a 500); the wait
  saturates.
- The `integer` rule (invitation `ttl`) follows PHP's `FILTER_VALIDATE_INT`: `+600` and `600.0` pass,
  `0600` fails.
