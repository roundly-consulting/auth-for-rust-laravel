# Changelog

All notable changes to `auth-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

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
