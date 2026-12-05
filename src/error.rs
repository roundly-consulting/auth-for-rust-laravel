//! The package's one error type: a variant per PHP exception, each with the twin's machine
//! `code`, HTTP status, field and extra members, rendered as
//! `{"message", "code", "errors"?: {field: [message]}, …extra}` with PHP's bytes.

use std::time::Duration;

use laravel::errors::Status;
use laravel::http::Response;
use package_toolkit_for_rust_laravel::retry_after::RetryAfter;
use package_toolkit_for_rust_laravel::translation;
use serde_json::{Map, Value, json};

use crate::NAMESPACE;
use crate::enums::ReauthenticationMethod;
use crate::support::json;

/// The package's result type.
pub type Result<T, E = AuthenticationError> = std::result::Result<T, E>;

/// Everything the package can refuse or fail with.
#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum AuthenticationError {
    /// The account is disabled.
    #[error("{}", message("account_disabled"))]
    #[status(403)]
    AccountDisabled,
    /// The account is hard-locked; the caller is already authenticated.
    #[error("{}", message("account_locked"))]
    #[status(423)]
    AccountLocked {
        /// Seconds until the lock lapses (at least 1).
        retry_after: u64,
    },
    /// The configuration can't work. The reason names the key; clients see it only in debug.
    #[error("{reason}")]
    #[status(500)]
    Misconfigured {
        /// What is wrong, naming the setting.
        reason: String,
    },
    /// The breached-password check failed and the guard fails closed.
    #[error("{}", message("password_check_unavailable"))]
    #[status(503)]
    BreachCheckUnavailable,
    /// A challenge factor did not verify.
    #[error("{}", message("factor_failed"))]
    #[status(422)]
    ChallengeFactorFailed {
        /// Attempts left before the challenge dies.
        attempts_left: i64,
    },
    /// The challenge token is unknown, expired, used up or bound to another device.
    #[error("{}", message("challenge_invalid"))]
    #[status(422)]
    ChallengeInvalid,
    /// The account's email address is not verified.
    #[error("{}", message("email_not_verified"))]
    #[status(403)]
    EmailNotVerified,
    /// A factor must be enrolled first.
    #[error("{}", message("enrolment_required"))]
    #[status(403)]
    EnrolmentRequired,
    /// The factor does not satisfy the challenge's next step.
    #[error("{}", message("factor_not_allowed"))]
    #[status(422)]
    FactorNotAllowed,
    /// A typed code did not verify.
    #[error("{}", message("invalid_code"))]
    #[status(422)]
    InvalidCode {
        /// Attempts left, only on authenticated, challenge and re-authentication paths.
        attempts_left: Option<i64>,
    },
    /// The credentials did not verify (uniform for unknown accounts and wrong passwords).
    #[error("{}", message("invalid_credentials"))]
    #[status(422)]
    InvalidCredentials,
    /// The invitation token is not valid.
    #[error("{}", message("invalid_invitation"))]
    #[status(422)]
    InvalidInvitation,
    /// A one-time link token is not valid.
    #[error("{}", message("invalid_token"))]
    #[status(422)]
    InvalidOneTimeToken,
    /// The refresh token is not valid.
    #[error("{}", message("refresh_invalid"))]
    #[status(401)]
    InvalidRefreshToken,
    /// Internal: the invited address is taken (renders as `invalid_invitation`).
    #[error("{}", message("invalid_invitation"))]
    #[status(422)]
    InvitationAddressTaken,
    /// The invitation was accepted already.
    #[error("{}", message("invitation_accepted"))]
    #[status(422)]
    InvitationAlreadyAccepted,
    /// The address does not match the invitation's.
    #[error("{}", message("invitation_email_mismatch"))]
    #[status(422)]
    InvitationEmailMismatch,
    /// The invitation expired.
    #[error("{}", message("invitation_expired"))]
    #[status(422)]
    InvitationExpired,
    /// No such invitation in the guard.
    #[error("{}", message("not_found"))]
    #[status(404)]
    InvitationNotFound,
    /// Registration needs an invitation.
    #[error("{}", message("invitation_required"))]
    #[status(403)]
    InvitationRequired,
    /// The invitation was revoked.
    #[error("{}", message("invitation_revoked"))]
    #[status(422)]
    InvitationRevoked,
    /// The invitation was sent as often as allowed.
    #[error("{}", message("invitation_send_limit"))]
    #[status(422)]
    InvitationSendLimitReached,
    /// Removing it would leave the account without a way to sign in.
    #[error("{}", message("last_credential"))]
    #[status(409)]
    LastCredential,
    /// The sign-in was denied by the risk policy.
    #[error("{}", message("login_denied"))]
    #[status(403)]
    LoginDenied,
    /// The login method is switched off for the guard.
    #[error("{}", message("method_disabled"))]
    #[status(404)]
    LoginMethodDisabled,
    /// No such passkey on the account.
    #[error("{}", message("not_found"))]
    #[status(404)]
    PasskeyNotFound,
    /// The passkey registration did not verify.
    #[error("{}", message("passkey_registration_failed"))]
    #[status(422)]
    PasskeyRegistrationFailed,
    /// A sensitive action needs a recent re-authentication.
    #[error("{}", message("reauthentication_required"))]
    #[status(403)]
    ReauthenticationRequired {
        /// What the account may re-authenticate with.
        methods: Vec<ReauthenticationMethod>,
    },
    /// The refresh token was rotated moments ago by a concurrent refresh; keep that one.
    #[error("{}", message("refresh_superseded"))]
    #[status(409)]
    RefreshSuperseded,
    /// Registration is closed.
    #[error("{}", message("registration_closed"))]
    #[status(403)]
    RegistrationClosed,
    /// No such session on the account.
    #[error("{}", message("not_found"))]
    #[status(404)]
    SessionNotFound,
    /// A rate limit (or a hard lock, which looks the same) was hit.
    #[error("{}", message("too_many_attempts"))]
    #[status(429)]
    TooManyAttempts {
        /// Seconds until a retry may succeed (at least 1).
        retry_after: u64,
    },
    /// Two-factor authentication is enabled already.
    #[error("{}", message("two_factor_already_enabled"))]
    #[status(409)]
    TwoFactorAlreadyEnabled,
    /// Two-factor authentication is not enabled.
    #[error("{}", message("two_factor_not_enabled"))]
    #[status(409)]
    TwoFactorNotEnabled,
    /// The guard requires two-factor authentication.
    #[error("{}", message("two_factor_required"))]
    #[status(409)]
    TwoFactorRequired,
    /// A host passed something the API can't take (an unsaved actor, a foreign account).
    #[error("{0}")]
    #[status(500)]
    InvalidArgument(String),
    /// Input failed validation (Laravel's `ValidationException`): rendered as
    /// `{"message", "errors": {field: [messages]}}` with status 422.
    #[error("{}", validation_summary(errors))]
    #[status(422)]
    Validation {
        /// The failures, in order: `(field, messages)`.
        errors: Vec<(String, Vec<String>)>,
    },
    /// The request carries no valid access token (Laravel's `AuthenticationException`).
    #[error("Unauthenticated.")]
    #[status(401)]
    Unauthenticated,
    /// A failure in crypto-for-rust-laravel (randomness, keyed hashing).
    #[error(transparent)]
    #[status(500)]
    Crypto(#[from] crypto_for_rust_laravel::CryptoError),
    /// A framework failure (database, cache, mail, queue).
    #[error("{0}")]
    #[status(500)]
    Framework(laravel::Error),
    /// A failure in jwt-for-rust-laravel.
    #[error(transparent)]
    #[status(500)]
    Jwt(#[from] jwt_for_rust_laravel::JwtError),
    /// A failure in refresh-tokens-for-rust-laravel.
    #[error(transparent)]
    #[status(500)]
    RefreshTokens(#[from] refresh_tokens_for_rust_laravel::RefreshTokensError),
    /// A failure in two-factor-for-rust-laravel.
    #[error(transparent)]
    #[status(500)]
    TwoFactor(#[from] two_factor_for_rust_laravel::TwoFactorError),
    /// A failure in passkeys-for-rust-laravel.
    #[error(transparent)]
    #[status(500)]
    Passkeys(#[from] passkeys_for_rust_laravel::PasskeysError),
}

/// The translated message of a code (`authentication::messages.errors.<code>`), else the code.
fn message(code: &str) -> String {
    let key = format!("{NAMESPACE}::messages.errors.{code}");
    if translation::has(&key) {
        translation::trans(&key)
    } else {
        code.to_owned()
    }
}

/// Laravel's summary: the first message, plus `(and N more error[s])`.
fn validation_summary(errors: &[(String, Vec<String>)]) -> String {
    let mut messages = errors.iter().flat_map(|(_, messages)| messages.iter());
    let Some(first) = messages.next() else {
        return "The given data was invalid.".to_owned();
    };
    let more = messages.count();
    if more == 0 {
        return first.clone();
    }
    let suffix = format!("(and {more} more error{})", if more == 1 { "" } else { "s" });
    format!("{first} {suffix}")
}

impl AuthenticationError {
    /// A validation failure of one field.
    pub fn invalid(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Validation {
            errors: vec![(field.into(), vec![message.into()])],
        }
    }

    /// A misconfiguration naming its reason.
    pub fn misconfigured(reason: impl Into<String>) -> Self {
        Self::Misconfigured { reason: reason.into() }
    }

    /// `GuardNotConfigured`: an unknown guard name.
    #[must_use]
    pub fn guard_not_configured(guard: &str) -> Self {
        Self::misconfigured(format!(
            "The authentication guard [{guard}] is not configured in authentication.guards."
        ))
    }

    /// A rate limit, waiting at least a second.
    #[must_use]
    pub fn too_many_attempts(seconds: u64) -> Self {
        Self::TooManyAttempts {
            retry_after: seconds.max(1),
        }
    }

    /// A hard lock, waiting at least a second.
    #[must_use]
    pub fn account_locked(seconds: u64) -> Self {
        Self::AccountLocked {
            retry_after: seconds.max(1),
        }
    }

    /// The stable machine code clients branch on; `None` for an unexpected failure.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        Some(match self {
            Self::AccountDisabled => "account_disabled",
            Self::AccountLocked { .. } => "account_locked",
            Self::Misconfigured { .. } => "misconfigured",
            Self::BreachCheckUnavailable => "password_check_unavailable",
            Self::ChallengeFactorFailed { .. } => "factor_failed",
            Self::ChallengeInvalid => "challenge_invalid",
            Self::EmailNotVerified => "email_not_verified",
            Self::EnrolmentRequired => "enrolment_required",
            Self::FactorNotAllowed => "factor_not_allowed",
            Self::InvalidCode { .. } => "invalid_code",
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidInvitation | Self::InvitationAddressTaken => "invalid_invitation",
            Self::InvalidOneTimeToken => "invalid_token",
            Self::InvalidRefreshToken => "refresh_invalid",
            Self::InvitationAlreadyAccepted => "invitation_accepted",
            Self::InvitationEmailMismatch => "invitation_email_mismatch",
            Self::InvitationExpired => "invitation_expired",
            Self::InvitationNotFound | Self::PasskeyNotFound | Self::SessionNotFound => "not_found",
            Self::InvitationRequired => "invitation_required",
            Self::InvitationRevoked => "invitation_revoked",
            Self::InvitationSendLimitReached => "invitation_send_limit",
            Self::LastCredential => "last_credential",
            Self::LoginDenied => "login_denied",
            Self::LoginMethodDisabled => "method_disabled",
            Self::PasskeyRegistrationFailed => "passkey_registration_failed",
            Self::ReauthenticationRequired { .. } => "reauthentication_required",
            Self::RefreshSuperseded => "refresh_superseded",
            Self::RegistrationClosed => "registration_closed",
            Self::TooManyAttempts { .. } => "too_many_attempts",
            Self::TwoFactorAlreadyEnabled => "two_factor_already_enabled",
            Self::TwoFactorNotEnabled => "two_factor_not_enabled",
            Self::TwoFactorRequired => "two_factor_required",
            Self::InvalidArgument(_)
            | Self::Validation { .. }
            | Self::Unauthenticated
            | Self::Crypto(_)
            | Self::Framework(_)
            | Self::Jwt(_)
            | Self::RefreshTokens(_)
            | Self::TwoFactor(_)
            | Self::Passkeys(_) => return None,
        })
    }

    /// Every machine code the package renders, sorted (the `OpenAPI` `AuthError` schema's enum).
    #[must_use]
    pub fn codes() -> Vec<&'static str> {
        let mut codes = vec![
            "account_disabled",
            "account_locked",
            "misconfigured",
            "password_check_unavailable",
            "factor_failed",
            "challenge_invalid",
            "email_not_verified",
            "enrolment_required",
            "factor_not_allowed",
            "invalid_code",
            "invalid_credentials",
            "invalid_invitation",
            "invalid_token",
            "refresh_invalid",
            "invitation_accepted",
            "invitation_email_mismatch",
            "invitation_expired",
            "not_found",
            "invitation_required",
            "invitation_revoked",
            "invitation_send_limit",
            "last_credential",
            "login_denied",
            "method_disabled",
            "passkey_registration_failed",
            "reauthentication_required",
            "refresh_superseded",
            "registration_closed",
            "too_many_attempts",
            "two_factor_already_enabled",
            "two_factor_not_enabled",
            "two_factor_required",
        ];
        codes.sort_unstable();
        codes
    }

    /// The HTTP status.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::AccountDisabled
            | Self::EmailNotVerified
            | Self::EnrolmentRequired
            | Self::InvitationRequired
            | Self::LoginDenied
            | Self::ReauthenticationRequired { .. }
            | Self::RegistrationClosed => 403,
            Self::AccountLocked { .. } => 423,
            Self::Misconfigured { .. }
            | Self::InvalidArgument(_)
            | Self::Crypto(_)
            | Self::Framework(_)
            | Self::Jwt(_)
            | Self::RefreshTokens(_)
            | Self::TwoFactor(_)
            | Self::Passkeys(_) => 500,
            Self::BreachCheckUnavailable => 503,
            Self::ChallengeFactorFailed { .. }
            | Self::ChallengeInvalid
            | Self::FactorNotAllowed
            | Self::InvalidCode { .. }
            | Self::InvalidCredentials
            | Self::InvalidInvitation
            | Self::InvalidOneTimeToken
            | Self::InvitationAddressTaken
            | Self::InvitationAlreadyAccepted
            | Self::InvitationEmailMismatch
            | Self::InvitationExpired
            | Self::InvitationRevoked
            | Self::InvitationSendLimitReached
            | Self::PasskeyRegistrationFailed
            | Self::Validation { .. } => 422,
            Self::InvalidRefreshToken | Self::Unauthenticated => 401,
            Self::InvitationNotFound | Self::LoginMethodDisabled | Self::PasskeyNotFound | Self::SessionNotFound => 404,
            Self::LastCredential
            | Self::RefreshSuperseded
            | Self::TwoFactorAlreadyEnabled
            | Self::TwoFactorNotEnabled
            | Self::TwoFactorRequired => 409,
            Self::TooManyAttempts { .. } => 429,
        }
    }

    /// The field the error belongs to, as in a validation error.
    #[must_use]
    pub fn field(&self) -> Option<&'static str> {
        match self {
            Self::BreachCheckUnavailable => Some("password"),
            Self::ChallengeFactorFailed { .. } | Self::InvalidCode { .. } => Some("code"),
            Self::ChallengeInvalid => Some("challenge_token"),
            Self::FactorNotAllowed => Some("method"),
            Self::InvalidCredentials => Some("identifier"),
            Self::InvalidInvitation
            | Self::InvalidOneTimeToken
            | Self::InvitationAlreadyAccepted
            | Self::InvitationExpired
            | Self::InvitationRevoked => Some("token"),
            Self::InvitationEmailMismatch => Some("email"),
            Self::PasskeyRegistrationFailed => Some("credential"),
            _ => None,
        }
    }

    /// The extra top-level members of the body (`retry_after`, `attempts_left`, `methods`).
    #[must_use]
    pub fn extra(&self) -> Map<String, Value> {
        let mut extra = Map::new();
        match self {
            Self::AccountLocked { retry_after } | Self::TooManyAttempts { retry_after } => {
                extra.insert("retry_after".to_owned(), json!(retry_after));
            }
            Self::ChallengeFactorFailed { attempts_left }
            | Self::InvalidCode {
                attempts_left: Some(attempts_left),
            } => {
                extra.insert("attempts_left".to_owned(), json!((*attempts_left).max(0)));
            }
            Self::ReauthenticationRequired { methods } => {
                extra.insert(
                    "methods".to_owned(),
                    json!(methods.iter().map(|method| method.as_str()).collect::<Vec<_>>()),
                );
            }
            _ => {}
        }
        extra
    }

    /// Whether the host's error tracker hears about it: only misconfiguration and unexpected
    /// failures; every client-facing outcome is expected.
    #[must_use]
    pub fn reported(&self) -> bool {
        self.http_status() >= 500 && !matches!(self, Self::BreachCheckUnavailable)
    }

    /// The JSON body, as PHP renders it. `debug` shows a misconfiguration's reason.
    #[must_use]
    pub fn body(&self, debug: bool) -> Option<Value> {
        if let Self::Validation { errors } = self {
            let mut fields = Map::new();
            for (field, messages) in errors {
                fields.insert(field.clone(), json!(messages));
            }
            return Some(json!({ "message": self.to_string(), "errors": fields }));
        }
        let code = self.code()?;
        let mut body = Map::new();
        if let Self::Misconfigured { reason } = self {
            let text = if debug { reason.clone() } else { message(code) };
            body.insert("message".to_owned(), json!(text));
            body.insert("code".to_owned(), json!(code));
            return Some(Value::Object(body));
        }
        let text = self.to_string();
        body.insert("message".to_owned(), json!(text));
        body.insert("code".to_owned(), json!(code));
        if let Some(field) = self.field() {
            body.insert("errors".to_owned(), json!({ field: [text] }));
        }
        body.extend(self.extra());
        Some(Value::Object(body))
    }

    /// The response PHP renders: the body with `Cache-Control: no-store, private`,
    /// `Pragma: no-cache` and, on a rate limit or lock, `Retry-After`. `None` for an unexpected
    /// failure, which the framework renders as any server error.
    #[must_use]
    pub fn render(&self) -> Option<Response> {
        if matches!(self, Self::Unauthenticated) {
            return Some(json::response(401, &json!({ "message": "Unauthenticated." })));
        }
        let debug = laravel::context::Context::current().is_some_and(|_| laravel::config().app.debug);
        let body = self.body(debug)?;
        Some(json::error_response(
            self.http_status(),
            &body,
            self.retry_after_seconds_header(),
        ))
    }

    fn retry_after_seconds_header(&self) -> Option<u64> {
        match self {
            Self::AccountLocked { retry_after } | Self::TooManyAttempts { retry_after } => Some(*retry_after),
            _ => None,
        }
    }
}

impl From<laravel::Error> for AuthenticationError {
    fn from(error: laravel::Error) -> Self {
        Self::Framework(error)
    }
}

impl RetryAfter for AuthenticationError {
    fn retry_after(&self) -> Option<Duration> {
        self.retry_after_seconds_header().map(Duration::from_secs)
    }
}
