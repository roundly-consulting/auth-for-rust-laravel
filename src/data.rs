//! Input and output structs (the PHP twin's DTOs). Secrets never show in `Debug`.

use std::fmt;

use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use passkeys_for_rust_laravel::{AuthenticationResponse, Passkey, RegistrationResponse};
use serde_json::{Map, Value};

use crate::account::AuthAccount;
use crate::enums::{
    AuthMethodReference, ChallengeStep, FactorMethod, InvalidationScope, LoginMethod, ReauthenticationMethod,
    RegistrationStatus, RiskLevel, TwoFactorMode,
};

const REDACTED: &str = "[redacted]";

/// Where a request comes from (PHP `SessionContext`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionContext {
    /// The client IP address.
    pub ip_address: Option<String>,
    /// The user agent (at most 1024 characters).
    pub user_agent: Option<String>,
    /// The device id header.
    pub device_id: Option<String>,
    /// The device name the client gave.
    pub device_name: Option<String>,
    /// The negotiated locale.
    pub locale: Option<String>,
    /// The client's IANA timezone.
    pub timezone: Option<String>,
}

impl SessionContext {
    /// The most characters a device id or name keeps.
    pub const MAX_DEVICE_LENGTH: usize = 255;
    /// The most characters a user agent keeps.
    pub const MAX_USER_AGENT_LENGTH: usize = 1024;

    /// A context with an IP address and a user agent.
    #[must_use]
    pub fn new(ip_address: Option<&str>, user_agent: Option<&str>) -> Self {
        Self {
            ip_address: ip_address.map(str::to_owned),
            user_agent: user_agent
                .filter(|agent| !agent.is_empty())
                .map(|agent| agent.chars().take(Self::MAX_USER_AGENT_LENGTH).collect()),
            ..Self::default()
        }
    }

    /// Sets the device id.
    #[must_use]
    pub fn device_id(mut self, device_id: Option<&str>) -> Self {
        self.device_id = Self::clean(device_id);
        self
    }

    /// Sets the device name.
    #[must_use]
    pub fn device_name(mut self, device_name: Option<&str>) -> Self {
        self.device_name = Self::clean(device_name);
        self
    }

    /// Sets the locale.
    #[must_use]
    pub fn locale(mut self, locale: Option<&str>) -> Self {
        self.locale = locale.map(str::to_owned);
        self
    }

    /// Sets the timezone (kept only when PHP's `DateTimeZone::listIdentifiers()` holds it, or `UTC`).
    #[must_use]
    pub fn timezone(mut self, timezone: Option<&str>) -> Self {
        self.timezone = timezone
            .filter(|zone| crate::support::is_timezone(zone))
            .map(str::to_owned);
        self
    }

    /// Control characters stripped, trimmed, at most 255 characters; `None` when empty.
    #[must_use]
    pub fn clean(value: Option<&str>) -> Option<String> {
        let value: String = value?.chars().filter(|c| !c.is_control()).collect();
        let value = value.trim();
        (!value.is_empty()).then(|| value.chars().take(Self::MAX_DEVICE_LENGTH).collect())
    }
}

/// The access token of the current request (PHP `CurrentToken`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentToken {
    /// The token id.
    pub jti: String,
    /// When it expires.
    pub expires_at: Timestamp,
    /// The session id (`sid`).
    pub session_id: Option<String>,
    /// When the account authenticated (`auth_time`).
    pub auth_time: Option<Timestamp>,
    /// The `amr` values.
    pub auth_methods: Vec<AuthMethodReference>,
}

impl CurrentToken {
    /// The token of verified `claims`.
    pub fn from_claims(claims: &jwt_for_rust_laravel::Claims) -> crate::Result<Self> {
        let jti = claims.string("jti")?.to_owned();
        let expires = claims.int("exp")?;
        Ok(Self {
            jti,
            expires_at: Timestamp::from_second(expires).unwrap_or_else(|_| laravel::now().timestamp()),
            session_id: claims.session_id()?.map(str::to_owned),
            auth_time: claims
                .auth_time()?
                .and_then(|seconds| Timestamp::from_second(seconds).ok()),
            auth_methods: AuthMethodReference::from_values(
                claims.get("amr").map(jwt_for_rust_laravel::Json::to_value).as_ref(),
            ),
        })
    }

    /// The key re-authentication markers live under: the session id, else the token id.
    #[must_use]
    pub fn session_key(&self) -> &str {
        self.session_id.as_deref().unwrap_or(&self.jti)
    }
}

/// An issued access + refresh token pair (PHP `TokenPair`).
#[derive(Clone, PartialEq, Eq)]
pub struct TokenPair {
    /// The access token (a JWT).
    pub access_token: String,
    /// When the access token expires.
    pub access_expires_at: Timestamp,
    /// The refresh token.
    pub refresh_token: String,
    /// When the refresh token expires.
    pub refresh_expires_at: Timestamp,
    /// The session id.
    pub session_id: String,
    /// The access token id (`jti`).
    pub access_token_id: String,
    /// `Bearer`.
    pub token_type: String,
}

impl fmt::Debug for TokenPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TokenPair")
            .field("access_token", &REDACTED)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_token", &REDACTED)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("session_id", &self.session_id)
            .field("access_token_id", &self.access_token_id)
            .field("token_type", &self.token_type)
            .finish()
    }
}

/// A step a challenge still requires and the methods that satisfy it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeRequirement {
    /// The step.
    pub step: ChallengeStep,
    /// The methods that satisfy it.
    pub methods: Vec<FactorMethod>,
}

impl ChallengeRequirement {
    /// A requirement.
    #[must_use]
    pub fn new(step: ChallengeStep, methods: Vec<FactorMethod>) -> Self {
        Self { step, methods }
    }

    /// Whether `method` satisfies it.
    #[must_use]
    pub fn allows(&self, method: FactorMethod) -> bool {
        self.methods.contains(&method)
    }

    /// The stored shape: `{"step", "methods"}`.
    #[must_use]
    pub fn to_storage(&self) -> Value {
        serde_json::json!({
            "step": self.step.as_str(),
            "methods": self.methods.iter().map(|method| method.as_str()).collect::<Vec<_>>(),
        })
    }

    /// The requirement of a stored value; `None` for a malformed one.
    #[must_use]
    pub fn from_storage(stored: &Value) -> Option<Self> {
        let step = ChallengeStep::parse(stored.get("step")?.as_str()?)?;
        let methods = stored
            .get("methods")
            .and_then(Value::as_array)
            .map_or_default(|methods| {
                methods
                    .iter()
                    .filter_map(|method| method.as_str().and_then(FactorMethod::parse))
                    .collect()
            });
        Some(Self { step, methods })
    }
}

/// A login waiting on more steps (PHP `PendingChallenge`).
#[derive(Clone, PartialEq, Eq)]
pub struct PendingChallenge {
    /// The challenge token.
    pub token: String,
    /// When it expires.
    pub expires_at: Timestamp,
    /// The first factor.
    pub method: LoginMethod,
    /// The completed steps.
    pub completed: Vec<ChallengeStep>,
    /// The remaining requirements.
    pub remaining: Vec<ChallengeRequirement>,
    /// Factor attempts left.
    pub attempts_left: i64,
    /// The challenge row id.
    pub challenge_id: Option<i64>,
}

impl fmt::Debug for PendingChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingChallenge")
            .field("token", &REDACTED)
            .field("expires_at", &self.expires_at)
            .field("method", &self.method)
            .field("completed", &self.completed)
            .field("remaining", &self.remaining)
            .field("attempts_left", &self.attempts_left)
            .finish_non_exhaustive()
    }
}

/// How a login ended: tokens, or a challenge (PHP `LoginResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginResult {
    /// Signed in.
    Authenticated(TokenPair),
    /// More steps are required.
    ChallengeRequired(PendingChallenge),
}

impl LoginResult {
    /// Whether the login signed in.
    #[must_use]
    pub fn is_authenticated(&self) -> bool {
        matches!(self, Self::Authenticated(_))
    }

    /// The tokens, when signed in.
    #[must_use]
    pub fn tokens(&self) -> Option<&TokenPair> {
        match self {
            Self::Authenticated(tokens) => Some(tokens),
            Self::ChallengeRequired(_) => None,
        }
    }

    /// The challenge, when more steps are required.
    #[must_use]
    pub fn challenge(&self) -> Option<&PendingChallenge> {
        match self {
            Self::ChallengeRequired(challenge) => Some(challenge),
            Self::Authenticated(_) => None,
        }
    }
}

/// A first factor that passed, waiting for the rest of the login (PHP `PendingLogin`).
pub struct PendingLogin {
    /// The guard.
    pub guard: String,
    /// The account.
    pub account: Box<dyn AuthAccount>,
    /// The first factor.
    pub method: LoginMethod,
    /// The proven `amr` values.
    pub auth_methods: Vec<AuthMethodReference>,
    /// When the first factor passed.
    pub auth_time: Timestamp,
    /// The request context.
    pub context: SessionContext,
    /// Whether the device is new.
    pub new_device: bool,
    /// The assessed risk.
    pub risk_level: RiskLevel,
    /// Whether the risk should be notified.
    pub notify_risk: bool,
    /// The challenge it went through.
    pub challenge_id: Option<i64>,
    /// The identifier typed.
    pub identifier: Option<String>,
}

/// A registration request (PHP `RegistrationData`).
#[derive(Clone)]
pub struct RegistrationData {
    /// The email.
    pub email: String,
    /// The password.
    pub password: Option<String>,
    /// The request context.
    pub context: SessionContext,
    /// Host attributes, checked by the guard's registration rules.
    pub attributes: Map<String, Value>,
}

impl fmt::Debug for RegistrationData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegistrationData")
            .field("email", &self.email)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

/// How a registration ended (PHP `RegistrationResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationResult {
    /// The status.
    pub status: RegistrationStatus,
    /// The login, when the account was signed in.
    pub login: Option<LoginResult>,
}

/// An account the creator inserts (PHP `NewAccountData`).
#[derive(Clone)]
pub struct NewAccountData {
    /// The normalized email.
    pub email: String,
    /// The plaintext password (hashed on insert).
    pub password: Option<String>,
    /// The locale.
    pub locale: Option<String>,
    /// The timezone.
    pub timezone: Option<String>,
    /// Whether the email counts as verified.
    pub email_verified: bool,
    /// Validated host attributes.
    pub attributes: Map<String, Value>,
}

impl fmt::Debug for NewAccountData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewAccountData")
            .field("email", &self.email)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("email_verified", &self.email_verified)
            .finish_non_exhaustive()
    }
}

/// The claims an access token carries beside the standard ones (PHP `AccessTokenClaims`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AccessTokenClaims {
    /// The `email` claim.
    pub email: Option<String>,
    /// The `email_verified` claim.
    pub email_verified: bool,
    /// The `permissions` claim.
    pub permissions: Vec<String>,
    /// Extra claims.
    pub extra: Map<String, Value>,
}

/// Who acted on an account (PHP `ActorData`): a morph name and key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorData {
    /// The morph name.
    pub kind: String,
    /// The key.
    pub id: String,
}

impl ActorData {
    /// The actor of a model reference.
    #[must_use]
    pub fn of(reference: &ModelRef) -> Self {
        Self {
            kind: reference.kind.clone(),
            id: reference.id.to_string(),
        }
    }

    /// Whether the actor is `reference`.
    #[must_use]
    pub fn is(&self, reference: &ModelRef) -> bool {
        self.kind == reference.kind && self.id == reference.id.to_string()
    }
}

/// What a notification mail says (PHP `NotificationData`).
#[derive(Clone, Default)]
pub struct NotificationData {
    /// The guard.
    pub guard: String,
    /// The action link.
    pub url: Option<String>,
    /// The one-time code.
    pub code: Option<String>,
    /// When the link or code expires.
    pub expires_at: Option<Timestamp>,
    /// Extra `:placeholder` replacements.
    pub replacements: Vec<(String, String)>,
    /// Who acted, when not the account itself.
    pub actor: Option<ActorData>,
}

impl NotificationData {
    /// Data for `guard`.
    #[must_use]
    pub fn new(guard: impl Into<String>) -> Self {
        Self {
            guard: guard.into(),
            ..Self::default()
        }
    }

    /// Sets the action link.
    #[must_use]
    pub fn url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    /// Sets the code.
    #[must_use]
    pub fn code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Sets the expiry.
    #[must_use]
    pub fn expires_at(mut self, at: Timestamp) -> Self {
        self.expires_at = Some(at);
        self
    }

    /// Adds a replacement.
    #[must_use]
    pub fn replace(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.replacements.push((key.into(), value.into()));
        self
    }

    /// Sets the actor.
    #[must_use]
    pub fn actor(mut self, actor: Option<ActorData>) -> Self {
        self.actor = actor;
        self
    }
}

impl fmt::Debug for NotificationData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NotificationData")
            .field("guard", &self.guard)
            .field("url", &self.url.as_ref().map(|_| REDACTED))
            .field("code", &self.code.as_ref().map(|_| REDACTED))
            .field("expires_at", &self.expires_at)
            .field("actor", &self.actor)
            .finish_non_exhaustive()
    }
}

/// A challenge factor submission (PHP `ChallengeFactorData`).
pub struct ChallengeFactorData {
    /// The challenge token.
    pub challenge_token: String,
    /// The factor method.
    pub method: FactorMethod,
    /// The request context.
    pub context: SessionContext,
    /// The code (TOTP, recovery, enrolment).
    pub code: Option<String>,
    /// A passkey assertion.
    pub assertion: Option<AuthenticationResponse>,
    /// A passkey attestation (enrolment).
    pub attestation: Option<RegistrationResponse>,
    /// The new passkey's name (enrolment).
    pub passkey_name: Option<String>,
}

impl fmt::Debug for ChallengeFactorData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChallengeFactorData")
            .field("challenge_token", &REDACTED)
            .field("method", &self.method)
            .field("code", &self.code.as_ref().map(|_| REDACTED))
            .finish_non_exhaustive()
    }
}

/// A password change (PHP `ChangePasswordData`).
pub struct ChangePasswordData {
    /// The current password (required when the account has one).
    pub current_password: Option<String>,
    /// The new password.
    pub new_password: String,
    /// The current token, kept when sessions are invalidated.
    pub current: CurrentToken,
    /// The request context.
    pub context: SessionContext,
}

/// An invitation to create (PHP `InvitationData`).
#[derive(Debug, Clone, Default)]
pub struct InvitationData {
    /// The invitee's email.
    pub email: String,
    /// The host payload.
    pub payload: Map<String, Value>,
    /// Who invites.
    pub invited_by: Option<ModelRef>,
    /// The mail locale.
    pub locale: Option<String>,
    /// The lifetime in seconds (the guard's default when `None`).
    pub ttl: Option<i64>,
    /// Whether to send the mail now.
    pub send: bool,
    /// Whether to revoke the pending invitations of the email first (the guard's
    /// `invitations.replace_pending` when `None`).
    pub replace_pending: Option<bool>,
}

impl InvitationData {
    /// An invitation for `email`, sent at once.
    #[must_use]
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            send: true,
            ..Self::default()
        }
    }

    /// Sets the payload.
    #[must_use]
    pub fn payload(mut self, payload: Map<String, Value>) -> Self {
        self.payload = payload;
        self
    }

    /// Sets the inviter.
    #[must_use]
    pub fn invited_by(mut self, inviter: ModelRef) -> Self {
        self.invited_by = Some(inviter);
        self
    }

    /// Sets the locale.
    #[must_use]
    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    /// Sets the lifetime in seconds.
    #[must_use]
    pub fn ttl(mut self, seconds: i64) -> Self {
        self.ttl = Some(seconds);
        self
    }

    /// Whether to send the mail now.
    #[must_use]
    pub fn send(mut self, send: bool) -> Self {
        self.send = send;
        self
    }

    /// Whether to revoke the pending invitations of the email first.
    #[must_use]
    pub fn replace_pending(mut self, replace: bool) -> Self {
        self.replace_pending = Some(replace);
        self
    }
}

/// An invitation with its plaintext token and link (PHP `InvitationLink`).
#[derive(Clone)]
pub struct InvitationLink {
    /// The invitation.
    pub invitation: crate::models::Invitation,
    /// The plaintext token.
    pub token: String,
    /// The link.
    pub url: String,
}

impl fmt::Debug for InvitationLink {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InvitationLink")
            .field("invitation", &self.invitation.id)
            .field("token", &REDACTED)
            .field("url", &REDACTED)
            .finish()
    }
}

/// An invitation acceptance (PHP `AcceptInvitationData`).
pub struct AcceptInvitationData {
    /// The invitation token.
    pub token: String,
    /// The password.
    pub password: Option<String>,
    /// The request context.
    pub context: SessionContext,
    /// Host attributes.
    pub attributes: Map<String, Value>,
    /// The email the invitee typed.
    pub email: Option<String>,
}

/// A locale / timezone update (PHP `LocaleData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleData {
    /// The locale.
    pub locale: Option<String>,
    /// The timezone.
    pub timezone: Option<String>,
    /// Whether the locale is written.
    pub updates_locale: bool,
    /// Whether the timezone is written.
    pub updates_timezone: bool,
}

/// A password reset (PHP `PasswordResetData`).
pub struct PasswordResetData {
    /// The reset token.
    pub token: String,
    /// The new password.
    pub password: String,
    /// The request context.
    pub context: SessionContext,
}

/// A re-authentication attempt (PHP `ReauthenticationData`).
pub struct ReauthenticationData {
    /// The method.
    pub method: ReauthenticationMethod,
    /// The current token.
    pub current: CurrentToken,
    /// The request context.
    pub context: SessionContext,
    /// The password.
    pub password: Option<String>,
    /// The code.
    pub code: Option<String>,
    /// A passkey assertion.
    pub assertion: Option<AuthenticationResponse>,
}

/// A proof of a recent re-authentication (PHP `ReauthenticationProof`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReauthenticationProof {
    /// The method.
    pub method: ReauthenticationMethod,
    /// When it passed.
    pub at: Timestamp,
}

/// Fresh recovery codes, with tokens when sessions were invalidated (PHP `RecoveryCodesData`).
#[derive(Clone)]
pub struct RecoveryCodesData {
    /// The codes, shown once.
    pub codes: Vec<String>,
    /// Fresh tokens for this session.
    pub tokens: Option<TokenPair>,
}

/// A passkey registered, with tokens when sessions were invalidated (PHP `RegisteredPasskeyData`).
#[derive(Debug, Clone)]
pub struct RegisteredPasskeyData {
    /// The passkey.
    pub passkey: Passkey,
    /// Fresh tokens for this session.
    pub tokens: Option<TokenPair>,
}

/// A risk assessment (PHP `RiskAssessment`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RiskAssessment {
    /// The level.
    pub level: RiskLevel,
    /// The signals behind it.
    pub signals: Vec<String>,
}

// `RiskLevel` comes from `string_enum!`, which derives no `Default`.
#[allow(clippy::derivable_impls, reason = "the enum is generated by a macro")]
impl Default for RiskLevel {
    fn default() -> Self {
        Self::Low
    }
}

/// What a risk assessor sees (PHP `LoginRiskContext`).
pub struct LoginRiskContext<'a> {
    /// The guard.
    pub guard: &'a str,
    /// The account.
    pub account: &'a dyn AuthAccount,
    /// The first factor.
    pub method: LoginMethod,
    /// The request context.
    pub context: &'a SessionContext,
    /// Whether the device is new.
    pub new_device: bool,
}

/// One session of an account (PHP `SessionData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionData {
    /// The session id.
    pub id: String,
    /// The device name.
    pub device_name: Option<String>,
    /// The IP address.
    pub ip_address: Option<String>,
    /// The user agent.
    pub user_agent: Option<String>,
    /// The browser.
    pub browser: Option<String>,
    /// The operating system.
    pub os: Option<String>,
    /// The device type.
    pub device_type: Option<String>,
    /// The country.
    pub country: Option<String>,
    /// The city.
    pub city: Option<String>,
    /// The `amr` values.
    pub auth_methods: Vec<String>,
    /// When it began.
    pub started_at: Timestamp,
    /// When it was last refreshed.
    pub last_used_at: Timestamp,
    /// When it expires.
    pub expires_at: Timestamp,
    /// Whether it is the current one.
    pub current: bool,
}

/// A two-factor enrolment started (PHP `TwoFactorSetupData`).
#[derive(Clone)]
pub struct TwoFactorSetupData {
    /// The base32 secret.
    pub secret: String,
    /// The `otpauth://` URI.
    pub provisioning_uri: String,
    /// The QR code SVG.
    pub qr_svg: Option<String>,
    /// The recovery codes.
    pub recovery_codes: Vec<String>,
    /// The issuer.
    pub issuer: String,
}

impl fmt::Debug for TwoFactorSetupData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TwoFactorSetupData")
            .field("secret", &REDACTED)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// The two-factor state of an account (PHP `TwoFactorStatusData`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwoFactorStatusData {
    /// Whether a confirmed enrolment is active.
    pub enabled: bool,
    /// Whether an enrolment waits for confirmation.
    pub pending: bool,
    /// Recovery codes left.
    pub recovery_codes_remaining: i64,
    /// The guard's mode.
    pub mode: TwoFactorMode,
}

/// An email verification (PHP `VerificationData`).
pub struct VerificationData {
    /// The link token or the code.
    pub token: String,
    /// The email (code channel).
    pub email: Option<String>,
    /// The request context.
    pub context: SessionContext,
}

/// What a prune removed (PHP `PruneReport`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneReport {
    /// Challenges.
    pub challenges: u64,
    /// One-time tokens.
    pub one_time_tokens: u64,
    /// Invitations.
    pub invitations: u64,
    /// Login activity rows.
    pub activities: u64,
}

impl PruneReport {
    /// Every row removed.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.challenges + self.one_time_tokens + self.invitations + self.activities
    }
}

/// What an invalidation did (PHP `InvalidationResult`).
#[derive(Debug, Clone)]
pub struct InvalidationResult {
    /// The scope applied.
    pub scope: InvalidationScope,
    /// Sessions revoked.
    pub revoked: u64,
    /// Fresh tokens for the kept session.
    pub tokens: Option<TokenPair>,
}

/// A login activity to record (PHP `LoginActivityData`).
pub struct LoginActivityData<'a> {
    /// The guard.
    pub guard: &'a str,
    /// The type.
    pub kind: crate::enums::ActivityType,
    /// The outcome.
    pub outcome: crate::enums::ActivityOutcome,
    /// The request context.
    pub context: &'a SessionContext,
    /// The method.
    pub method: Option<String>,
    /// The reason.
    pub reason: Option<String>,
    /// The account.
    pub account: Option<&'a dyn AuthAccount>,
    /// The identifier typed.
    pub identifier: Option<&'a str>,
    /// The session id.
    pub session_id: Option<String>,
    /// The challenge id.
    pub challenge_id: Option<i64>,
    /// Whether the device is new.
    pub new_device: bool,
}

impl<'a> LoginActivityData<'a> {
    /// An activity row.
    #[must_use]
    pub fn new(
        guard: &'a str,
        kind: crate::enums::ActivityType,
        outcome: crate::enums::ActivityOutcome,
        context: &'a SessionContext,
    ) -> Self {
        Self {
            guard,
            kind,
            outcome,
            context,
            method: None,
            reason: None,
            account: None,
            identifier: None,
            session_id: None,
            challenge_id: None,
            new_device: false,
        }
    }

    /// Sets the method.
    #[must_use]
    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }

    /// Sets the reason.
    #[must_use]
    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Sets the account.
    #[must_use]
    pub fn account(mut self, account: Option<&'a dyn AuthAccount>) -> Self {
        self.account = account;
        self
    }

    /// Sets the identifier.
    #[must_use]
    pub fn identifier(mut self, identifier: Option<&'a str>) -> Self {
        self.identifier = identifier;
        self
    }

    /// Sets the session id.
    #[must_use]
    pub fn session_id(mut self, session_id: Option<String>) -> Self {
        self.session_id = session_id;
        self
    }

    /// Sets the challenge id.
    #[must_use]
    pub fn challenge_id(mut self, challenge_id: Option<i64>) -> Self {
        self.challenge_id = challenge_id;
        self
    }

    /// Sets whether the device is new.
    #[must_use]
    pub fn new_device(mut self, new_device: bool) -> Self {
        self.new_device = new_device;
        self
    }
}

/// A password login's credentials (PHP `PasswordCredentials`).
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordCredentials {
    /// What the account typed to identify itself.
    pub identifier: String,
    /// The password.
    pub password: String,
}

impl PasswordCredentials {
    /// Credentials of `identifier` and `password`.
    pub fn new(identifier: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            identifier: identifier.into(),
            password: password.into(),
        }
    }
}

impl fmt::Debug for PasswordCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordCredentials")
            .field("identifier", &self.identifier)
            .field("password", &REDACTED)
            .finish()
    }
}

/// A requested email change (PHP `EmailChangeData`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailChangeData {
    /// The new address.
    pub new_email: String,
    /// The signed-in token (for the re-authentication check).
    pub current: Option<CurrentToken>,
    /// The request context.
    pub context: SessionContext,
}

/// A one-time secret just issued (PHP `IssuedSecret`): the row plus the plain token or code.
#[derive(Clone)]
pub struct IssuedSecret {
    /// The stored row.
    pub record: crate::models::OneTimeToken,
    /// The plain link token.
    pub token: Option<String>,
    /// The plain code.
    pub code: Option<String>,
}

impl fmt::Debug for IssuedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IssuedSecret")
            .field("record", &self.record.id)
            .field("token", &self.token.as_ref().map(|_| REDACTED))
            .field("code", &self.code.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// A one-time secret redeemed (PHP `RedeemedSecret`).
pub struct RedeemedSecret {
    /// The consumed row.
    pub record: crate::models::OneTimeToken,
    /// Its account.
    pub account: Box<dyn AuthAccount>,
}
