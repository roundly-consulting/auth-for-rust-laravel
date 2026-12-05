//! The package's closed sets, with the PHP twin's values.

use enums_for_rust_laravel::Helpers;
use laravel::prelude::*;
use serde::{Deserialize, Serialize};

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $value:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Enum, Helpers)]
        pub enum $name {
            $(
                #[doc = concat!("`", $value, "`")]
                #[serde(rename = $value)]
                $variant,
            )+
        }

        impl $name {
            /// Every case, in the PHP twin's order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The stored value.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $value,)+
                }
            }

            /// The case of a stored value, `None` for an unknown one.
            #[must_use]
            pub fn parse(value: &str) -> Option<Self> {
                match value {
                    $($value => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl std::str::FromStr for $name {
            type Err = package_toolkit_for_rust_laravel::config::ConfigValueError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::parse(value.trim()).ok_or_else(|| {
                    package_toolkit_for_rust_laravel::config::ConfigValueError(format!(
                        "Unsupported value \"{value}\"; expected {}.",
                        [$($value),+].join(", ")
                    ))
                })
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self::parse(value.trim()).unwrap_or(Self::ALL[0])
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.as_str())
            }
        }
    };
}

string_enum! {
    /// What a login activity row ended in.
    ActivityOutcome {
        Succeeded = "succeeded",
        FailedCredentials = "failed_credentials",
        FailedFactor = "failed_factor",
        FailedToken = "failed_token",
        Throttled = "throttled",
        Locked = "locked",
        Disabled = "disabled",
        Unverified = "unverified",
        Denied = "denied",
        FingerprintMismatch = "fingerprint_mismatch",
        Expired = "expired",
        Replayed = "replayed",
        Challenged = "challenged",
    }
}

string_enum! {
    /// What a login activity row records.
    ActivityType {
        PasswordLogin = "password_login",
        MagicLinkRequest = "magic_link_request",
        MagicLinkLogin = "magic_link_login",
        EmailOtpRequest = "email_otp_request",
        EmailOtpLogin = "email_otp_login",
        PasskeyLogin = "passkey_login",
        ChallengeStep = "challenge_step",
        Registration = "registration",
        InvitationAccepted = "invitation_accepted",
        PasswordResetRequest = "password_reset_request",
        PasswordReset = "password_reset",
        Reauthentication = "reauthentication",
        Refresh = "refresh",
        Logout = "logout",
    }
}

string_enum! {
    /// An RFC 8176 `amr` value.
    AuthMethodReference {
        Pwd = "pwd",
        Otp = "otp",
        Email = "email",
        Hwk = "hwk",
        User = "user",
        Mfa = "mfa",
    }
}

string_enum! {
    /// A step a login challenge still requires.
    ChallengeStep {
        SecondFactor = "second_factor",
        Passkey = "passkey",
        EnrolTwoFactor = "enrol_two_factor",
        EnrolPasskey = "enrol_passkey",
    }
}

string_enum! {
    /// How strictly a guard requires a verified email address.
    EmailVerificationMode {
        Off = "off",
        Optional = "optional",
        RequiredForActions = "required_for_actions",
        RequiredForLogin = "required_for_login",
    }
}

string_enum! {
    /// A method that satisfies a challenge step.
    FactorMethod {
        Totp = "totp",
        RecoveryCode = "recovery_code",
        Passkey = "passkey",
        TotpEnrolment = "totp_enrolment",
        PasskeyEnrolment = "passkey_enrolment",
    }
}

string_enum! {
    /// How login activity stores the typed identifier.
    IdentifierStorage {
        Plain = "plain",
        Hash = "hash",
        None = "none",
    }
}

string_enum! {
    /// Why an account's tokens were invalidated.
    InvalidationReason {
        PasswordChanged = "password_changed",
        PasswordReset = "password_reset",
        EmailChanged = "email_changed",
        TwoFactorChanged = "two_factor_changed",
        PasskeyChanged = "passkey_changed",
        AccountDisabled = "account_disabled",
        Logout = "logout",
        Security = "security",
    }
}

string_enum! {
    /// Which sessions a credential change ends.
    InvalidationScope {
        None = "none",
        Others = "others",
        All = "all",
    }
}

string_enum! {
    /// Where an invitation is in its lifecycle.
    InvitationStatus {
        Pending = "pending",
        Accepted = "accepted",
        Revoked = "revoked",
        Expired = "expired",
    }
}

string_enum! {
    /// How a login started.
    LoginMethod {
        Password = "password",
        MagicLink = "magic_link",
        EmailOtp = "email_otp",
        Passkey = "passkey",
        Invitation = "invitation",
        Registration = "registration",
        PasswordReset = "password_reset",
        Host = "host",
    }
}

string_enum! {
    /// The outcome of a login request.
    LoginStatus {
        Authenticated = "authenticated",
        ChallengeRequired = "challenge",
    }
}

string_enum! {
    /// What a logout ends.
    LogoutScope {
        Current = "current",
        Session = "session",
        Others = "others",
        Everywhere = "everywhere",
    }
}

string_enum! {
    /// How a guard delivers its notifications.
    NotificationDelivery {
        Sync = "sync",
        AfterResponse = "after_response",
        Queue = "queue",
    }
}

string_enum! {
    /// Every notification the package can send.
    NotificationType {
        MagicLink = "magic_link",
        EmailOtp = "email_otp",
        VerifyEmail = "verify_email",
        ResetPassword = "reset_password",
        PasswordChanged = "password_changed",
        EmailChangeConfirmation = "email_change_confirmation",
        EmailChangeRequested = "email_change_requested",
        EmailChanged = "email_changed",
        AccountExists = "account_exists",
        Invitation = "invitation",
        NewDevice = "new_device",
        TwoFactorEnabled = "two_factor_enabled",
        TwoFactorDisabled = "two_factor_disabled",
        RecoveryCodeUsed = "recovery_code_used",
        PasskeyAdded = "passkey_added",
        PasskeyRemoved = "passkey_removed",
        AccountLocked = "account_locked",
        RefreshTokenReuse = "refresh_token_reuse",
        SignInBlocked = "sign_in_blocked",
        UnusualSignIn = "unusual_sign_in",
    }
}

string_enum! {
    /// What a one-time token is for.
    OneTimeTokenPurpose {
        MagicLink = "magic_link",
        EmailOtp = "email_otp",
        EmailVerification = "email_verification",
        PasswordReset = "password_reset",
        EmailChange = "email_change",
        Reauthentication = "reauthentication",
    }
}

string_enum! {
    /// Whether a guard offers passkeys.
    PasskeyMode {
        Off = "off",
        Optional = "optional",
        Required = "required",
    }
}

string_enum! {
    /// Whether a passkey may (or must) serve as the second factor.
    PasskeySecondFactor {
        Off = "off",
        Allowed = "allowed",
        RequiredWhenEnrolled = "required_when_enrolled",
        Required = "required",
    }
}

string_enum! {
    /// A way to confirm the identity again.
    ReauthenticationMethod {
        Password = "password",
        Totp = "totp",
        RecoveryCode = "recovery_code",
        Passkey = "passkey",
        EmailOtp = "email_otp",
    }
}

string_enum! {
    /// Who may register.
    RegistrationMode {
        Open = "open",
        InviteOnly = "invite_only",
        Closed = "closed",
    }
}

string_enum! {
    /// The outcome of a registration.
    RegistrationStatus {
        Authenticated = "authenticated",
        VerificationRequired = "verification_required",
        Accepted = "accepted",
    }
}

string_enum! {
    /// How risky a login looks.
    RiskLevel {
        Low = "low",
        Elevated = "elevated",
        High = "high",
    }
}

string_enum! {
    /// What a guard does at a risk level.
    RiskReaction {
        Allow = "allow",
        Notify = "notify",
        RequireSecondFactor = "require_second_factor",
        Deny = "deny",
    }
}

string_enum! {
    /// An action that may require a recent re-authentication.
    SensitiveAction {
        EnableTwoFactor = "enable_two_factor",
        DisableTwoFactor = "disable_two_factor",
        RegenerateRecoveryCodes = "regenerate_recovery_codes",
        RegisterPasskey = "register_passkey",
        RemovePasskey = "remove_passkey",
        ChangeEmail = "change_email",
        SetPassword = "set_password",
        LogoutEverywhere = "logout_everywhere",
    }
}

string_enum! {
    /// A rate-limit bucket.
    ThrottleKind {
        Login = "login",
        LoginIp = "login_ip",
        LoginAccount = "login_account",
        EmailRequest = "email_request",
        EmailRequestIp = "email_request_ip",
        EmailRequestAccount = "email_request_account",
        Refresh = "refresh",
        Registration = "registration",
        Verification = "verification",
        Reauthentication = "reauthentication",
    }
}

string_enum! {
    /// Whether a guard offers (or requires) TOTP.
    TwoFactorMode {
        Off = "off",
        Optional = "optional",
        Required = "required",
    }
}

string_enum! {
    /// A frontend URL the package mails.
    UrlKind {
        MagicLink = "magic_link",
        VerifyEmail = "verify_email",
        ResetPassword = "reset_password",
        ConfirmEmailChange = "confirm_email_change",
        Invitation = "invitation",
    }
}

string_enum! {
    /// How an email address is verified.
    VerificationChannel {
        Link = "link",
        Code = "code",
    }
}

string_enum! {
    /// How a guard normalizes identifiers.
    IdentifierNormalization {
        Lowercase = "lowercase",
        None = "none",
    }
}

string_enum! {
    /// How a risk denial answers.
    DenyResponse {
        Uniform = "uniform",
        Explicit = "explicit",
    }
}

impl NotificationType {
    /// A type someone other than the account can cause through host code: with an actor it
    /// renders `notifications.<type>.by_actor.*`.
    #[must_use]
    pub fn actor_aware(self) -> bool {
        matches!(
            self,
            Self::PasswordChanged | Self::TwoFactorDisabled | Self::PasskeyRemoved | Self::AccountLocked
        )
    }
}

impl AuthMethodReference {
    /// The distinct values, in order (PHP `toValues`).
    #[must_use]
    pub fn to_values(methods: &[Self]) -> Vec<String> {
        let mut values: Vec<String> = Vec::new();
        for method in methods {
            if !values.iter().any(|value| value == method.as_str()) {
                values.push(method.as_str().to_owned());
            }
        }
        values
    }

    /// Whether the methods prove a second factor (`mfa` or `hwk`).
    #[must_use]
    pub fn proves_second_factor(methods: &[Self]) -> bool {
        methods.contains(&Self::Mfa) || methods.contains(&Self::Hwk)
    }

    /// The known, distinct methods of a stored JSON list (PHP `fromValues`).
    #[must_use]
    pub fn from_values(values: Option<&serde_json::Value>) -> Vec<Self> {
        let mut methods = Vec::new();
        if let Some(serde_json::Value::Array(values)) = values {
            for value in values {
                if let Some(method) = value.as_str().and_then(Self::parse)
                    && !methods.contains(&method)
                {
                    methods.push(method);
                }
            }
        }
        methods
    }
}

impl ChallengeStep {
    /// Whether the step enrols a factor.
    #[must_use]
    pub fn is_enrolment(self) -> bool {
        matches!(self, Self::EnrolTwoFactor | Self::EnrolPasskey)
    }
}

impl InvalidationReason {
    /// The refresh-token revocation reason the invalidation records.
    #[must_use]
    pub fn revocation_reason(self) -> refresh_tokens_for_rust_laravel::RevocationReason {
        use refresh_tokens_for_rust_laravel::RevocationReason;
        match self {
            Self::AccountDisabled => RevocationReason::AccountDisabled,
            Self::Logout => RevocationReason::LogoutAll,
            Self::Security => RevocationReason::Security,
            _ => RevocationReason::CredentialsChanged,
        }
    }

    /// Whether the invalidation always voids the account's pending one-time tokens.
    #[must_use]
    pub fn always_invalidates_one_time_tokens(self) -> bool {
        matches!(self, Self::PasswordReset | Self::AccountDisabled | Self::EmailChanged)
    }
}

impl LoginMethod {
    /// The activity type a login by this method records.
    #[must_use]
    pub fn activity_type(self) -> ActivityType {
        match self {
            Self::Password | Self::Host => ActivityType::PasswordLogin,
            Self::MagicLink => ActivityType::MagicLinkLogin,
            Self::EmailOtp => ActivityType::EmailOtpLogin,
            Self::Passkey => ActivityType::PasskeyLogin,
            Self::Invitation => ActivityType::InvitationAccepted,
            Self::Registration => ActivityType::Registration,
            Self::PasswordReset => ActivityType::PasswordReset,
        }
    }
}

impl OneTimeTokenPurpose {
    /// The purposes whose tokens act as credentials (voided when credentials change).
    pub const CREDENTIAL_PURPOSES: &'static [Self] = &[
        Self::MagicLink,
        Self::EmailOtp,
        Self::PasswordReset,
        Self::Reauthentication,
        Self::EmailChange,
    ];
}

impl ReauthenticationMethod {
    /// Whether the method proves a second factor.
    #[must_use]
    pub fn is_second_factor(self) -> bool {
        matches!(self, Self::Totp | Self::RecoveryCode | Self::Passkey)
    }
}
