//! The package's settings: the global section read from the environment with the PHP twin's
//! names, and the typed per-guard settings (PHP's `authentication.defaults` merged with
//! `authentication.guards.<name>`).

use laravel::config::Section;
use laravel::context::Context;
use package_toolkit_for_rust_laravel::config::Secret;

use crate::enums::{
    DenyResponse, EmailVerificationMode, IdentifierNormalization, IdentifierStorage, InvalidationReason,
    InvalidationScope, LoginMethod, NotificationDelivery, OneTimeTokenPurpose, PasskeyMode, PasskeySecondFactor,
    ReauthenticationMethod, RegistrationMode, RiskLevel, RiskReaction, SensitiveAction, ThrottleKind, TwoFactorMode,
    UrlKind, VerificationChannel,
};

/// The global settings, plus the environment defaults every guard starts from.
#[derive(Clone, Debug, Section)]
#[allow(clippy::struct_excessive_bools, reason = "the PHP config keys")]
pub struct AuthenticationConfig {
    /// The default guard (`AUTHENTICATION_GUARD`, blank = `users`).
    #[env("AUTHENTICATION_GUARD", default = "users")]
    pub default: String,
    /// The key of every keyed secret (`AUTHENTICATION_HASH_KEY`); unset derives one from
    /// `APP_KEY`.
    #[env("AUTHENTICATION_HASH_KEY")]
    pub hash_key: Option<Secret>,
    /// The cache store of re-authentication markers (`AUTHENTICATION_REAUTH_STORE`, unset =
    /// the default store).
    #[env("AUTHENTICATION_REAUTH_STORE")]
    pub reauthentication_store: Option<String>,
    /// The key type of every guard's account model (`AUTHENTICATION_KEY_TYPE`: `bigint`, `uuid` or
    /// `ulid`); it must name the type the build stores, see [`AccountKey`](crate::AccountKey).
    #[env("AUTHENTICATION_KEY_TYPE", default = "bigint")]
    pub key_type: String,
    /// Whether the package runs its own migrations (`AUTHENTICATION_RUN_MIGRATIONS`).
    #[env("AUTHENTICATION_RUN_MIGRATIONS", default = true)]
    pub run_migrations: bool,
    /// `login.password` (`AUTHENTICATION_LOGIN_PASSWORD`).
    #[env("AUTHENTICATION_LOGIN_PASSWORD", default = true)]
    pub login_password: bool,
    /// `login.magic_link` (`AUTHENTICATION_LOGIN_MAGIC_LINK`).
    #[env("AUTHENTICATION_LOGIN_MAGIC_LINK", default = false)]
    pub login_magic_link: bool,
    /// `login.email_otp` (`AUTHENTICATION_LOGIN_EMAIL_OTP`).
    #[env("AUTHENTICATION_LOGIN_EMAIL_OTP", default = false)]
    pub login_email_otp: bool,
    /// `login.passkey` (`AUTHENTICATION_LOGIN_PASSKEY`).
    #[env("AUTHENTICATION_LOGIN_PASSKEY", default = false)]
    pub login_passkey: bool,
    /// `two_factor.mode` (`AUTHENTICATION_TWO_FACTOR`).
    #[env("AUTHENTICATION_TWO_FACTOR", default = "optional")]
    pub two_factor: TwoFactorMode,
    /// `passkeys.mode` (`AUTHENTICATION_PASSKEYS`).
    #[env("AUTHENTICATION_PASSKEYS", default = "optional")]
    pub passkeys: PasskeyMode,
    /// `registration.mode` (`AUTHENTICATION_REGISTRATION`).
    #[env("AUTHENTICATION_REGISTRATION", default = "closed")]
    pub registration: RegistrationMode,
    /// `verification.mode` (`AUTHENTICATION_VERIFICATION`).
    #[env("AUTHENTICATION_VERIFICATION", default = "optional")]
    pub verification: EmailVerificationMode,
    /// `passwords.policy.uncompromised.enabled` (`AUTHENTICATION_PASSWORD_BREACH_CHECK`).
    #[env("AUTHENTICATION_PASSWORD_BREACH_CHECK", default = false)]
    pub password_breach_check: bool,
    /// `notifications.delivery` (`AUTHENTICATION_NOTIFICATION_DELIVERY`).
    #[env("AUTHENTICATION_NOTIFICATION_DELIVERY", default = "after_response")]
    pub notification_delivery: NotificationDelivery,
    /// `notifications.connection` (`AUTHENTICATION_NOTIFICATION_CONNECTION`).
    #[env("AUTHENTICATION_NOTIFICATION_CONNECTION")]
    pub notification_connection: Option<String>,
    /// `notifications.queue` (`AUTHENTICATION_NOTIFICATION_QUEUE`).
    #[env("AUTHENTICATION_NOTIFICATION_QUEUE")]
    pub notification_queue: Option<String>,
    /// `notifications.frontend_url` (`AUTHENTICATION_FRONTEND_URL`).
    #[env("AUTHENTICATION_FRONTEND_URL")]
    pub frontend_url: Option<String>,
    /// `notifications.urls.magic_link` (`AUTHENTICATION_URL_MAGIC_LINK`).
    #[env("AUTHENTICATION_URL_MAGIC_LINK")]
    pub url_magic_link: Option<String>,
    /// `notifications.urls.verify_email` (`AUTHENTICATION_URL_VERIFY_EMAIL`).
    #[env("AUTHENTICATION_URL_VERIFY_EMAIL")]
    pub url_verify_email: Option<String>,
    /// `notifications.urls.reset_password` (`AUTHENTICATION_URL_RESET_PASSWORD`).
    #[env("AUTHENTICATION_URL_RESET_PASSWORD")]
    pub url_reset_password: Option<String>,
    /// `notifications.urls.confirm_email_change` (`AUTHENTICATION_URL_CONFIRM_EMAIL_CHANGE`).
    #[env("AUTHENTICATION_URL_CONFIRM_EMAIL_CHANGE")]
    pub url_confirm_email_change: Option<String>,
    /// `notifications.urls.invitation` (`AUTHENTICATION_URL_INVITATION`).
    #[env("AUTHENTICATION_URL_INVITATION")]
    pub url_invitation: Option<String>,
}

impl AuthenticationConfig {
    /// The section of the running application, `None` outside one (never a panic).
    #[must_use]
    pub fn current() -> Option<Self> {
        Context::current().and_then(|_| laravel::config().get::<Self>().cloned())
    }

    /// The default guard's name (blank is `users`, as PHP reads it).
    #[must_use]
    pub fn default_guard(&self) -> &str {
        let name = self.default.trim();
        if name.is_empty() { "users" } else { name }
    }

    /// The settings every guard starts from: PHP's defaults with the environment applied.
    #[must_use]
    pub fn guard_defaults(&self) -> GuardSettings {
        let mut settings = GuardSettings::default();
        settings.login.password = self.login_password;
        settings.login.magic_link = self.login_magic_link;
        settings.login.email_otp = self.login_email_otp;
        settings.login.passkey = self.login_passkey;
        settings.two_factor.mode = self.two_factor;
        settings.passkeys.mode = self.passkeys;
        settings.registration.mode = self.registration;
        settings.verification.mode = self.verification;
        settings.passwords.policy.uncompromised.enabled = self.password_breach_check;
        settings.notifications.delivery = self.notification_delivery;
        settings.notifications.connection = non_blank(self.notification_connection.as_deref());
        settings.notifications.queue = non_blank(self.notification_queue.as_deref());
        settings.notifications.frontend_url = non_blank(self.frontend_url.as_deref());
        let urls = &mut settings.notifications.urls;
        for (target, value) in [
            (&mut urls.magic_link, &self.url_magic_link),
            (&mut urls.verify_email, &self.url_verify_email),
            (&mut urls.reset_password, &self.url_reset_password),
            (&mut urls.confirm_email_change, &self.url_confirm_email_change),
            (&mut urls.invitation, &self.url_invitation),
        ] {
            if let Some(value) = non_blank(value.as_deref()) {
                *target = value;
            }
        }
        settings
    }
}

fn non_blank(value: Option<&str>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty()).map(str::to_owned)
}

/// A rate limit: at most `max` attempts per `decay` seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThrottleLimit {
    /// The attempts allowed in a window.
    pub max: i64,
    /// The window, in seconds.
    pub decay: i64,
}

impl ThrottleLimit {
    /// `max` attempts per `decay` seconds.
    #[must_use]
    pub const fn new(max: i64, decay: i64) -> Self {
        Self { max, decay }
    }
}

/// Every per-guard setting, with the PHP twin's defaults (`Default`). Override them per guard in
/// [`AuthGuard::configure`](crate::AuthGuard::configure).
#[derive(Clone, Debug, PartialEq)]
#[allow(missing_docs, reason = "each field is the PHP key of the same name")]
pub struct GuardSettings {
    /// The `jwt` guard this guard authenticates requests with (`None` = the guard's name).
    pub jwt_guard: Option<String>,
    pub identifier: IdentifierSettings,
    pub login: LoginSettings,
    pub challenge: ChallengeSettings,
    pub two_factor: TwoFactorSettings,
    pub passkeys: PasskeySettings,
    pub tokens: TokenSettings,
    pub sessions: SessionSettings,
    pub invalidation: InvalidationSettings,
    pub registration: RegistrationSettings,
    pub invitations: InvitationSettings,
    pub verification: VerificationSettings,
    pub email_change: EmailChangeSettings,
    pub magic_link: MagicLinkSettings,
    pub email_otp: EmailOtpSettings,
    pub passwords: PasswordSettings,
    pub throttle: ThrottleSettings,
    pub lockout: LockoutSettings,
    pub reauthentication: ReauthenticationSettings,
    pub activity: ActivitySettings,
    pub risk: RiskSettings,
    pub locale: LocaleSettings,
    pub notifications: NotificationSettings,
    pub routes: RouteSettings,
}

/// `identifier.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct IdentifierSettings {
    /// Columns accepted as the login identifier, tried in order.
    pub columns: Vec<String>,
    pub email_column: String,
    pub normalize: IdentifierNormalization,
    pub case_insensitive_lookup: bool,
}

/// `login.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
#[allow(clippy::struct_excessive_bools, reason = "the PHP config keys")]
pub struct LoginSettings {
    pub password: bool,
    pub magic_link: bool,
    pub email_otp: bool,
    pub passkey: bool,
    pub reveal_account_state: bool,
}

/// `challenge.bind.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct ChallengeBinding {
    pub user_agent: bool,
    pub ip: bool,
    pub device_header: bool,
}

/// `challenge.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct ChallengeSettings {
    pub ttl: i64,
    pub enrolment_ttl: i64,
    pub max_attempts: i64,
    pub allow_enrolment: bool,
    pub enrolment_requires_verified_email: bool,
    pub bind: ChallengeBinding,
    pub max_active_per_account: i64,
}

/// `two_factor.qr.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct QrSettings {
    pub enabled: bool,
    pub size: i64,
}

/// `two_factor.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct TwoFactorSettings {
    pub mode: TwoFactorMode,
    pub after_email_login: bool,
    pub required_with_passkey: bool,
    pub passkey_satisfies_required: bool,
    pub issuer: Option<String>,
    pub qr: QrSettings,
}

/// `passkeys.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct PasskeySettings {
    pub mode: PasskeyMode,
    pub second_factor: PasskeySecondFactor,
    pub satisfies_mfa: bool,
}

/// `tokens.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct TokenSettings {
    /// Seconds; `None` takes `JWT_TTL`.
    pub access_ttl: Option<i64>,
    pub refresh_ttl: i64,
    /// Seconds; 0 = no cap.
    pub refresh_absolute_ttl: i64,
    pub include_email: bool,
}

/// `sessions.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SessionSettings {
    /// The cap on active sessions; the oldest above it are revoked.
    pub max_active: Option<i64>,
}

/// `invalidation.*`: which sessions a credential change ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct InvalidationSettings {
    pub password_changed: InvalidationScope,
    pub password_reset: InvalidationScope,
    pub email_changed: InvalidationScope,
    pub two_factor_changed: InvalidationScope,
    pub passkey_changed: InvalidationScope,
}

/// `registration.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct RegistrationSettings {
    pub mode: RegistrationMode,
    pub require_password: bool,
    pub login_after: bool,
    pub uniform_response: bool,
}

/// `invitations.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
#[allow(clippy::struct_excessive_bools, reason = "the PHP config keys")]
pub struct InvitationSettings {
    pub enabled: bool,
    pub ttl: i64,
    pub lock_email: bool,
    pub reject_other_email: bool,
    pub replace_pending: bool,
    pub allow_existing_email: bool,
    pub resend_cooldown: i64,
    pub max_sends: i64,
    pub preview_payload_keys: Vec<String>,
    pub mail_payload_keys: Vec<String>,
    pub distinct_errors: bool,
}

/// `verification.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct VerificationSettings {
    pub mode: EmailVerificationMode,
    pub channel: VerificationChannel,
    pub ttl: i64,
    pub code_length: i64,
    pub max_attempts: i64,
    pub resend_decay: i64,
    pub verify_on_email_login: bool,
    pub secure_on_email_login: bool,
}

/// `email_change.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct EmailChangeSettings {
    pub enabled: bool,
    pub ttl: i64,
    pub notify_old: bool,
    pub require_reauthentication: bool,
}

/// `magic_link.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct MagicLinkSettings {
    pub ttl: i64,
    pub same_device: bool,
}

/// `email_otp.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct EmailOtpSettings {
    pub ttl: i64,
    pub length: i64,
    pub max_attempts: i64,
}

/// `passwords.reset.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct PasswordResetSettings {
    pub enabled: bool,
    pub ttl: i64,
    pub login_after: bool,
}

/// `passwords.policy.uncompromised.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct BreachCheckSettings {
    pub enabled: bool,
    pub threshold: i64,
    pub timeout: i64,
    pub fail_closed: bool,
}

/// `passwords.policy.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
#[allow(clippy::struct_excessive_bools, reason = "the PHP config keys")]
pub struct PasswordPolicySettings {
    pub min: i64,
    pub max: i64,
    pub letters: bool,
    pub mixed_case: bool,
    pub numbers: bool,
    pub symbols: bool,
    pub not_identifier: bool,
    pub uncompromised: BreachCheckSettings,
}

/// `passwords.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct PasswordSettings {
    pub reset: PasswordResetSettings,
    /// `passwords.change.enabled`.
    pub change_enabled: bool,
    pub rehash_on_login: bool,
    pub policy: PasswordPolicySettings,
}

/// `throttle.*`: max attempts / decay seconds per bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct ThrottleSettings {
    pub login: ThrottleLimit,
    pub login_ip: ThrottleLimit,
    pub login_account: ThrottleLimit,
    pub email_request: ThrottleLimit,
    pub email_request_ip: ThrottleLimit,
    pub email_request_account: ThrottleLimit,
    pub refresh: ThrottleLimit,
    pub registration: ThrottleLimit,
    pub verification: ThrottleLimit,
    pub reauthentication: ThrottleLimit,
}

/// `lockout.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct LockoutSettings {
    pub enabled: bool,
    pub threshold: i64,
    pub duration: i64,
    pub reset_unlocks: bool,
}

/// `reauthentication.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct ReauthenticationSettings {
    pub timeout: i64,
    pub methods: Vec<ReauthenticationMethod>,
    pub require_second_factor_when_enrolled: bool,
    pub fresh_login_counts: bool,
    pub required_for: Vec<SensitiveAction>,
}

/// `activity.new_device.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct NewDeviceSettings {
    pub enabled: bool,
    pub header: String,
    pub skip_first_login: bool,
}

/// `activity.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct ActivitySettings {
    pub enabled: bool,
    pub store_identifier: IdentifierStorage,
    pub retention_days: i64,
    pub new_device: NewDeviceSettings,
}

/// `risk.reactions.*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct RiskReactions {
    pub elevated: RiskReaction,
    pub high: RiskReaction,
}

/// `risk.*` (the assessor is a per-guard service).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct RiskSettings {
    pub reactions: RiskReactions,
    pub deny_response: DenyResponse,
}

/// `locale.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct LocaleSettings {
    pub header: Option<String>,
    /// Empty = `[app.locale]`.
    pub supported: Vec<String>,
    pub store_on_registration: bool,
    pub fill_on_login: bool,
    pub timezone: bool,
}

/// `notifications.urls.*`: frontend URL templates (`{frontend}`, `{app}`, `{guard}`,
/// `{email}`, `{token}`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct UrlTemplates {
    pub magic_link: String,
    pub verify_email: String,
    pub reset_password: String,
    pub confirm_email_change: String,
    pub invitation: String,
}

/// `notifications.*` (the notification classes are per-guard services).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct NotificationSettings {
    pub delivery: NotificationDelivery,
    pub connection: Option<String>,
    pub queue: Option<String>,
    pub frontend_url: Option<String>,
    pub urls: UrlTemplates,
}

/// `routes.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "PHP keys")]
pub struct RouteSettings {
    pub enabled: bool,
    /// `{guard}` is replaced by the guard's name.
    pub prefix: String,
    /// `{guard}` is replaced by the guard's name.
    pub name: String,
    pub invitations_management: bool,
    /// Route groups to register (empty = all).
    pub only: Vec<String>,
    /// Route groups to skip.
    pub except: Vec<String>,
}

fn template(path: &str) -> String {
    format!("{{frontend}}/auth/{path}?guard={{guard}}#token={{token}}")
}

impl Default for GuardSettings {
    #[allow(clippy::too_many_lines, reason = "the PHP config file, key by key")]
    fn default() -> Self {
        Self {
            jwt_guard: None,
            identifier: IdentifierSettings {
                columns: vec!["email".to_owned()],
                email_column: "email".to_owned(),
                normalize: IdentifierNormalization::Lowercase,
                case_insensitive_lookup: false,
            },
            login: LoginSettings {
                password: true,
                magic_link: false,
                email_otp: false,
                passkey: false,
                reveal_account_state: true,
            },
            challenge: ChallengeSettings {
                ttl: 300,
                enrolment_ttl: 900,
                max_attempts: 5,
                allow_enrolment: true,
                enrolment_requires_verified_email: true,
                bind: ChallengeBinding {
                    user_agent: true,
                    ip: false,
                    device_header: true,
                },
                max_active_per_account: 3,
            },
            two_factor: TwoFactorSettings {
                mode: TwoFactorMode::Optional,
                after_email_login: true,
                required_with_passkey: false,
                passkey_satisfies_required: true,
                issuer: None,
                qr: QrSettings {
                    enabled: true,
                    size: 240,
                },
            },
            passkeys: PasskeySettings {
                mode: PasskeyMode::Optional,
                second_factor: PasskeySecondFactor::Allowed,
                satisfies_mfa: true,
            },
            tokens: TokenSettings {
                access_ttl: None,
                refresh_ttl: 2_592_000,
                refresh_absolute_ttl: 7_776_000,
                include_email: true,
            },
            sessions: SessionSettings::default(),
            invalidation: InvalidationSettings {
                password_changed: InvalidationScope::Others,
                password_reset: InvalidationScope::All,
                email_changed: InvalidationScope::Others,
                two_factor_changed: InvalidationScope::Others,
                passkey_changed: InvalidationScope::None,
            },
            registration: RegistrationSettings {
                mode: RegistrationMode::Closed,
                require_password: true,
                login_after: true,
                uniform_response: false,
            },
            invitations: InvitationSettings {
                enabled: false,
                ttl: 604_800,
                lock_email: true,
                reject_other_email: false,
                replace_pending: true,
                allow_existing_email: false,
                resend_cooldown: 60,
                max_sends: 5,
                preview_payload_keys: Vec::new(),
                mail_payload_keys: Vec::new(),
                distinct_errors: false,
            },
            verification: VerificationSettings {
                mode: EmailVerificationMode::Optional,
                channel: VerificationChannel::Link,
                ttl: 86_400,
                code_length: 6,
                max_attempts: 5,
                resend_decay: 60,
                verify_on_email_login: true,
                secure_on_email_login: false,
            },
            email_change: EmailChangeSettings {
                enabled: true,
                ttl: 3_600,
                notify_old: true,
                require_reauthentication: true,
            },
            magic_link: MagicLinkSettings {
                ttl: 900,
                same_device: false,
            },
            email_otp: EmailOtpSettings {
                ttl: 600,
                length: 6,
                max_attempts: 5,
            },
            passwords: PasswordSettings {
                reset: PasswordResetSettings {
                    enabled: true,
                    ttl: 3_600,
                    login_after: false,
                },
                change_enabled: true,
                rehash_on_login: true,
                policy: PasswordPolicySettings {
                    min: 10,
                    max: 128,
                    letters: false,
                    mixed_case: false,
                    numbers: false,
                    symbols: false,
                    not_identifier: true,
                    uncompromised: BreachCheckSettings {
                        enabled: false,
                        threshold: 0,
                        timeout: 3,
                        fail_closed: false,
                    },
                },
            },
            throttle: ThrottleSettings {
                login: ThrottleLimit::new(5, 60),
                login_ip: ThrottleLimit::new(50, 600),
                login_account: ThrottleLimit::new(20, 3_600),
                email_request: ThrottleLimit::new(3, 600),
                email_request_ip: ThrottleLimit::new(20, 600),
                email_request_account: ThrottleLimit::new(10, 3_600),
                refresh: ThrottleLimit::new(30, 60),
                registration: ThrottleLimit::new(5, 3_600),
                verification: ThrottleLimit::new(5, 600),
                reauthentication: ThrottleLimit::new(5, 300),
            },
            lockout: LockoutSettings {
                enabled: false,
                threshold: 10,
                duration: 900,
                reset_unlocks: true,
            },
            reauthentication: ReauthenticationSettings {
                timeout: 900,
                methods: ReauthenticationMethod::ALL.to_vec(),
                require_second_factor_when_enrolled: true,
                fresh_login_counts: true,
                required_for: SensitiveAction::ALL.to_vec(),
            },
            activity: ActivitySettings {
                enabled: true,
                store_identifier: IdentifierStorage::Plain,
                retention_days: 90,
                new_device: NewDeviceSettings {
                    enabled: true,
                    header: "X-Device-Id".to_owned(),
                    skip_first_login: true,
                },
            },
            risk: RiskSettings {
                reactions: RiskReactions {
                    elevated: RiskReaction::Notify,
                    high: RiskReaction::RequireSecondFactor,
                },
                deny_response: DenyResponse::Uniform,
            },
            locale: LocaleSettings {
                header: Some("X-Locale".to_owned()),
                supported: Vec::new(),
                store_on_registration: true,
                fill_on_login: true,
                timezone: true,
            },
            notifications: NotificationSettings {
                delivery: NotificationDelivery::AfterResponse,
                connection: None,
                queue: None,
                frontend_url: None,
                urls: UrlTemplates {
                    magic_link: template("magic-link"),
                    verify_email: template("verify-email"),
                    reset_password: template("reset-password"),
                    confirm_email_change: template("confirm-email"),
                    invitation: template("invitation"),
                },
            },
            routes: RouteSettings {
                enabled: false,
                prefix: "{guard}/auth".to_owned(),
                name: "authentication.{guard}.".to_owned(),
                invitations_management: false,
                only: Vec::new(),
                except: Vec::new(),
            },
        }
    }
}

impl GuardSettings {
    /// PHP `GuardPreset::hardened`: no account enumeration through registration, no sign-in
    /// before the address is proven, a hard lock after repeated failures, and no way in for
    /// whoever registered an address before its owner did. Change anything after it (a later
    /// [`AuthGuard::configure`](crate::AuthGuard::configure) wins); these are the defaults planned
    /// for the next major release.
    pub fn harden(&mut self) -> &mut Self {
        self.registration.uniform_response = true;
        self.verification.mode = EmailVerificationMode::RequiredForLogin;
        self.verification.verify_on_email_login = true;
        self.verification.secure_on_email_login = true;
        self.lockout.enabled = true;
        self
    }

    /// Whether a login method is switched on (the non-primary methods always are).
    #[must_use]
    pub fn login_method_enabled(&self, method: LoginMethod) -> bool {
        match method {
            LoginMethod::Password => self.login.password,
            LoginMethod::MagicLink => self.login.magic_link,
            LoginMethod::EmailOtp => self.login.email_otp,
            LoginMethod::Passkey => self.login.passkey,
            _ => true,
        }
    }

    /// Which sessions a credential change ends (account disabling, logout and security events
    /// always end all).
    #[must_use]
    pub fn invalidation_scope(&self, reason: InvalidationReason) -> InvalidationScope {
        match reason {
            InvalidationReason::PasswordChanged => self.invalidation.password_changed,
            InvalidationReason::PasswordReset => self.invalidation.password_reset,
            InvalidationReason::EmailChanged => self.invalidation.email_changed,
            InvalidationReason::TwoFactorChanged => self.invalidation.two_factor_changed,
            InvalidationReason::PasskeyChanged => self.invalidation.passkey_changed,
            InvalidationReason::AccountDisabled | InvalidationReason::Logout | InvalidationReason::Security => {
                InvalidationScope::All
            }
        }
    }

    /// Whether registration requires a password (only while password login is on).
    #[must_use]
    pub fn registration_requires_password(&self) -> bool {
        self.login.password && self.registration.require_password
    }

    /// The lifetime of a one-time token, in seconds.
    #[must_use]
    pub fn ttl(&self, purpose: OneTimeTokenPurpose) -> i64 {
        match purpose {
            OneTimeTokenPurpose::MagicLink => self.magic_link.ttl,
            OneTimeTokenPurpose::EmailOtp | OneTimeTokenPurpose::Reauthentication => self.email_otp.ttl,
            OneTimeTokenPurpose::EmailVerification => self.verification.ttl,
            OneTimeTokenPurpose::PasswordReset => self.passwords.reset.ttl,
            OneTimeTokenPurpose::EmailChange => self.email_change.ttl,
        }
    }

    /// Whether the purpose mails a short typed code (else a link token).
    #[must_use]
    pub fn uses_code(&self, purpose: OneTimeTokenPurpose) -> bool {
        match purpose {
            OneTimeTokenPurpose::EmailOtp | OneTimeTokenPurpose::Reauthentication => true,
            OneTimeTokenPurpose::EmailVerification => self.verification.channel == VerificationChannel::Code,
            _ => false,
        }
    }

    /// The length of a typed code.
    #[must_use]
    pub fn code_length(&self, purpose: OneTimeTokenPurpose) -> i64 {
        if purpose == OneTimeTokenPurpose::EmailVerification {
            self.verification.code_length
        } else {
            self.email_otp.length
        }
    }

    /// The attempts a typed code allows.
    #[must_use]
    pub fn code_max_attempts(&self, purpose: OneTimeTokenPurpose) -> i64 {
        if purpose == OneTimeTokenPurpose::EmailVerification {
            self.verification.max_attempts
        } else {
            self.email_otp.max_attempts
        }
    }

    /// Whether password reset is on (it needs password login).
    #[must_use]
    pub fn password_reset_enabled(&self) -> bool {
        self.passwords.reset.enabled && self.login.password
    }

    /// The limit of a bucket.
    #[must_use]
    pub fn throttle(&self, kind: ThrottleKind) -> ThrottleLimit {
        let throttle = &self.throttle;
        match kind {
            ThrottleKind::Login => throttle.login,
            ThrottleKind::LoginIp => throttle.login_ip,
            ThrottleKind::LoginAccount => throttle.login_account,
            ThrottleKind::EmailRequest => throttle.email_request,
            ThrottleKind::EmailRequestIp => throttle.email_request_ip,
            ThrottleKind::EmailRequestAccount => throttle.email_request_account,
            ThrottleKind::Refresh => throttle.refresh,
            ThrottleKind::Registration => throttle.registration,
            ThrottleKind::Verification => throttle.verification,
            ThrottleKind::Reauthentication => throttle.reauthentication,
        }
    }

    /// Whether an action needs a recent re-authentication: listed in `required_for` — and,
    /// for an email change, not switched off by `email_change.require_reauthentication`.
    #[must_use]
    pub fn requires_reauthentication(&self, action: SensitiveAction) -> bool {
        if action == SensitiveAction::ChangeEmail && !self.email_change.require_reauthentication {
            return false;
        }
        self.reauthentication.required_for.contains(&action)
    }

    /// The reaction to a risk level (low always allows).
    #[must_use]
    pub fn risk_reaction(&self, level: RiskLevel) -> RiskReaction {
        match level {
            RiskLevel::Low => RiskReaction::Allow,
            RiskLevel::Elevated => self.risk.reactions.elevated,
            RiskLevel::High => self.risk.reactions.high,
        }
    }

    /// The template of a frontend URL.
    #[must_use]
    pub fn url_template(&self, kind: UrlKind) -> &str {
        let urls = &self.notifications.urls;
        match kind {
            UrlKind::MagicLink => &urls.magic_link,
            UrlKind::VerifyEmail => &urls.verify_email,
            UrlKind::ResetPassword => &urls.reset_password,
            UrlKind::ConfirmEmailChange => &urls.confirm_email_change,
            UrlKind::Invitation => &urls.invitation,
        }
    }

    /// The identifier columns (empty = the email column).
    #[must_use]
    pub fn identifier_columns(&self) -> Vec<String> {
        if self.identifier.columns.is_empty() {
            vec![self.identifier.email_column.clone()]
        } else {
            self.identifier.columns.clone()
        }
    }

    /// Whether identifiers are lowercased.
    #[must_use]
    pub fn lowercases_identifiers(&self) -> bool {
        self.identifier.normalize == IdentifierNormalization::Lowercase
    }

    /// The problems that stop a guard from working, each naming its key (PHP's
    /// `ConfigValidation::problems`, without the class checks Rust's types make).
    #[must_use]
    pub fn problems(&self, name: &str) -> Vec<String> {
        let prefix = format!("authentication.guards.{name}");
        let mut problems = Vec::new();
        let mut bound = |key: &str, value: i64, min: i64, max: Option<i64>| {
            let below = value < min;
            let above = max.is_some_and(|max| value > max);
            if below || above {
                problems.push(match max {
                    Some(max) => format!("{prefix}.{key} must be an integer between {min} and {max}."),
                    None => format!("{prefix}.{key} must be an integer of at least {min}."),
                });
            }
        };
        bound("challenge.ttl", self.challenge.ttl, 1, None);
        bound("challenge.enrolment_ttl", self.challenge.enrolment_ttl, 1, None);
        bound("challenge.max_attempts", self.challenge.max_attempts, 1, Some(1000));
        bound(
            "challenge.max_active_per_account",
            self.challenge.max_active_per_account,
            1,
            None,
        );
        bound("two_factor.qr.size", self.two_factor.qr.size, 1, None);
        if let Some(ttl) = self.tokens.access_ttl {
            bound("tokens.access_ttl", ttl, 1, None);
        }
        bound("tokens.refresh_ttl", self.tokens.refresh_ttl, 1, None);
        bound("tokens.refresh_absolute_ttl", self.tokens.refresh_absolute_ttl, 0, None);
        if let Some(max) = self.sessions.max_active {
            bound("sessions.max_active", max, 1, None);
        }
        bound("invitations.ttl", self.invitations.ttl, 1, None);
        bound("invitations.resend_cooldown", self.invitations.resend_cooldown, 0, None);
        bound("invitations.max_sends", self.invitations.max_sends, 1, Some(1000));
        bound("verification.ttl", self.verification.ttl, 1, None);
        bound("verification.code_length", self.verification.code_length, 6, Some(8));
        bound(
            "verification.max_attempts",
            self.verification.max_attempts,
            1,
            Some(100),
        );
        bound("verification.resend_decay", self.verification.resend_decay, 0, None);
        bound("email_change.ttl", self.email_change.ttl, 1, None);
        bound("magic_link.ttl", self.magic_link.ttl, 1, None);
        bound("email_otp.ttl", self.email_otp.ttl, 1, None);
        bound("email_otp.length", self.email_otp.length, 6, Some(8));
        bound("email_otp.max_attempts", self.email_otp.max_attempts, 1, Some(100));
        bound("passwords.reset.ttl", self.passwords.reset.ttl, 1, None);
        bound("passwords.policy.min", self.passwords.policy.min, 1, None);
        bound(
            "passwords.policy.max",
            self.passwords.policy.max,
            self.passwords.policy.min,
            None,
        );
        bound(
            "passwords.policy.uncompromised.threshold",
            self.passwords.policy.uncompromised.threshold,
            0,
            None,
        );
        bound(
            "passwords.policy.uncompromised.timeout",
            self.passwords.policy.uncompromised.timeout,
            1,
            None,
        );
        for kind in ThrottleKind::ALL {
            let limit = self.throttle(*kind);
            bound(&format!("throttle.{kind}.max"), limit.max, 1, None);
            bound(&format!("throttle.{kind}.decay"), limit.decay, 1, None);
        }
        bound("lockout.threshold", self.lockout.threshold, 1, Some(1_000_000));
        bound("lockout.duration", self.lockout.duration, 1, None);
        bound("reauthentication.timeout", self.reauthentication.timeout, 1, None);
        bound("activity.retention_days", self.activity.retention_days, 1, None);
        let mut strings = |key: &str, values: &[String]| {
            if values.iter().any(|value| value.trim().is_empty()) {
                problems.push(format!("{prefix}.{key} must contain only non-empty strings."));
            }
        };
        strings("identifier.columns", &self.identifier.columns);
        strings(
            "invitations.preview_payload_keys",
            &self.invitations.preview_payload_keys,
        );
        strings("invitations.mail_payload_keys", &self.invitations.mail_payload_keys);
        strings("locale.supported", &self.locale.supported);
        if self.identifier.email_column.trim().is_empty() {
            problems.push(format!("{prefix}.identifier.email_column must be a string."));
        }
        if self.activity.new_device.header.trim().is_empty() {
            problems.push(format!("{prefix}.activity.new_device.header must be a string."));
        }
        self.policy_problems(&prefix, &mut problems);
        problems
    }

    fn policy_problems(&self, prefix: &str, problems: &mut Vec<String>) {
        let demands_passkey = matches!(
            self.passkeys.second_factor,
            PasskeySecondFactor::RequiredWhenEnrolled | PasskeySecondFactor::Required
        );
        if self.passkeys.mode == PasskeyMode::Off && (self.login.passkey || demands_passkey) {
            problems.push(format!(
                "{prefix}.passkeys.mode is off, so login.passkey must be false and passkeys.second_factor must be off or allowed."
            ));
        }
        if !(self.login.password || self.login.magic_link || self.login.email_otp || self.login.passkey) {
            problems.push(format!("{prefix}.login: at least one login method must be enabled."));
        }
        if self.registration.mode == RegistrationMode::InviteOnly && !self.invitations.enabled {
            problems.push(format!(
                "{prefix}.registration.mode is invite_only, so invitations.enabled must be true."
            ));
        }
        let forces_enrolment = self.two_factor.mode == TwoFactorMode::Required
            || self.passkeys.mode == PasskeyMode::Required
            || self.passkeys.second_factor == PasskeySecondFactor::Required;
        if forces_enrolment
            && self.challenge.enrolment_requires_verified_email
            && self.verification.mode == EmailVerificationMode::Off
        {
            problems.push(format!(
                "{prefix}: a factor enrolment is forced and challenge.enrolment_requires_verified_email is on, but verification.mode is off — password accounts could never satisfy it."
            ));
        }
    }

    /// Settings that work but probably don't do what was meant (PHP's
    /// `ConfigValidation::warnings`).
    #[must_use]
    pub fn warnings(&self, name: &str) -> Vec<String> {
        let prefix = format!("authentication.guards.{name}");
        let mut warnings = Vec::new();
        if !self.login.password && self.passwords.reset.enabled {
            warnings.push(format!(
                "{prefix}.passwords.reset.enabled is ignored because login.password is off."
            ));
        }
        if self.registration.mode == RegistrationMode::Closed && self.invitations.enabled {
            warnings.push(format!(
                "{prefix}.registration.mode is closed, so invitations cannot be accepted; use invite_only for invitation-only sign-up."
            ));
        }
        if self.verification.secure_on_email_login && !self.verification.verify_on_email_login {
            warnings.push(format!(
                "{prefix}.verification.secure_on_email_login never applies because verification.verify_on_email_login is off (an email login leaves the address unverified)."
            ));
        }
        if self.notifications.delivery == NotificationDelivery::Sync {
            warnings.push(format!(
                "{prefix}.notifications.delivery = sync makes known-account responses measurably slower (timing enumeration); prefer after_response or queue."
            ));
        }
        warnings
    }
}
