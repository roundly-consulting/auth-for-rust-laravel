//! The per-guard extension points (the PHP class-string swaps in `authentication.guards.*`):
//! claims, account creation, registration rules, risk, the breached-password check, device
//! fingerprints, locale negotiation and the QR code. Each has the PHP default.

use laravel::http::Request;
use package_toolkit_for_rust_laravel::async_trait;
use serde_json::{Map, Value};

use crate::account::AuthAccount;
use crate::data::{AccessTokenClaims, LoginRiskContext, NewAccountData, RiskAssessment, SessionContext};
use crate::error::{AuthenticationError, Result};
use crate::guard::GuardConfig;

/// The claims an access token carries (PHP `ResolvesAccessTokenClaims`).
#[async_trait]
pub trait ClaimsResolver: Send + Sync {
    /// The claims for `account`.
    async fn resolve(&self, account: &dyn AuthAccount, guard: &GuardConfig) -> Result<AccessTokenClaims>;
}

/// The default: `email` (when `tokens.include_email`) and `email_verified`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultClaimsResolver;

#[async_trait]
impl ClaimsResolver for DefaultClaimsResolver {
    async fn resolve(&self, account: &dyn AuthAccount, guard: &GuardConfig) -> Result<AccessTokenClaims> {
        Ok(AccessTokenClaims {
            email: if guard.settings().tokens.include_email {
                account.email()
            } else {
                None
            },
            email_verified: account.has_verified_email(),
            ..AccessTokenClaims::default()
        })
    }
}

/// Creates registered and invited accounts (PHP `CreatesAccounts`). The default inserts the row
/// with the email, password hash, locale, timezone and the validated attributes.
#[async_trait]
pub trait AccountCreator: Send + Sync {
    /// Creates the account.
    async fn create(&self, guard: &GuardConfig, data: NewAccountData) -> Result<Box<dyn AuthAccount>>;
}

/// Host rules for registration attributes (PHP `ProvidesRegistrationRules`): the attributes the
/// client sent in, the validated ones out, or `(field, message)` failures, the field relative to
/// `attributes` (`name` answers as `attributes.name`).
pub trait RegistrationRules: Send + Sync {
    /// Validates `attributes`.
    fn validate(
        &self,
        guard: &GuardConfig,
        attributes: &Map<String, Value>,
    ) -> Result<Map<String, Value>, Vec<(String, String)>>;
}

/// Assesses a login's risk (PHP `AssessesLoginRisk`).
#[async_trait]
pub trait RiskAssessor: Send + Sync {
    /// The assessment.
    async fn assess(&self, context: &LoginRiskContext<'_>) -> Result<RiskAssessment>;
}

/// The default: every login is low risk.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullRiskAssessor;

#[async_trait]
impl RiskAssessor for NullRiskAssessor {
    async fn assess(&self, _context: &LoginRiskContext<'_>) -> Result<RiskAssessment> {
        Ok(RiskAssessment::default())
    }
}

/// Checks a password against breach corpora (PHP `ChecksBreachedPasswords`). Fails with
/// [`AuthenticationError::BreachCheckUnavailable`] when the check can't run and the guard fails
/// closed.
#[async_trait]
pub trait BreachedPasswordChecker: Send + Sync {
    /// Whether the password was breached more often than the guard's threshold.
    async fn is_breached(&self, password: &str, guard: &GuardConfig) -> Result<bool>;
}

/// The default: Have I Been Pwned's k-anonymity range API, with padding.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotPwnedPasswordChecker;

/// The longest breach-check timeout honoured, in seconds (a larger setting waits this long).
const MAX_TIMEOUT_SECONDS: i64 = 300;

impl NotPwnedPasswordChecker {
    /// The range endpoint.
    pub const ENDPOINT: &'static str = "https://api.pwnedpasswords.com/range/";
}

#[async_trait]
impl BreachedPasswordChecker for NotPwnedPasswordChecker {
    async fn is_breached(&self, password: &str, guard: &GuardConfig) -> Result<bool> {
        use laravel::time::ToSpan;
        use sha1::Digest;

        let hash = hex::encode_upper(sha1::Sha1::digest(password.as_bytes()));
        let (prefix, suffix) = hash.split_at(5);
        let policy = &guard.settings().passwords.policy.uncompromised;
        // An error status is a failed check, as PHP's `->throw()` makes it (a 429 or 5xx body
        // would otherwise read as "not breached"). The timeout is clamped so no setting can panic.
        let response = laravel::http::client::get(format!("{}{prefix}", Self::ENDPOINT))
            .header("Add-Padding", "true")
            .timeout(policy.timeout.clamp(1, MAX_TIMEOUT_SECONDS).seconds())
            .ensure_successful()
            .await;
        let body = match response {
            Ok(response) => response.text().into_owned(),
            Err(error) => {
                laravel::report(error);
                crate::events::emit(crate::events::BreachedPasswordCheckFailed {
                    guard: guard.name().to_owned(),
                })
                .await?;
                if policy.fail_closed {
                    return Err(AuthenticationError::BreachCheckUnavailable);
                }
                return Ok(false);
            }
        };
        for line in body.lines() {
            let mut parts = crate::support::php_trim(line).splitn(2, ':');
            if let (Some(candidate), Some(count)) = (parts.next(), parts.next())
                && candidate.eq_ignore_ascii_case(suffix)
            {
                let count: i64 = count.trim().parse().unwrap_or(0);
                return Ok(count > policy.threshold);
            }
        }
        Ok(false)
    }
}

/// Fingerprints a device for new-device detection and same-device links (PHP
/// `FingerprintsDevices`).
pub trait DeviceFingerprinter: Send + Sync {
    /// The fingerprint, or `None` when the request carries nothing to fingerprint.
    fn fingerprint(&self, context: &SessionContext, guard: &GuardConfig) -> Result<Option<String>>;
}

/// The default: the keyed digest of the device header, else of the user agent.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyedDeviceFingerprinter;

impl DeviceFingerprinter for KeyedDeviceFingerprinter {
    fn fingerprint(&self, context: &SessionContext, guard: &GuardConfig) -> Result<Option<String>> {
        if let Some(device) = &context.device_id {
            return Ok(Some(crate::support::hasher::fingerprint(
                guard.name(),
                &[Some("device"), Some(device)],
            )?));
        }
        if let Some(agent) = &context.user_agent {
            return Ok(Some(crate::support::hasher::fingerprint(
                guard.name(),
                &[Some("ua"), Some(agent)],
            )?));
        }
        Ok(None)
    }
}

/// Picks a request's locale (PHP `NegotiatesLocale`).
pub trait LocaleNegotiator: Send + Sync {
    /// The supported locale the request asks for.
    fn negotiate(&self, request: &Request, guard: &GuardConfig) -> Option<String>;
}

/// The default: the guard's explicit header, then `Accept-Language`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AcceptLanguage;

impl AcceptLanguage {
    /// The tags of an `Accept-Language` header by quality, then position.
    #[must_use]
    pub fn parse(header: &str) -> Vec<String> {
        crate::support::locale::parse(header)
    }

    /// The supported locale `tag` names, exactly or by its language.
    #[must_use]
    pub fn matching(tag: &str, supported: &[String]) -> Option<String> {
        crate::support::locale::matching(tag, supported)
    }
}

impl LocaleNegotiator for AcceptLanguage {
    fn negotiate(&self, request: &Request, guard: &GuardConfig) -> Option<String> {
        let supported = guard.supported_locales();
        let explicit = guard
            .settings()
            .locale
            .header
            .as_deref()
            .filter(|header| !header.trim().is_empty())
            .and_then(|header| request.header(header));
        crate::support::locale::negotiate(explicit, request.header("accept-language"), &supported)
    }
}

/// Renders the two-factor QR code (PHP `RendersQrCode`).
pub trait QrRenderer: Send + Sync {
    /// The SVG of `provisioning_uri`, or `None` when it can't be drawn.
    fn otpauth_svg(&self, provisioning_uri: &str, size: i64) -> Option<String>;
}

/// The default: the qr crate's `otpauth` SVG, medium error correction, titled.
#[derive(Debug, Clone, Copy, Default)]
pub struct QrCodeRenderer;

impl QrRenderer for QrCodeRenderer {
    fn otpauth_svg(&self, provisioning_uri: &str, size: i64) -> Option<String> {
        let key = format!("{}::messages.two_factor.qr_title", crate::NAMESPACE);
        let title = if package_toolkit_for_rust_laravel::translation::has(&key) {
            package_toolkit_for_rust_laravel::translation::trans(&key)
        } else {
            "Two-factor authentication".to_owned()
        };
        let rendered = qr_for_rust_laravel::qr()
            .otpauth(provisioning_uri)
            .and_then(|pending| pending.size(Some(u32::try_from(size.max(1)).unwrap_or(200))))
            .and_then(|pending| {
                pending
                    .error_correction(qr_for_rust_laravel::ErrorCorrection::Medium)
                    .title(title)
                    .render()
            });
        match rendered {
            Ok(svg) => Some(svg.to_markup()),
            Err(error) => {
                laravel::report(error);
                None
            }
        }
    }
}
