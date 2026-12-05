//! Registration (PHP `Actions\Registration\*`).

use serde_json::{Map, Value};

use crate::account::AuthAccount;
use crate::data::{LoginActivityData, NewAccountData, NotificationData, RegistrationData, RegistrationResult};
use crate::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, EmailVerificationMode, LoginMethod, NotificationType,
    RegistrationMode, RegistrationStatus, ThrottleKind,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{AccountRegistered, emit};
use crate::guard::GuardConfig;
use crate::internal::{activity, login, notify, policy, throttle};

/// The registration rules (PHP `RegistrationValidator`): the email, the password (required or
/// nullable, then the policy) and the host's attribute rules, as one 422.
pub(crate) async fn validate_registration(
    guard: &GuardConfig,
    email: &str,
    password: Option<&str>,
    attributes: &Map<String, Value>,
) -> Result<Map<String, Value>> {
    let mut errors = Vec::new();
    let email_errors = policy::email_errors("email", email);
    if !email_errors.is_empty() {
        errors.push(("email".to_owned(), email_errors));
    }
    let password_errors = match password {
        Some(password) => policy::password_errors(guard, password, Some(email)).await?,
        None if guard.settings().registration_requires_password() => {
            policy::password_errors(guard, "", Some(email)).await?
        }
        None => Vec::new(),
    };
    if !password_errors.is_empty() {
        errors.push(("password".to_owned(), password_errors));
    }
    let validated = match &guard.registration_rules {
        Some(rules) => match rules.validate(guard, attributes) {
            Ok(validated) => validated,
            Err(failures) => {
                for (field, message) in failures {
                    let field = format!("attributes.{field}");
                    match errors.iter_mut().find(|(name, _)| *name == field) {
                        Some((_, messages)) => messages.push(message),
                        None => errors.push((field, vec![message])),
                    }
                }
                Map::new()
            }
        },
        None => Map::new(),
    };
    if errors.is_empty() {
        Ok(validated)
    } else {
        Err(AuthenticationError::Validation { errors })
    }
}

/// Whether a failure is the unique index catching a concurrent insert.
pub(crate) fn is_unique_violation(error: &AuthenticationError) -> bool {
    matches!(error, AuthenticationError::Framework(error) if laravel::db::is_unique_violation(error))
}

/// Registers an account.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegisterAccount;

impl RegisterAccount {
    /// How it ended: signed in, verification required, or accepted (enumeration-safe).
    ///
    /// # Errors
    ///
    /// `RegistrationClosed`, `InvitationRequired`, a 422, `TooManyAttempts`.
    pub async fn execute(&self, guard: &GuardConfig, data: &RegistrationData) -> Result<RegistrationResult> {
        match guard.settings().registration.mode {
            RegistrationMode::Closed => return Err(AuthenticationError::RegistrationClosed),
            RegistrationMode::InviteOnly => return Err(AuthenticationError::InvitationRequired),
            RegistrationMode::Open => {}
        }
        throttle::attempt(
            guard,
            &[ThrottleKind::Registration],
            None,
            &data.context,
            Some(ActivityType::Registration),
        )
        .await?;
        let email = guard.normalize(&data.email);
        let attributes = validate_registration(guard, &email, data.password.as_deref(), &data.attributes).await?;
        if let Some(holder) = guard.find_by_email(&email, true).await? {
            return existing(guard, &email, data, Some(holder.as_ref()), false).await;
        }
        let settings = guard.settings();
        let new = NewAccountData {
            email: email.clone(),
            password: data.password.clone(),
            locale: if settings.locale.store_on_registration {
                data.context.locale.clone()
            } else {
                None
            },
            timezone: data.context.timezone.clone(),
            email_verified: false,
            attributes,
        };
        // One transaction around the creator (PHP `RegisterAccount`): a host creator's later write
        // that fails rolls the account row back with it.
        let created = crate::internal::atomically(async || guard.create_account(new).await).await;
        let account = match created {
            Ok(account) => account,
            Err(error) if is_unique_violation(&error) => {
                let holder = guard.find_by_email(&email, true).await?;
                return existing(guard, &email, data, holder.as_deref(), true).await;
            }
            Err(error) => return Err(error),
        };
        // Committed: a failing listener, mail or activity row is reported, not answered.
        crate::internal::settle(
            async {
                emit(AccountRegistered {
                    guard: guard.name().to_owned(),
                    account: account.reference(),
                    via: LoginMethod::Registration,
                })
                .await?;
                activity::record(
                    guard,
                    LoginActivityData::new(
                        guard.name(),
                        ActivityType::Registration,
                        ActivityOutcome::Succeeded,
                        &data.context,
                    )
                    .method(LoginMethod::Registration.as_str())
                    .account(Some(account.as_ref()))
                    .identifier(Some(&email)),
                )
                .await?;
                if settings.verification.mode != EmailVerificationMode::Off {
                    super::email::SendEmailVerification
                        .execute(guard, account.as_ref(), Some(&data.context))
                        .await?;
                }
                Ok(())
            }
            .await,
        );
        if enumeration_safe(guard) {
            return Ok(RegistrationResult {
                status: safe_status(guard),
                login: None,
            });
        }
        let amr = if data.password.is_some() {
            vec![AuthMethodReference::Pwd]
        } else {
            Vec::new()
        };
        match login::complete_first_factor(guard, account, LoginMethod::Registration, &data.context, amr, None).await {
            Ok(login) => Ok(RegistrationResult {
                status: RegistrationStatus::Authenticated,
                login: Some(login),
            }),
            Err(AuthenticationError::EnrolmentRequired) => Ok(RegistrationResult {
                status: RegistrationStatus::VerificationRequired,
                login: None,
            }),
            Err(error) => Err(error),
        }
    }
}

async fn existing(
    guard: &GuardConfig,
    email: &str,
    data: &RegistrationData,
    holder: Option<&dyn AuthAccount>,
    hashed: bool,
) -> Result<RegistrationResult> {
    if !enumeration_safe(guard) {
        return Err(AuthenticationError::invalid(
            "email",
            crate::support::mail::line("validation.email_taken", &[]),
        ));
    }
    if !hashed && let Some(password) = &data.password {
        // Spend the hashing time a new account would, so timing doesn't tell the two apart.
        laravel::hash::make(password).await?;
    }
    if throttle::account_exists_cooldown(guard, email).await? {
        let locale = holder
            .and_then(AuthAccount::locale)
            .or_else(|| data.context.locale.clone());
        notify::send_to(
            guard,
            NotificationType::AccountExists,
            email,
            NotificationData::new(guard.name()),
            locale.as_deref(),
        )
        .await?;
    }
    Ok(RegistrationResult {
        status: safe_status(guard),
        login: None,
    })
}

fn enumeration_safe(guard: &GuardConfig) -> bool {
    let settings = guard.settings();
    settings.registration.uniform_response
        || settings.verification.mode == EmailVerificationMode::RequiredForLogin
        || !settings.registration.login_after
}

fn safe_status(guard: &GuardConfig) -> RegistrationStatus {
    if guard.settings().verification.mode == EmailVerificationMode::RequiredForLogin {
        RegistrationStatus::VerificationRequired
    } else {
        RegistrationStatus::Accepted
    }
}
