//! Input rules the actions check by hand (PHP `PasswordPolicy`, `SupportedLocale`, the
//! `email`/`max`/`timezone` rules), with Laravel's default English messages.

use std::sync::LazyLock;

use regex::Regex;

use crate::error::{AuthenticationError, Result};
use crate::guard::GuardConfig;
use crate::support::mail::line;

/// Laravel's message for a rule on `attribute`.
pub(crate) fn laravel_message(template: &str, attribute: &str, replace: &[(&str, &str)]) -> String {
    let mut message = template.replace(":attribute", &attribute.replace('_', " "));
    for (key, value) in replace {
        message = message.replace(&format!(":{key}"), value);
    }
    message
}

static EMAIL: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[^\s@]+@[^\s@]+$").ok());

/// `required|string|email|max:255` on an email field: the messages, empty when valid.
pub(crate) fn email_errors(field: &str, email: &str) -> Vec<String> {
    if email.is_empty() {
        return vec![laravel_message("The :attribute field is required.", field, &[])];
    }
    let mut errors = Vec::new();
    if !EMAIL.as_ref().is_some_and(|pattern| pattern.is_match(email)) {
        errors.push(laravel_message(
            "The :attribute field must be a valid email address.",
            field,
            &[],
        ));
    }
    if email.chars().count() > 255 {
        errors.push(laravel_message(
            "The :attribute field must not be greater than :max characters.",
            field,
            &[("max", "255")],
        ));
    }
    errors
}

/// Fails with a 422 unless `email` is a valid address.
pub(crate) fn ensure_email(field: &str, email: &str) -> Result<()> {
    let errors = email_errors(field, email);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(AuthenticationError::Validation {
            errors: vec![(field.to_owned(), errors)],
        })
    }
}

/// The password policy's failures for `password` (PHP `PasswordPolicy::validate`).
pub(crate) async fn password_errors(guard: &GuardConfig, password: &str, email: Option<&str>) -> Result<Vec<String>> {
    if password.is_empty() {
        return Ok(vec![laravel_message(
            "The :attribute field is required.",
            "password",
            &[],
        )]);
    }
    let policy = guard.settings().passwords.policy;
    let mut errors = Vec::new();
    let length = i64::try_from(password.chars().count()).unwrap_or(i64::MAX);
    if length < policy.min {
        errors.push(laravel_message(
            "The :attribute field must be at least :min characters.",
            "password",
            &[("min", &policy.min.to_string())],
        ));
    }
    if policy.max > 0 && length > policy.max {
        errors.push(laravel_message(
            "The :attribute field must not be greater than :max characters.",
            "password",
            &[("max", &policy.max.to_string())],
        ));
    }
    if errors.is_empty() {
        let has = |test: fn(char) -> bool| password.chars().any(test);
        if policy.mixed_case && !(has(char::is_lowercase) && has(char::is_uppercase)) {
            errors.push(laravel_message(
                "The :attribute field must contain at least one uppercase and one lowercase letter.",
                "password",
                &[],
            ));
        }
        if policy.letters && !has(char::is_alphabetic) {
            errors.push(laravel_message(
                "The :attribute field must contain at least one letter.",
                "password",
                &[],
            ));
        }
        if policy.symbols && !has(|character| !character.is_alphanumeric()) {
            errors.push(laravel_message(
                "The :attribute field must contain at least one symbol.",
                "password",
                &[],
            ));
        }
        if policy.numbers && !has(char::is_numeric) {
            errors.push(laravel_message(
                "The :attribute field must contain at least one number.",
                "password",
                &[],
            ));
        }
    }
    let composition_passed = errors.is_empty();
    if password.len() > laravel::hash::MAX_PASSWORD_BYTES {
        errors.push(line(
            "validation.password.too_long_bytes",
            &[("max", &laravel::hash::MAX_PASSWORD_BYTES.to_string())],
        ));
    }
    if policy.not_identifier
        && let Some(email) = email
    {
        let local = email.split('@').next().unwrap_or_default().to_lowercase();
        if local.chars().count() >= 3 && password.to_lowercase().contains(&local) {
            errors.push(line("validation.password.contains_identifier", &[]));
        }
    }
    if composition_passed && policy.uncompromised.enabled {
        match guard.breach.is_breached(password, guard).await {
            Ok(true) => errors.push(line("validation.password.breached", &[])),
            Ok(false) => {}
            Err(AuthenticationError::BreachCheckUnavailable) => {
                errors.push(line("validation.password.unavailable", &[]));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(errors)
}

/// Fails with a 422 on the `password` field unless the policy passes.
pub(crate) async fn ensure_password(guard: &GuardConfig, password: &str, email: Option<&str>) -> Result<()> {
    let errors = password_errors(guard, password, email).await?;
    if errors.is_empty() {
        Ok(())
    } else {
        Err(AuthenticationError::Validation {
            errors: vec![("password".to_owned(), errors)],
        })
    }
}

/// Whether a locale is one the guard speaks, exactly (PHP `SupportedLocale`).
pub(crate) fn is_supported_locale(guard: &GuardConfig, locale: &str) -> bool {
    locale.chars().count() <= 12
        && crate::support::locale::matching(locale, &guard.supported_locales()).as_deref() == Some(locale)
}

/// The locale rule's message.
pub(crate) fn locale_message() -> String {
    line("validation.locale", &[])
}

/// The `timezone:all` rule's message.
pub(crate) fn timezone_message() -> String {
    laravel_message("The :attribute field must be a valid timezone.", "timezone", &[])
}
