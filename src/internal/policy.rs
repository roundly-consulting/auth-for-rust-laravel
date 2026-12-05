//! Input rules the actions check by hand (PHP `PasswordPolicy`, `SupportedLocale`, the
//! `email`/`max`/`timezone` rules), with Laravel's default English messages.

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

/// Laravel's `email` rule (egulias `RFCValidation`): a dot-atom or quoted local part, comments
/// allowed around it, and a hostname or address-literal domain. A looser check let `a..b@x.com`
/// through to the mailer, which refused it with a server error.
pub(crate) fn is_valid_email(email: &str) -> bool {
    let Some((local, domain)) = split_address(email) else {
        return false;
    };
    valid_local(local) && valid_domain(domain)
}

/// The local part and the domain, split at the `@` that ends the local part (a quoted local part
/// may hold an `@`).
fn split_address(email: &str) -> Option<(&str, &str)> {
    let mut quoted = false;
    let mut escaped = false;
    for (at, character) in email.char_indices() {
        match character {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '@' if !quoted => return Some((&email[..at], &email[at + 1..])),
            _ => {}
        }
    }
    None
}

fn valid_local(local: &str) -> bool {
    if let Some(inner) = local.strip_prefix('"') {
        let Some(inner) = inner.strip_suffix('"') else {
            return false;
        };
        let mut escaped = false;
        for character in inner.chars() {
            match character {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' | '\r' | '\n' => return false,
                _ => {}
            }
        }
        return !escaped;
    }
    let Some(atom) = without_comments(local) else {
        return false;
    };
    !atom.is_empty()
        && atom.split('.').all(|part| {
            !part.is_empty()
                && part.chars().all(|character| {
                    !character.is_ascii()
                        || character.is_ascii_alphanumeric()
                        || "!#$%&'*+-/=?^_`{|}~".contains(character)
                })
        })
}

/// `local` with its `(comments)` removed; `None` when a parenthesis is unbalanced.
fn without_comments(local: &str) -> Option<String> {
    let mut kept = String::with_capacity(local.len());
    let mut depth = 0_usize;
    for character in local.chars() {
        match character {
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            _ if depth == 0 => kept.push(character),
            _ => {}
        }
    }
    (depth == 0).then_some(kept)
}

fn valid_domain(domain: &str) -> bool {
    if let Some(literal) = domain.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        return match literal.strip_prefix("IPv6:") {
            Some(address) => address.parse::<std::net::Ipv6Addr>().is_ok(),
            None => literal.parse::<std::net::Ipv4Addr>().is_ok(),
        };
    }
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|character| !character.is_ascii() || character.is_ascii_alphanumeric() || character == '-')
        })
}

/// `required|string|email|max:255` on an email field: the messages, empty when valid.
pub(crate) fn email_errors(field: &str, email: &str) -> Vec<String> {
    if email.is_empty() {
        return vec![laravel_message("The :attribute field is required.", field, &[])];
    }
    let mut errors = Vec::new();
    if !is_valid_email(email) {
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

#[cfg(test)]
mod tests {
    use super::is_valid_email;

    #[test]
    fn the_email_rule_matches_laravels() {
        let label = "x".repeat(63);
        let local = "a".repeat(65);
        let valid = [
            "a@b".to_owned(),
            "\"a b\"@x.com".to_owned(),
            "àda@x.com".to_owned(),
            "ada@exämple.com".to_owned(),
            "a@[127.0.0.1]".to_owned(),
            "a+b@x.com".to_owned(),
            "a'b@x.com".to_owned(),
            "a(b)@x.com".to_owned(),
            "a@1.2".to_owned(),
            "a@x".to_owned(),
            "a{b}|~@x.com".to_owned(),
            "a@[IPv6:::1]".to_owned(),
            "(c)a@x.com".to_owned(),
            format!("a@{label}.com"),
            format!("{local}@x.com"),
            "a@xn--bcher-kva.ch".to_owned(),
            "\"a\"@x.com".to_owned(),
            "\"a\\\"b\"@x.com".to_owned(),
            "\"a@b\"@x.com".to_owned(),
            "a@x.123".to_owned(),
        ];
        for email in &valid {
            assert!(is_valid_email(email), "{email} should pass");
        }
        let long_label = "x".repeat(64);
        let invalid = [
            "a..b@x.com".to_owned(),
            ".a@x.com".to_owned(),
            "a.@x.com".to_owned(),
            "a@x.com,".to_owned(),
            "a@-x.com".to_owned(),
            "a@x-.com".to_owned(),
            "a@x..com".to_owned(),
            "a@.x.com".to_owned(),
            "a@x.com.".to_owned(),
            "a@x_y.com".to_owned(),
            "a b@x.com".to_owned(),
            "a@x.com ".to_owned(),
            "a\"b@x.com".to_owned(),
            "a\\b@x.com".to_owned(),
            "a@x.com(c)".to_owned(),
            format!("a@{long_label}.com"),
            "a@b@c".to_owned(),
            "@x.com".to_owned(),
            "a@".to_owned(),
            "a\"@x.com".to_owned(),
            "a(b@x.com".to_owned(),
            "\"a@x.com".to_owned(),
            "a@[1.2.3]".to_owned(),
            "a@[IPv6:zz]".to_owned(),
            "\"a\\\"@x.com".to_owned(),
            "plain".to_owned(),
        ];
        for email in &invalid {
            assert!(!is_valid_email(email), "{email} should fail");
        }
    }
}
