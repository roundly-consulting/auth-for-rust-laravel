//! Request input checked the way the PHP form requests check it, with Laravel's messages.
//!
//! The body first goes through Laravel's API middleware: strings are trimmed (passwords
//! excepted) and empty strings become `null`.

use serde_json::{Map, Value};

use crate::error::{AuthenticationError, Result};
use crate::internal::policy::{email_errors, laravel_message};

const UNTRIMMED: [&str; 3] = ["current_password", "password", "password_confirmation"];

/// A request body under validation.
pub(crate) struct Input {
    body: Map<String, Value>,
    errors: Vec<(String, Vec<String>)>,
}

/// PHP `filter_var($value, FILTER_VALIDATE_INT)` on a decoded JSON value: Laravel's `integer` rule.
/// `true` is 1; a float counts when PHP prints it as an integer (`precision` 14).
fn php_int(value: &Value) -> Option<i64> {
    match value {
        Value::Bool(true) => Some(1),
        Value::Number(number) => number.as_i64().or_else(|| number.as_f64().and_then(php_float_int)),
        Value::String(text) => php_int_string(text),
        _ => None,
    }
}

/// `FILTER_VALIDATE_INT` on a string: trimmed of `" \t\n\r\x0B"`, an optional sign, then `0` or
/// digits without a leading zero, within `i64`.
fn php_int_string(text: &str) -> Option<i64> {
    let text = text.trim_matches([' ', '\t', '\n', '\r', '\x0B']);
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let canonical = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'));
    if !canonical {
        return None;
    }
    if text.starts_with('-') {
        format!("-{digits}").parse().ok()
    } else {
        digits.parse().ok()
    }
}

/// A float as PHP prints it (`%.14G`), read by [`php_int_string`]: an integral value below 10^14.
fn php_float_int(number: f64) -> Option<i64> {
    if !number.is_finite() {
        return None;
    }
    // `d.ddddddddddddde±x`: the 14 significant digits PHP keeps.
    let printed = format!("{number:.13e}");
    let (mantissa, exponent) = printed.split_once('e')?;
    let exponent = usize::try_from(exponent.parse::<i32>().ok()?).ok()?;
    if exponent >= 14 {
        return None;
    }
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let (whole, fraction) = digits.split_at(exponent + 1);
    if fraction.bytes().any(|byte| byte != b'0') {
        return None;
    }
    let sign = if mantissa.starts_with('-') { "-" } else { "" };
    php_int_string(&format!("{sign}{whole}"))
}

fn normalize(key: Option<&str>, value: Value) -> Value {
    match value {
        Value::String(text) => {
            let text = if key.is_some_and(|key| UNTRIMMED.contains(&key)) {
                text
            } else {
                text.trim().to_owned()
            };
            if text.is_empty() {
                Value::Null
            } else {
                Value::String(text)
            }
        }
        Value::Array(items) => Value::Array(items.into_iter().map(|item| normalize(None, item)).collect()),
        Value::Object(members) => Value::Object(
            members
                .into_iter()
                .map(|(member, value)| {
                    let value = normalize(Some(&member), value);
                    (member, value)
                })
                .collect(),
        ),
        other => other,
    }
}

impl Input {
    pub(crate) fn new(body: Map<String, Value>) -> Self {
        let body = body
            .into_iter()
            .map(|(key, value)| {
                let value = normalize(Some(&key), value);
                (key, value)
            })
            .collect();
        Self {
            body,
            errors: Vec::new(),
        }
    }

    /// An empty body (a route that takes none).
    pub(crate) fn empty() -> Self {
        Self::new(Map::new())
    }

    fn fail(&mut self, field: &str, message: String) {
        match self.errors.iter_mut().find(|(name, _)| name == field) {
            Some((_, messages)) => messages.push(message),
            None => self.errors.push((field.to_owned(), vec![message])),
        }
    }

    fn present(&self, field: &str) -> Option<&Value> {
        self.body
            .get(field)
            .filter(|value| !value.is_null() && !matches!(value, Value::Array(items) if items.is_empty()))
    }

    /// `required|string|max:N` (or `nullable|…` when not `required`).
    pub(crate) fn string(&mut self, field: &str, required: bool, max: usize) -> Option<String> {
        let Some(value) = self.present(field).cloned() else {
            if required {
                self.fail(field, laravel_message("The :attribute field is required.", field, &[]));
            }
            return None;
        };
        let Value::String(text) = value else {
            self.fail(
                field,
                laravel_message("The :attribute field must be a string.", field, &[]),
            );
            return None;
        };
        if text.chars().count() > max {
            self.fail(
                field,
                laravel_message(
                    "The :attribute field must not be greater than :max characters.",
                    field,
                    &[("max", &max.to_string())],
                ),
            );
            return None;
        }
        Some(text)
    }

    /// `required|string|email|max:255`.
    pub(crate) fn email(&mut self, field: &str) -> Option<String> {
        let Some(value) = self.present(field).cloned() else {
            self.fail(field, laravel_message("The :attribute field is required.", field, &[]));
            return None;
        };
        let Value::String(text) = value else {
            self.fail(
                field,
                laravel_message("The :attribute field must be a string.", field, &[]),
            );
            return None;
        };
        let errors = email_errors(field, &text);
        if errors.is_empty() {
            return Some(text);
        }
        for error in errors {
            self.fail(field, error);
        }
        None
    }

    /// `required|array` (or `nullable|array`): an object or a list.
    pub(crate) fn array(&mut self, field: &str, required: bool) -> Option<Value> {
        let Some(value) = self.present(field).cloned() else {
            if required {
                self.fail(field, laravel_message("The :attribute field is required.", field, &[]));
            }
            return None;
        };
        if value.is_object() || value.is_array() {
            Some(value)
        } else {
            self.fail(
                field,
                laravel_message("The :attribute field must be an array.", field, &[]),
            );
            None
        }
    }

    /// `nullable|array` as an object (a list becomes its index-keyed object, as PHP arrays are).
    pub(crate) fn object(&mut self, field: &str) -> Map<String, Value> {
        match self.array(field, false) {
            Some(Value::Object(members)) => members,
            Some(Value::Array(items)) => items
                .into_iter()
                .enumerate()
                .map(|(index, item)| (index.to_string(), item))
                .collect(),
            _ => Map::new(),
        }
    }

    /// `in:…` on a string.
    pub(crate) fn one_of(&mut self, field: &str, required: bool, allowed: &[&str]) -> Option<String> {
        let value = self.string(field, required, usize::MAX)?;
        if allowed.contains(&value.as_str()) {
            Some(value)
        } else {
            self.fail(
                field,
                laravel_message("The selected :attribute is invalid.", field, &[]),
            );
            None
        }
    }

    /// `nullable|integer|min:A|max:B`.
    pub(crate) fn integer(&mut self, field: &str, min: i64, max: i64) -> Option<i64> {
        let value = self.present(field).cloned()?;
        let Some(number) = php_int(&value) else {
            self.fail(
                field,
                laravel_message("The :attribute field must be an integer.", field, &[]),
            );
            return None;
        };
        if number < min {
            self.fail(
                field,
                laravel_message(
                    "The :attribute field must be at least :min.",
                    field,
                    &[("min", &min.to_string())],
                ),
            );
            return None;
        }
        if number > max {
            self.fail(
                field,
                laravel_message(
                    "The :attribute field must not be greater than :max.",
                    field,
                    &[("max", &max.to_string())],
                ),
            );
            return None;
        }
        Some(number)
    }

    /// `nullable|boolean` (true/false, 1/0, "1"/"0").
    pub(crate) fn boolean(&mut self, field: &str) -> Option<bool> {
        let value = self.present(field).cloned()?;
        let flag = match &value {
            Value::Bool(flag) => Some(*flag),
            Value::Number(number) => match number.as_i64() {
                Some(1) => Some(true),
                Some(0) => Some(false),
                _ => None,
            },
            Value::String(text) => match text.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            },
            _ => None,
        };
        if flag.is_none() {
            self.fail(
                field,
                laravel_message("The :attribute field must be true or false.", field, &[]),
            );
        }
        flag
    }

    /// `required_if:other,values…`: the field is required when `other` is one of `values`.
    pub(crate) fn required_if(&mut self, field: &str, other: &str, value: Option<&str>, values: &[&str]) {
        if value.is_some_and(|value| values.contains(&value)) && self.present(field).is_none() {
            let shown = value.unwrap_or_default();
            self.fail(
                field,
                laravel_message(
                    "The :attribute field is required when :other is :value.",
                    field,
                    &[("other", other), ("value", shown)],
                ),
            );
        }
    }

    /// Adds a failure from a custom rule.
    pub(crate) fn invalid(&mut self, field: &str, message: String) {
        self.fail(field, message);
    }

    /// Whether the client sent `field` at all (`$request->has()`).
    pub(crate) fn has(&self, field: &str) -> bool {
        self.body.contains_key(field)
    }

    /// The raw text of `field`, unvalidated (PHP `$request->input()`).
    pub(crate) fn text(&self, field: &str) -> Option<&str> {
        self.body.get(field).and_then(Value::as_str)
    }

    /// Passes, or fails with a 422 of every failure so far (the input stays usable).
    pub(crate) fn finish_ref(&mut self) -> Result<()> {
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(AuthenticationError::Validation {
                errors: std::mem::take(&mut self.errors),
            })
        }
    }

    /// Passes, or fails with a 422 of every failure.
    #[allow(dead_code, reason = "the consuming form of finish_ref")]
    pub(crate) fn finish(self) -> Result<()> {
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(AuthenticationError::Validation { errors: self.errors })
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::php_int;

    /// Each answer as PHP 8.5's `filter_var(…, FILTER_VALIDATE_INT)` gives it.
    #[test]
    fn php_int_matches_filter_validate_int() {
        let cases = [
            (json!("0600"), None),
            (json!("+600"), Some(600)),
            (json!("-0"), Some(0)),
            (json!("+0"), Some(0)),
            (json!("00"), None),
            (json!(" 600 "), Some(600)),
            (json!("\u{b}600\n"), Some(600)),
            (json!("\u{c}600"), None),
            (json!("600\u{0}"), None),
            (json!("6 00"), None),
            (json!("-600"), Some(-600)),
            (json!("-0600"), None),
            (json!("600.0"), None),
            (json!("1e3"), None),
            (json!("0x10"), None),
            (json!("9223372036854775807"), Some(i64::MAX)),
            (json!("9223372036854775808"), None),
            (json!("-9223372036854775808"), Some(i64::MIN)),
            (json!(""), None),
            (json!("+"), None),
            (json!(600.0), Some(600)),
            (json!(600.5), None),
            (json!(-0.0), Some(0)),
            (json!(99_999_999_999_999.0), Some(99_999_999_999_999)),
            (json!(100_000_000_000_000.0), None),
            (json!(1e20), None),
            (json!(u64::MAX), None),
            (json!(true), Some(1)),
            (json!(false), None),
            (json!([1]), None),
        ];
        for (value, expected) in cases {
            assert_eq!(php_int(&value), expected, "{value}");
        }
    }
}
