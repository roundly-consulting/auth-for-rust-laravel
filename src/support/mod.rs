//! Building blocks the actions share.

pub(crate) mod hasher;
pub(crate) mod json;
pub(crate) mod limiter;
pub(crate) mod locale;
pub mod mail;
pub(crate) mod urls;

use std::sync::LazyLock;

use regex::Regex;

/// PHP `trim()`'s characters: space, `\t`, `\n`, `\r`, `\0` and `\x0B`.
pub(crate) fn php_trim(value: &str) -> &str {
    value.trim_matches([' ', '\t', '\n', '\r', '\0', '\x0B'])
}

/// NFC-composed (PHP `Normalizer::normalize($value, FORM_C)`).
pub(crate) fn compose(value: &str) -> String {
    icu_normalizer::ComposingNormalizerBorrowed::new_nfc()
        .normalize(value)
        .into_owned()
}

/// Whether `zone` is an IANA timezone name the system knows.
pub(crate) fn is_timezone(zone: &str) -> bool {
    !zone.is_empty() && laravel::time::tz::db().available().any(|name| name.as_str() == zone)
}

static DUMMY_HASH: LazyLock<std::sync::RwLock<Option<laravel::hash::PasswordHash>>> =
    LazyLock::new(|| std::sync::RwLock::new(None));

/// Whether `password` matches `hash`, taking at least a full-cost hash's time whether the account
/// is missing, has no usable hash, or has a hash with fewer rounds (PHP `DummyPasswordHash`), so
/// timing tells none of them apart.
pub(crate) async fn check_login(password: &str, hash: Option<&laravel::hash::PasswordHash>) -> bool {
    let Some(hash) = hash.filter(|hash| {
        ["$2y$", "$2b$", "$2a$"]
            .iter()
            .any(|tag| hash.as_str().starts_with(tag))
    }) else {
        full_cost(password).await;
        return false;
    };
    if !laravel::hash::needs_rehash(hash) {
        return laravel::hash::check(password, hash).await;
    }
    // Another cost or tag: its own check may be far cheaper than the configured one.
    laravel::task::join!(laravel::hash::check(password, hash), full_cost(password)).0
}

/// A check against a dummy hash at the configured rounds.
async fn full_cost(password: &str) {
    let cached = DUMMY_HASH
        .read()
        .ok()
        .and_then(|dummy| dummy.clone())
        .filter(|dummy| !laravel::hash::needs_rehash(dummy));
    let dummy = if let Some(dummy) = cached {
        dummy
    } else {
        let Ok(token) = url_safe_token(40) else {
            return;
        };
        let Ok(dummy) = laravel::hash::make(&token).await else {
            return;
        };
        if let Ok(mut slot) = DUMMY_HASH.write() {
            *slot = Some(dummy.clone());
        }
        dummy
    };
    laravel::hash::check(password, &dummy).await;
}

/// Whether two secrets are equal, in constant time.
pub(crate) fn same_secret(known: &str, given: &str) -> bool {
    crypto_for_rust_laravel::hash::constant_time_equals(known, given)
}

/// A URL-safe random token of `length` characters (PHP `Token::urlSafe`).
pub(crate) fn url_safe_token(length: usize) -> crate::Result<String> {
    Ok(crypto_for_rust_laravel::random::token(length)?)
}

/// `length` random digits (PHP `Token::numeric`).
pub(crate) fn numeric_code(length: usize) -> crate::Result<String> {
    Ok(crypto_for_rust_laravel::random::numeric(length)?)
}

/// The current time.
pub(crate) fn now() -> laravel::time::Timestamp {
    laravel::now().timestamp()
}

/// The earliest and latest instants every supported database stores (0001-01-01, 9999-12-31).
const EARLIEST_SECOND: i64 = -62_135_596_800;
const LATEST_SECOND: i64 = 253_402_300_799;

/// Now plus `seconds`, clamped to what every database stores (a huge past cutoff never wraps round
/// to now, and never overflows PostgreSQL's range).
pub(crate) fn after(seconds: i64) -> laravel::time::Timestamp {
    let now = now();
    let at = now
        .as_second()
        .saturating_add(seconds)
        .clamp(EARLIEST_SECOND, LATEST_SECOND);
    now.checked_add(laravel::time::SignedDuration::from_secs(at - now.as_second()))
        .unwrap_or(now)
}

/// Now minus `seconds`, saturating as [`after`] does.
pub(crate) fn before(seconds: i64) -> laravel::time::Timestamp {
    after(seconds.saturating_neg())
}

/// Whole seconds from now until `at` (negative when past).
pub(crate) fn seconds_until(at: laravel::time::Timestamp) -> i64 {
    at.as_second() - now().as_second()
}

/// An ISO-8601 UTC timestamp as Carbon's `toIso8601ZuluString` writes it.
pub(crate) fn iso_zulu(at: laravel::time::Timestamp) -> String {
    at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

static IDENTIFIER: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").ok());

/// Whether `name` is a plain SQL identifier (safe to embed in raw SQL).
pub(crate) fn is_identifier(name: &str) -> bool {
    IDENTIFIER.as_ref().is_some_and(|pattern| pattern.is_match(name))
}

/// The key PHP's `AccountRepository::wellFormedKey` accepts: canonical non-negative digits
/// (`"05"` and `"+5"` name no account).
pub(crate) fn canonical_key(raw: &str) -> Option<i64> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let key: i64 = raw.parse().ok()?;
    (key.to_string() == raw).then_some(key)
}

/// The integer key of a model reference (account keys are integers).
pub(crate) fn int_key(key: &package_toolkit_for_rust_laravel::reference::RefKey) -> Option<i64> {
    match key {
        package_toolkit_for_rust_laravel::reference::RefKey::Int(id) => Some(*id),
        package_toolkit_for_rust_laravel::reference::RefKey::String(id) => canonical_key(id),
    }
}
