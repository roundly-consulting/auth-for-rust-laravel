//! Keyed digests of one-time secrets and identifiers (PHP `SecretHasher`): HMAC-SHA-256 hex,
//! keyed by `AUTHENTICATION_HASH_KEY` or, without one, by `HMAC-SHA-256("authentication-secrets",
//! APP_KEY)`.

use crypto_for_rust_laravel::codec::base64;
use crypto_for_rust_laravel::hash::{HashAlgorithm, Hmac};

use crate::config::AuthenticationConfig;
use crate::error::{AuthenticationError, Result};

/// The configured key, or `None` when blank.
fn configured_key() -> Option<String> {
    AuthenticationConfig::current()
        .and_then(|config| config.hash_key)
        .map(|key| key.expose().to_owned())
        .filter(|key| !super::php_trim(key).is_empty())
}

fn app_key() -> Result<Vec<u8>> {
    let key = laravel::context::Context::current()
        .and_then(|_| laravel::config().app.key.clone())
        .filter(|key| !key.is_empty())
        .ok_or_else(|| {
            AuthenticationError::misconfigured(
                "Neither authentication.hash_key nor app.key is set; one-time secrets cannot be keyed.",
            )
        })?;
    match key.strip_prefix("base64:") {
        Some(encoded) => base64::decode(encoded).map_err(|_| {
            AuthenticationError::misconfigured("app.key carries a base64: prefix but is not valid base64.")
        }),
        None => Ok(key.into_bytes()),
    }
}

fn key() -> Result<Vec<u8>> {
    if let Some(key) = configured_key() {
        return Ok(key.into_bytes());
    }
    Ok(Hmac::new(HashAlgorithm::Sha256).sign("authentication-secrets", app_key()?)?)
}

fn mac(message: &str) -> Result<String> {
    Ok(Hmac::new(HashAlgorithm::Sha256).sign_hex(message, key()?)?)
}

/// The digest of a link token.
pub(crate) fn link(guard: &str, purpose: &str, token: &str) -> Result<String> {
    mac(&format!("link|{guard}|{purpose}|{token}"))
}

/// The digest of a code, bound to its email.
pub(crate) fn code(guard: &str, purpose: &str, email: &str, code: &str) -> Result<String> {
    mac(&format!("code|{guard}|{purpose}|{email}|{code}"))
}

/// The digest of fingerprint parts (`None` as empty).
pub(crate) fn fingerprint(guard: &str, parts: &[Option<&str>]) -> Result<String> {
    let joined: Vec<&str> = parts.iter().map(|part| part.unwrap_or("")).collect();
    mac(&format!("fp|{guard}|{}", joined.join("|")))
}

/// The digest of an identifier.
pub(crate) fn identifier(guard: &str, identifier: &str) -> Result<String> {
    mac(&format!("id|{guard}|{identifier}"))
}
