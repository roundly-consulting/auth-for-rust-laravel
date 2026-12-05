//! The package's models (PHP `Models\*`), each with its factory. Every PHP model soft-deletes, so
//! the package reads live rows only ([`live`](LoginChallenge::live) and friends).

mod invitation;
mod login_activity;
mod login_challenge;
mod one_time_token;

pub use invitation::{Invitation, InvitationFactory};
pub use login_activity::{LoginActivity, LoginActivityFactory};
pub use login_challenge::{LoginChallenge, LoginChallengeFactory};
pub use one_time_token::{OneTimeToken, OneTimeTokenFactory};

/// A 64-character hex digest column (`token_hash`, `code_hash`, `fingerprint_hash`): never
/// serialized, redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, laravel::Newtype)]
pub struct Digest(String);

impl Digest {
    /// Wraps `digest`.
    pub fn new(digest: impl Into<String>) -> Self {
        Self(digest.into())
    }

    /// The digest (trimmed of PostgreSQL `char` padding).
    pub fn expose(&self) -> &str {
        self.0.trim_end()
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Digest([redacted])")
    }
}
