use laravel::db::{Condition, Json};
use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;
use serde_json::{Map, Value};

use super::Digest;
use crate::enums::OneTimeTokenPurpose;

/// A one-time link token or code (`auth_one_time_tokens`). Only digests are stored.
#[model(table = "auth_one_time_tokens", morph = "auth_one_time_token")]
pub struct OneTimeToken {
    /// The key.
    pub id: i64,
    /// The guard.
    pub guard: String,
    /// What it is for.
    pub purpose: OneTimeTokenPurpose,
    /// The account's morph name.
    pub account_type: String,
    /// The account's key.
    pub account_id: crate::keys::AccountKey,
    /// The normalized address it was sent to.
    pub email: String,
    /// The digest of the link token.
    #[serde(skip)]
    pub token_hash: Option<Digest>,
    /// The digest of the code.
    #[serde(skip)]
    pub code_hash: Option<Digest>,
    /// The digest of the device fingerprint (same-device magic links).
    #[serde(skip)]
    pub fingerprint_hash: Option<Digest>,
    /// Code attempts used.
    pub attempts: i64,
    /// Code attempts allowed.
    pub max_attempts: i64,
    /// Extra data (the new email of an email change).
    pub payload: Option<Json<Map<String, Value>>>,
    /// The requesting IP address.
    pub ip_address: Option<String>,
    /// The requesting user agent.
    pub user_agent: Option<String>,
    /// When it expires.
    pub expires_at: Timestamp,
    /// When it was used.
    pub consumed_at: Option<Timestamp>,
    /// When it was invalidated.
    pub invalidated_at: Option<Timestamp>,
    /// When it was created.
    pub created_at: Option<Timestamp>,
    /// When it changed.
    pub updated_at: Option<Timestamp>,
    /// When it was soft-deleted.
    pub deleted_at: Option<Timestamp>,
}

impl OneTimeToken {
    /// Live rows (`deleted_at IS NULL`).
    pub fn live() -> Condition {
        OneTimeToken::deleted_at.is_null()
    }

    /// Usable rows: not consumed, not invalidated, not expired (PHP `scopeUsable`).
    pub fn usable() -> Condition {
        OneTimeToken::consumed_at.is_null()
            & OneTimeToken::invalidated_at.is_null()
            & OneTimeToken::expires_at.gt(laravel::now().timestamp())
    }

    /// Rows of one guard and purpose.
    pub fn for_purpose(guard: &str, purpose: OneTimeTokenPurpose) -> Condition {
        OneTimeToken::guard.eq(guard) & OneTimeToken::purpose.eq(purpose)
    }

    /// A payload value.
    pub fn payload_value(&self, key: &str) -> Option<&Value> {
        self.payload.as_ref().and_then(|payload| payload.0.get(key))
    }
}

/// Builds one-time tokens for tests.
#[factory(OneTimeToken)]
pub struct OneTimeTokenFactory;

impl OneTimeTokenFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<OneTimeToken> {
        create!(OneTimeToken {
            guard: "users",
            purpose: OneTimeTokenPurpose::MagicLink,
            account_type: "user",
            account_id: crate::keys::fake(fake),
            email: fake.email(),
            token_hash: Some(Digest::new(laravel::str::random(64))),
            attempts: 0_i64,
            max_attempts: 1_i64,
            expires_at: crate::support::after(900),
        })
    }
}
