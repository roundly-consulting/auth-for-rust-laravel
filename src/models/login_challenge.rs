use laravel::db::{Condition, Json};
use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;
use serde_json::{Map, Value};

use super::Digest;
use crate::AuthenticationError;
use crate::data::ChallengeRequirement;
use crate::enums::{AuthMethodReference, ChallengeStep, LoginMethod};

/// A login waiting on its remaining steps (`auth_login_challenges`).
#[model(table = "auth_login_challenges", morph = "auth_login_challenge")]
pub struct LoginChallenge {
    /// The key.
    pub id: i64,
    /// The guard.
    pub guard: String,
    /// The account's morph name.
    pub account_type: String,
    /// The account's key.
    pub account_id: crate::keys::AccountKey,
    /// The digest of the challenge token.
    #[serde(skip)]
    pub token_hash: Digest,
    /// The first factor.
    pub method: LoginMethod,
    /// The remaining requirements (stored shape).
    pub required_steps: Json<Vec<Value>>,
    /// The completed steps.
    pub completed_steps: Json<Vec<Value>>,
    /// The login context (`amr`, `auth_time`, `token_version`, …).
    pub context: Option<Json<Map<String, Value>>>,
    /// The digest of the binding fingerprint.
    #[serde(skip)]
    pub fingerprint_hash: Option<Digest>,
    /// The IP address that started it.
    pub ip_address: Option<String>,
    /// The user agent that started it.
    pub user_agent: Option<String>,
    /// Factor attempts used.
    pub attempts: i64,
    /// Factor attempts allowed.
    pub max_attempts: i64,
    /// The optimistic-lock version.
    pub version: i64,
    /// When it expires.
    pub expires_at: Timestamp,
    /// When it completed.
    pub completed_at: Option<Timestamp>,
    /// When it was invalidated.
    pub invalidated_at: Option<Timestamp>,
    /// Why it was invalidated.
    pub invalidated_reason: Option<String>,
    /// When it was created.
    pub created_at: Option<Timestamp>,
    /// When it changed.
    pub updated_at: Option<Timestamp>,
    /// When it was soft-deleted.
    pub deleted_at: Option<Timestamp>,
}

impl LoginChallenge {
    /// Live rows (`deleted_at IS NULL`).
    pub fn live() -> Condition {
        LoginChallenge::deleted_at.is_null()
    }

    /// Open rows: not completed, not invalidated, not expired (PHP `scopeActive`).
    pub fn active() -> Condition {
        LoginChallenge::completed_at.is_null()
            & LoginChallenge::invalidated_at.is_null()
            & LoginChallenge::expires_at.gt(laravel::now().timestamp())
    }

    /// The remaining requirements.
    ///
    /// # Errors
    ///
    /// [`AuthenticationError::ChallengeInvalid`] for a stored step this version can't read (the PHP
    /// twin's or a newer release's): skipping it would finish the login without that step.
    pub fn remaining(&self) -> Result<Vec<ChallengeRequirement>, AuthenticationError> {
        self.required_steps
            .0
            .iter()
            .map(|stored| ChallengeRequirement::from_storage(stored).ok_or(AuthenticationError::ChallengeInvalid))
            .collect()
    }

    /// The completed steps.
    pub fn completed(&self) -> Vec<ChallengeStep> {
        self.completed_steps
            .0
            .iter()
            .filter_map(|value| value.as_str().and_then(ChallengeStep::parse))
            .collect()
    }

    /// The proven `amr` values.
    pub fn auth_methods(&self) -> Vec<AuthMethodReference> {
        AuthMethodReference::from_values(self.context_value("amr"))
    }

    /// A context value.
    pub fn context_value(&self, key: &str) -> Option<&Value> {
        self.context.as_ref().and_then(|context| context.0.get(key))
    }

    /// Factor attempts left.
    pub fn attempts_left(&self) -> i64 {
        (self.max_attempts - self.attempts).max(0)
    }
}

/// Builds challenges for tests.
#[factory(LoginChallenge)]
pub struct LoginChallengeFactory;

impl LoginChallengeFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<LoginChallenge> {
        create!(LoginChallenge {
            guard: "users",
            account_type: "user",
            account_id: crate::keys::fake(fake),
            token_hash: Digest::new(laravel::str::random(64)),
            method: LoginMethod::Password,
            required_steps: Json(Vec::new()),
            completed_steps: Json(Vec::new()),
            attempts: 0_i64,
            max_attempts: 5_i64,
            version: 0_i64,
            expires_at: crate::support::after(300),
        })
    }
}
