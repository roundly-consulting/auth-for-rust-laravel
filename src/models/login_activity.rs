use laravel::db::{Condition, Json};
use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::str::Uuid;
use laravel::time::Timestamp;
use serde_json::{Map, Value};

use crate::enums::{ActivityOutcome, ActivityType};

/// One login audit row (`auth_login_activities`).
#[model(table = "auth_login_activities", morph = "auth_login_activity")]
pub struct LoginActivity {
    /// The key.
    pub id: i64,
    /// The guard.
    pub guard: String,
    /// The account's morph name.
    pub account_type: Option<String>,
    /// The account's key.
    pub account_id: Option<crate::keys::AccountKey>,
    /// What happened.
    pub r#type: ActivityType,
    /// How it ended.
    pub outcome: ActivityOutcome,
    /// The method.
    pub method: Option<String>,
    /// Why.
    pub reason: Option<String>,
    /// The identifier typed (plain, hashed or none, per guard).
    pub identifier: Option<String>,
    /// The IP address.
    pub ip_address: Option<String>,
    /// The user agent.
    pub user_agent: Option<String>,
    /// The device fingerprint digest.
    pub device_fingerprint: Option<String>,
    /// The session id.
    pub session_id: Option<Uuid>,
    /// The challenge id.
    pub challenge_id: Option<i64>,
    /// Whether the device was new.
    pub is_new_device: bool,
    /// The country code (host-enriched).
    pub country_code: Option<String>,
    /// The city (host-enriched).
    pub city: Option<String>,
    /// Extra data.
    pub meta: Option<Json<Map<String, Value>>>,
    /// When it was recorded.
    pub created_at: Option<Timestamp>,
    /// When it changed.
    pub updated_at: Option<Timestamp>,
    /// When it was soft-deleted.
    pub deleted_at: Option<Timestamp>,
}

impl LoginActivity {
    /// Live rows (`deleted_at IS NULL`).
    pub fn live() -> Condition {
        LoginActivity::deleted_at.is_null()
    }

    /// Adds the country code (first two letters, upper-cased) and city (at most 255 characters),
    /// as a host's geolocation lookup finds them.
    pub async fn enrich(&mut self, country_code: Option<&str>, city: Option<&str>) -> crate::Result<()> {
        let code = country_code.map(|code| code.chars().take(2).collect::<String>().to_uppercase());
        let city = city.map(|city| city.chars().take(255).collect::<String>());
        laravel::model::update!(self {
            country_code: code,
            city: city,
        })
        .await?;
        Ok(())
    }
}

/// Builds login activity rows for tests.
#[factory(LoginActivity)]
pub struct LoginActivityFactory;

impl LoginActivityFactory {
    fn definition(_fake: &mut Faker) -> impl IntoCreate<LoginActivity> {
        create!(LoginActivity {
            guard: "users",
            r#type: ActivityType::PasswordLogin,
            outcome: ActivityOutcome::Succeeded,
            is_new_device: false,
        })
    }
}
