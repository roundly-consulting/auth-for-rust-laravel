//! Login activity (PHP `RecordLoginActivity`, `DetectNewDevice`, `AssessLoginRisk`).

use laravel::model::create;

use crate::account::AuthAccount;
use crate::data::{LoginActivityData, LoginRiskContext, RiskAssessment, SessionContext};
use crate::enums::{ActivityOutcome, IdentifierStorage, LoginMethod};
use crate::error::Result;
use crate::events::{LoginActivityRecorded, emit};
use crate::guard::GuardConfig;
use crate::models::LoginActivity;
use crate::support::{compose, hasher, php_trim};
use package_toolkit_for_rust_laravel::database::query;

fn truncate(value: &str, length: usize) -> String {
    value.chars().take(length).collect()
}

/// Writes one activity row when the guard records activity.
pub(crate) async fn record(guard: &GuardConfig, data: LoginActivityData<'_>) -> Result<Option<LoginActivity>> {
    let settings = &guard.settings().activity;
    if !settings.enabled {
        return Ok(None);
    }
    let identifier = match data.identifier.filter(|identifier| !identifier.is_empty()) {
        None => None,
        Some(identifier) => match settings.store_identifier {
            IdentifierStorage::Plain => Some(truncate(identifier, 255)),
            IdentifierStorage::Hash => Some(hasher::identifier(
                guard.name(),
                &compose(php_trim(identifier)).to_lowercase(),
            )?),
            IdentifierStorage::None => None,
        },
    };
    let fingerprint = guard.fingerprints.fingerprint(data.context, guard)?;
    let session_id = data
        .session_id
        .as_deref()
        .and_then(|session| laravel::str::Uuid::parse_str(session).ok());
    let activity = create!(LoginActivity {
        guard: guard.name().to_owned(),
        account_type: data.account.map(|account| account.morph().to_owned()),
        account_id: data.account.map(AuthAccount::key),
        r#type: data.kind,
        outcome: data.outcome,
        method: data.method,
        reason: data.reason.map(|reason| truncate(&reason, 64)),
        identifier: identifier,
        ip_address: data.context.ip_address.clone(),
        user_agent: data.context.user_agent.clone(),
        device_fingerprint: fingerprint,
        session_id: session_id,
        challenge_id: data.challenge_id,
        is_new_device: data.new_device,
    })
    .await?;
    emit(LoginActivityRecorded {
        activity_id: activity.id,
        guard: guard.name().to_owned(),
    })
    .await?;
    Ok(Some(activity))
}

/// Whether this login comes from a device the account has not signed in from within the
/// retention window.
pub(crate) async fn detect_new_device(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    context: &SessionContext,
) -> Result<bool> {
    let settings = &guard.settings().activity;
    if !settings.new_device.enabled || !settings.enabled {
        return Ok(false);
    }
    let Some(fingerprint) = guard.fingerprints.fingerprint(context, guard)? else {
        return Ok(false);
    };
    let mut types: Vec<_> = Vec::new();
    for method in LoginMethod::ALL {
        let kind = method.activity_type();
        if !types.contains(&kind) {
            types.push(kind);
        }
    }
    let since = crate::support::before(settings.retention_days.saturating_mul(86_400));
    let successes = || {
        query::<LoginActivity>()
            .filter(LoginActivity::live())
            .filter(LoginActivity::guard.eq(guard.name()))
            .filter(LoginActivity::account_type.eq(account.morph()))
            .filter(LoginActivity::account_id.eq(account.key()))
            .filter(LoginActivity::outcome.eq(ActivityOutcome::Succeeded))
            .filter(LoginActivity::r#type.is_in(types.clone()))
            .filter(LoginActivity::session_id.is_not_null())
            .filter(LoginActivity::created_at.ge(since))
    };
    if successes()
        .filter(LoginActivity::device_fingerprint.eq(fingerprint))
        .exists()
        .await?
    {
        return Ok(false);
    }
    Ok(!settings.new_device.skip_first_login || successes().exists().await?)
}

/// The guard's risk assessment of a login.
pub(crate) async fn assess(context: &LoginRiskContext<'_>, guard: &GuardConfig) -> Result<RiskAssessment> {
    guard.risk.assess(context).await
}
