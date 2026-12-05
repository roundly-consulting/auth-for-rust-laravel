//! Login activity and pruning (PHP `Actions\Activity\*`).

use laravel::db::Condition;
use laravel::pagination::Paginator;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::database::query;

use crate::account::AuthAccount;
use crate::data::PruneReport;
use crate::error::Result;
use crate::guard::{GuardConfig, GuardRegistry};
use crate::models::{Invitation, LoginActivity, LoginChallenge, OneTimeToken};

/// The default retention of rows whose guard is gone, in days.
pub const DEFAULT_RETENTION_DAYS: i64 = 90;

/// The account's login activity, newest first.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListLoginActivity;

impl ListLoginActivity {
    /// A page of it (`per_page` clamped to 1–100).
    ///
    /// # Errors
    ///
    /// A foreign account.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &dyn AuthAccount,
        per_page: u64,
        page: Option<u64>,
    ) -> Result<Paginator<LoginActivity>> {
        guard.ensure_owns(account)?;
        Ok(query::<LoginActivity>()
            .filter(LoginActivity::live())
            .filter(LoginActivity::guard.eq(guard.name()))
            .filter(LoginActivity::account_type.eq(Some(account.morph().to_owned())))
            .filter(LoginActivity::account_id.eq(Some(account.key())))
            .order_by(LoginActivity::created_at.desc())
            .order_by(LoginActivity::id.desc())
            .paginate(per_page.clamp(1, 100))
            .page(page)
            .await?)
    }
}

/// Deletes expired challenges and one-time tokens, and invitations and activity past their
/// guard's retention (or `days`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PruneAuthenticationData;

impl PruneAuthenticationData {
    /// What was deleted.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(&self, registry: &GuardRegistry, days: Option<i64>) -> Result<PruneReport> {
        let day_ago = crate::support::after(-86_400);
        let challenges = query::<LoginChallenge>()
            .filter(LoginChallenge::expires_at.lt(day_ago))
            .delete()
            .await?;
        let one_time_tokens = query::<OneTimeToken>()
            .filter(OneTimeToken::expires_at.lt(day_ago))
            .delete()
            .await?;
        let invitations = query::<Invitation>()
            .filter(retained(registry, days, Invitation::guard.name(), |cutoff| {
                Invitation::accepted_at.lt(cutoff)
                    | Invitation::revoked_at.lt(cutoff)
                    | Invitation::expires_at.lt(cutoff)
            }))
            .delete()
            .await?;
        let activities = query::<LoginActivity>()
            .filter(retained(registry, days, LoginActivity::guard.name(), |cutoff| {
                LoginActivity::created_at.lt(cutoff)
            }))
            .delete()
            .await?;
        Ok(PruneReport {
            challenges,
            one_time_tokens,
            invitations,
            activities,
        })
    }
}

/// PHP `Retention::constrain`: one cutoff for `days`, else each guard's retention and the
/// default for rows of guards that are gone.
fn retained(
    registry: &GuardRegistry,
    days: Option<i64>,
    guard_column: &str,
    older: impl Fn(Timestamp) -> Condition,
) -> Condition {
    let cutoff = |days: i64| crate::support::after(-days.max(0).saturating_mul(86_400));
    if let Some(days) = days {
        return older(cutoff(days));
    }
    let names: Vec<String> = registry.all().iter().map(|guard| guard.name().to_owned()).collect();
    let mut condition = laravel::db::col(guard_column).is_not_in(names) & older(cutoff(DEFAULT_RETENTION_DAYS));
    for guard in registry.all() {
        condition |= laravel::db::col(guard_column).eq(guard.name().to_owned())
            & older(cutoff(guard.settings().activity.retention_days));
    }
    condition
}
