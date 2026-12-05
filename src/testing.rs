//! Test helpers for hosts (`features = ["testing"]`), the PHP `InteractsWithAuthentication`
//! trait: sign an account in with REAL tokens, then assert login activity and token
//! invalidation.
//!
//! There is no `AuthenticationFake`, as in PHP: every write already emits an event (assert with
//! `laravel::event::fake()`), and real tokens exercise the guard, audience, denylist and
//! token-version checks a stub would hide.
//!
//! ```ignore
//! let signed_in = testing::acting_as(&user, None, &[AuthMethodReference::Pwd]).await?;
//! app.get("/users/auth/me").token(signed_in.bearer()).await.assert_ok();
//! authentication().await?.guard(None)?.logout_everywhere(&mut user).await?;
//! signed_in.assert_tokens_invalidated(&user, InvalidationReason::LogoutEverywhere).await;
//! ```

use refresh_tokens_for_rust_laravel::refresh_tokens;

use crate::account::AuthAccount;
use crate::data::{SessionContext, TokenPair};
use crate::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, InvalidationReason, InvalidationScope, LoginMethod,
};
use crate::error::Result;
use crate::models::LoginActivity;

/// An account signed in for a test: its tokens and the baselines the assertions compare with.
#[derive(Debug, Clone)]
pub struct ActingAs {
    guard: String,
    /// The issued pair (`LoginMethod::Host`).
    pub tokens: TokenPair,
    token_version: i64,
    families: Vec<String>,
}

/// Issues a real token pair for `account` on `guard` (the default when `None`), recording the
/// account's token version and active sessions as the baseline (PHP `actingAsAccount`).
///
/// # Errors
///
/// When the guard is unknown or doesn't own the account, or issuing fails.
pub async fn acting_as(
    account: &dyn AuthAccount,
    guard: Option<&str>,
    amr: &[AuthMethodReference],
) -> Result<ActingAs> {
    let manager = crate::authentication().await?;
    let context = manager.guard(guard)?;
    let config = manager.registry().owning(context.name(), account)?;
    let token_version = fresh(&config, account).await?.token_version();
    let tokens = context
        .issue_tokens(
            account,
            &SessionContext::new(Some("127.0.0.1"), Some("Testing")),
            LoginMethod::Host,
            amr,
        )
        .await?;
    Ok(ActingAs {
        guard: config.name().to_owned(),
        tokens,
        token_version,
        families: families(account).await?,
    })
}

impl ActingAs {
    /// The access token, for `TestRequest::token`.
    #[must_use]
    pub fn bearer(&self) -> &str {
        &self.tokens.access_token
    }

    /// Asserts `reason` invalidated the account's tokens since [`acting_as`], as far as the
    /// guard's scope for it reaches (PHP `assertTokensInvalidated`).
    ///
    /// # Panics
    ///
    /// When the assertion fails, or the account can't be read.
    pub async fn assert_tokens_invalidated(&self, account: &dyn AuthAccount, reason: InvalidationReason) {
        assert_invalidated(&self.guard, account, reason, self.token_version, Some(&self.families)).await;
    }
}

/// Asserts `reason` moved the account's token version past `since` (PHP
/// `assertTokensInvalidated(…, since:)`); with scope `all`, no session may survive.
///
/// # Panics
///
/// When the assertion fails, or the guard or account can't be read.
pub async fn assert_tokens_invalidated_since(
    guard: &str,
    account: &dyn AuthAccount,
    reason: InvalidationReason,
    since: i64,
) {
    assert_invalidated(guard, account, reason, since, None).await;
}

/// Asserts a login activity of `type` with `outcome` was recorded on `guard` (PHP
/// `assertLoginActivity`).
///
/// # Panics
///
/// When none was recorded, or the table can't be read.
pub async fn assert_login_activity(guard: &str, r#type: ActivityType, outcome: ActivityOutcome) {
    let exists = LoginActivity::query()
        .filter(LoginActivity::guard.eq(guard))
        .filter(LoginActivity::r#type.eq(r#type))
        .filter(LoginActivity::outcome.eq(outcome))
        .exists()
        .await;
    assert!(
        matches!(exists, Ok(true)),
        "No [{guard}] login activity of type [{}] with outcome [{}] was recorded.",
        r#type.as_str(),
        outcome.as_str()
    );
}

async fn assert_invalidated(
    guard: &str,
    account: &dyn AuthAccount,
    reason: InvalidationReason,
    baseline: i64,
    seen: Option<&[String]>,
) {
    let manager = crate::authentication().await.unwrap_or_else(|error| panic!("{error}"));
    let config = manager
        .registry()
        .owning(guard, account)
        .unwrap_or_else(|error| panic!("{error}"));
    let version = fresh(&config, account)
        .await
        .unwrap_or_else(|error| panic!("{error}"))
        .token_version();
    let scope = config.settings().invalidation_scope(reason);
    if scope == InvalidationScope::None {
        assert_eq!(
            baseline,
            version,
            "The account token version moved although [{}] has scope [none].",
            reason.as_str()
        );
        return;
    }
    assert!(
        version > baseline,
        "The account token version did not move since {baseline}."
    );
    if scope == InvalidationScope::All {
        let active = families(account).await.unwrap_or_else(|error| panic!("{error}"));
        match seen {
            None => assert!(active.is_empty(), "Sessions survived an invalidation with scope [all]."),
            Some(seen) => assert!(
                !active.iter().any(|family| seen.contains(family)),
                "Sessions active at acting_as() survived an invalidation with scope [all]."
            ),
        }
    }
}

async fn fresh(config: &crate::guard::GuardConfig, account: &dyn AuthAccount) -> Result<Box<dyn AuthAccount>> {
    config
        .find_by_key(account.key())
        .await?
        .ok_or_else(|| crate::error::AuthenticationError::misconfigured("The account no longer exists."))
}

async fn families(account: &dyn AuthAccount) -> Result<Vec<String>> {
    Ok(refresh_tokens()
        .await?
        .list_sessions(&account.reference())
        .await?
        .into_iter()
        .map(|session| session.family_id.to_string())
        .collect())
}
