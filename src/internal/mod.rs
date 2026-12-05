//! The building blocks behind the actions (the PHP `@internal` actions and support classes).

pub(crate) mod activity;
pub(crate) mod bearer;
pub(crate) mod challenge;
pub(crate) mod factors;
pub(crate) mod lockout;
pub(crate) mod login;
pub(crate) mod notify;
pub(crate) mod ott;
pub(crate) mod policy;
pub(crate) mod reauth;
pub(crate) mod sessions;
pub(crate) mod throttle;
pub(crate) mod tokens;

use crate::error::{AuthenticationError, Result};

/// Runs `work` in one transaction on the default connection (the sibling crates' queries join it),
/// answering `work`'s own error as is. A failure of after-commit work (a host listener held for the
/// commit) is reported, not answered: the writes are committed and the caller carries on.
pub(crate) async fn atomically<T>(work: impl AsyncFnOnce() -> Result<T>) -> Result<T> {
    let mut failure: Option<AuthenticationError> = None;
    let mut done: Option<T> = None;
    // Boxed: the work is a whole action's future, and every caller would otherwise carry it.
    let outcome = Box::pin(laravel::db::transaction(async |_| match Box::pin(work()).await {
        Ok(value) => {
            done = Some(value);
            Ok(())
        }
        Err(error) => {
            failure = Some(error);
            Err(laravel::Error::msg("rolled back"))
        }
    }))
    .await;
    match (outcome, failure) {
        (_, Some(error)) => Err(error),
        (Err(error), None) if !error.is::<laravel::db::AfterCommitError>() => Err(error.into()),
        (outcome, None) => {
            if let Err(error) = outcome {
                laravel::report(error);
            }
            done.ok_or_else(|| AuthenticationError::Framework(laravel::Error::msg("the transaction returned nothing")))
        }
    }
}

/// Reports a failure of work that follows a committed write (a host listener, a mail, an activity
/// row): the write stands and the caller still gets its answer, so a retry never meets a spent
/// token or a half-finished login.
pub(crate) fn settle(result: Result<()>) {
    if let Err(error) = result {
        laravel::report(error);
    }
}
