//! Token invalidation (PHP `InvalidateAccountTokens`).

use jwt_for_rust_laravel::jwt;
use laravel::model::update;
use package_toolkit_for_rust_laravel::database::query;
use refresh_tokens_for_rust_laravel::refresh_tokens;
use serde_json::Value;

use crate::account::AuthAccount;
use crate::data::{CurrentToken, InvalidationResult, SessionContext};
use crate::enums::{AuthMethodReference, InvalidationReason, InvalidationScope, LoginMethod, OneTimeTokenPurpose};
use crate::error::Result;
use crate::events::{AccountTokensInvalidated, TokensIssued, emit};
use crate::guard::GuardConfig;
use crate::models::LoginChallenge;

/// Bumps the token version and revokes sessions, challenges and credential links per the
/// guard's scope for `reason`; under `others`, re-issues the kept session's tokens.
pub(crate) async fn invalidate_account_tokens(
    guard: &GuardConfig,
    account: &mut dyn AuthAccount,
    reason: InvalidationReason,
    keep: Option<&CurrentToken>,
    context: &SessionContext,
    except_challenge_id: Option<i64>,
) -> Result<InvalidationResult> {
    guard.ensure_owns(account)?;
    let scope = guard.settings().invalidation_scope(reason);
    if scope == InvalidationScope::None {
        if reason.always_invalidates_one_time_tokens() {
            super::ott::invalidate(guard.name(), account, OneTimeTokenPurpose::CREDENTIAL_PURPOSES).await?;
        }
        return Ok(InvalidationResult {
            scope,
            revoked: 0,
            tokens: None,
        });
    }
    // One transaction (PHP `InvalidateAccountTokens`): a failed revoke rolls the version bump back
    // with it, so the account never reads as "everything revoked" while sessions stay live.
    let (result, issued_method) =
        super::atomically(async || writes(guard, account, reason, scope, keep, context, except_challenge_id).await)
            .await?;
    // Committed: a failing listener is reported, not answered.
    super::settle(
        async {
            if let (Some(issued), Some(method)) = (&result.tokens, issued_method) {
                emit(TokensIssued {
                    guard: guard.name().to_owned(),
                    account: account.reference(),
                    session_id: issued.session_id.clone(),
                    jti: issued.access_token_id.clone(),
                    method,
                })
                .await?;
            }
            emit(AccountTokensInvalidated {
                guard: guard.name().to_owned(),
                account: account.reference(),
                reason,
                scope: result.scope,
                revoked: result.revoked,
            })
            .await?;
            Ok(())
        }
        .await,
    );
    Ok(result)
}

async fn writes(
    guard: &GuardConfig,
    account: &mut dyn AuthAccount,
    reason: InvalidationReason,
    scope: InvalidationScope,
    keep: Option<&CurrentToken>,
    context: &SessionContext,
    except_challenge_id: Option<i64>,
) -> Result<(InvalidationResult, Option<LoginMethod>)> {
    let api = refresh_tokens().await?;
    let owner = account.reference();
    let kept = match (scope, keep.and_then(|keep| keep.session_id.as_deref())) {
        (InvalidationScope::Others, Some(session)) => api.find_session(&owner, session).await?,
        _ => None,
    };
    account.bump_token_version().await?;
    let revoked = api.revoke_all_sessions(&owner, reason.revocation_reason()).await?;
    let mut challenges = query::<LoginChallenge>()
        .filter(LoginChallenge::live())
        .filter(LoginChallenge::guard.eq(guard.name()))
        .filter(LoginChallenge::account_type.eq(account.morph()))
        .filter(LoginChallenge::account_id.eq(account.key()))
        .filter(LoginChallenge::active());
    if let Some(except) = except_challenge_id {
        challenges = challenges.filter(LoginChallenge::id.ne(except));
    }
    update!(challenges {
        invalidated_at: Some(laravel::now().timestamp()),
        invalidated_reason: Some("superseded".to_owned()),
    })
    .await?;
    super::ott::invalidate(guard.name(), account, OneTimeTokenPurpose::CREDENTIAL_PURPOSES).await?;
    if let Some(keep) = keep {
        jwt().await?.denylist().await?.deny(&keep.jti, keep.expires_at).await?;
    }
    let mut tokens = None;
    let mut issued_method = None;
    if let Some(kept) = &kept {
        let meta = kept.meta.as_ref().map(|meta| &meta.0);
        let method = super::tokens::meta_value(meta, "method")
            .and_then(Value::as_str)
            .and_then(LoginMethod::parse)
            .unwrap_or(LoginMethod::Host);
        let auth_time = super::tokens::meta_value(meta, "auth_time")
            .and_then(Value::as_i64)
            .and_then(|seconds| laravel::time::Timestamp::from_second(seconds).ok())
            .or_else(|| kept.session_started_at());
        let issued = super::tokens::issue_token_pair(
            guard,
            account,
            method,
            &AuthMethodReference::from_values(super::tokens::meta_value(meta, "amr")),
            context,
            auth_time,
        )
        .await?;
        issued_method = Some(method);
        tokens = Some(issued);
    }
    let applied = if kept.is_some() {
        InvalidationScope::Others
    } else {
        InvalidationScope::All
    };
    Ok((
        InvalidationResult {
            scope: applied,
            revoked,
            tokens,
        },
        issued_method,
    ))
}
