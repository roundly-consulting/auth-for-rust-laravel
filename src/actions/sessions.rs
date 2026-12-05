//! Tokens and sessions (PHP `Actions\Tokens\*`, `Actions\Sessions\*`).

use jwt_for_rust_laravel::jwt;
use refresh_tokens_for_rust_laravel::{
    IssueContext, RedemptionAttempt, RefreshTokensError, RevocationReason, refresh_tokens,
};
use serde_json::Value;

use crate::account::AuthAccount;
use crate::data::{CurrentToken, InvalidationResult, LoginActivityData, SessionContext, SessionData, TokenPair};
use crate::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, InvalidationReason, LoginMethod, LogoutScope, ThrottleKind,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{LoggedOut, TokensIssued, TokensRefreshed, emit};
use crate::guard::GuardConfig;
use crate::internal::{activity, sessions, throttle, tokens};

/// Issues tokens for an account the host authenticated itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct IssueAccountTokens;

impl IssueAccountTokens {
    /// A new session's tokens.
    ///
    /// # Errors
    ///
    /// A foreign account, or a minting failure.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &dyn AuthAccount,
        context: &SessionContext,
        method: LoginMethod,
        auth_methods: &[AuthMethodReference],
    ) -> Result<TokenPair> {
        guard.ensure_owns(account)?;
        let issued = tokens::issue_token_pair(guard, account, method, auth_methods, context, None).await?;
        emit(TokensIssued {
            guard: guard.name().to_owned(),
            account: account.reference(),
            session_id: issued.session_id.clone(),
            jti: issued.access_token_id.clone(),
            method,
        })
        .await?;
        Ok(issued)
    }
}

/// Rotates a refresh token into a new pair.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefreshTokenPair;

impl RefreshTokenPair {
    /// The new pair, in the same session.
    ///
    /// # Errors
    ///
    /// `InvalidRefreshToken`, `RefreshSuperseded`, `TooManyAttempts`.
    #[allow(clippy::too_many_lines, reason = "one PHP action, step by step")]
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        refresh_token: &str,
        context: &SessionContext,
    ) -> Result<TokenPair> {
        throttle::attempt(
            guard,
            &[ThrottleKind::Refresh],
            None,
            context,
            Some(ActivityType::Refresh),
        )
        .await?;
        let api = refresh_tokens().await?;
        let redeemed = match api.attempt(refresh_token, Some(guard.morph())).await? {
            RedemptionAttempt::Superseded => {
                return Err(fail(
                    guard,
                    context,
                    None,
                    "superseded",
                    AuthenticationError::RefreshSuperseded,
                )
                .await);
            }
            RedemptionAttempt::Refused => {
                return Err(fail(
                    guard,
                    context,
                    None,
                    "unknown",
                    AuthenticationError::InvalidRefreshToken,
                )
                .await);
            }
            RedemptionAttempt::Redeemed(redeemed) => redeemed,
        };
        let family = redeemed.family_id.to_string();
        let owner = match crate::support::int_key(&redeemed.owner.id) {
            Some(key) => guard.find_by_key(key).await?,
            None => None,
        };
        let Some(owner) = owner else {
            return Err(fail(
                guard,
                context,
                None,
                "unknown",
                AuthenticationError::InvalidRefreshToken,
            )
            .await);
        };
        if owner.is_disabled() {
            api.revoke_session_by_family(&redeemed.owner, &family, RevocationReason::AccountDisabled)
                .await?;
            return Err(fail(
                guard,
                context,
                Some(owner.as_ref()),
                "disabled",
                AuthenticationError::InvalidRefreshToken,
            )
            .await);
        }
        let meta = redeemed.redeemed_token.meta.as_ref().map(|meta| &meta.0);
        if let Some(version) = tokens::meta_value(meta, "tv").and_then(Value::as_i64)
            && version != owner.token_version()
        {
            api.revoke_session_by_family(&redeemed.owner, &family, RevocationReason::Security)
                .await?;
            return Err(fail(
                guard,
                context,
                Some(owner.as_ref()),
                "revoked",
                AuthenticationError::InvalidRefreshToken,
            )
            .await);
        }
        let auth_time = tokens::meta_value(meta, "auth_time")
            .and_then(Value::as_i64)
            .and_then(|seconds| laravel::time::Timestamp::from_second(seconds).ok())
            .or_else(|| redeemed.redeemed_token.session_started_at())
            .unwrap_or_else(|| laravel::now().timestamp());
        let access = tokens::mint(
            tokens::build_request(
                guard,
                owner.as_ref(),
                &family,
                &AuthMethodReference::from_values(tokens::meta_value(meta, "amr")),
                auth_time,
            )
            .await?,
        )
        .await?;
        let mut issue = IssueContext::new()
            .access_reference(access.jti.clone())
            .family_id(family.clone())
            .ttl(guard.settings().tokens.refresh_ttl);
        if let Some(ip) = &context.ip_address {
            issue = issue.ip_address(ip.clone());
        }
        if let Some(agent) = &context.user_agent {
            issue = issue.user_agent(agent.clone());
        }
        let replacement = match api.issue(&redeemed.owner, issue).await {
            Ok(replacement) if replacement.token.revoked_at.is_none() => Some(replacement),
            Ok(_) | Err(RefreshTokensError::InvalidTokenFamily(_)) => None,
            Err(error) => return Err(error.into()),
        };
        let Some(replacement) = replacement else {
            jwt()
                .await?
                .denylist()
                .await?
                .deny(&access.jti, access.expires_at)
                .await?;
            return Err(fail(
                guard,
                context,
                Some(owner.as_ref()),
                "revoked",
                AuthenticationError::InvalidRefreshToken,
            )
            .await);
        };
        if let Some(previous) = redeemed
            .redeemed_token
            .access_reference
            .as_ref()
            .map(|reference| reference.expose().to_owned())
            .filter(|reference| !reference.is_empty())
        {
            let revoker = laravel::resolve::<dyn refresh_tokens_for_rust_laravel::AccessTokenRevoker>().await?;
            revoker.revoke(&previous).await?;
        }
        // Rotated: a failing listener is reported, not answered (the old refresh token is spent).
        crate::internal::settle(
            emit(TokensRefreshed {
                guard: guard.name().to_owned(),
                account: owner.reference(),
                session_id: family.clone(),
                jti: access.jti.clone(),
            })
            .await,
        );
        Ok(TokenPair {
            access_token: access.token,
            access_expires_at: access.expires_at,
            refresh_token: replacement.plain_text.expose().to_owned(),
            refresh_expires_at: replacement.token.expires_at,
            session_id: family,
            access_token_id: access.jti,
            token_type: "Bearer".to_owned(),
        })
    }
}

async fn fail(
    guard: &GuardConfig,
    context: &SessionContext,
    account: Option<&dyn AuthAccount>,
    reason: &str,
    error: AuthenticationError,
) -> AuthenticationError {
    let recorded = activity::record(
        guard,
        LoginActivityData::new(
            guard.name(),
            ActivityType::Refresh,
            ActivityOutcome::FailedToken,
            context,
        )
        .reason(reason)
        .account(account),
    )
    .await;
    match recorded {
        Ok(_) => error,
        Err(failure) => failure,
    }
}

/// Bumps the token version and revokes sessions per the guard's scope for a reason.
#[derive(Debug, Clone, Copy, Default)]
pub struct InvalidateAccountTokens;

impl InvalidateAccountTokens {
    /// What was applied, and the kept session's new tokens under `others`.
    ///
    /// # Errors
    ///
    /// A foreign account, or a framework failure.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        reason: InvalidationReason,
        keep: Option<&CurrentToken>,
        context: &SessionContext,
    ) -> Result<InvalidationResult> {
        sessions::invalidate_account_tokens(guard, account, reason, keep, context, None).await
    }
}

/// The account's live sessions, newest first.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListSessions;

impl ListSessions {
    /// The sessions; `current` marks the caller's.
    ///
    /// # Errors
    ///
    /// A foreign account, or a framework failure.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &dyn AuthAccount,
        current: Option<&str>,
    ) -> Result<Vec<SessionData>> {
        guard.ensure_owns(account)?;
        let rows = refresh_tokens().await?.list_sessions(&account.reference()).await?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let meta = row.meta.as_ref().map(|meta| &meta.0);
                let family = row.family_id.to_string();
                SessionData {
                    current: current.is_some_and(|current| current == family),
                    device_name: tokens::meta_value(meta, "device_name")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    auth_methods: tokens::meta_value(meta, "amr")
                        .and_then(Value::as_array)
                        .map_or_default(|values| values.iter().filter_map(Value::as_str).map(str::to_owned).collect()),
                    started_at: row.session_started_at().unwrap_or(row.expires_at),
                    last_used_at: row.created_at.unwrap_or(row.expires_at),
                    expires_at: row.expires_at,
                    ip_address: row.ip_address,
                    user_agent: row.user_agent,
                    browser: row.browser,
                    os: row.os,
                    device_type: row.device_type,
                    country: row.country,
                    city: row.city,
                    id: family,
                }
            })
            .collect())
    }
}

/// Signs the current session out.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogoutCurrentSession;

impl LogoutCurrentSession {
    /// Denies the access token and revokes its session.
    ///
    /// # Errors
    ///
    /// A foreign account, or a framework failure.
    pub async fn execute(&self, guard: &GuardConfig, account: &dyn AuthAccount, current: &CurrentToken) -> Result<()> {
        guard.ensure_owns(account)?;
        jwt()
            .await?
            .denylist()
            .await?
            .deny(&current.jti, current.expires_at)
            .await?;
        let revoked = match &current.session_id {
            Some(session) => {
                refresh_tokens()
                    .await?
                    .revoke_session_by_family(&account.reference(), session, RevocationReason::Logout)
                    .await?
            }
            None => false,
        };
        emit(LoggedOut {
            guard: guard.name().to_owned(),
            account: account.reference(),
            scope: LogoutScope::Current,
            revoked: u64::from(revoked),
        })
        .await
    }
}

/// Signs one session out.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogoutSession;

impl LogoutSession {
    /// Revokes the session.
    ///
    /// # Errors
    ///
    /// `SessionNotFound` for a malformed or unknown id.
    pub async fn execute(&self, guard: &GuardConfig, account: &dyn AuthAccount, session_id: &str) -> Result<()> {
        guard.ensure_owns(account)?;
        if laravel::str::Uuid::parse_str(session_id).is_err() {
            return Err(AuthenticationError::SessionNotFound);
        }
        if !refresh_tokens()
            .await?
            .revoke_session_by_family(&account.reference(), session_id, RevocationReason::Logout)
            .await?
        {
            return Err(AuthenticationError::SessionNotFound);
        }
        emit(LoggedOut {
            guard: guard.name().to_owned(),
            account: account.reference(),
            scope: LogoutScope::Session,
            revoked: 1,
        })
        .await
    }
}

/// Signs every other session out.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogoutOtherSessions;

impl LogoutOtherSessions {
    /// The sessions revoked.
    ///
    /// # Errors
    ///
    /// A foreign account, or a framework failure.
    pub async fn execute(&self, guard: &GuardConfig, account: &dyn AuthAccount, current: &CurrentToken) -> Result<u64> {
        guard.ensure_owns(account)?;
        let revoked = refresh_tokens()
            .await?
            .revoke_all_sessions_except(
                &account.reference(),
                current.session_id.as_deref(),
                RevocationReason::LogoutAll,
            )
            .await?;
        emit(LoggedOut {
            guard: guard.name().to_owned(),
            account: account.reference(),
            scope: LogoutScope::Others,
            revoked,
        })
        .await?;
        Ok(revoked)
    }
}

/// Signs every session out and invalidates outstanding links.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogoutEverywhere;

impl LogoutEverywhere {
    /// The sessions revoked.
    ///
    /// # Errors
    ///
    /// A foreign account, or a framework failure.
    pub async fn execute(&self, guard: &GuardConfig, account: &mut dyn AuthAccount) -> Result<u64> {
        let revoked = sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::Logout,
            None,
            &SessionContext::default(),
            None,
        )
        .await?
        .revoked;
        emit(LoggedOut {
            guard: guard.name().to_owned(),
            account: account.reference(),
            scope: LogoutScope::Everywhere,
            revoked,
        })
        .await?;
        Ok(revoked)
    }
}
