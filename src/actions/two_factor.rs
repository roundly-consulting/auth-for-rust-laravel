//! Two-factor of a signed-in account (PHP `Actions\TwoFactor\*`).

use package_toolkit_for_rust_laravel::reference::ModelRef;
use two_factor_for_rust_laravel::{TwoFactorAccount, TwoFactorError, two_factor};

use crate::account::AuthAccount;
use crate::data::{
    ActorData, CurrentToken, NotificationData, RecoveryCodesData, SessionContext, TokenPair, TwoFactorSetupData,
    TwoFactorStatusData,
};
use crate::enums::{InvalidationReason, NotificationType, TwoFactorMode};
use crate::error::{AuthenticationError, Result};
use crate::events::{RecoveryCodesRegenerated, TwoFactorDisabled, TwoFactorEnabled, emit};
use crate::guard::GuardConfig;
use crate::internal::{notify, reauth, sessions};

fn ensure_enabled(guard: &GuardConfig) -> Result<()> {
    if guard.settings().two_factor.mode == TwoFactorMode::Off {
        Err(AuthenticationError::LoginMethodDisabled)
    } else {
        Ok(())
    }
}

fn user(account: &mut dyn AuthAccount) -> Result<&mut dyn TwoFactorAccount> {
    account
        .two_factor()
        .ok_or_else(|| AuthenticationError::misconfigured("The account model does not use two-factor authentication."))
}

fn is_enabled(account: &dyn AuthAccount) -> bool {
    account
        .two_factor_ref()
        .is_some_and(|user| user.two_factor_state().enabled())
}

/// The account's two-factor status and the guard's mode.
#[derive(Debug, Clone, Copy, Default)]
pub struct GetTwoFactorStatus;

impl GetTwoFactorStatus {
    /// The status.
    ///
    /// # Errors
    ///
    /// A foreign account.
    pub async fn execute(&self, guard: &GuardConfig, account: &mut dyn AuthAccount) -> Result<TwoFactorStatusData> {
        guard.ensure_owns(account)?;
        let status = two_factor().await?.for_user(user(account)?).status().await?;
        Ok(TwoFactorStatusData {
            enabled: status.enabled,
            pending: status.pending,
            recovery_codes_remaining: i64::try_from(status.recovery_codes_remaining).unwrap_or(i64::MAX),
            mode: guard.settings().two_factor.mode,
        })
    }
}

/// Starts a two-factor enrolment.
#[derive(Debug, Clone, Copy, Default)]
pub struct StartTwoFactorEnrolment;

impl StartTwoFactorEnrolment {
    /// The secret, URI, QR code and recovery codes.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TwoFactorAlreadyEnabled`.
    pub async fn execute(&self, guard: &GuardConfig, account: &mut dyn AuthAccount) -> Result<TwoFactorSetupData> {
        guard.ensure_owns(account)?;
        ensure_enabled(guard)?;
        super::challenges::start_two_factor(guard, account).await
    }
}

/// Confirms a two-factor enrolment with a first code.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfirmTwoFactorEnrolment;

impl ConfirmTwoFactorEnrolment {
    /// The kept session's new tokens.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `InvalidCode`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        code: &str,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
    ) -> Result<Option<TokenPair>> {
        guard.ensure_owns(account)?;
        ensure_enabled(guard)?;
        if is_enabled(account) {
            return Err(AuthenticationError::InvalidCode { attempts_left: None });
        }
        match two_factor().await?.for_user(user(account)?).confirm(code).await {
            Ok(()) => {}
            Err(
                TwoFactorError::InvalidCode | TwoFactorError::NotPending | TwoFactorError::NotPendingAlreadyEnabled,
            ) => {
                return Err(AuthenticationError::InvalidCode { attempts_left: None });
            }
            Err(error) => return Err(error.into()),
        }
        emit(TwoFactorEnabled {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await?;
        notify::send(
            guard,
            NotificationType::TwoFactorEnabled,
            account,
            NotificationData::new(guard.name()),
        )
        .await?;
        let context = context.cloned().unwrap_or_default();
        Ok(sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::TwoFactorChanged,
            current,
            &context,
            None,
        )
        .await?
        .tokens)
    }
}

/// Turns two-factor off (optional mode only).
#[derive(Debug, Clone, Copy, Default)]
pub struct DisableTwoFactor;

impl DisableTwoFactor {
    /// The kept session's new tokens.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TwoFactorRequired`, `TwoFactorNotEnabled`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
        actor: Option<&ModelRef>,
    ) -> Result<Option<TokenPair>> {
        guard.ensure_owns(account)?;
        let actor = reauth::other_actor(account, actor, current)?;
        let data = NotificationData::new(guard.name()).actor(actor.as_ref().map(ActorData::of));
        match guard.settings().two_factor.mode {
            TwoFactorMode::Off => return Err(AuthenticationError::LoginMethodDisabled),
            TwoFactorMode::Required => return Err(AuthenticationError::TwoFactorRequired),
            TwoFactorMode::Optional => {}
        }
        if !is_enabled(account) {
            return Err(AuthenticationError::TwoFactorNotEnabled);
        }
        two_factor().await?.for_user(user(account)?).disable().await?;
        emit(TwoFactorDisabled {
            guard: guard.name().to_owned(),
            account: account.reference(),
            actor,
        })
        .await?;
        notify::send(guard, NotificationType::TwoFactorDisabled, account, data).await?;
        let context = context.cloned().unwrap_or_default();
        Ok(sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::TwoFactorChanged,
            current,
            &context,
            None,
        )
        .await?
        .tokens)
    }
}

/// Replaces the recovery codes.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegenerateRecoveryCodes;

impl RegenerateRecoveryCodes {
    /// The new codes, and the kept session's new tokens.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TwoFactorNotEnabled`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &mut dyn AuthAccount,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
    ) -> Result<RecoveryCodesData> {
        guard.ensure_owns(account)?;
        ensure_enabled(guard)?;
        if !is_enabled(account) {
            return Err(AuthenticationError::TwoFactorNotEnabled);
        }
        let codes = two_factor()
            .await?
            .for_user(user(account)?)
            .recovery_codes()
            .regenerate()
            .await?;
        emit(RecoveryCodesRegenerated {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await?;
        let context = context.cloned().unwrap_or_default();
        let tokens = sessions::invalidate_account_tokens(
            guard,
            account,
            InvalidationReason::TwoFactorChanged,
            current,
            &context,
            None,
        )
        .await?
        .tokens;
        Ok(RecoveryCodesData { codes, tokens })
    }
}
