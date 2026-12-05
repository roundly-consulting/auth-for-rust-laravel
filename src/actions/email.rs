//! Email verification and change (PHP `Actions\Email\*`).

use serde_json::{Map, Value, json};

use crate::account::{AccountWrite, AuthAccount};
use crate::data::{EmailChangeData, NotificationData, SessionContext, VerificationData};
use crate::enums::{
    EmailVerificationMode, InvalidationReason, NotificationType, OneTimeTokenPurpose, ThrottleKind, UrlKind,
    VerificationChannel,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{EmailChangeRequested, EmailChanged, EmailVerificationSent, EmailVerified, emit};
use crate::guard::GuardConfig;
use crate::internal::{notify, ott, policy, sessions, throttle};

fn ensure_verification(guard: &GuardConfig) -> Result<()> {
    if guard.settings().verification.mode == EmailVerificationMode::Off {
        Err(AuthenticationError::LoginMethodDisabled)
    } else {
        Ok(())
    }
}

fn resend_key(guard: &GuardConfig, account: &dyn AuthAccount) -> String {
    format!(
        "authentication:{}:verification-resend:{}:{}",
        guard.name(),
        account.morph(),
        account.key()
    )
}

/// Mails a verification link or code.
#[derive(Debug, Clone, Copy, Default)]
pub struct SendEmailVerification;

impl SendEmailVerification {
    /// Sends it (nothing for a verified account).
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled` when verification is off.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &dyn AuthAccount,
        context: Option<&SessionContext>,
    ) -> Result<()> {
        guard.ensure_owns(account)?;
        ensure_verification(guard)?;
        let Some(email) = account.email() else {
            return Ok(());
        };
        if account.has_verified_email() {
            return Ok(());
        }
        let context = context.cloned().unwrap_or_default();
        let secret = ott::issue(
            guard,
            account,
            OneTimeTokenPurpose::EmailVerification,
            &email,
            &context,
            Map::new(),
        )
        .await?;
        let mut data = NotificationData::new(guard.name()).expires_at(secret.record.expires_at);
        if let Some(token) = &secret.token {
            data = data.url(guard.url(UrlKind::VerifyEmail, token, Some(&email)));
        }
        if let Some(code) = &secret.code {
            data = data.code(code.clone());
        }
        notify::send(guard, NotificationType::VerifyEmail, account, data).await?;
        emit(EmailVerificationSent {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await
    }
}

/// The signed-in account asks for a new verification mail.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestEmailVerification;

impl RequestEmailVerification {
    /// Sends it, at most once per resend window.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TooManyAttempts`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        account: &dyn AuthAccount,
        context: &SessionContext,
    ) -> Result<()> {
        guard.ensure_owns(account)?;
        ensure_verification(guard)?;
        let Some(email) = account.email().filter(|_| !account.has_verified_email()) else {
            return Ok(());
        };
        throttle::attempt(guard, &[ThrottleKind::EmailRequestAccount], Some(&email), context, None).await?;
        if throttle::cooldown(&resend_key(guard, account), guard.settings().verification.resend_decay).await? {
            SendEmailVerification.execute(guard, account, Some(context)).await?;
        }
        Ok(())
    }
}

/// A guest asks for a new verification mail (silently nothing for unknown addresses).
#[derive(Debug, Clone, Copy, Default)]
pub struct ResendEmailVerification;

impl ResendEmailVerification {
    /// Sends it, at most once per resend window.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TooManyAttempts`.
    pub async fn execute(&self, guard: &GuardConfig, email: &str, context: &SessionContext) -> Result<()> {
        ensure_verification(guard)?;
        let kinds = [
            ThrottleKind::EmailRequest,
            ThrottleKind::EmailRequestIp,
            ThrottleKind::EmailRequestAccount,
        ];
        throttle::attempt(guard, &kinds, Some(email), context, None).await?;
        let Some(account) = guard
            .find_by_email(email, false)
            .await?
            .filter(|account| !account.has_verified_email() && !account.is_disabled())
        else {
            return Ok(());
        };
        if throttle::cooldown(
            &resend_key(guard, account.as_ref()),
            guard.settings().verification.resend_decay,
        )
        .await?
        {
            SendEmailVerification
                .execute(guard, account.as_ref(), Some(context))
                .await?;
        }
        Ok(())
    }
}

/// Verifies an address with a link token or a code.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyEmail;

impl VerifyEmail {
    /// The verified account.
    ///
    /// # Errors
    ///
    /// `InvalidOneTimeToken`, `InvalidCode`, `TooManyAttempts`.
    pub async fn execute(&self, guard: &GuardConfig, data: &VerificationData) -> Result<Box<dyn AuthAccount>> {
        ensure_verification(guard)?;
        throttle::attempt(
            guard,
            &[ThrottleKind::Verification],
            data.email.as_deref(),
            &data.context,
            None,
        )
        .await?;
        let uses_code = guard.settings().verification.channel == VerificationChannel::Code;
        let mut account = if uses_code {
            let Some(email) = &data.email else {
                return Err(AuthenticationError::InvalidCode { attempts_left: None });
            };
            ott::verify_code(guard, OneTimeTokenPurpose::EmailVerification, email, &data.token, false)
                .await?
                .account
        } else {
            ott::consume(
                guard,
                OneTimeTokenPurpose::EmailVerification,
                &data.token,
                Some(&data.context),
            )
            .await?
            .account
        };
        if !account.has_verified_email() {
            account
                .write(AccountWrite {
                    email_verified_at: Some(Some(laravel::now().timestamp())),
                    ..AccountWrite::default()
                })
                .await?;
        }
        emit(EmailVerified {
            guard: guard.name().to_owned(),
            account: account.reference(),
        })
        .await?;
        Ok(account)
    }
}

/// Starts an email change: a confirmation link to the new address.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestEmailChange;

impl RequestEmailChange {
    /// Sends the confirmation (and, for a taken address, the account-exists mail instead).
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, a 422 for an invalid or unchanged address, `TooManyAttempts`.
    pub async fn execute(&self, guard: &GuardConfig, account: &dyn AuthAccount, data: &EmailChangeData) -> Result<()> {
        guard.ensure_owns(account)?;
        if !guard.settings().email_change.enabled {
            return Err(AuthenticationError::LoginMethodDisabled);
        }
        let new = guard.normalize(&data.new_email);
        let old = account.email().unwrap_or_default();
        policy::ensure_email("email", &new)?;
        if new == guard.normalize(&old) {
            return Err(AuthenticationError::invalid(
                "email",
                crate::support::mail::line("validation.email_unchanged", &[]),
            ));
        }
        throttle::attempt(
            guard,
            &[ThrottleKind::EmailRequestAccount],
            Some(&old),
            &data.context,
            None,
        )
        .await?;
        if let Some(holder) = guard.find_by_email(&new, true).await? {
            if throttle::account_exists_cooldown(guard, &new).await? {
                let locale = holder.locale().or_else(|| account.locale());
                notify::send_to(
                    guard,
                    NotificationType::AccountExists,
                    &new,
                    NotificationData::new(guard.name()),
                    locale.as_deref(),
                )
                .await?;
            }
            return notify_old(guard, account, &old, &new).await;
        }
        let mut payload = Map::new();
        payload.insert("old_email".to_owned(), json!(old));
        let secret = ott::issue(
            guard,
            account,
            OneTimeTokenPurpose::EmailChange,
            &new,
            &data.context,
            payload,
        )
        .await?;
        notify::send_to(
            guard,
            NotificationType::EmailChangeConfirmation,
            &new,
            NotificationData::new(guard.name())
                .url(guard.url(
                    UrlKind::ConfirmEmailChange,
                    secret.token.as_deref().unwrap_or_default(),
                    Some(&new),
                ))
                .expires_at(secret.record.expires_at),
            account.locale().as_deref(),
        )
        .await?;
        notify_old(guard, account, &old, &new).await?;
        emit(EmailChangeRequested {
            guard: guard.name().to_owned(),
            account: account.reference(),
            new_email: new,
        })
        .await
    }
}

async fn notify_old(guard: &GuardConfig, account: &dyn AuthAccount, old: &str, new: &str) -> Result<()> {
    if guard.settings().email_change.notify_old {
        notify::send_to(
            guard,
            NotificationType::EmailChangeRequested,
            old,
            NotificationData::new(guard.name()).replace("new_email", new),
            account.locale().as_deref(),
        )
        .await?;
    }
    Ok(())
}

/// Confirms an email change with the link sent to the new address.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfirmEmailChange;

impl ConfirmEmailChange {
    /// The account, with its new address.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `InvalidOneTimeToken`.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        token: &str,
        context: &SessionContext,
    ) -> Result<Box<dyn AuthAccount>> {
        if !guard.settings().email_change.enabled {
            return Err(AuthenticationError::LoginMethodDisabled);
        }
        let redeemed = ott::consume(guard, OneTimeTokenPurpose::EmailChange, token, Some(context)).await?;
        let mut account = redeemed.account;
        if account.is_disabled() {
            return Err(AuthenticationError::InvalidOneTimeToken);
        }
        let new = redeemed.record.email.clone();
        let old = account.email().unwrap_or_default();
        let expected = redeemed.record.payload_value("old_email").and_then(Value::as_str);
        if expected.is_none_or(|expected| guard.normalize(expected) != guard.normalize(&old)) {
            return Err(AuthenticationError::InvalidOneTimeToken);
        }
        if let Some(holder) = guard.find_by_email(&new, true).await?
            && holder.key() != account.key()
        {
            return Err(AuthenticationError::InvalidOneTimeToken);
        }
        let written = account
            .write(AccountWrite {
                email: Some(new.clone()),
                email_verified_at: Some(Some(laravel::now().timestamp())),
                ..AccountWrite::default()
            })
            .await;
        match written {
            // The unique index caught a concurrent claim of the address.
            Err(error) if super::registration::is_unique_violation(&error) => {
                return Err(AuthenticationError::InvalidOneTimeToken);
            }
            Err(error) => return Err(error),
            Ok(()) => {}
        }
        ott::invalidate(guard.name(), account.as_ref(), &[]).await?;
        sessions::invalidate_account_tokens(
            guard,
            account.as_mut(),
            InvalidationReason::EmailChanged,
            None,
            context,
            None,
        )
        .await?;
        notify::send_to(
            guard,
            NotificationType::EmailChanged,
            &old,
            NotificationData::new(guard.name()).replace("new_email", new.clone()),
            account.locale().as_deref(),
        )
        .await?;
        emit(EmailChanged {
            guard: guard.name().to_owned(),
            account: account.reference(),
            old_email: old,
            new_email: new,
        })
        .await?;
        Ok(account)
    }
}
