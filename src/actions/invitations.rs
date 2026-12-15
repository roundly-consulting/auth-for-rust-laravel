//! Invitations (PHP `Actions\Invitations\*`).

use laravel::db::{Values, col};
use laravel::model::{create, update};
use laravel::pagination::Paginator;
use package_toolkit_for_rust_laravel::database::query;
use serde_json::Value;

use crate::account::AuthAccount;
use crate::data::{
    AcceptInvitationData, InvitationData, InvitationLink, LoginActivityData, NewAccountData, NotificationData,
    RegistrationResult,
};
use crate::enums::{
    ActivityOutcome, ActivityType, AuthMethodReference, EmailVerificationMode, InvitationStatus, LoginMethod,
    NotificationType, RegistrationMode, RegistrationStatus, ThrottleKind, UrlKind,
};
use crate::error::{AuthenticationError, Result};
use crate::events::{
    AccountRegistered, InvitationAccepted, InvitationCreated, InvitationRevoked, InvitationSent, emit,
};
use crate::guard::GuardConfig;
use crate::internal::{activity, login, notify, policy, throttle};
use crate::models::{Digest, Invitation};
use crate::support::hasher;

const PURPOSE: &str = "invitation";

fn ensure_enabled(guard: &GuardConfig) -> Result<()> {
    if guard.settings().invitations.enabled {
        Ok(())
    } else {
        Err(AuthenticationError::LoginMethodDisabled)
    }
}

fn ensure_guard(guard: &GuardConfig, invitation: &Invitation) -> Result<()> {
    if invitation.guard == guard.name() {
        Ok(())
    } else {
        Err(AuthenticationError::InvitationNotFound)
    }
}

async fn reload(invitation: &Invitation) -> Result<Invitation> {
    query::<Invitation>()
        .filter(Invitation::id.eq(invitation.id))
        .first()
        .await?
        .ok_or(AuthenticationError::InvitationNotFound)
}

/// Creates (and by default mails) an invitation.
#[derive(Debug, Clone, Copy, Default)]
pub struct CreateInvitation;

impl CreateInvitation {
    /// The invitation and its link.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, a 422 for a bad or taken address or locale.
    pub async fn execute(&self, guard: &GuardConfig, data: &InvitationData) -> Result<InvitationLink> {
        ensure_enabled(guard)?;
        let email = guard.normalize(&data.email);
        let mut errors = Vec::new();
        let email_errors = policy::email_errors("email", &email);
        if !email_errors.is_empty() {
            errors.push(("email".to_owned(), email_errors));
        }
        if let Some(locale) = &data.locale
            && !policy::is_supported_locale(guard, locale)
        {
            errors.push(("locale".to_owned(), vec![policy::locale_message()]));
        }
        if !errors.is_empty() {
            return Err(AuthenticationError::Validation { errors });
        }
        // The inviter shares the account key type (PHP's `inviter` morph is typed by
        // `authentication.key_type`): another type is refused, never stored without its key.
        let inviter_id = match &data.invited_by {
            Some(inviter) => Some(crate::keys::parse(&inviter.id).ok_or_else(|| {
                AuthenticationError::InvalidArgument(format!(
                    "Only {} inviter keys are supported, [{}] given.",
                    crate::keys::described(),
                    inviter.id
                ))
            })?),
            None => None,
        };
        let settings = guard.settings();
        if !settings.invitations.allow_existing_email && guard.email_taken(&email).await? {
            return Err(AuthenticationError::invalid(
                "email",
                crate::support::mail::line("validation.email_taken", &[]),
            ));
        }
        if data.replace_pending.unwrap_or(settings.invitations.replace_pending) {
            let pending = query::<Invitation>()
                .filter(Invitation::live())
                .filter(Invitation::guard.eq(guard.name()))
                .filter(Invitation::email.eq(email.as_str()))
                .filter(Invitation::pending())
                .get()
                .await?;
            for mut invitation in pending {
                let now = laravel::now().timestamp();
                update!(query::<Invitation>().filter(Invitation::id.eq(invitation.id)) {
                    revoked_at: Some(now),
                })
                .await?;
                invitation.revoked_at = Some(now);
                emit(InvitationRevoked {
                    guard: guard.name().to_owned(),
                    invitation,
                })
                .await?;
            }
        }
        let invitation = create!(Invitation {
            guard: guard.name().to_owned(),
            email: email,
            inviter_type: data.invited_by.as_ref().map(|inviter| inviter.kind.clone()),
            inviter_id: inviter_id,
            payload: if data.payload.is_empty() {
                None
            } else {
                Some(laravel::db::Json(data.payload.clone()))
            },
            locale: data.locale.clone(),
            send_count: 0_i64,
            expires_at: crate::support::after(data.ttl.unwrap_or(settings.invitations.ttl)),
        })
        .await?;
        emit(InvitationCreated {
            guard: guard.name().to_owned(),
            invitation: invitation.clone(),
        })
        .await?;
        SendInvitation.execute(guard, &invitation, data.send).await
    }
}

/// Issues a fresh link for an invitation, mailing it when `notify`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SendInvitation;

impl SendInvitation {
    /// The invitation and its new link (earlier links stop working).
    ///
    /// # Errors
    ///
    /// `InvitationNotFound`, `InvalidInvitation`, `InvitationSendLimitReached`.
    pub async fn execute(&self, guard: &GuardConfig, invitation: &Invitation, notify: bool) -> Result<InvitationLink> {
        ensure_guard(guard, invitation)?;
        if !invitation.is_pending() {
            return Err(AuthenticationError::InvalidInvitation);
        }
        let settings = guard.settings();
        let token = crate::support::url_safe_token(64)?;
        let hash = hasher::link(guard.name(), PURPOSE, &token)?;
        let row = query::<Invitation>()
            .filter(Invitation::id.eq(invitation.id))
            .filter(Invitation::guard.eq(guard.name()));
        if notify {
            let sent = row
                .filter(Invitation::send_count.lt(settings.invitations.max_sends))
                .update_values(
                    Values::new()
                        .set("send_count", col("send_count") + 1_i64)
                        .set("token_hash", hash)
                        .set("last_sent_at", laravel::now().timestamp()),
                )
                .await?;
            if sent == 0 {
                return Err(
                    if reload(invitation).await?.send_count >= settings.invitations.max_sends {
                        AuthenticationError::InvitationSendLimitReached
                    } else {
                        AuthenticationError::InvalidInvitation
                    },
                );
            }
        } else {
            update!(row {
                token_hash: Some(Digest::new(hash)),
            })
            .await?;
        }
        let invitation = reload(invitation).await?;
        let url = guard.url(UrlKind::Invitation, &token, Some(&invitation.email));
        if notify {
            let mut data = NotificationData::new(guard.name())
                .url(url.clone())
                .expires_at(invitation.expires_at);
            for key in &settings.invitations.mail_payload_keys {
                let value = match invitation.payload_value(key) {
                    Some(Value::String(text)) => text.chars().take(255).collect(),
                    Some(Value::Number(number)) if number.is_i64() || number.is_u64() => number.to_string(),
                    _ => String::new(),
                };
                data = data.replace(key.clone(), value);
            }
            notify::send_to(
                guard,
                NotificationType::Invitation,
                &invitation.email,
                data,
                invitation.locale.as_deref(),
            )
            .await?;
            emit(InvitationSent {
                guard: guard.name().to_owned(),
                invitation: invitation.clone(),
            })
            .await?;
        }
        Ok(InvitationLink { invitation, token, url })
    }
}

/// Mails an invitation again, within its send limit and cooldown.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResendInvitation;

impl ResendInvitation {
    /// The invitation and its new link.
    ///
    /// # Errors
    ///
    /// `InvitationNotFound`, `InvalidInvitation`, `InvitationSendLimitReached`, `TooManyAttempts`.
    pub async fn execute(&self, guard: &GuardConfig, invitation: &Invitation) -> Result<InvitationLink> {
        ensure_guard(guard, invitation)?;
        let settings = guard.settings();
        let now = laravel::now().timestamp();
        if !invitation.is_pending() {
            return Err(AuthenticationError::InvalidInvitation);
        }
        if invitation.send_count >= settings.invitations.max_sends {
            return Err(AuthenticationError::InvitationSendLimitReached);
        }
        let cooldown = settings.invitations.resend_cooldown;
        let wait = |last: Option<laravel::time::Timestamp>| {
            last.map(|last| {
                last.as_second()
                    .saturating_add(cooldown)
                    .saturating_sub(now.as_second())
            })
            .filter(|seconds| *seconds > 0)
        };
        if let Some(seconds) = wait(invitation.last_sent_at) {
            return Err(AuthenticationError::too_many_attempts(seconds.unsigned_abs()));
        }
        if cooldown > 0 {
            let reserved = query::<Invitation>()
                .filter(Invitation::id.eq(invitation.id))
                .filter(Invitation::guard.eq(guard.name()))
                .filter(
                    Invitation::last_sent_at.is_null() | Invitation::last_sent_at.le(crate::support::after(-cooldown)),
                )
                .update_values(Values::new().set("last_sent_at", now))
                .await?;
            if reserved == 0 {
                let seconds = wait(reload(invitation).await?.last_sent_at).unwrap_or(cooldown);
                return Err(AuthenticationError::too_many_attempts(seconds.unsigned_abs()));
            }
        }
        SendInvitation.execute(guard, invitation, true).await
    }
}

/// Revokes a pending invitation.
#[derive(Debug, Clone, Copy, Default)]
pub struct RevokeInvitation;

impl RevokeInvitation {
    /// The invitation as it is now.
    ///
    /// # Errors
    ///
    /// `InvitationNotFound`.
    pub async fn execute(&self, guard: &GuardConfig, invitation: &Invitation) -> Result<Invitation> {
        ensure_guard(guard, invitation)?;
        let revoked = update!(query::<Invitation>()
            .filter(Invitation::id.eq(invitation.id))
            .filter(Invitation::guard.eq(guard.name()))
            .filter(Invitation::accepted_at.is_null())
            .filter(Invitation::revoked_at.is_null()) {
            revoked_at: Some(laravel::now().timestamp()),
        })
        .await?;
        let invitation = reload(invitation).await?;
        if revoked > 0 {
            emit(InvitationRevoked {
                guard: invitation.guard.clone(),
                invitation: invitation.clone(),
            })
            .await?;
        }
        Ok(invitation)
    }
}

/// The guard's invitations, newest first.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListInvitations;

impl ListInvitations {
    /// A page of them (`per_page` clamped to 1–100).
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn execute(
        &self,
        guard: &GuardConfig,
        status: Option<InvitationStatus>,
        per_page: u64,
        page: Option<u64>,
    ) -> Result<Paginator<Invitation>> {
        let mut rows = query::<Invitation>()
            .filter(Invitation::live())
            .filter(Invitation::guard.eq(guard.name()));
        if let Some(status) = status {
            rows = rows.filter(Invitation::with_status(status));
        }
        Ok(rows
            .order_by(Invitation::created_at.desc())
            .order_by(Invitation::id.desc())
            .paginate(per_page.clamp(1, 100))
            .page(page)
            .await?)
    }
}

/// The pending invitation a link token names.
#[derive(Debug, Clone, Copy, Default)]
pub struct PreviewInvitation;

impl PreviewInvitation {
    /// The invitation.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `InvalidInvitation`, and with `distinct_errors`
    /// `InvitationAlreadyAccepted` / `InvitationRevoked` / `InvitationExpired`.
    pub async fn execute(&self, guard: &GuardConfig, token: &str) -> Result<Invitation> {
        ensure_enabled(guard)?;
        let hash = Digest::new(hasher::link(guard.name(), PURPOSE, token)?);
        let rows = || {
            query::<Invitation>()
                .filter(Invitation::live())
                .filter(Invitation::guard.eq(guard.name()))
                .filter(Invitation::token_hash.eq(Some(hash.clone())))
        };
        if let Some(invitation) = rows().filter(Invitation::pending()).first().await? {
            return Ok(invitation);
        }
        if !guard.settings().invitations.distinct_errors {
            return Err(AuthenticationError::InvalidInvitation);
        }
        Err(match rows().first().await?.map(|invitation| invitation.status()) {
            Some(InvitationStatus::Accepted) => AuthenticationError::InvitationAlreadyAccepted,
            Some(InvitationStatus::Revoked) => AuthenticationError::InvitationRevoked,
            Some(InvitationStatus::Expired) => AuthenticationError::InvitationExpired,
            _ => AuthenticationError::InvalidInvitation,
        })
    }
}

/// Accepts an invitation: creates the account and signs it in.
#[derive(Debug, Clone, Copy, Default)]
pub struct AcceptInvitation;

impl AcceptInvitation {
    /// How it ended.
    ///
    /// # Errors
    ///
    /// `RegistrationClosed`, `InvalidInvitation` (and its distinct variants),
    /// `InvitationEmailMismatch`, a 422, `TooManyAttempts`.
    #[allow(clippy::too_many_lines, reason = "one PHP action, step by step")]
    pub async fn execute(&self, guard: &GuardConfig, data: &AcceptInvitationData) -> Result<RegistrationResult> {
        let settings = guard.settings();
        if settings.registration.mode == RegistrationMode::Closed {
            return Err(AuthenticationError::RegistrationClosed);
        }
        throttle::attempt(
            guard,
            &[ThrottleKind::Registration],
            None,
            &data.context,
            Some(ActivityType::InvitationAccepted),
        )
        .await?;
        let invitation = PreviewInvitation.execute(guard, &data.token).await?;
        refuse_other_email(guard, &invitation, data).await?;
        let email = match &data.email {
            Some(email) if !settings.invitations.lock_email => guard.normalize(email),
            _ => invitation.email.clone(),
        };
        let verified = email == invitation.email;
        let attributes =
            super::registration::validate_registration(guard, &email, data.password.as_deref(), &data.attributes)
                .await?;
        let new = NewAccountData {
            email: email.clone(),
            password: data.password.clone(),
            locale: if settings.locale.store_on_registration {
                invitation.locale.clone().or_else(|| data.context.locale.clone())
            } else {
                None
            },
            timezone: data.context.timezone.clone(),
            email_verified: verified,
            attributes,
        };
        let mut failure: Option<AuthenticationError> = None;
        let created =
            laravel::db::transaction(
                async |_| match claim_and_create(guard, &invitation, &email, new).await {
                    Ok(account) => Ok(account),
                    Err(error) => {
                        failure = Some(error);
                        Err(laravel::Error::msg("invitation acceptance rolled back"))
                    }
                },
            )
            .await;
        let account = match (created, failure) {
            (Ok(account), _) => account,
            (Err(_), Some(error))
                if matches!(error, AuthenticationError::InvitationAddressTaken)
                    || super::registration::is_unique_violation(&error) =>
            {
                exists(guard, &email, &invitation).await?;
                return Err(AuthenticationError::InvalidInvitation);
            }
            (Err(_), Some(error)) => return Err(error),
            (Err(error), None) => return Err(error.into()),
        };
        let invitation = reload(&invitation).await?;
        // Committed: a failing listener, mail or activity row is reported, not answered.
        crate::internal::settle(
            async {
                emit(AccountRegistered {
                    guard: guard.name().to_owned(),
                    account: account.reference(),
                    via: LoginMethod::Invitation,
                })
                .await?;
                emit(InvitationAccepted {
                    guard: guard.name().to_owned(),
                    invitation,
                    account: account.reference(),
                })
                .await?;
                activity::record(
                    guard,
                    LoginActivityData::new(
                        guard.name(),
                        ActivityType::InvitationAccepted,
                        ActivityOutcome::Succeeded,
                        &data.context,
                    )
                    .method(LoginMethod::Invitation.as_str())
                    .account(Some(account.as_ref()))
                    .identifier(Some(&email)),
                )
                .await?;
                if !verified && settings.verification.mode != EmailVerificationMode::Off {
                    super::email::SendEmailVerification
                        .execute(guard, account.as_ref(), Some(&data.context))
                        .await?;
                }
                Ok(())
            }
            .await,
        );
        if !verified && settings.verification.mode == EmailVerificationMode::RequiredForLogin {
            return Ok(RegistrationResult {
                status: RegistrationStatus::VerificationRequired,
                login: None,
            });
        }
        let amr = if verified {
            vec![AuthMethodReference::Email]
        } else {
            Vec::new()
        };
        match login::complete_first_factor(guard, account, LoginMethod::Invitation, &data.context, amr, None).await {
            Ok(login) => Ok(RegistrationResult {
                status: RegistrationStatus::Authenticated,
                login: Some(login),
            }),
            Err(AuthenticationError::EnrolmentRequired) => Ok(RegistrationResult {
                status: if verified {
                    RegistrationStatus::Accepted
                } else {
                    RegistrationStatus::VerificationRequired
                },
                login: None,
            }),
            Err(error) => Err(error),
        }
    }
}

async fn refuse_other_email(guard: &GuardConfig, invitation: &Invitation, data: &AcceptInvitationData) -> Result<()> {
    let settings = guard.settings();
    let Some(given) = &data.email else {
        return Ok(());
    };
    if !settings.invitations.lock_email || !settings.invitations.reject_other_email {
        return Ok(());
    }
    let given = guard.normalize(given);
    if given.to_lowercase() == invitation.email.to_lowercase() {
        return Ok(());
    }
    activity::record(
        guard,
        LoginActivityData::new(
            guard.name(),
            ActivityType::InvitationAccepted,
            ActivityOutcome::FailedCredentials,
            &data.context,
        )
        .method(LoginMethod::Invitation.as_str())
        .reason("invitation_email_mismatch")
        .identifier(Some(&given)),
    )
    .await?;
    Err(AuthenticationError::InvitationEmailMismatch)
}

async fn claim_and_create(
    guard: &GuardConfig,
    invitation: &Invitation,
    email: &str,
    new: NewAccountData,
) -> Result<Box<dyn AuthAccount>> {
    let now = laravel::now().timestamp();
    let claimed = update!(query::<Invitation>()
        .filter(Invitation::id.eq(invitation.id))
        .filter(Invitation::accepted_at.is_null())
        .filter(Invitation::revoked_at.is_null())
        .filter(Invitation::expires_at.gt(now)) {
        accepted_at: Some(now),
    })
    .await?;
    if claimed == 0 {
        return Err(AuthenticationError::InvalidInvitation);
    }
    if guard.email_taken(email).await? {
        return Err(AuthenticationError::InvitationAddressTaken);
    }
    let account = guard.create_account(new).await?;
    update!(query::<Invitation>().filter(Invitation::id.eq(invitation.id)) {
        account_type: Some(account.morph().to_owned()),
        account_id: Some(account.key()),
    })
    .await?;
    Ok(account)
}

async fn exists(guard: &GuardConfig, email: &str, invitation: &Invitation) -> Result<()> {
    if throttle::account_exists_cooldown(guard, email).await? {
        let locale = guard
            .find_by_email(email, true)
            .await?
            .and_then(|holder| holder.locale())
            .or_else(|| invitation.locale.clone());
        notify::send_to(
            guard,
            NotificationType::AccountExists,
            email,
            NotificationData::new(guard.name()),
            locale.as_deref(),
        )
        .await?;
    }
    Ok(())
}
