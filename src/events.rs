//! The package's events, with the PHP twin's names and fields. The account is a [`ModelRef`]
//! (morph name and key), never the model or a type path; none carries a secret, a code or a token.
//! They are dispatched at once, like the PHP twin's.

use laravel::event::Event;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::data::{ChallengeRequirement, RiskAssessment, SessionContext};
use crate::enums::{
    ActivityOutcome, ChallengeStep, FactorMethod, InvalidationReason, InvalidationScope, LoginMethod, LogoutScope,
    ReauthenticationMethod, ThrottleKind,
};
use crate::models::Invitation;

macro_rules! events {
    ($($(#[$meta:meta])* $name:ident { $($(#[$field_meta:meta])* $field:ident: $ty:ty),* $(,)? })+) => {
        $(
            $(#[$meta])*
            #[derive(Debug, Clone, Event)]
            #[event(at_dispatch)]
            pub struct $name {
                $($(#[$field_meta])* pub $field: $ty,)*
            }
        )+
    };
}

events! {
    /// An email login claimed an unverified account: its other credentials were removed.
    AccountClaimed {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The email login method.
        method: LoginMethod,
        /// Whether a password was removed.
        password_removed: bool,
        /// Whether two-factor was removed.
        two_factor_removed: bool,
        /// Passkeys removed.
        passkeys_removed: u64,
        /// Sessions revoked.
        sessions_revoked: u64,
    }
    /// An account was disabled.
    AccountDisabled {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Why.
        reason: Option<String>,
        /// Who, when not the account.
        actor: Option<ModelRef>,
    }
    /// An account was enabled.
    AccountEnabled {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Who, when not the account.
        actor: Option<ModelRef>,
    }
    /// An account was locked.
    AccountLocked {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Until when.
        until: Timestamp,
        /// Who, when not the lockout.
        actor: Option<ModelRef>,
    }
    /// An account registered.
    AccountRegistered {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Registration or invitation.
        via: LoginMethod,
    }
    /// An account's tokens were invalidated.
    AccountTokensInvalidated {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Why.
        reason: InvalidationReason,
        /// The scope applied.
        scope: InvalidationScope,
        /// Sessions revoked.
        revoked: u64,
    }
    /// An account was unlocked.
    AccountUnlocked {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Who, when not the account.
        actor: Option<ModelRef>,
    }
    /// The breached-password check could not run.
    BreachedPasswordCheckFailed {
        /// The guard.
        guard: String,
    }
    /// A challenge factor failed.
    ChallengeFailed {
        /// The guard.
        guard: String,
        /// The account.
        account: Option<ModelRef>,
        /// The outcome.
        outcome: ActivityOutcome,
    }
    /// A challenge step passed.
    ChallengeStepCompleted {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The step.
        step: ChallengeStep,
        /// The method.
        method: FactorMethod,
    }
    /// An email address changed.
    EmailChanged {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The old address.
        old_email: String,
        /// The new address.
        new_email: String,
    }
    /// An email change was requested.
    EmailChangeRequested {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The new address.
        new_email: String,
    }
    /// A sign-in code was sent.
    EmailOtpRequested {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
    /// A verification mail was sent.
    EmailVerificationSent {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
    /// An email address was verified.
    EmailVerified {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
    /// An invitation was accepted.
    InvitationAccepted {
        /// The guard.
        guard: String,
        /// The invitation.
        invitation: Invitation,
        /// The account.
        account: ModelRef,
    }
    /// An invitation was created.
    InvitationCreated {
        /// The guard.
        guard: String,
        /// The invitation.
        invitation: Invitation,
    }
    /// An invitation was revoked.
    InvitationRevoked {
        /// The guard.
        guard: String,
        /// The invitation.
        invitation: Invitation,
    }
    /// An invitation was sent.
    InvitationSent {
        /// The guard.
        guard: String,
        /// The invitation.
        invitation: Invitation,
    }
    /// The locale or timezone changed.
    LocaleUpdated {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The locale.
        locale: Option<String>,
        /// The timezone.
        timezone: Option<String>,
    }
    /// Sessions were signed out.
    LoggedOut {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The scope.
        scope: LogoutScope,
        /// Sessions revoked.
        revoked: u64,
    }
    /// A login activity row was written.
    LoginActivityRecorded {
        /// The row id.
        activity_id: i64,
        /// The guard.
        guard: String,
    }
    /// A login needs more steps.
    LoginChallenged {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The challenge row id.
        challenge_id: i64,
        /// The remaining requirements.
        remaining: Vec<ChallengeRequirement>,
    }
    /// A login failed.
    LoginFailed {
        /// The guard.
        guard: String,
        /// The account, when known.
        account: Option<ModelRef>,
        /// The method.
        method: LoginMethod,
        /// The outcome.
        outcome: ActivityOutcome,
        /// Why.
        reason: Option<String>,
        /// The request context.
        context: SessionContext,
    }
    /// A login succeeded.
    LoginSucceeded {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The method.
        method: LoginMethod,
        /// The session id.
        session_id: String,
        /// The request context.
        context: SessionContext,
    }
    /// A throttle tripped.
    LoginThrottled {
        /// The guard.
        guard: String,
        /// The throttle.
        kind: ThrottleKind,
        /// Seconds until retry.
        retry_after: i64,
        /// The request context.
        context: SessionContext,
    }
    /// A magic link was sent.
    MagicLinkRequested {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
    /// A login came from a new device.
    NewDeviceDetected {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The request context.
        context: SessionContext,
    }
    /// A passkey was added.
    PasskeyAdded {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The passkey id.
        passkey_id: i64,
    }
    /// A passkey was removed.
    PasskeyRemoved {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The passkey id.
        passkey_id: i64,
        /// Who, when not the account.
        actor: Option<ModelRef>,
    }
    /// A password changed.
    PasswordChanged {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Who, when not the account.
        actor: Option<ModelRef>,
    }
    /// A password hash was upgraded on login.
    PasswordRehashed {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
    /// A password was reset.
    PasswordReset {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
    /// A password reset was requested.
    PasswordResetRequested {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
    /// An account re-authenticated.
    Reauthenticated {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The method.
        method: ReauthenticationMethod,
    }
    /// Recovery codes were regenerated.
    RecoveryCodesRegenerated {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
    /// A recovery code was used.
    RecoveryCodeUsed {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Codes left.
        remaining: u64,
    }
    /// A refresh token was reused and reported.
    RefreshTokenReuseReported {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The session id.
        session_id: String,
    }
    /// A login looked suspicious.
    SuspiciousLoginDetected {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The assessment.
        assessment: RiskAssessment,
        /// The request context.
        context: SessionContext,
    }
    /// Tokens were issued.
    TokensIssued {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The session id.
        session_id: String,
        /// The access token id.
        jti: String,
        /// The method.
        method: LoginMethod,
    }
    /// Tokens were refreshed.
    TokensRefreshed {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// The session id.
        session_id: String,
        /// The access token id.
        jti: String,
    }
    /// Two-factor was disabled.
    TwoFactorDisabled {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
        /// Who, when not the account.
        actor: Option<ModelRef>,
    }
    /// Two-factor was enabled.
    TwoFactorEnabled {
        /// The guard.
        guard: String,
        /// The account.
        account: ModelRef,
    }
}

/// Dispatches `event` when an application is running.
pub(crate) async fn emit<E: Send + Sync + 'static>(event: E) -> crate::Result<()> {
    if laravel::context::Context::current().is_some() {
        laravel::event::dispatch(event).await?;
    }
    Ok(())
}
