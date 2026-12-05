//! The guard's sub-areas (PHP `Guards\Contexts\*`).

use laravel::pagination::Paginator;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::database::query;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use passkeys_for_rust_laravel::{CreationOptions, Passkey, RegistrationResponse, RequestOptions};

use crate::account::AuthAccount;
use crate::actions;
use crate::data::{
    AcceptInvitationData, ChallengeFactorData, ChangePasswordData, CurrentToken, EmailChangeData, InvitationData,
    InvitationLink, LoginResult, PasswordResetData, ReauthenticationData, RecoveryCodesData, RegisteredPasskeyData,
    RegistrationResult, SessionContext, TokenPair, TwoFactorSetupData, TwoFactorStatusData, VerificationData,
};
use crate::enums::{FactorMethod, InvalidationReason, InvitationStatus, ReauthenticationMethod, SensitiveAction};
use crate::error::{AuthenticationError, Result};
use crate::guard::GuardConfig;
use crate::internal::reauth;
use crate::models::Invitation;

macro_rules! context {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy)]
        pub struct $name<'a> {
            guard: &'a GuardConfig,
        }

        impl<'a> $name<'a> {
            pub(crate) fn new(guard: &'a GuardConfig) -> Self {
                Self { guard }
            }
        }

        impl std::fmt::Debug for $name<'_> {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.debug_struct(stringify!($name)).field("guard", &self.guard.name()).finish()
            }
        }
    };
}

context!(
    /// Two-factor of signed-in accounts.
    TwoFactorContext
);
context!(
    /// Passkeys of signed-in accounts.
    PasskeysContext
);
context!(
    /// Passwords.
    PasswordsContext
);
context!(
    /// Email verification and change.
    EmailContext
);
context!(
    /// Invitations.
    InvitationsContext
);
context!(
    /// Re-authentication.
    ReauthenticationContext
);
context!(
    /// Challenge steps.
    ChallengesContext
);

impl TwoFactorContext<'_> {
    /// The status.
    ///
    /// # Errors
    ///
    /// As [`actions::GetTwoFactorStatus`].
    pub async fn status(&self, account: &mut dyn AuthAccount) -> Result<TwoFactorStatusData> {
        actions::GetTwoFactorStatus.execute(self.guard, account).await
    }

    /// Starts an enrolment.
    ///
    /// # Errors
    ///
    /// As [`actions::StartTwoFactorEnrolment`].
    pub async fn start(&self, account: &mut dyn AuthAccount) -> Result<TwoFactorSetupData> {
        actions::StartTwoFactorEnrolment.execute(self.guard, account).await
    }

    /// Confirms an enrolment.
    ///
    /// # Errors
    ///
    /// As [`actions::ConfirmTwoFactorEnrolment`].
    pub async fn confirm(
        &self,
        account: &mut dyn AuthAccount,
        code: &str,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
    ) -> Result<Option<TokenPair>> {
        actions::ConfirmTwoFactorEnrolment
            .execute(self.guard, account, code, current, context)
            .await
    }

    /// Turns two-factor off.
    ///
    /// # Errors
    ///
    /// As [`actions::DisableTwoFactor`].
    pub async fn disable(
        &self,
        account: &mut dyn AuthAccount,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
        actor: Option<&ModelRef>,
    ) -> Result<Option<TokenPair>> {
        actions::DisableTwoFactor
            .execute(self.guard, account, current, context, actor)
            .await
    }

    /// Replaces the recovery codes.
    ///
    /// # Errors
    ///
    /// As [`actions::RegenerateRecoveryCodes`].
    pub async fn regenerate_recovery_codes(
        &self,
        account: &mut dyn AuthAccount,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
    ) -> Result<RecoveryCodesData> {
        actions::RegenerateRecoveryCodes
            .execute(self.guard, account, current, context)
            .await
    }
}

impl PasskeysContext<'_> {
    /// The account's passkeys.
    ///
    /// # Errors
    ///
    /// As [`actions::ListPasskeys`].
    pub async fn all(&self, account: &dyn AuthAccount) -> Result<Vec<Passkey>> {
        actions::ListPasskeys.execute(self.guard, account).await
    }

    /// The options of a registration.
    ///
    /// # Errors
    ///
    /// As [`actions::BeginPasskeyRegistration`].
    pub async fn registration_options(&self, account: &dyn AuthAccount) -> Result<CreationOptions> {
        actions::BeginPasskeyRegistration.execute(self.guard, account).await
    }

    /// Finishes a registration.
    ///
    /// # Errors
    ///
    /// As [`actions::RegisterPasskey`].
    pub async fn register(
        &self,
        account: &mut dyn AuthAccount,
        response: &RegistrationResponse,
        name: Option<&str>,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
    ) -> Result<RegisteredPasskeyData> {
        actions::RegisterPasskey
            .execute(self.guard, account, response, name, current, context)
            .await
    }

    /// Renames a passkey.
    ///
    /// # Errors
    ///
    /// As [`actions::RenamePasskey`].
    pub async fn rename(&self, account: &dyn AuthAccount, passkey_id: i64, name: &str) -> Result<Passkey> {
        actions::RenamePasskey
            .execute(self.guard, account, passkey_id, name)
            .await
    }

    /// Removes a passkey.
    ///
    /// # Errors
    ///
    /// As [`actions::RemovePasskey`].
    pub async fn remove(
        &self,
        account: &mut dyn AuthAccount,
        passkey_id: i64,
        current: Option<&CurrentToken>,
        context: Option<&SessionContext>,
        actor: Option<&ModelRef>,
    ) -> Result<Option<TokenPair>> {
        actions::RemovePasskey
            .execute(self.guard, account, passkey_id, current, context, actor)
            .await
    }
}

impl PasswordsContext<'_> {
    /// Sets a password.
    ///
    /// # Errors
    ///
    /// As [`actions::SetPassword`].
    pub async fn set(
        &self,
        account: &mut dyn AuthAccount,
        password: &str,
        reason: InvalidationReason,
        actor: Option<&ModelRef>,
    ) -> Result<()> {
        actions::SetPassword
            .execute(self.guard, account, password, reason, actor)
            .await
    }

    /// Changes the signed-in account's password.
    ///
    /// # Errors
    ///
    /// As [`actions::ChangePassword`].
    pub async fn change(&self, account: &mut dyn AuthAccount, data: &ChangePasswordData) -> Result<Option<TokenPair>> {
        actions::ChangePassword.execute(self.guard, account, data).await
    }

    /// Mails a reset link.
    ///
    /// # Errors
    ///
    /// As [`actions::RequestPasswordReset`].
    pub async fn request_reset(&self, email: &str, context: &SessionContext) -> Result<()> {
        actions::RequestPasswordReset.execute(self.guard, email, context).await
    }

    /// Resets a password.
    ///
    /// # Errors
    ///
    /// As [`actions::ResetPassword`].
    pub async fn reset(&self, data: &PasswordResetData) -> Result<Option<LoginResult>> {
        actions::ResetPassword.execute(self.guard, data).await
    }

    /// Checks a password against the policy.
    ///
    /// # Errors
    ///
    /// As [`actions::ValidatePasswordPolicy`].
    pub async fn validate(&self, password: &str, account: Option<&dyn AuthAccount>, email: Option<&str>) -> Result<()> {
        if let Some(account) = account {
            self.guard.ensure_owns(account)?;
        }
        actions::ValidatePasswordPolicy
            .execute(self.guard, password, account, email)
            .await
    }

    /// The policy's messages for a password, empty when it passes (PHP `rule()`).
    ///
    /// # Errors
    ///
    /// A breach-check failure.
    pub async fn messages(&self, password: &str, email: Option<&str>) -> Result<Vec<String>> {
        actions::ValidatePasswordPolicy
            .messages(self.guard, password, email)
            .await
    }
}

impl EmailContext<'_> {
    /// Mails a verification link or code.
    ///
    /// # Errors
    ///
    /// As [`actions::SendEmailVerification`].
    pub async fn send_verification(&self, account: &dyn AuthAccount, context: Option<&SessionContext>) -> Result<()> {
        actions::SendEmailVerification
            .execute(self.guard, account, context)
            .await
    }

    /// The signed-in account asks for a verification mail.
    ///
    /// # Errors
    ///
    /// As [`actions::RequestEmailVerification`].
    pub async fn request_verification(&self, account: &dyn AuthAccount, context: &SessionContext) -> Result<()> {
        actions::RequestEmailVerification
            .execute(self.guard, account, context)
            .await
    }

    /// A guest asks for a verification mail.
    ///
    /// # Errors
    ///
    /// As [`actions::ResendEmailVerification`].
    pub async fn resend_verification(&self, email: &str, context: &SessionContext) -> Result<()> {
        actions::ResendEmailVerification
            .execute(self.guard, email, context)
            .await
    }

    /// Verifies an address.
    ///
    /// # Errors
    ///
    /// As [`actions::VerifyEmail`].
    pub async fn verify(&self, data: &VerificationData) -> Result<Box<dyn AuthAccount>> {
        actions::VerifyEmail.execute(self.guard, data).await
    }

    /// Starts an email change.
    ///
    /// # Errors
    ///
    /// As [`actions::RequestEmailChange`].
    pub async fn request_change(&self, account: &dyn AuthAccount, data: &EmailChangeData) -> Result<()> {
        actions::RequestEmailChange.execute(self.guard, account, data).await
    }

    /// Confirms an email change.
    ///
    /// # Errors
    ///
    /// As [`actions::ConfirmEmailChange`].
    pub async fn confirm_change(&self, token: &str, context: &SessionContext) -> Result<Box<dyn AuthAccount>> {
        actions::ConfirmEmailChange.execute(self.guard, token, context).await
    }
}

impl InvitationsContext<'_> {
    /// Creates an invitation.
    ///
    /// # Errors
    ///
    /// As [`actions::CreateInvitation`].
    pub async fn create(&self, data: &InvitationData) -> Result<InvitationLink> {
        actions::CreateInvitation.execute(self.guard, data).await
    }

    /// Accepts an invitation.
    ///
    /// # Errors
    ///
    /// As [`actions::AcceptInvitation`].
    pub async fn accept(&self, data: &AcceptInvitationData) -> Result<RegistrationResult> {
        actions::AcceptInvitation.execute(self.guard, data).await
    }

    /// A page of the guard's invitations.
    ///
    /// # Errors
    ///
    /// As [`actions::ListInvitations`].
    pub async fn paginate(
        &self,
        status: Option<InvitationStatus>,
        per_page: u64,
        page: Option<u64>,
    ) -> Result<Paginator<Invitation>> {
        actions::ListInvitations
            .execute(self.guard, status, per_page, page)
            .await
    }

    /// The pending invitation a token names.
    ///
    /// # Errors
    ///
    /// As [`actions::PreviewInvitation`].
    pub async fn preview(&self, token: &str) -> Result<Invitation> {
        actions::PreviewInvitation.execute(self.guard, token).await
    }

    /// The guard's invitation `id`.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn find(&self, id: i64) -> Result<Option<Invitation>> {
        Ok(query::<Invitation>()
            .filter(Invitation::live())
            .filter(Invitation::guard.eq(self.guard.name()))
            .filter(Invitation::id.eq(id))
            .first()
            .await?)
    }

    async fn resolve(&self, id: i64) -> Result<Invitation> {
        self.find(id).await?.ok_or(AuthenticationError::InvitationNotFound)
    }

    /// Mails invitation `id` again.
    ///
    /// # Errors
    ///
    /// As [`actions::ResendInvitation`].
    pub async fn resend(&self, id: i64) -> Result<InvitationLink> {
        let invitation = self.resolve(id).await?;
        actions::ResendInvitation.execute(self.guard, &invitation).await
    }

    /// Revokes invitation `id`.
    ///
    /// # Errors
    ///
    /// As [`actions::RevokeInvitation`].
    pub async fn revoke(&self, id: i64) -> Result<Invitation> {
        let invitation = self.resolve(id).await?;
        actions::RevokeInvitation.execute(self.guard, &invitation).await
    }

    /// A fresh link for invitation `id`, without mailing it.
    ///
    /// # Errors
    ///
    /// As [`actions::SendInvitation`].
    pub async fn link(&self, id: i64) -> Result<InvitationLink> {
        let invitation = self.resolve(id).await?;
        actions::SendInvitation.execute(self.guard, &invitation, false).await
    }
}

impl ReauthenticationContext<'_> {
    /// The methods the account can re-authenticate with.
    ///
    /// # Errors
    ///
    /// A foreign account.
    pub async fn methods(&self, account: &dyn AuthAccount) -> Result<Vec<ReauthenticationMethod>> {
        self.guard.ensure_owns(account)?;
        reauth::available(self.guard, account).await
    }

    /// Mails a re-authentication code.
    ///
    /// # Errors
    ///
    /// As [`actions::SendReauthenticationCode`].
    pub async fn send_code(&self, account: &dyn AuthAccount, context: &SessionContext) -> Result<()> {
        actions::SendReauthenticationCode
            .execute(self.guard, account, context)
            .await
    }

    /// The options of a passkey re-authentication.
    ///
    /// # Errors
    ///
    /// As [`actions::BeginPasskeyReauthentication`].
    pub async fn passkey_options(&self, account: &dyn AuthAccount, current: &CurrentToken) -> Result<RequestOptions> {
        actions::BeginPasskeyReauthentication
            .execute(self.guard, account, current)
            .await
    }

    /// Re-authenticates.
    ///
    /// # Errors
    ///
    /// As [`actions::Reauthenticate`].
    pub async fn confirm(&self, account: &mut dyn AuthAccount, data: &ReauthenticationData) -> Result<Timestamp> {
        actions::Reauthenticate.execute(self.guard, account, data).await
    }

    /// Requires a recent re-authentication.
    ///
    /// # Errors
    ///
    /// As [`actions::EnsureRecentlyAuthenticated`].
    pub async fn ensure_recent(
        &self,
        account: &dyn AuthAccount,
        current: &CurrentToken,
        seconds: Option<i64>,
    ) -> Result<()> {
        self.guard.ensure_owns(account)?;
        actions::EnsureRecentlyAuthenticated
            .execute(self.guard, current, account, seconds)
            .await
    }

    /// Requires what the guard's `sensitive_actions` ask for `action`.
    ///
    /// # Errors
    ///
    /// `ReauthenticationRequired`.
    pub async fn ensure_for(
        &self,
        action: SensitiveAction,
        account: &dyn AuthAccount,
        current: &CurrentToken,
    ) -> Result<()> {
        self.guard.ensure_owns(account)?;
        reauth::gate(self.guard, action, current, account).await
    }
}

impl ChallengesContext<'_> {
    /// Answers the challenge's next step with `data.method`.
    ///
    /// # Errors
    ///
    /// As the step's action.
    pub async fn complete(&self, data: &ChallengeFactorData) -> Result<LoginResult> {
        match data.method {
            FactorMethod::Totp | FactorMethod::RecoveryCode => {
                actions::CompleteTwoFactorStep.execute(self.guard, data).await
            }
            FactorMethod::TotpEnrolment => actions::ConfirmTwoFactorEnrolmentStep.execute(self.guard, data).await,
            FactorMethod::Passkey => actions::CompletePasskeyStep.execute(self.guard, data).await,
            FactorMethod::PasskeyEnrolment => actions::CompletePasskeyEnrolmentStep.execute(self.guard, data).await,
        }
    }

    /// The options of a passkey step.
    ///
    /// # Errors
    ///
    /// As [`actions::BeginPasskeyStep`].
    pub async fn passkey_options(&self, challenge_token: &str, context: &SessionContext) -> Result<RequestOptions> {
        actions::BeginPasskeyStep
            .execute(self.guard, challenge_token, context)
            .await
    }

    /// The options of a passkey enrolment step.
    ///
    /// # Errors
    ///
    /// As [`actions::BeginPasskeyEnrolmentStep`].
    pub async fn passkey_enrolment_options(
        &self,
        challenge_token: &str,
        context: &SessionContext,
    ) -> Result<CreationOptions> {
        actions::BeginPasskeyEnrolmentStep
            .execute(self.guard, challenge_token, context)
            .await
    }

    /// Starts a two-factor enrolment step.
    ///
    /// # Errors
    ///
    /// As [`actions::StartTwoFactorEnrolmentStep`].
    pub async fn start_two_factor_enrolment(
        &self,
        challenge_token: &str,
        context: &SessionContext,
    ) -> Result<TwoFactorSetupData> {
        actions::StartTwoFactorEnrolmentStep
            .execute(self.guard, challenge_token, context)
            .await
    }
}
