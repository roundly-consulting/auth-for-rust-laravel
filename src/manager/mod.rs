//! The API (PHP `AuthenticationManager` + `GuardContext` + its sub-contexts):
//! [`authentication()`](crate::authentication) gives the manager, [`guard`](AuthenticationManager::guard)
//! a guard's context, and each method runs one action.

mod contexts;

use std::sync::Arc;

use laravel::http::Request;
use laravel::pagination::Paginator;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::reference::ModelRef;
use passkeys_for_rust_laravel::{AuthenticationResponse, RequestOptions};

pub use self::contexts::{
    ChallengesContext, EmailContext, InvitationsContext, PasskeysContext, PasswordsContext, ReauthenticationContext,
    TwoFactorContext,
};
use crate::account::AuthAccount;
use crate::actions;
use crate::data::{
    CurrentToken, InvalidationResult, LocaleData, LoginResult, PasswordCredentials, PruneReport, RegistrationData,
    RegistrationResult, SessionContext, SessionData, TokenPair,
};
use crate::enums::{AuthMethodReference, InvalidationReason, LoginMethod};
use crate::error::{AuthenticationError, Result};
use crate::guard::{GuardConfig, GuardRegistry};
use crate::models::LoginActivity;

/// The package's API root: the configured guards.
#[derive(Debug, Clone)]
pub struct AuthenticationManager {
    registry: Arc<GuardRegistry>,
}

impl AuthenticationManager {
    /// The manager over `registry`.
    #[must_use]
    pub fn new(registry: Arc<GuardRegistry>) -> Self {
        Self { registry }
    }

    /// The guard `name`, or the default guard.
    ///
    /// # Errors
    ///
    /// An unknown guard.
    pub fn guard(&self, name: Option<&str>) -> Result<GuardContext> {
        let name = name.unwrap_or(self.registry.default_name());
        Ok(GuardContext::new(self.registry.get(name)?))
    }

    /// Every guard's name.
    #[must_use]
    pub fn guards(&self) -> Vec<String> {
        self.registry.names()
    }

    /// The registry.
    #[must_use]
    pub fn registry(&self) -> &GuardRegistry {
        &self.registry
    }

    /// Deletes expired challenges and tokens, and invitations and activity past retention.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub async fn prune(&self, days: Option<i64>) -> Result<PruneReport> {
        actions::PruneAuthenticationData.execute(&self.registry, days).await
    }
}

/// The API of one guard.
#[derive(Clone)]
pub struct GuardContext {
    config: Arc<GuardConfig>,
}

impl std::fmt::Debug for GuardContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardContext")
            .field("guard", &self.config.name())
            .finish()
    }
}

impl GuardContext {
    /// The context of `config`.
    #[must_use]
    pub fn new(config: Arc<GuardConfig>) -> Self {
        Self { config }
    }

    /// The guard's name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.config.name()
    }

    /// The guard's configuration.
    #[must_use]
    pub fn config(&self) -> &GuardConfig {
        &self.config
    }

    /// Two-factor of signed-in accounts.
    #[must_use]
    pub fn two_factor(&self) -> TwoFactorContext<'_> {
        TwoFactorContext::new(&self.config)
    }

    /// Passkeys of signed-in accounts.
    #[must_use]
    pub fn passkeys(&self) -> PasskeysContext<'_> {
        PasskeysContext::new(&self.config)
    }

    /// Passwords: set, change, reset, policy.
    #[must_use]
    pub fn passwords(&self) -> PasswordsContext<'_> {
        PasswordsContext::new(&self.config)
    }

    /// Email verification and change.
    #[must_use]
    pub fn email(&self) -> EmailContext<'_> {
        EmailContext::new(&self.config)
    }

    /// Invitations.
    #[must_use]
    pub fn invitations(&self) -> InvitationsContext<'_> {
        InvitationsContext::new(&self.config)
    }

    /// Re-authentication.
    #[must_use]
    pub fn reauthentication(&self) -> ReauthenticationContext<'_> {
        ReauthenticationContext::new(&self.config)
    }

    /// Challenge steps.
    #[must_use]
    pub fn challenges(&self) -> ChallengesContext<'_> {
        ChallengesContext::new(&self.config)
    }

    /// The request's context: IP, user agent, device header, negotiated locale.
    #[must_use]
    pub fn context_from(&self, request: &Request) -> SessionContext {
        crate::http::context_from(&self.config, request, None, None)
    }

    /// The signed-in account and its token, `None` without a valid bearer token or for a disabled
    /// account.
    ///
    /// # Errors
    ///
    /// A database or key failure.
    pub async fn authenticate(&self, request: &Request) -> Result<Option<(Box<dyn AuthAccount>, CurrentToken)>> {
        crate::internal::bearer::authenticate(&self.config, request).await
    }

    /// The request's verified access token.
    ///
    /// # Errors
    ///
    /// `InvalidCredentials` without a valid bearer token.
    pub async fn token_from(&self, request: &Request) -> Result<CurrentToken> {
        self.authenticate(request)
            .await?
            .map(|(_, token)| token)
            .ok_or(AuthenticationError::Unauthenticated)
    }

    /// Signs in with a password.
    ///
    /// # Errors
    ///
    /// As [`actions::AttemptPasswordLogin`].
    pub async fn attempt(&self, credentials: &PasswordCredentials, context: &SessionContext) -> Result<LoginResult> {
        actions::AttemptPasswordLogin
            .execute(&self.config, credentials, context)
            .await
    }

    /// Mails a sign-in link.
    ///
    /// # Errors
    ///
    /// As [`actions::RequestMagicLink`].
    pub async fn request_magic_link(&self, email: &str, context: &SessionContext) -> Result<()> {
        actions::RequestMagicLink.execute(&self.config, email, context).await
    }

    /// Signs in with a mailed link.
    ///
    /// # Errors
    ///
    /// As [`actions::ConsumeMagicLink`].
    pub async fn consume_magic_link(&self, token: &str, context: &SessionContext) -> Result<LoginResult> {
        actions::ConsumeMagicLink.execute(&self.config, token, context).await
    }

    /// Mails a sign-in code.
    ///
    /// # Errors
    ///
    /// As [`actions::RequestEmailOtp`].
    pub async fn request_email_otp(&self, email: &str, context: &SessionContext) -> Result<()> {
        actions::RequestEmailOtp.execute(&self.config, email, context).await
    }

    /// Signs in with a mailed code.
    ///
    /// # Errors
    ///
    /// As [`actions::VerifyEmailOtp`].
    pub async fn verify_email_otp(&self, email: &str, code: &str, context: &SessionContext) -> Result<LoginResult> {
        actions::VerifyEmailOtp
            .execute(&self.config, email, code, context)
            .await
    }

    /// The options of a passkey sign-in.
    ///
    /// # Errors
    ///
    /// `LoginMethodDisabled`, `TooManyAttempts`.
    pub async fn passkey_login_options(&self, context: &SessionContext) -> Result<RequestOptions> {
        actions::BeginPasskeyLogin.execute(&self.config, context).await
    }

    /// Signs in with a passkey.
    ///
    /// # Errors
    ///
    /// As [`actions::CompletePasskeyLogin`].
    pub async fn login_with_passkey(
        &self,
        response: &AuthenticationResponse,
        context: &SessionContext,
    ) -> Result<LoginResult> {
        actions::CompletePasskeyLogin
            .execute(&self.config, response, context)
            .await
    }

    /// Registers an account.
    ///
    /// # Errors
    ///
    /// As [`actions::RegisterAccount`].
    pub async fn register(&self, data: &RegistrationData) -> Result<RegistrationResult> {
        actions::RegisterAccount.execute(&self.config, data).await
    }

    /// Issues tokens for an account the host authenticated itself.
    ///
    /// # Errors
    ///
    /// As [`actions::IssueAccountTokens`].
    pub async fn issue_tokens(
        &self,
        account: &dyn AuthAccount,
        context: &SessionContext,
        method: LoginMethod,
        auth_methods: &[AuthMethodReference],
    ) -> Result<TokenPair> {
        actions::IssueAccountTokens
            .execute(&self.config, account, context, method, auth_methods)
            .await
    }

    /// Rotates a refresh token.
    ///
    /// # Errors
    ///
    /// As [`actions::RefreshTokenPair`].
    pub async fn refresh(&self, refresh_token: &str, context: &SessionContext) -> Result<TokenPair> {
        actions::RefreshTokenPair
            .execute(&self.config, refresh_token, context)
            .await
    }

    /// The account's sessions.
    ///
    /// # Errors
    ///
    /// As [`actions::ListSessions`].
    pub async fn sessions(
        &self,
        account: &dyn AuthAccount,
        current_session_id: Option<&str>,
    ) -> Result<Vec<SessionData>> {
        actions::ListSessions
            .execute(&self.config, account, current_session_id)
            .await
    }

    /// Signs the current session out.
    ///
    /// # Errors
    ///
    /// As [`actions::LogoutCurrentSession`].
    pub async fn logout(&self, account: &dyn AuthAccount, current: &CurrentToken) -> Result<()> {
        actions::LogoutCurrentSession
            .execute(&self.config, account, current)
            .await
    }

    /// Signs one session out.
    ///
    /// # Errors
    ///
    /// As [`actions::LogoutSession`].
    pub async fn logout_session(&self, account: &dyn AuthAccount, session_id: &str) -> Result<()> {
        actions::LogoutSession.execute(&self.config, account, session_id).await
    }

    /// Signs every other session out.
    ///
    /// # Errors
    ///
    /// As [`actions::LogoutOtherSessions`].
    pub async fn logout_others(&self, account: &dyn AuthAccount, current: &CurrentToken) -> Result<u64> {
        actions::LogoutOtherSessions
            .execute(&self.config, account, current)
            .await
    }

    /// Signs every session out.
    ///
    /// # Errors
    ///
    /// As [`actions::LogoutEverywhere`].
    pub async fn logout_everywhere(&self, account: &mut dyn AuthAccount) -> Result<u64> {
        actions::LogoutEverywhere.execute(&self.config, account).await
    }

    /// Bumps the token version and revokes sessions for `reason`.
    ///
    /// # Errors
    ///
    /// As [`actions::InvalidateAccountTokens`].
    pub async fn invalidate(
        &self,
        account: &mut dyn AuthAccount,
        reason: InvalidationReason,
        keep: Option<&CurrentToken>,
        context: Option<&SessionContext>,
    ) -> Result<InvalidationResult> {
        let context = context.cloned().unwrap_or_default();
        actions::InvalidateAccountTokens
            .execute(&self.config, account, reason, keep, &context)
            .await
    }

    /// Disables an account.
    ///
    /// # Errors
    ///
    /// As [`actions::DisableAccount`].
    pub async fn disable(
        &self,
        account: &mut dyn AuthAccount,
        reason: Option<&str>,
        actor: Option<&ModelRef>,
    ) -> Result<()> {
        actions::DisableAccount
            .execute(&self.config, account, reason, actor)
            .await
    }

    /// Enables an account.
    ///
    /// # Errors
    ///
    /// As [`actions::EnableAccount`].
    pub async fn enable(&self, account: &mut dyn AuthAccount, actor: Option<&ModelRef>) -> Result<()> {
        actions::EnableAccount.execute(&self.config, account, actor).await
    }

    /// Locks an account.
    ///
    /// # Errors
    ///
    /// As [`actions::LockAccount`].
    pub async fn lock(
        &self,
        account: &mut dyn AuthAccount,
        seconds: Option<i64>,
        actor: Option<&ModelRef>,
    ) -> Result<Timestamp> {
        actions::LockAccount
            .execute(&self.config, account, seconds, actor)
            .await
    }

    /// Unlocks an account.
    ///
    /// # Errors
    ///
    /// As [`actions::UnlockAccount`].
    pub async fn unlock(&self, account: &mut dyn AuthAccount, actor: Option<&ModelRef>) -> Result<()> {
        actions::UnlockAccount.execute(&self.config, account, actor).await
    }

    /// Stores the account's locale and timezone.
    ///
    /// # Errors
    ///
    /// As [`actions::UpdateLocale`].
    pub async fn update_locale(&self, account: &mut dyn AuthAccount, data: &LocaleData) -> Result<()> {
        actions::UpdateLocale.execute(&self.config, account, data).await
    }

    /// The account's login activity.
    ///
    /// # Errors
    ///
    /// As [`actions::ListLoginActivity`].
    pub async fn activity(
        &self,
        account: &dyn AuthAccount,
        per_page: u64,
        page: Option<u64>,
    ) -> Result<Paginator<LoginActivity>> {
        actions::ListLoginActivity
            .execute(&self.config, account, per_page, page)
            .await
    }
}
