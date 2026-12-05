//! The use cases, one struct each with an `execute` method (PHP `Actions\*`). The manager
//! ([`crate::AuthenticationManager`]) reaches every one of them; call them directly when you
//! already hold the [`GuardConfig`](crate::GuardConfig).

mod account;
mod activity;
mod challenges;
mod email;
mod invitations;
mod login;
mod passkeys;
mod passwords;
mod registration;
mod sessions;
mod two_factor;

pub use account::{
    BeginPasskeyReauthentication, DisableAccount, EnableAccount, EnsureRecentlyAuthenticated, LockAccount,
    Reauthenticate, SendReauthenticationCode, UnlockAccount, UpdateLocale,
};
pub use activity::{DEFAULT_RETENTION_DAYS, ListLoginActivity, PruneAuthenticationData};
pub use challenges::{
    BeginPasskeyEnrolmentStep, BeginPasskeyStep, CompletePasskeyEnrolmentStep, CompletePasskeyStep,
    CompleteTwoFactorStep, ConfirmTwoFactorEnrolmentStep, StartTwoFactorEnrolmentStep,
};
pub use email::{
    ConfirmEmailChange, RequestEmailChange, RequestEmailVerification, ResendEmailVerification, SendEmailVerification,
    VerifyEmail,
};
pub use invitations::{
    AcceptInvitation, CreateInvitation, ListInvitations, PreviewInvitation, ResendInvitation, RevokeInvitation,
    SendInvitation,
};
pub(crate) use login::BeginPasskeyLogin;
pub use login::{
    AttemptPasswordLogin, CompletePasskeyLogin, ConsumeMagicLink, RequestEmailOtp, RequestMagicLink, VerifyEmailOtp,
};
pub use passkeys::{BeginPasskeyRegistration, ListPasskeys, RegisterPasskey, RemovePasskey, RenamePasskey};
pub use passwords::{ChangePassword, RequestPasswordReset, ResetPassword, SetPassword, ValidatePasswordPolicy};
pub use registration::RegisterAccount;
pub use sessions::{
    InvalidateAccountTokens, IssueAccountTokens, ListSessions, LogoutCurrentSession, LogoutEverywhere,
    LogoutOtherSessions, LogoutSession, RefreshTokenPair,
};
pub use two_factor::{
    ConfirmTwoFactorEnrolment, DisableTwoFactor, GetTwoFactorStatus, RegenerateRecoveryCodes, StartTwoFactorEnrolment,
};
