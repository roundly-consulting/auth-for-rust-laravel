//! The route handlers (PHP `Http\Controllers\*` with their form requests): authenticate, check
//! the input, run one action, render the resource.

use std::sync::Arc;

use laravel::http::{Request, Response};
use passkeys_for_rust_laravel::{AuthenticationResponse, RegistrationResponse};
use serde_json::{Map, Value, json};

use super::{Input, failure, resources, respond};
use crate::account::AuthAccount;
use crate::actions;
use crate::data::{
    AcceptInvitationData, ChallengeFactorData, ChangePasswordData, CurrentToken, EmailChangeData, InvitationData,
    LocaleData, PasswordCredentials, PasswordResetData, ReauthenticationData, RegistrationData, SessionContext,
    VerificationData,
};
use crate::enums::{FactorMethod, InvitationStatus, ReauthenticationMethod, SensitiveAction};
use crate::error::{AuthenticationError, Result};
use crate::guard::GuardConfig;
use crate::internal::{bearer, policy, reauth};
use crate::support::{iso_zulu, mail::line};

type Handled = laravel::Result<Response>;

fn done(result: Result<Response>) -> Handled {
    result.or_else(failure)
}

async fn config(name: &str) -> Result<Arc<GuardConfig>> {
    crate::guard::guard(name).await
}

async fn signed_in(guard: &GuardConfig, request: &Request) -> Result<(Box<dyn AuthAccount>, CurrentToken)> {
    bearer::authenticate(guard, request)
        .await?
        .ok_or(AuthenticationError::Unauthenticated)
}

fn body(request: &Request) -> Result<Input> {
    let body: Map<String, Value> = request.parse()?;
    Ok(Input::new(body))
}

fn context(guard: &GuardConfig, request: &Request, input: &Input) -> SessionContext {
    super::context_from(guard, request, input.text("device_name"), input.text("timezone"))
}

fn status(code: u16, value: &str) -> Response {
    respond(code, &json!({ "status": value }))
}

fn empty() -> Response {
    super::middleware::no_store(Response::new(()).with_status(204))
}

fn query(request: &Request, key: &str) -> Option<String> {
    let query = request.uri().query()?;
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (name == key).then(|| value.to_owned())
    })
}

fn per_page(request: &Request) -> u64 {
    query(request, "per_page")
        .filter(|value| !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .unwrap_or(20)
}

fn page(request: &Request) -> Option<u64> {
    query(request, "page").and_then(|value| value.parse().ok())
}

fn assertion(input: &mut Input, credential: Option<&Value>) -> Option<AuthenticationResponse> {
    let parsed = AuthenticationResponse::from_value(credential.unwrap_or(&Value::Null)).ok();
    if parsed.is_none() {
        input.invalid("credential", line("messages.errors.factor_failed", &[]));
    }
    parsed
}

fn attestation(input: &mut Input, credential: Option<&Value>) -> Option<RegistrationResponse> {
    let parsed = RegistrationResponse::from_value(credential.unwrap_or(&Value::Null)).ok();
    if parsed.is_none() {
        input.invalid("credential", line("messages.errors.passkey_registration_failed", &[]));
    }
    parsed
}

// ---- login ----

pub(super) async fn password_login(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let identifier = input.string("identifier", true, 255);
            let password = input.string("password", true, 1024);
            input.string("device_name", false, 255);
            input.finish_ref()?;
            let context = context(&guard, &request, &input);
            let credentials = PasswordCredentials::new(identifier.unwrap_or_default(), password.unwrap_or_default());
            let result = actions::AttemptPasswordLogin
                .execute(&guard, &credentials, &context)
                .await?;
            Ok(respond(200, &resources::login(&result)))
        }
        .await,
    )
}

async fn email_request(name: &str, request: Request, run: EmailAction) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let email = input.email("email");
            input.finish_ref()?;
            let context = context(&guard, &request, &input);
            let email = email.unwrap_or_default();
            match run {
                EmailAction::MagicLink => actions::RequestMagicLink.execute(&guard, &email, &context).await?,
                EmailAction::Otp => actions::RequestEmailOtp.execute(&guard, &email, &context).await?,
                EmailAction::Reset => actions::RequestPasswordReset.execute(&guard, &email, &context).await?,
                EmailAction::Verification => {
                    actions::ResendEmailVerification
                        .execute(&guard, &email, &context)
                        .await?;
                }
            }
            Ok(status(202, "sent"))
        }
        .await,
    )
}

#[derive(Clone, Copy)]
enum EmailAction {
    MagicLink,
    Otp,
    Reset,
    Verification,
}

pub(super) async fn request_magic_link(name: &str, request: Request) -> Handled {
    email_request(name, request, EmailAction::MagicLink).await
}

pub(super) async fn request_email_otp(name: &str, request: Request) -> Handled {
    email_request(name, request, EmailAction::Otp).await
}

pub(super) async fn password_forgot(name: &str, request: Request) -> Handled {
    email_request(name, request, EmailAction::Reset).await
}

pub(super) async fn email_resend(name: &str, request: Request) -> Handled {
    email_request(name, request, EmailAction::Verification).await
}

/// A `TokenRequest`: `token` (required, ≤ 512) and `device_name`.
fn token_input(request: &Request) -> Result<(Input, String)> {
    let mut input = body(request)?;
    let token = input.string("token", true, 512);
    input.string("device_name", false, 255);
    input.finish_ref()?;
    Ok((input, token.unwrap_or_default()))
}

pub(super) async fn consume_magic_link(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (input, token) = token_input(&request)?;
            let context = context(&guard, &request, &input);
            let result = actions::ConsumeMagicLink.execute(&guard, &token, &context).await?;
            Ok(respond(200, &resources::login(&result)))
        }
        .await,
    )
}

pub(super) async fn verify_email_otp(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let email = input.email("email");
            let code = input.string("code", true, 16);
            input.string("device_name", false, 255);
            input.finish_ref()?;
            let context = context(&guard, &request, &input);
            let result = actions::VerifyEmailOtp
                .execute(&guard, &email.unwrap_or_default(), &code.unwrap_or_default(), &context)
                .await?;
            Ok(respond(200, &resources::login(&result)))
        }
        .await,
    )
}

pub(super) async fn passkey_login_options(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let input = Input::empty();
            let context = context(&guard, &request, &input);
            let options = actions::BeginPasskeyLogin.execute(&guard, &context).await?;
            Ok(respond(200, &options.to_value()))
        }
        .await,
    )
}

pub(super) async fn passkey_login(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let credential = input.array("credential", true);
            input.string("device_name", false, 255);
            input.finish_ref()?;
            let response = assertion(&mut input, credential.as_ref());
            input.finish_ref()?;
            let context = context(&guard, &request, &input);
            let Some(response) = response else {
                return Err(AuthenticationError::InvalidCredentials);
            };
            let result = actions::CompletePasskeyLogin
                .execute(&guard, &response, &context)
                .await?;
            Ok(respond(200, &resources::login(&result)))
        }
        .await,
    )
}

// ---- challenges ----

fn challenge_token_input(request: &Request) -> Result<(Input, String)> {
    let mut input = body(request)?;
    let token = input.string("challenge_token", true, 512);
    input.finish_ref()?;
    Ok((input, token.unwrap_or_default()))
}

async fn challenge_code(name: &str, request: Request, default: FactorMethod) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let token = input.string("challenge_token", true, 512);
            let code = input.string("code", true, 64);
            let method = input.one_of("method", false, &["totp", "recovery_code"]);
            input.string("device_name", false, 255);
            input.finish_ref()?;
            let data = ChallengeFactorData {
                challenge_token: token.unwrap_or_default(),
                method: method.as_deref().and_then(FactorMethod::parse).unwrap_or(default),
                context: context(&guard, &request, &input),
                code,
                assertion: None,
                attestation: None,
                passkey_name: None,
            };
            let result = match default {
                FactorMethod::TotpEnrolment => actions::ConfirmTwoFactorEnrolmentStep.execute(&guard, &data).await?,
                _ => actions::CompleteTwoFactorStep.execute(&guard, &data).await?,
            };
            Ok(respond(200, &resources::login(&result)))
        }
        .await,
    )
}

pub(super) async fn challenge_two_factor(name: &str, request: Request) -> Handled {
    challenge_code(name, request, FactorMethod::Totp).await
}

pub(super) async fn challenge_two_factor_confirm(name: &str, request: Request) -> Handled {
    challenge_code(name, request, FactorMethod::TotpEnrolment).await
}

pub(super) async fn challenge_two_factor_enrol(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (input, token) = challenge_token_input(&request)?;
            let context = context(&guard, &request, &input);
            let setup = actions::StartTwoFactorEnrolmentStep
                .execute(&guard, &token, &context)
                .await?;
            Ok(respond(200, &resources::two_factor_setup(&setup)))
        }
        .await,
    )
}

pub(super) async fn challenge_passkey_options(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (input, token) = challenge_token_input(&request)?;
            let context = context(&guard, &request, &input);
            let options = actions::BeginPasskeyStep.execute(&guard, &token, &context).await?;
            Ok(respond(200, &options.to_value()))
        }
        .await,
    )
}

pub(super) async fn challenge_passkey_enrol_options(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (input, token) = challenge_token_input(&request)?;
            let context = context(&guard, &request, &input);
            let options = actions::BeginPasskeyEnrolmentStep
                .execute(&guard, &token, &context)
                .await?;
            Ok(respond(200, &options.to_value()))
        }
        .await,
    )
}

async fn challenge_passkey_step(name: &str, request: Request, method: FactorMethod) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let token = input.string("challenge_token", true, 512);
            let credential = input.array("credential", true);
            let passkey_name = input.string("name", false, 255);
            input.string("device_name", false, 255);
            input.finish_ref()?;
            let enrolment = method == FactorMethod::PasskeyEnrolment;
            let (assertion, attestation) = if enrolment {
                (None, attestation(&mut input, credential.as_ref()))
            } else {
                (assertion(&mut input, credential.as_ref()), None)
            };
            input.finish_ref()?;
            let data = ChallengeFactorData {
                challenge_token: token.unwrap_or_default(),
                method,
                context: context(&guard, &request, &input),
                code: None,
                assertion,
                attestation,
                passkey_name,
            };
            let result = if enrolment {
                actions::CompletePasskeyEnrolmentStep.execute(&guard, &data).await?
            } else {
                actions::CompletePasskeyStep.execute(&guard, &data).await?
            };
            Ok(respond(200, &resources::login(&result)))
        }
        .await,
    )
}

pub(super) async fn challenge_passkey(name: &str, request: Request) -> Handled {
    challenge_passkey_step(name, request, FactorMethod::Passkey).await
}

pub(super) async fn challenge_passkey_enrol(name: &str, request: Request) -> Handled {
    challenge_passkey_step(name, request, FactorMethod::PasskeyEnrolment).await
}

// ---- tokens, registration, invitations ----

pub(super) async fn refresh(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let token = input.string("refresh_token", true, 4096);
            input.finish_ref()?;
            let context = context(&guard, &request, &input);
            let tokens = actions::RefreshTokenPair
                .execute(&guard, &token.unwrap_or_default(), &context)
                .await?;
            Ok(respond(200, &resources::token_pair(&tokens)))
        }
        .await,
    )
}

fn registration_reply(result: &crate::data::RegistrationResult) -> Response {
    match &result.login {
        Some(login) => respond(200, &resources::login(login)),
        None => status(202, result.status.as_str()),
    }
}

pub(super) async fn register(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let email = input.string("email", true, 255);
            let password = input.string("password", false, 1024);
            let attributes = input.object("attributes");
            input.string("device_name", false, 255);
            input.finish_ref()?;
            let data = RegistrationData {
                email: email.unwrap_or_default(),
                password,
                context: context(&guard, &request, &input),
                attributes,
            };
            let result = actions::RegisterAccount.execute(&guard, &data).await?;
            Ok(registration_reply(&result))
        }
        .await,
    )
}

pub(super) async fn invitation_preview(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (_, token) = token_input(&request)?;
            let invitation = actions::PreviewInvitation.execute(&guard, &token).await?;
            Ok(respond(200, &resources::invitation_preview(&guard, &invitation)))
        }
        .await,
    )
}

pub(super) async fn invitation_accept(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let token = input.string("token", true, 512);
            let password = input.string("password", false, 1024);
            let email = input.string("email", false, 255);
            let attributes = input.object("attributes");
            input.string("device_name", false, 255);
            input.finish_ref()?;
            let data = AcceptInvitationData {
                token: token.unwrap_or_default(),
                password,
                context: context(&guard, &request, &input),
                attributes,
                email,
            };
            let result = actions::AcceptInvitation.execute(&guard, &data).await?;
            Ok(registration_reply(&result))
        }
        .await,
    )
}

async fn manager_of_invitations(
    guard: &GuardConfig,
    request: &Request,
) -> Result<std::result::Result<Box<dyn AuthAccount>, Response>> {
    let (account, _) = signed_in(guard, request).await?;
    if guard.may_manage_invitations(account.as_ref()) {
        Ok(Ok(account))
    } else {
        Ok(Err(respond(403, &json!({ "message": "This action is unauthorized." }))))
    }
}

pub(super) async fn invitations_index(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            if let Err(forbidden) = manager_of_invitations(&guard, &request).await? {
                return Ok(forbidden);
            }
            let status = query(&request, "status").as_deref().and_then(InvitationStatus::parse);
            let page = actions::ListInvitations
                .execute(&guard, status, per_page(&request), page(&request))
                .await?;
            Ok(respond(
                200,
                &resources::paginated(page, |invitation| resources::invitation(&invitation)),
            ))
        }
        .await,
    )
}

pub(super) async fn invitations_store(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let account = match manager_of_invitations(&guard, &request).await? {
                Ok(account) => account,
                Err(forbidden) => return Ok(forbidden),
            };
            let mut input = body(&request)?;
            let email = input.email("email");
            let payload = input.object("payload");
            let locale = input.string("locale", false, usize::MAX);
            if let Some(locale) = &locale
                && !policy::is_supported_locale(&guard, locale)
            {
                input.invalid("locale", policy::locale_message());
            }
            let ttl = input.integer("ttl", 60, 31_536_000);
            let send = input.boolean("send");
            input.finish_ref()?;
            let mut data = InvitationData::new(email.unwrap_or_default())
                .payload(payload)
                .invited_by(account.reference())
                .send(send.unwrap_or(true));
            if let Some(locale) = locale {
                data = data.locale(locale);
            }
            if let Some(ttl) = ttl {
                data = data.ttl(ttl);
            }
            let link = actions::CreateInvitation.execute(&guard, &data).await?;
            Ok(respond(
                201,
                &json!({ "data": resources::invitation(&link.invitation), "url": link.url }),
            ))
        }
        .await,
    )
}

async fn route_invitation(guard: &GuardConfig, id: &str) -> Result<crate::models::Invitation> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AuthenticationError::InvitationNotFound);
    }
    let id: i64 = id.parse().map_err(|_| AuthenticationError::InvitationNotFound)?;
    crate::manager::GuardContext::new(Arc::new(guard.clone()))
        .invitations()
        .find(id)
        .await?
        .ok_or(AuthenticationError::InvitationNotFound)
}

pub(super) async fn invitations_resend(name: &str, id: String, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            if let Err(forbidden) = manager_of_invitations(&guard, &request).await? {
                return Ok(forbidden);
            }
            let invitation = route_invitation(&guard, &id).await?;
            let link = actions::ResendInvitation.execute(&guard, &invitation).await?;
            Ok(respond(200, &json!({ "status": "sent", "url": link.url })))
        }
        .await,
    )
}

pub(super) async fn invitations_destroy(name: &str, id: String, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            if let Err(forbidden) = manager_of_invitations(&guard, &request).await? {
                return Ok(forbidden);
            }
            let invitation = route_invitation(&guard, &id).await?;
            actions::RevokeInvitation.execute(&guard, &invitation).await?;
            Ok(empty())
        }
        .await,
    )
}

// ---- passwords ----

pub(super) async fn password_reset(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let token = input.string("token", true, 512);
            let password = input.string("password", true, 1024);
            input.string("device_name", false, 255);
            input.finish_ref()?;
            let data = PasswordResetData {
                token: token.unwrap_or_default(),
                password: password.unwrap_or_default(),
                context: context(&guard, &request, &input),
            };
            Ok(match actions::ResetPassword.execute(&guard, &data).await? {
                Some(login) => respond(200, &resources::login(&login)),
                None => status(200, "reset"),
            })
        }
        .await,
    )
}

pub(super) async fn password_update(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            let mut input = body(&request)?;
            let current_password = input.string("current_password", false, 1024);
            let password = input.string("password", true, 1024);
            input.finish_ref()?;
            let data = ChangePasswordData {
                current_password,
                new_password: password.unwrap_or_default(),
                current,
                context: context(&guard, &request, &input),
            };
            let tokens = actions::ChangePassword.execute(&guard, account.as_mut(), &data).await?;
            Ok(respond(
                200,
                &json!({ "status": "changed", "tokens": resources::optional_tokens(tokens.as_ref()) }),
            ))
        }
        .await,
    )
}

// ---- email ----

pub(super) async fn email_verify(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let mut input = body(&request)?;
            let token = input.string("token", true, 512);
            let email = input.string("email", false, 255);
            input.finish_ref()?;
            let data = VerificationData {
                token: token.unwrap_or_default(),
                email,
                context: context(&guard, &request, &input),
            };
            actions::VerifyEmail.execute(&guard, &data).await?;
            Ok(status(200, "verified"))
        }
        .await,
    )
}

pub(super) async fn email_send(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, _) = signed_in(&guard, &request).await?;
            let context = context(&guard, &request, &Input::empty());
            actions::RequestEmailVerification
                .execute(&guard, account.as_ref(), &context)
                .await?;
            Ok(status(202, "sent"))
        }
        .await,
    )
}

pub(super) async fn email_change(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, current) = signed_in(&guard, &request).await?;
            let mut input = body(&request)?;
            let email = input.email("email");
            input.finish_ref()?;
            reauth::gate(&guard, SensitiveAction::ChangeEmail, &current, account.as_ref()).await?;
            let data = EmailChangeData {
                new_email: email.unwrap_or_default(),
                current: Some(current),
                context: context(&guard, &request, &input),
            };
            actions::RequestEmailChange
                .execute(&guard, account.as_ref(), &data)
                .await?;
            Ok(status(202, "sent"))
        }
        .await,
    )
}

pub(super) async fn email_change_confirm(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (input, token) = token_input(&request)?;
            let context = context(&guard, &request, &input);
            actions::ConfirmEmailChange.execute(&guard, &token, &context).await?;
            Ok(status(200, "changed"))
        }
        .await,
    )
}

// ---- account ----

pub(super) async fn me(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, _) = signed_in(&guard, &request).await?;
            Ok(respond(200, &resources::wrap(guard.account_json(account.as_ref()))))
        }
        .await,
    )
}

pub(super) async fn locale(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, _) = signed_in(&guard, &request).await?;
            let mut input = body(&request)?;
            let locale = input.string("locale", false, usize::MAX);
            if let Some(locale) = &locale
                && !policy::is_supported_locale(&guard, locale)
            {
                input.invalid("locale", policy::locale_message());
            }
            let timezone = input.string("timezone", false, usize::MAX);
            if let Some(timezone) = &timezone
                && !crate::support::is_timezone(timezone)
            {
                input.invalid("timezone", policy::timezone_message());
            }
            let data = LocaleData {
                locale,
                timezone,
                updates_locale: input.has("locale"),
                updates_timezone: input.has("timezone"),
            };
            input.finish_ref()?;
            actions::UpdateLocale.execute(&guard, account.as_mut(), &data).await?;
            Ok(respond(
                200,
                &json!({ "locale": account.locale(), "timezone": account.timezone() }),
            ))
        }
        .await,
    )
}

pub(super) async fn reauthenticate(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            let mut input = body(&request)?;
            let methods: Vec<&str> = ReauthenticationMethod::ALL
                .iter()
                .map(|method| method.as_str())
                .collect();
            let method = input.one_of("method", true, &methods);
            input.required_if("password", "method", method.as_deref(), &["password"]);
            let password = input.string("password", false, 1024);
            input.required_if(
                "code",
                "method",
                method.as_deref(),
                &["totp", "recovery_code", "email_otp"],
            );
            let code = input.string("code", false, 64);
            input.required_if("credential", "method", method.as_deref(), &["passkey"]);
            let credential = input.array("credential", false);
            input.finish_ref()?;
            let assertion = match credential {
                Some(credential) if !is_empty_array(&credential) => Some(
                    AuthenticationResponse::from_value(&credential)
                        .map_err(|_| AuthenticationError::FactorNotAllowed)?,
                ),
                _ => None,
            };
            let data = ReauthenticationData {
                method: method
                    .as_deref()
                    .and_then(ReauthenticationMethod::parse)
                    .unwrap_or(ReauthenticationMethod::Password),
                current,
                context: context(&guard, &request, &input),
                password,
                code,
                assertion,
            };
            let until = actions::Reauthenticate.execute(&guard, account.as_mut(), &data).await?;
            Ok(respond(
                200,
                &json!({ "status": "confirmed", "confirmed_until": iso_zulu(until) }),
            ))
        }
        .await,
    )
}

fn is_empty_array(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.is_empty(),
        Value::Object(members) => members.is_empty(),
        _ => false,
    }
}

pub(super) async fn reauthenticate_passkey_options(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, current) = signed_in(&guard, &request).await?;
            let options = actions::BeginPasskeyReauthentication
                .execute(&guard, account.as_ref(), &current)
                .await?;
            Ok(respond(200, &options.to_value()))
        }
        .await,
    )
}

pub(super) async fn reauthenticate_otp(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, _) = signed_in(&guard, &request).await?;
            let context = context(&guard, &request, &Input::empty());
            actions::SendReauthenticationCode
                .execute(&guard, account.as_ref(), &context)
                .await?;
            Ok(status(202, "sent"))
        }
        .await,
    )
}

pub(super) async fn activity(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, _) = signed_in(&guard, &request).await?;
            let page = actions::ListLoginActivity
                .execute(&guard, account.as_ref(), per_page(&request), page(&request))
                .await?;
            Ok(respond(
                200,
                &resources::paginated(page, |activity| resources::login_activity(&activity)),
            ))
        }
        .await,
    )
}

// ---- sessions ----

pub(super) async fn logout(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, current) = signed_in(&guard, &request).await?;
            actions::LogoutCurrentSession
                .execute(&guard, account.as_ref(), &current)
                .await?;
            Ok(empty())
        }
        .await,
    )
}

pub(super) async fn logout_others(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, current) = signed_in(&guard, &request).await?;
            let revoked = actions::LogoutOtherSessions
                .execute(&guard, account.as_ref(), &current)
                .await?;
            Ok(respond(200, &json!({ "revoked": revoked })))
        }
        .await,
    )
}

pub(super) async fn logout_everywhere(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            reauth::gate(&guard, SensitiveAction::LogoutEverywhere, &current, account.as_ref()).await?;
            let revoked = actions::LogoutEverywhere.execute(&guard, account.as_mut()).await?;
            Ok(respond(200, &json!({ "revoked": revoked })))
        }
        .await,
    )
}

pub(super) async fn sessions(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, current) = signed_in(&guard, &request).await?;
            let sessions = actions::ListSessions
                .execute(&guard, account.as_ref(), current.session_id.as_deref())
                .await?;
            Ok(respond(
                200,
                &resources::collection(sessions.iter().map(resources::session).collect()),
            ))
        }
        .await,
    )
}

pub(super) async fn session_destroy(name: &str, session: String, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, _) = signed_in(&guard, &request).await?;
            actions::LogoutSession
                .execute(&guard, account.as_ref(), &session)
                .await?;
            Ok(empty())
        }
        .await,
    )
}

// ---- two-factor ----

pub(super) async fn two_factor_show(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, _) = signed_in(&guard, &request).await?;
            let status = actions::GetTwoFactorStatus.execute(&guard, account.as_mut()).await?;
            Ok(respond(200, &resources::two_factor_status(&status)))
        }
        .await,
    )
}

pub(super) async fn two_factor_enable(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            reauth::gate(&guard, SensitiveAction::EnableTwoFactor, &current, account.as_ref()).await?;
            let setup = actions::StartTwoFactorEnrolment
                .execute(&guard, account.as_mut())
                .await?;
            Ok(respond(200, &resources::two_factor_setup(&setup)))
        }
        .await,
    )
}

pub(super) async fn two_factor_confirm(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            let mut input = body(&request)?;
            let code = input.string("code", true, 64);
            input.finish_ref()?;
            let context = context(&guard, &request, &input);
            let tokens = actions::ConfirmTwoFactorEnrolment
                .execute(
                    &guard,
                    account.as_mut(),
                    &code.unwrap_or_default(),
                    Some(&current),
                    Some(&context),
                )
                .await?;
            Ok(respond(
                200,
                &json!({ "status": "enabled", "tokens": resources::optional_tokens(tokens.as_ref()) }),
            ))
        }
        .await,
    )
}

pub(super) async fn two_factor_disable(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            reauth::gate(&guard, SensitiveAction::DisableTwoFactor, &current, account.as_ref()).await?;
            let context = context(&guard, &request, &Input::empty());
            let tokens = actions::DisableTwoFactor
                .execute(&guard, account.as_mut(), Some(&current), Some(&context), None)
                .await?;
            Ok(respond(
                200,
                &json!({ "status": "disabled", "tokens": resources::optional_tokens(tokens.as_ref()) }),
            ))
        }
        .await,
    )
}

pub(super) async fn two_factor_recovery_codes(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            reauth::gate(
                &guard,
                SensitiveAction::RegenerateRecoveryCodes,
                &current,
                account.as_ref(),
            )
            .await?;
            let context = context(&guard, &request, &Input::empty());
            let codes = actions::RegenerateRecoveryCodes
                .execute(&guard, account.as_mut(), Some(&current), Some(&context))
                .await?;
            Ok(respond(200, &resources::recovery_codes(&codes)))
        }
        .await,
    )
}

// ---- passkeys ----

pub(super) async fn passkeys_index(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, _) = signed_in(&guard, &request).await?;
            let passkeys = actions::ListPasskeys.execute(&guard, account.as_ref()).await?;
            Ok(respond(
                200,
                &resources::collection(passkeys.iter().map(resources::passkey).collect()),
            ))
        }
        .await,
    )
}

pub(super) async fn passkeys_options(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, current) = signed_in(&guard, &request).await?;
            reauth::gate(&guard, SensitiveAction::RegisterPasskey, &current, account.as_ref()).await?;
            let options = actions::BeginPasskeyRegistration
                .execute(&guard, account.as_ref())
                .await?;
            Ok(respond(200, &options.to_value()))
        }
        .await,
    )
}

pub(super) async fn passkeys_store(name: &str, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            let mut input = body(&request)?;
            let credential = input.array("credential", true);
            let passkey_name = input.string("name", false, 255);
            input.finish_ref()?;
            let response = attestation(&mut input, credential.as_ref());
            input.finish_ref()?;
            reauth::gate(&guard, SensitiveAction::RegisterPasskey, &current, account.as_ref()).await?;
            let Some(response) = response else {
                return Err(AuthenticationError::PasskeyRegistrationFailed);
            };
            let context = context(&guard, &request, &input);
            let registered = actions::RegisterPasskey
                .execute(
                    &guard,
                    account.as_mut(),
                    &response,
                    passkey_name.as_deref(),
                    Some(&current),
                    Some(&context),
                )
                .await?;
            Ok(respond(
                201,
                &json!({
                    "passkey": resources::passkey(&registered.passkey),
                    "tokens": resources::optional_tokens(registered.tokens.as_ref()),
                }),
            ))
        }
        .await,
    )
}

fn passkey_id(id: &str) -> Result<i64> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AuthenticationError::PasskeyNotFound);
    }
    id.parse().map_err(|_| AuthenticationError::PasskeyNotFound)
}

pub(super) async fn passkeys_update(name: &str, id: String, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (account, _) = signed_in(&guard, &request).await?;
            let mut input = body(&request)?;
            let passkey_name = input.string("name", true, 255);
            input.finish_ref()?;
            let id = passkey_id(&id)?;
            let passkey = actions::RenamePasskey
                .execute(&guard, account.as_ref(), id, &passkey_name.unwrap_or_default())
                .await?;
            Ok(respond(200, &resources::wrap(resources::passkey(&passkey))))
        }
        .await,
    )
}

pub(super) async fn passkeys_destroy(name: &str, id: String, request: Request) -> Handled {
    done(
        async {
            let guard = config(name).await?;
            let (mut account, current) = signed_in(&guard, &request).await?;
            let id = passkey_id(&id)?;
            reauth::gate(&guard, SensitiveAction::RemovePasskey, &current, account.as_ref()).await?;
            let context = context(&guard, &request, &Input::empty());
            let tokens = actions::RemovePasskey
                .execute(&guard, account.as_mut(), id, Some(&current), Some(&context), None)
                .await?;
            Ok(respond(
                200,
                &json!({ "status": "removed", "tokens": resources::optional_tokens(tokens.as_ref()) }),
            ))
        }
        .await,
    )
}
