//! The PHP twin's contract goldens: schema, keyed secrets and throttle keys, every error
//! response, the response bodies, frontend URLs, locale negotiation, every mail and the routes.

#![allow(clippy::unused_async, reason = "`laravel::test` runs async functions")]
// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::__contract as contract;
use auth_for_rust_laravel::AuthenticationError;
use auth_for_rust_laravel::data::{
    ActorData, ChallengeRequirement, LoginResult, NotificationData, PendingChallenge, RecoveryCodesData, SessionData,
    TokenPair, TwoFactorSetupData, TwoFactorStatusData,
};
use auth_for_rust_laravel::enums::{
    ChallengeStep, FactorMethod, LoginMethod, NotificationType, ReauthenticationMethod, ThrottleKind, TwoFactorMode,
    UrlKind,
};
use auth_for_rust_laravel::http::resources;
use auth_for_rust_laravel::services::AcceptLanguage;
use laravel::http::Request;
use laravel::testing::prelude::*;
use laravel::time::{Timestamp, ToSpan};
use serde_json::{Map, Value, json};

fn now() -> Timestamp {
    "2026-12-05T10:00:00Z".parse().unwrap()
}

/// PHP's `JSON_PRETTY_PRINT` (four spaces) with a trailing newline.
fn pretty(value: &Value) -> String {
    use serde::Serialize;
    let mut out = Vec::new();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut out, serde_json::ser::PrettyFormatter::with_indent(b"    "));
    value.serialize(&mut serializer).unwrap();
    let mut out = String::from_utf8(out).unwrap();
    out.push('\n');
    out
}

#[laravel::test(app = common::create)]
async fn the_schema_matches_the_php_twin(_app: Application) -> laravel::Result<()> {
    if !common::on_sqlite() {
        return Ok(());
    }
    let connection = laravel::db::default_connection()?;
    connection
        .schema()
        .create("contract_users", |table| {
            table.id();
            table.timestamps();
        })
        .await?;
    connection
        .schema()
        .alter("contract_users", |table| {
            auth_for_rust_laravel::schema::define_authentication_columns(
                table,
                &auth_for_rust_laravel::schema::AuthenticationColumnNames::default(),
            );
        })
        .await?;
    testing_for_rust_laravel::schema::assert_matches_golden(
        common::DIR,
        "contract/schema.sqlite.json",
        &[
            "auth_login_challenges",
            "auth_one_time_tokens",
            "auth_invitations",
            "auth_login_activities",
            "contract_users",
        ],
    )
    .await
}

fn secret_case() -> Value {
    let mut throttle = Map::new();
    for kind in ThrottleKind::ALL {
        throttle.insert(
            kind.as_str().to_owned(),
            json!(contract::throttle_key("users", *kind, Some("  José@Example.COM "), Some("203.0.113.7")).unwrap()),
        );
    }
    json!({
        "link": contract::link("users", "magic_link", "tok-123").unwrap(),
        "code": contract::code("users", "email_otp", "ada@example.com", "123456").unwrap(),
        "fingerprint": contract::fingerprint("users", &[Some("challenge"), Some("Mozilla/5.0"), None, Some("device-1")]).unwrap(),
        "fingerprint_empty": contract::fingerprint("users", &[Some("ua")]).unwrap(),
        "identifier": contract::identifier("users", "ada@example.com").unwrap(),
        "throttle": throttle,
        "throttle_no_identifier": contract::throttle_key("users", ThrottleKind::Login, None, None).unwrap(),
        "account_exists": contract::account_exists_key("users", "ada@example.com").unwrap(),
    })
}

fn configured_app() -> Application {
    common::configure_with(&[("AUTHENTICATION_HASH_KEY", "contract-hash-key")]).create()
}

#[laravel::test(app = configured_app)]
async fn the_configured_secrets_match_the_php_twin(_app: Application) {
    let golden = common::golden("secrets");
    assert_eq!(golden["app_key"], json!(common::APP_KEY));
    assert_eq!(secret_case(), golden["cases"]["configured"]);
}

#[laravel::test(app = common::create)]
async fn the_derived_secrets_match_the_php_twin(_app: Application) {
    assert_eq!(secret_case(), common::golden("secrets")["cases"]["derived"]);
}

fn error(name: &str) -> AuthenticationError {
    use AuthenticationError as E;
    match name {
        "account_disabled" => E::AccountDisabled,
        "account_locked" => E::AccountLocked { retry_after: 120 },
        "misconfigured" => E::misconfigured("authentication.guards.users.model is missing."),
        "password_check_unavailable" => E::BreachCheckUnavailable,
        "factor_failed" => E::ChallengeFactorFailed { attempts_left: 3 },
        "challenge_invalid" => E::ChallengeInvalid,
        "email_not_verified" => E::EmailNotVerified,
        "enrolment_required" => E::EnrolmentRequired,
        "factor_not_allowed" => E::FactorNotAllowed,
        "guard_not_configured" => E::guard_not_configured("admins"),
        "invalid_code" => E::InvalidCode { attempts_left: None },
        "invalid_code_attempts" => E::InvalidCode { attempts_left: Some(2) },
        "invalid_credentials" => E::InvalidCredentials,
        "invalid_invitation" => E::InvalidInvitation,
        "invalid_token" => E::InvalidOneTimeToken,
        "refresh_invalid" => E::InvalidRefreshToken,
        "invitation_address_taken" => E::InvitationAddressTaken,
        "invitation_accepted" => E::InvitationAlreadyAccepted,
        "invitation_email_mismatch" => E::InvitationEmailMismatch,
        "invitation_expired" => E::InvitationExpired,
        "invitation_not_found" => E::InvitationNotFound,
        "invitation_required" => E::InvitationRequired,
        "invitation_revoked" => E::InvitationRevoked,
        "invitation_send_limit" => E::InvitationSendLimitReached,
        "last_credential" => E::LastCredential,
        "login_denied" => E::LoginDenied,
        "method_disabled" => E::LoginMethodDisabled,
        "passkey_not_found" => E::PasskeyNotFound,
        "passkey_registration_failed" => E::PasskeyRegistrationFailed,
        "reauthentication_required" => E::ReauthenticationRequired {
            methods: vec![ReauthenticationMethod::Password, ReauthenticationMethod::Totp],
        },
        "refresh_superseded" => E::RefreshSuperseded,
        "registration_closed" => E::RegistrationClosed,
        "session_not_found" => E::SessionNotFound,
        "too_many_attempts" => E::TooManyAttempts { retry_after: 42 },
        "two_factor_already_enabled" => E::TwoFactorAlreadyEnabled,
        "two_factor_not_enabled" => E::TwoFactorNotEnabled,
        "two_factor_required" => E::TwoFactorRequired,
        other => panic!("unknown error {other}"),
    }
}

async fn failing(
    laravel::routing::Params((locale, name)): laravel::routing::Params<(String, String)>,
    _request: Request,
) -> laravel::Result<laravel::http::Response> {
    package_toolkit_for_rust_laravel::locale::set(locale);
    Err(error(&name).into())
}

fn errors_app(debug: bool) -> Application {
    common::configure_with(&[("APP_DEBUG", if debug { "true" } else { "false" })])
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/errors/{locale}/{name}", failing);
            });
        })
        .create()
}

async fn assert_errors(app: &Application, debug: bool) {
    let golden = common::golden("errors");
    for locale in ["en", "sk"] {
        let cases = golden[locale].as_object().unwrap();
        for (key, expected) in cases {
            if key.ends_with("@debug") != debug {
                continue;
            }
            let name = key.trim_end_matches("@debug");
            let response = app.get(format!("/errors/{locale}/{name}")).await;
            let status = expected["status"].as_u64().unwrap();
            response.assert_status(u16::try_from(status).unwrap());
            assert_eq!(
                response.text(),
                expected["body"].as_str().unwrap(),
                "{locale}.{key} body"
            );
            for header in ["Cache-Control", "Pragma", "Retry-After"] {
                assert_eq!(
                    response.header(header),
                    expected["headers"][header].as_str(),
                    "{locale}.{key} header {header}"
                );
            }
            assert_eq!(expected["code"], json!(error(name).code()), "{locale}.{key} code");
            // The framework reports every 5xx error; the routes answer BreachCheckUnavailable
            // (PHP: not reported) with its response instead (see `http::failure`).
            let reported = status >= 500 && name != "password_check_unavailable";
            assert_eq!(
                expected["reported"].as_bool().unwrap(),
                reported,
                "{locale}.{key} reported"
            );
        }
    }
}

fn plain_errors_app() -> Application {
    errors_app(false)
}

fn debug_errors_app() -> Application {
    errors_app(true)
}

#[laravel::test(app = plain_errors_app)]
async fn the_error_responses_match_the_php_twin(app: Application) {
    assert_errors(&app, false).await;
}

#[laravel::test(app = debug_errors_app)]
async fn the_debug_error_responses_match_the_php_twin(app: Application) {
    assert_errors(&app, true).await;
}

fn pair() -> TokenPair {
    TokenPair {
        access_token: "access.jwt.token".to_owned(),
        access_expires_at: now() + 900.seconds(),
        refresh_token: "refresh-plain".to_owned(),
        refresh_expires_at: now() + 720.hours(),
        session_id: "0193a4b2-7c1d-7e3f-9a8b-1c2d3e4f5a6b".to_owned(),
        access_token_id: "jti-1".to_owned(),
        token_type: "Bearer".to_owned(),
    }
}

fn challenge() -> PendingChallenge {
    PendingChallenge {
        token: "challenge-token".to_owned(),
        expires_at: now() + 300.seconds(),
        method: LoginMethod::Password,
        completed: vec![ChallengeStep::SecondFactor],
        remaining: vec![
            ChallengeRequirement::new(ChallengeStep::Passkey, vec![FactorMethod::Passkey]),
            ChallengeRequirement::new(ChallengeStep::EnrolTwoFactor, vec![FactorMethod::TotpEnrolment]),
        ],
        attempts_left: 5,
        challenge_id: None,
    }
}

fn assert_body(golden: &Value, key: &str, status: u64, body: &Value) {
    assert_eq!(golden[key]["status"], json!(status), "{key} status");
    assert_eq!(
        golden[key]["body"].as_str().unwrap(),
        contract::encode(body),
        "{key} body"
    );
}

#[laravel::test(app = common::create)]
async fn the_response_bodies_match_the_php_twin(app: Application) {
    app.travel_to(now());
    let golden = common::golden("responses");
    let pair = pair();
    assert_body(&golden, "tokens", 200, &resources::token_pair(&pair));
    let expired = TokenPair {
        access_token: "a".to_owned(),
        access_expires_at: now() - 1.seconds(),
        refresh_token: "r".to_owned(),
        refresh_expires_at: now(),
        session_id: "s".to_owned(),
        access_token_id: "j".to_owned(),
        token_type: "Bearer".to_owned(),
    };
    assert_eq!(resources::token_pair(&expired), golden["tokens_expired"]);
    assert_body(
        &golden,
        "challenge",
        200,
        &resources::login(&LoginResult::ChallengeRequired(challenge())),
    );
    assert_body(&golden, "status_sent", 202, &json!({ "status": "sent" }));
    assert_body(&golden, "status_ok", 200, &json!({ "status": "ok" }));
    assert_body(
        &golden,
        "with_tokens",
        200,
        &json!({ "status": "ok", "tokens": resources::optional_tokens(Some(&pair)) }),
    );
    assert_body(
        &golden,
        "with_tokens_null",
        200,
        &json!({ "status": "ok", "tokens": resources::optional_tokens(None) }),
    );
    let session = SessionData {
        id: "0193a4b2-7c1d-7e3f-9a8b-1c2d3e4f5a6b".to_owned(),
        device_name: Some("Ada’s phone".to_owned()),
        ip_address: Some("203.0.113.7".to_owned()),
        user_agent: Some("Mozilla/5.0".to_owned()),
        browser: Some("Firefox".to_owned()),
        os: Some("Android".to_owned()),
        device_type: Some("mobile".to_owned()),
        country: Some("Slovakia".to_owned()),
        city: None,
        auth_methods: vec!["pwd".to_owned(), "otp".to_owned(), "mfa".to_owned()],
        started_at: now() - 24.hours(),
        last_used_at: now(),
        expires_at: now() + 696.hours(),
        current: true,
    };
    assert_eq!(resources::session(&session), golden["session"]);
    let setup = TwoFactorSetupData {
        secret: "JBSWY3DPEHPK3PXP".to_owned(),
        provisioning_uri: "otpauth://totp/App:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=App".to_owned(),
        qr_svg: None,
        recovery_codes: vec!["AAAAA-BBBBB".to_owned()],
        issuer: "App".to_owned(),
    };
    assert_eq!(resources::two_factor_setup(&setup), golden["two_factor_setup"]);
    let status = TwoFactorStatusData {
        enabled: true,
        pending: false,
        recovery_codes_remaining: 8,
        mode: TwoFactorMode::Optional,
    };
    assert_eq!(resources::two_factor_status(&status), golden["two_factor_status"]);
    let codes = RecoveryCodesData {
        codes: vec!["AAAAA-BBBBB".to_owned()],
        tokens: Some(pair.clone()),
    };
    assert_body(&golden, "recovery_codes", 200, &resources::recovery_codes(&codes));
    let codes = RecoveryCodesData {
        codes: vec!["AAAAA-BBBBB".to_owned()],
        tokens: None,
    };
    assert_body(
        &golden,
        "recovery_codes_no_tokens",
        200,
        &resources::recovery_codes(&codes),
    );
    assert_eq!(resources::challenge(&challenge()), golden["challenge_resource"]);
}

#[laravel::test(app = common::create)]
async fn the_frontend_urls_match_the_php_twin(_app: Application) {
    let golden = common::golden("urls");
    let registry = auth_for_rust_laravel::guard::registry().await.unwrap();
    for guard in ["users", "clients"] {
        let config = registry.get(guard).unwrap();
        for kind in UrlKind::ALL {
            let url = config.url(*kind, "a+b/c=d ü", Some("José+tag@example.com"));
            assert_eq!(
                json!(url),
                golden[format!("{guard}.{}", kind.as_str())],
                "{guard}.{}",
                kind.as_str()
            );
        }
    }
    let custom = contract::render_url(
        "{app}/x/{guard}?e={email}&t={token}&f={frontend}",
        Some("https://users.app.test"),
        "users",
        "tok",
        None,
    );
    assert_eq!(json!(custom), golden["custom"]);
}

#[test]
fn locale_negotiation_matches_the_php_twin() {
    let golden = common::golden("locales");
    for case in golden["parse"].as_array().unwrap() {
        let tags = AcceptLanguage::parse(case["header"].as_str().unwrap());
        assert_eq!(json!(tags), case["tags"], "{}", case["header"]);
    }
    for case in golden["match"].as_array().unwrap() {
        let supported: Vec<String> = serde_json::from_value(case["supported"].clone()).unwrap();
        let matched = AcceptLanguage::matching(case["tag"].as_str().unwrap(), &supported);
        assert_eq!(json!(matched), case["match"], "{}", case["tag"]);
    }
}

fn variants() -> Vec<(&'static str, NotificationData)> {
    let replacements = [
        ("reason", "refresh_token_reuse"),
        ("device", "Firefox on Android"),
        ("ip", "203.0.113.7"),
        ("location", "Bratislava"),
        ("time", "2026-12-05 10:00"),
        ("name", "Phone"),
        ("email", "new@example.com"),
        ("inviter", "Ada"),
        ("app", "ignored"),
    ];
    let mut with_replacements = NotificationData::new("users");
    for (key, value) in replacements {
        with_replacements = with_replacements.replace(key, value);
    }
    let mut link = NotificationData::new("users").url("https://users.app.test/auth#token=abc");
    link.expires_at = Some(now() + 15.minutes());
    let mut code = NotificationData::new("users").code("123456");
    code.expires_at = Some(now() + 61.seconds());
    let mut one_minute = NotificationData::new("users")
        .url("https://users.app.test/x")
        .code("654321");
    one_minute.expires_at = Some(now() + 20.seconds());
    let mut actor = NotificationData::new("users");
    actor.actor = Some(ActorData {
        kind: "admin".to_owned(),
        id: "7".to_owned(),
    });
    vec![
        ("plain", NotificationData::new("users")),
        ("link", link),
        ("code", code),
        ("one_minute", one_minute),
        ("actor", actor),
        ("replacements", with_replacements),
    ]
}

fn contract_app() -> Application {
    common::configure_with(&[("APP_NAME", "Contract App")]).create()
}

#[laravel::test(app = contract_app)]
async fn every_mail_matches_the_php_twin(app: Application) {
    app.travel_to(now());
    let golden = common::golden("mail");
    for locale in ["en", "sk"] {
        for kind in NotificationType::ALL {
            for (variant, data) in variants() {
                let content = package_toolkit_for_rust_laravel::locale::using(locale, || contract::mail(*kind, &data));
                let actual = json!({
                    "subject": content.subject,
                    "intro": content.intro,
                    "action": content.action.map(|action| json!({ "text": action.text, "url": action.url })),
                    "outro": content.outro,
                });
                assert_eq!(
                    actual,
                    golden[locale][kind.as_str()][variant],
                    "{locale}.{}.{variant}",
                    kind.as_str()
                );
            }
        }
    }
}

fn routes_app() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(|settings| {
                settings.two_factor.mode = TwoFactorMode::Optional;
                settings.passkeys.mode = auth_for_rust_laravel::enums::PasskeyMode::Optional;
                settings.verification.mode = auth_for_rust_laravel::enums::EmailVerificationMode::Optional;
                settings.activity.enabled = true;
            }))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

#[laravel::test(app = routes_app)]
async fn the_route_table_matches_the_php_twin(_app: Application) {
    let guard = auth_for_rust_laravel::guard::guard("users").await.unwrap();
    let routes: Vec<Value> = auth_for_rust_laravel::http::definitions(&guard)
        .into_iter()
        .map(|route| {
            json!({
                "group": route.group,
                "method": route.method,
                "uri": route.uri,
                "name": route.name,
                "authenticated": route.authenticated,
            })
        })
        .collect();
    let actual = json!({
        "prefix": auth_for_rust_laravel::http::prefix(&guard),
        "name": auth_for_rust_laravel::http::name_prefix(&guard),
        "routes": routes,
    });
    assert_eq!(pretty(&actual), common::golden_text("routes.json"));
}
