//! The 2.4.0 invitation options (the PHP `InvitationOptionsTest`): `reject_other_email`,
//! `mail_payload_keys`, `distinct_errors` and `InvitationData::replace_pending`.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use std::sync::Once;

use auth_for_rust_laravel::data::{AcceptInvitationData, InvitationData};
use auth_for_rust_laravel::enums::{ActivityOutcome, ActivityType, NotificationType};
use auth_for_rust_laravel::models::{Invitation, LoginActivity};
use auth_for_rust_laravel::{AuthenticationError, GuardSettings, authentication};
use laravel::embed::Embedded;
use laravel::testing::prelude::*;
use serde_json::{Map, json};

static HOST_LANG: Embedded = laravel::embed!("tests/lang");

fn app_with(configure: impl Fn(&mut GuardSettings) + Send + Sync + 'static) -> Application {
    static LANG: Once = Once::new();
    LANG.call_once(|| package_toolkit_for_rust_laravel::translation::register_app(&HOST_LANG));
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(configure))
            .guard(common::clients_guard().configure(|settings| {
                settings.invitations.enabled = true;
                settings.invitations.distinct_errors = true;
            })),
        &[],
    )
    .create()
}

async fn invite(email: &str, payload: serde_json::Value, replace_pending: Option<bool>) -> String {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let payload: Map<String, serde_json::Value> = serde_json::from_value(payload).unwrap();
    let mut data = InvitationData::new(email).payload(payload).send(false);
    if let Some(replace) = replace_pending {
        data = data.replace_pending(replace);
    }
    guard.invitations().create(&data).await.unwrap().token
}

async fn accept_as(token: &str, email: Option<&str>) -> Result<(), AuthenticationError> {
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let data = AcceptInvitationData {
        token: token.to_owned(),
        password: Some("a-long-enough-passphrase".to_owned()),
        context: common::context(),
        attributes: Map::new(),
        email: email.map(str::to_owned),
    };
    guard.invitations().accept(&data).await.map(|_| ())
}

async fn pending() -> usize {
    Invitation::query()
        .filter(Invitation::pending())
        .get()
        .await
        .unwrap()
        .len()
}

async fn accounts() -> Vec<String> {
    common::User::query()
        .get()
        .await
        .unwrap()
        .into_iter()
        .map(|user| user.email)
        .collect()
}

fn rejecting() -> Application {
    app_with(|settings| settings.invitations.reject_other_email = true)
}

#[laravel::test(app = rejecting)]
async fn another_address_is_refused_and_the_invitation_stays_pending(app: Application) {
    let token = invite("invitee@example.com", json!({}), None).await;
    let response = app
        .post("/users/auth/invitations/accept")
        .json(json!({ "token": token, "password": "a-long-enough-passphrase", "email": "other@example.com" }))
        .await;
    response.assert_status(422);
    assert_eq!(response.json()["code"], "invitation_email_mismatch");
    assert!(response.json()["errors"]["email"].is_array());
    assert_eq!(accounts().await, [] as [std::string::String; 0]);
    assert_eq!(pending().await, 1);
    let activity = LoginActivity::query()
        .filter(LoginActivity::r#type.eq(ActivityType::InvitationAccepted))
        .first()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(activity.outcome, ActivityOutcome::FailedCredentials);
    assert_eq!(activity.reason.as_deref(), Some("invitation_email_mismatch"));

    accept_as(&token, None).await.unwrap();
    assert_eq!(accounts().await, vec!["invitee@example.com".to_owned()]);
}

#[laravel::test(app = rejecting)]
async fn the_invited_address_is_accepted_in_another_case_or_with_spaces(app: Application) {
    let token = invite("invitee@example.com", json!({}), None).await;
    accept_as(&token, Some("  Invitee@EXAMPLE.com ")).await.unwrap();
    assert_eq!(accounts().await, vec!["invitee@example.com".to_owned()]);
    let _ = app;
}

fn rejecting_throttled() -> Application {
    app_with(|settings| {
        settings.invitations.reject_other_email = true;
        settings.throttle.registration.max = 1;
        settings.throttle.registration.decay = 60;
    })
}

#[laravel::test(app = rejecting_throttled)]
async fn a_refused_address_counts_against_the_registration_throttle(app: Application) {
    let token = invite("invitee@example.com", json!({}), None).await;
    assert!(matches!(
        accept_as(&token, Some("other@example.com")).await,
        Err(AuthenticationError::InvitationEmailMismatch)
    ));
    assert!(matches!(
        accept_as(&token, None).await,
        Err(AuthenticationError::TooManyAttempts { .. })
    ));
    assert_eq!(pending().await, 1);
    let _ = app;
}

fn unlocked() -> Application {
    app_with(|settings| {
        settings.invitations.reject_other_email = true;
        settings.invitations.lock_email = false;
    })
}

#[laravel::test(app = common::create)]
async fn another_address_is_ignored_when_the_option_is_off(app: Application) {
    let token = invite("invitee@example.com", json!({}), None).await;
    accept_as(&token, Some("other@example.com")).await.unwrap();
    assert_eq!(accounts().await, vec!["invitee@example.com".to_owned()]);
    let _ = app;
}

#[laravel::test(app = unlocked)]
async fn an_unlocked_address_takes_the_typed_one(app: Application) {
    let token = invite("invitee@example.com", json!({}), None).await;
    accept_as(&token, Some("other@example.com")).await.unwrap();
    assert_eq!(accounts().await, vec!["other@example.com".to_owned()]);
    let _ = app;
}

fn mailing_payload() -> Application {
    app_with(|settings| {
        settings.invitations.mail_payload_keys = ["company_name", "seats", "list", "nothing", "missing", "long"]
            .map(str::to_owned)
            .to_vec();
    })
}

#[laravel::test(app = mailing_payload)]
async fn listed_payload_keys_render_in_the_mail(app: Application) {
    let mails = laravel::mail::fake();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let payload = json!({ "company_name": "Acme", "seats": 3, "role": "admin", "list": ["a"], "nothing": null, "long": "é".repeat(300) });
    guard
        .invitations()
        .create(&InvitationData::new("invitee@example.com").payload(serde_json::from_value(payload).unwrap()))
        .await
        .unwrap();
    let mail = common::last_mail(&mails, NotificationType::Invitation, "invitee@example.com");
    assert_eq!(mail.subject, "Join Acme");
    assert_eq!(mail.intro[0], format!("[Acme][3][:role][][][][{}]", "é".repeat(255)));
    let _ = app;
}

fn default_mail() -> Application {
    app_with(|_| {})
}

#[laravel::test(app = default_mail)]
async fn no_payload_renders_by_default(app: Application) {
    let mails = laravel::mail::fake();
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let payload = json!({ "company_name": "Acme" });
    guard
        .invitations()
        .create(&InvitationData::new("invitee@example.com").payload(serde_json::from_value(payload).unwrap()))
        .await
        .unwrap();
    let mail = common::last_mail(&mails, NotificationType::Invitation, "invitee@example.com");
    assert_eq!(mail.subject, "Join :company_name");
    let _ = app;
}

fn distinct() -> Application {
    app_with(|settings| settings.invitations.distinct_errors = true)
}

async fn kill(app: &Application, how: &str, token: &str) {
    match how {
        "accepted" => accept_as(token, None).await.unwrap(),
        "revoked" => {
            let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
            let id = Invitation::query()
                .filter(Invitation::email.eq("revoked@example.com"))
                .first()
                .await
                .unwrap()
                .unwrap()
                .id;
            guard.invitations().revoke(id).await.unwrap();
        }
        _ => {
            app.travel(laravel::time::ToSpan::days(8));
        }
    }
}

#[laravel::test(app = distinct)]
async fn a_dead_link_tells_why(app: Application) {
    for (how, code) in [
        ("accepted", "invitation_accepted"),
        ("revoked", "invitation_revoked"),
        ("expired", "invitation_expired"),
    ] {
        let email = format!("{how}@example.com");
        let token = invite(&email, json!({}), Some(false)).await;
        kill(&app, how, &token).await;
        let preview = app
            .post("/users/auth/invitations/preview")
            .json(json!({ "token": token }))
            .await;
        preview.assert_status(422);
        assert_eq!(preview.json()["code"], code, "{how}");
        let accept = app
            .post("/users/auth/invitations/accept")
            .json(json!({ "token": token, "password": "a-long-enough-passphrase" }))
            .await;
        accept.assert_status(422);
        assert_eq!(accept.json()["code"], code, "{how}");
        app.travel_back();
    }
}

#[laravel::test(app = common::create)]
async fn every_dead_link_is_invalid_by_default(app: Application) {
    for how in ["accepted", "revoked", "expired"] {
        let token = invite(&format!("{how}@example.com"), json!({}), Some(false)).await;
        kill(&app, how, &token).await;
        let preview = app
            .post("/users/auth/invitations/preview")
            .json(json!({ "token": token }))
            .await;
        assert_eq!(preview.json()["code"], "invalid_invitation", "{how}");
        assert!(
            matches!(
                accept_as(&token, None).await,
                Err(AuthenticationError::InvalidInvitation)
            ),
            "{how}"
        );
        app.travel_back();
    }
}

#[laravel::test(app = distinct)]
async fn unknown_and_replaced_links_stay_invalid(app: Application) {
    let replaced = invite("invitee@example.com", json!({}), None).await;
    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let id = Invitation::query().first().await.unwrap().unwrap().id;
    guard.invitations().link(id).await.unwrap();
    for token in ["nope", replaced.as_str()] {
        let preview = app
            .post("/users/auth/invitations/preview")
            .json(json!({ "token": token }))
            .await;
        assert_eq!(preview.json()["code"], "invalid_invitation");
        let accept = app
            .post("/users/auth/invitations/accept")
            .json(json!({ "token": token, "password": "a-long-enough-passphrase" }))
            .await;
        assert_eq!(accept.json()["code"], "invalid_invitation");
    }
}

#[laravel::test(app = distinct)]
async fn another_guard_never_learns_why_a_link_died(app: Application) {
    let token = invite("invitee@example.com", json!({}), None).await;
    accept_as(&token, None).await.unwrap();
    let clients = authentication().await.unwrap().guard(Some("clients")).unwrap();
    assert!(matches!(
        clients.invitations().preview(&token).await,
        Err(AuthenticationError::InvalidInvitation)
    ));
    let _ = app;
}

#[laravel::test(app = common::create)]
async fn replace_pending_false_keeps_the_open_invitation(app: Application) {
    invite("invitee@example.com", json!({}), None).await;
    invite("invitee@example.com", json!({}), Some(false)).await;
    assert_eq!(pending().await, 2);
    let _ = app;
}

fn not_replacing() -> Application {
    app_with(|settings| settings.invitations.replace_pending = false)
}

#[laravel::test(app = not_replacing)]
async fn the_guard_option_decides_when_replace_pending_is_unset(app: Application) {
    invite("invitee@example.com", json!({}), None).await;
    invite("invitee@example.com", json!({}), None).await;
    assert_eq!(pending().await, 2);
    invite("invitee@example.com", json!({}), Some(true)).await;
    assert_eq!(pending().await, 1);
    let _ = app;
}

#[laravel::test(app = common::create)]
async fn the_guard_option_replaces_by_default(app: Application) {
    invite("invitee@example.com", json!({}), None).await;
    invite("invitee@example.com", json!({}), None).await;
    assert_eq!(pending().await, 1);
    let _ = app;
}
