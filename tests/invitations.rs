//! Invitations over the routes: create, preview, accept, resend, revoke, list.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::enums::NotificationType;
use laravel::testing::prelude::*;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn an_invitation_is_previewed_and_accepted(app: Application) {
    let mails = laravel::mail::fake();
    common::user("admin@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "admin@example.com").await);
    let created = app
        .post("/users/auth/invitations")
        .token(&token)
        .json(json!({ "email": "new@example.com", "payload": { "team": "Ops" } }))
        .await;
    created.assert_status(201);
    let body = created.json();
    assert_eq!(body["data"]["status"], "pending");
    let link = common::token_in(body["url"].as_str().unwrap());
    let mailed = common::last_mail(&mails, NotificationType::Invitation, "new@example.com");
    assert_eq!(common::token_in(&mailed.action.unwrap().url), link);

    let preview = app
        .post("/users/auth/invitations/preview")
        .json(json!({ "token": link }))
        .await;
    preview.assert_status(200);
    assert_eq!(preview.json()["email"], "new@example.com");
    assert_eq!(preview.json()["payload"], json!([]));

    let accepted = app
        .post("/users/auth/invitations/accept")
        .json(json!({ "token": link, "password": "a-strong-password-1" }))
        .await;
    accepted.assert_status(200);
    assert_eq!(accepted.json()["status"], "authenticated");
    let again = app
        .post("/users/auth/invitations/accept")
        .json(json!({ "token": link, "password": "a-strong-password-1" }))
        .await;
    again.assert_status(422);
    assert_eq!(again.json()["code"], "invalid_invitation");
}

#[laravel::test(app = common::create)]
async fn invitations_are_listed_resent_and_revoked(app: Application) {
    let _mails = laravel::mail::fake();
    common::user("admin@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "admin@example.com").await);
    let created = app
        .post("/users/auth/invitations")
        .token(&token)
        .json(json!({ "email": "new@example.com", "send": false }))
        .await;
    created.assert_status(201);
    let id = created.json()["data"]["id"].as_i64().unwrap();
    let list = app.get("/users/auth/invitations?per_page=5").token(&token).await;
    list.assert_status(200);
    let list = list.json();
    assert_eq!(list["meta"]["total"], 1);
    assert_eq!(list["meta"]["per_page"], 5);
    assert_eq!(list["data"][0]["id"], id);
    let resent = app
        .post(format!("/users/auth/invitations/{id}/resend"))
        .token(&token)
        .await;
    resent.assert_status(200);
    assert_eq!(resent.json()["status"], "sent");
    // Only the canonical spelling names the invitation: "05" is not invitation 5.
    for alias in [format!("0{id}"), format!("+{id}"), format!("%20{id}")] {
        app.post(format!("/users/auth/invitations/{alias}/resend"))
            .token(&token)
            .await
            .assert_status(404);
    }
    app.delete(format!("/users/auth/invitations/{id}"))
        .token(&token)
        .await
        .assert_status(204);
    app.delete("/users/auth/invitations/999")
        .token(&token)
        .await
        .assert_status(404);
}

#[laravel::test(app = common::create)]
async fn an_unknown_invitation_link_is_invalid(app: Application) {
    let response = app
        .post("/users/auth/invitations/preview")
        .json(json!({ "token": "nope" }))
        .await;
    response.assert_status(422);
    assert_eq!(response.json()["code"], "invalid_invitation");
}

fn huge_cooldown_app() -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(|settings| settings.invitations.resend_cooldown = i64::MAX))
            .guard(common::clients_guard()),
        &[],
    )
    .create()
}

// `last_sent_at + cooldown` overflowed i64 (a panic in debug, a wrap in release).
#[laravel::test(app = huge_cooldown_app)]
async fn a_huge_resend_cooldown_answers_too_many_attempts(app: Application) {
    let _mails = laravel::mail::fake();
    common::user("admin@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "admin@example.com").await);
    let created = app
        .post("/users/auth/invitations")
        .token(&token)
        .json(json!({ "email": "new@example.com" }))
        .await;
    created.assert_status(201);
    let id = created.json()["data"]["id"].as_i64().unwrap();
    let resent = app
        .post(format!("/users/auth/invitations/{id}/resend"))
        .token(&token)
        .await;
    resent.assert_status(429);
    assert_eq!(resent.json()["code"], "too_many_attempts");
}
