//! The route middleware hosts put on their own routes.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::http::middleware::{
    ApplyAccountLocale, EnsureAccountIsActive, EnsureEmailIsVerified, RequireRecentAuthentication,
};
use laravel::testing::prelude::*;
use serde_json::json;

async fn ok() -> laravel::Result<laravel::http::Response> {
    Ok(
        laravel::http::Json(json!({ "ok": true, "locale": package_toolkit_for_rust_laravel::locale::current() }))
            .into_response(),
    )
}

fn host_app(verification: auth_for_rust_laravel::enums::EmailVerificationMode) -> Application {
    common::configure_using(
        auth_for_rust_laravel::AuthenticationServiceProvider::new()
            .guard(common::users_guard().configure(move |settings| settings.verification.mode = verification))
            .guard(common::clients_guard()),
        &[],
    )
    .with_routing(|routing, _| {
        routing.routes(|route| {
            route.middleware(EnsureAccountIsActive::default()).group(|route| {
                route.get("/host/active", ok);
            });
            route
                .middleware(EnsureEmailIsVerified {
                    guard: Some("users".to_owned()),
                })
                .group(|route| {
                    route.get("/host/verified", ok);
                });
            route
                .middleware(RequireRecentAuthentication {
                    seconds: Some(60),
                    guard: None,
                })
                .group(|route| {
                    route.get("/host/recent", ok);
                });
            route.middleware(ApplyAccountLocale::default()).group(|route| {
                route.get("/host/locale", ok);
            });
        });
    })
    .create()
}

fn enforcing_app() -> Application {
    host_app(auth_for_rust_laravel::enums::EmailVerificationMode::RequiredForActions)
}

#[laravel::test(app = enforcing_app)]
async fn the_middleware_guard_host_routes(app: Application) {
    let mut user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.get("/host/active").token(&token).await.assert_status(200);
    app.get("/host/verified").token(&token).await.assert_status(200);
    app.get("/host/recent").token(&token).await.assert_status(200);
    app.get("/host/locale")
        .header("accept-language", "en")
        .await
        .assert_status(200);
    app.get("/host/recent").await.assert_status(401);
    // As PHP: without a signed-in account the active check has nothing to refuse.
    app.get("/host/active").token("not-a-jwt").await.assert_status(200);

    laravel::model::update!(user {
        email_verified_at: None
    })
    .await
    .unwrap();
    let unverified = app.get("/host/verified").token(&token).await;
    unverified.assert_status(403);
    assert_eq!(unverified.json()["code"], "email_not_verified");

    laravel::model::update!(user {
        disabled_at: Some(laravel::now())
    })
    .await
    .unwrap();
    let disabled = app.get("/host/active").token(&token).await;
    assert_eq!(disabled.json()["code"], "account_disabled", "{}", disabled.text());
}

#[laravel::test(app = enforcing_app)]
async fn a_stale_login_is_not_recent(app: Application) {
    common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.travel(laravel::time::ToSpan::seconds(120));
    let stale = app.get("/host/recent").token(&token).await;
    stale.assert_status(403);
    assert_eq!(stale.json()["code"], "reauthentication_required");
}
