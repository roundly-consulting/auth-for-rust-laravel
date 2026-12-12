//! The host jwt bridge (PHP `AccountUserProvider` + `TokenVersionResolver`): host routes behind
//! `Authenticate::via::<JwtGuard<User>>()` refuse disabled accounts and tokens a `tv` bump revoked.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::authentication;
use jwt_for_rust_laravel::{JwtGuard, JwtGuardServiceProvider, JwtUser};
use laravel::auth::{Authenticate, Authenticated};
use laravel::model::update;
use laravel::testing::prelude::*;
use serde_json::json;

impl JwtUser for common::User {
    auth_for_rust_laravel::jwt_user!();
}

async fn me(user: Authenticated<common::User>) -> laravel::Result<laravel::http::Response> {
    Ok(laravel::http::Json(json!({ "email": user.email })).into_response())
}

fn create() -> Application {
    common::configure_with_first(|providers| {
        providers.add(JwtGuardServiceProvider::<common::User>::new("users").audience("app-users"));
    })
    .with_routing(|routing, _| {
        routing.routes(|route| {
            route
                .middleware(Authenticate::via::<JwtGuard<common::User>>())
                .group(|route| {
                    route.get("/host/me", me);
                });
        });
    })
    .create()
}

#[laravel::test(app = create)]
async fn host_routes_refuse_revoked_tokens_and_disabled_accounts(app: Application) {
    let user = common::user("ada@example.com").await;
    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    let ok = app.get("/host/me").token(&token).await;
    ok.assert_status(200);
    assert_eq!(ok.json()["email"], "ada@example.com");

    let guard = authentication().await.unwrap().guard(Some("users")).unwrap();
    let mut account = common::fresh(&user).await;
    guard.logout_everywhere(&mut account).await.unwrap();
    app.get("/host/me").token(&token).await.assert_status(401);

    let token = common::bearer(&common::sign_in(&app, "ada@example.com").await);
    app.get("/host/me").token(&token).await.assert_status(200);
    let mut account = common::fresh(&user).await;
    update!(account {
        disabled_at: Some(laravel::now().timestamp())
    })
    .await
    .unwrap();
    app.get("/host/me").token(&token).await.assert_status(401);
}

#[laravel::test(app = create)]
async fn the_bridge_reads_the_subject_key(_app: Application) {
    let user = common::user("ada@example.com").await;
    let claims = |sub: &str| {
        let mut object = jwt_for_rust_laravel::JsonObject::new();
        object.insert("sub", jwt_for_rust_laravel::Json::from(sub.to_owned()));
        jwt_for_rust_laravel::Claims::new(object)
    };
    let found = auth_for_rust_laravel::account_from_claims::<common::User>(&claims(&user.id.to_string()))
        .await
        .unwrap();
    assert_eq!(found.map(|found| found.id), Some(user.id));
    for sub in [format!("0{}", user.id), "x".to_owned(), "-1".to_owned()] {
        assert!(
            auth_for_rust_laravel::account_from_claims::<common::User>(&claims(&sub))
                .await
                .unwrap()
                .is_none(),
            "{sub}"
        );
    }
}
