//! The README's usage example, run as written.

// Integer account keys: the `uuid-keys` / `ulid-keys` builds run tests/string_keys.rs.
#![cfg(not(any(feature = "uuid-keys", feature = "ulid-keys")))]

mod common;

use auth_for_rust_laravel::data::{LoginResult, PasswordCredentials};
use auth_for_rust_laravel::{AuthGuard, AuthenticationServiceProvider, authentication};
use laravel::testing::prelude::*;

use common::User;

fn readme_app() -> Application {
    common::configure_using(
        AuthenticationServiceProvider::new().guard(
            AuthGuard::<User>::new("users")
                .jwt_audience("app-users")
                .configure(|settings| {
                    settings.routes.enabled = true; // the JSON endpoints under /users/auth
                }),
        ),
        &[],
    )
    .create()
}

#[laravel::test(app = readme_app)]
async fn the_readme_example_works(app: Application) -> laravel::Result<()> {
    let mut user = common::user("ada@example.com").await;
    let (email, password) = ("ada@example.com", "password");
    let request = laravel::http::Request::from_http(
        http::Request::builder()
            .header("user-agent", "ReadmeBrowser/1.0")
            .body(axum::body::Body::empty())
            .map_err(|error| laravel::Error::msg(error.to_string()))?,
    );

    let guard = authentication().await?.guard(Some("users"))?;
    let context = guard.context_from(&request);

    let access = match guard
        .attempt(&PasswordCredentials::new(email, password), &context)
        .await?
    {
        LoginResult::Authenticated(tokens) => tokens,
        LoginResult::ChallengeRequired(challenge) => panic!("unexpected challenge {}", challenge.token),
    };
    app.get("/users/auth/me")
        .token(&access.access_token)
        .await
        .assert_status(200);

    let refresh_token = access.refresh_token.clone();
    let tokens = guard.refresh(&refresh_token, &context).await?;
    app.get("/users/auth/me")
        .token(&access.access_token)
        .await
        .assert_status(401);
    app.get("/users/auth/me")
        .token(&tokens.access_token)
        .await
        .assert_status(200);

    guard.logout_everywhere(&mut user).await?;
    app.get("/users/auth/me")
        .token(&tokens.access_token)
        .await
        .assert_status(401);

    let readme = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md"))?;
    for line in [
        "match guard.attempt(&PasswordCredentials::new(email, password), &context).await? {",
        "let tokens = guard.refresh(&refresh_token, &context).await?;",
        "guard.logout_everywhere(&mut user).await?;",
        "AuthGuard::<User>::new(\"users\").jwt_audience(\"app-users\").configure(|settings| {",
        "providers.add(RefreshTokensServiceProvider::new().owner::<User>());",
        "providers.add(PasskeysServiceProvider::new().owner::<User>());",
        "laravel authentication:check",
        "impl SoftDeletable for User {",
    ] {
        assert!(readme.contains(line), "README lost: {line}");
    }
    Ok(())
}

#[tokio::test]
async fn outside_an_application_the_api_is_an_error_not_a_panic() {
    let error = authentication().await.err().unwrap_or_else(|| panic!("resolved"));
    assert!(
        error.to_string().contains("needs a running Laravel Rust application"),
        "{error}"
    );
    assert!(auth_for_rust_laravel::guard::registry().await.is_err());
    let revoked = refresh_tokens_for_rust_laravel::AccessTokenRevoker::revoke(
        &auth_for_rust_laravel::JwtAccessTokenRevoker,
        "ref",
    )
    .await;
    assert!(revoked.is_err());
}
