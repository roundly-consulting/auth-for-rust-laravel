//! Token issuance (PHP `BuildAccessTokenRequest`, `IssueTokenPair`, `EnforceSessionLimit`,
//! `JwtAccessTokenRevoker`).

use jwt_for_rust_laravel::{AccessTokenRequest, IssuedToken, Json, JsonObject, JwtConfig, jwt};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use refresh_tokens_for_rust_laravel::{AccessTokenRevoker, IssueContext, RevocationReason, refresh_tokens};
use serde_json::{Map, Value, json};

use crate::account::AuthAccount;
use crate::data::{SessionContext, TokenPair};
use crate::enums::{AuthMethodReference, LoginMethod, LogoutScope};
use crate::error::Result;
use crate::events::{LoggedOut, emit};
use crate::guard::GuardConfig;

/// The access-token request of an account's session.
pub(crate) async fn build_request(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    session_id: &str,
    auth_methods: &[AuthMethodReference],
    auth_time: Timestamp,
) -> Result<AccessTokenRequest> {
    let claims = guard.claims.resolve(account, guard).await?;
    let api = jwt().await?;
    let audience = api.guard_settings(guard.jwt_guard()).await?.audience;
    let mut extra: JsonObject = claims
        .extra
        .iter()
        .map(|(key, value)| (key.clone(), Json::from_value(value)))
        .collect();
    extra.insert("grd", Json::from(guard.name().to_owned()));
    let mut request = AccessTokenRequest::new(account.key())
        .audience(audience)
        .token_version(account.token_version())
        .session_id(session_id)
        .auth_time(auth_time)
        .with_claims(extra);
    if let Some(email) = claims.email {
        request = request.email(email, claims.email_verified);
    }
    if !claims.permissions.is_empty() {
        request = request.permissions(claims.permissions);
    }
    if !auth_methods.is_empty() {
        request = request.auth_methods(AuthMethodReference::to_values(auth_methods));
    }
    Ok(match guard.settings().tokens.access_ttl {
        Some(ttl) => request.ttl(ttl),
        None => request,
    })
}

/// Mints an access token.
pub(crate) async fn mint(request: AccessTokenRequest) -> Result<IssuedToken> {
    Ok(jwt().await?.mint_access_token(request).await?)
}

/// A new session: an access token and a refresh token in a fresh family.
pub(crate) async fn issue_token_pair(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    method: LoginMethod,
    auth_methods: &[AuthMethodReference],
    context: &SessionContext,
    auth_time: Option<Timestamp>,
) -> Result<TokenPair> {
    guard.ensure_owns(account)?;
    let auth_time = auth_time.unwrap_or_else(|| laravel::now().timestamp());
    let session_id = laravel::str::uuid().to_string();
    let access = mint(build_request(guard, account, &session_id, auth_methods, auth_time).await?).await?;
    let tokens = guard.settings().tokens;
    let mut meta = Map::new();
    meta.insert("guard".to_owned(), json!(guard.name()));
    meta.insert("method".to_owned(), json!(method.as_str()));
    meta.insert("amr".to_owned(), json!(AuthMethodReference::to_values(auth_methods)));
    meta.insert("auth_time".to_owned(), json!(auth_time.as_second()));
    meta.insert("device_name".to_owned(), json!(context.device_name));
    meta.insert("tv".to_owned(), json!(account.token_version()));
    let mut issue = IssueContext::new()
        .access_reference(access.jti.clone())
        .new_family_id(session_id.clone())
        .ttl(tokens.refresh_ttl)
        .absolute_ttl(tokens.refresh_absolute_ttl)
        .meta(meta);
    if let Some(ip) = &context.ip_address {
        issue = issue.ip_address(ip.clone());
    }
    if let Some(agent) = &context.user_agent {
        issue = issue.user_agent(agent.clone());
    }
    let refresh = refresh_tokens().await?.issue(&account.reference(), issue).await?;
    enforce_session_limit(guard, account).await?;
    Ok(TokenPair {
        access_token: access.token,
        access_expires_at: access.expires_at,
        refresh_token: refresh.plain_text.expose().to_owned(),
        refresh_expires_at: refresh.token.expires_at,
        session_id,
        access_token_id: access.jti,
        token_type: "Bearer".to_owned(),
    })
}

/// Revokes the oldest sessions over `sessions.max_active`.
pub(crate) async fn enforce_session_limit(guard: &GuardConfig, account: &dyn AuthAccount) -> Result<u64> {
    let Some(max) = guard.settings().sessions.max_active else {
        return Ok(0);
    };
    let api = refresh_tokens().await?;
    let owner = account.reference();
    let mut revoked = 0_u64;
    for session in api
        .list_sessions(&owner)
        .await?
        .into_iter()
        .skip(usize::try_from(max.max(0)).unwrap_or(0))
    {
        if api
            .revoke_session_by_family(&owner, &session.family_id.to_string(), RevocationReason::SessionLimit)
            .await?
        {
            revoked += 1;
        }
    }
    if revoked > 0 {
        emit(LoggedOut {
            guard: guard.name().to_owned(),
            account: owner,
            scope: LogoutScope::Session,
            revoked,
        })
        .await?;
    }
    Ok(revoked)
}

/// Denies the access token a revoked refresh token was linked to (PHP `JwtAccessTokenRevoker`):
/// until the longest access lifetime of any guard, plus the leeway.
#[derive(Debug, Clone, Copy, Default)]
pub struct JwtAccessTokenRevoker;

#[async_trait]
impl AccessTokenRevoker for JwtAccessTokenRevoker {
    async fn revoke(&self, access_reference: &str) -> laravel::Result<()> {
        package_toolkit_for_rust_laravel::app::ensure_running("JwtAccessTokenRevoker")?;
        let config = laravel::config().get::<JwtConfig>().cloned();
        let ttl = config.as_ref().map_or(900, |config| i64::from(config.ttl));
        let leeway = config.as_ref().map_or(10, |config| i64::from(config.leeway));
        let longest = laravel::resolve::<crate::guard::GuardRegistry>()
            .await
            .ok()
            .map_or(0, |registry| {
                registry
                    .all()
                    .iter()
                    .filter_map(|guard| guard.settings().tokens.access_ttl)
                    .max()
                    .unwrap_or(0)
            });
        let until = crate::support::after(ttl.max(longest) + leeway);
        let denylist = jwt()
            .await?
            .denylist()
            .await
            .map_err(|error| laravel::Error::new(500, error))?;
        denylist
            .deny(access_reference, until)
            .await
            .map_err(|error| laravel::Error::new(500, error))?;
        Ok(())
    }
}

/// Reads a JSON value of a refresh-token row's meta.
pub(crate) fn meta_value<'a>(meta: Option<&'a Map<String, Value>>, key: &str) -> Option<&'a Value> {
    meta.and_then(|meta| meta.get(key))
}
