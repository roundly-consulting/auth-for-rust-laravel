//! One-time links and codes (PHP `IssueOneTimeToken`, `ConsumeOneTimeToken`,
//! `VerifyOneTimeCode`, `InvalidateOneTimeTokens`). Each is redeemed once by a conditional
//! update; the row stores only keyed digests.

use laravel::db::{Json, Values, col};
use laravel::model::{create, update};
use package_toolkit_for_rust_laravel::database::query;
use serde_json::{Map, Value};

use crate::account::AuthAccount;
use crate::data::{IssuedSecret, RedeemedSecret, SessionContext};
use crate::enums::OneTimeTokenPurpose;
use crate::error::{AuthenticationError, Result};
use crate::guard::GuardConfig;
use crate::models::{Digest, OneTimeToken};
use crate::support::{hasher, php_trim, same_secret};

fn by_id(id: i64) -> laravel::db::Builder<OneTimeToken> {
    // Trashed rows are gone (PHP's default soft-delete scope).
    query::<OneTimeToken>()
        .filter(OneTimeToken::live())
        .filter(OneTimeToken::id.eq(id))
}

/// Voids the account's usable secrets of these purposes (all, when empty).
pub(crate) async fn invalidate(
    guard: &str,
    account: &dyn AuthAccount,
    purposes: &[OneTimeTokenPurpose],
) -> Result<u64> {
    let mut rows = query::<OneTimeToken>()
        .filter(OneTimeToken::live())
        .filter(OneTimeToken::guard.eq(guard))
        .filter(OneTimeToken::account_type.eq(account.morph()))
        .filter(OneTimeToken::account_id.eq(account.key()))
        .filter(OneTimeToken::usable());
    if !purposes.is_empty() {
        rows = rows.filter(OneTimeToken::purpose.is_in(purposes.to_vec()));
    }
    Ok(update!(rows {
        invalidated_at: Some(laravel::now().timestamp()),
    })
    .await?)
}

/// Issues a link token or a code, voiding the account's earlier ones of the purpose.
pub(crate) async fn issue(
    guard: &GuardConfig,
    account: &dyn AuthAccount,
    purpose: OneTimeTokenPurpose,
    email: &str,
    context: &SessionContext,
    payload: Map<String, Value>,
) -> Result<IssuedSecret> {
    invalidate(guard.name(), account, &[purpose]).await?;
    let email = guard.normalize(email);
    let settings = guard.settings();
    let uses_code = settings.uses_code(purpose);
    let token = if uses_code {
        None
    } else {
        Some(crate::support::url_safe_token(64)?)
    };
    let code = if uses_code {
        Some(crate::support::numeric_code(
            usize::try_from(settings.code_length(purpose)).unwrap_or(6),
        )?)
    } else {
        None
    };
    let same_device = purpose == OneTimeTokenPurpose::MagicLink && settings.magic_link.same_device;
    let token_hash = match &token {
        Some(token) => Some(Digest::new(hasher::link(guard.name(), purpose.as_str(), token)?)),
        None => None,
    };
    let code_hash = match &code {
        Some(code) => Some(Digest::new(hasher::code(guard.name(), purpose.as_str(), &email, code)?)),
        None => None,
    };
    let fingerprint = if same_device {
        guard.fingerprints.fingerprint(context, guard)?.map(Digest::new)
    } else {
        None
    };
    let record = create!(OneTimeToken {
        guard: guard.name().to_owned(),
        purpose: purpose,
        account_type: account.morph().to_owned(),
        account_id: account.key(),
        email: email,
        token_hash: token_hash,
        code_hash: code_hash,
        fingerprint_hash: fingerprint,
        attempts: 0_i64,
        max_attempts: if uses_code {
            settings.code_max_attempts(purpose)
        } else {
            1_i64
        },
        payload: if payload.is_empty() { None } else { Some(Json(payload)) },
        ip_address: context.ip_address.clone(),
        user_agent: context.user_agent.clone(),
        expires_at: crate::support::after(settings.ttl(purpose)),
    })
    .await?;
    Ok(IssuedSecret { record, token, code })
}

/// Redeems a link token once.
pub(crate) async fn consume(
    guard: &GuardConfig,
    purpose: OneTimeTokenPurpose,
    token: &str,
    context: Option<&SessionContext>,
) -> Result<RedeemedSecret> {
    let record = query::<OneTimeToken>()
        .filter(OneTimeToken::live())
        .filter(OneTimeToken::for_purpose(guard.name(), purpose))
        .filter(OneTimeToken::token_hash.eq(Some(Digest::new(hasher::link(guard.name(), purpose.as_str(), token)?))))
        .filter(OneTimeToken::usable())
        .first()
        .await?
        .ok_or(AuthenticationError::InvalidOneTimeToken)?;
    if let Some(expected) = &record.fingerprint_hash {
        let actual = match context {
            Some(context) => guard.fingerprints.fingerprint(context, guard)?,
            None => None,
        };
        if !actual.is_some_and(|actual| same_secret(expected.expose(), &actual)) {
            return Err(AuthenticationError::InvalidOneTimeToken);
        }
    }
    let claimed = update!(by_id(record.id).filter(OneTimeToken::usable()) {
        consumed_at: Some(laravel::now().timestamp()),
    })
    .await?;
    if claimed == 0 {
        return Err(AuthenticationError::InvalidOneTimeToken);
    }
    let account = guard
        .find_by_key(record.account_id)
        .await?
        .filter(|_| record.account_type == guard.morph())
        .ok_or(AuthenticationError::InvalidOneTimeToken)?;
    if purpose != OneTimeTokenPurpose::EmailChange
        && guard.normalize(&account.email().unwrap_or_default()) != record.email
    {
        return Err(AuthenticationError::InvalidOneTimeToken);
    }
    Ok(RedeemedSecret { record, account })
}

/// Verifies a code once; each try counts.
pub(crate) async fn verify_code(
    guard: &GuardConfig,
    purpose: OneTimeTokenPurpose,
    email: &str,
    code: &str,
    reveal_attempts: bool,
) -> Result<RedeemedSecret> {
    let email = guard.normalize(email);
    let now = laravel::now().timestamp();
    let candidate = hasher::code(guard.name(), purpose.as_str(), &email, php_trim(code))?;
    let record = query::<OneTimeToken>()
        .filter(OneTimeToken::live())
        .filter(OneTimeToken::for_purpose(guard.name(), purpose))
        .filter(OneTimeToken::email.eq(email.clone()))
        .filter(OneTimeToken::code_hash.is_not_null())
        .filter(OneTimeToken::usable())
        .order_by(OneTimeToken::id.desc())
        .first()
        .await?
        .ok_or(AuthenticationError::InvalidCode { attempts_left: None })?;
    let counted = by_id(record.id)
        .filter(OneTimeToken::attempts.lt(record.max_attempts))
        .filter(OneTimeToken::usable())
        .update_values(Values::new().set("attempts", col("attempts") + 1_i64))
        .await?;
    let matches = record
        .code_hash
        .as_ref()
        .is_some_and(|stored| same_secret(stored.expose(), &candidate));
    if counted == 0 || !matches {
        let attempts_left = if counted == 0 {
            0
        } else {
            let attempts: Option<i64> = by_id(record.id).value(OneTimeToken::attempts).await?;
            (record.max_attempts - attempts.unwrap_or(record.max_attempts)).max(0)
        };
        if attempts_left == 0 {
            update!(by_id(record.id).filter(OneTimeToken::invalidated_at.is_null()) {
                invalidated_at: Some(now),
            })
            .await?;
        }
        return Err(AuthenticationError::InvalidCode {
            attempts_left: reveal_attempts.then_some(attempts_left),
        });
    }
    let claimed = update!(by_id(record.id).filter(OneTimeToken::usable()) {
        consumed_at: Some(now),
    })
    .await?;
    let account = guard.find_by_key(record.account_id).await?;
    match account {
        Some(account)
            if claimed > 0
                && record.account_type == guard.morph()
                && guard.normalize(&account.email().unwrap_or_default()) == record.email =>
        {
            Ok(RedeemedSecret { record, account })
        }
        _ => Err(AuthenticationError::InvalidCode { attempts_left: None }),
    }
}
