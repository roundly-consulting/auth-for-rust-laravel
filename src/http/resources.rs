//! The JSON shapes the routes return (PHP `Http\Resources\*`), with PHP's member order.

use laravel::pagination::Paginator;
use passkeys_for_rust_laravel::{Passkey, PasskeyResource};
use serde_json::{Map, Value, json};

use crate::data::{
    LoginResult, PendingChallenge, RecoveryCodesData, SessionData, TokenPair, TwoFactorSetupData, TwoFactorStatusData,
};
use crate::guard::GuardConfig;
use crate::models::{Invitation, LoginActivity};
use crate::support::iso_zulu;

/// A token pair (PHP `TokenPairResource`).
#[must_use]
pub fn token_pair(tokens: &TokenPair) -> Value {
    let expires_in = (tokens.access_expires_at.as_second() - laravel::now().timestamp().as_second()).max(0);
    json!({
        "status": "authenticated",
        "token_type": tokens.token_type,
        "access_token": tokens.access_token,
        "expires_in": expires_in,
        "expires_at": iso_zulu(tokens.access_expires_at),
        "refresh_token": tokens.refresh_token,
        "refresh_expires_at": iso_zulu(tokens.refresh_expires_at),
        "session_id": tokens.session_id,
    })
}

/// A pending challenge (PHP `ChallengeResource`).
#[must_use]
pub fn challenge(challenge: &PendingChallenge) -> Value {
    json!({
        "status": "challenge",
        "challenge_token": challenge.token,
        "expires_at": iso_zulu(challenge.expires_at),
        "attempts_left": challenge.attempts_left,
        "method": challenge.method.as_str(),
        "completed": challenge.completed.iter().map(|step| step.as_str()).collect::<Vec<_>>(),
        "remaining": challenge.remaining.iter().map(|requirement| json!({
            "step": requirement.step.as_str(),
            "methods": requirement.methods.iter().map(|method| method.as_str()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// A login's outcome: tokens or a challenge (PHP `LoginResponse::resource`).
#[must_use]
pub fn login(result: &LoginResult) -> Value {
    match result {
        LoginResult::Authenticated(tokens) => token_pair(tokens),
        LoginResult::ChallengeRequired(pending) => challenge(pending),
    }
}

/// Optional tokens.
#[must_use]
pub fn optional_tokens(tokens: Option<&TokenPair>) -> Value {
    tokens.map_or(Value::Null, token_pair)
}

/// A session (PHP `SessionResource`).
#[must_use]
pub fn session(session: &SessionData) -> Value {
    json!({
        "id": session.id,
        "device_name": session.device_name,
        "ip_address": session.ip_address,
        "user_agent": session.user_agent,
        "browser": session.browser,
        "os": session.os,
        "device_type": session.device_type,
        "country": session.country,
        "city": session.city,
        "auth_methods": session.auth_methods,
        "started_at": iso_zulu(session.started_at),
        "last_used_at": iso_zulu(session.last_used_at),
        "expires_at": iso_zulu(session.expires_at),
        "current": session.current,
    })
}

/// A two-factor setup (PHP `TwoFactorSetupResource`).
#[must_use]
pub fn two_factor_setup(setup: &TwoFactorSetupData) -> Value {
    json!({
        "secret": setup.secret,
        "provisioning_uri": setup.provisioning_uri,
        "qr_svg": setup.qr_svg,
        "recovery_codes": setup.recovery_codes,
        "issuer": setup.issuer,
    })
}

/// A two-factor status (PHP `TwoFactorStatusResource`).
#[must_use]
pub fn two_factor_status(status: &TwoFactorStatusData) -> Value {
    json!({
        "enabled": status.enabled,
        "pending": status.pending,
        "recovery_codes_remaining": status.recovery_codes_remaining,
        "mode": status.mode.as_str(),
    })
}

/// New recovery codes (PHP `RecoveryCodesResource`).
#[must_use]
pub fn recovery_codes(codes: &RecoveryCodesData) -> Value {
    json!({
        "recovery_codes": codes.codes,
        "tokens": optional_tokens(codes.tokens.as_ref()),
    })
}

/// An invitation (PHP `InvitationResource`).
#[must_use]
pub fn invitation(invitation: &Invitation) -> Value {
    json!({
        "id": invitation.id,
        "email": invitation.email,
        "status": invitation.status().as_str(),
        "payload": invitation.payload.as_ref().map_or_else(|| json!([]), |payload| Value::Object(payload.0.clone())),
        "locale": invitation.locale,
        "send_count": invitation.send_count,
        "last_sent_at": invitation.last_sent_at.map(iso_zulu),
        "expires_at": iso_zulu(invitation.expires_at),
        "accepted_at": invitation.accepted_at.map(iso_zulu),
        "revoked_at": invitation.revoked_at.map(iso_zulu),
        "created_at": invitation.created_at.map(iso_zulu),
    })
}

/// What an invitee sees before accepting (PHP `InvitationPreviewResource`): the payload keys
/// the guard lists only.
#[must_use]
pub fn invitation_preview(guard: &GuardConfig, invitation: &Invitation) -> Value {
    let keys = &guard.settings().invitations.preview_payload_keys;
    let payload: Map<String, Value> = invitation.payload.as_ref().map_or_default(|payload| {
        payload
            .0
            .iter()
            .filter(|(key, _)| keys.contains(key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    });
    json!({
        "email": invitation.email,
        "guard": invitation.guard,
        "expires_at": iso_zulu(invitation.expires_at),
        "payload": if payload.is_empty() { json!([]) } else { Value::Object(payload) },
    })
}

/// A login activity row (PHP `LoginActivityResource`).
#[must_use]
pub fn login_activity(activity: &LoginActivity) -> Value {
    json!({
        "type": activity.r#type.as_str(),
        "outcome": activity.outcome.as_str(),
        "method": activity.method,
        "ip_address": activity.ip_address,
        "user_agent": activity.user_agent,
        "country_code": activity.country_code,
        "city": activity.city,
        "new_device": activity.is_new_device,
        "session_id": activity.session_id.map(|id| id.to_string()),
        "created_at": activity.created_at.map(iso_zulu),
    })
}

/// A passkey (passkeys' `PasskeyResource`).
#[must_use]
pub fn passkey(passkey: &Passkey) -> Value {
    serde_json::to_value(PasskeyResource::from(passkey)).unwrap_or(Value::Null)
}

/// `{"data": value}`, a wrapped `JsonResource`.
#[must_use]
pub fn wrap(value: Value) -> Value {
    Value::Object(serde_json::Map::from_iter([("data".to_owned(), value)]))
}

/// A list resource collection (`{"data": [...]}`).
#[must_use]
pub fn collection(items: Vec<Value>) -> Value {
    wrap(Value::Array(items))
}

/// A paginated resource collection: `data`, `links` and `meta`, as Laravel renders an
/// `AnonymousResourceCollection` of a length-aware paginator.
#[must_use]
pub fn paginated<T>(page: Paginator<T>, item: impl FnMut(T) -> Value) -> Value {
    let page = page.map(item);
    let raw = serde_json::to_value(&page).unwrap_or(Value::Null);
    let field = |key: &str| raw.get(key).cloned().unwrap_or(Value::Null);
    json!({
        "data": field("data"),
        "links": {
            "first": field("first_page_url"),
            "last": field("last_page_url"),
            "prev": field("prev_page_url"),
            "next": field("next_page_url"),
        },
        "meta": {
            "current_page": field("current_page"),
            "from": field("from"),
            "last_page": field("last_page"),
            "links": field("links"),
            "path": field("path"),
            "per_page": field("per_page"),
            "to": field("to"),
            "total": field("total"),
        },
    })
}
