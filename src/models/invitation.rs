use laravel::db::{Condition, Json};
use laravel::model::{Faker, IntoCreate, create, factory, model};
use laravel::time::Timestamp;
use serde_json::{Map, Value};

use super::Digest;
use crate::enums::InvitationStatus;

/// An invitation to register (`auth_invitations`).
#[model(table = "auth_invitations", morph = "auth_invitation")]
pub struct Invitation {
    /// The key.
    pub id: i64,
    /// The guard.
    pub guard: String,
    /// The invitee's normalized email.
    pub email: String,
    /// The digest of the invitation token.
    #[serde(skip)]
    pub token_hash: Option<Digest>,
    /// The inviter's morph name.
    pub inviter_type: Option<String>,
    /// The inviter's key.
    pub inviter_id: Option<crate::keys::AccountKey>,
    /// The account that accepted it: morph name.
    pub account_type: Option<String>,
    /// The account that accepted it: key.
    pub account_id: Option<crate::keys::AccountKey>,
    /// The host payload.
    pub payload: Option<Json<Map<String, Value>>>,
    /// The mail locale.
    pub locale: Option<String>,
    /// How often it was sent.
    pub send_count: i64,
    /// When it was last sent.
    pub last_sent_at: Option<Timestamp>,
    /// When it expires.
    pub expires_at: Timestamp,
    /// When it was accepted.
    pub accepted_at: Option<Timestamp>,
    /// When it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// When it was created.
    pub created_at: Option<Timestamp>,
    /// When it changed.
    pub updated_at: Option<Timestamp>,
    /// When it was soft-deleted.
    pub deleted_at: Option<Timestamp>,
}

impl Invitation {
    /// Live rows (`deleted_at IS NULL`).
    pub fn live() -> Condition {
        Invitation::deleted_at.is_null()
    }

    /// Pending rows (PHP `scopePending`).
    pub fn pending() -> Condition {
        Invitation::accepted_at.is_null()
            & Invitation::revoked_at.is_null()
            & Invitation::expires_at.gt(laravel::now().timestamp())
    }

    /// Rows with `status` (PHP `scopeWithStatus`).
    pub fn with_status(status: InvitationStatus) -> Condition {
        let now = laravel::now().timestamp();
        match status {
            InvitationStatus::Pending => Self::pending(),
            InvitationStatus::Accepted => Invitation::accepted_at.is_not_null(),
            InvitationStatus::Revoked => Invitation::accepted_at.is_null() & Invitation::revoked_at.is_not_null(),
            InvitationStatus::Expired => {
                Invitation::accepted_at.is_null() & Invitation::revoked_at.is_null() & Invitation::expires_at.le(now)
            }
        }
    }

    /// The status now.
    pub fn status(&self) -> InvitationStatus {
        if self.accepted_at.is_some() {
            InvitationStatus::Accepted
        } else if self.revoked_at.is_some() {
            InvitationStatus::Revoked
        } else if self.expires_at <= laravel::now().timestamp() {
            InvitationStatus::Expired
        } else {
            InvitationStatus::Pending
        }
    }

    /// Whether it is pending.
    pub fn is_pending(&self) -> bool {
        self.status() == InvitationStatus::Pending
    }

    /// A payload value.
    pub fn payload_value(&self, key: &str) -> Option<&Value> {
        self.payload.as_ref().and_then(|payload| payload.0.get(key))
    }
}

/// Builds invitations for tests.
#[factory(Invitation)]
pub struct InvitationFactory;

impl InvitationFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<Invitation> {
        create!(Invitation {
            guard: "users",
            email: fake.email(),
            token_hash: Some(Digest::new(laravel::str::random(64))),
            send_count: 0_i64,
            expires_at: crate::support::after(7 * 86_400),
        })
    }
}
