//! `auth_invitations`: invitations to register, by email.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("auth_invitations", |table| {
            table.id();
            table.string("guard").length(64);
            table.string("email").length(255).index();
            table.char("token_hash").length(64).nullable().unique();
            crate::keys::account_morphs(table, "inviter", true);
            crate::keys::account_morphs(table, "account", true);
            table.jsonb("payload").nullable();
            table.string("locale").length(12).nullable();
            table.small_integer("send_count").unsigned().default("0");
            table.timestamp("last_sent_at").nullable();
            table.timestamp("expires_at");
            table.timestamp("accepted_at").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamps();
            table.soft_deletes();
            table.index(["guard", "email"]).name("auth_invitations_guard_email_index");
        })
        .await
}
