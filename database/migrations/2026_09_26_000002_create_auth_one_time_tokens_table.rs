//! `auth_one_time_tokens`: magic links, email codes, reset and verification links (digests only).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("auth_one_time_tokens", |table| {
            table.id();
            table.string("guard").length(64);
            table.string("purpose").length(32);
            crate::keys::account_morphs(table, "account", false);
            table.string("email").length(255);
            table.char("token_hash").length(64).nullable().unique();
            table.char("code_hash").length(64).nullable();
            table.char("fingerprint_hash").length(64).nullable();
            table.small_integer("attempts").unsigned().default("0");
            table.small_integer("max_attempts").unsigned().default("1");
            table.jsonb("payload").nullable();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.timestamp("expires_at").index();
            table.timestamp("consumed_at").nullable();
            table.timestamp("invalidated_at").nullable();
            table.timestamps();
            table.soft_deletes();
            table
                .index(["guard", "purpose", "email"])
                .name("auth_ott_guard_purpose_email_index");
            table
                .index(["account_type", "account_id", "purpose"])
                .name("auth_ott_account_purpose_index");
        })
        .await
}
