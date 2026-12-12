//! `auth_login_challenges`: a login waiting on its remaining steps (second factor, passkey, enrolment).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("auth_login_challenges", |table| {
            table.id();
            table.string("guard").length(64);
            crate::keys::account_morphs(table, "account", false);
            table.char("token_hash").length(64).unique();
            table.string("method").length(32);
            table.jsonb("required_steps");
            table.jsonb("completed_steps");
            table.jsonb("context").nullable();
            table.char("fingerprint_hash").length(64).nullable();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.small_integer("attempts").unsigned().default("0");
            table.small_integer("max_attempts").unsigned();
            table.integer("version").unsigned().default("0");
            table.timestamp("expires_at").index();
            table.timestamp("completed_at").nullable();
            table.timestamp("invalidated_at").nullable();
            table.string("invalidated_reason").length(32).nullable();
            table.timestamps();
            table.soft_deletes();
            table
                .index(["guard", "account_type", "account_id"])
                .name("auth_challenges_guard_account_index");
        })
        .await
}
