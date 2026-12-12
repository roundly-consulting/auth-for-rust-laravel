//! `auth_login_activities`: the login audit trail.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("auth_login_activities", |table| {
            table.id();
            table.string("guard").length(64);
            crate::keys::account_morphs(table, "account", true);
            table.string("type").length(32);
            table.string("outcome").length(32);
            table.string("method").length(32).nullable();
            table.string("reason").length(64).nullable();
            table.string("identifier").length(255).nullable();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.char("device_fingerprint").length(64).nullable();
            table.uuid("session_id").nullable();
            table.big_integer("challenge_id").unsigned().nullable();
            table.boolean("is_new_device").default("0");
            table.char("country_code").length(2).nullable();
            table.string("city").length(255).nullable();
            table.jsonb("meta").nullable();
            table.timestamps();
            table.soft_deletes();
            table
                .index(["account_type", "account_id", "created_at"])
                .name("auth_activity_account_created_index");
            table
                .index(["account_type", "account_id", "device_fingerprint", "outcome"])
                .name("auth_activity_account_device_index");
            table.index(["guard", "created_at"]).name("auth_activity_guard_created_index");
            table.index(["ip_address", "created_at"]).name("auth_activity_ip_created_index");
        })
        .await
}
