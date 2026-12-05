//! The console commands, with the PHP twin's names, arguments, options and messages:
//! `authentication:check`, `authentication:install`, `authentication:guard`,
//! `authentication:prune` and `authentication:logout-everywhere`.

use std::fmt::Write as _;

use laravel::console::{Console, command};

use crate::enums::{EmailVerificationMode, NotificationDelivery, PasskeyMode, TwoFactorMode, UrlKind};
use crate::guard::{GuardConfig, GuardRegistry};
use crate::manager::AuthenticationManager;

/// Diagnose the authentication configuration and wiring.
#[command("authentication:check")]
pub async fn check(
    /// Check one guard only.
    guard: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let registry = crate::guard::registry().await?;
    let guards: Vec<_> = match &guard {
        Some(name) => {
            if let Ok(guard) = registry.get(name) {
                vec![guard]
            } else {
                console.error(format!("The authentication guard [{name}] is not configured."));
                return Ok(1);
            }
        }
        None => registry.all().to_vec(),
    };
    let mut failed = false;
    for guard in &guards {
        let warnings = check_warnings(guard);
        let mut errors = crate::provider::guard_problems(&registry, guard).await;
        if errors.is_empty() {
            errors.extend(wiring_problems(guard).await);
        }
        console.info(format!("Guard [{}]", guard.name()));
        for error in &errors {
            console.line(format!("  ✗ {error}"));
        }
        for warning in &warnings {
            console.line(format!("  ! {warning}"));
        }
        if errors.is_empty() {
            console.line("  Configuration and wiring ........ OK");
        }
        failed |= !errors.is_empty();
    }
    let global = global_problems().await;
    console.new_line();
    for problem in &global {
        console.line(format!("  ✗ {problem}"));
    }
    if global.is_empty() {
        console.line("  Keys, revoker, mail ........ OK");
    }
    failed |= !global.is_empty();
    Ok(u8::from(failed))
}

fn check_warnings(guard: &GuardConfig) -> Vec<String> {
    let mut warnings = guard.settings().warnings(guard.name());
    // The host's choice (two-factor documents it as "throttle it yourself"), but then the
    // per-challenge cap is the only bound and a fresh login opens a new budget.
    if guard.settings().two_factor.mode != TwoFactorMode::Off
        && !laravel::config()
            .section::<two_factor_for_rust_laravel::TwoFactorConfig>()
            .attempts_enabled
    {
        warnings.push(format!(
            "authentication.guards.{}: two-factor.attempts is null, so two-factor's per-account limiter is off and challenge.max_attempts (per challenge) is the only bound on second-factor codes; every new login opens a fresh budget. Keep the limiter on or throttle the challenge routes yourself.",
            guard.name()
        ));
    }
    if guard.settings().notifications.delivery == NotificationDelivery::Queue
        && laravel::config().queue.default == "sync"
    {
        warnings.push("notifications.delivery is queue but queue.default is sync.".to_owned());
    }
    warnings
}

/// The account table's columns and the URL templates (PHP `CheckCommand::checkWiring`).
async fn wiring_problems(guard: &GuardConfig) -> Vec<String> {
    let mut problems = Vec::new();
    let table = guard.accounts.table();
    let mut columns = guard.accounts.account_columns();
    let settings = guard.settings();
    if settings.verification.mode != EmailVerificationMode::Off {
        columns.push(guard.accounts.verified_column());
    }
    let mut owned: Vec<String> = columns.into_iter().map(str::to_owned).collect();
    if settings.two_factor.mode != TwoFactorMode::Off {
        owned.extend(two_factor_columns());
    }
    if settings.passkeys.mode != PasskeyMode::Off {
        owned.push(
            laravel::config()
                .section::<passkeys_for_rust_laravel::PasskeysConfig>()
                .user_handle_column
                .clone(),
        );
    }
    match missing_columns(table, &owned).await {
        Ok(missing) if !missing.is_empty() => {
            problems.push(format!("Table [{table}] is missing columns: {}.", missing.join(", ")));
        }
        Ok(_) => {}
        Err(error) => problems.push(format!("Could not inspect table [{table}]: {error}")),
    }
    for kind in UrlKind::ALL {
        if !settings.url_template(*kind).contains("{token}") {
            problems.push(format!("notifications.urls.{} must contain {{token}}.", kind.as_str()));
        }
    }
    problems
}

fn two_factor_columns() -> Vec<String> {
    let names = two_factor_for_rust_laravel::schema::TwoFactorColumnNames::default();
    let mut columns = vec![names.secret, names.recovery_codes, names.confirmed_at];
    if laravel::config()
        .section::<two_factor_for_rust_laravel::TwoFactorConfig>()
        .replay_guard
        == two_factor_for_rust_laravel::ReplayGuardMode::Column
    {
        columns.push(names.last_used_timestep);
    }
    columns
}

async fn missing_columns(table: &str, columns: &[String]) -> laravel::Result<Vec<String>> {
    let connection = laravel::db::default_connection()?;
    let mut missing = Vec::new();
    for column in columns {
        if !connection.schema().has_column(table, column.as_str()).await? {
            missing.push(column.clone());
        }
    }
    Ok(missing)
}

/// The signing keys and the mailer (PHP `CheckCommand::checkGlobal`).
async fn global_problems() -> Vec<String> {
    let mut problems = Vec::new();
    match jwt_for_rust_laravel::jwt().await {
        Ok(jwt) => {
            if let Err(error) = jwt.public_key().await {
                problems.push(format!("The jwt signing keys are not readable: {error}"));
            }
        }
        Err(error) => problems.push(format!("The jwt package is not registered: {error}")),
    }
    if laravel::config().mail.default.trim().is_empty() {
        problems.push("mail.default is not configured; no notification can be delivered.".to_owned());
    }
    problems
}

/// Print the provider and jwt wiring of a guard.
#[command("authentication:install")]
pub async fn install(
    /// The guard to print the wiring for.
    #[arg(long, default_value = "users")]
    guard: String,
    console: &mut Console,
) -> laravel::Result<u8> {
    let registry = crate::guard::registry().await.ok();
    let jwt_guard = registry
        .as_ref()
        .and_then(|registry| registry.get(&guard).ok())
        .map_or_else(|| guard.clone(), |config| config.jwt_guard().to_owned());
    console.info("Register the providers:");
    console.line(wiring_snippet(&guard, &jwt_guard, "User"));
    console.new_line();
    console.line("Then run `laravel migrate` and `laravel authentication:check`.");
    Ok(0)
}

/// The provider wiring of a guard (PHP `InstallCommand::authSnippet`), for the host's
/// `with_providers` closure. It compiles as printed (pinned by `tests/wiring.rs`).
#[must_use]
pub fn wiring_snippet(guard: &str, jwt_guard: &str, model: &str) -> String {
    let mut line = format!("AuthGuard::<{model}>::new(\"{guard}\")");
    if jwt_guard != guard {
        let _ = write!(
            line,
            ".configure(|settings| settings.jwt_guard = Some(\"{jwt_guard}\".to_owned()))"
        );
    }
    let _ = write!(line, ".jwt_audience(\"{guard}\")");
    [
        "providers.add(crypto_for_rust_laravel::CryptoServiceProvider);".to_owned(),
        "providers.add(jwt_for_rust_laravel::JwtServiceProvider);".to_owned(),
        format!("providers.add(refresh_tokens_for_rust_laravel::RefreshTokensServiceProvider::new().owner::<{model}>());"),
        "providers.add(two_factor_for_rust_laravel::TwoFactorServiceProvider);".to_owned(),
        format!("providers.add(passkeys_for_rust_laravel::PasskeysServiceProvider::new().owner::<{model}>());"),
        "providers.add(qr_for_rust_laravel::QrServiceProvider);".to_owned(),
        format!("providers.add(auth_for_rust_laravel::AuthenticationServiceProvider::new().guard(auth_for_rust_laravel::{line}));"),
    ]
    .map(|line| format!("    {line}"))
    .join("\n")
}

/// Delete expired challenges and one-time tokens, and old invitations and login activity.
#[command("authentication:prune")]
pub async fn prune(
    /// Override the activity/invitation retention in days.
    #[arg(long)]
    days: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let days = match days.as_deref() {
        Some(days) if days.is_empty() || !days.bytes().all(|byte| byte.is_ascii_digit()) => {
            console.error("--days must be a whole number.");
            return Ok(1);
        }
        Some(days) => Some(days.parse::<i64>().unwrap_or(i64::MAX)),
        None => None,
    };
    let manager = laravel::resolve::<AuthenticationManager>().await?;
    let report = manager.prune(days).await?;
    console.line(format!("  Challenges ........ {}", report.challenges));
    console.line(format!("  One-time tokens ........ {}", report.one_time_tokens));
    console.line(format!("  Invitations ........ {}", report.invitations));
    console.line(format!("  Login activity ........ {}", report.activities));
    console.info(format!("Pruned {} rows.", report.total()));
    Ok(0)
}

/// Revoke every session and access token of an account.
#[command("authentication:logout-everywhere")]
pub async fn logout_everywhere(
    /// The authentication guard.
    guard: String,
    /// The account key.
    id: String,
    console: &mut Console,
) -> laravel::Result<u8> {
    let registry = laravel::resolve::<GuardRegistry>().await?;
    let config = registry.get(&guard)?;
    let account = match package_toolkit_for_rust_laravel::reference::parse_int_key(&id) {
        Some(key) => config.find_by_key(key).await?,
        None => None,
    };
    let Some(mut account) = account else {
        console.error(format!("No [{}] account with key [{id}].", config.name()));
        return Ok(1);
    };
    let revoked = crate::actions::LogoutEverywhere
        .execute(&config, account.as_mut())
        .await?;
    console.info(format!(
        "Logged out everywhere: {revoked} session(s) revoked, every access token invalidated."
    ));
    Ok(0)
}

/// Scaffold a new authentication guard (model, migration, factory).
#[command("authentication:guard")]
pub async fn make_guard(
    /// The guard name, e.g. clients.
    name: String,
    /// The model struct name (default: singular studly name).
    #[arg(long)]
    model: Option<String>,
    /// The table name (default: the guard name).
    #[arg(long)]
    table: Option<String>,
    /// Leave out two-factor support.
    #[arg(long)]
    no_two_factor: bool,
    /// Leave out passkey support.
    #[arg(long)]
    no_passkeys: bool,
    /// Overwrite existing files.
    #[arg(long)]
    force: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    use laravel::str::Str;

    let snake = name.as_str().snake();
    let class = model
        .filter(|model| !model.is_empty())
        .unwrap_or_else(|| snake.as_str().singular())
        .as_str()
        .studly();
    let table = table
        .filter(|table| !table.is_empty())
        .unwrap_or_else(|| snake.clone())
        .as_str()
        .snake();
    let identifier = |value: &str| {
        value.chars().next().is_some_and(|first| first.is_ascii_lowercase())
            && value
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    let studly = class.chars().next().is_some_and(|first| first.is_ascii_uppercase())
        && class.chars().all(|c| c.is_ascii_alphanumeric());
    if !identifier(&snake) || !studly {
        console.error("The guard and model names must be plain identifiers.");
        return Ok(1);
    }
    if !identifier(&table) {
        console.error("The table name must be a plain identifier (lowercase letters, digits and underscores).");
        return Ok(1);
    }
    let scaffold = crate::scaffold::GuardScaffold {
        name: snake,
        class,
        table,
        two_factor: !no_two_factor,
        passkeys: !no_passkeys,
    };
    let base = laravel::config().app.base_path.clone();
    let existing = existing_migration(&base.join("database/migrations"), &scaffold.table).await;
    let timestamp = laravel::now().strftime("%Y_%m_%d_%H%M%S").to_string();
    let migration = existing.unwrap_or_else(|| scaffold.migration_path(&timestamp));
    let targets = [
        (scaffold.model_path(), scaffold.model()),
        (migration, scaffold.migration()),
    ];
    for (path, _) in &targets {
        if tokio::fs::try_exists(base.join(path)).await.unwrap_or(false) && !force {
            console.error(format!("{path} already exists (use --force)."));
            return Ok(1);
        }
    }
    for (path, contents) in &targets {
        let full = base.join(path);
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&full, contents).await?;
        console.line(format!("  Created {path} ........ DONE"));
    }
    console.new_line();
    console.info("Add to AuthenticationServiceProvider (guards):");
    console.line(format!(
        "    .guard({}.jwt_audience(\"{}\"))",
        scaffold.guard_line(),
        scaffold.name
    ));
    console.info("And add the model as an owner on the shared providers:");
    console.line(format!(
        "    RefreshTokensServiceProvider::new() /* … */ .owner::<{}>()",
        scaffold.class
    ));
    if scaffold.passkeys {
        console.line(format!(
            "    PasskeysServiceProvider::new() /* … */ .owner::<{}>()",
            scaffold.class
        ));
    }
    console.line(format!(
        "A first guard needs the whole wiring (`laravel authentication:install --guard={}`).",
        scaffold.name
    ));
    Ok(0)
}

async fn existing_migration(directory: &std::path::Path, table: &str) -> Option<String> {
    let suffix = format!("_create_{table}_table.rs");
    let mut entries = tokio::fs::read_dir(directory).await.ok()?;
    let mut found = Vec::new();
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(&suffix) {
            found.push(name);
        }
    }
    found.sort();
    found
        .into_iter()
        .next()
        .map(|name| format!("database/migrations/{name}"))
}
