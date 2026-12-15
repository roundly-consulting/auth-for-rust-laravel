//! The service provider: config, the guards, the API, the migrations, the translations, the
//! commands, the refresh-token reuse listener, the access-token revoker and the routes of every
//! guard with `routes.enabled`.

use std::fmt;
use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::embed::Embedded;
use laravel::foundation::ServiceProvider;
use package_toolkit_for_rust_laravel::translation;
use refresh_tokens_for_rust_laravel::AccessTokenRevoker;

use crate::NAMESPACE;
use crate::account::Account;
use crate::config::AuthenticationConfig;
use crate::error::AuthenticationError;
use crate::guard::{AuthGuard, GuardConfig, GuardRegistry, PendingGuard};
use crate::internal::tokens::JwtAccessTokenRevoker;
use crate::manager::AuthenticationManager;

laravel::db::migrations!(fn migrations = "database/migrations");

static LANG: Embedded = laravel::embed!("resources/lang");

/// Registers the package. Each guard is an [`AuthGuard`] over its account model:
///
/// ```ignore
/// providers.add(AuthenticationServiceProvider::new().guard(AuthGuard::<User>::new("users")));
/// ```
#[derive(Clone, Default)]
pub struct AuthenticationServiceProvider {
    guards: Vec<Arc<dyn PendingGuard>>,
}

impl fmt::Debug for AuthenticationServiceProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.guards.iter().map(|guard| guard.name()).collect();
        formatter
            .debug_struct("AuthenticationServiceProvider")
            .field("guards", &names)
            .finish()
    }
}

impl AuthenticationServiceProvider {
    /// The provider, with no guards yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a guard (PHP `authentication.guards.<name>`).
    #[must_use]
    pub fn guard<A: Account>(mut self, guard: AuthGuard<A>) -> Self {
        self.guards.push(Arc::new(guard));
        self
    }

    /// Mounts the routes of the guard named `guard` on `router` by hand (for a guard with
    /// `routes.enabled` off, inside a group of the host's own):
    ///
    /// ```ignore
    /// let auth = AuthenticationServiceProvider::new().guard(AuthGuard::<User>::new("users"));
    /// providers.add(auth.clone());
    /// // in a provider's `register`:
    /// let config = app.config().clone();
    /// app.routing().routes(move |router| {
    ///     router.prefix("/api").group(|router| auth.mount(router, "users", &config).unwrap());
    /// });
    /// ```
    ///
    /// # Errors
    ///
    /// [`AuthenticationError::Misconfigured`] when no guard is named `guard`.
    pub fn mount(
        &self,
        router: &mut laravel::routing::Router,
        guard: &str,
        config: &Config,
    ) -> Result<(), AuthenticationError> {
        let registry = self.registry(config.section::<AuthenticationConfig>());
        let guard = registry.get(guard)?;
        crate::http::routes(router, &guard);
        Ok(())
    }

    fn registry(&self, config: &AuthenticationConfig) -> GuardRegistry {
        let defaults = config.guard_defaults();
        let guards = self.guards.iter().map(|guard| guard.build(defaults.clone())).collect();
        GuardRegistry::new(guards, config)
    }
}

/// Every configuration problem of the registry (PHP `ConfigValidation::problems` for each guard,
/// with the cross-guard checks and the jwt guard checks).
///
/// # Errors
///
/// None today; the jwt checks report a missing jwt guard as a problem.
pub async fn problems(registry: &GuardRegistry) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(problem) = AuthenticationConfig::current().and_then(|config| crate::keys::problem(&config.key_type)) {
        problems.push(problem);
    }
    if !registry.has(registry.default_name()) {
        problems.push(format!(
            "authentication.default names the guard [{}], which is not configured.",
            registry.default_name()
        ));
    }
    for guard in registry.all() {
        problems.extend(guard_problems(registry, guard).await);
    }
    problems
}

/// The problems of one guard.
pub async fn guard_problems(registry: &GuardRegistry, guard: &GuardConfig) -> Vec<String> {
    let prefix = format!("authentication.guards.{}", guard.name());
    let mut problems = guard.settings().problems(guard.name());
    // PHP's guards are config keys, so a name is unique; here a second `.guard(..)` with the same
    // name would be unreachable (the registry answers the first, its routes stay unmounted).
    if registry
        .all()
        .iter()
        .filter(|other| other.name() == guard.name())
        .count()
        > 1
    {
        problems.push(format!("The guard [{}] is registered twice.", guard.name()));
    }
    // PHP reads and writes the address through this one setting; here the model's `EMAIL` column
    // does, so the two must agree or lookups and inserts miss the model's column.
    let email_column = &guard.settings().identifier.email_column;
    if !email_column.trim().is_empty() && email_column != guard.accounts.email_column() {
        problems.push(format!(
            "{prefix}.identifier.email_column [{email_column}] must be the model's email column [{}].",
            guard.accounts.email_column()
        ));
    }
    let audience = match jwt_for_rust_laravel::jwt().await {
        Ok(jwt) => match jwt.guard_settings(guard.jwt_guard()).await {
            Ok(settings) => {
                if !settings.check_denylist {
                    problems.push(format!(
                        "The jwt guard [{}] must keep check_denylist on; logout, session revocation and every token denial rely on it.",
                        guard.jwt_guard()
                    ));
                }
                Some(settings.audience)
            }
            Err(error) => {
                problems.push(format!("{prefix}.jwt_guard [{}]: {error}", guard.jwt_guard()));
                None
            }
        },
        Err(error) => {
            problems.push(format!("{prefix}.jwt_guard [{}]: {error}", guard.jwt_guard()));
            None
        }
    };
    for other in registry.all().iter().filter(|other| other.name() != guard.name()) {
        // PHP `AuthenticationManager::markRoutesRegistered`: the router would keep one route per
        // URL, so one guard's routes would serve the other's clients.
        if guard.settings().routes.enabled
            && other.settings().routes.enabled
            && crate::http::prefix(guard) == crate::http::prefix(other)
        {
            problems.push(format!(
                "Routes for the authentication guard [{}] use the prefix [{}], already taken by guard [{}]; give each guard its own routes.prefix.",
                guard.name(),
                crate::http::prefix(guard),
                other.name()
            ));
        }
        if other.jwt_guard() == guard.jwt_guard() {
            problems.push(format!(
                "{prefix}.jwt_guard must differ from guard [{}]'s.",
                other.name()
            ));
            continue;
        }
        if other.morph() == guard.morph() {
            problems.push(format!(
                "{prefix}.model shares its morph class with guard [{}]; guards must use distinct models (a role on one table is authorization, not a guard).",
                other.name()
            ));
        }
        if let (Some(audience), Ok(jwt)) = (&audience, jwt_for_rust_laravel::jwt().await)
            && let Ok(settings) = jwt.guard_settings(other.jwt_guard()).await
            && &settings.audience == audience
        {
            problems.push(format!(
                "The jwt guards of [{}] and [{}] share one audience; give each jwt guard its own audience, or one guard's tokens authenticate on the other.",
                guard.name(),
                other.name()
            ));
        }
    }
    problems
}

impl ServiceProvider for AuthenticationServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
        translation::register(NAMESPACE, &LANG);
        app.errors()
            .render(|error: &AuthenticationError, _request, _status| error.render());
        let config = app.config().section::<AuthenticationConfig>().clone();
        let registry = Arc::new(self.registry(&config));
        app.instance((*registry).clone());
        app.instance(AuthenticationManager::new(Arc::clone(&registry)));
        // Logout and session revocation deny the access token too (PHP binds it while booting,
        // over refresh-tokens' no-op).
        app.instance_as(Arc::new(JwtAccessTokenRevoker) as Arc<dyn AccessTokenRevoker>);
        if config.run_migrations {
            app.migrations().add(migrations());
        }
        // One guard per prefix: a second one's routes stay unmounted, so the boot fails with the
        // shared-prefix problem (see `guard_problems`) rather than the router's duplicate list.
        let mut prefixes = std::collections::HashSet::new();
        let routed: Vec<Arc<GuardConfig>> = registry
            .all()
            .iter()
            .filter(|guard| guard.settings().routes.enabled && prefixes.insert(crate::http::prefix(guard)))
            .cloned()
            .collect();
        if !routed.is_empty() {
            app.routing().routes(move |router| {
                for guard in &routed {
                    crate::http::routes(router, guard);
                }
            });
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let registry = app.resolve::<GuardRegistry>().await?;
        let jwt_guards = app.resolve::<jwt_for_rust_laravel::GuardRegistry>().await?;
        for guard in registry.all() {
            if let Some(options) = &guard.jwt_options
                && jwt_guards.options(guard.jwt_guard()).is_none()
            {
                jwt_guards.register(guard.jwt_guard(), options.clone())?;
            }
        }
        if let Some(problem) = problems(&registry).await.into_iter().next() {
            return Err(AuthenticationError::misconfigured(problem).into());
        }
        Ok(())
    }
}
