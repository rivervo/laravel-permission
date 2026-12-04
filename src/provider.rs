//! The package's service provider: `PermissionServiceProvider`.

use std::future::Future;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::event::Event;
use laravel::foundation::ServiceProvider;
use laravel::model::Deleted;

use crate::commands::Models;
use crate::gate::Gate;
use crate::ops;
use crate::traits::{HasRoles, subject};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the package's configuration, migration, commands and `Gate` callbacks.
///
/// ```ignore
/// use laravel_permission::PermissionServiceProvider;
///
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(PermissionServiceProvider::new().model::<User>());
///     })
/// ```
#[derive(Clone)]
pub struct PermissionServiceProvider {
    models: Models,
    gate: Gate,
    deleting: Vec<fn(&mut Registrar)>,
    registers_migrations: bool,
}

impl Default for PermissionServiceProvider {
    fn default() -> Self {
        Self {
            models: Models::default(),
            gate: Gate::default(),
            deleting: Vec::new(),
            registers_migrations: true,
        }
    }
}

impl PermissionServiceProvider {
    /// Creates the provider, without models.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a model that has roles, such as `User`: `permission:assign-role` finds it by its
    /// morph name, and deleting one of its rows removes its roles and permissions, as the
    /// `deleting` listeners of `HasRoles` and `HasPermissions` do.
    pub fn model<M: HasRoles>(mut self) -> Self {
        self.models.add::<M>();
        self.deleting.push(|app| {
            app.events()
                .listen_at_dispatch(async |event: Event<Deleted<M>>| -> laravel::Result<()> {
                    ops::detach_everything(&subject(&event.model)).await
                });
        });
        self
    }

    /// Adds a `Gate::before` callback for the permission checks of a `U`. See [`Gate::before`].
    pub fn before<U, F, Fut>(mut self, callback: F) -> Self
    where
        U: Clone + Send + Sync + 'static,
        F: Fn(U, String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<bool>>> + Send + 'static,
    {
        self.gate.before(callback);
        self
    }

    /// Doesn't register the package's migration, for an application that creates the tables
    /// with a migration of its own.
    pub fn ignore_migrations(mut self) -> Self {
        self.registers_migrations = false;
        self
    }
}

impl ServiceProvider for PermissionServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.models.clone());
        app.instance(self.gate.clone());

        for listen in &self.deleting {
            listen(app);
        }

        if self.registers_migrations {
            app.migrations().add(migrations());
        }

        app.discover(env!("CARGO_CRATE_NAME"));
    }
}
