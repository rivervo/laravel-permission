//! The current team: `PermissionsTeamResolver`, `DefaultTeamResolver`, and the
//! `setPermissionsTeamId()` and `getPermissionsTeamId()` helpers.

use std::fmt;
use std::sync::Arc;

use laravel::context;

use crate::config;

/// The key of a team, the `team_foreign_key` column.
pub type TeamId = i64;

/// Keeps the team whose roles and permissions apply: the `PermissionsTeamResolver` contract.
///
/// Set your own in the configuration's [`team_resolver`](crate::PermissionConfig::team_resolver),
/// the `team_resolver` key of `config/permission.php`.
pub trait PermissionsTeamResolver: Send + Sync + 'static {
    /// The current team: `getPermissionsTeamId()`.
    fn permissions_team_id(&self) -> Option<TeamId>;

    /// Changes the current team: `setPermissionsTeamId()`.
    fn set_permissions_team_id(&self, id: Option<TeamId>);
}

/// Keeps the team in the [context](laravel::context) of the current request, job or command:
/// `DefaultTeamResolver`.
///
/// PHP keeps the team on the registrar for the request. Laravel Rust serves many requests from
/// one process, so the team lives in each request's own context instead, and a queued job starts
/// with the team of the code that dispatched it.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultTeamResolver;

const CONTEXT_KEY: &str = "spatie.permission.team_id";

impl PermissionsTeamResolver for DefaultTeamResolver {
    fn permissions_team_id(&self) -> Option<TeamId> {
        context::get_hidden::<Option<TeamId>>(CONTEXT_KEY).flatten()
    }

    fn set_permissions_team_id(&self, id: Option<TeamId>) {
        context::add_hidden(CONTEXT_KEY, id);
    }
}

/// The resolver the configuration holds.
#[derive(Clone)]
pub struct TeamResolver(Arc<dyn PermissionsTeamResolver>);

impl TeamResolver {
    /// Wraps a resolver for [`PermissionConfig::team_resolver`](crate::PermissionConfig::team_resolver).
    pub fn new(resolver: impl PermissionsTeamResolver) -> Self {
        Self(Arc::new(resolver))
    }
}

impl Default for TeamResolver {
    fn default() -> Self {
        Self::new(DefaultTeamResolver)
    }
}

impl fmt::Debug for TeamResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TeamResolver")
    }
}

impl PartialEq for TeamResolver {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// Sets the team whose roles and permissions apply for the rest of the request, job or command:
/// `setPermissionsTeamId()`.
///
/// ```ignore
/// laravel_permission::set_permissions_team_id(team.id);
/// laravel_permission::set_permissions_team_id(None);
/// ```
pub fn set_permissions_team_id(id: impl Into<Option<TeamId>>) {
    config::current().team_resolver.0.set_permissions_team_id(id.into());
}

/// The team whose roles and permissions apply: `getPermissionsTeamId()`.
pub fn permissions_team_id() -> Option<TeamId> {
    config::current().team_resolver.0.permissions_team_id()
}
