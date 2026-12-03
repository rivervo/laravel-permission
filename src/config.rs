//! The package's configuration section: `config/permission.php`.

use std::time::Duration;

use laravel::config::Section;
use laravel::time::ExactDuration;

use crate::team::TeamResolver;
use crate::wildcard::WildcardClass;

/// The package's settings, the keys of `config/permission.php`.
///
/// `config/permission.php` reads no environment variables, so neither does this section, except
/// for [`guard`](Self::guard). Change any field in your application's `with_config` callback:
///
/// ```ignore
/// use laravel_permission::PermissionConfig;
///
/// Application::configure()
///     .with_config(|config, _| {
///         let permission = config.section_mut::<PermissionConfig>();
///         permission.teams = true;
///         permission.events_enabled = true;
///     })
/// ```
#[derive(Debug, Clone, Section)]
pub struct PermissionConfig {
    /// The tables the package stores roles and permissions in: `table_names`.
    #[section(default = TableNames::default())]
    pub table_names: TableNames,

    /// The pivot and morph column names: `column_names`.
    #[section(default = ColumnNames::default())]
    pub column_names: ColumnNames,

    /// Whether permissions are checked through [`permission_to`](crate::permission_to) and the
    /// permission middleware, as the package registers its check on Laravel's `Gate`:
    /// `register_permission_check_method`.
    #[section(default = true)]
    pub register_permission_check_method: bool,

    /// Whether the package dispatches [`RoleAttached`](crate::events::RoleAttached),
    /// [`RoleDetached`](crate::events::RoleDetached),
    /// [`PermissionAttached`](crate::events::PermissionAttached) and
    /// [`PermissionDetached`](crate::events::PermissionDetached): `events_enabled`.
    #[section(default = false)]
    pub events_enabled: bool,

    /// Whether roles and permissions are scoped to teams: `teams`. Enable it before running the
    /// migration, or run `permission:setup-teams` afterwards.
    #[section(default = false)]
    pub teams: bool,

    /// Whether the permission middleware names the required permissions in its `403` message:
    /// `display_permission_in_exception`.
    #[section(default = false)]
    pub display_permission_in_exception: bool,

    /// Whether the role middleware names the required roles in its `403` message:
    /// `display_role_in_exception`.
    #[section(default = false)]
    pub display_role_in_exception: bool,

    /// Whether permissions are checked as wildcards, such as `articles.*`:
    /// `enable_wildcard_permission`.
    #[section(default = false)]
    pub enable_wildcard_permission: bool,

    /// Keeps the current team: `team_resolver`. [`DefaultTeamResolver`](crate::DefaultTeamResolver)
    /// by default.
    #[section(default = TeamResolver::default())]
    pub team_resolver: TeamResolver,

    /// The wildcard implementation: `wildcard_permission`.
    /// [`WildcardPermission`](crate::WildcardPermission) by default.
    #[section(default = WildcardClass::default())]
    pub wildcard_permission: WildcardClass,

    /// The permission cache: `cache`.
    #[section(default = CacheConfig::default())]
    pub cache: CacheConfig,

    /// The guard name that models, roles and permissions get when none is given:
    /// `auth.defaults.guard` in Laravel, read from the same `AUTH_GUARD` variable.
    #[env("AUTH_GUARD", default = "web")]
    pub guard: String,
}

/// The tables of `table_names`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableNames {
    /// The roles table, `roles` by default.
    pub roles: String,
    /// The permissions table, `permissions` by default.
    pub permissions: String,
    /// The table of the permissions given to models, `model_has_permissions` by default.
    pub model_has_permissions: String,
    /// The table of the roles assigned to models, `model_has_roles` by default.
    pub model_has_roles: String,
    /// The table of the permissions given to roles, `role_has_permissions` by default.
    pub role_has_permissions: String,
}

impl Default for TableNames {
    fn default() -> Self {
        Self {
            roles: "roles".into(),
            permissions: "permissions".into(),
            model_has_permissions: "model_has_permissions".into(),
            model_has_roles: "model_has_roles".into(),
            role_has_permissions: "role_has_permissions".into(),
        }
    }
}

/// The columns of `column_names`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnNames {
    /// The pivot column that holds a role's key, `role_id` when `None`.
    pub role_pivot_key: Option<String>,
    /// The pivot column that holds a permission's key, `permission_id` when `None`.
    pub permission_pivot_key: Option<String>,
    /// The pivot column that holds the related model's key, `model_id` by default.
    pub model_morph_key: String,
    /// The column that holds a team's key when teams are enabled, `team_id` by default.
    pub team_foreign_key: String,
}

impl Default for ColumnNames {
    fn default() -> Self {
        Self {
            role_pivot_key: None,
            permission_pivot_key: None,
            model_morph_key: "model_id".into(),
            team_foreign_key: "team_id".into(),
        }
    }
}

/// The settings of `cache`.
#[derive(Debug, Clone, PartialEq)]
pub struct CacheConfig {
    /// How long permissions stay cached, 24 hours by default.
    pub expiration_time: ExactDuration,
    /// The cache key, `spatie.permission.cache` by default.
    pub key: String,
    /// The cache store, or `default` for the application's default store. A store the
    /// application doesn't define falls back to no shared cache, as Laravel's `array` store
    /// does.
    pub store: String,
    /// The columns the cache leaves out of each role and permission: `column_names_except`.
    pub column_names_except: Vec<String>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            expiration_time: Duration::from_secs(24 * 60 * 60).into(),
            key: "spatie.permission.cache".into(),
            store: "default".into(),
            column_names_except: vec!["created_at".into(), "updated_at".into(), "deleted_at".into()],
        }
    }
}

impl PermissionConfig {
    /// The role pivot column: `role_pivot_key`, or `role_id`.
    pub fn pivot_role(&self) -> &str {
        self.column_names
            .role_pivot_key
            .as_deref()
            .filter(|key| !key.is_empty())
            .unwrap_or("role_id")
    }

    /// The permission pivot column: `permission_pivot_key`, or `permission_id`.
    pub fn pivot_permission(&self) -> &str {
        self.column_names
            .permission_pivot_key
            .as_deref()
            .filter(|key| !key.is_empty())
            .unwrap_or("permission_id")
    }

    /// The team column, when teams are enabled.
    pub fn teams_key(&self) -> &str {
        &self.column_names.team_foreign_key
    }

    /// The morph key column.
    pub fn morph_key(&self) -> &str {
        &self.column_names.model_morph_key
    }
}

/// The section of the application handling the current request, job, or command.
pub(crate) fn current() -> PermissionConfig {
    laravel::config().section::<PermissionConfig>().clone()
}
