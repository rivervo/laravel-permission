//! The package's errors: the classes of `Spatie\Permission\Exceptions`.

use laravel::errors::Status;

use crate::config;

/// No permission has the name or ID for the guard: `PermissionDoesNotExist`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PermissionDoesNotExist {
    /// `PermissionDoesNotExist::create`.
    #[error("There is no permission named `{name}` for guard `{guard}`.")]
    Named {
        /// The permission's name.
        name: String,
        /// The guard name.
        guard: String,
    },
    /// `PermissionDoesNotExist::withId`.
    #[error("There is no [permission] with ID `{id}` for guard `{guard}`.")]
    WithId {
        /// The permission's ID.
        id: i64,
        /// The guard name.
        guard: String,
    },
}

/// No role has the name or ID for the guard: `RoleDoesNotExist`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoleDoesNotExist {
    /// `RoleDoesNotExist::named`.
    #[error("There is no role named `{name}` for guard `{guard}`.")]
    Named {
        /// The role's name.
        name: String,
        /// The guard name.
        guard: String,
    },
    /// `RoleDoesNotExist::withId`.
    #[error("There is no role with ID `{id}` for guard `{guard}`.")]
    WithId {
        /// The role's ID.
        id: i64,
        /// The guard name.
        guard: String,
    },
}

/// A permission with the name already exists for the guard: `PermissionAlreadyExists`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("A `{name}` permission already exists for guard `{guard}`.")]
pub struct PermissionAlreadyExists {
    /// The permission's name.
    pub name: String,
    /// The guard name.
    pub guard: String,
}

/// A role with the name already exists for the guard: `RoleAlreadyExists`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("A role `{name}` already exists for guard `{guard}`.")]
pub struct RoleAlreadyExists {
    /// The role's name.
    pub name: String,
    /// The guard name.
    pub guard: String,
}

/// The role or permission belongs to a guard the model doesn't use: `GuardDoesNotMatch`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("The given role or permission should use guard `{}` instead of `{given}`.", expected.join(", "))]
pub struct GuardDoesNotMatch {
    /// The guard of the role or permission.
    pub given: String,
    /// The guards the model uses.
    pub expected: Vec<String>,
}

/// The teams feature is disabled: `TeamsNotEnabled`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("The teams feature is not enabled. Set `teams` to `true` in your permission config file.")]
pub struct TeamsNotEnabled;

/// A wildcard permission has an empty part, such as `articles..edit`:
/// `WildcardPermissionNotProperlyFormatted`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Wildcard permission `{permission}` is not properly formatted.")]
pub struct WildcardPermissionNotProperlyFormatted {
    /// The permission's name.
    pub permission: String,
}

/// The middleware denied the request: `UnauthorizedException`, a `403`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Status)]
#[error("{message}")]
#[status(403)]
pub struct Unauthorized {
    message: String,
    required_roles: Vec<String>,
    required_permissions: Vec<String>,
}

impl Unauthorized {
    /// `UnauthorizedException::forRoles`.
    pub fn for_roles(roles: Vec<String>) -> Self {
        let mut message = "User does not have the right roles.".to_owned();

        if config::current().display_role_in_exception {
            message.push_str(&format!(" Necessary roles are {}", roles.join(", ")));
        }

        Self {
            message,
            required_roles: roles,
            required_permissions: Vec::new(),
        }
    }

    /// `UnauthorizedException::forPermissions`.
    pub fn for_permissions(permissions: Vec<String>) -> Self {
        let mut message = "User does not have the right permissions.".to_owned();

        if config::current().display_permission_in_exception {
            message.push_str(&format!(" Necessary permissions are {}", permissions.join(", ")));
        }

        Self {
            message,
            required_roles: Vec::new(),
            required_permissions: permissions,
        }
    }

    /// `UnauthorizedException::forRolesOrPermissions`.
    pub fn for_roles_or_permissions(values: Vec<String>) -> Self {
        let mut message = "User does not have any of the necessary access rights.".to_owned();
        let config = config::current();

        if config.display_permission_in_exception && config.display_role_in_exception {
            message.push_str(&format!(" Necessary roles or permissions are {}", values.join(", ")));
        }

        Self {
            message,
            required_roles: Vec::new(),
            required_permissions: values,
        }
    }

    /// `UnauthorizedException::notLoggedIn`.
    pub fn not_logged_in() -> Self {
        Self {
            message: "User is not logged in.".to_owned(),
            required_roles: Vec::new(),
            required_permissions: Vec::new(),
        }
    }

    /// The roles the request needed: `getRequiredRoles()`.
    pub fn required_roles(&self) -> &[String] {
        &self.required_roles
    }

    /// The permissions the request needed: `getRequiredPermissions()`.
    pub fn required_permissions(&self) -> &[String] {
        &self.required_permissions
    }
}
