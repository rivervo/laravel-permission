//! Roles and permissions for Laravel Rust: a port of
//! [spatie/laravel-permission](https://github.com/spatie/laravel-permission).
//!
//! A community port maintained by Rivervo, not an official Spatie package. See the README for
//! installation and usage.

mod commands;
mod config;
mod error;
pub mod events;
mod gate;
pub mod middleware;
mod models;
mod ops;
mod php;
mod provider;
mod publish;
mod refs;
mod registrar;
mod team;
mod traits;
mod wildcard;

pub use commands::{TEAMS_MIGRATION, TableStyle};
pub use config::{CacheConfig, ColumnNames, PermissionConfig, TableNames};
pub use error::{
    GuardDoesNotMatch, PermissionAlreadyExists, PermissionDoesNotExist, RoleAlreadyExists, RoleDoesNotExist,
    TeamsNotEnabled, Unauthorized, WildcardPermissionNotProperlyFormatted,
};
pub use gate::{Gate, PermissionTo, allows, allows_any, permission_to};
pub use models::{Permission, PermissionCreate, Role, RoleCreate};
pub use provider::PermissionServiceProvider;
pub use publish::migration;
pub use refs::{IntoPermissions, IntoRoles, PermissionList, PermissionRef, RoleList, RoleRef};
pub use registrar::{clear_permissions_collection, forget_cached_permissions};
pub use team::{
    DefaultTeamResolver, PermissionsTeamResolver, TeamId, TeamResolver, permissions_team_id, set_permissions_team_id,
};
pub use traits::{HasPermissions, HasRoles};
pub use wildcard::{Wildcard, WildcardClass, WildcardIndex, WildcardNode, WildcardPermission};

#[doc(hidden)]
pub use gate::PermissionCheck;
