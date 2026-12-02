//! The events the package dispatches when
//! [`events_enabled`](crate::PermissionConfig::events_enabled) is on: `Spatie\Permission\Events`.
//!
//! Each event carries the model whose roles or permissions changed, so a listener names its type:
//! `Event<RoleAttached<User>>`, or `Event<PermissionAttached<Role>>` when a role was given a
//! permission.

use laravel::event::Event;

use crate::models::Permission;

/// Roles were assigned to the model: `RoleAttachedEvent`.
#[derive(Debug, Clone, Event)]
pub struct RoleAttached<M> {
    /// The model the roles were assigned to.
    pub model: M,
    /// The keys of the roles, as PHP's `$rolesOrIds`.
    pub role_ids: Vec<i64>,
}

/// Roles were removed from the model: `RoleDetachedEvent`.
#[derive(Debug, Clone, Event)]
pub struct RoleDetached<M> {
    /// The model the roles were removed from.
    pub model: M,
    /// The keys of the roles, as PHP's `$rolesOrIds`.
    pub role_ids: Vec<i64>,
}

/// Permissions were given to the model: `PermissionAttachedEvent`.
#[derive(Debug, Clone, Event)]
pub struct PermissionAttached<M> {
    /// The model the permissions were given to.
    pub model: M,
    /// The keys of the permissions, as PHP's `$permissionsOrIds`.
    pub permission_ids: Vec<i64>,
}

/// Permissions were revoked from the model: `PermissionDetachedEvent`.
#[derive(Debug, Clone, Event)]
pub struct PermissionDetached<M> {
    /// The model the permissions were revoked from.
    pub model: M,
    /// The revoked permissions, as PHP's `$permissionsOrIds` holds the records.
    pub permissions: Vec<Permission>,
}
