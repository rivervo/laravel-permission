//! `HasPermissions` and `HasRoles` for the application's models.

use std::future::Future;

use laravel::db::{self, Builder, Condition, col};
use laravel::model::Model;

use crate::config;
use crate::error::TeamsNotEnabled;
use crate::models::{Permission, Role, nothing};
use crate::ops::{self, Subject};
use crate::refs::{IntoPermissions, IntoRoles, PermissionRef, RoleRef};
use crate::registrar;
use crate::team::{TeamId, permissions_team_id};

/// A model that can be given permissions, such as the application's `User`: the
/// `HasPermissions` trait.
///
/// ```ignore
/// use laravel_permission::{HasPermissions, HasRoles};
///
/// impl HasPermissions for User {}
/// impl HasRoles for User {}
/// ```
///
/// The package stores the model's morph name (such as `user`) in the `model_type` column and its
/// key in the `model_id` column of its pivot tables.
pub trait HasPermissions: Model {
    /// The guards the model uses: the model's `$guard_name` property or `guardName()` method.
    /// Defaults to the default guard, `web` unless `AUTH_GUARD` says otherwise.
    fn guard_names() -> Vec<String> {
        vec![config::current().guard]
    }

    /// The guard used when none is given: `Guard::getDefaultName()`.
    fn default_guard_name() -> String {
        ops::default_guard_name(&Self::guard_names())
    }

    /// The model's direct permissions, for the current team when teams are enabled:
    /// `permissions` and `getDirectPermissions()`.
    fn permissions(&self) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send {
        let subject = subject(self);
        async move { ops::permissions(&subject).await }
    }

    /// Gives the model permissions: `givePermissionTo()`.
    ///
    /// # Errors
    ///
    /// Fails with [`PermissionDoesNotExist`](crate::PermissionDoesNotExist) for an unknown
    /// permission, and with [`GuardDoesNotMatch`](crate::GuardDoesNotMatch) for one of another
    /// guard.
    fn give_permission_to(
        &self,
        permissions: impl IntoPermissions,
    ) -> impl Future<Output = laravel::Result<()>> + Send {
        let (subject, permissions, model) = (subject(self), permissions.into_permissions(), self.clone());
        async move { ops::give_permission_to(&subject, permissions, model).await }
    }

    /// Replaces the model's direct permissions: `syncPermissions()`.
    fn sync_permissions(&self, permissions: impl IntoPermissions) -> impl Future<Output = laravel::Result<()>> + Send {
        let (subject, permissions, model) = (subject(self), permissions.into_permissions(), self.clone());
        async move { ops::sync_permissions(&subject, permissions, model).await }
    }

    /// Revokes direct permissions from the model: `revokePermissionTo()`.
    fn revoke_permission_to(
        &self,
        permissions: impl IntoPermissions,
    ) -> impl Future<Output = laravel::Result<()>> + Send {
        let (subject, permissions, model) = (subject(self), permissions.into_permissions(), self.clone());
        async move { ops::revoke_permission_to(&subject, permissions, model).await }
    }

    /// Whether the model has the permission, directly or through a role, for the guard (the
    /// model's default guard when `None`): `hasPermissionTo()`.
    ///
    /// # Errors
    ///
    /// Fails with [`PermissionDoesNotExist`](crate::PermissionDoesNotExist) for an unknown
    /// permission, unless wildcard permissions are enabled.
    fn has_permission_to(
        &self,
        permission: impl Into<PermissionRef>,
        guard_name: Option<&str>,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, permission) = (subject(self), permission.into());
        let guard_name = guard_name.map(str::to_owned);
        async move { ops::has_permission_to(&subject, &permission, guard_name.as_deref()).await }
    }

    /// [`has_permission_to`](Self::has_permission_to), with `false` for an unknown permission:
    /// `checkPermissionTo()`.
    fn check_permission_to(
        &self,
        permission: impl Into<PermissionRef>,
        guard_name: Option<&str>,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, permission) = (subject(self), permission.into());
        let guard_name = guard_name.map(str::to_owned);
        async move { ops::check_permission_to(&subject, &permission, guard_name.as_deref()).await }
    }

    /// Whether the model has any of the permissions: `hasAnyPermission()`.
    fn has_any_permission(
        &self,
        permissions: impl IntoPermissions,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, permissions) = (subject(self), permissions.into_permissions());
        async move {
            for permission in &permissions.items {
                if ops::check_permission_to(&subject, permission, None).await? {
                    return Ok(true);
                }
            }

            Ok(false)
        }
    }

    /// Whether the model has all the permissions: `hasAllPermissions()`.
    fn has_all_permissions(
        &self,
        permissions: impl IntoPermissions,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, permissions) = (subject(self), permissions.into_permissions());
        async move {
            for permission in &permissions.items {
                if !ops::check_permission_to(&subject, permission, None).await? {
                    return Ok(false);
                }
            }

            Ok(true)
        }
    }

    /// Whether the model was given the permission directly: `hasDirectPermission()`.
    ///
    /// # Errors
    ///
    /// Fails with [`PermissionDoesNotExist`](crate::PermissionDoesNotExist) for an unknown
    /// permission.
    fn has_direct_permission(
        &self,
        permission: impl Into<PermissionRef>,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, permission) = (subject(self), permission.into());
        async move { ops::has_direct_permission(&subject, &permission).await }
    }

    /// Whether the model was given all the permissions directly: `hasAllDirectPermissions()`.
    fn has_all_direct_permissions(
        &self,
        permissions: impl IntoPermissions,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, permissions) = (subject(self), permissions.into_permissions());
        async move {
            for permission in &permissions.items {
                if !ops::has_direct_permission(&subject, permission).await? {
                    return Ok(false);
                }
            }

            Ok(true)
        }
    }

    /// Whether the model was given any of the permissions directly: `hasAnyDirectPermission()`.
    fn has_any_direct_permission(
        &self,
        permissions: impl IntoPermissions,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, permissions) = (subject(self), permissions.into_permissions());
        async move {
            for permission in &permissions.items {
                if ops::has_direct_permission(&subject, permission).await? {
                    return Ok(true);
                }
            }

            Ok(false)
        }
    }

    /// The permissions the model has through its roles: `getPermissionsViaRoles()`.
    fn permissions_via_roles(&self) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send {
        let subject = subject(self);
        async move { ops::permissions_via_roles(&subject).await }
    }

    /// Every permission the model has, directly and through roles: `getAllPermissions()`.
    fn all_permissions(&self) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send {
        let subject = subject(self);
        async move { ops::all_permissions(&subject).await }
    }

    /// The names of the model's direct permissions: `getPermissionNames()`.
    fn permission_names(&self) -> impl Future<Output = laravel::Result<Vec<String>>> + Send {
        let subject = subject(self);
        async move { Ok(ops::permissions(&subject).await?.into_iter().map(|p| p.name).collect()) }
    }

    /// Forgets the model's wildcard index: `forgetWildcardPermissionIndex()`.
    fn forget_wildcard_permission_index(&self) -> impl Future<Output = ()> + Send {
        let subject = subject(self);
        async move { ops::forget_wildcard_permission_index(&subject).await }
    }

    /// A condition for the model's query that matches the models with any of the permissions,
    /// directly or through a role: the `permission` scope.
    ///
    /// ```ignore
    /// let editors = User::query().filter(User::with_permission("edit articles").await?).get().await?;
    /// ```
    fn with_permission(permissions: impl IntoPermissions) -> impl Future<Output = laravel::Result<Condition>> + Send {
        let permissions = permissions.into_permissions();
        async move { permission_scope::<Self>(permissions.items, false).await }
    }

    /// A condition that matches the models without any of the permissions: the
    /// `withoutPermission` scope.
    fn without_permission(
        permissions: impl IntoPermissions,
    ) -> impl Future<Output = laravel::Result<Condition>> + Send {
        let permissions = permissions.into_permissions();
        async move { permission_scope::<Self>(permissions.items, true).await }
    }
}

/// A model that can be assigned roles, such as the application's `User`: the `HasRoles` trait.
///
/// It includes [`HasPermissions`], as PHP's `HasRoles` uses `HasPermissions`.
pub trait HasRoles: HasPermissions {
    /// The model's roles, for the current team when teams are enabled: `roles`.
    fn roles(&self) -> impl Future<Output = laravel::Result<Vec<Role>>> + Send {
        let subject = subject(self);
        async move { ops::roles(&subject).await }
    }

    /// Assigns roles to the model: `assignRole()`.
    ///
    /// # Errors
    ///
    /// Fails with [`RoleDoesNotExist`](crate::RoleDoesNotExist) for an unknown role, and with
    /// [`GuardDoesNotMatch`](crate::GuardDoesNotMatch) for one of another guard.
    fn assign_role(&self, roles: impl IntoRoles) -> impl Future<Output = laravel::Result<()>> + Send {
        let (subject, roles, model) = (subject(self), roles.into_roles(), self.clone());
        async move { ops::assign_role(&subject, roles, model).await }
    }

    /// Removes roles from the model: `removeRole()`.
    fn remove_role(&self, roles: impl IntoRoles) -> impl Future<Output = laravel::Result<()>> + Send {
        let (subject, roles, model) = (subject(self), roles.into_roles(), self.clone());
        async move { ops::remove_role(&subject, roles, model).await }
    }

    /// Replaces the model's roles: `syncRoles()`.
    fn sync_roles(&self, roles: impl IntoRoles) -> impl Future<Output = laravel::Result<()>> + Send {
        let (subject, roles, model) = (subject(self), roles.into_roles(), self.clone());
        async move { ops::sync_roles(&subject, roles, model).await }
    }

    /// Whether the model has the role, or one of the roles, of the guard when given: `hasRole()`.
    ///
    /// A name may list roles separated by `|`, such as `"writer|editor"`.
    fn has_role(
        &self,
        roles: impl IntoRoles,
        guard_name: Option<&str>,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, roles) = (subject(self), roles.into_roles());
        let guard_name = guard_name.map(str::to_owned);
        async move {
            Ok(ops::has_role_in(
                &ops::roles(&subject).await?,
                &roles,
                guard_name.as_deref(),
            ))
        }
    }

    /// Whether the model has any of the roles: `hasAnyRole()`.
    fn has_any_role(&self, roles: impl IntoRoles) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, mut roles) = (subject(self), roles.into_roles());
        roles.single = false;
        async move { Ok(ops::has_role_in(&ops::roles(&subject).await?, &roles, None)) }
    }

    /// Whether the model has all the roles, of the guard when given: `hasAllRoles()`.
    fn has_all_roles(
        &self,
        roles: impl IntoRoles,
        guard_name: Option<&str>,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, roles) = (subject(self), roles.into_roles());
        let guard_name = guard_name.map(str::to_owned);
        async move {
            Ok(ops::has_all_roles_in(
                &ops::roles(&subject).await?,
                &roles,
                guard_name.as_deref(),
            ))
        }
    }

    /// Whether the model has exactly the roles, of the guard when given: `hasExactRoles()`.
    fn has_exact_roles(
        &self,
        roles: impl IntoRoles,
        guard_name: Option<&str>,
    ) -> impl Future<Output = laravel::Result<bool>> + Send {
        let (subject, roles) = (subject(self), roles.into_roles());
        let guard_name = guard_name.map(str::to_owned);
        async move {
            Ok(ops::has_exact_roles_in(
                &ops::roles(&subject).await?,
                &roles,
                guard_name.as_deref(),
            ))
        }
    }

    /// The model's direct permissions: `getDirectPermissions()`.
    fn direct_permissions(&self) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send {
        self.permissions()
    }

    /// The names of the model's roles: `getRoleNames()`.
    fn role_names(&self) -> impl Future<Output = laravel::Result<Vec<String>>> + Send {
        let subject = subject(self);
        async move { Ok(ops::roles(&subject).await?.into_iter().map(|role| role.name).collect()) }
    }

    /// The teams the model has roles in: `teams`. Matches no team when teams are disabled.
    fn teams<T: Model>(&self) -> Builder<T> {
        let config = config::current();
        let query = laravel::model::__query::<T>();

        if !config.teams {
            return query.filter(nothing());
        }

        let key = format!("{}.{}", T::META.table, T::META.key.name());
        let team_ids = db::table(config.table_names.model_has_roles.as_str())
            .select([config.teams_key()])
            .filter(
                col("model_type").eq(Self::META.morph) & col(config.morph_key()).eq(Self::META.key.get(self).clone()),
            );

        query.filter(col(key).is_in(team_ids))
    }

    /// A condition for the model's query that matches the models with any of the roles: the
    /// `role` scope.
    ///
    /// ```ignore
    /// let writers = User::query().filter(User::with_role("writer", None).await?).get().await?;
    /// ```
    fn with_role(
        roles: impl IntoRoles,
        guard_name: Option<&str>,
    ) -> impl Future<Output = laravel::Result<Condition>> + Send {
        let roles = roles.into_roles();
        let guard_name = guard_name.map(str::to_owned);
        async move { role_scope::<Self>(roles.items, guard_name, false).await }
    }

    /// A condition that matches the models without any of the roles: the `withoutRole` scope.
    fn without_role(
        roles: impl IntoRoles,
        guard_name: Option<&str>,
    ) -> impl Future<Output = laravel::Result<Condition>> + Send {
        let roles = roles.into_roles();
        let guard_name = guard_name.map(str::to_owned);
        async move { role_scope::<Self>(roles.items, guard_name, true).await }
    }

    /// A condition that matches the models with roles in any of the teams: the `team` scope.
    ///
    /// # Errors
    ///
    /// Fails with [`TeamsNotEnabled`] when teams are disabled.
    fn in_team(teams: impl IntoIterator<Item = TeamId>) -> laravel::Result<Condition> {
        team_scope::<Self>(teams.into_iter().collect(), false)
    }

    /// A condition that matches the models without roles in any of the teams: the `withoutTeam`
    /// scope.
    ///
    /// # Errors
    ///
    /// Fails with [`TeamsNotEnabled`] when teams are disabled.
    fn not_in_team(teams: impl IntoIterator<Item = TeamId>) -> laravel::Result<Condition> {
        team_scope::<Self>(teams.into_iter().collect(), true)
    }
}

pub(crate) fn subject<M: HasPermissions>(model: &M) -> Subject {
    Subject::of(model, M::guard_names())
}

fn key_column<M: Model>() -> String {
    format!("{}.{}", M::META.table, M::META.key.name())
}

/// `scopeRole()`.
async fn role_scope<M: HasRoles>(
    roles: Vec<RoleRef>,
    guard_name: Option<String>,
    without: bool,
) -> laravel::Result<Condition> {
    let guard = guard_name.unwrap_or_else(M::default_guard_name);
    let mut ids = Vec::new();

    for role in roles {
        ids.push(match role {
            RoleRef::Model(role) => role.id,
            RoleRef::Id(id) => ops::find_role_by_id(id, Some(&guard)).await?.id,
            RoleRef::Name(name) => ops::find_role_by_name(&name, Some(&guard)).await?.id,
        });
    }

    let assigned = role_scope_ids::<M>(&ids);

    Ok(if without {
        col(key_column::<M>()).is_not_in(assigned)
    } else {
        col(key_column::<M>()).is_in(assigned)
    })
}

/// `scopePermission()`.
async fn permission_scope<M: HasPermissions>(
    permissions: Vec<PermissionRef>,
    without: bool,
) -> laravel::Result<Condition> {
    let guard = M::default_guard_name();
    let loaded = registrar::permissions().await?;
    let mut ids = Vec::new();
    let mut role_ids = Vec::new();

    for permission in permissions {
        let permission = match permission {
            PermissionRef::Model(permission) => permission,
            PermissionRef::Id(id) => ops::find_permission_by_id(id, Some(&guard)).await?,
            PermissionRef::Name(name) => ops::find_permission_by_name(&name, Some(&guard)).await?,
        };

        for role in loaded.roles_of(permission.id) {
            if !role_ids.contains(&role.id) {
                role_ids.push(role.id);
            }
        }

        ids.push(permission.id);
    }

    let config = config::current();
    let pivot = &config.table_names.model_has_permissions;
    let mut direct = db::table(pivot.as_str())
        .select([config.morph_key()])
        .filter(col("model_type").eq(M::META.morph) & col(config.pivot_permission()).is_in(&ids));

    if config.teams {
        direct = direct.filter(col(config.teams_key()).eq(permissions_team_id()));
    }

    let key = key_column::<M>();
    let mut condition = if without {
        col(&key).is_not_in(direct)
    } else {
        col(&key).is_in(direct)
    };

    if !role_ids.is_empty() {
        let through_roles = role_scope_ids::<M>(&role_ids);

        condition = if without {
            condition & col(&key).is_not_in(through_roles)
        } else {
            condition | col(&key).is_in(through_roles)
        };
    }

    Ok(condition)
}

/// The keys of the models with any of the roles, for the current team.
fn role_scope_ids<M: Model>(role_ids: &[i64]) -> Builder {
    let config = config::current();
    let pivot = &config.table_names.model_has_roles;
    let roles_table = &config.table_names.roles;
    let mut query = db::table(pivot.as_str())
        .join(
            roles_table.as_str(),
            col(format!("{roles_table}.id")).eq(col(format!("{pivot}.{}", config.pivot_role()))),
        )
        .select([format!("{pivot}.{}", config.morph_key())])
        .filter(
            col(format!("{pivot}.model_type")).eq(M::META.morph) & col(format!("{roles_table}.id")).is_in(role_ids),
        );

    if config.teams {
        let team = permissions_team_id();
        let teams_key = config.teams_key();

        query = query.filter(
            col(format!("{pivot}.{teams_key}")).eq(team)
                & (col(format!("{roles_table}.{teams_key}")).is_null()
                    | col(format!("{roles_table}.{teams_key}")).eq(team)),
        );
    }

    query
}

/// `scopeTeam()`.
fn team_scope<M: Model>(teams: Vec<TeamId>, without: bool) -> laravel::Result<Condition> {
    let config = config::current();

    if !config.teams {
        return Err(TeamsNotEnabled.into());
    }

    let pivot = &config.table_names.model_has_roles;
    let assigned = db::table(pivot.as_str()).filter(
        col(format!("{pivot}.{}", config.morph_key())).eq(col(key_column::<M>()))
            & col(format!("{pivot}.model_type")).eq(M::META.morph)
            & col(format!("{pivot}.{}", config.teams_key())).is_in(&teams),
    );

    Ok(if without {
        !db::exists(assigned)
    } else {
        db::exists(assigned)
    })
}
