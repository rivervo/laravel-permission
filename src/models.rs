//! The `Role` and `Permission` records: `Spatie\Permission\Models`.

use std::future::{Future, IntoFuture};
use std::pin::Pin;

use laravel::db::{self, AnyRow, Builder, Condition, FromRow, IntoExpr, Values, col};
use laravel::model::{Model, ModelKey};
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::config::{self, PermissionConfig};
use crate::error::{PermissionAlreadyExists, RoleAlreadyExists};
use crate::ops::{self, RoleParam, Subject};
use crate::refs::{IntoPermissions, IntoRoles};
use crate::registrar;
use crate::team::{TeamId, permissions_team_id};

/// A role, a row of the `roles` table: `Spatie\Permission\Models\Role`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    /// The role's key.
    pub id: i64,
    /// The role's team, when teams are enabled: the `team_foreign_key` column. `None` is a global
    /// role, which every team has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<TeamId>,
    /// The role's name, such as `writer`.
    pub name: String,
    /// The guard the role belongs to, such as `web`.
    pub guard_name: String,
    /// When the role was created.
    pub created_at: Option<Timestamp>,
    /// When the role last changed.
    pub updated_at: Option<Timestamp>,
}

/// A permission, a row of the `permissions` table: `Spatie\Permission\Models\Permission`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, db::FromRow)]
pub struct Permission {
    /// The permission's key.
    pub id: i64,
    /// The permission's name, such as `edit articles`.
    pub name: String,
    /// The guard the permission belongs to, such as `web`.
    pub guard_name: String,
    /// When the permission was created.
    pub created_at: Option<Timestamp>,
    /// When the permission last changed.
    pub updated_at: Option<Timestamp>,
}

impl FromRow for Role {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        let team_key = config::current().column_names.team_foreign_key;
        let team_id = if row.column_names().contains(&team_key.as_str()) {
            row.try_get::<Option<TeamId>>(team_key.as_str())?
        } else {
            None
        };

        Ok(Self {
            id: row.try_get("id")?,
            team_id,
            name: row.try_get("name")?,
            guard_name: row.try_get("guard_name")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// The current time in whole seconds, as Laravel's `timestamp` columns store it.
fn now() -> Timestamp {
    let now = laravel::now().timestamp();
    Timestamp::from_second(now.as_second()).unwrap_or(now)
}

/// The query of a model whose key is in `subquery`.
fn models_in<M: Model>(subquery: Builder) -> Builder<M> {
    let key = format!("{}.{}", M::META.table, M::META.key.name());

    laravel::model::__query::<M>().filter(col(key).is_in(subquery))
}

// --- Role -----------------------------------------------------------------------------------------

/// A pending `Role::create(..)`: await it to insert the role.
#[must_use = "await the create to insert the role"]
pub struct RoleCreate {
    name: String,
    guard_name: Option<String>,
    team_id: Option<Option<TeamId>>,
}

impl RoleCreate {
    /// The guard the role belongs to. Defaults to the default guard.
    pub fn guard(mut self, guard_name: impl Into<String>) -> Self {
        self.guard_name = Some(guard_name.into());
        self
    }

    /// The role's team, when teams are enabled; `None` makes a global role. Defaults to the
    /// current team.
    pub fn team(mut self, team_id: impl Into<Option<TeamId>>) -> Self {
        self.team_id = Some(team_id.into());
        self
    }
}

impl IntoFuture for RoleCreate {
    type Output = laravel::Result<Role>;
    type IntoFuture = BoxFuture<'static, Role>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            let config = config::current();
            let guard = self.guard_name.unwrap_or_else(|| config.guard.clone());

            // With teams, a given team is part of the lookup; otherwise the role gets the current
            // team.
            let (param_team, team) = match self.team_id {
                Some(team) => (Some(team), team),
                None => (None, permissions_team_id()),
            };

            if ops::find_role_by_param(RoleParam::Name(&self.name), &guard, param_team)
                .await?
                .is_some()
            {
                return Err(RoleAlreadyExists { name: self.name, guard }.into());
            }

            insert_role(&config, self.name, guard, team).await
        })
    }
}

/// Inserts a role, and forgets the cached permissions as `RefreshesPermissionCache` does.
async fn insert_role(
    config: &PermissionConfig,
    name: String,
    guard: String,
    team: Option<TeamId>,
) -> laravel::Result<Role> {
    let now = now();
    let mut values = Values::new()
        .set("name", name.as_str())
        .set("guard_name", guard.as_str())
        .set("created_at", now)
        .set("updated_at", now);

    if config.teams {
        values = values.set(config.teams_key(), team);
    }

    let id = db::table(config.table_names.roles.as_str())
        .insert_get_id(values, "id")
        .await?;

    registrar::forget_cached_permissions().await?;

    Ok(Role {
        id,
        team_id: if config.teams { team } else { None },
        name,
        guard_name: guard,
        created_at: Some(now),
        updated_at: Some(now),
    })
}

impl Role {
    /// Starts creating a role: `Role::create(['name' => ..])`. Fails with
    /// [`RoleAlreadyExists`] when the guard (and, with teams, the team) already has the name.
    ///
    /// ```ignore
    /// let role = Role::create("writer").await?;
    /// let role = Role::create("writer").guard("api").team(Some(1)).await?;
    /// ```
    pub fn create(name: impl Into<String>) -> RoleCreate {
        RoleCreate {
            name: name.into(),
            guard_name: None,
            team_id: None,
        }
    }

    /// A query of the roles table.
    pub fn query() -> Builder {
        db::table(config::current().table_names.roles.as_str())
    }

    /// Every role.
    pub async fn all() -> laravel::Result<Vec<Self>> {
        Self::query().order_by("id").get().await
    }

    /// Finds a role by name for the guard (the default guard when `None`): `findByName()`.
    ///
    /// # Errors
    ///
    /// Fails with [`RoleDoesNotExist`](crate::RoleDoesNotExist) when there is none.
    pub async fn find_by_name(name: &str, guard_name: Option<&str>) -> laravel::Result<Self> {
        ops::find_role_by_name(name, guard_name).await
    }

    /// Finds a role by key for the guard (the default guard when `None`): `findById()`.
    ///
    /// # Errors
    ///
    /// Fails with [`RoleDoesNotExist`](crate::RoleDoesNotExist) when there is none.
    pub async fn find_by_id(id: i64, guard_name: Option<&str>) -> laravel::Result<Self> {
        ops::find_role_by_id(id, guard_name).await
    }

    /// Finds a role by name for the guard, or creates it: `findOrCreate()`.
    pub async fn find_or_create(name: &str, guard_name: Option<&str>) -> laravel::Result<Self> {
        Ok(Self::find_or_create_reporting(name, guard_name).await?.0)
    }

    /// [`find_or_create`](Self::find_or_create), and whether the role was created, as Eloquent's
    /// `wasRecentlyCreated`.
    pub async fn find_or_create_reporting(name: &str, guard_name: Option<&str>) -> laravel::Result<(Self, bool)> {
        let config = config::current();
        let guard = guard_name.map_or_else(|| config.guard.clone(), str::to_owned);

        if let Some(role) = ops::find_role_by_param(RoleParam::Name(name), &guard, None).await? {
            return Ok((role, false));
        }

        let role = insert_role(&config, name.to_owned(), guard, permissions_team_id()).await?;

        Ok((role, true))
    }

    fn subject(&self) -> Subject {
        Subject::Role(self.clone())
    }

    /// Saves the role's name, guard and team, and forgets the cached permissions.
    pub async fn save(&mut self) -> laravel::Result<()> {
        let config = config::current();
        let now = now();
        let mut values = Values::new()
            .set("name", self.name.as_str())
            .set("guard_name", self.guard_name.as_str())
            .set("updated_at", now);

        if config.teams {
            values = values.set(config.teams_key(), self.team_id);
        }

        Self::query().filter(col("id").eq(self.id)).update(values).await?;
        self.updated_at = Some(now);

        registrar::forget_cached_permissions().await?;

        Ok(())
    }

    /// Deletes the role, its permissions and its assignments to models, and forgets the cached
    /// permissions.
    pub async fn delete(self) -> laravel::Result<()> {
        let config = config::current();

        db::table(config.table_names.role_has_permissions.as_str())
            .filter(col(config.pivot_role()).eq(self.id))
            .delete()
            .await?;
        db::table(config.table_names.model_has_roles.as_str())
            .filter(col(config.pivot_role()).eq(self.id))
            .delete()
            .await?;
        Self::query().filter(col("id").eq(self.id)).delete().await?;

        ops::forget_wildcard_permission_index(&self.subject()).await;
        registrar::forget_cached_permissions().await?;

        Ok(())
    }

    /// The role's permissions: `permissions`.
    pub async fn permissions(&self) -> laravel::Result<Vec<Permission>> {
        ops::permissions(&self.subject()).await
    }

    /// The models of type `M` that have the role: `users`.
    pub fn users<M: Model>(&self) -> Builder<M> {
        let config = config::current();

        models_in::<M>(
            db::table(config.table_names.model_has_roles.as_str())
                .select([config.morph_key()])
                .filter(col(config.pivot_role()).eq(self.id) & col("model_type").eq(M::META.morph)),
        )
    }

    /// Gives the role permissions: `givePermissionTo()`.
    pub async fn give_permission_to(&self, permissions: impl IntoPermissions) -> laravel::Result<()> {
        ops::give_permission_to(&self.subject(), permissions.into_permissions(), self.clone()).await
    }

    /// Replaces the role's permissions: `syncPermissions()`.
    pub async fn sync_permissions(&self, permissions: impl IntoPermissions) -> laravel::Result<()> {
        ops::sync_permissions(&self.subject(), permissions.into_permissions(), self.clone()).await
    }

    /// Revokes permissions from the role: `revokePermissionTo()`.
    pub async fn revoke_permission_to(&self, permissions: impl IntoPermissions) -> laravel::Result<()> {
        ops::revoke_permission_to(&self.subject(), permissions.into_permissions(), self.clone()).await
    }

    /// Whether the role has the permission, of the guard when given: `hasPermissionTo()`.
    ///
    /// # Errors
    ///
    /// Fails with [`PermissionDoesNotExist`](crate::PermissionDoesNotExist) for an unknown
    /// permission, and with [`GuardDoesNotMatch`](crate::GuardDoesNotMatch) for a permission of
    /// another guard.
    pub async fn has_permission_to(
        &self,
        permission: impl Into<crate::PermissionRef>,
        guard_name: Option<&str>,
    ) -> laravel::Result<bool> {
        ops::has_permission_to(&self.subject(), &permission.into(), guard_name).await
    }

    /// [`has_permission_to`](Self::has_permission_to), with `false` for an unknown permission:
    /// `checkPermissionTo()`.
    pub async fn check_permission_to(
        &self,
        permission: impl Into<crate::PermissionRef>,
        guard_name: Option<&str>,
    ) -> laravel::Result<bool> {
        ops::check_permission_to(&self.subject(), &permission.into(), guard_name).await
    }

    /// Whether the role has any of the permissions: `hasAnyPermission()`.
    pub async fn has_any_permission(&self, permissions: impl IntoPermissions) -> laravel::Result<bool> {
        let subject = self.subject();

        for permission in permissions.into_permissions().items {
            if ops::check_permission_to(&subject, &permission, None).await? {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Whether the role has all the permissions: `hasAllPermissions()`.
    pub async fn has_all_permissions(&self, permissions: impl IntoPermissions) -> laravel::Result<bool> {
        let subject = self.subject();

        for permission in permissions.into_permissions().items {
            if !ops::check_permission_to(&subject, &permission, None).await? {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Whether the role was given the permission: `hasDirectPermission()`.
    pub async fn has_direct_permission(&self, permission: impl Into<crate::PermissionRef>) -> laravel::Result<bool> {
        ops::has_direct_permission(&self.subject(), &permission.into()).await
    }

    /// The names of the role's permissions: `getPermissionNames()`.
    pub async fn permission_names(&self) -> laravel::Result<Vec<String>> {
        Ok(self.permissions().await?.into_iter().map(|p| p.name).collect())
    }

    /// The role's permissions: `getAllPermissions()`.
    pub async fn all_permissions(&self) -> laravel::Result<Vec<Permission>> {
        ops::all_permissions(&self.subject()).await
    }

    /// Assigns the role to models of type `M` by their keys, keeping existing assignments:
    /// `assignToModels()`.
    pub async fn assign_to_models<M: Model>(&self, keys: impl IntoIterator<Item = M::Key>) -> laravel::Result<()> {
        let config = config::current();
        let keys = unique(keys);
        let table = config.table_names.model_has_roles.as_str();

        let existing: Vec<String> = db::table(table)
            .select([config.morph_key()])
            .filter(col(config.pivot_role()).eq(self.id) & col("model_type").eq(M::META.morph))
            .get::<(M::Key,)>()
            .await?
            .into_iter()
            .map(|(key,)| key.to_string())
            .collect();

        let rows: Vec<Values> = keys
            .into_iter()
            .filter(|key| !existing.contains(&key.to_string()))
            .map(|key| assignment_row::<M>(&config, self.id, key))
            .collect();

        if !rows.is_empty() {
            db::table(table).insert(rows).await?;
        }

        Ok(())
    }

    /// Removes the role from models of type `M` by their keys: `removeFromModels()`.
    pub async fn remove_from_models<M: Model>(&self, keys: impl IntoIterator<Item = M::Key>) -> laravel::Result<()> {
        let config = config::current();
        let keys: Vec<_> = unique(keys).into_iter().map(IntoExpr::into_expr).collect();

        if keys.is_empty() {
            return Ok(());
        }

        db::table(config.table_names.model_has_roles.as_str())
            .filter(
                col(config.pivot_role()).eq(self.id)
                    & col("model_type").eq(M::META.morph)
                    & col(config.morph_key()).is_in(keys),
            )
            .delete()
            .await?;

        Ok(())
    }

    /// Removes the role from every model, then assigns it to models of type `M` by their keys:
    /// `syncModels()`.
    pub async fn sync_models<M: Model>(&self, keys: impl IntoIterator<Item = M::Key>) -> laravel::Result<()> {
        let config = config::current();
        let table = config.table_names.model_has_roles.as_str();

        db::table(table)
            .filter(col(config.pivot_role()).eq(self.id))
            .delete()
            .await?;

        let rows: Vec<Values> = unique(keys)
            .into_iter()
            .map(|key| assignment_row::<M>(&config, self.id, key))
            .collect();

        if !rows.is_empty() {
            db::table(table).insert(rows).await?;
        }

        Ok(())
    }
}

/// The keys, each once, in order.
fn unique<K: ModelKey>(keys: impl IntoIterator<Item = K>) -> Vec<K> {
    let mut unique: Vec<K> = Vec::new();

    for key in keys {
        if !unique.contains(&key) {
            unique.push(key);
        }
    }

    unique
}

fn assignment_row<M: Model>(config: &PermissionConfig, role_id: i64, key: M::Key) -> Values {
    let row = Values::new()
        .set(config.pivot_role(), role_id)
        .set("model_type", M::META.morph)
        .set(config.morph_key(), key.into_expr());

    if config.teams {
        row.set(config.teams_key(), permissions_team_id())
    } else {
        row
    }
}

// --- Permission -----------------------------------------------------------------------------------

/// A pending `Permission::create(..)`: await it to insert the permission.
#[must_use = "await the create to insert the permission"]
pub struct PermissionCreate {
    name: String,
    guard_name: Option<String>,
}

impl PermissionCreate {
    /// The guard the permission belongs to. Defaults to the default guard.
    pub fn guard(mut self, guard_name: impl Into<String>) -> Self {
        self.guard_name = Some(guard_name.into());
        self
    }
}

impl IntoFuture for PermissionCreate {
    type Output = laravel::Result<Permission>;
    type IntoFuture = BoxFuture<'static, Permission>;

    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            let config = config::current();
            let guard = self.guard_name.unwrap_or_else(|| config.guard.clone());

            if registrar::permissions().await?.by_name(&self.name, &guard).is_some() {
                return Err(PermissionAlreadyExists { name: self.name, guard }.into());
            }

            insert_permission(&config, self.name, guard).await
        })
    }
}

/// Inserts a permission, and forgets the cached permissions as `RefreshesPermissionCache` does.
async fn insert_permission(config: &PermissionConfig, name: String, guard: String) -> laravel::Result<Permission> {
    let now = now();
    let values = Values::new()
        .set("name", name.as_str())
        .set("guard_name", guard.as_str())
        .set("created_at", now)
        .set("updated_at", now);

    let id = db::table(config.table_names.permissions.as_str())
        .insert_get_id(values, "id")
        .await?;

    registrar::forget_cached_permissions().await?;

    Ok(Permission {
        id,
        name,
        guard_name: guard,
        created_at: Some(now),
        updated_at: Some(now),
    })
}

impl Permission {
    /// Starts creating a permission: `Permission::create(['name' => ..])`. Fails with
    /// [`PermissionAlreadyExists`] when the guard already has the name.
    ///
    /// ```ignore
    /// let permission = Permission::create("edit articles").await?;
    /// let permission = Permission::create("edit articles").guard("api").await?;
    /// ```
    pub fn create(name: impl Into<String>) -> PermissionCreate {
        PermissionCreate {
            name: name.into(),
            guard_name: None,
        }
    }

    /// A query of the permissions table.
    pub fn query() -> Builder {
        db::table(config::current().table_names.permissions.as_str())
    }

    /// Every permission, from the permission cache.
    pub async fn all() -> laravel::Result<Vec<Self>> {
        Ok(registrar::permissions().await?.all().to_vec())
    }

    /// Finds a permission by name for the guard (the default guard when `None`), from the
    /// permission cache: `findByName()`.
    ///
    /// # Errors
    ///
    /// Fails with [`PermissionDoesNotExist`](crate::PermissionDoesNotExist) when there is none.
    pub async fn find_by_name(name: &str, guard_name: Option<&str>) -> laravel::Result<Self> {
        ops::find_permission_by_name(name, guard_name).await
    }

    /// Finds a permission by key for the guard (the default guard when `None`), from the
    /// permission cache: `findById()`.
    ///
    /// # Errors
    ///
    /// Fails with [`PermissionDoesNotExist`](crate::PermissionDoesNotExist) when there is none.
    pub async fn find_by_id(id: i64, guard_name: Option<&str>) -> laravel::Result<Self> {
        ops::find_permission_by_id(id, guard_name).await
    }

    /// Finds a permission by name for the guard, or creates it: `findOrCreate()`.
    pub async fn find_or_create(name: &str, guard_name: Option<&str>) -> laravel::Result<Self> {
        Ok(Self::find_or_create_reporting(name, guard_name).await?.0)
    }

    /// [`find_or_create`](Self::find_or_create), and whether the permission was created, as
    /// Eloquent's `wasRecentlyCreated`.
    pub async fn find_or_create_reporting(name: &str, guard_name: Option<&str>) -> laravel::Result<(Self, bool)> {
        let config = config::current();
        let guard = guard_name.map_or_else(|| config.guard.clone(), str::to_owned);

        if let Some(permission) = registrar::permissions().await?.by_name(name, &guard) {
            return Ok((permission.clone(), false));
        }

        Ok((insert_permission(&config, name.to_owned(), guard).await?, true))
    }

    fn subject(&self) -> Subject {
        Subject::Permission(self.clone())
    }

    /// Saves the permission's name and guard, and forgets the cached permissions.
    pub async fn save(&mut self) -> laravel::Result<()> {
        let now = now();
        let values = Values::new()
            .set("name", self.name.as_str())
            .set("guard_name", self.guard_name.as_str())
            .set("updated_at", now);

        Self::query().filter(col("id").eq(self.id)).update(values).await?;
        self.updated_at = Some(now);

        registrar::forget_cached_permissions().await?;

        Ok(())
    }

    /// Deletes the permission, its roles and its models, and forgets the cached permissions.
    pub async fn delete(self) -> laravel::Result<()> {
        let config = config::current();

        db::table(config.table_names.role_has_permissions.as_str())
            .filter(col(config.pivot_permission()).eq(self.id))
            .delete()
            .await?;
        db::table(config.table_names.model_has_permissions.as_str())
            .filter(col(config.pivot_permission()).eq(self.id))
            .delete()
            .await?;
        Self::query().filter(col("id").eq(self.id)).delete().await?;

        registrar::forget_cached_permissions().await?;

        Ok(())
    }

    /// The roles that have the permission: `roles`.
    pub async fn roles(&self) -> laravel::Result<Vec<Role>> {
        ops::roles(&self.subject()).await
    }

    /// The models of type `M` that were given the permission directly: `users`.
    pub fn users<M: Model>(&self) -> Builder<M> {
        let config = config::current();

        models_in::<M>(
            db::table(config.table_names.model_has_permissions.as_str())
                .select([config.morph_key()])
                .filter(col(config.pivot_permission()).eq(self.id) & col("model_type").eq(M::META.morph)),
        )
    }

    /// Gives the permission to roles: `assignRole()`.
    pub async fn assign_role(&self, roles: impl IntoRoles) -> laravel::Result<()> {
        ops::assign_role(&self.subject(), roles.into_roles(), self.clone()).await
    }

    /// Takes the permission from roles: `removeRole()`.
    pub async fn remove_role(&self, roles: impl IntoRoles) -> laravel::Result<()> {
        ops::remove_role(&self.subject(), roles.into_roles(), self.clone()).await
    }

    /// Replaces the roles that have the permission: `syncRoles()`.
    pub async fn sync_roles(&self, roles: impl IntoRoles) -> laravel::Result<()> {
        ops::sync_roles(&self.subject(), roles.into_roles(), self.clone()).await
    }

    /// Whether one of the roles has the permission: `hasRole()`.
    pub async fn has_role(&self, roles: impl IntoRoles, guard_name: Option<&str>) -> laravel::Result<bool> {
        let roles = roles.into_roles();
        Ok(ops::has_role_in(&self.roles().await?, &roles, guard_name))
    }

    /// The names of the roles that have the permission: `getRoleNames()`.
    pub async fn role_names(&self) -> laravel::Result<Vec<String>> {
        Ok(self.roles().await?.into_iter().map(|role| role.name).collect())
    }
}

/// A condition that matches nothing, for `teams()` without teams.
pub(crate) fn nothing() -> Condition {
    db::any(Vec::<Condition>::new())
}
