//! The work behind `HasRoles`, `HasPermissions`, `Role` and `Permission`, shared by the
//! application's models and the package's own records.

use std::collections::HashSet;
use std::sync::Arc;

use laravel::db::{self, Builder, Condition, Expr, IntoExpr, Values, col};
use laravel::model::Model;

use crate::config::{self, PermissionConfig};
use crate::error::{GuardDoesNotMatch, PermissionDoesNotExist, RoleDoesNotExist};
use crate::events::{PermissionAttached, PermissionDetached, RoleAttached, RoleDetached};
use crate::models::{Permission, Role};
use crate::refs::{PermissionList, PermissionRef, RoleList, RoleRef, convert_pipe_to_array};
use crate::registrar;
use crate::team::{TeamId, permissions_team_id};

/// Who roles and permissions belong to: one of the application's models, a role, or a
/// permission.
#[derive(Clone, Debug)]
pub(crate) enum Subject {
    /// A row of one of the application's models, such as a user.
    Model {
        morph: &'static str,
        key: Expr,
        key_text: String,
        guards: Vec<String>,
    },
    /// A role, which has permissions.
    Role(Role),
    /// A permission, which has roles.
    Permission(Permission),
}

impl Subject {
    pub(crate) fn of<M: Model>(model: &M, guards: Vec<String>) -> Self {
        let key = M::META.key.get(model);

        Self::Model {
            morph: M::META.morph,
            key: key.clone().into_expr(),
            key_text: key.to_string(),
            guards,
        }
    }

    /// `Guard::getNames()`.
    pub(crate) fn guard_names(&self) -> Vec<String> {
        match self {
            Self::Model { guards, .. } => guards.clone(),
            Self::Role(role) => vec![role.guard_name.clone()],
            Self::Permission(permission) => vec![permission.guard_name.clone()],
        }
    }

    /// `Guard::getDefaultName()`.
    pub(crate) fn default_guard_name(&self) -> String {
        default_guard_name(&self.guard_names())
    }

    /// The prefix of the subject's wildcard indexes.
    fn wildcard_key(&self) -> String {
        match self {
            Self::Model { morph, key_text, .. } => format!("model|{morph}|{key_text}|"),
            Self::Role(role) => format!("role|{}|", role.id),
            Self::Permission(permission) => format!("permission|{}|", permission.id),
        }
    }
}

/// `Guard::getDefaultName()` for a model with these guard names.
pub(crate) fn default_guard_name(names: &[String]) -> String {
    let default = config::current().guard;

    if names.contains(&default) {
        return default;
    }

    names.first().cloned().unwrap_or(default)
}

fn qualified(table: &str, column: &str) -> String {
    format!("{table}.{column}")
}

// --- Finding roles and permissions ---------------------------------------------------------------

/// `Permission::findByName()`.
pub(crate) async fn find_permission_by_name(name: &str, guard: Option<&str>) -> laravel::Result<Permission> {
    let guard = guard.map_or_else(|| config::current().guard, str::to_owned);
    let loaded = registrar::permissions().await?;

    loaded.by_name(name, &guard).cloned().ok_or_else(|| {
        PermissionDoesNotExist::Named {
            name: name.to_owned(),
            guard,
        }
        .into()
    })
}

/// `Permission::findById()`.
pub(crate) async fn find_permission_by_id(id: i64, guard: Option<&str>) -> laravel::Result<Permission> {
    let guard = guard.map_or_else(|| config::current().guard, str::to_owned);
    let loaded = registrar::permissions().await?;

    loaded
        .by_id(id, &guard)
        .cloned()
        .ok_or_else(|| PermissionDoesNotExist::WithId { id, guard }.into())
}

/// What `Role::findByParam()` looks a role up by.
pub(crate) enum RoleParam<'a> {
    Name(&'a str),
    Id(i64),
}

/// `Role::findByParam()`: the role with the name or ID for the guard, which with teams belongs to
/// no team or to `team` (by default the current team).
pub(crate) async fn find_role_by_param(
    param: RoleParam<'_>,
    guard: &str,
    team: Option<Option<TeamId>>,
) -> laravel::Result<Option<Role>> {
    let config = config::current();
    let mut query = db::table(config.table_names.roles.as_str());

    if config.teams {
        let team = team.unwrap_or_else(permissions_team_id);
        query = query.filter(col(config.teams_key()).is_null() | col(config.teams_key()).eq(team));
    }

    query = match param {
        RoleParam::Name(name) => query.filter(col("name").eq(name)),
        RoleParam::Id(id) => query.filter(col("id").eq(id)),
    };

    query.filter(col("guard_name").eq(guard)).first().await
}

/// `Role::findByName()`.
pub(crate) async fn find_role_by_name(name: &str, guard: Option<&str>) -> laravel::Result<Role> {
    let guard = guard.map_or_else(|| config::current().guard, str::to_owned);

    find_role_by_param(RoleParam::Name(name), &guard, None)
        .await?
        .ok_or_else(|| {
            RoleDoesNotExist::Named {
                name: name.to_owned(),
                guard,
            }
            .into()
        })
}

/// `Role::findById()`.
pub(crate) async fn find_role_by_id(id: i64, guard: Option<&str>) -> laravel::Result<Role> {
    let guard = guard.map_or_else(|| config::current().guard, str::to_owned);

    find_role_by_param(RoleParam::Id(id), &guard, None)
        .await?
        .ok_or_else(|| RoleDoesNotExist::WithId { id, guard }.into())
}

/// `getStoredRole()`.
async fn stored_role(subject: &Subject, role: &RoleRef) -> laravel::Result<Role> {
    let guard = subject.default_guard_name();

    match role {
        RoleRef::Id(id) => find_role_by_id(*id, Some(&guard)).await,
        RoleRef::Name(name) => find_role_by_name(name, Some(&guard)).await,
        RoleRef::Model(role) => Ok(role.clone()),
    }
}

/// `getStoredPermission()` for one permission.
async fn stored_permission(subject: &Subject, permission: &PermissionRef) -> laravel::Result<Permission> {
    let guard = subject.default_guard_name();

    match permission {
        PermissionRef::Id(id) => find_permission_by_id(*id, Some(&guard)).await,
        PermissionRef::Name(name) => find_permission_by_name(name, Some(&guard)).await,
        PermissionRef::Model(permission) => Ok(permission.clone()),
    }
}

/// `ensureModelSharesGuard()`.
fn ensure_shares_guard(subject: &Subject, guard_name: &str) -> laravel::Result<()> {
    let names = subject.guard_names();

    if names.iter().any(|name| name == guard_name) {
        return Ok(());
    }

    Err(GuardDoesNotMatch {
        given: guard_name.to_owned(),
        expected: names,
    }
    .into())
}

/// `collectRoles()`: the keys of the roles, each checked against the subject's guards.
async fn collect_roles(subject: &Subject, roles: &RoleList) -> laravel::Result<Vec<i64>> {
    let mut ids = Vec::new();

    for role in roles.items.iter().filter(|role| !role.is_blank()) {
        let role = stored_role(subject, role).await?;

        if !ids.contains(&role.id) {
            ensure_shares_guard(subject, &role.guard_name)?;
            ids.push(role.id);
        }
    }

    Ok(ids)
}

/// `collectPermissions()`: the keys of the permissions, each checked against the subject's
/// guards.
async fn collect_permissions(subject: &Subject, permissions: &PermissionList) -> laravel::Result<Vec<i64>> {
    let mut ids = Vec::new();

    for permission in permissions.items.iter().filter(|permission| !permission.is_blank()) {
        let permission = stored_permission(subject, permission).await?;

        if !ids.contains(&permission.id) {
            ensure_shares_guard(subject, &permission.guard_name)?;
            ids.push(permission.id);
        }
    }

    Ok(ids)
}

// --- Relations ----------------------------------------------------------------------------------

/// The pivot rows of a model's roles, scoped to the current team when teams are enabled.
fn model_roles_pivot(config: &PermissionConfig, morph: &str, key: &Expr) -> Condition {
    let pivot = &config.table_names.model_has_roles;
    let mut condition =
        col(qualified(pivot, "model_type")).eq(morph) & col(qualified(pivot, config.morph_key())).eq(key.clone());

    if config.teams {
        let team = permissions_team_id();
        let roles = &config.table_names.roles;

        condition = condition
            & col(qualified(pivot, config.teams_key())).eq(team)
            & (col(qualified(roles, config.teams_key())).is_null()
                | col(qualified(roles, config.teams_key())).eq(team));
    }

    condition
}

/// The pivot rows of a model's direct permissions, scoped to the current team when teams are
/// enabled.
fn model_permissions_pivot(config: &PermissionConfig, morph: &str, key: &Expr) -> Condition {
    let pivot = &config.table_names.model_has_permissions;
    let mut condition =
        col(qualified(pivot, "model_type")).eq(morph) & col(qualified(pivot, config.morph_key())).eq(key.clone());

    if config.teams {
        condition &= col(qualified(pivot, config.teams_key())).eq(permissions_team_id());
    }

    condition
}

/// A query of the roles table joined with `pivot` on its role column.
fn roles_through(config: &PermissionConfig, pivot: &str) -> Builder {
    let roles = &config.table_names.roles;

    db::table(roles.as_str())
        .join(
            pivot,
            col(qualified(roles, "id")).eq(col(qualified(pivot, config.pivot_role()))),
        )
        .select([format!("{roles}.*")])
        .order_by(qualified(roles, "id"))
}

/// A query of the permissions table joined with `pivot` on its permission column.
fn permissions_through(config: &PermissionConfig, pivot: &str) -> Builder {
    let permissions = &config.table_names.permissions;

    db::table(permissions.as_str())
        .join(
            pivot,
            col(qualified(permissions, "id")).eq(col(qualified(pivot, config.pivot_permission()))),
        )
        .select([format!("{permissions}.*")])
        .order_by(qualified(permissions, "id"))
}

/// The subject's roles: `roles`.
pub(crate) async fn roles(subject: &Subject) -> laravel::Result<Vec<Role>> {
    let config = config::current();

    match subject {
        Subject::Model { morph, key, .. } => {
            let pivot = &config.table_names.model_has_roles;
            roles_through(&config, pivot)
                .filter(model_roles_pivot(&config, morph, key))
                .get()
                .await
        }
        Subject::Permission(permission) => {
            let pivot = &config.table_names.role_has_permissions;
            roles_through(&config, pivot)
                .filter(col(qualified(pivot, config.pivot_permission())).eq(permission.id))
                .get()
                .await
        }
        Subject::Role(_) => Ok(Vec::new()),
    }
}

/// The subject's direct permissions: `permissions`.
pub(crate) async fn permissions(subject: &Subject) -> laravel::Result<Vec<Permission>> {
    let config = config::current();

    match subject {
        Subject::Model { morph, key, .. } => {
            let pivot = &config.table_names.model_has_permissions;
            permissions_through(&config, pivot)
                .filter(model_permissions_pivot(&config, morph, key))
                .get()
                .await
        }
        Subject::Role(role) => {
            let pivot = &config.table_names.role_has_permissions;
            permissions_through(&config, pivot)
                .filter(col(qualified(pivot, config.pivot_role())).eq(role.id))
                .get()
                .await
        }
        Subject::Permission(_) => Ok(Vec::new()),
    }
}

/// Adds pivot rows for the roles.
async fn attach_roles(config: &PermissionConfig, subject: &Subject, ids: &[i64]) -> laravel::Result<()> {
    if ids.is_empty() {
        return Ok(());
    }

    let (table, rows): (&str, Vec<Values>) = match subject {
        Subject::Model { morph, key, .. } => {
            let team = permissions_team_id();
            let rows = ids
                .iter()
                .map(|id| {
                    let row = Values::new()
                        .set(config.pivot_role(), *id)
                        .set("model_type", *morph)
                        .set(config.morph_key(), key.clone());

                    if config.teams {
                        row.set(config.teams_key(), team)
                    } else {
                        row
                    }
                })
                .collect();

            (&config.table_names.model_has_roles, rows)
        }
        Subject::Permission(permission) => {
            let rows = ids
                .iter()
                .map(|id| {
                    Values::new()
                        .set(config.pivot_permission(), permission.id)
                        .set(config.pivot_role(), *id)
                })
                .collect();

            (&config.table_names.role_has_permissions, rows)
        }
        Subject::Role(_) => return Ok(()),
    };

    db::table(table).insert(rows).await?;

    Ok(())
}

/// Removes the pivot rows of the roles, or of every role: `detachRoles()`.
async fn detach_roles(config: &PermissionConfig, subject: &Subject, ids: Option<&[i64]>) -> laravel::Result<u64> {
    if ids.is_some_and(<[i64]>::is_empty) {
        return Ok(0);
    }

    let query = match subject {
        Subject::Model { morph, key, .. } => {
            let mut query = db::table(config.table_names.model_has_roles.as_str())
                .filter(col("model_type").eq(*morph) & col(config.morph_key()).eq(key.clone()));

            if config.teams {
                query = query.filter(col(config.teams_key()).eq(permissions_team_id()));
            }

            query
        }
        Subject::Permission(permission) => db::table(config.table_names.role_has_permissions.as_str())
            .filter(col(config.pivot_permission()).eq(permission.id)),
        Subject::Role(_) => return Ok(0),
    };

    let query = match ids {
        Some(ids) => query.filter(col(config.pivot_role()).is_in(ids)),
        None => query,
    };

    query.delete().await
}

/// Adds pivot rows for the permissions.
async fn attach_permissions(config: &PermissionConfig, subject: &Subject, ids: &[i64]) -> laravel::Result<()> {
    if ids.is_empty() {
        return Ok(());
    }

    let (table, rows): (&str, Vec<Values>) = match subject {
        Subject::Model { morph, key, .. } => {
            let team = permissions_team_id();
            let rows = ids
                .iter()
                .map(|id| {
                    let row = Values::new()
                        .set(config.pivot_permission(), *id)
                        .set("model_type", *morph)
                        .set(config.morph_key(), key.clone());

                    if config.teams {
                        row.set(config.teams_key(), team)
                    } else {
                        row
                    }
                })
                .collect();

            (&config.table_names.model_has_permissions, rows)
        }
        Subject::Role(role) => {
            let rows = ids
                .iter()
                .map(|id| {
                    Values::new()
                        .set(config.pivot_permission(), *id)
                        .set(config.pivot_role(), role.id)
                })
                .collect();

            (&config.table_names.role_has_permissions, rows)
        }
        Subject::Permission(_) => return Ok(()),
    };

    db::table(table).insert(rows).await?;

    Ok(())
}

/// Removes the pivot rows of the permissions, or of every permission: `detachPermissions()`.
async fn detach_permissions(config: &PermissionConfig, subject: &Subject, ids: Option<&[i64]>) -> laravel::Result<u64> {
    if ids.is_some_and(<[i64]>::is_empty) {
        return Ok(0);
    }

    let query = match subject {
        Subject::Model { morph, key, .. } => {
            let mut query = db::table(config.table_names.model_has_permissions.as_str())
                .filter(col("model_type").eq(*morph) & col(config.morph_key()).eq(key.clone()));

            if config.teams {
                query = query.filter(col(config.teams_key()).eq(permissions_team_id()));
            }

            query
        }
        Subject::Role(role) => {
            db::table(config.table_names.role_has_permissions.as_str()).filter(col(config.pivot_role()).eq(role.id))
        }
        Subject::Permission(_) => return Ok(0),
    };

    let query = match ids {
        Some(ids) => query.filter(col(config.pivot_permission()).is_in(ids)),
        None => query,
    };

    query.delete().await
}

/// Removes every role and permission of a deleted model, whatever its team: the `deleting`
/// listeners of `HasRoles` and `HasPermissions`.
pub(crate) async fn detach_everything(subject: &Subject) -> laravel::Result<()> {
    let mut config = config::current();
    config.teams = false;

    detach_roles(&config, subject, None).await?;
    detach_permissions(&config, subject, None).await?;
    forget_wildcard_permission_index(subject).await;

    Ok(())
}

// --- Writes -------------------------------------------------------------------------------------

/// `forgetWildcardPermissionIndex()`.
pub(crate) async fn forget_wildcard_permission_index(subject: &Subject) {
    match subject {
        Subject::Role(_) => registrar::forget_wildcard_permission_index(None).await,
        _ => registrar::forget_wildcard_permission_index(Some(&subject.wildcard_key())).await,
    }
}

/// `givePermissionTo()`.
pub(crate) async fn give_permission_to<E>(
    subject: &Subject,
    permissions: PermissionList,
    model: E,
) -> laravel::Result<()>
where
    E: Clone + Send + Sync + 'static,
{
    let config = config::current();
    let ids = collect_permissions(subject, &permissions).await?;
    let current: HashSet<i64> = self::permissions(subject).await?.iter().map(|p| p.id).collect();
    let new: Vec<i64> = ids.iter().copied().filter(|id| !current.contains(id)).collect();

    attach_permissions(&config, subject, &new).await?;

    if matches!(subject, Subject::Role(_)) {
        registrar::forget_cached_permissions().await?;
    }

    if config.events_enabled {
        laravel::event::dispatch(PermissionAttached {
            model,
            permission_ids: ids,
        })
        .await?;
    }

    forget_wildcard_permission_index(subject).await;

    Ok(())
}

/// `syncPermissions()`.
pub(crate) async fn sync_permissions<E>(subject: &Subject, permissions: PermissionList, model: E) -> laravel::Result<()>
where
    E: Clone + Send + Sync + 'static,
{
    let config = config::current();
    collect_permissions(subject, &permissions).await?;

    if config.events_enabled {
        let current = self::permissions(subject).await?;

        if !current.is_empty() {
            let current = PermissionList {
                items: current.into_iter().map(PermissionRef::Model).collect(),
                single: false,
            };
            revoke_permission_to(subject, current, model.clone()).await?;
        }
    } else {
        detach_permissions(&config, subject, None).await?;
    }

    give_permission_to(subject, permissions, model).await
}

/// `revokePermissionTo()`.
pub(crate) async fn revoke_permission_to<E>(
    subject: &Subject,
    permissions: PermissionList,
    model: E,
) -> laravel::Result<()>
where
    E: Clone + Send + Sync + 'static,
{
    let config = config::current();

    let stored: Vec<Permission> = if permissions.single {
        match permissions.items.first() {
            Some(permission) if !permission.is_blank() => vec![stored_permission(subject, permission).await?],
            _ => Vec::new(),
        }
    } else if permissions
        .items
        .iter()
        .all(|permission| matches!(permission, PermissionRef::Model(_)))
    {
        permissions
            .items
            .into_iter()
            .filter_map(|permission| match permission {
                PermissionRef::Model(permission) => Some(permission),
                _ => None,
            })
            .collect()
    } else {
        // An array: PHP looks the names up across the model's guards, skipping unknown names.
        let names: Vec<String> = permissions.items.iter().map(PermissionRef::name_like).collect();

        db::table(config.table_names.permissions.as_str())
            .filter(col("name").is_in(&names) & col("guard_name").is_in(subject.guard_names()))
            .order_by("id")
            .get()
            .await?
    };

    let list = PermissionList {
        items: stored.iter().cloned().map(PermissionRef::Model).collect(),
        single: false,
    };
    let ids = collect_permissions(subject, &list).await?;

    detach_permissions(&config, subject, Some(&ids)).await?;

    if matches!(subject, Subject::Role(_)) {
        registrar::forget_cached_permissions().await?;
    }

    if config.events_enabled {
        laravel::event::dispatch(PermissionDetached {
            model,
            permissions: stored,
        })
        .await?;
    }

    forget_wildcard_permission_index(subject).await;

    Ok(())
}

/// `assignRole()`.
pub(crate) async fn assign_role<E>(subject: &Subject, roles: RoleList, model: E) -> laravel::Result<()>
where
    E: Clone + Send + Sync + 'static,
{
    let config = config::current();
    let ids = collect_roles(subject, &roles).await?;
    let current: HashSet<i64> = self::roles(subject).await?.iter().map(|role| role.id).collect();
    let new: Vec<i64> = ids.iter().copied().filter(|id| !current.contains(id)).collect();

    attach_roles(&config, subject, &new).await?;

    if matches!(subject, Subject::Permission(_)) {
        registrar::forget_cached_permissions().await?;
    }

    forget_wildcard_permission_index(subject).await;

    if config.events_enabled {
        laravel::event::dispatch(RoleAttached { model, role_ids: ids }).await?;
    }

    Ok(())
}

/// `removeRole()`.
pub(crate) async fn remove_role<E>(subject: &Subject, roles: RoleList, model: E) -> laravel::Result<()>
where
    E: Clone + Send + Sync + 'static,
{
    let config = config::current();
    let ids = collect_roles(subject, &roles).await?;

    detach_roles(&config, subject, Some(&ids)).await?;

    if matches!(subject, Subject::Permission(_)) {
        registrar::forget_cached_permissions().await?;
    }

    forget_wildcard_permission_index(subject).await;

    if config.events_enabled {
        laravel::event::dispatch(RoleDetached { model, role_ids: ids }).await?;
    }

    Ok(())
}

/// `syncRoles()`.
pub(crate) async fn sync_roles<E>(subject: &Subject, roles: RoleList, model: E) -> laravel::Result<()>
where
    E: Clone + Send + Sync + 'static,
{
    let config = config::current();
    collect_roles(subject, &roles).await?;

    if config.events_enabled {
        let current = self::roles(subject).await?;

        if !current.is_empty() {
            let current = RoleList {
                items: current.into_iter().map(RoleRef::Model).collect(),
                single: false,
            };
            remove_role(subject, current, model.clone()).await?;
        }
    } else {
        detach_roles(&config, subject, None).await?;
    }

    assign_role(subject, roles, model).await
}

// --- Role checks --------------------------------------------------------------------------------

fn guarded<'a>(roles: &'a [Role], guard: Option<&'a str>) -> impl Iterator<Item = &'a Role> {
    roles
        .iter()
        .filter(move |role| guard.is_none_or(|guard| role.guard_name == guard))
}

/// `hasRole()` against roles already loaded.
pub(crate) fn has_role_in(model_roles: &[Role], roles: &RoleList, guard: Option<&str>) -> bool {
    if !roles.single {
        return roles.items.iter().any(|role| has_one_role(model_roles, role, guard));
    }

    roles
        .items
        .first()
        .is_some_and(|role| has_one_role(model_roles, role, guard))
}

fn has_one_role(model_roles: &[Role], role: &RoleRef, guard: Option<&str>) -> bool {
    match role {
        RoleRef::Name(name) if name.contains('|') => convert_pipe_to_array(name)
            .iter()
            .any(|name| guarded(model_roles, guard).any(|role| role.name == *name)),
        RoleRef::Name(name) => guarded(model_roles, guard).any(|role| role.name == *name),
        RoleRef::Id(id) => guarded(model_roles, guard).any(|role| role.id == *id),
        RoleRef::Model(wanted) => guarded(model_roles, guard).any(|role| role.id == wanted.id),
    }
}

/// `hasAllRoles()` against roles already loaded.
pub(crate) fn has_all_roles_in(model_roles: &[Role], roles: &RoleList, guard: Option<&str>) -> bool {
    let wanted: Vec<String> = match (roles.single, roles.items.first()) {
        (true, Some(RoleRef::Name(name))) if name.contains('|') => convert_pipe_to_array(name),
        (true, Some(role @ (RoleRef::Name(_) | RoleRef::Model(_)))) => {
            return has_one_role(model_roles, role, guard);
        }
        _ => roles.items.iter().map(RoleRef::name_like).collect(),
    };

    let names: Vec<&str> = guarded(model_roles, guard).map(|role| role.name.as_str()).collect();

    wanted.iter().all(|name| names.contains(&name.as_str()))
}

/// `hasExactRoles()` against roles already loaded.
pub(crate) fn has_exact_roles_in(model_roles: &[Role], roles: &RoleList, guard: Option<&str>) -> bool {
    let wanted: Vec<String> = match (roles.single, roles.items.first()) {
        (true, Some(RoleRef::Name(name))) if name.contains('|') => convert_pipe_to_array(name),
        _ => roles.items.iter().map(RoleRef::name_like).collect(),
    };

    let list = RoleList {
        items: wanted.iter().map(|name| RoleRef::Name(name.clone())).collect(),
        single: false,
    };

    model_roles.len() == wanted.len() && has_all_roles_in(model_roles, &list, guard)
}

// --- Permission checks --------------------------------------------------------------------------

/// `filterPermission()`.
pub(crate) async fn filter_permission(
    subject: &Subject,
    permission: &PermissionRef,
    guard: Option<&str>,
) -> laravel::Result<Permission> {
    let guard = guard.map_or_else(|| subject.default_guard_name(), str::to_owned);

    match permission {
        PermissionRef::Id(id) => find_permission_by_id(*id, Some(&guard)).await,
        PermissionRef::Name(name) => find_permission_by_name(name, Some(&guard)).await,
        PermissionRef::Model(permission) => Ok(permission.clone()),
    }
}

/// `hasPermissionTo()`.
pub(crate) async fn has_permission_to(
    subject: &Subject,
    permission: &PermissionRef,
    guard: Option<&str>,
) -> laravel::Result<bool> {
    if config::current().enable_wildcard_permission {
        return has_wildcard_permission(subject, permission, guard).await;
    }

    let permission = filter_permission(subject, permission, guard).await?;

    if let Subject::Role(_) = subject {
        let names = subject.guard_names();

        if !names.contains(&permission.guard_name) {
            return Err(GuardDoesNotMatch {
                given: permission.guard_name,
                expected: guard.map_or(names, |guard| vec![guard.to_owned()]),
            }
            .into());
        }

        return Ok(self::permissions(subject).await?.iter().any(|p| p.id == permission.id));
    }

    Ok(
        has_direct_permission(subject, &PermissionRef::Model(permission.clone())).await?
            || has_permission_via_role(subject, &permission).await?,
    )
}

/// `hasWildcardPermission()`.
async fn has_wildcard_permission(
    subject: &Subject,
    permission: &PermissionRef,
    guard: Option<&str>,
) -> laravel::Result<bool> {
    let mut guard = guard.map_or_else(|| subject.default_guard_name(), str::to_owned);

    let name = match permission {
        PermissionRef::Id(id) => {
            let permission = find_permission_by_id(*id, Some(&guard)).await?;
            guard = permission.guard_name;
            permission.name
        }
        PermissionRef::Model(permission) => {
            guard.clone_from(&permission.guard_name);
            permission.name.clone()
        }
        PermissionRef::Name(name) => name.clone(),
    };

    let wildcard = config::current().wildcard_permission;
    let index = wildcard_index(subject).await?;

    Ok(wildcard.0.implies(&name, &guard, &index))
}

/// `PermissionRegistrar::getWildcardPermissionIndex()`.
async fn wildcard_index(subject: &Subject) -> laravel::Result<Arc<crate::wildcard::WildcardIndex>> {
    let key = format!("{}{:?}", subject.wildcard_key(), permissions_team_id());

    if let Some(index) = registrar::wildcard_index(&key).await {
        return Ok(index);
    }

    let permissions = all_permissions(subject).await?;
    let index = Arc::new(config::current().wildcard_permission.0.index(&permissions)?);
    registrar::remember_wildcard_index(key, Arc::clone(&index)).await;

    Ok(index)
}

/// `checkPermissionTo()`: `hasPermissionTo()`, with `false` for a permission that doesn't exist.
pub(crate) async fn check_permission_to(
    subject: &Subject,
    permission: &PermissionRef,
    guard: Option<&str>,
) -> laravel::Result<bool> {
    match has_permission_to(subject, permission, guard).await {
        Err(error) if error.is::<PermissionDoesNotExist>() => Ok(false),
        result => result,
    }
}

/// `hasPermissionViaRole()`.
async fn has_permission_via_role(subject: &Subject, permission: &Permission) -> laravel::Result<bool> {
    if let Subject::Role(_) = subject {
        return Ok(false);
    }

    let loaded = registrar::permissions().await?;
    let permission_roles = loaded.roles_of(permission.id);
    let model_roles = roles(subject).await?;

    Ok(permission_roles
        .iter()
        .any(|role| model_roles.iter().any(|model_role| model_role.id == role.id)))
}

/// `hasDirectPermission()`.
pub(crate) async fn has_direct_permission(subject: &Subject, permission: &PermissionRef) -> laravel::Result<bool> {
    let permission = filter_permission(subject, permission, None).await?;

    Ok(self::permissions(subject).await?.iter().any(|p| p.id == permission.id))
}

/// `getPermissionsViaRoles()`: the permissions of each of the model's roles, in order of their
/// keys, a permission once for each role that has it.
pub(crate) async fn permissions_via_roles(subject: &Subject) -> laravel::Result<Vec<Permission>> {
    if !matches!(subject, Subject::Model { .. }) {
        return Ok(Vec::new());
    }

    let role_ids: Vec<i64> = roles(subject).await?.iter().map(|role| role.id).collect();

    if role_ids.is_empty() {
        return Ok(Vec::new());
    }

    let config = config::current();
    let pivot = &config.table_names.role_has_permissions;

    permissions_through(&config, pivot)
        .filter(col(qualified(pivot, config.pivot_role())).is_in(&role_ids))
        .get()
        .await
}

/// `getAllPermissions()`: the direct permissions and those through roles, each once, in order of
/// their keys.
pub(crate) async fn all_permissions(subject: &Subject) -> laravel::Result<Vec<Permission>> {
    let mut all = permissions(subject).await?;

    if !matches!(subject, Subject::Permission(_)) {
        for permission in permissions_via_roles(subject).await? {
            if !all.iter().any(|p| p.id == permission.id) {
                all.push(permission);
            }
        }
    }

    all.sort_by_key(|permission| permission.id);

    Ok(all)
}
