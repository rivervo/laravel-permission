//! The permission cache: `PermissionRegistrar`.
//!
//! PHP loads every permission with its roles once per request, keeps them on the registrar, and
//! stores them in the cache between requests. Here the loaded permissions live in the context of
//! the current request, job or command, and in the configured cache store between them.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::cache::{self, Repository};
use laravel::db::{self, col};
use serde::{Deserialize, Serialize};

use crate::config::{self, PermissionConfig};
use crate::models::{Permission, Role};
use crate::wildcard::WildcardIndex;

/// What the cache stores: every permission with the keys of its roles, and those roles.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Cached {
    permissions: Vec<CachedPermission>,
    roles: Vec<Role>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedPermission {
    #[serde(flatten)]
    permission: Permission,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    r: Vec<i64>,
}

/// The loaded permissions, with indexes by name and by ID.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    permissions: Vec<Permission>,
    roles: Vec<Vec<Role>>,
    by_name: HashMap<(String, String), usize>,
    by_id: HashMap<(String, i64), usize>,
}

impl Loaded {
    fn new(cached: Cached) -> Self {
        let roles: HashMap<i64, Role> = cached.roles.into_iter().map(|role| (role.id, role)).collect();
        let mut loaded = Self::default();

        for (position, item) in cached.permissions.into_iter().enumerate() {
            let permission = item.permission;
            loaded
                .by_name
                .entry((permission.guard_name.clone(), permission.name.clone()))
                .or_insert(position);
            loaded
                .by_id
                .entry((permission.guard_name.clone(), permission.id))
                .or_insert(position);
            loaded
                .roles
                .push(item.r.iter().filter_map(|id| roles.get(id).cloned()).collect());
            loaded.permissions.push(permission);
        }

        loaded
    }

    /// The permission with the name for the guard.
    pub(crate) fn by_name(&self, name: &str, guard: &str) -> Option<&Permission> {
        self.by_name
            .get(&(guard.to_owned(), name.to_owned()))
            .map(|position| &self.permissions[*position])
    }

    /// The permission with the ID for the guard.
    pub(crate) fn by_id(&self, id: i64, guard: &str) -> Option<&Permission> {
        self.by_id
            .get(&(guard.to_owned(), id))
            .map(|position| &self.permissions[*position])
    }

    /// The roles of a permission, as the cache holds them.
    pub(crate) fn roles_of(&self, permission_id: i64) -> &[Role] {
        self.permissions
            .iter()
            .position(|permission| permission.id == permission_id)
            .map(|position| self.roles[position].as_slice())
            .unwrap_or_default()
    }

    /// Every permission.
    pub(crate) fn all(&self) -> &[Permission] {
        &self.permissions
    }
}

/// What the current request, job or command has loaded.
#[derive(Default)]
struct State {
    permissions: Mutex<Option<Arc<Loaded>>>,
    wildcard: Mutex<HashMap<String, Arc<WildcardIndex>>>,
}

async fn state() -> Arc<State> {
    laravel::once(|| async { Arc::new(State::default()) }).await
}

/// The cache store of `permission.cache.store`, or `None` when the application doesn't define
/// it, which PHP treats as its `array` store.
fn store(config: &PermissionConfig) -> laravel::Result<Option<Repository>> {
    let manager = cache::manager();

    if config.cache.store == "default" {
        return manager.default_store().map(Some);
    }

    if !manager.store_names().contains(&config.cache.store) {
        return Ok(None);
    }

    manager.store(&config.cache.store).map(Some)
}

/// Loads every permission, from the current context, the cache, or the database:
/// `loadPermissions()`.
pub(crate) async fn permissions() -> laravel::Result<Arc<Loaded>> {
    let state = state().await;

    if let Some(loaded) = lock(&state.permissions).clone() {
        return Ok(loaded);
    }

    let config = config::current();

    let cached = match store(&config)? {
        Some(store) => {
            store
                .remember(&config.cache.key, config.cache.expiration_time, || serialized(&config))
                .await?
        }
        None => serialized(&config).await?,
    };

    let loaded = Arc::new(Loaded::new(cached));
    *lock(&state.permissions) = Some(Arc::clone(&loaded));

    Ok(loaded)
}

/// Reads every permission and its roles from the database: `getSerializedPermissionsForCache()`.
async fn serialized(config: &PermissionConfig) -> laravel::Result<Cached> {
    let tables = &config.table_names;
    let permissions: Vec<Permission> = db::table(tables.permissions.as_str()).order_by("id").get().await?;

    let pairs: Vec<(i64, i64)> = db::table(tables.role_has_permissions.as_str())
        .select([config.pivot_permission(), config.pivot_role()])
        .get()
        .await?;

    let mut role_ids: Vec<i64> = pairs.iter().map(|(_, role)| *role).collect();
    role_ids.sort_unstable();
    role_ids.dedup();

    let roles: Vec<Role> = if role_ids.is_empty() {
        Vec::new()
    } else {
        db::table(tables.roles.as_str())
            .filter(col("id").is_in(&role_ids))
            .order_by("id")
            .get()
            .await?
    };

    let permissions = permissions
        .into_iter()
        .map(|permission| {
            let r = pairs
                .iter()
                .filter(|(id, _)| *id == permission.id)
                .map(|(_, role)| *role)
                .collect();

            CachedPermission { permission, r }
        })
        .collect();

    Ok(Cached { permissions, roles })
}

/// Forgets the loaded permissions and the cached ones: `forgetCachedPermissions()`.
///
/// Returns whether the cache store removed the key.
pub async fn forget_cached_permissions() -> laravel::Result<bool> {
    let state = state().await;
    *lock(&state.permissions) = None;
    lock(&state.wildcard).clear();

    let config = config::current();

    match store(&config)? {
        Some(store) => store.forget(&config.cache.key).await,
        None => Ok(true),
    }
}

/// Whether the cache store holds the permissions.
pub(crate) async fn cache_exists() -> laravel::Result<bool> {
    let config = config::current();

    match store(&config)? {
        Some(store) => store.has(&config.cache.key).await,
        None => Ok(false),
    }
}

/// Forgets the loaded permissions of this context only, as `clearPermissionsCollection()` does.
pub async fn clear_permissions_collection() {
    let state = state().await;
    *lock(&state.permissions) = None;
    lock(&state.wildcard).clear();
}

/// The wildcard index a model built in this context, if any.
pub(crate) async fn wildcard_index(key: &str) -> Option<Arc<WildcardIndex>> {
    lock(&state().await.wildcard).get(key).cloned()
}

/// Remembers a model's wildcard index for this context.
pub(crate) async fn remember_wildcard_index(key: String, index: Arc<WildcardIndex>) {
    lock(&state().await.wildcard).insert(key, index);
}

/// Forgets the wildcard indexes whose keys start with the prefix, or every index: `forgetWildcardPermissionIndex()`.
pub(crate) async fn forget_wildcard_permission_index(key: Option<&str>) {
    let state = state().await;
    let mut indexes = lock(&state.wildcard);

    match key {
        Some(prefix) => indexes.retain(|key, _| !key.starts_with(prefix)),
        None => indexes.clear(),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
