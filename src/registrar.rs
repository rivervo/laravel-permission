//! The permission cache: `PermissionRegistrar`.
//!
//! PHP loads every permission with its roles once per request, keeps them on the registrar, and
//! stores them in the cache between requests. Here the loaded permissions live in the context of
//! the current request, job or command, and in the configured cache store between them, in the
//! format PHP stores, so a PHP application and a Rust application can share the cache.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use laravel::cache::{self, Repository};
use laravel::db::{self, AnyRow, FromRow, col};
use laravel::time::Timestamp;

use crate::config::{self, PermissionConfig};
use crate::models::{Permission, Role};
use crate::php::{self, Key, Value};
use crate::wildcard::WildcardIndex;

/// The loaded permissions, with indexes by name and by ID.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    permissions: Vec<Permission>,
    roles: Vec<Vec<Role>>,
    by_name: HashMap<(String, String), usize>,
    by_id: HashMap<(String, i64), usize>,
}

impl Loaded {
    fn new(permissions: Vec<(Permission, Vec<i64>)>, roles: Vec<Role>) -> Self {
        let roles: HashMap<i64, Role> = roles.into_iter().map(|role| (role.id, role)).collect();
        let mut loaded = Self::default();

        for (position, (permission, role_ids)) in permissions.into_iter().enumerate() {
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
                .push(role_ids.iter().filter_map(|id| roles.get(id).cloned()).collect());
            loaded.permissions.push(permission);
        }

        loaded
    }

    /// Hydrates the cached payload as `getHydratedPermissionCollection()` and
    /// `hydrateRolesCache()` do, or `None` when it isn't the payload PHP caches.
    fn from_payload(payload: &Value, config: &PermissionConfig) -> Option<Self> {
        let alias: HashMap<String, String> = payload
            .get("alias")?
            .entries()?
            .iter()
            .map(|(letter, column)| Some((key_name(letter), column.as_str()?.to_owned())))
            .collect::<Option<_>>()?;
        let attributes = |item: &Value| -> Option<HashMap<String, Value>> {
            Some(
                item.entries()?
                    .iter()
                    .map(|(key, value)| {
                        let key = key_name(key);
                        (alias.get(&key).cloned().unwrap_or(key), value.clone())
                    })
                    .collect(),
            )
        };

        let roles = payload
            .get("roles")?
            .entries()?
            .iter()
            .map(|(_, item)| {
                let role = attributes(item)?;

                Some(Role {
                    id: role.get("id")?.as_int()?,
                    team_id: role.get(config.teams_key()).and_then(Value::as_int),
                    name: role.get("name")?.as_str()?.to_owned(),
                    guard_name: role.get("guard_name")?.as_str()?.to_owned(),
                    created_at: None,
                    updated_at: None,
                })
            })
            .collect::<Option<Vec<_>>>()?;

        let permissions = payload
            .get("permissions")?
            .entries()?
            .iter()
            .map(|(_, item)| {
                let role_ids = match item.get("r") {
                    Some(ids) => ids
                        .entries()?
                        .iter()
                        .map(|(_, id)| id.as_int())
                        .collect::<Option<Vec<_>>>()?,
                    None => Vec::new(),
                };
                let permission = attributes(item)?;

                Some((
                    Permission {
                        id: permission.get("id")?.as_int()?,
                        name: permission.get("name")?.as_str()?.to_owned(),
                        guard_name: permission.get("guard_name")?.as_str()?.to_owned(),
                        created_at: None,
                        updated_at: None,
                    },
                    role_ids,
                ))
            })
            .collect::<Option<Vec<_>>>()?;

        Some(Self::new(permissions, roles))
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

fn key_name(key: &Key) -> String {
    match key {
        Key::Int(int) => int.to_string(),
        Key::String(string) => string.clone(),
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
    let store = store(&config)?;

    let cached = match &store {
        Some(store) => read(store, &config.cache.key).await?,
        None => None,
    };
    let cached = cached
        .as_deref()
        .and_then(php::unserialize)
        .and_then(|payload| Loaded::from_payload(&payload, &config));

    let loaded = match cached {
        Some(loaded) => loaded,
        None => {
            let payload = serialized(&config).await?;
            if let Some(store) = &store {
                write(store, &config, php::serialize(&payload)).await?;
            }

            Loaded::from_payload(&payload, &config)
                .ok_or_else(|| laravel::Error::msg("the permission cache payload can't be read back"))?
        }
    };

    let loaded = Arc::new(loaded);
    *lock(&state.permissions) = Some(Arc::clone(&loaded));

    Ok(loaded)
}

/// The Redis connection and the full key of a store that keeps its values in Redis, which stores
/// the payload as PHP's Redis store does.
#[cfg(feature = "redis")]
fn redis_key(store: &Repository, key: &str) -> Option<(String, String)> {
    use laravel::config::cache::{Cache, StoreConfig};

    let config = laravel::config();
    let cache = config.section::<Cache>();

    match cache.stores.get(store.name())? {
        StoreConfig::Redis(redis) => Some((redis.connection.clone(), format!("{}{key}", cache.prefix))),
        _ => None,
    }
}

/// The cached payload. Redis holds the payload itself, as PHP stores it. Other stores hold it as
/// a string value, and a value that isn't a string reads as missing.
async fn read(store: &Repository, key: &str) -> laravel::Result<Option<String>> {
    #[cfg(feature = "redis")]
    if let Some((connection, key)) = redis_key(store, key) {
        use laravel::redis::Commands as _;

        let payload: Option<String> = laravel::redis::connection(&connection)?.get(key).await?;
        return Ok(payload);
    }

    let value: Option<serde_json::Value> = store.get(key).await?;

    Ok(value.and_then(|value| value.as_str().map(ToOwned::to_owned)))
}

async fn write(store: &Repository, config: &PermissionConfig, payload: String) -> laravel::Result<()> {
    let key = &config.cache.key;

    #[cfg(feature = "redis")]
    if let Some((connection, key)) = redis_key(store, key) {
        use laravel::redis::Commands as _;

        let ttl = std::time::Duration::from(config.cache.expiration_time);
        let milliseconds = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1);
        let () = laravel::redis::connection(&connection)?
            .pset_ex(key, payload, milliseconds)
            .await?;
        return Ok(());
    }

    store.put(key, payload, config.cache.expiration_time).await
}

/// Every column of a row, in the table's order. Columns the cache leaves out read as `null`.
struct Attributes(Vec<(String, Value)>);

impl FromRow for Attributes {
    fn from_row(row: &AnyRow) -> laravel::Result<Self> {
        let except = config::current().cache.column_names_except;

        row.column_names()
            .into_iter()
            .enumerate()
            .map(|(index, name)| {
                let value = if except.iter().any(|column| column == name) {
                    Value::Null
                } else {
                    attribute(row, index)?
                };

                Ok((name.to_owned(), value))
            })
            .collect::<laravel::Result<_>>()
            .map(Self)
    }
}

impl Attributes {
    fn id(&self) -> Option<i64> {
        self.0
            .iter()
            .find(|(column, _)| column == "id")
            .and_then(|(_, value)| value.as_int())
    }
}

/// A column's value as PHP's PDO returns it.
fn attribute(row: &AnyRow, index: usize) -> laravel::Result<Value> {
    if let Ok(int) = row.try_get::<Option<i64>>(index) {
        return Ok(int.map_or(Value::Null, Value::Int));
    }
    if let Ok(float) = row.try_get::<Option<f64>>(index) {
        return Ok(float.map_or(Value::Null, Value::Float));
    }
    if let Ok(string) = row.try_get::<Option<String>>(index) {
        return Ok(string.map_or(Value::Null, Value::String));
    }
    if let Ok(bool) = row.try_get::<Option<bool>>(index) {
        return Ok(bool.map_or(Value::Null, Value::Bool));
    }

    let timestamp = row.try_get::<Option<Timestamp>>(index)?;

    Ok(timestamp.map_or(Value::Null, |timestamp| {
        Value::String(timestamp.strftime("%Y-%m-%d %H:%M:%S").to_string())
    }))
}

/// Builds the payload PHP caches: `getSerializedPermissionsForCache()`.
///
/// Column names become the letters of `alias`, the permissions keep the keys of their roles in
/// `r`, and `roles` holds each role once.
async fn serialized(config: &PermissionConfig) -> laravel::Result<Value> {
    let tables = &config.table_names;
    let permissions: Vec<Attributes> = db::table(tables.permissions.as_str()).order_by("id").get().await?;

    let pairs: Vec<(i64, i64)> = db::table(tables.role_has_permissions.as_str())
        .select([config.pivot_permission(), config.pivot_role()])
        .order_by(config.pivot_permission())
        .order_by(config.pivot_role())
        .get()
        .await?;

    let mut role_ids: Vec<i64> = pairs.iter().map(|(_, role)| *role).collect();
    role_ids.sort_unstable();
    role_ids.dedup();

    let roles: HashMap<i64, Attributes> = if role_ids.is_empty() {
        HashMap::new()
    } else {
        db::table(tables.roles.as_str())
            .filter(col("id").is_in(&role_ids))
            .get::<Attributes>()
            .await?
            .into_iter()
            .filter_map(|role| Some((role.id()?, role)))
            .collect()
    };

    let except = &config.cache.column_names_except;
    let mut alias: Vec<(String, String)> = Vec::new();
    let mut cached_roles: Vec<(i64, Value)> = Vec::new();
    let mut items = Vec::with_capacity(permissions.len());

    for permission in &permissions {
        if alias.is_empty() {
            alias_model_fields(&mut alias, permission, except);
        }

        let mut item = aliased(&alias, permission, except);
        let permission_roles: Vec<(i64, &Attributes)> = pairs
            .iter()
            .filter(|(id, _)| Some(*id) == permission.id())
            .filter_map(|(_, role)| Some((*role, roles.get(role)?)))
            .collect();

        if let Some((_, first)) = permission_roles.first() {
            if !alias.iter().any(|(column, _)| column == "roles") {
                alias.push(("roles".into(), "r".into()));
                alias_model_fields(&mut alias, first, except);
            }

            for (id, role) in &permission_roles {
                if !cached_roles.iter().any(|(cached, _)| cached == id) {
                    cached_roles.push((*id, Value::Array(aliased(&alias, role, except))));
                }
            }

            let ids = permission_roles.iter().map(|(id, _)| Value::Int(*id));
            item.push((Key::from("r"), Value::list(ids)));
        }

        items.push(Value::Array(item));
    }

    let alias = alias
        .into_iter()
        .map(|(column, letter)| (Key::from(letter.as_str()), Value::String(column)))
        .collect();

    Ok(Value::Array(vec![
        (Key::from("alias"), Value::Array(alias)),
        (Key::from("permissions"), Value::list(items)),
        (
            Key::from("roles"),
            Value::list(cached_roles.into_iter().map(|(_, role)| role)),
        ),
    ]))
}

/// Gives each new column a letter, `a` to `h` for the first model and `j` to `p` after it:
/// `aliasModelFields()`.
fn alias_model_fields(alias: &mut Vec<(String, String)>, model: &Attributes, except: &[String]) {
    let letters = if alias.is_empty() { 'a'..='h' } else { 'j'..='p' };
    let mut letters = letters.map(String::from);

    for (column, _) in &model.0 {
        if !alias.iter().any(|(aliased, _)| aliased == column) {
            let letter = letters.next().unwrap_or_else(|| column.clone());
            alias.push((column.clone(), letter));
        }
    }

    alias.retain(|(column, _)| !except.contains(column));
}

/// The model's columns, without the excluded ones, keyed by their letters: `aliasedArray()`.
fn aliased(alias: &[(String, String)], model: &Attributes, except: &[String]) -> Vec<(Key, Value)> {
    model
        .0
        .iter()
        .filter(|(column, _)| !except.contains(column))
        .map(|(column, value)| {
            let key = alias
                .iter()
                .find(|(aliased, _)| aliased == column)
                .map_or(column.as_str(), |(_, letter)| letter.as_str());

            (Key::from(key), value.clone())
        })
        .collect()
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
