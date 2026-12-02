//! Permission checks through Laravel's authorization: what `PermissionRegistrar::registerPermissions()`
//! does when it registers a `Gate::before` callback.
//!
//! Laravel Rust has no string-keyed `Gate`: abilities are policy methods. The package adds
//! [`permission_to`], an ability that `can` and `authorize` accept next to policy methods, and
//! [`Gate`], which holds the `before` callbacks that run for those checks, such as a super admin
//! who is allowed everything.

use std::any::{Any, TypeId};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::auth::{Ability, Access};

use crate::config;
use crate::ops;
use crate::refs::PermissionRef;
use crate::traits::{HasPermissions, subject};

type BeforeFuture = Pin<Box<dyn Future<Output = laravel::Result<Option<bool>>> + Send>>;
type BeforeHook = Arc<dyn Fn(&(dyn Any + Send + Sync), String) -> BeforeFuture + Send + Sync>;

/// The `before` callbacks of permission checks: `Gate::before()`.
///
/// Register them on the service provider:
///
/// ```ignore
/// PermissionServiceProvider::new()
///     .model::<User>()
///     .before(async |user: User, _ability: String| {
///         Ok(user.has_role("Super Admin", None).await?.then_some(true))
///     })
/// ```
#[derive(Clone, Default)]
pub struct Gate {
    before: Vec<(TypeId, BeforeHook)>,
}

impl Gate {
    /// Adds a callback that runs before each permission check of a `U`. Returning `Some(true)`
    /// allows the check, `Some(false)` denies it, and `None` leaves it to the next callback.
    pub fn before<U, F, Fut>(&mut self, callback: F) -> &mut Self
    where
        U: Clone + Send + Sync + 'static,
        F: Fn(U, String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<bool>>> + Send + 'static,
    {
        let callback = Arc::new(callback);
        let hook: BeforeHook = Arc::new(move |user, ability| {
            let callback = Arc::clone(&callback);
            let user = user.downcast_ref::<U>().cloned();

            Box::pin(async move {
                match user {
                    Some(user) => callback(user, ability).await,
                    None => Ok(None),
                }
            })
        });

        self.before.push((TypeId::of::<U>(), hook));
        self
    }

    async fn run_before<U: Send + Sync + 'static>(&self, user: &U, ability: &str) -> laravel::Result<Option<bool>> {
        for (type_id, hook) in &self.before {
            if *type_id != TypeId::of::<U>() {
                continue;
            }

            if let Some(allowed) = hook(user, ability.to_owned()).await? {
                return Ok(Some(allowed));
            }
        }

        Ok(None)
    }
}

/// Whether the user may perform the ability, as `$user->can('edit articles')` asks the `Gate`:
/// the package's own check, which allows a permission the user has, then the
/// [`before`](Gate::before) callbacks.
///
/// `guard_name` is the guard PHP takes from the check's first argument, as in
/// `$user->can('edit articles', 'api')`.
pub async fn allows<U: HasPermissions>(user: &U, ability: &str, guard_name: Option<&str>) -> laravel::Result<bool> {
    if config::current().register_permission_check_method
        && ops::check_permission_to(&subject(user), &PermissionRef::Name(ability.to_owned()), guard_name).await?
    {
        return Ok(true);
    }

    if let Ok(gate) = laravel::resolve::<Gate>().await
        && let Some(allowed) = gate.run_before(user, ability).await?
    {
        return Ok(allowed);
    }

    Ok(false)
}

/// Whether the user may perform any of the abilities: `$user->canAny()`.
pub async fn allows_any<U: HasPermissions>(user: &U, abilities: &[String]) -> laravel::Result<bool> {
    for ability in abilities {
        if allows(user, ability, None).await? {
            return Ok(true);
        }
    }

    Ok(false)
}

/// The ability of having a permission, for Laravel's `can` and `authorize`:
///
/// ```ignore
/// use laravel_permission::permission_to;
///
/// if user.can(permission_to("edit articles"), ()).await? {
///     // ...
/// }
///
/// user.authorize(permission_to("edit articles").guard("api"), ()).await?;
/// ```
///
/// This is `$user->can('edit articles')` in PHP, which the package answers from its `Gate::before`
/// callback.
#[derive(Debug, Clone, Copy)]
pub struct PermissionTo<'a> {
    permission: &'a str,
    guard_name: Option<&'a str>,
}

/// The ability of having `permission`. See [`PermissionTo`].
pub fn permission_to(permission: &str) -> PermissionTo<'_> {
    PermissionTo {
        permission,
        guard_name: None,
    }
}

impl<'a> PermissionTo<'a> {
    /// Checks the permission of this guard.
    #[must_use]
    pub fn guard(mut self, guard_name: &'a str) -> Self {
        self.guard_name = Some(guard_name);
        self
    }
}

/// Tells [`PermissionTo`]'s [`Ability`] implementation apart from policy methods.
#[doc(hidden)]
#[derive(Debug)]
pub enum PermissionCheck {}

impl<U: HasPermissions> Ability<U, (), PermissionCheck> for PermissionTo<'_> {
    async fn check(self, user: Option<&U>, _args: ()) -> laravel::Result<Access> {
        let Some(user) = user else {
            return Ok(false.into());
        };

        Ok(allows(user, self.permission, self.guard_name).await?.into())
    }
}
