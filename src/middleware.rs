//! The `role`, `permission` and `role_or_permission` middleware: `RoleMiddleware`,
//! `PermissionMiddleware` and `RoleOrPermissionMiddleware`.

use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;

use laravel::auth::{Authenticatable, RequestGuard};
use laravel::http::{Middleware, Next, Request, Response};

use crate::error::Unauthorized;
use crate::gate;
use crate::refs::RoleList;
use crate::refs::RoleRef;
use crate::traits::HasRoles;

type UserFuture<'a, U> = Pin<Box<dyn Future<Output = laravel::Result<Option<U>>> + Send + 'a>>;
type FindUser<U> = for<'a> fn(&'a mut Request) -> UserFuture<'a, U>;

/// The names a middleware takes: a string of names separated by `|`, or a list of names.
pub trait IntoNames {
    /// The names, split on `|`.
    fn into_names(self) -> Vec<String>;
}

impl IntoNames for &str {
    fn into_names(self) -> Vec<String> {
        self.split('|').map(str::to_owned).collect()
    }
}

impl IntoNames for String {
    fn into_names(self) -> Vec<String> {
        self.as_str().into_names()
    }
}

impl<T: AsRef<str>, const N: usize> IntoNames for [T; N] {
    fn into_names(self) -> Vec<String> {
        // PHP joins an array with `|` and splits the string again.
        self.iter().flat_map(|name| name.as_ref().into_names()).collect()
    }
}

impl<T: AsRef<str>> IntoNames for Vec<T> {
    fn into_names(self) -> Vec<String> {
        self.iter().flat_map(|name| name.as_ref().into_names()).collect()
    }
}

fn session_user<U: Authenticatable>(request: &mut Request) -> UserFuture<'_, U> {
    Box::pin(request.user::<U>())
}

fn guard_user<G: RequestGuard>(request: &mut Request) -> UserFuture<'_, G::User> {
    Box::pin(async move { laravel::resolve::<G>().await?.user(request).await })
}

macro_rules! middleware {
    ($(#[$doc:meta])* $name:ident, $function:ident, $what:literal) => {
        $(#[$doc])*
        pub struct $name<U> {
            names: Vec<String>,
            find_user: FindUser<U>,
            user: PhantomData<fn() -> U>,
        }

        impl<U: HasRoles + Authenticatable> $name<U> {
            #[doc = concat!("Requires any of the ", $what, ", given as `\"a|b\"` or `[\"a\", \"b\"]`: `", stringify!($name), "::using()`.")]
            pub fn using(names: impl IntoNames) -> Self {
                Self {
                    names: names.into_names(),
                    find_user: session_user::<U>,
                    user: PhantomData,
                }
            }

            /// Finds the user through the request guard `G` instead of the session guard: the
            /// middleware's `$guard` argument.
            #[must_use]
            pub fn via<G: RequestGuard<User = U>>(mut self) -> Self {
                self.find_user = guard_user::<G>;
                self
            }

            /// The names the middleware requires.
            pub fn names(&self) -> &[String] {
                &self.names
            }

            async fn user(&self, request: &mut Request) -> laravel::Result<U> {
                match (self.find_user)(request).await? {
                    Some(user) => Ok(user),
                    None => Err(Unauthorized::not_logged_in().into()),
                }
            }
        }

        impl<U> Clone for $name<U> {
            fn clone(&self) -> Self {
                Self {
                    names: self.names.clone(),
                    find_user: self.find_user,
                    user: PhantomData,
                }
            }
        }

        #[doc = concat!("Shorthand for [`", stringify!($name), "::using`]: `->", stringify!($function), "()` on a route in PHP.")]
        pub fn $function<U: HasRoles + Authenticatable>(names: impl IntoNames) -> $name<U> {
            $name::using(names)
        }
    };
}

middleware!(
    /// Lets the request through when the user has any of the roles: the `role` middleware.
    ///
    /// ```ignore
    /// use laravel_permission::middleware::role;
    ///
    /// route.get("/admin", admin::show).middleware(role::<User>("admin|editor"));
    /// ```
    ///
    /// Guests get a `403` [`Unauthorized`] error, and so do users without the roles.
    RoleMiddleware,
    role,
    "roles"
);

middleware!(
    /// Lets the request through when the user may perform any of the permissions, as
    /// [`allows_any`](crate::allows_any) decides: the `permission` middleware.
    ///
    /// ```ignore
    /// use laravel_permission::middleware::permission;
    ///
    /// route.get("/articles/new", articles::create).middleware(permission::<User>("publish articles"));
    /// ```
    ///
    /// Chain several to require all of them, as PHP's `canAll()` route macro does.
    PermissionMiddleware,
    permission,
    "permissions"
);

middleware!(
    /// Lets the request through when the user may perform any of the permissions or has any of
    /// the roles: the `role_or_permission` middleware.
    RoleOrPermissionMiddleware,
    role_or_permission,
    "roles or permissions"
);

impl<U: HasRoles + Authenticatable> Middleware for RoleMiddleware<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let user = self.user(&mut request).await?;
        let roles = roles(&self.names);

        if !user.has_any_role(roles).await? {
            return Err(Unauthorized::for_roles(self.names.clone()).into());
        }

        Ok(next.run(request).await)
    }
}

impl<U: HasRoles + Authenticatable> Middleware for PermissionMiddleware<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let user = self.user(&mut request).await?;

        if !gate::allows_any(&user, &self.names).await? {
            return Err(Unauthorized::for_permissions(self.names.clone()).into());
        }

        Ok(next.run(request).await)
    }
}

impl<U: HasRoles + Authenticatable> Middleware for RoleOrPermissionMiddleware<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let user = self.user(&mut request).await?;

        if !gate::allows_any(&user, &self.names).await? && !user.has_any_role(roles(&self.names)).await? {
            return Err(Unauthorized::for_roles_or_permissions(self.names.clone()).into());
        }

        Ok(next.run(request).await)
    }
}

fn roles(names: &[String]) -> RoleList {
    RoleList {
        items: names.iter().map(|name| RoleRef::Name(name.clone())).collect(),
        single: false,
    }
}
