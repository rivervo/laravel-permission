# Laravel Permission for Laravel Rust

`laravel-permission` is a port of [spatie/laravel-permission](https://github.com/spatie/laravel-permission) to [Laravel Rust](https://crates.io/crates/laravel-rust). It lets you manage user permissions and roles in a database: assign roles, give permissions directly or through roles, check them in handlers, protect routes with middleware, scope everything to teams, and use wildcard permissions.

> [!NOTE]
> This is a community port maintained by [Rivervo](https://github.com/rivervo). It is not an official Spatie package. It follows spatie/laravel-permission **8.5.2**: the same five tables and columns, the same settings, the same commands, events and messages, with Rust naming. All credit for the design goes to [Spatie](https://spatie.be) and the package's contributors.

- [Installation](#installation)
- [Configuration](#configuration)
- [Basic usage](#basic-usage)
- [Direct permissions](#direct-permissions)
- [Using permissions via roles](#using-permissions-via-roles)
- [Checking permissions with `can` and `authorize`](#checking-permissions-with-can-and-authorize)
- [Defining a super admin](#defining-a-super-admin)
- [Middleware](#middleware)
- [Querying models by role, permission and team](#querying-models-by-role-permission-and-team)
- [Assigning a role to many models](#assigning-a-role-to-many-models)
- [Multiple guards](#multiple-guards)
- [Teams](#teams)
- [Wildcard permissions](#wildcard-permissions)
- [Events](#events)
- [Cache](#cache)
- [Console commands](#console-commands)
- [Errors](#errors)
- [Testing](#testing)
- [Differences from spatie/laravel-permission](#differences-from-spatielaravel-permission)
- [License](#license)

## Installation

Add the crate to your application:

```shell
cargo add laravel-permission
```

Implement `HasPermissions` and `HasRoles` for your user model. Both traits come with every method, so the implementations are empty:

```rust
// src/models/user.rs
use laravel_permission::{HasPermissions, HasRoles};

impl HasPermissions for User {}
impl HasRoles for User {}
```

Register the service provider in `src/app.rs`, naming each model that has roles:

```rust
use laravel::Application;
use laravel_permission::PermissionServiceProvider;

use crate::models::User;

Application::configure()
    .with_providers(|providers| {
        providers.add(PermissionServiceProvider::new().model::<User>());
    })
```

The provider registers the migration that creates the `permissions`, `roles`, `model_has_permissions`, `model_has_roles` and `role_has_permissions` tables, so run your migrations:

```shell
laravel migrate
```

If you enable [teams](#teams) or change table or column names, do it in `with_config` before you run the migration the first time.

To customize the migration, copy it into your application with `laravel permission:publish` (PHP's `vendor:publish --tag=permission-migrations`) and register the provider with `.ignore_migrations()`.

## Configuration

`PermissionConfig` is `config/permission.php`. Change any setting in `with_config`:

```rust
use laravel_permission::PermissionConfig;

Application::configure()
    .with_config(|config, _| {
        let permission = config.section_mut::<PermissionConfig>();

        permission.teams = true;
        permission.events_enabled = true;
        permission.table_names.roles = "acl_roles".into();
        permission.cache.expiration_time = std::time::Duration::from_secs(3600).into();
    })
```

| PHP key | Rust field | Default |
| --- | --- | --- |
| `table_names.*` | `table_names.roles`, `.permissions`, `.model_has_permissions`, `.model_has_roles`, `.role_has_permissions` | the same names |
| `column_names.role_pivot_key` | `column_names.role_pivot_key` | `None` (`role_id`) |
| `column_names.permission_pivot_key` | `column_names.permission_pivot_key` | `None` (`permission_id`) |
| `column_names.model_morph_key` | `column_names.model_morph_key` | `model_id` |
| `column_names.team_foreign_key` | `column_names.team_foreign_key` | `team_id` |
| `register_permission_check_method` | `register_permission_check_method` | `true` |
| `events_enabled` | `events_enabled` | `false` |
| `teams` | `teams` | `false` |
| `team_resolver` | `team_resolver` | `DefaultTeamResolver` |
| `display_permission_in_exception` | `display_permission_in_exception` | `false` |
| `display_role_in_exception` | `display_role_in_exception` | `false` |
| `enable_wildcard_permission` | `enable_wildcard_permission` | `false` |
| `wildcard_permission` | `wildcard_permission` | `WildcardPermission` |
| `cache.expiration_time` | `cache.expiration_time` | 24 hours |
| `cache.key` | `cache.key` | `spatie.permission.cache` |
| `cache.store` | `cache.store` | `default` |
| `cache.column_names_except` | `cache.column_names_except` | `created_at`, `updated_at`, `deleted_at` |
| `auth.defaults.guard` | `guard` (from `AUTH_GUARD`) | `web` |

Like `config/permission.php`, the section reads no environment variables of its own. `guard` stands in for Laravel's `auth.defaults.guard`, which Laravel Rust doesn't have, and reads the same `AUTH_GUARD` variable.

## Basic usage

Roles and permissions are rows you create once, usually in a seeder:

```rust
use laravel_permission::{Permission, Role};

let role = Role::create("writer").await?;
let permission = Permission::create("edit articles").await?;
```

A role can be given permissions, and a permission can be given to roles:

```rust
role.give_permission_to(&permission).await?;
permission.assign_role(&role).await?;
```

Sync, revoke and remove work the same way:

```rust
role.sync_permissions(["edit articles", "delete articles"]).await?;
role.revoke_permission_to(&permission).await?;
permission.sync_roles(["writer", "editor"]).await?;
permission.remove_role(&role).await?;
```

Every method that takes roles or permissions accepts a name, an ID, the record, or an array or vector of those. PHP's backed enums become your own enums with `impl From<MyRole> for RoleRef` (or `PermissionRef`).

Assign roles to a user:

```rust
use laravel_permission::HasRoles;

user.assign_role("writer").await?;
user.assign_role(["writer", "admin"]).await?;
user.remove_role("writer").await?;
user.sync_roles(["writer", "admin"]).await?;
```

Check roles:

```rust
user.has_role("writer", None).await?;
user.has_role("writer|editor", None).await?;          // either
user.has_role(["editor", "moderator"], None).await?;  // any
user.has_any_role(["writer", "reader"]).await?;
user.has_all_roles(["writer", "editor"], None).await?;
user.has_exact_roles(["writer", "editor"], None).await?;
user.has_role("writer", Some("api")).await?;          // of the `api` guard

let names: Vec<String> = user.role_names().await?;
let roles = user.roles().await?;
```

Find, create and delete roles and permissions:

```rust
let role = Role::find_by_name("writer", None).await?;
let role = Role::find_by_id(1, Some("api")).await?;
let role = Role::find_or_create("writer", None).await?;
let permission = Permission::find_or_create("edit articles", Some("api")).await?;

role.users::<User>().get().await?;        // the users with the role
permission.users::<User>().get().await?;  // the users given the permission directly

role.delete().await?;
```

`Role::create` fails with `RoleAlreadyExists`, and `Permission::create` with `PermissionAlreadyExists`, when the guard already has the name. Use `.guard("api")` on either to pick a guard, and `.team(..)` on a role for [teams](#teams).

## Direct permissions

A user may be given permissions directly, in addition to those of its roles:

```rust
use laravel_permission::HasPermissions;

user.give_permission_to("edit articles").await?;
user.give_permission_to(["edit articles", "delete articles"]).await?;
user.revoke_permission_to("edit articles").await?;
user.sync_permissions(["edit articles", "delete articles"]).await?;
```

Check them:

```rust
user.has_permission_to("edit articles", None).await?;   // directly or through a role
user.has_permission_to(permission.id, None).await?;
user.has_permission_to(&permission, None).await?;
user.check_permission_to("edit articles", None).await?; // `false` for an unknown permission
user.has_any_permission(["edit articles", "publish articles"]).await?;
user.has_all_permissions(["edit articles", "publish articles"]).await?;

user.has_direct_permission("edit articles").await?;
user.has_all_direct_permissions(["edit articles", "delete articles"]).await?;
user.has_any_direct_permission(["create articles", "delete articles"]).await?;
```

`has_permission_to` fails with `PermissionDoesNotExist` for a permission that doesn't exist; `has_any_permission`, `has_all_permissions` and `check_permission_to` treat it as missing instead.

## Using permissions via roles

```rust
user.permission_names().await?;      // the names of the direct permissions
user.direct_permissions().await?;    // the direct permissions
user.permissions_via_roles().await?; // the permissions of the user's roles
user.all_permissions().await?;       // both
```

## Checking permissions with `can` and `authorize`

In PHP the package registers its check on Laravel's `Gate`, so `$user->can('edit articles')` asks it. Laravel Rust's abilities are policy methods rather than strings, so the package adds `permission_to`, an ability that the framework's `can` and `authorize` accept next to policy methods:

```rust
use laravel::prelude::*;
use laravel_permission::permission_to;

pub async fn edit(user: Authenticated<User>, article: Article) -> laravel::Result<Page> {
    user.authorize(permission_to("edit articles"), ()).await?;

    let can_publish = user.can(permission_to("publish articles"), ()).await?;

    // ...
}
```

`permission_to("..").guard("api")` checks a permission of another guard, as `$user->can('edit articles', 'api')` does. Guests are denied. `allows(&user, ability, guard)` and `allows_any(&user, &abilities)` answer the same question outside `can`. Setting `register_permission_check_method` to `false` turns the check off, as in PHP.

For your policies, check roles and permissions inside the policy method:

```rust
#[policy]
impl ArticlePolicy {
    pub async fn update(user: &User, article: &Article) -> laravel::Result<bool> {
        if user.has_permission_to("edit all articles", None).await? {
            return Ok(true);
        }

        Ok(user.has_permission_to("edit own articles", None).await? && user.id == article.user_id)
    }
}
```

## Defining a super admin

Spatie recommends granting a "Super Admin" role everything with a `Gate::before` callback. Register the callback on the provider; it runs for every `permission_to` check and for the `permission` and `role_or_permission` middleware:

```rust
PermissionServiceProvider::new()
    .model::<User>()
    .before(async |user: User, _ability: String| {
        Ok(user.has_role("Super Admin", None).await?.then_some(true))
    })
```

Returning `Some(true)` allows, `Some(false)` denies, and `None` leaves the decision to the next callback. As in PHP, return `None` rather than `Some(false)` for everyone else, or you deny everything that isn't explicitly allowed.

A policy's own `before` method must be synchronous in Laravel Rust, so it can't look up roles. Make the policy methods `async` and check the role at their start, as in the example above.

## Middleware

```rust
use laravel_permission::middleware::{permission, role, role_or_permission};

route.get("/admin", admin::index).middleware(role::<User>("admin"));
route.get("/editor", editor::index).middleware(role::<User>("editor|admin"));
route.get("/articles/new", articles::create).middleware(permission::<User>(["publish articles", "edit articles"]));
route.get("/manage", manage::index).middleware(role_or_permission::<User>("manager|edit articles"));
```

Several names separated by `|` (or a list) let the request through when the user has any of them. To require all of several permissions, as PHP's `canAll()` route macro does, chain one middleware per permission. `RoleMiddleware::using`, `PermissionMiddleware::using` and `RoleOrPermissionMiddleware::using` build the same middleware.

The middleware finds the user through your session guard. To use a request guard (Laravel Rust's stateless authentication) instead, as PHP's `role:admin,api` does, add `.via::<ApiTokens>()`.

A guest, or a user without the role or permission, gets a `403` `Unauthorized` error: "User is not logged in.", "User does not have the right roles.", "User does not have the right permissions." or "User does not have any of the necessary access rights.". With `display_role_in_exception` and `display_permission_in_exception` the message names what was required, and `required_roles()` and `required_permissions()` return it.

## Querying models by role, permission and team

The `role`, `withoutRole`, `permission`, `withoutPermission`, `team` and `withoutTeam` scopes are conditions you pass to `filter`:

```rust
let writers = User::query().filter(User::with_role("writer", None).await?).get().await?;
let others = User::query().filter(User::without_role(["writer", "editor"], None).await?).get().await?;
let editors = User::query().filter(User::with_permission("edit articles").await?).get().await?;
let readers = User::query().filter(User::without_permission("edit articles").await?).get().await?;

let members = User::query().filter(User::in_team([team.id])?).get().await?;
let outsiders = User::query().filter(User::not_in_team([team.id])?).get().await?;
```

`with_permission` matches users with the permission directly or through a role. With teams enabled, the role and permission scopes look at the current team.

## Assigning a role to many models

`HasAssignedModels` in PHP:

```rust
role.assign_to_models::<User>([1, 2, 3]).await?; // keeps existing assignments
role.remove_from_models::<User>([2]).await?;
role.sync_models::<User>([4, 5]).await?;         // removes every other assignment first
```

## Multiple guards

Every role and permission belongs to a guard, `web` by default. A model uses the guards its `guard_names` returns, PHP's `$guard_name` property:

```rust
impl HasPermissions for Admin {
    fn guard_names() -> Vec<String> {
        vec!["admin".to_owned()]
    }
}
```

Create roles and permissions for a guard with `.guard("admin")`, and look them up with `Some("admin")`. Giving a model a role or permission of a guard it doesn't use fails with `GuardDoesNotMatch`.

## Teams

Enable teams before you run the migration:

```rust
config.section_mut::<PermissionConfig>().teams = true;
```

For an existing installation, enable teams and run `laravel permission:setup-teams`, which writes the `add_teams_fields` migration into `database/migrations`, then rebuild and migrate.

Set the current team, usually in a middleware:

```rust
use laravel_permission::set_permissions_team_id;

#[middleware]
pub async fn teams_permission(auth: Auth<User>, request: Request, next: Next) -> laravel::Result<Response> {
    if let Some(user) = auth.user().await? {
        set_permissions_team_id(user.current_team_id);
    }

    Ok(next.run(request).await)
}
```

The team lives in the request's context (`laravel::context`), so concurrent requests never see each other's team, and a queued job starts with the team of the code that dispatched it. `permissions_team_id()` reads it. Roles created while a team is current belong to that team; `Role::create("admin").team(None)` creates a global role, which every team has. `user.teams::<Team>()` lists the teams a user has roles in.

A custom `team_resolver` implements `PermissionsTeamResolver`:

```rust
config.section_mut::<PermissionConfig>().team_resolver = TeamResolver::new(MyResolver);
```

## Wildcard permissions

```rust
config.section_mut::<PermissionConfig>().enable_wildcard_permission = true;
```

```rust
Permission::create("articles.*").await?;
Permission::create("posts.create,edit").await?;

user.give_permission_to(["articles.*", "posts.create,edit"]).await?;

user.has_permission_to("articles.view", None).await?; // true
user.has_permission_to("posts.edit", None).await?;    // true
user.has_permission_to("posts.delete", None).await?;  // false
```

`*` matches any part, `.` separates parts, and `,` separates alternatives. A permission with an empty part fails with `WildcardPermissionNotProperlyFormatted`. To use other tokens, as a PHP subclass of `WildcardPermission` does, set `wildcard_permission` to `WildcardClass::new(WildcardPermission::new("@", ":", ";"))`, or to your own implementation of the `Wildcard` trait.

## Events

With `events_enabled`, the package dispatches `RoleAttached`, `RoleDetached`, `PermissionAttached` and `PermissionDetached` from `laravel_permission::events`. Each carries the model whose roles or permissions changed:

```rust
use laravel::event::{Event, listener};
use laravel_permission::events::RoleAttached;

#[listener]
async fn log_role_change(event: Event<RoleAttached<User>>) -> laravel::Result<()> {
    tracing::info!(user = event.model.id, roles = ?event.role_ids, "Roles assigned");

    Ok(())
}
```

A role given permissions dispatches `PermissionAttached<Role>`, and a permission assigned to roles `RoleAttached<Permission>`.

## Cache

All permissions, with their roles, are cached in the configured cache store for 24 hours, and loaded once per request, job or command. Creating, saving or deleting a role or permission, and changing a role's permissions, forgets the cache automatically. Changing a user's roles and permissions doesn't need to.

If you change the tables directly, such as in a seeder that inserts rows, forget the cache yourself:

```rust
laravel_permission::forget_cached_permissions().await?;
```

or run `laravel permission:cache-reset`.

### Sharing the cache with a PHP application

The cache holds what PHP's `PermissionRegistrar` caches: the compact `alias`, `permissions` and `roles` array, written with PHP's `serialize()`. A PHP application and a Rust application that use the same database can share the cache: each reads what the other cached, and either one's `forget_cached_permissions()` or `permission:cache-reset` forgets it for both.

Share it through Redis, and enable the crate's `redis` feature, so the package reads and writes the key directly as PHP's Redis store does:

```shell
cargo add laravel-permission --features redis
```

Use the same Redis database and key on both sides: Laravel Rust's `CACHE_PREFIX` is PHP's Redis prefix (`database.redis.options.prefix`) followed by its cache prefix (`cache.prefix`), such as `my_app_database_my_app_cache_`. Other cache stores hold the payload as a string value, which Laravel Rust's stores encode as JSON, so only Rust applications share them.

Permissions read from the cache, in PHP and here, leave out the columns of `cache.column_names_except`, so their `created_at` and `updated_at` are `None`.

## Console commands

| Command | Does |
| --- | --- |
| `permission:create-role name [guard] [permissions] [--team-id=]` | Creates a role, with permissions separated by `\|` |
| `permission:create-permission name [guard]` | Creates a permission |
| `permission:assign-role name user-id [guard] [user-model] [--team-id=]` | Assigns a role to a model, found by the morph name it was registered with (`user` by default) |
| `permission:show [guard] [default\|borderless\|compact\|box]` | Shows a table of roles and permissions per guard |
| `permission:cache-reset` | Forgets the permission cache |
| `permission:setup-teams` | Writes the migration that adds the team columns |
| `permission:publish [--force]` | Copies the package's migration into `database/migrations`: `vendor:publish --tag=permission-migrations` |

## Errors

| PHP exception | Rust error |
| --- | --- |
| `PermissionDoesNotExist` | `PermissionDoesNotExist` |
| `RoleDoesNotExist` | `RoleDoesNotExist` |
| `PermissionAlreadyExists` | `PermissionAlreadyExists` |
| `RoleAlreadyExists` | `RoleAlreadyExists` |
| `GuardDoesNotMatch` | `GuardDoesNotMatch` |
| `TeamsNotEnabled` | `TeamsNotEnabled` |
| `WildcardPermissionNotProperlyFormatted` | `WildcardPermissionNotProperlyFormatted` |
| `UnauthorizedException` | `Unauthorized` (a `403`) |

The messages are the same. Check an error's type with `error.is::<RoleDoesNotExist>()`.

## Testing

Each test application starts with an empty cache, so tests need nothing special. If a test writes rows directly, call `forget_cached_permissions()` afterwards.

### This package's tests

The tests are ported from the PHP package's suite and run on SQLite:

```shell
cargo test
```

## Differences from spatie/laravel-permission

- Methods that read or write the database are `async` and return `laravel::Result`; PHP's exceptions are error types (see [Errors](#errors)). Methods take the guard as an explicit `Option<&str>`.
- Laravel Rust has no string-keyed `Gate`, so `$user->can('edit articles')` is `user.can(permission_to("edit articles"), ())`, and `Gate::before` callbacks are registered on the provider. Those callbacks apply to permission checks and the middleware, not to your policy methods.
- Relations aren't cached on the model as Eloquent's loaded relations are: `has_role` and the other checks read the user's roles and permissions when they run. The permission cache works as in PHP, and holds the same payload (see [Sharing the cache with a PHP application](#sharing-the-cache-with-a-php-application)).
- The team id lives in the context of the request, job or command rather than on a singleton. The Octane reset listener isn't needed: each request loads permissions from the cache on its own.
- `model_type` stores the model's morph name, such as `user`, rather than its PHP class name.
- Roles and permissions are the package's `Role` and `Permission` structs with integer keys; PHP's custom model classes (`models.role`, `models.permission`) and UUID keys for them aren't supported. Your own models may use any key type, but the migration's `model_id` columns are big integers, so other keys need a migration of your own (`ignore_migrations()`). `models.team` and `models.default_model` become type parameters (`teams::<Team>()`, `assign_to_models::<User>(..)`).
- Without `soft deletes` in Laravel Rust, deleting a registered model always removes its roles and permissions; `delete_quietly()` skips the model events and so keeps them.
- The provider registers the migration, so publishing it is optional: `permission:publish` copies it, and `ignore_migrations()` leaves the package's own out. The configuration has no file to publish; it is changed in `with_config`.
- Not ported, because Laravel Rust has nothing to attach them to: the Blade directives (pass booleans from your handler instead), the `about` command entry, Passport client credentials (`use_passport_client_credentials`), the Octane listener (`register_octane_reset_listener`), and assigning roles to models that aren't saved yet.
- `permission:show` labels team groups as PHP does: by the group's position (`Team ID: NULL`, `Team ID: 1`, ...), not by the team's key.

## License

Laravel Permission for Laravel Rust is open-sourced software licensed under the [MIT license](LICENSE.md). The original package is copyright Spatie bvba.
