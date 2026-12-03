//! Ported from `tests/Integration/CacheTest.php`. Laravel Rust has no query log to count, so these
//! tests check what the cache holds and when it's forgotten.

mod common;

use common::{PHP_EMPTY_PAYLOAD, PHP_PAYLOAD, PHP_TEAMS_PAYLOAD, fixtures, php_fixtures};
use std::time::Duration;

use laravel::cache;
use laravel::db::{self, values};
use laravel::testing::prelude::*;
use laravel_permission::{HasPermissions, HasRoles, Permission, PermissionConfig, Role, forget_cached_permissions};

const KEY: &str = "spatie.permission.cache";

#[laravel::test(app = common::create)]
async fn caches_the_permissions_as_php_serializes_them(_app: Application) -> laravel::Result<()> {
    php_fixtures().await?;
    forget_cached_permissions().await?;

    Permission::all().await?;

    assert_eq!(cache::get::<String>(KEY).await?.as_deref(), Some(PHP_PAYLOAD));

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn caches_team_roles_as_php_serializes_them(_app: Application) -> laravel::Result<()> {
    Permission::create("edit-articles").await?;
    let admin = Role::create("admin").team(None).await?;
    let seven = Role::create("writer").team(7).await?;
    let eight = Role::create("writer").team(8).await?;
    admin.give_permission_to("edit-articles").await?;
    seven.give_permission_to("edit-articles").await?;
    eight.give_permission_to("edit-articles").await?;
    forget_cached_permissions().await?;

    Permission::all().await?;

    assert_eq!(cache::get::<String>(KEY).await?.as_deref(), Some(PHP_TEAMS_PAYLOAD));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn caches_no_permissions_as_php_serializes_them(_app: Application) -> laravel::Result<()> {
    Permission::all().await?;

    assert_eq!(cache::get::<String>(KEY).await?.as_deref(), Some(PHP_EMPTY_PAYLOAD));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn reads_the_permissions_php_cached(_app: Application) -> laravel::Result<()> {
    php_fixtures().await?;
    let user = common::user("php@test.com").await?;
    user.assign_role("editor").await?;
    cache::put(KEY, PHP_PAYLOAD, Duration::from_secs(60)).await?;

    db::table("permissions")
        .insert(values! { name: "sneaky", guard_name: "web" })
        .await?;

    let names: Vec<String> = Permission::all()
        .await?
        .into_iter()
        .map(|permission| permission.name)
        .collect();
    assert_eq!(names, ["edit-articles", "edit-news", "edit-blog", "admin-permission"]);
    assert!(Permission::find_by_name("sneaky", None).await.is_err());
    assert_eq!(Permission::find_by_name("admin-permission", Some("admin")).await?.id, 4);
    assert!(user.has_permission_to("edit-news", None).await?);
    assert!(!user.has_permission_to("edit-articles", None).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn reads_the_team_roles_php_cached(_app: Application) -> laravel::Result<()> {
    Permission::create("edit-articles").await?;
    Role::create("admin").team(None).await?;
    Role::create("writer").team(7).await?;
    Role::create("writer").team(8).await?;
    let user = common::user("php@test.com").await?;
    laravel_permission::set_permissions_team_id(Some(7));
    user.assign_role("writer").await?;
    cache::put(KEY, PHP_TEAMS_PAYLOAD, Duration::from_secs(60)).await?;

    assert!(user.has_permission_to("edit-articles", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn replaces_a_cached_value_php_cannot_read(_app: Application) -> laravel::Result<()> {
    php_fixtures().await?;
    cache::put(
        KEY,
        serde_json::json!({ "permissions": [], "roles": [] }),
        Duration::from_secs(60),
    )
    .await?;

    assert_eq!(Permission::all().await?.len(), 4);
    assert_eq!(cache::get::<String>(KEY).await?.as_deref(), Some(PHP_PAYLOAD));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_cache_the_permissions(_app: Application) -> laravel::Result<()> {
    fixtures().await?;
    forget_cached_permissions().await?;
    assert!(!cache::has(KEY).await?);

    Permission::all().await?;

    assert!(cache::has(KEY).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn reads_permissions_from_the_cache(_app: Application) -> laravel::Result<()> {
    fixtures().await?;
    Permission::all().await?;

    // A row written behind the package's back isn't seen until the cache is reset.
    db::table("permissions")
        .insert(values! { name: "sneaky", guard_name: "web" })
        .await?;
    assert!(Permission::find_by_name("sneaky", None).await.is_err());

    forget_cached_permissions().await?;
    assert!(Permission::find_by_name("sneaky", None).await.is_ok());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn flushes_the_cache_when_creating_or_updating_roles_and_permissions(_app: Application) -> laravel::Result<()> {
    fixtures().await?;

    Permission::all().await?;
    let mut permission = Permission::create("new").await?;
    assert!(!cache::has(KEY).await?);

    Permission::all().await?;
    permission.name = "other name".into();
    permission.save().await?;
    assert!(!cache::has(KEY).await?);

    Permission::all().await?;
    let mut role = Role::create("new").await?;
    assert!(!cache::has(KEY).await?);

    Permission::all().await?;
    role.name = "other name".into();
    role.save().await?;
    assert!(!cache::has(KEY).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn does_not_flush_the_cache_for_changes_to_users(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to("edit-articles").await?;
    f.user.assign_role("testRole").await?;
    Permission::all().await?;

    f.user.revoke_permission_to("edit-articles").await?;
    f.user.remove_role("testRole").await?;
    common::user("new@test.com").await?;

    assert!(cache::has(KEY).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn flushes_the_cache_when_roles_and_permissions_change_together(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    Permission::all().await?;
    f.user_role.give_permission_to("edit-articles").await?;
    assert!(!cache::has(KEY).await?);

    Permission::all().await?;
    f.user_permission.remove_role("testRole").await?;
    assert!(!cache::has(KEY).await?);

    Permission::all().await?;
    f.user_permission.assign_role("testRole").await?;
    assert!(!cache::has(KEY).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn permissions_through_roles_come_from_the_cache(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user_role
        .give_permission_to(["edit-articles", "edit-news", "Edit News"])
        .await?;
    f.user.assign_role("testRole").await?;

    assert!(f.user.has_permission_to("edit-articles", None).await?);
    assert!(f.user.has_permission_to("edit-news", None).await?);
    assert!(f.user.has_permission_to("Edit News", None).await?);

    // The cache is keyed by guard too.
    assert!(f.user.has_permission_to("edit-articles", Some("admin")).await.is_err());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_reset_the_cache_with_the_command(app: Application) -> laravel::Result<()> {
    fixtures().await?;
    Permission::all().await?;

    app.command("permission:cache-reset")
        .await
        .assert_successful()
        .assert_error_output_contains("Permission cache flushed.");

    assert!(!cache::has(KEY).await?);

    Ok(())
}

fn with_unknown_store() -> Application {
    common::configure()
        .with_config(|config, _| config.section_mut::<PermissionConfig>().cache.store = "unknown".into())
        .create()
}

#[laravel::test(app = with_unknown_store)]
async fn an_unknown_store_means_no_shared_cache(_app: Application) -> laravel::Result<()> {
    fixtures().await?;
    Permission::all().await?;

    assert!(!cache::has(KEY).await?);

    Ok(())
}
