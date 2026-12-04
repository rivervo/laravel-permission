//! Ported from `tests/Models/RoleTest.php` and `tests/Models/PermissionTest.php`.

mod common;

use common::{User, fixtures, user};
use laravel::testing::prelude::*;
use laravel_permission::{
    GuardDoesNotMatch, HasPermissions, HasRoles, Permission, PermissionAlreadyExists, PermissionDoesNotExist, Role,
    RoleAlreadyExists, RoleDoesNotExist,
};

#[laravel::test(app = common::create)]
async fn a_permission_can_be_created_and_found(_app: Application) -> laravel::Result<()> {
    fixtures().await?;

    let permission = Permission::create("new-permission").await?;
    assert_eq!(permission.guard_name, "web");
    assert_eq!(
        Permission::find_by_name("new-permission", None).await?.id,
        permission.id
    );
    assert_eq!(Permission::find_by_id(permission.id, None).await?.name, permission.name);

    let error = Permission::create("new-permission").await.unwrap_err();
    assert!(error.is::<PermissionAlreadyExists>());
    assert_eq!(
        error.to_string(),
        "A `new-permission` permission already exists for guard `web`."
    );

    // The same name may exist for another guard.
    let admin = Permission::create("new-permission").guard("admin").await?;
    assert_eq!(admin.guard_name, "admin");

    let missing = Permission::find_by_id(999, None).await.unwrap_err();
    assert!(missing.is::<PermissionDoesNotExist>());
    assert_eq!(
        missing.to_string(),
        "There is no [permission] with ID `999` for guard `web`."
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_permission_can_be_found_or_created(_app: Application) -> laravel::Result<()> {
    fixtures().await?;

    let before = Permission::all().await?.len();
    Permission::find_or_create("another-permission", None).await?;
    Permission::find_or_create("another-permission", None).await?;
    Permission::find_or_create("another-permission", Some("admin")).await?;

    assert_eq!(Permission::all().await?.len(), before + 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_permission_has_user_models_of_the_right_class(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let other = user("other@test.com").await?;

    f.admin.give_permission_to(&f.admin_permission).await?;
    f.user.give_permission_to(&f.user_permission).await?;
    other.give_permission_to(&f.user_permission).await?;

    let users = f.user_permission.users::<User>().get().await?;
    assert_eq!(users.len(), 2);
    assert_eq!(f.admin_permission.users::<common::Admin>().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn deleting_a_permission_detaches_it(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to("edit-articles").await?;
    f.user_role.give_permission_to("edit-articles").await?;

    f.user_permission.clone().delete().await?;

    assert!(Permission::find_by_name("edit-articles", None).await.is_err());
    assert!(f.user_role.permissions().await?.is_empty());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_role_can_be_created_and_found(_app: Application) -> laravel::Result<()> {
    fixtures().await?;

    let role = Role::create("new-role").await?;
    assert_eq!(role.guard_name, "web");
    assert_eq!(Role::find_by_name("new-role", None).await?, role);
    assert_eq!(Role::find_by_id(role.id, None).await?, role);

    let error = Role::create("new-role").await.unwrap_err();
    assert!(error.is::<RoleAlreadyExists>());
    assert_eq!(error.to_string(), "A role `new-role` already exists for guard `web`.");

    let missing = Role::find_by_id(999, None).await.unwrap_err();
    assert!(missing.is::<RoleDoesNotExist>());
    assert_eq!(missing.to_string(), "There is no role with ID `999` for guard `web`.");

    assert!(
        Role::find_by_name("testAdminRole", None)
            .await
            .unwrap_err()
            .is::<RoleDoesNotExist>()
    );
    assert_eq!(
        Role::find_by_name("testAdminRole", Some("admin")).await?.guard_name,
        "admin"
    );

    let created = Role::find_or_create("non-existing-role", None).await?;
    assert_eq!(Role::find_or_create("non-existing-role", None).await?.id, created.id);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_role_can_be_given_permissions(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user_role.give_permission_to("edit-articles").await?;
    assert!(f.user_role.has_permission_to("edit-articles", None).await?);

    f.user_role.give_permission_to(["edit-news", "edit-blog"]).await?;
    assert!(f.user_role.has_all_permissions(["edit-news", "edit-blog"]).await?);

    f.user_role.revoke_permission_to("edit-articles").await?;
    assert!(!f.user_role.has_permission_to("edit-articles", None).await?);

    assert!(
        f.user_role
            .give_permission_to("create-evil-empire")
            .await
            .unwrap_err()
            .is::<PermissionDoesNotExist>()
    );
    assert!(
        f.user_role
            .give_permission_to(&f.admin_permission)
            .await
            .unwrap_err()
            .is::<GuardDoesNotMatch>()
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_role_can_sync_permissions(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user_role.give_permission_to("edit-articles").await?;
    f.user_role.sync_permissions("edit-news").await?;

    assert!(!f.user_role.has_permission_to("edit-articles", None).await?);
    assert!(f.user_role.has_permission_to("edit-news", None).await?);

    assert!(
        f.user_role
            .sync_permissions(["edit-articles", "permission-does-not-exist"])
            .await
            .unwrap_err()
            .is::<PermissionDoesNotExist>()
    );
    assert!(f.user_role.has_permission_to("edit-news", None).await?);

    assert!(
        f.user_role
            .sync_permissions(&f.admin_permission)
            .await
            .unwrap_err()
            .is::<GuardDoesNotMatch>()
    );

    f.user_role.sync_permissions(Vec::<&str>::new()).await?;
    assert!(f.user_role.permissions().await?.is_empty());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_role_checks_permissions_of_its_guard(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(!f.user_role.has_permission_to("edit-articles", None).await?);
    assert!(
        f.user_role
            .has_permission_to("doesnt-exist", None)
            .await
            .unwrap_err()
            .is::<PermissionDoesNotExist>()
    );
    assert!(
        f.user_role
            .has_permission_to(&f.admin_permission, None)
            .await
            .unwrap_err()
            .is::<GuardDoesNotMatch>()
    );
    assert!(!f.user_role.has_permission_to(&f.user_permission, None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_role_has_user_models_of_the_right_class(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let other = user("other@test.com").await?;

    f.admin.assign_role(&f.admin_role).await?;
    f.user.assign_role(&f.user_role).await?;
    other.assign_role(&f.user_role).await?;

    assert_eq!(f.user_role.users::<User>().count().await?, 2);
    assert_eq!(f.admin_role.users::<common::Admin>().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn deleting_a_role_detaches_it(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.assign_role("testRole").await?;
    f.user_role.give_permission_to("edit-articles").await?;
    f.user_role.clone().delete().await?;

    assert!(f.user.role_names().await?.is_empty());
    app.assert_database_missing("role_has_permissions", serde_json::json!({ "role_id": f.user_role.id }))
        .await;
    assert!(Role::find_by_name("testRole", None).await.is_err());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn renaming_a_role_or_permission_forgets_the_cache(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    let mut permission = f.user_permission.clone();
    permission.name = "write-articles".into();
    permission.save().await?;
    assert_eq!(
        Permission::find_by_name("write-articles", None).await?.id,
        permission.id
    );

    let mut role = f.user_role.clone();
    role.name = "writer".into();
    role.save().await?;
    assert_eq!(Role::find_by_name("writer", None).await?.id, role.id);

    Ok(())
}
