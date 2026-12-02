//! Ported from `tests/Traits/WildcardHasPermissionsTest.php` and `tests/Models/WildcardRoleTest.php`.

mod common;

use common::{fixtures, user};
use laravel::testing::prelude::*;
use laravel_permission::{
    HasPermissions, HasRoles, Permission, PermissionConfig, WildcardClass, WildcardPermission,
    WildcardPermissionNotProperlyFormatted,
};

#[laravel::test(app = common::create_with_wildcards)]
async fn can_check_wildcard_permission(_app: Application) -> laravel::Result<()> {
    fixtures().await?;
    let user1 = user("user1@test.com").await?;

    let permission1 = Permission::create("articles.edit,view,create").await?;
    let permission2 = Permission::create("news.*").await?;
    let permission3 = Permission::create("posts.*").await?;

    user1
        .give_permission_to([permission1, permission2, permission3])
        .await?;

    assert!(user1.has_permission_to("posts.create", None).await?);
    assert!(user1.has_permission_to("posts.create.123", None).await?);
    assert!(user1.has_permission_to("posts.*", None).await?);
    assert!(user1.has_permission_to("articles.view", None).await?);
    assert!(!user1.has_permission_to("projects.view", None).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_wildcards)]
async fn can_check_wildcard_permission_for_a_non_default_guard(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    let permissions = [
        Permission::create("articles.edit,view,create").guard("admin").await?,
        Permission::create("news.*").guard("admin").await?,
        Permission::create("posts.*").guard("admin").await?,
    ];
    f.admin.give_permission_to(permissions).await?;

    assert!(f.admin.has_permission_to("posts.create", Some("admin")).await?);
    assert!(f.admin.has_permission_to("posts.create.123", Some("admin")).await?);
    assert!(f.admin.has_permission_to("articles.view", Some("admin")).await?);
    assert!(!f.admin.has_permission_to("projects.view", Some("admin")).await?);
    assert!(!f.admin.has_permission_to("posts.create", Some("web")).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_wildcards)]
async fn can_check_wildcard_permissions_via_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let user1 = user("user1@test.com").await?;
    user1.assign_role("testRole").await?;

    let permissions = [
        Permission::create("articles,projects.edit,view,create").await?,
        Permission::create("news.*.456").await?,
        Permission::create("posts").await?,
    ];
    f.user_role.give_permission_to(permissions).await?;

    assert!(user1.has_permission_to("posts.create", None).await?);
    assert!(user1.has_permission_to("news.create.456", None).await?);
    assert!(user1.has_permission_to("projects.create", None).await?);
    assert!(user1.has_permission_to("articles.view", None).await?);
    assert!(!user1.has_permission_to("articles.list", None).await?);
    assert!(!user1.has_permission_to("projects.list", None).await?);

    // The role checks its own permissions the same way.
    assert!(f.user_role.has_permission_to("news.create.456", None).await?);
    assert!(!f.user_role.has_permission_to("news.create.789", None).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_wildcards)]
async fn clears_the_wildcard_index_when_roles_change(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let user1 = user("user1@test.com").await?;
    let permission = Permission::create("posts.*").await?;
    f.user_role.give_permission_to(&permission).await?;

    assert!(!user1.has_permission_to("posts.create", None).await?);
    user1.assign_role("testRole").await?;
    assert!(user1.has_permission_to("posts.create", None).await?);
    user1.remove_role("testRole").await?;
    assert!(!user1.has_permission_to("posts.create", None).await?);

    Ok(())
}

fn with_custom_wildcard() -> Application {
    common::configure()
        .with_config(|config, _| {
            let permission = config.section_mut::<PermissionConfig>();
            permission.enable_wildcard_permission = true;
            permission.wildcard_permission = WildcardClass::new(WildcardPermission::new("@", ":", ";"));
        })
        .create()
}

#[laravel::test(app = with_custom_wildcard)]
async fn can_check_custom_wildcard_permission(_app: Application) -> laravel::Result<()> {
    fixtures().await?;
    let user1 = user("user1@test.com").await?;

    let permissions = [
        Permission::create("articles:edit;view;create").await?,
        Permission::create("news:@").await?,
        Permission::create("posts:@").await?,
    ];
    user1.give_permission_to(permissions).await?;

    assert!(user1.has_permission_to("posts:create", None).await?);
    assert!(user1.has_permission_to("posts:create:123", None).await?);
    assert!(user1.has_permission_to("posts:@", None).await?);
    assert!(user1.has_permission_to("articles:view", None).await?);
    assert!(!user1.has_permission_to("posts.*", None).await?);
    assert!(!user1.has_permission_to("articles.view", None).await?);
    assert!(!user1.has_permission_to("projects:view", None).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_wildcards)]
async fn can_check_non_wildcard_and_complex_permissions(_app: Application) -> laravel::Result<()> {
    fixtures().await?;
    let user1 = user("user1@test.com").await?;

    let permissions = [
        Permission::create("edit articles").await?,
        Permission::create("*.create,update,delete.*.test,course,finance").await?,
        Permission::create("papers,posts,projects,orders.*.test,test1,test2.*").await?,
        Permission::create("User::class.create,edit,view").await?,
    ];
    user1.give_permission_to(permissions).await?;

    assert!(user1.has_permission_to("edit articles", None).await?);
    assert!(user1.has_permission_to("invoices.delete.367463.finance", None).await?);
    assert!(user1.has_permission_to("projects.update.test2.test3", None).await?);
    assert!(user1.has_permission_to("User::class.edit", None).await?);
    assert!(!user1.has_permission_to("User::class.delete", None).await?);
    assert!(!user1.has_permission_to("User::class.*", None).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_wildcards)]
async fn throws_when_a_wildcard_permission_is_not_properly_formatted(_app: Application) -> laravel::Result<()> {
    fixtures().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;

    user1.give_permission_to(Permission::create("*..").await?).await?;
    let error = user1.has_permission_to("invoices.*", None).await.unwrap_err();
    assert!(error.is::<WildcardPermissionNotProperlyFormatted>());
    assert_eq!(
        error.to_string(),
        "Wildcard permission `*..` is not properly formatted."
    );

    user2
        .give_permission_to(Permission::create("articles,,edit").await?)
        .await?;
    assert!(
        user2
            .has_permission_to("articles.edit", None)
            .await
            .unwrap_err()
            .is::<WildcardPermissionNotProperlyFormatted>()
    );

    Ok(())
}

#[laravel::test(app = common::create_with_wildcards)]
async fn can_verify_permission_instances_and_ids(_app: Application) -> laravel::Result<()> {
    fixtures().await?;
    let user1 = user("user1@test.com").await?;

    let assigned = Permission::create("posts.*").await?;
    let other = Permission::create("comments.view").await?;
    user1.give_permission_to(&assigned).await?;

    assert!(user1.has_permission_to(&assigned, None).await?);
    assert!(user1.has_permission_to(assigned.id, None).await?);
    assert!(!user1.has_permission_to(&other, None).await?);
    // A name that no permission has is just not granted.
    assert!(!user1.has_permission_to("does-not-exist", None).await?);

    Ok(())
}
