//! Ported from `tests/Traits/HasPermissionsTest.php`.

mod common;

use common::{User, fixtures, user};
use laravel::testing::prelude::*;
use laravel_permission::{
    GuardDoesNotMatch, HasPermissions, HasRoles, Permission, PermissionDoesNotExist, PermissionRef, Role,
};
use serde_json::json;

#[laravel::test(app = common::create)]
async fn can_assign_a_permission_to_a_user(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to(&f.user_permission).await?;

    assert!(f.user.has_permission_to(&f.user_permission, None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_check_a_permission_by_its_id(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to(&f.user_permission).await?;

    assert!(f.user.has_permission_to(f.user_permission.id, None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_assign_a_permission_to_a_user_with_a_non_default_guard(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.admin.give_permission_to(&f.admin_permission).await?;

    assert!(f.admin.has_permission_to(&f.admin_permission, None).await?);
    assert!(f.admin.has_permission_to("admin-permission", Some("admin")).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn throws_when_assigning_a_permission_that_does_not_exist(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    let error = f
        .user
        .give_permission_to("permission-does-not-exist")
        .await
        .unwrap_err();

    assert!(error.is::<PermissionDoesNotExist>());
    assert_eq!(
        error.to_string(),
        "There is no permission named `permission-does-not-exist` for guard `web`."
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn throws_when_assigning_a_permission_from_a_different_guard(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    let error = f.user.give_permission_to(&f.admin_permission).await.unwrap_err();
    assert!(error.is::<GuardDoesNotMatch>());
    assert_eq!(
        error.to_string(),
        "The given role or permission should use guard `web` instead of `admin`."
    );

    let error = f.user.give_permission_to("admin-permission").await.unwrap_err();
    assert!(error.is::<PermissionDoesNotExist>());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_revoke_a_permission_from_a_user(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to(&f.user_permission).await?;
    assert!(f.user.has_permission_to(&f.user_permission, None).await?);

    f.user.revoke_permission_to(&f.user_permission).await?;
    assert!(!f.user.has_permission_to(&f.user_permission, None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn silently_ignores_values_that_cannot_be_resolved_when_revoking_a_list(
    _app: Application,
) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to("edit-articles").await?;
    f.user
        .revoke_permission_to(["edit-articles", "permission-does-not-exist"])
        .await?;

    assert!(!f.user.has_permission_to("edit-articles", None).await?);

    let error = f
        .user
        .revoke_permission_to("permission-does-not-exist")
        .await
        .unwrap_err();
    assert!(error.is::<PermissionDoesNotExist>());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_scope_users_using_a_string_an_id_and_a_list(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;

    user1.give_permission_to(["edit-articles", "edit-news"]).await?;
    f.user_role.give_permission_to("edit-articles").await?;
    user2.assign_role("testRole").await?;

    let by_name = User::query()
        .filter(User::with_permission("edit-articles").await?)
        .count()
        .await?;
    let by_id = User::query()
        .filter(User::with_permission(f.user_permission.id).await?)
        .count()
        .await?;
    let by_list = User::query()
        .filter(User::with_permission(["edit-news", "edit-articles"]).await?)
        .count()
        .await?;
    let only_news = User::query()
        .filter(User::with_permission("edit-news").await?)
        .count()
        .await?;
    let without = User::query()
        .filter(User::without_permission("edit-news").await?)
        .count()
        .await?;

    assert_eq!(by_name, 2);
    assert_eq!(by_id, 2);
    assert_eq!(by_list, 2);
    assert_eq!(only_news, 1);
    // The fixture user and user2 have no `edit-news`.
    assert_eq!(without, 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_scope_users_without_direct_permissions_only_role(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;
    user("user3@test.com").await?;

    f.user_role.give_permission_to("edit-articles").await?;
    user1.assign_role("testRole").await?;
    user2.assign_role("testRole").await?;

    let scoped = User::query()
        .filter(User::with_permission("edit-articles").await?)
        .count()
        .await?;
    let without = User::query()
        .filter(User::without_permission("edit-articles").await?)
        .count()
        .await?;

    assert_eq!(scoped, 2);
    assert_eq!(without, 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn throws_when_scoping_a_permission_that_does_not_exist_or_belongs_to_another_guard(
    _app: Application,
) -> laravel::Result<()> {
    fixtures().await?;

    assert!(
        User::with_permission("not defined permission")
            .await
            .unwrap_err()
            .is::<PermissionDoesNotExist>()
    );
    assert!(
        User::with_permission("admin-permission")
            .await
            .unwrap_err()
            .is::<PermissionDoesNotExist>()
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn deletes_pivot_rows_when_deleting_the_model(app: Application) -> laravel::Result<()> {
    fixtures().await?;
    let user = user("user@test.com").await?;
    let id = user.id;

    user.assign_role("testRole").await?;
    user.give_permission_to("edit-articles").await?;

    app.assert_database_has("model_has_roles", json!({ "model_id": id }))
        .await;
    app.assert_database_has("model_has_permissions", json!({ "model_id": id }))
        .await;

    user.delete().await?;

    app.assert_database_missing("model_has_roles", json!({ "model_id": id }))
        .await;
    app.assert_database_missing("model_has_permissions", json!({ "model_id": id }))
        .await;

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_give_and_revoke_multiple_permissions(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user_role.give_permission_to(["edit-articles", "edit-news"]).await?;
    assert_eq!(f.user_role.permissions().await?.len(), 2);

    f.user_role.revoke_permission_to(["edit-articles", "edit-news"]).await?;
    assert_eq!(f.user_role.permissions().await?.len(), 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_give_and_revoke_permission_models(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let models = vec![
        Permission::find_by_name("edit-articles", None).await?,
        Permission::find_by_name("edit-news", None).await?,
    ];

    f.user_role.give_permission_to(&models).await?;
    assert_eq!(f.user_role.permissions().await?.len(), 2);

    f.user_role.revoke_permission_to(&models).await?;
    assert_eq!(f.user_role.permissions().await?.len(), 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn throws_when_the_permission_does_not_exist(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(
        f.user
            .has_permission_to("does-not-exist", None)
            .await
            .unwrap_err()
            .is::<PermissionDoesNotExist>()
    );
    assert!(
        f.user
            .has_permission_to("admin-permission", None)
            .await
            .unwrap_err()
            .is::<PermissionDoesNotExist>()
    );
    assert!(!f.user.check_permission_to("does-not-exist", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_determine_any_and_all_permissions(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(!f.user.has_any_permission(["edit-news", "edit-articles"]).await?);

    f.user.give_permission_to("edit-news").await?;
    assert!(f.user.has_any_permission(["edit-news", "edit-articles"]).await?);
    assert!(!f.user.has_all_permissions(["edit-news", "edit-articles"]).await?);
    // Unknown permissions count as missing rather than failing.
    assert!(f.user.has_any_permission(["edit-news", "does-not-exist"]).await?);

    f.user.give_permission_to("edit-articles").await?;
    assert!(f.user.has_all_permissions(["edit-news", "edit-articles"]).await?);
    assert!(
        !f.user
            .has_all_permissions(["edit-news", "edit-articles", "does-not-exist"])
            .await?
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_determine_permissions_via_role(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user_role.give_permission_to("edit-articles").await?;
    f.user.assign_role("testRole").await?;

    assert!(f.user.has_any_permission(["edit-news", "edit-articles"]).await?);
    assert!(f.user.has_permission_to("edit-articles", None).await?);
    assert!(!f.user.has_direct_permission("edit-articles").await?);

    f.user_role.give_permission_to("edit-news").await?;
    assert!(f.user.has_all_permissions(["edit-news", "edit-articles"]).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_list_permissions_via_roles_and_all_permissions(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let role2 = Role::find_by_name("testRole2", None).await?;

    f.user_role.give_permission_to("edit-news").await?;
    role2.give_permission_to("edit-articles").await?;
    f.user.assign_role(["testRole", "testRole2"]).await?;
    f.user.give_permission_to("edit-blog").await?;

    let via_roles: Vec<String> = f
        .user
        .permissions_via_roles()
        .await?
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(via_roles, ["edit-articles", "edit-news"]);

    let all: Vec<String> = f.user.all_permissions().await?.into_iter().map(|p| p.name).collect();
    assert_eq!(all, ["edit-articles", "edit-news", "edit-blog"]);

    assert_eq!(f.user.permission_names().await?, ["edit-blog"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_sync_permissions(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to("edit-news").await?;
    f.user.sync_permissions(["edit-articles", "edit-blog"]).await?;

    assert!(f.user.has_direct_permission("edit-articles").await?);
    assert!(f.user.has_direct_permission("edit-blog").await?);
    assert!(!f.user.has_direct_permission("edit-news").await?);

    // Duplicates and empty names are skipped.
    f.user
        .sync_permissions(vec![
            PermissionRef::from("edit-articles"),
            PermissionRef::from(f.user_permission.id),
            PermissionRef::from(""),
        ])
        .await?;
    assert_eq!(f.user.permission_names().await?, ["edit-articles"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn sync_permission_error_does_not_detach_permissions(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to("edit-news").await?;

    assert!(
        f.user
            .sync_permissions(["edit-articles", "permission-that-does-not-exist"])
            .await
            .unwrap_err()
            .is::<PermissionDoesNotExist>()
    );
    assert!(f.user.has_direct_permission("edit-news").await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn does_not_fail_when_giving_a_permission_already_given(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to("edit-news").await?;
    f.user.give_permission_to("edit-news").await?;
    f.user.give_permission_to(["edit-news", "edit-articles"]).await?;

    assert_eq!(f.user.permission_names().await?, ["edit-articles", "edit-news"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_check_many_and_any_direct_permissions(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.give_permission_to(["edit-articles", "edit-news"]).await?;

    assert!(
        f.user
            .has_all_direct_permissions(["edit-news", "edit-articles"])
            .await?
    );
    assert!(f.user.has_all_direct_permissions("edit-news").await?);
    assert!(
        !f.user
            .has_all_direct_permissions(["edit-news", "edit-articles", "edit-blog"])
            .await?
    );

    f.user.revoke_permission_to(["edit-articles", "edit-news"]).await?;
    f.user.give_permission_to("edit-blog").await?;
    assert!(f.user.has_any_direct_permission(["edit-news", "edit-blog"]).await?);
    assert!(!f.user.has_any_direct_permission(["edit-news", "edit-articles"]).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_check_a_permission_of_a_given_guard(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    Permission::create("do_that").guard("api").await?;

    // The user only uses the `web` guard, so a permission of `api` doesn't match.
    assert!(
        f.user
            .give_permission_to(Permission::find_by_name("do_that", Some("api")).await?)
            .await
            .unwrap_err()
            .is::<GuardDoesNotMatch>()
    );

    Ok(())
}
