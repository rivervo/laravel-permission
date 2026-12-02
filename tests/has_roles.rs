//! Ported from `tests/Traits/HasRolesTest.php`.

mod common;

use common::{User, fixtures, user};
use laravel::testing::prelude::*;
use laravel_permission::{GuardDoesNotMatch, HasPermissions, HasRoles, Permission, Role, RoleDoesNotExist, RoleRef};

#[laravel::test(app = common::create)]
async fn can_assign_and_remove_a_role(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(!f.user.has_role("testRole", None).await?);

    f.user.assign_role("testRole").await?;
    assert!(f.user.has_role("testRole", None).await?);

    f.user.remove_role("testRole").await?;
    assert!(!f.user.has_role("testRole", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_assign_and_remove_a_role_on_a_permission(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user_permission.assign_role("testRole").await?;
    assert!(f.user_permission.has_role("testRole", None).await?);

    f.user_permission.remove_role("testRole").await?;
    assert!(!f.user_permission.has_role("testRole", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_assign_and_remove_a_role_using_an_object_or_an_id(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.assign_role(&f.user_role).await?;
    assert!(f.user.has_role(&f.user_role, None).await?);
    f.user.remove_role(&f.user_role).await?;
    assert!(!f.user.has_role(&f.user_role, None).await?);

    f.user.assign_role(f.user_role.id).await?;
    assert!(f.user.has_role(f.user_role.id, None).await?);
    f.user.remove_role(f.user_role.id).await?;
    assert!(!f.user.has_role(f.user_role.id, None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_assign_and_remove_multiple_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user
        .assign_role(vec![
            RoleRef::from("testRole"),
            RoleRef::from(Role::find_by_name("testRole2", None).await?),
        ])
        .await?;
    assert!(f.user.has_role("testRole", None).await?);
    assert!(f.user.has_role("testRole2", None).await?);

    f.user.remove_role(["testRole", "testRole2"]).await?;
    assert!(!f.user.has_role("testRole", None).await?);
    assert!(!f.user.has_role("testRole2", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn does_not_remove_already_associated_roles_when_assigning_new_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.assign_role("testRole").await?;
    f.user.assign_role("testRole2").await?;
    f.user.assign_role("testRole").await?;

    assert_eq!(f.user.role_names().await?, ["testRole", "testRole2"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn throws_when_assigning_a_role_that_does_not_exist(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    let error = f.user.assign_role("evil-emperor").await.unwrap_err();
    assert!(error.is::<RoleDoesNotExist>());
    assert_eq!(
        error.to_string(),
        "There is no role named `evil-emperor` for guard `web`."
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_only_assign_roles_from_the_correct_guard(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(
        f.user
            .assign_role("testAdminRole")
            .await
            .unwrap_err()
            .is::<RoleDoesNotExist>()
    );
    assert!(
        f.user
            .assign_role(&f.admin_role)
            .await
            .unwrap_err()
            .is::<GuardDoesNotMatch>()
    );
    assert!(
        f.admin
            .assign_role(&f.user_role)
            .await
            .unwrap_err()
            .is::<GuardDoesNotMatch>()
    );

    f.admin.assign_role("testAdminRole").await?;
    assert!(f.admin.has_role("testAdminRole", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_sync_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.assign_role("testRole").await?;
    f.user.sync_roles("testRole2").await?;
    assert_eq!(f.user.role_names().await?, ["testRole2"]);

    f.user.sync_roles(["testRole", "testRole2"]).await?;
    assert_eq!(f.user.role_names().await?, ["testRole", "testRole2"]);

    // Empty names are skipped, and duplicates count once.
    f.user.sync_roles(["testRole", "", "testRole"]).await?;
    assert_eq!(f.user.role_names().await?, ["testRole"]);

    f.user.sync_roles(Vec::<&str>::new()).await?;
    assert!(f.user.role_names().await?.is_empty());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_sync_roles_on_a_permission(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user_permission.assign_role("testRole").await?;
    f.user_permission.sync_roles("testRole2").await?;

    assert_eq!(f.user_permission.role_names().await?, ["testRole2"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn sync_roles_error_does_not_detach_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.assign_role("testRole").await?;

    assert!(
        f.user
            .sync_roles(["testRole2", "role-that-does-not-exist"])
            .await
            .unwrap_err()
            .is::<RoleDoesNotExist>()
    );
    assert!(f.user.has_role("testRole", None).await?);

    assert!(
        f.user
            .sync_roles(&f.admin_role)
            .await
            .unwrap_err()
            .is::<GuardDoesNotMatch>()
    );
    assert!(f.user.has_role("testRole", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_scope_users_by_role(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;

    user1.assign_role("testRole").await?;
    user2.assign_role("testRole2").await?;

    let count = |condition| async move { User::query().filter(condition).count().await };

    assert_eq!(count(User::with_role("testRole", None).await?).await?, 1);
    assert_eq!(count(User::without_role("testRole", None).await?).await?, 2);
    assert_eq!(count(User::with_role(["testRole", "testRole2"], None).await?).await?, 2);
    assert_eq!(
        count(User::without_role(["testRole", "testRole2"], None).await?).await?,
        1
    );
    assert_eq!(
        count(User::with_role(vec![RoleRef::from(f.user_role.id), RoleRef::from("testRole2")], None).await?).await?,
        2
    );
    assert_eq!(count(User::with_role(&f.user_role, None).await?).await?, 1);
    assert_eq!(count(User::with_role("testRole", Some("web")).await?).await?, 1);

    assert!(
        User::with_role("testAdminRole", None)
            .await
            .unwrap_err()
            .is::<RoleDoesNotExist>()
    );
    assert!(
        User::with_role("role not defined", None)
            .await
            .unwrap_err()
            .is::<RoleDoesNotExist>()
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_determine_that_a_user_has_one_of_the_given_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    Role::create("second role").await?;

    assert!(!f.user.has_role(Role::all().await?, None).await?);

    f.user.assign_role(&f.user_role).await?;

    assert!(f.user.has_role(Role::all().await?, None).await?);
    assert!(f.user.has_any_role(Role::all().await?).await?);
    assert!(f.user.has_any_role("testRole").await?);
    assert!(!f.user.has_any_role("role does not exist").await?);
    assert!(f.user.has_any_role(["testRole"]).await?);
    assert!(f.user.has_any_role(["testRole", "role does not exist"]).await?);
    assert!(!f.user.has_any_role(["role does not exist"]).await?);
    assert!(f.user.has_any_role(["testRole", "role does not exist"]).await?);
    assert!(f.user.has_role("testRole|second role", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_determine_that_a_user_has_all_of_the_given_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(!f.user.has_all_roles(Role::all().await?.remove(0), None).await?);
    assert!(!f.user.has_all_roles("testRole", None).await?);
    assert!(!f.user.has_all_roles(Role::all().await?, None).await?);

    Role::create("second role").await?;
    f.user.assign_role(&f.user_role).await?;

    assert!(f.user.has_all_roles("testRole", None).await?);
    assert!(f.user.has_all_roles("testRole", Some("web")).await?);
    assert!(!f.user.has_all_roles("testRole", Some("fakeGuard")).await?);

    assert!(!f.user.has_all_roles(["testRole", "second role"], None).await?);
    assert!(!f.user.has_all_roles(["testRole", "second role"], Some("web")).await?);

    f.user.assign_role("second role").await?;

    assert!(f.user.has_all_roles(["testRole", "second role"], None).await?);
    assert!(f.user.has_all_roles(["testRole", "second role"], Some("web")).await?);
    assert!(
        !f.user
            .has_all_roles(["testRole", "second role"], Some("fakeGuard"))
            .await?
    );
    assert!(f.user.has_all_roles("testRole|second role", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_determine_that_a_user_has_exact_all_of_the_given_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(!f.user.has_exact_roles(Role::all().await?.remove(0), None).await?);
    assert!(!f.user.has_exact_roles("testRole", None).await?);
    assert!(!f.user.has_exact_roles(Role::all().await?, None).await?);

    Role::create("second role").await?;
    f.user.assign_role(&f.user_role).await?;

    assert!(f.user.has_exact_roles("testRole", None).await?);
    assert!(f.user.has_exact_roles("testRole", Some("web")).await?);
    assert!(!f.user.has_exact_roles("testRole", Some("fakeGuard")).await?);
    assert!(!f.user.has_exact_roles(["testRole", "second role"], None).await?);

    f.user.assign_role("second role").await?;
    assert!(f.user.has_exact_roles(["testRole", "second role"], None).await?);
    assert!(
        !f.user
            .has_exact_roles(["testRole", "second role"], Some("fakeGuard"))
            .await?
    );

    Role::create("third role").await?;
    f.user.assign_role("third role").await?;
    assert!(!f.user.has_exact_roles(["testRole", "second role"], None).await?);
    assert!(
        f.user
            .has_exact_roles(["testRole", "second role", "third role"], None)
            .await?
    );

    // `can check exact roles using a pipe-delimited string`.
    assert!(f.user.has_exact_roles("testRole|second role|third role", None).await?);
    assert!(!f.user.has_exact_roles("testRole|second role", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn respects_the_guard_when_checking_role_models(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(!f.user.has_role("testAdminRole", None).await?);
    assert!(!f.user.has_role(&f.admin_role, None).await?);

    f.user.assign_role("testRole").await?;
    assert!(f.user.has_any_role(["testRole", "testAdminRole"]).await?);
    assert!(!f.user.has_role(&f.user_role, Some("admin")).await?);
    assert!(f.user.has_role(&f.user_role, Some("web")).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_retrieve_role_names_and_permission_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.assign_role(["testRole", "testRole2"]).await?;
    assert_eq!(f.user.role_names().await?, ["testRole", "testRole2"]);

    let permission = Permission::find_by_name("edit-news", None).await?;
    permission.assign_role("testRole").await?;
    assert!(f.user.has_permission_to("edit-news", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_teams_relation_is_empty_when_teams_are_disabled(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.assign_role("testRole").await?;

    assert!(f.user.teams::<common::Team>().get().await?.is_empty());

    Ok(())
}
