//! Ported from `tests/Integration/GateTest.php` and `CustomGateTest.php`.

mod common;

use common::{User, fixtures};
use laravel::auth::Authorizable;
use laravel::testing::prelude::*;
use laravel_permission::{
    HasPermissions, HasRoles, Permission, PermissionConfig, PermissionServiceProvider, permission_to,
};

#[laravel::test(app = common::create)]
async fn can_determine_if_a_user_has_a_permission(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(!f.user.can(permission_to("edit-articles"), ()).await?);
    assert!(!f.user.can(permission_to("non-existing-permission"), ()).await?);
    assert!(!f.user.can(permission_to("admin-permission"), ()).await?);

    f.user.give_permission_to("edit-articles").await?;
    assert!(f.user.can(permission_to("edit-articles"), ()).await?);
    f.user.authorize(permission_to("edit-articles"), ()).await?;

    let denied = f.user.authorize(permission_to("edit-news"), ()).await.unwrap_err();
    assert_eq!(denied.status(), 403);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_determine_if_a_user_has_a_permission_through_roles(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user_role.give_permission_to(&f.user_permission).await?;
    f.user.assign_role(&f.user_role).await?;

    assert!(f.user.has_permission_to(&f.user_permission, None).await?);
    assert!(f.user.can(permission_to("edit-articles"), ()).await?);
    assert!(!f.user.can(permission_to("non-existing-permission"), ()).await?);
    assert!(!f.user.can(permission_to("admin-permission"), ()).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_determine_if_a_user_with_a_different_guard_has_a_permission(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.admin_role.give_permission_to(&f.admin_permission).await?;
    f.admin.assign_role(&f.admin_role).await?;

    assert!(f.admin.has_permission_to(&f.admin_permission, None).await?);
    assert!(f.admin.can(permission_to("admin-permission"), ()).await?);
    assert!(
        f.admin
            .can(permission_to("admin-permission").guard("admin"), ())
            .await?
    );
    assert!(!f.admin.can(permission_to("edit-articles"), ()).await?);

    Ok(())
}

fn with_before_hook() -> Application {
    let provider = common::provider()
        .before(async |_user: User, ability: String| Ok((ability == "the-ability-of-a-policy").then_some(true)));

    common::configure_with(provider).create()
}

#[laravel::test(app = with_before_hook)]
async fn allows_other_gate_before_callbacks_to_run(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    assert!(!f.user.has_permission_to("edit-articles", None).await?);
    assert!(f.user.can(permission_to("the-ability-of-a-policy"), ()).await?);
    assert!(!f.user.can(permission_to("edit-articles"), ()).await?);

    Ok(())
}

fn without_the_check() -> Application {
    common::configure_with(PermissionServiceProvider::new().model::<User>())
        .with_config(|config, _| {
            config
                .section_mut::<PermissionConfig>()
                .register_permission_check_method = false;
        })
        .create()
}

#[laravel::test(app = without_the_check)]
async fn the_check_can_be_turned_off(_app: Application) -> laravel::Result<()> {
    let user = common::user("test@user.com").await?;
    Permission::create("edit-articles").await?;
    user.give_permission_to("edit-articles").await?;

    assert!(user.has_permission_to("edit-articles", None).await?);
    assert!(!user.can(permission_to("edit-articles"), ()).await?);

    Ok(())
}
