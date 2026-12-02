//! The event tests of `tests/Traits/HasRolesTest.php` and `HasPermissionsTest.php`.

mod common;

use common::{User, fixtures};
use laravel::event;
use laravel::testing::prelude::*;
use laravel_permission::events::{PermissionAttached, PermissionDetached, RoleAttached, RoleDetached};
use laravel_permission::{HasPermissions, HasRoles, Permission, Role};

#[laravel::test(app = common::create_with_events)]
async fn fires_an_event_when_a_permission_is_added_or_removed(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let events = event::fake();

    f.user.give_permission_to(["edit-articles", "edit-news"]).await?;

    let ids = vec![
        Permission::find_by_name("edit-articles", None).await?.id,
        Permission::find_by_name("edit-news", None).await?.id,
    ];
    events.assert_dispatched_where::<PermissionAttached<User>>(|event| {
        event.model.id == f.user.id && event.permission_ids == ids
    });

    f.user.revoke_permission_to("edit-news").await?;
    events.assert_dispatched_where::<PermissionDetached<User>>(|event| {
        event.model.id == f.user.id && event.permissions.len() == 1 && event.permissions[0].name == "edit-news"
    });

    Ok(())
}

#[laravel::test(app = common::create_with_events)]
async fn fires_an_event_when_a_role_is_added_or_removed(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let events = event::fake();
    let role2 = Role::find_by_name("testRole2", None).await?;

    f.user.assign_role(["testRole", "testRole2"]).await?;
    events.assert_dispatched_where::<RoleAttached<User>>(|event| {
        event.model.id == f.user.id && event.role_ids == vec![f.user_role.id, role2.id]
    });

    f.user.remove_role("testRole").await?;
    events.assert_dispatched_where::<RoleDetached<User>>(|event| event.role_ids == vec![f.user_role.id]);

    Ok(())
}

#[laravel::test(app = common::create_with_events)]
async fn fires_events_for_roles_and_permissions_themselves(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let events = event::fake();

    f.user_role.give_permission_to("edit-articles").await?;
    events.assert_dispatched_where::<PermissionAttached<Role>>(|event| event.model.id == f.user_role.id);

    f.user_permission.assign_role("testRole2").await?;
    events.assert_dispatched::<RoleAttached<Permission>>();

    Ok(())
}

#[laravel::test(app = common::create_with_events)]
async fn fires_detach_events_when_syncing(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    f.user.assign_role("testRole").await?;
    f.user.give_permission_to("edit-articles").await?;

    let events = event::fake();

    f.user.sync_roles("testRole2").await?;
    events.assert_dispatched_where::<RoleDetached<User>>(|event| event.role_ids == vec![f.user_role.id]);
    events.assert_dispatched::<RoleAttached<User>>();

    f.user.sync_permissions("edit-news").await?;
    events.assert_dispatched_where::<PermissionDetached<User>>(|event| event.permissions[0].name == "edit-articles");
    events.assert_dispatched::<PermissionAttached<User>>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn does_not_fire_events_when_events_are_not_enabled(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let events = event::fake();

    f.user.assign_role("testRole").await?;
    f.user.give_permission_to("edit-articles").await?;
    f.user.remove_role("testRole").await?;
    f.user.revoke_permission_to("edit-articles").await?;

    events.assert_not_dispatched::<RoleAttached<User>>();
    events.assert_not_dispatched::<PermissionAttached<User>>();
    events.assert_not_dispatched::<RoleDetached<User>>();
    events.assert_not_dispatched::<PermissionDetached<User>>();

    Ok(())
}
