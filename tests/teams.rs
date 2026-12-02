//! Ported from `tests/Traits/TeamHasRolesTest.php`, `TeamHasPermissionsTest.php` and
//! `TeamScopeTest.php`.

mod common;

use common::{Team, User, fixtures, user};
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel_permission::{HasPermissions, HasRoles, Role, RoleAlreadyExists, TeamsNotEnabled, set_permissions_team_id};
use serde_json::json;

/// `setUpTeams()`: the fixtures are global roles, then the current team is 1.
async fn set_up_teams() -> laravel::Result<common::Fixtures> {
    let fixtures = fixtures().await?;
    set_permissions_team_id(1);
    Ok(fixtures)
}

async fn role(name: &str, team: Option<i64>) -> laravel::Result<Role> {
    Ok(Role::query()
        .filter(laravel::db::col("name").eq(name) & laravel::db::col("team_id").eq(team))
        .first::<Role>()
        .await?
        .expect("the role exists"))
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

#[laravel::test(app = common::create_with_teams)]
async fn deletes_pivot_table_entries_of_every_team_when_deleting_models(app: Application) -> laravel::Result<()> {
    set_up_teams().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;
    let (id1, id2) = (user1.id, user2.id);

    set_permissions_team_id(1);
    user1.assign_role("testRole").await?;
    user1.give_permission_to("edit-articles").await?;
    user2.assign_role("testRole").await?;
    user2.give_permission_to("edit-articles").await?;
    set_permissions_team_id(2);
    user1.give_permission_to("edit-news").await?;

    user1.delete().await?;

    set_permissions_team_id(1);
    app.assert_database_missing("model_has_permissions", json!({ "model_id": id1 }))
        .await;
    app.assert_database_missing("model_has_roles", json!({ "model_id": id1 }))
        .await;
    app.assert_database_has("model_has_permissions", json!({ "model_id": id2 }))
        .await;
    app.assert_database_has("model_has_roles", json!({ "model_id": id2 }))
        .await;

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn can_assign_same_and_different_roles_on_same_user_different_teams(_app: Application) -> laravel::Result<()> {
    let f = set_up_teams().await?;

    Role::create("testRole3").await?; // team 1, the current team
    Role::create("testRole3").team(2).await?;
    Role::create("testRole4").team(None).await?; // a global role

    let role3_team1 = role("testRole3", Some(1)).await?;
    let role3_team2 = role("testRole3", Some(2)).await?;
    let role4 = role("testRole4", None).await?;

    set_permissions_team_id(1);
    f.user.assign_role(["testRole", "testRole2"]).await?;

    set_permissions_team_id(2);
    f.user.assign_role(["testRole", "testRole3"]).await?;

    set_permissions_team_id(1);
    assert_eq!(sorted(f.user.role_names().await?), ["testRole", "testRole2"]);
    assert!(f.user.has_exact_roles(["testRole", "testRole2"], None).await?);

    f.user.assign_role(["testRole3", "testRole4"]).await?;
    assert!(
        f.user
            .has_exact_roles(["testRole", "testRole2", "testRole3", "testRole4"], None)
            .await?
    );
    assert!(f.user.has_role(&role3_team1, None).await?);
    assert!(f.user.has_role(&role4, None).await?);

    set_permissions_team_id(2);
    assert_eq!(sorted(f.user.role_names().await?), ["testRole", "testRole3"]);
    assert!(f.user.has_exact_roles(["testRole", "testRole3"], None).await?);
    assert!(f.user.has_role(&role3_team2, None).await?);
    f.user.assign_role("testRole4").await?;
    assert!(
        f.user
            .has_exact_roles(["testRole", "testRole3", "testRole4"], None)
            .await?
    );
    assert!(f.user.has_role(&role4, None).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn can_sync_or_remove_roles_without_detach_on_different_teams(_app: Application) -> laravel::Result<()> {
    let f = set_up_teams().await?;
    Role::create("testRole3").team(2).await?;

    set_permissions_team_id(1);
    f.user.sync_roles(["testRole", "testRole2"]).await?;

    set_permissions_team_id(2);
    f.user.sync_roles(["testRole", "testRole3"]).await?;

    set_permissions_team_id(1);
    assert_eq!(sorted(f.user.role_names().await?), ["testRole", "testRole2"]);

    f.user.remove_role("testRole").await?;
    assert_eq!(f.user.role_names().await?, ["testRole2"]);

    set_permissions_team_id(2);
    assert_eq!(sorted(f.user.role_names().await?), ["testRole", "testRole3"]);

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn can_scope_users_on_different_teams(_app: Application) -> laravel::Result<()> {
    let f = set_up_teams().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;

    set_permissions_team_id(2);
    user1.assign_role(&f.user_role).await?;
    user2.assign_role("testRole2").await?;

    set_permissions_team_id(1);
    user1.assign_role("testRole").await?;

    let count = |condition| async move { User::query().filter(condition).count().await };

    set_permissions_team_id(2);
    assert_eq!(count(User::with_role(&f.user_role, None).await?).await?, 1);
    assert_eq!(count(User::with_role(["testRole", "testRole2"], None).await?).await?, 2);
    // The fixture user and user2 don't have `testRole` in team 2.
    assert_eq!(count(User::without_role("testRole", None).await?).await?, 2);

    set_permissions_team_id(1);
    assert_eq!(count(User::with_role(&f.user_role, None).await?).await?, 1);
    assert_eq!(count(User::with_role("testRole2", None).await?).await?, 0);

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn gives_permissions_per_team(_app: Application) -> laravel::Result<()> {
    let f = set_up_teams().await?;

    set_permissions_team_id(1);
    f.user.give_permission_to(["edit-articles", "edit-news"]).await?;

    set_permissions_team_id(2);
    f.user.give_permission_to("edit-blog").await?;
    assert_eq!(f.user.permission_names().await?, ["edit-blog"]);
    assert!(!f.user.has_permission_to("edit-articles", None).await?);

    set_permissions_team_id(1);
    assert_eq!(f.user.permission_names().await?, ["edit-articles", "edit-news"]);
    assert!(f.user.has_permission_to("edit-articles", None).await?);
    assert!(!f.user.has_permission_to("edit-blog", None).await?);

    f.user.sync_permissions("edit-blog").await?;
    assert_eq!(f.user.permission_names().await?, ["edit-blog"]);

    set_permissions_team_id(2);
    assert_eq!(f.user.permission_names().await?, ["edit-blog"]);

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn roles_of_another_team_grant_nothing(_app: Application) -> laravel::Result<()> {
    let f = set_up_teams().await?;
    f.user_role.give_permission_to("edit-articles").await?;

    set_permissions_team_id(2);
    f.user.assign_role("testRole").await?;
    assert!(f.user.has_permission_to("edit-articles", None).await?);

    set_permissions_team_id(1);
    assert!(!f.user.has_permission_to("edit-articles", None).await?);

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn roles_are_unique_per_team(_app: Application) -> laravel::Result<()> {
    set_up_teams().await?;

    Role::create("team role").await?;
    assert!(Role::create("team role").await.unwrap_err().is::<RoleAlreadyExists>());
    // A global role of the same name conflicts with every team.
    assert!(Role::create("testRole").await.unwrap_err().is::<RoleAlreadyExists>());

    set_permissions_team_id(2);
    let other = Role::create("team role").await?;
    assert_eq!(other.team_id, Some(2));

    // `findByName` sees the global roles and the current team's.
    assert_eq!(Role::find_by_name("team role", None).await?.id, other.id);

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn lists_and_scopes_the_teams_of_a_user(_app: Application) -> laravel::Result<()> {
    let f = set_up_teams().await?;
    let team1 = create!(Team { name: "one" }).await?;
    let team2 = create!(Team { name: "two" }).await?;
    let other = user("other@test.com").await?;

    set_permissions_team_id(team1.id);
    f.user.assign_role("testRole").await?;
    f.user.assign_role("testRole2").await?;
    set_permissions_team_id(team2.id);
    f.user.assign_role("testRole").await?;
    other.assign_role("testRole").await?;

    let teams: Vec<String> = f
        .user
        .teams::<Team>()
        .get()
        .await?
        .into_iter()
        .map(|team| team.name)
        .collect();
    assert_eq!(sorted(teams), ["one", "two"]);

    let in_team1 = User::query().filter(User::in_team([team1.id])?).count().await?;
    let not_in_team1 = User::query().filter(User::not_in_team([team1.id])?).count().await?;
    let in_both = User::query()
        .filter(User::in_team([team1.id, team2.id])?)
        .count()
        .await?;

    assert_eq!(in_team1, 1);
    assert_eq!(not_in_team1, 1);
    assert_eq!(in_both, 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_team_scope_needs_teams(_app: Application) -> laravel::Result<()> {
    assert!(User::in_team([1]).unwrap_err().is::<TeamsNotEnabled>());

    Ok(())
}
