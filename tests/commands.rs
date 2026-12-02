//! Ported from `tests/Commands/CommandTest.php` and `TeamCommandTest.php`.

mod common;

use common::fixtures;
use laravel::testing::prelude::*;
use laravel_permission::{
    HasRoles, Permission, PermissionConfig, Role, TEAMS_MIGRATION, permissions_team_id, set_permissions_team_id,
};

#[laravel::test(app = common::create)]
async fn can_create_a_role_and_a_permission(app: Application) -> laravel::Result<()> {
    app.command("permission:create-role new-role")
        .await
        .assert_successful()
        .assert_error_output_contains("Role `new-role` created");
    assert_eq!(Role::find_by_name("new-role", None).await?.guard_name, "web");

    app.command("permission:create-role new-role")
        .await
        .assert_error_output_contains("Role `new-role` updated");
    assert_eq!(Role::query().count().await?, 1);

    app.command("permission:create-role new-role api")
        .await
        .assert_successful();
    assert_eq!(Role::find_by_name("new-role", Some("api")).await?.guard_name, "api");

    app.command("permission:create-permission new-permission")
        .await
        .assert_error_output_contains("Permission `new-permission` created");
    app.command("permission:create-permission new-permission")
        .await
        .assert_error_output_contains("Permission `new-permission` already exists");
    app.command("permission:create-permission new-permission api")
        .await
        .assert_successful();

    assert_eq!(Permission::query().count().await?, 2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_create_a_role_and_permissions_at_the_same_time(app: Application) -> laravel::Result<()> {
    app.command_args([
        "permission:create-role",
        "new-role",
        "web",
        "first permission | second permission",
    ])
    .await
    .assert_successful();

    let role = Role::find_by_name("new-role", None).await?;
    assert!(role.has_permission_to("first permission", None).await?);
    assert!(role.has_permission_to("second permission", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_show_permission_tables(app: Application) -> laravel::Result<()> {
    fixtures().await?;

    app.command("permission:show")
        .await
        .assert_successful()
        .assert_error_output_contains("Guard: web")
        .assert_error_output_contains("Guard: admin")
        .assert_output_contains("|               | testRole | testRole2 |")
        .assert_output_contains("| edit-articles |  ·       |  ·        |");

    Role::find_by_name("testRole", None)
        .await?
        .give_permission_to("edit-articles")
        .await?;

    app.command("permission:show web")
        .await
        .assert_output_contains("| edit-articles |  ✔       |  ·        |")
        .assert_error_output_missing("Guard: admin");

    app.command("permission:show web box")
        .await
        .assert_output_contains("│ edit-articles │  ✔       │  ·        │");

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn can_show_roles_by_teams(app: Application) -> laravel::Result<()> {
    fixtures().await?;
    Role::create("testRole_Team").team(1).await?;
    Role::create("testRole_Team").team(2).await?;

    app.command("permission:show web")
        .await
        .assert_output_contains("|               | Team ID: NULL        | Team ID: 1    | Team ID: 2    |")
        .assert_output_contains("|               | testRole | testRole2 | testRole_Team | testRole_Team |");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_assign_a_role_to_a_user(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    app.command(&format!("permission:assign-role testRole {} web user", f.user.id))
        .await
        .assert_successful()
        .assert_error_output_contains(&format!(
            "Role `testRole` assigned to user ID {} successfully.",
            f.user.id
        ));
    assert!(f.user.has_role("testRole", None).await?);
    assert_eq!(
        Role::query()
            .filter(laravel::db::col("name").eq("testRole"))
            .count()
            .await?,
        1
    );

    app.command("permission:assign-role testRole 99999 web user")
        .await
        .assert_failed()
        .assert_error_output_contains("User with ID 99999 not found.");

    app.command(&format!(
        "permission:assign-role testRole {} web non_existent_user",
        f.user.id
    ))
    .await
    .assert_failed()
    .assert_error_output_contains("User model class [non_existent_user] does not exist.");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn warns_about_team_ids_when_teams_are_disabled(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    app.command(&format!("permission:assign-role testRole {} --team-id=1", f.user.id))
        .await
        .assert_successful()
        .assert_error_output_contains("Teams feature disabled");

    app.command("permission:create-role new-role --team-id=1")
        .await
        .assert_error_output_contains("Teams feature disabled, argument --team-id has no effect");
    assert!(Role::find_by_name("new-role", None).await.is_err());

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn can_assign_roles_and_create_roles_for_teams(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    set_permissions_team_id(42);

    app.command(&format!("permission:assign-role testRole {} --team-id=1", f.user.id))
        .await
        .assert_successful();
    app.command(&format!("permission:assign-role testRole2 {} --team-id=2", f.user.id))
        .await
        .assert_successful();

    // The command restores the team it found.
    assert_eq!(permissions_team_id(), Some(42));

    set_permissions_team_id(1);
    assert_eq!(f.user.role_names().await?, ["testRole"]);
    set_permissions_team_id(2);
    assert_eq!(f.user.role_names().await?, ["testRole2"]);

    app.command("permission:create-role testRole --team-id=1")
        .await
        .assert_error_output_contains(
            "Role `testRole` already exists on the global team; argument --team-id has no effect",
        );

    app.command("permission:create-role team-role --team-id=3")
        .await
        .assert_successful();
    set_permissions_team_id(3);
    assert_eq!(Role::find_by_name("team-role", None).await?.team_id, Some(3));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn fails_to_setup_teams_when_the_feature_is_disabled(app: Application) {
    app.command("permission:setup-teams")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("Teams feature is disabled in your permission.php file.");
}

#[laravel::test]
async fn can_setup_teams_and_decline() {
    let base = std::env::temp_dir().join(format!("laravel-permission-teams-{}", std::process::id()));
    let migrations = base.join("database/migrations");
    std::fs::create_dir_all(&migrations).unwrap();
    std::fs::write(migrations.join("0000_00_00_000000_add_teams_fields.rs"), "").unwrap();

    let app = common::configure()
        .with_envs([("APP_BASE_PATH", base.to_str().unwrap())])
        .with_config(|config, _| config.section_mut::<PermissionConfig>().teams = true)
        .create();

    app.command("permission:setup-teams")
        .expects_confirmation("Proceed with the migration creation?", false)
        .await
        .assert_successful()
        .assert_error_output_contains("Setup teams migration already exists.");
    assert_eq!(std::fs::read_dir(&migrations).unwrap().count(), 1);

    app.command("permission:setup-teams")
        .expects_confirmation("Proceed with the migration creation?", true)
        .await
        .assert_successful()
        .assert_error_output_contains("Migration created successfully.");

    let written: Vec<String> = std::fs::read_dir(&migrations)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| !name.starts_with("0000"))
        .collect();
    assert_eq!(written.len(), 1);
    assert!(written[0].ends_with("_add_teams_fields.rs"));
    assert_eq!(
        std::fs::read_to_string(migrations.join(&written[0])).unwrap(),
        TEAMS_MIGRATION
    );

    std::fs::remove_dir_all(&base).unwrap();
}

#[laravel::test]
async fn can_publish_the_migration() {
    let base = std::env::temp_dir().join(format!("laravel-permission-publish-{}", std::process::id()));
    let migrations = base.join("database/migrations");

    let app = common::configure()
        .with_envs([("APP_BASE_PATH", base.to_str().unwrap())])
        .create();

    app.command("permission:publish")
        .await
        .assert_successful()
        .assert_error_output_contains("_create_permission_tables.rs");

    let files: Vec<_> = std::fs::read_dir(&migrations)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1);
    let contents = std::fs::read_to_string(&files[0]).unwrap();
    assert_eq!(contents, laravel_permission::migration());
    assert!(contents.contains("use laravel_permission::PermissionConfig;"));
    assert!(!contents.contains("crate::"));

    // A second publish keeps the copy unless forced.
    std::fs::write(&files[0], "changed").unwrap();
    app.command("permission:publish")
        .await
        .assert_successful()
        .assert_error_output_contains("already exists");
    assert_eq!(std::fs::read_to_string(&files[0]).unwrap(), "changed");

    app.command("permission:publish --force").await.assert_successful();
    assert_eq!(
        std::fs::read_to_string(&files[0]).unwrap(),
        laravel_permission::migration()
    );
    assert_eq!(std::fs::read_dir(&migrations).unwrap().count(), 1);

    std::fs::remove_dir_all(&base).unwrap();
}
