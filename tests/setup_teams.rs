//! Runs the migration `permission:setup-teams` writes against tables made without teams, as
//! `can setup teams upgrade` does in `tests/Commands/CommandTest.php`.

mod common;

#[path = "../resources/stubs/add_teams_fields.rs"]
mod add_teams_fields;

use common::user;
use laravel::db;
use laravel::testing::prelude::*;
use laravel_permission::{HasRoles, PermissionConfig, Role, set_permissions_team_id};

fn create() -> Application {
    common::configure_with(common::provider().ignore_migrations())
        .with_config(|config, _| config.section_mut::<PermissionConfig>().teams = true)
        .create()
}

/// The tables `create_permission_tables` makes without teams.
async fn create_tables_without_teams(tx: &mut db::AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("permissions", |table| {
            table.id();
            table.string("name");
            table.string("guard_name");
            table.timestamps();
            table.unique(["name", "guard_name"]);
        })
        .await?;
    tx.schema()
        .create("roles", |table| {
            table.id();
            table.string("name");
            table.string("guard_name");
            table.timestamps();
            table.unique(["name", "guard_name"]);
        })
        .await?;
    tx.schema()
        .create("model_has_permissions", |table| {
            table.big_integer("permission_id").unsigned();
            table.string("model_type");
            table.big_integer("model_id").unsigned();
            table
                .foreign(["permission_id"])
                .references("permissions", ["id"])
                .cascade_on_delete();
            table
                .primary(["permission_id", "model_id", "model_type"])
                .name("model_has_permissions_permission_model_type_primary");
        })
        .await?;
    tx.schema()
        .create("model_has_roles", |table| {
            table.big_integer("role_id").unsigned();
            table.string("model_type");
            table.big_integer("model_id").unsigned();
            table
                .foreign(["role_id"])
                .references("roles", ["id"])
                .cascade_on_delete();
            table
                .primary(["role_id", "model_id", "model_type"])
                .name("model_has_roles_role_model_type_primary");
        })
        .await?;
    tx.schema()
        .create("role_has_permissions", |table| {
            table.big_integer("permission_id").unsigned();
            table.big_integer("role_id").unsigned();
            table.primary(["permission_id", "role_id"]);
        })
        .await
}

async fn has_column(table: &str, column: &str) -> laravel::Result<bool> {
    let mut tx = db::default_connection()?.begin().await?;
    let has = tx.schema().has_column(table, column).await?;
    tx.commit().await?;
    Ok(has)
}

#[laravel::test(app = create)]
async fn the_teams_migration_upgrades_existing_tables(_app: Application) -> laravel::Result<()> {
    let mut tx = db::default_connection()?.begin().await?;
    create_tables_without_teams(&mut tx).await?;
    tx.commit().await?;

    assert!(!has_column("roles", "team_id").await?);

    for _ in 0..2 {
        // Running it twice changes nothing the second time.
        let mut tx = db::default_connection()?.begin().await?;
        add_teams_fields::migrate(&mut tx).await?;
        tx.commit().await?;
    }

    assert!(has_column("roles", "team_id").await?);
    assert!(has_column("model_has_roles", "team_id").await?);
    assert!(has_column("model_has_permissions", "team_id").await?);

    set_permissions_team_id(1);
    let role = Role::create("new-role").await?;
    assert_eq!(role.team_id, Some(1));
    // The same name may now exist in another team.
    assert_eq!(Role::create("new-role").team(2).await?.team_id, Some(2));

    let user = user("user@test.com").await?;
    user.assign_role("new-role").await?;
    assert!(user.has_role("new-role", None).await?);

    Ok(())
}
