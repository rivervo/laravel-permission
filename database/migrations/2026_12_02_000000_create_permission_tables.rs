//! `create_permission_tables`: the five tables, named by `PermissionConfig::table_names`.

use laravel::db::AnyTransaction;
use crate::PermissionConfig;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let config = laravel::config().section::<PermissionConfig>().clone();
    let teams = config.teams;
    let tables = &config.table_names;
    let pivot_role = config.pivot_role().to_owned();
    let pivot_permission = config.pivot_permission().to_owned();
    let morph_key = config.morph_key().to_owned();
    let team_key = config.teams_key().to_owned();

    if teams && team_key.is_empty() {
        return Err(laravel::Error::msg(
            "Error: team_foreign_key on the permission configuration is empty.",
        ));
    }

    tx.schema()
        .create(&tables.permissions, |table| {
            table.id(); // permission id
            table.string("name");
            table.string("guard_name");
            table.timestamps();

            table.unique(["name", "guard_name"]);
        })
        .await?;

    tx.schema()
        .create(&tables.roles, |table| {
            table.id(); // role id
            if teams {
                table.big_integer(&team_key).unsigned().nullable();
                table.index([team_key.as_str()]).name("roles_team_foreign_key_index");
            }
            table.string("name");
            table.string("guard_name");
            table.timestamps();

            if teams {
                table.unique([team_key.as_str(), "name", "guard_name"]);
            } else {
                table.unique(["name", "guard_name"]);
            }
        })
        .await?;

    tx.schema()
        .create(&tables.model_has_permissions, |table| {
            table.big_integer(&pivot_permission).unsigned();

            table.string("model_type");
            table.big_integer(&morph_key).unsigned();
            table
                .index([morph_key.as_str(), "model_type"])
                .name("model_has_permissions_model_id_model_type_index");

            table
                .foreign([pivot_permission.as_str()])
                .references(&tables.permissions, ["id"]) // permission id
                .cascade_on_delete();

            if teams {
                table.big_integer(&team_key).unsigned();
                table
                    .index([team_key.as_str()])
                    .name("model_has_permissions_team_foreign_key_index");

                table
                    .primary([team_key.as_str(), pivot_permission.as_str(), morph_key.as_str(), "model_type"])
                    .name("model_has_permissions_permission_model_type_primary");
            } else {
                table
                    .primary([pivot_permission.as_str(), morph_key.as_str(), "model_type"])
                    .name("model_has_permissions_permission_model_type_primary");
            }
        })
        .await?;

    tx.schema()
        .create(&tables.model_has_roles, |table| {
            table.big_integer(&pivot_role).unsigned();

            table.string("model_type");
            table.big_integer(&morph_key).unsigned();
            table
                .index([morph_key.as_str(), "model_type"])
                .name("model_has_roles_model_id_model_type_index");

            table
                .foreign([pivot_role.as_str()])
                .references(&tables.roles, ["id"]) // role id
                .cascade_on_delete();

            if teams {
                table.big_integer(&team_key).unsigned();
                table.index([team_key.as_str()]).name("model_has_roles_team_foreign_key_index");

                table
                    .primary([team_key.as_str(), pivot_role.as_str(), morph_key.as_str(), "model_type"])
                    .name("model_has_roles_role_model_type_primary");
            } else {
                table
                    .primary([pivot_role.as_str(), morph_key.as_str(), "model_type"])
                    .name("model_has_roles_role_model_type_primary");
            }
        })
        .await?;

    tx.schema()
        .create(&tables.role_has_permissions, |table| {
            table.big_integer(&pivot_permission).unsigned();
            table.big_integer(&pivot_role).unsigned();

            table
                .foreign([pivot_permission.as_str()])
                .references(&tables.permissions, ["id"]) // permission id
                .cascade_on_delete();

            table
                .foreign([pivot_role.as_str()])
                .references(&tables.roles, ["id"]) // role id
                .cascade_on_delete();

            table
                .primary([pivot_permission.as_str(), pivot_role.as_str()])
                .name("role_has_permissions_permission_id_role_id_primary");
        })
        .await?;

    crate::forget_cached_permissions().await?;

    Ok(())
}
