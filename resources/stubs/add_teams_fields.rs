//! `add_teams_fields`: adds the team column to the roles and model pivot tables, written by
//! `permission:setup-teams`.

use laravel::db::{self, AnyTransaction};
use laravel_permission::PermissionConfig;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let config = laravel::config().section::<PermissionConfig>().clone();
    let tables = &config.table_names;
    let pivot_role = config.pivot_role().to_owned();
    let pivot_permission = config.pivot_permission().to_owned();
    let morph_key = config.morph_key().to_owned();
    let team_key = config.teams_key().to_owned();

    if !config.teams {
        return Ok(());
    }

    if team_key.is_empty() {
        return Err(laravel::Error::msg(
            "Error: team_foreign_key on the permission configuration is empty.",
        ));
    }

    let sqlite = tx.driver() == db::Driver::Sqlite;

    if !tx.schema().has_column(&tables.roles, &team_key).await? {
        tx.schema()
            .alter(&tables.roles, |table| {
                table.big_integer(&team_key).unsigned().nullable().after("id");
                table.index([team_key.as_str()]).name("roles_team_foreign_key_index");

                table.drop_unique("roles_name_guard_name_unique");
                table.unique([team_key.as_str(), "name", "guard_name"]);
            })
            .await?;
    }

    if !tx.schema().has_column(&tables.model_has_permissions, &team_key).await? {
        tx.schema()
            .alter(&tables.model_has_permissions, |table| {
                table.big_integer(&team_key).unsigned().default(1);
                table
                    .index([team_key.as_str()])
                    .name("model_has_permissions_team_foreign_key_index");

                if !sqlite {
                    table.drop_foreign([pivot_permission.as_str()]);
                }
                table.drop_primary();

                table
                    .primary([
                        team_key.as_str(),
                        pivot_permission.as_str(),
                        morph_key.as_str(),
                        "model_type",
                    ])
                    .name("model_has_permissions_permission_model_type_primary");
                if !sqlite {
                    table
                        .foreign([pivot_permission.as_str()])
                        .references(&tables.permissions, ["id"])
                        .cascade_on_delete();
                }
            })
            .await?;
    }

    if !tx.schema().has_column(&tables.model_has_roles, &team_key).await? {
        tx.schema()
            .alter(&tables.model_has_roles, |table| {
                table.big_integer(&team_key).unsigned().default(1);
                table
                    .index([team_key.as_str()])
                    .name("model_has_roles_team_foreign_key_index");

                if !sqlite {
                    table.drop_foreign([pivot_role.as_str()]);
                }
                table.drop_primary();

                table
                    .primary([team_key.as_str(), pivot_role.as_str(), morph_key.as_str(), "model_type"])
                    .name("model_has_roles_role_model_type_primary");
                if !sqlite {
                    table
                        .foreign([pivot_role.as_str()])
                        .references(&tables.roles, ["id"])
                        .cascade_on_delete();
                }
            })
            .await?;
    }

    laravel_permission::forget_cached_permissions().await?;

    Ok(())
}
