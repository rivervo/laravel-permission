//! Ported from `tests/Traits/HasAssignedModelsTest.php`.

mod common;

use common::{Admin, User, fixtures, user};
use laravel::testing::prelude::*;
use laravel_permission::{HasRoles, set_permissions_team_id};
use serde_json::json;

async fn names(role: &laravel_permission::Role) -> laravel::Result<Vec<String>> {
    let mut emails: Vec<String> = role.users::<User>().get().await?.into_iter().map(|u| u.email).collect();
    emails.sort();
    Ok(emails)
}

#[laravel::test(app = common::create)]
async fn can_assign_a_role_to_models(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;

    f.user_role
        .assign_to_models::<User>([user1.id, user2.id, user1.id])
        .await?;
    assert_eq!(names(&f.user_role).await?, ["user1@test.com", "user2@test.com"]);

    // Already assigned models stay, and new ones are added.
    f.user_role.assign_to_models::<User>([user1.id, f.user.id]).await?;
    assert_eq!(
        names(&f.user_role).await?,
        ["test@user.com", "user1@test.com", "user2@test.com"]
    );
    assert!(f.user.has_role("testRole", None).await?);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_remove_a_role_from_models(_app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;

    f.user_role.assign_to_models::<User>([user1.id, user2.id]).await?;
    f.user_role.remove_from_models::<User>([user1.id]).await?;
    assert_eq!(names(&f.user_role).await?, ["user2@test.com"]);

    // Models without the role are left alone.
    f.user_role.remove_from_models::<User>([f.user.id]).await?;
    assert_eq!(names(&f.user_role).await?, ["user2@test.com"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn can_sync_models_to_a_role(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let user1 = user("user1@test.com").await?;
    let user2 = user("user2@test.com").await?;

    f.admin_role.assign_to_models::<Admin>([f.admin.id]).await?;
    f.user_role.assign_to_models::<User>([user1.id]).await?;
    f.user_role.sync_models::<User>([user2.id, user2.id]).await?;
    assert_eq!(names(&f.user_role).await?, ["user2@test.com"]);

    f.user_role.sync_models::<User>(Vec::<i64>::new()).await?;
    assert!(names(&f.user_role).await?.is_empty());

    // Other roles keep their models.
    app.assert_database_has("model_has_roles", json!({ "role_id": f.admin_role.id }))
        .await;

    Ok(())
}

#[laravel::test(app = common::create_with_teams)]
async fn applies_the_current_team_when_assigning_models(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    set_permissions_team_id(7);

    f.user_role.assign_to_models::<User>([f.user.id]).await?;

    app.assert_database_has(
        "model_has_roles",
        json!({ "role_id": f.user_role.id, "model_id": f.user.id, "team_id": 7 }),
    )
    .await;
    assert!(f.user.has_role("testRole", None).await?);

    Ok(())
}
