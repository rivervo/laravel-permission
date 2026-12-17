//! Ported from `tests/Middleware/RoleMiddlewareTest.php`, `PermissionMiddlewareTest.php`,
//! `RoleOrPermissionMiddlewareTest.php` and `tests/Integration/RouteTest.php`.

mod common;

use common::{Admin, User, fixtures};
use laravel::auth::RequestGuard;
use laravel::db::col;
use laravel::foundation::ApplicationBuilder;
use laravel::http::Request;
use laravel::testing::prelude::*;
use laravel_permission::middleware::{PermissionMiddleware, permission, role, role_or_permission};
use laravel_permission::{HasPermissions, HasRoles, PermissionConfig, PermissionServiceProvider};

/// Authenticates admins by the `x-admin-id` header: the `admin` guard of PHP's tests.
pub struct AdminGuard;

impl RequestGuard for AdminGuard {
    type User = Admin;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<Admin>> {
        let Some(id) = request.header("x-admin-id").and_then(|id| id.parse::<i64>().ok()) else {
            return Ok(None);
        };

        laravel::model::__query::<Admin>()
            .filter(col("id").eq(id))
            .first()
            .await
    }
}

fn routes(builder: ApplicationBuilder) -> ApplicationBuilder {
    builder
        .with_services(|app| {
            app.instance(AdminGuard);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/role", async || "some content")
                    .middleware(role::<User>("testRole"));
                route
                    .get("/roles", async || "some content")
                    .middleware(role::<User>(["testRole", "testRole2"]));
                route
                    .get("/permission", async || "some content")
                    .middleware(permission::<User>("edit-articles"));
                route
                    .get("/permissions", async || "some content")
                    .middleware(PermissionMiddleware::<User>::using("edit-articles|edit-news"));
                route
                    .get("/all-permissions", async || "some content")
                    .middleware(permission::<User>("edit-articles"))
                    .middleware(permission::<User>("edit-news"));
                route
                    .get("/role-or-permission", async || "some content")
                    .middleware(role_or_permission::<User>("testRole|edit-articles"));
                route
                    .get("/admin-role", async || "some content")
                    .middleware(role::<Admin>("testAdminRole").via::<AdminGuard>());
                route
                    .get("/admin-permission", async || "some content")
                    .middleware(permission::<Admin>("admin-permission").via::<AdminGuard>());
            });
        })
}

fn create() -> Application {
    routes(common::configure()).create()
}

fn create_displaying_names() -> Application {
    routes(common::configure())
        .with_config(|config, _| {
            let permission = config.section_mut::<PermissionConfig>();
            permission.display_role_in_exception = true;
            permission.display_permission_in_exception = true;
        })
        .create()
}

fn create_with_super_admin() -> Application {
    let provider = PermissionServiceProvider::new()
        .model::<User>()
        .model::<Admin>()
        .before(async |user: User, _ability: String| Ok(user.has_role("super-admin", None).await?.then_some(true)));

    routes(common::configure_with(provider)).create()
}

#[laravel::test(app = create)]
async fn a_guest_cannot_access_protected_routes(app: Application) -> laravel::Result<()> {
    fixtures().await?;

    for uri in ["/role", "/permission", "/role-or-permission"] {
        app.get(uri)
            .header("accept", "application/json")
            .await
            .assert_forbidden()
            .assert_json_path("message", "User is not logged in.");
    }

    Ok(())
}

#[laravel::test(app = create)]
async fn the_role_middleware_checks_roles(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    app.get("/role")
        .acting_as(&f.user)
        .header("accept", "application/json")
        .await
        .assert_forbidden()
        .assert_json_path("message", "User does not have the right roles.");

    f.user.assign_role("testRole2").await?;
    app.get("/role").acting_as(&f.user).await.assert_forbidden();
    app.get("/roles").acting_as(&f.user).await.assert_ok();

    f.user.assign_role("testRole").await?;
    app.get("/role")
        .acting_as(&f.user)
        .await
        .assert_ok()
        .assert_see("some content");

    Ok(())
}

#[laravel::test(app = create)]
async fn the_permission_middleware_checks_permissions(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    app.get("/permission")
        .acting_as(&f.user)
        .header("accept", "application/json")
        .await
        .assert_forbidden()
        .assert_json_path("message", "User does not have the right permissions.");

    f.user.give_permission_to("edit-news").await?;
    app.get("/permission").acting_as(&f.user).await.assert_forbidden();
    app.get("/permissions").acting_as(&f.user).await.assert_ok();
    app.get("/all-permissions").acting_as(&f.user).await.assert_forbidden();

    // Through a role.
    f.user_role.give_permission_to("edit-articles").await?;
    f.user.assign_role("testRole").await?;
    app.get("/permission").acting_as(&f.user).await.assert_ok();
    app.get("/all-permissions").acting_as(&f.user).await.assert_ok();

    Ok(())
}

#[laravel::test(app = create)]
async fn the_role_or_permission_middleware_checks_either(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    let other = common::user("other@test.com").await?;

    app.get("/role-or-permission")
        .acting_as(&f.user)
        .header("accept", "application/json")
        .await
        .assert_forbidden()
        .assert_json_path("message", "User does not have any of the necessary access rights.");

    f.user.assign_role("testRole").await?;
    other.give_permission_to("edit-articles").await?;

    app.get("/role-or-permission").acting_as(&f.user).await.assert_ok();
    app.get("/role-or-permission").acting_as(&other).await.assert_ok();

    Ok(())
}

#[laravel::test(app = create_displaying_names)]
async fn the_required_names_can_be_displayed(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    app.get("/roles")
        .acting_as(&f.user)
        .header("accept", "application/json")
        .await
        .assert_json_path(
            "message",
            "User does not have the right roles. Necessary roles are testRole, testRole2",
        );
    app.get("/permissions")
        .acting_as(&f.user)
        .header("accept", "application/json")
        .await
        .assert_json_path(
            "message",
            "User does not have the right permissions. Necessary permissions are edit-articles, edit-news",
        );
    app.get("/role-or-permission")
        .acting_as(&f.user)
        .header("accept", "application/json")
        .await
        .assert_json_path(
            "message",
            "User does not have any of the necessary access rights. Necessary roles or permissions are testRole, edit-articles",
        );

    Ok(())
}

#[laravel::test(app = create)]
async fn a_request_guard_finds_the_user_of_another_guard(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;

    // The web user isn't an admin.
    app.get("/admin-role").acting_as(&f.user).await.assert_forbidden();

    let admin_id = f.admin.id.to_string();
    app.get("/admin-role")
        .header("x-admin-id", admin_id.as_str())
        .await
        .assert_forbidden();

    f.admin.assign_role("testAdminRole").await?;
    f.admin.give_permission_to("admin-permission").await?;

    app.get("/admin-role")
        .header("x-admin-id", admin_id.as_str())
        .await
        .assert_ok();
    app.get("/admin-permission")
        .header("x-admin-id", admin_id.as_str())
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = create_with_super_admin)]
async fn a_super_admin_can_access_permission_routes(app: Application) -> laravel::Result<()> {
    let f = fixtures().await?;
    laravel_permission::Role::create("super-admin").await?;

    app.get("/permission").acting_as(&f.user).await.assert_forbidden();

    f.user.assign_role("super-admin").await?;
    app.get("/permission").acting_as(&f.user).await.assert_ok();
    app.get("/role-or-permission").acting_as(&f.user).await.assert_ok();
    // The role middleware doesn't ask the gate.
    app.get("/role").acting_as(&f.user).await.assert_forbidden();

    Ok(())
}

#[test]
fn the_middleware_keeps_the_names() {
    assert_eq!(
        PermissionMiddleware::<User>::using("edit-articles|edit-news").names(),
        ["edit-articles", "edit-news"]
    );
    assert_eq!(role::<User>(["a", "b|c"]).names(), ["a", "b", "c"]);
}
