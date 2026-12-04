#![allow(dead_code)]

use laravel::auth::{Authenticatable, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel_permission::{HasPermissions, HasRoles, Permission, PermissionConfig, PermissionServiceProvider, Role};

laravel::db::migrations!(pub(crate) fn test_migrations = "tests/database/migrations");

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

impl HasPermissions for User {}
impl HasRoles for User {}

/// A model of the `admin` guard, as `$guard_name = 'admin'` in PHP.
#[model]
#[derive(Authenticatable)]
pub struct Admin {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

impl HasPermissions for Admin {
    fn guard_names() -> Vec<String> {
        vec!["admin".to_owned()]
    }
}
impl HasRoles for Admin {}

#[model]
pub struct Team {
    pub id: i64,
    pub name: String,
}

pub fn provider() -> PermissionServiceProvider {
    PermissionServiceProvider::new().model::<User>().model::<Admin>()
}

pub fn configure() -> ApplicationBuilder {
    configure_with(provider())
}

pub fn configure_with(provider: PermissionServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DATABASE_URL", "sqlite::memory:")])
        .with_providers(|providers| {
            providers.add(provider);
        })
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<User>>();
        })
        .with_migrations(test_migrations())
        .refresh_database()
}

pub fn create() -> Application {
    configure().create()
}

pub fn create_with_events() -> Application {
    configure()
        .with_config(|config, _| config.section_mut::<PermissionConfig>().events_enabled = true)
        .create()
}

pub fn create_with_teams() -> Application {
    configure()
        .with_config(|config, _| config.section_mut::<PermissionConfig>().teams = true)
        .create()
}

pub fn create_with_wildcards() -> Application {
    configure()
        .with_config(|config, _| config.section_mut::<PermissionConfig>().enable_wildcard_permission = true)
        .create()
}

/// The records `setUpBaseTestPermissions()` creates in PHP's test case.
pub struct Fixtures {
    pub user: User,
    pub admin: Admin,
    pub user_role: Role,
    pub admin_role: Role,
    pub user_permission: Permission,
    pub admin_permission: Permission,
}

pub async fn fixtures() -> laravel::Result<Fixtures> {
    let user = create!(User { email: "test@user.com" }).await?;
    let admin = create!(Admin {
        email: "admin@user.com"
    })
    .await?;

    let user_role = Role::create("testRole").await?;
    Role::create("testRole2").await?;
    let admin_role = Role::create("testAdminRole").guard("admin").await?;
    let user_permission = Permission::create("edit-articles").await?;
    Permission::create("edit-news").await?;
    Permission::create("edit-blog").await?;
    let admin_permission = Permission::create("admin-permission").guard("admin").await?;
    Permission::create("Edit News").await?;

    Ok(Fixtures {
        user,
        admin,
        user_role,
        admin_role,
        user_permission,
        admin_permission,
    })
}

pub async fn user(email: &str) -> laravel::Result<User> {
    create!(User { email: email }).await
}

pub const PHP_PAYLOAD: &str = include_str!("../fixtures/php/permissions.txt");
pub const PHP_TEAMS_PAYLOAD: &str = include_str!("../fixtures/php/permissions_teams.txt");
pub const PHP_EMPTY_PAYLOAD: &str = include_str!("../fixtures/php/permissions_empty.txt");

/// The records `tests/fixtures/php/generate.php` creates in PHP, in the same order.
pub async fn php_fixtures() -> laravel::Result<()> {
    Permission::create("edit-articles").await?;
    Permission::create("edit-news").await?;
    Permission::create("edit-blog").await?;
    Permission::create("admin-permission").guard("admin").await?;

    let writer = Role::create("writer").await?;
    let editor = Role::create("editor").await?;
    Role::create("unused").await?;
    let admin = Role::create("admin").guard("admin").await?;

    editor.give_permission_to("edit-news").await?;
    writer.give_permission_to(["edit-articles", "edit-news"]).await?;
    admin.give_permission_to("admin-permission").await?;

    Ok(())
}
