//! The permission cache in a `redis` store holds exactly what PHP's Redis store holds, so a PHP
//! application and a Rust application can share it. These tests need a Redis server at
//! `REDIS_URL`, or `redis://127.0.0.1:6379`, and pass without checking anything when there's none.

#![cfg(feature = "redis")]

mod common;

use std::sync::atomic::{AtomicU64, Ordering};

use common::{PHP_PAYLOAD, php_fixtures};
use laravel::config::cache::Cache;
use laravel::db::{self, values};
use laravel::redis::client::IntegerReplyOrNoOp;
use laravel::redis::{self, Commands};
use laravel::testing::prelude::*;
use laravel_permission::{HasPermissions, HasRoles, Permission, forget_cached_permissions};

const KEY: &str = "spatie.permission.cache";

fn with_redis_store() -> Application {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let prefix = format!(
        "laravel_permission_test_{}_{}_",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );

    // Without a Redis server, the application keeps its default store, so it boots (the
    // migration forgets the cached permissions) and the tests return early.
    let reachable = redis_is_reachable();

    common::configure()
        .with_config(move |config, _| {
            let cache = config.section_mut::<Cache>();
            if reachable {
                cache.default = "redis".into();
            }
            cache.prefix = prefix.clone();
        })
        .create()
}

/// Whether a Redis server accepts connections at `REDIS_URL`'s host and port.
fn redis_is_reachable() -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let url = std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
    let rest = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let address = if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:6379")
    };

    address
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
        .is_some_and(|address| TcpStream::connect_timeout(&address, Duration::from_secs(1)).is_ok())
}

/// The key PHP's Redis store uses, when the Rust cache prefix is PHP's Redis and cache prefixes.
fn php_key() -> String {
    format!("{}{KEY}", laravel::config().section::<Cache>().prefix)
}

async fn redis_is_running() -> bool {
    let Ok(mut connection) = redis::connection("cache") else {
        return false;
    };

    connection.exists("laravel_permission_test").await.is_ok()
}

#[laravel::test(app = with_redis_store)]
async fn stores_the_payload_php_stores(_app: Application) -> laravel::Result<()> {
    if !redis_is_running().await {
        return Ok(());
    }
    php_fixtures().await?;
    forget_cached_permissions().await?;

    Permission::all().await?;

    let mut connection = redis::connection("cache")?;
    let stored: Option<String> = connection.get(php_key()).await?;
    let ttl = connection.ttl(php_key()).await?;
    connection.del(php_key()).await?;

    assert_eq!(stored.as_deref(), Some(PHP_PAYLOAD));
    assert!(matches!(ttl, IntegerReplyOrNoOp::IntegerReply(seconds) if seconds > 0));

    Ok(())
}

#[laravel::test(app = with_redis_store)]
async fn reads_the_payload_php_stored(_app: Application) -> laravel::Result<()> {
    if !redis_is_running().await {
        return Ok(());
    }
    php_fixtures().await?;
    let user = common::user("php@test.com").await?;
    user.assign_role("editor").await?;
    redis::connection("cache")?.set_ex(php_key(), PHP_PAYLOAD, 60).await?;
    db::table("permissions")
        .insert(values! { name: "sneaky", guard_name: "web" })
        .await?;

    let sneaky = Permission::find_by_name("sneaky", None).await;
    let through_role = user.has_permission_to("edit-news", None).await?;
    let forgotten = forget_cached_permissions().await?;
    let remaining: bool = redis::connection("cache")?.exists(php_key()).await?;

    assert!(sneaky.is_err());
    assert!(through_role);
    assert!(forgotten);
    assert!(!remaining);

    Ok(())
}
