# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## 0.6.0 — 2026-12-30

### Changed

- Requires laravel-rust 0.7 (`laravel-rust = "0.7"`). The crate needed no code changes: its tables are named explicitly, and the test user models don't clash with the `token_can` method and `two_factor` field that `#[derive(Authenticatable)]` adds since laravel-rust 0.6. Applications on laravel-rust 0.5 keep using 0.5.x. This release covers both laravel-rust 0.6 and 0.7.
- Cargo.lock updated to the latest compatible dependencies.

## 0.5.0 — 2026-12-24

### Changed

- Requires laravel-rust 0.5 (`laravel-rust = "0.5"`). The crate needed no code changes. Applications on laravel-rust 0.4 keep using 0.4.x. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.5.0/docs/upgrade.md).
- Lost connections: laravel-rust 0.5 runs a query once more after a lost connection, writes included. Assigning a role or permission whose insert was committed before the connection dropped then fails on the pivot table's primary key instead of adding a second row, as in PHP Laravel, which retries the same way.
- Dependency updates in the lockfile, including tokio 1.55.0 and libc 0.2.192.

## 0.4.0 — 2026-12-17

### Changed

- Requires laravel-rust 0.4 (`laravel-rust = "0.4"`). Applications on laravel-rust 0.3 keep using 0.3.x. Thanks @MElkmeshi, #3.
- The `role`, `permission` and `role_or_permission` middleware hand the request mutably to the guard given with `.via::<G>()`, since `RequestGuard::user` takes `&mut Request` in laravel-rust 0.4. An application's own request guard implements the new signature.

## 0.3.0 — 2026-12-09

### Changed

- Requires laravel-rust 0.3 (unified database API without sqlx). Applications on laravel-rust 0.2 keep using 0.2.x.

## 0.2.0 — 2026-12-04

- Requires laravel-rust 0.2 (`laravel-rust = "0.2"`): the provider declares its migration with `laravel::db::migrations!` at module level, as 0.2 requires. Support laravel-rust 0.2, thanks @MElkmeshi, #2. See laravel-rust's upgrade guide for the application side (sticky connections by default, `first_or_create` / `update_or_create` read from the writer).

### Fixed

- The permission cache holds PHP's payload: the compact `alias`, `permissions` and `roles` array, written with PHP's `serialize()`, instead of a JSON payload under the same `spatie.permission.cache` key. A PHP application and a Rust application sharing a cache no longer overwrite each other's payload with one the other can't read, and each reads what the other cached. A cached value in the old format is replaced on the next load. Thanks @MElkmeshi, #1.

### Added

- The `redis` feature reads and writes the cache key in a `redis` store directly, byte for byte as PHP's Redis store does (#1).
- `cache.column_names_except`, the columns the cache leaves out, as in PHP. Permissions read from the cache now have no `created_at` or `updated_at`, as in PHP (#1).

## 0.1.1 — 2026-12-02

### Added

- `permission:publish` copies the package's migration into `database/migrations`, as `vendor:publish --tag=permission-migrations` does in PHP; `--force` overwrites an existing copy. Register the copy with `PermissionServiceProvider::new().ignore_migrations()`.

## 0.1.0 — 2026-12-02

First release.
