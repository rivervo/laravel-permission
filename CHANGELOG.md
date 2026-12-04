# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

### Fixed

- The permission cache holds PHP's payload: the compact `alias`, `permissions` and `roles` array, written with PHP's `serialize()`, instead of a JSON payload under the same `spatie.permission.cache` key. A PHP application and a Rust application sharing a cache no longer overwrite each other's payload with one the other can't read, and each reads what the other cached. A cached value in the old format is replaced on the next load.

### Added

- The `redis` feature reads and writes the cache key in a `redis` store directly, byte for byte as PHP's Redis store does.
- `cache.column_names_except`, the columns the cache leaves out, as in PHP. Permissions read from the cache now have no `created_at` or `updated_at`, as in PHP.

## 0.1.1 — 2026-12-02

### Added

- `permission:publish` copies the package's migration into `database/migrations`, as `vendor:publish --tag=permission-migrations` does in PHP; `--force` overwrites an existing copy. Register the copy with `PermissionServiceProvider::new().ignore_migrations()`.

## 0.1.0 — 2026-12-02

First release.
