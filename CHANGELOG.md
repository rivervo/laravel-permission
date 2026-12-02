# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

## 0.1.1 — 2026-12-02

### Added

- `permission:publish` copies the package's migration into `database/migrations`, as `vendor:publish --tag=permission-migrations` does in PHP; `--force` overwrites an existing copy. Register the copy with `PermissionServiceProvider::new().ignore_migrations()`.

## 0.1.0 — 2026-12-02

First release.
