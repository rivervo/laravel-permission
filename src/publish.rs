//! The `permission:publish` command, which copies the package's migration into the application:
//! `vendor:publish --tag=permission-migrations` in PHP.

use laravel::console::{Console, command};

/// The package's migration, as the application's copy of it reads.
pub fn migration() -> String {
    include_str!("../database/migrations/2026_12_02_000000_create_permission_tables.rs")
        .replace("crate::", "laravel_permission::")
}

/// Copy the permission migration into the application, so you can customize it.
#[command("permission:publish")]
pub async fn publish(
    /// Overwrite a copy that already exists.
    #[arg(long)]
    force: bool,
    console: &mut Console,
) -> laravel::Result<()> {
    let directory = laravel::config().app.base_path.join("database/migrations");
    let suffix = "_create_permission_tables.rs";

    let existing = std::fs::read_dir(&directory)
        .map(|entries| {
            entries.filter_map(Result::ok).map(|entry| entry.path()).find(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().ends_with(suffix))
            })
        })
        .unwrap_or_default();

    let path = match existing {
        Some(path) if !force => {
            console.warn(format!(
                "{} already exists; pass --force to overwrite it.",
                path.display()
            ));
            return Ok(());
        }
        Some(path) => path,
        None => {
            let date = laravel::now().strftime("%Y_%m_%d_%H%M%S").to_string();
            directory.join(format!("{date}{suffix}"))
        }
    };

    std::fs::create_dir_all(&directory)?;
    std::fs::write(&path, migration())?;
    console.success(format!("Copied {}", path.display()));
    console.info(
        "Register your copy instead of the package's: `PermissionServiceProvider::new().ignore_migrations()`, \
         and touch `build.rs` or rebuild so `migrations!` sees the new file.",
    );

    Ok(())
}
