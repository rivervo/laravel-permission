//! The `permission:*` console commands.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::console::{Console, clap, command};
use laravel::db::col;
use laravel::model::Model;

use crate::config;
use crate::models::{Permission, Role};
use crate::refs::PermissionList;
use crate::registrar;
use crate::team::{TeamId, permissions_team_id, set_permissions_team_id};
use crate::traits::HasRoles;

type AssignFuture = Pin<Box<dyn Future<Output = laravel::Result<bool>> + Send>>;
type Assign = Arc<dyn Fn(String, Role) -> AssignFuture + Send + Sync>;

/// The models `permission:assign-role` can assign roles to, by morph name.
#[derive(Clone, Default)]
pub(crate) struct Models(HashMap<&'static str, Assign>);

impl Models {
    pub(crate) fn add<M: HasRoles>(&mut self) {
        let assign: Assign = Arc::new(|key: String, role: Role| {
            Box::pin(async move {
                let Some(key) = parse_key::<M>(&key) else {
                    return Ok(false);
                };

                let Some(user) = laravel::model::__query::<M>().find(key).await? else {
                    return Ok(false);
                };

                user.assign_role(&role).await?;

                Ok(true)
            })
        });

        self.0.insert(M::META.morph, assign);
    }
}

/// Reads a model key from the command line: a number, a UUID, or any other key.
fn parse_key<M: Model>(text: &str) -> Option<M::Key> {
    serde_json::from_str(text)
        .ok()
        .or_else(|| serde_json::from_value(serde_json::Value::String(text.to_owned())).ok())
}

const TEAMS_DISABLED: &str = "Teams feature disabled, argument --team-id has no effect. Either enable it in permissions config file or remove --team-id parameter";

/// Reset the permission cache
#[command("permission:cache-reset")]
pub async fn cache_reset(console: &mut Console) -> laravel::Result<()> {
    let exists = registrar::cache_exists().await?;

    if registrar::forget_cached_permissions().await? {
        console.info("Permission cache flushed.");
    } else if exists {
        console.error("Unable to flush cache.");
    }

    Ok(())
}

/// Create a role
#[command("permission:create-role")]
pub async fn create_role(
    /// The name of the role
    name: String,
    /// The name of the guard
    guard: Option<String>,
    /// A list of permissions to assign to the role, separated by |
    permissions: Option<String>,
    #[arg(long)] team_id: Option<TeamId>,
    console: &mut Console,
) -> laravel::Result<()> {
    let config = config::current();

    if !config.teams && team_id.is_some() {
        console.warn(TEAMS_DISABLED);
        return Ok(());
    }

    let previous_team = permissions_team_id();
    set_permissions_team_id(team_id);

    let created = Role::find_or_create_reporting(&name, guard.as_deref()).await;
    set_permissions_team_id(previous_team);
    let (role, created) = created?;

    if config.teams && team_id.is_some() && role.team_id.is_none() {
        console.warn(format!(
            "Role `{}` already exists on the global team; argument --team-id has no effect",
            role.name
        ));
    }

    let mut list = Vec::new();

    for permission in permissions.iter().flat_map(|permissions| permissions.split('|')) {
        list.push(Permission::find_or_create(permission.trim(), guard.as_deref()).await?);
    }

    role.give_permission_to(PermissionList {
        items: list.into_iter().map(Into::into).collect(),
        single: false,
    })
    .await?;

    console.info(format!(
        "Role `{}` {}",
        role.name,
        if created { "created" } else { "updated" }
    ));

    Ok(())
}

/// Create a permission
#[command("permission:create-permission")]
pub async fn create_permission(
    /// The name of the permission
    name: String,
    /// The name of the guard
    guard: Option<String>,
    console: &mut Console,
) -> laravel::Result<()> {
    let (permission, created) = Permission::find_or_create_reporting(&name, guard.as_deref()).await?;

    console.info(format!(
        "Permission `{}` {}",
        permission.name,
        if created { "created" } else { "already exists" }
    ));

    Ok(())
}

/// Assign a role to a user
#[command("permission:assign-role")]
pub async fn assign_role(
    /// The name of the role
    name: String,
    /// The ID of the user to assign the role to
    user_id: String,
    /// The name of the guard
    guard: Option<String>,
    /// The morph name of the user model, registered with `PermissionServiceProvider::model`
    #[arg(default_value = "user")]
    user_model: String,
    #[arg(long)] team_id: Option<TeamId>,
    console: &mut Console,
) -> laravel::Result<u8> {
    if !config::current().teams && team_id.is_some() {
        console.warn(TEAMS_DISABLED);
        return Ok(0);
    }

    let models = laravel::resolve::<Models>().await.ok();
    let Some(assign) = models
        .as_ref()
        .and_then(|models| models.0.get(user_model.as_str()))
        .cloned()
    else {
        console.error(format!("User model class [{user_model}] does not exist."));
        return Ok(1);
    };

    let previous_team = permissions_team_id();
    set_permissions_team_id(team_id);

    let assigned: laravel::Result<(Role, bool)> = async {
        let role = Role::find_or_create(&name, guard.as_deref()).await?;
        let found = assign(user_id.clone(), role.clone()).await?;
        Ok((role, found))
    }
    .await;

    set_permissions_team_id(previous_team);
    let (role, found) = assigned?;

    if !found {
        console.error(format!("User with ID {user_id} not found."));
        return Ok(1);
    }

    console.info(format!(
        "Role `{}` assigned to user ID {user_id} successfully.",
        role.name
    ));

    Ok(0)
}

/// The display styles of `permission:show`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum TableStyle {
    /// Borders of `+`, `-` and `|`.
    Default,
    /// `=` lines above and below the header and the body.
    Borderless,
    /// No borders.
    Compact,
    /// Box-drawing borders.
    Box,
}

/// Show a table of roles and permissions per guard
#[command("permission:show")]
pub async fn show(
    /// The name of the guard
    guard: Option<String>,
    /// The display style (default|borderless|compact|box)
    #[arg(value_enum, default_value = "default")]
    style: TableStyle,
    console: &mut Console,
) -> laravel::Result<()> {
    let config = config::current();
    let teams = config.teams;

    let guards = match guard {
        Some(guard) => vec![guard],
        None => {
            let mut guards: Vec<String> = Permission::query().pluck("guard_name").await?;
            guards.extend(Role::query().pluck::<String>("guard_name").await?);

            let mut unique = Vec::new();
            for guard in guards {
                if !unique.contains(&guard) {
                    unique.push(guard);
                }
            }
            unique
        }
    };

    for guard in guards {
        console.info(format!("Guard: {guard}"));

        let mut roles_query = Role::query().filter(col("guard_name").eq(guard.as_str()));
        if teams {
            roles_query = roles_query.order_by(config.teams_key());
        }
        let roles: Vec<Role> = roles_query.order_by("name").get().await?;

        // PHP keys the roles by `name_team`, so roles of the same name and team appear once.
        let mut columns: Vec<(Role, Vec<i64>)> = Vec::new();
        for role in roles {
            if columns
                .iter()
                .any(|(other, _)| other.name == role.name && (!teams || other.team_id == role.team_id))
            {
                continue;
            }

            let permissions = role.permissions().await?.into_iter().map(|p| p.id).collect();
            columns.push((role, permissions));
        }

        let permissions: Vec<Permission> = Permission::query()
            .filter(col("guard_name").eq(guard.as_str()))
            .order_by("name")
            .get()
            .await?;

        let mut header = Vec::new();

        if teams {
            // PHP labels each group of roles with the group's position, not its team: the first
            // group reads `Team ID: NULL`, the next `Team ID: 1`, and so on.
            let mut groups: Vec<(Option<TeamId>, usize)> = Vec::new();
            for (role, _) in &columns {
                match groups.iter_mut().find(|(team, _)| *team == role.team_id) {
                    Some((_, count)) => *count += 1,
                    None => groups.push((role.team_id, 1)),
                }
            }

            let mut row = vec![Cell::new("", 1)];
            for (position, (_, count)) in groups.iter().enumerate() {
                let label = if position == 0 {
                    "NULL".to_owned()
                } else {
                    position.to_string()
                };
                row.push(Cell::new(format!("Team ID: {label}"), *count));
            }
            header.push(row);
        }

        let mut names = vec![Cell::new("", 1)];
        names.extend(columns.iter().map(|(role, _)| Cell::new(role.name.clone(), 1)));
        header.push(names);

        let body: Vec<Vec<Cell>> = permissions
            .iter()
            .map(|permission| {
                let mut row = vec![Cell::new(permission.name.clone(), 1)];
                row.extend(
                    columns
                        .iter()
                        .map(|(_, ids)| Cell::new(if ids.contains(&permission.id) { " ✔" } else { " ·" }, 1)),
                );
                row
            })
            .collect();

        console.line(render_table(&header, &body, style));
    }

    Ok(())
}

/// Setup the teams feature by generating the associated migration.
#[command("permission:setup-teams")]
pub async fn setup_teams(console: &mut Console) -> laravel::Result<u8> {
    if !config::current().teams {
        console.error("Teams feature is disabled in your permission.php file.");
        console.warn("Please enable the teams setting in your configuration.");

        return Ok(1);
    }

    console.line("");
    console.info("The teams feature setup is going to add a migration and a model");

    let directory = laravel::config().app.base_path.join("database/migrations");
    let suffix = "add_teams_fields.rs";

    let mut existing: Vec<String> = std::fs::read_dir(&directory)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(&format!("_{suffix}")))
                .collect()
        })
        .unwrap_or_default();
    existing.sort();

    if !existing.is_empty() {
        console.line("");

        let base = if existing.len() > 1 {
            "Setup teams migrations already exist.\nFollowing files were found: "
        } else {
            "Setup teams migration already exists.\nFollowing file was found: "
        };

        console.warn(format!(
            "{base}{}",
            existing.iter().map(|name| format!("\n - {name}")).collect::<String>()
        ));
    }

    console.line("");

    if !console
        .confirm("Proceed with the migration creation?")
        .default(true)
        .await?
    {
        return Ok(0);
    }

    console.line("");
    console.line("Creating migration");

    let date = laravel::now().strftime("%Y_%m_%d_%H%M%S").to_string();
    let path = directory.join(format!("{date}_{suffix}"));

    let written = std::fs::create_dir_all(&directory).and_then(|()| std::fs::write(&path, TEAMS_MIGRATION));

    match written {
        Ok(()) => console.info("Migration created successfully."),
        Err(error) => {
            console.error(error.to_string());
            console.error(
                "Couldn't create migration.\nCheck the write permissions within the database/migrations directory.",
            );
        }
    }

    console.line("");

    Ok(0)
}

/// The migration `permission:setup-teams` writes.
pub const TEAMS_MIGRATION: &str = include_str!("../resources/stubs/add_teams_fields.rs");

/// A table cell that spans `span` columns.
struct Cell {
    text: String,
    span: usize,
}

impl Cell {
    fn new(text: impl Into<String>, span: usize) -> Self {
        Self {
            text: text.into(),
            span: span.max(1),
        }
    }
}

/// Renders a table in one of Symfony Console's styles, which PHP's `$this->table()` uses.
fn render_table(header: &[Vec<Cell>], body: &[Vec<Cell>], style: TableStyle) -> String {
    let columns = header
        .iter()
        .chain(body)
        .map(|row| row.iter().map(|cell| cell.span).sum::<usize>())
        .max()
        .unwrap_or(0);

    let width = |text: &str| text.chars().count();
    let mut widths = vec![0usize; columns];

    for row in header.iter().chain(body) {
        let mut column = 0;
        for cell in row {
            if cell.span == 1 && column < columns {
                widths[column] = widths[column].max(width(&cell.text));
            }
            column += cell.span;
        }
    }

    // Widen the last column of a spanning cell that doesn't fit.
    let (pad, separator) = match style {
        TableStyle::Compact => (0, 1),
        _ => (2, 1),
    };

    for row in header.iter().chain(body) {
        let mut column = 0;
        for cell in row {
            if cell.span > 1 && column + cell.span <= columns {
                let available: usize =
                    widths[column..column + cell.span].iter().sum::<usize>() + (cell.span - 1) * (pad + separator);
                let needed = width(&cell.text);
                if needed > available {
                    widths[column + cell.span - 1] += needed - available;
                }
            }
            column += cell.span;
        }
    }

    let (h, vertical, top, mid, bottom) = match style {
        TableStyle::Default => ('-', "|", ["+", "+", "+"], ["+", "+", "+"], ["+", "+", "+"]),
        TableStyle::Borderless => ('=', " ", [" ", " ", " "], [" ", " ", " "], [" ", " ", " "]),
        TableStyle::Box => ('─', "│", ["┌", "┬", "┐"], ["├", "┼", "┤"], ["└", "┴", "┘"]),
        TableStyle::Compact => (' ', "", ["", "", ""], ["", "", ""], ["", "", ""]),
    };

    let line = |chars: [&str; 3]| -> String {
        let segments: Vec<String> = widths.iter().map(|w| h.to_string().repeat(w + pad)).collect();
        format!("{}{}{}", chars[0], segments.join(chars[1]), chars[2])
    };

    let render_row = |row: &[Cell]| -> String {
        let mut out = String::from(vertical);
        let mut column = 0;
        let mut cells = Vec::new();

        for cell in row {
            let end = (column + cell.span).min(columns);
            let span_width: usize =
                widths[column..end].iter().sum::<usize>() + (end - column).saturating_sub(1) * (pad + separator);
            let text = format!(
                "{}{}",
                cell.text,
                " ".repeat(span_width.saturating_sub(width(&cell.text)))
            );

            cells.push(if pad == 0 { text } else { format!(" {text} ") });
            column = end;
        }

        while column < columns {
            let text = " ".repeat(widths[column]);
            cells.push(if pad == 0 { text } else { format!(" {text} ") });
            column += 1;
        }

        let joiner = if style == TableStyle::Compact { " " } else { vertical };
        out.push_str(&cells.join(joiner));
        out.push_str(vertical);
        out
    };

    let mut lines = Vec::new();
    let bordered = style != TableStyle::Compact;

    if bordered {
        lines.push(line(top));
    }
    lines.extend(header.iter().map(|row| render_row(row)));
    if bordered {
        lines.push(line(mid));
    }
    lines.extend(body.iter().map(|row| render_row(row)));
    if bordered {
        lines.push(line(bottom));
    }

    lines
        .into_iter()
        .map(|line| line.trim_end().to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}
