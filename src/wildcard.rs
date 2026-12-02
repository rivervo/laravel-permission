//! Wildcard permissions: `WildcardPermission` and the `Wildcard` contract.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use crate::error::WildcardPermissionNotProperlyFormatted;
use crate::models::Permission;

/// A model's permissions as a tree of parts, per guard: the array `getIndex()` returns.
///
/// The permission `articles.edit,delete` of guard `web` becomes
/// `web → articles → {edit → end, delete → end}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WildcardIndex {
    /// The tree of each guard.
    pub guards: BTreeMap<String, WildcardNode>,
}

/// One level of a [`WildcardIndex`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WildcardNode {
    /// Whether a permission ends here: the `''` key of PHP's array.
    pub end: bool,
    /// The next parts.
    pub children: BTreeMap<String, WildcardNode>,
}

/// Builds a model's wildcard index and checks permissions against it: the `Wildcard` contract.
///
/// Set your own in the configuration's
/// [`wildcard_permission`](crate::PermissionConfig::wildcard_permission).
pub trait Wildcard: Send + Sync + 'static {
    /// Builds the index of a model's permissions: `getIndex()`.
    ///
    /// # Errors
    ///
    /// Fails when a permission isn't properly formatted.
    fn index(&self, permissions: &[Permission]) -> laravel::Result<WildcardIndex>;

    /// Whether the index grants `permission` for the guard: `implies()`.
    fn implies(&self, permission: &str, guard_name: &str, index: &WildcardIndex) -> bool;
}

/// The default [`Wildcard`]: `Spatie\Permission\WildcardPermission`.
///
/// A subclass that overrides PHP's constants becomes [`WildcardPermission::new`] with other
/// tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WildcardPermission {
    wildcard_token: &'static str,
    part_delimiter: &'static str,
    subpart_delimiter: &'static str,
}

impl Default for WildcardPermission {
    fn default() -> Self {
        Self::new(Self::WILDCARD_TOKEN, Self::PART_DELIMITER, Self::SUBPART_DELIMITER)
    }
}

impl WildcardPermission {
    /// The part that matches any part: `WILDCARD_TOKEN`.
    pub const WILDCARD_TOKEN: &'static str = "*";
    /// The separator of parts: `PART_DELIMITER`.
    pub const PART_DELIMITER: &'static str = ".";
    /// The separator of alternatives inside a part: `SUBPART_DELIMITER`.
    pub const SUBPART_DELIMITER: &'static str = ",";

    /// A wildcard with its own tokens, as a PHP subclass overriding `WILDCARD_TOKEN`,
    /// `PART_DELIMITER` and `SUBPART_DELIMITER`.
    ///
    /// # Panics
    ///
    /// Panics when a delimiter is empty, as PHP requires `non-empty-string`.
    pub const fn new(
        wildcard_token: &'static str,
        part_delimiter: &'static str,
        subpart_delimiter: &'static str,
    ) -> Self {
        assert!(!part_delimiter.is_empty() && !subpart_delimiter.is_empty());

        Self {
            wildcard_token,
            part_delimiter,
            subpart_delimiter,
        }
    }

    fn build_index(&self, node: &mut WildcardNode, parts: &[&str], permission: &str) -> laravel::Result<()> {
        let Some((part, rest)) = parts.split_first() else {
            node.end = true;
            return Ok(());
        };

        if blank(part) {
            return Err(not_formatted(permission));
        }

        if !part.contains(self.subpart_delimiter) {
            let child = node.children.entry((*part).to_owned()).or_default();
            return self.build_index(child, rest, permission);
        }

        for sub_part in part.split(self.subpart_delimiter) {
            if blank(sub_part) {
                return Err(not_formatted(permission));
            }

            let child = node.children.entry(sub_part.to_owned()).or_default();
            self.build_index(child, rest, permission)?;
        }

        Ok(())
    }

    fn check_index(&self, permission: &[&str], node: &WildcardNode) -> bool {
        if node.end {
            return true;
        }

        let Some((first, rest)) = permission.split_first() else {
            return false;
        };

        if let Some(child) = node.children.get(*first)
            && self.check_index(rest, child)
        {
            return true;
        }

        if let Some(child) = node.children.get(self.wildcard_token) {
            return self.check_index(rest, child);
        }

        false
    }
}

impl Wildcard for WildcardPermission {
    fn index(&self, permissions: &[Permission]) -> laravel::Result<WildcardIndex> {
        let mut index = WildcardIndex::default();

        for permission in permissions {
            let parts: Vec<&str> = permission.name.split(self.part_delimiter).collect();
            let node = index.guards.entry(permission.guard_name.clone()).or_default();
            self.build_index(node, &parts, &permission.name)?;
        }

        Ok(index)
    }

    fn implies(&self, permission: &str, guard_name: &str, index: &WildcardIndex) -> bool {
        let Some(node) = index.guards.get(guard_name) else {
            return false;
        };

        let parts: Vec<&str> = permission.split(self.part_delimiter).collect();

        self.check_index(&parts, node)
    }
}

/// PHP's `blank()`: empty or only whitespace.
fn blank(part: &str) -> bool {
    part.trim().is_empty()
}

fn not_formatted(permission: &str) -> laravel::Error {
    WildcardPermissionNotProperlyFormatted {
        permission: permission.to_owned(),
    }
    .into()
}

/// The [`Wildcard`] the configuration holds.
#[derive(Clone)]
pub struct WildcardClass(pub(crate) Arc<dyn Wildcard>);

impl WildcardClass {
    /// Wraps an implementation for
    /// [`PermissionConfig::wildcard_permission`](crate::PermissionConfig::wildcard_permission).
    pub fn new(wildcard: impl Wildcard) -> Self {
        Self(Arc::new(wildcard))
    }
}

impl Default for WildcardClass {
    fn default() -> Self {
        Self::new(WildcardPermission::default())
    }
}

impl fmt::Debug for WildcardClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WildcardClass")
    }
}

impl PartialEq for WildcardClass {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
