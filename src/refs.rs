//! The ways to name a role or a permission: by name, by ID, or by the record itself, alone or in
//! a list. PHP's methods take `string|int|array|Role|Collection|BackedEnum`.

use crate::models::{Permission, Role};

/// A role named by its name, its ID, or the record.
///
/// A backed enum of PHP becomes your own enum with `impl From<MyRole> for RoleRef`.
#[derive(Debug, Clone, PartialEq)]
pub enum RoleRef {
    /// A role's name, such as `writer`.
    Name(String),
    /// A role's ID.
    Id(i64),
    /// The role itself.
    Model(Role),
}

/// A permission named by its name, its ID, or the record.
///
/// A backed enum of PHP becomes your own enum with `impl From<MyPermission> for PermissionRef`.
#[derive(Debug, Clone, PartialEq)]
pub enum PermissionRef {
    /// A permission's name, such as `edit articles`.
    Name(String),
    /// A permission's ID.
    Id(i64),
    /// The permission itself.
    Model(Permission),
}

macro_rules! refs {
    ($ref:ident, $model:ty) => {
        impl From<&str> for $ref {
            fn from(name: &str) -> Self {
                Self::Name(name.to_owned())
            }
        }

        impl From<String> for $ref {
            fn from(name: String) -> Self {
                Self::Name(name)
            }
        }

        impl From<&String> for $ref {
            fn from(name: &String) -> Self {
                Self::Name(name.clone())
            }
        }

        impl From<i64> for $ref {
            fn from(id: i64) -> Self {
                Self::Id(id)
            }
        }

        impl From<$model> for $ref {
            fn from(model: $model) -> Self {
                Self::Model(model)
            }
        }

        impl From<&$model> for $ref {
            fn from(model: &$model) -> Self {
                Self::Model(model.clone())
            }
        }

        impl From<&$ref> for $ref {
            fn from(value: &$ref) -> Self {
                value.clone()
            }
        }
    };
}

refs!(RoleRef, Role);
refs!(PermissionRef, Permission);

impl RoleRef {
    /// The value PHP compares with a role's name: the name, the ID as text, or the role's name.
    pub(crate) fn name_like(&self) -> String {
        match self {
            Self::Name(name) => name.clone(),
            Self::Id(id) => id.to_string(),
            Self::Model(role) => role.name.clone(),
        }
    }

    /// Whether this is an empty name, which PHP skips as `''`.
    pub(crate) fn is_blank(&self) -> bool {
        matches!(self, Self::Name(name) if name.is_empty())
    }
}

impl PermissionRef {
    /// Whether this is an empty name, which PHP skips as `''`.
    pub(crate) fn is_blank(&self) -> bool {
        matches!(self, Self::Name(name) if name.is_empty())
    }

    /// The permission's name, for lookups by name.
    pub(crate) fn name_like(&self) -> String {
        match self {
            Self::Name(name) => name.clone(),
            Self::Id(id) => id.to_string(),
            Self::Model(permission) => permission.name.clone(),
        }
    }
}

/// One role or a list of roles: what `assign_role`, `has_role` and the other role methods take.
///
/// Implemented for everything that converts into a [`RoleRef`], and for arrays, vectors and
/// slices of those.
pub trait IntoRoles {
    /// The roles, and whether a single role was given rather than a list.
    fn into_roles(self) -> RoleList;
}

/// One permission or a list of permissions: what `give_permission_to`, `has_any_permission` and
/// the other permission methods take.
///
/// Implemented for everything that converts into a [`PermissionRef`], and for arrays, vectors and
/// slices of those.
pub trait IntoPermissions {
    /// The permissions, and whether a single permission was given rather than a list.
    fn into_permissions(self) -> PermissionList;
}

/// The roles an [`IntoRoles`] gave.
#[derive(Debug, Clone, PartialEq)]
pub struct RoleList {
    /// The roles.
    pub items: Vec<RoleRef>,
    /// Whether one role was given rather than a list.
    pub single: bool,
}

/// The permissions an [`IntoPermissions`] gave.
#[derive(Debug, Clone, PartialEq)]
pub struct PermissionList {
    /// The permissions.
    pub items: Vec<PermissionRef>,
    /// Whether one permission was given rather than a list.
    pub single: bool,
}

impl IntoRoles for RoleList {
    fn into_roles(self) -> RoleList {
        self
    }
}

impl IntoPermissions for PermissionList {
    fn into_permissions(self) -> PermissionList {
        self
    }
}

macro_rules! single {
    ($trait:ident, $method:ident, $list:ident, $ref:ident, $($ty:ty),*) => {$(
        impl $trait for $ty {
            fn $method(self) -> $list {
                $list { items: vec![$ref::from(self)], single: true }
            }
        }
    )*};
}

single!(
    IntoRoles, into_roles, RoleList, RoleRef, &str, String, &String, i64, Role, &Role, RoleRef, &RoleRef
);
single!(
    IntoPermissions,
    into_permissions,
    PermissionList,
    PermissionRef,
    &str,
    String,
    &String,
    i64,
    Permission,
    &Permission,
    PermissionRef,
    &PermissionRef
);

macro_rules! lists {
    ($trait:ident, $method:ident, $list:ident, $ref:ident) => {
        impl<T: Into<$ref>, const N: usize> $trait for [T; N] {
            fn $method(self) -> $list {
                $list {
                    items: self.into_iter().map(Into::into).collect(),
                    single: false,
                }
            }
        }

        impl<T: Into<$ref>> $trait for Vec<T> {
            fn $method(self) -> $list {
                $list {
                    items: self.into_iter().map(Into::into).collect(),
                    single: false,
                }
            }
        }

        impl<'a, T> $trait for &'a [T]
        where
            &'a T: Into<$ref>,
        {
            fn $method(self) -> $list {
                $list {
                    items: self.iter().map(Into::into).collect(),
                    single: false,
                }
            }
        }

        impl<'a, T> $trait for &'a Vec<T>
        where
            &'a T: Into<$ref>,
        {
            fn $method(self) -> $list {
                $list {
                    items: self.iter().map(Into::into).collect(),
                    single: false,
                }
            }
        }
    };
}

lists!(IntoRoles, into_roles, RoleList, RoleRef);
lists!(IntoPermissions, into_permissions, PermissionList, PermissionRef);

/// Splits a string of role names on `|`, as `convertPipeToArray` does: `"writer|editor"`, also
/// wrapped in quotes.
pub(crate) fn convert_pipe_to_array(pipe_string: &str) -> Vec<String> {
    let pipe_string = pipe_string.trim();

    if pipe_string.len() <= 2 {
        return vec![pipe_string.replace('|', "")];
    }

    let quote = pipe_string.chars().next();
    let end = pipe_string.chars().last();

    match quote {
        Some(quote @ ('\'' | '"')) if Some(quote) == end => {
            pipe_string.trim_matches(quote).split('|').map(str::to_owned).collect()
        }
        _ => pipe_string.split('|').map(str::to_owned).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::convert_pipe_to_array;

    // `can convert pipe strings to arrays, stripping only matched surrounding quotes`.
    #[test]
    fn converts_pipe_strings_stripping_only_matched_surrounding_quotes() {
        assert_eq!(convert_pipe_to_array("writer|admin"), ["writer", "admin"]);
        assert_eq!(convert_pipe_to_array("'writer|admin'"), ["writer", "admin"]);
        assert_eq!(convert_pipe_to_array("\"writer|admin\""), ["writer", "admin"]);
        assert_eq!(convert_pipe_to_array("'writer|admin"), ["'writer", "admin"]);
        assert_eq!(convert_pipe_to_array("xwriter|adminx"), ["xwriter", "adminx"]);
        assert_eq!(convert_pipe_to_array("a|"), ["a"]);
        assert_eq!(convert_pipe_to_array("|"), [""]);
    }
}
