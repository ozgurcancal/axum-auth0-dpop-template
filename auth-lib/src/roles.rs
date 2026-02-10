//! Example scope-to-role mapping.
//!
//! This module provides a simple role/scope mapping that you should
//! **customize for your application**. The default roles (`User` and `Admin`)
//! and scopes (`read:data`, `write:data`, `admin:all`) are placeholders
//! demonstrating the pattern.
//!
//! # Customization
//!
//! 1. Add or rename variants in [`Role`].
//! 2. Update the scope constants (`ADMIN_SCOPES`, etc.).
//! 3. Update [`scopes_for_role`] if you use the `dev-bypass` feature.

use std::collections::HashSet;

/// Application roles derived from Auth0 scopes.
///
/// Customize these variants for your domain. The defaults are generic
/// placeholders suitable for any CRUD-style API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Base role — every authenticated user holds this implicitly.
    User,
    /// Administrative role — grants elevated privileges.
    Admin,
}

impl Role {
    /// Returns the canonical lowercase role name used in claims and headers.
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::User => "user",
            Role::Admin => "admin",
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scopes that grant the `Admin` role.
///
/// Customize this list for your application's authorization model.
const ADMIN_SCOPES: &[&str] = &["admin:all", "manage:system"];

/// Derive the set of roles a user holds from their Auth0 scope string.
///
/// The scope string is a space-separated list of scopes as issued by Auth0.
/// Every user implicitly holds [`Role::User`]. Matching any admin scope
/// adds [`Role::Admin`].
pub fn roles_from_scopes(scope: &str) -> HashSet<Role> {
    let mut roles = HashSet::new();
    roles.insert(Role::User);

    for s in scope.split_whitespace() {
        if ADMIN_SCOPES.contains(&s) {
            roles.insert(Role::Admin);
        }
    }

    roles
}

/// Check whether a scope string contains the given role.
pub fn has_role(scope: &str, role: Role) -> bool {
    roles_from_scopes(scope).contains(&role)
}

/// Returns a representative scope string for a given role name.
///
/// Used by the `dev-bypass` feature to synthesize scopes from
/// `X-User-Role` headers. Customize these strings to match your
/// Auth0 API scopes.
pub fn scopes_for_role(role_name: &str) -> &'static str {
    match role_name {
        "admin" => "openid profile read:data write:data admin:all manage:system",
        _ => "openid profile read:data",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_is_always_present() {
        let roles = roles_from_scopes("openid profile");
        assert!(roles.contains(&Role::User));
        assert!(!roles.contains(&Role::Admin));
    }

    #[test]
    fn admin_scope_grants_admin_role() {
        let roles = roles_from_scopes("openid profile admin:all");
        assert!(roles.contains(&Role::User));
        assert!(roles.contains(&Role::Admin));
    }

    #[test]
    fn has_role_checks_correctly() {
        assert!(!has_role("openid profile", Role::Admin));
        assert!(has_role("admin:all", Role::Admin));
        assert!(has_role("openid profile", Role::User));
    }

    #[test]
    fn scopes_for_role_round_trips() {
        assert!(has_role(scopes_for_role("admin"), Role::Admin));
        assert!(!has_role(scopes_for_role("user"), Role::Admin));
    }

    #[test]
    fn empty_scope_yields_user_only() {
        let roles = roles_from_scopes("");
        assert_eq!(roles.len(), 1);
        assert!(roles.contains(&Role::User));
    }
}
