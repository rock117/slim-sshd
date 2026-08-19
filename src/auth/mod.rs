//! Authentication abstraction.
//!
//! `AuthProvider` is the pluggable trait used by the session layer to verify
//! credentials. The MVP ships `StaticAuthStore` (CLI/env-provided users,
//! password and authorized keys list). Future implementations could read from
//! files, databases or PAM without touching the session layer.

use ssh_key::PublicKey;

pub mod static_store;

pub use static_store::StaticAuthStore;

/// Outcome of an authentication check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    Accept,
    Reject,
}

/// Pluggable authentication provider.
pub trait AuthProvider: Send + Sync {
    /// Verify a password for the given user.
    fn check_password(&self, user: &str, password: &str) -> AuthResult;

    /// Verify a public key for the given user.
    fn check_pubkey(&self, user: &str, key: &PublicKey) -> AuthResult;

    /// Whether password authentication is enabled.
    fn password_enabled(&self) -> bool;

    /// Whether public key authentication is enabled.
    fn pubkey_enabled(&self) -> bool;
}
