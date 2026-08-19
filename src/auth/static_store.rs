//! Static authentication store backed by CLI/env configuration.

use std::collections::HashSet;
use std::path::Path;

use ssh_key::PublicKey;
use tracing::{info, warn};

use super::{AuthResult, AuthProvider};

/// Authentication store populated from resolved CLI configuration.
pub struct StaticAuthStore {
    allowed_users: HashSet<String>,
    password: Option<String>,
    authorized_keys: Vec<PublicKey>,
    password_enabled: bool,
    pubkey_enabled: bool,
}

impl StaticAuthStore {
    /// Build from the resolved configuration values.
    pub fn new(
        allowed_users: Vec<String>,
        password: Option<String>,
        authorized_keys_path: &Path,
        password_enabled: bool,
        pubkey_enabled: bool,
    ) -> anyhow::Result<Self> {
        let allowed_users: HashSet<String> = allowed_users.into_iter().collect();

        let authorized_keys = if authorized_keys_path.exists() {
            load_authorized_keys(authorized_keys_path)?
        } else {
            if pubkey_enabled {
                warn!(
                    "authorized keys file {} does not exist; public key auth will reject all keys",
                    authorized_keys_path.display()
                );
            }
            Vec::new()
        };

        info!(
            "auth store: {} allowed user(s), password={}, {} authorized key(s)",
            allowed_users.len(),
            if password_enabled { "on" } else { "off" },
            authorized_keys.len()
        );

        Ok(Self {
            allowed_users,
            password,
            authorized_keys,
            password_enabled,
            pubkey_enabled,
        })
    }
}

impl AuthProvider for StaticAuthStore {
    fn check_password(&self, user: &str, password: &str) -> AuthResult {
        if !self.password_enabled {
            return AuthResult::Reject;
        }
        let Some(ref expected) = self.password else {
            return AuthResult::Reject;
        };
        if !self.allowed_users.contains(user) {
            return AuthResult::Reject;
        }
        // Constant-time-ish comparison via `==` on String is not truly constant
        // time; for a lightweight tool this is acceptable. For production,
        // consider a constant-time crate.
        if expected == password {
            AuthResult::Accept
        } else {
            AuthResult::Reject
        }
    }

    fn check_pubkey(&self, user: &str, key: &PublicKey) -> AuthResult {
        if !self.pubkey_enabled {
            return AuthResult::Reject;
        }
        if !self.allowed_users.contains(user) {
            return AuthResult::Reject;
        }
        if self
            .authorized_keys
            .iter()
            .any(|k| k.fingerprint(ssh_key::HashAlg::Sha256)
                == key.fingerprint(ssh_key::HashAlg::Sha256))
        {
            AuthResult::Accept
        } else {
            AuthResult::Reject
        }
    }

    fn password_enabled(&self) -> bool {
        self.password_enabled
    }

    fn pubkey_enabled(&self) -> bool {
        self.pubkey_enabled
    }
}

fn load_authorized_keys(path: &Path) -> anyhow::Result<Vec<PublicKey>> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("failed to read authorized keys {}: {e}", path.display()))?;
    let mut keys = Vec::new();
    for (i, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match PublicKey::from_openssh(trimmed) {
            Ok(k) => keys.push(k),
            Err(e) => warn!(
                "authorized_keys:{}: skipping unparseable line: {e}",
                i + 1
            ),
        }
    }
    Ok(keys)
}
