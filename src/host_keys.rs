//! Host key loading and generation (ed25519).

use std::path::Path;

use ssh_key::{self, getrandom::SysRng, rand_core::UnwrapErr, Algorithm, LineEnding};
use tracing::{info, warn};

/// Load the host key from `path`, or generate a fresh ed25519 key and persist it.
pub fn load_or_generate(path: &Path) -> anyhow::Result<ssh_key::PrivateKey> {
    if path.exists() {
        let pem = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("failed to read host key {}: {e}", path.display()))?;
        let key = ssh_key::PrivateKey::from_openssh(&pem)
            .map_err(|e| anyhow::anyhow!("failed to parse host key {}: {e}", path.display()))?;
        if !matches!(key.algorithm(), Algorithm::Ed25519) {
            anyhow::bail!(
                "host key {} is not an ed25519 key (got {:?})",
                path.display(),
                key.algorithm()
            );
        }
        info!(
            "loaded host key from {} ({} fingerprint: {})",
            path.display(),
            key.algorithm().as_str(),
            key.public_key().fingerprint(ssh_key::HashAlg::Sha256)
        );
        Ok(key)
    } else {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    anyhow::anyhow!("failed to create host key dir {}: {e}", parent.display())
                })?;
            }
        }
        let mut rng = UnwrapErr(SysRng);
        let key = ssh_key::PrivateKey::random(&mut rng, Algorithm::Ed25519)
            .map_err(|e| anyhow::anyhow!("failed to generate ed25519 host key: {e}"))?;
        let pem = key
            .to_openssh(LineEnding::LF)
            .map_err(|e| anyhow::anyhow!("failed to serialize host key: {e}"))?;
        std::fs::write(path, pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("failed to write host key {}: {e}", path.display()))?;
        restrict_permissions(path);
        info!(
            "generated new ed25519 host key at {} (fingerprint: {})",
            path.display(),
            key.public_key().fingerprint(ssh_key::HashAlg::Sha256)
        );
        Ok(key)
    }
}

fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
    #[cfg(windows)]
    {
        // Windows has no chmod equivalent; rely on directory ACLs.
        warn!(
            "host key file at {} should be access-restricted via directory ACLs",
            path.display()
        );
    }
}
