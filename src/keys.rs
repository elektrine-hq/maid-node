use std::fmt;
use std::path::Path;

use data_encoding::BASE64;
use ed25519_dalek::{Signer, SigningKey};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::config::{read_secret_file_opt, write_secret_file};

#[derive(Clone)]
pub struct NodeKeys {
    wg_private_b64: Zeroizing<String>,
    wg_public_b64: String,
    attest_seed: Zeroizing<[u8; 32]>,
    attest_public_b64: String,
}

impl fmt::Debug for NodeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeKeys")
            .field("wg_private_b64", &"[REDACTED]")
            .field("wg_public_b64", &self.wg_public_b64)
            .field("attest_seed", &"[REDACTED]")
            .field("attest_public_b64", &self.attest_public_b64)
            .finish()
    }
}

impl NodeKeys {
    pub fn ephemeral_in_memory() -> Result<Self, String> {
        let mut wg_raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *wg_raw)
            .map_err(|_| "OS CSPRNG unavailable for WireGuard key generation".to_string())?;
        let secret = X25519Secret::from(*wg_raw);
        let pub_key = X25519PublicKey::from(&secret);
        let secret_bytes = Zeroizing::new(secret.to_bytes());
        let wg_private_b64 = Zeroizing::new(BASE64.encode(&*secret_bytes));
        let wg_public_b64 = BASE64.encode(pub_key.as_bytes());
        Self::with_wg_keypair(wg_private_b64, wg_public_b64)
    }

    pub fn load_or_generate_persistent(private_key_path: &Path) -> Result<Self, String> {
        let wg_private_b64 = match read_secret_file_opt(private_key_path)? {
            Some(raw) => {
                let trimmed = Zeroizing::new(raw.trim().to_string());
                if trimmed.is_empty() {
                    generate_and_save_wg_key(private_key_path)?
                } else {
                    trimmed
                }
            }
            None => generate_and_save_wg_key(private_key_path)?,
        };

        let decoded = Zeroizing::new(
            BASE64
                .decode(wg_private_b64.as_bytes())
                .map_err(|_| "invalid stored WireGuard private key base64".to_string())?,
        );
        let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
            decoded
                .as_slice()
                .try_into()
                .map_err(|_| "stored WireGuard private key must be 32 bytes".to_string())?,
        );
        let secret = X25519Secret::from(*arr);
        let wg_public_b64 = BASE64.encode(X25519PublicKey::from(&secret).as_bytes());
        Self::with_wg_keypair(wg_private_b64, wg_public_b64)
    }

    fn with_wg_keypair(
        wg_private_b64: Zeroizing<String>,
        wg_public_b64: String,
    ) -> Result<Self, String> {
        let mut attest_seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *attest_seed)
            .map_err(|_| "OS CSPRNG unavailable for attestation key generation".to_string())?;
        let signing_key = SigningKey::from_bytes(&attest_seed);
        let attest_public_b64 = BASE64.encode(signing_key.verifying_key().as_bytes());

        Ok(Self {
            wg_private_b64,
            wg_public_b64,
            attest_seed,
            attest_public_b64,
        })
    }

    pub fn wg_private_line(&self) -> Zeroizing<Vec<u8>> {
        let mut buf = Zeroizing::new(Vec::with_capacity(self.wg_private_b64.len() + 1));
        buf.extend_from_slice(self.wg_private_b64.as_bytes());
        buf.push(b'\n');
        buf
    }

    pub fn wg_public_b64(&self) -> &str {
        &self.wg_public_b64
    }

    pub fn attest_public_b64(&self) -> &str {
        &self.attest_public_b64
    }

    pub fn sign_attestation(&self, canonical_payload: &[u8]) -> String {
        let signing_key = SigningKey::from_bytes(&self.attest_seed);
        let sig = signing_key.sign(canonical_payload);
        BASE64.encode(&sig.to_bytes())
    }
}

fn generate_and_save_wg_key(private_key_path: &Path) -> Result<Zeroizing<String>, String> {
    let mut wg_raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *wg_raw)
        .map_err(|_| "OS CSPRNG unavailable for WireGuard key generation".to_string())?;
    let secret = X25519Secret::from(*wg_raw);
    let secret_bytes = Zeroizing::new(secret.to_bytes());
    let wg_private_b64 = Zeroizing::new(BASE64.encode(&*secret_bytes));
    let mut line = Zeroizing::new(Vec::with_capacity(wg_private_b64.len() + 1));
    line.extend_from_slice(wg_private_b64.as_bytes());
    line.push(b'\n');
    write_secret_file(private_key_path, &line)?;
    Ok(wg_private_b64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[test]
    fn ephemeral_keys_derive_valid_x25519_and_ed25519() {
        let keys = NodeKeys::ephemeral_in_memory().unwrap();
        let wg_pub = BASE64.decode(keys.wg_public_b64().as_bytes()).unwrap();
        assert_eq!(wg_pub.len(), 32);

        let att_pub = BASE64.decode(keys.attest_public_b64().as_bytes()).unwrap();
        let vk = VerifyingKey::from_bytes(&att_pub.try_into().unwrap()).unwrap();
        let sig_b64 = keys.sign_attestation(b"hello-maid");
        let sig_raw = BASE64.decode(sig_b64.as_bytes()).unwrap();
        let sig = Signature::from_bytes(&sig_raw.try_into().unwrap());
        assert!(vk.verify(b"hello-maid", &sig).is_ok());

        let dbg = format!("{keys:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(keys.wg_private_b64.as_str()));
    }

    #[test]
    #[cfg(unix)]
    fn load_or_generate_persistent_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("maid-key-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.key");
        let link = dir.join("wg-private.key");
        std::fs::write(&target, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = NodeKeys::load_or_generate_persistent(&link).unwrap_err();
        assert!(err.contains("symlink"), "got {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
