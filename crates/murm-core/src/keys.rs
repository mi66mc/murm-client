use std::fs;
use std::path::{Path, PathBuf};

use argon2::Argon2;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CoreError;
use crate::event::{
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, decode_hex_array, derive_signer_hex,
    encode_base64url_nopad,
};

/// Keystore algorithm identifier for NIST FIPS 204 ML-DSA-65 (Murm v1).
pub const KEYSTORE_ALGORITHM: &str = "ml-dsa-65";

/// In-memory NIST FIPS 204 ML-DSA-65 identity backed by a zeroizing 32-byte seed `ξ`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKey {
    seed: [u8; 32],
}

/// Public summary of a stored identity (safe to expose to UI).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityInfo {
    pub pubkey: String,
    pub label: String,
    pub encrypted: bool,
}

/// On-disk JSON keystore format (supports encrypted Argon2id+XChaCha20-Poly1305 or plain local dev mode).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreFile {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    pub label: String,
    pub pubkey: String,
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed_hex: Option<String>,
}

impl IdentityKey {
    /// Generates a fresh cryptographically secure 32-byte ML-DSA-65 seed `ξ`.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self { seed }
    }

    /// Loads an identity from a 64-character hex seed (`ξ`).
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, CoreError> {
        let trimmed = seed_hex.trim();
        let seed = decode_hex_array::<32>(trimmed)
            .map_err(|e| CoreError::KeyStore(format!("invalid 32-byte seed hex: {e}")))?;
        Ok(Self { seed })
    }

    pub fn from_seed_bytes(seed: [u8; 32]) -> Self {
        Self { seed }
    }

    /// Derives the NIST FIPS 204 ML-DSA-65 `(PublicKey, PrivateKey)` pair via `ML-DSA.KeyGen_internal(seed)`.
    pub fn keypair(&self) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
        ml_dsa_65::KG::keygen_from_seed(&self.seed)
    }

    /// Returns the raw 1,952-byte FIPS 204 ML-DSA-65 public key.
    pub fn raw_public_key(&self) -> [u8; ML_DSA_65_PK_LEN] {
        let (pk, _sk) = self.keypair();
        pk.into_bytes()
    }

    /// Returns the canonical unpadded base64url ML-DSA-65 `public_key` (2,603 characters).
    pub fn public_key_b64(&self) -> String {
        encode_base64url_nopad(&self.raw_public_key())
    }

    /// Returns the 64-character lowercase hex `signer` fingerprint:
    /// `SHA256("murm-signer-v1\0" || raw_public_key)`.
    pub fn signer_hex(&self) -> String {
        derive_signer_hex(&self.raw_public_key())
    }

    /// Alias for `signer_hex()` — returns the 64-character lowercase hex signer fingerprint.
    pub fn public_key_hex(&self) -> String {
        self.signer_hex()
    }

    /// Signs `message` using hedged (randomized) pure FIPS 204 ML-DSA-65 with empty context `ctx = ""`.
    pub fn sign_hedged(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], CoreError> {
        let (_pk, sk) = self.keypair();
        sk.try_sign(message, &[])
            .map_err(|e| CoreError::InvalidSignature(format!("ML-DSA-65 sign failed: {e}")))
    }

    /// Signs `message` using deterministic pure FIPS 204 ML-DSA-65 (`rnd = 0^32`, `ctx = ""`).
    /// Intended for reproducible protocol test vectors.
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], CoreError> {
        let (_pk, sk) = self.keypair();
        sk.try_sign_with_seed(&[0u8; 32], message, &[])
            .map_err(|e| CoreError::InvalidSignature(format!("ML-DSA-65 sign failed: {e}")))
    }

    /// Exports the raw 64-character lowercase hex seed for user backup.
    pub fn export_seed_hex(&self) -> String {
        hex::encode(self.seed)
    }

    /// Serializes into a `KeystoreFile`, optionally encrypted with a passphrase using
    /// Argon2id + XChaCha20-Poly1305 (MIP-08 authenticated encrypted storage).
    pub fn to_keystore_file(
        &self,
        label: String,
        passphrase: Option<&str>,
    ) -> Result<KeystoreFile, CoreError> {
        let pubkey = self.public_key_hex();
        match passphrase {
            Some(pass) if !pass.is_empty() => {
                let mut salt = [0u8; 16];
                let mut nonce_bytes = [0u8; 24];
                OsRng.fill_bytes(&mut salt);
                OsRng.fill_bytes(&mut nonce_bytes);

                let mut derived_key = [0u8; 32];
                Argon2::default()
                    .hash_password_into(pass.as_bytes(), &salt, &mut derived_key)
                    .map_err(|e| CoreError::KeyStore(format!("key derivation failed: {e}")))?;

                let cipher = XChaCha20Poly1305::new((&derived_key).into());
                derived_key.zeroize();

                let ciphertext = cipher
                    .encrypt(XNonce::from_slice(&nonce_bytes), self.seed.as_ref())
                    .map_err(|e| CoreError::KeyStore(format!("encryption failed: {e}")))?;

                Ok(KeystoreFile {
                    version: 1,
                    algorithm: Some(KEYSTORE_ALGORITHM.to_string()),
                    label,
                    pubkey,
                    encrypted: true,
                    salt_b64: Some(B64.encode(salt)),
                    nonce_b64: Some(B64.encode(nonce_bytes)),
                    ciphertext_b64: Some(B64.encode(ciphertext)),
                    seed_hex: None,
                })
            }
            _ => Ok(KeystoreFile {
                version: 1,
                algorithm: Some(KEYSTORE_ALGORITHM.to_string()),
                label,
                pubkey,
                encrypted: false,
                salt_b64: None,
                nonce_b64: None,
                ciphertext_b64: None,
                seed_hex: Some(self.export_seed_hex()),
            }),
        }
    }

    /// Unlocks an identity from a `KeystoreFile`.
    pub fn from_keystore_file(
        file: &KeystoreFile,
        passphrase: Option<&str>,
    ) -> Result<Self, CoreError> {
        if file.version != 1 {
            return Err(CoreError::KeyStore(format!(
                "unsupported keystore version {}",
                file.version
            )));
        }

        let key = if file.encrypted {
            let pass = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| {
                CoreError::KeyStore("passphrase required to unlock encrypted keystore".to_string())
            })?;
            let salt = B64
                .decode(
                    file.salt_b64
                        .as_deref()
                        .ok_or_else(|| CoreError::KeyStore("missing keystore salt".to_string()))?,
                )
                .map_err(|e| CoreError::KeyStore(format!("invalid salt base64: {e}")))?;
            let nonce_bytes = B64
                .decode(
                    file.nonce_b64
                        .as_deref()
                        .ok_or_else(|| CoreError::KeyStore("missing keystore nonce".to_string()))?,
                )
                .map_err(|e| CoreError::KeyStore(format!("invalid nonce base64: {e}")))?;
            if nonce_bytes.len() != 24 {
                return Err(CoreError::KeyStore(
                    "invalid XChaCha20 nonce length".to_string(),
                ));
            }
            let ciphertext = B64
                .decode(file.ciphertext_b64.as_deref().ok_or_else(|| {
                    CoreError::KeyStore("missing keystore ciphertext".to_string())
                })?)
                .map_err(|e| CoreError::KeyStore(format!("invalid ciphertext base64: {e}")))?;

            let mut derived_key = [0u8; 32];
            Argon2::default()
                .hash_password_into(pass.as_bytes(), &salt, &mut derived_key)
                .map_err(|e| CoreError::KeyStore(format!("key derivation failed: {e}")))?;

            let cipher = XChaCha20Poly1305::new((&derived_key).into());
            derived_key.zeroize();

            let mut plaintext = cipher
                .decrypt(XNonce::from_slice(&nonce_bytes), ciphertext.as_ref())
                .map_err(|_| {
                    CoreError::KeyStore(
                        "decryption failed (wrong passphrase or corrupted keystore)".to_string(),
                    )
                })?;

            if plaintext.len() != 32 {
                plaintext.zeroize();
                return Err(CoreError::KeyStore(
                    "decrypted seed has unexpected length".to_string(),
                ));
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&plaintext);
            plaintext.zeroize();
            Self { seed }
        } else {
            let seed_hex = file
                .seed_hex
                .as_deref()
                .ok_or_else(|| CoreError::KeyStore("missing seed_hex in keystore".to_string()))?;
            Self::from_seed_hex(seed_hex)?
        };

        if key.signer_hex() != file.pubkey {
            if file.algorithm.as_deref() != Some(KEYSTORE_ALGORITHM) {
                return Err(CoreError::KeyStore(
                    "legacy Ed25519 keystore is incompatible with Murm v1 ML-DSA-65 (create a new ML-DSA-65 profile or re-import your 32-byte seed)".to_string(),
                ));
            }
            return Err(CoreError::KeyStore(
                "keystore signer fingerprint mismatch".to_string(),
            ));
        }
        Ok(key)
    }

    pub fn save_to_path(
        &self,
        path: &Path,
        label: String,
        passphrase: Option<&str>,
    ) -> Result<KeystoreFile, CoreError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let ks = self.to_keystore_file(label, passphrase)?;
        let json = serde_json::to_string_pretty(&ks)
            .map_err(|e| CoreError::KeyStore(format!("serialize keystore failed: {e}")))?;
        fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(ks)
    }

    pub fn load_from_path(path: &Path, passphrase: Option<&str>) -> Result<(Self, KeystoreFile), CoreError> {
        let data = fs::read_to_string(path)?;
        let ks: KeystoreFile = serde_json::from_str(&data)
            .map_err(|e| CoreError::KeyStore(format!("parse keystore failed: {e}")))?;
        let key = Self::from_keystore_file(&ks, passphrase)?;
        Ok((key, ks))
    }
}

/// Directory storing per-profile keystore JSON files (`<data_dir>/identities/<pubkey>.json`).
pub fn identities_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("identities")
}

/// Path to a specific profile keystore file validated as 64 lowercase hex characters.
pub fn profile_path(data_dir: &Path, pubkey: &str) -> Result<PathBuf, CoreError> {
    if !crate::event::is_lower_hex(pubkey, 64) {
        return Err(CoreError::KeyStore(
            "invalid profile public key (expected 64 lowercase hex chars)".to_string(),
        ));
    }
    Ok(identities_dir(data_dir).join(format!("{pubkey}.json")))
}

/// Directory archiving legacy pre-ML-DSA-65 (Ed25519) keystores without deleting user seed backups.
pub fn legacy_ed25519_dir(data_dir: &Path) -> PathBuf {
    identities_dir(data_dir).join("legacy-ed25519")
}

/// Returns `true` if a keystore file belongs to the current NIST FIPS 204 ML-DSA-65 format.
pub fn is_ml_dsa_65_keystore(ks: &KeystoreFile) -> bool {
    ks.algorithm.as_deref() == Some(KEYSTORE_ALGORITHM)
}

fn archive_legacy_keystore(data_dir: &Path, source: &Path, filename: &str) {
    let archive_dir = legacy_ed25519_dir(data_dir);
    if fs::create_dir_all(&archive_dir).is_ok() {
        let dest = archive_dir.join(filename);
        if !dest.exists() {
            let _ = fs::rename(source, &dest);
        } else {
            let _ = fs::remove_file(source);
        }
    }
}

/// Migrates a legacy single-identity `<data_dir>/identity.json` into `<data_dir>/identities/<pubkey>.json`
/// (or archives it under `identities/legacy-ed25519/` if it is a pre-ML-DSA-65 Ed25519 keystore).
/// Returns the migrated ML-DSA-65 signer fingerprint if an active profile migration occurred.
pub fn migrate_legacy_identity(data_dir: &Path) -> Result<Option<String>, CoreError> {
    let legacy = data_dir.join("identity.json");
    if !legacy.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&legacy)?;
    let ks: KeystoreFile = serde_json::from_str(&raw)
        .map_err(|e| CoreError::KeyStore(format!("parse legacy identity.json failed: {e}")))?;
    if !is_ml_dsa_65_keystore(&ks) {
        let fname = format!("{}.json", ks.pubkey);
        archive_legacy_keystore(data_dir, &legacy, &fname);
        return Ok(None);
    }
    let target = profile_path(data_dir, &ks.pubkey)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if !target.exists() {
        fs::write(&target, raw)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o600));
        }
    }
    let _ = fs::remove_file(&legacy);
    Ok(Some(ks.pubkey))
}

/// Lists all stored ML-DSA-65 profiles in `<data_dir>/identities/`, migrating legacy `identity.json`
/// and archiving any incompatible Ed25519 keystores to `<data_dir>/identities/legacy-ed25519/`.
pub fn list_profiles(data_dir: &Path) -> Result<Vec<IdentityInfo>, CoreError> {
    let _ = migrate_legacy_identity(data_dir)?;
    let dir = identities_dir(data_dir);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut profiles = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(ks) = serde_json::from_str::<KeystoreFile>(&raw) {
                if !is_ml_dsa_65_keystore(&ks) {
                    if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                        archive_legacy_keystore(data_dir, &path, fname);
                    }
                    continue;
                }
                profiles.push(IdentityInfo {
                    pubkey: ks.pubkey,
                    label: ks.label,
                    encrypted: ks.encrypted,
                });
            }
        }
    }
    profiles.sort_by(|a, b| {
        a.label
            .to_lowercase()
            .cmp(&b.label.to_lowercase())
            .then_with(|| a.pubkey.cmp(&b.pubkey))
    });
    Ok(profiles)
}

/// Saves a profile keystore into `<data_dir>/identities/<pubkey>.json`.
pub fn save_profile(
    data_dir: &Path,
    key: &IdentityKey,
    label: String,
    passphrase: Option<&str>,
) -> Result<KeystoreFile, CoreError> {
    let pubkey = key.public_key_hex();
    let path = profile_path(data_dir, &pubkey)?;
    key.save_to_path(&path, label, passphrase)
}

/// Loads and unlocks a specific profile from `<data_dir>/identities/<pubkey>.json`.
pub fn load_profile(
    data_dir: &Path,
    pubkey: &str,
    passphrase: Option<&str>,
) -> Result<(IdentityKey, KeystoreFile), CoreError> {
    let path = profile_path(data_dir, pubkey)?;
    if !path.exists() {
        return Err(CoreError::KeyStore(format!("profile {pubkey} not found")));
    }
    IdentityKey::load_from_path(&path, passphrase)
}

/// Reads profile metadata without decrypting the private seed.
pub fn read_profile_metadata(data_dir: &Path, pubkey: &str) -> Result<KeystoreFile, CoreError> {
    let path = profile_path(data_dir, pubkey)?;
    if !path.exists() {
        return Err(CoreError::KeyStore(format!("profile {pubkey} not found")));
    }
    let raw = fs::read_to_string(&path)?;
    serde_json::from_str(&raw)
        .map_err(|e| CoreError::KeyStore(format!("parse profile keystore failed: {e}")))
}

/// Renames a stored profile's label without modifying its key material.
pub fn rename_profile(
    data_dir: &Path,
    pubkey: &str,
    new_label: String,
) -> Result<KeystoreFile, CoreError> {
    let clean = new_label.trim().to_string();
    if clean.is_empty() {
        return Err(CoreError::KeyStore("profile label cannot be empty".to_string()));
    }
    let path = profile_path(data_dir, pubkey)?;
    let mut ks = read_profile_metadata(data_dir, pubkey)?;
    ks.label = clean;
    let json = serde_json::to_string_pretty(&ks)
        .map_err(|e| CoreError::KeyStore(format!("serialize keystore failed: {e}")))?;
    fs::write(path, json)?;
    Ok(ks)
}

/// Deletes a stored profile keystore file from disk.
pub fn delete_profile(data_dir: &Path, pubkey: &str) -> Result<bool, CoreError> {
    let path = profile_path(data_dir, pubkey)?;
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(path)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_keystore_round_trip_and_wrong_password_rejection() {
        let key = IdentityKey::generate();
        let ks = key
            .to_keystore_file("journalist".to_string(), Some("correct-horse-battery"))
            .unwrap();
        assert!(ks.encrypted);
        assert!(ks.seed_hex.is_none());

        let unlocked =
            IdentityKey::from_keystore_file(&ks, Some("correct-horse-battery")).unwrap();
        assert_eq!(unlocked.public_key_hex(), key.public_key_hex());
        assert_eq!(unlocked.export_seed_hex(), key.export_seed_hex());

        let wrong = IdentityKey::from_keystore_file(&ks, Some("wrong-password"));
        assert!(wrong.is_err());
    }

    #[test]
    fn multi_profile_crud_and_legacy_migration() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_key = IdentityKey::generate();
        let legacy_path = dir.path().join("identity.json");
        legacy_key
            .save_to_path(&legacy_path, "legacy".to_string(), None)
            .unwrap();

        // Listing profiles triggers legacy migration seamlessly
        let profiles = list_profiles(dir.path()).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].pubkey, legacy_key.public_key_hex());
        assert!(!legacy_path.exists());

        // Add a second encrypted profile
        let second_key = IdentityKey::generate();
        save_profile(
            dir.path(),
            &second_key,
            "work".to_string(),
            Some("secret-pass"),
        )
        .unwrap();

        let profiles = list_profiles(dir.path()).unwrap();
        assert_eq!(profiles.len(), 2);

        // Rename and reload
        let renamed =
            rename_profile(dir.path(), &second_key.public_key_hex(), "journalism".to_string())
                .unwrap();
        assert_eq!(renamed.label, "journalism");

        let (unlocked, ks) =
            load_profile(dir.path(), &second_key.public_key_hex(), Some("secret-pass")).unwrap();
        assert_eq!(unlocked.public_key_hex(), second_key.public_key_hex());
        assert_eq!(ks.label, "journalism");

        // Delete second profile
        assert!(delete_profile(dir.path(), &second_key.public_key_hex()).unwrap());
        assert_eq!(list_profiles(dir.path()).unwrap().len(), 1);
    }

    #[test]
    fn archives_legacy_ed25519_keystores_without_deleting_seed() {
        let dir = tempfile::tempdir().unwrap();
        let legacy_pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let legacy_json = format!(
            r#"{{"version":1,"label":"old-ed25519","pubkey":"{legacy_pk}","encrypted":false,"seed_hex":"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"}}"#
        );
        let id_dir = identities_dir(dir.path());
        fs::create_dir_all(&id_dir).unwrap();
        let legacy_file = id_dir.join(format!("{legacy_pk}.json"));
        fs::write(&legacy_file, &legacy_json).unwrap();

        // Active ML-DSA-65 profile should remain listed while legacy Ed25519 is archived
        let pq_key = IdentityKey::generate();
        save_profile(dir.path(), &pq_key, "pq-main".to_string(), None).unwrap();

        let profiles = list_profiles(dir.path()).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].pubkey, pq_key.signer_hex());
        assert!(!legacy_file.exists());
        assert!(legacy_ed25519_dir(dir.path()).join(format!("{legacy_pk}.json")).exists());
    }
}
