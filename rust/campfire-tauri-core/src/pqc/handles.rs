//! Opaque `ZeroizeOnDrop` Rust key-handle registry (`CFKHv1`).
//!
//! Keeps raw private identity keys (`Ed25519 + ML-DSA-65`), KEM private keys
//! (`X25519 + ML-KEM-768`), and symmetric CEKs inside Rust memory so V8/WebView
//! heaps only hold 24-byte random opaque handles.
//!
//! Handle wire format (24 bytes):
//!   `[0..8]`  = `b"CFKHv1\0\0"` magic header (cannot collide with 32 B / 2432 B / 4064 B keys)
//!   `[8..24]` = 128-bit CSPRNG random identifier

use super::primitives::{
    b64_dec_secret, b64_enc, random_bytes_vec, AES256GCM_KEY_LEN, HYBRID_KEM_PRIV_LEN,
    HYBRID_SIG_PRIV_LEN, MLKEM768_PRIV_LEN, MLKEM768_SEED_LEN, X25519_PRIV_LEN,
};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const CFKH_MAGIC: [u8; 8] = *b"CFKHv1\0\0";
pub const CFKH_HANDLE_LEN: usize = 24;
const MAX_KEY_HANDLES: usize = 65536;
const VAULT_EXPORT_CEREMONY_BUDGET: u8 = 2;
const VAULT_EXPORT_CEREMONY_TTL: Duration = Duration::from_secs(120);

#[derive(Zeroize, ZeroizeOnDrop)]
pub enum StoredSecretKey {
    SigPrivate(Vec<u8>),
    KemPrivate(Vec<u8>),
    Mlkem768Private(Vec<u8>),
    X25519Private([u8; X25519_PRIV_LEN]),
    Symmetric32([u8; AES256GCM_KEY_LEN]),
    VaultWrapKey([u8; AES256GCM_KEY_LEN]),
    Generic(Vec<u8>),
}

struct HandleEntry {
    key: StoredSecretKey,
    vault_export_budget: u8,
    vault_export_expires_at: Option<Instant>,
}

impl StoredSecretKey {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::SigPrivate(v)
            | Self::KemPrivate(v)
            | Self::Mlkem768Private(v)
            | Self::Generic(v) => v.as_slice(),
            Self::X25519Private(arr)
            | Self::Symmetric32(arr)
            | Self::VaultWrapKey(arr) => arr.as_slice(),
        }
    }

    fn same_kind(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (Self::SigPrivate(_), Self::SigPrivate(_))
                | (Self::KemPrivate(_), Self::KemPrivate(_))
                | (Self::Mlkem768Private(_), Self::Mlkem768Private(_))
                | (Self::X25519Private(_), Self::X25519Private(_))
                | (Self::Symmetric32(_), Self::Symmetric32(_))
                | (Self::VaultWrapKey(_), Self::VaultWrapKey(_))
                | (Self::Generic(_), Self::Generic(_))
        )
    }
}

/// Thread-safe, `ZeroizeOnDrop`-backed registry of opaque secret key handles.
#[derive(Clone, Default)]
pub struct KeyHandleRegistry {
    inner: Arc<RwLock<HashMap<[u8; 16], HandleEntry>>>,
}

pub fn is_handle_bytes(bytes: &[u8]) -> bool {
    bytes.len() == CFKH_HANDLE_LEN && bytes[..8] == CFKH_MAGIC
}

pub fn is_handle_b64(s: &str) -> bool {
    match b64_dec_secret(s, 64) {
        Ok(b) => is_handle_bytes(&b),
        Err(_) => false,
    }
}

fn extract_handle_id(bytes: &[u8]) -> Result<[u8; 16], String> {
    if !is_handle_bytes(bytes) {
        return Err("Invalid opaque key handle format".into());
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[8..24]);
    Ok(id)
}

fn encode_handle(id: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CFKH_HANDLE_LEN);
    out.extend_from_slice(&CFKH_MAGIC);
    out.extend_from_slice(id);
    out
}

impl KeyHandleRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_entry(&self, key: StoredSecretKey, vault_exportable: bool) -> Result<Vec<u8>, String> {
        let mut map = self
            .inner
            .write()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        // Deduplicate identical secret material to avoid exhausting MAX_KEY_HANDLES on re-seal.
        // Refresh ceremony-bounded vault export lease when explicitly proven by keygen or vault unwrap.
        for (existing_id, existing) in map.iter_mut() {
            if existing.key.same_kind(&key)
                && existing.key.as_bytes().len() == key.as_bytes().len()
                && bool::from(existing.key.as_bytes().ct_eq(key.as_bytes()))
            {
                if vault_exportable {
                    existing.vault_export_budget = VAULT_EXPORT_CEREMONY_BUDGET;
                    existing.vault_export_expires_at =
                        Some(Instant::now() + VAULT_EXPORT_CEREMONY_TTL);
                }
                return Ok(encode_handle(existing_id));
            }
        }
        if map.len() >= MAX_KEY_HANDLES {
            return Err("Key handle registry capacity reached".into());
        }
        let raw_id = random_bytes_vec(16)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&raw_id);
        let (vault_export_budget, vault_export_expires_at) = if vault_exportable {
            (
                VAULT_EXPORT_CEREMONY_BUDGET,
                Some(Instant::now() + VAULT_EXPORT_CEREMONY_TTL),
            )
        } else {
            (0, None)
        };
        map.insert(
            id,
            HandleEntry {
                key,
                vault_export_budget,
                vault_export_expires_at,
            },
        );
        Ok(encode_handle(&id))
    }

    pub fn insert_sig_priv(&self, raw: Vec<u8>) -> Result<Vec<u8>, String> {
        self.insert_sig_priv_with_export(raw, true)
    }

    pub fn insert_sig_priv_with_export(
        &self,
        raw: Vec<u8>,
        vault_exportable: bool,
    ) -> Result<Vec<u8>, String> {
        let valid_len = raw.len() == HYBRID_SIG_PRIV_LEN || (cfg!(test) && raw.len() == 64);
        if !valid_len {
            let mut wipe = raw;
            wipe.zeroize();
            return Err(format!(
                "Invalid signing private key length for handle: {}",
                wipe.len()
            ));
        }
        self.insert_entry(StoredSecretKey::SigPrivate(raw), vault_exportable)
    }

    pub fn insert_kem_priv(&self, raw: Vec<u8>) -> Result<Vec<u8>, String> {
        self.insert_kem_priv_with_export(raw, true)
    }

    pub fn insert_kem_priv_with_export(
        &self,
        raw: Vec<u8>,
        vault_exportable: bool,
    ) -> Result<Vec<u8>, String> {
        let valid_len = raw.len() == HYBRID_KEM_PRIV_LEN || (cfg!(test) && raw.len() == 96);
        if !valid_len {
            let mut wipe = raw;
            wipe.zeroize();
            return Err(format!(
                "Invalid KEM private key length for handle: {}",
                wipe.len()
            ));
        }
        self.insert_entry(StoredSecretKey::KemPrivate(raw), vault_exportable)
    }

    pub fn insert_sym32(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        if raw.len() != AES256GCM_KEY_LEN {
            return Err(format!(
                "Invalid 32-byte symmetric key length for handle: {}",
                raw.len()
            ));
        }
        let mut arr = [0u8; AES256GCM_KEY_LEN];
        arr.copy_from_slice(raw);
        self.insert_entry(StoredSecretKey::Symmetric32(arr), false)
    }

    pub fn insert_mlkem_priv(&self, raw: Vec<u8>) -> Result<Vec<u8>, String> {
        if raw.len() != MLKEM768_PRIV_LEN && raw.len() != MLKEM768_SEED_LEN {
            let mut wipe = raw;
            wipe.zeroize();
            return Err(format!(
                "Invalid ML-KEM-768 private key length for handle: {}",
                wipe.len()
            ));
        }
        self.insert_entry(StoredSecretKey::Mlkem768Private(raw), false)
    }

    pub fn insert_x25519_priv(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        if raw.len() != X25519_PRIV_LEN {
            return Err(format!(
                "Invalid X25519 private key length for handle: {}",
                raw.len()
            ));
        }
        let mut arr = [0u8; X25519_PRIV_LEN];
        arr.copy_from_slice(raw);
        self.insert_entry(StoredSecretKey::X25519Private(arr), false)
    }

    pub fn insert_mlkem_priv_b64(&self, raw_b64: &str) -> Result<String, String> {
        let bytes = b64_dec_secret(raw_b64, MLKEM768_PRIV_LEN + 64)?;
        if is_handle_bytes(&bytes) {
            let _ = self.resolve_mlkem_priv_bytes(&bytes)?;
            return Ok(b64_enc(&bytes));
        }
        let handle = self.insert_mlkem_priv(bytes.to_vec())?;
        Ok(b64_enc(&handle))
    }

    pub fn insert_x25519_priv_b64(&self, raw_b64: &str) -> Result<String, String> {
        let bytes = b64_dec_secret(raw_b64, 64)?;
        if is_handle_bytes(&bytes) {
            let _ = self.resolve_x25519_priv_bytes(&bytes)?;
            return Ok(b64_enc(&bytes));
        }
        let handle = self.insert_x25519_priv(&bytes)?;
        Ok(b64_enc(&handle))
    }

    pub fn insert_vault_wrap_key(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        if raw.len() != AES256GCM_KEY_LEN {
            return Err(format!(
                "Invalid 32-byte vault wrap key length for handle: {}",
                raw.len()
            ));
        }
        let mut arr = [0u8; AES256GCM_KEY_LEN];
        arr.copy_from_slice(raw);
        self.insert_entry(StoredSecretKey::VaultWrapKey(arr), false)
    }

    pub fn insert_generic(&self, raw: Vec<u8>) -> Result<Vec<u8>, String> {
        self.insert_entry(StoredSecretKey::Generic(raw), false)
    }

    pub fn insert_sig_priv_b64(&self, raw_b64: &str) -> Result<String, String> {
        self.insert_sig_priv_b64_with_export(raw_b64, true)
    }

    pub fn insert_sig_priv_b64_with_export(
        &self,
        raw_b64: &str,
        vault_exportable: bool,
    ) -> Result<String, String> {
        let bytes = b64_dec_secret(raw_b64, HYBRID_SIG_PRIV_LEN + 64)?;
        if is_handle_bytes(&bytes) {
            let _ = self.resolve_sig_priv_bytes(&bytes)?;
            return Ok(b64_enc(&bytes));
        }
        let handle = self.insert_sig_priv_with_export(bytes.to_vec(), vault_exportable)?;
        Ok(b64_enc(&handle))
    }

    pub fn insert_kem_priv_b64(&self, raw_b64: &str) -> Result<String, String> {
        self.insert_kem_priv_b64_with_export(raw_b64, true)
    }

    pub fn insert_kem_priv_b64_with_export(
        &self,
        raw_b64: &str,
        vault_exportable: bool,
    ) -> Result<String, String> {
        let bytes = b64_dec_secret(raw_b64, HYBRID_KEM_PRIV_LEN + 64)?;
        if is_handle_bytes(&bytes) {
            let _ = self.resolve_kem_priv_bytes(&bytes)?;
            return Ok(b64_enc(&bytes));
        }
        let handle = self.insert_kem_priv_with_export(bytes.to_vec(), vault_exportable)?;
        Ok(b64_enc(&handle))
    }

    pub fn insert_sym32_b64(&self, raw_b64: &str) -> Result<String, String> {
        let bytes = b64_dec_secret(raw_b64, 64)?;
        if is_handle_bytes(&bytes) {
            let _ = self.resolve_sym32_bytes(&bytes)?;
            return Ok(b64_enc(&bytes));
        }
        let handle = self.insert_sym32(&bytes)?;
        Ok(b64_enc(&handle))
    }

    pub fn resolve_sig_priv_bytes(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if !is_handle_bytes(input) {
            return Ok(Zeroizing::new(input.to_vec()));
        }
        let id = extract_handle_id(input)?;
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        match map.get(&id).map(|e| &e.key) {
            Some(StoredSecretKey::SigPrivate(v)) => Ok(Zeroizing::new(v.clone())),
            Some(_) => Err("Key handle kind mismatch: expected signing private key".into()),
            None => Err("Unknown or released signing key handle".into()),
        }
    }

    pub fn resolve_kem_priv_bytes(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if !is_handle_bytes(input) {
            return Ok(Zeroizing::new(input.to_vec()));
        }
        let id = extract_handle_id(input)?;
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        match map.get(&id).map(|e| &e.key) {
            Some(StoredSecretKey::KemPrivate(v)) => Ok(Zeroizing::new(v.clone())),
            Some(_) => Err("Key handle kind mismatch: expected KEM private key".into()),
            None => Err("Unknown or released KEM key handle".into()),
        }
    }

    pub fn resolve_sym32_bytes(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if !is_handle_bytes(input) {
            return Ok(Zeroizing::new(input.to_vec()));
        }
        let id = extract_handle_id(input)?;
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        match map.get(&id).map(|e| &e.key) {
            Some(StoredSecretKey::Symmetric32(arr)) | Some(StoredSecretKey::VaultWrapKey(arr)) => {
                Ok(Zeroizing::new(arr.to_vec()))
            }
            Some(_) => Err("Key handle kind mismatch: expected 32-byte symmetric key".into()),
            None => Err("Unknown or released symmetric key handle".into()),
        }
    }

    pub fn resolve_mlkem_priv_bytes(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if !is_handle_bytes(input) {
            return Ok(Zeroizing::new(input.to_vec()));
        }
        let id = extract_handle_id(input)?;
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        match map.get(&id).map(|e| &e.key) {
            Some(StoredSecretKey::Mlkem768Private(v)) => Ok(Zeroizing::new(v.clone())),
            Some(_) => Err("Key handle kind mismatch: expected ML-KEM-768 private key".into()),
            None => Err("Unknown or released ML-KEM-768 key handle".into()),
        }
    }

    pub fn resolve_x25519_priv_bytes(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if !is_handle_bytes(input) {
            return Ok(Zeroizing::new(input.to_vec()));
        }
        let id = extract_handle_id(input)?;
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        match map.get(&id).map(|e| &e.key) {
            Some(StoredSecretKey::X25519Private(arr)) => Ok(Zeroizing::new(arr.to_vec())),
            Some(_) => Err("Key handle kind mismatch: expected X25519 private key".into()),
            None => Err("Unknown or released X25519 key handle".into()),
        }
    }

    pub fn resolve_mlkem_priv_b64(&self, b64: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, max_bytes)?;
        self.resolve_mlkem_priv_bytes(&decoded)
    }

    pub fn resolve_x25519_priv_b64(&self, b64: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, max_bytes)?;
        self.resolve_x25519_priv_bytes(&decoded)
    }

    pub fn resolve_vault_wrap_key_b64(&self, b64: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, 64)?;
        if !is_handle_bytes(&decoded) {
            return Err("Vault re-wrapping of key handles requires a KDF-derived vault wrap key handle".into());
        }
        let id = extract_handle_id(&decoded)?;
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        match map.get(&id).map(|e| &e.key) {
            Some(StoredSecretKey::VaultWrapKey(arr)) => Ok(Zeroizing::new(arr.to_vec())),
            Some(_) => Err("Key handle kind mismatch: expected vault wrap key handle".into()),
            None => Err("Unknown or released vault wrap key handle".into()),
        }
    }

    pub fn resolve_hkdf_ikm_b64(&self, b64: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, max_bytes)?;
        if !is_handle_bytes(&decoded) {
            return Ok(decoded);
        }
        let id = extract_handle_id(&decoded)?;
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        match map.get(&id).map(|e| &e.key) {
            Some(StoredSecretKey::Symmetric32(arr)) => Ok(Zeroizing::new(arr.to_vec())),
            Some(StoredSecretKey::Generic(v)) => Ok(Zeroizing::new(v.clone())),
            Some(_) => Err("Key handle kind mismatch: HKDF IKM only accepts symmetric or generic handles".into()),
            None => Err("Unknown or released key handle".into()),
        }
    }

    pub fn resolve_any_bytes(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if !is_handle_bytes(input) {
            return Ok(Zeroizing::new(input.to_vec()));
        }
        let id = extract_handle_id(input)?;
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        match map.get(&id).map(|e| &e.key) {
            Some(entry) => Ok(Zeroizing::new(entry.as_bytes().to_vec())),
            None => Err("Unknown or released key handle".into()),
        }
    }

    pub fn resolve_sig_priv_b64(&self, b64: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, max_bytes)?;
        self.resolve_sig_priv_bytes(&decoded)
    }

    pub fn resolve_kem_priv_b64(&self, b64: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, max_bytes)?;
        self.resolve_kem_priv_bytes(&decoded)
    }

    pub fn resolve_sym32_b64(&self, b64: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, max_bytes)?;
        self.resolve_sym32_bytes(&decoded)
    }

    pub fn resolve_any_b64(&self, b64: &str, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, max_bytes)?;
        self.resolve_any_bytes(&decoded)
    }

    /// Return `true` if a vault JSON blob contains any `CFKHv1` handles in private key fields.
    pub fn vault_json_contains_handles(raw_json: &[u8]) -> bool {
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw_json) else {
            return false;
        };
        let Some(obj) = val.as_object() else {
            return false;
        };
        ["ik_sig_priv_b64", "dk_kem_priv_b64"].iter().any(|field| {
            obj.get(*field)
                .and_then(|v| v.as_str())
                .map(is_handle_b64)
                .unwrap_or(false)
        })
    }

    fn resolve_exportable_sig_priv_b64(&self, b64: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, HYBRID_SIG_PRIV_LEN + 64)?;
        if !is_handle_bytes(&decoded) {
            return Ok(decoded);
        }
        let id = extract_handle_id(&decoded)?;
        let mut map = self
            .inner
            .write()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        let now = Instant::now();
        match map.get_mut(&id) {
            Some(entry) => match &entry.key {
                StoredSecretKey::SigPrivate(v) => {
                    let lease_valid = entry.vault_export_budget > 0
                        && entry.vault_export_expires_at.is_some_and(|exp| now <= exp);
                    if !lease_valid {
                        entry.vault_export_budget = 0;
                        entry.vault_export_expires_at = None;
                        return Err("Signing key handle is not exportable to vault".into());
                    }
                    entry.vault_export_budget -= 1;
                    if entry.vault_export_budget == 0 {
                        entry.vault_export_expires_at = None;
                    }
                    Ok(Zeroizing::new(v.clone()))
                }
                _ => Err("Key handle kind mismatch: expected signing private key".into()),
            },
            None => Err("Unknown or released signing key handle".into()),
        }
    }

    fn resolve_exportable_kem_priv_b64(&self, b64: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = b64_dec_secret(b64, HYBRID_KEM_PRIV_LEN + 64)?;
        if !is_handle_bytes(&decoded) {
            return Ok(decoded);
        }
        let id = extract_handle_id(&decoded)?;
        let mut map = self
            .inner
            .write()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        let now = Instant::now();
        match map.get_mut(&id) {
            Some(entry) => match &entry.key {
                StoredSecretKey::KemPrivate(v) => {
                    let lease_valid = entry.vault_export_budget > 0
                        && entry.vault_export_expires_at.is_some_and(|exp| now <= exp);
                    if !lease_valid {
                        entry.vault_export_budget = 0;
                        entry.vault_export_expires_at = None;
                        return Err("KEM key handle is not exportable to vault".into());
                    }
                    entry.vault_export_budget -= 1;
                    if entry.vault_export_budget == 0 {
                        entry.vault_export_expires_at = None;
                    }
                    Ok(Zeroizing::new(v.clone()))
                }
                _ => Err("Key handle kind mismatch: expected KEM private key".into()),
            },
            None => Err("Unknown or released KEM key handle".into()),
        }
    }

    fn revoke_vault_export_for_b64(&self, b64: &str) {
        let Ok(decoded) = b64_dec_secret(b64, HYBRID_KEM_PRIV_LEN + 64) else {
            return;
        };
        if !is_handle_bytes(&decoded) {
            return;
        }
        let Ok(id) = extract_handle_id(&decoded) else {
            return;
        };
        if let Ok(mut map) = self.inner.write() {
            if let Some(entry) = map.get_mut(&id) {
                entry.vault_export_budget = 0;
                entry.vault_export_expires_at = None;
            }
        }
    }

    /// Return `true` iff every handle present in `ik_sig_priv_b64` / `dk_kem_priv_b64`
    /// currently has an active, non-expired onboarding/recovery ceremony export lease.
    /// Returns `Err` if a handle is unknown or has the wrong key kind.
    pub fn vault_json_has_active_ceremony_lease(&self, raw_json: &[u8]) -> Result<bool, String> {
        let val: serde_json::Value =
            serde_json::from_slice(raw_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        let Some(obj) = val.as_object() else {
            return Ok(false);
        };
        let map = self
            .inner
            .read()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        let now = Instant::now();
        let mut saw_handle = false;
        if let Some(sig_s) = obj.get("ik_sig_priv_b64").and_then(|v| v.as_str()) {
            let decoded = b64_dec_secret(sig_s, HYBRID_SIG_PRIV_LEN + 64)?;
            if is_handle_bytes(&decoded) {
                saw_handle = true;
                let id = extract_handle_id(&decoded)?;
                match map.get(&id) {
                    Some(entry) => match &entry.key {
                        StoredSecretKey::SigPrivate(_) => {
                            let valid = entry.vault_export_budget > 0
                                && entry.vault_export_expires_at.is_some_and(|exp| now <= exp);
                            if !valid {
                                return Ok(false);
                            }
                        }
                        _ => return Err("Key handle kind mismatch: expected signing private key".into()),
                    },
                    None => return Err("Unknown or released signing key handle".into()),
                }
            }
        }
        if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()) {
            let decoded = b64_dec_secret(kem_s, HYBRID_KEM_PRIV_LEN + 64)?;
            if is_handle_bytes(&decoded) {
                saw_handle = true;
                let id = extract_handle_id(&decoded)?;
                match map.get(&id) {
                    Some(entry) => match &entry.key {
                        StoredSecretKey::KemPrivate(_) => {
                            let valid = entry.vault_export_budget > 0
                                && entry.vault_export_expires_at.is_some_and(|exp| now <= exp);
                            if !valid {
                                return Ok(false);
                            }
                        }
                        _ => return Err("Key handle kind mismatch: expected KEM private key".into()),
                    },
                    None => return Err("Unknown or released KEM key handle".into()),
                }
            }
        }
        Ok(saw_handle)
    }

    /// Replace `CFKHv1` handles in a vault JSON object's private key fields with raw Base64 keys.
    ///
    /// When `user_confirmed` is `false`, requires and consumes an active 2-wrap ceremony lease.
    /// When `user_confirmed` is `true` (after an explicit native Rust confirmation dialog),
    /// resolves valid `SigPrivate`/`KemPrivate` handles without granting future export leases.
    pub fn unseal_vault_json_with_confirmation(
        &self,
        raw_json: &[u8],
        user_confirmed: bool,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if !user_confirmed {
            return self.unseal_vault_json(raw_json);
        }
        let mut val: serde_json::Value =
            serde_json::from_slice(raw_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            if let Some(sig_s) = obj
                .get("ik_sig_priv_b64")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                let real = self.resolve_sig_priv_b64(&sig_s, HYBRID_SIG_PRIV_LEN + 64)?;
                obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
            }
            if let Some(kem_s) = obj
                .get("dk_kem_priv_b64")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                let real = self.resolve_kem_priv_b64(&kem_s, HYBRID_KEM_PRIV_LEN + 64)?;
                obj.insert("dk_kem_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
            }
        }
        serde_json::to_vec(&val)
            .map(Zeroizing::new)
            .map_err(|e| format!("Vault JSON serialize error: {e}"))
    }

    /// Replace any exportable `CFKHv1` handles in a vault JSON object's private key fields
    /// with real raw Base64 keys before encrypting the vault backup.
    pub fn unseal_vault_json(&self, raw_json: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut val: serde_json::Value =
            serde_json::from_slice(raw_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            if let Some(sig_s) = obj.get("ik_sig_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                let real = self.resolve_exportable_sig_priv_b64(&sig_s)?;
                obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
            }
            if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                let real = self.resolve_exportable_kem_priv_b64(&kem_s)?;
                obj.insert("dk_kem_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
            }
        }
        serde_json::to_vec(&val)
            .map(Zeroizing::new)
            .map_err(|e| format!("Vault JSON serialize error: {e}"))
    }

    /// Register private keys inside an unwrapped vault JSON object directly into
    /// the registry, returning JSON where private key fields hold only `CFKHv1` handles.
    pub fn seal_vault_json(&self, raw_json: &[u8]) -> Result<Vec<u8>, String> {
        let mut val: serde_json::Value =
            serde_json::from_slice(raw_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            if let Some(sig_s) = obj.get("ik_sig_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !sig_s.is_empty() {
                    let h = self.insert_sig_priv_b64_with_export(&sig_s, true)?;
                    obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(h));
                }
            }
            if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !kem_s.is_empty() {
                    let h = self.insert_kem_priv_b64_with_export(&kem_s, true)?;
                    obj.insert("dk_kem_priv_b64".into(), serde_json::Value::String(h));
                }
            }
        }
        serde_json::to_vec(&val).map_err(|e| format!("Vault JSON serialize error: {e}"))
    }

    /// Replace raw `ik_sig_priv_b64`, `dk_kem_priv_b64`, and `cek_keyring[*]` inside
    /// an account JSON payload with opaque `CFKHv1` handles before returning to JS.
    pub fn seal_account_payload_json(&self, payload_json: &str) -> Result<String, String> {
        let mut val: serde_json::Value = serde_json::from_str(payload_json)
            .map_err(|e| format!("Invalid account payload JSON: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            if let Some(sig_s) = obj.get("ik_sig_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !sig_s.is_empty() {
                    let h = self.insert_sig_priv_b64_with_export(&sig_s, false)?;
                    obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(h));
                }
            }
            if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !kem_s.is_empty() {
                    let h = self.insert_kem_priv_b64_with_export(&kem_s, false)?;
                    obj.insert("dk_kem_priv_b64".into(), serde_json::Value::String(h));
                }
            }
            if let Some(kr) = obj.get_mut("cek_keyring").and_then(|v| v.as_object_mut()) {
                let entries: Vec<(String, String)> = kr
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect();
                for (k, v_str) in entries {
                    if !v_str.is_empty() {
                        let h = self.insert_sym32_b64(&v_str)?;
                        kr.insert(k, serde_json::Value::String(h));
                    }
                }
            }
            if let Some(tks) = obj.get_mut("treekem_states").and_then(|v| v.as_object_mut()) {
                for state_val in tks.values_mut() {
                    if let Some(privs) = state_val
                        .as_object_mut()
                        .and_then(|s| s.get_mut("node_privs"))
                        .and_then(|v| v.as_object_mut())
                    {
                        let entries: Vec<(String, String)> = privs
                            .iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect();
                        for (k, v_str) in entries {
                            if !v_str.is_empty() {
                                let h = self.insert_kem_priv_b64_with_export(&v_str, false)?;
                                privs.insert(k, serde_json::Value::String(h));
                            }
                        }
                    }
                }
            }
            if let Some(ratchets) = obj.get_mut("dm_ratchet_states").and_then(|v| v.as_object_mut()) {
                for r_val in ratchets.values_mut() {
                    if let Some(r_obj) = r_val.as_object_mut() {
                        for sym_field in ["root_key", "send_chain_key", "recv_chain_key"] {
                            if let Some(s) = r_obj.get(sym_field).and_then(|v| v.as_str()).map(str::to_string) {
                                if !s.is_empty() {
                                    let h = self.insert_sym32_b64(&s)?;
                                    r_obj.insert(sym_field.into(), serde_json::Value::String(h));
                                }
                            }
                        }
                        if let Some(s) = r_obj.get("local_dh_priv").and_then(|v| v.as_str()).map(str::to_string) {
                            if !s.is_empty() {
                                let h = self.insert_x25519_priv_b64(&s)?;
                                r_obj.insert("local_dh_priv".into(), serde_json::Value::String(h));
                            }
                        }
                        for pq_field in ["local_pq_priv", "prev_local_pq_priv"] {
                            if let Some(s) = r_obj.get(pq_field).and_then(|v| v.as_str()).map(str::to_string) {
                                if !s.is_empty() {
                                    let h = self.insert_mlkem_priv_b64(&s)?;
                                    r_obj.insert(pq_field.into(), serde_json::Value::String(h));
                                }
                            }
                        }
                        if let Some(skipped) = r_obj.get_mut("skipped_keys").and_then(|v| v.as_object_mut()) {
                            let entries: Vec<(String, String)> = skipped
                                .iter()
                                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                                .collect();
                            for (k, v_str) in entries {
                                if !v_str.is_empty() {
                                    let h = self.insert_sym32_b64(&v_str)?;
                                    skipped.insert(k, serde_json::Value::String(h));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(pk) = obj.get_mut("prekey_state").and_then(|v| v.as_object_mut()) {
                if let Some(s) = pk.get("spk_x25519_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                    if !s.is_empty() {
                        let h = self.insert_x25519_priv_b64(&s)?;
                        pk.insert("spk_x25519_priv_b64".into(), serde_json::Value::String(h));
                    }
                }
                if let Some(s) = pk.get("spk_mlkem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                    if !s.is_empty() {
                        let h = self.insert_mlkem_priv_b64(&s)?;
                        pk.insert("spk_mlkem_priv_b64".into(), serde_json::Value::String(h));
                    }
                }
                if let Some(opks) = pk.get_mut("one_time_prekeys").and_then(|v| v.as_object_mut()) {
                    for opk_val in opks.values_mut() {
                        if let Some(opk_obj) = opk_val.as_object_mut() {
                            if let Some(s) = opk_obj.get("x25519_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                                if !s.is_empty() {
                                    let h = self.insert_x25519_priv_b64(&s)?;
                                    opk_obj.insert("x25519_priv_b64".into(), serde_json::Value::String(h));
                                }
                            }
                            if let Some(s) = opk_obj.get("mlkem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                                if !s.is_empty() {
                                    let h = self.insert_mlkem_priv_b64(&s)?;
                                    opk_obj.insert("mlkem_priv_b64".into(), serde_json::Value::String(h));
                                }
                            }
                        }
                    }
                }
            }
        }
        serde_json::to_string(&val).map_err(|e| format!("Account payload serialize error: {e}"))
    }

    /// Unseal a single `CFKHv1`-encoded 32-byte CEK handle (or pass through raw Base64)
    /// into a `Zeroizing<String>`.
    pub fn unseal_cek_b64(&self, cek_b64: &str) -> Result<Zeroizing<String>, String> {
        if cek_b64.is_empty() || !is_handle_b64(cek_b64) {
            return Ok(Zeroizing::new(cek_b64.to_string()));
        }
        let real = self.resolve_sym32_b64(cek_b64, 64)?;
        Ok(Zeroizing::new(b64_enc(&real)))
    }

    fn unseal_treekem_state_value(&self, state_val: &mut serde_json::Value) -> Result<(), String> {
        if let Some(privs) = state_val
            .as_object_mut()
            .and_then(|s| s.get_mut("node_privs"))
            .and_then(|v| v.as_object_mut())
        {
            let entries: Vec<(String, String)> = privs
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect();
            for (k, v_str) in entries {
                if !v_str.is_empty() && is_handle_b64(&v_str) {
                    let real = self.resolve_kem_priv_b64(&v_str, HYBRID_KEM_PRIV_LEN + 64)?;
                    privs.insert(k, serde_json::Value::String(b64_enc(&real)));
                }
            }
        }
        Ok(())
    }

    /// Resolve `CFKHv1` handles inside a single serialized TreeKEM state JSON object.
    pub fn unseal_treekem_state_json(&self, state_json: &str) -> Result<Zeroizing<String>, String> {
        let mut val: serde_json::Value = serde_json::from_str(state_json)
            .map_err(|e| format!("Invalid TreeKEM state JSON: {e}"))?;
        self.unseal_treekem_state_value(&mut val)?;
        serde_json::to_string(&val)
            .map(Zeroizing::new)
            .map_err(|e| format!("TreeKEM state serialize error: {e}"))
    }

    fn unseal_dm_ratchet_state_value(&self, r_val: &mut serde_json::Value) -> Result<(), String> {
        if let Some(r_obj) = r_val.as_object_mut() {
            for sym_field in ["root_key", "send_chain_key", "recv_chain_key"] {
                if let Some(s) = r_obj
                    .get(sym_field)
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                {
                    if !s.is_empty() && is_handle_b64(&s) {
                        let real = self.resolve_sym32_b64(&s, 64)?;
                        r_obj.insert(sym_field.into(), serde_json::Value::String(b64_enc(&real)));
                    }
                }
            }
            if let Some(s) = r_obj
                .get("local_dh_priv")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                if !s.is_empty() && is_handle_b64(&s) {
                    let real = self.resolve_x25519_priv_b64(&s, 64)?;
                    r_obj.insert("local_dh_priv".into(), serde_json::Value::String(b64_enc(&real)));
                }
            }
            for pq_field in ["local_pq_priv", "prev_local_pq_priv"] {
                if let Some(s) = r_obj
                    .get(pq_field)
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                {
                    if !s.is_empty() && is_handle_b64(&s) {
                        let real = self.resolve_mlkem_priv_b64(&s, MLKEM768_PRIV_LEN + 64)?;
                        r_obj.insert(pq_field.into(), serde_json::Value::String(b64_enc(&real)));
                    }
                }
            }
            if let Some(skipped) = r_obj.get_mut("skipped_keys").and_then(|v| v.as_object_mut()) {
                let entries: Vec<(String, String)> = skipped
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect();
                for (k, v_str) in entries {
                    if !v_str.is_empty() && is_handle_b64(&v_str) {
                        let real = self.resolve_sym32_b64(&v_str, 64)?;
                        skipped.insert(k, serde_json::Value::String(b64_enc(&real)));
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve `CFKHv1` handles inside a single serialized SPQR DM ratchet state JSON object.
    pub fn unseal_dm_ratchet_state_json(&self, state_json: &str) -> Result<Zeroizing<String>, String> {
        let mut val: serde_json::Value = serde_json::from_str(state_json)
            .map_err(|e| format!("Invalid DM ratchet state JSON: {e}"))?;
        self.unseal_dm_ratchet_state_value(&mut val)?;
        serde_json::to_string(&val)
            .map(Zeroizing::new)
            .map_err(|e| format!("DM ratchet state serialize error: {e}"))
    }

    /// Resolve any `CFKHv1` handles in `ik_sig_priv_b64`, `dk_kem_priv_b64`, and
    /// `cek_keyring[*]` back to raw Base64 keys inside a `Zeroizing<String>` before
    /// encrypting the account row to SQLite.
    pub fn unseal_account_payload_json(&self, payload_json: &str) -> Result<Zeroizing<String>, String> {
        let mut val: serde_json::Value = serde_json::from_str(payload_json)
            .map_err(|e| format!("Invalid account payload JSON: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            if let Some(sig_s) = obj.get("ik_sig_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !sig_s.is_empty() && is_handle_b64(&sig_s) {
                    let real = self.resolve_sig_priv_b64(&sig_s, HYBRID_SIG_PRIV_LEN + 64)?;
                    self.revoke_vault_export_for_b64(&sig_s);
                    obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
                }
            }
            if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !kem_s.is_empty() && is_handle_b64(&kem_s) {
                    let real = self.resolve_kem_priv_b64(&kem_s, HYBRID_KEM_PRIV_LEN + 64)?;
                    self.revoke_vault_export_for_b64(&kem_s);
                    obj.insert("dk_kem_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
                }
            }
            if let Some(kr) = obj.get_mut("cek_keyring").and_then(|v| v.as_object_mut()) {
                let entries: Vec<(String, String)> = kr
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect();
                for (k, v_str) in entries {
                    if !v_str.is_empty() && is_handle_b64(&v_str) {
                        let real = self.unseal_cek_b64(&v_str)?;
                        kr.insert(k, serde_json::Value::String(real.to_string()));
                    }
                }
            }
            if let Some(tks) = obj.get_mut("treekem_states").and_then(|v| v.as_object_mut()) {
                for state_val in tks.values_mut() {
                    self.unseal_treekem_state_value(state_val)?;
                }
            }
            if let Some(ratchets) = obj.get_mut("dm_ratchet_states").and_then(|v| v.as_object_mut()) {
                for r_val in ratchets.values_mut() {
                    self.unseal_dm_ratchet_state_value(r_val)?;
                }
            }
            if let Some(pk) = obj.get_mut("prekey_state").and_then(|v| v.as_object_mut()) {
                if let Some(s) = pk.get("spk_x25519_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                    if !s.is_empty() && is_handle_b64(&s) {
                        let real = self.resolve_x25519_priv_b64(&s, 64)?;
                        pk.insert("spk_x25519_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
                    }
                }
                if let Some(s) = pk.get("spk_mlkem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                    if !s.is_empty() && is_handle_b64(&s) {
                        let real = self.resolve_mlkem_priv_b64(&s, MLKEM768_PRIV_LEN + 64)?;
                        pk.insert("spk_mlkem_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
                    }
                }
                if let Some(opks) = pk.get_mut("one_time_prekeys").and_then(|v| v.as_object_mut()) {
                    for opk_val in opks.values_mut() {
                        if let Some(opk_obj) = opk_val.as_object_mut() {
                            if let Some(s) = opk_obj.get("x25519_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                                if !s.is_empty() && is_handle_b64(&s) {
                                    let real = self.resolve_x25519_priv_b64(&s, 64)?;
                                    opk_obj.insert("x25519_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
                                }
                            }
                            if let Some(s) = opk_obj.get("mlkem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                                if !s.is_empty() && is_handle_b64(&s) {
                                    let real = self.resolve_mlkem_priv_b64(&s, MLKEM768_PRIV_LEN + 64)?;
                                    opk_obj.insert("mlkem_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
                                }
                            }
                        }
                    }
                }
            }
        }
        serde_json::to_string(&val)
            .map(Zeroizing::new)
            .map_err(|e| format!("Account payload serialize error: {e}"))
    }

    pub fn release_bytes(&self, handle: &[u8]) -> Result<bool, String> {
        let id = extract_handle_id(handle)?;
        let mut map = self
            .inner
            .write()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        Ok(map.remove(&id).is_some())
    }

    pub fn release_b64(&self, handle_b64: &str) -> Result<bool, String> {
        let bytes = b64_dec_secret(handle_b64, 64)?;
        self.release_bytes(&bytes)
    }

    pub fn clear_all(&self) {
        if let Ok(mut map) = self.inner.write() {
            // Dropping each StoredSecretKey triggers ZeroizeOnDrop.
            map.clear();
        }
    }

    pub fn len(&self) -> usize {
        self.inner.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_export_ceremony_lease_allows_two_wraps_and_revokes_on_persist() {
        let reg = KeyHandleRegistry::default();
        let sig_raw = vec![0x11u8; 64];
        let kem_raw = vec![0x22u8; 96];

        // Startup-sealed account handles must NOT be vault-exportable.
        let acct_json = serde_json::json!({
            "ik_sig_priv_b64": b64_enc(&sig_raw),
            "dk_kem_priv_b64": b64_enc(&kem_raw),
        })
        .to_string();
        let sealed_acct = reg.seal_account_payload_json(&acct_json).unwrap();
        assert!(reg.unseal_vault_json(sealed_acct.as_bytes()).is_err());

        // Freshly generated / unwrapped vault handles grant a 2-wrap ceremony budget.
        let reg_fresh = KeyHandleRegistry::default();
        let sig_h = b64_enc(&reg_fresh.insert_sig_priv(sig_raw.clone()).unwrap());
        let kem_h = b64_enc(&reg_fresh.insert_kem_priv(kem_raw.clone()).unwrap());
        let vault_json = serde_json::to_vec(&serde_json::json!({
            "ik_sig_priv_b64": sig_h,
            "dk_kem_priv_b64": kem_h,
        }))
        .unwrap();
        assert!(reg_fresh.unseal_vault_json(&vault_json).is_ok()); // password wrap
        assert!(reg_fresh.unseal_vault_json(&vault_json).is_ok()); // recovery wrap
        assert!(reg_fresh.unseal_vault_json(&vault_json).is_err()); // 3rd wrap rejected

        // Persisting the account after 1 wrap immediately revokes the remaining lease.
        let reg_persist = KeyHandleRegistry::default();
        let sig_h2 = b64_enc(&reg_persist.insert_sig_priv(sig_raw).unwrap());
        let kem_h2 = b64_enc(&reg_persist.insert_kem_priv(kem_raw).unwrap());
        let vault_json2 = serde_json::to_vec(&serde_json::json!({
            "ik_sig_priv_b64": sig_h2,
            "dk_kem_priv_b64": kem_h2,
        }))
        .unwrap();
        assert!(reg_persist.unseal_vault_json(&vault_json2).is_ok());
        assert!(reg_persist
            .unseal_account_payload_json(&String::from_utf8(vault_json2.clone()).unwrap())
            .is_ok());
        assert!(reg_persist.unseal_vault_json(&vault_json2).is_err());
    }

    #[test]
    fn post_ceremony_vault_export_requires_confirmation_and_checks_kind() {
        let reg = KeyHandleRegistry::default();
        let sig_raw = vec![0x33u8; 64];
        let kem_raw = vec![0x44u8; 96];
        let cek_raw = vec![0x55u8; 32];

        let acct_json = serde_json::json!({
            "ik_sig_priv_b64": b64_enc(&sig_raw),
            "dk_kem_priv_b64": b64_enc(&kem_raw),
        })
        .to_string();
        let sealed_acct = reg.seal_account_payload_json(&acct_json).unwrap();
        assert_eq!(
            reg.vault_json_has_active_ceremony_lease(sealed_acct.as_bytes()),
            Ok(false)
        );
        assert!(reg.unseal_vault_json(sealed_acct.as_bytes()).is_err());
        assert!(reg
            .unseal_vault_json_with_confirmation(sealed_acct.as_bytes(), false)
            .is_err());

        // Confirmed export succeeds once without granting a future ceremony lease.
        let unsealed = reg
            .unseal_vault_json_with_confirmation(sealed_acct.as_bytes(), true)
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&unsealed).unwrap();
        assert_eq!(parsed["ik_sig_priv_b64"], b64_enc(&sig_raw));
        assert_eq!(parsed["dk_kem_priv_b64"], b64_enc(&kem_raw));
        assert_eq!(
            reg.vault_json_has_active_ceremony_lease(sealed_acct.as_bytes()),
            Ok(false)
        );
        assert!(reg.unseal_vault_json(sealed_acct.as_bytes()).is_err());

        // Wrong-kind symmetric handle must be rejected even with user_confirmed == true.
        let cek_h = b64_enc(&reg.insert_sym32(&cek_raw).unwrap());
        let bad_vault = serde_json::to_vec(&serde_json::json!({
            "ik_sig_priv_b64": cek_h,
        }))
        .unwrap();
        assert!(reg.vault_json_has_active_ceremony_lease(&bad_vault).is_err());
        assert!(reg
            .unseal_vault_json_with_confirmation(&bad_vault, true)
            .is_err());
    }
}
