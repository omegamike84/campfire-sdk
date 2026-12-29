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
    HYBRID_SIG_PRIV_LEN,
};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const CFKH_MAGIC: [u8; 8] = *b"CFKHv1\0\0";
pub const CFKH_HANDLE_LEN: usize = 24;
const MAX_KEY_HANDLES: usize = 4096;

#[derive(Zeroize, ZeroizeOnDrop)]
pub enum StoredSecretKey {
    SigPrivate(Vec<u8>),
    KemPrivate(Vec<u8>),
    Symmetric32([u8; AES256GCM_KEY_LEN]),
    Generic(Vec<u8>),
}

impl StoredSecretKey {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::SigPrivate(v) | Self::KemPrivate(v) | Self::Generic(v) => v.as_slice(),
            Self::Symmetric32(arr) => arr.as_slice(),
        }
    }
}

/// Thread-safe, `ZeroizeOnDrop`-backed registry of opaque secret key handles.
#[derive(Clone, Default)]
pub struct KeyHandleRegistry {
    inner: Arc<RwLock<HashMap<[u8; 16], StoredSecretKey>>>,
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

    fn insert_entry(&self, entry: StoredSecretKey) -> Result<Vec<u8>, String> {
        let raw_id = random_bytes_vec(16)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&raw_id);
        let mut map = self
            .inner
            .write()
            .map_err(|_| "KeyHandleRegistry lock poisoned".to_string())?;
        if map.len() >= MAX_KEY_HANDLES {
            return Err("Key handle registry capacity reached".into());
        }
        map.insert(id, entry);
        Ok(encode_handle(&id))
    }

    pub fn insert_sig_priv(&self, raw: Vec<u8>) -> Result<Vec<u8>, String> {
        if raw.len() != HYBRID_SIG_PRIV_LEN && raw.len() != 64 {
            let mut wipe = raw;
            wipe.zeroize();
            return Err(format!(
                "Invalid signing private key length for handle: {}",
                wipe.len()
            ));
        }
        self.insert_entry(StoredSecretKey::SigPrivate(raw))
    }

    pub fn insert_kem_priv(&self, raw: Vec<u8>) -> Result<Vec<u8>, String> {
        if raw.len() != HYBRID_KEM_PRIV_LEN && raw.len() != 96 {
            let mut wipe = raw;
            wipe.zeroize();
            return Err(format!(
                "Invalid KEM private key length for handle: {}",
                wipe.len()
            ));
        }
        self.insert_entry(StoredSecretKey::KemPrivate(raw))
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
        self.insert_entry(StoredSecretKey::Symmetric32(arr))
    }

    pub fn insert_generic(&self, raw: Vec<u8>) -> Result<Vec<u8>, String> {
        self.insert_entry(StoredSecretKey::Generic(raw))
    }

    pub fn insert_sig_priv_b64(&self, raw_b64: &str) -> Result<String, String> {
        let bytes = b64_dec_secret(raw_b64, HYBRID_SIG_PRIV_LEN + 64)?;
        if is_handle_bytes(&bytes) {
            // Verify handle already exists and is a signing key.
            let _ = self.resolve_sig_priv_bytes(&bytes)?;
            return Ok(b64_enc(&bytes));
        }
        let handle = self.insert_sig_priv(bytes.to_vec())?;
        Ok(b64_enc(&handle))
    }

    pub fn insert_kem_priv_b64(&self, raw_b64: &str) -> Result<String, String> {
        let bytes = b64_dec_secret(raw_b64, HYBRID_KEM_PRIV_LEN + 64)?;
        if is_handle_bytes(&bytes) {
            let _ = self.resolve_kem_priv_bytes(&bytes)?;
            return Ok(b64_enc(&bytes));
        }
        let handle = self.insert_kem_priv(bytes.to_vec())?;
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
        match map.get(&id) {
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
        match map.get(&id) {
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
        match map.get(&id) {
            Some(StoredSecretKey::Symmetric32(arr)) => Ok(Zeroizing::new(arr.to_vec())),
            Some(_) => Err("Key handle kind mismatch: expected 32-byte symmetric key".into()),
            None => Err("Unknown or released symmetric key handle".into()),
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
        match map.get(&id) {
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

    /// Replace any `CFKHv1` handles in a vault JSON object's private key fields
    /// with real raw Base64 keys before encrypting the vault backup.
    pub fn unseal_vault_json(&self, raw_json: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut val: serde_json::Value =
            serde_json::from_slice(raw_json).map_err(|e| format!("Invalid vault JSON: {e}"))?;
        if let Some(obj) = val.as_object_mut() {
            if let Some(sig_s) = obj.get("ik_sig_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                let real = self.resolve_sig_priv_b64(&sig_s, HYBRID_SIG_PRIV_LEN + 64)?;
                obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
            }
            if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                let real = self.resolve_kem_priv_b64(&kem_s, HYBRID_KEM_PRIV_LEN + 64)?;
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
                    let h = self.insert_sig_priv_b64(&sig_s)?;
                    obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(h));
                }
            }
            if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !kem_s.is_empty() {
                    let h = self.insert_kem_priv_b64(&kem_s)?;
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
                    let h = self.insert_sig_priv_b64(&sig_s)?;
                    obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(h));
                }
            }
            if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !kem_s.is_empty() {
                    let h = self.insert_kem_priv_b64(&kem_s)?;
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
        }
        serde_json::to_string(&val).map_err(|e| format!("Account payload serialize error: {e}"))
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
                    obj.insert("ik_sig_priv_b64".into(), serde_json::Value::String(b64_enc(&real)));
                }
            }
            if let Some(kem_s) = obj.get("dk_kem_priv_b64").and_then(|v| v.as_str()).map(str::to_string) {
                if !kem_s.is_empty() && is_handle_b64(&kem_s) {
                    let real = self.resolve_kem_priv_b64(&kem_s, HYBRID_KEM_PRIV_LEN + 64)?;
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
                        let real = self.resolve_sym32_b64(&v_str, 64)?;
                        kr.insert(k, serde_json::Value::String(b64_enc(&real)));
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
