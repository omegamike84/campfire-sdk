//! Encrypted multi-account keystore & local rolling message cache (`pager.db` / `desktop.db`).
//!
//! Security model:
//! - A random 32-byte `master_key` encrypts sensitive rows (`accounts`, `tofu_pins`,
//!   `meta_contacts`, `preferences`, `cached_messages`) with AES-256-GCM and table/key-scoped AAD.
//! - A dedicated 32-byte `search_key` is derived via HKDF-SHA384 for keyed HMAC-SHA256
//!   blind-token indexing (`cached_message_tokens`), keeping zero plaintext on disk.
//! - Default unlock mode is `os_keyring` (stores hex master key in OS native keyring).
//! - Opt-in `master_passphrase` mode wraps `master_key` with an Argon2id-derived KEK.
//! - When no OS Secret Service / keyring daemon is available (`R-KEYRING`), the store
//!   reports `keyring_available: false` and cleanly guides setup into `master_passphrase` mode.
//! - `master_key` and `search_key` are stored in `Zeroizing<[u8; 32]>` and wiped on lock/drop.

use crate::fs_stream::{ApprovedFilePathsState, P2pStreamState};
use crate::pqc::{
    aead_decrypt, aead_encrypt, hkdf_sha384, random_bytes_vec, KeyHandleRegistry,
    AES256GCM_NONCE_LEN,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const KEYRING_USER: &str = "master_key";
const META_FILENAME: &str = "keystore_meta.json";
const DEFAULT_MAX_MESSAGES_PER_CONV: i64 = 500;
const LOCAL_ARGON2_MEM_KIB: u32 = 65_536;
const LOCAL_ARGON2_TIME: u32 = 3;
const LOCAL_ARGON2_PAR: u32 = 4;

const SEARCH_INDEX_HKDF_SALT: &[u8] = b"campfire-local-search-index-v1";
const SEARCH_TOKEN_HMAC_LEN: usize = 16;
const MAX_TOKENS_PER_MESSAGE: usize = 128;
const COMPACT_PREFIX_MAX_LEN: usize = 6;
const DEFAULT_SEARCH_MAX_SCAN_INDEXED: usize = 500;
const DEFAULT_SEARCH_MAX_SCAN_FALLBACK: usize = 1000;
const PREF_ENC_PREFIX: &str = "enc:v1:";
const BLIND_ACCOUNT_PREFIX: &str = "ba1:";
const BLIND_PIN_PREFIX: &str = "bp1:";
const READER_POOL_SIZE: usize = 4;
const VACUUM_DELETE_THRESHOLD: u64 = 500;
const BLIND_STORAGE_SCHEMA_VERSION: i64 = 1;

#[derive(Clone, Debug)]
pub struct StoreConfig {
    pub keyring_service: String,
    pub db_filename: String,
    pub aad_namespace: String,
}

impl StoreConfig {
    pub fn pager() -> Self {
        Self {
            keyring_service: "org.campfire.pager".to_string(),
            db_filename: "pager.db".to_string(),
            aad_namespace: "campfire-pager".to_string(),
        }
    }

    pub fn desktop() -> Self {
        Self {
            keyring_service: "org.campfire.desktop".to_string(),
            db_filename: "desktop.db".to_string(),
            aad_namespace: "campfire-desktop".to_string(),
        }
    }

    fn aad_prefix(&self, kind: &str) -> Vec<u8> {
        format!("{}-{kind}-v1|", self.aad_namespace).into_bytes()
    }

    fn aad_key_wrap(&self) -> Vec<u8> {
        format!("{}-master-wrap-v1", self.aad_namespace).into_bytes()
    }
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self::pager()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMode {
    OsKeyring,
    MasterPassphrase,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreMeta {
    pub version: u32,
    pub mode: UnlockMode,
    pub kdf_salt_b64: Option<String>,
    pub kdf_memory_kib: u32,
    pub kdf_time_cost: u32,
    pub kdf_parallelism: u32,
    pub wrapped_master_key_b64: Option<String>,
}

impl Default for KeystoreMeta {
    fn default() -> Self {
        Self {
            version: 1,
            mode: UnlockMode::OsKeyring,
            kdf_salt_b64: None,
            kdf_memory_kib: LOCAL_ARGON2_MEM_KIB,
            kdf_time_cost: LOCAL_ARGON2_TIME,
            kdf_parallelism: LOCAL_ARGON2_PAR,
            wrapped_master_key_b64: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct KeystoreStatusDto {
    pub initialized: bool,
    pub unlocked: bool,
    pub mode: UnlockMode,
    pub keyring_available: bool,
    pub auto_unlock_error: Option<String>,
    pub account_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedMessageDto {
    pub account_key: String,
    pub channel_id: String,
    pub message_id: String,
    pub author_id: String,
    pub author_name: String,
    pub epoch: i64,
    pub created_at: String,
    pub edited_at: Option<String>,
    pub reply_to_id: Option<String>,
    pub message_type: String,
    pub body_json: String,
    pub search_text: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHitDto {
    pub account_key: String,
    pub channel_id: String,
    pub message_id: String,
    pub author_name: String,
    pub created_at: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummaryDto {
    pub account_key: String,
    pub server_url: String,
    pub username: String,
    pub enabled: bool,
    pub updated_at: i64,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaContactDto {
    pub id: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedAccountEnvelope {
    v: u32,
    account_key: String,
    server_url: String,
    username: String,
    payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedPinEnvelope {
    v: u32,
    pin_key: String,
    fingerprint: String,
}

struct KeyMaterial {
    meta: KeystoreMeta,
    master_key: Option<Zeroizing<[u8; 32]>>,
    search_key: Option<Zeroizing<[u8; 32]>>,
    keyring_available: bool,
    auto_unlock_error: Option<String>,
}

struct ReaderPool {
    conns: Mutex<Vec<Connection>>,
    cvar: Condvar,
    total: usize,
}

struct ReaderGuard<'a> {
    pool: &'a ReaderPool,
    conn: Option<Connection>,
}

impl Deref for ReaderGuard<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.conn.as_ref().expect("reader connection present")
    }
}

impl DerefMut for ReaderGuard<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("reader connection present")
    }
}

impl Drop for ReaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if let Ok(mut guard) = self.pool.conns.lock() {
                guard.push(conn);
                self.pool.cvar.notify_one();
            }
        }
    }
}

struct AllReadersGuard<'a> {
    pool: &'a ReaderPool,
    conns: Vec<Connection>,
}

impl Drop for AllReadersGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.pool.conns.lock() {
            guard.append(&mut self.conns);
            self.pool.cvar.notify_all();
        }
    }
}

impl ReaderPool {
    fn open(db_path: &Path, size: usize) -> Result<Self, String> {
        let mut conns = Vec::with_capacity(size);
        for _ in 0..size {
            let conn = Connection::open_with_flags(
                db_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| format!("SQLite reader open failed: {e}"))?;
            conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")
                .map_err(|e| format!("SQLite reader pragma failed: {e}"))?;
            conns.push(conn);
        }
        Ok(Self {
            conns: Mutex::new(conns),
            cvar: Condvar::new(),
            total: size,
        })
    }

    fn checkout(&self) -> Result<ReaderGuard<'_>, String> {
        let mut guard = self
            .conns
            .lock()
            .map_err(|_| "Reader pool lock poisoned".to_string())?;
        loop {
            if let Some(conn) = guard.pop() {
                return Ok(ReaderGuard {
                    pool: self,
                    conn: Some(conn),
                });
            }
            guard = self
                .cvar
                .wait(guard)
                .map_err(|_| "Reader pool lock poisoned".to_string())?;
        }
    }

    /// Exclusively check out all reader connections so `VACUUM` or migrations
    /// never conflict with an open read snapshot.
    fn drain_all(&self) -> Result<AllReadersGuard<'_>, String> {
        let mut guard = self
            .conns
            .lock()
            .map_err(|_| "Reader pool lock poisoned".to_string())?;
        while guard.len() < self.total {
            guard = self
                .cvar
                .wait(guard)
                .map_err(|_| "Reader pool lock poisoned".to_string())?;
        }
        let conns = std::mem::take(&mut *guard);
        Ok(AllReadersGuard { pool: self, conns })
    }
}

pub struct StoreInner {
    config: StoreConfig,
    data_dir: PathBuf,
    writer: Mutex<Connection>,
    readers: ReaderPool,
    keys: RwLock<KeyMaterial>,
    use_os_keyring: bool,
    deletes_since_vacuum: AtomicU64,
}

pub struct StoreState(pub Arc<RwLock<Option<Arc<StoreInner>>>>);

impl Default for StoreState {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(None)))
    }
}

/// Authorization and routing entry for an active pop-out window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopoutScopeEntry {
    pub account_key: String,
    pub channel_id: String,
    pub kind: String,
    pub streamer_identity: Option<String>,
}

/// Maps each active pop-out window label to its authorized scope entry.
#[derive(Default)]
pub struct PopoutScopeState(Mutex<HashMap<String, PopoutScopeEntry>>);

impl PopoutScopeState {
    pub fn register(&self, label: String, account_key: String, channel_id: String) {
        self.register_entry(
            label,
            PopoutScopeEntry {
                account_key,
                channel_id,
                kind: "chat".to_string(),
                streamer_identity: None,
            },
        );
    }

    pub fn register_entry(&self, label: String, entry: PopoutScopeEntry) {
        if let Ok(mut map) = self.0.lock() {
            map.insert(label, entry);
        }
    }

    pub fn unregister(&self, label: &str) {
        if let Ok(mut map) = self.0.lock() {
            map.remove(label);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut map) = self.0.lock() {
            map.clear();
        }
    }

    pub fn all_labels(&self) -> Vec<String> {
        let mut labels: Vec<String> = self
            .0
            .lock()
            .ok()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default();
        labels.sort();
        labels
    }

    pub fn authorize(&self, label: &str, account_key: &str, channel_id: &str) -> bool {
        self.0
            .lock()
            .ok()
            .and_then(|map| {
                map.get(label)
                    .map(|e| e.account_key == account_key && e.channel_id == channel_id)
            })
            .unwrap_or(false)
    }

    pub fn get(&self, label: &str) -> Option<(String, String)> {
        self.0
            .lock()
            .ok()
            .and_then(|map| map.get(label).map(|e| (e.account_key.clone(), e.channel_id.clone())))
    }

    pub fn get_entry(&self, label: &str) -> Option<PopoutScopeEntry> {
        self.0.lock().ok().and_then(|map| map.get(label).cloned())
    }

    pub fn labels_for_scope(
        &self,
        account_key: &str,
        channel_id: &str,
        kind: Option<&str>,
        streamer_identity: Option<&str>,
    ) -> Vec<String> {
        let mut labels: Vec<String> = self
            .0
            .lock()
            .ok()
            .map(|map| {
                map.iter()
                    .filter(|(_, e)| {
                        e.account_key == account_key
                            && e.channel_id == channel_id
                            && kind.map_or(true, |k| e.kind == k)
                            && streamer_identity
                                .map_or(true, |s| e.streamer_identity.as_deref() == Some(s))
                    })
                    .map(|(label, _)| label.clone())
                    .collect()
            })
            .unwrap_or_default();
        labels.sort();
        labels
    }
}

fn authorize_preference_read(window_label: &str, pref_key: &str) -> Result<(), String> {
    if window_label == "main"
        || matches!(
            pref_key,
            "preferences" | "pager_prefs_v1" | "desktop_prefs_v1"
        )
    {
        Ok(())
    } else {
        Err("Command restricted to main window".into())
    }
}

fn authorize_message_list(
    window_label: &str,
    scope: &PopoutScopeState,
    account_key: &str,
    channel_id: &str,
) -> Result<(), String> {
    if window_label == "main" || scope.authorize(window_label, account_key, channel_id) {
        Ok(())
    } else {
        Err("Command restricted to authorized window scope".into())
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn chmod_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("Failed creating data dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o700);
            let _ = fs::set_permissions(path, perms);
        }
    }
    Ok(())
}

fn create_file_0600_if_missing(path: &Path) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let _file = opts
        .open(path)
        .map_err(|e| format!("Failed creating private file {}: {e}", path.display()))?;
    chmod_0600(path);
    Ok(())
}

fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    let mut opts = fs::OpenOptions::new();
    opts.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("Failed creating temp meta file: {e}"))?;
    f.write_all(bytes)
        .map_err(|e| format!("Failed writing temp meta file: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("Failed syncing temp meta file: {e}"))?;
    drop(f);
    chmod_0600(&tmp);
    fs::rename(&tmp, path).map_err(|e| format!("Failed replacing keystore meta: {e}"))?;
    chmod_0600(path);
    Ok(())
}

fn harden_wal_perms(data_dir: &Path, db_filename: &str) {
    let wal = format!("{db_filename}-wal");
    let shm = format!("{db_filename}-shm");
    for suffix in [db_filename, wal.as_str(), shm.as_str()] {
        let p = data_dir.join(suffix);
        if p.exists() {
            chmod_0600(&p);
        }
    }
}

fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let nonce = random_bytes_vec(AES256GCM_NONCE_LEN)?;
    let ct = aead_encrypt(key, &nonce, plaintext, aad)?;
    let mut out = Vec::with_capacity(nonce.len() + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_sealed(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if blob.len() < AES256GCM_NONCE_LEN + 16 {
        return Err("Encrypted keystore blob truncated".into());
    }
    Ok(Zeroizing::new(aead_decrypt(
        key,
        &blob[..AES256GCM_NONCE_LEN],
        &blob[AES256GCM_NONCE_LEN..],
        aad,
    )?))
}

fn derive_search_key(master_key: &[u8; 32], aad_namespace: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let derived = Zeroizing::new(hkdf_sha384(
        master_key,
        SEARCH_INDEX_HKDF_SALT,
        aad_namespace.as_bytes(),
        32,
    )?);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&derived);
    Ok(out)
}

fn extract_word_runs(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            if cur.chars().count() >= 2 {
                words.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.chars().count() >= 2 {
        words.push(cur);
    }
    words
}

/// Emit lowercase full alphanumeric words (>=2 chars) plus compact prefixes of length 3..=6,
/// capped at `MAX_TOKENS_PER_MESSAGE` unique tokens per message.
fn tokenize_for_index(search_text: &str, author_name: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut tokens = Vec::new();
    for text in [search_text, author_name] {
        for word in extract_word_runs(text) {
            if seen.insert(word.clone()) {
                tokens.push(word.clone());
                if tokens.len() >= MAX_TOKENS_PER_MESSAGE {
                    return tokens;
                }
            }
            let char_count = word.chars().count();
            if char_count > 3 {
                let mut prefix = String::new();
                for (idx, ch) in word.chars().enumerate() {
                    prefix.push(ch);
                    let plen = idx + 1;
                    if (3..=COMPACT_PREFIX_MAX_LEN).contains(&plen) && plen < char_count {
                        if seen.insert(prefix.clone()) {
                            tokens.push(prefix.clone());
                            if tokens.len() >= MAX_TOKENS_PER_MESSAGE {
                                return tokens;
                            }
                        }
                    }
                    if plen >= COMPACT_PREFIX_MAX_LEN {
                        break;
                    }
                }
            }
        }
    }
    tokens
}

fn compute_token_hmac(search_key: &[u8; 32], account_id: &str, token: &str) -> [u8; SEARCH_TOKEN_HMAC_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(search_key).expect("HMAC key");
    mac.update(account_id.as_bytes());
    mac.update(b"\0");
    mac.update(token.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; SEARCH_TOKEN_HMAC_LEN];
    out.copy_from_slice(&digest[..SEARCH_TOKEN_HMAC_LEN]);
    out
}

fn blind_account_id(search_key: &[u8; 32], canonical_account_key: &str) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(search_key).expect("HMAC key");
    mac.update(b"campfire-blind-account-v1\0");
    mac.update(canonical_account_key.as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("{BLIND_ACCOUNT_PREFIX}{}", hex::encode(&digest[..16]))
}

fn blind_pin_id(search_key: &[u8; 32], canonical_pin_key: &str) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(search_key).expect("HMAC key");
    mac.update(b"campfire-blind-pin-v1\0");
    mac.update(canonical_pin_key.as_bytes());
    let digest = mac.finalize().into_bytes();
    format!("{BLIND_PIN_PREFIX}{}", hex::encode(&digest[..16]))
}

fn is_blind_account_id(s: &str) -> bool {
    s.starts_with(BLIND_ACCOUNT_PREFIX) && s.len() == BLIND_ACCOUNT_PREFIX.len() + 32
}

fn is_blind_pin_id(s: &str) -> bool {
    s.starts_with(BLIND_PIN_PREFIX) && s.len() == BLIND_PIN_PREFIX.len() + 32
}

fn split_account_granular_fields(
    payload_json: &str,
) -> Result<(
    String,
    Option<Vec<(String, String)>>,
    Option<Vec<(String, i64, String)>>,
    Option<Vec<(String, String)>>,
), String> {
    let mut val: serde_json::Value = serde_json::from_str(payload_json)
        .map_err(|e| format!("Invalid account payload JSON: {e}"))?;
    let mut dm_ratchets: Option<Vec<(String, String)>> = None;
    let mut ceks: Option<Vec<(String, i64, String)>> = None;
    let mut treekems: Option<Vec<(String, String)>> = None;

    if let Some(obj) = val.as_object_mut() {
        if let Some(removed) = obj.remove("dm_ratchet_states") {
            let mut list = Vec::new();
            if let serde_json::Value::Object(map) = removed {
                for (dm_id, state_val) in map {
                    if !dm_id.is_empty() {
                        let s = serde_json::to_string(&state_val).map_err(|e| e.to_string())?;
                        list.push((dm_id, s));
                    }
                }
            }
            dm_ratchets = Some(list);
        }
        if let Some(removed) = obj.remove("cek_keyring") {
            let mut list = Vec::new();
            if let serde_json::Value::Object(map) = removed {
                for (key_str, cek_val) in map {
                    if let Some(cek_b64) = cek_val.as_str() {
                        if let Some((cid, ep_str)) = key_str.rsplit_once(':') {
                            if let Ok(epoch) = ep_str.parse::<i64>() {
                                if !cid.is_empty() && !cek_b64.is_empty() {
                                    list.push((cid.to_ascii_lowercase(), epoch, cek_b64.to_string()));
                                }
                            }
                        }
                    }
                }
            }
            ceks = Some(list);
        }
        if let Some(removed) = obj.remove("treekem_states") {
            let mut list = Vec::new();
            if let serde_json::Value::Object(map) = removed {
                for (cid, state_val) in map {
                    if !cid.is_empty() {
                        let s = serde_json::to_string(&state_val).map_err(|e| e.to_string())?;
                        list.push((cid.to_ascii_lowercase(), s));
                    }
                }
            }
            treekems = Some(list);
        }
    }
    let slim_json = serde_json::to_string(&val).map_err(|e| e.to_string())?;
    Ok((slim_json, dm_ratchets, ceks, treekems))
}

fn merge_granular_into_payload(
    slim_payload_json: &str,
    dm_ratchets: HashMap<String, serde_json::Value>,
    ceks: HashMap<String, serde_json::Value>,
    treekems: HashMap<String, serde_json::Value>,
) -> Result<String, String> {
    if dm_ratchets.is_empty() && ceks.is_empty() && treekems.is_empty() {
        return Ok(slim_payload_json.to_string());
    }
    let mut val: serde_json::Value = serde_json::from_str(slim_payload_json)
        .map_err(|e| format!("Invalid slim account payload JSON: {e}"))?;
    if let Some(obj) = val.as_object_mut() {
        if !dm_ratchets.is_empty() {
            let mut m = serde_json::Map::new();
            for (k, v) in dm_ratchets {
                m.insert(k, v);
            }
            obj.insert("dm_ratchet_states".into(), serde_json::Value::Object(m));
        }
        if !ceks.is_empty() {
            let mut m = serde_json::Map::new();
            for (k, v) in ceks {
                m.insert(k, v);
            }
            obj.insert("cek_keyring".into(), serde_json::Value::Object(m));
        }
        if !treekems.is_empty() {
            let mut m = serde_json::Map::new();
            for (k, v) in treekems {
                m.insert(k, v);
            }
            obj.insert("treekem_states".into(), serde_json::Value::Object(m));
        }
    }
    serde_json::to_string(&val).map_err(|e| e.to_string())
}

fn derive_local_kek(
    passphrase: &str,
    salt: &[u8],
    mem_kib: u32,
    time_cost: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if passphrase.is_empty() {
        return Err("Passphrase cannot be empty".into());
    }
    let mem_kib = mem_kib.clamp(65_536, 1_048_576);
    let time_cost = time_cost.clamp(3, 20);
    let parallelism = parallelism.clamp(1, 16);
    let params = Params::new(mem_kib, time_cost, parallelism, Some(32))
        .map_err(|e| format!("Argon2id params error: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| format!("Argon2id derive failed: {e}"))?;
    Ok(out)
}

fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        PRAGMA secure_delete = FAST;
        PRAGMA busy_timeout = 5000;
        CREATE TABLE IF NOT EXISTS accounts (
            account_key TEXT PRIMARY KEY,
            server_url TEXT NOT NULL,
            username TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            updated_at INTEGER NOT NULL,
            ciphertext BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS account_dm_ratchets (
            blind_account_id TEXT NOT NULL,
            dm_id TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            ciphertext BLOB NOT NULL,
            PRIMARY KEY (blind_account_id, dm_id)
        );
        CREATE TABLE IF NOT EXISTS account_channel_ceks (
            blind_account_id TEXT NOT NULL,
            channel_id TEXT NOT NULL,
            epoch INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            ciphertext BLOB NOT NULL,
            PRIMARY KEY (blind_account_id, channel_id, epoch)
        );
        CREATE TABLE IF NOT EXISTS account_treekem_states (
            blind_account_id TEXT NOT NULL,
            channel_id TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            ciphertext BLOB NOT NULL,
            PRIMARY KEY (blind_account_id, channel_id)
        );
        CREATE TABLE IF NOT EXISTS tofu_pins (
            pin_key TEXT PRIMARY KEY,
            ciphertext BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS meta_contacts (
            id TEXT PRIMARY KEY,
            ciphertext BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS preferences (
            pref_key TEXT PRIMARY KEY,
            value_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS cached_messages (
            account_key TEXT NOT NULL,
            channel_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            ciphertext BLOB NOT NULL,
            PRIMARY KEY (account_key, channel_id, message_id)
        );
        CREATE INDEX IF NOT EXISTS idx_cached_msg_conv_time
            ON cached_messages (account_key, channel_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS cached_message_tokens (
            account_key TEXT NOT NULL,
            channel_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            token_hmac BLOB NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (account_key, channel_id, message_id, token_hmac),
            FOREIGN KEY (account_key, channel_id, message_id)
                REFERENCES cached_messages (account_key, channel_id, message_id)
                ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_cmt_token_created
            ON cached_message_tokens (token_hmac, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_cmt_msg
            ON cached_message_tokens (account_key, channel_id, message_id);
        ",
    )
    .map_err(|e| format!("SQLite schema init failed: {e}"))?;

    // Migrate legacy cached_message_tokens tables lacking ON DELETE CASCADE.
    let existing_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'cached_message_tokens'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("Failed inspecting token table schema: {e}"))?;
    if let Some(sql) = existing_sql {
        if !sql.to_ascii_uppercase().contains("ON DELETE CASCADE") {
            if let Err(e) = conn.execute_batch(
                "
                BEGIN;
                CREATE TABLE cached_message_tokens_v2 (
                    account_key TEXT NOT NULL,
                    channel_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    token_hmac BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (account_key, channel_id, message_id, token_hmac),
                    FOREIGN KEY (account_key, channel_id, message_id)
                        REFERENCES cached_messages (account_key, channel_id, message_id)
                        ON DELETE CASCADE
                );
                INSERT OR IGNORE INTO cached_message_tokens_v2
                    (account_key, channel_id, message_id, token_hmac, created_at)
                SELECT t.account_key, t.channel_id, t.message_id, t.token_hmac, t.created_at
                FROM cached_message_tokens t
                INNER JOIN cached_messages m
                  ON m.account_key = t.account_key
                 AND m.channel_id = t.channel_id
                 AND m.message_id = t.message_id;
                DROP TABLE cached_message_tokens;
                ALTER TABLE cached_message_tokens_v2 RENAME TO cached_message_tokens;
                CREATE INDEX IF NOT EXISTS idx_cmt_token_created
                    ON cached_message_tokens (token_hmac, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_cmt_msg
                    ON cached_message_tokens (account_key, channel_id, message_id);
                COMMIT;
                ",
            ) {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(format!("SQLite token CASCADE migration failed: {e}"));
            }
        }
    }
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| format!("SQLite foreign_keys pragma failed: {e}"))?;
    Ok(())
}

fn probe_keyring_read(service: &str) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    let entry = keyring::Entry::new(service, KEYRING_USER)
        .map_err(|e| format!("Keyring unavailable: {e}"))?;
    match entry.get_password() {
        Ok(hex_str) => {
            let bytes = Zeroizing::new(
                hex::decode(hex_str.trim())
                    .map_err(|e| format!("Corrupt keyring master key: {e}"))?,
            );
            if bytes.len() != 32 {
                return Err("Keyring master key length mismatch".into());
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&bytes);
            Ok(Some(key))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(format!("Keyring read failed: {e}")),
    }
}

fn keyring_write(service: &str, key: &[u8; 32]) -> Result<(), String> {
    let entry = keyring::Entry::new(service, KEYRING_USER)
        .map_err(|e| format!("Keyring unavailable: {e}"))?;
    let encoded = Zeroizing::new(hex::encode(key));
    entry
        .set_password(&encoded)
        .map_err(|e| format!("Keyring write failed: {e}"))
}

fn keyring_delete(service: &str) {
    if let Ok(entry) = keyring::Entry::new(service, KEYRING_USER) {
        let _ = entry.delete_credential();
    }
}

fn build_aad(prefix: &[u8], parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::from(prefix);
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b'|');
        }
        out.extend_from_slice(p.as_bytes());
    }
    out
}

impl StoreInner {
    pub fn open(data_dir: PathBuf, use_os_keyring: bool) -> Result<Self, String> {
        Self::open_with_config(data_dir, use_os_keyring, StoreConfig::pager())
    }

    pub fn open_with_config(
        data_dir: PathBuf,
        use_os_keyring: bool,
        config: StoreConfig,
    ) -> Result<Self, String> {
        ensure_private_dir(&data_dir)?;
        let db_path = data_dir.join(&config.db_filename);
        create_file_0600_if_missing(&db_path)?;
        let conn = Connection::open(&db_path).map_err(|e| format!("SQLite open failed: {e}"))?;
        init_schema(&conn)?;
        harden_wal_perms(&data_dir, &config.db_filename);
        let readers = ReaderPool::open(&db_path, READER_POOL_SIZE)?;

        let meta_path = data_dir.join(META_FILENAME);
        let meta_exists = meta_path.is_file();
        let meta: KeystoreMeta = if meta_exists {
            let raw = fs::read_to_string(&meta_path)
                .map_err(|e| format!("Failed reading keystore meta: {e}"))?;
            serde_json::from_str(&raw).map_err(|e| format!("Invalid keystore meta: {e}"))?
        } else {
            KeystoreMeta::default()
        };

        let mut keyring_available = false;
        let mut master_key: Option<Zeroizing<[u8; 32]>> = None;
        let mut search_key: Option<Zeroizing<[u8; 32]>> = None;
        let mut auto_unlock_error: Option<String> = None;
        let mut save_initial_meta = false;

        if use_os_keyring {
            match probe_keyring_read(&config.keyring_service) {
                Ok(maybe_key) => {
                    keyring_available = true;
                    if meta.mode == UnlockMode::OsKeyring {
                        if let Some(k) = maybe_key {
                            search_key = Some(derive_search_key(&k, &config.aad_namespace)?);
                            master_key = Some(k);
                        } else if !meta_exists {
                            // First launch with healthy OS keyring: initialize transparently.
                            let raw = Zeroizing::new(random_bytes_vec(32)?);
                            let mut fresh = Zeroizing::new([0u8; 32]);
                            fresh.copy_from_slice(&raw);
                            if let Err(err) = keyring_write(&config.keyring_service, &fresh) {
                                keyring_available = false;
                                auto_unlock_error = Some(err);
                            } else {
                                search_key = Some(derive_search_key(&fresh, &config.aad_namespace)?);
                                master_key = Some(fresh);
                                save_initial_meta = true;
                            }
                        } else {
                            auto_unlock_error = Some(
                                "OS keyring entry missing. Set up a master passphrase or re-initialize."
                                    .into(),
                            );
                        }
                    }
                }
                Err(err) => {
                    keyring_available = false;
                    if meta.mode == UnlockMode::OsKeyring {
                        auto_unlock_error = Some(err);
                    }
                }
            }
        }

        let is_unlocked = master_key.is_some();
        let store = Self {
            config,
            data_dir,
            writer: Mutex::new(conn),
            readers,
            keys: RwLock::new(KeyMaterial {
                meta,
                master_key,
                search_key,
                keyring_available,
                auto_unlock_error,
            }),
            use_os_keyring,
            deletes_since_vacuum: AtomicU64::new(0),
        };
        if save_initial_meta {
            store.save_meta()?;
        }
        if is_unlocked {
            let _ = store.migrate_to_blinded_storage();
            let _ = store.backfill_missing_search_tokens();
        }
        Ok(store)
    }

    fn set_unlocked_keys(&self, mk: Zeroizing<[u8; 32]>) -> Result<(), String> {
        let sk = derive_search_key(&mk, &self.config.aad_namespace)?;
        {
            let mut k = self
                .keys
                .write()
                .map_err(|_| "Keystore keys lock poisoned".to_string())?;
            k.master_key = Some(mk);
            k.search_key = Some(sk);
            k.auto_unlock_error = None;
        }
        let _ = self.migrate_to_blinded_storage();
        let _ = self.backfill_missing_search_tokens();
        Ok(())
    }

    fn run_vacuum_and_checkpoint(&self) -> Result<(), String> {
        // Lock ordering: ALWAYS drain readers before locking writer to prevent deadlocks.
        let _readers = self.readers.drain_all()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
            .map_err(|e| format!("SQLite VACUUM failed: {e}"))?;
        harden_wal_perms(&self.data_dir, &self.config.db_filename);
        self.deletes_since_vacuum.store(0, Ordering::Relaxed);
        Ok(())
    }

    fn note_deletes_and_maybe_vacuum(&self, count: u64) {
        if count == 0 {
            return;
        }
        let prev = self.deletes_since_vacuum.fetch_add(count, Ordering::Relaxed);
        if prev.saturating_add(count) >= VACUUM_DELETE_THRESHOLD {
            let _ = self.run_vacuum_and_checkpoint();
        }
    }

    fn write_granular_dm_ratchet_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        key: &[u8; 32],
        blind_id: &str,
        dm_id: &str,
        state_json: &str,
    ) -> Result<(), String> {
        let aad = build_aad(&self.config.aad_prefix("dm-ratchet"), &[blind_id, dm_id]);
        let ct = seal(key, &aad, state_json.as_bytes())?;
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO account_dm_ratchets (blind_account_id, dm_id, updated_at, ciphertext)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(blind_account_id, dm_id) DO UPDATE SET
                   updated_at = excluded.updated_at,
                   ciphertext = excluded.ciphertext",
            )
            .map_err(|e| e.to_string())?;
        stmt.execute(params![blind_id, dm_id, unix_now(), ct])
            .map_err(|e| format!("Failed saving DM ratchet: {e}"))?;
        Ok(())
    }

    fn write_granular_cek_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        key: &[u8; 32],
        blind_id: &str,
        channel_id: &str,
        epoch: i64,
        cek_b64: &str,
    ) -> Result<(), String> {
        let cid_norm = channel_id.to_ascii_lowercase();
        let ep_str = epoch.to_string();
        let aad = build_aad(&self.config.aad_prefix("cek"), &[blind_id, &cid_norm, &ep_str]);
        let ct = seal(key, &aad, cek_b64.as_bytes())?;
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO account_channel_ceks (blind_account_id, channel_id, epoch, updated_at, ciphertext)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(blind_account_id, channel_id, epoch) DO UPDATE SET
                   updated_at = excluded.updated_at,
                   ciphertext = excluded.ciphertext",
            )
            .map_err(|e| e.to_string())?;
        stmt.execute(params![blind_id, cid_norm, epoch, unix_now(), ct])
            .map_err(|e| format!("Failed saving channel CEK: {e}"))?;
        Ok(())
    }

    fn write_granular_treekem_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        key: &[u8; 32],
        blind_id: &str,
        channel_id: &str,
        state_json: &str,
    ) -> Result<(), String> {
        let cid_norm = channel_id.to_ascii_lowercase();
        let aad = build_aad(&self.config.aad_prefix("treekem"), &[blind_id, &cid_norm]);
        let ct = seal(key, &aad, state_json.as_bytes())?;
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO account_treekem_states (blind_account_id, channel_id, updated_at, ciphertext)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(blind_account_id, channel_id) DO UPDATE SET
                   updated_at = excluded.updated_at,
                   ciphertext = excluded.ciphertext",
            )
            .map_err(|e| e.to_string())?;
        stmt.execute(params![blind_id, cid_norm, unix_now(), ct])
            .map_err(|e| format!("Failed saving TreeKEM state: {e}"))?;
        Ok(())
    }

    /// Unlock-time transactional migration replacing plaintext `account_key`, `server_url`,
    /// `username`, and `pin_key` columns on disk with keyed HMAC-SHA256 blind identifiers,
    /// splitting embedded account ratchet/CEK/TreeKEM maps into granular tables, and running
    /// `VACUUM` + `wal_checkpoint(TRUNCATE)` so freed plaintext pages are physically scrubbed.
    fn migrate_to_blinded_storage(&self) -> Result<bool, String> {
        let (key, sk) = self.require_keys_owned()?;
        {
            let reader = self.readers.checkout()?;
            let ver: i64 = reader
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap_or(0);
            if ver >= BLIND_STORAGE_SCHEMA_VERSION {
                return Ok(false);
            }
        }

        // Lock ordering: drain readers BEFORE locking writer.
        let _readers = self.readers.drain_all()?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        let ver: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);
        if ver >= BLIND_STORAGE_SCHEMA_VERSION {
            return Ok(false);
        }

        let acct_v1_aad = self.config.aad_prefix("account");
        let acct_v2_aad = self.config.aad_prefix("account-v2");
        let pin_v1_aad = self.config.aad_prefix("pin");
        let pin_v2_aad = self.config.aad_prefix("pin-v2");
        let msg_aad = self.config.aad_prefix("msg");

        let legacy_accounts: Vec<(String, String, String, i64, i64, Vec<u8>)> = {
            let mut stmt = conn
                .prepare("SELECT account_key, server_url, username, enabled, updated_at, ciphertext FROM accounts")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
        };

        let legacy_pins: Vec<(String, Vec<u8>)> = {
            let mut stmt = conn
                .prepare("SELECT pin_key, ciphertext FROM tofu_pins")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
        };

        let legacy_msgs: Vec<(String, String, String, String, Vec<u8>)> = {
            let mut stmt = conn
                .prepare("SELECT account_key, channel_id, message_id, created_at, ciphertext FROM cached_messages")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
        };

        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;

        for (ak, server_url, username, enabled, updated_at, ct) in legacy_accounts {
            if is_blind_account_id(&ak) {
                continue;
            }
            let aad = build_aad(&acct_v1_aad, &[&ak]);
            let Ok(pt) = open_sealed(&key, &aad, &ct) else {
                continue;
            };
            let Ok(payload_json) = String::from_utf8(pt.to_vec()) else {
                continue;
            };
            let blind_id = blind_account_id(&sk, &ak);
            let (slim_json, dm_opt, cek_opt, tk_opt) = split_account_granular_fields(&payload_json)?;
            let env = SealedAccountEnvelope {
                v: 2,
                account_key: ak.clone(),
                server_url,
                username,
                payload_json: slim_json,
            };
            let env_bytes = Zeroizing::new(serde_json::to_vec(&env).map_err(|e| e.to_string())?);
            let new_aad = build_aad(&acct_v2_aad, &[&blind_id]);
            let new_ct = seal(&key, &new_aad, &env_bytes)?;
            tx.execute("DELETE FROM accounts WHERE account_key = ?1", params![ak])
                .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO accounts (account_key, server_url, username, enabled, updated_at, ciphertext)
                 VALUES (?1, '', '', ?2, ?3, ?4)
                 ON CONFLICT(account_key) DO UPDATE SET
                   server_url = '', username = '', enabled = excluded.enabled,
                   updated_at = excluded.updated_at, ciphertext = excluded.ciphertext",
                params![blind_id, enabled, updated_at, new_ct],
            )
            .map_err(|e| e.to_string())?;
            if let Some(dms) = dm_opt {
                for (dm_id, s) in dms {
                    self.write_granular_dm_ratchet_tx(&tx, &key, &blind_id, &dm_id, &s)?;
                }
            }
            if let Some(ceks) = cek_opt {
                for (cid, ep, b64) in ceks {
                    self.write_granular_cek_tx(&tx, &key, &blind_id, &cid, ep, &b64)?;
                }
            }
            if let Some(tks) = tk_opt {
                for (cid, s) in tks {
                    self.write_granular_treekem_tx(&tx, &key, &blind_id, &cid, &s)?;
                }
            }
        }

        for (pk, ct) in legacy_pins {
            if is_blind_pin_id(&pk) {
                continue;
            }
            let aad = build_aad(&pin_v1_aad, &[&pk]);
            let Ok(pt) = open_sealed(&key, &aad, &ct) else {
                continue;
            };
            let Ok(fp) = String::from_utf8(pt.to_vec()) else {
                continue;
            };
            let blind_pid = blind_pin_id(&sk, &pk);
            let env = SealedPinEnvelope {
                v: 2,
                pin_key: pk.clone(),
                fingerprint: fp,
            };
            let env_bytes = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
            let new_aad = build_aad(&pin_v2_aad, &[&blind_pid]);
            let new_ct = seal(&key, &new_aad, &env_bytes)?;
            tx.execute("DELETE FROM tofu_pins WHERE pin_key = ?1", params![pk])
                .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO tofu_pins (pin_key, ciphertext) VALUES (?1, ?2)
                 ON CONFLICT(pin_key) DO UPDATE SET ciphertext = excluded.ciphertext",
                params![blind_pid, new_ct],
            )
            .map_err(|e| e.to_string())?;
        }

        for (ak, cid, mid, created_at, ct) in legacy_msgs {
            if is_blind_account_id(&ak) {
                continue;
            }
            let aad = build_aad(&msg_aad, &[&ak, &cid, &mid]);
            let Ok(pt) = open_sealed(&key, &aad, &ct) else {
                continue;
            };
            let Ok(dto) = serde_json::from_slice::<CachedMessageDto>(&pt) else {
                continue;
            };
            let blind_id = blind_account_id(&sk, &ak);
            let new_aad = build_aad(&msg_aad, &[&blind_id, &cid, &mid]);
            let new_ct = seal(&key, &new_aad, &pt)?;
            tx.execute(
                "DELETE FROM cached_messages WHERE account_key = ?1 AND channel_id = ?2 AND message_id = ?3",
                params![ak, cid, mid],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO cached_messages (account_key, channel_id, message_id, created_at, ciphertext)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account_key, channel_id, message_id) DO UPDATE SET
                   created_at = excluded.created_at, ciphertext = excluded.ciphertext",
                params![blind_id, cid, mid, created_at, new_ct],
            )
            .map_err(|e| e.to_string())?;
            let tokens = tokenize_for_index(&dto.search_text, &dto.author_name);
            let mut ins = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO cached_message_tokens (account_key, channel_id, message_id, token_hmac, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| e.to_string())?;
            if tokens.is_empty() {
                ins.execute(params![blind_id, cid, mid, [].as_slice(), created_at])
                    .map_err(|e| e.to_string())?;
            } else {
                for tok in tokens {
                    let h = compute_token_hmac(&sk, &blind_id, &tok);
                    ins.execute(params![blind_id, cid, mid, h.as_slice(), created_at])
                        .map_err(|e| e.to_string())?;
                }
            }
        }

        tx.execute_batch(&format!("PRAGMA user_version = {BLIND_STORAGE_SCHEMA_VERSION};"))
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
            .map_err(|e| format!("Post-migration VACUUM failed: {e}"))?;
        harden_wal_perms(&self.data_dir, &self.config.db_filename);
        Ok(true)
    }

    fn backfill_missing_search_tokens(&self) -> Result<usize, String> {
        let (key, sk) = match self.require_keys_owned() {
            Ok(pair) => pair,
            Err(_) => return Ok(0),
        };
        let missing_rows: Vec<(String, String, String, String, Vec<u8>)> = {
            let reader = self.readers.checkout()?;
            let has_missing: Option<i64> = reader
                .query_row(
                    "SELECT 1 FROM cached_messages m
                     WHERE NOT EXISTS (
                       SELECT 1 FROM cached_message_tokens t
                       WHERE t.account_key = m.account_key
                         AND t.channel_id = m.channel_id
                         AND t.message_id = m.message_id
                     )
                     LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if has_missing.is_none() {
                return Ok(0);
            }
            let mut stmt = reader
                .prepare(
                    "SELECT m.account_key, m.channel_id, m.message_id, m.created_at, m.ciphertext
                     FROM cached_messages m
                     WHERE NOT EXISTS (
                       SELECT 1 FROM cached_message_tokens t
                       WHERE t.account_key = m.account_key
                         AND t.channel_id = m.channel_id
                         AND t.message_id = m.message_id
                     )",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
        };

        let aad_prefix = self.config.aad_prefix("msg");
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        let mut indexed = 0usize;
        for (ak, cid, mid, created_at, ct) in missing_rows {
            let aad = build_aad(&aad_prefix, &[&ak, &cid, &mid]);
            if let Ok(pt) = open_sealed(&key, &aad, &ct) {
                if let Ok(m) = serde_json::from_slice::<CachedMessageDto>(&pt) {
                    let tokens = tokenize_for_index(&m.search_text, &m.author_name);
                    let mut ins = tx
                        .prepare_cached(
                            "INSERT OR IGNORE INTO cached_message_tokens (account_key, channel_id, message_id, token_hmac, created_at)
                             VALUES (?1, ?2, ?3, ?4, ?5)",
                        )
                        .map_err(|e| e.to_string())?;
                    if tokens.is_empty() {
                        ins.execute(params![ak, cid, mid, [].as_slice(), created_at])
                            .map_err(|e| e.to_string())?;
                    } else {
                        for tok in tokens {
                            let h = compute_token_hmac(&sk, &ak, &tok);
                            ins.execute(params![ak, cid, mid, h.as_slice(), created_at])
                                .map_err(|e| e.to_string())?;
                        }
                        indexed += 1;
                    }
                }
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(indexed)
    }

    fn save_meta(&self) -> Result<(), String> {
        let meta_path = self.data_dir.join(META_FILENAME);
        let raw = {
            let k = self
                .keys
                .read()
                .map_err(|_| "Keystore keys lock poisoned".to_string())?;
            serde_json::to_string_pretty(&k.meta)
                .map_err(|e| format!("Failed serializing keystore meta: {e}"))?
        };
        write_file_atomic_0600(&meta_path, raw.as_bytes())
    }

    fn require_key_owned(&self) -> Result<Zeroizing<[u8; 32]>, String> {
        let k = self
            .keys
            .read()
            .map_err(|_| "Keystore keys lock poisoned".to_string())?;
        k.master_key
            .as_ref()
            .map(|mk| Zeroizing::new(**mk))
            .ok_or_else(|| "Keystore is locked".to_string())
    }

    fn require_keys_owned(&self) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), String> {
        let k = self
            .keys
            .read()
            .map_err(|_| "Keystore keys lock poisoned".to_string())?;
        match (k.master_key.as_ref(), k.search_key.as_ref()) {
            (Some(mk), Some(sk)) => Ok((Zeroizing::new(**mk), Zeroizing::new(**sk))),
            _ => Err("Keystore is locked".to_string()),
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.data_dir.join(META_FILENAME).is_file()
    }

    pub fn account_count(&self) -> usize {
        let Ok(reader) = self.readers.checkout() else {
            return 0;
        };
        reader
            .query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0) as usize
    }

    pub fn status(&self) -> KeystoreStatusDto {
        let (unlocked, mode, keyring_available, auto_unlock_error) = self
            .keys
            .read()
            .map(|k| {
                (
                    k.master_key.is_some(),
                    k.meta.mode.clone(),
                    k.keyring_available,
                    k.auto_unlock_error.clone(),
                )
            })
            .unwrap_or((false, UnlockMode::OsKeyring, false, Some("Lock poisoned".into())));
        KeystoreStatusDto {
            initialized: self.is_initialized(),
            unlocked,
            mode,
            keyring_available,
            auto_unlock_error,
            account_count: self.account_count(),
        }
    }

    #[allow(dead_code)]
    pub fn setup_passphrase(&self, passphrase: &str) -> Result<KeystoreStatusDto, String> {
        if self.is_initialized() {
            return Err(
                "Keystore is already initialized; use passphrase switch while unlocked".into(),
            );
        }
        if passphrase.chars().count() < 8 {
            return Err("Master passphrase must be at least 8 characters".into());
        }
        let salt = random_bytes_vec(16)?;
        let kek = derive_local_kek(
            passphrase,
            &salt,
            LOCAL_ARGON2_MEM_KIB,
            LOCAL_ARGON2_TIME,
            LOCAL_ARGON2_PAR,
        )?;
        let raw_mk = Zeroizing::new(random_bytes_vec(32)?);
        let mut mk = Zeroizing::new([0u8; 32]);
        mk.copy_from_slice(&raw_mk);
        let wrap_aad = self.config.aad_key_wrap();
        let wrapped = seal(&kek, &wrap_aad, mk.as_ref())?;
        {
            let mut k = self
                .keys
                .write()
                .map_err(|_| "Keystore keys lock poisoned".to_string())?;
            k.meta = KeystoreMeta {
                version: 1,
                mode: UnlockMode::MasterPassphrase,
                kdf_salt_b64: Some(B64.encode(&salt)),
                kdf_memory_kib: LOCAL_ARGON2_MEM_KIB,
                kdf_time_cost: LOCAL_ARGON2_TIME,
                kdf_parallelism: LOCAL_ARGON2_PAR,
                wrapped_master_key_b64: Some(B64.encode(&wrapped)),
            };
        }
        self.save_meta()?;
        self.set_unlocked_keys(mk)?;
        Ok(self.status())
    }

    #[allow(dead_code)]
    pub fn unlock_passphrase(&self, passphrase: &str) -> Result<KeystoreStatusDto, String> {
        let meta = {
            let k = self
                .keys
                .read()
                .map_err(|_| "Keystore keys lock poisoned".to_string())?;
            if k.meta.mode != UnlockMode::MasterPassphrase {
                return Err("Keystore is not in master_passphrase mode".into());
            }
            k.meta.clone()
        };
        let salt_b64 = meta.kdf_salt_b64.as_deref().ok_or("Missing keystore salt")?;
        let wrapped_b64 = meta
            .wrapped_master_key_b64
            .as_deref()
            .ok_or("Missing wrapped master key")?;
        let salt = B64.decode(salt_b64).map_err(|_| "Corrupt salt")?;
        let wrapped = B64
            .decode(wrapped_b64)
            .map_err(|_| "Corrupt wrapped master key")?;
        let kek = derive_local_kek(
            passphrase,
            &salt,
            meta.kdf_memory_kib,
            meta.kdf_time_cost,
            meta.kdf_parallelism,
        )?;
        let wrap_aad = self.config.aad_key_wrap();
        let plain = open_sealed(&kek, &wrap_aad, &wrapped)
            .map_err(|_| "Invalid master passphrase".to_string())?;
        if plain.len() != 32 {
            return Err("Unwrapped master key length mismatch".into());
        }
        let mut mk = Zeroizing::new([0u8; 32]);
        mk.copy_from_slice(&plain);
        self.set_unlocked_keys(mk)?;
        Ok(self.status())
    }

    #[allow(dead_code)]
    pub fn switch_to_passphrase(&self, passphrase: &str) -> Result<KeystoreStatusDto, String> {
        if passphrase.chars().count() < 8 {
            return Err("Master passphrase must be at least 8 characters".into());
        }
        let mk_copy = self.require_key_owned()?;
        let salt = random_bytes_vec(16)?;
        let kek = derive_local_kek(
            passphrase,
            &salt,
            LOCAL_ARGON2_MEM_KIB,
            LOCAL_ARGON2_TIME,
            LOCAL_ARGON2_PAR,
        )?;
        let wrap_aad = self.config.aad_key_wrap();
        let wrapped = seal(&kek, &wrap_aad, mk_copy.as_ref())?;
        {
            let mut k = self
                .keys
                .write()
                .map_err(|_| "Keystore keys lock poisoned".to_string())?;
            k.meta = KeystoreMeta {
                version: 1,
                mode: UnlockMode::MasterPassphrase,
                kdf_salt_b64: Some(B64.encode(&salt)),
                kdf_memory_kib: LOCAL_ARGON2_MEM_KIB,
                kdf_time_cost: LOCAL_ARGON2_TIME,
                kdf_parallelism: LOCAL_ARGON2_PAR,
                wrapped_master_key_b64: Some(B64.encode(&wrapped)),
            };
        }
        self.save_meta()?;
        if self.use_os_keyring {
            keyring_delete(&self.config.keyring_service);
        }
        self.set_unlocked_keys(mk_copy)?;
        Ok(self.status())
    }

    pub fn switch_to_os_keyring(&self) -> Result<KeystoreStatusDto, String> {
        let keyring_ok = self
            .keys
            .read()
            .map(|k| k.keyring_available)
            .unwrap_or(false);
        if !self.use_os_keyring || !keyring_ok {
            return Err("OS keyring is unavailable on this system".into());
        }
        let mk_copy = self.require_key_owned()?;
        keyring_write(&self.config.keyring_service, &mk_copy)?;
        {
            let mut k = self
                .keys
                .write()
                .map_err(|_| "Keystore keys lock poisoned".to_string())?;
            k.meta = KeystoreMeta::default();
        }
        self.save_meta()?;
        Ok(self.status())
    }

    pub fn lock(&self) -> KeystoreStatusDto {
        if let Ok(mut k) = self.keys.write() {
            k.master_key = None;
            k.search_key = None;
        }
        if self.deletes_since_vacuum.load(Ordering::Relaxed) > 0 {
            let _ = self.run_vacuum_and_checkpoint();
        }
        self.status()
    }

    pub fn upsert_account(
        &self,
        account_key: &str,
        server_url: &str,
        username: &str,
        enabled: bool,
        payload_json: &str,
    ) -> Result<(), String> {
        self.upsert_account_with_options(
            account_key,
            server_url,
            username,
            enabled,
            payload_json,
            false,
        )
    }

    pub fn upsert_account_with_options(
        &self,
        account_key: &str,
        server_url: &str,
        username: &str,
        enabled: bool,
        payload_json: &str,
        preserve_granular: bool,
    ) -> Result<(), String> {
        let (key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let (slim_json, dm_opt, cek_opt, tk_opt) = split_account_granular_fields(payload_json)?;
        let env = SealedAccountEnvelope {
            v: 2,
            account_key: account_key.to_string(),
            server_url: server_url.to_string(),
            username: username.to_string(),
            payload_json: slim_json,
        };
        let env_bytes = Zeroizing::new(serde_json::to_vec(&env).map_err(|e| e.to_string())?);
        let aad = build_aad(&self.config.aad_prefix("account-v2"), &[&blind_id]);
        let ct = seal(&key, &aad, &env_bytes)?;

        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO accounts (account_key, server_url, username, enabled, updated_at, ciphertext)
             VALUES (?1, '', '', ?2, ?3, ?4)
             ON CONFLICT(account_key) DO UPDATE SET
               server_url = '',
               username = '',
               enabled = excluded.enabled,
               updated_at = excluded.updated_at,
               ciphertext = excluded.ciphertext",
            params![blind_id, enabled as i64, unix_now(), ct],
        )
        .map_err(|e| format!("Failed saving account: {e}"))?;

        if !preserve_granular {
            if let Some(dms) = dm_opt {
                tx.execute(
                    "DELETE FROM account_dm_ratchets WHERE blind_account_id = ?1",
                    params![blind_id],
                )
                .map_err(|e| e.to_string())?;
                for (dm_id, s) in dms {
                    self.write_granular_dm_ratchet_tx(&tx, &key, &blind_id, &dm_id, &s)?;
                }
            }
            if let Some(ceks) = cek_opt {
                tx.execute(
                    "DELETE FROM account_channel_ceks WHERE blind_account_id = ?1",
                    params![blind_id],
                )
                .map_err(|e| e.to_string())?;
                for (cid, ep, b64) in ceks {
                    self.write_granular_cek_tx(&tx, &key, &blind_id, &cid, ep, &b64)?;
                }
            }
            if let Some(tks) = tk_opt {
                tx.execute(
                    "DELETE FROM account_treekem_states WHERE blind_account_id = ?1",
                    params![blind_id],
                )
                .map_err(|e| e.to_string())?;
                for (cid, s) in tks {
                    self.write_granular_treekem_tx(&tx, &key, &blind_id, &cid, &s)?;
                }
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn upsert_dm_ratchet(
        &self,
        account_key: &str,
        dm_id: &str,
        state_json: &str,
    ) -> Result<(), String> {
        let (key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        self.write_granular_dm_ratchet_tx(&tx, &key, &blind_id, dm_id, state_json)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_dm_ratchet(&self, account_key: &str, dm_id: &str) -> Result<(), String> {
        let (_key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let deleted = {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "SQLite writer lock poisoned".to_string())?;
            conn.execute(
                "DELETE FROM account_dm_ratchets WHERE blind_account_id = ?1 AND dm_id = ?2",
                params![blind_id, dm_id],
            )
            .map_err(|e| e.to_string())?
        };
        self.note_deletes_and_maybe_vacuum(deleted as u64);
        Ok(())
    }

    pub fn upsert_channel_cek(
        &self,
        account_key: &str,
        channel_id: &str,
        epoch: i64,
        cek_b64: &str,
    ) -> Result<(), String> {
        let (key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        self.write_granular_cek_tx(&tx, &key, &blind_id, channel_id, epoch, cek_b64)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn upsert_treekem_state(
        &self,
        account_key: &str,
        channel_id: &str,
        state_json: &str,
    ) -> Result<(), String> {
        let (key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        self.write_granular_treekem_tx(&tx, &key, &blind_id, channel_id, state_json)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_treekem_state(&self, account_key: &str, channel_id: &str) -> Result<(), String> {
        let (_key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let cid_norm = channel_id.to_ascii_lowercase();
        let deleted = {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "SQLite writer lock poisoned".to_string())?;
            conn.execute(
                "DELETE FROM account_treekem_states WHERE blind_account_id = ?1 AND channel_id = ?2",
                params![blind_id, cid_norm],
            )
            .map_err(|e| e.to_string())?
        };
        self.note_deletes_and_maybe_vacuum(deleted as u64);
        Ok(())
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountSummaryDto>, String> {
        let (key, sk) = self.require_keys_owned()?;
        let acct_v2_aad = self.config.aad_prefix("account-v2");
        let acct_v1_aad = self.config.aad_prefix("account");
        let dm_aad = self.config.aad_prefix("dm-ratchet");
        let cek_aad = self.config.aad_prefix("cek");
        let tk_aad = self.config.aad_prefix("treekem");

        let reader = self.readers.checkout()?;
        let mut stmt = reader
            .prepare("SELECT account_key, server_url, username, enabled, updated_at, ciphertext FROM accounts")
            .map_err(|e| e.to_string())?;
        let rows: Vec<(String, String, String, bool, i64, Vec<u8>)> = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)? != 0,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;

        let mut out = Vec::with_capacity(rows.len());
        for (stored_ak, legacy_server_url, legacy_username, enabled, updated_at, ct) in rows {
            let (blind_id, account_key, server_url, username, slim_payload_json) =
                if is_blind_account_id(&stored_ak) {
                    let aad = build_aad(&acct_v2_aad, &[&stored_ak]);
                    let pt = open_sealed(&key, &aad, &ct)?;
                    let env: SealedAccountEnvelope = serde_json::from_slice(&pt)
                        .map_err(|e| format!("Invalid sealed account envelope: {e}"))?;
                    if blind_account_id(&sk, &env.account_key) != stored_ak {
                        return Err("Account blind ID integrity mismatch".into());
                    }
                    (
                        stored_ak,
                        env.account_key,
                        env.server_url,
                        env.username,
                        env.payload_json,
                    )
                } else {
                    let aad = build_aad(&acct_v1_aad, &[&stored_ak]);
                    let pt = open_sealed(&key, &aad, &ct)?;
                    let payload_json = String::from_utf8(pt.to_vec()).map_err(|e| e.to_string())?;
                    let b = blind_account_id(&sk, &stored_ak);
                    (b, stored_ak, legacy_server_url, legacy_username, payload_json)
                };

            let mut dm_map = HashMap::new();
            {
                let mut s = reader
                    .prepare_cached("SELECT dm_id, ciphertext FROM account_dm_ratchets WHERE blind_account_id = ?1")
                    .map_err(|e| e.to_string())?;
                let iter = s
                    .query_map(params![blind_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| e.to_string())?;
                for row in iter {
                    let (dm_id, r_ct) = row.map_err(|e| e.to_string())?;
                    let r_aad = build_aad(&dm_aad, &[&blind_id, &dm_id]);
                    if let Ok(pt) = open_sealed(&key, &r_aad, &r_ct) {
                        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&pt) {
                            dm_map.insert(dm_id, val);
                        }
                    }
                }
            }

            let mut cek_map = HashMap::new();
            {
                let mut s = reader
                    .prepare_cached("SELECT channel_id, epoch, ciphertext FROM account_channel_ceks WHERE blind_account_id = ?1")
                    .map_err(|e| e.to_string())?;
                let iter = s
                    .query_map(params![blind_id], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?))
                    })
                    .map_err(|e| e.to_string())?;
                for row in iter {
                    let (cid, ep, c_ct) = row.map_err(|e| e.to_string())?;
                    let ep_str = ep.to_string();
                    let c_aad = build_aad(&cek_aad, &[&blind_id, &cid, &ep_str]);
                    if let Ok(pt) = open_sealed(&key, &c_aad, &c_ct) {
                        if let Ok(cek_str) = String::from_utf8(pt.to_vec()) {
                            cek_map.insert(format!("{cid}:{ep}"), serde_json::Value::String(cek_str));
                        }
                    }
                }
            }

            let mut tk_map = HashMap::new();
            {
                let mut s = reader
                    .prepare_cached("SELECT channel_id, ciphertext FROM account_treekem_states WHERE blind_account_id = ?1")
                    .map_err(|e| e.to_string())?;
                let iter = s
                    .query_map(params![blind_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
                    .map_err(|e| e.to_string())?;
                for row in iter {
                    let (cid, t_ct) = row.map_err(|e| e.to_string())?;
                    let t_aad = build_aad(&tk_aad, &[&blind_id, &cid]);
                    if let Ok(pt) = open_sealed(&key, &t_aad, &t_ct) {
                        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&pt) {
                            tk_map.insert(cid, val);
                        }
                    }
                }
            }

            let payload_json = merge_granular_into_payload(&slim_payload_json, dm_map, cek_map, tk_map)?;
            out.push(AccountSummaryDto {
                account_key,
                server_url,
                username,
                enabled,
                updated_at,
                payload_json,
            });
        }
        out.sort_by(|a, b| a.server_url.cmp(&b.server_url).then_with(|| a.username.cmp(&b.username)));
        Ok(out)
    }

    pub fn delete_account(&self, account_key: &str) -> Result<(), String> {
        let (_key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let deleted = {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "SQLite writer lock poisoned".to_string())?;
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            let mut count = 0usize;
            for sql in [
                "DELETE FROM accounts WHERE account_key = ?1",
                "DELETE FROM account_dm_ratchets WHERE blind_account_id = ?1",
                "DELETE FROM account_channel_ceks WHERE blind_account_id = ?1",
                "DELETE FROM account_treekem_states WHERE blind_account_id = ?1",
                "DELETE FROM cached_messages WHERE account_key = ?1",
            ] {
                count += tx.execute(sql, params![blind_id]).map_err(|e| e.to_string())?;
            }
            // Also clean up any legacy unblinded row if present.
            count += tx
                .execute("DELETE FROM accounts WHERE account_key = ?1", params![account_key])
                .map_err(|e| e.to_string())?;
            count += tx
                .execute(
                    "DELETE FROM cached_messages WHERE account_key = ?1",
                    params![account_key],
                )
                .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
            count
        };
        self.note_deletes_and_maybe_vacuum(deleted as u64);
        Ok(())
    }

    pub fn get_pin(&self, pin_key: &str) -> Result<Option<String>, String> {
        let (key, sk) = self.require_keys_owned()?;
        let blind_pid = blind_pin_id(&sk, pin_key);
        let reader = self.readers.checkout()?;
        let row: Option<Vec<u8>> = reader
            .query_row(
                "SELECT ciphertext FROM tofu_pins WHERE pin_key = ?1",
                params![blind_pid],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(ct) = row {
            let aad = build_aad(&self.config.aad_prefix("pin-v2"), &[&blind_pid]);
            let pt = open_sealed(&key, &aad, &ct)?;
            let env: SealedPinEnvelope =
                serde_json::from_slice(&pt).map_err(|e| format!("Invalid sealed pin: {e}"))?;
            if blind_pin_id(&sk, &env.pin_key) != blind_pid {
                return Err("Pin blind ID integrity mismatch".into());
            }
            return Ok(Some(env.fingerprint));
        }
        // Legacy fallback.
        let legacy: Option<Vec<u8>> = reader
            .query_row(
                "SELECT ciphertext FROM tofu_pins WHERE pin_key = ?1",
                params![pin_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match legacy {
            Some(ct) => {
                let aad = build_aad(&self.config.aad_prefix("pin"), &[pin_key]);
                let pt = open_sealed(&key, &aad, &ct)?;
                Ok(Some(String::from_utf8(pt.to_vec()).map_err(|e| e.to_string())?))
            }
            None => Ok(None),
        }
    }

    pub fn set_pin(&self, pin_key: &str, fingerprint: &str) -> Result<(), String> {
        let (key, sk) = self.require_keys_owned()?;
        let blind_pid = blind_pin_id(&sk, pin_key);
        let env = SealedPinEnvelope {
            v: 2,
            pin_key: pin_key.to_string(),
            fingerprint: fingerprint.to_string(),
        };
        let env_bytes = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
        let aad = build_aad(&self.config.aad_prefix("pin-v2"), &[&blind_pid]);
        let ct = seal(&key, &aad, &env_bytes)?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO tofu_pins (pin_key, ciphertext) VALUES (?1, ?2)
             ON CONFLICT(pin_key) DO UPDATE SET ciphertext = excluded.ciphertext",
            params![blind_pid, ct],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_pin(&self, pin_key: &str) -> Result<(), String> {
        let (_key, sk) = self.require_keys_owned()?;
        let blind_pid = blind_pin_id(&sk, pin_key);
        let deleted = {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "SQLite writer lock poisoned".to_string())?;
            let a = conn
                .execute("DELETE FROM tofu_pins WHERE pin_key = ?1", params![blind_pid])
                .map_err(|e| e.to_string())?;
            let b = conn
                .execute("DELETE FROM tofu_pins WHERE pin_key = ?1", params![pin_key])
                .map_err(|e| e.to_string())?;
            a + b
        };
        self.note_deletes_and_maybe_vacuum(deleted as u64);
        Ok(())
    }

    pub fn list_pins(&self) -> Result<HashMap<String, String>, String> {
        let (key, sk) = self.require_keys_owned()?;
        let v2_prefix = self.config.aad_prefix("pin-v2");
        let v1_prefix = self.config.aad_prefix("pin");
        let reader = self.readers.checkout()?;
        let mut stmt = reader
            .prepare("SELECT pin_key, ciphertext FROM tofu_pins")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut map = HashMap::new();
        for item in rows {
            let (stored_pk, ct) = item.map_err(|e| e.to_string())?;
            if is_blind_pin_id(&stored_pk) {
                let aad = build_aad(&v2_prefix, &[&stored_pk]);
                let pt = open_sealed(&key, &aad, &ct)?;
                let env: SealedPinEnvelope =
                    serde_json::from_slice(&pt).map_err(|e| format!("Invalid sealed pin: {e}"))?;
                if blind_pin_id(&sk, &env.pin_key) != stored_pk {
                    return Err("Pin blind ID integrity mismatch".into());
                }
                map.insert(env.pin_key, env.fingerprint);
            } else {
                let aad = build_aad(&v1_prefix, &[&stored_pk]);
                let pt = open_sealed(&key, &aad, &ct)?;
                map.insert(
                    stored_pk,
                    String::from_utf8(pt.to_vec()).map_err(|e| e.to_string())?,
                );
            }
        }
        Ok(map)
    }

    pub fn upsert_meta_contact(&self, id: &str, payload_json: &str) -> Result<(), String> {
        let key = self.require_key_owned()?;
        let aad = build_aad(&self.config.aad_prefix("meta"), &[id]);
        let ct = seal(&key, &aad, payload_json.as_bytes())?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO meta_contacts (id, ciphertext) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET ciphertext = excluded.ciphertext",
            params![id, ct],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_meta_contacts(&self) -> Result<Vec<MetaContactDto>, String> {
        let key = self.require_key_owned()?;
        let aad_prefix = self.config.aad_prefix("meta");
        let reader = self.readers.checkout()?;
        let mut stmt = reader
            .prepare("SELECT id, ciphertext FROM meta_contacts")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            let (id, ct) = item.map_err(|e| e.to_string())?;
            let aad = build_aad(&aad_prefix, &[&id]);
            let pt = open_sealed(&key, &aad, &ct)?;
            out.push(MetaContactDto {
                id,
                payload_json: String::from_utf8(pt.to_vec()).map_err(|e| e.to_string())?,
            });
        }
        Ok(out)
    }

    pub fn delete_meta_contact(&self, id: &str) -> Result<(), String> {
        let _ = self.require_key_owned()?;
        let deleted = {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "SQLite writer lock poisoned".to_string())?;
            conn.execute("DELETE FROM meta_contacts WHERE id = ?1", params![id])
                .map_err(|e| e.to_string())?
        };
        self.note_deletes_and_maybe_vacuum(deleted as u64);
        Ok(())
    }

    pub fn get_preference(&self, pref_key: &str) -> Result<Option<String>, String> {
        let raw: Option<String> = {
            let reader = self.readers.checkout()?;
            reader
                .query_row(
                    "SELECT value_json FROM preferences WHERE pref_key = ?1",
                    params![pref_key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?
        };
        match raw {
            None => Ok(None),
            Some(stored) => {
                if let Some(b64) = stored.strip_prefix(PREF_ENC_PREFIX) {
                    let key = self.require_key_owned()?;
                    let blob = B64
                        .decode(b64)
                        .map_err(|e| format!("Corrupt encrypted preference: {e}"))?;
                    let aad = build_aad(&self.config.aad_prefix("pref"), &[pref_key]);
                    let pt = open_sealed(&key, &aad, &blob)?;
                    let decoded = String::from_utf8(pt.to_vec())
                        .map_err(|e| format!("Invalid UTF-8 preference: {e}"))?;
                    Ok(Some(decoded))
                } else {
                    // Legacy plaintext JSON row: return seamlessly (auto-migrates on next write).
                    Ok(Some(stored))
                }
            }
        }
    }

    pub fn set_preference(&self, pref_key: &str, value_json: &str) -> Result<(), String> {
        let key = self.require_key_owned()?;
        let aad = build_aad(&self.config.aad_prefix("pref"), &[pref_key]);
        let ct = seal(&key, &aad, value_json.as_bytes())?;
        let encoded = format!("{PREF_ENC_PREFIX}{}", B64.encode(&ct));
        let conn = self
            .writer
            .lock()
            .map_err(|_| "SQLite writer lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO preferences (pref_key, value_json) VALUES (?1, ?2)
             ON CONFLICT(pref_key) DO UPDATE SET value_json = excluded.value_json",
            params![pref_key, encoded],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn upsert_messages(
        &self,
        msgs: &[CachedMessageDto],
        max_per_conv: Option<i64>,
    ) -> Result<(), String> {
        let (key, sk) = self.require_keys_owned()?;
        let cap = max_per_conv
            .unwrap_or(DEFAULT_MAX_MESSAGES_PER_CONV)
            .clamp(50, 2000);
        let aad_prefix = self.config.aad_prefix("msg");
        let deleted_count = {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "SQLite writer lock poisoned".to_string())?;
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            let mut touched: Vec<(String, String)> = Vec::new();
            let mut msg_ins = tx
                .prepare_cached(
                    "INSERT INTO cached_messages (account_key, channel_id, message_id, created_at, ciphertext)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(account_key, channel_id, message_id) DO UPDATE SET
                       created_at = excluded.created_at,
                       ciphertext = excluded.ciphertext",
                )
                .map_err(|e| e.to_string())?;
            let mut tok_del = tx
                .prepare_cached(
                    "DELETE FROM cached_message_tokens
                     WHERE account_key = ?1 AND channel_id = ?2 AND message_id = ?3",
                )
                .map_err(|e| e.to_string())?;
            let mut tok_ins = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO cached_message_tokens (account_key, channel_id, message_id, token_hmac, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| e.to_string())?;

            for m in msgs {
                let blind_id = blind_account_id(&sk, &m.account_key);
                let aad = build_aad(&aad_prefix, &[&blind_id, &m.channel_id, &m.message_id]);
                let raw = Zeroizing::new(serde_json::to_vec(m).map_err(|e| e.to_string())?);
                let ct = seal(&key, &aad, &raw)?;
                msg_ins
                    .execute(params![blind_id, m.channel_id, m.message_id, m.created_at, ct])
                    .map_err(|e| e.to_string())?;

                // Rebuild blind-token index entries for this message atomically.
                tok_del
                    .execute(params![blind_id, m.channel_id, m.message_id])
                    .map_err(|e| e.to_string())?;
                let tokens = tokenize_for_index(&m.search_text, &m.author_name);
                if tokens.is_empty() {
                    tok_ins
                        .execute(params![
                            blind_id,
                            m.channel_id,
                            m.message_id,
                            [].as_slice(),
                            m.created_at
                        ])
                        .map_err(|e| e.to_string())?;
                } else {
                    for tok in tokens {
                        let h = compute_token_hmac(&sk, &blind_id, &tok);
                        tok_ins
                            .execute(params![
                                blind_id,
                                m.channel_id,
                                m.message_id,
                                h.as_slice(),
                                m.created_at
                            ])
                            .map_err(|e| e.to_string())?;
                    }
                }

                let pair = (blind_id, m.channel_id.clone());
                if !touched.contains(&pair) {
                    touched.push(pair);
                }
            }
            drop(msg_ins);
            drop(tok_del);
            drop(tok_ins);

            // ON DELETE CASCADE automatically removes matching rows in cached_message_tokens.
            let mut pruned = 0usize;
            {
                let mut prune_stmt = tx
                    .prepare_cached(
                        "DELETE FROM cached_messages
                         WHERE account_key = ?1 AND channel_id = ?2
                           AND message_id NOT IN (
                             SELECT message_id FROM cached_messages
                             WHERE account_key = ?1 AND channel_id = ?2
                             ORDER BY created_at DESC, message_id DESC
                             LIMIT ?3
                           )",
                    )
                    .map_err(|e| e.to_string())?;
                for (bid, cid) in touched {
                    pruned += prune_stmt
                        .execute(params![bid, cid, cap])
                        .map_err(|e| e.to_string())?;
                }
            }
            tx.commit().map_err(|e| e.to_string())?;
            harden_wal_perms(&self.data_dir, &self.config.db_filename);
            pruned
        };
        self.note_deletes_and_maybe_vacuum(deleted_count as u64);
        Ok(())
    }

    pub fn list_messages(
        &self,
        account_key: &str,
        channel_id: &str,
        limit: i64,
    ) -> Result<Vec<CachedMessageDto>, String> {
        let (key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let cap = limit.clamp(1, DEFAULT_MAX_MESSAGES_PER_CONV);
        let aad_prefix = self.config.aad_prefix("msg");
        let reader = self.readers.checkout()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT message_id, ciphertext FROM cached_messages
                 WHERE account_key = ?1 AND channel_id = ?2
                 ORDER BY created_at DESC, message_id DESC
                 LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![blind_id, channel_id, cap], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            let (mid, ct) = item.map_err(|e| e.to_string())?;
            let aad = build_aad(&aad_prefix, &[&blind_id, channel_id, &mid]);
            let pt = open_sealed(&key, &aad, &ct)?;
            let dto: CachedMessageDto = serde_json::from_slice(&pt).map_err(|e| e.to_string())?;
            out.push(dto);
        }
        out.reverse(); // chronological order for UI display
        Ok(out)
    }

    pub fn delete_cached_message(
        &self,
        account_key: &str,
        channel_id: &str,
        message_id: &str,
    ) -> Result<(), String> {
        let (_key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        // ON DELETE CASCADE automatically cleans up matching rows in cached_message_tokens.
        let deleted = {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "SQLite writer lock poisoned".to_string())?;
            conn.execute(
                "DELETE FROM cached_messages WHERE account_key = ?1 AND channel_id = ?2 AND message_id = ?3",
                params![blind_id, channel_id, message_id],
            )
            .map_err(|e| e.to_string())?
        };
        self.note_deletes_and_maybe_vacuum(deleted as u64);
        Ok(())
    }

    /// Delete cached messages (and cascaded blind tokens) for any channels no longer
    /// present in `active_channel_ids` for `account_key`. Guards against empty lists so
    /// an offline sync error cannot wipe local history.
    pub fn prune_departed_channels(
        &self,
        account_key: &str,
        active_channel_ids: &[String],
    ) -> Result<usize, String> {
        let (_key, sk) = self.require_keys_owned()?;
        let blind_id = blind_account_id(&sk, account_key);
        let active: HashSet<String> = active_channel_ids
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        if active.is_empty() {
            return Ok(0);
        }
        let cached_cids: Vec<String> = {
            let reader = self.readers.checkout()?;
            let mut stmt = reader
                .prepare("SELECT DISTINCT channel_id FROM cached_messages WHERE account_key = ?1")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![blind_id], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
        };
        let departed: Vec<String> = cached_cids
            .into_iter()
            .filter(|cid| !active.contains(&cid.trim().to_ascii_lowercase()))
            .collect();
        if departed.is_empty() {
            return Ok(0);
        }
        let deleted = {
            let conn = self
                .writer
                .lock()
                .map_err(|_| "SQLite writer lock poisoned".to_string())?;
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            let mut count = 0usize;
            for cid in &departed {
                count += tx
                    .execute(
                        "DELETE FROM cached_messages WHERE account_key = ?1 AND channel_id = ?2",
                        params![blind_id, cid],
                    )
                    .map_err(|e| e.to_string())?;
            }
            tx.commit().map_err(|e| e.to_string())?;
            count
        };
        self.note_deletes_and_maybe_vacuum(deleted as u64);
        Ok(deleted)
    }

    fn lookup_indexed_candidates(
        &self,
        reader: &Connection,
        sk: &[u8; 32],
        blind_id: &str,
        channel_id: Option<&str>,
        query_tokens: &[String],
        max_candidates: usize,
    ) -> Result<Vec<(String, String, String, String)>, String> {
        if query_tokens.is_empty() {
            return Ok(Vec::new());
        }
        let mut sets: Vec<Vec<(String, String, String, String)>> = Vec::with_capacity(query_tokens.len());
        let cap = (max_candidates.saturating_mul(4)).clamp(100, 4000) as i64;
        for tok in query_tokens {
            let h = compute_token_hmac(sk, blind_id, tok);
            let rows: Vec<(String, String, String, String)> = if let Some(cid) = channel_id {
                let mut stmt = reader
                    .prepare_cached(
                        "SELECT DISTINCT account_key, channel_id, message_id, created_at
                         FROM cached_message_tokens
                         WHERE token_hmac = ?1 AND account_key = ?2 AND channel_id = ?3
                         ORDER BY created_at DESC
                         LIMIT ?4",
                    )
                    .map_err(|e| e.to_string())?;
                let collected = stmt
                    .query_map(params![h.as_slice(), blind_id, cid, cap], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                collected
            } else {
                let mut stmt = reader
                    .prepare_cached(
                        "SELECT DISTINCT account_key, channel_id, message_id, created_at
                         FROM cached_message_tokens
                         WHERE token_hmac = ?1 AND account_key = ?2
                         ORDER BY created_at DESC
                         LIMIT ?3",
                    )
                    .map_err(|e| e.to_string())?;
                let collected = stmt
                    .query_map(params![h.as_slice(), blind_id, cap], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                collected
            };
            if rows.is_empty() {
                return Ok(Vec::new());
            }
            sets.push(rows);
        }

        // Intersect all token posting lists while preserving newest-first ordering.
        let mut intersection: HashSet<(String, String, String)> = sets[0]
            .iter()
            .map(|(a, c, m, _)| (a.clone(), c.clone(), m.clone()))
            .collect();
        for other in &sets[1..] {
            let other_set: HashSet<(String, String, String)> = other
                .iter()
                .map(|(a, c, m, _)| (a.clone(), c.clone(), m.clone()))
                .collect();
            intersection.retain(|k| other_set.contains(k));
            if intersection.is_empty() {
                return Ok(Vec::new());
            }
        }
        let mut out: Vec<(String, String, String, String)> = sets[0]
            .iter()
            .filter(|(a, c, m, _)| intersection.contains(&(a.clone(), c.clone(), m.clone())))
            .cloned()
            .collect();
        out.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| b.2.cmp(&a.2)));
        Ok(out)
    }

    pub fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<SearchHitDto>, String> {
        self.search_messages_scoped(query, None, None, limit, None)
    }

    pub fn search_messages_scoped(
        &self,
        query: &str,
        account_key: Option<&str>,
        channel_id: Option<&str>,
        limit: usize,
        max_scan: Option<usize>,
    ) -> Result<Vec<SearchHitDto>, String> {
        let (key, sk) = self.require_keys_owned()?;
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        let max_hits = limit.clamp(1, 200);
        let idx_scan_cap = max_scan.unwrap_or(DEFAULT_SEARCH_MAX_SCAN_INDEXED).clamp(1, 5000);
        let fb_scan_cap = max_scan.unwrap_or(DEFAULT_SEARCH_MAX_SCAN_FALLBACK).clamp(1, 5000);
        let aad_prefix = self.config.aad_prefix("msg");
        let blind_filter = account_key.map(|ak| blind_account_id(&sk, ak));
        let reader = self.readers.checkout()?;

        let mut query_tokens: Vec<String> = Vec::new();
        for w in extract_word_runs(&needle) {
            if !query_tokens.contains(&w) {
                query_tokens.push(w);
                if query_tokens.len() >= 8 {
                    break;
                }
            }
        }

        let mut hits: Vec<SearchHitDto> = Vec::new();
        let mut seen_ids: HashSet<(String, String, String)> = HashSet::new();

        fn matches_query(m: &CachedMessageDto, needle: &str, query_tokens: &[String]) -> bool {
            let text_lc = m.search_text.to_lowercase();
            let author_lc = m.author_name.to_lowercase();
            if text_lc.contains(needle) || author_lc.contains(needle) {
                return true;
            }
            if query_tokens.len() > 1 {
                return query_tokens
                    .iter()
                    .all(|t| text_lc.contains(t) || author_lc.contains(t));
            }
            false
        }

        // 1. Indexed blind-token lookup (map >6-char query terms to 6-char prefix to match compact index)
        if !query_tokens.is_empty() {
            let index_tokens: Vec<String> = query_tokens
                .iter()
                .map(|w| {
                    if w.chars().count() > COMPACT_PREFIX_MAX_LEN {
                        w.chars().take(COMPACT_PREFIX_MAX_LEN).collect()
                    } else {
                        w.clone()
                    }
                })
                .collect();
            let accounts: Vec<String> = match blind_filter.as_deref() {
                Some(bid) => vec![bid.to_string()],
                None => {
                    let mut stmt = reader
                        .prepare("SELECT DISTINCT account_key FROM cached_messages")
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map([], |r| r.get::<_, String>(0))
                        .map_err(|e| e.to_string())?;
                    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
                }
            };
            let mut candidates: Vec<(String, String, String, String)> = Vec::new();
            for bid in accounts {
                let mut part = self.lookup_indexed_candidates(
                    &reader,
                    &sk,
                    &bid,
                    channel_id,
                    &index_tokens,
                    idx_scan_cap,
                )?;
                candidates.append(&mut part);
            }
            candidates.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| b.2.cmp(&a.2)));

            for (bid, cid, mid, _) in candidates.into_iter().take(idx_scan_cap) {
                if hits.len() >= max_hits {
                    break;
                }
                let ct_opt: Option<Vec<u8>> = reader
                    .query_row(
                        "SELECT ciphertext FROM cached_messages
                         WHERE account_key = ?1 AND channel_id = ?2 AND message_id = ?3",
                        params![bid, cid, mid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                if let Some(ct) = ct_opt {
                    let aad = build_aad(&aad_prefix, &[&bid, &cid, &mid]);
                    if let Ok(pt) = open_sealed(&key, &aad, &ct) {
                        if let Ok(m) = serde_json::from_slice::<CachedMessageDto>(&pt) {
                            if matches_query(&m, &needle, &query_tokens) {
                                let k = (m.account_key.clone(), m.channel_id.clone(), m.message_id.clone());
                                if seen_ids.insert(k) {
                                    let snippet: String = m.search_text.chars().take(120).collect();
                                    hits.push(SearchHitDto {
                                        account_key: m.account_key,
                                        channel_id: m.channel_id,
                                        message_id: m.message_id,
                                        author_name: m.author_name,
                                        created_at: m.created_at,
                                        snippet,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Bounded fallback scan for mid-word substrings, non-word queries, or fewer than `limit` hits
        if hits.len() < max_hits {
            let mut process_row = |bid: String, cid: String, mid: String, ct: Vec<u8>| -> bool {
                let aad = build_aad(&aad_prefix, &[&bid, &cid, &mid]);
                if let Ok(pt) = open_sealed(&key, &aad, &ct) {
                    if let Ok(m) = serde_json::from_slice::<CachedMessageDto>(&pt) {
                        let k = (m.account_key.clone(), m.channel_id.clone(), m.message_id.clone());
                        if seen_ids.contains(&k) {
                            return true;
                        }
                        if matches_query(&m, &needle, &query_tokens) {
                            seen_ids.insert(k);
                            let snippet: String = m.search_text.chars().take(120).collect();
                            hits.push(SearchHitDto {
                                account_key: m.account_key,
                                channel_id: m.channel_id,
                                message_id: m.message_id,
                                author_name: m.author_name,
                                created_at: m.created_at,
                                snippet,
                            });
                            if hits.len() >= max_hits {
                                return false;
                            }
                        }
                    }
                }
                true
            };

            let scan_limit = fb_scan_cap as i64;
            match (blind_filter.as_deref(), channel_id) {
                (Some(bid), Some(cid)) => {
                    let mut stmt = reader
                        .prepare_cached(
                            "SELECT account_key, channel_id, message_id, ciphertext
                             FROM cached_messages
                             WHERE account_key = ?1 AND channel_id = ?2
                             ORDER BY created_at DESC LIMIT ?3",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map(params![bid, cid, scan_limit], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                        .map_err(|e| e.to_string())?;
                    for item in rows {
                        let (a, c, m, ct) = item.map_err(|e| e.to_string())?;
                        if !process_row(a, c, m, ct) {
                            break;
                        }
                    }
                }
                (Some(bid), None) => {
                    let mut stmt = reader
                        .prepare_cached(
                            "SELECT account_key, channel_id, message_id, ciphertext
                             FROM cached_messages
                             WHERE account_key = ?1
                             ORDER BY created_at DESC LIMIT ?2",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map(params![bid, scan_limit], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                        .map_err(|e| e.to_string())?;
                    for item in rows {
                        let (a, c, m, ct) = item.map_err(|e| e.to_string())?;
                        if !process_row(a, c, m, ct) {
                            break;
                        }
                    }
                }
                (None, Some(cid)) => {
                    let mut stmt = reader
                        .prepare_cached(
                            "SELECT account_key, channel_id, message_id, ciphertext
                             FROM cached_messages
                             WHERE channel_id = ?1
                             ORDER BY created_at DESC LIMIT ?2",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map(params![cid, scan_limit], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                        .map_err(|e| e.to_string())?;
                    for item in rows {
                        let (a, c, m, ct) = item.map_err(|e| e.to_string())?;
                        if !process_row(a, c, m, ct) {
                            break;
                        }
                    }
                }
                (None, None) => {
                    let mut stmt = reader
                        .prepare_cached(
                            "SELECT account_key, channel_id, message_id, ciphertext
                             FROM cached_messages
                             ORDER BY created_at DESC LIMIT ?1",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map(params![scan_limit], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                        .map_err(|e| e.to_string())?;
                    for item in rows {
                        let (a, c, m, ct) = item.map_err(|e| e.to_string())?;
                        if !process_row(a, c, m, ct) {
                            break;
                        }
                    }
                }
            }
        }

        Ok(hits)
    }
}

pub fn init_store_for_app_with_config(
    app: &AppHandle,
    state: &StoreState,
    config: StoreConfig,
) -> Result<(), String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Failed resolving app_data_dir: {e}"))?;
    let inner = Arc::new(StoreInner::open_with_config(dir, true, config)?);
    *state.0.write().map_err(|_| "Store lock poisoned")? = Some(inner);
    Ok(())
}

pub fn init_store_for_app(app: &AppHandle, state: &StoreState) -> Result<(), String> {
    init_store_for_app_with_config(app, state, StoreConfig::pager())
}

fn clone_store_arc(store_arc: &Arc<RwLock<Option<Arc<StoreInner>>>>) -> Result<Arc<StoreInner>, String> {
    let guard = store_arc.read().map_err(|_| "Store lock poisoned")?;
    guard
        .as_ref()
        .cloned()
        .ok_or_else(|| "Store not initialized".to_string())
}

fn with_store_arc<T, F>(store_arc: &Arc<RwLock<Option<Arc<StoreInner>>>>, f: F) -> Result<T, String>
where
    F: FnOnce(&StoreInner) -> Result<T, String>,
{
    let inner = clone_store_arc(store_arc)?;
    f(&inner)
}

fn with_store<T, F>(state: &State<'_, StoreState>, f: F) -> Result<T, String>
where
    F: FnOnce(&StoreInner) -> Result<T, String>,
{
    with_store_arc(&state.0, f)
}

/// Best-effort encrypted preference read/write helpers for other core modules (e.g. updater).
pub(crate) fn try_get_preference_if_unlocked(state: &StoreState, pref_key: &str) -> Option<String> {
    let inner = clone_store_arc(&state.0).ok()?;
    inner.get_preference(pref_key).ok().flatten()
}

pub(crate) fn try_set_preference_if_unlocked(state: &StoreState, pref_key: &str, value_json: &str) {
    if let Ok(inner) = clone_store_arc(&state.0) {
        let _ = inner.set_preference(pref_key, value_json);
    }
}

#[tauri::command]
pub fn store_status(state: State<'_, StoreState>) -> Result<KeystoreStatusDto, String> {
    with_store(&state, |s| Ok(s.status()))
}

#[tauri::command]
pub async fn store_setup_passphrase(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    passphrase: String,
) -> Result<KeystoreStatusDto, String> {
    crate::require_main_window(&window)?;
    let pass = Zeroizing::new(passphrase);
    if pass.chars().count() < 8 {
        return Err("Master passphrase must be at least 8 characters".into());
    }
    let wrap_aad = with_store(&state, |s| {
        if s.is_initialized() {
            return Err(
                "Keystore is already initialized; use passphrase switch while unlocked".into(),
            );
        }
        Ok(s.config.aad_key_wrap())
    })?;
    // Derive Argon2id KEK outside the store mutex so read-only queries are never blocked.
    let (meta, mk) =
        tokio::task::spawn_blocking(move || -> Result<(KeystoreMeta, Zeroizing<[u8; 32]>), String> {
            let salt = random_bytes_vec(16)?;
            let kek = derive_local_kek(
                &pass,
                &salt,
                LOCAL_ARGON2_MEM_KIB,
                LOCAL_ARGON2_TIME,
                LOCAL_ARGON2_PAR,
            )?;
            let raw_mk = Zeroizing::new(random_bytes_vec(32)?);
            let mut mk = Zeroizing::new([0u8; 32]);
            mk.copy_from_slice(&raw_mk);
            let wrapped = seal(&kek, &wrap_aad, mk.as_ref())?;
            Ok((
                KeystoreMeta {
                    version: 1,
                    mode: UnlockMode::MasterPassphrase,
                    kdf_salt_b64: Some(B64.encode(&salt)),
                    kdf_memory_kib: LOCAL_ARGON2_MEM_KIB,
                    kdf_time_cost: LOCAL_ARGON2_TIME,
                    kdf_parallelism: LOCAL_ARGON2_PAR,
                    wrapped_master_key_b64: Some(B64.encode(&wrapped)),
                },
                mk,
            ))
        })
        .await
        .map_err(|e| format!("Keystore setup task failed: {e}"))??;

    with_store(&state, |s| {
        if s.is_initialized() {
            return Err(
                "Keystore is already initialized; use passphrase switch while unlocked".into(),
            );
        }
        {
            let mut k = s.keys.write().map_err(|_| "Keystore keys lock poisoned".to_string())?;
            k.meta = meta;
        }
        s.save_meta()?;
        s.set_unlocked_keys(mk)?;
        Ok(s.status())
    })
}

#[tauri::command]
pub async fn store_unlock_passphrase(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    passphrase: String,
) -> Result<KeystoreStatusDto, String> {
    crate::require_main_window(&window)?;
    let pass = Zeroizing::new(passphrase);
    let (meta_snapshot, wrap_aad) = with_store(&state, |s| {
        let k = s.keys.read().map_err(|_| "Keystore keys lock poisoned".to_string())?;
        if k.meta.mode != UnlockMode::MasterPassphrase {
            return Err("Keystore is not in master_passphrase mode".into());
        }
        Ok((k.meta.clone(), s.config.aad_key_wrap()))
    })?;

    // Derive Argon2id KEK & unwrap outside the store mutex.
    let mk = tokio::task::spawn_blocking(move || -> Result<Zeroizing<[u8; 32]>, String> {
        let salt_b64 = meta_snapshot
            .kdf_salt_b64
            .as_deref()
            .ok_or("Missing keystore salt")?;
        let wrapped_b64 = meta_snapshot
            .wrapped_master_key_b64
            .as_deref()
            .ok_or("Missing wrapped master key")?;
        let salt = B64.decode(salt_b64).map_err(|_| "Corrupt salt")?;
        let wrapped = B64
            .decode(wrapped_b64)
            .map_err(|_| "Corrupt wrapped master key")?;
        let kek = derive_local_kek(
            &pass,
            &salt,
            meta_snapshot.kdf_memory_kib,
            meta_snapshot.kdf_time_cost,
            meta_snapshot.kdf_parallelism,
        )?;
        let plain = open_sealed(&kek, &wrap_aad, &wrapped)
            .map_err(|_| "Invalid master passphrase".to_string())?;
        if plain.len() != 32 {
            return Err("Unwrapped master key length mismatch".into());
        }
        let mut mk = Zeroizing::new([0u8; 32]);
        mk.copy_from_slice(&plain);
        Ok(mk)
    })
    .await
    .map_err(|e| format!("Keystore unlock task failed: {e}"))??;

    with_store(&state, |s| {
        s.set_unlocked_keys(mk)?;
        Ok(s.status())
    })
}

#[tauri::command]
pub async fn store_switch_to_passphrase(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    passphrase: String,
) -> Result<KeystoreStatusDto, String> {
    crate::require_main_window(&window)?;
    let pass = Zeroizing::new(passphrase);
    if pass.chars().count() < 8 {
        return Err("Master passphrase must be at least 8 characters".into());
    }
    let (mk_copy, wrap_aad) = with_store(&state, |s| {
        Ok((s.require_key_owned()?, s.config.aad_key_wrap()))
    })?;

    let (meta, mk_back) =
        tokio::task::spawn_blocking(move || -> Result<(KeystoreMeta, Zeroizing<[u8; 32]>), String> {
            let salt = random_bytes_vec(16)?;
            let kek = derive_local_kek(
                &pass,
                &salt,
                LOCAL_ARGON2_MEM_KIB,
                LOCAL_ARGON2_TIME,
                LOCAL_ARGON2_PAR,
            )?;
            let wrapped = seal(&kek, &wrap_aad, mk_copy.as_ref())?;
            Ok((
                KeystoreMeta {
                    version: 1,
                    mode: UnlockMode::MasterPassphrase,
                    kdf_salt_b64: Some(B64.encode(&salt)),
                    kdf_memory_kib: LOCAL_ARGON2_MEM_KIB,
                    kdf_time_cost: LOCAL_ARGON2_TIME,
                    kdf_parallelism: LOCAL_ARGON2_PAR,
                    wrapped_master_key_b64: Some(B64.encode(&wrapped)),
                },
                mk_copy,
            ))
        })
        .await
        .map_err(|e| format!("Keystore rewrap task failed: {e}"))??;

    with_store(&state, |s| {
        {
            let mut k = s.keys.write().map_err(|_| "Keystore keys lock poisoned".to_string())?;
            k.meta = meta;
        }
        s.save_meta()?;
        if s.use_os_keyring {
            keyring_delete(&s.config.keyring_service);
        }
        s.set_unlocked_keys(mk_back)?;
        Ok(s.status())
    })
}

#[tauri::command]
pub async fn store_switch_to_os_keyring(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
) -> Result<KeystoreStatusDto, String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || with_store_arc(&store_arc, |s| s.switch_to_os_keyring()))
        .await
        .map_err(|e| format!("Store keyring switch task failed: {e}"))?
}

#[tauri::command]
pub async fn store_lock(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    handles: State<'_, KeyHandleRegistry>,
    paths: State<'_, ApprovedFilePathsState>,
    p2p: State<'_, P2pStreamState>,
) -> Result<KeystoreStatusDto, String> {
    crate::require_main_window(&window)?;
    handles.clear_all();
    paths.clear_all();
    p2p.clear_all();
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || with_store_arc(&store_arc, |s| Ok(s.lock())))
        .await
        .map_err(|e| format!("Store lock task failed: {e}"))?
}

#[tauri::command]
pub async fn store_upsert_account(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    handles: State<'_, KeyHandleRegistry>,
    account_key: String,
    server_url: String,
    username: String,
    enabled: bool,
    payload_json: String,
    preserve_granular: Option<bool>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    let reg = handles.inner().clone();
    let preserve = preserve_granular.unwrap_or(false);
    tokio::task::spawn_blocking(move || {
        // Resolve any CFKHv1 opaque key handles back to real keys inside Zeroizing buffer before sealing.
        let unsealed = reg.unseal_account_payload_json(&payload_json)?;
        with_store_arc(&store_arc, |s| {
            s.upsert_account_with_options(
                &account_key,
                &server_url,
                &username,
                enabled,
                &unsealed,
                preserve,
            )
        })
    })
    .await
    .map_err(|e| format!("Store upsert account task failed: {e}"))?
}

#[tauri::command]
pub async fn store_upsert_dm_ratchet(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    handles: State<'_, KeyHandleRegistry>,
    account_key: String,
    dm_id: String,
    state_json: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let unsealed = reg.unseal_dm_ratchet_state_json(&state_json)?;
        with_store_arc(&store_arc, |s| {
            s.upsert_dm_ratchet(&account_key, &dm_id, &unsealed)
        })
    })
    .await
    .map_err(|e| format!("Store upsert DM ratchet task failed: {e}"))?
}

#[tauri::command]
pub async fn store_delete_dm_ratchet(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    account_key: String,
    dm_id: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.delete_dm_ratchet(&account_key, &dm_id))
    })
    .await
    .map_err(|e| format!("Store delete DM ratchet task failed: {e}"))?
}

#[tauri::command]
pub async fn store_upsert_channel_cek(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    handles: State<'_, KeyHandleRegistry>,
    account_key: String,
    channel_id: String,
    epoch: i64,
    cek_b64: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let unsealed = reg.unseal_cek_b64(&cek_b64)?;
        with_store_arc(&store_arc, |s| {
            s.upsert_channel_cek(&account_key, &channel_id, epoch, &unsealed)
        })
    })
    .await
    .map_err(|e| format!("Store upsert channel CEK task failed: {e}"))?
}

#[tauri::command]
pub async fn store_upsert_treekem_state(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    handles: State<'_, KeyHandleRegistry>,
    account_key: String,
    channel_id: String,
    state_json: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let unsealed = reg.unseal_treekem_state_json(&state_json)?;
        with_store_arc(&store_arc, |s| {
            s.upsert_treekem_state(&account_key, &channel_id, &unsealed)
        })
    })
    .await
    .map_err(|e| format!("Store upsert TreeKEM task failed: {e}"))?
}

#[tauri::command]
pub async fn store_delete_treekem_state(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    account_key: String,
    channel_id: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.delete_treekem_state(&account_key, &channel_id))
    })
    .await
    .map_err(|e| format!("Store delete TreeKEM task failed: {e}"))?
}

#[tauri::command]
pub async fn store_list_accounts(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
) -> Result<Vec<AccountSummaryDto>, String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || with_store_arc(&store_arc, |s| s.list_accounts()))
        .await
        .map_err(|e| format!("Store list accounts task failed: {e}"))?
}

/// Decrypt accounts in Rust, register private/CEK keys inside `KeyHandleRegistry`, and return
/// only 24-byte `CFKHv1` opaque handles inside `payload_json` so raw keys never enter V8 heap.
#[tauri::command]
pub async fn store_list_accounts_sealed(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    handles: State<'_, KeyHandleRegistry>,
) -> Result<Vec<AccountSummaryDto>, String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        let mut rows = with_store_arc(&store_arc, |s| s.list_accounts())?;
        for row in &mut rows {
            let sealed = reg.seal_account_payload_json(&row.payload_json)?;
            row.payload_json = sealed;
        }
        Ok(rows)
    })
    .await
    .map_err(|e| format!("Store list sealed accounts task failed: {e}"))?
}

#[tauri::command]
pub async fn store_delete_account(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    account_key: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.delete_account(&account_key))
    })
    .await
    .map_err(|e| format!("Store delete account task failed: {e}"))?
}

#[tauri::command]
pub async fn store_get_pin(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    pin_key: String,
) -> Result<Option<String>, String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || with_store_arc(&store_arc, |s| s.get_pin(&pin_key)))
        .await
        .map_err(|e| format!("Store get pin task failed: {e}"))?
}

#[tauri::command]
pub async fn store_set_pin(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    pin_key: String,
    fingerprint: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.set_pin(&pin_key, &fingerprint))
    })
    .await
    .map_err(|e| format!("Store set pin task failed: {e}"))?
}

#[tauri::command]
pub async fn store_delete_pin(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    pin_key: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || with_store_arc(&store_arc, |s| s.delete_pin(&pin_key)))
        .await
        .map_err(|e| format!("Store delete pin task failed: {e}"))?
}

#[tauri::command]
pub async fn store_list_pins(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
) -> Result<HashMap<String, String>, String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || with_store_arc(&store_arc, |s| s.list_pins()))
        .await
        .map_err(|e| format!("Store list pins task failed: {e}"))?
}

#[tauri::command]
pub async fn store_upsert_meta_contact(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    id: String,
    payload_json: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.upsert_meta_contact(&id, &payload_json))
    })
    .await
    .map_err(|e| format!("Store upsert meta contact task failed: {e}"))?
}

#[tauri::command]
pub async fn store_list_meta_contacts(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
) -> Result<Vec<MetaContactDto>, String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || with_store_arc(&store_arc, |s| s.list_meta_contacts()))
        .await
        .map_err(|e| format!("Store list meta contacts task failed: {e}"))?
}

#[tauri::command]
pub async fn store_delete_meta_contact(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    id: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.delete_meta_contact(&id))
    })
    .await
    .map_err(|e| format!("Store delete meta contact task failed: {e}"))?
}

#[tauri::command]
pub async fn store_get_preference(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    pref_key: String,
) -> Result<Option<String>, String> {
    authorize_preference_read(window.label(), &pref_key)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.get_preference(&pref_key))
    })
    .await
    .map_err(|e| format!("Store get preference task failed: {e}"))?
}

#[tauri::command]
pub async fn store_set_preference(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    pref_key: String,
    value_json: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.set_preference(&pref_key, &value_json))
    })
    .await
    .map_err(|e| format!("Store set preference task failed: {e}"))?
}

#[tauri::command]
pub async fn store_upsert_messages(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    messages: Vec<CachedMessageDto>,
    max_per_conv: Option<i64>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.upsert_messages(&messages, max_per_conv))
    })
    .await
    .map_err(|e| format!("Store upsert task failed: {e}"))?
}

#[tauri::command]
pub async fn store_list_messages(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    scope: State<'_, PopoutScopeState>,
    account_key: String,
    channel_id: String,
    limit: i64,
) -> Result<Vec<CachedMessageDto>, String> {
    authorize_message_list(window.label(), &scope, &account_key, &channel_id)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| s.list_messages(&account_key, &channel_id, limit))
    })
    .await
    .map_err(|e| format!("Store list task failed: {e}"))?
}

#[tauri::command]
pub async fn store_delete_cached_message(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    account_key: String,
    channel_id: String,
    message_id: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| {
            s.delete_cached_message(&account_key, &channel_id, &message_id)
        })
    })
    .await
    .map_err(|e| format!("Store delete message task failed: {e}"))?
}

#[tauri::command]
pub async fn store_prune_channels(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    account_key: String,
    active_channel_ids: Vec<String>,
) -> Result<usize, String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| {
            s.prune_departed_channels(&account_key, &active_channel_ids)
        })
    })
    .await
    .map_err(|e| format!("Store prune channels task failed: {e}"))?
}

#[tauri::command]
pub async fn store_search_messages(
    window: tauri::WebviewWindow,
    state: State<'_, StoreState>,
    query: String,
    account_key: Option<String>,
    channel_id: Option<String>,
    limit: Option<usize>,
    max_scan: Option<usize>,
) -> Result<Vec<SearchHitDto>, String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    tokio::task::spawn_blocking(move || {
        with_store_arc(&store_arc, |s| {
            s.search_messages_scoped(
                &query,
                account_key.as_deref(),
                channel_id.as_deref(),
                limit.unwrap_or(50),
                max_scan,
            )
        })
    })
    .await
    .map_err(|e| format!("Store search task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "campfire_core_store_{name}_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn make_msg(ak: &str, cid: &str, mid: &str, created_at: &str, text: &str, author: &str) -> CachedMessageDto {
        CachedMessageDto {
            account_key: ak.into(),
            channel_id: cid.into(),
            message_id: mid.into(),
            author_id: "u1".into(),
            author_name: author.into(),
            epoch: 1,
            created_at: created_at.into(),
            edited_at: None,
            reply_to_id: None,
            message_type: "text".into(),
            body_json: format!("{{\"body\":\"{mid}\"}}"),
            search_text: text.into(),
            verified: true,
        }
    }

    #[test]
    fn store_config_preserves_pager_aad_strings() {
        let pager = StoreConfig::pager();
        assert_eq!(pager.aad_prefix("account"), b"campfire-pager-account-v1|");
        assert_eq!(pager.aad_prefix("pin"), b"campfire-pager-pin-v1|");
        assert_eq!(pager.aad_prefix("meta"), b"campfire-pager-meta-v1|");
        assert_eq!(pager.aad_prefix("msg"), b"campfire-pager-msg-v1|");
        assert_eq!(pager.aad_key_wrap(), b"campfire-pager-master-wrap-v1");

        let desktop = StoreConfig::desktop();
        assert_eq!(desktop.db_filename, "desktop.db");
        assert_eq!(desktop.keyring_service, "org.campfire.desktop");
        assert_eq!(desktop.aad_prefix("msg"), b"campfire-desktop-msg-v1|");
    }

    #[test]
    fn passphrase_lifecycle_locks_and_fails_closed() {
        let dir = temp_dir("passphrase");
        let s = StoreInner::open(dir.clone(), false).unwrap();
        assert!(!s.status().initialized);
        assert!(!s.status().unlocked);
        assert!(s.list_accounts().is_err());

        assert!(s.setup_passphrase("short").is_err());
        let st = s.setup_passphrase("correct horse battery staple").unwrap();
        assert!(st.initialized && st.unlocked && st.mode == UnlockMode::MasterPassphrase);

        s.upsert_account(
            "https://fam.example|alice",
            "https://fam.example",
            "alice",
            true,
            "{\"secret\":\"pq-key\"}",
        )
        .unwrap();
        s.set_pin("server:https://fam.example", "abc123").unwrap();
        s.upsert_meta_contact("mc1", "{\"name\":\"Dave\",\"members\":[\"a\",\"b\"]}")
            .unwrap();

        let locked = s.lock();
        assert!(!locked.unlocked);
        assert!(s.keys.read().unwrap().search_key.is_none());
        assert!(s.list_accounts().is_err());

        drop(s);
        let s2 = StoreInner::open(dir.clone(), false).unwrap();
        assert!(s2.unlock_passphrase("wrong password").is_err());
        assert!(!s2.status().unlocked);

        let st2 = s2.unlock_passphrase("correct horse battery staple").unwrap();
        assert!(st2.unlocked);
        let accts = s2.list_accounts().unwrap();
        assert_eq!(accts.len(), 1);
        assert_eq!(accts[0].payload_json, "{\"secret\":\"pq-key\"}");
        assert_eq!(
            s2.get_pin("server:https://fam.example").unwrap().as_deref(),
            Some("abc123")
        );
        assert_eq!(s2.list_meta_contacts().unwrap().len(), 1);

        drop(s2);

        let needle = b"pq-key";
        for fname in ["pager.db", "pager.db-wal"] {
            let p = dir.join(fname);
            if p.exists() {
                let raw_bytes = fs::read(&p).unwrap();
                assert!(!raw_bytes.windows(needle.len()).any(|w| w == needle));
            }
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn message_cache_enforces_rolling_500_cap_and_prunes_tokens() {
        let dir = temp_dir("msgs");
        let s = StoreInner::open(dir.clone(), false).unwrap();
        s.setup_passphrase("very-strong-test-pass").unwrap();

        let mut batch = Vec::new();
        for i in 0..520 {
            let text = if i == 5 {
                "evicted antique compass needle".to_string()
            } else if i == 515 {
                "secret campfire marshmallow recipe".to_string()
            } else {
                format!("hello {i}")
            };
            batch.push(make_msg(
                "https://fam.example|alice",
                "dm-1",
                &format!("m-{i:04}"),
                &format!("2026-12-27T12:{:02}:{:02}Z", i / 60, i % 60),
                &text,
                "Alice",
            ));
        }
        s.upsert_messages(&batch, Some(500)).unwrap();
        let fetched = s
            .list_messages("https://fam.example|alice", "dm-1", 500)
            .unwrap();
        assert_eq!(fetched.len(), 500);
        assert_eq!(fetched.first().unwrap().message_id, "m-0020");
        assert_eq!(fetched.last().unwrap().message_id, "m-0519");

        // Retained message found via index.
        let hits = s.search_messages("marshmallow", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message_id, "m-0515");

        // Evicted message's blind tokens were pruned too.
        let evicted_tok_count: i64 = s
            .writer
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM cached_message_tokens WHERE message_id = 'm-0005'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(evicted_tok_count, 0);

        // Delete removes tokens too.
        s.delete_cached_message("https://fam.example|alice", "dm-1", "m-0515")
            .unwrap();
        assert!(s.search_messages("marshmallow", 10).unwrap().is_empty());
        let del_tok_count: i64 = s
            .writer
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM cached_message_tokens WHERE message_id = 'm-0515'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(del_tok_count, 0);

        drop(s);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn blind_token_index_supports_1200_msgs_prefix_multiword_scoping_fallback_and_zero_plaintext() {
        let dir = temp_dir("blind_idx");
        let cfg = StoreConfig::desktop();
        let db_name = cfg.db_filename.clone();
        let s = StoreInner::open_with_config(dir.clone(), false, cfg).unwrap();
        s.setup_passphrase("correct horse battery staple").unwrap();

        let ak1 = "https://one.example|alice";
        let ak2 = "https://two.example|bob";

        // Insert 1,200 messages across two accounts and two channels.
        let mut msgs = Vec::with_capacity(1200);
        for i in 0..1200 {
            let (ak, cid, author) = if i < 600 {
                (ak1, if i % 2 == 0 { "ch-a" } else { "ch-b" }, "Alice")
            } else {
                (ak2, "ch-a", "Bob")
            };
            let text = match i {
                42 => "postquantum lattice rendezvous midnight".to_string(),
                104 => "postquantum marshmallow breakfast".to_string(),
                912 => "postquantum lattice lighthouse".to_string(),
                _ => format!("ordinary chatter packet number {i}"),
            };
            msgs.push(make_msg(
                ak,
                cid,
                &format!("m-{i:04}"),
                &format!("2026-12-28T{:02}:{:02}:{:02}Z", i / 3600, (i / 60) % 60, i % 60),
                &text,
                author,
            ));
        }
        // Upsert in two chunks of 600 with cap=1000 so all 1200 rows remain stored.
        s.upsert_messages(&msgs[..600], Some(1000)).unwrap();
        s.upsert_messages(&msgs[600..], Some(1000)).unwrap();

        // Prefix + multi-word AND query across all accounts.
        let hits = s.search_messages_scoped("postquan latti", None, None, 10, Some(50)).unwrap();
        assert_eq!(hits.len(), 2);
        let ids: HashSet<&str> = hits.iter().map(|h| h.message_id.as_str()).collect();
        assert!(ids.contains("m-0042"));
        assert!(ids.contains("m-0912"));

        // Account scoping.
        let ak1_hits = s
            .search_messages_scoped("postquantum lattice", Some(ak1), None, 10, Some(50))
            .unwrap();
        assert_eq!(ak1_hits.len(), 1);
        assert_eq!(ak1_hits[0].message_id, "m-0042");

        // Channel scoping.
        let ch_b_hits = s
            .search_messages_scoped("postquantum", Some(ak1), Some("ch-b"), 10, Some(50))
            .unwrap();
        assert!(ch_b_hits.is_empty());

        // Mid-word substring via bounded fallback scan.
        let mid_hits = s
            .search_messages_scoped("shmallo", Some(ak1), None, 10, Some(1000))
            .unwrap();
        assert_eq!(mid_hits.len(), 1);
        assert_eq!(mid_hits[0].message_id, "m-0104");

        // Backfill test: wipe tokens table, re-unlock, confirm tokens are restored.
        s.writer
            .lock()
            .unwrap()
            .execute("DELETE FROM cached_message_tokens", [])
            .unwrap();
        s.lock();
        s.unlock_passphrase("correct horse battery staple").unwrap();
        let after_backfill = s
            .search_messages_scoped("rendezvous", Some(ak1), None, 10, Some(50))
            .unwrap();
        assert_eq!(after_backfill.len(), 1);
        assert_eq!(after_backfill[0].message_id, "m-0042");

        // Delete account removes its tokens.
        let sk_copy = *s.keys.read().unwrap().search_key.as_deref().unwrap();
        let ak2_blind = blind_account_id(&sk_copy, ak2);
        s.delete_account(ak2).unwrap();
        let ak2_toks: i64 = s
            .writer
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM cached_message_tokens WHERE account_key = ?1",
                params![ak2_blind],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ak2_toks, 0);

        drop(s);

        // Zero-plaintext-on-disk verification across .db and -wal files.
        for secret_word in [b"postquantum".as_slice(), b"rendezvous".as_slice(), b"marshmallow".as_slice(), b"lighthouse".as_slice()] {
            for fname in [db_name.as_str(), &format!("{db_name}-wal")] {
                let p = dir.join(fname);
                if p.exists() {
                    let raw_bytes = fs::read(&p).unwrap();
                    assert!(
                        !raw_bytes.windows(secret_word.len()).any(|w| w == secret_word),
                        "plaintext word leaked in {fname}"
                    );
                }
            }
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn enforces_private_unix_permissions_on_dir_db_meta_and_wal() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perms");
        let s = StoreInner::open(dir.clone(), false).unwrap();
        s.setup_passphrase("correct horse battery staple").unwrap();
        s.upsert_account(
            "https://fam.example|alice",
            "https://fam.example",
            "alice",
            true,
            "{}",
        )
        .unwrap();

        let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "data_dir must be 0700");

        for fname in ["pager.db", META_FILENAME, "pager.db-wal", "pager.db-shm"] {
            let p = dir.join(fname);
            if p.exists() {
                let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode & 0o077,
                    0,
                    "{fname} must not be group/world accessible (got {mode:o})"
                );
            }
        }
        drop(s);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn derive_local_kek_clamps_out_of_bounds_params() {
        let salt = b"0123456789abcdef";
        // Too-low params should clamp to safe minimums (65536 KiB, t=3, p=1) and match explicit minimums.
        let clamped = derive_local_kek("passphrase-1", salt, 1, 1, 0).unwrap();
        let explicit_min = derive_local_kek("passphrase-1", salt, 65_536, 3, 1).unwrap();
        assert_eq!(*clamped, *explicit_min);
    }

    #[test]
    fn popout_scope_register_authorize_mismatch_and_unregister() {
        let scope = PopoutScopeState::default();
        assert_eq!(scope.get("popout-1"), None);
        assert!(!scope.authorize("popout-1", "acc-1", "ch-1"));

        scope.register("popout-1".into(), "acc-1".into(), "ch-1".into());
        assert_eq!(
            scope.get("popout-1"),
            Some(("acc-1".to_string(), "ch-1".to_string()))
        );
        assert!(scope.authorize("popout-1", "acc-1", "ch-1"));

        // Cross-account and cross-channel mismatches must be rejected.
        assert!(!scope.authorize("popout-1", "acc-2", "ch-1"));
        assert!(!scope.authorize("popout-1", "acc-1", "ch-2"));
        assert!(!scope.authorize("popout-2", "acc-1", "ch-1"));

        // Main window always passes message list and preference checks.
        assert!(authorize_message_list("main", &scope, "acc-2", "ch-2").is_ok());
        assert!(authorize_preference_read("main", "anything_else").is_ok());

        // Pop-out window checks enforce registered scope and preference allowlist.
        assert!(authorize_message_list("popout-1", &scope, "acc-1", "ch-1").is_ok());
        assert_eq!(
            authorize_message_list("popout-1", &scope, "acc-2", "ch-1").unwrap_err(),
            "Command restricted to authorized window scope"
        );
        assert!(authorize_preference_read("popout-1", "preferences").is_ok());
        assert!(authorize_preference_read("popout-1", "pager_prefs_v1").is_ok());
        assert!(authorize_preference_read("popout-1", "desktop_prefs_v1").is_ok());
        assert_eq!(
            authorize_preference_read("popout-1", "arbitrary_key").unwrap_err(),
            "Command restricted to main window"
        );

        scope.unregister("popout-1");
        assert_eq!(scope.get("popout-1"), None);
        assert!(!scope.authorize("popout-1", "acc-1", "ch-1"));
        assert_eq!(
            authorize_message_list("popout-1", &scope, "acc-1", "ch-1").unwrap_err(),
            "Command restricted to authorized window scope"
        );
    }

    #[test]
    fn popout_scope_entries_route_by_kind_and_streamer_identity() {
        let scope = PopoutScopeState::default();

        // Backwards-compatible register defaults kind to "chat" and streamer_identity to None.
        scope.register("chat-1".into(), "acc-1".into(), "ch-1".into());
        assert_eq!(
            scope.get_entry("chat-1"),
            Some(PopoutScopeEntry {
                account_key: "acc-1".into(),
                channel_id: "ch-1".into(),
                kind: "chat".into(),
                streamer_identity: None,
            })
        );

        scope.register_entry(
            "stream-alice".into(),
            PopoutScopeEntry {
                account_key: "acc-1".into(),
                channel_id: "ch-1".into(),
                kind: "stream".into(),
                streamer_identity: Some("alice".into()),
            },
        );
        scope.register_entry(
            "stream-bob".into(),
            PopoutScopeEntry {
                account_key: "acc-1".into(),
                channel_id: "ch-1".into(),
                kind: "stream".into(),
                streamer_identity: Some("bob".into()),
            },
        );
        scope.register_entry(
            "stream-other-ch".into(),
            PopoutScopeEntry {
                account_key: "acc-1".into(),
                channel_id: "ch-2".into(),
                kind: "stream".into(),
                streamer_identity: Some("alice".into()),
            },
        );
        scope.register_entry(
            "stream-other-acc".into(),
            PopoutScopeEntry {
                account_key: "acc-2".into(),
                channel_id: "ch-1".into(),
                kind: "stream".into(),
                streamer_identity: Some("alice".into()),
            },
        );

        assert_eq!(
            scope.labels_for_scope("acc-1", "ch-1", Some("chat"), None),
            vec!["chat-1".to_string()]
        );
        assert_eq!(
            scope.labels_for_scope("acc-1", "ch-1", Some("stream"), None),
            vec!["stream-alice".to_string(), "stream-bob".to_string()]
        );
        assert_eq!(
            scope.labels_for_scope("acc-1", "ch-1", Some("stream"), Some("alice")),
            vec!["stream-alice".to_string()]
        );
        assert_eq!(
            scope.labels_for_scope("acc-1", "ch-1", Some("stream"), Some("bob")),
            vec!["stream-bob".to_string()]
        );
        assert!(scope
            .labels_for_scope("acc-1", "ch-1", Some("chat"), Some("alice"))
            .is_empty());
        assert_eq!(
            scope.labels_for_scope("acc-1", "ch-1", None, None),
            vec![
                "chat-1".to_string(),
                "stream-alice".to_string(),
                "stream-bob".to_string(),
            ]
        );
        assert_eq!(
            scope.labels_for_scope("acc-1", "ch-1", None, Some("alice")),
            vec!["stream-alice".to_string()]
        );

        scope.unregister("stream-alice");
        assert!(scope
            .labels_for_scope("acc-1", "ch-1", Some("stream"), Some("alice"))
            .is_empty());

        let mut remaining = scope.all_labels();
        remaining.sort();
        assert_eq!(
            remaining,
            vec![
                "chat-1".to_string(),
                "stream-bob".to_string(),
                "stream-other-acc".to_string(),
                "stream-other-ch".to_string(),
            ]
        );
        scope.clear();
        assert!(scope.all_labels().is_empty());
    }

    #[test]
    fn preferences_encrypted_at_rest_zero_plaintext() {
        let dir = temp_dir("prefs_enc");
        let s = StoreInner::open(dir.clone(), false).unwrap();
        assert!(s.set_preference("pager_prefs_v1", "{}").is_err());

        s.setup_passphrase("correct horse battery staple").unwrap();
        let pref_json = serde_json::json!({
            "server_url": "https://secret-server.test",
            "username": "alice",
            "peer_id": "peer-uuid-1234",
            "steam_activity_hidden_app_ids": [440, 730]
        })
        .to_string();
        s.set_preference("pager_prefs_v1", &pref_json).unwrap();

        let stored_raw: String = s
            .writer
            .lock()
            .unwrap()
            .query_row(
                "SELECT value_json FROM preferences WHERE pref_key = 'pager_prefs_v1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(stored_raw.starts_with(PREF_ENC_PREFIX));

        s.lock();
        assert!(s.get_preference("pager_prefs_v1").is_err());
        drop(s);

        for needle in [
            b"https://secret-server.test".as_slice(),
            b"secret-server.test".as_slice(),
            b"alice".as_slice(),
            b"peer-uuid-1234".as_slice(),
            b"steam_activity_hidden_app_ids".as_slice(),
        ] {
            for fname in ["pager.db", "pager.db-wal"] {
                let p = dir.join(fname);
                if p.exists() {
                    let raw_bytes = fs::read(&p).unwrap();
                    assert!(
                        !raw_bytes.windows(needle.len()).any(|w| w == needle),
                        "plaintext preference leaked in {fname}: {}",
                        String::from_utf8_lossy(needle)
                    );
                }
            }
        }

        let s2 = StoreInner::open(dir.clone(), false).unwrap();
        s2.unlock_passphrase("correct horse battery staple").unwrap();
        assert_eq!(
            s2.get_preference("pager_prefs_v1").unwrap().as_deref(),
            Some(pref_json.as_str())
        );

        // Legacy plaintext preference rows continue to read cleanly while unlocked or locked,
        // and auto-migrate to enc:v1: on next write.
        let legacy_val = r#"{"theme":"amber"}"#;
        s2.writer
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO preferences (pref_key, value_json) VALUES ('legacy_pref', ?1)",
                params![legacy_val],
            )
            .unwrap();
        s2.lock();
        assert_eq!(
            s2.get_preference("legacy_pref").unwrap().as_deref(),
            Some(legacy_val)
        );
        s2.unlock_passphrase("correct horse battery staple").unwrap();
        s2.set_preference("legacy_pref", legacy_val).unwrap();
        let migrated: String = s2
            .writer
            .lock()
            .unwrap()
            .query_row(
                "SELECT value_json FROM preferences WHERE pref_key = 'legacy_pref'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(migrated.starts_with(PREF_ENC_PREFIX));
        assert_eq!(
            s2.get_preference("legacy_pref").unwrap().as_deref(),
            Some(legacy_val)
        );

        drop(s2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn setup_passphrase_rejects_already_initialized_store() {
        let dir = temp_dir("setup_guard");
        let s = StoreInner::open(dir.clone(), false).unwrap();
        s.setup_passphrase("first-strong-pass").unwrap();
        s.set_pin("server:https://a.example", "fp-original")
            .unwrap();

        // Must reject while unlocked.
        assert!(s.setup_passphrase("attacker-new-pass").is_err());

        // Must also reject while locked (must not overwrite keystore_meta.json).
        s.lock();
        assert!(s.setup_passphrase("attacker-new-pass").is_err());

        // Original passphrase still unlocks and preserves persisted data.
        s.unlock_passphrase("first-strong-pass").unwrap();
        assert_eq!(
            s.get_pin("server:https://a.example").unwrap().as_deref(),
            Some("fp-original")
        );

        drop(s);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn delete_pin_removes_persisted_pin() {
        let dir = temp_dir("del_pin");
        let s = StoreInner::open(dir.clone(), false).unwrap();
        s.setup_passphrase("correct horse battery staple").unwrap();
        s.set_pin("server:https://one.example", "fp-1").unwrap();
        s.set_pin("server:https://two.example", "fp-2").unwrap();

        s.delete_pin("server:https://one.example").unwrap();
        assert_eq!(s.get_pin("server:https://one.example").unwrap(), None);
        assert_eq!(
            s.get_pin("server:https://two.example").unwrap().as_deref(),
            Some("fp-2")
        );

        s.lock();
        assert!(s.delete_pin("server:https://two.example").is_err());

        drop(s);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn token_index_cascade_migration_prune_and_compact_prefix_recall() {
        let dir = temp_dir("cascade_prune");
        let db_path = dir.join("pager.db");
        fs::create_dir_all(&dir).unwrap();
        // Seed a legacy DB without ON DELETE CASCADE on cached_message_tokens.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "
                CREATE TABLE cached_messages (
                    account_key TEXT NOT NULL,
                    channel_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    ciphertext BLOB NOT NULL,
                    PRIMARY KEY (account_key, channel_id, message_id)
                );
                CREATE TABLE cached_message_tokens (
                    account_key TEXT NOT NULL,
                    channel_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    token_hmac BLOB NOT NULL,
                    created_at TEXT NOT NULL
                );
                ",
            )
            .unwrap();
        }
        let s = StoreInner::open(dir.clone(), false).unwrap();
        s.setup_passphrase("correct horse battery staple").unwrap();
        // Confirm schema migrated to include ON DELETE CASCADE.
        let sql: String = s
            .writer
            .lock()
            .unwrap()
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='cached_message_tokens'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(sql.to_ascii_uppercase().contains("ON DELETE CASCADE"));

        // Verify compact prefix tokens (cap 128, prefix lengths 3..=6).
        let toks = tokenize_for_index("cryptographic", "alice");
        assert!(toks.contains(&"cryptographic".to_string()));
        assert!(toks.contains(&"cry".to_string()));
        assert!(toks.contains(&"crypto".to_string()));
        assert!(!toks.contains(&"cryptog".to_string()));
        assert!(!toks.contains(&"cryptogr".to_string()));

        // Insert messages across two channels and verify >6-char prefix search recall.
        let m1 = make_msg("acc1", "ch-keep", "m1", "2026-12-28T00:00:01Z", "cryptographic handshake", "alice");
        let m2 = make_msg("acc1", "ch-drop", "m2", "2026-12-28T00:00:02Z", "departed channel secret", "bob");
        s.upsert_messages(&[m1, m2], Some(500)).unwrap();

        let hits = s.search_messages_scoped("cryptogra", Some("acc1"), None, 10, None).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].message_id, "m1");

        // Deleting a message cascades to cached_message_tokens.
        let before_drop: i64 = s
            .writer
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM cached_message_tokens WHERE channel_id = 'ch-drop'", [], |r| r.get(0))
            .unwrap();
        assert!(before_drop > 0);
        assert_eq!(s.prune_departed_channels("acc1", &[]).unwrap(), 0); // safety guard
        assert_eq!(s.prune_departed_channels("acc1", &["ch-keep".to_string()]).unwrap(), 1);
        let after_drop: i64 = s
            .writer
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM cached_message_tokens WHERE channel_id = 'ch-drop'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after_drop, 0);
        let kept: i64 = s
            .writer
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM cached_messages WHERE channel_id = 'ch-keep'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, 1);

        drop(s);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_plaintext_metadata_migrates_to_blinded_zero_plaintext_on_disk() {
        let dir = temp_dir("blind_migrate");
        let cfg = StoreConfig::desktop();
        let db_name = cfg.db_filename.clone();
        let db_path = dir.join(&db_name);

        // Initialize store & passphrase first, then inject legacy v0 plaintext rows with user_version=0.
        let s = StoreInner::open_with_config(dir.clone(), false, cfg.clone()).unwrap();
        s.setup_passphrase("correct horse battery staple").unwrap();
        let (mk, sk) = s.require_keys_owned().unwrap();
        let ak = "https://secret-hearth.example|alice_secret";
        let pin_k = "server:https://secret-hearth.example";
        let acct_payload = r#"{"user_id":"u1","cek_keyring":{"ch-1:1":"Y2VrMQ=="},"dm_ratchet_states":{"dm-1":{"step":3}}}"#;
        let acct_ct = seal(&mk, &build_aad(&cfg.aad_prefix("account"), &[ak]), acct_payload.as_bytes()).unwrap();
        let pin_ct = seal(&mk, &build_aad(&cfg.aad_prefix("pin"), &[pin_k]), b"fp-secret-123").unwrap();
        let msg = make_msg(ak, "ch-1", "m-legacy", "2026-12-28T01:00:00Z", "legacy blinded secret", "Alice");
        let msg_ct = seal(
            &mk,
            &build_aad(&cfg.aad_prefix("msg"), &[ak, "ch-1", "m-legacy"]),
            &serde_json::to_vec(&msg).unwrap(),
        )
        .unwrap();
        {
            let conn = s.writer.lock().unwrap();
            conn.execute_batch("PRAGMA user_version = 0;").unwrap();
            conn.execute(
                "INSERT INTO accounts (account_key, server_url, username, enabled, updated_at, ciphertext)
                 VALUES (?1, ?2, ?3, 1, 100, ?4)",
                params![ak, "https://secret-hearth.example", "alice_secret", acct_ct],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO tofu_pins (pin_key, ciphertext) VALUES (?1, ?2)",
                params![pin_k, pin_ct],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cached_messages (account_key, channel_id, message_id, created_at, ciphertext)
                 VALUES (?1, 'ch-1', 'm-legacy', '2026-12-28T01:00:00Z', ?2)",
                params![ak, msg_ct],
            )
            .unwrap();
        }
        drop(s);

        // Re-open & unlock triggers transactional migration + VACUUM.
        let s2 = StoreInner::open_with_config(dir.clone(), false, cfg).unwrap();
        s2.unlock_passphrase("correct horse battery staple").unwrap();
        let ver: i64 = s2
            .writer
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ver, BLIND_STORAGE_SCHEMA_VERSION);

        let accts = s2.list_accounts().unwrap();
        assert_eq!(accts.len(), 1);
        assert_eq!(accts[0].account_key, ak);
        assert_eq!(accts[0].server_url, "https://secret-hearth.example");
        assert_eq!(accts[0].username, "alice_secret");
        let parsed: serde_json::Value = serde_json::from_str(&accts[0].payload_json).unwrap();
        assert_eq!(parsed["cek_keyring"]["ch-1:1"], "Y2VrMQ==");
        assert_eq!(parsed["dm_ratchet_states"]["dm-1"]["step"], 3);

        assert_eq!(s2.get_pin(pin_k).unwrap().as_deref(), Some("fp-secret-123"));
        assert_eq!(s2.list_pins().unwrap().get(pin_k).map(String::as_str), Some("fp-secret-123"));
        assert_eq!(s2.list_messages(ak, "ch-1", 10).unwrap().len(), 1);
        assert_eq!(s2.search_messages_scoped("blinded", Some(ak), None, 10, None).unwrap().len(), 1);
        assert_eq!(
            blind_account_id(&sk, ak).starts_with(BLIND_ACCOUNT_PREFIX),
            true
        );

        s2.lock();
        drop(s2);

        // Physical zero-plaintext check across DB and WAL files.
        for needle in [b"secret-hearth.example".as_slice(), b"alice_secret".as_slice()] {
            for fname in [db_name.as_str(), &format!("{db_name}-wal")] {
                let p = dir.join(fname);
                if p.exists() {
                    let raw_bytes = fs::read(&p).unwrap();
                    assert!(
                        !raw_bytes.windows(needle.len()).any(|w| w == needle),
                        "Plaintext metadata '{}' leaked in {fname} ({} bytes)",
                        String::from_utf8_lossy(needle),
                        db_path.metadata().map(|m| m.len()).unwrap_or(0)
                    );
                }
            }
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn granular_tables_update_without_rewriting_account_blob_and_cascade_on_delete() {
        let dir = temp_dir("granular");
        let s = StoreInner::open(dir.clone(), false).unwrap();
        s.setup_passphrase("correct horse battery staple").unwrap();
        let ak = "https://fam.example|bob";
        s.upsert_account(
            ak,
            "https://fam.example",
            "bob",
            true,
            r#"{"user_id":"u-bob","cek_keyring":{},"dm_ratchet_states":{},"treekem_states":{}}"#,
        )
        .unwrap();

        let (ct_before, ts_before): (Vec<u8>, i64) = s
            .writer
            .lock()
            .unwrap()
            .query_row("SELECT ciphertext, updated_at FROM accounts LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();

        // Mutate granular rows only.
        s.upsert_dm_ratchet(ak, "dm-42", r#"{"root_key":"rk1","step":9}"#).unwrap();
        s.upsert_channel_cek(ak, "CH-7", 3, "Y2VrMw==").unwrap();
        s.upsert_treekem_state(ak, "CH-7", r#"{"epoch":3,"leaf":0}"#).unwrap();

        // Base account row must remain untouched.
        let (ct_after, ts_after): (Vec<u8>, i64) = s
            .writer
            .lock()
            .unwrap()
            .query_row("SELECT ciphertext, updated_at FROM accounts LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(ct_before, ct_after);
        assert_eq!(ts_before, ts_after);

        // preserve_granular=true updates base metadata without dropping granular rows.
        s.upsert_account_with_options(
            ak,
            "https://fam.example",
            "bob",
            true,
            r#"{"user_id":"u-bob","display_name":"Bob Jr"}"#,
            true,
        )
        .unwrap();

        let accts = s.list_accounts().unwrap();
        assert_eq!(accts.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&accts[0].payload_json).unwrap();
        assert_eq!(v["display_name"], "Bob Jr");
        assert_eq!(v["dm_ratchet_states"]["dm-42"]["step"], 9);
        assert_eq!(v["cek_keyring"]["ch-7:3"], "Y2VrMw==");
        assert_eq!(v["treekem_states"]["ch-7"]["epoch"], 3);

        // delete_account removes all granular rows too.
        s.delete_account(ak).unwrap();
        let conn = s.writer.lock().unwrap();
        for tbl in ["account_dm_ratchets", "account_channel_ceks", "account_treekem_states"] {
            let cnt: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(cnt, 0, "expected {tbl} empty after delete_account");
        }
        drop(conn);
        drop(s);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn wal_reader_pool_handles_concurrent_reads_and_writes() {
        let dir = temp_dir("wal_concurrent");
        let s = Arc::new(StoreInner::open(dir.clone(), false).unwrap());
        s.setup_passphrase("correct horse battery staple").unwrap();
        let ak = "https://fam.example|carol";
        let seed: Vec<CachedMessageDto> = (0..25)
            .map(|i| make_msg(ak, "ch-1", &format!("seed-{i}"), &format!("2026-12-28T00:00:{i:02}Z"), "campfire signal", "Carol"))
            .collect();
        s.upsert_messages(&seed, Some(500)).unwrap();

        let mut handles = Vec::new();
        for t in 0..4 {
            let st = Arc::clone(&s);
            handles.push(std::thread::spawn(move || {
                for iter in 0..20 {
                    let list = st.list_messages(ak, "ch-1", 50).unwrap();
                    assert!(!list.is_empty());
                    let hits = st.search_messages_scoped("signal", Some(ak), None, 10, None).unwrap();
                    assert!(!hits.is_empty());
                    if iter % 5 == 0 {
                        let m = make_msg(
                            ak,
                            "ch-1",
                            &format!("t{t}-{iter}"),
                            &format!("2026-12-28T01:{t:02}:{iter:02}Z"),
                            "campfire signal concurrent",
                            "Carol",
                        );
                        st.upsert_messages(&[m], Some(500)).unwrap();
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        drop(s);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn upsert_messages_cascade_rolling_cap_leaves_zero_orphan_tokens() {
        let dir = temp_dir("cascade_cap");
        let s = StoreInner::open(dir.clone(), false).unwrap();
        s.setup_passphrase("correct horse battery staple").unwrap();
        let ak = "https://fam.example|dave";
        let msgs: Vec<CachedMessageDto> = (0..60)
            .map(|i| make_msg(ak, "ch-cap", &format!("c-{i:03}"), &format!("2026-12-28T02:{:02}:{:02}Z", i / 60, i % 60), &format!("tokenword{i}"), "Dave"))
            .collect();
        s.upsert_messages(&msgs, Some(50)).unwrap();

        let conn = s.writer.lock().unwrap();
        let msg_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM cached_messages WHERE channel_id = 'ch-cap'", [], |r| r.get(0))
            .unwrap();
        let orphan_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cached_message_tokens t
                 WHERE NOT EXISTS (
                   SELECT 1 FROM cached_messages m
                   WHERE m.account_key = t.account_key
                     AND m.channel_id = t.channel_id
                     AND m.message_id = t.message_id
                 )",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(msg_cnt, 50);
        assert_eq!(orphan_cnt, 0);
        drop(conn);
        drop(s);
        let _ = fs::remove_dir_all(dir);
    }
}
