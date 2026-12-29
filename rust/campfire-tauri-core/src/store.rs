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
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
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

pub struct StoreInner {
    config: StoreConfig,
    data_dir: PathBuf,
    conn: Connection,
    meta: KeystoreMeta,
    master_key: Option<Zeroizing<[u8; 32]>>,
    search_key: Option<Zeroizing<[u8; 32]>>,
    keyring_available: bool,
    auto_unlock_error: Option<String>,
    use_os_keyring: bool,
}

pub struct StoreState(pub Arc<Mutex<Option<StoreInner>>>);

impl Default for StoreState {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(None)))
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

fn compute_token_hmac(search_key: &[u8; 32], account_key: &str, token: &str) -> [u8; SEARCH_TOKEN_HMAC_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(search_key).expect("HMAC key");
    mac.update(account_key.as_bytes());
    mac.update(b"\0");
    mac.update(token.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; SEARCH_TOKEN_HMAC_LEN];
    out.copy_from_slice(&digest[..SEARCH_TOKEN_HMAC_LEN]);
    out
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
        PRAGMA secure_delete = ON;
        CREATE TABLE IF NOT EXISTS accounts (
            account_key TEXT PRIMARY KEY,
            server_url TEXT NOT NULL,
            username TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            updated_at INTEGER NOT NULL,
            ciphertext BLOB NOT NULL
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
                                let s = Self {
                                    config,
                                    data_dir,
                                    conn,
                                    meta,
                                    master_key,
                                    search_key,
                                    keyring_available,
                                    auto_unlock_error,
                                    use_os_keyring,
                                };
                                s.save_meta()?;
                                return Ok(s);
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

        let mut store = Self {
            config,
            data_dir,
            conn,
            meta,
            master_key,
            search_key,
            keyring_available,
            auto_unlock_error,
            use_os_keyring,
        };
        if store.master_key.is_some() {
            let _ = store.backfill_missing_search_tokens();
        }
        Ok(store)
    }

    fn set_unlocked_keys(&mut self, mk: Zeroizing<[u8; 32]>) -> Result<(), String> {
        let sk = derive_search_key(&mk, &self.config.aad_namespace)?;
        self.master_key = Some(mk);
        self.search_key = Some(sk);
        self.auto_unlock_error = None;
        let _ = self.backfill_missing_search_tokens();
        Ok(())
    }

    fn backfill_missing_search_tokens(&mut self) -> Result<usize, String> {
        let (key, sk) = match (self.master_key.as_deref(), self.search_key.as_deref()) {
            (Some(k), Some(s)) => (*k, *s),
            _ => return Ok(0),
        };
        // Fast-path check: skip full scan when every cached message already has at least one token row.
        let has_missing: Option<i64> = self
            .conn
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

        let aad_prefix = self.config.aad_prefix("msg");
        let missing_rows: Vec<(String, String, String, String, Vec<u8>)> = {
            let mut stmt = self
                .conn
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

        let tx = self.conn.unchecked_transaction().map_err(|e| e.to_string())?;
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
                        // Record an empty sentinel marker so zero-token messages are not re-scanned on every unlock.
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
        let raw = serde_json::to_string_pretty(&self.meta)
            .map_err(|e| format!("Failed serializing keystore meta: {e}"))?;
        write_file_atomic_0600(&meta_path, raw.as_bytes())
    }

    fn require_key(&self) -> Result<&[u8; 32], String> {
        self.master_key
            .as_deref()
            .ok_or_else(|| "Keystore is locked".to_string())
    }

    fn require_keys(&self) -> Result<(&[u8; 32], &[u8; 32]), String> {
        match (self.master_key.as_deref(), self.search_key.as_deref()) {
            (Some(mk), Some(sk)) => Ok((mk, sk)),
            _ => Err("Keystore is locked".to_string()),
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.data_dir.join(META_FILENAME).is_file()
    }

    pub fn account_count(&self) -> usize {
        self.conn
            .query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0) as usize
    }

    pub fn status(&self) -> KeystoreStatusDto {
        KeystoreStatusDto {
            initialized: self.is_initialized(),
            unlocked: self.master_key.is_some(),
            mode: self.meta.mode.clone(),
            keyring_available: self.keyring_available,
            auto_unlock_error: self.auto_unlock_error.clone(),
            account_count: self.account_count(),
        }
    }

    #[allow(dead_code)]
    pub fn setup_passphrase(&mut self, passphrase: &str) -> Result<KeystoreStatusDto, String> {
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
        self.meta = KeystoreMeta {
            version: 1,
            mode: UnlockMode::MasterPassphrase,
            kdf_salt_b64: Some(B64.encode(&salt)),
            kdf_memory_kib: LOCAL_ARGON2_MEM_KIB,
            kdf_time_cost: LOCAL_ARGON2_TIME,
            kdf_parallelism: LOCAL_ARGON2_PAR,
            wrapped_master_key_b64: Some(B64.encode(&wrapped)),
        };
        self.save_meta()?;
        self.set_unlocked_keys(mk)?;
        Ok(self.status())
    }

    #[allow(dead_code)]
    pub fn unlock_passphrase(&mut self, passphrase: &str) -> Result<KeystoreStatusDto, String> {
        if self.meta.mode != UnlockMode::MasterPassphrase {
            return Err("Keystore is not in master_passphrase mode".into());
        }
        let salt_b64 = self
            .meta
            .kdf_salt_b64
            .as_deref()
            .ok_or("Missing keystore salt")?;
        let wrapped_b64 = self
            .meta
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
            self.meta.kdf_memory_kib,
            self.meta.kdf_time_cost,
            self.meta.kdf_parallelism,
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
    pub fn switch_to_passphrase(&mut self, passphrase: &str) -> Result<KeystoreStatusDto, String> {
        if passphrase.chars().count() < 8 {
            return Err("Master passphrase must be at least 8 characters".into());
        }
        let mk_copy = Zeroizing::new(*self.require_key()?);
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
        self.meta = KeystoreMeta {
            version: 1,
            mode: UnlockMode::MasterPassphrase,
            kdf_salt_b64: Some(B64.encode(&salt)),
            kdf_memory_kib: LOCAL_ARGON2_MEM_KIB,
            kdf_time_cost: LOCAL_ARGON2_TIME,
            kdf_parallelism: LOCAL_ARGON2_PAR,
            wrapped_master_key_b64: Some(B64.encode(&wrapped)),
        };
        self.save_meta()?;
        if self.use_os_keyring {
            keyring_delete(&self.config.keyring_service);
        }
        self.set_unlocked_keys(mk_copy)?;
        Ok(self.status())
    }

    pub fn switch_to_os_keyring(&mut self) -> Result<KeystoreStatusDto, String> {
        if !self.use_os_keyring || !self.keyring_available {
            return Err("OS keyring is unavailable on this system".into());
        }
        let mk_copy = Zeroizing::new(*self.require_key()?);
        keyring_write(&self.config.keyring_service, &mk_copy)?;
        self.meta = KeystoreMeta::default();
        self.save_meta()?;
        Ok(self.status())
    }

    pub fn lock(&mut self) -> KeystoreStatusDto {
        self.master_key = None;
        self.search_key = None;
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
        let key = self.require_key()?;
        let aad = build_aad(&self.config.aad_prefix("account"), &[account_key]);
        let ct = seal(key, &aad, payload_json.as_bytes())?;
        self.conn
            .execute(
                "INSERT INTO accounts (account_key, server_url, username, enabled, updated_at, ciphertext)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(account_key) DO UPDATE SET
                   server_url=excluded.server_url,
                   username=excluded.username,
                   enabled=excluded.enabled,
                   updated_at=excluded.updated_at,
                   ciphertext=excluded.ciphertext",
                params![account_key, server_url, username, enabled as i64, unix_now(), ct],
            )
            .map_err(|e| format!("Failed saving account: {e}"))?;
        Ok(())
    }

    pub fn list_accounts(&self) -> Result<Vec<AccountSummaryDto>, String> {
        let key = self.require_key()?;
        let aad_prefix = self.config.aad_prefix("account");
        let mut stmt = self
            .conn
            .prepare("SELECT account_key, server_url, username, enabled, updated_at, ciphertext FROM accounts ORDER BY server_url, username")
            .map_err(|e| e.to_string())?;
        let rows = stmt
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
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            let (account_key, server_url, username, enabled, updated_at, ct) =
                item.map_err(|e| e.to_string())?;
            let aad = build_aad(&aad_prefix, &[&account_key]);
            let pt = open_sealed(key, &aad, &ct)?;
            let payload_json = String::from_utf8(pt.to_vec()).map_err(|e| e.to_string())?;
            out.push(AccountSummaryDto {
                account_key,
                server_url,
                username,
                enabled,
                updated_at,
                payload_json,
            });
        }
        Ok(out)
    }

    pub fn delete_account(&self, account_key: &str) -> Result<(), String> {
        let _ = self.require_key()?;
        self.conn
            .execute("DELETE FROM accounts WHERE account_key = ?1", params![account_key])
            .map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "DELETE FROM cached_message_tokens WHERE account_key = ?1",
                params![account_key],
            )
            .map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "DELETE FROM cached_messages WHERE account_key = ?1",
                params![account_key],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_pin(&self, pin_key: &str) -> Result<Option<String>, String> {
        let key = self.require_key()?;
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT ciphertext FROM tofu_pins WHERE pin_key = ?1",
                params![pin_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match row {
            Some(ct) => {
                let aad = build_aad(&self.config.aad_prefix("pin"), &[pin_key]);
                let pt = open_sealed(key, &aad, &ct)?;
                Ok(Some(String::from_utf8(pt.to_vec()).map_err(|e| e.to_string())?))
            }
            None => Ok(None),
        }
    }

    pub fn set_pin(&self, pin_key: &str, fingerprint: &str) -> Result<(), String> {
        let key = self.require_key()?;
        let aad = build_aad(&self.config.aad_prefix("pin"), &[pin_key]);
        let ct = seal(key, &aad, fingerprint.as_bytes())?;
        self.conn
            .execute(
                "INSERT INTO tofu_pins (pin_key, ciphertext) VALUES (?1, ?2)
                 ON CONFLICT(pin_key) DO UPDATE SET ciphertext=excluded.ciphertext",
                params![pin_key, ct],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_pin(&self, pin_key: &str) -> Result<(), String> {
        let _ = self.require_key()?;
        self.conn
            .execute("DELETE FROM tofu_pins WHERE pin_key = ?1", params![pin_key])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_pins(&self) -> Result<HashMap<String, String>, String> {
        let key = self.require_key()?;
        let aad_prefix = self.config.aad_prefix("pin");
        let mut stmt = self
            .conn
            .prepare("SELECT pin_key, ciphertext FROM tofu_pins")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut map = HashMap::new();
        for item in rows {
            let (pk, ct) = item.map_err(|e| e.to_string())?;
            let aad = build_aad(&aad_prefix, &[&pk]);
            let pt = open_sealed(key, &aad, &ct)?;
            map.insert(pk, String::from_utf8(pt.to_vec()).map_err(|e| e.to_string())?);
        }
        Ok(map)
    }

    pub fn upsert_meta_contact(&self, id: &str, payload_json: &str) -> Result<(), String> {
        let key = self.require_key()?;
        let aad = build_aad(&self.config.aad_prefix("meta"), &[id]);
        let ct = seal(key, &aad, payload_json.as_bytes())?;
        self.conn
            .execute(
                "INSERT INTO meta_contacts (id, ciphertext) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET ciphertext=excluded.ciphertext",
                params![id, ct],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_meta_contacts(&self) -> Result<Vec<MetaContactDto>, String> {
        let key = self.require_key()?;
        let aad_prefix = self.config.aad_prefix("meta");
        let mut stmt = self
            .conn
            .prepare("SELECT id, ciphertext FROM meta_contacts")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            let (id, ct) = item.map_err(|e| e.to_string())?;
            let aad = build_aad(&aad_prefix, &[&id]);
            let pt = open_sealed(key, &aad, &ct)?;
            out.push(MetaContactDto {
                id,
                payload_json: String::from_utf8(pt.to_vec()).map_err(|e| e.to_string())?,
            });
        }
        Ok(out)
    }

    pub fn delete_meta_contact(&self, id: &str) -> Result<(), String> {
        let _ = self.require_key()?;
        self.conn
            .execute("DELETE FROM meta_contacts WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_preference(&self, pref_key: &str) -> Result<Option<String>, String> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT value_json FROM preferences WHERE pref_key = ?1",
                params![pref_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        match raw {
            None => Ok(None),
            Some(stored) => {
                if let Some(b64) = stored.strip_prefix(PREF_ENC_PREFIX) {
                    let key = self.require_key()?;
                    let blob = B64
                        .decode(b64)
                        .map_err(|e| format!("Corrupt encrypted preference: {e}"))?;
                    let aad = build_aad(&self.config.aad_prefix("pref"), &[pref_key]);
                    let pt = open_sealed(key, &aad, &blob)?;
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
        let key = self.require_key()?;
        let aad = build_aad(&self.config.aad_prefix("pref"), &[pref_key]);
        let ct = seal(key, &aad, value_json.as_bytes())?;
        let encoded = format!("{PREF_ENC_PREFIX}{}", B64.encode(&ct));
        self.conn
            .execute(
                "INSERT INTO preferences (pref_key, value_json) VALUES (?1, ?2)
                 ON CONFLICT(pref_key) DO UPDATE SET value_json=excluded.value_json",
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
        let (key, sk) = self.require_keys()?;
        let cap = max_per_conv
            .unwrap_or(DEFAULT_MAX_MESSAGES_PER_CONV)
            .clamp(50, 2000);
        let aad_prefix = self.config.aad_prefix("msg");
        let tx = self.conn.unchecked_transaction().map_err(|e| e.to_string())?;
        let mut touched: Vec<(String, String)> = Vec::new();
        for m in msgs {
            let aad = build_aad(&aad_prefix, &[&m.account_key, &m.channel_id, &m.message_id]);
            let raw = serde_json::to_vec(m).map_err(|e| e.to_string())?;
            let ct = seal(key, &aad, &raw)?;
            tx.execute(
                "INSERT INTO cached_messages (account_key, channel_id, message_id, created_at, ciphertext)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(account_key, channel_id, message_id) DO UPDATE SET
                   created_at=excluded.created_at,
                   ciphertext=excluded.ciphertext",
                params![m.account_key, m.channel_id, m.message_id, m.created_at, ct],
            )
            .map_err(|e| e.to_string())?;

            // Rebuild blind-token index entries for this message atomically.
            tx.execute(
                "DELETE FROM cached_message_tokens
                 WHERE account_key = ?1 AND channel_id = ?2 AND message_id = ?3",
                params![m.account_key, m.channel_id, m.message_id],
            )
            .map_err(|e| e.to_string())?;
            let tokens = tokenize_for_index(&m.search_text, &m.author_name);
            let mut ins = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO cached_message_tokens (account_key, channel_id, message_id, token_hmac, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )
                .map_err(|e| e.to_string())?;
            if tokens.is_empty() {
                ins.execute(params![
                    m.account_key,
                    m.channel_id,
                    m.message_id,
                    [].as_slice(),
                    m.created_at
                ])
                .map_err(|e| e.to_string())?;
            } else {
                for tok in tokens {
                    let h = compute_token_hmac(sk, &m.account_key, &tok);
                    ins.execute(params![
                        m.account_key,
                        m.channel_id,
                        m.message_id,
                        h.as_slice(),
                        m.created_at
                    ])
                    .map_err(|e| e.to_string())?;
                }
            }

            let pair = (m.account_key.clone(), m.channel_id.clone());
            if !touched.contains(&pair) {
                touched.push(pair);
            }
        }
        for (ak, cid) in touched {
            tx.execute(
                "DELETE FROM cached_messages
                 WHERE account_key = ?1 AND channel_id = ?2
                   AND message_id NOT IN (
                     SELECT message_id FROM cached_messages
                     WHERE account_key = ?1 AND channel_id = ?2
                     ORDER BY created_at DESC, message_id DESC
                     LIMIT ?3
                   )",
                params![ak, cid, cap],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM cached_message_tokens
                 WHERE account_key = ?1 AND channel_id = ?2
                   AND message_id NOT IN (
                     SELECT message_id FROM cached_messages
                     WHERE account_key = ?1 AND channel_id = ?2
                   )",
                params![ak, cid],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        harden_wal_perms(&self.data_dir, &self.config.db_filename);
        Ok(())
    }

    pub fn list_messages(
        &self,
        account_key: &str,
        channel_id: &str,
        limit: i64,
    ) -> Result<Vec<CachedMessageDto>, String> {
        let key = self.require_key()?;
        let cap = limit.clamp(1, DEFAULT_MAX_MESSAGES_PER_CONV);
        let aad_prefix = self.config.aad_prefix("msg");
        let mut stmt = self
            .conn
            .prepare(
                "SELECT message_id, ciphertext FROM cached_messages
                 WHERE account_key = ?1 AND channel_id = ?2
                 ORDER BY created_at DESC, message_id DESC
                 LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![account_key, channel_id, cap], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for item in rows {
            let (mid, ct) = item.map_err(|e| e.to_string())?;
            let aad = build_aad(&aad_prefix, &[account_key, channel_id, &mid]);
            let pt = open_sealed(key, &aad, &ct)?;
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
        let _ = self.require_key()?;
        // ON DELETE CASCADE automatically cleans up matching rows in cached_message_tokens.
        self.conn
            .execute(
                "DELETE FROM cached_messages WHERE account_key = ?1 AND channel_id = ?2 AND message_id = ?3",
                params![account_key, channel_id, message_id],
            )
            .map_err(|e| e.to_string())?;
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
        let _ = self.require_key()?;
        let active: std::collections::HashSet<String> = active_channel_ids
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        if active.is_empty() {
            return Ok(0);
        }
        let cached_cids: Vec<String> = {
            let mut stmt = self
                .conn
                .prepare("SELECT DISTINCT channel_id FROM cached_messages WHERE account_key = ?1")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![account_key], |r| r.get::<_, String>(0))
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
        let tx = self.conn.unchecked_transaction().map_err(|e| e.to_string())?;
        let mut deleted = 0usize;
        for cid in &departed {
            deleted += tx
                .execute(
                    "DELETE FROM cached_messages WHERE account_key = ?1 AND channel_id = ?2",
                    params![account_key, cid],
                )
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(deleted)
    }

    fn lookup_indexed_candidates(
        &self,
        sk: &[u8; 32],
        account_key: &str,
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
            let h = compute_token_hmac(sk, account_key, tok);
            let rows: Vec<(String, String, String, String)> = if let Some(cid) = channel_id {
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT DISTINCT account_key, channel_id, message_id, created_at
                         FROM cached_message_tokens
                         WHERE token_hmac = ?1 AND account_key = ?2 AND channel_id = ?3
                         ORDER BY created_at DESC
                         LIMIT ?4",
                    )
                    .map_err(|e| e.to_string())?;
                let collected = stmt
                    .query_map(params![h.as_slice(), account_key, cid, cap], |r| {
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
                let mut stmt = self
                    .conn
                    .prepare_cached(
                        "SELECT DISTINCT account_key, channel_id, message_id, created_at
                         FROM cached_message_tokens
                         WHERE token_hmac = ?1 AND account_key = ?2
                         ORDER BY created_at DESC
                         LIMIT ?3",
                    )
                    .map_err(|e| e.to_string())?;
                let collected = stmt
                    .query_map(params![h.as_slice(), account_key, cap], |r| {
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
        let (key, sk) = self.require_keys()?;
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        let max_hits = limit.clamp(1, 200);
        let idx_scan_cap = max_scan.unwrap_or(DEFAULT_SEARCH_MAX_SCAN_INDEXED).clamp(1, 5000);
        let fb_scan_cap = max_scan.unwrap_or(DEFAULT_SEARCH_MAX_SCAN_FALLBACK).clamp(1, 5000);
        let aad_prefix = self.config.aad_prefix("msg");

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
            let accounts: Vec<String> = match account_key {
                Some(ak) => vec![ak.to_string()],
                None => {
                    let mut stmt = self
                        .conn
                        .prepare("SELECT DISTINCT account_key FROM cached_messages")
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map([], |r| r.get::<_, String>(0))
                        .map_err(|e| e.to_string())?;
                    rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
                }
            };
            let mut candidates: Vec<(String, String, String, String)> = Vec::new();
            for ak in accounts {
                let mut part =
                    self.lookup_indexed_candidates(sk, &ak, channel_id, &index_tokens, idx_scan_cap)?;
                candidates.append(&mut part);
            }
            candidates.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| b.2.cmp(&a.2)));

            for (ak, cid, mid, _) in candidates.into_iter().take(idx_scan_cap) {
                if hits.len() >= max_hits {
                    break;
                }
                let ct_opt: Option<Vec<u8>> = self
                    .conn
                    .query_row(
                        "SELECT ciphertext FROM cached_messages
                         WHERE account_key = ?1 AND channel_id = ?2 AND message_id = ?3",
                        params![ak, cid, mid],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(|e| e.to_string())?;
                if let Some(ct) = ct_opt {
                    let aad = build_aad(&aad_prefix, &[&ak, &cid, &mid]);
                    if let Ok(pt) = open_sealed(key, &aad, &ct) {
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
            let mut process_row = |ak: String, cid: String, mid: String, ct: Vec<u8>| -> bool {
                let k = (ak.clone(), cid.clone(), mid.clone());
                if seen_ids.contains(&k) {
                    return true;
                }
                let aad = build_aad(&aad_prefix, &[&ak, &cid, &mid]);
                if let Ok(pt) = open_sealed(key, &aad, &ct) {
                    if let Ok(m) = serde_json::from_slice::<CachedMessageDto>(&pt) {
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
            match (account_key, channel_id) {
                (Some(ak), Some(cid)) => {
                    let mut stmt = self
                        .conn
                        .prepare(
                            "SELECT account_key, channel_id, message_id, ciphertext
                             FROM cached_messages
                             WHERE account_key = ?1 AND channel_id = ?2
                             ORDER BY created_at DESC LIMIT ?3",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map(params![ak, cid, scan_limit], |r| {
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
                (Some(ak), None) => {
                    let mut stmt = self
                        .conn
                        .prepare(
                            "SELECT account_key, channel_id, message_id, ciphertext
                             FROM cached_messages
                             WHERE account_key = ?1
                             ORDER BY created_at DESC LIMIT ?2",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map(params![ak, scan_limit], |r| {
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
                    let mut stmt = self
                        .conn
                        .prepare(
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
                    let mut stmt = self
                        .conn
                        .prepare(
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
    let inner = StoreInner::open_with_config(dir, true, config)?;
    *state.0.lock().map_err(|_| "Store lock poisoned")? = Some(inner);
    Ok(())
}

pub fn init_store_for_app(app: &AppHandle, state: &StoreState) -> Result<(), String> {
    init_store_for_app_with_config(app, state, StoreConfig::pager())
}

fn with_store_arc<T, F>(store_arc: &Arc<Mutex<Option<StoreInner>>>, f: F) -> Result<T, String>
where
    F: FnOnce(&mut StoreInner) -> Result<T, String>,
{
    let mut guard = store_arc.lock().map_err(|_| "Store lock poisoned")?;
    let inner = guard
        .as_mut()
        .ok_or_else(|| "Store not initialized".to_string())?;
    f(inner)
}

fn with_store<T, F>(state: &State<'_, StoreState>, f: F) -> Result<T, String>
where
    F: FnOnce(&mut StoreInner) -> Result<T, String>,
{
    with_store_arc(&state.0, f)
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
        s.meta = meta;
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
        if s.meta.mode != UnlockMode::MasterPassphrase {
            return Err("Keystore is not in master_passphrase mode".into());
        }
        Ok((s.meta.clone(), s.config.aad_key_wrap()))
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
        Ok((Zeroizing::new(*s.require_key()?), s.config.aad_key_wrap()))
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
        s.meta = meta;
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
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let store_arc = Arc::clone(&state.0);
    let reg = handles.inner().clone();
    tokio::task::spawn_blocking(move || {
        // Resolve any CFKHv1 opaque key handles back to real keys inside Zeroizing buffer before sealing.
        let unsealed = reg.unseal_account_payload_json(&payload_json)?;
        with_store_arc(&store_arc, |s| {
            s.upsert_account(&account_key, &server_url, &username, enabled, &unsealed)
        })
    })
    .await
    .map_err(|e| format!("Store upsert account task failed: {e}"))?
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
        let mut s = StoreInner::open(dir.clone(), false).unwrap();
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
        assert!(s.search_key.is_none());
        assert!(s.list_accounts().is_err());

        drop(s);
        let mut s2 = StoreInner::open(dir.clone(), false).unwrap();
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
        let mut s = StoreInner::open(dir.clone(), false).unwrap();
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
            .conn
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
            .conn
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
        let mut s = StoreInner::open_with_config(dir.clone(), false, cfg).unwrap();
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
        s.conn.execute("DELETE FROM cached_message_tokens", []).unwrap();
        s.lock();
        s.unlock_passphrase("correct horse battery staple").unwrap();
        let after_backfill = s
            .search_messages_scoped("rendezvous", Some(ak1), None, 10, Some(50))
            .unwrap();
        assert_eq!(after_backfill.len(), 1);
        assert_eq!(after_backfill[0].message_id, "m-0042");

        // Delete account removes its tokens.
        s.delete_account(ak2).unwrap();
        let ak2_toks: i64 = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM cached_message_tokens WHERE account_key = ?1",
                params![ak2],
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
        let mut s = StoreInner::open(dir.clone(), false).unwrap();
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
        let mut s = StoreInner::open(dir.clone(), false).unwrap();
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
            .conn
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

        let mut s2 = StoreInner::open(dir.clone(), false).unwrap();
        s2.unlock_passphrase("correct horse battery staple").unwrap();
        assert_eq!(
            s2.get_preference("pager_prefs_v1").unwrap().as_deref(),
            Some(pref_json.as_str())
        );

        // Legacy plaintext preference rows continue to read cleanly while unlocked or locked,
        // and auto-migrate to enc:v1: on next write.
        let legacy_val = r#"{"theme":"amber"}"#;
        s2.conn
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
            .conn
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
        let mut s = StoreInner::open(dir.clone(), false).unwrap();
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
        let mut s = StoreInner::open(dir.clone(), false).unwrap();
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
        let mut s = StoreInner::open(dir.clone(), false).unwrap();
        s.setup_passphrase("correct horse battery staple").unwrap();
        // Confirm schema migrated to include ON DELETE CASCADE.
        let sql: String = s
            .conn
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
            .conn
            .query_row("SELECT COUNT(*) FROM cached_message_tokens WHERE channel_id = 'ch-drop'", [], |r| r.get(0))
            .unwrap();
        assert!(before_drop > 0);
        assert_eq!(s.prune_departed_channels("acc1", &[]).unwrap(), 0); // safety guard
        assert_eq!(s.prune_departed_channels("acc1", &["ch-keep".to_string()]).unwrap(), 1);
        let after_drop: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM cached_message_tokens WHERE channel_id = 'ch-drop'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(after_drop, 0);
        let kept: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM cached_messages WHERE channel_id = 'ch-keep'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, 1);

        drop(s);
        let _ = fs::remove_dir_all(dir);
    }
}
