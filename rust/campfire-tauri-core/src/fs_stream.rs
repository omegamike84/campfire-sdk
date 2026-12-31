//! Capability-gated file-path streaming & zero-RAM 256 MiB P2P file staging.
//!
//! Security model:
//! - JavaScript NEVER supplies arbitrary filesystem paths. Only native OS file/save
//!   dialogs or Rust's native `DragDropEvent::Drop` handler can mint opaque UUID tokens
//!   inside `ApprovedFilePathsState` (15-minute TTL, max 64 entries, cleared on lock).
//! - Both attachment uploads/downloads and 256 MiB P2P transfers stream directly
//!   between disk and Rust sockets/temp files with incremental SHA-384 verification
//!   so large files never buffer in WebView RAM.

use crate::pqc::{random_bytes_vec, sha384_bytes};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Serialize;
use sha2::{Digest, Sha384};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tauri::State;

pub const MAX_APPROVED_PATHS: usize = 64;
pub const APPROVED_PATH_TTL: Duration = Duration::from_secs(15 * 60);
pub const MAX_HEADER_PREVIEW_BYTES: usize = 64 * 1024;
pub const MAX_P2P_FILE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
const MAX_P2P_CHUNK_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovedPathMode {
    Read,
    Write,
}

#[derive(Debug, Clone)]
pub struct ApprovedPathEntry {
    pub path: PathBuf,
    pub mode: ApprovedPathMode,
    pub filename: String,
    pub size_bytes: u64,
    pub created_at: Instant,
}

#[derive(Clone, Default)]
pub struct ApprovedFilePathsState {
    inner: Arc<Mutex<HashMap<String, ApprovedPathEntry>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PickedFileDto {
    pub token: String,
    pub filename: String,
    pub size_bytes: u64,
    pub mime_guess: String,
    pub header_b64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PickedSavePathDto {
    pub token: String,
    pub filename: String,
}

pub fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("download.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '/' | '\\'
                        | ':'
                        | '*'
                        | '?'
                        | '"'
                        | '<'
                        | '>'
                        | '|'
                        | '\''
                        | '`'
                        | '$'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2018}'..='\u{201F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
        .take(128)
        .collect();
    let trimmed = cleaned.trim_matches(['.', ' ']).trim_start_matches('-').trim_matches(['.', ' ']);
    if trimmed.is_empty() {
        "download.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn guess_mime_from_filename(name: &str) -> String {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "txt" | "log" | "md" => "text/plain",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn read_header_prefix(path: &Path) -> Vec<u8> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let mut buf = vec![0u8; MAX_HEADER_PREVIEW_BYTES];
    match f.read(&mut buf) {
        Ok(n) => {
            buf.truncate(n);
            buf
        }
        Err(_) => Vec::new(),
    }
}

impl ApprovedFilePathsState {
    fn purge_expired_locked(map: &mut HashMap<String, ApprovedPathEntry>) {
        let now = Instant::now();
        map.retain(|_, e| now.duration_since(e.created_at) < APPROVED_PATH_TTL);
    }

    /// Register a regular readable file path (ONLY callable from Rust OS dialogs / native DragDrop).
    pub fn register_read_path(&self, raw_path: PathBuf, max_bytes: Option<u64>) -> Result<PickedFileDto, String> {
        let canonical = fs::canonicalize(&raw_path)
            .map_err(|e| format!("Failed resolving selected file: {e}"))?;
        let meta = fs::symlink_metadata(&canonical)
            .map_err(|e| format!("Failed inspecting selected file: {e}"))?;
        if !meta.file_type().is_file() {
            return Err("Selected path must be a regular file".into());
        }
        let size_bytes = meta.len();
        if let Some(cap) = max_bytes {
            if size_bytes > cap {
                return Err(format!("Selected file ({size_bytes} B) exceeds limit ({cap} B)"));
            }
        }
        let raw_name = canonical
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("attachment.bin");
        let filename = sanitize_filename(raw_name);
        let header = read_header_prefix(&canonical);
        let mime_guess = guess_mime_from_filename(&filename);
        let token = hex::encode(random_bytes_vec(16)?);
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "ApprovedFilePathsState lock poisoned".to_string())?;
        Self::purge_expired_locked(&mut map);
        while map.len() >= MAX_APPROVED_PATHS {
            if let Some(oldest_k) = map
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_k);
            } else {
                break;
            }
        }
        map.insert(
            token.clone(),
            ApprovedPathEntry {
                path: canonical,
                mode: ApprovedPathMode::Read,
                filename: filename.clone(),
                size_bytes,
                created_at: Instant::now(),
            },
        );
        Ok(PickedFileDto {
            token,
            filename,
            size_bytes,
            mime_guess,
            header_b64: B64.encode(&header),
        })
    }

    /// Register a writable destination path (ONLY callable from native OS Save dialog).
    pub fn register_write_path(&self, raw_path: PathBuf) -> Result<PickedSavePathDto, String> {
        let parent = raw_path
            .parent()
            .ok_or_else(|| "Save path has no parent directory".to_string())?;
        let canonical_parent = fs::canonicalize(parent)
            .map_err(|e| format!("Save directory does not exist: {e}"))?;
        let raw_name = raw_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "Save path has invalid filename".to_string())?;
        let filename = sanitize_filename(raw_name);
        let final_path = canonical_parent.join(&filename);
        if let Ok(meta) = fs::symlink_metadata(&final_path) {
            if meta.file_type().is_symlink() {
                return Err("Save destination cannot be a symlink".into());
            }
        }
        let token = hex::encode(random_bytes_vec(16)?);
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "ApprovedFilePathsState lock poisoned".to_string())?;
        Self::purge_expired_locked(&mut map);
        while map.len() >= MAX_APPROVED_PATHS {
            if let Some(oldest_k) = map
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_k);
            } else {
                break;
            }
        }
        map.insert(
            token.clone(),
            ApprovedPathEntry {
                path: final_path,
                mode: ApprovedPathMode::Write,
                filename: filename.clone(),
                size_bytes: 0,
                created_at: Instant::now(),
            },
        );
        Ok(PickedSavePathDto { token, filename })
    }

    pub fn resolve_read(&self, token: &str, consume: bool) -> Result<ApprovedPathEntry, String> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "ApprovedFilePathsState lock poisoned".to_string())?;
        Self::purge_expired_locked(&mut map);
        let entry = if consume {
            map.remove(token)
        } else {
            map.get(token).cloned()
        }
        .ok_or_else(|| "Invalid or expired file token".to_string())?;
        if entry.mode != ApprovedPathMode::Read {
            return Err("File token is not authorized for reading".into());
        }
        Ok(entry)
    }

    pub fn resolve_write(&self, token: &str, consume: bool) -> Result<ApprovedPathEntry, String> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "ApprovedFilePathsState lock poisoned".to_string())?;
        Self::purge_expired_locked(&mut map);
        let entry = if consume {
            map.remove(token)
        } else {
            map.get(token).cloned()
        }
        .ok_or_else(|| "Invalid or expired save token".to_string())?;
        if entry.mode != ApprovedPathMode::Write {
            return Err("File token is not authorized for writing".into());
        }
        Ok(entry)
    }

    pub fn release(&self, token: &str) {
        if let Ok(mut map) = self.inner.lock() {
            map.remove(token);
        }
    }

    pub fn clear_all(&self) {
        if let Ok(mut map) = self.inner.lock() {
            map.clear();
        }
    }
}

/// Write `bytes` atomically to `dest` (`0600` temp file in same directory + rename).
pub fn write_bytes_atomic(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = dest
        .parent()
        .ok_or_else(|| "Destination path missing parent".to_string())?;
    let suffix = hex::encode(random_bytes_vec(8)?);
    let tmp_name = format!(
        ".{}.campfire-{suffix}.tmp",
        dest.file_name().and_then(|s| s.to_str()).unwrap_or("file")
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> Result<(), String> {
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed creating temp output file: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("Failed writing temp output file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("Failed syncing temp output file: {e}"))?;
        drop(f);
        fs::rename(&tmp_path, dest)
            .map_err(|e| format!("Failed finalizing output file: {e}"))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

// ---------------------------------------------------------------------------
// Zero-RAM P2P Temp-File Receiver State
// ---------------------------------------------------------------------------

const MAX_ACTIVE_P2P_RECV: usize = 16;
const P2P_RECV_TTL: Duration = Duration::from_secs(15 * 60);

struct ActiveP2pRecv {
    temp_path: PathBuf,
    file: Option<File>,
    hasher: Sha384,
    received_bytes: u64,
    expected_size: u64,
    expected_sha384: String,
    suggested_filename: String,
    created_at: Instant,
    finalized: bool,
}

impl Drop for ActiveP2pRecv {
    fn drop(&mut self) {
        if !self.finalized {
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

#[derive(Clone, Default)]
pub struct P2pStreamState {
    inner: Arc<Mutex<HashMap<String, ActiveP2pRecv>>>,
}

impl P2pStreamState {
    pub fn open_recv(
        &self,
        transfer_id: &str,
        suggested_filename: &str,
        expected_size: u64,
        expected_sha384: &str,
    ) -> Result<(), String> {
        if expected_size > MAX_P2P_FILE_BYTES {
            return Err(format!("P2P file exceeds {MAX_P2P_FILE_BYTES} byte limit"));
        }
        let norm_sha = expected_sha384.trim().to_ascii_lowercase();
        if norm_sha.len() != 96 || !norm_sha.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("Invalid expected SHA-384 digest".into());
        }
        let safe_name = sanitize_filename(suggested_filename);
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "P2pStreamState lock poisoned".to_string())?;
        let now = Instant::now();
        // Evict stale incomplete transfers (Drop removes orphaned temp files).
        map.retain(|_, e| now.duration_since(e.created_at) < P2P_RECV_TTL);
        if map.len() >= MAX_ACTIVE_P2P_RECV {
            return Err("Too many concurrent P2P transfers".into());
        }
        let nonce = hex::encode(random_bytes_vec(12)?);
        let temp_path = std::env::temp_dir().join(format!("campfire-p2p-{nonce}.part"));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&temp_path)
            .map_err(|e| format!("Failed creating P2P temp file: {e}"))?;
        map.insert(
            transfer_id.to_string(),
            ActiveP2pRecv {
                temp_path,
                file: Some(file),
                hasher: Sha384::new(),
                received_bytes: 0,
                expected_size,
                expected_sha384: norm_sha,
                suggested_filename: safe_name,
                created_at: now,
                finalized: false,
            },
        );
        Ok(())
    }

    pub fn write_chunk(&self, transfer_id: &str, chunk: &[u8]) -> Result<u64, String> {
        if chunk.len() > MAX_P2P_CHUNK_BYTES {
            return Err("P2P chunk exceeds max size".into());
        }
        let mut map = self
            .inner
            .lock()
            .map_err(|_| "P2pStreamState lock poisoned".to_string())?;
        let err = (|| -> Result<u64, String> {
            let entry = map
                .get_mut(transfer_id)
                .ok_or_else(|| "Unknown P2P transfer ID".to_string())?;
            let next = entry
                .received_bytes
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| "P2P transfer size overflow".to_string())?;
            if next > MAX_P2P_FILE_BYTES {
                return Err(format!("P2P transfer exceeded {MAX_P2P_FILE_BYTES} bytes"));
            }
            if entry.expected_size > 0 && next > entry.expected_size {
                return Err(format!(
                    "P2P transfer exceeded declared size ({next} > {})",
                    entry.expected_size
                ));
            }
            let file = entry
                .file
                .as_mut()
                .ok_or_else(|| "P2P transfer file already closed".to_string())?;
            file.write_all(chunk)
                .map_err(|e| format!("P2P temp write failed: {e}"))?;
            entry.hasher.update(chunk);
            entry.received_bytes = next;
            Ok(next)
        })();
        if err.is_err() {
            // Immediately drop & unlink partial temp file on write/bounds failure.
            if let Some(mut stale) = map.remove(transfer_id) {
                stale.file.take();
                let _ = fs::remove_file(&stale.temp_path);
            }
        }
        err
    }

    pub fn finalize_to_path(&self, transfer_id: &str, dest_path: &Path) -> Result<String, String> {
        let mut entry = {
            let mut map = self
                .inner
                .lock()
                .map_err(|_| "P2pStreamState lock poisoned".to_string())?;
            map.remove(transfer_id)
                .ok_or_else(|| "Unknown P2P transfer ID".to_string())?
        };
        if entry.expected_size > 0 && entry.received_bytes != entry.expected_size {
            return Err(format!(
                "P2P file size mismatch: expected {}, got {}",
                entry.expected_size, entry.received_bytes
            ));
        }
        if let Ok(meta) = fs::symlink_metadata(dest_path) {
            if meta.file_type().is_symlink() {
                return Err("P2P destination cannot be a symlink".into());
            }
        }
        let file = entry
            .file
            .as_mut()
            .ok_or_else(|| "P2P transfer file already closed".to_string())?;
        file.flush()
            .map_err(|e| format!("P2P temp flush failed: {e}"))?;
        let got_sha = hex::encode(entry.hasher.clone().finalize());
        if !bool::from(got_sha.as_bytes().ct_eq(entry.expected_sha384.as_bytes())) {
            return Err("P2P file SHA-384 integrity mismatch".into());
        }
        file.sync_all()
            .map_err(|e| format!("P2P temp sync failed: {e}"))?;
        // Explicitly drop file handle before rename/copy (required on Windows).
        drop(entry.file.take());
        let temp_path = entry.temp_path.clone();
        let suggested = entry.suggested_filename.clone();
        if fs::rename(&temp_path, dest_path).is_ok() {
            entry.finalized = true;
            return Ok(suggested);
        }
        // Cross-filesystem fallback: write sibling temp with O_NOFOLLOW + atomic rename.
        let parent = dest_path
            .parent()
            .ok_or_else(|| "P2P destination has no parent directory".to_string())?;
        let sib_nonce = hex::encode(random_bytes_vec(8)?);
        let sib_path = parent.join(format!(".campfire-p2p-{sib_nonce}.tmp"));
        let copy_res = (|| -> Result<(), String> {
            let mut src = File::open(&temp_path)
                .map_err(|e| format!("P2P temp reopen failed: {e}"))?;
            let mut opts = fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // `create_new(true)` uses O_CREAT | O_EXCL, which atomically refuses symlinks.
                opts.mode(0o600);
            }
            let mut dst = opts
                .open(&sib_path)
                .map_err(|e| format!("P2P temp destination create failed: {e}"))?;
            std::io::copy(&mut src, &mut dst)
                .map_err(|e| format!("P2P destination copy failed: {e}"))?;
            dst.sync_all()
                .map_err(|e| format!("P2P destination sync failed: {e}"))?;
            drop(dst);
            fs::rename(&sib_path, dest_path)
                .map_err(|e| format!("P2P destination rename failed: {e}"))?;
            Ok(())
        })();
        if copy_res.is_err() {
            let _ = fs::remove_file(&sib_path);
        }
        copy_res?;
        let _ = fs::remove_file(&temp_path);
        entry.finalized = true;
        Ok(suggested)
    }

    pub fn take_suggested_filename(&self, transfer_id: &str) -> Result<String, String> {
        let map = self
            .inner
            .lock()
            .map_err(|_| "P2pStreamState lock poisoned".to_string())?;
        map.get(transfer_id)
            .map(|e| e.suggested_filename.clone())
            .ok_or_else(|| "Unknown P2P transfer ID".to_string())
    }

    pub fn abort(&self, transfer_id: &str) {
        if let Ok(mut map) = self.inner.lock() {
            // Drop triggers temp file deletion.
            map.remove(transfer_id);
        }
    }

    pub fn clear_all(&self) {
        if let Ok(mut map) = self.inner.lock() {
            map.clear();
        }
    }
}

// ---------------------------------------------------------------------------
// Native OS File / Save Dialog Helpers (Zero new crates)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", test))]
const MACOS_SAVE_SCRIPT: &str =
    r#"POSIX path of (choose file name default name (system attribute "CF_SUGGESTED_NAME"))"#;

#[cfg(any(target_os = "windows", test))]
const WINDOWS_SAVE_SCRIPT: &str =
    "Add-Type -AssemblyName System.Windows.Forms; $f=New-Object System.Windows.Forms.SaveFileDialog; $f.FileName=$env:CF_SUGGESTED_NAME; if($f.ShowDialog() -eq 'OK'){Write-Output $f.FileName}";

#[cfg(target_os = "linux")]
fn linux_default_dialog_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        let downloads = home_path.join("Downloads");
        if downloads.is_dir() {
            return downloads;
        }
        if home_path.is_dir() {
            return home_path;
        }
    }
    PathBuf::from(".")
}

fn native_pick_open_file() -> Result<Option<PathBuf>, String> {
    #[cfg(target_os = "linux")]
    {
        let default_dir = linux_default_dialog_dir();
        let default_dir_arg = format!("{}/", default_dir.display());
        let zenity_filename_arg = format!("--filename={default_dir_arg}");
        if let Ok(out) = std::process::Command::new("zenity")
            .args([
                "--file-selection",
                "--title=Select File to Attach",
                &zenity_filename_arg,
            ])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Ok(if s.is_empty() { None } else { Some(PathBuf::from(s)) });
            }
            if out.status.code() == Some(1) {
                return Ok(None);
            }
        }
        if let Ok(out) = std::process::Command::new("kdialog")
            .args(["--getopenfilename", &default_dir_arg, "All files (*)"])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Ok(if s.is_empty() { None } else { Some(PathBuf::from(s)) });
            }
            if out.status.code() == Some(1) {
                return Ok(None);
            }
        }
        Err("No supported Linux file dialog found (install zenity or kdialog, or drag & drop the file).".into())
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("osascript")
            .args(["-e", "POSIX path of (choose file with prompt \"Select File to Attach\")"])
            .output()
            .map_err(|e| format!("Failed opening file dialog: {e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(if s.is_empty() { None } else { Some(PathBuf::from(s)) })
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Add-Type -AssemblyName System.Windows.Forms; $f=New-Object System.Windows.Forms.OpenFileDialog; if($f.ShowDialog() -eq 'OK'){Write-Output $f.FileName}",
            ])
            .output()
            .map_err(|e| format!("Failed opening file dialog: {e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(if s.is_empty() { None } else { Some(PathBuf::from(s)) })
    }
}

fn native_pick_save_file(suggested_name: &str) -> Result<Option<PathBuf>, String> {
    let safe = sanitize_filename(suggested_name);
    #[cfg(target_os = "linux")]
    {
        let default_path = linux_default_dialog_dir().join(&safe);
        let default_path_str = default_path.to_string_lossy().into_owned();
        if let Ok(out) = std::process::Command::new("zenity")
            .args([
                "--file-selection",
                "--save",
                "--confirm-overwrite",
                "--title=Save Encrypted File",
                &format!("--filename={default_path_str}"),
            ])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Ok(if s.is_empty() { None } else { Some(PathBuf::from(s)) });
            }
            if out.status.code() == Some(1) {
                return Ok(None);
            }
        }
        if let Ok(out) = std::process::Command::new("kdialog")
            .args(["--getsavefilename", &default_path_str])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Ok(if s.is_empty() { None } else { Some(PathBuf::from(s)) });
            }
            if out.status.code() == Some(1) {
                return Ok(None);
            }
        }
        Err("No Linux file save dialog found (install zenity or kdialog)".to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("osascript")
            .args(["-e", MACOS_SAVE_SCRIPT])
            .env("CF_SUGGESTED_NAME", &safe)
            .output()
            .map_err(|e| format!("Failed opening save dialog: {e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(if s.is_empty() { None } else { Some(PathBuf::from(s)) })
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                WINDOWS_SAVE_SCRIPT,
            ])
            .env("CF_SUGGESTED_NAME", &safe)
            .output()
            .map_err(|e| format!("Failed opening save dialog: {e}"))?;
        if !out.status.success() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(if s.is_empty() { None } else { Some(PathBuf::from(s)) })
    }
}

pub fn pick_save_destination_for_rust(suggested: &str) -> Result<Option<PathBuf>, String> {
    native_pick_save_file(suggested)
}

/// Stream-hash a regular file in 64 KiB chunks without loading it into RAM.
pub fn stream_sha384_file(path: &Path) -> Result<(u64, String), String> {
    let mut f = File::open(path).map_err(|e| format!("Failed opening file for hashing: {e}"))?;
    let mut hasher = Sha384::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("File read error: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Pure helper used by tests to verify SHA-384 matches one-shot.
#[allow(dead_code)]
pub fn verify_sha384_eq(bytes: &[u8], expected_hex: &str) -> bool {
    let got = hex::encode(sha384_bytes(bytes));
    bool::from(got.as_bytes().ct_eq(expected_hex.trim().to_ascii_lowercase().as_bytes()))
}

// ---------------------------------------------------------------------------
// Tauri Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn fs_pick_file_for_upload(
    window: tauri::WebviewWindow,
    paths: State<'_, ApprovedFilePathsState>,
    max_bytes: Option<u64>,
) -> Result<Option<PickedFileDto>, String> {
    crate::require_main_window(&window)?;
    let state = paths.inner().clone();
    tokio::task::spawn_blocking(move || {
        let Some(selected) = native_pick_open_file()? else {
            return Ok(None);
        };
        Ok(Some(state.register_read_path(selected, max_bytes)?))
    })
    .await
    .map_err(|e| format!("File dialog task failed: {e}"))?
}

#[tauri::command]
pub async fn fs_pick_save_path(
    window: tauri::WebviewWindow,
    paths: State<'_, ApprovedFilePathsState>,
    suggested_filename: String,
) -> Result<Option<PickedSavePathDto>, String> {
    crate::require_main_window(&window)?;
    let state = paths.inner().clone();
    tokio::task::spawn_blocking(move || {
        let Some(selected) = native_pick_save_file(&suggested_filename)? else {
            return Ok(None);
        };
        Ok(Some(state.register_write_path(selected)?))
    })
    .await
    .map_err(|e| format!("Save dialog task failed: {e}"))?
}

#[tauri::command]
pub async fn p2p_recv_open(
    window: tauri::WebviewWindow,
    p2p: State<'_, P2pStreamState>,
    transfer_id: String,
    suggested_filename: String,
    expected_size: u64,
    expected_sha384: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let state = p2p.inner().clone();
    tokio::task::spawn_blocking(move || {
        state.open_recv(&transfer_id, &suggested_filename, expected_size, &expected_sha384)
    })
    .await
    .map_err(|e| format!("P2P recv open task failed: {e}"))?
}

#[tauri::command]
pub async fn p2p_recv_write_chunk(
    window: tauri::WebviewWindow,
    p2p: State<'_, P2pStreamState>,
    req: tauri::ipc::Request<'_>,
) -> Result<u64, String> {
    crate::require_main_window(&window)?;
    let transfer_id = req
        .headers()
        .get("x-cf-transfer-id")
        .ok_or_else(|| "Missing x-cf-transfer-id header".to_string())?
        .to_str()
        .map_err(|_| "Invalid x-cf-transfer-id header".to_string())?
        .trim()
        .to_string();
    if transfer_id.is_empty() {
        return Err("Empty x-cf-transfer-id header".into());
    }
    let chunk = match req.body() {
        tauri::ipc::InvokeBody::Raw(bytes) => bytes.clone(),
        tauri::ipc::InvokeBody::Json(_) => {
            return Err("p2p_recv_write_chunk requires raw binary IPC body".into());
        }
    };
    let state = p2p.inner().clone();
    tokio::task::spawn_blocking(move || state.write_chunk(&transfer_id, &chunk))
        .await
        .map_err(|e| format!("P2P chunk write task failed: {e}"))?
}

#[tauri::command]
pub async fn p2p_recv_finalize_to_save(
    window: tauri::WebviewWindow,
    paths: State<'_, ApprovedFilePathsState>,
    p2p: State<'_, P2pStreamState>,
    transfer_id: String,
    save_token: Option<String>,
) -> Result<Option<String>, String> {
    crate::require_main_window(&window)?;
    let paths_st = paths.inner().clone();
    let p2p_st = p2p.inner().clone();
    tokio::task::spawn_blocking(move || {
        let dest = if let Some(tok) = save_token.filter(|s| !s.trim().is_empty()) {
            match paths_st.resolve_write(&tok, true) {
                Ok(entry) => entry.path,
                Err(e) => {
                    p2p_st.abort(&transfer_id);
                    return Err(e);
                }
            }
        } else {
            let suggested = p2p_st.take_suggested_filename(&transfer_id)?;
            match native_pick_save_file(&suggested)? {
                Some(p) => p,
                None => {
                    p2p_st.abort(&transfer_id);
                    return Ok(None);
                }
            }
        };
        let saved = p2p_st.finalize_to_path(&transfer_id, &dest)?;
        Ok(Some(saved))
    })
    .await
    .map_err(|e| format!("P2P finalize task failed: {e}"))?
}

#[tauri::command]
pub async fn p2p_recv_abort(
    window: tauri::WebviewWindow,
    p2p: State<'_, P2pStreamState>,
    transfer_id: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let state = p2p.inner().clone();
    tokio::task::spawn_blocking(move || state.abort(&transfer_id))
        .await
        .map_err(|e| format!("P2P abort task failed: {e}"))?;
    Ok(())
}

const MAX_APPROVED_IMAGE_BYTES: u64 = 25 * 1024 * 1024;

fn is_allowed_image_magic_bytes(buf: &[u8]) -> bool {
    if buf.len() >= 8 && &buf[..4] == b"\x89PNG" && &buf[4..8] == b"\r\n\x1a\n" {
        return true;
    }
    if buf.len() >= 3 && buf[0] == 0xff && buf[1] == 0xd8 && buf[2] == 0xff {
        return true;
    }
    if buf.len() >= 12 && &buf[..4] == b"RIFF" && &buf[8..12] == b"WEBP" {
        return true;
    }
    false
}

/// Read an approved PNG/JPEG/WebP image file into memory (capped at 25 MiB)
/// so the WebView can strip EXIF/GPS metadata and generate an encrypted preview
/// before uploading. Rejects non-image tokens and symlinks.
pub fn read_approved_image_bytes_blocking(
    paths: &ApprovedFilePathsState,
    file_token: &str,
    max_bytes: u64,
) -> Result<String, String> {
    let cap = if max_bytes == 0 {
        MAX_APPROVED_IMAGE_BYTES
    } else {
        max_bytes.min(MAX_APPROVED_IMAGE_BYTES)
    };
    let entry = paths.resolve_read(file_token, true)?;
    if entry.size_bytes > cap {
        return Err(format!("Image exceeds maximum size ({cap} bytes)"));
    }
    let sym_meta = fs::symlink_metadata(&entry.path)
        .map_err(|e| format!("Failed to stat approved image: {e}"))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err("Approved path is not a regular file".into());
    }
    if sym_meta.len() > cap {
        return Err(format!("Image exceeds maximum size ({cap} bytes)"));
    }
    let f = File::open(&entry.path)
        .map_err(|e| format!("Failed to open approved image: {e}"))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("Failed to stat approved image: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("Approved path is not a regular file".into());
    }
    if meta.len() > cap {
        return Err(format!("Image exceeds maximum size ({cap} bytes)"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read approved image: {e}"))?;
    if buf.len() as u64 > cap {
        return Err(format!("Image exceeds maximum size ({cap} bytes)"));
    }
    if !is_allowed_image_magic_bytes(&buf) {
        return Err("Approved file token is not a supported PNG, JPEG, or WebP image".into());
    }
    Ok(B64.encode(&buf))
}

#[tauri::command]
pub async fn fs_read_approved_image_bytes(
    window: tauri::WebviewWindow,
    paths: State<'_, ApprovedFilePathsState>,
    file_token: String,
    max_bytes: Option<u64>,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let state = paths.inner().clone();
    let cap = max_bytes.unwrap_or(MAX_APPROVED_IMAGE_BYTES);
    tokio::task::spawn_blocking(move || read_approved_image_bytes_blocking(&state, &file_token, cap))
        .await
        .map_err(|e| format!("Approved image read task failed: {e}"))?
}

pub fn hash_approved_file_sha384_blocking(
    state: &ApprovedFilePathsState,
    file_token: &str,
) -> Result<String, String> {
    let entry = state.resolve_read(file_token, false)?;
    let meta = fs::symlink_metadata(&entry.path)
        .map_err(|e| format!("Failed inspecting approved file: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("Approved file must be a regular file".into());
    }
    let mut f = File::open(&entry.path)
        .map_err(|e| format!("Failed opening approved file: {e}"))?;
    let mut hasher = Sha384::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("Failed reading approved file: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn read_approved_chunk_blocking(
    state: &ApprovedFilePathsState,
    file_token: &str,
    offset: u64,
    max_bytes: usize,
) -> Result<String, String> {
    if max_bytes == 0 || max_bytes > MAX_P2P_CHUNK_BYTES {
        return Err(format!(
            "Chunk max_bytes ({max_bytes}) must be in 1..={MAX_P2P_CHUNK_BYTES}"
        ));
    }
    let entry = state.resolve_read(file_token, false)?;
    let meta = fs::symlink_metadata(&entry.path)
        .map_err(|e| format!("Failed inspecting approved file: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("Approved file must be a regular file".into());
    }
    let mut f = File::open(&entry.path)
        .map_err(|e| format!("Failed opening approved file: {e}"))?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("Failed seeking approved file: {e}"))?;
    let mut buf = vec![0u8; max_bytes];
    let n = f
        .read(&mut buf)
        .map_err(|e| format!("Failed reading chunk: {e}"))?;
    buf.truncate(n);
    Ok(B64.encode(&buf))
}

#[tauri::command]
pub async fn fs_hash_approved_file_sha384(
    window: tauri::WebviewWindow,
    paths: State<'_, ApprovedFilePathsState>,
    file_token: String,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let state = paths.inner().clone();
    tokio::task::spawn_blocking(move || hash_approved_file_sha384_blocking(&state, &file_token))
        .await
        .map_err(|e| format!("Approved file hash task failed: {e}"))?
}

#[tauri::command]
pub async fn fs_read_approved_chunk(
    window: tauri::WebviewWindow,
    paths: State<'_, ApprovedFilePathsState>,
    file_token: String,
    offset: u64,
    max_bytes: usize,
) -> Result<String, String> {
    crate::require_main_window(&window)?;
    let state = paths.inner().clone();
    tokio::task::spawn_blocking(move || {
        read_approved_chunk_blocking(&state, &file_token, offset, max_bytes)
    })
    .await
    .map_err(|e| format!("Approved file chunk task failed: {e}"))?
}

#[tauri::command]
pub fn fs_release_approved_token(
    window: tauri::WebviewWindow,
    paths: State<'_, ApprovedFilePathsState>,
    file_token: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    paths.release(&file_token);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_image_read_checks_magic_and_consumes() {
        let dir = std::env::temp_dir().join(format!("cf-img-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let png_path = dir.join("pic.png");
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(b"payload");
        fs::write(&png_path, &png).unwrap();

        let txt_path = dir.join("note.txt");
        fs::write(&txt_path, b"not an image").unwrap();

        let state = ApprovedFilePathsState::default();
        let picked_png = state.register_read_path(png_path, Some(1024)).unwrap();
        let b64 = read_approved_image_bytes_blocking(&state, &picked_png.token, 1024).unwrap();
        assert_eq!(B64.decode(b64).unwrap(), png);
        assert!(read_approved_image_bytes_blocking(&state, &picked_png.token, 1024).is_err());

        let picked_txt = state.register_read_path(txt_path, Some(1024)).unwrap();
        assert!(read_approved_image_bytes_blocking(&state, &picked_txt.token, 1024).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_filename_strips_traversal_and_controls() {
        assert_eq!(sanitize_filename("../../evil/secret.txt"), "secret.txt");
        assert_eq!(sanitize_filename("C:\\Users\\a\\bad\x00file?.png"), "badfile.png");
        assert_eq!(sanitize_filename("..."), "download.bin");
        assert_eq!(sanitize_filename("--getsavefilename"), "getsavefilename");
        assert_eq!(sanitize_filename("-evil.txt"), "evil.txt");
    }

    #[test]
    fn approved_paths_enforces_mode_and_consumption() {
        let dir = std::env::temp_dir().join(format!("cf-fs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.bin");
        fs::write(&file, b"hello streaming world").unwrap();

        let state = ApprovedFilePathsState::default();
        let picked = state.register_read_path(file.clone(), Some(1024)).unwrap();
        assert_eq!(picked.size_bytes, 21);
        assert!(state.resolve_write(&picked.token, false).is_err());
        assert!(state.resolve_read(&picked.token, true).is_ok());
        assert!(state.resolve_read(&picked.token, false).is_err());

        // Reject oversized file
        assert!(state.register_read_path(file, Some(4)).is_err());

        // Write path registration & clear_all
        let saved = state.register_write_path(dir.join("out.bin")).unwrap();
        assert!(state.resolve_read(&saved.token, false).is_err());
        state.clear_all();
        assert!(state.resolve_write(&saved.token, false).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2p_recv_streams_and_verifies_sha384_on_disk() {
        let dir = std::env::temp_dir().join(format!("cf-p2p-recv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let data = vec![0x42u8; 200_000];
        let digest = hex::encode(sha384_bytes(&data));
        let st = P2pStreamState::default();

        st.open_recv("tx-1", "big.bin", data.len() as u64, &digest).unwrap();
        for chunk in data.chunks(64 * 1024) {
            st.write_chunk("tx-1", chunk).unwrap();
        }
        let dest = dir.join("big.bin");
        st.finalize_to_path("tx-1", &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), data);

        // SHA mismatch must fail and NOT write destination file.
        let bad_digest = "0".repeat(96);
        st.open_recv("tx-bad", "bad.bin", 5, &bad_digest).unwrap();
        st.write_chunk("tx-bad", b"hello").unwrap();
        let bad_dest = dir.join("bad.bin");
        assert!(st.finalize_to_path("tx-bad", &bad_dest).is_err());
        assert!(!bad_dest.exists());

        // Exceeding declared size must fail AND immediately remove entry from map.
        st.open_recv("tx-over", "o.bin", 4, &bad_digest).unwrap();
        assert!(st.write_chunk("tx-over", b"12345").is_err());
        assert!(st.write_chunk("tx-over", b"1").is_err());
        assert!(st.inner.lock().unwrap().get("tx-over").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn approved_hash_chunk_and_release_behave_safely() {
        let dir = std::env::temp_dir().join(format!("cf-chunk-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("stream.bin");
        let data: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&file, &data).unwrap();

        let state = ApprovedFilePathsState::default();
        let picked = state.register_read_path(file, Some(1024 * 1024)).unwrap();

        // Streaming SHA-384 matches full hash and is non-consuming.
        let digest = hash_approved_file_sha384_blocking(&state, &picked.token).unwrap();
        assert_eq!(digest, hex::encode(sha384_bytes(&data)));

        // Chunk reads succeed up to MAX_P2P_CHUNK_BYTES and reject oversized max_bytes.
        let c0 = B64
            .decode(read_approved_chunk_blocking(&state, &picked.token, 0, 64 * 1024).unwrap())
            .unwrap();
        assert_eq!(c0, &data[..64 * 1024]);
        let c1 = B64
            .decode(read_approved_chunk_blocking(&state, &picked.token, 140_000, 64 * 1024).unwrap())
            .unwrap();
        assert_eq!(c1, &data[140_000..]);
        let eof = B64
            .decode(read_approved_chunk_blocking(&state, &picked.token, data.len() as u64, 1024).unwrap())
            .unwrap();
        assert!(eof.is_empty());
        assert!(read_approved_chunk_blocking(&state, &picked.token, 0, MAX_P2P_CHUNK_BYTES + 1).is_err());

        // Explicit release invalidates further reads.
        state.release(&picked.token);
        assert!(hash_approved_file_sha384_blocking(&state, &picked.token).is_err());
        assert!(read_approved_chunk_blocking(&state, &picked.token, 0, 1024).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_filename_strips_shell_and_smart_quotes_and_bidi() {
        for payload in [
            "a\u{2019};calc;\u{2019}.txt",
            "a\u{2018}+$(calc)+\u{2018}.txt",
            "a\u{201A};calc;\u{201B}.txt",
            "a\u{201C}b\u{201D}c\u{201E}d\u{201F}.txt",
            "a'$(calc)'.txt",
            "a`id`.txt",
            "hi\u{202E}\u{200B}\u{0007}file.txt",
        ] {
            let cleaned = sanitize_filename(payload);
            assert!(!cleaned.is_empty());
            assert!(
                !cleaned.chars().any(|c| matches!(
                    c,
                    '\'' | '`' | '$' | '\u{2018}'..='\u{201F}' | '\u{202E}' | '\u{200B}' | '\u{0007}'
                )),
                "Unsafe character survived in {cleaned:?} from {payload:?}"
            );
        }
        assert_eq!(sanitize_filename("a\u{2019};calc;\u{2019}.txt"), "a;calc;.txt");
        assert_eq!(sanitize_filename("a\u{2018}+$(calc)+\u{2018}.txt"), "a+(calc)+.txt");
        assert!(WINDOWS_SAVE_SCRIPT.contains("$env:CF_SUGGESTED_NAME"));
        assert!(!WINDOWS_SAVE_SCRIPT.contains("'{"));
        assert!(MACOS_SAVE_SCRIPT.contains(r#"system attribute "CF_SUGGESTED_NAME""#));
    }
}
