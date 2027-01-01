//! Native Rust media bridge for dynamic `liblivekit_ffi` probing, SFrame wire
//! framing, per-app game-audio loopback capture, and capture source enumeration.
//!
//! Zero new crate dependencies: uses Unix `dlopen`/`dlsym`/`dlclose` (`extern "C"`)
//! or Windows `windows-sys` `LoadLibraryW`/`GetProcAddress`/`FreeLibrary`,
//! dynamic `x11-dl` for X11 display dimensions, and `pw-record`/`pactl`/`pw-dump`
//! via strict argv arrays (zero shell interpolation).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "linux", test))]
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, State};
#[cfg(target_os = "linux")]
use tauri::Emitter;
use url::Url;
use zeroize::Zeroizing;

pub const APP_AUDIO_EVENT_NAME: &str = "media-app-audio-pcm";
pub const APP_AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const APP_AUDIO_CHANNELS: u16 = 1;
pub const APP_AUDIO_CHUNK_BYTES: usize = 1_920; // 20 ms @ 48 kHz mono s16le

pub const APP_AUDIO_PCM_MAGIC: &[u8; 4] = b"CFAP";
pub const APP_AUDIO_PCM_HEADER_LEN: usize = 12;
pub const APP_AUDIO_FMT_S16LE: u16 = 1;
pub const APP_AUDIO_FMT_F32LE: u16 = 2;

#[cfg(target_os = "windows")]
mod media_windows;
#[cfg(target_os = "macos")]
mod media_macos;

const MEK_LEN: usize = 32;
const MAX_MEK_B64_LEN: usize = 64;
const MAX_TOKEN_LEN: usize = 16 * 1024;
const FORBIDDEN_WS_QUERY_PARAMS: &[&str] = &["token", "access_token", "jwt", "auth"];

#[cfg(any(target_os = "linux", test))]
const SELF_BINARY_PATTERNS: &[&str] = &["campfire-desktop", "campfire-pager", "webkitwebprocess"];

const REQUIRED_FFI_SYMBOLS: &[&[u8]] = &[
    b"livekit_ffi_initialize\0",
    b"livekit_ffi_request\0",
    b"livekit_ffi_drop_handle\0",
    b"livekit_ffi_dispose\0",
];

// ---------------------------------------------------------------------------
// DTOs & Events (1:1 contract with TypeScript bridge)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeMediaCapabilitiesDto {
    pub native_livekit_available: bool,
    pub native_livekit_path: Option<String>,
    pub native_livekit_error: Option<String>,
    pub app_audio_loopback_supported: bool,
    pub app_audio_backend: String,
    pub capture_backend: String,
    pub platform: String,
    #[serde(default)]
    pub preferred_video_codec: String,
    #[serde(default)]
    pub available_video_codecs: Vec<String>,
    #[serde(default)]
    pub capture_diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AudioAppDto {
    pub id: String,
    pub name: String,
    pub pid: Option<u32>,
    pub binary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureSourceDto {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub is_primary: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NativeConnectParams {
    pub livekit_url: String,
    pub token: String,
    pub mek_b64: String,
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub start_mic_enabled: Option<bool>,
    #[serde(default)]
    pub start_cam_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeConnectResultDto {
    pub connected: bool,
    pub e2ee_enabled: bool,
    pub backend: String,
    pub session_id: String,
    pub error: Option<String>,
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Serialize)]
pub struct AppAudioPcmEvent {
    pub target_id: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub pcm_s16le_b64: String,
}

// ---------------------------------------------------------------------------
// Managed State
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LiveKitFfiProbeResult {
    available: bool,
    path: Option<String>,
    error: Option<String>,
}

struct AppAudioCaptureHandle {
    stop_flag: Arc<AtomicBool>,
    done_flag: Arc<AtomicBool>,
    #[cfg(target_os = "linux")]
    child: Arc<Mutex<Option<std::process::Child>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AppAudioCaptureHandle {
    fn stop(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(thread) = self.thread.take() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            while !self.done_flag.load(Ordering::Acquire)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if self.done_flag.load(Ordering::Acquire) {
                let _ = thread.join();
            }
        }
    }
}

struct NativeSessionState {
    active: bool,
    session_id: Option<String>,
    mic_enabled: bool,
    cam_enabled: bool,
}

impl Default for NativeSessionState {
    fn default() -> Self {
        Self {
            active: false,
            session_id: None,
            mic_enabled: false,
            cam_enabled: false,
        }
    }
}

struct NativeMediaInner {
    probe_cache: Mutex<Option<LiveKitFfiProbeResult>>,
    capture: Mutex<Option<AppAudioCaptureHandle>>,
    session: Mutex<NativeSessionState>,
}

pub struct NativeMediaState {
    inner: Arc<NativeMediaInner>,
}

impl Default for NativeMediaState {
    fn default() -> Self {
        Self {
            inner: Arc::new(NativeMediaInner {
                probe_cache: Mutex::new(None),
                capture: Mutex::new(None),
                session: Mutex::new(NativeSessionState::default()),
            }),
        }
    }
}

impl NativeMediaState {
    /// Stop active loopback capture and clear any native session state.
    pub fn stop_all(&self) {
        let handle = self.inner.capture.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = handle {
            h.stop();
        }
        if let Ok(mut session) = self.inner.session.lock() {
            session.active = false;
            session.session_id = None;
            session.mic_enabled = false;
            session.cam_enabled = false;
        }
    }
}

impl Drop for NativeMediaState {
    fn drop(&mut self) {
        self.stop_all();
    }
}

// ---------------------------------------------------------------------------
// Input Validation & Key Material Handling
// ---------------------------------------------------------------------------

pub(crate) fn decode_mek_b64(mek_b64: &str) -> Result<Zeroizing<[u8; MEK_LEN]>, String> {
    let trimmed = mek_b64.trim();
    if trimmed.is_empty() {
        return Err("MEK base64 must not be empty".into());
    }
    if trimmed.len() > MAX_MEK_B64_LEN {
        return Err("MEK base64 exceeds maximum allowed length".into());
    }
    let decoded = Zeroizing::new(
        B64.decode(trimmed)
            .map_err(|e| format!("Invalid MEK base64 encoding: {e}"))?,
    );
    if decoded.len() != MEK_LEN {
        return Err(format!(
            "MEK must be exactly {MEK_LEN} bytes (got {})",
            decoded.len()
        ));
    }
    let mut key = Zeroizing::new([0u8; MEK_LEN]);
    key.copy_from_slice(&decoded[..MEK_LEN]);
    Ok(key)
}

pub(crate) fn validate_livekit_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid LiveKit URL: {e}"))?;
    let scheme = parsed.scheme();
    if scheme != "ws" && scheme != "wss" {
        return Err(format!("Unsupported LiveKit URL scheme: {scheme}"));
    }
    if parsed.host_str().is_none() {
        return Err("LiveKit URL missing host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("LiveKit URL must not contain embedded credentials".into());
    }
    for (k, _) in parsed.query_pairs() {
        let lower = k.to_ascii_lowercase();
        if FORBIDDEN_WS_QUERY_PARAMS.contains(&lower.as_str()) {
            return Err(format!(
                "Query-string auth parameter '{k}' is forbidden in LiveKit URL"
            ));
        }
    }
    if scheme == "ws" {
        let is_loopback = match parsed.host() {
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        if !is_loopback {
            return Err("LiveKit URL must use wss:// for non-loopback hosts".into());
        }
    }
    let _ = crate::net::validate_safe_origin_pub(trimmed)?;
    Ok(parsed)
}

pub(crate) fn validate_livekit_token(token: &str) -> Result<&str, String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("LiveKit token must not be empty".into());
    }
    if trimmed.len() > MAX_TOKEN_LEN {
        return Err("LiveKit token exceeds maximum allowed length".into());
    }
    Ok(trimmed)
}

// ---------------------------------------------------------------------------
// Pure-Rust Protobuf Wire-Encoding Helpers (zeroize-safe for key material)
// ---------------------------------------------------------------------------

pub(crate) fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn encode_tag(field_number: u32, wire_type: u8, out: &mut Vec<u8>) {
    encode_varint(((field_number as u64) << 3) | (wire_type as u64), out);
}

fn encode_bytes_field(field_number: u32, data: &[u8], out: &mut Vec<u8>) {
    encode_tag(field_number, 2, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn encode_string_field(field_number: u32, value: &str, out: &mut Vec<u8>) {
    encode_bytes_field(field_number, value.as_bytes(), out);
}

fn encode_bool_field(field_number: u32, value: bool, out: &mut Vec<u8>) {
    encode_tag(field_number, 0, out);
    out.push(if value { 1 } else { 0 });
}

/// Encode a `SetSharedKey` protobuf payload with field 1 = 32-byte key, field 2 = key_index.
/// Wrapped in `Zeroizing` so key bytes are wiped on drop.
pub(crate) fn encode_set_shared_key_pb(mek: &[u8; MEK_LEN], key_index: u32) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(48));
    encode_bytes_field(1, mek, &mut buf);
    encode_tag(2, 0, &mut buf);
    encode_varint(key_index as u64, &mut buf);
    buf
}

/// Encode a `ConnectRequest` protobuf payload carrying URL, token, E2EE shared key submessage,
/// and initial mic/cam flags. Wrapped in `Zeroizing` so key bytes are wiped on drop.
pub(crate) fn encode_connect_request_pb(
    livekit_url: &str,
    token: &str,
    mek: &[u8; MEK_LEN],
    start_mic: bool,
    start_cam: bool,
) -> Zeroizing<Vec<u8>> {
    let mut e2ee_sub = Zeroizing::new(Vec::with_capacity(40));
    encode_bytes_field(1, mek, &mut e2ee_sub);

    let mut buf = Zeroizing::new(Vec::with_capacity(livekit_url.len() + token.len() + 64));
    encode_string_field(1, livekit_url, &mut buf);
    encode_string_field(2, token, &mut buf);
    encode_bytes_field(3, &e2ee_sub, &mut buf);
    encode_bool_field(4, start_mic, &mut buf);
    encode_bool_field(5, start_cam, &mut buf);
    buf
}

/// Encode a `DisconnectRequest` protobuf payload with field 1 = room_handle.
pub(crate) fn encode_disconnect_request_pb(room_handle: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(12);
    encode_tag(1, 0, &mut buf);
    encode_varint(room_handle, &mut buf);
    buf
}

// ---------------------------------------------------------------------------
// Dynamic `liblivekit_ffi` Loader & Path Validation
// ---------------------------------------------------------------------------

fn expected_ffi_filename() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "livekit_ffi.dll"
    }
    #[cfg(target_os = "macos")]
    {
        "liblivekit_ffi.dylib"
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        "liblivekit_ffi.so"
    }
}

/// Pure path validation (no filesystem I/O) for `CAMPFIRE_LIVEKIT_FFI_PATH` and candidates.
pub(crate) fn validate_livekit_ffi_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("liblivekit_ffi path must not be empty".into());
    }
    if raw.bytes().any(|b| b == 0) {
        return Err("liblivekit_ffi path contains null byte".into());
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err("liblivekit_ffi path must be absolute".into());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("liblivekit_ffi path must not contain '..' components".into());
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "liblivekit_ffi path missing valid filename".to_string())?;
    let lower = fname.to_ascii_lowercase();
    let valid_exact = matches!(
        lower.as_str(),
        "liblivekit_ffi.so" | "livekit_ffi.dll" | "liblivekit_ffi.dylib"
    );
    if !valid_exact {
        return Err(format!(
            "liblivekit_ffi filename '{fname}' must be exactly liblivekit_ffi.so, livekit_ffi.dll, or liblivekit_ffi.dylib"
        ));
    }
    Ok(path.to_path_buf())
}

fn verify_regular_non_symlink_file(path: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing symlink for liblivekit_ffi: '{}'",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "liblivekit_ffi path is not a regular file: '{}'",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        extern "C" {
            fn geteuid() -> u32;
        }
        let euid = unsafe { geteuid() };
        let owner = meta.uid();
        if owner != 0 && owner != euid {
            return Err(format!(
                "Refusing liblivekit_ffi owned by unexpected uid {owner}: '{}'",
                path.display()
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
mod dynlib {
    use super::REQUIRED_FFI_SYMBOLS;
    use std::ffi::{c_char, c_int, c_void, CStr, CString};
    use std::path::Path;

    const RTLD_NOW: c_int = 2;
    #[cfg(target_os = "macos")]
    const RTLD_LOCAL: c_int = 4;
    #[cfg(not(target_os = "macos"))]
    const RTLD_LOCAL: c_int = 0;

    extern "C" {
        fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
        fn dlerror() -> *const c_char;
    }

    struct DlGuard(*mut c_void);

    impl Drop for DlGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = dlclose(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    fn last_dlerror() -> String {
        unsafe {
            let ptr = dlerror();
            if ptr.is_null() {
                "unknown dynamic loader error".to_string()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }

    pub(super) fn probe_and_verify_symbols(path: &Path) -> Result<(), String> {
        let path_str = path
            .to_str()
            .ok_or_else(|| "Non-UTF-8 library path".to_string())?;
        let c_path = CString::new(path_str).map_err(|_| "Library path contains null byte")?;

        let handle = unsafe {
            let _ = dlerror();
            dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_LOCAL)
        };
        if handle.is_null() {
            return Err(format!("dlopen failed: {}", last_dlerror()));
        }
        let _guard = DlGuard(handle);

        for sym in REQUIRED_FFI_SYMBOLS {
            let sym_name = CStr::from_bytes_with_nul(sym)
                .map_err(|_| "Invalid symbol table entry".to_string())?;
            let addr = unsafe {
                let _ = dlerror();
                dlsym(handle, sym_name.as_ptr())
            };
            if addr.is_null() {
                return Err(format!(
                    "Missing required symbol '{}': {}",
                    sym_name.to_string_lossy(),
                    last_dlerror()
                ));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod dynlib {
    use super::REQUIRED_FFI_SYMBOLS;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::HMODULE;
    use windows_sys::Win32::System::LibraryLoader::{FreeLibrary, GetProcAddress, LoadLibraryW};

    struct LibGuard(HMODULE);

    impl Drop for LibGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    pub(super) fn probe_and_verify_symbols(path: &Path) -> Result<(), String> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        wide.push(0);

        let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
        if handle.is_null() {
            return Err(format!(
                "LoadLibraryW failed for '{}' (os error {})",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        let _guard = LibGuard(handle);

        for sym in REQUIRED_FFI_SYMBOLS {
            let proc = unsafe { GetProcAddress(handle, sym.as_ptr()) };
            if proc.is_none() {
                let name = String::from_utf8_lossy(&sym[..sym.len().saturating_sub(1)]);
                return Err(format!("Missing required symbol '{name}'"));
            }
        }
        Ok(())
    }
}

#[cfg(all(not(unix), not(target_os = "windows")))]
mod dynlib {
    use std::path::Path;

    pub(super) fn probe_and_verify_symbols(_path: &Path) -> Result<(), String> {
        Err("Dynamic library loading not supported on this platform".into())
    }
}

fn probe_livekit_ffi() -> LiveKitFfiProbeResult {
    // 1. Explicit env override (validated strictly; if set, never fall through silently).
    if let Ok(env_val) = std::env::var("CAMPFIRE_LIVEKIT_FFI_PATH") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            let path = match validate_livekit_ffi_path(trimmed) {
                Ok(p) => p,
                Err(e) => {
                    return LiveKitFfiProbeResult {
                        available: false,
                        path: None,
                        error: Some(format!("Invalid CAMPFIRE_LIVEKIT_FFI_PATH: {e}")),
                    };
                }
            };
            if let Err(e) = verify_regular_non_symlink_file(&path) {
                return LiveKitFfiProbeResult {
                    available: false,
                    path: Some(path.display().to_string()),
                    error: Some(e),
                };
            }
            return match dynlib::probe_and_verify_symbols(&path) {
                Ok(()) => LiveKitFfiProbeResult {
                    available: true,
                    path: Some(path.display().to_string()),
                    error: None,
                },
                Err(e) => LiveKitFfiProbeResult {
                    available: false,
                    path: Some(path.display().to_string()),
                    error: Some(e),
                },
            };
        }
    }

    // 2. Executable directory probe.
    let mut last_err = format!("{} not found next to executable", expected_ffi_filename());
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            let candidate = dir.join(expected_ffi_filename());
            if let Some(raw) = candidate.to_str() {
                match validate_livekit_ffi_path(raw)
                    .and_then(|p| verify_regular_non_symlink_file(&p).map(|()| p))
                {
                    Ok(valid_path) => match dynlib::probe_and_verify_symbols(&valid_path) {
                        Ok(()) => {
                            return LiveKitFfiProbeResult {
                                available: true,
                                path: Some(valid_path.display().to_string()),
                                error: None,
                            };
                        }
                        Err(e) => last_err = e,
                    },
                    Err(e) => last_err = e,
                }
            }
        }
    }

    LiveKitFfiProbeResult {
        available: false,
        path: None,
        error: Some(last_err),
    }
}

fn get_or_probe_livekit_ffi(inner: &NativeMediaInner) -> LiveKitFfiProbeResult {
    if let Ok(guard) = inner.probe_cache.lock() {
        if let Some(cached) = guard.as_ref() {
            return cached.clone();
        }
    }
    let result = probe_livekit_ffi();
    if let Ok(mut guard) = inner.probe_cache.lock() {
        *guard = Some(result.clone());
    }
    result
}

// ---------------------------------------------------------------------------
// Per-App Game-Audio Loopback Helpers & Validation
// ---------------------------------------------------------------------------

/// Binary `CFAP` header (12 bytes LE):
/// `[0..4] "CFAP" | [4..8] sample_rate u32 | [8..10] channels u16 | [10..12] format u16 | [12..] pcm`
pub fn encode_app_audio_pcm_frame(
    sample_rate: u32,
    channels: u16,
    sample_format: u16,
    pcm_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(APP_AUDIO_PCM_HEADER_LEN + pcm_bytes.len());
    out.extend_from_slice(APP_AUDIO_PCM_MAGIC);
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_format.to_le_bytes());
    out.extend_from_slice(pcm_bytes);
    out
}

pub fn decode_app_audio_pcm_frame(frame: &[u8]) -> Result<(u32, u16, u16, &[u8]), String> {
    if frame.len() < APP_AUDIO_PCM_HEADER_LEN {
        return Err("CFAP frame truncated: shorter than 12-byte header".into());
    }
    if &frame[0..4] != APP_AUDIO_PCM_MAGIC {
        return Err("CFAP frame invalid magic bytes".into());
    }
    let sample_rate = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]);
    if !(8_000..=192_000).contains(&sample_rate) {
        return Err(format!("CFAP frame invalid sample rate: {sample_rate}"));
    }
    let channels = u16::from_le_bytes([frame[8], frame[9]]);
    if !(1..=8).contains(&channels) {
        return Err(format!("CFAP frame invalid channel count: {channels}"));
    }
    let sample_format = u16::from_le_bytes([frame[10], frame[11]]);
    let sample_width = match sample_format {
        APP_AUDIO_FMT_S16LE => 2usize,
        APP_AUDIO_FMT_F32LE => 4usize,
        _ => return Err(format!("CFAP frame invalid sample format: {sample_format}")),
    };
    let payload = &frame[APP_AUDIO_PCM_HEADER_LEN..];
    let frame_stride = (channels as usize) * sample_width;
    if payload.len() % frame_stride != 0 {
        return Err("CFAP frame payload not aligned to sample width * channels".into());
    }
    Ok((sample_rate, channels, sample_format, payload))
}

pub fn convert_f32_interleaved_to_s16le_mono(samples: &[f32], channels: usize) -> Vec<u8> {
    if channels == 0 || samples.is_empty() {
        return Vec::new();
    }
    let frames = samples.len() / channels;
    let mut out = Vec::with_capacity(frames * 2);
    for f in 0..frames {
        let base = f * channels;
        let mut sum = 0.0f32;
        for c in 0..channels {
            let s = samples[base + c];
            sum += if s.is_finite() { s } else { 0.0 };
        }
        let mono = (sum / channels as f32).clamp(-1.0, 1.0);
        let q = (mono * 32767.0).round() as i16;
        out.extend_from_slice(&q.to_le_bytes());
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessLoopbackTarget {
    IncludeProcessTree(u32),
    ExcludeSelfTree(u32),
}

pub fn resolve_process_loopback_target(
    target_id: Option<&str>,
    self_pid: u32,
) -> Result<ProcessLoopbackTarget, String> {
    let Some(raw) = target_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(ProcessLoopbackTarget::ExcludeSelfTree(self_pid));
    };
    if raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid process loopback target id: expected numeric PID".into());
    }
    let pid = raw
        .parse::<u32>()
        .map_err(|_| "Invalid process loopback target id: PID out of range".to_string())?;
    if pid == 0 {
        return Err("Invalid process loopback target id: PID 0 is not allowed".into());
    }
    if pid == self_pid {
        return Err("Cannot capture Campfire's own process audio (echo prevention)".into());
    }
    Ok(ProcessLoopbackTarget::IncludeProcessTree(pid))
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_valid_audio_target_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 8 && id.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_valid_monitor_source(name: &str) -> bool {
    if name.starts_with('-') {
        return false;
    }
    let Some(prefix) = name.strip_suffix(".monitor") else {
        return false;
    };
    !prefix.is_empty()
        && prefix.len() <= 128
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_pw_record_args_with_channels(
    target: &str,
    is_monitor: bool,
    channels: u16,
) -> Result<Vec<String>, String> {
    if channels != 1 && channels != 2 {
        return Err(format!("Unsupported PipeWire channel count: {channels}"));
    }
    if is_monitor {
        if !is_valid_monitor_source(target) {
            return Err("Invalid monitor audio source name".into());
        }
        Ok(vec![
            "--rate".into(),
            APP_AUDIO_SAMPLE_RATE.to_string(),
            "--channels".into(),
            channels.to_string(),
            "--format".into(),
            "s16".into(),
            "--raw".into(),
            "--properties".into(),
            "stream.capture.sink=true".into(),
            "--target".into(),
            target.to_string(),
            "-".into(),
        ])
    } else {
        if !is_valid_audio_target_id(target) {
            return Err("Invalid audio app target id".into());
        }
        Ok(vec![
            "--rate".into(),
            APP_AUDIO_SAMPLE_RATE.to_string(),
            "--channels".into(),
            channels.to_string(),
            "--format".into(),
            "s16".into(),
            "--raw".into(),
            "--target".into(),
            target.to_string(),
            "-".into(),
        ])
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_pw_record_args(target: &str, is_monitor: bool) -> Result<Vec<String>, String> {
    build_pw_record_args_with_channels(target, is_monitor, APP_AUDIO_CHANNELS)
}

#[cfg(any(target_os = "linux", target_os = "windows", feature = "native-audio-transport"))]
#[allow(dead_code)]
pub(crate) const NATIVE_SCREEN_AUDIO_CHANNELS: u16 = 2;
#[cfg(any(target_os = "linux", target_os = "windows", feature = "native-audio-transport"))]
#[allow(dead_code)]
pub(crate) const NATIVE_SCREEN_AUDIO_FRAME_SAMPLES: usize = 480 * 2; // 10 ms @ 48 kHz stereo

#[allow(dead_code)]
pub(crate) struct NativePcmLoopbackHandle {
    stop_flag: Arc<AtomicBool>,
    done_flag: Arc<AtomicBool>,
    #[cfg(target_os = "linux")]
    child: Arc<Mutex<Option<std::process::Child>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl NativePcmLoopbackHandle {
    #[allow(dead_code)]
    pub fn stop(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(thread) = self.thread.take() {
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            while !self.done_flag.load(Ordering::Acquire)
                && std::time::Instant::now() < deadline
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            if self.done_flag.load(Ordering::Acquire) {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for NativePcmLoopbackHandle {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[allow(dead_code)]
pub(crate) fn start_native_stereo_app_audio_capture(
    target_id: Option<String>,
    frame_tx: tokio::sync::mpsc::Sender<Vec<i16>>,
) -> Result<NativePcmLoopbackHandle, String> {
    #[cfg(target_os = "linux")]
    {
        let (resolved_target, is_monitor) = match target_id.as_deref().map(str::trim) {
            None | Some("") => (resolve_default_monitor_source()?, true),
            Some(t) if is_valid_audio_target_id(t) => {
                let allowed = list_linux_audio_apps();
                if !allowed.iter().any(|a| a.id == t) {
                    return Err(format!(
                        "Audio capture target '{t}' is unavailable or belongs to Campfire (excluded to prevent voice echo)"
                    ));
                }
                (t.to_string(), false)
            }
            Some(t) if is_valid_monitor_source(t) => (t.to_string(), true),
            Some(_) => {
                return Err(
                    "Invalid audio capture target: must be a numeric sink-input id or valid .monitor source"
                        .into(),
                );
            }
        };

        let args = build_pw_record_args_with_channels(
            &resolved_target,
            is_monitor,
            NATIVE_SCREEN_AUDIO_CHANNELS,
        )?;
        let mut child = std::process::Command::new("pw-record")
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to spawn pw-record (stereo): {e}"))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Failed to attach stdout pipe to pw-record (stereo)".to_string())?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let done_flag = Arc::new(AtomicBool::new(false));
        let child_arc = Arc::new(Mutex::new(Some(child)));
        let thread_stop = Arc::clone(&stop_flag);
        let thread_done = Arc::clone(&done_flag);
        let thread_child = Arc::clone(&child_arc);

        let thread = std::thread::Builder::new()
            .name("campfire-native-screen-audio".into())
            .spawn(move || {
                use std::io::Read;
                const CHUNK_BYTES: usize = NATIVE_SCREEN_AUDIO_FRAME_SAMPLES * 2;
                let mut buf = [0u8; CHUNK_BYTES];
                let mut filled = 0usize;
                while !thread_stop.load(Ordering::Relaxed) {
                    match stdout.read(&mut buf[filled..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            filled += n;
                            if filled == CHUNK_BYTES {
                                let mut pcm = Vec::with_capacity(NATIVE_SCREEN_AUDIO_FRAME_SAMPLES);
                                for chunk in buf.chunks_exact(2) {
                                    pcm.push(i16::from_le_bytes([chunk[0], chunk[1]]));
                                }
                                let _ = frame_tx.try_send(pcm);
                                filled = 0;
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if let Ok(mut guard) = thread_child.lock() {
                    if let Some(mut c) = guard.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                }
                thread_done.store(true, Ordering::Release);
            })
            .map_err(|e| {
                if let Ok(mut guard) = child_arc.lock() {
                    if let Some(mut c) = guard.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                }
                format!("Failed to start native stereo audio loopback thread: {e}")
            })?;

        Ok(NativePcmLoopbackHandle {
            stop_flag,
            done_flag,
            child: child_arc,
            thread: Some(thread),
        })
    }
    #[cfg(target_os = "windows")]
    {
        media_windows::start_windows_native_stereo_pcm_loopback(target_id, frame_tx)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (target_id, frame_tx);
        Err("Native stereo app audio loopback is not yet available on this platform.".into())
    }
}

#[cfg(any(target_os = "linux", test))]
fn is_excluded_self_binary(name: Option<&str>) -> bool {
    let Some(s) = name else {
        return false;
    };
    let lower = s.to_ascii_lowercase();
    SELF_BINARY_PATTERNS.iter().any(|pat| lower.contains(pat))
}

#[cfg(any(target_os = "linux", test))]
fn json_u32_field(val: Option<&serde_json::Value>) -> Option<u32> {
    match val {
        Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn json_non_empty_str<'a>(val: Option<&'a serde_json::Value>) -> Option<&'a str> {
    val.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_pactl_sink_inputs_json(raw: &str, excluded_pids: &HashSet<u32>) -> Vec<AudioAppDto> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(index) = json_u32_field(item.get("index")) else {
            continue;
        };
        let id = index.to_string();
        if !is_valid_audio_target_id(&id) {
            continue;
        }
        let props = item.get("properties");
        let pid = json_u32_field(props.and_then(|p| p.get("application.process.id")));
        if let Some(p) = pid {
            if excluded_pids.contains(&p) {
                continue;
            }
        }
        let binary = json_non_empty_str(props.and_then(|p| p.get("application.process.binary")));
        let app_name = json_non_empty_str(props.and_then(|p| p.get("application.name")));
        let media_name = json_non_empty_str(props.and_then(|p| p.get("media.name")));
        if is_excluded_self_binary(binary)
            || is_excluded_self_binary(app_name)
            || is_excluded_self_binary(media_name)
        {
            continue;
        }
        let name = app_name
            .or(media_name)
            .or(binary)
            .map(str::to_string)
            .unwrap_or_else(|| format!("App {id}"));
        out.push(AudioAppDto {
            id,
            name,
            pid,
            binary: binary.map(str::to_string),
        });
    }
    out
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_pw_dump_audio_apps(raw: &str, excluded_pids: &HashSet<u32>) -> Vec<AudioAppDto> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if item.get("type").and_then(|v| v.as_str()) != Some("PipeWire:Interface:Node") {
            continue;
        }
        let Some(props) = item.get("info").and_then(|i| i.get("props")) else {
            continue;
        };
        if props.get("media.class").and_then(|v| v.as_str()) != Some("Stream/Output/Audio") {
            continue;
        }
        let Some(node_id) = json_u32_field(item.get("id")) else {
            continue;
        };
        let id = node_id.to_string();
        if !is_valid_audio_target_id(&id) {
            continue;
        }
        let pid = json_u32_field(props.get("application.process.id"));
        if let Some(p) = pid {
            if excluded_pids.contains(&p) {
                continue;
            }
        }
        let binary = json_non_empty_str(props.get("application.process.binary"));
        let app_name = json_non_empty_str(props.get("application.name"));
        let node_desc = json_non_empty_str(props.get("node.description"));
        let media_name = json_non_empty_str(props.get("media.name"));
        let node_name = json_non_empty_str(props.get("node.name"));
        if is_excluded_self_binary(binary)
            || is_excluded_self_binary(app_name)
            || is_excluded_self_binary(media_name)
            || is_excluded_self_binary(node_name)
        {
            continue;
        }
        let name = app_name
            .or(node_desc)
            .or(media_name)
            .or(binary)
            .or(node_name)
            .map(str::to_string)
            .unwrap_or_else(|| format!("App {id}"));
        out.push(AudioAppDto {
            id,
            name,
            pid,
            binary: binary.map(str::to_string),
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn read_ppid_from_stat(stat_path: &Path) -> Option<u32> {
    let stat = std::fs::read_to_string(stat_path).ok()?;
    let close_idx = stat.rfind(')')?;
    let mut fields = stat[close_idx + 1..].split_whitespace();
    let _state = fields.next();
    fields.next()?.parse::<u32>().ok()
}

#[cfg(target_os = "linux")]
fn collect_excluded_self_pids() -> HashSet<u32> {
    let self_pid = std::process::id();
    let mut children_map = std::collections::HashMap::<u32, Vec<u32>>::new();
    let mut self_ppid = None;
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Some(ppid) = read_ppid_from_stat(&entry.path().join("stat")) else {
                continue;
            };
            if pid == self_pid && ppid > 1 {
                self_ppid = Some(ppid);
            }
            children_map.entry(ppid).or_default().push(pid);
        }
    }
    let mut excluded = HashSet::new();
    if let Some(ppid) = self_ppid {
        excluded.insert(ppid);
    }
    let mut stack = vec![self_pid];
    while let Some(pid) = stack.pop() {
        if excluded.insert(pid) {
            if let Some(kids) = children_map.get(&pid) {
                stack.extend(kids.iter().copied());
            }
        }
    }
    excluded
}

#[cfg(target_os = "linux")]
fn run_cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

#[cfg(target_os = "linux")]
fn list_linux_audio_apps() -> Vec<AudioAppDto> {
    let excluded = collect_excluded_self_pids();
    if let Some(json) = run_cmd_stdout("pactl", &["--format=json", "list", "sink-inputs"]) {
        let apps = parse_pactl_sink_inputs_json(&json, &excluded);
        if !apps.is_empty() {
            return apps;
        }
    }
    if let Some(pw) = run_cmd_stdout("pw-dump", &[]) {
        return parse_pw_dump_audio_apps(&pw, &excluded);
    }
    Vec::new()
}

#[cfg(target_os = "linux")]
fn resolve_default_monitor_source() -> Result<String, String> {
    let raw = run_cmd_stdout("pactl", &["get-default-sink"])
        .ok_or_else(|| "Could not determine default output sink via pactl".to_string())?;
    let trimmed = raw.trim();
    let candidate = if trimmed.ends_with(".monitor") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.monitor")
    };
    if !is_valid_monitor_source(&candidate) {
        return Err("Resolved default monitor source name failed validation".into());
    }
    Ok(candidate)
}

#[cfg(target_os = "linux")]
fn start_linux_app_audio_capture(
    app: AppHandle,
    inner: &NativeMediaInner,
    target_id: Option<String>,
    on_pcm: Option<tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>>,
) -> Result<bool, String> {
    // Stop any previous capture cleanly first.
    let existing = inner.capture.lock().ok().and_then(|mut g| g.take());
    if let Some(h) = existing {
        h.stop();
    }

    let (resolved_target, is_monitor) = match target_id.as_deref().map(str::trim) {
        None | Some("") => (resolve_default_monitor_source()?, true),
        Some(t) if is_valid_audio_target_id(t) => {
            // Re-verify against the self-excluded audio app list to prevent PID/echo bypass.
            let allowed = list_linux_audio_apps();
            if !allowed.iter().any(|a| a.id == t) {
                return Err(format!(
                    "Audio capture target '{t}' is unavailable or belongs to Campfire (excluded to prevent voice echo)"
                ));
            }
            (t.to_string(), false)
        }
        Some(t) if is_valid_monitor_source(t) => (t.to_string(), true),
        Some(_) => {
            return Err(
                "Invalid audio capture target: must be a numeric sink-input id or valid .monitor source"
                    .into(),
            );
        }
    };

    let args = build_pw_record_args(&resolved_target, is_monitor)?;
    let mut child = std::process::Command::new("pw-record")
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed to spawn pw-record: {e}"))?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to attach stdout pipe to pw-record".to_string())?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let done_flag = Arc::new(AtomicBool::new(false));
    let child_arc = Arc::new(Mutex::new(Some(child)));
    let thread_stop = Arc::clone(&stop_flag);
    let thread_done = Arc::clone(&done_flag);
    let thread_child = Arc::clone(&child_arc);
    let target_label = resolved_target;

    let thread = std::thread::Builder::new()
        .name("campfire-app-audio-loopback".into())
        .spawn(move || {
            use std::io::Read;
            let mut buf = [0u8; APP_AUDIO_CHUNK_BYTES];
            let mut filled = 0usize;
            while !thread_stop.load(Ordering::Relaxed) {
                match stdout.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        filled += n;
                        if filled == APP_AUDIO_CHUNK_BYTES {
                            if let Some(ref ch) = on_pcm {
                                let frame = encode_app_audio_pcm_frame(
                                    APP_AUDIO_SAMPLE_RATE,
                                    APP_AUDIO_CHANNELS,
                                    APP_AUDIO_FMT_S16LE,
                                    &buf,
                                );
                                if ch.send(tauri::ipc::InvokeResponseBody::Raw(frame)).is_err() {
                                    break;
                                }
                            } else {
                                let event = AppAudioPcmEvent {
                                    target_id: target_label.clone(),
                                    sample_rate: APP_AUDIO_SAMPLE_RATE,
                                    channels: APP_AUDIO_CHANNELS,
                                    pcm_s16le_b64: B64.encode(buf),
                                };
                                let _ = app.emit_to("main", APP_AUDIO_EVENT_NAME, event);
                            }
                            filled = 0;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            if let Ok(mut guard) = thread_child.lock() {
                if let Some(mut c) = guard.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
            thread_done.store(true, Ordering::Release);
        })
        .map_err(|e| {
            if let Ok(mut guard) = child_arc.lock() {
                if let Some(mut c) = guard.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
            format!("Failed to start audio loopback reader thread: {e}")
        })?;

    if let Ok(mut guard) = inner.capture.lock() {
        *guard = Some(AppAudioCaptureHandle {
            stop_flag,
            done_flag,
            child: child_arc,
            thread: Some(thread),
        });
    } else {
        let handle = AppAudioCaptureHandle {
            stop_flag,
            done_flag,
            child: child_arc,
            thread: Some(thread),
        };
        handle.stop();
        return Err("Failed to lock capture state".into());
    }
    Ok(true)
}

#[cfg(target_os = "windows")]
fn list_windows_audio_apps() -> Vec<AudioAppDto> {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
    };

    struct Ctx {
        self_pid: u32,
        apps: Vec<AudioAppDto>,
        seen_pids: std::collections::HashSet<u32>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam as *mut Ctx);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 || pid == ctx.self_pid || !ctx.seen_pids.insert(pid) {
            return 1;
        }
        let mut title = [0u16; 256];
        let len = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
        if len <= 0 {
            return 1;
        }
        let name = String::from_utf16_lossy(&title[..len as usize]).trim().to_string();
        if name.is_empty() {
            return 1;
        }
        ctx.apps.push(AudioAppDto {
            id: pid.to_string(),
            name,
            pid: Some(pid),
            binary: None,
        });
        1
    }

    let mut ctx = Ctx {
        self_pid: std::process::id(),
        apps: Vec::new(),
        seen_pids: std::collections::HashSet::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_proc), &mut ctx as *mut Ctx as LPARAM);
    }
    ctx.apps
}

// ---------------------------------------------------------------------------
// Capture Source Enumeration
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn list_linux_capture_sources() -> Vec<CaptureSourceDto> {
    let mut sources = Vec::new();
    let has_wayland = std::env::var("WAYLAND_DISPLAY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let has_x11 = std::env::var("DISPLAY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);

    if has_wayland {
        sources.push(CaptureSourceDto {
            id: "wayland-portal".into(),
            kind: "portal".into(),
            name: "Screen / Window (Wayland Portal)".into(),
            width: None,
            height: None,
            is_primary: true,
        });
    }

    if has_x11 {
        let (width, height) = if let Ok(xlib) = x11_dl::xlib::Xlib::open() {
            unsafe {
                let dpy = (xlib.XOpenDisplay)(std::ptr::null());
                if !dpy.is_null() {
                    let screen = (xlib.XDefaultScreen)(dpy);
                    let w = (xlib.XDisplayWidth)(dpy, screen);
                    let h = (xlib.XDisplayHeight)(dpy, screen);
                    (xlib.XCloseDisplay)(dpy);
                    let w_opt = u32::try_from(w).ok().filter(|&v| v > 0);
                    let h_opt = u32::try_from(h).ok().filter(|&v| v > 0);
                    (w_opt, h_opt)
                } else {
                    (None, None)
                }
            }
        } else {
            (None, None)
        };
        sources.push(CaptureSourceDto {
            id: "x11-root".into(),
            kind: "screen".into(),
            name: "Primary Display (X11)".into(),
            width,
            height,
            is_primary: !has_wayland,
        });
    }

    sources
}

#[cfg(any(target_os = "linux", test))]
fn build_linux_capture_probe(
    has_wayland: bool,
    has_x11: bool,
    portal_available: bool,
    pipewire_available: bool,
    has_vp8enc: bool,
    has_h264enc: bool,
) -> (String, String, Vec<String>, Vec<String>) {
    let capture_backend = if has_wayland {
        "wayland-portal".to_string()
    } else if has_x11 {
        "x11-xshm".to_string()
    } else {
        "none".to_string()
    };

    let mut codecs = Vec::new();
    if has_vp8enc {
        codecs.push("vp8".to_string());
    }
    if has_h264enc {
        codecs.push("h264".to_string());
    }
    let preferred = if codecs.iter().any(|c| c == "vp8") {
        "vp8".to_string()
    } else if codecs.iter().any(|c| c == "h264") {
        "h264".to_string()
    } else {
        "vp8".to_string()
    };

    let mut diagnostics = Vec::new();
    if has_wayland && !portal_available {
        diagnostics.push(
            "Wayland detected, but org.freedesktop.portal.ScreenCast is unavailable (install xdg-desktop-portal and your compositor's portal backend).".to_string(),
        );
    }
    if (has_wayland || has_x11) && !pipewire_available {
        diagnostics.push(
            "PipeWire socket not detected; screen capture and per-app audio loopback require PipeWire (pipewire + pipewire-pulse).".to_string(),
        );
    }
    if !has_vp8enc && !has_h264enc {
        diagnostics.push(
            "No GStreamer VP8/H.264 video encoders detected (gst-inspect-1.0); install gst-plugins-good (vp8enc) or gst-plugins-bad/ugly (openh264enc/x264enc).".to_string(),
        );
    }
    (capture_backend, preferred, codecs, diagnostics)
}

#[cfg(target_os = "linux")]
fn gst_plugin_exists(element: &str) -> bool {
    std::process::Command::new("gst-inspect-1.0")
        .arg(element)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn probe_wayland_screencast_portal() -> bool {
    // Check D-Bus owner using existing tokio-enabled zbus feature (zero extra crates).
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return false;
    };
    rt.block_on(async {
        let Ok(Ok(conn)) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            zbus::Connection::session(),
        )
        .await
        else {
            return false;
        };
        let proxy_res = zbus::fdo::DBusProxy::new(&conn).await;
        let Ok(proxy) = proxy_res else {
            return false;
        };
        let Ok(name) = zbus::names::BusName::try_from("org.freedesktop.portal.Desktop") else {
            return false;
        };
        tokio::time::timeout(
            std::time::Duration::from_millis(250),
            proxy.name_has_owner(name),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(false)
    })
}

#[cfg(target_os = "linux")]
fn probe_linux_capture_stack() -> (String, String, Vec<String>, Vec<String>) {
    let has_wayland = std::env::var("WAYLAND_DISPLAY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let has_x11 = std::env::var("DISPLAY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let portal_available = if has_wayland {
        probe_wayland_screencast_portal()
    } else {
        false
    };
    let pipewire_available = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .map(|dir| std::path::Path::new(&dir).join("pipewire-0").exists())
        .unwrap_or(false)
        || std::process::Command::new("pactl")
            .arg("info")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    let has_vp8enc = gst_plugin_exists("vp8enc");
    let has_h264enc = gst_plugin_exists("x264enc") || gst_plugin_exists("openh264enc");
    build_linux_capture_probe(
        has_wayland,
        has_x11,
        portal_available,
        pipewire_available,
        has_vp8enc,
        has_h264enc,
    )
}

fn platform_capabilities(probe: LiveKitFfiProbeResult) -> NativeMediaCapabilitiesDto {
    #[cfg(target_os = "linux")]
    let (
        app_audio_loopback_supported,
        app_audio_backend,
        capture_backend,
        platform,
        preferred_video_codec,
        available_video_codecs,
        capture_diagnostics,
    ) = {
        let (cap_backend, pref_codec, avail_codecs, diags) = probe_linux_capture_stack();
        (
            true,
            "pipewire-pulse".to_string(),
            cap_backend,
            "linux".to_string(),
            pref_codec,
            avail_codecs,
            diags,
        )
    };
    #[cfg(target_os = "windows")]
    let (
        app_audio_loopback_supported,
        app_audio_backend,
        capture_backend,
        platform,
        preferred_video_codec,
        available_video_codecs,
        capture_diagnostics,
    ) = (
        true,
        "wasapi-process-loopback".to_string(),
        "dxgi-wgc".to_string(),
        "windows".to_string(),
        "h264".to_string(),
        vec!["h264".to_string(), "vp8".to_string()],
        Vec::new(),
    );
    #[cfg(target_os = "macos")]
    let (
        app_audio_loopback_supported,
        app_audio_backend,
        capture_backend,
        platform,
        preferred_video_codec,
        available_video_codecs,
        capture_diagnostics,
    ) = {
        let sck = media_macos::is_screencapturekit_available();
        (
            sck,
            if sck {
                "screencapturekit-audio".to_string()
            } else {
                "screencapturekit-unavailable".to_string()
            },
            "screencapturekit".to_string(),
            "macos".to_string(),
            "h264".to_string(),
            vec!["h264".to_string(), "vp8".to_string()],
            if sck {
                Vec::new()
            } else {
                vec!["ScreenCaptureKit.framework not available (requires macOS 13+).".to_string()]
            },
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let (
        app_audio_loopback_supported,
        app_audio_backend,
        capture_backend,
        platform,
        preferred_video_codec,
        available_video_codecs,
        capture_diagnostics,
    ) = (
        false,
        "unsupported".to_string(),
        "none".to_string(),
        std::env::consts::OS.to_string(),
        "vp8".to_string(),
        vec!["vp8".to_string()],
        Vec::new(),
    );

    NativeMediaCapabilitiesDto {
        native_livekit_available: probe.available,
        native_livekit_path: probe.path,
        native_livekit_error: probe.error,
        app_audio_loopback_supported,
        app_audio_backend,
        capture_backend,
        platform,
        preferred_video_codec,
        available_video_codecs,
        capture_diagnostics,
    }
}

// ---------------------------------------------------------------------------
// Tauri Commands (all restricted to main window)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn media_native_capabilities(
    window: tauri::WebviewWindow,
    _state: State<'_, NativeMediaState>,
) -> Result<NativeMediaCapabilitiesDto, String> {
    crate::require_main_window(&window)?;
    let probe = LiveKitFfiProbeResult {
        available: false,
        path: None,
        error: Some("Native liblivekit_ffi transport is disabled; using JS LiveKit transport".into()),
    };
    tokio::task::spawn_blocking(move || platform_capabilities(probe))
        .await
        .map_err(|e| format!("Failed to probe native media capabilities: {e}"))
}

#[tauri::command]
pub async fn media_list_audio_apps(
    window: tauri::WebviewWindow,
) -> Result<Vec<AudioAppDto>, String> {
    crate::require_main_window(&window)?;
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(list_linux_audio_apps)
            .await
            .map_err(|e| format!("Audio app enumeration failed: {e}"))
    }
    #[cfg(target_os = "windows")]
    {
        tokio::task::spawn_blocking(list_windows_audio_apps)
            .await
            .map_err(|e| format!("Audio app enumeration failed: {e}"))
    }
    #[cfg(target_os = "macos")]
    {
        tokio::task::spawn_blocking(media_macos::list_macos_audio_apps)
            .await
            .map_err(|e| format!("Audio app enumeration failed: {e}"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Ok(Vec::new())
    }
}

#[tauri::command]
pub async fn media_start_app_audio_capture(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, NativeMediaState>,
    target_id: Option<String>,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    #[cfg(target_os = "linux")]
    {
        let inner = Arc::clone(&state.inner);
        tokio::task::spawn_blocking(move || {
            start_linux_app_audio_capture(app, &inner, target_id, None)
        })
        .await
        .map_err(|e| format!("Failed to start app audio capture: {e}"))?
    }
    #[cfg(target_os = "windows")]
    {
        let _ = (app, state, target_id);
        Err("Windows WASAPI process loopback requires media_start_app_audio_capture_channel".into())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (app, state, target_id);
        Err("macOS ScreenCaptureKit audio capture requires media_start_app_audio_capture_channel".into())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (app, state, target_id);
        Err("Per-app audio loopback capture is not supported on this platform".into())
    }
}

#[tauri::command]
pub async fn media_start_app_audio_capture_channel(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, NativeMediaState>,
    target_id: Option<String>,
    on_pcm: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    #[cfg(target_os = "linux")]
    {
        let inner = Arc::clone(&state.inner);
        tokio::task::spawn_blocking(move || {
            start_linux_app_audio_capture(app, &inner, target_id, Some(on_pcm))
        })
        .await
        .map_err(|e| format!("Failed to start app audio capture: {e}"))?
    }
    #[cfg(target_os = "windows")]
    {
        let _ = app;
        let inner = Arc::clone(&state.inner);
        tokio::task::spawn_blocking(move || {
            media_windows::start_windows_app_audio_capture(&inner, target_id, Some(on_pcm))
        })
        .await
        .map_err(|e| format!("Failed to start Windows WASAPI app audio capture: {e}"))?
    }
    #[cfg(target_os = "macos")]
    {
        let _ = app;
        let inner = Arc::clone(&state.inner);
        tokio::task::spawn_blocking(move || {
            media_macos::start_macos_app_audio_capture(&inner, target_id, Some(on_pcm))
        })
        .await
        .map_err(|e| format!("Failed to start macOS ScreenCaptureKit audio capture: {e}"))?
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (app, state, target_id, on_pcm);
        Err("Per-app audio loopback capture is not supported on this platform".into())
    }
}

#[tauri::command]
pub async fn media_stop_app_audio_capture(
    window: tauri::WebviewWindow,
    state: State<'_, NativeMediaState>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let inner = Arc::clone(&state.inner);
    tokio::task::spawn_blocking(move || {
        let handle = inner.capture.lock().ok().and_then(|mut g| g.take());
        if let Some(h) = handle {
            h.stop();
        }
    })
    .await
    .map_err(|e| format!("Failed to stop app audio capture: {e}"))
}

#[tauri::command]
pub async fn media_list_capture_sources(
    window: tauri::WebviewWindow,
) -> Result<Vec<CaptureSourceDto>, String> {
    crate::require_main_window(&window)?;
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(list_linux_capture_sources)
            .await
            .map_err(|e| format!("Capture source enumeration failed: {e}"))
    }
    #[cfg(target_os = "windows")]
    {
        Ok(tokio::task::spawn_blocking(|| {
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
            };
            let w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
            let h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
            vec![CaptureSourceDto {
                id: "dxgi-primary".into(),
                kind: "screen".into(),
                name: "Primary Display (DXGI/WGC)".into(),
                width: u32::try_from(w).ok().filter(|&v| v > 0),
                height: u32::try_from(h).ok().filter(|&v| v > 0),
                is_primary: true,
            }]
        })
        .await
        .map_err(|e| format!("Capture source enumeration failed: {e}"))?)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Ok(Vec::new())
    }
}

#[tauri::command]
pub async fn media_native_connect(
    window: tauri::WebviewWindow,
    _app: AppHandle,
    state: State<'_, NativeMediaState>,
    params: NativeConnectParams,
) -> Result<NativeConnectResultDto, String> {
    crate::require_main_window(&window)?;

    let parsed_url = validate_livekit_url(&params.livekit_url)?;
    let token = validate_livekit_token(&params.token)?;
    if let Some(ref server_url) = params.server_url {
        let trimmed = server_url.trim();
        if !trimmed.is_empty() {
            let _ = crate::net::validate_safe_origin_pub(trimmed)?;
        }
    }
    // Decode into Zeroizing<[u8; 32]> — automatically zeroized on all return paths.
    let mek = decode_mek_b64(&params.mek_b64)?;
    let start_mic = params.start_mic_enabled.unwrap_or(false);
    let start_cam = params.start_cam_enabled.unwrap_or(false);

    // Prepare protobuf request frame in Zeroizing buffer so key material is wiped on drop.
    let _connect_pb =
        encode_connect_request_pb(parsed_url.as_str(), token, &mek, start_mic, start_cam);

    let inner = Arc::clone(&state.inner);
    let probe = tokio::task::spawn_blocking(move || get_or_probe_livekit_ffi(&inner))
        .await
        .map_err(|e| format!("Native liblivekit_ffi probe failed: {e}"))?;

    // Explicit drop guarantees key material zeroization before returning error.
    drop(_connect_pb);
    drop(mek);

    if !probe.available {
        return Err(format!(
            "Native liblivekit_ffi unavailable: {}",
            probe
                .error
                .unwrap_or_else(|| "library not found".to_string())
        ));
    }

    Err(
        "Native liblivekit_ffi loaded (symbols verified); active SFrame transport uses LiveKitJsMediaTransport in this build"
            .into(),
    )
}

#[tauri::command]
pub fn media_native_disconnect(
    window: tauri::WebviewWindow,
    state: State<'_, NativeMediaState>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let _disconnect_pb = encode_disconnect_request_pb(0);
    if let Ok(mut session) = state.inner.session.lock() {
        session.active = false;
        session.session_id = None;
        session.mic_enabled = false;
        session.cam_enabled = false;
    }
    Ok(())
}

#[tauri::command]
pub fn media_native_update_sframe_key(
    window: tauri::WebviewWindow,
    state: State<'_, NativeMediaState>,
    mek_b64: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let mek = decode_mek_b64(&mek_b64)?;
    let _pb = encode_set_shared_key_pb(&mek, 0);
    drop(_pb);
    drop(mek);

    let active = state
        .inner
        .session
        .lock()
        .map(|s| s.active)
        .unwrap_or(false);
    if !active {
        return Err(
            "No active native media session; SFrame key update uses LiveKitJsMediaTransport".into(),
        );
    }
    Ok(())
}

#[tauri::command]
pub fn media_native_set_mic(
    window: tauri::WebviewWindow,
    state: State<'_, NativeMediaState>,
    enabled: bool,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let mut session = state
        .inner
        .session
        .lock()
        .map_err(|_| "Native media session lock poisoned".to_string())?;
    if !session.active {
        return Err("No active native media session".into());
    }
    session.mic_enabled = enabled;
    Ok(())
}

#[tauri::command]
pub fn media_native_set_cam(
    window: tauri::WebviewWindow,
    state: State<'_, NativeMediaState>,
    enabled: bool,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let mut session = state
        .inner
        .session
        .lock()
        .map_err(|_| "Native media session lock poisoned".to_string())?;
    if !session.active {
        return Err("No active native media session".into());
    }
    session.cam_enabled = enabled;
    Ok(())
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mek_b64_validation_requires_exact_32_bytes() {
        let valid_raw = [0xABu8; 32];
        let valid_b64 = B64.encode(valid_raw);
        let decoded = decode_mek_b64(&valid_b64).expect("32-byte MEK must succeed");
        assert_eq!(*decoded, valid_raw);

        assert!(decode_mek_b64("").is_err());
        assert!(decode_mek_b64("   ").is_err());
        assert!(decode_mek_b64("!!!not-base64!!!").is_err());
        assert!(decode_mek_b64(&B64.encode([0u8; 16])).is_err());
        assert!(decode_mek_b64(&B64.encode([0u8; 31])).is_err());
        assert!(decode_mek_b64(&B64.encode([0u8; 33])).is_err());
        assert!(decode_mek_b64(&B64.encode([0u8; 64])).is_err());
    }

    #[test]
    fn livekit_url_validation_rejects_unsafe_inputs() {
        assert!(validate_livekit_url("wss://lk.example.com/rtc").is_ok());
        assert!(validate_livekit_url("ws://127.0.0.1:7880").is_ok());

        assert!(validate_livekit_url("http://lk.example.com").is_err());
        assert!(validate_livekit_url("https://lk.example.com").is_err());
        assert!(validate_livekit_url("wss://user:pass@lk.example.com").is_err());
        assert!(validate_livekit_url("wss://lk.example.com/rtc?access_token=secret").is_err());
        assert!(validate_livekit_url("wss://lk.example.com/rtc?token=secret").is_err());
        assert!(validate_livekit_url("wss://lk.example.com/rtc?jwt=secret").is_err());
        assert!(validate_livekit_url("wss://lk.example.com/rtc?auth=secret").is_err());
        assert!(validate_livekit_url("wss://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_livekit_url("ws://[fe80::1]:7880").is_err());
        assert!(validate_livekit_url("ws://lk.example.com/rtc").is_err());
    }

    #[test]
    fn protobuf_wire_encoding_helpers_match_expected_tags_and_payloads() {
        let mut v = Vec::new();
        encode_varint(150, &mut v);
        assert_eq!(v, vec![0x96, 0x01]);

        let disconnect = encode_disconnect_request_pb(300);
        // field 1 varint tag = 0x08, 300 = 0xAC 0x02
        assert_eq!(disconnect, vec![0x08, 0xAC, 0x02]);

        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let set_key = encode_set_shared_key_pb(&key, 7);
        assert_eq!(set_key[0], 0x0A); // field 1, wire type 2
        assert_eq!(set_key[1], 32);
        assert_eq!(&set_key[2..34], &key);
        assert_eq!(set_key[34], 0x10); // field 2, wire type 0
        assert_eq!(set_key[35], 7);

        let connect = encode_connect_request_pb("wss://lk.test", "tok", &key, true, false);
        let url = b"wss://lk.test";
        assert_eq!(connect[0], 0x0A); // field 1 string url
        assert_eq!(connect[1], url.len() as u8);
        assert_eq!(&connect[2..2 + url.len()], url);
        let after_url = 2 + url.len();
        assert_eq!(connect[after_url], 0x12); // field 2 string token
        assert_eq!(connect[after_url + 1], 3);
        assert_eq!(&connect[after_url + 2..after_url + 5], b"tok");
        let after_tok = after_url + 5;
        assert_eq!(connect[after_tok], 0x1A); // field 3 submessage e2ee
        assert_eq!(connect[after_tok + 1], 34); // 0x0A + 0x20 + 32 bytes
        assert_eq!(connect[after_tok + 2], 0x0A);
        assert_eq!(connect[after_tok + 3], 32);
        assert_eq!(&connect[after_tok + 4..after_tok + 36], &key);
        let after_e2ee = after_tok + 36;
        assert_eq!(&connect[after_e2ee..], &[0x20, 0x01, 0x28, 0x00]); // field 4=true, field 5=false
    }

    #[test]
    fn audio_target_and_monitor_validation_blocks_injection() {
        assert!(is_valid_audio_target_id("1"));
        assert!(is_valid_audio_target_id("12345678"));
        assert!(!is_valid_audio_target_id(""));
        assert!(!is_valid_audio_target_id("123456789")); // >8 digits
        assert!(!is_valid_audio_target_id("-1"));
        assert!(!is_valid_audio_target_id("42; rm -rf /"));
        assert!(!is_valid_audio_target_id("../42"));
        assert!(!is_valid_audio_target_id("alsa_output.pci.monitor"));

        assert!(is_valid_monitor_source(
            "alsa_output.pci-0000_00_1f.3.analog-stereo.monitor"
        ));
        assert!(is_valid_monitor_source("bluez_output.AA:BB@1.monitor"));
        assert!(!is_valid_monitor_source(""));
        assert!(!is_valid_monitor_source(".monitor"));
        assert!(!is_valid_monitor_source("-bad.monitor"));
        assert!(!is_valid_monitor_source("alsa_output.pci")); // missing .monitor
        assert!(!is_valid_monitor_source("bad;id.monitor"));
        assert!(!is_valid_monitor_source("../sink.monitor"));
        assert!(!is_valid_monitor_source(&format!("{}.monitor", "a".repeat(129))));
    }

    #[test]
    fn build_pw_record_args_uses_safe_argv_arrays() {
        let app_args = build_pw_record_args("42", false).expect("valid numeric id");
        assert_eq!(
            app_args,
            vec!["--rate", "48000", "--channels", "1", "--format", "s16", "--raw", "--target", "42", "-"]
        );

        let mon_args = build_pw_record_args("alsa_output.desk.monitor", true)
            .expect("valid monitor source");
        assert_eq!(
            mon_args,
            vec![
                "--rate",
                "48000",
                "--channels",
                "1",
                "--format",
                "s16",
                "--raw",
                "--properties",
                "stream.capture.sink=true",
                "--target",
                "alsa_output.desk.monitor",
                "-",
            ]
        );

        assert!(build_pw_record_args("-x", false).is_err());
        assert!(build_pw_record_args("42;id", false).is_err());
        assert!(build_pw_record_args("alsa_output.desk", true).is_err());
    }

    #[test]
    fn parses_pactl_and_pw_dump_and_filters_self_and_campfire_binaries() {
        let mut excluded = HashSet::new();
        excluded.insert(100);
        excluded.insert(101);

        let pactl_raw = r#"[
          {
            "index": 12,
            "properties": {
              "application.name": "Deep Rock Galactic",
              "application.process.id": "4242",
              "application.process.binary": "FSD-Win64-Shipping.exe"
            }
          },
          {
            "index": 13,
            "properties": {
              "application.name": "Self Voice",
              "application.process.id": 101,
              "application.process.binary": "some-helper"
            }
          },
          {
            "index": 14,
            "properties": {
              "application.name": "WebKit Playback",
              "application.process.id": "5555",
              "application.process.binary": "WebKitWebProcess"
            }
          },
          {
            "index": 15,
            "properties": {
              "application.name": "Campfire Desktop",
              "application.process.id": "6666",
              "application.process.binary": "campfire-desktop"
            }
          },
          {
            "index": 16,
            "properties": {
              "application.name": "Campfire Pager",
              "application.process.id": "7777",
              "application.process.binary": "CAMPFIRE-PAGER"
            }
          }
        ]"#;
        let pactl_apps = parse_pactl_sink_inputs_json(pactl_raw, &excluded);
        assert_eq!(pactl_apps.len(), 1);
        assert_eq!(pactl_apps[0].id, "12");
        assert_eq!(pactl_apps[0].name, "Deep Rock Galactic");
        assert_eq!(pactl_apps[0].pid, Some(4242));
        assert_eq!(
            pactl_apps[0].binary.as_deref(),
            Some("FSD-Win64-Shipping.exe")
        );

        let pw_raw = r#"[
          {
            "type": "PipeWire:Interface:Node",
            "id": 77,
            "info": {
              "props": {
                "media.class": "Stream/Output/Audio",
                "application.name": "Valheim",
                "application.process.id": 8888,
                "application.process.binary": "valheim.x86_64"
              }
            }
          },
          {
            "type": "PipeWire:Interface:Node",
            "id": 78,
            "info": {
              "props": {
                "media.class": "Stream/Output/Audio",
                "application.name": "Self Node",
                "application.process.id": 100
              }
            }
          },
          {
            "type": "PipeWire:Interface:Node",
            "id": 79,
            "info": {
              "props": {
                "media.class": "Stream/Output/Audio",
                "application.name": "WebKit",
                "application.process.binary": "webkitwebprocess"
              }
            }
          },
          {
            "type": "PipeWire:Interface:Node",
            "id": 80,
            "info": {
              "props": {
                "media.class": "Audio/Sink",
                "node.name": "alsa_output.desk"
              }
            }
          }
        ]"#;
        let pw_apps = parse_pw_dump_audio_apps(pw_raw, &excluded);
        assert_eq!(pw_apps.len(), 1);
        assert_eq!(pw_apps[0].id, "77");
        assert_eq!(pw_apps[0].name, "Valheim");
        assert_eq!(pw_apps[0].pid, Some(8888));
    }

    #[test]
    fn ffi_path_validation_rejects_relative_traversal_and_wrong_names() {
        assert!(validate_livekit_ffi_path("/opt/campfire/liblivekit_ffi.so").is_ok());
        assert!(validate_livekit_ffi_path("/opt/campfire/livekit_ffi.dll").is_ok());
        assert!(validate_livekit_ffi_path("/opt/campfire/liblivekit_ffi.dylib").is_ok());

        assert!(validate_livekit_ffi_path("").is_err());
        assert!(validate_livekit_ffi_path("liblivekit_ffi.so").is_err());
        assert!(validate_livekit_ffi_path("./liblivekit_ffi.so").is_err());
        assert!(validate_livekit_ffi_path("/opt/../tmp/liblivekit_ffi.so").is_err());
        assert!(validate_livekit_ffi_path("/opt/campfire/libevil.so").is_err());
        assert!(validate_livekit_ffi_path("/tmp/liblivekit_ffi_evil.so").is_err());
        assert!(validate_livekit_ffi_path("/opt/campfire/liblivekit_ffi.txt").is_err());
        assert!(validate_livekit_ffi_path("/opt/campfire/liblivekit_ffi.so\0.txt").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn smoke_dlopen_and_resolve_livekit_ffi_symbols_if_present() {
        let candidate = Path::new(
            "/home/michael/Projects/campfire/campfire-client/addons/godot-livekit/bin/liblivekit_ffi.so",
        );
        if !candidate.exists() {
            return;
        }
        let validated =
            validate_livekit_ffi_path(candidate.to_str().unwrap()).expect("valid repo path");
        verify_regular_non_symlink_file(&validated).expect("regular non-symlink .so");
        dynlib::probe_and_verify_symbols(&validated)
            .expect("all 4 liblivekit_ffi symbols must resolve cleanly");
    }

    #[test]
    fn linux_capture_probe_reports_codecs_and_actionable_diagnostics() {
        let (cap, pref, codecs, diags) =
            build_linux_capture_probe(true, false, false, false, false, false);
        assert_eq!(cap, "wayland-portal");
        assert_eq!(pref, "vp8");
        assert!(codecs.is_empty());
        assert_eq!(diags.len(), 3);
        assert!(diags.iter().any(|d| d.contains("ScreenCast")));
        assert!(diags.iter().any(|d| d.contains("PipeWire")));
        assert!(diags.iter().any(|d| d.contains("GStreamer")));

        let (cap2, pref2, codecs2, diags2) =
            build_linux_capture_probe(true, false, true, true, false, true);
        assert_eq!(cap2, "wayland-portal");
        assert_eq!(pref2, "h264");
        assert_eq!(codecs2, vec!["h264".to_string()]);
        assert!(diags2.is_empty());
    }

    #[test]
    fn cfap_pcm_frame_roundtrip_and_validation() {
        let pcm = [0x01u8, 0x02, 0x03, 0x04];
        let frame = encode_app_audio_pcm_frame(48_000, 1, APP_AUDIO_FMT_S16LE, &pcm);
        assert_eq!(&frame[0..4], b"CFAP");
        assert_eq!(frame.len(), APP_AUDIO_PCM_HEADER_LEN + pcm.len());
        let (rate, ch, fmt, payload) = decode_app_audio_pcm_frame(&frame).expect("valid cfap");
        assert_eq!(rate, 48_000);
        assert_eq!(ch, 1);
        assert_eq!(fmt, APP_AUDIO_FMT_S16LE);
        assert_eq!(payload, &pcm);

        assert!(decode_app_audio_pcm_frame(&frame[..8]).is_err());
        let mut bad_magic = frame.clone();
        bad_magic[0] = b'X';
        assert!(decode_app_audio_pcm_frame(&bad_magic).is_err());
        let bad_rate = encode_app_audio_pcm_frame(1_000, 1, APP_AUDIO_FMT_S16LE, &pcm);
        assert!(decode_app_audio_pcm_frame(&bad_rate).is_err());
        let bad_ch = encode_app_audio_pcm_frame(48_000, 0, APP_AUDIO_FMT_S16LE, &pcm);
        assert!(decode_app_audio_pcm_frame(&bad_ch).is_err());
        let bad_fmt = encode_app_audio_pcm_frame(48_000, 1, 9, &pcm);
        assert!(decode_app_audio_pcm_frame(&bad_fmt).is_err());
        let unaligned = encode_app_audio_pcm_frame(48_000, 2, APP_AUDIO_FMT_F32LE, &[0u8; 6]);
        assert!(decode_app_audio_pcm_frame(&unaligned).is_err());
    }

    #[test]
    fn converts_interleaved_f32_to_mono_s16le_safely() {
        let samples = [1.0f32, 1.0, -1.0, -1.0, f32::NAN, f32::INFINITY, 2.0, -2.0];
        let out = convert_f32_interleaved_to_s16le_mono(&samples, 2);
        assert_eq!(out.len(), 8);
        let s0 = i16::from_le_bytes([out[0], out[1]]);
        let s1 = i16::from_le_bytes([out[2], out[3]]);
        let s2 = i16::from_le_bytes([out[4], out[5]]);
        let s3 = i16::from_le_bytes([out[6], out[7]]);
        assert_eq!(s0, 32767);
        assert_eq!(s1, -32767);
        assert_eq!(s2, 0);
        assert_eq!(s3, 0);
        assert!(convert_f32_interleaved_to_s16le_mono(&samples, 0).is_empty());
    }

    #[test]
    fn resolves_process_loopback_target_and_blocks_self() {
        assert_eq!(
            resolve_process_loopback_target(None, 4242).unwrap(),
            ProcessLoopbackTarget::ExcludeSelfTree(4242)
        );
        assert_eq!(
            resolve_process_loopback_target(Some("   "), 4242).unwrap(),
            ProcessLoopbackTarget::ExcludeSelfTree(4242)
        );
        assert_eq!(
            resolve_process_loopback_target(Some("1337"), 4242).unwrap(),
            ProcessLoopbackTarget::IncludeProcessTree(1337)
        );
        assert!(resolve_process_loopback_target(Some("4242"), 4242).is_err());
        assert!(resolve_process_loopback_target(Some("0"), 4242).is_err());
        assert!(resolve_process_loopback_target(Some("-5"), 4242).is_err());
        assert!(resolve_process_loopback_target(Some("abc"), 4242).is_err());
        assert!(resolve_process_loopback_target(Some("12345678901"), 4242).is_err());
    }

    #[test]
    fn pw_record_args_support_mono_and_stereo_and_reject_invalid_channels() {
        let mono = build_pw_record_args("42", false).expect("mono args");
        assert!(mono.windows(2).any(|w| w == ["--channels", "1"]));
        assert!(mono.windows(2).any(|w| w == ["--rate", "48000"]));

        let stereo = build_pw_record_args_with_channels("42", false, 2).expect("stereo args");
        assert!(stereo.windows(2).any(|w| w == ["--channels", "2"]));

        let mon = build_pw_record_args_with_channels("sink.monitor", true, 2)
            .expect("stereo monitor args");
        assert!(mon.windows(2).any(|w| w == ["--channels", "2"]));
        assert!(mon.windows(2).any(|w| w == ["--properties", "stream.capture.sink=true"]));

        assert!(build_pw_record_args_with_channels("42", false, 0).is_err());
        assert!(build_pw_record_args_with_channels("42", false, 3).is_err());
        assert!(build_pw_record_args_with_channels("../bad", false, 2).is_err());
        assert!(build_pw_record_args_with_channels("-bad.monitor", true, 2).is_err());
    }
}
