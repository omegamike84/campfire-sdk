//! Strictly offline local Steam game activity detector.
//!
//! Zero Steam Web API keys, zero OAuth, zero network requests, zero shell
//! execution, and zero process injection. Intended to be invoked only when
//! the user explicitly opts in to local game activity detection.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Maximum UTF-8 character length of a sanitized game title.
pub const MAX_TITLE_LEN: usize = 128;

/// Maximum valid Steam App ID (signed 32-bit positive integer range).
pub const MAX_APP_ID: u32 = 2_147_483_647;

/// Maximum number of numeric `/proc` directories scanned per poll on Linux.
pub const MAX_PROC_SCAN_DIRS: usize = 2048;

/// Maximum bytes read from `libraryfolders.vdf`.
pub const MAX_VDF_BYTES: u64 = 512 * 1024;

/// Maximum bytes read from `appmanifest_<id>.acf`.
pub const MAX_ACF_BYTES: u64 = 128 * 1024;

/// Maximum bytes read from `/proc/<pid>/environ`.
pub const MAX_ENVIRON_BYTES: u64 = 64 * 1024;

/// Maximum bytes read from `/proc/<pid>/cmdline`.
pub const MAX_CMDLINE_BYTES: u64 = 8 * 1024;

/// Maximum number of hidden app IDs accepted from the webview command.
pub const MAX_HIDDEN_APP_IDS: usize = 256;

/// Maximum number of Steam library folders inspected per title lookup.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
const MAX_LIBRARY_FOLDERS: usize = 64;

/// Detected local Steam game activity payload returned to the webview.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteamActivityDto {
    pub app_id: u32,
    pub title: String,
}

fn is_bidi_or_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// Sanitize an untrusted game title for safe display and presence broadcast.
///
/// Strips control characters, Unicode bidi overrides/marks, and zero-width
/// characters, collapses whitespace runs to a single ASCII space, trims
/// leading/trailing whitespace, and truncates to [`MAX_TITLE_LEN`] chars.
pub fn sanitize_game_title(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut prev_space = false;

    for c in raw.chars() {
        if c.is_control() || is_bidi_or_zero_width(c) {
            continue;
        }
        if c.is_whitespace() {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        cleaned.push(c);
        prev_space = false;
    }

    let trimmed = cleaned.trim();
    if trimmed.chars().count() <= MAX_TITLE_LEN {
        return trimmed.to_string();
    }

    trimmed
        .chars()
        .take(MAX_TITLE_LEN)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Return `true` iff `app_id` is within `1..=MAX_APP_ID` and not in `hidden`.
pub fn filter_hidden_app_id(app_id: u32, hidden: &[u32]) -> bool {
    app_id >= 1 && app_id <= MAX_APP_ID && !hidden.contains(&app_id)
}

fn has_parent_traversal(path_str: &str) -> bool {
    path_str
        .replace('\\', "/")
        .split('/')
        .any(|seg| seg == "..")
}

fn is_unc_or_device_prefix(path_str: &str) -> bool {
    let b = path_str.as_bytes();
    b.len() >= 2
        && matches!(
            (b[0], b[1]),
            (b'\\', b'\\') | (b'/', b'/') | (b'\\', b'/') | (b'/', b'\\')
        )
}

fn is_windows_drive_absolute(path_str: &str) -> bool {
    let b = path_str.as_bytes();
    b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
}

fn is_safe_library_path(path_str: &str) -> bool {
    if path_str.is_empty() || path_str.chars().any(|c| c.is_control()) {
        return false;
    }
    if is_unc_or_device_prefix(path_str) || has_parent_traversal(path_str) {
        return false;
    }
    if path_str.starts_with('/') {
        // Reject Linux virtual/pseudo filesystems that contain magic symlinks or devices.
        if path_str == "/proc"
            || path_str.starts_with("/proc/")
            || path_str == "/sys"
            || path_str.starts_with("/sys/")
            || path_str == "/dev"
            || path_str.starts_with("/dev/")
        {
            return false;
        }
        return true;
    }
    is_windows_drive_absolute(path_str)
}

fn is_native_absolute_library_path(path_str: &str) -> bool {
    #[cfg(unix)]
    {
        path_str.starts_with('/') && is_safe_library_path(path_str)
    }
    #[cfg(windows)]
    {
        is_windows_drive_absolute(path_str) && is_safe_library_path(path_str)
    }
    #[cfg(not(any(unix, windows)))]
    {
        is_safe_library_path(path_str)
    }
}

#[cfg(target_os = "windows")]
fn is_safe_windows_steam_path(path_str: &str) -> bool {
    is_safe_library_path(path_str) && is_windows_drive_absolute(path_str)
}

/// Parse a single VDF/ACF line containing two quoted tokens: `"key" "value"`.
///
/// Handles escaped `\\` and `\"` sequences inside quoted strings safely.
fn parse_vdf_kv_line(line: &str) -> Option<(String, String)> {
    let mut chars = line.trim().chars();
    if chars.next()? != '"' {
        return None;
    }

    let key = read_vdf_quoted(&mut chars)?;

    // Require whitespace separating key and value, then opening quote.
    let mut saw_ws = false;
    let mut found_quote = false;
    for c in chars.by_ref() {
        if c == '"' {
            found_quote = true;
            break;
        }
        if c.is_whitespace() {
            saw_ws = true;
            continue;
        }
        return None;
    }
    if !saw_ws || !found_quote {
        return None;
    }

    let val = read_vdf_quoted(&mut chars)?;

    // Only trailing whitespace is allowed after the closing quote.
    if chars.any(|c| !c.is_whitespace()) {
        return None;
    }

    Some((key, val))
}

fn read_vdf_quoted(chars: &mut std::str::Chars<'_>) -> Option<String> {
    let mut out = String::new();
    let mut escaped = false;

    for c in chars.by_ref() {
        if escaped {
            match c {
                '\\' | '"' => out.push(c),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => return Some(out),
            _ => out.push(c),
        }
    }

    None
}

/// Extract library folder paths from Steam's `libraryfolders.vdf`.
pub fn parse_library_folders_vdf(content: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for line in content.lines() {
        let Some((key, val)) = parse_vdf_kv_line(line) else {
            continue;
        };
        if !key.eq_ignore_ascii_case("path") {
            continue;
        }
        if val.is_empty() || val.chars().any(|c| c.is_control()) {
            continue;
        }
        let trimmed = val.trim();
        if !is_safe_library_path(trimmed) {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(PathBuf::from(trimmed));
        }
    }

    out
}

/// Extract and sanitize the `"name"` field from a Steam `appmanifest_<id>.acf` file.
pub fn parse_appmanifest_name(content: &str) -> Option<String> {
    for line in content.lines() {
        let Some((key, val)) = parse_vdf_kv_line(line) else {
            continue;
        };
        if key.eq_ignore_ascii_case("name") {
            let clean = sanitize_game_title(&val);
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    // Verified against libc-0.2.192 per-OS/per-arch definitions (no direct libc dep required).
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        0x100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn read_file_bounded_zeroizing(file: fs::File, path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to fstat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("Refusing to read non-regular file {}", path.display()));
    }
    let limit = max_bytes.saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "File {} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

fn open_bounded_flags() -> i32 {
    #[cfg(unix)]
    {
        let mut flag = unix_o_nofollow();
        #[cfg(target_os = "linux")]
        {
            flag |= libc::O_NONBLOCK | libc::O_CLOEXEC;
        }
        flag
    }
    #[cfg(not(unix))]
    {
        0
    }
}

fn read_bounded_bytes_zeroizing(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("Refusing to read symlink {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("Refusing to read non-regular file {}", path.display()));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        let flag = open_bounded_flags();
        if flag != 0 {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(flag);
        }
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    read_file_bounded_zeroizing(file, path, max_bytes)
}

#[cfg(target_os = "linux")]
fn read_proc_bounded_zeroizing(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, String> {
    // Restricted exclusively to /proc/<pid>/{environ,cmdline} virtual regular files.
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    read_file_bounded_zeroizing(file, path, max_bytes)
}

#[cfg(target_os = "linux")]
fn read_bounded_under_dir(base: &Path, rel_components: &[&str], max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let Some((leaf, dirs)) = rel_components.split_last() else {
        return Err("Empty relative path".into());
    };
    let base_meta = fs::symlink_metadata(base)
        .map_err(|e| format!("Failed to stat {}: {e}", base.display()))?;
    if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
        return Err(format!("Refusing symlink or non-directory {}", base.display()));
    }
    let base_c = CString::new(base.as_os_str().as_bytes())
        .map_err(|_| "Invalid NUL byte in directory path".to_string())?;
    let mut dir_fd = unsafe {
        libc::open(
            base_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(format!("Failed to open directory {}: {}", base.display(), std::io::Error::last_os_error()));
    }
    for comp in dirs {
        let comp_c = match CString::new(*comp) {
            Ok(c) => c,
            Err(_) => {
                unsafe { libc::close(dir_fd) };
                return Err("Invalid NUL byte in path component".into());
            }
        };
        let next_fd = unsafe {
            libc::openat(
                dir_fd,
                comp_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        unsafe { libc::close(dir_fd) };
        if next_fd < 0 {
            return Err(format!(
                "Refusing symlink/missing dir component '{comp}': {}",
                std::io::Error::last_os_error()
            ));
        }
        dir_fd = next_fd;
    }
    let leaf_c = match CString::new(*leaf) {
        Ok(c) => c,
        Err(_) => {
            unsafe { libc::close(dir_fd) };
            return Err("Invalid NUL byte in filename".into());
        }
    };
    let file_fd = unsafe {
        libc::openat(
            dir_fd,
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    unsafe { libc::close(dir_fd) };
    if file_fd < 0 {
        return Err(format!(
            "Failed to open leaf '{leaf}': {}",
            std::io::Error::last_os_error()
        ));
    }
    let file = unsafe { fs::File::from_raw_fd(file_fd) };
    let full = rel_components.iter().fold(base.to_path_buf(), |p, c| p.join(c));
    read_file_bounded_zeroizing(file, &full, max_bytes).map(|mut z| std::mem::take(&mut *z))
}

#[cfg(not(target_os = "linux"))]
fn read_bounded_under_dir(base: &Path, rel_components: &[&str], max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut cur = base.to_path_buf();
    let Some((leaf, dirs)) = rel_components.split_last() else {
        return Err("Empty relative path".into());
    };
    let base_meta = fs::symlink_metadata(&cur)
        .map_err(|e| format!("Failed to stat {}: {e}", cur.display()))?;
    if base_meta.file_type().is_symlink() || !base_meta.file_type().is_dir() {
        return Err(format!("Refusing symlink or non-directory {}", cur.display()));
    }
    for comp in dirs {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| format!("Failed to stat {}: {e}", cur.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!("Refusing symlink or non-directory {}", cur.display()));
        }
    }
    cur.push(leaf);
    read_bounded_bytes(&cur, max_bytes)
}

/// Read at most `max_bytes` from `path`, rejecting files larger than `max_bytes`.
///
/// Symlinks (including `/proc/...` paths) and non-regular files are rejected to
/// prevent local manifest redirection attacks. On Unix, files are also opened
/// with `O_NOFOLLOW` (`O_NONBLOCK` on Linux) and checked via `fstat`.
pub fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    read_bounded_bytes_zeroizing(path, max_bytes).map(|mut z| std::mem::take(&mut *z))
}

fn parse_valid_app_id_bytes(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?;
    let id = s.parse::<u32>().ok()?;
    if (1..=MAX_APP_ID).contains(&id) {
        Some(id)
    } else {
        None
    }
}

/// Scan NUL-separated Linux `/proc/<pid>/environ` bytes for `SteamAppId=<id>`
/// or `SteamGameId=<id>`, returning the first valid ID in `1..=MAX_APP_ID`.
pub fn parse_steam_app_id_from_environ(bytes: &[u8]) -> Option<u32> {
    for entry in bytes.split(|&b| b == 0) {
        let value = entry
            .strip_prefix(b"SteamAppId=")
            .or_else(|| entry.strip_prefix(b"SteamGameId="));
        if let Some(raw_val) = value {
            if let Some(id) = parse_valid_app_id_bytes(raw_val) {
                return Some(id);
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_steam_app_id_from_cmdline(bytes: &[u8]) -> Option<u32> {
    let mut iter = bytes.split(|&b| b == 0);
    let argv0 = iter.next()?;
    if argv0 != b"reaper" && !argv0.ends_with(b"/reaper") {
        return None;
    }

    for token in iter {
        if token == b"--" {
            break;
        }
        if let Some(raw_val) = token.strip_prefix(b"AppId=") {
            if let Some(id) = parse_valid_app_id_bytes(raw_val) {
                return Some(id);
            }
        }
    }

    None
}

#[cfg(any(target_os = "linux", test))]
fn select_candidate_pids_desc(mut pids: Vec<u32>, own_pid: u32, max_entries: usize) -> Vec<u32> {
    pids.retain(|&p| p != own_pid);
    // Scan newest / highest-PID processes first so newly launched Steam games are prioritized.
    pids.sort_unstable_by(|a, b| b.cmp(a));
    pids.truncate(max_entries);
    pids
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn lookup_title_in_roots(roots: &[PathBuf], app_id: u32) -> Option<String> {
    let mut libraries: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for root in roots {
        if libraries.len() >= MAX_LIBRARY_FOLDERS {
            break;
        }
        if seen.insert(root.clone()) {
            libraries.push(root.clone());
        }
        for vdf_parts in [
            ["steamapps", "libraryfolders.vdf"],
            ["config", "libraryfolders.vdf"],
        ] {
            let Ok(bytes) = read_bounded_under_dir(root, &vdf_parts, MAX_VDF_BYTES) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            for lib in parse_library_folders_vdf(text) {
                if libraries.len() >= MAX_LIBRARY_FOLDERS {
                    break;
                }
                let Some(lib_str) = lib.to_str() else {
                    continue;
                };
                if !is_native_absolute_library_path(lib_str) {
                    continue;
                }
                let Ok(lib_meta) = fs::symlink_metadata(&lib) else {
                    continue;
                };
                if lib_meta.file_type().is_symlink() || !lib_meta.file_type().is_dir() {
                    continue;
                }
                if seen.insert(lib.clone()) {
                    libraries.push(lib);
                }
            }
        }
    }

    let manifest_name = format!("appmanifest_{app_id}.acf");
    for lib in libraries {
        let Ok(bytes) = read_bounded_under_dir(&lib, &["steamapps", &manifest_name], MAX_ACF_BYTES) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if let Some(name) = parse_appmanifest_name(text) {
            return Some(name);
        }
    }

    None
}

#[cfg(target_os = "linux")]
fn linux_steam_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        if !home_path.as_os_str().is_empty() {
            roots.push(home_path.join(".local/share/Steam"));
            roots.push(home_path.join(".steam/steam"));
            roots.push(home_path.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"));
            roots.push(home_path.join("snap/steam/common/.local/share/Steam"));
        }
    }
    roots
}

#[cfg(target_os = "linux")]
fn detect_activity_blocking(hidden: &[u32]) -> Result<Option<SteamActivityDto>, String> {
    use std::os::unix::fs::MetadataExt;

    let current_uid = fs::metadata("/proc/self")
        .map_err(|e| format!("Failed to read /proc/self metadata: {e}"))?
        .uid();

    let Ok(entries) = fs::read_dir("/proc") else {
        return Ok(None);
    };

    let own_pid = std::process::id();
    const MAX_PROC_DIR_ENTRIES: usize = 65_536;
    let mut all_pids = Vec::new();
    for entry_res in entries {
        if all_pids.len() >= MAX_PROC_DIR_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Ok(pid) = name_str.parse::<u32>() {
            all_pids.push(pid);
        }
    }
    let candidates = select_candidate_pids_desc(all_pids, own_pid, MAX_PROC_DIR_ENTRIES);

    let mut scanned = 0usize;
    for pid in candidates {
        if scanned >= MAX_PROC_SCAN_DIRS {
            break;
        }
        let proc_path = PathBuf::from(format!("/proc/{pid}"));
        let Ok(meta) = fs::symlink_metadata(&proc_path) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.uid() != current_uid {
            continue;
        }
        scanned += 1;

        let env_path = proc_path.join("environ");
        let app_id = match read_proc_bounded_zeroizing(&env_path, MAX_ENVIRON_BYTES) {
            Ok(bytes) => parse_steam_app_id_from_environ(&bytes),
            Err(_) => None,
        }
        .or_else(|| {
            let cmd_path = proc_path.join("cmdline");
            read_proc_bounded_zeroizing(&cmd_path, MAX_CMDLINE_BYTES)
                .ok()
                .and_then(|bytes| parse_steam_app_id_from_cmdline(&bytes))
        });

        let Some(id) = app_id else {
            continue;
        };
        if !filter_hidden_app_id(id, hidden) {
            continue;
        }

        let roots = linux_steam_roots();
        let title = lookup_title_in_roots(&roots, id)
            .unwrap_or_else(|| format!("Steam App {id}"));
        return Ok(Some(SteamActivityDto { app_id: id, title }));
    }

    Ok(None)
}

#[cfg(target_os = "windows")]
fn read_hkcu_steam_dword(value_name: &str) -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD,
    };

    let subkey: Vec<u16> = "Software\\Valve\\Steam\0".encode_utf16().collect();
    let value: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut data: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;

    // SAFETY: subkey and value are NUL-terminated UTF-16 buffers valid for the
    // duration of the call; data and size point to valid stack storage.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };

    if status == ERROR_SUCCESS && size == std::mem::size_of::<u32>() as u32 {
        Some(data)
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn read_hkcu_steam_path() -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ,
    };

    let subkey: Vec<u16> = "Software\\Valve\\Steam\0".encode_utf16().collect();
    let value: Vec<u16> = "SteamPath\0".encode_utf16().collect();
    let mut buf = vec![0u16; 1024];
    let mut size: u32 = (buf.len() * std::mem::size_of::<u16>()) as u32;

    // SAFETY: subkey and value are NUL-terminated UTF-16 buffers valid for the
    // call; buf and size accurately describe the writable UTF-16 output buffer.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };

    if status != ERROR_SUCCESS || size == 0 {
        return None;
    }

    let units = (size as usize) / std::mem::size_of::<u16>();
    let end = buf[..units.min(buf.len())]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(units.min(buf.len()));
    let s = String::from_utf16(&buf[..end]).ok()?;
    let trimmed = s.trim();
    if !is_safe_windows_steam_path(trimmed) {
        return None;
    }
    Some(PathBuf::from(trimmed))
}

#[cfg(target_os = "windows")]
fn detect_activity_blocking(hidden: &[u32]) -> Result<Option<SteamActivityDto>, String> {
    let Some(app_id) = read_hkcu_steam_dword("RunningAppID") else {
        return Ok(None);
    };
    if !filter_hidden_app_id(app_id, hidden) {
        return Ok(None);
    }

    let mut roots = Vec::new();
    if let Some(steam_path) = read_hkcu_steam_path() {
        roots.push(steam_path);
    }
    roots.push(PathBuf::from(r"C:\Program Files (x86)\Steam"));
    roots.push(PathBuf::from(r"C:\Program Files\Steam"));

    let title = lookup_title_in_roots(&roots, app_id)
        .unwrap_or_else(|| format!("Steam App {app_id}"));
    Ok(Some(SteamActivityDto { app_id, title }))
}

#[cfg(target_os = "macos")]
fn detect_activity_blocking(_hidden: &[u32]) -> Result<Option<SteamActivityDto>, String> {
    // macOS does not expose a Steam RunningAppID without Steam Web API keys or
    // process injection, so keep this strictly offline and zero-shell-exec.
    Ok(None)
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn detect_activity_blocking(_hidden: &[u32]) -> Result<Option<SteamActivityDto>, String> {
    Ok(None)
}

/// Detect the currently running local Steam game without network calls or shell exec.
#[tauri::command]
pub async fn steam_detect_activity(
    window: tauri::WebviewWindow,
    hidden_app_ids: Option<Vec<u32>>,
) -> Result<Option<SteamActivityDto>, String> {
    crate::require_main_window(&window)?;
    let hidden = hidden_app_ids.unwrap_or_default();
    if hidden.len() > MAX_HIDDEN_APP_IDS {
        return Err(format!(
            "hidden_app_ids exceeds maximum of {MAX_HIDDEN_APP_IDS} entries"
        ));
    }

    tokio::task::spawn_blocking(move || detect_activity_blocking(&hidden))
        .await
        .map_err(|e| format!("Steam activity probe task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sanitize_game_title_strips_controls_bidi_zero_width_and_collapses_ws() {
        let raw = "  \u{202e}Half-\u{0000}\u{0007}Life\u{200b}\u{feff}   \u{00a0}2\u{2066}\u{2069}\u{200e}\u{200f}\n  ";
        assert_eq!(sanitize_game_title(raw), "Half-Life 2");
        assert_eq!(sanitize_game_title("\u{202a}\u{200b}\n\t"), "");
    }

    #[test]
    fn sanitize_game_title_truncates_to_max_chars() {
        let long = "é".repeat(MAX_TITLE_LEN + 25);
        let sanitized = sanitize_game_title(&long);
        assert_eq!(sanitized.chars().count(), MAX_TITLE_LEN);
        assert!(sanitized.chars().all(|c| c == 'é'));

        // Trailing space exposed by truncation is trimmed.
        let with_space = format!("{} rest", "a".repeat(MAX_TITLE_LEN - 1));
        assert_eq!(sanitize_game_title(&with_space).len(), MAX_TITLE_LEN - 1);
    }

    #[test]
    fn filter_hidden_app_id_validates_bounds_and_hidden_list() {
        let hidden = [440u32, 730u32];
        assert!(!filter_hidden_app_id(0, &hidden));
        assert!(!filter_hidden_app_id(MAX_APP_ID + 1, &hidden));
        assert!(!filter_hidden_app_id(440, &hidden));
        assert!(!filter_hidden_app_id(730, &hidden));
        assert!(filter_hidden_app_id(1, &hidden));
        assert!(filter_hidden_app_id(570, &hidden));
        assert!(filter_hidden_app_id(MAX_APP_ID, &hidden));
    }

    #[test]
    fn parse_library_folders_vdf_handles_escapes_multi_and_malformed() {
        let vdf = r#"
"libraryfolders"
{
    "0"
    {
        "path"		"C:\\Program Files (x86)\\Steam"
        "label"		""
    }
    "1"
    {
        "path"		"/mnt/games/\"SteamLib\""
    }
    "2"
    {
        "path"		"/mnt/games/SteamLib"
    }
    "3"
    {
        "path"		"/mnt/../evil"
    }
    "4"
    {
        "path"		""
    }
    "5"
    {
        "path"		"/unterminated
    }
    "6"
    {
        "path"		"/mnt/games/SteamLib"
    }
    "7"
    {
        "path"		"/mnt/games/extra" trailing
    }
}
"#;
        let parsed = parse_library_folders_vdf(vdf);
        assert_eq!(
            parsed,
            vec![
                PathBuf::from(r"C:\Program Files (x86)\Steam"),
                PathBuf::from(r#"/mnt/games/"SteamLib""#),
                PathBuf::from("/mnt/games/SteamLib"),
            ]
        );
    }

    #[test]
    fn parse_appmanifest_name_extracts_and_sanitizes() {
        let valid = r#"
"AppState"
{
    "appid"		"440"
    "name"		"Team Fortress 2"
}
"#;
        assert_eq!(parse_appmanifest_name(valid).as_deref(), Some("Team Fortress 2"));

        let dirty = "\"AppState\"\n{\n\t\"name\"\t\t\"Portal\u{202e} \\\"2\\\"\u{200b}   Edition\"\n}\n";
        assert_eq!(
            parse_appmanifest_name(dirty).as_deref(),
            Some("Portal \"2\" Edition")
        );

        let missing = "\"AppState\"\n{\n\t\"appid\"\t\t\"440\"\n}\n";
        assert_eq!(parse_appmanifest_name(missing), None);
    }

    #[test]
    fn parse_steam_app_id_from_environ_variants() {
        assert_eq!(
            parse_steam_app_id_from_environ(b"HOME=/home/u\0SteamAppId=440\0PATH=/usr/bin"),
            Some(440)
        );
        assert_eq!(
            parse_steam_app_id_from_environ(b"HOME=/home/u\0SteamGameId=570\0"),
            Some(570)
        );
        assert_eq!(
            parse_steam_app_id_from_environ(b"SteamAppId=0\0SteamGameId=730\0"),
            Some(730)
        );
        assert_eq!(
            parse_steam_app_id_from_environ(b"SteamAppId=0\0"),
            None
        );
        assert_eq!(
            parse_steam_app_id_from_environ(b"SteamAppId=2147483648\0"),
            None
        );
        assert_eq!(
            parse_steam_app_id_from_environ(b"SteamAppId=999999999999999\0"),
            None
        );
        assert_eq!(
            parse_steam_app_id_from_environ(b"SteamAppId=abc\0"),
            None
        );
        assert_eq!(
            parse_steam_app_id_from_environ(b"SteamAppId=+440\0"),
            None
        );
    }

    #[test]
    fn parse_steam_app_id_from_cmdline_reaper() {
        assert_eq!(
            parse_steam_app_id_from_cmdline(
                b"/home/u/.steam/steam/ubuntu12_32/reaper\0SteamLaunch\0AppId=620\0--\0/game"
            ),
            Some(620)
        );
        assert_eq!(
            parse_steam_app_id_from_cmdline(b"/usr/bin/other\0AppId=620\0"),
            None
        );
    }

    #[test]
    fn read_bounded_bytes_enforces_size_limit_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "campfire_steam_test_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        let small_path = dir.join("small.txt");
        let mut f = fs::File::create(&small_path).unwrap();
        f.write_all(b"hello world").unwrap();
        drop(f);

        assert_eq!(
            read_bounded_bytes(&small_path, 11).unwrap(),
            b"hello world"
        );
        assert_eq!(
            read_bounded_bytes(&small_path, 64).unwrap(),
            b"hello world"
        );
        assert!(read_bounded_bytes(&small_path, 10).is_err());

        #[cfg(unix)]
        {
            let link_path = dir.join("link.txt");
            std::os::unix::fs::symlink(&small_path, &link_path).unwrap();
            assert!(read_bounded_bytes(&link_path, 64).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_library_folders_vdf_rejects_unc_and_relative_paths() {
        let vdf = r#"
"libraryfolders"
{
    "0"
    {
        "path" "\\\\evil\\share"
    }
    "1"
    {
        "path" "//evil/share"
    }
    "2"
    {
        "path" "\\\\?\\UNC\\server\\share"
    }
    "3"
    {
        "path" "\\/evil/share"
    }
    "4"
    {
        "path" "/\\evil\\share"
    }
    "5"
    {
        "path" "relative/steam"
    }
    "6"
    {
        "path" "./steam"
    }
    "7"
    {
        "path" "C:relative\\steam"
    }
    "8"
    {
        "path" "/mnt/../escape"
    }
    "9"
    {
        "path" "D:\\Games\\..\\Escape"
    }
    "10"
    {
        "path" "/mnt/games/ValidLib"
    }
    "11"
    {
        "path" "D:\\Games\\Steam"
    }
}
"#;
        let parsed = parse_library_folders_vdf(vdf);
        assert_eq!(
            parsed,
            vec![
                PathBuf::from("/mnt/games/ValidLib"),
                PathBuf::from(r"D:\Games\Steam"),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_bytes_rejects_symlink_on_unix() {
        let dir = std::env::temp_dir().join(format!(
            "campfire_steam_symlink_test_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("target.acf");
        fs::write(&target, b"\"AppState\" { \"name\" \"Portal\" }").unwrap();
        let link = dir.join("appmanifest_400.acf");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = read_bounded_bytes(&link, MAX_ACF_BYTES).unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookup_title_in_roots_reads_secondary_library_from_fixture() {
        let base = std::env::temp_dir().join(format!(
            "campfire_steam_lookup_test_{}",
            uuid::Uuid::new_v4()
        ));
        let root = base.join("steam_root");
        let secondary = base.join("secondary_lib");
        fs::create_dir_all(root.join("steamapps")).unwrap();
        fs::create_dir_all(secondary.join("steamapps")).unwrap();

        let escaped_secondary = secondary
            .to_string_lossy()
            .replace('\\', r"\\")
            .replace('"', r#"\""#);
        let vdf = format!(
            "\"libraryfolders\"\n{{\n    \"0\"\n    {{\n        \"path\" \"{escaped_secondary}\"\n    }}\n}}\n"
        );
        fs::write(root.join("steamapps/libraryfolders.vdf"), vdf).unwrap();

        let acf = r#"
"AppState"
{
    "appid"		"440"
    "name"		"Team Fortress 2"
}
"#;
        fs::write(secondary.join("steamapps/appmanifest_440.acf"), acf).unwrap();

        let roots = vec![root];
        assert_eq!(
            lookup_title_in_roots(&roots, 440).as_deref(),
            Some("Team Fortress 2")
        );
        assert_eq!(lookup_title_in_roots(&roots, 999999), None);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn steam_rejects_virtual_paths_strict_reaper_and_prioritizes_high_pids() {
        assert!(!is_safe_library_path("/proc/self/root/tmp/evil"));
        assert!(!is_safe_library_path("/sys/kernel"));
        assert!(!is_safe_library_path("/dev/shm"));

        assert_eq!(parse_steam_app_id_from_cmdline(b"/usr/bin/grimreaper\0AppId=620\0"), None);
        assert_eq!(parse_steam_app_id_from_cmdline(b"/usr/bin/other\0--mode=reaper\0AppId=620\0"), None);
        assert_eq!(
            parse_steam_app_id_from_cmdline(
                b"/home/u/.steam/steam/ubuntu12_32/reaper\0SteamLaunch\0AppId=620\0--\0/game\0AppId=999\0"
            ),
            Some(620)
        );

        let pids = select_candidate_pids_desc(vec![10, 500, 120_000, 42, 999_999], 500, 3);
        assert_eq!(pids, vec![999_999, 120_000, 42]);
    }

    #[cfg(unix)]
    #[test]
    fn lookup_title_in_roots_rejects_intermediate_dir_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "campfire_steam_dirlink_test_{}",
            uuid::Uuid::new_v4()
        ));
        let real_apps = base.join("real_steamapps");
        fs::create_dir_all(&real_apps).unwrap();
        fs::write(
            real_apps.join("appmanifest_440.acf"),
            "\"AppState\" { \"name\" \"TF2\" }",
        )
        .unwrap();

        let root_sym = base.join("root_sym");
        fs::create_dir_all(&root_sym).unwrap();
        std::os::unix::fs::symlink(&real_apps, root_sym.join("steamapps")).unwrap();
        assert_eq!(lookup_title_in_roots(&[root_sym], 440), None);

        let _ = fs::remove_dir_all(&base);
    }
}
