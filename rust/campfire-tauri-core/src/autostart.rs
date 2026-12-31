//! Cross-platform user-level launch-at-startup registration.
//!
//! - Linux: Freedesktop XDG Autostart entry (`$XDG_CONFIG_HOME/autostart/<app_id>.desktop`)
//! - macOS: Per-user LaunchAgent (`~/Library/LaunchAgents/<app_id>.plist`)
//! - Windows: HKCU `Software\Microsoft\Windows\CurrentVersion\Run` registry value
//!
//! Zero external crates or admin privileges required.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use tauri::State;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::fs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::{ErrorKind, Write};

#[cfg(any(target_os = "windows", test))]
const WINDOWS_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

#[derive(Clone, Debug)]
pub struct AutostartConfig {
    pub app_id: String,
    pub display_name: String,
    pub comment: String,
    pub icon: String,
    pub windows_run_value: String,
}

impl AutostartConfig {
    pub fn pager() -> Self {
        Self {
            app_id: "org.campfire.pager".to_string(),
            display_name: "Campfire Pager".to_string(),
            comment: "Lightweight multi-account post-quantum E2EE desktop pager".to_string(),
            icon: "campfire-pager".to_string(),
            windows_run_value: "Campfire Pager".to_string(),
        }
    }

    pub fn desktop() -> Self {
        Self {
            app_id: "org.campfire.desktop".to_string(),
            display_name: "Campfire".to_string(),
            comment: "Post-quantum E2EE hangout desktop client".to_string(),
            icon: "campfire-desktop".to_string(),
            windows_run_value: "Campfire".to_string(),
        }
    }
}

impl Default for AutostartConfig {
    fn default() -> Self {
        Self::pager()
    }
}

#[derive(Clone, Debug)]
pub struct AutostartState(pub AutostartConfig);

impl AutostartState {
    pub fn new(config: AutostartConfig) -> Self {
        Self(config)
    }
}

impl Default for AutostartState {
    fn default() -> Self {
        Self(AutostartConfig::pager())
    }
}

#[cfg(any(target_os = "linux", test))]
fn is_valid_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id.len() <= 128
        && !app_id.contains("..")
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(any(target_os = "linux", test))]
fn is_flatpak_env(has_flatpak_info: bool, flatpak_id: Option<&OsStr>) -> bool {
    has_flatpak_info || flatpak_id.map(|s| !s.is_empty()).unwrap_or(false)
}

#[cfg(any(target_os = "linux", test))]
fn resolve_appimage_override(
    appimage: Option<&OsStr>,
    appdir: Option<&OsStr>,
    current_exe: &Path,
) -> Option<PathBuf> {
    let appimage_path = PathBuf::from(appimage?);
    let appdir_path = PathBuf::from(appdir?);
    if appimage_path.as_os_str().is_empty()
        || !appimage_path.is_absolute()
        || appimage_path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    if appdir_path.as_os_str().is_empty() || !appdir_path.is_absolute() {
        return None;
    }
    let canon_exe = std::fs::canonicalize(current_exe).ok()?;
    let canon_appdir = std::fs::canonicalize(&appdir_path).ok()?;
    if !canon_exe.starts_with(&canon_appdir) {
        return None;
    }
    let meta = std::fs::metadata(&appimage_path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    Some(appimage_path)
}

fn resolve_executable_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Failed to locate executable: {e}"))?;
    if !exe.is_absolute() {
        return Err("Executable path is not absolute".into());
    }
    // On Linux AppImages, current_exe() points inside a temporary FUSE mount
    // (/tmp/.mount_...) that vanishes on reboot; honor APPIMAGE only when
    // current_exe actually resides inside APPDIR and APPIMAGE is a regular executable.
    #[cfg(target_os = "linux")]
    if let Some(appimage) = resolve_appimage_override(
        std::env::var_os("APPIMAGE").as_deref(),
        std::env::var_os("APPDIR").as_deref(),
        &exe,
    ) {
        return Ok(appimage);
    }
    Ok(exe)
}

fn validate_exe_str(exe: &str) -> Result<(), String> {
    if exe.is_empty() {
        return Err("Executable path is empty".into());
    }
    if exe.chars().any(|c| c.is_control()) {
        return Err("Executable path contains invalid control characters".into());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn escape_xdg_exec_arg(arg: &str) -> Result<String, String> {
    validate_exe_str(arg)?;
    // Desktop Entry Exec= undergoes TWO unescaping passes (string value, then Exec quoting):
    // Pass 1 unescapes \\, \s, \n, \t, \r; Pass 2 unquotes \", \`, \$, \\.
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str(r#"\\\\"#),
            '"' => out.push_str(r#"\\""#),
            '`' => out.push_str(r#"\\`"#),
            '$' => out.push_str(r#"\\$"#),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn sanitize_desktop_string(input: &str, field: &str) -> Result<String, String> {
    if input.chars().any(|c| c.is_control()) {
        return Err(format!("Desktop entry {field} contains invalid control characters"));
    }
    Ok(input.replace('\\', r#"\\"#))
}

#[cfg(any(target_os = "linux", test))]
fn render_linux_desktop_entry(exe_path: &str, cfg: &AutostartConfig) -> Result<String, String> {
    if !is_valid_app_id(&cfg.app_id) {
        return Err("Invalid autostart app_id".into());
    }
    let escaped = escape_xdg_exec_arg(exe_path)?;
    let name = sanitize_desktop_string(&cfg.display_name, "Name")?;
    let comment = sanitize_desktop_string(&cfg.comment, "Comment")?;
    let icon = sanitize_desktop_string(&cfg.icon, "Icon")?;
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name={name}\n\
         Comment={comment}\n\
         Exec={escaped}\n\
         Icon={icon}\n\
         Terminal=false\n\
         Categories=Network;InstantMessaging;Chat;\n\
         StartupNotify=false\n\
         X-GNOME-Autostart-enabled=true\n"
    ))
}

#[cfg(target_os = "linux")]
fn absolute_home_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME environment variable is not set")?;
    let p = PathBuf::from(home);
    if p.as_os_str().is_empty() || !p.is_absolute() {
        return Err("HOME environment variable must be an absolute path".into());
    }
    Ok(p)
}

#[cfg(target_os = "linux")]
fn linux_autostart_file(cfg: &AutostartConfig) -> Result<PathBuf, String> {
    if !is_valid_app_id(&cfg.app_id) {
        return Err("Invalid autostart app_id".into());
    }
    let config_dir = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            p
        } else {
            absolute_home_dir()?.join(".config")
        }
    } else {
        absolute_home_dir()?.join(".config")
    };
    Ok(config_dir
        .join("autostart")
        .join(format!("{}.desktop", cfg.app_id)))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_file_atomic_no_symlink(path: &Path, content: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing to overwrite symlink {}", path.display()));
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| "Autostart target path has no parent directory".to_string())?;
    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("autostart"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed creating temp autostart file: {e}"))?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing temp autostart file: {e}"));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed moving autostart file into place: {e}"));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn escape_xml(input: &str) -> Result<String, String> {
    validate_exe_str(input)?;
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

#[cfg(any(target_os = "macos", test))]
fn render_macos_launch_agent_plist(
    exe_path: &str,
    cfg: &AutostartConfig,
) -> Result<String, String> {
    let escaped = escape_xml(exe_path)?;
    let label = escape_xml(&cfg.app_id)?;
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>Label</key>\n\
           <string>{label}</string>\n\
           <key>ProgramArguments</key>\n\
           <array>\n\
             <string>{escaped}</string>\n\
           </array>\n\
           <key>RunAtLoad</key>\n\
           <true/>\n\
           <key>KeepAlive</key>\n\
           <false/>\n\
         </dict>\n\
         </plist>\n"
    ))
}

#[cfg(target_os = "macos")]
fn macos_launch_agent_file(cfg: &AutostartConfig) -> Result<PathBuf, String> {
    if cfg.app_id.is_empty()
        || cfg.app_id.len() > 128
        || cfg.app_id.contains("..")
        || !cfg
            .app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("Invalid autostart app_id".into());
    }
    let home = std::env::var_os("HOME").ok_or("HOME environment variable is not set")?;
    let home_path = PathBuf::from(home);
    if home_path.as_os_str().is_empty() || !home_path.is_absolute() {
        return Err("HOME environment variable must be an absolute path".into());
    }
    Ok(home_path
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{}.plist", cfg.app_id)))
}

#[cfg(any(target_os = "windows", test))]
fn format_windows_run_value(exe_path: &str) -> Result<String, String> {
    validate_exe_str(exe_path)?;
    if exe_path.contains('"') {
        return Err("Executable path contains unsupported quote character".into());
    }
    Ok(format!("\"{exe_path}\""))
}

fn is_enabled_impl(cfg: &AutostartConfig) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        if is_flatpak_env(
            Path::new("/.flatpak-info").exists(),
            std::env::var_os("FLATPAK_ID").as_deref(),
        ) {
            return Ok(false);
        }
        let path = linux_autostart_file(cfg)?;
        Ok(path.is_file())
    }
    #[cfg(target_os = "macos")]
    {
        let path = macos_launch_agent_file(cfg)?;
        Ok(path.is_file())
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        };
        let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
            .encode_utf16()
            .collect();
        let value: Vec<u16> = cfg
            .windows_run_value
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("Failed opening Windows startup registry key (error {rc})"));
        }
        let qrc = unsafe {
            RegQueryValueExW(
                hkey,
                value.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        unsafe { RegCloseKey(hkey) };
        if qrc == ERROR_FILE_NOT_FOUND {
            Ok(false)
        } else if qrc == ERROR_SUCCESS {
            Ok(true)
        } else {
            Err(format!("Failed querying Windows startup registry value (error {qrc})"))
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = cfg;
        Ok(false)
    }
}

fn set_enabled_impl(cfg: &AutostartConfig, enabled: bool) -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        if is_flatpak_env(
            Path::new("/.flatpak-info").exists(),
            std::env::var_os("FLATPAK_ID").as_deref(),
        ) {
            return Err(
                "Launch at startup inside Flatpak requires the XDG Background Portal; manage startup via your desktop environment or Flatpak permissions."
                    .into(),
            );
        }
        let path = linux_autostart_file(cfg)?;
        if enabled {
            let exe = resolve_executable_path()?;
            let exe_str = exe
                .to_str()
                .ok_or("Executable path is not valid UTF-8")?;
            let content = render_linux_desktop_entry(exe_str, cfg)?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed creating autostart directory: {e}"))?;
            }
            write_file_atomic_no_symlink(&path, &content)?;
            Ok(true)
        } else {
            match fs::remove_file(&path) {
                Ok(()) => Ok(false),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                Err(e) => Err(format!("Failed removing autostart desktop entry: {e}")),
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let path = macos_launch_agent_file(cfg)?;
        if enabled {
            let exe = resolve_executable_path()?;
            let exe_str = exe
                .to_str()
                .ok_or("Executable path is not valid UTF-8")?;
            let content = render_macos_launch_agent_plist(exe_str, cfg)?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed creating LaunchAgents directory: {e}"))?;
            }
            write_file_atomic_no_symlink(&path, &content)?;
            Ok(true)
        } else {
            match fs::remove_file(&path) {
                Ok(()) => Ok(false),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                Err(e) => Err(format!("Failed removing LaunchAgent plist: {e}")),
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
            HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
        };
        let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
            .encode_utf16()
            .collect();
        let value: Vec<u16> = cfg
            .windows_run_value
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        if enabled {
            let exe = resolve_executable_path()?;
            let exe_str = exe
                .to_str()
                .ok_or("Executable path is not valid UTF-8")?;
            let data = format_windows_run_value(exe_str)?;
            let data_w: Vec<u16> = data.encode_utf16().chain(std::iter::once(0)).collect();
            let mut hkey: HKEY = std::ptr::null_mut();
            let rc = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    subkey.as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_SET_VALUE,
                    std::ptr::null(),
                    &mut hkey,
                    std::ptr::null_mut(),
                )
            };
            if rc != ERROR_SUCCESS {
                return Err(format!("Failed opening Windows startup registry key (error {rc})"));
            }
            let src = unsafe {
                RegSetValueExW(
                    hkey,
                    value.as_ptr(),
                    0,
                    REG_SZ,
                    data_w.as_ptr() as *const u8,
                    (data_w.len() * std::mem::size_of::<u16>()) as u32,
                )
            };
            unsafe { RegCloseKey(hkey) };
            if src != ERROR_SUCCESS {
                return Err(format!("Failed enabling startup (error {src})"));
            }
            Ok(true)
        } else {
            let mut hkey: HKEY = std::ptr::null_mut();
            let rc = unsafe {
                RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey)
            };
            if rc == ERROR_FILE_NOT_FOUND {
                return Ok(false);
            }
            if rc != ERROR_SUCCESS {
                return Err(format!("Failed opening Windows startup registry key (error {rc})"));
            }
            let drc = unsafe { RegDeleteValueW(hkey, value.as_ptr()) };
            unsafe { RegCloseKey(hkey) };
            if drc != ERROR_SUCCESS && drc != ERROR_FILE_NOT_FOUND {
                return Err(format!("Failed disabling startup (error {drc})"));
            }
            Ok(false)
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (cfg, enabled, resolve_executable_path);
        Err("Launch at startup is not supported on this operating system".into())
    }
}

#[tauri::command]
pub async fn autostart_is_enabled(
    window: tauri::WebviewWindow,
    state: State<'_, AutostartState>,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    let cfg = state.0.clone();
    tokio::task::spawn_blocking(move || is_enabled_impl(&cfg))
        .await
        .map_err(|e| format!("Autostart check task failed: {e}"))?
}

#[tauri::command]
pub async fn autostart_set_enabled(
    window: tauri::WebviewWindow,
    state: State<'_, AutostartState>,
    enabled: bool,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    let cfg = state.0.clone();
    tokio::task::spawn_blocking(move || set_enabled_impl(&cfg, enabled))
        .await
        .map_err(|e| format!("Autostart update task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_escaped_linux_desktop_entry_for_pager_and_desktop() {
        let pager = AutostartConfig::pager();
        let entry = render_linux_desktop_entry("/opt/My Apps/campfire$pager%1", &pager).unwrap();
        assert!(entry.contains("Type=Application"));
        assert!(entry.contains("Name=Campfire Pager"));
        assert!(entry.contains("Icon=campfire-pager"));
        assert!(entry.contains(r#"Exec="/opt/My Apps/campfire\\$pager%%1""#));
        assert!(entry.contains("X-GNOME-Autostart-enabled=true"));
        assert!(render_linux_desktop_entry("/bad\npath", &pager).is_err());

        // Trailing backslash must be double-escaped for both Desktop Entry string and Exec passes.
        assert_eq!(escape_xdg_exec_arg(r"/opt/foo\").unwrap(), r#""/opt/foo\\\\""#);
        assert_eq!(escape_xdg_exec_arg(r#"/opt/a"b`c$d"#).unwrap(), r#""/opt/a\\"b\\`c\\$d""#);

        // Reject invalid app_id and control-char injection in desktop string fields.
        let mut bad_id = pager.clone();
        bad_id.app_id = "../evil".into();
        assert!(render_linux_desktop_entry("/usr/bin/campfire", &bad_id).is_err());
        let mut bad_name = pager.clone();
        bad_name.display_name = "Foo\nExec=/bin/sh".into();
        assert!(render_linux_desktop_entry("/usr/bin/campfire", &bad_name).is_err());

        let desktop = AutostartConfig::desktop();
        let d_entry = render_linux_desktop_entry("/usr/bin/campfire-desktop", &desktop).unwrap();
        assert!(d_entry.contains("Name=Campfire\n"));
        assert!(d_entry.contains("Icon=campfire-desktop"));
    }

    #[cfg(unix)]
    #[test]
    fn autostart_validates_flatpak_appimage_and_refuses_symlinks() {
        assert!(is_flatpak_env(true, None));
        assert!(is_flatpak_env(false, Some(OsStr::new("org.campfire.Desktop"))));
        assert!(!is_flatpak_env(false, Some(OsStr::new(""))));
        assert!(!is_flatpak_env(false, None));

        let dir = std::env::temp_dir().join(format!("cf-autostart-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(dir.join("mount")).unwrap();
        let fake_exe = dir.join("mount/bin");
        fs::write(&fake_exe, b"bin").unwrap();
        let outside_exe = dir.join("outside_bin");
        fs::write(&outside_exe, b"bin").unwrap();
        let appimage = dir.join("Campfire.AppImage");
        fs::write(&appimage, b"ai").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = fs::metadata(&appimage).unwrap().permissions();
            p.set_mode(0o755);
            fs::set_permissions(&appimage, p).unwrap();
        }
        assert!(resolve_appimage_override(Some(appimage.as_os_str()), None, &fake_exe).is_none());
        assert!(
            resolve_appimage_override(
                Some(appimage.as_os_str()),
                Some(dir.join("mount").as_os_str()),
                &outside_exe,
            )
            .is_none()
        );
        assert_eq!(
            resolve_appimage_override(
                Some(appimage.as_os_str()),
                Some(dir.join("mount").as_os_str()),
                &fake_exe,
            ),
            Some(appimage.clone())
        );

        let target = dir.join("target.desktop");
        let link = dir.join("link.desktop");
        fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_file_atomic_no_symlink(&link, "overwrite").is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");

        let real = dir.join("real.desktop");
        write_file_atomic_no_symlink(&real, "ok").unwrap();
        assert_eq!(fs::read_to_string(&real).unwrap(), "ok");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_escaped_macos_launch_agent_plist() {
        let cfg = AutostartConfig::pager();
        let plist = render_macos_launch_agent_plist(
            "/Applications/Campfire & Pager.app/Contents/MacOS/campfire-pager",
            &cfg,
        )
        .unwrap();
        assert!(plist.contains("<string>org.campfire.pager</string>"));
        assert!(plist.contains(
            "<string>/Applications/Campfire &amp; Pager.app/Contents/MacOS/campfire-pager</string>"
        ));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(render_macos_launch_agent_plist("", &cfg).is_err());
    }

    #[test]
    fn formats_windows_run_registry_value() {
        assert_eq!(
            WINDOWS_RUN_KEY,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
        );
        let val = format_windows_run_value(r"C:\Program Files\Campfire Pager\campfire-pager.exe")
            .unwrap();
        assert_eq!(val, r#""C:\Program Files\Campfire Pager\campfire-pager.exe""#);
        assert!(format_windows_run_value("C:\\bad\"quote.exe").is_err());
        assert!(format_windows_run_value("C:\\bad\r\n.exe").is_err());
    }
}
