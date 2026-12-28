//! Cross-platform user-level launch-at-startup registration.
//!
//! - Linux: Freedesktop XDG Autostart entry (`$XDG_CONFIG_HOME/autostart/<app_id>.desktop`)
//! - macOS: Per-user LaunchAgent (`~/Library/LaunchAgents/<app_id>.plist`)
//! - Windows: HKCU `Software\Microsoft\Windows\CurrentVersion\Run` registry value
//!
//! Zero external crates or admin privileges required.

use std::path::PathBuf;
use tauri::State;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::fs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::ErrorKind;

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

fn resolve_executable_path() -> Result<PathBuf, String> {
    // On Linux AppImages, current_exe() points inside a temporary FUSE mount
    // (/tmp/.mount_...) that vanishes on reboot; prefer the stable APPIMAGE path.
    #[cfg(target_os = "linux")]
    if let Some(appimage) = std::env::var_os("APPIMAGE") {
        let p = PathBuf::from(appimage);
        if p.is_absolute() && !p.as_os_str().is_empty() {
            return Ok(p);
        }
    }
    let exe = std::env::current_exe().map_err(|e| format!("Failed to locate executable: {e}"))?;
    if !exe.is_absolute() {
        return Err("Executable path is not absolute".into());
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
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '"' | '`' | '$' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => {
                out.push_str("%%");
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn render_linux_desktop_entry(exe_path: &str, cfg: &AutostartConfig) -> Result<String, String> {
    let escaped = escape_xdg_exec_arg(exe_path)?;
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name={}\n\
         Comment={}\n\
         Exec={escaped}\n\
         Icon={}\n\
         Terminal=false\n\
         Categories=Network;InstantMessaging;Chat;\n\
         StartupNotify=false\n\
         X-GNOME-Autostart-enabled=true\n",
        cfg.display_name, cfg.comment, cfg.icon
    ))
}

#[cfg(target_os = "linux")]
fn linux_autostart_file(cfg: &AutostartConfig) -> Result<PathBuf, String> {
    let config_dir = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            p
        } else {
            let home = std::env::var_os("HOME").ok_or("HOME environment variable is not set")?;
            PathBuf::from(home).join(".config")
        }
    } else {
        let home = std::env::var_os("HOME").ok_or("HOME environment variable is not set")?;
        PathBuf::from(home).join(".config")
    };
    Ok(config_dir
        .join("autostart")
        .join(format!("{}.desktop", cfg.app_id)))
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
    let home = std::env::var_os("HOME").ok_or("HOME environment variable is not set")?;
    Ok(PathBuf::from(home)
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
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = std::process::Command::new("reg")
            .args(["query", WINDOWS_RUN_KEY, "/v", &cfg.windows_run_value])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed querying Windows startup registry: {e}"))?;
        Ok(output.status.success())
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
            fs::write(&path, content)
                .map_err(|e| format!("Failed writing autostart desktop entry: {e}"))?;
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
            fs::write(&path, content)
                .map_err(|e| format!("Failed writing LaunchAgent plist: {e}"))?;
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
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if enabled {
            let exe = resolve_executable_path()?;
            let exe_str = exe
                .to_str()
                .ok_or("Executable path is not valid UTF-8")?;
            let data = format_windows_run_value(exe_str)?;
            let output = std::process::Command::new("reg")
                .args([
                    "add",
                    WINDOWS_RUN_KEY,
                    "/v",
                    &cfg.windows_run_value,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &data,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed updating Windows startup registry: {e}"))?;
            if !output.status.success() {
                let err = String::from_utf8_lossy(&output.stderr);
                return Err(format!("Failed enabling startup: {}", err.trim()));
            }
            Ok(true)
        } else {
            let output = std::process::Command::new("reg")
                .args(["delete", WINDOWS_RUN_KEY, "/v", &cfg.windows_run_value, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed updating Windows startup registry: {e}"))?;
            // Exit code 1 occurs when the value is already absent; verify state cleanly.
            if !output.status.success() && is_enabled_impl(cfg)? {
                let err = String::from_utf8_lossy(&output.stderr);
                return Err(format!("Failed disabling startup: {}", err.trim()));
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
pub fn autostart_is_enabled(
    window: tauri::WebviewWindow,
    state: State<'_, AutostartState>,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    is_enabled_impl(&state.0)
}

#[tauri::command]
pub fn autostart_set_enabled(
    window: tauri::WebviewWindow,
    state: State<'_, AutostartState>,
    enabled: bool,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    set_enabled_impl(&state.0, enabled)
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
        assert!(entry.contains(r#"Exec="/opt/My Apps/campfire\$pager%%1""#));
        assert!(entry.contains("X-GNOME-Autostart-enabled=true"));
        assert!(render_linux_desktop_entry("/bad\npath", &pager).is_err());

        let desktop = AutostartConfig::desktop();
        let d_entry = render_linux_desktop_entry("/usr/bin/campfire-desktop", &desktop).unwrap();
        assert!(d_entry.contains("Name=Campfire\n"));
        assert!(d_entry.contains("Icon=campfire-desktop"));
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
