//! Shared WebView navigation, new-window, and origin-scoped capture permission guards.

use tauri::webview::{NewWindowResponse, PermissionKind, PermissionResponse};

const MAX_EXTERNAL_URL_LEN: usize = 4096;

/// Returns `true` strictly for trusted Campfire application bundle origins.
pub fn is_app_origin(url: &tauri::Url) -> bool {
    let scheme = url.scheme();
    let host = url.host_str();
    let port = url.port();

    if scheme == "tauri" && host == Some("localhost") && port.is_none() {
        return true;
    }
    if matches!(scheme, "http" | "https") && host == Some("tauri.localhost") && port.is_none() {
        return true;
    }
    #[cfg(debug_assertions)]
    {
        if scheme == "http" && host == Some("localhost") && port == Some(1420) {
            return true;
        }
    }
    false
}

/// Validates an external URL before handing it to the OS default browser.
pub fn is_safe_external_http_url(url: &tauri::Url) -> bool {
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    if url.host().is_none() {
        return false;
    }
    let raw = url.as_str();
    if raw.len() > MAX_EXTERNAL_URL_LEN || raw.chars().any(|c| c.is_control()) {
        return false;
    }
    true
}

/// Opens a validated `http(s)://` URL in the OS default browser without granting JS shell access.
pub fn open_external_http_url(url: &tauri::Url) -> bool {
    if !is_safe_external_http_url(url) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        return std::process::Command::new("xdg-open")
            .arg(url.as_str())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok();
    }
    #[cfg(target_os = "macos")]
    {
        return std::process::Command::new("open")
            .arg(url.as_str())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok();
    }
    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut core::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        let op: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = OsStr::new(url.as_str())
            .encode_wide()
            .chain(Some(0))
            .collect();
        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            )
        };
        return res > 32;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Applies strict navigation and new-window guards to any Campfire `WebviewWindowBuilder`.
pub fn apply_webview_guards<'a, R: tauri::Runtime, M: tauri::Manager<R>>(
    builder: tauri::WebviewWindowBuilder<'a, R, M>,
) -> tauri::WebviewWindowBuilder<'a, R, M> {
    builder
        .on_navigation(|url| is_app_origin(url))
        .on_new_window(|url, _features| {
            if is_safe_external_http_url(&url) {
                let _ = open_external_http_url(&url);
            }
            NewWindowResponse::Deny
        })
}

/// Allows capture permissions exclusively on the `"main"` window loaded from a trusted app origin.
pub fn handle_permission_request<R: tauri::Runtime>(
    webview: &tauri::Webview<R>,
    kind: PermissionKind,
) -> PermissionResponse {
    let origin_ok = webview.url().map(|u| is_app_origin(&u)).unwrap_or(false);
    if webview.label() == "main" && origin_ok {
        match kind {
            PermissionKind::Microphone
            | PermissionKind::Camera
            | PermissionKind::DisplayCapture => PermissionResponse::Allow,
            _ => PermissionResponse::Deny,
        }
    } else {
        PermissionResponse::Deny
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_app_origin_allows_only_bundle_origins() {
        let ok_tauri = tauri::Url::parse("tauri://localhost/index.html?popout=1").unwrap();
        let ok_win_http = tauri::Url::parse("http://tauri.localhost/").unwrap();
        let ok_win_https = tauri::Url::parse("https://tauri.localhost/assets/app.js").unwrap();
        assert!(is_app_origin(&ok_tauri));
        assert!(is_app_origin(&ok_win_http));
        assert!(is_app_origin(&ok_win_https));

        let dev_url = tauri::Url::parse("http://localhost:1420/index.html").unwrap();
        assert_eq!(is_app_origin(&dev_url), cfg!(debug_assertions));

        for bad in [
            "https://evil.example/",
            "https://tauri.localhost.evil.com/",
            "http://tauri.localhost:8080/",
            "tauri://localhost:9000/",
            "http://localhost:3000/",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "javascript:alert(1)",
        ] {
            let parsed = tauri::Url::parse(bad).unwrap();
            assert!(!is_app_origin(&parsed), "Should reject origin {bad}");
        }
    }

    #[test]
    fn is_safe_external_http_url_restricts_schemes_and_length() {
        assert!(is_safe_external_http_url(
            &tauri::Url::parse("https://campfire.example/docs").unwrap()
        ));
        assert!(is_safe_external_http_url(
            &tauri::Url::parse("http://example.com:8080/path").unwrap()
        ));
        for bad in [
            "javascript:alert(1)",
            "file:///tmp/evil",
            "data:text/html,hi",
            "mailto:test@example.com",
            "ftp://example.com/file",
        ] {
            let parsed = tauri::Url::parse(bad).unwrap();
            assert!(!is_safe_external_http_url(&parsed), "Should reject {bad}");
        }
        let long_url = format!("https://example.com/{}", "a".repeat(MAX_EXTERNAL_URL_LEN));
        assert!(!is_safe_external_http_url(
            &tauri::Url::parse(&long_url).unwrap()
        ));
    }
}
