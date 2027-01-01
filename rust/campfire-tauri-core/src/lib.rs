//! Shared Tauri v2 pure-Rust core for Campfire desktop clients (`campfire-pager`, `campfire-desktop`).
//!
//! Apache-2.0 — see `../../LICENSE`.

pub mod audio;
pub mod audio_dsp;
pub mod autostart;
pub mod fs_stream;
pub mod hotkeys;
pub mod media;
pub mod native_audio;
pub mod net;
pub mod popout;
pub mod pqc;
pub mod proxy;
pub mod screen_lock;
pub mod sframe;
pub mod steam;
pub mod store;
pub mod updater;
pub mod webview_guard;

/// Guard Tauri commands that must only be invoked from the primary application window.
pub fn require_main_window(window: &tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Command restricted to main window".into());
    }
    Ok(())
}

/// Install the `aws-lc-rs` rustls crypto provider with post-quantum hybrid TLS 1.3 preference.
pub fn install_pq_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
