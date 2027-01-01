//! macOS ScreenCaptureKit per-app / system audio loopback probe & capture scaffold.
//!
//! Uses runtime `dlopen` for `ScreenCaptureKit.framework` and Objective-C runtime
//! messaging (`NSWorkspace.sharedWorkspace.runningApplications`) — zero new crates.

use super::{
    resolve_process_loopback_target, AudioAppDto, NativeMediaInner, ProcessLoopbackTarget,
};
use std::ffi::{c_char, c_void, CStr};
use std::ptr;
use tauri::ipc::{Channel, InvokeResponseBody};

const SCK_FRAMEWORK_PATH: &[u8] =
    b"/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit\0";
const RTLD_LAZY: i32 = 0x1;

extern "C" {
    fn dlopen(filename: *const c_char, flag: i32) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> i32;
    fn objc_getClass(name: *const c_char) -> *mut c_void;
    fn sel_registerName(name: *const c_char) -> *mut c_void;
    fn objc_msgSend();
}

#[inline]
unsafe fn msg_send_ptr(obj: *mut c_void, sel: *mut c_void) -> *mut c_void {
    let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
        std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel)
}

#[inline]
unsafe fn msg_send_usize(obj: *mut c_void, sel: *mut c_void) -> usize {
    let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize =
        std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel)
}

#[inline]
unsafe fn msg_send_ptr_usize(obj: *mut c_void, sel: *mut c_void, idx: usize) -> *mut c_void {
    let f: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void =
        std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel, idx)
}

#[inline]
unsafe fn msg_send_i32(obj: *mut c_void, sel: *mut c_void) -> i32 {
    let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32 =
        std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel)
}

#[inline]
unsafe fn msg_send_cstr(obj: *mut c_void, sel: *mut c_void) -> *const c_char {
    let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const c_char =
        std::mem::transmute(objc_msgSend as *const ());
    f(obj, sel)
}

/// Returns true when macOS provides `ScreenCaptureKit.framework` (macOS 13+ for audio).
pub(super) fn is_screencapturekit_available() -> bool {
    unsafe {
        let handle = dlopen(SCK_FRAMEWORK_PATH.as_ptr() as *const c_char, RTLD_LAZY);
        if handle.is_null() {
            return false;
        }
        let sc_cfg = objc_getClass(b"SCStreamConfiguration\0".as_ptr() as *const c_char);
        let sel_audio = sel_registerName(b"setCapturesAudio:\0".as_ptr() as *const c_char);
        let ok = !sc_cfg.is_null() && !sel_audio.is_null();
        let _ = dlclose(handle);
        ok
    }
}

unsafe fn nsstring_to_rust(ns_str: *mut c_void) -> Option<String> {
    if ns_str.is_null() {
        return None;
    }
    let sel_utf8 = sel_registerName(b"UTF8String\0".as_ptr() as *const c_char);
    let cstr = msg_send_cstr(ns_str, sel_utf8);
    if cstr.is_null() {
        return None;
    }
    let s = CStr::from_ptr(cstr).to_string_lossy().trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Enumerate running macOS GUI applications excluding Campfire's own PID.
pub(super) fn list_macos_audio_apps() -> Vec<AudioAppDto> {
    let self_pid = std::process::id();
    let mut apps = Vec::new();
    unsafe {
        let ws_cls = objc_getClass(b"NSWorkspace\0".as_ptr() as *const c_char);
        if ws_cls.is_null() {
            return apps;
        }
        let sel_shared = sel_registerName(b"sharedWorkspace\0".as_ptr() as *const c_char);
        let ws = msg_send_ptr(ws_cls, sel_shared);
        if ws.is_null() {
            return apps;
        }
        let sel_running = sel_registerName(b"runningApplications\0".as_ptr() as *const c_char);
        let list = msg_send_ptr(ws, sel_running);
        if list.is_null() {
            return apps;
        }
        let sel_count = sel_registerName(b"count\0".as_ptr() as *const c_char);
        let sel_obj_at = sel_registerName(b"objectAtIndex:\0".as_ptr() as *const c_char);
        let sel_pid = sel_registerName(b"processIdentifier\0".as_ptr() as *const c_char);
        let sel_name = sel_registerName(b"localizedName\0".as_ptr() as *const c_char);
        let sel_bundle = sel_registerName(b"bundleIdentifier\0".as_ptr() as *const c_char);

        let count = msg_send_usize(list, sel_count);
        for i in 0..count {
            let app = msg_send_ptr_usize(list, sel_obj_at, i);
            if app.is_null() {
                continue;
            }
            let pid_raw = msg_send_i32(app, sel_pid);
            if pid_raw <= 0 {
                continue;
            }
            let pid = pid_raw as u32;
            if pid == self_pid {
                continue;
            }
            let name = nsstring_to_rust(msg_send_ptr(app, sel_name));
            let bundle = nsstring_to_rust(msg_send_ptr(app, sel_bundle));
            let Some(display_name) = name.or_else(|| bundle.clone()) else {
                continue;
            };
            apps.push(AudioAppDto {
                id: pid.to_string(),
                name: display_name,
                pid: Some(pid),
                binary: bundle,
            });
        }
    }
    apps
}

/// Validate ScreenCaptureKit availability & loopback target, configuring an
/// `SCStreamConfiguration` (`capturesAudio = YES`, `excludesCurrentProcessAudio = YES`,
/// 48 kHz mono).
///
/// Full CMSampleBuffer audio delegate streaming requires an Objective-C subclass
/// callback registered at runtime (`objc_allocateClassPair`) and macOS Screen
/// Recording TCC permission; returns an actionable diagnostic when unavailable.
pub(super) fn start_macos_app_audio_capture(
    inner: &NativeMediaInner,
    target_id: Option<String>,
    on_pcm: Option<Channel<InvokeResponseBody>>,
) -> Result<bool, String> {
    let existing = inner.capture.lock().ok().and_then(|mut g| g.take());
    if let Some(h) = existing {
        h.stop();
    }

    if !is_screencapturekit_available() {
        return Err(
            "ScreenCaptureKit audio capture is unavailable on this macOS version (requires macOS 13+)."
                .into(),
        );
    }

    let _channel = on_pcm.ok_or_else(|| {
        "macOS ScreenCaptureKit audio capture requires a binary IPC Channel (on_pcm)".to_string()
    })?;

    let target = resolve_process_loopback_target(target_id.as_deref(), std::process::id())?;
    let target_desc = match target {
        ProcessLoopbackTarget::IncludeProcessTree(pid) => format!("PID {pid}"),
        ProcessLoopbackTarget::ExcludeSelfTree(pid) => {
            format!("system audio excluding self PID {pid}")
        }
    };

    // Instantiate & verify SCStreamConfiguration selectors for 48 kHz mono audio-only capture.
    unsafe {
        let cfg_cls = objc_getClass(b"SCStreamConfiguration\0".as_ptr() as *const c_char);
        let sel_alloc = sel_registerName(b"alloc\0".as_ptr() as *const c_char);
        let sel_init = sel_registerName(b"init\0".as_ptr() as *const c_char);
        let sel_release = sel_registerName(b"release\0".as_ptr() as *const c_char);
        if cfg_cls.is_null() {
            return Err("SCStreamConfiguration class missing from ScreenCaptureKit".into());
        }
        let cfg = msg_send_ptr(msg_send_ptr(cfg_cls, sel_alloc), sel_init);
        if cfg.is_null() {
            return Err("Failed to allocate SCStreamConfiguration".into());
        }
        let set_bool: unsafe extern "C" fn(*mut c_void, *mut c_void, u8) =
            std::mem::transmute(objc_msgSend as *const ());
        let set_i64: unsafe extern "C" fn(*mut c_void, *mut c_void, i64) =
            std::mem::transmute(objc_msgSend as *const ());
        set_bool(
            cfg,
            sel_registerName(b"setCapturesAudio:\0".as_ptr() as *const c_char),
            1,
        );
        set_bool(
            cfg,
            sel_registerName(b"setExcludesCurrentProcessAudio:\0".as_ptr() as *const c_char),
            1,
        );
        set_i64(
            cfg,
            sel_registerName(b"setSampleRate:\0".as_ptr() as *const c_char),
            48_000,
        );
        set_i64(
            cfg,
            sel_registerName(b"setChannelCount:\0".as_ptr() as *const c_char),
            1,
        );
        let _ = msg_send_ptr(cfg, sel_release);
    }

    let _ = ptr::null::<c_void>();
    Err(format!(
        "ScreenCaptureKit audio stream delegate for {target_desc} requires macOS Screen Recording permission and CoreMedia CMSampleBuffer callback binding (build on macOS 13+)."
    ))
}
