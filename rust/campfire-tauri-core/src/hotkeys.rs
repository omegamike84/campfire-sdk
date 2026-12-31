//! Cross-platform global hotkey manager for Push-to-Talk (`ptt`) and Mute toggle (`mute`).
//!
//! Backends:
//! - Linux Wayland: `zbus` client for `org.freedesktop.portal.GlobalShortcuts`
//! - Linux X11: dynamic `x11-dl` `XInput2` (`XI_RawKeyPress`/`XI_RawKeyRelease`/buttons) — never hard-links libX11/libXi
//! - Windows: `windows-sys` `RawInput` (`RIDEV_INPUTSINK`) on a hidden message window
//! - macOS: `core-graphics` `CGEventTap` press/release hook with Accessibility trust check
//!
//! Emits Tauri event `"campfire-hotkey"` with `{ action: "ptt" | "mute", pressed: bool }`.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};

pub const HOTKEY_EVENT_NAME: &str = "campfire-hotkey";
pub const MAX_BINDING_LEN: usize = 128;
const DEFAULT_DEBOUNCE_MS: u64 = 20;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HotkeyConfig {
    pub ptt_binding: Option<String>,
    pub mute_binding: Option<String>,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HotkeyStatusDto {
    pub backend: String,
    pub active: bool,
    pub ptt_binding: Option<String>,
    pub mute_binding: Option<String>,
    pub error: Option<String>,
}

impl Default for HotkeyStatusDto {
    fn default() -> Self {
        Self {
            backend: "none".to_string(),
            active: false,
            ptt_binding: None,
            mute_binding: None,
            error: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HotkeyEventDto {
    pub action: String,
    pub pressed: bool,
}

pub const MOD_LCTRL: u8 = 1 << 0;
pub const MOD_RCTRL: u8 = 1 << 1;
pub const MOD_LSHIFT: u8 = 1 << 2;
pub const MOD_RSHIFT: u8 = 1 << 3;
pub const MOD_LALT: u8 = 1 << 4;
pub const MOD_RALT: u8 = 1 << 5;
pub const MOD_LSUPER: u8 = 1 << 6;
pub const MOD_RSUPER: u8 = 1 << 7;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModifierState {
    pub mask: u8,
}

impl ModifierState {
    pub fn set(&mut self, bit: u8, pressed: bool) {
        if pressed {
            self.mask |= bit;
        } else {
            self.mask &= !bit;
        }
    }

    pub fn ctrl(self) -> bool {
        (self.mask & (MOD_LCTRL | MOD_RCTRL)) != 0
    }

    pub fn shift(self) -> bool {
        (self.mask & (MOD_LSHIFT | MOD_RSHIFT)) != 0
    }

    pub fn alt(self) -> bool {
        (self.mask & (MOD_LALT | MOD_RALT)) != 0
    }

    pub fn super_key(self) -> bool {
        (self.mask & (MOD_LSUPER | MOD_RSUPER)) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HotkeyKey {
    Char(char),
    Fn(u8),
    Space,
    CapsLock,
    Backquote,
    Tab,
    Enter,
    Escape,
    Backspace,
    Mouse4,
    Mouse5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accelerator {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    pub super_key: bool,
    pub key: HotkeyKey,
}

impl Accelerator {
    pub fn matches(&self, key: HotkeyKey, mods: ModifierState) -> bool {
        self.key == key
            && self.ctrl == mods.ctrl()
            && self.shift == mods.shift()
            && self.alt == mods.alt()
            && self.super_key == mods.super_key()
    }

    pub fn canonical(&self) -> String {
        let mut parts = Vec::with_capacity(5);
        if self.ctrl {
            parts.push("Ctrl".to_string());
        }
        if self.shift {
            parts.push("Shift".to_string());
        }
        if self.alt {
            parts.push("Alt".to_string());
        }
        if self.super_key {
            parts.push("Super".to_string());
        }
        let key_str = match self.key {
            HotkeyKey::Char(c) => c.to_string(),
            HotkeyKey::Fn(n) => format!("F{n}"),
            HotkeyKey::Space => "Space".to_string(),
            HotkeyKey::CapsLock => "CapsLock".to_string(),
            HotkeyKey::Backquote => "Backquote".to_string(),
            HotkeyKey::Tab => "Tab".to_string(),
            HotkeyKey::Enter => "Enter".to_string(),
            HotkeyKey::Escape => "Escape".to_string(),
            HotkeyKey::Backspace => "Backspace".to_string(),
            HotkeyKey::Mouse4 => "Mouse4".to_string(),
            HotkeyKey::Mouse5 => "Mouse5".to_string(),
        };
        parts.push(key_str);
        parts.join("+")
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn to_xdg_trigger(&self) -> String {
        let mut parts = Vec::with_capacity(5);
        if self.ctrl {
            parts.push("CTRL".to_string());
        }
        if self.shift {
            parts.push("SHIFT".to_string());
        }
        if self.alt {
            parts.push("ALT".to_string());
        }
        if self.super_key {
            parts.push("LOGO".to_string());
        }
        let key_str = match self.key {
            HotkeyKey::Char(c) => c.to_ascii_lowercase().to_string(),
            HotkeyKey::Fn(n) => format!("F{n}"),
            HotkeyKey::Space => "space".to_string(),
            HotkeyKey::CapsLock => "Caps_Lock".to_string(),
            HotkeyKey::Backquote => "grave".to_string(),
            HotkeyKey::Tab => "Tab".to_string(),
            HotkeyKey::Enter => "Return".to_string(),
            HotkeyKey::Escape => "Escape".to_string(),
            HotkeyKey::Backspace => "BackSpace".to_string(),
            HotkeyKey::Mouse4 => "BTN_SIDE".to_string(),
            HotkeyKey::Mouse5 => "BTN_EXTRA".to_string(),
        };
        parts.push(key_str);
        parts.join("+")
    }
}

pub fn parse_accelerator(raw: &str) -> Result<Accelerator, String> {
    if raw.len() > MAX_BINDING_LEN {
        return Err(format!(
            "Hotkey binding exceeds maximum length of {MAX_BINDING_LEN} bytes"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Hotkey binding cannot be empty".into());
    }
    let mut ctrl = false;
    let mut shift = false;
    let mut alt = false;
    let mut super_key = false;
    let mut key: Option<HotkeyKey> = None;

    for part in trimmed.split('+') {
        let tok = part.trim();
        if tok.is_empty() {
            return Err(format!("Invalid empty token in hotkey binding: '{raw}'"));
        }
        let lower = tok.to_ascii_lowercase();
        match lower.as_str() {
            "ctrl" | "control" => {
                if ctrl {
                    return Err(format!("Duplicate Ctrl modifier in '{raw}'"));
                }
                ctrl = true;
            }
            "shift" => {
                if shift {
                    return Err(format!("Duplicate Shift modifier in '{raw}'"));
                }
                shift = true;
            }
            "alt" | "option" => {
                if alt {
                    return Err(format!("Duplicate Alt modifier in '{raw}'"));
                }
                alt = true;
            }
            "super" | "meta" | "cmd" | "command" | "win" | "logo" => {
                if super_key {
                    return Err(format!("Duplicate Super modifier in '{raw}'"));
                }
                super_key = true;
            }
            other => {
                if key.is_some() {
                    return Err(format!("Multiple trigger keys in hotkey binding '{raw}'"));
                }
                let parsed = parse_key_token(other)
                    .ok_or_else(|| format!("Unsupported hotkey key '{tok}' in '{raw}'"))?;
                key = Some(parsed);
            }
        }
    }

    let key = key.ok_or_else(|| format!("Hotkey binding '{raw}' is missing a trigger key"))?;
    Ok(Accelerator {
        ctrl,
        shift,
        alt,
        super_key,
        key,
    })
}

fn parse_key_token(lower: &str) -> Option<HotkeyKey> {
    match lower {
        "space" | "spacebar" => Some(HotkeyKey::Space),
        "capslock" | "caps_lock" | "caps" => Some(HotkeyKey::CapsLock),
        "backquote" | "grave" | "tilde" | "`" => Some(HotkeyKey::Backquote),
        "tab" => Some(HotkeyKey::Tab),
        "enter" | "return" => Some(HotkeyKey::Enter),
        "escape" | "esc" => Some(HotkeyKey::Escape),
        "backspace" => Some(HotkeyKey::Backspace),
        "mouse4" | "xbutton1" | "btn_side" => Some(HotkeyKey::Mouse4),
        "mouse5" | "xbutton2" | "btn_extra" => Some(HotkeyKey::Mouse5),
        s if s.starts_with('f') && s.len() >= 2 && s.len() <= 3 => {
            let n = s[1..].parse::<u8>().ok()?;
            if (1..=24).contains(&n) {
                Some(HotkeyKey::Fn(n))
            } else {
                None
            }
        }
        s if s.len() == 1 => {
            let ch = s.chars().next()?;
            if ch.is_ascii_alphanumeric() {
                Some(HotkeyKey::Char(ch.to_ascii_uppercase()))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Debounced press/release state machine that guarantees matching release events even if
/// a modifier key is lifted before the trigger key.
#[derive(Debug, Default)]
pub struct HotkeyMatcher {
    ptt: Option<Accelerator>,
    mute: Option<Accelerator>,
    ptt_active: bool,
    mute_active: bool,
    last_ptt_ms: Option<u64>,
    last_mute_ms: Option<u64>,
    debounce_ms: u64,
}

impl HotkeyMatcher {
    pub fn new(ptt: Option<Accelerator>, mute: Option<Accelerator>, debounce_ms: u64) -> Self {
        Self {
            ptt,
            mute,
            ptt_active: false,
            mute_active: false,
            last_ptt_ms: None,
            last_mute_ms: None,
            debounce_ms,
        }
    }

    pub fn handle_key(
        &mut self,
        key: HotkeyKey,
        pressed: bool,
        mods: ModifierState,
        now_ms: u64,
    ) -> Vec<HotkeyEventDto> {
        let mut events = Vec::new();
        Self::step_action(
            "ptt",
            self.ptt.as_ref(),
            &mut self.ptt_active,
            &mut self.last_ptt_ms,
            key,
            pressed,
            mods,
            now_ms,
            self.debounce_ms,
            &mut events,
        );
        Self::step_action(
            "mute",
            self.mute.as_ref(),
            &mut self.mute_active,
            &mut self.last_mute_ms,
            key,
            pressed,
            mods,
            now_ms,
            self.debounce_ms,
            &mut events,
        );
        events
    }

    #[allow(clippy::too_many_arguments)]
    fn step_action(
        action: &str,
        accel: Option<&Accelerator>,
        active: &mut bool,
        last_ms: &mut Option<u64>,
        key: HotkeyKey,
        pressed: bool,
        mods: ModifierState,
        now_ms: u64,
        debounce_ms: u64,
        out: &mut Vec<HotkeyEventDto>,
    ) {
        let Some(acc) = accel else { return };
        if pressed {
            if *active || !acc.matches(key, mods) {
                return;
            }
            if let Some(prev) = *last_ms {
                if now_ms.saturating_sub(prev) < debounce_ms {
                    return;
                }
            }
            *active = true;
            *last_ms = Some(now_ms);
            out.push(HotkeyEventDto {
                action: action.to_string(),
                pressed: true,
            });
        } else if *active && acc.key == key {
            *active = false;
            *last_ms = Some(now_ms);
            out.push(HotkeyEventDto {
                action: action.to_string(),
                pressed: false,
            });
        }
    }
}

fn validate_distinct_bindings(
    ptt_norm: Option<&str>,
    mute_norm: Option<&str>,
) -> Result<(), String> {
    if let (Some(p), Some(m)) = (ptt_norm, mute_norm) {
        if p == m {
            return Err(format!(
                "Push-to-Talk and Mute bindings cannot be identical ('{p}')"
            ));
        }
    }
    Ok(())
}

type WakeFn = Box<dyn FnOnce() + Send>;

struct StopGuard {
    flag: Arc<AtomicBool>,
    wake: Option<WakeFn>,
    task: Option<tokio::task::JoinHandle<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StopGuard {
    fn stop(&mut self) {
        self.flag.store(true, Ordering::SeqCst);
        if let Some(wake) = self.wake.take() {
            wake();
        }
        if let Some(h) = self.task.take() {
            h.abort();
        }
        if let Some(th) = self.thread.take() {
            let _ = th.join();
        }
    }
}

struct HotkeyStateInner {
    status: HotkeyStatusDto,
    guard: Option<StopGuard>,
}

pub struct HotkeyState(Mutex<HotkeyStateInner>);

impl Default for HotkeyState {
    fn default() -> Self {
        Self(Mutex::new(HotkeyStateInner {
            status: HotkeyStatusDto::default(),
            guard: None,
        }))
    }
}

impl HotkeyState {
    fn stop_locked(inner: &mut HotkeyStateInner) {
        if let Some(mut g) = inner.guard.take() {
            g.stop();
        }
        inner.status.active = false;
    }
}

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn emit_hotkey(app: &AppHandle, ev: HotkeyEventDto) {
    use tauri::Manager;
    if let Some(native_audio) = app.try_state::<crate::native_audio::NativeAudioEngineState>() {
        native_audio
            .ptt_gate()
            .on_hotkey_event(&ev.action, ev.pressed);
    }
    let _ = app.emit_to("main", HOTKEY_EVENT_NAME, ev);
}

#[cfg(target_os = "linux")]
mod linux_backend {
    use super::*;
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    pub async fn start_wayland_portal(
        app: AppHandle,
        ptt: Option<Accelerator>,
        mute: Option<Accelerator>,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<tokio::task::JoinHandle<()>, String> {
        use futures_util::StreamExt;
        use zbus::zvariant::{ObjectPath, OwnedValue, Value};
        use zbus::{Connection, MessageStream};

        let conn = Connection::session()
            .await
            .map_err(|e| format!("Wayland portal D-Bus session unavailable: {e}"))?;

        // Subscribe before calling CreateSession so a fast Request::Response signal cannot be missed.
        let mut stream = MessageStream::from(&conn);

        let token = format!("cf_{}", uuid::Uuid::new_v4().simple());
        let mut create_opts: HashMap<&str, Value<'_>> = HashMap::new();
        create_opts.insert("handle_token", Value::from(token.as_str()));
        create_opts.insert("session_handle_token", Value::from(token.as_str()));

        let reply = conn
            .call_method(
                Some("org.freedesktop.portal.Desktop"),
                "/org/freedesktop/portal/desktop",
                Some("org.freedesktop.portal.GlobalShortcuts"),
                "CreateSession",
                &(create_opts,),
            )
            .await
            .map_err(|e| format!("GlobalShortcuts portal unavailable: {e}"))?;

        let req_path_owned: zbus::zvariant::OwnedObjectPath = reply
            .body()
            .deserialize()
            .map_err(|e| format!("GlobalShortcuts CreateSession response invalid: {e}"))?;

        // Await org.freedesktop.portal.Request::Response and extract the confirmed session_handle.
        let session_path: String = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(msg_res) = stream.next().await {
                let Ok(msg) = msg_res else { continue };
                let header = msg.header();
                if header.interface().map(|i| i.as_str())
                    != Some("org.freedesktop.portal.Request")
                    || header.member().map(|m| m.as_str()) != Some("Response")
                    || header.path().map(|p| p.as_str()) != Some(req_path_owned.as_str())
                {
                    continue;
                }
                let (code, results): (u32, HashMap<String, OwnedValue>) = msg
                    .body()
                    .deserialize()
                    .map_err(|e| format!("Invalid portal Request::Response payload: {e}"))?;
                if code != 0 {
                    return Err(format!(
                        "GlobalShortcuts CreateSession rejected by portal (response={code})"
                    ));
                }
                let handle_val = results
                    .get("session_handle")
                    .ok_or_else(|| "Portal CreateSession response missing session_handle".to_string())?;
                match &**handle_val {
                    Value::ObjectPath(path) => return Ok(path.as_str().to_string()),
                    Value::Str(s) => return Ok(s.as_str().to_string()),
                    _ => {
                        return Err(
                            "Portal CreateSession session_handle has unexpected type".to_string(),
                        );
                    }
                }
            }
            Err("D-Bus stream closed before GlobalShortcuts CreateSession response".to_string())
        })
        .await
        .map_err(|_| "Timed out waiting for GlobalShortcuts CreateSession response".to_string())??;

        let session_obj = ObjectPath::try_from(session_path.as_str())
            .map_err(|e| format!("Invalid session object path: {e}"))?;

        // Build shortcut list for BindShortcuts.
        let mut shortcuts: Vec<(&str, HashMap<&str, Value<'_>>)> = Vec::new();
        let ptt_trigger = ptt.as_ref().map(Accelerator::to_xdg_trigger);
        let mute_trigger = mute.as_ref().map(Accelerator::to_xdg_trigger);
        if let Some(ref trig) = ptt_trigger {
            let mut props = HashMap::new();
            props.insert("description", Value::from("Campfire Push-to-Talk"));
            props.insert("preferred_trigger", Value::from(trig.as_str()));
            shortcuts.push(("ptt", props));
        }
        if let Some(ref trig) = mute_trigger {
            let mut props = HashMap::new();
            props.insert("description", Value::from("Campfire Toggle Mute"));
            props.insert("preferred_trigger", Value::from(trig.as_str()));
            shortcuts.push(("mute", props));
        }
        let bind_token = format!("cfb_{}", uuid::Uuid::new_v4().simple());
        let mut bind_opts: HashMap<&str, Value<'_>> = HashMap::new();
        bind_opts.insert("handle_token", Value::from(bind_token.as_str()));

        let _ = conn
            .call_method(
                Some("org.freedesktop.portal.Desktop"),
                "/org/freedesktop/portal/desktop",
                Some("org.freedesktop.portal.GlobalShortcuts"),
                "BindShortcuts",
                &(session_obj, shortcuts, "", bind_opts),
            )
            .await
            .map_err(|e| format!("GlobalShortcuts BindShortcuts failed: {e}"))?;

        let task = tokio::spawn(async move {
            let _conn = conn;
            while let Some(msg_res) = stream.next().await {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(msg) = msg_res else { continue };
                let header = msg.header();
                if header.interface().map(|i| i.as_str())
                    != Some("org.freedesktop.portal.GlobalShortcuts")
                {
                    continue;
                }
                let member = header.member().map(|m| m.as_str());
                let pressed = match member {
                    Some("Activated") => true,
                    Some("Deactivated") => false,
                    _ => continue,
                };
                if let Ok((_session, shortcut_id, _ts, _opts)) =
                    msg.body()
                        .deserialize::<(ObjectPath<'_>, String, u64, HashMap<String, zbus::zvariant::OwnedValue>)>()
                {
                    if shortcut_id == "ptt" || shortcut_id == "mute" {
                        emit_hotkey(
                            &app,
                            HotkeyEventDto {
                                action: shortcut_id,
                                pressed,
                            },
                        );
                    }
                }
            }
        });
        Ok(task)
    }

    fn x11_keycode_to_key(keysym: u64) -> Option<HotkeyKey> {
        match keysym {
            0x0020 => Some(HotkeyKey::Space),
            0xffe5 => Some(HotkeyKey::CapsLock),
            0x0060 | 0x007e => Some(HotkeyKey::Backquote),
            0xff09 => Some(HotkeyKey::Tab),
            0xff0d => Some(HotkeyKey::Enter),
            0xff1b => Some(HotkeyKey::Escape),
            0xff08 => Some(HotkeyKey::Backspace),
            0xffbe..=0xffd5 => Some(HotkeyKey::Fn((keysym - 0xffbe + 1) as u8)),
            0x0061..=0x007a => Some(HotkeyKey::Char((keysym as u8).to_ascii_uppercase() as char)),
            0x0041..=0x005a => Some(HotkeyKey::Char(keysym as u8 as char)),
            0x0030..=0x0039 => Some(HotkeyKey::Char(keysym as u8 as char)),
            _ => None,
        }
    }

    pub fn start_x11_xinput2(
        app: AppHandle,
        ptt: Option<Accelerator>,
        mute: Option<Accelerator>,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<(std::thread::JoinHandle<()>, WakeFn), String> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use x11_dl::{xinput2, xlib};

        let xlib = xlib::Xlib::open().map_err(|e| format!("libX11 unavailable: {e}"))?;
        let xi = xinput2::XInput2::open().map_err(|e| format!("libXi unavailable: {e}"))?;

        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_efd < 0 {
            return Err("Failed creating X11 stop eventfd".to_string());
        }
        let stop_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_efd) });
        let thread_stop_fd = Arc::clone(&stop_fd);
        let wake_fd = Arc::clone(&stop_fd);

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let handle = std::thread::Builder::new()
            .name("campfire-x11-hotkeys".into())
            .spawn(move || unsafe {
                let dpy = (xlib.XOpenDisplay)(std::ptr::null());
                if dpy.is_null() {
                    let _ = ready_tx.send(Err("Failed to open X11 display".into()));
                    return;
                }
                let mut xi_opcode: i32 = 0;
                let mut first_event: i32 = 0;
                let mut first_error: i32 = 0;
                let ext_name = b"XInputExtension\0";
                if (xlib.XQueryExtension)(
                    dpy,
                    ext_name.as_ptr() as *const i8,
                    &mut xi_opcode,
                    &mut first_event,
                    &mut first_error,
                ) == 0
                {
                    (xlib.XCloseDisplay)(dpy);
                    let _ = ready_tx.send(Err("XInputExtension not available on X11 server".into()));
                    return;
                }
                let mut major = 2;
                let mut minor = 0;
                if (xi.XIQueryVersion)(dpy, &mut major, &mut minor) != 0 {
                    (xlib.XCloseDisplay)(dpy);
                    let _ = ready_tx.send(Err("XInput2 v2.0+ not available".into()));
                    return;
                }

                let root = (xlib.XDefaultRootWindow)(dpy);
                let mut mask: [u8; 4] = [0; 4];
                for ev in [
                    xinput2::XI_RawKeyPress,
                    xinput2::XI_RawKeyRelease,
                    xinput2::XI_RawButtonPress,
                    xinput2::XI_RawButtonRelease,
                ] {
                    let idx = (ev as usize) >> 3;
                    if idx < mask.len() {
                        mask[idx] |= 1 << (ev & 7);
                    }
                }
                let mut ev_mask = xinput2::XIEventMask {
                    deviceid: xinput2::XIAllMasterDevices,
                    mask_len: mask.len() as i32,
                    mask: mask.as_mut_ptr(),
                };
                (xi.XISelectEvents)(dpy, root, &mut ev_mask, 1);
                (xlib.XFlush)(dpy);
                let _ = ready_tx.send(Ok(()));

                let x_fd = (xlib.XConnectionNumber)(dpy);
                let stop_raw_fd = thread_stop_fd.as_raw_fd();
                let start = Instant::now();
                let mut matcher = HotkeyMatcher::new(ptt, mute, DEFAULT_DEBOUNCE_MS);
                let mut mods = ModifierState::default();

                while !stop_flag.load(Ordering::SeqCst) {
                    // Always drain Xlib's userspace event queue before blocking in poll().
                    while (xlib.XPending)(dpy) > 0 {
                        let mut xev: xlib::XEvent = std::mem::zeroed();
                        (xlib.XNextEvent)(dpy, &mut xev);
                        let cookie = &mut xev.generic_event_cookie;
                        if cookie.type_ == xlib::GenericEvent
                            && cookie.extension == xi_opcode
                            && (xlib.XGetEventData)(dpy, cookie) != 0
                        {
                            let evtype = cookie.evtype;
                            let raw = cookie.data as *const xinput2::XIRawEvent;
                            if !raw.is_null() {
                                let detail = (*raw).detail;
                                let now_ms = start.elapsed().as_millis() as u64;
                                match evtype {
                                    xinput2::XI_RawKeyPress | xinput2::XI_RawKeyRelease => {
                                        let pressed = evtype == xinput2::XI_RawKeyPress;
                                        let sym = (xlib.XKeycodeToKeysym)(dpy, detail as u8, 0);
                                        match sym {
                                            0xffe3 => mods.set(MOD_LCTRL, pressed),
                                            0xffe4 => mods.set(MOD_RCTRL, pressed),
                                            0xffe1 => mods.set(MOD_LSHIFT, pressed),
                                            0xffe2 => mods.set(MOD_RSHIFT, pressed),
                                            0xffe9 => mods.set(MOD_LALT, pressed),
                                            0xffea => mods.set(MOD_RALT, pressed),
                                            0xffeb => mods.set(MOD_LSUPER, pressed),
                                            0xffec => mods.set(MOD_RSUPER, pressed),
                                            _ => {
                                                if let Some(key) = x11_keycode_to_key(sym) {
                                                    for dto in matcher.handle_key(key, pressed, mods, now_ms) {
                                                        emit_hotkey(&app, dto);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    xinput2::XI_RawButtonPress | xinput2::XI_RawButtonRelease => {
                                        let pressed = evtype == xinput2::XI_RawButtonPress;
                                        let key = match detail {
                                            8 => Some(HotkeyKey::Mouse4),
                                            9 => Some(HotkeyKey::Mouse5),
                                            _ => None,
                                        };
                                        if let Some(k) = key {
                                            for dto in matcher.handle_key(k, pressed, mods, now_ms) {
                                                emit_hotkey(&app, dto);
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            (xlib.XFreeEventData)(dpy, cookie);
                        }
                    }
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let mut fds = [
                        libc::pollfd {
                            fd: x_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: stop_raw_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let rc = libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1);
                    if rc < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    if (fds[1].revents & libc::POLLIN) != 0 || stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                }
                (xlib.XCloseDisplay)(dpy);
            })
            .map_err(|e| format!("Failed spawning X11 hotkey thread: {e}"))?;

        match ready_rx.recv() {
            Ok(Ok(())) => {
                let wake: WakeFn = Box::new(move || {
                    let one: u64 = 1;
                    unsafe {
                        let _ = libc::write(
                            wake_fd.as_raw_fd(),
                            &one as *const u64 as *const libc::c_void,
                            std::mem::size_of::<u64>(),
                        );
                    }
                });
                Ok((handle, wake))
            }
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = handle.join();
                Err("X11 hotkey thread terminated unexpectedly".to_string())
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_backend {
    use super::*;
    use std::time::Instant;

    pub fn start_raw_input(
        app: AppHandle,
        ptt: Option<Accelerator>,
        mute: Option<Accelerator>,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<(std::thread::JoinHandle<()>, WakeFn), String> {
        use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::UI::Input::{
            GetRawInputData, RegisterRawInputDevices, HRAWINPUT, RAWINPUT, RAWINPUTDEVICE,
            RAWINPUTHEADER, RAWKEYBOARD, RAWMOUSE, RIDEV_INPUTSINK, RIDEV_REMOVE, RID_INPUT,
            RIM_TYPEKEYBOARD, RIM_TYPEMOUSE,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
            PostMessageW, RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG, WM_APP, WM_INPUT,
            WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN, WM_SYSKEYUP, WNDCLASSW,
        };

        const RI_KEY_E0: u16 = 0x0002;
        const RI_MOUSE_BUTTON_4_DOWN: u16 = 0x0040;
        const RI_MOUSE_BUTTON_4_UP: u16 = 0x0080;
        const RI_MOUSE_BUTTON_5_DOWN: u16 = 0x0100;
        const RI_MOUSE_BUTTON_5_UP: u16 = 0x0200;

        unsafe extern "system" fn wnd_proc(
            hwnd: HWND,
            msg: u32,
            wparam: WPARAM,
            lparam: LPARAM,
        ) -> LRESULT {
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        fn vk_to_key(vk: u16) -> Option<HotkeyKey> {
            match vk {
                0x20 => Some(HotkeyKey::Space),
                0x14 => Some(HotkeyKey::CapsLock),
                0xC0 => Some(HotkeyKey::Backquote),
                0x09 => Some(HotkeyKey::Tab),
                0x0D => Some(HotkeyKey::Enter),
                0x1B => Some(HotkeyKey::Escape),
                0x08 => Some(HotkeyKey::Backspace),
                0x70..=0x87 => Some(HotkeyKey::Fn((vk - 0x70 + 1) as u8)),
                0x30..=0x39 | 0x41..=0x5A => Some(HotkeyKey::Char(vk as u8 as char)),
                _ => None,
            }
        }

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<isize, String>>(1);
        let handle = std::thread::Builder::new()
            .name("campfire-win-hotkeys".into())
            .spawn(move || unsafe {
                let class_name: Vec<u16> = "CampfireRawInputMsgWnd\0".encode_utf16().collect();
                let hinst = GetModuleHandleW(std::ptr::null());
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(wnd_proc),
                    hInstance: hinst,
                    lpszClassName: class_name.as_ptr(),
                    ..std::mem::zeroed()
                };
                RegisterClassW(&wc);
                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    std::ptr::null_mut(),
                    hinst,
                    std::ptr::null(),
                );
                if hwnd.is_null() {
                    let _ = ready_tx.send(Err("Failed creating RawInput message window".into()));
                    return;
                }
                let devs = [
                    RAWINPUTDEVICE {
                        usUsagePage: 0x01,
                        usUsage: 0x06, // keyboard
                        dwFlags: RIDEV_INPUTSINK,
                        hwndTarget: hwnd,
                    },
                    RAWINPUTDEVICE {
                        usUsagePage: 0x01,
                        usUsage: 0x02, // mouse
                        dwFlags: RIDEV_INPUTSINK,
                        hwndTarget: hwnd,
                    },
                ];
                if RegisterRawInputDevices(
                    devs.as_ptr(),
                    devs.len() as u32,
                    std::mem::size_of::<RAWINPUTDEVICE>() as u32,
                ) == 0
                {
                    DestroyWindow(hwnd);
                    let _ = ready_tx.send(Err("RegisterRawInputDevices failed".into()));
                    return;
                }
                let _ = ready_tx.send(Ok(hwnd as isize));

                let start = Instant::now();
                let mut matcher = HotkeyMatcher::new(ptt, mute, DEFAULT_DEBOUNCE_MS);
                let mut mods = ModifierState::default();
                let mut msg: MSG = std::mem::zeroed();

                while !stop_flag.load(Ordering::SeqCst) {
                    let ret = GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0);
                    if ret <= 0 || stop_flag.load(Ordering::SeqCst) || msg.message == WM_APP {
                        break;
                    }
                    if msg.message == WM_INPUT {
                            let mut size: u32 = 0;
                            GetRawInputData(
                                msg.lParam as HRAWINPUT,
                                RID_INPUT,
                                std::ptr::null_mut(),
                                &mut size,
                                std::mem::size_of::<RAWINPUTHEADER>() as u32,
                            );
                            let header_size = std::mem::size_of::<RAWINPUTHEADER>();
                            let max_raw_size = std::mem::size_of::<RAWINPUT>().max(1024) as u32;
                            if (size as usize) >= header_size && size <= max_raw_size {
                                // Use an 8-byte-aligned backing buffer before casting to `*const RAWINPUT`.
                                let mut buf = vec![0u64; (size as usize).div_ceil(8)];
                                if GetRawInputData(
                                    msg.lParam as HRAWINPUT,
                                    RID_INPUT,
                                    buf.as_mut_ptr() as *mut _,
                                    &mut size,
                                    header_size as u32,
                                ) == size
                                    && (size as usize) >= header_size
                                {
                                    let raw = &*(buf.as_ptr() as *const RAWINPUT);
                                    let now_ms = start.elapsed().as_millis() as u64;
                                    if raw.header.dwType == RIM_TYPEKEYBOARD
                                        && (size as usize)
                                            >= header_size + std::mem::size_of::<RAWKEYBOARD>()
                                    {
                                        let kb = raw.data.keyboard;
                                        let is_down = kb.Message == WM_KEYDOWN || kb.Message == WM_SYSKEYDOWN;
                                        let is_up = kb.Message == WM_KEYUP || kb.Message == WM_SYSKEYUP;
                                        if is_down || is_up {
                                            let pressed = is_down;
                                            let e0 = (kb.Flags & RI_KEY_E0) != 0;
                                            match kb.VKey {
                                                0x11 => mods.set(if e0 { MOD_RCTRL } else { MOD_LCTRL }, pressed),
                                                0xA2 => mods.set(MOD_LCTRL, pressed),
                                                0xA3 => mods.set(MOD_RCTRL, pressed),
                                                0x10 => mods.set(if kb.MakeCode == 0x36 { MOD_RSHIFT } else { MOD_LSHIFT }, pressed),
                                                0xA0 => mods.set(MOD_LSHIFT, pressed),
                                                0xA1 => mods.set(MOD_RSHIFT, pressed),
                                                0x12 => mods.set(if e0 { MOD_RALT } else { MOD_LALT }, pressed),
                                                0xA4 => mods.set(MOD_LALT, pressed),
                                                0xA5 => mods.set(MOD_RALT, pressed),
                                                0x5B => mods.set(MOD_LSUPER, pressed),
                                                0x5C => mods.set(MOD_RSUPER, pressed),
                                                vk => {
                                                    if let Some(k) = vk_to_key(vk) {
                                                        for dto in matcher.handle_key(k, pressed, mods, now_ms) {
                                                            emit_hotkey(&app, dto);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } else if raw.header.dwType == RIM_TYPEMOUSE
                                        && (size as usize)
                                            >= header_size + std::mem::size_of::<RAWMOUSE>()
                                    {
                                        let flags = raw.data.mouse.Anonymous.Anonymous.usButtonFlags;
                                        if flags & RI_MOUSE_BUTTON_4_DOWN != 0 {
                                            for dto in matcher.handle_key(HotkeyKey::Mouse4, true, mods, now_ms) {
                                                emit_hotkey(&app, dto);
                                            }
                                        }
                                        if flags & RI_MOUSE_BUTTON_4_UP != 0 {
                                            for dto in matcher.handle_key(HotkeyKey::Mouse4, false, mods, now_ms) {
                                                emit_hotkey(&app, dto);
                                            }
                                        }
                                        if flags & RI_MOUSE_BUTTON_5_DOWN != 0 {
                                            for dto in matcher.handle_key(HotkeyKey::Mouse5, true, mods, now_ms) {
                                                emit_hotkey(&app, dto);
                                            }
                                        }
                                        if flags & RI_MOUSE_BUTTON_5_UP != 0 {
                                            for dto in matcher.handle_key(HotkeyKey::Mouse5, false, mods, now_ms) {
                                                emit_hotkey(&app, dto);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                let remove_devs = [
                    RAWINPUTDEVICE {
                        usUsagePage: 0x01,
                        usUsage: 0x06,
                        dwFlags: RIDEV_REMOVE,
                        hwndTarget: std::ptr::null_mut(),
                    },
                    RAWINPUTDEVICE {
                        usUsagePage: 0x01,
                        usUsage: 0x02,
                        dwFlags: RIDEV_REMOVE,
                        hwndTarget: std::ptr::null_mut(),
                    },
                ];
                let _ = RegisterRawInputDevices(
                    remove_devs.as_ptr(),
                    remove_devs.len() as u32,
                    std::mem::size_of::<RAWINPUTDEVICE>() as u32,
                );
                DestroyWindow(hwnd);
            })
            .map_err(|e| format!("Failed spawning Windows hotkey thread: {e}"))?;

        match ready_rx.recv() {
            Ok(Ok(hwnd_raw)) => {
                let wake: WakeFn = Box::new(move || {
                    use windows_sys::Win32::Foundation::HWND;
                    use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};
                    unsafe {
                        let _ = PostMessageW(hwnd_raw as HWND, WM_APP, 0, 0);
                    }
                });
                Ok((handle, wake))
            }
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = handle.join();
                Err("Windows hotkey thread terminated unexpectedly".to_string())
            }
        }
    }
}

#[cfg(any(target_os = "macos", test))]
mod macos_keymap {
    use super::*;

    pub const CG_EVENT_KEY_DOWN: u32 = 10;
    pub const CG_EVENT_KEY_UP: u32 = 11;
    pub const CG_EVENT_FLAGS_CHANGED: u32 = 12;
    pub const CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
    pub const CG_EVENT_OTHER_MOUSE_UP: u32 = 26;
    pub const CG_EVENT_TAP_DISABLED_BY_TIMEOUT: u32 = 0xFFFF_FFFE;
    pub const CG_EVENT_TAP_DISABLED_BY_USER_INPUT: u32 = 0xFFFF_FFFF;

    pub const CG_EVENT_FLAG_MASK_ALPHA_SHIFT: u64 = 0x0001_0000;
    pub const CG_EVENT_FLAG_MASK_SHIFT: u64 = 0x0002_0000;
    pub const CG_EVENT_FLAG_MASK_CONTROL: u64 = 0x0004_0000;
    pub const CG_EVENT_FLAG_MASK_ALTERNATE: u64 = 0x0008_0000;
    pub const CG_EVENT_FLAG_MASK_COMMAND: u64 = 0x0010_0000;

    /// Translates macOS HIToolbox virtual keycodes (`CGKeyCode`) into `HotkeyKey`.
    pub fn keycode_to_key(keycode: u16) -> Option<HotkeyKey> {
        match keycode {
            // Letters (ANSI virtual keycodes)
            0 => Some(HotkeyKey::Char('A')),
            11 => Some(HotkeyKey::Char('B')),
            8 => Some(HotkeyKey::Char('C')),
            2 => Some(HotkeyKey::Char('D')),
            14 => Some(HotkeyKey::Char('E')),
            3 => Some(HotkeyKey::Char('F')),
            5 => Some(HotkeyKey::Char('G')),
            4 => Some(HotkeyKey::Char('H')),
            34 => Some(HotkeyKey::Char('I')),
            38 => Some(HotkeyKey::Char('J')),
            40 => Some(HotkeyKey::Char('K')),
            37 => Some(HotkeyKey::Char('L')),
            46 => Some(HotkeyKey::Char('M')),
            45 => Some(HotkeyKey::Char('N')),
            31 => Some(HotkeyKey::Char('O')),
            35 => Some(HotkeyKey::Char('P')),
            12 => Some(HotkeyKey::Char('Q')),
            15 => Some(HotkeyKey::Char('R')),
            1 => Some(HotkeyKey::Char('S')),
            17 => Some(HotkeyKey::Char('T')),
            32 => Some(HotkeyKey::Char('U')),
            9 => Some(HotkeyKey::Char('V')),
            13 => Some(HotkeyKey::Char('W')),
            7 => Some(HotkeyKey::Char('X')),
            16 => Some(HotkeyKey::Char('Y')),
            6 => Some(HotkeyKey::Char('Z')),
            // Digits
            29 => Some(HotkeyKey::Char('0')),
            18 => Some(HotkeyKey::Char('1')),
            19 => Some(HotkeyKey::Char('2')),
            20 => Some(HotkeyKey::Char('3')),
            21 => Some(HotkeyKey::Char('4')),
            23 => Some(HotkeyKey::Char('5')),
            22 => Some(HotkeyKey::Char('6')),
            26 => Some(HotkeyKey::Char('7')),
            28 => Some(HotkeyKey::Char('8')),
            25 => Some(HotkeyKey::Char('9')),
            // Function keys F1..F20
            122 => Some(HotkeyKey::Fn(1)),
            120 => Some(HotkeyKey::Fn(2)),
            99 => Some(HotkeyKey::Fn(3)),
            118 => Some(HotkeyKey::Fn(4)),
            96 => Some(HotkeyKey::Fn(5)),
            97 => Some(HotkeyKey::Fn(6)),
            98 => Some(HotkeyKey::Fn(7)),
            100 => Some(HotkeyKey::Fn(8)),
            101 => Some(HotkeyKey::Fn(9)),
            109 => Some(HotkeyKey::Fn(10)),
            103 => Some(HotkeyKey::Fn(11)),
            111 => Some(HotkeyKey::Fn(12)),
            105 => Some(HotkeyKey::Fn(13)),
            107 => Some(HotkeyKey::Fn(14)),
            113 => Some(HotkeyKey::Fn(15)),
            106 => Some(HotkeyKey::Fn(16)),
            64 => Some(HotkeyKey::Fn(17)),
            79 => Some(HotkeyKey::Fn(18)),
            80 => Some(HotkeyKey::Fn(19)),
            90 => Some(HotkeyKey::Fn(20)),
            // Special keys
            49 => Some(HotkeyKey::Space),
            57 => Some(HotkeyKey::CapsLock),
            50 => Some(HotkeyKey::Backquote),
            48 => Some(HotkeyKey::Tab),
            36 => Some(HotkeyKey::Enter),
            53 => Some(HotkeyKey::Escape),
            51 => Some(HotkeyKey::Backspace),
            _ => None,
        }
    }

    pub fn other_mouse_button_to_key(button: i64) -> Option<HotkeyKey> {
        match button {
            3 => Some(HotkeyKey::Mouse4),
            4 => Some(HotkeyKey::Mouse5),
            _ => None,
        }
    }

    pub fn flags_to_modifiers(flags: u64) -> ModifierState {
        let mut mods = ModifierState::default();
        mods.set(MOD_LSHIFT, (flags & CG_EVENT_FLAG_MASK_SHIFT) != 0);
        mods.set(MOD_LCTRL, (flags & CG_EVENT_FLAG_MASK_CONTROL) != 0);
        mods.set(MOD_LALT, (flags & CG_EVENT_FLAG_MASK_ALTERNATE) != 0);
        mods.set(MOD_LSUPER, (flags & CG_EVENT_FLAG_MASK_COMMAND) != 0);
        mods
    }

    pub fn translate_event(
        event_type: u32,
        keycode: u16,
        mouse_button: i64,
        flags: u64,
    ) -> Option<(HotkeyKey, bool, ModifierState)> {
        let mods = flags_to_modifiers(flags);
        match event_type {
            CG_EVENT_KEY_DOWN => keycode_to_key(keycode).map(|k| (k, true, mods)),
            CG_EVENT_KEY_UP => keycode_to_key(keycode).map(|k| (k, false, mods)),
            CG_EVENT_FLAGS_CHANGED => {
                let key = keycode_to_key(keycode)?;
                if key == HotkeyKey::CapsLock {
                    let pressed = (flags & CG_EVENT_FLAG_MASK_ALPHA_SHIFT) != 0;
                    Some((key, pressed, mods))
                } else {
                    None
                }
            }
            CG_EVENT_OTHER_MOUSE_DOWN => {
                other_mouse_button_to_key(mouse_button).map(|k| (k, true, mods))
            }
            CG_EVENT_OTHER_MOUSE_UP => {
                other_mouse_button_to_key(mouse_button).map(|k| (k, false, mods))
            }
            _ => None,
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_backend {
    use super::macos_keymap::*;
    use super::*;
    use std::ffi::c_void;
    use std::time::Instant;

    type CFMachPortRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type CFRunLoopRef = *mut c_void;
    type CFStringRef = *const c_void;
    type CGEventTapProxy = *mut c_void;
    type CGEventRef = *mut c_void;
    type CGEventTapCallBack = Option<
        unsafe extern "C" fn(
            proxy: CGEventTapProxy,
            event_type: u32,
            event: CGEventRef,
            user_info: *mut c_void,
        ) -> CGEventRef,
    >;

    const K_CG_HID_EVENT_TAP: u32 = 0;
    const K_CG_HEAD_INSERT_EVENT_TAP: u32 = 0;
    const K_CG_EVENT_TAP_OPTION_LISTEN_ONLY: u32 = 1;
    const K_CG_MOUSE_EVENT_BUTTON_NUMBER: u32 = 3;
    const K_CG_KEYBOARD_EVENT_KEYCODE: u32 = 9;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGPreflightListenEventAccess() -> bool;
        fn CGRequestListenEventAccess() -> bool;
    }

    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        fn CGEventTapCreate(
            tap: u32,
            place: u32,
            options: u32,
            events_of_interest: u64,
            callback: CGEventTapCallBack,
            user_info: *mut c_void,
        ) -> CFMachPortRef;
        fn CGEventTapEnable(tap: CFMachPortRef, enable: u8);
        fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
        fn CGEventGetFlags(event: CGEventRef) -> u64;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFRunLoopDefaultMode: CFStringRef;
        fn CFMachPortCreateRunLoopSource(
            allocator: *const c_void,
            port: CFMachPortRef,
            order: isize,
        ) -> CFRunLoopSourceRef;
        fn CFMachPortInvalidate(port: CFMachPortRef);
        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopRunInMode(
            mode: CFStringRef,
            seconds: f64,
            return_after_source_handled: u8,
        ) -> i32;
        fn CFRelease(cf: *const c_void);
    }

    struct TapContext {
        app: AppHandle,
        matcher: HotkeyMatcher,
        start: Instant,
        tap: CFMachPortRef,
    }

    struct TapCleanupGuard {
        run_loop: CFRunLoopRef,
        source: CFRunLoopSourceRef,
        tap: CFMachPortRef,
        ctx_ptr: *mut TapContext,
    }

    impl Drop for TapCleanupGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.tap.is_null() {
                    CGEventTapEnable(self.tap, 0);
                }
                if !self.run_loop.is_null() && !self.source.is_null() {
                    CFRunLoopRemoveSource(self.run_loop, self.source, kCFRunLoopDefaultMode);
                }
                if !self.source.is_null() {
                    CFRelease(self.source as *const c_void);
                }
                if !self.tap.is_null() {
                    CFMachPortInvalidate(self.tap);
                    CFRelease(self.tap as *const c_void);
                }
                if !self.ctx_ptr.is_null() {
                    drop(Box::from_raw(self.ctx_ptr));
                }
            }
        }
    }

    unsafe extern "C" fn event_tap_callback(
        _proxy: CGEventTapProxy,
        event_type: u32,
        event: CGEventRef,
        user_info: *mut c_void,
    ) -> CGEventRef {
        if user_info.is_null() {
            return event;
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let ctx = &mut *(user_info as *mut TapContext);
            if event_type == CG_EVENT_TAP_DISABLED_BY_TIMEOUT
                || event_type == CG_EVENT_TAP_DISABLED_BY_USER_INPUT
            {
                if !ctx.tap.is_null() {
                    CGEventTapEnable(ctx.tap, 1);
                }
                return;
            }
            if event.is_null() {
                return;
            }
            let flags = CGEventGetFlags(event);
            let (keycode, mouse_button) = match event_type {
                CG_EVENT_KEY_DOWN | CG_EVENT_KEY_UP | CG_EVENT_FLAGS_CHANGED => {
                    let raw = CGEventGetIntegerValueField(event, K_CG_KEYBOARD_EVENT_KEYCODE);
                    let Ok(kc) = u16::try_from(raw) else {
                        return;
                    };
                    (kc, 0)
                }
                CG_EVENT_OTHER_MOUSE_DOWN | CG_EVENT_OTHER_MOUSE_UP => (
                    0,
                    CGEventGetIntegerValueField(event, K_CG_MOUSE_EVENT_BUTTON_NUMBER),
                ),
                _ => return,
            };
            if let Some((key, pressed, mods)) =
                translate_event(event_type, keycode, mouse_button, flags)
            {
                let now_ms = ctx.start.elapsed().as_millis() as u64;
                for dto in ctx.matcher.handle_key(key, pressed, mods, now_ms) {
                    emit_hotkey(&ctx.app, dto);
                }
            }
        }));
        event
    }

    pub fn start_event_tap(
        app: AppHandle,
        ptt: Option<Accelerator>,
        mute: Option<Accelerator>,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<std::thread::JoinHandle<()>, String> {
        if !unsafe { CGPreflightListenEventAccess() } {
            unsafe {
                let _ = CGRequestListenEventAccess();
            }
            return Err(
                "macOS Input Monitoring permission is required for global hotkeys. \
                 Grant access in System Settings -> Privacy & Security -> Input Monitoring, \
                 then try again."
                    .to_string(),
            );
        }

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let handle = std::thread::Builder::new()
            .name("campfire-macos-hotkeys".into())
            .spawn(move || unsafe {
                let ctx = Box::new(TapContext {
                    app,
                    matcher: HotkeyMatcher::new(ptt, mute, DEFAULT_DEBOUNCE_MS),
                    start: Instant::now(),
                    tap: std::ptr::null_mut(),
                });
                let ctx_ptr = Box::into_raw(ctx);
                let mut guard = TapCleanupGuard {
                    run_loop: std::ptr::null_mut(),
                    source: std::ptr::null_mut(),
                    tap: std::ptr::null_mut(),
                    ctx_ptr,
                };

                let mask = (1u64 << CG_EVENT_KEY_DOWN)
                    | (1u64 << CG_EVENT_KEY_UP)
                    | (1u64 << CG_EVENT_FLAGS_CHANGED)
                    | (1u64 << CG_EVENT_OTHER_MOUSE_DOWN)
                    | (1u64 << CG_EVENT_OTHER_MOUSE_UP);

                let tap = CGEventTapCreate(
                    K_CG_HID_EVENT_TAP,
                    K_CG_HEAD_INSERT_EVENT_TAP,
                    K_CG_EVENT_TAP_OPTION_LISTEN_ONLY,
                    mask,
                    Some(event_tap_callback),
                    ctx_ptr as *mut c_void,
                );
                if tap.is_null() {
                    let _ = ready_tx.send(Err(
                        "Failed to create macOS CGEventTap; ensure Input Monitoring permission is enabled in System Settings -> Privacy & Security -> Input Monitoring".into(),
                    ));
                    return;
                }
                guard.tap = tap;
                (*ctx_ptr).tap = tap;

                let source = CFMachPortCreateRunLoopSource(std::ptr::null(), tap, 0);
                if source.is_null() {
                    let _ = ready_tx.send(Err(
                        "Failed to create CFRunLoopSource for macOS CGEventTap".into(),
                    ));
                    return;
                }
                guard.source = source;

                let run_loop = CFRunLoopGetCurrent();
                if run_loop.is_null() {
                    let _ = ready_tx.send(Err(
                        "Failed to acquire current CFRunLoop for macOS CGEventTap".into(),
                    ));
                    return;
                }
                guard.run_loop = run_loop;

                CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode);
                CGEventTapEnable(tap, 1);
                let _ = ready_tx.send(Ok(()));

                while !stop_flag.load(Ordering::SeqCst) {
                    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, 0);
                }
            })
            .map_err(|e| format!("Failed spawning macOS hotkey thread: {e}"))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(handle),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = handle.join();
                Err("macOS hotkey thread terminated unexpectedly".to_string())
            }
        }
    }
}

#[tauri::command]
pub fn hotkeys_get_status(
    window: tauri::WebviewWindow,
    state: State<'_, HotkeyState>,
) -> Result<HotkeyStatusDto, String> {
    crate::require_main_window(&window)?;
    let inner = state.0.lock().map_err(|_| "Hotkey lock poisoned")?;
    Ok(inner.status.clone())
}

#[tauri::command]
pub fn hotkeys_stop(
    window: tauri::WebviewWindow,
    state: State<'_, HotkeyState>,
) -> Result<HotkeyStatusDto, String> {
    crate::require_main_window(&window)?;
    let mut inner = state.0.lock().map_err(|_| "Hotkey lock poisoned")?;
    HotkeyState::stop_locked(&mut inner);
    inner.status.backend = "none".to_string();
    inner.status.error = None;
    Ok(inner.status.clone())
}

#[tauri::command]
pub async fn hotkeys_configure(
    window: tauri::WebviewWindow,
    app: AppHandle,
    state: State<'_, HotkeyState>,
    config: HotkeyConfig,
) -> Result<HotkeyStatusDto, String> {
    crate::require_main_window(&window)?;
    let ptt_acc = match config.ptt_binding.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Some(parse_accelerator(s)?),
        _ => None,
    };
    let mute_acc = match config.mute_binding.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Some(parse_accelerator(s)?),
        _ => None,
    };
    let ptt_norm = ptt_acc.as_ref().map(Accelerator::canonical);
    let mute_norm = mute_acc.as_ref().map(Accelerator::canonical);
    validate_distinct_bindings(ptt_norm.as_deref(), mute_norm.as_deref())?;

    // Stop any previous listener before starting a new backend.
    {
        let mut inner = state.0.lock().map_err(|_| "Hotkey lock poisoned")?;
        HotkeyState::stop_locked(&mut inner);
        inner.status.ptt_binding = ptt_norm.clone();
        inner.status.mute_binding = mute_norm.clone();
        if !config.enabled || (ptt_acc.is_none() && mute_acc.is_none()) {
            inner.status.backend = "none".to_string();
            inner.status.active = false;
            inner.status.error = None;
            return Ok(inner.status.clone());
        }
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut status = HotkeyStatusDto {
        backend: "none".to_string(),
        active: false,
        ptt_binding: ptt_norm,
        mute_binding: mute_norm,
        error: None,
    };
    let mut task_handle: Option<tokio::task::JoinHandle<()>> = None;
    let mut thread_handle: Option<std::thread::JoinHandle<()>> = None;
    let mut wake_fn: Option<WakeFn> = None;

    #[cfg(target_os = "linux")]
    {
        let mut last_err: Option<String> = None;
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            match linux_backend::start_wayland_portal(
                app.clone(),
                ptt_acc.clone(),
                mute_acc.clone(),
                Arc::clone(&stop_flag),
            )
            .await
            {
                Ok(h) => {
                    status.backend = "wayland-portal".to_string();
                    status.active = true;
                    task_handle = Some(h);
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }
        if !status.active && std::env::var_os("DISPLAY").is_some() {
            match linux_backend::start_x11_xinput2(app, ptt_acc, mute_acc, Arc::clone(&stop_flag)) {
                Ok((th, wake)) => {
                    status.backend = "x11-xinput2".to_string();
                    status.active = true;
                    status.error = None;
                    thread_handle = Some(th);
                    wake_fn = Some(wake);
                }
                Err(e) => {
                    status.error = Some(match last_err {
                        Some(w) => format!("{w}; X11 fallback failed: {e}"),
                        None => e,
                    });
                }
            }
        } else if !status.active {
            status.error = last_err.or_else(|| {
                Some("No Wayland or X11 display detected for global hotkeys".to_string())
            });
        }
    }

    #[cfg(target_os = "windows")]
    {
        match windows_backend::start_raw_input(app, ptt_acc, mute_acc, Arc::clone(&stop_flag)) {
            Ok((th, wake)) => {
                status.backend = "windows-rawinput".to_string();
                status.active = true;
                thread_handle = Some(th);
                wake_fn = Some(wake);
            }
            Err(e) => {
                status.error = Some(e);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        match macos_backend::start_event_tap(app, ptt_acc, mute_acc, Arc::clone(&stop_flag)) {
            Ok(th) => {
                status.backend = "macos-cgeventtap".to_string();
                status.active = true;
                thread_handle = Some(th);
            }
            Err(e) => {
                status.error = Some(e);
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (app, ptt_acc, mute_acc);
        status.error = Some("Global hotkeys are not supported on this platform".to_string());
    }

    let mut inner = state.0.lock().map_err(|_| "Hotkey lock poisoned")?;
    if status.active {
        inner.guard = Some(StopGuard {
            flag: stop_flag,
            wake: wake_fn,
            task: task_handle,
            thread: thread_handle,
        });
    } else {
        stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = task_handle {
            h.abort();
        }
        if let Some(th) = thread_handle {
            let _ = th.join();
        }
    }
    inner.status = status.clone();
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_accelerators() {
        let a = parse_accelerator("control + shift + v").unwrap();
        assert_eq!(a.canonical(), "Ctrl+Shift+V");
        assert_eq!(a.to_xdg_trigger(), "CTRL+SHIFT+v");

        let b = parse_accelerator("F9").unwrap();
        assert_eq!(b.canonical(), "F9");
        assert_eq!(b.to_xdg_trigger(), "F9");

        let c = parse_accelerator("Alt+Mouse4").unwrap();
        assert_eq!(c.canonical(), "Alt+Mouse4");
        assert_eq!(c.to_xdg_trigger(), "ALT+BTN_SIDE");

        let d = parse_accelerator("Super+CapsLock").unwrap();
        assert_eq!(d.canonical(), "Super+CapsLock");

        let e = parse_accelerator("Ctrl+Backquote").unwrap();
        assert_eq!(e.canonical(), "Ctrl+Backquote");
        assert_eq!(e.to_xdg_trigger(), "CTRL+grave");

        let f = parse_accelerator("Shift+Space").unwrap();
        assert_eq!(f.canonical(), "Shift+Space");

        let g = parse_accelerator("Mouse5").unwrap();
        assert_eq!(g.canonical(), "Mouse5");
    }

    #[test]
    fn rejects_invalid_accelerators() {
        for bad in [
            "",
            "   ",
            "Ctrl+",
            "Ctrl+Shift",
            "Ctrl+Ctrl+V",
            "A+B",
            "F0",
            "F25",
            "Ctrl+UnknownKey",
            "+V",
        ] {
            assert!(parse_accelerator(bad).is_err(), "expected error for '{bad}'");
        }

        let huge = format!("Ctrl+{}", "A".repeat(MAX_BINDING_LEN));
        let err = parse_accelerator(&huge).unwrap_err();
        assert!(err.contains(&MAX_BINDING_LEN.to_string()));
        assert!(!err.contains(&huge));
    }

    #[test]
    fn matcher_handles_modifiers_debounce_repeats_and_early_modifier_release() {
        let ptt = parse_accelerator("Ctrl+Shift+V").unwrap();
        let mute = parse_accelerator("F10").unwrap();
        let mut m = HotkeyMatcher::new(Some(ptt), Some(mute), 25);

        let cs = ModifierState {
            mask: MOD_LCTRL | MOD_LSHIFT,
        };
        let only_ctrl = ModifierState { mask: MOD_LCTRL };

        // Wrong modifiers do not trigger.
        assert!(m.handle_key(HotkeyKey::Char('V'), true, only_ctrl, 100).is_empty());

        // Matching press triggers once.
        let evs = m.handle_key(HotkeyKey::Char('V'), true, cs, 100);
        assert_eq!(
            evs,
            vec![HotkeyEventDto {
                action: "ptt".into(),
                pressed: true
            }]
        );

        // OS key-repeat press while held is ignored.
        assert!(m.handle_key(HotkeyKey::Char('V'), true, cs, 150).is_empty());

        // Release fires even if Shift was released first!
        let rel = m.handle_key(HotkeyKey::Char('V'), false, only_ctrl, 200);
        assert_eq!(
            rel,
            vec![HotkeyEventDto {
                action: "ptt".into(),
                pressed: false
            }]
        );

        // Debounce blocks rapid re-press bounce within 25 ms.
        assert!(m.handle_key(HotkeyKey::Char('V'), true, cs, 210).is_empty());
        // After debounce window, press triggers again.
        let evs2 = m.handle_key(HotkeyKey::Char('V'), true, cs, 230);
        assert_eq!(evs2.len(), 1);
        assert!(evs2[0].pressed);

        // Independent mute key works simultaneously.
        let mev = m.handle_key(HotkeyKey::Fn(10), true, ModifierState::default(), 250);
        assert_eq!(
            mev,
            vec![HotkeyEventDto {
                action: "mute".into(),
                pressed: true
            }]
        );
    }

    #[test]
    fn modifier_bitmask_preserves_state_until_both_sides_released() {
        let mut mods = ModifierState::default();
        let pairs = [
            (MOD_LCTRL, MOD_RCTRL, parse_accelerator("Ctrl+V").unwrap()),
            (MOD_LSHIFT, MOD_RSHIFT, parse_accelerator("Shift+V").unwrap()),
            (MOD_LALT, MOD_RALT, parse_accelerator("Alt+V").unwrap()),
            (MOD_LSUPER, MOD_RSUPER, parse_accelerator("Super+V").unwrap()),
        ];

        for (left, right, accel) in pairs {
            mods.set(left, true);
            mods.set(right, true);
            assert!(accel.matches(HotkeyKey::Char('V'), mods));

            // Releasing one side must keep the modifier active.
            mods.set(left, false);
            assert!(accel.matches(HotkeyKey::Char('V'), mods));

            // Releasing the opposite side clears it.
            mods.set(right, false);
            assert!(!accel.matches(HotkeyKey::Char('V'), mods));
        }
    }

    #[test]
    fn rejects_identical_ptt_and_mute_bindings() {
        let ptt = parse_accelerator("control + shift + v").unwrap().canonical();
        let mute = parse_accelerator("Ctrl+Shift+V").unwrap().canonical();
        assert!(validate_distinct_bindings(Some(&ptt), Some(&mute)).is_err());

        assert!(validate_distinct_bindings(Some(&ptt), Some("F10")).is_ok());
        assert!(validate_distinct_bindings(None, None).is_ok());
    }

    #[test]
    fn stop_guard_joins_thread_and_resets_stuck_active_status() {
        let flag = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let flag_worker = Arc::clone(&flag);
        let exited_worker = Arc::clone(&exited);
        let th = std::thread::spawn(move || {
            while !flag_worker.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            exited_worker.store(true, Ordering::SeqCst);
        });

        let state = HotkeyState::default();
        {
            let mut inner = state.0.lock().unwrap();
            inner.status.active = true;
            inner.guard = Some(StopGuard {
                flag: Arc::clone(&flag),
                wake: None,
                task: None,
                thread: Some(th),
            });
            HotkeyState::stop_locked(&mut inner);
            assert!(!inner.status.active);
            assert!(inner.guard.is_none());
        }
        assert!(flag.load(Ordering::SeqCst));
        assert!(exited.load(Ordering::SeqCst));
    }

    #[test]
    fn macos_keymap_translates_keys_and_mouse_buttons() {
        use super::macos_keymap::*;

        let letters = [
            (0, 'A'),
            (11, 'B'),
            (8, 'C'),
            (2, 'D'),
            (14, 'E'),
            (3, 'F'),
            (5, 'G'),
            (4, 'H'),
            (34, 'I'),
            (38, 'J'),
            (40, 'K'),
            (37, 'L'),
            (46, 'M'),
            (45, 'N'),
            (31, 'O'),
            (35, 'P'),
            (12, 'Q'),
            (15, 'R'),
            (1, 'S'),
            (17, 'T'),
            (32, 'U'),
            (9, 'V'),
            (13, 'W'),
            (7, 'X'),
            (16, 'Y'),
            (6, 'Z'),
        ];
        for (code, ch) in letters {
            assert_eq!(keycode_to_key(code), Some(HotkeyKey::Char(ch)), "code {code}");
        }

        let digits = [
            (29, '0'),
            (18, '1'),
            (19, '2'),
            (20, '3'),
            (21, '4'),
            (23, '5'),
            (22, '6'),
            (26, '7'),
            (28, '8'),
            (25, '9'),
        ];
        for (code, ch) in digits {
            assert_eq!(keycode_to_key(code), Some(HotkeyKey::Char(ch)), "code {code}");
        }

        let fkeys = [
            (122, 1),
            (120, 2),
            (99, 3),
            (118, 4),
            (96, 5),
            (97, 6),
            (98, 7),
            (100, 8),
            (101, 9),
            (109, 10),
            (103, 11),
            (111, 12),
            (105, 13),
            (107, 14),
            (113, 15),
            (106, 16),
            (64, 17),
            (79, 18),
            (80, 19),
            (90, 20),
        ];
        for (code, n) in fkeys {
            assert_eq!(keycode_to_key(code), Some(HotkeyKey::Fn(n)), "F{n}");
        }

        assert_eq!(keycode_to_key(49), Some(HotkeyKey::Space));
        assert_eq!(keycode_to_key(57), Some(HotkeyKey::CapsLock));
        assert_eq!(keycode_to_key(50), Some(HotkeyKey::Backquote));
        assert_eq!(keycode_to_key(48), Some(HotkeyKey::Tab));
        assert_eq!(keycode_to_key(36), Some(HotkeyKey::Enter));
        assert_eq!(keycode_to_key(53), Some(HotkeyKey::Escape));
        assert_eq!(keycode_to_key(51), Some(HotkeyKey::Backspace));
        assert_eq!(keycode_to_key(0xFFFF), None);

        assert_eq!(other_mouse_button_to_key(3), Some(HotkeyKey::Mouse4));
        assert_eq!(other_mouse_button_to_key(4), Some(HotkeyKey::Mouse5));
        assert_eq!(other_mouse_button_to_key(2), None);
    }

    #[test]
    fn macos_keymap_flags_and_matcher_end_to_end() {
        use super::macos_keymap::*;

        let mods = flags_to_modifiers(
            CG_EVENT_FLAG_MASK_SHIFT
                | CG_EVENT_FLAG_MASK_CONTROL
                | CG_EVENT_FLAG_MASK_ALTERNATE
                | CG_EVENT_FLAG_MASK_COMMAND,
        );
        assert!(mods.shift());
        assert!(mods.ctrl());
        assert!(mods.alt());
        assert!(mods.super_key());

        let none = flags_to_modifiers(0);
        assert!(!none.shift() && !none.ctrl() && !none.alt() && !none.super_key());

        // Event type constants match CGEventType specification.
        assert_eq!(CG_EVENT_TAP_DISABLED_BY_TIMEOUT, 0xFFFF_FFFE);
        assert_eq!(CG_EVENT_TAP_DISABLED_BY_USER_INPUT, 0xFFFF_FFFF);
        assert!(translate_event(CG_EVENT_TAP_DISABLED_BY_TIMEOUT, 0, 0, 0).is_none());

        let ptt = parse_accelerator("Cmd+Shift+V").unwrap();
        let mute = parse_accelerator("Alt+Mouse4").unwrap();
        let mut matcher = HotkeyMatcher::new(Some(ptt), Some(mute), 20);

        let cmd_shift = CG_EVENT_FLAG_MASK_COMMAND | CG_EVENT_FLAG_MASK_SHIFT;
        let (k, pressed, m) = translate_event(CG_EVENT_KEY_DOWN, 9, 0, cmd_shift).unwrap();
        assert_eq!(
            matcher.handle_key(k, pressed, m, 100),
            vec![HotkeyEventDto {
                action: "ptt".into(),
                pressed: true,
            }]
        );

        // Release V after lifting Shift early still releases PTT.
        let (k, pressed, m) =
            translate_event(CG_EVENT_KEY_UP, 9, 0, CG_EVENT_FLAG_MASK_COMMAND).unwrap();
        assert_eq!(
            matcher.handle_key(k, pressed, m, 160),
            vec![HotkeyEventDto {
                action: "ptt".into(),
                pressed: false,
            }]
        );

        // Alt+Mouse4 press & release.
        let (k, pressed, m) =
            translate_event(CG_EVENT_OTHER_MOUSE_DOWN, 0, 3, CG_EVENT_FLAG_MASK_ALTERNATE).unwrap();
        assert_eq!(
            matcher.handle_key(k, pressed, m, 200),
            vec![HotkeyEventDto {
                action: "mute".into(),
                pressed: true,
            }]
        );
        let (k, pressed, m) = translate_event(CG_EVENT_OTHER_MOUSE_UP, 0, 3, 0).unwrap();
        assert_eq!(
            matcher.handle_key(k, pressed, m, 250),
            vec![HotkeyEventDto {
                action: "mute".into(),
                pressed: false,
            }]
        );

        // CapsLock via FlagsChanged uses AlphaShift flag state.
        let (k, pressed, m) =
            translate_event(CG_EVENT_FLAGS_CHANGED, 57, 0, CG_EVENT_FLAG_MASK_ALPHA_SHIFT).unwrap();
        assert_eq!((k, pressed, m.mask), (HotkeyKey::CapsLock, true, 0));
        let (k, pressed, m) = translate_event(CG_EVENT_FLAGS_CHANGED, 57, 0, 0).unwrap();
        assert_eq!((k, pressed, m.mask), (HotkeyKey::CapsLock, false, 0));
        // Non-CapsLock FlagsChanged is ignored.
        assert!(translate_event(CG_EVENT_FLAGS_CHANGED, 56, 0, CG_EVENT_FLAG_MASK_SHIFT).is_none());
    }
}
