//! Cross-platform screen-lock detection with Linux `org.freedesktop.login1` D-Bus monitoring.

#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
const LOCK_UNKNOWN: u8 = 0;
#[cfg(target_os = "linux")]
const LOCK_UNLOCKED: u8 = 1;
#[cfg(target_os = "linux")]
const LOCK_LOCKED: u8 = 2;
#[cfg(target_os = "linux")]
const FALLBACK_CACHE_TTL: Duration = Duration::from_secs(5);

#[cfg(target_os = "linux")]
static DBUS_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static DBUS_STARTED: OnceLock<()> = OnceLock::new();
#[cfg(target_os = "linux")]
static DBUS_LOCK_STATE: AtomicU8 = AtomicU8::new(LOCK_UNKNOWN);
#[cfg(target_os = "linux")]
static FALLBACK_CACHE: Mutex<Option<(Instant, &'static str)>> = Mutex::new(None);

/// Validates an `XDG_SESSION_ID` value before passing it to `loginctl` or D-Bus.
pub fn is_valid_xdg_session_id(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[cfg(target_os = "linux")]
fn state_code_to_str(code: u8) -> &'static str {
    match code {
        LOCK_LOCKED => "locked",
        LOCK_UNLOCKED => "unlocked",
        _ => "unknown",
    }
}

#[cfg(target_os = "linux")]
fn ensure_dbus_watcher_started() {
    DBUS_STARTED.get_or_init(|| {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            run_login1_watcher().await;
        });
    });
}

#[cfg(target_os = "linux")]
async fn run_login1_watcher() {
    use futures_util::StreamExt;
    use std::collections::HashMap;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
    use zbus::{Connection, MatchRule, MessageStream};

    let Ok(conn) = Connection::system().await else {
        return;
    };

    let session_path: Option<OwnedObjectPath> = {
        let by_id = match std::env::var("XDG_SESSION_ID") {
            Ok(sid) if is_valid_xdg_session_id(&sid) => conn
                .call_method(
                    Some("org.freedesktop.login1"),
                    "/org/freedesktop/login1",
                    Some("org.freedesktop.login1.Manager"),
                    "GetSession",
                    &(sid.trim(),),
                )
                .await
                .ok()
                .and_then(|reply| reply.body().deserialize::<OwnedObjectPath>().ok()),
            _ => None,
        };
        if by_id.is_some() {
            by_id
        } else {
            conn.call_method(
                Some("org.freedesktop.login1"),
                "/org/freedesktop/login1",
                Some("org.freedesktop.login1.Manager"),
                "GetSessionByPID",
                &(std::process::id(),),
            )
            .await
            .ok()
            .and_then(|reply| reply.body().deserialize::<OwnedObjectPath>().ok())
        }
    };

    let Some(session_path) = session_path else {
        return;
    };

    let rule = match MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.DBus.Properties")
        .and_then(|b| b.member("PropertiesChanged"))
        .and_then(|b| b.path(session_path.as_str()))
        .map(|b| b.build())
    {
        Ok(r) => r,
        Err(_) => return,
    };

    let Ok(mut stream) = MessageStream::for_match_rule(rule, &conn, Some(16)).await else {
        return;
    };

    // Seed initial LockedHint value after subscribing so transitions aren't missed.
    if let Ok(reply) = conn
        .call_method(
            Some("org.freedesktop.login1"),
            session_path.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &("org.freedesktop.login1.Session", "LockedHint"),
        )
        .await
    {
        if let Ok(val) = reply.body().deserialize::<OwnedValue>() {
            if let Value::Bool(locked) = &*val {
                DBUS_LOCK_STATE.store(
                    if *locked { LOCK_LOCKED } else { LOCK_UNLOCKED },
                    Ordering::Relaxed,
                );
                DBUS_ACTIVE.store(true, Ordering::Relaxed);
            }
        }
    }

    while let Some(msg_res) = stream.next().await {
        let Ok(msg) = msg_res else {
            continue;
        };
        let Ok((iface, changed, _invalidated)) = msg
            .body()
            .deserialize::<(String, HashMap<String, OwnedValue>, Vec<String>)>()
        else {
            continue;
        };
        if iface != "org.freedesktop.login1.Session" {
            continue;
        }
        if let Some(hint) = changed.get("LockedHint") {
            if let Value::Bool(locked) = &**hint {
                DBUS_LOCK_STATE.store(
                    if *locked { LOCK_LOCKED } else { LOCK_UNLOCKED },
                    Ordering::Relaxed,
                );
                DBUS_ACTIVE.store(true, Ordering::Relaxed);
            }
        }
    }

    DBUS_ACTIVE.store(false, Ordering::Relaxed);
}

#[cfg(target_os = "linux")]
fn query_loginctl_locked_hint(session_id: &str) -> Option<bool> {
    if !is_valid_xdg_session_id(session_id) {
        return None;
    }
    let output = std::process::Command::new("loginctl")
        .args([
            "show-session",
            session_id.trim(),
            "-p",
            "LockedHint",
            "--value",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let txt = String::from_utf8_lossy(&output.stdout)
        .trim()
        .to_ascii_lowercase();
    match txt.as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn fallback_user_session_locked() -> &'static str {
    let username = std::env::var("USER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::process::Command::new("id")
                .args(["-un"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let Some(user) = username else {
        return "unknown";
    };
    let Ok(output) = std::process::Command::new("loginctl")
        .args(["list-sessions", "--no-legend"])
        .output()
    else {
        return "unknown";
    };
    if !output.status.success() {
        return "unknown";
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut saw_verified = false;
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let sid = cols[0];
        let row_user = cols[2];
        if row_user != user || !is_valid_xdg_session_id(sid) {
            continue;
        }
        if let Some(locked) = query_loginctl_locked_hint(sid) {
            if locked {
                return "locked";
            }
            saw_verified = true;
        }
    }
    if saw_verified {
        "unlocked"
    } else {
        "unknown"
    }
}

#[cfg(target_os = "linux")]
fn probe_loginctl_uncached() -> &'static str {
    if let Ok(session_id) = std::env::var("XDG_SESSION_ID") {
        let trimmed = session_id.trim();
        if is_valid_xdg_session_id(trimmed) {
            if let Some(locked) = query_loginctl_locked_hint(trimmed) {
                return if locked { "locked" } else { "unlocked" };
            }
        }
    }
    fallback_user_session_locked()
}

/// Returns `"locked"`, `"unlocked"`, or `"unknown"`.
pub async fn get_screen_lock_state() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        ensure_dbus_watcher_started();
        if DBUS_ACTIVE.load(Ordering::Relaxed) {
            return state_code_to_str(DBUS_LOCK_STATE.load(Ordering::Relaxed));
        }
        if let Ok(guard) = FALLBACK_CACHE.lock() {
            if let Some((at, val)) = *guard {
                if at.elapsed() < FALLBACK_CACHE_TTL {
                    return val;
                }
            }
        }
        let state = tokio::task::spawn_blocking(probe_loginctl_uncached)
            .await
            .unwrap_or("unknown");
        if let Ok(mut guard) = FALLBACK_CACHE.lock() {
            *guard = Some((Instant::now(), state));
        }
        state
    }
    #[cfg(not(target_os = "linux"))]
    {
        "unknown"
    }
}

/// Returns `true` only when the OS reports the session is locked.
pub async fn is_screen_locked_bool() -> bool {
    get_screen_lock_state().await == "locked"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdg_session_id_validation_rejects_flags_and_metachars() {
        assert!(is_valid_xdg_session_id("c2"));
        assert!(is_valid_xdg_session_id("42"));
        assert!(!is_valid_xdg_session_id(""));
        assert!(!is_valid_xdg_session_id("-p"));
        assert!(!is_valid_xdg_session_id("c2;id"));
        assert!(!is_valid_xdg_session_id("c2 foo"));
        assert!(!is_valid_xdg_session_id(&"a".repeat(65)));
    }
}
