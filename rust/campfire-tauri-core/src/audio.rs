//! Native Linux audio output (speaker) detection and per-app stream routing.
//!
//! WebKitGTK (GStreamer) exposes microphones and cameras via
//! `navigator.mediaDevices.enumerateDevices()`, but does not populate
//! `audiooutput` sinks or route them via `setSinkId`. On Linux desktops running
//! PipeWire (`pipewire-pulse`) or PulseAudio, this module discovers real output
//! sinks via `pactl` (with `pw-dump` fallback) and moves only this app's own
//! playback streams (`sink-inputs` owned by `campfire-pager` or its
//! `WebKitWebProcess` children) to the selected sink.

use serde::Serialize;
#[cfg(any(target_os = "linux", test))]
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader};
#[cfg(target_os = "linux")]
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Parse a `pactl subscribe` output line for a newly created sink-input index.
///
/// Example: `"Event 'new' on sink-input #123"` -> `Some(123)`.
pub fn parse_pactl_subscribe_new_sink_input(line: &str) -> Option<u32> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("Event 'new' on sink-input #")?;
    rest.trim().parse::<u32>().ok()
}

struct AudioOutputRouterInner {
    target_sink: Mutex<Option<String>>,
    stop_flag: Arc<AtomicBool>,
    done_flag: Arc<AtomicBool>,
    #[cfg(target_os = "linux")]
    child: Arc<Mutex<Option<Child>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// Persistent background Linux `pactl subscribe` sink-input router.
///
/// Watches for new audio playback streams spawned by this app's process tree
/// and moves them to the pinned output sink without frontend polling timers.
pub struct AudioOutputRouterState {
    inner: Arc<AudioOutputRouterInner>,
}

impl Default for AudioOutputRouterState {
    fn default() -> Self {
        Self {
            inner: Arc::new(AudioOutputRouterInner {
                target_sink: Mutex::new(None),
                stop_flag: Arc::new(AtomicBool::new(false)),
                done_flag: Arc::new(AtomicBool::new(true)),
                #[cfg(target_os = "linux")]
                child: Arc::new(Mutex::new(None)),
                thread: Mutex::new(None),
            }),
        }
    }
}

impl AudioOutputRouterInner {
    fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Ok(mut target) = self.target_sink.lock() {
            *target = None;
        }
        #[cfg(target_os = "linux")]
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        let handle = self.thread.lock().ok().and_then(|mut g| g.take());
        if let Some(thread) = handle {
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
        self.stop_flag.store(false, Ordering::SeqCst);
    }

    #[cfg(target_os = "linux")]
    fn set_target_and_ensure_watcher(self: &Arc<Self>, target_sink: String) {
        if let Ok(mut target) = self.target_sink.lock() {
            *target = Some(target_sink);
        }
        self.stop_flag.store(false, Ordering::SeqCst);
        let Ok(mut thread_guard) = self.thread.lock() else {
            return;
        };
        if thread_guard.is_some() && !self.done_flag.load(Ordering::Acquire) {
            return;
        }
        if let Some(old) = thread_guard.take() {
            if self.done_flag.load(Ordering::Acquire) {
                let _ = old.join();
            }
        }
        let inner = Arc::clone(self);
        inner.done_flag.store(false, Ordering::Release);
        let spawned = std::thread::Builder::new()
            .name("campfire-pactl-sub".into())
            .spawn(move || {
                let child_res = Command::new("pactl")
                    .arg("subscribe")
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn();
                let Ok(mut child) = child_res else {
                    inner.done_flag.store(true, Ordering::Release);
                    return;
                };
                let Some(stdout) = child.stdout.take() else {
                    let _ = child.kill();
                    let _ = child.wait();
                    inner.done_flag.store(true, Ordering::Release);
                    return;
                };
                if let Ok(mut guard) = inner.child.lock() {
                    *guard = Some(child);
                }
                let root_pid = std::process::id();
                let reader = BufReader::new(stdout);
                for line_res in reader.lines() {
                    if inner.stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(line) = line_res else {
                        break;
                    };
                    let Some(new_idx) = parse_pactl_subscribe_new_sink_input(&line) else {
                        continue;
                    };
                    let Some(sink) = inner.target_sink.lock().ok().and_then(|g| g.clone()) else {
                        continue;
                    };
                    if !is_safe_sink_name(&sink) {
                        continue;
                    }
                    let pids = collect_process_tree_pids(root_pid);
                    let owned = if let Some(json) =
                        run_cmd_stdout("pactl", &["-f", "json", "list", "sink-inputs"])
                    {
                        parse_pactl_sink_inputs_for_pids(&json, &pids)
                    } else if let Some(text) = run_cmd_stdout("pactl", &["list", "sink-inputs"]) {
                        parse_pactl_text_sink_inputs_for_pids(&text, &pids)
                    } else {
                        Vec::new()
                    };
                    if owned.contains(&new_idx) {
                        let idx_str = new_idx.to_string();
                        let _ = Command::new("pactl")
                            .args(["move-sink-input", &idx_str, &sink])
                            .status();
                    }
                }
                if let Ok(mut guard) = inner.child.lock() {
                    if let Some(mut c) = guard.take() {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                }
                inner.done_flag.store(true, Ordering::Release);
            });
        match spawned {
            Ok(handle) => *thread_guard = Some(handle),
            Err(_) => self.done_flag.store(true, Ordering::Release),
        }
    }
}

impl AudioOutputRouterState {
    /// Stop the persistent `pactl subscribe` watcher thread (if running) and clear the target sink.
    pub fn stop(&self) {
        self.inner.stop();
    }
}

impl Drop for AudioOutputRouterState {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AudioOutputDeviceDto {
    pub id: String,
    pub label: String,
    pub is_default: bool,
}

#[cfg(any(target_os = "linux", test))]
fn is_safe_sink_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'+' | b'=' | b'-'))
}

#[cfg(any(target_os = "linux", test))]
fn is_dummy_sink(name: &str, label: &str) -> bool {
    name.eq_ignore_ascii_case("auto_null")
        || label.trim().eq_ignore_ascii_case("Dummy Output")
}

#[cfg(any(target_os = "linux", test))]
fn is_non_microphone_source(
    name: &str,
    label: &str,
    monitor_of_sink: Option<&str>,
    device_class: Option<&str>,
) -> bool {
    let name_lower = name.trim().to_ascii_lowercase();
    let label_trimmed = label.trim();
    let label_lower = label_trimmed.to_ascii_lowercase();
    if name_lower.ends_with(".monitor") || name_lower == "auto_null" {
        return true;
    }
    if let Some(m) = monitor_of_sink {
        let mt = m.trim();
        if !mt.is_empty() && !mt.eq_ignore_ascii_case("n/a") {
            return true;
        }
    }
    if let Some(c) = device_class {
        if c.trim().eq_ignore_ascii_case("monitor") {
            return true;
        }
    }
    if label_lower.starts_with("monitor of ")
        || label_trimmed.eq_ignore_ascii_case("Dummy Input")
        || label_trimmed.eq_ignore_ascii_case("Dummy Output")
    {
        return true;
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn is_app_capture_helper_binary(bin: Option<&str>) -> bool {
    let Some(raw) = bin else {
        return false;
    };
    let trimmed = raw.trim().trim_matches('"');
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).to_ascii_lowercase();
    matches!(base.as_str(), "pw-record" | "parec" | "pw-cat")
}

#[cfg(any(target_os = "linux", test))]
fn parse_pactl_json_sinks(raw: &str, default_sink: Option<&str>) -> Result<Vec<AudioOutputDeviceDto>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid pactl JSON: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "Expected JSON array from pactl list sinks".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(name) = item.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if !is_safe_sink_name(name) {
            continue;
        }
        let props = item.get("properties");
        let label = item
            .get("description")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                props
                    .and_then(|p| p.get("device.description"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                props
                    .and_then(|p| p.get("node.description"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(name)
            .trim()
            .to_string();
        if is_dummy_sink(name, &label) {
            continue;
        }
        out.push(AudioOutputDeviceDto {
            id: name.to_string(),
            label,
            is_default: default_sink.map(|d| d == name).unwrap_or(false),
        });
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn parse_pactl_text_sinks(raw: &str, default_sink: Option<&str>) -> Vec<AudioOutputDeviceDto> {
    let mut out = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_desc: Option<String> = None;

    let flush = |out: &mut Vec<AudioOutputDeviceDto>,
                 name_opt: &mut Option<String>,
                 desc_opt: &mut Option<String>| {
        if let Some(name) = name_opt.take() {
            let desc = desc_opt.take().filter(|s| !s.is_empty());
            let label = desc.unwrap_or_else(|| name.clone());
            if is_safe_sink_name(&name) && !is_dummy_sink(&name, &label) {
                out.push(AudioOutputDeviceDto {
                    is_default: default_sink.map(|d| d == name).unwrap_or(false),
                    label,
                    id: name,
                });
            }
        } else {
            desc_opt.take();
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Sink #") {
            flush(&mut out, &mut cur_name, &mut cur_desc);
        } else if let Some(rest) = trimmed.strip_prefix("Name:") {
            if cur_name.is_none() {
                let name = rest.trim();
                if !name.is_empty() {
                    cur_name = Some(name.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Description:") {
            if cur_desc.is_none() {
                let desc = rest.trim();
                if !desc.is_empty() {
                    cur_desc = Some(desc.to_string());
                }
            }
        }
    }
    flush(&mut out, &mut cur_name, &mut cur_desc);
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_pw_dump_sinks(raw: &str) -> Result<Vec<AudioOutputDeviceDto>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid pw-dump JSON: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "Expected JSON array from pw-dump".to_string())?;
    let mut out = Vec::new();
    for item in arr {
        if item.get("type").and_then(|v| v.as_str()) != Some("PipeWire:Interface:Node") {
            continue;
        }
        let Some(props) = item.get("info").and_then(|i| i.get("props")) else {
            continue;
        };
        if props.get("media.class").and_then(|v| v.as_str()) != Some("Audio/Sink") {
            continue;
        }
        let Some(name) = props.get("node.name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if !is_safe_sink_name(name) {
            continue;
        }
        let label = props
            .get("node.description")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                props
                    .get("node.nick")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(name)
            .trim()
            .to_string();
        if is_dummy_sink(name, &label) {
            continue;
        }
        out.push(AudioOutputDeviceDto {
            id: name.to_string(),
            label,
            is_default: false,
        });
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn parse_pactl_json_sources(
    raw: &str,
    default_source: Option<&str>,
) -> Result<Vec<AudioOutputDeviceDto>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid pactl JSON: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "Expected JSON array from pactl list sources".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(name) = item.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if !is_safe_sink_name(name) {
            continue;
        }
        let props = item.get("properties");
        let label = item
            .get("description")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                props
                    .and_then(|p| p.get("device.description"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                props
                    .and_then(|p| p.get("node.description"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(name)
            .trim()
            .to_string();
        let monitor_of_sink_owned = match item.get("monitor_of_sink") {
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(serde_json::Value::Number(n)) => Some(n.to_string()),
            _ => None,
        };
        let device_class = props
            .and_then(|p| p.get("device.class"))
            .and_then(|v| v.as_str());
        if is_non_microphone_source(name, &label, monitor_of_sink_owned.as_deref(), device_class) {
            continue;
        }
        out.push(AudioOutputDeviceDto {
            id: name.to_string(),
            label,
            is_default: default_source.map(|d| d == name).unwrap_or(false),
        });
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn parse_pactl_text_sources(raw: &str, default_source: Option<&str>) -> Vec<AudioOutputDeviceDto> {
    let mut out = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_desc: Option<String> = None;
    let mut cur_monitor: Option<String> = None;
    let mut cur_class: Option<String> = None;

    let flush = |out: &mut Vec<AudioOutputDeviceDto>,
                 name_opt: &mut Option<String>,
                 desc_opt: &mut Option<String>,
                 mon_opt: &mut Option<String>,
                 class_opt: &mut Option<String>| {
        let mon = mon_opt.take();
        let cls = class_opt.take();
        if let Some(name) = name_opt.take() {
            let desc = desc_opt.take().filter(|s| !s.is_empty());
            let label = desc.unwrap_or_else(|| name.clone());
            if is_safe_sink_name(&name)
                && !is_non_microphone_source(&name, &label, mon.as_deref(), cls.as_deref())
            {
                out.push(AudioOutputDeviceDto {
                    is_default: default_source.map(|d| d == name).unwrap_or(false),
                    label,
                    id: name,
                });
            }
        } else {
            desc_opt.take();
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Source #") {
            flush(&mut out, &mut cur_name, &mut cur_desc, &mut cur_monitor, &mut cur_class);
        } else if let Some(rest) = trimmed.strip_prefix("Name:") {
            if cur_name.is_none() {
                let name = rest.trim();
                if !name.is_empty() {
                    cur_name = Some(name.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Description:") {
            if cur_desc.is_none() {
                let desc = rest.trim();
                if !desc.is_empty() {
                    cur_desc = Some(desc.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Monitor of Sink:") {
            if cur_monitor.is_none() {
                let mon = rest.trim();
                if !mon.is_empty() {
                    cur_monitor = Some(mon.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("device.class =") {
            if cur_class.is_none() {
                let cls = rest.trim().trim_matches('"');
                if !cls.is_empty() {
                    cur_class = Some(cls.to_string());
                }
            }
        }
    }
    flush(&mut out, &mut cur_name, &mut cur_desc, &mut cur_monitor, &mut cur_class);
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_pw_dump_sources(raw: &str) -> Result<Vec<AudioOutputDeviceDto>, String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("Invalid pw-dump JSON: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| "Expected JSON array from pw-dump".to_string())?;
    let mut out = Vec::new();
    for item in arr {
        if item.get("type").and_then(|v| v.as_str()) != Some("PipeWire:Interface:Node") {
            continue;
        }
        let Some(props) = item.get("info").and_then(|i| i.get("props")) else {
            continue;
        };
        let media_class = props.get("media.class").and_then(|v| v.as_str());
        if !matches!(media_class, Some("Audio/Source" | "Audio/Source/Virtual")) {
            continue;
        }
        let Some(name) = props.get("node.name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        if !is_safe_sink_name(name) {
            continue;
        }
        let label = props
            .get("node.description")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                props
                    .get("node.nick")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(name)
            .trim()
            .to_string();
        let device_class = props.get("device.class").and_then(|v| v.as_str());
        if is_non_microphone_source(name, &label, None, device_class) {
            continue;
        }
        out.push(AudioOutputDeviceDto {
            id: name.to_string(),
            label,
            is_default: false,
        });
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
fn parse_pactl_source_outputs_for_pids(raw: &str, pids: &HashSet<u32>) -> Vec<u32> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(index) = item.get("index").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()) else {
            continue;
        };
        let props = item.get("properties");
        let bin = props
            .and_then(|p| p.get("application.process.binary"))
            .and_then(|v| v.as_str());
        if is_app_capture_helper_binary(bin) {
            continue;
        }
        let pid_val = props.and_then(|p| p.get("application.process.id"));
        let pid = match pid_val {
            Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
            Some(serde_json::Value::String(s)) => s.trim().parse::<u32>().ok(),
            _ => None,
        };
        if let Some(p) = pid {
            if pids.contains(&p) {
                out.push(index);
            }
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_pactl_text_source_outputs_for_pids(raw: &str, pids: &HashSet<u32>) -> Vec<u32> {
    let mut out = Vec::new();
    let mut cur_idx: Option<u32> = None;
    let mut cur_pid: Option<u32> = None;
    let mut cur_bin: Option<String> = None;

    let flush = |out: &mut Vec<u32>,
                 idx_opt: &mut Option<u32>,
                 pid_opt: &mut Option<u32>,
                 bin_opt: &mut Option<String>| {
        let bin = bin_opt.take();
        if let (Some(idx), Some(pid)) = (idx_opt.take(), pid_opt.take()) {
            if pids.contains(&pid) && !is_app_capture_helper_binary(bin.as_deref()) {
                out.push(idx);
            }
        } else {
            idx_opt.take();
            pid_opt.take();
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Source Output #") {
            flush(&mut out, &mut cur_idx, &mut cur_pid, &mut cur_bin);
            cur_idx = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("application.process.id =") {
            let cleaned = rest.trim().trim_matches('"');
            cur_pid = cleaned.parse::<u32>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("application.process.binary =") {
            let cleaned = rest.trim().trim_matches('"');
            if !cleaned.is_empty() {
                cur_bin = Some(cleaned.to_string());
            }
        }
    }
    flush(&mut out, &mut cur_idx, &mut cur_pid, &mut cur_bin);
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_pactl_sink_inputs_for_pids(raw: &str, pids: &HashSet<u32>) -> Vec<u32> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(index) = item.get("index").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()) else {
            continue;
        };
        let pid_val = item.get("properties").and_then(|p| p.get("application.process.id"));
        let pid = match pid_val {
            Some(serde_json::Value::Number(n)) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
            Some(serde_json::Value::String(s)) => s.trim().parse::<u32>().ok(),
            _ => None,
        };
        if let Some(p) = pid {
            if pids.contains(&p) {
                out.push(index);
            }
        }
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn parse_pactl_text_sink_inputs_for_pids(raw: &str, pids: &HashSet<u32>) -> Vec<u32> {
    let mut out = Vec::new();
    let mut cur_idx: Option<u32> = None;
    let mut cur_pid: Option<u32> = None;

    let flush = |out: &mut Vec<u32>, idx_opt: &mut Option<u32>, pid_opt: &mut Option<u32>| {
        if let (Some(idx), Some(pid)) = (idx_opt.take(), pid_opt.take()) {
            if pids.contains(&pid) {
                out.push(idx);
            }
        } else {
            idx_opt.take();
            pid_opt.take();
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Sink Input #") {
            flush(&mut out, &mut cur_idx, &mut cur_pid);
            cur_idx = rest.trim().parse::<u32>().ok();
        } else if let Some(rest) = trimmed.strip_prefix("application.process.id =") {
            let cleaned = rest.trim().trim_matches('"');
            cur_pid = cleaned.parse::<u32>().ok();
        }
    }
    flush(&mut out, &mut cur_idx, &mut cur_pid);
    out
}

#[cfg(target_os = "linux")]
fn dedupe_and_disambiguate(sinks: Vec<AudioOutputDeviceDto>) -> Vec<AudioOutputDeviceDto> {
    let mut seen_ids = HashSet::new();
    let mut unique = Vec::new();
    for s in sinks {
        if seen_ids.insert(s.id.clone()) {
            unique.push(s);
        }
    }
    let mut label_counts = std::collections::HashMap::<String, usize>::new();
    for s in &unique {
        *label_counts.entry(s.label.clone()).or_insert(0) += 1;
    }
    for s in &mut unique {
        if label_counts.get(&s.label).copied().unwrap_or(0) > 1 {
            s.label = format!("{} ({})", s.label, s.id);
        }
    }
    unique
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
fn get_default_sink_name() -> Option<String> {
    let raw = run_cmd_stdout("pactl", &["get-default-sink"])?;
    let name = raw.trim();
    if is_safe_sink_name(name) {
        Some(name.to_string())
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn list_linux_output_sinks() -> Vec<AudioOutputDeviceDto> {
    let default_sink = get_default_sink_name();
    if let Some(json) = run_cmd_stdout("pactl", &["-f", "json", "list", "sinks"]) {
        if let Ok(sinks) = parse_pactl_json_sinks(&json, default_sink.as_deref()) {
            if !sinks.is_empty() {
                return dedupe_and_disambiguate(sinks);
            }
        }
    }
    if let Some(text) = run_cmd_stdout("pactl", &["list", "sinks"]) {
        let sinks = parse_pactl_text_sinks(&text, default_sink.as_deref());
        if !sinks.is_empty() {
            return dedupe_and_disambiguate(sinks);
        }
    }
    if let Some(pw) = run_cmd_stdout("pw-dump", &[]) {
        if let Ok(sinks) = parse_pw_dump_sinks(&pw) {
            if !sinks.is_empty() {
                return dedupe_and_disambiguate(sinks);
            }
        }
    }
    Vec::new()
}

#[cfg(target_os = "linux")]
fn get_default_source_name() -> Option<String> {
    let raw = run_cmd_stdout("pactl", &["get-default-source"])?;
    let name = raw.trim();
    if is_safe_sink_name(name) {
        Some(name.to_string())
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn list_linux_input_sources() -> Vec<AudioOutputDeviceDto> {
    let default_source = get_default_source_name();
    if let Some(json) = run_cmd_stdout("pactl", &["-f", "json", "list", "sources"]) {
        if let Ok(sources) = parse_pactl_json_sources(&json, default_source.as_deref()) {
            if !sources.is_empty() {
                return dedupe_and_disambiguate(sources);
            }
        }
    }
    if let Some(text) = run_cmd_stdout("pactl", &["list", "sources"]) {
        let sources = parse_pactl_text_sources(&text, default_source.as_deref());
        if !sources.is_empty() {
            return dedupe_and_disambiguate(sources);
        }
    }
    if let Some(pw) = run_cmd_stdout("pw-dump", &[]) {
        if let Ok(sources) = parse_pw_dump_sources(&pw) {
            if !sources.is_empty() {
                return dedupe_and_disambiguate(sources);
            }
        }
    }
    Vec::new()
}

#[cfg(target_os = "linux")]
pub(crate) fn resolve_linux_input_source_id(requested: &str) -> Option<String> {
    let req = requested.trim();
    if req.is_empty() || req.eq_ignore_ascii_case("default") {
        return None;
    }
    let sources = list_linux_input_sources();
    sources
        .into_iter()
        .find(|s| s.id == req || s.label == req)
        .map(|s| s.id)
}

#[cfg(target_os = "linux")]
pub(crate) fn resolve_linux_output_sink_id(requested: &str) -> Option<String> {
    let req = requested.trim();
    if req.is_empty() || req.eq_ignore_ascii_case("default") {
        return None;
    }
    let sinks = list_linux_output_sinks();
    sinks
        .into_iter()
        .find(|s| s.id == req || s.label == req)
        .map(|s| s.id)
}

#[cfg(target_os = "linux")]
pub(crate) fn move_owned_source_outputs(target_source: &str) -> usize {
    if !is_safe_sink_name(target_source) {
        return 0;
    }
    let pids = collect_process_tree_pids(std::process::id());
    let outputs = if let Some(json) =
        run_cmd_stdout("pactl", &["-f", "json", "list", "source-outputs"])
    {
        parse_pactl_source_outputs_for_pids(&json, &pids)
    } else if let Some(text) = run_cmd_stdout("pactl", &["list", "source-outputs"]) {
        parse_pactl_text_source_outputs_for_pids(&text, &pids)
    } else {
        return 0;
    };
    let mut moved = 0usize;
    for idx in outputs {
        let idx_str = idx.to_string();
        if let Ok(status) = std::process::Command::new("pactl")
            .args(["move-source-output", &idx_str, target_source])
            .status()
        {
            if status.success() {
                moved += 1;
            }
        }
    }
    moved
}

#[cfg(target_os = "linux")]
pub(crate) fn move_owned_sink_inputs(target_sink: &str) -> usize {
    if !is_safe_sink_name(target_sink) {
        return 0;
    }
    let pids = collect_process_tree_pids(std::process::id());
    let inputs =
        if let Some(json) = run_cmd_stdout("pactl", &["-f", "json", "list", "sink-inputs"]) {
            parse_pactl_sink_inputs_for_pids(&json, &pids)
        } else if let Some(text) = run_cmd_stdout("pactl", &["list", "sink-inputs"]) {
            parse_pactl_text_sink_inputs_for_pids(&text, &pids)
        } else {
            return 0;
        };
    let mut moved = 0usize;
    for idx in inputs {
        let idx_str = idx.to_string();
        if let Ok(status) = std::process::Command::new("pactl")
            .args(["move-sink-input", &idx_str, target_sink])
            .status()
        {
            if status.success() {
                moved += 1;
            }
        }
    }
    moved
}

#[cfg(target_os = "linux")]
fn collect_process_tree_pids(root_pid: u32) -> HashSet<u32> {
    let mut children_map = std::collections::HashMap::<u32, Vec<u32>>::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let stat_path = entry.path().join("stat");
            let Ok(stat) = std::fs::read_to_string(stat_path) else {
                continue;
            };
            // Process comm may contain spaces or parentheses; parse after the final ')'.
            let Some(close_idx) = stat.rfind(')') else {
                continue;
            };
            let mut fields = stat[close_idx + 1..].split_whitespace();
            let _state = fields.next();
            if let Some(ppid) = fields.next().and_then(|s| s.parse::<u32>().ok()) {
                children_map.entry(ppid).or_default().push(pid);
            }
        }
    }
    let mut result = HashSet::new();
    let mut stack = vec![root_pid];
    while let Some(pid) = stack.pop() {
        if result.insert(pid) {
            if let Some(kids) = children_map.get(&pid) {
                stack.extend(kids.iter().copied());
            }
        }
    }
    result
}

#[cfg(target_os = "linux")]
fn apply_linux_output_sink(
    label_or_id: &str,
    router: &Arc<AudioOutputRouterInner>,
) -> Result<usize, String> {
    let requested = label_or_id.trim();
    let is_default = requested.is_empty() || requested.eq_ignore_ascii_case("default");
    let target_sink = if is_default {
        router.stop();
        get_default_sink_name().ok_or_else(|| "Could not determine system default output sink".to_string())?
    } else {
        let sinks = list_linux_output_sinks();
        if let Some(found) = sinks.iter().find(|s| s.id == requested || s.label == requested) {
            found.id.clone()
        } else if is_safe_sink_name(requested) {
            return Err(format!("Output device not found: {requested}"));
        } else {
            return Err("Invalid audio output device identifier".to_string());
        }
    };
    if !is_safe_sink_name(&target_sink) {
        return Err("Invalid target sink name".to_string());
    }

    let pids = collect_process_tree_pids(std::process::id());
    let sink_inputs = if let Some(json) = run_cmd_stdout("pactl", &["-f", "json", "list", "sink-inputs"]) {
        parse_pactl_sink_inputs_for_pids(&json, &pids)
    } else if let Some(text) = run_cmd_stdout("pactl", &["list", "sink-inputs"]) {
        parse_pactl_text_sink_inputs_for_pids(&text, &pids)
    } else {
        if !is_default {
            router.set_target_and_ensure_watcher(target_sink);
        }
        return Ok(0);
    };

    let mut moved = 0usize;
    for idx in sink_inputs {
        let idx_str = idx.to_string();
        if let Ok(status) = std::process::Command::new("pactl")
            .args(["move-sink-input", &idx_str, &target_sink])
            .status()
        {
            if status.success() {
                moved += 1;
            }
        }
    }
    if !is_default {
        router.set_target_and_ensure_watcher(target_sink);
    }
    Ok(moved)
}

#[tauri::command]
pub async fn media_list_output_devices(
    window: tauri::WebviewWindow,
) -> Result<Vec<AudioOutputDeviceDto>, String> {
    crate::require_main_window(&window)?;
    #[cfg(target_os = "linux")]
    {
        tokio::task::spawn_blocking(list_linux_output_sinks)
            .await
            .map_err(|e| format!("Audio device scan failed: {e}"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Vec::new())
    }
}

#[tauri::command]
pub async fn media_apply_output_device(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, AudioOutputRouterState>,
    label_or_id: String,
) -> Result<usize, String> {
    crate::require_main_window(&window)?;
    #[cfg(target_os = "linux")]
    {
        let inner = Arc::clone(&state.inner);
        tokio::task::spawn_blocking(move || apply_linux_output_sink(&label_or_id, &inner))
            .await
            .map_err(|e| format!("Audio output switch failed: {e}"))?
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (state, label_or_id);
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pactl_json_sinks_and_marks_default() {
        let raw = r#"[
          {
            "name": "alsa_output.pci-0000_00_1f.3.analog-stereo",
            "description": "Built-in Audio Analog Stereo",
            "properties": { "device.description": "Fallback Desc" }
          },
          {
            "name": "alsa_output.usb-Headset-00.analog-stereo",
            "description": "",
            "properties": { "device.description": "USB Gaming Headset" }
          },
          {
            "name": "--bad-flag",
            "description": "Rejected"
          }
        ]"#;
        let sinks = parse_pactl_json_sinks(raw, Some("alsa_output.usb-Headset-00.analog-stereo")).unwrap();
        assert_eq!(sinks.len(), 2);
        assert_eq!(sinks[0].label, "Built-in Audio Analog Stereo");
        assert!(!sinks[0].is_default);
        assert_eq!(sinks[1].label, "USB Gaming Headset");
        assert!(sinks[1].is_default);
    }

    #[test]
    fn parses_pactl_text_sinks_fallback() {
        let raw = "\
Sink #42
\tState: SUSPENDED
\tName: alsa_output.pci-0000_01_00.1.hdmi-stereo
\tDescription: HDMI / DisplayPort
Sink #43
\tName: bluez_output.AA_BB_CC.a2dp-sink
\tDescription: Wireless Headphones
";
        let sinks = parse_pactl_text_sinks(raw, Some("bluez_output.AA_BB_CC.a2dp-sink"));
        assert_eq!(sinks.len(), 2);
        assert_eq!(sinks[0].id, "alsa_output.pci-0000_01_00.1.hdmi-stereo");
        assert_eq!(sinks[0].label, "HDMI / DisplayPort");
        assert!(!sinks[0].is_default);
        assert_eq!(sinks[1].id, "bluez_output.AA_BB_CC.a2dp-sink");
        assert!(sinks[1].is_default);
    }

    #[test]
    fn parses_pw_dump_audio_sinks_only() {
        let raw = r#"[
          {
            "type": "PipeWire:Interface:Node",
            "info": {
              "props": {
                "media.class": "Audio/Sink",
                "node.name": "alsa_output.desk",
                "node.description": "Desk Speakers"
              }
            }
          },
          {
            "type": "PipeWire:Interface:Node",
            "info": {
              "props": {
                "media.class": "Audio/Source",
                "node.name": "alsa_input.mic",
                "node.description": "Desk Mic"
              }
            }
          }
        ]"#;
        let sinks = parse_pw_dump_sinks(raw).unwrap();
        assert_eq!(sinks.len(), 1);
        assert_eq!(sinks[0].id, "alsa_output.desk");
        assert_eq!(sinks[0].label, "Desk Speakers");
    }

    #[test]
    fn filters_sink_inputs_by_process_tree_pids() {
        let mut pids = HashSet::new();
        pids.insert(1001);
        pids.insert(1002);

        let json_raw = r#"[
          { "index": 11, "properties": { "application.process.id": "1002" } },
          { "index": 12, "properties": { "application.process.id": 1001 } },
          { "index": 13, "properties": { "application.process.id": "9999" } }
        ]"#;
        assert_eq!(parse_pactl_sink_inputs_for_pids(json_raw, &pids), vec![11, 12]);

        let text_raw = "\
Sink Input #21
\tProperties:
\t\tapplication.process.id = \"9999\"
Sink Input #22
\tProperties:
\t\tapplication.process.id = \"1002\"
";
        assert_eq!(parse_pactl_text_sink_inputs_for_pids(text_raw, &pids), vec![22]);
    }

    #[test]
    fn rejects_unsafe_sink_names() {
        assert!(is_safe_sink_name("alsa_output.pci-0000_00_1f.3.analog-stereo"));
        assert!(is_safe_sink_name("bluez_output.AA:BB:CC:DD.a2dp-sink"));
        assert!(!is_safe_sink_name(""));
        assert!(!is_safe_sink_name("-r"));
        assert!(!is_safe_sink_name("sink;rm -rf /"));
        assert!(!is_safe_sink_name("sink with spaces"));
    }

    #[test]
    fn parses_pactl_subscribe_new_sink_input_events() {
        assert_eq!(
            parse_pactl_subscribe_new_sink_input("Event 'new' on sink-input #123"),
            Some(123)
        );
        assert_eq!(
            parse_pactl_subscribe_new_sink_input("  Event 'new' on sink-input #42\n"),
            Some(42)
        );
        assert_eq!(
            parse_pactl_subscribe_new_sink_input("Event 'remove' on sink-input #123"),
            None
        );
        assert_eq!(
            parse_pactl_subscribe_new_sink_input("Event 'change' on sink #1"),
            None
        );
        assert_eq!(
            parse_pactl_subscribe_new_sink_input("Event 'new' on sink-input #notanumber"),
            None
        );
    }

    #[test]
    fn router_state_stop_is_idempotent() {
        let state = AudioOutputRouterState::default();
        state.stop();
        state.stop();
    }

    #[test]
    fn filters_dummy_sinks_in_json_text_and_pw_dump() {
        let json_raw = r#"[
          { "name": "auto_null", "description": "Dummy Output" },
          { "name": "alsa_output.real", "description": "Dummy Output" },
          { "name": "alsa_output.speakers", "description": "Real Speakers" }
        ]"#;
        let json_sinks = parse_pactl_json_sinks(json_raw, None).unwrap();
        assert_eq!(json_sinks.len(), 1);
        assert_eq!(json_sinks[0].id, "alsa_output.speakers");

        let text_raw = "\
Sink #1
\tName: auto_null
\tDescription: Dummy Output
Sink #2
\tName: alsa_output.headphones
\tDescription: Headphones
";
        let text_sinks = parse_pactl_text_sinks(text_raw, None);
        assert_eq!(text_sinks.len(), 1);
        assert_eq!(text_sinks[0].id, "alsa_output.headphones");

        let pw_raw = r#"[
          {
            "type": "PipeWire:Interface:Node",
            "info": { "props": { "media.class": "Audio/Sink", "node.name": "auto_null", "node.description": "Dummy Output" } }
          },
          {
            "type": "PipeWire:Interface:Node",
            "info": { "props": { "media.class": "Audio/Sink", "node.name": "alsa_output.desk", "node.description": "Desk Speakers" } }
          }
        ]"#;
        let pw_sinks = parse_pw_dump_sinks(pw_raw).unwrap();
        assert_eq!(pw_sinks.len(), 1);
        assert_eq!(pw_sinks[0].id, "alsa_output.desk");
    }

    #[test]
    fn parses_pactl_json_sources_and_excludes_monitors_and_dummy() {
        let raw = r#"[
          {
            "name": "alsa_input.usb-Mic-00.mono-fallback",
            "description": "USB Condenser Mic",
            "monitor_of_sink": null,
            "properties": { "device.class": "sound" }
          },
          {
            "name": "alsa_output.pci-0000_00_1f.3.analog-stereo.monitor",
            "description": "Monitor of Built-in Audio Analog Stereo",
            "monitor_of_sink": "alsa_output.pci-0000_00_1f.3.analog-stereo",
            "properties": { "device.class": "monitor" }
          },
          {
            "name": "loopback_source",
            "description": "Loopback Feed",
            "monitor_of_sink": 42,
            "properties": { "device.class": "sound" }
          },
          {
            "name": "noisetorch_mic",
            "description": "NoiseTorch Virtual Microphone",
            "monitor_of_sink": "n/a",
            "properties": { "device.class": "sound" }
          },
          {
            "name": "auto_null",
            "description": "Dummy Output",
            "properties": {}
          }
        ]"#;
        let sources =
            parse_pactl_json_sources(raw, Some("alsa_input.usb-Mic-00.mono-fallback")).unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].id, "alsa_input.usb-Mic-00.mono-fallback");
        assert!(sources[0].is_default);
        assert_eq!(sources[1].id, "noisetorch_mic");
        assert!(!sources[1].is_default);
    }

    #[test]
    fn parses_pactl_text_sources_fallback() {
        let raw = "\
Source #10
\tName: alsa_output.desk.monitor
\tDescription: Monitor of Desk Speakers
\tMonitor of Sink: alsa_output.desk
\tProperties:
\t\tdevice.class = \"monitor\"
Source #11
\tName: alsa_input.usb-Headset.mono-fallback
\tDescription: USB Headset Mic
\tMonitor of Sink: n/a
\tProperties:
\t\tdevice.class = \"sound\"
Source #12
\tName: dummy_in
\tDescription: Dummy Input
\tProperties:
\t\tdevice.class = \"sound\"
";
        let sources = parse_pactl_text_sources(raw, Some("alsa_input.usb-Headset.mono-fallback"));
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].id, "alsa_input.usb-Headset.mono-fallback");
        assert_eq!(sources[0].label, "USB Headset Mic");
        assert!(sources[0].is_default);
    }

    #[test]
    fn parses_pw_dump_sources_and_keeps_virtual_mics() {
        let raw = r#"[
          {
            "type": "PipeWire:Interface:Node",
            "info": {
              "props": {
                "media.class": "Audio/Source",
                "node.name": "alsa_input.mic",
                "node.description": "Studio Mic"
              }
            }
          },
          {
            "type": "PipeWire:Interface:Node",
            "info": {
              "props": {
                "media.class": "Audio/Source/Virtual",
                "node.name": "easyeffects_source",
                "node.description": "EasyEffects Source"
              }
            }
          },
          {
            "type": "PipeWire:Interface:Node",
            "info": {
              "props": {
                "media.class": "Audio/Source",
                "node.name": "bad_mon",
                "node.description": "Monitor of Speakers",
                "device.class": "monitor"
              }
            }
          },
          {
            "type": "PipeWire:Interface:Node",
            "info": {
              "props": {
                "media.class": "Audio/Sink",
                "node.name": "alsa_output.desk",
                "node.description": "Desk Speakers"
              }
            }
          }
        ]"#;
        let sources = parse_pw_dump_sources(raw).unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].id, "alsa_input.mic");
        assert_eq!(sources[1].id, "easyeffects_source");
    }

    #[test]
    fn filters_source_outputs_and_skips_app_capture_helpers() {
        let mut pids = HashSet::new();
        pids.insert(1001);
        pids.insert(1002);

        let json_raw = r#"[
          { "index": 31, "properties": { "application.process.id": "1001", "application.process.binary": "campfire-desktop" } },
          { "index": 32, "properties": { "application.process.id": 1002, "application.process.binary": "/usr/bin/pw-record" } },
          { "index": 33, "properties": { "application.process.id": 1002, "application.process.binary": "parec" } },
          { "index": 34, "properties": { "application.process.id": 1002, "application.process.binary": "pw-cat" } },
          { "index": 35, "properties": { "application.process.id": 9999, "application.process.binary": "campfire-desktop" } }
        ]"#;
        assert_eq!(parse_pactl_source_outputs_for_pids(json_raw, &pids), vec![31]);

        let text_raw = "\
Source Output #41
\tProperties:
\t\tapplication.process.id = \"1002\"
\t\tapplication.process.binary = \"pw-record\"
Source Output #42
\tProperties:
\t\tapplication.process.id = \"1001\"
\t\tapplication.process.binary = \"campfire-desktop\"
";
        assert_eq!(parse_pactl_text_source_outputs_for_pids(text_raw, &pids), vec![42]);
    }
}
