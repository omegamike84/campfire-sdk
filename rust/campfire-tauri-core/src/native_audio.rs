//! Native Rust audio engine:
//! - Lock-free direct global-hotkey PTT gate (zero WebView hop)
//! - 48 kHz mono DSP pipeline (DC-blocking HPF, noise gate, soft-clipping AGC, RMS VAD)
//! - Multi-participant audio room mixer (per-user gain 0.0..=2.0, mute, global deafen, smooth ramp)
//! - Dynamic OS audio library probing (`dlopen`/`dlclose`)
//! - Optional online LiveKit + SFrame v1 + `cpal` call transport (`native-audio-transport`, enabled by default)

#[cfg(feature = "native-audio-transport")]
#[path = "native_audio_engine.rs"]
pub mod engine;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::State;

pub const MAX_PTT_RELEASE_DELAY_MS: u64 = 2_000;
pub const MAX_PARTICIPANT_GAIN: f32 = 2.0;

// ---------------------------------------------------------------------------
// Lock-Free Direct Hotkey PTT Gate
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct NativeAudioPttGate {
    ptt_mode: AtomicBool,
    ptt_pressed: AtomicBool,
    muted: AtomicBool,
    deafened: AtomicBool,
    release_delay_ms: AtomicU64,
    last_release_ms: AtomicU64,
}

impl NativeAudioPttGate {
    pub fn configure(&self, ptt_mode: bool, release_delay_ms: u64) {
        self.ptt_mode.store(ptt_mode, Ordering::Release);
        self.release_delay_ms.store(
            release_delay_ms.min(MAX_PTT_RELEASE_DELAY_MS),
            Ordering::Release,
        );
    }

    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Release);
    }

    pub fn set_deafened(&self, deafened: bool) {
        self.deafened.store(deafened, Ordering::Release);
    }

    pub fn is_ptt_mode(&self) -> bool {
        self.ptt_mode.load(Ordering::Acquire)
    }

    pub fn is_ptt_pressed(&self) -> bool {
        self.ptt_pressed.load(Ordering::Acquire)
    }

    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Acquire)
    }

    pub fn is_deafened(&self) -> bool {
        self.deafened.load(Ordering::Acquire)
    }

    pub fn release_delay_ms(&self) -> u64 {
        self.release_delay_ms.load(Ordering::Acquire)
    }

    /// Invoked directly from `hotkeys::emit_hotkey` before emitting to the WebView.
    pub fn on_hotkey_event(&self, action: &str, pressed: bool) {
        let now_ms = unix_now_ms();
        self.on_hotkey_event_at(action, pressed, now_ms);
    }

    pub fn on_hotkey_event_at(&self, action: &str, pressed: bool, now_ms: u64) {
        match action {
            "ptt" => {
                let was_pressed = self.ptt_pressed.swap(pressed, Ordering::AcqRel);
                if was_pressed && !pressed {
                    self.last_release_ms.store(now_ms, Ordering::Release);
                }
            }
            "mute" if pressed => {
                // Toggle muted atomically on key press.
                loop {
                    let cur = self.muted.load(Ordering::Acquire);
                    if self
                        .muted
                        .compare_exchange_weak(cur, !cur, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    pub fn is_mic_open(&self) -> bool {
        self.is_mic_open_at(unix_now_ms())
    }

    pub fn is_mic_open_at(&self, now_ms: u64) -> bool {
        if self.muted.load(Ordering::Acquire) || self.deafened.load(Ordering::Acquire) {
            return false;
        }
        if !self.ptt_mode.load(Ordering::Acquire) {
            return true;
        }
        if self.ptt_pressed.load(Ordering::Acquire) {
            return true;
        }
        let released_at = self.last_release_ms.load(Ordering::Acquire);
        let delay = self.release_delay_ms.load(Ordering::Acquire);
        if released_at == 0 || delay == 0 {
            return false;
        }
        now_ms.saturating_sub(released_at) < delay
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 48 kHz Audio DSP Pipeline (DC-blocking HPF, Noise Gate, AGC, RMS VAD)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AudioDspProcessor {
    // 1st-order DC-blocking HPF state (R = 0.995 ~ 38 Hz cutoff @ 48 kHz)
    hpf_r: f32,
    hpf_prev_in: f32,
    hpf_prev_out: f32,
    // Noise gate
    gate_threshold: f32,
    gate_gain: f32,
    // Soft AGC
    agc_target_rms: f32,
    agc_gain: f32,
    agc_max_gain: f32,
    // VAD threshold (linear RMS)
    vad_threshold: f32,
}

impl Default for AudioDspProcessor {
    fn default() -> Self {
        Self {
            hpf_r: 0.995,
            hpf_prev_in: 0.0,
            hpf_prev_out: 0.0,
            gate_threshold: 0.008,
            gate_gain: 1.0,
            agc_target_rms: 0.12,
            agc_gain: 1.0,
            agc_max_gain: 6.0,
            vad_threshold: 0.015,
        }
    }
}

impl AudioDspProcessor {
    pub fn process_frame(&mut self, samples: &mut [f32]) -> (f32, bool) {
        if samples.is_empty() {
            return (0.0, false);
        }

        // 1. DC-blocking HPF + sanitize non-finite inputs.
        let mut sum_sq = 0.0f32;
        for s in samples.iter_mut() {
            let x = if s.is_finite() { *s } else { 0.0 };
            let y = x - self.hpf_prev_in + self.hpf_r * self.hpf_prev_out;
            self.hpf_prev_in = x;
            self.hpf_prev_out = y;
            *s = y;
            sum_sq += y * y;
        }
        let rms = (sum_sq / samples.len() as f32).sqrt();
        let voice_active = rms >= self.vad_threshold;

        // 2. Smooth noise gate.
        let target_gate = if rms < self.gate_threshold { 0.0 } else { 1.0 };
        let gate_coeff = if target_gate > self.gate_gain { 0.25 } else { 0.08 };
        self.gate_gain += (target_gate - self.gate_gain) * gate_coeff;

        // 3. Soft AGC toward target RMS when speech/signal is above noise gate.
        if rms > self.gate_threshold {
            let desired = (self.agc_target_rms / rms).clamp(0.25, self.agc_max_gain);
            self.agc_gain += (desired - self.agc_gain) * 0.05;
        }

        let total_gain = self.gate_gain * self.agc_gain;
        let mut out_sum_sq = 0.0f32;
        for s in samples.iter_mut() {
            let scaled = *s * total_gain;
            // Smooth tanh soft limiter prevents harsh digital clipping.
            let limited = scaled.tanh();
            *s = limited;
            out_sum_sq += limited * limited;
        }
        let out_rms = (out_sum_sq / samples.len() as f32).sqrt();
        (out_rms, voice_active)
    }
}

// ---------------------------------------------------------------------------
// Multi-Participant Audio Room Mixer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ParticipantMixState {
    target_gain: f32,
    current_gain: f32,
    muted: bool,
}

impl Default for ParticipantMixState {
    fn default() -> Self {
        Self {
            target_gain: 1.0,
            current_gain: 1.0,
            muted: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct AudioRoomMixer {
    participants: HashMap<String, ParticipantMixState>,
    deafened: bool,
}

impl AudioRoomMixer {
    pub fn set_participant_gain(&mut self, participant_id: &str, gain: f32, muted: bool) {
        let clamped = if gain.is_finite() {
            gain.clamp(0.0, MAX_PARTICIPANT_GAIN)
        } else {
            1.0
        };
        let entry = self
            .participants
            .entry(participant_id.to_string())
            .or_default();
        entry.target_gain = clamped;
        entry.muted = muted;
    }

    pub fn remove_participant(&mut self, participant_id: &str) {
        self.participants.remove(participant_id);
    }

    pub fn set_deafened(&mut self, deafened: bool) {
        self.deafened = deafened;
    }

    pub fn is_deafened(&self) -> bool {
        self.deafened
    }

    pub fn participant_gain(&self, participant_id: &str) -> (f32, bool) {
        self.participants
            .get(participant_id)
            .map(|p| (p.target_gain, p.muted))
            .unwrap_or((1.0, false))
    }

    /// Mix per-participant mono float frames into `output` with smooth gain ramping
    /// and soft-clipping. Returns silence when `deafened` is true.
    pub fn mix_frames(&mut self, inputs: &[(&str, &[f32])], output: &mut [f32]) {
        self.mix_frames_interleaved(1, inputs, output);
    }

    /// Mix per-participant interleaved multi-channel float frames (mono or stereo)
    /// into `output` with frame-aligned smooth gain ramping and soft-clipping.
    /// Returns silence when `deafened` is true.
    pub fn mix_frames_interleaved(
        &mut self,
        channels: usize,
        inputs: &[(&str, &[f32])],
        output: &mut [f32],
    ) {
        output.fill(0.0);
        let ch = channels.max(1);
        if self.deafened || output.is_empty() {
            return;
        }
        let out_frames = output.len() / ch;
        if out_frames == 0 {
            return;
        }
        for (id, samples) in inputs {
            let entry = self
                .participants
                .entry((*id).to_string())
                .or_default();
            let target = if entry.muted { 0.0 } else { entry.target_gain };
            let frames = out_frames.min(samples.len() / ch);
            if frames == 0 {
                continue;
            }
            let start_gain = entry.current_gain;
            let step = (target - start_gain) / frames as f32;
            for f in 0..frames {
                let g = start_gain + step * (f as f32 + 1.0);
                let base = f * ch;
                for c in 0..ch {
                    let s = if samples[base + c].is_finite() {
                        samples[base + c]
                    } else {
                        0.0
                    };
                    output[base + c] += s * g;
                }
            }
            entry.current_gain = target;
        }
        for s in output.iter_mut() {
            if *s > 1.0 || *s < -1.0 {
                *s = s.tanh();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Dynamic OS Audio Backend Probe & Status DTO
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeAudioEngineStatusDto {
    pub ready_for_calls: bool,
    pub sframe_supported: bool,
    #[serde(default)]
    pub video_supported: bool,
    #[serde(default)]
    pub native_screen_capture_supported: bool,
    #[serde(default)]
    pub hardware_video_encoders: Vec<String>,
    pub direct_ptt_gate: bool,
    pub dsp_supported: bool,
    pub transport_backend: String,
    pub audio_backend: String,
    pub detected_libraries: Vec<String>,
    pub notes: Vec<String>,
}

#[cfg(target_os = "linux")]
fn linux_dlopen_exists(soname: &str) -> bool {
    use std::ffi::{c_char, c_void, CString};
    const RTLD_LAZY: i32 = 0x1;
    extern "C" {
        fn dlopen(filename: *const c_char, flag: i32) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> i32;
    }
    let Ok(c_name) = CString::new(soname) else {
        return false;
    };
    unsafe {
        let handle = dlopen(c_name.as_ptr(), RTLD_LAZY);
        if handle.is_null() {
            return false;
        }
        let _ = dlclose(handle);
        true
    }
}

pub fn probe_native_audio_engine() -> NativeAudioEngineStatusDto {
    let mut detected = Vec::new();
    let mut notes = Vec::new();

    #[cfg(target_os = "linux")]
    let audio_backend = {
        for lib in [
            "libpipewire-0.3.so.0",
            "libpulse-simple.so.0",
            "libopus.so.0",
            "libwebrtc-audio-processing-1.so.3",
            "libwebrtc-audio-processing.so",
        ] {
            if linux_dlopen_exists(lib) {
                detected.push(lib.to_string());
            }
        }
        if detected.iter().any(|l| l.starts_with("libpipewire")) {
            "pipewire".to_string()
        } else if detected.iter().any(|l| l.starts_with("libpulse")) {
            "pulseaudio".to_string()
        } else {
            "unavailable".to_string()
        }
    };

    #[cfg(target_os = "windows")]
    let audio_backend = {
        detected.push("wasapi".to_string());
        "wasapi".to_string()
    };

    #[cfg(target_os = "macos")]
    let audio_backend = {
        detected.push("coreaudio".to_string());
        "coreaudio".to_string()
    };

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let audio_backend = "unavailable".to_string();

    #[cfg(feature = "native-audio-transport")]
    {
        let cpal_ok = engine::has_usable_cpal_host();
        let ready = audio_backend != "unavailable" || cpal_ok;
        if ready {
            notes.push(
                "Native Rust LiveKit + SFrame v1 audio/video engine ready (HKDF-SHA256 interop, WebRTC APM AEC/NS/AGC, lock-free PTT gate, native camera/screen video)."
                    .to_string(),
            );
        } else {
            notes.push(
                "Native Rust LiveKit transport is compiled, but no usable OS audio backend was detected; falling back to LiveKitJsMediaTransport."
                    .to_string(),
            );
        }
        return NativeAudioEngineStatusDto {
            ready_for_calls: ready,
            sframe_supported: true,
            video_supported: ready,
            native_screen_capture_supported: ready
                && cfg!(any(
                    target_os = "linux",
                    target_os = "windows",
                    target_os = "macos"
                )),
            hardware_video_encoders: engine::probe_hardware_video_encoders(),
            direct_ptt_gate: true,
            dsp_supported: true,
            transport_backend: "livekit-rust-sframe-v1".to_string(),
            audio_backend: if audio_backend == "unavailable" && cpal_ok {
                "cpal".to_string()
            } else {
                audio_backend
            },
            detected_libraries: detected,
            notes,
        };
    }

    #[cfg(not(feature = "native-audio-transport"))]
    {
        notes.push(
            "Native Rust SFrame v1, direct hotkey PTT gate, DSP, and mixer foundation are active; full call transport falls back to LiveKitJsMediaTransport until the native-audio-transport feature is enabled."
                .to_string(),
        );

        NativeAudioEngineStatusDto {
            ready_for_calls: false,
            sframe_supported: true,
            video_supported: false,
            native_screen_capture_supported: false,
            hardware_video_encoders: Vec::new(),
            direct_ptt_gate: true,
            dsp_supported: true,
            transport_backend: "sframe-foundation-js-fallback".to_string(),
            audio_backend,
            detected_libraries: detected,
            notes,
        }
    }
}

// ---------------------------------------------------------------------------
// Managed State & Tauri Commands
// ---------------------------------------------------------------------------

pub struct NativeAudioEngineState {
    ptt_gate: Arc<NativeAudioPttGate>,
    mixer: Arc<Mutex<AudioRoomMixer>>,
    #[cfg(feature = "native-audio-transport")]
    session_slot: Arc<engine::ActiveSessionSlot>,
    #[cfg(feature = "native-audio-transport")]
    video_frame_channel: Arc<Mutex<Option<tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>>>>,
}

impl Default for NativeAudioEngineState {
    fn default() -> Self {
        Self {
            ptt_gate: Arc::new(NativeAudioPttGate::default()),
            mixer: Arc::new(Mutex::new(AudioRoomMixer::default())),
            #[cfg(feature = "native-audio-transport")]
            session_slot: Arc::new(engine::ActiveSessionSlot::default()),
            #[cfg(feature = "native-audio-transport")]
            video_frame_channel: Arc::new(Mutex::new(None)),
        }
    }
}

impl NativeAudioEngineState {
    pub fn ptt_gate(&self) -> &NativeAudioPttGate {
        &self.ptt_gate
    }

    pub fn ptt_gate_arc(&self) -> Arc<NativeAudioPttGate> {
        Arc::clone(&self.ptt_gate)
    }

    /// Synchronously stop local audio I/O and schedule async room teardown on window close.
    pub fn stop_all(&self) {
        self.ptt_gate.set_muted(true);
        #[cfg(feature = "native-audio-transport")]
        {
            if let Ok(mut ch) = self.video_frame_channel.lock() {
                ch.take();
            }
            if let Ok(mut guard) = self.session_slot.0.try_lock() {
                if let Some(session) = guard.take() {
                    session.abort_local_io();
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(async move {
                            session.close().await;
                        });
                    }
                }
            }
        }
    }
}

#[cfg(not(feature = "native-audio-transport"))]
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NativeAudioDeviceDto {
    pub id: String,
    pub label: String,
    pub is_default: bool,
}

#[cfg(not(feature = "native-audio-transport"))]
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NativeAudioDeviceListDto {
    pub inputs: Vec<NativeAudioDeviceDto>,
    pub outputs: Vec<NativeAudioDeviceDto>,
}

#[cfg(not(feature = "native-audio-transport"))]
#[derive(Debug, Clone, Deserialize)]
pub struct NativeAudioConnectParams {
    pub livekit_url: String,
    pub token: String,
    pub mek_b64: String,
    #[serde(default)]
    pub audio_profile: Option<crate::audio_dsp::AudioProfile>,
}

#[cfg(not(feature = "native-audio-transport"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeAudioConnectResultDto {
    pub connected: bool,
    pub e2ee_enabled: bool,
    pub mic_enabled: bool,
    pub local_identity: String,
    pub local_name: String,
    pub backend: String,
    pub session_id: String,
    pub warnings: Vec<String>,
}

#[cfg(not(feature = "native-audio-transport"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeAudioEventDto {
    Reconnecting,
    Reconnected,
    Disconnected { reason: String },
}

#[cfg(not(feature = "native-audio-transport"))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeDesktopSourceDto {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub display_id: i64,
}

#[cfg(not(feature = "native-audio-transport"))]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeScreenStartResultDto {
    pub started: bool,
    pub width: u32,
    pub height: u32,
}

#[cfg(feature = "native-audio-transport")]
pub use engine::{
    NativeAudioConnectParams, NativeAudioConnectResultDto, NativeAudioDeviceDto,
    NativeAudioDeviceListDto, NativeAudioEventDto, NativeDesktopSourceDto,
    NativeScreenStartResultDto,
};

#[tauri::command]
pub async fn media_native_audio_status(
    window: tauri::WebviewWindow,
) -> Result<NativeAudioEngineStatusDto, String> {
    crate::require_main_window(&window)?;
    tokio::task::spawn_blocking(probe_native_audio_engine)
        .await
        .map_err(|e| format!("Failed to probe native audio engine: {e}"))
}

#[tauri::command]
pub fn media_native_audio_configure_ptt(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    ptt_mode: bool,
    release_delay_ms: u64,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    state.ptt_gate.configure(ptt_mode, release_delay_ms);
    Ok(())
}

#[tauri::command]
pub fn media_native_audio_set_participant_gain(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    participant_id: String,
    gain: f32,
    muted: bool,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let trimmed = participant_id.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("Invalid participant_id".into());
    }
    let mut mixer = state
        .mixer
        .lock()
        .map_err(|_| "Native audio mixer lock poisoned".to_string())?;
    mixer.set_participant_gain(trimmed, gain, muted);
    #[cfg(feature = "native-audio-transport")]
    if let Ok(guard) = state.session_slot.0.try_lock() {
        if let Some(sess) = guard.as_ref() {
            sess.set_participant_gain(trimmed, gain, muted);
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn media_native_audio_list_devices(
    window: tauri::WebviewWindow,
) -> Result<NativeAudioDeviceListDto, String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        tokio::task::spawn_blocking(engine::list_audio_devices)
            .await
            .map_err(|e| format!("Failed to list audio devices: {e}"))
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        Ok(NativeAudioDeviceListDto::default())
    }
}

#[tauri::command]
pub async fn media_native_audio_connect(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    params: NativeAudioConnectParams,
    on_event: tauri::ipc::Channel<NativeAudioEventDto>,
) -> Result<NativeAudioConnectResultDto, String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        // Tear down any previous session first.
        let prev = {
            let mut slot = state.session_slot.0.lock().await;
            slot.take()
        };
        if let Some(old) = prev {
            old.close().await;
        }
        let on_video_frame = state
            .video_frame_channel
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let (session, dto) = engine::connect_native_audio_session(
            params,
            Arc::clone(&state.ptt_gate),
            Arc::clone(&state.mixer),
            on_event,
            on_video_frame,
        )
        .await?;
        let mut slot = state.session_slot.0.lock().await;
        *slot = Some(session);
        Ok(dto)
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, params, on_event);
        Err("native-audio-transport feature is disabled in this build".into())
    }
}

#[tauri::command]
pub async fn media_native_audio_disconnect(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    state.ptt_gate.set_muted(true);
    #[cfg(feature = "native-audio-transport")]
    {
        if let Ok(mut ch) = state.video_frame_channel.lock() {
            ch.take();
        }
        let prev = {
            let mut slot = state.session_slot.0.lock().await;
            slot.take()
        };
        if let Some(old) = prev {
            old.close().await;
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn media_native_audio_update_sframe_key(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    mek_b64: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let mek = crate::media::decode_mek_b64(&mek_b64)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        let Some(sess) = session else {
            return Err("No active native audio session".into());
        };
        sess.update_sframe_key(&mek)
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, mek);
        Err("native-audio-transport feature is disabled in this build".into())
    }
}

#[tauri::command]
pub async fn media_native_audio_set_mic(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    enabled: bool,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    state.ptt_gate.set_muted(!enabled);
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        if let Some(sess) = session {
            sess.set_mic_enabled(enabled);
        }
    }
    Ok(())
}

#[tauri::command]
pub fn media_native_audio_set_deafened(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    deafened: bool,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    state.ptt_gate.set_deafened(deafened);
    let mut mixer = state
        .mixer
        .lock()
        .map_err(|_| "Native audio mixer lock poisoned".to_string())?;
    mixer.set_deafened(deafened);
    #[cfg(feature = "native-audio-transport")]
    if let Ok(guard) = state.session_slot.0.try_lock() {
        if let Some(sess) = guard.as_ref() {
            sess.set_deafened(deafened);
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn media_native_audio_set_processing(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    echo_cancellation: bool,
    noise_suppression: bool,
    auto_gain_control: bool,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        if let Some(sess) = session {
            sess.set_processing(engine::AudioProcessingConfig {
                echo_cancellation,
                noise_suppression,
                auto_gain_control,
            })?;
        }
        Ok(())
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, echo_cancellation, noise_suppression, auto_gain_control);
        Ok(())
    }
}

#[tauri::command]
pub async fn media_native_audio_set_input_device(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    device: Option<String>,
) -> Result<Option<String>, String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        let Some(sess) = session else {
            return Ok(None);
        };
        tokio::task::spawn_blocking(move || sess.set_input_device(device))
            .await
            .map_err(|e| format!("Failed switching input device: {e}"))?
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, device);
        Ok(None)
    }
}

#[tauri::command]
pub async fn media_native_audio_set_output_device(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    device: Option<String>,
) -> Result<Option<String>, String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        let Some(sess) = session else {
            return Ok(None);
        };
        tokio::task::spawn_blocking(move || sess.set_output_device(device))
            .await
            .map_err(|e| format!("Failed switching output device: {e}"))?
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, device);
        Ok(None)
    }
}

#[tauri::command]
pub fn media_native_video_attach_channel(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    on_video_frame: tauri::ipc::Channel<tauri::ipc::InvokeResponseBody>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let mut guard = state
            .video_frame_channel
            .lock()
            .map_err(|_| "Native video channel lock poisoned".to_string())?;
        *guard = Some(on_video_frame);
        Ok(())
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, on_video_frame);
        Err("native-audio-transport feature is disabled in this build".into())
    }
}

#[tauri::command]
pub async fn media_native_video_start(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    kind: String,
    width: u32,
    height: u32,
    max_bitrate: Option<u64>,
    max_framerate: Option<f64>,
    content_hint: Option<String>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        let Some(sess) = session else {
            return Err("No active native audio/video session".into());
        };
        sess.start_video_track(
            &kind,
            width,
            height,
            max_bitrate,
            max_framerate,
            content_hint.as_deref(),
        )
        .await
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (
            state,
            kind,
            width,
            height,
            max_bitrate,
            max_framerate,
            content_hint,
        );
        Err("native-audio-transport feature is disabled in this build".into())
    }
}

#[tauri::command]
pub async fn media_native_video_push_frame(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    req: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let kind = req
            .headers()
            .get("x-cf-video-kind")
            .ok_or_else(|| "Missing x-cf-video-kind header".to_string())?
            .to_str()
            .map_err(|_| "Invalid x-cf-video-kind header".to_string())?
            .trim()
            .to_string();
        if kind != "camera" && kind != "screen" {
            return Err(format!("Unsupported video kind: {kind}"));
        }
        let width: u32 = req
            .headers()
            .get("x-cf-width")
            .ok_or_else(|| "Missing x-cf-width header".to_string())?
            .to_str()
            .map_err(|_| "Invalid x-cf-width header".to_string())?
            .trim()
            .parse()
            .map_err(|_| "Invalid x-cf-width integer".to_string())?;
        let height: u32 = req
            .headers()
            .get("x-cf-height")
            .ok_or_else(|| "Missing x-cf-height header".to_string())?
            .to_str()
            .map_err(|_| "Invalid x-cf-height header".to_string())?
            .trim()
            .parse()
            .map_err(|_| "Invalid x-cf-height integer".to_string())?;
        let bytes = match req.body() {
            tauri::ipc::InvokeBody::Raw(bytes) => bytes.clone(),
            tauri::ipc::InvokeBody::Json(_) => {
                return Err("media_native_video_push_frame requires raw binary IPC body".into());
            }
        };
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        let Some(sess) = session else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || sess.push_video_frame(&kind, width, height, &bytes))
            .await
            .map_err(|e| format!("Native video push frame task failed: {e}"))?
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, req);
        Err("native-audio-transport feature is disabled in this build".into())
    }
}

#[tauri::command]
pub async fn media_native_video_stop(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    kind: String,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        if let Some(sess) = session {
            sess.stop_video_track(&kind).await?;
        }
        Ok(())
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, kind);
        Ok(())
    }
}

#[tauri::command]
pub async fn media_native_video_set_subscription(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    participant_id: String,
    kind: String,
    subscribed: bool,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    let trimmed = participant_id.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("Invalid participant_id".into());
    }
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        if let Some(sess) = session {
            sess.set_video_subscription(trimmed, &kind, subscribed)?;
        }
        Ok(())
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, trimmed, kind, subscribed);
        Ok(())
    }
}

#[tauri::command]
pub async fn media_native_video_sync_visible_cameras(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    identities: Option<Vec<String>>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        if let Some(sess) = session {
            sess.sync_visible_cameras(identities)?;
        }
        Ok(())
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, identities);
        Ok(())
    }
}

#[tauri::command]
pub async fn media_native_screen_audio_start(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    target_id: Option<String>,
) -> Result<bool, String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        let Some(sess) = session else {
            return Err("No active native audio/video session".into());
        };
        sess.start_screen_audio_track(target_id).await
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, target_id);
        Err("native-audio-transport feature is disabled in this build".into())
    }
}

#[tauri::command]
pub async fn media_native_screen_audio_stop(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        if let Some(sess) = session {
            sess.stop_screen_audio_track().await?;
        }
        Ok(())
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = state;
        Ok(())
    }
}

#[tauri::command]
pub async fn media_native_list_desktop_sources(
    window: tauri::WebviewWindow,
) -> Result<Vec<NativeDesktopSourceDto>, String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        tokio::task::spawn_blocking(engine::list_native_desktop_sources)
            .await
            .map_err(|e| format!("Failed listing native desktop sources: {e}"))
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        Ok(Vec::new())
    }
}

#[tauri::command]
pub async fn media_native_screen_capture_start(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
    source_id: Option<String>,
    preset: Option<String>,
    content_hint: Option<String>,
) -> Result<NativeScreenStartResultDto, String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        let Some(sess) = session else {
            return Err("No active native audio/video session".into());
        };
        sess.start_direct_screen_capture(
            source_id,
            preset.as_deref(),
            content_hint.as_deref(),
        )
        .await
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = (state, source_id, preset, content_hint);
        Err("native-audio-transport feature is disabled in this build".into())
    }
}

#[tauri::command]
pub async fn media_native_screen_capture_stop(
    window: tauri::WebviewWindow,
    state: State<'_, NativeAudioEngineState>,
) -> Result<(), String> {
    crate::require_main_window(&window)?;
    #[cfg(feature = "native-audio-transport")]
    {
        let session = {
            let slot = state.session_slot.0.lock().await;
            slot.clone()
        };
        if let Some(sess) = session {
            sess.stop_direct_screen_capture().await?;
        }
        Ok(())
    }
    #[cfg(not(feature = "native-audio-transport"))]
    {
        let _ = state;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptt_gate_handles_release_delay_mute_and_deafen() {
        let gate = NativeAudioPttGate::default();
        gate.configure(true, 999_999);
        assert_eq!(gate.release_delay_ms(), MAX_PTT_RELEASE_DELAY_MS);

        gate.configure(true, 200);
        assert!(!gate.is_mic_open_at(1_000));

        gate.on_hotkey_event_at("ptt", true, 1_000);
        assert!(gate.is_mic_open_at(1_050));

        gate.on_hotkey_event_at("ptt", false, 1_100);
        assert!(gate.is_mic_open_at(1_250)); // within 200 ms tail
        assert!(!gate.is_mic_open_at(1_300)); // tail expired

        // Mute toggle overrides open PTT.
        gate.on_hotkey_event_at("ptt", true, 2_000);
        gate.on_hotkey_event_at("mute", true, 2_010);
        assert!(gate.is_muted());
        assert!(!gate.is_mic_open_at(2_020));

        // Mute release does not unmute; next press toggles back open.
        gate.on_hotkey_event_at("mute", false, 2_030);
        assert!(gate.is_muted());
        gate.on_hotkey_event_at("mute", true, 2_040);
        assert!(!gate.is_muted());
        assert!(gate.is_mic_open_at(2_050));

        // Deafen overrides everything.
        gate.set_deafened(true);
        assert!(!gate.is_mic_open_at(2_060));
    }

    #[test]
    fn dsp_blocks_dc_detects_vad_and_limits_output() {
        let mut dsp = AudioDspProcessor::default();

        // Constant DC offset should decay toward 0 after HPF settling and stay VAD-inactive.
        let mut dc = vec![0.5f32; 960];
        let _ = dsp.process_frame(&mut dc);
        let mut dc2 = vec![0.5f32; 960];
        let (dc_rms, dc_vad) = dsp.process_frame(&mut dc2);
        assert!(!dc_vad);
        assert!(dc_rms < 0.05, "expected DC rejection, got rms={dc_rms}");

        // Loud sine tone triggers VAD and stays bounded in [-1, 1].
        let mut tone: Vec<f32> = (0..960)
            .map(|i| 2.0 * ((i as f32) * 2.0 * std::f32::consts::PI * 440.0 / 48_000.0).sin())
            .collect();
        let (tone_rms, tone_vad) = dsp.process_frame(&mut tone);
        assert!(tone_vad);
        assert!(tone_rms > 0.1);
        assert!(tone.iter().all(|s| s.is_finite() && *s >= -1.0 && *s <= 1.0));
    }

    #[test]
    fn mixer_applies_gain_mute_deafen_and_soft_clip() {
        let mut mixer = AudioRoomMixer::default();
        mixer.set_participant_gain("alice", 1.5, false);
        mixer.set_participant_gain("bob", 1.0, true);
        mixer.set_participant_gain("bad", f32::NAN, false);
        assert_eq!(mixer.participant_gain("bad"), (1.0, false));

        let alice = [0.8f32; 64];
        let bob = [0.5f32; 64];
        let mut out = [0.0f32; 64];
        mixer.mix_frames(&[("alice", &alice), ("bob", &bob)], &mut out);
        assert!(out[63] > 0.7 && out[63] <= 1.0); // soft clipped, bob muted

        mixer.set_deafened(true);
        mixer.mix_frames(&[("alice", &alice)], &mut out);
        assert!(out.iter().all(|&s| s == 0.0));
    }

    #[test]
    fn mixer_interleaved_stereo_ramps_per_frame_and_preserves_channels() {
        let mut mixer = AudioRoomMixer::default();
        mixer.set_participant_gain("alice", 1.0, false);
        // Frame 0: L=1.0, R=0.0; Frame 1: L=1.0, R=0.0; ...
        let alice_stereo = [0.5f32, 0.0, 0.5, 0.0, 0.5, 0.0, 0.5, 0.0];
        let mut out = [0.0f32; 8];
        mixer.mix_frames_interleaved(2, &[("alice", &alice_stereo)], &mut out);
        // Right channel stays strictly silent; left channel carries scaled signal.
        for f in 0..4 {
            assert_eq!(out[f * 2], 0.5);
            assert_eq!(out[f * 2 + 1], 0.0);
        }
        // Frame-aligned ramp to 0.0 guarantees identical gain on L and R within each frame.
        mixer.set_participant_gain("alice", 0.0, false);
        let lr_equal = [1.0f32, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
        mixer.mix_frames_interleaved(2, &[("alice", &lr_equal)], &mut out);
        for f in 0..4 {
            assert_eq!(out[f * 2], out[f * 2 + 1]);
        }
        assert_eq!(out[6], 0.0);
        assert_eq!(out[7], 0.0);
    }

    #[test]
    fn probe_reports_backend_matching_feature_flag() {
        let status = probe_native_audio_engine();
        assert!(status.sframe_supported);
        assert_eq!(status.video_supported, status.ready_for_calls);
        assert!(status.direct_ptt_gate);
        assert!(status.dsp_supported);
        #[cfg(feature = "native-audio-transport")]
        {
            assert_eq!(status.transport_backend, "livekit-rust-sframe-v1");
            if status.audio_backend != "unavailable" {
                assert!(status.ready_for_calls);
            }
        }
        #[cfg(not(feature = "native-audio-transport"))]
        {
            assert!(!status.ready_for_calls);
            assert_eq!(status.transport_backend, "sframe-foundation-js-fallback");
        }
    }
}
