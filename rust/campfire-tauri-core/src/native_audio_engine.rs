//! Online native Rust LiveKit + SFrame E2EE + `cpal` audio engine (Wave 27.2).
//!
//! Compiled under the default-on `native-audio-transport` feature flag.
//! Provides:
//! - Fail-closed LiveKit SFrame v1 E2EE using `KeyDerivationAlgorithm::HKDF`
//!   with `ratchet_salt = b"LKFrameEncryptionKey"`, matching `livekit-client@2.26.3`
//!   `ExternalE2EEKeyProvider.setKey(ArrayBuffer)`.
//! - Strict TURN-only relay enforcement when `relay_only` is true
//!   (`IceTransportsType::Relay`, failing closed if no `turn:`/`turns:` URL remains).
//! - Cross-platform `cpal` hardware capture/playback isolated on a dedicated OS thread
//!   (avoiding `!Send` `cpal::Stream` across async boundaries).
//! - WebRTC `AudioProcessingModule` (AEC, NS, AGC, HPF) fed by mixed far-end playback
//!   (`process_reverse_stream`) and mic capture (`process_stream`), with pure-Rust
//!   `AudioDspProcessor` fallback when APM is disabled.
//! - Direct lock-free `NativeAudioPttGate` gating for `< 15 ms` PTT ungate latency.

use crate::audio_dsp::{
    spsc_ring, AudioProfile, DynamicDelayTracker, SpscConsumer, SpscProducer, WindowedSincResampler,
};
use crate::media::{decode_mek_b64, validate_livekit_token, validate_livekit_url};
use crate::native_audio::{
    AudioDspProcessor, AudioRoomMixer, NativeAudioPttGate, MAX_PARTICIPANT_GAIN,
    MAX_PTT_RELEASE_DELAY_MS,
};
use crate::net::validate_safe_origin_pub;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{BufferSize, SampleFormat, Stream, StreamConfig, SupportedBufferSize, SupportedStreamConfig};
use futures_util::StreamExt;
use livekit::webrtc::audio_frame::AudioFrame;
use livekit::webrtc::audio_source::native::NativeAudioSource;
use livekit::webrtc::audio_source::{AudioSourceOptions, RtcAudioSource};
use livekit::webrtc::audio_stream::native::NativeAudioStream;
use livekit::webrtc::desktop_capturer::{
    CaptureError, CaptureSource, DesktopCaptureSourceType, DesktopCapturer, DesktopCapturerOptions,
    DesktopFrame,
};
use livekit::webrtc::native::apm::AudioProcessingModule;
use livekit::webrtc::native::yuv_helper;
use livekit::webrtc::peer_connection_factory::{IceServer, IceTransportsType, RtcConfiguration};
use livekit::webrtc::video_frame::{I420Buffer, VideoBuffer, VideoFrame, VideoRotation};
use livekit::webrtc::video_source::native::NativeVideoSource;
use livekit::webrtc::video_source::{RtcVideoSource, VideoResolution};
use livekit::webrtc::video_stream::native::NativeVideoStream;
use livekit::e2ee::key_provider::{KeyDerivationAlgorithm, KeyProvider, KeyProviderOptions};
use livekit::e2ee::{E2eeOptions, EncryptionType};
use livekit::id::TrackSid;
use livekit::options::{
    AudioEncoding, DegradationPreference, FecProtection, TrackPublishOptions, VideoCodec,
    VideoEncoderBackend, VideoEncoding,
};
use livekit::participant::Participant;
use livekit::publication::TrackPublication;
use livekit::track::{
    LocalAudioTrack, LocalTrack, LocalVideoTrack, RemoteTrack, RemoteVideoTrack, TrackKind,
    TrackSource,
};
use livekit::{Room, RoomEvent, RoomOptions};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::ipc::{Channel, InvokeResponseBody};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

pub const CANONICAL_SAMPLE_RATE: u32 = 48_000;
pub const CANONICAL_CHANNELS: u32 = 1;
pub const CANONICAL_FRAME_SAMPLES: usize = 480; // 10 ms @ 48 kHz mono
const MAX_PEER_STEREO_SAMPLES: usize = CANONICAL_FRAME_SAMPLES * 2 * 12; // 120 ms stereo cap
const MAX_MIX_CHUNK_FRAMES: usize = 1024;
const INPUT_RING_CAPACITY_FRAMES: usize = CANONICAL_FRAME_SAMPLES * 8; // 80 ms capture headroom
const AEC_REV_RING_CAPACITY: usize = CANONICAL_FRAME_SAMPLES * 16; // 160 ms reverse headroom
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const SPEAKING_RMS_THRESHOLD: f32 = 0.015;
const SPEAKING_EMIT_MIN_INTERVAL: Duration = Duration::from_millis(80);
const MAX_PARTICIPANTS_TRACKED: usize = 256;
pub const SFRAME_DEFAULT_KEY_RING_SIZE: i32 = 16;

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeIceServerDto {
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub credential: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NativeAudioConnectParams {
    pub livekit_url: String,
    pub token: String,
    pub mek_b64: String,
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub start_mic_enabled: Option<bool>,
    #[serde(default)]
    pub ptt_mode: Option<bool>,
    #[serde(default)]
    pub ptt_release_delay_ms: Option<u64>,
    #[serde(default)]
    pub input_device: Option<String>,
    #[serde(default)]
    pub output_device: Option<String>,
    #[serde(default)]
    pub echo_cancellation: Option<bool>,
    #[serde(default)]
    pub noise_suppression: Option<bool>,
    #[serde(default)]
    pub auto_gain_control: Option<bool>,
    #[serde(default)]
    pub relay_only: Option<bool>,
    #[serde(default)]
    pub relay_ice_servers: Option<Vec<NativeIceServerDto>>,
    #[serde(default)]
    pub audio_profile: Option<AudioProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeDesktopSourceDto {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub display_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeScreenStartResultDto {
    pub started: bool,
    pub width: u32,
    pub height: u32,
}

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeAudioDeviceDto {
    pub id: String,
    pub label: String,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NativeAudioDeviceListDto {
    pub inputs: Vec<NativeAudioDeviceDto>,
    pub outputs: Vec<NativeAudioDeviceDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeAudioParticipantDto {
    pub identity: String,
    pub name: String,
    pub is_local: bool,
    pub muted: bool,
    pub speaking: bool,
    pub has_video: bool,
    pub has_screen_share: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NativeAudioEventDto {
    ParticipantSnapshot {
        participants: Vec<NativeAudioParticipantDto>,
    },
    ActiveSpeakers {
        identities: Vec<String>,
    },
    E2eeState {
        participant_identity: String,
        state: String,
    },
    MicState {
        enabled: bool,
        speaking: bool,
    },
    Reconnecting,
    Reconnected,
    Disconnected {
        reason: String,
    },
    Warning {
        message: String,
    },
    Error {
        message: String,
    },
}

// ---------------------------------------------------------------------------
// SFrame KeyProvider & TURN-only Relay Helpers (Unit-Testable)
// ---------------------------------------------------------------------------

/// Build `KeyProviderOptions` matching `livekit-client@2.26.3` `ExternalE2EEKeyProvider`
/// when supplied a raw 32-byte `ArrayBuffer` MEK:
/// - `KeyDerivationAlgorithm::HKDF` (NOT `PBKDF2`, which is Rust's default!)
/// - `ratchet_salt = b"LKFrameEncryptionKey"`
/// - `ratchet_window_size = 0`
/// - `failure_tolerance = -1`
/// - `key_ring_size = 16`
pub fn campfire_key_provider_options() -> KeyProviderOptions {
    KeyProviderOptions {
        ratchet_window_size: 0,
        ratchet_salt: crate::sframe::LIVEKIT_SFRAME_SALT.to_vec(),
        failure_tolerance: -1,
        key_ring_size: SFRAME_DEFAULT_KEY_RING_SIZE,
        key_derivation_algorithm: KeyDerivationAlgorithm::HKDF,
    }
}

/// Strictly keep only `turn:` and `turns:` ICE server URLs (Phase 20 zero-IP-disclosure).
pub fn filter_turn_only_ice_servers(servers: &[NativeIceServerDto]) -> Vec<NativeIceServerDto> {
    let mut out = Vec::new();
    for entry in servers {
        let turn_urls: Vec<String> = entry
            .urls
            .iter()
            .map(|u| u.trim())
            .filter(|u| {
                let lower = u.to_ascii_lowercase();
                lower.starts_with("turn:") || lower.starts_with("turns:")
            })
            .map(ToOwned::to_owned)
            .collect();
        if turn_urls.is_empty() {
            continue;
        }
        out.push(NativeIceServerDto {
            urls: turn_urls,
            username: entry.username.clone().filter(|s| !s.is_empty()),
            credential: entry.credential.clone().filter(|s| !s.is_empty()),
        });
    }
    out
}

fn build_rtc_configuration(
    relay_only: bool,
    relay_ice_servers: Option<&[NativeIceServerDto]>,
) -> Result<RtcConfiguration, String> {
    let mut rtc_config = RtcConfiguration::default();
    if relay_only {
        let raw = relay_ice_servers.unwrap_or(&[]);
        let filtered = filter_turn_only_ice_servers(raw);
        if filtered.is_empty() {
            return Err(
                "Relayed federated call requires a TURN/TURNS relay server to protect your IP. Refusing direct connection."
                    .into(),
            );
        }
        rtc_config.ice_transport_type = IceTransportsType::Relay;
        rtc_config.ice_servers = filtered
            .into_iter()
            .map(|s| IceServer {
                urls: s.urls,
                username: s.username.unwrap_or_default(),
                password: s.credential.unwrap_or_default(),
            })
            .collect();
    }
    Ok(rtc_config)
}

// ---------------------------------------------------------------------------
// Pure-Rust Audio Conversion & Stateful Linear Resampler
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LinearResampler {
    src_rate: u32,
    dst_rate: u32,
    pos: f64,
    prev: Option<f32>,
}

impl LinearResampler {
    pub fn new(src_rate: u32, dst_rate: u32) -> Self {
        Self {
            src_rate: src_rate.max(1),
            dst_rate: dst_rate.max(1),
            pos: 0.0,
            prev: None,
        }
    }

    pub fn set_rates(&mut self, src_rate: u32, dst_rate: u32) {
        let sr = src_rate.max(1);
        let dr = dst_rate.max(1);
        if self.src_rate != sr || self.dst_rate != dr {
            self.src_rate = sr;
            self.dst_rate = dr;
            self.pos = 0.0;
            self.prev = None;
        }
    }

    /// Push mono `f32` samples at `src_rate` and append resampled samples at `dst_rate` to `out`.
    pub fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        if input.is_empty() {
            return;
        }
        if self.src_rate == self.dst_rate {
            out.extend(input.iter().map(|&s| sanitize_f32(s)));
            self.prev = input.last().copied().map(sanitize_f32);
            self.pos = 0.0;
            return;
        }
        let step = self.src_rate as f64 / self.dst_rate as f64;
        let last_sample = self.prev.unwrap_or_else(|| sanitize_f32(input[0]));
        let n = input.len() as f64;
        let mut p = self.pos;
        while p < n {
            let idx = p.floor() as isize;
            let frac = (p - idx as f64) as f32;
            let s0 = if idx < 0 {
                last_sample
            } else {
                sanitize_f32(input[idx as usize])
            };
            let s1 = if (idx + 1) < input.len() as isize {
                sanitize_f32(input[(idx + 1) as usize])
            } else {
                sanitize_f32(input[input.len() - 1])
            };
            out.push(s0 + (s1 - s0) * frac);
            p += step;
        }
        self.pos = p - n;
        self.prev = Some(sanitize_f32(input[input.len() - 1]));
    }
}

#[inline]
fn sanitize_f32(s: f32) -> f32 {
    if s.is_finite() {
        s.clamp(-1.0, 1.0)
    } else {
        0.0
    }
}

#[inline]
pub fn i16_to_f32(s: i16) -> f32 {
    (s as f32) / 32768.0
}

#[inline]
pub fn u16_to_f32(s: u16) -> f32 {
    ((s as f32) - 32768.0) / 32768.0
}

#[inline]
pub fn f32_to_i16(s: f32) -> i16 {
    let clamped = sanitize_f32(s);
    (clamped * 32767.0).round().clamp(i16::MIN as f32, i16::MAX as f32) as i16
}

#[inline]
pub fn f32_to_u16(s: f32) -> u16 {
    let clamped = sanitize_f32(s);
    ((clamped * 32767.0) + 32768.0)
        .round()
        .clamp(0.0, u16::MAX as f32) as u16
}

/// Downmix interleaved multi-channel `f32` samples to mono `f32`.
pub fn downmix_interleaved_to_mono(input: &[f32], channels: usize, out: &mut Vec<f32>) {
    let ch = channels.max(1);
    if ch == 1 {
        out.extend(input.iter().map(|&s| sanitize_f32(s)));
        return;
    }
    let inv = 1.0 / (ch as f32);
    for frame in input.chunks_exact(ch) {
        let mut sum = 0.0f32;
        for &s in frame {
            sum += sanitize_f32(s);
        }
        out.push(sanitize_f32(sum * inv));
    }
}

/// Upmix mono `f32` samples to interleaved `dst_channels` slice `out`, returning frames written.
pub fn write_mono_to_interleaved_f32(
    src: &mut VecDeque<f32>,
    dst: &mut [f32],
    dst_channels: usize,
) -> usize {
    let ch = dst_channels.max(1);
    let mut frames = 0usize;
    for out_frame in dst.chunks_mut(ch) {
        let sample = src.pop_front().map(sanitize_f32).unwrap_or(0.0);
        for slot in out_frame.iter_mut() {
            *slot = sample;
        }
        frames += 1;
    }
    frames
}

pub fn f32_frame_to_i16(src: &[f32], dst: &mut [i16]) {
    let n = src.len().min(dst.len());
    for i in 0..n {
        dst[i] = f32_to_i16(src[i]);
    }
}

pub fn i16_frame_to_f32(src: &[i16], dst: &mut [f32]) {
    let n = src.len().min(dst.len());
    for i in 0..n {
        dst[i] = i16_to_f32(src[i]);
    }
}

// ---------------------------------------------------------------------------
// Audio Processing Config (Dynamic AEC / NS / AGC / HPF)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioProcessingConfig {
    pub echo_cancellation: bool,
    pub noise_suppression: bool,
    pub auto_gain_control: bool,
}

impl Default for AudioProcessingConfig {
    fn default() -> Self {
        Self {
            echo_cancellation: true,
            noise_suppression: true,
            auto_gain_control: true,
        }
    }
}

struct ApmState {
    config: AudioProcessingConfig,
    module: Option<AudioProcessingModule>,
}

impl ApmState {
    fn new(config: AudioProcessingConfig) -> Self {
        let module = build_apm(config);
        Self { config, module }
    }

    fn reconfigure(&mut self, config: AudioProcessingConfig) {
        if self.config != config {
            self.config = config;
            self.module = build_apm(config);
        }
    }
}

fn build_apm(cfg: AudioProcessingConfig) -> Option<AudioProcessingModule> {
    if !cfg.echo_cancellation && !cfg.noise_suppression && !cfg.auto_gain_control {
        return None;
    }
    let mut apm = AudioProcessingModule::new(
        cfg.echo_cancellation,
        cfg.auto_gain_control,
        true,
        cfg.noise_suppression,
    );
    let _ = apm.set_stream_delay_ms(40);
    Some(apm)
}

// ---------------------------------------------------------------------------
// CPAL Device Enumeration & Dedicated `!Send`-Safe Audio I/O Thread
// ---------------------------------------------------------------------------

pub fn has_usable_cpal_host() -> bool {
    let host = cpal::default_host();
    let has_in = host
        .default_input_device()
        .is_some()
        || host
            .input_devices()
            .ok()
            .is_some_and(|mut it| it.next().is_some());
    let has_out = host
        .default_output_device()
        .is_some()
        || host
            .output_devices()
            .ok()
            .is_some_and(|mut it| it.next().is_some());
    has_in || has_out
}

fn has_alsa_card_ref(pcm_id: &str) -> bool {
    let lower = pcm_id.trim().to_ascii_lowercase();
    if lower.contains("card=") {
        return true;
    }
    let rest = if let Some(r) = lower.strip_prefix("plughw:") {
        r
    } else if let Some(r) = lower.strip_prefix("hw:") {
        r
    } else {
        return false;
    };
    let mut parts = rest.split(',');
    matches!(parts.next(), Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn alsa_device_prefix_rank(pcm_id: &str) -> u8 {
    let prefix = pcm_id
        .trim()
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match prefix.as_str() {
        "sysdefault" => 0,
        "front" => 1,
        "plughw" => 2,
        "hdmi" => 3,
        "iec958" => 4,
        "hw" => 10,
        _ => 6,
    }
}

pub(crate) fn is_non_endpoint_cpal_device(pcm_id: &str, label: &str, is_linux_alsa: bool) -> bool {
    let id = pcm_id.trim();
    let lbl = label.trim();
    if lbl.is_empty() {
        return true;
    }
    let id_lower = id.to_ascii_lowercase();
    let lbl_lower = lbl.to_ascii_lowercase();

    const GENERIC_ALIASES: &[&str] = &[
        "default",
        "communications",
        "default audio device",
        "system default",
    ];
    if GENERIC_ALIASES.contains(&id_lower.as_str()) || GENERIC_ALIASES.contains(&lbl_lower.as_str()) {
        return true;
    }

    if id_lower.ends_with(".monitor")
        || id_lower == "auto_null"
        || lbl_lower.starts_with("monitor of ")
        || lbl_lower == "dummy output"
        || lbl_lower == "dummy input"
    {
        return true;
    }

    const PLUGIN_LABEL_SUBSTRINGS: &[&str] = &[
        "discard all samples",
        "rate converter plugin",
        "plugin using speex",
        "plugin for channel upmix",
        "plugin for channel downmix",
        "pipewire sound server",
        "currently pipewire media server",
        "pulseaudio sound server",
        "jack audio connection kit",
        "open sound system",
    ];
    if PLUGIN_LABEL_SUBSTRINGS.iter().any(|s| lbl_lower.contains(s))
        || lbl_lower.starts_with("default alsa ")
    {
        return true;
    }

    if is_linux_alsa {
        if !has_alsa_card_ref(id) {
            return true;
        }
        let prefix = id_lower.split(':').next().unwrap_or("");
        const REJECTED_ALSA_PREFIXES: &[&str] = &[
            "null",
            "default",
            "pipewire",
            "pulse",
            "jack",
            "oss",
            "lavrate",
            "samplerate",
            "speexrate",
            "speex",
            "upmix",
            "vdownmix",
            "dmix",
            "dsnoop",
            "dshare",
            "usbstream",
            "surround21",
            "surround40",
            "surround41",
            "surround50",
            "surround51",
            "surround71",
            "a52",
            "dca",
            "ladspa",
        ];
        if REJECTED_ALSA_PREFIXES.contains(&prefix) {
            return true;
        }
    }

    false
}

pub(crate) fn filter_and_dedupe_cpal_devices(
    raw: Vec<(String, String, bool)>,
    is_linux_alsa: bool,
) -> Vec<NativeAudioDeviceDto> {
    let mut out: Vec<NativeAudioDeviceDto> = Vec::new();
    let mut index_by_label: HashMap<String, usize> = HashMap::new();
    let mut rank_by_idx: Vec<u8> = Vec::new();

    for (raw_id, raw_label, is_default) in raw {
        let id = raw_id.trim().to_string();
        let label = raw_label.trim().to_string();
        if is_non_endpoint_cpal_device(&id, &label, is_linux_alsa) {
            continue;
        }
        let norm_label = label.to_ascii_lowercase();
        let rank = if is_linux_alsa {
            alsa_device_prefix_rank(&id)
        } else {
            0
        };
        if let Some(&idx) = index_by_label.get(&norm_label) {
            let prev_default = out[idx].is_default;
            if is_linux_alsa && rank < rank_by_idx[idx] {
                out[idx] = NativeAudioDeviceDto {
                    id,
                    label,
                    is_default: prev_default || is_default,
                };
                rank_by_idx[idx] = rank;
            } else if is_default {
                out[idx].is_default = true;
            }
        } else {
            let idx = out.len();
            index_by_label.insert(norm_label, idx);
            rank_by_idx.push(rank);
            out.push(NativeAudioDeviceDto {
                id,
                label,
                is_default,
            });
        }
    }

    out
}

pub fn list_audio_devices() -> NativeAudioDeviceListDto {
    #[cfg(target_os = "linux")]
    let (mut inputs, mut outputs) = (
        crate::audio::list_linux_input_sources()
            .into_iter()
            .map(|d| NativeAudioDeviceDto {
                id: d.id,
                label: d.label,
                is_default: d.is_default,
            })
            .collect::<Vec<_>>(),
        crate::audio::list_linux_output_sinks()
            .into_iter()
            .map(|d| NativeAudioDeviceDto {
                id: d.id,
                label: d.label,
                is_default: d.is_default,
            })
            .collect::<Vec<_>>(),
    );

    #[cfg(not(target_os = "linux"))]
    let (mut inputs, mut outputs) = (Vec::<NativeAudioDeviceDto>::new(), Vec::<NativeAudioDeviceDto>::new());

    if inputs.is_empty() || outputs.is_empty() {
        let host = cpal::default_host();
        let is_linux_alsa = cfg!(target_os = "linux");

        if inputs.is_empty() {
            let default_in_name = host
                .default_input_device()
                .and_then(|d| d.description().ok().map(|desc| desc.name().to_string()));
            let mut raw_inputs = Vec::new();
            if let Ok(devs) = host.input_devices() {
                for dev in devs {
                    let name = dev
                        .description()
                        .ok()
                        .map(|d| d.name().to_string())
                        .unwrap_or_else(|| dev.to_string());
                    let id = if is_linux_alsa {
                        dev.id().ok().map(|i| i.id().to_string()).unwrap_or_else(|| name.clone())
                    } else {
                        name.clone()
                    };
                    let is_default = default_in_name.as_deref() == Some(name.as_str());
                    raw_inputs.push((id, name, is_default));
                }
            }
            inputs = filter_and_dedupe_cpal_devices(raw_inputs, is_linux_alsa);
        }

        if outputs.is_empty() {
            let default_out_name = host
                .default_output_device()
                .and_then(|d| d.description().ok().map(|desc| desc.name().to_string()));
            let mut raw_outputs = Vec::new();
            if let Ok(devs) = host.output_devices() {
                for dev in devs {
                    let name = dev
                        .description()
                        .ok()
                        .map(|d| d.name().to_string())
                        .unwrap_or_else(|| dev.to_string());
                    let id = if is_linux_alsa {
                        dev.id().ok().map(|i| i.id().to_string()).unwrap_or_else(|| name.clone())
                    } else {
                        name.clone()
                    };
                    let is_default = default_out_name.as_deref() == Some(name.as_str());
                    raw_outputs.push((id, name, is_default));
                }
            }
            outputs = filter_and_dedupe_cpal_devices(raw_outputs, is_linux_alsa);
        }
    }

    NativeAudioDeviceListDto { inputs, outputs }
}

fn find_cpal_input_device(
    host: &cpal::Host,
    requested: Option<&str>,
) -> Option<(cpal::Device, Option<String>)> {
    let req = requested
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default"));
    if let Some(target) = req {
        let lower = target.to_ascii_lowercase();
        if let Ok(devs) = host.input_devices() {
            let mut partial: Option<cpal::Device> = None;
            for dev in devs {
                let name = dev
                    .description()
                    .ok()
                    .map(|d| d.name().to_string())
                    .unwrap_or_else(|| dev.to_string());
                let pcm_id = dev.id().ok().map(|i| i.id().to_string());
                if name == target || pcm_id.as_deref() == Some(target) {
                    return Some((dev, None));
                }
                if partial.is_none() && name.to_ascii_lowercase().contains(&lower) {
                    partial = Some(dev);
                }
            }
            if let Some(d) = partial {
                return Some((d, None));
            }
        }
        return host.default_input_device().map(|d| {
            (
                d,
                Some(format!(
                    "Requested input device '{target}' not found; using default microphone."
                )),
            )
        });
    }
    host.default_input_device().map(|d| (d, None))
}

fn find_cpal_output_device(
    host: &cpal::Host,
    requested: Option<&str>,
) -> Option<(cpal::Device, Option<String>)> {
    let req = requested
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default"));
    if let Some(target) = req {
        let lower = target.to_ascii_lowercase();
        if let Ok(devs) = host.output_devices() {
            let mut partial: Option<cpal::Device> = None;
            for dev in devs {
                let name = dev
                    .description()
                    .ok()
                    .map(|d| d.name().to_string())
                    .unwrap_or_else(|| dev.to_string());
                let pcm_id = dev.id().ok().map(|i| i.id().to_string());
                if name == target || pcm_id.as_deref() == Some(target) {
                    return Some((dev, None));
                }
                if partial.is_none() && name.to_ascii_lowercase().contains(&lower) {
                    partial = Some(dev);
                }
            }
            if let Some(d) = partial {
                return Some((d, None));
            }
        }
        return host.default_output_device().map(|d| {
            (
                d,
                Some(format!(
                    "Requested output device '{target}' not found; using default speaker."
                )),
            )
        });
    }
    host.default_output_device().map(|d| (d, None))
}

/// Choose a low-latency `BufferSize::Fixed` config clamped to the device's supported range,
/// falling back to `BufferSize::Default` when the host does not advertise a range.
pub fn select_low_latency_stream_config(
    supported: &SupportedStreamConfig,
    target_ms: u32,
) -> (StreamConfig, bool) {
    let mut cfg: StreamConfig = supported.config();
    let desired = ((cfg.sample_rate as u64) * (target_ms.max(1) as u64) / 1000).max(1) as u32;
    match supported.buffer_size() {
        SupportedBufferSize::Range { min, max } => {
            let fixed = desired.clamp(*min, *max);
            cfg.buffer_size = BufferSize::Fixed(fixed);
            (cfg, true)
        }
        SupportedBufferSize::Unknown => {
            cfg.buffer_size = BufferSize::Default;
            (cfg, false)
        }
    }
}

pub enum MixerCommand {
    AddPeer {
        key: String,
        participant_id: String,
        consumer: SpscConsumer,
        gain: f32,
        muted: bool,
    },
    RemovePeer {
        key: String,
    },
    RemoveParticipant {
        participant_id: String,
    },
    SetGain {
        participant_id: String,
        gain: f32,
        muted: bool,
    },
    SetDeafened {
        deafened: bool,
    },
    Clear,
}

pub struct MixerCommandQueue {
    pending: AtomicBool,
    cmds: Mutex<Vec<MixerCommand>>,
}

impl Default for MixerCommandQueue {
    fn default() -> Self {
        Self {
            pending: AtomicBool::new(false),
            cmds: Mutex::new(Vec::with_capacity(16)),
        }
    }
}

impl MixerCommandQueue {
    pub fn push(&self, cmd: MixerCommand) {
        if let Ok(mut guard) = self.cmds.lock() {
            guard.push(cmd);
            self.pending.store(true, Ordering::Release);
        }
    }

    fn try_drain_into(&self, dst: &mut Vec<MixerCommand>) {
        if !self.pending.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut guard) = self.cmds.try_lock() {
            dst.append(&mut *guard);
            self.pending.store(false, Ordering::Release);
        }
    }
}

struct PullPeer {
    key: String,
    participant_id: String,
    consumer: SpscConsumer,
    target_gain: f32,
    current_gain: f32,
    muted: bool,
}

pub struct PullMixerState {
    cmd_queue: Arc<MixerCommandQueue>,
    cmd_scratch: Vec<MixerCommand>,
    peers: Vec<PullPeer>,
    deafened: bool,
    dst_rate: u32,
    dst_channels: usize,
    out_resampler: WindowedSincResampler,
    mix_48k: Vec<f32>,
    peer_scratch: Vec<f32>,
    pending_out_stereo: Vec<f32>,
    pending_out_read: usize,
    pending_out_len: usize,
    render_stereo_scratch: Vec<f32>,
    aec_rev_mono_scratch: Vec<f32>,
    aec_rev_tx: SpscProducer,
    ring_fill_ms_x10: Arc<AtomicU32>,
}

impl PullMixerState {
    pub fn new(
        cmd_queue: Arc<MixerCommandQueue>,
        aec_rev_tx: SpscProducer,
        ring_fill_ms_x10: Arc<AtomicU32>,
        dst_rate: u32,
        dst_channels: usize,
    ) -> Self {
        let rate = dst_rate.max(1);
        let max_resample_ratio = (rate as f64 / CANONICAL_SAMPLE_RATE as f64).ceil() as usize + 2;
        let pending_cap = MAX_MIX_CHUNK_FRAMES * max_resample_ratio.max(4) * 2;
        Self {
            cmd_queue,
            cmd_scratch: Vec::with_capacity(64),
            peers: Vec::with_capacity(MAX_PARTICIPANTS_TRACKED),
            deafened: false,
            dst_rate: rate,
            dst_channels: dst_channels.max(1),
            out_resampler: WindowedSincResampler::new(CANONICAL_SAMPLE_RATE, rate, 2),
            mix_48k: vec![0.0; MAX_MIX_CHUNK_FRAMES * 2],
            peer_scratch: vec![0.0; MAX_MIX_CHUNK_FRAMES * 2],
            pending_out_stereo: vec![0.0; pending_cap],
            pending_out_read: 0,
            pending_out_len: 0,
            render_stereo_scratch: vec![0.0; MAX_MIX_CHUNK_FRAMES * 4 * 2],
            aec_rev_mono_scratch: vec![0.0; MAX_MIX_CHUNK_FRAMES],
            aec_rev_tx,
            ring_fill_ms_x10,
        }
    }

    pub fn set_output_format(&mut self, dst_rate: u32, dst_channels: usize) {
        let rate = dst_rate.max(1);
        let max_resample_ratio = (rate as f64 / CANONICAL_SAMPLE_RATE as f64).ceil() as usize + 2;
        let needed_cap = MAX_MIX_CHUNK_FRAMES * max_resample_ratio.max(4) * 2;
        if self.pending_out_stereo.len() < needed_cap {
            self.pending_out_stereo.resize(needed_cap, 0.0);
        }
        self.dst_rate = rate;
        self.dst_channels = dst_channels.max(1);
        self.out_resampler.set_rates(CANONICAL_SAMPLE_RATE, rate);
        self.pending_out_read = 0;
        self.pending_out_len = 0;
    }

    fn apply_pending_commands(&mut self) {
        self.cmd_queue.try_drain_into(&mut self.cmd_scratch);
        if self.cmd_scratch.is_empty() {
            return;
        }
        for cmd in self.cmd_scratch.drain(..) {
            match cmd {
                MixerCommand::AddPeer {
                    key,
                    participant_id,
                    consumer,
                    gain,
                    muted,
                } => {
                    let clamped = if gain.is_finite() {
                        gain.clamp(0.0, MAX_PARTICIPANT_GAIN)
                    } else {
                        1.0
                    };
                    if let Some(pos) = self.peers.iter().position(|p| p.key == key) {
                        self.peers[pos].consumer = consumer;
                        self.peers[pos].target_gain = clamped;
                        self.peers[pos].muted = muted;
                    } else if self.peers.len() < MAX_PARTICIPANTS_TRACKED {
                        self.peers.push(PullPeer {
                            key,
                            participant_id,
                            consumer,
                            target_gain: clamped,
                            current_gain: clamped,
                            muted,
                        });
                    }
                }
                MixerCommand::RemovePeer { key } => {
                    if let Some(pos) = self.peers.iter().position(|p| p.key == key) {
                        self.peers.swap_remove(pos);
                    }
                }
                MixerCommand::RemoveParticipant { participant_id } => {
                    self.peers.retain(|p| p.participant_id != participant_id);
                }
                MixerCommand::SetGain {
                    participant_id,
                    gain,
                    muted,
                } => {
                    let clamped = if gain.is_finite() {
                        gain.clamp(0.0, MAX_PARTICIPANT_GAIN)
                    } else {
                        1.0
                    };
                    for peer in &mut self.peers {
                        if peer.participant_id == participant_id {
                            peer.target_gain = clamped;
                            peer.muted = muted;
                        }
                    }
                }
                MixerCommand::SetDeafened { deafened } => {
                    self.deafened = deafened;
                }
                MixerCommand::Clear => {
                    self.peers.clear();
                    self.pending_out_read = 0;
                    self.pending_out_len = 0;
                }
            }
        }
    }

    /// Mix, push AEC3 reverse mono reference, and resample stereo output without locking or allocating.
    pub fn render_interleaved_stereo(&mut self, dst_stereo: &mut [f32]) {
        self.apply_pending_commands();
        let target_samples = dst_stereo.len() & !1;
        let mut out_pos = 0usize;

        while out_pos < target_samples {
            // Drain buffered resampled stereo samples first.
            let avail = self.pending_out_len.saturating_sub(self.pending_out_read);
            if avail > 0 {
                let copy_n = avail.min(target_samples - out_pos);
                dst_stereo[out_pos..out_pos + copy_n].copy_from_slice(
                    &self.pending_out_stereo[self.pending_out_read..self.pending_out_read + copy_n],
                );
                self.pending_out_read += copy_n;
                out_pos += copy_n;
                if self.pending_out_read >= self.pending_out_len {
                    self.pending_out_read = 0;
                    self.pending_out_len = 0;
                }
                continue;
            }

            let rem_dst_frames = (target_samples - out_pos) / 2;
            let est_48k_frames = ((rem_dst_frames as u64 * CANONICAL_SAMPLE_RATE as u64)
                / (self.dst_rate as u64))
                .saturating_add(16) as usize;
            let mix_frames = est_48k_frames.clamp(16, MAX_MIX_CHUNK_FRAMES);
            let mix_samples = mix_frames * 2;
            let mix_slice = &mut self.mix_48k[..mix_samples];
            mix_slice.fill(0.0);

            let mut max_fill_samples = 0usize;
            for peer in &mut self.peers {
                let queued = peer.consumer.len();
                if queued > MAX_PEER_STEREO_SAMPLES {
                    peer.consumer.skip(queued - MAX_PEER_STEREO_SAMPLES);
                }
                max_fill_samples = max_fill_samples.max(peer.consumer.len());

                let peer_buf = &mut self.peer_scratch[..mix_samples];
                let got = peer.consumer.pop_slice(peer_buf);
                if got < mix_samples {
                    peer_buf[got..mix_samples].fill(0.0);
                }

                if self.deafened {
                    peer.current_gain = 0.0;
                    continue;
                }

                let target_gain = if peer.muted { 0.0 } else { peer.target_gain };
                let start_gain = peer.current_gain;
                let step = (target_gain - start_gain) / (mix_frames as f32);
                for f in 0..mix_frames {
                    let g = start_gain + step * (f as f32 + 1.0);
                    let base = f * 2;
                    let sl = sanitize_f32(peer_buf[base]);
                    let sr = sanitize_f32(peer_buf[base + 1]);
                    mix_slice[base] += sl * g;
                    mix_slice[base + 1] += sr * g;
                }
                peer.current_gain = target_gain;
            }

            // 48 kHz stereo = 96 interleaved floats per ms.
            let fill_ms_x10 = ((max_fill_samples as f32 / 96.0) * 10.0)
                .round()
                .clamp(0.0, 2_000.0) as u32;
            self.ring_fill_ms_x10.store(fill_ms_x10, Ordering::Release);

            // Soft-clip only peaks exceeding unity and derive mono AEC3 reverse reference.
            for f in 0..mix_frames {
                let base = f * 2;
                let mut l = mix_slice[base];
                let mut r = mix_slice[base + 1];
                if l > 1.0 || l < -1.0 {
                    l = l.tanh();
                }
                if r > 1.0 || r < -1.0 {
                    r = r.tanh();
                }
                mix_slice[base] = l;
                mix_slice[base + 1] = r;
                self.aec_rev_mono_scratch[f] = sanitize_f32(0.5 * (l + r));
            }

            let _ = self
                .aec_rev_tx
                .push_slice(&self.aec_rev_mono_scratch[..mix_frames]);

            let written = self
                .out_resampler
                .process_into(mix_slice, &mut self.pending_out_stereo);
            if written == 0 {
                dst_stereo[out_pos..target_samples].fill(0.0);
                break;
            }
            self.pending_out_read = 0;
            self.pending_out_len = written;
        }
    }

    fn render_to_f32(&mut self, data: &mut [f32]) {
        let ch = self.dst_channels.max(1);
        let total_frames = data.len() / ch;
        let max_chunk = self.render_stereo_scratch.len() / 2;
        let mut frame_off = 0usize;
        while frame_off < total_frames {
            let chunk_frames = (total_frames - frame_off).min(max_chunk);
            // Borrow scratch mutably without aliasing self by splitting fields manually.
            let mut tmp = std::mem::take(&mut self.render_stereo_scratch);
            self.render_interleaved_stereo(&mut tmp[..chunk_frames * 2]);
            for f in 0..chunk_frames {
                let l = tmp[f * 2];
                let r = tmp[f * 2 + 1];
                let out_base = (frame_off + f) * ch;
                if ch == 1 {
                    data[out_base] = sanitize_f32(0.5 * (l + r));
                } else {
                    data[out_base] = l;
                    data[out_base + 1] = r;
                    for extra in 2..ch {
                        data[out_base + extra] = 0.0;
                    }
                }
            }
            self.render_stereo_scratch = tmp;
            frame_off += chunk_frames;
        }
    }

    fn render_to_i16(&mut self, data: &mut [i16]) {
        let ch = self.dst_channels.max(1);
        let total_frames = data.len() / ch;
        let max_chunk = self.render_stereo_scratch.len() / 2;
        let mut frame_off = 0usize;
        while frame_off < total_frames {
            let chunk_frames = (total_frames - frame_off).min(max_chunk);
            let mut tmp = std::mem::take(&mut self.render_stereo_scratch);
            self.render_interleaved_stereo(&mut tmp[..chunk_frames * 2]);
            for f in 0..chunk_frames {
                let l = tmp[f * 2];
                let r = tmp[f * 2 + 1];
                let out_base = (frame_off + f) * ch;
                if ch == 1 {
                    data[out_base] = f32_to_i16(0.5 * (l + r));
                } else {
                    data[out_base] = f32_to_i16(l);
                    data[out_base + 1] = f32_to_i16(r);
                    for extra in 2..ch {
                        data[out_base + extra] = 0;
                    }
                }
            }
            self.render_stereo_scratch = tmp;
            frame_off += chunk_frames;
        }
    }

    fn render_to_u16(&mut self, data: &mut [u16]) {
        let ch = self.dst_channels.max(1);
        let total_frames = data.len() / ch;
        let max_chunk = self.render_stereo_scratch.len() / 2;
        let mut frame_off = 0usize;
        while frame_off < total_frames {
            let chunk_frames = (total_frames - frame_off).min(max_chunk);
            let mut tmp = std::mem::take(&mut self.render_stereo_scratch);
            self.render_interleaved_stereo(&mut tmp[..chunk_frames * 2]);
            for f in 0..chunk_frames {
                let l = tmp[f * 2];
                let r = tmp[f * 2 + 1];
                let out_base = (frame_off + f) * ch;
                if ch == 1 {
                    data[out_base] = f32_to_u16(0.5 * (l + r));
                } else {
                    data[out_base] = f32_to_u16(l);
                    data[out_base + 1] = f32_to_u16(r);
                    for extra in 2..ch {
                        data[out_base + extra] = u16::MAX / 2;
                    }
                }
            }
            self.render_stereo_scratch = tmp;
            frame_off += chunk_frames;
        }
    }
}

struct PullMixerHolder {
    state: Option<Box<PullMixerState>>,
    handoff: Arc<Mutex<Option<Box<PullMixerState>>>>,
}

impl Drop for PullMixerHolder {
    fn drop(&mut self) {
        if let Some(st) = self.state.take() {
            if let Ok(mut guard) = self.handoff.lock() {
                *guard = Some(st);
            }
        }
    }
}

struct InputCaptureCore {
    src_channels: usize,
    dst_channels: usize,
    frame_samples: usize,
    chan_buf: Vec<f32>,
    resampled_buf: Vec<f32>,
    resampler: WindowedSincResampler,
    producer: SpscProducer,
    notify: Arc<Notify>,
    input_hw_latency_us: Arc<AtomicU32>,
}

impl InputCaptureCore {
    fn new(
        src_rate: u32,
        src_channels: usize,
        dst_channels: usize,
        producer: SpscProducer,
        notify: Arc<Notify>,
        input_hw_latency_us: Arc<AtomicU32>,
    ) -> Self {
        let ch = dst_channels.clamp(1, 2);
        Self {
            src_channels: src_channels.max(1),
            dst_channels: ch,
            frame_samples: CANONICAL_FRAME_SAMPLES * ch,
            chan_buf: vec![0.0; 8192 * ch],
            resampled_buf: vec![0.0; 8192 * ch * 2],
            resampler: WindowedSincResampler::new(src_rate, CANONICAL_SAMPLE_RATE, ch),
            producer,
            notify,
            input_hw_latency_us,
        }
    }

    #[inline]
    fn record_timestamp(&self, info: &cpal::InputCallbackInfo) {
        let ts = info.timestamp();
        let us = ts
            .callback
            .saturating_duration_since(ts.capture)
            .as_micros()
            .min(u32::MAX as u128) as u32;
        if us > 0 {
            self.input_hw_latency_us.store(us, Ordering::Release);
        }
    }

    fn process_converted_frames(&mut self, in_frames: usize) {
        if in_frames == 0 {
            return;
        }
        let in_samples = in_frames * self.dst_channels;
        let written = self
            .resampler
            .process_into(&self.chan_buf[..in_samples], &mut self.resampled_buf);
        if written > 0 {
            let _ = self.producer.push_slice(&self.resampled_buf[..written]);
            if self.producer.len() >= self.frame_samples {
                self.notify.notify_one();
            }
        }
    }

    fn push_f32(&mut self, data: &[f32], info: &cpal::InputCallbackInfo) {
        self.record_timestamp(info);
        let src_ch = self.src_channels;
        let dst_ch = self.dst_channels;
        let total_frames = data.len() / src_ch;
        let max_frames = self.chan_buf.len() / dst_ch;
        let mut off = 0usize;
        while off < total_frames {
            let n = (total_frames - off).min(max_frames);
            if dst_ch == 1 {
                let inv = 1.0 / (src_ch as f32);
                for f in 0..n {
                    let base = (off + f) * src_ch;
                    let mut sum = 0.0f32;
                    for c in 0..src_ch {
                        sum += sanitize_f32(data[base + c]);
                    }
                    self.chan_buf[f] = sanitize_f32(sum * inv);
                }
            } else {
                for f in 0..n {
                    let base = (off + f) * src_ch;
                    let l = sanitize_f32(data[base]);
                    let r = if src_ch >= 2 {
                        sanitize_f32(data[base + 1])
                    } else {
                        l
                    };
                    self.chan_buf[f * 2] = l;
                    self.chan_buf[f * 2 + 1] = r;
                }
            }
            self.process_converted_frames(n);
            off += n;
        }
    }

    fn push_i16(&mut self, data: &[i16], info: &cpal::InputCallbackInfo) {
        self.record_timestamp(info);
        let src_ch = self.src_channels;
        let dst_ch = self.dst_channels;
        let total_frames = data.len() / src_ch;
        let max_frames = self.chan_buf.len() / dst_ch;
        let mut off = 0usize;
        while off < total_frames {
            let n = (total_frames - off).min(max_frames);
            if dst_ch == 1 {
                let inv = 1.0 / (src_ch as f32);
                for f in 0..n {
                    let base = (off + f) * src_ch;
                    let mut sum = 0.0f32;
                    for c in 0..src_ch {
                        sum += i16_to_f32(data[base + c]);
                    }
                    self.chan_buf[f] = sanitize_f32(sum * inv);
                }
            } else {
                for f in 0..n {
                    let base = (off + f) * src_ch;
                    let l = i16_to_f32(data[base]);
                    let r = if src_ch >= 2 {
                        i16_to_f32(data[base + 1])
                    } else {
                        l
                    };
                    self.chan_buf[f * 2] = l;
                    self.chan_buf[f * 2 + 1] = r;
                }
            }
            self.process_converted_frames(n);
            off += n;
        }
    }

    fn push_u16(&mut self, data: &[u16], info: &cpal::InputCallbackInfo) {
        self.record_timestamp(info);
        let src_ch = self.src_channels;
        let dst_ch = self.dst_channels;
        let total_frames = data.len() / src_ch;
        let max_frames = self.chan_buf.len() / dst_ch;
        let mut off = 0usize;
        while off < total_frames {
            let n = (total_frames - off).min(max_frames);
            if dst_ch == 1 {
                let inv = 1.0 / (src_ch as f32);
                for f in 0..n {
                    let base = (off + f) * src_ch;
                    let mut sum = 0.0f32;
                    for c in 0..src_ch {
                        sum += u16_to_f32(data[base + c]);
                    }
                    self.chan_buf[f] = sanitize_f32(sum * inv);
                }
            } else {
                for f in 0..n {
                    let base = (off + f) * src_ch;
                    let l = u16_to_f32(data[base]);
                    let r = if src_ch >= 2 {
                        u16_to_f32(data[base + 1])
                    } else {
                        l
                    };
                    self.chan_buf[f * 2] = l;
                    self.chan_buf[f * 2 + 1] = r;
                }
            }
            self.process_converted_frames(n);
            off += n;
        }
    }
}

struct InputProducerHolder {
    core: Option<Box<InputCaptureCore>>,
    handoff: Arc<Mutex<Option<SpscProducer>>>,
}

impl Drop for InputProducerHolder {
    fn drop(&mut self) {
        if let Some(core) = self.core.take() {
            if let Ok(mut guard) = self.handoff.lock() {
                *guard = Some(core.producer);
            }
        }
    }
}

fn open_input_stream(
    host: &cpal::Host,
    requested: Option<&str>,
    profile: AudioProfile,
    producer_handoff: Arc<Mutex<Option<SpscProducer>>>,
    in_notify: Arc<Notify>,
    input_hw_latency_us: Arc<AtomicU32>,
    on_event: Channel<NativeAudioEventDto>,
) -> Result<(Stream, Option<String>), String> {
    #[cfg(target_os = "linux")]
    let linux_source_id = requested.and_then(crate::audio::resolve_linux_input_source_id);
    #[cfg(target_os = "linux")]
    let (device, warn) = if linux_source_id.is_some() {
        (
            host.default_input_device()
                .ok_or_else(|| "No audio input device available".to_string())?,
            None,
        )
    } else {
        find_cpal_input_device(host, requested)
            .ok_or_else(|| "No audio input device available".to_string())?
    };
    #[cfg(not(target_os = "linux"))]
    let (device, warn) = find_cpal_input_device(host, requested)
        .ok_or_else(|| "No audio input device available".to_string())?;
    let supported = device
        .default_input_config()
        .map_err(|e| format!("Failed to read default input config: {e}"))?;
    let sample_format = supported.sample_format();
    let (low_cfg, used_fixed) =
        select_low_latency_stream_config(&supported, profile.target_hw_buffer_ms());
    let default_cfg = supported.config();
    let src_rate = default_cfg.sample_rate;
    let src_channels = default_cfg.channels as usize;
    let dst_channels = profile.channels() as usize;

    let build_with_cfg = |cfg: StreamConfig| -> Result<Stream, String> {
        let producer = producer_handoff
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| "Input producer unavailable".to_string())?;
        let core = Box::new(InputCaptureCore::new(
            src_rate,
            src_channels,
            dst_channels,
            producer,
            Arc::clone(&in_notify),
            Arc::clone(&input_hw_latency_us),
        ));
        let mut holder = InputProducerHolder {
            core: Some(core),
            handoff: Arc::clone(&producer_handoff),
        };
        let err_event = on_event.clone();
        let err_fn = move |err: cpal::Error| {
            let _ = err_event.send(NativeAudioEventDto::Warning {
                message: format!("Audio input stream error: {err}"),
            });
        };
        match sample_format {
            SampleFormat::F32 => device.build_input_stream(
                cfg,
                move |data: &[f32], info: &cpal::InputCallbackInfo| {
                    if let Some(c) = holder.core.as_mut() {
                        c.push_f32(data, info);
                    }
                },
                err_fn,
                None,
            ),
            SampleFormat::I16 => device.build_input_stream(
                cfg,
                move |data: &[i16], info: &cpal::InputCallbackInfo| {
                    if let Some(c) = holder.core.as_mut() {
                        c.push_i16(data, info);
                    }
                },
                err_fn,
                None,
            ),
            SampleFormat::U16 => device.build_input_stream(
                cfg,
                move |data: &[u16], info: &cpal::InputCallbackInfo| {
                    if let Some(c) = holder.core.as_mut() {
                        c.push_u16(data, info);
                    }
                },
                err_fn,
                None,
            ),
            other => return Err(format!("Unsupported input sample format: {other:?}")),
        }
        .map_err(|e| format!("Failed to build input audio stream: {e}"))
    };

    let stream = match build_with_cfg(low_cfg) {
        Ok(s) => s,
        Err(_) if used_fixed => build_with_cfg(default_cfg)?,
        Err(e) => return Err(e),
    };

    stream
        .play()
        .map_err(|e| format!("Failed to start input audio stream: {e}"))?;
    #[cfg(target_os = "linux")]
    if let Some(source_id) = linux_source_id {
        std::thread::spawn(move || {
            let _ = crate::audio::move_owned_source_outputs(&source_id);
            std::thread::sleep(Duration::from_millis(80));
            let _ = crate::audio::move_owned_source_outputs(&source_id);
        });
    }
    Ok((stream, warn))
}

fn open_output_stream(
    host: &cpal::Host,
    requested: Option<&str>,
    profile: AudioProfile,
    mixer_handoff: Arc<Mutex<Option<Box<PullMixerState>>>>,
    output_hw_latency_us: Arc<AtomicU32>,
    on_event: Channel<NativeAudioEventDto>,
) -> Result<(Stream, Option<String>), String> {
    #[cfg(target_os = "linux")]
    let linux_sink_id = requested.and_then(crate::audio::resolve_linux_output_sink_id);
    #[cfg(target_os = "linux")]
    let (device, warn) = if linux_sink_id.is_some() {
        (
            host.default_output_device()
                .ok_or_else(|| "No audio output device available".to_string())?,
            None,
        )
    } else {
        find_cpal_output_device(host, requested)
            .ok_or_else(|| "No audio output device available".to_string())?
    };
    #[cfg(not(target_os = "linux"))]
    let (device, warn) = find_cpal_output_device(host, requested)
        .ok_or_else(|| "No audio output device available".to_string())?;
    let supported = device
        .default_output_config()
        .map_err(|e| format!("Failed to read default output config: {e}"))?;
    let sample_format = supported.sample_format();
    let (low_cfg, used_fixed) =
        select_low_latency_stream_config(&supported, profile.target_hw_buffer_ms());
    let default_cfg = supported.config();
    let dst_rate = default_cfg.sample_rate;
    let dst_channels = default_cfg.channels as usize;

    let build_with_cfg = |cfg: StreamConfig| -> Result<Stream, String> {
        let mut st = mixer_handoff
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| "Output mixer state unavailable".to_string())?;
        st.set_output_format(dst_rate, dst_channels);
        let mut holder = PullMixerHolder {
            state: Some(st),
            handoff: Arc::clone(&mixer_handoff),
        };
        let lat_atomic = Arc::clone(&output_hw_latency_us);
        let err_event = on_event.clone();
        let err_fn = move |err: cpal::Error| {
            let _ = err_event.send(NativeAudioEventDto::Warning {
                message: format!("Audio output stream error: {err}"),
            });
        };
        let record_out_lat = move |info: &cpal::OutputCallbackInfo| {
            let ts = info.timestamp();
            let us = ts
                .playback
                .saturating_duration_since(ts.callback)
                .as_micros()
                .min(u32::MAX as u128) as u32;
            if us > 0 {
                lat_atomic.store(us, Ordering::Release);
            }
        };

        match sample_format {
            SampleFormat::F32 => device.build_output_stream(
                cfg,
                move |data: &mut [f32], info: &cpal::OutputCallbackInfo| {
                    record_out_lat(info);
                    if let Some(m) = holder.state.as_mut() {
                        m.render_to_f32(data);
                    } else {
                        data.fill(0.0);
                    }
                },
                err_fn,
                None,
            ),
            SampleFormat::I16 => device.build_output_stream(
                cfg,
                move |data: &mut [i16], info: &cpal::OutputCallbackInfo| {
                    record_out_lat(info);
                    if let Some(m) = holder.state.as_mut() {
                        m.render_to_i16(data);
                    } else {
                        data.fill(0);
                    }
                },
                err_fn,
                None,
            ),
            SampleFormat::U16 => device.build_output_stream(
                cfg,
                move |data: &mut [u16], info: &cpal::OutputCallbackInfo| {
                    record_out_lat(info);
                    if let Some(m) = holder.state.as_mut() {
                        m.render_to_u16(data);
                    } else {
                        data.fill(u16::MAX / 2);
                    }
                },
                err_fn,
                None,
            ),
            other => return Err(format!("Unsupported output sample format: {other:?}")),
        }
        .map_err(|e| format!("Failed to build output audio stream: {e}"))
    };

    let stream = match build_with_cfg(low_cfg) {
        Ok(s) => s,
        Err(_) if used_fixed => build_with_cfg(default_cfg)?,
        Err(e) => return Err(e),
    };

    stream
        .play()
        .map_err(|e| format!("Failed to start output audio stream: {e}"))?;
    #[cfg(target_os = "linux")]
    if let Some(sink_id) = linux_sink_id {
        std::thread::spawn(move || {
            let _ = crate::audio::move_owned_sink_inputs(&sink_id);
            std::thread::sleep(Duration::from_millis(80));
            let _ = crate::audio::move_owned_sink_inputs(&sink_id);
        });
    }
    Ok((stream, warn))
}

enum AudioIoCmd {
    SetInputDevice {
        device: Option<String>,
        reply: std_mpsc::Sender<Result<Option<String>, String>>,
    },
    SetOutputDevice {
        device: Option<String>,
        reply: std_mpsc::Sender<Result<Option<String>, String>>,
    },
    Shutdown,
}

struct AudioIoThread {
    tx: std_mpsc::Sender<AudioIoCmd>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl AudioIoThread {
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        input_device: Option<String>,
        output_device: Option<String>,
        profile: AudioProfile,
        in_tx: SpscProducer,
        in_notify: Arc<Notify>,
        pull_mixer: Box<PullMixerState>,
        input_hw_latency_us: Arc<AtomicU32>,
        output_hw_latency_us: Arc<AtomicU32>,
        on_event: Channel<NativeAudioEventDto>,
    ) -> (Self, Option<String>, Option<String>) {
        let (tx, rx) = std_mpsc::channel::<AudioIoCmd>();
        let (init_tx, init_rx) = std_mpsc::channel::<(Option<String>, Option<String>)>();
        let producer_handoff = Arc::new(Mutex::new(Some(in_tx)));
        let mixer_handoff = Arc::new(Mutex::new(Some(pull_mixer)));

        let join = std::thread::Builder::new()
            .name("campfire-audio-io".into())
            .spawn(move || {
                let host = cpal::default_host();
                let (mut in_stream, in_err) = match open_input_stream(
                    &host,
                    input_device.as_deref(),
                    profile,
                    Arc::clone(&producer_handoff),
                    Arc::clone(&in_notify),
                    Arc::clone(&input_hw_latency_us),
                    on_event.clone(),
                ) {
                    Ok((s, warn)) => (Some(s), warn),
                    Err(e) => (None, Some(e)),
                };
                let (mut out_stream, out_err) = match open_output_stream(
                    &host,
                    output_device.as_deref(),
                    profile,
                    Arc::clone(&mixer_handoff),
                    Arc::clone(&output_hw_latency_us),
                    on_event.clone(),
                ) {
                    Ok((s, warn)) => (Some(s), warn),
                    Err(e) => (None, Some(e)),
                };
                let _ = init_tx.send((in_err, out_err));

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        AudioIoCmd::SetInputDevice { device, reply } => {
                            drop(in_stream.take());
                            match open_input_stream(
                                &host,
                                device.as_deref(),
                                profile,
                                Arc::clone(&producer_handoff),
                                Arc::clone(&in_notify),
                                Arc::clone(&input_hw_latency_us),
                                on_event.clone(),
                            ) {
                                Ok((s, warn)) => {
                                    in_stream = Some(s);
                                    let _ = reply.send(Ok(warn));
                                }
                                Err(e) => {
                                    let _ = reply.send(Err(e));
                                }
                            }
                        }
                        AudioIoCmd::SetOutputDevice { device, reply } => {
                            drop(out_stream.take());
                            match open_output_stream(
                                &host,
                                device.as_deref(),
                                profile,
                                Arc::clone(&mixer_handoff),
                                Arc::clone(&output_hw_latency_us),
                                on_event.clone(),
                            ) {
                                Ok((s, warn)) => {
                                    out_stream = Some(s);
                                    let _ = reply.send(Ok(warn));
                                }
                                Err(e) => {
                                    let _ = reply.send(Err(e));
                                }
                            }
                        }
                        AudioIoCmd::Shutdown => break,
                    }
                }
                drop(in_stream.take());
                drop(out_stream.take());
            });

        match join {
            Ok(handle) => {
                let (in_err, out_err) = init_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap_or((Some("Audio I/O thread init timed out".into()), None));
                (
                    Self {
                        tx,
                        join: Some(handle),
                    },
                    in_err,
                    out_err,
                )
            }
            Err(e) => (
                Self { tx, join: None },
                Some(format!("Failed to spawn audio I/O thread: {e}")),
                None,
            ),
        }
    }

    fn set_input_device(&self, device: Option<String>) -> Result<Option<String>, String> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.tx
            .send(AudioIoCmd::SetInputDevice {
                device,
                reply: reply_tx,
            })
            .map_err(|_| "Audio I/O thread stopped".to_string())?;
        reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "Timed out switching input device".to_string())?
    }

    fn set_output_device(&self, device: Option<String>) -> Result<Option<String>, String> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.tx
            .send(AudioIoCmd::SetOutputDevice {
                device,
                reply: reply_tx,
            })
            .map_err(|_| "Audio I/O thread stopped".to_string())?;
        reply_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "Timed out switching output device".to_string())?
    }

    fn shutdown(&mut self) {
        let _ = self.tx.send(AudioIoCmd::Shutdown);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AudioIoThread {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// CFVF Binary Video Frame Codec & I420/RGBA Helpers
// ---------------------------------------------------------------------------

pub const CFVF_MAGIC: [u8; 4] = *b"CFVF";
pub const CFVF_HEADER_LEN: usize = 12;
pub const CFVF_KIND_CAMERA: u8 = 0;
pub const CFVF_KIND_SCREEN: u8 = 1;
pub const CFVF_FORMAT_RGBA8888: u8 = 0;
pub const CFVF_FORMAT_I420: u8 = 1;
pub const CFVF_MAX_WIDTH: u32 = 1920;
pub const CFVF_MAX_HEIGHT: u32 = 1080;
pub const CFVF_MAX_IDENTITY_LEN: usize = 256;

pub fn validate_video_dimensions(width: u32, height: u32) -> Result<(u32, u32), String> {
    if width < 2 || height < 2 {
        return Err(format!("Video dimensions too small: {width}x{height}"));
    }
    if width > CFVF_MAX_WIDTH || height > CFVF_MAX_HEIGHT {
        return Err(format!(
            "Video dimensions exceed maximum {CFVF_MAX_WIDTH}x{CFVF_MAX_HEIGHT}: {width}x{height}"
        ));
    }
    if width % 2 != 0 || height % 2 != 0 {
        return Err(format!("Video dimensions must be even for I420: {width}x{height}"));
    }
    Ok((width, height))
}

pub fn compute_scaled_even_dims(w: u32, h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    if w == 0 || h == 0 || max_w < 2 || max_h < 2 {
        return (2, 2);
    }
    let scale_w = if w > max_w {
        max_w as f64 / w as f64
    } else {
        1.0
    };
    let scale_h = if h > max_h {
        max_h as f64 / h as f64
    } else {
        1.0
    };
    let scale = scale_w.min(scale_h);
    let mut dst_w = ((w as f64) * scale).floor() as u32;
    let mut dst_h = ((h as f64) * scale).floor() as u32;
    dst_w = dst_w.clamp(2, max_w & !1) & !1;
    dst_h = dst_h.clamp(2, max_h & !1) & !1;
    (dst_w.max(2), dst_h.max(2))
}

pub fn encode_cfvf_frame(
    kind: u8,
    identity: &str,
    width: u16,
    height: u16,
    rgba: &[u8],
) -> Result<Vec<u8>, String> {
    if kind != CFVF_KIND_CAMERA && kind != CFVF_KIND_SCREEN {
        return Err(format!("Invalid CFVF kind: {kind}"));
    }
    let id_bytes = identity.as_bytes();
    if id_bytes.is_empty() || id_bytes.len() > CFVF_MAX_IDENTITY_LEN {
        return Err(format!(
            "CFVF identity length must be 1..={CFVF_MAX_IDENTITY_LEN}"
        ));
    }
    let (w, h) = validate_video_dimensions(width as u32, height as u32)?;
    let expected_pixels = (w as usize)
        .checked_mul(h as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "Video buffer size overflow".to_string())?;
    if rgba.len() != expected_pixels {
        return Err(format!(
            "CFVF RGBA length mismatch: got {}, expected {expected_pixels}",
            rgba.len()
        ));
    }
    let mut out = Vec::with_capacity(CFVF_HEADER_LEN + id_bytes.len() + expected_pixels);
    out.extend_from_slice(&CFVF_MAGIC);
    out.push(kind);
    out.push(CFVF_FORMAT_RGBA8888);
    out.extend_from_slice(&(id_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(rgba);
    Ok(out)
}

pub fn pack_i420_planes(i420: &I420Buffer) -> Vec<u8> {
    let w = i420.width() as usize;
    let h = i420.height() as usize;
    let cw = w / 2;
    let ch = h / 2;
    let (stride_y, stride_u, stride_v) = i420.strides();
    let (src_y, src_u, src_v) = i420.data();
    let mut out = Vec::with_capacity(w * h + cw * ch * 2);
    for row in 0..h {
        let start = row * (stride_y as usize);
        out.extend_from_slice(&src_y[start..start + w]);
    }
    for row in 0..ch {
        let start = row * (stride_u as usize);
        out.extend_from_slice(&src_u[start..start + cw]);
    }
    for row in 0..ch {
        let start = row * (stride_v as usize);
        out.extend_from_slice(&src_v[start..start + cw]);
    }
    out
}

pub fn encode_cfvf_i420_frame(
    kind: u8,
    identity: &str,
    width: u16,
    height: u16,
    yuv: &[u8],
) -> Result<Vec<u8>, String> {
    if kind != CFVF_KIND_CAMERA && kind != CFVF_KIND_SCREEN {
        return Err(format!("Invalid CFVF kind: {kind}"));
    }
    let id_bytes = identity.as_bytes();
    if id_bytes.is_empty() || id_bytes.len() > CFVF_MAX_IDENTITY_LEN {
        return Err(format!(
            "CFVF identity length must be 1..={CFVF_MAX_IDENTITY_LEN}"
        ));
    }
    let (w, h) = validate_video_dimensions(width as u32, height as u32)?;
    let expected_pixels = (w as usize)
        .checked_mul(h as usize)
        .and_then(|n| n.checked_mul(3))
        .map(|n| n / 2)
        .ok_or_else(|| "Video buffer size overflow".to_string())?;
    if yuv.len() != expected_pixels {
        return Err(format!(
            "CFVF I420 length mismatch: got {}, expected {expected_pixels}",
            yuv.len()
        ));
    }
    let mut out = Vec::with_capacity(CFVF_HEADER_LEN + id_bytes.len() + expected_pixels);
    out.extend_from_slice(&CFVF_MAGIC);
    out.push(kind);
    out.push(CFVF_FORMAT_I420);
    out.extend_from_slice(&(id_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(yuv);
    Ok(out)
}

pub fn decode_cfvf_packet(packet: &[u8]) -> Result<(u8, u8, String, u16, u16, Vec<u8>), String> {
    if packet.len() < CFVF_HEADER_LEN {
        return Err("CFVF packet too short".into());
    }
    if packet[0..4] != CFVF_MAGIC {
        return Err("Invalid CFVF magic".into());
    }
    let kind = packet[4];
    if kind != CFVF_KIND_CAMERA && kind != CFVF_KIND_SCREEN {
        return Err(format!("Invalid CFVF kind: {kind}"));
    }
    let format = packet[5];
    let id_len = u16::from_le_bytes([packet[6], packet[7]]) as usize;
    if id_len == 0 || id_len > CFVF_MAX_IDENTITY_LEN {
        return Err(format!("Invalid CFVF identity length: {id_len}"));
    }
    let width = u16::from_le_bytes([packet[8], packet[9]]);
    let height = u16::from_le_bytes([packet[10], packet[11]]);
    let (w, h) = validate_video_dimensions(width as u32, height as u32)?;
    let pixel_len = match format {
        CFVF_FORMAT_RGBA8888 => (w as usize)
            .checked_mul(h as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| "CFVF pixel size overflow".to_string())?,
        CFVF_FORMAT_I420 => (w as usize)
            .checked_mul(h as usize)
            .and_then(|n| n.checked_mul(3))
            .map(|n| n / 2)
            .ok_or_else(|| "CFVF pixel size overflow".to_string())?,
        _ => return Err(format!("Unsupported CFVF format: {format}")),
    };
    let pixel_start = CFVF_HEADER_LEN + id_len;
    let expected_total = pixel_start
        .checked_add(pixel_len)
        .ok_or_else(|| "CFVF total size overflow".to_string())?;
    if packet.len() != expected_total {
        return Err(format!(
            "CFVF length mismatch: got {}, expected {expected_total}",
            packet.len()
        ));
    }
    let identity = std::str::from_utf8(&packet[CFVF_HEADER_LEN..pixel_start])
        .map_err(|_| "CFVF identity is not valid UTF-8".to_string())?
        .to_string();
    Ok((
        kind,
        format,
        identity,
        width,
        height,
        packet[pixel_start..].to_vec(),
    ))
}

#[allow(dead_code)]
pub fn decode_cfvf_frame(packet: &[u8]) -> Result<(u8, String, u16, u16, Vec<u8>), String> {
    let (kind, format, identity, width, height, payload) = decode_cfvf_packet(packet)?;
    if format != CFVF_FORMAT_RGBA8888 {
        return Err(format!("Unsupported CFVF format for RGBA decoder: {format}"));
    }
    Ok((kind, identity, width, height, payload))
}

pub fn should_subscribe_native_camera(
    visible_cameras: &Option<HashSet<String>>,
    identity: &str,
) -> bool {
    match visible_cameras {
        None => true,
        Some(set) => set.contains(identity),
    }
}

/// Converts HTML5 Canvas RGBA (`[R, G, B, A]` byte order, which is libyuv `ABGR` on little-endian)
/// into a tightly-packed `I420Buffer`.
pub fn rgba_to_i420_buffer(rgba: &[u8], width: u32, height: u32) -> Result<I420Buffer, String> {
    let (w, h) = validate_video_dimensions(width, height)?;
    let expected = (w as usize)
        .checked_mul(h as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| "RGBA buffer size overflow".to_string())?;
    if rgba.len() != expected {
        return Err(format!(
            "RGBA buffer length mismatch: got {}, expected {expected}",
            rgba.len()
        ));
    }
    let mut buf = I420Buffer::new(w, h);
    let (stride_y, stride_u, stride_v) = buf.strides();
    let (dst_y, dst_u, dst_v) = buf.data_mut();
    yuv_helper::abgr_to_i420(
        rgba,
        w * 4,
        dst_y,
        stride_y,
        dst_u,
        stride_u,
        dst_v,
        stride_v,
        w as i32,
        h as i32,
    );
    Ok(buf)
}

/// Converts an `I420Buffer` into HTML5 Canvas RGBA (`[R, G, B, A]` byte order, libyuv `ABGR` on little-endian).
pub fn i420_buffer_to_rgba(i420: &I420Buffer) -> Vec<u8> {
    let w = i420.width();
    let h = i420.height();
    let (stride_y, stride_u, stride_v) = i420.strides();
    let (src_y, src_u, src_v) = i420.data();
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    yuv_helper::i420_to_abgr(
        src_y,
        stride_y,
        src_u,
        stride_u,
        src_v,
        stride_v,
        &mut rgba,
        w * 4,
        w as i32,
        h as i32,
    );
    rgba
}

// ---------------------------------------------------------------------------
// Hardware Video Encoder Negotiation & Direct DesktopCapturer (Wave 32.3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct NativeVideoPublishPlan {
    pub video_codec: VideoCodec,
    pub video_encoder: VideoEncoderBackend,
    pub simulcast: bool,
    pub fec: FecProtection,
    pub degradation_preference: DegradationPreference,
    pub max_bitrate: u64,
    pub max_framerate: f64,
}

pub fn probe_hardware_video_encoders() -> Vec<String> {
    let mut out = Vec::new();
    for backend in VideoEncoderBackend::list_available() {
        let name = match backend {
            VideoEncoderBackend::Nvenc => "nvenc",
            VideoEncoderBackend::Vaapi => "vaapi",
            VideoEncoderBackend::VideoToolbox => "videotoolbox",
            VideoEncoderBackend::Hardware => "hardware",
            VideoEncoderBackend::Auto
            | VideoEncoderBackend::Software
            | VideoEncoderBackend::PreEncoded
            | _ => continue,
        };
        if !out.iter().any(|existing: &String| existing == name) {
            out.push(name.to_string());
        }
    }
    out
}

pub fn select_native_video_publish_config(
    is_screen: bool,
    max_bitrate: Option<u64>,
    max_framerate: Option<f64>,
    content_hint: Option<&str>,
    available_backends: &[VideoEncoderBackend],
) -> NativeVideoPublishPlan {
    let has_hw = available_backends.iter().any(|b| {
        matches!(
            b,
            VideoEncoderBackend::Hardware
                | VideoEncoderBackend::Nvenc
                | VideoEncoderBackend::Vaapi
                | VideoEncoderBackend::VideoToolbox
        )
    });
    let (video_codec, video_encoder) = if has_hw {
        (VideoCodec::H264, VideoEncoderBackend::Hardware)
    } else {
        (VideoCodec::VP8, VideoEncoderBackend::Auto)
    };
    let default_fps = if is_screen { 30.0 } else { 24.0 };
    let fps = max_framerate.unwrap_or(default_fps).clamp(5.0, 60.0);
    let default_bitrate = if is_screen {
        if fps >= 45.0 {
            4_500_000
        } else {
            2_500_000
        }
    } else {
        1_200_000
    };
    let bitrate = max_bitrate
        .unwrap_or(default_bitrate)
        .clamp(100_000, 8_000_000);
    let hint_is_motion = content_hint
        .map(|h| h.trim().eq_ignore_ascii_case("motion"))
        .unwrap_or(false);
    let (simulcast, fec, degradation_preference) = if is_screen {
        let deg = if hint_is_motion || fps >= 45.0 {
            DegradationPreference::MaintainFramerate
        } else {
            DegradationPreference::MaintainResolution
        };
        (false, FecProtection::adaptive(), deg)
    } else {
        (
            true,
            FecProtection::DISABLED,
            DegradationPreference::MaintainFramerate,
        )
    };
    NativeVideoPublishPlan {
        video_codec,
        video_encoder,
        simulcast,
        fec,
        degradation_preference,
        max_bitrate: bitrate,
        max_framerate: fps,
    }
}

/// Converts a WebRTC `DesktopFrame` BGRA little-endian buffer (= libyuv `ARGB`)
/// into a tightly-packed `I420Buffer`, cropping odd trailing pixels and scaling
/// down when larger than `max_w x max_h`.
pub fn bgra_desktop_frame_to_i420(
    bgra: &[u8],
    stride: u32,
    src_w: u32,
    src_h: u32,
    max_w: u32,
    max_h: u32,
) -> Result<I420Buffer, String> {
    if src_w < 2 || src_h < 2 {
        return Err(format!("Desktop frame too small: {src_w}x{src_h}"));
    }
    let w = src_w & !1;
    let h = src_h & !1;
    let row_min_bytes = (w as usize)
        .checked_mul(4)
        .ok_or_else(|| "Desktop frame width overflow".to_string())?;
    if (stride as usize) < row_min_bytes {
        return Err(format!(
            "Desktop frame stride {stride} smaller than row bytes {row_min_bytes}"
        ));
    }
    let required = (stride as usize)
        .checked_mul((h as usize).saturating_sub(1))
        .and_then(|n| n.checked_add(row_min_bytes))
        .ok_or_else(|| "Desktop frame size overflow".to_string())?;
    if bgra.len() < required {
        return Err(format!(
            "Desktop frame buffer too short: got {}, need at least {required}",
            bgra.len()
        ));
    }

    let mut i420 = I420Buffer::new(w, h);
    let (stride_y, stride_u, stride_v) = i420.strides();
    let (dst_y, dst_u, dst_v) = i420.data_mut();
    yuv_helper::argb_to_i420(
        bgra,
        stride,
        dst_y,
        stride_y,
        dst_u,
        stride_u,
        dst_v,
        stride_v,
        w as i32,
        h as i32,
    );

    let clamped_max_w = max_w.clamp(2, CFVF_MAX_WIDTH) & !1;
    let clamped_max_h = max_h.clamp(2, CFVF_MAX_HEIGHT) & !1;
    let (dst_w, dst_h) = compute_scaled_even_dims(w, h, clamped_max_w, clamped_max_h);
    if dst_w != w || dst_h != h {
        i420 = i420.scale(dst_w as i32, dst_h as i32);
    }
    Ok(i420)
}

pub fn list_native_desktop_sources() -> Vec<NativeDesktopSourceDto> {
    let mut out = Vec::new();
    for (source_type, kind) in [
        (DesktopCaptureSourceType::Screen, "screen"),
        (DesktopCaptureSourceType::Window, "window"),
    ] {
        let mut opts = DesktopCapturerOptions::new(source_type);
        opts.set_include_cursor(true);
        if let Some(capturer) = DesktopCapturer::new(opts) {
            for src in capturer.get_source_list() {
                if out.len() >= 64 {
                    break;
                }
                let title = src.title().trim().to_string();
                out.push(NativeDesktopSourceDto {
                    id: format!("{kind}:{}", src.id()),
                    kind: kind.to_string(),
                    title: if title.is_empty() {
                        format!("{} {}", if kind == "screen" { "Display" } else { "Window" }, src.id())
                    } else {
                        title
                    },
                    display_id: src.display_id(),
                });
            }
        }
        if out.len() >= 64 {
            break;
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if out.is_empty() {
        out.push(NativeDesktopSourceDto {
            id: "system-picker".to_string(),
            kind: "screen".to_string(),
            title: "System Screen Picker".to_string(),
            display_id: -1,
        });
    }
    out
}

fn create_desktop_capturer_and_source(
    source_id: Option<&str>,
) -> Result<(DesktopCapturer, Option<CaptureSource>), String> {
    let trimmed = source_id
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "system-picker");

    if let Some(id_str) = trimmed {
        let (source_type, raw_id) = if let Some(rest) = id_str.strip_prefix("window:") {
            (DesktopCaptureSourceType::Window, rest)
        } else if let Some(rest) = id_str.strip_prefix("screen:") {
            (DesktopCaptureSourceType::Screen, rest)
        } else {
            (DesktopCaptureSourceType::Screen, id_str)
        };
        let target_id: u64 = raw_id
            .parse()
            .map_err(|_| format!("Invalid desktop source id: {id_str}"))?;
        let mut opts = DesktopCapturerOptions::new(source_type);
        opts.set_include_cursor(true);
        let capturer = DesktopCapturer::new(opts)
            .ok_or_else(|| "Native OS desktop capturer is unavailable".to_string())?;
        let selected = capturer
            .get_source_list()
            .into_iter()
            .find(|s| s.id() == target_id);
        let Some(src) = selected else {
            return Err(format!("Desktop capture source not found: {id_str}"));
        };
        return Ok((capturer, Some(src)));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let mut generic_opts = DesktopCapturerOptions::new(DesktopCaptureSourceType::Generic);
        generic_opts.set_include_cursor(true);
        if let Some(capturer) = DesktopCapturer::new(generic_opts) {
            return Ok((capturer, None));
        }
    }

    let mut screen_opts = DesktopCapturerOptions::new(DesktopCaptureSourceType::Screen);
    screen_opts.set_include_cursor(true);
    let capturer = DesktopCapturer::new(screen_opts)
        .ok_or_else(|| "Native OS desktop capturer is unavailable".to_string())?;
    let first = capturer.get_source_list().into_iter().next();
    Ok((capturer, first))
}

struct NativeScreenCaptureThread {
    stop_flag: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl NativeScreenCaptureThread {
    fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for NativeScreenCaptureThread {
    fn drop(&mut self) {
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// Active Session
// ---------------------------------------------------------------------------

struct PublishedNativeVideo {
    source: NativeVideoSource,
    sid: TrackSid,
}

struct PublishedNativeScreenAudio {
    sid: TrackSid,
    stop_flag: Arc<AtomicBool>,
    task: JoinHandle<()>,
    capture: Mutex<Option<crate::media::NativePcmLoopbackHandle>>,
}

impl PublishedNativeScreenAudio {
    fn abort_io(&self) {
        self.stop_flag.store(true, Ordering::Release);
        self.task.abort();
        if let Ok(mut g) = self.capture.lock() {
            if let Some(h) = g.take() {
                h.stop();
            }
        }
    }
}

pub struct ActiveNativeAudioSession {
    room: Arc<Room>,
    key_provider: KeyProvider,
    local_audio_track: LocalAudioTrack,
    local_cam: Arc<Mutex<Option<PublishedNativeVideo>>>,
    local_screen: Arc<Mutex<Option<PublishedNativeVideo>>>,
    local_screen_audio: Arc<Mutex<Option<PublishedNativeScreenAudio>>>,
    local_screen_capturer: Arc<Mutex<Option<NativeScreenCaptureThread>>>,
    on_video_frame: Option<Channel<InvokeResponseBody>>,
    local_identity: String,
    visible_cameras: Arc<Mutex<Option<HashSet<String>>>>,
    apm: Arc<Mutex<ApmState>>,
    mixer_cmds: Arc<MixerCommandQueue>,
    audio_io: Mutex<Option<AudioIoThread>>,
    shutdown: Arc<AtomicBool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    reader_tasks: Arc<Mutex<HashMap<String, JoinHandle<()>>>>,
    video_reader_tasks: Arc<Mutex<HashMap<(String, u8), JoinHandle<()>>>>,
    started_at: Instant,
    closed: AtomicBool,
    session_id: String,
}

impl ActiveNativeAudioSession {
    fn video_slot(&self, kind: &str) -> Result<&Arc<Mutex<Option<PublishedNativeVideo>>>, String> {
        match kind {
            "camera" => Ok(&self.local_cam),
            "screen" => Ok(&self.local_screen),
            _ => Err(format!("Unsupported video kind: {kind}")),
        }
    }

    pub async fn start_video_track(
        &self,
        kind: &str,
        width: u32,
        height: u32,
        max_bitrate: Option<u64>,
        max_framerate: Option<f64>,
        content_hint: Option<&str>,
    ) -> Result<(), String> {
        let is_screen = match kind {
            "camera" => false,
            "screen" => true,
            _ => return Err(format!("Unsupported video kind: {kind}")),
        };
        let w = width.clamp(2, CFVF_MAX_WIDTH) & !1;
        let h = height.clamp(2, CFVF_MAX_HEIGHT) & !1;
        let slot = self.video_slot(kind)?;

        // Drop any previous video publication outside the mutex guard before awaiting.
        let prev = {
            let mut guard = slot
                .lock()
                .map_err(|_| "Native video slot lock poisoned".to_string())?;
            guard.take()
        };
        if let Some(old) = prev {
            let _ = self.room.local_participant().unpublish_track(&old.sid).await;
        }

        let source = NativeVideoSource::new(VideoResolution { width: w, height: h }, is_screen);
        let track_name = if is_screen { "screen_share" } else { "camera" };
        let track =
            LocalVideoTrack::create_video_track(track_name, RtcVideoSource::Native(source.clone()));
        let available_backends: Vec<VideoEncoderBackend> =
            VideoEncoderBackend::list_available().into_iter().collect();
        let plan = select_native_video_publish_config(
            is_screen,
            max_bitrate,
            max_framerate,
            content_hint,
            &available_backends,
        );
        let options = TrackPublishOptions {
            source: if is_screen {
                TrackSource::Screenshare
            } else {
                TrackSource::Camera
            },
            video_codec: plan.video_codec,
            video_encoder: plan.video_encoder,
            simulcast: plan.simulcast,
            fec: plan.fec,
            red: false, // RED is incompatible with SFrame E2EE
            video_encoding: Some(VideoEncoding {
                max_bitrate: plan.max_bitrate,
                max_framerate: plan.max_framerate,
            }),
            degradation_preference: Some(plan.degradation_preference),
            ..Default::default()
        };
        let publication = self
            .room
            .local_participant()
            .publish_track(LocalTrack::Video(track), options)
            .await
            .map_err(|e| format!("Failed to publish encrypted {kind} track: {e}"))?;
        let mut guard = slot
            .lock()
            .map_err(|_| "Native video slot lock poisoned".to_string())?;
        *guard = Some(PublishedNativeVideo {
            source,
            sid: publication.sid(),
        });
        Ok(())
    }

    pub async fn start_direct_screen_capture(
        &self,
        source_id: Option<String>,
        preset: Option<&str>,
        content_hint: Option<&str>,
    ) -> Result<NativeScreenStartResultDto, String> {
        let _ = self.stop_direct_screen_capture().await;

        let (max_w, max_h, fps, bitrate) = match preset.map(str::trim) {
            Some("1080p60") => (1920u32, 1080u32, 60.0f64, 4_500_000u64),
            _ => (1280u32, 720u32, 30.0f64, 2_500_000u64),
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let (init_tx, init_rx) = std_mpsc::channel::<Result<(), String>>();
        let (source_tx, source_rx) = std_mpsc::channel::<NativeVideoSource>();
        let thread_stop = Arc::clone(&stop_flag);
        let thread_shutdown = Arc::clone(&self.shutdown);
        let preview_channel = self.on_video_frame.clone();
        let preview_identity = self.local_identity.clone();
        let started_at = self.started_at;

        let join = std::thread::Builder::new()
            .name("campfire-screen-cap".into())
            .spawn(move || {
                let (mut capturer, selected_source) =
                    match create_desktop_capturer_and_source(source_id.as_deref()) {
                        Ok(pair) => pair,
                        Err(e) => {
                            let _ = init_tx.send(Err(e));
                            return;
                        }
                    };
                let _ = init_tx.send(Ok(()));

                let Ok(video_source) = source_rx.recv_timeout(Duration::from_secs(10)) else {
                    return;
                };

                let frame_interval = Duration::from_secs_f64(1.0 / fps.max(5.0));
                let preview_interval = Duration::from_millis(66); // <= 15 fps local preview
                let last_preview = Arc::new(Mutex::new(Instant::now() - preview_interval));
                let cb_source = video_source.clone();
                let cb_preview = preview_channel;
                let cb_identity = preview_identity;
                let cb_last_preview = Arc::clone(&last_preview);
                let cb_permanent_err = Arc::new(AtomicBool::new(false));
                let cb_err_flag = Arc::clone(&cb_permanent_err);

                capturer.start_capture(selected_source, move |res: Result<DesktopFrame, CaptureError>| {
                    match res {
                        Ok(frame) => {
                            let sw = frame.width();
                            let sh = frame.height();
                            if sw < 2 || sh < 2 {
                                return;
                            }
                            let Ok(mut i420) = bgra_desktop_frame_to_i420(
                                frame.data(),
                                frame.stride(),
                                sw as u32,
                                sh as u32,
                                max_w,
                                max_h,
                            ) else {
                                return;
                            };
                            let preview_packet = if let Some(ref ch) = cb_preview {
                                let should_emit = cb_last_preview
                                    .lock()
                                    .map(|mut t| {
                                        if t.elapsed() >= preview_interval {
                                            *t = Instant::now();
                                            true
                                        } else {
                                            false
                                        }
                                    })
                                    .unwrap_or(false);
                                if should_emit {
                                    let (pw, ph) = compute_scaled_even_dims(
                                        i420.width(),
                                        i420.height(),
                                        960,
                                        540,
                                    );
                                    let yuv = if pw != i420.width() || ph != i420.height() {
                                        let scaled = i420.scale(pw as i32, ph as i32);
                                        pack_i420_planes(&scaled)
                                    } else {
                                        pack_i420_planes(&i420)
                                    };
                                    encode_cfvf_i420_frame(
                                        CFVF_KIND_SCREEN,
                                        &cb_identity,
                                        pw as u16,
                                        ph as u16,
                                        &yuv,
                                    )
                                    .ok()
                                    .map(|pkt| (ch, pkt))
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            let timestamp_us = started_at.elapsed().as_micros() as i64;
                            let _ = cb_source.capture_frame(&VideoFrame {
                                rotation: VideoRotation::VideoRotation0,
                                timestamp_us,
                                frame_metadata: None,
                                buffer: i420,
                            });
                            if let Some((ch, packet)) = preview_packet {
                                let _ = ch.send(InvokeResponseBody::Raw(packet));
                            }
                        }
                        Err(CaptureError::Permanent) => {
                            cb_err_flag.store(true, Ordering::Release);
                        }
                        Err(CaptureError::Temporary) => {}
                    }
                });

                while !thread_stop.load(Ordering::Acquire)
                    && !thread_shutdown.load(Ordering::Acquire)
                    && !cb_permanent_err.load(Ordering::Acquire)
                {
                    let tick_start = Instant::now();
                    capturer.capture_frame();
                    let elapsed = tick_start.elapsed();
                    if elapsed < frame_interval {
                        std::thread::sleep(frame_interval - elapsed);
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn native screen capture thread: {e}"))?;

        match init_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                stop_flag.store(true, Ordering::Release);
                let _ = join.join();
                return Err(e);
            }
            Err(_) => {
                stop_flag.store(true, Ordering::Release);
                return Err("Native screen capturer initialization timed out".to_string());
            }
        }

        if let Err(e) = self
            .start_video_track("screen", max_w, max_h, Some(bitrate), Some(fps), content_hint)
            .await
        {
            stop_flag.store(true, Ordering::Release);
            drop(source_tx);
            let _ = join.join();
            return Err(e);
        }

        let source_opt = self
            .local_screen
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|e| e.source.clone()));
        let Some(video_source) = source_opt else {
            stop_flag.store(true, Ordering::Release);
            drop(source_tx);
            let _ = join.join();
            return Err("Published native screen video source missing".to_string());
        };
        let _ = source_tx.send(video_source);

        if let Ok(mut guard) = self.local_screen_capturer.lock() {
            *guard = Some(NativeScreenCaptureThread {
                stop_flag,
                join: Some(join),
            });
        }

        Ok(NativeScreenStartResultDto {
            started: true,
            width: max_w,
            height: max_h,
        })
    }

    pub async fn stop_direct_screen_capture(&self) -> Result<(), String> {
        let cap = self
            .local_screen_capturer
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some(mut handle) = cap {
            tokio::task::spawn_blocking(move || handle.stop())
                .await
                .map_err(|e| format!("Failed joining screen capture thread: {e}"))?;
        }
        self.stop_video_track("screen").await
    }

    pub fn push_video_frame(
        &self,
        kind: &str,
        width: u32,
        height: u32,
        rgba: &[u8],
    ) -> Result<(), String> {
        let slot = self.video_slot(kind)?;
        let source = {
            let guard = slot
                .lock()
                .map_err(|_| "Native video slot lock poisoned".to_string())?;
            guard.as_ref().map(|entry| entry.source.clone())
        };
        let Some(source) = source else {
            // Tolerate late in-flight frames after stop.
            return Ok(());
        };
        let buffer = rgba_to_i420_buffer(rgba, width, height)?;
        let timestamp_us = self.started_at.elapsed().as_micros() as i64;
        let _ = source.capture_frame(&VideoFrame {
            rotation: VideoRotation::VideoRotation0,
            timestamp_us,
            frame_metadata: None,
            buffer,
        });
        Ok(())
    }

    pub async fn stop_video_track(&self, kind: &str) -> Result<(), String> {
        let slot = self.video_slot(kind)?;
        let prev = {
            let mut guard = slot
                .lock()
                .map_err(|_| "Native video slot lock poisoned".to_string())?;
            guard.take()
        };
        if let Some(old) = prev {
            let _ = self.room.local_participant().unpublish_track(&old.sid).await;
        }
        if kind == "screen" {
            let cap = self
                .local_screen_capturer
                .lock()
                .ok()
                .and_then(|mut g| g.take());
            if let Some(mut handle) = cap {
                let _ = tokio::task::spawn_blocking(move || handle.stop()).await;
            }
            let _ = self.stop_screen_audio_track().await;
        }
        Ok(())
    }

    pub async fn start_screen_audio_track(&self, target_id: Option<String>) -> Result<bool, String> {
        self.stop_screen_audio_track().await?;

        let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<i16>>(16);
        let capture = crate::media::start_native_stereo_app_audio_capture(target_id, frame_tx)?;

        let source = NativeAudioSource::new(
            AudioSourceOptions {
                echo_cancellation: false,
                noise_suppression: false,
                auto_gain_control: false,
            },
            CANONICAL_SAMPLE_RATE,
            2,
            0, // Zero-buffer 10 ms fast path
        );
        let track = LocalAudioTrack::create_audio_track(
            "screen_share_audio",
            RtcAudioSource::Native(source.clone()),
        );
        let publish_opts = TrackPublishOptions {
            source: TrackSource::ScreenshareAudio,
            dtx: false,
            red: false, // RED is incompatible with SFrame E2EE
            audio_encoding: Some(AudioEncoding {
                max_bitrate: 128_000,
            }),
            ..Default::default()
        };
        let publication = match self
            .room
            .local_participant()
            .publish_track(LocalTrack::Audio(track), publish_opts)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                capture.stop();
                return Err(format!("Failed to publish encrypted screen audio track: {e}"));
            }
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let task_stop = Arc::clone(&stop_flag);
        let task_shutdown = Arc::clone(&self.shutdown);
        let task = tokio::spawn(async move {
            while !task_stop.load(Ordering::Acquire) && !task_shutdown.load(Ordering::Acquire) {
                let Some(pcm) = frame_rx.recv().await else {
                    break;
                };
                if pcm.len() != 960 {
                    continue;
                }
                let frame = AudioFrame {
                    data: Cow::Borrowed(&pcm),
                    sample_rate: CANONICAL_SAMPLE_RATE,
                    num_channels: 2,
                    samples_per_channel: 480,
                };
                let _ = source.capture_frame(&frame).await;
            }
        });

        let mut guard = self
            .local_screen_audio
            .lock()
            .map_err(|_| "Native screen audio slot lock poisoned".to_string())?;
        *guard = Some(PublishedNativeScreenAudio {
            sid: publication.sid(),
            stop_flag,
            task,
            capture: Mutex::new(Some(capture)),
        });
        Ok(true)
    }

    pub async fn stop_screen_audio_track(&self) -> Result<(), String> {
        let prev = {
            let mut guard = self
                .local_screen_audio
                .lock()
                .map_err(|_| "Native screen audio slot lock poisoned".to_string())?;
            guard.take()
        };
        if let Some(old) = prev {
            old.abort_io();
            let _ = self.room.local_participant().unpublish_track(&old.sid).await;
        }
        Ok(())
    }

    pub fn sync_visible_cameras(&self, identities: Option<Vec<String>>) -> Result<(), String> {
        let next: Option<HashSet<String>> = identities.map(|ids| {
            ids.into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s.len() <= 256)
                .collect()
        });
        {
            let mut guard = self
                .visible_cameras
                .lock()
                .map_err(|_| "Visible cameras lock poisoned".to_string())?;
            *guard = next.clone();
        }
        for (_, rp) in self.room.remote_participants() {
            let pid = rp.identity().to_string();
            let should_sub = should_subscribe_native_camera(&next, &pid);
            for (_, pub_) in rp.track_publications() {
                if pub_.kind() == TrackKind::Video && pub_.source() != TrackSource::Screenshare {
                    pub_.set_subscribed(should_sub);
                }
            }
        }
        Ok(())
    }

    pub fn set_video_subscription(
        &self,
        participant_id: &str,
        kind: &str,
        subscribed: bool,
    ) -> Result<(), String> {
        if kind != "camera" && kind != "screen" {
            return Err(format!("Unsupported video kind: {kind}"));
        }
        for (_, rp) in self.room.remote_participants() {
            if rp.identity().as_str() != participant_id {
                continue;
            }
            for (_, pub_) in rp.track_publications() {
                if kind == "camera" {
                    if pub_.kind() == TrackKind::Video && pub_.source() != TrackSource::Screenshare {
                        pub_.set_subscribed(subscribed);
                    }
                } else if pub_.source() == TrackSource::Screenshare
                    || pub_.source() == TrackSource::ScreenshareAudio
                {
                    pub_.set_subscribed(subscribed);
                }
            }
        }
        Ok(())
    }

    pub fn set_mic_enabled(&self, enabled: bool) {
        if enabled {
            self.local_audio_track.unmute();
        } else {
            self.local_audio_track.mute();
        }
    }

    pub fn update_sframe_key(&self, mek: &[u8; 32]) -> Result<(), String> {
        let ok = self.key_provider.set_shared_key(mek.to_vec(), 0);
        if !ok {
            return Err("Failed to update LiveKit SFrame shared key".into());
        }
        Ok(())
    }

    pub fn set_processing(&self, config: AudioProcessingConfig) -> Result<(), String> {
        let mut apm = self
            .apm
            .lock()
            .map_err(|_| "APM lock poisoned".to_string())?;
        apm.reconfigure(config);
        Ok(())
    }

    pub fn set_participant_gain(&self, participant_id: &str, gain: f32, muted: bool) {
        self.mixer_cmds.push(MixerCommand::SetGain {
            participant_id: participant_id.to_string(),
            gain,
            muted,
        });
    }

    pub fn set_deafened(&self, deafened: bool) {
        self.mixer_cmds.push(MixerCommand::SetDeafened { deafened });
    }

    pub fn set_input_device(&self, device: Option<String>) -> Result<Option<String>, String> {
        let guard = self
            .audio_io
            .lock()
            .map_err(|_| "Audio I/O lock poisoned".to_string())?;
        let Some(io) = guard.as_ref() else {
            return Err("Audio I/O is not active".into());
        };
        io.set_input_device(device)
    }

    pub fn set_output_device(&self, device: Option<String>) -> Result<Option<String>, String> {
        let guard = self
            .audio_io
            .lock()
            .map_err(|_| "Audio I/O lock poisoned".to_string())?;
        let Some(io) = guard.as_ref() else {
            return Err("Audio I/O is not active".into());
        };
        io.set_output_device(device)
    }

    pub fn abort_local_io(&self) {
        self.shutdown.store(true, Ordering::Release);
        if let Ok(mut tasks) = self.tasks.lock() {
            for h in tasks.drain(..) {
                h.abort();
            }
        }
        if let Ok(mut readers) = self.reader_tasks.lock() {
            for (_, h) in readers.drain() {
                h.abort();
            }
        }
        if let Ok(mut vreaders) = self.video_reader_tasks.lock() {
            for (_, h) in vreaders.drain() {
                h.abort();
            }
        }
        if let Ok(mut cam) = self.local_cam.lock() {
            cam.take();
        }
        if let Ok(mut screen_cap) = self.local_screen_capturer.lock() {
            if let Some(mut handle) = screen_cap.take() {
                handle.stop();
            }
        }
        if let Ok(mut screen) = self.local_screen.lock() {
            screen.take();
        }
        if let Ok(mut screen_audio) = self.local_screen_audio.lock() {
            if let Some(old) = screen_audio.take() {
                old.abort_io();
            }
        }
        if let Ok(mut io) = self.audio_io.lock() {
            if let Some(mut thread) = io.take() {
                thread.shutdown();
            }
        }
        self.mixer_cmds.push(MixerCommand::Clear);
    }

    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.abort_local_io();
        // Overwrite shared key slot with zeros before tearing down room.
        let _ = self.key_provider.set_shared_key(vec![0u8; 32], 0);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.room.close()).await;
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }
}

fn build_participant_snapshot(
    room: &Room,
    active_speakers: &HashSet<String>,
    local_muted: bool,
) -> Vec<NativeAudioParticipantDto> {
    let mut out = Vec::new();
    let local = room.local_participant();
    let local_id = local.identity().to_string();
    let local_name = {
        let n = local.name();
        if n.is_empty() {
            local_id.clone()
        } else {
            n
        }
    };
    let mut local_has_video = false;
    let mut local_has_screen = false;
    for (_, pub_) in local.track_publications() {
        match pub_.source() {
            TrackSource::Camera => local_has_video = true,
            TrackSource::Screenshare => local_has_screen = true,
            _ => {
                if pub_.kind() == TrackKind::Video {
                    local_has_video = true;
                }
            }
        }
    }
    out.push(NativeAudioParticipantDto {
        speaking: active_speakers.contains(&local_id),
        identity: local_id,
        name: local_name,
        is_local: true,
        muted: local_muted,
        has_video: local_has_video,
        has_screen_share: local_has_screen,
    });

    for (_, rp) in room.remote_participants().into_iter().take(MAX_PARTICIPANTS_TRACKED) {
        let identity = rp.identity().to_string();
        let name = {
            let n = rp.name();
            if n.is_empty() {
                identity.clone()
            } else {
                n
            }
        };
        let mut muted = false;
        let mut has_mic = false;
        let mut has_video = false;
        let mut has_screen_share = false;
        for (_, pub_) in rp.track_publications() {
            match pub_.source() {
                TrackSource::Microphone => {
                    has_mic = true;
                    muted = pub_.is_muted();
                }
                TrackSource::Camera => has_video = true,
                TrackSource::Screenshare => has_screen_share = true,
                _ => {
                    if pub_.kind() == TrackKind::Video {
                        has_video = true;
                    }
                }
            }
        }
        out.push(NativeAudioParticipantDto {
            speaking: active_speakers.contains(&identity),
            identity,
            name,
            is_local: false,
            muted: if has_mic { muted } else { true },
            has_video,
            has_screen_share,
        });
    }
    out
}

fn spawn_remote_audio_reader(
    mut peer_tx: SpscProducer,
    track: RemoteTrack,
    shutdown: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let RemoteTrack::Audio(audio_track) = track else {
        return None;
    };
    let handle = tokio::spawn(async move {
        // Decode as canonical 48 kHz interleaved stereo so stereo screen audio and
        // high-fidelity music tracks preserve left/right separation.
        let mut stream = NativeAudioStream::new(
            audio_track.rtc_track(),
            CANONICAL_SAMPLE_RATE as i32,
            2,
        );
        let mut f32_scratch = Vec::<f32>::with_capacity(CANONICAL_FRAME_SAMPLES * 4);
        while !shutdown.load(Ordering::Acquire) {
            let Some(frame) = stream.next().await else {
                break;
            };
            if frame.data.is_empty() {
                continue;
            }
            f32_scratch.clear();
            if frame.num_channels == 1 {
                for &s in frame.data.iter() {
                    let v = i16_to_f32(s);
                    f32_scratch.push(v);
                    f32_scratch.push(v);
                }
            } else {
                for &s in frame.data.iter() {
                    f32_scratch.push(i16_to_f32(s));
                }
            }
            let _ = peer_tx.push_slice(&f32_scratch);
        }
        stream.close();
    });
    Some(handle)
}

fn spawn_remote_video_reader(
    identity: String,
    kind_byte: u8,
    video_track: RemoteVideoTrack,
    on_video_frame: Channel<InvokeResponseBody>,
    shutdown: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut stream = NativeVideoStream::new(video_track.rtc_track());
        let (min_interval, max_w, max_h) = if kind_byte == CFVF_KIND_SCREEN {
            (Duration::from_millis(16), 1920u32, 1080u32)
        } else {
            (Duration::from_millis(33), 640u32, 360u32)
        };
        let mut last_sent = Instant::now() - min_interval;
        while !shutdown.load(Ordering::Acquire) {
            let Some(frame) = stream.next().await else {
                break;
            };
            if last_sent.elapsed() < min_interval {
                continue;
            }
            let mut i420 = frame.buffer.to_i420();
            let (dst_w, dst_h) =
                compute_scaled_even_dims(i420.width(), i420.height(), max_w, max_h);
            if dst_w != i420.width() || dst_h != i420.height() {
                i420 = i420.scale(dst_w as i32, dst_h as i32);
            }
            let yuv = pack_i420_planes(&i420);
            if let Ok(packet) =
                encode_cfvf_i420_frame(kind_byte, &identity, dst_w as u16, dst_h as u16, &yuv)
            {
                let _ = on_video_frame.send(InvokeResponseBody::Raw(packet));
                last_sent = Instant::now();
            }
        }
        stream.close();
    })
}

pub async fn connect_native_audio_session(
    params: NativeAudioConnectParams,
    ptt_gate: Arc<NativeAudioPttGate>,
    mixer: Arc<Mutex<AudioRoomMixer>>,
    on_event: Channel<NativeAudioEventDto>,
    on_video_frame: Option<Channel<InvokeResponseBody>>,
) -> Result<(Arc<ActiveNativeAudioSession>, NativeAudioConnectResultDto), String> {
    let parsed_url = validate_livekit_url(&params.livekit_url)?;
    let token = validate_livekit_token(&params.token)?;
    if let Some(ref server_url) = params.server_url {
        let trimmed = server_url.trim();
        if !trimmed.is_empty() {
            let _ = validate_safe_origin_pub(trimmed)?;
        }
    }
    let mek: Zeroizing<[u8; 32]> = decode_mek_b64(&params.mek_b64)?;
    let relay_only = params.relay_only.unwrap_or(false);
    let rtc_config = build_rtc_configuration(relay_only, params.relay_ice_servers.as_deref())?;

    let ptt_mode = params.ptt_mode.unwrap_or(false);
    let ptt_delay = params
        .ptt_release_delay_ms
        .unwrap_or(0)
        .min(MAX_PTT_RELEASE_DELAY_MS);
    ptt_gate.configure(ptt_mode, ptt_delay);
    let start_mic = params.start_mic_enabled.unwrap_or(!ptt_mode);
    // In PTT mode keep `muted` false and the LiveKit track unmuted so the lock-free
    // NativeAudioPttGate opens capture directly from global hotkeys with zero WebView hop
    // (Opus DTX pauses transmission while PTT is released).
    let hard_muted = if ptt_mode { false } else { !start_mic };
    ptt_gate.set_muted(hard_muted);
    ptt_gate.set_deafened(false);
    if let Ok(mut m) = mixer.lock() {
        m.set_deafened(false);
    }

    let profile = params.audio_profile.unwrap_or_default();
    let cap_channels = profile.channels() as usize;
    let frame_samples = CANONICAL_FRAME_SAMPLES * cap_channels;
    let proc_cfg = if profile.bypass_apm() {
        AudioProcessingConfig {
            echo_cancellation: false,
            noise_suppression: false,
            auto_gain_control: false,
        }
    } else {
        AudioProcessingConfig {
            echo_cancellation: params.echo_cancellation.unwrap_or(true),
            noise_suppression: params.noise_suppression.unwrap_or(true),
            auto_gain_control: params.auto_gain_control.unwrap_or(true),
        }
    };

    // Configure LiveKit SFrame E2EE with explicit HKDF matching livekit-client@2.26.3.
    let key_provider = KeyProvider::with_shared_key(campfire_key_provider_options(), mek.to_vec());
    let e2ee_options = E2eeOptions {
        encryption_type: EncryptionType::Gcm,
        key_provider: key_provider.clone(),
    };

    let mut room_options = RoomOptions::default();
    room_options.auto_subscribe = false;
    room_options.adaptive_stream = false;
    room_options.dynacast = false;
    room_options.single_peer_connection = false;
    room_options.encryption = Some(e2ee_options);
    room_options.rtc_config = rtc_config;
    room_options.connect_timeout = CONNECT_TIMEOUT;

    let (room, mut events) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        Room::connect(parsed_url.as_str(), token, room_options),
    )
    .await
    .map_err(|_| "Timed out connecting to LiveKit room".to_string())?
    .map_err(|e| format!("LiveKit connect failed: {e}"))?;

    // Fail-closed SFrame E2EE verification immediately after connect.
    room.e2ee_manager().set_enabled(true);
    if !room.e2ee_manager().enabled() {
        let _ = key_provider.set_shared_key(vec![0u8; 32], 0);
        let _ = room.close().await;
        return Err("Refusing unencrypted audio session: SFrame E2EE could not be enabled".into());
    }

    let room = Arc::new(room);

    // Create native 48 kHz audio source using zero-buffer 10 ms direct fast path.
    let source = NativeAudioSource::new(
        AudioSourceOptions {
            echo_cancellation: false,
            noise_suppression: false,
            auto_gain_control: false,
        },
        CANONICAL_SAMPLE_RATE,
        profile.channels(),
        0,
    );
    let local_audio_track =
        LocalAudioTrack::create_audio_track("microphone", RtcAudioSource::Native(source.clone()));
    if hard_muted {
        local_audio_track.mute();
    }

    let publish_opts = TrackPublishOptions {
        source: TrackSource::Microphone,
        dtx: profile.dtx(),
        red: false, // RED is incompatible with SFrame E2EE!
        audio_encoding: Some(AudioEncoding {
            max_bitrate: profile.max_bitrate(),
        }),
        ..Default::default()
    };

    if let Err(e) = room
        .local_participant()
        .publish_track(LocalTrack::Audio(local_audio_track.clone()), publish_opts)
        .await
    {
        let _ = key_provider.set_shared_key(vec![0u8; 32], 0);
        let _ = room.close().await;
        return Err(format!("Failed to publish encrypted microphone track: {e}"));
    }

    let visible_cameras: Arc<Mutex<Option<HashSet<String>>>> = Arc::new(Mutex::new(None));

    // Subscribe to existing remote mic audio and (when video channel attached) visible camera tracks.
    // Screen shares and screen-share audio stay opt-in until set_video_subscription("screen", true).
    let init_vis = visible_cameras.lock().ok().and_then(|g| g.clone());
    for (_, rp) in room.remote_participants() {
        let pid = rp.identity().to_string();
        for (_, pub_) in rp.track_publications() {
            if pub_.kind() == TrackKind::Audio && pub_.source() != TrackSource::ScreenshareAudio {
                pub_.set_subscribed(true);
            } else if on_video_frame.is_some()
                && pub_.kind() == TrackKind::Video
                && pub_.source() != TrackSource::Screenshare
                && should_subscribe_native_camera(&init_vis, &pid)
            {
                pub_.set_subscribed(true);
            }
        }
    }

    let mut warnings = Vec::new();
    let shutdown = Arc::new(AtomicBool::new(false));
    let apm = Arc::new(Mutex::new(ApmState::new(proc_cfg)));
    let mixer_cmds = Arc::new(MixerCommandQueue::default());
    let (in_tx, mut in_rx) = spsc_ring(INPUT_RING_CAPACITY_FRAMES * cap_channels);
    let in_notify = Arc::new(Notify::new());
    let (aec_rev_tx, mut aec_rev_rx) = spsc_ring(AEC_REV_RING_CAPACITY);
    let input_hw_latency_us = Arc::new(AtomicU32::new(10_000));
    let output_hw_latency_us = Arc::new(AtomicU32::new(10_000));
    let ring_fill_ms_x10 = Arc::new(AtomicU32::new(200));

    let pull_mixer = Box::new(PullMixerState::new(
        Arc::clone(&mixer_cmds),
        aec_rev_tx,
        Arc::clone(&ring_fill_ms_x10),
        CANONICAL_SAMPLE_RATE,
        2,
    ));

    let (io_thread, in_warn, out_warn) = AudioIoThread::spawn(
        params.input_device.clone(),
        params.output_device.clone(),
        profile,
        in_tx,
        Arc::clone(&in_notify),
        pull_mixer,
        Arc::clone(&input_hw_latency_us),
        Arc::clone(&output_hw_latency_us),
        on_event.clone(),
    );
    let mut mic_enabled = start_mic;
    if let Some(w) = in_warn {
        if w.contains("No audio input") || w.contains("Failed to") {
            mic_enabled = false;
            ptt_gate.set_muted(true);
            local_audio_track.mute();
        }
        warnings.push(w);
    }
    if let Some(w) = out_warn {
        warnings.push(w);
    }

    let local_identity = room.local_participant().identity().to_string();
    let local_name = {
        let n = room.local_participant().name();
        if n.is_empty() {
            local_identity.clone()
        } else {
            n
        }
    };

    let reader_tasks: Arc<Mutex<HashMap<String, JoinHandle<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let video_reader_tasks: Arc<Mutex<HashMap<(String, u8), JoinHandle<()>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let local_cam: Arc<Mutex<Option<PublishedNativeVideo>>> = Arc::new(Mutex::new(None));
    let local_screen: Arc<Mutex<Option<PublishedNativeVideo>>> = Arc::new(Mutex::new(None));
    let local_screen_audio: Arc<Mutex<Option<PublishedNativeScreenAudio>>> =
        Arc::new(Mutex::new(None));
    let local_screen_capturer: Arc<Mutex<Option<NativeScreenCaptureThread>>> =
        Arc::new(Mutex::new(None));
    let started_at = Instant::now();

    // Spawn lock-free SPSC capture DSP + dynamic AEC3 reverse/delay + PTT gate task.
    let cap_shutdown = Arc::clone(&shutdown);
    let cap_gate = Arc::clone(&ptt_gate);
    let cap_apm = Arc::clone(&apm);
    let cap_source = source.clone();
    let cap_event = on_event.clone();
    let cap_notify = Arc::clone(&in_notify);
    let cap_in_lat = Arc::clone(&input_hw_latency_us);
    let cap_out_lat = Arc::clone(&output_hw_latency_us);
    let cap_ring_fill = Arc::clone(&ring_fill_ms_x10);
    let bypass_apm = profile.bypass_apm();
    let capture_task = tokio::spawn(async move {
        let mut fallback_dsp = AudioDspProcessor::default();
        let mut delay_tracker = DynamicDelayTracker::default();
        let mut frame_f32 = vec![0.0f32; frame_samples];
        let mut i16_buf = vec![0i16; frame_samples];
        let mut rev_f32 = vec![0.0f32; CANONICAL_FRAME_SAMPLES];
        let mut rev_i16 = vec![0i16; CANONICAL_FRAME_SAMPLES];
        let mut was_open = false;
        let mut was_speaking = false;
        let mut last_speak_emit = Instant::now() - SPEAKING_EMIT_MIN_INTERVAL;

        while !cap_shutdown.load(Ordering::Acquire) {
            if in_rx.len() < frame_samples {
                tokio::select! {
                    _ = cap_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
                continue;
            }
            // Drop stale capture audio if consumer fell behind > 4 frames (40 ms).
            let max_backlog = frame_samples * 4;
            if in_rx.len() > max_backlog {
                in_rx.skip(in_rx.len() - max_backlog);
            }
            while in_rx.len() >= frame_samples && !cap_shutdown.load(Ordering::Acquire) {
                let got = in_rx.pop_slice(&mut frame_f32);
                if got != frame_samples {
                    break;
                }

                // Feed any available far-end mono reverse frames into APM and update dynamic delay.
                if !bypass_apm {
                    let in_ms = cap_in_lat.load(Ordering::Acquire) as f32 / 1_000.0;
                    let out_ms = cap_out_lat.load(Ordering::Acquire) as f32 / 1_000.0;
                    let fill_ms = cap_ring_fill.load(Ordering::Acquire) as f32 / 10.0;
                    let maybe_delay = delay_tracker.update(in_ms + out_ms + fill_ms);
                    while aec_rev_rx.len() >= CANONICAL_FRAME_SAMPLES {
                        let rgot = aec_rev_rx.pop_slice(&mut rev_f32);
                        if rgot != CANONICAL_FRAME_SAMPLES {
                            break;
                        }
                        if let Ok(mut guard) = cap_apm.lock() {
                            if let Some(module) = guard.module.as_mut() {
                                if let Some(delay_ms) = maybe_delay {
                                    let _ = module.set_stream_delay_ms(delay_ms);
                                }
                                f32_frame_to_i16(&rev_f32, &mut rev_i16);
                                let _ = module.process_reverse_stream(
                                    &mut rev_i16,
                                    CANONICAL_SAMPLE_RATE as i32,
                                    1,
                                );
                            }
                        }
                    }
                    if let Some(delay_ms) = maybe_delay {
                        if let Ok(mut guard) = cap_apm.lock() {
                            if let Some(module) = guard.module.as_mut() {
                                let _ = module.set_stream_delay_ms(delay_ms);
                            }
                        }
                    }
                } else {
                    aec_rev_rx.clear();
                }

                let open = cap_gate.is_mic_open();
                if !open {
                    if was_open {
                        i16_buf.fill(0);
                        let silence = AudioFrame {
                            data: Cow::Borrowed(&i16_buf),
                            sample_rate: CANONICAL_SAMPLE_RATE,
                            num_channels: profile.channels(),
                            samples_per_channel: CANONICAL_FRAME_SAMPLES as u32,
                        };
                        let _ = cap_source.capture_frame(&silence).await;
                        was_open = false;
                    }
                    if was_speaking {
                        was_speaking = false;
                        let _ = cap_event.send(NativeAudioEventDto::MicState {
                            enabled: !cap_gate.is_muted(),
                            speaking: false,
                        });
                    }
                    continue;
                }
                was_open = true;

                let speaking = if bypass_apm {
                    f32_frame_to_i16(&frame_f32, &mut i16_buf);
                    let mut sum_sq = 0.0f32;
                    for &s in &frame_f32 {
                        sum_sq += s * s;
                    }
                    let r = (sum_sq / (frame_samples as f32)).sqrt();
                    r >= SPEAKING_RMS_THRESHOLD
                } else {
                    let processed_with_apm = if let Ok(mut guard) = cap_apm.lock() {
                        if let Some(module) = guard.module.as_mut() {
                            f32_frame_to_i16(&frame_f32, &mut i16_buf);
                            module
                                .process_stream(
                                    &mut i16_buf,
                                    CANONICAL_SAMPLE_RATE as i32,
                                    profile.channels() as i32,
                                )
                                .is_ok()
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if processed_with_apm {
                        let mut sum_sq = 0.0f32;
                        for &s in &i16_buf {
                            let f = i16_to_f32(s);
                            sum_sq += f * f;
                        }
                        let r = (sum_sq / (frame_samples as f32)).sqrt();
                        r >= SPEAKING_RMS_THRESHOLD
                    } else {
                        let (_r, vad) = fallback_dsp.process_frame(&mut frame_f32);
                        f32_frame_to_i16(&frame_f32, &mut i16_buf);
                        vad
                    }
                };

                if speaking != was_speaking && last_speak_emit.elapsed() >= SPEAKING_EMIT_MIN_INTERVAL {
                    was_speaking = speaking;
                    last_speak_emit = Instant::now();
                    let _ = cap_event.send(NativeAudioEventDto::MicState {
                        enabled: !cap_gate.is_muted(),
                        speaking,
                    });
                }

                let out_frame = AudioFrame {
                    data: Cow::Borrowed(&i16_buf),
                    sample_rate: CANONICAL_SAMPLE_RATE,
                    num_channels: profile.channels(),
                    samples_per_channel: CANONICAL_FRAME_SAMPLES as u32,
                };
                let _ = cap_source.capture_frame(&out_frame).await;
            }
        }
    });

    // Emit initial snapshot before spawning the event loop.
    let initial_snapshot =
        build_participant_snapshot(&room, &HashSet::new(), ptt_gate.is_muted());
    let _ = on_event.send(NativeAudioEventDto::ParticipantSnapshot {
        participants: initial_snapshot,
    });

    // Spawn Room event task.
    let ev_room = Arc::clone(&room);
    let ev_shutdown = Arc::clone(&shutdown);
    let ev_mixer_cmds = Arc::clone(&mixer_cmds);
    let ev_readers = Arc::clone(&reader_tasks);
    let ev_video_readers = Arc::clone(&video_reader_tasks);
    let ev_video_channel = on_video_frame.clone();
    let ev_visible_cameras = Arc::clone(&visible_cameras);
    let ev_gate = Arc::clone(&ptt_gate);
    let ev_mixer = Arc::clone(&mixer);
    let ev_channel = on_event.clone();
    let event_task = tokio::spawn(async move {
        let mut active_speakers: HashSet<String> = HashSet::new();
        while !ev_shutdown.load(Ordering::Acquire) {
            let Some(ev) = events.recv().await else {
                break;
            };
            match ev {
                RoomEvent::ParticipantConnected(_) => {
                    let snap =
                        build_participant_snapshot(&ev_room, &active_speakers, ev_gate.is_muted());
                    let _ = ev_channel.send(NativeAudioEventDto::ParticipantSnapshot {
                        participants: snap,
                    });
                }
                RoomEvent::ParticipantDisconnected(rp) => {
                    let pid = rp.identity().to_string();
                    let prefix = format!("{pid}:");
                    active_speakers.remove(&pid);
                    if let Ok(mut r) = ev_readers.lock() {
                        let keys: Vec<String> = r
                            .keys()
                            .filter(|k| *k == &pid || k.starts_with(&prefix))
                            .cloned()
                            .collect();
                        for k in keys {
                            if let Some(h) = r.remove(&k) {
                                h.abort();
                            }
                        }
                    }
                    if let Ok(mut vr) = ev_video_readers.lock() {
                        for kind_byte in [CFVF_KIND_CAMERA, CFVF_KIND_SCREEN] {
                            if let Some(h) = vr.remove(&(pid.clone(), kind_byte)) {
                                h.abort();
                            }
                        }
                    }
                    ev_mixer_cmds.push(MixerCommand::RemoveParticipant {
                        participant_id: pid.clone(),
                    });
                    if let Ok(mut m) = ev_mixer.lock() {
                        m.remove_participant(&pid);
                    }
                    let snap =
                        build_participant_snapshot(&ev_room, &active_speakers, ev_gate.is_muted());
                    let _ = ev_channel.send(NativeAudioEventDto::ParticipantSnapshot {
                        participants: snap,
                    });
                }
                RoomEvent::TrackPublished {
                    publication,
                    participant,
                } => {
                    let pid = participant.identity().to_string();
                    if publication.kind() == TrackKind::Audio
                        && publication.source() != TrackSource::ScreenshareAudio
                    {
                        publication.set_subscribed(true);
                    } else if ev_video_channel.is_some()
                        && publication.kind() == TrackKind::Video
                        && publication.source() != TrackSource::Screenshare
                    {
                        let vis = ev_visible_cameras.lock().ok().and_then(|g| g.clone());
                        if should_subscribe_native_camera(&vis, &pid) {
                            publication.set_subscribed(true);
                        }
                    }
                    let snap =
                        build_participant_snapshot(&ev_room, &active_speakers, ev_gate.is_muted());
                    let _ = ev_channel.send(NativeAudioEventDto::ParticipantSnapshot {
                        participants: snap,
                    });
                }
                RoomEvent::TrackUnpublished { .. }
                | RoomEvent::TrackMuted { .. }
                | RoomEvent::TrackUnmuted { .. } => {
                    let snap =
                        build_participant_snapshot(&ev_room, &active_speakers, ev_gate.is_muted());
                    let _ = ev_channel.send(NativeAudioEventDto::ParticipantSnapshot {
                        participants: snap,
                    });
                }
                RoomEvent::TrackSubscribed {
                    track,
                    publication,
                    participant,
                } => {
                    let pid = participant.identity().to_string();
                    match track {
                        RemoteTrack::Audio(_) => {
                            let suffix = if publication.source() == TrackSource::ScreenshareAudio {
                                "screen"
                            } else {
                                "mic"
                            };
                            let buf_key = format!("{pid}:{suffix}");
                            let (peer_tx, peer_rx) =
                                spsc_ring(CANONICAL_FRAME_SAMPLES * 2 * 16);
                            let (gain, muted) = ev_mixer
                                .lock()
                                .ok()
                                .map(|m| m.participant_gain(&pid))
                                .unwrap_or((1.0, false));
                            ev_mixer_cmds.push(MixerCommand::AddPeer {
                                key: buf_key.clone(),
                                participant_id: pid,
                                consumer: peer_rx,
                                gain,
                                muted,
                            });
                            if let Some(handle) =
                                spawn_remote_audio_reader(peer_tx, track, Arc::clone(&ev_shutdown))
                            {
                                if let Ok(mut r) = ev_readers.lock() {
                                    if let Some(old) = r.insert(buf_key, handle) {
                                        old.abort();
                                    }
                                }
                            }
                        }
                        RemoteTrack::Video(video_track) => {
                            if let Some(ref vch) = ev_video_channel {
                                let kind_byte = if publication.source() == TrackSource::Screenshare {
                                    CFVF_KIND_SCREEN
                                } else {
                                    CFVF_KIND_CAMERA
                                };
                                let handle = spawn_remote_video_reader(
                                    pid.clone(),
                                    kind_byte,
                                    video_track,
                                    vch.clone(),
                                    Arc::clone(&ev_shutdown),
                                );
                                if let Ok(mut vr) = ev_video_readers.lock() {
                                    if let Some(old) = vr.insert((pid, kind_byte), handle) {
                                        old.abort();
                                    }
                                }
                            }
                        }
                    }
                    let snap =
                        build_participant_snapshot(&ev_room, &active_speakers, ev_gate.is_muted());
                    let _ = ev_channel.send(NativeAudioEventDto::ParticipantSnapshot {
                        participants: snap,
                    });
                }
                RoomEvent::TrackUnsubscribed {
                    track,
                    publication,
                    participant,
                } => {
                    let pid = participant.identity().to_string();
                    match track {
                        RemoteTrack::Audio(_) => {
                            let suffix = if publication.source() == TrackSource::ScreenshareAudio {
                                "screen"
                            } else {
                                "mic"
                            };
                            let buf_key = format!("{pid}:{suffix}");
                            if let Ok(mut r) = ev_readers.lock() {
                                if let Some(h) = r.remove(&buf_key) {
                                    h.abort();
                                }
                            }
                            ev_mixer_cmds.push(MixerCommand::RemovePeer { key: buf_key });
                        }
                        RemoteTrack::Video(_) => {
                            let kind_byte = if publication.source() == TrackSource::Screenshare {
                                CFVF_KIND_SCREEN
                            } else {
                                CFVF_KIND_CAMERA
                            };
                            if let Ok(mut vr) = ev_video_readers.lock() {
                                if let Some(h) = vr.remove(&(pid, kind_byte)) {
                                    h.abort();
                                }
                            }
                        }
                    }
                    let snap =
                        build_participant_snapshot(&ev_room, &active_speakers, ev_gate.is_muted());
                    let _ = ev_channel.send(NativeAudioEventDto::ParticipantSnapshot {
                        participants: snap,
                    });
                }
                RoomEvent::ActiveSpeakersChanged { speakers } => {
                    active_speakers = speakers
                        .into_iter()
                        .map(|p: Participant| p.identity().to_string())
                        .collect();
                    let identities: Vec<String> = active_speakers.iter().cloned().collect();
                    let _ = ev_channel.send(NativeAudioEventDto::ActiveSpeakers { identities });
                }
                RoomEvent::E2eeStateChanged { participant, state } => {
                    let _ = ev_channel.send(NativeAudioEventDto::E2eeState {
                        participant_identity: participant.identity().to_string(),
                        state: format!("{state:?}"),
                    });
                }
                RoomEvent::Reconnecting => {
                    let _ = ev_channel.send(NativeAudioEventDto::Reconnecting);
                }
                RoomEvent::Reconnected => {
                    let _ = ev_channel.send(NativeAudioEventDto::Reconnected);
                    let snap =
                        build_participant_snapshot(&ev_room, &active_speakers, ev_gate.is_muted());
                    let _ = ev_channel.send(NativeAudioEventDto::ParticipantSnapshot {
                        participants: snap,
                    });
                }
                RoomEvent::Disconnected { reason } => {
                    let _ = ev_channel.send(NativeAudioEventDto::Disconnected {
                        reason: format!("{reason:?}"),
                    });
                    break;
                }
                _ => {}
            }
        }
    });

    let session_id = uuid::Uuid::new_v4().to_string();
    let session = Arc::new(ActiveNativeAudioSession {
        room,
        key_provider,
        local_audio_track,
        local_cam,
        local_screen,
        local_screen_audio,
        local_screen_capturer,
        on_video_frame,
        local_identity: local_identity.clone(),
        visible_cameras,
        apm,
        mixer_cmds,
        audio_io: Mutex::new(Some(io_thread)),
        shutdown,
        tasks: Mutex::new(vec![capture_task, event_task]),
        reader_tasks,
        video_reader_tasks,
        started_at,
        closed: AtomicBool::new(false),
        session_id: session_id.clone(),
    });

    let dto = NativeAudioConnectResultDto {
        connected: true,
        e2ee_enabled: true,
        mic_enabled,
        local_identity,
        local_name,
        backend: "livekit-rust-sframe-v1".to_string(),
        session_id,
        warnings,
    };

    Ok((session, dto))
}

// Keep unused imports guard clean across targets
#[allow(dead_code)]
fn _assert_pub_type(_p: &TrackPublication) {}

// ---------------------------------------------------------------------------
// Async Mutex Wrapper for Managed State
// ---------------------------------------------------------------------------

pub struct ActiveSessionSlot(pub AsyncMutex<Option<Arc<ActiveNativeAudioSession>>>);

impl Default for ActiveSessionSlot {
    fn default() -> Self {
        Self(AsyncMutex::new(None))
    }
}

// ---------------------------------------------------------------------------
// Unit Tests (no network / audio hardware required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_provider_options_use_hkdf_matching_livekit_client() {
        let opts = campfire_key_provider_options();
        assert!(matches!(
            opts.key_derivation_algorithm,
            KeyDerivationAlgorithm::HKDF
        ));
        assert_eq!(opts.ratchet_salt, b"LKFrameEncryptionKey");
        assert_eq!(opts.ratchet_window_size, 0);
        assert_eq!(opts.failure_tolerance, -1);
        assert_eq!(opts.key_ring_size, SFRAME_DEFAULT_KEY_RING_SIZE);
    }

    #[test]
    fn turn_only_relay_filter_rejects_stun_and_fails_closed() {
        let raw = vec![
            NativeIceServerDto {
                urls: vec![
                    "stun:stun.example.com:3478".into(),
                    "TURNS:turn.example.com:5349?transport=tcp".into(),
                    "turn:turn.example.com:3478".into(),
                ],
                username: Some("u".into()),
                credential: Some("p".into()),
            },
            NativeIceServerDto {
                urls: vec!["stun:stun2.example.com:3478".into()],
                username: None,
                credential: None,
            },
        ];
        let filtered = filter_turn_only_ice_servers(&raw);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].urls.len(), 2);

        let cfg = build_rtc_configuration(true, Some(&raw)).expect("turn relay config should succeed");
        assert_eq!(cfg.ice_transport_type, IceTransportsType::Relay);
        assert_eq!(cfg.ice_servers.len(), 1);

        let stun_only = vec![NativeIceServerDto {
            urls: vec!["stun:stun.example.com:3478".into()],
            username: None,
            credential: None,
        }];
        assert!(build_rtc_configuration(true, Some(&stun_only)).is_err());
        assert!(build_rtc_configuration(true, None).is_err());
    }

    #[test]
    fn ptt_mode_starts_gated_closed_without_hard_muting() {
        let gate = NativeAudioPttGate::default();
        let ptt_mode = true;
        gate.configure(ptt_mode, 150);
        gate.set_muted(false);
        gate.set_deafened(false);

        assert!(!gate.is_muted());
        assert!(!gate.is_mic_open_at(1_000));

        gate.on_hotkey_event_at("ptt", true, 1_000);
        assert!(gate.is_mic_open_at(1_001));

        gate.on_hotkey_event_at("ptt", false, 1_100);
        assert!(gate.is_mic_open_at(1_200)); // within release delay
        assert!(!gate.is_mic_open_at(1_250)); // closed again after delay
    }

    #[test]
    fn resampler_and_downmix_produce_expected_lengths_and_values() {
        // Stereo 44.1 kHz sine -> mono 48 kHz
        let mut stereo = Vec::new();
        for i in 0..441usize {
            let v = ((i as f32) * 2.0 * std::f32::consts::PI * 440.0 / 44_100.0).sin();
            stereo.push(v);
            stereo.push(v);
        }
        let mut mono = Vec::new();
        downmix_interleaved_to_mono(&stereo, 2, &mut mono);
        assert_eq!(mono.len(), 441);

        let mut resampler = LinearResampler::new(44_100, 48_000);
        let mut out = Vec::new();
        resampler.process(&mono, &mut out);
        assert!(
            (out.len() as isize - 480).abs() <= 2,
            "expected ~480 samples, got {}",
            out.len()
        );
        assert!(out.iter().all(|s| s.is_finite() && *s >= -1.0 && *s <= 1.0));

        // Upmix back to stereo
        let mut q: VecDeque<f32> = out.into_iter().collect();
        let mut dst = vec![0.0f32; 20];
        let written = write_mono_to_interleaved_f32(&mut q, &mut dst, 2);
        assert_eq!(written, 10);
        assert_eq!(dst[0], dst[1]);
    }

    #[test]
    fn cfvf_encode_decode_roundtrip_and_bounds() {
        let pixels = vec![0x12u8; 4 * 2 * 4];
        let cam_pkt = encode_cfvf_frame(CFVF_KIND_CAMERA, "bob-123", 4, 2, &pixels).unwrap();
        let (kind, id, w, h, decoded) = decode_cfvf_frame(&cam_pkt).unwrap();
        assert_eq!(kind, CFVF_KIND_CAMERA);
        assert_eq!(id, "bob-123");
        assert_eq!((w, h), (4, 2));
        assert_eq!(decoded, pixels);

        let scr_pkt = encode_cfvf_frame(CFVF_KIND_SCREEN, "alice", 4, 2, &pixels).unwrap();
        assert_eq!(decode_cfvf_frame(&scr_pkt).unwrap().0, CFVF_KIND_SCREEN);

        // Reject bad magic
        let mut bad_magic = cam_pkt.clone();
        bad_magic[0] = b'X';
        assert!(decode_cfvf_frame(&bad_magic).is_err());

        // Reject truncated packet
        assert!(decode_cfvf_frame(&cam_pkt[..cam_pkt.len() - 1]).is_err());

        // Reject odd dimensions
        assert!(encode_cfvf_frame(CFVF_KIND_CAMERA, "bob", 3, 2, &vec![0u8; 3 * 2 * 4]).is_err());

        // Reject oversized dimensions
        assert!(encode_cfvf_frame(CFVF_KIND_CAMERA, "bob", 1922, 1080, &[]).is_err());

        // Reject empty and oversized identity
        assert!(encode_cfvf_frame(CFVF_KIND_CAMERA, "", 4, 2, &pixels).is_err());
        let long_id = "x".repeat(CFVF_MAX_IDENTITY_LEN + 1);
        assert!(encode_cfvf_frame(CFVF_KIND_CAMERA, &long_id, 4, 2, &pixels).is_err());
    }

    #[test]
    fn rgba_i420_roundtrip_preserves_red_and_blue_channels() {
        let mut red = Vec::with_capacity(4 * 4 * 4);
        let mut blue = Vec::with_capacity(4 * 4 * 4);
        for _ in 0..16 {
            red.extend_from_slice(&[255, 0, 0, 255]);
            blue.extend_from_slice(&[0, 0, 255, 255]);
        }

        let red_i420 = rgba_to_i420_buffer(&red, 4, 4).expect("red rgba->i420");
        let red_out = i420_buffer_to_rgba(&red_i420);
        assert_eq!(red_out.len(), 64);
        assert!(
            red_out[0] > 220 && red_out[1] < 30 && red_out[2] < 30 && red_out[3] == 255,
            "red pixel channel mismatch: {:?}",
            &red_out[0..4]
        );

        let blue_i420 = rgba_to_i420_buffer(&blue, 4, 4).expect("blue rgba->i420");
        let blue_out = i420_buffer_to_rgba(&blue_i420);
        assert!(
            blue_out[2] > 220 && blue_out[0] < 30 && blue_out[1] < 30 && blue_out[3] == 255,
            "blue pixel channel mismatch: {:?}",
            &blue_out[0..4]
        );
    }

    #[test]
    fn scaled_even_dims_preserves_aspect_and_parity() {
        assert_eq!(compute_scaled_even_dims(1920, 1080, 640, 360), (640, 360));
        assert_eq!(compute_scaled_even_dims(1920, 1080, 1280, 720), (1280, 720));
        assert_eq!(compute_scaled_even_dims(640, 360, 1280, 720), (640, 360));
        let (w, h) = compute_scaled_even_dims(1001, 777, 640, 360);
        assert_eq!(w % 2, 0);
        assert_eq!(h % 2, 0);
        assert!(w <= 640 && h <= 360 && w >= 2 && h >= 2);
    }

    #[test]
    fn filters_alsa_plugins_servers_and_dedupes_hw_plughw() {
        let raw = vec![
            (
                "null".into(),
                "Discard all samples (playback) or generate zero samples (capture)".into(),
                false,
            ),
            (
                "lavrate".into(),
                "Rate Converter Plugin Using Libav/FFmpeg Library".into(),
                false,
            ),
            (
                "samplerate".into(),
                "Rate Converter Plugin Using Samplerate Library".into(),
                false,
            ),
            (
                "speexrate".into(),
                "Rate Converter Plugin Using Speex Resampler".into(),
                false,
            ),
            ("jack".into(), "JACK Audio Connection Kit".into(), false),
            ("oss".into(), "Open Sound System".into(), false),
            ("pipewire".into(), "PipeWire Sound Server".into(), false),
            ("pulse".into(), "PulseAudio Sound Server".into(), false),
            (
                "speex".into(),
                "Plugin using Speex DSP (resample, agc, denoise, echo, dereverb)".into(),
                false,
            ),
            ("upmix".into(), "Plugin for channel upmix (4,6,8)".into(), false),
            (
                "vdownmix".into(),
                "Plugin for channel downmix (stereo) with a simple spacialization".into(),
                false,
            ),
            (
                "default".into(),
                "Default ALSA Output (currently PipeWire Media Server)".into(),
                true,
            ),
            (
                "surround51:CARD=PCH,DEV=0".into(),
                "HDA Intel PCH, ALC1220 Analog".into(),
                false,
            ),
            (
                "dmix:CARD=PCH,DEV=0".into(),
                "HDA Intel PCH, ALC1220 Analog".into(),
                false,
            ),
            (
                "hw:CARD=0,DEV=0".into(),
                "USB Condenser Mic".into(),
                false,
            ),
            (
                "plughw:CARD=0,DEV=0".into(),
                "USB Condenser Mic".into(),
                false,
            ),
            (
                "plughw:CARD=1,DEV=0".into(),
                "HDA Intel PCH, ALC1220 Analog".into(),
                false,
            ),
        ];

        let filtered = filter_and_dedupe_cpal_devices(raw, true);
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].id, "plughw:CARD=0,DEV=0");
        assert_eq!(filtered[0].label, "USB Condenser Mic");
        assert_eq!(filtered[1].id, "plughw:CARD=1,DEV=0");
        assert_eq!(filtered[1].label, "HDA Intel PCH, ALC1220 Analog");
    }

    #[test]
    fn filters_non_linux_default_and_monitor_aliases() {
        let raw = vec![
            ("default".into(), "Default".into(), true),
            ("communications".into(), "Communications".into(), false),
            ("auto_null".into(), "Dummy Output".into(), false),
            ("sink.monitor".into(), "Monitor of Speakers".into(), false),
            ("Blue Yeti".into(), "Blue Yeti".into(), true),
        ];
        let filtered = filter_and_dedupe_cpal_devices(raw, false);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].label, "Blue Yeti");
        assert!(filtered[0].is_default);
    }

    #[test]
    fn cfvf_i420_roundtrip_plane_packing_and_bounds() {
        let mut red_rgba = Vec::with_capacity(4 * 4 * 4);
        for _ in 0..16 {
            red_rgba.extend_from_slice(&[255, 0, 0, 255]);
        }
        let i420 = rgba_to_i420_buffer(&red_rgba, 4, 4).expect("rgba->i420");
        let yuv = pack_i420_planes(&i420);
        assert_eq!(yuv.len(), (4 * 4 * 3) / 2);

        let pkt = encode_cfvf_i420_frame(CFVF_KIND_SCREEN, "alice", 4, 4, &yuv).expect("encode");
        assert_eq!(pkt[5], CFVF_FORMAT_I420);
        let (kind, fmt, id, w, h, decoded) = decode_cfvf_packet(&pkt).expect("decode");
        assert_eq!(kind, CFVF_KIND_SCREEN);
        assert_eq!(fmt, CFVF_FORMAT_I420);
        assert_eq!(id, "alice");
        assert_eq!((w, h), (4, 4));
        assert_eq!(decoded, yuv);

        // Legacy RGBA decoder rejects I420 packets cleanly.
        assert!(decode_cfvf_frame(&pkt).is_err());

        // Reject wrong length and unsupported format bytes.
        assert!(encode_cfvf_i420_frame(CFVF_KIND_CAMERA, "bob", 4, 4, &yuv[..yuv.len() - 1]).is_err());
        let mut bad_fmt = pkt.clone();
        bad_fmt[5] = 2;
        assert!(decode_cfvf_packet(&bad_fmt).is_err());
    }

    #[test]
    fn should_subscribe_native_camera_honors_visibility_set() {
        assert!(should_subscribe_native_camera(&None, "bob"));
        let mut set = HashSet::new();
        set.insert("alice".to_string());
        let vis = Some(set);
        assert!(should_subscribe_native_camera(&vis, "alice"));
        assert!(!should_subscribe_native_camera(&vis, "bob"));
        let empty = Some(HashSet::new());
        assert!(!should_subscribe_native_camera(&empty, "alice"));
    }

    #[test]
    fn select_low_latency_stream_config_clamps_range_and_handles_unknown() {
        let ranged = SupportedStreamConfig::new(
            2,
            48_000,
            SupportedBufferSize::Range { min: 128, max: 1024 },
            SampleFormat::F32,
        );
        let (cfg_10, fixed_10) = select_low_latency_stream_config(&ranged, 10);
        assert!(fixed_10);
        assert_eq!(cfg_10.buffer_size, BufferSize::Fixed(480));

        let (cfg_5, fixed_5) = select_low_latency_stream_config(&ranged, 5);
        assert!(fixed_5);
        assert_eq!(cfg_5.buffer_size, BufferSize::Fixed(240));

        // Clamps to min when requested size is below device minimum
        let (cfg_tiny, fixed_tiny) = select_low_latency_stream_config(&ranged, 1);
        assert!(fixed_tiny);
        assert_eq!(cfg_tiny.buffer_size, BufferSize::Fixed(128));

        let unknown = SupportedStreamConfig::new(
            2,
            48_000,
            SupportedBufferSize::Unknown,
            SampleFormat::F32,
        );
        let (cfg_unk, fixed_unk) = select_low_latency_stream_config(&unknown, 5);
        assert!(!fixed_unk);
        assert_eq!(cfg_unk.buffer_size, BufferSize::Default);
    }

    #[test]
    fn pull_mixer_survives_one_hour_simulated_callback_soak() {
        let cmds = Arc::new(MixerCommandQueue::default());
        let (aec_tx, mut aec_rx) = spsc_ring(CANONICAL_FRAME_SAMPLES * 16);
        let fill_x10 = Arc::new(AtomicU32::new(0));
        let mut pull = PullMixerState::new(Arc::clone(&cmds), aec_tx, Arc::clone(&fill_x10), 48_000, 2);

        let (mut peer_tx, peer_rx) = spsc_ring(CANONICAL_FRAME_SAMPLES * 2 * 16);
        cmds.push(MixerCommand::AddPeer {
            key: "alice:mic".into(),
            participant_id: "alice".into(),
            consumer: peer_rx,
            gain: 1.0,
            muted: false,
        });

        let feed_frame = [0.25f32; CANONICAL_FRAME_SAMPLES * 2]; // 10 ms stereo
        let mut out_stereo = [0.0f32; CANONICAL_FRAME_SAMPLES * 2];
        let mut rev_drain = [0.0f32; CANONICAL_FRAME_SAMPLES];

        // 360,000 * 10 ms = 1 simulated hour
        for i in 0..360_000usize {
            let _ = peer_tx.push_slice(&feed_frame);
            pull.render_interleaved_stereo(&mut out_stereo);
            let _ = aec_rx.pop_slice(&mut rev_drain);
            if i == 10 {
                assert!((out_stereo[0] - 0.25).abs() < 0.01, "expected 0.25, got {}", out_stereo[0]);
            }
            if i == 180_000 {
                cmds.push(MixerCommand::SetDeafened { deafened: true });
            } else if i == 180_002 {
                assert!(out_stereo.iter().all(|&s| s == 0.0));
                cmds.push(MixerCommand::SetDeafened { deafened: false });
            }
        }
        assert!(out_stereo.iter().all(|s| s.is_finite() && s.abs() <= 1.0));
        assert!(fill_x10.load(Ordering::Acquire) < 2_000);
    }

    #[test]
    fn bgra_desktop_frame_to_i420_converts_crops_odd_and_scales() {
        // 5x5 BGRA frame with padded stride (24 bytes/row) -> crops to 4x4, pure red [B=0, G=0, R=255, A=255]
        let stride = 24u32;
        let mut bgra = vec![0u8; (stride * 5) as usize];
        for y in 0..5usize {
            for x in 0..5usize {
                let off = y * (stride as usize) + x * 4;
                bgra[off] = 0;
                bgra[off + 1] = 0;
                bgra[off + 2] = 255;
                bgra[off + 3] = 255;
            }
        }
        let i420 = bgra_desktop_frame_to_i420(&bgra, stride, 5, 5, 1920, 1080)
            .expect("odd bgra frame should crop and convert");
        assert_eq!((i420.width(), i420.height()), (4, 4));
        let rgba = i420_buffer_to_rgba(&i420);
        assert!(rgba[0] > 220 && rgba[1] < 30 && rgba[2] < 30);

        // Downscaling path
        let big_w = 16u32;
        let big_h = 8u32;
        let big_stride = big_w * 4;
        let big = vec![128u8; (big_stride * big_h) as usize];
        let scaled = bgra_desktop_frame_to_i420(&big, big_stride, big_w, big_h, 8, 8)
            .expect("scaled bgra");
        assert_eq!((scaled.width(), scaled.height()), (8, 4));

        // Reject too-short buffer and bad stride
        assert!(bgra_desktop_frame_to_i420(&bgra[..8], stride, 5, 5, 1920, 1080).is_err());
        assert!(bgra_desktop_frame_to_i420(&bgra, 4, 5, 5, 1920, 1080).is_err());
    }

    #[test]
    fn select_native_video_publish_config_negotiates_hw_h264_simulcast_and_degradation() {
        let hw = [VideoEncoderBackend::Software, VideoEncoderBackend::Vaapi];
        let sw_only = [VideoEncoderBackend::Auto, VideoEncoderBackend::Software];

        // Camera with HW backend: H.264 + Hardware + simulcast + FEC disabled
        let cam_hw = select_native_video_publish_config(false, None, None, None, &hw);
        assert_eq!(cam_hw.video_codec, VideoCodec::H264);
        assert_eq!(cam_hw.video_encoder, VideoEncoderBackend::Hardware);
        assert!(cam_hw.simulcast);
        assert_eq!(cam_hw.fec, FecProtection::DISABLED);
        assert_eq!(cam_hw.degradation_preference, DegradationPreference::MaintainFramerate);

        // Camera without HW backend: VP8 fallback
        let cam_sw = select_native_video_publish_config(false, None, None, None, &sw_only);
        assert_eq!(cam_sw.video_codec, VideoCodec::VP8);
        assert_eq!(cam_sw.video_encoder, VideoEncoderBackend::Auto);

        // Screen 1080p60 / motion: MaintainFramerate, no simulcast, adaptive FEC
        let scr_motion =
            select_native_video_publish_config(true, None, Some(60.0), Some("motion"), &hw);
        assert_eq!(scr_motion.video_codec, VideoCodec::H264);
        assert!(!scr_motion.simulcast);
        assert_eq!(scr_motion.fec, FecProtection::adaptive());
        assert_eq!(scr_motion.degradation_preference, DegradationPreference::MaintainFramerate);
        assert_eq!(scr_motion.max_bitrate, 4_500_000);

        // Screen 720p30 / detail: MaintainResolution
        let scr_detail =
            select_native_video_publish_config(true, None, Some(30.0), Some("detail"), &hw);
        assert_eq!(scr_detail.degradation_preference, DegradationPreference::MaintainResolution);
        assert_eq!(scr_detail.max_bitrate, 2_500_000);
    }
}
