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

use crate::media::{decode_mek_b64, validate_livekit_token, validate_livekit_url};
use crate::native_audio::{
    AudioDspProcessor, AudioRoomMixer, NativeAudioPttGate, MAX_PTT_RELEASE_DELAY_MS,
};
use crate::net::validate_safe_origin_pub;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, Stream, StreamConfig};
use futures_util::StreamExt;
use livekit::webrtc::audio_frame::AudioFrame;
use livekit::webrtc::audio_source::native::NativeAudioSource;
use livekit::webrtc::audio_source::{AudioSourceOptions, RtcAudioSource};
use livekit::webrtc::audio_stream::native::NativeAudioStream;
use livekit::webrtc::native::apm::AudioProcessingModule;
use livekit::webrtc::peer_connection_factory::{IceServer, IceTransportsType, RtcConfiguration};
use livekit::e2ee::key_provider::{KeyDerivationAlgorithm, KeyProvider, KeyProviderOptions};
use livekit::e2ee::{E2eeOptions, EncryptionType};
use livekit::options::TrackPublishOptions;
use livekit::participant::Participant;
use livekit::publication::TrackPublication;
use livekit::track::{LocalAudioTrack, LocalTrack, RemoteTrack, TrackKind, TrackSource};
use livekit::{Room, RoomEvent, RoomOptions};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::ipc::Channel;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

pub const CANONICAL_SAMPLE_RATE: u32 = 48_000;
pub const CANONICAL_CHANNELS: u32 = 1;
pub const CANONICAL_FRAME_SAMPLES: usize = 480; // 10 ms @ 48 kHz mono
const MAX_PARTICIPANT_BUFFER_SAMPLES: usize = CANONICAL_FRAME_SAMPLES * 12; // 120 ms cap
const MAX_OUTPUT_BUFFER_MS: u32 = 100;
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

pub fn list_audio_devices() -> NativeAudioDeviceListDto {
    let host = cpal::default_host();
    let default_in_name = host
        .default_input_device()
        .and_then(|d| d.description().ok().map(|desc| desc.name().to_string()));
    let default_out_name = host
        .default_output_device()
        .and_then(|d| d.description().ok().map(|desc| desc.name().to_string()));

    let mut inputs = Vec::new();
    if let Ok(devs) = host.input_devices() {
        for dev in devs {
            let name = dev
                .description()
                .ok()
                .map(|d| d.name().to_string())
                .unwrap_or_else(|| dev.to_string());
            if name.is_empty() {
                continue;
            }
            let is_default = default_in_name.as_deref() == Some(name.as_str());
            inputs.push(NativeAudioDeviceDto {
                id: name.clone(),
                label: name,
                is_default,
            });
        }
    }

    let mut outputs = Vec::new();
    if let Ok(devs) = host.output_devices() {
        for dev in devs {
            let name = dev
                .description()
                .ok()
                .map(|d| d.name().to_string())
                .unwrap_or_else(|| dev.to_string());
            if name.is_empty() {
                continue;
            }
            let is_default = default_out_name.as_deref() == Some(name.as_str());
            outputs.push(NativeAudioDeviceDto {
                id: name.clone(),
                label: name,
                is_default,
            });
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
                if name == target {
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
                if name == target {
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

fn open_input_stream(
    host: &cpal::Host,
    requested: Option<&str>,
    frame_tx: mpsc::Sender<Vec<f32>>,
    on_event: Channel<NativeAudioEventDto>,
) -> Result<(Stream, Option<String>), String> {
    let (device, warn) = find_cpal_input_device(host, requested)
        .ok_or_else(|| "No audio input device available".to_string())?;
    let supported = device
        .default_input_config()
        .map_err(|e| format!("Failed to read default input config: {e}"))?;
    let sample_format = supported.sample_format();
    let cfg: StreamConfig = supported.into();
    let src_rate = cfg.sample_rate;
    let src_channels = cfg.channels as usize;

    let mut mono_buf = Vec::<f32>::with_capacity(512);
    let mut resampled_buf = Vec::<f32>::with_capacity(CANONICAL_FRAME_SAMPLES * 2);
    let mut pending = VecDeque::<f32>::with_capacity(CANONICAL_FRAME_SAMPLES * 4);
    let mut resampler = LinearResampler::new(src_rate, CANONICAL_SAMPLE_RATE);

    let mut push_mono = move |mono: &[f32]| {
        resampled_buf.clear();
        resampler.process(mono, &mut resampled_buf);
        pending.extend(resampled_buf.iter().copied());
        // Bound pending accumulation so slow consumers drop stale audio instead of lagging.
        let max_pending = CANONICAL_FRAME_SAMPLES * 6;
        if pending.len() > max_pending {
            let excess = pending.len() - max_pending;
            pending.drain(..excess);
        }
        while pending.len() >= CANONICAL_FRAME_SAMPLES {
            let mut frame = Vec::with_capacity(CANONICAL_FRAME_SAMPLES);
            for _ in 0..CANONICAL_FRAME_SAMPLES {
                if let Some(s) = pending.pop_front() {
                    frame.push(s);
                }
            }
            let _ = frame_tx.try_send(frame);
        }
    };

    let err_event = on_event;
    let err_fn = move |err: cpal::Error| {
        let _ = err_event.send(NativeAudioEventDto::Warning {
            message: format!("Audio input stream error: {err}"),
        });
    };

    let stream = match sample_format {
        SampleFormat::F32 => device.build_input_stream(
            cfg,
            move |data: &[f32], _| {
                mono_buf.clear();
                downmix_interleaved_to_mono(data, src_channels, &mut mono_buf);
                push_mono(&mono_buf);
            },
            err_fn,
            None,
        ),
        SampleFormat::I16 => device.build_input_stream(
            cfg,
            move |data: &[i16], _| {
                mono_buf.clear();
                let ch = src_channels.max(1);
                let inv = 1.0 / (ch as f32);
                for frame in data.chunks_exact(ch) {
                    let mut sum = 0.0f32;
                    for &s in frame {
                        sum += i16_to_f32(s);
                    }
                    mono_buf.push(sanitize_f32(sum * inv));
                }
                push_mono(&mono_buf);
            },
            err_fn,
            None,
        ),
        SampleFormat::U16 => device.build_input_stream(
            cfg,
            move |data: &[u16], _| {
                mono_buf.clear();
                let ch = src_channels.max(1);
                let inv = 1.0 / (ch as f32);
                for frame in data.chunks_exact(ch) {
                    let mut sum = 0.0f32;
                    for &s in frame {
                        sum += u16_to_f32(s);
                    }
                    mono_buf.push(sanitize_f32(sum * inv));
                }
                push_mono(&mono_buf);
            },
            err_fn,
            None,
        ),
        other => {
            return Err(format!("Unsupported input sample format: {other:?}"));
        }
    }
    .map_err(|e| format!("Failed to build input audio stream: {e}"))?;

    stream
        .play()
        .map_err(|e| format!("Failed to start input audio stream: {e}"))?;
    Ok((stream, warn))
}

fn open_output_stream(
    host: &cpal::Host,
    requested: Option<&str>,
    out_queue: Arc<Mutex<VecDeque<f32>>>,
    out_rate_atomic: Arc<AtomicU32>,
    on_event: Channel<NativeAudioEventDto>,
) -> Result<(Stream, Option<String>), String> {
    let (device, warn) = find_cpal_output_device(host, requested)
        .ok_or_else(|| "No audio output device available".to_string())?;
    let supported = device
        .default_output_config()
        .map_err(|e| format!("Failed to read default output config: {e}"))?;
    let sample_format = supported.sample_format();
    let cfg: StreamConfig = supported.into();
    let dst_rate = cfg.sample_rate;
    let dst_channels = cfg.channels as usize;
    out_rate_atomic.store(dst_rate.max(1), Ordering::Release);

    if let Ok(mut q) = out_queue.lock() {
        q.clear();
    }

    let err_event = on_event;
    let err_fn = move |err: cpal::Error| {
        let _ = err_event.send(NativeAudioEventDto::Warning {
            message: format!("Audio output stream error: {err}"),
        });
    };

    let stream = match sample_format {
        SampleFormat::F32 => {
            let q = Arc::clone(&out_queue);
            device.build_output_stream(
                cfg,
                move |data: &mut [f32], _| {
                    if let Ok(mut guard) = q.try_lock() {
                        write_mono_to_interleaved_f32(&mut guard, data, dst_channels);
                    } else {
                        data.fill(0.0);
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::I16 => {
            let q = Arc::clone(&out_queue);
            device.build_output_stream(
                cfg,
                move |data: &mut [i16], _| {
                    let ch = dst_channels.max(1);
                    if let Ok(mut guard) = q.try_lock() {
                        for frame in data.chunks_mut(ch) {
                            let s = f32_to_i16(guard.pop_front().unwrap_or(0.0));
                            for slot in frame.iter_mut() {
                                *slot = s;
                            }
                        }
                    } else {
                        data.fill(0);
                    }
                },
                err_fn,
                None,
            )
        }
        SampleFormat::U16 => {
            let q = Arc::clone(&out_queue);
            device.build_output_stream(
                cfg,
                move |data: &mut [u16], _| {
                    let ch = dst_channels.max(1);
                    if let Ok(mut guard) = q.try_lock() {
                        for frame in data.chunks_mut(ch) {
                            let s = f32_to_u16(guard.pop_front().unwrap_or(0.0));
                            for slot in frame.iter_mut() {
                                *slot = s;
                            }
                        }
                    } else {
                        data.fill(u16::MAX / 2);
                    }
                },
                err_fn,
                None,
            )
        }
        other => {
            return Err(format!("Unsupported output sample format: {other:?}"));
        }
    }
    .map_err(|e| format!("Failed to build output audio stream: {e}"))?;

    stream
        .play()
        .map_err(|e| format!("Failed to start output audio stream: {e}"))?;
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
    fn spawn(
        input_device: Option<String>,
        output_device: Option<String>,
        frame_tx: mpsc::Sender<Vec<f32>>,
        out_queue: Arc<Mutex<VecDeque<f32>>>,
        out_rate_atomic: Arc<AtomicU32>,
        on_event: Channel<NativeAudioEventDto>,
    ) -> (Self, Option<String>, Option<String>) {
        let (tx, rx) = std_mpsc::channel::<AudioIoCmd>();
        let (init_tx, init_rx) = std_mpsc::channel::<(Option<String>, Option<String>)>();

        let join = std::thread::Builder::new()
            .name("campfire-audio-io".into())
            .spawn(move || {
                let host = cpal::default_host();
                let (mut in_stream, in_err) =
                    match open_input_stream(&host, input_device.as_deref(), frame_tx.clone(), on_event.clone()) {
                        Ok((s, warn)) => (Some(s), warn),
                        Err(e) => (None, Some(e)),
                    };
                let (mut out_stream, out_err) = match open_output_stream(
                    &host,
                    output_device.as_deref(),
                    Arc::clone(&out_queue),
                    Arc::clone(&out_rate_atomic),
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
                            match open_input_stream(&host, device.as_deref(), frame_tx.clone(), on_event.clone()) {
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
                                Arc::clone(&out_queue),
                                Arc::clone(&out_rate_atomic),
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
// Active Session
// ---------------------------------------------------------------------------

pub struct ActiveNativeAudioSession {
    room: Arc<Room>,
    key_provider: KeyProvider,
    local_audio_track: LocalAudioTrack,
    apm: Arc<Mutex<ApmState>>,
    remote_buffers: Arc<Mutex<HashMap<String, VecDeque<f32>>>>,
    audio_io: Mutex<Option<AudioIoThread>>,
    shutdown: Arc<AtomicBool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    reader_tasks: Arc<Mutex<HashMap<String, JoinHandle<()>>>>,
    closed: AtomicBool,
    session_id: String,
}

impl ActiveNativeAudioSession {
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
        if let Ok(mut io) = self.audio_io.lock() {
            if let Some(mut thread) = io.take() {
                thread.shutdown();
            }
        }
        if let Ok(mut bufs) = self.remote_buffers.lock() {
            bufs.clear();
        }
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
    out.push(NativeAudioParticipantDto {
        speaking: active_speakers.contains(&local_id),
        identity: local_id,
        name: local_name,
        is_local: true,
        muted: local_muted,
        has_video: false,
        has_screen_share: false,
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
    identity: String,
    track: RemoteTrack,
    remote_buffers: Arc<Mutex<HashMap<String, VecDeque<f32>>>>,
    shutdown: Arc<AtomicBool>,
) -> Option<JoinHandle<()>> {
    let RemoteTrack::Audio(audio_track) = track else {
        return None;
    };
    let handle = tokio::spawn(async move {
        let mut stream = NativeAudioStream::new(
            audio_track.rtc_track(),
            CANONICAL_SAMPLE_RATE as i32,
            CANONICAL_CHANNELS as i32,
        );
        while !shutdown.load(Ordering::Acquire) {
            let Some(frame) = stream.next().await else {
                break;
            };
            if frame.data.is_empty() {
                continue;
            }
            if let Ok(mut map) = remote_buffers.lock() {
                let buf = map
                    .entry(identity.clone())
                    .or_insert_with(|| VecDeque::with_capacity(CANONICAL_FRAME_SAMPLES * 4));
                for &s in frame.data.iter() {
                    buf.push_back(i16_to_f32(s));
                }
                if buf.len() > MAX_PARTICIPANT_BUFFER_SAMPLES {
                    let drop_n = buf.len() - MAX_PARTICIPANT_BUFFER_SAMPLES;
                    buf.drain(..drop_n);
                }
            }
        }
        stream.close();
        if let Ok(mut map) = remote_buffers.lock() {
            map.remove(&identity);
        }
    });
    Some(handle)
}

pub async fn connect_native_audio_session(
    params: NativeAudioConnectParams,
    ptt_gate: Arc<NativeAudioPttGate>,
    mixer: Arc<Mutex<AudioRoomMixer>>,
    on_event: Channel<NativeAudioEventDto>,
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

    let proc_cfg = AudioProcessingConfig {
        echo_cancellation: params.echo_cancellation.unwrap_or(true),
        noise_suppression: params.noise_suppression.unwrap_or(true),
        auto_gain_control: params.auto_gain_control.unwrap_or(true),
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

    // Create native 48 kHz mono audio source; APM runs explicitly so AEC gets mixed far-end.
    let source = NativeAudioSource::new(
        AudioSourceOptions {
            echo_cancellation: false,
            noise_suppression: false,
            auto_gain_control: false,
        },
        CANONICAL_SAMPLE_RATE,
        CANONICAL_CHANNELS,
        20,
    );
    let local_audio_track =
        LocalAudioTrack::create_audio_track("microphone", RtcAudioSource::Native(source.clone()));
    if hard_muted {
        local_audio_track.mute();
    }

    let publish_opts = TrackPublishOptions {
        source: TrackSource::Microphone,
        dtx: true,
        red: false, // RED is incompatible with SFrame E2EE!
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

    // Subscribe to existing remote audio publications only (skip video decoding).
    for (_, rp) in room.remote_participants() {
        for (_, pub_) in rp.track_publications() {
            if pub_.kind() == TrackKind::Audio {
                pub_.set_subscribed(true);
            }
        }
    }

    let mut warnings = Vec::new();
    let shutdown = Arc::new(AtomicBool::new(false));
    let apm = Arc::new(Mutex::new(ApmState::new(proc_cfg)));
    let remote_buffers: Arc<Mutex<HashMap<String, VecDeque<f32>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let out_queue: Arc<Mutex<VecDeque<f32>>> = Arc::new(Mutex::new(VecDeque::new()));
    let out_rate_atomic = Arc::new(AtomicU32::new(CANONICAL_SAMPLE_RATE));
    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<f32>>(16);

    let (io_thread, in_warn, out_warn) = AudioIoThread::spawn(
        params.input_device.clone(),
        params.output_device.clone(),
        frame_tx,
        Arc::clone(&out_queue),
        Arc::clone(&out_rate_atomic),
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

    // Spawn capture DSP + lock-free PTT gate task.
    let cap_shutdown = Arc::clone(&shutdown);
    let cap_gate = Arc::clone(&ptt_gate);
    let cap_apm = Arc::clone(&apm);
    let cap_source = source.clone();
    let cap_event = on_event.clone();
    let capture_task = tokio::spawn(async move {
        let mut fallback_dsp = AudioDspProcessor::default();
        let mut i16_buf = vec![0i16; CANONICAL_FRAME_SAMPLES];
        let mut was_open = false;
        let mut was_speaking = false;
        let mut last_speak_emit = Instant::now() - SPEAKING_EMIT_MIN_INTERVAL;

        while !cap_shutdown.load(Ordering::Acquire) {
            let Some(mut frame_f32) = frame_rx.recv().await else {
                break;
            };
            if frame_f32.len() != CANONICAL_FRAME_SAMPLES {
                continue;
            }
            let open = cap_gate.is_mic_open();
            if !open {
                if was_open {
                    // Send a single silent transition frame so Opus DTX enters pause cleanly.
                    i16_buf.fill(0);
                    let silence = AudioFrame {
                        data: Cow::Borrowed(&i16_buf),
                        sample_rate: CANONICAL_SAMPLE_RATE,
                        num_channels: CANONICAL_CHANNELS,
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

            let processed_with_apm = if let Ok(mut guard) = cap_apm.lock() {
                if let Some(module) = guard.module.as_mut() {
                    f32_frame_to_i16(&frame_f32, &mut i16_buf);
                    module
                        .process_stream(
                            &mut i16_buf,
                            CANONICAL_SAMPLE_RATE as i32,
                            CANONICAL_CHANNELS as i32,
                        )
                        .is_ok()
                } else {
                    false
                }
            } else {
                false
            };

            let (rms, speaking) = if processed_with_apm {
                let mut sum_sq = 0.0f32;
                for &s in &i16_buf {
                    let f = i16_to_f32(s);
                    sum_sq += f * f;
                }
                let r = (sum_sq / (CANONICAL_FRAME_SAMPLES as f32)).sqrt();
                (r, r >= SPEAKING_RMS_THRESHOLD)
            } else {
                let (r, vad) = fallback_dsp.process_frame(&mut frame_f32);
                f32_frame_to_i16(&frame_f32, &mut i16_buf);
                (r, vad)
            };

            let _ = rms;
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
                num_channels: CANONICAL_CHANNELS,
                samples_per_channel: CANONICAL_FRAME_SAMPLES as u32,
            };
            let _ = cap_source.capture_frame(&out_frame).await;
        }
    });

    // Spawn 10 ms mixer + AEC reverse-stream task.
    let mix_shutdown = Arc::clone(&shutdown);
    let mix_buffers = Arc::clone(&remote_buffers);
    let mix_mixer = Arc::clone(&mixer);
    let mix_apm = Arc::clone(&apm);
    let mix_out_queue = Arc::clone(&out_queue);
    let mix_out_rate = Arc::clone(&out_rate_atomic);
    let mixer_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(10));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut mixed = vec![0.0f32; CANONICAL_FRAME_SAMPLES];
        let mut rev_i16 = vec![0i16; CANONICAL_FRAME_SAMPLES];
        let mut resampled_out = Vec::<f32>::with_capacity(CANONICAL_FRAME_SAMPLES * 2);
        let mut out_resampler = LinearResampler::new(CANONICAL_SAMPLE_RATE, CANONICAL_SAMPLE_RATE);

        while !mix_shutdown.load(Ordering::Acquire) {
            ticker.tick().await;
            let mut per_participant: Vec<(String, Vec<f32>)> = Vec::new();
            if let Ok(mut map) = mix_buffers.lock() {
                for (id, buf) in map.iter_mut() {
                    if buf.is_empty() {
                        continue;
                    }
                    let take_n = buf.len().min(CANONICAL_FRAME_SAMPLES);
                    let mut samples = Vec::with_capacity(CANONICAL_FRAME_SAMPLES);
                    for _ in 0..take_n {
                        if let Some(s) = buf.pop_front() {
                            samples.push(s);
                        }
                    }
                    if samples.len() < CANONICAL_FRAME_SAMPLES {
                        samples.resize(CANONICAL_FRAME_SAMPLES, 0.0);
                    }
                    per_participant.push((id.clone(), samples));
                }
            }

            if per_participant.is_empty() {
                continue;
            }

            let refs: Vec<(&str, &[f32])> = per_participant
                .iter()
                .map(|(id, v)| (id.as_str(), v.as_slice()))
                .collect();
            if let Ok(mut m) = mix_mixer.lock() {
                m.mix_frames(&refs, &mut mixed);
            } else {
                mixed.fill(0.0);
            }

            // Feed mixed far-end playback into WebRTC APM reverse stream for AEC.
            if let Ok(mut guard) = mix_apm.lock() {
                if let Some(module) = guard.module.as_mut() {
                    f32_frame_to_i16(&mixed, &mut rev_i16);
                    let _ = module.process_reverse_stream(
                        &mut rev_i16,
                        CANONICAL_SAMPLE_RATE as i32,
                        CANONICAL_CHANNELS as i32,
                    );
                }
            }

            let dst_rate = mix_out_rate.load(Ordering::Acquire).max(1);
            out_resampler.set_rates(CANONICAL_SAMPLE_RATE, dst_rate);
            resampled_out.clear();
            out_resampler.process(&mixed, &mut resampled_out);

            if let Ok(mut q) = mix_out_queue.lock() {
                q.extend(resampled_out.iter().copied());
                let max_samples = ((dst_rate as usize) * (MAX_OUTPUT_BUFFER_MS as usize)) / 1000;
                if q.len() > max_samples {
                    let drop_n = q.len() - max_samples;
                    q.drain(..drop_n);
                }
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
    let ev_buffers = Arc::clone(&remote_buffers);
    let ev_readers = Arc::clone(&reader_tasks);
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
                    active_speakers.remove(&pid);
                    if let Ok(mut r) = ev_readers.lock() {
                        if let Some(h) = r.remove(&pid) {
                            h.abort();
                        }
                    }
                    if let Ok(mut bufs) = ev_buffers.lock() {
                        bufs.remove(&pid);
                    }
                    if let Ok(mut m) = ev_mixer.lock() {
                        m.remove_participant(&pid);
                    }
                    let snap =
                        build_participant_snapshot(&ev_room, &active_speakers, ev_gate.is_muted());
                    let _ = ev_channel.send(NativeAudioEventDto::ParticipantSnapshot {
                        participants: snap,
                    });
                }
                RoomEvent::TrackPublished { publication, .. } => {
                    if publication.kind() == TrackKind::Audio {
                        publication.set_subscribed(true);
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
                    participant,
                    ..
                } => {
                    let pid = participant.identity().to_string();
                    if let Some(handle) = spawn_remote_audio_reader(
                        pid.clone(),
                        track,
                        Arc::clone(&ev_buffers),
                        Arc::clone(&ev_shutdown),
                    ) {
                        if let Ok(mut r) = ev_readers.lock() {
                            if let Some(old) = r.insert(pid, handle) {
                                old.abort();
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
                    track, participant, ..
                } => {
                    if matches!(track, RemoteTrack::Audio(_)) {
                        let pid = participant.identity().to_string();
                        if let Ok(mut r) = ev_readers.lock() {
                            if let Some(h) = r.remove(&pid) {
                                h.abort();
                            }
                        }
                        if let Ok(mut bufs) = ev_buffers.lock() {
                            bufs.remove(&pid);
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
        apm,
        remote_buffers,
        audio_io: Mutex::new(Some(io_thread)),
        shutdown,
        tasks: Mutex::new(vec![capture_task, mixer_task, event_task]),
        reader_tasks,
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
}
