//! Pure-Rust real-time audio DSP primitives (Wave 32.2):
//! - `AudioProfile`: Opus bitrate/channel/DTX/hardware-buffer/APM presets
//! - `SpscRingBuffer`: lock-free, wait-free, cache-line-padded SPSC ring buffer
//! - `WindowedSincResampler`: 24-tap polyphase Kaiser-windowed sinc resampler (mono/stereo)
//! - `DynamicDelayTracker`: EMA-smoothed AEC3 delay estimator with hysteresis
//!
//! Unconditionally compiled (works under `--no-default-features`).

use serde::{Deserialize, Serialize};
use std::cell::UnsafeCell;
use std::f64::consts::PI;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

// ---------------------------------------------------------------------------
// Audio Profiles
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AudioProfile {
    #[default]
    VoiceStandard,
    VoiceLowLatency,
    MusicHighFidelity,
}

impl AudioProfile {
    pub const fn channels(self) -> u32 {
        match self {
            AudioProfile::VoiceStandard | AudioProfile::VoiceLowLatency => 1,
            AudioProfile::MusicHighFidelity => 2,
        }
    }

    pub const fn max_bitrate(self) -> u64 {
        match self {
            AudioProfile::VoiceStandard => 48_000,
            AudioProfile::VoiceLowLatency => 64_000,
            AudioProfile::MusicHighFidelity => 128_000,
        }
    }

    pub const fn dtx(self) -> bool {
        match self {
            AudioProfile::VoiceStandard | AudioProfile::VoiceLowLatency => true,
            AudioProfile::MusicHighFidelity => false,
        }
    }

    pub const fn target_hw_buffer_ms(self) -> u32 {
        match self {
            AudioProfile::VoiceStandard | AudioProfile::MusicHighFidelity => 10,
            AudioProfile::VoiceLowLatency => 5,
        }
    }

    pub const fn bypass_apm(self) -> bool {
        matches!(self, AudioProfile::MusicHighFidelity)
    }

    pub const fn ptime_ms(self) -> u32 {
        match self {
            AudioProfile::VoiceStandard | AudioProfile::MusicHighFidelity => 20,
            AudioProfile::VoiceLowLatency => 10,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            AudioProfile::VoiceStandard => "voice_standard",
            AudioProfile::VoiceLowLatency => "voice_low_latency",
            AudioProfile::MusicHighFidelity => "music_high_fidelity",
        }
    }
}

// ---------------------------------------------------------------------------
// Lock-Free Single-Producer Single-Consumer Ring Buffer
// ---------------------------------------------------------------------------

#[repr(align(64))]
struct AlignedAtomicUsize(AtomicUsize);

struct SpscInner {
    buf: Box<[UnsafeCell<f32>]>,
    mask: usize,
    head: AlignedAtomicUsize, // Consumer read index (monotonic wrapping)
    tail: AlignedAtomicUsize, // Producer write index (monotonic wrapping)
}

// Safety: SpscProducer and SpscConsumer enforce exclusive single-writer access
// to disjoint ranges of `buf` via Acquire/Release ordering on `head` and `tail`.
// Neither handle implements `Sync`, so each end can only be used from one thread.
unsafe impl Send for SpscInner {}
unsafe impl Sync for SpscInner {}

pub struct SpscProducer {
    inner: Arc<SpscInner>,
}

pub struct SpscConsumer {
    inner: Arc<SpscInner>,
}

/// Create a bounded lock-free SPSC ring buffer of `f32` samples.
/// `capacity` is rounded up to the next power of two (minimum 2).
pub fn spsc_ring(capacity: usize) -> (SpscProducer, SpscConsumer) {
    let cap = capacity.max(2).next_power_of_two();
    let mut vec = Vec::with_capacity(cap);
    for _ in 0..cap {
        vec.push(UnsafeCell::new(0.0));
    }
    let inner = Arc::new(SpscInner {
        buf: vec.into_boxed_slice(),
        mask: cap - 1,
        head: AlignedAtomicUsize(AtomicUsize::new(0)),
        tail: AlignedAtomicUsize(AtomicUsize::new(0)),
    });
    (
        SpscProducer {
            inner: Arc::clone(&inner),
        },
        SpscConsumer { inner },
    )
}

impl SpscProducer {
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.mask + 1
    }

    #[inline]
    pub fn len(&self) -> usize {
        let tail = self.inner.tail.0.load(Ordering::Relaxed);
        let head = self.inner.head.0.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn available(&self) -> usize {
        self.capacity().saturating_sub(self.len())
    }

    /// Push up to `samples.len()` samples without blocking or allocating.
    /// Returns the number of samples actually written.
    #[inline]
    pub fn push_slice(&mut self, samples: &[f32]) -> usize {
        let tail = self.inner.tail.0.load(Ordering::Relaxed);
        let head = self.inner.head.0.load(Ordering::Acquire);
        let cap = self.capacity();
        let used = tail.wrapping_sub(head);
        let free = cap.saturating_sub(used);
        let n = samples.len().min(free);
        if n == 0 {
            return 0;
        }
        let mask = self.inner.mask;
        for (i, &s) in samples.iter().take(n).enumerate() {
            let slot = tail.wrapping_add(i) & mask;
            // Safety: single producer owns [tail, tail + n).
            unsafe {
                *self.inner.buf[slot].get() = s;
            }
        }
        self.inner
            .tail
            .0
            .store(tail.wrapping_add(n), Ordering::Release);
        n
    }

    /// Push a single sample, returning `false` if the ring is full.
    #[inline]
    pub fn push(&mut self, sample: f32) -> bool {
        self.push_slice(&[sample]) == 1
    }
}

impl SpscConsumer {
    #[inline]
    pub fn capacity(&self) -> usize {
        self.inner.mask + 1
    }

    #[inline]
    pub fn len(&self) -> usize {
        let tail = self.inner.tail.0.load(Ordering::Acquire);
        let head = self.inner.head.0.load(Ordering::Relaxed);
        tail.wrapping_sub(head)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pop up to `dst.len()` samples without blocking or allocating.
    /// Returns the number of samples written to `dst`.
    #[inline]
    pub fn pop_slice(&mut self, dst: &mut [f32]) -> usize {
        let head = self.inner.head.0.load(Ordering::Relaxed);
        let tail = self.inner.tail.0.load(Ordering::Acquire);
        let avail = tail.wrapping_sub(head);
        let n = dst.len().min(avail);
        if n == 0 {
            return 0;
        }
        let mask = self.inner.mask;
        for (i, slot_out) in dst.iter_mut().take(n).enumerate() {
            let slot = head.wrapping_add(i) & mask;
            // Safety: single consumer owns [head, head + n) and producer synchronized via Release/Acquire.
            *slot_out = unsafe { *self.inner.buf[slot].get() };
        }
        self.inner
            .head
            .0
            .store(head.wrapping_add(n), Ordering::Release);
        n
    }

    /// Advance the read index by up to `count` samples without copying.
    #[inline]
    pub fn skip(&mut self, count: usize) -> usize {
        let head = self.inner.head.0.load(Ordering::Relaxed);
        let tail = self.inner.tail.0.load(Ordering::Acquire);
        let avail = tail.wrapping_sub(head);
        let n = count.min(avail);
        if n > 0 {
            self.inner
                .head
                .0
                .store(head.wrapping_add(n), Ordering::Release);
        }
        n
    }

    #[inline]
    pub fn clear(&mut self) {
        let tail = self.inner.tail.0.load(Ordering::Acquire);
        self.inner.head.0.store(tail, Ordering::Release);
    }
}

// ---------------------------------------------------------------------------
// 24-Tap Polyphase Kaiser-Windowed Sinc Resampler
// ---------------------------------------------------------------------------

pub const SINC_TAPS: usize = 24;
pub const SINC_PHASES: usize = 256;
pub const SINC_KAISER_BETA: f64 = 8.4; // ~85 dB sidelobe attenuation

type SincTable = [[f32; SINC_TAPS]; SINC_PHASES];

#[inline]
fn bessel_i0(x: f64) -> f64 {
    let mut sum = 1.0f64;
    let half_x_sq = (x * 0.5) * (x * 0.5);
    let mut term = 1.0f64;
    for k in 1..40 {
        term *= half_x_sq / ((k * k) as f64);
        sum += term;
        if term < sum * 1e-15 {
            break;
        }
    }
    sum
}

fn build_sinc_table(cutoff: f64) -> Box<SincTable> {
    let fc = cutoff.clamp(0.05, 1.0);
    let inv_i0_beta = 1.0 / bessel_i0(SINC_KAISER_BETA);
    let half_taps = (SINC_TAPS as f64) * 0.5;
    let mut table = vec![[0.0f32; SINC_TAPS]; SINC_PHASES];

    for (phase_idx, row) in table.iter_mut().enumerate() {
        let frac = (phase_idx as f64) / (SINC_PHASES as f64);
        let mut raw = [0.0f64; SINC_TAPS];
        let mut sum = 0.0f64;
        for (tap, out_coeff) in raw.iter_mut().enumerate() {
            // Centered symmetric tap coordinate relative to fractional delay `frac`.
            let t = (tap as f64) - (half_taps - 1.0) - frac;
            let norm_win = (t / half_taps).clamp(-1.0, 1.0);
            let win_arg = SINC_KAISER_BETA * (1.0 - norm_win * norm_win).max(0.0).sqrt();
            let window = bessel_i0(win_arg) * inv_i0_beta;
            let x = fc * t;
            let sinc = if x.abs() < 1e-12 {
                1.0
            } else {
                let px = PI * x;
                px.sin() / px
            };
            let v = sinc * window * fc;
            *out_coeff = v;
            sum += v;
        }
        // Normalize DC gain to exactly 1.0 per phase to eliminate gain ripple.
        let inv_sum = if sum.abs() > 1e-12 { 1.0 / sum } else { 1.0 };
        for (tap, out_f32) in row.iter_mut().enumerate() {
            *out_f32 = (raw[tap] * inv_sum) as f32;
        }
    }

    table
        .into_boxed_slice()
        .try_into()
        .expect("SINC_PHASES table length mismatch")
}

fn unity_sinc_table() -> &'static SincTable {
    static UNITY_TABLE: OnceLock<Box<SincTable>> = OnceLock::new();
    UNITY_TABLE
        .get_or_init(|| build_sinc_table(0.92))
        .as_ref()
}

#[derive(Clone)]
pub struct WindowedSincResampler {
    src_rate: u32,
    dst_rate: u32,
    channels: usize,
    step: f64,
    phase: f64,
    custom_table: Option<Box<SincTable>>,
    // Per-channel fixed-size circular delay line storing the most recent SINC_TAPS input samples.
    // Index 0 = left/mono, index 1 = right.
    history: [[f32; SINC_TAPS]; 2],
    hist_pos: usize,
    primed: bool,
}

impl WindowedSincResampler {
    pub fn new(src_rate: u32, dst_rate: u32, channels: usize) -> Self {
        let ch = channels.clamp(1, 2);
        let sr = src_rate.max(1);
        let dr = dst_rate.max(1);
        let custom_table = if dr < sr {
            // Anti-aliasing cutoff below target Nyquist to prevent fold-back aliasing.
            let ratio = (dr as f64) / (sr as f64);
            Some(build_sinc_table((ratio * 0.85).clamp(0.05, 0.92)))
        } else {
            None
        };
        Self {
            src_rate: sr,
            dst_rate: dr,
            channels: ch,
            step: (sr as f64) / (dr as f64),
            phase: 0.0,
            custom_table,
            history: [[0.0; SINC_TAPS]; 2],
            hist_pos: 0,
            primed: false,
        }
    }

    pub fn set_rates(&mut self, src_rate: u32, dst_rate: u32) {
        let sr = src_rate.max(1);
        let dr = dst_rate.max(1);
        if self.src_rate == sr && self.dst_rate == dr {
            return;
        }
        *self = Self::new(sr, dr, self.channels);
    }

    pub fn reset(&mut self) {
        self.phase = 0.0;
        self.history = [[0.0; SINC_TAPS]; 2];
        self.hist_pos = 0;
        self.primed = false;
    }

    #[inline]
    pub fn src_rate(&self) -> u32 {
        self.src_rate
    }

    #[inline]
    pub fn dst_rate(&self) -> u32 {
        self.dst_rate
    }

    #[inline]
    pub fn channels(&self) -> usize {
        self.channels
    }

    #[inline]
    fn sanitize(s: f32) -> f32 {
        if s.is_finite() {
            s.clamp(-1.0, 1.0)
        } else {
            0.0
        }
    }

    /// Zero-allocation resampling into pre-allocated `out` slice.
    /// `input` and `out` are interleaved with `self.channels` channels.
    /// Returns the number of interleaved `f32` samples written to `out`.
    pub fn process_into(&mut self, input: &[f32], out: &mut [f32]) -> usize {
        let ch = self.channels;
        let in_frames = input.len() / ch;
        let max_out_frames = out.len() / ch;
        if in_frames == 0 || max_out_frames == 0 {
            return 0;
        }

        // Exact rate-match fast path: zero filtering overhead.
        if self.src_rate == self.dst_rate {
            let frames = in_frames.min(max_out_frames);
            let total = frames * ch;
            for i in 0..total {
                out[i] = Self::sanitize(input[i]);
            }
            return total;
        }

        let coeffs_table: &SincTable = match self.custom_table.as_deref() {
            Some(t) => t,
            None => unity_sinc_table(),
        };
        let step = self.step;
        let mut written_frames = 0usize;
        let mut in_idx = 0usize;

        while written_frames < max_out_frames {
            // Advance input history ring until `phase < 1.0`.
            while self.phase >= 1.0 || !self.primed {
                if !self.primed {
                    // Wait to push first real sample into ring before generating outputs.
                    self.primed = true;
                }
                if in_idx >= in_frames {
                    return written_frames * ch;
                }
                let base = in_idx * ch;
                let pos = self.hist_pos;
                for c in 0..ch {
                    self.history[c][pos] = Self::sanitize(input[base + c]);
                }
                self.hist_pos = (pos + 1) % SINC_TAPS;
                in_idx += 1;
                if self.phase >= 1.0 {
                    self.phase -= 1.0;
                } else {
                    break;
                }
            }

            let frac = self.phase.clamp(0.0, 0.999_999);
            let phase_f = frac * (SINC_PHASES as f64);
            let p0 = (phase_f.floor() as usize).min(SINC_PHASES - 1);
            let p1 = (p0 + 1).min(SINC_PHASES - 1);
            let alpha = (phase_f - (p0 as f64)) as f32;
            let row0 = &coeffs_table[p0];
            let row1 = &coeffs_table[p1];

            let out_base = written_frames * ch;
            // Oldest sample sits at `self.hist_pos`; newest sample sits at `(self.hist_pos + SINC_TAPS - 1) % SINC_TAPS`.
            for c in 0..ch {
                let hist = &self.history[c];
                let mut acc = 0.0f32;
                let mut h_idx = self.hist_pos;
                for tap in 0..SINC_TAPS {
                    let w = row0[tap] + (row1[tap] - row0[tap]) * alpha;
                    acc += hist[h_idx] * w;
                    h_idx += 1;
                    if h_idx == SINC_TAPS {
                        h_idx = 0;
                    }
                }
                out[out_base + c] = Self::sanitize(acc);
            }

            written_frames += 1;
            self.phase += step;
        }

        written_frames * ch
    }

    /// Convenience helper appending resampled interleaved samples into `out`.
    pub fn process(&mut self, input: &[f32], out: &mut Vec<f32>) {
        if input.is_empty() {
            return;
        }
        let ch = self.channels;
        let in_frames = input.len() / ch;
        let est_frames = ((in_frames as f64) * (self.dst_rate as f64) / (self.src_rate as f64))
            .ceil() as usize
            + SINC_TAPS
            + 8;
        let start = out.len();
        out.resize(start + est_frames * ch, 0.0);
        let written = self.process_into(input, &mut out[start..]);
        out.truncate(start + written);
    }
}

// ---------------------------------------------------------------------------
// Dynamic AEC3 Delay Tracker (EMA + Hysteresis)
// ---------------------------------------------------------------------------

pub const MIN_AEC_DELAY_MS: i32 = 10;
pub const MAX_AEC_DELAY_MS: i32 = 350;
pub const DEFAULT_AEC_DELAY_MS: i32 = 40;
const AEC_DELAY_HYSTERESIS_MS: f32 = 10.0;
const AEC_DELAY_EMA_ALPHA: f32 = 0.15;

#[derive(Debug, Clone)]
pub struct DynamicDelayTracker {
    smoothed_ms: f32,
    last_applied_ms: i32,
}

impl Default for DynamicDelayTracker {
    fn default() -> Self {
        Self::new(DEFAULT_AEC_DELAY_MS)
    }
}

impl DynamicDelayTracker {
    pub fn new(initial_ms: i32) -> Self {
        let clamped = initial_ms.clamp(MIN_AEC_DELAY_MS, MAX_AEC_DELAY_MS);
        Self {
            smoothed_ms: clamped as f32,
            last_applied_ms: clamped,
        }
    }

    pub fn current_delay_ms(&self) -> i32 {
        self.last_applied_ms
    }

    pub fn smoothed_ms(&self) -> f32 {
        self.smoothed_ms
    }

    /// Feed a newly observed total hardware + ring-buffer delay (in ms).
    /// Returns `Some(new_delay_ms)` only when the EMA shifts by at least 10 ms
    /// from the last applied value.
    pub fn update(&mut self, observed_ms: f32) -> Option<i32> {
        if !observed_ms.is_finite() {
            return None;
        }
        let clamped = observed_ms.clamp(MIN_AEC_DELAY_MS as f32, MAX_AEC_DELAY_MS as f32);
        self.smoothed_ms += (clamped - self.smoothed_ms) * AEC_DELAY_EMA_ALPHA;
        if (self.smoothed_ms - self.last_applied_ms as f32).abs() >= AEC_DELAY_HYSTERESIS_MS {
            let next = (self.smoothed_ms.round() as i32).clamp(MIN_AEC_DELAY_MS, MAX_AEC_DELAY_MS);
            self.last_applied_ms = next;
            return Some(next);
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_profile_mappings_match_spec() {
        let std_p = AudioProfile::VoiceStandard;
        assert_eq!(std_p.channels(), 1);
        assert_eq!(std_p.max_bitrate(), 48_000);
        assert!(std_p.dtx());
        assert_eq!(std_p.target_hw_buffer_ms(), 10);
        assert!(!std_p.bypass_apm());
        assert_eq!(std_p.ptime_ms(), 20);

        let ll = AudioProfile::VoiceLowLatency;
        assert_eq!(ll.channels(), 1);
        assert_eq!(ll.max_bitrate(), 64_000);
        assert!(ll.dtx());
        assert_eq!(ll.target_hw_buffer_ms(), 5);
        assert!(!ll.bypass_apm());
        assert_eq!(ll.ptime_ms(), 10);

        let music = AudioProfile::MusicHighFidelity;
        assert_eq!(music.channels(), 2);
        assert_eq!(music.max_bitrate(), 128_000);
        assert!(!music.dtx());
        assert_eq!(music.target_hw_buffer_ms(), 10);
        assert!(music.bypass_apm());
        assert_eq!(music.ptime_ms(), 20);
    }

    #[test]
    fn spsc_ring_wraps_and_survives_million_sample_stress_test() {
        let (mut tx, mut rx) = spsc_ring(8);
        assert_eq!(tx.capacity(), 8);
        assert_eq!(tx.push_slice(&[1.0, 2.0, 3.0, 4.0, 5.0, 6.0]), 6);
        let mut tmp = [0.0f32; 4];
        assert_eq!(rx.pop_slice(&mut tmp), 4);
        assert_eq!(tmp, [1.0, 2.0, 3.0, 4.0]);
        // Wrap around end of ring
        assert_eq!(tx.push_slice(&[7.0, 8.0, 9.0, 10.0, 11.0, 12.0]), 6);
        let mut out = [0.0f32; 8];
        assert_eq!(rx.pop_slice(&mut out), 8);
        assert_eq!(out, [5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0]);

        // Two-thread 1,000,000 sample ordered stress test
        let total = 1_000_000usize;
        let (mut prod, mut cons) = spsc_ring(1024);
        let producer = std::thread::spawn(move || {
            let mut sent = 0usize;
            let mut chunk = [0.0f32; 64];
            while sent < total {
                let n = (total - sent).min(chunk.len());
                for (i, slot) in chunk[..n].iter_mut().enumerate() {
                    *slot = ((sent + i) % 10_000) as f32;
                }
                let wrote = prod.push_slice(&chunk[..n]);
                sent += wrote;
                if wrote == 0 {
                    std::thread::yield_now();
                }
            }
        });

        let mut received = 0usize;
        let mut read_buf = [0.0f32; 64];
        while received < total {
            let n = cons.pop_slice(&mut read_buf);
            for i in 0..n {
                let expected = ((received + i) % 10_000) as f32;
                assert_eq!(read_buf[i], expected, "mismatch at sample {}", received + i);
            }
            received += n;
            if n == 0 {
                std::thread::yield_now();
            }
        }
        producer.join().expect("producer thread panicked");
        assert!(cons.is_empty());
    }

    fn dft_magnitude(signal: &[f32], freq_hz: f64, sample_rate: f64) -> f64 {
        let mut re = 0.0f64;
        let mut im = 0.0f64;
        let n = signal.len() as f64;
        let omega = 2.0 * PI * freq_hz / sample_rate;
        for (i, &s) in signal.iter().enumerate() {
            let angle = omega * (i as f64);
            re += (s as f64) * angle.cos();
            im -= (s as f64) * angle.sin();
        }
        (re * re + im * im).sqrt() * 2.0 / n
    }

    #[test]
    fn sinc_resampler_preserves_roundtrip_fidelity_rejects_aliasing_and_isolates_stereo() {
        // 1. 44.1 kHz -> 48 kHz -> 44.1 kHz fidelity on 1 kHz sine
        let in_len = 4_410usize; // 100 ms
        let src: Vec<f32> = (0..in_len)
            .map(|i| 0.5 * ((i as f64) * 2.0 * PI * 1_000.0 / 44_100.0).sin() as f32)
            .collect();
        let mut up = WindowedSincResampler::new(44_100, 48_000, 1);
        let mut mid = Vec::new();
        up.process(&src, &mut mid);
        assert!(
            (mid.len() as isize - 4_800).abs() <= 30,
            "unexpected upsampled length: {}",
            mid.len()
        );
        let mut down = WindowedSincResampler::new(48_000, 44_100, 1);
        let mut rt = Vec::new();
        down.process(&mid, &mut rt);
        let steady = &rt[200..rt.len().saturating_sub(200)];
        let tone_mag = dft_magnitude(steady, 1_000.0, 44_100.0);
        let err_mag = dft_magnitude(steady, 3_000.0, 44_100.0);
        let snr_db = 20.0 * (tone_mag / err_mag.max(1e-9)).log10();
        assert!(tone_mag > 0.45 && tone_mag < 0.55, "tone_mag={tone_mag}");
        assert!(snr_db > 65.0, "expected clean roundtrip SNR, got {snr_db:.1} dB");

        // 2. High-frequency alias rejection when downsampling 96 kHz -> 48 kHz (40 kHz folds to 8 kHz)
        let n_hi = 9_600usize;
        let hi_tone: Vec<f32> = (0..n_hi)
            .map(|i| 0.8 * ((i as f64) * 2.0 * PI * 40_000.0 / 96_000.0).sin() as f32)
            .collect();
        let mut decim = WindowedSincResampler::new(96_000, 48_000, 1);
        let mut lo = Vec::new();
        decim.process(&hi_tone, &mut lo);
        let lo_steady = &lo[100..lo.len().saturating_sub(100)];
        let alias_mag = dft_magnitude(lo_steady, 8_000.0, 48_000.0);
        let alias_db = 20.0 * (0.8 / alias_mag.max(1e-12)).log10();
        assert!(
            alias_db > 80.0,
            "expected >80 dB stopband alias rejection, got {alias_db:.1} dB (mag={alias_mag})"
        );

        // 3. Stereo L/R isolation
        let mut stereo_in = Vec::with_capacity(4_410 * 2);
        for i in 0..4_410usize {
            let l = 0.6 * ((i as f64) * 2.0 * PI * 440.0 / 44_100.0).sin() as f32;
            stereo_in.push(l);
            stereo_in.push(0.0); // Right channel silent
        }
        let mut stereo_resampler = WindowedSincResampler::new(44_100, 48_000, 2);
        let mut stereo_out = Vec::new();
        stereo_resampler.process(&stereo_in, &mut stereo_out);
        assert_eq!(stereo_out.len() % 2, 0);
        let mut l_energy = 0.0f32;
        let mut r_energy = 0.0f32;
        for frame in stereo_out.chunks_exact(2).skip(32) {
            l_energy += frame[0] * frame[0];
            r_energy += frame[1] * frame[1];
        }
        assert!(l_energy > 10.0);
        assert_eq!(r_energy, 0.0, "right channel leaked audio from left channel");
    }

    #[test]
    fn dynamic_delay_tracker_converges_clamps_and_applies_hysteresis() {
        let mut tracker = DynamicDelayTracker::default();
        assert_eq!(tracker.current_delay_ms(), 40);

        // Small jitter (< 10 ms EMA shift) does not churn AEC delay
        assert_eq!(tracker.update(44.0), None);
        assert_eq!(tracker.update(38.0), None);

        // Sustained jump converges upward and emits updates
        let mut updates = Vec::new();
        for _ in 0..40 {
            if let Some(ms) = tracker.update(180.0) {
                updates.push(ms);
            }
        }
        assert!(!updates.is_empty());
        let last = *updates.last().unwrap();
        assert!((last - 180).abs() <= 10, "expected convergence near 180 ms, got {last}");

        // Out-of-range values clamp cleanly to [10, 350]; final <10 ms gap is suppressed by hysteresis.
        for _ in 0..80 {
            let _ = tracker.update(9_999.0);
        }
        assert!(
            tracker.current_delay_ms() <= MAX_AEC_DELAY_MS
                && (MAX_AEC_DELAY_MS - tracker.current_delay_ms()) < 10,
            "expected delay within hysteresis of {MAX_AEC_DELAY_MS}, got {}",
            tracker.current_delay_ms()
        );
        assert!((tracker.smoothed_ms() - MAX_AEC_DELAY_MS as f32).abs() < 1.0);
        for _ in 0..80 {
            let _ = tracker.update(-50.0);
        }
        assert!(
            tracker.current_delay_ms() >= MIN_AEC_DELAY_MS
                && (tracker.current_delay_ms() - MIN_AEC_DELAY_MS) < 10,
            "expected delay within hysteresis of {MIN_AEC_DELAY_MS}, got {}",
            tracker.current_delay_ms()
        );
        assert!((tracker.smoothed_ms() - MIN_AEC_DELAY_MS as f32).abs() < 1.0);
    }
}
