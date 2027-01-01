//! Windows WASAPI process-loopback audio capture (`AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK`).
//!
//! Uses only `windows-sys` (`Win32_Media_Audio`, `Win32_System_Com`,
//! `Win32_System_Com_StructuredStorage`, `Win32_System_Threading`) — zero new crates.
//! Streams 48 kHz mono s16le PCM wrapped in binary `CFAP` frames via `tauri::ipc::Channel`.

use super::{
    convert_f32_interleaved_to_s16le_mono, encode_app_audio_pcm_frame,
    resolve_process_loopback_target, AppAudioCaptureHandle, NativeMediaInner,
    ProcessLoopbackTarget, APP_AUDIO_CHANNELS, APP_AUDIO_CHUNK_BYTES, APP_AUDIO_FMT_S16LE,
    APP_AUDIO_SAMPLE_RATE,
};
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::Arc;
use tauri::ipc::{Channel, InvokeResponseBody};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Media::Audio::{
    ActivateAudioInterfaceAsync, AUDIOCLIENT_ACTIVATION_PARAMS, AUDIOCLIENT_ACTIVATION_PARAMS_0,
    AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK, AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS,
    PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
    PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE, VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
    WAVEFORMATEX,
};
use windows_sys::Win32::System::Com::StructuredStorage::{PROPVARIANT, PROPVARIANT_0, PROPVARIANT_0_0, PROPVARIANT_0_0_0};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, CoUninitialize, BLOB, COINIT_MULTITHREADED};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForSingleObject};

const VT_BLOB: u16 = 65;
const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;
const AUDCLNT_SHAREMODE_SHARED: i32 = 0;
const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
const AUDCLNT_STREAMFLAGS_EVENTCALLBACK: u32 = 0x0004_0000;
const AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM: u32 = 0x8000_0000;
const AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY: u32 = 0x0800_0000;
const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x2;
const S_OK: HRESULT = 0;
const E_NOINTERFACE: HRESULT = 0x8000_4002_u32 as i32;
const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;

// {1CB9AD4C-DBFA-4c32-B178-C2F568A703B2}
const IID_IAUDIOCLIENT: GUID = GUID {
    data1: 0x1CB9_AD4C,
    data2: 0xDBFA,
    data3: 0x4C32,
    data4: [0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2],
};

// {C8ADBD64-E71E-48a0-A4DE-185C395CD317}
const IID_IAUDIOCAPTURECLIENT: GUID = GUID {
    data1: 0xC8AD_BD64,
    data2: 0xE71E,
    data3: 0x48A0,
    data4: [0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17],
};

// {41D949AB-9862-444A-80F6-C261334DA5EB}
const IID_IACTIVATEAUDIOINTERFACECOMPLETIONHANDLER: GUID = GUID {
    data1: 0x41D9_49AB,
    data2: 0x9862,
    data3: 0x444A,
    data4: [0x80, 0xF6, 0xC2, 0x61, 0x33, 0x4D, 0xA5, 0xEB],
};

// {00000000-0000-0000-C000-000000000046}
const IID_IUNKNOWN: GUID = GUID {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

#[inline]
fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

#[repr(C)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IActivateAudioInterfaceAsyncOperationVtbl {
    base: IUnknownVtbl,
    get_activate_result:
        unsafe extern "system" fn(*mut c_void, *mut HRESULT, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IActivateAudioInterfaceCompletionHandlerVtbl {
    base: IUnknownVtbl,
    activate_completed: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IAudioClientVtbl {
    base: IUnknownVtbl,
    initialize: unsafe extern "system" fn(
        *mut c_void,
        i32,
        u32,
        i64,
        i64,
        *const WAVEFORMATEX,
        *const GUID,
    ) -> HRESULT,
    get_buffer_size: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    get_stream_latency: unsafe extern "system" fn(*mut c_void, *mut i64) -> HRESULT,
    get_current_padding: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    is_format_supported: unsafe extern "system" fn(
        *mut c_void,
        i32,
        *const WAVEFORMATEX,
        *mut *mut WAVEFORMATEX,
    ) -> HRESULT,
    get_mix_format: unsafe extern "system" fn(*mut c_void, *mut *mut WAVEFORMATEX) -> HRESULT,
    get_device_period: unsafe extern "system" fn(*mut c_void, *mut i64, *mut i64) -> HRESULT,
    start: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    stop: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    reset: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    set_event_handle: unsafe extern "system" fn(*mut c_void, HANDLE) -> HRESULT,
    get_service:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
}

#[repr(C)]
struct IAudioCaptureClientVtbl {
    base: IUnknownVtbl,
    get_buffer: unsafe extern "system" fn(
        *mut c_void,
        *mut *mut u8,
        *mut u32,
        *mut u32,
        *mut u64,
        *mut u64,
    ) -> HRESULT,
    release_buffer: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    get_next_packet_size: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
}

#[repr(C)]
struct CompletionHandler {
    vtbl: *const IActivateAudioInterfaceCompletionHandlerVtbl,
    ref_count: AtomicU32,
    event: HANDLE,
    hr: AtomicI32,
    audio_client: std::sync::Mutex<*mut c_void>,
}

unsafe impl Send for CompletionHandler {}
unsafe impl Sync for CompletionHandler {}

unsafe extern "system" fn ch_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if riid.is_null() {
        return E_NOINTERFACE;
    }
    if guid_eq(&*riid, &IID_IUNKNOWN)
        || guid_eq(&*riid, &IID_IACTIVATEAUDIOINTERFACECOMPLETIONHANDLER)
    {
        *ppv = this;
        ch_add_ref(this);
        S_OK
    } else {
        E_NOINTERFACE
    }
}

unsafe extern "system" fn ch_add_ref(this: *mut c_void) -> u32 {
    let handler = &*(this as *const CompletionHandler);
    handler.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn ch_release(this: *mut c_void) -> u32 {
    let handler = &*(this as *const CompletionHandler);
    let prev = handler.ref_count.fetch_sub(1, Ordering::Release);
    if prev == 1 {
        std::sync::atomic::fence(Ordering::Acquire);
        let boxed = Box::from_raw(this as *mut CompletionHandler);
        drop(boxed);
    }
    prev - 1
}

unsafe extern "system" fn ch_activate_completed(
    this: *mut c_void,
    operation: *mut c_void,
) -> HRESULT {
    let handler = &*(this as *const CompletionHandler);
    let mut activate_hr: HRESULT = -1;
    let mut unk: *mut c_void = ptr::null_mut();
    if !operation.is_null() {
        let op_vtbl = *(operation as *const *const IActivateAudioInterfaceAsyncOperationVtbl);
        let _ = ((*op_vtbl).get_activate_result)(operation, &mut activate_hr, &mut unk);
    }
    if activate_hr == S_OK && !unk.is_null() {
        let unk_vtbl = *(unk as *const *const IUnknownVtbl);
        let mut client: *mut c_void = ptr::null_mut();
        let qi_hr = ((*unk_vtbl).query_interface)(unk, &IID_IAUDIOCLIENT, &mut client);
        ((*unk_vtbl).release)(unk);
        if qi_hr == S_OK && !client.is_null() {
            if let Ok(mut guard) = handler.audio_client.lock() {
                *guard = client;
            }
            handler.hr.store(S_OK, Ordering::Release);
        } else {
            handler.hr.store(qi_hr, Ordering::Release);
        }
    } else {
        handler.hr.store(activate_hr, Ordering::Release);
    }
    SetEvent(handler.event);
    S_OK
}

static COMPLETION_VTBL: IActivateAudioInterfaceCompletionHandlerVtbl =
    IActivateAudioInterfaceCompletionHandlerVtbl {
        base: IUnknownVtbl {
            query_interface: ch_query_interface,
            add_ref: ch_add_ref,
            release: ch_release,
        },
        activate_completed: ch_activate_completed,
    };

unsafe fn release_com(ptr: *mut c_void) {
    if !ptr.is_null() {
        let vtbl = *(ptr as *const *const IUnknownVtbl);
        ((*vtbl).release)(ptr);
    }
}

fn convert_wasapi_packet_to_s16le_mono(
    data: *const u8,
    frames: u32,
    channels: usize,
    bits_per_sample: u16,
    format_tag: u16,
) -> Vec<u8> {
    if frames == 0 || channels == 0 || data.is_null() {
        return Vec::new();
    }
    let total_samples = (frames as usize) * channels;
    if bits_per_sample == 32 && (format_tag == WAVE_FORMAT_IEEE_FLOAT || format_tag == WAVE_FORMAT_EXTENSIBLE) {
        let mut floats = Vec::with_capacity(total_samples);
        unsafe {
            let bytes = std::slice::from_raw_parts(data, total_samples * 4);
            for chunk in bytes.chunks_exact(4) {
                floats.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }
        return convert_f32_interleaved_to_s16le_mono(&floats, channels);
    }
    if bits_per_sample == 16 && (format_tag == WAVE_FORMAT_PCM || format_tag == WAVE_FORMAT_EXTENSIBLE) {
        let mut out = Vec::with_capacity((frames as usize) * 2);
        unsafe {
            let bytes = std::slice::from_raw_parts(data, total_samples * 2);
            for f in 0..frames as usize {
                let mut acc = 0i32;
                for c in 0..channels {
                    let i = (f * channels + c) * 2;
                    acc += i16::from_le_bytes([bytes[i], bytes[i + 1]]) as i32;
                }
                let mono = (acc / channels as i32).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                out.extend_from_slice(&mono.to_le_bytes());
            }
        }
        return out;
    }
    Vec::new()
}

pub(super) fn start_windows_app_audio_capture(
    inner: &NativeMediaInner,
    target_id: Option<String>,
    on_pcm: Option<Channel<InvokeResponseBody>>,
) -> Result<bool, String> {
    let existing = inner.capture.lock().ok().and_then(|mut g| g.take());
    if let Some(h) = existing {
        h.stop();
    }

    let channel = on_pcm.ok_or_else(|| {
        "Windows WASAPI process loopback requires a binary IPC Channel (on_pcm)".to_string()
    })?;
    let target = resolve_process_loopback_target(target_id.as_deref(), std::process::id())?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let done_flag = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop_flag);
    let thread_done = Arc::clone(&done_flag);

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

    let thread = std::thread::Builder::new()
        .name("campfire-wasapi-loopback".into())
        .spawn(move || {
            let res = run_wasapi_loopback_loop(target, channel, Arc::clone(&thread_stop), ready_tx);
            if res.is_err() {
                // Error already reported if before ready_tx was sent.
            }
            thread_done.store(true, Ordering::Release);
        })
        .map_err(|e| format!("Failed to spawn WASAPI loopback thread: {e}"))?;

    match ready_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(Ok(())) => {
            if let Ok(mut guard) = inner.capture.lock() {
                *guard = Some(AppAudioCaptureHandle {
                    stop_flag,
                    done_flag,
                    thread: Some(thread),
                });
            } else {
                stop_flag.store(true, Ordering::SeqCst);
                let _ = thread.join();
                return Err("Failed to lock capture state".into());
            }
            Ok(true)
        }
        Ok(Err(e)) => {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = thread.join();
            Err(e)
        }
        Err(_) => {
            stop_flag.store(true, Ordering::SeqCst);
            Err("Timed out initializing Windows WASAPI process loopback capture".into())
        }
    }
}

fn run_wasapi_loopback_loop(
    target: ProcessLoopbackTarget,
    channel: Channel<InvokeResponseBody>,
    stop_flag: Arc<AtomicBool>,
    ready_tx: std::sync::mpsc::SyncSender<Result<(), String>>,
) -> Result<(), String> {
    unsafe {
        let co_hr = CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32);
        let did_co_init = co_hr >= 0;

        let cleanup_com = |did_init: bool| {
            if did_init {
                CoUninitialize();
            }
        };

        let activate_event = CreateEventW(ptr::null(), 1, 0, ptr::null());
        if activate_event.is_null() {
            let msg = "CreateEventW failed for WASAPI activation".to_string();
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let (mode, target_pid) = match target {
            ProcessLoopbackTarget::IncludeProcessTree(pid) => {
                (PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE, pid)
            }
            ProcessLoopbackTarget::ExcludeSelfTree(pid) => {
                (PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE, pid)
            }
        };

        let mut activation_params = AUDIOCLIENT_ACTIVATION_PARAMS {
            ActivationType: AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
            Anonymous: AUDIOCLIENT_ACTIVATION_PARAMS_0 {
                ProcessLoopbackParams: AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS {
                    TargetProcessId: target_pid,
                    ProcessLoopbackMode: mode,
                },
            },
        };

        let propvar = PROPVARIANT {
            Anonymous: PROPVARIANT_0 {
                Anonymous: PROPVARIANT_0_0 {
                    vt: VT_BLOB,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: PROPVARIANT_0_0_0 {
                        blob: BLOB {
                            cbSize: std::mem::size_of::<AUDIOCLIENT_ACTIVATION_PARAMS>() as u32,
                            pBlobData: &mut activation_params as *mut _ as *mut u8,
                        },
                    },
                },
            },
        };

        let handler = Box::into_raw(Box::new(CompletionHandler {
            vtbl: &COMPLETION_VTBL,
            ref_count: AtomicU32::new(1),
            event: activate_event,
            hr: AtomicI32::new(-1),
            audio_client: std::sync::Mutex::new(ptr::null_mut()),
        }));

        let mut async_op: *mut c_void = ptr::null_mut();
        let hr = ActivateAudioInterfaceAsync(
            VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
            &IID_IAUDIOCLIENT,
            &propvar,
            handler as *mut c_void,
            &mut async_op,
        );
        if hr < 0 {
            release_com(handler as *mut c_void);
            CloseHandle(activate_event);
            let msg = format!("ActivateAudioInterfaceAsync failed (HRESULT 0x{:08X})", hr as u32);
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let wait_res = WaitForSingleObject(activate_event, 4_000);
        if !async_op.is_null() {
            release_com(async_op);
        }
        let activation_hr = (*handler).hr.load(Ordering::Acquire);
        let audio_client = (*handler)
            .audio_client
            .lock()
            .map(|mut g| {
                let p = *g;
                *g = ptr::null_mut();
                p
            })
            .unwrap_or(ptr::null_mut());
        release_com(handler as *mut c_void);
        CloseHandle(activate_event);

        if wait_res != WAIT_OBJECT_0 || activation_hr < 0 || audio_client.is_null() {
            if !audio_client.is_null() {
                release_com(audio_client);
            }
            let msg = format!(
                "WASAPI process loopback activation failed (HRESULT 0x{:08X})",
                activation_hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let ac_vtbl = *(audio_client as *const *const IAudioClientVtbl);

        // Request 48 kHz mono s16le with WASAPI autoconvert; inspect mix format as fallback.
        let mut desired = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_PCM,
            nChannels: APP_AUDIO_CHANNELS,
            nSamplesPerSec: APP_AUDIO_SAMPLE_RATE,
            nAvgBytesPerSec: APP_AUDIO_SAMPLE_RATE * (APP_AUDIO_CHANNELS as u32) * 2,
            nBlockAlign: APP_AUDIO_CHANNELS * 2,
            wBitsPerSample: 16,
            cbSize: 0,
        };

        let sample_event = CreateEventW(ptr::null(), 0, 0, ptr::null());
        if sample_event.is_null() {
            release_com(audio_client);
            let msg = "CreateEventW failed for WASAPI sample event".to_string();
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let flags = AUDCLNT_STREAMFLAGS_LOOPBACK
            | AUDCLNT_STREAMFLAGS_EVENTCALLBACK
            | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
            | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
        let mut mix_ptr: *mut WAVEFORMATEX = ptr::null_mut();
        let mut init_hr = ((*ac_vtbl).initialize)(
            audio_client,
            AUDCLNT_SHAREMODE_SHARED,
            flags,
            200_000, // 20 ms buffer in 100-ns units
            0,
            &desired,
            ptr::null(),
        );
        let (eff_rate, eff_ch, eff_bits, eff_tag) = if init_hr >= 0 {
            (
                APP_AUDIO_SAMPLE_RATE,
                APP_AUDIO_CHANNELS as usize,
                16u16,
                WAVE_FORMAT_PCM,
            )
        } else {
            let _ = ((*ac_vtbl).get_mix_format)(audio_client, &mut mix_ptr);
            if mix_ptr.is_null() {
                CloseHandle(sample_event);
                release_com(audio_client);
                let msg = format!(
                    "IAudioClient::Initialize failed (HRESULT 0x{:08X})",
                    init_hr as u32
                );
                let _ = ready_tx.send(Err(msg.clone()));
                cleanup_com(did_co_init);
                return Err(msg);
            }
            init_hr = ((*ac_vtbl).initialize)(
                audio_client,
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                200_000,
                0,
                mix_ptr,
                ptr::null(),
            );
            let mf = &*mix_ptr;
            desired.nSamplesPerSec = mf.nSamplesPerSec;
            let tuple = (
                mf.nSamplesPerSec,
                mf.nChannels as usize,
                mf.wBitsPerSample,
                mf.wFormatTag,
            );
            CoTaskMemFree(mix_ptr as *const c_void);
            tuple
        };

        if init_hr < 0 {
            CloseHandle(sample_event);
            release_com(audio_client);
            let msg = format!(
                "IAudioClient::Initialize failed (HRESULT 0x{:08X})",
                init_hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let _ = ((*ac_vtbl).set_event_handle)(audio_client, sample_event);
        let mut capture_client: *mut c_void = ptr::null_mut();
        let svc_hr =
            ((*ac_vtbl).get_service)(audio_client, &IID_IAUDIOCAPTURECLIENT, &mut capture_client);
        if svc_hr < 0 || capture_client.is_null() {
            CloseHandle(sample_event);
            release_com(audio_client);
            let msg = format!(
                "IAudioClient::GetService(IAudioCaptureClient) failed (HRESULT 0x{:08X})",
                svc_hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let start_hr = ((*ac_vtbl).start)(audio_client);
        if start_hr < 0 {
            release_com(capture_client);
            CloseHandle(sample_event);
            release_com(audio_client);
            let msg = format!(
                "IAudioClient::Start failed (HRESULT 0x{:08X})",
                start_hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let _ = ready_tx.send(Ok(()));

        let cc_vtbl = *(capture_client as *const *const IAudioCaptureClientVtbl);
        let mut pending = Vec::with_capacity(APP_AUDIO_CHUNK_BYTES * 2);

        while !stop_flag.load(Ordering::Relaxed) {
            let _ = WaitForSingleObject(sample_event, 50);
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            loop {
                let mut packet_frames: u32 = 0;
                if ((*cc_vtbl).get_next_packet_size)(capture_client, &mut packet_frames) < 0
                    || packet_frames == 0
                {
                    break;
                }
                let mut data_ptr: *mut u8 = ptr::null_mut();
                let mut num_frames: u32 = 0;
                let mut flags_out: u32 = 0;
                let mut dev_pos: u64 = 0;
                let mut qpc_pos: u64 = 0;
                if ((*cc_vtbl).get_buffer)(
                    capture_client,
                    &mut data_ptr,
                    &mut num_frames,
                    &mut flags_out,
                    &mut dev_pos,
                    &mut qpc_pos,
                ) < 0
                {
                    break;
                }
                if (flags_out & AUDCLNT_BUFFERFLAGS_SILENT) != 0 {
                    pending.resize(pending.len() + (num_frames as usize) * 2, 0u8);
                } else {
                    let s16 = convert_wasapi_packet_to_s16le_mono(
                        data_ptr,
                        num_frames,
                        eff_ch,
                        eff_bits,
                        eff_tag,
                    );
                    pending.extend_from_slice(&s16);
                }
                let _ = ((*cc_vtbl).release_buffer)(capture_client, num_frames);

                while pending.len() >= APP_AUDIO_CHUNK_BYTES {
                    let frame = encode_app_audio_pcm_frame(
                        eff_rate,
                        APP_AUDIO_CHANNELS,
                        APP_AUDIO_FMT_S16LE,
                        &pending[..APP_AUDIO_CHUNK_BYTES],
                    );
                    pending.drain(..APP_AUDIO_CHUNK_BYTES);
                    if channel.send(InvokeResponseBody::Raw(frame)).is_err() {
                        stop_flag.store(true, Ordering::Relaxed);
                        break;
                    }
                }
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
            }
        }

        let _ = ((*ac_vtbl).stop)(audio_client);
        release_com(capture_client);
        CloseHandle(sample_event);
        release_com(audio_client);
        cleanup_com(did_co_init);
        Ok(())
    }
}

fn convert_wasapi_packet_to_s16_stereo(
    data: *const u8,
    frames: u32,
    channels: usize,
    bits_per_sample: u16,
    format_tag: u16,
    out: &mut Vec<i16>,
) {
    if frames == 0 || channels == 0 || data.is_null() {
        return;
    }
    let total_samples = (frames as usize) * channels;
    let f32_to_i16 = |v: f32| -> i16 {
        let s = if v.is_finite() { v.clamp(-1.0, 1.0) } else { 0.0 };
        (s * 32767.0).round().clamp(i16::MIN as f32, i16::MAX as f32) as i16
    };
    if bits_per_sample == 32
        && (format_tag == WAVE_FORMAT_IEEE_FLOAT || format_tag == WAVE_FORMAT_EXTENSIBLE)
    {
        unsafe {
            let bytes = std::slice::from_raw_parts(data, total_samples * 4);
            for f in 0..frames as usize {
                let base = f * channels * 4;
                let l = f32::from_le_bytes([
                    bytes[base],
                    bytes[base + 1],
                    bytes[base + 2],
                    bytes[base + 3],
                ]);
                let r = if channels >= 2 {
                    let rb = base + 4;
                    f32::from_le_bytes([bytes[rb], bytes[rb + 1], bytes[rb + 2], bytes[rb + 3]])
                } else {
                    l
                };
                out.push(f32_to_i16(l));
                out.push(f32_to_i16(r));
            }
        }
    } else if bits_per_sample == 16
        && (format_tag == WAVE_FORMAT_PCM || format_tag == WAVE_FORMAT_EXTENSIBLE)
    {
        unsafe {
            let bytes = std::slice::from_raw_parts(data, total_samples * 2);
            for f in 0..frames as usize {
                let base = f * channels * 2;
                let l = i16::from_le_bytes([bytes[base], bytes[base + 1]]);
                let r = if channels >= 2 {
                    let rb = base + 2;
                    i16::from_le_bytes([bytes[rb], bytes[rb + 1]])
                } else {
                    l
                };
                out.push(l);
                out.push(r);
            }
        }
    }
}

pub(super) fn start_windows_native_stereo_pcm_loopback(
    target_id: Option<String>,
    frame_tx: tokio::sync::mpsc::Sender<Vec<i16>>,
) -> Result<super::NativePcmLoopbackHandle, String> {
    let target = resolve_process_loopback_target(target_id.as_deref(), std::process::id())?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let done_flag = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop_flag);
    let thread_done = Arc::clone(&done_flag);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

    let thread = std::thread::Builder::new()
        .name("campfire-wasapi-native-stereo".into())
        .spawn(move || {
            let _ = run_wasapi_stereo_pcm_loop(target, frame_tx, Arc::clone(&thread_stop), ready_tx);
            thread_done.store(true, Ordering::Release);
        })
        .map_err(|e| format!("Failed to spawn WASAPI stereo loopback thread: {e}"))?;

    match ready_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(Ok(())) => Ok(super::NativePcmLoopbackHandle {
            stop_flag,
            done_flag,
            thread: Some(thread),
        }),
        Ok(Err(e)) => {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = thread.join();
            Err(e)
        }
        Err(_) => {
            stop_flag.store(true, Ordering::SeqCst);
            Err("Timed out initializing Windows WASAPI stereo process loopback".into())
        }
    }
}

fn run_wasapi_stereo_pcm_loop(
    target: ProcessLoopbackTarget,
    frame_tx: tokio::sync::mpsc::Sender<Vec<i16>>,
    stop_flag: Arc<AtomicBool>,
    ready_tx: std::sync::mpsc::SyncSender<Result<(), String>>,
) -> Result<(), String> {
    unsafe {
        let co_hr = CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32);
        let did_co_init = co_hr >= 0;
        let cleanup_com = |did_init: bool| {
            if did_init {
                CoUninitialize();
            }
        };

        let activate_event = CreateEventW(ptr::null(), 1, 0, ptr::null());
        if activate_event.is_null() {
            let msg = "CreateEventW failed for WASAPI stereo activation".to_string();
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let (mode, target_pid) = match target {
            ProcessLoopbackTarget::IncludeProcessTree(pid) => {
                (PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE, pid)
            }
            ProcessLoopbackTarget::ExcludeSelfTree(pid) => {
                (PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE, pid)
            }
        };
        let mut activation_params = AUDIOCLIENT_ACTIVATION_PARAMS {
            ActivationType: AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
            Anonymous: AUDIOCLIENT_ACTIVATION_PARAMS_0 {
                ProcessLoopbackParams: AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS {
                    TargetProcessId: target_pid,
                    ProcessLoopbackMode: mode,
                },
            },
        };
        let propvar = PROPVARIANT {
            Anonymous: PROPVARIANT_0 {
                Anonymous: PROPVARIANT_0_0 {
                    vt: VT_BLOB,
                    wReserved1: 0,
                    wReserved2: 0,
                    wReserved3: 0,
                    Anonymous: PROPVARIANT_0_0_0 {
                        blob: BLOB {
                            cbSize: std::mem::size_of::<AUDIOCLIENT_ACTIVATION_PARAMS>() as u32,
                            pBlobData: &mut activation_params as *mut _ as *mut u8,
                        },
                    },
                },
            },
        };
        let handler = Box::into_raw(Box::new(CompletionHandler {
            vtbl: &COMPLETION_VTBL,
            ref_count: AtomicU32::new(1),
            event: activate_event,
            hr: AtomicI32::new(-1),
            audio_client: std::sync::Mutex::new(ptr::null_mut()),
        }));
        let mut async_op: *mut c_void = ptr::null_mut();
        let hr = ActivateAudioInterfaceAsync(
            VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
            &IID_IAUDIOCLIENT,
            &propvar,
            handler as *mut c_void,
            &mut async_op,
        );
        if hr < 0 {
            release_com(handler as *mut c_void);
            CloseHandle(activate_event);
            let msg = format!(
                "ActivateAudioInterfaceAsync (stereo) failed (HRESULT 0x{:08X})",
                hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }
        let wait_res = WaitForSingleObject(activate_event, 4_000);
        if !async_op.is_null() {
            release_com(async_op);
        }
        let activation_hr = (*handler).hr.load(Ordering::Acquire);
        let audio_client = (*handler)
            .audio_client
            .lock()
            .map(|mut g| {
                let p = *g;
                *g = ptr::null_mut();
                p
            })
            .unwrap_or(ptr::null_mut());
        release_com(handler as *mut c_void);
        CloseHandle(activate_event);
        if wait_res != WAIT_OBJECT_0 || activation_hr < 0 || audio_client.is_null() {
            if !audio_client.is_null() {
                release_com(audio_client);
            }
            let msg = format!(
                "WASAPI stereo loopback activation failed (HRESULT 0x{:08X})",
                activation_hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let ac_vtbl = *(audio_client as *const *const IAudioClientVtbl);
        let desired = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_PCM,
            nChannels: super::NATIVE_SCREEN_AUDIO_CHANNELS,
            nSamplesPerSec: APP_AUDIO_SAMPLE_RATE,
            nAvgBytesPerSec: APP_AUDIO_SAMPLE_RATE * (super::NATIVE_SCREEN_AUDIO_CHANNELS as u32) * 2,
            nBlockAlign: super::NATIVE_SCREEN_AUDIO_CHANNELS * 2,
            wBitsPerSample: 16,
            cbSize: 0,
        };
        let sample_event = CreateEventW(ptr::null(), 0, 0, ptr::null());
        if sample_event.is_null() {
            release_com(audio_client);
            let msg = "CreateEventW failed for WASAPI stereo sample event".to_string();
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }
        let flags = AUDCLNT_STREAMFLAGS_LOOPBACK
            | AUDCLNT_STREAMFLAGS_EVENTCALLBACK
            | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
            | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
        let mut init_hr = ((*ac_vtbl).initialize)(
            audio_client,
            AUDCLNT_SHAREMODE_SHARED,
            flags,
            100_000, // 10 ms buffer
            0,
            &desired,
            ptr::null(),
        );
        let (eff_ch, eff_bits, eff_tag) = if init_hr >= 0 {
            (2usize, 16u16, WAVE_FORMAT_PCM)
        } else {
            let mut mix_ptr: *mut WAVEFORMATEX = ptr::null_mut();
            let _ = ((*ac_vtbl).get_mix_format)(audio_client, &mut mix_ptr);
            if mix_ptr.is_null() {
                CloseHandle(sample_event);
                release_com(audio_client);
                let msg = format!(
                    "IAudioClient::Initialize (stereo) failed (HRESULT 0x{:08X})",
                    init_hr as u32
                );
                let _ = ready_tx.send(Err(msg.clone()));
                cleanup_com(did_co_init);
                return Err(msg);
            }
            init_hr = ((*ac_vtbl).initialize)(
                audio_client,
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                100_000,
                0,
                mix_ptr,
                ptr::null(),
            );
            let mf = &*mix_ptr;
            let tuple = (mf.nChannels as usize, mf.wBitsPerSample, mf.wFormatTag);
            CoTaskMemFree(mix_ptr as *const c_void);
            tuple
        };
        if init_hr < 0 {
            CloseHandle(sample_event);
            release_com(audio_client);
            let msg = format!(
                "IAudioClient::Initialize (stereo) failed (HRESULT 0x{:08X})",
                init_hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }

        let _ = ((*ac_vtbl).set_event_handle)(audio_client, sample_event);
        let mut capture_client: *mut c_void = ptr::null_mut();
        let svc_hr =
            ((*ac_vtbl).get_service)(audio_client, &IID_IAUDIOCAPTURECLIENT, &mut capture_client);
        if svc_hr < 0 || capture_client.is_null() {
            CloseHandle(sample_event);
            release_com(audio_client);
            let msg = format!(
                "IAudioClient::GetService(IAudioCaptureClient) failed (HRESULT 0x{:08X})",
                svc_hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }
        let start_hr = ((*ac_vtbl).start)(audio_client);
        if start_hr < 0 {
            release_com(capture_client);
            CloseHandle(sample_event);
            release_com(audio_client);
            let msg = format!(
                "IAudioClient::Start (stereo) failed (HRESULT 0x{:08X})",
                start_hr as u32
            );
            let _ = ready_tx.send(Err(msg.clone()));
            cleanup_com(did_co_init);
            return Err(msg);
        }
        let _ = ready_tx.send(Ok(()));

        let cc_vtbl = *(capture_client as *const *const IAudioCaptureClientVtbl);
        let mut pending = Vec::<i16>::with_capacity(super::NATIVE_SCREEN_AUDIO_FRAME_SAMPLES * 4);
        while !stop_flag.load(Ordering::Relaxed) {
            let _ = WaitForSingleObject(sample_event, 20);
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            loop {
                let mut packet_frames: u32 = 0;
                if ((*cc_vtbl).get_next_packet_size)(capture_client, &mut packet_frames) < 0
                    || packet_frames == 0
                {
                    break;
                }
                let mut data_ptr: *mut u8 = ptr::null_mut();
                let mut num_frames: u32 = 0;
                let mut flags_out: u32 = 0;
                let mut dev_pos: u64 = 0;
                let mut qpc_pos: u64 = 0;
                if ((*cc_vtbl).get_buffer)(
                    capture_client,
                    &mut data_ptr,
                    &mut num_frames,
                    &mut flags_out,
                    &mut dev_pos,
                    &mut qpc_pos,
                ) < 0
                {
                    break;
                }
                if (flags_out & AUDCLNT_BUFFERFLAGS_SILENT) != 0 {
                    pending.resize(pending.len() + (num_frames as usize) * 2, 0i16);
                } else {
                    convert_wasapi_packet_to_s16_stereo(
                        data_ptr,
                        num_frames,
                        eff_ch,
                        eff_bits,
                        eff_tag,
                        &mut pending,
                    );
                }
                let _ = ((*cc_vtbl).release_buffer)(capture_client, num_frames);
                while pending.len() >= super::NATIVE_SCREEN_AUDIO_FRAME_SAMPLES {
                    let chunk: Vec<i16> = pending
                        .drain(..super::NATIVE_SCREEN_AUDIO_FRAME_SAMPLES)
                        .collect();
                    let _ = frame_tx.try_send(chunk);
                }
            }
        }

        let _ = ((*ac_vtbl).stop)(audio_client);
        release_com(capture_client);
        CloseHandle(sample_event);
        release_com(audio_client);
        cleanup_com(did_co_init);
        Ok(())
    }
}
