use std::f32::consts::TAU;
use std::ffi::c_void;
use std::fs::File;
use std::io::Cursor;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use symphonia::core::audio::{AudioBufferRef, SampleBuffer};
use symphonia::core::codecs::{Decoder, DecoderOptions, CODEC_TYPE_NULL};
use symphonia::core::errors::Error as SymphoniaError;
use symphonia::core::formats::{FormatOptions, FormatReader};
use symphonia::core::io::{MediaSourceStream, MediaSourceStreamOptions};
use symphonia::core::meta::MetadataOptions;
use symphonia::core::probe::Hint;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const DEV_MUSIC_YT_URL: &str = "https://www.youtube.com/watch?v=2A9MCGgEc_k";
pub const DEV_MUSIC_YT_TITLE: &str = "Al Yazmalım — Devrim CANEN";
pub const DEV_MUSIC_BPM: f32 = 86.0;

const SAMPLE_RATE: u32 = 44_100;
const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_MAPPER: u32 = u32::MAX;
const WHDR_DONE: u32 = 0x0000_0001;
const NUM_BUFFERS: usize = 4;
const TARGET_CHUNK_FRAMES: usize = 2048; // ~46 ms @ 44.1 kHz

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MusicSourceKind {
    LocalFile(String),
    BuiltinTribute,
}

#[derive(Debug, Clone, Copy)]
pub struct LiveAudioViz {
    pub bands: [f32; 28],
    pub scope: [f32; 36],
    pub has_signal: bool,
}

impl Default for LiveAudioViz {
    fn default() -> Self {
        Self {
            bands: [0.1; 28],
            scope: [0.0; 36],
            has_signal: false,
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct WaveFormatEx {
    w_format_tag: u16,
    n_channels: u16,
    n_samples_per_sec: u32,
    n_avg_bytes_per_sec: u32,
    n_block_align: u16,
    w_bits_per_sample: u16,
    cb_size: u16,
}

#[repr(C)]
struct WaveHdr {
    lp_data: *mut u8,
    dw_buffer_length: u32,
    dw_bytes_recorded: u32,
    dw_user: usize,
    dw_flags: u32,
    dw_loops: u32,
    lp_next: *mut WaveHdr,
    reserved: usize,
}

type HWAVEOUT = isize;
type WaveOutOpenFn =
    unsafe extern "system" fn(*mut HWAVEOUT, u32, *const WaveFormatEx, usize, usize, u32) -> u32;
type WaveOutPrepareHeaderFn = unsafe extern "system" fn(HWAVEOUT, *mut WaveHdr, u32) -> u32;
type WaveOutWriteFn = unsafe extern "system" fn(HWAVEOUT, *mut WaveHdr, u32) -> u32;
type WaveOutUnprepareHeaderFn = unsafe extern "system" fn(HWAVEOUT, *mut WaveHdr, u32) -> u32;
type WaveOutResetFn = unsafe extern "system" fn(HWAVEOUT) -> u32;
type WaveOutCloseFn = unsafe extern "system" fn(HWAVEOUT) -> u32;
type WaveOutSetVolumeFn = unsafe extern "system" fn(HWAVEOUT, u32) -> u32;
type GetOpenFileNameWFn = unsafe extern "system" fn(*mut OpenFileNameW) -> i32;

#[derive(Clone, Copy)]
struct WaveOutApi {
    open: WaveOutOpenFn,
    prepare: WaveOutPrepareHeaderFn,
    write: WaveOutWriteFn,
    unprepare: WaveOutUnprepareHeaderFn,
    reset: WaveOutResetFn,
    close: WaveOutCloseFn,
    set_volume: Option<WaveOutSetVolumeFn>,
}

static WAVE_OUT_API: OnceLock<Option<WaveOutApi>> = OnceLock::new();
static GET_OPEN_FILE_FN: OnceLock<Option<GetOpenFileNameWFn>> = OnceLock::new();
static LIVE_VIZ: OnceLock<Mutex<LiveAudioViz>> = OnceLock::new();

#[derive(Default)]
struct PlayerController {
    opened_target: Option<Option<PathBuf>>,
    source: Option<MusicSourceKind>,
    paused: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    playing: bool,
    worker: Option<JoinHandle<()>>,
}

static PLAYER_CTRL: OnceLock<Mutex<PlayerController>> = OnceLock::new();

fn player_mutex() -> &'static Mutex<PlayerController> {
    PLAYER_CTRL.get_or_init(|| Mutex::new(PlayerController::default()))
}

fn live_viz_mutex() -> &'static Mutex<LiveAudioViz> {
    LIVE_VIZ.get_or_init(|| Mutex::new(LiveAudioViz::default()))
}

pub fn latest_visualizer_frame() -> LiveAudioViz {
    live_viz_mutex()
        .lock()
        .map(|g| *g)
        .unwrap_or_default()
}

fn publish_viz(viz: LiveAudioViz) {
    if let Ok(mut g) = live_viz_mutex().lock() {
        *g = viz;
    }
}

fn clear_viz() {
    publish_viz(LiveAudioViz::default());
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn resolve_wave_out_api() -> Option<WaveOutApi> {
    *WAVE_OUT_API.get_or_init(|| unsafe {
        let dll = to_wide_null("winmm.dll");
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod == 0 {
            return None;
        }
        macro_rules! load_fn {
            ($name:literal, $ty:ty) => {{
                let proc = GetProcAddress(hmod, concat!($name, "\0").as_ptr())?;
                std::mem::transmute::<_, $ty>(proc)
            }};
        }
        let open = load_fn!("waveOutOpen", WaveOutOpenFn);
        let prepare = load_fn!("waveOutPrepareHeader", WaveOutPrepareHeaderFn);
        let write = load_fn!("waveOutWrite", WaveOutWriteFn);
        let unprepare = load_fn!("waveOutUnprepareHeader", WaveOutUnprepareHeaderFn);
        let reset = load_fn!("waveOutReset", WaveOutResetFn);
        let close = load_fn!("waveOutClose", WaveOutCloseFn);
        let set_volume = GetProcAddress(hmod, b"waveOutSetVolume\0".as_ptr())
            .map(|p| std::mem::transmute::<_, WaveOutSetVolumeFn>(p));
        Some(WaveOutApi {
            open,
            prepare,
            write,
            unprepare,
            reset,
            close,
            set_volume,
        })
    })
}

fn resolve_get_open_file_name() -> Option<GetOpenFileNameWFn> {
    *GET_OPEN_FILE_FN.get_or_init(|| unsafe {
        let dll = to_wide_null("comdlg32.dll");
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod == 0 {
            return None;
        }
        let proc = GetProcAddress(hmod, b"GetOpenFileNameW\0".as_ptr())?;
        Some(std::mem::transmute::<_, GetOpenFileNameWFn>(proc))
    })
}

fn encode_pcm16_wav(samples: &[i16], sample_rate: u32) -> Vec<u8> {
    let data_bytes = (samples.len() * 2) as u32;
    let riff_size = 36u32.saturating_add(data_bytes);
    let byte_rate = sample_rate * 2;
    let mut wav = Vec::with_capacity(44 + data_bytes as usize);

    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        wav.extend_from_slice(&s.to_le_bytes());
    }
    wav
}

#[inline]
fn midi_to_hz(note: i32) -> f32 {
    440.0 * 2.0f32.powf((note as f32 - 69.0) / 12.0)
}

/// Synthesizes a warm, nostalgic 86 BPM minor-key instrumental tribute loop (44.1 kHz PCM WAV)
/// when the user has not yet selected a local `al_yazmalim.mp3` file.
pub fn build_nostalgic_tribute_wav() -> Vec<u8> {
    let beat_secs = 60.0 / DEV_MUSIC_BPM;
    let step_secs = beat_secs * 0.5;
    const TOTAL_STEPS: usize = 32;
    let total_secs = step_secs * TOTAL_STEPS as f32;
    let total_samples = ((total_secs * SAMPLE_RATE as f32).round() as usize).max(44_100);

    const BASS_ROOTS: [i32; 4] = [45, 38, 40, 45];
    const PAD_FIFTHS: [i32; 4] = [52, 45, 47, 52];
    const MELODY_STEPS: [i32; 32] = [
        69, 72, 76, 74, 72, 71, 69, 0,
        74, 77, 76, 74, 72, 71, 69, 0,
        68, 71, 74, 72, 71, 69, 68, 0,
        69, 0, 72, 71, 69, 0, 64, 0,
    ];

    let mut samples = Vec::with_capacity(total_samples);
    let mut ph_lead = 0.0f32;
    let mut ph_lead2 = 0.0f32;
    let mut ph_bass = 0.0f32;
    let mut ph_pad1 = 0.0f32;
    let mut ph_pad2 = 0.0f32;
    let fade_samples = (SAMPLE_RATE as usize) / 40;

    for i in 0..total_samples {
        let t = i as f32 / SAMPLE_RATE as f32;
        let step_f = t / step_secs;
        let step = (step_f as usize).min(TOTAL_STEPS - 1);
        let step_t = (step_f - step as f32) * step_secs;
        let step_01 = (step_t / step_secs).clamp(0.0, 1.0);
        let bar = (step / 8).min(3);

        let mel_note = MELODY_STEPS[step];
        let lead_out = if mel_note > 0 {
            let vib = 1.0 + 0.0045 * (TAU * 5.2 * t).sin();
            let lf = midi_to_hz(mel_note) * vib;
            ph_lead = (ph_lead + lf / SAMPLE_RATE as f32).fract();
            ph_lead2 = (ph_lead2 + (lf * 1.003) / SAMPLE_RATE as f32).fract();
            let attack = (step_t * 95.0).min(1.0);
            let decay = (-step_01 * 2.4).exp();
            let body = (TAU * ph_lead).sin()
                + 0.38 * (TAU * ph_lead * 2.0).sin() * (-step_01 * 3.8).exp()
                + 0.16 * (TAU * ph_lead * 3.0).sin() * (-step_01 * 5.5).exp();
            let shimmer = (TAU * ph_lead2).sin() * 0.30;
            (body * 0.75 + shimmer) * attack * decay * 0.34
        } else {
            0.0
        };

        let pad_f1 = midi_to_hz(BASS_ROOTS[bar] + 12);
        let pad_f2 = midi_to_hz(PAD_FIFTHS[bar] + 12);
        ph_pad1 = (ph_pad1 + pad_f1 / SAMPLE_RATE as f32).fract();
        ph_pad2 = (ph_pad2 + pad_f2 / SAMPLE_RATE as f32).fract();
        let pad_sw = 0.65 + 0.35 * (TAU * 0.22 * t).sin();
        let pad_out =
            ((TAU * ph_pad1).sin() * 0.56 + (TAU * ph_pad2).sin() * 0.44) * pad_sw * 0.22;

        let bass_f = midi_to_hz(BASS_ROOTS[bar]);
        ph_bass = (ph_bass + bass_f / SAMPLE_RATE as f32).fract();
        let bar_local_t = t - (bar as f32) * 4.0 * beat_secs;
        let bass_env = (-bar_local_t * 0.95).exp() * 0.65 + 0.35;
        let bass_out =
            ((TAU * ph_bass).sin() + 0.22 * (TAU * ph_bass * 2.0).sin()) * bass_env * 0.30;

        let mut env = 1.0f32;
        if i < fade_samples {
            env = i as f32 / fade_samples as f32;
        } else if i > total_samples - fade_samples {
            env = (total_samples - i) as f32 / fade_samples as f32;
        }

        let raw_mix = (lead_out + pad_out + bass_out) * env;
        let shaped = (raw_mix / (1.0 + raw_mix.abs() * 0.25)) * 0.84;
        let pcm = (shaped * i16::MAX as f32).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        samples.push(pcm);
    }

    encode_pcm16_wav(&samples, SAMPLE_RATE)
}

pub fn resolve_local_music_file(configured_path: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = configured_path {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            search_dirs.push(parent.to_path_buf());
        }
    }
    search_dirs.push(crate::config::app_data_dir());

    for dir in search_dirs {
        for name in [
            "al_yazmalim.mp3",
            "al_yazmalim.m4a",
            "al_yazmalim.wav",
            "dev_music.mp3",
            "dev_music.m4a",
            "dev_music.wav",
        ] {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    None
}

struct OpenedAudioStream {
    reader: Box<dyn FormatReader>,
    decoder: Box<dyn Decoder>,
    track_id: u32,
    sample_rate: u32,
    channels: u16,
}

fn open_symphonia_stream(path: Option<&Path>) -> Result<OpenedAudioStream, String> {
    let probe_with_hint = |mss: MediaSourceStream, hint: Hint| {
        symphonia::default::get_probe().format(
            &hint,
            mss,
            &FormatOptions {
                enable_gapless: true,
                ..Default::default()
            },
            &MetadataOptions::default(),
        )
    };

    let probed = if let Some(p) = path {
        let file = File::open(p).map_err(|e| format!("Ses dosyası açılamadı: {e}"))?;
        let mss = MediaSourceStream::new(Box::new(file), MediaSourceStreamOptions::default());
        let mut hint = Hint::new();
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            hint.with_extension(ext);
        }
        match probe_with_hint(mss, hint) {
            Ok(ok) => ok,
            Err(_) => {
                // Retry purely via magic bytes if extension does not match container (e.g. AAC/M4A saved as .mp3)
                let file2 = File::open(p).map_err(|e| format!("Ses dosyası açılamadı: {e}"))?;
                let mss2 =
                    MediaSourceStream::new(Box::new(file2), MediaSourceStreamOptions::default());
                probe_with_hint(mss2, Hint::new()).map_err(|e| {
                    format!("Ses biçimi tanınamadı veya dosya bozuk: {e}")
                })?
            }
        }
    } else {
        let wav = build_nostalgic_tribute_wav();
        let mss = MediaSourceStream::new(
            Box::new(Cursor::new(wav)),
            MediaSourceStreamOptions::default(),
        );
        let mut hint = Hint::new();
        hint.with_extension("wav");
        probe_with_hint(mss, hint)
            .map_err(|e| format!("Dahili müzik çözülemedi: {e}"))?
    };

    let reader = probed.format;
    let track = reader
        .default_track()
        .filter(|t| t.codec_params.codec != CODEC_TYPE_NULL)
        .or_else(|| {
            reader
                .tracks()
                .iter()
                .find(|t| t.codec_params.codec != CODEC_TYPE_NULL)
        })
        .ok_or_else(|| "Dosyada geçerli bir ses akışı bulunamadı.".to_string())?;

    let track_id = track.id;
    let sample_rate = track.codec_params.sample_rate.unwrap_or(SAMPLE_RATE);
    let raw_channels = track
        .codec_params
        .channels
        .map(|c| c.count())
        .unwrap_or(2);
    let channels = raw_channels.clamp(1, 2) as u16;

    let decoder = symphonia::default::get_codecs()
        .make(&track.codec_params, &DecoderOptions::default())
        .map_err(|e| format!("Ses çözücü başlatılamadı: {e}"))?;

    Ok(OpenedAudioStream {
        reader,
        decoder,
        track_id,
        sample_rate,
        channels,
    })
}

fn append_decoded_i16(decoded: AudioBufferRef<'_>, target_channels: u16, out: &mut Vec<i16>) {
    let spec = *decoded.spec();
    let src_ch = spec.channels.count().max(1);
    let frames = decoded.frames();
    if frames == 0 {
        return;
    }

    let mut sbuf = SampleBuffer::<i16>::new(frames as u64, spec);
    sbuf.copy_interleaved_ref(decoded);
    let src = sbuf.samples();

    if src_ch == target_channels as usize {
        out.extend_from_slice(src);
    } else if target_channels == 1 {
        for frame in src.chunks_exact(src_ch) {
            let sum: i32 = frame.iter().map(|&v| v as i32).sum();
            out.push((sum / src_ch as i32) as i16);
        }
    } else {
        // target_channels == 2
        for frame in src.chunks_exact(src_ch) {
            if src_ch == 1 {
                out.push(frame[0]);
                out.push(frame[0]);
            } else {
                out.push(frame[0]);
                out.push(frame[1]);
            }
        }
    }
}

fn decode_next_chunk(
    stream: &mut OpenedAudioStream,
    backlog: &mut Vec<i16>,
    min_samples: usize,
) -> Result<Vec<i16>, String> {
    while backlog.len() < min_samples {
        let packet = match stream.reader.next_packet() {
            Ok(pkt) => pkt,
            Err(SymphoniaError::IoError(ref io_err))
                if io_err.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break;
            }
            Err(SymphoniaError::ResetRequired) => break,
            Err(e) => {
                if !backlog.is_empty() {
                    break;
                }
                return Err(format!("Ses paketi okunamadı: {e}"));
            }
        };

        if packet.track_id() != stream.track_id {
            continue;
        }

        match stream.decoder.decode(&packet) {
            Ok(decoded) => append_decoded_i16(decoded, stream.channels, backlog),
            Err(SymphoniaError::DecodeError(_)) => continue,
            Err(SymphoniaError::IoError(_)) => break,
            Err(e) => return Err(format!("Ses çözümleme hatası: {e}")),
        }
    }

    let take = backlog.len().min(min_samples);
    if take == 0 {
        return Ok(Vec::new());
    }
    Ok(backlog.drain(..take).collect())
}

fn compute_live_viz(samples: &[i16], channels: u16, sample_rate: u32, prev: LiveAudioViz) -> LiveAudioViz {
    let ch = (channels as usize).max(1);
    let frames = samples.len() / ch;
    if frames < 64 {
        return prev;
    }

    let mut mono = Vec::with_capacity(frames.min(1024));
    let step_frame = (frames / 512).max(1);
    let effective_sr = (sample_rate as f32) / (step_frame as f32);
    for f_idx in (0..frames).step_by(step_frame) {
        let base = f_idx * ch;
        let sample = if ch >= 2 {
            ((samples[base] as i32 + samples[base + 1] as i32) / 2) as f32
        } else {
            samples[base] as f32
        };
        mono.push(sample / (i16::MAX as f32));
    }

    let n = mono.len();
    if n < 32 {
        return prev;
    }

    // 28 log-spaced Goertzel frequency bins across 65 Hz .. 10 kHz
    let mut bands = [0.0f32; 28];
    let min_f = 65.0f32;
    let max_f = (effective_sr * 0.45).min(10_500.0).max(1000.0);
    for (b_idx, out) in bands.iter_mut().enumerate() {
        let ratio = b_idx as f32 / 27.0;
        let freq = min_f * (max_f / min_f).powf(ratio);
        let w = TAU * freq / effective_sr;
        let coeff = 2.0 * w.cos();
        let mut s_prev = 0.0f32;
        let mut s_prev2 = 0.0f32;
        for &x in &mono {
            let s = x + coeff * s_prev - s_prev2;
            s_prev2 = s_prev;
            s_prev = s;
        }
        let power = (s_prev2 * s_prev2 + s_prev * s_prev - coeff * s_prev * s_prev2).max(0.0);
        let mag = (power.sqrt() / (n as f32 * 0.32)).clamp(0.0, 1.0);
        let curved = (mag.sqrt() * (0.95 + 0.30 * ratio)).clamp(0.08, 1.0);
        // Smooth rise/decay for crisp 60fps LED motion
        *out = if prev.has_signal {
            prev.bands[b_idx] * 0.38 + curved * 0.62
        } else {
            curved
        };
    }

    // 36-point live normalized waveform oscilloscope
    let mut scope = [0.0f32; 36];
    for (idx, pt) in scope.iter_mut().enumerate() {
        let pos = idx * (n - 1) / 35;
        let v = (mono[pos] * 1.9).clamp(-1.0, 1.0);
        *pt = if prev.has_signal {
            prev.scope[idx] * 0.25 + v * 0.75
        } else {
            v
        };
    }

    LiveAudioViz {
        bands,
        scope,
        has_signal: true,
    }
}

struct OwnedWaveBuffer {
    pcm_bytes: Vec<u8>,
    hdr: Box<WaveHdr>,
    prepared: bool,
}

impl OwnedWaveBuffer {
    fn new(capacity_bytes: usize) -> Self {
        Self {
            pcm_bytes: vec![0u8; capacity_bytes],
            hdr: Box::new(unsafe { zeroed() }),
            prepared: false,
        }
    }
}

fn spawn_playback_thread(
    api: WaveOutApi,
    target_path: Option<PathBuf>,
    mut stream: OpenedAudioStream,
    mut backlog: Vec<i16>,
    paused: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let block_align = stream.channels * 2;
        let wfx = WaveFormatEx {
            w_format_tag: WAVE_FORMAT_PCM,
            n_channels: stream.channels,
            n_samples_per_sec: stream.sample_rate,
            n_avg_bytes_per_sec: stream.sample_rate * (block_align as u32),
            n_block_align: block_align,
            w_bits_per_sample: 16,
            cb_size: 0,
        };

        let mut hwo: HWAVEOUT = 0;
        let open_rc = unsafe { (api.open)(&mut hwo, WAVE_MAPPER, &wfx, 0, 0, 0) };
        if open_rc != 0 || hwo == 0 {
            return;
        }
        if let Some(set_vol) = api.set_volume {
            unsafe {
                let _ = set_vol(hwo, 0xB800_B800);
            }
        }

        let chunk_samples = TARGET_CHUNK_FRAMES * (stream.channels as usize);
        let mut ring: Vec<OwnedWaveBuffer> = (0..NUM_BUFFERS)
            .map(|_| OwnedWaveBuffer::new(chunk_samples * 2))
            .collect();
        let mut was_paused = false;
        let mut viz_state = LiveAudioViz::default();

        'outer: while !stop.load(Ordering::Relaxed) {
            if paused.load(Ordering::Relaxed) {
                if !was_paused {
                    unsafe {
                        let _ = (api.reset)(hwo);
                    }
                    for slot in &mut ring {
                        if slot.prepared {
                            unsafe {
                                let _ = (api.unprepare)(
                                    hwo,
                                    &mut *slot.hdr,
                                    size_of::<WaveHdr>() as u32,
                                );
                            }
                            slot.prepared = false;
                        }
                    }
                    clear_viz();
                    viz_state = LiveAudioViz::default();
                    was_paused = true;
                }
                std::thread::sleep(std::time::Duration::from_millis(16));
                continue;
            }
            was_paused = false;

            let mut submitted_any = false;
            for slot in &mut ring {
                if stop.load(Ordering::Relaxed) || paused.load(Ordering::Relaxed) {
                    break;
                }

                if slot.prepared {
                    if (slot.hdr.dw_flags & WHDR_DONE) == 0 {
                        continue;
                    }
                    unsafe {
                        let _ = (api.unprepare)(hwo, &mut *slot.hdr, size_of::<WaveHdr>() as u32);
                    }
                    slot.prepared = false;
                }

                let mut pcm = match decode_next_chunk(&mut stream, &mut backlog, chunk_samples) {
                    Ok(v) => v,
                    Err(_) => Vec::new(),
                };

                if pcm.is_empty() {
                    // Seamless loop: reopen same audio source from start
                    backlog.clear();
                    match open_symphonia_stream(target_path.as_deref()) {
                        Ok(new_stream) => {
                            stream = new_stream;
                            pcm = decode_next_chunk(&mut stream, &mut backlog, chunk_samples)
                                .unwrap_or_default();
                        }
                        Err(_) => break 'outer,
                    }
                }

                if pcm.is_empty() {
                    break 'outer;
                }

                viz_state = compute_live_viz(&pcm, stream.channels, stream.sample_rate, viz_state);
                publish_viz(viz_state);

                slot.pcm_bytes.resize(pcm.len() * 2, 0);
                for (idx, &s) in pcm.iter().enumerate() {
                    let le = s.to_le_bytes();
                    slot.pcm_bytes[idx * 2] = le[0];
                    slot.pcm_bytes[idx * 2 + 1] = le[1];
                }

                *slot.hdr = unsafe { zeroed() };
                slot.hdr.lp_data = slot.pcm_bytes.as_mut_ptr();
                slot.hdr.dw_buffer_length = slot.pcm_bytes.len() as u32;

                let prep_rc = unsafe {
                    (api.prepare)(hwo, &mut *slot.hdr, size_of::<WaveHdr>() as u32)
                };
                if prep_rc == 0 {
                    slot.prepared = true;
                    let wr_rc = unsafe {
                        (api.write)(hwo, &mut *slot.hdr, size_of::<WaveHdr>() as u32)
                    };
                    if wr_rc == 0 {
                        submitted_any = true;
                    }
                }
            }

            if !submitted_any {
                std::thread::sleep(std::time::Duration::from_millis(12));
            }
        }

        clear_viz();
        unsafe {
            let _ = (api.reset)(hwo);
        }
        for slot in &mut ring {
            if slot.prepared {
                unsafe {
                    let _ = (api.unprepare)(hwo, &mut *slot.hdr, size_of::<WaveHdr>() as u32);
                }
                slot.prepared = false;
            }
        }
        unsafe {
            let _ = (api.close)(hwo);
        }
    })
}

pub fn start_or_resume(configured_path: Option<&str>) -> Result<MusicSourceKind, String> {
    let resolved_path = resolve_local_music_file(configured_path);
    let source_kind = match &resolved_path {
        Some(p) => {
            let label = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Yerel MP3")
                .to_string();
            MusicSourceKind::LocalFile(label)
        }
        None => MusicSourceKind::BuiltinTribute,
    };

    let old_worker: Option<JoinHandle<()>>;
    {
        let mut ctrl = player_mutex()
            .lock()
            .map_err(|_| "Müzik kilidi alınamadı".to_string())?;
        let alive = ctrl
            .worker
            .as_ref()
            .map(|h| !h.is_finished())
            .unwrap_or(false);
        if alive && ctrl.opened_target.as_ref() == Some(&resolved_path) {
            ctrl.paused.store(false, Ordering::Relaxed);
            ctrl.playing = true;
            ctrl.source = Some(source_kind.clone());
            return Ok(source_kind);
        }

        ctrl.stop.store(true, Ordering::Relaxed);
        old_worker = ctrl.worker.take();
        ctrl.playing = false;
    }

    if let Some(handle) = old_worker {
        let _ = handle.join();
    }

    let api = resolve_wave_out_api()
        .ok_or_else(|| "Windows ses çıkışı (winmm.dll waveOut) başlatılamadı.".to_string())?;

    // Probe & verify first PCM frame synchronously so any invalid/corrupt file surfaces immediately
    let mut stream = open_symphonia_stream(resolved_path.as_deref())?;
    let mut backlog = Vec::new();
    let initial = decode_next_chunk(&mut stream, &mut backlog, 512)?;
    if initial.is_empty() && backlog.is_empty() {
        return Err("Ses dosyası boş veya çözülebilir ses karesi içermiyor.".to_string());
    }
    // Prepend initial samples back into backlog so playback starts from frame 0
    let mut full_backlog = initial;
    full_backlog.extend_from_slice(&backlog);

    let paused = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = spawn_playback_thread(
        api,
        resolved_path.clone(),
        stream,
        full_backlog,
        paused.clone(),
        stop.clone(),
    );

    let mut ctrl = player_mutex()
        .lock()
        .map_err(|_| "Müzik kilidi alınamadı".to_string())?;
    ctrl.opened_target = Some(resolved_path);
    ctrl.source = Some(source_kind.clone());
    ctrl.paused = paused;
    ctrl.stop = stop;
    ctrl.playing = true;
    ctrl.worker = Some(handle);

    Ok(source_kind)
}

pub fn pause() {
    if let Ok(mut ctrl) = player_mutex().lock() {
        ctrl.paused.store(true, Ordering::Relaxed);
        ctrl.playing = false;
    }
    clear_viz();
}

pub fn stop_and_close() {
    let old_worker = {
        let Ok(mut ctrl) = player_mutex().lock() else {
            return;
        };
        ctrl.stop.store(true, Ordering::Relaxed);
        ctrl.paused.store(false, Ordering::Relaxed);
        ctrl.opened_target = None;
        ctrl.source = None;
        ctrl.playing = false;
        ctrl.worker.take()
    };
    clear_viz();
    if let Some(handle) = old_worker {
        let _ = handle.join();
    }
}

pub fn is_playing() -> bool {
    player_mutex()
        .lock()
        .map(|g| g.playing)
        .unwrap_or(false)
}

pub fn current_source() -> Option<MusicSourceKind> {
    player_mutex()
        .lock()
        .ok()
        .and_then(|g| g.source.clone())
}

pub fn active_track_bpm() -> f32 {
    match current_source() {
        Some(MusicSourceKind::LocalFile(_)) => 96.0,
        _ => DEV_MUSIC_BPM,
    }
}

#[repr(C)]
struct OpenFileNameW {
    l_struct_size: u32,
    hwnd_owner: HWND,
    h_instance: isize,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: isize,
    lp_template_name: *const u16,
    pv_reserved: *mut c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

pub fn pick_audio_file_dialog(owner: HWND) -> Option<String> {
    let get_open = resolve_get_open_file_name()?;
    let filter: Vec<u16> =
        "Ses Dosyaları (*.mp3;*.wav;*.m4a;*.ogg;*.flac)\0*.mp3;*.wav;*.m4a;*.ogg;*.flac\0Tüm Dosyalar (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
    let title = to_wide_null("Al Yazmalım MP3 / Ses Dosyası Seç");
    let mut file_buf = vec![0u16; 1024];

    let mut ofn: OpenFileNameW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OpenFileNameW>() as u32;
    ofn.hwnd_owner = owner;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.n_filter_index = 1;
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title.as_ptr();
    ofn.flags = 0x0000_0008 | 0x0000_0800 | 0x0000_1000;
    let _ = null::<u16>();

    let accepted = unsafe { get_open(&mut ofn) };
    if accepted == 0 {
        return None;
    }
    let nul_pos = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    let path = String::from_utf16_lossy(&file_buf[..nul_pos]).trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave_structs_match_win64_abi() {
        assert_eq!(size_of::<WaveHdr>(), 48);
        assert_eq!(size_of::<WaveFormatEx>(), 18);
    }

    #[test]
    fn nostalgic_tribute_wav_decodes_cleanly_via_symphonia() {
        let mut stream = open_symphonia_stream(None).expect("open built-in wav via symphonia");
        assert_eq!(stream.sample_rate, SAMPLE_RATE);
        assert_eq!(stream.channels, 1);

        let mut backlog = Vec::new();
        let chunk = decode_next_chunk(&mut stream, &mut backlog, 4096).expect("decode first chunk");
        assert!(!chunk.is_empty());

        let viz = compute_live_viz(&chunk, stream.channels, stream.sample_rate, LiveAudioViz::default());
        assert!(viz.has_signal);
        assert!(viz.bands.iter().any(|&b| b > 0.1));
    }

    #[test]
    fn resolve_local_music_file_prefers_existing_configured_path() {
        let tmp = std::env::temp_dir().join(format!("usbguard_mp3_test_{}.wav", std::process::id()));
        std::fs::write(&tmp, b"RIFF").expect("create test file");
        let tmp_str = tmp.to_string_lossy().to_string();

        let resolved = resolve_local_music_file(Some(&tmp_str));
        assert_eq!(resolved.as_deref(), Some(tmp.as_path()));

        let _ = std::fs::remove_file(&tmp);
        assert!(resolve_local_music_file(Some(&tmp_str)).is_none());
    }
}
