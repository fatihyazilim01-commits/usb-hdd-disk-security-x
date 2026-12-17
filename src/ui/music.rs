use std::f32::consts::TAU;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::null;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const DEV_MUSIC_YT_URL: &str = "https://www.youtube.com/watch?v=2A9MCGgEc_k";
pub const DEV_MUSIC_YT_TITLE: &str = "Al Yazmalım — Devrim CANEN";
pub const DEV_MUSIC_BPM: f32 = 86.0;

const SAMPLE_RATE: u32 = 44_100;
const MCI_ALIAS: &str = "usbguard_bgm";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MusicSourceKind {
    LocalFile(String),
    BuiltinTribute,
}

type MciSendStringWFn = unsafe extern "system" fn(*const u16, *mut u16, u32, HWND) -> u32;
type GetOpenFileNameWFn = unsafe extern "system" fn(*mut OpenFileNameW) -> i32;

static MCI_SEND_FN: OnceLock<Option<MciSendStringWFn>> = OnceLock::new();
static GET_OPEN_FILE_FN: OnceLock<Option<GetOpenFileNameWFn>> = OnceLock::new();

#[derive(Default)]
struct PlayerState {
    opened_path: Option<PathBuf>,
    source: Option<MusicSourceKind>,
    playing: bool,
}

static PLAYER_STATE: OnceLock<Mutex<PlayerState>> = OnceLock::new();

fn player_mutex() -> &'static Mutex<PlayerState> {
    PLAYER_STATE.get_or_init(|| Mutex::new(PlayerState::default()))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn resolve_mci_send() -> Option<MciSendStringWFn> {
    *MCI_SEND_FN.get_or_init(|| unsafe {
        let dll = to_wide_null("winmm.dll");
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod == 0 {
            return None;
        }
        let proc = GetProcAddress(hmod, b"mciSendStringW\0".as_ptr())?;
        Some(std::mem::transmute::<_, MciSendStringWFn>(proc))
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

fn send_mci(cmd: &str) -> Result<(), u32> {
    let Some(f) = resolve_mci_send() else {
        return Err(u32::MAX);
    };
    let w = to_wide_null(cmd);
    let rc = unsafe { f(w.as_ptr(), std::ptr::null_mut(), 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(rc)
    }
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
/// when the user has not yet dropped in a local `al_yazmalim.mp3` file.
pub fn build_nostalgic_tribute_wav() -> Vec<u8> {
    // 16 beats @ 86 BPM -> ~11.163 seconds exact loop
    let beat_secs = 60.0 / DEV_MUSIC_BPM;
    let step_secs = beat_secs * 0.5; // eighth-note steps
    const TOTAL_STEPS: usize = 32; // 4 bars of 4/4 (8 eighth-notes each)
    let total_secs = step_secs * TOTAL_STEPS as f32;
    let total_samples = ((total_secs * SAMPLE_RATE as f32).round() as usize).max(44_100);

    // Am -> Dm -> E7 -> Am chord progression with warm plucked bağlama-like lead
    const BASS_ROOTS: [i32; 4] = [45, 38, 40, 45];
    const PAD_FIFTHS: [i32; 4] = [52, 45, 47, 52];
    const MELODY_STEPS: [i32; 32] = [
        69, 72, 76, 74, 72, 71, 69, 0, // Bar 1 (Am)
        74, 77, 76, 74, 72, 71, 69, 0, // Bar 2 (Dm)
        68, 71, 74, 72, 71, 69, 68, 0, // Bar 3 (E7)
        69, 0, 72, 71, 69, 0, 64, 0,   // Bar 4 (Am cadence)
    ];

    let mut samples = Vec::with_capacity(total_samples);
    let mut ph_lead = 0.0f32;
    let mut ph_lead2 = 0.0f32;
    let mut ph_bass = 0.0f32;
    let mut ph_pad1 = 0.0f32;
    let mut ph_pad2 = 0.0f32;

    let fade_samples = (SAMPLE_RATE as usize) / 40; // 25 ms loop boundary fade

    for i in 0..total_samples {
        let t = i as f32 / SAMPLE_RATE as f32;
        let step_f = t / step_secs;
        let step = (step_f as usize).min(TOTAL_STEPS - 1);
        let step_t = (step_f - step as f32) * step_secs;
        let step_01 = (step_t / step_secs).clamp(0.0, 1.0);
        let bar = (step / 8).min(3);

        // 1. Expressive plucked warm lead with subtle vibrato & double-string chorus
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

        // 2. Warm breathing minor string pad
        let pad_f1 = midi_to_hz(BASS_ROOTS[bar] + 12);
        let pad_f2 = midi_to_hz(PAD_FIFTHS[bar] + 12);
        ph_pad1 = (ph_pad1 + pad_f1 / SAMPLE_RATE as f32).fract();
        ph_pad2 = (ph_pad2 + pad_f2 / SAMPLE_RATE as f32).fract();
        let pad_sw = 0.65 + 0.35 * (TAU * 0.22 * t).sin();
        let pad_out =
            ((TAU * ph_pad1).sin() * 0.56 + (TAU * ph_pad2).sin() * 0.44) * pad_sw * 0.22;

        // 3. Soft deep warm bass pulse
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

fn ensure_builtin_tribute_wav_path() -> Result<PathBuf, String> {
    let path = std::env::temp_dir().join("usbguard_x_al_yazmalim_tribute_v1.wav");
    let wav = build_nostalgic_tribute_wav();
    let needs_write = std::fs::metadata(&path)
        .map(|m| m.len() != wav.len() as u64)
        .unwrap_or(true);
    if needs_write {
        std::fs::write(&path, &wav)
            .map_err(|e| format!("Dahili müzik önbelleği yazılamadı: {e}"))?;
    }
    Ok(path)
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
            "al_yazmalim.wav",
            "dev_music.mp3",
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

pub fn start_or_resume(configured_path: Option<&str>) -> Result<MusicSourceKind, String> {
    let (target_path, source_kind) = match resolve_local_music_file(configured_path) {
        Some(p) => {
            let label = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Yerel MP3")
                .to_string();
            (p, MusicSourceKind::LocalFile(label))
        }
        None => (
            ensure_builtin_tribute_wav_path()?,
            MusicSourceKind::BuiltinTribute,
        ),
    };

    let mut guard = player_mutex()
        .lock()
        .map_err(|_| "Müzik kilidi alınamadı".to_string())?;

    if guard.opened_path.as_ref() == Some(&target_path) {
        if guard.playing {
            return Ok(source_kind);
        }
        if send_mci(&format!("resume {MCI_ALIAS}")).is_ok() {
            guard.playing = true;
            guard.source = Some(source_kind.clone());
            return Ok(source_kind);
        }
    }

    let _ = send_mci(&format!("stop {MCI_ALIAS}"));
    let _ = send_mci(&format!("close {MCI_ALIAS}"));

    let open_cmd = format!(
        "open \"{}\" type mpegvideo alias {MCI_ALIAS}",
        target_path.display()
    );
    send_mci(&open_cmd).map_err(|rc| format!("Müzik açılamadı (MCI hata: {rc})"))?;
    let _ = send_mci(&format!("setaudio {MCI_ALIAS} volume to 540"));
    send_mci(&format!("play {MCI_ALIAS} repeat"))
        .map_err(|rc| format!("Müzik çalınamadı (MCI hata: {rc})"))?;

    guard.opened_path = Some(target_path);
    guard.source = Some(source_kind.clone());
    guard.playing = true;
    Ok(source_kind)
}

pub fn pause() {
    if let Ok(mut guard) = player_mutex().lock() {
        if guard.playing {
            let _ = send_mci(&format!("pause {MCI_ALIAS}"));
            guard.playing = false;
        }
    }
}

pub fn stop_and_close() {
    if let Ok(mut guard) = player_mutex().lock() {
        let _ = send_mci(&format!("stop {MCI_ALIAS}"));
        let _ = send_mci(&format!("close {MCI_ALIAS}"));
        guard.opened_path = None;
        guard.source = None;
        guard.playing = false;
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
    let filter: Vec<u16> = "Ses Dosyaları (*.mp3;*.wav)\0*.mp3;*.wav\0Tüm Dosyalar (*.*)\0*.*\0\0"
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
    fn nostalgic_tribute_wav_is_valid_pcm() {
        let wav = build_nostalgic_tribute_wav();
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(&wav[36..40], b"data");

        let sr = u32::from_le_bytes([wav[24], wav[25], wav[26], wav[27]]);
        assert_eq!(sr, SAMPLE_RATE);

        let data_len = u32::from_le_bytes([wav[40], wav[41], wav[42], wav[43]]) as usize;
        assert!(data_len > SAMPLE_RATE as usize * 18);
        assert_eq!(wav.len(), 44 + data_len);

        let peak = wav[44..]
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]).unsigned_abs())
            .max()
            .unwrap_or(0);
        assert!(peak > 5000 && peak <= i16::MAX as u16, "unexpected peak={peak}");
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
