use std::f32::consts::TAU;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::null;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const DEV_MUSIC_YT_URL: &str = "https://music.youtube.com/watch?v=12J1gRxPcfs";
pub const DEV_MUSIC_YT_TITLE: &str = "Chyde — BROKEN AND COLD";

const SAMPLE_RATE: u32 = 44_100;
const MCI_ALIAS: &str = "usbguard_bgm";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MusicSourceKind {
    LocalFile(String),
    BuiltinSynth,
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

/// Synthesizes an atmospheric 8.0s minor-key dark-synth cyberpunk loop (120 BPM, 44.1kHz PCM WAV).
pub fn build_dark_synth_loop_wav() -> Vec<u8> {
    const DURATION_SECS: usize = 8;
    const TOTAL_SAMPLES: usize = (SAMPLE_RATE as usize) * DURATION_SECS;
    // 4 bars (2s each): Am -> F -> C -> Em (matching a moody dark-electronic feel)
    const BASS_HZ: [f32; 4] = [110.0, 87.31, 130.81, 98.00];
    const ARP_HZ: [[f32; 4]; 4] = [
        [220.00, 261.63, 329.63, 440.00], // Am
        [174.61, 220.00, 261.63, 349.23], // F
        [261.63, 329.63, 392.00, 523.25], // C
        [196.00, 246.94, 293.66, 392.00], // G / Em9 color
    ];

    let mut samples = Vec::with_capacity(TOTAL_SAMPLES);
    let mut ph_bass = 0.0f32;
    let mut ph_pad1 = 0.0f32;
    let mut ph_pad2 = 0.0f32;
    let mut ph_arp = 0.0f32;

    let fade_samples = (SAMPLE_RATE as usize) / 40; // 25ms loop cross-edge smooth envelope

    for i in 0..TOTAL_SAMPLES {
        let t = i as f32 / SAMPLE_RATE as f32;
        let bar = ((t / 2.0) as usize).min(3);
        let step_in_bar = ((t % 2.0) / 0.25) as usize; // 8 eighth-notes per bar (0.25s step = 120 BPM)
        let step_local_t = t % 0.25;

        let bass_f = BASS_HZ[bar];
        let pad_fifth = bass_f * 1.4983;
        let arp_f = ARP_HZ[bar][step_in_bar % 4];

        ph_bass += TAU * bass_f / SAMPLE_RATE as f32;
        ph_pad1 += TAU * (bass_f * 2.0) / SAMPLE_RATE as f32;
        ph_pad2 += TAU * (pad_fifth * 2.0) / SAMPLE_RATE as f32;
        ph_arp += TAU * arp_f / SAMPLE_RATE as f32;

        // Soft pulsing eighth-note bass + warm dark pad + gentle plucked synth arpeggio
        let bass_env = (-step_local_t * 5.5).exp() * 0.65 + 0.35;
        let bass = (ph_bass.sin() + 0.22 * (ph_bass * 2.0).sin()) * bass_env * 0.36;

        let pad_lfo = 0.72 + 0.28 * (TAU * 0.25 * t).sin();
        let pad = (0.55 * ph_pad1.sin() + 0.45 * ph_pad2.sin()) * pad_lfo * 0.22;

        let arp_env = (-step_local_t * 11.0).exp() * (step_local_t * 140.0).min(1.0);
        let arp = (ph_arp.sin() + 0.30 * (ph_arp * 2.0).sin()) * arp_env * 0.20;

        let mut env = 1.0f32;
        if i < fade_samples {
            env = i as f32 / fade_samples as f32;
        } else if i > TOTAL_SAMPLES - fade_samples {
            env = (TOTAL_SAMPLES - i) as f32 / fade_samples as f32;
        }

        let mixed = (bass + pad + arp) * env * 0.72;
        let pcm = (mixed * i16::MAX as f32).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        samples.push(pcm);
    }

    encode_pcm16_wav(&samples, SAMPLE_RATE)
}

fn ensure_builtin_synth_wav_path() -> Result<PathBuf, String> {
    let path = std::env::temp_dir().join("usbguard_x_dev_theme.wav");
    let wav = build_dark_synth_loop_wav();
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
        for name in ["dev_music.mp3", "dev_music.wav"] {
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
                .unwrap_or("Yerel Müzik")
                .to_string();
            (p, MusicSourceKind::LocalFile(label))
        }
        None => (ensure_builtin_synth_wav_path()?, MusicSourceKind::BuiltinSynth),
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
    let _ = send_mci(&format!("setaudio {MCI_ALIAS} volume to 520"));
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
    let title = to_wide_null("Geliştirici Müziği Seç (MP3 / WAV)");
    let mut file_buf = vec![0u16; 1024];

    let mut ofn: OpenFileNameW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OpenFileNameW>() as u32;
    ofn.hwnd_owner = owner;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.n_filter_index = 1;
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title.as_ptr();
    // OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST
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
    fn dark_synth_loop_wav_is_valid_pcm_and_loop_length() {
        let wav = build_dark_synth_loop_wav();
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(&wav[36..40], b"data");

        let sr = u32::from_le_bytes([wav[24], wav[25], wav[26], wav[27]]);
        assert_eq!(sr, SAMPLE_RATE);

        let data_len = u32::from_le_bytes([wav[40], wav[41], wav[42], wav[43]]) as usize;
        assert_eq!(data_len, (SAMPLE_RATE as usize) * 8 * 2);
        assert_eq!(wav.len(), 44 + data_len);

        let peak = wav[44..]
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]).unsigned_abs())
            .max()
            .unwrap_or(0);
        assert!(peak > 2000 && peak <= i16::MAX as u16, "unexpected peak={peak}");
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
