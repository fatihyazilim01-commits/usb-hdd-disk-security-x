use std::f32::consts::TAU;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::null;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

#[derive(Debug, Clone, Copy)]
pub struct KeygenTrackMeta {
    pub id: &'static str,
    pub title: &'static str,
    pub bpm: f32,
}

pub const KEYGEN_TRACKS: [KeygenTrackMeta; 3] = [
    KeygenTrackMeta {
        id: "keygen_anthem",
        title: "REBASE // Keygen Anthem",
        bpm: 142.0,
    },
    KeygenTrackMeta {
        id: "cyber_overdrive",
        title: "CYBER // 8-Bit Overdrive",
        bpm: 150.0,
    },
    KeygenTrackMeta {
        id: "phantom_cracktro",
        title: "PHANTOM // Cracktro Pulse",
        bpm: 134.0,
    },
];

const SAMPLE_RATE: u32 = 44_100;
const MCI_ALIAS: &str = "usbguard_bgm";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MusicSourceKind {
    LocalFile(String),
    KeygenTrack(usize),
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

#[inline]
fn pulse_wave(phase01: f32, duty: f32) -> f32 {
    if phase01 < duty { 1.0 } else { -1.0 }
}

#[inline]
fn tri_wave(phase01: f32) -> f32 {
    1.0 - 4.0 * (phase01 - 0.5).abs()
}

#[inline]
fn saw_wave(phase01: f32) -> f32 {
    2.0 * phase01 - 1.0
}

#[inline]
fn lfsr_noise(state: &mut u32) -> f32 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    ((x as i32) as f32) / (i32::MAX as f32)
}

struct TrackScore {
    bpm: f32,
    bars: usize,
    bass_roots: &'static [i32],
    chords: &'static [[i32; 3]],
    lead_pattern: &'static [i32],
    duty_base: f32,
    saw_bass_mix: f32,
    vibrato_depth: f32,
}

fn score_for_track(track_idx: usize) -> TrackScore {
    match track_idx % KEYGEN_TRACKS.len() {
        // Track 0: REBASE // Keygen Anthem (Am -> F -> C -> G -> Am -> F -> Dm -> E7)
        0 => TrackScore {
            bpm: 142.0,
            bars: 8,
            bass_roots: &[45, 41, 48, 43, 45, 41, 38, 40],
            chords: &[
                [57, 60, 64],
                [53, 57, 60],
                [60, 64, 67],
                [55, 59, 62],
                [57, 60, 64],
                [53, 57, 60],
                [50, 53, 57],
                [52, 56, 59],
            ],
            lead_pattern: &[
                69, 0, 72, 76, 79, 0, 76, 72, 74, 72, 71, 69, 64, 0, 67, 69,
                65, 0, 69, 72, 76, 0, 74, 72, 71, 0, 72, 74, 76, 74, 72, 71,
                69, 72, 76, 79, 81, 0, 79, 76, 74, 76, 72, 71, 69, 0, 71, 72,
                74, 0, 77, 76, 74, 72, 71, 69, 68, 0, 71, 74, 76, 0, 79, 76,
            ],
            duty_base: 0.25,
            saw_bass_mix: 0.25,
            vibrato_depth: 0.004,
        },
        // Track 1: CYBER // 8-Bit Overdrive (Dm -> Bb -> C -> A7 -> Dm -> Gm -> Bb -> A7)
        1 => TrackScore {
            bpm: 150.0,
            bars: 8,
            bass_roots: &[38, 34, 36, 33, 38, 43, 34, 33],
            chords: &[
                [62, 65, 69],
                [58, 62, 65],
                [60, 64, 67],
                [57, 61, 64],
                [62, 65, 69],
                [55, 58, 62],
                [58, 62, 65],
                [57, 61, 64],
            ],
            lead_pattern: &[
                74, 77, 81, 77, 74, 0, 72, 74, 70, 74, 77, 74, 70, 0, 69, 70,
                72, 76, 79, 76, 72, 76, 79, 81, 79, 77, 76, 74, 73, 0, 76, 79,
                74, 81, 77, 74, 70, 74, 79, 77, 79, 82, 81, 79, 77, 74, 72, 70,
                74, 77, 81, 86, 85, 81, 79, 76, 74, 0, 73, 76, 81, 0, 79, 76,
            ],
            duty_base: 0.125,
            saw_bass_mix: 0.55,
            vibrato_depth: 0.0025,
        },
        // Track 2: PHANTOM // Cracktro Pulse (Cm -> Ab -> Eb -> Bb -> Fm -> Ab -> G7 -> Cm)
        _ => TrackScore {
            bpm: 134.0,
            bars: 8,
            bass_roots: &[36, 44, 39, 46, 41, 44, 43, 36],
            chords: &[
                [60, 63, 67],
                [56, 60, 63],
                [63, 67, 70],
                [58, 62, 65],
                [53, 56, 60],
                [56, 60, 63],
                [55, 59, 62],
                [60, 63, 67],
            ],
            lead_pattern: &[
                72, 0, 75, 79, 77, 75, 74, 72, 68, 0, 72, 75, 79, 0, 75, 72,
                75, 0, 79, 82, 80, 79, 77, 75, 74, 75, 77, 74, 70, 0, 74, 75,
                77, 0, 80, 79, 77, 75, 74, 72, 75, 0, 80, 79, 75, 0, 72, 75,
                74, 77, 79, 83, 82, 79, 77, 74, 72, 0, 75, 79, 84, 0, 79, 75,
            ],
            duty_base: 0.50,
            saw_bass_mix: 0.35,
            vibrato_depth: 0.0055,
        },
    }
}

/// Synthesizes an authentic multi-voice 8-bit chiptune keygen loop (44.1 kHz 16-bit mono PCM WAV).
pub fn build_keygen_track_wav(track_idx: usize) -> Vec<u8> {
    let sc = score_for_track(track_idx);
    let step_secs = 15.0 / sc.bpm; // 16th-note duration
    let total_steps = sc.bars * 16;
    let total_secs = step_secs * total_steps as f32;
    let total_samples = ((total_secs * SAMPLE_RATE as f32).round() as usize).max(44_100);
    let arp_rate_hz = 50.0f32; // classic PAL C64/Amiga 50 Hz 3-note chord arpeggiator

    let mut samples = Vec::with_capacity(total_samples);
    let mut ph_lead = 0.0f32;
    let mut ph_lead2 = 0.0f32;
    let mut ph_arp = 0.0f32;
    let mut ph_bass = 0.0f32;
    let mut ph_kick = 0.0f32;
    let mut rng: u32 = 0x5A17_9E31 ^ ((track_idx as u32 + 1) * 0x1F3D_5B79);

    let fade_samples = (SAMPLE_RATE as usize) / 55; // ~18 ms clean loop boundary fade

    for i in 0..total_samples {
        let t = i as f32 / SAMPLE_RATE as f32;
        let step_f = t / step_secs;
        let step = (step_f as usize).min(total_steps - 1);
        let step_t = (step_f - step as f32) * step_secs;
        let step_01 = (step_t / step_secs).clamp(0.0, 1.0);

        let bar = (step / 16).min(sc.bars - 1);
        let step_in_bar = step % 16;

        // 1. Lead voice (PWM square + slight detuned chorus square)
        let lead_note = sc.lead_pattern[step % sc.lead_pattern.len()];
        let lead_out = if lead_note > 0 {
            let vibrato = 1.0 + sc.vibrato_depth * (TAU * 5.8 * t).sin();
            let lf = midi_to_hz(lead_note) * vibrato;
            ph_lead = (ph_lead + lf / SAMPLE_RATE as f32).fract();
            ph_lead2 = (ph_lead2 + (lf * 1.004) / SAMPLE_RATE as f32).fract();
            let duty = (sc.duty_base + 0.12 * (TAU * 0.65 * t).sin()).clamp(0.10, 0.55);
            let env = (step_t * 260.0).min(1.0) * (-step_01 * 2.1).exp();
            (pulse_wave(ph_lead, duty) * 0.68 + pulse_wave(ph_lead2, 0.5) * 0.32) * env * 0.30
        } else {
            0.0
        };

        // 2. Classic 50 Hz 3-note Keygen Chord Arpeggiator
        let chord = sc.chords[bar % sc.chords.len()];
        let arp_slot = ((t * arp_rate_hz) as usize) % 3;
        let arp_f = midi_to_hz(chord[arp_slot]);
        ph_arp = (ph_arp + arp_f / SAMPLE_RATE as f32).fract();
        let arp_gate = if step_in_bar % 2 == 0 { 1.0 } else { 0.72 };
        let arp_out = pulse_wave(ph_arp, 0.25) * 0.18 * arp_gate;

        // 3. Punchy Octave Keygen Bass (root -> root+12 offbeats)
        let bass_root = sc.bass_roots[bar % sc.bass_roots.len()];
        let bass_note = if step_in_bar % 4 == 2 || step_in_bar == 15 {
            bass_root + 12
        } else {
            bass_root
        };
        let bass_f = midi_to_hz(bass_note);
        ph_bass = (ph_bass + bass_f / SAMPLE_RATE as f32).fract();
        let bass_env = (-step_01 * 2.6).exp() * 0.85 + 0.15;
        let bass_tone =
            tri_wave(ph_bass) * (1.0 - sc.saw_bass_mix) + saw_wave(ph_bass) * sc.saw_bass_mix;
        let bass_out = bass_tone * bass_env * 0.36;

        // 4. Chiptune Drums (Kick on 0, 4, 8, 12; Snare on 4, 12; Metallic closed hat on odd 16ths)
        let kick_out = if step_in_bar % 4 == 0 {
            let kick_f = 54.0 + 130.0 * (-step_t * 38.0).exp();
            ph_kick = (ph_kick + kick_f / SAMPLE_RATE as f32).fract();
            let k_env = (-step_t * 22.0).exp();
            (TAU * ph_kick).sin() * k_env * 0.42
        } else {
            ph_kick = 0.0;
            0.0
        };

        let nz = lfsr_noise(&mut rng);
        let snare_out = if step_in_bar == 4 || step_in_bar == 12 {
            nz * (-step_t * 26.0).exp() * 0.30
        } else if step_in_bar % 2 == 1 {
            // Crisp closed chiptune hi-hat
            nz * (-step_t * 68.0).exp() * 0.11
        } else {
            0.0
        };

        let mut loop_env = 1.0f32;
        if i < fade_samples {
            loop_env = i as f32 / fade_samples as f32;
        } else if i > total_samples - fade_samples {
            loop_env = (total_samples - i) as f32 / fade_samples as f32;
        }

        let raw_mix = (lead_out + arp_out + bass_out + kick_out + snare_out) * loop_env;
        let shaped = (raw_mix / (1.0 + raw_mix.abs() * 0.35)) * 0.86;
        let pcm = (shaped * i16::MAX as f32).clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        samples.push(pcm);
    }

    encode_pcm16_wav(&samples, SAMPLE_RATE)
}

fn ensure_keygen_track_wav_path(track_idx: usize) -> Result<PathBuf, String> {
    let idx = track_idx % KEYGEN_TRACKS.len();
    let meta = KEYGEN_TRACKS[idx];
    let path = std::env::temp_dir().join(format!("usbguard_x_{}_v1.wav", meta.id));
    let wav = build_keygen_track_wav(idx);
    let needs_write = std::fs::metadata(&path)
        .map(|m| m.len() != wav.len() as u64)
        .unwrap_or(true);
    if needs_write {
        std::fs::write(&path, &wav)
            .map_err(|e| format!("Keygen müzik önbelleği yazılamadı: {e}"))?;
    }
    Ok(path)
}

pub fn resolve_local_music_file(configured_path: Option<&str>) -> Option<PathBuf> {
    let raw = configured_path?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

pub fn start_or_resume(
    configured_path: Option<&str>,
    track_idx: usize,
) -> Result<MusicSourceKind, String> {
    let idx = track_idx % KEYGEN_TRACKS.len();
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
            ensure_keygen_track_wav_path(idx)?,
            MusicSourceKind::KeygenTrack(idx),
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

pub fn active_track_bpm(fallback_idx: usize) -> f32 {
    match current_source() {
        Some(MusicSourceKind::KeygenTrack(i)) => KEYGEN_TRACKS[i % KEYGEN_TRACKS.len()].bpm,
        Some(MusicSourceKind::LocalFile(_)) => 136.0,
        None => KEYGEN_TRACKS[fallback_idx % KEYGEN_TRACKS.len()].bpm,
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
    let title = to_wide_null("Özel Müzik Seç (MP3 / WAV)");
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
    fn all_three_keygen_tracks_produce_valid_distinct_pcm_wav() {
        let mut blobs = Vec::with_capacity(KEYGEN_TRACKS.len());
        for idx in 0..KEYGEN_TRACKS.len() {
            let wav = build_keygen_track_wav(idx);
            assert_eq!(&wav[0..4], b"RIFF");
            assert_eq!(&wav[8..12], b"WAVE");
            assert_eq!(&wav[12..16], b"fmt ");
            assert_eq!(&wav[36..40], b"data");

            let sr = u32::from_le_bytes([wav[24], wav[25], wav[26], wav[27]]);
            assert_eq!(sr, SAMPLE_RATE);

            let data_len = u32::from_le_bytes([wav[40], wav[41], wav[42], wav[43]]) as usize;
            assert!(data_len > SAMPLE_RATE as usize * 20);
            assert_eq!(wav.len(), 44 + data_len);

            let peak = wav[44..]
                .chunks_exact(2)
                .map(|c| i16::from_le_bytes([c[0], c[1]]).unsigned_abs())
                .max()
                .unwrap_or(0);
            assert!(peak > 8000 && peak <= i16::MAX as u16, "track {idx} peak={peak}");
            blobs.push(wav);
        }

        assert_ne!(blobs[0], blobs[1]);
        assert_ne!(blobs[1], blobs[2]);
        assert_ne!(blobs[0], blobs[2]);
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
