use std::f32::consts::TAU;
use std::sync::OnceLock;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

const SAMPLE_RATE: u32 = 44_100;
const SND_ASYNC: u32 = 0x0001;
const SND_NODEFAULT: u32 = 0x0002;
const SND_MEMORY: u32 = 0x0004;

type PlaySoundWFn = unsafe extern "system" fn(*const u8, isize, u32) -> i32;

static PLAY_SOUND_FN: OnceLock<Option<PlaySoundWFn>> = OnceLock::new();
static CLICK_WAV: OnceLock<Vec<u8>> = OnceLock::new();
static TAB_SWITCH_WAV: OnceLock<Vec<u8>> = OnceLock::new();

fn resolve_play_sound() -> Option<PlaySoundWFn> {
    *PLAY_SOUND_FN.get_or_init(|| unsafe {
        let dll: Vec<u16> = "winmm.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod == 0 {
            return None;
        }
        let proc = GetProcAddress(hmod, b"PlaySoundW\0".as_ptr())?;
        Some(std::mem::transmute::<_, PlaySoundWFn>(proc))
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
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // Mono
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes()); // Block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // Bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());
    for &s in samples {
        wav.extend_from_slice(&s.to_le_bytes());
    }
    wav
}

fn build_click_wav() -> Vec<u8> {
    // ~26 ms soft tactile UI click: crisp damped 1400 -> 520 Hz drop + subtle 2nd harmonic
    let duration_secs = 0.026f32;
    let total = (SAMPLE_RATE as f32 * duration_secs) as usize;
    let attack = (SAMPLE_RATE as f32 * 0.0015) as usize;
    let mut samples = Vec::with_capacity(total);
    let mut phase = 0.0f32;
    for i in 0..total {
        let t = i as f32 / SAMPLE_RATE as f32;
        let prog = i as f32 / total as f32;
        let freq = 520.0 + 880.0 * (-prog * 7.5).exp();
        phase += TAU * freq / SAMPLE_RATE as f32;
        let attack_env = if i < attack {
            0.5 - 0.5 * (std::f32::consts::PI * (i as f32 / attack.max(1) as f32)).cos()
        } else {
            1.0
        };
        let decay_env = (-t * 145.0).exp();
        let tone = phase.sin() + 0.25 * (phase * 2.0).sin();
        let s = (tone * attack_env * decay_env * 0.22 * i16::MAX as f32)
            .clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        samples.push(s);
    }
    encode_pcm16_wav(&samples, SAMPLE_RATE)
}

fn build_tab_switch_wav() -> Vec<u8> {
    // ~52 ms soft futuristic glass transition tone: smooth 520 -> 880 Hz glide
    let duration_secs = 0.052f32;
    let total = (SAMPLE_RATE as f32 * duration_secs) as usize;
    let attack = (SAMPLE_RATE as f32 * 0.004) as usize;
    let mut samples = Vec::with_capacity(total);
    let mut phase = 0.0f32;
    for i in 0..total {
        let prog = i as f32 / total as f32;
        let ease = 1.0 - (1.0 - prog).powi(2);
        let freq = 520.0 + 360.0 * ease;
        phase += TAU * freq / SAMPLE_RATE as f32;
        let attack_env = if i < attack {
            0.5 - 0.5 * (std::f32::consts::PI * (i as f32 / attack.max(1) as f32)).cos()
        } else {
            1.0
        };
        let tail_env = (1.0 - prog).powf(1.8);
        let tone = phase.sin() + 0.18 * (phase * 2.0).sin();
        let s = (tone * attack_env * tail_env * 0.20 * i16::MAX as f32)
            .clamp(i16::MIN as f32, i16::MAX as f32) as i16;
        samples.push(s);
    }
    encode_pcm16_wav(&samples, SAMPLE_RATE)
}

fn play_wav_async(wav: &'static [u8]) {
    if let Some(play_fn) = resolve_play_sound() {
        unsafe {
            let _ = play_fn(wav.as_ptr(), 0, SND_MEMORY | SND_ASYNC | SND_NODEFAULT);
        }
    }
}

pub fn play_click() {
    let wav = CLICK_WAV.get_or_init(build_click_wav);
    play_wav_async(wav);
}

pub fn play_tab_switch() {
    let wav = TAB_SWITCH_WAV.get_or_init(build_tab_switch_wav);
    play_wav_async(wav);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_valid_pcm_wav(wav: &[u8]) {
        assert!(wav.len() > 44);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(&wav[36..40], b"data");
        let sr = u32::from_le_bytes([wav[24], wav[25], wav[26], wav[27]]);
        assert_eq!(sr, SAMPLE_RATE);
        let data_len = u32::from_le_bytes([wav[40], wav[41], wav[42], wav[43]]) as usize;
        assert_eq!(wav.len(), 44 + data_len);

        let peak = wav[44..]
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]).unsigned_abs())
            .max()
            .unwrap_or(0);
        assert!(peak > 500, "expected audible non-zero PCM waveform, peak={peak}");
    }

    #[test]
    fn synthesized_wav_headers_are_valid_pcm() {
        assert_valid_pcm_wav(&build_click_wav());
        assert_valid_pcm_wav(&build_tab_switch_wav());
    }
}
