use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeId {
    #[default]
    MidnightCyan,
    EmeraldTactical,
    ObsidianCrimson,
}

impl ThemeId {
    pub const ALL: [ThemeId; 3] = [
        ThemeId::MidnightCyan,
        ThemeId::EmeraldTactical,
        ThemeId::ObsidianCrimson,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ThemeId::MidnightCyan => "Mavi",
            ThemeId::EmeraldTactical => "Zümrüt",
            ThemeId::ObsidianCrimson => "Kızıl",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            ThemeId::MidnightCyan => "Gece Mavisi",
            ThemeId::EmeraldTactical => "Zümrüt Kalkan",
            ThemeId::ObsidianCrimson => "Obsidyen Kızıl",
        }
    }

    pub fn swatch_argb(self) -> u32 {
        match self {
            ThemeId::MidnightCyan => 0xFF38_BDF8,
            ThemeId::EmeraldTactical => 0xFF10_B981,
            ThemeId::ObsidianCrimson => 0xFFF4_3F5E,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            ThemeId::MidnightCyan => 0,
            ThemeId::EmeraldTactical => 1,
            ThemeId::ObsidianCrimson => 2,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => ThemeId::EmeraldTactical,
            2 => ThemeId::ObsidianCrimson,
            _ => ThemeId::MidnightCyan,
        }
    }
}

/// ARGB colors (`0xAARRGGBB`) inspired by ultra-clean corporate cybersecurity utilities.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub bg_top: u32,
    pub bg_bottom: u32,
    pub bg_header: u32,
    pub bg_card: u32,
    pub bg_card_hover: u32,
    pub bg_card_selected: u32,

    pub bg_banner_cyan: u32,
    pub border_banner_cyan: u32,

    pub bg_nav: u32,
    pub bg_nav_active: u32,
    pub bg_overlay: u32,

    pub bg_tooltip: u32,
    pub border_tooltip: u32,

    pub border_subtle: u32,
    pub border_card: u32,
    pub border_active: u32,

    pub orb_top: u32,
    pub orb_bot: u32,
    pub orb_rim: u32,

    pub cta_sky: u32,
    pub cta_sky_hover: u32,
    pub cta_sky_bot: u32,

    pub grad_cyan_top: u32,
    pub grad_cyan_bot: u32,
    pub grad_cyan_hover_top: u32,
    pub grad_cyan_hover_bot: u32,

    pub grad_amber_top: u32,
    pub grad_amber_bot: u32,
    pub grad_amber_hover_top: u32,
    pub grad_amber_hover_bot: u32,

    pub accent_cyan: u32,
    pub accent_cyan_soft: u32,

    pub status_off_bg: u32,
    pub status_off_fg: u32,
    pub status_on_bg: u32,
    pub status_on_fg: u32,
    pub status_wait_bg: u32,
    pub status_wait_fg: u32,

    pub success_green: u32,
    pub warn_amber: u32,
    pub danger_red: u32,

    pub btn_sec_bg: u32,
    pub btn_sec_hover: u32,
    pub btn_disabled: u32,

    pub nav_icon_muted: u32,

    pub text_primary: u32,
    pub text_secondary: u32,
    pub text_muted: u32,
    pub text_dark: u32,

    pub dwm_border_bgr: u32,
}

pub const PALETTE_MIDNIGHT: ThemePalette = ThemePalette {
    bg_top: 0xFF09_0D16,
    bg_bottom: 0xFF07_0B12,
    bg_header: 0xFF09_0D16,
    bg_card: 0xFF11_1724,
    bg_card_hover: 0xFF17_2031,
    bg_card_selected: 0xFF12_2235,

    bg_banner_cyan: 0xFF0C_1A29,
    border_banner_cyan: 0xFF1A_4568,

    bg_nav: 0xFF08_0C13,
    bg_nav_active: 0xFF0F_2133,
    bg_overlay: 0xDE05_0810,

    bg_tooltip: 0xF416_2033,
    border_tooltip: 0xFF2B_3F60,

    border_subtle: 0xFF18_2234,
    border_card: 0xFF21_2E45,
    border_active: 0xFF38_BDF8,

    orb_top: 0xFF1C_2434,
    orb_bot: 0xFF10_1522,
    orb_rim: 0xFF2A_364C,

    cta_sky: 0xFF38_BDF8,
    cta_sky_hover: 0xFF56_CBFA,
    cta_sky_bot: 0xFF2A_AFEC,

    grad_cyan_top: 0xFF38_BDF8,
    grad_cyan_bot: 0xFF2A_AFEC,
    grad_cyan_hover_top: 0xFF56_CBFA,
    grad_cyan_hover_bot: 0xFF38_BDF8,

    grad_amber_top: 0xFFF5_9E0B,
    grad_amber_bot: 0xFFD9_7706,
    grad_amber_hover_top: 0xFFFB_BF24,
    grad_amber_hover_bot: 0xFFF5_9E0B,

    accent_cyan: 0xFF38_BDF8,
    accent_cyan_soft: 0xFF0F_253A,

    status_off_bg: 0xFF28_1419,
    status_off_fg: 0xFFF8_7171,
    status_on_bg: 0xFF0C_2920,
    status_on_fg: 0xFF34_D399,
    status_wait_bg: 0xFF2B_210E,
    status_wait_fg: 0xFFFB_BF24,

    success_green: 0xFF34_D399,
    warn_amber: 0xFFFB_BF24,
    danger_red: 0xFFF8_7171,

    btn_sec_bg: 0xFF13_1B2B,
    btn_sec_hover: 0xFF1A_253A,
    btn_disabled: 0xFF0F_1522,

    nav_icon_muted: 0xFF7D_8AA1,

    text_primary: 0xFFF8_FAFC,
    text_secondary: 0xFF94_A3B8,
    text_muted: 0xFF64_748B,
    text_dark: 0xFF07_101B,

    dwm_border_bgr: 0x0034_2218,
};

pub const PALETTE_EMERALD: ThemePalette = ThemePalette {
    bg_top: 0xFF07_110E,
    bg_bottom: 0xFF05_0B09,
    bg_header: 0xFF07_110E,
    bg_card: 0xFF0E_1A16,
    bg_card_hover: 0xFF15_2620,
    bg_card_selected: 0xFF0F_2820,

    bg_banner_cyan: 0xFF0A_221B,
    border_banner_cyan: 0xFF17_4D3D,

    bg_nav: 0xFF06_0E0B,
    bg_nav_active: 0xFF0E_2920,
    bg_overlay: 0xDE04_0907,

    bg_tooltip: 0xF412_231D,
    border_tooltip: 0xFF23_473B,

    border_subtle: 0xFF14_2620,
    border_card: 0xFF1C_382E,
    border_active: 0xFF10_B981,

    orb_top: 0xFF15_2822,
    orb_bot: 0xFF0C_1814,
    orb_rim: 0xFF22_3F35,

    cta_sky: 0xFF10_B981,
    cta_sky_hover: 0xFF34_D399,
    cta_sky_bot: 0xFF05_9669,

    grad_cyan_top: 0xFF10_B981,
    grad_cyan_bot: 0xFF05_9669,
    grad_cyan_hover_top: 0xFF34_D399,
    grad_cyan_hover_bot: 0xFF10_B981,

    grad_amber_top: 0xFFF5_9E0B,
    grad_amber_bot: 0xFFD9_7706,
    grad_amber_hover_top: 0xFFFB_BF24,
    grad_amber_hover_bot: 0xFFF5_9E0B,

    accent_cyan: 0xFF10_B981,
    accent_cyan_soft: 0xFF0D_2920,

    status_off_bg: 0xFF28_1419,
    status_off_fg: 0xFFF8_7171,
    status_on_bg: 0xFF0A_2E22,
    status_on_fg: 0xFF34_D399,
    status_wait_bg: 0xFF2B_210E,
    status_wait_fg: 0xFFFB_BF24,

    success_green: 0xFF34_D399,
    warn_amber: 0xFFFB_BF24,
    danger_red: 0xFFF8_7171,

    btn_sec_bg: 0xFF10_1E1A,
    btn_sec_hover: 0xFF17_2B25,
    btn_disabled: 0xFF0B_1411,

    nav_icon_muted: 0xFF7B_968C,

    text_primary: 0xFFF6_FCFA,
    text_secondary: 0xFF93_AEA4,
    text_muted: 0xFF61_7B72,
    text_dark: 0xFF04_140E,

    dwm_border_bgr: 0x0029_3316,
};

pub const PALETTE_CRIMSON: ThemePalette = ThemePalette {
    bg_top: 0xFF10_0B0E,
    bg_bottom: 0xFF0A_0709,
    bg_header: 0xFF10_0B0E,
    bg_card: 0xFF1A_1317,
    bg_card_hover: 0xFF24_191F,
    bg_card_selected: 0xFF2B_151E,

    bg_banner_cyan: 0xFF24_1118,
    border_banner_cyan: 0xFF59_2334,

    bg_nav: 0xFF0D_080B,
    bg_nav_active: 0xFF29_131C,
    bg_overlay: 0xDE08_0507,

    bg_tooltip: 0xF425_1920,
    border_tooltip: 0xFF4B_2B39,

    border_subtle: 0xFF29_1A21,
    border_card: 0xFF3A_232D,
    border_active: 0xFFF4_3F5E,

    orb_top: 0xFF29_1B22,
    orb_bot: 0xFF17_0F13,
    orb_rim: 0xFF42_2935,

    cta_sky: 0xFFF4_3F5E,
    cta_sky_hover: 0xFFFB_7185,
    cta_sky_bot: 0xFFE1_1D48,

    grad_cyan_top: 0xFFF4_3F5E,
    grad_cyan_bot: 0xFFE1_1D48,
    grad_cyan_hover_top: 0xFFFB_7185,
    grad_cyan_hover_bot: 0xFFF4_3F5E,

    grad_amber_top: 0xFFF5_9E0B,
    grad_amber_bot: 0xFFD9_7706,
    grad_amber_hover_top: 0xFFFB_BF24,
    grad_amber_hover_bot: 0xFFF5_9E0B,

    accent_cyan: 0xFFF4_3F5E,
    accent_cyan_soft: 0xFF2D_131E,

    status_off_bg: 0xFF2D_141A,
    status_off_fg: 0xFFFB_7185,
    status_on_bg: 0xFF0C_2920,
    status_on_fg: 0xFF34_D399,
    status_wait_bg: 0xFF2B_210E,
    status_wait_fg: 0xFFFB_BF24,

    success_green: 0xFF34_D399,
    warn_amber: 0xFFFB_BF24,
    danger_red: 0xFFFB_7185,

    btn_sec_bg: 0xFF1E_151A,
    btn_sec_hover: 0xFF29_1C23,
    btn_disabled: 0xFF14_0D11,

    nav_icon_muted: 0xFF9C_7E8A,

    text_primary: 0xFFFD_F7F9,
    text_secondary: 0xFFB0_949F,
    text_muted: 0xFF7D_636E,
    text_dark: 0xFF18_050B,

    dwm_border_bgr: 0x0025_1C36,
};

static ACTIVE_THEME: AtomicU8 = AtomicU8::new(0);

pub fn set_active_theme(id: ThemeId) {
    ACTIVE_THEME.store(id.to_u8(), Ordering::Relaxed);
}

pub fn active_theme() -> ThemeId {
    ThemeId::from_u8(ACTIVE_THEME.load(Ordering::Relaxed))
}

pub fn p() -> &'static ThemePalette {
    match active_theme() {
        ThemeId::MidnightCyan => &PALETTE_MIDNIGHT,
        ThemeId::EmeraldTactical => &PALETTE_EMERALD,
        ThemeId::ObsidianCrimson => &PALETTE_CRIMSON,
    }
}

pub fn scale(px: i32, dpi: u32) -> i32 {
    (((px as i64 * dpi as i64) + 48) / 96) as i32
}

pub fn scalef(px: f32, dpi: u32) -> f32 {
    px * (dpi as f32 / 96.0)
}

pub fn with_alpha(argb: u32, alpha: u8) -> u32 {
    (argb & 0x00FF_FFFF) | ((alpha as u32) << 24)
}

pub fn lerp_argb(c1: u32, c2: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let lerp_ch = |shift: u32| -> u32 {
        let a = ((c1 >> shift) & 0xFF) as f32;
        let b = ((c2 >> shift) & 0xFF) as f32;
        (a + (b - a) * t).round().clamp(0.0, 255.0) as u32
    };
    (lerp_ch(24) << 24) | (lerp_ch(16) << 16) | (lerp_ch(8) << 8) | lerp_ch(0)
}
