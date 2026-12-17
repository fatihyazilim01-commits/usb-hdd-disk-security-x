/// ARGB colors (`0xAARRGGBB`) inspired by ultra-clean corporate cybersecurity utilities.
pub const BG_TOP: u32 = 0xFF09_0D16;
pub const BG_BOTTOM: u32 = 0xFF07_0B12;
pub const BG_HEADER: u32 = 0xFF09_0D16;
pub const BG_CARD: u32 = 0xFF11_1724;
pub const BG_CARD_HOVER: u32 = 0xFF17_2031;
pub const BG_CARD_SELECTED: u32 = 0xFF12_2235;

pub const BG_BANNER_CYAN: u32 = 0xFF0C_1A29;
pub const BORDER_BANNER_CYAN: u32 = 0xFF1A_4568;

pub const BG_NAV: u32 = 0xFF08_0C13;
pub const BG_NAV_ACTIVE: u32 = 0xFF0F_2133;
pub const BG_OVERLAY: u32 = 0xDE05_0810;

pub const BG_TOOLTIP: u32 = 0xF416_2033;
pub const BORDER_TOOLTIP: u32 = 0xFF2B_3F60;

pub const BORDER_SUBTLE: u32 = 0xFF18_2234;
pub const BORDER_CARD: u32 = 0xFF21_2E45;
pub const BORDER_ACTIVE: u32 = 0xFF38_BDF8;

pub const ORB_TOP: u32 = 0xFF1C_2434;
pub const ORB_BOT: u32 = 0xFF10_1522;
pub const ORB_RIM: u32 = 0xFF2A_364C;

pub const CTA_SKY: u32 = 0xFF38_BDF8;
pub const CTA_SKY_HOVER: u32 = 0xFF56_CBFA;
pub const CTA_SKY_BOT: u32 = 0xFF2A_AFEC;

pub const GRAD_CYAN_TOP: u32 = 0xFF38_BDF8;
pub const GRAD_CYAN_BOT: u32 = 0xFF2A_AFEC;
pub const GRAD_CYAN_HOVER_TOP: u32 = 0xFF56_CBFA;
pub const GRAD_CYAN_HOVER_BOT: u32 = 0xFF38_BDF8;

pub const GRAD_AMBER_TOP: u32 = 0xFFF5_9E0B;
pub const GRAD_AMBER_BOT: u32 = 0xFFD9_7706;
pub const GRAD_AMBER_HOVER_TOP: u32 = 0xFFFB_BF24;
pub const GRAD_AMBER_HOVER_BOT: u32 = 0xFFF5_9E0B;

pub const ACCENT_CYAN: u32 = 0xFF38_BDF8;
pub const ACCENT_CYAN_SOFT: u32 = 0xFF0F_253A;

pub const STATUS_OFF_BG: u32 = 0xFF28_1419;
pub const STATUS_OFF_FG: u32 = 0xFFF8_7171;
pub const STATUS_ON_BG: u32 = 0xFF0C_2920;
pub const STATUS_ON_FG: u32 = 0xFF34_D399;
pub const STATUS_WAIT_BG: u32 = 0xFF2B_210E;
pub const STATUS_WAIT_FG: u32 = 0xFFFB_BF24;

pub const SUCCESS_GREEN: u32 = 0xFF34_D399;
pub const WARN_AMBER: u32 = 0xFFFB_BF24;
pub const DANGER_RED: u32 = 0xFFF8_7171;

pub const BTN_SEC_BG: u32 = 0xFF13_1B2B;
pub const BTN_SEC_HOVER: u32 = 0xFF1A_253A;
pub const BTN_DISABLED: u32 = 0xFF0F_1522;

pub const NAV_ICON_MUTED: u32 = 0xFF7D_8AA1;

pub const TEXT_PRIMARY: u32 = 0xFFF8_FAFC;
pub const TEXT_SECONDARY: u32 = 0xFF94_A3B8;
pub const TEXT_MUTED: u32 = 0xFF64_748B;
pub const TEXT_DARK: u32 = 0xFF07_101B;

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
