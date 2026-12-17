/// ARGB colors (`0xAARRGGBB`) for compact obsidian cybersecurity dark theme.
pub const BG_TOP: u32 = 0xFF08_0C15;
pub const BG_BOTTOM: u32 = 0xFF0C_1220;
pub const BG_HEADER: u32 = 0xFF0B_111F;
pub const BG_CARD: u32 = 0xFF11_1A2E;
pub const BG_CARD_HOVER: u32 = 0xFF16_223B;
pub const BG_CARD_SELECTED: u32 = 0xFF14_2642;
pub const BG_FOOTER: u32 = 0xFF09_0E1A;
pub const BG_OVERLAY: u32 = 0xDC05_0810;

pub const BORDER_SUBTLE: u32 = 0xFF1C_2942;
pub const BORDER_CARD: u32 = 0xFF23_3352;
pub const BORDER_ACTIVE: u32 = 0xFF38_BDF8;

pub const ACCENT_CYAN: u32 = 0xFF38_BDF8;
pub const ACCENT_CYAN_SOFT: u32 = 0xFF0C_3452;

pub const GRAD_CYAN_TOP: u32 = 0xFF0E_A5E9;
pub const GRAD_CYAN_BOT: u32 = 0xFF02_84C7;
pub const GRAD_CYAN_HOVER_TOP: u32 = 0xFF38_BDF8;
pub const GRAD_CYAN_HOVER_BOT: u32 = 0xFF0E_A5E9;

pub const GRAD_AMBER_TOP: u32 = 0xFFF5_9E0B;
pub const GRAD_AMBER_BOT: u32 = 0xFFD9_7706;
pub const GRAD_AMBER_HOVER_TOP: u32 = 0xFFFB_BF24;
pub const GRAD_AMBER_HOVER_BOT: u32 = 0xFFF5_9E0B;

pub const SUCCESS_GREEN: u32 = 0xFF10_B981;
pub const SUCCESS_BG: u32 = 0xFF07_2E23;

pub const WARN_AMBER: u32 = 0xFFF5_9E0B;
pub const WARN_BG: u32 = 0xFF34_2208;

pub const DANGER_RED: u32 = 0xFFEF_4444;
pub const DANGER_BG: u32 = 0xFF36_1016;

pub const BTN_SEC_BG: u32 = 0xFF15_2036;
pub const BTN_SEC_HOVER: u32 = 0xFF1C_2C49;
pub const BTN_DISABLED: u32 = 0xFF10_1726;

pub const TEXT_PRIMARY: u32 = 0xFFF8_FAFC;
pub const TEXT_SECONDARY: u32 = 0xFFCB_D5E1;
pub const TEXT_MUTED: u32 = 0xFF8B_9BB4;
pub const TEXT_DARK: u32 = 0xFF07_101E;

pub fn scale(px: i32, dpi: u32) -> i32 {
    (((px as i64 * dpi as i64) + 48) / 96) as i32
}

pub fn scalef(px: f32, dpi: u32) -> f32 {
    px * (dpi as f32 / 96.0)
}
