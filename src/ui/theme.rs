/// ARGB colors (`0xAARRGGBB`) for GDI+ modern cybersecurity dark theme.
pub const BG_MAIN: u32 = 0xFF0B_1120;
pub const BG_HEADER: u32 = 0xFF0F_172A;
pub const BG_CARD: u32 = 0xFF13_1C31;
pub const BG_CARD_HOVER: u32 = 0xFF19_2540;
pub const BG_CARD_SELECTED: u32 = 0xFF17_2847;
pub const BG_LOG_PANEL: u32 = 0xFF0A_0F1D;

pub const BORDER_SUBTLE: u32 = 0xFF1E_293B;
pub const BORDER_ACTIVE: u32 = 0xFF38_BDF8;

pub const ACCENT_CYAN: u32 = 0xFF38_BDF8;
pub const ACCENT_CYAN_HOVER: u32 = 0xFF60_CEFA;
pub const ACCENT_BLUE_DEEP: u32 = 0xFF02_84C7;

pub const SUCCESS_GREEN: u32 = 0xFF10_B981;
pub const SUCCESS_GREEN_BG: u32 = 0xFF06_3B2B;
pub const SUCCESS_GREEN_HOVER: u32 = 0xFF14_D192;

pub const WARN_AMBER: u32 = 0xFFF5_9E0B;
pub const WARN_AMBER_BG: u32 = 0xFF3E_2808;

pub const DANGER_RED: u32 = 0xFFEF_4444;
pub const DANGER_RED_BG: u32 = 0xFF42_1116;

pub const BTN_SECONDARY: u32 = 0xFF1E_293B;
pub const BTN_SECONDARY_HOVER: u32 = 0xFF2B_3B55;
pub const BTN_DISABLED: u32 = 0xFF16_1F30;

pub const TEXT_PRIMARY: u32 = 0xFFF8_FAFC;
pub const TEXT_SECONDARY: u32 = 0xFFCB_D5E1;
pub const TEXT_MUTED: u32 = 0xFF94_A3B8;
pub const TEXT_DARK: u32 = 0xFF07_101E;

pub fn scale(px: i32, dpi: u32) -> i32 {
    (((px as i64 * dpi as i64) + 48) / 96) as i32
}

pub fn scalef(px: f32, dpi: u32) -> f32 {
    px * (dpi as f32 / 96.0)
}
