use crate::ui::theme::{self, lerp_argb, with_alpha};
use std::ptr::null_mut;
use windows_sys::Win32::Graphics::Gdi::HDC;
use windows_sys::Win32::Graphics::GdiPlus::{
    GdipAddPathArc, GdipAddPathLine, GdipClosePathFigure, GdipCreateBitmapFromHICON,
    GdipCreateFont, GdipCreateFontFamilyFromName, GdipCreateFromHDC,
    GdipCreateLineBrushFromRect, GdipCreatePath, GdipCreatePen1, GdipCreateSolidFill,
    GdipCreateStringFormat, GdipDeleteBrush, GdipDeleteFont, GdipDeleteFontFamily,
    GdipDeleteGraphics, GdipDeletePath, GdipDeletePen, GdipDeleteStringFormat, GdipDisposeImage,
    GdipDrawArc, GdipDrawEllipse, GdipDrawImageRectI, GdipDrawLine, GdipDrawPath,
    GdipDrawRectangle, GdipDrawString, GdipFillEllipse, GdipFillPath, GdipFillRectangle,
    GdipSetInterpolationMode, GdipSetPenEndCap, GdipSetPenLineJoin, GdipSetPenStartCap,
    GdipSetSmoothingMode, GdipSetStringFormatAlign,
    GdipSetStringFormatFlags, GdipSetStringFormatLineAlign, GdipSetStringFormatTrimming,
    GdipSetTextRenderingHint, GdiplusShutdown, GdiplusStartup, GdiplusStartupInput, GpBitmap,
    GpBrush, GpFont, GpFontFamily, GpGraphics, GpImage, GpLineGradient, GpPath, GpPen, GpSolidFill,
    GpStringFormat, LinearGradientModeVertical, RectF, StringAlignmentCenter, StringAlignmentNear,
    StringTrimmingEllipsisCharacter, UnitPixel, WrapModeTileFlipXY,
};
use windows_sys::Win32::UI::WindowsAndMessaging::HICON;

const SMOOTHING_MODE_HIGH_QUALITY: i32 = 4;
const INTERPOLATION_MODE_HIGH_QUALITY_BICUBIC: i32 = 7;
const TEXT_RENDERING_CLEAR_TYPE: i32 = 5;
const FILL_MODE_ALTERNATE: i32 = 0;
const STRING_FORMAT_FLAGS_NO_WRAP: i32 = 0x1000;
const LINE_JOIN_ROUND: i32 = 2;
const LINE_CAP_ROUND: i32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrbVisualState {
    Protected,
    Unprotected,
    Pending,
    Empty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontRole {
    Display,
    Body,
    Mono,
}

pub struct GdiplusGuard {
    token: usize,
}

impl GdiplusGuard {
    pub fn init() -> Result<Self, String> {
        let mut token: usize = 0;
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            DebugEventCallback: 0,
            SuppressBackgroundThread: 0,
            SuppressExternalCodecs: 0,
        };
        let status = unsafe { GdiplusStartup(&mut token, &input, null_mut()) };
        if status != 0 {
            return Err(format!("GDI+ başlatılamadı (status={status})"));
        }
        Ok(Self { token })
    }
}

impl Drop for GdiplusGuard {
    fn drop(&mut self) {
        if self.token != 0 {
            unsafe {
                GdiplusShutdown(self.token);
            }
        }
    }
}

unsafe fn load_first_font_family(candidates: &[&str]) -> *mut GpFontFamily {
    for &name in candidates {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut family: *mut GpFontFamily = null_mut();
        if GdipCreateFontFamilyFromName(wide.as_ptr(), null_mut(), &mut family) == 0
            && !family.is_null()
        {
            return family;
        }
    }
    null_mut()
}

pub struct GpCanvas {
    graphics: *mut GpGraphics,
    family_display: *mut GpFontFamily,
    family_body: *mut GpFontFamily,
    family_mono: *mut GpFontFamily,
}

impl GpCanvas {
    pub unsafe fn from_hdc(hdc: HDC) -> Option<Self> {
        let mut graphics: *mut GpGraphics = null_mut();
        if GdipCreateFromHDC(hdc, &mut graphics) != 0 || graphics.is_null() {
            return None;
        }
        GdipSetSmoothingMode(graphics, SMOOTHING_MODE_HIGH_QUALITY);
        GdipSetInterpolationMode(graphics, INTERPOLATION_MODE_HIGH_QUALITY_BICUBIC);
        GdipSetTextRenderingHint(graphics, TEXT_RENDERING_CLEAR_TYPE);

        let family_display = load_first_font_family(&[
            "Segoe UI Variable Display",
            "Segoe UI Semibold",
            "Segoe UI",
            "Tahoma",
        ]);
        let family_body = load_first_font_family(&[
            "Segoe UI Variable Text",
            "Segoe UI",
            "Tahoma",
        ]);
        let family_mono = load_first_font_family(&[
            "Cascadia Mono",
            "Consolas",
            "Courier New",
        ]);
        Some(Self {
            graphics,
            family_display,
            family_body,
            family_mono,
        })
    }

    fn font_family_for(&self, role: FontRole, bold: bool) -> *mut GpFontFamily {
        match role {
            FontRole::Display => {
                if !self.family_display.is_null() {
                    self.family_display
                } else {
                    self.family_body
                }
            }
            FontRole::Body => {
                if bold && !self.family_display.is_null() {
                    self.family_display
                } else if !self.family_body.is_null() {
                    self.family_body
                } else {
                    self.family_display
                }
            }
            FontRole::Mono => {
                if !self.family_mono.is_null() {
                    self.family_mono
                } else {
                    self.family_body
                }
            }
        }
    }

    pub fn fill_rect(&self, x: f32, y: f32, w: f32, h: f32, argb: u32) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let mut brush: *mut GpSolidFill = null_mut();
            if GdipCreateSolidFill(argb, &mut brush) == 0 && !brush.is_null() {
                GdipFillRectangle(self.graphics, brush as *mut GpBrush, x, y, w, h);
                GdipDeleteBrush(brush as *mut GpBrush);
            }
        }
    }

    pub fn fill_rect_gradient(&self, x: f32, y: f32, w: f32, h: f32, top: u32, bottom: u32) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let rect = RectF {
                X: x,
                Y: y,
                Width: w,
                Height: h,
            };
            let mut brush: *mut GpLineGradient = null_mut();
            if GdipCreateLineBrushFromRect(
                &rect,
                top,
                bottom,
                LinearGradientModeVertical,
                WrapModeTileFlipXY,
                &mut brush,
            ) == 0
                && !brush.is_null()
            {
                GdipFillRectangle(self.graphics, brush as *mut GpBrush, x, y, w, h);
                GdipDeleteBrush(brush as *mut GpBrush);
            } else {
                self.fill_rect(x, y, w, h, top);
            }
        }
    }

    pub fn fill_round_rect(&self, x: f32, y: f32, w: f32, h: f32, radius: f32, argb: u32) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let path = create_round_rect_path(x, y, w, h, radius);
            if path.is_null() {
                return;
            }
            let mut brush: *mut GpSolidFill = null_mut();
            if GdipCreateSolidFill(argb, &mut brush) == 0 && !brush.is_null() {
                GdipFillPath(self.graphics, brush as *mut GpBrush, path);
                GdipDeleteBrush(brush as *mut GpBrush);
            }
            GdipDeletePath(path);
        }
    }

    pub fn fill_round_rect_gradient(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        top: u32,
        bottom: u32,
    ) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let path = create_round_rect_path(x, y, w, h, radius);
            if path.is_null() {
                return;
            }
            let rect = RectF {
                X: x,
                Y: y,
                Width: w,
                Height: h,
            };
            let mut brush: *mut GpLineGradient = null_mut();
            if GdipCreateLineBrushFromRect(
                &rect,
                top,
                bottom,
                LinearGradientModeVertical,
                WrapModeTileFlipXY,
                &mut brush,
            ) == 0
                && !brush.is_null()
            {
                GdipFillPath(self.graphics, brush as *mut GpBrush, path);
                GdipDeleteBrush(brush as *mut GpBrush);
            } else {
                self.fill_round_rect(x, y, w, h, radius, top);
            }
            GdipDeletePath(path);
        }
    }

    pub fn draw_rect(&self, x: f32, y: f32, w: f32, h: f32, argb: u32, stroke_width: f32) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let mut pen: *mut GpPen = null_mut();
            if GdipCreatePen1(argb, stroke_width, UnitPixel, &mut pen) == 0 && !pen.is_null() {
                GdipDrawRectangle(self.graphics, pen, x, y, w, h);
                GdipDeletePen(pen);
            }
        }
    }

    pub fn draw_round_rect(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        argb: u32,
        stroke_width: f32,
    ) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let path = create_round_rect_path(x, y, w, h, radius);
            if path.is_null() {
                return;
            }
            let mut pen: *mut GpPen = null_mut();
            if GdipCreatePen1(argb, stroke_width, UnitPixel, &mut pen) == 0 && !pen.is_null() {
                GdipDrawPath(self.graphics, pen, path);
                GdipDeletePen(pen);
            }
            GdipDeletePath(path);
        }
    }

    pub fn fill_ellipse(&self, x: f32, y: f32, w: f32, h: f32, argb: u32) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let mut brush: *mut GpSolidFill = null_mut();
            if GdipCreateSolidFill(argb, &mut brush) == 0 && !brush.is_null() {
                GdipFillEllipse(self.graphics, brush as *mut GpBrush, x, y, w, h);
                GdipDeleteBrush(brush as *mut GpBrush);
            }
        }
    }

    fn fill_ellipse_gradient(&self, x: f32, y: f32, w: f32, h: f32, top: u32, bottom: u32) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let rect = RectF {
                X: x,
                Y: y,
                Width: w,
                Height: h,
            };
            let mut brush: *mut GpLineGradient = null_mut();
            if GdipCreateLineBrushFromRect(
                &rect,
                top,
                bottom,
                LinearGradientModeVertical,
                WrapModeTileFlipXY,
                &mut brush,
            ) == 0
                && !brush.is_null()
            {
                GdipFillEllipse(self.graphics, brush as *mut GpBrush, x, y, w, h);
                GdipDeleteBrush(brush as *mut GpBrush);
            }
        }
    }

    pub fn draw_ellipse(&self, x: f32, y: f32, w: f32, h: f32, argb: u32, stroke: f32) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let pen = create_round_pen(argb, stroke);
            if !pen.is_null() {
                GdipDrawEllipse(self.graphics, pen, x, y, w, h);
                GdipDeletePen(pen);
            }
        }
    }

    pub fn draw_line_round(&self, x1: f32, y1: f32, x2: f32, y2: f32, argb: u32, stroke: f32) {
        unsafe {
            let pen = create_round_pen(argb, stroke);
            if !pen.is_null() {
                GdipDrawLine(self.graphics, pen, x1, y1, x2, y2);
                GdipDeletePen(pen);
            }
        }
    }

    pub fn draw_arc_round(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        start_deg: f32,
        sweep_deg: f32,
        argb: u32,
        stroke: f32,
    ) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        unsafe {
            let pen = create_round_pen(argb, stroke);
            if !pen.is_null() {
                GdipDrawArc(self.graphics, pen, x, y, w, h, start_deg, sweep_deg);
                GdipDeletePen(pen);
            }
        }
    }

    pub fn draw_toggle_switch_anim(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        progress_01: f32,
        enabled: bool,
    ) {
        let t = progress_01.clamp(0.0, 1.0);
        let pal = theme::p();
        let track_col = if !enabled {
            pal.btn_disabled
        } else {
            lerp_argb(pal.border_card, pal.cta_sky, t)
        };
        let border_col = if !enabled {
            pal.border_subtle
        } else {
            lerp_argb(pal.border_subtle, pal.border_active, t)
        };
        self.fill_round_rect(x, y, w, h, h * 0.5, track_col);
        self.draw_round_rect(x, y, w, h, h * 0.5, border_col, 1.0);

        let pad = (h * 0.16).max(2.0);
        let knob_d = h - pad * 2.0;
        let x_off = x + pad;
        let x_on = x + w - pad - knob_d;
        let knob_x = x_off + (x_on - x_off) * t;
        let knob_col = if enabled {
            pal.text_primary
        } else {
            pal.text_muted
        };
        self.fill_ellipse(knob_x, y + pad, knob_d, knob_d, knob_col);
    }

    /// Draws the corporate pulsing geometric **X** Hero Orb.
    pub fn draw_hero_x_orb(
        &self,
        cx: f32,
        cy: f32,
        radius: f32,
        state: OrbVisualState,
        pulse_01: f32,
        busy_spin_deg: Option<f32>,
    ) {
        let p = pulse_01.clamp(0.0, 1.0);
        let (accent_bright, accent_dim, x_fill_dark, x_fill_bright) = match state {
            OrbVisualState::Protected => (
                0xFF34_D399,
                0xFF0E_664A,
                0xFF0D_3B2E,
                0xFF1A_6E54,
            ),
            OrbVisualState::Unprotected => (
                0xFFF8_7171,
                0xFF7F_1D1D,
                0xFF3D_151A,
                0xFF73_2229,
            ),
            OrbVisualState::Pending => (
                0xFFFB_BF24,
                0xFF78_350F,
                0xFF3D_2A0C,
                0xFF73_4C14,
            ),
            OrbVisualState::Empty => (
                0xFF64_748B,
                0xFF33_4155,
                0xFF1E_2636,
                0xFF2E_3B52,
            ),
        };

        // Breathing concentric outer aura rings
        let outer_alpha = (10.0 + 26.0 * p) as u8;
        let inner_alpha = (18.0 + 46.0 * p) as u8;
        let outer_scale = 1.15 + 0.08 * p;
        let inner_scale = 1.05 + 0.04 * p;

        self.fill_ellipse(
            cx - radius * outer_scale,
            cy - radius * outer_scale,
            radius * 2.0 * outer_scale,
            radius * 2.0 * outer_scale,
            with_alpha(accent_bright, outer_alpha),
        );
        self.fill_ellipse(
            cx - radius * inner_scale,
            cy - radius * inner_scale,
            radius * 2.0 * inner_scale,
            radius * 2.0 * inner_scale,
            with_alpha(accent_bright, inner_alpha),
        );

        // Metallic circular chamber
        let pal = theme::p();
        self.fill_ellipse_gradient(
            cx - radius,
            cy - radius,
            radius * 2.0,
            radius * 2.0,
            pal.orb_top,
            pal.orb_bot,
        );
        let rim_col = lerp_argb(accent_dim, accent_bright, 0.25 + 0.75 * p);
        self.draw_ellipse(
            cx - radius,
            cy - radius,
            radius * 2.0,
            radius * 2.0,
            rim_col,
            1.6,
        );

        // Subtle inner tech ring
        self.draw_ellipse(
            cx - radius * 0.84,
            cy - radius * 0.84,
            radius * 1.68,
            radius * 1.68,
            with_alpha(accent_bright, (22.0 + 38.0 * p) as u8),
            1.0,
        );

        // Rotating progress arc when a disk/scan worker is busy
        if let Some(deg) = busy_spin_deg {
            self.draw_arc_round(
                cx - radius * 1.02,
                cy - radius * 1.02,
                radius * 2.04,
                radius * 2.04,
                deg,
                95.0,
                pal.accent_cyan,
                2.4,
            );
        }

        // Architectural beveled X emblem in the center of the orb
        let r_x = radius * 0.48;
        let arm = radius * 0.145;
        let fill_top = lerp_argb(x_fill_dark, x_fill_bright, 0.25 + 0.75 * p);
        let fill_bot = lerp_argb(0xFF0E_1420, x_fill_dark, 0.35 + 0.65 * p);
        let stroke_col = lerp_argb(accent_dim, accent_bright, 0.30 + 0.70 * p);

        unsafe {
            // Diagonal 1: top-left -> bottom-right
            let d1 = create_beveled_bar_path(
                cx - r_x,
                cy - r_x,
                cx + r_x,
                cy + r_x,
                arm,
            );
            // Diagonal 2: bottom-left -> top-right
            let d2 = create_beveled_bar_path(
                cx - r_x,
                cy + r_x,
                cx + r_x,
                cy - r_x,
                arm,
            );

            for bar in [d1, d2] {
                if !bar.is_null() {
                    let rect = RectF {
                        X: cx - r_x - arm,
                        Y: cy - r_x - arm,
                        Width: (r_x + arm) * 2.0,
                        Height: (r_x + arm) * 2.0,
                    };
                    let mut brush: *mut GpLineGradient = null_mut();
                    if GdipCreateLineBrushFromRect(
                        &rect,
                        fill_top,
                        fill_bot,
                        LinearGradientModeVertical,
                        WrapModeTileFlipXY,
                        &mut brush,
                    ) == 0
                        && !brush.is_null()
                    {
                        GdipFillPath(self.graphics, brush as *mut GpBrush, bar);
                        GdipDeleteBrush(brush as *mut GpBrush);
                    }
                    let pen = create_round_pen(stroke_col, 1.6);
                    if !pen.is_null() {
                        GdipDrawPath(self.graphics, pen, bar);
                        GdipDeletePen(pen);
                    }
                    GdipDeletePath(bar);
                }
            }
        }

        // Crisp inner pulsing X highlight strokes
        let core_col = with_alpha(accent_bright, (130.0 + 125.0 * p) as u8);
        let core_r = r_x * 0.78;
        self.draw_line_round(
            cx - core_r,
            cy - core_r,
            cx + core_r,
            cy + core_r,
            core_col,
            1.7,
        );
        self.draw_line_round(
            cx - core_r,
            cy + core_r,
            cx + core_r,
            cy - core_r,
            core_col,
            1.7,
        );

        // Center corporate lock/status node inside the X intersection
        let badge_r = radius * 0.19;
        self.fill_ellipse(
            cx - badge_r,
            cy - badge_r,
            badge_r * 2.0,
            badge_r * 2.0,
            0xFF0C_121E,
        );
        self.draw_ellipse(
            cx - badge_r,
            cy - badge_r,
            badge_r * 2.0,
            badge_r * 2.0,
            stroke_col,
            1.4,
        );
        match state {
            OrbVisualState::Protected => {
                // Closed precision padlock shackle + body
                let bw = badge_r * 0.92;
                let bh = badge_r * 0.68;
                self.fill_round_rect(cx - bw * 0.5, cy - bh * 0.15, bw, bh, 1.8, accent_bright);
                self.draw_arc_round(
                    cx - bw * 0.34,
                    cy - bh * 0.78,
                    bw * 0.68,
                    bh * 0.85,
                    180.0,
                    180.0,
                    accent_bright,
                    1.6,
                );
            }
            OrbVisualState::Unprotected => {
                // Open padlock / unlocked warning bar
                let bw = badge_r * 0.92;
                let bh = badge_r * 0.64;
                self.draw_round_rect(
                    cx - bw * 0.5,
                    cy - bh * 0.15,
                    bw,
                    bh,
                    1.8,
                    accent_bright,
                    1.4,
                );
                self.draw_arc_round(
                    cx - bw * 0.22,
                    cy - bh * 0.88,
                    bw * 0.64,
                    bh * 0.78,
                    180.0,
                    155.0,
                    accent_bright,
                    1.5,
                );
            }
            OrbVisualState::Pending => {
                self.draw_line_round(cx - badge_r * 0.42, cy, cx + badge_r * 0.42, cy, accent_bright, 2.0);
            }
            OrbVisualState::Empty => {
                self.fill_ellipse(
                    cx - badge_r * 0.32,
                    cy - badge_r * 0.32,
                    badge_r * 0.64,
                    badge_r * 0.64,
                    accent_bright,
                );
            }
        }
    }

    pub fn draw_power_icon(&self, cx: f32, cy: f32, r: f32, argb: u32, stroke: f32) {
        self.draw_arc_round(cx - r, cy - r, r * 2.0, r * 2.0, -55.0, 290.0, argb, stroke);
        self.draw_line_round(cx, cy - r * 1.15, cx, cy - r * 0.12, argb, stroke);
    }

    pub fn draw_refresh_icon(&self, cx: f32, cy: f32, r: f32, argb: u32) {
        self.draw_arc_round(cx - r, cy - r, r * 2.0, r * 2.0, 20.0, 290.0, argb, 1.5);
        self.draw_line_round(cx + r * 0.45, cy - r * 0.9, cx + r * 0.95, cy - r * 0.45, argb, 1.5);
        self.draw_line_round(cx + r * 0.95, cy - r * 0.45, cx + r * 0.40, cy - r * 0.30, argb, 1.5);
    }

    pub fn draw_scan_icon(&self, cx: f32, cy: f32, r: f32, argb: u32) {
        self.draw_ellipse(cx - r * 0.85, cy - r * 0.85, r * 1.45, r * 1.45, argb, 1.4);
        self.draw_line_round(
            cx + r * 0.35,
            cy + r * 0.35,
            cx + r * 0.95,
            cy + r * 0.95,
            argb,
            1.6,
        );
    }

    pub fn draw_nav_shield(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        let sx = cx - sz * 0.42;
        let sy = cy - sz * 0.48;
        unsafe {
            let path = create_classic_shield_path(sx, sy, sz * 0.84, sz * 0.96);
            if !path.is_null() {
                let pen = create_round_pen(argb, 1.6);
                if !pen.is_null() {
                    GdipDrawPath(self.graphics, pen, path);
                    GdipDeletePen(pen);
                }
                GdipDeletePath(path);
            }
        }
        // Subtle architectural X inside nav shield icon
        let xr = sz * 0.16;
        self.draw_line_round(cx - xr, cy - xr, cx + xr, cy + xr, argb, 1.4);
        self.draw_line_round(cx - xr, cy + xr, cx + xr, cy - xr, argb, 1.4);
    }

    pub fn draw_nav_disks(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        let w = sz * 0.90;
        let h = sz * 0.33;
        let x = cx - w * 0.5;
        let y1 = cy - sz * 0.40;
        let y2 = cy + sz * 0.07;
        self.draw_round_rect(x, y1, w, h, 2.5, argb, 1.5);
        self.draw_round_rect(x, y2, w, h, 2.5, argb, 1.5);
        self.draw_line_round(x + 4.0, y1 + h * 0.5, x + w * 0.42, y1 + h * 0.5, argb, 1.4);
        self.draw_line_round(x + 4.0, y2 + h * 0.5, x + w * 0.42, y2 + h * 0.5, argb, 1.4);
        self.fill_ellipse(x + w - 6.0, y1 + h * 0.5 - 1.5, 3.0, 3.0, argb);
        self.fill_ellipse(x + w - 6.0, y2 + h * 0.5 - 1.5, 3.0, 3.0, argb);
    }

    pub fn draw_nav_tools(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        // Corporate precision diagnostic sliders
        let half = sz * 0.44;
        let y1 = cy - sz * 0.28;
        let y2 = cy;
        let y3 = cy + sz * 0.28;
        self.draw_line_round(cx - half, y1, cx + half, y1, argb, 1.5);
        self.draw_line_round(cx - half, y2, cx + half, y2, argb, 1.5);
        self.draw_line_round(cx - half, y3, cx + half, y3, argb, 1.5);
        self.fill_ellipse(cx - half * 0.45 - 2.2, y1 - 2.2, 4.4, 4.4, argb);
        self.fill_ellipse(cx + half * 0.35 - 2.2, y2 - 2.2, 4.4, 4.4, argb);
        self.fill_ellipse(cx - half * 0.15 - 2.2, y3 - 2.2, 4.4, 4.4, argb);
    }

    pub fn draw_nav_logs(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        let w = sz * 0.72;
        let h = sz * 0.88;
        let x = cx - w * 0.5;
        let y = cy - h * 0.5;
        self.draw_round_rect(x, y, w, h, 2.5, argb, 1.5);
        self.draw_line_round(x + 4.0, y + h * 0.33, x + w - 4.0, y + h * 0.33, argb, 1.4);
        self.draw_line_round(x + 4.0, y + h * 0.55, x + w - 4.0, y + h * 0.55, argb, 1.4);
        self.draw_line_round(x + 4.0, y + h * 0.77, x + w * 0.64, y + h * 0.77, argb, 1.4);
    }

    pub fn draw_nav_settings(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        let r_outer = sz * 0.37;
        let r_inner = sz * 0.15;
        self.draw_ellipse(
            cx - r_outer,
            cy - r_outer,
            r_outer * 2.0,
            r_outer * 2.0,
            argb,
            1.6,
        );
        self.draw_ellipse(
            cx - r_inner,
            cy - r_inner,
            r_inner * 2.0,
            r_inner * 2.0,
            argb,
            1.5,
        );
        for i in 0..4 {
            let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
            let dx = angle.cos();
            let dy = angle.sin();
            let r1 = r_outer * 0.90;
            let r2 = sz * 0.48;
            self.draw_line_round(cx + dx * r1, cy + dy * r1, cx + dx * r2, cy + dy * r2, argb, 1.6);
            self.draw_line_round(cx - dx * r1, cy - dy * r1, cx - dx * r2, cy - dy * r2, argb, 1.6);
        }
    }

    pub fn draw_nav_developer(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        let lw = 1.6;
        // Left bracket <
        self.draw_line_round(cx - sz * 0.16, cy - sz * 0.24, cx - sz * 0.42, cy, argb, lw);
        self.draw_line_round(cx - sz * 0.42, cy, cx - sz * 0.16, cy + sz * 0.24, argb, lw);
        // Center slash /
        self.draw_line_round(cx + sz * 0.08, cy - sz * 0.28, cx - sz * 0.08, cy + sz * 0.28, argb, lw);
        // Right bracket >
        self.draw_line_round(cx + sz * 0.16, cy - sz * 0.24, cx + sz * 0.42, cy, argb, lw);
        self.draw_line_round(cx + sz * 0.42, cy, cx + sz * 0.16, cy + sz * 0.24, argb, lw);
    }

    pub fn draw_dev_crown_badge(&self, cx: f32, cy: f32, r: f32, pulse_01: f32) {
        let p = pulse_01.clamp(0.0, 1.0);
        let pal = theme::p();
        let halo_a1 = (18.0 + 28.0 * p) as u8;
        let halo_a2 = (32.0 + 40.0 * p) as u8;
        self.fill_ellipse(
            cx - r * 1.24,
            cy - r * 1.24,
            r * 2.48,
            r * 2.48,
            with_alpha(pal.accent_cyan, halo_a1),
        );
        self.fill_ellipse(
            cx - r * 1.10,
            cy - r * 1.10,
            r * 2.20,
            r * 2.20,
            with_alpha(pal.accent_cyan, halo_a2),
        );
        self.fill_ellipse_gradient(
            cx - r,
            cy - r,
            r * 2.0,
            r * 2.0,
            pal.orb_top,
            pal.orb_bot,
        );
        self.draw_ellipse(
            cx - r,
            cy - r,
            r * 2.0,
            r * 2.0,
            lerp_argb(pal.border_card, pal.accent_cyan, 0.45 + 0.55 * p),
            1.6,
        );

        // Decorative crown inside badge
        let cw = r * 0.92;
        let ch = r * 0.64;
        let base_y = cy + ch * 0.42;
        let top_y = cy - ch * 0.50;
        let mid_y = cy - ch * 0.10;
        let gold = lerp_argb(pal.warn_amber, 0xFFFF_E082, 0.30 + 0.50 * p);

        self.draw_line_round(cx - cw * 0.46, base_y, cx + cw * 0.46, base_y, gold, 1.9);
        self.draw_line_round(cx - cw * 0.46, base_y, cx - cw * 0.52, top_y + ch * 0.16, gold, 1.9);
        self.draw_line_round(cx - cw * 0.52, top_y + ch * 0.16, cx - cw * 0.22, mid_y, gold, 1.9);
        self.draw_line_round(cx - cw * 0.22, mid_y, cx, top_y, gold, 2.0);
        self.draw_line_round(cx, top_y, cx + cw * 0.22, mid_y, gold, 2.0);
        self.draw_line_round(cx + cw * 0.22, mid_y, cx + cw * 0.52, top_y + ch * 0.16, gold, 1.9);
        self.draw_line_round(cx + cw * 0.52, top_y + ch * 0.16, cx + cw * 0.46, base_y, gold, 1.9);

        let gem_d = (r * 0.16).max(3.2);
        self.fill_ellipse(cx - gem_d * 0.5, top_y - gem_d * 0.65, gem_d, gem_d, pal.accent_cyan);
        self.fill_ellipse(cx - cw * 0.52 - gem_d * 0.45, top_y + ch * 0.16 - gem_d * 0.55, gem_d * 0.9, gem_d * 0.9, gold);
        self.fill_ellipse(cx + cw * 0.52 - gem_d * 0.45, top_y + ch * 0.16 - gem_d * 0.55, gem_d * 0.9, gem_d * 0.9, gold);
    }

    pub fn draw_speaker_icon(&self, cx: f32, cy: f32, sz: f32, muted: bool, argb: u32) {
        let bx = cx - sz * 0.36;
        let bw = sz * 0.22;
        let bh = sz * 0.34;
        self.fill_rect(bx, cy - bh * 0.5, bw, bh, argb);
        unsafe {
            let mut path: *mut GpPath = null_mut();
            if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) == 0 && !path.is_null() {
                GdipAddPathLine(path, bx + bw, cy - bh * 0.5, cx + sz * 0.10, cy - sz * 0.38);
                GdipAddPathLine(path, cx + sz * 0.10, cy - sz * 0.38, cx + sz * 0.10, cy + sz * 0.38);
                GdipAddPathLine(path, cx + sz * 0.10, cy + sz * 0.38, bx + bw, cy + bh * 0.5);
                GdipClosePathFigure(path);
                let mut brush: *mut GpSolidFill = null_mut();
                if GdipCreateSolidFill(argb, &mut brush) == 0 && !brush.is_null() {
                    GdipFillPath(self.graphics, brush as *mut GpBrush, path);
                    GdipDeleteBrush(brush as *mut GpBrush);
                }
                GdipDeletePath(path);
            }
        }
        if muted {
            self.draw_line_round(
                cx + sz * 0.16,
                cy - sz * 0.22,
                cx + sz * 0.44,
                cy + sz * 0.22,
                argb,
                1.5,
            );
            self.draw_line_round(
                cx + sz * 0.44,
                cy - sz * 0.22,
                cx + sz * 0.16,
                cy + sz * 0.22,
                argb,
                1.5,
            );
        } else {
            let r1 = sz * 0.22;
            self.draw_arc_round(cx - r1 * 0.25, cy - r1, r1 * 2.0, r1 * 2.0, -52.0, 104.0, argb, 1.35);
            let r2 = sz * 0.38;
            self.draw_arc_round(cx - r2 * 0.30, cy - r2, r2 * 2.0, r2 * 2.0, -50.0, 100.0, argb, 1.35);
        }
    }

    pub fn draw_play_pause_icon(&self, cx: f32, cy: f32, sz: f32, playing: bool, argb: u32) {
        if playing {
            let bar_w = (sz * 0.22).max(2.2);
            let bar_h = sz * 0.72;
            let gap = sz * 0.16;
            self.fill_round_rect(
                cx - gap * 0.5 - bar_w,
                cy - bar_h * 0.5,
                bar_w,
                bar_h,
                bar_w * 0.4,
                argb,
            );
            self.fill_round_rect(
                cx + gap * 0.5,
                cy - bar_h * 0.5,
                bar_w,
                bar_h,
                bar_w * 0.4,
                argb,
            );
        } else {
            let rx = sz * 0.38;
            let ry = sz * 0.42;
            unsafe {
                let mut path: *mut GpPath = null_mut();
                if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) == 0 && !path.is_null() {
                    GdipAddPathLine(path, cx - rx * 0.72, cy - ry, cx + rx, cy);
                    GdipAddPathLine(path, cx + rx, cy, cx - rx * 0.72, cy + ry);
                    GdipClosePathFigure(path);
                    let mut brush: *mut GpSolidFill = null_mut();
                    if GdipCreateSolidFill(argb, &mut brush) == 0 && !brush.is_null() {
                        GdipFillPath(self.graphics, brush as *mut GpBrush, path);
                        GdipDeleteBrush(brush as *mut GpBrush);
                    }
                    GdipDeletePath(path);
                }
            }
        }
    }

    /// Draws a prominent animated waving Turkish Flag with official Crescent & Star proportions.
    pub fn draw_waving_turkish_flag(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        anim_time: f32,
    ) {
        const SLICES: usize = 28;
        if w <= 16.0 || h <= 10.0 {
            return;
        }
        let wave_amp = h * 0.105;
        let phase = anim_time * 4.6;
        let base_red: u32 = 0xFFE3_0A17;
        let lit_red: u32 = 0xFFFF_2E3B;
        let shade_red: u32 = 0xFF98_0610;

        // Silver flagpole + gold finial ball
        let pole_x = x - 3.0;
        self.fill_round_rect(pole_x, y - 1.5, 2.4, h + 10.0, 1.2, 0xFFAE_B8C7);
        self.fill_ellipse(pole_x - 1.4, y - 5.0, 5.2, 5.2, 0xFFFB_BF24);

        let shade_at = |u: f32| -> u32 {
            let slope = (u * 5.2 - phase).cos() * u;
            if slope >= 0.0 {
                lerp_argb(base_red, lit_red, (slope * 0.55).min(1.0))
            } else {
                lerp_argb(base_red, shade_red, ((-slope) * 0.72).min(1.0))
            }
        };

        let slice_w = (w / SLICES as f32) + 0.65;
        for i in 0..SLICES {
            let u = (i as f32 + 0.5) / SLICES as f32;
            let sx = x + (i as f32) * (w / SLICES as f32);
            let dy = (u * 5.2 - phase).sin() * wave_amp * u;
            let col = shade_at(u);
            self.fill_rect(sx, y + dy, slice_w, h, col);
        }

        // Official Crescent (Hilal) riding the wave at u = 0.36
        let u_cres = 0.36;
        let dy_cres = (u_cres * 5.2 - phase).sin() * wave_amp * u_cres;
        let cx_cres = x + w * u_cres;
        let cy_cres = y + h * 0.50 + dy_cres;
        let r_out = h * 0.255;
        let r_in = r_out * 0.80;
        self.fill_ellipse(
            cx_cres - r_out,
            cy_cres - r_out,
            r_out * 2.0,
            r_out * 2.0,
            0xFFFF_FFFF,
        );
        self.fill_ellipse(
            (cx_cres + r_out * 0.26) - r_in,
            cy_cres - r_in,
            r_in * 2.0,
            r_in * 2.0,
            shade_at(u_cres),
        );

        // Official 5-Pointed Star (Yıldız) riding the wave at u = 0.64
        let u_star = 0.64;
        let dy_star = (u_star * 5.2 - phase).sin() * wave_amp * u_star;
        let sx_star = x + w * u_star;
        let sy_star = y + h * 0.50 + dy_star;
        let sr_out = h * 0.128;
        let sr_in = sr_out * 0.382;
        unsafe {
            let mut path: *mut GpPath = null_mut();
            if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) == 0 && !path.is_null() {
                let mut pts: [(f32, f32); 10] = [(0.0, 0.0); 10];
                for k in 0..10 {
                    // Point vertex toward crescent (PI rotation)
                    let angle = std::f32::consts::PI + (k as f32) * (std::f32::consts::PI / 5.0);
                    let rad = if k % 2 == 0 { sr_out } else { sr_in };
                    pts[k] = (sx_star + rad * angle.cos(), sy_star + rad * angle.sin());
                }
                for k in 0..10 {
                    let next = (k + 1) % 10;
                    GdipAddPathLine(path, pts[k].0, pts[k].1, pts[next].0, pts[next].1);
                }
                GdipClosePathFigure(path);
                let mut brush: *mut GpSolidFill = null_mut();
                if GdipCreateSolidFill(0xFFFF_FFFF, &mut brush) == 0 && !brush.is_null() {
                    GdipFillPath(self.graphics, brush as *mut GpBrush, path);
                    GdipDeleteBrush(brush as *mut GpBrush);
                }
                GdipDeletePath(path);
            }
        }
    }

    /// Demoscene Mirrored Segmented-LED Spectrum + Glowing Center Oscilloscope Visualizer.
    pub fn draw_music_visualizer(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        anim_time: f32,
        bpm: f32,
        playing: bool,
        live: Option<&crate::ui::music::LiveAudioViz>,
    ) {
        const COLS: usize = 28;
        const SCOPE_PTS: usize = 36;
        if w <= 24.0 || h <= 12.0 {
            return;
        }
        let pal = theme::p();

        // Recessed dark analyzer chamber
        self.fill_round_rect(x, y, w, h, 6.0, with_alpha(pal.bg_bottom, 230));
        self.draw_round_rect(x, y, w, h, 6.0, pal.border_subtle, 1.0);

        let pad_x = 6.0;
        let pad_y = 4.0;
        let inner_x = x + pad_x;
        let inner_w = (w - pad_x * 2.0).max(16.0);
        let mid_y = y + h * 0.5;
        let half_h = (h * 0.5 - pad_y).max(4.0);

        // Faint horizontal center baseline
        self.draw_line_round(
            inner_x,
            mid_y,
            inner_x + inner_w,
            mid_y,
            with_alpha(pal.border_card, 140),
            1.0,
        );

        let use_live = playing && live.map(|l| l.has_signal).unwrap_or(false);
        let beat = anim_time * std::f32::consts::TAU * (bpm / 60.0);
        let slot = inner_w / COLS as f32;
        let col_w = (slot * 0.62).max(2.6);
        let seg_h = 2.2f32;
        let seg_gap = 1.4f32;
        let seg_pitch = seg_h + seg_gap;
        let max_segs = ((half_h / seg_pitch).floor() as usize).max(2);

        for i in 0..COLS {
            let fi = i as f32;
            let norm = fi / (COLS - 1) as f32;
            let bass_boost = 1.0 - (norm - 0.18).abs().min(1.0) * 0.25;
            let level = if !playing {
                0.10
            } else if let (true, Some(l)) = (use_live, live) {
                l.bands[i].clamp(0.10, 1.0)
            } else {
                let b1 = 0.5 + 0.5 * (beat * 1.0 + fi * 0.45).sin();
                let b2 = 0.5 + 0.5 * (beat * 2.0 - fi * 0.85).cos();
                let b3 = 0.5 + 0.5 * (beat * 0.5 + fi * 1.42).sin();
                let kick_pump = (-((beat / std::f32::consts::TAU).fract()) * 3.2).exp();
                ((0.18 + 0.52 * (0.45 * b1 + 0.35 * b2 + 0.20 * b3) + 0.30 * kick_pump * (1.0 - norm * 0.65))
                    * bass_boost)
                    .clamp(0.12, 1.0)
            };

            let active_segs = if playing {
                ((level * max_segs as f32).round() as usize).clamp(1, max_segs)
            } else {
                1
            };

            let cx_col = inner_x + fi * slot + (slot - col_w) * 0.5;
            for s in 0..active_segs {
                let zone = (s + 1) as f32 / max_segs as f32;
                let led_col = if !playing {
                    with_alpha(pal.text_muted, 95)
                } else if zone > 0.78 {
                    lerp_argb(pal.warn_amber, pal.danger_red, (zone - 0.78) / 0.22)
                } else if zone > 0.44 {
                    lerp_argb(pal.accent_cyan, pal.success_green, (zone - 0.44) / 0.34)
                } else {
                    with_alpha(pal.accent_cyan, 210)
                };

                let dy = 1.6 + (s as f32) * seg_pitch;
                let y_up = mid_y - dy - seg_h;
                let y_dn = mid_y + dy;
                if y_up >= y + 2.0 {
                    self.fill_round_rect(cx_col, y_up, col_w, seg_h, 0.8, led_col);
                }
                if y_dn + seg_h <= y + h - 2.0 {
                    self.fill_round_rect(cx_col, y_dn, col_w, seg_h, 0.8, led_col);
                }
            }
        }

        // Live Glowing Oscilloscope Waveform Ribbon across center axis
        if playing {
            let glow_col = with_alpha(pal.accent_cyan, 110);
            let core_col = with_alpha(pal.text_primary, 220);
            let mut prev_x = inner_x;
            let mut prev_y = mid_y;
            for p in 0..SCOPE_PTS {
                let u = p as f32 / (SCOPE_PTS - 1) as f32;
                let px = inner_x + u * inner_w;
                let env = (u * std::f32::consts::PI).sin();
                let wave = if let (true, Some(l)) = (use_live, live) {
                    l.scope[p]
                } else {
                    (u * 14.0 + beat * 2.2).sin() * 0.62
                        + (u * 29.0 - beat * 3.1).cos() * 0.38
                };
                let py = mid_y + wave * (0.35 + 0.65 * env) * (half_h * 0.68);
                if p > 0 {
                    self.draw_line_round(prev_x, prev_y, px, py, glow_col, 3.0);
                    self.draw_line_round(prev_x, prev_y, px, py, core_col, 1.25);
                }
                prev_x = px;
                prev_y = py;
            }
        }
    }

    pub fn draw_tooltip_pill(&self, cx: f32, bottom_y: f32, label: &str, alpha_01: f32, dpi: u32) {
        let a = alpha_01.clamp(0.0, 1.0);
        if a <= 0.02 || label.is_empty() {
            return;
        }
        let scale_f = dpi as f32 / 96.0;
        let w = (label.chars().count() as f32 * 7.2 + 24.0).max(66.0) * scale_f;
        let h = 25.0 * scale_f;
        let x = cx - w * 0.5;
        let y = bottom_y - h;

        let bg_a = ((0xF4 as f32) * a) as u8;
        let bd_a = ((0xFF as f32) * a) as u8;
        let tx_a = ((0xFF as f32) * a) as u8;

        let pal = theme::p();
        self.fill_round_rect(x, y, w, h, 6.0 * scale_f, with_alpha(pal.bg_tooltip, bg_a));
        self.draw_round_rect(
            x,
            y,
            w,
            h,
            6.0 * scale_f,
            with_alpha(pal.border_tooltip, bd_a),
            1.0,
        );

        // Tiny pointer triangle below tooltip
        let tri_w = 5.0 * scale_f;
        let tri_h = 4.0 * scale_f;
        unsafe {
            let mut tri: *mut GpPath = null_mut();
            if GdipCreatePath(FILL_MODE_ALTERNATE, &mut tri) == 0 && !tri.is_null() {
                GdipAddPathLine(tri, cx - tri_w, y + h - 0.5, cx + tri_w, y + h - 0.5);
                GdipAddPathLine(tri, cx + tri_w, y + h - 0.5, cx, y + h + tri_h);
                GdipClosePathFigure(tri);
                let mut brush: *mut GpSolidFill = null_mut();
                if GdipCreateSolidFill(with_alpha(pal.bg_tooltip, bg_a), &mut brush) == 0
                    && !brush.is_null()
                {
                    GdipFillPath(self.graphics, brush as *mut GpBrush, tri);
                    GdipDeleteBrush(brush as *mut GpBrush);
                }
                GdipDeletePath(tri);
            }
        }

        self.draw_text_ex(
            label,
            x,
            y,
            w,
            h,
            11.0 * scale_f,
            true,
            with_alpha(pal.text_primary, tx_a),
            true,
            true,
            true,
            FontRole::Display,
        );
    }

    pub fn draw_text(
        &self,
        text: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size_px: f32,
        bold: bool,
        argb: u32,
        center_h: bool,
        center_v: bool,
    ) {
        self.draw_text_ex(
            text,
            x,
            y,
            w,
            h,
            size_px,
            bold,
            argb,
            center_h,
            center_v,
            false,
            FontRole::Body,
        );
    }

    pub fn draw_text_ellipsis(
        &self,
        text: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size_px: f32,
        bold: bool,
        argb: u32,
        center_h: bool,
        center_v: bool,
    ) {
        self.draw_text_ex(
            text,
            x,
            y,
            w,
            h,
            size_px,
            bold,
            argb,
            center_h,
            center_v,
            true,
            FontRole::Body,
        );
    }

    pub fn draw_text_display(
        &self,
        text: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size_px: f32,
        bold: bool,
        argb: u32,
        center_h: bool,
        center_v: bool,
    ) {
        self.draw_text_ex(
            text,
            x,
            y,
            w,
            h,
            size_px,
            bold,
            argb,
            center_h,
            center_v,
            true,
            FontRole::Display,
        );
    }

    pub fn draw_text_mono(
        &self,
        text: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size_px: f32,
        bold: bool,
        argb: u32,
        center_h: bool,
        center_v: bool,
    ) {
        self.draw_text_ex(
            text,
            x,
            y,
            w,
            h,
            size_px,
            bold,
            argb,
            center_h,
            center_v,
            true,
            FontRole::Mono,
        );
    }

    fn draw_text_ex(
        &self,
        text: &str,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        size_px: f32,
        bold: bool,
        argb: u32,
        center_h: bool,
        center_v: bool,
        single_line_ellipsis: bool,
        role: FontRole,
    ) {
        let family = self.font_family_for(role, bold);
        if family.is_null() || text.is_empty() || w <= 0.0 || h <= 0.0 {
            return;
        }
        let wide: Vec<u16> = text.encode_utf16().collect();
        let style = if bold { 1 } else { 0 };
        unsafe {
            let mut font: *mut GpFont = null_mut();
            if GdipCreateFont(family, size_px, style, UnitPixel, &mut font) != 0 || font.is_null()
            {
                return;
            }
            let mut brush: *mut GpSolidFill = null_mut();
            if GdipCreateSolidFill(argb, &mut brush) != 0 || brush.is_null() {
                GdipDeleteFont(font);
                return;
            }
            let mut fmt: *mut GpStringFormat = null_mut();
            if GdipCreateStringFormat(0, 0, &mut fmt) == 0 && !fmt.is_null() {
                GdipSetStringFormatAlign(
                    fmt,
                    if center_h {
                        StringAlignmentCenter
                    } else {
                        StringAlignmentNear
                    },
                );
                GdipSetStringFormatLineAlign(
                    fmt,
                    if center_v {
                        StringAlignmentCenter
                    } else {
                        StringAlignmentNear
                    },
                );
                if single_line_ellipsis {
                    GdipSetStringFormatFlags(fmt, STRING_FORMAT_FLAGS_NO_WRAP);
                    GdipSetStringFormatTrimming(fmt, StringTrimmingEllipsisCharacter);
                }
                let rect = RectF {
                    X: x,
                    Y: y,
                    Width: w,
                    Height: h,
                };
                GdipDrawString(
                    self.graphics,
                    wide.as_ptr(),
                    wide.len() as i32,
                    font,
                    &rect,
                    fmt,
                    brush as *const GpBrush,
                );
                GdipDeleteStringFormat(fmt);
            }
            GdipDeleteBrush(brush as *mut GpBrush);
            GdipDeleteFont(font);
        }
    }

    pub fn draw_hicon(&self, hicon: HICON, x: i32, y: i32, w: i32, h: i32) {
        if hicon == 0 {
            return;
        }
        unsafe {
            let mut bmp: *mut GpBitmap = null_mut();
            if GdipCreateBitmapFromHICON(hicon, &mut bmp) == 0 && !bmp.is_null() {
                GdipDrawImageRectI(self.graphics, bmp as *mut GpImage, x, y, w, h);
                GdipDisposeImage(bmp as *mut GpImage);
            }
        }
    }
}

impl Drop for GpCanvas {
    fn drop(&mut self) {
        unsafe {
            if !self.family_display.is_null() {
                GdipDeleteFontFamily(self.family_display);
            }
            if !self.family_body.is_null() {
                GdipDeleteFontFamily(self.family_body);
            }
            if !self.family_mono.is_null() {
                GdipDeleteFontFamily(self.family_mono);
            }
            if !self.graphics.is_null() {
                GdipDeleteGraphics(self.graphics);
            }
        }
    }
}

unsafe fn create_round_pen(argb: u32, stroke: f32) -> *mut GpPen {
    let mut pen: *mut GpPen = null_mut();
    if GdipCreatePen1(argb, stroke, UnitPixel, &mut pen) == 0 && !pen.is_null() {
        GdipSetPenLineJoin(pen, LINE_JOIN_ROUND);
        GdipSetPenStartCap(pen, LINE_CAP_ROUND);
        GdipSetPenEndCap(pen, LINE_CAP_ROUND);
        pen
    } else {
        null_mut()
    }
}

unsafe fn create_beveled_bar_path(
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    half_width: f32,
) -> *mut GpPath {
    let mut path: *mut GpPath = null_mut();
    if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) != 0 || path.is_null() {
        return null_mut();
    }
    let dx = x2 - x1;
    let dy = y2 - y1;
    let len = (dx * dx + dy * dy).sqrt().max(0.001);
    let nx = -dy / len * half_width;
    let ny = dx / len * half_width;

    let p1x = x1 + nx;
    let p1y = y1 + ny;
    let p2x = x2 + nx;
    let p2y = y2 + ny;
    let p3x = x2 - nx;
    let p3y = y2 - ny;
    let p4x = x1 - nx;
    let p4y = y1 - ny;

    GdipAddPathLine(path, p1x, p1y, p2x, p2y);
    GdipAddPathLine(path, p2x, p2y, p3x, p3y);
    GdipAddPathLine(path, p3x, p3y, p4x, p4y);
    GdipClosePathFigure(path);
    path
}

unsafe fn create_classic_shield_path(x: f32, y: f32, w: f32, h: f32) -> *mut GpPath {
    let mut path: *mut GpPath = null_mut();
    if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) != 0 || path.is_null() {
        return null_mut();
    }
    let cx = x + w * 0.5;
    let top = y;
    let shoulder_y = y + h * 0.16;
    let mid_y = y + h * 0.58;
    let bot = y + h;
    let left = x;
    let right = x + w;

    GdipAddPathLine(path, cx, top, right, shoulder_y);
    GdipAddPathLine(path, right, shoulder_y, right - w * 0.05, mid_y);
    GdipAddPathLine(path, right - w * 0.05, mid_y, cx, bot);
    GdipAddPathLine(path, cx, bot, left + w * 0.05, mid_y);
    GdipAddPathLine(path, left + w * 0.05, mid_y, left, shoulder_y);
    GdipClosePathFigure(path);
    path
}

unsafe fn create_round_rect_path(x: f32, y: f32, w: f32, h: f32, radius: f32) -> *mut GpPath {
    let mut path: *mut GpPath = null_mut();
    if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) != 0 || path.is_null() {
        return null_mut();
    }
    let r = radius.min(w * 0.5).min(h * 0.5).max(0.5);
    let d = r * 2.0;
    GdipAddPathArc(path, x, y, d, d, 180.0, 90.0);
    GdipAddPathArc(path, x + w - d, y, d, d, 270.0, 90.0);
    GdipAddPathArc(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
    GdipAddPathArc(path, x, y + h - d, d, d, 90.0, 90.0);
    GdipClosePathFigure(path);
    path
}
