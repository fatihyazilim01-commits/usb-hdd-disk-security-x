use crate::ui::theme;
use std::ptr::null_mut;
use windows_sys::Win32::Graphics::Gdi::HDC;
use windows_sys::Win32::Graphics::GdiPlus::{
    GdipAddPathArc, GdipAddPathLine, GdipClosePathFigure, GdipCreateBitmapFromHICON,
    GdipCreateFont, GdipCreateFontFamilyFromName, GdipCreateFromHDC,
    GdipCreateLineBrushFromRect, GdipCreatePath, GdipCreatePen1, GdipCreateSolidFill,
    GdipCreateStringFormat, GdipDeleteBrush, GdipDeleteFont, GdipDeleteFontFamily,
    GdipDeleteGraphics, GdipDeletePath, GdipDeletePen, GdipDeleteStringFormat, GdipDisposeImage,
    GdipDrawArc, GdipDrawEllipse, GdipDrawImageRectI, GdipDrawLine, GdipDrawPath, GdipDrawString,
    GdipFillEllipse, GdipFillPath, GdipFillRectangle, GdipSetPenEndCap, GdipSetPenLineJoin,
    GdipSetPenStartCap, GdipSetSmoothingMode, GdipSetStringFormatAlign,
    GdipSetStringFormatFlags, GdipSetStringFormatLineAlign, GdipSetStringFormatTrimming,
    GdipSetTextRenderingHint, GdiplusShutdown, GdiplusStartup, GdiplusStartupInput, GpBitmap,
    GpBrush, GpFont, GpFontFamily, GpGraphics, GpImage, GpLineGradient, GpPath, GpPen, GpSolidFill,
    GpStringFormat, LinearGradientModeVertical, RectF, StringAlignmentCenter, StringAlignmentNear,
    StringTrimmingEllipsisCharacter, UnitPixel, WrapModeTileFlipXY,
};
use windows_sys::Win32::UI::WindowsAndMessaging::HICON;

const SMOOTHING_MODE_HIGH_QUALITY: i32 = 4;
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

pub struct GpCanvas {
    graphics: *mut GpGraphics,
    family: *mut GpFontFamily,
}

impl GpCanvas {
    pub unsafe fn from_hdc(hdc: HDC) -> Option<Self> {
        let mut graphics: *mut GpGraphics = null_mut();
        if GdipCreateFromHDC(hdc, &mut graphics) != 0 || graphics.is_null() {
            return None;
        }
        GdipSetSmoothingMode(graphics, SMOOTHING_MODE_HIGH_QUALITY);
        GdipSetTextRenderingHint(graphics, TEXT_RENDERING_CLEAR_TYPE);

        let family_name: Vec<u16> = "Segoe UI".encode_utf16().chain(std::iter::once(0)).collect();
        let mut family: *mut GpFontFamily = null_mut();
        if GdipCreateFontFamilyFromName(family_name.as_ptr(), null_mut(), &mut family) != 0
            || family.is_null()
        {
            let fallback: Vec<u16> = "Tahoma".encode_utf16().chain(std::iter::once(0)).collect();
            let _ = GdipCreateFontFamilyFromName(fallback.as_ptr(), null_mut(), &mut family);
        }
        Some(Self { graphics, family })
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

    fn draw_ellipse(&self, x: f32, y: f32, w: f32, h: f32, argb: u32, stroke: f32) {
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

    pub fn draw_toggle_switch(&self, x: f32, y: f32, w: f32, h: f32, checked: bool, enabled: bool) {
        let track_col = if !enabled {
            theme::BTN_DISABLED
        } else if checked {
            theme::CTA_SKY
        } else {
            theme::BORDER_CARD
        };
        self.fill_round_rect(x, y, w, h, h * 0.5, track_col);
        self.draw_round_rect(
            x,
            y,
            w,
            h,
            h * 0.5,
            if checked && enabled {
                theme::BORDER_ACTIVE
            } else {
                theme::BORDER_SUBTLE
            },
            1.0,
        );
        let pad = (h * 0.16).max(2.0);
        let knob_d = h - pad * 2.0;
        let knob_x = if checked { x + w - pad - knob_d } else { x + pad };
        let knob_col = if enabled {
            theme::TEXT_PRIMARY
        } else {
            theme::TEXT_MUTED
        };
        self.fill_ellipse(knob_x, y + pad, knob_d, knob_d, knob_col);
    }

    /// Draws the signature centered metallic circular Orb + layered inner Shield emblem.
    pub fn draw_hero_orb(&self, cx: f32, cy: f32, radius: f32, state: OrbVisualState) {
        let (glow_col, rim_col, shield_top, shield_bot, shield_rim, inner_col) = match state {
            OrbVisualState::Protected => (
                0x2234_D399,
                0xFF22_9970,
                0xFF1A_5342,
                0xFF0E_3026,
                0xFF34_D399,
                0xFF6E_E7B7,
            ),
            OrbVisualState::Pending => (
                0x22FB_BF24,
                0xFFD9_7706,
                0xFF53_3B16,
                0xFF2E_200B,
                0xFFFB_BF24,
                0xFFFDE_68A,
            ),
            OrbVisualState::Unprotected | OrbVisualState::Empty => (
                0x1494_A3B8,
                theme::ORB_RIM,
                0xFF47_5265,
                0xFF2B_3342,
                0xFF64_748B,
                0xFF16_1D2A,
            ),
        };

        // Soft outer halo rings
        self.fill_ellipse(
            cx - radius * 1.18,
            cy - radius * 1.18,
            radius * 2.36,
            radius * 2.36,
            glow_col & 0x0FFF_FFFF | 0x0D00_0000,
        );
        self.fill_ellipse(
            cx - radius * 1.07,
            cy - radius * 1.07,
            radius * 2.14,
            radius * 2.14,
            glow_col,
        );

        // Main spherical orb gradient
        self.fill_ellipse_gradient(
            cx - radius,
            cy - radius,
            radius * 2.0,
            radius * 2.0,
            theme::ORB_TOP,
            theme::ORB_BOT,
        );
        self.draw_ellipse(
            cx - radius,
            cy - radius,
            radius * 2.0,
            radius * 2.0,
            rim_col,
            1.4,
        );

        // Layered shield silhouette inside the orb
        let sw = radius * 0.88;
        let sh = radius * 1.02;
        let sx = cx - sw * 0.5;
        let sy = cy - sh * 0.52;

        unsafe {
            let path = create_classic_shield_path(sx, sy, sw, sh);
            if !path.is_null() {
                let rect = RectF {
                    X: sx,
                    Y: sy,
                    Width: sw,
                    Height: sh,
                };
                let mut brush: *mut GpLineGradient = null_mut();
                if GdipCreateLineBrushFromRect(
                    &rect,
                    shield_top,
                    shield_bot,
                    LinearGradientModeVertical,
                    WrapModeTileFlipXY,
                    &mut brush,
                ) == 0
                    && !brush.is_null()
                {
                    GdipFillPath(self.graphics, brush as *mut GpBrush, path);
                    GdipDeleteBrush(brush as *mut GpBrush);
                }
                let pen = create_round_pen(shield_rim, 1.5);
                if !pen.is_null() {
                    GdipDrawPath(self.graphics, pen, path);
                    GdipDeletePen(pen);
                }
                GdipDeletePath(path);
            }
        }

        // Inner crisp emblem inside the shield (check / padlock / slash-bar)
        match state {
            OrbVisualState::Protected => {
                // Crisp checkmark inside shield
                let stroke = (radius * 0.075).max(2.4);
                self.draw_line_round(
                    cx - radius * 0.16,
                    cy + radius * 0.01,
                    cx - radius * 0.03,
                    cy + radius * 0.14,
                    inner_col,
                    stroke,
                );
                self.draw_line_round(
                    cx - radius * 0.03,
                    cy + radius * 0.14,
                    cx + radius * 0.19,
                    cy - radius * 0.12,
                    inner_col,
                    stroke,
                );
            }
            OrbVisualState::Pending => {
                let stroke = (radius * 0.07).max(2.2);
                self.draw_line_round(cx, cy - radius * 0.14, cx, cy + radius * 0.02, inner_col, stroke);
                self.draw_line_round(
                    cx,
                    cy + radius * 0.02,
                    cx + radius * 0.14,
                    cy + radius * 0.10,
                    inner_col,
                    stroke,
                );
            }
            OrbVisualState::Unprotected | OrbVisualState::Empty => {
                // Minimalist matte lock/eye-shut arc motif echoing the reference shield
                let arc_w = radius * 0.44;
                let arc_h = radius * 0.28;
                self.draw_arc_round(
                    cx - arc_w * 0.5,
                    cy - arc_h * 0.45,
                    arc_w,
                    arc_h,
                    15.0,
                    150.0,
                    inner_col,
                    (radius * 0.065).max(2.0),
                );
                let tick = radius * 0.07;
                self.draw_line_round(
                    cx,
                    cy + arc_h * 0.50,
                    cx,
                    cy + arc_h * 0.50 + tick,
                    inner_col,
                    2.0,
                );
                self.draw_line_round(
                    cx - radius * 0.14,
                    cy + arc_h * 0.40,
                    cx - radius * 0.18,
                    cy + arc_h * 0.40 + tick,
                    inner_col,
                    2.0,
                );
                self.draw_line_round(
                    cx + radius * 0.14,
                    cy + arc_h * 0.40,
                    cx + radius * 0.18,
                    cy + arc_h * 0.40 + tick,
                    inner_col,
                    2.0,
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
        // Tiny arrow head on top-right
        self.draw_line_round(cx + r * 0.45, cy - r * 0.9, cx + r * 0.95, cy - r * 0.45, argb, 1.5);
        self.draw_line_round(cx + r * 0.95, cy - r * 0.45, cx + r * 0.40, cy - r * 0.30, argb, 1.5);
    }

    pub fn draw_download_icon(&self, cx: f32, cy: f32, size: f32, argb: u32) {
        let half = size * 0.42;
        self.draw_line_round(cx, cy - half, cx, cy + half * 0.45, argb, 1.6);
        self.draw_line_round(
            cx - half * 0.55,
            cy - half * 0.05,
            cx,
            cy + half * 0.50,
            argb,
            1.6,
        );
        self.draw_line_round(
            cx + half * 0.55,
            cy - half * 0.05,
            cx,
            cy + half * 0.50,
            argb,
            1.6,
        );
        self.draw_line_round(cx - half, cy + half * 0.85, cx + half, cy + half * 0.85, argb, 1.6);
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
        self.draw_arc_round(
            cx - sz * 0.20,
            cy - sz * 0.10,
            sz * 0.40,
            sz * 0.22,
            15.0,
            150.0,
            argb,
            1.4,
        );
    }

    pub fn draw_nav_disks(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        let w = sz * 0.88;
        let h = sz * 0.34;
        let x = cx - w * 0.5;
        let y1 = cy - sz * 0.40;
        let y2 = cy + sz * 0.06;
        self.draw_round_rect(x, y1, w, h, 3.0, argb, 1.5);
        self.draw_round_rect(x, y2, w, h, 3.0, argb, 1.5);
        self.fill_ellipse(x + w - 6.0, y1 + h * 0.5 - 1.5, 3.0, 3.0, argb);
        self.fill_ellipse(x + w - 6.0, y2 + h * 0.5 - 1.5, 3.0, 3.0, argb);
    }

    pub fn draw_nav_tools(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        // Minimalist vertical pulse / diagnostic bars like screenshot tab 2
        let bw = sz * 0.18;
        let base = cy + sz * 0.42;
        self.draw_line_round(cx - sz * 0.32, base, cx - sz * 0.32, cy + sz * 0.04, argb, bw.max(1.8));
        self.draw_line_round(cx, base, cx, cy - sz * 0.38, argb, bw.max(1.8));
        self.draw_line_round(cx + sz * 0.32, base, cx + sz * 0.32, cy - sz * 0.14, argb, bw.max(1.8));
    }

    pub fn draw_nav_logs(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        let w = sz * 0.72;
        let h = sz * 0.88;
        let x = cx - w * 0.5;
        let y = cy - h * 0.5;
        self.draw_round_rect(x, y, w, h, 2.5, argb, 1.5);
        self.draw_line_round(x + 4.0, y + h * 0.34, x + w - 4.0, y + h * 0.34, argb, 1.4);
        self.draw_line_round(x + 4.0, y + h * 0.56, x + w - 4.0, y + h * 0.56, argb, 1.4);
        self.draw_line_round(x + 4.0, y + h * 0.78, x + w * 0.65, y + h * 0.78, argb, 1.4);
    }

    pub fn draw_nav_settings(&self, cx: f32, cy: f32, sz: f32, argb: u32) {
        let r_outer = sz * 0.38;
        let r_inner = sz * 0.16;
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
            let r1 = r_outer * 0.88;
            let r2 = sz * 0.49;
            self.draw_line_round(cx + dx * r1, cy + dy * r1, cx + dx * r2, cy + dy * r2, argb, 1.6);
            self.draw_line_round(cx - dx * r1, cy - dy * r1, cx - dx * r2, cy - dy * r2, argb, 1.6);
        }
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
        self.draw_text_ex(text, x, y, w, h, size_px, bold, argb, center_h, center_v, false);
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
        self.draw_text_ex(text, x, y, w, h, size_px, bold, argb, center_h, center_v, true);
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
    ) {
        if self.family.is_null() || text.is_empty() || w <= 0.0 || h <= 0.0 {
            return;
        }
        let wide: Vec<u16> = text.encode_utf16().collect();
        let style = if bold { 1 } else { 0 };
        unsafe {
            let mut font: *mut GpFont = null_mut();
            if GdipCreateFont(self.family, size_px, style, UnitPixel, &mut font) != 0
                || font.is_null()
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
            if !self.family.is_null() {
                GdipDeleteFontFamily(self.family);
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
