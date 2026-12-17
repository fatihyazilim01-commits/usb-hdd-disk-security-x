use crate::ui::theme;
use std::ptr::null_mut;
use windows_sys::Win32::Graphics::Gdi::HDC;
use windows_sys::Win32::Graphics::GdiPlus::{
    GdipAddPathArc, GdipAddPathLine, GdipClosePathFigure, GdipCreateBitmapFromHICON,
    GdipCreateFont, GdipCreateFontFamilyFromName, GdipCreateFromHDC,
    GdipCreateLineBrushFromRect, GdipCreatePath, GdipCreatePen1, GdipCreateSolidFill,
    GdipCreateStringFormat, GdipDeleteBrush, GdipDeleteFont, GdipDeleteFontFamily,
    GdipDeleteGraphics, GdipDeletePath, GdipDeletePen, GdipDeleteStringFormat, GdipDisposeImage,
    GdipDrawImageRectI, GdipDrawLine, GdipDrawPath, GdipDrawString, GdipFillEllipse, GdipFillPath,
    GdipFillRectangle, GdipSetPenLineJoin, GdipSetSmoothingMode, GdipSetStringFormatAlign,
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

    pub fn draw_toggle_switch(&self, x: f32, y: f32, w: f32, h: f32, checked: bool, enabled: bool) {
        let track_col = if !enabled {
            theme::BTN_DISABLED
        } else if checked {
            theme::GRAD_CYAN_TOP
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

    pub fn draw_shield_glyph(&self, x: f32, y: f32, size: f32, accent: u32, locked: bool, pending: bool) {
        unsafe {
            let mut path: *mut GpPath = null_mut();
            if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) != 0 || path.is_null() {
                return;
            }
            let cx = x + size * 0.5;
            let top = y + size * 0.08;
            let shoulder_y = y + size * 0.22;
            let mid_y = y + size * 0.58;
            let bot = y + size * 0.92;
            let left = x + size * 0.14;
            let right = x + size * 0.86;

            GdipAddPathLine(path, cx, top, right, shoulder_y);
            GdipAddPathLine(path, right, shoulder_y, right - size * 0.04, mid_y);
            GdipAddPathLine(path, right - size * 0.04, mid_y, cx, bot);
            GdipAddPathLine(path, cx, bot, left + size * 0.04, mid_y);
            GdipAddPathLine(path, left + size * 0.04, mid_y, left, shoulder_y);
            GdipClosePathFigure(path);

            let fill_argb = (accent & 0x00FF_FFFF) | 0x2A00_0000;
            let mut brush: *mut GpSolidFill = null_mut();
            if GdipCreateSolidFill(fill_argb, &mut brush) == 0 && !brush.is_null() {
                GdipFillPath(self.graphics, brush as *mut GpBrush, path);
                GdipDeleteBrush(brush as *mut GpBrush);
            }
            let mut pen: *mut GpPen = null_mut();
            if GdipCreatePen1(accent, (size * 0.065).max(1.5), UnitPixel, &mut pen) == 0
                && !pen.is_null()
            {
                GdipSetPenLineJoin(pen, LINE_JOIN_ROUND);
                GdipDrawPath(self.graphics, pen, path);
                GdipDeletePen(pen);
            }
            GdipDeletePath(path);

            // Inner status glyph (checkmark if locked, clock/dot if pending, X/open if unlocked)
            let mut inner_pen: *mut GpPen = null_mut();
            if GdipCreatePen1(accent, (size * 0.08).max(1.6), UnitPixel, &mut inner_pen) == 0
                && !inner_pen.is_null()
            {
                if locked {
                    GdipDrawLine(
                        self.graphics,
                        inner_pen,
                        x + size * 0.34,
                        y + size * 0.50,
                        x + size * 0.46,
                        y + size * 0.62,
                    );
                    GdipDrawLine(
                        self.graphics,
                        inner_pen,
                        x + size * 0.46,
                        y + size * 0.62,
                        x + size * 0.67,
                        y + size * 0.39,
                    );
                } else if pending {
                    GdipDrawLine(
                        self.graphics,
                        inner_pen,
                        cx,
                        y + size * 0.36,
                        cx,
                        y + size * 0.52,
                    );
                    GdipDrawLine(
                        self.graphics,
                        inner_pen,
                        cx,
                        y + size * 0.52,
                        x + size * 0.62,
                        y + size * 0.58,
                    );
                } else {
                    GdipDrawLine(
                        self.graphics,
                        inner_pen,
                        x + size * 0.38,
                        y + size * 0.38,
                        x + size * 0.62,
                        y + size * 0.62,
                    );
                    GdipDrawLine(
                        self.graphics,
                        inner_pen,
                        x + size * 0.62,
                        y + size * 0.38,
                        x + size * 0.38,
                        y + size * 0.62,
                    );
                }
                GdipDeletePen(inner_pen);
            }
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
