use std::mem::zeroed;
use std::ptr::null_mut;
use windows_sys::Win32::Graphics::Gdi::HDC;
use windows_sys::Win32::Graphics::GdiPlus::{
    GdipAddPathArc, GdipClosePathFigure, GdipCreateBitmapFromHICON, GdipCreateFont,
    GdipCreateFontFamilyFromName, GdipCreateFromHDC, GdipCreatePath, GdipCreatePen1,
    GdipCreateSolidFill, GdipCreateStringFormat, GdipDeleteBrush, GdipDeleteFont,
    GdipDeleteFontFamily, GdipDeleteGraphics, GdipDeletePath, GdipDeletePen,
    GdipDeleteStringFormat, GdipDisposeImage, GdipDrawImageRectI, GdipDrawPath, GdipDrawString,
    GdipFillPath, GdipFillRectangle, GdipSetSmoothingMode, GdipSetStringFormatAlign,
    GdipSetStringFormatLineAlign, GdipSetTextRenderingHint, GdiplusShutdown, GdiplusStartup,
    GdiplusStartupInput, GpBitmap, GpBrush, GpFont, GpFontFamily, GpGraphics, GpImage, GpPath,
    GpPen, GpSolidFill, GpStringFormat, RectF, StringAlignmentCenter, StringAlignmentNear,
    UnitPixel,
};
use windows_sys::Win32::UI::WindowsAndMessaging::HICON;

const SMOOTHING_MODE_HIGH_QUALITY: i32 = 4;
const TEXT_RENDERING_CLEAR_TYPE: i32 = 5;
const FILL_MODE_ALTERNATE: i32 = 0;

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
        unsafe {
            let mut brush: *mut GpSolidFill = null_mut();
            if GdipCreateSolidFill(argb, &mut brush) == 0 && !brush.is_null() {
                GdipFillRectangle(self.graphics, brush as *mut GpBrush, x, y, w, h);
                GdipDeleteBrush(brush as *mut GpBrush);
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
        if self.family.is_null() || text.is_empty() {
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

#[allow(dead_code)]
pub fn zero_rectf() -> RectF {
    unsafe { zeroed() }
}
