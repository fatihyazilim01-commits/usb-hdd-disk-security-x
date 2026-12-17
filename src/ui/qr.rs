use qrcode::{Color, EcLevel, QrCode};
use std::sync::OnceLock;

pub const EASTER_EGG_URL: &str = "https://i.imgflip.com/86oni.jpg";
pub const GITHUB_PROFILE_URL: &str = "https://github.com/fatihyazilim01-commits";

#[derive(Debug, Clone)]
pub struct QrMatrix {
    pub width: usize,
    pub dark: Vec<bool>,
}

impl QrMatrix {
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        if x >= self.width || y >= self.width {
            return false;
        }
        self.dark[y * self.width + x]
    }
}

pub fn build_qr_matrix(data: &str) -> Result<QrMatrix, String> {
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::M)
        .map_err(|e| format!("QR kod üretilemedi: {e}"))?;
    let width = code.width();
    let dark = code
        .to_colors()
        .into_iter()
        .map(|c| c == Color::Dark)
        .collect();
    Ok(QrMatrix { width, dark })
}

static EASTER_EGG_QR: OnceLock<QrMatrix> = OnceLock::new();

pub fn easter_egg_qr() -> &'static QrMatrix {
    EASTER_EGG_QR.get_or_init(|| {
        build_qr_matrix(EASTER_EGG_URL).unwrap_or_else(|_| QrMatrix {
            width: 21,
            dark: vec![false; 21 * 21],
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn easter_egg_qr_matrix_is_valid_and_scannable() {
        let qr = build_qr_matrix(EASTER_EGG_URL).expect("QR builds cleanly");
        assert!(qr.width >= 21);
        assert_eq!(qr.dark.len(), qr.width * qr.width);

        // Top-left, top-right, bottom-left 7x7 finder corners must be dark
        assert!(qr.is_dark(0, 0));
        assert!(qr.is_dark(qr.width - 1, 0));
        assert!(qr.is_dark(0, qr.width - 1));
        assert!(qr.is_dark(3, 3));

        let dark_count = qr.dark.iter().filter(|&&d| d).count();
        let ratio = (dark_count as f32) / (qr.dark.len() as f32);
        assert!(ratio > 0.30 && ratio < 0.70, "unexpected QR density ratio={ratio}");
    }
}
