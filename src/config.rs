use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

pub const APP_NAME: &str = "USB HDD DISK SECURITY X";
pub const APP_EXE_NAME: &str = "UsbHddDiskSecurityX.exe";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default GitHub Releases repository coordinates for the built-in updater.
/// Users or forks can override this in `%LOCALAPPDATA%\UsbHddDiskSecurityX\settings.json`.
pub const DEFAULT_GITHUB_OWNER: &str = "fatihyazilim01-commits";
pub const DEFAULT_GITHUB_REPO: &str = "usb-hdd-disk-security-x";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub github_owner: String,
    pub github_repo: String,
    pub pin_salt_hex: Option<String>,
    pub pin_hash_hex: Option<String>,
    pub enable_ntfs_acl_on_protect: bool,
    pub enable_manifest_on_protect: bool,
    #[serde(default = "default_true")]
    pub enable_ui_sounds: bool,
    pub dev_music_path: Option<String>,
    pub dev_track_index: usize,
    pub theme: crate::ui::theme::ThemeId,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            github_owner: DEFAULT_GITHUB_OWNER.to_string(),
            github_repo: DEFAULT_GITHUB_REPO.to_string(),
            pin_salt_hex: None,
            pin_hash_hex: None,
            enable_ntfs_acl_on_protect: true,
            enable_manifest_on_protect: false,
            enable_ui_sounds: true,
            dev_music_path: None,
            dev_track_index: 0,
            theme: crate::ui::theme::ThemeId::MidnightCyan,
        }
    }
}

impl AppSettings {
    pub fn local_pin_record(&self) -> Option<crate::core::pin::PinRecord> {
        match (&self.pin_salt_hex, &self.pin_hash_hex) {
            (Some(salt), Some(hash)) if !salt.is_empty() && !hash.is_empty() => {
                Some(crate::core::pin::PinRecord {
                    version: 1,
                    salt_hex: salt.clone(),
                    hash_hex: hash.clone(),
                })
            }
            _ => None,
        }
    }

    pub fn has_pin(&self) -> bool {
        self.pin_salt_hex.as_ref().map(|s| !s.is_empty()).unwrap_or(false)
            && self.pin_hash_hex.as_ref().map(|s| !s.is_empty()).unwrap_or(false)
    }

    pub fn is_github_configured(&self) -> bool {
        let owner = self.github_owner.trim();
        let repo = self.github_repo.trim();
        !owner.is_empty() && owner != "YOUR_GITHUB_USERNAME" && !repo.is_empty()
    }
}

pub fn app_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("UsbHddDiskSecurityX");
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return parent.join(".usbguard_x");
        }
    }
    PathBuf::from(".usbguard_x")
}

pub fn settings_file_path() -> PathBuf {
    app_data_dir().join("settings.json")
}

pub fn manifests_dir_path() -> PathBuf {
    app_data_dir().join("manifests")
}

pub fn load_settings() -> AppSettings {
    let path = settings_file_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        return AppSettings::default();
    };
    serde_json::from_str::<AppSettings>(&raw).unwrap_or_default()
}

pub fn save_settings(settings: &AppSettings) -> Result<(), String> {
    let dir = app_data_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Ayar klasörü oluşturulamadı: {e}"))?;
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Ayar serileştirme hatası: {e}"))?;
    fs::write(settings_file_path(), json).map_err(|e| format!("Ayar dosyası yazılamadı: {e}"))?;
    Ok(())
}
