use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES,
};

pub const DRIVE_PIN_DIR: &str = ".usbguard_x";
pub const DRIVE_PIN_FILE: &str = "pin.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinRecord {
    pub version: u32,
    pub salt_hex: String,
    pub hash_hex: String,
}

impl PinRecord {
    pub fn new(pin: &str) -> Self {
        let salt_hex = generate_salt_hex();
        let hash_hex = hash_pin(pin, &salt_hex);
        Self {
            version: 1,
            salt_hex,
            hash_hex,
        }
    }

    pub fn verify(&self, pin: &str) -> bool {
        verify_pin(pin, &self.salt_hex, &self.hash_hex)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinSource {
    DriveEmbedded(char),
    ExeDirectory,
    LocalPc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrivePinStatus {
    Missing,
    Valid(PinRecord),
    Corrupted(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectivePin {
    None,
    Active {
        record: PinRecord,
        source: PinSource,
    },
    Corrupted {
        source: PinSource,
        detail: String,
    },
}

fn to_wide_null(s: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn clear_restrictive_attrs(path: &Path) {
    let w = to_wide_null(path);
    let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
    if attrs != INVALID_FILE_ATTRIBUTES
        && (attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0
    {
        unsafe {
            SetFileAttributesW(w.as_ptr(), FILE_ATTRIBUTE_NORMAL);
        }
    }
}

fn set_hidden_system_attrs(path: &Path) {
    let w = to_wide_null(path);
    let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
    let new_attrs = if attrs == INVALID_FILE_ATTRIBUTES {
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
    } else {
        (attrs & !FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
    };
    unsafe {
        SetFileAttributesW(w.as_ptr(), new_attrs);
    }
}

pub fn drive_pin_dir(root_path: &str) -> PathBuf {
    let trimmed = root_path.trim_end_matches(['\\', '/']);
    let base = if trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else if root_path.is_empty() {
        ".".to_string()
    } else {
        root_path.to_string()
    };
    PathBuf::from(base).join(DRIVE_PIN_DIR)
}

pub fn drive_pin_path(root_path: &str) -> PathBuf {
    drive_pin_dir(root_path).join(DRIVE_PIN_FILE)
}

pub fn exe_pin_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|p| p.join(DRIVE_PIN_DIR).join(DRIVE_PIN_FILE))
}

pub fn drive_pin_exists(root_path: &str) -> bool {
    drive_pin_path(root_path).is_file()
}

pub fn write_drive_pin(root_path: &str, record: &PinRecord) -> Result<(), String> {
    let dir = drive_pin_dir(root_path);
    let file = dir.join(DRIVE_PIN_FILE);

    if dir.exists() {
        clear_restrictive_attrs(&dir);
    } else {
        std::fs::create_dir_all(&dir).map_err(|e| {
            format!(
                "Taşınabilir PIN klasörü oluşturulamadı ({}): {e}",
                dir.display()
            )
        })?;
    }

    if file.exists() {
        clear_restrictive_attrs(&file);
    }

    let json = serde_json::to_string_pretty(record)
        .map_err(|e| format!("PIN JSON serileştirilemedi: {e}"))?;
    std::fs::write(&file, json).map_err(|e| {
        format!(
            "Taşınabilir PIN diske yazılamadı ({}): {e}",
            file.display()
        )
    })?;

    set_hidden_system_attrs(&file);
    set_hidden_system_attrs(&dir);
    Ok(())
}

pub fn read_pin_file(path: &Path) -> DrivePinStatus {
    if !path.exists() {
        return DrivePinStatus::Missing;
    }
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            return DrivePinStatus::Corrupted(format!(
                "PIN dosyası okunamadı ({}): {e}",
                path.display()
            ));
        }
    };
    let parsed: PinRecord = match serde_json::from_str(&raw) {
        Ok(r) => r,
        Err(e) => {
            return DrivePinStatus::Corrupted(format!(
                "PIN dosyası bozuk veya değiştirilmiş ({}): {e}",
                path.display()
            ));
        }
    };
    if parsed.salt_hex.trim().is_empty() || parsed.hash_hex.trim().is_empty() {
        return DrivePinStatus::Corrupted(format!(
            "PIN dosyasında eksik tuz/özet alanı ({})",
            path.display()
        ));
    }
    DrivePinStatus::Valid(parsed)
}

pub fn read_drive_pin(root_path: &str) -> DrivePinStatus {
    read_pin_file(&drive_pin_path(root_path))
}

pub fn remove_drive_pin(root_path: &str) -> Result<bool, String> {
    let dir = drive_pin_dir(root_path);
    let file = dir.join(DRIVE_PIN_FILE);
    if !file.exists() {
        return Ok(false);
    }

    clear_restrictive_attrs(&dir);
    clear_restrictive_attrs(&file);
    std::fs::remove_file(&file).map_err(|e| {
        format!(
            "Sürücüdeki PIN kaydı silinemedi ({}): {e}",
            file.display()
        )
    })?;

    let _ = std::fs::remove_dir(&dir);
    Ok(true)
}

pub fn resolve_effective_pin_from_paths(
    drive_roots: &[(char, &str)],
    exe_pin: Option<&Path>,
    local_pin: Option<&PinRecord>,
) -> EffectivePin {
    for &(letter, root) in drive_roots {
        match read_drive_pin(root) {
            DrivePinStatus::Valid(record) => {
                return EffectivePin::Active {
                    record,
                    source: PinSource::DriveEmbedded(letter),
                };
            }
            DrivePinStatus::Corrupted(detail) => {
                return EffectivePin::Corrupted {
                    source: PinSource::DriveEmbedded(letter),
                    detail,
                };
            }
            DrivePinStatus::Missing => {}
        }
    }

    if let Some(exe_path) = exe_pin {
        match read_pin_file(exe_path) {
            DrivePinStatus::Valid(record) => {
                return EffectivePin::Active {
                    record,
                    source: PinSource::ExeDirectory,
                };
            }
            DrivePinStatus::Corrupted(detail) => {
                return EffectivePin::Corrupted {
                    source: PinSource::ExeDirectory,
                    detail,
                };
            }
            DrivePinStatus::Missing => {}
        }
    }

    if let Some(record) = local_pin {
        return EffectivePin::Active {
            record: record.clone(),
            source: PinSource::LocalPc,
        };
    }

    EffectivePin::None
}

pub fn generate_salt_hex() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest[..16])
}

pub fn hash_pin(pin: &str, salt_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"USB_HDD_DISK_SECURITY_X_PIN_V1:");
    hasher.update(salt_hex.as_bytes());
    hasher.update(b":");
    hasher.update(pin.as_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest)
}

pub fn verify_pin(pin: &str, salt_hex: &str, expected_hash_hex: &str) -> bool {
    let computed = hash_pin(pin, salt_hex);
    constant_time_eq(computed.as_bytes(), expected_hash_hex.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_hash_and_verify_roundtrip() {
        let salt = "a1b2c3d4e5f60708";
        let h = hash_pin("1453", salt);
        assert!(verify_pin("1453", salt, &h));
        assert!(!verify_pin("1454", salt, &h));
        assert!(!verify_pin("1453", "different_salt", &h));
    }

    #[test]
    fn drive_pin_roundtrip_write_read_verify_remove() {
        let tmp = std::env::temp_dir().join(format!(
            "usbguard_pin_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp).expect("create temp root");
        let root_str = tmp.to_string_lossy().to_string();

        let rec = PinRecord::new("9876");
        write_drive_pin(&root_str, &rec).expect("write drive pin");
        assert!(drive_pin_exists(&root_str));

        match read_drive_pin(&root_str) {
            DrivePinStatus::Valid(loaded) => {
                assert!(loaded.verify("9876"));
                assert!(!loaded.verify("0000"));
            }
            other => panic!("expected Valid, got {other:?}"),
        }

        assert!(remove_drive_pin(&root_str).expect("remove drive pin"));
        assert!(!drive_pin_exists(&root_str));
        assert_eq!(read_drive_pin(&root_str), DrivePinStatus::Missing);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn corrupted_drive_pin_fails_closed() {
        let tmp = std::env::temp_dir().join(format!(
            "usbguard_pin_corrupt_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let dir = tmp.join(DRIVE_PIN_DIR);
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(dir.join(DRIVE_PIN_FILE), "{corrupted_json").expect("write corrupt");

        let root_str = tmp.to_string_lossy().to_string();
        let eff = resolve_effective_pin_from_paths(&[('F', &root_str)], None, None);
        assert!(matches!(
            eff,
            EffectivePin::Corrupted {
                source: PinSource::DriveEmbedded('F'),
                ..
            }
        ));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn effective_pin_enforces_drive_pin_on_other_pc_without_local_settings() {
        let tmp = std::env::temp_dir().join(format!(
            "usbguard_pin_otherpc_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp).expect("create temp root");
        let root_str = tmp.to_string_lossy().to_string();

        let drive_rec = PinRecord::new("2468");
        write_drive_pin(&root_str, &drive_rec).expect("write drive pin");

        // Another PC has NO local settings (local_pin = None), yet drive-embedded PIN must enforce.
        let eff = resolve_effective_pin_from_paths(&[('G', &root_str)], None, None);
        match eff {
            EffectivePin::Active { record, source } => {
                assert_eq!(source, PinSource::DriveEmbedded('G'));
                assert!(record.verify("2468"));
                assert!(!record.verify("1111"));
            }
            other => panic!("expected Active drive-embedded PIN, got {other:?}"),
        }

        let _ = remove_drive_pin(&root_str);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
