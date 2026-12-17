use crate::core::types::{CleanReport, ThreatFinding, ThreatKind, ThreatScanReport, VaccineStatus};
use std::collections::HashSet;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Storage::FileSystem::{
    SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_SYSTEM,
};

const WHITELISTED_SYSTEM_DIRS: &[&str] = &[
    "system volume information",
    "$recycle.bin",
    "recycler",
    "recycled",
    "efi",
    "boot",
    "sources",
    "support",
    "upgrade",
    "ventoy",
    ".usbguard_x",
    "recovery",
    "config.msi",
    "autorun.inf",
];

pub fn is_protected_system_folder(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    WHITELISTED_SYSTEM_DIRS.iter().any(|&w| w == lower)
}

/// Checks if an `autorun.inf` belongs to an official Windows Setup ISO/USB (`open=setup.exe` etc.)
/// so Windows installation media are never damaged.
pub fn is_legitimate_windows_setup_autorun(content: &str) -> bool {
    let lower = content.to_ascii_lowercase();
    let has_setup_open = lower.contains("open=setup.exe")
        || lower.contains("open=sources\\setup.exe")
        || lower.contains("icon=setup.exe");
    let has_suspicious = lower.contains("shellexecute=")
        || lower.contains(".vbs")
        || lower.contains(".vbe")
        || lower.contains(".wsf")
        || lower.contains("wscript")
        || lower.contains("cscript")
        || lower.contains("powershell")
        || lower.contains("cmd.exe")
        || lower.contains("rundll32")
        || lower.contains("mshta");
    has_setup_open && !has_suspicious
}

fn is_suspicious_script_ext(ext_lower: &str) -> bool {
    matches!(ext_lower, "vbs" | "vbe" | "wsf" | "wsh" | "scr" | "pif" | "hta")
}

pub fn scan_drive_threats(root_path: &str) -> Result<ThreatScanReport, String> {
    let root = Path::new(root_path);
    let entries = fs::read_dir(root)
        .map_err(|e| format!("Kök dizin taranamadı ({root_path}): {e}"))?;

    let mut report = ThreatScanReport::default();
    let mut hidden_folder_names: HashSet<String> = HashSet::new();
    let mut root_lnk_candidates: Vec<(String, std::path::PathBuf)> = Vec::new();

    for entry_res in entries {
        let Ok(entry) = entry_res else { continue };
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();
        let lower_name = file_name.to_ascii_lowercase();
        let Ok(meta) = entry.metadata() else { continue };
        let attrs = meta.file_attributes();
        let is_hidden = (attrs & FILE_ATTRIBUTE_HIDDEN) != 0;
        let is_system = (attrs & FILE_ATTRIBUTE_SYSTEM) != 0;

        if meta.is_dir() {
            if is_hidden && is_system && !is_protected_system_folder(&file_name) {
                hidden_folder_names.insert(lower_name.clone());
                report.findings.push(ThreatFinding {
                    kind: ThreatKind::HijackedHiddenFolder,
                    name: file_name,
                    full_path: path.to_string_lossy().to_string(),
                    description: "Gizli+Sistem özniteliği verilmiş klasör (klasik kısayol virüsü belirtisi)".to_string(),
                });
            }
            continue;
        }

        if lower_name == "autorun.inf" {
            if let Ok(content) = fs::read_to_string(&path) {
                if is_legitimate_windows_setup_autorun(&content) {
                    report.legitimate_setup_autorun = true;
                } else {
                    report.findings.push(ThreatFinding {
                        kind: ThreatKind::SuspiciousAutorunFile,
                        name: file_name,
                        full_path: path.to_string_lossy().to_string(),
                        description: "Şüpheli autorun.inf dosyası tespit edildi".to_string(),
                    });
                }
            } else {
                report.findings.push(ThreatFinding {
                    kind: ThreatKind::SuspiciousAutorunFile,
                    name: file_name,
                    full_path: path.to_string_lossy().to_string(),
                    description: "Okunamayan/şüpheli autorun.inf dosyası tespit edildi".to_string(),
                });
            }
            continue;
        }

        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        if ext == "lnk" {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            root_lnk_candidates.push((stem, path));
            continue;
        }

        if is_suspicious_script_ext(&ext) {
            report.findings.push(ThreatFinding {
                kind: ThreatKind::SuspiciousDropperFile,
                name: file_name,
                full_path: path.to_string_lossy().to_string(),
                description: format!("Kök dizinde şüpheli betik/dropper dosyası (.{ext})"),
            });
            continue;
        }

        if ext == "exe" && is_hidden {
            report.findings.push(ThreatFinding {
                kind: ThreatKind::HiddenRootExecutable,
                name: file_name,
                full_path: path.to_string_lossy().to_string(),
                description: "Kök dizinde gizlenmiş çalıştırılabilir dosya (.exe)".to_string(),
            });
        }
    }

    for (stem, lnk_path) in root_lnk_candidates {
        let content_bytes = fs::read(&lnk_path).unwrap_or_default();
        let content_lower = String::from_utf8_lossy(&content_bytes).to_ascii_lowercase();
        let points_to_shell = content_lower.contains("cmd.exe")
            || content_lower.contains("wscript")
            || content_lower.contains("cscript")
            || content_lower.contains("powershell")
            || content_lower.contains("rundll32")
            || content_lower.contains("mshta");
        if hidden_folder_names.contains(&stem) || points_to_shell {
            let name = lnk_path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| format!("{stem}.lnk"));
            report.findings.push(ThreatFinding {
                kind: ThreatKind::SuspiciousDropperFile,
                name,
                full_path: lnk_path.to_string_lossy().to_string(),
                description: "Kısayol virüsü bağlantısı (.lnk)".to_string(),
            });
        }
    }

    Ok(report)
}

fn set_win_attributes(path: &Path, attrs: u32) -> Result<(), String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attrs) };
    if ok == 0 {
        Err(format!(
            "Öznitelik güncellenemedi: {} (Win32 hata: {})",
            path.display(),
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

pub fn clean_drive_threats(root_path: &str, report: &ThreatScanReport) -> Result<CleanReport, String> {
    if report.findings.is_empty() {
        return Ok(CleanReport {
            unhidden_folders: 0,
            quarantined_files: 0,
            quarantine_dir: None,
        });
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let q_dir = Path::new(root_path)
        .join(".usbguard_x")
        .join("quarantine")
        .join(ts.to_string());

    let mut unhidden_folders = 0usize;
    let mut quarantined_files = 0usize;
    let mut used_quarantine = false;

    for finding in &report.findings {
        let p = Path::new(&finding.full_path);
        if !p.exists() {
            continue;
        }
        match finding.kind {
            ThreatKind::HijackedHiddenFolder => {
                set_win_attributes(p, FILE_ATTRIBUTE_NORMAL)?;
                unhidden_folders += 1;
            }
            ThreatKind::SuspiciousAutorunFile
            | ThreatKind::SuspiciousDropperFile
            | ThreatKind::HiddenRootExecutable => {
                if !used_quarantine {
                    fs::create_dir_all(&q_dir)
                        .map_err(|e| format!("Karantina klasörü oluşturulamadı: {e}"))?;
                    used_quarantine = true;
                }
                let _ = set_win_attributes(p, FILE_ATTRIBUTE_NORMAL);
                let dest_name = format!("{}.quarantined", finding.name);
                let dest = q_dir.join(dest_name);
                fs::rename(p, &dest).map_err(|e| {
                    format!(
                        "Şüpheli dosya karantinaya taşınamadı ({}): {e}",
                        finding.name
                    )
                })?;
                quarantined_files += 1;
            }
        }
    }

    if used_quarantine {
        if let Some(guard_dir) = Path::new(root_path).join(".usbguard_x").to_str() {
            let _ = set_win_attributes(Path::new(guard_dir), FILE_ATTRIBUTE_HIDDEN);
        }
    }

    Ok(CleanReport {
        unhidden_folders,
        quarantined_files,
        quarantine_dir: if used_quarantine {
            Some(q_dir.to_string_lossy().to_string())
        } else {
            None
        },
    })
}

pub fn has_autorun_vaccine(root_path: &str) -> bool {
    Path::new(root_path).join("autorun.inf").is_dir()
}

pub fn apply_autorun_vaccine(root_path: &str) -> Result<VaccineStatus, String> {
    let target = Path::new(root_path).join("autorun.inf");
    if target.is_dir() {
        return Ok(VaccineStatus::AlreadyVaccinated);
    }
    if target.is_file() {
        if let Ok(content) = fs::read_to_string(&target) {
            if is_legitimate_windows_setup_autorun(&content) {
                return Ok(VaccineStatus::SkippedWindowsSetup);
            }
        }
        return Err(
            "Kök dizinde mevcut bir autorun.inf dosyası var. Önce 'Tehdit Tara / Temizle' çalıştırın."
                .to_string(),
        );
    }

    fs::create_dir(&target).map_err(|e| format!("Autorun aşısı oluşturulamadı: {e}"))?;
    let attrs = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
    let _ = set_win_attributes(&target, attrs);
    Ok(VaccineStatus::Applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_windows_setup_autorun() {
        let win_setup = "[AutoRun.Amd64]\r\nopen=setup.exe\r\nicon=setup.exe,0\r\n";
        assert!(is_legitimate_windows_setup_autorun(win_setup));

        let worm = "[AutoRun]\r\nshellexecute=wscript.exe helper.vbs\r\n";
        assert!(!is_legitimate_windows_setup_autorun(worm));
    }

    #[test]
    fn protects_boot_and_system_folders() {
        assert!(is_protected_system_folder("EFI"));
        assert!(is_protected_system_folder("System Volume Information"));
        assert!(is_protected_system_folder("ventoy"));
        assert!(!is_protected_system_folder("Programlar"));
    }
}
