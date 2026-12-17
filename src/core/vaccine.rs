use crate::core::types::{
    CleanReport, QuarantineItem, ThreatFinding, ThreatKind, ThreatScanReport, VaccineStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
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

const SHELL_LNK_INDICATORS: &[&str] = &[
    "cmd.exe",
    "wscript",
    "cscript",
    "powershell",
    "pwsh",
    "rundll32",
    "mshta",
    "regsvr32",
    ".vbs",
    ".vbe",
    ".wsf",
    ".hta",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuarantineManifestEntry {
    quarantined_name: String,
    original_rel_path: String,
    original_name: String,
}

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

fn is_whitespace_or_invisible_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().all(|ch| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '\u{00A0}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{2800}'
                )
        })
}

/// Matches an ASCII lowercase indicator against raw bytes encoded either as ASCII or UTF-16LE.
pub fn bytes_contain_ascii_or_utf16le_ci(haystack: &[u8], needle_lower: &str) -> bool {
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || haystack.len() < nb.len() {
        return false;
    }

    // 1. Case-insensitive ASCII scan
    if haystack
        .windows(nb.len())
        .any(|w| w.iter().zip(nb.iter()).all(|(&h, &n)| h.to_ascii_lowercase() == n))
    {
        return true;
    }

    // 2. Case-insensitive UTF-16LE scan ([ch, 0x00] pairs)
    let u16_len = nb.len() * 2;
    if haystack.len() >= u16_len {
        for start in 0..=(haystack.len() - u16_len) {
            let mut matched = true;
            for (idx, &n) in nb.iter().enumerate() {
                let lo = haystack[start + idx * 2];
                let hi = haystack[start + idx * 2 + 1];
                if hi != 0 || lo.to_ascii_lowercase() != n {
                    matched = false;
                    break;
                }
            }
            if matched {
                return true;
            }
        }
    }

    false
}

fn lnk_has_shell_payload(lnk_bytes: &[u8]) -> bool {
    SHELL_LNK_INDICATORS
        .iter()
        .any(|ind| bytes_contain_ascii_or_utf16le_ci(lnk_bytes, ind))
}

fn push_unique_finding(
    seen_paths: &mut HashSet<String>,
    report: &mut ThreatScanReport,
    finding: ThreatFinding,
) {
    let key = finding.full_path.to_ascii_lowercase();
    if seen_paths.insert(key) {
        report.findings.push(finding);
    }
}

fn scan_directory_for_droppers(
    dir: &Path,
    seen_paths: &mut HashSet<String>,
    report: &mut ThreatScanReport,
) {
    let Ok(sub_entries) = fs::read_dir(dir) else {
        return;
    };
    for entry_res in sub_entries {
        let Ok(entry) = entry_res else { continue };
        let path = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().to_string();
        let attrs = meta.file_attributes();
        let is_hidden = (attrs & FILE_ATTRIBUTE_HIDDEN) != 0;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        if is_suspicious_script_ext(&ext) {
            push_unique_finding(
                seen_paths,
                report,
                ThreatFinding {
                    kind: ThreatKind::SuspiciousDropperFile,
                    name: file_name,
                    full_path: path.to_string_lossy().to_string(),
                    description: format!("Gizli solucan klasöründe şüpheli betik (.{ext})"),
                },
            );
        } else if ext == "lnk" {
            let content_bytes = fs::read(&path).unwrap_or_default();
            if lnk_has_shell_payload(&content_bytes) {
                push_unique_finding(
                    seen_paths,
                    report,
                    ThreatFinding {
                        kind: ThreatKind::SuspiciousDropperFile,
                        name: file_name,
                        full_path: path.to_string_lossy().to_string(),
                        description: "Gizli klasörde kabuk komutlu kısayol (.lnk)".to_string(),
                    },
                );
            }
        } else if ext == "exe" && is_hidden {
            push_unique_finding(
                seen_paths,
                report,
                ThreatFinding {
                    kind: ThreatKind::HiddenRootExecutable,
                    name: file_name,
                    full_path: path.to_string_lossy().to_string(),
                    description: "Gizli klasörde gizlenmiş çalıştırılabilir dosya (.exe)"
                        .to_string(),
                },
            );
        }
    }
}

pub fn scan_drive_threats(root_path: &str) -> Result<ThreatScanReport, String> {
    let root = Path::new(root_path);
    let entries = fs::read_dir(root)
        .map_err(|e| format!("Kök dizin taranamadı ({root_path}): {e}"))?;

    let mut report = ThreatScanReport::default();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut hidden_folder_names: HashSet<String> = HashSet::new();
    let mut hidden_only_folders: HashMap<String, (String, PathBuf)> = HashMap::new();
    let mut flagged_worm_dirs: Vec<PathBuf> = Vec::new();
    let mut root_lnk_candidates: Vec<(String, PathBuf)> = Vec::new();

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
            let protected = is_protected_system_folder(&file_name);
            if !protected && is_hidden && (is_system || is_whitespace_or_invisible_name(&file_name))
            {
                let desc = if is_whitespace_or_invisible_name(&file_name) {
                    "Görünmez/boşluk karakterli gizli solucan taşıyıcı klasör".to_string()
                } else {
                    "Gizli+Sistem özniteliği verilmiş klasör (klasik kısayol virüsü belirtisi)"
                        .to_string()
                };
                hidden_folder_names.insert(lower_name);
                flagged_worm_dirs.push(path.clone());
                push_unique_finding(
                    &mut seen_paths,
                    &mut report,
                    ThreatFinding {
                        kind: ThreatKind::HijackedHiddenFolder,
                        name: file_name,
                        full_path: path.to_string_lossy().to_string(),
                        description: desc,
                    },
                );
            } else if !protected && is_hidden {
                hidden_only_folders.insert(lower_name, (file_name, path));
            }
            continue;
        }

        if lower_name == "autorun.inf" {
            if let Ok(content) = fs::read_to_string(&path) {
                if is_legitimate_windows_setup_autorun(&content) {
                    report.legitimate_setup_autorun = true;
                } else {
                    push_unique_finding(
                        &mut seen_paths,
                        &mut report,
                        ThreatFinding {
                            kind: ThreatKind::SuspiciousAutorunFile,
                            name: file_name,
                            full_path: path.to_string_lossy().to_string(),
                            description: "Şüpheli autorun.inf dosyası tespit edildi".to_string(),
                        },
                    );
                }
            } else {
                push_unique_finding(
                    &mut seen_paths,
                    &mut report,
                    ThreatFinding {
                        kind: ThreatKind::SuspiciousAutorunFile,
                        name: file_name,
                        full_path: path.to_string_lossy().to_string(),
                        description: "Okunamayan/şüpheli autorun.inf dosyası tespit edildi"
                            .to_string(),
                    },
                );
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
            push_unique_finding(
                &mut seen_paths,
                &mut report,
                ThreatFinding {
                    kind: ThreatKind::SuspiciousDropperFile,
                    name: file_name,
                    full_path: path.to_string_lossy().to_string(),
                    description: format!("Kök dizinde şüpheli betik/dropper dosyası (.{ext})"),
                },
            );
            continue;
        }

        if ext == "exe" && is_hidden {
            push_unique_finding(
                &mut seen_paths,
                &mut report,
                ThreatFinding {
                    kind: ThreatKind::HiddenRootExecutable,
                    name: file_name,
                    full_path: path.to_string_lossy().to_string(),
                    description: "Kök dizinde gizlenmiş çalıştırılabilir dosya (.exe)"
                        .to_string(),
                },
            );
        }
    }

    for (stem, lnk_path) in root_lnk_candidates {
        let content_bytes = fs::read(&lnk_path).unwrap_or_default();
        let points_to_shell = lnk_has_shell_payload(&content_bytes);
        let matches_hidden_sys = hidden_folder_names.contains(&stem);
        let matched_hidden_only = hidden_only_folders.get(&stem).cloned();

        if let Some((folder_name, folder_path)) = matched_hidden_only {
            flagged_worm_dirs.push(folder_path.clone());
            push_unique_finding(
                &mut seen_paths,
                &mut report,
                ThreatFinding {
                    kind: ThreatKind::HijackedHiddenFolder,
                    name: folder_name,
                    full_path: folder_path.to_string_lossy().to_string(),
                    description:
                        "Eşleşen .lnk kısayoluna sahip gizli klasör (kısayol virüsü belirtisi)"
                            .to_string(),
                },
            );
            let name = lnk_path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| format!("{stem}.lnk"));
            push_unique_finding(
                &mut seen_paths,
                &mut report,
                ThreatFinding {
                    kind: ThreatKind::SuspiciousDropperFile,
                    name,
                    full_path: lnk_path.to_string_lossy().to_string(),
                    description: "Kısayol virüsü bağlantısı (.lnk)".to_string(),
                },
            );
            continue;
        }

        if matches_hidden_sys || points_to_shell {
            let name = lnk_path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| format!("{stem}.lnk"));
            push_unique_finding(
                &mut seen_paths,
                &mut report,
                ThreatFinding {
                    kind: ThreatKind::SuspiciousDropperFile,
                    name,
                    full_path: lnk_path.to_string_lossy().to_string(),
                    description: if points_to_shell && !matches_hidden_sys {
                        "UTF-16/ASCII kabuk komutu çalıştıran şüpheli kısayol (.lnk)".to_string()
                    } else {
                        "Kısayol virüsü bağlantısı (.lnk)".to_string()
                    },
                },
            );
        }
    }

    for worm_dir in flagged_worm_dirs {
        scan_directory_for_droppers(&worm_dir, &mut seen_paths, &mut report);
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

fn normalize_root_base(root_path: &str) -> PathBuf {
    let trimmed = root_path.trim_end_matches(['\\', '/']);
    let base = if trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else if root_path.is_empty() {
        ".".to_string()
    } else {
        root_path.to_string()
    };
    PathBuf::from(base)
}

fn quarantine_root_dir(root_path: &str) -> PathBuf {
    normalize_root_base(root_path)
        .join(".usbguard_x")
        .join("quarantine")
}

pub fn clean_drive_threats(
    root_path: &str,
    report: &ThreatScanReport,
) -> Result<CleanReport, String> {
    if report.findings.is_empty() {
        return Ok(CleanReport {
            unhidden_folders: 0,
            quarantined_files: 0,
            quarantine_dir: None,
            skipped_errors: Vec::new(),
        });
    }

    let root_base = normalize_root_base(root_path);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let q_dir = quarantine_root_dir(root_path).join(ts.to_string());

    let mut unhidden_folders = 0usize;
    let mut quarantined_files = 0usize;
    let mut used_quarantine = false;
    let mut skipped_errors: Vec<String> = Vec::new();
    let mut manifest_entries: Vec<QuarantineManifestEntry> = Vec::new();

    for (idx, finding) in report.findings.iter().enumerate() {
        let p = Path::new(&finding.full_path);
        if !p.exists() {
            continue;
        }
        match finding.kind {
            ThreatKind::HijackedHiddenFolder => {
                if let Err(e) = set_win_attributes(p, FILE_ATTRIBUTE_NORMAL) {
                    skipped_errors.push(format!("{}: {e}", finding.name));
                } else {
                    unhidden_folders += 1;
                }
            }
            ThreatKind::SuspiciousAutorunFile
            | ThreatKind::SuspiciousDropperFile
            | ThreatKind::HiddenRootExecutable => {
                if !used_quarantine {
                    if let Err(e) = fs::create_dir_all(&q_dir) {
                        return Err(format!("Karantina klasörü oluşturulamadı: {e}"));
                    }
                    used_quarantine = true;
                }
                let _ = set_win_attributes(p, FILE_ATTRIBUTE_NORMAL);
                let safe_name = finding
                    .name
                    .chars()
                    .map(|c| {
                        if matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                            '_'
                        } else {
                            c
                        }
                    })
                    .collect::<String>();
                let safe_name = if safe_name.trim().is_empty() {
                    format!("item_{idx}")
                } else {
                    safe_name
                };
                let mut dest_name = format!("{safe_name}.quarantined");
                if q_dir.join(&dest_name).exists() {
                    dest_name = format!("{idx}_{safe_name}.quarantined");
                }
                let dest = q_dir.join(&dest_name);
                match fs::rename(p, &dest) {
                    Ok(()) => {
                        let rel = p
                            .strip_prefix(&root_base)
                            .map(|rp| rp.to_string_lossy().to_string())
                            .unwrap_or_else(|_| finding.name.clone());
                        manifest_entries.push(QuarantineManifestEntry {
                            quarantined_name: dest_name,
                            original_rel_path: rel,
                            original_name: finding.name.clone(),
                        });
                        quarantined_files += 1;
                    }
                    Err(e) => {
                        skipped_errors.push(format!(
                            "{} taşınamadı (kilitli/kullanımda olabilir): {e}",
                            finding.name
                        ));
                    }
                }
            }
        }
    }

    if used_quarantine && !manifest_entries.is_empty() {
        if let Ok(json) = serde_json::to_string_pretty(&manifest_entries) {
            let _ = fs::write(q_dir.join("manifest.json"), json);
        }
    }

    if used_quarantine {
        let guard_dir = root_base.join(".usbguard_x");
        let _ = set_win_attributes(&guard_dir, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    }

    Ok(CleanReport {
        unhidden_folders,
        quarantined_files,
        quarantine_dir: if used_quarantine && quarantined_files > 0 {
            Some(q_dir.to_string_lossy().to_string())
        } else {
            None
        },
        skipped_errors,
    })
}

pub fn list_quarantined_items(root_path: &str) -> Vec<QuarantineItem> {
    let q_root = quarantine_root_dir(root_path);
    if !q_root.is_dir() {
        return Vec::new();
    }
    let root_base = normalize_root_base(root_path);
    let mut items = Vec::new();

    let Ok(batches) = fs::read_dir(&q_root) else {
        return items;
    };
    for batch_res in batches {
        let Ok(batch_entry) = batch_res else { continue };
        let batch_path = batch_entry.path();
        if !batch_path.is_dir() {
            continue;
        }
        let batch_ts = batch_entry
            .file_name()
            .to_string_lossy()
            .parse::<u64>()
            .unwrap_or(0);

        let manifest_path = batch_path.join("manifest.json");
        if let Some(entries) = fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<QuarantineManifestEntry>>(&raw).ok())
        {
            for entry in entries {
                let qp = batch_path.join(&entry.quarantined_name);
                if qp.is_file() {
                    items.push(QuarantineItem {
                        quarantined_path: qp.to_string_lossy().to_string(),
                        original_path: root_base
                            .join(&entry.original_rel_path)
                            .to_string_lossy()
                            .to_string(),
                        original_name: entry.original_name,
                        batch_ts,
                    });
                }
            }
            continue;
        }

        // Legacy fallback when manifest.json does not exist
        let Ok(files) = fs::read_dir(&batch_path) else {
            continue;
        };
        for file_res in files {
            let Ok(file_entry) = file_res else { continue };
            let fp = file_entry.path();
            if !fp.is_file() {
                continue;
            }
            let fname = file_entry.file_name().to_string_lossy().to_string();
            if fname.eq_ignore_ascii_case("manifest.json") {
                continue;
            }
            let orig_name = fname
                .strip_suffix(".quarantined")
                .unwrap_or(&fname)
                .to_string();
            items.push(QuarantineItem {
                quarantined_path: fp.to_string_lossy().to_string(),
                original_path: root_base.join(&orig_name).to_string_lossy().to_string(),
                original_name: orig_name,
                batch_ts,
            });
        }
    }

    items.sort_by(|a, b| b.batch_ts.cmp(&a.batch_ts).then_with(|| a.original_name.cmp(&b.original_name)));
    items
}

fn cleanup_empty_quarantine_dirs(q_root: &Path) {
    if let Ok(batches) = fs::read_dir(q_root) {
        for batch_res in batches {
            let Ok(batch_entry) = batch_res else { continue };
            let bp = batch_entry.path();
            if !bp.is_dir() {
                continue;
            }
            let has_payload = fs::read_dir(&bp)
                .ok()
                .map(|mut rd| {
                    rd.any(|e| {
                        e.ok()
                            .map(|item| {
                                !item
                                    .file_name()
                                    .to_string_lossy()
                                    .eq_ignore_ascii_case("manifest.json")
                            })
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false);
            if !has_payload {
                let _ = fs::remove_file(bp.join("manifest.json"));
                let _ = fs::remove_dir(&bp);
            }
        }
    }
    let _ = fs::remove_dir(q_root);
}

pub fn restore_all_quarantined(root_path: &str) -> Result<usize, String> {
    let items = list_quarantined_items(root_path);
    if items.is_empty() {
        return Ok(0);
    }

    let mut restored = 0usize;
    let mut errors = Vec::new();
    for item in items {
        let src = Path::new(&item.quarantined_path);
        if !src.exists() {
            continue;
        }
        let mut dest = PathBuf::from(&item.original_path);
        if dest.exists() {
            dest = PathBuf::from(format!("{}.restored", item.original_path));
        }
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = set_win_attributes(src, FILE_ATTRIBUTE_NORMAL);
        match fs::rename(src, &dest) {
            Ok(()) => restored += 1,
            Err(e) => errors.push(format!("{}: {e}", item.original_name)),
        }
    }

    cleanup_empty_quarantine_dirs(&quarantine_root_dir(root_path));
    if !errors.is_empty() && restored == 0 {
        return Err(format!("Dosyalar geri yüklenemedi: {}", errors.join("; ")));
    }
    Ok(restored)
}

pub fn purge_all_quarantined(root_path: &str) -> Result<usize, String> {
    let items = list_quarantined_items(root_path);
    if items.is_empty() {
        cleanup_empty_quarantine_dirs(&quarantine_root_dir(root_path));
        return Ok(0);
    }

    let mut deleted = 0usize;
    let mut errors = Vec::new();
    for item in items {
        let src = Path::new(&item.quarantined_path);
        if !src.exists() {
            continue;
        }
        let _ = set_win_attributes(src, FILE_ATTRIBUTE_NORMAL);
        match fs::remove_file(src) {
            Ok(()) => deleted += 1,
            Err(e) => errors.push(format!("{}: {e}", item.original_name)),
        }
    }

    cleanup_empty_quarantine_dirs(&quarantine_root_dir(root_path));
    if !errors.is_empty() && deleted == 0 {
        return Err(format!("Karantina dosyaları silinemedi: {}", errors.join("; ")));
    }
    Ok(deleted)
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
            "Kök dizinde mevcut bir autorun.inf dosyası var. Önce 'Kısayol & Autorun Tara / Temizle' çalıştırın."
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

    fn unique_temp_root(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "usbguard_vaccine_{tag}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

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

    #[test]
    fn detects_utf16le_lnk_and_whitespace_hidden_worm() {
        let tmp = unique_temp_root("utf16");
        fs::create_dir_all(&tmp).expect("create root");

        // 1. UTF-16LE encoded .lnk payload calling powershell.exe
        let mut utf16_bytes: Vec<u8> = b"L\x00\x00\x00MOCK_LNK".to_vec();
        for ch in "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.exe -w hidden"
            .encode_utf16()
        {
            utf16_bytes.extend_from_slice(&ch.to_le_bytes());
        }
        fs::write(tmp.join("Belgelerim.lnk"), &utf16_bytes).expect("write utf16 lnk");

        // 2. Hidden-only folder paired with matching stem .lnk (without SYSTEM bit)
        let hijacked_dir = tmp.join("Belgelerim");
        fs::create_dir_all(&hijacked_dir).expect("create hidden dir");
        set_win_attributes(&hijacked_dir, FILE_ATTRIBUTE_HIDDEN).expect("hide dir");

        // 3. Root .vbs dropper inside whitespace worm container
        let worm_dir = tmp.join("\u{00A0}");
        fs::create_dir_all(&worm_dir).expect("create nbsp dir");
        set_win_attributes(&worm_dir, FILE_ATTRIBUTE_HIDDEN).expect("hide nbsp dir");
        fs::write(worm_dir.join("helper.vbs"), "WScript.Quit").expect("write vbs");

        let root_str = tmp.to_string_lossy().to_string();
        let report = scan_drive_threats(&root_str).expect("scan succeeds");

        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ThreatKind::SuspiciousDropperFile && f.name == "Belgelerim.lnk")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ThreatKind::HijackedHiddenFolder && f.name == "Belgelerim")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ThreatKind::HijackedHiddenFolder && f.name == "\u{00A0}")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == ThreatKind::SuspiciousDropperFile && f.name == "helper.vbs")
        );

        let _ = set_win_attributes(&hijacked_dir, FILE_ATTRIBUTE_NORMAL);
        let _ = set_win_attributes(&worm_dir, FILE_ATTRIBUTE_NORMAL);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn quarantine_clean_restore_and_purge_preserves_pin_file() {
        let tmp = unique_temp_root("quarantine");
        let guard_dir = tmp.join(".usbguard_x");
        fs::create_dir_all(&guard_dir).expect("create guard dir");
        let pin_file = guard_dir.join("pin.json");
        fs::write(&pin_file, "{\"version\":1}").expect("write pin file");

        let hidden_docs = tmp.join("Fotograflar");
        fs::create_dir_all(&hidden_docs).expect("create docs");
        set_win_attributes(&hidden_docs, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)
            .expect("hide+sys docs");

        let worm_vbs = tmp.join("update.vbs");
        fs::write(&worm_vbs, "CreateObject(\"WScript.Shell\")").expect("write worm");

        let root_str = tmp.to_string_lossy().to_string();
        let report = scan_drive_threats(&root_str).expect("scan");
        let clean = clean_drive_threats(&root_str, &report).expect("clean");
        assert_eq!(clean.unhidden_folders, 1);
        assert_eq!(clean.quarantined_files, 1);
        assert!(!worm_vbs.exists());
        assert!(pin_file.exists());

        let items = list_quarantined_items(&root_str);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].original_name, "update.vbs");

        let restored = restore_all_quarantined(&root_str).expect("restore");
        assert_eq!(restored, 1);
        assert!(worm_vbs.exists());
        assert!(list_quarantined_items(&root_str).is_empty());
        assert!(pin_file.exists());

        // Re-quarantine then permanently purge
        let report2 = scan_drive_threats(&root_str).expect("rescan");
        let clean2 = clean_drive_threats(&root_str, &report2).expect("reclean");
        assert_eq!(clean2.quarantined_files, 1);

        let purged = purge_all_quarantined(&root_str).expect("purge");
        assert_eq!(purged, 1);
        assert!(list_quarantined_items(&root_str).is_empty());
        assert!(pin_file.exists());

        let _ = set_win_attributes(&guard_dir, FILE_ATTRIBUTE_NORMAL);
        let _ = fs::remove_dir_all(&tmp);
    }
}
