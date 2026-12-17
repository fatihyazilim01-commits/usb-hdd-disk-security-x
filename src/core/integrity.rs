use crate::config::manifests_dir_path;
use crate::core::types::{DriveInfo, DriveManifest, FileDigest, IntegrityReport};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const SKIP_DIRS: &[&str] = &[
    "system volume information",
    "$recycle.bin",
    "recycler",
    ".usbguard_x",
];

fn should_skip_rel(rel_lower: &str, self_exe_name_lower: Option<&str>) -> bool {
    if let Some(first_seg) = rel_lower.split('\\').next() {
        if SKIP_DIRS.iter().any(|&s| s == first_seg) {
            return true;
        }
    }
    if let Some(exe_name) = self_exe_name_lower {
        if rel_lower == exe_name {
            return true;
        }
    }
    false
}

fn hash_file_blake3(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("Dosya açılamadı ({}): {e}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Dosya okunamadı ({}): {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn walk_drive_files(
    root: &Path,
    dir: &Path,
    self_exe_name_lower: Option<&str>,
    out: &mut Vec<FileDigest>,
) -> Result<(), String> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry_res in entries {
        let Ok(entry) = entry_res else { continue };
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().to_string();
        let rel_lower = rel_str.to_ascii_lowercase();
        if should_skip_rel(&rel_lower, self_exe_name_lower) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            walk_drive_files(root, &path, self_exe_name_lower, out)?;
        } else if meta.is_file() {
            let blake3_hex = hash_file_blake3(&path)?;
            let modified_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            out.push(FileDigest {
                rel_path: rel_str,
                size: meta.len(),
                blake3_hex,
                modified_secs,
            });
        }
    }
    Ok(())
}

fn manifest_local_path(serial_hex: &str) -> std::path::PathBuf {
    manifests_dir_path().join(format!("{serial_hex}.json"))
}

pub fn has_saved_manifest(drive: &DriveInfo) -> bool {
    if manifest_local_path(&drive.serial_hex()).is_file() {
        return true;
    }
    Path::new(&drive.root_path)
        .join(".usbguard_x")
        .join("manifest.json")
        .is_file()
}

pub fn load_manifest(drive: &DriveInfo) -> Result<DriveManifest, String> {
    let local = manifest_local_path(&drive.serial_hex());
    let drive_copy = Path::new(&drive.root_path)
        .join(".usbguard_x")
        .join("manifest.json");
    let chosen = if local.is_file() {
        local
    } else if drive_copy.is_file() {
        drive_copy
    } else {
        return Err(
            "Bu disk için kayıtlı BLAKE3 bütünlük imzası bulunamadı. Önce 'İmza Al' çalıştırın."
                .to_string(),
        );
    };

    let raw = fs::read_to_string(&chosen)
        .map_err(|e| format!("İmza dosyası okunamadı ({}): {e}", chosen.display()))?;
    serde_json::from_str::<DriveManifest>(&raw)
        .map_err(|e| format!("İmza dosyası bozuk: {e}"))
}

pub fn create_and_save_manifest(drive: &DriveInfo) -> Result<DriveManifest, String> {
    let root = Path::new(&drive.root_path);
    let self_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()));

    let mut files = Vec::new();
    walk_drive_files(root, root, self_name.as_deref(), &mut files)?;
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    let created_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let manifest = DriveManifest {
        drive_label: drive.label.clone(),
        serial_hex: drive.serial_hex(),
        created_unix_secs,
        file_count: files.len(),
        total_bytes,
        files,
    };

    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| format!("Manifest JSON hatası: {e}"))?;

    let local_dir = manifests_dir_path();
    fs::create_dir_all(&local_dir)
        .map_err(|e| format!("Manifest klasörü oluşturulamadı: {e}"))?;
    fs::write(manifest_local_path(&drive.serial_hex()), &json)
        .map_err(|e| format!("Yerel manifest yazılamadı: {e}"))?;

    if !drive.volume_is_read_only {
        let guard_dir = root.join(".usbguard_x");
        if fs::create_dir_all(&guard_dir).is_ok() {
            let _ = fs::write(guard_dir.join("manifest.json"), &json);
        }
    }

    Ok(manifest)
}

pub fn verify_manifest(drive: &DriveInfo) -> Result<IntegrityReport, String> {
    let expected = load_manifest(drive)?;
    let root = Path::new(&drive.root_path);
    let self_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()));

    let mut current_files = Vec::new();
    walk_drive_files(root, root, self_name.as_deref(), &mut current_files)?;

    let mut expected_map: HashMap<String, FileDigest> = expected
        .files
        .into_iter()
        .map(|f| (f.rel_path.to_ascii_lowercase(), f))
        .collect();

    let mut clean_count = 0usize;
    let mut modified = Vec::new();
    let mut added = Vec::new();

    for cur in current_files {
        let key = cur.rel_path.to_ascii_lowercase();
        if let Some(exp) = expected_map.remove(&key) {
            if exp.blake3_hex == cur.blake3_hex && exp.size == cur.size {
                clean_count += 1;
            } else {
                modified.push(cur.rel_path);
            }
        } else {
            added.push(cur.rel_path);
        }
    }

    let mut missing: Vec<String> = expected_map.into_values().map(|f| f.rel_path).collect();
    modified.sort();
    added.sort();
    missing.sort();

    Ok(IntegrityReport {
        clean_count,
        modified,
        added,
        missing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_hash_is_deterministic() {
        let tmp = std::env::temp_dir().join(format!("usbguard_x_test_{}.bin", std::process::id()));
        fs::write(&tmp, b"USB HDD DISK SECURITY X TEST").unwrap();
        let h1 = hash_file_blake3(&tmp).unwrap();
        let h2 = hash_file_blake3(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
    }
}
