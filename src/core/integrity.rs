use crate::config::manifests_dir_path;
use crate::core::types::{DriveInfo, DriveManifest, FileDigest, IntegrityReport};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SKIP_DIRS: &[&str] = &[
    "system volume information",
    "$recycle.bin",
    "recycler",
    ".usbguard_x",
];

const HASH_BUFFER_BYTES: usize = 1024 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(80);
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityPhase {
    Indexing,
    Hashing,
    Saving,
}

#[derive(Debug, Clone)]
pub struct IntegrityProgress {
    pub phase: IntegrityPhase,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub skipped_count: usize,
    pub current_rel_path: String,
}

#[derive(Debug, Clone)]
pub struct SnapshotOutcome {
    pub manifest: DriveManifest,
    pub skipped_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityError {
    Cancelled,
    Message(String),
}

impl fmt::Display for IntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntegrityError::Cancelled => write!(f, "İşlem kullanıcı tarafından iptal edildi."),
            IntegrityError::Message(msg) => write!(f, "{msg}"),
        }
    }
}

#[derive(Debug, Clone)]
struct PendingFile {
    full_path: PathBuf,
    rel_path: String,
    size: u64,
    modified_secs: u64,
}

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

fn is_reparse_or_symlink(entry: &fs::DirEntry, meta: &fs::Metadata) -> bool {
    if let Ok(ft) = entry.file_type() {
        if ft.is_symlink() {
            return true;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    #[cfg(not(windows))]
    let _ = meta;
    false
}

struct WalkStats {
    total_bytes: u64,
    last_emit: Instant,
}

fn walk_collect_entries<F>(
    root: &Path,
    dir: &Path,
    self_exe_name_lower: Option<&str>,
    cancel: &AtomicBool,
    out: &mut Vec<PendingFile>,
    stats: &mut WalkStats,
    on_progress: &mut F,
) -> Result<(), IntegrityError>
where
    F: FnMut(IntegrityProgress),
{
    if cancel.load(Ordering::Relaxed) {
        return Err(IntegrityError::Cancelled);
    }

    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry_res in entries {
        if cancel.load(Ordering::Relaxed) {
            return Err(IntegrityError::Cancelled);
        }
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
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_or_symlink(&entry, &meta) {
            continue;
        }
        if meta.is_dir() {
            walk_collect_entries(
                root,
                &path,
                self_exe_name_lower,
                cancel,
                out,
                stats,
                on_progress,
            )?;
        } else if meta.is_file() {
            let size = meta.len();
            let modified_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            stats.total_bytes = stats.total_bytes.saturating_add(size);
            out.push(PendingFile {
                full_path: path,
                rel_path: rel_str.clone(),
                size,
                modified_secs,
            });
            if stats.last_emit.elapsed() >= PROGRESS_INTERVAL {
                stats.last_emit = Instant::now();
                on_progress(IntegrityProgress {
                    phase: IntegrityPhase::Indexing,
                    files_done: 0,
                    files_total: out.len(),
                    bytes_done: 0,
                    bytes_total: stats.total_bytes,
                    skipped_count: 0,
                    current_rel_path: rel_str,
                });
            }
        }
    }
    Ok(())
}

fn collect_drive_entries<F>(
    root: &Path,
    self_exe_name_lower: Option<&str>,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<(Vec<PendingFile>, u64), IntegrityError>
where
    F: FnMut(IntegrityProgress),
{
    let mut out = Vec::new();
    let mut stats = WalkStats {
        total_bytes: 0,
        last_emit: Instant::now() - PROGRESS_INTERVAL,
    };
    on_progress(IntegrityProgress {
        phase: IntegrityPhase::Indexing,
        files_done: 0,
        files_total: 0,
        bytes_done: 0,
        bytes_total: 0,
        skipped_count: 0,
        current_rel_path: String::new(),
    });
    walk_collect_entries(
        root,
        root,
        self_exe_name_lower,
        cancel,
        &mut out,
        &mut stats,
        on_progress,
    )?;
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    on_progress(IntegrityProgress {
        phase: IntegrityPhase::Indexing,
        files_done: 0,
        files_total: out.len(),
        bytes_done: 0,
        bytes_total: stats.total_bytes,
        skipped_count: 0,
        current_rel_path: String::new(),
    });
    Ok((out, stats.total_bytes))
}

fn hash_file_stream<F>(
    item: &PendingFile,
    buf: &mut [u8],
    cancel: &AtomicBool,
    on_chunk: &mut F,
) -> Result<String, IntegrityError>
where
    F: FnMut(u64),
{
    let mut file = File::open(&item.full_path).map_err(|e| {
        IntegrityError::Message(format!("Dosya açılamadı ({}): {e}", item.rel_path))
    })?;
    let mut hasher = blake3::Hasher::new();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(IntegrityError::Cancelled);
        }
        let n = file.read(buf).map_err(|e| {
            IntegrityError::Message(format!("Dosya okunamadı ({}): {e}", item.rel_path))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        on_chunk(n as u64);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn hash_entries_with_progress<F>(
    entries: &[PendingFile],
    initial_total_bytes: u64,
    cancel: &AtomicBool,
    on_progress: &mut F,
) -> Result<(Vec<FileDigest>, Vec<String>), IntegrityError>
where
    F: FnMut(IntegrityProgress),
{
    let files_total = entries.len();
    let mut bytes_total = initial_total_bytes;
    let mut bytes_done = 0u64;
    let mut files_done = 0usize;
    let mut digests = Vec::with_capacity(files_total);
    let mut skipped_files = Vec::new();
    let mut buf = vec![0u8; HASH_BUFFER_BYTES];
    let mut last_emit = Instant::now() - PROGRESS_INTERVAL;

    for item in entries {
        if cancel.load(Ordering::Relaxed) {
            return Err(IntegrityError::Cancelled);
        }

        if last_emit.elapsed() >= PROGRESS_INTERVAL {
            last_emit = Instant::now();
            on_progress(IntegrityProgress {
                phase: IntegrityPhase::Hashing,
                files_done,
                files_total,
                bytes_done,
                bytes_total: bytes_total.max(bytes_done),
                skipped_count: skipped_files.len(),
                current_rel_path: item.rel_path.clone(),
            });
        }

        let mut file_read = 0u64;
        let hash_res = hash_file_stream(item, &mut buf, cancel, &mut |chunk_bytes| {
            file_read = file_read.saturating_add(chunk_bytes);
            bytes_done = bytes_done.saturating_add(chunk_bytes);
            if bytes_done > bytes_total {
                bytes_total = bytes_done;
            }
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                last_emit = Instant::now();
                on_progress(IntegrityProgress {
                    phase: IntegrityPhase::Hashing,
                    files_done,
                    files_total,
                    bytes_done,
                    bytes_total,
                    skipped_count: skipped_files.len(),
                    current_rel_path: item.rel_path.clone(),
                });
            }
        });

        match hash_res {
            Ok(blake3_hex) => {
                // If a file shrank between indexing and hashing, keep byte progress consistent.
                if file_read < item.size {
                    bytes_done = bytes_done.saturating_add(item.size - file_read);
                    if bytes_done > bytes_total {
                        bytes_total = bytes_done;
                    }
                }
                digests.push(FileDigest {
                    rel_path: item.rel_path.clone(),
                    size: file_read,
                    blake3_hex,
                    modified_secs: item.modified_secs,
                });
            }
            Err(IntegrityError::Cancelled) => return Err(IntegrityError::Cancelled),
            Err(IntegrityError::Message(err)) => {
                if file_read < item.size {
                    bytes_done = bytes_done.saturating_add(item.size - file_read);
                    if bytes_done > bytes_total {
                        bytes_total = bytes_done;
                    }
                }
                skipped_files.push(format!("{} ({})", item.rel_path, err));
            }
        }

        files_done += 1;
    }

    on_progress(IntegrityProgress {
        phase: IntegrityPhase::Hashing,
        files_done,
        files_total,
        bytes_done,
        bytes_total: bytes_total.max(bytes_done),
        skipped_count: skipped_files.len(),
        current_rel_path: String::new(),
    });

    Ok((digests, skipped_files))
}

#[cfg(test)]
fn hash_file_blake3(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("Dosya açılamadı ({}): {e}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; HASH_BUFFER_BYTES];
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

fn manifest_local_path(serial_hex: &str) -> PathBuf {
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

pub fn create_and_save_manifest_with_progress<F>(
    drive: &DriveInfo,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<SnapshotOutcome, IntegrityError>
where
    F: FnMut(IntegrityProgress),
{
    let root = Path::new(&drive.root_path);
    let self_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()));

    let (entries, total_bytes_est) =
        collect_drive_entries(root, self_name.as_deref(), cancel, &mut on_progress)?;
    let (files, skipped_files) =
        hash_entries_with_progress(&entries, total_bytes_est, cancel, &mut on_progress)?;

    if cancel.load(Ordering::Relaxed) {
        return Err(IntegrityError::Cancelled);
    }

    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    let file_count = files.len();
    on_progress(IntegrityProgress {
        phase: IntegrityPhase::Saving,
        files_done: file_count,
        files_total: entries.len(),
        bytes_done: total_bytes,
        bytes_total: total_bytes,
        skipped_count: skipped_files.len(),
        current_rel_path: String::new(),
    });

    let created_unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let manifest = DriveManifest {
        drive_label: drive.label.clone(),
        serial_hex: drive.serial_hex(),
        created_unix_secs,
        file_count,
        total_bytes,
        files,
    };

    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| IntegrityError::Message(format!("Manifest JSON hatası: {e}")))?;

    let local_dir = manifests_dir_path();
    fs::create_dir_all(&local_dir).map_err(|e| {
        IntegrityError::Message(format!("Manifest klasörü oluşturulamadı: {e}"))
    })?;
    fs::write(manifest_local_path(&drive.serial_hex()), &json)
        .map_err(|e| IntegrityError::Message(format!("Yerel manifest yazılamadı: {e}")))?;

    if !drive.volume_is_read_only {
        let guard_dir = root.join(".usbguard_x");
        if fs::create_dir_all(&guard_dir).is_ok() {
            let _ = fs::write(guard_dir.join("manifest.json"), &json);
        }
    }

    Ok(SnapshotOutcome {
        manifest,
        skipped_files,
    })
}

pub fn verify_manifest_with_progress<F>(
    drive: &DriveInfo,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<IntegrityReport, IntegrityError>
where
    F: FnMut(IntegrityProgress),
{
    let expected = load_manifest(drive).map_err(IntegrityError::Message)?;
    let root = Path::new(&drive.root_path);
    let self_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()));

    let (entries, total_bytes_est) =
        collect_drive_entries(root, self_name.as_deref(), cancel, &mut on_progress)?;
    let (current_files, skipped_files) =
        hash_entries_with_progress(&entries, total_bytes_est, cancel, &mut on_progress)?;

    let mut expected_map: HashMap<String, FileDigest> = expected
        .files
        .into_iter()
        .map(|f| (f.rel_path.to_ascii_lowercase(), f))
        .collect();

    // Remove skipped files from expected_map so unreadable files are reported under skipped_files, not missing.
    let mut skipped_keys: HashSet<String> = HashSet::new();
    for s in &skipped_files {
        if let Some(rel) = s.split(" (").next() {
            let key = rel.to_ascii_lowercase();
            skipped_keys.insert(key.clone());
            expected_map.remove(&key);
        }
    }

    let mut clean_count = 0usize;
    let mut modified = Vec::new();
    let mut added = Vec::new();

    for cur in current_files {
        let key = cur.rel_path.to_ascii_lowercase();
        if skipped_keys.contains(&key) {
            continue;
        }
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
        skipped_files,
    })
}

pub fn create_and_save_manifest(drive: &DriveInfo) -> Result<DriveManifest, String> {
    let cancel = AtomicBool::new(false);
    create_and_save_manifest_with_progress(drive, &cancel, |_| {})
        .map(|o| o.manifest)
        .map_err(|e| e.to_string())
}

pub fn verify_manifest(drive: &DriveInfo) -> Result<IntegrityReport, String> {
    let cancel = AtomicBool::new(false);
    verify_manifest_with_progress(drive, &cancel, |_| {}).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "usbguard_x_{}_{}_{}",
            name,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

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

    #[test]
    fn integrity_two_pass_progress_and_verify_roundtrip() {
        let dir = make_temp_dir("progress_roundtrip");
        let sub = dir.join("Tools");
        let skipped = dir.join(".usbguard_x");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&skipped).unwrap();
        fs::write(dir.join("readme.txt"), b"hello world").unwrap();
        fs::write(sub.join("setup.bin"), vec![0x5Au8; 16384]).unwrap();
        fs::write(skipped.join("manifest.json"), b"{}").unwrap();

        let cancel = AtomicBool::new(false);
        let mut events = Vec::new();
        let (entries, total_bytes) =
            collect_drive_entries(&dir, None, &cancel, &mut |p| events.push(p)).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(total_bytes, 11 + 16384);

        let (digests, skipped_files) =
            hash_entries_with_progress(&entries, total_bytes, &cancel, &mut |p| events.push(p))
                .unwrap();
        assert_eq!(digests.len(), 2);
        assert!(skipped_files.is_empty());
        assert!(events.iter().any(|e| e.phase == IntegrityPhase::Indexing));
        let last_hash = events
            .iter()
            .rev()
            .find(|e| e.phase == IntegrityPhase::Hashing)
            .unwrap();
        assert_eq!(last_hash.files_done, 2);
        assert_eq!(last_hash.files_total, 2);
        assert_eq!(last_hash.bytes_done, total_bytes);
        assert_eq!(last_hash.bytes_total, total_bytes);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn integrity_respects_cancel_flag() {
        let dir = make_temp_dir("cancel_flag");
        fs::write(dir.join("a.bin"), b"123456").unwrap();

        let cancel = AtomicBool::new(true);
        let res = collect_drive_entries(&dir, None, &cancel, &mut |_| {});
        assert_eq!(res.unwrap_err(), IntegrityError::Cancelled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn integrity_skips_unreadable_file_without_aborting() {
        let dir = make_temp_dir("skip_unreadable");
        let good_path = dir.join("good.txt");
        fs::write(&good_path, b"good data").unwrap();

        let entries = vec![
            PendingFile {
                full_path: dir.join("missing_locked.bin"),
                rel_path: "missing_locked.bin".to_string(),
                size: 512,
                modified_secs: 0,
            },
            PendingFile {
                full_path: good_path,
                rel_path: "good.txt".to_string(),
                size: 9,
                modified_secs: 0,
            },
        ];

        let cancel = AtomicBool::new(false);
        let mut last = None;
        let (digests, skipped) =
            hash_entries_with_progress(&entries, 521, &cancel, &mut |p| last = Some(p)).unwrap();

        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].rel_path, "good.txt");
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].starts_with("missing_locked.bin ("));
        let last = last.unwrap();
        assert_eq!(last.files_done, 2);
        assert_eq!(last.bytes_done, 521);
        assert_eq!(last.skipped_count, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
