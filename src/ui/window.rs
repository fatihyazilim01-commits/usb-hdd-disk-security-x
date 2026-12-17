use crate::config::{load_settings, save_settings, AppSettings, APP_NAME, APP_VERSION};
use crate::core::disk::{
    enumerate_drives_with_scope, set_drive_protection, set_whole_disk_protection,
};
use crate::core::integrity::{create_and_save_manifest, verify_manifest};
use crate::core::pin::{generate_salt_hex, hash_pin, verify_pin};
use crate::core::safety::{
    classify_protection_mode, collect_sibling_lockable_drives, select_preferred_drive_index,
};
use crate::core::types::{
    BootMediaKind, DriveInfo, DriveScanResult, ExecutionScope, PartitionStyle, ProtectionMode,
    ReleaseInfo, ThreatScanReport, UpdateCheckResult, VaccineStatus,
};
use crate::core::updater::{
    check_latest_release, download_and_apply_update_with_progress, progress_ratio, UpdateProgress,
};
use crate::core::vaccine::{apply_autorun_vaccine, clean_drive_threats, scan_drive_threats};
use crate::ui::dialogs::{ask_yes_no, prompt_single_input, prompt_two_inputs, show_warn};
use crate::ui::graphics::{GdiplusGuard, GpCanvas};
use crate::ui::theme::{self, scale, scalef};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    EndPaint, GetDC, GetDeviceCaps, InvalidateRect, ReleaseDC, SelectObject, LOGPIXELSX,
    PAINTSTRUCT, SRCCOPY,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, LoadCursorW, LoadImageW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SetProcessDPIAware, SetWindowLongPtrW, ShowWindow, TranslateMessage,
    CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, HICON, IDC_ARROW, IDC_HAND, IMAGE_ICON, LR_DEFAULTSIZE,
    LR_SHARED, MINMAXINFO, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WM_APP, WM_CREATE, WM_DESTROY,
    WM_DEVICECHANGE, WM_DPICHANGED, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_LBUTTONDOWN,
    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_PAINT, WM_SIZE, WNDCLASSEXW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_APP_WORKER_DONE: u32 = WM_APP + 10;
const DBT_DEVICEARRIVAL_EVT: usize = 0x8000;
const DBT_DEVICEREMOVECOMPLETE_EVT: usize = 0x8004;
const DBT_DEVNODES_CHANGED_EVT: usize = 0x0007;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionId {
    Refresh,
    PinSettings,
    CheckUpdates,
    ToggleProtect,
    ToggleWholeDiskProtect,
    ToggleNtfsAcl,
    SnapshotManifest,
    VerifyManifest,
    ScanThreats,
    CleanThreats,
    ApplyVaccine,
    RetryMandatoryUpdate,
    ExitApp,
    SelectDrive(usize),
}

#[derive(Clone)]
struct HitBox {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    action: ActionId,
    enabled: bool,
}

impl HitBox {
    fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px <= (self.x + self.w) && py >= self.y && py <= (self.y + self.h)
    }
}

#[derive(Clone, Copy)]
enum LogTone {
    Info,
    Success,
    Warn,
    Error,
}

struct LogEntry {
    tone: LogTone,
    text: String,
}

struct MandatoryUpdateState {
    release: ReleaseInfo,
    stage_text: String,
    downloaded: u64,
    total: Option<u64>,
    failed_error: Option<String>,
}

enum WorkerEvent {
    DrivesRefreshed(DriveScanResult),
    ProtectionFinished(Result<String, String>),
    SnapshotFinished(Result<String, String>),
    VerifyFinished(Result<String, String>),
    ScanFinished {
        letter: char,
        result: Result<ThreatScanReport, String>,
    },
    CleanFinished(Result<String, String>),
    VaccineFinished(Result<VaccineStatus, String>),
    UpdateChecked {
        silent_startup: bool,
        result: Result<UpdateCheckResult, String>,
    },
    UpdateProgress(UpdateProgress),
    UpdateApplied(Result<(), String>),
}

struct AppState {
    hwnd: HWND,
    dpi: u32,
    client_w: i32,
    client_h: i32,
    settings: AppSettings,
    scope: ExecutionScope,
    drives: Vec<DriveInfo>,
    selected_idx: usize,
    user_selected_drive: bool,
    scroll_offset: usize,
    busy: bool,
    busy_label: String,
    last_scan: Option<(char, ThreatScanReport)>,
    logs: VecDeque<LogEntry>,
    hitboxes: Vec<HitBox>,
    hovered_action: Option<ActionId>,
    tracking_mouse: bool,
    big_icon: HICON,
    mandatory_update: Option<MandatoryUpdateState>,
}

impl AppState {
    fn push_log(&mut self, tone: LogTone, msg: impl Into<String>) {
        if self.logs.len() >= 10 {
            self.logs.pop_front();
        }
        self.logs.push_back(LogEntry {
            tone,
            text: msg.into(),
        });
    }

    fn selected_drive(&self) -> Option<&DriveInfo> {
        self.drives.get(self.selected_idx)
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.1} TB", b / TB)
    } else if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else {
        format!("{:.0} KB", b / KB)
    }
}

/// Enables Per-Monitor DPI awareness dynamically on Win8.1/10/11 while remaining 100% compatible with Windows 7.
fn enable_dpi_awareness_compat() {
    unsafe {
        let user32_name = to_wide_null("user32.dll");
        let user32 = GetModuleHandleW(user32_name.as_ptr());
        if user32 != 0 {
            let fn_name = b"SetProcessDpiAwarenessContext\0";
            if let Some(proc) = GetProcAddress(user32, fn_name.as_ptr()) {
                type SetCtxFn = unsafe extern "system" fn(isize) -> i32;
                let f: SetCtxFn = std::mem::transmute(proc);
                if f(-4isize) != 0 {
                    return;
                }
            }
        }
        SetProcessDPIAware();
    }
}

/// Queries window DPI dynamically on Win10+, falling back to GDI `LOGPIXELSX` on Windows 7/8.
fn query_dpi_compat(hwnd: HWND) -> u32 {
    unsafe {
        let user32_name = to_wide_null("user32.dll");
        let user32 = GetModuleHandleW(user32_name.as_ptr());
        if user32 != 0 && hwnd != 0 {
            let fn_name = b"GetDpiForWindow\0";
            if let Some(proc) = GetProcAddress(user32, fn_name.as_ptr()) {
                type GetDpiFn = unsafe extern "system" fn(HWND) -> u32;
                let f: GetDpiFn = std::mem::transmute(proc);
                let dpi = f(hwnd);
                if dpi >= 96 {
                    return dpi;
                }
            }
        }
        let hdc = GetDC(hwnd);
        let dpi = if hdc != 0 {
            let d = GetDeviceCaps(hdc, LOGPIXELSX as i32);
            ReleaseDC(hwnd, hdc);
            d as u32
        } else {
            96
        };
        if dpi < 96 { 96 } else { dpi }
    }
}

/// Requests dark title bar on Windows 10/11 via dynamic `GetProcAddress`; safely ignored on Windows 7/8.
fn enable_dark_titlebar_compat(hwnd: HWND) {
    unsafe {
        let dwm_name = to_wide_null("dwmapi.dll");
        let dwm = LoadLibraryW(dwm_name.as_ptr());
        if dwm == 0 {
            return;
        }
        let fn_name = b"DwmSetWindowAttribute\0";
        if let Some(proc) = GetProcAddress(dwm, fn_name.as_ptr()) {
            type DwmSetFn = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
            let f: DwmSetFn = std::mem::transmute(proc);
            let enabled: i32 = 1;
            let _ = f(hwnd, 20, &enabled as *const i32 as *const c_void, 4);
            let _ = f(hwnd, 19, &enabled as *const i32 as *const c_void, 4);
        }
    }
}

fn post_worker_event(hwnd: HWND, ev: WorkerEvent) {
    let boxed = Box::new(ev);
    let ptr = Box::into_raw(boxed) as isize;
    unsafe {
        if PostMessageW(hwnd, WM_APP_WORKER_DONE, 0, ptr) == 0 {
            let _ = Box::from_raw(ptr as *mut WorkerEvent);
        }
    }
}

fn trigger_refresh(state: &mut AppState) {
    if state.busy || state.mandatory_update.is_some() {
        return;
    }
    state.busy = true;
    state.busy_label = "USB / HDD diskler taranıyor...".to_string();
    let hwnd = state.hwnd;
    unsafe {
        InvalidateRect(hwnd, null(), 0);
    }
    std::thread::spawn(move || {
        let res = enumerate_drives_with_scope();
        post_worker_event(hwnd, WorkerEvent::DrivesRefreshed(res));
    });
}

fn trigger_update_check(state: &mut AppState, silent_startup: bool) {
    if !state.settings.is_github_configured() {
        return;
    }
    let owner = state.settings.github_owner.clone();
    let repo = state.settings.github_repo.clone();
    let hwnd = state.hwnd;
    if !silent_startup {
        state.busy = true;
        state.busy_label = "Güncelleme kontrol ediliyor...".to_string();
        unsafe { InvalidateRect(hwnd, null(), 0) };
    }
    std::thread::spawn(move || {
        let res = check_latest_release(&owner, &repo, APP_VERSION);
        post_worker_event(
            hwnd,
            WorkerEvent::UpdateChecked {
                silent_startup,
                result: res,
            },
        );
    });
}

fn start_mandatory_update(state: &mut AppState, rel: ReleaseInfo) {
    state.busy = false;
    state.busy_label.clear();
    state.mandatory_update = Some(MandatoryUpdateState {
        release: rel.clone(),
        stage_text: format!("v{} indiriliyor...", rel.version),
        downloaded: 0,
        total: None,
        failed_error: None,
    });
    let hwnd = state.hwnd;
    unsafe { InvalidateRect(hwnd, null(), 0) };

    std::thread::spawn(move || {
        let res = download_and_apply_update_with_progress(&rel, |prog| {
            post_worker_event(hwnd, WorkerEvent::UpdateProgress(prog));
        });
        post_worker_event(hwnd, WorkerEvent::UpdateApplied(res));
    });
}

fn verify_pin_if_configured(state: &AppState) -> bool {
    if !state.settings.has_pin() {
        return true;
    }
    let Some(salt) = state.settings.pin_salt_hex.as_deref() else {
        return true;
    };
    let Some(expected) = state.settings.pin_hash_hex.as_deref() else {
        return true;
    };
    let Some(entered) = prompt_single_input(
        state.hwnd,
        "Yönetici PIN — USB HDD DISK SECURITY X",
        "Kilidi açmak için Yönetici PIN kodunu girin:",
        "",
        true,
    ) else {
        return false;
    };
    if verify_pin(&entered, salt, expected) {
        true
    } else {
        show_warn(
            state.hwnd,
            "Hatalı PIN",
            "Girdiğiniz PIN kodu yanlış. Koruma kaldırılmadı.",
        );
        false
    }
}

fn handle_action(state: &mut AppState, action: ActionId) {
    if state.mandatory_update.is_some() {
        match action {
            ActionId::RetryMandatoryUpdate => {
                if let Some(rel) = state.mandatory_update.as_ref().map(|m| m.release.clone()) {
                    start_mandatory_update(state, rel);
                }
            }
            ActionId::ExitApp => unsafe {
                DestroyWindow(state.hwnd);
            },
            _ => {}
        }
        return;
    }

    match action {
        ActionId::SelectDrive(idx) => {
            if idx < state.drives.len() {
                state.selected_idx = idx;
                state.user_selected_drive = true;
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
            }
        }
        ActionId::Refresh => {
            trigger_refresh(state);
        }
        ActionId::ToggleNtfsAcl => {
            state.settings.enable_ntfs_acl_on_protect = !state.settings.enable_ntfs_acl_on_protect;
            let _ = save_settings(&state.settings);
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::PinSettings => {
            if state.settings.has_pin() {
                if !verify_pin_if_configured(state) {
                    return;
                }
                if ask_yes_no(
                    state.hwnd,
                    "PIN Koruması",
                    "Mevcut PIN kaldırılsın mı? (Hayır derseniz yeni PIN belirleyebilirsiniz)",
                ) {
                    state.settings.pin_salt_hex = None;
                    state.settings.pin_hash_hex = None;
                    let _ = save_settings(&state.settings);
                    state.push_log(LogTone::Info, "Yönetici PIN kilidi kaldırıldı.");
                    unsafe { InvalidateRect(state.hwnd, null(), 0) };
                    return;
                }
            }
            if let Some((p1, p2)) = prompt_two_inputs(
                state.hwnd,
                "Yönetici PIN Belirle",
                "Yeni PIN kodunu girin (en az 4 karakter):",
                "",
                true,
                Some("Yeni PIN kodunu tekrar girin:"),
                "",
            ) {
                if p1.len() < 4 {
                    show_warn(state.hwnd, "Geçersiz PIN", "PIN en az 4 karakter olmalıdır.");
                    return;
                }
                if p1 != p2 {
                    show_warn(state.hwnd, "PIN Eşleşmiyor", "İki alana girilen PIN aynı değil.");
                    return;
                }
                let salt = generate_salt_hex();
                let hash = hash_pin(&p1, &salt);
                state.settings.pin_salt_hex = Some(salt);
                state.settings.pin_hash_hex = Some(hash);
                match save_settings(&state.settings) {
                    Ok(_) => state.push_log(LogTone::Success, "Yönetici PIN kodu kaydedildi."),
                    Err(e) => show_warn(state.hwnd, "Ayar Hatası", &e),
                }
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
            }
        }
        ActionId::CheckUpdates => {
            if state.busy {
                return;
            }
            if !state.settings.is_github_configured() {
                if let Some((owner, repo)) = prompt_two_inputs(
                    state.hwnd,
                    "GitHub Güncelleme Kaynağı",
                    "GitHub Kullanıcı Adı / Organizasyon:",
                    &state.settings.github_owner,
                    false,
                    Some("GitHub Depo (Repository) Adı:"),
                    &state.settings.github_repo,
                ) {
                    if owner.trim().is_empty() || repo.trim().is_empty() {
                        return;
                    }
                    state.settings.github_owner = owner;
                    state.settings.github_repo = repo;
                    let _ = save_settings(&state.settings);
                } else {
                    return;
                }
            }
            trigger_update_check(state, false);
        }
        ActionId::ToggleProtect => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            let mode = classify_protection_mode(&drive);
            let enable = !mode.is_protected();

            if !enable && !verify_pin_if_configured(state) {
                return;
            }
            if enable
                && drive.partition_style == PartitionStyle::Mbr
                && !ask_yes_no(
                    state.hwnd,
                    "MBR Disk Uyarısı",
                    "Bu USB disk MBR bölüm düzeninde.\n\nMBR salt-okunur kilidi bu bilgisayarda Defender ve virüsleri durdurur ancak başka bilgisayarda taşınabilir tam koruma için GPT gerekir.\n\nDevam edilsin mi?",
                )
            {
                return;
            }

            let apply_acl = state.settings.enable_ntfs_acl_on_protect;
            state.busy = true;
            state.busy_label = if enable {
                format!("{}:\\ korumaya alınıyor...", drive.letter)
            } else {
                format!("{}:\\ Bakım Moduna alınıyor...", drive.letter)
            };
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = set_drive_protection(&drive, enable, apply_acl)
                    .map(|r| r.detail_message);
                post_worker_event(hwnd, WorkerEvent::ProtectionFinished(res));
            });
        }
        ActionId::ToggleWholeDiskProtect => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            let siblings = collect_sibling_lockable_drives(&state.drives, &drive);
            let enable = siblings
                .iter()
                .any(|s| !classify_protection_mode(s).is_protected());

            if !enable && !verify_pin_if_configured(state) {
                return;
            }
            if enable
                && drive.partition_style == PartitionStyle::Mbr
                && !ask_yes_no(
                    state.hwnd,
                    "MBR Çoklu Bölüm Uyarısı",
                    "Bu multiboot USB disk MBR düzeninde.\n\nMBR salt-okunur kilidi bu bilgisayarda diskin tüm bölümlerini (FAT32 + NTFS) korur; başka PC'de taşınabilir tam koruma için GPT gerekir.\n\nDevam edilsin mi?",
                )
            {
                return;
            }

            let all_drives = state.drives.clone();
            let apply_acl = state.settings.enable_ntfs_acl_on_protect;
            state.busy = true;
            state.busy_label = if enable {
                "Multiboot diskin tüm uygun bölümleri korunuyor...".to_string()
            } else {
                "Multiboot diskin tüm bölümleri Bakım Moduna alınıyor...".to_string()
            };
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = set_whole_disk_protection(&all_drives, &drive, enable, apply_acl)
                    .map(|r| r.detail_message);
                post_worker_event(hwnd, WorkerEvent::ProtectionFinished(res));
            });
        }
        ActionId::SnapshotManifest => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            state.busy = true;
            state.busy_label = format!("{}:\\ BLAKE3 imzası hesaplanıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = create_and_save_manifest(&drive).map(|m| {
                    format!(
                        "{}:\\ — {} dosya ({}) BLAKE3 imzası kaydedildi.",
                        drive.letter,
                        m.file_count,
                        format_bytes(m.total_bytes)
                    )
                });
                post_worker_event(hwnd, WorkerEvent::SnapshotFinished(res));
            });
        }
        ActionId::VerifyManifest => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            state.busy = true;
            state.busy_label = format!("{}:\\ bütünlük doğrulanıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = verify_manifest(&drive).map(|rep| {
                    if rep.is_clean() {
                        format!(
                            "TEMİZ ({}:\\): {} dosyanın tamamı doğrulandı; değişiklik yok.",
                            drive.letter, rep.clean_count
                        )
                    } else {
                        format!(
                            "UYARI ({}:\\): {} temiz, {} değişmiş, {} eklenmiş, {} eksik!",
                            drive.letter,
                            rep.clean_count,
                            rep.modified.len(),
                            rep.added.len(),
                            rep.missing.len()
                        )
                    }
                });
                post_worker_event(hwnd, WorkerEvent::VerifyFinished(res));
            });
        }
        ActionId::ScanThreats => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            state.busy = true;
            state.busy_label = format!("{}:\\ kısayol virüsü ve autorun taranıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let letter = drive.letter;
                let res = scan_drive_threats(&drive.root_path);
                post_worker_event(hwnd, WorkerEvent::ScanFinished { letter, result: res });
            });
        }
        ActionId::CleanThreats => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            if drive.volume_is_read_only {
                state.push_log(
                    LogTone::Warn,
                    "Temizlik için önce Bakım Modunu (kilidi kaldır) açın.",
                );
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
                return;
            }
            let report = match &state.last_scan {
                Some((l, r)) if *l == drive.letter => r.clone(),
                _ => match scan_drive_threats(&drive.root_path) {
                    Ok(r) => r,
                    Err(e) => {
                        state.push_log(LogTone::Error, format!("Tarama hatası: {e}"));
                        unsafe { InvalidateRect(state.hwnd, null(), 0) };
                        return;
                    }
                },
            };
            if report.is_clean() {
                state.push_log(LogTone::Success, format!("{}:\\ temiz; silinecek öğe yok.", drive.letter));
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
                return;
            }
            state.busy = true;
            state.busy_label = format!("{}:\\ şüpheli dosyalar karantinaya alınıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = clean_drive_threats(&drive.root_path, &report).map(|c| {
                    format!(
                        "{}:\\ temizlendi: {} klasör açıldı, {} dosya karantinaya alındı.",
                        drive.letter, c.unhidden_folders, c.quarantined_files
                    )
                });
                post_worker_event(hwnd, WorkerEvent::CleanFinished(res));
            });
        }
        ActionId::ApplyVaccine => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            if drive.volume_is_read_only {
                state.push_log(LogTone::Warn, "Autorun aşısı için önce Bakım Modunu açın.");
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
                return;
            }
            state.busy = true;
            state.busy_label = format!("{}:\\ autorun.inf aşısı uygulanıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = apply_autorun_vaccine(&drive.root_path);
                post_worker_event(hwnd, WorkerEvent::VaccineFinished(res));
            });
        }
        ActionId::RetryMandatoryUpdate | ActionId::ExitApp => {}
    }
}

fn handle_worker_event(state: &mut AppState, ev: WorkerEvent) {
    match ev {
        WorkerEvent::DrivesRefreshed(scan_res) => {
            state.busy = false;
            state.busy_label.clear();
            let prev_letter = if state.user_selected_drive {
                state.selected_drive().map(|d| d.letter)
            } else {
                None
            };
            state.scope = scan_res.scope;
            state.drives = scan_res.drives;
            state.selected_idx = select_preferred_drive_index(&state.drives, prev_letter);
            if state.scroll_offset >= state.drives.len() {
                state.scroll_offset = 0;
            }
            match state.scope {
                ExecutionScope::ScopedToHostDisk { drive_letter } => {
                    let kind_txt = state
                        .selected_drive()
                        .map(|d| d.media_kind.display_name())
                        .unwrap_or("Harici Disk");
                    state.push_log(
                        LogTone::Info,
                        format!(
                            "Akıllı Mod ({drive_letter}:\\ — {kind_txt}): Yalnızca uygulamanın çalıştığı disk gösteriliyor."
                        ),
                    );
                }
                ExecutionScope::SystemPcAllDrives => {
                    state.push_log(
                        LogTone::Info,
                        format!(
                            "Windows Modu: {} adet harici USB / HDD bölümü algılandı.",
                            state.drives.len()
                        ),
                    );
                }
            }
        }
        WorkerEvent::ProtectionFinished(res) => {
            state.busy = false;
            state.busy_label.clear();
            match res {
                Ok(msg) => {
                    state.push_log(LogTone::Success, msg);
                    trigger_refresh(state);
                    return;
                }
                Err(err) => {
                    state.push_log(LogTone::Error, format!("Hata: {err}"));
                    show_warn(state.hwnd, "Koruma İşlemi Hatası", &err);
                }
            }
        }
        WorkerEvent::SnapshotFinished(res) => {
            state.busy = false;
            state.busy_label.clear();
            match res {
                Ok(msg) => {
                    state.push_log(LogTone::Success, msg);
                    trigger_refresh(state);
                    return;
                }
                Err(e) => state.push_log(LogTone::Error, format!("İmza hatası: {e}")),
            }
        }
        WorkerEvent::VerifyFinished(res) => {
            state.busy = false;
            state.busy_label.clear();
            match res {
                Ok(msg) => {
                    let tone = if msg.starts_with("TEMİZ") {
                        LogTone::Success
                    } else {
                        LogTone::Warn
                    };
                    state.push_log(tone, msg);
                }
                Err(e) => state.push_log(LogTone::Error, format!("Doğrulama hatası: {e}")),
            }
        }
        WorkerEvent::ScanFinished { letter, result } => {
            state.busy = false;
            state.busy_label.clear();
            match result {
                Ok(rep) => {
                    if rep.is_clean() {
                        let msg = if rep.legitimate_setup_autorun {
                            format!("{letter}:\\ temiz (Resmi Windows Kurulum autorun.inf korundu).")
                        } else {
                            format!("{letter}:\\ kök dizini temiz; kısayol virüsü bulunmadı.")
                        };
                        state.push_log(LogTone::Success, msg);
                    } else {
                        let names: Vec<&str> = rep
                            .findings
                            .iter()
                            .take(3)
                            .map(|f| f.name.as_str())
                            .collect();
                        state.push_log(
                            LogTone::Warn,
                            format!(
                                "{letter}:\\ üzerinde {} şüpheli öğe: {}",
                                rep.findings.len(),
                                names.join(", ")
                            ),
                        );
                    }
                    state.last_scan = Some((letter, rep));
                }
                Err(e) => state.push_log(LogTone::Error, format!("Tarama hatası: {e}")),
            }
        }
        WorkerEvent::CleanFinished(res) => {
            state.busy = false;
            state.busy_label.clear();
            match res {
                Ok(msg) => {
                    state.last_scan = None;
                    state.push_log(LogTone::Success, msg);
                }
                Err(e) => state.push_log(LogTone::Error, format!("Temizleme hatası: {e}")),
            }
        }
        WorkerEvent::VaccineFinished(res) => {
            state.busy = false;
            state.busy_label.clear();
            match res {
                Ok(VaccineStatus::Applied) => {
                    state.push_log(LogTone::Success, "Autorun.inf koruma aşısı uygulandı.");
                    trigger_refresh(state);
                    return;
                }
                Ok(VaccineStatus::AlreadyVaccinated) => {
                    state.push_log(LogTone::Info, "Diskte autorun aşısı zaten aktif.");
                }
                Ok(VaccineStatus::SkippedWindowsSetup) => {
                    state.push_log(
                        LogTone::Info,
                        "Windows Kurulum USB autorun.inf dosyası korunduğu için aşı atlandı.",
                    );
                }
                Err(e) => state.push_log(LogTone::Error, format!("Aşı hatası: {e}")),
            }
        }
        WorkerEvent::UpdateChecked {
            silent_startup,
            result,
        } => {
            if !silent_startup {
                state.busy = false;
                state.busy_label.clear();
            }
            match result {
                Ok(UpdateCheckResult::UpToDate { current, latest }) => {
                    state.push_log(
                        LogTone::Success,
                        format!("Yazılım güncel (v{current} • Son: v{latest})."),
                    );
                }
                Ok(UpdateCheckResult::UpdateAvailable(rel)) => {
                    state.push_log(
                        LogTone::Warn,
                        format!("Zorunlu güncelleme v{} başlatıldı...", rel.version),
                    );
                    start_mandatory_update(state, rel);
                    return;
                }
                Err(e) => {
                    if silent_startup {
                        state.push_log(
                            LogTone::Info,
                            "Çevrimdışı mod — yerel koruma kalkanı aktif.",
                        );
                    } else {
                        state.push_log(LogTone::Warn, format!("Güncelleme kontrolü: {e}"));
                    }
                }
            }
        }
        WorkerEvent::UpdateProgress(prog) => {
            if let Some(m) = state.mandatory_update.as_mut() {
                match prog {
                    UpdateProgress::Downloading { downloaded, total } => {
                        m.downloaded = downloaded;
                        m.total = total;
                        m.stage_text = match total {
                            Some(t) if t > 0 => format!(
                                "İndiriliyor: {} / {}",
                                format_bytes(downloaded),
                                format_bytes(t)
                            ),
                            _ => format!("İndiriliyor: {}", format_bytes(downloaded)),
                        };
                    }
                    UpdateProgress::VerifyingHash => {
                        m.stage_text = "SHA-256 güvenlik imzası doğrulanıyor...".to_string();
                    }
                    UpdateProgress::Applying => {
                        m.stage_text = "Uygulama güncelleniyor ve yeniden başlatılıyor...".to_string();
                    }
                }
            }
        }
        WorkerEvent::UpdateApplied(res) => {
            if let Err(e) = res {
                if let Some(m) = state.mandatory_update.as_mut() {
                    m.failed_error = Some(e);
                    m.stage_text = "Zorunlu güncelleme tamamlanamadı.".to_string();
                }
            }
        }
    }
    unsafe { InvalidateRect(state.hwnd, null(), 0) };
}

fn draw_button(
    canvas: &GpCanvas,
    hitboxes: &mut Vec<HitBox>,
    hovered: Option<ActionId>,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    label: &str,
    action: ActionId,
    bg_normal: u32,
    bg_hover: u32,
    text_color: u32,
    border_color: u32,
    enabled: bool,
    font_px: f32,
    radius: f32,
) {
    let is_hovered = enabled && hovered == Some(action);
    let fill = if !enabled {
        theme::BTN_DISABLED
    } else if is_hovered {
        bg_hover
    } else {
        bg_normal
    };
    let txt_col = if enabled { text_color } else { theme::TEXT_MUTED };
    canvas.fill_round_rect(x as f32, y as f32, w as f32, h as f32, radius, fill);
    canvas.draw_round_rect(
        x as f32,
        y as f32,
        w as f32,
        h as f32,
        radius,
        if is_hovered { theme::BORDER_ACTIVE } else { border_color },
        1.0,
    );
    canvas.draw_text_ellipsis(
        label,
        (x + 4) as f32,
        y as f32,
        (w - 8) as f32,
        h as f32,
        font_px,
        true,
        txt_col,
        true,
        true,
    );
    hitboxes.push(HitBox {
        x,
        y,
        w,
        h,
        action,
        enabled,
    });
}

fn draw_gradient_cta(
    canvas: &GpCanvas,
    hitboxes: &mut Vec<HitBox>,
    hovered: Option<ActionId>,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    label: &str,
    action: ActionId,
    top_normal: u32,
    bot_normal: u32,
    top_hover: u32,
    bot_hover: u32,
    enabled: bool,
    font_px: f32,
    radius: f32,
) {
    let is_hovered = enabled && hovered == Some(action);
    if !enabled {
        canvas.fill_round_rect(
            x as f32,
            y as f32,
            w as f32,
            h as f32,
            radius,
            theme::BTN_DISABLED,
        );
        canvas.draw_round_rect(
            x as f32,
            y as f32,
            w as f32,
            h as f32,
            radius,
            theme::BORDER_SUBTLE,
            1.0,
        );
    } else {
        let (t, b) = if is_hovered {
            (top_hover, bot_hover)
        } else {
            (top_normal, bot_normal)
        };
        canvas.fill_round_rect_gradient(x as f32, y as f32, w as f32, h as f32, radius, t, b);
    }
    canvas.draw_text_ellipsis(
        label,
        (x + 6) as f32,
        y as f32,
        (w - 12) as f32,
        h as f32,
        font_px,
        true,
        if enabled { theme::TEXT_DARK } else { theme::TEXT_MUTED },
        true,
        true,
    );
    hitboxes.push(HitBox {
        x,
        y,
        w,
        h,
        action,
        enabled,
    });
}

fn draw_micro_pill(
    canvas: &GpCanvas,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    text: &str,
    bg: u32,
    fg: u32,
    border: u32,
    font_px: f32,
    radius: f32,
) {
    canvas.fill_round_rect(x as f32, y as f32, w as f32, h as f32, radius, bg);
    canvas.draw_round_rect(x as f32, y as f32, w as f32, h as f32, radius, border, 1.0);
    canvas.draw_text_ellipsis(
        text,
        x as f32,
        y as f32,
        w as f32,
        h as f32,
        font_px,
        true,
        fg,
        true,
        true,
    );
}

fn render_mandatory_update_overlay(state: &mut AppState, canvas: &GpCanvas, w: i32, h: i32) {
    let Some(m) = &state.mandatory_update else {
        return;
    };
    let dpi = state.dpi;

    // Clear all underlying hitboxes so user cannot bypass mandatory update
    state.hitboxes.clear();

    // Dim backdrop
    canvas.fill_rect(0.0, 0.0, w as f32, h as f32, theme::BG_OVERLAY);

    let card_w = scale(440, dpi).min(w - scale(32, dpi));
    let card_h = if m.failed_error.is_some() {
        scale(264, dpi)
    } else {
        scale(216, dpi)
    };
    let cx = (w - card_w) / 2;
    let cy = (h - card_h) / 2;

    canvas.fill_round_rect(
        cx as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(12.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        cx as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(12.0, dpi),
        theme::BORDER_ACTIVE,
        1.4,
    );

    let pad = scale(22, dpi);
    let ix = cx + pad;
    let iy = cy + scale(20, dpi);
    let isz = scale(32, dpi);
    canvas.draw_hicon(state.big_icon, ix, iy, isz, isz);

    let tx = ix + isz + scale(12, dpi);
    canvas.draw_text_ellipsis(
        "ZORUNLU GÜNCELLEME",
        tx as f32,
        iy as f32,
        (card_w - pad * 2 - isz - scale(12, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(15.0, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );

    let ver_pill = format!("v{}  →  v{}", APP_VERSION, m.release.version);
    draw_micro_pill(
        canvas,
        tx,
        iy + scale(22, dpi),
        scale(128, dpi),
        scale(19, dpi),
        &ver_pill,
        theme::ACCENT_CYAN_SOFT,
        theme::ACCENT_CYAN,
        theme::BORDER_ACTIVE,
        scalef(10.5, dpi),
        scalef(5.0, dpi),
    );

    let stage_y = iy + scale(54, dpi);
    canvas.draw_text_ellipsis(
        &m.stage_text,
        ix as f32,
        stage_y as f32,
        (card_w - pad * 2) as f32,
        scale(20, dpi) as f32,
        scalef(12.0, dpi),
        false,
        if m.failed_error.is_some() {
            theme::DANGER_RED
        } else {
            theme::TEXT_SECONDARY
        },
        false,
        true,
    );

    // Progress bar
    let bar_y = stage_y + scale(28, dpi);
    let bar_w = card_w - pad * 2;
    let bar_h = scale(10, dpi);
    canvas.fill_round_rect(
        ix as f32,
        bar_y as f32,
        bar_w as f32,
        bar_h as f32,
        scalef(5.0, dpi),
        theme::BORDER_SUBTLE,
    );

    let ratio = if m.failed_error.is_some() {
        0.0
    } else if m.stage_text.contains("doğrulanıyor") || m.stage_text.contains("yeniden") {
        1.0
    } else {
        progress_ratio(m.downloaded, m.total).unwrap_or(0.35)
    };
    if ratio > 0.0 {
        let fill_w = ((bar_w as f32) * ratio).max(scale(14, dpi) as f32);
        canvas.fill_round_rect_gradient(
            ix as f32,
            bar_y as f32,
            fill_w,
            bar_h as f32,
            scalef(5.0, dpi),
            theme::GRAD_CYAN_HOVER_TOP,
            theme::GRAD_CYAN_BOT,
        );
    }

    if let Some(err) = &m.failed_error {
        let err_y = bar_y + scale(18, dpi);
        canvas.draw_text(
            err,
            ix as f32,
            err_y as f32,
            bar_w as f32,
            scale(48, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            false,
        );

        let btn_y = cy + card_h - scale(48, dpi);
        let btn_h = scale(32, dpi);
        let gap = scale(10, dpi);
        let retry_w = (bar_w - gap) * 2 / 3;
        let exit_w = bar_w - gap - retry_w;

        draw_gradient_cta(
            canvas,
            &mut state.hitboxes,
            state.hovered_action,
            ix,
            btn_y,
            retry_w,
            btn_h,
            "Tekrar Dene",
            ActionId::RetryMandatoryUpdate,
            theme::GRAD_CYAN_TOP,
            theme::GRAD_CYAN_BOT,
            theme::GRAD_CYAN_HOVER_TOP,
            theme::GRAD_CYAN_HOVER_BOT,
            true,
            scalef(12.5, dpi),
            scalef(7.0, dpi),
        );
        draw_button(
            canvas,
            &mut state.hitboxes,
            state.hovered_action,
            ix + retry_w + gap,
            btn_y,
            exit_w,
            btn_h,
            "Çıkış",
            ActionId::ExitApp,
            theme::BTN_SEC_BG,
            theme::BTN_SEC_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_CARD,
            true,
            scalef(12.5, dpi),
            scalef(7.0, dpi),
        );
    } else {
        canvas.draw_text_ellipsis(
            "Güncelleme tamamlandığında uygulama otomatik olarak yeniden başlayacaktır.",
            ix as f32,
            (bar_y + scale(20, dpi)) as f32,
            bar_w as f32,
            scale(22, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::TEXT_MUTED,
            false,
            true,
        );
    }
}

fn render_ui(state: &mut AppState, hdc: windows_sys::Win32::Graphics::Gdi::HDC) {
    let dpi = state.dpi;
    let w = state.client_w.max(680);
    let h = state.client_h.max(440);

    state.hitboxes.clear();

    let Some(canvas) = (unsafe { GpCanvas::from_hdc(hdc) }) else {
        return;
    };

    // Gradient main background
    canvas.fill_rect_gradient(0.0, 0.0, w as f32, h as f32, theme::BG_TOP, theme::BG_BOTTOM);

    // Slim Header Bar (50px)
    let header_h = scale(50, dpi);
    canvas.fill_rect(0.0, 0.0, w as f32, header_h as f32, theme::BG_HEADER);
    canvas.fill_rect(
        0.0,
        (header_h - 1) as f32,
        w as f32,
        1.0,
        theme::BORDER_SUBTLE,
    );

    let pad = scale(14, dpi);
    let icon_sz = scale(26, dpi);
    let icon_y = (header_h - icon_sz) / 2;
    canvas.draw_hicon(state.big_icon, pad, icon_y, icon_sz, icon_sz);

    let title_x = pad + icon_sz + scale(10, dpi);
    let title_w = scale(235, dpi);
    canvas.draw_text_ellipsis(
        APP_NAME,
        title_x as f32,
        scale(8, dpi) as f32,
        title_w as f32,
        scale(34, dpi) as f32,
        scalef(14.5, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );

    let ver_x = title_x + title_w + scale(6, dpi);
    let ver_w = scale(50, dpi);
    let ver_h = scale(19, dpi);
    draw_micro_pill(
        &canvas,
        ver_x,
        (header_h - ver_h) / 2,
        ver_w,
        ver_h,
        &format!("v{APP_VERSION}"),
        theme::ACCENT_CYAN_SOFT,
        theme::ACCENT_CYAN,
        theme::BORDER_ACTIVE,
        scalef(10.0, dpi),
        scalef(5.0, dpi),
    );

    // Compact top-right utility buttons
    let btn_h = scale(28, dpi);
    let btn_y = (header_h - btn_h) / 2;
    let gap = scale(6, dpi);
    let upd_w = scale(82, dpi);
    let pin_w = scale(68, dpi);
    let ref_w = scale(68, dpi);

    let upd_x = w - pad - upd_w;
    let pin_x = upd_x - gap - pin_w;
    let ref_x = pin_x - gap - ref_w;

    let not_busy = !state.busy && state.mandatory_update.is_none();
    draw_button(
        &canvas,
        &mut state.hitboxes,
        state.hovered_action,
        ref_x,
        btn_y,
        ref_w,
        btn_h,
        "Yenile",
        ActionId::Refresh,
        theme::BTN_SEC_BG,
        theme::BTN_SEC_HOVER,
        theme::TEXT_PRIMARY,
        theme::BORDER_CARD,
        not_busy,
        scalef(11.5, dpi),
        scalef(6.0, dpi),
    );
    draw_button(
        &canvas,
        &mut state.hitboxes,
        state.hovered_action,
        pin_x,
        btn_y,
        pin_w,
        btn_h,
        if state.settings.has_pin() { "PIN ✓" } else { "PIN" },
        ActionId::PinSettings,
        theme::BTN_SEC_BG,
        theme::BTN_SEC_HOVER,
        if state.settings.has_pin() {
            theme::ACCENT_CYAN
        } else {
            theme::TEXT_PRIMARY
        },
        if state.settings.has_pin() {
            theme::BORDER_ACTIVE
        } else {
            theme::BORDER_CARD
        },
        not_busy,
        scalef(11.5, dpi),
        scalef(6.0, dpi),
    );
    draw_button(
        &canvas,
        &mut state.hitboxes,
        state.hovered_action,
        upd_x,
        btn_y,
        upd_w,
        btn_h,
        "Güncelle",
        ActionId::CheckUpdates,
        theme::BTN_SEC_BG,
        theme::BTN_SEC_HOVER,
        theme::TEXT_PRIMARY,
        theme::BORDER_CARD,
        not_busy,
        scalef(11.5, dpi),
        scalef(6.0, dpi),
    );

    // Compact Geometry
    let footer_h = scale(54, dpi);
    let content_top = header_h + scale(12, dpi);
    let content_bottom = h - footer_h - scale(12, dpi);
    let content_h = (content_bottom - content_top).max(scale(260, dpi));

    let left_w = scale(224, dpi).min((w as f32 * 0.31) as i32);
    let left_x = pad;
    let right_x = left_x + left_w + scale(12, dpi);
    let right_w = w - right_x - pad;

    // Left Rail Header
    let (rail_title, rail_col) = match state.scope {
        ExecutionScope::ScopedToHostDisk { drive_letter } => {
            (format!("BU DİSK ({drive_letter}:\\)"), theme::ACCENT_CYAN)
        }
        ExecutionScope::SystemPcAllDrives => (
            format!("TÜM USB / HDD ({})", state.drives.len()),
            theme::TEXT_MUTED,
        ),
    };
    canvas.draw_text_ellipsis(
        &rail_title,
        left_x as f32,
        content_top as f32,
        left_w as f32,
        scale(18, dpi) as f32,
        scalef(10.0, dpi),
        true,
        rail_col,
        false,
        true,
    );

    let list_top = content_top + scale(22, dpi);
    if state.drives.is_empty() {
        canvas.fill_round_rect(
            left_x as f32,
            list_top as f32,
            left_w as f32,
            scale(116, dpi) as f32,
            scalef(8.0, dpi),
            theme::BG_CARD,
        );
        canvas.draw_round_rect(
            left_x as f32,
            list_top as f32,
            left_w as f32,
            scale(116, dpi) as f32,
            scalef(8.0, dpi),
            theme::BORDER_SUBTLE,
            1.0,
        );
        canvas.draw_text(
            "Takılı USB veya harici HDD yok.\n\nTakıldığında otomatik algılanır.",
            (left_x + scale(12, dpi)) as f32,
            (list_top + scale(14, dpi)) as f32,
            (left_w - scale(24, dpi)) as f32,
            scale(90, dpi) as f32,
            scalef(11.5, dpi),
            false,
            theme::TEXT_MUTED,
            true,
            true,
        );
    } else {
        let card_h = scale(58, dpi);
        let card_gap = scale(8, dpi);
        let start = state.scroll_offset.min(state.drives.len().saturating_sub(1));
        for (vis_idx, idx) in (start..state.drives.len()).enumerate() {
            let d = &state.drives[idx];
            let cy = list_top + (vis_idx as i32) * (card_h + card_gap);
            if cy + card_h > content_bottom {
                break;
            }
            let selected = idx == state.selected_idx;
            let hovered = state.hovered_action == Some(ActionId::SelectDrive(idx));
            let bg = if selected {
                theme::BG_CARD_SELECTED
            } else if hovered {
                theme::BG_CARD_HOVER
            } else {
                theme::BG_CARD
            };
            let border = if selected {
                theme::BORDER_ACTIVE
            } else {
                theme::BORDER_SUBTLE
            };

            canvas.fill_round_rect(
                left_x as f32,
                cy as f32,
                left_w as f32,
                card_h as f32,
                scalef(8.0, dpi),
                bg,
            );
            canvas.draw_round_rect(
                left_x as f32,
                cy as f32,
                left_w as f32,
                card_h as f32,
                scalef(8.0, dpi),
                border,
                if selected { 1.4 } else { 1.0 },
            );

            if selected {
                canvas.fill_round_rect(
                    (left_x + 1) as f32,
                    (cy + scale(8, dpi)) as f32,
                    scale(3, dpi) as f32,
                    (card_h - scale(16, dpi)) as f32,
                    scalef(2.0, dpi),
                    theme::ACCENT_CYAN,
                );
            }

            let mode = classify_protection_mode(d);
            let (dot_col, pill_txt) = match mode {
                ProtectionMode::ProtectedGptPortable => (theme::SUCCESS_GREEN, "KİLİT"),
                ProtectionMode::ProtectedMbrLocal => (theme::SUCCESS_GREEN, "YEREL"),
                ProtectionMode::ProtectedAclOnly => (theme::WARN_AMBER, "ACL"),
                ProtectionMode::PendingRemount => (theme::WARN_AMBER, "BEKLE"),
                ProtectionMode::WritableMaintenance => (theme::DANGER_RED, "AÇIK"),
            };

            let inner_pad = scale(10, dpi);
            let pill_w = scale(48, dpi);
            let pill_h = scale(17, dpi);
            let pill_x = left_x + left_w - inner_pad - pill_w;
            let pill_y = cy + scale(8, dpi);

            canvas.draw_text_ellipsis(
                &format!("{}:\\ {}", d.letter, d.label),
                (left_x + inner_pad) as f32,
                (cy + scale(7, dpi)) as f32,
                (left_w - inner_pad * 2 - pill_w - scale(6, dpi)) as f32,
                scale(19, dpi) as f32,
                scalef(12.5, dpi),
                true,
                theme::TEXT_PRIMARY,
                false,
                true,
            );

            canvas.fill_round_rect(
                pill_x as f32,
                pill_y as f32,
                pill_w as f32,
                pill_h as f32,
                scalef(4.0, dpi),
                dot_col,
            );
            canvas.draw_text_ellipsis(
                pill_txt,
                pill_x as f32,
                pill_y as f32,
                pill_w as f32,
                pill_h as f32,
                scalef(9.5, dpi),
                true,
                theme::TEXT_DARK,
                true,
                true,
            );

            let kind_short = d.media_kind.short_badge();
            let multi_tag = if d.is_multiboot_disk { " • M" } else { "" };
            let sub = format!(
                "{kind_short}{multi_tag} • {} • {} • {}",
                d.partition_style.display_name(),
                d.filesystem,
                format_bytes(d.total_bytes)
            );
            canvas.draw_text_ellipsis(
                &sub,
                (left_x + inner_pad) as f32,
                (cy + scale(27, dpi)) as f32,
                (left_w - inner_pad * 2) as f32,
                scale(16, dpi) as f32,
                scalef(10.5, dpi),
                false,
                theme::TEXT_MUTED,
                false,
                true,
            );

            let bar_y = cy + scale(47, dpi);
            let bar_w = left_w - inner_pad * 2;
            let bar_h = scale(4, dpi);
            canvas.fill_round_rect(
                (left_x + inner_pad) as f32,
                bar_y as f32,
                bar_w as f32,
                bar_h as f32,
                scalef(2.0, dpi),
                theme::BORDER_SUBTLE,
            );
            if d.total_bytes > 0 {
                let ratio = (d.used_bytes() as f64 / d.total_bytes as f64).clamp(0.03, 1.0);
                let fill_w = (bar_w as f64 * ratio) as i32;
                canvas.fill_round_rect(
                    (left_x + inner_pad) as f32,
                    bar_y as f32,
                    fill_w as f32,
                    bar_h as f32,
                    scalef(2.0, dpi),
                    theme::ACCENT_CYAN,
                );
            }

            state.hitboxes.push(HitBox {
                x: left_x,
                y: cy,
                w: left_w,
                h: card_h,
                action: ActionId::SelectDrive(idx),
                enabled: state.mandatory_update.is_none(),
            });
        }
    }

    // Right Compact Workspace Card
    canvas.fill_round_rect(
        right_x as f32,
        content_top as f32,
        right_w as f32,
        content_h as f32,
        scalef(10.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        right_x as f32,
        content_top as f32,
        right_w as f32,
        content_h as f32,
        scalef(10.0, dpi),
        theme::BORDER_SUBTLE,
        1.0,
    );

    let r_pad = scale(14, dpi);
    let rx = right_x + r_pad;
    let rw = right_w - r_pad * 2;

    if let Some(d) = state.selected_drive().cloned() {
        let mode = classify_protection_mode(&d);
        let (banner_bg, banner_border, banner_fg, banner_title, banner_desc, locked_ok, pending_ok) =
            match mode {
                ProtectionMode::ProtectedGptPortable => (
                    theme::SUCCESS_BG,
                    theme::SUCCESS_GREEN,
                    theme::SUCCESS_GREEN,
                    "KORUMA AKTİF — GPT SALT-OKUNUR",
                    "Defender ve virüsler dosya silemez/yazamıyor (tüm PC'lerde aktif).",
                    true,
                    false,
                ),
                ProtectionMode::ProtectedMbrLocal => (
                    theme::SUCCESS_BG,
                    theme::SUCCESS_GREEN,
                    theme::SUCCESS_GREEN,
                    "KORUMA AKTİF — MBR YEREL KİLİT",
                    "Bu bilgisayarda silme ve yazma engelli (taşınabilir kilit için GPT önerilir).",
                    true,
                    false,
                ),
                ProtectionMode::ProtectedAclOnly => (
                    theme::WARN_BG,
                    theme::WARN_AMBER,
                    theme::WARN_AMBER,
                    "KISMI KORUMA — SADECE NTFS ACL",
                    "Defender engeli için ana salt-okunur koruma kilidini açın.",
                    false,
                    true,
                ),
                ProtectionMode::PendingRemount => (
                    theme::WARN_BG,
                    theme::WARN_AMBER,
                    theme::WARN_AMBER,
                    "BEKLEMEDE — DİSKİ ÇIKARIP TAKIN",
                    "Bayrak diske yazıldı; yeniden bağlandığında kilit aktifleşecek.",
                    false,
                    true,
                ),
                ProtectionMode::WritableMaintenance => (
                    theme::DANGER_BG,
                    theme::DANGER_RED,
                    theme::DANGER_RED,
                    "BAKIM MODU — YAZILABİLİR",
                    "Program ekleyip silebilirsiniz. İşiniz bitince kilitlemeyi unutmayın.",
                    false,
                    false,
                ),
            };

        let banner_y = content_top + scale(14, dpi);
        let banner_h = scale(64, dpi);
        canvas.fill_round_rect(
            rx as f32,
            banner_y as f32,
            rw as f32,
            banner_h as f32,
            scalef(8.0, dpi),
            banner_bg,
        );
        canvas.draw_round_rect(
            rx as f32,
            banner_y as f32,
            rw as f32,
            banner_h as f32,
            scalef(8.0, dpi),
            banner_border,
            1.1,
        );

        let glyph_sz = scale(34, dpi);
        let glyph_x = rx + scale(12, dpi);
        let glyph_y = banner_y + (banner_h - glyph_sz) / 2;
        canvas.draw_shield_glyph(
            glyph_x as f32,
            glyph_y as f32,
            glyph_sz as f32,
            banner_fg,
            locked_ok,
            pending_ok,
        );

        let txt_x = glyph_x + glyph_sz + scale(12, dpi);
        let badge_w = scale(44, dpi);
        let kind_w = scale(52, dpi);
        let badge_h = scale(18, dpi);
        let part_x = rx + rw - scale(10, dpi) - badge_w;
        let kind_x = part_x - scale(6, dpi) - kind_w;

        draw_micro_pill(
            &canvas,
            kind_x,
            banner_y + scale(10, dpi),
            kind_w,
            badge_h,
            d.media_kind.short_badge(),
            theme::ACCENT_CYAN_SOFT,
            theme::ACCENT_CYAN,
            theme::BORDER_ACTIVE,
            scalef(9.5, dpi),
            scalef(4.0, dpi),
        );
        draw_micro_pill(
            &canvas,
            part_x,
            banner_y + scale(10, dpi),
            badge_w,
            badge_h,
            d.partition_style.display_name(),
            theme::BG_CARD,
            theme::TEXT_SECONDARY,
            theme::BORDER_CARD,
            scalef(9.5, dpi),
            scalef(4.0, dpi),
        );

        let txt_w = kind_x - txt_x - scale(8, dpi);
        canvas.draw_text_ellipsis(
            banner_title,
            txt_x as f32,
            (banner_y + scale(9, dpi)) as f32,
            txt_w as f32,
            scale(20, dpi) as f32,
            scalef(13.0, dpi),
            true,
            banner_fg,
            false,
            true,
        );
        canvas.draw_text_ellipsis(
            banner_desc,
            txt_x as f32,
            (banner_y + scale(33, dpi)) as f32,
            (rw - (txt_x - rx) - scale(10, dpi)) as f32,
            scale(20, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );

        // Specs + Inline Partition Map
        let specs_y = banner_y + banner_h + scale(12, dpi);
        let boot_tag = match d.boot_media {
            BootMediaKind::StandardStorage => "Arşiv",
            BootMediaKind::WindowsSetupUsb => "Format USB",
            BootMediaKind::VentoyMultiboot => "Ventoy",
            BootMediaKind::MultibootDualPartition => "Multiboot",
            BootMediaKind::EfiBootPartition => "EFI Boot",
        };
        let model_part = if d.hardware_model.is_empty() {
            d.media_kind.display_name().to_string()
        } else {
            format!("{} ({})", d.media_kind.display_name(), d.hardware_model)
        };
        let specs_str = format!(
            "{}:\\ {}  •  {}  •  {}  •  {}  •  {} (Boş: {})",
            d.letter,
            d.label,
            model_part,
            boot_tag,
            d.filesystem,
            format_bytes(d.total_bytes),
            format_bytes(d.free_bytes)
        );
        canvas.draw_text_ellipsis(
            &specs_str,
            rx as f32,
            specs_y as f32,
            rw as f32,
            scale(19, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );

        let mut next_y = specs_y + scale(26, dpi);
        if d.disk_partitions.len() >= 2 {
            let mut px = rx;
            let py = next_y;
            let ph = scale(20, dpi);
            let pgap = scale(6, dpi);
            for p in &d.disk_partitions {
                let who = match p.drive_letter {
                    Some(l) => format!("{l}:\\"),
                    None => "Gizli".to_string(),
                };
                let role = if p.is_efi_or_boot_helper {
                    "EFI ✓".to_string()
                } else {
                    p.filesystem.clone().unwrap_or_else(|| "Bölüm".to_string())
                };
                let chip_txt = format!("{}: {} {}", p.partition_number, who, role);
                let chip_w = scale(88, dpi).min(rx + rw - px);
                if chip_w < scale(54, dpi) {
                    break;
                }
                let is_curr = p.drive_letter == Some(d.letter);
                draw_micro_pill(
                    &canvas,
                    px,
                    py,
                    chip_w,
                    ph,
                    &chip_txt,
                    if is_curr {
                        theme::ACCENT_CYAN_SOFT
                    } else {
                        theme::BTN_SEC_BG
                    },
                    if p.is_efi_or_boot_helper {
                        theme::SUCCESS_GREEN
                    } else if is_curr {
                        theme::ACCENT_CYAN
                    } else {
                        theme::TEXT_SECONDARY
                    },
                    if is_curr {
                        theme::BORDER_ACTIVE
                    } else {
                        theme::BORDER_SUBTLE
                    },
                    scalef(9.5, dpi),
                    scalef(5.0, dpi),
                );
                px += chip_w + pgap;
            }
            next_y += scale(28, dpi);
        }

        // Primary Gradient CTA Row
        let toggle_y = next_y;
        let toggle_h = scale(38, dpi);
        let can_toggle = not_busy && !d.is_efi_or_reserved;
        let siblings = collect_sibling_lockable_drives(&state.drives, &d);

        if siblings.len() >= 2 {
            let any_unlocked = siblings
                .iter()
                .any(|s| !classify_protection_mode(s).is_protected());
            let (whole_lbl, t_n, b_n, t_h, b_h) = if any_unlocked {
                (
                    format!("TÜM DİSKİ KİLİTLE ({} BÖLÜM)", siblings.len()),
                    theme::GRAD_CYAN_TOP,
                    theme::GRAD_CYAN_BOT,
                    theme::GRAD_CYAN_HOVER_TOP,
                    theme::GRAD_CYAN_HOVER_BOT,
                )
            } else {
                (
                    format!("TÜM DİSKİ AÇ ({} BÖLÜM)", siblings.len()),
                    theme::GRAD_AMBER_TOP,
                    theme::GRAD_AMBER_BOT,
                    theme::GRAD_AMBER_HOVER_TOP,
                    theme::GRAD_AMBER_HOVER_BOT,
                )
            };

            if d.partition_style == PartitionStyle::Gpt {
                let s_gap = scale(8, dpi);
                let l_w = ((rw - s_gap) as f32 * 0.62) as i32;
                let r_w = rw - s_gap - l_w;
                draw_gradient_cta(
                    &canvas,
                    &mut state.hitboxes,
                    state.hovered_action,
                    rx,
                    toggle_y,
                    l_w,
                    toggle_h,
                    &whole_lbl,
                    ActionId::ToggleWholeDiskProtect,
                    t_n,
                    b_n,
                    t_h,
                    b_h,
                    not_busy,
                    scalef(12.5, dpi),
                    scalef(8.0, dpi),
                );
                let one_lbl = if mode.is_protected() {
                    format!("Sadece {}:\\ Aç", d.letter)
                } else {
                    format!("Sadece {}:\\ Kilitle", d.letter)
                };
                draw_button(
                    &canvas,
                    &mut state.hitboxes,
                    state.hovered_action,
                    rx + l_w + s_gap,
                    toggle_y,
                    r_w,
                    toggle_h,
                    &one_lbl,
                    ActionId::ToggleProtect,
                    theme::BTN_SEC_BG,
                    theme::BTN_SEC_HOVER,
                    theme::TEXT_PRIMARY,
                    theme::BORDER_ACTIVE,
                    can_toggle,
                    scalef(11.5, dpi),
                    scalef(8.0, dpi),
                );
            } else {
                let letters: Vec<String> =
                    siblings.iter().map(|s| format!("{}:\\", s.letter)).collect();
                let mbr_lbl = if any_unlocked {
                    format!("TÜM DİSKİ KİLİTLE (MBR: {})", letters.join(" + "))
                } else {
                    format!("TÜM DİSKİ AÇ (MBR: {})", letters.join(" + "))
                };
                draw_gradient_cta(
                    &canvas,
                    &mut state.hitboxes,
                    state.hovered_action,
                    rx,
                    toggle_y,
                    rw,
                    toggle_h,
                    &mbr_lbl,
                    ActionId::ToggleWholeDiskProtect,
                    t_n,
                    b_n,
                    t_h,
                    b_h,
                    not_busy,
                    scalef(12.5, dpi),
                    scalef(8.0, dpi),
                );
            }
        } else {
            let (lbl, t_n, b_n, t_h, b_h) = if mode.is_protected() {
                (
                    "BAKIM MODUNU AÇ (KİLİDİ KALDIR)",
                    theme::GRAD_AMBER_TOP,
                    theme::GRAD_AMBER_BOT,
                    theme::GRAD_AMBER_HOVER_TOP,
                    theme::GRAD_AMBER_HOVER_BOT,
                )
            } else {
                (
                    "KORUMAYI AÇ (SALT-OKUNUR KİLİTLE)",
                    theme::GRAD_CYAN_TOP,
                    theme::GRAD_CYAN_BOT,
                    theme::GRAD_CYAN_HOVER_TOP,
                    theme::GRAD_CYAN_HOVER_BOT,
                )
            };
            draw_gradient_cta(
                &canvas,
                &mut state.hitboxes,
                state.hovered_action,
                rx,
                toggle_y,
                rw,
                toggle_h,
                lbl,
                ActionId::ToggleProtect,
                t_n,
                b_n,
                t_h,
                b_h,
                can_toggle,
                scalef(13.0, dpi),
                scalef(8.0, dpi),
            );
        }

        // Toggle Switch Row
        let sw_y = toggle_y + toggle_h + scale(11, dpi);
        let sw_w = scale(34, dpi);
        let sw_h = scale(18, dpi);
        canvas.draw_toggle_switch(
            rx as f32,
            sw_y as f32,
            sw_w as f32,
            sw_h as f32,
            state.settings.enable_ntfs_acl_on_protect,
            not_busy,
        );
        canvas.draw_text_ellipsis(
            "NTFS ek izin kilidi (ACL)",
            (rx + sw_w + scale(8, dpi)) as f32,
            sw_y as f32,
            scale(210, dpi) as f32,
            sw_h as f32,
            scalef(11.0, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );
        if d.running_from_this_drive {
            canvas.draw_text_ellipsis(
                "• USB içinden çalışıyor",
                (rx + rw - scale(140, dpi)) as f32,
                sw_y as f32,
                scale(140, dpi) as f32,
                sw_h as f32,
                scalef(10.5, dpi),
                false,
                theme::ACCENT_CYAN,
                false,
                true,
            );
        }
        state.hitboxes.push(HitBox {
            x: rx,
            y: sw_y - 2,
            w: scale(250, dpi),
            h: sw_h + 4,
            action: ActionId::ToggleNtfsAcl,
            enabled: not_busy,
        });

        // Compact 2-Row Tool Grid
        let row_h = scale(32, dpi);
        let gap = scale(8, dpi);
        let grid_y1 = sw_y + sw_h + scale(12, dpi);
        let col_w2 = (rw - gap) / 2;

        draw_button(
            &canvas,
            &mut state.hitboxes,
            state.hovered_action,
            rx,
            grid_y1,
            col_w2,
            row_h,
            if d.has_manifest {
                "BLAKE3 İmza Güncelle"
            } else {
                "BLAKE3 İmza Al"
            },
            ActionId::SnapshotManifest,
            theme::BTN_SEC_BG,
            theme::BTN_SEC_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_CARD,
            not_busy,
            scalef(11.5, dpi),
            scalef(6.0, dpi),
        );
        draw_button(
            &canvas,
            &mut state.hitboxes,
            state.hovered_action,
            rx + col_w2 + gap,
            grid_y1,
            rw - col_w2 - gap,
            row_h,
            "Bütünlüğü Doğrula",
            ActionId::VerifyManifest,
            theme::BTN_SEC_BG,
            theme::BTN_SEC_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_CARD,
            not_busy && d.has_manifest,
            scalef(11.5, dpi),
            scalef(6.0, dpi),
        );

        let grid_y2 = grid_y1 + row_h + gap;
        let col_w3 = (rw - gap * 2) / 3;
        draw_button(
            &canvas,
            &mut state.hitboxes,
            state.hovered_action,
            rx,
            grid_y2,
            col_w3,
            row_h,
            "Tehdit Tara",
            ActionId::ScanThreats,
            theme::BTN_SEC_BG,
            theme::BTN_SEC_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_CARD,
            not_busy,
            scalef(11.5, dpi),
            scalef(6.0, dpi),
        );
        draw_button(
            &canvas,
            &mut state.hitboxes,
            state.hovered_action,
            rx + col_w3 + gap,
            grid_y2,
            col_w3,
            row_h,
            "Temizle",
            ActionId::CleanThreats,
            theme::BTN_SEC_BG,
            theme::BTN_SEC_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_CARD,
            not_busy && !d.volume_is_read_only,
            scalef(11.5, dpi),
            scalef(6.0, dpi),
        );
        draw_button(
            &canvas,
            &mut state.hitboxes,
            state.hovered_action,
            rx + (col_w3 + gap) * 2,
            grid_y2,
            rw - (col_w3 + gap) * 2,
            row_h,
            if d.has_autorun_vaccine {
                "Autorun Aşısı ✓"
            } else {
                "Autorun Aşısı"
            },
            ActionId::ApplyVaccine,
            theme::BTN_SEC_BG,
            theme::BTN_SEC_HOVER,
            if d.has_autorun_vaccine {
                theme::SUCCESS_GREEN
            } else {
                theme::TEXT_PRIMARY
            },
            theme::BORDER_CARD,
            not_busy && !d.volume_is_read_only,
            scalef(11.5, dpi),
            scalef(6.0, dpi),
        );
    } else {
        canvas.draw_text(
            "Sol listeden bir USB bellek veya harici HDD seçin.\n\nC:\\ sistem diski güvenlik nedeniyle listeden gizlenir.",
            rx as f32,
            (content_top + scale(54, dpi)) as f32,
            rw as f32,
            scale(120, dpi) as f32,
            scalef(12.0, dpi),
            false,
            theme::TEXT_MUTED,
            true,
            true,
        );
    }

    // Compact Bottom Status Strip (54px)
    let footer_y = h - footer_h;
    canvas.fill_rect(0.0, footer_y as f32, w as f32, footer_h as f32, theme::BG_FOOTER);
    canvas.fill_rect(0.0, footer_y as f32, w as f32, 1.0, theme::BORDER_SUBTLE);

    if state.busy {
        canvas.fill_rect_gradient(
            0.0,
            footer_y as f32,
            (w as f32) * 0.45,
            scale(3, dpi) as f32,
            theme::GRAD_CYAN_HOVER_TOP,
            theme::GRAD_CYAN_BOT,
        );
        canvas.draw_text_ellipsis(
            &state.busy_label,
            pad as f32,
            (footer_y + scale(6, dpi)) as f32,
            (w - pad * 2) as f32,
            scale(20, dpi) as f32,
            scalef(11.0, dpi),
            true,
            theme::ACCENT_CYAN,
            false,
            true,
        );
    }

    let start_y = if state.busy {
        footer_y + scale(27, dpi)
    } else {
        footer_y + scale(8, dpi)
    };
    let max_lines = if state.busy { 1 } else { 2 };
    let line_h = scale(18, dpi);
    let recent: Vec<&LogEntry> = state.logs.iter().rev().take(max_lines).collect();
    for (i, entry) in recent.into_iter().rev().enumerate() {
        let ly = start_y + (i as i32) * line_h;
        let dot_col = match entry.tone {
            LogTone::Info => theme::ACCENT_CYAN,
            LogTone::Success => theme::SUCCESS_GREEN,
            LogTone::Warn => theme::WARN_AMBER,
            LogTone::Error => theme::DANGER_RED,
        };
        let dot_sz = scale(6, dpi);
        canvas.fill_ellipse(
            pad as f32,
            (ly + (line_h - dot_sz) / 2) as f32,
            dot_sz as f32,
            dot_sz as f32,
            dot_col,
        );
        canvas.draw_text_ellipsis(
            &entry.text,
            (pad + dot_sz + scale(8, dpi)) as f32,
            ly as f32,
            (w - pad * 2 - dot_sz - scale(8, dpi)) as f32,
            line_h as f32,
            scalef(11.0, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );
    }

    // Mandatory Update Overlay (renders on top and disables underlying controls)
    if state.mandatory_update.is_some() {
        render_mandatory_update_overlay(state, &canvas, w, h);
    }
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = &*(lparam as *const windows_sys::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
        let state_ptr = cs.lpCreateParams as *mut AppState;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        let state = &mut *state_ptr;
        state.hwnd = hwnd;
        state.dpi = query_dpi_compat(hwnd);
        enable_dark_titlebar_compat(hwnd);
        trigger_refresh(state);
        trigger_update_check(state, true);
        return 0;
    }

    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if state_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *state_ptr;

    match msg {
        WM_GETMINMAXINFO => {
            let mmi = &mut *(lparam as *mut MINMAXINFO);
            mmi.ptMinTrackSize.x = scale(700, state.dpi);
            mmi.ptMinTrackSize.y = scale(460, state.dpi);
            0
        }
        WM_SIZE => {
            state.client_w = (lparam & 0xFFFF) as i16 as i32;
            state.client_h = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            InvalidateRect(hwnd, null(), 0);
            0
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam & 0xFFFF) as u32;
            if new_dpi >= 96 {
                state.dpi = new_dpi;
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &mut rc);
            let cw = (rc.right - rc.left).max(1);
            let ch = (rc.bottom - rc.top).max(1);
            state.client_w = cw;
            state.client_h = ch;

            let mem_dc = CreateCompatibleDC(hdc);
            if mem_dc != 0 {
                let bmp = CreateCompatibleBitmap(hdc, cw, ch);
                if bmp != 0 {
                    let old_bmp = SelectObject(mem_dc, bmp);
                    render_ui(state, mem_dc);
                    BitBlt(hdc, 0, 0, cw, ch, mem_dc, 0, 0, SRCCOPY);
                    SelectObject(mem_dc, old_bmp);
                    DeleteObject(bmp);
                }
                DeleteDC(mem_dc);
            } else {
                render_ui(state, hdc);
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_MOUSEWHEEL => {
            if state.mandatory_update.is_none() && state.drives.len() > 4 {
                let delta = ((wparam >> 16) & 0xFFFF) as i16;
                if delta < 0 && state.scroll_offset + 1 < state.drives.len() {
                    state.scroll_offset += 1;
                    InvalidateRect(hwnd, null(), 0);
                } else if delta > 0 && state.scroll_offset > 0 {
                    state.scroll_offset -= 1;
                    InvalidateRect(hwnd, null(), 0);
                }
            }
            0
        }
        WM_MOUSEMOVE => {
            if !state.tracking_mouse {
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                TrackMouseEvent(&mut tme);
                state.tracking_mouse = true;
            }
            let pt = POINT {
                x: (lparam & 0xFFFF) as i16 as i32,
                y: ((lparam >> 16) & 0xFFFF) as i16 as i32,
            };
            let new_hover = state
                .hitboxes
                .iter()
                .rev()
                .find(|hb| hb.enabled && hb.contains(pt.x, pt.y))
                .map(|hb| hb.action);
            if new_hover != state.hovered_action {
                state.hovered_action = new_hover;
                InvalidateRect(hwnd, null(), 0);
            }
            let cursor_id = if new_hover.is_some() {
                IDC_HAND
            } else {
                IDC_ARROW
            };
            windows_sys::Win32::UI::WindowsAndMessaging::SetCursor(LoadCursorW(0, cursor_id));
            0
        }
        WM_MOUSELEAVE => {
            state.tracking_mouse = false;
            if state.hovered_action.is_some() {
                state.hovered_action = None;
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_LBUTTONDOWN => {
            let px = (lparam & 0xFFFF) as i16 as i32;
            let py = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let clicked = state
                .hitboxes
                .iter()
                .rev()
                .find(|hb| hb.enabled && hb.contains(px, py))
                .map(|hb| hb.action);
            if let Some(action) = clicked {
                handle_action(state, action);
            }
            0
        }
        WM_DEVICECHANGE => {
            if wparam == DBT_DEVICEARRIVAL_EVT
                || wparam == DBT_DEVICEREMOVECOMPLETE_EVT
                || wparam == DBT_DEVNODES_CHANGED_EVT
            {
                trigger_refresh(state);
            }
            0
        }
        WM_APP_WORKER_DONE => {
            let boxed = Box::from_raw(lparam as *mut WorkerEvent);
            handle_worker_event(state, *boxed);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run_gui() -> Result<(), String> {
    enable_dpi_awareness_compat();
    let _gdiplus = GdiplusGuard::init()?;

    let hinstance = unsafe { GetModuleHandleW(null_mut()) };
    let big_icon = unsafe {
        LoadImageW(
            hinstance,
            1usize as *const u16,
            IMAGE_ICON,
            48,
            48,
            LR_SHARED,
        )
    };
    let small_icon = unsafe {
        LoadImageW(
            hinstance,
            1usize as *const u16,
            IMAGE_ICON,
            16,
            16,
            LR_DEFAULTSIZE | LR_SHARED,
        )
    };

    let cls_name = to_wide_null("UsbHddDiskSecurityXMainWnd");
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(main_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: big_icon,
        hCursor: unsafe { LoadCursorW(0, IDC_ARROW) },
        hbrBackground: 0,
        lpszMenuName: null(),
        lpszClassName: cls_name.as_ptr(),
        hIconSm: small_icon,
    };

    if unsafe { RegisterClassExW(&wc) } == 0 {
        return Err(format!(
            "Pencere sınıfı kaydedilemedi (Win32 hata: {})",
            unsafe { GetLastError() }
        ));
    }

    let settings = load_settings();
    let mut initial_logs = VecDeque::new();
    initial_logs.push_back(LogEntry {
        tone: LogTone::Info,
        text: format!("{APP_NAME} v{APP_VERSION} başlatıldı (sistem diski korumalı)."),
    });

    let win_w = 760;
    let win_h = 500;
    let scr_w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(win_w);
    let scr_h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(win_h);
    let pos_x = (scr_w - win_w) / 2;
    let pos_y = (scr_h - win_h) / 2;

    let mut state = Box::new(AppState {
        hwnd: 0,
        dpi: 96,
        client_w: win_w,
        client_h: win_h,
        settings,
        scope: ExecutionScope::SystemPcAllDrives,
        drives: Vec::new(),
        selected_idx: 0,
        user_selected_drive: false,
        scroll_offset: 0,
        busy: false,
        busy_label: String::new(),
        last_scan: None,
        logs: initial_logs,
        hitboxes: Vec::new(),
        hovered_action: None,
        tracking_mouse: false,
        big_icon,
        mandatory_update: None,
    });

    let title_w = to_wide_null(APP_NAME);
    let state_ptr = (&mut *state) as *mut AppState as *mut c_void;
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls_name.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            pos_x,
            pos_y,
            win_w,
            win_h,
            0,
            0,
            hinstance,
            state_ptr,
        )
    };
    if hwnd == 0 {
        return Err(format!(
            "Ana pencere oluşturulamadı (Win32 hata: {})",
            unsafe { GetLastError() }
        ));
    }

    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let _ = DestroyWindow;
    }

    Ok(())
}
