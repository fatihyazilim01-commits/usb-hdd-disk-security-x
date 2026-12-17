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
    DriveInfo, DriveScanResult, ExecutionScope, PartitionStyle, ProtectionMode, ReleaseInfo,
    ThreatScanReport, UpdateCheckResult, VaccineStatus,
};
use crate::core::updater::{
    check_latest_release, download_and_apply_update_with_progress, progress_ratio, UpdateProgress,
};
use crate::core::vaccine::{apply_autorun_vaccine, clean_drive_threats, scan_drive_threats};
use crate::ui::dialogs::{ask_yes_no, prompt_single_input, prompt_two_inputs, show_warn};
use crate::ui::graphics::{GdiplusGuard, GpCanvas, OrbVisualState};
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
enum NavTab {
    Protect,
    Disks,
    Tools,
    Logs,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionId {
    SwitchTab(NavTab),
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
    active_tab: NavTab,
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
        if self.logs.len() >= 14 {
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
        ActionId::SwitchTab(tab) => {
            state.active_tab = tab;
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::SelectDrive(idx) => {
            if idx < state.drives.len() {
                state.selected_idx = idx;
                state.user_selected_drive = true;
                state.active_tab = NavTab::Protect;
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
                "Multiboot bölümler korumaya alınıyor...".to_string()
            } else {
                "Multiboot bölümler Bakım Moduna alınıyor...".to_string()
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
                    "Temizlik için önce Bakım Modunu (korumayı durdur) açın.",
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
                state.push_log(LogTone::Warn, "Autorun aşısı için önce korumayı durdurun.");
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
                            "Akıllı Mod ({drive_letter}:\\ — {kind_txt}): Yalnızca bu disk gösteriliyor."
                        ),
                    );
                }
                ExecutionScope::SystemPcAllDrives => {
                    state.push_log(
                        LogTone::Info,
                        format!(
                            "Windows Modu: {} harici USB / HDD bölümü hazır.",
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
                            format!("{letter}:\\ temiz (Windows Kurulum autorun.inf korundu).")
                        } else {
                            format!("{letter}:\\ temiz; kısayol virüsü bulunmadı.")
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
                        "Windows Kurulum autorun.inf korunduğu için aşı atlandı.",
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
                        format!("Zorunlu güncelleme v{} başlatılıyor...", rel.version),
                    );
                    start_mandatory_update(state, rel);
                    return;
                }
                Err(e) => {
                    if silent_startup {
                        state.push_log(LogTone::Info, "Çevrimdışı mod — yerel koruma aktif.");
                    } else {
                        state.push_log(LogTone::Warn, format!("Güncelleme: {e}"));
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
                                "Sürüm {} indiriliyor ({} / {})",
                                m.release.version,
                                format_bytes(downloaded),
                                format_bytes(t)
                            ),
                            _ => format!(
                                "Sürüm {} indiriliyor ({})",
                                m.release.version,
                                format_bytes(downloaded)
                            ),
                        };
                    }
                    UpdateProgress::VerifyingHash => {
                        m.stage_text = "SHA-256 güvenlik imzası doğrulanıyor...".to_string();
                    }
                    UpdateProgress::Applying => {
                        m.stage_text = "Güncelleme uygulanıyor, yeniden başlatılıyor...".to_string();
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

fn draw_pill_btn(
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
    fg: u32,
    border: u32,
    enabled: bool,
    font_px: f32,
    radius: f32,
) {
    let is_hov = enabled && hovered == Some(action);
    let bg = if !enabled {
        theme::BTN_DISABLED
    } else if is_hov {
        bg_hover
    } else {
        bg_normal
    };
    let txt_c = if enabled { fg } else { theme::TEXT_MUTED };
    canvas.fill_round_rect(x as f32, y as f32, w as f32, h as f32, radius, bg);
    if border != 0 {
        canvas.draw_round_rect(
            x as f32,
            y as f32,
            w as f32,
            h as f32,
            radius,
            if is_hov { theme::BORDER_ACTIVE } else { border },
            1.0,
        );
    }
    canvas.draw_text_ellipsis(
        label,
        (x + 6) as f32,
        y as f32,
        (w - 12) as f32,
        h as f32,
        font_px,
        true,
        txt_c,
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
    if border != 0 {
        canvas.draw_round_rect(x as f32, y as f32, w as f32, h as f32, radius, border, 1.0);
    }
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

fn render_header_and_banner(
    state: &mut AppState,
    canvas: &GpCanvas,
    w: i32,
    pad: i32,
) -> i32 {
    let dpi = state.dpi;
    let header_h = scale(62, dpi);
    let icon_sz = scale(28, dpi);
    let icon_y = scale(15, dpi);

    canvas.draw_hicon(state.big_icon, pad, icon_y, icon_sz, icon_sz);

    let tx = pad + icon_sz + scale(11, dpi);
    canvas.draw_text_ellipsis(
        "USB Security X",
        tx as f32,
        scale(11, dpi) as f32,
        scale(128, dpi) as f32,
        scale(22, dpi) as f32,
        scalef(15.5, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        &format!("v{APP_VERSION}"),
        (tx + scale(126, dpi)) as f32,
        scale(14, dpi) as f32,
        scale(52, dpi) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::TEXT_MUTED,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "Tak. Kilitle. Güvende kal.",
        tx as f32,
        scale(34, dpi) as f32,
        scale(185, dpi) as f32,
        scale(17, dpi) as f32,
        scalef(11.0, dpi),
        false,
        theme::TEXT_SECONDARY,
        false,
        true,
    );

    // Top-right status pill (`• Devre dışı` / `• Korumalı` / `• Beklemede` / `• Disk yok`)
    let (pill_bg, pill_fg, pill_txt) = match state.selected_drive() {
        Some(d) => match classify_protection_mode(d) {
            ProtectionMode::ProtectedGptPortable | ProtectionMode::ProtectedMbrLocal => {
                (theme::STATUS_ON_BG, theme::STATUS_ON_FG, "Korumalı")
            }
            ProtectionMode::ProtectedAclOnly | ProtectionMode::PendingRemount => {
                (theme::STATUS_WAIT_BG, theme::STATUS_WAIT_FG, "Beklemede")
            }
            ProtectionMode::WritableMaintenance => {
                (theme::STATUS_OFF_BG, theme::STATUS_OFF_FG, "Devre dışı")
            }
        },
        None => (theme::BTN_SEC_BG, theme::TEXT_MUTED, "Disk yok"),
    };

    let pill_w = scale(98, dpi);
    let pill_h = scale(26, dpi);
    let pill_x = w - pad - pill_w;
    let pill_y = scale(18, dpi);
    canvas.fill_round_rect(
        pill_x as f32,
        pill_y as f32,
        pill_w as f32,
        pill_h as f32,
        scalef(13.0, dpi),
        pill_bg,
    );
    let dot_sz = scale(6, dpi);
    canvas.fill_ellipse(
        (pill_x + scale(11, dpi)) as f32,
        (pill_y + (pill_h - dot_sz) / 2) as f32,
        dot_sz as f32,
        dot_sz as f32,
        pill_fg,
    );
    canvas.draw_text_ellipsis(
        pill_txt,
        (pill_x + scale(21, dpi)) as f32,
        pill_y as f32,
        (pill_w - scale(27, dpi)) as f32,
        pill_h as f32,
        scalef(11.0, dpi),
        true,
        pill_fg,
        false,
        true,
    );

    // Top Contextual Banner (Shroudly-style cyan-bordered dark card)
    let banner_y = header_h + scale(4, dpi);
    let banner_h = scale(56, dpi);
    let banner_w = w - pad * 2;
    canvas.fill_round_rect(
        pad as f32,
        banner_y as f32,
        banner_w as f32,
        banner_h as f32,
        scalef(11.0, dpi),
        theme::BG_BANNER_CYAN,
    );
    canvas.draw_round_rect(
        pad as f32,
        banner_y as f32,
        banner_w as f32,
        banner_h as f32,
        scalef(11.0, dpi),
        theme::BORDER_BANNER_CYAN,
        1.1,
    );

    if let Some(m) = &state.mandatory_update {
        let r_cx = (pad + scale(20, dpi)) as f32;
        let r_cy = (banner_y + banner_h / 2) as f32;
        canvas.draw_refresh_icon(r_cx, r_cy, scalef(7.5, dpi), theme::ACCENT_CYAN);
        canvas.draw_text_ellipsis(
            &format!("Sürüm {} zorunlu güncellemesi", m.release.version),
            (pad + scale(38, dpi)) as f32,
            (banner_y + scale(8, dpi)) as f32,
            (banner_w - scale(52, dpi)) as f32,
            scale(19, dpi) as f32,
            scalef(12.0, dpi),
            true,
            theme::TEXT_PRIMARY,
            false,
            true,
        );
        canvas.draw_text_ellipsis(
            &m.stage_text,
            (pad + scale(38, dpi)) as f32,
            (banner_y + scale(28, dpi)) as f32,
            (banner_w - scale(52, dpi)) as f32,
            scale(18, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::ACCENT_CYAN,
            false,
            true,
        );
    } else if let Some(d) = state.selected_drive().cloned() {
        let not_busy = !state.busy;
        let k_w = scale(48, dpi);
        let k_h = scale(20, dpi);
        let k_x = pad + scale(12, dpi);
        let k_y = banner_y + (banner_h - k_h) / 2;
        draw_micro_pill(
            canvas,
            k_x,
            k_y,
            k_w,
            k_h,
            d.media_kind.short_badge(),
            theme::ACCENT_CYAN_SOFT,
            theme::ACCENT_CYAN,
            theme::BORDER_BANNER_CYAN,
            scalef(9.5, dpi),
            scalef(5.0, dpi),
        );

        let act_w = scale(84, dpi);
        let act_h = scale(30, dpi);
        let act_x = pad + banner_w - scale(12, dpi) - act_w;
        let act_y = banner_y + (banner_h - act_h) / 2;

        let mid_x = k_x + k_w + scale(10, dpi);
        let mid_w = act_x - mid_x - scale(10, dpi);
        let title = if d.hardware_model.is_empty() {
            format!("{}:\\  {}", d.letter, d.label)
        } else {
            format!("{}:\\  {} ({})", d.letter, d.label, d.hardware_model)
        };
        let multi = if d.is_multiboot_disk {
            format!(" • {} Bölüm", d.disk_partition_count)
        } else {
            String::new()
        };
        let sub = format!(
            "{} • {} • {}{}",
            d.partition_style.display_name(),
            d.filesystem,
            format_bytes(d.total_bytes),
            multi
        );

        canvas.draw_text_ellipsis(
            &title,
            mid_x as f32,
            (banner_y + scale(10, dpi)) as f32,
            mid_w as f32,
            scale(19, dpi) as f32,
            scalef(12.0, dpi),
            true,
            theme::TEXT_PRIMARY,
            false,
            true,
        );
        canvas.draw_text_ellipsis(
            &sub,
            mid_x as f32,
            (banner_y + scale(30, dpi)) as f32,
            mid_w as f32,
            scale(17, dpi) as f32,
            scalef(10.5, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );

        let (btn_lbl, btn_act) = if matches!(state.scope, ExecutionScope::SystemPcAllDrives)
            && state.drives.len() >= 2
        {
            ("Değiştir", ActionId::SwitchTab(NavTab::Disks))
        } else {
            ("Yenile", ActionId::Refresh)
        };
        draw_pill_btn(
            canvas,
            &mut state.hitboxes,
            state.hovered_action,
            act_x,
            act_y,
            act_w,
            act_h,
            btn_lbl,
            btn_act,
            theme::CTA_SKY,
            theme::CTA_SKY_HOVER,
            theme::TEXT_DARK,
            0,
            not_busy,
            scalef(11.5, dpi),
            scalef(7.0, dpi),
        );
    } else {
        let r_cx = (pad + scale(20, dpi)) as f32;
        let r_cy = (banner_y + banner_h / 2) as f32;
        canvas.draw_refresh_icon(r_cx, r_cy, scalef(7.5, dpi), theme::ACCENT_CYAN);
        let act_w = scale(84, dpi);
        let act_h = scale(30, dpi);
        let act_x = pad + banner_w - scale(12, dpi) - act_w;
        let act_y = banner_y + (banner_h - act_h) / 2;

        canvas.draw_text_ellipsis(
            "USB veya Harici HDD Bekleniyor",
            (pad + scale(38, dpi)) as f32,
            (banner_y + scale(10, dpi)) as f32,
            (act_x - pad - scale(46, dpi)) as f32,
            scale(19, dpi) as f32,
            scalef(12.0, dpi),
            true,
            theme::TEXT_PRIMARY,
            false,
            true,
        );
        canvas.draw_text_ellipsis(
            "Takıldığında otomatik olarak algılanır",
            (pad + scale(38, dpi)) as f32,
            (banner_y + scale(30, dpi)) as f32,
            (act_x - pad - scale(46, dpi)) as f32,
            scale(17, dpi) as f32,
            scalef(10.5, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );
        draw_pill_btn(
            canvas,
            &mut state.hitboxes,
            state.hovered_action,
            act_x,
            act_y,
            act_w,
            act_h,
            "Yenile",
            ActionId::Refresh,
            theme::CTA_SKY,
            theme::CTA_SKY_HOVER,
            theme::TEXT_DARK,
            0,
            !state.busy,
            scalef(11.5, dpi),
            scalef(7.0, dpi),
        );
    }

    banner_y + banner_h
}

fn render_tab_protect(
    state: &mut AppState,
    canvas: &GpCanvas,
    w: i32,
    top: i32,
    bottom: i32,
    pad: i32,
) {
    let dpi = state.dpi;
    let body_h = (bottom - top).max(scale(320, dpi));
    let cx = w as f32 * 0.5;
    let orb_r = scalef(70.0, dpi).min(body_h as f32 * 0.18);
    let orb_cy = top as f32 + body_h as f32 * 0.30;

    let not_busy = !state.busy && state.mandatory_update.is_none();

    if let Some(d) = state.selected_drive().cloned() {
        let mode = classify_protection_mode(&d);
        let siblings = collect_sibling_lockable_drives(&state.drives, &d);
        let has_multi = siblings.len() >= 2;

        let (orb_state, headline, subtitle) = match mode {
            ProtectionMode::ProtectedGptPortable => (
                OrbVisualState::Protected,
                "Korunuyor",
                format!(
                    "Defender ve virüsler dosya silemez • {}",
                    d.media_kind.display_name()
                ),
            ),
            ProtectionMode::ProtectedMbrLocal => (
                OrbVisualState::Protected,
                "Korunuyor",
                format!(
                    "Bu bilgisayarda salt-okunur kilit aktif • {}",
                    d.media_kind.display_name()
                ),
            ),
            ProtectionMode::ProtectedAclOnly => (
                OrbVisualState::Pending,
                "Kısmi Koruma",
                "Tam Defender engeli için salt-okunur kilidi başlatın".to_string(),
            ),
            ProtectionMode::PendingRemount => (
                OrbVisualState::Pending,
                "Çıkarıp Takın",
                "Kilit yazıldı • Yeniden bağlandığında aktifleşecek".to_string(),
            ),
            ProtectionMode::WritableMaintenance => (
                OrbVisualState::Unprotected,
                "Korunmuyor",
                "Disk yazılabilir • Virüs ve silmeye açık".to_string(),
            ),
        };

        canvas.draw_hero_orb(cx, orb_cy, orb_r, orb_state);

        let title_y = orb_cy + orb_r + scale(22, dpi) as f32;
        canvas.draw_text_ellipsis(
            headline,
            pad as f32,
            title_y,
            (w - pad * 2) as f32,
            scale(34, dpi) as f32,
            scalef(25.0, dpi),
            true,
            theme::TEXT_PRIMARY,
            true,
            true,
        );

        let sub_y = title_y + scale(36, dpi) as f32;
        canvas.draw_text_ellipsis(
            &subtitle,
            pad as f32,
            sub_y,
            (w - pad * 2) as f32,
            scale(20, dpi) as f32,
            scalef(12.5, dpi),
            false,
            theme::TEXT_SECONDARY,
            true,
            true,
        );

        // Primary Signature Pill CTA Button (`Korumayı başlat` / `Korumayı durdur`)
        let btn_w = scale(314, dpi).min(w - pad * 2);
        let btn_h = scale(48, dpi);
        let btn_x = (w - btn_w) / 2;
        let btn_y = (sub_y + scale(34, dpi) as f32) as i32;

        let (cta_action, cta_label, cta_top, cta_bot, cta_hov_top, cta_hov_bot, cta_fg, cta_enabled) =
            if has_multi {
                let any_unlocked = siblings
                    .iter()
                    .any(|s| !classify_protection_mode(s).is_protected());
                if any_unlocked {
                    (
                        ActionId::ToggleWholeDiskProtect,
                        format!("Tüm Diski Koru ({} Bölüm)", siblings.len()),
                        theme::GRAD_CYAN_TOP,
                        theme::GRAD_CYAN_BOT,
                        theme::GRAD_CYAN_HOVER_TOP,
                        theme::GRAD_CYAN_HOVER_BOT,
                        theme::TEXT_DARK,
                        not_busy,
                    )
                } else {
                    (
                        ActionId::ToggleWholeDiskProtect,
                        format!("Korumayı durdur ({} Bölüm)", siblings.len()),
                        theme::GRAD_AMBER_TOP,
                        theme::GRAD_AMBER_BOT,
                        theme::GRAD_AMBER_HOVER_TOP,
                        theme::GRAD_AMBER_HOVER_BOT,
                        theme::TEXT_DARK,
                        not_busy,
                    )
                }
            } else if mode.is_protected() {
                (
                    ActionId::ToggleProtect,
                    "Korumayı durdur".to_string(),
                    theme::GRAD_AMBER_TOP,
                    theme::GRAD_AMBER_BOT,
                    theme::GRAD_AMBER_HOVER_TOP,
                    theme::GRAD_AMBER_HOVER_BOT,
                    theme::TEXT_DARK,
                    not_busy && !d.is_efi_or_reserved,
                )
            } else {
                (
                    ActionId::ToggleProtect,
                    "Korumayı başlat".to_string(),
                    theme::GRAD_CYAN_TOP,
                    theme::GRAD_CYAN_BOT,
                    theme::GRAD_CYAN_HOVER_TOP,
                    theme::GRAD_CYAN_HOVER_BOT,
                    theme::TEXT_DARK,
                    not_busy && !d.is_efi_or_reserved,
                )
            };

        let is_hov = cta_enabled && state.hovered_action == Some(cta_action);
        if cta_enabled {
            let (t, b) = if is_hov {
                (cta_hov_top, cta_hov_bot)
            } else {
                (cta_top, cta_bot)
            };
            canvas.fill_round_rect_gradient(
                btn_x as f32,
                btn_y as f32,
                btn_w as f32,
                btn_h as f32,
                scalef(12.0, dpi),
                t,
                b,
            );
        } else {
            canvas.fill_round_rect(
                btn_x as f32,
                btn_y as f32,
                btn_w as f32,
                btn_h as f32,
                scalef(12.0, dpi),
                theme::BTN_DISABLED,
            );
        }

        let txt_col = if cta_enabled { cta_fg } else { theme::TEXT_MUTED };
        let p_rad = scalef(7.0, dpi);
        let approx_text_offset = scale(72, dpi);
        let p_cx = (btn_x + btn_w / 2 - approx_text_offset) as f32;
        let p_cy = (btn_y + btn_h / 2) as f32;
        canvas.draw_power_icon(p_cx, p_cy, p_rad, txt_col, scalef(2.0, dpi));
        canvas.draw_text_ellipsis(
            &cta_label,
            (btn_x + scale(20, dpi)) as f32,
            btn_y as f32,
            (btn_w - scale(26, dpi)) as f32,
            btn_h as f32,
            scalef(14.5, dpi),
            true,
            txt_col,
            true,
            true,
        );
        state.hitboxes.push(HitBox {
            x: btn_x,
            y: btn_y,
            w: btn_w,
            h: btn_h,
            action: cta_action,
            enabled: cta_enabled,
        });

        // Secondary subtle centered link below CTA (mirrors `Shroudly'yi destekle`)
        let link_y = btn_y + btn_h + scale(14, dpi);
        let link_w = scale(260, dpi);
        let link_x = (w - link_w) / 2;
        let link_h = scale(24, dpi);
        let (sec_label, sec_action, sec_enabled) = if has_multi && d.partition_style == PartitionStyle::Gpt {
            let lbl = if mode.is_protected() {
                format!("Sadece {}:\\ bölümünü aç", d.letter)
            } else {
                format!("Sadece {}:\\ bölümünü kilitle", d.letter)
            };
            (lbl, ActionId::ToggleProtect, not_busy && !d.is_efi_or_reserved)
        } else {
            (
                "⚡  Hızlı tehdit ve kısayol taraması".to_string(),
                ActionId::ScanThreats,
                not_busy,
            )
        };
        let sec_hov = sec_enabled && state.hovered_action == Some(sec_action);
        canvas.draw_text_ellipsis(
            &sec_label,
            link_x as f32,
            link_y as f32,
            link_w as f32,
            link_h as f32,
            scalef(12.0, dpi),
            false,
            if sec_hov {
                theme::ACCENT_CYAN
            } else {
                theme::TEXT_SECONDARY
            },
            true,
            true,
        );
        state.hitboxes.push(HitBox {
            x: link_x,
            y: link_y,
            w: link_w,
            h: link_h,
            action: sec_action,
            enabled: sec_enabled,
        });
    } else {
        canvas.draw_hero_orb(cx, orb_cy, orb_r, OrbVisualState::Empty);
        let title_y = orb_cy + orb_r + scale(22, dpi) as f32;
        canvas.draw_text_ellipsis(
            "Disk Takılı Değil",
            pad as f32,
            title_y,
            (w - pad * 2) as f32,
            scale(34, dpi) as f32,
            scalef(23.0, dpi),
            true,
            theme::TEXT_PRIMARY,
            true,
            true,
        );
        canvas.draw_text_ellipsis(
            "Korumak istediğiniz USB bellek veya harici HDD'yi takın",
            pad as f32,
            title_y + scale(36, dpi) as f32,
            (w - pad * 2) as f32,
            scale(22, dpi) as f32,
            scalef(12.0, dpi),
            false,
            theme::TEXT_SECONDARY,
            true,
            true,
        );
    }

    // Subtle 1-line inline toast just above the bottom nav
    let toast_y = bottom - scale(26, dpi);
    if state.busy {
        canvas.draw_text_ellipsis(
            &state.busy_label,
            pad as f32,
            toast_y as f32,
            (w - pad * 2) as f32,
            scale(20, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::ACCENT_CYAN,
            true,
            true,
        );
    } else if let Some(last) = state.logs.back() {
        let col = match last.tone {
            LogTone::Info => theme::TEXT_MUTED,
            LogTone::Success => theme::SUCCESS_GREEN,
            LogTone::Warn => theme::WARN_AMBER,
            LogTone::Error => theme::DANGER_RED,
        };
        canvas.draw_text_ellipsis(
            &last.text,
            pad as f32,
            toast_y as f32,
            (w - pad * 2) as f32,
            scale(20, dpi) as f32,
            scalef(10.5, dpi),
            false,
            col,
            true,
            true,
        );
    }
}

fn render_tab_disks(
    state: &mut AppState,
    canvas: &GpCanvas,
    w: i32,
    top: i32,
    bottom: i32,
    pad: i32,
) {
    let dpi = state.dpi;
    let hdr_y = top + scale(10, dpi);
    let hdr_txt = match state.scope {
        ExecutionScope::ScopedToHostDisk { drive_letter } => {
            format!("BU DİSK ({drive_letter}:\\)")
        }
        ExecutionScope::SystemPcAllDrives => {
            format!("HARİCİ USB & HDD ({})", state.drives.len())
        }
    };
    canvas.draw_text_ellipsis(
        &hdr_txt,
        pad as f32,
        hdr_y as f32,
        (w - pad * 2 - scale(90, dpi)) as f32,
        scale(24, dpi) as f32,
        scalef(11.5, dpi),
        true,
        theme::TEXT_SECONDARY,
        false,
        true,
    );
    draw_pill_btn(
        canvas,
        &mut state.hitboxes,
        state.hovered_action,
        w - pad - scale(76, dpi),
        hdr_y,
        scale(76, dpi),
        scale(24, dpi),
        "Yenile",
        ActionId::Refresh,
        theme::BTN_SEC_BG,
        theme::BTN_SEC_HOVER,
        theme::TEXT_PRIMARY,
        theme::BORDER_CARD,
        !state.busy,
        scalef(11.0, dpi),
        scalef(6.0, dpi),
    );

    let list_y = hdr_y + scale(32, dpi);
    let card_w = w - pad * 2;
    let card_h = scale(72, dpi);
    let gap = scale(9, dpi);

    if state.drives.is_empty() {
        canvas.fill_round_rect(
            pad as f32,
            list_y as f32,
            card_w as f32,
            scale(96, dpi) as f32,
            scalef(10.0, dpi),
            theme::BG_CARD,
        );
        canvas.draw_text(
            "Takılı harici USB veya HDD bulunamadı.",
            pad as f32,
            list_y as f32,
            card_w as f32,
            scale(96, dpi) as f32,
            scalef(12.5, dpi),
            false,
            theme::TEXT_MUTED,
            true,
            true,
        );
        return;
    }

    let reserve_map = state
        .selected_drive()
        .map(|d| d.disk_partitions.len() >= 2)
        .unwrap_or(false);
    let list_limit = if reserve_map {
        bottom - scale(66, dpi)
    } else {
        bottom - scale(8, dpi)
    };

    let start = state.scroll_offset.min(state.drives.len().saturating_sub(1));
    for (vis_idx, idx) in (start..state.drives.len()).enumerate() {
        let d = &state.drives[idx];
        let cy = list_y + (vis_idx as i32) * (card_h + gap);
        if cy + card_h > list_limit {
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
            pad as f32,
            cy as f32,
            card_w as f32,
            card_h as f32,
            scalef(10.0, dpi),
            bg,
        );
        canvas.draw_round_rect(
            pad as f32,
            cy as f32,
            card_w as f32,
            card_h as f32,
            scalef(10.0, dpi),
            border,
            if selected { 1.3 } else { 1.0 },
        );

        let mode = classify_protection_mode(d);
        let (st_bg, st_fg, st_txt) = match mode {
            ProtectionMode::ProtectedGptPortable | ProtectionMode::ProtectedMbrLocal => {
                (theme::STATUS_ON_BG, theme::STATUS_ON_FG, "Korumalı")
            }
            ProtectionMode::ProtectedAclOnly | ProtectionMode::PendingRemount => {
                (theme::STATUS_WAIT_BG, theme::STATUS_WAIT_FG, "Beklemede")
            }
            ProtectionMode::WritableMaintenance => {
                (theme::STATUS_OFF_BG, theme::STATUS_OFF_FG, "Devre dışı")
            }
        };

        let inner = scale(12, dpi);
        let st_w = scale(76, dpi);
        let st_h = scale(20, dpi);
        draw_micro_pill(
            canvas,
            pad + card_w - inner - st_w,
            cy + scale(10, dpi),
            st_w,
            st_h,
            st_txt,
            st_bg,
            st_fg,
            0,
            scalef(10.0, dpi),
            scalef(10.0, dpi),
        );

        let title = if d.hardware_model.is_empty() {
            format!("{}:\\  {}", d.letter, d.label)
        } else {
            format!("{}:\\  {} • {}", d.letter, d.label, d.hardware_model)
        };
        canvas.draw_text_ellipsis(
            &title,
            (pad + inner) as f32,
            (cy + scale(9, dpi)) as f32,
            (card_w - inner * 2 - st_w - scale(8, dpi)) as f32,
            scale(20, dpi) as f32,
            scalef(12.5, dpi),
            true,
            theme::TEXT_PRIMARY,
            false,
            true,
        );

        let multi = if d.is_multiboot_disk { " • MULTİ" } else { "" };
        let sub = format!(
            "{}{multi} • {} • {} • {}",
            d.media_kind.short_badge(),
            d.partition_style.display_name(),
            d.filesystem,
            format_bytes(d.total_bytes)
        );
        canvas.draw_text_ellipsis(
            &sub,
            (pad + inner) as f32,
            (cy + scale(32, dpi)) as f32,
            (card_w - inner * 2) as f32,
            scale(18, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );

        let bar_y = cy + scale(56, dpi);
        let bar_w = card_w - inner * 2;
        let bar_h = scale(5, dpi);
        canvas.fill_round_rect(
            (pad + inner) as f32,
            bar_y as f32,
            bar_w as f32,
            bar_h as f32,
            scalef(2.5, dpi),
            theme::BORDER_SUBTLE,
        );
        if d.total_bytes > 0 {
            let ratio = (d.used_bytes() as f64 / d.total_bytes as f64).clamp(0.03, 1.0);
            canvas.fill_round_rect(
                (pad + inner) as f32,
                bar_y as f32,
                (bar_w as f64 * ratio) as f32,
                bar_h as f32,
                scalef(2.5, dpi),
                theme::CTA_SKY,
            );
        }

        state.hitboxes.push(HitBox {
            x: pad,
            y: cy,
            w: card_w,
            h: card_h,
            action: ActionId::SelectDrive(idx),
            enabled: true,
        });
    }

    if let Some(sel) = state.selected_drive() {
        if sel.disk_partitions.len() >= 2 {
            let map_y = bottom - scale(56, dpi);
            canvas.draw_text_ellipsis(
                "SEÇİLİ DİSK BÖLÜM HARİTASI",
                pad as f32,
                map_y as f32,
                card_w as f32,
                scale(16, dpi) as f32,
                scalef(9.5, dpi),
                true,
                theme::TEXT_MUTED,
                false,
                true,
            );
            let mut px = pad;
            let py = map_y + scale(20, dpi);
            let ph = scale(22, dpi);
            for p in &sel.disk_partitions {
                let who = match p.drive_letter {
                    Some(l) => format!("{l}:\\"),
                    None => "Gizli".to_string(),
                };
                let role = if p.is_efi_or_boot_helper {
                    "EFI ✓".to_string()
                } else {
                    p.filesystem.clone().unwrap_or_else(|| "Bölüm".to_string())
                };
                let chip = format!("{}: {} {}", p.partition_number, who, role);
                let cw = scale(92, dpi).min(pad + card_w - px);
                if cw < scale(56, dpi) {
                    break;
                }
                let is_curr = p.drive_letter == Some(sel.letter);
                draw_micro_pill(
                    canvas,
                    px,
                    py,
                    cw,
                    ph,
                    &chip,
                    if is_curr { theme::ACCENT_CYAN_SOFT } else { theme::BG_CARD },
                    if p.is_efi_or_boot_helper {
                        theme::SUCCESS_GREEN
                    } else if is_curr {
                        theme::ACCENT_CYAN
                    } else {
                        theme::TEXT_SECONDARY
                    },
                    if is_curr { theme::BORDER_ACTIVE } else { theme::BORDER_SUBTLE },
                    scalef(9.5, dpi),
                    scalef(6.0, dpi),
                );
                px += cw + scale(6, dpi);
            }
        }
    }
}

fn render_tab_tools(
    state: &mut AppState,
    canvas: &GpCanvas,
    w: i32,
    top: i32,
    _bottom: i32,
    pad: i32,
) {
    let dpi = state.dpi;
    let hdr_y = top + scale(10, dpi);
    let sel = state.selected_drive().cloned();
    let hdr_txt = match &sel {
        Some(d) => format!("BÜTÜNLÜK & VİRÜS ARAÇLARI ({}:\\)", d.letter),
        None => "BÜTÜNLÜK & VİRÜS ARAÇLARI".to_string(),
    };
    canvas.draw_text_ellipsis(
        &hdr_txt,
        pad as f32,
        hdr_y as f32,
        (w - pad * 2) as f32,
        scale(22, dpi) as f32,
        scalef(11.5, dpi),
        true,
        theme::TEXT_SECONDARY,
        false,
        true,
    );

    let not_busy = !state.busy && sel.is_some();
    let writable = sel.as_ref().map(|d| !d.volume_is_read_only).unwrap_or(false);
    let has_manifest = sel.as_ref().map(|d| d.has_manifest).unwrap_or(false);
    let has_vaccine = sel.as_ref().map(|d| d.has_autorun_vaccine).unwrap_or(false);

    let items: [(&str, &str, &str, ActionId, bool); 5] = [
        (
            "BLAKE3 İmza Oluştur",
            "Program dosyalarının temiz durum özetini alır",
            if has_manifest { "Güncelle" } else { "İmza Al" },
            ActionId::SnapshotManifest,
            not_busy,
        ),
        (
            "Bütünlüğü Doğrula",
            "Değişen, eklenen veya silinen dosyaları yakalar",
            "Doğrula",
            ActionId::VerifyManifest,
            not_busy && has_manifest,
        ),
        (
            "Kısayol & Autorun Tara",
            "Gizli klasörleri ve zararlı .lnk/.vbs dosyalarını tarar",
            "Tara",
            ActionId::ScanThreats,
            not_busy,
        ),
        (
            "Karantina ve Temizlik",
            "Gizlenen klasörleri açar, şüphelileri karantinaya alır",
            "Temizle",
            ActionId::CleanThreats,
            not_busy && writable,
        ),
        (
            "Autorun.inf Aşısı",
            "Klasik USB solucanlarının kök dizine tutunmasını önler",
            if has_vaccine { "Aktif ✓" } else { "Uygula" },
            ActionId::ApplyVaccine,
            not_busy && writable,
        ),
    ];

    let card_w = w - pad * 2;
    let card_h = scale(62, dpi);
    let gap = scale(9, dpi);
    let start_y = hdr_y + scale(30, dpi);

    for (i, (title, desc, btn_lbl, action, enabled)) in items.iter().enumerate() {
        let cy = start_y + (i as i32) * (card_h + gap);
        canvas.fill_round_rect(
            pad as f32,
            cy as f32,
            card_w as f32,
            card_h as f32,
            scalef(10.0, dpi),
            theme::BG_CARD,
        );
        canvas.draw_round_rect(
            pad as f32,
            cy as f32,
            card_w as f32,
            card_h as f32,
            scalef(10.0, dpi),
            theme::BORDER_SUBTLE,
            1.0,
        );

        let btn_w = scale(88, dpi);
        let btn_h = scale(30, dpi);
        let btn_x = pad + card_w - scale(12, dpi) - btn_w;
        let btn_y = cy + (card_h - btn_h) / 2;
        let text_w = btn_x - (pad + scale(14, dpi)) - scale(10, dpi);

        canvas.draw_text_ellipsis(
            title,
            (pad + scale(14, dpi)) as f32,
            (cy + scale(11, dpi)) as f32,
            text_w as f32,
            scale(20, dpi) as f32,
            scalef(12.5, dpi),
            true,
            theme::TEXT_PRIMARY,
            false,
            true,
        );
        canvas.draw_text_ellipsis(
            desc,
            (pad + scale(14, dpi)) as f32,
            (cy + scale(33, dpi)) as f32,
            text_w as f32,
            scale(18, dpi) as f32,
            scalef(10.5, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );

        draw_pill_btn(
            canvas,
            &mut state.hitboxes,
            state.hovered_action,
            btn_x,
            btn_y,
            btn_w,
            btn_h,
            btn_lbl,
            *action,
            theme::BTN_SEC_BG,
            theme::BTN_SEC_HOVER,
            if *action == ActionId::ApplyVaccine && has_vaccine {
                theme::SUCCESS_GREEN
            } else {
                theme::TEXT_PRIMARY
            },
            theme::BORDER_CARD,
            *enabled,
            scalef(11.0, dpi),
            scalef(7.0, dpi),
        );
    }
}

fn render_tab_logs(
    state: &AppState,
    canvas: &GpCanvas,
    w: i32,
    top: i32,
    bottom: i32,
    pad: i32,
) {
    let dpi = state.dpi;
    let hdr_y = top + scale(10, dpi);
    canvas.draw_text_ellipsis(
        "İŞLEM KAYITLARI",
        pad as f32,
        hdr_y as f32,
        (w - pad * 2) as f32,
        scale(22, dpi) as f32,
        scalef(11.5, dpi),
        true,
        theme::TEXT_SECONDARY,
        false,
        true,
    );

    let panel_y = hdr_y + scale(30, dpi);
    let panel_w = w - pad * 2;
    let panel_h = (bottom - panel_y - scale(10, dpi)).max(scale(200, dpi));
    canvas.fill_round_rect(
        pad as f32,
        panel_y as f32,
        panel_w as f32,
        panel_h as f32,
        scalef(11.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        pad as f32,
        panel_y as f32,
        panel_w as f32,
        panel_h as f32,
        scalef(11.0, dpi),
        theme::BORDER_SUBTLE,
        1.0,
    );

    let row_h = scale(28, dpi);
    let inner_pad = scale(14, dpi);
    let dot_sz = scale(7, dpi);
    let max_rows = ((panel_h - scale(20, dpi)) / row_h).max(1) as usize;
    let entries: Vec<&LogEntry> = state.logs.iter().rev().take(max_rows).collect();

    for (i, entry) in entries.into_iter().rev().enumerate() {
        let ry = panel_y + scale(12, dpi) + (i as i32) * row_h;
        let col = match entry.tone {
            LogTone::Info => theme::ACCENT_CYAN,
            LogTone::Success => theme::SUCCESS_GREEN,
            LogTone::Warn => theme::WARN_AMBER,
            LogTone::Error => theme::DANGER_RED,
        };
        canvas.fill_ellipse(
            (pad + inner_pad) as f32,
            (ry + (row_h - dot_sz) / 2) as f32,
            dot_sz as f32,
            dot_sz as f32,
            col,
        );
        canvas.draw_text_ellipsis(
            &entry.text,
            (pad + inner_pad + dot_sz + scale(10, dpi)) as f32,
            ry as f32,
            (panel_w - inner_pad * 2 - dot_sz - scale(10, dpi)) as f32,
            row_h as f32,
            scalef(11.5, dpi),
            false,
            theme::TEXT_PRIMARY,
            false,
            true,
        );
    }
}

fn render_tab_settings(
    state: &mut AppState,
    canvas: &GpCanvas,
    w: i32,
    top: i32,
    _bottom: i32,
    pad: i32,
) {
    let dpi = state.dpi;
    let hdr_y = top + scale(10, dpi);
    canvas.draw_text_ellipsis(
        "AYARLAR & GÜVENLİK",
        pad as f32,
        hdr_y as f32,
        (w - pad * 2) as f32,
        scale(22, dpi) as f32,
        scalef(11.5, dpi),
        true,
        theme::TEXT_SECONDARY,
        false,
        true,
    );

    let card_w = w - pad * 2;
    let card_h = scale(68, dpi);
    let gap = scale(10, dpi);
    let mut cy = hdr_y + scale(30, dpi);

    // Card 1: NTFS ACL toggle switch
    canvas.fill_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::BORDER_SUBTLE,
        1.0,
    );
    let sw_w = scale(38, dpi);
    let sw_h = scale(20, dpi);
    let sw_x = pad + card_w - scale(14, dpi) - sw_w;
    let sw_y = cy + (card_h - sw_h) / 2;
    canvas.draw_text_ellipsis(
        "NTFS Ek İzin Kilidi (ACL)",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(13, dpi)) as f32,
        (sw_x - pad - scale(24, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(12.5, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "NTFS bölümlerde kök dizin yazma/silme ACL kilidi uygular",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(36, dpi)) as f32,
        (sw_x - pad - scale(24, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::TEXT_SECONDARY,
        false,
        true,
    );
    canvas.draw_toggle_switch(
        sw_x as f32,
        sw_y as f32,
        sw_w as f32,
        sw_h as f32,
        state.settings.enable_ntfs_acl_on_protect,
        !state.busy,
    );
    state.hitboxes.push(HitBox {
        x: pad,
        y: cy,
        w: card_w,
        h: card_h,
        action: ActionId::ToggleNtfsAcl,
        enabled: !state.busy,
    });

    // Card 2: PIN Protection
    cy += card_h + gap;
    canvas.fill_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::BORDER_SUBTLE,
        1.0,
    );
    let btn_w = scale(94, dpi);
    let btn_h = scale(30, dpi);
    let btn_x = pad + card_w - scale(14, dpi) - btn_w;
    let btn_y = cy + (card_h - btn_h) / 2;
    canvas.draw_text_ellipsis(
        if state.settings.has_pin() {
            "Yönetici PIN Kilidi (Aktif)"
        } else {
            "Yönetici PIN Kilidi"
        },
        (pad + scale(14, dpi)) as f32,
        (cy + scale(13, dpi)) as f32,
        (btn_x - pad - scale(24, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(12.5, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "Korumayı durdururken yönetici PIN doğrulaması ister",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(36, dpi)) as f32,
        (btn_x - pad - scale(24, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::TEXT_SECONDARY,
        false,
        true,
    );
    draw_pill_btn(
        canvas,
        &mut state.hitboxes,
        state.hovered_action,
        btn_x,
        btn_y,
        btn_w,
        btn_h,
        if state.settings.has_pin() { "Yönet" } else { "PIN Ekle" },
        ActionId::PinSettings,
        theme::BTN_SEC_BG,
        theme::BTN_SEC_HOVER,
        if state.settings.has_pin() {
            theme::ACCENT_CYAN
        } else {
            theme::TEXT_PRIMARY
        },
        theme::BORDER_CARD,
        !state.busy,
        scalef(11.0, dpi),
        scalef(7.0, dpi),
    );

    // Card 3: Mandatory Updater Check
    cy += card_h + gap;
    canvas.fill_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::BORDER_SUBTLE,
        1.0,
    );
    let btn_y3 = cy + (card_h - btn_h) / 2;
    canvas.draw_text_ellipsis(
        &format!("Güncelleme Kontrolü (v{APP_VERSION})"),
        (pad + scale(14, dpi)) as f32,
        (cy + scale(13, dpi)) as f32,
        (btn_x - pad - scale(24, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(12.5, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        &format!("{}/{}", state.settings.github_owner, state.settings.github_repo),
        (pad + scale(14, dpi)) as f32,
        (cy + scale(36, dpi)) as f32,
        (btn_x - pad - scale(24, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::TEXT_SECONDARY,
        false,
        true,
    );
    draw_pill_btn(
        canvas,
        &mut state.hitboxes,
        state.hovered_action,
        btn_x,
        btn_y3,
        btn_w,
        btn_h,
        "Kontrol Et",
        ActionId::CheckUpdates,
        theme::BTN_SEC_BG,
        theme::BTN_SEC_HOVER,
        theme::TEXT_PRIMARY,
        theme::BORDER_CARD,
        !state.busy,
        scalef(11.0, dpi),
        scalef(7.0, dpi),
    );

    // Card 4: Runtime Safety Info
    cy += card_h + gap;
    canvas.fill_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::BORDER_SUBTLE,
        1.0,
    );
    canvas.draw_text_ellipsis(
        "Güvenlik & Uyumluluk",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(13, dpi)) as f32,
        (card_w - scale(28, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(12.5, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "Yönetici: Aktif ✓  •  Windows 7–11 Uyumlu  •  C:\\ Korumalı",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(36, dpi)) as f32,
        (card_w - scale(28, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::SUCCESS_GREEN,
        false,
        true,
    );
}

fn render_bottom_nav(state: &mut AppState, canvas: &GpCanvas, w: i32, h: i32) {
    let dpi = state.dpi;
    let footer_h = scale(24, dpi);
    let nav_h = scale(54, dpi);
    let nav_y = h - footer_h - nav_h;

    canvas.fill_rect(0.0, nav_y as f32, w as f32, (nav_h + footer_h) as f32, theme::BG_NAV);
    canvas.fill_rect(0.0, nav_y as f32, w as f32, 1.0, theme::BORDER_SUBTLE);

    let tabs = [
        NavTab::Protect,
        NavTab::Disks,
        NavTab::Tools,
        NavTab::Logs,
        NavTab::Settings,
    ];
    let slot_w = w / 5;
    let box_w = scale(48, dpi);
    let box_h = scale(36, dpi);
    let icon_sz = scalef(18.0, dpi);
    let enabled = state.mandatory_update.is_none();

    for (i, &tab) in tabs.iter().enumerate() {
        let sx = (i as i32) * slot_w;
        let cx = sx + slot_w / 2;
        let cy = nav_y + nav_h / 2;
        let active = state.active_tab == tab;
        let action = ActionId::SwitchTab(tab);
        let hovered = enabled && state.hovered_action == Some(action);

        if active {
            let ind_w = scale(26, dpi);
            canvas.fill_round_rect(
                (cx - ind_w / 2) as f32,
                (nav_y + 1) as f32,
                ind_w as f32,
                scalef(2.5, dpi),
                1.2,
                theme::ACCENT_CYAN,
            );
            canvas.fill_round_rect(
                (cx - box_w / 2) as f32,
                (cy - box_h / 2) as f32,
                box_w as f32,
                box_h as f32,
                scalef(10.0, dpi),
                theme::BG_NAV_ACTIVE,
            );
        } else if hovered {
            canvas.fill_round_rect(
                (cx - box_w / 2) as f32,
                (cy - box_h / 2) as f32,
                box_w as f32,
                box_h as f32,
                scalef(10.0, dpi),
                theme::BTN_SEC_BG,
            );
        }

        let icon_col = if active {
            theme::ACCENT_CYAN
        } else if hovered {
            theme::TEXT_PRIMARY
        } else {
            theme::NAV_ICON_MUTED
        };

        match tab {
            NavTab::Protect => canvas.draw_nav_shield(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Disks => canvas.draw_nav_disks(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Tools => canvas.draw_nav_tools(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Logs => canvas.draw_nav_logs(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Settings => canvas.draw_nav_settings(cx as f32, cy as f32, icon_sz, icon_col),
        }

        state.hitboxes.push(HitBox {
            x: sx,
            y: nav_y,
            w: slot_w,
            h: nav_h,
            action,
            enabled,
        });
    }

    canvas.fill_rect(
        0.0,
        (h - footer_h) as f32,
        w as f32,
        1.0,
        theme::BORDER_SUBTLE,
    );
    canvas.draw_text_ellipsis(
        &format!("USB HDD DISK SECURITY X  •  v{APP_VERSION}"),
        0.0,
        (h - footer_h) as f32,
        w as f32,
        footer_h as f32,
        scalef(10.0, dpi),
        false,
        theme::TEXT_MUTED,
        true,
        true,
    );
}

fn render_mandatory_update_overlay(state: &mut AppState, canvas: &GpCanvas, w: i32, h: i32) {
    let Some(m) = &state.mandatory_update else {
        return;
    };
    let dpi = state.dpi;
    state.hitboxes.clear();

    canvas.fill_rect(0.0, 0.0, w as f32, h as f32, theme::BG_OVERLAY);

    let card_w = (w - scale(36, dpi)).min(scale(390, dpi));
    let card_h = if m.failed_error.is_some() {
        scale(256, dpi)
    } else {
        scale(206, dpi)
    };
    let cx = (w - card_w) / 2;
    let cy = (h - card_h) / 2;

    canvas.fill_round_rect(
        cx as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(13.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        cx as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(13.0, dpi),
        theme::BORDER_ACTIVE,
        1.3,
    );

    let pad = scale(20, dpi);
    let ix = cx + pad;
    let iy = cy + scale(18, dpi);
    let isz = scale(30, dpi);
    canvas.draw_hicon(state.big_icon, ix, iy, isz, isz);

    let tx = ix + isz + scale(10, dpi);
    canvas.draw_text_ellipsis(
        "ZORUNLU GÜNCELLEME",
        tx as f32,
        iy as f32,
        (card_w - pad * 2 - isz - scale(10, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(14.0, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );
    draw_micro_pill(
        canvas,
        tx,
        iy + scale(21, dpi),
        scale(118, dpi),
        scale(18, dpi),
        &format!("v{APP_VERSION}  →  v{}", m.release.version),
        theme::ACCENT_CYAN_SOFT,
        theme::ACCENT_CYAN,
        theme::BORDER_BANNER_CYAN,
        scalef(10.0, dpi),
        scalef(5.0, dpi),
    );

    let stage_y = iy + scale(50, dpi);
    canvas.draw_text_ellipsis(
        &m.stage_text,
        ix as f32,
        stage_y as f32,
        (card_w - pad * 2) as f32,
        scale(20, dpi) as f32,
        scalef(11.5, dpi),
        false,
        if m.failed_error.is_some() {
            theme::DANGER_RED
        } else {
            theme::TEXT_SECONDARY
        },
        false,
        true,
    );

    let bar_y = stage_y + scale(26, dpi);
    let bar_w = card_w - pad * 2;
    let bar_h = scale(9, dpi);
    canvas.fill_round_rect(
        ix as f32,
        bar_y as f32,
        bar_w as f32,
        bar_h as f32,
        scalef(4.5, dpi),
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
            scalef(4.5, dpi),
            theme::GRAD_CYAN_HOVER_TOP,
            theme::GRAD_CYAN_BOT,
        );
    }

    if let Some(err) = &m.failed_error {
        canvas.draw_text(
            err,
            ix as f32,
            (bar_y + scale(16, dpi)) as f32,
            bar_w as f32,
            scale(48, dpi) as f32,
            scalef(10.5, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            false,
        );

        let btn_y = cy + card_h - scale(46, dpi);
        let btn_h = scale(32, dpi);
        let gap = scale(8, dpi);
        let retry_w = (bar_w - gap) * 2 / 3;
        let exit_w = bar_w - gap - retry_w;

        draw_pill_btn(
            canvas,
            &mut state.hitboxes,
            state.hovered_action,
            ix,
            btn_y,
            retry_w,
            btn_h,
            "Tekrar Dene",
            ActionId::RetryMandatoryUpdate,
            theme::CTA_SKY,
            theme::CTA_SKY_HOVER,
            theme::TEXT_DARK,
            0,
            true,
            scalef(12.0, dpi),
            scalef(8.0, dpi),
        );
        draw_pill_btn(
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
            scalef(12.0, dpi),
            scalef(8.0, dpi),
        );
    } else {
        canvas.draw_text_ellipsis(
            "Güncelleme tamamlandığında uygulama yeniden başlatılır.",
            ix as f32,
            (bar_y + scale(18, dpi)) as f32,
            bar_w as f32,
            scale(20, dpi) as f32,
            scalef(10.5, dpi),
            false,
            theme::TEXT_MUTED,
            false,
            true,
        );
    }
}

fn render_ui(state: &mut AppState, hdc: windows_sys::Win32::Graphics::Gdi::HDC) {
    let dpi = state.dpi;
    let w = state.client_w.max(380);
    let h = state.client_h.max(560);

    state.hitboxes.clear();

    let Some(canvas) = (unsafe { GpCanvas::from_hdc(hdc) }) else {
        return;
    };

    canvas.fill_rect_gradient(0.0, 0.0, w as f32, h as f32, theme::BG_TOP, theme::BG_BOTTOM);

    let pad = scale(18, dpi);
    let body_top = render_header_and_banner(state, &canvas, w, pad);
    let body_bottom = h - scale(78, dpi);

    match state.active_tab {
        NavTab::Protect => render_tab_protect(state, &canvas, w, body_top, body_bottom, pad),
        NavTab::Disks => render_tab_disks(state, &canvas, w, body_top, body_bottom, pad),
        NavTab::Tools => render_tab_tools(state, &canvas, w, body_top, body_bottom, pad),
        NavTab::Logs => render_tab_logs(state, &canvas, w, body_top, body_bottom, pad),
        NavTab::Settings => render_tab_settings(state, &canvas, w, body_top, body_bottom, pad),
    }

    render_bottom_nav(state, &canvas, w, h);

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
            mmi.ptMinTrackSize.x = scale(400, state.dpi);
            mmi.ptMinTrackSize.y = scale(620, state.dpi);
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
            if state.mandatory_update.is_none()
                && state.active_tab == NavTab::Disks
                && state.drives.len() > 3
            {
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

    let win_w = 440;
    let win_h = 680;
    let scr_w = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(win_w);
    let scr_h = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(win_h);
    let pos_x = (scr_w - win_w) / 2;
    let pos_y = (scr_h - win_h) / 2;

    let mut state = Box::new(AppState {
        hwnd: 0,
        dpi: 96,
        client_w: win_w,
        client_h: win_h,
        active_tab: NavTab::Protect,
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
