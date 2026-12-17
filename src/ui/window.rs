use crate::config::{load_settings, save_settings, AppSettings, APP_NAME, APP_VERSION};
use crate::core::disk::{
    enumerate_usb_drives, set_drive_protection, set_whole_disk_protection,
};
use crate::core::integrity::{create_and_save_manifest, verify_manifest};
use crate::core::pin::{generate_salt_hex, hash_pin, verify_pin};
use crate::core::safety::{classify_protection_mode, collect_sibling_lockable_drives};
use crate::core::types::{
    BootMediaKind, DriveInfo, PartitionStyle, ProtectionMode, ThreatScanReport, UpdateCheckResult,
    VaccineStatus,
};
use crate::core::updater::{check_latest_release, download_and_apply_update};
use crate::core::vaccine::{apply_autorun_vaccine, clean_drive_threats, scan_drive_threats};
use crate::ui::dialogs::{ask_yes_no, prompt_single_input, prompt_two_inputs, show_info, show_warn};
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
    GetWindowLongPtrW, LoadCursorW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassExW,
    SetProcessDPIAware, SetWindowLongPtrW, ShowWindow, TranslateMessage, CS_HREDRAW, CS_VREDRAW,
    GWLP_USERDATA, HICON, IDC_ARROW, IDC_HAND, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, MSG,
    SW_SHOW, WM_APP, WM_CREATE, WM_DESTROY, WM_DEVICECHANGE, WM_DPICHANGED, WM_ERASEBKGND,
    WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_PAINT, WM_SIZE, WNDCLASSEXW,
    WS_OVERLAPPEDWINDOW, WS_VISIBLE,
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

enum WorkerEvent {
    DrivesRefreshed(Vec<DriveInfo>),
    ProtectionFinished(Result<String, String>),
    SnapshotFinished(Result<String, String>),
    VerifyFinished(Result<String, String>),
    ScanFinished {
        letter: char,
        result: Result<ThreatScanReport, String>,
    },
    CleanFinished(Result<String, String>),
    VaccineFinished(Result<VaccineStatus, String>),
    UpdateChecked(Result<UpdateCheckResult, String>),
    UpdateApplied(Result<(), String>),
}

struct AppState {
    hwnd: HWND,
    dpi: u32,
    client_w: i32,
    client_h: i32,
    settings: AppSettings,
    drives: Vec<DriveInfo>,
    selected_idx: usize,
    busy: bool,
    busy_label: String,
    last_scan: Option<(char, ThreatScanReport)>,
    logs: VecDeque<String>,
    hitboxes: Vec<HitBox>,
    hovered_action: Option<ActionId>,
    tracking_mouse: bool,
    big_icon: HICON,
}

impl AppState {
    fn push_log(&mut self, msg: impl Into<String>) {
        let s = msg.into();
        if self.logs.len() >= 12 {
            self.logs.pop_front();
        }
        self.logs.push_back(s);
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
        format!("{:.2} TB", b / TB)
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
                // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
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
            // DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (Win10 20H1+/Win11) and 19 (older Win10)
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
    if state.busy {
        return;
    }
    state.busy = true;
    state.busy_label = "USB / HDD diskler taranıyor...".to_string();
    let hwnd = state.hwnd;
    unsafe {
        InvalidateRect(hwnd, null(), 0);
    }
    std::thread::spawn(move || {
        let drives = enumerate_usb_drives();
        post_worker_event(hwnd, WorkerEvent::DrivesRefreshed(drives));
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
        "PIN Doğrulama — USB HDD DISK SECURITY X",
        "Korumayı kaldırmak için Yönetici PIN kodunu girin:",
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
    match action {
        ActionId::SelectDrive(idx) => {
            if idx < state.drives.len() {
                state.selected_idx = idx;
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
                    state.push_log("PIN kilidi kaldırıldı.");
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
                    Ok(_) => state.push_log("Yönetici PIN kodu kaydedildi."),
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
            let owner = state.settings.github_owner.clone();
            let repo = state.settings.github_repo.clone();
            state.busy = true;
            state.busy_label = "GitHub üzerinden güncelleme kontrol ediliyor...".to_string();
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = check_latest_release(&owner, &repo, APP_VERSION);
                post_worker_event(hwnd, WorkerEvent::UpdateChecked(res));
            });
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
                    "Bu USB disk MBR bölüm düzeninde.\n\nMBR salt-okunur kilidi bu bilgisayarda Windows Defender ve virüsleri durdurur ancak başka bir bilgisayara takıldığında Windows otomatik salt-okunur bağlamaz (bunun için GPT gerekir).\n\nDevam etmek istiyor musunuz?",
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
            let any_unlocked = siblings
                .iter()
                .any(|s| !classify_protection_mode(s).is_protected());
            let enable = any_unlocked;

            if !enable && !verify_pin_if_configured(state) {
                return;
            }

            if enable
                && drive.partition_style == PartitionStyle::Mbr
                && !ask_yes_no(
                    state.hwnd,
                    "MBR Çoklu Bölüm Uyarısı",
                    "Bu multiboot USB disk MBR bölüm düzeninde.\n\nMBR salt-okunur kilidi bu bilgisayarda diskin tüm bölümlerini (FAT32 + NTFS) korur ve Defender/virüsleri durdurur; ancak başka bir bilgisayara takıldığında taşınabilir salt-okunur için diskin GPT olması gerekir.\n\nDevam etmek istiyor musunuz?",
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
            state.busy_label = format!("{}:\\ BLAKE3 bütünlük imzası alınıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = create_and_save_manifest(&drive).map(|m| {
                    format!(
                        "{}:\\ için {} dosya ({}) BLAKE3 imzası kaydedildi.",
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
            state.busy_label = format!("{}:\\ BLAKE3 bütünlüğü doğrulanıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = verify_manifest(&drive).map(|rep| {
                    if rep.is_clean() {
                        format!(
                            "TEMİZ: {}:\\ üzerindeki {} dosyanın tamamı doğrulandı; değişiklik veya yabancı dosya yok.",
                            drive.letter, rep.clean_count
                        )
                    } else {
                        format!(
                            "UYARI ({}:\\): {} temiz, {} değiştirilmiş, {} yeni eklenmiş, {} eksik dosya!",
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
                show_warn(
                    state.hwnd,
                    "Disk Korumalı",
                    "Tehdit temizlemek için önce Bakım Modunu (kilidi kaldır) açmalısınız.",
                );
                return;
            }
            let report = match &state.last_scan {
                Some((l, r)) if *l == drive.letter => r.clone(),
                _ => match scan_drive_threats(&drive.root_path) {
                    Ok(r) => r,
                    Err(e) => {
                        show_warn(state.hwnd, "Tarama Hatası", &e);
                        return;
                    }
                },
            };
            if report.is_clean() {
                show_info(state.hwnd, "Temiz", "Bu diskte temizlenecek şüpheli öğe bulunmadı.");
                return;
            }
            state.busy = true;
            state.busy_label = format!("{}:\\ şüpheli dosyalar karantinaya alınıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = clean_drive_threats(&drive.root_path, &report).map(|c| {
                    format!(
                        "{}:\\ temizlendi: {} gizli klasör görünür yapıldı, {} şüpheli dosya karantinaya taşındı.",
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
                show_warn(
                    state.hwnd,
                    "Disk Korumalı",
                    "Autorun aşısı uygulamak için önce Bakım Modunu açın.",
                );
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
    }
}

fn handle_worker_event(state: &mut AppState, ev: WorkerEvent) {
    state.busy = false;
    state.busy_label.clear();
    match ev {
        WorkerEvent::DrivesRefreshed(drives) => {
            let prev_letter = state.selected_drive().map(|d| d.letter);
            state.drives = drives;
            if let Some(pl) = prev_letter {
                if let Some(pos) = state.drives.iter().position(|d| d.letter == pl) {
                    state.selected_idx = pos;
                } else {
                    state.selected_idx = 0;
                }
            } else {
                state.selected_idx = 0;
            }
            state.push_log(format!(
                "Disk taraması tamamlandı: {} USB/Harici bölüm bulundu.",
                state.drives.len()
            ));
        }
        WorkerEvent::ProtectionFinished(result) => match result {
            Ok(msg) => {
                state.push_log(msg.clone());
                trigger_refresh(state);
                show_info(state.hwnd, APP_NAME, &msg);
                return;
            }
            Err(err) => {
                state.push_log(format!("HATA: {err}"));
                show_warn(state.hwnd, "Koruma İşlemi Hatası", &err);
            }
        },
        WorkerEvent::SnapshotFinished(res) => match res {
            Ok(msg) => {
                state.push_log(msg.clone());
                trigger_refresh(state);
                show_info(state.hwnd, "BLAKE3 İmza Alındı", &msg);
                return;
            }
            Err(e) => {
                state.push_log(format!("İmza Hatası: {e}"));
                show_warn(state.hwnd, "İmza Hatası", &e);
            }
        },
        WorkerEvent::VerifyFinished(res) => match res {
            Ok(msg) => {
                state.push_log(msg.clone());
                show_info(state.hwnd, "Bütünlük Kontrol Sonucu", &msg);
            }
            Err(e) => {
                state.push_log(format!("Doğrulama Hatası: {e}"));
                show_warn(state.hwnd, "Doğrulama Hatası", &e);
            }
        },
        WorkerEvent::ScanFinished { letter, result } => match result {
            Ok(rep) => {
                let msg = if rep.is_clean() {
                    if rep.legitimate_setup_autorun {
                        format!("{letter}:\\ TEMİZ (Resmi Windows Setup autorun.inf korundu).")
                    } else {
                        format!("{letter}:\\ kök dizini temiz; kısayol virüsü veya dropper bulunmadı.")
                    }
                } else {
                    let details: Vec<String> = rep
                        .findings
                        .iter()
                        .take(5)
                        .map(|f| format!("• {} — {}", f.name, f.description))
                        .collect();
                    format!(
                        "{letter}:\\ üzerinde {} şüpheli öğe bulundu:\n{}",
                        rep.findings.len(),
                        details.join("\n")
                    )
                };
                state.last_scan = Some((letter, rep));
                state.push_log(msg.replace('\n', " "));
                show_info(state.hwnd, "Tehdit Tarama Sonucu", &msg);
            }
            Err(e) => {
                state.push_log(format!("Tarama Hatası: {e}"));
                show_warn(state.hwnd, "Tarama Hatası", &e);
            }
        },
        WorkerEvent::CleanFinished(res) => match res {
            Ok(msg) => {
                state.last_scan = None;
                state.push_log(msg.clone());
                show_info(state.hwnd, "Temizlik Tamamlandı", &msg);
            }
            Err(e) => {
                state.push_log(format!("Temizleme Hatası: {e}"));
                show_warn(state.hwnd, "Temizleme Hatası", &e);
            }
        },
        WorkerEvent::VaccineFinished(res) => match res {
            Ok(VaccineStatus::Applied) => {
                let msg = "Autorun aşısı başarıyla uygulandı (salt-okunur kilitli autorun.inf klasörü).";
                state.push_log(msg);
                trigger_refresh(state);
                show_info(state.hwnd, "Autorun Aşısı", msg);
                return;
            }
            Ok(VaccineStatus::AlreadyVaccinated) => {
                show_info(state.hwnd, "Autorun Aşısı", "Bu diskte zaten autorun aşısı aktif.");
            }
            Ok(VaccineStatus::SkippedWindowsSetup) => {
                show_info(
                    state.hwnd,
                    "Windows Format USB Korundu",
                    "Bu diskte resmi Windows Kurulum autorun.inf dosyası bulunduğu için format uyumluluğu adına aşı atlandı.",
                );
            }
            Err(e) => {
                state.push_log(format!("Aşı Hatası: {e}"));
                show_warn(state.hwnd, "Autorun Aşısı Hatası", &e);
            }
        },
        WorkerEvent::UpdateChecked(res) => match res {
            Ok(UpdateCheckResult::UpToDate { current, latest }) => {
                let msg = format!("Yazılım güncel (Mevcut: v{current}, Son sürüm: v{latest}).");
                state.push_log(msg.clone());
                show_info(state.hwnd, "Güncelleme Kontrolü", &msg);
            }
            Ok(UpdateCheckResult::UpdateAvailable(rel)) => {
                state.push_log(format!("Yeni sürüm bulundu: v{}", rel.version));
                let question = format!(
                    "Yeni sürüm mevcut: v{}\nMevcut sürüm: v{}\n\nİndirilip otomatik olarak güncellensin mi?",
                    rel.version, APP_VERSION
                );
                if ask_yes_no(state.hwnd, "Güncelleme Mevcut", &question) {
                    state.busy = true;
                    state.busy_label = format!("v{} indiriliyor ve SHA-256 doğrulanıyor...", rel.version);
                    let hwnd = state.hwnd;
                    unsafe { InvalidateRect(hwnd, null(), 0) };
                    std::thread::spawn(move || {
                        let apply_res = download_and_apply_update(&rel);
                        post_worker_event(hwnd, WorkerEvent::UpdateApplied(apply_res));
                    });
                    return;
                }
            }
            Err(e) => {
                state.push_log(format!("Güncelleme kontrolü: {e}"));
                show_warn(state.hwnd, "Güncelleme Kontrolü", &e);
            }
        },
        WorkerEvent::UpdateApplied(res) => match res {
            Ok(_) => {}
            Err(e) => {
                state.push_log(format!("Güncelleme Hatası: {e}"));
                show_warn(state.hwnd, "Güncelleme Hatası", &e);
            }
        },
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
        border_color,
        1.0,
    );
    canvas.draw_text(
        label,
        x as f32,
        y as f32,
        w as f32,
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

fn render_ui(state: &mut AppState, hdc: windows_sys::Win32::Graphics::Gdi::HDC) {
    let dpi = state.dpi;
    let w = state.client_w.max(640);
    let h = state.client_h.max(480);

    state.hitboxes.clear();

    let Some(canvas) = (unsafe { GpCanvas::from_hdc(hdc) }) else {
        return;
    };

    // Main background
    canvas.fill_rect(0.0, 0.0, w as f32, h as f32, theme::BG_MAIN);

    // Header bar
    let header_h = scale(68, dpi);
    canvas.fill_rect(0.0, 0.0, w as f32, header_h as f32, theme::BG_HEADER);
    canvas.fill_rect(
        0.0,
        (header_h - 1) as f32,
        w as f32,
        1.0,
        theme::BORDER_SUBTLE,
    );

    let pad = scale(20, dpi);
    let icon_sz = scale(38, dpi);
    let icon_y = (header_h - icon_sz) / 2;
    canvas.draw_hicon(state.big_icon, pad, icon_y, icon_sz, icon_sz);

    let title_x = pad + icon_sz + scale(12, dpi);
    canvas.draw_text(
        APP_NAME,
        title_x as f32,
        scale(13, dpi) as f32,
        scale(360, dpi) as f32,
        scale(24, dpi) as f32,
        scalef(17.5, dpi),
        true,
        theme::TEXT_PRIMARY,
        false,
        true,
    );
    canvas.draw_text(
        &format!("v{APP_VERSION}  •  Windows 7–11 Taşınabilir USB & HDD Koruma Kalkanı"),
        title_x as f32,
        scale(38, dpi) as f32,
        scale(460, dpi) as f32,
        scale(18, dpi) as f32,
        scalef(11.5, dpi),
        false,
        theme::TEXT_MUTED,
        false,
        true,
    );

    // Header right buttons
    let btn_h = scale(32, dpi);
    let btn_y = (header_h - btn_h) / 2;
    let upd_w = scale(126, dpi);
    let pin_w = scale(108, dpi);
    let ref_w = scale(92, dpi);
    let gap = scale(8, dpi);

    let upd_x = w - pad - upd_w;
    let pin_x = upd_x - gap - pin_w;
    let ref_x = pin_x - gap - ref_w;

    let not_busy = !state.busy;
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
        theme::BTN_SECONDARY,
        theme::BTN_SECONDARY_HOVER,
        theme::TEXT_PRIMARY,
        theme::BORDER_SUBTLE,
        not_busy,
        scalef(12.5, dpi),
        scalef(7.0, dpi),
    );

    let pin_lbl = if state.settings.has_pin() {
        "PIN Aktif"
    } else {
        "PIN Ayarla"
    };
    draw_button(
        &canvas,
        &mut state.hitboxes,
        state.hovered_action,
        pin_x,
        btn_y,
        pin_w,
        btn_h,
        pin_lbl,
        ActionId::PinSettings,
        theme::BTN_SECONDARY,
        theme::BTN_SECONDARY_HOVER,
        if state.settings.has_pin() {
            theme::ACCENT_CYAN
        } else {
            theme::TEXT_PRIMARY
        },
        theme::BORDER_SUBTLE,
        not_busy,
        scalef(12.5, dpi),
        scalef(7.0, dpi),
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
        theme::BTN_SECONDARY,
        theme::BTN_SECONDARY_HOVER,
        theme::TEXT_PRIMARY,
        theme::BORDER_SUBTLE,
        not_busy,
        scalef(12.5, dpi),
        scalef(7.0, dpi),
    );

    // Content area geometry
    let log_h = scale(104, dpi);
    let content_top = header_h + scale(16, dpi);
    let content_bottom = h - log_h - scale(16, dpi);
    let content_h = (content_bottom - content_top).max(scale(260, dpi));

    let left_w = scale(300, dpi).min((w as f32 * 0.34) as i32);
    let left_x = pad;
    let right_x = left_x + left_w + scale(16, dpi);
    let right_w = w - right_x - pad;

    // Left Column: Drive list header
    canvas.draw_text(
        "TAKILI USB & HARİCİ DİSKLER",
        left_x as f32,
        content_top as f32,
        left_w as f32,
        scale(20, dpi) as f32,
        scalef(11.0, dpi),
        true,
        theme::TEXT_MUTED,
        false,
        true,
    );

    let list_top = content_top + scale(26, dpi);
    if state.drives.is_empty() {
        canvas.fill_round_rect(
            left_x as f32,
            list_top as f32,
            left_w as f32,
            scale(140, dpi) as f32,
            scalef(10.0, dpi),
            theme::BG_CARD,
        );
        canvas.draw_round_rect(
            left_x as f32,
            list_top as f32,
            left_w as f32,
            scale(140, dpi) as f32,
            scalef(10.0, dpi),
            theme::BORDER_SUBTLE,
            1.0,
        );
        canvas.draw_text(
            "Takılı USB bellek veya harici HDD bulunamadı.\n\nDisk taktığınızda liste otomatik yenilenir.",
            (left_x + scale(14, dpi)) as f32,
            (list_top + scale(16, dpi)) as f32,
            (left_w - scale(28, dpi)) as f32,
            scale(110, dpi) as f32,
            scalef(12.5, dpi),
            false,
            theme::TEXT_MUTED,
            true,
            true,
        );
    } else {
        let card_h = scale(86, dpi);
        let card_gap = scale(10, dpi);
        for (idx, d) in state.drives.iter().enumerate() {
            let cy = list_top + (idx as i32) * (card_h + card_gap);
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
                scalef(10.0, dpi),
                bg,
            );
            canvas.draw_round_rect(
                left_x as f32,
                cy as f32,
                left_w as f32,
                card_h as f32,
                scalef(10.0, dpi),
                border,
                if selected { 1.6 } else { 1.0 },
            );

            let mode = classify_protection_mode(d);
            let pill_col = match mode {
                ProtectionMode::ProtectedGptPortable | ProtectionMode::ProtectedMbrLocal => {
                    theme::SUCCESS_GREEN
                }
                ProtectionMode::ProtectedAclOnly | ProtectionMode::PendingRemount => {
                    theme::WARN_AMBER
                }
                ProtectionMode::WritableMaintenance => theme::DANGER_RED,
            };
            let pill_txt = match mode {
                ProtectionMode::ProtectedGptPortable => "KORUMALI",
                ProtectionMode::ProtectedMbrLocal => "YEREL KİLİT",
                ProtectionMode::ProtectedAclOnly => "ACL KİLİT",
                ProtectionMode::PendingRemount => "ÇIKAR-TAK",
                ProtectionMode::WritableMaintenance => "AÇIK",
            };

            let inner_pad = scale(12, dpi);
            canvas.draw_text(
                &format!("{}:\\  {}", d.letter, d.label),
                (left_x + inner_pad) as f32,
                (cy + scale(10, dpi)) as f32,
                (left_w - scale(105, dpi)) as f32,
                scale(22, dpi) as f32,
                scalef(14.0, dpi),
                true,
                theme::TEXT_PRIMARY,
                false,
                true,
            );

            let pill_w = scale(78, dpi);
            let pill_h = scale(20, dpi);
            let pill_x = left_x + left_w - inner_pad - pill_w;
            let pill_y = cy + scale(11, dpi);
            canvas.fill_round_rect(
                pill_x as f32,
                pill_y as f32,
                pill_w as f32,
                pill_h as f32,
                scalef(6.0, dpi),
                pill_col,
            );
            canvas.draw_text(
                pill_txt,
                pill_x as f32,
                pill_y as f32,
                pill_w as f32,
                pill_h as f32,
                scalef(10.0, dpi),
                true,
                theme::TEXT_DARK,
                true,
                true,
            );

            let disk_tag = d
                .disk_number
                .map(|n| format!("D{n}"))
                .unwrap_or_else(|| "USB".to_string());
            let multi_tag = if d.is_multiboot_disk {
                " • MULTİ"
            } else {
                ""
            };
            let sub = format!(
                "{}{} • {} • {} • {}",
                disk_tag,
                multi_tag,
                d.partition_style.display_name(),
                d.filesystem,
                format_bytes(d.total_bytes)
            );
            canvas.draw_text(
                &sub,
                (left_x + inner_pad) as f32,
                (cy + scale(36, dpi)) as f32,
                (left_w - inner_pad * 2) as f32,
                scale(18, dpi) as f32,
                scalef(11.5, dpi),
                false,
                theme::TEXT_SECONDARY,
                false,
                true,
            );

            // Capacity bar
            let bar_y = cy + scale(64, dpi);
            let bar_w = left_w - inner_pad * 2;
            let bar_h = scale(6, dpi);
            canvas.fill_round_rect(
                (left_x + inner_pad) as f32,
                bar_y as f32,
                bar_w as f32,
                bar_h as f32,
                scalef(3.0, dpi),
                theme::BORDER_SUBTLE,
            );
            if d.total_bytes > 0 {
                let ratio = (d.used_bytes() as f64 / d.total_bytes as f64).clamp(0.02, 1.0);
                let fill_w = (bar_w as f64 * ratio) as i32;
                canvas.fill_round_rect(
                    (left_x + inner_pad) as f32,
                    bar_y as f32,
                    fill_w as f32,
                    bar_h as f32,
                    scalef(3.0, dpi),
                    theme::ACCENT_CYAN,
                );
            }

            state.hitboxes.push(HitBox {
                x: left_x,
                y: cy,
                w: left_w,
                h: card_h,
                action: ActionId::SelectDrive(idx),
                enabled: true,
            });
        }
    }

    // Right Column: Selected Drive Control Panel
    canvas.fill_round_rect(
        right_x as f32,
        content_top as f32,
        right_w as f32,
        content_h as f32,
        scalef(12.0, dpi),
        theme::BG_CARD,
    );
    canvas.draw_round_rect(
        right_x as f32,
        content_top as f32,
        right_w as f32,
        content_h as f32,
        scalef(12.0, dpi),
        theme::BORDER_SUBTLE,
        1.0,
    );

    let r_pad = scale(20, dpi);
    let rx = right_x + r_pad;
    let rw = right_w - r_pad * 2;

    if let Some(d) = state.selected_drive().cloned() {
        let mode = classify_protection_mode(&d);
        let (banner_bg, banner_border, banner_fg, banner_title, banner_desc) = match mode {
            ProtectionMode::ProtectedGptPortable => (
                theme::SUCCESS_GREEN_BG,
                theme::SUCCESS_GREEN,
                theme::SUCCESS_GREEN,
                "KORUMA AKTİF — GPT SALT-OKUNUR KALKANI",
                "Tüm Windows 7–11 bilgisayarlarda yazma/silme kilitli. Windows Defender ve virüsler dosya silemez.",
            ),
            ProtectionMode::ProtectedMbrLocal => (
                theme::SUCCESS_GREEN_BG,
                theme::SUCCESS_GREEN,
                theme::SUCCESS_GREEN,
                "KORUMA AKTİF — MBR YEREL SALT-OKUNUR",
                "Bu bilgisayarda yazma ve Defender silme engelli. Taşınabilir koruma için diski GPT öneririz.",
            ),
            ProtectionMode::ProtectedAclOnly => (
                theme::WARN_AMBER_BG,
                theme::WARN_AMBER,
                theme::WARN_AMBER,
                "KISMI KORUMA — SADECE NTFS İZİN KİLİDİ",
                "Standart kullanıcı/virüs yazamaz; mutlak Defender engeli için koruma anahtarını açın.",
            ),
            ProtectionMode::PendingRemount => (
                theme::WARN_AMBER_BG,
                theme::WARN_AMBER,
                theme::WARN_AMBER,
                "BEKLEMEDE — DİSKİ ÇIKARIP TAKIN",
                "Bayrak diske işlendi; açık dosya tutucular nedeniyle hacim yeniden bağlandığında kilit aktifleşecek.",
            ),
            ProtectionMode::WritableMaintenance => (
                theme::DANGER_RED_BG,
                theme::DANGER_RED,
                theme::DANGER_RED,
                "BAKIM MODU — DİSK YAZILABİLİR (KORUMASIZ)",
                "Yeni program ekleyebilir veya silebilirsiniz. İşiniz bitince mutlaka korumayı tekrar açın.",
            ),
        };

        let banner_y = content_top + scale(18, dpi);
        let banner_h = scale(70, dpi);
        canvas.fill_round_rect(
            rx as f32,
            banner_y as f32,
            rw as f32,
            banner_h as f32,
            scalef(10.0, dpi),
            banner_bg,
        );
        canvas.draw_round_rect(
            rx as f32,
            banner_y as f32,
            rw as f32,
            banner_h as f32,
            scalef(10.0, dpi),
            banner_border,
            1.2,
        );
        canvas.draw_text(
            banner_title,
            (rx + scale(14, dpi)) as f32,
            (banner_y + scale(10, dpi)) as f32,
            (rw - scale(28, dpi)) as f32,
            scale(22, dpi) as f32,
            scalef(14.5, dpi),
            true,
            banner_fg,
            false,
            true,
        );
        canvas.draw_text(
            banner_desc,
            (rx + scale(14, dpi)) as f32,
            (banner_y + scale(36, dpi)) as f32,
            (rw - scale(28, dpi)) as f32,
            scale(26, dpi) as f32,
            scalef(11.5, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );

        // Drive specs line
        let specs_y = banner_y + banner_h + scale(14, dpi);
        let boot_tag = match d.boot_media {
            BootMediaKind::StandardStorage => "Depolama / Program Arşivi",
            BootMediaKind::WindowsSetupUsb => "Windows Format USB (Kurulum Uyumlu)",
            BootMediaKind::VentoyMultiboot => "Ventoy Multiboot USB",
            BootMediaKind::MultibootDualPartition => "Multiboot Çoklu Bölüm (FAT32 + NTFS)",
            BootMediaKind::EfiBootPartition => "EFI Boot Bölümü (Korumalı)",
        };
        let disk_id_txt = d
            .disk_number
            .map(|n| format!("Disk {n}"))
            .unwrap_or_else(|| "Disk ?".to_string());
        let specs_line1 = format!(
            "Sürücü: {}:\\ ({})   •   {}   •   Bölüm: {}   •   Dosya Sistemi: {}",
            d.letter,
            d.label,
            disk_id_txt,
            d.partition_style.display_name(),
            d.filesystem
        );
        let specs_line2 = format!(
            "Tür: {}   •   Kapasite: {} (Boş: {})   •   Seri: {}",
            boot_tag,
            format_bytes(d.total_bytes),
            format_bytes(d.free_bytes),
            d.serial_hex()
        );
        canvas.draw_text(
            &specs_line1,
            rx as f32,
            specs_y as f32,
            rw as f32,
            scale(20, dpi) as f32,
            scalef(12.5, dpi),
            true,
            theme::TEXT_PRIMARY,
            false,
            true,
        );
        canvas.draw_text(
            &specs_line2,
            rx as f32,
            (specs_y + scale(22, dpi)) as f32,
            rw as f32,
            scale(20, dpi) as f32,
            scalef(11.5, dpi),
            false,
            theme::TEXT_MUTED,
            false,
            true,
        );

        let mut next_y = specs_y + scale(52, dpi);
        if d.disk_partitions.len() >= 2 {
            let parts_txt: Vec<String> = d
                .disk_partitions
                .iter()
                .map(|p| {
                    let who = match p.drive_letter {
                        Some(l) => format!("{l}:\\"),
                        None => "Gizli".to_string(),
                    };
                    let fs_or_role = if p.is_efi_or_boot_helper {
                        "EFI/Yardımcı".to_string()
                    } else {
                        p.filesystem.clone().unwrap_or_else(|| "Bölüm".to_string())
                    };
                    format!("[{}: {} {}]", p.partition_number, who, fs_or_role)
                })
                .collect();
            let map_line = format!(
                "{} Haritası ({} Bölüm): {}",
                disk_id_txt,
                d.disk_partition_count,
                parts_txt.join(" • ")
            );
            canvas.draw_text(
                &map_line,
                rx as f32,
                next_y as f32,
                rw as f32,
                scale(20, dpi) as f32,
                scalef(11.0, dpi),
                true,
                theme::ACCENT_CYAN,
                false,
                true,
            );
            next_y += scale(28, dpi);
        }

        // Primary toggle row (supports multi-partition FAT32 + NTFS locking)
        let toggle_y = next_y;
        let toggle_h = scale(44, dpi);
        let can_toggle = not_busy && !d.is_efi_or_reserved;
        let siblings = collect_sibling_lockable_drives(&state.drives, &d);

        if siblings.len() >= 2 {
            let any_unlocked = siblings
                .iter()
                .any(|s| !classify_protection_mode(s).is_protected());
            let (whole_lbl, whole_bg, whole_hover) = if any_unlocked {
                (
                    format!("TÜM DİSKİ KİLİTLE ({} BÖLÜM)", siblings.len()),
                    theme::ACCENT_CYAN,
                    theme::ACCENT_CYAN_HOVER,
                )
            } else {
                (
                    format!("TÜM DİSKİ AÇ ({} BÖLÜM)", siblings.len()),
                    theme::WARN_AMBER,
                    0xFFFBBF24,
                )
            };

            if d.partition_style == PartitionStyle::Gpt {
                let split_gap = scale(10, dpi);
                let left_btn_w = ((rw - split_gap) as f32 * 0.62) as i32;
                let right_btn_w = rw - split_gap - left_btn_w;
                draw_button(
                    &canvas,
                    &mut state.hitboxes,
                    state.hovered_action,
                    rx,
                    toggle_y,
                    left_btn_w,
                    toggle_h,
                    &whole_lbl,
                    ActionId::ToggleWholeDiskProtect,
                    whole_bg,
                    whole_hover,
                    theme::TEXT_DARK,
                    whole_bg,
                    not_busy,
                    scalef(13.0, dpi),
                    scalef(9.0, dpi),
                );
                let (one_lbl, one_bg, one_hover) = if mode.is_protected() {
                    (
                        format!("Sadece {}:\\ Aç", d.letter),
                        theme::BTN_SECONDARY,
                        theme::BTN_SECONDARY_HOVER,
                    )
                } else {
                    (
                        format!("Sadece {}:\\ Kilitle", d.letter),
                        theme::BTN_SECONDARY,
                        theme::BTN_SECONDARY_HOVER,
                    )
                };
                draw_button(
                    &canvas,
                    &mut state.hitboxes,
                    state.hovered_action,
                    rx + left_btn_w + split_gap,
                    toggle_y,
                    right_btn_w,
                    toggle_h,
                    &one_lbl,
                    ActionId::ToggleProtect,
                    one_bg,
                    one_hover,
                    theme::TEXT_PRIMARY,
                    theme::BORDER_ACTIVE,
                    can_toggle,
                    scalef(12.5, dpi),
                    scalef(9.0, dpi),
                );
            } else {
                let part_letters: Vec<String> =
                    siblings.iter().map(|s| format!("{}:\\", s.letter)).collect();
                let mbr_lbl = if any_unlocked {
                    format!("TÜM DİSKİ KİLİTLE (MBR: {})", part_letters.join(" + "))
                } else {
                    format!("TÜM DİSKİ AÇ (MBR: {})", part_letters.join(" + "))
                };
                draw_button(
                    &canvas,
                    &mut state.hitboxes,
                    state.hovered_action,
                    rx,
                    toggle_y,
                    rw,
                    toggle_h,
                    &mbr_lbl,
                    ActionId::ToggleWholeDiskProtect,
                    whole_bg,
                    whole_hover,
                    theme::TEXT_DARK,
                    whole_bg,
                    not_busy,
                    scalef(13.5, dpi),
                    scalef(9.0, dpi),
                );
            }
        } else {
            let (tgl_lbl, tgl_bg, tgl_hover) = if mode.is_protected() {
                (
                    "BAKIM MODUNU AÇ (KİLİDİ KALDIR)",
                    theme::WARN_AMBER,
                    0xFFFBBF24,
                )
            } else {
                (
                    "KORUMAYI AÇ (SALT-OKUNUR KİLİTLE)",
                    theme::ACCENT_CYAN,
                    theme::ACCENT_CYAN_HOVER,
                )
            };
            draw_button(
                &canvas,
                &mut state.hitboxes,
                state.hovered_action,
                rx,
                toggle_y,
                rw,
                toggle_h,
                tgl_lbl,
                ActionId::ToggleProtect,
                tgl_bg,
                tgl_hover,
                theme::TEXT_DARK,
                tgl_bg,
                can_toggle,
                scalef(14.0, dpi),
                scalef(9.0, dpi),
            );
        }

        // NTFS ACL checkbox toggle row
        let chk_y = toggle_y + toggle_h + scale(12, dpi);
        let chk_box = scale(18, dpi);
        canvas.fill_round_rect(
            rx as f32,
            chk_y as f32,
            chk_box as f32,
            chk_box as f32,
            scalef(4.0, dpi),
            if state.settings.enable_ntfs_acl_on_protect {
                theme::ACCENT_CYAN
            } else {
                theme::BTN_SECONDARY
            },
        );
        canvas.draw_round_rect(
            rx as f32,
            chk_y as f32,
            chk_box as f32,
            chk_box as f32,
            scalef(4.0, dpi),
            theme::BORDER_ACTIVE,
            1.0,
        );
        if state.settings.enable_ntfs_acl_on_protect {
            canvas.draw_text(
                "✓",
                rx as f32,
                chk_y as f32,
                chk_box as f32,
                chk_box as f32,
                scalef(12.0, dpi),
                true,
                theme::TEXT_DARK,
                true,
                true,
            );
        }
        canvas.draw_text(
            "NTFS disklerde ek kök izin kilidi (ACL) uygula",
            (rx + chk_box + scale(8, dpi)) as f32,
            chk_y as f32,
            (rw - chk_box - scale(8, dpi)) as f32,
            chk_box as f32,
            scalef(12.0, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );
        state.hitboxes.push(HitBox {
            x: rx,
            y: chk_y,
            w: rw,
            h: chk_box + scale(4, dpi),
            action: ActionId::ToggleNtfsAcl,
            enabled: not_busy,
        });

        // Secondary action grid (2 rows)
        let grid_y1 = chk_y + scale(32, dpi);
        let row_h = scale(36, dpi);
        let col_gap = scale(10, dpi);
        let col_w2 = (rw - col_gap) / 2;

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
            theme::BTN_SECONDARY,
            theme::BTN_SECONDARY_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_SUBTLE,
            not_busy,
            scalef(12.5, dpi),
            scalef(8.0, dpi),
        );
        draw_button(
            &canvas,
            &mut state.hitboxes,
            state.hovered_action,
            rx + col_w2 + col_gap,
            grid_y1,
            col_w2,
            row_h,
            "Bütünlüğü Doğrula",
            ActionId::VerifyManifest,
            theme::BTN_SECONDARY,
            theme::BTN_SECONDARY_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_SUBTLE,
            not_busy && d.has_manifest,
            scalef(12.5, dpi),
            scalef(8.0, dpi),
        );

        let grid_y2 = grid_y1 + row_h + scale(10, dpi);
        let col_w3 = (rw - col_gap * 2) / 3;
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
            theme::BTN_SECONDARY,
            theme::BTN_SECONDARY_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_SUBTLE,
            not_busy,
            scalef(12.0, dpi),
            scalef(8.0, dpi),
        );
        draw_button(
            &canvas,
            &mut state.hitboxes,
            state.hovered_action,
            rx + col_w3 + col_gap,
            grid_y2,
            col_w3,
            row_h,
            "Tehdit Temizle",
            ActionId::CleanThreats,
            theme::BTN_SECONDARY,
            theme::BTN_SECONDARY_HOVER,
            theme::TEXT_PRIMARY,
            theme::BORDER_SUBTLE,
            not_busy && !d.volume_is_read_only,
            scalef(12.0, dpi),
            scalef(8.0, dpi),
        );
        draw_button(
            &canvas,
            &mut state.hitboxes,
            state.hovered_action,
            rx + (col_w3 + col_gap) * 2,
            grid_y2,
            rw - (col_w3 + col_gap) * 2,
            row_h,
            if d.has_autorun_vaccine {
                "Autorun Aşısı Aktif"
            } else {
                "Autorun Aşısı Kur"
            },
            ActionId::ApplyVaccine,
            theme::BTN_SECONDARY,
            theme::BTN_SECONDARY_HOVER,
            if d.has_autorun_vaccine {
                theme::SUCCESS_GREEN
            } else {
                theme::TEXT_PRIMARY
            },
            theme::BORDER_SUBTLE,
            not_busy && !d.volume_is_read_only,
            scalef(12.0, dpi),
            scalef(8.0, dpi),
        );

        if d.running_from_this_drive {
            let note_y = grid_y2 + row_h + scale(12, dpi);
            canvas.draw_text(
                "Not: Program şu anda seçili USB içinden çalışıyor (/SWAPRUN:REMOVABLE aktif).",
                rx as f32,
                note_y as f32,
                rw as f32,
                scale(20, dpi) as f32,
                scalef(11.0, dpi),
                false,
                theme::ACCENT_CYAN,
                false,
                true,
            );
        }
    } else {
        canvas.draw_text(
            "Sol listeden bir USB bellek veya harici HDD seçin.\n\nGüvenlik nedeniyle Windows sistem diski (C:\\) ve dahili sabit diskler listede gizlenir ve kilitlenemez.",
            rx as f32,
            (content_top + scale(60, dpi)) as f32,
            rw as f32,
            scale(140, dpi) as f32,
            scalef(13.0, dpi),
            false,
            theme::TEXT_MUTED,
            true,
            true,
        );
    }

    // Bottom Activity Log Panel
    let log_y = h - log_h;
    canvas.fill_rect(0.0, log_y as f32, w as f32, log_h as f32, theme::BG_LOG_PANEL);
    canvas.fill_rect(0.0, log_y as f32, w as f32, 1.0, theme::BORDER_SUBTLE);

    let log_title = if state.busy {
        format!("İŞLEM SÜRÜYOR: {}", state.busy_label)
    } else {
        "İŞLEM GÜNLÜĞÜ".to_string()
    };
    canvas.draw_text(
        &log_title,
        pad as f32,
        (log_y + scale(6, dpi)) as f32,
        (w - pad * 2) as f32,
        scale(18, dpi) as f32,
        scalef(11.0, dpi),
        true,
        if state.busy {
            theme::ACCENT_CYAN
        } else {
            theme::TEXT_MUTED
        },
        false,
        true,
    );

    let mut line_y = log_y + scale(26, dpi);
    let line_h = scale(17, dpi);
    let visible_lines = state.logs.iter().rev().take(4).collect::<Vec<_>>();
    for line in visible_lines.into_iter().rev() {
        canvas.draw_text(
            &format!("• {line}"),
            pad as f32,
            line_y as f32,
            (w - pad * 2) as f32,
            line_h as f32,
            scalef(11.5, dpi),
            false,
            theme::TEXT_SECONDARY,
            false,
            true,
        );
        line_y += line_h;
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
        return 0;
    }

    let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if state_ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *state_ptr;

    match msg {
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
            let mut new_hover = None;
            for hb in &state.hitboxes {
                if hb.enabled && hb.contains(pt.x, pt.y) {
                    new_hover = Some(hb.action);
                    break;
                }
            }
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
    initial_logs.push_back(format!(
        "{APP_NAME} v{APP_VERSION} başlatıldı. Sistem diski koruma dışı tutuldu."
    ));

    let mut state = Box::new(AppState {
        hwnd: 0,
        dpi: 96,
        client_w: 1000,
        client_h: 690,
        settings,
        drives: Vec::new(),
        selected_idx: 0,
        busy: false,
        busy_label: String::new(),
        last_scan: None,
        logs: initial_logs,
        hitboxes: Vec::new(),
        hovered_action: None,
        tracking_mouse: false,
        big_icon,
    });

    let title_w = to_wide_null(APP_NAME);
    let state_ptr = (&mut *state) as *mut AppState as *mut c_void;
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            cls_name.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            120,
            60,
            1000,
            690,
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
