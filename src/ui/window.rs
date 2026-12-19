use crate::config::{load_settings, save_settings, AppSettings, APP_NAME, APP_VERSION};
use crate::core::disk::{
    enumerate_drives_with_scope, set_drive_protection, set_whole_disk_protection,
};
use crate::core::disk_ops::{
    evaluate_drive_op_policy, max_volume_label_chars, open_disk_management, open_drive_in_explorer,
    open_drive_properties, open_windows_format_dialog, rename_drive_volume, safe_eject_drive,
    validate_volume_label, EjectOutcome, FormatOutcome,
};
use crate::core::integrity::{
    create_and_save_manifest_with_progress, verify_manifest_with_progress, IntegrityError,
    IntegrityPhase, IntegrityProgress,
};
use crate::core::pin::{
    drive_pin_exists, exe_pin_path, remove_drive_pin, resolve_effective_pin_from_paths,
    write_drive_pin, EffectivePin, PinRecord, PinSource,
};
use crate::core::safety::{
    classify_protection_mode, collect_sibling_lockable_drives, select_preferred_drive_index,
};
use crate::core::types::{
    DriveInfo, DriveScanResult, ExecutionScope, PartitionStyle, ProtectionMode, ReleaseInfo,
    ThreatKind, ThreatScanReport, UpdateCheckResult, VaccineStatus,
};
use crate::core::updater::{
    check_latest_release, download_and_apply_update_with_progress, progress_ratio, UpdateProgress,
};
use crate::core::vaccine::{
    apply_autorun_vaccine, clean_drive_threats, list_quarantined_items, purge_all_quarantined,
    restore_all_quarantined, scan_drive_threats,
};
use crate::ui::dialogs::{ask_yes_no, prompt_single_input, prompt_two_inputs, show_info, show_warn};
use crate::ui::graphics::{GdiplusGuard, GpCanvas, OrbVisualState};
use crate::ui::music::{self, MusicSourceKind, DEV_MUSIC_YT_TITLE, DEV_MUSIC_YT_URL};
use crate::ui::qr::{easter_egg_qr, EASTER_EGG_URL, GITHUB_PROFILE_URL};
use crate::ui::sound;
use crate::ui::theme::{self, scale, scalef, ThemeId};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{
    GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject,
    EndPaint, GetDC, GetDeviceCaps, GetMonitorInfoW, InvalidateRect, MonitorFromWindow, ReleaseDC,
    SelectObject, LOGPIXELSX, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT, SRCCOPY,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, GetWindowRect, IsIconic, IsZoomed, KillTimer, LoadCursorW,
    LoadImageW, PostMessageW, PostQuitMessage, RegisterClassExW, SetLayeredWindowAttributes,
    SetProcessDPIAware, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow, TranslateMessage,
    CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, HICON, HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT,
    HTCAPTION, HTCLIENT, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT, HTTOPRIGHT, IDC_ARROW, IDC_HAND,
    IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, LWA_ALPHA, MINMAXINFO, MSG, NCCALCSIZE_PARAMS,
    SM_CXSCREEN, SM_CYSCREEN, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
    SWP_NOZORDER, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, SW_SHOW, WM_APP, WM_CLOSE, WM_CREATE,
    WM_DESTROY, WM_DEVICECHANGE, WM_DPICHANGED, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN,
    WM_KILLFOCUS, WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCACTIVATE, WM_NCCALCSIZE,
    WM_NCHITTEST, WM_PAINT, WM_RBUTTONUP, WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_EX_LAYERED,
    WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

const VK_ESCAPE: usize = 0x1B;

const WM_MOUSELEAVE: u32 = 0x02A3;
const WM_APP_WORKER_DONE: u32 = WM_APP + 10;
const TIMER_ANIM_ID: usize = 1;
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
    Developer,
}

impl NavTab {
    fn index(self) -> usize {
        match self {
            NavTab::Protect => 0,
            NavTab::Disks => 1,
            NavTab::Tools => 2,
            NavTab::Logs => 3,
            NavTab::Settings => 4,
            NavTab::Developer => 5,
        }
    }

    fn label(self) -> &'static str {
        match self {
            NavTab::Protect => "Koruma",
            NavTab::Disks => "Diskler",
            NavTab::Tools => "Araçlar",
            NavTab::Logs => "Kayıtlar",
            NavTab::Settings => "Ayarlar",
            NavTab::Developer => "Geliştirici",
        }
    }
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
    CancelIntegrity,
    ScanThreats,
    CleanThreats,
    ManageQuarantine,
    ApplyVaccine,
    SelectTheme(ThemeId),
    ToggleSound,
    OpenGithubProfile,
    OpenEasterEgg,
    ToggleDevMusic,
    PickDevMusicFile,
    OpenDevMusicUrl,
    RetryMandatoryUpdate,
    ExitApp,
    SelectDrive(usize),
    DiskCtxOpenExplorer(usize),
    DiskCtxToggleProtect(usize),
    DiskCtxRename(usize),
    DiskCtxFormat(usize),
    DiskCtxProperties(usize),
    DiskCtxDiskMgmt,
    DiskCtxEject(usize),
    WindowMinimize,
    WindowMaximize,
    WindowClose,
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
    IntegrityProgress(IntegrityProgress),
    SnapshotFinished(Result<String, IntegrityError>),
    VerifyFinished(Result<String, IntegrityError>),
    ScanFinished {
        letter: char,
        result: Result<ThreatScanReport, String>,
    },
    CleanFinished(Result<String, String>),
    VaccineFinished(Result<VaccineStatus, String>),
    DriveFormatFinished {
        letter: char,
        result: Result<FormatOutcome, String>,
    },
    DriveEjectFinished {
        letter: char,
        result: Result<EjectOutcome, String>,
    },
    UpdateChecked {
        silent_startup: bool,
        result: Result<UpdateCheckResult, String>,
    },
    UpdateProgress(UpdateProgress),
    UpdateApplied(Result<(), String>),
}

#[derive(Clone, Copy)]
struct DiskContextMenu {
    drive_idx: usize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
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
    integrity_progress: Option<IntegrityProgress>,
    integrity_cancel: Option<Arc<AtomicBool>>,
    integrity_cancelling: bool,
    integrity_drive_letter: Option<char>,
    integrity_is_verify: bool,
    last_scan: Option<(char, ThreatScanReport)>,
    disk_context_menu: Option<DiskContextMenu>,
    logs: VecDeque<LogEntry>,
    hitboxes: Vec<HitBox>,
    hovered_action: Option<ActionId>,
    tracking_mouse: bool,
    big_icon: HICON,
    small_icon: HICON,
    mandatory_update: Option<MandatoryUpdateState>,
    // 60fps smooth animations
    anim_time: f32,
    busy_spin_deg: f32,
    tab_anim: f32,
    nav_ind_pos: f32,
    acl_switch_pos: f32,
    last_tooltip_tab: Option<NavTab>,
    tooltip_alpha: f32,
    music_user_paused: bool,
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

    fn hovered_nav_tab(&self) -> Option<NavTab> {
        match self.hovered_action {
            Some(ActionId::SwitchTab(t)) => Some(t),
            _ => None,
        }
    }
}

fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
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

#[repr(C)]
struct DwmMargins {
    cx_left_width: i32,
    cx_right_width: i32,
    cy_top_height: i32,
    cy_bottom_height: i32,
}

fn update_dwm_border_color_compat(hwnd: HWND) {
    unsafe {
        let dwm_name = to_wide_null("dwmapi.dll");
        let dwm = LoadLibraryW(dwm_name.as_ptr());
        if dwm == 0 {
            return;
        }
        let fn_attr = b"DwmSetWindowAttribute\0";
        if let Some(proc) = GetProcAddress(dwm, fn_attr.as_ptr()) {
            type DwmSetFn = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
            let f: DwmSetFn = std::mem::transmute(proc);
            let border_bgr: u32 = theme::p().dwm_border_bgr;
            let _ = f(hwnd, 34, &border_bgr as *const u32 as *const c_void, 4);
        }
    }
}

/// Enables frameless DWM shadow, dark mode, rounded corners (Win11), and thin border via dynamic lookup; Win7-safe.
fn enable_frameless_dwm_compat(hwnd: HWND) {
    unsafe {
        let dwm_name = to_wide_null("dwmapi.dll");
        let dwm = LoadLibraryW(dwm_name.as_ptr());
        if dwm == 0 {
            return;
        }
        let fn_attr = b"DwmSetWindowAttribute\0";
        if let Some(proc) = GetProcAddress(dwm, fn_attr.as_ptr()) {
            type DwmSetFn = unsafe extern "system" fn(HWND, u32, *const c_void, u32) -> i32;
            let f: DwmSetFn = std::mem::transmute(proc);
            let enabled: i32 = 1;
            let _ = f(hwnd, 20, &enabled as *const i32 as *const c_void, 4);
            let _ = f(hwnd, 19, &enabled as *const i32 as *const c_void, 4);
            let corner_round: i32 = 2; // DWMWCP_ROUND on Win11
            let _ = f(hwnd, 33, &corner_round as *const i32 as *const c_void, 4);
            let border_bgr: u32 = theme::p().dwm_border_bgr;
            let _ = f(hwnd, 34, &border_bgr as *const u32 as *const c_void, 4);
        }
        let fn_ext = b"DwmExtendFrameIntoClientArea\0";
        if let Some(proc) = GetProcAddress(dwm, fn_ext.as_ptr()) {
            type DwmExtFn = unsafe extern "system" fn(HWND, *const DwmMargins) -> i32;
            let f: DwmExtFn = std::mem::transmute(proc);
            let margins = DwmMargins {
                cx_left_width: 0,
                cx_right_width: 0,
                cy_top_height: 1,
                cy_bottom_height: 0,
            };
            let _ = f(hwnd, &margins);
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

fn collect_target_drive_roots(state: &AppState, target: Option<&DriveInfo>) -> Vec<(char, String)> {
    let Some(drv) = target else {
        return Vec::new();
    };
    let mut roots = vec![(drv.letter, drv.root_path.clone())];
    for sib in collect_sibling_lockable_drives(&state.drives, drv) {
        if !roots.iter().any(|(l, _)| *l == sib.letter) {
            roots.push((sib.letter, sib.root_path));
        }
    }
    roots
}

fn resolve_current_effective_pin(state: &AppState) -> EffectivePin {
    let owned_roots = collect_target_drive_roots(state, state.selected_drive());
    let borrowed: Vec<(char, &str)> = owned_roots
        .iter()
        .map(|(l, r)| (*l, r.as_str()))
        .collect();
    let exe_pin = exe_pin_path();
    let local_pin = state.settings.local_pin_record();
    resolve_effective_pin_from_paths(&borrowed, exe_pin.as_deref(), local_pin.as_ref())
}

fn verify_pin_if_configured(state: &AppState) -> bool {
    match resolve_current_effective_pin(state) {
        EffectivePin::None => true,
        EffectivePin::Corrupted { source, detail } => {
            let src_label = match source {
                PinSource::DriveEmbedded(l) => {
                    format!("{l}:\\ sürücüsündeki taşınabilir PIN dosyası")
                }
                PinSource::ExeDirectory => {
                    "Uygulama klasöründeki taşınabilir PIN dosyası".to_string()
                }
                PinSource::LocalPc => "Bu bilgisayardaki yerel PIN ayarı".to_string(),
            };
            show_warn(
                state.hwnd,
                "PIN Kaydı Bozuk (Güvenlik Kilidi)",
                &format!(
                    "{src_label} bozuk veya değiştirilmiş olduğu için güvenlik gereği kilit açılamıyor.\n\nDetay: {detail}"
                ),
            );
            false
        }
        EffectivePin::Active { record, source } => {
            let prompt_msg = match source {
                PinSource::DriveEmbedded(letter) => format!(
                    "{letter}:\\ sürücüsüne gömülü Taşınabilir Yönetici PIN kodunu girin:"
                ),
                PinSource::ExeDirectory => {
                    "Uygulama yanındaki Taşınabilir Yönetici PIN kodunu girin:".to_string()
                }
                PinSource::LocalPc => "Kilidi açmak için Yönetici PIN kodunu girin:".to_string(),
            };
            let Some(entered) = prompt_single_input(
                state.hwnd,
                "Yönetici PIN — USB HDD DISK SECURITY X",
                &prompt_msg,
                "",
                true,
            ) else {
                return false;
            };
            if record.verify(&entered) {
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
    }
}

fn open_url_in_browser(url: &str) {
    unsafe {
        let dll = to_wide_null("shell32.dll");
        let hmod = LoadLibraryW(dll.as_ptr());
        if hmod == 0 {
            return;
        }
        if let Some(proc) = GetProcAddress(hmod, b"ShellExecuteW\0".as_ptr()) {
            type ShellExecFn = unsafe extern "system" fn(
                HWND,
                *const u16,
                *const u16,
                *const u16,
                *const u16,
                i32,
            ) -> isize;
            let f: ShellExecFn = std::mem::transmute(proc);
            let op = to_wide_null("open");
            let target = to_wide_null(url);
            let _ = f(0, op.as_ptr(), target.as_ptr(), null(), null(), SW_SHOW);
        }
    }
}

fn handle_action(state: &mut AppState, action: ActionId) {
    match action {
        ActionId::ToggleSound => {
            state.settings.enable_ui_sounds = !state.settings.enable_ui_sounds;
            let _ = save_settings(&state.settings);
            if state.settings.enable_ui_sounds {
                sound::play_click();
                if state.active_tab == NavTab::Developer && !state.music_user_paused {
                    let _ = music::start_or_resume(state.settings.dev_music_path.as_deref());
                }
            } else {
                music::pause();
            }
            state.push_log(
                LogTone::Info,
                if state.settings.enable_ui_sounds {
                    "Arayüz tıklama ve geçiş sesleri açıldı."
                } else {
                    "Arayüz sesleri sessize alındı."
                },
            );
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
            return;
        }
        ActionId::WindowMinimize => {
            unsafe { ShowWindow(state.hwnd, SW_MINIMIZE) };
            return;
        }
        ActionId::WindowMaximize => {
            unsafe {
                let cmd = if IsZoomed(state.hwnd) != 0 {
                    SW_RESTORE
                } else {
                    SW_MAXIMIZE
                };
                ShowWindow(state.hwnd, cmd);
            }
            return;
        }
        ActionId::WindowClose => {
            if let Some(flag) = &state.integrity_cancel {
                flag.store(true, Ordering::Relaxed);
            }
            unsafe { PostMessageW(state.hwnd, WM_CLOSE, 0, 0) };
            return;
        }
        _ => {}
    }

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
            state.disk_context_menu = None;
            if state.active_tab != tab {
                let prev_tab = state.active_tab;
                if state.settings.enable_ui_sounds {
                    sound::play_tab_switch();
                }
                state.active_tab = tab;
                state.tab_anim = 0.0;
                if tab == NavTab::Developer {
                    if state.settings.enable_ui_sounds && !state.music_user_paused {
                        let _ = music::start_or_resume(state.settings.dev_music_path.as_deref());
                    }
                } else if prev_tab == NavTab::Developer {
                    music::pause();
                }
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
            }
        }
        ActionId::SelectDrive(idx) => {
            if idx < state.drives.len() {
                state.selected_idx = idx;
                state.user_selected_drive = true;
                if state.active_tab != NavTab::Protect {
                    if state.active_tab == NavTab::Developer {
                        music::pause();
                    }
                    state.active_tab = NavTab::Protect;
                    state.tab_anim = 0.0;
                }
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
            let eff_pin = resolve_current_effective_pin(state);
            if !matches!(eff_pin, EffectivePin::None) {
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

                    let roots = collect_target_drive_roots(state, state.selected_drive());
                    let mut locked_letters = Vec::new();
                    let mut removed_letters = Vec::new();
                    for (letter, root) in &roots {
                        if drive_pin_exists(root) {
                            match remove_drive_pin(root) {
                                Ok(true) => removed_letters.push(format!("{letter}:\\")),
                                Ok(false) => {}
                                Err(_) => locked_letters.push(format!("{letter}:\\")),
                            }
                        }
                    }
                    for d in &mut state.drives {
                        d.has_drive_pin = drive_pin_exists(&d.root_path);
                    }

                    if !locked_letters.is_empty() {
                        show_warn(
                            state.hwnd,
                            "Sürücü Salt-Okunur Kilitli",
                            &format!(
                                "Yerel PIN ayarı kaldırıldı, ancak şu bölüm(ler) salt-okunur kilitli olduğu için taşınabilir PIN dosyası silinemedi: {}.\n\nÖnce 'Korumayı Durdur' ile kilidi açın, sonra PIN'i kaldırın.",
                                locked_letters.join(", ")
                            ),
                        );
                        state.push_log(
                            LogTone::Warn,
                            &format!(
                                "Yerel PIN kaldırıldı; salt-okunur bölüm(ler)de taşınabilir PIN kaldı: {}.",
                                locked_letters.join(", ")
                            ),
                        );
                    } else if !removed_letters.is_empty() {
                        state.push_log(
                            LogTone::Info,
                            &format!(
                                "Yönetici PIN kilidi yerel ayardan ve sürücüden ({}) kaldırıldı.",
                                removed_letters.join(", ")
                            ),
                        );
                    } else {
                        state.push_log(LogTone::Info, "Yönetici PIN kilidi kaldırıldı.");
                    }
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
                let record = PinRecord::new(&p1);
                state.settings.pin_salt_hex = Some(record.salt_hex.clone());
                state.settings.pin_hash_hex = Some(record.hash_hex.clone());
                if let Err(e) = save_settings(&state.settings) {
                    show_warn(state.hwnd, "Ayar Hatası", &e);
                }

                let roots = collect_target_drive_roots(state, state.selected_drive());
                let mut written_letters = Vec::new();
                let mut locked_letters = Vec::new();
                for (letter, root) in &roots {
                    let is_ro = state
                        .drives
                        .iter()
                        .find(|d| d.letter == *letter)
                        .map(|d| d.volume_is_read_only || d.ntfs_acl_locked)
                        .unwrap_or(false);
                    if is_ro {
                        locked_letters.push(format!("{letter}:\\"));
                    } else if write_drive_pin(root, &record).is_ok() {
                        written_letters.push(format!("{letter}:\\"));
                    } else {
                        locked_letters.push(format!("{letter}:\\"));
                    }
                }
                for d in &mut state.drives {
                    d.has_drive_pin = drive_pin_exists(&d.root_path);
                }

                if !locked_letters.is_empty() && written_letters.is_empty() {
                    show_warn(
                        state.hwnd,
                        "PIN Kaydedildi — Taşınabilir Gömme Bekliyor",
                        &format!(
                            "PIN bu bilgisayara kaydedildi.\n\nAncak {} şu an salt-okunur kilitli olduğu için taşınabilir PIN diske yazılamadı.\n\nBaşka PC'lerde de PIN sorulması için sürücüyü bir kez 'Korumayı Durdur' ile açıp tekrar 'Korumayı Başlat' yapın; yeni PIN diske otomatik gömülecektir.",
                            locked_letters.join(", ")
                        ),
                    );
                    state.push_log(
                        LogTone::Warn,
                        "PIN bu PC'ye kaydedildi; kilitli diske gömmek için 1 kez kilidi açıp yeniden kilitleyin.",
                    );
                } else if !written_letters.is_empty() {
                    state.push_log(
                        LogTone::Success,
                        &format!(
                            "Yönetici PIN kaydedildi ve diske gömüldü ({}) — tüm PC'lerde sorulur.",
                            written_letters.join(", ")
                        ),
                    );
                } else {
                    state.push_log(
                        LogTone::Success,
                        "Yönetici PIN kaydedildi; sürücü korunduğunda diske otomatik gömülecektir.",
                    );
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
            let pin_to_stamp = if enable {
                state.settings.local_pin_record().or_else(|| {
                    match resolve_current_effective_pin(state) {
                        EffectivePin::Active { record, .. } => Some(record),
                        _ => None,
                    }
                })
            } else {
                None
            };
            state.busy = true;
            state.busy_label = if enable {
                format!("{}:\\ korumaya alınıyor...", drive.letter)
            } else {
                format!("{}:\\ Bakım Moduna alınıyor...", drive.letter)
            };
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res =
                    set_drive_protection(&drive, enable, apply_acl, pin_to_stamp.as_ref())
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
            let pin_to_stamp = if enable {
                state.settings.local_pin_record().or_else(|| {
                    match resolve_current_effective_pin(state) {
                        EffectivePin::Active { record, .. } => Some(record),
                        _ => None,
                    }
                })
            } else {
                None
            };
            state.busy = true;
            state.busy_label = if enable {
                "Multiboot bölümler korumaya alınıyor...".to_string()
            } else {
                "Multiboot bölümler Bakım Moduna alınıyor...".to_string()
            };
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = set_whole_disk_protection(
                    &all_drives,
                    &drive,
                    enable,
                    apply_acl,
                    pin_to_stamp.as_ref(),
                )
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
            let cancel = Arc::new(AtomicBool::new(false));
            state.busy = true;
            state.integrity_cancel = Some(Arc::clone(&cancel));
            state.integrity_cancelling = false;
            state.integrity_drive_letter = Some(drive.letter);
            state.integrity_is_verify = false;
            state.integrity_progress = Some(IntegrityProgress {
                phase: IntegrityPhase::Indexing,
                files_done: 0,
                files_total: 0,
                bytes_done: 0,
                bytes_total: 0,
                skipped_count: 0,
                current_rel_path: String::new(),
            });
            state.busy_label = format!("{}:\\ dosyalar listeleniyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = create_and_save_manifest_with_progress(&drive, &cancel, |p| {
                    post_worker_event(hwnd, WorkerEvent::IntegrityProgress(p));
                })
                .map(|outcome| {
                    let m = outcome.manifest;
                    if outcome.skipped_files.is_empty() {
                        format!(
                            "{}:\\ — {} dosya ({}) BLAKE3 imzası kaydedildi.",
                            drive.letter,
                            m.file_count,
                            format_bytes(m.total_bytes)
                        )
                    } else {
                        format!(
                            "{}:\\ — {} dosya ({}) BLAKE3 imzası kaydedildi ({} kilitli dosya atlandı).",
                            drive.letter,
                            m.file_count,
                            format_bytes(m.total_bytes),
                            outcome.skipped_files.len()
                        )
                    }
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
            let cancel = Arc::new(AtomicBool::new(false));
            state.busy = true;
            state.integrity_cancel = Some(Arc::clone(&cancel));
            state.integrity_cancelling = false;
            state.integrity_drive_letter = Some(drive.letter);
            state.integrity_is_verify = true;
            state.integrity_progress = Some(IntegrityProgress {
                phase: IntegrityPhase::Indexing,
                files_done: 0,
                files_total: 0,
                bytes_done: 0,
                bytes_total: 0,
                skipped_count: 0,
                current_rel_path: String::new(),
            });
            state.busy_label = format!("{}:\\ doğrulama için dosyalar listeleniyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = verify_manifest_with_progress(&drive, &cancel, |p| {
                    post_worker_event(hwnd, WorkerEvent::IntegrityProgress(p));
                })
                .map(|rep| {
                    if rep.is_clean() && rep.skipped_files.is_empty() {
                        format!(
                            "TEMİZ ({}:\\): {} dosyanın tamamı doğrulandı; değişiklik yok.",
                            drive.letter, rep.clean_count
                        )
                    } else if rep.is_clean() {
                        format!(
                            "UYARI ({}:\\): {} temiz, {} okunamayan dosya atlandı!",
                            drive.letter,
                            rep.clean_count,
                            rep.skipped_files.len()
                        )
                    } else if rep.skipped_files.is_empty() {
                        format!(
                            "UYARI ({}:\\): {} temiz, {} değişmiş, {} eklenmiş, {} eksik!",
                            drive.letter,
                            rep.clean_count,
                            rep.modified.len(),
                            rep.added.len(),
                            rep.missing.len()
                        )
                    } else {
                        format!(
                            "UYARI ({}:\\): {} temiz, {} değişmiş, {} eklenmiş, {} eksik, {} atlanan!",
                            drive.letter,
                            rep.clean_count,
                            rep.modified.len(),
                            rep.added.len(),
                            rep.missing.len(),
                            rep.skipped_files.len()
                        )
                    }
                });
                post_worker_event(hwnd, WorkerEvent::VerifyFinished(res));
            });
        }
        ActionId::CancelIntegrity => {
            if let Some(flag) = &state.integrity_cancel {
                flag.store(true, Ordering::Relaxed);
                state.integrity_cancelling = true;
                state.busy_label = "İşlem iptal ediliyor...".to_string();
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
            }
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
            if drive.volume_is_read_only || drive.ntfs_acl_locked {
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
            let mut preview_lines: Vec<String> = report
                .findings
                .iter()
                .take(8)
                .map(|f| {
                    let action_tag = match f.kind {
                        ThreatKind::HijackedHiddenFolder => "[Klasör Aç]",
                        _ => "[Karantina]",
                    };
                    let display_name = if f.name.trim().is_empty() {
                        "(Boşluk isimli klasör)"
                    } else {
                        f.name.as_str()
                    };
                    format!("• {action_tag} {display_name}")
                })
                .collect();
            if report.findings.len() > 8 {
                preview_lines.push(format!("... ve {} öğe daha.", report.findings.len() - 8));
            }
            let confirm_msg = format!(
                "{}:\\ üzerinde {} şüpheli öğe bulundu:\n\n{}\n\nGizli klasörler görünür yapılacak ve dosyalar karantinaya taşınacak. Devam edilsin mi?",
                drive.letter,
                report.findings.len(),
                preview_lines.join("\n")
            );
            if !ask_yes_no(state.hwnd, "Temizlik ve Karantina Onayı", &confirm_msg) {
                return;
            }
            state.busy = true;
            state.busy_label = format!("{}:\\ şüpheli dosyalar karantinaya alınıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let res = clean_drive_threats(&drive.root_path, &report).map(|c| {
                    if c.skipped_errors.is_empty() {
                        format!(
                            "{}:\\ temizlendi: {} klasör açıldı, {} dosya karantinaya alındı.",
                            drive.letter, c.unhidden_folders, c.quarantined_files
                        )
                    } else {
                        format!(
                            "{}:\\ kısmi temizlik: {} klasör açıldı, {} dosya karantinaya alındı ({} öğe kilitli/atlandı).",
                            drive.letter,
                            c.unhidden_folders,
                            c.quarantined_files,
                            c.skipped_errors.len()
                        )
                    }
                });
                post_worker_event(hwnd, WorkerEvent::CleanFinished(res));
            });
        }
        ActionId::ManageQuarantine => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            if drive.volume_is_read_only || drive.ntfs_acl_locked {
                state.push_log(
                    LogTone::Warn,
                    "Karantina yönetimi için önce Bakım Modunu (korumayı durdur) açın.",
                );
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
                return;
            }
            let items = list_quarantined_items(&drive.root_path);
            if items.is_empty() {
                show_info(
                    state.hwnd,
                    "Karantina Boş",
                    &format!("{}:\\ sürücüsünde karantinada bekleyen dosya yok.", drive.letter),
                );
                return;
            }
            let mut list_lines: Vec<String> = items
                .iter()
                .take(8)
                .map(|it| format!("• {}", it.original_name))
                .collect();
            if items.len() > 8 {
                list_lines.push(format!("... ve {} dosya daha.", items.len() - 8));
            }
            let msg = format!(
                "{}:\\ karantinasında {} dosya bulunuyor:\n\n{}\n\nBu dosyalar KALICI OLARAK SİLİNSİN mi?\n(Geri yüklemek istiyorsanız 'Hayır'a tıklayın)",
                drive.letter,
                items.len(),
                list_lines.join("\n")
            );
            if ask_yes_no(state.hwnd, "Karantina Yönetimi", &msg) {
                match purge_all_quarantined(&drive.root_path) {
                    Ok(cnt) => {
                        state.push_log(
                            LogTone::Success,
                            format!("{}:\\ karantinasından {cnt} dosya kalıcı olarak silindi.", drive.letter),
                        );
                        trigger_refresh(state);
                        return;
                    }
                    Err(e) => {
                        state.push_log(LogTone::Error, e.clone());
                        show_warn(state.hwnd, "Karantina Silme Hatası", &e);
                    }
                }
            } else if ask_yes_no(
                state.hwnd,
                "Karantinadan Geri Yükle",
                &format!(
                    "Karantinadaki {} dosya {}:\\ üzerindeki orijinal konumuna GERİ YÜKLENSİN mi?",
                    items.len(),
                    drive.letter
                ),
            ) {
                match restore_all_quarantined(&drive.root_path) {
                    Ok(cnt) => {
                        state.push_log(
                            LogTone::Info,
                            format!("{}:\\ karantinasından {cnt} dosya orijinal yerine geri yüklendi.", drive.letter),
                        );
                        trigger_refresh(state);
                        return;
                    }
                    Err(e) => {
                        state.push_log(LogTone::Error, e.clone());
                        show_warn(state.hwnd, "Geri Yükleme Hatası", &e);
                    }
                }
            }
        }
        ActionId::SelectTheme(id) => {
            if state.settings.theme != id {
                state.settings.theme = id;
                theme::set_active_theme(id);
                let _ = save_settings(&state.settings);
                update_dwm_border_color_compat(state.hwnd);
                state.push_log(
                    LogTone::Info,
                    format!("Arayüz teması güncellendi: {}.", id.display_name()),
                );
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
            }
        }
        ActionId::ApplyVaccine => {
            if state.busy {
                return;
            }
            let Some(drive) = state.selected_drive().cloned() else {
                return;
            };
            if drive.volume_is_read_only || drive.ntfs_acl_locked {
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
        ActionId::OpenGithubProfile => {
            open_url_in_browser(GITHUB_PROFILE_URL);
            state.push_log(LogTone::Info, "Fatih Akçakaya GitHub profili tarayıcıda açıldı.");
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::OpenEasterEgg => {
            open_url_in_browser(EASTER_EGG_URL);
            state.push_log(LogTone::Info, "Sürpriz geliştirici mesajı tarayıcıda açıldı :D");
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::ToggleDevMusic => {
            if music::is_playing() {
                music::pause();
                state.music_user_paused = true;
            } else {
                state.music_user_paused = false;
                if let Err(e) = music::start_or_resume(state.settings.dev_music_path.as_deref()) {
                    state.push_log(LogTone::Warn, e);
                }
            }
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::PickDevMusicFile => {
            if let Some(path) = music::pick_audio_file_dialog(state.hwnd) {
                state.settings.dev_music_path = Some(path.clone());
                state.settings.enable_ui_sounds = true;
                let _ = save_settings(&state.settings);
                state.music_user_paused = false;
                music::stop_and_close();
                match music::start_or_resume(state.settings.dev_music_path.as_deref()) {
                    Ok(MusicSourceKind::LocalFile(name)) => {
                        state.push_log(
                            LogTone::Success,
                            format!("Özel müzik yüklendi: {name}"),
                        );
                    }
                    Ok(MusicSourceKind::BuiltinTribute) => {}
                    Err(e) => {
                        state.push_log(LogTone::Error, e.clone());
                        show_warn(state.hwnd, "Müzik Çalma Hatası", &e);
                    }
                }
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
            }
        }
        ActionId::OpenDevMusicUrl => {
            music::pause();
            state.music_user_paused = true;
            open_url_in_browser(DEV_MUSIC_YT_URL);
            state.push_log(
                LogTone::Info,
                format!("{DEV_MUSIC_YT_TITLE} YouTube üzerinde açıldı."),
            );
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::DiskCtxOpenExplorer(idx) => {
            let Some(drive) = state.drives.get(idx).cloned() else {
                return;
            };
            match open_drive_in_explorer(&drive) {
                Ok(()) => state.push_log(
                    LogTone::Info,
                    format!("{}:\\ Windows Gezgini'nde açıldı.", drive.letter),
                ),
                Err(e) => {
                    state.push_log(LogTone::Error, e.clone());
                    show_warn(state.hwnd, "Explorer Açılamadı", &e);
                }
            }
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::DiskCtxToggleProtect(idx) => {
            if idx < state.drives.len() {
                state.selected_idx = idx;
                state.user_selected_drive = true;
                handle_action(state, ActionId::ToggleProtect);
            }
        }
        ActionId::DiskCtxRename(idx) => {
            if state.busy {
                return;
            }
            let Some(drive) = state.drives.get(idx).cloned() else {
                return;
            };
            let policy = evaluate_drive_op_policy(&drive);
            if !policy.can_rename {
                let msg = policy
                    .rename_reason
                    .unwrap_or("Bu disk yeniden adlandırılamaz.")
                    .to_string();
                state.push_log(LogTone::Warn, msg.clone());
                show_warn(state.hwnd, "Yeniden Adlandırılamadı", &msg);
                return;
            }
            let max_len = max_volume_label_chars(&drive.filesystem);
            let prompt = format!(
                "Yeni disk adı ({} — en fazla {} karakter, boş bırakırsanız temizlenir):",
                drive.filesystem, max_len
            );
            let Some(new_name) = prompt_single_input(
                state.hwnd,
                &format!("{}:\\ Yeniden Adlandır", drive.letter),
                &prompt,
                &drive.label,
                false,
            ) else {
                return;
            };
            let validated = match validate_volume_label(&drive.filesystem, &new_name) {
                Ok(v) => v,
                Err(err) => {
                    state.push_log(LogTone::Warn, err.clone());
                    show_warn(state.hwnd, "Geçersiz Disk Adı", &err);
                    return;
                }
            };
            match rename_drive_volume(&drive, &validated) {
                Ok(applied) => {
                    let shown = if applied.is_empty() {
                        "(etiketsiz)".to_string()
                    } else {
                        applied
                    };
                    state.push_log(
                        LogTone::Success,
                        format!("{}:\\ disk adı güncellendi: {shown}", drive.letter),
                    );
                    trigger_refresh(state);
                }
                Err(err) => {
                    state.push_log(LogTone::Error, err.clone());
                    show_warn(state.hwnd, "Yeniden Adlandırma Hatası", &err);
                }
            }
        }
        ActionId::DiskCtxFormat(idx) => {
            if state.busy {
                return;
            }
            let Some(drive) = state.drives.get(idx).cloned() else {
                return;
            };
            let policy = evaluate_drive_op_policy(&drive);
            if !policy.can_format {
                let msg = policy
                    .format_reason
                    .unwrap_or("Bu disk biçimlendirilemez.")
                    .to_string();
                state.push_log(LogTone::Warn, msg.clone());
                show_warn(state.hwnd, "Biçimlendirilemiyor", &msg);
                return;
            }
            let confirm_msg = format!(
                "{}:\\ ({} — {}, {}) sürücüsü için Windows Biçimlendirme penceresi açılacak.\n\nBiçimlendirme işlemi sürücüdeki TÜM VERİLERİ KALICI OLARAK SİLER.\nDevam etmek istediğinize emin misiniz?",
                drive.letter,
                drive.label,
                drive.filesystem,
                format_bytes(drive.total_bytes)
            );
            if !ask_yes_no(state.hwnd, "Biçimlendirme Onayı", &confirm_msg) {
                state.push_log(
                    LogTone::Info,
                    format!("{}:\\ biçimlendirme iptal edildi.", drive.letter),
                );
                unsafe { InvalidateRect(state.hwnd, null(), 0) };
                return;
            }
            state.busy = true;
            state.busy_label = format!(
                "{}:\\ Windows biçimlendirme penceresi açık...",
                drive.letter
            );
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let result = open_windows_format_dialog(&drive);
                post_worker_event(
                    hwnd,
                    WorkerEvent::DriveFormatFinished {
                        letter: drive.letter,
                        result,
                    },
                );
            });
        }
        ActionId::DiskCtxProperties(idx) => {
            let Some(drive) = state.drives.get(idx).cloned() else {
                return;
            };
            match open_drive_properties(state.hwnd, &drive) {
                Ok(()) => state.push_log(
                    LogTone::Info,
                    format!("{}:\\ Windows özellikleri açıldı.", drive.letter),
                ),
                Err(e) => {
                    state.push_log(LogTone::Error, e.clone());
                    show_warn(state.hwnd, "Özellikler Açılamadı", &e);
                }
            }
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::DiskCtxDiskMgmt => {
            match open_disk_management() {
                Ok(()) => state.push_log(
                    LogTone::Info,
                    "Windows Disk Yönetimi (diskmgmt.msc) açıldı.",
                ),
                Err(e) => {
                    state.push_log(LogTone::Error, e.clone());
                    show_warn(state.hwnd, "Disk Yönetimi Açılamadı", &e);
                }
            }
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
        }
        ActionId::DiskCtxEject(idx) => {
            if state.busy {
                return;
            }
            let Some(drive) = state.drives.get(idx).cloned() else {
                return;
            };
            let policy = evaluate_drive_op_policy(&drive);
            if !policy.can_eject {
                let msg = policy
                    .eject_reason
                    .unwrap_or("Bu disk güvenli çıkarılamıyor.")
                    .to_string();
                state.push_log(LogTone::Warn, msg.clone());
                show_warn(state.hwnd, "Güvenli Çıkarılamadı", &msg);
                return;
            }
            state.busy = true;
            state.busy_label = format!("{}:\\ güvenli çıkarılıyor...", drive.letter);
            let hwnd = state.hwnd;
            unsafe { InvalidateRect(hwnd, null(), 0) };
            std::thread::spawn(move || {
                let result = safe_eject_drive(&drive);
                post_worker_event(
                    hwnd,
                    WorkerEvent::DriveEjectFinished {
                        letter: drive.letter,
                        result,
                    },
                );
            });
        }
        ActionId::RetryMandatoryUpdate
        | ActionId::ExitApp
        | ActionId::WindowMinimize
        | ActionId::WindowMaximize
        | ActionId::WindowClose
        | ActionId::ToggleSound => {}
    }
}

fn handle_worker_event(state: &mut AppState, ev: WorkerEvent) {
    match ev {
        WorkerEvent::DrivesRefreshed(scan_res) => {
            state.busy = false;
            state.busy_label.clear();
            state.disk_context_menu = None;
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
        WorkerEvent::IntegrityProgress(p) => {
            if !state.busy || state.integrity_cancel.is_none() {
                return;
            }
            let letter = state.integrity_drive_letter.unwrap_or('?');
            if !state.integrity_cancelling {
                state.busy_label = match p.phase {
                    IntegrityPhase::Indexing => format!(
                        "{}:\\ dosyalar listeleniyor... ({} dosya, {})",
                        letter,
                        p.files_total,
                        format_bytes(p.bytes_total)
                    ),
                    IntegrityPhase::Hashing => {
                        let pct = if p.bytes_total > 0 {
                            ((p.bytes_done as f64 / p.bytes_total as f64) * 100.0).clamp(0.0, 100.0)
                                as u32
                        } else if p.files_total > 0 {
                            ((p.files_done as f64 / p.files_total as f64) * 100.0).clamp(0.0, 100.0)
                                as u32
                        } else {
                            0
                        };
                        let op = if state.integrity_is_verify {
                            "Doğrulama"
                        } else {
                            "BLAKE3"
                        };
                        format!(
                            "{}:\\ {}: {}/{} dosya • {} / {} (%{})",
                            letter,
                            op,
                            p.files_done,
                            p.files_total,
                            format_bytes(p.bytes_done),
                            format_bytes(p.bytes_total),
                            pct
                        )
                    }
                    IntegrityPhase::Saving => {
                        format!("{}:\\ BLAKE3 imza dosyası kaydediliyor...", letter)
                    }
                };
            }
            state.integrity_progress = Some(p);
            unsafe { InvalidateRect(state.hwnd, null(), 0) };
            return;
        }
        WorkerEvent::SnapshotFinished(res) => {
            state.busy = false;
            state.busy_label.clear();
            state.integrity_progress = None;
            state.integrity_cancel = None;
            state.integrity_cancelling = false;
            let letter = state.integrity_drive_letter.take().unwrap_or('?');
            match res {
                Ok(msg) => {
                    state.push_log(LogTone::Success, msg);
                    trigger_refresh(state);
                    return;
                }
                Err(IntegrityError::Cancelled) => {
                    state.push_log(
                        LogTone::Warn,
                        format!("{letter}:\\ BLAKE3 imza oluşturma işlemi iptal edildi."),
                    );
                }
                Err(IntegrityError::Message(e)) => {
                    state.push_log(LogTone::Error, format!("İmza hatası: {e}"));
                }
            }
        }
        WorkerEvent::VerifyFinished(res) => {
            state.busy = false;
            state.busy_label.clear();
            state.integrity_progress = None;
            state.integrity_cancel = None;
            state.integrity_cancelling = false;
            let letter = state.integrity_drive_letter.take().unwrap_or('?');
            match res {
                Ok(msg) => {
                    let tone = if msg.starts_with("TEMİZ") {
                        LogTone::Success
                    } else {
                        LogTone::Warn
                    };
                    state.push_log(tone, msg);
                }
                Err(IntegrityError::Cancelled) => {
                    state.push_log(
                        LogTone::Warn,
                        format!("{letter}:\\ bütünlük doğrulama işlemi iptal edildi."),
                    );
                }
                Err(IntegrityError::Message(e)) => {
                    state.push_log(LogTone::Error, format!("Doğrulama hatası: {e}"));
                }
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
                    trigger_refresh(state);
                    return;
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
        WorkerEvent::DriveFormatFinished { letter, result } => {
            state.busy = false;
            state.busy_label.clear();
            match result {
                Ok(FormatOutcome::Completed) => {
                    state.push_log(
                        LogTone::Success,
                        format!("{letter}:\\ Windows biçimlendirmesi tamamlandı."),
                    );
                    trigger_refresh(state);
                    return;
                }
                Ok(FormatOutcome::Cancelled) => {
                    state.push_log(
                        LogTone::Info,
                        format!("{letter}:\\ biçimlendirme penceresi kapatıldı."),
                    );
                }
                Err(err) => {
                    state.push_log(LogTone::Error, format!("{letter}:\\ biçimlendirme: {err}"));
                    show_warn(state.hwnd, "Biçimlendirme Hatası", &err);
                }
            }
        }
        WorkerEvent::DriveEjectFinished { letter, result } => {
            state.busy = false;
            state.busy_label.clear();
            match result {
                Ok(EjectOutcome::Ejected) => {
                    state.push_log(
                        LogTone::Success,
                        format!("{letter}:\\ güvenle ayrıldı; cihazı çıkarabilirsiniz."),
                    );
                    trigger_refresh(state);
                    return;
                }
                Ok(EjectOutcome::OpenedSafelyRemoveUi) => {
                    state.push_log(
                        LogTone::Info,
                        format!(
                            "{letter}:\\ için Windows Donanımı Güvenle Kaldır penceresi açıldı."
                        ),
                    );
                    trigger_refresh(state);
                    return;
                }
                Err(err) => {
                    state.push_log(LogTone::Error, format!("{letter}:\\ çıkarma: {err}"));
                    show_warn(state.hwnd, "Güvenli Çıkarma Hatası", &err);
                }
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
                        format!("Yazılım güncel (v{current} / Son: v{latest})."),
                    );
                }
                Ok(UpdateCheckResult::UpdateAvailable(rel)) => {
                    state.push_log(
                        LogTone::Warn,
                        format!("Zorunlu güncelleme v{} başlatıldı.", rel.version),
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
        theme::p().btn_disabled
    } else if is_hov {
        bg_hover
    } else {
        bg_normal
    };
    let txt_c = if enabled { fg } else { theme::p().text_muted };
    canvas.fill_round_rect(x as f32, y as f32, w as f32, h as f32, radius, bg);
    if border != 0 {
        canvas.draw_round_rect(
            x as f32,
            y as f32,
            w as f32,
            h as f32,
            radius,
            if is_hov { theme::p().border_active } else { border },
            1.0,
        );
    }
    canvas.draw_text_display(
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
    mono: bool,
) {
    canvas.fill_round_rect(x as f32, y as f32, w as f32, h as f32, radius, bg);
    if border != 0 {
        canvas.draw_round_rect(x as f32, y as f32, w as f32, h as f32, radius, border, 1.0);
    }
    if mono {
        canvas.draw_text_mono(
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
    } else {
        canvas.draw_text_display(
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
}

fn render_header_and_banner(
    state: &mut AppState,
    canvas: &GpCanvas,
    w: i32,
    pad: i32,
) -> i32 {
    let dpi = state.dpi;

    // Seamless integrated caption strip (drag area + native-feel min/max/close controls)
    let caption_h = scale(30, dpi);
    let sm_icon_sz = scale(16, dpi);
    let sm_icon_y = (caption_h - sm_icon_sz) / 2;
    canvas.draw_hicon(state.small_icon, pad, sm_icon_y, sm_icon_sz, sm_icon_sz);
    canvas.draw_text_ellipsis(
        APP_NAME,
        (pad + sm_icon_sz + scale(8, dpi)) as f32,
        scale(6, dpi) as f32,
        (w - pad - scale(140, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.0, dpi),
        false,
        theme::p().text_muted,
        false,
        true,
    );

    let win_btn_w = scale(42, dpi);
    let win_btn_h = caption_h;
    let snd_btn_w = scale(32, dpi);
    let snd_btn_x = w - win_btn_w * 3 - snd_btn_w;
    let snd_hovered = state.hovered_action == Some(ActionId::ToggleSound);
    if snd_hovered {
        canvas.fill_rect(
            snd_btn_x as f32,
            0.0,
            snd_btn_w as f32,
            win_btn_h as f32,
            theme::p().bg_card_hover,
        );
    }
    let snd_col = if snd_hovered {
        theme::p().accent_cyan
    } else if state.settings.enable_ui_sounds {
        theme::p().text_secondary
    } else {
        theme::p().text_muted
    };
    canvas.draw_speaker_icon(
        snd_btn_x as f32 + snd_btn_w as f32 * 0.5,
        win_btn_h as f32 * 0.5,
        scalef(14.0, dpi),
        !state.settings.enable_ui_sounds,
        snd_col,
    );
    state.hitboxes.push(HitBox {
        x: snd_btn_x,
        y: 0,
        w: snd_btn_w,
        h: win_btn_h,
        action: ActionId::ToggleSound,
        enabled: true,
    });

    let controls: [(ActionId, i32); 3] = [
        (ActionId::WindowMinimize, w - win_btn_w * 3),
        (ActionId::WindowMaximize, w - win_btn_w * 2),
        (ActionId::WindowClose, w - win_btn_w),
    ];
    for (act, bx) in controls {
        let hovered = state.hovered_action == Some(act);
        if hovered {
            let hover_bg = if act == ActionId::WindowClose {
                0xFFDC_2626
            } else {
                theme::p().bg_card_hover
            };
            canvas.fill_rect(bx as f32, 0.0, win_btn_w as f32, win_btn_h as f32, hover_bg);
        }
        let fg = if hovered {
            0xFFFF_FFFF
        } else {
            theme::p().text_secondary
        };
        let cx = bx as f32 + win_btn_w as f32 * 0.5;
        let cy = win_btn_h as f32 * 0.5;
        match act {
            ActionId::WindowMinimize => {
                let half = scalef(5.0, dpi);
                canvas.draw_line_round(cx - half, cy + scalef(1.0, dpi), cx + half, cy + scalef(1.0, dpi), fg, scalef(1.3, dpi));
            }
            ActionId::WindowMaximize => {
                let zoomed = unsafe { IsZoomed(state.hwnd) != 0 };
                if zoomed {
                    let s = scalef(7.2, dpi);
                    let off = scalef(2.2, dpi);
                    canvas.draw_rect(cx - s * 0.5 + off, cy - s * 0.5 - off * 0.5, s, s, fg, scalef(1.2, dpi));
                    canvas.fill_rect(cx - s * 0.5 - off * 0.5, cy - s * 0.5 + off * 0.5, s, s, if hovered { theme::p().bg_card_hover } else { theme::p().bg_top });
                    canvas.draw_rect(cx - s * 0.5 - off * 0.5, cy - s * 0.5 + off * 0.5, s, s, fg, scalef(1.2, dpi));
                } else {
                    let s = scalef(9.0, dpi);
                    canvas.draw_rect(cx - s * 0.5, cy - s * 0.5, s, s, fg, scalef(1.25, dpi));
                }
            }
            ActionId::WindowClose => {
                let d = scalef(4.4, dpi);
                canvas.draw_line_round(cx - d, cy - d, cx + d, cy + d, fg, scalef(1.35, dpi));
                canvas.draw_line_round(cx - d, cy + d, cx + d, cy - d, fg, scalef(1.35, dpi));
            }
            _ => {}
        }
        state.hitboxes.push(HitBox {
            x: bx,
            y: 0,
            w: win_btn_w,
            h: win_btn_h,
            action: act,
            enabled: true,
        });
    }

    // Unified Brand Header (continuous seamless dark surface, prominent larger shield logo)
    let header_y = caption_h;
    let header_h = scale(64, dpi);
    let icon_sz = scale(46, dpi);
    let icon_y = header_y + scale(9, dpi);

    canvas.fill_ellipse(
        (pad - scale(4, dpi)) as f32,
        (icon_y - scale(4, dpi)) as f32,
        (icon_sz + scale(8, dpi)) as f32,
        (icon_sz + scale(8, dpi)) as f32,
        theme::with_alpha(theme::p().accent_cyan, 26),
    );
    canvas.draw_hicon(state.big_icon, pad, icon_y, icon_sz, icon_sz);

    let tx = pad + icon_sz + scale(13, dpi);
    canvas.draw_text_display(
        "USB Security X",
        tx as f32,
        (header_y + scale(10, dpi)) as f32,
        scale(142, dpi) as f32,
        scale(23, dpi) as f32,
        scalef(16.5, dpi),
        true,
        theme::p().text_primary,
        false,
        true,
    );
    canvas.draw_text_mono(
        &format!("v{APP_VERSION}"),
        (tx + scale(138, dpi)) as f32,
        (header_y + scale(14, dpi)) as f32,
        scale(56, dpi) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::p().text_muted,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "Tak. Kilitle. Güvende kal.",
        tx as f32,
        (header_y + scale(35, dpi)) as f32,
        scale(220, dpi) as f32,
        scale(17, dpi) as f32,
        scalef(11.5, dpi),
        false,
        theme::p().text_secondary,
        false,
        true,
    );

    // Top-right corporate status pill
    let (pill_bg, pill_fg, pill_txt) = match state.selected_drive() {
        Some(d) => match classify_protection_mode(d) {
            ProtectionMode::ProtectedGptPortable | ProtectionMode::ProtectedMbrLocal => {
                (theme::p().status_on_bg, theme::p().status_on_fg, "Korumalı")
            }
            ProtectionMode::ProtectedAclOnly => {
                (theme::p().status_wait_bg, theme::p().status_wait_fg, "NTFS Kilitli")
            }
            ProtectionMode::PendingRemount => {
                (theme::p().status_wait_bg, theme::p().status_wait_fg, "Beklemede")
            }
            ProtectionMode::WritableMaintenance => {
                (theme::p().status_off_bg, theme::p().status_off_fg, "Devre dışı")
            }
        },
        None => (theme::p().btn_sec_bg, theme::p().text_muted, "Disk yok"),
    };

    let pill_w = scale(104, dpi);
    let pill_h = scale(27, dpi);
    let pill_x = w - pad - pill_w;
    let pill_y = header_y + scale(18, dpi);
    canvas.fill_round_rect(
        pill_x as f32,
        pill_y as f32,
        pill_w as f32,
        pill_h as f32,
        scalef(13.5, dpi),
        pill_bg,
    );
    let dot_sz = scale(6, dpi);
    canvas.fill_ellipse(
        (pill_x + scale(12, dpi)) as f32,
        (pill_y + (pill_h - dot_sz) / 2) as f32,
        dot_sz as f32,
        dot_sz as f32,
        pill_fg,
    );
    canvas.draw_text_display(
        pill_txt,
        (pill_x + scale(22, dpi)) as f32,
        pill_y as f32,
        (pill_w - scale(28, dpi)) as f32,
        pill_h as f32,
        scalef(11.0, dpi),
        true,
        pill_fg,
        false,
        true,
    );

    // Top Contextual Banner
    let banner_y = header_y + header_h + scale(2, dpi);
    let banner_h = scale(56, dpi);
    let banner_w = w - pad * 2;
    canvas.fill_round_rect(
        pad as f32,
        banner_y as f32,
        banner_w as f32,
        banner_h as f32,
        scalef(11.0, dpi),
        theme::p().bg_banner_cyan,
    );
    canvas.draw_round_rect(
        pad as f32,
        banner_y as f32,
        banner_w as f32,
        banner_h as f32,
        scalef(11.0, dpi),
        theme::p().border_banner_cyan,
        1.1,
    );

    if let Some(m) = &state.mandatory_update {
        let r_cx = (pad + scale(20, dpi)) as f32;
        let r_cy = (banner_y + banner_h / 2) as f32;
        canvas.draw_refresh_icon(r_cx, r_cy, scalef(7.5, dpi), theme::p().accent_cyan);
        canvas.draw_text_display(
            &format!("Sürüm {} zorunlu güncellemesi", m.release.version),
            (pad + scale(38, dpi)) as f32,
            (banner_y + scale(8, dpi)) as f32,
            (banner_w - scale(52, dpi)) as f32,
            scale(19, dpi) as f32,
            scalef(12.0, dpi),
            true,
            theme::p().text_primary,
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
            theme::p().accent_cyan,
            false,
            true,
        );
    } else if let Some(d) = state.selected_drive().cloned() {
        let not_busy = !state.busy;
        let k_w = scale(52, dpi);
        let k_h = scale(21, dpi);
        let k_x = pad + scale(12, dpi);
        let k_y = banner_y + (banner_h - k_h) / 2;
        draw_micro_pill(
            canvas,
            k_x,
            k_y,
            k_w,
            k_h,
            d.media_kind.short_badge(),
            theme::p().accent_cyan_soft,
            theme::p().accent_cyan,
            theme::p().border_banner_cyan,
            scalef(9.5, dpi),
            scalef(5.0, dpi),
            true,
        );

        let act_w = scale(92, dpi);
        let act_h = scale(31, dpi);
        let act_x = pad + banner_w - scale(12, dpi) - act_w;
        let act_y = banner_y + (banner_h - act_h) / 2;

        let mid_x = k_x + k_w + scale(11, dpi);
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

        canvas.draw_text_display(
            &title,
            mid_x as f32,
            (banner_y + scale(10, dpi)) as f32,
            mid_w as f32,
            scale(19, dpi) as f32,
            scalef(12.5, dpi),
            true,
            theme::p().text_primary,
            false,
            true,
        );
        canvas.draw_text_mono(
            &sub,
            mid_x as f32,
            (banner_y + scale(31, dpi)) as f32,
            mid_w as f32,
            scale(17, dpi) as f32,
            scalef(10.5, dpi),
            false,
            theme::p().text_secondary,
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
            theme::p().cta_sky,
            theme::p().cta_sky_hover,
            theme::p().text_dark,
            0,
            not_busy,
            scalef(11.5, dpi),
            scalef(7.0, dpi),
        );
    } else {
        let r_cx = (pad + scale(20, dpi)) as f32;
        let r_cy = (banner_y + banner_h / 2) as f32;
        canvas.draw_refresh_icon(r_cx, r_cy, scalef(7.5, dpi), theme::p().accent_cyan);
        let act_w = scale(92, dpi);
        let act_h = scale(31, dpi);
        let act_x = pad + banner_w - scale(12, dpi) - act_w;
        let act_y = banner_y + (banner_h - act_h) / 2;

        canvas.draw_text_display(
            "USB veya Harici HDD Bekleniyor",
            (pad + scale(38, dpi)) as f32,
            (banner_y + scale(10, dpi)) as f32,
            (act_x - pad - scale(46, dpi)) as f32,
            scale(19, dpi) as f32,
            scalef(12.5, dpi),
            true,
            theme::p().text_primary,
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
            theme::p().text_secondary,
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
            theme::p().cta_sky,
            theme::p().cta_sky_hover,
            theme::p().text_dark,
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
    y_slide: i32,
) {
    let dpi = state.dpi;
    let body_h = (bottom - top).max(scale(340, dpi));
    let cx = w as f32 * 0.5;
    let orb_r = scalef(74.0, dpi).min(body_h as f32 * 0.185);
    let orb_cy = (top + y_slide) as f32 + body_h as f32 * 0.30;

    let not_busy = !state.busy && state.mandatory_update.is_none();
    let spin_opt = if state.busy {
        Some(state.busy_spin_deg)
    } else {
        None
    };

    if let Some(d) = state.selected_drive().cloned() {
        let mode = classify_protection_mode(&d);
        let siblings = collect_sibling_lockable_drives(&state.drives, &d);
        let has_multi = siblings.len() >= 2;

        let (orb_state, pulse_speed, headline, subtitle) = match mode {
            ProtectionMode::ProtectedGptPortable => (
                OrbVisualState::Protected,
                2.6f32,
                "Korunuyor",
                format!(
                    "Defender ve virüsler dosya silemez • {}",
                    d.media_kind.display_name()
                ),
            ),
            ProtectionMode::ProtectedMbrLocal => (
                OrbVisualState::Protected,
                2.6f32,
                "Korunuyor",
                format!(
                    "Bu bilgisayarda salt-okunur kilit aktif • {}",
                    d.media_kind.display_name()
                ),
            ),
            ProtectionMode::ProtectedAclOnly => (
                OrbVisualState::Pending,
                5.2f32,
                "NTFS Kilidi Aktif",
                "NTFS yazma kilidi aktif • Kaldırmak için Korumayı durdur'a tıklayın".to_string(),
            ),
            ProtectionMode::PendingRemount => (
                OrbVisualState::Pending,
                5.6f32,
                "Çıkarıp Takın",
                "Kilit yazıldı • Yeniden bağlandığında aktifleşecek".to_string(),
            ),
            ProtectionMode::WritableMaintenance => (
                OrbVisualState::Unprotected,
                4.2f32,
                "Korunmuyor",
                "Disk yazılabilir • Virüs ve silmeye açık".to_string(),
            ),
        };

        let pulse_01 = 0.5 + 0.5 * (state.anim_time * pulse_speed).sin();
        canvas.draw_hero_x_orb(cx, orb_cy, orb_r, orb_state, pulse_01, spin_opt);

        let title_y = orb_cy + orb_r + scale(22, dpi) as f32;
        canvas.draw_text_display(
            headline,
            pad as f32,
            title_y,
            (w - pad * 2) as f32,
            scale(36, dpi) as f32,
            scalef(26.0, dpi),
            true,
            theme::p().text_primary,
            true,
            true,
        );

        let sub_y = title_y + scale(38, dpi) as f32;
        canvas.draw_text_ellipsis(
            &subtitle,
            pad as f32,
            sub_y,
            (w - pad * 2) as f32,
            scale(20, dpi) as f32,
            scalef(12.5, dpi),
            false,
            theme::p().text_secondary,
            true,
            true,
        );

        // Signature Pill CTA Button
        let btn_w = scale(360, dpi).min(w - pad * 2);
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
                        theme::p().grad_cyan_top,
                        theme::p().grad_cyan_bot,
                        theme::p().grad_cyan_hover_top,
                        theme::p().grad_cyan_hover_bot,
                        theme::p().text_dark,
                        not_busy,
                    )
                } else {
                    (
                        ActionId::ToggleWholeDiskProtect,
                        format!("Korumayı durdur ({} Bölüm)", siblings.len()),
                        theme::p().grad_amber_top,
                        theme::p().grad_amber_bot,
                        theme::p().grad_amber_hover_top,
                        theme::p().grad_amber_hover_bot,
                        theme::p().text_dark,
                        not_busy,
                    )
                }
            } else if mode.is_protected() {
                (
                    ActionId::ToggleProtect,
                    "Korumayı durdur".to_string(),
                    theme::p().grad_amber_top,
                    theme::p().grad_amber_bot,
                    theme::p().grad_amber_hover_top,
                    theme::p().grad_amber_hover_bot,
                    theme::p().text_dark,
                    not_busy && !d.is_efi_or_reserved,
                )
            } else {
                (
                    ActionId::ToggleProtect,
                    "Korumayı başlat".to_string(),
                    theme::p().grad_cyan_top,
                    theme::p().grad_cyan_bot,
                    theme::p().grad_cyan_hover_top,
                    theme::p().grad_cyan_hover_bot,
                    theme::p().text_dark,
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
                theme::p().btn_disabled,
            );
        }

        let txt_col = if cta_enabled { cta_fg } else { theme::p().text_muted };
        let p_rad = scalef(7.0, dpi);
        let approx_text_offset = scale(74, dpi);
        let p_cx = (btn_x + btn_w / 2 - approx_text_offset) as f32;
        let p_cy = (btn_y + btn_h / 2) as f32;
        canvas.draw_power_icon(p_cx, p_cy, p_rad, txt_col, scalef(2.0, dpi));
        canvas.draw_text_display(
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

        // Corporate inline link below CTA (NO emoji)
        let link_y = btn_y + btn_h + scale(15, dpi);
        let link_w = scale(260, dpi);
        let link_x = (w - link_w) / 2;
        let link_h = scale(24, dpi);
        let (sec_label, sec_action, sec_enabled, draw_scan_glyph) =
            if has_multi && d.partition_style == PartitionStyle::Gpt {
                let lbl = if mode.is_protected() {
                    format!("Sadece {}:\\ bölümünü aç", d.letter)
                } else {
                    format!("Sadece {}:\\ bölümünü kilitle", d.letter)
                };
                (
                    lbl,
                    ActionId::ToggleProtect,
                    not_busy && !d.is_efi_or_reserved,
                    false,
                )
            } else {
                (
                    "Hızlı tehdit ve kısayol taraması".to_string(),
                    ActionId::ScanThreats,
                    not_busy,
                    true,
                )
            };
        let sec_hov = sec_enabled && state.hovered_action == Some(sec_action);
        let sec_col = if sec_hov {
            theme::p().accent_cyan
        } else {
            theme::p().text_secondary
        };
        if draw_scan_glyph {
            canvas.draw_scan_icon(
                (link_x + scale(18, dpi)) as f32,
                (link_y + link_h / 2) as f32,
                scalef(6.0, dpi),
                sec_col,
            );
            canvas.draw_text_ellipsis(
                &sec_label,
                (link_x + scale(30, dpi)) as f32,
                link_y as f32,
                (link_w - scale(32, dpi)) as f32,
                link_h as f32,
                scalef(12.0, dpi),
                false,
                sec_col,
                false,
                true,
            );
        } else {
            canvas.draw_text_ellipsis(
                &sec_label,
                link_x as f32,
                link_y as f32,
                link_w as f32,
                link_h as f32,
                scalef(12.0, dpi),
                false,
                sec_col,
                true,
                true,
            );
        }
        state.hitboxes.push(HitBox {
            x: link_x,
            y: link_y,
            w: link_w,
            h: link_h,
            action: sec_action,
            enabled: sec_enabled,
        });
    } else {
        let pulse_01 = 0.5 + 0.5 * (state.anim_time * 1.6).sin();
        canvas.draw_hero_x_orb(cx, orb_cy, orb_r, OrbVisualState::Empty, pulse_01, spin_opt);
        let title_y = orb_cy + orb_r + scale(22, dpi) as f32;
        canvas.draw_text_display(
            "Disk Takılı Değil",
            pad as f32,
            title_y,
            (w - pad * 2) as f32,
            scale(36, dpi) as f32,
            scalef(24.0, dpi),
            true,
            theme::p().text_primary,
            true,
            true,
        );
        canvas.draw_text_ellipsis(
            "Korumak istediğiniz USB bellek veya harici HDD'yi takın",
            pad as f32,
            title_y + scale(38, dpi) as f32,
            (w - pad * 2) as f32,
            scale(22, dpi) as f32,
            scalef(12.0, dpi),
            false,
            theme::p().text_secondary,
            true,
            true,
        );
    }

    // Subtle 1-line inline status just above the bottom nav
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
            theme::p().accent_cyan,
            true,
            true,
        );
    } else if let Some(last) = state.logs.back() {
        let col = match last.tone {
            LogTone::Info => theme::p().text_muted,
            LogTone::Success => theme::p().success_green,
            LogTone::Warn => theme::p().warn_amber,
            LogTone::Error => theme::p().danger_red,
        };
        canvas.draw_text_ellipsis(
            &last.text,
            pad as f32,
            toast_y as f32,
            (w - pad * 2) as f32,
            scale(20, dpi) as f32,
            scalef(11.0, dpi),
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
    y_slide: i32,
) {
    let dpi = state.dpi;
    let hdr_y = top + y_slide + scale(10, dpi);
    let hdr_txt = match state.scope {
        ExecutionScope::ScopedToHostDisk { drive_letter } => {
            format!("BU DİSK ({drive_letter}:\\)")
        }
        ExecutionScope::SystemPcAllDrives => {
            format!("HARİCİ USB & HDD ({})", state.drives.len())
        }
    };
    canvas.draw_text_display(
        &hdr_txt,
        pad as f32,
        hdr_y as f32,
        (w - pad * 2 - scale(96, dpi)) as f32,
        scale(24, dpi) as f32,
        scalef(12.0, dpi),
        true,
        theme::p().text_secondary,
        false,
        true,
    );
    draw_pill_btn(
        canvas,
        &mut state.hitboxes,
        state.hovered_action,
        w - pad - scale(82, dpi),
        hdr_y,
        scale(82, dpi),
        scale(25, dpi),
        "Yenile",
        ActionId::Refresh,
        theme::p().btn_sec_bg,
        theme::p().btn_sec_hover,
        theme::p().text_primary,
        theme::p().border_card,
        !state.busy,
        scalef(11.0, dpi),
        scalef(6.0, dpi),
    );

    let card_w = w - pad * 2;
    canvas.draw_text_ellipsis(
        "Sağ tık: Biçimlendir, Yeniden Adlandır, Özellikler, Çıkar",
        pad as f32,
        (hdr_y + scale(23, dpi)) as f32,
        card_w as f32,
        scale(16, dpi) as f32,
        scalef(10.0, dpi),
        false,
        theme::p().text_muted,
        false,
        true,
    );

    let list_y = hdr_y + scale(44, dpi);
    let card_h = scale(74, dpi);
    let gap = scale(10, dpi);

    if state.drives.is_empty() {
        canvas.fill_round_rect(
            pad as f32,
            list_y as f32,
            card_w as f32,
            scale(96, dpi) as f32,
            scalef(10.0, dpi),
            theme::p().bg_card,
        );
        canvas.draw_text(
            "Takılı harici USB veya HDD bulunamadı.",
            pad as f32,
            list_y as f32,
            card_w as f32,
            scale(96, dpi) as f32,
            scalef(12.5, dpi),
            false,
            theme::p().text_muted,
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
        bottom - scale(68, dpi)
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
            theme::p().bg_card_selected
        } else if hovered {
            theme::p().bg_card_hover
        } else {
            theme::p().bg_card
        };
        let border = if selected {
            theme::p().border_active
        } else {
            theme::p().border_subtle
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
                (theme::p().status_on_bg, theme::p().status_on_fg, "Korumalı")
            }
            ProtectionMode::ProtectedAclOnly => {
                (theme::p().status_wait_bg, theme::p().status_wait_fg, "NTFS Kilitli")
            }
            ProtectionMode::PendingRemount => {
                (theme::p().status_wait_bg, theme::p().status_wait_fg, "Beklemede")
            }
            ProtectionMode::WritableMaintenance => {
                (theme::p().status_off_bg, theme::p().status_off_fg, "Devre dışı")
            }
        };

        let inner = scale(14, dpi);
        let st_w = scale(82, dpi);
        let st_h = scale(21, dpi);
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
            scalef(10.5, dpi),
            false,
        );

        let title = if d.hardware_model.is_empty() {
            format!("{}:\\  {}", d.letter, d.label)
        } else {
            format!("{}:\\  {} • {}", d.letter, d.label, d.hardware_model)
        };
        canvas.draw_text_display(
            &title,
            (pad + inner) as f32,
            (cy + scale(9, dpi)) as f32,
            (card_w - inner * 2 - st_w - scale(8, dpi)) as f32,
            scale(20, dpi) as f32,
            scalef(13.0, dpi),
            true,
            theme::p().text_primary,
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
        canvas.draw_text_mono(
            &sub,
            (pad + inner) as f32,
            (cy + scale(33, dpi)) as f32,
            (card_w - inner * 2) as f32,
            scale(18, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::p().text_secondary,
            false,
            true,
        );

        let bar_y = cy + scale(58, dpi);
        let bar_w = card_w - inner * 2;
        let bar_h = scale(5, dpi);
        canvas.fill_round_rect(
            (pad + inner) as f32,
            bar_y as f32,
            bar_w as f32,
            bar_h as f32,
            scalef(2.5, dpi),
            theme::p().border_subtle,
        );
        if d.total_bytes > 0 {
            let ratio = (d.used_bytes() as f64 / d.total_bytes as f64).clamp(0.03, 1.0);
            canvas.fill_round_rect(
                (pad + inner) as f32,
                bar_y as f32,
                (bar_w as f64 * ratio) as f32,
                bar_h as f32,
                scalef(2.5, dpi),
                theme::p().cta_sky,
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
            let map_y = bottom - scale(58, dpi);
            canvas.draw_text_display(
                "SEÇİLİ DİSK BÖLÜM HARİTASI",
                pad as f32,
                map_y as f32,
                card_w as f32,
                scale(16, dpi) as f32,
                scalef(10.0, dpi),
                true,
                theme::p().text_muted,
                false,
                true,
            );
            let mut px = pad;
            let py = map_y + scale(21, dpi);
            let ph = scale(23, dpi);
            for p in &sel.disk_partitions {
                let who = match p.drive_letter {
                    Some(l) => format!("{l}:\\"),
                    None => "Gizli".to_string(),
                };
                let role = if p.is_efi_or_boot_helper {
                    "EFI (Korunur)".to_string()
                } else {
                    p.filesystem.clone().unwrap_or_else(|| "Bölüm".to_string())
                };
                let chip = format!("{}: {} {}", p.partition_number, who, role);
                let cw = scale(114, dpi).min(pad + card_w - px);
                if cw < scale(60, dpi) {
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
                    if is_curr { theme::p().accent_cyan_soft } else { theme::p().bg_card },
                    if p.is_efi_or_boot_helper {
                        theme::p().success_green
                    } else if is_curr {
                        theme::p().accent_cyan
                    } else {
                        theme::p().text_secondary
                    },
                    if is_curr { theme::p().border_active } else { theme::p().border_subtle },
                    scalef(9.5, dpi),
                    scalef(6.0, dpi),
                    true,
                );
                px += cw + scale(6, dpi);
            }
        }
    } else if let Some(last) = state.logs.back() {
        let col = match last.tone {
            LogTone::Info => theme::p().text_muted,
            LogTone::Success => theme::p().success_green,
            LogTone::Warn => theme::p().warn_amber,
            LogTone::Error => theme::p().danger_red,
        };
        let hint_y = bottom - scale(24, dpi);
        let text = if state.busy && !state.busy_label.is_empty() {
            &state.busy_label
        } else {
            &last.text
        };
        let text_col = if state.busy && !state.busy_label.is_empty() {
            theme::p().accent_cyan
        } else {
            col
        };
        canvas.draw_text_ellipsis(
            text,
            pad as f32,
            hint_y as f32,
            card_w as f32,
            scale(20, dpi) as f32,
            scalef(11.0, dpi),
            false,
            text_col,
            true,
            true,
        );
    }
}

fn is_disk_ctx_action(action: ActionId) -> bool {
    matches!(
        action,
        ActionId::DiskCtxOpenExplorer(_)
            | ActionId::DiskCtxToggleProtect(_)
            | ActionId::DiskCtxRename(_)
            | ActionId::DiskCtxFormat(_)
            | ActionId::DiskCtxProperties(_)
            | ActionId::DiskCtxDiskMgmt
            | ActionId::DiskCtxEject(_)
    )
}

fn disk_context_menu_size(dpi: u32) -> (i32, i32) {
    (scale(232, dpi), scale(262, dpi))
}

fn render_disk_context_menu(state: &mut AppState, canvas: &GpCanvas, menu: DiskContextMenu) {
    let Some(drive) = state.drives.get(menu.drive_idx).cloned() else {
        state.disk_context_menu = None;
        return;
    };
    let dpi = state.dpi;
    let policy = evaluate_drive_op_policy(&drive);
    let is_protected = classify_protection_mode(&drive).is_protected();

    canvas.fill_round_rect(
        (menu.x + scale(3, dpi)) as f32,
        (menu.y + scale(4, dpi)) as f32,
        menu.w as f32,
        menu.h as f32,
        scalef(10.0, dpi),
        theme::with_alpha(0x0000_0000, 115),
    );
    canvas.fill_round_rect(
        menu.x as f32,
        menu.y as f32,
        menu.w as f32,
        menu.h as f32,
        scalef(10.0, dpi),
        theme::p().bg_card,
    );
    canvas.draw_round_rect(
        menu.x as f32,
        menu.y as f32,
        menu.w as f32,
        menu.h as f32,
        scalef(10.0, dpi),
        theme::p().border_active,
        1.2,
    );

    let pad_x = scale(10, dpi);
    let row_w = menu.w - pad_x * 2;
    let hdr_txt = format!("{}:\\  {}", drive.letter, drive.label);
    canvas.draw_text_ellipsis(
        &hdr_txt,
        (menu.x + pad_x + scale(4, dpi)) as f32,
        (menu.y + scale(7, dpi)) as f32,
        (row_w - scale(8, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.0, dpi),
        true,
        theme::p().text_muted,
        false,
        true,
    );

    let mut cur_y = menu.y + scale(27, dpi);
    let row_h = scale(30, dpi);
    let div_h = scale(9, dpi);

    enum CtxEntry<'a> {
        Item {
            label: &'a str,
            badge: Option<&'a str>,
            action: ActionId,
            enabled: bool,
            accent_col: Option<u32>,
        },
        Divider,
    }

    let protect_lbl = if is_protected {
        "Korumayı Kapat"
    } else {
        "Korumayı Aç"
    };
    let ro_badge = if drive.volume_is_read_only || drive.ntfs_acl_locked {
        Some("Korumalı")
    } else if !policy.can_format {
        Some("Engelli")
    } else {
        None
    };
    let rename_badge = if drive.volume_is_read_only || drive.ntfs_acl_locked {
        Some("Korumalı")
    } else if !policy.can_rename {
        Some("Engelli")
    } else {
        None
    };

    let entries = [
        CtxEntry::Item {
            label: "Explorer'da Aç",
            badge: None,
            action: ActionId::DiskCtxOpenExplorer(menu.drive_idx),
            enabled: true,
            accent_col: None,
        },
        CtxEntry::Item {
            label: protect_lbl,
            badge: None,
            action: ActionId::DiskCtxToggleProtect(menu.drive_idx),
            enabled: !state.busy,
            accent_col: Some(if is_protected {
                theme::p().accent_cyan
            } else {
                theme::p().success_green
            }),
        },
        CtxEntry::Divider,
        CtxEntry::Item {
            label: "Yeniden Adlandır...",
            badge: rename_badge,
            action: ActionId::DiskCtxRename(menu.drive_idx),
            enabled: !state.busy && policy.can_rename,
            accent_col: None,
        },
        CtxEntry::Item {
            label: "Biçimlendir (Windows)...",
            badge: ro_badge,
            action: ActionId::DiskCtxFormat(menu.drive_idx),
            enabled: !state.busy && policy.can_format,
            accent_col: Some(theme::p().warn_amber),
        },
        CtxEntry::Item {
            label: "Özellikler (Windows)...",
            badge: None,
            action: ActionId::DiskCtxProperties(menu.drive_idx),
            enabled: true,
            accent_col: None,
        },
        CtxEntry::Divider,
        CtxEntry::Item {
            label: "Disk Yönetimi (diskmgmt)",
            badge: None,
            action: ActionId::DiskCtxDiskMgmt,
            enabled: true,
            accent_col: None,
        },
        CtxEntry::Item {
            label: "Güvenli Çıkar",
            badge: if !policy.can_eject {
                Some("Engelli")
            } else {
                None
            },
            action: ActionId::DiskCtxEject(menu.drive_idx),
            enabled: !state.busy && policy.can_eject,
            accent_col: None,
        },
    ];

    for entry in entries {
        match entry {
            CtxEntry::Divider => {
                let ly = (cur_y + div_h / 2) as f32;
                canvas.draw_line_round(
                    (menu.x + pad_x) as f32,
                    ly,
                    (menu.x + menu.w - pad_x) as f32,
                    ly,
                    theme::p().border_subtle,
                    1.0,
                );
                cur_y += div_h;
            }
            CtxEntry::Item {
                label,
                badge,
                action,
                enabled,
                accent_col,
            } => {
                let hovered = enabled && state.hovered_action == Some(action);
                if hovered {
                    canvas.fill_round_rect(
                        (menu.x + scale(6, dpi)) as f32,
                        cur_y as f32,
                        (menu.w - scale(12, dpi)) as f32,
                        row_h as f32,
                        scalef(6.5, dpi),
                        theme::p().bg_card_hover,
                    );
                }
                let text_col = if !enabled {
                    theme::p().text_muted
                } else if hovered {
                    accent_col.unwrap_or(theme::p().accent_cyan)
                } else {
                    accent_col.unwrap_or(theme::p().text_primary)
                };
                let badge_w = if badge.is_some() { scale(58, dpi) } else { 0 };
                canvas.draw_text_ellipsis(
                    label,
                    (menu.x + pad_x + scale(4, dpi)) as f32,
                    cur_y as f32,
                    (row_w - badge_w - scale(8, dpi)) as f32,
                    row_h as f32,
                    scalef(11.5, dpi),
                    false,
                    text_col,
                    false,
                    true,
                );
                if let Some(b) = badge {
                    canvas.draw_text_ellipsis(
                        b,
                        (menu.x + menu.w - pad_x - badge_w) as f32,
                        cur_y as f32,
                        badge_w as f32,
                        row_h as f32,
                        scalef(9.5, dpi),
                        false,
                        theme::p().text_muted,
                        false,
                        true,
                    );
                }
                state.hitboxes.push(HitBox {
                    x: menu.x + scale(6, dpi),
                    y: cur_y,
                    w: menu.w - scale(12, dpi),
                    h: row_h,
                    action,
                    enabled,
                });
                cur_y += row_h;
            }
        }
    }
}

fn render_tab_tools(
    state: &mut AppState,
    canvas: &GpCanvas,
    w: i32,
    top: i32,
    bottom: i32,
    pad: i32,
    y_slide: i32,
) {
    let dpi = state.dpi;
    let hdr_y = top + y_slide + scale(10, dpi);
    let sel = state.selected_drive().cloned();
    let hdr_txt = match &sel {
        Some(d) => format!("BÜTÜNLÜK & VİRÜS ARAÇLARI ({}:\\)", d.letter),
        None => "BÜTÜNLÜK & VİRÜS ARAÇLARI".to_string(),
    };
    canvas.draw_text_display(
        &hdr_txt,
        pad as f32,
        hdr_y as f32,
        (w - pad * 2) as f32,
        scale(22, dpi) as f32,
        scalef(12.0, dpi),
        true,
        theme::p().text_secondary,
        false,
        true,
    );

    let not_busy = !state.busy && sel.is_some();
    let writable = sel
        .as_ref()
        .map(|d| !d.volume_is_read_only && !d.ntfs_acl_locked)
        .unwrap_or(false);
    let has_manifest = sel.as_ref().map(|d| d.has_manifest).unwrap_or(false);
    let has_vaccine = sel.as_ref().map(|d| d.has_autorun_vaccine).unwrap_or(false);
    let q_count = sel.as_ref().map(|d| d.quarantine_count).unwrap_or(0);
    let clean_desc = if q_count > 0 {
        format!("{q_count} öğe karantinada • Gizli klasörleri açar / şüphelileri taşır")
    } else {
        "Gizlenen klasörleri açar, şüphelileri karantinaya alır".to_string()
    };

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
            "Gizli klasörleri ve UTF-16 .lnk/.vbs dosyalarını tarar",
            "Tara",
            ActionId::ScanThreats,
            not_busy,
        ),
        (
            "Karantina ve Temizlik",
            &clean_desc,
            "Temizle",
            ActionId::CleanThreats,
            not_busy && writable,
        ),
        (
            "Autorun.inf Aşısı",
            "Klasik USB solucanlarının kök dizine tutunmasını önler",
            if has_vaccine { "Aktif" } else { "Uygula" },
            ActionId::ApplyVaccine,
            not_busy && writable,
        ),
    ];

    let card_w = w - pad * 2;
    let start_y = hdr_y + scale(30, dpi);
    let panel_h = scale(76, dpi);
    let panel_gap = scale(10, dpi);
    let (card_h, gap) = if state.busy {
        let g = scale(7, dpi);
        let avail = bottom - start_y - panel_h - panel_gap - scale(6, dpi) - 4 * g;
        let ch = (avail / 5).clamp(scale(46, dpi), scale(60, dpi));
        (ch, g)
    } else {
        let g = scale(10, dpi);
        let avail = bottom - start_y - scale(28, dpi) - 4 * g;
        let ch = (avail / 5).clamp(scale(52, dpi), scale(64, dpi));
        (ch, g)
    };
    let title_off = if card_h < scale(56, dpi) {
        ((card_h - scale(36, dpi)).max(scale(6, dpi))) / 2
    } else {
        scale(12, dpi)
    };
    let desc_off = title_off + scale(21, dpi);

    for (i, (title, desc, btn_lbl, action, enabled)) in items.iter().enumerate() {
        let cy = start_y + (i as i32) * (card_h + gap);
        canvas.fill_round_rect(
            pad as f32,
            cy as f32,
            card_w as f32,
            card_h as f32,
            scalef(10.0, dpi),
            theme::p().bg_card,
        );
        canvas.draw_round_rect(
            pad as f32,
            cy as f32,
            card_w as f32,
            card_h as f32,
            scalef(10.0, dpi),
            theme::p().border_subtle,
            1.0,
        );

        let btn_w = scale(94, dpi);
        let btn_h = scale(31, dpi).min(card_h - scale(12, dpi));
        let btn_x = pad + card_w - scale(14, dpi) - btn_w;
        let btn_y = cy + (card_h - btn_h) / 2;
        let show_q_btn = *action == ActionId::CleanThreats && q_count > 0;
        let q_btn_w = scale(80, dpi);
        let q_btn_x = btn_x - scale(8, dpi) - q_btn_w;
        let text_right = if show_q_btn { q_btn_x } else { btn_x };
        let text_w = text_right - (pad + scale(14, dpi)) - scale(10, dpi);

        canvas.draw_text_display(
            title,
            (pad + scale(14, dpi)) as f32,
            (cy + title_off) as f32,
            text_w as f32,
            scale(20, dpi) as f32,
            scalef(13.0, dpi),
            true,
            theme::p().text_primary,
            false,
            true,
        );
        canvas.draw_text_ellipsis(
            desc,
            (pad + scale(14, dpi)) as f32,
            (cy + desc_off) as f32,
            text_w as f32,
            scale(18, dpi) as f32,
            scalef(11.0, dpi),
            false,
            theme::p().text_secondary,
            false,
            true,
        );

        if show_q_btn {
            draw_pill_btn(
                canvas,
                &mut state.hitboxes,
                state.hovered_action,
                q_btn_x,
                btn_y,
                q_btn_w,
                btn_h,
                "Karantina",
                ActionId::ManageQuarantine,
                theme::p().btn_sec_bg,
                theme::p().btn_sec_hover,
                theme::p().warn_amber,
                theme::p().border_card,
                not_busy && writable,
                scalef(10.5, dpi),
                scalef(7.0, dpi),
            );
        }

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
            theme::p().btn_sec_bg,
            theme::p().btn_sec_hover,
            if *action == ActionId::ApplyVaccine && has_vaccine {
                theme::p().success_green
            } else {
                theme::p().text_primary
            },
            theme::p().border_card,
            *enabled,
            scalef(11.0, dpi),
            scalef(7.0, dpi),
        );
    }

    let cards_end = start_y + 5 * card_h + 4 * gap;
    if state.busy {
        let py = cards_end + panel_gap;
        let inner_pad = scale(14, dpi);
        let ix = pad + inner_pad;
        let iw = card_w - inner_pad * 2;

        canvas.fill_round_rect(
            pad as f32,
            py as f32,
            card_w as f32,
            panel_h as f32,
            scalef(10.0, dpi),
            theme::p().bg_card,
        );
        canvas.draw_round_rect(
            pad as f32,
            py as f32,
            card_w as f32,
            panel_h as f32,
            scalef(10.0, dpi),
            theme::with_alpha(theme::p().accent_cyan, 165),
            1.1,
        );

        let has_cancel = state.integrity_cancel.is_some();
        let cancel_w = scale(74, dpi);
        let cancel_h = scale(24, dpi);
        let lbl_w = if has_cancel {
            iw - cancel_w - scale(8, dpi)
        } else {
            iw
        };
        let lbl_col = if state.integrity_cancelling {
            theme::p().warn_amber
        } else {
            theme::p().accent_cyan
        };
        canvas.draw_text_ellipsis(
            &state.busy_label,
            ix as f32,
            (py + scale(10, dpi)) as f32,
            lbl_w as f32,
            scale(20, dpi) as f32,
            scalef(11.5, dpi),
            true,
            lbl_col,
            false,
            true,
        );

        if has_cancel {
            draw_pill_btn(
                canvas,
                &mut state.hitboxes,
                state.hovered_action,
                ix + iw - cancel_w,
                py + scale(8, dpi),
                cancel_w,
                cancel_h,
                if state.integrity_cancelling {
                    "Duruyor"
                } else {
                    "İptal"
                },
                ActionId::CancelIntegrity,
                theme::p().btn_sec_bg,
                theme::p().btn_sec_hover,
                theme::p().danger_red,
                theme::p().border_card,
                !state.integrity_cancelling,
                scalef(10.5, dpi),
                scalef(6.0, dpi),
            );
        }

        let bar_y = py + scale(37, dpi);
        let bar_h = scale(8, dpi);
        canvas.fill_round_rect(
            ix as f32,
            bar_y as f32,
            iw as f32,
            bar_h as f32,
            scalef(4.0, dpi),
            theme::p().border_subtle,
        );

        let determinate_ratio = state.integrity_progress.as_ref().and_then(|p| match p.phase {
            IntegrityPhase::Hashing => {
                if p.bytes_total > 0 {
                    Some((p.bytes_done as f32 / p.bytes_total as f32).clamp(0.0, 1.0))
                } else if p.files_total > 0 {
                    Some((p.files_done as f32 / p.files_total as f32).clamp(0.0, 1.0))
                } else {
                    Some(1.0)
                }
            }
            IntegrityPhase::Saving => Some(1.0),
            IntegrityPhase::Indexing => None,
        });

        if let Some(ratio) = determinate_ratio {
            if ratio > 0.0 {
                let fill_w = (iw as f32 * ratio).max(scale(12, dpi) as f32);
                canvas.fill_round_rect_gradient(
                    ix as f32,
                    bar_y as f32,
                    fill_w,
                    bar_h as f32,
                    scalef(4.0, dpi),
                    theme::p().grad_cyan_hover_top,
                    theme::p().grad_cyan_bot,
                );
            }
        } else {
            let seg_w = (iw as f32 * 0.28).max(scale(36, dpi) as f32);
            let t = state.busy_spin_deg / 360.0;
            let travel = (iw as f32 - seg_w).max(0.0);
            let seg_x = ix as f32 + travel * (0.5 - 0.5 * (t * std::f32::consts::TAU).cos());
            canvas.fill_round_rect_gradient(
                seg_x,
                bar_y as f32,
                seg_w,
                bar_h as f32,
                scalef(4.0, dpi),
                theme::p().grad_cyan_hover_top,
                theme::p().grad_cyan_bot,
            );
        }

        let sub_txt = if let Some(p) = &state.integrity_progress {
            if !p.current_rel_path.is_empty() {
                if p.skipped_count > 0 {
                    format!("Dosya: {} • {} atlandı", p.current_rel_path, p.skipped_count)
                } else {
                    format!("Dosya: {}", p.current_rel_path)
                }
            } else if p.phase == IntegrityPhase::Saving {
                "Özet JSON diske yazılıyor...".to_string()
            } else {
                "Disk klasörleri taranıyor, lütfen USB/HDD bağlantısını kesmeyin.".to_string()
            }
        } else {
            "İşlem devam ediyor, lütfen bekleyin...".to_string()
        };
        canvas.draw_text_ellipsis(
            &sub_txt,
            ix as f32,
            (py + scale(51, dpi)) as f32,
            iw as f32,
            scale(18, dpi) as f32,
            scalef(10.5, dpi),
            false,
            theme::p().text_muted,
            false,
            true,
        );
    } else if bottom - cards_end >= scale(24, dpi) {
        if let Some(last) = state.logs.back() {
            let col = match last.tone {
                LogTone::Info => theme::p().text_muted,
                LogTone::Success => theme::p().success_green,
                LogTone::Warn => theme::p().warn_amber,
                LogTone::Error => theme::p().danger_red,
            };
            let toast_y = bottom - scale(24, dpi);
            canvas.draw_text_ellipsis(
                &last.text,
                pad as f32,
                toast_y as f32,
                card_w as f32,
                scale(20, dpi) as f32,
                scalef(11.0, dpi),
                false,
                col,
                true,
                true,
            );
        }
    }
}

fn render_tab_logs(
    state: &AppState,
    canvas: &GpCanvas,
    w: i32,
    top: i32,
    bottom: i32,
    pad: i32,
    y_slide: i32,
) {
    let dpi = state.dpi;
    let hdr_y = top + y_slide + scale(10, dpi);
    canvas.draw_text_display(
        "İŞLEM KAYITLARI",
        pad as f32,
        hdr_y as f32,
        (w - pad * 2) as f32,
        scale(22, dpi) as f32,
        scalef(12.0, dpi),
        true,
        theme::p().text_secondary,
        false,
        true,
    );

    let panel_y = hdr_y + scale(32, dpi);
    let panel_w = w - pad * 2;
    let panel_h = (bottom - panel_y - scale(10, dpi)).max(scale(220, dpi));
    canvas.fill_round_rect(
        pad as f32,
        panel_y as f32,
        panel_w as f32,
        panel_h as f32,
        scalef(11.0, dpi),
        theme::p().bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        panel_y as f32,
        panel_w as f32,
        panel_h as f32,
        scalef(11.0, dpi),
        theme::p().border_subtle,
        1.0,
    );

    let row_h = scale(30, dpi);
    let inner_pad = scale(14, dpi);
    let dot_sz = scale(7, dpi);
    let max_rows = ((panel_h - scale(20, dpi)) / row_h).max(1) as usize;
    let entries: Vec<&LogEntry> = state.logs.iter().rev().take(max_rows).collect();

    for (i, entry) in entries.into_iter().rev().enumerate() {
        let ry = panel_y + scale(12, dpi) + (i as i32) * row_h;
        let col = match entry.tone {
            LogTone::Info => theme::p().accent_cyan,
            LogTone::Success => theme::p().success_green,
            LogTone::Warn => theme::p().warn_amber,
            LogTone::Error => theme::p().danger_red,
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
            theme::p().text_primary,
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
    y_slide: i32,
) {
    let dpi = state.dpi;
    let hdr_y = top + y_slide + scale(10, dpi);
    canvas.draw_text_display(
        "AYARLAR & GÜVENLİK",
        pad as f32,
        hdr_y as f32,
        (w - pad * 2) as f32,
        scale(22, dpi) as f32,
        scalef(12.0, dpi),
        true,
        theme::p().text_secondary,
        false,
        true,
    );

    let card_w = w - pad * 2;
    let card_h = scale(58, dpi);
    let gap = scale(8, dpi);
    let mut cy = hdr_y + scale(28, dpi);

    // Card 0: 3 Corporate Theme Selector
    canvas.fill_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::p().bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::p().border_subtle,
        1.0,
    );
    let pill_w = scale(74, dpi);
    let pill_h = scale(28, dpi);
    let pill_gap = scale(6, dpi);
    let pills_total = pill_w * 3 + pill_gap * 2;
    let pills_x0 = pad + card_w - scale(14, dpi) - pills_total;
    let pills_y = cy + (card_h - pill_h) / 2;
    canvas.draw_text_display(
        "Arayüz Teması",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(10, dpi)) as f32,
        (pills_x0 - pad - scale(20, dpi)) as f32,
        scale(19, dpi) as f32,
        scalef(13.0, dpi),
        true,
        theme::p().text_primary,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "3 kurumsal renk teması",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(32, dpi)) as f32,
        (pills_x0 - pad - scale(20, dpi)) as f32,
        scale(17, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::p().text_secondary,
        false,
        true,
    );
    let cur_theme = theme::active_theme();
    for (ti, &tid) in ThemeId::ALL.iter().enumerate() {
        let px = pills_x0 + (ti as i32) * (pill_w + pill_gap);
        let selected = cur_theme == tid;
        let hovered = state.hovered_action == Some(ActionId::SelectTheme(tid));
        let bg = if selected {
            theme::p().bg_card_selected
        } else if hovered {
            theme::p().btn_sec_hover
        } else {
            theme::p().btn_sec_bg
        };
        let border = if selected {
            theme::p().border_active
        } else {
            theme::p().border_card
        };
        canvas.fill_round_rect(
            px as f32,
            pills_y as f32,
            pill_w as f32,
            pill_h as f32,
            scalef(7.0, dpi),
            bg,
        );
        canvas.draw_round_rect(
            px as f32,
            pills_y as f32,
            pill_w as f32,
            pill_h as f32,
            scalef(7.0, dpi),
            border,
            if selected { 1.25 } else { 1.0 },
        );
        let dot = scale(8, dpi);
        canvas.fill_ellipse(
            (px + scale(8, dpi)) as f32,
            (pills_y + (pill_h - dot) / 2) as f32,
            dot as f32,
            dot as f32,
            tid.swatch_argb(),
        );
        canvas.draw_text_display(
            tid.label(),
            (px + scale(20, dpi)) as f32,
            pills_y as f32,
            (pill_w - scale(23, dpi)) as f32,
            pill_h as f32,
            scalef(10.5, dpi),
            selected,
            if selected {
                theme::p().text_primary
            } else {
                theme::p().text_secondary
            },
            false,
            true,
        );
        state.hitboxes.push(HitBox {
            x: px,
            y: pills_y,
            w: pill_w,
            h: pill_h,
            action: ActionId::SelectTheme(tid),
            enabled: true,
        });
    }

    // Card 1: NTFS ACL toggle switch (animated)
    cy += card_h + gap;
    canvas.fill_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::p().bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::p().border_subtle,
        1.0,
    );
    let sw_w = scale(40, dpi);
    let sw_h = scale(21, dpi);
    let sw_x = pad + card_w - scale(14, dpi) - sw_w;
    let sw_y = cy + (card_h - sw_h) / 2;
    canvas.draw_text_display(
        "NTFS Ek İzin Kilidi (ACL)",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(10, dpi)) as f32,
        (sw_x - pad - scale(24, dpi)) as f32,
        scale(19, dpi) as f32,
        scalef(13.0, dpi),
        true,
        theme::p().text_primary,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "NTFS bölümlerde kök dizin yazma ve silme ACL kilidi uygular",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(32, dpi)) as f32,
        (sw_x - pad - scale(24, dpi)) as f32,
        scale(17, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::p().text_secondary,
        false,
        true,
    );
    canvas.draw_toggle_switch_anim(
        sw_x as f32,
        sw_y as f32,
        sw_w as f32,
        sw_h as f32,
        state.acl_switch_pos,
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
        theme::p().bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::p().border_subtle,
        1.0,
    );
    let btn_w = scale(98, dpi);
    let btn_h = scale(31, dpi);
    let btn_x = pad + card_w - scale(14, dpi) - btn_w;
    let btn_y = cy + (card_h - btn_h) / 2;
    let eff_pin = resolve_current_effective_pin(state);
    let (pin_title, pin_subtitle, pin_btn_label, pin_btn_color): (String, &str, &str, u32) =
        match &eff_pin {
            EffectivePin::Active {
                source: PinSource::DriveEmbedded(letter),
                ..
            } => (
                format!("Yönetici PIN Kilidi ({letter}:\\ Gömülü)"),
                "PIN sürücüye gömülü — tüm bilgisayarlarda kilit açılırken sorulur",
                "Yönet",
                theme::p().accent_cyan,
            ),
            EffectivePin::Active {
                source: PinSource::ExeDirectory,
                ..
            } => (
                "Yönetici PIN Kilidi (Taşınabilir)".to_string(),
                "Taşınabilir PIN aktif — EXE ile taşınan tüm sistemlerde sorulur",
                "Yönet",
                theme::p().accent_cyan,
            ),
            EffectivePin::Active {
                source: PinSource::LocalPc,
                ..
            } => (
                "Yönetici PIN Kilidi (Bu PC)".to_string(),
                "Yerel PIN aktif — seçili sürücü kilitlenince diske de gömülür",
                "Yönet",
                theme::p().accent_cyan,
            ),
            EffectivePin::Corrupted { .. } => (
                "Yönetici PIN Kilidi (Kayıt Bozuk)".to_string(),
                "Sürücüdeki PIN dosyası bozuk; güvenlik gereği kilit açılamaz",
                "Yönet",
                theme::p().danger_red,
            ),
            EffectivePin::None => (
                "Yönetici PIN Kilidi".to_string(),
                "Belirlenince sürücüye gömülür; tüm PC'lerde korumayı kilitler",
                "PIN Ekle",
                theme::p().text_primary,
            ),
        };
    canvas.draw_text_display(
        &pin_title,
        (pad + scale(14, dpi)) as f32,
        (cy + scale(13, dpi)) as f32,
        (btn_x - pad - scale(24, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(13.0, dpi),
        true,
        theme::p().text_primary,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        pin_subtitle,
        (pad + scale(14, dpi)) as f32,
        (cy + scale(37, dpi)) as f32,
        (btn_x - pad - scale(24, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(11.0, dpi),
        false,
        theme::p().text_secondary,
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
        pin_btn_label,
        ActionId::PinSettings,
        theme::p().btn_sec_bg,
        theme::p().btn_sec_hover,
        pin_btn_color,
        theme::p().border_card,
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
        theme::p().bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(10.0, dpi),
        theme::p().border_subtle,
        1.0,
    );
    let btn_y3 = cy + (card_h - btn_h) / 2;
    canvas.draw_text_display(
        &format!("Güncelleme Kontrolü (v{APP_VERSION})"),
        (pad + scale(14, dpi)) as f32,
        (cy + scale(13, dpi)) as f32,
        (btn_x - pad - scale(24, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(13.0, dpi),
        true,
        theme::p().text_primary,
        false,
        true,
    );
    canvas.draw_text_mono(
        &format!("{}/{}", state.settings.github_owner, state.settings.github_repo),
        (pad + scale(14, dpi)) as f32,
        (cy + scale(37, dpi)) as f32,
        (btn_x - pad - scale(24, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::p().text_secondary,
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
        theme::p().btn_sec_bg,
        theme::p().btn_sec_hover,
        theme::p().text_primary,
        theme::p().border_card,
        !state.busy,
        scalef(11.0, dpi),
        scalef(7.0, dpi),
    );

    // Card 4: Clear System Policy & Compatibility Info
    cy += card_h + gap;
    let info_h = scale(72, dpi);
    canvas.fill_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        info_h as f32,
        scalef(10.0, dpi),
        theme::p().bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        cy as f32,
        card_w as f32,
        info_h as f32,
        scalef(10.0, dpi),
        theme::p().border_subtle,
        1.0,
    );
    canvas.draw_text_display(
        "Sistem Bilgisi & Güvenlik Politikası",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(12, dpi)) as f32,
        (card_w - scale(28, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(13.0, dpi),
        true,
        theme::p().text_primary,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "Yönetici Yetkisi: Aktif  •  Hedef: Windows 7–11 (x64)",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(35, dpi)) as f32,
        (card_w - scale(28, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(11.0, dpi),
        true,
        theme::p().success_green,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "Sistem diski (C:\\) yanlışlıkla kilitlenmeye karşı kapsam dışı tutulur",
        (pad + scale(14, dpi)) as f32,
        (cy + scale(54, dpi)) as f32,
        (card_w - scale(28, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        theme::p().text_muted,
        false,
        true,
    );
}

fn render_tab_developer(
    state: &mut AppState,
    canvas: &GpCanvas,
    w: i32,
    top: i32,
    bottom: i32,
    pad: i32,
    y_slide: i32,
) {
    let dpi = state.dpi;
    let pal = theme::p();
    let hdr_y = top + y_slide + scale(6, dpi);
    canvas.draw_text_display(
        "GELİŞTİRİCİ & HAKKINDA",
        pad as f32,
        hdr_y as f32,
        (w - pad * 2) as f32,
        scale(20, dpi) as f32,
        scalef(11.5, dpi),
        true,
        pal.text_secondary,
        false,
        true,
    );

    let card_w = w - pad * 2;
    let hero_y = hdr_y + scale(24, dpi);
    let hero_h = scale(170, dpi);

    // Card 1: Decorated Developer Showcase ("Fatih Akçakaya")
    canvas.fill_round_rect(
        pad as f32,
        hero_y as f32,
        card_w as f32,
        hero_h as f32,
        scalef(12.0, dpi),
        pal.bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        hero_y as f32,
        card_w as f32,
        hero_h as f32,
        scalef(12.0, dpi),
        theme::with_alpha(pal.accent_cyan, 110),
        1.25,
    );
    canvas.fill_round_rect_gradient(
        (pad + scale(18, dpi)) as f32,
        hero_y as f32,
        (card_w - scale(36, dpi)) as f32,
        scalef(3.2, dpi),
        1.6,
        pal.grad_cyan_top,
        pal.grad_cyan_bot,
    );

    // Left: Pulsing Crown Emblem + Orbiting Arc
    let pulse = 0.5 + 0.5 * (state.anim_time * 2.5).sin();
    let badge_r = scalef(24.0, dpi);
    let badge_cx = (pad + scale(44, dpi)) as f32;
    let badge_cy = (hero_y + scale(47, dpi)) as f32;
    canvas.draw_dev_crown_badge(badge_cx, badge_cy, badge_r, pulse);
    canvas.draw_arc_round(
        badge_cx - badge_r * 1.18,
        badge_cy - badge_r * 1.18,
        badge_r * 2.36,
        badge_r * 2.36,
        (state.anim_time * 48.0) % 360.0,
        72.0,
        theme::with_alpha(pal.warn_amber, 175),
        1.6,
    );

    let tx = pad + scale(82, dpi);
    let flag_col_w = scale(94, dpi);
    let flag_col_x = pad + card_w - scale(14, dpi) - flag_col_w;
    let text_w = (flag_col_x - scale(8, dpi) - tx).max(scale(120, dpi));
    let role_w = scale(170, dpi);
    let role_h = scale(18, dpi);
    canvas.fill_round_rect(
        tx as f32,
        (hero_y + scale(12, dpi)) as f32,
        role_w as f32,
        role_h as f32,
        scalef(9.0, dpi),
        pal.accent_cyan_soft,
    );
    canvas.draw_text_display(
        "KURUCU & BAŞ GELİŞTİRİCİ",
        tx as f32,
        (hero_y + scale(12, dpi)) as f32,
        role_w as f32,
        role_h as f32,
        scalef(9.0, dpi),
        true,
        pal.accent_cyan,
        true,
        true,
    );

    canvas.draw_text_display(
        "Fatih Akçakaya",
        tx as f32,
        (hero_y + scale(33, dpi)) as f32,
        text_w as f32,
        scale(26, dpi) as f32,
        scalef(19.0, dpi),
        true,
        pal.text_primary,
        false,
        true,
    );
    canvas.fill_round_rect_gradient(
        tx as f32,
        (hero_y + scale(61, dpi)) as f32,
        scale(132, dpi) as f32,
        scalef(2.2, dpi),
        1.1,
        pal.grad_cyan_top,
        pal.grad_amber_top,
    );
    canvas.draw_text_ellipsis(
        "Sistem Güvenliği • Windows Çekirdek & Disk",
        tx as f32,
        (hero_y + scale(67, dpi)) as f32,
        text_w as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        pal.text_secondary,
        false,
        true,
    );

    // Prominent Top-Right Waving Turkish Flag + MADE IN TURKEY Badge
    let flag_w = scale(74, dpi);
    let flag_h = scale(48, dpi);
    let flag_x = flag_col_x + (flag_col_w - flag_w) / 2;
    let flag_y = hero_y + scale(13, dpi);
    canvas.draw_waving_turkish_flag(
        flag_x as f32,
        flag_y as f32,
        flag_w as f32,
        flag_h as f32,
        state.anim_time,
    );
    let tr_badge_y = hero_y + scale(67, dpi);
    let tr_badge_h = scale(19, dpi);
    canvas.fill_round_rect(
        flag_col_x as f32,
        tr_badge_y as f32,
        flag_col_w as f32,
        tr_badge_h as f32,
        scalef(9.5, dpi),
        0xFF3A_0E16,
    );
    canvas.draw_round_rect(
        flag_col_x as f32,
        tr_badge_y as f32,
        flag_col_w as f32,
        tr_badge_h as f32,
        scalef(9.5, dpi),
        0xFFE3_0A17,
        1.1,
    );
    canvas.draw_text_display(
        "MADE IN TURKEY",
        flag_col_x as f32,
        tr_badge_y as f32,
        flag_col_w as f32,
        tr_badge_h as f32,
        scalef(8.4, dpi),
        true,
        0xFFFF_FFFF,
        true,
        true,
    );

    let chip_y = hero_y + scale(94, dpi);
    let chip_h = scale(23, dpi);
    let chip_gap = scale(8, dpi);
    let chip_w = (card_w - scale(28, dpi) - chip_gap * 2) / 3;
    let ver_chip = format!("Sürüm v{APP_VERSION}");
    let chips = ["Rust & Win32 API", "GPT / NTFS Guard", ver_chip.as_str()];
    for (ci, chip_txt) in chips.iter().enumerate() {
        let cx = pad + scale(14, dpi) + (ci as i32) * (chip_w + chip_gap);
        canvas.fill_round_rect(
            cx as f32,
            chip_y as f32,
            chip_w as f32,
            chip_h as f32,
            scalef(6.0, dpi),
            pal.bg_card_hover,
        );
        canvas.draw_round_rect(
            cx as f32,
            chip_y as f32,
            chip_w as f32,
            chip_h as f32,
            scalef(6.0, dpi),
            pal.border_card,
            1.0,
        );
        canvas.draw_text_mono(
            chip_txt,
            (cx + 4) as f32,
            chip_y as f32,
            (chip_w - 8) as f32,
            chip_h as f32,
            scalef(9.8, dpi),
            true,
            pal.text_primary,
            true,
            true,
        );
    }

    let foot_y = hero_y + scale(126, dpi);
    canvas.fill_rect(
        (pad + scale(14, dpi)) as f32,
        foot_y as f32,
        (card_w - scale(28, dpi)) as f32,
        1.0,
        pal.border_subtle,
    );
    let gh_w = scale(112, dpi);
    let gh_h = scale(27, dpi);
    let gh_x = pad + card_w - scale(14, dpi) - gh_w;
    let gh_y = foot_y + scale(8, dpi);
    canvas.draw_text_ellipsis(
        "MADE IN TURKEY • Sıfır telemetri • %100 yerli mühendislik",
        (pad + scale(14, dpi)) as f32,
        (gh_y + scale(4, dpi)) as f32,
        (gh_x - pad - scale(22, dpi)) as f32,
        scale(18, dpi) as f32,
        scalef(10.5, dpi),
        false,
        pal.text_muted,
        false,
        true,
    );
    draw_pill_btn(
        canvas,
        &mut state.hitboxes,
        state.hovered_action,
        gh_x,
        gh_y,
        gh_w,
        gh_h,
        "GitHub Profili",
        ActionId::OpenGithubProfile,
        pal.btn_sec_bg,
        pal.btn_sec_hover,
        pal.accent_cyan,
        pal.border_card,
        true,
        scalef(10.5, dpi),
        scalef(7.0, dpi),
    );

    // Card 2: Surprise Scannable QR Code Card
    let qr_card_y = hero_y + hero_h + scale(9, dpi);
    let qr_card_h = scale(146, dpi);
    let qr_hovered = state.hovered_action == Some(ActionId::OpenEasterEgg);
    canvas.fill_round_rect(
        pad as f32,
        qr_card_y as f32,
        card_w as f32,
        qr_card_h as f32,
        scalef(12.0, dpi),
        pal.bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        qr_card_y as f32,
        card_w as f32,
        qr_card_h as f32,
        scalef(12.0, dpi),
        if qr_hovered {
            pal.border_active
        } else {
            pal.border_subtle
        },
        if qr_hovered { 1.3 } else { 1.0 },
    );

    let qr_box = scale(124, dpi);
    let qr_x = pad + scale(12, dpi);
    let qr_y = qr_card_y + (qr_card_h - qr_box) / 2;
    canvas.fill_round_rect(
        qr_x as f32,
        qr_y as f32,
        qr_box as f32,
        qr_box as f32,
        scalef(9.0, dpi),
        0xFFFF_FFFF,
    );
    if qr_hovered {
        canvas.draw_round_rect(
            qr_x as f32,
            qr_y as f32,
            qr_box as f32,
            qr_box as f32,
            scalef(9.0, dpi),
            pal.border_active,
            2.0,
        );
    }

    let qr = easter_egg_qr();
    let inner = qr_box - scale(16, dpi);
    let mod_px = (inner / (qr.width.max(1) as i32)).max(2);
    let qr_draw_sz = mod_px * (qr.width as i32);
    let q_ox = qr_x + (qr_box - qr_draw_sz) / 2;
    let q_oy = qr_y + (qr_box - qr_draw_sz) / 2;
    for my in 0..qr.width {
        for mx in 0..qr.width {
            if qr.is_dark(mx, my) {
                canvas.fill_rect(
                    (q_ox + (mx as i32) * mod_px) as f32,
                    (q_oy + (my as i32) * mod_px) as f32,
                    mod_px as f32,
                    mod_px as f32,
                    0xFF0A_0E17,
                );
            }
        }
    }
    state.hitboxes.push(HitBox {
        x: qr_x,
        y: qr_y,
        w: qr_box,
        h: qr_box,
        action: ActionId::OpenEasterEgg,
        enabled: true,
    });

    let info_x = qr_x + qr_box + scale(14, dpi);
    let info_w = pad + card_w - scale(14, dpi) - info_x;
    let tag_w = scale(118, dpi);
    let tag_h = scale(19, dpi);
    canvas.fill_round_rect(
        info_x as f32,
        (qr_card_y + scale(13, dpi)) as f32,
        tag_w as f32,
        tag_h as f32,
        scalef(9.5, dpi),
        pal.status_wait_bg,
    );
    canvas.draw_text_display(
        "SÜRPRİZ KAREKOD",
        info_x as f32,
        (qr_card_y + scale(13, dpi)) as f32,
        tag_w as f32,
        tag_h as f32,
        scalef(9.0, dpi),
        true,
        pal.warn_amber,
        true,
        true,
    );

    canvas.draw_text_display(
        "Geliştiriciden Özel Mesaj :D",
        info_x as f32,
        (qr_card_y + scale(36, dpi)) as f32,
        info_w as f32,
        scale(21, dpi) as f32,
        scalef(13.0, dpi),
        true,
        pal.text_primary,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "Telefon kamerasıyla okut veya karekoda tıkla!",
        info_x as f32,
        (qr_card_y + scale(60, dpi)) as f32,
        info_w as f32,
        scale(17, dpi) as f32,
        scalef(10.8, dpi),
        false,
        pal.text_secondary,
        false,
        true,
    );
    canvas.draw_text_ellipsis(
        "Açılan sürprizden geliştirici sorumlu değildir :)",
        info_x as f32,
        (qr_card_y + scale(78, dpi)) as f32,
        info_w as f32,
        scale(17, dpi) as f32,
        scalef(10.2, dpi),
        false,
        pal.text_muted,
        false,
        true,
    );

    let open_w = scale(130, dpi);
    let open_h = scale(29, dpi);
    draw_pill_btn(
        canvas,
        &mut state.hitboxes,
        state.hovered_action,
        info_x,
        qr_card_y + scale(104, dpi),
        open_w,
        open_h,
        "Tarayıcıda Aç",
        ActionId::OpenEasterEgg,
        pal.btn_sec_bg,
        pal.btn_sec_hover,
        pal.accent_cyan,
        pal.border_active,
        true,
        scalef(10.8, dpi),
        scalef(7.5, dpi),
    );

    // Card 3: Bottom Music Player (Al Yazmalım) & Mirrored LED + Oscilloscope Equalizer
    let mus_h = scale(80, dpi);
    let mus_y = (bottom - mus_h - scale(6, dpi)).max(qr_card_y + qr_card_h + scale(8, dpi));
    let playing = music::is_playing();
    let mus_border = if playing {
        theme::with_alpha(pal.accent_cyan, (120.0 + 90.0 * pulse) as u8)
    } else {
        pal.border_subtle
    };
    canvas.fill_round_rect(
        pad as f32,
        mus_y as f32,
        card_w as f32,
        mus_h as f32,
        scalef(11.0, dpi),
        pal.bg_card,
    );
    canvas.draw_round_rect(
        pad as f32,
        mus_y as f32,
        card_w as f32,
        mus_h as f32,
        scalef(11.0, dpi),
        mus_border,
        if playing { 1.25 } else { 1.0 },
    );

    let pb_sz = scale(40, dpi);
    let pb_x = pad + scale(12, dpi);
    let pb_y = mus_y + (mus_h - pb_sz) / 2;
    let pb_hov = state.hovered_action == Some(ActionId::ToggleDevMusic);
    let pb_bg = if playing {
        if pb_hov { pal.cta_sky_hover } else { pal.accent_cyan }
    } else if pb_hov {
        pal.btn_sec_hover
    } else {
        pal.btn_sec_bg
    };
    canvas.fill_round_rect(
        pb_x as f32,
        pb_y as f32,
        pb_sz as f32,
        pb_sz as f32,
        scalef(10.0, dpi),
        pb_bg,
    );
    canvas.draw_round_rect(
        pb_x as f32,
        pb_y as f32,
        pb_sz as f32,
        pb_sz as f32,
        scalef(10.0, dpi),
        if playing { pal.border_active } else { pal.border_card },
        1.0,
    );
    canvas.draw_play_pause_icon(
        pb_x as f32 + pb_sz as f32 * 0.5,
        pb_y as f32 + pb_sz as f32 * 0.5,
        scalef(16.0, dpi),
        playing,
        if playing { pal.text_dark } else { pal.text_primary },
    );
    state.hitboxes.push(HitBox {
        x: pb_x,
        y: pb_y,
        w: pb_sz,
        h: pb_sz,
        action: ActionId::ToggleDevMusic,
        enabled: true,
    });

    let yt_w = scale(36, dpi);
    let mp3_w = scale(44, dpi);
    let abtn_h = scale(28, dpi);
    let abtn_y = mus_y + (mus_h - abtn_h) / 2;
    let yt_x = pad + card_w - scale(12, dpi) - yt_w;
    let mp3_x = yt_x - scale(6, dpi) - mp3_w;

    draw_pill_btn(
        canvas,
        &mut state.hitboxes,
        state.hovered_action,
        mp3_x,
        abtn_y,
        mp3_w,
        abtn_h,
        "MP3",
        ActionId::PickDevMusicFile,
        pal.btn_sec_bg,
        pal.btn_sec_hover,
        pal.text_primary,
        pal.border_card,
        true,
        scalef(10.0, dpi),
        scalef(7.0, dpi),
    );
    draw_pill_btn(
        canvas,
        &mut state.hitboxes,
        state.hovered_action,
        yt_x,
        abtn_y,
        yt_w,
        abtn_h,
        "YT",
        ActionId::OpenDevMusicUrl,
        pal.btn_sec_bg,
        pal.btn_sec_hover,
        pal.warn_amber,
        pal.border_card,
        true,
        scalef(10.0, dpi),
        scalef(7.0, dpi),
    );

    let mid_x = pb_x + pb_sz + scale(12, dpi);
    let mid_w = (mp3_x - scale(10, dpi) - mid_x).max(scale(80, dpi));
    let (track_title, src_tag) = match music::current_source() {
        Some(MusicSourceKind::LocalFile(name)) => (
            name,
            if playing {
                "Çalıyor • Yerel MP3"
            } else {
                "Duraklatıldı • MP3"
            },
        ),
        Some(MusicSourceKind::BuiltinTribute) | None => (
            DEV_MUSIC_YT_TITLE.to_string(),
            if playing {
                "Çalıyor • Enstrümantal"
            } else {
                "Duraklatıldı"
            },
        ),
    };
    let status_w = scale(126, dpi);
    let title_w = (mid_w - status_w - scale(4, dpi)).max(scale(60, dpi));
    canvas.draw_text_ellipsis(
        &track_title,
        mid_x as f32,
        (mus_y + scale(8, dpi)) as f32,
        title_w as f32,
        scale(18, dpi) as f32,
        scalef(11.0, dpi),
        true,
        pal.text_primary,
        false,
        true,
    );
    canvas.draw_text_mono(
        src_tag,
        (mid_x + title_w + scale(4, dpi)) as f32,
        (mus_y + scale(9, dpi)) as f32,
        status_w as f32,
        scale(17, dpi) as f32,
        scalef(9.0, dpi),
        true,
        if playing { pal.accent_cyan } else { pal.text_muted },
        false,
        true,
    );

    let bpm = music::active_track_bpm();
    let live_viz = music::latest_visualizer_frame();
    canvas.draw_music_visualizer(
        mid_x as f32,
        (mus_y + scale(31, dpi)) as f32,
        mid_w as f32,
        scale(39, dpi) as f32,
        state.anim_time,
        bpm,
        playing,
        Some(&live_viz),
    );
}

fn render_bottom_nav(state: &mut AppState, canvas: &GpCanvas, w: i32, h: i32) {
    let dpi = state.dpi;
    let footer_h = scale(24, dpi);
    let nav_h = scale(54, dpi);
    let nav_y = h - footer_h - nav_h;

    canvas.fill_rect(0.0, nav_y as f32, w as f32, (nav_h + footer_h) as f32, theme::p().bg_nav);
    canvas.fill_rect(0.0, nav_y as f32, w as f32, 1.0, theme::p().border_subtle);

    let tabs = [
        NavTab::Protect,
        NavTab::Disks,
        NavTab::Tools,
        NavTab::Logs,
        NavTab::Settings,
        NavTab::Developer,
    ];
    let slot_w = w / 6;
    let box_w = scale(48, dpi);
    let box_h = scale(36, dpi);
    let icon_sz = scalef(18.0, dpi);
    let enabled = state.mandatory_update.is_none();

    // Gliding top active bar synced to `nav_ind_pos`
    let ind_w = scale(28, dpi);
    let ind_cx = (state.nav_ind_pos + 0.5) * (slot_w as f32);
    canvas.fill_round_rect(
        ind_cx - (ind_w as f32 * 0.5),
        (nav_y + 1) as f32,
        ind_w as f32,
        scalef(2.6, dpi),
        1.3,
        theme::p().accent_cyan,
    );

    for (i, &tab) in tabs.iter().enumerate() {
        let sx = (i as i32) * slot_w;
        let cx = sx + slot_w / 2;
        let cy = nav_y + nav_h / 2;
        let active = state.active_tab == tab;
        let action = ActionId::SwitchTab(tab);
        let hovered = enabled && state.hovered_action == Some(action);

        if active {
            canvas.fill_round_rect(
                (cx - box_w / 2) as f32,
                (cy - box_h / 2) as f32,
                box_w as f32,
                box_h as f32,
                scalef(10.0, dpi),
                theme::p().bg_nav_active,
            );
        } else if hovered {
            canvas.fill_round_rect(
                (cx - box_w / 2) as f32,
                (cy - box_h / 2) as f32,
                box_w as f32,
                box_h as f32,
                scalef(10.0, dpi),
                theme::p().btn_sec_bg,
            );
        }

        let icon_col = if active {
            theme::p().accent_cyan
        } else if hovered {
            theme::p().text_primary
        } else {
            theme::p().nav_icon_muted
        };

        match tab {
            NavTab::Protect => canvas.draw_nav_shield(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Disks => canvas.draw_nav_disks(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Tools => canvas.draw_nav_tools(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Logs => canvas.draw_nav_logs(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Settings => canvas.draw_nav_settings(cx as f32, cy as f32, icon_sz, icon_col),
            NavTab::Developer => canvas.draw_nav_developer(cx as f32, cy as f32, icon_sz, icon_col),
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

    // Floating corporate tooltip pill above hovered nav icon
    if enabled && state.tooltip_alpha > 0.02 {
        if let Some(tip_tab) = state.last_tooltip_tab {
            let tip_cx = (tip_tab.index() as i32 * slot_w + slot_w / 2) as f32;
            let tip_bottom = (nav_y - scale(7, dpi)) as f32;
            canvas.draw_tooltip_pill(tip_cx, tip_bottom, tip_tab.label(), state.tooltip_alpha, dpi);
        }
    }

    canvas.fill_rect(
        0.0,
        (h - footer_h) as f32,
        w as f32,
        1.0,
        theme::p().border_subtle,
    );
    canvas.draw_text_mono(
        &format!("USB HDD DISK SECURITY X  •  v{APP_VERSION}  •  Fatih Akçakaya"),
        0.0,
        (h - footer_h) as f32,
        w as f32,
        footer_h as f32,
        scalef(9.5, dpi),
        false,
        theme::p().text_muted,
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

    canvas.fill_rect(0.0, 0.0, w as f32, h as f32, theme::p().bg_overlay);

    let card_w = (w - scale(44, dpi)).min(scale(420, dpi));
    let card_h = if m.failed_error.is_some() {
        scale(264, dpi)
    } else {
        scale(210, dpi)
    };
    let cx = (w - card_w) / 2;
    let cy = (h - card_h) / 2;

    canvas.fill_round_rect(
        cx as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(13.0, dpi),
        theme::p().bg_card,
    );
    canvas.draw_round_rect(
        cx as f32,
        cy as f32,
        card_w as f32,
        card_h as f32,
        scalef(13.0, dpi),
        theme::p().border_active,
        1.3,
    );

    let pad = scale(22, dpi);
    let ix = cx + pad;
    let iy = cy + scale(18, dpi);
    let isz = scale(30, dpi);
    canvas.draw_hicon(state.big_icon, ix, iy, isz, isz);

    let tx = ix + isz + scale(12, dpi);
    canvas.draw_text_display(
        "ZORUNLU GÜNCELLEME",
        tx as f32,
        iy as f32,
        (card_w - pad * 2 - isz - scale(12, dpi)) as f32,
        scale(20, dpi) as f32,
        scalef(14.5, dpi),
        true,
        theme::p().text_primary,
        false,
        true,
    );
    draw_micro_pill(
        canvas,
        tx,
        iy + scale(22, dpi),
        scale(128, dpi),
        scale(18, dpi),
        &format!("v{APP_VERSION} -> v{}", m.release.version),
        theme::p().accent_cyan_soft,
        theme::p().accent_cyan,
        theme::p().border_banner_cyan,
        scalef(10.0, dpi),
        scalef(5.0, dpi),
        true,
    );

    let stage_y = iy + scale(52, dpi);
    canvas.draw_text_ellipsis(
        &m.stage_text,
        ix as f32,
        stage_y as f32,
        (card_w - pad * 2) as f32,
        scale(20, dpi) as f32,
        scalef(11.5, dpi),
        false,
        if m.failed_error.is_some() {
            theme::p().danger_red
        } else {
            theme::p().text_secondary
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
        theme::p().border_subtle,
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
            theme::p().grad_cyan_hover_top,
            theme::p().grad_cyan_bot,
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
            theme::p().text_secondary,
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
            theme::p().cta_sky,
            theme::p().cta_sky_hover,
            theme::p().text_dark,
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
            theme::p().btn_sec_bg,
            theme::p().btn_sec_hover,
            theme::p().text_primary,
            theme::p().border_card,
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
            theme::p().text_muted,
            false,
            true,
        );
    }
}

fn render_ui(state: &mut AppState, hdc: windows_sys::Win32::Graphics::Gdi::HDC) {
    let dpi = state.dpi;
    let w = state.client_w.max(420);
    let h = state.client_h.max(580);

    state.hitboxes.clear();

    let Some(canvas) = (unsafe { GpCanvas::from_hdc(hdc) }) else {
        return;
    };

    canvas.fill_rect_gradient(0.0, 0.0, w as f32, h as f32, theme::p().bg_top, theme::p().bg_bottom);

    let pad = scale(22, dpi);
    let body_top = render_header_and_banner(state, &canvas, w, pad);
    let body_bottom = h - scale(78, dpi);

    let eased = ease_out_cubic(state.tab_anim);
    let y_slide = ((1.0 - eased) * scalef(14.0, dpi)).round() as i32;

    match state.active_tab {
        NavTab::Protect => render_tab_protect(state, &canvas, w, body_top, body_bottom, pad, y_slide),
        NavTab::Disks => render_tab_disks(state, &canvas, w, body_top, body_bottom, pad, y_slide),
        NavTab::Tools => render_tab_tools(state, &canvas, w, body_top, body_bottom, pad, y_slide),
        NavTab::Logs => render_tab_logs(state, &canvas, w, body_top, body_bottom, pad, y_slide),
        NavTab::Settings => render_tab_settings(state, &canvas, w, body_top, body_bottom, pad, y_slide),
        NavTab::Developer => render_tab_developer(state, &canvas, w, body_top, body_bottom, pad, y_slide),
    }

    render_bottom_nav(state, &canvas, w, h);

    if state.active_tab == NavTab::Disks {
        if let Some(menu) = state.disk_context_menu {
            render_disk_context_menu(state, &canvas, menu);
        }
    }

    if state.mandatory_update.is_some() {
        render_mandatory_update_overlay(state, &canvas, w, h);
    }

    if unsafe { IsZoomed(state.hwnd) == 0 } {
        canvas.draw_rect(
            0.5,
            0.5,
            w as f32 - 1.0,
            h as f32 - 1.0,
            theme::with_alpha(theme::p().border_card, 190),
            1.0,
        );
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
        enable_frameless_dwm_compat(hwnd);
        SetLayeredWindowAttributes(hwnd, 0, 238, LWA_ALPHA);
        SetTimer(hwnd, TIMER_ANIM_ID, 16, None);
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
        WM_NCCALCSIZE => {
            if wparam != 0 {
                if IsZoomed(hwnd) != 0 {
                    let ncp = &mut *(lparam as *mut NCCALCSIZE_PARAMS);
                    let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                    let mut mi: MONITORINFO = zeroed();
                    mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
                    if GetMonitorInfoW(mon, &mut mi) != 0 {
                        ncp.rgrc[0] = mi.rcWork;
                    }
                }
                return 0;
            }
            0
        }
        WM_NCACTIVATE => 1,
        WM_NCHITTEST => {
            let sx = (lparam & 0xFFFF) as i16 as i32;
            let sy = ((lparam >> 16) & 0xFFFF) as i16 as i32;
            let mut wr: RECT = zeroed();
            GetWindowRect(hwnd, &mut wr);
            let x = sx - wr.left;
            let y = sy - wr.top;
            let w = wr.right - wr.left;
            let h = wr.bottom - wr.top;
            let in_hitbox = state
                .hitboxes
                .iter()
                .any(|hb| hb.enabled && hb.contains(x, y));

            if IsZoomed(hwnd) == 0 {
                let edge = scale(6, state.dpi);
                let on_left = x < edge;
                let on_right = x >= w - edge;
                let on_top = y < edge;
                let on_bottom = y >= h - edge;
                let outer_edge = x < 2 || x >= w - 2 || y < 2 || y >= h - 2;

                if !in_hitbox || outer_edge {
                    if on_top && on_left {
                        return HTTOPLEFT as LRESULT;
                    }
                    if on_top && on_right {
                        return HTTOPRIGHT as LRESULT;
                    }
                    if on_bottom && on_left {
                        return HTBOTTOMLEFT as LRESULT;
                    }
                    if on_bottom && on_right {
                        return HTBOTTOMRIGHT as LRESULT;
                    }
                    if on_left {
                        return HTLEFT as LRESULT;
                    }
                    if on_right {
                        return HTRIGHT as LRESULT;
                    }
                    if on_top {
                        return HTTOP as LRESULT;
                    }
                    if on_bottom {
                        return HTBOTTOM as LRESULT;
                    }
                }
            }

            if !in_hitbox && y < scale(96, state.dpi) {
                return HTCAPTION as LRESULT;
            }
            HTCLIENT as LRESULT
        }
        WM_GETMINMAXINFO => {
            let mmi = &mut *(lparam as *mut MINMAXINFO);
            mmi.ptMinTrackSize.x = scale(500, state.dpi);
            mmi.ptMinTrackSize.y = scale(650, state.dpi);
            0
        }
        WM_TIMER => {
            if wparam != TIMER_ANIM_ID || IsIconic(hwnd) != 0 {
                return 0;
            }
            state.anim_time = (state.anim_time + 0.016) % 1000.0;
            let mut needs_redraw = matches!(state.active_tab, NavTab::Protect | NavTab::Developer)
                || state.busy;

            if state.busy {
                state.busy_spin_deg = (state.busy_spin_deg + 6.5) % 360.0;
            }
            if state.tab_anim < 1.0 {
                state.tab_anim = (state.tab_anim + 0.11).min(1.0);
                needs_redraw = true;
            }

            let target_nav = state.active_tab.index() as f32;
            let diff_nav = target_nav - state.nav_ind_pos;
            if diff_nav.abs() > 0.005 {
                state.nav_ind_pos += diff_nav * 0.24;
                needs_redraw = true;
            } else {
                state.nav_ind_pos = target_nav;
            }

            let target_acl = if state.settings.enable_ntfs_acl_on_protect {
                1.0
            } else {
                0.0
            };
            let diff_acl = target_acl - state.acl_switch_pos;
            if diff_acl.abs() > 0.005 {
                state.acl_switch_pos += diff_acl * 0.26;
                needs_redraw = true;
            } else {
                state.acl_switch_pos = target_acl;
            }

            if let Some(hov_tab) = state.hovered_nav_tab() {
                state.last_tooltip_tab = Some(hov_tab);
                if state.tooltip_alpha < 1.0 {
                    state.tooltip_alpha = (state.tooltip_alpha + 0.16).min(1.0);
                    needs_redraw = true;
                }
            } else if state.tooltip_alpha > 0.0 {
                state.tooltip_alpha = (state.tooltip_alpha - 0.16).max(0.0);
                if state.tooltip_alpha == 0.0 {
                    state.last_tooltip_tab = None;
                }
                needs_redraw = true;
            }

            if needs_redraw {
                InvalidateRect(hwnd, null(), 0);
            }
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
            if state.disk_context_menu.is_some() {
                state.disk_context_menu = None;
                InvalidateRect(hwnd, null(), 0);
            }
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
        WM_KEYDOWN => {
            if wparam == VK_ESCAPE && state.disk_context_menu.is_some() {
                state.disk_context_menu = None;
                state.hovered_action = None;
                InvalidateRect(hwnd, null(), 0);
            }
            0
        }
        WM_KILLFOCUS => {
            if state.disk_context_menu.is_some() {
                state.disk_context_menu = None;
                state.hovered_action = None;
                InvalidateRect(hwnd, null(), 0);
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
            let menu_open = state.disk_context_menu.is_some();
            let new_hover = state
                .hitboxes
                .iter()
                .rev()
                .find(|hb| {
                    hb.enabled
                        && (!menu_open || is_disk_ctx_action(hb.action))
                        && hb.contains(pt.x, pt.y)
                })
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
            if let Some(menu) = state.disk_context_menu {
                let inside_menu = px >= menu.x
                    && px <= menu.x + menu.w
                    && py >= menu.y
                    && py <= menu.y + menu.h;
                let clicked_ctx = if inside_menu {
                    state
                        .hitboxes
                        .iter()
                        .rev()
                        .find(|hb| {
                            hb.enabled && is_disk_ctx_action(hb.action) && hb.contains(px, py)
                        })
                        .map(|hb| hb.action)
                } else {
                    None
                };
                state.disk_context_menu = None;
                state.hovered_action = None;
                InvalidateRect(hwnd, null(), 0);
                if let Some(action) = clicked_ctx {
                    if state.settings.enable_ui_sounds {
                        sound::play_click();
                    }
                    handle_action(state, action);
                }
                return 0;
            }
            let clicked = state
                .hitboxes
                .iter()
                .rev()
                .find(|hb| hb.enabled && hb.contains(px, py))
                .map(|hb| hb.action);
            if let Some(action) = clicked {
                if state.settings.enable_ui_sounds
                    && !matches!(
                        action,
                        ActionId::SwitchTab(_) | ActionId::ToggleSound | ActionId::WindowClose
                    )
                {
                    sound::play_click();
                }
                handle_action(state, action);
            }
            0
        }
        WM_RBUTTONUP => {
            if state.active_tab == NavTab::Disks && state.mandatory_update.is_none() {
                let px = (lparam & 0xFFFF) as i16 as i32;
                let py = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let target_idx = state
                    .hitboxes
                    .iter()
                    .rev()
                    .find_map(|hb| match hb.action {
                        ActionId::SelectDrive(idx) if hb.enabled && hb.contains(px, py) => {
                            Some(idx)
                        }
                        _ => None,
                    });
                if let Some(idx) = target_idx {
                    if idx < state.drives.len() {
                        state.selected_idx = idx;
                        state.user_selected_drive = true;
                        let (menu_w, menu_h) = disk_context_menu_size(state.dpi);
                        let margin = scale(10, state.dpi);
                        let cw = state.client_w.max(420);
                        let ch = state.client_h.max(580);
                        let mx = if px + menu_w > cw - margin {
                            (px - menu_w).max(margin)
                        } else {
                            px.max(margin)
                        };
                        let my = if py + menu_h > ch - margin {
                            (py - menu_h).max(margin)
                        } else {
                            py.max(margin)
                        };
                        state.disk_context_menu = Some(DiskContextMenu {
                            drive_idx: idx,
                            x: mx,
                            y: my,
                            w: menu_w,
                            h: menu_h,
                        });
                        state.hovered_action = None;
                        if state.settings.enable_ui_sounds {
                            sound::play_click();
                        }
                        InvalidateRect(hwnd, null(), 0);
                        return 0;
                    }
                }
            }
            if state.disk_context_menu.is_some() {
                state.disk_context_menu = None;
                state.hovered_action = None;
                InvalidateRect(hwnd, null(), 0);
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
            if let Some(flag) = &state.integrity_cancel {
                flag.store(true, Ordering::Relaxed);
            }
            music::stop_and_close();
            KillTimer(hwnd, TIMER_ANIM_ID);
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
            128,
            128,
            LR_SHARED,
        )
    };
    let small_icon = unsafe {
        LoadImageW(
            hinstance,
            1usize as *const u16,
            IMAGE_ICON,
            32,
            32,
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
    theme::set_active_theme(settings.theme);
    let init_acl_pos = if settings.enable_ntfs_acl_on_protect {
        1.0
    } else {
        0.0
    };
    let mut initial_logs = VecDeque::new();
    initial_logs.push_back(LogEntry {
        tone: LogTone::Info,
        text: format!("{APP_NAME} v{APP_VERSION} başlatıldı (sistem diski kapsam dışı)."),
    });

    let win_w = 546;
    let win_h = 712;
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
        integrity_progress: None,
        integrity_cancel: None,
        integrity_cancelling: false,
        integrity_drive_letter: None,
        integrity_is_verify: false,
        last_scan: None,
        disk_context_menu: None,
        logs: initial_logs,
        hitboxes: Vec::new(),
        hovered_action: None,
        tracking_mouse: false,
        big_icon,
        small_icon,
        mandatory_update: None,
        anim_time: 0.0,
        busy_spin_deg: 0.0,
        tab_anim: 1.0,
        nav_ind_pos: 0.0,
        acl_switch_pos: init_acl_pos,
        last_tooltip_tab: None,
        tooltip_alpha: 0.0,
        music_user_paused: false,
    });

    let title_w = to_wide_null(APP_NAME);
    let state_ptr = (&mut *state) as *mut AppState as *mut c_void;
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_LAYERED,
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
        SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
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
