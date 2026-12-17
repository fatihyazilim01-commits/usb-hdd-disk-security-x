use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, GetStockObject, SetBkColor, SetTextColor, HBRUSH,
    HDC, HFONT, DEFAULT_GUI_FONT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetWindowRect, GetWindowTextW, LoadCursorW, MessageBoxW, PostQuitMessage, RegisterClassW,
    SendMessageW, SetWindowTextW, ShowWindow, TranslateMessage, BM_CLICK, BS_DEFPUSHBUTTON,
    BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL, ES_PASSWORD, IDC_ARROW, IDOK,
    MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_YESNO, MSG, SW_SHOW, WM_CLOSE, WM_COMMAND,
    WM_CREATE, WM_CTLCOLORDLG, WM_CTLCOLORSTATIC, WM_DESTROY, WM_SETFONT, WNDCLASSW, WS_BORDER,
    WS_CAPTION, WS_CHILD, WS_EX_DLGMODALFRAME, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

const DARK_DLG_BG_COLORREF: u32 = 0x002E_1A11; // BGR for #111A2E
const DARK_DLG_FG_COLORREF: u32 = 0x00FC_FAF8; // BGR for #F8FAFC

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn show_info(owner: HWND, title: &str, msg: &str) {
    let t = to_wide_null(title);
    let m = to_wide_null(msg);
    unsafe {
        MessageBoxW(owner, m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONINFORMATION);
    }
}

pub fn show_warn(owner: HWND, title: &str, msg: &str) {
    let t = to_wide_null(title);
    let m = to_wide_null(msg);
    unsafe {
        MessageBoxW(owner, m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONWARNING);
    }
}

pub fn ask_yes_no(owner: HWND, title: &str, msg: &str) -> bool {
    let t = to_wide_null(title);
    let m = to_wide_null(msg);
    let res = unsafe { MessageBoxW(owner, m.as_ptr(), t.as_ptr(), MB_YESNO | MB_ICONINFORMATION) };
    res == 6 // IDYES
}

struct InputDialogState {
    prompt: String,
    initial_value: String,
    password_mode: bool,
    second_label: Option<String>,
    second_initial: String,
    edit1: HWND,
    edit2: HWND,
    font: HFONT,
    dark_brush: HBRUSH,
    accepted: bool,
    result1: String,
    result2: String,
}

const IDC_EDIT_1: isize = 1001;
const IDC_EDIT_2: isize = 1002;
const IDC_BTN_OK: isize = 1003;
const IDC_BTN_CANCEL: isize = 1004;

unsafe extern "system" fn input_dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            let cs = &*(lparam as *const windows_sys::Win32::UI::WindowsAndMessaging::CREATESTRUCTW);
            let state_ptr = cs.lpCreateParams as *mut InputDialogState;
            windows_sys::Win32::UI::WindowsAndMessaging::SetWindowLongPtrW(
                hwnd,
                windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
                state_ptr as isize,
            );
            let state = &mut *state_ptr;

            let font_name = to_wide_null("Segoe UI");
            let font = CreateFontW(
                -15,
                0,
                0,
                0,
                400,
                0,
                0,
                0,
                1,
                0,
                0,
                0,
                0,
                font_name.as_ptr(),
            );
            state.font = if font != 0 {
                font
            } else {
                GetStockObject(DEFAULT_GUI_FONT)
            };
            state.dark_brush = CreateSolidBrush(DARK_DLG_BG_COLORREF);

            let static_cls = to_wide_null("STATIC");
            let edit_cls = to_wide_null("EDIT");
            let btn_cls = to_wide_null("BUTTON");

            let lbl1 = to_wide_null(&state.prompt);
            let h_lbl1 = CreateWindowExW(
                0,
                static_cls.as_ptr(),
                lbl1.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                16,
                14,
                368,
                22,
                hwnd,
                0,
                cs.hInstance,
                null_mut(),
            );
            SendMessageW(h_lbl1, WM_SETFONT, state.font as usize, 1);

            let mut edit_style = WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL as u32;
            if state.password_mode {
                edit_style |= ES_PASSWORD as u32;
            }
            let init1 = to_wide_null(&state.initial_value);
            let edit1 = CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                init1.as_ptr(),
                edit_style,
                16,
                40,
                368,
                26,
                hwnd,
                IDC_EDIT_1,
                cs.hInstance,
                null_mut(),
            );
            SendMessageW(edit1, WM_SETFONT, state.font as usize, 1);
            state.edit1 = edit1;

            let mut btn_y = 82;
            if let Some(sec_lbl) = &state.second_label {
                let lbl2 = to_wide_null(sec_lbl);
                let h_lbl2 = CreateWindowExW(
                    0,
                    static_cls.as_ptr(),
                    lbl2.as_ptr(),
                    WS_CHILD | WS_VISIBLE,
                    16,
                    76,
                    368,
                    22,
                    hwnd,
                    0,
                    cs.hInstance,
                    null_mut(),
                );
                SendMessageW(h_lbl2, WM_SETFONT, state.font as usize, 1);

                let init2 = to_wide_null(&state.second_initial);
                let edit2 = CreateWindowExW(
                    0,
                    edit_cls.as_ptr(),
                    init2.as_ptr(),
                    edit_style,
                    16,
                    102,
                    368,
                    26,
                    hwnd,
                    IDC_EDIT_2,
                    cs.hInstance,
                    null_mut(),
                );
                SendMessageW(edit2, WM_SETFONT, state.font as usize, 1);
                state.edit2 = edit2;
                btn_y = 144;
            }

            let ok_txt = to_wide_null("Tamam");
            let h_ok = CreateWindowExW(
                0,
                btn_cls.as_ptr(),
                ok_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
                204,
                btn_y,
                86,
                30,
                hwnd,
                IDC_BTN_OK,
                cs.hInstance,
                null_mut(),
            );
            SendMessageW(h_ok, WM_SETFONT, state.font as usize, 1);

            let cancel_txt = to_wide_null("İptal");
            let h_cancel = CreateWindowExW(
                0,
                btn_cls.as_ptr(),
                cancel_txt.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
                298,
                btn_y,
                86,
                30,
                hwnd,
                IDC_BTN_CANCEL,
                cs.hInstance,
                null_mut(),
            );
            SendMessageW(h_cancel, WM_SETFONT, state.font as usize, 1);

            SetFocus(edit1);
            0
        }
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as isize;
            let state_ptr = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
                hwnd,
                windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            ) as *mut InputDialogState;
            if state_ptr.is_null() {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let state = &mut *state_ptr;
            if id == IDC_BTN_OK || id == IDOK as isize {
                state.result1 = read_hwnd_text(state.edit1);
                if state.edit2 != 0 {
                    state.result2 = read_hwnd_text(state.edit2);
                }
                state.accepted = true;
                DestroyWindow(hwnd);
                return 0;
            } else if id == IDC_BTN_CANCEL {
                state.accepted = false;
                DestroyWindow(hwnd);
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CTLCOLORDLG => {
            let state_ptr = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
                hwnd,
                windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            ) as *mut InputDialogState;
            if !state_ptr.is_null() && (*state_ptr).dark_brush != 0 {
                return (*state_ptr).dark_brush;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CTLCOLORSTATIC => {
            let state_ptr = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
                hwnd,
                windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            ) as *mut InputDialogState;
            if !state_ptr.is_null() && (*state_ptr).dark_brush != 0 {
                let hdc = wparam as HDC;
                SetTextColor(hdc, DARK_DLG_FG_COLORREF);
                SetBkColor(hdc, DARK_DLG_BG_COLORREF);
                return (*state_ptr).dark_brush;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            let state_ptr = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongPtrW(
                hwnd,
                windows_sys::Win32::UI::WindowsAndMessaging::GWLP_USERDATA,
            ) as *mut InputDialogState;
            if !state_ptr.is_null() {
                let state = &mut *state_ptr;
                if state.font != 0 {
                    DeleteObject(state.font);
                    state.font = 0;
                }
                if state.dark_brush != 0 {
                    DeleteObject(state.dark_brush);
                    state.dark_brush = 0;
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn read_hwnd_text(hwnd: HWND) -> String {
    let mut buf = [0u16; 512];
    let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..len as usize]).trim().to_string()
}

pub fn prompt_single_input(
    owner: HWND,
    title: &str,
    prompt: &str,
    initial_value: &str,
    password_mode: bool,
) -> Option<String> {
    prompt_two_inputs(owner, title, prompt, initial_value, password_mode, None, "")
        .map(|(a, _)| a)
}

pub fn prompt_two_inputs(
    owner: HWND,
    title: &str,
    prompt: &str,
    initial_value: &str,
    password_mode: bool,
    second_label: Option<&str>,
    second_initial: &str,
) -> Option<(String, String)> {
    let hinstance = unsafe { GetModuleHandleW(null_mut()) };
    let cls_name = to_wide_null("UsbHddSecurityXInputDlg");
    let wc = WNDCLASSW {
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(input_dlg_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: 0,
        hCursor: unsafe { LoadCursorW(0, IDC_ARROW) },
        hbrBackground: 1, // COLOR_WINDOW + 1 (0+1)
        lpszMenuName: null_mut(),
        lpszClassName: cls_name.as_ptr(),
    };
    unsafe {
        RegisterClassW(&wc);
    }

    let mut state = Box::new(InputDialogState {
        prompt: prompt.to_string(),
        initial_value: initial_value.to_string(),
        password_mode,
        second_label: second_label.map(|s| s.to_string()),
        second_initial: second_initial.to_string(),
        edit1: 0,
        edit2: 0,
        font: 0,
        dark_brush: 0,
        accepted: false,
        result1: String::new(),
        result2: String::new(),
    });

    let win_h = if second_label.is_some() { 226 } else { 164 };
    let win_w = 416;
    let mut x = 200;
    let mut y = 200;
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { GetWindowRect(owner, &mut rc) } != 0 {
        x = rc.left + ((rc.right - rc.left) - win_w) / 2;
        y = rc.top + ((rc.bottom - rc.top) - win_h) / 2;
    }

    let title_w = to_wide_null(title);
    let state_ptr = (&mut *state) as *mut InputDialogState as *mut core::ffi::c_void;
    let dlg = unsafe {
        CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            cls_name.as_ptr(),
            title_w.as_ptr(),
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x,
            y,
            win_w,
            win_h,
            owner,
            0,
            hinstance,
            state_ptr,
        )
    };
    if dlg == 0 {
        return None;
    }

    unsafe {
        EnableWindow(owner, 0);
        ShowWindow(dlg, SW_SHOW);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            if msg.message == windows_sys::Win32::UI::WindowsAndMessaging::WM_KEYDOWN
                && msg.wParam == 0x0D
            {
                SendMessageW(dlg, WM_COMMAND, IDC_BTN_OK as usize, 0);
                continue;
            }
            if msg.message == windows_sys::Win32::UI::WindowsAndMessaging::WM_KEYDOWN
                && msg.wParam == 0x1B
            {
                SendMessageW(dlg, WM_COMMAND, IDC_BTN_CANCEL as usize, 0);
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        EnableWindow(owner, 1);
        let _ = SetWindowTextW;
        let _ = BM_CLICK;
    }

    if state.accepted {
        Some((state.result1, state.result2))
    } else {
        None
    }
}
