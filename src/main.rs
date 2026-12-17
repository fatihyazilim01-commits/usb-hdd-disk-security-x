#![cfg_attr(not(test), windows_subsystem = "windows")]
#![allow(non_snake_case)]

use usb_hdd_disk_security_x::core::acl::is_running_as_administrator;
use usb_hdd_disk_security_x::core::disk::enumerate_usb_drives;
use usb_hdd_disk_security_x::core::updater::cleanup_old_backup_if_requested;
use usb_hdd_disk_security_x::ui::window::run_gui;

fn show_error_box(title: &str, msg: &str, flags: u32) {
    let msg_w: Vec<u16> = msg.encode_utf16().chain(std::iter::once(0)).collect();
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
            0,
            msg_w.as_ptr(),
            title_w.as_ptr(),
            flags,
        );
    }
}

fn main() {
    cleanup_old_backup_if_requested();

    if !is_running_as_administrator() {
        show_error_box(
            "Yönetici İzni Gerekli — USB HDD DISK SECURITY X",
            "Bu yazılım disk kilitleme (GPT/MBR Salt-Okunur ve NTFS ACL) işlemleri için Yönetici (Administrator) yetkisi gerektirir.\n\nLütfen programa sağ tıklayıp 'Yönetici olarak çalıştır' seçeneğiyle başlatın.",
            0x30, // MB_OK | MB_ICONWARNING
        );
        std::process::exit(1);
    }

    if std::env::args().any(|a| a == "--self-check") {
        let drives = enumerate_usb_drives();
        let report = format!(
            "USB HDD DISK SECURITY X self-check OK: {} USB/removable drives detected.",
            drives.len()
        );
        let _ = report;
        return;
    }

    if let Err(err) = run_gui() {
        show_error_box("USB HDD DISK SECURITY X", &err, 0x10);
    }
}
