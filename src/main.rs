#![cfg_attr(not(test), windows_subsystem = "windows")]
#![allow(non_snake_case)]

use usb_hdd_disk_security_x::core::disk::enumerate_usb_drives;
use usb_hdd_disk_security_x::core::updater::cleanup_old_backup_if_requested;
use usb_hdd_disk_security_x::ui::window::run_gui;

fn main() {
    cleanup_old_backup_if_requested();

    if std::env::args().any(|a| a == "--self-check") {
        let drives = enumerate_usb_drives();
        let report = format!("USB HDD DISK SECURITY X self-check OK: {} USB/removable drives detected.", drives.len());
        let _ = report;
        return;
    }

    if let Err(err) = run_gui() {
        let msg: Vec<u16> = err.encode_utf16().chain(std::iter::once(0)).collect();
        let title: Vec<u16> = "USB HDD DISK SECURITY X"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW(
                0,
                msg.as_ptr(),
                title.as_ptr(),
                0x10,
            );
        }
    }
}
