use crate::core::types::DriveInfo;
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, SetVolumeLabelW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const GENERIC_READ_ACCESS: u32 = 0x8000_0000;
const GENERIC_WRITE_ACCESS: u32 = 0x4000_0000;
const IOCTL_STORAGE_MEDIA_REMOVAL: u32 = 0x002D_4804;
const IOCTL_STORAGE_EJECT_MEDIA: u32 = 0x002D_4808;
const SHOP_FILEPATH: u32 = 0x0000_0002;
const SHFMT_ID_DEFAULT: u32 = 0xFFFF;
const SHFMT_ERROR: u32 = 0xFFFF_FFFF;
const SHFMT_CANCEL: u32 = 0xFFFF_FFFE;
const SHFMT_NOFORMAT: u32 = 0xFFFF_FFFD;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveOpPolicy {
    pub can_rename: bool,
    pub rename_reason: Option<&'static str>,
    pub can_format: bool,
    pub format_reason: Option<&'static str>,
    pub can_eject: bool,
    pub eject_reason: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatOutcome {
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EjectOutcome {
    Ejected,
    OpenedSafelyRemoveUi,
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && self.0 != 0 {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn evaluate_drive_op_policy(drive: &DriveInfo) -> DriveOpPolicy {
    if drive.is_system_drive || drive.same_disk_as_system || drive.is_efi_or_reserved {
        return DriveOpPolicy {
            can_rename: false,
            rename_reason: Some("Sistem/EFI diski korunuyor"),
            can_format: false,
            format_reason: Some("Sistem/EFI diski korunuyor"),
            can_eject: false,
            eject_reason: Some("Sistem/EFI diski korunuyor"),
        };
    }

    let is_write_locked = drive.volume_is_read_only || drive.ntfs_acl_locked;

    let (can_rename, rename_reason) = if is_write_locked {
        (false, Some("Önce korumayı kapatın"))
    } else {
        (true, None)
    };

    let (can_format, format_reason) = if drive.running_from_this_drive {
        (false, Some("Uygulama bu diskten çalışıyor"))
    } else if is_write_locked {
        (false, Some("Önce korumayı kapatın"))
    } else {
        (true, None)
    };

    let (can_eject, eject_reason) = if drive.running_from_this_drive {
        (false, Some("Uygulama bu diskten çalışıyor"))
    } else {
        (true, None)
    };

    DriveOpPolicy {
        can_rename,
        rename_reason,
        can_format,
        format_reason,
        can_eject,
        eject_reason,
    }
}

pub fn drive_letter_to_shformat_index(letter: char) -> Result<u32, String> {
    let up = letter.to_ascii_uppercase();
    if ('A'..='Z').contains(&up) {
        Ok((up as u32) - ('A' as u32))
    } else {
        Err(format!("Geçersiz sürücü harfi: {letter}"))
    }
}

pub fn max_volume_label_chars(filesystem: &str) -> usize {
    let upper = filesystem.trim().to_ascii_uppercase();
    if upper.starts_with("FAT") || upper == "EXFAT" {
        11
    } else {
        32
    }
}

pub fn validate_volume_label(filesystem: &str, raw_label: &str) -> Result<String, String> {
    let trimmed = raw_label.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("Disk adı kontrol karakteri içeremez.".to_string());
    }

    let upper = filesystem.trim().to_ascii_uppercase();
    let is_fat_family = upper.starts_with("FAT") || upper == "EXFAT";
    let max_len = if is_fat_family { 11 } else { 32 };
    let count = trimmed.chars().count();
    if count > max_len {
        return Err(format!(
            "{} dosya sistemi için disk adı en fazla {} karakter olabilir (girilen: {}).",
            if filesystem.trim().is_empty() {
                "Bu"
            } else {
                filesystem.trim()
            },
            max_len,
            count
        ));
    }

    if is_fat_family {
        const FORBIDDEN: &[char] = &[
            '*', '?', '/', '\\', '|', '.', ',', ';', ':', '+', '=', '[', ']', '<', '>', '"',
        ];
        if let Some(bad) = trimmed.chars().find(|c| FORBIDDEN.contains(c)) {
            return Err(format!(
                "FAT/exFAT disk adında '{bad}' karakteri kullanılamaz."
            ));
        }
    }

    Ok(trimmed.to_string())
}

fn call_shell_execute(verb: &str, file: &str, params: Option<&str>) -> Result<(), String> {
    let dll_w = to_wide_null("shell32.dll");
    let verb_w = to_wide_null(verb);
    let file_w = to_wide_null(file);
    let params_w = params.map(to_wide_null);

    unsafe {
        let hmod = LoadLibraryW(dll_w.as_ptr());
        if hmod == 0 {
            return Err(format!("shell32.dll yüklenemedi (hata: {}).", GetLastError()));
        }
        let Some(proc) = GetProcAddress(hmod, b"ShellExecuteW\0".as_ptr()) else {
            return Err("ShellExecuteW işlevi bulunamadı.".to_string());
        };
        type ShellExecFn = unsafe extern "system" fn(
            HWND,
            *const u16,
            *const u16,
            *const u16,
            *const u16,
            i32,
        ) -> isize;
        let f: ShellExecFn = std::mem::transmute(proc);
        let params_ptr = params_w.as_ref().map_or(null(), |v| v.as_ptr());
        let rc = f(
            0,
            verb_w.as_ptr(),
            file_w.as_ptr(),
            params_ptr,
            null(),
            SW_SHOWNORMAL as i32,
        );
        if rc <= 32 {
            return Err(format!("Windows komutu başlatılamadı (kod: {rc})."));
        }
    }
    Ok(())
}

pub fn open_drive_in_explorer(drive: &DriveInfo) -> Result<(), String> {
    let root = format!("{}:\\", drive.letter);
    call_shell_execute("explore", &root, None)
}

pub fn open_disk_management() -> Result<(), String> {
    call_shell_execute("open", "diskmgmt.msc", None)
}

pub fn open_drive_properties(hwnd: HWND, drive: &DriveInfo) -> Result<(), String> {
    let dll_w = to_wide_null("shell32.dll");
    let root_w = to_wide_null(&format!("{}:\\", drive.letter));
    unsafe {
        let hmod = LoadLibraryW(dll_w.as_ptr());
        if hmod == 0 {
            return Err(format!("shell32.dll yüklenemedi (hata: {}).", GetLastError()));
        }
        let Some(proc) = GetProcAddress(hmod, b"SHObjectProperties\0".as_ptr()) else {
            return Err("SHObjectProperties işlevi bulunamadı.".to_string());
        };
        type ShObjPropsFn =
            unsafe extern "system" fn(HWND, u32, *const u16, *const u16) -> i32;
        let f: ShObjPropsFn = std::mem::transmute(proc);
        let ok = f(hwnd, SHOP_FILEPATH, root_w.as_ptr(), null());
        if ok == 0 {
            return Err(format!(
                "{}:\\ özellikleri açılamadı (Win32 hata: {}).",
                drive.letter,
                GetLastError()
            ));
        }
    }
    Ok(())
}

pub fn rename_drive_volume(drive: &DriveInfo, new_label: &str) -> Result<String, String> {
    let policy = evaluate_drive_op_policy(drive);
    if !policy.can_rename {
        return Err(policy
            .rename_reason
            .unwrap_or("Bu sürücünün adı değiştirilemiyor.")
            .to_string());
    }

    let validated = validate_volume_label(&drive.filesystem, new_label)?;
    let root_w = to_wide_null(&format!("{}:\\", drive.letter));
    let label_w = if validated.is_empty() {
        None
    } else {
        Some(to_wide_null(&validated))
    };

    let ok = unsafe {
        SetVolumeLabelW(
            root_w.as_ptr(),
            label_w.as_ref().map_or(null(), |v| v.as_ptr()),
        )
    };
    if ok == 0 {
        return Err(format!(
            "{}:\\ yeniden adlandırılamadı (Win32 hata: {}). Disk korumalı veya kullanımda olabilir.",
            drive.letter,
            unsafe { GetLastError() }
        ));
    }

    Ok(validated)
}

pub fn open_windows_format_dialog(drive: &DriveInfo) -> Result<FormatOutcome, String> {
    let policy = evaluate_drive_op_policy(drive);
    if !policy.can_format {
        return Err(policy
            .format_reason
            .unwrap_or("Bu sürücü biçimlendirilemiyor.")
            .to_string());
    }

    let drive_idx = drive_letter_to_shformat_index(drive.letter)?;
    let dll_w = to_wide_null("shell32.dll");
    let rc = unsafe {
        let hmod = LoadLibraryW(dll_w.as_ptr());
        if hmod == 0 {
            return Err(format!("shell32.dll yüklenemedi (hata: {}).", GetLastError()));
        }
        let Some(proc) = GetProcAddress(hmod, b"SHFormatDrive\0".as_ptr()) else {
            return Err("SHFormatDrive işlevi bulunamadı.".to_string());
        };
        type ShFormatDriveFn = unsafe extern "system" fn(HWND, u32, u32, u32) -> u32;
        let f: ShFormatDriveFn = std::mem::transmute(proc);
        // Pass 0 as HWND when invoked from worker thread to avoid cross-thread modal deadlock.
        f(0, drive_idx, SHFMT_ID_DEFAULT, 0)
    };

    match rc {
        SHFMT_CANCEL => Ok(FormatOutcome::Cancelled),
        SHFMT_ERROR => Err("Windows biçimlendirme sırasında bir hata oluştu.".to_string()),
        SHFMT_NOFORMAT => Err(
            "Bu sürücü biçimlendirilemiyor (kilitli, salt-okunur veya sistem tarafından kullanılıyor olabilir)."
                .to_string(),
        ),
        _ => Ok(FormatOutcome::Completed),
    }
}

fn send_ioctl_empty(handle: HANDLE, code: u32) -> bool {
    let mut bytes_ret = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            code,
            null(),
            0,
            null_mut(),
            0,
            &mut bytes_ret,
            null_mut(),
        ) != 0
    }
}

pub fn safe_eject_drive(drive: &DriveInfo) -> Result<EjectOutcome, String> {
    let policy = evaluate_drive_op_policy(drive);
    if !policy.can_eject {
        return Err(policy
            .eject_reason
            .unwrap_or("Bu sürücü çıkarılamıyor.")
            .to_string());
    }

    let vol_path_w = to_wide_null(&format!("\\\\.\\{}:", drive.letter));
    let handle = unsafe {
        CreateFileW(
            vol_path_w.as_ptr(),
            GENERIC_READ_ACCESS | GENERIC_WRITE_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            0,
        )
    };

    let mut ejected_cleanly = false;
    if handle != INVALID_HANDLE_VALUE && handle != 0 {
        let _guard = HandleGuard(handle);
        let mut locked = false;
        for _ in 0..3 {
            if send_ioctl_empty(handle, FSCTL_LOCK_VOLUME) {
                locked = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }

        if locked {
            let dismounted = send_ioctl_empty(handle, FSCTL_DISMOUNT_VOLUME);
            if dismounted && drive.is_removable {
                let prevent_removal: u8 = 0;
                let mut bytes_ret = 0u32;
                let _ = unsafe {
                    DeviceIoControl(
                        handle,
                        IOCTL_STORAGE_MEDIA_REMOVAL,
                        &prevent_removal as *const u8 as *const c_void,
                        1,
                        null_mut(),
                        0,
                        &mut bytes_ret,
                        null_mut(),
                    )
                };
                if send_ioctl_empty(handle, IOCTL_STORAGE_EJECT_MEDIA) {
                    ejected_cleanly = true;
                }
            }
        }
    }

    if ejected_cleanly {
        return Ok(EjectOutcome::Ejected);
    }

    call_shell_execute(
        "open",
        "rundll32.exe",
        Some("shell32.dll,Control_RunDLL hotplug.dll"),
    )?;
    Ok(EjectOutcome::OpenedSafelyRemoveUi)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::types::{BootMediaKind, BusKind, DeviceMediaKind, PartitionStyle};

    fn make_test_drive() -> DriveInfo {
        DriveInfo {
            letter: 'E',
            root_path: "E:\\".to_string(),
            volume_path: "\\\\.\\E:".to_string(),
            label: "TECH_USB".to_string(),
            filesystem: "NTFS".to_string(),
            serial_number: 0x1234_5678,
            disk_number: Some(2),
            partition_number: Some(1),
            total_bytes: 32 * 1024 * 1024 * 1024,
            free_bytes: 10 * 1024 * 1024 * 1024,
            bus_kind: BusKind::Usb,
            media_kind: DeviceMediaKind::UsbFlash,
            hardware_model: "SanDisk Test".to_string(),
            incurs_seek_penalty: Some(false),
            is_removable: true,
            is_system_drive: false,
            same_disk_as_system: false,
            is_efi_or_reserved: false,
            partition_style: PartitionStyle::Gpt,
            gpt_attributes: 0,
            gpt_read_only_flag: false,
            disk_read_only_flag: false,
            volume_is_read_only: false,
            boot_media: BootMediaKind::StandardStorage,
            running_from_this_drive: false,
            same_disk_as_running_exe: false,
            has_manifest: false,
            has_autorun_vaccine: false,
            ntfs_acl_locked: false,
            has_drive_pin: false,
            quarantine_count: 0,
            disk_partition_count: 1,
            disk_partitions: Vec::new(),
            is_multiboot_disk: false,
        }
    }

    #[test]
    fn volume_label_validation_enforces_fat_and_ntfs_rules() {
        assert_eq!(validate_volume_label("FAT32", "   ").unwrap(), "");
        assert_eq!(
            validate_volume_label("FAT32", "WIN_SETUP11").unwrap(),
            "WIN_SETUP11"
        );
        assert!(validate_volume_label("FAT32", "TOO_LONG_123").is_err());
        assert!(validate_volume_label("exFAT", "BAD*NAME").is_err());
        assert!(validate_volume_label("FAT32", "A.B").is_err());

        let ntfs_32 = "A".repeat(32);
        assert_eq!(validate_volume_label("NTFS", &ntfs_32).unwrap(), ntfs_32);
        assert!(validate_volume_label("NTFS", &"A".repeat(33)).is_err());
        assert!(validate_volume_label("NTFS", "BAD\nNAME").is_err());
    }

    #[test]
    fn shformat_drive_index_maps_letters_safely() {
        assert_eq!(drive_letter_to_shformat_index('A').unwrap(), 0);
        assert_eq!(drive_letter_to_shformat_index('e').unwrap(), 4);
        assert_eq!(drive_letter_to_shformat_index('Z').unwrap(), 25);
        assert!(drive_letter_to_shformat_index('1').is_err());
        assert!(drive_letter_to_shformat_index('/').is_err());
    }

    #[test]
    fn drive_op_policy_blocks_system_efi_host_and_readonly_drives() {
        let mut d = make_test_drive();
        let p = evaluate_drive_op_policy(&d);
        assert!(p.can_rename && p.can_format && p.can_eject);

        d.volume_is_read_only = true;
        let p = evaluate_drive_op_policy(&d);
        assert!(!p.can_rename && !p.can_format && p.can_eject);

        d.volume_is_read_only = false;
        d.ntfs_acl_locked = true;
        let p = evaluate_drive_op_policy(&d);
        assert!(!p.can_rename && !p.can_format && p.can_eject);

        d.ntfs_acl_locked = false;
        d.running_from_this_drive = true;
        let p = evaluate_drive_op_policy(&d);
        assert!(p.can_rename && !p.can_format && !p.can_eject);

        d.running_from_this_drive = false;
        d.is_system_drive = true;
        let p = evaluate_drive_op_policy(&d);
        assert!(!p.can_rename && !p.can_format && !p.can_eject);

        d.is_system_drive = false;
        d.is_efi_or_reserved = true;
        let p = evaluate_drive_op_policy(&d);
        assert!(!p.can_rename && !p.can_format && !p.can_eject);
    }
}
