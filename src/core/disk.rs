use crate::core::acl;
use crate::core::integrity;
use crate::core::safety::{
    self, can_display_drive, is_protected_gpt_type_guid, toggle_gpt_readonly_bit,
    validate_toggle_allowed, DISK_ATTRIBUTE_READ_ONLY, GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY,
};
use crate::core::types::{
    BootMediaKind, BusKind, DriveInfo, PartitionStyle, ProtectionOpResult,
};
use crate::core::vaccine;
use std::ffi::OsString;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, IOCTL_DISK_GET_DISK_ATTRIBUTES,
    IOCTL_DISK_GET_PARTITION_INFO_EX, IOCTL_DISK_SET_DISK_ATTRIBUTES,
    IOCTL_DISK_SET_PARTITION_INFO_EX, IOCTL_DISK_UPDATE_PROPERTIES,
    IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX, PARTITION_STYLE_GPT,
    PARTITION_STYLE_MBR, PARTITION_STYLE_RAW, PropertyStandardQuery, SET_DISK_ATTRIBUTES,
    SET_PARTITION_INFORMATION_EX, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    StorageDeviceProperty, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::IO::DeviceIoControl;

const GENERIC_READ_ACCESS: u32 = 0x8000_0000;
const GENERIC_WRITE_ACCESS: u32 = 0x4000_0000;
const DRIVE_REMOVABLE_TYPE: u32 = 2;
const DRIVE_FIXED_TYPE: u32 = 3;
const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

/// `IOCTL_VOLUME_SET_GPT_ATTRIBUTES` (CTL_CODE(IOCTL_VOLUME_BASE='V', 13, METHOD_BUFFERED, FILE_ANY_ACCESS))
const IOCTL_VOLUME_SET_GPT_ATTRIBUTES_CODE: u32 = 0x0056_0034;

#[repr(C)]
struct VolumeSetGptAttributesInformation {
    gpt_attributes: u64,
    revert_on_close: u8,
    apply_to_all_connected_volumes: u8,
    reserved_1: u16,
    reserved_2: u32,
}

#[repr(C)]
struct GetDiskAttributesRaw {
    version: u32,
    reserved1: u32,
    attributes: u64,
}

struct SafeHandle(HANDLE);

impl Drop for SafeHandle {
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

fn wide_buf_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end])
        .to_string_lossy()
        .to_string()
}

fn open_device_handle(path: &str, access: u32) -> Result<SafeHandle, String> {
    let w = to_wide_null(path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE || h == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!("Aygıt açılamadı ({path}, Win32 hata: {err})"));
    }
    Ok(SafeHandle(h))
}

fn query_disk_extent(volume_path: &str) -> Option<u32> {
    let handle = open_device_handle(volume_path, 0).ok()?;
    let mut extents: VOLUME_DISK_EXTENTS = unsafe { zeroed() };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            &mut extents as *mut _ as *mut _,
            size_of::<VOLUME_DISK_EXTENTS>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok != 0 && extents.NumberOfDiskExtents >= 1 {
        Some(extents.Extents[0].DiskNumber)
    } else {
        None
    }
}

fn query_bus_and_removable(device_path: &str) -> (BusKind, bool) {
    let Ok(handle) = open_device_handle(device_path, 0) else {
        return (BusKind::Other(0), false);
    };
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0; 1],
    };
    let mut buf = [0u8; 512];
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const _,
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            buf.as_mut_ptr() as *mut _,
            buf.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return (BusKind::Other(0), false);
    }
    let desc = unsafe { &*(buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    let bus_u32 = desc.BusType as u32;
    let bus_kind = match bus_u32 {
        7 => BusKind::Usb,
        12 => BusKind::Sd,
        13 => BusKind::Mmc,
        11 => BusKind::Sata,
        17 => BusKind::Nvme,
        other => BusKind::Other(other),
    };
    let removable = desc.RemovableMedia != 0;
    (bus_kind, removable)
}

fn query_partition_info(volume_path: &str) -> Option<(PartitionStyle, Option<u32>, u64, bool)> {
    let handle = open_device_handle(volume_path, 0).ok()?;
    let mut part: PARTITION_INFORMATION_EX = unsafe { zeroed() };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_DISK_GET_PARTITION_INFO_EX,
            null(),
            0,
            &mut part as *mut _ as *mut _,
            size_of::<PARTITION_INFORMATION_EX>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }

    let part_num = if part.PartitionNumber > 0 {
        Some(part.PartitionNumber)
    } else {
        None
    };

    let style = if part.PartitionStyle == PARTITION_STYLE_GPT {
        PartitionStyle::Gpt
    } else if part.PartitionStyle == PARTITION_STYLE_MBR {
        PartitionStyle::Mbr
    } else if part.PartitionStyle == PARTITION_STYLE_RAW {
        PartitionStyle::Raw
    } else {
        PartitionStyle::Unknown
    };

    if style == PartitionStyle::Gpt {
        let gpt = unsafe { part.Anonymous.Gpt };
        let guid_bytes: [u8; 16] = unsafe { std::mem::transmute(gpt.PartitionType) };
        let is_efi = is_protected_gpt_type_guid(&guid_bytes);
        Some((style, part_num, gpt.Attributes, is_efi))
    } else {
        Some((style, part_num, 0, false))
    }
}

fn query_disk_readonly_attr(disk_num: u32) -> bool {
    let disk_path = format!("\\\\.\\PhysicalDrive{disk_num}");
    let Ok(handle) = open_device_handle(&disk_path, 0) else {
        return false;
    };
    let mut attrs = GetDiskAttributesRaw {
        version: size_of::<GetDiskAttributesRaw>() as u32,
        reserved1: 0,
        attributes: 0,
    };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_DISK_GET_DISK_ATTRIBUTES,
            null(),
            0,
            &mut attrs as *mut _ as *mut _,
            size_of::<GetDiskAttributesRaw>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    ok != 0 && (attrs.attributes & DISK_ATTRIBUTE_READ_ONLY) != 0
}

fn detect_system_drive_and_disk() -> (char, Option<u32>) {
    let mut win_dir = [0u16; 260];
    let len = unsafe { GetSystemWindowsDirectoryW(win_dir.as_mut_ptr(), win_dir.len() as u32) };
    let sys_letter = if len > 0 {
        wide_buf_to_string(&win_dir[..len as usize])
            .chars()
            .next()
            .map(|c| c.to_ascii_uppercase())
            .unwrap_or('C')
    } else {
        'C'
    };
    let sys_vol = format!("\\\\.\\{sys_letter}:");
    let sys_disk = query_disk_extent(&sys_vol);
    (sys_letter, sys_disk)
}

fn detect_boot_media(root_path: &str, label: &str, is_efi_or_reserved: bool) -> BootMediaKind {
    if is_efi_or_reserved || label.eq_ignore_ascii_case("VTOYEFI") {
        return BootMediaKind::EfiBootPartition;
    }
    let root = Path::new(root_path);
    if root.join("ventoy").is_dir() {
        return BootMediaKind::VentoyMultiboot;
    }
    let has_sources_wim = root.join("sources").join("boot.wim").is_file()
        || root.join("sources").join("install.wim").is_file()
        || root.join("sources").join("install.esd").is_file()
        || root.join("sources").join("install.swm").is_file();
    let has_bootmgr = root.join("bootmgr").is_file()
        || root.join("bootmgr.efi").is_file()
        || root.join("EFI").join("BOOT").is_dir();
    if has_sources_wim && has_bootmgr {
        return BootMediaKind::WindowsSetupUsb;
    }
    BootMediaKind::StandardStorage
}

fn current_exe_drive_letter() -> Option<char> {
    let exe = std::env::current_exe().ok()?;
    let s = exe.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

pub fn enumerate_usb_drives() -> Vec<DriveInfo> {
    let (sys_letter, sys_disk) = detect_system_drive_and_disk();
    let self_letter = current_exe_drive_letter();
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();

    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root_path = format!("{letter}:\\");
        let root_w = to_wide_null(&root_path);
        let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        if drive_type != DRIVE_REMOVABLE_TYPE && drive_type != DRIVE_FIXED_TYPE {
            continue;
        }

        let volume_path = format!("\\\\.\\{letter}:");
        let mut vol_name = [0u16; 260];
        let mut fs_name = [0u16; 64];
        let mut serial: u32 = 0;
        let mut max_comp: u32 = 0;
        let mut fs_flags: u32 = 0;
        let vol_ok = unsafe {
            GetVolumeInformationW(
                root_w.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                &mut serial,
                &mut max_comp,
                &mut fs_flags,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if vol_ok == 0 {
            continue;
        }

        let label = {
            let s = wide_buf_to_string(&vol_name);
            if s.trim().is_empty() {
                "İsimsiz Disk".to_string()
            } else {
                s
            }
        };
        let filesystem = wide_buf_to_string(&fs_name);
        let volume_is_read_only = (fs_flags & FILE_READ_ONLY_VOLUME) != 0;

        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        unsafe {
            GetDiskFreeSpaceExW(
                root_w.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            );
        }

        let disk_number = query_disk_extent(&volume_path);
        let (bus_kind, dev_removable) = if let Some(dnum) = disk_number {
            query_bus_and_removable(&format!("\\\\.\\PhysicalDrive{dnum}"))
        } else {
            query_bus_and_removable(&volume_path)
        };
        let is_removable = drive_type == DRIVE_REMOVABLE_TYPE || dev_removable;

        let is_system_drive = letter == sys_letter;
        let same_disk_as_system = match (disk_number, sys_disk) {
            (Some(d), Some(sd)) => d == sd,
            _ => false,
        };

        let (partition_style, partition_number, gpt_attributes, is_efi_or_reserved) =
            query_partition_info(&volume_path).unwrap_or((PartitionStyle::Unknown, None, 0, false));
        let gpt_read_only_flag = (gpt_attributes & GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY) != 0;
        let disk_read_only_flag = disk_number.map(query_disk_readonly_attr).unwrap_or(false);

        let boot_media = detect_boot_media(&root_path, &label, is_efi_or_reserved);
        let running_from_this_drive = self_letter == Some(letter);
        let has_autorun_vaccine = vaccine::has_autorun_vaccine(&root_path);

        let mut info = DriveInfo {
            letter,
            root_path,
            volume_path,
            label,
            filesystem,
            serial_number: serial,
            disk_number,
            partition_number,
            total_bytes,
            free_bytes: total_free,
            bus_kind,
            is_removable,
            is_system_drive,
            same_disk_as_system,
            is_efi_or_reserved: is_efi_or_reserved || boot_media == BootMediaKind::EfiBootPartition,
            partition_style,
            gpt_attributes,
            gpt_read_only_flag,
            disk_read_only_flag,
            volume_is_read_only,
            boot_media,
            running_from_this_drive,
            has_manifest: false,
            has_autorun_vaccine,
            ntfs_acl_locked: false,
        };
        info.has_manifest = integrity::has_saved_manifest(&info);

        if can_display_drive(&info) {
            drives.push(info);
        }
    }

    drives
}

fn update_disk_properties(disk_num: u32) {
    let disk_path = format!("\\\\.\\PhysicalDrive{disk_num}");
    if let Ok(handle) = open_device_handle(&disk_path, GENERIC_READ_ACCESS | GENERIC_WRITE_ACCESS) {
        let mut returned: u32 = 0;
        unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_DISK_UPDATE_PROPERTIES,
                null(),
                0,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            );
        }
    }
}

fn try_lock_and_dismount(volume_path: &str) -> bool {
    let Ok(handle) = open_device_handle(volume_path, GENERIC_READ_ACCESS | GENERIC_WRITE_ACCESS)
    else {
        return false;
    };
    let mut returned: u32 = 0;
    let locked = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_LOCK_VOLUME,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if locked == 0 {
        return false;
    }
    let dismounted = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_DISMOUNT_VOLUME,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    dismounted != 0
}

fn set_gpt_readonly_attribute(drive: &DriveInfo, enable: bool) -> Result<(), String> {
    let handle = open_device_handle(
        &drive.volume_path,
        GENERIC_READ_ACCESS | GENERIC_WRITE_ACCESS,
    )?;

    let mut part: PARTITION_INFORMATION_EX = unsafe { zeroed() };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_DISK_GET_PARTITION_INFO_EX,
            null(),
            0,
            &mut part as *mut _ as *mut _,
            size_of::<PARTITION_INFORMATION_EX>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 || part.PartitionStyle != PARTITION_STYLE_GPT {
        return Err("GPT bölüm bilgisi okunamadı".to_string());
    }

    let current_gpt = unsafe { part.Anonymous.Gpt };
    let new_attrs = toggle_gpt_readonly_bit(current_gpt.Attributes, enable);

    // Primary path: documented volume GPT attribute IOCTL
    let mut vol_gpt = VolumeSetGptAttributesInformation {
        gpt_attributes: new_attrs,
        revert_on_close: 0,
        apply_to_all_connected_volumes: 1,
        reserved_1: 0,
        reserved_2: 0,
    };
    let vol_ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_VOLUME_SET_GPT_ATTRIBUTES_CODE,
            &mut vol_gpt as *mut _ as *const _,
            size_of::<VolumeSetGptAttributesInformation>() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };

    if vol_ok == 0 {
        let mut set_part: SET_PARTITION_INFORMATION_EX = unsafe { zeroed() };
        set_part.PartitionStyle = PARTITION_STYLE_GPT;
        set_part.Anonymous.Gpt.PartitionType = current_gpt.PartitionType;
        set_part.Anonymous.Gpt.PartitionId = current_gpt.PartitionId;
        set_part.Anonymous.Gpt.Attributes = new_attrs;
        set_part.Anonymous.Gpt.Name = current_gpt.Name;

        let part_ok = unsafe {
            DeviceIoControl(
                handle.0,
                IOCTL_DISK_SET_PARTITION_INFO_EX,
                &set_part as *const _ as *const _,
                size_of::<SET_PARTITION_INFORMATION_EX>() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        if part_ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "GPT salt-okunur bayrağı yazılamadı (Win32 hata: {err})"
            ));
        }
    }

    Ok(())
}

fn set_mbr_disk_readonly_attribute(disk_num: u32, enable: bool) -> Result<(), String> {
    let disk_path = format!("\\\\.\\PhysicalDrive{disk_num}");
    let handle = open_device_handle(&disk_path, GENERIC_READ_ACCESS | GENERIC_WRITE_ACCESS)?;
    let set_attrs = SET_DISK_ATTRIBUTES {
        Version: size_of::<SET_DISK_ATTRIBUTES>() as u32,
        Persist: 1,
        Reserved1: [0; 3],
        Attributes: if enable { DISK_ATTRIBUTE_READ_ONLY } else { 0 },
        AttributesMask: DISK_ATTRIBUTE_READ_ONLY,
        Reserved2: [0; 4],
    };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_DISK_SET_DISK_ATTRIBUTES,
            &set_attrs as *const _ as *const _,
            size_of::<SET_DISK_ATTRIBUTES>() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "MBR disk salt-okunur özniteliği ayarlanamadı (Win32 hata: {err})"
        ));
    }
    Ok(())
}

fn query_volume_is_read_only_now(root_path: &str) -> bool {
    let root_w = to_wide_null(root_path);
    let mut fs_flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            root_w.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut fs_flags,
            null_mut(),
            0,
        )
    };
    ok != 0 && (fs_flags & FILE_READ_ONLY_VOLUME) != 0
}

pub fn set_drive_protection(
    drive: &DriveInfo,
    enable: bool,
    apply_ntfs_acl: bool,
) -> Result<ProtectionOpResult, String> {
    validate_toggle_allowed(drive)?;

    let is_ntfs = drive.filesystem.eq_ignore_ascii_case("NTFS");
    let mut ntfs_acl_applied = false;

    if enable {
        if apply_ntfs_acl && is_ntfs && !drive.volume_is_read_only {
            acl::lock_ntfs_volume(&drive.root_path)?;
            ntfs_acl_applied = true;
        }

        match drive.partition_style {
            PartitionStyle::Gpt => {
                set_gpt_readonly_attribute(drive, true)?;
                if let Some(dnum) = drive.disk_number {
                    update_disk_properties(dnum);
                }
                if !drive.running_from_this_drive {
                    let _ = try_lock_and_dismount(&drive.volume_path);
                }
            }
            PartitionStyle::Mbr => {
                let dnum = drive.disk_number.ok_or_else(|| {
                    "Fiziksel disk numarası alınamadı; MBR koruma uygulanamadı.".to_string()
                })?;
                set_mbr_disk_readonly_attribute(dnum, true)?;
                update_disk_properties(dnum);
                if !drive.running_from_this_drive {
                    let _ = try_lock_and_dismount(&drive.volume_path);
                }
            }
            _ => {
                return Err("Desteklenmeyen bölüm stili".to_string());
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(180));
        let now_ro = query_volume_is_read_only_now(&drive.root_path);
        let gpt_portable = drive.partition_style == PartitionStyle::Gpt;

        let detail_message = if now_ro {
            if gpt_portable {
                format!(
                    "{}:\\ korumaya alındı. GPT salt-okunur kilidi ANINDA aktif (Windows Defender ve virüsler dosya silemez/yazamıyor).",
                    drive.letter
                )
            } else {
                format!(
                    "{}:\\ MBR salt-okunur kilidi ANINDA aktif. Not: MBR kilidi yerel bilgisayarda geçerlidir; taşınabilir mutlak koruma için GPT önerilir.",
                    drive.letter
                )
            }
        } else {
            format!(
                "{}:\\ koruma bayrağı diske yazıldı. Açık dosya tutucular (veya programın USB içinden çalışması) nedeniyle tam salt-okunur bağlama için diski çıkarıp takın.",
                drive.letter
            )
        };

        Ok(ProtectionOpResult {
            enabled: true,
            active_immediately: now_ro,
            pending_remount: !now_ro,
            gpt_portable,
            ntfs_acl_applied,
            detail_message,
        })
    } else {
        match drive.partition_style {
            PartitionStyle::Gpt => {
                set_gpt_readonly_attribute(drive, false)?;
                if let Some(dnum) = drive.disk_number {
                    update_disk_properties(dnum);
                }
                if !drive.running_from_this_drive {
                    let _ = try_lock_and_dismount(&drive.volume_path);
                }
            }
            PartitionStyle::Mbr => {
                let dnum = drive.disk_number.ok_or_else(|| {
                    "Fiziksel disk numarası alınamadı; MBR kilidi açılamadı.".to_string()
                })?;
                set_mbr_disk_readonly_attribute(dnum, false)?;
                update_disk_properties(dnum);
                if !drive.running_from_this_drive {
                    let _ = try_lock_and_dismount(&drive.volume_path);
                }
            }
            _ => {}
        }

        std::thread::sleep(std::time::Duration::from_millis(180));
        let now_ro = query_volume_is_read_only_now(&drive.root_path);

        if !now_ro && is_ntfs {
            let _ = acl::unlock_ntfs_volume(&drive.root_path);
        }

        let detail_message = if !now_ro {
            format!(
                "{}:\\ Bakım Moduna alındı (Yazılabilir). Artık program ekleyip silebilir veya Defender taraması yapabilirsiniz.",
                drive.letter
            )
        } else {
            format!(
                "{}:\\ koruma bayrağı kaldırıldı ancak açık tutucular nedeniyle hacim hâlâ salt-okunur görünüyor; diski çıkarıp takın.",
                drive.letter
            )
        };

        Ok(ProtectionOpResult {
            enabled: false,
            active_immediately: !now_ro,
            pending_remount: now_ro,
            gpt_portable: drive.partition_style == PartitionStyle::Gpt,
            ntfs_acl_applied: false,
            detail_message,
        })
    }
}

#[allow(dead_code)]
pub fn force_check_safety_module_linked() -> u64 {
    safety::GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY
}
