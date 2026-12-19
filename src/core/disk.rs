use crate::core::acl;
use crate::core::integrity;
use crate::core::pin::{self, PinRecord};
use crate::core::safety::{
    self, can_display_drive, classify_device_media_kind, collect_sibling_lockable_drives,
    filter_drives_for_execution_scope, is_boot_helper_partition, is_protected_gpt_type_guid,
    toggle_gpt_readonly_bit, validate_toggle_allowed, DISK_ATTRIBUTE_READ_ONLY,
    GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY,
};
use crate::core::types::{
    BootMediaKind, BusKind, DriveInfo, DriveScanResult, ExecutionScope, PartitionStyle,
    PhysicalPartitionSummary, ProtectionOpResult,
};
use crate::core::vaccine;
use std::collections::{HashMap, HashSet};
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
    DEVICE_SEEK_PENALTY_DESCRIPTOR, DRIVE_LAYOUT_INFORMATION_EX, FSCTL_DISMOUNT_VOLUME,
    FSCTL_LOCK_VOLUME, IOCTL_DISK_GET_DISK_ATTRIBUTES, IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
    IOCTL_DISK_GET_PARTITION_INFO_EX, IOCTL_DISK_SET_DISK_ATTRIBUTES,
    IOCTL_DISK_SET_PARTITION_INFO_EX, IOCTL_DISK_UPDATE_PROPERTIES,
    IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX, PARTITION_STYLE_GPT,
    PARTITION_STYLE_MBR, PARTITION_STYLE_RAW, PropertyStandardQuery, SET_DISK_ATTRIBUTES,
    SET_PARTITION_INFORMATION_EX, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    StorageDeviceProperty, StorageDeviceSeekPenaltyProperty, VOLUME_DISK_EXTENTS,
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

fn extract_cstr_at(buf: &[u8], limit: usize, offset: u32) -> String {
    let start = offset as usize;
    if offset == 0 || start >= limit || start >= buf.len() {
        return String::new();
    }
    let slice = &buf[start..limit.min(buf.len())];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn query_storage_device_info(device_path: &str) -> (BusKind, bool, String) {
    let Ok(handle) = open_device_handle(device_path, 0) else {
        return (BusKind::Other(0), false, String::new());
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
        return (BusKind::Other(0), false, String::new());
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
    let limit = (returned as usize).min(buf.len());
    let vendor = extract_cstr_at(&buf, limit, desc.VendorIdOffset);
    let product = extract_cstr_at(&buf, limit, desc.ProductIdOffset);
    let model = match (vendor.is_empty(), product.is_empty()) {
        (true, true) => String::new(),
        (false, true) => vendor,
        (true, false) => product,
        (false, false) => {
            if product.to_ascii_lowercase().starts_with(&vendor.to_ascii_lowercase()) {
                product
            } else {
                format!("{vendor} {product}")
            }
        }
    };
    (bus_kind, removable, model)
}

fn query_seek_penalty(device_path: &str) -> Option<bool> {
    let handle = open_device_handle(device_path, 0).ok()?;
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0; 1],
    };
    let mut desc: DEVICE_SEEK_PENALTY_DESCRIPTOR = unsafe { zeroed() };
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const _,
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            &mut desc as *mut _ as *mut _,
            size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok != 0 && (returned as usize) >= size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() {
        Some(desc.IncursSeekPenalty != 0)
    } else {
        None
    }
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

fn query_physical_disk_layout(disk_num: u32) -> Vec<(u32, u64, bool, bool)> {
    let disk_path = format!("\\\\.\\PhysicalDrive{disk_num}");
    let Ok(handle) = open_device_handle(&disk_path, 0) else {
        return Vec::new();
    };
    let mut aligned_buf = vec![0u64; 1024]; // 8192 bytes, 8-byte aligned
    let buf_bytes = aligned_buf.len() * size_of::<u64>();
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
            null(),
            0,
            aligned_buf.as_mut_ptr() as *mut _,
            buf_bytes as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 || (returned as usize) < size_of::<DRIVE_LAYOUT_INFORMATION_EX>() {
        return Vec::new();
    }

    let layout = unsafe { &*(aligned_buf.as_ptr() as *const DRIVE_LAYOUT_INFORMATION_EX) };
    let header_to_entry =
        (layout.PartitionEntry.as_ptr() as usize).saturating_sub(aligned_buf.as_ptr() as usize);
    let max_entries_in_buf = (returned as usize).saturating_sub(header_to_entry)
        / size_of::<PARTITION_INFORMATION_EX>();
    let count = (layout.PartitionCount as usize).min(max_entries_in_buf);

    let mut out = Vec::new();
    for idx in 0..count {
        let entry = unsafe { &*layout.PartitionEntry.as_ptr().add(idx) };
        if entry.PartitionLength <= 0 || entry.PartitionNumber == 0 {
            continue;
        }
        if entry.PartitionStyle == PARTITION_STYLE_MBR {
            let mbr = unsafe { entry.Anonymous.Mbr };
            if mbr.PartitionType == 0 {
                continue;
            }
            out.push((
                entry.PartitionNumber,
                entry.PartitionLength as u64,
                false,
                false,
            ));
        } else if entry.PartitionStyle == PARTITION_STYLE_GPT {
            let gpt = unsafe { entry.Anonymous.Gpt };
            let guid_bytes: [u8; 16] = unsafe { std::mem::transmute(gpt.PartitionType) };
            if guid_bytes == [0u8; 16] {
                continue;
            }
            let is_efi = is_protected_gpt_type_guid(&guid_bytes);
            let gpt_ro = (gpt.Attributes & GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY) != 0;
            out.push((
                entry.PartitionNumber,
                entry.PartitionLength as u64,
                is_efi,
                gpt_ro,
            ));
        }
    }
    out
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

fn detect_boot_media(root_path: &str, is_efi_or_helper: bool) -> BootMediaKind {
    if is_efi_or_helper {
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
    let has_multiboot_dirs = root.join("boot").join("grub").is_dir()
        || root.join("grub").is_dir()
        || root.join("SSTR").is_dir()
        || root.join("_ISO").is_dir()
        || root.join("AIO").is_dir()
        || root.join("HBCD").is_dir()
        || root.join("Multiboot").is_dir();
    if has_multiboot_dirs {
        return BootMediaKind::MultibootDualPartition;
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
    enumerate_drives_with_scope().drives
}

pub fn enumerate_drives_with_scope() -> DriveScanResult {
    let (sys_letter, sys_disk) = detect_system_drive_and_disk();
    let self_letter = current_exe_drive_letter();
    let self_disk = self_letter.and_then(|l| query_disk_extent(&format!("\\\\.\\{l}:")));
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
        let prop_target = if let Some(dnum) = disk_number {
            format!("\\\\.\\PhysicalDrive{dnum}")
        } else {
            volume_path.clone()
        };
        let (bus_kind, dev_removable, hardware_model) = query_storage_device_info(&prop_target);
        let incurs_seek_penalty = query_seek_penalty(&prop_target);
        let is_removable = drive_type == DRIVE_REMOVABLE_TYPE || dev_removable;
        let media_kind = classify_device_media_kind(
            bus_kind,
            is_removable,
            incurs_seek_penalty,
            &hardware_model,
            total_bytes,
        );

        let is_system_drive = letter == sys_letter;
        let same_disk_as_system = match (disk_number, sys_disk) {
            (Some(d), Some(sd)) => d == sd,
            _ => false,
        };

        let (partition_style, partition_number, gpt_attributes, is_efi_guid) =
            query_partition_info(&volume_path).unwrap_or((PartitionStyle::Unknown, None, 0, false));
        let gpt_read_only_flag = (gpt_attributes & GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY) != 0;
        let disk_read_only_flag = disk_number.map(query_disk_readonly_attr).unwrap_or(false);

        let is_efi_or_helper =
            is_boot_helper_partition(is_efi_guid, &label, &filesystem, total_bytes);
        let boot_media = detect_boot_media(&root_path, is_efi_or_helper);
        let running_from_this_drive = self_letter == Some(letter);
        let same_disk_as_running_exe = match (disk_number, self_disk) {
            (Some(d), Some(sd)) => d == sd,
            _ => false,
        };
        let has_autorun_vaccine = vaccine::has_autorun_vaccine(&root_path);
        let has_drive_pin = pin::drive_pin_exists(&root_path);
        let quarantine_count = vaccine::list_quarantined_items(&root_path).len();
        let ntfs_acl_locked = filesystem.eq_ignore_ascii_case("NTFS")
            && acl::is_ntfs_volume_acl_locked(&root_path);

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
            media_kind,
            hardware_model,
            incurs_seek_penalty,
            is_removable,
            is_system_drive,
            same_disk_as_system,
            is_efi_or_reserved: is_efi_or_helper,
            partition_style,
            gpt_attributes,
            gpt_read_only_flag,
            disk_read_only_flag,
            volume_is_read_only,
            boot_media,
            running_from_this_drive,
            same_disk_as_running_exe,
            has_manifest: false,
            has_autorun_vaccine,
            ntfs_acl_locked,
            has_drive_pin,
            quarantine_count,
            disk_partition_count: 1,
            disk_partitions: Vec::new(),
            is_multiboot_disk: false,
        };
        info.has_manifest = integrity::has_saved_manifest(&info);

        if can_display_drive(&info) {
            drives.push(info);
        }
    }

    // Build full physical partition maps per USB/HDD disk for multiboot (FAT32 + NTFS) awareness.
    let mut disk_layouts: HashMap<u32, Vec<(u32, u64, bool, bool)>> = HashMap::new();
    for d in &drives {
        if let Some(dnum) = d.disk_number {
            disk_layouts
                .entry(dnum)
                .or_insert_with(|| query_physical_disk_layout(dnum));
        }
    }

    let mut mounted_by_disk: HashMap<u32, Vec<(Option<u32>, char, String, String, u64, bool, bool)>> =
        HashMap::new();
    for d in &drives {
        if let Some(dnum) = d.disk_number {
            mounted_by_disk.entry(dnum).or_default().push((
                d.partition_number,
                d.letter,
                d.label.clone(),
                d.filesystem.clone(),
                d.total_bytes,
                d.is_efi_or_reserved,
                d.gpt_read_only_flag,
            ));
        }
    }

    for d in &mut drives {
        let Some(dnum) = d.disk_number else {
            continue;
        };
        let mounted = mounted_by_disk.get(&dnum);
        let raw_layout = disk_layouts.get(&dnum);
        let mut summaries = Vec::new();

        if let Some(layout) = raw_layout {
            if !layout.is_empty() {
                for &(pnum, size_bytes, is_efi_guid, gpt_ro) in layout {
                    let matched = mounted.and_then(|m| {
                        m.iter().find(|item| item.0 == Some(pnum))
                    });
                    if let Some((_, letter, lbl, fs_name, _, is_helper, _)) = matched {
                        summaries.push(PhysicalPartitionSummary {
                            partition_number: pnum,
                            drive_letter: Some(*letter),
                            label: Some(lbl.clone()),
                            filesystem: Some(fs_name.clone()),
                            size_bytes,
                            is_efi_or_boot_helper: *is_helper || is_efi_guid,
                            gpt_read_only: gpt_ro,
                        });
                    } else {
                        summaries.push(PhysicalPartitionSummary {
                            partition_number: pnum,
                            drive_letter: None,
                            label: if is_efi_guid {
                                Some("EFI/Sistem".to_string())
                            } else {
                                None
                            },
                            filesystem: None,
                            size_bytes,
                            is_efi_or_boot_helper: is_efi_guid,
                            gpt_read_only: gpt_ro,
                        });
                    }
                }
            }
        }

        if summaries.is_empty() {
            if let Some(m) = mounted {
                for (idx, (pnum, letter, lbl, fs_name, sz, is_helper, gpt_ro)) in m.iter().enumerate() {
                    summaries.push(PhysicalPartitionSummary {
                        partition_number: pnum.unwrap_or((idx + 1) as u32),
                        drive_letter: Some(*letter),
                        label: Some(lbl.clone()),
                        filesystem: Some(fs_name.clone()),
                        size_bytes: *sz,
                        is_efi_or_boot_helper: *is_helper,
                        gpt_read_only: *gpt_ro,
                    });
                }
            }
        }

        let part_count = summaries.len().max(mounted.map(|m| m.len()).unwrap_or(1));
        let distinct_fs: HashSet<String> = mounted
            .map(|m| {
                m.iter()
                    .map(|x| x.3.to_ascii_uppercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let has_helper = summaries.iter().any(|p| p.is_efi_or_boot_helper);

        d.disk_partition_count = part_count;
        d.disk_partitions = summaries;
        d.is_multiboot_disk = part_count >= 2
            || matches!(
                d.boot_media,
                BootMediaKind::VentoyMultiboot | BootMediaKind::MultibootDualPartition
            );
        if part_count >= 2
            && d.boot_media == BootMediaKind::StandardStorage
            && (distinct_fs.len() >= 2 || has_helper)
        {
            d.boot_media = BootMediaKind::MultibootDualPartition;
        }
    }

    let host_drive_found = drives
        .iter()
        .any(|d| d.running_from_this_drive || d.same_disk_as_running_exe);
    let running_from_external_drive =
        self_letter.map(|sl| sl != sys_letter).unwrap_or(false) && host_drive_found;

    let mut drives = filter_drives_for_execution_scope(drives, running_from_external_drive);

    drives.sort_by_key(|d| {
        (
            !d.same_disk_as_running_exe && !d.running_from_this_drive,
            !d.running_from_this_drive,
            d.disk_number.unwrap_or(u32::MAX),
            d.partition_number.unwrap_or(u32::MAX),
            d.letter,
        )
    });

    let scope = if running_from_external_drive {
        ExecutionScope::ScopedToHostDisk {
            drive_letter: self_letter.unwrap_or('?'),
        }
    } else {
        ExecutionScope::SystemPcAllDrives
    };

    DriveScanResult { scope, drives }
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
    pin_to_stamp: Option<&PinRecord>,
) -> Result<ProtectionOpResult, String> {
    validate_toggle_allowed(drive)?;

    let is_ntfs = drive.filesystem.eq_ignore_ascii_case("NTFS");
    let mut ntfs_acl_applied = false;
    let mut portable_pin_stamped = false;

    if enable {
        if let Some(pin_rec) = pin_to_stamp {
            if !drive.volume_is_read_only {
                pin::write_drive_pin(&drive.root_path, pin_rec)?;
                portable_pin_stamped = true;
            } else if pin::drive_pin_exists(&drive.root_path) {
                portable_pin_stamped = true;
            }
        }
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

        let pin_note = if portable_pin_stamped {
            " Taşınabilir PIN diske gömüldü (başka PC'de de PIN ister)."
        } else {
            ""
        };
        let detail_message = if now_ro {
            if gpt_portable {
                format!(
                    "{}:\\ korumaya alındı. GPT salt-okunur kilidi ANINDA aktif (Windows Defender ve virüsler dosya silemez/yazamıyor).{pin_note}",
                    drive.letter
                )
            } else {
                format!(
                    "{}:\\ MBR salt-okunur kilidi ANINDA aktif. Not: MBR kilidi yerel bilgisayarda geçerlidir; taşınabilir mutlak koruma için GPT önerilir.{pin_note}",
                    drive.letter
                )
            }
        } else {
            format!(
                "{}:\\ koruma bayrağı diske yazıldı. Açık dosya tutucular (veya programın USB içinden çalışması) nedeniyle tam salt-okunur bağlama için diski çıkarıp takın.{pin_note}",
                drive.letter
            )
        };

        Ok(ProtectionOpResult {
            enabled: true,
            active_immediately: now_ro,
            pending_remount: !now_ro,
            gpt_portable,
            ntfs_acl_applied,
            portable_pin_stamped,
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

        // Always try to remove our NTFS DENY lock when present, even if the volume still
        // reports read-only (e.g. app running from this USB under WinPE / Sergei Strelec).
        let mut acl_err: Option<String> = None;
        if is_ntfs && acl::is_ntfs_volume_acl_locked(&drive.root_path) {
            if let Err(e) = acl::unlock_ntfs_volume(&drive.root_path) {
                acl_err = Some(e);
            }
        }
        let acl_still_locked = is_ntfs && acl::is_ntfs_volume_acl_locked(&drive.root_path);

        if !now_ro && acl_still_locked {
            return Err(format!(
                "{}:\\ salt-okunur bayrağı kaldırıldı ancak NTFS izin kilidi (Everyone yazma engeli) kaldırılamadı: {}. Programı yönetici olarak çalıştırıp tekrar deneyin.",
                drive.letter,
                acl_err.unwrap_or_else(|| "bilinmeyen hata".to_string())
            ));
        }

        let detail_message = if !now_ro {
            format!(
                "{}:\\ Bakım Moduna alındı (Yazılabilir). Artık program ekleyip silebilir veya Defender taraması yapabilirsiniz.",
                drive.letter
            )
        } else if acl_still_locked {
            format!(
                "{}:\\ koruma bayrağı kaldırıldı ancak hacim hâlâ salt-okunur bağlı olduğu için NTFS izin kilidi kaldırılamadı. Diski çıkarıp takın ve 'Korumayı durdur'u tekrar çalıştırın.",
                drive.letter
            )
        } else {
            format!(
                "{}:\\ koruma bayrağı kaldırıldı ancak açık tutucular nedeniyle hacim hâlâ salt-okunur görünüyor; diski çıkarıp takın.",
                drive.letter
            )
        };

        let fully_open = !now_ro && !acl_still_locked;
        Ok(ProtectionOpResult {
            enabled: false,
            active_immediately: fully_open,
            pending_remount: !fully_open,
            gpt_portable: drive.partition_style == PartitionStyle::Gpt,
            ntfs_acl_applied: false,
            portable_pin_stamped: false,
            detail_message,
        })
    }
}

pub fn set_whole_disk_protection(
    all_drives: &[DriveInfo],
    target: &DriveInfo,
    enable: bool,
    apply_ntfs_acl: bool,
    pin_to_stamp: Option<&PinRecord>,
) -> Result<ProtectionOpResult, String> {
    let siblings = collect_sibling_lockable_drives(all_drives, target);
    if siblings.is_empty() {
        validate_toggle_allowed(target)?;
        return set_drive_protection(target, enable, apply_ntfs_acl, pin_to_stamp);
    }
    if siblings.len() == 1 {
        return set_drive_protection(&siblings[0], enable, apply_ntfs_acl, pin_to_stamp);
    }

    let mut ntfs_acl_applied = false;
    let mut portable_pin_stamped = false;
    let is_gpt = target.partition_style == PartitionStyle::Gpt;

    if enable {
        if let Some(pin_rec) = pin_to_stamp {
            for s in &siblings {
                if !s.volume_is_read_only {
                    pin::write_drive_pin(&s.root_path, pin_rec)?;
                    portable_pin_stamped = true;
                } else if pin::drive_pin_exists(&s.root_path) {
                    portable_pin_stamped = true;
                }
            }
        }
        for s in &siblings {
            if apply_ntfs_acl
                && s.filesystem.eq_ignore_ascii_case("NTFS")
                && !s.volume_is_read_only
            {
                acl::lock_ntfs_volume(&s.root_path)?;
                ntfs_acl_applied = true;
            }
        }

        if is_gpt {
            for s in &siblings {
                set_gpt_readonly_attribute(s, true)?;
            }
            if let Some(dnum) = target.disk_number {
                update_disk_properties(dnum);
            }
        } else {
            let dnum = target.disk_number.ok_or_else(|| {
                "Fiziksel disk numarası alınamadı; MBR koruma uygulanamadı.".to_string()
            })?;
            set_mbr_disk_readonly_attribute(dnum, true)?;
            update_disk_properties(dnum);
        }

        for s in &siblings {
            if !s.running_from_this_drive {
                let _ = try_lock_and_dismount(&s.volume_path);
            }
        }
    } else {
        if is_gpt {
            for s in &siblings {
                set_gpt_readonly_attribute(s, false)?;
            }
            if let Some(dnum) = target.disk_number {
                update_disk_properties(dnum);
            }
        } else {
            let dnum = target.disk_number.ok_or_else(|| {
                "Fiziksel disk numarası alınamadı; MBR kilidi açılamadı.".to_string()
            })?;
            set_mbr_disk_readonly_attribute(dnum, false)?;
            update_disk_properties(dnum);
        }

        for s in &siblings {
            if !s.running_from_this_drive {
                let _ = try_lock_and_dismount(&s.volume_path);
            }
        }
    }

    std::thread::sleep(std::time::Duration::from_millis(200));

    let mut verified_count = 0usize;
    let mut part_labels = Vec::with_capacity(siblings.len());
    let mut acl_failures = Vec::new();
    for s in &siblings {
        let now_ro = query_volume_is_read_only_now(&s.root_path);
        let is_ntfs_s = s.filesystem.eq_ignore_ascii_case("NTFS");
        let mut acl_locked_after = false;
        let mut acl_err: Option<String> = None;
        if !enable && is_ntfs_s && acl::is_ntfs_volume_acl_locked(&s.root_path) {
            if let Err(e) = acl::unlock_ntfs_volume(&s.root_path) {
                acl_err = Some(e);
            }
            acl_locked_after = acl::is_ntfs_volume_acl_locked(&s.root_path);
        }
        if !enable && !now_ro && acl_locked_after {
            acl_failures.push(format!(
                "{}:\\ ({})",
                s.letter,
                acl_err.unwrap_or_else(|| "bilinmeyen hata".to_string())
            ));
        }
        if (enable && now_ro) || (!enable && !now_ro && !acl_locked_after) {
            verified_count += 1;
        }
        part_labels.push(format!("{}:\\ ({})", s.letter, s.filesystem));
    }

    if !acl_failures.is_empty() {
        return Err(format!(
            "Salt-okunur bayrağı kaldırıldı ancak NTFS izin kilidi (Everyone yazma engeli) açılamadı: {}. Programı yönetici olarak çalıştırıp tekrar deneyin.",
            acl_failures.join(", ")
        ));
    }

    let pin_note = if portable_pin_stamped {
        " Taşınabilir PIN bölümlere gömüldü (tüm PC'lerde sorulur)."
    } else {
        ""
    };
    let all_active = verified_count == siblings.len();
    let joined_parts = part_labels.join(" + ");
    let detail_message = if enable {
        if all_active {
            if is_gpt {
                format!(
                    "Multiboot tüm disk korundu ({joined_parts}). GPT salt-okunur kilidi tüm bölümlerde ANINDA aktif (Defender ve virüsler dosya silemez).{pin_note}"
                )
            } else {
                format!(
                    "Multiboot tüm disk korundu ({joined_parts}). MBR salt-okunur kilidi bu bilgisayarda ANINDA aktif; taşınabilir tam koruma için GPT önerilir.{pin_note}"
                )
            }
        } else {
            format!(
                "Multiboot koruma bayrağı yazıldı ({joined_parts}; {verified_count}/{} bölüm anında aktif). Kalan bölümler için diski çıkarıp takın.{pin_note}",
                siblings.len()
            )
        }
    } else if all_active {
        format!(
            "Multiboot tüm disk Bakım Moduna alındı ({joined_parts}). Tüm bölümler şu an yazılabilir."
        )
    } else {
        format!(
            "Multiboot koruma bayrağı kaldırıldı ({joined_parts}; {verified_count}/{} bölüm açıldı). Kalan bölümler için diski çıkarıp takın.",
            siblings.len()
        )
    };

    Ok(ProtectionOpResult {
        enabled: enable,
        active_immediately: all_active,
        pending_remount: !all_active,
        gpt_portable: is_gpt,
        ntfs_acl_applied,
        portable_pin_stamped,
        detail_message,
    })
}

#[allow(dead_code)]
pub fn force_check_safety_module_linked() -> u64 {
    safety::GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY
}
