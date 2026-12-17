use crate::core::types::{BusKind, DeviceMediaKind, DriveInfo, PartitionStyle, ProtectionMode};

/// GPT Basic Data Partition read-only attribute bit (bit 60).
pub const GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY: u64 = 0x1000_0000_0000_0000;

/// GPT Disk attribute bit for read-only disk state (`DISK_ATTRIBUTE_READ_ONLY`).
pub const DISK_ATTRIBUTE_READ_ONLY: u64 = 0x0000_0000_0000_0002;

/// EFI System Partition GUID bytes (little-endian Data1/Data2/Data3 + Data4):
/// `{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}`
pub const EFI_SYSTEM_PARTITION_GUID_BYTES: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Microsoft Reserved Partition GUID bytes:
/// `{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}`
pub const MICROSOFT_RESERVED_GUID_BYTES: [u8; 16] = [
    0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE,
];

pub fn is_protected_gpt_type_guid(guid_bytes: &[u8; 16]) -> bool {
    *guid_bytes == EFI_SYSTEM_PARTITION_GUID_BYTES || *guid_bytes == MICROSOFT_RESERVED_GUID_BYTES
}

pub fn is_boot_helper_label(label: &str) -> bool {
    matches!(
        label.trim().to_ascii_uppercase().as_str(),
        "VTOYEFI" | "UEFI_NTFS" | "UEFI-NTFS" | "ESP" | "EFI"
    )
}

pub fn is_boot_helper_partition(
    is_efi_guid: bool,
    label: &str,
    filesystem: &str,
    total_bytes: u64,
) -> bool {
    if is_efi_guid || is_boot_helper_label(label) {
        return true;
    }
    let fs_upper = filesystem.trim().to_ascii_uppercase();
    matches!(fs_upper.as_str(), "FAT" | "FAT12" | "FAT16")
        && total_bytes > 0
        && total_bytes <= 64 * 1024 * 1024
}

pub fn collect_sibling_lockable_drives(
    all_drives: &[DriveInfo],
    target: &DriveInfo,
) -> Vec<DriveInfo> {
    match target.disk_number {
        Some(disk_num) => all_drives
            .iter()
            .filter(|d| d.disk_number == Some(disk_num) && validate_toggle_allowed(d).is_ok())
            .cloned()
            .collect(),
        None => {
            if validate_toggle_allowed(target).is_ok() {
                vec![target.clone()]
            } else {
                Vec::new()
            }
        }
    }
}

pub fn can_display_drive(drive: &DriveInfo) -> bool {
    if drive.is_system_drive || drive.same_disk_as_system {
        return false;
    }
    drive.is_removable
        || matches!(drive.bus_kind, BusKind::Usb | BusKind::Sd | BusKind::Mmc)
        || drive.running_from_this_drive
        || drive.same_disk_as_running_exe
}

pub fn validate_toggle_allowed(drive: &DriveInfo) -> Result<(), String> {
    if drive.is_system_drive || drive.same_disk_as_system {
        return Err(
            "Güvenlik kilidi: Windows sistem diski veya sistemle aynı fiziksel diskteki bölümler değiştirilemez."
                .to_string(),
        );
    }
    if drive.is_efi_or_reserved {
        return Err(
            "Güvenlik kilidi: EFI / Microsoft Reserved / Ventoy EFI önyükleme bölümü değiştirilemez."
                .to_string(),
        );
    }
    if !(drive.is_removable
        || matches!(drive.bus_kind, BusKind::Usb | BusKind::Sd | BusKind::Mmc)
        || drive.running_from_this_drive
        || drive.same_disk_as_running_exe)
    {
        return Err(
            "Güvenlik kilidi: Sadece USB, SD/MMC, çıkarılabilir harici diskler veya uygulamanın çalıştığı harici disk korunabilir."
                .to_string(),
        );
    }
    if drive.partition_style == PartitionStyle::Raw || drive.partition_style == PartitionStyle::Unknown
    {
        return Err(
            "Disk bölüm tablosu okunamadı veya RAW durumda; işlem güvenlik nedeniyle durduruldu."
                .to_string(),
        );
    }
    Ok(())
}

pub fn select_preferred_drive_index(drives: &[DriveInfo], prev_letter: Option<char>) -> usize {
    if let Some(pl) = prev_letter {
        if let Some(pos) = drives.iter().position(|d| d.letter == pl) {
            return pos;
        }
    }
    if let Some(pos) = drives.iter().position(|d| d.running_from_this_drive) {
        return pos;
    }
    0
}

pub fn classify_device_media_kind(
    bus_kind: BusKind,
    is_removable_media: bool,
    incurs_seek_penalty: Option<bool>,
    hardware_model: &str,
    total_bytes: u64,
) -> DeviceMediaKind {
    if matches!(bus_kind, BusKind::Sd | BusKind::Mmc) {
        return DeviceMediaKind::SdCard;
    }

    let model = hardware_model.to_ascii_lowercase();
    const FLASH_KEYWORDS: &[&str] = &[
        "flash",
        "thumb",
        "cruzer",
        "datatraveler",
        "ultra fit",
        "ultra flair",
        "ultra luxe",
        "bar plus",
        "fit plus",
        "jetflash",
        "jumpdrive",
        "pendrive",
        "usb disk",
        "udisk",
        "general udisk",
        "mass storage",
        "sandisk ultra",
        "kioxia",
        "transmemory",
    ];
    if FLASH_KEYWORDS.iter().any(|k| model.contains(k)) {
        return DeviceMediaKind::UsbFlash;
    }

    const SSD_KEYWORDS: &[&str] = &[
        "ssd",
        "pssd",
        "nvme",
        "solid state",
        "extreme portable",
        "samsung t5",
        "samsung t7",
        "samsung t9",
        "crucial x6",
        "crucial x8",
        "crucial x9",
        "my passport ssd",
    ];
    if SSD_KEYWORDS.iter().any(|k| model.contains(k)) {
        return DeviceMediaKind::ExternalSsd;
    }

    const HDD_KEYWORDS: &[&str] = &[
        "hdd",
        "elements",
        "my passport",
        "expansion",
        "backup plus",
        "canvio",
        "touro",
        "storejet",
        "hd710",
        "hv620",
        "external usb",
        "st1000",
        "st2000",
        "st4000",
        "wd10",
        "wd20",
        "mq01",
        "mq04",
    ];
    if HDD_KEYWORDS.iter().any(|k| model.contains(k)) {
        return DeviceMediaKind::ExternalHdd;
    }

    if is_removable_media {
        return DeviceMediaKind::UsbFlash;
    }

    if let Some(has_seek) = incurs_seek_penalty {
        if has_seek {
            return DeviceMediaKind::ExternalHdd;
        }
        return if total_bytes > 0 && total_bytes <= 256u64 * 1024 * 1024 * 1024 {
            DeviceMediaKind::UsbFlash
        } else {
            DeviceMediaKind::ExternalSsd
        };
    }

    if total_bytes > 0 && total_bytes <= 128u64 * 1024 * 1024 * 1024 {
        DeviceMediaKind::UsbFlash
    } else if total_bytes > 0 {
        DeviceMediaKind::ExternalHdd
    } else {
        DeviceMediaKind::UnknownExternal
    }
}

pub fn filter_drives_for_execution_scope(
    drives: Vec<DriveInfo>,
    running_from_external_drive: bool,
) -> Vec<DriveInfo> {
    if !running_from_external_drive {
        return drives;
    }
    drives
        .into_iter()
        .filter(|d| d.running_from_this_drive || d.same_disk_as_running_exe)
        .collect()
}

/// Sets or clears bit 60 (`GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY`) while preserving all other 63 bits.
pub fn toggle_gpt_readonly_bit(attrs: u64, enable: bool) -> u64 {
    if enable {
        attrs | GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY
    } else {
        attrs & !GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY
    }
}

pub fn classify_protection_mode(drive: &DriveInfo) -> ProtectionMode {
    match drive.partition_style {
        PartitionStyle::Gpt => {
            if drive.gpt_read_only_flag && drive.volume_is_read_only {
                ProtectionMode::ProtectedGptPortable
            } else if drive.gpt_read_only_flag && !drive.volume_is_read_only {
                ProtectionMode::PendingRemount
            } else if !drive.gpt_read_only_flag && drive.volume_is_read_only {
                ProtectionMode::PendingRemount
            } else if drive.ntfs_acl_locked {
                ProtectionMode::ProtectedAclOnly
            } else {
                ProtectionMode::WritableMaintenance
            }
        }
        PartitionStyle::Mbr => {
            if (drive.disk_read_only_flag && drive.volume_is_read_only) || drive.volume_is_read_only
            {
                ProtectionMode::ProtectedMbrLocal
            } else if drive.disk_read_only_flag && !drive.volume_is_read_only {
                ProtectionMode::PendingRemount
            } else if drive.ntfs_acl_locked {
                ProtectionMode::ProtectedAclOnly
            } else {
                ProtectionMode::WritableMaintenance
            }
        }
        _ => {
            if drive.volume_is_read_only {
                ProtectionMode::ProtectedMbrLocal
            } else if drive.ntfs_acl_locked {
                ProtectionMode::ProtectedAclOnly
            } else {
                ProtectionMode::WritableMaintenance
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::types::BootMediaKind;

    fn sample_usb_gpt() -> DriveInfo {
        DriveInfo {
            letter: 'E',
            root_path: "E:\\".to_string(),
            volume_path: "\\\\.\\E:".to_string(),
            label: "FORMAT_USB".to_string(),
            filesystem: "NTFS".to_string(),
            serial_number: 0x1234ABCD,
            disk_number: Some(2),
            partition_number: Some(1),
            total_bytes: 32_000_000_000,
            free_bytes: 12_000_000_000,
            bus_kind: BusKind::Usb,
            media_kind: DeviceMediaKind::UsbFlash,
            hardware_model: "SanDisk Ultra".to_string(),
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
            boot_media: BootMediaKind::WindowsSetupUsb,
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
    fn gpt_readonly_bit_preserves_other_bits() {
        let original = 0x8000_0000_0000_0005u64;
        let enabled = toggle_gpt_readonly_bit(original, true);
        assert_eq!(enabled, 0x9000_0000_0000_0005u64);
        let disabled = toggle_gpt_readonly_bit(enabled, false);
        assert_eq!(disabled, original);
    }

    #[test]
    fn system_and_efi_drives_are_blocked() {
        let mut sys = sample_usb_gpt();
        sys.is_system_drive = true;
        assert!(!can_display_drive(&sys));
        assert!(validate_toggle_allowed(&sys).is_err());

        let mut same_disk = sample_usb_gpt();
        same_disk.same_disk_as_system = true;
        assert!(!can_display_drive(&same_disk));
        assert!(validate_toggle_allowed(&same_disk).is_err());

        let mut efi = sample_usb_gpt();
        efi.is_efi_or_reserved = true;
        assert!(validate_toggle_allowed(&efi).is_err());

        let mut sata_fixed = sample_usb_gpt();
        sata_fixed.bus_kind = BusKind::Sata;
        sata_fixed.is_removable = false;
        assert!(!can_display_drive(&sata_fixed));
        assert!(validate_toggle_allowed(&sata_fixed).is_err());
    }

    #[test]
    fn protection_mode_classification_matches_flags() {
        let mut d = sample_usb_gpt();
        assert_eq!(classify_protection_mode(&d), ProtectionMode::WritableMaintenance);

        d.gpt_read_only_flag = true;
        d.volume_is_read_only = false;
        assert_eq!(classify_protection_mode(&d), ProtectionMode::PendingRemount);

        d.volume_is_read_only = true;
        assert_eq!(classify_protection_mode(&d), ProtectionMode::ProtectedGptPortable);
    }

    #[test]
    fn boot_helper_detection_protects_vtoyefi_and_uefi_ntfs_but_allows_fat32_multiboot() {
        assert!(is_boot_helper_partition(true, "EFI", "FAT32", 100 * 1024 * 1024));
        assert!(is_boot_helper_partition(false, "VTOYEFI", "FAT", 32 * 1024 * 1024));
        assert!(is_boot_helper_partition(false, "UEFI_NTFS", "FAT", 1024 * 1024));
        assert!(is_boot_helper_partition(false, "BOOT", "FAT16", 16 * 1024 * 1024));

        // 4 GB FAT32 Grub/Multiboot partition MUST be lockable (not treated as tiny helper).
        assert!(!is_boot_helper_partition(
            false,
            "MULTIBOOT",
            "FAT32",
            4u64 * 1024 * 1024 * 1024
        ));
    }

    #[test]
    fn collect_sibling_lockable_drives_groups_fat32_and_ntfs_excluding_efi_and_other_disks() {
        let mut p1_fat32 = sample_usb_gpt();
        p1_fat32.letter = 'E';
        p1_fat32.filesystem = "FAT32".to_string();
        p1_fat32.disk_number = Some(2);
        p1_fat32.partition_number = Some(1);

        let mut p2_ntfs = sample_usb_gpt();
        p2_ntfs.letter = 'F';
        p2_ntfs.filesystem = "NTFS".to_string();
        p2_ntfs.disk_number = Some(2);
        p2_ntfs.partition_number = Some(2);

        let mut p3_efi = sample_usb_gpt();
        p3_efi.letter = 'G';
        p3_efi.filesystem = "FAT".to_string();
        p3_efi.disk_number = Some(2);
        p3_efi.partition_number = Some(3);
        p3_efi.is_efi_or_reserved = true;

        let mut other_disk = sample_usb_gpt();
        other_disk.letter = 'H';
        other_disk.disk_number = Some(3);
        other_disk.partition_number = Some(1);

        let all = vec![p1_fat32.clone(), p2_ntfs, p3_efi, other_disk];
        let siblings = collect_sibling_lockable_drives(&all, &p1_fat32);
        assert_eq!(siblings.len(), 2);
        assert_eq!(siblings[0].letter, 'E');
        assert_eq!(siblings[1].letter, 'F');
    }

    #[test]
    fn smart_host_drive_allows_usb_sata_bridge_but_still_blocks_os_drive() {
        let mut bridge_hdd = sample_usb_gpt();
        bridge_hdd.bus_kind = BusKind::Other(0);
        bridge_hdd.is_removable = false;
        bridge_hdd.running_from_this_drive = true;
        bridge_hdd.same_disk_as_running_exe = true;
        assert!(can_display_drive(&bridge_hdd));
        assert!(validate_toggle_allowed(&bridge_hdd).is_ok());

        let mut os_drive = bridge_hdd;
        os_drive.is_system_drive = true;
        assert!(!can_display_drive(&os_drive));
        assert!(validate_toggle_allowed(&os_drive).is_err());
    }

    #[test]
    fn select_preferred_drive_index_picks_running_drive_automatically() {
        let mut d1 = sample_usb_gpt();
        d1.letter = 'E';
        let mut d2 = sample_usb_gpt();
        d2.letter = 'F';
        d2.running_from_this_drive = true;

        let list = vec![d1, d2];
        assert_eq!(select_preferred_drive_index(&list, None), 1);
        assert_eq!(select_preferred_drive_index(&list, Some('E')), 0);
        assert_eq!(select_preferred_drive_index(&list, Some('Z')), 1);
    }

    #[test]
    fn classifies_ntfs_usb_flash_vs_external_hdd_vs_ssd_smartly() {
        // NTFS-formatted 64 GB USB Flash reported as removable media with no seek penalty info
        assert_eq!(
            classify_device_media_kind(
                BusKind::Usb,
                true,
                None,
                "Kingston DataTraveler 3.0",
                64u64 * 1024 * 1024 * 1024
            ),
            DeviceMediaKind::UsbFlash
        );
        // Fixed-bit NTFS USB Flash (e.g., Windows To Go / removable=false) with no seek penalty & 64 GB
        assert_eq!(
            classify_device_media_kind(
                BusKind::Usb,
                false,
                Some(false),
                "Generic Mass Storage",
                64u64 * 1024 * 1024 * 1024
            ),
            DeviceMediaKind::UsbFlash
        );
        // 1 TB spinning external HDD
        assert_eq!(
            classify_device_media_kind(
                BusKind::Usb,
                false,
                Some(true),
                "WD Elements 2621",
                1000u64 * 1024 * 1024 * 1024
            ),
            DeviceMediaKind::ExternalHdd
        );
        // 1 TB Portable SSD
        assert_eq!(
            classify_device_media_kind(
                BusKind::Usb,
                false,
                Some(false),
                "Samsung PSSD T7",
                1000u64 * 1024 * 1024 * 1024
            ),
            DeviceMediaKind::ExternalSsd
        );
        assert_eq!(
            classify_device_media_kind(BusKind::Sd, true, None, "SDHC", 32u64 * 1024 * 1024 * 1024),
            DeviceMediaKind::SdCard
        );
    }

    #[test]
    fn filter_drives_for_execution_scope_isolates_host_usb_and_multiboot_siblings_only() {
        let mut host_p1 = sample_usb_gpt();
        host_p1.letter = 'E';
        host_p1.disk_number = Some(2);
        host_p1.running_from_this_drive = true;
        host_p1.same_disk_as_running_exe = true;

        let mut host_p2 = sample_usb_gpt();
        host_p2.letter = 'F';
        host_p2.disk_number = Some(2);
        host_p2.running_from_this_drive = false;
        host_p2.same_disk_as_running_exe = true;

        let mut other_usb = sample_usb_gpt();
        other_usb.letter = 'G';
        other_usb.disk_number = Some(3);
        other_usb.running_from_this_drive = false;
        other_usb.same_disk_as_running_exe = false;

        let all = vec![host_p1, host_p2, other_usb];
        let pc_mode = filter_drives_for_execution_scope(all.clone(), false);
        assert_eq!(pc_mode.len(), 3);

        let scoped = filter_drives_for_execution_scope(all, true);
        assert_eq!(scoped.len(), 2);
        assert_eq!(scoped[0].letter, 'E');
        assert_eq!(scoped[1].letter, 'F');
    }
}
