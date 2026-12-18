use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionStyle {
    Gpt,
    Mbr,
    Raw,
    Unknown,
}

impl PartitionStyle {
    pub fn display_name(self) -> &'static str {
        match self {
            PartitionStyle::Gpt => "GPT",
            PartitionStyle::Mbr => "MBR",
            PartitionStyle::Raw => "RAW",
            PartitionStyle::Unknown => "Bilinmiyor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusKind {
    Usb,
    Sd,
    Mmc,
    Sata,
    Nvme,
    Other(u32),
}

impl BusKind {
    pub fn display_name(self) -> &'static str {
        match self {
            BusKind::Usb => "USB",
            BusKind::Sd => "SD",
            BusKind::Mmc => "MMC",
            BusKind::Sata => "SATA",
            BusKind::Nvme => "NVMe",
            BusKind::Other(_) => "Harici/Diğer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMediaKind {
    StandardStorage,
    WindowsSetupUsb,
    VentoyMultiboot,
    MultibootDualPartition,
    EfiBootPartition,
}

impl BootMediaKind {
    pub fn display_badge(self) -> &'static str {
        match self {
            BootMediaKind::StandardStorage => "Depolama / Arşiv",
            BootMediaKind::WindowsSetupUsb => "Windows Format USB",
            BootMediaKind::VentoyMultiboot => "Ventoy Multiboot USB",
            BootMediaKind::MultibootDualPartition => "Multiboot (Çoklu Bölüm)",
            BootMediaKind::EfiBootPartition => "EFI Boot Bölümü",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PhysicalPartitionSummary {
    pub partition_number: u32,
    pub drive_letter: Option<char>,
    pub label: Option<String>,
    pub filesystem: Option<String>,
    pub size_bytes: u64,
    pub is_efi_or_boot_helper: bool,
    pub gpt_read_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionMode {
    ProtectedGptPortable,
    ProtectedMbrLocal,
    ProtectedAclOnly,
    WritableMaintenance,
    PendingRemount,
}

impl ProtectionMode {
    pub fn status_label(self) -> &'static str {
        match self {
            ProtectionMode::ProtectedGptPortable => "KORUMALI (GPT Salt-Okunur - Tüm PC'lerde Aktif)",
            ProtectionMode::ProtectedMbrLocal => "KORUMALI (MBR Yerel Salt-Okunur)",
            ProtectionMode::ProtectedAclOnly => "KISMI KORUMA (Sadece NTFS İzin Kilidi)",
            ProtectionMode::WritableMaintenance => "BAKIM MODU (Yazılabilir / Açık)",
            ProtectionMode::PendingRemount => "BEKLEMEDE (Yeniden Bağlama / Çıkar-Tak Gerekli)",
        }
    }

    pub fn is_protected(self) -> bool {
        !matches!(self, ProtectionMode::WritableMaintenance)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceMediaKind {
    UsbFlash,
    ExternalHdd,
    ExternalSsd,
    SdCard,
    UnknownExternal,
}

impl DeviceMediaKind {
    pub fn display_name(self) -> &'static str {
        match self {
            DeviceMediaKind::UsbFlash => "USB Flash Bellek",
            DeviceMediaKind::ExternalHdd => "Harici HDD",
            DeviceMediaKind::ExternalSsd => "Harici SSD",
            DeviceMediaKind::SdCard => "SD / Hafıza Kartı",
            DeviceMediaKind::UnknownExternal => "Harici Disk",
        }
    }

    pub fn short_badge(self) -> &'static str {
        match self {
            DeviceMediaKind::UsbFlash => "FLASH",
            DeviceMediaKind::ExternalHdd => "HDD",
            DeviceMediaKind::ExternalSsd => "SSD",
            DeviceMediaKind::SdCard => "SD",
            DeviceMediaKind::UnknownExternal => "USB",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionScope {
    SystemPcAllDrives,
    ScopedToHostDisk { drive_letter: char },
}

#[derive(Debug, Clone)]
pub struct DriveScanResult {
    pub scope: ExecutionScope,
    pub drives: Vec<DriveInfo>,
}

#[derive(Debug, Clone)]
pub struct DriveInfo {
    pub letter: char,
    pub root_path: String,
    pub volume_path: String,
    pub label: String,
    pub filesystem: String,
    pub serial_number: u32,
    pub disk_number: Option<u32>,
    pub partition_number: Option<u32>,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub bus_kind: BusKind,
    pub media_kind: DeviceMediaKind,
    pub hardware_model: String,
    pub incurs_seek_penalty: Option<bool>,
    pub is_removable: bool,
    pub is_system_drive: bool,
    pub same_disk_as_system: bool,
    pub is_efi_or_reserved: bool,
    pub partition_style: PartitionStyle,
    pub gpt_attributes: u64,
    pub gpt_read_only_flag: bool,
    pub disk_read_only_flag: bool,
    pub volume_is_read_only: bool,
    pub boot_media: BootMediaKind,
    pub running_from_this_drive: bool,
    pub same_disk_as_running_exe: bool,
    pub has_manifest: bool,
    pub has_autorun_vaccine: bool,
    pub ntfs_acl_locked: bool,
    pub has_drive_pin: bool,
    pub quarantine_count: usize,
    pub disk_partition_count: usize,
    pub disk_partitions: Vec<PhysicalPartitionSummary>,
    pub is_multiboot_disk: bool,
}

impl DriveInfo {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }

    pub fn serial_hex(&self) -> String {
        format!("{:08X}", self.serial_number)
    }
}

#[derive(Debug, Clone)]
pub struct ProtectionOpResult {
    pub enabled: bool,
    pub active_immediately: bool,
    pub pending_remount: bool,
    pub gpt_portable: bool,
    pub ntfs_acl_applied: bool,
    pub portable_pin_stamped: bool,
    pub detail_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileDigest {
    pub rel_path: String,
    pub size: u64,
    pub blake3_hex: String,
    pub modified_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveManifest {
    pub drive_label: String,
    pub serial_hex: String,
    pub created_unix_secs: u64,
    pub file_count: usize,
    pub total_bytes: u64,
    pub files: Vec<FileDigest>,
}

#[derive(Debug, Clone)]
pub struct IntegrityReport {
    pub clean_count: usize,
    pub modified: Vec<String>,
    pub added: Vec<String>,
    pub missing: Vec<String>,
    pub skipped_files: Vec<String>,
}

impl IntegrityReport {
    pub fn is_clean(&self) -> bool {
        self.modified.is_empty() && self.added.is_empty() && self.missing.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreatKind {
    SuspiciousAutorunFile,
    SuspiciousDropperFile,
    HijackedHiddenFolder,
    HiddenRootExecutable,
}

#[derive(Debug, Clone)]
pub struct ThreatFinding {
    pub kind: ThreatKind,
    pub name: String,
    pub full_path: String,
    pub description: String,
}

#[derive(Debug, Clone, Default)]
pub struct ThreatScanReport {
    pub findings: Vec<ThreatFinding>,
    pub legitimate_setup_autorun: bool,
}

impl ThreatScanReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct CleanReport {
    pub unhidden_folders: usize,
    pub quarantined_files: usize,
    pub quarantine_dir: Option<String>,
    pub skipped_errors: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct QuarantineItem {
    pub quarantined_path: String,
    pub original_path: String,
    pub original_name: String,
    pub batch_ts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaccineStatus {
    Applied,
    AlreadyVaccinated,
    SkippedWindowsSetup,
}

#[derive(Debug, Clone)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: String,
    pub html_url: String,
    pub release_notes: String,
    pub exe_asset_name: Option<String>,
    pub exe_download_url: Option<String>,
    pub sums_download_url: Option<String>,
}

#[derive(Debug, Clone)]
pub enum UpdateCheckResult {
    UpToDate { current: String, latest: String },
    UpdateAvailable(ReleaseInfo),
}
