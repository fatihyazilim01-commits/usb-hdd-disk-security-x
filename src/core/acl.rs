use std::ffi::c_void;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, GetLastError, HANDLE, HLOCAL, LocalFree, LUID, PSID,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID,
    TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AdjustTokenPrivileges, AllocateAndInitializeSid, CheckTokenMembership,
    EqualSid, FreeSid, GetAce, GetAclInformation, InitializeAcl, InitializeSecurityDescriptor,
    LookupPrivilegeValueW, SetFileSecurityW, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, ACCESS_DENIED_ACE, ACE_HEADER, ACL,
    ACL_REVISION, ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    LUID_AND_ATTRIBUTES, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_DESCRIPTOR, SE_DACL_PROTECTED, SE_PRIVILEGE_ENABLED, SID_IDENTIFIER_AUTHORITY, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const DELETE_RIGHT: u32 = 0x0001_0000;
const READ_CONTROL_RIGHT: u32 = 0x0002_0000;
const WRITE_DAC_RIGHT: u32 = 0x0004_0000;
const WRITE_OWNER_RIGHT: u32 = 0x0008_0000;
const ACCESS_DENIED_ACE_TYPE_ID: u8 = 0x01;
const SECURITY_DESCRIPTOR_REVISION_NUM: u32 = 1;
const ACL_SKIP_CHILDREN: &[&str] = &["system volume information", "$recycle.bin", "recycler"];

/// Access bits that our lock DENYs for `Everyone`; any of these in a DENY ACE means write-locked.
const LOCK_WRITE_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE_RIGHT
    | FILE_DELETE_CHILD;

struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

struct OwnedSid(PSID);

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeSid(self.0);
            }
        }
    }
}

struct OwnedAcl(*mut ACL);

impl Drop for OwnedAcl {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn create_everyone_sid() -> Result<OwnedSid, String> {
    let auth = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 1], // SECURITY_WORLD_SID_AUTHORITY
    };
    let mut sid: PSID = null_mut();
    let ok = unsafe { AllocateAndInitializeSid(&auth, 1, 0, 0, 0, 0, 0, 0, 0, 0, &mut sid) };
    if ok == 0 || sid.is_null() {
        return Err("Everyone SID oluşturulamadı".to_string());
    }
    Ok(OwnedSid(sid))
}

fn create_system_sid() -> Result<OwnedSid, String> {
    let auth = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 5], // SECURITY_NT_AUTHORITY
    };
    let mut sid: PSID = null_mut();
    let ok = unsafe { AllocateAndInitializeSid(&auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, &mut sid) };
    if ok == 0 || sid.is_null() {
        return Err("SYSTEM SID oluşturulamadı".to_string());
    }
    Ok(OwnedSid(sid))
}

fn create_admins_sid() -> Result<OwnedSid, String> {
    let auth = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 5], // SECURITY_NT_AUTHORITY
    };
    let mut sid: PSID = null_mut();
    let ok = unsafe {
        AllocateAndInitializeSid(&auth, 2, 32, 544, 0, 0, 0, 0, 0, 0, &mut sid)
    };
    if ok == 0 || sid.is_null() {
        return Err("Administrators SID oluşturulamadı".to_string());
    }
    Ok(OwnedSid(sid))
}

fn make_ea(sid: PSID, perms: u32, mode: i32, inherit: u32) -> EXPLICIT_ACCESS_W {
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: perms,
        grfAccessMode: mode,
        grfInheritance: inherit,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid as *mut u16,
        },
    }
}

/// Applies strict NTFS Read & Execute lockdown across the volume root while keeping
/// `WRITE_DAC` / `WRITE_OWNER` / `READ_CONTROL` intact so Administrator can unlock cleanly.
/// Uses `SetFileSecurityW` on the root plus safe child propagation skipping protected OS folders.
pub fn lock_ntfs_volume(root_path: &str) -> Result<(), String> {
    enable_acl_privileges();

    let everyone = create_everyone_sid()?;
    let system = create_system_sid()?;
    let admins = create_admins_sid()?;

    let inherit = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    let read_exec = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    let admin_read_acl = read_exec | READ_CONTROL_RIGHT | WRITE_DAC_RIGHT | WRITE_OWNER_RIGHT;
    let deny_write_delete = LOCK_WRITE_MASK;

    // SetEntriesInAclW automatically places DENY ACEs before ALLOW ACEs in canonical order.
    let entries = [
        make_ea(everyone.0, deny_write_delete, DENY_ACCESS, inherit),
        make_ea(system.0, read_exec, GRANT_ACCESS, inherit),
        make_ea(admins.0, admin_read_acl, GRANT_ACCESS, inherit),
        make_ea(everyone.0, read_exec, GRANT_ACCESS, inherit),
    ];

    let mut new_dacl: *mut ACL = null_mut();
    let res = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            null(),
            &mut new_dacl,
        )
    };
    if res != ERROR_SUCCESS || new_dacl.is_null() {
        return Err(format!("NTFS ACL oluşturulamadı (Win32 kod: {res})"));
    }
    let _acl_guard = OwnedAcl(new_dacl);

    let wide_path = to_wide_null(root_path);
    set_single_path_dacl_no_recurse(&wide_path, new_dacl, admins.0, system.0)
        .map_err(|sec_res| format!("NTFS kök izinleri kilitlenemedi (Win32 kod: {sec_res})"))?;
    propagate_inherited_dacl_to_children(root_path, admins.0, system.0);

    Ok(())
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn enable_privilege(name: &str) -> bool {
    let mut token: HANDLE = 0;
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if opened == 0 || token == 0 {
        return false;
    }
    let _token_guard = OwnedHandle(token);

    let wide_name = to_wide_null(name);
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    let ok_luid = unsafe { LookupPrivilegeValueW(null(), wide_name.as_ptr(), &mut luid) };
    if ok_luid == 0 {
        return false;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    unsafe { AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut()) != 0 }
}

fn enable_acl_privileges() {
    let _ = enable_privilege("SeBackupPrivilege");
    let _ = enable_privilege("SeRestorePrivilege");
    let _ = enable_privilege("SeTakeOwnershipPrivilege");
}

fn set_single_path_owner(path_w: &[u16], owner_sid: PSID) -> Result<(), u32> {
    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let sd_ptr = &mut sd as *mut SECURITY_DESCRIPTOR as PSECURITY_DESCRIPTOR;
    unsafe {
        if InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION_NUM) == 0 {
            return Err(GetLastError());
        }
        if SetSecurityDescriptorOwner(sd_ptr, owner_sid, 0) == 0 {
            return Err(GetLastError());
        }
        if SetFileSecurityW(path_w.as_ptr(), OWNER_SECURITY_INFORMATION, sd_ptr) == 0 {
            return Err(GetLastError());
        }
    }
    Ok(())
}

fn set_single_path_dacl_no_recurse(
    path_w: &[u16],
    new_dacl: *mut ACL,
    admins_sid: PSID,
    system_sid: PSID,
) -> Result<(), u32> {
    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let sd_ptr = &mut sd as *mut SECURITY_DESCRIPTOR as PSECURITY_DESCRIPTOR;
    unsafe {
        if InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION_NUM) == 0 {
            return Err(GetLastError());
        }
        if SetSecurityDescriptorDacl(sd_ptr, 1, new_dacl, 0) == 0 {
            return Err(GetLastError());
        }
        if SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0 {
            return Err(GetLastError());
        }
        if SetFileSecurityW(path_w.as_ptr(), DACL_SECURITY_INFORMATION, sd_ptr) != 0 {
            return Ok(());
        }
        let err = GetLastError();
        if err == 5 {
            let owner_res = set_single_path_owner(path_w, admins_sid)
                .or_else(|_| set_single_path_owner(path_w, system_sid));
            if owner_res.is_ok()
                && SetFileSecurityW(path_w.as_ptr(), DACL_SECURITY_INFORMATION, sd_ptr) != 0
            {
                return Ok(());
            }
            return Err(GetLastError());
        }
        Err(err)
    }
}

/// Resets top-level children to inherit the freshly updated root DACL while skipping
/// protected OS folders like `System Volume Information` that block Administrators on Windows.
fn propagate_inherited_dacl_to_children(root_path: &str, admins_sid: PSID, system_sid: PSID) {
    let mut empty_acl: ACL = unsafe { std::mem::zeroed() };
    if unsafe {
        InitializeAcl(
            &mut empty_acl,
            std::mem::size_of::<ACL>() as u32,
            ACL_REVISION,
        )
    } == 0
    {
        return;
    }

    let Ok(entries) = std::fs::read_dir(root_path) else {
        return;
    };

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if ACL_SKIP_CHILDREN.iter().any(|&skip| skip == name_lower) {
            continue;
        }
        let full_path = entry.path().to_string_lossy().to_string();
        let mut child_w = to_wide_null(&full_path);
        let mut sec_res = unsafe {
            SetNamedSecurityInfoW(
                child_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut empty_acl,
                null_mut(),
            )
        };
        if sec_res == 5 {
            let owner_res = set_single_path_owner(&child_w, admins_sid)
                .or_else(|_| set_single_path_owner(&child_w, system_sid));
            if owner_res.is_ok() {
                sec_res = unsafe {
                    SetNamedSecurityInfoW(
                        child_w.as_mut_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                        null_mut(),
                        null_mut(),
                        &mut empty_acl,
                        null_mut(),
                    )
                };
            }
        }
        let _ = sec_res;
    }
}

/// Restores normal read/write permissions for `Everyone`, `Administrators`, and `SYSTEM`.
pub fn unlock_ntfs_volume(root_path: &str) -> Result<(), String> {
    enable_acl_privileges();

    let everyone = create_everyone_sid()?;
    let system = create_system_sid()?;
    let admins = create_admins_sid()?;

    let inherit = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    let entries = [
        make_ea(system.0, FILE_ALL_ACCESS, GRANT_ACCESS, inherit),
        make_ea(admins.0, FILE_ALL_ACCESS, GRANT_ACCESS, inherit),
        make_ea(everyone.0, FILE_ALL_ACCESS, GRANT_ACCESS, inherit),
    ];

    let mut new_dacl: *mut ACL = null_mut();
    let res = unsafe {
        SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            null(),
            &mut new_dacl,
        )
    };
    if res != ERROR_SUCCESS || new_dacl.is_null() {
        return Err(format!("NTFS açma ACL'si oluşturulamadı (Win32 kod: {res})"));
    }
    let _acl_guard = OwnedAcl(new_dacl);

    let wide_path = to_wide_null(root_path);
    set_single_path_dacl_no_recurse(&wide_path, new_dacl, admins.0, system.0)
        .map_err(|sec_res| format!("NTFS izinleri geri açılamadı (Win32 kod: {sec_res})"))?;
    propagate_inherited_dacl_to_children(root_path, admins.0, system.0);

    Ok(())
}

/// Returns true when the volume root DACL contains an `Everyone` DENY ACE covering write/delete
/// rights (the lock written by `lock_ntfs_volume`). Read-only query; works on read-only volumes.
pub fn is_ntfs_volume_acl_locked(root_path: &str) -> bool {
    let Ok(everyone) = create_everyone_sid() else {
        return false;
    };
    let wide_path = to_wide_null(root_path);
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let res = unsafe {
        GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    let _sd_guard = OwnedSecurityDescriptor(sd);
    if res != ERROR_SUCCESS || dacl.is_null() {
        return false;
    }

    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    let ok = unsafe {
        GetAclInformation(
            dacl,
            &mut info as *mut ACL_SIZE_INFORMATION as *mut c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return false;
    }

    for i in 0..info.AceCount.min(1024) {
        let mut ace: *mut c_void = null_mut();
        if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
            continue;
        }
        let header = unsafe { &*(ace as *const ACE_HEADER) };
        if header.AceType != ACCESS_DENIED_ACE_TYPE_ID {
            continue;
        }
        let denied = unsafe { &*(ace as *const ACCESS_DENIED_ACE) };
        if denied.Mask & LOCK_WRITE_MASK == 0 {
            continue;
        }
        let sid_ptr = &denied.SidStart as *const u32 as PSID;
        if unsafe { EqualSid(sid_ptr, everyone.0) } != 0 {
            return true;
        }
    }
    false
}

/// Verifies at runtime that the current process token has active Administrator elevation.
pub fn is_running_as_administrator() -> bool {
    let Ok(admins) = create_admins_sid() else {
        return false;
    };
    let mut is_member: i32 = 0;
    let ok = unsafe { CheckTokenMembership(0, admins.0, &mut is_member) };
    ok != 0 && is_member != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn acl_lock_detect_unlock_roundtrip_on_temp_dir() {
        let dir = std::env::temp_dir().join(format!(
            "usbguard_x_acl_test_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let svi = dir.join("System Volume Information");
        let ventoy = dir.join("ventoy");
        fs::create_dir_all(&svi).unwrap();
        fs::create_dir_all(&ventoy).unwrap();
        fs::write(svi.join("keep.txt"), b"svi").unwrap();
        fs::write(ventoy.join("config.txt"), b"cfg").unwrap();
        fs::write(dir.join("root.txt"), b"root").unwrap();

        let path_str = dir.to_string_lossy().to_string();
        let ventoy_str = ventoy.to_string_lossy().to_string();
        let svi_str = svi.to_string_lossy().to_string();

        let locked_before = is_ntfs_volume_acl_locked(&path_str);
        let ventoy_locked_before = is_ntfs_volume_acl_locked(&ventoy_str);

        let lock_res = lock_ntfs_volume(&path_str);
        let locked_during = is_ntfs_volume_acl_locked(&path_str);
        let ventoy_locked_during = is_ntfs_volume_acl_locked(&ventoy_str);
        let svi_locked_during = is_ntfs_volume_acl_locked(&svi_str);
        let ventoy_write_blocked = fs::write(ventoy.join("probe.txt"), b"x").is_err();

        let unlock_res = unlock_ntfs_volume(&path_str);
        let locked_after = is_ntfs_volume_acl_locked(&path_str);
        let ventoy_locked_after = is_ntfs_volume_acl_locked(&ventoy_str);

        let root_write_ok = fs::write(dir.join("root_probe.txt"), b"ok").is_ok();
        let ventoy_write_ok = fs::write(ventoy.join("probe.txt"), b"ok").is_ok();
        let _ = fs::remove_dir_all(&dir);

        assert!(!locked_before, "temp dir should start unlocked");
        assert!(!ventoy_locked_before, "ventoy subdir should start unlocked");
        assert!(lock_res.is_ok(), "lock_ntfs_volume failed: {lock_res:?}");
        assert!(locked_during, "temp dir should report ACL locked");
        assert!(ventoy_locked_during, "ventoy subdir should inherit lock");
        assert!(!svi_locked_during, "System Volume Information must be skipped");
        assert!(ventoy_write_blocked, "writing inside locked ventoy subdir must fail");
        assert!(unlock_res.is_ok(), "unlock_ntfs_volume failed: {unlock_res:?}");
        assert!(!locked_after, "temp dir should report ACL unlocked");
        assert!(!ventoy_locked_after, "ventoy subdir should report ACL unlocked");
        assert!(root_write_ok, "root dir should be writable after unlock");
        assert!(ventoy_write_ok, "ventoy subdir should be writable after unlock");
    }
}
