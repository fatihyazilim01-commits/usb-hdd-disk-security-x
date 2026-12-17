use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree, PSID};
use windows_sys::Win32::Security::Authorization::{
    SetEntriesInAclW, SetNamedSecurityInfoW, DENY_ACCESS, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CheckTokenMembership, FreeSid, ACL, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PROTECTED_DACL_SECURITY_INFORMATION,
    SID_IDENTIFIER_AUTHORITY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
};

const DELETE_RIGHT: u32 = 0x0001_0000;
const READ_CONTROL_RIGHT: u32 = 0x0002_0000;
const WRITE_DAC_RIGHT: u32 = 0x0004_0000;
const WRITE_OWNER_RIGHT: u32 = 0x0008_0000;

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
pub fn lock_ntfs_volume(root_path: &str) -> Result<(), String> {
    let everyone = create_everyone_sid()?;
    let system = create_system_sid()?;
    let admins = create_admins_sid()?;

    let inherit = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
    let read_exec = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    let admin_read_acl = read_exec | READ_CONTROL_RIGHT | WRITE_DAC_RIGHT | WRITE_OWNER_RIGHT;
    let deny_write_delete = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | DELETE_RIGHT
        | FILE_DELETE_CHILD;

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

    let mut wide_path = to_wide_null(root_path);
    let sec_res = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    if sec_res != ERROR_SUCCESS {
        return Err(format!(
            "NTFS kök izinleri kilitlenemedi (Win32 kod: {sec_res})"
        ));
    }

    Ok(())
}

/// Restores normal read/write permissions for `Everyone`, `Administrators`, and `SYSTEM`.
pub fn unlock_ntfs_volume(root_path: &str) -> Result<(), String> {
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

    let mut wide_path = to_wide_null(root_path);
    let sec_res = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    if sec_res != ERROR_SUCCESS {
        return Err(format!(
            "NTFS izinleri geri açılamadı (Win32 kod: {sec_res})"
        ));
    }

    Ok(())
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
