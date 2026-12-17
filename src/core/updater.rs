use crate::config::APP_VERSION;
use crate::core::pin::hex_encode;
use crate::core::types::{ReleaseInfo, UpdateCheckResult};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetOption, URL_COMPONENTS, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
    WINHTTP_FLAG_SECURE, WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS,
    WINHTTP_OPTION_SECURE_PROTOCOLS, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
};

type HINTERNET = *mut core::ffi::c_void;
const WINHTTP_NO_ADDITIONAL_HEADERS: *const u16 = null();
const WINHTTP_NO_REFERER: *const u16 = null();

const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2: u32 = 0x0000_0800;
const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1: u32 = 0x0000_0200;

struct WinHttpHandle(HINTERNET);

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn parse_semver(tag: &str) -> Option<(u32, u32, u32)> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

pub fn parse_sha256_sums(content: &str, filename: &str) -> Option<String> {
    let target = filename.to_ascii_lowercase();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if hash.len() == 64 && name.to_ascii_lowercase().ends_with(&target) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn verify_sha256_bytes(data: &[u8], expected_hex: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let actual = hex_encode(&hasher.finalize());
    actual.eq_ignore_ascii_case(expected_hex.trim())
}

#[derive(Debug, Clone)]
pub enum UpdateProgress {
    Downloading { downloaded: u64, total: Option<u64> },
    VerifyingHash,
    Applying,
}

pub fn progress_ratio(downloaded: u64, total: Option<u64>) -> Option<f32> {
    let t = total?;
    if t == 0 {
        return None;
    }
    Some((downloaded as f32 / t as f32).clamp(0.0, 1.0))
}

fn http_get_bytes(url: &str, accept_header: Option<&str>) -> Result<Vec<u8>, String> {
    http_get_bytes_with_progress(url, accept_header, |_, _| {})
}

fn http_get_bytes_with_progress<F>(
    url: &str,
    accept_header: Option<&str>,
    mut on_progress: F,
) -> Result<Vec<u8>, String>
where
    F: FnMut(u64, Option<u64>),
{
    let mut wide_url = to_wide_null(url);
    let mut host_buf = vec![0u16; 256];
    let mut path_buf = vec![0u16; 2048];

    let mut uc = URL_COMPONENTS {
        dwStructSize: size_of::<URL_COMPONENTS>() as u32,
        lpszScheme: null_mut(),
        dwSchemeLength: 0,
        nScheme: 0,
        lpszHostName: host_buf.as_mut_ptr(),
        dwHostNameLength: host_buf.len() as u32,
        nPort: 0,
        lpszUserName: null_mut(),
        dwUserNameLength: 0,
        lpszPassword: null_mut(),
        dwPasswordLength: 0,
        lpszUrlPath: path_buf.as_mut_ptr(),
        dwUrlPathLength: path_buf.len() as u32,
        lpszExtraInfo: null_mut(),
        dwExtraInfoLength: 0,
    };

    let cracked = unsafe { WinHttpCrackUrl(wide_url.as_mut_ptr(), 0, 0, &mut uc) };
    if cracked == 0 {
        return Err(format!("URL ayrıştırılamadı: {url}"));
    }

    let host_len = uc.dwHostNameLength as usize;
    let path_len = uc.dwUrlPathLength as usize;
    let host_w: Vec<u16> = host_buf[..host_len].iter().copied().chain(std::iter::once(0)).collect();
    let path_w: Vec<u16> = if path_len > 0 {
        path_buf[..path_len].iter().copied().chain(std::iter::once(0)).collect()
    } else {
        to_wide_null("/")
    };

    let ua = to_wide_null(&format!("USB-HDD-DISK-SECURITY-X/{APP_VERSION}"));
    let session = unsafe {
        WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            null(),
            null(),
            0,
        )
    };
    if session.is_null() {
        return Err(format!("WinHttpOpen başarısız (kod: {})", unsafe { GetLastError() }));
    }
    let _session = WinHttpHandle(session);

    // Enable TLS 1.2 + TLS 1.1 on Windows 7/8/10/11 (ignore if unpatched Win7 rejects flag).
    let mut tls_flags: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1;
    unsafe {
        WinHttpSetOption(
            session,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            &mut tls_flags as *mut u32 as *mut _,
            size_of::<u32>() as u32,
        );
    }

    let conn = unsafe { WinHttpConnect(session, host_w.as_ptr(), uc.nPort, 0) };
    if conn.is_null() {
        return Err(format!("Sunucuya bağlanılamadı (kod: {})", unsafe { GetLastError() }));
    }
    let _conn = WinHttpHandle(conn);

    let verb = to_wide_null("GET");
    let flags = if uc.nPort == 443 || url.starts_with("https://") {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    let req = unsafe {
        WinHttpOpenRequest(
            conn,
            verb.as_ptr(),
            path_w.as_ptr(),
            null(),
            WINHTTP_NO_REFERER,
            null_mut(),
            flags,
        )
    };
    if req.is_null() {
        return Err(format!("HTTP isteği açılamadı (kod: {})", unsafe { GetLastError() }));
    }
    let _req = WinHttpHandle(req);

    let mut redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    unsafe {
        WinHttpSetOption(
            req,
            WINHTTP_OPTION_REDIRECT_POLICY,
            &mut redirect_policy as *mut u32 as *mut _,
            size_of::<u32>() as u32,
        );
    }

    let headers_w = accept_header.map(|h| to_wide_null(&format!("Accept: {h}\r\n")));
    let (hdr_ptr, hdr_len) = match &headers_w {
        Some(w) => (w.as_ptr(), (w.len() - 1) as u32),
        None => (WINHTTP_NO_ADDITIONAL_HEADERS, 0),
    };

    let sent = unsafe { WinHttpSendRequest(req, hdr_ptr, hdr_len, null_mut(), 0, 0, 0) };
    if sent == 0 {
        return Err(format!(
            "Ağ isteği gönderilemedi (kod: {}). İnternet veya TLS 1.2 bağlantısını kontrol edin.",
            unsafe { GetLastError() }
        ));
    }

    if unsafe { WinHttpReceiveResponse(req, null_mut()) } == 0 {
        return Err(format!(
            "Sunucudan yanıt alınamadı (kod: {})",
            unsafe { GetLastError() }
        ));
    }

    let mut status_code: u32 = 0;
    let mut status_size: u32 = size_of::<u32>() as u32;
    unsafe {
        WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut status_code as *mut u32 as *mut _,
            &mut status_size,
            null_mut(),
        );
    }
    if status_code >= 400 {
        return Err(format!("GitHub API HTTP {status_code} döndürdü."));
    }

    let mut content_len: u32 = 0;
    let mut len_size: u32 = size_of::<u32>() as u32;
    let total_bytes: Option<u64> = unsafe {
        if WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut content_len as *mut u32 as *mut _,
            &mut len_size,
            null_mut(),
        ) != 0
            && content_len > 0
        {
            Some(content_len as u64)
        } else {
            None
        }
    };

    let mut body = match total_bytes {
        Some(t) if t <= 64 * 1024 * 1024 => Vec::with_capacity(t as usize),
        _ => Vec::new(),
    };
    on_progress(0, total_bytes);
    loop {
        let mut avail: u32 = 0;
        if unsafe { WinHttpQueryDataAvailable(req, &mut avail) } == 0 {
            return Err("Yanıt verisi sorgulanamadı".to_string());
        }
        if avail == 0 {
            break;
        }
        let mut chunk = vec![0u8; avail as usize];
        let mut read_bytes: u32 = 0;
        if unsafe {
            WinHttpReadData(
                req,
                chunk.as_mut_ptr() as *mut _,
                avail,
                &mut read_bytes,
            )
        } == 0
        {
            return Err("Yanıt verisi okunamadı".to_string());
        }
        if read_bytes == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read_bytes as usize]);
        on_progress(body.len() as u64, total_bytes);
    }

    Ok(body)
}

pub fn check_latest_release(
    owner: &str,
    repo: &str,
    current_version: &str,
) -> Result<UpdateCheckResult, String> {
    let owner = owner.trim();
    let repo = repo.trim();
    if owner.is_empty() || owner == "YOUR_GITHUB_USERNAME" || repo.is_empty() {
        return Err(
            "GitHub kullanıcı adı henüz ayarlanmadı. Güncelleme ayarlarından GitHub repo bilgisini girin."
                .to_string(),
        );
    }

    let api_url = format!("https://api.github.com/repos/{owner}/{repo}/releases/latest");
    let raw = http_get_bytes(&api_url, Some("application/vnd.github+json"))?;
    let json: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("GitHub yanıtı ayrıştırılamadı: {e}"))?;

    let tag_name = json["tag_name"]
        .as_str()
        .ok_or_else(|| "Release tag_name alanı bulunamadı".to_string())?
        .to_string();
    let latest_ver = tag_name.trim_start_matches(['v', 'V']).to_string();

    if !is_newer_version(current_version, &tag_name) {
        return Ok(UpdateCheckResult::UpToDate {
            current: current_version.to_string(),
            latest: latest_ver,
        });
    }

    let html_url = json["html_url"].as_str().unwrap_or("").to_string();
    let release_notes = json["body"].as_str().unwrap_or("").to_string();

    let mut exe_asset_name = None;
    let mut exe_download_url = None;
    let mut sums_download_url = None;

    if let Some(assets) = json["assets"].as_array() {
        for asset in assets {
            let name = asset["name"].as_str().unwrap_or("");
            let dl = asset["browser_download_url"].as_str().unwrap_or("");
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".exe") && exe_download_url.is_none() {
                exe_asset_name = Some(name.to_string());
                exe_download_url = Some(dl.to_string());
            } else if lower == "sha256sums.txt" {
                sums_download_url = Some(dl.to_string());
            }
        }
    }

    Ok(UpdateCheckResult::UpdateAvailable(ReleaseInfo {
        tag_name,
        version: latest_ver,
        html_url,
        release_notes,
        exe_asset_name,
        exe_download_url,
        sums_download_url,
    }))
}

pub fn download_and_apply_update(release: &ReleaseInfo) -> Result<(), String> {
    download_and_apply_update_with_progress(release, |_| {})
}

pub fn download_and_apply_update_with_progress<F>(
    release: &ReleaseInfo,
    mut on_progress: F,
) -> Result<(), String>
where
    F: FnMut(UpdateProgress),
{
    let exe_url = release
        .exe_download_url
        .as_deref()
        .ok_or_else(|| "Sürümde .exe indirme eki bulunamadı.".to_string())?;
    let asset_name = release
        .exe_asset_name
        .as_deref()
        .unwrap_or("UsbHddDiskSecurityX.exe");

    let exe_bytes = http_get_bytes_with_progress(exe_url, Some("application/octet-stream"), |d, t| {
        on_progress(UpdateProgress::Downloading {
            downloaded: d,
            total: t,
        });
    })?;
    if exe_bytes.len() < 64 * 1024 || &exe_bytes[..2] != b"MZ" {
        return Err("İndirilen dosya geçerli bir Windows çalıştırılabilir dosyası değil.".to_string());
    }

    on_progress(UpdateProgress::VerifyingHash);
    if let Some(sums_url) = release.sums_download_url.as_deref() {
        let sums_bytes = http_get_bytes(sums_url, Some("text/plain"))?;
        let sums_text = String::from_utf8_lossy(&sums_bytes);
        let expected_hash = parse_sha256_sums(&sums_text, asset_name).ok_or_else(|| {
            format!("SHA256SUMS.txt içinde {asset_name} için özet bulunamadı; güvenlik nedeniyle iptal edildi.")
        })?;
        if !verify_sha256_bytes(&exe_bytes, &expected_hash) {
            return Err(
                "İndirilen güncellemenin SHA-256 doğrulaması başarısız! Dosya değiştirilmiş olabilir."
                    .to_string(),
            );
        }
    }

    on_progress(UpdateProgress::Applying);
    let current_exe =
        std::env::current_exe().map_err(|e| format!("Mevcut exe yolu alınamadı: {e}"))?;
    let backup_exe = PathBuf::from(format!("{}.bak", current_exe.display()));
    let temp_new = PathBuf::from(format!("{}.new", current_exe.display()));

    if let Err(e) = fs::write(&temp_new, &exe_bytes) {
        if e.raw_os_error() == Some(19) || e.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(
                "Programın bulunduğu USB salt-okunur kilitli olduğu için güncelleme yazılamadı. Önce diski Bakım Moduna alıp 'Tekrar Dene'ye basın."
                    .to_string(),
            );
        }
        return Err(format!("Yeni güncelleme dosyası yazılamadı: {e}"));
    }
    let _ = fs::remove_file(&backup_exe);

    fs::rename(&current_exe, &backup_exe).map_err(|e| {
        let _ = fs::remove_file(&temp_new);
        format!("Mevcut program yedeklenemedi: {e}")
    })?;

    if let Err(e) = fs::rename(&temp_new, &current_exe) {
        let _ = fs::rename(&backup_exe, &current_exe);
        return Err(format!("Yeni sürüm yerine taşınamadı: {e}"));
    }

    let mut cmdline = to_wide_null(&format!("\"{}\" --cleanup-old", current_exe.display()));
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let spawned = unsafe {
        CreateProcessW(
            null(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            0,
            0,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    if spawned != 0 {
        unsafe {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        std::process::exit(0);
    }

    Ok(())
}

pub fn cleanup_old_backup_if_requested() {
    if !std::env::args().any(|a| a == "--cleanup-old") {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let bak = PathBuf::from(format!("{}.bak", exe.display()));
        for _ in 0..10 {
            if !bak.exists() || fs::remove_file(&bak).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("1.0.0", "v1.0.1"));
        assert!(is_newer_version("1.0.0", "1.1.0"));
        assert!(!is_newer_version("1.2.0", "v1.2.0"));
        assert!(!is_newer_version("1.2.1", "v1.2.0"));
    }

    #[test]
    fn sha256_sums_parser_and_verifier() {
        let sample = b"hello security x";
        let mut h = Sha256::new();
        h.update(sample);
        let hex = hex_encode(&h.finalize());
        let sums = format!("{hex}  UsbHddDiskSecurityX.exe\n");
        let parsed = parse_sha256_sums(&sums, "UsbHddDiskSecurityX.exe").unwrap();
        assert!(verify_sha256_bytes(sample, &parsed));
        assert!(!verify_sha256_bytes(b"tampered", &parsed));
    }

    #[test]
    fn progress_ratio_clamps_properly() {
        assert_eq!(progress_ratio(0, None), None);
        assert_eq!(progress_ratio(50, Some(0)), None);
        assert_eq!(progress_ratio(50, Some(100)), Some(0.5));
        assert_eq!(progress_ratio(150, Some(100)), Some(1.0));
    }
}
