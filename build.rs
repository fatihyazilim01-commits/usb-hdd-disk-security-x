use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=assets/app.manifest");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let res_file = out_dir.join("app.res");
    let rc_path = Path::new("assets/app.rc");

    let rc_exe = find_rc_exe().expect(
        "Windows SDK resource compiler (rc.exe) not found. Install Visual Studio C++ Build Tools with Windows SDK.",
    );

    let mut cmd = Command::new(&rc_exe);
    cmd.arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg("/I")
        .arg("assets");

    if let Some(include_dirs) = find_windows_sdk_includes() {
        for dir in include_dirs {
            cmd.arg("/I").arg(dir);
        }
    }

    cmd.arg(rc_path);

    let status = cmd.status().expect("Failed to execute rc.exe");
    if !status.success() {
        panic!("rc.exe failed with status: {}", status);
    }

    println!("cargo:rustc-link-arg-bin=UsbHddDiskSecurityX=/SWAPRUN:CD");
    println!("cargo:rustc-link-arg-bin=UsbHddDiskSecurityX={}", res_file.display());
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(path) = env::var("PATH") {
        for dir in env::split_paths(&path) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let kits_roots = [
        PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin"),
        PathBuf::from(r"C:\Program Files\Windows Kits\10\bin"),
    ];

    for root in &kits_roots {
        if !root.is_dir() {
            continue;
        }
        let mut versions: Vec<PathBuf> = fs::read_dir(root)
            .ok()?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for ver in versions {
            let candidate = ver.join("x64").join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_windows_sdk_includes() -> Option<Vec<PathBuf>> {
    let kits_inc = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\Include");
    if !kits_inc.is_dir() {
        return None;
    }
    let mut versions: Vec<PathBuf> = fs::read_dir(&kits_inc)
        .ok()?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    for ver in versions {
        let um = ver.join("um");
        let shared = ver.join("shared");
        if um.is_dir() && shared.is_dir() {
            return Some(vec![um, shared]);
        }
    }
    None
}
