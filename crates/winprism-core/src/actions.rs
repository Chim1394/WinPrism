//! Reversible, backup-first action & legal OS recovery executor for WinPrism.
//! - Pre-checks Administrator privileges before any system modification.
//! - Stores .reg backups + manifest.json under %LOCALAPPDATA%\WinPrism\backups\.
//! - Uses only official Microsoft-signed system binaries (DISM / SFC / sc / reg) for OS recovery.

use crate::model::json_str;
use crate::scanner::decode_os_bytes;
use crate::win_reg::{RegKey, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut std::ffi::c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[derive(Debug, Clone)]
pub struct ActionResult {
    pub success: bool,
    pub message: String,
    pub backup_path: Option<PathBuf>,
}

/// Relaunches the current executable with official Windows UAC elevation ("runas"),
/// optionally preserving the active tab (`--tab=sfc` etc.) without forcing an unsolicited rescan.
pub fn relaunch_current_exe_as_admin(target_tab: Option<&str>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {}", e))?;
    let dir = exe.parent().unwrap_or_else(|| Path::new("."));

    let param_str = match target_tab {
        Some(t) if matches!(t, "audit" | "privacy" | "inspect" | "guard" | "sfc" | "backups") => {
            format!("--tab={}", t)
        }
        _ => String::new(),
    };
    let op_w = to_wide_null(OsStr::new("runas"));
    let file_w = to_wide_null(exe.as_os_str());
    let params_w = to_wide_null(OsStr::new(&param_str));
    let dir_w = to_wide_null(dir.as_os_str());

    // SAFETY: All pointers are NUL-terminated UTF-16 buffers alive for the duration of ShellExecuteW.
    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op_w.as_ptr(),
            file_w.as_ptr(),
            if param_str.is_empty() { std::ptr::null() } else { params_w.as_ptr() },
            dir_w.as_ptr(),
            1, // SW_SHOWNORMAL
        )
    };

    if ret > 32 {
        Ok(())
    } else {
        Err("已取消管理员提权，当前继续保持安全只读模式。".to_string())
    }
}

/// Returns true if the current process holds Administrator privileges.
pub fn is_administrator() -> bool {
    // Reads the process token directly. (The old `net session` probe wrongly reported
    // "not admin" on machines where the Server service is stopped or disabled.)
    crate::sys::is_process_elevated()
}

/// Default backup root: %LOCALAPPDATA%\WinPrism\backups (fallback: ./backups).
pub fn default_backup_root() -> PathBuf {
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local_app).join("WinPrism").join("backups")
    } else {
        PathBuf::from("backups")
    }
}

/// Creates a millisecond-timestamped backup directory with an escaped manifest.json record.
pub fn create_backup_session(backup_root: &Path, action_name: &str) -> Result<PathBuf, String> {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let dir = backup_root.join(format!("backup_{}", ts_ms));
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create backup dir: {}", e))?;
    let manifest = format!(
        "{{\n  \"created_unix_ms\": {},\n  \"action\": {},\n  \"tool\": \"WinPrism v{}\"\n}}\n",
        ts_ms,
        json_str(action_name),
        env!("CARGO_PKG_VERSION")
    );
    let _ = fs::write(dir.join("manifest.json"), manifest);
    Ok(dir)
}

/// Removes a session created by `create_backup_session` when the action backed nothing up
/// (refused, item missing, failed before any change), so it does not show up as a rollback entry.
/// Only removes a directory whose sole content is `manifest.json`; returns true if it was removed.
pub fn discard_session_if_empty(dir: &Path) -> bool {
    let names: Vec<_> = match fs::read_dir(dir) {
        Ok(rd) => rd.flatten().map(|e| e.file_name()).collect(),
        Err(_) => return false,
    };
    if names.len() != 1 || names[0] != "manifest.json" {
        return false;
    }
    fs::remove_file(dir.join("manifest.json")).is_ok() && fs::remove_dir(dir).is_ok()
}

pub fn backup_registry_key(reg_key: &str, backup_dir: &Path, label: &str) -> Result<PathBuf, String> {
    let safe_label: String = label
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    let out_file = backup_dir.join(format!("{}.reg", safe_label));
    let out = crate::sys::system_command("reg")
        .args(["export", reg_key, &out_file.to_string_lossy(), "/y"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke reg export: {}", e))?;

    if out.status.success() {
        Ok(out_file)
    } else {
        Err(decode_os_bytes(&out.stderr).trim().to_string())
    }
}

/// Validates that a Windows service key name contains no path traversal or shell metacharacters.
pub fn validate_service_name(service_name: &str) -> Result<(), String> {
    let s = service_name.trim();
    if s.is_empty() || s.len() > 256 {
        return Err("无效的服务名称。".to_string());
    }
    if s.contains("..")
        || s.contains('\\')
        || s.contains('/')
        || s.contains('"')
        || s.contains('&')
        || s.contains('|')
        || s.contains(';')
        || s.contains('\0')
    {
        return Err(format!("安全拦截：服务名称 '{}' 包含非法字符。", s));
    }
    Ok(())
}

/// Hardcoded ironclad guard: prevents WinPrism from EVER disabling critical Windows OS services
/// or Ring 0 kernel/file-system drivers (which could cause BSOD or unbootable Windows).
pub fn is_critical_windows_service_name(service_name: &str) -> bool {
    matches!(
        service_name.trim().to_lowercase().as_str(),
        "rpcss"
            | "dcomlaunch"
            | "lsm"
            | "wininit"
            | "eventlog"
            | "plugplay"
            | "power"
            | "profsvc"
            | "samss"
            | "lanmanworkstation"
            | "lanmanserver"
            | "dhcp"
            | "dnscache"
            | "bfe"
            | "mpssvc"
            | "windefend"
            | "securityhealthservice"
            | "wuauserv"
            | "trustedinstaller"
            | "audiosrv"
            | "audioendpointbuilder"
            | "shellhwdetection"
            | "wpnservice"
            | "cryptsvc"
            | "bits"
            | "schedule"
            | "systemeventsbroker"
            | "usermanager"
            | "wlansvc"
            | "netman"
            | "nlasvc"
            | "nsi"
            | "termservice"
            | "appinfo"
            | "brokerinfrastructure"
            | "coremessagingregistrar"
            | "deviceinstall"
            | "fontcache"
            | "gpsvc"
            | "iphlpsvc"
            | "staterepository"
            | "tokenbroker"
            | "vaultsvc"
            | "wcmsvc"
            | "winmgmt"
    )
}

/// Inspects the live service registry entry via native Win32 UTF-16 API before mutation
/// to refuse ALL kernel/file-system drivers (Type < 0x10) and native Windows system binaries.
fn verify_service_safe_to_disable(service_name: &str) -> Result<(), String> {
    validate_service_name(service_name)?;
    if is_critical_windows_service_name(service_name) {
        return Err(format!(
            "安全保护拦截：'{}' 属于 Windows 核心系统服务，WinPrism 禁止禁用此类关键服务以防止系统异常。",
            service_name
        ));
    }

    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{}", service_name);
    let Some(svc_key) = RegKey::open(HKEY_LOCAL_MACHINE, &subkey) else {
        return Err(format!("安全保护拦截：无法读取服务 '{}' 的注册表信息，已中止操作。", service_name));
    };

    if let Some(svc_type) = svc_key.get_dword("Type") {
        // 0x1=KERNEL_DRIVER, 0x2=FILE_SYSTEM_DRIVER, 0x4=ADAPTER, 0x8=RECOGNIZER_DRIVER
        if svc_type < 0x10 {
            return Err(format!(
                "安全保护拦截：'{}' 属于 Ring 0 内核/文件系统驱动（Type={}），直接禁用可能导致蓝屏或无法开机，WinPrism 已拒绝此操作。",
                service_name, svc_type
            ));
        }
    }

    if let Some(img) = svc_key.get_string("ImagePath") {
        let low = img.to_lowercase();
        if low.contains(r"\windows\system32\")
            || low.contains(r"\windows\syswow64\")
            || low.contains(r"\systemroot\")
            || low.contains("svchost.exe")
        {
            return Err(format!(
                "安全保护拦截：'{}' 指向 Windows 原生系统目录或 svchost.exe，WinPrism 拒绝禁用系统原生服务。",
                service_name
            ));
        }
    }
    Ok(())
}

pub fn disable_service_with_backup(service_name: &str, backup_dir: &Path) -> ActionResult {
    if let Err(guard_msg) = verify_service_safe_to_disable(service_name) {
        return ActionResult {
            success: false,
            message: guard_msg,
            backup_path: None,
        };
    }

    if !is_administrator() {
        return ActionResult {
            success: false,
            message: "需要管理员权限：请右键以“管理员身份运行”终端后再执行禁用服务操作。".to_string(),
            backup_path: None,
        };
    }

    let reg_key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", service_name);
    let backup = match backup_registry_key(&reg_key, backup_dir, &format!("svc_{}", service_name)) {
        Ok(p) => p,
        Err(e) => {
            return ActionResult {
                success: false,
                message: format!("备份失败，已中止禁用服务 '{}': {}", service_name, e),
                backup_path: None,
            }
        }
    };

    let _ = crate::sys::system_command("sc")
        .args(["stop", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let cfg = crate::sys::system_command("sc")
        .args(["config", service_name, "start=", "disabled"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match cfg {
        Ok(o) if o.status.success() => ActionResult {
            success: true,
            message: format!("已安全禁用服务 '{}'（已提前导出 .reg 备份，随时可 rollback 回滚）。", service_name),
            backup_path: Some(backup),
        },
        Ok(o) => ActionResult {
            success: false,
            message: format!(
                "禁用服务 '{}' 被系统拒绝（该服务可能受内核级自我保护，如需彻底移除建议在 Windows 安全模式下执行）: {}",
                service_name,
                decode_os_bytes(&o.stdout).trim()
            ),
            backup_path: Some(backup),
        },
        Err(e) => ActionResult {
            success: false,
            message: format!("调用 sc.exe 失败: {}", e),
            backup_path: Some(backup),
        },
    }
}

/// Windows default start type for the core services WinPrism can restore.
/// Windows Update (`wuauserv`) and BITS ship as Manual (trigger start), not Automatic.
pub fn default_start_type_for(service_name: &str) -> &'static str {
    match service_name.trim().to_ascii_lowercase().as_str() {
        "wuauserv" | "bits" | "trustedinstaller" | "wlansvc" => "demand",
        _ => "auto",
    }
}

/// True when the HKCU screensaver points outside the Windows system directories.
fn has_third_party_screensaver() -> bool {
    RegKey::open(HKEY_CURRENT_USER, r"Control Panel\Desktop")
        .and_then(|k| k.get_string("SCRNSAVE.EXE"))
        .map(|scr| {
            let low = scr.to_lowercase();
            !scr.trim().is_empty()
                && !low.contains(r"\windows\system32\")
                && !low.contains(r"\windows\syswow64\")
        })
        .unwrap_or(false)
}

pub fn restore_service_auto(service_name: &str, backup_dir: &Path) -> ActionResult {
    if let Err(msg) = validate_service_name(service_name) {
        return ActionResult {
            success: false,
            message: msg,
            backup_path: None,
        };
    }
    if !is_administrator() {
        return ActionResult {
            success: false,
            message: "需要管理员权限：请以管理员身份运行后再恢复系统服务。".to_string(),
            backup_path: None,
        };
    }
    let reg_key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", service_name);
    let backup = backup_registry_key(&reg_key, backup_dir, &format!("restore_svc_{}", service_name)).ok();

    let start_type = default_start_type_for(service_name);
    let cfg = crate::sys::system_command("sc")
        .args(["config", service_name, "start=", start_type])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match cfg {
        Ok(o) if o.status.success() => {
            let _ = crate::sys::system_command("sc")
                .args(["start", service_name])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            ActionResult {
                success: true,
                message: format!(
                    "已将系统服务 '{}' 恢复为 Windows 默认启动类型（{}）并尝试启动。",
                    service_name,
                    if start_type == "auto" { "自动" } else { "手动/按需触发" }
                ),
                backup_path: backup,
            }
        }
        Ok(o) => ActionResult {
            success: false,
            message: format!("恢复服务 '{}' 失败: {}", service_name, decode_os_bytes(&o.stdout).trim()),
            backup_path: backup,
        },
        Err(e) => ActionResult {
            success: false,
            message: format!("调用 sc.exe 失败: {}", e),
            backup_path: backup,
        },
    }
}

/// Restores disabled Windows core services (SMTC/Audio/Update/Firewall) and resets third-party screensaver / Shell overrides.
pub fn repair_core_defaults(backup_dir: &Path) -> Vec<ActionResult> {
    if !is_administrator() {
        return vec![ActionResult {
            success: false,
            message: "需要管理员权限：请以管理员身份运行 winprism.exe repair-core。".to_string(),
            backup_path: None,
        }];
    }

    let mut results = Vec::new();
    for svc in ["Audiosrv", "AudioEndpointBuilder", "ShellHWDetection", "WpnService", "wuauserv", "mpssvc"] {
        results.push(restore_service_auto(svc, backup_dir));
    }

    // Backup and clear SCRNSAVE.EXE only when it points outside the Windows system directories;
    // a built-in screensaver the user picked is left untouched.
    if !has_third_party_screensaver() {
        return results;
    }
    let _ = backup_registry_key(r"HKCU\Control Panel\Desktop", backup_dir, "desktop_screensaver");
    let del_scr = crate::sys::system_command("reg")
        .args(["delete", r"HKCU\Control Panel\Desktop", "/v", "SCRNSAVE.EXE", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Ok(o) = del_scr {
        if o.status.success() {
            results.push(ActionResult {
                success: true,
                message: "已清除第三方待机屏保配置（SCRNSAVE.EXE），恢复系统默认待机行为。".to_string(),
                backup_path: Some(backup_dir.join("desktop_screensaver.reg")),
            });
        }
    }

    results
}

/// Surgical single-item fix: backs up and clears ONLY HKCU\Control Panel\Desktop\SCRNSAVE.EXE.
pub fn clear_screensaver_with_backup(backup_dir: &Path) -> ActionResult {
    let backup = backup_registry_key(r"HKCU\Control Panel\Desktop", backup_dir, "desktop_screensaver").ok();
    match crate::sys::system_command("reg")
        .args(["delete", r"HKCU\Control Panel\Desktop", "/v", "SCRNSAVE.EXE", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => {
            let _ = crate::sys::system_command("reg")
                .args([
                    "add",
                    r"HKCU\Control Panel\Desktop",
                    "/v",
                    "ScreenSaveActive",
                    "/t",
                    "REG_SZ",
                    "/d",
                    "0",
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            ActionResult {
                success: true,
                message: "已备份并清除第三方待机屏保（SCRNSAVE.EXE + ScreenSaveActive=0），未触碰其他任何设置。".to_string(),
                backup_path: backup,
            }
        }
        Ok(o) => ActionResult {
            success: false,
            message: format!("清除 SCRNSAVE.EXE 失败: {}", decode_os_bytes(&o.stderr).trim()),
            backup_path: backup,
        },
        Err(e) => ActionResult {
            success: false,
            message: format!("调用 reg.exe 失败: {}", e),
            backup_path: backup,
        },
    }
}

/// Surgical single-item fix: backs up and restores ONLY Winlogon\Shell back to explorer.exe.
pub fn restore_winlogon_shell_with_backup(backup_dir: &Path) -> ActionResult {
    if !is_administrator() {
        return ActionResult {
            success: false,
            message: "需要管理员权限：请右键以管理员身份运行 WinPrism 后再恢复 Winlogon\\Shell。".to_string(),
            backup_path: None,
        };
    }
    let key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let backup = backup_registry_key(key, backup_dir, "winlogon_shell").ok();
    match crate::sys::system_command("reg")
        .args(["add", key, "/v", "Shell", "/t", "REG_SZ", "/d", "explorer.exe", "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => ActionResult {
            success: true,
            message: "已备份并仅恢复 Winlogon\\Shell 为默认 explorer.exe。".to_string(),
            backup_path: backup,
        },
        Ok(o) => ActionResult {
            success: false,
            message: format!("恢复 Winlogon\\Shell 失败: {}", decode_os_bytes(&o.stderr).trim()),
            backup_path: backup,
        },
        Err(e) => ActionResult {
            success: false,
            message: format!("调用 reg.exe 失败: {}", e),
            backup_path: backup,
        },
    }
}

#[derive(Debug, Clone)]
pub struct SfcVerdict {
    pub ok: bool,
    pub clean: bool,
    pub has_violations: bool,
    pub summary_zh: String,
    pub summary_en: String,
    pub detail: String,
}

/// Decodes Windows `sfc.exe` stdout, which is native UTF-16LE on modern Windows (including zh-CN).
fn decode_sfc_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let slice = if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        &bytes[2..]
    } else {
        bytes
    };
    let u16s: Vec<u16> = slice
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .filter(|&w| w != 0)
        .collect();
    let text = String::from_utf16_lossy(&u16s);
    // Sanity fallback if an environment ever emits pure ASCII/ANSI instead of UTF-16LE
    if text.contains('\u{FFFD}') && !bytes.contains(&0) {
        decode_os_bytes(bytes)
    } else {
        text
    }
}

/// Extracts the highest percentage (0..=100) seen in an sfc output chunk.
fn extract_percent(text: &str) -> Option<u8> {
    let mut best: Option<u8> = None;
    let bytes = text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'%' {
            let mut end = i;
            while end > 0 && bytes[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            let mut start = end;
            while start > 0 && bytes[start - 1].is_ascii_digit() {
                start -= 1;
            }
            if start < end {
                if let Ok(n) = text[start..end].parse::<u8>() {
                    if n <= 100 {
                        best = Some(best.map_or(n, |prev| prev.max(n)));
                    }
                }
            }
        }
    }
    best
}

/// Strictly read-only OS core file integrity check via official `sfc /verifyonly`,
/// streaming real-time progress (0..=100) and returning a clear human verdict.
pub fn verify_os_files_readonly_with_progress<F: FnMut(u8)>(mut on_progress: F) -> SfcVerdict {
    use std::io::Read;
    use std::process::Stdio;

    if !is_administrator() {
        return SfcVerdict {
            ok: false,
            clean: false,
            has_violations: false,
            summary_zh: "需要管理员权限才能运行微软官方 sfc /verifyonly 校验。".to_string(),
            summary_en: "Administrator privileges are required to run official Microsoft sfc /verifyonly.".to_string(),
            detail: String::new(),
        };
    }

    on_progress(2);
    let mut child = match crate::sys::system_command("sfc")
        .arg("/verifyonly")
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return SfcVerdict {
                ok: false,
                clean: false,
                has_violations: false,
                summary_zh: format!("无法启动 sfc.exe: {}", e),
                summary_en: format!("Failed to launch sfc.exe: {}", e),
                detail: String::new(),
            };
        }
    };

    let mut all_bytes = Vec::new();
    let mut last_pct = 2u8;
    if let Some(mut stdout) = child.stdout.take() {
        let mut buf = [0u8; 512];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 {
                break;
            }
            all_bytes.extend_from_slice(&buf[..n]);
            let chunk_text = decode_sfc_bytes(&buf[..n]);
            if let Some(p) = extract_percent(&chunk_text) {
                if p > last_pct {
                    last_pct = p;
                    on_progress(p);
                }
            }
        }
    }

    let status = child.wait();
    on_progress(100);

    let full_text = decode_sfc_bytes(&all_bytes);
    // Keep only non-progress verdict lines (drop noisy "验证已完成 X%" progress ticks)
    let meaningful: Vec<String> = full_text
        .lines()
        .map(|l| l.trim().replace('\r', ""))
        .filter(|l| !l.is_empty() && !l.contains('%'))
        .collect();
    let detail = if meaningful.is_empty() {
        full_text.trim().to_string()
    } else {
        meaningful.join("\n")
    };

    let low = detail.to_lowercase();
    let is_clean = low.contains("did not find any integrity violations")
        || detail.contains("未找到任何完整性冲突")
        || detail.contains("没有发现完整性冲突");
    let has_violations = !is_clean
        && (low.contains("found integrity violations")
            || detail.contains("找到了完整性冲突")
            || detail.contains("发现完整性冲突")
            || detail.contains("无法修复"));

    let exit_ok = status.map(|s| s.success()).unwrap_or(false);
    if is_clean {
        SfcVerdict {
            ok: true,
            clean: true,
            has_violations: false,
            summary_zh: "sfc 未发现系统核心文件的完整性问题，无需修复。".to_string(),
            summary_en: "sfc found no integrity violations in Windows core files. No repair needed.".to_string(),
            detail,
        }
    } else if has_violations {
        SfcVerdict {
            ok: true,
            clean: false,
            has_violations: true,
            summary_zh: "检测到部分 Windows 系统核心文件损坏或被改动。建议点击下方按钮调用微软官方 DISM + SFC 无损恢复原版文件。".to_string(),
            summary_en: "Windows Resource Protection found integrity violations. You can repair them safely using official Microsoft DISM + SFC below.".to_string(),
            detail,
        }
    } else {
        SfcVerdict {
            ok: exit_ok,
            clean: exit_ok,
            has_violations: false,
            summary_zh: if exit_ok {
                "微软官方 sfc /verifyonly 校验已完成，未发现明确异常。".to_string()
            } else {
                "sfc /verifyonly 未能正常完成（详情见下方官方输出）。".to_string()
            },
            summary_en: if exit_ok {
                "Official sfc /verifyonly completed cleanly.".to_string()
            } else {
                "sfc /verifyonly did not complete cleanly (see official output below).".to_string()
            },
            detail,
        }
    }
}

/// Strictly read-only OS core file integrity pre-check via official `sfc /verifyonly`.
pub fn verify_os_files_readonly() -> ActionResult {
    let v = verify_os_files_readonly_with_progress(|_| {});
    ActionResult {
        success: v.ok,
        message: if v.detail.is_empty() {
            v.summary_zh
        } else {
            format!("{}\n{}", v.summary_zh, v.detail)
        },
        backup_path: None,
    }
}

/// Opens an allowlisted WinPrism official URL in the user's default browser via ShellExecuteW.
pub fn open_external_url(url: &str) -> Result<(), String> {
    let allowed = url.starts_with("https://github.com/Chim1394/WinPrism")
        || url.starts_with("https://ashhub.app/")
        || url.starts_with("https://ashhub.cn/")
        || url.starts_with("https://soft.ashhub.cn/");
    if !allowed {
        return Err("仅允许打开 WinPrism 官方项目与镜像链接。".to_string());
    }
    let op_w = to_wide_null(OsStr::new("open"));
    let url_w = to_wide_null(OsStr::new(url));
    // SAFETY: NUL-terminated UTF-16 buffers live through ShellExecuteW.
    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op_w.as_ptr(),
            url_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
        )
    };
    if ret > 32 {
        Ok(())
    } else {
        Err(format!("无法打开浏览器链接（错误码 {}）", ret))
    }
}

/// Legally repairs tampered or missing Windows OS core files using official Microsoft DISM + SFC,
/// reporting 2-stage progress to the caller.
pub fn repair_os_integrity_with_progress<F: FnMut(u8, &str)>(mut on_progress: F) -> Vec<ActionResult> {
    if !is_administrator() {
        return vec![ActionResult {
            success: false,
            message: "需要管理员权限：请切换管理员模式后再执行微软官方 DISM + SFC 修复。".to_string(),
            backup_path: None,
        }];
    }

    let mut results = Vec::new();
    on_progress(15, "步骤 1/2：正在运行微软官方 DISM /RestoreHealth 修复组件存储（需联网，约 2~4 分钟）...");
    match crate::sys::system_command("dism")
        .args(["/Online", "/Cleanup-Image", "/RestoreHealth"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => results.push(ActionResult {
            success: true,
            message: "DISM 组件存储修复完成。".to_string(),
            backup_path: None,
        }),
        Ok(o) => results.push(ActionResult {
            success: false,
            message: format!("DISM 返回退出码 {:?}（若当前处于断网环境，联网后重试即可）", o.status.code()),
            backup_path: None,
        }),
        Err(e) => results.push(ActionResult {
            success: false,
            message: format!("无法启动 DISM: {}", e),
            backup_path: None,
        }),
    }

    on_progress(60, "步骤 2/2：正在运行微软官方 sfc /scannow 恢复损坏的系统核心文件...");
    match crate::sys::system_command("sfc")
        .arg("/scannow")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => {
            let text = decode_sfc_bytes(&o.stdout);
            let tail: Vec<&str> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.contains('%'))
                .collect();
            let summary = if tail.is_empty() {
                format!("sfc /scannow 已完成（退出码 {:?}）。", o.status.code())
            } else {
                tail.join("\n")
            };
            results.push(ActionResult {
                success: o.status.success(),
                message: summary,
                backup_path: None,
            });
        }
        Err(e) => results.push(ActionResult {
            success: false,
            message: format!("无法启动 SFC: {}", e),
            backup_path: None,
        }),
    }

    on_progress(100, "微软官方 DISM + SFC 修复流程已完成");
    results
}

/// Legally repairs tampered or missing Windows OS core files using official Microsoft DISM + SFC.
pub fn repair_os_integrity() -> Vec<ActionResult> {
    repair_os_integrity_with_progress(|_, _| {})
}

pub fn is_allowed_startup_reg_key(reg_key: &str) -> bool {
    let norm = reg_key.trim().to_ascii_lowercase();
    matches!(
        norm.as_str(),
        r"hkcu\software\microsoft\windows\currentversion\run"
            | r"hklm\software\microsoft\windows\currentversion\run"
            | r"hklm\software\wow6432node\microsoft\windows\currentversion\run"
    )
}

pub fn is_protected_startup_value(value_name: &str) -> bool {
    let low = value_name.trim().to_ascii_lowercase();
    if low.is_empty() {
        return true;
    }
    const PROTECTED: &[&str] = &[
        "securityhealth",
        "windowsdefender",
        "onedrive",
        "ctfmon",
        "rthdvcpl",
        "rtkauduservice",
        "realtek",
        "nvbackend",
        "igfxtray",
        "syntpenh",
        "vboxtray",
    ];
    PROTECTED.iter().any(|p| low == *p || low.starts_with(p))
}

pub fn is_protected_scheduled_task(task_name: &str) -> bool {
    let t = task_name.trim();
    if t.is_empty() || t.contains('\0') || t.contains('\n') || t.contains('\r') {
        return true;
    }
    let low = t.to_ascii_lowercase();
    low.starts_with(r"\microsoft\")
        || low.starts_with(r"microsoft\")
        || low.starts_with(r"\windows\")
        || low.starts_with(r"windows\")
}

/// Safely removes a single third-party Run startup registry value after recording its exact
/// (reg_key, value_name, value_data) into `backup_dir/removed_startups.tsv`.
/// Never deletes any files on disk; 1-click rollback restores ONLY that exact single value
/// without touching sibling Run entries (zero AV self-defense conflict, zero dead-app resurrection).
pub fn disable_startup_entry_with_backup(
    reg_key: &str,
    value_name: &str,
    backup_dir: &Path,
) -> ActionResult {
    if !is_allowed_startup_reg_key(reg_key) {
        return ActionResult {
            success: false,
            message: format!("安全保护拦截：仅允许操作标准 Run 自启键，拒绝修改 {}", reg_key),
            backup_path: None,
        };
    }
    if is_protected_startup_value(value_name) {
        return ActionResult {
            success: false,
            message: format!("安全保护拦截：{} 属于受保护的系统/驱动自启项，拒绝移除。", value_name),
            backup_path: None,
        };
    }
    let norm_key = reg_key.trim();
    let is_hklm = norm_key.to_ascii_lowercase().starts_with("hklm\\");
    if is_hklm && !is_administrator() {
        return ActionResult {
            success: false,
            message: "需要管理员权限：移除 HKLM 系统级自启项请切换至管理员模式。".to_string(),
            backup_path: None,
        };
    }
    let subkey = norm_key.split_once('\\').map(|(_, s)| s).unwrap_or("");
    let hive = if is_hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let opened = RegKey::open(hive, subkey);
    let orig_type = if opened.as_ref().map(|k| k.is_expand_string(value_name)).unwrap_or(false) {
        "REG_EXPAND_SZ"
    } else {
        "REG_SZ"
    };
    let orig_data = match opened.and_then(|k| k.get_string(value_name)) {
        Some(v) => v,
        None => {
            return ActionResult {
                success: false,
                message: format!("未在 {} 中找到自启值「{}」（可能已移除）。", norm_key, value_name),
                backup_path: None,
            };
        }
    };

    let backup_path = backup_dir.join("removed_startups.tsv");
    let safe_val = orig_data.replace('\t', " ").replace(['\r', '\n'], "");
    let entry_line = format!("{}\t{}\t{}\t{}\n", norm_key, value_name, safe_val, orig_type);
    let mut existing = fs::read_to_string(&backup_path).unwrap_or_default();
    if !existing.contains(&entry_line) {
        existing.push_str(&entry_line);
        if let Err(e) = fs::write(&backup_path, existing) {
            return ActionResult {
                success: false,
                message: format!("写入自启单值备份失败，已中止操作: {}", e),
                backup_path: None,
            };
        }
    }

    let out = crate::sys::system_command("reg")
        .args(["delete", norm_key, "/v", value_name, "/f"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(o) if o.status.success() => ActionResult {
            success: true,
            message: format!("已安全取消开机自启「{}」（未删除任何程序或用户数据，已精准备份可回滚）。", value_name),
            backup_path: Some(backup_path),
        },
        Ok(o) => ActionResult {
            success: false,
            message: format!(
                "移除自启项 {} 失败: {}",
                value_name,
                decode_os_bytes(&o.stderr).trim()
            ),
            backup_path: Some(backup_path),
        },
        Err(e) => ActionResult {
            success: false,
            message: format!("调用 reg delete 失败: {}", e),
            backup_path: Some(backup_path),
        },
    }
}

/// Safely disables a single third-party scheduled task and records it in backup_dir/disabled_tasks.txt
/// so 1-click rollback re-enables it cleanly. Refuses all \Microsoft\* system tasks.
pub fn disable_scheduled_task_with_backup(task_name: &str, backup_dir: &Path) -> ActionResult {
    let trimmed = task_name.trim();
    if is_protected_scheduled_task(trimmed) {
        return ActionResult {
            success: false,
            message: format!("安全保护拦截：禁止禁用微软/Windows 系统计划任务 {}。", trimmed),
            backup_path: None,
        };
    }
    if !is_administrator() {
        return ActionResult {
            success: false,
            message: "需要管理员权限：禁用计划任务请切换至管理员模式。".to_string(),
            backup_path: None,
        };
    }
    let tn = if trimmed.starts_with('\\') {
        trimmed.to_string()
    } else {
        format!("\\{}", trimmed)
    };
    let out = crate::sys::system_command("schtasks")
        .args(["/Change", "/TN", &tn, "/DISABLE"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let log_path = backup_dir.join("disabled_tasks.txt");
            let mut existing = fs::read_to_string(&log_path).unwrap_or_default();
            if !existing.lines().any(|l| l.trim() == tn) {
                existing.push_str(&tn);
                existing.push('\n');
                let _ = fs::write(&log_path, existing);
            }
            ActionResult {
                success: true,
                message: format!("已安全禁用后台计划任务「{}」（已记录至备份，支持一键恢复）。", tn),
                backup_path: Some(log_path),
            }
        }
        Ok(o) => {
            let err_txt = decode_os_bytes(&o.stderr).trim().to_string();
            let out_txt = decode_os_bytes(&o.stdout).trim().to_string();
            let detail = if !err_txt.is_empty() { err_txt } else { out_txt };
            ActionResult {
                success: false,
                message: format!("禁用计划任务 {} 失败: {}", tn, detail),
                backup_path: None,
            }
        }
        Err(e) => ActionResult {
            success: false,
            message: format!("调用 schtasks 失败: {}", e),
            backup_path: None,
        },
    }
}

/// Registry areas WinPrism itself ever backs up. A `.reg` file touching anything else was not
/// written by WinPrism and is refused at rollback time.
fn is_allowed_backup_reg_section(section: &str) -> bool {
    let low = section.trim().trim_start_matches('-').to_ascii_lowercase();
    const SERVICES: &str = r"hkey_local_machine\system\currentcontrolset\services\";
    if let Some(rest) = low.strip_prefix(SERVICES) {
        return !rest.split('\\').next().unwrap_or("").is_empty();
    }
    low == r"hkey_current_user\control panel\desktop"
        || low.starts_with(r"hkey_current_user\control panel\desktop\")
        || low == r"hkey_local_machine\software\microsoft\windows nt\currentversion\winlogon"
        || low.starts_with(r"hkey_local_machine\software\microsoft\windows nt\currentversion\winlogon\")
}

/// Decodes a `.reg` file (UTF-16LE with BOM as written by `reg export`, or legacy ANSI/UTF-8).
fn read_reg_file_text(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    } else {
        Some(decode_os_bytes(&bytes))
    }
}

/// Validates that every `[HKEY_...]` section of a backup `.reg` file stays inside the areas
/// WinPrism backs up. Returns the first offending section on failure.
pub fn validate_backup_reg_scope(path: &Path) -> Result<(), String> {
    let text = read_reg_file_text(path).ok_or_else(|| "无法读取 .reg 备份文件".to_string())?;
    let mut sections = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            sections += 1;
            let inner = &t[1..t.len() - 1];
            if !is_allowed_backup_reg_section(inner) {
                return Err(inner.to_string());
            }
        }
    }
    if sections == 0 {
        return Err("(空文件或非注册表导出格式)".to_string());
    }
    Ok(())
}

/// Resolves `backup_dir` and confirms it is a direct child session of the WinPrism backup root.
fn confine_to_backup_root(backup_dir: &Path, backup_root: &Path) -> Result<PathBuf, String> {
    let canon_root = fs::canonicalize(backup_root).map_err(|_| "备份根目录不存在，无法执行回滚。".to_string())?;
    let canon_dir = fs::canonicalize(backup_dir).map_err(|_| "指定的备份目录不存在。".to_string())?;
    if canon_dir.parent() != Some(canon_root.as_path()) {
        return Err(format!(
            "安全保护拦截：仅允许回滚 WinPrism 备份目录（{}）下的备份会话，已拒绝 {}。",
            backup_root.display(),
            backup_dir.display()
        ));
    }
    Ok(canon_dir)
}

/// Rolls back one backup session. Enforced for EVERY front-end (GUI, CLI, local web console):
/// the directory must be a session directly under the WinPrism backup root, must carry a WinPrism
/// manifest, and every `.reg` file must stay inside the registry areas WinPrism backs up.
pub fn rollback_backup_dir(backup_dir: &Path) -> Vec<ActionResult> {
    rollback_backup_dir_in(backup_dir, &default_backup_root())
}

/// Same as [`rollback_backup_dir`] with an explicit backup root (used by tests).
pub fn rollback_backup_dir_in(backup_dir: &Path, backup_root: &Path) -> Vec<ActionResult> {
    let canon_dir = match confine_to_backup_root(backup_dir, backup_root) {
        Ok(d) => d,
        Err(msg) => {
            return vec![ActionResult {
                success: false,
                message: msg,
                backup_path: None,
            }]
        }
    };
    let backup_dir = canon_dir.as_path();
    let manifest_path = backup_dir.join("manifest.json");
    let manifest_valid = fs::read_to_string(&manifest_path)
        .map(|s| s.contains("\"tool\"") && s.contains("WinPrism"))
        .unwrap_or(false);
    if !manifest_valid {
        return vec![ActionResult {
            success: false,
            message: format!(
                "安全保护拦截：目录 {} 不包含有效的 WinPrism manifest.json，拒绝导入未知 .reg 文件。",
                backup_dir.display()
            ),
            backup_path: None,
        }];
    }
    let has_reg_or_tasks = fs::read_dir(backup_dir)
        .map(|rd| {
            rd.flatten().any(|e| {
                let p = e.path();
                p.extension().and_then(|s| s.to_str()) == Some("reg")
                    || p.file_name().and_then(|s| s.to_str()) == Some("disabled_tasks.txt")
            })
        })
        .unwrap_or(false);
    let startups_log = backup_dir.join("removed_startups.tsv");
    let startups_content = fs::read_to_string(&startups_log).unwrap_or_default();
    let has_hklm_startup = startups_content
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("hklm\\"));
    if (has_reg_or_tasks || has_hklm_startup) && !is_administrator() {
        return vec![ActionResult {
            success: false,
            message: "需要管理员权限：此备份包含系统级注册表或计划任务，请切换管理员模式后执行回滚。".to_string(),
            backup_path: None,
        }];
    }
    let mut results = Vec::new();
    let entries = match fs::read_dir(backup_dir) {
        Ok(e) => e,
        Err(e) => {
            results.push(ActionResult {
                success: false,
                message: format!("无法读取备份目录 {}: {}", backup_dir.display(), e),
                backup_path: None,
            });
            return results;
        }
    };

    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("reg") {
            if let Err(offending) = validate_backup_reg_scope(&p) {
                results.push(ActionResult {
                    success: false,
                    message: format!(
                        "安全保护拦截：{} 包含 WinPrism 备份范围之外的注册表位置（{}），已拒绝导入。",
                        p.display(),
                        offending
                    ),
                    backup_path: Some(p),
                });
                continue;
            }
            let out = crate::sys::system_command("reg")
                .args(["import", &p.to_string_lossy()])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            match out {
                Ok(o) if o.status.success() => results.push(ActionResult {
                    success: true,
                    message: format!("已恢复注册表备份: {}", p.display()),
                    backup_path: Some(p),
                }),
                Ok(o) => results.push(ActionResult {
                    success: false,
                    message: format!("导入失败 {}: {}", p.display(), decode_os_bytes(&o.stderr).trim()),
                    backup_path: Some(p),
                }),
                Err(e) => results.push(ActionResult {
                    success: false,
                    message: format!("调用 reg import 失败: {}", e),
                    backup_path: Some(p),
                }),
            }
        }
    }
    if !startups_content.is_empty() {
        for line in startups_content.lines() {
            let mut parts = line.split('\t');
            let (Some(rk), Some(vn), Some(vd)) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            // 4th column (added in v0.1.1) records the original value type; older backups default to REG_SZ.
            let vt = match parts.next().map(str::trim) {
                Some("REG_EXPAND_SZ") => "REG_EXPAND_SZ",
                _ => "REG_SZ",
            };
            if !is_allowed_startup_reg_key(rk) || vn.trim().is_empty() || is_protected_startup_value(vn) {
                continue;
            }
            let out = crate::sys::system_command("reg")
                .args(["add", rk, "/v", vn, "/t", vt, "/d", vd, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            match out {
                Ok(o) if o.status.success() => results.push(ActionResult {
                    success: true,
                    message: format!("已精确恢复开机自启项「{}」", vn),
                    backup_path: Some(startups_log.clone()),
                }),
                Ok(o) => results.push(ActionResult {
                    success: false,
                    message: format!("恢复自启项 {} 失败: {}", vn, decode_os_bytes(&o.stderr).trim()),
                    backup_path: Some(startups_log.clone()),
                }),
                Err(e) => results.push(ActionResult {
                    success: false,
                    message: format!("调用 reg add 恢复失败: {}", e),
                    backup_path: Some(startups_log.clone()),
                }),
            }
        }
    }
    let tasks_log = backup_dir.join("disabled_tasks.txt");
    if let Ok(content) = fs::read_to_string(&tasks_log) {
        for line in content.lines() {
            let tn = line.trim();
            if tn.is_empty() || is_protected_scheduled_task(tn) {
                continue;
            }
            let out = crate::sys::system_command("schtasks")
                .args(["/Change", "/TN", tn, "/ENABLE"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            match out {
                Ok(o) if o.status.success() => results.push(ActionResult {
                    success: true,
                    message: format!("已重新启用计划任务: {}", tn),
                    backup_path: Some(tasks_log.clone()),
                }),
                Ok(o) => {
                    let err_txt = decode_os_bytes(&o.stderr).trim().to_string();
                    let out_txt = decode_os_bytes(&o.stdout).trim().to_string();
                    let detail = if !err_txt.is_empty() { err_txt } else { out_txt };
                    results.push(ActionResult {
                        success: false,
                        message: format!("恢复计划任务 {} 失败: {}", tn, detail),
                        backup_path: Some(tasks_log.clone()),
                    });
                }
                Err(e) => results.push(ActionResult {
                    success: false,
                    message: format!("调用 schtasks 恢复失败: {}", e),
                    backup_path: Some(tasks_log.clone()),
                }),
            }
        }
    }
    if results.is_empty() {
        results.push(ActionResult {
            success: false,
            message: "该备份目录中没有可恢复的 .reg 注册表备份或计划任务记录。".to_string(),
            backup_path: None,
        });
    }
    results
}

fn expand_common_env_vars(input: &str) -> String {
    let mut out = input.to_string();
    if !out.contains('%') {
        return out;
    }
    for var in [
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
    ] {
        let token = format!("%{}%", var);
        let tok_low = token.to_lowercase();
        while let Some(pos) = out.to_lowercase().find(&tok_low) {
            if let Ok(val) = std::env::var(var) {
                let end = pos + token.len();
                if out.is_char_boundary(pos) && out.is_char_boundary(end) {
                    out.replace_range(pos..end, &val);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }
    out
}

/// Safely splits a Windows UninstallString / QuietUninstallString into (executable, raw_args_tail)
/// without invoking cmd.exe or shell expansion.
fn split_windows_cmdline(raw: &str) -> Option<(String, String)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        let end = rest.find('"')?;
        let exe = expand_common_env_vars(rest[..end].trim());
        let args = rest[end + 1..].trim().to_string();
        if exe.is_empty() {
            return None;
        }
        return Some((exe, args));
    }
    // UTF-8 safe ASCII case-insensitive search for ".exe" followed by end or whitespace
    let bytes = s.as_bytes();
    if bytes.len() >= 4 {
        for i in 0..=(bytes.len() - 4) {
            if bytes[i..i + 4].eq_ignore_ascii_case(b".exe") {
                let after = i + 4;
                let boundary_ok = after == bytes.len() || bytes[after].is_ascii_whitespace();
                if boundary_ok && s.is_char_boundary(after) {
                    let exe = expand_common_env_vars(s[..after].trim());
                    let args = s[after..].trim().to_string();
                    if !exe.is_empty() {
                        return Some((exe, args));
                    }
                }
            }
        }
    }
    let mut parts = s.splitn(2, char::is_whitespace);
    let exe = expand_common_env_vars(parts.next()?.trim());
    let args = parts.next().unwrap_or("").trim().to_string();
    if exe.is_empty() {
        None
    } else {
        Some((exe, args))
    }
}

/// Launches a software's verified UninstallString or QuietUninstallString directly (no cmd.exe),
/// and returns immediately so the user can complete uninstall and run post-uninstall remnant audit.
pub fn launch_uninstaller(raw_cmd: &str) -> ActionResult {
    let Some((exe, mut raw_args)) = split_windows_cmdline(raw_cmd) else {
        return ActionResult {
            success: false,
            message: "无法解析该软件的卸载命令。".to_string(),
            backup_path: None,
        };
    };

    let exe_low = exe.to_lowercase();
    if exe_low.starts_with(r"\\") {
        return ActionResult {
            success: false,
            message: "出于安全限制，WinPrism 拒绝执行网络共享路径上的卸载程序。".to_string(),
            backup_path: None,
        };
    }

    let base_name = Path::new(&exe)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&exe)
        .to_lowercase();
    let base_stem = base_name
        .strip_suffix(".exe")
        .or_else(|| base_name.strip_suffix(".com"))
        .unwrap_or(&base_name);

    let is_msiexec = base_stem == "msiexec";
    // Require executable (.exe) or msiexec; explicitly reject scripts (.bat/.cmd/.vbs/.js/.ps1/.hta) & interpreters
    if (!is_msiexec && !base_name.ends_with(".exe"))
        || matches!(
            base_stem,
            "cmd" | "powershell" | "pwsh" | "wscript" | "cscript" | "mshta" | "regsvr32" | "rundll32"
        )
    {
        return ActionResult {
            success: false,
            message: "出于安全限制，WinPrism 拒绝直接执行脚本或宿主解释器形式的卸载命令。".to_string(),
            backup_path: None,
        };
    }

    if is_msiexec {
        // Rewrite MsiExec /I{GUID} -> /X{GUID} so it actually uninstalls instead of opening Modify/Repair
        if raw_args.starts_with("/I") || raw_args.starts_with("/i") {
            raw_args = format!("/X{}", &raw_args[2..]);
        } else {
            raw_args = raw_args
                .replace(" /I{", " /X{")
                .replace(" /i{", " /X{");
        }
    } else if !Path::new(&exe).exists() {
        return ActionResult {
            success: false,
            message: format!("卸载程序文件已不存在（可能已被手动删除，仅剩注册表残留）: {}", exe),
            backup_path: None,
        };
    }

    // Use ShellExecuteW("open") so Windows natively handles UAC elevation for manifested uninstallers
    // (eliminating OS Error 740 when WinPrism is in Read-Only mode).
    let op_w = to_wide_null(OsStr::new("open"));
    let file_w = to_wide_null(OsStr::new(&exe));
    let params_w = to_wide_null(OsStr::new(&raw_args));
    let dir = Path::new(&exe).parent().unwrap_or_else(|| Path::new("."));
    let dir_w = to_wide_null(dir.as_os_str());

    // SAFETY: All pointers are NUL-terminated UTF-16 buffers alive for the duration of ShellExecuteW.
    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op_w.as_ptr(),
            file_w.as_ptr(),
            if raw_args.is_empty() { std::ptr::null() } else { params_w.as_ptr() },
            dir_w.as_ptr(),
            1, // SW_SHOWNORMAL
        )
    };

    if ret > 32 {
        ActionResult {
            success: true,
            message: format!(
                "已启动官方卸载程序（{}）。卸载完成后请点击上方“卸载后一键复查残留”核对结果。",
                Path::new(&exe)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&exe)
            ),
            backup_path: None,
        }
    } else {
        ActionResult {
            success: false,
            message: format!("启动卸载程序被取消或失败（ShellExecute 错误码 {}）。", ret),
            backup_path: None,
        }
    }
}

#[cfg(test)]
mod safety_tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn blocks_critical_windows_services() {
        for svc in ["RpcSs", "Audiosrv", "WinDefend", "Dhcp", "wuauserv", "BFE", "mpssvc"] {
            assert!(
                is_critical_windows_service_name(svc),
                "Critical service {} must be protected",
                svc
            );
            let res = disable_service_with_backup(svc, Path::new("."));
            assert!(!res.success, "Must refuse disabling {}", svc);
            assert!(res.backup_path.is_none());
        }
    }

    #[test]
    fn rejects_malicious_service_names() {
        for bad in ["", "..\\RpcSs", "Foo & calc.exe", "Bar|Baz", "A/B"] {
            assert!(validate_service_name(bad).is_err(), "Should reject {:?}", bad);
        }
        assert!(validate_service_name("YunUtilityService").is_ok());
    }

    #[test]
    fn blocks_script_interpreters_and_unc_uninstallers() {
        for bad_cmd in [
            r"cmd.exe /c del *.*",
            r"cmd /c calc",
            r"powershell.exe -Command whoami",
            r"pwsh -c echo hi",
            r"wscript.exe evil.vbs",
            r"mshta.exe http://evil",
            r"rundll32.exe shell32.dll,Control_RunDLL",
            r"C:\Temp\uninst.bat /S",
            r"C:\Temp\uninst.cmd /S",
            r"\\10.0.0.1\share\uninst.exe /S",
        ] {
            let r = launch_uninstaller(bad_cmd);
            assert!(!r.success, "Must refuse dangerous command: {}", bad_cmd);
        }
    }

    #[test]
    fn splits_utf8_and_quoted_uninstall_paths_safely() {
        let (exe, args) = split_windows_cmdline(r#""C:\Program Files (x86)\360\360压缩\UnInstaller.exe" /S"#).unwrap();
        assert_eq!(exe, r"C:\Program Files (x86)\360\360压缩\UnInstaller.exe");
        assert_eq!(args, "/S");

        let (exe2, args2) = split_windows_cmdline(r"C:\测试目录\uninst.exe /VERYSILENT").unwrap();
        assert_eq!(exe2, r"C:\测试目录\uninst.exe");
        assert_eq!(args2, "/VERYSILENT");

        // Folder containing ".exe" must NOT mis-split
        let (exe3, args3) = split_windows_cmdline(r"C:\foo.exe.dir\real_uninst.exe /quiet").unwrap();
        assert_eq!(exe3, r"C:\foo.exe.dir\real_uninst.exe");
        assert_eq!(args3, "/quiet");
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("winprism_test_{}_{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn refuses_rollback_outside_backup_root() {
        let root = temp_root("confine");
        // A directory that is NOT a session under the backup root, even with a forged manifest.
        let outside = temp_root("outside");
        fs::write(outside.join("manifest.json"), "{\"tool\": \"WinPrism v0\"}").unwrap();
        for dir in [PathBuf::from(r"C:\Windows"), outside.clone(), root.clone()] {
            let results = rollback_backup_dir_in(&dir, &root);
            assert_eq!(results.len(), 1);
            assert!(!results[0].success, "must refuse {:?}", dir);
        }
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn unused_backup_sessions_are_discarded_but_used_ones_kept() {
        let root = temp_root("discard");
        let empty = create_backup_session(&root, "disable-service").unwrap();
        assert!(discard_session_if_empty(&empty));
        assert!(!empty.exists());

        let used = create_backup_session(&root, "disable-service").unwrap();
        fs::write(used.join("svc.reg"), "Windows Registry Editor Version 5.00\r\n").unwrap();
        assert!(!discard_session_if_empty(&used));
        assert!(used.join("svc.reg").exists());
        assert!(used.join("manifest.json").exists());

        // Never touches a directory that is not a WinPrism session.
        let other = root.join("not_a_session");
        fs::create_dir_all(&other).unwrap();
        assert!(!discard_session_if_empty(&other));
        assert!(other.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_rollback_without_winprism_manifest() {
        let root = temp_root("manifest");
        let session = root.join("backup_1");
        fs::create_dir_all(&session).unwrap();
        let results = rollback_backup_dir_in(&session, &root);
        assert_eq!(results.len(), 1);
        assert!(!results[0].success);
        assert!(results[0].message.contains("manifest.json"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_reg_files_outside_winprism_backup_scope() {
        let root = temp_root("scope");
        let ok = root.join("ok.reg");
        fs::write(
            &ok,
            "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\YunUtilityService]\r\n\"Start\"=dword:00000002\r\n",
        )
        .unwrap();
        assert!(validate_backup_reg_scope(&ok).is_ok());

        for bad_section in [
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa",
        ] {
            let bad = root.join("bad.reg");
            fs::write(
                &bad,
                format!("Windows Registry Editor Version 5.00\r\n\r\n[{}]\r\n\"x\"=\"y\"\r\n", bad_section),
            )
            .unwrap();
            assert!(validate_backup_reg_scope(&bad).is_err(), "must refuse {}", bad_section);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restores_services_to_windows_default_start_type() {
        assert_eq!(default_start_type_for("wuauserv"), "demand");
        assert_eq!(default_start_type_for("BITS"), "demand");
        assert_eq!(default_start_type_for("Audiosrv"), "auto");
        assert_eq!(default_start_type_for("mpssvc"), "auto");
    }

    #[test]
    fn decodes_utf16le_chinese_sfc_output_losslessly() {
        let sample = "开始系统扫描。此过程将需要一些时间。\r\nWindows 资源保护未找到任何完整性冲突。";
        let mut bytes = Vec::new();
        for u in sample.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let decoded = decode_sfc_bytes(&bytes);
        assert!(decoded.contains("Windows 资源保护未找到任何完整性冲突。"));
    }

    #[test]
    fn enforces_startup_and_scheduled_task_safety_boundaries() {
        assert!(is_allowed_startup_reg_key(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"));
        assert!(is_allowed_startup_reg_key(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"));
        assert!(!is_allowed_startup_reg_key(r"HKLM\SYSTEM\CurrentControlSet\Services"));
        assert!(!is_allowed_startup_reg_key(r"HKCU\Control Panel\Desktop"));

        assert!(is_protected_startup_value("SecurityHealth"));
        assert!(is_protected_startup_value("OneDrive"));
        assert!(!is_protected_startup_value("BaiduYunDetect"));
        assert!(!is_protected_startup_value("QuarkCloudDrive"));

        assert!(is_protected_scheduled_task(r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan"));
        assert!(is_protected_scheduled_task(r"Microsoft\Windows\Defender\Scan"));
        assert!(!is_protected_scheduled_task(r"\WpsUpdateTask_lab11"));
        assert!(!is_protected_scheduled_task(r"\QuarkUpdater"));
    }
}
