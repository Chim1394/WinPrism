//! Ultra-fast, zero-PowerShell native Windows read-only scanner.
//! Uses `reg.exe`, `tasklist.exe`, `schtasks.exe`, direct hosts I/O, and offline PE cert parsing
//! to scan the entire system with full-chain liveness checks in ~1-3 seconds.

use crate::model::{ChangeCategory, ItemRuntimeState, SystemChange};
use crate::pe_sig::extract_pe_signer_cn;
use crate::win_reg::{RegKey, RegValue, HKEY_LOCAL_MACHINE};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::Path;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct RawFinding {
    pub change: SystemChange,
    pub publisher_hint: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ProcessMetric {
    pub memory_bytes: u64,
    pub count: usize,
}

#[derive(Debug, Clone)]
pub struct InstalledAppInfo {
    pub display_name: String,
    pub display_version: Option<String>,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
}

#[derive(Debug, Default)]
pub struct RawScanOutput {
    pub findings: Vec<RawFinding>,
    /// Keyed by lowercase executable filename (e.g. "todesk.exe") from tasklist.
    pub process_by_name: HashMap<String, ProcessMetric>,
    pub installed_apps: Vec<InstalledAppInfo>,
    pub warnings: Vec<String>,
}

pub fn scan_windows_system() -> RawScanOutput {
    scan_windows_system_with_progress(|_, _| {})
}

pub fn scan_windows_system_with_progress<F: FnMut(u8, &str)>(mut on_progress: F) -> RawScanOutput {
    let mut output = RawScanOutput::default();
    let mut sig_cache: HashMap<String, Option<String>> = HashMap::new();

    on_progress(22, "正在读取运行进程与已安装软件目录...");
    output.process_by_name = scan_running_processes();
    output.installed_apps = scan_installed_versions();

    on_progress(38, "正在扫描开机自启与 Hosts 网络规则...");
    let disabled_startups = scan_startup_approved_disabled();
    let (hosts_findings, hosts_warn) = scan_hosts_file();
    output.findings.extend(hosts_findings);
    if let Some(w) = hosts_warn {
        output.warnings.push(w);
    }
    scan_startup_keys(
        &disabled_startups,
        &output.process_by_name,
        &mut sig_cache,
        &mut output.findings,
    );

    on_progress(56, "正在扫描系统后台服务与 Ring 0 内核驱动...");
    scan_services(
        &output.process_by_name,
        &mut sig_cache,
        &mut output.findings,
    );

    on_progress(72, "正在扫描计划任务、右键菜单与文件关联...");
    scan_scheduled_tasks(
        &output.process_by_name,
        &mut sig_cache,
        &mut output.findings,
    );
    scan_context_menus(&mut sig_cache, &mut output.findings);
    scan_file_associations(&mut sig_cache, &mut output.findings);

    on_progress(86, "正在读取防火墙出站策略...");
    scan_firewall_blocks(&mut output.findings);

    output
}

#[link(name = "kernel32")]
extern "system" {
    fn MultiByteToWideChar(
        code_page: u32,
        dw_flags: u32,
        lp_multi_byte_str: *const u8,
        cb_multi_byte: i32,
        lp_wide_char_str: *mut u16,
        cch_wide_char: i32,
    ) -> i32;
}

/// Losslessly decodes native Windows CLI output (UTF-16LE e.g. sfc.exe, UTF-8, or CP_ACP) to UTF-8.
pub fn decode_os_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    // 1. Detect UTF-16LE (BOM 0xFF 0xFE or NUL-interleaved Windows CLI output like sfc.exe)
    let has_utf16le_bom = bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE;
    let looks_utf16le = bytes.len() >= 4
        && bytes.len().is_multiple_of(2)
        && bytes.contains(&0)
        && bytes.iter().skip(1).step_by(2).take(16).filter(|&&b| b == 0).count() >= 4;
    if has_utf16le_bom || looks_utf16le {
        let slice = if has_utf16le_bom { &bytes[2..] } else { bytes };
        let u16s: Vec<u16> = slice
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .filter(|&w| w != 0)
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    // 2. Valid UTF-8
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    // 3. Fallback: Windows CP_ACP (with overflow-safe i32 conversion)
    let Ok(byte_len) = i32::try_from(bytes.len()) else {
        return String::from_utf8_lossy(bytes).to_string();
    };
    const CP_ACP: u32 = 0;
    // SAFETY: `bytes` is a valid non-empty slice whose length fits in `i32`.
    unsafe {
        let needed = MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            byte_len,
            std::ptr::null_mut(),
            0,
        );
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).to_string();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            byte_len,
            wide.as_mut_ptr(),
            needed,
        );
        if written > 0 {
            String::from_utf16_lossy(&wide[..(written as usize).min(wide.len())])
        } else {
            String::from_utf8_lossy(bytes).to_string()
        }
    }
}

fn run_native_cmd(program: &str, args: &[&str]) -> Option<String> {
    let out = crate::sys::system_command(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(decode_os_bytes(&out.stdout))
}

fn scan_running_processes() -> HashMap<String, ProcessMetric> {
    let mut map: HashMap<String, ProcessMetric> = HashMap::new();
    let text = match run_native_cmd("tasklist", &["/FO", "CSV", "/NH"]) {
        Some(t) => t,
        None => return map,
    };
    for line in text.lines() {
        let cols = parse_csv_line(line);
        if cols.len() >= 5 {
            let exe_name = cols[0].trim().to_lowercase();
            // Memory column looks like "72,140 K"
            let digits: String = cols[4].chars().filter(|c| c.is_ascii_digit()).collect();
            let kb: u64 = digits.parse().unwrap_or(0);
            let entry = map.entry(exe_name).or_default();
            entry.memory_bytes = entry.memory_bytes.saturating_add(kb * 1024);
            entry.count += 1;
        }
    }
    map
}

fn scan_startup_approved_disabled() -> HashSet<String> {
    let mut disabled = HashSet::new();
    let keys = [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
    ];
    for key_path in keys {
        if let Some(rk) = RegKey::open_path(key_path) {
            for (name, val) in rk.enum_values() {
                if let RegValue::Binary(bytes) = val {
                    // First byte: 02 / 06 = enabled; 03 / 07 / odd = disabled in Task Manager
                    if let Some(&first_byte) = bytes.first() {
                        if first_byte % 2 == 1 {
                            disabled.insert(name.to_lowercase());
                        }
                    }
                }
            }
        }
    }
    disabled
}

pub fn scan_hosts_file() -> (Vec<RawFinding>, Option<String>) {
    let hosts_path = Path::new(r"C:\Windows\System32\drivers\etc\hosts");
    let content = match fs::read_to_string(hosts_path) {
        Ok(c) => c,
        Err(e) => {
            return (
                Vec::new(),
                Some(format!("Unable to read hosts file: {}", e)),
            )
        }
    };

    let mut findings = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let ip = parts[0];
        for host in &parts[1..] {
            let h_lower = host.to_lowercase();
            if matches!(
                h_lower.as_str(),
                "localhost" | "localhost.localdomain" | "broadcasthost" | "ip6-localhost" | "ip6-loopback"
            ) {
                continue;
            }
            let is_sinkhole = ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::1";
            let detail = if is_sinkhole {
                format!("指向 {}（第 {} 行）· 屏蔽该域名联网", ip, idx + 1)
            } else {
                format!("指向 {}（第 {} 行）· 自定义域名映射", ip, idx + 1)
            };
            findings.push(RawFinding {
                change: SystemChange {
                    category: ChangeCategory::HostsRule,
                    name: host.to_string(),
                    location: hosts_path.display().to_string(),
                    target_path: None,
                    detail,
                    state: ItemRuntimeState::PolicyRule,
                    preserve_by_default: true,
                },
                publisher_hint: None,
            });
        }
    }
    (findings, None)
}

fn scan_startup_keys(
    disabled_startups: &HashSet<String>,
    procs: &HashMap<String, ProcessMetric>,
    sig_cache: &mut HashMap<String, Option<String>>,
    findings: &mut Vec<RawFinding>,
) {
    let run_keys = [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ];
    for rk_path in run_keys {
        let Some(rk) = RegKey::open_path(rk_path) else {
            continue;
        };
        for (name, val) in rk.enum_values() {
            let RegValue::Str(val_str) = val else {
                continue;
            };
            if val_str.trim().is_empty() {
                continue;
            }
            let exe = resolve_exe_path(&val_str);
            let pub_hint = lookup_signer(&exe, sig_cache);
            if is_microsoft_publisher(&pub_hint) {
                continue;
            }
            let state = determine_liveness(
                &exe,
                disabled_startups.contains(&name.to_lowercase()),
                procs,
            );
            let detail = match state {
                ItemRuntimeState::DeadRemnant => "注册表自启项（但目标程序文件已不存在，属卸载残留）",
                ItemRuntimeState::Disabled => "注册表自启项（已在任务管理器中禁用，当前不会随开机启动）",
                ItemRuntimeState::Active => "注册表开机自启项（当前正在后台运行）",
                _ => "注册表开机自启项（开机自动启动）",
            };
            findings.push(RawFinding {
                change: SystemChange {
                    category: ChangeCategory::Startup,
                    name,
                    location: rk_path.to_string(),
                    target_path: Some(val_str),
                    detail: detail.to_string(),
                    state,
                    preserve_by_default: false,
                },
                publisher_hint: pub_hint,
            });
        }
    }
}

fn scan_services(
    procs: &HashMap<String, ProcessMetric>,
    sig_cache: &mut HashMap<String, Option<String>>,
    findings: &mut Vec<RawFinding>,
) {
    let Some(root) = RegKey::open(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") else {
        return;
    };

    for svc_name in root.enum_subkeys() {
        let Some(svc_key) = root.open_subkey(&svc_name) else {
            continue;
        };
        let Some(img) = svc_key.get_string("ImagePath") else {
            continue;
        };
        let low = img.to_lowercase();
        let start_val = svc_key.get_dword("Start").unwrap_or(3);
        let svc_type = svc_key.get_dword("Type").unwrap_or(0x10);
        let disp = svc_key
            .get_string("DisplayName")
            .filter(|s| !s.starts_with('@'))
            .unwrap_or_else(|| svc_name.clone());
        let is_sys_driver = svc_type < 0x10 || low.ends_with(".sys") || low.contains(".sys ") || low.contains(".sys\"");

        if is_sys_driver {
            let sys_path = resolve_sys_path(&img);
            let pub_hint = lookup_signer(&sys_path, sig_cache);
            if is_microsoft_publisher(&pub_hint) {
                continue;
            }
            if pub_hint.is_none() {
                let sp_low = sys_path.as_deref().unwrap_or("").to_lowercase();
                if sp_low.contains(r"\windows\system32\drivers\") || sp_low.contains(r"\driverstore\") {
                    continue;
                }
            }
            let exists = sys_path
                .as_deref()
                .map(|p| Path::new(p).exists())
                .unwrap_or(false);
            let state = if !exists {
                ItemRuntimeState::DeadRemnant
            } else if start_val == 4 {
                ItemRuntimeState::Disabled
            } else if start_val <= 2 {
                ItemRuntimeState::Active
            } else {
                ItemRuntimeState::EnabledIdle
            };
            let load_stage = match start_val {
                0 => "Boot 引导级最底层加载 (Ring 0)",
                1 => "System 系统级早期加载 (Ring 0)",
                2 => "开机自动加载内核驱动 (Ring 0)",
                3 => "按需加载内核驱动 (Ring 0)",
                4 => "已禁用内核驱动",
                _ => "内核驱动",
            };

            findings.push(RawFinding {
                change: SystemChange {
                    category: ChangeCategory::KernelDriver,
                    name: disp,
                    location: format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", svc_name),
                    target_path: sys_path.or(Some(img)),
                    detail: load_stage.to_string(),
                    state,
                    preserve_by_default: false,
                },
                publisher_hint: pub_hint,
            });
            continue;
        }

        if low.contains(r"\windows\system32\")
            || low.contains(r"\windows\syswow64\")
            || low.starts_with(r"system32\")
            || low.starts_with(r"\systemroot\")
            || low.contains("microsoft")
        {
            continue;
        }
        if start_val == 0 || start_val == 1 {
            continue;
        }
        let exe = resolve_exe_path(&img);
        let pub_hint = lookup_signer(&exe, sig_cache);
        if is_microsoft_publisher(&pub_hint) {
            continue;
        }

        let is_disabled = start_val == 4;
        let state = determine_liveness(&exe, is_disabled, procs);
        let detail = match (&state, start_val) {
            (ItemRuntimeState::DeadRemnant, _) => "后台服务残留（对应程序文件已丢失）",
            (ItemRuntimeState::Disabled, _) => "后台服务（已禁用，当前不会运行）",
            (ItemRuntimeState::Active, 2) => "开机自动启动服务（当前正在运行）",
            (ItemRuntimeState::Active, _) => "手动/按需服务（当前正在运行）",
            (_, 2) => "开机自动启动服务（当前未运行）",
            _ => "按需触发后台服务（当前未运行）",
        };

        findings.push(RawFinding {
            change: SystemChange {
                category: ChangeCategory::Service,
                name: disp,
                location: format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", svc_name),
                target_path: Some(img),
                detail: detail.to_string(),
                state,
                preserve_by_default: false,
            },
            publisher_hint: pub_hint,
        });
    }
}

fn scan_scheduled_tasks(
    procs: &HashMap<String, ProcessMetric>,
    sig_cache: &mut HashMap<String, Option<String>>,
    findings: &mut Vec<RawFinding>,
) {
    let text = match run_native_cmd("schtasks", &["/Query", "/FO", "CSV", "/V", "/NH"]) {
        Some(t) => t,
        None => return,
    };
    let mut seen = HashSet::new();
    for line in text.lines() {
        let cols = parse_csv_line(line);
        // Standard schtasks /FO CSV /V columns: 1=TaskName, 3=Status, 8=Task To Run
        if cols.len() < 9 {
            continue;
        }
        let task_name = cols[1].trim();
        let tn_low = task_name.to_lowercase();
        if task_name.is_empty()
            || tn_low.starts_with(r"\microsoft\")
            || tn_low.starts_with(r"\softlanding\")
            || !seen.insert(tn_low)
        {
            continue;
        }
        let status_str = cols[3].trim().to_lowercase();
        let cmd_to_run = cols[8].trim();
        if cmd_to_run.is_empty() || cmd_to_run.eq_ignore_ascii_case("N/A") {
            continue;
        }
        let low = cmd_to_run.to_lowercase();
        if low.contains(r"\windows\system32\") || low.contains("microsoft") {
            continue;
        }

        let exe = resolve_exe_path(cmd_to_run);
        let pub_hint = lookup_signer(&exe, sig_cache);
        if is_microsoft_publisher(&pub_hint) {
            continue;
        }
        let is_disabled = status_str.contains("disabled") || status_str.contains("已禁用");
        let state = determine_liveness(&exe, is_disabled, procs);
        let detail = match state {
            ItemRuntimeState::DeadRemnant => "定时计划任务残留（目标程序文件已丢失）",
            ItemRuntimeState::Disabled => "定时计划任务（已禁用）",
            ItemRuntimeState::Active => "定时计划任务（对应程序正在运行）",
            _ => "定时计划任务（后台定时触发执行）",
        };

        findings.push(RawFinding {
            change: SystemChange {
                category: ChangeCategory::ScheduledTask,
                name: task_name.trim_start_matches('\\').to_string(),
                location: "Windows Task Scheduler".to_string(),
                target_path: Some(cmd_to_run.to_string()),
                detail: detail.to_string(),
                state,
                preserve_by_default: false,
            },
            publisher_hint: pub_hint,
        });
    }
}

fn scan_context_menus(
    sig_cache: &mut HashMap<String, Option<String>>,
    findings: &mut Vec<RawFinding>,
) {
    let ctx_keys = [
        r"HKCR\*\shell",
        r"HKCR\Directory\shell",
        r"HKCR\Directory\Background\shell",
        r"HKCU\Software\Classes\*\shell",
        r"HKCU\Software\Classes\Directory\Background\shell",
    ];
    for ck in ctx_keys {
        let Some(root) = RegKey::open_path(ck) else {
            continue;
        };
        for menu_name in root.enum_subkeys() {
            let Some(menu_key) = root.open_subkey(&menu_name) else {
                continue;
            };
            let Some(cmd_key) = menu_key.open_subkey("command") else {
                continue;
            };
            let Some(cmd_val) = cmd_key.get_string("") else {
                continue;
            };
            let low = cmd_val.to_lowercase();
            if low.contains(r"\windows\system32\") || low.contains(r"windowsapps\microsoft.") {
                continue;
            }
            let exe = resolve_exe_path(&cmd_val);
            let pub_hint = lookup_signer(&exe, sig_cache);
            if is_microsoft_publisher(&pub_hint) {
                continue;
            }
            let state = if let Some(ref p) = exe {
                if Path::new(p).exists() {
                    ItemRuntimeState::EnabledIdle
                } else {
                    ItemRuntimeState::DeadRemnant
                }
            } else {
                ItemRuntimeState::EnabledIdle
            };
            let detail = if state == ItemRuntimeState::DeadRemnant {
                "右键菜单残留（对应程序已删除，点击会报错）"
            } else {
                "资源管理器右键菜单扩展"
            };
            findings.push(RawFinding {
                change: SystemChange {
                    category: ChangeCategory::ContextMenu,
                    name: menu_name,
                    location: ck.to_string(),
                    target_path: Some(cmd_val),
                    detail: detail.to_string(),
                    state,
                    preserve_by_default: false,
                },
                publisher_hint: pub_hint,
            });
        }
    }
}

fn scan_file_associations(
    sig_cache: &mut HashMap<String, Option<String>>,
    findings: &mut Vec<RawFinding>,
) {
    let exts = [".zip", ".rar", ".7z", ".pdf"];
    for ext in exts {
        // Windows 11 24H2+ uses UserChoiceLatest\ProgId (UCPD), fallback to UserChoice
        let uc_latest = format!(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{}\UserChoiceLatest\ProgId",
            ext
        );
        let uc_classic = format!(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{}\UserChoice",
            ext
        );
        let (uc_key, prog_id) = match query_reg_value(&uc_latest, "ProgId") {
            Some(p) => (uc_latest, p),
            None => match query_reg_value(&uc_classic, "ProgId") {
                Some(p) => (uc_classic, p),
                None => continue,
            },
        };

        let pid_low = prog_id.to_lowercase();
        // Skip native Windows / Microsoft / standard browser handlers
        if pid_low.is_empty()
            || pid_low == "compressedfolder"
            || pid_low == "windows.compressedfolder"
            || pid_low.starts_with("msedge")
            || pid_low.contains("microsoft")
            || pid_low.contains("chromehtml")
            || pid_low.contains("firefox")
        {
            continue;
        }

        // Handle Microsoft Store / MSIX AppX ProgIds (Store-packaged archive apps)
        if pid_low.starts_with("appx") {
            let app_key = format!(r"HKCR\{}\Application", prog_id);
            let aumid = query_reg_value(&app_key, "AppUserModelID").unwrap_or_default();
            let app_name = query_reg_value(&app_key, "ApplicationName").unwrap_or_default();
            let combined_low = format!("{} {}", aumid, app_name).to_lowercase();
            if combined_low.trim().is_empty()
                || combined_low.contains("microsoft.")
                || combined_low.contains("windows.")
                || combined_low.contains("nanazip")
            {
                continue;
            }
            let display_target = if !aumid.is_empty() { aumid } else { app_name };
            findings.push(RawFinding {
                change: SystemChange {
                    category: ChangeCategory::FileAssociation,
                    name: format!("{} -> {}", ext, display_target),
                    location: uc_key,
                    target_path: Some(display_target.clone()),
                    detail: format!("微软商店应用已接管 {} 默认打开方式（双击该格式文件将由该应用打开）", ext),
                    state: ItemRuntimeState::PolicyRule,
                    preserve_by_default: false,
                },
                publisher_hint: Some(display_target),
            });
            continue;
        }

        // Follow CurVer redirect if present (common for Foxit / Adobe)
        let effective_prog_id = query_reg_default(&format!(r"HKCR\{}\CurVer", prog_id))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| prog_id.clone());

        let cmd_key = format!(r"HKCR\{}\shell\open\command", effective_prog_id);
        let cmd_val = query_reg_default(&cmd_key);

        let exe = cmd_val.as_deref().and_then(resolve_exe_path);
        let pub_hint = lookup_signer(&exe, sig_cache);
        if is_microsoft_publisher(&pub_hint) {
            continue;
        }

        let state = match (&cmd_val, &exe) {
            (None, _) => ItemRuntimeState::DeadRemnant,
            (_, Some(p)) if !Path::new(p).exists() => ItemRuntimeState::DeadRemnant,
            _ => ItemRuntimeState::PolicyRule,
        };

        let detail = if state == ItemRuntimeState::DeadRemnant {
            format!("已接管 {} 默认打开方式（关联程序已丢失，属卸载残留）", ext)
        } else {
            format!("已接管 {} 默认打开方式（双击该格式文件将由该程序打开）", ext)
        };

        findings.push(RawFinding {
            change: SystemChange {
                category: ChangeCategory::FileAssociation,
                name: format!("{} -> {}", ext, effective_prog_id),
                location: uc_key,
                target_path: cmd_val,
                detail,
                state,
                preserve_by_default: false,
            },
            publisher_hint: pub_hint,
        });
    }
}

fn query_reg_value(key: &str, value_name: &str) -> Option<String> {
    RegKey::open_path(key)?.get_string(value_name)
}

fn query_reg_default(key: &str) -> Option<String> {
    RegKey::open_path(key)?.get_string("")
}

fn scan_firewall_blocks(findings: &mut Vec<RawFinding>) {
    let fw_key = r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    let Some(rk) = RegKey::open_path(fw_key) else {
        return;
    };
    for (reg_name, reg_val) in rk.enum_values() {
        let RegValue::Str(val) = reg_val else {
            continue;
        };
        if val.contains("Action=Block") && val.contains("Dir=Out") && val.contains("Active=TRUE") {
            let mut rule_name = reg_name;
            let mut app_path = None;
            for part in val.split('|') {
                if let Some(n) = part.strip_prefix("Name=") {
                    rule_name = n.to_string();
                } else if let Some(a) = part.strip_prefix("App=") {
                    if !a.is_empty() {
                        app_path = Some(a.to_string());
                    }
                }
            }
            findings.push(RawFinding {
                change: SystemChange {
                    category: ChangeCategory::FirewallRule,
                    name: rule_name,
                    location: "Windows Defender Firewall".to_string(),
                    target_path: app_path,
                    detail: "防火墙出站拦截规则（阻止该程序联网）".to_string(),
                    state: ItemRuntimeState::PolicyRule,
                    preserve_by_default: true,
                },
                publisher_hint: None,
            });
        }
    }
}

fn determine_liveness(
    exe_opt: &Option<String>,
    is_disabled: bool,
    procs: &HashMap<String, ProcessMetric>,
) -> ItemRuntimeState {
    if let Some(ref exe) = exe_opt {
        if !Path::new(exe).exists() {
            return ItemRuntimeState::DeadRemnant;
        }
        if is_disabled {
            return ItemRuntimeState::Disabled;
        }
        if let Some(fname) = Path::new(exe).file_name().and_then(|s| s.to_str()) {
            if procs.contains_key(&fname.to_lowercase()) {
                return ItemRuntimeState::Active;
            }
        }
    } else if is_disabled {
        return ItemRuntimeState::Disabled;
    }
    ItemRuntimeState::EnabledIdle
}

fn lookup_signer(
    exe_opt: &Option<String>,
    sig_cache: &mut HashMap<String, Option<String>>,
) -> Option<String> {
    let exe = exe_opt.as_ref()?;
    let key = exe.to_lowercase();
    if let Some(cached) = sig_cache.get(&key) {
        return cached.clone();
    }
    let cn = extract_pe_signer_cn(Path::new(exe));
    sig_cache.insert(key, cn.clone());
    cn
}

fn is_microsoft_publisher(pub_hint: &Option<String>) -> bool {
    pub_hint
        .as_deref()
        .map(|s| {
            let l = s.to_lowercase();
            l.contains("microsoft")
                || l.contains("windows production pca")
                || l.contains("windows hardware compatibility")
                || l.contains("windows component publisher")
        })
        .unwrap_or(false)
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                cols.push(cur.clone());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    cols.push(cur);
    cols
}

/// UTF-8 safe ASCII case-insensitive finder for an extension (e.g. b".exe", b".sys") at a token boundary.
fn find_ascii_ext_end(s: &str, ext_lower: &[u8]) -> Option<usize> {
    let bytes = s.as_bytes();
    let elen = ext_lower.len();
    if bytes.len() < elen {
        return None;
    }
    for i in 0..=(bytes.len() - elen) {
        if bytes[i..i + elen].eq_ignore_ascii_case(ext_lower) {
            let after = i + elen;
            let boundary = after == bytes.len()
                || bytes[after].is_ascii_whitespace()
                || bytes[after] == b'"';
            if boundary && s.is_char_boundary(after) {
                return Some(after);
            }
        }
    }
    None
}

pub fn resolve_exe_path(raw_cmd: &str) -> Option<String> {
    let s = raw_cmd.trim();
    if s.is_empty() {
        return None;
    }
    let mut candidate = if let Some(rest) = s.strip_prefix('"') {
        rest.find('"').map(|end| rest[..end].to_string())?
    } else {
        let end = find_ascii_ext_end(s, b".exe")?;
        s[..end].to_string()
    };

    if candidate.contains('%') {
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
            if let Ok(val) = std::env::var(var) {
                candidate = replace_ascii_case_insensitive(&candidate, &token, &val);
            }
        }
    }
    // If bare filename (e.g. "SecurityHealthSystray.exe"), resolve against System32 / SysWOW64 / Windows
    if !candidate.contains('\\') && !candidate.contains('/') {
        let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        for dir in [
            format!(r"{}\System32", win_dir),
            format!(r"{}\SysWOW64", win_dir),
            win_dir,
        ] {
            let full = format!(r"{}\{}", dir, candidate);
            if Path::new(&full).exists() {
                return Some(full);
            }
        }
    }
    Some(candidate)
}

fn replace_ascii_case_insensitive(text: &str, needle: &str, replacement: &str) -> String {
    let nb = needle.as_bytes();
    if nb.is_empty() || text.len() < nb.len() {
        return text.to_string();
    }
    let tb = text.as_bytes();
    for i in 0..=(tb.len() - nb.len()) {
        if tb[i..i + nb.len()].eq_ignore_ascii_case(nb)
            && text.is_char_boundary(i)
            && text.is_char_boundary(i + nb.len())
        {
            let mut res = String::with_capacity(text.len() + replacement.len());
            res.push_str(&text[..i]);
            res.push_str(replacement);
            res.push_str(&text[i + nb.len()..]);
            return res;
        }
    }
    text.to_string()
}

fn resolve_sys_path(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches('"');
    let sys_end = find_ascii_ext_end(s, b".sys")?;
    let p = &s[..sys_end];
    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let pl = p.to_lowercase();
    if pl.starts_with(r"\systemroot\") {
        Some(format!("{}\\{}", win_dir, &p[12..]))
    } else if pl.starts_with(r"system32\") {
        Some(format!("{}\\{}", win_dir, p))
    } else if pl.starts_with(r"\??\") {
        Some(p[4..].to_string())
    } else {
        Some(p.to_string())
    }
}

fn scan_installed_versions() -> Vec<InstalledAppInfo> {
    let keys = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    ];
    let mut apps = Vec::new();
    for k in keys {
        let Some(root) = RegKey::open_path(k) else {
            continue;
        };
        for sub in root.enum_subkeys() {
            let Some(app_key) = root.open_subkey(&sub) else {
                continue;
            };
            if app_key.get_dword("SystemComponent") == Some(1)
                || app_key.get_dword("NoRemove") == Some(1)
                || app_key.get_string("ParentKeyName").is_some()
            {
                continue;
            }
            let Some(dn) = app_key.get_string("DisplayName") else {
                continue;
            };
            let ver = app_key.get_string("DisplayVersion");
            let uninst = app_key.get_string("UninstallString");
            let quiet = app_key.get_string("QuietUninstallString");
            if ver.is_some() || uninst.is_some() || quiet.is_some() {
                apps.push(InstalledAppInfo {
                    display_name: dn,
                    display_version: ver,
                    publisher: app_key.get_string("Publisher"),
                    install_location: app_key.get_string("InstallLocation"),
                    uninstall_string: uninst,
                    quiet_uninstall_string: quiet,
                });
            }
        }
    }
    apps
}
