//! 10-point Core Windows Health & Tampering Audit.
//! Uses lossless OS ANSI -> UTF-8 decoding and strictly factual descriptions.

use crate::model::{HealthCheckItem, HealthStatus};
use crate::scanner::decode_os_bytes;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn run_system_health_checks() -> Vec<HealthCheckItem> {
    vec![
        // 1. SMTC & Audio Core Services
        check_critical_services(
            "smtc_audio",
            "媒体控制（SMTC）与系统音频核心服务",
            &[
                ("Audiosrv", "Windows Audio"),
                ("AudioEndpointBuilder", "音频终结点生成器"),
                ("ShellHWDetection", "Shell 硬件检测"),
                ("WpnService", "Windows 推送通知系统服务"),
            ],
            "若这些核心服务被禁用，可能导致系统无声，或依赖 SMTC（系统媒体传输控制）的歌词、直播辅助与快捷键切歌软件失效。",
        ),
        // 2. Windows Update & Core Security Services
        check_critical_services(
            "win_update_core",
            "Windows 更新与防火墙基础服务",
            &[
                ("wuauserv", "Windows Update"),
                ("BITS", "后台智能传输服务"),
                ("mpssvc", "Windows Defender 防火墙"),
            ],
            "若上述服务被禁用，可能导致微软商店（Microsoft Store）无法安装应用或系统组件无法在线修复。",
        ),
        // 3. Windows Defender Policy Lock
        check_defender_policy_lock(),
        // 4. Winlogon Shell / Userinit / Taskman Integrity
        check_winlogon_integrity(),
        // 5. IFEO Debugger Hijack
        check_ifeo_hijacks(),
        // 6. Browser Forced Policies (Chrome / Edge)
        check_browser_policies(),
        // 7. Screensaver & AppInit_DLLs Hijack
        check_screensaver_and_appinit(),
        // 8. Desktop Adware / Web-Game .url Shortcuts
        check_desktop_url_shortcuts(),
        // 9. System Proxy & PAC Script Check
        check_proxy_hijack(),
        // 10. Safe Mode (SafeBoot) Registry Integrity
        check_safeboot_integrity(),
    ]
}

fn reg_query(key: &str, value: Option<&str>) -> Option<String> {
    let mut cmd = crate::sys::system_command("reg");
    cmd.arg("query").arg(key).creation_flags(CREATE_NO_WINDOW);
    if let Some(v) = value {
        cmd.arg("/v").arg(v);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(decode_os_bytes(&out.stdout))
}

fn reg_query_dword(key: &str, value: &str) -> Option<u32> {
    let text = reg_query(key, Some(value))?;
    for line in text.lines() {
        if line.contains("REG_DWORD") {
            if let Some(hex) = line.split_whitespace().last() {
                let trimmed = hex.trim_start_matches("0x").trim_start_matches("0X");
                if let Ok(v) = u32::from_str_radix(trimmed, 16) {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn reg_query_sz(key: &str, value: &str) -> Option<String> {
    let text = reg_query(key, Some(value))?;
    for line in text.lines() {
        if let Some(pos) = line.find("REG_EXPAND_SZ") {
            return Some(line[pos + 13..].trim().to_string());
        }
        if let Some(pos) = line.find("REG_SZ") {
            return Some(line[pos + 6..].trim().to_string());
        }
    }
    None
}

fn check_critical_services(
    id: &str,
    title: &str,
    services: &[(&str, &str)],
    impact: &str,
) -> HealthCheckItem {
    let mut disabled = Vec::new();
    for (svc_name, desc) in services {
        let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", svc_name);
        if let Some(start_val) = reg_query_dword(&key, "Start") {
            if start_val == 4 {
                disabled.push(format!("{} ({})", svc_name, desc));
            }
        }
    }

    if disabled.is_empty() {
        HealthCheckItem {
            id: id.to_string(),
            title: title.to_string(),
            status: HealthStatus::Healthy,
            summary: format!("{} 项核心服务均处于正常启用状态。", services.len()),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: id.to_string(),
            title: title.to_string(),
            status: HealthStatus::Tampered,
            summary: format!("检测到 {} 项关键系统服务被禁用（Start=4）。{}", disabled.len(), impact),
            evidence: disabled,
            remediation: Some("以管理员身份运行：winprism.exe repair-core（先自动备份，再恢复核心服务默认启动模式）".to_string()),
        }
    }
}

fn check_defender_policy_lock() -> HealthCheckItem {
    let key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
    let mut locked = Vec::new();
    if reg_query_dword(key, "DisableAntiSpyware") == Some(1) {
        locked.push("DisableAntiSpyware = 1".to_string());
    }
    let rt_key = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection";
    if reg_query_dword(rt_key, "DisableRealtimeMonitoring") == Some(1) {
        locked.push("DisableRealtimeMonitoring = 1".to_string());
    }

    if locked.is_empty() {
        HealthCheckItem {
            id: "defender_policy".to_string(),
            title: "Windows Defender 安全策略完整性".to_string(),
            status: HealthStatus::Healthy,
            summary: "未发现通过组策略强制关闭 Windows Defender 的配置。".to_string(),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: "defender_policy".to_string(),
            title: "Windows Defender 安全策略完整性".to_string(),
            status: HealthStatus::Warning,
            summary: "检测到系统组策略中存在强制关闭 Windows Defender 的键值。若未安装其他安全软件，建议清理以恢复系统原生防护。".to_string(),
            evidence: locked,
            remediation: Some("在管理员终端备份后删除 HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender 下的禁用键值。".to_string()),
        }
    }
}

fn check_winlogon_integrity() -> HealthCheckItem {
    let key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    let mut issues = Vec::new();

    if let Some(shell) = reg_query_sz(key, "Shell") {
        if !shell.eq_ignore_ascii_case("explorer.exe") {
            issues.push(format!("Shell = {}（默认应为 explorer.exe）", shell));
        }
    }
    if let Some(userinit) = reg_query_sz(key, "Userinit") {
        let low = userinit.to_lowercase();
        if !low.contains("userinit.exe") || low.matches(".exe").count() > 1 {
            issues.push(format!("Userinit = {}", userinit));
        }
    }
    if let Some(taskman) = reg_query_sz(key, "Taskman") {
        if !taskman.trim().is_empty() {
            issues.push(format!("Taskman = {}", taskman));
        }
    }

    if issues.is_empty() {
        HealthCheckItem {
            id: "winlogon".to_string(),
            title: "系统桌面入口（Winlogon Shell / Userinit）".to_string(),
            status: HealthStatus::Healthy,
            summary: "系统桌面登录入口为默认配置，未被第三方程序接管。".to_string(),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: "winlogon".to_string(),
            title: "系统桌面入口（Winlogon Shell / Userinit）".to_string(),
            status: HealthStatus::Tampered,
            summary: "检测到 Windows 桌面登录核心入口偏离默认值，可能改变开机桌面行为。".to_string(),
            evidence: issues,
            remediation: Some("以管理员身份运行：winprism.exe repair-core 恢复默认 explorer.exe 入口。".to_string()),
        }
    }
}

fn check_ifeo_hijacks() -> HealthCheckItem {
    let key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let mut hijacks = Vec::new();

    if let Ok(out) = crate::sys::system_command("reg")
        .args(["query", key, "/s", "/v", "Debugger"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let text = decode_os_bytes(&out.stdout);
            let mut current_subkey = String::new();
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("HKEY_") {
                    current_subkey = t.rsplit('\\').next().unwrap_or(t).to_string();
                } else if t.contains("Debugger") && t.contains("REG_") {
                    let low = t.to_lowercase();
                    if !low.contains("vsjitdebugger") {
                        hijacks.push(format!("{} -> {}", current_subkey, t));
                    }
                }
            }
        }
    }

    if hijacks.is_empty() {
        HealthCheckItem {
            id: "ifeo_hijack".to_string(),
            title: "映像劫持检查（IFEO Debugger）".to_string(),
            status: HealthStatus::Healthy,
            summary: "未发现针对特定程序的 IFEO 调试器重定向项。".to_string(),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: "ifeo_hijack".to_string(),
            title: "映像劫持检查（IFEO Debugger）".to_string(),
            status: HealthStatus::Warning,
            summary: format!(
                "检测到 {} 处程序映像重定向（IFEO Debugger），打开对应程序时会被转向至指定路径。",
                hijacks.len()
            ),
            evidence: hijacks,
            remediation: Some("核查上述重定向目标，如非主动替换系统自带记事本/工具，建议在注册表中删除对应 Debugger 值。".to_string()),
        }
    }
}

fn check_browser_policies() -> HealthCheckItem {
    let policy_keys = [
        (r"HKLM\SOFTWARE\Policies\Google\Chrome", "Chrome 机器级策略"),
        (r"HKCU\SOFTWARE\Policies\Google\Chrome", "Chrome 用户级策略"),
        (r"HKLM\SOFTWARE\Policies\Microsoft\Edge", "Edge 机器级策略"),
        (r"HKCU\SOFTWARE\Policies\Microsoft\Edge", "Edge 用户级策略"),
    ];

    let mut found = Vec::new();
    for (k, label) in policy_keys {
        if let Some(text) = reg_query(k, None) {
            let entries: Vec<&str> = text
                .lines()
                .map(|l| l.trim())
                .filter(|l| l.contains("REG_"))
                .collect();
            if !entries.is_empty() {
                found.push(format!("{}（{} 项：{}）", label, entries.len(), entries[0]));
            }
        }
    }

    if found.is_empty() {
        HealthCheckItem {
            id: "browser_policies".to_string(),
            title: "浏览器主页与扩展强制策略（Chrome / Edge）".to_string(),
            status: HealthStatus::Healthy,
            summary: "未检测到浏览器被写入强制组策略，主页与搜索引擎控制权正常。".to_string(),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: "browser_policies".to_string(),
            title: "浏览器主页与扩展强制策略（Chrome / Edge）".to_string(),
            status: HealthStatus::Warning,
            summary: "检测到 Chrome 或 Edge 存在强制管理策略（浏览器菜单可能提示“由贵组织管理”）。若非公司受管电脑，可能用于锁定主页或强制安装扩展。".to_string(),
            evidence: found,
            remediation: Some("确认非企业 IT 策略后，备份并删除对应 Policies 注册表键即可恢复浏览器自主设置。".to_string()),
        }
    }
}

fn check_screensaver_and_appinit() -> HealthCheckItem {
    let mut issues = Vec::new();

    if let Some(scr) = reg_query_sz(r"HKCU\Control Panel\Desktop", "SCRNSAVE.EXE") {
        let low = scr.to_lowercase();
        if !scr.is_empty() && !low.contains(r"\windows\system32\") && !low.contains(r"\windows\syswow64\") {
            issues.push(format!("第三方待机屏保：{}", scr));
        }
    }

    for k in [
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    ] {
        if let Some(dlls) = reg_query_sz(k, "AppInit_DLLs") {
            if !dlls.trim().is_empty() {
                issues.push(format!("AppInit_DLLs 注入项：{}", dlls));
            }
        }
    }

    if issues.is_empty() {
        HealthCheckItem {
            id: "screensaver_appinit".to_string(),
            title: "待机屏保画面与全局 DLL 注入检查".to_string(),
            status: HealthStatus::Healthy,
            summary: "未检测到第三方自定义待机屏保程序（SCRNSAVE.EXE）或 AppInit_DLLs 全局注入项。".to_string(),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: "screensaver_appinit".to_string(),
            title: "待机屏保画面与全局 DLL 注入检查".to_string(),
            status: HealthStatus::Warning,
            summary: "检测到非系统自带的待机屏保程序或全局 DLL 注入配置（部分壁纸/画报类软件通过修改 SCRNSAVE.EXE 在电脑待机时展示广告画面）。".to_string(),
            evidence: issues,
            remediation: Some("若非本人设置的屏保，可运行 winprism.exe repair-core 清空 SCRNSAVE.EXE 恢复默认待机。".to_string()),
        }
    }
}

fn check_desktop_url_shortcuts() -> HealthCheckItem {
    let mut dirs = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        dirs.push(PathBuf::from(profile).join("Desktop"));
    }
    dirs.push(PathBuf::from(r"C:\Users\Public\Desktop"));

    let mut urls = Vec::new();
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()).map(|e| e.eq_ignore_ascii_case("url")).unwrap_or(false) {
                    let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("unknown.url").to_string();
                    let target = fs::read_to_string(&p)
                        .ok()
                        .and_then(|c| {
                            c.lines()
                                .find(|l| l.to_lowercase().starts_with("url="))
                                .map(|l| l[4..].trim().to_string())
                        })
                        .unwrap_or_default();
                    // Steam game shortcuts use steam://rungameid/..., keep those out of web-ad warnings
                    if !target.to_lowercase().starts_with("steam://") {
                        urls.push(format!("{} -> {}", fname, target));
                    }
                }
            }
        }
    }

    if urls.is_empty() {
        HealthCheckItem {
            id: "desktop_urls".to_string(),
            title: "桌面网页 / 推广快捷方式检查 (.url)".to_string(),
            status: HealthStatus::Healthy,
            summary: "用户桌面与公共桌面未发现非 Steam 的网页推广或页游 .url 快捷方式。".to_string(),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: "desktop_urls".to_string(),
            title: "桌面网页 / 推广快捷方式检查 (.url)".to_string(),
            status: HealthStatus::Warning,
            summary: format!("在桌面发现 {} 个网页快捷方式（.url），部分装机工具会借此投放页游或导航站入口，请核对是否为你主动创建。", urls.len()),
            evidence: urls,
            remediation: Some("确认非本人保存的书签后，直接右键删除桌面对应图标即可。".to_string()),
        }
    }
}

fn check_proxy_hijack() -> HealthCheckItem {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut findings = Vec::new();

    if reg_query_dword(key, "ProxyEnable") == Some(1) {
        let srv = reg_query_sz(key, "ProxyServer").unwrap_or_else(|| "(未指定)".to_string());
        findings.push(format!("已开启系统代理：{}", srv));
    }
    if let Some(pac) = reg_query_sz(key, "AutoConfigURL") {
        if !pac.trim().is_empty() {
            findings.push(format!("PAC 自动代理脚本：{}", pac));
        }
    }

    if findings.is_empty() {
        HealthCheckItem {
            id: "proxy_settings".to_string(),
            title: "系统网络代理与 PAC 脚本检查".to_string(),
            status: HealthStatus::Healthy,
            summary: "系统未启用全局代理或外部 PAC 自动配置脚本。".to_string(),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: "proxy_settings".to_string(),
            title: "系统网络代理与 PAC 脚本检查".to_string(),
            status: HealthStatus::Warning,
            summary: "检测到系统已启用全局代理或 PAC 脚本。若为你正在使用的科学上网/企业代理工具请忽略；若未开代理软件却出现此项，说明可能被第三方修改了网络出口。".to_string(),
            evidence: findings,
            remediation: Some("若非自己开启的代理工具，可在 Windows 设置 -> 网络和 Internet -> 代理 中关闭。".to_string()),
        }
    }
}

fn check_safeboot_integrity() -> HealthCheckItem {
    let min_ok = reg_query(r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal", None).is_some();
    let net_ok = reg_query(r"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network", None).is_some();

    if min_ok && net_ok {
        HealthCheckItem {
            id: "safeboot".to_string(),
            title: "安全模式（SafeBoot）引导完整性".to_string(),
            status: HealthStatus::Healthy,
            summary: "SafeBoot 注册表项完整，需要清理带内核自保的组件时可正常进入安全模式。".to_string(),
            evidence: Vec::new(),
            remediation: None,
        }
    } else {
        HealthCheckItem {
            id: "safeboot".to_string(),
            title: "安全模式（SafeBoot）引导完整性".to_string(),
            status: HealthStatus::Tampered,
            summary: "检测到 SafeBoot 关键注册表项缺失，可能导致系统无法进入安全模式。".to_string(),
            evidence: vec![format!("Minimal={}, Network={}", min_ok, net_ok)],
            remediation: Some("建议先运行 winprism.exe repair-os 执行微软官方 DISM + SFC 系统完整性修复。".to_string()),
        }
    }
}
