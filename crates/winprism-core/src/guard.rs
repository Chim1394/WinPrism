//! Opt-in, pure user-mode "Family Guard" (off by default, zero kernel drivers).
//! Watches newly downloaded installers in Downloads/Desktop and newly started installer processes,
//! and shows a calm reminder when a file name matches a reminder rule.
//!
//! Neutrality rules (see `docs/DEVELOPMENT.md`, "Neutral wording"):
//! - The built-in rules describe a generic installer FORM (a downloader-style stub), never a vendor
//!   or product. WinPrism ships no built-in rule that names a specific company's software.
//! - Users may add their own reminder keywords in `rules\guard.tsv` next to the executable.
//! - The guard never blocks, deletes, or uninstalls anything by itself; the user decides.

use crate::pe_sig::extract_pe_signer_cn;
use crate::scanner::decode_os_bytes;
use crate::win_reg::{RegKey, HKEY_CURRENT_USER};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct GuardAlert {
    pub id: String,
    pub kind: String, // "process" | "download"
    pub name: String,
    pub pid: Option<u32>,
    pub file_path: Option<String>,
    pub signer: Option<String>,
    pub matched_rule: String,
    pub reason_zh: String,
    pub reason_en: String,
}

#[derive(Debug, Clone)]
pub struct GuardRule {
    /// Lower-case substring matched against the file / process name.
    pub pattern: String,
    pub label: String,
    pub reason_zh: String,
    pub reason_en: String,
}

const GENERIC_STUB_REASON_ZH: &str = "从文件名看，这是一个“下载器式”安装程序，而不是软件本体的独立安装包：它会在安装过程中联网下载内容，安装界面可能带有可选的附加项目。建议确认它来自软件官方网站，并在安装时逐步查看每个勾选项。";
const GENERIC_STUB_REASON_EN: &str = "The file name suggests a downloader-style installer stub rather than a standalone installer. It downloads content during setup and may offer optional extras. Confirm it comes from the official site and review every checkbox while installing.";

/// Built-in rules: generic installer forms only (no vendor or product names).
fn builtin_guard_rules() -> Vec<GuardRule> {
    ["高速下载", "极速下载", "下载安装器", "安全下载器", "_downloader_setup"]
        .iter()
        .map(|p| GuardRule {
            pattern: p.to_string(),
            label: "下载器式安装程序 / Downloader-style installer".to_string(),
            reason_zh: GENERIC_STUB_REASON_ZH.to_string(),
            reason_en: GENERIC_STUB_REASON_EN.to_string(),
        })
        .collect()
}

/// Parses user-defined reminder rules: `pattern<TAB>label<TAB>reason_zh<TAB>reason_en`.
/// Lines starting with `#` and patterns shorter than 3 characters are ignored.
pub fn parse_guard_rules_tsv(content: &str) -> Vec<GuardRule> {
    let mut rules = Vec::new();
    for line in content.lines() {
        let t = line.trim_end_matches('\r');
        if t.trim().is_empty() || t.trim_start().starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = t.split('\t').collect();
        let pattern = cols.first().map(|c| c.trim().to_lowercase()).unwrap_or_default();
        if pattern.chars().count() < 3 || pattern == "pattern" {
            continue;
        }
        let label = cols.get(1).map(|c| c.trim()).filter(|c| !c.is_empty()).unwrap_or("我的提醒规则 / My reminder");
        let reason_zh = cols.get(2).map(|c| c.trim()).filter(|c| !c.is_empty()).unwrap_or("文件名命中了你在 rules\\guard.tsv 中自己添加的提醒关键词。");
        let reason_en = cols.get(3).map(|c| c.trim()).filter(|c| !c.is_empty()).unwrap_or("The file name matches a reminder keyword you added in rules\\guard.tsv.");
        rules.push(GuardRule {
            pattern,
            label: label.to_string(),
            reason_zh: reason_zh.to_string(),
            reason_en: reason_en.to_string(),
        });
    }
    rules
}

fn load_user_guard_rules() -> Vec<GuardRule> {
    let Ok(exe) = std::env::current_exe() else {
        return Vec::new();
    };
    let Some(dir) = exe.parent() else {
        return Vec::new();
    };
    fs::read_to_string(dir.join("rules").join("guard.tsv"))
        .map(|c| parse_guard_rules_tsv(&c))
        .unwrap_or_default()
}

fn active_guard_rules() -> &'static [GuardRule] {
    static RULES: OnceLock<Vec<GuardRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut rules = load_user_guard_rules();
        rules.extend(builtin_guard_rules());
        rules
    })
}

fn match_in<'a>(rules: &'a [GuardRule], haystack: &str) -> Option<&'a GuardRule> {
    let low = haystack.to_lowercase();
    rules.iter().find(|r| low.contains(&r.pattern))
}

pub fn match_guard_rule(haystack: &str) -> Option<(String, String, String)> {
    match_in(active_guard_rules(), haystack)
        .map(|r| (r.label.clone(), r.reason_zh.clone(), r.reason_en.clone()))
}

pub struct GuardSnapshot {
    pub seen_procs: HashMap<u32, String>,
    pub seen_files: HashSet<String>,
}

impl GuardSnapshot {
    pub fn capture_baseline() -> Self {
        let mut seen_procs = HashMap::new();
        for (pid, name) in list_running_procs() {
            seen_procs.insert(pid, name.to_lowercase());
        }
        let mut seen_files = HashSet::new();
        for p in list_watched_installers() {
            seen_files.insert(p.to_string_lossy().to_lowercase());
        }
        Self {
            seen_procs,
            seen_files,
        }
    }

    pub fn poll_new_alerts(&mut self, ignored: &HashSet<String>) -> Vec<GuardAlert> {
        let mut alerts = Vec::new();

        // 1. Check newly spawned processes (prune exited PIDs to prevent PID-reuse blind spots!)
        let current_procs = list_running_procs();
        let mut live_map: HashMap<u32, String> = HashMap::with_capacity(current_procs.len());
        for (pid, name) in current_procs {
            let name_low = name.to_lowercase();
            live_map.insert(pid, name_low.clone());
            let is_new = self
                .seen_procs
                .get(&pid)
                .map(|prev| prev != &name_low)
                .unwrap_or(true);
            if is_new {
                if ignored.contains(&name_low) {
                    continue;
                }
                if let Some((label, r_zh, r_en)) = match_guard_rule(&name) {
                    alerts.push(GuardAlert {
                        id: name_low,
                        kind: "process".to_string(),
                        name,
                        pid: Some(pid),
                        file_path: None,
                        signer: None,
                        matched_rule: label,
                        reason_zh: r_zh,
                        reason_en: r_en,
                    });
                }
            }
        }
        self.seen_procs = live_map;

        // 2. Check newly downloaded .exe / .msi in Downloads & Desktop (supports OneDrive Known Folder Move)
        for p in list_watched_installers() {
            let low = p.to_string_lossy().to_lowercase();
            if self.seen_files.insert(low) {
                let fname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let fname_low = fname.to_lowercase();
                if ignored.contains(&fname_low) {
                    continue;
                }
                if let Some((label, r_zh, r_en)) = match_guard_rule(&fname) {
                    let signer = extract_pe_signer_cn(&p);
                    alerts.push(GuardAlert {
                        id: fname_low,
                        kind: "download".to_string(),
                        name: fname,
                        pid: None,
                        file_path: Some(p.to_string_lossy().to_string()),
                        signer,
                        matched_rule: label,
                        reason_zh: r_zh,
                        reason_en: r_en,
                    });
                }
            }
        }

        alerts
    }
}

/// Process list via the ToolHelp snapshot API: no child process is spawned per poll.
fn list_running_procs() -> Vec<(u32, String)> {
    crate::sys::list_processes()
}

fn resolve_shell_folder(value_name: &str, fallback_sub: &str) -> Option<PathBuf> {
    let profile = std::env::var("USERPROFILE").ok()?;
    if let Some(k) = RegKey::open(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
    ) {
        if let Some(raw) = k.get_string(value_name) {
            let expanded = if raw.to_ascii_lowercase().starts_with("%userprofile%") {
                format!("{}{}", profile, &raw["%userprofile%".len()..])
            } else {
                raw
            };
            let p = PathBuf::from(expanded);
            if p.exists() {
                return Some(p);
            }
        }
    }
    let fb = Path::new(&profile).join(fallback_sub);
    if fb.exists() { Some(fb) } else { None }
}

fn list_watched_installers() -> Vec<PathBuf> {
    let mut files = Vec::new();
    let dirs = [
        resolve_shell_folder("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"),
        resolve_shell_folder("Desktop", "Desktop"),
    ];
    for dir in dirs.into_iter().flatten() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                    if ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("msi") {
                        files.push(p);
                    }
                }
            }
        }
    }
    files
}

/// Safely terminates ONLY the specified installer PID after verifying its live image name still matches
/// (prevents accidentally terminating a recycled PID).
pub fn terminate_process_by_pid(pid: u32, expected_name: Option<&str>) -> Result<String, String> {
    if pid <= 4 {
        return Err("安全保护拦截：禁止中止系统内核进程。".to_string());
    }
    if let Some(exp) = expected_name {
        let live = list_running_procs();
        let matched = live
            .iter()
            .any(|(p, n)| *p == pid && n.eq_ignore_ascii_case(exp));
        if !matched {
            return Err(format!(
                "进程 PID {}（{}）已自行退出或被系统回收，无需中止。",
                pid, exp
            ));
        }
    }
    let out = crate::sys::system_command("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .output()
        .map_err(|e| format!("调用 taskkill 失败: {}", e))?;
    if out.status.success() {
        Ok(format!("已成功中止进程 PID {}（未删除任何磁盘文件）。", pid))
    } else {
        Err(format!(
            "无法中止进程 PID {}（可能已自行退出或需要管理员权限）: {}",
            pid,
            decode_os_bytes(&out.stderr).trim()
        ))
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn builtin_rules_match_generic_stubs_only() {
        let rules = builtin_guard_rules();
        assert!(match_in(&rules, "某软件_高速下载.exe").is_some());
        assert!(match_in(&rules, "tool_downloader_setup.exe").is_some());
        for ordinary in ["7zip_x64.msi", "notepadpp_x64.msi", "Everything-1.4.1.exe", "vendor_setup_1.2.3.exe"] {
            assert!(match_in(&rules, ordinary).is_none(), "{} must not match", ordinary);
        }
    }

    #[test]
    fn builtin_rules_never_name_a_vendor_or_product() {
        // Neutrality guard: built-in reminders describe an installer FORM, never a company or brand.
        // If you need a brand-specific reminder, put it in your own rules\guard.tsv.
        for r in builtin_guard_rules() {
            let text = format!("{} {} {} {}", r.pattern, r.label, r.reason_zh, r.reason_en).to_lowercase();
            assert!(
                text.chars().filter(|c| c.is_ascii_digit()).count() == 0,
                "built-in guard rule must not contain brand-like digits: {}",
                r.pattern
            );
            assert!(!text.contains("捆绑") && !text.contains("流氓") && !text.contains("陷阱"));
        }
    }

    #[test]
    fn parses_user_defined_reminder_rules() {
        let rules = parse_guard_rules_tsv("# my rules\npattern\tlabel\nSomeTool_Setup\t我的提醒\t这是我自己加的\tMine\nab\n");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, "sometool_setup");
        assert!(match_in(&rules, "SomeTool_Setup_v2.exe").is_some());
    }

    #[test]
    fn refuses_terminating_system_pids() {
        assert!(terminate_process_by_pid(0, None).is_err());
        assert!(terminate_process_by_pid(4, None).is_err());
    }
}
