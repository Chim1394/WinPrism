#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, WindowEvent};
use winprism_core::{
    actions, detect_windows_os_version, file_inspect, guard, privacy,
    run_readonly_audit_with_progress,
};

struct GuardRuntimeState {
    enabled: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    ignored: Arc<Mutex<HashSet<String>>>,
}

#[derive(Serialize, Clone)]
struct GuardAlertPayload {
    id: String,
    kind: String,
    name: String,
    pid: Option<u32>,
    file_path: Option<String>,
    signer: Option<String>,
    matched_rule: String,
    reason_zh: String,
    reason_en: String,
}

#[derive(Serialize, Clone)]
struct ProgressPayload {
    pct: u8,
    step: String,
}

#[derive(Serialize)]
struct SfcResponse {
    ok: bool,
    clean: bool,
    has_violations: bool,
    summary_zh: String,
    summary_en: String,
    detail: String,
}

#[derive(Serialize)]
struct EnvStatus {
    is_admin: bool,
    os_version: String,
    app_version: String,
    backup_root: String,
    backups: Vec<BackupItem>,
}

/// (uninstall_string, quiet_uninstall_string) exactly as read from the registry during the audit.
type UninstallCommands = (Option<String>, Option<String>);

struct VerifiedUninstallState {
    /// Populated exclusively by `run_audit`: group_id -> (uninstall_string, quiet_uninstall_string)
    by_group_id: Mutex<HashMap<String, UninstallCommands>>,
}

#[derive(Serialize)]
struct BackupItem {
    name: String,
    path: String,
    action: String,
}

#[derive(Serialize)]
struct AuditEnvelope {
    is_admin: bool,
    backup_root: String,
    backups: Vec<BackupItem>,
    report_json: String,
}

#[derive(Serialize)]
struct OpResponse {
    ok: bool,
    message: String,
    backup_path: Option<String>,
}

fn list_backups() -> Vec<BackupItem> {
    let root = actions::default_backup_root();
    let mut items = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() && p.join("manifest.json").exists() {
                let action = fs::read_to_string(p.join("manifest.json"))
                    .ok()
                    .and_then(|s| {
                        s.lines()
                            .find(|l| l.contains("\"action\""))
                            .and_then(|l| l.split(':').nth(1))
                            .map(|v| v.trim().trim_matches(',').trim_matches('"').to_string())
                    })
                    .unwrap_or_else(|| "backup".to_string());
                items.push(BackupItem {
                    name: e.file_name().to_string_lossy().to_string(),
                    path: p.to_string_lossy().to_string(),
                    action,
                });
            }
        }
    }
    items.sort_by(|a, b| b.name.cmp(&a.name));
    items
}

#[tauri::command]
fn get_initial_tab() -> String {
    for arg in std::env::args() {
        if let Some(tab) = arg.strip_prefix("--tab=") {
            if matches!(tab, "audit" | "privacy" | "inspect" | "guard" | "sfc" | "backups") {
                return tab.to_string();
            }
        }
    }
    "audit".to_string()
}

#[tauri::command]
async fn get_env_status() -> Result<EnvStatus, String> {
    tauri::async_runtime::spawn_blocking(|| EnvStatus {
        is_admin: actions::is_administrator(),
        os_version: detect_windows_os_version(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        backup_root: actions::default_backup_root().to_string_lossy().to_string(),
        backups: list_backups(),
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_audit(
    app: tauri::AppHandle,
    state: tauri::State<'_, VerifiedUninstallState>,
) -> Result<AuditEnvelope, String> {
    let app_clone = app.clone();
    let report = tauri::async_runtime::spawn_blocking(move || {
        run_readonly_audit_with_progress(|pct, step| {
            let _ = app_clone.emit(
                "audit-progress",
                ProgressPayload {
                    pct,
                    step: step.to_string(),
                },
            );
        })
    })
    .await
    .map_err(|e| e.to_string())?;

    if let Ok(mut map) = state.by_group_id.lock() {
        map.clear();
        for g in &report.groups {
            if g.uninstall_string.is_some() || g.quiet_uninstall_string.is_some() {
                map.insert(
                    g.id.clone(),
                    (g.uninstall_string.clone(), g.quiet_uninstall_string.clone()),
                );
            }
        }
    }

    let (is_admin, backup_root, backups) = tauri::async_runtime::spawn_blocking(|| {
        (
            actions::is_administrator(),
            actions::default_backup_root().to_string_lossy().to_string(),
            list_backups(),
        )
    })
    .await
    .map_err(|e| e.to_string())?;

    Ok(AuditEnvelope {
        is_admin,
        backup_root,
        backups,
        report_json: report.to_json(),
    })
}

#[tauri::command]
async fn disable_single_service(service: String) -> Result<OpResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        match actions::create_backup_session(&actions::default_backup_root(), &format!("disable_{}", service)) {
            Ok(bdir) => {
                let r = actions::disable_service_with_backup(&service, &bdir);
                actions::discard_session_if_empty(&bdir);
                OpResponse {
                    ok: r.success,
                    message: r.message,
                    backup_path: r.backup_path.map(|p| p.to_string_lossy().to_string()),
                }
            }
            Err(e) => OpResponse { ok: false, message: e, backup_path: None },
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn restore_single_service(service: String) -> Result<OpResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        match actions::create_backup_session(&actions::default_backup_root(), &format!("restore_{}", service)) {
            Ok(bdir) => {
                let r = actions::restore_service_auto(&service, &bdir);
                actions::discard_session_if_empty(&bdir);
                OpResponse {
                    ok: r.success,
                    message: r.message,
                    backup_path: r.backup_path.map(|p| p.to_string_lossy().to_string()),
                }
            }
            Err(e) => OpResponse { ok: false, message: e, backup_path: None },
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn clear_screensaver_only() -> Result<OpResponse, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match actions::create_backup_session(&actions::default_backup_root(), "clear_screensaver") {
            Ok(bdir) => {
                let r = actions::clear_screensaver_with_backup(&bdir);
                actions::discard_session_if_empty(&bdir);
                OpResponse {
                    ok: r.success,
                    message: r.message,
                    backup_path: r.backup_path.map(|p| p.to_string_lossy().to_string()),
                }
            }
            Err(e) => OpResponse { ok: false, message: e, backup_path: None },
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn restore_winlogon_only() -> Result<OpResponse, String> {
    tauri::async_runtime::spawn_blocking(|| {
        match actions::create_backup_session(&actions::default_backup_root(), "restore_winlogon") {
            Ok(bdir) => {
                let r = actions::restore_winlogon_shell_with_backup(&bdir);
                actions::discard_session_if_empty(&bdir);
                OpResponse {
                    ok: r.success,
                    message: r.message,
                    backup_path: r.backup_path.map(|p| p.to_string_lossy().to_string()),
                }
            }
            Err(e) => OpResponse { ok: false, message: e, backup_path: None },
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn verify_os_files(app: tauri::AppHandle) -> Result<SfcResponse, String> {
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let v = actions::verify_os_files_readonly_with_progress(|pct| {
            let _ = app_clone.emit(
                "sfc-progress",
                ProgressPayload {
                    pct,
                    step: format!("{}%", pct),
                },
            );
        });
        SfcResponse {
            ok: v.ok,
            clean: v.clean,
            has_violations: v.has_violations,
            summary_zh: v.summary_zh,
            summary_en: v.summary_en,
            detail: v.detail,
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    actions::open_external_url(&url)
}

#[derive(Serialize)]
struct UpdateCheckResponse {
    ok: bool,
    has_update: bool,
    source: String,
    latest_version: String,
    download_url: String,
    message: String,
}

/// Parses "1.2.3" / "v1.2.3" into comparable numeric parts.
fn parse_version(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches('v')
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

/// True only when `latest` is strictly newer than `current` (never for an older or equal tag).
fn is_newer_version(latest: &str, current: &str) -> bool {
    let (l, c) = (parse_version(latest), parse_version(current));
    !l.is_empty() && l > c
}

/// Reads a top-level string field from a JSON document.
fn json_string_field(body: &str, key: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get(key)?
        .as_str()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

/// The ONLY network access in WinPrism. Runs solely when the user clicks "Check for updates":
/// one HTTPS GET for version metadata (GitHub Releases API, then the project's own mirror).
/// Nothing about this computer or its audit results is sent.
#[tauri::command]
async fn check_latest_update() -> Result<UpdateCheckResponse, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let current = env!("CARGO_PKG_VERSION");

        // 1. Try GitHub Releases API first (4s timeout)
        let gh_out = winprism_core::sys::system_command("curl")
            .args([
                "-fsSL",
                "--connect-timeout",
                "4",
                "--max-time",
                "6",
                "-H",
                "User-Agent: WinPrism-UpdateCheck",
                "https://api.github.com/repos/Chim1394/WinPrism/releases/latest",
            ])
            .output();

        if let Ok(o) = gh_out {
            if o.status.success() {
                let body = String::from_utf8_lossy(&o.stdout);
                if let Some(tag) = json_string_field(&body, "tag_name") {
                    let latest = tag.trim_start_matches('v').to_string();
                    let has_update = is_newer_version(&latest, current);
                    return UpdateCheckResponse {
                        ok: true,
                        has_update,
                        source: "GitHub".to_string(),
                        latest_version: latest.clone(),
                        download_url: "https://github.com/Chim1394/WinPrism/releases".to_string(),
                        message: if has_update {
                            format!("检测到新版本 v{}（当前 v{}）。点击下方按钮将在浏览器打开下载页，下载便携压缩包覆盖替换即可。", latest, current)
                        } else {
                            format!("当前 v{} 已是最新版本（来源：GitHub）。", current)
                        },
                    };
                }
            }
        }

        // 2. Automatic fallback to China domestic OSS mirror (soft.ashhub.cn)
        let cn_out = winprism_core::sys::system_command("curl")
            .args([
                "-fsSL",
                "--connect-timeout",
                "4",
                "--max-time",
                "6",
                "https://soft.ashhub.cn/winprism/latest.json",
            ])
            .output();

        if let Ok(o) = cn_out {
            if o.status.success() {
                let body = String::from_utf8_lossy(&o.stdout);
                if let Some(ver) = json_string_field(&body, "version") {
                    let latest = ver.trim_start_matches('v').to_string();
                    let has_update = is_newer_version(&latest, current);
                    return UpdateCheckResponse {
                        ok: true,
                        has_update,
                        source: "ashhub.cn".to_string(),
                        latest_version: latest.clone(),
                        download_url: "https://ashhub.cn/winprism/".to_string(),
                        message: if has_update {
                            format!("通过国内镜像检测到新版本 v{}（当前 v{}）。点击下方按钮将在浏览器打开国内高速下载页，解压覆盖即可完成更新。", latest, current)
                        } else {
                            format!("当前 v{} 已是最新版本（来源：国内镜像 ashhub.cn）。", current)
                        },
                    };
                }
            }
        }

        UpdateCheckResponse {
            ok: false,
            has_update: false,
            source: "offline".to_string(),
            latest_version: current.to_string(),
            download_url: "https://ashhub.cn/winprism/".to_string(),
            message: format!(
                "未能连接到更新服务器（当前 v{}，可能处于离线或网络受限环境）。WinPrism 的其他功能不需要联网，可稍后再试或直接访问项目主页查看新版本。",
                current
            ),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn repair_os_files(app: tauri::AppHandle) -> Result<OpResponse, String> {
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let results = actions::repair_os_integrity_with_progress(|pct, step| {
            let _ = app_clone.emit(
                "sfc-progress",
                ProgressPayload {
                    pct,
                    step: step.to_string(),
                },
            );
        });
        let ok = !results.is_empty() && results.iter().all(|r| r.success);
        let msg = results.iter().map(|r| r.message.as_str()).collect::<Vec<_>>().join("\n");
        OpResponse { ok, message: msg, backup_path: None }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn rollback_session(dir: String) -> Result<OpResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let backup_root = actions::default_backup_root();
        let Ok(canon_root) = fs::canonicalize(&backup_root) else {
            return OpResponse {
                ok: false,
                message: "备份根目录不存在，无法执行回滚。".to_string(),
                backup_path: None,
            };
        };
        let Ok(canon_dir) = fs::canonicalize(PathBuf::from(&dir)) else {
            return OpResponse {
                ok: false,
                message: "指定的备份目录不存在。".to_string(),
                backup_path: None,
            };
        };
        if !canon_dir.starts_with(&canon_root) {
            return OpResponse {
                ok: false,
                message: "安全保护拦截：仅允许从 WinPrism 备份目录内执行回滚。".to_string(),
                backup_path: None,
            };
        }
        let results = actions::rollback_backup_dir(&canon_dir);
        let ok = !results.is_empty() && results.iter().all(|r| r.success);
        let msg = results.iter().map(|r| r.message.as_str()).collect::<Vec<_>>().join("\n");
        OpResponse { ok, message: msg, backup_path: None }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn launch_uninstaller(
    group_id: String,
    quiet: bool,
    state: tauri::State<'_, VerifiedUninstallState>,
) -> Result<OpResponse, String> {
    let verified_cmd = {
        let map = state.by_group_id.lock().map_err(|e| e.to_string())?;
        map.get(&group_id).and_then(|(normal, silent)| {
            if quiet {
                silent.clone().or_else(|| normal.clone())
            } else {
                normal.clone().or_else(|| silent.clone())
            }
        })
    };

    let Some(cmd) = verified_cmd else {
        return Ok(OpResponse {
            ok: false,
            message: "未在当前体检结果中找到该项已验证的官方卸载命令，请重新体检后再试。".to_string(),
            backup_path: None,
        });
    };

    tauri::async_runtime::spawn_blocking(move || {
        let r = actions::launch_uninstaller(&cmd);
        OpResponse {
            ok: r.success,
            message: r.message,
            backup_path: None,
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn relaunch_as_admin(tab: Option<String>, app: tauri::AppHandle) -> Result<(), String> {
    actions::relaunch_current_exe_as_admin(tab.as_deref())?;
    let _ = app.remove_tray_by_id("guard-tray");
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn run_privacy_audit_cmd() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| privacy::run_privacy_audit().to_json(false))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_privacy_evidence_cmd() -> Result<OpResponse, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let rep = privacy::run_privacy_audit();
        match privacy::export_privacy_evidence(&rep) {
            Ok(p) => OpResponse {
                ok: true,
                message: format!("已将带 SHA-256 与精确时间戳的隐私留证报告导出至桌面：{}", p.display()),
                backup_path: Some(p.to_string_lossy().to_string()),
            },
            Err(e) => OpResponse {
                ok: false,
                message: e,
                backup_path: None,
            },
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn inspect_file_cmd(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let clean = path.trim().trim_matches('"').to_string();
        file_inspect::inspect_file_static(Path::new(&clean)).map(|r| r.to_json())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Native Windows Open File Dialog via comdlg32.dll (zero external dependencies).
#[tauri::command]
async fn pick_file_dialog() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        #[repr(C)]
        struct OpenFileNameW {
            l_struct_size: u32,
            hwnd_owner: *mut std::ffi::c_void,
            h_instance: *mut std::ffi::c_void,
            lpstr_filter: *const u16,
            lpstr_custom_filter: *mut u16,
            n_max_cust_filter: u32,
            n_filter_index: u32,
            lpstr_file: *mut u16,
            n_max_file: u32,
            lpstr_file_title: *mut u16,
            n_max_file_title: u32,
            lpstr_initial_dir: *const u16,
            lpstr_title: *const u16,
            flags: u32,
            n_file_offset: u16,
            n_file_extension: u16,
            lpstr_def_ext: *const u16,
            l_cust_data: isize,
            lpfn_hook: *const std::ffi::c_void,
            lp_template_name: *const u16,
            pv_reserved: *mut std::ffi::c_void,
            dw_reserved: u32,
            flags_ex: u32,
        }
        #[link(name = "comdlg32")]
        extern "system" {
            fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        }
        let filter: Vec<u16> = "Executables (*.exe;*.dll;*.msi)\0*.exe;*.dll;*.msi\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title: Vec<u16> = "Select File for Offline Static Inspection\0"
            .encode_utf16()
            .collect();
        let mut file_buf = vec![0u16; 1024];
        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: std::ptr::null_mut(),
            h_instance: std::ptr::null_mut(),
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title.as_ptr(),
            flags: 0x0008_1808, // OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: std::ptr::null(),
            l_cust_data: 0,
            lpfn_hook: std::ptr::null(),
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };
        // SAFETY: All buffers live for the duration of GetOpenFileNameW.
        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok != 0 {
            let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
            let s = String::from_utf16_lossy(&file_buf[..end]);
            if s.is_empty() { None } else { Some(s) }
        } else {
            None
        }
    })
    .await
    .map_err(|e| e.to_string())
}

fn show_and_focus_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn ensure_guard_tray(app: &tauri::AppHandle) {
    if app.tray_by_id("guard-tray").is_some() {
        return;
    }
    let Ok(show_item) = MenuItem::with_id(app, "tray-show", "显示 WinPrism 主窗口 / Open WinPrism", true, None::<&str>) else {
        return;
    };
    let Ok(quit_item) = MenuItem::with_id(app, "tray-quit", "关闭守卫并完全退出 / Disable Guard & Exit", true, None::<&str>) else {
        return;
    };
    let Ok(menu) = Menu::with_items(app, &[&show_item, &quit_item]) else {
        return;
    };
    let mut builder = TrayIconBuilder::with_id("guard-tray")
        .tooltip("WinPrism · 安装提醒守卫运行中")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| match event.id.as_ref() {
            "tray-show" => show_and_focus_main_window(app_handle),
            "tray-quit" => {
                let st = app_handle.state::<GuardRuntimeState>();
                st.enabled.store(false, Ordering::SeqCst);
                st.generation.fetch_add(1, Ordering::SeqCst);
                let _ = app_handle.remove_tray_by_id("guard-tray");
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_and_focus_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    let _ = builder.build(app);
}

#[tauri::command]
fn set_guard_enabled(
    enabled: bool,
    app: tauri::AppHandle,
    state: tauri::State<'_, GuardRuntimeState>,
) -> bool {
    state.enabled.store(enabled, Ordering::SeqCst);
    let my_gen = state.generation.fetch_add(1, Ordering::SeqCst) + 1;
    if enabled {
        ensure_guard_tray(&app);
        let flag = Arc::clone(&state.enabled);
        let gen_ref = Arc::clone(&state.generation);
        let ignored = Arc::clone(&state.ignored);
        let app_handle = app.clone();
        std::thread::spawn(move || {
            let mut snap = guard::GuardSnapshot::capture_baseline();
            while flag.load(Ordering::SeqCst) && gen_ref.load(Ordering::SeqCst) == my_gen {
                std::thread::sleep(Duration::from_secs(2));
                if !flag.load(Ordering::SeqCst) || gen_ref.load(Ordering::SeqCst) != my_gen {
                    break;
                }
                let ig = ignored.lock().map(|g| g.clone()).unwrap_or_default();
                let alerts = snap.poll_new_alerts(&ig);
                if !alerts.is_empty() {
                    show_and_focus_main_window(&app_handle);
                    for alert in alerts {
                        let _ = app_handle.emit(
                            "guard-alert",
                            GuardAlertPayload {
                                id: alert.id,
                                kind: alert.kind,
                                name: alert.name,
                                pid: alert.pid,
                                file_path: alert.file_path,
                                signer: alert.signer,
                                matched_rule: alert.matched_rule,
                                reason_zh: alert.reason_zh,
                                reason_en: alert.reason_en,
                            },
                        );
                    }
                }
            }
        });
    } else {
        let _ = app.remove_tray_by_id("guard-tray");
    }
    enabled
}

#[tauri::command]
fn guard_ignore_id(id: String, state: tauri::State<'_, GuardRuntimeState>) {
    if let Ok(mut g) = state.ignored.lock() {
        g.insert(id.to_lowercase());
    }
}

#[derive(serde::Deserialize)]
struct StartupTarget {
    reg_key: String,
    value_name: String,
}

#[tauri::command]
async fn run_safe_relief_batch(
    services: Vec<String>,
    startups: Vec<StartupTarget>,
    tasks: Vec<String>,
) -> Result<OpResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if services.is_empty() && startups.is_empty() && tasks.is_empty() {
            return OpResponse {
                ok: false,
                message: "未勾选任何项目。".to_string(),
                backup_path: None,
            };
        }
        let bdir = match actions::create_backup_session(&actions::default_backup_root(), "safe-relief") {
            Ok(d) => d,
            Err(e) => {
                return OpResponse {
                    ok: false,
                    message: e,
                    backup_path: None,
                }
            }
        };
        let mut ok_count = 0usize;
        let mut skip_count = 0usize;
        let mut lines: Vec<String> = Vec::new();
        for svc in services {
            let r = actions::disable_service_with_backup(&svc, &bdir);
            if r.success {
                ok_count += 1;
            } else {
                skip_count += 1;
            }
            lines.push(format!("[{}] 服务 {}: {}", if r.success { "OK" } else { "SKIP" }, svc, r.message));
        }
        for st in startups {
            let r = actions::disable_startup_entry_with_backup(&st.reg_key, &st.value_name, &bdir);
            if r.success {
                ok_count += 1;
            } else {
                skip_count += 1;
            }
            lines.push(format!("[{}] 自启 {}: {}", if r.success { "OK" } else { "SKIP" }, st.value_name, r.message));
        }
        for tn in tasks {
            let r = actions::disable_scheduled_task_with_backup(&tn, &bdir);
            if r.success {
                ok_count += 1;
            } else {
                skip_count += 1;
            }
            lines.push(format!("[{}] 计划任务 {}: {}", if r.success { "OK" } else { "SKIP" }, tn, r.message));
        }
        if ok_count == 0 {
            let _ = fs::remove_dir_all(&bdir);
            return OpResponse {
                ok: false,
                message: format!(
                    "本次没有项目被修改（已跳过/保护 {} 项），未创建空备份。\n{}",
                    skip_count,
                    lines.join("\n")
                ),
                backup_path: None,
            };
        }
        let summary = format!(
            "已停用 {} 项后台服务/自启/计划任务，跳过或受保护 {} 项。本次只修改了启动设置，没有删除任何文件；已生成可回滚的备份。\n{}",
            ok_count,
            skip_count,
            lines.join("\n")
        );
        OpResponse {
            ok: true,
            message: summary,
            backup_path: Some(bdir.to_string_lossy().to_string()),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn guard_terminate_pid(pid: u32, expected_name: Option<String>) -> Result<OpResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        match guard::terminate_process_by_pid(pid, expected_name.as_deref()) {
            Ok(msg) => OpResponse {
                ok: true,
                message: msg,
                backup_path: None,
            },
            Err(msg) => OpResponse {
                ok: false,
                message: msg,
                backup_path: None,
            },
        }
    })
    .await
    .map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .manage(VerifiedUninstallState {
            by_group_id: Mutex::new(HashMap::new()),
        })
        .manage(GuardRuntimeState {
            enabled: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
            ignored: Arc::new(Mutex::new(HashSet::new())),
        })
        .on_window_event(|win, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let st = win.app_handle().state::<GuardRuntimeState>();
                if st.enabled.load(Ordering::SeqCst) && win.app_handle().tray_by_id("guard-tray").is_some() {
                    api.prevent_close();
                    let _ = win.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_env_status,
            run_audit,
            disable_single_service,
            restore_single_service,
            clear_screensaver_only,
            restore_winlogon_only,
            verify_os_files,
            repair_os_files,
            rollback_session,
            launch_uninstaller,
            relaunch_as_admin,
            get_initial_tab,
            open_url,
            check_latest_update,
            run_privacy_audit_cmd,
            export_privacy_evidence_cmd,
            inspect_file_cmd,
            pick_file_dialog,
            set_guard_enabled,
            guard_ignore_id,
            guard_terminate_pid,
            run_safe_relief_batch,
        ])
        .run(tauri::generate_context!())
        .expect("error while running WinPrism desktop app");
}

#[cfg(test)]
mod update_tests {
    use super::*;

    #[test]
    fn only_strictly_newer_versions_count_as_updates() {
        assert!(is_newer_version("0.1.1", "0.1.0"));
        assert!(is_newer_version("v0.2.0", "0.1.9"));
        assert!(is_newer_version("0.10.0", "0.9.0"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.0.9", "0.1.0"));
        assert!(!is_newer_version("", "0.1.0"));
    }

    #[test]
    fn reads_version_fields_from_json() {
        assert_eq!(json_string_field(r#"{"tag_name":"v0.1.1","x":1}"#, "tag_name").as_deref(), Some("v0.1.1"));
        assert_eq!(json_string_field("not json", "version"), None);
    }
}

#[cfg(test)]
mod ui_rules_tests {
    const UI: &str = include_str!("../ui/index.html");
    const CONF: &str = include_str!("../tauri.conf.json");

    #[test]
    fn interface_avoids_absolute_claims() {
        for word in ["绝不", "100% read", "零风险", "高危", "high-risk"] {
            assert!(!UI.contains(word), "ui/index.html contains {word}");
        }
        let lower = UI.to_lowercase();
        for word in ["never ", "zero "] {
            assert!(!lower.contains(word), "ui/index.html contains {word:?}");
        }
    }

    #[test]
    fn content_security_policy_blocks_remote_content() {
        let conf: serde_json::Value = serde_json::from_str(CONF).unwrap();
        let csp = &conf["app"]["security"]["csp"];
        assert_eq!(csp["default-src"], "'self'");
        assert_eq!(csp["script-src"], "'self'");
        assert_eq!(csp["connect-src"], "ipc: http://ipc.localhost");
        assert_eq!(csp["object-src"], "'none'");
        // Inline event handlers are not allowed; all events are bound from script (data-act).
        assert_eq!(csp["script-src-attr"], "'none'");
    }

    #[test]
    fn every_ui_action_is_registered_and_used() {
        let reg_start = UI.find("const UI_ACTIONS = {").expect("UI_ACTIONS registry");
        let reg_end = reg_start + UI[reg_start..].find("\n};").unwrap();
        let registry = &UI[reg_start..reg_end];
        let registered: Vec<&str> = registry
            .lines()
            .skip(1)
            .filter_map(|l| l.trim().split_once(':').map(|(k, _)| k.trim()))
            .collect();
        let mut used = Vec::new();
        let mut rest = UI;
        while let Some(i) = rest.find("data-act=\"") {
            rest = &rest[i + 10..];
            let name = &rest[..rest.find('"').unwrap()];
            if name.chars().all(|c| c.is_ascii_alphanumeric()) {
                assert!(registered.contains(&name), "data-act=\"{name}\" has no handler in UI_ACTIONS");
                used.push(name);
            }
        }
        for r in &registered {
            assert!(used.contains(r), "UI_ACTIONS.{r} is never used");
        }
    }

    #[test]
    fn interface_has_no_inline_event_handlers() {
        let bytes = UI.as_bytes();
        for (i, w) in bytes.windows(3).enumerate() {
            if w[0].is_ascii_whitespace() && w[1] == b'o' && w[2] == b'n' {
                let rest = &UI[i + 3..];
                let name: String = rest.chars().take_while(|c| c.is_ascii_lowercase()).collect();
                let after = &rest[name.len()..];
                assert!(
                    name.is_empty() || !after.starts_with("=\""),
                    "inline handler on{name}= in ui/index.html"
                );
            }
        }
    }
}
