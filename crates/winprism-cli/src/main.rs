mod html_report;
mod web_ui;

use std::env;
use std::fs;
use std::path::Path;
use winprism_core::{actions, run_readonly_audit, HealthStatus, ReportSection};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if args.iter().any(|a| a == "--transparency") {
        print_transparency();
        return;
    }

    match args.first().map(|s| s.as_str()) {
        Some("disable-service") => {
            if let Some(svc) = args.get(1) {
                match actions::create_backup_session(&actions::default_backup_root(), "disable-service") {
                    Ok(bdir) => {
                        let res = actions::disable_service_with_backup(svc, &bdir);
                        actions::discard_session_if_empty(&bdir);
                        println!("{}", res.message);
                        if let Some(p) = res.backup_path {
                            println!("Backup: {}", p.display());
                        }
                    }
                    Err(e) => eprintln!("{}", e),
                }
            } else {
                eprintln!("Usage: winprism disable-service <ServiceName>");
            }
            return;
        }
        Some("restore-service") => {
            if let Some(svc) = args.get(1) {
                match actions::create_backup_session(&actions::default_backup_root(), "restore-service") {
                    Ok(bdir) => {
                        let res = actions::restore_service_auto(svc, &bdir);
                        actions::discard_session_if_empty(&bdir);
                        println!("{}", res.message);
                    }
                    Err(e) => eprintln!("{}", e),
                }
            } else {
                eprintln!("Usage: winprism restore-service <ServiceName>");
            }
            return;
        }
        Some("repair-core") => {
            match actions::create_backup_session(&actions::default_backup_root(), "repair-core") {
                Ok(bdir) => {
                    for r in actions::repair_core_defaults(&bdir) {
                        println!("  [{}] {}", if r.success { "OK" } else { "ERR" }, r.message);
                    }
                    if !actions::discard_session_if_empty(&bdir) {
                        println!("备份目录: {}", bdir.display());
                    }
                }
                Err(e) => eprintln!("{}", e),
            }
            return;
        }
        Some("repair-os") => {
            for r in actions::repair_os_integrity() {
                println!("  [{}] {}", if r.success { "OK" } else { "ERR" }, r.message);
            }
            return;
        }
        Some("rollback") => {
            if let Some(dir) = args.get(1) {
                for r in actions::rollback_backup_dir(Path::new(dir)) {
                    println!("{}", r.message);
                }
            } else {
                eprintln!("Usage: winprism rollback <backup_dir>");
            }
            return;
        }
        Some("clear-screensaver") => {
            match actions::create_backup_session(&actions::default_backup_root(), "clear-screensaver") {
                Ok(bdir) => {
                    let r = actions::clear_screensaver_with_backup(&bdir);
                    actions::discard_session_if_empty(&bdir);
                    println!("[{}] {}", if r.success { "OK" } else { "ERR" }, r.message);
                    if let Some(p) = r.backup_path {
                        println!("Backup: {}", p.display());
                    }
                }
                Err(e) => eprintln!("{}", e),
            }
            return;
        }
        Some("restore-winlogon") => {
            match actions::create_backup_session(&actions::default_backup_root(), "restore-winlogon") {
                Ok(bdir) => {
                    let r = actions::restore_winlogon_shell_with_backup(&bdir);
                    actions::discard_session_if_empty(&bdir);
                    println!("[{}] {}", if r.success { "OK" } else { "ERR" }, r.message);
                    if let Some(p) = r.backup_path {
                        println!("Backup: {}", p.display());
                    }
                }
                Err(e) => eprintln!("{}", e),
            }
            return;
        }
        Some("verify-sfc") => {
            let v = actions::verify_os_files_readonly_with_progress(|_| {});
            println!(
                "SFC_STATUS={} OK={} CLEAN={} VIOLATIONS={}",
                if v.clean { "clean" } else if v.has_violations { "violations" } else { "other" },
                v.ok,
                v.clean,
                v.has_violations
            );
            println!("SUMMARY={}", v.summary_zh);
            return;
        }
        Some("uninstall") => {
            let cmd = args[1..].join(" ");
            if cmd.trim().is_empty() {
                eprintln!("Usage: winprism uninstall <UninstallCommand>");
            } else {
                let r = actions::launch_uninstaller(&cmd);
                println!("[{}] {}", if r.success { "OK" } else { "ERR" }, r.message);
            }
            return;
        }
        Some("disable-startup") => {
            if let (Some(reg_key), Some(val_name)) = (args.get(1), args.get(2)) {
                match actions::create_backup_session(&actions::default_backup_root(), "disable-startup") {
                    Ok(bdir) => {
                        let r = actions::disable_startup_entry_with_backup(reg_key, val_name, &bdir);
                        actions::discard_session_if_empty(&bdir);
                        println!("[{}] {}", if r.success { "OK" } else { "ERR" }, r.message);
                        if let Some(p) = r.backup_path {
                            println!("Backup: {}", p.display());
                        }
                    }
                    Err(e) => eprintln!("{}", e),
                }
            } else {
                eprintln!("Usage: winprism disable-startup <RegKey> <ValueName>");
            }
            return;
        }
        Some("disable-task") => {
            if let Some(tn) = args.get(1) {
                match actions::create_backup_session(&actions::default_backup_root(), "disable-task") {
                    Ok(bdir) => {
                        let r = actions::disable_scheduled_task_with_backup(tn, &bdir);
                        actions::discard_session_if_empty(&bdir);
                        println!("[{}] {}", if r.success { "OK" } else { "ERR" }, r.message);
                        if let Some(p) = r.backup_path {
                            println!("Backup: {}", p.display());
                        }
                    }
                    Err(e) => eprintln!("{}", e),
                }
            } else {
                eprintln!("Usage: winprism disable-task <TaskName>");
            }
            return;
        }
        _ => {}
    }

    // Zero-arg double-click mode: launch the modern local web console directly!
    let mut lang = detect_default_lang();
    if args.is_empty() {
        web_ui::launch_local_console(&lang);
        return;
    }

    let mut html_out: Option<String> = None;
    let mut json_out: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "scan" => {}
            "--html" => {
                if i + 1 < args.len() {
                    html_out = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--json" => {
                if i + 1 < args.len() {
                    json_out = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--lang"
                if i + 1 < args.len() => {
                    let v = args[i + 1].to_lowercase();
                    if v == "en" || v == "zh" {
                        lang = v;
                    }
                    i += 1;
                }
            _ => {}
        }
        i += 1;
    }

    println!(
        "WinPrism v{} — Running fast native read-only audit + 10-point system health check...",
        env!("CARGO_PKG_VERSION")
    );
    let report = run_readonly_audit();

    println!(
        "Done in {:.2}s: {} groups, {} items ({} dead remnants), {:.1} MB attributed memory.\n",
        report.scan_duration_ms as f64 / 1000.0,
        report.groups.len(),
        report.total_changes(),
        report.total_dead_remnants(),
        report.total_memory_mb()
    );

    println!("=== 系统核心健康度体检（10 项）===");
    for h in &report.health_checks {
        let icon = match h.status {
            HealthStatus::Healthy => "[OK]",
            HealthStatus::Warning => "[WARN]",
            HealthStatus::Tampered => "[TAMPERED]",
        };
        println!("  {} {} — {}", icon, h.title, h.summary);
    }

    for sec in [
        ReportSection::CustomNetworkPolicy,
        ReportSection::BackgroundApps,
        ReportSection::DriversAndSecurity,
        ReportSection::NeedsReview,
    ] {
        let items: Vec<_> = report.groups.iter().filter(|g| g.section == sec).collect();
        if items.is_empty() {
            continue;
        }
        println!("\n=== {} ({}) ===", sec.title_zh(), items.len());
        for g in items.iter().take(6) {
            println!(
                "  ├─ [{}] {} ({} 项 | 活跃:{} | 死残留:{})",
                g.advice.badge_zh(),
                g.display_name,
                g.changes.len(),
                g.active_count(),
                g.dead_remnant_count()
            );
        }
        if items.len() > 6 {
            println!("  └─ ... 还有 {} 项（详见 HTML 报告）", items.len() - 6);
        }
    }

    if let Some(ref path) = json_out {
        ensure_parent_dir(path);
        match fs::write(path, report.to_json()) {
            Ok(_) => println!("\n[JSON] Saved to: {}", path),
            Err(e) => eprintln!("\n[JSON] Failed to write {}: {}", path, e),
        }
    }

    if let Some(ref path) = html_out {
        ensure_parent_dir(path);
        let html = html_report::render_html_report(&report, &lang);
        match fs::write(path, html) {
            Ok(_) => println!("[HTML] Saved to: {}", path),
            Err(e) => eprintln!("[HTML] Failed to write {}: {}", path, e),
        }
    }
}

fn detect_default_lang() -> String {
    if let Ok(l) = env::var("LANG") {
        if l.to_lowercase().starts_with("en") {
            return "en".to_string();
        }
    }
    "zh".to_string()
}

fn ensure_parent_dir(path: &str) {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
}

fn print_transparency() {
    println!("=== WinPrism Transparency Notes ===");
    println!("- The audit makes no network requests and sends no telemetry. The only network action in WinPrism is the manual \"Check for updates\" button in the desktop app; `repair-os` runs Microsoft DISM, which may contact Windows Update.");
    println!("- No startup entry, no service, no self-installation. The optional Guard (off by default) keeps the desktop app in the tray while it is on.");
    println!("- No third-party Rust crates in the CLI and core library (Rust standard library + native Windows tools/FFI); the desktop app uses Tauri.");
    println!("- Read-only commands used in `scan`: reg query, tasklist, schtasks, direct read of hosts; signatures are verified locally by Windows (WinVerifyTrust, no revocation lookups).");
    println!("- All mutating actions require explicit invocation + Administrator privileges + automatic .reg backup to %LOCALAPPDATA%\\WinPrism\\backups.");
}

fn print_help() {
    println!("WinPrism v{} — Transparent Windows System Auditor & Reversible Manager", env!("CARGO_PKG_VERSION"));
    println!("\nUsage:");
    println!("  winprism                                 # Double-click mode: read-only scan & open HTML report");
    println!("  winprism scan [--html <f>] [--json <f>]  # Read-only audit + 10-point system health check");
    println!("  winprism disable-service <ServiceName>   # Admin: backup .reg first, then disable service");
    println!("  winprism restore-service <ServiceName>   # Admin: restore a disabled Windows core service");
    println!("  winprism repair-core                     # Admin: backup & restore SMTC/Audio/Update/Screensaver defaults");
    println!("  winprism repair-os                       # Admin: run official Microsoft DISM + SFC OS file recovery");
    println!("  winprism rollback <backup_dir>           # Admin: import all .reg backups in directory");
    println!("  winprism --transparency                  # Print what WinPrism reads, changes and when it goes online");
}
