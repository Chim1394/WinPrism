//! WinPrism Core: Attribution-first Windows system change auditing, health check, and rollback engine.

pub mod actions;
pub mod attribution;
pub mod file_inspect;
pub mod guard;
pub mod health;
pub mod knowledge;
pub mod model;
pub mod pe_sig;
pub mod privacy;
pub mod scanner;
pub mod sys;
pub mod win_reg;

pub use attribution::build_attribution_report;
pub use model::{
    AdviceLevel, AttributionGroup, AuditReport, ChangeCategory, HealthCheckItem, HealthStatus,
    ItemRuntimeState, ReportSection, ResourceFootprint, SystemChange,
};
use std::time::Instant;

/// Detects the exact Windows OS edition, release (e.g. 24H2), and build number natively via UTF-16 registry.
pub fn detect_windows_os_version() -> String {
    let Some(rk) = win_reg::RegKey::open(
        win_reg::HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    ) else {
        return "Windows".to_string();
    };
    let raw_product = rk.get_string("ProductName").unwrap_or_else(|| "Windows".to_string());
    let display_ver = rk.get_string("DisplayVersion").unwrap_or_default();
    let build_str = rk.get_string("CurrentBuildNumber").unwrap_or_default();
    let ubr = rk.get_dword("UBR");
    let build_num: u32 = build_str.parse().unwrap_or(0);

    // Windows 11 keeps "Windows 10 ..." in registry ProductName for legacy compat; build >= 22000 is Windows 11.
    let product = if build_num >= 22000 && raw_product.contains("Windows 10") {
        raw_product.replace("Windows 10", "Windows 11")
    } else {
        raw_product
    };

    let build_full = match (build_str.is_empty(), ubr) {
        (false, Some(u)) => format!("Build {}.{}", build_str, u),
        (false, None) => format!("Build {}", build_str),
        _ => String::new(),
    };

    match (display_ver.is_empty(), build_full.is_empty()) {
        (false, false) => format!("{} {} ({})", product, display_ver, build_full),
        (false, true) => format!("{} {}", product, display_ver),
        (true, false) => format!("{} ({})", product, build_full),
        (true, true) => product,
    }
}

/// Runs a full fast offline read-only audit + system core health check.
pub fn run_readonly_audit() -> AuditReport {
    run_readonly_audit_with_progress(|_, _| {})
}

/// Runs a full offline read-only audit while reporting percentage (0..=100) and stage labels.
pub fn run_readonly_audit_with_progress<F: FnMut(u8, &str)>(mut on_progress: F) -> AuditReport {
    let start = Instant::now();
    on_progress(10, "正在检查 10 项 Windows 核心系统健康...");
    let health_checks = health::run_system_health_checks();
    let raw = scanner::scan_windows_system_with_progress(&mut on_progress);
    on_progress(92, "正在归因聚类与内存统计...");
    let elapsed_ms = start.elapsed().as_millis();
    let mut report = build_attribution_report(raw, health_checks, elapsed_ms);
    report.os_version = detect_windows_os_version();
    on_progress(100, "体检完成");
    report
}
