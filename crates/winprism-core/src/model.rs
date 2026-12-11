//! Core data models for WinPrism read-only audit, full-chain liveness, health checks, and attribution tree.

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ChangeCategory {
    KernelDriver,
    Startup,
    Service,
    ScheduledTask,
    ContextMenu,
    FileAssociation,
    HostsRule,
    FirewallRule,
}

impl ChangeCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChangeCategory::KernelDriver => "KernelDriver",
            ChangeCategory::Startup => "Startup",
            ChangeCategory::Service => "Service",
            ChangeCategory::ScheduledTask => "ScheduledTask",
            ChangeCategory::ContextMenu => "ContextMenu",
            ChangeCategory::FileAssociation => "FileAssociation",
            ChangeCategory::HostsRule => "HostsRule",
            ChangeCategory::FirewallRule => "FirewallRule",
        }
    }

    pub fn label_zh(&self) -> &'static str {
        match self {
            ChangeCategory::KernelDriver => "底层内核驱动 (Ring 0 .sys)",
            ChangeCategory::Startup => "开机自启",
            ChangeCategory::Service => "后台服务",
            ChangeCategory::ScheduledTask => "计划任务",
            ChangeCategory::ContextMenu => "右键菜单",
            ChangeCategory::FileAssociation => "文件关联",
            ChangeCategory::HostsRule => "Hosts 联网规则",
            ChangeCategory::FirewallRule => "防火墙出站拦截",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemRuntimeState {
    Active,
    EnabledIdle,
    Disabled,
    DeadRemnant,
    PolicyRule,
}

impl ItemRuntimeState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ItemRuntimeState::Active => "Active",
            ItemRuntimeState::EnabledIdle => "EnabledIdle",
            ItemRuntimeState::Disabled => "Disabled",
            ItemRuntimeState::DeadRemnant => "DeadRemnant",
            ItemRuntimeState::PolicyRule => "PolicyRule",
        }
    }

    pub fn label_zh(&self) -> &'static str {
        match self {
            ItemRuntimeState::Active => "运行中",
            ItemRuntimeState::EnabledIdle => "已启用",
            ItemRuntimeState::Disabled => "已禁用",
            ItemRuntimeState::DeadRemnant => "死残留 · 文件已丢失",
            ItemRuntimeState::PolicyRule => "生效策略",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthStatus {
    Healthy,
    Warning,
    Tampered,
}

impl HealthStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            HealthStatus::Healthy => "Healthy",
            HealthStatus::Warning => "Warning",
            HealthStatus::Tampered => "Tampered",
        }
    }

    pub fn label_zh(&self) -> &'static str {
        match self {
            HealthStatus::Healthy => "正常",
            HealthStatus::Warning => "需留意",
            HealthStatus::Tampered => "异常 / 疑似被改动",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HealthCheckItem {
    pub id: String,
    pub title: String,
    pub status: HealthStatus,
    pub summary: String,
    pub evidence: Vec<String>,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReportSection {
    /// Custom local network, hosts, outbound firewall, and local license server policies.
    CustomNetworkPolicy,
    /// Resident background apps, updaters, remote desktop tools, and third-party utilities.
    BackgroundApps,
    /// Hardware drivers, OEM control centers, banking USB-Key / CFCA security plugins.
    DriversAndSecurity,
    /// Unknown / unsigned entries with heuristic inference.
    NeedsReview,
}

impl ReportSection {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReportSection::CustomNetworkPolicy => "CustomNetworkPolicy",
            ReportSection::BackgroundApps => "BackgroundApps",
            ReportSection::DriversAndSecurity => "DriversAndSecurity",
            ReportSection::NeedsReview => "NeedsReview",
        }
    }

    pub fn title_zh(&self) -> &'static str {
        match self {
            ReportSection::CustomNetworkPolicy => "本地自定义网络与访问控制策略",
            ReportSection::BackgroundApps => "常驻后台与常见软件组件",
            ReportSection::DriversAndSecurity => "硬件驱动、电脑控制中心与网银安全控件",
            ReportSection::NeedsReview => "未收录项（附智能路径推理猜测）",
        }
    }

    pub fn desc_zh(&self) -> &'static str {
        match self {
            ReportSection::CustomNetworkPolicy => "检测到的系统 hosts 规则、防火墙出站拦截或本地授权许可服务，通常用于禁止特定软件自动更新或在线验证。若依赖当前配置请勿误删，默认保持保留。",
            ReportSection::BackgroundApps => "开机自启、后台更新、计划任务、内核驱动或远程控制软件。平时不用的话，关掉自启能让电脑更安静、省内存。",
            ReportSection::DriversAndSecurity => "声卡/显卡/键鼠驱动、笔记本原厂控温、银行 U 盾控件等。一般建议保留，删掉容易导致没声音或网银用不了。",
            ReportSection::NeedsReview => "特征库暂未收录的程序，系统已根据安装目录和文件名自动推测用途，点开看路径确认即可。",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdviceLevel {
    PreserveByDefault,
    OptionalDisable,
    KeepRecommended,
    InspectCarefully,
}

impl AdviceLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdviceLevel::PreserveByDefault => "PreserveByDefault",
            AdviceLevel::OptionalDisable => "OptionalDisable",
            AdviceLevel::KeepRecommended => "KeepRecommended",
            AdviceLevel::InspectCarefully => "InspectCarefully",
        }
    }

    pub fn badge_zh(&self) -> &'static str {
        match self {
            AdviceLevel::PreserveByDefault => "默认保留 · 慎删",
            AdviceLevel::OptionalDisable => "按需可关",
            AdviceLevel::KeepRecommended => "建议保留",
            AdviceLevel::InspectCarefully => "建议核查",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ResourceFootprint {
    pub memory_bytes: u64,
    pub running_processes: usize,
}

impl ResourceFootprint {
    pub fn memory_mb(&self) -> f64 {
        self.memory_bytes as f64 / (1024.0 * 1024.0)
    }
}

#[derive(Debug, Clone)]
pub struct SystemChange {
    pub category: ChangeCategory,
    pub name: String,
    pub location: String,
    pub target_path: Option<String>,
    pub detail: String,
    pub state: ItemRuntimeState,
    pub preserve_by_default: bool,
}

#[derive(Debug, Clone)]
pub struct AttributionGroup {
    pub id: String,
    pub section: ReportSection,
    pub advice: AdviceLevel,
    pub display_name: String,
    pub version: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub plain_summary: String,
    pub is_inferred: bool,
    pub publisher: Option<String>,
    pub install_root: Option<String>,
    pub is_custom_policy_group: bool,
    pub footprint: ResourceFootprint,
    pub changes: Vec<SystemChange>,
}

impl AttributionGroup {
    pub fn kernel_driver_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.category == ChangeCategory::KernelDriver)
            .count()
    }

    pub fn dead_remnant_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.state == ItemRuntimeState::DeadRemnant)
            .count()
    }

    pub fn disabled_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.state == ItemRuntimeState::Disabled)
            .count()
    }

    pub fn active_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.state == ItemRuntimeState::Active)
            .count()
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditReport {
    pub os_version: String,
    pub generated_at: String,
    pub scan_duration_ms: u128,
    pub health_checks: Vec<HealthCheckItem>,
    pub groups: Vec<AttributionGroup>,
    pub warnings: Vec<String>,
}

impl AuditReport {
    pub fn total_changes(&self) -> usize {
        self.groups.iter().map(|g| g.changes.len()).sum()
    }

    pub fn total_dead_remnants(&self) -> usize {
        self.groups.iter().map(|g| g.dead_remnant_count()).sum()
    }

    pub fn total_memory_mb(&self) -> f64 {
        let total: u64 = self.groups.iter().map(|g| g.footprint.memory_bytes).sum();
        total as f64 / (1024.0 * 1024.0)
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!(
            "  \"os_version\": {},\n",
            json_str(&self.os_version)
        ));
        out.push_str(&format!(
            "  \"generated_at\": {},\n",
            json_str(&self.generated_at)
        ));
        out.push_str(&format!(
            "  \"scan_duration_ms\": {},\n",
            self.scan_duration_ms
        ));
        out.push_str(&format!("  \"total_groups\": {},\n", self.groups.len()));
        out.push_str(&format!("  \"total_changes\": {},\n", self.total_changes()));
        out.push_str(&format!(
            "  \"total_dead_remnants\": {},\n",
            self.total_dead_remnants()
        ));
        out.push_str(&format!(
            "  \"total_memory_mb\": {:.2},\n",
            self.total_memory_mb()
        ));

        out.push_str("  \"health_checks\": [\n");
        for (hi, h) in self.health_checks.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"id\": {},\n", json_str(&h.id)));
            out.push_str(&format!("      \"title\": {},\n", json_str(&h.title)));
            out.push_str(&format!(
                "      \"status\": {},\n",
                json_str(h.status.as_str())
            ));
            out.push_str(&format!("      \"summary\": {},\n", json_str(&h.summary)));
            out.push_str("      \"evidence\": [");
            for (ei, ev) in h.evidence.iter().enumerate() {
                if ei > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_str(ev));
            }
            out.push_str("],\n");
            out.push_str(&format!(
                "      \"remediation\": {}\n",
                json_opt_str(&h.remediation)
            ));
            out.push_str("    }");
            if hi + 1 < self.health_checks.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");

        out.push_str("  \"warnings\": [");
        for (i, w) in self.warnings.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_str(w));
        }
        out.push_str("],\n");

        out.push_str("  \"groups\": [\n");
        for (gi, g) in self.groups.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"id\": {},\n", json_str(&g.id)));
            out.push_str(&format!(
                "      \"section\": {},\n",
                json_str(g.section.as_str())
            ));
            out.push_str(&format!(
                "      \"advice\": {},\n",
                json_str(g.advice.as_str())
            ));
            out.push_str(&format!(
                "      \"display_name\": {},\n",
                json_str(&g.display_name)
            ));
            out.push_str(&format!(
                "      \"version\": {},\n",
                json_opt_str(&g.version)
            ));
            out.push_str(&format!(
                "      \"uninstall_string\": {},\n",
                json_opt_str(&g.uninstall_string)
            ));
            out.push_str(&format!(
                "      \"quiet_uninstall_string\": {},\n",
                json_opt_str(&g.quiet_uninstall_string)
            ));
            out.push_str(&format!(
                "      \"kernel_driver_count\": {},\n",
                g.kernel_driver_count()
            ));
            out.push_str(&format!(
                "      \"plain_summary\": {},\n",
                json_str(&g.plain_summary)
            ));
            out.push_str(&format!("      \"is_inferred\": {},\n", g.is_inferred));
            out.push_str(&format!(
                "      \"publisher\": {},\n",
                json_opt_str(&g.publisher)
            ));
            out.push_str(&format!(
                "      \"install_root\": {},\n",
                json_opt_str(&g.install_root)
            ));
            out.push_str(&format!(
                "      \"is_custom_policy_group\": {},\n",
                g.is_custom_policy_group
            ));
            out.push_str(&format!(
                "      \"memory_mb\": {:.2},\n",
                g.footprint.memory_mb()
            ));
            out.push_str(&format!(
                "      \"running_processes\": {},\n",
                g.footprint.running_processes
            ));
            out.push_str("      \"changes\": [\n");
            for (ci, c) in g.changes.iter().enumerate() {
                out.push_str("        {\n");
                out.push_str(&format!(
                    "          \"category\": {},\n",
                    json_str(c.category.as_str())
                ));
                out.push_str(&format!("          \"name\": {},\n", json_str(&c.name)));
                out.push_str(&format!(
                    "          \"location\": {},\n",
                    json_str(&c.location)
                ));
                out.push_str(&format!(
                    "          \"target_path\": {},\n",
                    json_opt_str(&c.target_path)
                ));
                out.push_str(&format!("          \"detail\": {},\n", json_str(&c.detail)));
                out.push_str(&format!(
                    "          \"state\": {},\n",
                    json_str(c.state.as_str())
                ));
                out.push_str(&format!(
                    "          \"preserve_by_default\": {}\n",
                    c.preserve_by_default
                ));
                out.push_str("        }");
                if ci + 1 < g.changes.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str("      ]\n");
            out.push_str("    }");
            if gi + 1 < self.groups.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n");
        out.push_str("}\n");
        out
    }
}

pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(opt: &Option<String>) -> String {
    match opt {
        Some(s) => json_str(s),
        None => "null".to_string(),
    }
}
