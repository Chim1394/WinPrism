//! Attribution tree builder: groups scattered Windows changes under their
//! originating software/publisher or custom policy bucket, enriches with plain-language explanations,
//! and aggregates live memory usage by running executable name.

use crate::knowledge::KnowledgeBase;
use crate::model::{
    AttributionGroup, AuditReport, ChangeCategory, HealthCheckItem, ReportSection,
    ResourceFootprint, SystemChange,
};
use crate::scanner::{resolve_exe_path, InstalledAppInfo, ProcessMetric, RawScanOutput};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

struct DraftGroup {
    id: String,
    raw_display: String,
    publisher: Option<String>,
    install_root: Option<String>,
    policy_family_key: Option<String>,
    changes: Vec<SystemChange>,
}

pub fn build_attribution_report(
    raw: RawScanOutput,
    health_checks: Vec<HealthCheckItem>,
    scan_duration_ms: u128,
) -> AuditReport {
    let kb = KnowledgeBase::load();
    let mut drafts: BTreeMap<String, DraftGroup> = BTreeMap::new();

    for finding in raw.findings {
        let (group_key, raw_display, publisher, install_root, policy_key) = classify_finding(
            &finding.change.category,
            &finding.change.name,
            &finding.change.target_path,
            &finding.publisher_hint,
        );

        let draft = drafts
            .entry(group_key.clone())
            .or_insert_with(|| DraftGroup {
                id: group_key,
                raw_display,
                publisher,
                install_root,
                policy_family_key: policy_key,
                changes: Vec::new(),
            });

        if draft.publisher.is_none() && finding.publisher_hint.is_some() {
            draft.publisher = finding.publisher_hint.clone();
        }
        draft.changes.push(finding.change);
    }

    let mut groups: Vec<AttributionGroup> = Vec::with_capacity(drafts.len());

    for draft in drafts.into_values() {
        let is_policy = draft.policy_family_key.is_some();
        let explanation = if let Some(ref pkey) = draft.policy_family_key {
            kb.explain_policy_group(pkey, draft.changes.len())
        } else {
            let sample_paths: Vec<String> = draft
                .changes
                .iter()
                .filter_map(|c| {
                    c.target_path
                        .clone()
                        .or_else(|| Some(format!("{} {}", c.name, c.location)))
                })
                .collect();
            let cats: Vec<ChangeCategory> = draft.changes.iter().map(|c| c.category.clone()).collect();
            kb.explain_software_group(
                &draft.raw_display,
                draft.publisher.as_deref(),
                draft.install_root.as_deref(),
                &sample_paths,
                &cats,
            )
        };

        let mut plain_summary = explanation.plain_summary;
        let kdrv_count = draft
            .changes
            .iter()
            .filter(|c| c.category == ChangeCategory::KernelDriver)
            .count();
        if kdrv_count > 0 && !is_policy {
            plain_summary.push_str(&format!(
                " ⚠️ 底层警报：检测到该软件在系统内核层注册了 {} 个 Ring 0 驱动（.sys），拥有最高系统权限，可能带有自我保护；如需彻底移除建议在 Windows 安全模式下进行。",
                kdrv_count
            ));
        }

        let matched_app = if !is_policy {
            match_installed_app(
                &raw.installed_apps,
                draft.publisher.as_deref(),
                draft.install_root.as_deref(),
                &draft.raw_display,
            )
        } else {
            None
        };
        let version = matched_app.and_then(|a| a.display_version.clone());
        let uninstall_string = matched_app.and_then(|a| a.uninstall_string.clone());
        let quiet_uninstall_string = matched_app.and_then(|a| a.quiet_uninstall_string.clone());

        let mut group = AttributionGroup {
            id: draft.id,
            section: explanation.section,
            advice: explanation.advice,
            display_name: explanation.friendly_name,
            version,
            uninstall_string,
            quiet_uninstall_string,
            plain_summary,
            is_inferred: explanation.is_inferred,
            publisher: draft.publisher,
            install_root: draft.install_root,
            is_custom_policy_group: is_policy,
            footprint: ResourceFootprint::default(),
            changes: draft.changes,
        };

        if !group.is_custom_policy_group {
            aggregate_memory_for_group(&mut group, &raw.process_by_name);
        }

        groups.push(group);
    }

    // Secondary merge: unify groups that resolved to the exact same friendly display_name + section
    // (e.g., when one entry of BaiduNetdisk was signed and another was attributed by install folder)
    let mut merged: BTreeMap<(ReportSection, String), AttributionGroup> = BTreeMap::new();
    for g in groups {
        let key = (g.section.clone(), g.display_name.clone());
        if let Some(existing) = merged.get_mut(&key) {
            existing.changes.extend(g.changes);
            existing.footprint.memory_bytes = existing
                .footprint
                .memory_bytes
                .saturating_add(g.footprint.memory_bytes);
            existing.footprint.running_processes += g.footprint.running_processes;
            if existing.publisher.is_none() {
                existing.publisher = g.publisher;
            }
            if existing.install_root.is_none() {
                existing.install_root = g.install_root;
            }
            if existing.version.is_none() {
                existing.version = g.version;
            }
            if existing.uninstall_string.is_none() {
                existing.uninstall_string = g.uninstall_string;
            }
            if existing.quiet_uninstall_string.is_none() {
                existing.quiet_uninstall_string = g.quiet_uninstall_string;
            }
        } else {
            merged.insert(key, g);
        }
    }

    let mut groups: Vec<AttributionGroup> = merged.into_values().collect();

    groups.sort_by(|a, b| {
        a.section
            .cmp(&b.section)
            .then_with(|| b.footprint.memory_bytes.cmp(&a.footprint.memory_bytes))
            .then_with(|| b.changes.len().cmp(&a.changes.len()))
            .then_with(|| a.display_name.cmp(&b.display_name))
    });

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    AuditReport {
        os_version: String::new(),
        generated_at: format!("unix:{}", ts),
        scan_duration_ms,
        health_checks,
        groups,
        warnings: raw.warnings,
    }
}

fn classify_finding(
    category: &ChangeCategory,
    name: &str,
    target_path: &Option<String>,
    publisher_hint: &Option<String>,
) -> (String, String, Option<String>, Option<String>, Option<String>) {
    if matches!(category, ChangeCategory::HostsRule | ChangeCategory::FirewallRule) {
        let family_key = infer_policy_family_key(name, target_path);
        let key = format!("policy:{}", family_key);
        return (key, family_key.clone(), None, None, Some(family_key));
    }

    if let Some(pub_name) = publisher_hint {
        let trimmed = pub_name.trim();
        if !trimmed.is_empty() {
            let root = target_path.as_deref().and_then(extract_install_root);
            let key = format!("pub:{}", trimmed.to_lowercase());
            return (
                key,
                trimmed.to_string(),
                Some(trimmed.to_string()),
                root,
                None,
            );
        }
    }

    if let Some(path_str) = target_path {
        if let Some(root) = extract_install_root(path_str) {
            let folder_name = root.rsplit('\\').next().unwrap_or(&root).to_string();
            let key = format!("dir:{}", root.to_lowercase());
            return (key, folder_name, None, Some(root), None);
        }
    }

    (
        "unknown:unattributed".to_string(),
        "未归类无路径项".to_string(),
        None,
        None,
        None,
    )
}

fn infer_policy_family_key(name: &str, target_path: &Option<String>) -> String {
    let combined = format!(
        "{} {}",
        name.to_lowercase(),
        target_path.as_deref().unwrap_or("").to_lowercase()
    );
    if combined.contains("adobe") {
        "adobe".to_string()
    } else if combined.contains("presonus")
        || combined.contains("studio one")
        || combined.contains("studioone")
    {
        "studioone".to_string()
    } else if combined.contains("autodesk") {
        "autodesk".to_string()
    } else if combined.contains("jetbrains") {
        "jetbrains".to_string()
    } else {
        "other".to_string()
    }
}

fn extract_install_root(raw_cmd: &str) -> Option<String> {
    let clean = resolve_exe_path(raw_cmd)?;
    let parts: Vec<&str> = clean.split('\\').collect();
    if parts.len() >= 3 {
        let p1 = parts[1].to_lowercase();
        if p1 == "program files" || p1 == "program files (x86)" || p1 == "programdata" {
            return Some(format!("{}\\{}\\{}", parts[0], parts[1], parts[2]));
        }
        if p1 == "users" && parts.len() >= 6 && parts[3].eq_ignore_ascii_case("appdata") {
            if parts[4].eq_ignore_ascii_case("local")
                && parts[5].eq_ignore_ascii_case("programs")
                && parts.len() >= 7
            {
                return Some(format!(
                    "{}\\{}\\{}\\{}\\{}\\{}\\{}",
                    parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
                ));
            }
            return Some(format!(
                "{}\\{}\\{}\\{}\\{}\\{}",
                parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
            ));
        }
        if parts.len() >= 4
            && matches!(
                p1.as_str(),
                "software" | "apps" | "tools" | "games" | "green" | "_installed_apps"
            )
        {
            return Some(format!("{}\\{}\\{}", parts[0], parts[1], parts[2]));
        }
        return Some(format!("{}\\{}", parts[0], parts[1]));
    }
    None
}

fn aggregate_memory_for_group(
    group: &mut AttributionGroup,
    process_by_name: &HashMap<String, ProcessMetric>,
) {
    let mut matched_names = HashSet::new();
    for c in &group.changes {
        if let Some(ref tp) = c.target_path {
            if let Some(exe) = resolve_exe_path(tp) {
                if let Some(fname) = Path::new(&exe).file_name().and_then(|s| s.to_str()) {
                    let key = fname.to_lowercase();
                    if matched_names.insert(key.clone()) {
                        if let Some(metric) = process_by_name.get(&key) {
                            group.footprint.memory_bytes = group
                                .footprint
                                .memory_bytes
                                .saturating_add(metric.memory_bytes);
                            group.footprint.running_processes += metric.count;
                        }
                    }
                }
            }
        }
    }
}

fn is_generic_root(path_lower: &str) -> bool {
    let trimmed = path_lower.trim_end_matches('\\');
    if trimmed.len() <= 3 {
        return true;
    }
    let no_drive = trimmed
        .as_bytes()
        .get(1)
        .filter(|&&b| b == b':')
        .map(|_| &trimmed[2..])
        .unwrap_or(trimmed);
    if matches!(
        no_drive,
        r"\program files"
            | r"\program files (x86)"
            | r"\program files\common files"
            | r"\program files (x86)\common files"
            | r"\program files\windowsapps"
            | r"\program files\360"
            | r"\program files (x86)\360"
            | r"\program files\kingsoft"
            | r"\program files (x86)\kingsoft"
            | r"\program files\tencent"
            | r"\program files (x86)\tencent"
            | r"\program files\baidu"
            | r"\program files (x86)\baidu"
            | r"\program files\sogou"
            | r"\program files (x86)\sogou"
            | r"\program files\iobit"
            | r"\program files (x86)\iobit"
            | r"\program files\adobe"
            | r"\program files (x86)\adobe"
            | r"\programdata"
            | r"\windows"
            | r"\windows\system32"
            | r"\users\public"
            | r"\software"
            | r"\apps"
            | r"\tools"
            | r"\games"
    ) {
        return true;
    }
    no_drive.ends_with(r"\appdata\local\programs")
        || no_drive.ends_with(r"\appdata\local")
        || no_drive.ends_with(r"\appdata\roaming")
}

fn path_boundary_matches(a: &str, b: &str) -> bool {
    let al = a.trim_end_matches('\\').to_lowercase();
    let bl = b.trim_end_matches('\\').to_lowercase();
    if is_generic_root(&al) || is_generic_root(&bl) {
        return false;
    }
    al == bl
        || al.starts_with(&format!("{}\\", bl))
        || bl.starts_with(&format!("{}\\", al))
}

fn match_installed_app<'a>(
    apps: &'a [InstalledAppInfo],
    publisher: Option<&str>,
    install_root: Option<&str>,
    raw_display: &str,
) -> Option<&'a InstalledAppInfo> {
    // Tier 1: strict path-boundary match against InstallLocation or UninstallString executable folder
    if let Some(root) = install_root {
        let rl = root.trim_end_matches('\\').to_lowercase();
        if !is_generic_root(&rl) {
            let folder_leaf = rl.rsplit('\\').next().unwrap_or("");
            for app in apps {
                if let Some(ref loc) = app.install_location {
                    if path_boundary_matches(&rl, loc) {
                        return Some(app);
                    }
                }
                if let Some(ref u) = app.uninstall_string {
                    if let Some(uexe) = resolve_exe_path(u) {
                        if let Some(uparent) = Path::new(&uexe).parent().and_then(|p| p.to_str()) {
                            if path_boundary_matches(&rl, uparent) {
                                return Some(app);
                            }
                        }
                    }
                }
            }
            // Tier 1b: if publisher matches AND display_name contains the specific product folder leaf
            if let Some(pub_str) = publisher {
                let pl = pub_str.to_lowercase();
                if folder_leaf.len() >= 4 {
                    for app in apps {
                        if let Some(ref ap) = app.publisher {
                            let apl = ap.to_lowercase();
                            if !apl.is_empty()
                                && (pl.contains(&apl) || apl.contains(&pl))
                                && app.display_name.to_lowercase().contains(folder_leaf)
                            {
                                return Some(app);
                            }
                        }
                    }
                }
            }
        }
    }

    // Tier 2: exact or strong display_name match (avoid short/generic folder names)
    let dl = raw_display.trim().to_lowercase();
    if dl.len() >= 4 && !matches!(dl.as_str(), "app" | "apps" | "bin" | "pro" | "data" | "common") {
        for app in apps {
            let ad = app.display_name.trim().to_lowercase();
            if ad == dl || (ad.contains(&dl) && dl.len() >= 5) {
                return Some(app);
            }
        }
    }
    None
}

#[cfg(test)]
mod attribution_safety_tests {
    use super::*;

    #[test]
    fn prevents_generic_root_and_prefix_collision_uninstall_mismatch() {
        assert!(!path_boundary_matches(r"C:\Program Files", r"C:\Program Files\AppA"));
        assert!(!path_boundary_matches(r"C:\Program Files\WindowsApps", r"C:\Program Files\WindowsApps\Foo"));
        assert!(!path_boundary_matches(r"C:\Program Files\App", r"C:\Program Files\AppPro"));
        assert!(path_boundary_matches(r"C:\Program Files\360\360zip", r"C:\Program Files\360\360zip\bin"));

        let apps = vec![InstalledAppInfo {
            display_name: "Tencent QQ".to_string(),
            display_version: Some("9.9".to_string()),
            publisher: Some("Tencent Technology".to_string()),
            install_location: Some(r"C:\Program Files\Tencent\QQ".to_string()),
            uninstall_string: Some(r"C:\Program Files\Tencent\QQ\uninst.exe".to_string()),
            quiet_uninstall_string: None,
        }];
        // A different product from the same publisher (WeMeet) MUST NOT match QQ's uninstaller!
        let m = match_installed_app(
            &apps,
            Some("Tencent Technology"),
            Some(r"C:\Program Files\Tencent\WeMeet"),
            "WeMeet",
        );
        assert!(m.is_none(), "Must never bind QQ's uninstaller to WeMeet!");
    }
}
