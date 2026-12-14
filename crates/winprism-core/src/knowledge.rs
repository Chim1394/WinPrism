//! Knowledge base & deep path/structure heuristic inference engine.
//! Translates opaque publishers, paths, and policy rules into plain 2-3 sentence Chinese explanations.

use crate::model::{AdviceLevel, ChangeCategory, ReportSection};
use std::fs;

const BUILTIN_RULES_TSV: &str = include_str!("../../../rules/knowledge.tsv");

#[derive(Debug, Clone)]
pub struct KnowledgeRule {
    pub pattern: String,
    pub section: ReportSection,
    pub advice: AdviceLevel,
    pub friendly_name: String,
    pub plain_summary: String,
}

#[derive(Debug, Clone)]
pub struct GroupExplanation {
    pub section: ReportSection,
    pub advice: AdviceLevel,
    pub friendly_name: String,
    pub plain_summary: String,
    pub is_inferred: bool,
}

pub struct KnowledgeBase {
    rules: Vec<KnowledgeRule>,
}

impl KnowledgeBase {
    pub fn load() -> Self {
        let mut rules = Vec::new();

        // 1. Load optional external override rules relative to executable directory (never unsafe CWD)
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let ext_path = dir.join("rules").join("knowledge.tsv");
                if let Ok(content) = fs::read_to_string(&ext_path) {
                    rules.extend(parse_tsv(&content));
                }
            }
        }

        // 2. Append built-in rules compiled into binary
        rules.extend(parse_tsv(BUILTIN_RULES_TSV));
        Self { rules }
    }

    pub fn explain_policy_group(&self, family_key: &str, count: usize) -> GroupExplanation {
        match family_key {
            "adobe" => GroupExplanation {
                section: ReportSection::CustomNetworkPolicy,
                advice: AdviceLevel::PreserveByDefault,
                friendly_name: format!("指向 Adobe 相关域名或程序的本地网络规则（共 {} 条）", count),
                plain_summary: "本机 hosts 文件或防火墙中存在指向 Adobe 相关域名或程序的自定义规则。这是这台电脑上已有的本地网络配置，WinPrism 只做展示、默认不改动；是否保留由你自行决定。".to_string(),
                is_inferred: false,
            },
            "studioone" => GroupExplanation {
                section: ReportSection::CustomNetworkPolicy,
                advice: AdviceLevel::PreserveByDefault,
                friendly_name: format!("指向 Studio One / PreSonus 相关域名或程序的本地网络规则（共 {} 条）", count),
                plain_summary: "本机 hosts 文件或防火墙中存在指向 Studio One / PreSonus 相关域名或程序的自定义规则。这是这台电脑上已有的本地网络配置，WinPrism 只做展示、默认不改动；是否保留由你自行决定。".to_string(),
                is_inferred: false,
            },
            "autodesk" => GroupExplanation {
                section: ReportSection::CustomNetworkPolicy,
                advice: AdviceLevel::PreserveByDefault,
                friendly_name: format!("指向 Autodesk 相关域名或程序的本地网络规则（共 {} 条）", count),
                plain_summary: "本机 hosts 文件或防火墙中存在指向 Autodesk 相关域名或程序的自定义规则。这是这台电脑上已有的本地网络配置，WinPrism 只做展示、默认不改动；是否保留由你自行决定。".to_string(),
                is_inferred: false,
            },
            "jetbrains" => GroupExplanation {
                section: ReportSection::CustomNetworkPolicy,
                advice: AdviceLevel::PreserveByDefault,
                friendly_name: format!("指向 JetBrains 相关域名或程序的本地网络规则（共 {} 条）", count),
                plain_summary: "本机 hosts 文件或防火墙中存在指向 JetBrains 相关域名或程序的自定义规则。这是这台电脑上已有的本地网络配置，WinPrism 只做展示、默认不改动；是否保留由你自行决定。".to_string(),
                is_inferred: false,
            },
            _ => GroupExplanation {
                section: ReportSection::CustomNetworkPolicy,
                advice: AdviceLevel::PreserveByDefault,
                friendly_name: format!("其他本地自定义联网屏蔽 / 域名映射（共 {} 条）", count),
                plain_summary: "本机 hosts 文件或防火墙中存在其他自定义网络规则（例如广告域名屏蔽或本地开发用的域名映射）。WinPrism 只做展示、默认不改动；可点开查看具体域名或程序名。".to_string(),
                is_inferred: true,
            },
        }
    }

    pub fn explain_software_group(
        &self,
        raw_display: &str,
        publisher: Option<&str>,
        install_root: Option<&str>,
        sample_paths: &[String],
        categories: &[ChangeCategory],
    ) -> GroupExplanation {
        let mut haystack = String::new();
        haystack.push_str(&raw_display.to_lowercase());
        haystack.push(' ');
        if let Some(p) = publisher {
            haystack.push_str(&p.to_lowercase());
            haystack.push(' ');
        }
        if let Some(r) = install_root {
            haystack.push_str(&r.to_lowercase());
            haystack.push(' ');
        }
        for sp in sample_paths.iter().take(6) {
            haystack.push_str(&sp.to_lowercase());
            haystack.push(' ');
        }

        // 1. Exact knowledge base lookup
        for rule in &self.rules {
            if haystack.contains(&rule.pattern) {
                return GroupExplanation {
                    section: rule.section.clone(),
                    advice: rule.advice.clone(),
                    friendly_name: rule.friendly_name.clone(),
                    plain_summary: rule.plain_summary.clone(),
                    is_inferred: false,
                };
            }
        }

        // 2. Deep heuristic inference based on folder structure, executable naming, and change types
        infer_unknown_group(raw_display, publisher, install_root, sample_paths, categories)
    }
}

fn infer_unknown_group(
    raw_display: &str,
    publisher: Option<&str>,
    install_root: Option<&str>,
    sample_paths: &[String],
    categories: &[ChangeCategory],
) -> GroupExplanation {
    let joined = sample_paths.join(" ").to_lowercase();
    let lower_name = raw_display.to_lowercase();
    let has_service = categories.contains(&ChangeCategory::Service);
    let has_startup = categories.contains(&ChangeCategory::Startup);
    let has_ctx = categories.contains(&ChangeCategory::ContextMenu);

    // Skip path heuristics for the mixed unattributed bucket
    if raw_display == "未归类无路径项" {
        return GroupExplanation {
            section: ReportSection::NeedsReview,
            advice: AdviceLevel::InspectCarefully,
            friendly_name: "未归类无路径项（待核查）".to_string(),
            plain_summary: "未能自动归属到具体软件目录的零散系统配置、脚本或残留项。建议逐条展开查看具体路径后再决定是否处理。".to_string(),
            is_inferred: true,
        };
    }

    // Heuristic A: Printer / Hardware / Driver clues
    if joined.contains("print") || lower_name.contains("print") {
        return GroupExplanation {
            section: ReportSection::DriversAndSecurity,
            advice: AdviceLevel::KeepRecommended,
            friendly_name: format!("{}（推测：打印相关后台服务）", clean_title(raw_display)),
            plain_summary: "特征库暂未收录，但从程序目录和文件名判断，这大概率是打印机或小票/标签打印软件的后台服务。如果这台电脑需要连接打印机，请先保留；没接过打印机可按需关闭。".to_string(),
            is_inferred: true,
        };
    }

    // Heuristic B: Bank / USBKey / Cert clues
    if joined.contains("ebank") || joined.contains("usbkey") || joined.contains("ukey") || joined.contains("cert") {
        return GroupExplanation {
            section: ReportSection::DriversAndSecurity,
            advice: AdviceLevel::KeepRecommended,
            friendly_name: format!("{}（推测：网银/U盾安全控件）", clean_title(raw_display)),
            plain_summary: "特征库暂未收录，但从文件名中的网银/USBKey 特征来看，它大概率是某银行网银的安全插件。平时在这台电脑办网银业务请保留，不用网银可卸载。".to_string(),
            is_inferred: true,
        };
    }

    // Heuristic C: Updater / Helper / Telemetry / Crash reporter clues
    if joined.contains("update") || joined.contains("upgrade") || joined.contains("crash") || joined.contains("report") {
        let app_hint = guess_app_folder_name(install_root, raw_display);
        return GroupExplanation {
            section: ReportSection::BackgroundApps,
            advice: AdviceLevel::OptionalDisable,
            friendly_name: format!("{}（推测：后台自动更新组件）", app_hint),
            plain_summary: format!(
                "特征库暂未收录，但根据路径与文件名推测，这是【{}】安装在后台的自动更新或错误上报组件。通常禁用它不会影响软件正常打开，只是以后需要手动升级。",
                app_hint
            ),
            is_inferred: true,
        };
    }

    // Heuristic D: AppData\Roaming\... hidden user-level persistence
    if joined.contains(r"\appdata\") {
        let app_hint = guess_app_folder_name(install_root, raw_display);
        return GroupExplanation {
            section: ReportSection::NeedsReview,
            advice: AdviceLevel::InspectCarefully,
            friendly_name: format!("{}（推测：用户目录下的常驻程序）", app_hint),
            plain_summary: format!(
                "未收录于特征库，且安装在用户数据目录（AppData）下，推测属于【{}】的个人级常驻或自启程序。如果你不认识这个软件，可以先点开核对它的路径，再决定是否关闭自启。",
                app_hint
            ),
            is_inferred: true,
        };
    }

    // Heuristic E: General signed/unsigned fallback with concrete behavior explanation
    let behavior = match (has_service, has_startup, has_ctx) {
        (true, true, _) => "注册了开机自启和后台常驻服务",
        (true, false, _) => "注册了系统后台服务",
        (false, true, _) => "设置了开机自动启动",
        (false, false, true) => "往鼠标右键菜单添加了快捷选项",
        _ => "在系统里留下了配置或注册项",
    };

    let pub_note = match publisher {
        Some(p) if !p.is_empty() => format!("文件签名已通过 Windows 验证，签名信息中的发布者为【{}】", p),
        _ => "没有通过 Windows 验证的内嵌数字签名（系统自带文件多为目录签名，属正常情况；也可能是开源小工具、老驱动或残留项）".to_string(),
    };

    let app_hint = guess_app_folder_name(install_root, raw_display);
    GroupExplanation {
        section: ReportSection::NeedsReview,
        advice: AdviceLevel::InspectCarefully,
        friendly_name: format!("{}（待核查）", app_hint),
        plain_summary: format!(
            "特征库暂未收录该软件，{}，并{}。建议点开看一眼它的安装路径：如果是你正在用的软件就保留，如果早已卸载或完全不认识，可以清理。",
            pub_note, behavior
        ),
        is_inferred: true,
    }
}

fn clean_title(s: &str) -> String {
    s.replace(" (未验证签名)", "").trim().to_string()
}

fn guess_app_folder_name(install_root: Option<&str>, fallback: &str) -> String {
    if let Some(root) = install_root {
        if let Some(last) = root.rsplit('\\').next() {
            if !last.is_empty()
                && !last.eq_ignore_ascii_case("common files")
                && !last.eq_ignore_ascii_case("windowsapps")
                && !last.eq_ignore_ascii_case("windows")
            {
                return last.to_string();
            }
        }
    }
    clean_title(fallback)
}

fn parse_tsv(content: &str) -> Vec<KnowledgeRule> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let section = match cols[1].trim() {
            "CustomNetworkPolicy" => ReportSection::CustomNetworkPolicy,
            "BackgroundApps" => ReportSection::BackgroundApps,
            "DriversAndSecurity" => ReportSection::DriversAndSecurity,
            _ => ReportSection::NeedsReview,
        };
        let advice = match cols[2].trim() {
            "PreserveByDefault" => AdviceLevel::PreserveByDefault,
            "OptionalDisable" => AdviceLevel::OptionalDisable,
            "KeepRecommended" => AdviceLevel::KeepRecommended,
            _ => AdviceLevel::InspectCarefully,
        };
        out.push(KnowledgeRule {
            pattern: cols[0].trim().to_lowercase(),
            section,
            advice,
            friendly_name: cols[3].trim().to_string(),
            plain_summary: cols[4].trim().to_string(),
        });
    }
    out
}

#[cfg(test)]
mod knowledge_tests {
    use super::*;

    #[test]
    fn builtin_knowledge_tsv_is_well_formed() {
        let mut count = 0usize;
        for (idx, line) in BUILTIN_RULES_TSV.lines().enumerate() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = t.split('\t').collect();
            assert_eq!(
                cols.len(),
                5,
                "rules/knowledge.tsv line {} must have exactly 5 tab-separated columns: {:?}",
                idx + 1,
                t
            );
            assert!(!cols[0].trim().is_empty(), "Empty pattern on line {}", idx + 1);
            assert!(
                matches!(
                    cols[1].trim(),
                    "CustomNetworkPolicy" | "BackgroundApps" | "DriversAndSecurity" | "NeedsReview"
                ),
                "Invalid section '{}' on line {}",
                cols[1],
                idx + 1
            );
            assert!(
                matches!(
                    cols[2].trim(),
                    "PreserveByDefault" | "OptionalDisable" | "KeepRecommended" | "InspectCarefully"
                ),
                "Invalid advice '{}' on line {}",
                cols[2],
                idx + 1
            );
            count += 1;
        }
        assert!(count >= 60, "Expected at least 60 built-in rules, found {}", count);
    }

    #[test]
    fn third_party_apps_get_equal_advice_and_neutral_wording() {
        // docs/DEVELOPMENT.md section 2: no app is singled out as "worth keeping",
        // and no summary praises, warns off or steers users between products.
        let banned = ["推荐", "放心", "必备", "千万", "几乎用不到", "绝不", "流氓", "捆绑", "建议卸载", "同类"];
        for rule in parse_tsv(BUILTIN_RULES_TSV) {
            if rule.section == ReportSection::BackgroundApps {
                assert_eq!(rule.advice, AdviceLevel::OptionalDisable, "unequal advice: {}", rule.pattern);
            }
            for word in banned {
                assert!(!rule.plain_summary.contains(word), "{} contains {}", rule.pattern, word);
            }
        }
    }
}
