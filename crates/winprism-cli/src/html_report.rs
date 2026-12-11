//! Generates a beginner-friendly, 4-section plain-language interactive HTML tree report
//! with System Core Health Checks (SMTC / Defender / IFEO / Browser Policies) and liveness badges.

use std::collections::BTreeMap;
use winprism_core::{
    AdviceLevel, AttributionGroup, AuditReport, HealthCheckItem, HealthStatus, ItemRuntimeState,
    ReportSection,
};

const MAX_INLINE_LEAVES: usize = 15;

pub fn render_html_report(report: &AuditReport, default_lang: &str) -> String {
    let sections_order = [
        ReportSection::CustomNetworkPolicy,
        ReportSection::BackgroundApps,
        ReportSection::DriversAndSecurity,
        ReportSection::NeedsReview,
    ];

    let mut sec_counts = [0usize; 4];
    for g in &report.groups {
        match g.section {
            ReportSection::CustomNetworkPolicy => sec_counts[0] += 1,
            ReportSection::BackgroundApps => sec_counts[1] += 1,
            ReportSection::DriversAndSecurity => sec_counts[2] += 1,
            ReportSection::NeedsReview => sec_counts[3] += 1,
        }
    }

    let health_html = render_health_panel(&report.health_checks);

    let mut sections_html = String::new();
    let mut global_idx = 0usize;

    for sec in &sections_order {
        let items: Vec<&AttributionGroup> = report
            .groups
            .iter()
            .filter(|g| g.section == *sec)
            .collect();
        if items.is_empty() {
            continue;
        }

        let sec_key = sec.as_str();
        let sec_accent = match sec {
            ReportSection::CustomNetworkPolicy => "sec-purple",
            ReportSection::BackgroundApps => "sec-amber",
            ReportSection::DriversAndSecurity => "sec-green",
            ReportSection::NeedsReview => "sec-blue",
        };

        let mut cards = String::new();
        for g in items {
            cards.push_str(&render_group_card(global_idx, g));
            global_idx += 1;
        }

        sections_html.push_str(&format!(
            r#"<section class="report-section {sec_accent}" data-section="{sec_key}">
  <div class="sec-head">
    <h2>{title}</h2>
    <p>{desc}</p>
  </div>
  <div class="sec-cards">{cards}</div>
</section>"#,
            sec_accent = sec_accent,
            sec_key = sec_key,
            title = esc(sec.title_zh()),
            desc = esc(sec.desc_zh()),
            cards = cards,
        ));
    }

    let warnings_html = if report.warnings.is_empty() {
        String::new()
    } else {
        let mut w = String::from("<div class=\"warn-box\"><strong>扫描提示：</strong><ul>");
        for msg in &report.warnings {
            w.push_str(&format!("<li>{}</li>", esc(msg)));
        }
        w.push_str("</ul></div>");
        w
    };

    let elapsed_sec = report.scan_duration_ms as f64 / 1000.0;

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>WinPrism · 电脑透明体检白话报告</title>
<style>
  :root {{
    --bg: #0d1117;
    --panel: #161b22;
    --panel-2: #1c222b;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --accent: #58a6ff;
    --green: #3fb950;
    --amber: #d29922;
    --red: #f85149;
    --purple: #bc8cff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 28px 20px 64px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
    line-height: 1.6;
  }}
  .container {{ max-width: 1080px; margin: 0 auto; }}
  header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-end;
    gap: 12px;
    margin-bottom: 22px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }}
  h1 {{ margin: 0; font-size: 24px; }}
  .subtitle {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .health-panel {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px 20px;
    margin-bottom: 22px;
  }}
  .health-title {{ font-size: 16px; font-weight: 700; margin: 0 0 12px; }}
  .health-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 10px;
  }}
  .health-item {{
    background: #11161d;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    font-size: 13px;
  }}
  .health-item.h-tampered {{ border-color: rgba(248,81,73,0.6); background: rgba(248,81,73,0.06); }}
  .health-item.h-warning {{ border-color: rgba(210,153,34,0.6); background: rgba(210,153,34,0.06); }}
  .health-row {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; font-weight: 600; }}
  .health-desc {{ color: var(--muted); font-size: 12px; margin-top: 4px; }}
  .health-ev {{ font-family: Consolas, monospace; font-size: 11px; color: #ff7b72; margin-top: 6px; }}
  .stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }}
  .stat-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 16px;
    cursor: pointer;
    transition: border-color 0.15s, transform 0.15s;
  }}
  .stat-card:hover {{ border-color: var(--accent); transform: translateY(-1px); }}
  .stat-card.active {{ border-color: var(--accent); background: rgba(88,166,255,0.08); }}
  .stat-label {{ font-size: 12px; color: var(--muted); }}
  .stat-val {{ font-size: 21px; font-weight: 700; margin-top: 4px; }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    margin-bottom: 22px;
  }}
  .search {{
    flex: 1;
    min-width: 240px;
    padding: 10px 14px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--panel);
    color: var(--text);
    font-size: 14px;
  }}
  .btn {{
    padding: 9px 14px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--panel);
    color: var(--text);
    cursor: pointer;
    font-size: 13px;
  }}
  .btn:hover {{ border-color: var(--accent); }}
  .warn-box {{
    background: rgba(210,153,34,0.12);
    border: 1px solid rgba(210,153,34,0.4);
    border-radius: 10px;
    padding: 12px 16px;
    margin-bottom: 18px;
    font-size: 13px;
    color: #e3b341;
  }}
  .report-section {{ margin-bottom: 30px; }}
  .sec-head {{
    padding: 10px 14px;
    border-radius: 10px;
    margin-bottom: 12px;
    border-left: 4px solid var(--accent);
    background: rgba(255,255,255,0.02);
  }}
  .sec-purple .sec-head {{ border-left-color: var(--purple); }}
  .sec-amber .sec-head {{ border-left-color: var(--amber); }}
  .sec-green .sec-head {{ border-left-color: var(--green); }}
  .sec-blue .sec-head {{ border-left-color: var(--accent); }}
  .sec-head h2 {{ margin: 0 0 4px; font-size: 17px; }}
  .sec-head p {{ margin: 0; font-size: 13px; color: var(--muted); }}
  .tree-group {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 12px;
    overflow: hidden;
  }}
  .group-top {{ padding: 14px 18px; cursor: pointer; user-select: none; }}
  .group-top:hover {{ background: var(--panel-2); }}
  .group-row {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }}
  .group-left {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .caret {{ display: inline-block; width: 14px; color: var(--muted); transition: transform 0.15s ease; font-size: 12px; }}
  .tree-group.open .caret {{ transform: rotate(90deg); }}
  .group-name {{ font-size: 15px; font-weight: 700; }}
  .plain-summary {{ margin: 8px 0 0 22px; font-size: 13.5px; color: #c9d1d9; }}
  .pill {{
    font-size: 11px;
    padding: 2px 9px;
    border-radius: 999px;
    border: 1px solid var(--border);
    color: var(--muted);
    white-space: nowrap;
  }}
  .badge-preserve {{ border-color: rgba(188,140,255,0.6); color: var(--purple); background: rgba(188,140,255,0.14); font-weight: 600; }}
  .badge-optional {{ border-color: rgba(210,153,34,0.6); color: #e3b341; background: rgba(210,153,34,0.14); font-weight: 600; }}
  .badge-keep {{ border-color: rgba(63,185,80,0.55); color: #7ee787; background: rgba(63,185,80,0.12); font-weight: 600; }}
  .badge-inspect {{ border-color: rgba(248,81,73,0.55); color: #ff7b72; background: rgba(248,81,73,0.12); font-weight: 600; }}
  .badge-inferred {{ border-color: rgba(88,166,255,0.45); color: #79c0ff; background: rgba(88,166,255,0.1); }}
  .badge-dead {{ border-color: rgba(248,81,73,0.45); color: #ffa198; background: rgba(248,81,73,0.12); }}
  .badge-disabled {{ border-color: rgba(139,148,158,0.45); color: #8b949e; background: rgba(139,148,158,0.12); }}
  .badge-active {{ border-color: rgba(63,185,80,0.5); color: #56d364; background: rgba(63,185,80,0.12); }}
  .group-body {{
    display: none;
    padding: 12px 18px 16px 38px;
    border-top: 1px solid var(--border);
    background: #11161d;
  }}
  .tree-group.open .group-body {{ display: block; }}
  .tech-meta {{ font-size: 12px; color: var(--muted); margin-bottom: 10px; }}
  .cat-branch {{ margin-top: 10px; padding-left: 14px; border-left: 2px solid var(--border); }}
  .cat-title {{ font-size: 13px; font-weight: 600; color: var(--accent); margin-bottom: 6px; }}
  .leaf {{
    padding: 7px 10px;
    margin-bottom: 5px;
    border-radius: 7px;
    background: var(--panel);
    border: 1px solid rgba(48,54,61,0.7);
    font-size: 12.5px;
  }}
  .leaf-top {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .leaf-name {{ font-weight: 600; }}
  .leaf-detail {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .leaf-path {{ font-family: Consolas, monospace; font-size: 11px; color: #79c0ff; margin-top: 3px; word-break: break-all; }}
  .more-note {{ font-size: 12px; color: var(--muted); padding: 6px 10px; background: rgba(255,255,255,0.03); border-radius: 6px; margin-top: 4px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1 data-i18n="title">WinPrism · 电脑透明体检报告</h1>
      <div class="subtitle" data-i18n="subtitle">纯只读扫描（耗时 {elapsed_sec:.2} 秒） · 全链条实测“运行中 / 已禁用 / 死残留” · 附系统核心防篡改体检</div>
    </div>
    <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
      <span class="pill" data-i18n="memBadge">已归因常驻内存：{total_mem:.1} MB</span>
      <span class="pill badge-dead" data-i18n="deadBadge">死残留项：{dead_total}</span>
      <button class="btn" id="langToggle" onclick="toggleLang()" style="padding:4px 12px;font-weight:600;">EN / 中</button>
    </div>
  </header>

  {health_html}

  <section class="stats">
    <div class="stat-card active" id="tab-all" onclick="filterSection('all')">
      <div class="stat-label" data-i18n="tabAll">全部归因项目</div>
      <div class="stat-val">{total_groups}</div>
    </div>
    <div class="stat-card" id="tab-CustomNetworkPolicy" onclick="filterSection('CustomNetworkPolicy')">
      <div class="stat-label" data-i18n="tabPolicy">本地自定义网络与访问策略</div>
      <div class="stat-val" style="color: var(--purple);">{c0}</div>
    </div>
    <div class="stat-card" id="tab-BackgroundApps" onclick="filterSection('BackgroundApps')">
      <div class="stat-label" data-i18n="tabBg">常驻后台与常见软件</div>
      <div class="stat-val" style="color: var(--amber);">{c1}</div>
    </div>
    <div class="stat-card" id="tab-DriversAndSecurity" onclick="filterSection('DriversAndSecurity')">
      <div class="stat-label" data-i18n="tabDrv">驱动 / 控温 / 网银控件</div>
      <div class="stat-val" style="color: var(--green);">{c2}</div>
    </div>
    <div class="stat-card" id="tab-NeedsReview" onclick="filterSection('NeedsReview')">
      <div class="stat-label" data-i18n="tabRev">未收录（附智能推测）</div>
      <div class="stat-val" style="color: var(--accent);">{c3}</div>
    </div>
  </section>

  {warnings_html}

  <div class="toolbar">
    <input id="searchBox" class="search" type="text" placeholder="搜索中文名、软件名、域名、状态（如 死残留 / 已禁用 / Adobe / 360 / WPS）..." oninput="applySearch()" />
    <button class="btn" data-i18n="btnExpand" onclick="toggleAll(true)">展开所有明细</button>
    <button class="btn" data-i18n="btnCollapse" onclick="toggleAll(false)">收起所有明细</button>
  </div>

  <main id="reportRoot">
    {sections_html}
  </main>
</div>

<script>
  let activeSection = 'all';
  let currentLang = '{default_lang}';
  const i18n = {{
    zh: {{
      title: 'WinPrism · 电脑透明体检报告',
      subtitle: '纯只读扫描（耗时 {elapsed_sec:.2} 秒） · 全链条实测“运行中 / 已禁用 / 死残留” · 附系统核心防篡改体检',
      memBadge: '已归因常驻内存：{total_mem:.1} MB',
      deadBadge: '死残留项：{dead_total}',
      healthTitle: '🛡️ Windows 系统核心能力与防篡改体检（10 项）',
      tabAll: '全部归因项目',
      tabPolicy: '本地自定义网络与访问策略',
      tabBg: '常驻后台与常见软件',
      tabDrv: '驱动 / 控温 / 网银控件',
      tabRev: '未收录（附智能推测）',
      btnExpand: '展开所有明细',
      btnCollapse: '收起所有明细',
      searchPlaceholder: '搜索软件名、厂商、域名、状态（如 死残留 / Adobe / 360 / WPS）...'
    }},
    en: {{
      title: 'WinPrism · Transparent Windows Audit Report',
      subtitle: 'Read-Only Audit ({elapsed_sec:.2}s) · Full-Chain Liveness (Active / Disabled / Dead Remnant) · 10-Point Core Health Check',
      memBadge: 'Attributed Resident RAM: {total_mem:.1} MB',
      deadBadge: 'Dead Remnants: {dead_total}',
      healthTitle: '🛡️ Windows Core Integrity & Tampering Audit (10 Checks)',
      tabAll: 'All Attributed Groups',
      tabPolicy: 'Custom Network & Access Policies',
      tabBg: 'Background Apps & Utilities',
      tabDrv: 'Drivers, OEM & Security Plugins',
      tabRev: 'Unclassified (With Heuristic Hints)',
      btnExpand: 'Expand All',
      btnCollapse: 'Collapse All',
      searchPlaceholder: 'Search vendor, app, domain, or state (e.g. Adobe / 360 / IObit / WPS)...'
    }}
  }};
  function applyLang(lang) {{
    currentLang = lang;
    const dict = i18n[lang] || i18n.zh;
    document.querySelectorAll('[data-i18n]').forEach(el => {{
      const k = el.getAttribute('data-i18n');
      if (dict[k]) el.textContent = dict[k];
    }});
    const sb = document.getElementById('searchBox');
    if (sb) sb.placeholder = dict.searchPlaceholder;
    document.getElementById('langToggle').textContent = (lang === 'zh') ? 'Switch to EN' : '切换中文';
  }}
  function toggleLang() {{ applyLang(currentLang === 'zh' ? 'en' : 'zh'); }}
  if (currentLang === 'en') applyLang('en');
  function toggleGroup(id) {{ document.getElementById(id).classList.toggle('open'); }}
  function toggleAll(open) {{
    document.querySelectorAll('.tree-group').forEach(el => {{
      if (open) el.classList.add('open'); else el.classList.remove('open');
    }});
  }}
  function filterSection(sec) {{
    activeSection = sec;
    document.querySelectorAll('.stat-card').forEach(c => c.classList.remove('active'));
    const tab = document.getElementById('tab-' + sec);
    if (tab) tab.classList.add('active');
    applySearch();
  }}
  function applySearch() {{
    const q = document.getElementById('searchBox').value.trim().toLowerCase();
    document.querySelectorAll('.report-section').forEach(secEl => {{
      const secMatch = (activeSection === 'all' || secEl.dataset.section === activeSection);
      let visibleCards = 0;
      secEl.querySelectorAll('.tree-group').forEach(card => {{
        const textMatch = (!q || card.innerText.toLowerCase().includes(q));
        const show = secMatch && textMatch;
        card.style.display = show ? '' : 'none';
        if (show) visibleCards++;
      }});
      secEl.style.display = (secMatch && visibleCards > 0) ? '' : 'none';
    }});
  }}
</script>
</body>
</html>
"#,
        default_lang = default_lang,
        elapsed_sec = elapsed_sec,
        total_mem = report.total_memory_mb(),
        dead_total = report.total_dead_remnants(),
        health_html = health_html,
        total_groups = report.groups.len(),
        c0 = sec_counts[0],
        c1 = sec_counts[1],
        c2 = sec_counts[2],
        c3 = sec_counts[3],
        warnings_html = warnings_html,
        sections_html = sections_html,
    )
}

fn render_health_panel(checks: &[HealthCheckItem]) -> String {
    if checks.is_empty() {
        return String::new();
    }
    let mut cards = String::new();
    for h in checks {
        let (box_cls, badge_cls) = match h.status {
            HealthStatus::Healthy => ("", "badge-keep"),
            HealthStatus::Warning => (" h-warning", "badge-optional"),
            HealthStatus::Tampered => (" h-tampered", "badge-inspect"),
        };
        let ev_html = if h.evidence.is_empty() {
            String::new()
        } else {
            format!(
                "<div class=\"health-ev\">检测证据：{}</div>",
                esc(&h.evidence.join(" | "))
            )
        };
        let rem_html = match &h.remediation {
            Some(r) => format!(
                "<div class=\"health-desc\" style=\"color:#79c0ff;margin-top:5px;\">修复建议：{}</div>",
                esc(r)
            ),
            None => String::new(),
        };
        cards.push_str(&format!(
            r#"<div class="health-item{box_cls}">
  <div class="health-row">
    <span>{title}</span>
    <span class="pill {badge_cls}">{status}</span>
  </div>
  <div class="health-desc">{summary}</div>
  {ev_html}
  {rem_html}
</div>"#,
            box_cls = box_cls,
            title = esc(&h.title),
            badge_cls = badge_cls,
            status = esc(h.status.label_zh()),
            summary = esc(&h.summary),
            ev_html = ev_html,
            rem_html = rem_html,
        ));
    }

    format!(
        r#"<section class="health-panel">
  <div class="health-title" data-i18n="healthTitle">🛡️ Windows 系统核心能力与防篡改体检（10 项）</div>
  <div class="health-grid">{cards}</div>
</section>"#,
        cards = cards
    )
}

fn render_group_card(idx: usize, g: &AttributionGroup) -> String {
    let advice_cls = match g.advice {
        AdviceLevel::PreserveByDefault => "badge-preserve",
        AdviceLevel::OptionalDisable => "badge-optional",
        AdviceLevel::KeepRecommended => "badge-keep",
        AdviceLevel::InspectCarefully => "badge-inspect",
    };

    let inferred_badge = if g.is_inferred {
        "<span class=\"pill badge-inferred\">智能推测</span>"
    } else {
        ""
    };

    let mut status_pills = String::new();
    if let Some(ref ver) = g.version {
        status_pills.push_str(&format!("<span class=\"pill\">v{}</span>", esc(ver)));
    }
    let kdrv = g.kernel_driver_count();
    if kdrv > 0 {
        status_pills.push_str(&format!(
            "<span class=\"pill badge-inspect\">⚙️ {} 个内核驱动 (Ring 0)</span>",
            kdrv
        ));
    }
    let mem_mb = g.footprint.memory_mb();
    if !g.is_custom_policy_group && mem_mb > 0.1 {
        status_pills.push_str(&format!(
            "<span class=\"pill badge-active\">运行中 · {:.1} MB ({} 进程)</span>",
            mem_mb, g.footprint.running_processes
        ));
    }
    let dead = g.dead_remnant_count();
    if dead > 0 {
        status_pills.push_str(&format!(
            "<span class=\"pill badge-dead\">含 {} 项死残留</span>",
            dead
        ));
    }
    let disabled = g.disabled_count();
    if disabled > 0 {
        status_pills.push_str(&format!(
            "<span class=\"pill badge-disabled\">含 {} 项已禁用</span>",
            disabled
        ));
    }

    let mut by_cat: BTreeMap<&str, Vec<&winprism_core::SystemChange>> = BTreeMap::new();
    for c in &g.changes {
        by_cat.entry(c.category.label_zh()).or_default().push(c);
    }

    let mut branches = String::new();
    for (cat_label, items) in by_cat {
        branches.push_str(&format!(
            "<div class=\"cat-branch\"><div class=\"cat-title\">├─ {}（共 {} 项）</div>",
            esc(cat_label),
            items.len()
        ));
        for item in items.iter().take(MAX_INLINE_LEAVES) {
            let state_cls = match item.state {
                ItemRuntimeState::Active => "badge-active",
                ItemRuntimeState::EnabledIdle => "badge-optional",
                ItemRuntimeState::Disabled => "badge-disabled",
                ItemRuntimeState::DeadRemnant => "badge-dead",
                ItemRuntimeState::PolicyRule => "badge-preserve",
            };
            let path_html = match &item.target_path {
                Some(p) => format!("<div class=\"leaf-path\">程序路径：{}</div>", esc(p)),
                None => String::new(),
            };
            branches.push_str(&format!(
                "<div class=\"leaf\"><div class=\"leaf-top\"><span class=\"leaf-name\">{}</span><span class=\"pill {}\">{}</span></div><div class=\"leaf-detail\">{} · {}</div>{}</div>",
                esc(&item.name),
                state_cls,
                esc(item.state.label_zh()),
                esc(&item.detail),
                esc(&item.location),
                path_html
            ));
        }
        if items.len() > MAX_INLINE_LEAVES {
            branches.push_str(&format!(
                "<div class=\"more-note\">... 其余 {} 条同类规则已自动折叠，完整列表已保存在同目录 JSON 报告中。</div>",
                items.len() - MAX_INLINE_LEAVES
            ));
        }
        branches.push_str("</div>");
    }

    let tech_meta = format!(
        "数字签名：{} &nbsp;|&nbsp; 安装目录：{} &nbsp;|&nbsp; 共 {} 项底层系统记录",
        esc(g.publisher.as_deref().unwrap_or("无签名 / 策略规则")),
        esc(g.install_root.as_deref().unwrap_or("—")),
        g.changes.len()
    );

    let alt_tip_html = match contextual_alternative_tip(g) {
        Some(tip) => format!(
            "<div class=\"plain-summary\" style=\"color:#79c0ff;font-size:12.5px;margin-top:6px;\">💡 {}</div>",
            esc(tip)
        ),
        None => String::new(),
    };

    format!(
        r#"<div class="tree-group" id="grp-{idx}">
  <div class="group-top" onclick="toggleGroup('grp-{idx}')">
    <div class="group-row">
      <div class="group-left">
        <span class="caret">▶</span>
        <span class="group-name">{name}</span>
        <span class="pill {advice_cls}">{advice}</span>
        {inferred_badge}
      </div>
      <div class="group-left">
        {status_pills}
        <span class="pill">{cnt} 项底层记录</span>
      </div>
    </div>
    <p class="plain-summary">{summary}</p>
    {alt_tip_html}
  </div>
  <div class="group-body">
    <div class="tech-meta">{tech_meta}</div>
    {branches}
  </div>
</div>"#,
        idx = idx,
        name = esc(&g.display_name),
        advice_cls = advice_cls,
        advice = esc(g.advice.badge_zh()),
        inferred_badge = inferred_badge,
        status_pills = status_pills,
        cnt = g.changes.len(),
        summary = esc(&g.plain_summary),
        alt_tip_html = alt_tip_html,
        tech_meta = tech_meta,
        branches = branches,
    )
}

/// Context-aware, strictly neutral open-source / native Windows reference tips.
/// Only shown on matching categories so users aren't overwhelmed and language stays 100% factual.
fn contextual_alternative_tip(g: &AttributionGroup) -> Option<&'static str> {
    let hay = format!(
        "{} {}",
        g.display_name.to_lowercase(),
        g.publisher.as_deref().unwrap_or("").to_lowercase()
    );
    if hay.contains("360") || hay.contains("mcafee") || hay.contains("avast") || hay.contains("avg") || hay.contains("norton") || hay.contains("电脑管家") || hay.contains("毒霸") {
        Some("同类轻量参考：日常家用也可直接使用系统自带 Windows Defender，或国内直连的轻量工具火绒安全 (huorong.cn)。")
    } else if hay.contains("wps") || hay.contains("kingsoft") {
        Some("同类开源参考：ONLYOFFICE 或 LibreOffice（免费开源、国内直连）；若继续使用当前软件，也可仅按需关闭后台云同步与定时更新任务。")
    } else if hay.contains("2345") || hay.contains("好压") || hay.contains("压缩") {
        Some("同类开源参考：7-Zip (7-zip.org) 或在微软商店直接搜索安装 NanaZip（开源免费、适配 Win11 右键）。")
    } else if hay.contains("鲁大师") || hay.contains("驱动总裁") || hay.contains("驱动精灵") || hay.contains("iobit") || hay.contains("ccleaner") {
        Some("同类原生参考：驱动更新可优先使用 Windows Update 与显卡/主板官网；查看硬件参数可使用绿色免安装的 CPU-Z 或图吧工具箱。")
    } else if hay.contains("看图") {
        Some("同类轻量参考：Windows 自带“照片”、微软商店 QuickLook（按空格秒预览）或开源 ImageGlass。")
    } else {
        None
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
