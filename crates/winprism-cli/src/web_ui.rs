//! Built-in zero-dependency local web console for WinPrism.
//! Binds strictly to 127.0.0.1:0 with a per-launch session token from the OS CSPRNG.
//! The token in the URL only loads the page; every `/api/*` call must carry it in a request header,
//! which a cross-site page cannot set.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use winprism_core::model::json_str;
use winprism_core::{actions, run_readonly_audit, AuditReport};

struct AppState {
    report: AuditReport,
    token: String,
    is_admin: bool,
}

pub fn launch_local_console(default_lang: &str) {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind local loopback port: {}", e);
            return;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let Some(token) = generate_session_token() else {
        eprintln!("Failed to obtain secure random bytes from Windows; refusing to start the local console.");
        return;
    };
    let is_admin = actions::is_administrator();

    println!("WinPrism v{} — Starting local interactive console...", env!("CARGO_PKG_VERSION"));
    println!("Running initial read-only system audit...");
    let initial_report = run_readonly_audit();
    println!(
        "Ready in {:.2}s ({} groups, {} items). Opening browser...",
        initial_report.scan_duration_ms as f64 / 1000.0,
        initial_report.groups.len(),
        initial_report.total_changes()
    );

    let url = format!("http://127.0.0.1:{}/?token={}", port, token);
    println!("Console URL: {}", url);
    println!("(Click 'Exit' in the UI or close this window to stop WinPrism completely.)");

    let _ = winprism_core::sys::system_command("rundll32")
        .args(["url.dll,FileProtocolHandler", &url])
        .spawn();

    let state = Arc::new(Mutex::new(AppState {
        report: initial_report,
        token: token.clone(),
        is_admin,
    }));

    for stream in listener.incoming().flatten() {
        let should_exit = handle_connection(stream, &state, default_lang);
        if should_exit {
            println!("WinPrism exited. No WinPrism process is left running.");
            break;
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: &Arc<Mutex<AppState>>, default_lang: &str) -> bool {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return false,
    });

    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return false;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return false;
    }
    let method = parts[0];
    let raw_target = parts[1];

    let mut content_len: usize = 0;
    let mut header_token = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
        let lower = line.to_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_len = v.trim().parse().unwrap_or(0);
        } else if lower.starts_with("x-winprism-token:") {
            if let Some(idx) = line.find(':') {
                header_token = line[idx + 1..].trim().to_string();
            }
        }
    }

    let mut body = vec![0u8; content_len.min(65536)];
    if content_len > 0 && content_len <= 65536 {
        let _ = reader.read_exact(&mut body);
    }
    let body_str = String::from_utf8_lossy(&body).to_string();

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };

    let expected_token = state.lock().map(|s| s.token.clone()).unwrap_or_default();
    let query_token = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("token="))
        .unwrap_or("");

    // Page load may present the token in the URL; every API call must present it in the header.
    let is_page_load = method == "GET" && path == "/";
    let authorized = !expected_token.is_empty()
        && (header_token == expected_token || (is_page_load && query_token == expected_token));
    if !authorized {
        send_response(&mut stream, "403 Forbidden", "text/plain; charset=utf-8", "Forbidden: invalid session token.");
        return false;
    }

    match (method, path) {
        ("GET", "/") => {
            let html = CONSOLE_HTML
                .replace("__WINPRISM_TOKEN__", &expected_token)
                .replace("__DEFAULT_LANG__", default_lang)
                .replace("__WINPRISM_VERSION__", env!("CARGO_PKG_VERSION"));
            send_page(&mut stream, &html);
            false
        }
        ("GET", "/api/audit") => {
            let json = build_console_payload(state);
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &json);
            false
        }
        ("POST", "/api/rescan") => {
            let fresh = run_readonly_audit();
            if let Ok(mut st) = state.lock() {
                st.report = fresh;
            }
            let json = build_console_payload(state);
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &json);
            false
        }
        ("POST", "/api/disable-service") => {
            let svc = extract_json_field(&body_str, "service").unwrap_or_default();
            if svc.is_empty() {
                send_response(&mut stream, "400 Bad Request", "application/json; charset=utf-8", r#"{"ok":false,"message":"Missing service name"}"#);
                return false;
            }
            let resp = match actions::create_backup_session(&actions::default_backup_root(), "disable-service") {
                Ok(bdir) => {
                    let res = actions::disable_service_with_backup(&svc, &bdir);
                    actions::discard_session_if_empty(&bdir);
                    format!(
                        "{{\"ok\":{},\"message\":{}}}",
                        res.success,
                        json_str(&res.message)
                    )
                }
                Err(e) => format!("{{\"ok\":false,\"message\":{}}}", json_str(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &resp);
            false
        }
        ("POST", "/api/repair-core") => {
            let resp = match actions::create_backup_session(&actions::default_backup_root(), "repair-core") {
                Ok(bdir) => {
                    let results = actions::repair_core_defaults(&bdir);
                    actions::discard_session_if_empty(&bdir);
                    let all_ok = results.iter().all(|r| r.success);
                    let msg = results.iter().map(|r| r.message.as_str()).collect::<Vec<_>>().join("\n");
                    format!("{{\"ok\":{},\"message\":{}}}", all_ok, json_str(&msg))
                }
                Err(e) => format!("{{\"ok\":false,\"message\":{}}}", json_str(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &resp);
            false
        }
        ("POST", "/api/repair-os") => {
            let results = actions::repair_os_integrity();
            let all_ok = results.iter().all(|r| r.success);
            let msg = results.iter().map(|r| r.message.as_str()).collect::<Vec<_>>().join("\n");
            let resp = format!("{{\"ok\":{},\"message\":{}}}", all_ok, json_str(&msg));
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &resp);
            false
        }
        ("POST", "/api/rollback") => {
            let dir = extract_json_field(&body_str, "dir").unwrap_or_default();
            let results = actions::rollback_backup_dir(&PathBuf::from(&dir));
            let all_ok = !results.is_empty() && results.iter().all(|r| r.success);
            let msg = results.iter().map(|r| r.message.as_str()).collect::<Vec<_>>().join("\n");
            let resp = format!("{{\"ok\":{},\"message\":{}}}", all_ok, json_str(&msg));
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", &resp);
            false
        }
        ("POST", "/api/shutdown") => {
            send_response(&mut stream, "200 OK", "application/json; charset=utf-8", r#"{"ok":true}"#);
            true
        }
        _ => {
            send_response(&mut stream, "404 Not Found", "text/plain; charset=utf-8", "Not Found");
            false
        }
    }
}

fn build_console_payload(state: &Arc<Mutex<AppState>>) -> String {
    let st = state.lock().unwrap();
    let report_json = st.report.to_json();
    let backups = list_backup_sessions();
    let mut b_arr = String::from("[");
    for (i, (name, full_path)) in backups.iter().enumerate() {
        if i > 0 {
            b_arr.push(',');
        }
        b_arr.push_str(&format!(
            "{{\"name\":{},\"path\":{}}}",
            json_str(name),
            json_str(full_path)
        ));
    }
    b_arr.push(']');

    format!(
        "{{\"is_admin\":{},\"backup_root\":{},\"backups\":{},\"report\":{}}}",
        st.is_admin,
        json_str(&actions::default_backup_root().to_string_lossy()),
        b_arr,
        report_json
    )
}

fn list_backup_sessions() -> Vec<(String, String)> {
    let root = actions::default_backup_root();
    let mut list = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                let name = e.file_name().to_string_lossy().to_string();
                list.push((name, p.to_string_lossy().to_string()));
            }
        }
    }
    list.sort_by(|a, b| b.0.cmp(&a.0));
    list
}

fn extract_json_field(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = body.find(&pat)?;
    let rest = &body[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let inner = after.strip_prefix('"')?;
    let mut val = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    val.push(next);
                }
            }
            '"' => return Some(val),
            _ => val.push(c),
        }
    }
    None
}

/// 256-bit session token from the Windows CSPRNG (never derived from clock or PID).
fn generate_session_token() -> Option<String> {
    let bytes: [u8; 32] = winprism_core::sys::os_random_bytes()?;
    Some(bytes.iter().map(|b| format!("{:02x}", b)).collect())
}

/// Serves the console page with a strict Content-Security-Policy: only the page's own inline
/// <script> and <style> (pinned by SHA-256) may run, no inline event handlers, no remote content,
/// and only same-origin API calls. The URL carries the session token, so no Referer is ever sent.
fn send_page(stream: &mut TcpStream, html: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: {}\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        html.len(),
        console_csp(html),
        html
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn console_csp(html: &str) -> String {
    let hash_of = |open: &str, close: &str| -> String {
        let mut out = Vec::new();
        let mut rest = html;
        while let Some(i) = rest.find(open) {
            let body_start = i + open.len();
            let Some(len) = rest[body_start..].find(close) else { break };
            let body = &rest[body_start..body_start + len];
            out.push(format!("'sha256-{}'", base64(&sha256_raw(body.as_bytes()))));
            rest = &rest[body_start + len + close.len()..];
        }
        out.join(" ")
    };
    format!(
        "default-src 'none'; script-src {}; script-src-attr 'none'; style-src {}; style-src-attr 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        hash_of("<script>", "</script>"),
        hash_of("<style>", "</style>")
    )
}

fn sha256_raw(data: &[u8]) -> Vec<u8> {
    let hex = winprism_core::privacy::sha256_bytes(data);
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect()
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn send_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

const CONSOLE_HTML: &str = r##"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>WinPrism · Transparent Windows Auditor</title>
<style>
  :root {
    --bg: #090d14;
    --sidebar: #0e131d;
    --panel: #131a26;
    --panel-hover: #192233;
    --border: rgba(255,255,255,0.08);
    --border-strong: rgba(255,255,255,0.15);
    --text: #edf2f7;
    --muted: #8b9bb4;
    --accent: #38bdf8;
    --accent-soft: rgba(56,189,248,0.12);
    --green: #34d399;
    --green-soft: rgba(52,211,153,0.12);
    --amber: #fbbf24;
    --amber-soft: rgba(251,191,36,0.12);
    --red: #f87171;
    --red-soft: rgba(248,113,113,0.12);
    --purple: #c084fc;
    --purple-soft: rgba(192,132,252,0.12);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
    display: flex;
    height: 100vh;
    overflow: hidden;
  }
  aside {
    width: 248px;
    background: var(--sidebar);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    padding: 20px 14px;
    flex-shrink: 0;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 10px 20px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 16px;
  }
  .brand-title { font-size: 16px; font-weight: 700; letter-spacing: 0.3px; }
  .brand-ver { font-size: 11px; color: var(--muted); }
  .nav-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 12px;
    border-radius: 9px;
    color: var(--muted);
    cursor: pointer;
    font-size: 13.5px;
    margin-bottom: 4px;
    transition: all 0.15s ease;
  }
  .nav-item:hover { background: var(--panel); color: var(--text); }
  .nav-item.active { background: var(--accent-soft); color: var(--accent); font-weight: 600; }
  .nav-count {
    font-size: 11px;
    padding: 1px 7px;
    border-radius: 999px;
    background: rgba(255,255,255,0.06);
    color: var(--muted);
  }
  .nav-item.active .nav-count { background: rgba(56,189,248,0.2); color: var(--accent); }
  .sidebar-footer {
    margin-top: auto;
    padding-top: 14px;
    border-top: 1px solid var(--border);
    font-size: 11.5px;
    color: var(--muted);
    line-height: 1.5;
  }
  .main-wrap {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  header {
    height: 62px;
    padding: 0 26px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    background: rgba(14,19,29,0.75);
    backdrop-filter: blur(10px);
  }
  .header-left { display: flex; align-items: center; gap: 10px; }
  .header-actions { display: flex; align-items: center; gap: 8px; }
  .btn {
    border: 1px solid var(--border-strong);
    background: var(--panel);
    color: var(--text);
    padding: 7px 13px;
    border-radius: 8px;
    font-size: 12.5px;
    cursor: pointer;
    transition: all 0.15s;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .btn:hover { border-color: var(--accent); background: var(--panel-hover); }
  .btn-primary { background: var(--accent); color: #04131c; border-color: transparent; font-weight: 600; }
  .btn-primary:hover { background: #7dd3fc; color: #04131c; }
  .btn-danger { border-color: rgba(248,113,113,0.4); color: var(--red); background: var(--red-soft); }
  .btn-danger:hover { border-color: var(--red); background: rgba(248,113,113,0.22); }
  .btn-sm { padding: 4px 10px; font-size: 11.5px; border-radius: 6px; }
  .content {
    flex: 1;
    overflow-y: auto;
    padding: 24px 28px 60px;
  }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 14px;
    margin-bottom: 24px;
  }
  .kpi {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px 18px;
  }
  .kpi-label { font-size: 12px; color: var(--muted); }
  .kpi-val { font-size: 26px; font-weight: 700; margin-top: 6px; letter-spacing: -0.5px; }
  .search-bar {
    width: 100%;
    padding: 10px 14px;
    border-radius: 10px;
    border: 1px solid var(--border-strong);
    background: var(--panel);
    color: var(--text);
    font-size: 13.5px;
    margin-bottom: 18px;
    outline: none;
  }
  .search-bar:focus { border-color: var(--accent); }
  .health-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 12px;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 15px 18px;
    margin-bottom: 12px;
  }
  .card.warn { border-color: rgba(251,191,36,0.45); background: rgba(251,191,36,0.04); }
  .card.danger { border-color: rgba(248,113,113,0.55); background: rgba(248,113,113,0.05); }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .pill {
    font-size: 11px;
    padding: 2px 9px;
    border-radius: 999px;
    border: 1px solid var(--border-strong);
    color: var(--muted);
    white-space: nowrap;
  }
  .p-green { color: var(--green); background: var(--green-soft); border-color: rgba(52,211,153,0.35); }
  .p-amber { color: var(--amber); background: var(--amber-soft); border-color: rgba(251,191,36,0.35); }
  .p-red { color: var(--red); background: var(--red-soft); border-color: rgba(248,113,113,0.4); }
  .p-purple { color: var(--purple); background: var(--purple-soft); border-color: rgba(192,132,252,0.4); }
  .p-blue { color: var(--accent); background: var(--accent-soft); border-color: rgba(56,189,248,0.35); }
  .summary { font-size: 13px; color: #cbd5e1; margin: 8px 0 0; line-height: 1.6; }
  .tip-line { font-size: 12px; color: var(--accent); margin-top: 6px; }
  .group-head { cursor: pointer; user-select: none; }
  .group-body {
    display: none;
    margin-top: 14px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
  }
  .card.open .group-body { display: block; }
  .leaf {
    background: rgba(0,0,0,0.22);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 9px 12px;
    margin-bottom: 7px;
    font-size: 12.5px;
  }
  .mono { font-family: Consolas, monospace; font-size: 11px; color: #7dd3fc; word-break: break-all; margin-top: 3px; }
  .toast {
    position: fixed;
    bottom: 22px;
    right: 26px;
    background: #1e293b;
    border: 1px solid var(--accent);
    color: var(--text);
    padding: 12px 18px;
    border-radius: 10px;
    font-size: 13px;
    max-width: 440px;
    white-space: pre-wrap;
    box-shadow: 0 12px 32px rgba(0,0,0,0.5);
    display: none;
    z-index: 999;
  }
  .toast.show { display: block; }
</style>
</head>
<body>
  <aside>
    <div class="brand">
      <svg width="26" height="26" viewBox="0 0 24 24" fill="none">
        <polygon points="12,2 22,19 2,19" stroke="#38bdf8" stroke-width="1.8" fill="rgba(56,189,248,0.14)"/>
        <line x1="12" y1="2" x2="12" y2="19" stroke="#c084fc" stroke-width="1.3"/>
      </svg>
      <div>
        <div class="brand-title">WinPrism</div>
        <div class="brand-ver">v__WINPRISM_VERSION__</div>
      </div>
    </div>

    <div class="nav-item active" id="nav-overview" data-act="switchView" data-arg="overview">
      <span data-i18n="navOverview">核心健康体检</span>
      <span class="nav-count" id="cnt-health">10</span>
    </div>
    <div class="nav-item" id="nav-BackgroundApps" data-act="switchView" data-arg="BackgroundApps">
      <span data-i18n="navBg">常驻后台软件</span>
      <span class="nav-count" id="cnt-BackgroundApps">0</span>
    </div>
    <div class="nav-item" id="nav-CustomNetworkPolicy" data-act="switchView" data-arg="CustomNetworkPolicy">
      <span data-i18n="navPolicy">自定义联网策略</span>
      <span class="nav-count" id="cnt-CustomNetworkPolicy">0</span>
    </div>
    <div class="nav-item" id="nav-DriversAndSecurity" data-act="switchView" data-arg="DriversAndSecurity">
      <span data-i18n="navDrv">驱动与网银控件</span>
      <span class="nav-count" id="cnt-DriversAndSecurity">0</span>
    </div>
    <div class="nav-item" id="nav-NeedsReview" data-act="switchView" data-arg="NeedsReview">
      <span data-i18n="navRev">未收录 (智能推测)</span>
      <span class="nav-count" id="cnt-NeedsReview">0</span>
    </div>
    <div class="nav-item" id="nav-recovery" data-act="switchView" data-arg="recovery">
      <span data-i18n="navRecovery">原版修复与回滚</span>
      <span class="nav-count" id="cnt-backups">0</span>
    </div>

    <div class="sidebar-footer" data-i18n="pledge">
      体检只读、不联网 · 不自启不驻留 · 每次修改前自动备份注册表。
    </div>
  </aside>

  <div class="main-wrap">
    <header>
      <div class="header-left">
        <span id="viewTitle" style="font-size:15px;font-weight:600;">核心健康体检</span>
        <span id="adminBadge" class="pill">检查权限中...</span>
        <span id="scanTime" class="pill">--</span>
      </div>
      <div class="header-actions">
        <button class="btn btn-primary" data-act="rescan" data-i18n="btnRescan">重新体检</button>
        <button class="btn" id="langBtn" data-act="toggleLang">Switch to EN</button>
        <button class="btn btn-danger" data-act="shutdownApp" data-i18n="btnExit">退出</button>
      </div>
    </header>

    <div class="content" id="contentArea">
      <div style="color:var(--muted);padding:40px 0;text-align:center;">Loading audit data...</div>
    </div>
  </div>

  <div class="toast" id="toast"></div>

<script>
const TOKEN = "__WINPRISM_TOKEN__";
let lang = "__DEFAULT_LANG__";
let currentView = "overview";
let appData = null;

const T = {
  zh: {
    navOverview: "核心健康体检", navBg: "常驻后台软件", navPolicy: "自定义联网策略",
    navDrv: "驱动与网银控件", navRev: "未收录 (智能推测)", navRecovery: "原版修复与回滚",
    pledge: "体检只读、不联网 · 不自启不驻留 · 每次修改前自动备份注册表。",
    btnRescan: "重新体检", btnExit: "退出",
    adminYes: "管理员权限（可执行修复）", adminNo: "标准只读模式（修改需右键管理员运行）",
    kpiGroups: "归因来源主体", kpiItems: "底层系统记录", kpiMem: "已归因常驻内存", kpiDead: "死残留项（文件丢失）",
    searchPh: "搜索厂商、软件名、驱动、域名或路径...",
    disableBtn: "备份并禁用此服务",
    recTitle1: "恢复 Windows 核心服务与默认待机（SMTC / 音频 / 更新 / 屏保）",
    recDesc1: "先自动导出 .reg 备份，再把被停用的关键系统服务恢复为 Windows 默认，并清除指向系统目录之外的屏保设置。",
    recBtn1: "一键恢复核心默认配置",
    recTitle2: "修复受损的 Windows 核心文件（官方 DISM + SFC）",
    recDesc2: "仅调用微软官方内置 DISM 与 SFC 工具，从官方通道校验并替换损坏或被改动的系统核心文件（耗时约 2~5 分钟）。",
    recBtn2: "启动官方原版文件修复",
    backupsTitle: "历史注册表备份与一键回滚",
    rollbackBtn: "一键回滚此备份",
    noBackups: "暂无历史修改备份（说明 WinPrism 尚未改动过你的系统）。"
  },
  en: {
    navOverview: "Core Health Audit", navBg: "Background Apps", navPolicy: "Custom Network Policies",
    navDrv: "Drivers & Security", navRev: "Unclassified (Inferred)", navRecovery: "OS Recovery & Rollback",
    pledge: "Read-only audit, no network · No autostart · .reg backup before every change.",
    btnRescan: "Rescan", btnExit: "Exit",
    adminYes: "Administrator (Actions Enabled)", adminNo: "Read-Only (Run as Admin for Actions)",
    kpiGroups: "Attributed Sources", kpiItems: "System Entries", kpiMem: "Attributed Resident RAM", kpiDead: "Dead Remnants",
    searchPh: "Search vendor, software, driver, domain, or path...",
    disableBtn: "Backup & Disable Service",
    recTitle1: "Restore Core Windows Services & Default Screensaver (SMTC / Audio / Update)",
    recDesc1: "Exports .reg backups first, restores disabled core services to auto-start, and clears third-party SCRNSAVE.EXE overrides.",
    recBtn1: "Restore Core Defaults",
    recTitle2: "Repair Damaged Windows System Files (Microsoft DISM + SFC)",
    recDesc2: "Runs the built-in Microsoft DISM and SFC tools to check and replace damaged or changed Windows system files (about 2–5 minutes).",
    recBtn2: "Run Official DISM + SFC",
    backupsTitle: "Registry Backup Sessions & One-Click Rollback",
    rollbackBtn: "Rollback Session",
    noBackups: "No backups yet — WinPrism has not modified your system."
  }
};

function t(k) { return (T[lang] && T[lang][k]) || T.zh[k] || k; }
function esc(s) {
  return String(s || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
}
// System-derived strings (service names, paths) are not put into handlers:
// buttons carry only a numeric index into these registries (data-arg).
let svcRegistry = [];
let rollbackRegistry = [];
function regSvc(name) { svcRegistry.push(name); return svcRegistry.length - 1; }
function regRollback(path) { rollbackRegistry.push(path); return rollbackRegistry.length - 1; }
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 4500);
}

async function api(path, method = "GET", payload = null) {
  const opts = { method, headers: { "X-WinPrism-Token": TOKEN } };
  if (payload) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(payload);
  }
  const r = await fetch(path, opts);
  return await r.json();
}

async function loadAudit() {
  appData = await api("/api/audit");
  updateChrome();
  renderCurrentView();
}

async function rescan() {
  toast(lang === "zh" ? "正在重新执行只读扫描..." : "Rescanning system...");
  appData = await api("/api/rescan", "POST");
  updateChrome();
  renderCurrentView();
  toast(lang === "zh" ? "体检完成！" : "Audit complete!");
}

function toggleLang() {
  lang = (lang === "zh") ? "en" : "zh";
  updateChrome();
  renderCurrentView();
}

function switchView(v) {
  currentView = v;
  document.querySelectorAll(".nav-item").forEach(el => el.classList.remove("active"));
  const nav = document.getElementById("nav-" + v);
  if (nav) nav.classList.add("active");
  updateChrome();
  renderCurrentView();
}

function updateChrome() {
  document.querySelectorAll("[data-i18n]").forEach(el => el.textContent = t(el.getAttribute("data-i18n")));
  document.getElementById("langBtn").textContent = (lang === "zh") ? "Switch to EN" : "切换中文";
  if (!appData) return;
  const r = appData.report;
  const ab = document.getElementById("adminBadge");
  ab.textContent = appData.is_admin ? t("adminYes") : t("adminNo");
  ab.className = "pill " + (appData.is_admin ? "p-green" : "p-amber");
  document.getElementById("scanTime").textContent = (r.scan_duration_ms / 1000).toFixed(2) + "s";

  const counts = { BackgroundApps: 0, CustomNetworkPolicy: 0, DriversAndSecurity: 0, NeedsReview: 0 };
  r.groups.forEach(g => { if (counts[g.section] !== undefined) counts[g.section]++; });
  Object.keys(counts).forEach(k => {
    const el = document.getElementById("cnt-" + k);
    if (el) el.textContent = counts[k];
  });
  document.getElementById("cnt-health").textContent = r.health_checks.length;
  document.getElementById("cnt-backups").textContent = appData.backups.length;

  const titleMap = {
    overview: t("navOverview"), BackgroundApps: t("navBg"),
    CustomNetworkPolicy: t("navPolicy"), DriversAndSecurity: t("navDrv"),
    NeedsReview: t("navRev"), recovery: t("navRecovery")
  };
  document.getElementById("viewTitle").textContent = titleMap[currentView] || "WinPrism";
}

function renderCurrentView() {
  svcRegistry = [];
  rollbackRegistry = [];
  if (!appData) return;
  const area = document.getElementById("contentArea");
  const r = appData.report;

  if (currentView === "overview") {
    let hCards = r.health_checks.map(h => {
      const cls = h.status === "Tampered" ? "danger" : (h.status === "Warning" ? "warn" : "");
      const pCls = h.status === "Tampered" ? "p-red" : (h.status === "Warning" ? "p-amber" : "p-green");
      const ev = (h.evidence && h.evidence.length) ? `<div class="mono">${esc(h.evidence.join(" | "))}</div>` : "";
      const rem = h.remediation ? `<div class="tip-line">${esc(h.remediation)}</div>` : "";
      return `<div class="card ${cls}">
        <div class="row"><strong>${esc(h.title)}</strong><span class="pill ${pCls}">${esc(h.status)}</span></div>
        <div class="summary">${esc(h.summary)}</div>${ev}${rem}
      </div>`;
    }).join("");

    area.innerHTML = `
      <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">${t("kpiGroups")}</div><div class="kpi-val">${r.total_groups}</div></div>
        <div class="kpi"><div class="kpi-label">${t("kpiItems")}</div><div class="kpi-val">${r.total_changes}</div></div>
        <div class="kpi"><div class="kpi-label">${t("kpiMem")}</div><div class="kpi-val">${r.total_memory_mb.toFixed(1)} MB</div></div>
        <div class="kpi"><div class="kpi-label">${t("kpiDead")}</div><div class="kpi-val" style="color:var(--red)">${r.total_dead_remnants}</div></div>
      </div>
      <div class="health-grid">${hCards}</div>`;
    return;
  }

  if (currentView === "recovery") {
    const bList = appData.backups.length
      ? appData.backups.map(b => `<div class="leaf row"><div><strong>${esc(b.name)}</strong><div class="mono">${esc(b.path)}</div></div><button class="btn btn-sm" data-act="doRollback" data-arg="${regRollback(b.path)}">${t("rollbackBtn")}</button></div>`).join("")
      : `<div class="summary">${t("noBackups")}</div>`;

    area.innerHTML = `
      <div class="card">
        <div class="row"><strong>${t("recTitle1")}</strong><button class="btn btn-primary" data-act="doRepairCore">${t("recBtn1")}</button></div>
        <div class="summary">${t("recDesc1")}</div>
      </div>
      <div class="card">
        <div class="row"><strong>${t("recTitle2")}</strong><button class="btn" data-act="doRepairOs">${t("recBtn2")}</button></div>
        <div class="summary">${t("recDesc2")}</div>
      </div>
      <div class="card">
        <div class="row" style="margin-bottom:10px;"><strong>${t("backupsTitle")}</strong><span class="mono">${esc(appData.backup_root)}</span></div>
        ${bList}
      </div>`;
    return;
  }

  const groups = r.groups.filter(g => g.section === currentView);
  const cards = groups.map((g, idx) => {
    const pCls = g.advice === "PreserveByDefault" ? "p-purple" : (g.advice === "OptionalDisable" ? "p-amber" : (g.advice === "KeepRecommended" ? "p-green" : "p-red"));
    const verPill = g.version ? `<span class="pill">v${esc(g.version)}</span>` : "";
    const kdrvPill = g.kernel_driver_count > 0 ? `<span class="pill p-red">Ring 0 .sys: ${g.kernel_driver_count}</span>` : "";
    const memPill = g.memory_mb > 0.1 ? `<span class="pill p-blue">${g.memory_mb.toFixed(1)} MB · ${g.running_processes} proc</span>` : "";

    const leaves = g.changes.slice(0, 20).map(c => {
      const svcBtn = (c.category === "Service" && c.location.includes("\\Services\\"))
        ? `<button class="btn btn-sm btn-danger" data-act="doDisableService" data-arg="${regSvc(c.location.split("\\").pop())}">${t("disableBtn")}</button>`
        : "";
      return `<div class="leaf">
        <div class="row"><div><strong>[${esc(c.category)}] ${esc(c.name)}</strong> <span class="pill">${esc(c.state)}</span></div>${svcBtn}</div>
        <div style="color:var(--muted);margin-top:3px;">${esc(c.detail)} · ${esc(c.location)}</div>
        ${c.target_path ? `<div class="mono">${esc(c.target_path)}</div>` : ""}
      </div>`;
    }).join("");
    const more = g.changes.length > 20 ? `<div class="summary">... +${g.changes.length - 20} more entries folded.</div>` : "";

    return `<div class="card" id="gcard-${idx}">
      <div class="group-head" data-act="toggleCard" data-arg="${idx}">
        <div class="row">
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <strong>${esc(g.display_name)}</strong>
            <span class="pill ${pCls}">${esc(g.advice)}</span>
            ${verPill}${kdrvPill}
          </div>
          <div style="display:flex;gap:6px;align-items:center;">${memPill}<span class="pill">${g.changes.length}</span></div>
        </div>
        <div class="summary">${esc(g.plain_summary)}</div>
      </div>
      <div class="group-body">
        <div class="mono" style="margin-bottom:10px;">Signer: ${esc(g.publisher || "—")} | Root: ${esc(g.install_root || "—")}</div>
        ${leaves}${more}
      </div>
    </div>`;
  }).join("");

  area.innerHTML = `<input class="search-bar" id="viewSearch" placeholder="${t("searchPh")}" oninput="filterCards()" />` + (cards || `<div class="summary">No items in this category.</div>`);
}

function filterCards() {
  const q = document.getElementById("viewSearch").value.trim().toLowerCase();
  document.querySelectorAll("#contentArea .card").forEach(c => {
    c.style.display = (!q || c.innerText.toLowerCase().includes(q)) ? "" : "none";
  });
}

async function doDisableService(svc) {
  if (!confirm((lang === "zh" ? "确认先导出 .reg 备份并禁用后台服务：" : "Backup .reg and disable service: ") + svc + " ?")) return;
  const r = await api("/api/disable-service", "POST", { service: svc });
  toast(r.message);
  await loadAudit();
}

async function doRepairCore() {
  if (!confirm(lang === "zh" ? "确认先备份注册表，再恢复 SMTC/音频/更新等核心服务及默认待机配置？" : "Backup registry and restore core Windows service defaults?")) return;
  const r = await api("/api/repair-core", "POST");
  toast(r.message);
  await loadAudit();
}

async function doRepairOs() {
  if (!confirm(lang === "zh" ? "将调用微软官方 DISM + SFC 校验并修复系统原版文件（需管理员权限，耗时约 2~5 分钟），确认继续？" : "Run official Microsoft DISM + SFC OS file integrity repair (Admin required, takes 2-5 min)?")) return;
  toast(lang === "zh" ? "正在后台执行官方 DISM + SFC 修复，请稍候..." : "Running official DISM + SFC...");
  const r = await api("/api/repair-os", "POST");
  toast(r.message);
}

async function doRollback(dir) {
  if (!confirm((lang === "zh" ? "确认回滚此备份目录中的所有注册表项：\n" : "Rollback all .reg backups in:\n") + dir)) return;
  const r = await api("/api/rollback", "POST", { dir });
  toast(r.message);
  await loadAudit();
}

async function shutdownApp() {
  await api("/api/shutdown", "POST");
  document.body.innerHTML = `<div style="margin:auto;text-align:center;color:var(--muted);"><h2>WinPrism</h2><p>${lang === "zh" ? "已退出，没有留下 WinPrism 后台进程。你可以关闭此浏览器标签页了。" : "Exited. No WinPrism process is left running. You may close this tab."}</p></div>`;
}

// All events are bound here (no inline handlers) so the page can be served with a strict CSP.
// Elements declare data-act / data-arg; handlers receive only registry indexes, never raw system strings.
const UI_ACTIONS = {
  rescan: () => rescan(),
  toggleLang: () => toggleLang(),
  shutdownApp: () => shutdownApp(),
  doRepairCore: () => doRepairCore(),
  doRepairOs: () => doRepairOs(),
  switchView: (el, ev, arg) => switchView(arg),
  doRollback: (el, ev, arg) => doRollback(rollbackRegistry[Number(arg)]),
  doDisableService: (el, ev, arg) => { doDisableService(svcRegistry[Number(arg)]); return "stop"; },
  toggleCard: (el, ev, arg) => { const c = document.getElementById("gcard-" + Number(arg)); if (c) c.classList.toggle("open"); },
};
document.addEventListener("click", ev => {
  for (let el = ev.target; el && el !== document; el = el.parentElement) {
    const name = el.getAttribute && el.getAttribute("data-act");
    const fn = name && UI_ACTIONS[name];
    if (fn && fn(el, ev, el.getAttribute("data-arg")) === "stop") break;
  }
});

loadAudit();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod console_page_tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (input, want) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(input.as_bytes()), want);
        }
    }

    #[test]
    fn console_has_no_inline_handlers_and_a_strict_csp() {
        assert!(!CONSOLE_HTML.contains("onclick="), "inline handler in CONSOLE_HTML");
        let csp = console_csp(CONSOLE_HTML);
        assert!(csp.contains("script-src 'sha256-"), "{csp}");
        assert!(csp.contains("style-src 'sha256-"), "{csp}");
        assert!(csp.contains("script-src-attr 'none'"));
        assert!(csp.contains("default-src 'none'"));
        let script_src = csp.split("; ").find(|d| d.starts_with("script-src ")).unwrap();
        assert!(!script_src.contains("unsafe"), "{script_src}");
    }

    #[test]
    fn every_console_action_is_registered() {
        let reg = &CONSOLE_HTML[CONSOLE_HTML.find("const UI_ACTIONS = {").unwrap()..];
        let reg = &reg[..reg.find("\n};").unwrap()];
        let mut rest = CONSOLE_HTML;
        while let Some(i) = rest.find("data-act=\"") {
            rest = &rest[i + 10..];
            let name = &rest[..rest.find('"').unwrap()];
            assert!(reg.contains(&format!("  {name}:")), "data-act=\"{name}\" has no handler");
        }
    }
}
