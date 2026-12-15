//! Deep 4-layer Camera & Microphone Privacy Audit + Factual Evidence Export.
//! - Layer 1: ConsentStore (HKCU + HKLM, NonPackaged Win32 & Packaged Store apps) with live active detection
//!   (`LastUsedTimeStart > 0 && LastUsedTimeStop == 0`), pre-populated consent anomalies, and PE signer CN.
//! - Layer 2: DirectShow Video Capture / Virtual Camera filter audit (`CLSID\{860BB310-...}\Instance`).
//! - Layer 3: Windows Camera FrameServer (`FrameServer`) & Capability Access Manager (`camsvc`) integrity + global kill-switch status.
//! - Layer 4: Export verifiable JSON evidence report (with binary SHA-256, signer CN, and exact UTC timestamps).

use crate::model::json_str;
use crate::pe_sig::extract_pe_signer_cn;
use crate::scanner::decode_os_bytes;
use crate::win_reg::{RegKey, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct PrivacyAccessEntry {
    pub device: String, // "webcam" | "microphone"
    pub app_name: String,
    pub exe_path: Option<String>,
    pub is_packaged: bool,
    pub is_active_now: bool,
    pub last_used_unix: u64,
    pub last_used_utc: String,
    pub signer: Option<String>,
    /// Factual notes about this record (Chinese / English), e.g. "the program file is no longer on disk".
    pub note: Option<String>,
    pub note_en: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VirtualCaptureFilter {
    pub friendly_name: String,
    pub clsid: String,
    pub dll_path: Option<String>,
    pub signer: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PrivacyAuditReport {
    pub generated_at_utc: String,
    pub webcam_global_policy: String,
    pub mic_global_policy: String,
    pub camsvc_healthy: bool,
    pub frameserver_healthy: bool,
    pub active_now_count: usize,
    pub entries: Vec<PrivacyAccessEntry>,
    pub virtual_cameras: Vec<VirtualCaptureFilter>,
}

struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        ];
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(temp1);
            d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(input.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.compress(&block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    fn finalize(mut self) -> String {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        self.update(&bit_len.to_be_bytes());
        let mut hex = String::with_capacity(64);
        for word in self.h {
            hex.push_str(&format!("{:08x}", word));
        }
        hex
    }
}

/// Pure-Rust streaming SHA-256 (zero external crates, O(1) memory).
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut st = Sha256State::new();
    st.update(data);
    st.finalize()
}

pub fn sha256_file(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut st = Sha256State::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        st.update(&buf[..n]);
    }
    Some(st.finalize())
}

/// Converts Windows 64-bit FILETIME (100-ns ticks since 1601-01-01) to Unix seconds.
fn filetime_to_unix(ft: u64) -> u64 {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let secs = ft / 10_000_000;
    secs.saturating_sub(EPOCH_DIFF_SECS)
}

/// Formats Unix seconds as UTC `YYYY-MM-DD HH:MM:SS UTC` (pure Rust, zero chrono dependency).
pub fn format_unix_utc(unix_secs: u64) -> String {
    if unix_secs == 0 {
        return "—".to_string();
    }
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", year, m, d, hh, mm, ss)
}

pub fn run_privacy_audit() -> PrivacyAuditReport {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let webcam_global = read_global_consent("webcam");
    let mic_global = read_global_consent("microphone");
    let camsvc_healthy = is_service_not_disabled("camsvc");
    let frameserver_healthy = is_service_not_disabled("FrameServer");

    let running_exes = list_running_exe_names();
    let mut entries = Vec::new();
    for dev in ["webcam", "microphone"] {
        scan_consent_store(HKEY_CURRENT_USER, dev, &running_exes, &mut entries);
        scan_consent_store(HKEY_LOCAL_MACHINE, dev, &running_exes, &mut entries);
    }

    // Deduplicate by (device, app_name/path), keeping most recent or active entry
    entries.sort_by(|a, b| {
        b.is_active_now
            .cmp(&a.is_active_now)
            .then_with(|| b.last_used_unix.cmp(&a.last_used_unix))
    });
    let mut deduped: Vec<PrivacyAccessEntry> = Vec::new();
    for e in entries {
        let key = format!(
            "{}|{}",
            e.device,
            e.exe_path.as_deref().unwrap_or(&e.app_name).to_lowercase()
        );
        if !deduped.iter().any(|x| {
            format!(
                "{}|{}",
                x.device,
                x.exe_path.as_deref().unwrap_or(&x.app_name).to_lowercase()
            ) == key
        }) {
            deduped.push(e);
        }
    }

    let active_now_count = deduped.iter().filter(|e| e.is_active_now).count();
    let virtual_cameras = scan_directshow_video_capture_filters();

    PrivacyAuditReport {
        generated_at_utc: format_unix_utc(now_unix),
        webcam_global_policy: webcam_global,
        mic_global_policy: mic_global,
        camsvc_healthy,
        frameserver_healthy,
        active_now_count,
        entries: deduped,
        virtual_cameras,
    }
}

fn read_global_consent(device: &str) -> String {
    let sub = format!(
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
        device
    );
    RegKey::open(HKEY_CURRENT_USER, &sub)
        .and_then(|k| k.get_string("Value"))
        .unwrap_or_else(|| "Unknown".to_string())
}

fn list_running_exe_names() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(out) = crate::sys::system_command("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            let text = decode_os_bytes(&out.stdout);
            for line in text.lines() {
                if let Some(first) = line.split(',').next() {
                    set.insert(first.trim().trim_matches('"').to_lowercase());
                }
            }
        }
    }
    set
}

fn is_service_not_disabled(svc: &str) -> bool {
    let sub = format!(r"SYSTEM\CurrentControlSet\Services\{}", svc);
    RegKey::open(HKEY_LOCAL_MACHINE, &sub)
        .and_then(|k| k.get_dword("Start"))
        .map(|s| s != 4)
        .unwrap_or(false)
}

fn scan_consent_store(
    hive: isize,
    device: &str,
    running_exes: &HashSet<String>,
    out: &mut Vec<PrivacyAccessEntry>,
) {
    let base = if hive == HKEY_CURRENT_USER {
        format!(
            r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
            device
        )
    } else {
        format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
            device
        )
    };
    let Some(root) = RegKey::open(hive, &base) else {
        return;
    };

    for sub in root.enum_subkeys() {
        if sub.eq_ignore_ascii_case("NonPackaged") {
            if let Some(np) = root.open_subkey(&sub) {
                for raw_path in np.enum_subkeys() {
                    if let Some(k) = np.open_subkey(&raw_path) {
                        let start_ft = k.get_qword("LastUsedTimeStart").unwrap_or(0);
                        let stop_ft = k.get_qword("LastUsedTimeStop").unwrap_or(0);
                        let explicit_val = k.get_string("Value");
                        if start_ft == 0 && explicit_val.is_none() {
                            continue;
                        }
                        let real_path = raw_path.replace('#', "\\");
                        let app_name = Path::new(&real_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&real_path)
                            .to_string();
                        let exists = Path::new(&real_path).exists();
                        let signer = if exists {
                            extract_pe_signer_cn(Path::new(&real_path))
                        } else {
                            None
                        };
                        // Cross-check against live running processes so a crashed app doesn't stay stuck "LIVE NOW"
                        let is_active_now =
                            start_ft > 0 && stop_ft == 0 && running_exes.contains(&app_name.to_lowercase());
                        let last_used_unix = filetime_to_unix(start_ft);

                        let low = real_path.to_lowercase();
                        let allowed_unused = explicit_val
                            .as_deref()
                            .is_some_and(|v| v.eq_ignore_ascii_case("Allow") && start_ft == 0);
                        let in_temp = low.contains(r"\temp\") || low.contains(r"\tmp\");
                        let (note, note_en) =
                            access_notes(allowed_unused, in_temp, signer.is_none() && exists, !exists);

                        out.push(PrivacyAccessEntry {
                            device: device.to_string(),
                            app_name,
                            exe_path: Some(real_path),
                            is_packaged: false,
                            is_active_now,
                            last_used_unix,
                            last_used_utc: format_unix_utc(last_used_unix),
                            signer,
                            note,
                            note_en,
                        });
                    }
                }
            }
        } else if let Some(k) = root.open_subkey(&sub) {
            let start_ft = k.get_qword("LastUsedTimeStart").unwrap_or(0);
            let stop_ft = k.get_qword("LastUsedTimeStop").unwrap_or(0);
            if start_ft == 0 {
                continue;
            }
            let is_active_now = stop_ft == 0;
            let last_used_unix = filetime_to_unix(start_ft);
            out.push(PrivacyAccessEntry {
                device: device.to_string(),
                app_name: sub,
                exe_path: None,
                is_packaged: true,
                is_active_now,
                last_used_unix,
                last_used_utc: format_unix_utc(last_used_unix),
                signer: Some("Microsoft Store / Packaged App".to_string()),
                note: None,
                note_en: None,
            });
        }
    }
}

fn expand_system_root(path: &str) -> String {
    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let low = path.to_lowercase();
    if low.starts_with("%systemroot%") {
        format!("{}{}", win_dir, &path[12..])
    } else if low.starts_with("%windir%") {
        format!("{}{}", win_dir, &path[8..])
    } else {
        path.to_string()
    }
}

fn scan_directshow_video_capture_filters() -> Vec<VirtualCaptureFilter> {
    let mut filters = Vec::new();
    let specs = [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\CLSID\{860BB310-5D01-11d0-BD3B-00A0C911CE86}\Instance", r"SOFTWARE\Classes\CLSID"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\WOW6432Node\CLSID\{860BB310-5D01-11d0-BD3B-00A0C911CE86}\Instance", r"SOFTWARE\Classes\WOW6432Node\CLSID"),
        (HKEY_CURRENT_USER, r"Software\Classes\CLSID\{860BB310-5D01-11d0-BD3B-00A0C911CE86}\Instance", r"Software\Classes\CLSID"),
    ];
    for (hive, inst_path, clsid_root) in specs {
        let Some(root) = RegKey::open(hive, inst_path) else {
            continue;
        };
        for sub in root.enum_subkeys() {
            let Some(fk) = root.open_subkey(&sub) else {
                continue;
            };
            let friendly = fk.get_string("FriendlyName").unwrap_or_else(|| sub.clone());
            let clsid = fk.get_string("CLSID").unwrap_or_else(|| sub.clone());
            let raw_dll = RegKey::open(hive, &format!(r"{}\{}\InprocServer32", clsid_root, clsid))
                .or_else(|| RegKey::open(HKEY_LOCAL_MACHINE, &format!(r"SOFTWARE\Classes\CLSID\{}\InprocServer32", clsid)))
                .and_then(|k| k.get_string(""));
            let dll_path = raw_dll.map(|d| expand_system_root(&d));
            let is_wdm_physical = dll_path
                .as_deref()
                .map(|d| d.to_lowercase().ends_with("ksproxy.ax"))
                .unwrap_or(false);
            let signer = if is_wdm_physical {
                Some("Windows WDM Hardware Camera (ksproxy.ax)".to_string())
            } else {
                dll_path
                    .as_deref()
                    .filter(|d| Path::new(d).exists())
                    .and_then(|d| extract_pe_signer_cn(Path::new(d)))
            };
            if !filters.iter().any(|x: &VirtualCaptureFilter| x.friendly_name == friendly && x.clsid == clsid) {
                filters.push(VirtualCaptureFilter {
                    friendly_name: friendly,
                    clsid,
                    dll_path,
                    signer,
                });
            }
        }
    }
    filters
}

impl PrivacyAuditReport {
    pub fn to_json(&self, include_hashes: bool) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"generated_at_utc\": {},\n", json_str(&self.generated_at_utc)));
        out.push_str(&format!("  \"webcam_global_policy\": {},\n", json_str(&self.webcam_global_policy)));
        out.push_str(&format!("  \"mic_global_policy\": {},\n", json_str(&self.mic_global_policy)));
        out.push_str(&format!("  \"camsvc_healthy\": {},\n", self.camsvc_healthy));
        out.push_str(&format!("  \"frameserver_healthy\": {},\n", self.frameserver_healthy));
        out.push_str(&format!("  \"active_now_count\": {},\n", self.active_now_count));
        out.push_str("  \"entries\": [\n");
        for (i, e) in self.entries.iter().enumerate() {
            let sha = if include_hashes {
                e.exe_path
                    .as_deref()
                    .filter(|p| Path::new(p).exists())
                    .and_then(|p| sha256_file(Path::new(p)))
            } else {
                None
            };
            out.push_str("    {\n");
            out.push_str(&format!("      \"device\": {},\n", json_str(&e.device)));
            out.push_str(&format!("      \"app_name\": {},\n", json_str(&e.app_name)));
            out.push_str(&format!(
                "      \"exe_path\": {},\n",
                e.exe_path.as_deref().map(json_str).unwrap_or_else(|| "null".to_string())
            ));
            out.push_str(&format!(
                "      \"sha256\": {},\n",
                sha.as_deref().map(json_str).unwrap_or_else(|| "null".to_string())
            ));
            out.push_str(&format!("      \"is_packaged\": {},\n", e.is_packaged));
            out.push_str(&format!("      \"is_active_now\": {},\n", e.is_active_now));
            out.push_str(&format!("      \"last_used_utc\": {},\n", json_str(&e.last_used_utc)));
            out.push_str(&format!(
                "      \"signer\": {},\n",
                e.signer.as_deref().map(json_str).unwrap_or_else(|| "null".to_string())
            ));
            out.push_str(&format!(
                "      \"note\": {},\n",
                e.note.as_deref().map(json_str).unwrap_or_else(|| "null".to_string())
            ));
            out.push_str(&format!(
                "      \"note_en\": {}\n",
                e.note_en.as_deref().map(json_str).unwrap_or_else(|| "null".to_string())
            ));
            out.push_str("    }");
            if i + 1 < self.entries.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ],\n");
        out.push_str("  \"virtual_cameras\": [\n");
        for (i, v) in self.virtual_cameras.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"friendly_name\": {},\n", json_str(&v.friendly_name)));
            out.push_str(&format!("      \"clsid\": {},\n", json_str(&v.clsid)));
            out.push_str(&format!(
                "      \"dll_path\": {},\n",
                v.dll_path.as_deref().map(json_str).unwrap_or_else(|| "null".to_string())
            ));
            out.push_str(&format!(
                "      \"signer\": {}\n",
                v.signer.as_deref().map(json_str).unwrap_or_else(|| "null".to_string())
            ));
            out.push_str("    }");
            if i + 1 < self.virtual_cameras.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n}\n");
        out
    }
}

/// Exports a timestamped, verifiable JSON privacy evidence package to the user's Desktop.
pub fn export_privacy_evidence(report: &PrivacyAuditReport) -> Result<PathBuf, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let desktop = RegKey::open(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
    )
    .and_then(|k| k.get_string("Desktop"))
    .map(|raw| {
        if let Ok(prof) = std::env::var("USERPROFILE") {
            raw.replace("%USERPROFILE%", &prof)
        } else {
            raw
        }
    })
    .map(PathBuf::from)
    .filter(|p| p.exists())
    .unwrap_or_else(|| {
        std::env::var("USERPROFILE")
            .map(|u| PathBuf::from(u).join("Desktop"))
            .unwrap_or_else(|_| PathBuf::from("."))
    });
    let out_path = desktop.join(format!("WinPrism-Privacy-Evidence-{}.json", ts));
    fs::write(&out_path, report.to_json(true))
        .map_err(|e| format!("导出隐私留证文件失败: {}", e))?;
    Ok(out_path)
}

/// Factual notes for one camera/microphone access record, in Chinese and English.
/// Wording rule (docs/DEVELOPMENT.md section 2): state what was read, never judge the program.
fn access_notes(
    allowed_but_unused: bool,
    in_temp_dir: bool,
    unsigned: bool,
    file_missing: bool,
) -> (Option<String>, Option<String>) {
    let mut zh = Vec::new();
    let mut en = Vec::new();
    if allowed_but_unused {
        zh.push("已有“允许”授权记录，但还没有使用记录");
        en.push("An \"Allow\" permission is recorded, but there is no usage record yet");
    }
    if in_temp_dir {
        zh.push("程序位于临时目录（Temp）");
        en.push("The program is in a temporary folder (Temp)");
    } else if unsigned {
        zh.push("未读取到该程序的数字签名");
        en.push("No digital signature was read from this program");
    }
    if file_missing {
        zh.push("程序文件已不在磁盘上（这是历史访问记录）");
        en.push("The program file is no longer on disk (this is a past access record)");
    }
    if zh.is_empty() {
        (None, None)
    } else {
        (Some(zh.join("；")), Some(en.join("; ")))
    }
}

#[cfg(test)]
mod privacy_tests {
    use super::*;

    #[test]
    fn access_notes_are_bilingual_and_factual() {
        assert_eq!(access_notes(false, false, false, false), (None, None));
        let (zh, en) = access_notes(true, true, true, true);
        let (zh, en) = (zh.unwrap(), en.unwrap());
        assert!(zh.contains("临时目录") && zh.contains("不在磁盘上") && zh.contains("允许"));
        assert!(en.contains("Temp") && en.contains("no longer on disk") && en.contains("Allow"));
        assert!(!zh.contains("签名"), "temp-folder note replaces the signature note");
        for word in ["静默", "异常", "建议", "可疑", "suspicious", "stealth"] {
            assert!(!zh.contains(word) && !en.to_lowercase().contains(word), "note contains {word}");
        }
    }

    #[test]
    fn sha256_matches_nist_vector() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn filetime_conversion_formats_valid_utc() {
        // 2026-01-01 00:00:00 UTC = unix 1767225600
        let s = format_unix_utc(1_767_225_600);
        assert_eq!(s, "2026-01-01 00:00:00 UTC");
    }
}
