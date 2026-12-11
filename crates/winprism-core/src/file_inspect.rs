//! Offline, read-only single-file static security inspector (never executes the inspected file).
//! Computes SHA-256, PE architecture, offline Authenticode signer CN, Shannon entropy (packing/obfuscation),
//! and categorizes static API/string indicators into objective risk tiers.

use crate::model::json_str;
use crate::pe_sig::{inspect_signature, SignatureInfo};
use crate::privacy::sha256_bytes;
use std::fs;
use std::path::Path;

const MAX_INSPECT_BYTES: u64 = 64 * 1024 * 1024; // 64 MB safety cap

#[derive(Debug, Clone)]
pub struct BehaviorHit {
    pub category_zh: String,
    pub category_en: String,
    pub severity: String, // "high" | "medium" | "info"
    pub matched_tokens: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FileInspectionReport {
    pub file_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub is_pe: bool,
    pub arch: String,
    /// Signer name. Trustworthy only when `signature_verified` is true.
    pub signer: Option<String>,
    /// True only if Windows validated the embedded signature offline (see `pe_sig`).
    pub signature_verified: bool,
    pub overall_entropy: f64,
    pub is_packed_likely: bool,
    pub risk_level: String, // "low" | "notice" | "high"
    pub verdict_zh: String,
    pub verdict_en: String,
    pub hits: Vec<BehaviorHit>,
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn detect_pe_arch(bytes: &[u8]) -> (bool, String) {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return (false, "Non-PE".to_string());
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if pe_off + 6 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return (false, "Non-PE".to_string());
    }
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    let arch = match machine {
        0x8664 => "PE64 (x86_64)",
        0x014c => "PE32 (x86)",
        0xaa64 => "PE64 (ARM64)",
        _ => "PE (Other)",
    };
    (true, arch.to_string())
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

pub fn inspect_file_static(path: &Path) -> Result<FileInspectionReport, String> {
    let meta = fs::metadata(path).map_err(|e| format!("无法读取文件信息: {}", e))?;
    if !meta.is_file() {
        return Err("请选择具体的可执行文件（.exe / .dll / .msi），而非文件夹。".to_string());
    }
    if meta.len() > MAX_INSPECT_BYTES {
        return Err(format!(
            "文件体积超过 64 MB（当前 {:.1} MB），为避免内存占用过高，静态透视仅支持 64 MB 以内的可执行文件。",
            meta.len() as f64 / (1024.0 * 1024.0)
        ));
    }

    let bytes = fs::read(path).map_err(|e| format!("读取文件失败: {}", e))?;
    let sha256 = sha256_bytes(&bytes);
    let (is_pe, arch) = detect_pe_arch(&bytes);
    let sig = if is_pe {
        inspect_signature(path)
    } else {
        SignatureInfo { signer: None, verified: false }
    };
    // Only a signature Windows has verified counts as "signed" for the verdict below.
    let signature_verified = sig.verified;
    let declared_unverified = if sig.verified { None } else { sig.signer.clone() };
    let signer = if sig.verified { sig.signer.clone() } else { None };
    let overall_entropy = shannon_entropy(&bytes);
    let is_packed_likely = overall_entropy >= 7.25;

    let rules: &[(&str, &str, &str, &[&str])] = &[
        (
            "进程注入 / 远程线程高危 API",
            "Process Injection / Remote Thread APIs",
            "high",
            &[
                "VirtualAllocEx",
                "WriteProcessMemory",
                "CreateRemoteThread",
                "NtUnmapViewOfSection",
                "QueueUserAPC",
            ],
        ),
        (
            "键盘钩子 / 摄像头捕获 API",
            "Keyboard Hook / Camera Capture APIs",
            "high",
            &["SetWindowsHookEx", "capCreateCaptureWindow"],
        ),
        (
            "系统凭据库敏感访问线索",
            "System Credential Store Clues",
            "high",
            &["CredEnumerate", "lsass.exe", "MiniDumpWriteDump"],
        ),
        (
            "常见界面 / 剪贴板 / 加密 API（普通工具亦常见）",
            "Standard GUI / Clipboard / DPAPI Calls",
            "medium",
            &["BitBlt", "GetClipboardData", "GetAsyncKeyState", "CryptUnprotectData"],
        ),
        (
            "开机自启 / 系统持久化线索",
            "Persistence / Startup Modification Clues",
            "medium",
            &[
                "CreateService",
                "CurrentVersion\\Run",
                "schtasks",
                "WScript.Shell",
            ],
        ),
        (
            "网络外发 / 静默下载 API",
            "Network / Silent Download APIs",
            "medium",
            &[
                "URLDownloadToFile",
                "WinHttpOpen",
                "InternetOpen",
                "HttpSendRequest",
                "WSASocket",
            ],
        ),
        (
            "涉及 hosts 文件 / 本地授权文件的字符串",
            "Hosts-file / Local Licence File Strings",
            "info",
            &["drivers\\etc\\hosts", "flexnet", "lmgrd", "amtlib", "license.dat"],
        ),
    ];

    let mut hits = Vec::new();
    let mut high_cats = 0usize;
    let mut high_tokens = 0usize;
    let mut has_patch_clue = false;

    for &(cat_zh, cat_en, sev, tokens) in rules {
        let mut matched = Vec::new();
        for &tok in tokens {
            if contains_ascii_ci(&bytes, tok.as_bytes()) {
                matched.push(tok.to_string());
            }
        }
        if !matched.is_empty() {
            if sev == "high" {
                high_cats += 1;
                high_tokens += matched.len();
            }
            if sev == "info" {
                has_patch_clue = true;
            }
            hits.push(BehaviorHit {
                category_zh: cat_zh.to_string(),
                category_en: cat_en.to_string(),
                severity: sev.to_string(),
                matched_tokens: matched,
            });
        }
    }

    let (risk_level, verdict_zh, verdict_en) = if signer.is_some() && high_cats == 0 && !is_packed_likely {
        (
            "low".to_string(),
            format!(
                "该文件带有【{}】的数字签名，且签名已通过 Windows 本机验证；信息熵正常（{:.2}），静态扫描未发现进程注入或凭据读取类 API 组合。静态检查不能替代杀毒软件，请仍以来源是否可靠为准。",
                signer.as_deref().unwrap_or(""),
                overall_entropy
            ),
            format!(
                "Signed by [{}] and the signature was verified by Windows locally; normal entropy ({:.2}); no injection or credential-access API clusters found. Static inspection does not replace antivirus software.",
                signer.as_deref().unwrap_or(""),
                overall_entropy
            ),
        )
    } else if signer.is_none() && (high_cats >= 2 || high_tokens >= 3) {
        (
            "high".to_string(),
            "需要谨慎：该文件没有通过 Windows 验证的数字签名，且静态扫描到多项进程注入、键盘钩子或凭据读取类 API 名称。这些 API 在调试器、远程协助、辅助工具里也会出现，仅凭静态特征不能认定文件有害；但来源不明时建议不要在主力电脑上直接运行，可先用杀毒软件或虚拟机确认。".to_string(),
            "Caution: no Windows-verified signature, and several process-injection, keyboard-hook or credential-access API names were found. Debuggers and remote-support tools use these too, so static traits alone do not prove the file is harmful; if the source is unknown, check it with antivirus software or a VM first.".to_string(),
        )
    } else if signer.is_none() && is_packed_likely && high_cats == 0 {
        (
            "notice".to_string(),
            format!(
                "加壳/压缩提示：该文件没有通过 Windows 验证的数字签名且信息熵偏高（{:.2}，可能经过压缩或加壳，很多正常安装包也是如此），静态分析看不到压缩后的代码。来源不明时建议先用杀毒软件或虚拟机确认。",
                overall_entropy
            ),
            format!(
                "Packed/Obfuscated Notice: Unsigned binary with high entropy ({:.2}). Static inspection cannot see past packing; test inside a VM if untrusted.",
                overall_entropy
            ),
        )
    } else if signer.is_none() && has_patch_clue && high_cats == 0 {
        (
            "notice".to_string(),
            "留意：该文件没有通过 Windows 验证的数字签名，并包含与 hosts 文件或本地授权文件相关的字符串。静态扫描无法判断程序的实际行为，请只运行来源可靠、授权合法的软件。".to_string(),
            "Notice: no Windows-verified signature, and strings related to the hosts file or local licence files are present. Static inspection cannot determine actual behaviour; only run software from a reliable, properly licensed source.".to_string(),
        )
    } else {
        (
            "notice".to_string(),
            "留意：该文件没有通过 Windows 验证的数字签名，或包含部分系统/联网 API 名称。静态扫描未见进程注入与凭据读取类 API 的集中组合，但这不代表安全结论，请只运行来源可靠的程序。".to_string(),
            "Notice: no Windows-verified signature, or some system/network API names are present. No concentrated injection/credential-access cluster was found, which is not a safety verdict; only run software from a source you trust.".to_string(),
        )
    };

    Ok(FileInspectionReport {
        file_path: path.to_string_lossy().to_string(),
        file_name: path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string(),
        size_bytes: meta.len(),
        sha256,
        is_pe,
        arch,
        signer: signer.or(declared_unverified),
        signature_verified,
        overall_entropy,
        is_packed_likely,
        risk_level,
        verdict_zh,
        verdict_en,
        hits,
    })
}

impl FileInspectionReport {
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"file_path\": {},\n", json_str(&self.file_path)));
        out.push_str(&format!("  \"file_name\": {},\n", json_str(&self.file_name)));
        out.push_str(&format!("  \"size_bytes\": {},\n", self.size_bytes));
        out.push_str(&format!("  \"sha256\": {},\n", json_str(&self.sha256)));
        out.push_str(&format!("  \"is_pe\": {},\n", self.is_pe));
        out.push_str(&format!("  \"arch\": {},\n", json_str(&self.arch)));
        out.push_str(&format!(
            "  \"signer\": {},\n",
            self.signer.as_deref().map(json_str).unwrap_or_else(|| "null".to_string())
        ));
        out.push_str(&format!("  \"signature_verified\": {},\n", self.signature_verified));
        out.push_str(&format!("  \"overall_entropy\": {:.2},\n", self.overall_entropy));
        out.push_str(&format!("  \"is_packed_likely\": {},\n", self.is_packed_likely));
        out.push_str(&format!("  \"risk_level\": {},\n", json_str(&self.risk_level)));
        out.push_str(&format!("  \"verdict_zh\": {},\n", json_str(&self.verdict_zh)));
        out.push_str(&format!("  \"verdict_en\": {},\n", json_str(&self.verdict_en)));
        out.push_str("  \"hits\": [\n");
        for (i, h) in self.hits.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str(&format!("      \"category_zh\": {},\n", json_str(&h.category_zh)));
            out.push_str(&format!("      \"category_en\": {},\n", json_str(&h.category_en)));
            out.push_str(&format!("      \"severity\": {},\n", json_str(&h.severity)));
            out.push_str("      \"matched_tokens\": [");
            for (ti, tok) in h.matched_tokens.iter().enumerate() {
                if ti > 0 {
                    out.push_str(", ");
                }
                out.push_str(&json_str(tok));
            }
            out.push_str("]\n    }");
            if i + 1 < self.hits.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n}\n");
        out
    }
}
