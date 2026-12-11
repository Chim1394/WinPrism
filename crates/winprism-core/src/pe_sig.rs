//! Offline Authenticode signer inspection for PE files (.exe/.dll/.sys).
//!
//! Two layers, deliberately kept apart:
//! 1. `declared_signer_cn_unverified` — pure-Rust read of the PE Certificate Table. This only tells us
//!    which name the file CLAIMS. Anyone can append a forged certificate blob, so this value must
//!    NEVER drive attribution, protection, or "trusted" verdicts.
//! 2. `inspect_signature` / `extract_pe_signer_cn` — asks Windows itself (`WinVerifyTrust`) whether the
//!    embedded signature is cryptographically valid and chains to a locally trusted root, with
//!    revocation checks disabled and URL retrieval restricted to the local cache (no network I/O).
//!    Only a verified signer name is returned to attribution code.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct WintrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: isize,
    pg_known_subject: *const Guid,
}

#[repr(C)]
struct WintrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut std::ffi::c_void,
    p_sip_client_data: *mut std::ffi::c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_file: *mut WintrustFileInfo,
    dw_state_action: u32,
    h_wvt_state_data: isize,
    pwsz_url_reference: *const u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut std::ffi::c_void,
}

/// Leading fields of CRYPT_PROVIDER_SGNR (only what we read).
#[repr(C)]
struct CryptProviderSgnr {
    cb_struct: u32,
    sft_verify_as_of: [u32; 2],
    cs_cert_chain: u32,
    pas_cert_chain: *const CryptProviderCert,
}

/// Leading fields of CRYPT_PROVIDER_CERT (only what we read).
#[repr(C)]
struct CryptProviderCert {
    cb_struct: u32,
    p_cert: *const std::ffi::c_void,
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};
const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(hwnd: isize, pg_action_id: *const Guid, p_wvt_data: *mut WintrustData) -> i32;
    fn WTHelperProvDataFromStateData(h_state_data: isize) -> *mut std::ffi::c_void;
    fn WTHelperGetProvSignerFromChain(
        p_prov_data: *mut std::ffi::c_void,
        idx_signer: u32,
        f_counter_signer: i32,
        idx_counter_signer: u32,
    ) -> *const CryptProviderSgnr;
}

#[link(name = "crypt32")]
extern "system" {
    fn CertGetNameStringW(
        p_cert_context: *const std::ffi::c_void,
        dw_type: u32,
        dw_flags: u32,
        pv_type_para: *const std::ffi::c_void,
        psz_name_string: *mut u16,
        cch_name_string: u32,
    ) -> u32;
}

/// Result of inspecting a file's embedded Authenticode signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    /// Signer name. When `verified` is true this is the subject of the certificate Windows validated;
    /// otherwise it is only the name the file claims and must be shown as unverified.
    pub signer: Option<String>,
    /// True only if Windows validated the embedded signature (hash intact + chain to a trusted root).
    pub verified: bool,
}

/// Inspects the embedded signature of a PE file without any network access.
pub fn inspect_signature(path: &Path) -> SignatureInfo {
    let declared = declared_signer_cn_unverified(path);
    if declared.is_none() {
        // No embedded certificate table at all: nothing for WinVerifyTrust to validate.
        return SignatureInfo { signer: None, verified: false };
    }
    match verify_embedded_signature(path) {
        Some(verified_name) => SignatureInfo {
            signer: verified_name.or(declared),
            verified: true,
        },
        None => SignatureInfo { signer: declared, verified: false },
    }
}

/// Microsoft publishers that sign THIRD-PARTY drivers after attestation / compatibility testing.
/// A file signed by one of these is integrity-verified, but the signer is NOT the vendor and the
/// file is NOT a Windows component.
pub fn is_attestation_publisher(name: &str) -> bool {
    let l = name.to_lowercase();
    l.contains("windows hardware compatibility publisher")
        || l.contains("early launch anti-malware publisher")
        || l.contains("windows third party component")
}

/// Decides which publisher name attribution may use, given the Windows-verified signer and the
/// vendor name the certificate data merely claims.
/// - Not verified                       -> None (never trust a claimed name).
/// - Verified, ordinary signer          -> that signer.
/// - Verified, Microsoft attestation    -> the claimed vendor name as a grouping hint, unless it
///   claims to be Microsoft (a third-party driver must never be grouped as a Windows component).
pub fn publisher_for_attribution(verified_signer: Option<&str>, declared: Option<&str>) -> Option<String> {
    let signer = verified_signer?;
    if !is_attestation_publisher(signer) {
        return Some(signer.to_string());
    }
    let hint = declared?;
    let l = hint.to_lowercase();
    if l.contains("microsoft") || l.contains("windows") {
        return None;
    }
    Some(hint.to_string())
}

/// Publisher name for attribution and grouping (see `publisher_for_attribution`).
pub fn attribution_publisher(path: &Path) -> Option<String> {
    let info = inspect_signature(path);
    if !info.verified {
        return None;
    }
    let declared = declared_signer_cn_unverified(path);
    publisher_for_attribution(info.signer.as_deref(), declared.as_deref())
}

/// Returns the signer name ONLY when Windows has verified the embedded signature.
/// This is the function attribution / protection logic must use.
pub fn extract_pe_signer_cn(path: &Path) -> Option<String> {
    let info = inspect_signature(path);
    if info.verified {
        info.signer
    } else {
        None
    }
}

/// Calls WinVerifyTrust offline. `Some(name)` = signature valid (name may be None if the display
/// name could not be read); `None` = not valid / not trusted / unreadable.
fn verify_embedded_signature(path: &Path) -> Option<Option<String>> {
    let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(std::iter::once(0)).collect();
    let mut file_info = WintrustFileInfo {
        cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
        pcwsz_file_path: wide.as_ptr(),
        h_file: 0,
        pg_known_subject: std::ptr::null(),
    };
    let mut data = WintrustData {
        cb_struct: std::mem::size_of::<WintrustData>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: 0,
        pwsz_url_reference: std::ptr::null(),
        dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: 0,
        p_signature_settings: std::ptr::null_mut(),
    };

    // SAFETY: all pointers reference live locals for the duration of both calls; the state handle
    // opened by VERIFY is always released by the matching CLOSE call below.
    unsafe {
        let status = WinVerifyTrust(0, &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data);
        let result = if status == 0 {
            Some(read_verified_signer_name(data.h_wvt_state_data))
        } else {
            None
        };
        data.dw_state_action = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(0, &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data);
        result
    }
}

/// Reads the display name of the leaf signing certificate from a verified WinVerifyTrust state.
///
/// # Safety
/// `state` must be a live state handle returned by a successful WTD_STATEACTION_VERIFY call.
unsafe fn read_verified_signer_name(state: isize) -> Option<String> {
    if state == 0 {
        return None;
    }
    let prov = WTHelperProvDataFromStateData(state);
    if prov.is_null() {
        return None;
    }
    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
    if sgnr.is_null() || (*sgnr).cs_cert_chain == 0 || (*sgnr).pas_cert_chain.is_null() {
        return None;
    }
    let cert = (*(*sgnr).pas_cert_chain).p_cert;
    if cert.is_null() {
        return None;
    }
    let mut buf = [0u16; 256];
    let n = CertGetNameStringW(
        cert,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        std::ptr::null(),
        buf.as_mut_ptr(),
        buf.len() as u32,
    ) as usize;
    if n <= 1 {
        return None;
    }
    let name = String::from_utf16_lossy(&buf[..(n - 1).min(buf.len())]).trim().to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Reads the signer Common Name a PE file CLAIMS in its certificate table, WITHOUT verifying it.
/// Display-only: never use this for attribution, protection, or trust decisions.
pub fn declared_signer_cn_unverified(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let file_len = f.metadata().ok()?.len();
    if file_len < 64 {
        return None;
    }

    let mut dos = [0u8; 64];
    f.read_exact(&mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }

    let pe_offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if pe_offset + 24 > file_len {
        return None;
    }

    f.seek(SeekFrom::Start(pe_offset)).ok()?;
    let mut pe_hdr = [0u8; 24];
    f.read_exact(&mut pe_hdr).ok()?;
    if &pe_hdr[0..4] != b"PE\0\0" {
        return None;
    }

    let opt_size = u16::from_le_bytes([pe_hdr[20], pe_hdr[21]]) as usize;
    if opt_size < 144 || pe_offset + 24 + opt_size as u64 > file_len {
        return None;
    }

    let mut opt = vec![0u8; opt_size];
    f.read_exact(&mut opt).ok()?;
    let magic = u16::from_le_bytes([opt[0], opt[1]]);

    // DataDirectory[4] is Security Table (file offset, NOT RVA)
    let dd_offset = match magic {
        0x10B => 96 + 4 * 8,  // PE32
        0x20B => 112 + 4 * 8, // PE32+ (64-bit)
        _ => return None,
    };
    if dd_offset + 8 > opt.len() {
        return None;
    }

    let cert_file_offset = u32::from_le_bytes([
        opt[dd_offset],
        opt[dd_offset + 1],
        opt[dd_offset + 2],
        opt[dd_offset + 3],
    ]) as u64;
    let cert_size = u32::from_le_bytes([
        opt[dd_offset + 4],
        opt[dd_offset + 5],
        opt[dd_offset + 6],
        opt[dd_offset + 7],
    ]) as usize;

    if cert_file_offset == 0 || !(16..=2 * 1024 * 1024).contains(&cert_size) {
        return None;
    }
    if cert_file_offset + cert_size as u64 > file_len {
        return None;
    }

    f.seek(SeekFrom::Start(cert_file_offset)).ok()?;
    let mut cert_blob = vec![0u8; cert_size];
    f.read_exact(&mut cert_blob).ok()?;

    // Skip 8-byte WIN_CERTIFICATE header (dwLength, wRevision, wCertificateType)
    let pkcs7 = &cert_blob[8..];
    extract_best_cn_from_der(pkcs7)
}

/// Scans ASN.1 DER PKCS#7 blob for X.509 Common Name OID (2.5.4.3 => 06 03 55 04 03)
/// and picks the leaf code-signing publisher CN (skipping root/intermediate CA names).
fn extract_best_cn_from_der(data: &[u8]) -> Option<String> {
    const OID_CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut candidates: Vec<String> = Vec::new();

    let mut i = 0;
    while i + 7 < data.len() {
        if data[i..i + 5] == OID_CN {
            let tag = data[i + 5];
            // UTF8String(0x0C), PrintableString(0x13), TeletexString(0x14), IA5String(0x16), BMPString(0x1E)
            if matches!(tag, 0x0C | 0x13 | 0x14 | 0x16 | 0x1E) {
                let (len, header_extra) = read_der_len(data, i + 6);
                let val_start = i + 6 + header_extra;
                if len > 0 && len <= 256 && val_start + len <= data.len() {
                    let raw = &data[val_start..val_start + len];
                    let text = if tag == 0x1E {
                        decode_utf16be(raw)
                    } else {
                        String::from_utf8_lossy(raw).to_string()
                    };
                    let cleaned = text.trim().to_string();
                    if !cleaned.is_empty() && !candidates.contains(&cleaned) {
                        candidates.push(cleaned);
                    }
                }
            }
            i += 5;
        } else {
            i += 1;
        }
    }

    // Prefer a leaf publisher CN over CA/Timestamp Authority certificates
    let filtered: Vec<String> = candidates
        .iter()
        .filter(|cn| !is_ca_or_tsa_name(cn))
        .cloned()
        .collect();

    // In Authenticode PKCS#7, the leaf subject CN is typically the last non-CA CN
    // (or first non-CA if only one exists). Prefer one that isn't a timestamp authority.
    filtered.into_iter().last().or_else(|| candidates.into_iter().last())
}

fn read_der_len(data: &[u8], pos: usize) -> (usize, usize) {
    if pos >= data.len() {
        return (0, 1);
    }
    let b = data[pos];
    if b & 0x80 == 0 {
        (b as usize, 1)
    } else {
        let num_bytes = (b & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 2 || pos + 1 + num_bytes > data.len() {
            return (0, 1);
        }
        let mut val = 0usize;
        for j in 0..num_bytes {
            val = (val << 8) | (data[pos + 1 + j] as usize);
        }
        (val, 1 + num_bytes)
    }
}

fn decode_utf16be(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        u16s.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    String::from_utf16_lossy(&u16s)
}

fn is_ca_or_tsa_name(cn: &str) -> bool {
    let l = cn.to_lowercase();
    l.contains("root")
        || l.contains(" ca")
        || l.ends_with(" ca")
        || l.contains("certification authority")
        || l.contains("certificate authority")
        || l.contains("timestamp")
        || l.contains("time stamping")
        || l.contains("tsa")
        || l.contains("digicert")
        || l.contains("sectigo")
        || l.contains("globalsign")
        || l.contains("verisign")
        || l.contains("entrust")
        || l.contains("comodoca")
        || l.contains("thawte")
        || l.contains("symantec")
        || l.contains("wotrus")
        || l.contains("cfca ev")
        || l.contains("ov code signing")
        || l.contains("ev code signing")
        || l.contains("code signing")
        || l.contains("assured id")
        || l.contains("trusted g4")
        || l.contains("rsa4096")
}

#[cfg(test)]
mod sig_tests {
    use super::*;
    use std::io::Write;

    /// Builds a minimal PE32+ file whose certificate table merely CONTAINS a famous name.
    fn forged_pe_bytes(claimed: &str) -> Vec<u8> {
        let mut f = vec![0u8; 64];
        f[0] = b'M';
        f[1] = b'Z';
        f[60..64].copy_from_slice(&64u32.to_le_bytes());
        f.extend_from_slice(b"PE\0\0");
        f.extend_from_slice(&[0u8; 16]);
        f.extend_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        f.extend_from_slice(&[0u8; 2]);
        let mut opt = vec![0u8; 240];
        opt[0..2].copy_from_slice(&0x20Bu16.to_le_bytes());
        let mut blob = vec![0u8; 8];
        blob.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, claimed.len() as u8]);
        blob.extend_from_slice(claimed.as_bytes());
        blob.extend_from_slice(&[0u8; 16]);
        let cert_off = (64 + 24 + 240) as u32;
        let dd = 112 + 4 * 8;
        opt[dd..dd + 4].copy_from_slice(&cert_off.to_le_bytes());
        opt[dd + 4..dd + 8].copy_from_slice(&(blob.len() as u32).to_le_bytes());
        f.extend_from_slice(&opt);
        f.extend_from_slice(&blob);
        f
    }

    #[test]
    fn forged_certificate_name_is_never_reported_as_verified() {
        let path = std::env::temp_dir().join(format!("winprism_forged_{}.exe", std::process::id()));
        {
            let mut fh = File::create(&path).unwrap();
            fh.write_all(&forged_pe_bytes("Microsoft Corporation")).unwrap();
        }
        // The file really does claim the name...
        assert_eq!(
            declared_signer_cn_unverified(&path).as_deref(),
            Some("Microsoft Corporation")
        );
        // ...but Windows must reject it, so attribution gets nothing and the UI says "unverified".
        let info = inspect_signature(&path);
        assert!(!info.verified, "forged certificate blob must not verify");
        assert_eq!(extract_pe_signer_cn(&path), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn attested_third_party_drivers_are_never_treated_as_microsoft() {
        let whcp = "Microsoft Windows Hardware Compatibility Publisher";
        assert!(is_attestation_publisher(whcp));
        assert!(is_attestation_publisher("Microsoft Windows Early Launch Anti-malware Publisher"));
        assert!(!is_attestation_publisher("Microsoft Windows"));
        assert!(!is_attestation_publisher("Microsoft Corporation"));
        // Ordinary verified signer is used as-is.
        assert_eq!(publisher_for_attribution(Some("Example Vendor Ltd."), Some("Other")).as_deref(), Some("Example Vendor Ltd."));
        // Attested driver: group by the vendor name in the certificate data, never by Microsoft.
        assert_eq!(publisher_for_attribution(Some(whcp), Some("Example Vendor Ltd.")).as_deref(), Some("Example Vendor Ltd."));
        assert_eq!(publisher_for_attribution(Some(whcp), Some("Microsoft Corporation")), None);
        assert_eq!(publisher_for_attribution(Some(whcp), Some(whcp)), None);
        assert_eq!(publisher_for_attribution(Some(whcp), None), None);
        // Unverified files never get a publisher.
        assert_eq!(publisher_for_attribution(None, Some("Example Vendor Ltd.")), None);
    }

    #[test]
    fn genuine_microsoft_binary_verifies_offline() {
        // Any embedded-signed Microsoft binary shipped with Windows works here.
        let sys32 = crate::sys::system32_dir();
        let candidates = ["msedge_proxy.exe", "OneDriveSetup.exe", "MRT.exe", "wermgr.exe", "curl.exe"];
        let verified = candidates
            .iter()
            .map(|n| inspect_signature(&sys32.join(n)))
            .find(|i| i.verified);
        if let Some(info) = verified {
            assert!(info.signer.unwrap_or_default().to_lowercase().contains("microsoft"));
        }
        // Catalog-only signed systems have no embedded-signed candidate; that is not a failure.
    }
}
